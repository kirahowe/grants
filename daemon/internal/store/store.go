// Package store is what the issuer keeps on disk: its state, the stored
// forms of its keys, and its log. doc/protocol.md section 5 lists the
// files.
//
// In the unsigned build these are plain files, and code running as the
// developer can change any of them. The signed build moves them into the
// keychain.
package store

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/kirahowe/grants/daemon/internal/providers/anthropic"
)

// State is the contents of state.json.
type State struct {
	V int `json:"v"`

	// Issuer is the iss claim of every identity this machine signs. It is
	// chosen once, when the issuer is installed, and never changes,
	// because every provider's rule is written against it.
	Issuer string `json:"issuer"`

	Apps map[string]*App `json:"apps"`
}

// App is what the issuer remembers about one application.
type App struct {
	// Grants holds what each federated grant's provider was set up with,
	// by the grant's name.
	Grants map[string]Registration `json:"grants"`
}

// Registration is the outcome of setting one grant up at its provider.
type Registration struct {
	Anthropic anthropic.IDs `json:"anthropic"`
}

// Store is the issuer's directory.
type Store struct {
	dir string

	mu    sync.Mutex
	state State
}

// Open makes the directory if it isn't there, with mode 0700, and loads the
// state.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	// MkdirAll leaves an existing directory's mode alone.
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(dir, "keys"), 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, state: State{V: 1}}
	raw, err := os.ReadFile(s.path("state.json"))
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(raw, &s.state, json.RejectUnknownMembers(true)); err != nil {
			return nil, fmt.Errorf("%s: %w", s.path("state.json"), err)
		}
		if s.state.V != 1 {
			return nil, fmt.Errorf("%s is version %d, and this build reads version 1", s.path("state.json"), s.state.V)
		}
	}
	if s.state.Apps == nil {
		s.state.Apps = map[string]*App{}
	}
	return s, nil
}

// Dir returns the directory.
func (s *Store) Dir() string { return s.dir }

func (s *Store) path(name string) string { return filepath.Join(s.dir, name) }

// Issuer returns the issuer's URL, or "" before one has been chosen.
func (s *Store) Issuer() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.Issuer
}

// SetIssuer records the issuer's URL. It can be set once.
func (s *Store) SetIssuer(url string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.Issuer != "" && s.state.Issuer != url {
		return fmt.Errorf("this machine's issuer is already %s, and providers were set up to trust that", s.state.Issuer)
	}
	s.state.Issuer = url
	return s.save()
}

// Registration returns what was stored for an application's grant.
func (s *Store) Registration(app, grant string) (Registration, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.state.Apps[app]
	if a == nil {
		return Registration{}, false
	}
	r, ok := a.Grants[grant]
	return r, ok
}

// Register stores the outcome of a grant's setup.
func (s *Store) Register(app, grant string, r Registration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.state.Apps[app]
	if a == nil {
		a = &App{}
		s.state.Apps[app] = a
	}
	if a.Grants == nil {
		a.Grants = map[string]Registration{}
	}
	a.Grants[grant] = r
	return s.save()
}

func (s *Store) save() error {
	raw, err := json.Marshal(s.state, json.Deterministic(true))
	if err != nil {
		return err
	}
	return replace(s.path("state.json"), append(raw, '\n'))
}

// Sealed returns the stored record of one sealed value, or fs.ErrNotExist.
// segment is the grant's name as a gateway URL writes it, such as
// "plaid.sandbox".
func (s *Store) Sealed(app, segment, slot string) ([]byte, error) {
	path, err := s.sealedPath(app, segment, slot)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(path)
}

// PutSealed writes the record of one sealed value.
func (s *Store) PutSealed(app, segment, slot string, record []byte) error {
	path, err := s.sealedPath(app, segment, slot)
	if err != nil {
		return err
	}
	for _, dir := range []string{s.path("sealed"), filepath.Dir(path)} {
		if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	return replace(path, record)
}

// sealedPath is sealed/<app>/<segment>.<slot>.json. The names come from a
// file the reader accepted, which leaves them no way to hold a slash. They
// are checked again here because they become a path.
func (s *Store) sealedPath(app, segment, slot string) (string, error) {
	for _, name := range []string{app, segment, slot} {
		if name == "" || name[0] == '.' || strings.ContainsAny(name, "/\\\x00") {
			return "", fmt.Errorf("%q can't be part of a sealed value's path", name)
		}
	}
	return filepath.Join(s.dir, "sealed", app, segment+"."+slot+".json"), nil
}

// Key returns a key's stored form, or fs.ErrNotExist.
func (s *Store) Key(name string) ([]byte, error) {
	return os.ReadFile(filepath.Join(s.dir, "keys", name))
}

// PutKey writes a key's stored form.
func (s *Store) PutKey(name string, stored []byte) error {
	return replace(filepath.Join(s.dir, "keys", name), stored)
}

// replace writes a file by writing a new one beside it and renaming it into
// place, so a reader never sees half a file.
func replace(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

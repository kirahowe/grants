package policy

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/kirahowe/grants/daemon/internal/edn"
)

// The fixtures are the cases from doc/vectors.md. conformance/README.md
// describes their layout.
const fixtures = "../../../conformance/file"

type manifest struct {
	Read []readCase `json:"read"`
	Hash []hashCase `json:"hash"`
}

type readCase struct {
	ID   string `json:"id"`
	File string `json:"file"`

	// A file that is refused.
	Reason string `json:"reason"`
	Line   int    `json:"line"`

	// A file that is accepted.
	Hash     string            `json:"hash"`
	Segments map[string]string `json:"segments"`
}

type hashCase struct {
	ID    string   `json:"id"`
	Files []string `json:"files"`
	Same  bool     `json:"same"`
}

func loadManifest(t *testing.T) manifest {
	t.Helper()
	var m manifest
	if err := json.Unmarshal(fixture(t, "cases.json"), &m, json.RejectUnknownMembers(true)); err != nil {
		t.Fatal(err)
	}
	return m
}

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(fixtures, name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestConformanceRead(t *testing.T) {
	m := loadManifest(t)
	listed := map[string]bool{"c-base.edn": true}
	for _, c := range m.Hash {
		for _, f := range c.Files {
			listed[f] = true
		}
	}
	for _, c := range m.Read {
		listed[c.File] = true
		t.Run(c.ID+"/"+c.File, func(t *testing.T) {
			f, err := Read(fixture(t, c.File))
			if c.Reason != "" {
				var e *edn.Error
				if !errors.As(err, &e) {
					t.Fatalf("accepted, want %s on line %d", c.Reason, c.Line)
				}
				if e.Reason != c.Reason || e.Line != c.Line {
					t.Errorf("got %s on line %d (%s), want %s on line %d", e.Reason, e.Line, e.Detail, c.Reason, c.Line)
				}
				return
			}
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			// The expected file may end with one line feed, which the
			// canonical form never does.
			want := bytes.TrimSuffix(fixture(t, c.File[:len(c.File)-len(".edn")]+".json"), []byte("\n"))
			if got := f.Canonical(); !bytes.Equal(got, want) {
				t.Errorf("canonical form:\n got %s\nwant %s", got, want)
			}
			if got := f.Hash(); got != c.Hash {
				t.Errorf("hash: got %s, want %s", got, c.Hash)
			}
			for name, segment := range c.Segments {
				g := f.Grant(name)
				if g == nil {
					t.Errorf("no grant %s", name)
				} else if g.Segment() != segment {
					t.Errorf("segment of %s: got %s, want %s", name, g.Segment(), segment)
				}
			}
		})
	}

	// A fixture file that no case names is a case that silently doesn't run.
	files, err := filepath.Glob(filepath.Join(fixtures, "*.edn"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if !listed[filepath.Base(f)] {
			t.Errorf("%s is in the fixture directory and no case in cases.json uses it", filepath.Base(f))
		}
	}
}

func TestConformanceHash(t *testing.T) {
	for _, c := range loadManifest(t).Hash {
		t.Run(c.ID, func(t *testing.T) {
			var hashes []string
			for _, name := range c.Files {
				f, err := Read(fixture(t, name))
				if err != nil {
					t.Fatalf("%s refused: %v", name, err)
				}
				hashes = append(hashes, f.Hash())
			}
			if same := hashes[0] == hashes[1]; same != c.Same {
				t.Errorf("%s and %s: hashes %s and %s, want same=%v", c.Files[0], c.Files[1], hashes[0], hashes[1], c.Same)
			}
		})
	}
}

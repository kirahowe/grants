// Package issuer is the daemon's core. It turns a process into a task,
// proves to a provider which task is asking, and keeps what a task must not
// hold. The gateway asks it about every request, through gateway.Source.
package issuer

import (
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/kirahowe/grants/daemon/internal/edn"
	"github.com/kirahowe/grants/daemon/internal/gateway"
	"github.com/kirahowe/grants/daemon/internal/keystore"
	"github.com/kirahowe/grants/daemon/internal/policy"
	"github.com/kirahowe/grants/daemon/internal/providers/anthropic"
	"github.com/kirahowe/grants/daemon/internal/store"
)

// Builds, as replies and messages name them. The unsigned build can't hold
// a key that only it can use, so it refuses live grants and wrap grants.
// doc/design.md, "Two builds", says what else differs. A development build
// is an unsigned build whose keys are in software and not in the Secure
// Enclave. It is for working on the daemon itself.
const (
	Unsigned    = "unsigned"
	Development = "development"
)

// Config is what an Issuer is made from.
type Config struct {
	Store *store.Store
	Key   keystore.Key // signs identities
	Build string       // empty means Unsigned

	// Sealing is the key sealed values are encrypted to. With none, a
	// grant that needs a sealed key reports unsupported.
	Sealing ecdh.KeyExchanger

	// Exchange trades a signed identity for an Anthropic credential.
	Exchange func(ctx context.Context, assertion string, ids anthropic.IDs) (anthropic.Token, error)

	// BaseURL is the gateway's address as a task uses it, such as
	// "http://127.0.0.1:7465". It names 127.0.0.1 and never localhost,
	// which resolves to ::1 first on a Mac.
	BaseURL string

	Log *slog.Logger     // nil means discard
	Now func() time.Time // nil means time.Now
}

// Issuer holds the running tasks.
type Issuer struct {
	cfg Config

	mu      sync.Mutex
	byToken map[[sha256.Size]byte]*task
	byTask  map[*gateway.Task]*task
}

var _ gateway.Source = (*Issuer)(nil)

// New returns an issuer with no tasks.
func New(cfg Config) *Issuer {
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Build == "" {
		cfg.Build = Unsigned
	}
	return &Issuer{
		cfg:     cfg,
		byToken: map[[sha256.Size]byte]*task{},
		byTask:  map[*gateway.Task]*task{},
	}
}

// Build returns the name of this build.
func (i *Issuer) Build() string { return i.cfg.Build }

// task is a running task. The gateway sees the embedded part.
type task struct {
	gateway.Task
	dir   string
	since time.Time
	hash  [sha256.Size]byte // of the token. The token itself isn't kept
	done  chan struct{}

	mu          sync.Mutex
	credentials map[string]*credential // by grant name
	opened      map[string]*opened     // by grant name
}

// Error is a refusal the control socket reports. Code is one of the codes
// in doc/protocol.md section 2.5, and Message says what to do next.
type Error struct {
	Code    string
	Message string
	Reason  string // for invalid_file: the reason code
	Line    int    // for invalid_file
}

func (e *Error) Error() string { return e.Message }

// Codes for an Error.
const (
	BadRequest  = "bad_request"
	NoFile      = "no_file"
	InvalidFile = "invalid_file"
	NoTask      = "no_task"
	Unsupported = "unsupported"
	TokenInUse  = "token_in_use"
	Internal    = "internal"
)

func refuse(code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// ReadFile reads and checks the grants.edn in a directory. The issuer
// always reads the file itself and never takes its contents from a client.
func ReadFile(dir string) (*policy.File, *Error) {
	if !filepath.IsAbs(dir) {
		return nil, refuse(BadRequest, "the directory %q isn't an absolute path", dir)
	}
	path := filepath.Join(dir, "grants.edn")
	// O_NOFOLLOW refuses a symbolic link in place of the file, and
	// O_NONBLOCK keeps a named pipe there from hanging the open.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, refuse(NoFile, "there's no grants.edn to read in %s. A symbolic link doesn't count", dir)
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, refuse(NoFile, "%s isn't a regular file", path)
	}
	// One byte past the limit is enough for the reader to say too_large.
	data, err := io.ReadAll(io.LimitReader(f, edn.MaxSize+1))
	if err != nil {
		return nil, refuse(NoFile, "couldn't read %s: %v", path, err)
	}
	file, err := policy.Read(data)
	if err != nil {
		e := err.(*edn.Error)
		return nil, &Error{
			Code:    InvalidFile,
			Message: fmt.Sprintf("%s, line %d: %s", path, e.Line, e.Detail),
			Reason:  e.Reason,
			Line:    e.Line,
		}
	}
	return file, nil
}

// Running is a task its declarer holds. The task lasts until End.
type Running struct {
	App  string
	Task string
	URL  string // the task's URL at the gateway

	// Env is what the task's :env asks a launcher to set. A variable for
	// a grant the gateway serves holds the gateway's base URL for it, which
	// is no credential: it works only at this gateway and only while the
	// task runs. A variable for a :value grant holds the value itself.
	Env map[string]string

	// Unset lists the variables of :env that Env leaves out, because the
	// :value grant behind each one isn't ready.
	Unset []Unset

	end func()
}

// Unset is a variable a launcher was asked to set and can't be given.
type Unset struct {
	Name    string
	Grant   string
	Problem *gateway.Problem
}

// End ends the task: the gateway refuses its token, and its requests in
// flight are cancelled. It is safe to call more than once.
func (r *Running) End() { r.end() }

// Declare makes a task, as doc/protocol.md section 2.3 describes. name may
// be empty, which means the file's default task. token is made by the
// client, so that a client can declare the same task again after the
// daemon restarts and keep its URL.
func (i *Issuer) Declare(dir, name, token string) (*Running, *Error) {
	r, err := i.declare(dir, name, token)
	if err != nil {
		i.cfg.Log.Warn("task refused", "dir", dir, "task", name, "code", err.Code, "reason", err.Reason)
		return nil, err
	}
	i.cfg.Log.Info("task started", "app", r.App, "task", r.Task, "dir", dir)
	return r, nil
}

func (i *Issuer) declare(dir, name, token string) (*Running, *Error) {
	if !validToken(token) {
		return nil, refuse(BadRequest, "the token isn't gt1 followed by 52 characters of lower-case base32")
	}
	file, err := ReadFile(dir)
	if err != nil {
		return nil, err
	}
	if name == "" {
		if name = file.DefaultTask; name == "" {
			return nil, refuse(NoTask, "no task was named, and %s has no :default-task", filepath.Join(dir, "grants.edn"))
		}
	}
	listed := file.Task(name)
	switch {
	case listed == nil && file.Implicit:
		return nil, refuse(NoTask, "%s has no :tasks, so its one task is :%s, and there is no task :%s", filepath.Join(dir, "grants.edn"), policy.DefaultTaskName, name)
	case listed == nil:
		return nil, refuse(NoTask, "%s has no task :%s", filepath.Join(dir, "grants.edn"), name)
	}
	for _, g := range listed.Grants {
		switch {
		case file.Grant(g).Bound != policy.Live:
		case file.Implicit:
			return nil, refuse(Unsupported, "%s has no :tasks, so its one task lists every grant, and :%s is a live grant, which this build can't serve. Live keys need the signed build. Until then, give the file :tasks and leave :%s out of the ones you run", filepath.Join(dir, "grants.edn"), g, g)
		default:
			return nil, refuse(Unsupported, "the task :%s lists :%s, which is a live grant, and this is the %s build. Live keys need the signed build", name, g, i.cfg.Build)
		}
	}

	t := &task{
		Task:        gateway.Task{App: file.App, Name: name, File: file},
		dir:         dir,
		since:       i.cfg.Now(),
		hash:        sha256.Sum256([]byte(token)),
		done:        make(chan struct{}),
		credentials: map[string]*credential{},
		opened:      map[string]*opened{},
	}
	t.Done = t.done

	i.mu.Lock()
	if i.byToken[t.hash] != nil {
		i.mu.Unlock()
		return nil, refuse(TokenInUse, "another connection holds a task with this token")
	}
	i.byToken[t.hash] = t
	i.byTask[&t.Task] = t
	i.mu.Unlock()

	var once sync.Once
	url := i.cfg.BaseURL + "/t/" + token
	env, unset := i.launchEnv(t, listed, url)
	return &Running{
		App:   file.App,
		Task:  name,
		URL:   url,
		Env:   env,
		Unset: unset,
		end: func() {
			once.Do(func() {
				i.mu.Lock()
				delete(i.byToken, t.hash)
				delete(i.byTask, &t.Task)
				i.mu.Unlock()
				close(t.done)
				i.cfg.Log.Info("task ended", "app", t.App, "task", t.Name)
			})
		},
	}, nil
}

// launchEnv works out a task's :env. A variable for a :value grant gets
// the value, or is left out and reported when the grant isn't ready. Every
// other variable gets the gateway's base URL for its grant.
//
// An SDK that is given a base URL and no key may go looking for a real one
// on disk, so a task that points a variable at an Anthropic grant also gets
// the SDK's key variable, set to a placeholder, unless the file sets that
// variable itself.
func (i *Issuer) launchEnv(t *task, listed *policy.Task, url string) (map[string]string, []Unset) {
	env := map[string]string{}
	var unset []Unset
	anthropicGrant := false
	for _, e := range listed.Env {
		g := t.File.Grant(e.Grant)
		if g.Provider == policy.Value {
			if value, p := i.Value(&t.Task, g); p != nil {
				unset = append(unset, Unset{Name: e.Name, Grant: g.Name, Problem: p})
			} else {
				env[e.Name] = value
			}
			continue
		}
		env[e.Name] = url + "/" + g.Segment() + e.Suffix
		anthropicGrant = anthropicGrant || g.Provider == policy.Anthropic
	}
	if _, set := env[anthropic.KeyVariable]; anthropicGrant && !set {
		env[anthropic.KeyVariable] = gateway.Placeholder
	}
	return env, unset
}

// validToken reports whether s has the form of a task token: gt1 and 52
// characters of lower-case base32, which encode 32 random bytes.
func validToken(s string) bool {
	if len(s) != 3+52 || s[:3] != "gt1" {
		return false
	}
	for i := 3; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '2' && c <= '7') {
			return false
		}
	}
	return true
}

// Task finds a running task by its token. The lookup is by the token's
// hash, so how long it takes says nothing about how close a guess was.
func (i *Issuer) Task(token string) *gateway.Task {
	if !validToken(token) {
		return nil
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if t := i.byToken[sha256.Sum256([]byte(token))]; t != nil {
		return &t.Task
	}
	return nil
}

// Problem says why a grant can't be used, or returns nil.
func (i *Issuer) Problem(t *gateway.Task, g *policy.Grant) *gateway.Problem {
	return i.problem(t.App, g)
}

// problem is Problem for an application that may have no running task, so
// that status can report on a file nothing is using yet.
func (i *Issuer) problem(app string, g *policy.Grant) *gateway.Problem {
	switch {
	case g.Bound == policy.Live:
		return &gateway.Problem{Code: gateway.Unsupported, Message: fmt.Sprintf(":%s is a live grant, and this is the %s build. Live keys need the signed build", g.Name, i.cfg.Build)}
	case g.Provider == policy.Wrap:
		return &gateway.Problem{Code: gateway.Unsupported, Message: fmt.Sprintf(":%s is a wrap grant, and this is the %s build. Wrap grants need the signed build", g.Name, i.cfg.Build)}
	case sealable(g):
		_, p := i.sealedRecords(app, g)
		return p
	}
	if r, ok := i.cfg.Store.Registration(app, g.Name); !ok || !r.Anthropic.Complete() {
		return &gateway.Problem{Code: gateway.NotRegistered, Message: fmt.Sprintf("Anthropic hasn't been set up for :%s on this machine. Run: grants init", g.Name)}
	}
	return nil
}

// TaskInfo describes a running task, for status.
type TaskInfo struct {
	App   string
	Task  string
	Dir   string
	Since time.Time
}

// Tasks lists the running tasks.
func (i *Issuer) Tasks() []TaskInfo {
	i.mu.Lock()
	defer i.mu.Unlock()
	var out []TaskInfo
	for _, t := range i.byToken {
		out = append(out, TaskInfo{t.App, t.Name, t.dir, t.since})
	}
	return out
}

// GrantStatus is one grant and its readiness, for status.
type GrantStatus struct {
	Grant   *policy.Grant
	Problem *gateway.Problem // nil when the grant is ready
}

// Readiness reports on every grant in a directory's file.
func (i *Issuer) Readiness(dir string) (app string, grants []GrantStatus, err *Error) {
	file, err := ReadFile(dir)
	if err != nil {
		return "", nil, err
	}
	for _, g := range file.Grants {
		grants = append(grants, GrantStatus{g, i.problem(file.App, g)})
	}
	return file.App, grants, nil
}

// Package policy turns grants.edn into checked data: the schema in
// doc/protocol.md section 1.2, the canonical form and hash in section 1.3,
// and the path and :allow matching in sections 3.4 and 3.5.
package policy

import (
	"strings"

	"github.com/kirahowe/grants/daemon/internal/edn"
)

// Reason codes for a file the schema refuses. The grammar's codes are in
// package edn.
const (
	UnknownKey   = "unknown_key"
	MissingKey   = "missing_key"
	BadApp       = "bad_app"
	BadHost      = "bad_host"
	BadHeader    = "bad_header"
	BadTemplate  = "bad_template"
	BadSlot      = "bad_slot"
	BadPattern   = "bad_pattern"
	BadMethod    = "bad_method"
	Reserved     = "reserved"
	BadVariable  = "bad_variable"
	BadSuffix    = "bad_suffix"
	UnknownGrant = "unknown_grant"
	UnknownTask  = "unknown_task"
)

// Providers.
const (
	Anthropic = "anthropic"
	HTTP      = "http"
	Value     = "value"
	Wrap      = "wrap"
)

// ValueSlot is the name of a :value grant's one slot.
const ValueSlot = "value"

// DefaultTaskName is the name of the one task of a file with no :tasks.
const DefaultTaskName = "default"

// Bounds.
const (
	Test     = "test"
	Capped   = "capped"
	ReadOnly = "read-only"
	Live     = "live"
)

// File is a grants.edn that passed the grammar and the schema.
type File struct {
	App         string
	Grants      []*Grant // in the order written
	Tasks       []*Task  // in the order written
	DefaultTask string   // empty when the file names none

	// Implicit is true for a file with no :tasks. Such a file is one task,
	// named DefaultTaskName, that lists every grant, and its :env sits at
	// the top level. Tasks then holds that one task and DefaultTask names
	// it.
	Implicit bool
}

// Grant returns the grant with this name, such as "plaid/sandbox", or nil.
func (f *File) Grant(name string) *Grant {
	for _, g := range f.Grants {
		if g.Name == name {
			return g
		}
	}
	return nil
}

// Task returns the task with this name, or nil.
func (f *File) Task(name string) *Task {
	for _, t := range f.Tasks {
		if t.Name == name {
			return t
		}
	}
	return nil
}

// Grant is one entry of :grants.
type Grant struct {
	Name     string // without the colon, such as "plaid/sandbox"
	Line     int
	Provider string

	Host   string   // :http
	Bound  string   // :http, :value, and :wrap
	Attach []Header // :http, in the order written

	// Allow holds the file's own rules. For an :anthropic grant they are
	// optional, and HasAllow says whether the file gave any. The built-in
	// list for a provider is the gateway's business and isn't expanded here.
	Allow    []Rule
	HasAllow bool
}

// Segment is the grant's name as it appears in a gateway URL: the slash
// becomes a dot. A name can't contain a dot, so two grants never share one.
func (g *Grant) Segment() string {
	return strings.Replace(g.Name, "/", ".", 1)
}

// Header is one entry of :attach.
type Header struct {
	Name     string // as written. Compare in lower case
	Template []Part
	// Bare is true when the template was written as a lone slot keyword and
	// not as a vector. The canonical form keeps the difference.
	Bare bool
}

// Part is one piece of a template: a slot's name, or literal text.
type Part struct {
	Slot string
	Text string
}

// IsSlot reports whether the part is a slot.
func (p Part) IsSlot() bool { return p.Slot != "" }

// Rule is one entry of :allow.
type Rule struct {
	Method   string // as on the request line, such as "POST"
	Pattern  string // as written
	segments []string
}

// Task is one entry of :tasks.
type Task struct {
	Name   string
	Line   int
	Grants []string // grant names, in the order written
	// Env and Egress are in the order written. Each is nil when the file
	// leaves the key out and empty when the file gives it with nothing in
	// it, because the canonical form keeps that difference.
	Env    []Env
	Egress []string // host names
}

// Lists reports whether the task lists the grant.
func (t *Task) Lists(grant string) bool {
	for _, g := range t.Grants {
		if g == grant {
			return true
		}
	}
	return false
}

// Env is one entry of a task's :env.
type Env struct {
	Name   string
	Grant  string
	Suffix string
	// Paired is true when the value was written as a vector of a grant and a
	// suffix. The canonical form keeps the difference.
	Paired bool
}

// Read parses and validates a whole file. The grammar is checked over the
// whole file before the schema, so a file that breaks both is refused for
// the grammar. The error is an *edn.Error.
func Read(data []byte) (*File, error) {
	top, err := edn.Read(data)
	if err != nil {
		return nil, err
	}
	return check(top)
}

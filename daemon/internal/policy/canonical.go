package policy

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"unicode/utf16"
)

// Canonical returns the file's canonical form: the JSON of doc/protocol.md
// section 1.3, serialised as RFC 8785 describes. It mirrors the file as
// written, except that the three vectors whose order has no meaning are
// sorted: a task's :grants, a task's :egress, and every :allow. A file with
// no :tasks has none in its canonical form either.
func (f *File) Canonical() []byte {
	grants := object{}
	for _, g := range f.Grants {
		o := object{"provider": g.Provider}
		if g.Provider == HTTP {
			o["host"] = g.Host
			attach := object{}
			for _, h := range g.Attach {
				attach[h.Name] = canonicalTemplate(h)
			}
			o["attach"] = attach
		}
		if g.Bound != "" {
			o["bound"] = g.Bound
		}
		if g.HasAllow {
			o["allow"] = canonicalAllow(g.Allow)
		}
		grants[g.Name] = o
	}

	top := object{"app": f.App, "grants": grants}
	if f.Implicit {
		// The one task of a file with no :tasks isn't written, because the
		// file doesn't write it. Its :env is, where the file put it.
		if env := f.Tasks[0].Env; env != nil {
			top["env"] = canonicalEnv(env)
		}
	} else {
		tasks := object{}
		for _, t := range f.Tasks {
			o := object{"grants": sortedStrings(t.Grants)}
			if t.Env != nil {
				o["env"] = canonicalEnv(t.Env)
			}
			if t.Egress != nil {
				o["egress"] = sortedStrings(t.Egress)
			}
			tasks[t.Name] = o
		}
		top["tasks"] = tasks
		if f.DefaultTask != "" {
			top["default-task"] = f.DefaultTask
		}
	}
	var b bytes.Buffer
	writeJCS(&b, top)
	return b.Bytes()
}

// Hash returns the hash an approval is recorded against: "g1:" and the
// unpadded base64url SHA-256 of the canonical form.
func (f *File) Hash() string {
	sum := sha256.Sum256(f.Canonical())
	return "g1:" + base64.RawURLEncoding.EncodeToString(sum[:])
}

type object = map[string]any

func canonicalEnv(entries []Env) object {
	env := object{}
	for _, e := range entries {
		if e.Paired {
			env[e.Name] = []any{e.Grant, e.Suffix}
		} else {
			env[e.Name] = e.Grant
		}
	}
	return env
}

// canonicalTemplate writes a header's template as the canonical form does. A
// slot becomes {"slot": name}, so it can't be confused with literal text. A
// sealed record stores the same shape.
func canonicalTemplate(h Header) any {
	part := func(p Part) any {
		if p.IsSlot() {
			return object{"slot": p.Slot}
		}
		return p.Text
	}
	if h.Bare {
		return part(h.Template[0])
	}
	parts := make([]any, len(h.Template))
	for i, p := range h.Template {
		parts[i] = part(p)
	}
	return parts
}

// Slots returns the names of the grant's slots: each one is a secret the
// grant needs sealed. An :http grant's are in the order they first appear
// in :attach. A :value grant has one.
func (g *Grant) Slots() []string {
	if g.Provider == Value {
		return []string{ValueSlot}
	}
	var slots []string
	for _, h := range g.Attach {
		for _, p := range h.Template {
			if p.IsSlot() && !slices.Contains(slots, p.Slot) {
				slots = append(slots, p.Slot)
			}
		}
	}
	return slots
}

// Uses returns every header the slot appears in, with its template, as the
// canonical form writes them: [["PLAID-SECRET",{"slot":"secret"}]]. The
// headers are in the order of their names' bytes. A sealed record keeps
// this, and a value is used only while the file still says the same.
func (g *Grant) Uses(slot string) []byte {
	uses := []any{}
	for _, h := range g.Attach {
		if slices.ContainsFunc(h.Template, func(p Part) bool { return p.Slot == slot }) {
			uses = append(uses, []any{h.Name, canonicalTemplate(h)})
		}
	}
	slices.SortFunc(uses, func(a, b any) int {
		return cmp.Compare(a.([]any)[0].(string), b.([]any)[0].(string))
	})
	var b bytes.Buffer
	writeJCS(&b, uses)
	return b.Bytes()
}

// canonicalAllow sorts rules by method and then by pattern, comparing bytes.
func canonicalAllow(rules []Rule) []any {
	sorted := slices.Clone(rules)
	slices.SortFunc(sorted, func(a, b Rule) int {
		return cmp.Or(cmp.Compare(a.Method, b.Method), cmp.Compare(a.Pattern, b.Pattern))
	})
	out := make([]any, len(sorted))
	for i, r := range sorted {
		out[i] = []any{strings.ToLower(r.Method), r.Pattern}
	}
	return out
}

func sortedStrings(in []string) []any {
	sorted := slices.Clone(in)
	slices.Sort(sorted)
	out := make([]any, len(sorted))
	for i, s := range sorted {
		out[i] = s
	}
	return out
}

// writeJCS serialises a tree of objects, arrays, and strings as RFC 8785
// does. The canonical form has no numbers, booleans, or nulls, so the hard
// part of that RFC, number formatting, never comes up.
func writeJCS(b *bytes.Buffer, v any) {
	switch v := v.(type) {
	case string:
		writeJCSString(b, v)
	case []any:
		b.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				b.WriteByte(',')
			}
			writeJCS(b, item)
		}
		b.WriteByte(']')
	case object:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		// RFC 8785 orders keys by their UTF-16 code units.
		slices.SortFunc(keys, func(x, y string) int {
			return slices.Compare(utf16.Encode([]rune(x)), utf16.Encode([]rune(y)))
		})
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			writeJCSString(b, k)
			b.WriteByte(':')
			writeJCS(b, v[k])
		}
		b.WriteByte('}')
	default:
		panic(fmt.Sprintf("policy: the canonical form can't hold a %T", v))
	}
}

func writeJCSString(b *bytes.Buffer, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

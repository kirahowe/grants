// Package edn reads the strict subset of EDN that grants.edn is written in.
//
// doc/protocol.md section 1.1 is the specification. A general EDN reader
// changes what a file means before any check on its data can run, and two
// readers don't change it the same way. This one accepts a single map of
// maps, vectors, strings, and keywords, and refuses everything else with a
// reason code and a line number.
package edn

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Limits from the specification.
const (
	MaxSize  = 256 << 10 // bytes
	MaxDepth = 16        // nested maps and vectors, counting the top-level map as 1
)

// Reason codes for a file the grammar refuses.
const (
	BadEncoding   = "bad_encoding"
	TooLarge      = "too_large"
	TooDeep       = "too_deep"
	BadWhitespace = "bad_whitespace"
	TrailingForm  = "trailing_form"
	UnknownForm   = "unknown_form"
	BadEscape     = "bad_escape"
	BadKeyword    = "bad_keyword"
	DuplicateKey  = "duplicate_key"
	WrongType     = "wrong_type"
)

// Kind says which of the four forms a Value is.
type Kind uint8

const (
	Map Kind = iota + 1
	Vector
	String
	Keyword
)

func (k Kind) String() string {
	switch k {
	case Map:
		return "a map"
	case Vector:
		return "a vector"
	case String:
		return "a string"
	case Keyword:
		return "a keyword"
	}
	return "nothing"
}

// Value is one form from the file.
type Value struct {
	Kind Kind
	Line int // the line the form starts on, counting from 1

	// Text holds a string's decoded contents, or a keyword's name without
	// its colon, such as "llm/claude".
	Text string

	Items   []Value // a vector's elements
	Entries []Entry // a map's entries, in the order written
}

// Entry is one key and value of a map. A key is a string or a keyword.
type Entry struct {
	Key, Val Value
}

// Error says why a file was refused and where.
type Error struct {
	Reason string // one of the reason codes
	Line   int
	Detail string // for a person
}

func (e *Error) Error() string {
	return fmt.Sprintf("line %d: %s", e.Line, e.Detail)
}

// Errorf builds an Error. The schema check in package policy uses it too, so
// every refusal of a file has the same shape.
func Errorf(reason string, line int, format string, args ...any) *Error {
	return &Error{Reason: reason, Line: line, Detail: fmt.Sprintf(format, args...)}
}

// Read parses a whole file. It returns the top-level map, or an *Error.
func Read(data []byte) (Value, error) {
	if len(data) > MaxSize {
		return Value{}, Errorf(TooLarge, 1, "the file is %d bytes, and the limit is %d", len(data), MaxSize)
	}
	if err := checkBytes(data); err != nil {
		return Value{}, err
	}
	p := &parser{src: data, line: 1}
	p.skip()
	if p.eof() {
		return Value{}, Errorf(WrongType, p.line, "the file is empty, and it has to hold one map")
	}
	v, err := p.value(1)
	if err != nil {
		return Value{}, err
	}
	if v.Kind != Map {
		return Value{}, Errorf(WrongType, v.Line, "the file has to be one map, and it starts with %s", v.Kind)
	}
	p.skip()
	if !p.eof() {
		return Value{}, Errorf(TrailingForm, p.line, "something follows the map, and the file has to be exactly one map")
	}
	return v, nil
}

// checkBytes applies the rules that hold for every byte of the file, inside
// strings and comments too: valid UTF-8, no byte-order mark, and no control
// character other than a tab, a line feed, or a carriage return directly
// before a line feed.
func checkBytes(data []byte) error {
	if len(data) >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF {
		return Errorf(BadEncoding, 1, "the file starts with a byte-order mark")
	}
	line := 1
	for i := 0; i < len(data); {
		c := data[i]
		if c < utf8.RuneSelf {
			switch {
			case c == '\n':
				line++
			case c == '\t':
			case c == '\r':
				if i+1 >= len(data) || data[i+1] != '\n' {
					return Errorf(BadEncoding, line, "a carriage return that isn't followed by a line feed")
				}
			case c < 0x20 || c == 0x7F:
				return Errorf(BadEncoding, line, "a control character (U+%04X)", c)
			}
			i++
			continue
		}
		r, size := utf8.DecodeRune(data[i:])
		if r == utf8.RuneError && size == 1 {
			return Errorf(BadEncoding, line, "bytes that aren't UTF-8")
		}
		if r <= 0x9F {
			return Errorf(BadEncoding, line, "a control character (U+%04X)", r)
		}
		i += size
	}
	return nil
}

type parser struct {
	src  []byte
	pos  int
	line int
}

func (p *parser) eof() bool { return p.pos >= len(p.src) }

// skip moves past whitespace and comments.
func (p *parser) skip() {
	for !p.eof() {
		switch p.src[p.pos] {
		case '\n':
			p.line++
			p.pos++
		case ' ', '\t', '\r', ',':
			p.pos++
		case ';':
			for !p.eof() && p.src[p.pos] != '\n' {
				p.pos++
			}
		default:
			return
		}
	}
}

// value reads one form. The caller has skipped whitespace and checked that
// input remains. depth is the nesting level this form would have if it is a
// map or a vector.
func (p *parser) value(depth int) (Value, error) {
	switch p.src[p.pos] {
	case '{':
		return p.readMap(depth)
	case '[':
		return p.readVector(depth)
	case '"':
		return p.readString()
	case ':':
		return p.readKeyword()
	}
	return Value{}, p.unknown()
}

func (p *parser) readMap(depth int) (Value, error) {
	v := Value{Kind: Map, Line: p.line}
	if depth > MaxDepth {
		return v, Errorf(TooDeep, p.line, "maps and vectors are nested more than %d deep", MaxDepth)
	}
	p.pos++
	seen := map[keyID]bool{}
	for {
		p.skip()
		if p.eof() {
			return v, Errorf(UnknownForm, v.Line, "the map that opens here is never closed")
		}
		if p.src[p.pos] == '}' {
			p.pos++
			return v, nil
		}
		key, err := p.value(depth + 1)
		if err != nil {
			return v, err
		}
		if key.Kind != String && key.Kind != Keyword {
			return v, Errorf(WrongType, key.Line, "a map key has to be a keyword or a string, and this one is %s", key.Kind)
		}
		id := keyID{key.Kind, key.Text}
		if seen[id] {
			return v, Errorf(DuplicateKey, key.Line, "the key %s appears twice in one map", key)
		}
		seen[id] = true
		p.skip()
		if p.eof() {
			return v, Errorf(UnknownForm, v.Line, "the map that opens here is never closed")
		}
		if p.src[p.pos] == '}' {
			return v, Errorf(UnknownForm, key.Line, "the key %s has no value", key)
		}
		val, err := p.value(depth + 1)
		if err != nil {
			return v, err
		}
		v.Entries = append(v.Entries, Entry{key, val})
	}
}

// keyID identifies a map key: its kind and its text.
type keyID struct {
	kind Kind
	text string
}

func (p *parser) readVector(depth int) (Value, error) {
	v := Value{Kind: Vector, Line: p.line}
	if depth > MaxDepth {
		return v, Errorf(TooDeep, p.line, "maps and vectors are nested more than %d deep", MaxDepth)
	}
	p.pos++
	for {
		p.skip()
		if p.eof() {
			return v, Errorf(UnknownForm, v.Line, "the vector that opens here is never closed")
		}
		if p.src[p.pos] == ']' {
			p.pos++
			return v, nil
		}
		item, err := p.value(depth + 1)
		if err != nil {
			return v, err
		}
		v.Items = append(v.Items, item)
	}
}

func (p *parser) readString() (Value, error) {
	v := Value{Kind: String, Line: p.line}
	p.pos++
	var b strings.Builder
	for {
		if p.eof() {
			return v, Errorf(UnknownForm, v.Line, "the string that opens here is never closed")
		}
		c := p.src[p.pos]
		switch c {
		case '"':
			p.pos++
			v.Text = b.String()
			return v, nil
		case '\n', '\r':
			return v, Errorf(BadEscape, v.Line, `a string has to close on the line it opens on. Write \n for a line break`)
		case '\t':
			return v, Errorf(BadEscape, v.Line, `a raw tab inside a string. Write \t`)
		case '\\':
			r, err := p.readEscape(v.Line)
			if err != nil {
				return v, err
			}
			b.WriteRune(r)
		default:
			b.WriteByte(c)
			p.pos++
		}
	}
}

// readEscape reads one escape, starting at its backslash.
func (p *parser) readEscape(line int) (rune, error) {
	p.pos++
	if p.eof() {
		return 0, Errorf(UnknownForm, line, "the string that opens here is never closed")
	}
	c := p.src[p.pos]
	p.pos++
	switch c {
	case '"':
		return '"', nil
	case '\\':
		return '\\', nil
	case 'n':
		return '\n', nil
	case 't':
		return '\t', nil
	case 'r':
		return '\r', nil
	case 'u':
		hi, ok := p.hex4()
		if !ok {
			return 0, Errorf(BadEscape, line, `\u has to be followed by four hex digits`)
		}
		switch {
		case hi >= 0xDC00 && hi <= 0xDFFF:
			return 0, Errorf(BadEscape, line, `\u%04X is half of a surrogate pair with no other half`, hi)
		case hi >= 0xD800 && hi <= 0xDBFF:
			if p.pos+1 < len(p.src) && p.src[p.pos] == '\\' && p.src[p.pos+1] == 'u' {
				p.pos += 2
				if lo, ok := p.hex4(); ok && lo >= 0xDC00 && lo <= 0xDFFF {
					return 0x10000 + (hi-0xD800)<<10 + (lo - 0xDC00), nil
				}
			}
			return 0, Errorf(BadEscape, line, `\u%04X is half of a surrogate pair with no other half`, hi)
		}
		return hi, nil
	}
	return 0, Errorf(BadEscape, line, `the escape \%s isn't one of \" \\ \n \t \r \uXXXX`, printable(c))
}

func (p *parser) hex4() (rune, bool) {
	if p.pos+4 > len(p.src) {
		return 0, false
	}
	var r rune
	for _, c := range p.src[p.pos : p.pos+4] {
		switch {
		case c >= '0' && c <= '9':
			r = r<<4 | rune(c-'0')
		case c >= 'a' && c <= 'f':
			r = r<<4 | rune(c-'a'+10)
		case c >= 'A' && c <= 'F':
			r = r<<4 | rune(c-'A'+10)
		default:
			return 0, false
		}
	}
	p.pos += 4
	return r, true
}

func (p *parser) readKeyword() (Value, error) {
	v := Value{Kind: Keyword, Line: p.line}
	tok, err := p.token()
	if err != nil {
		return v, err
	}
	name := tok[1:]
	ns, local, slash := strings.Cut(name, "/")
	if !ValidName(ns) || (slash && !ValidName(local)) {
		return v, Errorf(BadKeyword, v.Line, "%s isn't a keyword this file can use. Each part starts with a lower-case letter and holds only lower-case letters, digits, and hyphens", tok)
	}
	v.Text = name
	return v, nil
}

// ValidName reports whether s matches [a-z][a-z0-9-]{0,62}, the form of each
// part of a keyword and of an application's name.
func ValidName(s string) bool {
	if len(s) == 0 || len(s) > 63 || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// token reads the characters up to the next delimiter. It refuses a
// character that would display as a space or as nothing, so that a
// no-break space after a keyword is reported as what it is.
func (p *parser) token() (string, error) {
	start := p.pos
	for !p.eof() && !delimiter(p.src[p.pos]) {
		if p.src[p.pos] < utf8.RuneSelf {
			p.pos++
			continue
		}
		r, size := utf8.DecodeRune(p.src[p.pos:])
		if looksBlank(r) {
			return "", Errorf(BadWhitespace, p.line, "a character that looks like whitespace and isn't (U+%04X). Only spaces, tabs, line breaks, and commas separate things", r)
		}
		p.pos += size
	}
	return string(p.src[start:p.pos]), nil
}

func delimiter(c byte) bool {
	switch c {
	case ' ', '\t', '\r', '\n', ',', ';', '"', '{', '}', '[', ']', '(', ')':
		return true
	}
	return false
}

func looksBlank(r rune) bool {
	return unicode.IsSpace(r) || unicode.Is(unicode.Cf, r)
}

// unknown builds the error for a form outside the subset. The reader is
// sitting on its first character.
func (p *parser) unknown() error {
	line := p.line
	c := p.src[p.pos]
	switch c {
	case '}', ']', ')':
		return Errorf(UnknownForm, line, "a %c with nothing open for it to close", c)
	case '(':
		return Errorf(UnknownForm, line, "a list. Only maps, vectors, strings, and keywords are allowed")
	}
	tok, err := p.token()
	if err != nil {
		return err
	}
	what := "the symbol " + clip(tok)
	switch {
	case tok == "true" || tok == "false":
		what = "the boolean " + tok
	case tok == "nil":
		what = "nil"
	case c >= '0' && c <= '9', (c == '-' || c == '+') && len(tok) > 1 && tok[1] >= '0' && tok[1] <= '9':
		what = "the number " + clip(tok)
	case tok == "#":
		what = "a set"
	case strings.HasPrefix(tok, "#_"):
		what = "a form discarded with #_"
	case strings.HasPrefix(tok, "#:"):
		what = "a namespaced map"
	case c == '#':
		what = "the tag " + clip(tok)
	case c == '^':
		what = "metadata"
	case c == '\\':
		what = "the character " + clip(tok)
	}
	return Errorf(UnknownForm, line, "%s. Only maps, vectors, strings, and keywords are allowed", what)
}

// String shows a string or a keyword as it would be written, for messages.
func (v Value) String() string {
	switch v.Kind {
	case Keyword:
		return ":" + v.Text
	case String:
		return fmt.Sprintf("%q", v.Text)
	}
	return v.Kind.String()
}

func clip(s string) string {
	const max = 40
	if len(s) > max {
		s = s[:max] + "..."
	}
	return strings.ToValidUTF8(s, "?")
}

func printable(c byte) string {
	if c >= 0x21 && c <= 0x7E {
		return string(c)
	}
	return fmt.Sprintf("(byte 0x%02X)", c)
}

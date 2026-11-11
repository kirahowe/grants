package policy

import (
	"strings"
	"unicode/utf8"
)

// SplitPath checks a path against the grammar in doc/protocol.md section 3.4
// and returns its segments exactly as written. The gateway uses it on the
// raw request target, and the schema check uses it on :allow patterns and
// :env suffixes, so the two can't disagree about what a path is.
//
//	path    = 1*( "/" segment )
//	segment = 1*pchar
//
// Nothing is normalized. A path that could be read two ways is refused: an
// empty segment, a dot segment in any encoding, an encoded slash or
// backslash, an encoded percent sign, and anything that doesn't decode to
// UTF-8 without control characters.
func SplitPath(path string) ([]string, bool) {
	if len(path) < 2 || path[0] != '/' {
		return nil, false
	}
	segments := strings.Split(path[1:], "/")
	for _, s := range segments {
		if !validSegment(s) {
			return nil, false
		}
	}
	return segments, true
}

func validSegment(s string) bool {
	if s == "" {
		return false
	}
	decoded := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '%' {
			if !pchar(c) {
				return false
			}
			decoded = append(decoded, c)
			continue
		}
		if i+2 >= len(s) {
			return false
		}
		hi, ok1 := unhex(s[i+1])
		lo, ok2 := unhex(s[i+2])
		if !ok1 || !ok2 {
			return false
		}
		b := hi<<4 | lo
		switch b {
		case '/', '\\', '%', ';', '?', '#':
			return false
		}
		decoded = append(decoded, b)
		i += 2
	}
	if string(decoded) == "." || string(decoded) == ".." {
		return false
	}
	return utf8.Valid(decoded) && !hasControl(string(decoded))
}

// pchar reports whether c may appear unencoded in a segment.
func pchar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("-._~!$&'()*+,=:@", c) >= 0
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// hasControl reports whether s holds a control character: U+0000 to U+001F,
// or U+007F to U+009F.
func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || (r >= 0x7F && r <= 0x9F) {
			return true
		}
	}
	return false
}

// splitPattern checks an :allow pattern. It is a path in which a segment may
// also be a lone *, which stands for exactly one segment. A * mixed with
// other characters is refused, because it would read as a wildcard and
// match as a literal.
func splitPattern(pattern string) ([]string, bool) {
	segments, ok := SplitPath(pattern)
	if !ok {
		return nil, false
	}
	for _, s := range segments {
		if s != "*" && strings.Contains(s, "*") {
			return nil, false
		}
	}
	return segments, true
}

// Matches reports whether the rule allows a request. method is the method as
// it appeared on the request line, and segments are the upstream path's
// segments from SplitPath. A literal segment matches only the same bytes.
func (r Rule) Matches(method string, segments []string) bool {
	if method != r.Method || len(segments) != len(r.segments) {
		return false
	}
	for i, want := range r.segments {
		if want != "*" && want != segments[i] {
			return false
		}
	}
	return true
}

// MustRule builds a rule from a wire method and a pattern, and panics if
// either is malformed. It is for the lists built into the daemon.
func MustRule(method, pattern string) Rule {
	segments, ok := splitPattern(pattern)
	valid := false
	for _, m := range methods {
		valid = valid || m == method
	}
	if !ok || !valid {
		panic("policy: bad built-in rule " + method + " " + pattern)
	}
	return Rule{Method: method, Pattern: pattern, segments: segments}
}

package edn

import (
	"errors"
	"strings"
	"testing"
)

func TestReadAccepts(t *testing.T) {
	v, err := Read([]byte("; a comment\r\n{:app \"a\",\n :grants {:llm/claude {:allow [[:post \"/v1/messages\"]]}}\n \"x\" \"q\\\"\\\\\\n\\t\\r\\u00e9\\uD83D\\uDE00\"} ; trailing\n"))
	if err != nil {
		t.Fatal(err)
	}
	if v.Kind != Map || v.Line != 2 || len(v.Entries) != 3 {
		t.Fatalf("got %+v", v)
	}
	app := v.Entries[0]
	if app.Key.Kind != Keyword || app.Key.Text != "app" || app.Val.Kind != String || app.Val.Text != "a" {
		t.Errorf("first entry: %+v", app)
	}
	grant := v.Entries[1].Val.Entries[0]
	if grant.Key.Text != "llm/claude" || grant.Key.Line != 3 {
		t.Errorf("grant key: %+v", grant.Key)
	}
	rule := grant.Val.Entries[0].Val.Items[0]
	if rule.Kind != Vector || rule.Items[0].Text != "post" || rule.Items[1].Text != "/v1/messages" {
		t.Errorf("rule: %+v", rule)
	}
	if got, want := v.Entries[2].Val.Text, "q\"\\\n\t\ré😀"; got != want {
		t.Errorf("escapes: got %q, want %q", got, want)
	}
}

func TestReadRefuses(t *testing.T) {
	deep := func(n int) string {
		return strings.Repeat("{:a ", n-1) + "{}" + strings.Repeat("}", n-1)
	}
	deepVectors := func(n int) string {
		return "{:a " + strings.Repeat("[", n-1) + strings.Repeat("]", n-1) + "}"
	}
	cases := []struct {
		name   string
		in     string
		reason string // empty when the file is accepted
		line   int
	}{
		{"empty file", "", WrongType, 1},
		{"only a comment", "; nothing\n", WrongType, 2},
		{"top-level vector", "[]", WrongType, 1},
		{"top-level string", `"a"`, WrongType, 1},
		{"unclosed map", "{:a \"b\"\n", UnknownForm, 1},
		{"unclosed vector", "{:a [\n\n", UnknownForm, 1},
		{"unclosed string at the end", `{:a "b`, UnknownForm, 1},
		{"string across lines", "{:a \"b\nc\"}", BadEscape, 1},
		{"raw tab in a string", "{:a \"b\tc\"}", BadEscape, 1},
		{"key with no value", "{:a}", UnknownForm, 1},
		{"stray closing bracket", "{:a ]}", UnknownForm, 1},
		{"closing bracket for a map", "{:a :b]", UnknownForm, 1},
		{"vector as a key", "{[:a] :b}", WrongType, 1},
		{"map as a key", "{{} :b}", WrongType, 1},
		{"same string key twice", `{"a" :x "a" :y}`, DuplicateKey, 1},
		{"a string and a keyword with the same text", `{"a" :x :a :y}`, "", 0},
		{"duplicate on a later line", "{:a :x\n :b :y\n :a :z}", DuplicateKey, 3},
		{"false", "{:a false}", UnknownForm, 1},
		{"negative number", "{:a -1}", UnknownForm, 1},
		{"ratio", "{:a 1/2}", UnknownForm, 1},
		{"quote", "{:a 'b}", UnknownForm, 1},
		{"deref", "{:a @b}", UnknownForm, 1},
		{"bare colon", "{: :b}", BadKeyword, 1},
		{"two leading colons", "{::a :b}", BadKeyword, 1},
		{"empty name after the slash", "{:a/ :b}", BadKeyword, 1},
		{"empty namespace", "{:/a :b}", BadKeyword, 1},
		{"two slashes", "{:a/b/c :d}", BadKeyword, 1},
		{"underscore", "{:a_b :c}", BadKeyword, 1},
		{"part of 63 characters", "{:" + strings.Repeat("a", 63) + " :b}", "", 0},
		{"part of 64 characters", "{:" + strings.Repeat("a", 64) + " :b}", BadKeyword, 1},
		{"non-ASCII letter in a keyword", "{:café :b}", BadKeyword, 1},
		{"zero-width space after a keyword", "{:a\u200b :b}", BadWhitespace, 1},
		{"no-break space between forms", "{:a :b\n\u00a0:c :d}", BadWhitespace, 2},
		{"byte-order mark in the middle", "{:a\ufeff :b}", BadWhitespace, 1},
		{"form feed", "{:a\f:b}", BadEncoding, 1},
		{"NUL", "{:a \"b\x00\"}", BadEncoding, 1},
		{"DEL in a comment", "{:a :b} ; \x7f", BadEncoding, 1},
		{"C1 control", "{:a \"\u0085\"}", BadEncoding, 1},
		{"invalid UTF-8 in a comment", "{:a :b}\n; \xff", BadEncoding, 2},
		{"carriage return at the end", "{:a :b}\r", BadEncoding, 1},
		{"CRLF line endings", "{:a :b\r\n :c :d}\r\n", "", 0},
		{"non-ASCII text in a string and a comment", "{:a \"é中\"} ; é中", "", 0},
		{"\\u with three digits", `{:a "\u12"}`, BadEscape, 1},
		{"\\u with a bad digit", `{:a "\u12g4"}`, BadEscape, 1},
		{"low surrogate first", `{:a "\uDC00"}`, BadEscape, 1},
		{"high surrogate then text", `{:a "\uD83Dx"}`, BadEscape, 1},
		{"high surrogate twice", `{:a "\uD83D\uD83D"}`, BadEscape, 1},
		{"\\b", `{:a "\b"}`, BadEscape, 1},
		{"\\/", `{:a "\/"}`, BadEscape, 1},
		{"backslash at the end", `{:a "\`, UnknownForm, 1},
		{"16 maps deep", deep(16), "", 0},
		{"17 maps deep", deep(17), TooDeep, 1},
		{"a map and 15 vectors deep", deepVectors(16), "", 0},
		{"a map and 16 vectors deep", deepVectors(17), TooDeep, 1},
		{"exactly the size limit", "{}" + strings.Repeat(" ", MaxSize-2), "", 0},
		{"one byte over the size limit", "{}" + strings.Repeat(" ", MaxSize-1), TooLarge, 1},
		{"second map", "{}\n{}", TrailingForm, 2},
		{"trailing keyword", "{} :a", TrailingForm, 1},
		{"trailing closer", "{}}", TrailingForm, 1},
		{"commas are whitespace", "{,:a,,:b,}", "", 0},
		{"forms with no space between", `{:a"b":c[:d"e"]}`, "", 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Read([]byte(c.in))
			if c.reason == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			var e *Error
			if !errors.As(err, &e) {
				t.Fatalf("accepted, want %s", c.reason)
			}
			if e.Reason != c.reason || e.Line != c.line {
				t.Errorf("got %s on line %d (%s), want %s on line %d", e.Reason, e.Line, e.Detail, c.reason, c.line)
			}
		})
	}
}

// FuzzRead checks that no input makes the reader panic, and that every
// refusal has a reason and a line inside the file.
func FuzzRead(f *testing.F) {
	for _, seed := range []string{
		`{:app "a" :grants {} :tasks {}}`,
		`{:a [[:post "/v1/*"] "é\n"] "k" {:b/c :d}} ; x`,
		"{:a :b}", `{:a "\uD800"}`, `{:a #{}}`, "{:a :b}\r", "\xef\xbb\xbf{}",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		v, err := Read(data)
		if err == nil {
			if v.Kind != Map {
				t.Fatalf("accepted something that isn't a map: %v", v.Kind)
			}
			return
		}
		var e *Error
		if !errors.As(err, &e) {
			t.Fatalf("error of type %T", err)
		}
		lines := strings.Count(string(data), "\n") + 1
		if e.Reason == "" || e.Line < 1 || e.Line > lines {
			t.Fatalf("refusal %+v for a file of %d lines", e, lines)
		}
	})
}

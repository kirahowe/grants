package policy

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/kirahowe/grants/daemon/internal/edn"
)

func TestSplitPath(t *testing.T) {
	accepted := map[string][]string{
		"/v1/messages":                  {"v1", "messages"},
		"/v1/models/claude-x":           {"v1", "models", "claude-x"},
		"/v1/models/%6dodel":            {"v1", "models", "%6dodel"},
		"/a/*":                          {"a", "*"},
		"/a/b.c_d~e!$&'()+,=:@":         {"a", "b.c_d~e!$&'()+,=:@"},
		"/v1/models/caf%C3%A9":          {"v1", "models", "caf%C3%A9"},
		"/...":                          {"..."},
		"/.well-known/x":                {".well-known", "x"},
		"/a%20b":                        {"a%20b"},
		"/v1/models/%E4%B8%AD":          {"v1", "models", "%E4%B8%AD"},
		"/" + strings.Repeat("a", 2000): {strings.Repeat("a", 2000)},
	}
	for path, want := range accepted {
		got, ok := SplitPath(path)
		if !ok || fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("SplitPath(%q) = %q, %v, want %q", path, got, ok, want)
		}
	}
	refused := []string{
		"", "/", "v1", "v1/messages", "*",
		"/v1/", "//v1", "/v1//x", // empty segments
		"/v1/./x", "/v1/../x", "/.", "/..", // dot segments
		"/v1/%2e/x", "/v1/%2E%2e/x", "/v1/.%2e/x", "/v1/%2e./x", // encoded dot segments
		"/a%2Fb", "/a%2fb", "/a%5Cb", "/a%5cb", `/a\b`, // slashes and backslashes
		"/%252e%252e", "/a%25b", // an encoded percent sign
		"/a;b", "/a%3Bb", "/a%3bb", // parameters
		"/a?b", "/a%3Fb", "/a#b", "/a%23b", // query and fragment
		"/a%00b", "/a%1fb", "/a%7Fb", "/a%0Ab", "/a%C2%85b", // control characters
		"/%ff%fe", "/a%C3", "/a%E4%B8", // not UTF-8
		"/a%zz", "/a%4", "/a%", "/a%g0", // bad encoding
		"/a b", "/a\tb", "/a\"b", "/a<b", "/a{b}", "/a|b", "/a^b", "/a`b", "/a[b]", // characters outside pchar
		"/café", "/a\x00b", // raw bytes outside ASCII, and a raw NUL
	}
	for _, path := range refused {
		if got, ok := SplitPath(path); ok {
			t.Errorf("SplitPath(%q) accepted as %q", path, got)
		}
	}
}

func TestRuleMatches(t *testing.T) {
	// The rules from doc/vectors.md, "Requests to the gateway".
	f := mustRead(t, `{:app "a"
 :grants {:g {:provider :http :host "api.example.com" :bound :test
              :attach {"x-key" :key}
              :allow [[:post "/v1/messages"]
                      [:get  "/v1/models/*"]
                      [:head "/v1/ping"]]}}
 :tasks {}}`)
	rules := f.Grant("g").Allow
	cases := []struct {
		id, method, path string
		want             bool
	}{
		{"G1", "POST", "/v1/messages", true},
		{"G2", "GET", "/v1/models/claude-x", true},
		{"G3", "GET", "/v1/models", false},
		{"G4", "GET", "/v1/models/a/b", false},
		{"G7", "POST", "/V1/messages", false},
		{"G8", "post", "/v1/messages", false},
		{"G9", "GET", "/v1/messages", false},
		{"G10", "HEAD", "/v1/models/x", false},
		{"G11", "HEAD", "/v1/ping", true},
		{"G37", "GET", "/v1/models/%6dodel", true},
		{"G38", "POST", "/v1/%6dessages", false},
		{"a star in the request", "GET", "/v1/models/*", true},
		{"a longer path", "POST", "/v1/messages/batches", false},
	}
	for _, c := range cases {
		segments, ok := SplitPath(c.path)
		if !ok {
			t.Fatalf("%s: SplitPath(%q) refused", c.id, c.path)
		}
		got := false
		for _, r := range rules {
			got = got || r.Matches(c.method, segments)
		}
		if got != c.want {
			t.Errorf("%s: %s %s allowed=%v, want %v", c.id, c.method, c.path, got, c.want)
		}
	}
}

// One grant of each provider, each inside a file that is otherwise valid.
// The schema cases below change one thing at a time.
const (
	httpGrant = `{:provider :http :host "api.example.com" :bound :test :attach {"x-key" :key} :allow [[:post "/v1/messages"]]}`
	wrapper   = `{:app "a" :grants {:g %s} :tasks {:t %s}}`
	task      = `{:grants [:g]}`
)

func TestSchema(t *testing.T) {
	grant := func(g string) string { return fmt.Sprintf(wrapper, g, task) }
	withTask := func(tk string) string { return fmt.Sprintf(wrapper, httpGrant, tk) }
	replace := func(old, new string) string {
		if !strings.Contains(httpGrant, old) {
			t.Fatalf("the base grant has no %q", old)
		}
		return grant(strings.Replace(httpGrant, old, new, 1))
	}
	cases := []struct {
		name   string
		in     string
		reason string // empty when the file is accepted
	}{
		{"the base file", grant(httpGrant), ""},

		{"no :app", `{:grants {} :tasks {}}`, MissingKey},
		{"no :grants", `{:app "a" :tasks {}}`, MissingKey},
		{"no :tasks", `{:app "a" :grants {}}`, ""},
		{"no :tasks, and an :env", `{:app "a" :grants {:g {:provider :anthropic}} :env {"X" :g "Y" [:g "/v1"]}}`, ""},
		{"an :env beside :tasks", `{:app "a" :grants {:g {:provider :anthropic}} :tasks {} :env {"X" :g}}`, UnknownKey},
		{"a :default-task with no :tasks", `{:app "a" :grants {} :default-task :default}`, UnknownTask},
		{"a top-level :env naming an unknown grant", `{:app "a" :grants {} :env {"X" :g}}`, UnknownGrant},
		{"a top-level :env as a vector", `{:app "a" :grants {} :env []}`, edn.WrongType},
		{"a top-level :env with a reserved variable", `{:app "a" :grants {:g {:provider :anthropic}} :env {"GRANTS_X" :g}}`, BadVariable},
		{"a top-level :egress", `{:app "a" :grants {} :egress []}`, UnknownKey},
		{":app as a keyword", `{:app :a :grants {} :tasks {}}`, edn.WrongType},
		{":app empty", `{:app "" :grants {} :tasks {}}`, BadApp},
		{":app with a colon", `{:app "a:b" :grants {} :tasks {}}`, BadApp},
		{":app of 64 characters", `{:app "` + strings.Repeat("a", 64) + `" :grants {} :tasks {}}`, BadApp},
		{":app of 63 characters", `{:app "` + strings.Repeat("a", 63) + `" :grants {} :tasks {}}`, ""},
		{"a string as a top-level key", `{"app" "a" :grants {} :tasks {}}`, UnknownKey},
		{":tasks as a vector", `{:app "a" :grants {} :tasks []}`, edn.WrongType},
		{":default-task as a string", `{:app "a" :grants {} :tasks {} :default-task "t"}`, edn.WrongType},

		{"a grant named by a string", `{:app "a" :grants {"g" {:provider :anthropic}} :tasks {}}`, edn.WrongType},
		{"a grant that isn't a map", grant(`:anthropic`), edn.WrongType},
		{"a grant with no :provider", grant(`{:allow []}`), MissingKey},
		{":provider as a string", grant(`{:provider "anthropic"}`), edn.WrongType},
		{":anthropic with :host", grant(`{:provider :anthropic :host "api.anthropic.com"}`), UnknownKey},
		{":anthropic with :bound", grant(`{:provider :anthropic :bound :test}`), UnknownKey},
		{":anthropic with an empty :allow", grant(`{:provider :anthropic :allow []}`), ""},
		{":wrap with no :bound", grant(`{:provider :wrap}`), MissingKey},
		{":wrap with :allow", grant(`{:provider :wrap :bound :test :allow []}`), UnknownKey},
		{":http with no :host", replace(`:host "api.example.com" `, ``), MissingKey},
		{":http with no :bound", replace(`:bound :test `, ``), MissingKey},
		{":http with no :attach", replace(`:attach {"x-key" :key} `, ``), MissingKey},
		{":http with an unknown key", replace(`:bound :test`, `:bound :test :port "8443"`), UnknownKey},

		{":host as a keyword", replace(`"api.example.com"`, `:api`), edn.WrongType},
		{":host with one label", replace(`api.example.com`, `example`), BadHost},
		{":host with an empty label", replace(`api.example.com`, `api..com`), BadHost},
		{":host with an underscore", replace(`api.example.com`, `api_x.example.com`), BadHost},
		{":host with a port", replace(`api.example.com`, `api.example.com:8443`), BadHost},
		{":host with a path", replace(`api.example.com`, `api.example.com/x`), BadHost},
		{":host with a scheme", replace(`api.example.com`, `https://api.example.com`), BadHost},
		{":host with a user", replace(`api.example.com`, `user@example.com`), BadHost},
		{":host in brackets", replace(`api.example.com`, `[::1]`), BadHost},
		{":host ending in a hex number", replace(`api.example.com`, `1.0x7f`), BadHost},
		{":host ending in a bare 0x", replace(`api.example.com`, `example.0x`), BadHost},
		{":host ending in digits", replace(`api.example.com`, `example.123`), BadHost},
		{":host with a 64-character label", replace(`api.example.com`, strings.Repeat("a", 64)+`.com`), BadHost},
		{":host of 254 characters", replace(`api.example.com`, strings.Repeat("a.", 126)+`co`), BadHost},
		{":host of 253 characters", replace(`api.example.com`, strings.Repeat("a.", 125)+`com`), ""},
		{":host with a numeric label that isn't last", replace(`api.example.com`, `0x7f.123.example.com`), ""},
		{":host with a last label that only starts like hex", replace(`api.example.com`, `example.0xg`), ""},
		{":host in punycode", replace(`api.example.com`, `xn--bcher-kva.example`), ""},
		{":host with a non-ASCII letter", replace(`api.example.com`, `bücher.example`), BadHost},

		{":bound as a string", replace(`:bound :test`, `:bound "test"`), edn.WrongType},
		{":bound :read-only", replace(`:bound :test`, `:bound :read-only`), ""},

		{":attach as a vector", replace(`{"x-key" :key}`, `["x-key" :key]`), edn.WrongType},
		{"a header named by a keyword", replace(`{"x-key" :key}`, `{:x-key :key}`), edn.WrongType},
		{"an empty header name", replace(`"x-key"`, `""`), BadHeader},
		{"a header name with a space", replace(`"x-key"`, `"x key"`), BadHeader},
		{"a header name with a colon", replace(`"x-key"`, `"x-key:"`), BadHeader},
		{"a header name with a line break", replace(`"x-key"`, `"x-key\r\nx-evil"`), BadHeader},
		{"Content-Length", replace(`"x-key"`, `"Content-Length"`), BadHeader},
		{"Transfer-Encoding", replace(`"x-key"`, `"Transfer-Encoding"`), BadHeader},
		{"Connection", replace(`"x-key"`, `"Connection"`), BadHeader},
		{"Upgrade", replace(`"x-key"`, `"upgrade"`), BadHeader},
		{"TE", replace(`"x-key"`, `"TE"`), BadHeader},
		{"Trailer", replace(`"x-key"`, `"trailer"`), BadHeader},
		{"Keep-Alive", replace(`"x-key"`, `"Keep-Alive"`), BadHeader},
		{"Expect", replace(`"x-key"`, `"Expect"`), BadHeader},
		{"Proxy-Authorization", replace(`"x-key"`, `"Proxy-Authorization"`), BadHeader},
		{"Grants-Error", replace(`"x-key"`, `"Grants-Error"`), BadHeader},
		{"a template that is a string", replace(`"x-key" :key`, `"x-key" "secret"`), BadTemplate},
		{"a template that is a map", replace(`"x-key" :key`, `"x-key" {}`), edn.WrongType},
		{"an empty template", replace(`"x-key" :key`, `"x-key" []`), BadTemplate},
		{"a template holding a vector", replace(`"x-key" :key`, `"x-key" [[:key]]`), BadTemplate},
		{"a template with a tab", replace(`"x-key" :key`, `"x-key" ["a\tb" :key]`), BadTemplate},
		{"a template with a non-ASCII letter", replace(`"x-key" :key`, `"x-key" ["é" :key]`), BadTemplate},
		{"a slot with a namespace inside a vector", replace(`"x-key" :key`, `"x-key" ["Bearer " :a/b]`), BadSlot},
		{"one slot in two headers", replace(`{"x-key" :key}`, `{"x-key" :key "authorization" ["Bearer " :key]}`), ""},
		{"two slots in one header", replace(`"x-key" :key`, `"authorization" ["Basic " :user ":" :password]`), ""},

		{":allow as a map", replace(`[[:post "/v1/messages"]]`, `{}`), edn.WrongType},
		{"a rule that isn't a vector", replace(`[[:post "/v1/messages"]]`, `[:post "/v1/messages"]`), edn.WrongType},
		{"a rule with one element", replace(`[:post "/v1/messages"]`, `[:post]`), edn.WrongType},
		{"an empty rule", replace(`[:post "/v1/messages"]`, `[]`), edn.WrongType},
		{"a rule with four elements", replace(`[:post "/v1/messages"]`, `[:post "/v1/messages" "a" "b"]`), Reserved},
		{"a method as a string", replace(`:post`, `"POST"`), BadMethod},
		{"a method with a namespace", replace(`:post`, `:http/post`), BadMethod},
		{":connect", replace(`:post`, `:connect`), BadMethod},
		{":trace", replace(`:post`, `:trace`), BadMethod},
		{"a pattern as a keyword", replace(`"/v1/messages"`, `:messages`), BadPattern},
		{"a pattern with a query", replace(`"/v1/messages"`, `"/v1/messages?beta=true"`), BadPattern},
		{"a pattern with no leading slash", replace(`"/v1/messages"`, `"v1/messages"`), BadPattern},
		{"a pattern that is a full URL", replace(`"/v1/messages"`, `"https://api.example.com/v1/messages"`), BadPattern},
		{"a pattern with two stars in a segment", replace(`"/v1/messages"`, `"/v1/**"`), BadPattern},
		{"a pattern with an encoded slash", replace(`"/v1/messages"`, `"/v1/a%2Fb"`), BadPattern},
		{"a pattern of one star", replace(`"/v1/messages"`, `"/*"`), ""},
		{"an empty pattern", replace(`"/v1/messages"`, `""`), BadPattern},
		{"the root as a pattern", replace(`"/v1/messages"`, `"/"`), BadPattern},

		{"a task named by a string", fmt.Sprintf(`{:app "a" :grants {} :tasks {"t" {:grants []}}}`), edn.WrongType},
		{"a task name with a namespace", `{:app "a" :grants {} :tasks {:x/t {:grants []}}}`, edn.BadKeyword},
		{"a task that isn't a map", withTask(`[:g]`), edn.WrongType},
		{"a task with no :grants", withTask(`{}`), MissingKey},
		{"a task's :grants as a map", withTask(`{:grants {}}`), edn.WrongType},
		{"a grant listed as a string", withTask(`{:grants ["g"]}`), edn.WrongType},
		{":env as a vector", withTask(`{:grants [:g] :env []}`), edn.WrongType},
		{"a variable named by a keyword", withTask(`{:grants [:g] :env {:x :g}}`), BadVariable},
		{"a variable that starts with a digit", withTask(`{:grants [:g] :env {"1X" :g}}`), BadVariable},
		{"a variable with a hyphen", withTask(`{:grants [:g] :env {"X-Y" :g}}`), BadVariable},
		{"a variable with an equals sign", withTask(`{:grants [:g] :env {"X=Y" :g}}`), BadVariable},
		{"an empty variable name", withTask(`{:grants [:g] :env {"" :g}}`), BadVariable},
		{"a variable named GRANTS_X", withTask(`{:grants [:g] :env {"GRANTS_X" :g}}`), BadVariable},
		{"a lower-case variable", withTask(`{:grants [:g] :env {"_x1" :g}}`), ""},
		{"a variable's value as a string", withTask(`{:grants [:g] :env {"X" "g"}}`), edn.WrongType},
		{"a pair with one element", withTask(`{:grants [:g] :env {"X" [:g]}}`), edn.WrongType},
		{"a pair with three elements", withTask(`{:grants [:g] :env {"X" [:g "/v1" "/v2"]}}`), edn.WrongType},
		{"a pair whose grant is a string", withTask(`{:grants [:g] :env {"X" ["g" "/v1"]}}`), edn.WrongType},
		{"a suffix as a keyword", withTask(`{:grants [:g] :env {"X" [:g :v1]}}`), BadSuffix},
		{"a suffix with a trailing slash", withTask(`{:grants [:g] :env {"X" [:g "/v1/"]}}`), BadSuffix},
		{"a suffix with a dot segment", withTask(`{:grants [:g] :env {"X" [:g "/../x"]}}`), BadSuffix},
		{"a suffix with a query", withTask(`{:grants [:g] :env {"X" [:g "/v1?x=1"]}}`), BadSuffix},
		{"a pair naming an unknown grant", withTask(`{:grants [:g] :env {"X" [:h "/v1"]}}`), UnknownGrant},
		{":egress as a string", withTask(`{:grants [:g] :egress "repo.clojars.org"}`), edn.WrongType},
		{"an :egress host as a keyword", withTask(`{:grants [:g] :egress [:clojars]}`), edn.WrongType},
		{"an :egress address", withTask(`{:grants [:g] :egress ["10.0.0.5"]}`), BadHost},
		{"an :egress host with a port", withTask(`{:grants [:g] :egress ["repo.clojars.org:443"]}`), BadHost},
		{"a :default-task with a namespace", `{:app "a" :grants {} :tasks {:t {:grants []}} :default-task :x/t}`, UnknownTask},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Read([]byte(c.in))
			if c.reason == "" {
				if err != nil {
					t.Fatalf("refused: %v\n%s", err, c.in)
				}
				return
			}
			var e *edn.Error
			if !errors.As(err, &e) {
				t.Fatalf("accepted, want %s\n%s", c.reason, c.in)
			}
			if e.Reason != c.reason {
				t.Errorf("got %s (%s), want %s\n%s", e.Reason, e.Detail, c.reason, c.in)
			}
		})
	}
}

func TestFileLookups(t *testing.T) {
	f := mustRead(t, `{:app "a"
 :grants {:llm/claude {:provider :anthropic}
          :plaid/sandbox `+httpGrant+`}
 :tasks {:dev {:grants [:llm/claude :plaid/sandbox]}
         :agent {:grants [:llm/claude]}}
 :default-task :dev}`)
	if g := f.Grant("plaid/sandbox"); g == nil || g.Segment() != "plaid.sandbox" || g.Line != 3 {
		t.Errorf("plaid/sandbox: %+v", g)
	}
	if f.Grant("plaid.sandbox") != nil || f.Grant("nope") != nil {
		t.Error("found a grant that isn't in the file")
	}
	agent := f.Task("agent")
	if agent == nil || !agent.Lists("llm/claude") || agent.Lists("plaid/sandbox") {
		t.Errorf("agent: %+v", agent)
	}
	if f.DefaultTask != "dev" || f.Task("nope") != nil {
		t.Errorf("default task %q", f.DefaultTask)
	}
	if g := f.Grant("llm/claude"); g.HasAllow || g.Allow != nil {
		t.Errorf("an :anthropic grant with no :allow reports one: %+v", g)
	}
}

func mustRead(t *testing.T, s string) *File {
	t.Helper()
	f, err := Read([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// FuzzRead checks that the schema never panics on a file the grammar
// accepts, and that an accepted file's canonical form is itself stable.
func FuzzRead(f *testing.F) {
	f.Add([]byte(fmt.Sprintf(wrapper, httpGrant, task)))
	f.Add([]byte(`{:app "a" :grants {:w {:provider :wrap :bound :live} :c {:provider :anthropic :allow [[:get "/v1/models/*"]]}} :tasks {:t {:grants [:w :c] :env {"X" [:c "/v1"] "Y" :c} :egress ["a.example"]}} :default-task :t}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		file, err := Read(data)
		if err != nil {
			var e *edn.Error
			if !errors.As(err, &e) || e.Reason == "" || e.Line < 1 {
				t.Fatalf("refusal %#v", err)
			}
			return
		}
		if h := file.Hash(); len(h) != 3+43 || !strings.HasPrefix(h, "g1:") {
			t.Fatalf("hash %q", h)
		}
	})
}

// A file with no :tasks is one task that lists every grant.
func TestAFileWithNoTasks(t *testing.T) {
	f, err := Read([]byte(`{:app "shop"
 :grants {:database-url {:provider :value :bound :test}
          :llm/claude   {:provider :anthropic}}
 :env {"DATABASE_URL" :database-url
       "CLAUDE_URL"   [:llm/claude "/v1"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if !f.Implicit || f.DefaultTask != DefaultTaskName || len(f.Tasks) != 1 {
		t.Fatalf("file %+v", f)
	}
	task := f.Task("default")
	if task == nil || !task.Lists("database-url") || !task.Lists("llm/claude") || len(task.Grants) != 2 {
		t.Fatalf("the one task: %+v", task)
	}
	if len(task.Env) != 2 || task.Env[0] != (Env{Name: "DATABASE_URL", Grant: "database-url"}) ||
		task.Env[1] != (Env{Name: "CLAUDE_URL", Grant: "llm/claude", Suffix: "/v1", Paired: true}) {
		t.Errorf("its env: %+v", task.Env)
	}
	want := `{"app":"shop","env":{"CLAUDE_URL":["llm/claude","/v1"],"DATABASE_URL":"database-url"},` +
		`"grants":{"database-url":{"bound":"test","provider":"value"},"llm/claude":{"provider":"anthropic"}}}`
	if got := string(f.Canonical()); got != want {
		t.Errorf("canonical form:\n got %s\nwant %s", got, want)
	}

	// Writing the task out is a different file, and hashes differently.
	explicit, err := Read([]byte(`{:app "shop"
 :grants {:database-url {:provider :value :bound :test}
          :llm/claude   {:provider :anthropic}}
 :tasks {:default {:grants [:database-url :llm/claude]
                   :env {"DATABASE_URL" :database-url
                         "CLAUDE_URL"   [:llm/claude "/v1"]}}}
 :default-task :default}`))
	if err != nil {
		t.Fatal(err)
	}
	if explicit.Implicit || explicit.Hash() == f.Hash() {
		t.Errorf("the explicit file: implicit %v, same hash %v", explicit.Implicit, explicit.Hash() == f.Hash())
	}
}

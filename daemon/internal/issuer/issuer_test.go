package issuer

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kirahowe/grants/daemon/internal/gateway"
	"github.com/kirahowe/grants/daemon/internal/providers/anthropic"
	"github.com/kirahowe/grants/daemon/internal/store"
)

const (
	tokenA = "gt1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	tokenB = "gt1bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

const sampleFile = `{:app "finance-aggregator"
 :grants {:llm/claude    {:provider :anthropic}
          :plaid/sandbox {:provider :http :host "sandbox.plaid.com" :bound :test
                          :attach {"PLAID-SECRET" :secret}
                          :allow [[:post "/transactions/sync"]]}
          :plaid/live    {:provider :http :host "production.plaid.com" :bound :live
                          :attach {"PLAID-SECRET" :secret}
                          :allow [[:post "/transactions/sync"]]}
          :tokens        {:provider :wrap :bound :test}}
 :tasks {:dev   {:grants [:llm/claude :plaid/sandbox :tokens]}
         :agent {:grants [:llm/claude]}
         :live  {:grants [:llm/claude :plaid/live]}}
 :default-task :dev}`

var sampleIDs = anthropic.IDs{Rule: "fdrl_1", Organization: "org", ServiceAccount: "svac_1", Workspace: "wrkspc_1"}

// fixture is an issuer over a temporary store, a project directory, and a
// stand-in for Anthropic's exchange.
type fixture struct {
	*Issuer
	dir     string
	store   *store.Store
	sealing *countingKey
	log     syncBuffer

	mu        sync.Mutex
	now       time.Time
	exchanges atomic.Int32
	subjects  []string
	answer    func(n int32) (anthropic.Token, error)
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "issuer"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetIssuer("https://issuer.example/test"); err != nil {
		t.Fatal(err)
	}
	if err := s.Register("finance-aggregator", "llm/claude", store.Registration{Anthropic: sampleIDs}); err != nil {
		t.Fatal(err)
	}
	f := &fixture{dir: t.TempDir(), store: s, now: time.Unix(1794400000, 0)}
	f.sealing = &countingKey{KeyExchanger: newSealingKey(t)}
	f.answer = func(n int32) (anthropic.Token, error) {
		return anthropic.Token{Value: "token-" + string('0'+rune(n)), Lifetime: 10 * time.Minute}, nil
	}
	f.write(t, sampleFile)
	f.Issuer = New(Config{
		Store:   s,
		Key:     newKey(t),
		Sealing: f.sealing,
		Log:     slog.New(slog.NewTextHandler(&f.log, nil)),
		BaseURL: "http://127.0.0.1:7465",
		Now: func() time.Time {
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.now
		},
		Exchange: func(ctx context.Context, assertion string, ids anthropic.IDs) (anthropic.Token, error) {
			if err := ctx.Err(); err != nil {
				return anthropic.Token{}, err
			}
			var claims struct{ Sub string }
			decode(t, strings.Split(assertion, ".")[1], &claims)
			f.mu.Lock()
			f.subjects = append(f.subjects, claims.Sub)
			f.mu.Unlock()
			if ids != sampleIDs {
				t.Errorf("exchange with ids %+v", ids)
			}
			return f.answer(f.exchanges.Add(1))
		},
	})
	return f
}

func (f *fixture) write(t *testing.T, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.dir, "grants.edn"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) advance(d time.Duration) {
	f.mu.Lock()
	f.now = f.now.Add(d)
	f.mu.Unlock()
}

func (f *fixture) declare(t *testing.T, task, token string) *Running {
	t.Helper()
	r, err := f.Declare(f.dir, task, token)
	if err != nil {
		t.Fatalf("declare %q: %s: %s", task, err.Code, err.Message)
	}
	t.Cleanup(r.End)
	return r
}

func wantCode(t *testing.T, err *Error, code string) {
	t.Helper()
	if err == nil {
		t.Fatalf("no error, want %s", code)
	}
	if err.Code != code {
		t.Fatalf("got %s (%s), want %s", err.Code, err.Message, code)
	}
	if err.Message == "" {
		t.Errorf("%s has no message", code)
	}
}

// The T cases are from doc/vectors.md, "Tasks".

func TestT1DefaultTask(t *testing.T) {
	f := newFixture(t)
	r := f.declare(t, "", tokenA)
	if r.App != "finance-aggregator" || r.Task != "dev" || r.URL != "http://127.0.0.1:7465/t/"+tokenA {
		t.Errorf("running %+v", r)
	}
	if gt := f.Task(tokenA); gt == nil || gt.App != "finance-aggregator" || gt.Name != "dev" || gt.File.Task("dev") == nil {
		t.Errorf("the gateway's view: %+v", gt)
	}
}

func TestLaunchEnv(t *testing.T) {
	f := newFixture(t)
	f.write(t, `{:app "a"
 :grants {:llm/claude {:provider :anthropic}
          :llm/openrouter {:provider :http :host "openrouter.ai" :bound :capped
                           :attach {"authorization" ["Bearer " :key]}
                           :allow [[:post "/api/v1/chat/completions"]]}}
 :tasks {:dev   {:grants [:llm/claude :llm/openrouter]
                 :env {"ANTHROPIC_BASE_URL" :llm/claude
                       "OPENROUTER_BASE_URL" [:llm/openrouter "/api/v1"]}}
         :own   {:grants [:llm/claude]
                 :env {"ANTHROPIC_BASE_URL" :llm/claude
                       "ANTHROPIC_API_KEY" :llm/claude}}
         :other {:grants [:llm/openrouter]
                 :env {"OPENROUTER_BASE_URL" :llm/openrouter}}
         :bare  {:grants [:llm/claude]}}}`)
	base := "http://127.0.0.1:7465/t/"
	cases := map[string]map[string]string{
		"dev": {
			"ANTHROPIC_BASE_URL":  base + tokenA + "/llm.claude",
			"OPENROUTER_BASE_URL": base + tokenA + "/llm.openrouter/api/v1",
			"ANTHROPIC_API_KEY":   "grants-placeholder",
		},
		// The file's own use of the key variable wins.
		"own": {
			"ANTHROPIC_BASE_URL": base + tokenA + "/llm.claude",
			"ANTHROPIC_API_KEY":  base + tokenA + "/llm.claude",
		},
		// No Anthropic grant in :env, so no Anthropic variable.
		"other": {"OPENROUTER_BASE_URL": base + tokenA + "/llm.openrouter"},
		"bare":  {},
	}
	for name, want := range cases {
		r, err := f.Declare(f.dir, name, tokenA)
		if err != nil {
			t.Fatalf("%s: %s", name, err.Message)
		}
		if len(r.Env) != len(want) {
			t.Errorf("%s: env %v, want %v", name, r.Env, want)
		}
		for k, v := range want {
			if r.Env[k] != v {
				t.Errorf("%s: %s = %q, want %q", name, k, r.Env[k], v)
			}
		}
		r.End()
	}
}

func TestNoDefaultTask(t *testing.T) {
	f := newFixture(t)
	f.write(t, strings.Replace(sampleFile, ":default-task :dev", "", 1))
	_, err := f.Declare(f.dir, "", tokenA)
	wantCode(t, err, NoTask)
	_, err = f.Declare(f.dir, "nope", tokenA)
	wantCode(t, err, NoTask)
}

func TestT2T3LiveGrantStopsOnlyItsTask(t *testing.T) {
	f := newFixture(t)
	_, err := f.Declare(f.dir, "live", tokenA)
	wantCode(t, err, Unsupported)
	if f.Task(tokenA) != nil {
		t.Error("a refused declare left a task behind")
	}
	f.declare(t, "agent", tokenA) // T3
}

func TestT5T6T7TokenLifecycle(t *testing.T) {
	f := newFixture(t)
	first := f.declare(t, "dev", tokenA)
	_, err := f.Declare(f.dir, "agent", tokenA)
	wantCode(t, err, TokenInUse) // T5
	gt := f.Task(tokenA)
	if gt == nil || gt.Name != "dev" {
		t.Fatalf("the holder's task was disturbed: %+v", gt)
	}

	first.End() // T6
	select {
	case <-gt.Done:
	default:
		t.Error("ending the task didn't close Done")
	}
	if f.Task(tokenA) != nil {
		t.Error("the token still finds a task after it ended")
	}
	first.End() // a second End does nothing

	second := f.declare(t, "dev", tokenA) // T7
	if second.URL != first.URL {
		t.Errorf("the URL changed from %s to %s", first.URL, second.URL)
	}
	if f.Task(tokenA) == nil {
		t.Error("the token doesn't work after declaring again")
	}
}

func TestT8AGrantThatIsntReadyDoesntStopItsTask(t *testing.T) {
	f := newFixture(t)
	f.declare(t, "dev", tokenA)
	gt := f.Task(tokenA)
	if p := f.Problem(gt, gt.File.Grant("llm/claude")); p != nil {
		t.Errorf("llm/claude: %+v", p)
	}
	for name, code := range map[string]string{"plaid/sandbox": gateway.NotSealed, "tokens": gateway.Unsupported} {
		p := f.Problem(gt, gt.File.Grant(name))
		if p == nil || p.Code != code || p.Message == "" {
			t.Errorf("%s: %+v, want %s", name, p, code)
		}
	}
	if p := f.Problem(gt, gt.File.Grant("plaid/sandbox")); !strings.Contains(p.Message, "grants seal :plaid/sandbox") {
		t.Errorf("the message doesn't say what to run: %s", p.Message)
	}
}

func TestT9ARunningTaskKeepsItsFile(t *testing.T) {
	f := newFixture(t)
	f.declare(t, "agent", tokenA)
	f.write(t, strings.Replace(sampleFile, ":agent {:grants [:llm/claude]}", ":agent {:grants []}", 1))
	if !f.Task(tokenA).File.Task("agent").Lists("llm/claude") {
		t.Error("the running task's grants changed with the file")
	}
	f.declare(t, "agent", tokenB)
	if f.Task(tokenB).File.Task("agent").Lists("llm/claude") {
		t.Error("a new declare didn't read the new file")
	}
}

func TestDeclareRefusals(t *testing.T) {
	f := newFixture(t)
	for _, token := range []string{"", "gt1", tokenA[:54], tokenA + "a", "gt2" + tokenA[3:], "gt1" + strings.Repeat("A", 52), "gt1" + strings.Repeat("1", 52)} {
		_, err := f.Declare(f.dir, "dev", token)
		wantCode(t, err, BadRequest)
	}

	_, err := f.Declare("relative/dir", "dev", tokenA)
	wantCode(t, err, BadRequest)

	_, err = f.Declare(t.TempDir(), "dev", tokenA)
	wantCode(t, err, NoFile)

	linked := t.TempDir()
	if err := os.Symlink(filepath.Join(f.dir, "grants.edn"), filepath.Join(linked, "grants.edn")); err != nil {
		t.Fatal(err)
	}
	_, err = f.Declare(linked, "dev", tokenA)
	wantCode(t, err, NoFile)

	asDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(asDir, "grants.edn"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, err = f.Declare(asDir, "dev", tokenA)
	wantCode(t, err, NoFile)

	f.write(t, "{:app \"a\"\n :grants {}\n :tasks {}\n :minter {}}")
	_, err = f.Declare(f.dir, "dev", tokenA)
	wantCode(t, err, InvalidFile)
	if err.Reason != "unknown_key" || err.Line != 4 {
		t.Errorf("invalid_file with reason %q on line %d", err.Reason, err.Line)
	}

	f.write(t, "{}"+strings.Repeat(" ", 256<<10))
	_, err = f.Declare(f.dir, "dev", tokenA)
	wantCode(t, err, InvalidFile)
	if err.Reason != "too_large" {
		t.Errorf("a file over the limit: reason %q", err.Reason)
	}
}

func TestTaskRejectsMalformedTokens(t *testing.T) {
	f := newFixture(t)
	f.declare(t, "dev", tokenA)
	for _, token := range []string{"", "BAD", tokenB, strings.ToUpper(tokenA), tokenA + "/"} {
		if f.Task(token) != nil {
			t.Errorf("the token %q found a task", token)
		}
	}
}

// The S cases are from doc/vectors.md, "Readiness and the provider".

func TestS5NotRegistered(t *testing.T) {
	f := newFixture(t)
	f.write(t, strings.Replace(sampleFile, `:app "finance-aggregator"`, `:app "another-app"`, 1))
	f.declare(t, "agent", tokenA)
	gt := f.Task(tokenA)
	g := gt.File.Grant("llm/claude")
	if p := f.Problem(gt, g); p == nil || p.Code != gateway.NotRegistered || !strings.Contains(p.Message, "grants init") {
		t.Errorf("problem %+v", p)
	}
	if _, p := f.Credential(context.Background(), gt, g); p == nil || p.Code != gateway.NotRegistered {
		t.Errorf("credential problem %+v", p)
	}
	if n := f.exchanges.Load(); n != 0 {
		t.Errorf("%d exchanges for a grant that isn't registered", n)
	}
}

func TestS6ExchangeRefused(t *testing.T) {
	f := newFixture(t)
	f.answer = func(int32) (anthropic.Token, error) { return anthropic.Token{}, &anthropic.Refused{Status: 401} }
	f.declare(t, "agent", tokenA)
	gt := f.Task(tokenA)
	_, p := f.Credential(context.Background(), gt, gt.File.Grant("llm/claude"))
	if p == nil || p.Code != gateway.ExchangeRefused || !strings.Contains(p.Message, "Console") {
		t.Errorf("problem %+v", p)
	}
}

func TestS7ExchangeUnavailable(t *testing.T) {
	f := newFixture(t)
	f.answer = func(int32) (anthropic.Token, error) { return anthropic.Token{}, errors.New("connection refused") }
	f.declare(t, "agent", tokenA)
	gt := f.Task(tokenA)
	_, p := f.Credential(context.Background(), gt, gt.File.Grant("llm/claude"))
	if p == nil || p.Code != gateway.CredentialUnavailable {
		t.Errorf("problem %+v", p)
	}
	// A failure isn't kept: the next request tries again.
	f.answer = func(int32) (anthropic.Token, error) {
		return anthropic.Token{Value: "later", Lifetime: 10 * time.Minute}, nil
	}
	h, p := f.Credential(context.Background(), gt, gt.File.Grant("llm/claude"))
	if p != nil || h.Get("Authorization") != "Bearer later" {
		t.Errorf("after the provider came back: %v, %+v", h, p)
	}
}

func TestS8TenRequestsShareOneExchange(t *testing.T) {
	f := newFixture(t)
	release := make(chan struct{})
	f.answer = func(int32) (anthropic.Token, error) {
		<-release
		return anthropic.Token{Value: "shared", Lifetime: 10 * time.Minute}, nil
	}
	f.declare(t, "agent", tokenA)
	gt := f.Task(tokenA)
	g := gt.File.Grant("llm/claude")

	var wg sync.WaitGroup
	results := make([]string, 10)
	for n := range results {
		wg.Go(func() {
			h, p := f.Credential(context.Background(), gt, g)
			if p != nil {
				t.Errorf("request %d: %+v", n, p)
				return
			}
			results[n] = h.Get("Authorization")
		})
	}
	// Give every request time to reach the wait, then let the one
	// exchange finish.
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	for n, got := range results {
		if got != "Bearer shared" {
			t.Errorf("request %d got %q", n, got)
		}
	}
	if n := f.exchanges.Load(); n != 1 {
		t.Errorf("%d exchanges for ten requests, want 1", n)
	}
	if len(f.subjects) != 1 || f.subjects[0] != "finance-aggregator:agent" {
		t.Errorf("subjects %v", f.subjects)
	}
}

func TestCredentialIsKeptUntilTwoMinutesBeforeItExpires(t *testing.T) {
	f := newFixture(t)
	f.declare(t, "agent", tokenA)
	gt := f.Task(tokenA)
	g := gt.File.Grant("llm/claude")
	get := func() string {
		t.Helper()
		h, p := f.Credential(context.Background(), gt, g)
		if p != nil {
			t.Fatalf("%+v", p)
		}
		return h.Get("Authorization")
	}
	if got := get(); got != "Bearer token-1" {
		t.Fatalf("first credential %q", got)
	}
	f.advance(7*time.Minute + 59*time.Second)
	if got := get(); got != "Bearer token-1" {
		t.Errorf("at 7:59 of a ten-minute credential: %q, want the kept one", got)
	}
	f.advance(2 * time.Second)
	if got := get(); got != "Bearer token-2" {
		t.Errorf("at 8:01: %q, want a new one", got)
	}
	if n := f.exchanges.Load(); n != 2 {
		t.Errorf("%d exchanges, want 2", n)
	}
}

func TestAShortLivedCredentialIsNeverKept(t *testing.T) {
	f := newFixture(t)
	f.answer = func(n int32) (anthropic.Token, error) {
		return anthropic.Token{Value: "short", Lifetime: time.Minute}, nil
	}
	f.declare(t, "agent", tokenA)
	gt := f.Task(tokenA)
	for range 3 {
		if _, p := f.Credential(context.Background(), gt, gt.File.Grant("llm/claude")); p != nil {
			t.Fatalf("%+v", p)
		}
	}
	if n := f.exchanges.Load(); n != 3 {
		t.Errorf("%d exchanges for three requests with a one-minute credential, want 3", n)
	}
}

func TestRejectedDropsTheKeptCredential(t *testing.T) {
	f := newFixture(t)
	f.declare(t, "agent", tokenA)
	gt := f.Task(tokenA)
	g := gt.File.Grant("llm/claude")
	f.Credential(context.Background(), gt, g)
	f.Rejected(gt, g)
	h, p := f.Credential(context.Background(), gt, g)
	if p != nil || h.Get("Authorization") != "Bearer token-2" {
		t.Errorf("after a 401: %v, %+v", h, p)
	}
}

func TestCredentialsAreKeptPerTask(t *testing.T) {
	f := newFixture(t)
	f.declare(t, "agent", tokenA)
	f.declare(t, "dev", tokenB)
	a, b := f.Task(tokenA), f.Task(tokenB)
	ha, _ := f.Credential(context.Background(), a, a.File.Grant("llm/claude"))
	hb, _ := f.Credential(context.Background(), b, b.File.Grant("llm/claude"))
	if ha.Get("Authorization") == hb.Get("Authorization") {
		t.Error("two tasks share a credential")
	}
	if got := strings.Join(f.subjects, " "); got != "finance-aggregator:agent finance-aggregator:dev" {
		t.Errorf("subjects %q", got)
	}
}

func TestAWaitingRequestCanGiveUp(t *testing.T) {
	f := newFixture(t)
	release := make(chan struct{})
	f.answer = func(int32) (anthropic.Token, error) {
		<-release
		return anthropic.Token{Value: "late", Lifetime: 10 * time.Minute}, nil
	}
	f.declare(t, "agent", tokenA)
	gt := f.Task(tokenA)
	g := gt.File.Grant("llm/claude")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, p := f.Credential(ctx, gt, g); p == nil || p.Code != gateway.CredentialUnavailable {
		t.Errorf("a cancelled request got %+v", p)
	}
	// The exchange it started still serves the next request.
	close(release)
	h, p := f.Credential(context.Background(), gt, g)
	if p != nil || h.Get("Authorization") != "Bearer late" {
		t.Errorf("the next request got %v, %+v", h, p)
	}
	if n := f.exchanges.Load(); n != 1 {
		t.Errorf("%d exchanges, want 1", n)
	}
}

func TestReadinessAndTest(t *testing.T) {
	f := newFixture(t)
	app, grants, err := f.Readiness(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	if app != "finance-aggregator" || len(grants) != 4 {
		t.Fatalf("%s, %+v", app, grants)
	}
	want := map[string]string{"llm/claude": "", "plaid/sandbox": gateway.NotSealed, "plaid/live": gateway.Unsupported, "tokens": gateway.Unsupported}
	for _, g := range grants {
		code := ""
		if g.Problem != nil {
			code = g.Problem.Code
		}
		if code != want[g.Grant.Name] {
			t.Errorf("%s: %q, want %q", g.Grant.Name, code, want[g.Grant.Name])
		}
	}

	problem, err := f.Test(context.Background(), f.dir, "llm/claude")
	if err != nil || problem != nil {
		t.Errorf("testing a grant that works: %+v, %+v", problem, err)
	}
	if len(f.subjects) != 1 || f.subjects[0] != "finance-aggregator:dev" {
		t.Errorf("the test exchange's subject: %v, want the default task's", f.subjects)
	}

	f.answer = func(int32) (anthropic.Token, error) { return anthropic.Token{}, &anthropic.Refused{Status: 401} }
	problem, err = f.Test(context.Background(), f.dir, "llm/claude")
	if err != nil || problem == nil || problem.Code != gateway.ExchangeRefused {
		t.Errorf("testing a grant the provider refuses: %+v, %+v", problem, err)
	}

	problem, err = f.Test(context.Background(), f.dir, "plaid/sandbox")
	if err != nil || problem == nil || problem.Code != gateway.NotSealed {
		t.Errorf("testing a grant with nothing sealed: %+v, %+v", problem, err)
	}
	problem, err = f.Test(context.Background(), f.dir, "plaid/live")
	if err != nil || problem == nil || problem.Code != gateway.Unsupported {
		t.Errorf("testing a grant this build can't serve: %+v, %+v", problem, err)
	}

	_, err = f.Test(context.Background(), f.dir, "nope")
	wantCode(t, err, BadRequest)

	if tasks := f.Tasks(); len(tasks) != 0 {
		t.Errorf("tasks with nothing declared: %+v", tasks)
	}
	f.declare(t, "agent", tokenA)
	if tasks := f.Tasks(); len(tasks) != 1 || tasks[0].Task != "agent" || tasks[0].Dir != f.dir {
		t.Errorf("tasks %+v", tasks)
	}
}

// T12 to T14 are from doc/vectors.md: a file with no :tasks.

const noTasksFile = `{:app "shop"
 :grants {:database-url {:provider :value :bound :test}
          :mail {:provider :http :host "api.mail.example" :bound :capped
                 :attach {"authorization" ["Bearer " :key]}
                 :allow [[:post "/emails"]]}}
 :env {"DATABASE_URL" :database-url
       "MAIL_URL"     :mail}}`

func TestT12AFileWithNoTasksIsOneTask(t *testing.T) {
	f := newFixture(t)
	f.write(t, noTasksFile)
	if err := f.Seal(f.dir, "database-url", map[string]string{"value": "postgres://db.example/app"}); err != nil {
		t.Fatal(err.Message)
	}
	r := f.declare(t, "", tokenA)
	if r.App != "shop" || r.Task != "default" {
		t.Errorf("running %+v", r)
	}
	if r.Env["DATABASE_URL"] != "postgres://db.example/app" || r.Env["MAIL_URL"] != "http://127.0.0.1:7465/t/"+tokenA+"/mail" || len(r.Unset) != 0 {
		t.Errorf("env %v, unset %+v", r.Env, r.Unset)
	}
	gt := f.Task(tokenA)
	task := gt.File.Task(gt.Name)
	if task == nil || !task.Lists("database-url") || !task.Lists("mail") {
		t.Errorf("the task lists %+v", task)
	}
	// The task can be named, too.
	if named := f.declare(t, "default", tokenB); named.Task != "default" {
		t.Errorf("declared by name: %+v", named)
	}
	if problem, err := f.Test(context.Background(), f.dir, "database-url"); err != nil || problem != nil {
		t.Errorf("testing a grant of a file with no tasks: %+v, %+v", problem, err)
	}
}

func TestT13AFileWithNoTasksHasNoOtherTask(t *testing.T) {
	f := newFixture(t)
	f.write(t, noTasksFile)
	_, err := f.Declare(f.dir, "dev", tokenA)
	wantCode(t, err, NoTask)
	if !strings.Contains(err.Message, ":default") {
		t.Errorf("the message doesn't name the one task: %s", err.Message)
	}
}

func TestT14ALiveGrantInAFileWithNoTasks(t *testing.T) {
	f := newFixture(t)
	f.write(t, strings.Replace(noTasksFile, ":bound :capped", ":bound :live", 1))
	_, err := f.Declare(f.dir, "", tokenA)
	wantCode(t, err, Unsupported)
	if !strings.Contains(err.Message, ":mail") || !strings.Contains(err.Message, ":tasks") {
		t.Errorf("the message doesn't say which grant or what to do: %s", err.Message)
	}
}

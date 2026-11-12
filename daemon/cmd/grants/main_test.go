package main

import (
	"bufio"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// binary is the grants command, built once for these tests.
var binary string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "grants-bin")
	if err != nil {
		panic(err)
	}
	binary = filepath.Join(dir, "grants")
	if out, err := exec.Command("go", "build", "-o", binary, ".").CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "building the command: %v\n%s", err, out)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

const projectFile = `{:app "sample"
 :grants {:llm/claude {:provider :anthropic}}
 :tasks {:dev   {:grants [:llm/claude]
                 :env {"ANTHROPIC_BASE_URL" :llm/claude}}
         :other {:grants []}}
 :default-task :dev}`

// machine is a standalone daemon over its own directory, and a project.
type machine struct {
	t       *testing.T
	dir     string // GRANTS_DIR
	project string
	daemon  *exec.Cmd
	port    string
}

func newMachine(t *testing.T) *machine { return newMachineWith(t, projectFile) }

func newMachineWith(t *testing.T, file string) *machine {
	t.Helper()
	// Short, because a Unix socket's path is limited to about 100 bytes.
	dir, err := os.MkdirTemp("", "gm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	m := &machine{t: t, dir: dir, project: t.TempDir()}
	sub := filepath.Join(m.project, "src", "deep")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(m.project, "grants.edn"), []byte(file), 0o644); err != nil {
		t.Fatal(err)
	}
	m.start("0")
	return m
}

// start runs the daemon and waits for it to say where the gateway is.
func (m *machine) start(port string) {
	m.t.Helper()
	m.daemon = exec.Command(binary, "daemon", "--standalone", "--port", port)
	m.daemon.Env = append(os.Environ(), "GRANTS_DIR="+m.dir)
	m.daemon.Stderr = os.Stderr
	out, err := m.daemon.StdoutPipe()
	if err != nil {
		m.t.Fatal(err)
	}
	if err := m.daemon.Start(); err != nil {
		m.t.Fatal(err)
	}
	daemon := m.daemon
	m.t.Cleanup(func() { stop(daemon) })
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		m.t.Fatalf("the daemon said nothing: %v", err)
	}
	go io.Copy(io.Discard, out)
	found := regexp.MustCompile(`^gateway http://127\.0\.0\.1:(\d+)\n$`).FindStringSubmatch(line)
	if found == nil {
		m.t.Fatalf("the daemon's first line was %q", line)
	}
	m.port = found[1]
}

// stop ends a process this test started, and waits for it.
func stop(cmd *exec.Cmd) {
	cmd.Process.Signal(syscall.SIGTERM)
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		cmd.Process.Kill()
		<-done
	}
}

// grants runs the command in a directory of the project and returns its
// output and exit status.
func (m *machine) grants(in string, args ...string) (string, int) {
	m.t.Helper()
	return m.grantsStdin(in, "", args...)
}

// grantsStdin is grants with standard input, which is a pipe, so the
// command sees no terminal.
func (m *machine) grantsStdin(in, stdin string, args ...string) (string, int) {
	m.t.Helper()
	cmd := exec.Command(binary, args...)
	cmd.Dir = filepath.Join(m.project, in)
	cmd.Stdin = strings.NewReader(stdin)
	cmd.Env = append(os.Environ(), "GRANTS_DIR="+m.dir)
	out, err := cmd.CombinedOutput()
	if exit, ok := err.(*exec.ExitError); ok {
		return string(out), exit.ExitCode()
	} else if err != nil {
		m.t.Fatalf("grants %v: %v", args, err)
	}
	return string(out), 0
}

func httpStatus(t *testing.T, url string) (int, string) {
	t.Helper()
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Get(url)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func TestRun(t *testing.T) {
	m := newMachine(t)

	// From a directory below the project, with the default task.
	out, code := m.grants("src/deep", "run", "--", "/usr/bin/env")
	if code != 0 {
		t.Fatalf("grants run: status %d\n%s", code, out)
	}
	env := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			env[k] = v
		}
	}
	url := env["GRANTS_TASK_URL"]
	if !regexp.MustCompile(`^http://127\.0\.0\.1:` + m.port + `/t/gt1[a-z2-7]{52}$`).MatchString(url) {
		t.Fatalf("GRANTS_TASK_URL = %q", url)
	}
	if env["ANTHROPIC_BASE_URL"] != url+"/llm.claude" || env["ANTHROPIC_API_KEY"] != "grants-placeholder" {
		t.Errorf("the task's :env: %q, %q", env["ANTHROPIC_BASE_URL"], env["ANTHROPIC_API_KEY"])
	}
	// The command is over, so the task is too.
	if status, _ := httpStatus(t, url); status != 401 {
		t.Errorf("the task's URL answers %d after the command exited, want 401", status)
	}

	// While the command runs, the URL describes the task.
	out, code = m.grants("", "run", "dev", "--", "sh", "-c", `curl -s "$GRANTS_TASK_URL"`)
	var info struct {
		App, Task string
		Grants    []struct {
			Name    string
			Ready   bool
			Problem struct{ Code string }
		}
	}
	if err := json.Unmarshal([]byte(out), &info, json.MatchCaseInsensitiveNames(true)); err != nil || code != 0 {
		t.Fatalf("task information: status %d, %v\n%s", code, err, out)
	}
	if info.App != "sample" || info.Task != "dev" || len(info.Grants) != 1 || info.Grants[0].Problem.Code != "not_registered" {
		t.Errorf("task information: %+v", info)
	}

	// The command's exit status is ours.
	if _, code := m.grants("", "run", "other", "--", "sh", "-c", "exit 7"); code != 7 {
		t.Errorf("exit status %d, want the command's 7", code)
	}

	// Refusals name what to do.
	if out, code := m.grants("", "run", "nope", "--", "true"); code != 1 || !strings.Contains(out, "no task :nope") {
		t.Errorf("an unknown task: status %d\n%s", code, out)
	}
	if out, code := m.grants("", "run", "--"); code != 1 || !strings.Contains(out, "usage") {
		t.Errorf("no command: status %d\n%s", code, out)
	}
	if out, code := m.grants("", "run", "--", "/no/such/command"); code != 1 || !strings.Contains(out, "couldn't start") {
		t.Errorf("a command that doesn't exist: status %d\n%s", code, out)
	}
}

func TestRunOutsideAProject(t *testing.T) {
	m := newMachine(t)
	cmd := exec.Command(binary, "run", "--", "true")
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), "GRANTS_DIR="+m.dir)
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "no grants.edn") {
		t.Errorf("%v\n%s", err, out)
	}
}

func TestDoctorAndLog(t *testing.T) {
	m := newMachine(t)
	out, code := m.grants("", "doctor")
	if code != 1 {
		t.Errorf("doctor's status with a grant that isn't set up: %d", code)
	}
	for _, want := range []string{"development build", "keeps its keys in files", "sample", "FAIL  :llm/claude  not_registered", "grants init"} {
		if !strings.Contains(out, want) {
			t.Errorf("doctor's output has no %q:\n%s", want, out)
		}
	}

	m.grants("", "run", "--", "true")
	out, code = m.grants("", "log", "-n", "20")
	if code != 0 || !strings.Contains(out, "task started") || !strings.Contains(out, "app=sample") || !strings.Contains(out, "task ended") {
		t.Errorf("log: status %d\n%s", code, out)
	}
	if strings.Contains(out, "gt1") {
		t.Errorf("the log shows a token:\n%s", out)
	}
}

func TestNoDaemon(t *testing.T) {
	m := newMachineWith(t, sealProjectFile)
	stop(m.daemon)
	for _, args := range [][]string{{"doctor"}, {"log"}, {"run", "--", "true"}, {"seal", ":mail"}, {"issuer"}} {
		out, code := m.grants("", args...)
		if code != 1 || !strings.Contains(out, "isn't running") || !strings.Contains(out, "grants init") {
			t.Errorf("grants %v with no daemon: status %d\n%s", args, code, out)
		}
	}
}

func TestInitNeedsATerminal(t *testing.T) {
	m := newMachine(t)
	out, code := m.grants("", "init")
	if code != 1 || !strings.Contains(out, "needs a terminal") {
		t.Errorf("init with no terminal: status %d\n%s", code, out)
	}
}

// A command started by grants run keeps its task, and its URL, when the
// daemon restarts.
func TestRunSurvivesADaemonRestart(t *testing.T) {
	m := newMachine(t)
	run := exec.Command(binary, "run", "--", "sh", "-c", `echo "$GRANTS_TASK_URL"; exec sleep 60`)
	run.Dir = m.project
	run.Env = append(os.Environ(), "GRANTS_DIR="+m.dir)
	out, err := run.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := run.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stop(run) })
	url, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	url = strings.TrimSpace(url)
	if status, body := httpStatus(t, url); status != 200 {
		t.Fatalf("the task's URL answers %d before the restart: %s", status, body)
	}

	stop(m.daemon)
	if status, _ := httpStatus(t, url); status != 0 {
		t.Fatalf("the gateway still answers (%d) with the daemon stopped", status)
	}
	m.start(m.port)

	deadline := time.Now().Add(20 * time.Second)
	for {
		status, body := httpStatus(t, url)
		if status == 200 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the same URL answers %d after the restart: %s", status, body)
		}
		time.Sleep(100 * time.Millisecond)
	}

	// Ending grants run ends the command it started.
	stop(run)
	if status, _ := httpStatus(t, url); status != 401 {
		t.Errorf("the task's URL answers %d after grants run ended, want 401", status)
	}
}

func TestSplitRun(t *testing.T) {
	cases := []struct {
		args    []string
		task    string
		command string
		ok      bool
	}{
		{[]string{"--", "bb", "dev"}, "", "bb dev", true},
		{[]string{"dev", "--", "bb", "dev"}, "dev", "bb dev", true},
		{[]string{"dev", "--", "sh", "-c", "a -- b"}, "dev", "sh -c a -- b", true},
		{[]string{"--", "--", "x"}, "", "-- x", true},
		{[]string{"dev", "--"}, "", "", false},
		{[]string{"--"}, "", "", false},
		{[]string{"dev", "bb"}, "", "", false},
		{[]string{"a", "b", "--", "c"}, "", "", false},
		{nil, "", "", false},
	}
	for _, c := range cases {
		task, command, err := splitRun(c.args)
		if (err == nil) != c.ok || task != c.task || strings.Join(command, " ") != c.command {
			t.Errorf("splitRun(%q) = %q, %q, %v", c.args, task, command, err)
		}
	}
}

func TestNewToken(t *testing.T) {
	a, b := newToken(), newToken()
	if !regexp.MustCompile(`^gt1[a-z2-7]{52}$`).MatchString(a) || a == b {
		t.Errorf("tokens %q and %q", a, b)
	}
}

func TestAgentPlist(t *testing.T) {
	plist := agentPlist("/Users/k/code/a & b/grants", "/Users/k/Library/Application Support/grants")
	for _, want := range []string{
		"<string>com.kirahowe.grants</string>",
		"<string>/Users/k/code/a &amp; b/grants</string>",
		"<string>daemon</string>",
		"<string>/Users/k/Library/Application Support/grants/control.sock</string>",
		"<string>/Users/k/Library/Application Support/grants/stderr.log</string>",
		"<integer>384</integer>", // 0600
		"<string>127.0.0.1</string>", "<string>::1</string>", "<string>7465</string>",
	} {
		if !strings.Contains(plist, want) {
			t.Errorf("the description has no %s", want)
		}
	}
	if runtime.GOOS != "darwin" {
		return
	}
	path := filepath.Join(t.TempDir(), "agent.plist")
	if err := os.WriteFile(path, []byte(plist), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("plutil", "-lint", path).CombinedOutput(); err != nil {
		t.Errorf("plutil doesn't accept the description: %s", out)
	}
}

func TestFormatEntry(t *testing.T) {
	got := formatEntry(map[string]any{"time": "T", "level": "INFO", "msg": "task started", "task": "dev", "app": "sample"})
	if got != "T INFO  task started app=sample task=dev" {
		t.Errorf("%q", got)
	}
}

const sealProjectFile = `{:app "sample"
 :grants {:llm/claude {:provider :anthropic}
          :mail {:provider :http :host "api.mail.example" :bound :capped
                 :attach {"authorization" ["Bearer " :key]}
                 :allow [[:post "/emails"]]}
          :sms  {:provider :http :host "api.sms.example" :bound :test
                 :attach {"X-Account" :account
                          "authorization" ["Basic " :account ":" :token]}
                 :allow [[:post "/messages"]]}}
 :tasks {:dev {:grants [:llm/claude :mail :sms]}}
 :default-task :dev}`

// noTrace fails the test if a secret is in the output, in the log, or in
// any file the daemon keeps.
func (m *machine) noTrace(secret string, outputs ...string) {
	m.t.Helper()
	log, _ := m.grants("", "log", "-n", "500")
	for _, out := range append(outputs, log) {
		if strings.Contains(out, secret) {
			m.t.Errorf("%q is in output:\n%s", secret, out)
		}
	}
	filepath.WalkDir(m.dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		if data, err := os.ReadFile(path); err == nil && strings.Contains(string(data), secret) {
			m.t.Errorf("%q is in the clear in %s", secret, path)
		}
		return nil
	})
}

func TestSeal(t *testing.T) {
	m := newMachineWith(t, sealProjectFile)

	out, code := m.grants("", "doctor")
	for _, want := range []string{"FAIL  :mail  not_sealed", "grants seal :mail"} {
		if code != 1 || !strings.Contains(out, want) {
			t.Errorf("doctor before sealing: status %d, no %q:\n%s", code, want, out)
		}
	}

	const key = "sk-mail-0123456789abcdef"
	var outputs []string
	out, code = m.grantsStdin("src", "  "+key+"  \n", "seal", ":mail")
	outputs = append(outputs, out)
	for _, want := range []string{"Sealing :mail for sample", "api.mail.example", ":capped", "Sealed.", "ok    :mail"} {
		if code != 0 || !strings.Contains(out, want) {
			t.Errorf("seal :mail: status %d, no %q:\n%s", code, want, out)
		}
	}
	out, _ = m.grants("", "doctor")
	if !strings.Contains(out, "ok    :mail") || !strings.Contains(out, "not_sealed") {
		t.Errorf("doctor after sealing :mail:\n%s", out)
	}

	// Without the colon, and one line for each value.
	const account, token = "acct-9876543210", "tok-zyxwvutsrqponm"
	out, code = m.grantsStdin("", account+"\r\n"+token+"\n", "seal", "sms")
	outputs = append(outputs, out)
	if code != 0 || !strings.Contains(out, "ok    :sms") || strings.Contains(out, "host   api.mail") {
		t.Errorf("seal sms: status %d\n%s", code, out)
	}
	m.noTrace(key, outputs...)
	m.noTrace(account, outputs...)
	m.noTrace(token, outputs...)
}

func TestSealTooFewLines(t *testing.T) {
	m := newMachineWith(t, sealProjectFile)
	out, code := m.grantsStdin("", "only-one-line\n", "seal", "sms")
	if code != 1 || !strings.Contains(out, ":token") || !strings.Contains(out, "nothing was sealed") {
		t.Errorf("one line for two values: status %d\n%s", code, out)
	}
	out, code = m.grantsStdin("", "a\nb\nc\n", "seal", "sms")
	if code != 1 || !strings.Contains(out, "more lines") {
		t.Errorf("three lines for two values: status %d\n%s", code, out)
	}
	out, code = m.grantsStdin("", strings.Repeat("k", maxPipedInput+1), "seal", "mail")
	if code != 1 || !strings.Contains(out, "more than 64 KiB") {
		t.Errorf("more input than is read: status %d\n%s", code, out)
	}
	out, code = m.grantsStdin("", "  \n", "seal", "mail")
	if code != 1 || !strings.Contains(out, "no value was given for :key") {
		t.Errorf("an empty value: status %d\n%s", code, out)
	}
	out, _ = m.grants("", "doctor")
	if !strings.Contains(out, "FAIL  :sms  not_sealed") || !strings.Contains(out, "FAIL  :mail  not_sealed") {
		t.Errorf("doctor after refused seals:\n%s", out)
	}
}

func TestSealRefusals(t *testing.T) {
	m := newMachineWith(t, sealProjectFile)
	out, code := m.grants("", "seal", ":nope")
	if code != 1 || !strings.Contains(out, "no grant :nope") || !strings.Contains(out, ":mail, :sms") {
		t.Errorf("an unknown grant: status %d\n%s", code, out)
	}
	out, code = m.grants("", "seal", ":llm/claude")
	if code != 1 || !strings.Contains(out, ":llm/claude is an :anthropic grant, which has no key to seal") {
		t.Errorf("an :anthropic grant: status %d\n%s", code, out)
	}
	if out, code := m.grants("", "seal"); code != 2 || !strings.Contains(out, "usage: grants seal <grant>") {
		t.Errorf("no argument: status %d\n%s", code, out)
	}
	if _, code := m.grants("", "seal", "a", "b"); code != 2 {
		t.Errorf("two arguments: status %d", code)
	}
}

func TestTrimValue(t *testing.T) {
	cases := []struct{ provider, in, want string }{
		{"http", "  key \n", "key"},
		{"http", "\tkey\r\n\n", "key"},
		{"anthropic", " key", "key"},
		{"value", "  a b \n", "  a b "},
		{"value", "a\r\n", "a"},
		{"value", "a\n\n", "a\n"},
		{"value", "a\r", "a\r"},
		{"value", "a", "a"},
		{"value", "\n", ""},
	}
	for _, c := range cases {
		if got := trimValue(c.provider, c.in); got != c.want {
			t.Errorf("trimValue(%q, %q) = %q, want %q", c.provider, c.in, got, c.want)
		}
	}
}

const valueProjectFile = `{:app "sample"
 :grants {:database-url {:provider :value :bound :test}
          :signing-key  {:provider :value :bound :test}}
 :tasks {:dev {:grants [:database-url :signing-key]
               :env {"DATABASE_URL" :database-url
                     "SIGNING_KEY"  :signing-key}}}
 :default-task :dev}`

// A :value grant is a secret the command reads from its environment, which
// is what replaces a line of a .env file.
func TestValueGrant(t *testing.T) {
	m := newMachineWith(t, valueProjectFile)
	show := []string{"run", "--", "sh", "-c", `printf 'url=[%s] key=[%s]' "${DATABASE_URL-unset}" "${SIGNING_KEY-unset}"`}

	// With nothing sealed the command still starts, and is told why its
	// variables are missing.
	out, code := m.grants("", show...)
	for _, want := range []string{"grants: DATABASE_URL isn't set", "grants seal :database-url", "grants: SIGNING_KEY isn't set", "url=[unset] key=[unset]"} {
		if code != 0 || !strings.Contains(out, want) {
			t.Errorf("run with nothing sealed: status %d, no %q:\n%s", code, want, out)
		}
	}

	// A value is kept as it was given, apart from the line break that ends
	// the input. It can hold spaces and several lines.
	const url = "postgres://app:p ss@db.example/app"
	const pem = "-----BEGIN KEY-----\nMIGHAgEAMBMGByqGSM49\n-----END KEY-----"
	var outputs []string
	out, code = m.grantsStdin("", url+"\n", "seal", ":database-url")
	outputs = append(outputs, out)
	for _, want := range []string{"Sealing :database-url for sample", "bound  :test", "Sealed.", "ok    :database-url"} {
		if code != 0 || !strings.Contains(out, want) {
			t.Errorf("seal :database-url: status %d, no %q:\n%s", code, want, out)
		}
	}
	if strings.Contains(out, "host") {
		t.Errorf("sealing a value named a host:\n%s", out)
	}
	out, code = m.grantsStdin("", pem+"\n", "seal", "signing-key")
	outputs = append(outputs, out)
	if code != 0 {
		t.Errorf("seal signing-key: status %d\n%s", code, out)
	}

	out, code = m.grants("", show...)
	if want := "url=[" + url + "] key=[" + pem + "]"; code != 0 || out != want {
		t.Errorf("run after sealing: status %d\n got %q\nwant %q", code, out, want)
	}
	if out, code := m.grants("", "doctor"); code != 0 || !strings.Contains(out, "ok    :database-url") || !strings.Contains(out, "ok    :signing-key") {
		t.Errorf("doctor after sealing: status %d\n%s", code, out)
	}
	m.noTrace("p ss@db.example", outputs...)
	m.noTrace("MIGHAgEAMBMGByqGSM49", outputs...)
}

// The whole file for an application that used to read a .env: no tasks,
// and the variables at the top.
func TestAFileWithNoTasks(t *testing.T) {
	m := newMachineWith(t, `{:app "sample"
 :grants {:database-url {:provider :value :bound :test}}
 :env {"DATABASE_URL" :database-url}}`)
	if out, code := m.grantsStdin("", "postgres://db.example/app\n", "seal", ":database-url"); code != 0 {
		t.Fatalf("seal: status %d\n%s", code, out)
	}
	out, code := m.grants("src/deep", "run", "--", "sh", "-c", `printf '[%s]' "$DATABASE_URL"`)
	if code != 0 || out != "[postgres://db.example/app]" {
		t.Errorf("run with no task named: status %d\n%s", code, out)
	}
	if out, code := m.grants("", "run", "default", "--", "true"); code != 0 {
		t.Errorf("run default: status %d\n%s", code, out)
	}
	out, code = m.grants("", "run", "dev", "--", "true")
	if code != 1 || !strings.Contains(out, "no :tasks") || !strings.Contains(out, ":default") {
		t.Errorf("run with a task the file doesn't have: status %d\n%s", code, out)
	}
	if out, _ := m.grants("", "log", "-n", "20"); !strings.Contains(out, "task=default") {
		t.Errorf("the log doesn't name the task:\n%s", out)
	}
}

# Handoff: after the second build session

Written 2026-11-11, at the end of the second session of the build. These
notes are for whoever picks the work up next: what exists, what has and
hasn't been run, what the owner has to do before the next step, and what
the other documents don't say.

## Where things stand

The code for the first two milestones is written. Read [plan.md](plan.md)
first: its section "How far the build has got" has the state of each part.

One thing was added on 2026-11-12, after the owner read Vercel's
announcement about long-lived keys: the issuer has an address a provider
can fetch its key from. [prior-art.md](prior-art.md#vercels-deadline-for-long-lived-keys)
has the article, and the design's section "An issuer a provider can fetch"
has the decision.

The second session changed what the project is for. The owner's words:
"this is a generic secrets management platform, it should work with any
third party api or service", and "we need to have an answer for every kind
of secret, even if not all of them can carry the same guarantees". The aim
is to replace a `.env` file or the `secrets` library outright. Anthropic's
federation is one provider's way in, and the documents no longer lead with
it. The design's section "Replacing the `.env` file" records what followed.

What exists:

- `daemon/`, one Go module with no third-party modules. `internal/edn` and
  `internal/policy` read and check `grants.edn`. `internal/issuer` turns a
  process into a task and holds its credentials. `internal/seal` encrypts a
  secret to the machine and records what it's for. `internal/gateway`
  checks and forwards requests. `internal/control` is the control socket.
  `internal/daemon` puts them together, and `cmd/grants` is the command.
- `daemon/native`, the Swift library for the Secure Enclave, and
  `daemon/packaging/build.sh`, which builds the real binary.
- `clj/`, the Clojure library.
- `conformance/`, the cases from [vectors.md](vectors.md) as fixtures.

What has been run: every package's tests. The tests use stand-ins for
providers, local TLS servers that play Anthropic's token endpoint and API,
and an API that takes a key. `internal/daemon` has two tests that go the
whole way. One sets a federated grant up over the control socket and sends
a request through the gateway. The other seals a key, sends a request that
carries it, reads a value grant's secret, and does both again after the
daemon restarts. `cmd/grants` builds the command and drives it against a
daemon started with `--standalone`, which covers `grants seal` reading from
a pipe, `grants run` setting a value in the environment, and starting a
project from a `.env`.

Every Go package's tests pass with the race detector on the tree as it was
left. Between checkpoints they were run without it, one or two packages at
a time, because the machine was busy with other sessions.

What has not been run:

- The daemon's own code against Anthropic. The hand check in
  [spike/anthropic-federation](../spike/anthropic-federation/) was run
  later on 2026-11-11 and passed, with OpenSSL signing the tokens.
  [checks.md](checks.md) has each result.
- The enclave code. It compiles and links, for the signing key and now for
  the key that values are sealed to. No key has been made with either.
- The daemon under launchd, and so `grants init`'s install step.
- Anything that asks at a real terminal: the hidden prompt of `grants
  seal`, and the questions `grants init` asks when it starts a project. The
  tests answer them from a script.
- The library inside finance-aggregator.
- `grants issuer` against a real host. Its check has fetched only from a
  local TLS server, in the command's tests.

Two builds come out of the same source. `daemon/packaging/build.sh` makes
the unsigned build, with its keys in the enclave. A bare `go build` makes a
development build that keeps its keys in files. The daemon says which it is
in `hello` and `status`, `grants doctor` repeats it, and `grants init`
refuses to install a development build.

## What happens next

### 1. The owner's steps, in order

Steps 2 to 4 are done at the owner's own terminal, outside an agent
session.

1. The Anthropic check. Done on 2026-11-11, and it passed. The owner made
   the test workspace and logged in, and an agent session ran the rest at
   the owner's request. [checks.md](checks.md) has each result, and none of
   them changes the plan. A second run the same evening spent past a
   workspace's limit of $1 and saw it enforced, a minute or so late. Both
   runs archived their service accounts, issuers, and rules, and the owner
   deleted both test workspaces afterwards, so `grants init` needs a new
   one.
2. Run `daemon/packaging/build.sh check-enclave`. It builds
   `daemon/build/grants` and runs the two tests that make keys in the
   Secure Enclave: one signs, and one agrees on a secret the way sealing
   does. They keep nothing: the stored forms are in memory and go when the
   tests exit. If the first fails, the fallback in plan.md is the route
   through Security.framework. The second has no fallback written.
3. In finance-aggregator, add a `grants.edn` (its use case in
   [use-cases.md](use-cases.md) has the file) and run
   `~/code/projects/grants/daemon/build/grants init`. It shows what it will
   install and asks first: a launchd description in
   `~/Library/LaunchAgents`, and the daemon's directory under
   `~/Library/Application Support/grants`. Then it asks for this machine's
   issuer address. That answer can't be changed afterwards, so decide it
   first: a path under a domain you control, such as
   `https://id.example.com/laptop`, or nothing, for a name that only a
   provider handed the key can use. Anthropic is handed the key, so nothing
   has to be published for this step. Then it prints the issuer's URL and
   public key, says what to create at Anthropic, and asks for the four
   ids.
4. `grants doctor` should then report `:llm/claude` as ok, and `grants log`
   should show the test exchange.
5. Try the path a new project takes, in a scratch directory with a `.env`
   of made-up values: `grants init`, then `grants run -- env`. This is the
   first time the questions and the hidden prompt meet a real terminal.
   plan.md lists what to look for under milestone 2.

### 2. Then, with an agent

1. finance-aggregator's first-stage changes. The table below says where
   they land. Its Plaid sandbox client can now be built from a reference,
   since sealing exists.
2. The rest of the "It worked if" lists for milestones 1 and 2 in plan.md.
   Most of it is observation: a locked screen, a restarted daemon, a
   one-minute credential, the Console's history.
3. The same binary in production, when horizon is ready to deploy. The
   owner chose that direction, and none of it is built.
4. Presets and a provider-neutral kind for federation, once open questions
   8 and 9 in the design are answered.
5. Make `grants init` do Anthropic's setup itself through the `ant`
   command. The request bodies in the hand check have been run as written,
   and each was accepted. This is polish for one provider, so it comes
   after the rest.

### 3. Decisions waiting on the owner

The table in [plan.md](plan.md) still stands. The build added these.

Choices the build made where the documents were silent. Each is in
[protocol.md](protocol.md) now, and each is easy to change while nothing
depends on it:

- The reader refuses every control character except tab, line feed, and a
  carriage return before a line feed, in strings and comments too. A lone
  carriage return or an escape sequence would let later text overwrite what
  a reviewer sees in a terminal.
- A host's last label can't be `0x` followed by hex digits. The system
  resolver reads `0x7f.0.0.0x1` as `127.0.0.1`.
- The text in an `:attach` template is printable ASCII only, so a template
  can't add a header line.
- The canonical form mirrors the file as written. Two spellings of the same
  template hash differently.
- The reply to `declare` carries the task's `:env`, worked out by the
  daemon, so `grants run` doesn't read the file a second time.
- `register` takes a directory, like every other operation, and not an
  application's name.
- A machine's issuer gets its URL once. `grants init` asks for it the
  first time a grant needs a provider's trust, and `--issuer-url` there or
  `grants issuer --url` gives it without the question. An empty answer gets
  a name under `issuer.grants.invalid` with a random part.
- An `:http` grant reports `unsupported` until milestone 2 can seal a key.
- The launchd label and the code-signing identifier are
  `com.kirahowe.grants`. The name is still an open question.
- The Clojure library asks the gateway again before it reports that a
  grant isn't ready, so a REPL doesn't need a restart after `grants init`.
  It keeps the process's task in a namespace made at run time, which a code
  reload leaves alone.

The first session left one choice for the owner: the gateway refused any
request with an `Upgrade` header, and the JDK's own HTTP client sends one by
default. The owner took the fix in the second session. The gateway now lets
through an offer of `h2c` alone and refuses every other `Upgrade`.

Choices the second session made where the documents were silent:

- A value grant's one request is `GET` of `/value` after its segment, and
  its answer carries `Cache-Control: no-store`.
- `declare` sends a launcher the secret for each variable that points at a
  value grant, and lists the variables it couldn't set under `unset`.
  `grants run` prints those and starts the command anyway.
- A value is at most 64 KiB of UTF-8 text with no NUL. A key for an `:http`
  grant is at most 8 KiB of printable ASCII.
- The one task of a file with no `:tasks` is named `default`.
- `grants seal` reads from standard input when it isn't a terminal: all of
  it for one slot, a line for each of several.
- A sealed record names its key by the SHA-256 of the public point, and a
  record sealed to another key reports `not_sealed`.
- `grants init` reaches the daemon before it asks about a new project, and
  never changes the `.env` it reads.
- Starting from a `.env` leaves a live secret in the `.env`, because
  neither build can hold one. Open question 7 in the design asks whether
  that should change.

Three questions the second session left for the owner are 7, 8, and 9 under
"Open questions" in the design: live values in the unsigned build, presets
and a wide `:allow`, and a name for federation that isn't a vendor's.

Design input from horizon. The session working on horizon sent notes on
2026-11-11, at the owner's request, and the owner wants to discuss them
before anything changes. Horizon is no longer the Clojure application in
[use-cases.md](use-cases.md): it is local-first, with a Rust core, a
TypeScript interface, and two small Rust servers on Fly.io. It has no Plaid,
and its one provider is Anthropic. It asks for:

1. A production path for services that aren't Clojure. Its suggestion is to
   run the gateway beside the service, with the platform's workload
   identity standing where the enclave key stands on a laptop.
2. A sign grant beside the wrap grant, for signing reference data that
   devices verify.
3. A database credential for Postgres.
4. A clear line that grants issues to tasks and never to a product's
   customers.
5. The bound carried into production, so a live key in a platform's secret
   store shows up in review.

The notes are in the horizon repository at `docs/plans/notes-for-grants.md`.
Nothing built so far rules the first one out: the gateway asks for
credentials through one interface and signs through another, and neither
knows about the enclave.

Two decisions from the Anthropic check. [checks.md](checks.md) has the
measurements.

- How much overshoot is acceptable. A workspace's spend limit took over a
  minute to stop requests, and until then a task can spend what the rate
  limits allow. Lower rate limits on the workspace are a Console setting
  and haven't been tried. If they aren't enough, request budgets
  ([later.md](later.md)) come into the first version.
- How long a removed grant may keep working. Archiving a rule stopped new
  exchanges within a minute, but a credential already issued lasted until
  it expired, ten minutes later. The design doesn't yet say that a
  credential's lifetime is also how long removal takes.

## Things the other documents don't say

The notes from the last handoff about building still hold: sign again after
Go's linker, pass the Swift library in `CGO_LDFLAGS`, create enclave keys
"after first unlock", and the Anthropic CLI is `anthropics/tap/ant`. The
build script does the first three.

What the first session learned:

- `encoding/json/v2` refuses a duplicate key by default. An unknown key is
  refused only with `json.RejectUnknownMembers(true)`, and field names
  match exactly unless `json.MatchCaseInsensitiveNames(true)` is given.
- `http.Server.Shutdown` waits five seconds for a connection that has sent
  nothing yet. That is where a slow daemon stop comes from.
- `/dev/null` is a character device, so "is standard input a terminal" has
  to rule it out by name.
- A signal that a Go program ignores stays ignored in a command it starts
  afterwards. `grants run` starts its command first.
- Go's HTTP server answers `OPTIONS *` by itself, and guesses a
  `Content-Type` for a response that has none. The gateway turns both off.
- A Unix socket's path is limited to about 100 bytes, and Go's test
  directories can be longer. Tests that bind a socket make their own short
  directory.
- On this machine the system resolver returns IPv4 addresses in their
  four-byte form, so the gateway's refusal of IPv4-mapped IPv6 addresses
  doesn't catch ordinary ones.
- `clojure.pprint` derefs anything that implements `IDeref`. The library
  gives its references their own pprint method, or printing a config would
  declare a task.
- A blocking `SocketChannel` has no read timeout. The library closes the
  channel from a timer thread to get one.

What the second session learned:

- Go's standard library has HPKE as `crypto/hpke`, and it takes any
  `ecdh.KeyExchanger` as the private key. That interface is three methods,
  so a key in the enclave fits without the library knowing.
- A terminal in its ordinary mode passes on at most 1024 bytes of a line on
  macOS, and drops what is pasted past that. `grants seal` refuses a typed
  value of 1000 bytes or more and says how to pipe it.
- `encoding/json/v2` matches field names exactly, in tests too. A test
  struct with no tag for a lower-case key fails with "unknown object member
  name".
- Sealed values and provider ids are kept by the application's name, and
  the name comes from the file. Two test projects that share an `:app` see
  each other's sealed values. The Clojure tests give each project its own
  name for that reason, and the threat model lists it as part of gap 17.
- The fixtures' canonical forms can be checked again with a short Babashka
  script: read the file with `clojure.edn`, build the JSON, hash it. It
  reproduced the pinned hash of `r32-live-and-wrap.edn` before it was
  trusted for the new ones.
- `go test` served a cached result after a fixture changed. The fixtures
  are outside the Go module, which is the likely reason. Use `-count=1`
  after editing one.
- A subagent given one package and a written contract built `grants seal`
  and the library's value grants. Both were read line by line before they
  were committed, and both needed small fixes: a silent cut at 64 KiB of
  piped input, and an error with no code when something other than the
  gateway answers.

Where finance-aggregator's first-stage changes land. Paths are under
`backend/`, and the line numbers are as of 2026-11-11:

| File | What changes |
| --- | --- |
| `src/finance_aggregator/sys.clj` (49-104) | Add `grant` and `grant/fake` to the reader map |
| `resources/system/base-system.edn` (61) | `:client #grant :llm/claude` in place of the Keychain item's name |
| `src/finance_aggregator/system.clj` (217-236) | Pass the reference through, with no Keychain |
| `src/finance_aggregator/statement/llm.clj` (526-531, 548-552, 564-620) | Deref on every attempt, and build every URL from `:base-url` |
| `src/finance_aggregator/web/pages/statements.clj` (458-461, 498-503) | Recognise the library's error for a missing grant |
| `evals/resources/evals/registry.edn` (93-109), and `registry.clj` (110-116) | The same reference, or the evaluation runs break when the Keychain item goes |
| `env/test/resources/config.edn` | Replace each `#grant` with a `#grant/fake` |
| `src/finance_aggregator/plaid/client.clj` (33-47, 471-477) | Milestone 2: build the client from a reference, and make the sandbox guard read `:bound` |
| `test_utils/plaid_sandbox.clj` (29, 52-60) | Milestone 2: use the real grant when an issuer is there, and skip when it isn't |

Three facts about that application that are easy to forget: `bb dev` is the
live instance, it reloads changed code on every request, and its database
allows one writer, so anything that opens the real database has to run with
the server stopped. Try changes in a JVM on a copy first.

## Working rules

- **No keychain experiments in the owner's login session.** One crashed
  `securityd`, locked the login keychain, and took a restart to clear.
  [checks.md](checks.md) has the account. Anything that touches the keychain
  or raises a system prompt is a script the owner runs, or runs in a virtual
  machine or a separate account. Never kill a process while a system prompt
  it raised is showing. This session treated making enclave keys the same
  way, and left that test to the owner.
- **Never bind a fixed port in a test, and never install anything.** Every
  test listens on `127.0.0.1:0` and keeps the daemon's files in a temporary
  directory, through `GRANTS_DIR`. Nothing in the tests touches
  `~/Library`.
- **Give a subagent one package and a written contract.** The gateway and
  the Clojure library were each built by a subagent against an interface
  fixed first in code, and each was reviewed line by line before it was
  committed. Tell it to write nowhere else and to run no version-control
  command.
- **Count concepts.** The owner wants this simple in Rich Hickey's sense and
  easy to use. Before adding a guard, look for a concept to remove, and
  don't add one whose only job is to stop an attacker the threat model
  already concedes.
- **This is a jj repository.** Commit with `commitp`, by path, and run prose
  through the humanizer skill, as the project instructions say.

## Loose ends outside this repository

- `~/.claude-kira/settings.json` has become a plain file again and has
  drifted from the copy in `~/code/configs/claude`. That repository's README
  says what to do: copy the live file over the repository's copy, and link
  it back. On 2026-11-11 two `ask` rules for `jj tugp` were added to the live
  file, because the alias pushed without matching the rule for `jj git push`.
  The repository's copy doesn't have them until that sync is done.
- The Anthropic check left little behind. Three archived service accounts
  named `grants-spike`, and two archived issuers and rules, are still
  listed when archived ones are asked for. The admin login's profile and
  the rest of `~/.config/anthropic` are deleted, so `ant` is logged out.

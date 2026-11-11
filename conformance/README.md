# Conformance fixtures

These are the cases from [doc/vectors.md](../doc/vectors.md) as files. The
daemon's tests run them against the real reader and the real gateway. A
second reader of `grants.edn`, if one is ever written, has to pass the same
cases.

The cases for reading the file and for requests to the gateway are here. The
cases for tasks, for providers, and for reading a value are tests in the
daemon, named by their numbers in vectors.md.

## Reading the file

`file/cases.json` lists every case. Its `id` is the row in vectors.md, and a
row that names several inputs has one case for each.

A case under `read` names one `.edn` file and says what a reader does with
it:

- A file that is refused has a `reason` and a `line`. The reason is one of
  the codes in vectors.md. The line is the one the offending form starts on.
- A file that is accepted has a `hash`, and a `.json` file of the same name
  beside it that holds the canonical form. The `.json` file may end with one
  line feed, which the canonical form never does. A `segments` entry gives
  the URL segment for each grant it names.

A case under `hash` names two files and says whether their hashes are the
same.

Each refused file breaks one rule. Where it can't avoid breaking a second,
the rule in [doc/protocol.md](../doc/protocol.md) decides: the grammar is
checked over the whole file before the schema.

The canonical forms and hashes were checked against a second implementation
before they were pinned. A Babashka script read each accepted file with
`clojure.edn`, built the JSON by its own route, and produced the same bytes.

## Files an editor won't show faithfully

Some fixtures hold bytes that an editor hides or changes. Look at them with
`xxd`, and don't save them from an editor.

| File | What it holds |
| --- | --- |
| `r04-byte-order-mark.edn` | The bytes `EF BB BF` before the map |
| `r05-no-break-space.edn` | A no-break space, `C2 A0`, between `:app` and its value |
| `r07-lone-surrogate-raw.edn` | The bytes `ED A0 80`, which aren't UTF-8 |
| `r12-too-large.edn` | 257 KiB, most of it comment lines |
| `r33-bare-carriage-return.edn` | A carriage return, `0D`, with no line feed after it |
| `r33-escape-in-comment.edn` | An escape character, `1B`, inside a comment |

`.gitattributes` at the top of the repository stops git from changing line
endings anywhere under this directory.

## Requests to the gateway

`gateway/cases.json` holds the rows G1 to G41, O1 to O4, and H1 to H28 of
vectors.md. Each case is a request written as raw bytes, so it can carry
what an HTTP library won't send: a lower-case method, two `Host` headers, a
raw backslash, a byte above ASCII. The test fails if a row has no case or a
case names a row that doesn't exist. A row can have more than one case.

### The setup

`setup` states the standard setup of vectors.md as data:

- `file` names the `grants.edn` the task was declared from, here
  `gateway/grants.edn`. The test reads it with the real reader and checks
  that it agrees with the rest of `setup`.
- `app` and `task` are the task that `token` holds. `bad_token` is a token
  in the same format that no task holds.
- `grant` and `segment` are the grant most cases use, `g`. `host` and
  `rules` are its `:host` and `:allow`, with each method as it appears on
  the wire.
- `credentials` gives, for each grant the task lists, the header the issuer
  attaches and its value.

Every grant in the file is ready unless a case says otherwise. The file also
has a grant `bearer`, which attaches `authorization` where `g` attaches
`x-api-key`, and a grant `plaid/sandbox` that the task doesn't list. Its
`:attach` names are removed from every request, and its segment is refused.

### A case

`line` is the request line. These stand for parts of it, and of a header:

| Text | Stands for |
| --- | --- |
| `{P}` | `/t/<token>/g` |
| `{TOK}` | `token` |
| `{BAD}` | `bad_token` |
| `{PORT}` | the port the gateway listens on |
| `{OTHER}` | a port that isn't that one |

`headers` are header lines, sent in order and as written. Unless one starts
with `Host:`, the runner adds `Host: 127.0.0.1:{PORT}` after them. A case
with `no_host` sends no `Host` at all. The runner joins the line and the
headers with CRLF, ends them with an empty line, and then sends `body` as it
is. A chunked body is written out in the case, chunk sizes and all.

With `wait_continue`, the runner sends the body only after a `100 Continue`.
Without it, the body follows the header at once, and a case that declares a
length and has no `body` never sends one.

`problem` makes the issuer report that code for every grant: the grant
isn't ready.

`respond` is what the provider answers: a `status`, `headers` with one value
each, and a `body`. With `events`, the provider writes each event, flushes
it, and writes the next only after the client has read the one before. A
provider with no `respond` answers 200 with the body `ok`. A response with
no `Content-Type` in `headers` is sent with none.

`note` explains a case that differs from its row, or one that needs a word.

### What a case expects

`expect.status` is the status the client sees. `expect.continue` says
whether a `100 Continue` came before it, and is false when left out.

A refusal by the gateway has a `code`. The runner checks that the response
carries `Grants-Error` with that code, `Content-Type: application/json`, and
`x-should-retry: false` when section 3.9 of protocol.md says the code isn't
retried. It checks the body's shape, that the message starts with
`grants gateway: `, and that the body names the `task` and the `grant`
exactly when the case gives them. A refusal of `HEAD` has no body. The
provider must not have been contacted.

A request that Go's HTTP parser refuses has `"parser": true`. The response
must carry no `Grants-Error`, and the provider must not have been contacted.

A forwarded request has `upstream`, which says what the provider received:

- `method`, and `target`, the exact request target, byte for byte.
- `headers`, each received exactly once with this value. `host` is the
  `Host` the provider saw.
- `absent`, headers the provider must not have received, in any letter
  case.
- `body`, the exact body, and `content_length`, the length the provider was
  told. -1 means the body came chunked.

For every forwarded request the runner also checks that the provider
received exactly one request, its `Host` is `host`, it carries the grant's
credential from `setup` once, and it has no `User-Agent` the client didn't
send. The response must carry no `Grants-Error`.

`headers`, `absent`, and `body` directly under `expect` are what the client
must and must not see in the response.

For every case the runner checks that the gateway's log holds neither token
and no credential value.

### Where a case differs from its row

| Case | Row says | Case says | Why |
| --- | --- | --- | --- |
| G15, second case | 405 | 403 `bad_host` | The real HTTP/2 preface sends no `Host`, so the `Host` check refuses it first. The first G15 case sends a `Host` and gets 405 |
| G27 | 400 `bad_request_target` | The parser's bare 400 | Go's server refuses the escape `%zz` in a path before the gateway sees it |

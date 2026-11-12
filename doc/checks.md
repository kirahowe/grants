# What was checked

Status: 2026-11-12.

The [design](design.md) rests on claims about Apple's platform, two agent
harnesses, several providers, and the applications it has to serve. This
document lists each claim, what was found, and how carefully it was checked:

- **Tested** means it was run on the owner's machine on 2026-11-11: Apple
  silicon, macOS 27.2, Claude Code 2.1.322, Codex 0.167.1, Go 1.27.4,
  Swift 6.4.2.
- **Read** means a primary source was read: a vendor's documentation, or
  source code.
- **Open** means nobody has checked it.

Most of the testing was done by review agents working in parallel, each on
one area. Their findings were merged into the other documents.

## The Secure Enclave and code signing

| Claim | Result | How |
| --- | --- | --- |
| An enclave key can be used only by the signed program that created it | False. The enclave ties a key to the device. A second program with a different signature loaded the first one's stored key, signed with it, and unsealed with it | Tested with two ad-hoc-signed Swift programs, with the `swift` interpreter, and through Security.framework from C. Apple's engineers say the same on the developer forums (thread 804612) |
| A key kept in the data protection keychain is tied to its access group | True, and it needs a signing identity. An ad-hoc program gets a missing-entitlement error, and one that claims the entitlement is killed at launch | Tested. Apple's technotes TN3137 and TN3125 explain why: the entitlement has to be authorized by a provisioning profile |
| The data protection keychain works from a launchd agent in the user's session | Probably. Apple rules it out for daemons and ties it to a user context. Secretive's agent uses it as a login item | Read. Not tested for a plain launchd agent |
| An enclave key that needs a fingerprint can unseal data, not only sign | True. Both operations were refused without a fingerprint, and both are available on such a key | Tested up to the refusal. The path with a real fingerprint is open |
| A fingerprint key's stored form can be used by any program, given a fingerprint | True as far as tested: a second program got as far as "user interaction is required" | Tested. The owner-run script in `spike/touchid` finishes this check |
| One fingerprint can cover several enclave operations | Open | The same script, step 3 |
| A process can't attach to an issuer signed with the hardened runtime | True for an unprivileged process of the same user, and also true for a plain ad-hoc binary | Tested with `task_for_pid` |
| A plain ad-hoc binary resists code injection | False. It loaded a library named in `DYLD_INSERT_LIBRARIES`. The same binary signed with the hardened runtime ignored it | Tested. An ad-hoc signature can carry the hardened runtime flag |
| Go can reach the enclave | Yes, two ways. Through Security.framework it works, but restoring a key in a later process needs an attribute that isn't in the public headers. Through a small Swift library linked into the Go binary it uses CryptoKit's documented format | Both built and run. An ES256 signature made each way verified in OpenSSL |
| A key created "when unlocked" works for a background service | False. Creating one failed while the screen was locked. "After first unlock" worked | Tested, with the screen locked |
| Go and a native window can share a process | Yes. A window with a text view, a secure field, and a Touch ID view was built while the same process served HTTP | Built off screen. Not shown, and not driven by a person |
| A Touch ID prompt identifies who is asking | False. The prompt shows the calling program's name and a reason string that the caller supplies | Read, in the SDK headers |
| Existing Go libraries give a working enclave backend | Not for this. `sks` and smallstep's `mackms` make keychain keys that need entitlements, and neither can unseal | Read, in their source |

The signed build needs an Apple Developer Program membership (99 USD a
year), a Developer ID certificate, a provisioning profile that authorizes a
keychain access group, and notarization. The free tier's profiles expire
after seven days, which doesn't suit a daemon.

## Claude Code's command sandbox

Each test ran a headless session with generated settings, in a throwaway
project, against dummy files and servers.

| Claim | Result | How |
| --- | --- | --- |
| A denied path can't be read by a sandboxed command | True, for `cat`, Python, and Babashka | Tested |
| A read rule for the file tool is enforced only by the harness | False, in the useful direction. The same rule also became an operating-system denial for shell commands | Tested |
| Settings in the repository can't loosen settings passed at launch | True for the sandbox, once the launch settings forbid unsandboxed commands. Every loosening key in the repository was ignored | Tested |
| The repository can't run code outside the sandbox | False. Its session-start and tool hooks ran unsandboxed and read a denied file. It could also add its own MCP server to the allowed list | Tested. `--setting-sources user` stopped both |
| A loopback port listed as an allowed domain is reachable | Only for a client that sends loopback traffic through the proxy. The sandbox sets `no_proxy` for loopback, so `curl` connects directly and is blocked, and a JVM never uses the proxy | Tested |
| The gateway can be the sandbox's proxy | Yes. With a port set as the proxy, `curl`, `nc`, and a JVM all connected to it directly, and all three were refused on another local port. Other traffic arrived at that port as proxy requests | Tested |
| The setting that lets commands bind local ports is narrow | False. Its documentation says it lets commands connect to every local port | Read. Direct connections to one port were tested with it on |
| An unlisted Unix socket can't be reached | True | Tested |
| The login Keychain can't be reached from inside | False. A sandboxed `security` command read a dummy item. No setting denies it | Tested |
| SSH to a remote works inside the sandbox | False on macOS, by the documentation | Read |
| One macOS sandbox can start inside another | False. The inner one failed to apply | Tested with `sandbox-exec` |
| A copy-on-write clone makes a private dependency cache cheap | Yes. Cloning a 1.3 GB Maven repository took under three seconds | Tested |
| A second jj workspace is self-contained | False. Its store is a pointer into the main repository's directory. jj also keeps a repository's config under the home directory | Tested |

Open: what a sandboxed command can write among the project's own config
files, and whether the harness refuses a request to leave the sandbox. Both
were read in the documentation and not run.

## Codex's sandbox

Codex can run a command under its sandbox with no model call, so nearly all
of this was tested directly.

| Claim | Result | How |
| --- | --- | --- |
| A listed path can be denied | True, including files created later and links to a denied path | Tested |
| One loopback port can be allowed without the rest | False. The proxy drops the port from a rule, so allowing one port on an address allowed the others | Tested |
| The gateway can sit behind Codex's proxy | Yes over HTTP: given an upstream proxy, Codex's proxy forwarded allowed requests to it | Tested. HTTPS through that route is open, which is why the first version supports Claude Code only |
| A repository can't loosen the launcher's settings | False in a trusted project, where the repository's config merged into the profile and reopened denied paths. Marking the project untrusted for that launch fixed it | Tested |
| A custom profile protects `.git/hooks` and `.git/config` | False in this version, though the built-in profile does. Explicit entries closed them | Tested |
| The Keychain can't be reached from inside | False when the profile enables networking. Denying `~/Library/Keychains` blocked it | Tested |
| Codex can run against a local base URL with a placeholder key | Yes | Tested against a fake local server |

## Anthropic's federation

| Claim | Result | How |
| --- | --- | --- |
| It's available to an organization with one member | Yes. The sole owner's login was granted `org:admin`, and the service account, the issuer, and the rule were created through the API | Tested on 2026-11-11 with the hand check in `spike/anthropic-federation`, which every row below calls the hand check |
| A public key can be registered inline, with no endpoint to fetch | Yes. The issuer's URL was `https://issuer.grants.invalid/spike`, which resolves nowhere. Anthropic registered it and exchanged its tokens | Tested with the hand check |
| ES256 is accepted, and the header needs a `kid` | Yes. A token signed by another key under the same `kid` was refused | Tested with the hand check for ES256 and for the wrong key. A token with no `kid` wasn't tried |
| The setup endpoints refuse API keys | Yes. They need an admin's OAuth login | Read |
| A rule can require a fingerprint through a claim | Not safely. A rule sees a token's claims and not which key signed it | Read |
| An exchange needs only the token | False. It answers 400 without the rule's id or the organization's. It answered 200 without the service account's id, which the reference lists as required, and without the workspace's, which is needed only when a rule covers more than one. The issuer sends all four every time | Tested with the hand check |
| A signed identity token can be saved and used later | No. Under an issuer limit of 600 seconds, lifetimes of 601 and 7200 were refused and 600 was accepted. A token was also refused the second time it was presented | Tested with the hand check |
| A failed exchange says why | False. Every refusal is the same 401, and the reason is in the Console's history | Tested with the hand check: every refusal it provoked answered 401. The history page wasn't read during the run |
| An inline key is refreshed | Never. Replacing one takes an admin login | Read |
| `workspace:inference` covers Message Batches | Yes. Create, retrieve, list, results, and cancel all answered 200, and a batch of one request ran to the end. The scope's documentation still doesn't list them | Tested with the hand check |
| A workspace spend limit applies to federated credentials | Yes, a minute or so late. Requests billed at $1.20 went through in six seconds against a limit of $1, and the refusals began between 63 and 84 seconds after the limit was crossed. The default workspace can't have a limit | Tested on 2026-11-11 in a second run of the hand check |
| A spent limit stops everything | Nearly. Messages, creating a batch, and token counting, which is free, all answer 400 with `x-should-retry: false` and a message that says when access returns. The model list still answers, and so does the exchange, which issues a credential that is then refused | Tested with the hand check |
| The limit is enforced before a request is accepted | No. Until the refusals began, nothing stopped a request, so a task can overshoot by what the rate limits let it spend in that time. The organization's limit for `claude-opus-5-5` is 2,000,000 input tokens a minute, $8 a minute at list price. A workspace can be given lower rate limits in the Console | Tested with the hand check, except the lower rate limits, which are read |
| The usage report shows spending as it happens | No. It counted the hand check's request in the rule's workspace 30 minutes after it was made, and it hadn't caught up with the spending when the limit was already refusing requests | Tested with the hand check |
| A rule can mint a credential for a workspace it isn't enabled in | No. Every service account is an implicit member of the Default Workspace, but an exchange that asked for that workspace was refused, and a workspace header on a request changed nothing | Tested with the hand check |
| How long an exchanged credential lasts | At most twice what is left of the identity token's life, and no longer than the rule's `token_lifetime_seconds`. Identity tokens with 60, 120, and 300 seconds left got 118, 239, and 598 seconds under a rule set to 600 | Tested with the hand check. The rule's reference gives the same formula |
| Archiving a rule cuts its credentials off | Not at once. A new exchange was still accepted 27 seconds after the archive and refused at 47. A credential issued just before kept working until it expired ten minutes later, with its rule, issuer, and service account all archived | Tested with the hand check |
| An exchanged credential needs a beta header on `/v1/messages` | No | Tested with the hand check |
| The inference scope reaches Files or the admin endpoints | No. Files answered 403 and named the scopes that would do. The service account list answered 404 | Tested with the hand check |
| The official SDKs accept a base URL with a path prefix over plain HTTP | Yes for Python, TypeScript, and Java | Read, in their source. Not run |
| Claude Code works against a local base URL with a placeholder credential | Yes. It posts to `/v1/messages?beta=true` and retries on a 401 | Tested against a fake local server |
| Doing that keeps the subscription | No. With a placeholder credential the session is billed to whoever owns the credential the gateway attaches | Read |
| Claude Code can federate by itself | Yes, from a rule's ids and a file holding an identity token | Read |
| The Anthropic CLI installs with `brew install ant` | False. That installs Apache Ant. `brew install anthropics/tap/ant` installs it, as a cask from Anthropic's tap | Tested by installing version 2.9.0 |

## Other providers and platforms

| Claim | Result | How |
| --- | --- | --- |
| OpenAI accepts a custom issuer with an inline key | Partly. The route with an uploaded key set is documented for SPIFFE. For other issuers its guide says to contact support, and Codex's federation is a beta | Read |
| OpenAI accepts ES256 | Open. Only one example uses it | Read |
| Fly's identity is in a form Anthropic accepts | Yes. Its issuer serves a public discovery document and signs with RS256 | Tested by fetching it |
| AWS can trust an issuer on a laptop | Only one with a public address. Its page asks for a "publicly available" `https` URL, with a path allowed and no port, that serves a discovery document naming a `jwks_uri`. It lists ES256 among the algorithms it takes | Read on 2026-11-12. Not tried |
| Azure accepts ES256 | Not as a supported case. Its page says only RS256 is supported, and that other algorithms "may work, but haven't been tested" | Read on 2026-11-12 |
| Google Cloud can be given an issuer's key set as a file | Open. A search summary of its page says so. The page wasn't read | Open |
| A vendor that follows Vercel's guide fetches an issuer's keys | Yes. The guide verifies with `jose.createRemoteJWKSet` against `/.well-known/jwks` under the issuer, and OIDC UI's page says its verifier "discovers the issuer's JWKS" | Read on 2026-11-12, for the guide. OIDC UI's page came as a summary, and the verifier's source wasn't read |
| Such a vendor accepts an issuer other than Vercel's, and ES256 | Open. OIDC UI has a form for any OIDC issuer. No vendor's own implementation was looked at | Open |
| `grants issuer` reports what a provider would find at the issuer's address | Against a local TLS server, yes: nothing published, a document written for another address, a key set without the machine's key, a redirect, and a host that doesn't serve the document as JSON | Tested on 2026-11-12 by the command's own tests. Never run against a real host |
| Plaid takes its credentials as headers | The Java SDK sends both as headers and nothing in the body | Tested with plaid-java 35.0.0. Whether Plaid's servers accept headers on every endpoint is open |

## The gateway's building blocks

| Claim | Result | How |
| --- | --- | --- |
| Go's HTTP server normalizes a request path | False. It passes `..` through, and it shows `%2F` decoded in one field and raw in another | Tested with raw requests |
| Go's reverse proxy forwards only what it should | False for this purpose. A client's `x-api-key` and `Cookie` reached the upstream beside the attached credential, and so did a WebSocket upgrade | Tested |
| It streams server-sent events without buffering | True | Tested |
| Go's JSON decoder refuses a duplicate key | The original package keeps the last one and matches names without regard to case. `encoding/json/v2` refuses the duplicate | Tested |
| A general EDN reader is safe for a policy file | False. `clojure.edn` and the one Go library disagree on duplicate keys and unknown tags, and `clojure.edn` rewrites several inputs silently | Tested in Clojure, Babashka, and Go |
| A strict reader for the subset is small | Yes. One was written in about 300 lines of Go | Built, with a short fuzz run |
| A host whose last label isn't all digits can't be an address | False. The system resolver also reads hex labels as numbers: `0x7f.0.0.0x1` resolved to `127.0.0.1`, and `1.0x7f` to `1.0.0.127` | Tested with Go's `net.LookupHost` |
| A specific loopback bind can be taken by another process | Not on `127.0.0.1` while it's held. `::1` is separate and has to be held too. `localhost` resolves to `::1` first | Tested |
| Node's `fetch` sends `Origin` to a local server | No. It sends `Sec-Fetch-Mode` only | Tested |
| stripe-node accepts a base URL with a path | False. It takes a host, a port, and a protocol | Read |
| Babashka can open a Unix socket | Yes | Tested |
| A JVM's own HTTP client sends nothing the gateway refuses | It did. For a plain `http` URL, `java.net.http.HttpClient` offers an upgrade to HTTP/2 with an `Upgrade` header, and the gateway refused that header. The gateway now ignores an offer of `h2c` alone, and the client gets its answer in HTTP/1.1 with no setting. clj-http, which finance-aggregator uses, never offers the upgrade | Tested with a JDK client at its defaults against the built gateway, in the Clojure library's tests. clj-http read, not run |
| Go's standard library can seal to a key held in hardware | Yes. `crypto/hpke` implements RFC 9180 and takes an `ecdh.KeyExchanger` as the private key, which is three methods | Built, and tested with a software key. The enclave's side of it compiles and links and hasn't been run |
| A terminal passes on a pasted line of any length | False on macOS. A line in the ordinary mode stops at 1024 bytes | Read, in the SDK's `sys/syslimits.h`. Not tried with a long paste |
| The reader's canonical forms agree with a second implementation | Yes, for the accepted fixtures added on 2026-11-11. A Babashka script read each with `clojure.edn` and wrote the JSON itself. It gave the pinned hash for an older fixture first | Tested |

## The applications

| Claim | Result | How |
| --- | --- | --- |
| finance-aggregator has a separate production task | False. `bb dev` is the live instance | Read, in its config, tasks, and docs |
| Its Plaid calls are the eleven in the earlier use case | True | Read |
| Its Anthropic client reads the key for each request | False. It reads once per call and reuses it across retries | Read |
| website-admin's Worker already takes a base URL | False. Neither variable in the earlier use case exists in the code | Read |
| The owner's sessions run in a sandbox | False. No settings file enables one | Read |

## The home-directory experiment

Denying the whole home directory was tried on macOS with this profile, run as
`sandbox-exec -f nohome.sb <command>`:

```
(version 1)
(allow default)
(deny file-read* (subpath "/Users/kira"))
(allow file-read* (subpath "/Users/kira/code/projects/grants"))
(allow file-read-metadata (literal "/Users/kira") (literal "/Users/kira/code") (literal "/Users/kira/code/projects"))
```

| Command | Result |
| --- | --- |
| `git` (any command), `jj log` | Failed on `~/.gitconfig` |
| `jj config get user.name` | Returned nothing, with no error |
| `clojure` | Wouldn't start, at `~/.clojure` |
| `uv` | Couldn't open `~/.cache/uv` |
| `gh`, `docker` | Couldn't read their config files |
| `zsh -ic` | Started without the functions from `.zshrc` |
| `ssh -G`, `aws configure list`, `mise current` | Ran as if unconfigured |
| `java`, `bb`, `node`, `go version`, `python3` | Worked. All are installed outside the home directory |

Everything that broke was config or a dependency cache, which is why denying
the home directory is an optional tightening and not where an agent starts.

## What the testing itself broke

One test did damage, and it's recorded here because it bears on how the
signed build is developed.

A test of the older file-based keychain raised a system dialog. The test
process was killed while the dialog was pending, and `securityd`, the system
service that holds every keychain's unlock state, crashed at that moment. It
restarted with the login keychain locked. Every program that then read the
keychain queued an unlock prompt, the queue grew until the service crashed
again, and that repeated twelve times in half an hour until the machine was
restarted.

Three things follow:

- The issuer never uses the file-based keychain.
- Experiments with the keychain or with fingerprint prompts are written as
  scripts for the owner to run, or run in a virtual machine or a separate
  user account. `spike/touchid` is written that way.
- Many tools read their logins from the login keychain with the `security`
  command, Claude Code among them. Anything that leaves the keychain locked
  stops them all.

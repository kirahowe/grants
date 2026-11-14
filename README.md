# grants

An application's secrets, declared in a file that holds none of them, and
given to one task at a time. It is meant to replace a `.env` file or an
encrypted store.

The code for the first two milestones is written and passes its tests
against stand-ins for providers. The exchange with Anthropic was checked by
hand. The daemon hasn't run under launchd or with a key in the Secure
Enclave, and no application uses it.

- [`daemon/`](daemon/) is the issuer and the `grants` command, in Go with a
  small Swift library for the Secure Enclave.
- [`clj/`](clj/) is the Clojure library.
- [`conformance/`](conformance/) holds the test cases as fixtures.

The documents:

- [`doc/design.md`](doc/design.md) describes how it works.
- [`doc/plan.md`](doc/plan.md) says what to build, in what order, and how
  far the build has got.
- [`doc/handoff.md`](doc/handoff.md) has notes for whoever picks the work up
  next.
- [`doc/protocol.md`](doc/protocol.md) specifies the file format, the control
  socket, and the gateway, with test cases in
  [`doc/vectors.md`](doc/vectors.md).
- [`doc/threat-model.md`](doc/threat-model.md) explains what it protects,
  where the trust boundaries are, and what it leaves exposed.
- [`doc/use-cases.md`](doc/use-cases.md) works the design through three real
  applications.
- [`doc/checks.md`](doc/checks.md) lists the claims the design rests on and
  how each was checked.
- [`doc/later.md`](doc/later.md) keeps the parts that aren't planned yet.
- [`doc/prior-art.md`](doc/prior-art.md) surveys what other products and
  providers do.
- [`doc/attacks.md`](doc/attacks.md) collects real attacks the design has
  to consider.
- [`spike/`](spike/) holds small checks that answer questions the plan
  depends on.

## The idea

A `.env` file keeps an application's secrets in the clear, where anything
that reads the project's directory reads them all.
[`secrets`](https://github.com/kirahowe/secrets) keeps them in an encrypted
file that a single age key opens. That one key unlocks everything, and any
code running as the developer can get at it, including a coding agent.

With `grants` the repository holds `grants.edn`, which names each secret
and says what kind it is. It holds no values. A small local issuer, with
its keys in the Secure Enclave, answers for each one when a task runs.
There are three kinds, and each is the fallback for the one before:

- **Nothing stored.** The provider trusts the issuer's key. The issuer
  proves which task is asking, and the provider issues a credential that
  covers only that task and expires within minutes. Few providers offer this
  yet.
- **A key the task uses and never holds.** The provider has only long-lived
  API keys. One bounded key is sealed on the machine. The application sends
  its requests to a local gateway, which attaches the key and forwards them.
  This fits any key that travels in a header on an HTTPS request.
- **A secret the task reads.** A database URL, a webhook's signing secret, a
  key an SDK signs with. It is sealed on the machine and handed to the tasks
  that list it. It promises less than the other two, and the file marks it.

A Clojure application reads a grant through its config, with a `#grant`
reader literal. Any other program starts through `grants run`, which sets
the variables the file names.

The application's own stored data, such as a bank token, is planned to be
wrapped with a key that stays in the issuer.

## Starting

In a project that has a `.env`:

```
grants init                  # writes grants.edn from the .env and seals each secret
grants run -- npm run dev    # starts the application with them set
```

`init` asks what limits each secret at its provider, and nothing else. The
`.env` is left as it was, and `init` says which lines to delete once the
application works without them. [`doc/design.md`](doc/design.md) has the
rest.

There is no packaged build yet. `daemon/packaging/build.sh` builds the
command, and [`doc/handoff.md`](doc/handoff.md) says what has and hasn't
been run.

`grants` is a working title.

# grants for Clojure

This library is the client half of grants. An application's config refers
to a grant by name with `#grant`, and a deref of that reference returns the
URL and headers for a request. On a laptop the URL points at the local
issuer's gateway, which attaches the real credential. The process never
holds one.

The library is one namespace, `grants.core`. It needs Clojure,
`org.clojure/data.json`, and a JDK of version 16 or later for Unix sockets.

## Reading a config

Reading `#grant` does no I/O, so loading a config never touches the issuer.
With `clojure.edn`, pass the library's reader functions:

```clojure
(require '[clojure.edn :as edn]
         '[grants.core :as grants])

(edn/read-string {:readers grants/readers} (slurp "config.edn"))
```

`grants/readers` is `{'grant grants/grant, 'grant/fake grants/fake}`. Merge
it with any readers the application already has.

With Aero, define the two tags:

```clojure
(require '[aero.core :as aero] '[grants.core :as grants])
(defmethod aero/reader 'grant [_ _ value] (grants/grant value))
(defmethod aero/reader 'grant/fake [_ _ value] (grants/fake value))
```

A reference prints as it was written, `#grant :llm/claude`, with `pr` and
with `clojure.pprint`, and printing never derefs it. Two references to the
same grant are equal, so a config that is read again compares equal to the
one read before.

## What a deref returns

```clojure
;; config.edn
{:extraction {:client #grant :llm/claude}}

@(get-in config [:extraction :client])
;; => {:base-url "http://127.0.0.1:7465/t/gt1.../llm.claude"
;;     :headers  {"x-api-key" "grants-placeholder"}
;;     :host     "api.anthropic.com"}
```

Send requests to `:base-url` and merge `:headers` into each one. A grant
with a bound also has `:bound`, such as `:test`. Deref for each request and
don't keep the map.

The first deref of any reference makes the process a task. The library
finds `grants.edn` by walking up from the working directory, declares the
task on the issuer's control socket, and keeps that connection open for the
life of the process. A code reload, including a tools.namespace refresh,
keeps the same connection and the same URL. If the issuer restarts, the
library declares the task again with the same token, and the URL stays the
same.

A deref that can't produce a value throws `ex-info`. The message names the
grant and says what to run. The data has `:grants/code`, a string such as
`"not_registered"`, `"grant_not_in_task"`, `"no_file"` or `"no_daemon"`,
and `:grants/grant`, the grant's keyword. With no issuer running, a deref
fails within a few seconds and never falls back to a fake.

A grant that isn't ready is asked about again on every deref. Once
`grants init` has run in a terminal, the next deref works, with no restart
of the process.

The library's own requests to the gateway use HTTP/1.1 and no proxy. The
gateway speaks only HTTP/1.1. The JDK's `java.net.http.HttpClient` offers an
upgrade to HTTP/2 on every plain `http` URL by default, and the gateway
ignores the offer and answers in HTTP/1.1, so that client and hato work
without any setting.

## A secret the application reads

Some secrets can't stay behind the gateway, because the application has to
hold them: a database URL, a webhook signing secret, a private key. In
`grants.edn` that is a grant with the provider `:value`:

```clojure
;; grants.edn
{:app    "shop"
 :grants {:database-url {:provider :value :bound :test}}}
```

The owner puts the value on the machine with `grants seal :database-url`.
The config refers to it like any other grant:

```clojure
;; config.edn
{:db {:url #grant :database-url}}

@(get-in config [:db :url])
;; => {:value "postgres://app:...@localhost/app_test" :bound :test}
```

The map has the secret under `:value`, and `:bound` when the grant has one.
It has no `:base-url`, `:headers` or `:host`. The value is a string of any
UTF-8 text and may span several lines.

The library asks the gateway for the value at every deref and keeps none of
it, so a value the owner seals again shows at the next deref. Deref for
each use and don't keep the value either, or the process will go on using
the old one. An exception's message never holds the value or the task's
URL.

This kind of grant gives up the protection an HTTP grant has. The process
holds the secret, where for an HTTP grant it never does, so anything that
can read the process's memory, logs or error reports can read the secret.
A grant that goes through the gateway is the better choice whenever the
secret is a key that travels in a request header.

A test config puts a fixed value in its place with
`#grant/fake {:value "postgres://localhost/app_test"}`.

## Tests

A test config puts a fixed value where the grant would be:

```clojure
{:extraction {:client #grant/fake {:base-url "http://localhost:9999"
                                   :headers  {}}}}
```

A deref of `#grant/fake` returns its map and opens no socket or network
connection. A test that needs a real grant can call `(grants/issuer?)` and
skip when it returns false.

## Settings

| Setting | What it does |
| --- | --- |
| `GRANTS_TASK_URL` | The task's URL. When it is set, the library uses it and never opens the control socket. `grants run` sets it for the command it starts. |
| `-Dgrants.task` or `GRANTS_TASK` | The task to declare. Without either, the issuer uses the file's `:default-task`, or the one task of a file with no `:tasks`. |
| `-Dgrants.dir` or `GRANTS_DIR` | The issuer's directory, which holds `control.sock`. The default is `~/Library/Application Support/grants`. |

The system property wins over the environment variable.

## Running the tests

```sh
clojure -M:test
```

The tests build the daemon from `../daemon` with `go build`, so Go has to be
on the `PATH`. Each run starts its own daemons with their state in fresh
temporary directories, on ports the system chooses. They never use the real
issuer's directory.

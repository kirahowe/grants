# Conformance fixtures

These are the cases from [doc/vectors.md](../doc/vectors.md) as files. The
daemon's tests run them against the real reader. A second reader of
`grants.edn`, when production needs one, has to pass the same cases.

So far only the cases for reading the file are here. The cases for tasks and
for requests to the gateway arrive with the code they test.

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

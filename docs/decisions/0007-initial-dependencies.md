# 0007 — The initial dependency set

**Date:** 2026-09-20 · **Status:** superseded in part; accepted; `flate2`
decompresses through Debian's zlib since
[0039](0039-linked-against-debian.md), and since 2026-10-19 tar is read by
`atomos-oci`'s own reader (Q-205) — the hand-written reader this warns of,
held to Python's `tarfile`, GNU tar and the `tar` crate's writer for the
long names, PAX records and extended attributes it names, and fuzzed. `tar`
stays to write the tests' layers. `serde-saphyr` superseded by atomos's own
YAML reader, [0126](0126-atomos-yaml.md) (2026-12-20); `thiserror` and
`anyhow` superseded by atomos-error's `error!` and `Error`,
[0455](0455-atomos-error-makes-every-error-type-and-the-command-line-s-error.md)
(2026-12-31) · **Paragraphs:** §3, §4
· **Superseded in part by:** [0126](0126-atomos-yaml.md),
[0455](0455-atomos-error-makes-every-error-type-and-the-command-line-s-error.md)
(`thiserror` and `anyhow`) · **Amended by:**
[0135](0135-tar-and-zip-are-atomos-s-own.md)

Every direct dependency needs a paragraph saying what it does, why this one, and
what the alternative was (§4). These are the first four.

## `serde` (with `derive`)

**What it does:** the serialisation framework the whole Rust ecosystem shares.
Turns the schema types into something a format crate can fill in.

**Why this one:** there is no real alternative. Writing the deserialisation by
hand would mean writing it again for every schema field, which is precisely the
kind of repetition that goes stale silently.

**Alternative considered:** hand-written parsing from a generic value tree. It
loses the typed field names the completeness check in §7 relies on, and it makes
every field two places to change instead of one.

**C:** none. Pure Rust, proc-macro only at build time.

## `serde-saphyr`

**What it does:** deserialises YAML into serde types, with source locations in
its errors.

**Why this one:** `serde_yaml` is archived and `serde_yml` was abandoned, so the
obvious choice is gone. `serde-saphyr` is at 1.3.0 with 7.1 M downloads and was
updated this month, which clears §4's bar of maintained, widely used and proven.
It deserialises straight into typed structures rather than through a generic
`Value`, which matters: the `Value` detour is where field names and source
positions get lost, and §6 requires both to survive all the way to the module
that consumes the value.

**Alternative considered:** `noyalib`, kept as the fallback if the acceptance
test against the real schema fails (master prompt 4.3).

**C:** none.

## `thiserror`

**What it does:** derives `std::error::Error` implementations for library error
types.

**Why this one:** §6 requires typed errors in libraries and confines `anyhow` to
the CLI boundary. `thiserror` is the standard way to write those types without
the boilerplate obscuring what the error actually says.

**Alternative considered:** hand-written `Display` and `Error` impls. They work,
and they are noise in proportion to the number of error cases — which for a tool
whose error messages are a product feature is a lot of noise.

**C:** none.

## `indoc`

**What it does:** strips the leading indentation from a multi-line string
literal at compile time.

**Why this one:** the validation tests are exhaustive by §7, which means a great
many small YAML fixtures inline in test files. Without it each one either breaks
the surrounding indentation or is written as a run of `\n`-joined fragments, and
a YAML fixture whose indentation is hard to see is a bad fixture.

**Alternative considered:** fixture files on disk. They separate the input from
the assertion, which for one-case-per-test validation makes both harder to read.

**C:** none. Compile-time only.

## `clap` (with `derive`)

**What it does:** parses command-line arguments and generates the help text.

**Why this one:** it is the default in the Rust ecosystem by a wide margin, and
the help output is part of the product in the same way error messages are (§6) —
a hand-rolled parser produces a help text that drifts from the code the first
time an argument is added.

**Alternative considered:** `lexopt`, and hand-written parsing. Both are
reasonable for a two-argument tool; atomos is not one. The derive API also keeps
each command's arguments next to the type that consumes them, which is the same
reason the schema is typed rather than read out of a map.

**C:** none.

## `anyhow`

**What it does:** a boxed error type with context, for the place where errors
stop being handled and start being printed.

**Why this one:** §6 confines it to `atomos-cli` precisely so that it is
available where it helps — the boundary — and absent where it would paper over
a missing error type. It is the counterpart to `thiserror`, and the pair is the
ecosystem's settled answer.

**Alternative considered:** `eyre`. Equivalent in practice, less widely used.

**C:** none.

## `proptest`

**What it does:** generates inputs from a declared strategy, runs a property
against each, and shrinks any counterexample to the smallest input that still
fails.

**Why this one:** §7 names it directly, alongside `afl.rs`, and the two do
different jobs. Proptest runs inside every `cargo test` in under half a second
and reports a failure as a readable input rather than as a file of bytes; AFL
goes deep with coverage feedback and takes as long as you give it. The
shrinking is the part that cannot be had otherwise — a counterexample nobody
can read is a bug report nobody acts on.

**Alternative considered:** `quickcheck`. Older, no shrinking worth the name,
and `Arbitrary` derived from types rather than strategies written per property
— which is the wrong way round when the interesting inputs are *nearly* valid
files rather than arbitrary ones.

**Default features are off.** The `fork` and `timeout` features spawn processes
to contain a panicking case; nothing here panics on purpose, and §3 has
opinions about spawning.

**C:** none.

## `afl`

**What it does:** the runtime half of AFL++ for Rust — the loop that feeds
instrumented bytes to a target. The instrumentation itself comes from
`cargo-afl`, a developer tool rather than a dependency.

**Why this one:** §7 chose it over `cargo-fuzz`, because libFuzzer needs Rust's
sanitizer flags, which have never been stabilised, and §2 is not bent for one
tool.

**Where it lives:** `fuzz/`, a cargo project of its own outside the workspace.
It is never linked into anything the workspace builds, which is the whole
reason for keeping it out: AFL++ pulls a C toolchain into the *test*
environment, and §3's ban is about the build.

**Alternative considered:** `honggfuzz`. Comparable, less used with Rust, and
it would be a second thing to install for no gain over the tool §7 already
names.

**C:** AFL++ itself, built by `cargo-afl` at install time. Test environment
only; nothing it produces reaches an image.

## `zstd`

**What it does:** the Rust binding to libzstd, the reference implementation of
the zstd format.

**Why this one:** [decision 0008](0008-link-libzstd.md) settled that libzstd is
linked rather than rewritten, and this is the binding everything else in the
ecosystem uses. It bundles the C sources and builds them, so there is no
question of which libzstd the operator happens to have — which is the same
reason §3 draws its line at *invoking* a program rather than at C.

**Alternative considered:** `ruzstd`, which is a pure-Rust decoder and not an
encoder, so it does not do the job. Writing the encoder was the plan in
decision 0006 and is what 0008 reversed.

**Default features are off.** The ones dropped pull in a threading runtime and
a decoder for the legacy pre-1.0 frame format; nothing here asks for either.

**C:** libzstd, compiled from the bundled sources and linked. Nothing is
invoked, which is the half of §3 that did not change.

## `libc`

**What it does:** the declarations for the C library, so that a Rust program
can make the calls the standard library does not expose.

**Why this one:** `atomos-init` is PID 1 and its whole job is six calls the
standard library has no interface for — `mount(2)`, `finit_module(2)`, two loop
ioctls, `chroot(2)` and `execv(3)`. There is no alternative binding with any
standing; `libc` is what every crate that needs a syscall uses, and it is
maintained by the language's own project.

**Alternative considered:** writing the syscalls by hand with inline assembly,
which would remove the dependency and add a per-architecture assembly block
that nobody can test on the architectures they do not have. `rustix`, which is
a nicer interface over the same ground, was the other candidate; it would be a
larger dependency for a crate §5 says must stay small and independently
auditable, and it does not cover `finit_module` or the loop ioctls, so the
`unsafe` module would exist either way.

**Where it lives:** `atomos-init` only. §5 keeps that crate small, and this is
the one thing it cannot do without.

**C:** the platform's C library, which the binary is linked against in any
case. Nothing is invoked.

## `sha2`

**What it does:** SHA-256, which is the hash every cache key in the project is.

**Why this one:** it is the RustCrypto implementation, which is what the
ecosystem uses, is audited, and is pure Rust — so a cache key is computed the
same way on every machine without a C library in the path. §13 names SHA-256
specifically, so the choice is the implementation and not the algorithm.

**Alternative considered:** `ring` and `openssl`, both of which bring C and
both of which are aimed at protocol work rather than at hashing a few hundred
bytes per step. And writing it: SHA-256 is short enough to write and is exactly
the kind of thing §4 says to take rather than build — it is specified, widely
implemented, and a subtle mistake in it is invisible until two machines
disagree about a cache.

**Default features are on.** They are `std` and the assembly-free backend,
which is what we want; the optional `asm` feature is the one we are not taking.

**C:** none.

## `serde_json`

**What it does:** reads and writes JSON.

**Why this one:** registries speak JSON, and so do the build manifest and the
lockfile. It is serde's own JSON implementation, so the manifest types are
ordinary `Deserialize` structs rather than a second way of describing the same
shapes — which matters because `atomos-config` already describes its shapes
that way, and two idioms for one job is one too many.

**Alternative considered:** writing a parser. JSON is small enough to write and
is exactly what §4 says to take rather than build: it is specified, universally
implemented, and a subtle mistake in it shows up as a registry that works
everywhere except here. `simd-json` is faster and irrelevant — the documents
here are kilobytes.

**C:** none.

## `ureq`

**What it does:** makes HTTP requests, synchronously.

**Why this one:** §14 names it. The engine is synchronous with threads, and the
one place with network load is fetching container images — so what is wanted is
a client that blocks, not a runtime that has to be kept out of everything else.
`ureq` is that, and it is small enough to read.

**Alternative considered:** `reqwest`, which is the ecosystem's default and
brings tokio. §14 rules that out in as many words: an async runtime buys nothing
where the work is waiting on one download at a time, and costs a stack trace
that reads as a puzzle. Writing the client: TLS is not something to write.

**Default features are off, and what is taken instead matters.** Rustls without
its bundled certificate list, and the **platform verifier** for trust. A
vendored certificate bundle is a second trust store that ages on its own
schedule; the machine's own store is what its operator maintains and what every
other tool on the machine already honours. It also happens to be distributed
under a data licence the dependency policy would have to be widened for, which
is a lot of argument for a list we did not want.

**C:** none in the default path. The platform verifier uses the operating
system's certificate store through OpenSSL on Linux, which is the library every
process on the machine already links.

## `flate2` and `tar`

**What they do:** read the two formats a container layer arrives in — a tar
archive, gzip-compressed.

**Why these:** both are the crate everyone uses for their format, and both are
exactly what §4 says to take rather than build. gzip and tar are specified,
universally implemented, and a subtle mistake in either produces an image that
is almost right — a long file name truncated, an extended attribute dropped,
a hard link read as a copy. That is the failure mode worth paying a dependency
to avoid, and it is the opposite of the squashfs case
([decision 0005](0005-own-squashfs-writer.md)), where the general implementation
carried cases we will never hit and a defect in one of them.

`tar` is used for **reading only**, and for reading headers rather than for
unpacking: its `unpack` would write files and decide what to do about ownership,
and that decision belongs to the caller
(`atomos-oci::layer` hands a layer back as data). Running unprivileged nothing
can give a file to `root`, while the squashfs writer takes ownership as an
argument — so a build that never applies ownership to a filesystem still puts it
in the image.

**Alternative considered:** writing both. A tar reader is a weekend and a PAX
header parser is not; the extended attributes and long names live there, and
they are exactly what a hand-written reader gets wrong quietly.

**`flate2`'s default features are off**, and `rust_backend` is on instead: the
default pulls in `miniz` through C, and there is no reason to take C for a
decompressor that is fast enough in Rust for the one gigabyte a build reads.

**C:** none.

## `syn`

**What it does:** parses Rust source into its syntax tree, and walks it.

**Why this one:** it is the parser every procedural macro in the workspace
already compiles in (`serde_derive`, `thiserror-impl`, `clap_derive`), so
the version is the workspace's own and nothing new is fetched. A
development dependency of `atomos-modules`, it lets the module contract's
reverse check (M0.17) read every string the claims' derivation writes. That
covers the strings in helpers, in `match` arms and in macro arguments. It
tells a test module and documentation from code exactly, where a text
search took an id from a helper's parameter for none, and a `#[cfg(test)]`
module's closing brace for the end of the tests.

**Alternative considered:** a lexer of our own in the test, written for
comments, escapes, raw strings and character literals. It would be the
"half-fitting" code §4 warns of: right until the first raw string in a
place it did not expect.

**What dropping it would cost:** that check falls back to searching the
text, with the escape hatches it had.

**Default features are off:** `full`, `parsing` and `visit` are all it
reads with. `printing` and `proc-macro` are for writing macros.

**C:** none.

## Amended 2026-12-27: `serde_json` adopted as `atomos-json`

(jsonadopt, roadmap M3.104; the owner, 2026-12-20 ~07:05 and ~07:20, and
D-20261223-0309.) The JSON reader and writer every crate shared, the
`serde_json` crate as published, is atomos's own code since this date:
`atomos-json`, serde_json 1.0.157 taken in under rule 47 (CONTRIBUTING
§5d), kind `adopted`, trimmed to what the workspace calls and held to
every rule, its `unsafe` code replaced by safe code. `serde` stays the
interface the typed shapes are read and written through, a dependency as
published. No member names `serde_json`; it stays only as the oracle of
`atomos-json`'s tests -- the unchanged original its reading, writing and
speed are held to (D-20261226-1648) -- and in the lock beneath mdBook,
which the manual is built with. What the original links stays what the
adopted code links, each a direct dependency of `atomos-json`: `itoa`
writes an integer's decimal text, `zmij` a float's shortest text that
reads back to it, and `memchr` finds a string's end in a stream.

The canonical form of JSON (RFC 8785, the JSON Canonicalization Scheme)
is `atomos-json`'s too, `atomos_json::canonical`, for values of strings
and integers within I-JSON's exact range (RFC 7493 §2.2): a number with
a fraction or an exponent has no canonical text there, read or written,
so that the form needs no ECMAScript number formatting (decision 0314
§4). Its reader is the crate's one reader, held to the form's values and
then to the bytes the writer gives; the release document's model was its
first user and kept no reader of its own.

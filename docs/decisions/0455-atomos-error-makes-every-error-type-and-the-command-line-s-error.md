# 0455 -- atomos-error makes every error type and the command line's error with its context

**Date:** 2026-12-31 · **Status:** accepted; the owner's decision of
2026-12-27 (D-20261227-1953-2) that the foreign Rust libraries the list
names leave, the coordinator's ruling that the derive becomes a
declarative macro, not a procedural one of our own, built by the
ownerrors block (roadmap M3.404) · **Paragraphs:** §5d rules 22, 24, 39
and 46, §6 · **Supersedes in part:**
[0007](0007-initial-dependencies.md) (its `thiserror` and its `anyhow`)

## Context

Every library's error type was made by `thiserror`'s derive, and the
command line's error with its context was `anyhow`'s (decision 0007). The
owner's list of 2026-12-27 has both leave the members. CONTRIBUTING §5d
rule 46 forbids a procedural macro of the workspace's own, so the derive
cannot be rewritten as one; what stays is a declarative macro or the
three impls written out for every type.

## Decision

`atomos-error`, the one error crate, a leaf on nothing, makes both:

- `atomos_error::error!` declares an error type -- a struct or an enum
  written inside it as Rust is written anywhere -- and writes its
  `Display`, its `std::error::Error` and its `From` conversions from the
  declaration, by `thiserror`'s marks and only those the workspace used:
  `#[error("...", arguments)]` on the struct or each variant after its
  documentation, `#[error(transparent)]`, `#[source]` and `#[from]` on a
  field. A named field is bound by its name for the message; a tuple's
  fields that are no cause are the literal's positional arguments, in
  their order among themselves (`{0}` the first of them, which a cause
  never is), and `.0` among the arguments names any field by its place
  as `thiserror` did. A message computed
  from the value as a whole, or a type with generic parameters, has its
  `Display` written out beside the type; the macro then writes `Error`
  and `From` alone. A field marked `#[source]` may be an error, an
  `Option` of one, or a box or an `Arc` of a trait object; the macro's
  `source()` tells them apart by the compiler's choice of a method, since
  a declarative macro sees a field's type only whole.
- `atomos_error::Error` is the command line's error with its context, and
  `atomos_error::Context` gives `Result` and `Option` their `context` and
  `with_context`. Its `Display` is the outermost layer's, its alternate
  form and `said` the whole chain; it is made from any error, or from a
  message (`Error::message`), and read back by `downcast_ref` through its
  layers. `anyhow`'s `bail!`, `ensure!` and `anyhow!` are plain Rust: a
  `return Err(..)`, an `if`, an `Error::message(format!(..))` (rule 46: no
  control flow in a macro).

The messages stay word for word. `thiserror` and `anyhow` leave every
member; `ci/owners.tsv` bans both, their wrappers the foreign crates that
still bring them (GStreamer's bindings, handlebars and vello_common
`thiserror`, the manual's toolchain `anyhow`). The lint stage reads a
type the macro declares as its item (`atomos_conformance::syntax`), so
every rule that read a derived error -- the cause said once (C-ERROR-6),
the names (C-ERROR-3), the secret causes (C-ERROR-8) -- reads it as
before; C-ERROR-4 says what an error type is made by: the macro, no
`impl Error` by hand but the one listed file of `atomos-jinja`.

## Alternatives

- **The impls written out for every type**, no macro: about 2,000 types,
  each a `Display` with a `match`, an `Error` with a `source()` and its
  `From`s -- tens of thousands of lines of the same shape, files past the
  3,000 lines of §5d rule 10, functions past Clippy's length, and the
  cause said once only where every hand remembers it. The macro's
  expansion is that same code, so what it costs is its expansion alone,
  and it was measured: `cargo build --workspace` (atomos-zfs and
  atomos-pools, which need the sysroot, left out) on a build VM, each
  tree in a target of its own, the base `3bf724a9e80` with `thiserror`
  and `anyhow` against this tree, twice, in turn first:

  | Build | base, 1st / 2nd | macro, 1st / 2nd |
  |---|---|---|
  | clean | 192.1 s / 233.8 s | 166.6 s / 193.2 s |
  | after atomos-acme's `problem.rs` changed | 2.0 s / 2.4 s | 1.9 s / 1.4 s |
  | after atomos-dns's `lib.rs` changed | 18.2 s / 20.7 s | 7.9 s / 11.7 s |
  | after atomos-error's `lib.rs` changed | 23.3 s / 23.7 s | 10.9 s / 13.4 s |

  The macro is faster in every build: the derive no longer runs, its
  input parsed by `syn`, for each of some 2,000 types. Written out, the
  impls would spare only the expansion, which these figures already
  include, for the cost above; the macro stays.
- **A procedural macro of our own:** struck by the coordinator's ruling
  (rule 46).

## Consequences

A new error type is declared the way it was, inside `error!` instead of
under a derive. What the macro does not read -- a generic parameter in a
message, an `#[error]` on an enum as a whole -- is a `Display` written
out beside the type. Reversing it is a script over the declarations.

The command line's error moved from a crate cargo-deny allowed in
atomos-cli alone into atomos-error, which every member links, so the
fence moved with it: C-ERROR-10 refuses `atomos_error::Error`,
`atomos_error::Context` and the crate taken whole in every Rust file
outside atomos-cli and atomos-error, the tests' and the fuzz project's
too, and the crate called by another name, in a `use` or a manifest,
under which the rule would read neither. A library that wants a cause
of any type holds a
`Box<dyn Error + Send + Sync>` of its own error type's, never the command
line's. The coordinator ruled so on 2026-12-31, on the review of
ownerrors (its decision 1, option (a)).

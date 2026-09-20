# 0007 — The initial dependency set

**Date:** 2026-09-20
**Status:** accepted
**Paragraphs:** §3, §4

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

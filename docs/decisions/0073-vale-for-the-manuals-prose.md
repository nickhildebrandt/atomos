# 0073 -- Vale for the manual's prose

**Date:** 2026-12-13 · **Status:** accepted 2026-12-13, by the builder, as
the implementation of roadmap M14.5 · **Paragraphs:** §4, §8a, §10, §15

## Context

The design asks the manual's prose to be held to a written style -- the
Google developer documentation style as adapted for atomos -- and to one
terminology, the words a user meets in the program. A rule a person checks
by reading is a rule that holds on the pages they read. Vale is the tool
the design named; how it reaches the machines that run the checks was left
open.

## Decision

**Vale 3.31.0, the project's own release binary for Linux x86-64, pinned
by its SHA-256 in `ci/install-vale.sh`, which `ci/host-setup.sh` runs; the
`docs` stage (stage 1) runs it on `manual/src` and fails on every warning,
and fails where the Vale found is another version.**

### Provenance, by the evidence

- **Debian 13 packages no Vale** (`apt-cache policy vale`: none; nor
  lychee).
- **Built from source with Debian's Go it cannot be current**: trixie's
  Go is 1.24.4. Vale 3.12 is the newest whose `go.mod` asks no more
  (1.23.2); 3.13 asks Go 1.25.3, 3.28 onwards 1.27.3. Building 3.12 would
  pin the manual to a release a year and a half old, and building a new
  one would mean a Go toolchain from outside Debian, which is the same
  trust in the same upstream with a longer path.
- **So the release is taken, and checked three ways**: the SHA-256 of the
  archive as downloaded, the release's own `checksums.txt`, and GitHub's
  digest of the asset -- all three
  `78a1eb4c3ba135e90867cad31d4c3833aa14fb996a1ac1c8c15b1bdadf95c407`. The
  installer fetches over HTTPS with TLS 1.3 only and refuses the archive
  where one byte differs. Vale is MIT; it reads files and writes text, runs
  in CI only and is never part of anything shipped.

### The rules

- **`styles/Google`**, the Google style for Vale v0.8.0, vendored with its
  MIT licence: a style fetched by `vale sync` at check time would be an
  input from the network.
- **Adapted in `manual/.vale.ini`**, each with its reason there: British
  English (`styles/atomos/British.yml`), so the American spelling rules are
  off; no Oxford comma; no contractions anywhere, which Google allows.
  Spelling is off until a British dictionary is chosen and installed
  (`hunspell-en-gb` is the candidate), which is deferred, not dropped.
- **The terminology** is one file, `manual/terminology.yaml`: each term,
  its definition, the words not to use for it, and how the code writes it.
  `cargo xtask manual vocabulary` generates Vale's vocabulary and a
  substitution rule from it, and the glossary page is generated from it at
  build time; `check` fails where the generated files differ from it.

## Alternatives

- **No prose linter**: the style guide alone, checked in review, which is
  where a rule is first forgotten.
- **textlint, proselint**: Node and Python toolchains, and neither has the
  Google style.
- **Vale in a container**: podman is reserved, and an image is a larger
  thing to pin than one binary.

## Consequences

- A machine without the pinned Vale reports the check as skipped, which
  `--strict` makes a failure.
- Raising Vale is changing two lines in `ci/install-vale.sh`, with the
  hash read three ways again.

**Amended 2026-12-22** (roadmap M0.172, the block standardsdocs;
STD-STRUCT-15): Vale's vocabulary and substitution rule are written by
`cargo xtask generate vocabulary`, one of the generators of
`ci/generated.tsv`, each file opening with the mark `@generated`;
the stage-2 test of the product's part of `cargo xtask generate --check`
holds them to the terminology,
in place of `cargo xtask manual vocabulary` and the vocabulary step of
`cargo xtask manual check`.

# Contributing to atomos

This document is the contract for every change to this repository. It is not a
style guide and not a collection of preferences. Each paragraph below is
binding, and each one names the check that enforces it.

**A rule that is only prose is a rule that will be broken.** This project is
built mostly by AI agents under human supervision; the owner reviews direction,
not every line. That makes machine-enforceability the single most important
property of this document. If a paragraph here has no automated check behind it,
writing that check is part of the work, not a follow-up.

If you believe a rule is wrong, change it: open an entry in
[`docs/QUESTIONS.md`](docs/QUESTIONS.md) and get a decision from the owner.
Working around a rule is not an option.

---

## §1 Language

Everything in this repository is **English, without exception**: identifiers,
comments, error messages, CLI output, commit messages, test names, file names,
directory names, and the documentation under `docs/`.

There is no exempt path. A repository with a language boundary somewhere inside
it has no defensible boundary at all — the exemption always grows.

The reason is not preference. CLI output is part of the error-message contract
(§6) and is read by third parties. Beyond that, mixed-language source ages
badly: you end up with German identifiers wrapped in English APIs and nobody
can grep for anything.

Planning conversations with the owner are held in German. That is a property of
the conversation, not of any file.

**Enforcement:** the `contract` stage rejects non-ASCII letters anywhere in the
tree, with a narrow allowlist for proper names and unit symbols that must be
spelled correctly.

## §2 Toolchain and edition

Rust has no LTS. Only the most recent stable release receives fixes. Everything
below follows from that:

- **MSRV is the current stable Rust release**, pinned in `rust-toolchain.toml`.
  There is no separate, older MSRV to support — supporting one would mean
  running on a compiler that no longer gets security fixes.
- **Edition 2024.**
- Before starting work, check the installed toolchain. If it is older than
  current stable, install current stable with `rustup` and record it.
- **Never beta, never nightly.** No feature of this project may depend on an
  unstable language feature, an unstable library feature, or an unstable
  compiler flag. If something can only be done on nightly, it is either done
  differently or not done.
- Raising the toolchain is **its own commit with its own justification**, never
  a rider on a feature change. A toolchain bump changes the behaviour of every
  lint in the repository, and it must be possible to revert it alone.

**Enforcement:** CI reads `rust-toolchain.toml`, fails if the channel is not a
concrete stable version, and fails if that version is behind the current stable
release. The `contract` stage also fails on any `#![feature(...)]` attribute
anywhere in the tree.

## §3 `unsafe` and the no-C policy

Every crate except `atomos-init` carries `#![forbid(unsafe_code)]` at the crate
root.

`atomos-init` is the **single** exception, because it holds a clearly delimited
syscall module that cannot do its job without `unsafe`: `finit_module`, `mount`,
`MS_MOVE`, `chroot`, `exec`.

That crate carries `#![deny(unsafe_code)]` instead, and exactly one
`#[allow(unsafe_code)]`, on the syscall module, with a comment stating why.
`forbid` is deliberately not liftable from inside the crate by any `#[allow]` —
that is its whole purpose — so a crate cannot carry `forbid` and contain the
module at the same time. The strength that `forbid` would have given is supplied
by the check instead, which is why that check is not optional. See
[Q-004](docs/QUESTIONS.md).

In the syscall module:

- It is the only place in the entire workspace with `unsafe`. Not "the main
  place" — the only one.
- Every individual `unsafe` block carries a safety justification in the source:
  which precondition holds, why it holds, and what happens if it is violated.
  A comment that restates the call is not a justification.
- **No `unsafe` without a test that pins the precondition.** If the precondition
  is "the file descriptor is open and points to a kernel module", there is a
  test that fails when it is not.

### No C

No crate with a C component. No `*-sys` dependency. No `cc` build step. No
vendored assembly.

This is the rule most likely to be bent under pressure, because the convenient
crate for a given job often has a C core — compression, TLS, and cryptography
are the usual offenders. Bending it is not permitted; find a pure-Rust option,
shell out to a system tool, or build it (§4).

**This rule governs our Rust code, not the software in the image.** dnsmasq,
Caddy, PostgreSQL, systemd, and the kernel are C, and that is entirely fine. It
also does not govern tools that run only in the test environment (§22 of the
master prompt). We do not write C; we do not forbid it to the world.

**Enforcement:** `cargo-deny` carries a deny list covering known `*-sys` and
C-bearing crates and rejects them at any depth in the dependency graph. The
`unsafe` stage verifies that `#![forbid(unsafe_code)]` is present in every crate
root except `atomos-init`; that `atomos-init` carries `#![deny(unsafe_code)]`;
that exactly one hard-coded module path carries `#[allow(unsafe_code)]`; and
that every `unsafe` block is immediately preceded by a `// SAFETY:` comment.

## §4 Dependencies

The criterion is: **maintained, widely used, proven → take it. Otherwise build
it yourself.**

A dependency is accepted when it is actively maintained, broadly deployed, free
of C, and carries a compatible licence. A dead, exotic, or only-half-fitting
library is worse than our own code: it becomes our problem the first time it
breaks, without any of the ownership.

When you build it yourself, the bar is high. The result must be at least as good
as the reference, ideally better, demonstrated by:

- **Differential tests** against a reference implementation.
- **Fuzzing** at every parser boundary.
- **Measurement** wherever speed or size matters.

"I could write this in an afternoon" is not an argument for writing it. "This
crate is unmaintained and we would inherit its bugs anyway" is.

Every new direct dependency needs a paragraph in `docs/decisions/`: what it
does, why this one, what the alternative was, and what it would cost to drop it.

**Enforcement:** `cargo-udeps` fails on unused dependencies. `cargo-audit` fails
on known vulnerabilities. `cargo-deny` fails on incompatible licences, banned
crates, and duplicate versions of the same crate.
The `deps` stage fails when a direct dependency in any `Cargo.toml` has no
corresponding entry under `docs/decisions/`.

## §5 Workspace and dependency direction

All twelve crates are created on day one, even while empty. Cutting a grown
monolith into crates afterwards does not work — by the time you try, everything
depends on everything.

| Crate | Responsibility |
| --- | --- |
| `atomos-cli` | Commands, arguments, output; the only place `anyhow` may appear |
| `atomos-config` | Schema, parsing, validation |
| `atomos-engine` | Planner, composer, execution, sandbox |
| `atomos-modulekit` | Traits and helpers that modules use |
| `atomos-modules` | The module standard library |
| `atomos-cache` | Cache keys, backends (btrfs and tar) |
| `atomos-oci` | Fetching and unpacking container images |
| `atomos-image` | squashfs, initramfs, UKI |
| `atomos-testkit` | Test harness, QEMU, level hierarchy |
| `atomos-init` | PID 1 inside the image |
| `atomos-testd` | Assertion daemon inside the guest |
| `atomos-vault` | Secrets, keys, TPM |

Dependency direction is a rule the pipeline enforces, not an intention:

- `atomos-config` does not know `atomos-engine`. Configuration is data; it does
  not reach forward into execution.
- `atomos-modulekit` does not know a single concrete module. The moment it does,
  the SDK and its consumers are one unit and third-party modules become
  impossible.
- `atomos-modules` depends on `atomos-modulekit`, never the other way round.
- `atomos-init`, `atomos-testd` and `atomos-vault` depend on nothing from the
  build side. They run on the target system and must stay small and
  independently auditable.

A pull request that violates the direction is rejected by the pipeline, not by a
reviewer.

### Shipping

A single binary, statically linked against **musl**. `atomos-init`,
`atomos-testd` and `atomos-vault` are embedded with `include_bytes!`.
Installation is `cargo install`; no Debian package is needed.

**Enforcement:** the `contract` stage parses the workspace manifests and fails
on any forbidden edge. The rules live in one table in `ci/run-all.sh`, so adding
a crate means updating the table — a deliberate, reviewable diff.

## §6 Error handling

`thiserror` for library errors, `anyhow` **only** at the CLI boundary. No
`unwrap()`, no `expect()`, no `panic!` outside tests — except where a failure is
genuinely a programming error, and there with a message that names the violated
assumption.

### Error messages are a product feature

Every build error names:

- **where** it happened: which module, which step in the plan;
- **what** was expected and what was found;
- **which place in the YAML** is responsible, with file, line and column;
- **what the user can do**, when that is derivable.

This is not politeness. This project is built mostly by agents, and a message of
the form `build failed` costs half a session. Diagnosing it means re-running,
adding prints, and guessing — all of which is paid for in tokens and wall-clock
time.

The YAML source location must be carried through the **entire** path: parser →
validation → planner → module. A layer that loses provenance is a defect, not a
cosmetic shortcoming. Design your types so that dropping the span is awkward.

**Enforcement:** `clippy::pedantic` denies `unwrap_used` and `expect_used`
outside `#[cfg(test)]`. The `contract` stage fails when `anyhow` appears in any
crate other than `atomos-cli`. Validation tests assert on the rendered message,
including line and column, so a lost span breaks the build.

## §7 Tests

**No module without tests. No merge without a green pipeline. No exceptions.**

### The level hierarchy

| Level | What is proven |
| --- | --- |
| L1 | The mechanism works (unit test, pure logic) |
| L2 | The operating system accepted the setting |
| L3 | The setting is effective — the service actually behaves that way |
| L4 | The whole stack does what it should, in the running VM |

**Level 1 is never proof on its own.** Reading back the file a module just wrote
is a tautology: it tests that the standard library can write a file. Assert that
the system *reflects* the intent — run the live `hostname`, ask the service.

For anything that exposes ports, users, or files to the outside, **L3 or L4 is
mandatory**.

Where a module deliberately stops below the level it could reach, that decision
is documented in the module's own `Tests()` source with the reason.

### Further obligations

- **Pairwise testing** of configuration combinations instead of true
  permutations. A module with eight switches has 256 permutations and a handful
  of pairwise cases, and pairwise finds nearly every real interaction. This is a
  tool in `atomos-testkit`, not handwork per module.
- **Exhaustive validation tests.** Bad input is mandatory, not optional:
  missing fields, wrong types, contradictory settings, boundary values.
- **Multi-boot tests** are in the harness from the beginning, not retrofitted.
  First boot running exactly once, data surviving a restart, an update swapping
  the UKI without losing the settings YAML, rollback triggering.
- **Fuzzing** at every parser boundary, with a committed corpus that grows over
  time. The tools are **`afl.rs`** for coverage-guided fuzzing and
  **`proptest`** (with `arbitrary` for structured input) for fast bounded
  property tests that run inside every `cargo test`. `cargo-fuzz` is not used:
  libFuzzer needs Rust's sanitizer flags, which have never been stabilised, and
  §2 is not bent for it. AFL++ pulls a C toolchain into the **test environment
  only** — the instrumented targets are test binaries and never reach an image,
  so §3 is unaffected.
- **Every parser is a pure function** `&[u8] -> Result<T, E>`: no I/O, no global
  state. That is what lets one target serve `afl.rs`, `proptest`, and
  `cargo-fuzz` should the sanitizer flags ever stabilise. It is also why fuzzing
  a parser is cheap enough to do continuously.
- **Fuzzing without coverage feedback is not fuzzing.** Running inputs and
  having something inspect coverage between runs does not substitute: the
  feedback loop is per-execution and runs millions of times an hour. Nothing
  reproduces it from the outside.
- **The core is covered 100 %.** Core means: planner, cache-key derivation,
  composer expansion, configuration validation, unit rendering, UKI section
  layout.
- **Timeouts are assigned in categories**, not as one number. A unit test gets
  seconds; `apt-get` and `mksquashfs` legitimately run for minutes. A test
  without a category gets the strictest one.

### Expectations derived from the configuration

Every declaration in a configuration file is a claim about the finished system,
and every claim must be checkable. The builder derives a machine-readable
**expectation set** from the parsed model, and those expectations are checked at
three levels: purely, from the model, inside every `cargo test`; offline against
the built artefact; and against the image booted in QEMU, exercised from each
declared network including the ones that must be denied.

Three rules govern this and none of them is optional:

- **Negative expectations are derived as systematically as positive ones.** A
  rule that is only ever tested from the side that should succeed is not tested.
  "Reachable from `private`" also means *not* reachable from `guest`, from
  `external`, and not listening anywhere outside the proxy.
- **Completeness is enforced.** Every schema field either produces at least one
  derived expectation, or is listed in
  [`docs/unassertable-schema-fields.md`](docs/unassertable-schema-fields.md)
  with a stated reason. A field in neither place fails the build. Without this,
  derivation rots the first time the schema grows — invisibly, because nothing
  breaks when a new field is simply never checked.
- **The expectation set is deterministic** (§13) and is **embedded in the
  image**, so `atomos test <image>` works on an image this machine did not
  build.

A user may declare their own test modules in the configuration, bound either to
a named build step or to the fully booted system. They are written against the
same trait as any other module and **can fail the build**. A test that cannot
fail the build is decoration.

Full specification: section 23 of
[the master prompt](docs/planning/master-prompt.md).

**Enforcement:** coverage thresholds in CI, with the core paths at 100 %.
The `contract` stage fails when a module declares a port, user, or file without
at least one L3 or L4 assertion, and when a schema field has neither a derived
expectation nor an entry in the unassertable list. The `qemu` stage runs the L3
and L4 tests themselves, and the `fuzz` stage fails a target that has no
committed corpus.

## §8 Documentation

Documentation lives entirely under `docs/` and is a **densely cross-linked
Markdown brain**: walkable front to back, extremely detailed, every page
reachable from another. It is part of the product, not an appendix.

- Every module has its own human-readable page: what it does, which fields it
  accepts, what it requires, which ports it declares, which tests it brings,
  which pitfalls exist, and a complete example.
- **CI enforces this.** A module without a documentation page breaks the build.
  A schema field not mentioned in the documentation breaks the build.
- Full API documentation as well: every public item carries a doc comment.
  `#![warn(missing_docs)]` is an error in CI.
- **Dead links break the build** — internal links, anchors, and referenced file
  paths alike.
- The documentation is reachable from the CLI.

**Enforcement:** `cargo doc` with warnings as errors.
The `docs` stage verifies module-page coverage, schema-field coverage, and link
integrity.

## §9 Commits and Git

**Conventional Commits, machine-checked.** The reason is not taste: with agents
as authors, a checkable format is the only way to keep the history legible.

- **One commit, one thought.** No omnibus commits. If the subject needs an
  "and", it is two commits.
- The message says **why**, not only what — the what is in the diff.
- **Never a `Co-Authored-By` naming a model or an assistant. Never a reference
  to AI authorship in a commit, a pull request, or the source. Without
  exception.**
- **Every commit leaves the pipeline green.** There is no fixing it up in the
  next commit; a red commit in the history is a commit nobody can bisect past.
- The repository starts empty. Nothing is imported from v1. v1 remains readable
  as a reference and is cited where a solution is carried over, but no file,
  no history, and no commit crosses over.
- **v1 is not a compatibility target in any respect** — not the image format,
  not the configuration schema, not the CLI, not the on-disk layout. No v1
  artefact has to be readable, importable or convertible. If a design choice is
  defensible only by resemblance to v1, it is not defensible.

**Enforcement:** the `commit` stage validates the Conventional Commits format
and fails on any AI-authorship trailer or mention. `.githooks/commit-msg` runs
it before the commit exists; enable the hooks once with
`git config core.hooksPath .githooks`.

## §10 CI and quality tooling

**CI from commit 1.** Not from the point where it starts to pay off — from the
first commit, running against an empty tree.

The pipeline runs at least:

| Tool | Requirement |
| --- | --- |
| `cargo fmt` | Any deviation is an error |
| `cargo clippy` | `clippy::pedantic` as errors, no blanket exemptions |
| `cargo test` | Every level that runs without a VM |
| QEMU harness | The L3 and L4 tests |
| `cargo-deny` | Licences, duplicates, the no-C list |
| `cargo-audit` | Known vulnerabilities |
| `cargo-udeps` | Unused dependencies |
| Coverage | Hard thresholds, core at 100 % |
| Dependency direction | The rules from §5 |
| Documentation check | §8, including dead links |
| Commit format | §9 |
| Fuzzing | `afl.rs` on a schedule, `proptest` on every run, corpus committed |

A suppressed warning needs a justification on the same line. **`#[allow(...)]`
without a comment is an error.** The comment says why this specific case is
sound, not that the lint is annoying.

### One script

The pipeline is a single shell script, `ci/run-all.sh`, divided into stages:

| | |
| --- | --- |
| `ci/run-all.sh` | every stage in order, stopping at the first failure |
| `ci/run-all.sh --strict` | as above, but a skipped stage is a failure |
| `ci/run-all.sh lint docs` | those stages alone |
| `ci/run-all.sh --list` | the stages, in execution order |

The stages are `commit`, `contract`, `format`, `lint`, `unsafe`, `deps`, `docs`,
`unit`, `integration`, `coverage`, `fuzz`, `qemu` — cheap and fast first, so a
typo fails in seconds rather than after a QEMU boot.

There is no hosted CI configuration, and that is deliberate rather than
pending: the pipeline needs QEMU with nested virtualisation, which hosted
runners do not give us reliably, and the platform this will run on is being
built separately. Converting this script into a pipeline definition later is
mechanical — one call per stage, the same names, the same exit codes. Writing
the configuration now would be work thrown away.

A check that exists only inside a CI provider is a check nobody runs before
pushing. This one has nowhere else to live.

### Nothing disables itself silently

A stage that cannot run — no QEMU, no `/dev/kvm`, a tool not installed — reports
`SKIP`, is counted, and appears by name in the summary. **A run with skips never
reports itself as green.** The exit code says which of the three outcomes it was:

| Exit | Meaning |
| --- | --- |
| `0` | everything ran and passed |
| `2` | every executed stage passed, but something was skipped |
| `1` | a stage failed |
| `3` | usage error |

`--strict` turns every skip into a failure. **Release builds and the pipeline
use `--strict`.** Skipping is right on a developer laptop without nested
virtualisation; as a blanket behaviour it is wrong, because the skip will
eventually happen on the machine that matters and a green summary would hide it.

This applies to every stage that can self-disable — `qemu`, `fuzz`, `coverage`,
and anything added later. A check that ran and found nothing to inspect is not a
skip and is not counted as one.

**Enforcement:** the script itself. Stage output follows §6: a failure names the
stage, the file, what was expected, and what to do about it.

## §11 Licence

**Apache 2.0** for everything. Uniform, with no dual-licence construction.

The path there: GPLv3 was ruled out because its anti-tivoization clause
collides with Secure Boot and sealed devices — this project signs images and
seals keys to a TPM, which is exactly what that clause is aimed at. MIT was
ruled out because it lacks the patent grant that matters in an enterprise
setting. Apache 2.0 solves both.

Every file carries the licence header.

**Enforcement:** the `contract` stage fails on a source file without the
header. `cargo-deny` verifies that no pulled-in dependency carries an
incompatible licence.

## §12 The hardening maxim

This is the most important substantive paragraph:

> **As secure as is sensibly possible everywhere — kernel, operating system,
> services, network — but never so far that legitimate function or development
> work breaks.**

It follows that:

- **Hardening is not switchable.** There is no flag, no environment variable,
  and no YAML field that loosens it.
- **Hardening is the default, not an option.** Opening something up must be
  explicit and named. The default is closed.
- Where hardening breaks a legitimate function, the trade-off is **documented
  and argued**, not silently loosened. The argument goes into the documentation
  as a paragraph, with its reasoning.
- Every deliberate relaxation is a **named exception under §15**, never a quiet
  omission.

The background: cybersecurity is now hard law, not advice. The orientation is
**ISO 27001** — as a management standard it is not a product standard, but its
technical derivation is binding here:

- hardening not switchable,
- **SBOM mandatory** for every artefact,
- **signed artefacts**,
- **Secure Boot, dm-verity and TPM in the first release**, not a later one.

**Enforcement:** the external security scan of §22 of the master prompt runs as
part of `atomos build --test`, and a failed scan fails the build. Schema
validation rejects the attempt to expose DNS, DHCP, or NTP externally.
The `contract` stage fails when a generated unit template loses a directive from
the hardening baseline.

## §13 Reproducibility and cache

**There is no snapshot pinning.** Builds run against fast Debian mirrors, with
the packages that exist today. This is deliberate: security updates should flow
in without anyone maintaining a pin file, and a pinned snapshot is a pinned
vulnerability.

The price is that the same YAML can produce a different result on a different
day. That is not hidden — it is documented and made manageable by **recording
obligations**:

- Every installed package lands in `build.manifest.json` and in the SBOM with
  its version and checksum.
- The build timestamp is recorded.
- Any shipped image is therefore explainable after the fact, even though it is
  not bit-for-bit rebuildable.

### Cache key

`SHA256(parent || version || module_id || canonical_yaml || aux)`, as in v1 —
with one change. Instead of a global atomos version, a **per-module
`CACHE_EPOCH`** feeds in.

A global version invalidates every cached layer on every release, which makes
the cache nearly worthless; a per-module epoch invalidates only what actually
changed. Every behavioural change to a module must raise that module's epoch.
This is review-mandatory: whoever changes a module without touching its epoch
must justify why the behaviour is identical.

Both cache backends exist (btrfs snapshots and tar); the engine picks based on
the filesystem it finds.

**Enforcement:** the `contract` stage fails when a change to a module's source
does not raise its `CACHE_EPOCH` and the commit message carries no explicit
`CACHE_EPOCH-UNCHANGED: <module>` justification.

## §14 Runtime model

**Synchronous, with threads. No async, no tokio in the engine tree.** The engine
waits on processes, not on network I/O; an async runtime buys nothing here and
costs readability and debuggability. A stack trace through a synchronous call
chain is a stack trace; through an executor it is a puzzle.

The one place with network load is fetching container images. It is encapsulated
in `atomos-oci` — either with `ureq`, or with a locally contained runtime that
presents a synchronous interface outward. No async type crosses that crate
boundary.

The build runs **linearly** to begin with. Parallelism arrives only when a
measurement shows it pays, and then as its own, evidenced step.

The build sandbox is a shell-out to `unshare`, `newuidmap` and `newgidmap`. That
is the deliberate choice against our own namespace implementation, which would
have required `unsafe` and would have duplicated a well-tested tool.

**Enforcement:** the `contract` stage fails on `async fn`, `.await`, or an async
runtime dependency outside `atomos-oci`, and on a public `async fn` inside it.

## §15 Exceptions

There are exactly **three** granted exceptions, and all three are named here:

1. **The syscall module in `atomos-init` may use `unsafe`** (§3).
2. **The live installer system logs in automatically without a password** and
   runs the TUI as the payload of PID 1. Justification: the live system has no
   state, no secrets, and no network services; its only purpose is to show the
   installer. A login prompt in front of it protects nothing and only stops
   someone working with a USB stick.
3. **The rescue shell exists**, but is reachable only through an explicit kernel
   parameter (and is enabled automatically in `--test` runs).

A further exception comes into being only one way: you describe it in
`docs/QUESTIONS.md` with occasion, scope, risk, and alternative, and the owner
grants it. Until then, the rule applies.

**An exception you grant yourself is a rule violation.**

**Enforcement:** the `unsafe` and `contract` stages carry exactly these
allowlist entries and no others. Adding an allowlist entry is a visible diff in
`ci/run-all.sh`, which is the point.

## §16 Applicability

These paragraphs apply to every contribution, regardless of whether a human or
an agent writes it, and regardless of how urgent something is. They are not
suspended for a special case. "Just this once" is how a machine-checkable
contract becomes prose.

Anyone who believes a rule is wrong **changes it** — through an entry in
`docs/QUESTIONS.md` and a decision by the owner. Not by circumventing it.

---

## When this document is silent

Decide yourself, in this order of precedence:

1. **The seven principles** (see `docs/planning/master-prompt.md`, section 2).
2. **The hardening maxim** (§12).
3. **The schema maxim**: one must be able to see at a glance what is being
   built.
4. **The simpler path.**

Then: document the decision in `docs/decisions/`, log it as a question in
`docs/QUESTIONS.md` so it can be confirmed or overturned, and keep working.

## Asking instead of guessing

If something is missing, unclear, or contradictory: **do not guess and do not
build on suspicion.** Add an entry to `docs/QUESTIONS.md`, carry on elsewhere,
and do not wait for an answer.

Each entry has this shape:

| Field | Content |
| --- | --- |
| Number | `Q-001`, sequential, never reused |
| Date | Day of the entry |
| Area | Crate, module, or section of the master prompt |
| Question | One question, concrete, answerable |
| Context | What you built, what you hit, which place is affected |
| Options | The possibilities you see, with pros and cons |
| Your recommendation | Which one you would take, and why |
| Interim approach | What you do until the answer arrives, so work does not stall |
| Status | open / answered / obsolete |

Answered questions stay in the file, with the answer below them. When an answer
becomes a permanent rule, it additionally moves into this document or into the
documentation — `QUESTIONS.md` is a log, not a rulebook.

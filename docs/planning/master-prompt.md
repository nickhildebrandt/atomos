# atomos v2 — master prompt and contributing requirements

20 September 2026 · @Nick

---

## 0. Preliminary — how to use this document

This document is the complete and binding specification for the rewrite of
atomos in Rust. Everything in it is already decided; none of it is a proposal.

Your first action in the empty repository is to create `CONTRIBUTING.md` from
part II of this document. Code comes afterwards. The paragraphs in part II are
the core; you write them out with further nuance, but you do not delete or
soften any of them.

### What is binding

- **Part II** (the paragraphs) is non-negotiable. Where a paragraph is
  machine-checkable, it must be enforced in CI — what is not in CI counts as
  not existing.
- **Part III** (the functional requirements) describes the target system.
  Deviations require a decision by the owner.
- **Part IV** is the decision register. It explains why something is the way it
  is. Use it when a requirement seems senseless to you, before you ask.

### Collect questions instead of guessing

You work largely on your own. If something is missing, unclear, or
contradictory, do not guess and do not build on suspicion. Create
`docs/QUESTIONS.md` in the repository and record the question there. Carry on
elsewhere and do not wait for an answer.

Every entry has this shape:

| Field | Content |
| --- | --- |
| Number | `Q-001`, sequential, never reused |
| Date | Day of the entry |
| Area | Crate, module, or section of this document |
| Question | One question, concrete, answerable |
| Context | What you built, what you ran into, which place is affected |
| Options | The possibilities you see, with pros and cons |
| Your recommendation | Which one you would take, and why |
| Interim approach | What you do until the answer arrives, so work does not stall |
| Status | open / answered / obsolete |

Answered questions stay in the file, with the answer below them. When an answer
becomes a permanent rule, it additionally moves into `CONTRIBUTING.md` or into
the documentation — `QUESTIONS.md` is a log, not a rulebook.

### When this document is silent

Then you decide yourself, in this order of precedence: the seven principles
(section 2), then the hardening maxim (§12), then the simpler path. The decision
goes into the documentation as a paragraph and into `QUESTIONS.md` as a
question, so that it can be confirmed or overturned afterwards.

---

# Part I — master prompt

## 1. Assignment, goal, scope

Rewrite atomos from the ground up in Rust. The existing Go version was a proof
of concept; it is not ported, it is replaced. The quality target is production
readiness in an enterprise setting: a system you would put on a company network
without reservation.

The result is a fresh, empty Git repository. The history of v1 is irrelevant. v1
remains readable as a reference and is cited where a solution is carried over —
but v1 is never the benchmark for scope or quality.

### v1 is not a compatibility target in any respect

Not the image format, not the configuration schema, not the CLI, not the on-disk
layout. **No v1 artefact needs to be readable, importable, or convertible.**

This is stronger than "we are allowed to change things", and it is worth stating
plainly because it removes a whole class of argument: **if a design choice is
defensible only by resemblance to v1, it is not defensible.** v1 was a proof of
concept; being able to point at it proves nothing about whether a thing is
right. Where a v1 solution is genuinely good, the argument for it is why it is
good, not that it already exists.

### What belongs to the project

- The `atomos` CLI: build, verify, install, manage.
- The build engine: read the YAML, run modules, produce the root filesystem,
  pack the UKI.
- The module standard library: the prefabricated building blocks a system is
  described with.
- `atomos-init` as PID 1 in the image, `atomos-testd` as the assertion daemon in
  the VM, `atomos-vault` for secrets.
- The installer and the live system.
- The test infrastructure including the QEMU harness.
- The documentation.

### What explicitly does not belong

- **ts-auth is removed from the project.** It becomes its own, separate project.
  Everything in v1 that knew about it falls away without replacement:
  `internal/config/apps.go` and the schema parts `apps`, `domains`, `dyndns`.
- **atomos ships no applications of its own.** The boundary is sharp: atomos
  provides configuration helpers for third-party software — Caddy, PostgreSQL,
  dnsmasq, NetworkManager, nftables, Podman. It writes no services for the
  target system itself, apart from `atomos-init`, `atomos-testd` and
  `atomos-vault`.
- **No plugin ABI.** Modules are compiled in. Third parties should eventually be
  able to write their own modules, but that is a distant goal and must not bend
  the architecture today.
- **No Windows.** Linux on x86-64 is the target, nothing else.
- **No log daemon of our own.** journald suffices; see section 16.

### Who builds

The building is done mostly by AI agents. The owner supervises and advises; he
does not read every line. The most important property of this rulebook follows
from that: **it must be a machine-checkable contract.** A rule that exists only
in prose and is not enforced in CI will sooner or later be broken without anyone
noticing. So write the check that enforces it alongside every paragraph.

## 2. What atomos is, and the seven principles

> **Superseded in part 2026-12-24** (recordsconform): this section is overtaken
> in part by [decision 0054](../decisions/0054-zfs-the-one-filesystem.md),
> [decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md),
> [decision 0063](../decisions/0063-one-machine-type.md) and later decisions;
> where they differ, the decisions win. The UKI no longer carries the root
> filesystem: the system runs from two slots of its own on every boot disk,
> held by dm-verity (0061), and every image carries the installer, atomos
> Setup, which creates the pools (Q-370 as amended, recorded in 0054). The
> seven principles stand.

atomos turns a short YAML file into a single Unified Kernel Image (`.efi`)
containing the kernel, the initramfs, the complete root filesystem, the command
line and the OS metadata. UEFI boots this file directly. There is no GRUB, no
installation in the classical sense, no package management on the running
system.

### The seven principles

They apply to v2 unchanged. In any case of doubt they are the highest authority.

1. **The YAML describes a state, not a procedure.** The user says what the
   system should be, never in which steps it gets there.
2. **Modules are prefabricated building blocks.** Whoever describes a system
   selects; they do not program.
3. **Secure by default, and not switchable.** There is no flag that turns the
   hardening off.
4. **Modules compose.** A module can pull in other modules; the result stays a
   flat, traceable plan.
5. **Tests are inherited.** Whoever uses a module inherits its assurances
   without having to copy them.
6. **`atomos build --test` is the verification loop.** Building is done against
   QEMU with a daemon in the guest system, not against hope.
7. **Standard library first.** What many people need belongs in the standard
   library, not in every project.

### v1 as a reference

For comparison, so that you know the order of magnitude — **not as a target**:

| Metric | v1 (Go) |
| --- | --- |
| Lines of code | 23,367 |
| Test functions | 531 |
| Modules | 23 |
| QEMU acceptance tests | 6 |
| Direct dependencies | 9 |
| TODO / FIXME | 0 |

v2 will do considerably more in several places (installer, live system,
network, firewall, storage model, web apps). Expect correspondingly more code —
but not one line without a test and without documentation.

## 3. Order of work

Work in this order. Every phase has an acceptance criterion; a phase counts as
finished only when CI is green and the documentation for it exists.

**Phase 0 — foundation, before the first line of Rust.** Empty repository.
`CONTRIBUTING.md` from part II. `rust-toolchain.toml`. The CI script with every
check from §10, even while they run against an empty tree. The `docs/`
skeleton. `QUESTIONS.md`. Apache 2.0 licence. *Finished when `ci/run-all.sh`
passes end to end on a clean checkout of the empty workspace — with no failing
stage. It exits 2 rather than 0 until phase 2, because the cargo stages have no
workspace to run against yet, and that is reported rather than hidden.*

**Phase 1 — measurement tasks.** Work through section 4. Results as documents in
`docs/measurements/`, the decisions they support in `docs/decisions/`. *Finished
when the squashfs route and the YAML library are decided with evidence — the
squashfs route is settled (decision 0004), the YAML library acceptance test
remains.*

**Phase 2 — workspace.** Create all twelve crates, empty, with the enforced
dependency direction (§5). *Finished when a deliberately wrong dependency breaks
CI.*

**Phase 3 — schema 2 and `atomos-config`.** Redesign the YAML (section 8),
parsing, validation, error messages with source locations. *Finished when the
validation is exhaustively tested, bad input included.*

**Phase 4 — engine core.** Planner, composer expansion, cache-key derivation,
sandbox, cache backends. *Finished when the core is covered 100 % (§7) and a
plan is reproducibly derived from a YAML file.*

**Phase 5 — first bootable image.** `atomos-image` (squashfs, UKI),
`atomos-init`, a minimal system that reaches a console in QEMU. The squashfs
writer is our own (decision 0005) and is the largest single piece here; the
compressor behind it is a separate question, `Q-007`. *Finished when the boot
path runs through without intervention, and when unpacking our image reproduces
the source tree exactly, checked against `mksquashfs` as the oracle.*

**Phase 6 — test infrastructure.** `atomos-testkit`, `atomos-testd`, the QEMU
harness, the level hierarchy, multi-boot tests from the start. *Finished when
`atomos build --test` can run all four levels.*

**Phase 7 — module standard library.** In waves: first the basics (hostname,
timezone, keyboard, locale, package installation, files, users, systemd), then
storage, then services. *Finished when every module has level 3 or 4 tests and a
documentation page of its own.*

**Phase 8 — network and firewall.** Sections 11 and 12. This is the largest
functional block; do not plan it as an afterthought. *Finished when the bar set
in section 11 is backed by tests.*

**Phase 9 — storage, installer, live system.** Sections 9, 10, 18. *Finished
when an installation runs through completely in QEMU, including a reboot into
the installed system.*

**Phase 10 — update, slots, rollback.** Section 19. *Finished when a
deliberately broken update rolls back automatically, proven in a test.*

**Phase 11 — web app adapters.** Section 15, after the research. *Finished when
each of the seven adapters has been built with a real example project and
reached.*

**Phase 12 — security verification and polish.** Section 22, package discipline,
documentation complete, error messages reviewed.

Within a phase you may reorder. You may not skip phases.

## 4. Measurement tasks before the first Rust commit

Four things were deliberately not decided at the desk, because they deserve to
be measured. Measure them, write the result as a decision document into
`docs/decisions/`, and build afterwards.

### 4.1 squashfs: backhand versus mksquashfs

Compare the pure-Rust library `backhand` with the external tool `mksquashfs` on
a real root filesystem. Measured:

| Criterion | Why it counts |
| --- | --- |
| Size of the result | Feeds directly into the `.efi` size |
| Duration | Sits in every build loop |
| Bit-identity for identical input | Precondition for the cache |
| Fidelity of extended attributes | Capabilities and security contexts must not be lost |
| Hardlinks | A Debian root filesystem contains many |
| Sparse files | Size differences that matter |

The Rust library wins if it is at least level in every criterion. If it loses
clearly anywhere, take `mksquashfs` and encapsulate it behind the same trait, so
that switching later is one line.

**Done, and it produced a third answer.** `backhand` 0.25.3 lost, and not
narrowly: it silently writes wrong file contents for files sharing a leading
256 KiB block, it cannot express extended attributes or hard links at all, and
its zstd support pulls `zstd-sys`. `mksquashfs` is correct but is a C binary on
the host.

So neither option is taken. **atomos writes squashfs itself**, in Rust, for the
narrow subset it actually needs — see
[decision 0005](../decisions/0005-own-squashfs-writer.md). `mksquashfs` stays in
the test environment as the reference oracle, which is where a 20-year-old
correct implementation is most useful. The evidence for all of this is
[measurement 0001](../measurements/0001-squashfs-backhand-vs-mksquashfs.md).

### 4.2 Size limit of the `.efi` file — cancelled, already decided

This was planned as a measurement campaign across physical machines. It is not
an empirical question: the UKI lives on the EFI System Partition, an ESP is
FAT32, and FAT32 cannot hold a file of 4 GiB or more. Firmware can never be
asked to load a larger UKI because the file cannot exist in the place it would
have to exist.

**The limit is 4 GiB − 1 byte**, enforced as a hard build-time failure, and
there is no other size constant anywhere — no warning threshold, no vendor
table. See [decision 0002](../decisions/0002-efi-size-limit.md).

### 4.3 Acceptance test of the YAML library

`serde_yaml` is dead (0.9.34, repository archived), `serde_yml` likewise
abandoned. **serde-saphyr** is set. Before you build on it: take the draft of
the schema-2 YAML from section 8 and check whether the library reads it
completely, typed, and with usable error messages including source locations. If
it fails, `noyalib` is the fallback candidate; the decision then goes into
`QUESTIONS.md`.

### 4.4 Research into the web frameworks

For each of the seven frameworks in section 15: determine the official build and
operation route, not the one you think you know. The result is one page per
framework with the build command, the output directory, the runtime requirement,
the environment variables, and the question of whether a process must run or
static files suffice. The adapters come afterwards.

---

# Part II — CONTRIBUTING.md: the non-negotiable paragraphs

These paragraphs form the core of `CONTRIBUTING.md`. Write them out, add nuance
and examples, but do not change any content. Every paragraph comes with the
check that enforces it; where none is given, building one is your assignment.

## §1 Language

Everything in the repository is English: identifiers, comments, error messages,
CLI output, commit messages, documentation under `docs/`. Reason: the project
should later be open to third parties, and mixed-language source ages badly.

Planning with the owner happens in German. That is a property of the
conversation, not of any file.

## §2 Toolchain and edition

Rust has no LTS. Only the latest stable release receives fixes. It follows that:

- The MSRV is the current stable Rust version, pinned in `rust-toolchain.toml`.
- Edition 2024.
- Before starting work you check the installed toolchain. If it is older than
  current stable, you install that with `rustup` and record it.
- Never beta, never nightly. No function of the project may depend on an
  unstable feature.
- Raising the toolchain is its own commit with its own justification, never a
  rider.

State at the time of writing: Rust 1.98.1 (3 September 2026). Check for yourself
whether a newer stable has appeared since.

## §3 `unsafe` and the no-C policy

Every crate carries `#![forbid(unsafe_code)]`.

The only exception is a clearly delimited syscall module in `atomos-init` that
cannot do without `unsafe`: `finit_module`, `mount`, `MS_MOVE`, `chroot`, `exec`.
There:

- The module is the only place in the entire workspace with `unsafe`.
- Every individual `unsafe` block carries a safety justification in the source:
  which precondition holds, why it holds, what happens if it is violated.
- No `unsafe` without a test that secures the precondition.

**C libraries may be linked; external commands may not be called.** Linking an
established C library is permitted, including through a `*-sys` crate or a
`build.rs`: where a mature C implementation represents decades of work we would
not match, reimplementing it is not a goal worth its cost. Invoking an external
command is forbidden on every build path — everything the tool does, it does
inside its own binary, and a build must not depend on another program being
present on the machine.

A linked library is a dependency we pin, audit and ship. An invoked command is a
dependency we hope for.

*(This inverts the rule as originally written, which forbade linking C and
permitted invoking a C tool. The reversal is deliberate.)*

This applies to our own code, not to software in the image — dnsmasq, Caddy,
PostgreSQL, systemd and the kernel are C and entirely fine — and to build paths,
not to the test environment, where a reference implementation may be invoked as
an oracle.

## §4 Dependencies

The criterion is: maintained, widely used, proven → take it. Otherwise build it
yourself.

A dependency is accepted when it is actively maintained, broadly deployed, has
no C component, and carries a compatible licence. A dead, exotic, or
only-half-fitting library is worse than our own code.

When you build it yourself, a high bar applies: the result must be at least as
good as the reference, ideally better. To be demonstrated by

- differential tests against a reference implementation,
- fuzzing at every parser boundary,
- measurement where speed or size matters.

Every new direct dependency needs a paragraph in `docs/decisions/`: what it
does, why this one, what the alternative was. `cargo-udeps` removes unused ones,
`cargo-audit` and `cargo-deny` check vulnerabilities and licences on every run.

## §5 Workspace and dependency direction

All thirteen crates come into being on day one, even if they are empty at
first. Cutting a grown monolith apart afterwards does not work.

*(Twelve originally. The thirteenth, `atomos-keyring`, was added deliberately
when the runtime socket turned out to be a genuinely new responsibility rather
than something to hide in the vault — `Q-015`.)*

| Crate | Responsibility |
| --- | --- |
| `atomos-cli` | Commands, arguments, output; the only place for `anyhow` |
| `atomos-config` | Schema, parsing, validation |
| `atomos-engine` | Planner, composer, execution, sandbox |
| `atomos-modulekit` | Traits and tools that modules use |
| `atomos-modules` | The module standard library |
| `atomos-cache` | Cache key, backends (btrfs and tar) |
| `atomos-oci` | Fetch and unpack container images |
| `atomos-image` | squashfs, initramfs, UKI |
| `atomos-testkit` | Test harness, QEMU, level hierarchy |
| `atomos-init` | PID 1 in the image |
| `atomos-testd` | Assertion daemon in the guest system |
| `atomos-vault` | Secrets, keys, TPM |
| `atomos-keyring` | The runtime Unix socket: networks, WireGuard profiles, access |

The direction of the dependencies is a rule CI enforces, not an intention:

- `atomos-config` does not know `atomos-engine`.
- `atomos-modulekit` knows not a single concrete module.
- `atomos-modules` depends on `atomos-modulekit`, never the other way round.
- `atomos-init`, `atomos-testd`, `atomos-vault` and `atomos-keyring` depend on
  nothing from the build side; they run on the target system.

A pull request that violates this direction is rejected by the pipeline — not by
a reviewer.

Shipping: a single binary, statically linked against musl. `atomos-init`,
`atomos-testd` and `atomos-vault` are embedded with `include_bytes!`.
Installation via `cargo install`; a Debian package is not needed.

## §6 Error handling

`thiserror` for library errors, `anyhow` exclusively at the CLI boundary. No
`unwrap()`, no `expect()`, no `panic!` outside tests and outside places where a
failure is a programming error — and there with a message that says which
assumption was violated.

Error messages are a product feature, not a by-product. Every build error names:

- where it happened: which module, which step in the plan,
- what was expected and what was found,
- which place in the YAML is at fault, with file, line and column,
- what the user can do, where that is derivable.

This is not politeness. The building is done mostly by agents, and a message of
the kind "build failed" costs half a session. The source location from the YAML
must be carried through the entire path: parser → validation → planner → module.
A layer that loses the origin is a defect, not a cosmetic flaw.

## §7 Tests

No module without tests. No merge without a green pipeline. Without exception.

The level hierarchy from v1 is carried over:

| Level | What is checked |
| --- | --- |
| L1 | The mechanism works (unit test, pure logic) |
| L2 | The operating system has adopted the setting |
| L3 | The setting is effective — the service actually behaves that way |
| L4 | The whole stack does what it should, in the running VM |

Level 1 never counts as proof on its own. For everything that exposes ports,
users or files to the outside, level 3 or 4 is mandatory.

Further obligations:

- Pairwise testing of configuration combinations instead of true permutations.
  This avoids the combinatorial explosion and finds almost every interaction in
  practice.
- Exhaustive validation tests. Bad input is mandatory, not optional: missing
  fields, wrong types, contradictory settings, boundary values.
- Multi-boot tests are in the harness from the start, not retrofitted later.
- Fuzzing at every parser boundary.
- The core is covered 100 %. Core means: planner, cache-key derivation, composer
  expansion, configuration validation, unit rendering, UKI section layout.
- Timeouts are assigned in categories, not as one number. A unit test has
  seconds; `apt-get` and `mksquashfs` legitimately run for minutes. A test
  without a category gets the strictest one.

## §8 Documentation

The documentation lives entirely under `docs/` and is a cross-linked Markdown
brain in the manner of Obsidian: densely woven, walkable front to back,
extremely detailed. It is not an appendix but part of the product.

- Every module has its own human-readable page: what it does, which fields it
  knows, what it requires, which ports it declares, which tests it brings, which
  pitfalls there are, a complete example.
- CI enforces this. A module without a documentation page breaks the build. A
  field in the schema without a mention in the documentation breaks the build.
- In addition, complete code documentation: every public item carries a doc
  comment. `#![warn(missing_docs)]` is an error in CI.
- Dead links break the build.
- The documentation is reachable from the CLI.

## §9 Commits and Git

Conventional Commits, machine-checked. The reason is not taste: with agents as
authors, a checkable format is the only way to keep order.

- One commit, one thought. No omnibus commits.
- The text says why, not only what — the what is in the diff.
- Never `Co-Authored-By` with a model or assistant name. Never a reference to AI
  authorship in a commit, a pull request, or the source. Without exception.
- Every commit leaves the pipeline green. There is no fixing it up in the next
  commit.
- The repository starts empty. Nothing is imported from v1.

## §10 CI and quality tooling

CI from commit 1. Not from a point where it becomes worthwhile — from the first
commit.

The pipeline runs at least:

| Tool | Requirement |
| --- | --- |
| `cargo fmt` | Any deviation is an error |
| `cargo clippy` | `clippy::pedantic` as errors, no blanket exemptions |
| `cargo test` | Every level that runs without a VM |
| QEMU harness | The level 3 and level 4 tests |
| `cargo-deny` | Licences, duplicates, the no-C list |
| `cargo-audit` | Known vulnerabilities |
| `cargo-udeps` | Unused dependencies |
| Coverage | Hard thresholds, core 100 % |
| Dependency direction | The rules from §5 |
| Documentation check | §8, including dead links |
| Commit format | §9 |
| Fuzzing | Regularly, with a retained corpus |

A suppressed warning needs a justification on the same line. `#[allow(...)]`
without a comment is an error.

## §11 Licence

Apache 2.0 for everything. Uniform, without a dual-licence construction.

The route there was: GPLv3 was ruled out because the anti-tivoization clause
collides with Secure Boot and sealed devices. MIT was ruled out because it lacks
the patent clause that counts in an enterprise setting. Apache 2.0 solved both.

Every file carries the licence notice. `cargo-deny` checks that no pulled-in
dependency is incompatible with it.

## §12 The hardening maxim

This is the most important substantive paragraph. It reads:

> As secure as is sensibly possible everywhere — kernel, operating system,
> services, network — but never so far that legitimate function or development
> work breaks.

It follows that:

- Hardening is not switchable. There is no flag, no environment variable, no
  field in the YAML that loosens it.
- Hardening is the default, not an option. Whoever wants to open something must
  do so explicitly and by name.
- Where hardening breaks a legitimate function, the trade-off is documented and
  argued, not blindly closed off. The argument goes into the documentation as a
  paragraph, with its reasoning.
- Every deliberate relaxation is a named exception under §15, never a silent
  omission.

The background: cybersecurity is now hard law, not a recommendation. The
orientation is ISO 27001 — as a management standard it is not a product
standard, but its technical derivation is binding:

- hardening not switchable,
- SBOM mandatory for every artefact,
- signed artefacts,
- Secure Boot, dm-verity and TPM already in the first release.

## §13 Reproducibility and cache

There is no snapshot pinning. Builds run against fast Debian mirrors, with the
packages that exist today. This is intended: security updates should follow
without anyone maintaining a file.

The price is that the same YAML can deliver a different result on a different
day. This is not hidden but explicitly documented and made manageable through a
recording obligation:

- Every installed package lands in `build.manifest.json` and in the SBOM with
  its version and checksum.
- The time of the build is recorded.
- Every shipped image is therefore exactly explainable after the fact, even
  though it is not bit-for-bit rebuildable.

Cache key: `SHA256(parent || version || module_id || canonical_yaml || aux)`, as
in v1 — with one change. Instead of a global atomos version, a `CACHE_EPOCH` per
module feeds in. Every behavioural change to a module must raise its epoch. This
is review-mandatory: whoever changes a module without touching the epoch must
justify why the behaviour stays identical.

Both cache backends exist (btrfs snapshots and tar); the engine chooses by
itself according to the filesystem it finds.

## §14 Runtime model

Synchronous, with threads. No async, no tokio in the engine tree. The engine
waits on processes, not on network I/O; async runtimes buy nothing here and cost
readability and debuggability.

The only place with network load is fetching container images. It is
encapsulated in `atomos-oci` — either with `ureq` or with a locally encapsulated
runtime that looks synchronous from the outside.

The build runs linearly at first. Parallelism comes only when a measurement
shows that it pays off, and then as its own, evidenced step.

The build sandbox enters namespaces in-process and invokes `newuidmap` and
`newgidmap` — and nothing else — to map the subordinate uid range, because that
privilege is carried by a setuid bit rather than by any API. This is the fourth
granted exception in §15.

## §15 Exceptions

There are exactly three granted exceptions, and all of them are in this
document:

1. The syscall module in `atomos-init` may use `unsafe` (§3).
2. The live installer system logs in automatically without a password and runs
   the TUI as the payload of PID 1 (section 18).
3. The rescue shell exists but is reachable only through an explicit kernel
   parameter (section 17).
4. The build sandbox may invoke `newuidmap` and `newgidmap`, and nothing else,
   during sandbox setup — the uid-range privilege has no library form (§3, §14).

A further exception comes into being only this way: you describe it in
`QUESTIONS.md` with occasion, scope, risk and alternative, and the owner grants
it. Until then the rule applies. An exception you grant yourself is a rule
violation.

## §16 Applicability

These paragraphs apply to every contribution, regardless of whether a human or
an agent writes it, and regardless of how urgent something is. They are not
suspended for a special case.

Whoever considers a rule wrong changes it — through a question in `QUESTIONS.md`
and a decision by the owner. Not by circumventing it.

---

# Part III — functional requirements

## 8. The YAML: schema 2

A hard cut to `schema: 2`. v1 runs nowhere in production; there is nobody to
accommodate. The schema is redesigned and simplified, not carried over.

### The guiding principle

> One must be able to see at a glance what is being built.

The design rules follow from it:

- Flat where possible. Nesting only where it reflects a genuine belonging.
- Sensible defaults. What is almost always the same does not appear in the file.
- No second way to do the same thing. Every setting has exactly one spelling.
  Convenience variants are forbidden, even when they look friendly.
- No legacy. `apps`, `domains` and `dyndns` fall away without replacement
  (ts-auth is its own project).
- Every error message names file, line and column (§6).

### YAML stays

The alternatives were examined and rejected: TOML loses the visible nesting (a
pool example needs 34 lines there instead of 18, with position-dependent section
headers), JSON has no comments, HCL, Dhall, CUE and KDL bring a learning hurdle
without a return.

Library: serde-saphyr, typed, without a generic `Value` detour. Acceptance test
before building on it (section 4.3).

### What the schema must cover at minimum

| Block | Content |
| --- | --- |
| Basics | Schema version, name, description |
| System | Hostname, timezone, keyboard, locale (pulled in automatically) |
| Packages and files | What is installed and what is copied in |
| Users | Accounts, groups, keys |
| Storage | Pools and subvolumes (section 9) |
| Network | Logical networks and their roles (section 11) |
| Firewall | Rules per network pair (section 12) |
| Services | Caddy, PostgreSQL, containers, web apps |
| Domains | DynDNS, ACME, certificates (section 13) |
| Target | Installation or network boot (determines the first-boot behaviour) |
| Output | At the end of the file: UKI only, live image only, or both |

### The output block

New compared to v1 and deliberately placed at the end of the file, because it is
the last thing one wants to know when reading. It determines what a build run
produces:

- the UKI only,
- the live installer image only,
- both.

One build run, one cache tree. The UKI baked into the live image is bit-identical
with the one shipped separately. It is not built twice.

### Design assignment

Design the schema as the first substantive work in phase 3 and present it to the
owner as an example file, not as a type definition. A realistic, complete YAML
for a router with two networks, a web app and a database is the best test of the
guiding principle: if one cannot understand it in a single pass, the schema is
wrong.

## 9. The storage model

btrfs only. No other filesystem to choose from. No swap.

The root filesystem stays a RAM overlay from the UKI (section 17). btrfs
concerns the data partitions exclusively. As a result everything in the UKI is
stateless and may be replaced at any time.

### Pools and subvolumes

The YAML describes pools with minimum requirements — in particular the number of
disks — and subvolumes beneath them with their mount points. Several pools are
possible, for example `system` and `backup`.

In the installer the user only assigns real disks. The YAML contains no device
path and no serial number.

### `enforce_integrity` instead of RAID levels

The YAML contains no RAID level. Instead there is a per-pool switch
`enforce_integrity`.

When it is set, the pool requires at least a mirror across two disks — because
btrfs can heal a checksum error only if there is a second good copy. Detection
without repair is not integrity protection.

The concrete profile (RAID1, RAID10, depending on the disk count) is derived by
the installer. If a pool with `enforce_integrity` is assigned only one disk, the
installer refuses the installation. It does not warn; it does not do it.

### An ESP on every disk in the pool

The installer creates an EFI System Partition on **every** disk in the pool, not
only the first. A pool whose ability to boot depends on one particular disk is
not redundant, and redundancy is the whole point of the pool: without this, the
data survives a disk failure and the machine still does not start.

The layout check fails when a disk in the pool has no ESP, and equally when the
ESPs in a pool disagree — a different set of versions present, or a different
default version selected. The error names the disk and the discrepancy.
Otherwise the machine boots something different depending on which disk the
firmware picked, which is the hardest class of fault to diagnose. Full reasoning
in [decision 0003](../decisions/0003-esp-on-every-pool-disk.md).

### The layout checksum

From the canonical form of the layout — pools, disk count, profile, subvolumes,
mount points — a checksum is formed automatically.

It does not cover serial numbers or device paths. That is deliberate: a replaced
disk must not produce an incompatible layout.

The installer writes the checksum together with the disk assignment into a
manifest on the disk.

### What counts as a breaking change

Only a change to the storage layout. Everything else is stateless.

| Point in time | Behaviour |
| --- | --- |
| Build time | A notice when the layout deviates from a known predecessor (checked against the lockfile or cache) |
| Installation / update | A hard barrier. If the checksum deviates there is an explicit warning about data loss. Never silently |

### Encryption

Supported, tested and shipped — but it must be enabled explicitly, it is not the
default.

It sits at pool level, below btrfs. The other way round, checksums and
self-healing would be lost, and those are exactly the reason for btrfs.

The key lives in the TPM. A replacement key lives in the vault (section 20).

## 10. The settings YAML

There are two separate descriptions, and the separation is the whole concept:

| File | Answers | Applies to |
| --- | --- | --- |
| Image YAML | What is this system? | All machines alike |
| Settings YAML | Which machine does it run on? | Exactly this device |

The image YAML is built. The settings YAML comes into being at installation time
and lives on the disk.

### Content of the settings YAML

- Assignment of pool → real disks
- Assignment of logical network → real interface
- PPPoE credentials
- The layout checksum from section 9

All secrets go through `atomos-vault`, never in plain text in this file.

### Lifecycle

- It survives updates. An update swaps the UKI, not the machine binding.
- On update it is detected automatically; the user does not have to enter
  anything again.
- In the live installer it is selectable through the TUI, should several exist.
- The TUI also appears on a normal first start, not only in the live system. A
  device that boots its UKI directly without an installer needs the same way to
  set its machine binding.

### Export

There is an export command that writes out the settings YAML.

The reason is practical: if the disk fails, the entire assignment of pools,
interfaces and credentials is otherwise lost, and somebody sits on site and
reconstructs it. The export costs almost nothing and saves a whole working day.

The export contains no plain-text secrets. Where secrets are needed it exports
the references and, on explicit request, a separately encrypted store from the
vault.

## 11. Network

### The mental model

A network has exactly one role, and the role determines everything else:

| Role | Meaning | What is configured |
| --- | --- | --- |
| Participant | We hang off somebody else's network | DHCP client, static address or PPPoE |
| Provider | We are the network | Our own DHCP server via dnsmasq, with range and all options |

Networks carry logical names — `private`, `external`, `guest`. Never `eth0`. The
user describes networks; which socket that is, the installer decides.

### What a network may be

atomos covers the whole span: a point-of-sale terminal, a mobile laptop, a
large central server. Depending on the configuration it is a **consumer** of
somebody else's internet connection or the **provider** of its own networks.
*(Changed 2026-12-23 (roleout; D-20261223-0828, the owner: a kind of machine cannot be known and nothing is built on it): atomos knows no kind of machine; what a
machine does follows from what its configuration contains, Q-465.)*

- **A network can always be a VLAN**, and ideally is one as a matter of course,
  so that a switch can simply be plugged in. Several networks over one physical
  interface is then the ordinary case rather than a special one. The check step
  rejects duplicate VLAN ids.
- **Addressing is per network**: static, or by DHCP. For a network atomos
  provides, it runs the DHCP server and the DNS resolution itself, with that
  network's domain.
- **A client may sit in several networks** — a development machine, say. That
  flexibility is kept.
- **The role decides what is permissible at all.** A pure consumer has no
  forwarding, no DHCP server, and a practically empty network-to-network
  matrix. The check step's job is to stop such a machine becoming a router by
  accident.

### Technical substrate

- The backend is **NetworkManager**, for everything: interfaces, addresses,
  VLANs and WLAN connections — the last of which a mobile laptop image needs.
  *(Changed 2026-12-23 (roleout; D-20261223-0828, the owner: a kind of machine cannot be known and nothing is built on it): WLAN where a wireless network is joined,
  Q-466.)*
  No `/etc/network/interfaces`, no ifconfig-style handling, no hand-written
  interface files. The DHCP server and DNS stay separate services.
- Representable underneath: link aggregation (LACP), VLAN, PPPoE.
- The assignment of real interfaces to logical networks happens in the installer
  and lands in the settings YAML.
- IPv4 only. IPv6 is completely disabled as a stack — in the kernel, in
  NetworkManager, in every service. No half-disabled state in which something
  still listens on `::1`.
- Start ordering is not a topic of its own: systemd handles it, and services
  wait on a network target.

### NTP

Configured in a modern and secure way without the user having to do anything for
it.

If a DHCP server is active on a network, an NTP server is automatically provided
as well and announced through a DHCP option. That requires no additional
configuration in the YAML.

### The bar

> Everything a Unifi gateway or a common Cisco configuration can do in a small
> business must be expressible through the atomos YAML — including the complex
> cases, and backed 100 % by tests.

This is the largest functional block of the project. Do not plan it as a
sideline next to the modules, but as its own phase with its own design.

### Scope

The no-C rule from §3 applies to our Rust code. dnsmasq and NetworkManager are
written in C and are used entirely normally. We configure them, we do not
rewrite them.

## 12. Firewall

nftables only. No iptables, no compatibility layer, no `iptables-nft` wrapper.
One way.

### Defaults

Inbound denied. Outbound allowed. Inbound replies to previously outbound
packets allowed — which nftables needs stated explicitly, unlike systems that
do it for you. ICMP from outside, no. TCP and UDP are fine; everything else is
forbidden in principle. Between networks, nothing is allowed either.

### Rules per network pair

The YAML describes who may go where — as a relation between two named networks.
From that the module derives the router mode, the forwarding rules and the
address translation. The user writes no chains.

We do not model the whole of nftables, but this has to be extensively
configurable: which network may reach which, individual permitted clients,
security groups holding clients by IP and where applicable MAC address, and
access control lists.

### Precedence between the layers

**Network-to-network is the upper bound.** ACLs and security groups can only
narrow further within a path that is already permitted — never widen it.

That is what keeps "default deny" readable: nobody has to hold two rule sets in
their head and work out which wins. If the pair is closed, nothing below it can
open it.

**MAC addresses only work inside one layer 2 segment.** A security group that
writes MAC rules across a network boundary is an error, not a rule that
silently enforces nothing.

**Rate limits apply at every level** — per rule, per security group, per
client. Where several apply, each counts independently and the strictest bites
first. They are not summed.

### Rules never name an address

A rule refers to the internet interface symbolically, never to a concrete
public IP, so an address change leaves no window in which the rules are stale.
And because NetworkManager owns the interfaces, rules bind to stable
connection names rather than to device names like `eth0`.

### Port declaration by modules

The `PortDeclarer` principle from v1 stays: a module declares which ports it
needs. But:

> An opening must always name a network.

There is no blanket opening and no shorthand for it. Whoever wants to make a
service reachable says from which network. The default is closed.

### Hard schema limits

Three services cannot be opened outward at all. The attempt is a validation
error at build time, not a warning:

- DNS
- DHCP
- NTP

This is foot-gun prevention. An open DNS or NTP service is an amplifier for
attacks on third parties, and nobody does that on purpose. So it is not allowed
and then regretted, but made impossible from the start.

### Rate limiting as the default

Every shipped, reachable service gets a rate limit by default — without anyone
having to think of it:

| Service | Against what |
| --- | --- |
| DHCP | Request floods in our own network |
| DNS | Amplification and exhaustion |
| NTP | Amplification |
| SSH | Login attempts |

In addition there is protection against connection floods at the level of the
state table.

### What follows from it

Fail2ban is not needed. SSH allows key authentication only (section 20); sshd's
built-in throttling plus the nftables rate suffice. An additional service that
reads log files and writes rules would only be additional attack surface.

## 13. Reverse proxy, domains, certificates

### Reachability always goes through the proxy

When the YAML says an application is reachable from network X, that means: the
reverse proxy is reachable from X and forwards there.

The application itself never gets an open port of its own — unless that is
stated explicitly and additionally in the YAML. Without any statement it is not
reachable from outside at all.

This is one of the most important simplifications of the schema: one field
describes reachability, and there is no second way to accidentally open a port.

### One domain per instance

There is **exactly one domain per atomos instance**. It applies to every
interface and to DNS, it is the name of the instance itself, and it is
reachable from every network. Public and internal are the same name — either a
local FQDN or a public domain when the machine is publicly reachable.

Every subnet may carry its own subdomain. Those are **written out explicitly**
and never derived from the network name: a name that appears in DNS should
appear in the file.

### The public address

It comes from the PPPoE interface, or from an interface marked as the public
one. Two arrangements:

| Situation | Where the address comes from | How a change is noticed |
| --- | --- | --- |
| atomos is the router | directly, over PPPoE or the interface | immediately; it adapts by itself |
| atomos is behind somebody else's NAT | an external service | a periodic check, interval configurable |

The tool that determines and updates it is **written in Rust here**, although
finished dynamic DNS clients exist. Not out of preference: a third-party client
would be an external command at runtime, which §3 forbids.

When the external service is unreachable: keep the last known address and say
so loudly. Guessing a new one would be worse than being out of date.

### ACME: the HTTP challenge, and nothing else

**The DNS challenge is dropped entirely** — not implemented, not configurable,
not documented.

*(This reverses what this section said before, which recommended the DNS
challenge as the normal case. The reversal is deliberate; see
[the contradiction sweep](contradictions-2026-09-22.md), C-1.)*

Certificates go through the HTTP challenge, which needs a reachable port — and
that is then stated explicitly in the configuration rather than arranged
invisibly. Where 443 is open for the reverse proxy anyway, **TLS-ALPN-01** is
better, because it needs no additional port at all.

**ACME is not rebuilt.** Caddy is already the reverse proxy; atomos configures
it, and Caddy does certificate management and renewal. So: no DNS provider
APIs, no delegated zone, no `_acme-challenge` CNAME, no ACME client of ours.

On the port: Caddy cannot open an nftables rule for itself for the duration of
a challenge, so port 80 stays open. That is acceptable because Caddy serves
only `/.well-known/acme-challenge` there and redirects everything else to
HTTPS — the exposed surface is the challenge path. Narrowing the opening to the
validation window is welcome if it can be done cleanly, and is not a condition.

The consequence has to be stated rather than discovered: **a publicly trusted
certificate now always costs an open port.** So a configuration that asks for
one while exposing services *exclusively over WireGuard* is a contradiction —
no challenge can reach it — and the check step reports it as one.

### Internal CA

An internal certificate authority is created at build time.

- The root certificate can be extracted from the build result so that it can be
  distributed to clients.
- The private CA key goes into the vault and never into the image. An image is
  stateless and replaceable; a CA key must not be.

### mTLS and access certificates

A client certificate as an access requirement must be expressible in the YAML.
Caddy can do it; the module makes it sayable.

### Caddy hardening

Every Caddy configuration produced by atomos comes with the following by
default:

- rate limiting,
- size limits for requests,
- timeouts against slow attacks,
- modern TLS settings,
- security headers,
- no directory listing,
- no version banner.

## 14. The module catalogue

### Inventory from v1 (23 modules)

`kernel-install` · `hostname` · `timezone` · `keyboard` · `locale` (pulled in
automatically) · `apt-install` · `file-copy` · `btrfsmount` ·
`persistent-volume` · `postgres` · `secret-vault` · `caddy` · `reverse-proxy` ·
`static-web` · `users` · `systemd-units` · `systemd-service` · `systemd-timer` ·
`podman-base` · `container-image` · `podman-pod` · `podman-container` · `tests`

### What changes

| Module | Change |
| --- | --- |
| `reverse-proxy`, `static-web`, `postgres` | Stay, but without any knowledge of ts-auth |
| `podman-base`, `container-image` | Largely dissolve (see section 16) |
| All service modules | Declare ports, but an opening always names a network (section 12) |

### New modules

- Firewall (nftables) — section 12
- Network (NetworkManager) — section 11
- Domain (DynDNS + ACME) — section 13
- Journal — section 16
- Web app with framework adapters — section 15

### The module trait

In v1 there were 55 unchecked type assertions at the module boundary. That
disappears: a typed trait plus a generated erasure adapter. The adapter is
generated, not hand-written, so that the typing is not punched through at some
forgotten place.

### The FirstBoot trait

Replaces the four hand-written oneshot units from v1. The rule behind it is more
important than the mechanism:

> As much as possible at build time. Everything hardware-related in the
> installer. For the first start only what belongs nowhere else remains.

Exactly two things remain for the first start:

1. The one-time creation of empty data areas — for example the PostgreSQL data
   directory on the data partition.
2. Machine-own keys that must never come from an image: machine ID, SSH host
   keys.

Everything else is a sign that something was missed at build time.

Behaviour on network boot: there is no installer there. So the YAML states the
target — installation or network boot — and the trait follows it:

| Target | Behaviour |
| --- | --- |
| Installation | Once, with a marker on the disk |
| Network boot | On every start, because there is no persistent state |

## 15. The web app module

One module with adapters for seven frameworks: Svelte, SvelteKit, Vue, Nuxt,
React, Angular, Next.js.

### Basics

- Node in the current LTS, installed system-wide.
- The build happens at build time, not on the running device. The target system
  has no npm directory and no toolchain.
- If a process runs, then in a hardened systemd unit following the rules from
  section 16.
- The application registers with the reverse proxy and gets no open port of its
  own (section 13).

### Rough division in two

| Group | Frameworks | Operation |
| --- | --- | --- |
| Static | Svelte, Vue, React, Angular | Caddy serves the built files directly. No process |
| Server-side | SvelteKit, Nuxt, Next.js | Node unit behind the proxy |

This division is the expectation, not the result. It may shift through the
research — for example if a framework can do both depending on the adapter.

### The research assignment

Before an adapter comes into being, you determine the official route for each of
the seven frameworks. Not the one you think you know — the frameworks have
changed in this area several times.

The result is one page per framework in `docs/` with:

- the official build command,
- the output directory,
- the runtime requirement (process or not),
- the necessary environment variables,
- the recommended adapter or output mode, where the framework knows several,
- peculiarities when operating behind a reverse proxy.

### Acceptance

Every adapter is built with a real example project and actually called in the
QEMU test. An adapter that works only in theory counts as not existing.

## 16. Containers, journal, systemd units

### Containers get leaner

The container model from v1 is simplified considerably:

- Either a single container, or several containers in a pod with their own
  network. There are no more cases than that.
- Images come exclusively from a normal registry. Nothing is built locally.
- Podman generates the systemd units through Quadlet. We do not write them
  ourselves.

With that, `podman-base` and `container-image` largely dissolve.

> Note for implementation: a container reaches the host's PostgreSQL Unix socket
> only if it is explicitly passed in through Podman. The module must be able to
> do that, otherwise the socket-only rule from section 20 is unusable in
> container setups.

### The journal module

A Rust log daemon of our own was considered and rejected. journald can do it,
and there is no reason to rebuild it.

Instead there is a module that is applied automatically and configures journald
correctly:

- persistence across reboots,
- size limits,
- retention period,
- making sure everything lands there: kernel, services, containers,
- a forwarder for software that stubbornly writes to files.

No logrotate. A second mechanism for the same task is exactly the kind of
double route the project avoids.

The evaluation web app planned for later attaches directly to the journal. No
Rust component of our own comes into being in the core for it.

### systemd units

Here a sharp division in two applies, and it is important:

| Kind of unit | Treatment |
| --- | --- |
| Shipped by Debian | Leave untouched. Whoever overrides them breaks package updates |
| Generated by atomos itself | Harden hard |

For self-generated units (web apps, containers, own services) at minimum:

- no write access to the system,
- private directories,
- no new privileges acquirable,
- restricted system calls,
- a separate user per service.

Where hardening genuinely breaks a service, §12 applies: document the trade-off,
do not silently omit it.

## 17. Boot and init

> **Superseded in part 2026-12-24** (recordsconform): this section is overtaken
> in part by [decision 0054](../decisions/0054-zfs-the-one-filesystem.md),
> [decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md),
> [decision 0063](../decisions/0063-one-machine-type.md) and later decisions;
> where they differ, the decisions win. The root filesystem no longer lies in
> memory: it is a squashfs on a slot partition held by dm-verity (0061, which
> supersedes [decision 0002](../decisions/0002-efi-size-limit.md) and with it
> the 4 GiB bound below); no machine boots over the network and every machine
> has a slot (0063, Q-404).

### The RAM overlay stays

The root filesystem lies as a zstd-compressed squashfs in memory. The kernel
decompresses only the blocks actually requested — in practice a third to a
quarter of the total. A tmpfs sits on top as the write layer.

At build time a high compression level is used. Build time is cheap, `.efi` size
is expensive.

The model has two advantages beyond elegance:

1. A disk failure does not bring the system down. A router keeps running even if
   the data disk dies.
2. Network boot works without a special route, because everything is in the
   image anyway.

The size limit is 4 GiB − 1 byte, set by FAT32 on the EFI System Partition and
built in as a hard build-time failure. It is not measured and not
vendor-specific; see [decision 0002](../decisions/0002-efi-size-limit.md).

### atomos-init

PID 1 in the image. The only component with `unsafe`, strictly encapsulated
(§3): `finit_module`, `mount`, `MS_MOVE`, `chroot`, `exec`.

### Failure behaviour: no shell

The behaviour from v1 is reversed. If the start fails:

1. A clear error message on the console — what failed, in words, not as an error
   number.
2. An entry in the journal, insofar as it is already running.
3. Halt.

No rescue shell. A root shell that appears automatically on a physical console
is a back door, not a convenience feature.

The rescue shell exists, but only through an explicit kernel parameter. In
`--test` runs it is enabled automatically so that debugging in everyday
development does not suffer.

### No /etc/fstab

The mount points follow from the pool and subvolume model (section 9). A second,
hand-maintained truth about the same thing does not come into being.

### Secure Boot, dm-verity, TPM

All three belong in the first release, not a later one (§12). `atomos install`
sets the Secure Boot entries for the concrete machine (section 18).

## 18. Installer, live system, network boot

> **Changed 2026-12-13** (Q-404, Q-405, [decision
> 0063](../decisions/0063-one-machine-type.md)): one machine type, an x86-64
> PC booting by UEFI from its disks with TPM and Secure Boot always. Network
> boot is gone, the VM image is that PC with a vTPM, and the installer medium
> is an atomos system like any other, with the installer role on top.

### The four delivery routes

| Route | Description |
| --- | --- |
| Network boot | For large fleets, for example point-of-sale systems in retail |
| VM image | The hypervisor runs the tool itself |
| Local installation | Through `atomos install` |
| Live installer | A separate boot medium with a TUI |

In addition there is a built-in updater against an update server. It is thought
through architecturally but built later — today nothing may come into being that
makes it impossible afterwards.

### atomos install

A verb of the normal CLI. It installs the system onto a local disk and sets the
Secure Boot entries for the concrete machine.

### The live system

Its own verb, for example `atomos build live-install`. It produces a minimal live
system in which atomos itself is contained.

- Operated through a TUI; `ratatui` is the recommended basis.
- The target UKI is baked in. The live image is therefore not generic but built
  per target image.
- One build run, one cache tree: the baked-in UKI is bit-identical with the one
  shipped separately.
- Which artefacts come into being is stated in the output block of the YAML
  (section 8).

### The hardening exception

The live system logs in automatically without a password and runs the TUI as the
payload of PID 1.

This is a deliberate, justified exception to the hardening maxim, and it belongs
explicitly in `CONTRIBUTING.md` — not as a silent concession but as a named
special case under §15. The justification: the live system has no state, no
secrets and no network services; its only purpose is to show the installer. A
login screen in front of it protects nothing and only prevents somebody from
working with a USB stick.

### What the installer does

1. Assign real disks to the pools (section 9).
2. Assign real interfaces to the logical networks (section 11).
3. Capture credentials, for example PPPoE — all through the vault.
4. Derive the RAID profile from `enforce_integrity` and the disk count, and
   refuse when there are too few disks.
5. Create an ESP on every disk in the pool, not only the first (section 9).
6. Write the layout checksum and the assignment into the manifest on the disk.
7. Do everything hardware-related here, so that nothing is left for the first
   start (section 14).

### Update mode of the installer

The installer detects an existing atomos system and compares the layout
checksum:

| Case | Behaviour |
| --- | --- |
| Checksum identical | Swap the UKI only. Data stays untouched |
| Checksum deviating | Explicit warning about data loss. Never silently |

### Network boot

There is no installer there. The target is stated in the YAML, and the
first-boot behaviour follows it (section 14).

## 19. Update, slots, rollback

The problem this section solves: without a way back, a machine whose update does
not start is dead. For a router in the field that means an on-site visit.

### Several versions on the disk

- An update is applied and set as the version to boot.
- Older versions stay in place. They are not removed automatically.
- **Applying an update writes every ESP in the pool.** It counts as applied only
  once all of them carry the new version. A partial write is a failure and is
  reported as one, naming the disks that succeeded and those that did not — a
  half-updated machine must not look like an updated one.

### Management of the versions

A management command shows the existing versions and allows deletion. The user
picks which version goes, not only the oldest, and a deletion removes it from
every ESP in the pool with the same all-or-nothing reporting. Two barriers
apply:

| Case | Behaviour |
| --- | --- |
| Deleting such that only one version would remain | Warning before the second-to-last disappears |
| Deleting the last remaining version | Not possible |

### Automatic rollback

If the newly set version does not come up, the firmware takes the previous one
automatically after two to three failed attempts.

systemd-boot brings the necessary counter by default. So it costs almost no
effort and saves the trip to the device in an emergency. The counter behaves
identically regardless of which disk the firmware booted from — a rollback that
works only from one disk is not a rollback.

A start counts as successful only when the system has reached a defined point —
not already when the kernel has started. Set this point deliberately and
document it.

### Acceptance

The rollback is proven in a test, with a deliberately broken update. A rollback
mechanism that has never been triggered is not a rollback mechanism.

### Relation to the update server

The built-in updater (section 18) is built later, but the slot model is its
foundation. Design the slots so that a remotely controlled update can use them
without rebuilding.

## 20. Vault, secrets, access

### One vault, as far as anyone can tell

**The build-time and runtime vaults present as exactly one vault.** The split
is an implementation and storage question; no module and no user knows about
it.

- A reference in the YAML names an **entry**, never which half holds it.
- Therefore the same name in both is an **error**, not a precedence rule: one
  namespace, and nothing guessed.
- **Writes always land in the runtime vault**, because the build-time half sits
  inside an immutable image and cannot be written to at all.
- Under network boot there is no runtime half, so the vault is **read-only**. A
  module that tries to write there must **fail loudly** — writing into nothing
  and reporting success is exactly the silent behaviour §6a forbids.

That last point is worth stating as a capability rather than a defect: a
network-booted machine can hold secrets, because the encrypted vault travels
with the image, and it cannot acquire new ones.

### Two halves, and the reason there are two

| | Build-time vault | Runtime vault |
| --- | --- | --- |
| Holds | secrets fixed at build time | everything that arises while running |
| Lives | at the build | its own partition or subvolume, outside the image |
| Edited through | the command-line tool | a Unix socket, never TCP |

The runtime vault depends cryptographically on the build-time one, but has **its
own master key**, which the build-time vault merely wraps. An image upgrade
rewrites only that wrapper; the content is untouched.

Without the wrapping, the runtime vault would after every build be bound to
something that no longer exists. With it, an upgrade replaces the immutable
image and nothing else — no copying, no migration, and no moment where keys
travel across the build machine.

Three rules follow, and none of them is a preference:

- **The same entry name in both vaults is an error.** No silent precedence: a
  reader cannot be expected to know which one a reference meant.
- **The YAML holds references, never secrets.** Including WLAN passwords. The
  check step detects a clear-text secret and stops rather than letting it into
  the image.
- **The entry names are stored unencrypted, beside the encrypted content.** The
  check step has to establish that a referenced entry exists without anybody
  typing the device password during a build. Names reveal nothing and are
  enough for that.

### The vault has a secret of its own

Separate from the root password and separate from the application administrator
password. Three things, three secrets.

### Unlocking: chosen per image

Two variants, and **whoever builds the image picks one**. Neither is the
default in the sense of being slipped in.

| | Unlocked by | For |
| --- | --- | --- |
| **Password** | somebody typing the device password at start | machines where a person is present, and where that is wanted |
| **TPM** | the TPM, against the boot PCRs | machines that must come back on their own after a power cut — the till, the rack |

> **Changed 2026-12-23** (roleout; D-20261223-0828, the owner: a kind of machine cannot be known and nothing is built on it): this table is superseded --
> every device opens its vault by its TPM (Q-405, [decision
> 0063](../decisions/0063-one-machine-type.md)), and no machine has a start
> PIN ([decision 0080](../decisions/0080-physical-access-and-the-pin.md),
> amended 2026-12-30: the owner's D-20261230-0009); nothing is chosen by a
> kind of machine or a place.

The TPM seal is to the **boot PCRs**: firmware, bootloader, kernel. The vault
opens only when *this* image booted on *this* machine. Move the disk elsewhere,
or alter the image, and the TPM hands out nothing.

Re-sealing on every upgrade is not a cost added by this: an upgrade already
rewrites the envelope around the runtime vault's master key, and the re-seal
falls out with it.

**If the TPM variant is chosen and the machine has no usable TPM 2.0, the build
is refused.** There is no fall back to a password — a silent downgrade from
"opens only for this image" to "opens for whoever knows the password" is
exactly what §6a exists to prevent.

### Cryptographic parameters

- Argon2id (RFC 9106), `p` = 4, `t` = 3, `m` calibrated to about one second of
  wall clock on the target class of machine, 128-bit salt, 256-bit tag. The
  parameters live in the vault header in PHC form and are read from there on
  unlock, never assumed, so the cost can be raised later without invalidating
  existing vaults. Hard floor: `m` = 64 MiB, `t` = 3, `p` = 4 — below it, reject
  rather than warn, including values read from a header. Full reasoning in
  [decision 0001](../decisions/0001-argon2-parameters.md).
- `zeroize` and `secrecy` for all keys in memory.

### Further corrections from v1

- `/dev/net/tun` with mode `0666` is replaced by a group-based solution.

### SSH

SSH is not on by default. It must be enabled explicitly. When it is enabled:

- Key pairs only. Password authentication does not exist.
- No root login. *(Replaced 2026-10-18 by Q-178: root may log in, by key
  only, where the configuration enables it; every account is enabled for SSH
  explicitly.)*
- Hardened configuration, legacy off, X11 forwarding off.
- SFTP only on explicit request.
- The permitted keys must go into the image at build time, because the root
  filesystem is immutable. That is not a shortcoming but the consequence of the
  model — and it makes slipping in a key afterwards impossible.

### PostgreSQL

- Unix socket only. The service listens on no port.
- Network access only explicitly, and then with a named network and TLS.
- `scram-sha-256`, no `trust` authentication.
- Unnecessary extensions and procedural languages removed.
- Restrictive privileges instead of an open default schema.

### Package discipline

- No package without a justification.
- Recommended packages are not installed automatically.
- Review regularly what is actually needed. Every superfluous package is attack
  surface and memory — and with the RAM overlay model, memory is immediately
  expensive.

## 21. The testing standard

The rules are in §7. This section says how they are implemented.

### The verification loop

`atomos build --test` builds the image and brings it up in QEMU. In the guest
system `atomos-testd` runs, executes the assertions and reports the result back.
The testd protocol from v1 is carried over, as is the level hierarchy.

### Inheritance

Whoever uses a module inherits its assurances. That is principle 5 and the real
lever: a user who deploys `reverse-proxy` gets its level 3 checks without
writing a line.

### Combinations

Pairwise testing, not permutations. For a module with eight switches, true
permutations are 256 runs; pairwise is a handful, and in practice they find
nearly every interaction. Build this as a tool into the testkit, not as handwork
per module.

### Validation

Exhaustive. Bad input is mandatory:

- missing required fields,
- wrong types,
- contradictory settings (for example `enforce_integrity` with one disk),
- boundary values,
- the hard schema limits from section 12 — opening DNS, DHCP and NTP outward
  must trigger a validation error, and that case is a test.

### Multi-boot tests

In the harness from the start. They check what v1 could not:

- first boot runs exactly once (on installation) or on every start (on network
  boot),
- data survives a reboot,
- an update swaps the UKI without losing the settings YAML,
- the rollback from section 19 triggers.

### Derived expectations

Beyond the module-level assertions above, every declaration in the
configuration produces its own checks automatically. That machinery is
section 23, and it is the larger half of the testing story: module tests prove a
module works, derived expectations prove *this* system is what its configuration
said it would be.

### What does not exist without a test

- No module without tests through CI.
- Everything that exposes ports, users or files to the outside: level 3 or 4,
  mandatory.
- Level 1 alone is never proof.

## 22. Security verification of the finished image

The security model of this project is hard. What was missing so far is the proof
that it holds.

### A test module that checks from outside

A test module comes into being that scans the finished image from outside — not
reading the configuration, but interrogating the running system, the way an
attacker would.

Checked at minimum:

| Check | Expectation |
| --- | --- |
| Open ports per network | Exactly those the YAML names. Every additional port is a failure |
| DNS, DHCP, NTP outward | Not reachable |
| TLS settings | No outdated protocols, no weak ciphers |
| HTTP headers | The security headers are set |
| Directory listing, version banner | Off |
| SSH | Keys only, root only by key and only where enabled (Q-178), no legacy |
| Rate limits | Actually take effect |

### A hard barrier, not a recommendation

The scan runs against the image in QEMU, as part of `atomos build --test`.

If the scan fails, the build fails. Not a report somebody could read; not a
warning somebody skips.

### Check, do not rebuild

Where an established checking tool exists and is maintained, use it instead of
writing the check yourself — the no-C rule from §3 concerns our Rust code, not
tools that run in the test environment. The evaluation and the expected values
belong in the testkit, though, so that a failure is a statement and not a block
of text.

### What it is for

This module is the difference between a security claim and a verifiable security
claim. For a system intended for company networks, that is not an extra.

## 23. Tests derived from the configuration

### The principle

The configuration file is not only an instruction to the builder. **Every
declaration in it is a claim about the finished system, and every claim must be
checkable.** The build derives those checks automatically from the
configuration; the user may add more of their own.

### Automatic derivation

While the model is built from the YAML, the builder also produces a
**machine-readable expectation set**: the properties the finished image must
exhibit, derived from what the user declared.

To fix the idea: a declaration that an application is reachable only from one
network yields at least three derived expectations — reachable from the named
network, **not** reachable from every other declared network, and no listening
socket exposed beyond the proxy. The negative cases matter more than the
positive ones and are derived just as systematically. A rule that is only ever
tested from the side that should succeed is not tested at all.

Derivation covers the whole schema, not a favoured corner of it: networking,
firewall rules, proxy and domain routing, certificates, storage layout, services
and their units, users, boot configuration.

**Completeness is enforced, not hoped for.** Every field in the schema either
produces at least one derived expectation, or appears in an explicit, reviewed
list of fields that cannot be asserted, each with a stated reason. The
`contract` stage fails the build when a new schema field appears in neither
place. Without that rule, derivation rots the moment the schema grows — and it
rots invisibly, because nothing breaks when a new field is simply never checked.

The expectation set is **deterministic**: the same configuration yields a
byte-identical expectation set (§13).

### Three levels at which expectations are checked

1. **Pure, without an image.** Expectations are derived from the parsed model by
   a pure function, so the derivation itself is unit-testable and runs in
   milliseconds inside every `cargo test`. Contradictory configurations are
   caught here, before anything is built.
2. **Against the built artefact, offline.** The image is inspected without
   booting it: the generated nftables ruleset, unit and Quadlet files, proxy
   configuration, certificates, partition layout, file ownership and modes.
3. **Against the running system.** The image is booted in QEMU with the declared
   networks simulated, and the expectations are exercised from outside — from
   each declared network in turn, including the ones that are supposed to be
   denied. This shares one harness with the security scan of section 22; the
   scan is simply the subset of expectations that holds for every image
   regardless of configuration.

### Runnable on any image, not only during a build

`atomos test <image>` is a first-class CLI command. It takes any built image and
runs the full expectation set against it: offline inspection first, then the
booted checks.

It must work on an image the current machine did not build. Therefore **the
expectation set is embedded in the image** as part of the OS metadata.

`atomos build --test` is the same machinery run immediately after a build. A
failing expectation fails the build.

Failures use the §6 error format: which expectation, which declaration in the
configuration it came from, what was observed, and what to do about it.

### User-defined test modules

The user can declare **their own test modules** in the configuration; they run in
the same execution as the derived ones. There are two attachment points:

| Attachment | When it runs |
| --- | --- |
| Per step | Bound to a named build step or module, as soon as that step's result exists |
| Global, at the end | Against the fully built and booted system, after all derived expectations have passed |

A user test module is written against the same trait as any other module, gets
the same context, reports failures in the §6 error format, and **can fail the
build**. A test that cannot fail the build is decoration.

Declared test modules obey the ordinary schema rules: unknown fields are
rejected, and a declared module that does not exist is an error at parse time,
not at run time.

### Why this is not optional

Everything written in the configuration is a promise the system makes about
itself. If those promises are only carried out and never verified, the first
silent regression stays invisible until someone exploits it. Derivation keeps
the promise and the proof in the same place: the configuration.

## 24. The check step: nothing is built until the file makes sense

**Nothing gets built until the configuration has passed a dedicated check step.**
It runs as its own phase, ahead of every build step.

It has three levels: syntax, coherence, inputs.

### Level one — syntax

The YAML parses. Fields exist, types match, unknown fields are rejected, values
are in range. This is the level that catches a typo and a wrong shape, and it is
largely mechanical once the schema is typed.

### Level three — inputs

The paths the configuration names, resolved and looked at. A missing source
file fails here, in seconds, rather than after `apt-get` has run and from a
module three blocks away from where the path was written.

The same part checks that a `web_apps.source` directory exists, that a declared
CA file is readable, and that every declared identity has an entry in the
vault — the last one because the vault is a hard precondition at start, so a
missing entry would otherwise surface only at boot.

**There is no switch to skip it**, not even one that reports the skip. That
makes `atomos validate` deliberately more than a text check: it answers whether
this build would run through, here and now.

The boundary that stays: parsing and expectation derivation remain pure and
touch no filesystem. §13 requires a byte-identical expectation set from the
same configuration, so derivation may only expect of a key that an identity is
present — never its value, which differs per instance.

### Level two — coherence

Does the file make sense **as a whole**? A file can be perfectly well-formed and
still describe a system that cannot exist, and those are the errors worth real
effort, because syntax errors announce themselves and contradictions do not.

The canonical case: an `ssh:` block naming a user that no `users:` entry
creates. Both lines are valid. Together they are a contradiction, and it must be
reported as one — **naming both lines** — before anything is built.

This is the part that deserves real time and real depth. Search **systematically**
for contradictions across every module, every field and every combination of
options. Not a handful of obvious cases: work through the schema module by
module and ask, for each field, what else in the file it can disagree with.

The classes to enumerate, as a starting point rather than a list to stop at:

| Class | Example |
| --- | --- |
| Cross-references to things that do not exist | A service named in `ssh.users` that no account creates |
| Networks referenced but not declared | `reachable_from: [guest]` where no `guest` network exists |
| Reachability that cannot hold | A service reachable from a network that cannot reach the host |
| Storage that contradicts the disk set | `enforce_integrity` on a pool given one disk |
| Access granted to a service that is off | Keys declared for SSH when no `ssh:` block exists |
| Certificates for domains nothing serves | A `domains:` entry no application or proxy route uses |
| Mutually exclusive options set together | Two networks claiming the same role where only one may |
| Declarations nothing consumes | A database no application references |

Each becomes a check, with a test, and the error names every line involved.

A configuration error caught before the build costs seconds. The same error
caught after costs a build cycle, and caught in production costs far more.

## 25. Incremental packing

Owning the squashfs writer buys a freedom no off-the-shelf packer offers, and
this is where to spend it.

The build already maintains an incremental layer cache, and the image is still
packed from scratch on every run. **Investigate whether the writer can reuse
already-packed output for unchanged parts of the tree** — carrying over
compressed blocks or fragments whose source content and metadata are unchanged,
rather than recompressing them — and implement it if the investigation shows a
real gain.

A general-purpose packer cannot make this optimisation and we can, because we
control both the cache and the writer, and because our constraints are narrow:
one block size, one compressor, write-once semantics.

Conditions on any such reuse, none of them negotiable:

- **Determinism is not weakened** (§13). A cache-warm build and a cold build
  must produce byte-identical images. If that cannot be guaranteed, the reuse
  does not ship.
- **Round-trip exactness is not weakened.** Reused blocks face the same
  unpack-and-compare verification as freshly packed ones.
- **Invalidation is conservative.** Any doubt about whether an entry is current
  means repacking it. A stale reuse that produces a wrong image is far worse
  than a slow build.
- The gain is **measured** against a real Debian root filesystem from our own
  build path, cold and warm, with the numbers in `docs/measurements/`.

Report the outcome either way. "We looked and there is nothing to gain here" is
an acceptable result; not looking is not.

## 26. WireGuard and what is reachable from outside

**Making something reachable from outside is always explicit.** Internal is the
default, and nothing is opened outward as a side effect of anything else.

Exposure is one global setting with two variants:

| | |
| --- | --- |
| **Services only over WireGuard** | The VPN is then the single point open to the outside. **This is the recommendation**, and the documentation says so |
| **WireGuard plus named services** | Each additional service is enabled individually and by name |

Both must be sayable simply. This must not become a set of rules that has to be
combined correctly by hand — a configuration where exposure is an emergent
property of four separate settings is one where nobody can tell what is open.

### The WireGuard network

Either a network of its own, declared like any other, or **joined into an
existing one**. Joining means the clients are bridged in and that network's
access limits apply to them: everything internally reachable there is reachable
over the VPN, and nothing else. As a separate network it needs explicit entries
in the network-to-network matrix like anything else.

Several users and several endpoints are possible. **One WireGuard access per
network**, not more.

### Keys

atomos can generate them or take ones supplied. For WireGuard there are two
routes: generated at build time and stored, or managed entirely client-side
with atomos creating them only in the image.

The rule is stated **by whose key it is**, because stating it by protocol
produces a contradiction:

| Key | Where the private half lives |
| --- | --- |
| WireGuard **server** key | The vault. It must survive a reboot, and the server fetches it from there on first start rather than generating one |
| SSH **host** key | Generated at first boot on the machine. Nowhere else |
| A key belonging to a **person** — an SSH user key, a WireGuard peer key | Handed over once. Never the image, never the machine's vault |

For peers, the public key is all atomos needs.

## 27. Kernel hardening

Tied to the role: **`ip_forward` only when atomos is a router.** Always on:
`tcp_syncookies`, `rp_filter` and `arp_filter`, each for `default` and `all`.

Also, because they cost nothing:

- ICMP redirects neither accepted nor sent
- source routing off
- martian packets logged
- ASLR
- kernel pointers and `dmesg` restricted
- **module loading locked after boot** — an image with fixed content has
  nothing left to load

Further hardening is welcome as long as it does not meaningfully constrain
operation or performance.

One trap worth writing down: **`rp_filter` in strict mode breaks asymmetric
routing**, and asymmetric routing is exactly what WireGuard alongside an
ordinary network produces. WireGuard interfaces therefore get the loose mode.

## 28. The socket interface

atomos exposes a **local Unix socket** — not TCP — guarded by file permissions
and a named group. Through it, existing WireGuard profiles, networks and access
can be read and written while the system runs.

Write access is the point. Without it, "add a peer" would mean rebuilding the
image, which for a VPN is not a workflow anybody would accept.

A management interface will later speak to this socket. That interface is
**explicitly not part of atomos**.

---

# Part IV — decision register

The numbers follow `open-questions.md` from the preparation. This register is
the binding resolution; where a decision is justified at greater length, the
section is given alongside.

## Owner questions

| ID | Question | Answer |
| --- | --- | --- |
| F-01 | Regulatory framework | Cybersecurity is hard law. Orientation on ISO 27001, technically derived: hardening not switchable, SBOM mandatory, signed artefacts, Secure Boot + dm-verity + TPM in the first release (§12). The original question about "CTSC" was moot — the term did not come from the project |
| F-02 | Who uses v2 | Internal only at first, third parties a distant goal. No plugin ABI |
| F-03 | Deployment | Four routes: network boot, VM image, `atomos install`, live installer. Think the update server through architecturally, build it later (section 18) |
| F-04 | Does ts-auth stay | No. Its own project. `internal/config/apps.go` and `apps`/`domains`/`dyndns` fall away |
| F-05 | Staffing | Mostly AI agents, owner supervises. The contributing document must be machine-checkable |
| F-06 | Parity with v1 | No. v1 was a proof of concept |
| F-07 | v1 in production | No. A hard cut to `schema: 2` |

## Product and vision

| ID | Topic | Decision |
| --- | --- | --- |
| D-01 | Product shape | A generic product. atomos is an image builder, installer and later updater — not an app platform (section 1) |
| D-02 | Scope of a YAML | Config only. The YAML describes the operating system; container images come from a registry, nothing is built locally (section 16) |
| D-03 | Route onto the machine | Through the four routes from section 18. A push into an OCI registry is not part of the first release but must not be designed out |
| D-04 | Update and rollback | Several versions on the disk, a set boot version, a management command with deletion barriers, automatic rollback through the systemd-boot counter (section 19) |
| D-05 | App registry | Falls away with ts-auth, without replacement |
| D-06 | Target architectures | Build arch-parameterised from the start, ship x86-64 only. No Windows |
| D-07 | Base distribution | Debian only, explicitly documented. No package-manager abstraction |

## Rust toolkit

| ID | Topic | Decision |
| --- | --- | --- |
| D-08 | C policy | **Reversed 2026-09-20.** Linking an established C library is permitted, including through a `*-sys` crate; invoking an external command is forbidden on every build path. `#![forbid(unsafe_code)]` stands, with the syscall module in `atomos-init` the only exception (§3, §4) |
| D-09 | zstd | **libzstd is linked.** The trait is kept where it helps testing, not as a hedge against a missing encoder ([decision 0008](../decisions/0008-link-libzstd.md)) |
| D-10 | squashfs | Measurement task before the first commit: `backhand` versus `mksquashfs` (section 4.1) |
| D-11 | async | No. Synchronous with threads (§14) |
| D-12 | Workspace | All twelve crates from day one, dependency direction enforced by CI (§5). Edition 2024, MSRV = current stable (§2) |
| D-13 | Error handling | `thiserror` in libraries, `anyhow` only at the CLI boundary (§6) |
| D-14 | YAML library | `serde-saphyr`, with an acceptance test (section 4.3) |
| D-15 | Progress display | `indicatif` instead of 912 lines of our own; plain line output in CI |
| D-16 | Shipping | A single binary statically linked against musl, helper programs embedded with `include_bytes!` |

## Engine

| ID | Topic | Decision |
| --- | --- | --- |
| D-17 | Cache key | `CACHE_EPOCH` per module instead of a global version, raising it review-mandatory (§13) |
| D-18 | Sequential or DAG | Linear. Parallelism only after measurement |
| D-19 | Cache backends | Both (btrfs and tar), chosen automatically |
| D-20 | Build sandbox | Namespaces entered in-process; `newuidmap` and `newgidmap` invoked under the fourth exception in §15, because the uid-range privilege has no library form. Nothing else is invoked |
| D-21 | Reproducibility | No snapshot pinning, fast mirrors, but a recording obligation with version and checksum per package (§13) |
| D-22 | Rootfs handling | The traversal-safe rootfs handle from v1 is carried over |

## Modules

| ID | Topic | Decision |
| --- | --- | --- |
| D-23 | Extensibility | Modules stay compiled in. No plugin ABI |
| D-24 | Module contract | A typed trait plus a generated erasure adapter; the 55 type assertions disappear |
| D-25 | Provisioning phases | A FirstBoot trait instead of four hand-written oneshots. As much as possible at build time, hardware into the installer (section 14) |
| D-26 | Composition | Composer recursion, parent-as-marker and test inheritance carried over 1:1. In addition: cycle detection, depth limit, determinism by test rather than by rule |
| D-27 | Hardening / escape hatch | Hardening stays non-switchable. A low-level Quadlet module is foreseen as an escape hatch, so that no container forces a fork |

## Boot and runtime

| ID | Topic | Decision |
| --- | --- | --- |
| D-28 | RAM overlay | Stays. zstd, high compression level, tmpfs on top. The size limit is measured (section 17) |
| D-29 | Layout for data | Superseded by the pool and subvolume model (section 9) |
| D-30 | /etc/fstab | Falls away. Mount points come from the layout |
| D-31 | Network backend | NetworkManager, not networkd (section 11) |
| D-32 | Behaviour on failure | Reversed: a clear message, a journal entry, halt. No rescue shell except through a kernel parameter (section 17) |

## Security

| ID | Topic | Decision |
| --- | --- | --- |
| D-32a | ACME challenge | **Reversed 2026-09-22.** The DNS challenge is dropped entirely; HTTP, or TLS-ALPN-01 where 443 is already open. Caddy does the certificate management (section 13) |
| D-33 | Secure Boot | First release. Shim with a Microsoft signature; `atomos install` sets the entries for the concrete machine |
| D-34 | dm-verity | First release |
| D-35 | TPM | **Selectable per image** (`Q-014`). Password or TPM, chosen by whoever builds; the TPM seal is to the boot PCRs, and a TPM build on a machine without one is refused rather than downgraded |
| D-36 | Vault keys in memory | Raise the Argon2 parameters, use `zeroize` and `secrecy` (section 20) |
| D-37 | /dev/net/tun 0666 | A group-based solution instead of a world-based one |
| D-38 | DynDNS password | Through the vault, never in plain text in the YAML |
| D-39 | Vault passphrase = root password | Separate. Three secrets, sealed on TPM machines (section 20) |
| D-40 | SBOM and supply chain | Mandatory. Every package with version and checksum, signed artefacts (§12, §13) |

## Tests

| ID | Topic | Decision |
| --- | --- | --- |
| D-41 | testd protocol | Carry over. Foresee an extension for write access for multi-boot scenarios |
| D-42 | Level hierarchy | Carry over, including the documentation obligation for every deliberate stop below the reachable level |
| D-43 | Multi-boot tests | A basic function of the harness from the start, not a parameter |
| D-44 | CI | From commit 1, with every check from §10 |

## Configuration and schema

| ID | Topic | Decision |
| --- | --- | --- |
| D-45 | Does it stay YAML | Yes. Alternatives examined and rejected (section 8) |
| D-46 | Schema v1 → v2 | A hard cut to `schema: 2`, redesigned. A readable error for v1 files |
| D-47 | apps / domains / dyndns | Fall away. `domains` returns as **exactly one domain per instance**, with explicit per-subnet subdomains (section 13) |
| D-48 | Secrets at build time | Through the vault. A secret never belongs in the YAML |

## Project and process

| ID | Topic | Decision |
| --- | --- | --- |
| D-49 | Licence | Apache 2.0 for everything (§11) |
| D-50 | Repository strategy | A fresh, empty repository. The v1 history is not carried over |
| D-51 | Documentation obligation | Carry over and enforce through CI. A cross-linked Markdown brain, a page per module (§8) |
| D-52 | Commit conventions | Reversed compared to v1: Conventional Commits, machine-checked. Never an AI trailer (§9) |

---

# Part V — assignments and open points

## The first steps, in this order

1. Create the empty repository, Apache 2.0 licence.
2. Write `CONTRIBUTING.md` from part II, supplemented with your nuances, without
   substantive cuts.
3. Create `docs/QUESTIONS.md` and record Q-001 (the language boundary from §1).
4. `rust-toolchain.toml` with the current stable Rust version.
5. The CI pipeline with every check from §10.
6. The four measurement tasks from section 4.
7. Only then code.

## Assignments with their own preparatory work

| Assignment | When | Section |
| --- | --- | --- |
| Acceptance test of `serde-saphyr` against the new schema | Before phase 3 | 4.3 |
| Research into the seven web frameworks | Before phase 11 | 4.4 |
| Redesign of the `schema: 2` YAML, presented as an example file | Phase 3 | 8 |
| Defining what counts as a successful start (for the rollback) | Phase 10 | 19 |

## What is explicitly still open

- The update server. Thought through architecturally, not yet designed. Today
  only nothing may come into being that designs it out later.
- The push into an OCI registry as a fifth delivery route. Not part of the first
  release.
- The evaluation web app for the journal. Attaches directly to the journal
  later; nothing comes into being for it in the core.

## The measure

If you have to weigh something up at some point and this document does not help
you, the order of precedence is:

1. The seven principles (section 2).
2. The hardening maxim (§12).
3. The guiding principle of the schema: one must be able to see at a glance what
   is being built.
4. The simpler path.

And then: document the decision, log a question in `QUESTIONS.md`, carry on.

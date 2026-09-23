# Open questions

A log, not a rulebook. Anyone who hits something while building that is missing,
unclear, or contradictory records it here and carries on elsewhere — nobody
waits for an answer.

Answered questions stay, with the answer below them. When an answer becomes a
permanent rule it additionally moves into `CONTRIBUTING.md` or into the
documentation.

Numbers are sequential and never reused.

---

## Q-001 — Language boundary in the repository

| Field | Content |
| --- | --- |
| **Date** | 2026-09-20 |
| **Area** | CONTRIBUTING.md §1 |
| **Status** | **answered** (2026-09-20) |

**Question:** Does the language split apply as §1 states it — the repository
entirely English, planning with the owner in German?

**Context:** The master prompt set it out but noted that the owner had not
confirmed it. It affects every file created from now on and can only be changed
later through a sweeping rewrite — identifiers, error messages and CLI output
included.

**Options considered:**

| Option | Advantage | Disadvantage |
| --- | --- | --- |
| English in the repository, German in planning | Opening to third parties stays possible; no mixed-language source | The owner reads error messages and documentation in a foreign language |
| Everything German | Most comfortable for the owner | Opening to third parties effectively ruled out; the Rust ecosystem is English |
| Code English, documentation German | Documentation comfortable to read | Documentation and code drift apart linguistically; §8 makes documentation part of the product |

**Recommendation given:** the first option.

### Answer

**Option 1 — the repository is English, without exception.**

Code, comments, documentation, commit messages, CLI output, error messages,
test names, file names and directory names are English. Planning conversations
with the owner are held in German; that is a property of the conversation, not
of any file.

Rationale: CLI output is part of the error-message contract (§6) and is seen by
third parties. A mixed-language repository has no defensible boundary.

`CONTRIBUTING.md` §1 stands as written. No change.

---

## Q-002 — German-language paths below `docs/`

| Field | Content |
| --- | --- |
| **Date** | 2026-09-20 |
| **Area** | CONTRIBUTING.md §1; master prompt section 4 and part V |
| **Status** | **answered** (2026-09-20) |

**Question:** Is the directory for decision documents called `docs/decisions/`
or `docs/entscheidungen/`, and is `docs/planning/` acceptable as a
German-language exemption alongside `docs/QUESTIONS.md`?

**Context:** The master prompt named `docs/entscheidungen/` in several places.
§1 requires everything under `docs/` to be English, and §1 belongs to part II,
which is non-negotiable. That is a genuine contradiction in the document, not
room for interpretation. On top of that, the master prompt itself was German and
had to live somewhere in the repository, or the next agent would never see it.

**Options considered:**

| Option | Advantage | Disadvantage |
| --- | --- | --- |
| `docs/decisions/`, with `docs/planning/` exempt | §1 stays clean; the exemptions are named and justified | Departs from the literal wording of the master prompt |
| `docs/entscheidungen/` as written | Literally faithful to the master prompt | A German path in the middle of an English tree; §1 punched through in exactly one place |

**Recommendation given:** the first option — §1 (part II) outranks a path
spelling in part I.

### Answer

**The reading is correct, and the exemption is dropped.** Three parts:

1. `docs/decisions/` is the correct path. Every occurrence of
   `docs/entscheidungen/` in the master prompt is an error in the master prompt
   and is to be corrected, not honoured. §1 (part II) outranks the path
   spellings in part I.
2. The exemption for `docs/planning/` is **withdrawn**. The master prompt is
   translated into English and kept at `docs/planning/master-prompt.md`. The
   German original is not kept in the repository.
3. The exemption for `docs/QUESTIONS.md` is **withdrawn**. The question log is
   written in English from now on. The existing entries Q-001 to Q-005 are
   translated when this answer is filed. The owner reads it in English and
   discusses it in German; that costs nothing.

After this change there is no German text anywhere in the repository, and §1
needs no exception list.

---

## Q-003 — Fuzzing requires nightly, §2 forbids nightly

| Field | Content |
| --- | --- |
| **Date** | 2026-09-20 |
| **Area** | CONTRIBUTING.md §2, §7, §10 |
| **Status** | **answered** (2026-09-20) |

**Question:** How do we fuzz without using nightly?

**Context:** §7 and §10 require fuzzing at every parser boundary with a retained
corpus. The usual tool is `cargo-fuzz`, which needs libFuzzer through
`-Z sanitizer` — that is, nightly. §2 forbids nightly without qualification.
Both sit in part II and both are binding; this is the second genuine
contradiction in the document.

**Options considered:**

| Option | Advantage | Disadvantage |
| --- | --- | --- |
| `proptest` with `arbitrary` on stable | No nightly; runs inside the normal test suite | Property-based, not coverage-guided — finds fewer deep parser faults |
| `afl.rs` | Coverage-guided, runs on stable | Pulls the AFL++ toolchain (C) into the test environment |
| `cargo-fuzz` in an isolated nightly CI job | The best fuzzing | Breaks §2 |
| No fuzzing | — | Breaks §7 and §10 |

**Recommendation given:** `afl.rs`, with `proptest` alongside.

### Answer

**Option 2 — `afl.rs` (cargo-afl) on stable, plus `proptest`.**

- `afl.rs` provides the coverage-guided fuzzing required by §7 and §10, on the
  stable toolchain, because AFL++ brings its own instrumentation through the C
  compiler rather than relying on Rust's `-Z sanitizer` flags.
- `proptest` (with `arbitrary` for structured input) runs as fast bounded
  property tests inside every `cargo test` run, so parser properties are checked
  on every commit and not only in the nightly fuzz job.
- `cargo-fuzz` is **rejected** — not because it is immature, it is the more
  common choice in the ecosystem, but because libFuzzer needs Rust's sanitizer
  flags, which have never been stabilised. §2 is not bent for it, and no
  isolated nightly job is created.
- Running the fuzzer without coverage feedback — letting an agent "analyse
  coverage" between runs — is **not** an acceptable substitute. The feedback
  loop is per-execution and runs millions of times per hour; nothing reproduces
  it from the outside.

Toolchain note: AFL++ pulls a C toolchain into the **test environment only**.
The instrumented fuzz targets are test binaries. They run on the CI machine and
are never part of a built image. §3 forbids C in our shipped Rust code; this is
unaffected.

Design constraint that follows: every parser stays a pure function
`&[u8] -> Result<T, E>` with no I/O and no global state, so the same target
works under `afl.rs`, under `proptest`, and under `cargo-fuzz` should the
sanitizer flags ever stabilise. Corpora are committed and grow over time (§7).

---

## Q-004 — `forbid(unsafe_code)` cannot be lifted locally

| Field | Content |
| --- | --- |
| **Date** | 2026-09-20 |
| **Area** | CONTRIBUTING.md §3, §5, §15 |
| **Status** | **answered** (2026-09-20) |

**Question:** What does the `unsafe` exception in `atomos-init` look like
technically?

**Context:** §3 requires `#![forbid(unsafe_code)]` in every crate and permits
exactly one syscall module in `atomos-init`. But `forbid` is stronger than
`deny`: it cannot be lifted from inside the crate by any `#[allow]` — that is
precisely its purpose. A crate therefore cannot carry `forbid` and contain an
`unsafe` module at the same time. As written, §3 is not implementable.

**Options considered:**

| Option | Advantage | Disadvantage |
| --- | --- | --- |
| `atomos-init` carries `deny(unsafe_code)`, the syscall module a justified `#[allow(unsafe_code)]` | Eleven crates keep `forbid`; the exception is one visible, justified diff | `deny` is in principle softenable by a further `#[allow]`, so the check must guard the module path |
| A thirteenth crate `atomos-init-sys` holding the `unsafe` alone | `atomos-init` keeps `forbid`; the syscalls are separately auditable | Departs from the twelve-crate list in §5, which is non-negotiable |

**Recommendation given:** the first option, secured by the check rather than by
the attribute.

### Answer

**Option 1 — `deny` in `atomos-init`, guarded by CI.**

- Every crate except `atomos-init` keeps `#![forbid(unsafe_code)]` in its crate
  root.
- `atomos-init` carries `#![deny(unsafe_code)]` in its crate root and exactly
  one `#[allow(unsafe_code)]`, on the syscall module, with a comment stating
  why.
- No thirteenth crate. The twelve-crate list in §5 is unchanged.
- The `unsafe` stage of `ci/run-all.sh` enforces all of it and stays mandatory:
  - `forbid(unsafe_code)` present in every crate root except `atomos-init`;
  - in `atomos-init`, exactly one allow-listed module path carries
    `allow(unsafe_code)`, and the path is hard-coded in the script;
  - every `unsafe` block is immediately preceded by a `// SAFETY:` comment.

§3 is reworded to say `deny` plus a guarded `allow` for `atomos-init` instead of
`forbid`, because as written it is not implementable.

---

## Q-005 — Where the repository lives and where CI runs

| Field | Content |
| --- | --- |
| **Date** | 2026-09-20 |
| **Area** | CONTRIBUTING.md §10; master prompt phase 0 |
| **Status** | **answered** (2026-09-20) |

**Question:** Which remote does v2 get, and does CI run on GitHub Actions?

**Context:** Phase 0 counts as finished only when the whole pipeline passes
green. Locally that can be shown through `ci/run-all.sh`, but "the pipeline"
usually means a service that runs on every push. v1 lives at
`git@github.com:nickhildebrandt/atomicos.git`; v2 had no remote, and none was
created unilaterally.

**Options considered:**

| Option | Advantage | Disadvantage |
| --- | --- | --- |
| New GitHub repository, GitHub Actions | The same environment as v1 | Public or private still to be decided |
| Self-hosted (Forgejo, GitLab) | Full control, matches the security stance | Runners must be maintained; QEMU tests need nested virtualisation |
| Local only, through `ci/run-all.sh` | No effort | §9 then relies on discipline instead of a check |

**Recommendation given:** GitHub Actions, private repository.

### Answer

**A new private repository, no hosted CI for now — local `ci/run-all.sh`.**

- A **new** Git repository is created for v2. The v1 repository
  (`nickhildebrandt/atomicos`) is left untouched, not archived, not renamed.
- **No GitHub Actions.** The owner is building his own Git platform, and the
  pipeline needs QEMU with nested virtualisation, which hosted runners do not
  give us reliably. Committing to Actions now would be throwaway work.
- CI is a **single shell script**, `ci/run-all.sh`, with arguments selecting
  individual stages:
  - called with no argument it runs everything, in order, and fails on the first
    failing stage;
  - called with a stage name it runs that stage alone;
  - stages cover at minimum: formatting, lint and static analysis, dependency
    and licence checks, the `unsafe` check, unit tests, integration tests, a
    fuzz smoke run, documentation checks, and the QEMU end-to-end acceptance
    tests;
  - exit codes and output follow §6 — the failing stage, the crate and the
    action to take are named.
- One script, not one script per stage. It is later converted into a pipeline
  definition that calls exactly these same stages, so the conversion is
  mechanical.

Phase 0 acceptance is therefore restated: phase 0 is complete when
`ci/run-all.sh` passes end to end on a clean checkout of the empty workspace.

---

## Q-006 — What "the same result as mksquashfs" has to mean

| Field | Content |
| --- | --- |
| **Date** | 2026-09-20 |
| **Area** | `atomos-image`; [decision 0005](decisions/0005-own-squashfs-writer.md) |
| **Status** | **answered** (2026-09-20) |

**Question:** Is the goal byte-identical output to `mksquashfs`, or an image
that is deterministic, round-trips exactly, and matches `mksquashfs`
structurally?

**Context:** The instruction was "exactly the same result, one to one, as
mksquashfs". For the container that is achievable. For the compressed payload it
is not, and the reason is not effort: byte identity would require our compressor
to emit exactly what libzstd emits at level 15. Those bytes are an unspecified
implementation detail of libzstd — match finding, block splitting, entropy
coding — and they change between libzstd releases. `mksquashfs` linked against a
different libzstd already produces different bytes from the same input. So the
target would not be `mksquashfs`; it would be one particular binary build of the
C library we are trying to stop depending on.

**Options:**

| Option | Advantage | Disadvantage |
| --- | --- | --- |
| Round-trip exact + deterministic + structurally identical (implemented) | Every property that actually matters is checkable and stable; the oracle stays useful across versions | Our image and a `mksquashfs` image of the same tree are not the same file |
| Byte-identical to one pinned `mksquashfs` + libzstd build | A single trivial comparison as the test | Pins us to a C binary version forever; breaks on every libzstd release; requires reimplementing libzstd's encoder decisions exactly |
| Byte-identical for the container, compressor-agnostic payload | Half the property, cheaply | The payload is most of the file; the guarantee would cover the small part |

**My recommendation:** the first. The property worth having is that unpacking our
image reproduces the tree exactly and that the same input always yields the same
file — not that we agree with a third-party binary byte for byte. Decision 0005
is written that way; say the word and I will change it.

**Interim approach:** building to the first option, with `mksquashfs` retained as
a structural oracle in the test environment.

### Answer

**The reformulation is accepted.** Byte-for-byte identity would mean reproducing
the exact output of one particular build of the C library we are removing, and
those bytes are specified nowhere and change between libzstd releases. The
requirement is replaced by three properties:

1. **Deterministic** — two runs on two machines produce identical bytes (§13).
2. **Round-trip exact** — unpacking reproduces the source tree byte for byte and
   attribute for attribute: xattrs, capabilities, hard links, ownership, modes.
3. **Structurally congruent** with `mksquashfs` output — the same layout
   decisions, verified by parsing both images, not by comparing checksums.

`mksquashfs` stays valuable as a twenty-year-proven reference in the differential
test. We owe it no compatibility.

---

## Q-007 — Which compressor, given no C and no proven pure-Rust zstd encoder

| Field | Content |
| --- | --- |
| **Date** | 2026-09-20 |
| **Area** | `atomos-image`; §3, §4; D-09 |
| **Status** | **answered** (2026-09-20) |

**Question:** Writing the squashfs container ourselves removes the C dependency
of the *format*. It does not answer the compressor. What compresses the blocks?

**Context:** Measurement 0001 established that no pure-Rust zstd **encoder**
clears §4's bar — `ruzstd` decodes only, and every encoder on crates.io is at
0.0.x/0.1.x with a few thousand downloads. So "our own squashfs writer, no C"
means one of the choices below. This is the larger half of the work: the
container format is small and stable, a zstd encoder is not.

**Options:**

| Option | Advantage | Disadvantage |
| --- | --- | --- |
| Write our own zstd encoder | No C, full control, and the format is specified in RFC 8878 so the output is verifiable against any decoder | Much larger than the container work. Getting a *correct* encoder is tractable; getting a *competitive* one at level-15 ratios is a serious undertaking |
| Ship gzip through `miniz_oxide` (pure Rust, proven, no C) | Available now, proven, no C, and the DEFLATE encoder is a solved problem | 7.67 % larger image against zstd-15, and image size is the expensive resource (section 17) |
| Our container plus the C zstd | Best ratio, smallest work | Keeps exactly the C dependency this decision exists to remove; `deny.toml` bans `zstd-sys` by name |
| Adopt and harden one pure-Rust zstd encoder | Less work than writing one | §4 explicitly rules out the exotic-and-unproven; we would own its bugs without owning its design |

**My recommendation:** decide this before writing container code, because it
determines whether `atomos-image` is a month or a season of work. If the answer
is "write our own zstd encoder", I would sequence it first and separately, with
its own measurement against libzstd for both ratio and speed — an encoder that
is 20 % worse on ratio costs more image size than the gzip fallback would.

A defensible middle path: build the container writer now with a compressor
trait, ship `miniz_oxide`/gzip as the first working implementation, and treat
the zstd encoder as its own project behind that trait. That keeps the image
buildable with no C from the first day and makes the compressor an isolated,
measurable piece of work rather than a prerequisite.

**Interim approach:** the container writer is being designed against a compressor
trait, so this decision changes one implementation and no structure.

### Answer

**zstd.** The gzip-first fallback through `miniz_oxide` is rejected as the
shipping target: image size is the constraint the whole product lives under, and
gzip costs too much of it to be acceptable even as a temporary state — temporary
states of that kind become permanent.

The compressor trait is kept. It exists to make the zstd encoder testable,
measurable and swappable, **not** to make gzip an acceptable end state.

Optimisation is a day-one requirement, not a later cleanup pass. The bounds,
measured against a real Debian rootfs from our own build path and recorded in
`docs/measurements/`:

| Property | Bound |
| --- | --- |
| Compression ratio | single-digit percent worse than C zstd at the same level is acceptable; double-digit is not |
| Build wall clock | at most roughly 50 % longer than the C zstd path for the same rootfs |

If the encoder misses these, the bounds are not quietly relaxed. The responses,
in order of preference: parallelise across blocks, use SIMD where available,
then lower the compression level — and record what was traded away.

Existing pure-Rust zstd work may be evaluated as a starting point or dependency,
subject to §3 (pure Rust, no C, no `-sys` crate) and to the same measured
bounds. The evaluation is written up in `docs/measurements/` in the same form as
the `backhand` evaluation.

### Superseded by the §3 reversal (2026-09-20)

This answer rested on §3 forbidding C. That rule was reversed: linking an
established C library is now permitted, and invoking an external command is not.
**libzstd is linked and no encoder is written** — see
[decision 0008](decisions/0008-link-libzstd.md). The bounds above no longer
apply, because we get the reference implementation's ratio and speed directly.

---

## Q-008 — `cargo-udeps` needs nightly, §2 forbids nightly

| Field | Content |
| --- | --- |
| **Date** | 2026-09-20 |
| **Area** | CONTRIBUTING.md §2, §10 |
| **Status** | **answered** (2026-09-22) |

**Question:** How do we detect unused dependencies without a nightly toolchain?

**Context:** §10 lists `cargo-udeps` among the required checks. It works by
inspecting the compiler's dependency information and needs `cargo +nightly` to
do it. §2 forbids nightly without qualification. This is the same shape as
`Q-003` and was found the same way — by trying to install the tool the paragraph
names.

The `deps` stage currently reports it as a SKIP rather than pretending, so the
pipeline is honest about the gap today.

**Options:**

| Option | Advantage | Disadvantage |
| --- | --- | --- |
| `cargo-machete` on stable | Pure static analysis of the manifests and sources; no toolchain requirement; fast | Heuristic — it can miss a dependency used only through a macro, and can false-positive on one used only under a feature |
| `cargo-shear` on stable | Same category, more recent, also handles workspaces | Younger and less widely used than machete |
| `cargo-udeps` in a nightly side job | The accurate answer | Breaks §2 for a convenience check, which is a worse trade than it was for fuzzing — fuzzing finds defects, this finds tidiness |
| Drop the check | — | Breaks §10, and unused dependencies are supply-chain surface (§4) |

**My recommendation:** `cargo-machete`. Its weakness is false positives, which
are visible and cheap to annotate, not silent misses of the dangerous kind. An
unused dependency is a supply-chain and audit-surface problem, so the check is
worth having even in a heuristic form — and unlike fuzzing, an approximate
answer here is genuinely useful.

**Interim approach:** the `deps` stage names `cargo-udeps` and reports a SKIP
when it is absent. Swapping the tool is one line in `ci/run-all.sh`.

### Answer

**`cargo-machete`.** It runs on stable, which §2 requires, and it is one of the
two established tools for this job rather than a niche substitute.

Its known sharp edge is documented rather than discovered later: a dependency
whose package name differs from the name it is imported under can produce a
false positive. It is run with **`--with-metadata`**, which resolves those
correctly. Where that still misfires, the dependency goes into
`[package.metadata.cargo-machete] ignored = [...]` **with a comment explaining
why** — an unexplained ignore is exactly how a genuinely unused dependency
hides.

---

## Q-009 — Expectation derivation lives beside the schema, not in the engine

| Field | Content |
| --- | --- |
| **Date** | 2026-09-20 |
| **Area** | `atomos-config`, `atomos-engine`; §5; master prompt section 23 |
| **Status** | **answered** (2026-09-22) |

**Question:** Is `atomos-config` the right home for expectation derivation, or
should it live in `atomos-engine`?

**Context:** Section 23 calls derivation "a pure function of the parsed model"
and says the builder produces the expectation set while building the model. The
first phrase points at the crate that owns the model; the second at the engine.
§5 does not decide it, so I did.

It went into `atomos-config` for three reasons. A pure function of the model
belongs with the model. The completeness check compares schema fields against
derivations, and having both in one crate makes that comparison local rather
than cross-crate. And `atomos-testkit` has to *consume* expectations while §5
forbids it depending on the engine, so putting the type in the engine would have
needed a new crate edge.

**Options:**

| Option | Advantage | Disadvantage |
| --- | --- | --- |
| `atomos-config` (implemented) | Field and claim sit next to each other; no new crate edge; derivation is testable without an engine | Slightly stretches "configuration is data" — though a claim about a declaration is arguably still data |
| `atomos-engine` | Matches "the builder produces it" literally | Needs an edge from `atomos-testkit` to the engine, or the type duplicated |

**My recommendation:** leave it. Moving a module between crates is mechanical,
so this is cheap to reverse and did not warrant stopping for.

**Interim approach:** implemented in `atomos-config::expectations`; the
completeness check points there.

### Answer

**Approved as implemented.** A pure function of the model belongs with the
model, the completeness check stays local rather than crossing a crate boundary,
and `atomos-testkit` can consume expectations without gaining an edge to the
engine. Moving it later would be mechanical, so nothing is lost by settling it
now. No change to §5.

---

## Q-010 — How module parameters stay typed without a free-form blob

| Field | Content |
| --- | --- |
| **Date** | 2026-09-20 |
| **Area** | The schema; master prompt section 23 |
| **Status** | **answered** (2026-09-22) |

**Question:** A user-declared test module takes parameters. The schema rule says
no free-form blobs. How do the two meet?

**Context:** Section 23 lets a user declare their own test modules in the
configuration, and a module naturally has parameters:

```yaml
tests:
  - module: http_status
    with:
      url: https://app.example.com/healthz
      expect: 200
```

`with:` is a map whose shape depends on `module:`. Typed per module it is not a
blob; typed as a generic map it is exactly the blob the rules forbid. The
acceptance test for `serde-saphyr` parsed it as an untagged scalar union, which
was fine for a probe and is not acceptable as a design.

**Options:**

| Option | Advantage | Disadvantage |
| --- | --- | --- |
| Tagged enum over the built-in modules, deserialising `with` into the module's own struct | Fully typed; unknown fields rejected per module; errors name the field | Every module must be known to the schema crate, which puts a module list in `atomos-config` |
| Two-stage: capture `with` unparsed, hand it to the module to deserialise | Keeps the module list out of the schema crate | The error for a bad parameter arrives later and may lose its line, which §6 does not allow |
| Deserialise `with` through a registry of module names to deserialisers | Typed, and the registry lives with the modules | Needs a mechanism to register at compile time, which is where v1's 55 unchecked type assertions came from — D-24 exists to remove exactly that |

**My recommendation:** the first, with the module list generated rather than
hand-maintained, so adding a module cannot forget to register it. It keeps the
error at the right line, which is the property §6 will not bend on. The cost —
`atomos-config` knowing the module names — is real but smaller than losing the
source location.

This one is **not cheap to reverse**: it decides the shape of the module trait
and of `atomos-config`'s dependencies. It is in the batch rather than asked
immediately only because no module takes parameters yet.

**Interim approach:** the `tests` block is not implemented. Nothing depends on
the answer yet.

### Answer

**The first option**, with the module list **generated, not hand-maintained**,
so adding a module cannot forget to register itself.

The deciding property is that the error has to arrive at the right line. Losing
the source location of a bad parameter is exactly the class of failure that hurt
in v1, and no amount of crate-dependency tidiness is worth it. Unknown fields
are rejected per module, and the error names the field and its line (§6).

---

## Q-011 — Where enabling SSH lives in the schema

| Field | Content |
| --- | --- |
| **Date** | 2026-09-20 |
| **Area** | The schema; master prompt section 20 |
| **Status** | **answered** (2026-09-22) |

**Question:** `users.ssh_keys` declares the keys. What declares that SSH is on,
and from which networks?

**Context:** Section 20 says SSH is not on by default and must be enabled
explicitly. The schema currently has keys on the account and nothing that turns
the service on, which means a file can declare keys that nothing serves.

The reachability rule says an opening always names a network
(`reachable_from: [private]`), and SSH is a service like any other — but it is
also the one service where getting it wrong locks you out of the machine or
lets the world in.

**Options:**

| Option | Advantage | Disadvantage |
| --- | --- | --- |
| An `ssh:` block with `reachable_from` | Consistent with every other service; one rule to learn | A block for a service with essentially no other settings |
| A field on the account | Keys and access in one place | Per-account reachability makes no sense: sshd listens once |
| Infer it: keys declared means SSH on | Shortest file | Breaks the rule that reachability is always explicit, and it is the one place that rule matters most |

**My recommendation:** the first. An `ssh:` block with `reachable_from` and
nothing else, because the hardened configuration from section 20 is not
optional and so has no fields. Declaring keys without it would then be a
validation error naming both lines — keys nothing serves are a mistake worth
catching.

**Interim approach:** neither is implemented; `ssh_keys` is validated and
baked, and nothing yet serves them.

### Answer

**An `ssh:` block with `reachable_from`**, consistent with every other service.
The hardened configuration from section 20 is not optional, so the block carries
no hardening knobs. Three additions:

1. **The block names the permitted users explicitly.** Access is never inferred
   from the presence of keys on an account. A user is allowed in over SSH
   because the `ssh:` block says so, and for no other reason.
2. **The block states how the key material is obtained** — an existing public
   key supplied by the operator, or a new pair generated at build time. Both are
   declared, not guessed.
3. **A generated private key never enters the image and never enters the vault.**
   It is emitted to the person running the build, once, and that is the only
   copy. A private key inside the image would mean every machine built from that
   configuration carries the same one.

Declaring keys or users that nothing serves is a validation error naming both
lines.

---

## Q-012 — The build sandbox cannot be built under the reversed §3

| Field | Content |
| --- | --- |
| **Date** | 2026-09-21 |
| **Area** | `atomos-engine`; §3, §14; D-20 |
| **Status** | **answered** (2026-09-22) |

**Question:** How does the rootless build sandbox come into being now that
invoking external commands is forbidden?

**Context:** §14 and D-20 specify the sandbox as a shell-out to `unshare`,
`newuidmap` and `newgidmap`, chosen deliberately over our own namespace
implementation. The reversed §3 forbids exactly that.

The conflict is not a matter of effort, and that is why it needs a decision
rather than a workaround. Entering namespaces can be done from inside the
binary. But the build has to map a **range** of subordinate uids from
`/etc/subuid`, so that a Debian rootfs can contain files owned by uid 0, 33 and
998 while the build itself runs unprivileged. Writing that range into
`/proc/self/uid_map` requires `CAP_SETUID` in the parent namespace, and on Linux
that privilege is carried by the **setuid bits on `newuidmap` and
`newgidmap`**. There is no library form of it, because the privilege comes from
the binary rather than from an API.

Measurement 0001 ran inside exactly this arrangement, which is how the shape of
the problem is known concretely rather than in the abstract.

**Options:**

| Option | Advantage | Disadvantage |
| --- | --- | --- |
| Exempt the sandbox from §3, named under §15 | Keeps the rootless model, which is what makes a build safe to run as an ordinary user | An exception to a rule one day old, in the one place the rule was meant to bite |
| Map only the invoking uid, no subordinate range | Possible entirely in-binary, no privileged helper | A rootfs then cannot carry files owned by anyone else, which a Debian rootfs does — this is not a restriction we can accept |
| Require the build to run as root | No mapping needed | Every build runs as root, which §12 would otherwise never permit |
| Ship a small setuid helper of our own | In our binary, sort of | We would be shipping a setuid binary, which is a much larger security commitment than invoking one the distribution already audits |
| Require a user namespace already prepared by the caller | Pushes the problem outward | Turns an ordinary build into an operations task |

**My recommendation:** the first, narrowly. `newuidmap` and `newgidmap` are
setuid helpers shipped and audited by the distribution, whose entire purpose is
to hand exactly this privilege to an unprivileged process; and the alternative
is either running builds as root or shipping our own setuid binary, both of
which are worse against §12 than the thing §3 was written to prevent. The
exception would be named, bounded to those two binaries, and would not extend to
`mksquashfs` or anything else.

I have written no sandbox code pending this answer.

**Interim approach:** §14 records the conflict rather than papering over it, and
phase 4 does not start.

### Answer

**The narrow exception is granted**, for exactly these two tools, as the fourth
entry in §15.

The reasoning is accepted as stated: assigning more than a single uid inside a
build's user namespace requires `CAP_SETUID` in the parent namespace, and Linux
only exercises that through a setuid binary. Reimplementing the syscall in Rust
does not avoid it — the kernel checks the calling process's capability whatever
language made the call.

It is granted because it serves the goal it appears to threaten: building
unprivileged. Building as root or shipping our own setuid binary are both worse
against §12 than depending on two distribution-maintained helpers that Podman,
rootless Docker and Buildah all already depend on. This is the well-worn path.

Scope, unchanged: those two binaries, sandbox setup only, and a build that
cannot find them fails with an error naming both. It does not widen to any
other external tool — preventing that is what the new §3 is for.

---

## Q-013 — Should the check step verify that `files.from` exists?

| Field | Content |
| --- | --- |
| **Date** | 2026-09-22 |
| **Area** | `atomos-config`; master prompt section 24 |
| **Status** | **answered** (2026-09-22) |

**Question:** A copy names a source on the build machine. Nothing currently
checks that it is there, so a typo survives validation and fails partway
through a build.

**Context:** Section 24 says nothing is built until the configuration has
passed the check step, and a missing source file is exactly the sort of thing
that should be caught in seconds rather than after `apt-get` has run. The
reason it is not checked today is a deliberate boundary: `parse()` is pure and
offline, and `derive()` must stay that way for section 23 — an expectation set
that depends on the build machine's disk is not reproducible.

But the *check step* is not the derivation. It may touch the filesystem;
nothing says otherwise. The boundary that matters is around derivation.

**Options:**

| Option | Advantage | Disadvantage |
| --- | --- | --- |
| A third part of the check step that resolves and stats each source, after levels one and two | Catches the typo in seconds; keeps `parse()` and `derive()` pure | The check step stops being a pure function of the text, so it needs the configuration's directory passed in |
| Leave it to the build | No new boundary | The error arrives minutes later, from a module, about a path the user wrote three blocks earlier |
| Check it during the build, but first, before any step runs | Cheap and close to where the file is used | Splits the check step in two, which is exactly the shape section 24 was written to avoid |

**My recommendation:** the first, as a named third part — "syntax, coherence,
then inputs". The distinction to preserve is that **derivation** stays pure,
not that the check step does. It also generalises: the same part would check
that a `web_apps.source` directory exists and that a declared CA file is
readable, both of which will otherwise fail the same way.

**Interim approach:** not implemented. A missing source fails at build time
rather than at check time.

### Answer

**The first option, and without the escape hatch I suggested.**

The check step checks source paths and other resources against the filesystem,
and missing files are an error. There is **no switch to disable it — not even a
loudly reporting one**. A skip that reports itself is still a skip, and the
value of this part is precisely that it answers a question about the machine:
`atomos validate` says whether this build would run through here and now.

The consequence is accepted rather than worked around: validating a
configuration requires the files it refers to.

The check step therefore has three parts — **syntax, coherence, then inputs**.
The third resolves every source and stats it, and later does the same for a
`web_apps.source` directory, a declared CA file, and the vault entry behind
every declared identity.

---

## Q-014 — Does the vault password defeat unattended boot?

| Field | Content |
| --- | --- |
| **Date** | 2026-09-22 |
| **Area** | `atomos-vault`; master prompt section 20; D-35; [decision 0001](decisions/0001-argon2-parameters.md) |
| **Status** | **answered** (2026-09-23) |

**Question:** The follow-up says the vault "is unlocked at start by entering a
device password — there is no other way". Section 20 and D-35 say the secret is
sealed to the TPM so that nothing has to be entered. Which holds?

**Context:** This is not a wording difference. It decides whether an atomos
machine can boot unattended, and the follow-up names as target deployments both
a point-of-sale system and a large central server — neither of which has
somebody standing at the console after a power cut.

The vault is also now a **hard precondition at start**: the check step is
required to reject a declared identity with no vault entry, "otherwise it fails
only at boot". So anything that needs a key needs the vault open, and the
password makes that a manual step on every boot.

**Options:**

| Option | Advantage | Disadvantage |
| --- | --- | --- |
| Password always, as written | One mechanism, no TPM dependency, and a stolen disk is useless without the operator | Every reboot needs a person. Power cut at 03:00 means the machine is down until someone drives there |
| TPM seal where available, password as the fallback and the recovery path | Unattended boot on machines that have a TPM; the password still exists for recovery and for machines without one | Two mechanisms; and a TPM-sealed vault opens for whoever powers the machine on, which is a real weakening against physical theft |
| TPM seal, but only for a subset — the keys needed to boot — with the rest behind the password | Services come up unattended; the secrets that matter most still need a person | Splits the vault in two and needs a rule for which secret is in which half |

**My recommendation:** the second, with the distinction stated in the
documentation rather than hidden: a TPM seal protects against a **stolen
disk**, not against a **stolen machine**. For a router in a rack that is the
right trade; for a laptop it is not, and the laptop case is one the follow-up
names. So: seal where a TPM is present *and* the configuration asks for it, and
make asking for it explicit rather than automatic — which is what §12 would say
anyway, since unattended boot is the weaker setting.

**Interim approach:** no vault code is written. The contradiction is recorded
in [the sweep](planning/contradictions-2026-09-22.md) as C-2.

### Answer

**Neither side wins: it is chosen per image, by whoever builds it.**

The TPM variant is the one where a machine boots through unattended — for the
till and the central server, where nobody is at the console after a power cut.
The password variant is deliberately the one where somebody has to unlock it at
start.

Sealing is to the **boot PCRs** — firmware, bootloader, kernel. The vault opens
only when exactly this image booted: the disk moved to another machine, or the
image altered, and the TPM hands out nothing.

That every upgrade must re-seal is not a price. It coincides with the wrapping
principle: an upgrade rewrites only the envelope around the runtime vault's
master key anyway.

**If the TPM variant is chosen and the target has no usable TPM 2.0, the check
step refuses the build.** No silent fall back to a password — that is exactly
the behaviour §6a forbids.

Section 20 and D-35 are rewritten to "selectable", not to "TPM".

---

## Q-015 — Which crate holds the runtime socket interface?

| Field | Content |
| --- | --- |
| **Date** | 2026-09-22 |
| **Area** | §5; the socket interface |
| **Status** | **answered** (2026-09-23) |

**Question:** §5 fixes twelve crates by name, three of which run on the target
system. The runtime socket interface is a fourth thing running there. Where
does it live?

**Context:** Through the socket, "existing WireGuard profiles, networks and
access can be read and written". That is three domains at once, and only one of
them is vault work.

**Options:**

| Option | Advantage | Disadvantage |
| --- | --- | --- |
| Inside `atomos-vault` | No change to §5; the vault already needs a socket for the runtime vault | A crate named for secrets that also manages networks is a name that has stopped describing its contents |
| A thirteenth crate, `atomos-agent` or similar | Honest about what it is; keeps the vault about secrets | Amends §5, which was written as a fixed list precisely so that it would not grow by convenience |
| Inside `atomos-init` | It is already the on-target process | PID 1 with a management socket is a much larger PID 1 than §3's single-`unsafe`-module design assumes |

**My recommendation:** the second, as a named amendment to §5 rather than a
quiet addition. §5's point is that crates are not created by convenience and
the boundaries are enforced — not that the number twelve is sacred. A
management daemon is a genuinely new responsibility, and hiding it in
`atomos-vault` would put a network-configuration writer behind a name nobody
would think to audit for it.

**Interim approach:** no socket code is written.

### Answer

**A thirteenth crate.** §5 goes from twelve to thirteen.

The reasoning holds: the socket writes network and WireGuard configuration, of
which only a part is vault work, and inside `atomos-vault` nobody would go
looking for it.

It is a **binary crate**, not a library — a self-contained sub-project that
nonetheless belongs fully to atomos, in the same way the init crate does.

---

## Q-016 — Where does a network-booted machine keep its runtime vault?

| Field | Content |
| --- | --- |
| **Date** | 2026-09-22 |
| **Area** | `atomos-vault`; the `storage` and `target` blocks |
| **Status** | **answered** (2026-09-23) |

**Question:** The runtime vault lives on its own partition or subvolume,
outside the image. A network-booted machine has no disk, and the check step
already rejects `target: network_boot` together with storage pools. So where
does its runtime vault go — and if the answer is nowhere, what does that mean
for network boot as a delivery route?

**Context:** The two statements are individually right and jointly impossible:

- the runtime vault is a hard precondition at start and must persist, because
  the whole point of the wrapping is that an image upgrade leaves the content
  untouched;
- a network-booted machine has no persistent local state at all, which is why
  first-boot work runs on every boot there (section 14).

Network boot is named as the route "for large fleets, for example
point-of-sale systems in retail" — exactly the deployment that would want a
WireGuard key.

**Options:**

| Option | Advantage | Disadvantage |
| --- | --- | --- |
| Network-booted machines have no runtime vault; everything they need is build-time | Consistent with "no persistent state"; nothing to lose or to migrate | Every machine booted from one image shares every key, which is the failure the WireGuard section is written to avoid |
| A small local partition purely for the runtime vault, exempt from the no-storage rule | Keeps per-machine keys | "Network boot" stops meaning stateless, and the installer that would create the partition never runs |
| The runtime vault is fetched over the network at boot, unlocked by a device password | No local state; per-machine keys possible | Moves the trust problem to the network, and the password is then needed at every boot of every fleet machine |

**My recommendation:** the first, with the consequence written down rather than
discovered: **a network-booted system cannot hold a per-machine secret.** It
follows that such a system cannot be a WireGuard endpoint with its own
identity, and that is a property of the delivery route, not a gap to be
patched. The check step should say so — a `wireguard` block together with
`target: network_boot` would be a contradiction like the others.

**Interim approach:** no vault code is written. The `target`/`storage` check
stands as it is.

### Answer

**The build-time vault travels; the runtime vault does not.** The
recommendation was right but a level too high.

The vault is part of the image, encrypted. So it travels over PXE like the rest
of the image, and that is unobjectionable: PXE sees ciphertext. It is unlocked
**on the device**, by password or TPM, exactly as on the disk variant. A
network-booted machine is therefore not secretless.

What falls away is only the **runtime vault**, because the partition does not
exist. It is **not supported under network boot** — a deliberately absent
feature, reported loudly, not a hole to be patched.

Explicitly rejected: putting the vault *unlocked* into the network-boot image.
It would then be in clear on the wire, and every machine in the fleet would
share the same secrets.

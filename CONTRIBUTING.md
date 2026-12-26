# Contributing to atomos

This document is the contract for every change to this repository. It is not a
style guide and not a collection of preferences. Each paragraph below is
binding, and each one names the check that enforces it.

**A rule that is only prose is a rule that will be broken.** This project is
built mostly by AI agents under human supervision; the owner reviews direction,
not every line. That makes machine-enforceability the single most important
property of this document. If a paragraph here has no automated check behind it,
writing that check is part of the work, not a follow-up.

A rule that a check of `atomos-conformance` holds carries its id beside it,
`C-<TOPIC>-<n>` -- `(C-UNSAFE-1)` -- by [decision
0279](docs/decisions/0279-the-rules-and-checks-of-the-test-strategy.md):
bare, given once and never reused, the key by which its check, its
findings and a test's `Verifies:` line name it; a rule of another book
keeps that book's own id (the desktop's rulebook's `R6.5`). The paragraph
numbers are for reading, and no key: they move. The other rules take
their ids with the rule registry (roadmap M0.2).

**One form for a new rule's id (C-RULES-1):** `<BOOK>-<TOPIC>-<n>` --
CONTRIBUTING's `C-`, the configuration rulebook's `S-` -- the next free
ordinal of its topic, chosen by whoever writes the rule; no number is
claimed for it beforehand. The ids are one registry,
`atomos-conformance`'s: the rules it holds, and the rules a book states
with an id that no check of it holds yet (decision 0264's
`C-COMPOSITION-1` to `-10`, which `atomos-composition` holds by
construction). An id a page, a list of `ci/`, or code and its messages
outside the tests cite that names no rule of the registry, or of a book
that numbers its rules, fails the `lint` stage; so does a rule of such a
book -- the configuration rulebook, each rule's bold lead opening with its
id -- without its id, or one id at two rules. Two lanes that choose one id
for two rules meet there, or where their lists of rules are joined, which
does not compile with one id twice. A book's own forms stay its own
(`R6.5`, `API-012`). `STD-<AREA>-<nn>` are no rules' ids: they name the
standards, the level above the rules (decision 0279, section 1), which the
rule registry maps to their rules; and `C-COMPOSITION-<n>` is already of
the one form.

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

A message catalogue is not an exemption from this rule but its object: the
owner decided on 2026-12-18 that atomos Desktop is always fully translated, and
a translation is text in another language by definition. The catalogues -- a
desktop crate's `po/<language>.po` and a test's catalogue fixture under
`tests/fixtures/translation/` -- are the only such files. Everything around
them, the msgids included, is English.

**Enforcement:** the `lint` stage's rule of §1 (atomos-conformance's
`language`, decision 0200) rejects non-ASCII letters in every file of the
index, with a narrow allowlist for proper names and unit symbols that must be
spelled correctly -- their authors' names in a desktop crate's
`ATTRIBUTION.md` among them -- the letters pi, tau and micro, which are
symbols in a calculator's keys and units, and two path patterns for the
catalogues above. Every text file is held to it, read as characters under
no locale, and a text that is not UTF-8 is refused, as no check could read its letters. A
catalogue may hold the invisible characters translations are written with
-- joiners, the word separator of Khmer and Lao, the soft hyphen, the marks
of bidirectional text -- and no other file any. A fuzz corpus entry that is
not UTF-8 is bytes a parser is fed, invalid on purpose, and no text; one
that is UTF-8 is held to the rule as every text is.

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

**Enforcement:** the `deps` stage holds the index's `rust-toolchain.toml` to
the one reader of the pin (`atomos-toolchain-file`), which fails a channel
that is not a concrete stable version. The file says what the repository
uses and nothing else: the reader reads `[toolchain]` with its `channel`,
`components`, `targets` and `profile`, each in the one spelling the
repository writes, and refuses every other line -- a `path`, under which
rustup's proxies run a directory's programs as the toolchain, a channel
that names a custom toolchain, a key rustup learns later. It is the one
toolchain file: no `rust-toolchain`, and none below the root, which rustup
would take before it. The `deps` stage holds the index's pin to it before
any job starts a program, and runs every job's cargo under the release it
names (`RUSTUP_TOOLCHAIN`, never installed on the way), over whatever
toolchain started the driver; the image programs' build reads the release
with it. The `commit` stage holds every change of the pin's file to a
commit of its own (class P, `atomos_conformance::commits::raised`): a
commit that changes `rust-toolchain.toml` -- its release, its components,
its targets, the file added or removed -- changes beside it only what a
release forces -- a Rust source in place, where a lint the release brings
fires, and the files `FORCED` lists with what a release forces in each: of
the workspace's manifest its `rust-version` and its lints' levels, of the
fuzz targets' manifest, a workspace of its own, its lints' levels alone
(`MANIFEST_FORCED`), the locks written anew, the resolved features,
Clippy's configuration, the coverage's gaps, the slots' stand-in -- and
moves no package its locks pin, as `atomos-cargo` reads them (a
dependency's update is a commit of its own, §4), so that it is reverted
alone. Where it pins another release than its parent's, as the same reader
reads both, its type is `build`, its subject names the release, and its
body says why. A pin its reader refuses is a change of the pin too. A
block's staged change is judged so, and the commit-msg hook judges the
staged change as it judges a drop of languages: against `HEAD`, or
`HEAD`'s parent for an amend, so that an amend of a raise is judged whole
by the stage, against its real parent. Whether a Rust source changed in
place mends a lint or changes behaviour, no reading of the tree tells:
that is the review's. Whether the pin is the current stable release is
judged where something lands or is released, never in a block's stages,
whose verdict must not change because the world did (the coordinator's
rulings of 2026-12-23 22:09, archreview-r41 R41-7, and of 2026-12-24
11:50): the landing's `cargo xtask fold check` after every block picked
onto the stack, and the release tier's `contract` stage, which runs the
job of the driver's own `contract/toolchain`, judge it by one function
(`atomos_ci::toolchain`). It reads the same pin by the same reader against
every stable release and the day it came out, as the machine's toolchain
snapshot says them -- never asked of the network (decision 0200, Q3) --
and decides by the intake's one rule (roadmap M24.9,
`atomos_intake::rule::due`) for the oldest release after the pin: a new
stable release is due a week after it came out, as every upstream release
in its line's series is, and a release that follows it neither starts the
week anew nor ends it early; until then the pin before it passes, saying
the day it must have moved by, and from then the check fails until it has.
A landing besides never lowers the pin below the stack's. A stable
compiler refuses `#![feature(...)]` itself (E0554), so the pin is what
keeps every unstable feature out.

### The build machine

A Debian 13 machine, with what `cargo xtask setup` installs on top of it,
from the one list `ci/tools.tsv` (decision 0200): the `-dev` packages §3
links against, the programs the oracles, the checks and the measurements
ask, each at its pinned version, and the access a virtual machine's fast
network needs -- root asked for through `sudo`, by `ci/host-setup.sh`, only
for what needs it. No host name and no machine's size is written anywhere:
a run measures the machine it is on. A tool a test, a check or a
measurement comes to need gets its row in that list in the same change,
with the stages that need it and why; every run checks the rows of the
stages it plans before its first job and stops, naming what is missing
-- but for a program an image installs whose package would
start a daemon on the machine, or whose version has to be the image's: that
one is named in `ci/oracles/packages`, pinned in its lock list, and laid over
the machine's own in a namespace of the test's (`cargo xtask oracles`,
[decision 0077](docs/decisions/0077-oracles-from-pinned-debian-packages.md)),
and never installed.

A machine that runs the gates of several pieces of work at once -- a gate
host -- runs each as a Unix user of its own, a slot:
`sudo bash ci/host-setup.sh --slots <count>` makes `lane01` to
`lane<count>`, so that the kernel keeps every gate's processes and files from
every other gate's (`kill(2)` and `ptrace(2)` across users fail with `EPERM`,
a write into another slot's files with `EACCES`), not a convention that a
stray `pkill` breaks.
Each slot is in the group `lanes`, and in `kvm` for the virtual machines. The
group `lanes` grants nothing of the machine's own: it is what the slots
share, for a gate host's shared work directories -- a directory of the group,
mode 1775, where every slot makes its own entries and removes none of
another's. Each slot has subordinate IDs of its own for the build sandbox
([decision 0055](docs/decisions/0055-packages-extracted-and-installed-by-dpkg.md));
lingers, so that a gate run as a unit of its user manager outlives the
connection that started it; and builds with the person's toolchain, cargo
programs, AFL++ and advisory snapshot, read-only, each directory on the way
made passable for the slot alone and proved reached. Cargo's own home is the
slot's, its crate registry among it, filled by its own fetches -- the
workspace's 310 crates in 4.4 s, measured 2026-12-22 -- but for the index
entries of the crates adopted code follows, which no fetch of the
workspace's brings: the advisory snapshot's refresh keeps those beside the
database, and a slot links them read-only with it (section 10, "The advisory
snapshot, a portable job"). A slot installs no toolchain and no cargo
program: a gate host that gates a tree pinning another toolchain or another
version of a program installs it as the person first, each version in a
place of its own, put first on that gate's `PATH` alone.
A registry's path is part of every crate's build fingerprint, so a target
another user built rebuilds its crates.io units (319 of 322, as long as a
cold build): a piece of work keeps its slot, and its targets stay that
slot's. The kernel contains what a slot's own session does; which slot a
piece of work logs in as is the host's rule, not the kernel's. No slot is
told that another user's checkout is safe (`safe.directory`): a checkout a
slot's gate reads is its own, Git directory and all, as `ci/revision.py`
demands.

## §3 `unsafe` and the no-C policy

Every crate except `atomos-syscall` (with `atomos-syscall-process` beneath
it and `atomos-pam` beside it), `atomos-graphics`, `atomos-textdomain`, `atomos-multiprecision`,
`atomos-giac`, `atomos-openssl` and `atomos-media-codec` carries
`#![forbid(unsafe_code)]` at the crate root (C-UNSAFE-1).

They are the **seven** exceptions, each because it holds a clearly delimited
module that cannot do its job without `unsafe`, each under an identifier of
its own that stays when another is granted or withdrawn (SC, GR, TD, MP,
GI, OS, MC -- the prefixes of their preconditions, SC's Linux-PAM binding's
PAM):

- `atomos-syscall`, its `raw` module (`src/raw/`): every system call atomos
  makes beyond the standard library's -- PID 1's `finit_module`, `mount`,
  `MS_MOVE`, `chroot` and `execv` among them -- each a function that makes
  one call through the C library and nothing else, but the spawn of
  `raw/spawn.rs`, which builds the C library's file actions and attributes
  by the calls that make them before the one that starts the child, each
  object destroyed on every path (SC-13, [decision
  0139](docs/decisions/0139-the-desktop-s-helpers-confine-themselves.md)),
  each `SAFETY:` comment
  naming the preconditions (SC-1 to SC-18) it relies on. The crate is
  rustix adopted: taken in, restructured, trimmed to what atomos calls, on
  its libc backend alone, and watched upstream (the owner's decision A-2 of
  2026-12-18; [decision 0125](docs/decisions/0125-atomos-syscall.md)). Every
  other crate makes its system calls through its safe functions, PID 1's
  among them.

  The exception **moved in part, and did not grow**: a process's own calls
  -- the error number, its signals, the process groups and children it
  ends and waits for, the orphans it reaps, its mask, its terminal -- are
  in `atomos-syscall-process`, beneath `atomos-syscall`, its `raw` module
  (`src/raw/`) and SAFETY comments moved unchanged; a caller names its
  items there (§5d rule 11). The reason is that a commit may hold code
  that does not build ([decision 0059](docs/decisions/0059-the-test-strategy.md)),
  and the commit-msg hook builds the CI's driver from the tree it commits:
  the driver needs these calls and must build while `atomos-syscall` does
  not ([decision 0200](docs/decisions/0200-the-ci-in-rust.md)). The same
  calls and the same `unsafe`, in one more place: a test of the crate holds
  the count of `unsafe` sites under both `raw` modules to the count before
  the move, and names each one the move added. The calls a file's
  replacement and a name's move make -- `openat`, `mkdirat`, `linkat`,
  `unlinkat`, `renameat2`, `fstatfs`, `syncfs`, `getrandom` -- moved the
  same way on 2026-12-24, so that the CI's driver replaces and moves as
  every program does (§5d rule 52); `atomos-syscall`'s own functions of
  those names hand them on.

  It moved out a second time, and grew by no call: Linux-PAM, the login
  daemon's binding (desktop-quality DQ-12), is `atomos-pam`, its `raw`
  module (`src/raw/`) under the preconditions PAM-1 to PAM-6, beside
  `atomos-syscall` rather than in it, so that the login daemon alone
  links libpam ([decision 0039](docs/decisions/0039-linked-against-debian.md),
  roadmap M4.131): every crate on `atomos-syscall`, PID 1 among them, asked
  for the library when it was linked while the binding was part of it.
  Its declarations are generated as `atomos-openssl`'s are, from
  Linux-PAM's headers by `cargo xtask binding`; the conversation PAM calls
  back is the one function that makes more than one call. Only
  `atomos-login` depends on it (§5's direction table), and the count of
  `unsafe` sites above counts its `raw` module with the other two, naming
  the one site more its generated declarations write: the conversation
  function's type, which bindgen writes `unsafe extern "C" fn` -- the type
  of the callback Linux-PAM calls, no call of ours.
- `atomos-graphics`, its `raw` module (`src/raw.rs`): the one place atomos
  talks to Mesa -- EGL, GLES and GBM -- which the atomos Desktop's
  compositor draws through (the owner, 2026-12-18; decision 0113). Each of
  its functions makes one foreign call and nothing else, and each `SAFETY:`
  comment names the preconditions (GR-1 to GR-20) it relies on.
- `atomos-textdomain`, its `raw` module (`src/raw.rs`): the C library's
  `bindtextdomain(3)` and `bind_textdomain_codeset(3)`, which bind an app
  of the atomos Desktop's message domain to its catalogues and to UTF-8
  (the owner, 2026-12-20; decision 0120), in place of the `gettext-rs`
  crate; and the locale's radix, digit group separator and first weekday,
  read as GNOME reads them with `nl_langinfo` -- `RADIXCHAR`, `THOUSEP`,
  `_NL_TIME_WEEK_1STDAY` and `_NL_TIME_FIRST_WEEKDAY` -- in place of six
  scrapings of other programs' texts ([decision
  0331](docs/decisions/0331-the-desktop-s-one-system-clock-and-the-locale-s-conventions.md)):
  one reading, `newlocale(3)` into an object of its own, `nl_langinfo_l(3)`
  for each item and `freelocale(3)`, so that the process's locale is
  neither read nor set. The owner granted `nl_langinfo` for `RADIXCHAR`,
  `THOUSEP` and `_NL_TIME_FIRST_WEEKDAY` (2026-12-22, D-20261222-2056-13,
  item 14.2 (a)), and beside it `newlocale(3)`, `nl_langinfo_l(3)`,
  `freelocale(3)` and the week's first day, `_NL_TIME_WEEK_1STDAY`, and
  nothing else (2026-12-24, D-20261224-0545-3): one safe type owns the
  locale object, made by `newlocale` and freed on its drop; no
  `setlocale(3)` and no `uselocale(3)` anywhere; and a test reads two
  languages from two threads at once. Each binding function makes one call, and each
  `SAFETY:` comment names the preconditions (TD-1 to TD-6) it relies on.
- `atomos-multiprecision`, its `raw` module (`src/raw.rs`): the one place
  atomos talks to Debian's GNU GMP, MPFR and MPC, which the Calculator
  counts with (the owner, 2026-12-20; decision 0131). It declares the
  libraries' structures and functions by hand, links them and never builds
  them; each of its functions makes the foreign calls of one operation --
  one, or a few whose precondition is theirs together -- and each
  `SAFETY:` comment names the preconditions (MP-1 to MP-9) it relies on.
  The crate is rug and gmp-mpfr-sys adopted and, like `atomos-syscall`,
  watched upstream ([decision 0125](docs/decisions/0125-atomos-syscall.md);
  its manifest's `[package.metadata.atomos.origin]`, §5d rule 47).
- `atomos-giac`, its `raw` module (`src/raw.rs`): the one call atomos makes
  into Debian's Giac, the computer algebra the Calculator's algebra is
  computed by (the owner, 2026-12-20, Q-601; decision 0204). It declares
  Giac's one C entry point, `caseval`, by hand and compiles no C++; its one
  function calls it under one lock, and each `SAFETY:` comment names the
  preconditions (GI-1 to GI-6) it relies on -- among them that Giac's own
  watchdog, measured to corrupt the process, is never armed. Giac runs in
  a helper process of the Calculator's alone, never in the program's.
  **Amended 2026-12-24** (block moveprepare, roadmap M3.81; the
  coordinator's ruling C1 of 2026-12-23): the crate is
  `atomos-calculator-giac` from the repository's move (roadmap M3.82), as
  its manifest's `renamed` declares, and this exception is that crate's.

- `atomos-openssl`, its `raw` module (`src/raw/`): the one place atomos
  talks to OpenSSL 3.5's libssl and libcrypto (Debian 13's today, atomos's
  own build of the official release after the owner's exit from Debian,
  2026-12-23 02:06), which every hash, key, signature, cipher, certificate
  and TLS connection of atomos's own goes through (§4). The crate is rust-openssl adopted (the owner, 2026-12-22;
  [decision 0261](docs/decisions/0261-atomos-openssl-the-one-openssl-boundary.md)):
  its safe layer trimmed to what atomos calls and to OpenSSL 3.5, and the
  bindings bindgen made from OpenSSL's headers, for a listed set of
  symbols (`bindings.list`), by `cargo xtask binding` alone -- the one
  generator of every C library's binding, `atomos-ci`'s `binding`; the
  `deps` stage writes them again and fails a file that differs by a byte -- both
  under `raw/`, as the ownership of
  OpenSSL's objects and the calls that hand them over cannot be split
  apart. Each `SAFETY:` comment names the preconditions (OS-1 to OS-n,
  defined in `raw/mod.rs`) it relies on. `atomos-cryptography` alone
  depends on it (§4), and it is watched upstream as `atomos-syscall` is.
  Its `raw/` module also holds the callback table of OpenSSL's interface
  for the QUIC stacks of others (`SSL_set_quic_tls_cbs` and its siblings,
  OpenSSL 3.5), in `raw/quic/`: `extern "C"` callbacks that take the
  session's own context, contain every panic before it can unwind into
  OpenSSL, and hand each call to safe code that `atomos-cryptography`'s
  QUIC provider drives; each `SAFETY:` comment names its preconditions
  (OS-2 to OS-9) and a test pins each (the owner, 2026-12-24,
  D-20261224-1337: the link attestation, roadmap M4.189). The
  exception did not grow in kind: the same module, the same library.

- `atomos-media-codec`, its `raw` module (`src/raw/`), in exactly five
  submodules: the one place atomos talks to FFmpeg -- libavcodec,
  libavformat, libavutil and libswresample of atomos's own build, dav1d
  behind libavcodec, and for the converter and the video thumbnails
  libswscale and libavfilter with their named filters. In an image only
  atomos Media's confined worker links it, `atomos-media-host` and the
  same program linked to the `_pool` build; on the build VMs test code
  may too, the test kit's corpus generator and the metadata engine's
  decoding oracle (the owner, 2026-12-26 22:40 and 22:50, D-20261226-2240
  and -2250, with his rule for C libraries, D-20261222-2036, in the
  coordinator's ruling of 23:11, D-20261226-2311; [decision
  0399](docs/decisions/0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md)).
  `raw/ffi` holds the declarations, with their layout tests, that
  `cargo xtask binding` generates from the headers of atomos's build for
  the symbols its `bindings.list` names and the `deps` stage writes
  again; `raw/ffi` refuses a libavcodec major other than the pinned one;
  `raw/io` the read, write and seek callbacks over a descriptor the
  caller owns; `raw/frame` a frame's planes as bounded slices borrowed
  from the frame; `raw/pool` `get_buffer2` into the caller's shared
  memory; `raw/hardware` a VA-API device from a render node's descriptor
  and a frame's DRM PRIME descriptor read into a description it owns.
  Each `SAFETY:` comment names the preconditions (MC-1 to MC-n) it relies
  on. A submodule beyond the five goes to the coordinator before it is
  built.
  The crate is the brief 02-mediacodec's; until it lands, the `unsafe`
  stage below holds the six exceptions that exist, and the block that
  makes the crate adds its module to the stage.

A further exception is argued on its own, never a widening of these seven.

Each carries `#![deny(unsafe_code)]` instead, and exactly one
`#[allow(unsafe_code)]`, on its module (`raw/mod.rs` for a module of
files), with a comment stating why.
`forbid` is deliberately not liftable from inside the crate by any `#[allow]` —
that is its whole purpose — so a crate cannot carry `forbid` and contain the
module at the same time. The strength that `forbid` would have given is supplied
by the check instead, which is why that check is not optional. See
[Q-004](docs/QUESTIONS.md).

In those exceptions' modules:

- They are the only places in the entire workspace with `unsafe`. Not "the
  main places" — the only ones.
- Every individual `unsafe` block carries a safety justification in the source:
  which precondition holds, why it holds, and what happens if it is violated.
  A comment that restates the call is not a justification.
- **No `unsafe` without a test that pins the precondition.** If the precondition
  is "the file descriptor is open and points to a kernel module", there is a
  test that fails when it is not. (C-UNSAFE-2) The module's documentation
  defines each precondition once, an item `- **SC-2** ...` of an id that is
  its crate's own; every `// SAFETY:` comment names at least one of its
  crate's, and none it does not define; and every precondition is held by a
  `#[test]` function of its crate whose documentation says so in a
  paragraph of its own, `Verifies: SC-2` -- the one line by which every test
  says what it proves (decision 0259, in flight) -- and that is not ignored;
  a precondition no running test can hold yet is a row of
  `ci/unpinned-preconditions.tsv`, a list of exceptions: its crate, its id,
  the decision or question it stands on, its last day and its roadmap row,
  which the lists' rule holds (C-LISTS-1). A SAFETY comment reaches a test through the precondition
  it names: a test deleted, or renamed away from its `Verifies:`, leaves its
  precondition found. The conformance rule `C-UNSAFE-2` holds all three in
  stage 1 ([decision 0286](docs/decisions/0286-source-form-named-errors-and-tested-preconditions.md)).

### A binding names what it binds

**Every public item of a binding crate names the foreign interface it
reaches, and its documentation opens with that interface's normative
reference** (learned from rustix, which `atomos-syscall` adopts). A
binding crate is a crate of the seven exceptions above,
`atomos-syscall-process` among them, or a binding a build generates.

- **The name.** An item that reaches one foreign function carries that
  function's name: as its own, or, where its name differs, as
  `#[doc(alias = "...")]`. `accessat`, which calls `faccessat(2)`,
  carries `#[doc(alias = "faccessat")]`, so that a reader who knows the C
  interface finds the Rust item by searching the crate's documentation
  for it. An item that reaches several foreign functions names each of
  them in its reference.
- **The reference.** The documentation opens with what defines the
  interface: the manual page and its section (`faccessat(2)`), or the
  library's function (`lzc_snapshot()`) with its header and the version
  the crate is written against. The crate's `//!` says once where these
  references resolve. A reviewer then reads each item against its
  specification, not against its implementation.

rustix gives every renamed call both. `atomos-syscall`'s items open with
their manual page already; no binding crate of atomos carries an alias
yet (archreview-r28 R28-8).

**Enforcement:** review: until M0.399, which builds a conformance rule
over the binding crates' public items, read by `syn` (rustdoc's JSON
output is unstable, and §2 holds the stable toolchain; decision 0279
§3), through the one reader of a crate's public items that
06-originmanifest builds in `atomos-conformance` (archreview-r50 R50-7:
never a second reader), and so after it. Its class is P: each item's
external name is derived from the foreign call it reaches, and the alias
and the reference are held to it. The crates that do not hold the rule
yet are a debt list that only shrinks; `atomos-syscall`'s entry ends
with M4.77's specification of the crate (06-syscallspec).

### C libraries may be linked. External commands may not be called.

**Linking an established C library is permitted** — the C standard library,
libzstd, and their kind — including through a `*-sys` crate, a `build.rs`, or a
`cc` build step. Where a mature C implementation represents decades of work we
would not match, reimplementing it in Rust is not a goal worth its cost. This is
a reasoned exception, not a grudging one.

**Invoking an external command is forbidden.** No shelling out, no subprocess
call to a system binary on any build path. **Everything the tool does, it does
inside its own binary.** A build must not depend on `mksquashfs`, or any other
program, being present on the machine.

The two halves are one idea. A linked library is a dependency we resolve, pin,
audit and ship; `cargo-deny` and `cargo-audit` see it, and it is in the binary
we tested. An invoked command is a dependency we *hope* for: a different version
on the operator's machine, or an absent one, changes the result or fails the
build somewhere far from where it was declared. The supply chain we can reason
about is the one we link.

> **This inverts an earlier rule.** Until 2026-09-20 the project forbade linking
> C and permitted invoking a C tool. The reasoning has been reversed
> deliberately, and the old form should not be reintroduced on the strength of
> having once been written down.

### Linked dynamically, against Debian's

The owner's rule (2026-10-18), and not one to argue with:

> **Every C library is linked dynamically, against the version Debian's
> official `-dev` package provides** — everywhere: in `atomos` on the build
> machine, and in every program atomos puts into an image.

One reason carries it: **Debian's security updates then reach every program
the one way they reach all of Debian's software**, and there is no second
copy to keep — no library compiled from a crate's bundled sources, no static
program carrying a C library of its own. It follows that:

- **No `vendored`, `bundled` or `static` feature, and no build script that
  compiles a C library.** A `*-sys` crate is used the way that asks
  `pkg-config` for Debian's library.
- **Every program is built for the GNU target**, against the Debian release
  the image is. `atomos-init` runs before the root file system is there, so
  the initramfs carries the image's own dynamic loader and C library beside
  it, from the same build.
- **What a program links is checked, on the bytes a release ships**: every
  program a release ships -- `atomos` and every program an image carries --
  declares the shared objects it needs in its crate's
  `[package.metadata.atomos]` (`libraries`, by their sonames, in byte
  order), which the table of programs (`atomos-programs`) refuses a shipped
  program without, and refuses on any other: nothing would hold them to a
  build. The effect stage reads each program's ELF header where it built
  the release (atomos-cli's acceptance test `linked`): glibc's loader runs
  it, and it needs exactly its row. A `-sys` crate that found no library
  and compiled a copy of its own leaves that library out of what the build
  needs, and the row names it; a dependency that brings a library is one
  more entry in the row of every shipped program it reaches, each written
  in that program's own manifest (REQ-BUILD-15). Two rules of the same
  check wait for what they read: no program defines `malloc` but the one
  whose row names jemalloc (REQ-BUILD-693, the ELF reader's dynamic
  symbols), and each `-sys` crate in a shipped program's graph yields its
  soname in that program's row (REQ-BUILD-694, the table of C libraries).

**Status:** libzstd, liblzma, zlib, jemalloc and OpenSSL are Debian's
(libdbus left atomos's own code with decision 0150 and its amendment of
2026-12-21), every program is built for the GNU target, and what each links is
checked; the last bundled C, `ring` under `rustls`, went when HTTPS moved to
OpenSSL ([Q-237](docs/QUESTIONS.md#settled), `atomos-https`).

*(Amended 2026-12-23, [decision 0300](docs/decisions/0300-the-exit-from-debian.md): the owner, voice, 02:06 -- atomos leaves
Debian and builds its base from each project's official release,
unpatched; ~02:30 -- zlib and bzip2 in Rust.)* The rule stays: every C
library linked dynamically, one copy of it, nothing bundled. Its source
changes: **every program in an image links atomos's own build of the
library, made from its project's official release, for the base line the
image is**, and atomos's patch versions of that line reach every program
the one way they reach every component. A `*-sys` crate asks `pkg-config`
for the base line's library; every program is built against the base's SDK
(roadmap M24.8); none carries a copy of a library the base line builds.
**zlib and bzip2 are their Rust ports**, zlib-rs and libbz2-rs, for Rust
crates and, through their C ABI, for the C programs of the base: one
implementation at one version each (M24.18). `atomos` on the person's own
computer links that computer's libraries (Debian 13's for its package,
[decision 0069](docs/decisions/0069-a-debian-package-for-debian-13.md)).
Until stages B3 and B4 of roadmap M24 build the libraries, the images link
Debian's, as written above.

The base's SDK is held to the libraries atomos's programs link by **the
recipe list**, `atomos-base-line`'s `data/list.yaml` (roadmap M24.8;
[the recipes](docs/build/recipes.md), "The recipe list"): every foreign
source a program links or the build hosts hold development files of, and
what becomes of it -- a recipe of the line, a planned one with its row, a
replacement with its decision, taken finished, or kept on the hosts. Three
rules hold it:

- **C-RECIPES-1** (class P, the effect stage, `atomos-cli`'s `qemu`
  `provided`): every library a program of atomos's that ships needs, by its
  `DT_NEEDED` as the one ELF reader reads it, is provided by a source of the
  list. A planned or a replaced library counts as provided until the base
  is laid from the recipes (`base::lay`'s first caller); the stage prints
  those by program, and their number, kept beside the list as
  `atomos_base_line::UNBUILT`, may only fall.
- **C-RECIPES-2** (class P, stage 2, `atomos-xtask`'s `recipe_list`): every
  `-dev` package of `ci/tools.tsv` is a package a source of the list names,
  and every package the list names is a package row there.
- **C-RECIPES-3** (class P, stage 2, `atomos-base-line`'s `list`): every plan
  of the list names a roadmap row whose Done column is below 100.

### What the ban is about, and the one module it does not reach

The rule above is about **atomos's own build process**: the tool must not need a
program on the operator's machine to do its own work. That is what makes a
build predictable, and it is why `mksquashfs` is not invoked even though it
exists on most machines.

A module whose **declared purpose is the controlled execution of foreign
software** is a different thing. Installing Debian packages means running
`dpkg` -- apt runs nowhere: atomos's own extractor fetches, verifies, caches
and orders the packages (decision 0055) -- and running it means running the
maintainer scripts the packages carry — `preinst`, `postinst`, `ldconfig`, `update-alternatives`, unit presets,
the whole trigger mechanism. There is no version of that which does not run
somebody else's program, short of reimplementing all of Debian. Wrapping those
commands is the module's *work*, not a way around this paragraph.

So the package module may invoke them, under conditions that are the narrow
part of the grant and are checkable:

| | |
| --- | --- |
| **Where** | Inside the build sandbox (§14, "The build sandbox"), never in the builder's own process |
| **Which binary** | The one in the image being built. Never the host's, and never from a `PATH` |
| **Network** | None. The build fetches from the configured mirror for them — the indexes it verified, and each package held to the hash they name — before they run |
| **Environment** | Fixed by the module: non-interactive, no recommends, no prompts |

Those four are also the module's §5a standards, which is the point: the
exception and the module's contract are the same sentence. The grant is
[§15.5](#15-exceptions) and it does not widen — a second module that wanted to
run something would be a second exception, argued on its own.

There is now exactly one such second module, and it is argued in
[§15.7](#15-exceptions): the resolution phase
([decision 0016](docs/decisions/0016-the-resolution-phase.md)) may run a command
to fill a variable, **never through a shell**, because a configuration that could reach one
would reopen this door from inside the operator's own file. A
third is the build facility, which runs foreign build systems from verified
sources -- built for its first recipe, OpenZFS ([§15.11](#15-exceptions),
[decision 0056](docs/decisions/0056-the-build-sandbox-a-central-facility.md)).

**Who runs a program in the build sandbox, and what it runs, is held by
the compiler and the `clippy` stage** (roadmap M15.105, M15.127): which
crate, by the compiler; which file, by the `clippy` stage; what a granted
file does under its lift, by review. A module's
program runs there only through `Sandbox::run`, `Sandbox::ask` or
`Sandbox::build` (`atomos_modulekit::sandbox`), and each takes nothing of
what to run but a `Grant` -- the commands and their variables are the
grant's -- which no crate but `atomos-modulekit` can make (a `compile_fail`
doc test holds it). A recipe (`atomos_modulekit::facility::Recipe`) is only
what a build runs over -- its root, its sources, its declared owners and
modes -- never a program: its commands are a grant's like any other, and
no crate hands a sandbox a recipe's commands past the facility's door (a
`compile_fail` doc test).
It makes one at three doors, and each is `pub(crate)`: a call from any
other crate does not compile (a `compile_fail` doc test for each). The one
way through each is the kit's, and is held to its files by the owner
table (§7a rule 17): `ci/owners.tsv` writes each into Clippy's
`disallowed-methods`, so that a call from a file its row does not grant
fails the `clippy` stage, and the `lint` stage holds every lift to a
granted file. A grant is by file, so a granted file's code and its tests
alike; in a module's code each lift stands on the one statement that
calls. There are three:

- **The dpkg step**, `atomos_modulekit::packages::Installation`, whose
  `installed` alone calls `dpkg`, the package module's door (§15.5), and
  is granted to the package module, `atomos_modules::apt`, and to tests:
  the image's `/usr/bin/dpkg`, with options and variables the kit fixes
  (`packages::VARIABLES`), given only what the step chose -- each package
  a verified index names, fetched by the sandbox, held to the index's
  SHA-256 and handed over at `sandbox::HANDED`, by its file's name alone;
  a package atomos built, which the step lays at its own place,
  `packages::BUILT`; or nothing, and dpkg is asked that no package is half
  installed. So the package module's standards -- no service started, what
  a package enabled taken back, what may not ship refused -- stand around
  every install. The package module's way to install a package atomos
  built, `apt::install_local`, has a row of its own, granted to the
  module that builds one, `atomos_modules::zfs`; any other module asks for
  packages by name.
- **The closed list of recipes**, `atomos_modulekit::recipes`, whose
  doors alone call the facility's `run`, `ask` and `build` (§15.11), each
  recipe's door a row of its own, granted to its module: OpenZFS's
  `build` (`atomos_modules::zfs`), the XDP ingress program's `build`
  (`atomos_modules::ingress`) and atomos's own image programs' `run`
  (`atomos_engine::programs`, which alone asks the one question, which
  ids an environment maps, `Question::asked`). Each recipe's programs and
  options are written there -- the XDP compile's read from the one place
  the ingress program pins its object with them -- and the image
  programs' cargo is the one of the toolchain the build verified; a place
  a recipe is given is refused unless it is an absolute path with no `.`
  or `..`, and a name unless it is a file's name alone, so neither is read
  as an option (a property test holds it). OpenZFS and the
  XDP program are built over a recipe's root, read-only, in a namespace
  of the builder's own id, their answer what the output directory holds
  (roadmap M24.6); the image programs run only in a
  `facility::Environment`, which the image is not, and which a build's
  image is no more passed for than for any other type (a `compile_fail`
  doc test). A recipe more is a change to that list, to §15.11 and a row
  of the owner table.
- **The image's cache builders' step**,
  `atomos_modulekit::sandbox::Cache::made`, which alone calls `caches`,
  the build's end's door (§15.18), and is granted to the engine's stage
  that makes the image's caches (`atomos_engine::image_caches`), which
  calls it once, over the finished tree, and to the tests that go through
  it. It is given the sandbox, the tree and the moment, and names no
  program: each of the seven the tree holds runs from its path in the tree
  with the arguments the closed type `Cache` fixes, a path changed that
  none of those that ran declares stops the build, and `ldconfig`'s
  auxiliary cache is taken out again. An eighth builder is a change to
  that type and to §15.18.

A sandbox that passes on the grant it is given passes on its commands and
no others -- it may only date them, `Grant::dated` -- and the engine's says
in the build's log under whose grant each program ran. What the compiler
does not hold is code that reaches a granted program as data. A package
atomos built carries maintainer scripts its module wrote (OpenZFS's
`postinst`, `depmod` for its kernel), held by review until such packages
leave the image with the base layer of decision 0300 (roadmap M24.3); a
recipe's sources run as its build runs them (OpenZFS's `configure`), held
to the digest its module pins; and dpkg, the maintainer scripts and the
cache builders read and run what the image holds when they run, which
every module writes --
a file in `/etc/dpkg/dpkg.cfg.d/`, a program a script calls by its name
-- held by review and by §12a, under which no module changes a file a
package ships. The engine's own sandbox, which no module's code can name
(§5), has methods of its own that run what they are given, for the engine
and its tests. A module's own work is written in Rust instead, as the
trust module writes the bundle of roots that `update-ca-certificates`
would.

**A helper of the atomos Desktop's is no external command** (the owner's
decision of 2026-12-20 on the archive reader, Q8; roadmap M12.24, [decision
0139](docs/decisions/0139-the-desktop-s-helpers-confine-themselves.md)). It
is a program of the image's own, shipped with the program that starts it,
started by its absolute path to do one piece of work on input the program
must not trust -- an archive read, an image decoded -- in a confinement it
lays itself before it reads a byte of that work. Nothing on the machine is
hoped for, which is what the ban is about. The clause is as narrow as the
mechanism: one primitive starts a helper, `atomos-syscall`'s `pidfd_spawn`
-- the C library's pidfd_spawn(3), an explicit map of descriptors and no
other, an environment the caller writes whole, no `PATH` -- and one module
calls it, `atomos-confinement`'s launcher (`launch.rs`): the compositor
starts no program, the greeter being a unit of the system manager as the
shell's components are (Q-652, answered 2026-12-25); there `Command` and
the `exec` family stay refused -- inside the very function whose `#[expect]` lifts Clippy's
refusal of `pidfd_spawn` as everywhere else, for the `lint` stage's rule
of §7a rule 17 holds what a lift names to the rows that grant its file.
The compositor's `shell::supervisor`, which started the desktop shell's
components under §15.16 and was to start the input method's front end,
`/usr/bin/fcitx5`, as well, ended on 2026-12-24 (D-20261222-2030), when
the desktop shell's components became units of the person's session. It is
not a way to run a program of the machine's, a shell or another's binary,
and a second caller is a change to this paragraph and to the check that
holds it. Which crates may start a
helper at all is the direction table's (§5): a crate reaches the launcher
only by a row that names `atomos-confinement`, and each such row is reviewed as
the start of programs it allows. A helper confines itself before its work, and
one that cannot lay a layer ends there (exit 71, `EX_OSERR`) and never works
unconfined. What it may call is a list read against one refused set,
project-wide: `atomos-confinement`'s `system_calls::REFUSED` -- the calls that
run another program, reach another process, mount, load into the kernel or
change a namespace, `io_uring` and `userfaultfd` among them, each with its
reason -- which no helper's list may name: refused as a list is read, and
refused again where a filter is installed, however its list was made. A call
taken out of that set is a change to this paragraph.

**The Console's host-spawn service starts no program either** (the
rulebook's R22.34 and R22.35; roadmap M22.24, [the port's
plan](docs/desktop/ports/console.md)). The Console is confined like every
app of the atomos Desktop, and a shell started inside its confinement would
be confined with it, so the person's shell is started outside, as a unit of
the person's own service manager: `atomos-console-host` asks systemd over
the bus to start a transient unit (`StartTransientUnit`, the typed
`start_transient_unit` of the one client of systemd's manager,
`atomos-systemd-client`), and systemd starts it as it starts every unit.
Nothing on the machine is hoped for: the program is the person's shell as their session names it (`$SHELL` in their service
manager's environment, `/bin/sh` where it names none), or the command the
Console was asked to run, and the service starts neither itself. The clause
is as narrow as the call: one file asks for it, the service's `shell.rs`,
by the client's function, which the client alone makes the method of; the
service asks only for a caller the person's service manager places in the Console's app unit,
`app-de.ts13.atomos.Console.service` (decision 0239), which the image installed -- not transient, its unit file and every drop-in
under `/usr` (R22.35) -- and the Console hands its terminal only to the
service the manager places in the service's own unit, installed alike. It
is not a way for any other code to have the manager start a transient
unit -- a program the image did not install as a unit -- and a second file,
or a second caller of the service, is a change to this paragraph and to the
check that holds it. Starting a unit the image installed is the manager's
ordinary work, and no clause of this section's.

**The development environments' command starts the person's own
programs** (the owner, 2026-12-23 06:52, D-20261223-0652-6; [decision
0298](docs/decisions/0298-development-environments.md); roadmap M3.201,
M3.202; [§15.19](#15-exceptions)). An environment is a Debian userland
the person develops and runs foreign programs in, and what runs there is
the person's own choice: nothing of the machine's is hoped for, which is
what the ban is about. The clause is as narrow as the calls. One file of
`atomos-environment` executes, after joining the environment's
namespaces, the person's own command -- the argument list the person
gave, or Debian's `/bin/bash` as a login shell where they gave none --
resolved along the environment's `PATH` inside the tree by the command
itself and executed by its absolute path through `atomos-syscall`'s exec,
the environment's one list of variables written whole, directly or inside
the nested user namespace that maps the person's own id alone
(`--unprivileged`); before that, the same file asks the system manager to
place the process in the environment's unit with `AttachProcessesToUnit`,
never `StartTransientUnit`. The command forks for that and starts nothing
else. The environment's init forks the environment's first process and
executes nothing. The environments' privileged service executes nothing,
and asks the system manager, from one file of its own and with
`StartTransientUnit`, for one unit form only,
`atomos-environment-<uid>-<name>.service`, whose one command is the init.
A second file, a second caller or a second unit form is a change to this
paragraph and to the check that holds it. §15.16, which the grant names
too, is not used: an environment's programs reach the compositor through
the session's ordinary Wayland socket, as every other client of the
person's does (decision 0298, section 12).

Two things are unaffected. This governs our own code, not the software in the
image: Unbound, Kea, systemd and the kernel are C and that is
fine. And it governs build paths, not the test environment — a test may invoke
a reference implementation as an oracle, because a test runs on our machines and
a build runs on the operator's.

**Enforcement:** a way to start a program is refused at compile time by its
resolved path, never looked for in the source's text (decision 0259 §14):
Clippy's `disallowed-methods` refuses `std::process::Command::new`, the C
library's `system`, `popen`, `exec` family, `fexecve`, `posix_spawn`,
`posix_spawnp`, `fork`, `vfork`, `forkpty` and `clone`, and `atomos-syscall`'s `execv` and
`pidfd_spawn`, however a `use` brings them in -- under another name, in a
group, by a glob, through `extern crate` -- or a macro writes them, or a
function pointer takes them, in a crate's tests as in its code; cargo-deny
refuses `nix`, whose `exec` family is safe to call. Each refusal is a row of
the one owner table, `ci/owners.tsv` (§7a rule 17), which names the files
granted to lift it -- the handover's `exec` in `atomos-init` and
`atomos-syscall`, the helpers' launcher of `atomos-confinement`, the
exceptions of §15 and the test
kit's one way, `atomos_testkit::run` -- each lifting it by an `#[expect]`
with its reason; the `lint` stage's rule of §7a rule 17 holds every lift to a
granted file and every grant to a lift, and what each lift names to what its
file is granted -- Clippy lifts a lint for all an attribute stands on, so
that a lift granted `pidfd_spawn` would let `Command::new` and
`libc::system` through beside it, and the rule finds each such path,
however imported -- and the rows of the C library to
the functions they name by a test of `atomos-syscall` that lifts each by
name. What no path can refuse is held by two rules of the `lint` stage, over
every Rust file of `crates/` and `fuzz/`. C-PROCESS-3 (§3 transient units), a positive
set: outside its tests, the files that name the client's
`start_transient_unit` -- a call, a path, an import under any name, a word
or a macro's tokens -- are exactly the host-spawn service's `shell.rs`, which
must, and the client's `src/manager.rs`, which defines it; and the files
that write the service manager's `StartTransientUnit`, a method's name on
the bus -- in a string, a byte or C string, a word or a macro's tokens --
are exactly the client's `src/manager.rs`. And C-PROCESS-2 (§3 starters): no starter's
system-call number handed to `syscall` -- `SYS_execve`, `__NR_execve` and their kin, or
x86-64's number written out; and no starter of the C library's declared
again in an `extern` block, by its name or its `link_name`. The
development environments' two files join these grants in the blocks
that write them, never before, each with its breakers: the command's
file of `atomos-environment` a row of `ci/owners.tsv` for the exec it
lifts (M3.202), the privileged service's file the `§3 starters` rule's
one file beside `shell.rs` (M3.201). A test starts a program only
through the test kit (§7).
The `unsafe` stage verifies that
`#![forbid(unsafe_code)]` is present in every crate root except the six
exceptions' seven crates; that each of them carries `#![deny(unsafe_code)]`;
that exactly seven hard-coded module paths carry `#[allow(unsafe_code)]`, one
in each; that `unsafe` appears nowhere but under those seven modules; and that
every `unsafe` block is immediately preceded by a `// SAFETY:` comment.

### Nothing makeshift ships

We write atomos without makeshifts: no shell script, no `sh -c` line, no
interpreter handed a script, and no unit command run past its sandbox (`+`,
`!`, `!!`) in anything atomos writes -- what atomos does itself is typed,
tested Rust, started by its path from a unit of its own. Whoever sees no
proper way stops and asks the owner before anything is written. It is a rule
for how we write atomos, held in review (the owner, D-20261224-1354): atomos itself neither
looks for scripts in an image nor reports them, and a person's own service
runs what they declare.

## §4 Dependencies

The criterion is: **maintained, widely used, proven → take it. Otherwise build
it yourself.**

A dependency is accepted when it is actively maintained, broadly deployed, and
carries a licence whose source is open (§11). A C component is no longer disqualifying (§3), but
it does raise the bar: a `*-sys` crate is a second build system and a second
source of platform surprises, so the library behind it has to be worth that. A dead, exotic, or only-half-fitting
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
does, why this one, what the alternative was, and what it would cost to drop it
(C-DEPS-1).

**Enforcement:** `cargo-machete` fails on unused dependencies. It runs on
stable, which §2 requires — `cargo-udeps` needs nightly and is therefore not
usable here.

Its known sharp edge is a false positive when a crate's package name differs
from the name it is imported under. It is run with `--with-metadata`, which
resolves those correctly. Where that still misfires, the dependency goes into
`[package.metadata.cargo-machete] ignored = [...]` **with a comment saying
why** — an unexplained ignore is how a real unused dependency hides. `cargo-audit` fails
on known vulnerabilities. `cargo-deny` fails on a licence off §11's list, banned
crates, duplicate versions of the same crate, and a dependency on any
version at all (`wildcards = "deny"`), over the workspace's graph and the
fuzz targets' alike. One exception is written in `deny.toml`:
`allow-wildcard-paths`, which lets a path dependency of a crate never
published go without a version, as the fuzz targets name the workspace's
crates by their paths. It is held to that: the `lint` stage's rule of §7a
rule 17 fails a path dependency, in any manifest of the repository, that
names no crate of the workspace under `crates/`.

**The dependency tables (C-DEPS-1).** Every direct dependency -- of a crate
of the workspace or of the fuzz targets -- is judged once, in a row of
`ci/dependencies.tsv` (the owner, 2026-12-20; roadmap M3.101): the version
judged, by the part Cargo counts compatible versions by (`1`, `0.22`); the
decision records that decide it, by their numbers; the four fields of their
paragraph -- what it does, why this one, the alternative, what dropping it
costs; its maintainers' health, as read and when; its pain, one (no burden)
to five (act now); and what to do: `keep`, `watch`, `update M<row>` or
`replace M<row>`, the roadmap's row that carries the work. To remove one is
no recommendation: a dependency judged removable is removed in the change
that judges it so. Only a record in force decides -- accepted, amended, or
superseded in part -- and a row that no cited record in force decides is
a dated debt (`until:`, `row:`) until one does (the coordinator,
2026-12-24). The `deps` stage's rule C-DEPS-1 fails a direct dependency
without its row, a row without its dependency or twice, a row judged at
another version than the lock resolves, a cited record that does not name
the crate, a row no record in force decides that is no debt, a pain
outside one to five, a recommendation of another form, or naming a row the
roadmap does not hold or holds as built (90 % or more), and a list that
does not declare its columns.

`docs/dependencies.md` is written from the list, the locks and the
licences `cargo metadata` reads by `cargo xtask generate dependencies`, in
two tables -- what a member of the workspace links, and what serves
development alone -- with what the lock and the metadata say of each
counted, never written by hand: its version, its licence, the crates of
ours that use it, the packages it alone brings into the lock's graph and
those beneath it. The licences are Cargo's to say, so stage 2 holds the
page to its writing, as every generated file of `ci/generated.tsv` is.

**No Git library (C-DEPS-2, class S).** atomos's own code depends on no
library of Git's (Q-491, 2026-12-16; Q-423 as amended 2026-12-20): what
atomos needs of a history it writes in Rust, and Git stays a person's
optional tool outside it. `ci/owners.tsv` bans gitoxide -- `gix`; `gix-hash`,
the object id each of its crates that reads a repository is built on; and
`git-repository` and `git-hash`, their names before -- and libgit2 --
`git2`, and `libgit2-sys` under any binding -- from every graph, and
cargo-deny refuses any of them however it comes in. Keeping Git out is the
decision itself, a security invariant, not the memory of a removal.

### One owner per data format (C-FORMATS-1, C-FORMATS-2)

**C-FORMATS-1** (STD-UNI-02, STD-SEC-40): every data format atomos reads
or writes has **one owner**, the crate of the workspace that reads and
writes it, and no other crate reads it -- one implementation of a
function (§1, §5d rule 28), and a hostile input met by one bounded,
fuzzed reader rather than by several, each with its own idea of what a
hostile input is (the coordinator's rule 1.2 (a) of 2026-12-22). The
format table, `ci/formats.tsv`, names each format a decision gives one
owner: its owner, whether the owner reads it, writes it or both, the
foreign crates it does so with -- its **libraries** -- the fuzz targets
that read it, and the decision. Where a decision puts the reading and the
writing in two crates -- a decoder confined in a helper, the one writer of
pictures -- the format is two rows, one that reads and one that writes,
each with its owner: a library stands on at most one row that reads it and
one that writes it (the coordinator's decision of 2026-12-24).

- **A library is its owner's, by construction.** `cargo xtask ci --fix`
  writes each library's entry into `deny.toml`'s `[bans] deny` beside the
  owner table's (§7a rule 17), so that cargo-deny refuses the library over
  the resolved graph, however it is named or imported -- Bazel's
  `visibility`, as Cargo has it -- to every crate but its `wrappers`: its
  owners, whose built code takes it; the foreign crates of the lock that build on the library
  (`foreign:`, a dependency's own concern); the crates whose tests alone
  take it as an implementation independent of the owner, to write or
  judge their inputs by (`tests:`, §4's differential tests, a
  dev-dependency only) -- the fuzz project among them, ours though no
  member, only where a fuzz target of the row's own uses the library to
  write its inputs by; and the crates whose debt
  `ci/format-dependents.tsv` lists.
- **A crate whose built code takes a library beside the owner is a debt**,
  a row of `ci/format-dependents.tsv` with its last day and the roadmap
  row whose work moves the crate onto the owner (C-LISTS-1); a debt paid
  is a row taken off.
- **A format of atomos's own code** names no library. Nothing can refuse a
  second reader written by hand, and a scan for one would be the kind the
  owner rejected (decision 0279 §2): review finds it, and the table says
  whose the format is.
- **A format that is not ours names its standard** (C-FORMATS-3, §13a):
  `standard:`, the standard that defines the format and its version, and
  `versions:`, each constant and member of atomos's code that carries that
  version (`<path> <item>`, the item a constant's `NAME`, a member's
  `Type.field`, a `json!` document's `"member"` or a member compared,
  `.field`), comma-separated. Those items alone keep a number in a first
  line or a member; one the rule would not refuse is a finding, so that the
  column names what the code holds.
- **Every format read is fuzzed through its owner** (C-FORMATS-2, §7): a
  format the owner reads names at least one target of `fuzz/Cargo.toml`,
  each a `[[bin]]` at `targets/<name>.rs` whose source names the owner's
  crate; a format the owner only writes may name none.

The C decoders atomos links through a binding crate -- libbz2, liblzma,
libzstd and zlib -- are reached only through the safe crate built on each
(`bzip2`, `liblzma`, `zstd`, `flate2`), rows of the owner table
(STD-SEC-40). Which crates may take those safe crates is the crate-graph
half of STD-SEC-40's decoder part, and it is deferred: the compression
formats' four rows -- deflate (`flate2`), xz (`liblzma`), Zstandard
(`zstd`) and bzip2 (`bzip2`), each owned by the bounded decoder
`atomos-archive-decoder` -- are added when that crate lands with the move
of every decoding site onto it (boundeddecoder; roadmap M0.317 carries the
rows), and until then the four safe crates are open to every crate. The
other half, whether a decoder runs in a confined helper, is the helper's
construction (decision 0139), which no crate graph holds.

**Enforcement:** stage 1's `lint` stage runs C-FORMATS-1 (class C), which
fails an owner that is no crate of the workspace or whose built code does
not depend on its libraries; a line that holds a control character but the
tab; a library that is no package of the lock, is read by two rows or
written by two, or is refused by a row of `ci/owners.tsv` too; a foreign crate that is a
crate of the workspace, is no package of the lock or builds on no library
of its row; a crate of `tests:` that is not of the workspace, links a
library in its built code or depends on none; the fuzz project in `tests:`
where no fuzz target of its row uses a library of the row it depends on,
and a library the fuzz project depends on whose row does not name it in
`tests:`; and a debt of a library no
format names, of an owner, written twice, of no crate of the workspace
or of a crate that depends on the library no longer -- and C-FORMATS-2
(class T), which fails a format read without a fuzz target and a target
that is no `[[bin]]` at its path, is not there, does not lex or names no
crate of its owner. The rule of §7a rule 17 fails a `deny.toml` that is
not what the two tables generate, `cargo xtask ci --fix` writes nothing
while a row of either list is out of its form, and cargo-deny in the
`deps` stage refuses each library to every crate its entry does not name.

### Cryptography: one library, the standard, never our own

The owner's rule (2026-10-18), and not one to argue with:

- **OpenSSL, Debian's, is the one cryptography library** (Q-204). Every hash,
  key, signature, cipher, certificate and TLS connection in atomos and in
  every program it puts into an image goes through it; no second
  implementation sits beside it, so one security update covers all of it.
- **Always the widespread standard, never home-made**: the algorithms, formats
  and protocols everyone uses, through the library everyone audits. A
  structure around cryptography — a file format, DER written field by field —
  may be written here, tested against the standard tool that reads it; the
  cryptography itself never is. **No port of a construction OpenSSL lacks.**
  The one there was -- journald's FSPRG, ported onto OpenSSL's `BIGNUM` as
  an audited port of a construction a peer dictates (EX-5; the owner,
  2026-12-16, [decision
  0095](docs/decisions/0095-journal-verification-in-rust.md)) -- went with
  journald's sealing on 2026-12-22 (the owner; Q-439 as amended). Another
  such port is a decision of the owner's and a line here, never a
  precedent.
  One layer of atomos's own sits between two established implementations,
  by the owner's grant (2026-12-24, D-20261224-1337; roadmap M4.189): RFC
  9001's packet protection -- the packet keys from OpenSSL's TLS 1.3 key
  derivation, header protection, the AEAD, key update, the Retry integrity
  tag and the Initial keys -- between QUIC's transport and OpenSSL's TLS,
  in `atomos-cryptography`'s `quic` module, as every QUIC stack on OpenSSL
  writes it for itself (nginx, HAProxy, ngtcp2's `crypto_ossl`). It
  negotiates nothing, its every primitive is OpenSSL's, and its packet
  protection is RFC 9001's, held to RFC 9001 Appendix A's vectors. One part
  is not an RFC's: the project's keyed QUIC version -- its number, Initial
  salt and Retry key and nonce derived by HKDF from the contact key -- is
  the contactproof study's own construction (its section 4.3: "the
  combination runs nowhere else"), used exactly as RFC 9001 uses version
  1's constants and RFC 9369 a version's own; its argument waits for the
  formal model of the link attestation, and it is widened by nothing
  before that model holds it. Another such layer is a decision of the
  owner's and a line here, never a precedent.
- **As strong as possible**, where that breaks nothing that must work. The
  strengths are [decided](docs/planning/decided.md#certificates-and-acme) and
  change only by a decision.
- **What OpenSSL can do, OpenSSL does** (Q-205): PEM, base64, DER building
  blocks and digests are taken from it before anything is written here.
- **A key is agreed post-quantum** (the owner, 2026-12-13, [decision
  0066](docs/decisions/0066-post-quantum-key-exchange.md)): every TLS client
  atomos runs, ships or writes a command for offers the hybrid
  X25519MLKEM768 first and X25519 after it, from the one list
  `atomos_cryptography::tls::GROUPS`, never a default -- `-groups` to `openssl
  s_client`, `--curves` to curl, a test holding a script's text to the
  constant; a client that cannot be told is a named exception in the
  decision, with why. A client of atomos's speaks TLS 1.3 alone
  (D-20261222-2056-2), one value of `atomos_cryptography::tls` every client
  reads: TLS 1.2 is only an acknowledged exception for a named service --
  one atomos measured speaking nothing newer
  (`atomos_cryptography::policy::TLS_1_2_ALONE`), acknowledged as
  `tls-1-2-alone` with a review day -- spoken by a client made for that host
  alone (`tls::Client::machine_speaking_tls_1_2_with`), never by a version
  of a profile. *Amended 2026-12-24 (standardscrypto):* until then the client
  took TLS 1.2 from every server. *Amended 2026-12-25 (declaredtls12):* the
  acknowledgement built. Every TLS server
  atomos configures agrees the hybrid wherever its software can say so, in
  a tuple of its own ahead of the classical groups, and is held by its claim
  to the group it agrees -- read from its hello, which never decides whether
  a handshake was agreed -- where it cannot, named in the decision with what
  it takes.
  The one link between two atomos devices, the link attestation (roadmap
  M4.189), has a profile of its own beside `tls::GROUPS`: TLS 1.3
  in its external-PSK mode `psk_dhe_ke` alone, the PSK derived from the
  project's contact key, the group SecP384r1MLKEM1024 alone with
  TLS_AES_256_GCM_SHA384 alone, no certificate, no early data and no
  tickets -- `policy::LINK`, which serves no foreign peer (the owner's
  grant, 2026-12-24, D-20261224-1337: the hybrid BSI TR-02102-2 recommends,
  ML-KEM-1024 and AES-256 as CNSA 2.0 requires, and P-384, the one
  classical curve; decision 0066 called such a server "a decision of its
  own").
- **Every signature atomos makes is RFC 10073's
  `COMPSIG-MLDSA87-ECDSA-P384-SHA512`** -- ML-DSA-87 and ECDSA P-384, both
  required -- and **P-384 is the one classical curve atomos chooses** (the
  owner's cryptography standard of 2026-12-13, superseding decision 0066's
  Ed25519, [decision 0074](docs/decisions/0074-the-cryptography-crate.md)).
  Its standing exceptions, each dictated by a constraint outside atomos:
  Secure Boot, RSA-4096 (RSA-3072 for a machine whose firmware refuses
  4096, never RSA-2048); the internal CA and every chain a browser is
  shown, ECDSA P-384 with SHA-384; SSH's keys, Ed25519; a key inside a TPM,
  what the TPM offers. Built item by item through the standard's phase 2
  (roadmap M4.14).

### The one cryptography crate

**One crate chooses cryptography: `atomos-cryptography`** ([decision
0074](docs/decisions/0074-the-cryptography-crate.md)). It holds the
standard as data (`policy`: each purpose's algorithm, parameters and
sources, where the code stands against it, and the standing exceptions) and
every digest, randomness, secret, seal, object seal, password and key
derivation, MAC, base64 and TLS client of atomos's own, and the TLS server a
test stands up for those clients to ask. What it implements it reads from
that data: the parameters are typed values (`policy::SEAL`, `OBJECT_SEAL`,
`PASSWORD`, `KEY_DERIVATION`, `MAC`, `TLS_CLIENT`, `TLS_SERVER`) the modules
take their constants
from, a row is `Held` only with the profile its code reads, and its words
are held to that profile's by a test. A crate asks it for a digest, a seal,
a key, a client; a crate that still names an algorithm itself is a row of
`ci/cryptography-dependents.tsv` with the item of the standard's phase-2
plan or the standing exception that ends it. None of OpenSSL's types
leaves the crate -- a refusal is its `Refused`, words and nothing to
call. **A key is made by its kind:** `policy::keys::KeyKind` is the
register of every kind of key atomos makes or keeps (Q-489, roadmap
M4.62) -- each row its class, holder, home, purpose, lifetime, rotation,
revocation and loss -- and the generators take a kind, never an
algorithm: `key::PrivateKey::made`, `key::x25519_made`, `random::key`,
each refusing a kind of another algorithm and one the register derives
from another or has a program make; `random::private` is for a
secret no row names (a check value, a salt's secret). A new kind of key is
a row of the register first. A test that runs a function over an
algorithm makes `KeyKind::probe(kind)`, which only the feature `probe`
compiles, turned on by a dev-dependency alone (C-CRYPTO-3). The
register's module documentation names what still makes key material
without a kind -- keys derived from a seed everybody has, a key the TPM
makes under a template -- so that none is taken for covered.
Secrets it makes or decodes live in its `secret` types, wiped and
never printed, and are compared there in constant time; randomness for what
stays secret is drawn from OpenSSL's private generator. It is the one
crate that depends on `atomos-openssl`, OpenSSL's binding ([decision
0261](docs/decisions/0261-atomos-openssl-the-one-openssl-boundary.md),
§3): no other crate links OpenSSL at all, in its code or its tests (a test
may still run the `openssl` program as a reference, §3). The TLS checker's
handshake, which offers what the policy refuses (OpenSSL's security level
nought), is its module `tls::audit`, compiled only with its feature
`audit`, which the test daemon alone enables and names.

**Enforcement:** the `contract` stage's job `contract/cryptography`
(`atomos_conformance::cryptography`, run by the CI's driver) holds the rule
on what `cargo metadata --all-features` resolved for both workspaces -- not
on a manifest's text -- so a dependency is seen whatever section, target or feature declares it,
however it is renamed, and through whatever crate pulls it in:

1. Every package of either lock that does cryptography -- by its crates.io
   category `cryptography`, a `links` key naming a native cryptography
   library, or a name of the audit's lexicon -- is a row of
   `ci/cryptography-crates.tsv` with its kind (`policy`, `legacy`,
   `memory`, `non-security`); an unlisted one fails, whatever its name.
2. Every edge into such a package that is not `memory`, from a member of
   either workspace but the policy or from a package that does no
   cryptography itself, is a `dependency` row of
   `ci/cryptography-dependents.tsv` admitting its kind (`dev`, `build`,
   `normal`).
3. In a member with such an edge, every Rust file that names the package --
   read as tokens: a path from the root (`::openssl::` too), a `use` alone
   or in a group, `extern crate`, under the name the member gave it -- is a
   `file` row admitting its scope: `test` where every naming is test code
   (`tests/`, a `#[cfg(test)]` or `#[test]` item, a module only those
   declare), `code`, or `public` where the file's public API hands the
   package's type on. A member without the edge cannot name it: the
   compiler refuses.
4. `atomos-cryptography`'s own public API names no type of a cryptography
   crate: a secret is `atomos-secret`'s, which is built on `zeroize`
   (decision 0156), and `atomos-cryptography` names it without
   re-exporting it (rule 11).
5. A row's end is a phase-2 item, a standing exception `policy/mod.rs`
   defines, `test`, `audit` or `non-security`; `test` admits test code
   alone. A row of atomos's own code -- a member's edge, or a file -- that
   a phase-2 item ends is a debt, its `until:` and `row:` before its why,
   and one a standing exception ends the owner's grant, its `granted:`:
   such a row that does not say so fails, what the list gains against its
   base is the lists' rules' (C-LISTS-1 and C-LISTS-2, §10), and a row that
   matches nothing fails.

Its tests hold the fixed cases and a breaker for each way around the
rule. This audit, with its one table, is what holds the one cryptography
library: no list of forbidden crates stands beside it in `deny.toml`,
since every cryptographic package of either lock is a row of its kind or
fails here, and two tables of the same crates drift (the coordinator's
ruling of 2026-12-24 on standardscrypto's review). What it cannot see,
said: an algorithm named in a string literal or a configuration line, and
one assembled at run time (the claims on a running machine). The token
audit of string literals the standard's item 21 named is dropped (the same
ruling, on the owner's of 2026-12-22 against scans for what must not be):
no crate but `atomos-cryptography` reaches OpenSSL (C-CRYPTO-1), so a name
elsewhere reaches only an outside program's configuration, which the one
machine-wide OpenSSL configuration is to hold (roadmap M4.34, item 6).

The three fences around the policy are the `deps` stage's rules of
`atomos-conformance` (`crates/atomos-conformance/src/cryptography/`),
read from the manifests, the resolved features and the Rust the index
holds, each with its breakers:

- **C-CRYPTO-1** (class P, decision 0279): the packages that depend on
  `atomos-openssl` are exactly `{atomos-cryptography}` -- one row of data,
  matched as a set to every table of dependencies of every member's
  manifest and the fuzz targets', a target's included, under whatever key
  (decision 0261). A second dependent fails, and so does the policy
  without its binding; no row of `ci/cryptography-dependents.tsv` admits
  one.
- **C-CRYPTO-2** (class S): no package but `atomos-testd` enables
  `atomos-cryptography`'s feature `audit` -- in its dependency's features,
  the workspace's entry or a feature of its own -- no feature of the
  policy's but `audit` itself turns it on, and no Rust but the policy's
  and the test daemon's names `tls::audit`: by its path, in a group at any
  depth, by a glob or a macro's metavariable, or through `tls` imported
  under another name, a raw identifier read by its word. The
  absence is the security property itself: the handshake offers what the
  policy refuses, and a second crate that reaches it could speak below the
  policy.
- **C-CRYPTO-3** (class S): a crate's weakening feature is turned on only
  by its sanctioned builder -- a dev-dependency or the fuzz targets'
  workspace -- as one list in the rule's code says. A feature its crate's
  own manifest names in `[package.metadata.atomos]` as `fuzzing-only =
  [...]` opens a keyed layer for the fuzz targets (§7, "A reader behind an
  outer layer is fuzzed past it"), `atomos-cryptography`'s `harness` the
  first, which binds a `ClientHello` under the link's pre-shared key:
  `fuzz/` alone turns it on, no build root of the main workspace.
  `atomos-cryptography`'s `probe`, which compiles `KeyKind::probe` -- a
  test's key of an algorithm it names, of no row of the register of keys
  (roadmap M4.62) -- is a dev-dependency's: the root of the workspace with
  its tests' dependencies alone turns it on, no root a program is built
  in. The rule judges every build root of the main workspace -- the
  workspace, the workspace with its tests' dependencies, each program
  whose build works out a cache epoch -- as
  `crates/atomos-epoch/data/resolved-features.tsv` says, which the stage
  holds byte for byte to cargo's own resolution (§13): what cargo unifies
  is judged, however a crate turns the feature on, never a manifest's
  text. A missing feature is refused where its crate's own marker tells
  it -- a name of `fuzzing-only` that is no feature of the crate's -- and
  where the list names a feature its crate is there without, the rule
  says it cannot tell; a weakening feature known where the resolution
  cannot be read fails closed. Such a feature hands out what the crate
  exists to keep, or makes a key the register does not hold.

**Status:** `rcgen`, `x25519-dalek`, `ssh-key`, the vault's `argon2`, `hkdf`,
`sha2` and `base64ct`, and `rustls` with `ring` are gone: HTTPS is OpenSSL's,
through `atomos-https` ([Q-237](docs/QUESTIONS.md#settled)), and so is the
vault's cipher, AES-256-GCM-SIV ([Q-236](docs/QUESTIONS.md#settled)) --
and `chacha20poly1305`, which read a vault sealed before it, went with
[decision 0082](docs/decisions/0082-no-compatibility-before-1-0.md).
`openssl` and `openssl-sys` went with [decision
0261](docs/decisions/0261-atomos-openssl-the-one-openssl-boundary.md):
OpenSSL's binding is `atomos-openssl`, adopted, and every crate that named
OpenSSL itself -- the engine, the vault, the test daemon, the modules, the
OCI client, the keyring's and the command's tests -- asks
`atomos-cryptography`, so `ci/cryptography-dependents.tsv` holds no row of
OpenSSL's.
Every client offers the hybrid key exchange, and the claims of every TLS
server hold the group it agrees; the internal CA is P-384 (Q-202) until
roadmap M4.13 moves it under the signature rule. One program in an image
speaks TLS through another library than OpenSSL, against the first rule
above: the kiosk's Chromium, on its bundled BoringSSL (decision 0066) --
open for the owner's ruling. NTS is OpenSSL's on both sides (decision
0207): its cipher, AES-SIV-CMAC (EX-5), and its key exchange's TLS 1.3,
the hybrid first and `ntske/1` agreed, through `atomos_cryptography::nts`,
`tls::NtsClient` and `tls::NtsServer`, for atomos's own time service,
which serves time where chrony did.

*(Amended 2026-12-23, [decision 0300](docs/decisions/0300-the-exit-from-debian.md): the owner, voice, 02:06 and 02:29 --
OpenSSL alone, GnuTLS and nettle removed, Chromium the one browser and built
by atomos from its release, unpatched.)* OpenSSL is atomos's build of its
3.5 LTS release (roadmap M24.18); curl is built on it, and GnuTLS leaves the
base with its last user. **One exception is named, and bounded: the
browser's own TLS, as its project releases it.** Chromium carries BoringSSL
inside it, and atomos builds Chromium from Google's release without a patch,
so unbundling it is no option (M24.24); BoringSSL serves the browser alone,
nothing else links it, and its fixes come with Chromium's releases, which
the base's intake takes as Chromium's normal updates.

### Own Rust for control logic, established implementations for cryptographic protocols

The owner's principle, confirmed on 2026-12-15 (~23:30, voice): **control
logic is atomos's own Rust; cryptographic protocols use established
implementations.** Autorate, the mDNS reflector and containment are atomos's
own code; WireGuard is the kernel's, TLS is OpenSSL's (Q-363: "never
rustls", so the owner's spoken "rustls" reads OpenSSL here), MACsec's key
agreement (MKA) is Debian's wpa_supplicant (decided the same night, ~23:25,
Q-560), and IPsec, when it comes with the cloud images, is strongSwan's,
IKEv2 alone (Q-572). A protocol whose keys are negotiated -- election, key
wrapping, integrity values, timers -- written anew is the classic source of
vulnerabilities; the implementation everyone runs, contained by its unit's
sandbox, is the safer one. This is the protocol-level reading of "Always
the widespread standard, never home-made" above, and it never licenses
atomos's own primitives: a port of a published construction stays the one
named exception of this section (Q-500).
*(Added 2026-12-20, reconciliation R-14.)*

## §5 Workspace and dependency direction

Every crate of the workspace has its row in the table below, saying its
responsibility, and every row names a crate of the workspace: the `deps`
stage's rule C-CRATES-1 (`atomos-conformance`) holds the table and the members of
`Cargo.toml` to one list, at every commit. How many crates there are is
written nowhere by hand; the list is the count (roadmap M0.111). Every
crate atomos builds, the fuzz targets' package among them, is named
`atomos-` and its words, lower-case letters and digits with a hyphen
between two (C-WORKSPACE-1, the `deps` stage's; STD-NAME-05). A crate is
created when its responsibility is named, even while empty. Cutting a grown
monolith into crates afterwards does not work — by the time you try,
everything depends on everything.

Each crate was added, or removed, deliberately and with the reason written
down
(`Q-015`, `Q-019`, `Q-054`,
the owner's order of 2026-10-10 that put showing and asking each in a crate of
its own, §6b, that of 2026-10-11 that made the template engine atomos's own,
[decision 0030](docs/decisions/0030-the-template-engine-is-ours.md), Q-157,
which made the provider a test stands in front of an image a crate of its own,
Q-237, which made one HTTPS client on OpenSSL a crate both sides ask over,
and Q-339, whose §5d rules 3 and 28 made the hypervisor `atomos test` and the
acceptance tests both start a machine on a crate the product holds and the
harness uses, and whose rules 8 and 28 made what both sides of this table
need -- a journal line's priority, the kernel's mount table -- and what the
build scripts share each a crate named for what it holds, and the
architecture review of 2026-12-22 (archreview-r2, F1), which by the same
rules took the image `atomos test` boots out of the engine, whose delivery
is every image's, into a crate both sides use, and Q-370, whose
check of a pool's members takes a label's SHA-256 through OpenSSL (§4),
which PID 1, linking the C library alone, cannot carry, and [decision
0068](docs/decisions/0068-every-program-names-its-commit.md), which made
what every program says of the commit it was built from a leaf every
program may reach, and the reading of the revision the tooling states, which
no program carries, a build dependency of its own), Q-406, whose answer
made the updater a program of atomos's own, on the target, with the network
in one process and the disk in another --
[decision 0067](docs/decisions/0067-atomos-writes-its-own-updates.md) --
decision 0070, which gave the workspace's own tasks -- the manual built and
checked -- a program of their own that is never shipped, and [decision
0074](docs/decisions/0074-the-cryptography-crate.md), which made the one
place atomos's own code chooses cryptography a leaf every crate but PID 1
may reach, and [decision
0075](docs/decisions/0075-the-vulnerability-scan.md), which made the
vulnerability scan of round 16 -- the feeds, their formats and the matching,
which the scans of roadmap M4.4 to M4.7 extend -- a crate of its own, and
[decision 0089](docs/decisions/0089-dns-threat-feeds.md), which made the
fetcher of the DNS threat feeds a program of atomos's own, on the target,
with the network and nothing else, and [decision
0086](docs/decisions/0086-xdp-and-the-dhcp-limit.md), which made the one
process that holds `CAP_BPF` -- the loader of the XDP program in front of
the network stack, and the agent every machine runs (Q-319) -- a program of
its own, on the target, with no socket at all, and [decision
0099](docs/decisions/0099-hardware-requirements-per-image.md), which made
what an image needs of a machine's hardware, what a machine has as its
kernel says it and the one comparison of the two a leaf both the build and
the updater on the target reach, so that what the installer refuses, the
updater and `atomos doctor` refuse, and [decision
0097](docs/decisions/0097-the-velocity-brake.md), which made the velocity
brake -- one count, one ledger and one approval, executed alike by every
party where an act takes effect and signed in the command line -- a crate
of its own that none of them owns, and [decision
0127](docs/decisions/0127-volumes-replicated-by-atomos.md), which made the
decisions of atomos's own replication of the volumes that do not replicate
themselves -- the fencing token, the node agent's Lease held on the boot
clock, whom a copy is pulled from and the snapshots' grid -- a leaf every
party decides alike by, and [decision
0158](docs/decisions/0158-the-postgresql-pooler.md), which made
PostgreSQL's protocol and atomos's own lexer of its SQL a leaf every program
that speaks to PostgreSQL may reach, and the pooler's engine -- sessions,
connections, the state carried between them and the commit-timestamp
fence, with no input or output -- a crate of its own the per-node pooler
is built on, and the owner's decision of 2026-12-18
that rewrote the GNOME desktop in Rust, [decision
0103](docs/decisions/0103-the-desktop-s-licence-boundary.md), whose apps are
a model and a program each, built on a kit and tested by a harness of
their own, translated through a catalogue every side writes the one way,
decisions 0119 and 0120 of 2026-12-20, which made the check of a bill of
materials against CycloneDX's own schema a development dependency of its
own in place of a general validator, and the C library's binding of a
message domain the third crate that may say `unsafe`, in place of
another's binding, [decision
0121](docs/decisions/0121-the-network-manager-speaks-route-netlink-itself.md),
which made the network plan a leaf the settings' writer and the Network
Manager share, and the Network Manager, the one writer of a machine's
links, a program of its own, and the owner's decision A-2 of 2026-12-18,
[decision 0125](docs/decisions/0125-atomos-syscall.md), which made every
system call atomos makes beyond the standard library's a leaf of its own
-- rustix adopted, and the one crate whose unsafe code makes them -- so
that PID 1 holds no `unsafe` of its own; and [decision 0126](docs/decisions/0126-atomos-yaml.md),
which made the YAML every file of atomos is written in a language read by
a reader of atomos's own -- one grammar for the configuration, the
settings file, the editor and the substitution of variables, every refusal in the file's
terms; and [decision 0131](docs/decisions/0131-multiprecision-adopted-from-rug.md),
which adopted rug as a crate of atomos's own, the one place atomos talks to
GNU GMP, MPFR and MPC, its `unsafe` held to one module (§3); and [decision
0135](docs/decisions/0135-tar-and-zip-are-atomos-s-own.md) of the same day,
which made tar and ZIP atomos's own: one reader and writer of each --
since 2026-12-24 the readers a crate of their own, `atomos-archive-read`,
apart from the writers' leaf -- that every reader of an archive reaches, in
place of two crates and three implementations of atomos's own; and [decision
0150](docs/decisions/0150-atomos-dbus.md), which made D-Bus as atomos speaks
it -- the codec the bus broker and every client share, fuzzed once, and the
synchronous client of every program that links no GLib -- a leaf of its own
over the kernel's sockets; and
[decision 0149](docs/decisions/0149-the-event-loop-adopted-from-calloop.md),
which adopted calloop as the compositor's event loop on `atomos-syscall`'s
epoll, timerfd and signalfd, and with it ended the forks; and Q-366, which folded telemetry into one agent per
device, `atomos-node`, a program of its own on the target that reads the
journal and asks over HTTPS --
[decision 0122](docs/decisions/0122-the-journal-shipped-by-atomos-node.md); and [decision
0137](docs/decisions/0137-dhcpv4-a-state-machine-of-atomos-s-own.md), which
made DHCPv4 -- one codec, the client as a state machine, the option policy
and the privacy of each network -- a crate the Network Manager's engines,
the test daemon's server and the installer's probe share; and [decision
0136](docs/decisions/0136-varlink-synchronous-for-the-network-manager-s-model.md),
which made Varlink -- the protocol the Network Manager serves its model
over and its engines, the firewall's writer and the agents call it by -- a
leaf of its own that none of them owns;
and the owner's decision of 2026-12-20 that the archive reader waits for
the desktop's mechanism of confined helpers, built early, [decision
0139](docs/decisions/0139-the-desktop-s-helpers-confine-themselves.md),
which made the start of a helper and the layers it confines itself by a
crate of their own, the first slice of every app's confinement;
and [decision
0224](docs/decisions/0224-the-scan-service-escl-over-tls-to-a-confirmed-key.md),
which made scanning three crates: DNS-SD asked once over multicast DNS, a
reader `atomos-reflect` shares; eSCL as a client speaks it, over the
one HTTPS client; and the scan service, the one owner of every scanner;
and, amended on 2026-12-23, the eSCL simulator a crate of its own: test
code the scan's tests and the test daemon in a QEMU machine both serve
scanners with, which neither could hold for the other -- served by the one
server of a simulated device, `atomos-device-simulator`, which the
IPP printer simulator, `atomos-ipp-simulator`, a crate of its own for the
same reason, answers through too (decision 0249, 2026-12-24);
and [decision 0156](docs/decisions/0156-simplification-audit-first-measured-cuts.md),
which removed `atomos-installer`, a program that said it was not built yet
and was never placed: the installer is atomos Setup (roadmap M8.24), and
`atomos install` and `atomos installer write` are the command line's;
and roadmap M8.29 (2026-12-23), which made the installer's core a library
of that freed name, `atomos-installer` -- the one layout, the one writer,
the disks found by their serials and the firmware's boot entries, which the
command line's two front ends and atomos Setup's install program each call
-- and Setup's install program a program of its own in every image,
`atomos-setup`;
and [decision 0159](docs/decisions/0159-the-dependency-model-s-engine.md),
which made the one place atomos's graphs are read -- an order with every
cycle and why, closures, the structure function of what fails with what --
a pure leaf every side reaches, in place of a walk written for each place;
and [decision
0264](docs/decisions/0264-one-composition-model-for-everything-an-image-ships.md),
which made what an image is made of one graph per build in one vocabulary
-- in place of some fifty hand-written lists -- a leaf of its own, which
decision 0275's resources share (0275 proposed, not yet on develop; its
build row is roadmap M3.136), so that the build, its checks and the bill
of materials speak of one composition one way;
and [decision 0201](docs/decisions/0201-the-location-service.md), which made
where the machine is a system service of its own, `atomos-location`, in
place of GeoClue: one process that holds the access points, the lookup's
key and the true position, and hands an application only what its grant
allows; and [decision 0216](docs/decisions/0216-a-peer-s-identity-by-its-pidfd.md),
which made the judgment of a caller by its pidfd a crate of its own,
`atomos-peer`, so that every service that judges one judges it one way; and
[decision 0225](docs/decisions/0225-the-fluidity-harness.md), which made
the fluidity harness of the atomos Desktop -- the kernel's trace of the
display recorded, read and judged, every dropped frame counted by the
kernel alone -- a harness of its own, never shipped, which the desktop's
QEMU suites and a person run alike through `cargo xtask frametrace`; and
[decision 0253](docs/decisions/0253-realtime-scheduling-is-granted-by-a-service-of-its-own.md),
which made the grant of realtime scheduling a program of its own,
`atomos-realtime`, the one process that holds `CAP_SYS_NICE`, apart from
the login daemon, which runs PAM and holds no capability; and [decision 0228](docs/decisions/0228-the-d-bus-broker-s-core.md), which
made the D-Bus broker's core a crate of its own beside the codec: the
bus's names, match rules and routing are one program's, and the codec is
every client's; and [decision
0202](docs/decisions/0202-atomos-s-own-power-service.md), which made the
power profiles -- the one writer of a processor's governor, preference,
bias, boost and floor and of the firmware's platform profile, the holds and
the low battery's -- a program of atomos's own on the target, in place of
power-profiles-daemon; and the
Files port, roadmap M22.23, an app's two crates and the helper that
decodes the images its thumbnails are made of -- a program of its own, as
decision 0139 asks of every reader of untrusted input;
and [decision
0215](docs/decisions/0215-the-settings-daemon-without-glib.md), which made
the settings daemon of a person's session -- GNOME's power policy, on
logind, the power service and the compositor's count, without GLib -- a
program of its own;
and [decision 0200](docs/decisions/0200-the-ci-in-rust.md), which made the
CI a program of the workspace's own, `cargo xtask`: a thin entry, the
driver in a library of its own and the repository's rules in another, read
from the syntax tree of the tree a commit holds, and the tasks that link
the product -- the manual, the desktop's tree, the website, the oracles'
packages -- a program of their own, so that the driver compiles in seconds
after any change of the product;
and [decision
0205](docs/decisions/0205-the-central-search-s-names-index.md), which made
how the desktop matches what a person types -- one folding, one score --
a leaf every list and search reaches, `atomos-matching`, and the central
search's names index and its change feed a crate of their own,
`atomos-search`, and the one privileged step that grants the feed a
program of its own beside it, `atomos-search-feed`, which shares nothing
with the person's service but the Varlink protocol between them;
and [decision 0227](docs/decisions/0227-the-portal-front-end-is-atomos-s-own.md),
which made the portal front end atomos's own, `atomos-portal`: one program
on the person's bus that tells each caller by the unit it runs in, and
serves the person's settings without GLib;
and [decision 0334](docs/decisions/0334-the-document-store.md), which
made the document store a program of its own beside it,
`atomos-document-store`: a file a confined app was given seen in a FUSE
view of that app's alone, mounted with no privilege and handed to the
app's sandbox helper, so that a file system that hangs stalls the views
and never a portal;
and the owner's shell layout of 2026-12-20 with Q-641 of 2026-12-21, which
made the desktop shell's top bar, overview and window switcher processes of their
own the compositor starts -- a model and a program, as every app of the
desktop is -- and the notifications a daemon of their own beside them,
linking no GTK and on the bus alone, so that a shell restarted loses none
and an app's notification reaches no process that draws;
and the owner's decision of 2026-12-21 (roadmap M22.74) that the Wayland
protocols' code is generated once into files the repository checks in,
never at build time by a macro, which made the generator -- wayland-scanner
adopted, its reader fuzzed -- and the generated code each a crate of its
own: the generator a library the CI's command and the byte-for-byte test
share, the code a leaf every compositor and client of atomos's builds on
(atomos's own protocol code is generated by `cargo xtask wayland` alone;
wayland-rs's own scanner still generates its core modules at build time
inside `wayland-client` and `wayland-server`, decision 0112 and roadmap
M22.132);
and [decision 0242](docs/decisions/0242-atomos-s-own-secret-service.md),
which made a person's secrets a program of atomos's own in the person's
session, in place of GNOME Keyring -- in the keyring's family but not its
process, as the machine's root keyring and a person's secrets share no
caller, store or key;
and [decision 0271](docs/decisions/0271-dns-s-wire-format-read-once.md),
which made DNS's wire format -- names and their compression, the header,
questions, records and a transaction signature's framing -- one leaf,
`atomos-dns`, in place of the six readers multicast DNS, the dynamic DNS
client, the threat feeds, DHCP's option 119, the test world and the test
daemon each kept, so that every message the machine reads is held to RFC
1035's and RFC 9267's bounds by one reader;
and [decision 0284](docs/decisions/0284-mdns-and-ssdp-reflected-one-way.md),
which made the reflection of multicast DNS and SSDP between a router's
networks a program of its own, `atomos-reflect` -- never in the node agent,
as it parses multicast from every client network, with no capability and
nothing else in its process;
and [decision 0273](docs/decisions/0273-debian-s-formats-read-once.md),
which made Debian's own formats -- a control file's paragraphs, the
archive's index and release file, relationships, versions, dpkg's status,
a package's members -- one pure leaf, `atomos-debian`, in place of the
readers of each that the build, the modules, the scan and the CI's
preflight held apart and that disagreed;
and the owner's amendment of decision 0114 on
2026-12-20 (roadmap M12.26), which moved the reading of an archive out of
the Archive Manager's process into `atomos-archive-reader`, a helper of its
own per open archive, confined as decision 0139 asks of every reader of
what an app must not trust;
and the owner's rule of 2026-12-20 that every reader of compressed data
is held to one set of bounds (roadmap M4.80), which made every decoder of
a compressed stream one leaf, `atomos-archive-decoder`, in place of the
bound each reader wrote around its own -- a leaf beside the encoders' and
separate from it, so that the Archive Manager's model still names no
decoder;
and the owner's word of 2026-12-20 (~23:42; roadmap M22.52, decision 0262)
that the Calculator answers the shell's search with its own engine, which
made `atomos-calculator-answers` a helper of its own, kept running while
questions come and confined as decision 0139 asks, so that what any
process of the person's types into the search is evaluated where a
misread reaches nothing;
and [decision 0307](docs/decisions/0307-atomos-ledger-the-one-log-engine.md),
which made every evidence path of atomos -- the brake's decisions, the
journal's checkpoints, the project's acts, backups' provenance, the
transparency log -- a log of one engine, `atomos-ledger`, with one store,
one signature and one verifier, where each executor had begun a chain of
its own;
and the owner's R-110 of 2026-12-20, which replaced chrony by ntpd-rs's
protocol core adopted as a crate of atomos's own, pure --
[decision 0153](docs/decisions/0153-the-network-time-protocol-adopted-from-ntp-proto.md)
-- and the time service a program of its own on the target, whose process
that sets the clock holds `CAP_SYS_TIME` alone and is not the one that
talks to the network --
[decision 0207](docs/decisions/0207-the-time-service.md);
and [decision 0226](docs/decisions/0226-bluetooth-pairs-only-at-the-person-s-word.md),
which made Bluetooth as the desktop asks BlueZ for it -- the model of its
objects, the pairing agent that answers the person's consent alone, and the
client Settings and the desktop shell share -- a crate of its own over
`atomos-dbus`, which neither a program nor the protocol's crate owns;
and [decision 0254](docs/decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md),
which made atomos-budget, atomos-pdf-syntax and atomos-pdf-font: atomos's
own PDF engine, its reader adopted from hayro, whose syntax -- objects, cross-reference
data, revisions, repair, filters and the PostScript lexer -- is the
lowest crate every part of the engine reads through, and whose one
budget, cancellation and store are a leaf apart from it, because the
display list the drawing kit shares (`atomos-paint`) draws on them and
depends on no PDF crate, and whose fonts -- every font dictionary onto
skrifa, the encodings and `CMap`s, the standard 14 from faces compiled
in, and a font a document does not embed drawn from the machine's fonts
-- are a crate of their own (M22.190), because the interpreter, the text
extraction and the appearance writer all read glyphs through it, and
none of them through another; and atomos-pdf-lab, the engine's reference lab
(section 8 of that decision), apart from the engine because it is never
shipped: the corpora it is judged on and the measures it is judged by;
and [decision
0249](docs/decisions/0249-ipp-one-codec-for-the-print-service-and-its-client-printers-by-a-confirmed-key.md),
which made IPP a crate of its own, `atomos-ipp`: one encoding of its
messages for the print service and its client alike, never a second;
and [decision 0313](docs/decisions/0313-unbound-s-control-spoken-by-atomos-s-own-client.md),
which made Unbound's remote control over its local socket a client of
atomos's own, `atomos-unbound-control`, in place of Debian's
`unbound-control` that the threat feeds' loader started for each zone, so
that every program that tells the resolver writes one protocol with one
client and starts no program: the loader now, the lease names and
Unbound's reload once they are Rust (until then the lease names' shell
program and Unbound's unit still start `unbound-control`, M21.21, ending
no later than 2027-01-15), and the Network Manager to come;
and [decision
0319](docs/decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md),
which made the owner's one namespace of Q-417 -- `atomos.ts13.de` and
`de.ts13.atomos`, spelled once -- a leaf on nothing, `atomos-namespace`,
whose typed name is what a Varlink service serves and a program asks a
bus for, so that a name atomos coins is built from it and a standard's
names its standard;
and the PID 1 scope of 2026-12-23 (docs/boot/atomos-init.md, "What PID 1
does"), which took out of PID 1 what a unit or a generator can do: the
connection table's arithmetic a leaf of its own, `atomos-connection-table`,
which its sizing unit runs and the ruleset's loader shares, and the drop-ins
of a version on trial a systemd generator of its own,
`atomos-trial-generator`, which runs before any unit with nothing else in it;
[decision 0322](docs/decisions/0322-cbor-read-and-written-once.md),
which made CBOR -- definite lengths read strictly within what a caller
admits, and one writer in RFC 8949's deterministic form and CTAP2's
canonical form -- one leaf, `atomos-cbor`, before the attestation, ACME,
WebAuthn and the passkey store each wrote a reader of their own;
and decision 0277 §9 (roadmap M3.155), which made the code coverage of the
software a project brings one model with the readers and writers of its
formats, `atomos-code-coverage`: LCOV's tracefile read and written, V8's
coverage read and laid over its source, Cobertura's XML written, and the
join of two coverages -- one kind of data, read by one crate wherever the
coverage run reads it;
and roadmap M16.12 (research atomos-migrations §2.11 level 1, §5.1), which
made the executor of migrations a crate, `atomos-migrate`, before its
reconciler exists, so that its contract with the world -- observations in,
fenced effects and waits with their limits out, time and chance handed in
-- is what the deterministic simulation drives the planner and the executor
through, and the simulation a crate of test code of its own,
`atomos-migrate-simulator`, which no program links;
and the owner's decision of 2026-12-23 that atomos reads options one way,
GNU's (D-20261223-0659-4, [decision
0071](docs/decisions/0071-the-command-reference-from-the-grammar.md) as
amended), which made the one reader of command lines a leaf every program
reaches;
and the coordinator's intake of archreview-r22 (R22-3), given its carrier
by archreview-r28 (R28-3), which made the one computation of PCR 7 -- the
firmware's event log read, replayed into the PCRs it yields and PCR 7
predicted after a change of PK, KEK, db or dbx -- the first module of a
crate of its own, `atomos-attestation`, which every sealer and verifier of
atomos's asks in place of the four readers four blocks would otherwise
each have written;
and [decision 0323](docs/decisions/0323-one-description-per-program-on-systemd.md),
which made what a program is -- who it runs as, how it starts and ends,
what it writes and reads, its devices, network, capabilities and system
calls, its resources and credentials -- one manifest per program, and
the compiler of its walls a leaf, `atomos-program-manifest`, which the unit
writer, the claims and the test oracles all read, so that a fact a unit and
the claims about it share is said once;
and the owner's order of 2026-12-24 (D-20261224-0138), which made every
recovery code atomos makes -- the project's recovery key, a person's
recovery code, the release root -- one engine, `atomos-recovery`: one
format, one word list per language, one reader, one ceremony, each code
opening only its own thing, in place of the project's key's own encoding
in the vault and of every code a later block would have worded by itself
([decision 0060](docs/decisions/0060-the-administrators-keys.md), as
amended that day);
and [decision
0331](docs/decisions/0331-the-desktop-s-one-system-clock-and-the-locale-s-conventions.md),
which made the machine's clocks as the desktop watches them -- the wall
clock's ticks and instants, the time since boot and its deadlines, the
zone -- one crate on GLib without GTK, `atomos-system-clock`, in place of
the three watches the shell's top bar, the Clocks and their alarm service
each kept;
and [decision 0314](docs/decisions/0314-the-release-document-a-signed-archive-of-json-and-html.md)
section 7, which made every diagram atomos generates one engine's,
`atomos-diagram`, in safe Rust with no external program, and its section
5, which embeds the documents' typefaces in the page the figures are
measured for: the faces and their metrics one leaf, `atomos-font`, which
the engine measures every text by and the page embeds, so that what a
layout reserves is what a browser draws, read by the one reader of
TrueType and OpenType decision 0254 names;
and the dependency audit's item 9 (decision 0086's amendment by this block,
roadmap M5.159), which made the ingress program's definition a leaf of its
own, `atomos-ingress-definition`, so that the configuration and the build
no longer link its loader;
and [decision 0385](docs/decisions/0385-atomos-acme-the-acme-protocol-for-both-ends.md),
which made ACME one library for both ends, `atomos-acme`, protocol alone,
before atomos CA's server and the device's renewing client each wrote one;
and [decision 0326](docs/decisions/0326-a-project-s-build-time-commands.md)
point 21 (roadmap M15.92), which made a project's dependencies, read from
the lock its ecosystem's own tool writes, one leaf, `atomos-ecosystem` --
every entry a download pinned by its hash or a refusal naming it -- before
the command that builds with them runs without a network;
and [decision 0342](docs/decisions/0342-one-reader-of-desktop-entries.md),
which made the freedesktop.org key file -- a desktop entry, a
`mimeapps.list`, a trash's information file -- and the command line of an
entry's `Exec` one leaf, `atomos-desktop-entry`, in place of seven readers
the build, its audit, the manual's build, the test daemon, the desktop's
harness, the Document Scanner and Files held apart and that disagreed;
and [decision 0384](docs/decisions/0384-kms-v2-at-the-pinned-k3s-the-plugin-s-core-and-one-protobuf-wire.md),
which moved protocol buffers' wire format out of atomos-node's OTLP into a
leaf of its own, `atomos-protobuf`, before a second reader of it was
written, and made the KMS v2 plugin of etcd's encryption at rest a crate
of its own, `atomos-kms`, so that the keyring stays a process that answers
a local socket with no HTTP/2 stack (the cluster-secrets research, section
4.4);
and [decision 0388](docs/decisions/0388-atomos-identity-s-directory-model.md),
which made atomos Identity's directory an engine of its own,
`atomos-identity`, so that the server that runs it, the management API
that previews an act and the publish that takes a configuration decide by
one code that reads and writes nothing;
and [decision 0390](docs/decisions/0390-radius-eap-tls-alone-over-radius-tls-1-3-with-radius-1-1.md),
which made RADIUS's packets one pure leaf, `atomos-radius`, read and
written once and fuzzed, and atomos's RADIUS server a program of its own,
`atomos-radiusd` -- to run unprivileged and with no capability, by a unit
still owed (roadmap M18.16, part 2), reading what every authenticator of a
site sends it -- so that no process that holds a key of the CA's or a
machine's reads a RADIUS packet.
That is the bar: a crate is added because a responsibility is genuinely new, not
because something was convenient to put somewhere. `atomos-dyndns` is the
example — it could have gone into `atomos-keyring`, and did not, so that the keyring
stays a process that answers a local socket and never makes an outbound request.

`atomos-settings` and the installer's crate, since removed (decision 0156),
came in together and for opposite reasons. **`atomos-settings` is a
contract between sides that otherwise do not know each other**: the installer
writes the settings file, the build reads it for a machine whose wiring is known
in advance, and something on the target reads it at every boot. A format read in
several places belongs in exactly one, or two parsers drift apart and the
difference is a machine that does not come up. **The installer only uses
it** — atomos Setup (roadmap M8.24), with a person in front of it — and a tool
with a terminal interface in the same crate as a file format is a crate nobody
can test.

| Crate | Responsibility |
| --- | --- |
| `atomos-cli` | Command line that builds bootable Debian system images from one YAML file |
| `atomos-config` | Configuration schema, parsing and validation |
| `atomos-engine` | Planner, cache keys, execution, build sandbox and delivery, and what Debian's archive signs about itself, checked by atomos's own OpenPGP verifier (decision 0024) |
| `atomos-modulekit` | Traits and helpers that modules are written against |
| `atomos-modules` | The module standard library |
| `atomos-cache` | The store a build keeps its results in, and what keeps it in bounds |
| `atomos-oci` | Fetching container images by digest from their registries (Q-377), and the one fetch scheduler every file a build takes from the network goes through (PF-3): the one place with network load (§14). No image starts from a base image (Q-375, Q-400) |
| `atomos-image` | squashfs, initramfs and UKI encoders |
| `atomos-testkit` | Test harness, QEMU driver, the level hierarchy and the configuration's pairwise variants |
| `atomos-init` | PID 1 inside the built image, and an ESP read and written in place: FAT32 with its long names; and which interface of a USB device gets its driver, decided for PID 1 and atomos-hotplug alike (decision 0310) |
| `atomos-pools` | The members of a pool the machine creates at its first start (Q-370): found by the list on the ESP and their marks, on whatever carries their disks, looked at -- ZFS's labels, their checksums and whose pool they say, and the signatures of other formats -- what a creation cut short left cleared, and the GUID it was created with kept on the ESP; and the ARC's most, a share of the machine's memory, and the host ID, of the machine's ID, written for OpenZFS at every start (decision 0054) |
| `atomos-connection-table` | The connection table of a machine that carries other machines' connections, sized for its memory at every start, and the SYN proxy's thresholds of that table (measurement 0097): the one arithmetic the sizing unit's program and the ruleset's loader share, and the program, which writes both for systemd-sysctl and the ruleset before either reads them |
| `atomos-trial-generator` | The systemd generator that, on a boot systemd-boot counts, lays the image's drop-in over each unit of atomos's that stops the machine when it fails, and over emergency and rescue mode, so that a version on trial starts the machine again where it would stop (decision 0067) |
| `atomos-installer` | The installer's core, behind every front end -- atomos install, atomos installer write and atomos Setup's install program: the one installation, every hold before anything is written -- the settings, the disks found by their serials and held to them, the machine's hardware -- what an image declares its installation is held to and lays out, the disks laid out by the one layout, written by the one writer, read back, and the firmware's boot entries |
| `atomos-setup` | atomos Setup's install program, in every image (roadmap M8.29): the image the machine started -- its UKI and the system atomos-init verified -- installed onto the disks the settings on its ESP name, by the installer's core library, asking nobody |
| `atomos-update` | A newer version of the machine written into its free slot (decision 0067): pushed by an administrator's command over mutual TLS (decision 0098), and written by a process with the slot's two partitions and the ESP alone, which trusts nothing it is handed |
| `atomos-feeds` | The lists a machine that serves or forwards for a network fetches from the internet (decisions 0089 and 0092) -- the threat feeds and DB-IP's database of countries: fetched over HTTPS by a process with the network alone, each checked and kept at its last good version, and written as the resolver's response policy zones and the firewall's sets |
| `atomos-forecasts-interface` | What the forecast service and the Weather speak (decision 0206): de.ts13.atomos.Forecasts's description, its calls, its forecast and its refusals written and read, and the form of MET Norway's symbols |
| `atomos-forecasts` | The weather forecasts of the atomos Desktop's Weather app (decision 0206): MET Norway's, fetched for a cell of about 2 km by the one process with the network for them, kept as long as MET says they are current, and served over Varlink to the Weather app and its search |
| `atomos-exchange-rates` | The exchange rates of the atomos Desktop's Calculator and its search (decision 0369): the European Central Bank's reference rates, fetched on TARGET working days by a process no caller reaches, kept as the document the ECB published, and answered over Varlink by a process without network |
| `atomos-ingress` | The XDP ingress program in front of the network stack (decision 0086): compiled by the build; loaded and pinned, and attached to each network's port, by short-lived units that alone hold CAP_BPF; told the clients that hold a lease by a service that holds no capability; and the networks Kea serves held to those it protects |
| `atomos-ingress-definition` | The XDP ingress program's one definition (decision 0086), as the build, its units and the test daemon share it: its sources and the maps they define, where its object lies and what is pinned where, the budgets, a network's attachment and its reader, Kea's leases, each network's statement and the units' names -- data and readers, no call to the kernel |
| `atomos-network-plan` | The network plan (decision 0121): one definition of a machine's networks, links, addresses, routes, rules, sessions, wireless networks, VRRP groups and enforcement elements, the reader that holds a plan together and its writer |
| `atomos-ruleset` | The firewall's ruleset as atomos writes it in nftables' language (decision 0309): its reader, its evaluation with first-match semantics over classes of packets and every run-time state, and the properties proved of it before a version exists |
| `atomos-dhcp` | DHCPv4 and the IPv4 address a link learns (decision 0137): one codec of DHCP's messages, the IPv4 and UDP around them and ARP's packets, shared by the client, atomos-testd's server and the installer's probe; the client as a state machine that decides and does nothing; the option policy and the privacy of each network; conflict detection by the authority over an address; IPv4 link-local; and public suffixes refused as search domains |
| `atomos-dns` | DNS's wire format, read and written once (decision 0271): names with their compression pointers held to RFC 1035's and RFC 9267's bounds and a host name's text to RFC 1123's, the header, questions and the records atomos reads, the framing of a transaction signature, and a message's two octets of length on a stream the caller hands it, with no socket, clock or state of its own |
| `atomos-cbor` | CBOR (RFC 8949), read and written once (decision 0322): definite-length items read strictly, within the bounds, tags and floats their caller admits and with no key twice, and written by one writer in RFC 8949's deterministic form or CTAP2's canonical form, with no input or output |
| `atomos-diff` | The difference of two sequences, once for the workspace (decision 0387): a longest common subsequence by Myers' linear-space algorithm, and two texts' difference in the unified format, with no input or output |
| `atomos-acme` | ACME (RFC 8555) for both ends, protocol only (decision 0385): the objects, the JWS a request is signed in and its verification, a client as an automaton its caller drives over any transport, the server's verification and state transitions over a store its caller keeps, ACME Renewal Information (RFC 9773), device-attest-01's attestation object and External Account Binding |
| `atomos-ecosystem` | A project's dependencies as its language's ecosystem pins them (decision 0326 point 21): npm's `package-lock.json` read within its bounds, each entry a download pinned by its hash -- HTTPS from the registry or a host the project declares, SHA-512 or SHA-256 -- or a refusal naming the entry and why, with no input or output |
| `atomos-netlink` | Netlink, framed and read once (decisions 0312 and 0360): a request with its sequence number and flags, and the kernel's answer to it -- its messages in order, its acknowledgement or refusal with the errno and the kernel's words, the end of a dump and whether the kernel changed it meanwhile -- for every family, with no input or output; the route family's links, addresses, routes, rules and neighbours as the kernel says them, with bridge ports' flags and VLANs; the generic families by the numbers their controller says, ethtool's and nl80211's messages of them, and nf_tables' tables |
| `atomos-publicsuffix` | The Public Suffix List as Debian's `publicsuffix` installs it: its one reader, which tells whether a name is a public suffix -- refused as a search domain by the DHCP client -- and the registrable domain a name lies in, a time server's operator (decision 0207) |
| `atomos-budget` | The one budget of a document's work (decision 0254): bytes and work units drawn down before they are spent, child budgets per stream, page or decode, a request's generation by which stale work stops, and one byte-bounded least-recently-used store whose entries give their bytes back under the budget's pressure |
| `atomos-pdf-syntax` | The PDF engine's syntax (decision 0254), adopted from hayro-syntax and hayro-postscript: objects, cross-reference data, the revisions of a file with their byte offsets, one deterministic repair that says each choice, the filters and predictors, the PostScript lexer of CMaps and Type 4 functions, every decode budgeted before it allocates |
| `atomos-unbound-control` | Unbound's remote control spoken over its local socket by atomos's own client (decision 0313): each command written as the lines Unbound reads, its names and records escaped and bounded by construction, and the answer read within a bound of bytes and of time once connected, in place of Debian's unbound-control for the threat feeds' loader and, once they are Rust (M21.21), the lease names |
| `atomos-resample` | The one resampler (decisions 0247 and 0254): a raster resized by Lanczos3 in premultiplied linear light, for the decode helper's frames and the display list's images alike, in a leaf neither pays for the other by |
| `atomos-paint` | The one display list of the PDF engine and the drawing kit (decision 0254): paths, clips, images, glyph runs, shadings, patterns and transparency groups, each item with its provenance and its colours in their source space, drawn on the CPU by vello_cpu in blocks of a fixed grid, within the document's budget and its request's generation |
| `atomos-pdf-lab` | The PDF engine's reference lab (decision 0254 section 8): the corpora pinned file by file with their sources and terms, surveyed from the sources and fetched into a store by their SHA-256, and the measures atomos's drawings and texts are judged by against the reference engines' -- shift-tolerant pixel agreement, SSIM, the consensus of PDFium and MuPDF, text F1 and order; never shipped |
| `atomos-pdf-font` | The PDF engine's fonts (decision 0254), adopted from hayro-font and hayro-cmap: every font dictionary onto skrifa -- Type 1, CFF, TrueType, OpenType, Type 0 and Type 3 --, its encodings, `CMap`s and `ToUnicode`, the standard 14 from the compiled-in Foxit faces, and a font a document does not embed drawn from a face of the machine's fonts chosen by script and style, fitted to the document's widths |
| `atomos-network-manager` | The atomos Network Manager (decision 0121): the one writer of a machine's links, their addresses, routes and rules, driving the kernel towards the network plan over route netlink, telling systemd when it holds it, and serving its model over Varlink -- a stream of whole objects, the facts agents tell and the enforcement they ask for, each made in one transaction (decision 0136); and Wi-Fi Personal over wpa_supplicant's D-Bus interface, each network joined under an address of its own (decisions 0243, 0137), the profiles a person keeps (decision 0245), and a link's engine: the parser of one link's protocols, with no capability, on the sockets the reconciler hands it at fixed slots, confined so that none of them sends by another card (roadmap M21.6) |
| `atomos-wake-interface` | What the broker that wakes a suspended machine and a person's alarm service speak (decision 0138): where the broker listens, the one unit it answers, and the eight bytes of a request and the byte of its answer, written and read |
| `atomos-wake` | The one process that holds CAP_WAKE_ALARM (decision 0138): a suspended machine woken at the instant a logged-in person's alarm service asks for, one instant on the boot clock per person, kept as long as the service's connection, and asked by nobody else |
| `atomos-hardware-admission-interface` | How a USB device is admitted to its driver, as PID 1, the USB admission service and the test daemon read it (decision 0310): the kernel's switches of the USB bus in sysfs, read and written through a handle of each device, the Landlock domain the service lays on itself, and its relay's account and socket |
| `atomos-hotplug` | The service that decides which interface of a USB device gets its driver, and when (decision 0310): every interface at once while a person's session is unlocked, while locked hubs, input and screens, what is fixed in the machine and what was there at the lock alone, the seat's presence from logind with a latch on its Lock and on sleep -- heard by a relay that is not root and told on a socket the service judges --, a device whose driver ended it refused, and every gate opened, loudly, where it cannot run and no device ended it |
| `atomos-varlink` | Varlink (decision 0136): its messages read and written, a stream cut into them by one framer that does no input or output, a synchronous connection over a Unix stream socket that passes descriptors beside its messages, a client that waits by its deadline, and the service interface every Varlink service answers |
| `atomos-metrics` | A program's metrics as `io.systemd.Metrics` carries them (decision 0324): the family type, its names and labels checked by construction, the one writer and reader of `Describe` and `List` replies, bounded and fuzzed, a provider's server for one connection, the reader's client by one deadline, and the record a program keeps between its runs |
| `atomos-location` | The location service of the atomos Desktop (decision 0201): where the machine is, for the applications a person granted it precisely or approximately, measured from the access points around or the public address, never taken from the project's site -- a coarsened position for an approximate grant, and access points sent only for a precise one |
| `atomos-peer` | A caller named and judged by its pidfd (decision 0216): the process at the other end of a Unix socket and the user it connected as, the unit of the system's or a logged-in person's own manager it runs in, the logind session it is in, each still there once judged -- the one way every service names and judges who connected; and what the unit a program runs in held at most, which it says as it ends |
| `atomos-tpm` | atomos's own objects in a machine's TPM 2.0 (roadmap M18.4, decision 0065 as amended 2026-12-23): the storage key at `0x81000001` taken as it is, never made; the moment's policy worked out once -- `PolicyPCR` over PCR 11 as `.pcrsig` signs it, `PolicyAuthorize` by `.pcrpkey`, `PolicyPCR` over PCR 7 and 12 by value --, held equal to `systemd-creds`'; and the journal's anchor key under it, made, checked and signing; over `atomos-cryptography`'s module `tpm`, the one binding |
| `atomos-signer` | The device signer's protocol, pure and linking no TPM (roadmap M4.69): its versioned, bounded records of a request and an answer, the typed operations of a purpose -- never "sign these bytes" --, the message it signs built behind a prefix of its own, the image's admissions of a unit to an operation, and a caller's client |
| `atomos-device-signer` | The one program of an image that uses a key in the TPM (roadmap M4.69), so that no networked process opens `/dev/tpmrm0`: socket-activated before `sysinit.target`, without a network, as its own user in the group `tss`; each caller judged by its pidfd and unit against the image's admissions, its typed operation done, and who asked for what said to the journal |
| `atomos-permissions` | The one permission model of atomos (decision 0274): which app, service or program of a person's may have a sensitive resource -- by the person's consent, asked once and remembered, or by the project's grant in the signed image --, in one vocabulary, one table format, one decision and one access history |
| `atomos-access` | What every asker of atomos shares (decision 0297): whether the person is present to be asked, one ordered verdict whose every error is a refusal, and the access record each decision writes to the journal -- facts handed in, no input or output |
| `atomos-authority-model` | atomos's own polkit, its decisions without a bus (decision 0297): the image's polkit actions and its packages' declarative rules compiled at build into one table, the rules decided elsewhere and the signed list's administrators beside them, polkit's subjects and details read bounded, who may check for whom, temporary authorisations, and every check decided fail closed |
| `atomos-power` | The power service of atomos (decision 0202): the power profiles written to what the machine's hardware has -- the processor's governor, energy-performance preference and bias, boost and lowest frequency, and the firmware's platform profile -- each value read back; holds by programs, power-saver held at a low battery, the machine powered off at an empty one, and the profiles served over Varlink as de.ts13.atomos.Power |
| `atomos-secret-service` | A person's own Secret Service (decision 0242): the freedesktop Secret Service API's collections, items and sessions, the person's secrets sealed at rest and unlocked with the session, handed out over the session bus only encrypted, plain over a socket of its own, and to confined apps through the Secret portal's back end |
| `atomos-session-manager` | The atomos Desktop's session manager (decision 0209): the subset of GNOME's `org.gnome.SessionManager` GTK and the desktop shell ask -- the apps' inhibitions held and forwarded to logind as `block` inhibitors with decision 0209's mapping, and the session's end asked of the person with the busy apps listed and made by logind -- one process without GLib |
| `atomos-testd` | Assertion daemon running inside the guest |
| `atomos-vault` | Secrets, keys and TPM sealing |
| `atomos-keyring` | The open vault on a running machine (Q-115), and the runtime Unix socket: networks, WireGuard profiles, access |
| `atomos-login` | The login daemon of the atomos Desktop: who may log in at the machine's screen, PAM's verdict on a password for every way in -- the greeter, a lock screen, and root's programs through pam_exec -- each account's wait after failures, and the person's session started |
| `atomos-password-policy` | The one password policy (decision 0270): NIST SP 800-63B-4's rules for a password a person chooses, its normal form, the shipped lists of compromised passwords looked up by fingerprint, and the per-account wait after failed attempts, kept on disk |
| `atomos-pam` | Linux-PAM's binding, the login daemon's alone: a transaction started, authenticated and its account checked through a conversation, over declarations bindgen generated from Linux-PAM's headers -- the one crate that links libpam (decision 0039) |
| `atomos-dyndns` | Determines the public address and keeps the record current |
| `atomos-ntp` | The Network Time Protocol as atomos keeps time by it (decision 0153): NTPv4's packets, NTS's key exchange and cookies, and the filter, selection and clock control of ntp-proto adopted, pure, with no process, socket or clock of its own |
| `atomos-time` | The time service (decision 0207): the clock kept over NTS from servers of independent operators, and from the hypervisor's clock on a virtual machine, by a process with the network and no privilege, and set by one that holds CAP_SYS_TIME alone and every step and slew to its bounds; and served, over NTS and plain NTP, by a fourth process with an account of its own where the machine runs networks; and the journal kept for its days by the clock as it set it (decision 0295) |
| `atomos-time-interface` | The time service's interface (decision 0207), de.ts13.atomos.Time on atomos's own Varlink, its one definition: the clock's synchronisation -- how it stands, how exact, from whom, or why nothing can set it -- as the interface carries it and `atomos-time status` prints it, the one client every program that asks or waits for the clock calls, and the one server the synchronising process and atomos-testd's world serve it by, judging each caller by its user |
| `atomos-node` | The agent every machine runs (Q-366): the journal shipped as OpenTelemetry's logs over HTTPS with mutual TLS to the project's telemetry receiver, read from journald's own files by a cursor kept per file, so that the journal is the buffer and nothing is lost while the receiver is away; the machine's metrics, read from the providers of `io.systemd.Metrics` its configuration installs at one clock and shipped as OpenTelemetry's metrics over the same client, a buffer on disk while the receiver is away (decision 0324); and, on a member of a site's cluster, the cluster's authorities laid down, how k3s joins and what its kubelet keeps of the machine for the base |
| `atomos-device-plugin` | The core of the kubelet's device plugin that hands /dev/kvm to a cluster's pods where KubeVirt does not (decision 0386, roadmap M9.54), to be a program of its own beside atomos-node: the resource's name chosen by one function, the device as the kernel has it, the devices advertised, a container's allocation of the device node alone and never a mount, and the kubelet's directory of plugins reconciled -- its messages and its gRPC transport to come on atomos-protobuf and atomos-http |
| `atomos-settings` | The settings file: the machine's own bindings, with a parser and a writer |
| `atomos-template` | Rendering a file template with a set of values: the pure half, with no process and no filesystem. The configuration is never rendered; its variables are substituted by `atomos-config` |
| `atomos-jinja` | The template engine: Jinja2's language, atomos's own (decision 0030) |
| `atomos-yaml` | atomos's own YAML reader: the subset every configuration and settings file is written in, read by one grammar into events with their places for the editor and the substitution of variables, and through serde into typed values, every refusal at its line and column in the file's terms |
| `atomos-json` | JSON read and written through serde, adopted from serde_json (roadmap M3.104): a value and its map, the macro that builds one, every reader and writer the workspace calls -- a float read to the double nearest it -- and RFC 8785's canonical form, of strings and integers within I-JSON's exact range, read back exactly; atomos's one JSON |
| `atomos-jsonpath` | RFC 9535 JSONPath over a JSON value: a query read and held to its type system, the nodes it selects with their Normalized Paths within a bounded amount of work, and RFC 9485 I-Regexp matched in linear time |
| `atomos-code-coverage` | Code coverage of the software a project brings: line, function, branch and condition counts by source file, read from LCOV's tracefile and V8's coverage, joined, and written as LCOV and as Cobertura's XML |
| `atomos-grafana` | Grafana's formats as atomos writes and reads them (roadmap M5.167): the uids atomos gives, file provisioning of data sources and dashboards, the settings people's dashboards rely on, dashboards of schema v2 written as Grafana 13's resource files, and a person's dashboard file of the classic model or of schema v2 read as hostile input, checked against what it may name and rewritten -- the one generator of Grafana's formats, which the plane's pages (M7.23) extend |
| `atomos-output` | How every atomos tool shows what it does: the route, its steps, the log and the summary (§6b) |
| `atomos-terminal-text` | Text as a terminal shows it: what others wrote, as its bytes, classified and escaped so that it cannot drive the terminal, and the columns every character takes, from a table generated from the Unicode Character Database |
| `atomos-catalogue` | The shape of the catalogue of findings and of runtime checks, the one severity, and the verdicts and categories a machine's status is said in (§6a, decisions 0154 and 0302): the leaf beneath atomos-output every diagnostic is said as an entry of |
| `atomos-tui` | Everything an atomos tool asks a person: a secret, a confirmation, and the installer's screens (§6b) |
| `atomos-https` | One HTTPS client over atomos-cryptography's TLS, with the machine's own trust store and no list of roots compiled in (Q-237): what every program of atomos asks over, each by its policy in the register of them all |
| `atomos-etcd` | A cluster's etcd as a server of it asks its own member (decision 0148, roadmap M5.244): its members and the voters its raft streams reach, whether the other voters keep the quorum without this one, and the cluster's one turn to take a voter away, taken where only one can win -- read once, for the updater and the test daemon |
| `atomos-http` | HTTP/1.1's messages (RFC 9112) read and written without any input or output: heads by one reader (decision 0336), contents framed by length, chunks or close, and a client's, a server's and an intermediary's state machines adopted from ureq-proto, every length bounded by the caller and every ambiguous framing refused (decision 0395) |
| `atomos-pppoe` | PPPoE and PPP, the protocol both ends of a provider's line speak (decision 0145): the codec of every layer and RFC 1661's option negotiation automaton with its timers, pure, written once for both |
| `atomos-network-pppoe` | The atomos Network Manager's PPPoE client (M21.9, decision 0145): discovery, LCP, the method the owner's policy admits (A-7), IPCP for IPv4 alone, the line watched, renewed and dialled again -- a pure automaton on `atomos-pppoe` |
| `atomos-provider-simulator` | The provider a machine under test dials, simulated: a PPPoE access concentrator and the world beyond it, on `atomos-pppoe`, run on the host by `atomos test` and the acceptance tests (Q-157) -- test code, never shipped |
| `atomos-qemu` | The hypervisor a machine under test runs on: QEMU, its firmware and swtpm, where Debian installs them, the virtual PC described once and told to QEMU by one function, every machine's TPM, manufactured as a PC's, the firmware's variables with a project's Secure Boot certificate enrolled, QMP, the protocol it is asked over, and the world's clock kept to a machine's on the virtual clock and answered on the prober's port, for `atomos test` and the acceptance tests |
| `atomos-journal` | An entry for the journal: its priority, its catalogue's message, its fields and its place, said by journald's native protocol and limited by its line; the service manager's notification, with the descriptors kept in its store, and the named descriptors it hands back; and the journal's files, read by one reader of their format, as systemd lays it out |
| `atomos-error` | An error said whole, as one line, each cause under it once (§5d rule 39), and on whose side its fault lies, the peer's or the program's own (§6): the leaf every program's last word and the CI's driver share, which each names here |
| `atomos-text-location` | Where something is in a text, the one place type every reader of a text format names (C-REFUSALS-1): a line and a column in characters for the person who has the file open, a byte offset and a stretch of bytes for the program, and the index of a text's lines that says the one as the other |
| `atomos-mounts` | The kernel's mount table, `/proc/self/mountinfo`, read by one pure parser for both sides of the workspace: each mount's identifier, device, the part of its file system it shows, place, options, type and source |
| `atomos-backup-moment` | A moment of the backup's, written one way (Q-454): the name every snapshot and bookmark of the backup's has, `atomos-` and `YYYYMMDDTHHMMSSZ` in UTC, read and written once for both sides -- the configuration's restore orders and lists, Files's earlier versions -- and the second of the Unix clock it is |
| `atomos-kernel-modules` | The kernel's modules as depmod and the modules themselves describe them, read by one pure reader for both sides of the workspace: modules.dep, the soft and weak dependencies, the aliases, the modules built in and a module's .modinfo with the firmware it may ask for; what a name resolves to, the order modprobe loads a module in, and the modules a set of roots carries |
| `atomos-elf` | The one reader of ELF files: what a program or a library asks of the loader -- its interpreter, its libraries and where it looks for them, its dlopen notes, its dynamic symbols and versions, how it was hardened -- and the loader's search for each library; and a section by its name, of a relocatable object too, through the section headers; pure, a leaf every crate may reach |
| `atomos-recipe` | The recipe format of the base line: how atomos builds one upstream release -- its pinned source and how its project vouches for it, its build system's typed switches each with its reason, the one build profile and processor baseline, its check, its outputs and its watch -- read from atomos's configuration language, planned and keyed; the effective switches, each build system's record of what it took, read and held to what the recipe asks; and the recipe list's form, every foreign source whose libraries atomos's programs link or whose development files the build hosts hold, with what becomes of it, held to a line -- the format alone, whose line atomos-base-line holds |
| `atomos-base-line` | The base line's definition: its recipes, its toolchain, its recipe list, the keys and tag objects they name, and the one value of each thing every recipe shares, compiled in and read by atomos-recipe's reader -- a crate of its own, which the code that carries a recipe's plan out does not link, so that a recipe added or changed moves no other recipe's key |
| `atomos-recipe-runner` | What carries a recipe's plan out inside the build sandbox: its releases unpacked, its programs started through the sandbox's door with the plan's variables and no shell, every other step -- a file made, written, installed or linked, a record held, the debug information split off -- in Rust; the code a recipe's key names as its protocol, and no recipe of the line |
| `atomos-release-index` | The release index and its timestamp (decision 0300, roadmap M24.7): what a line's version holds -- each recipe's release, the moment its project signed it, its build's key and its result's digest -- until when, its date the base's SOURCE_DATE_EPOCH, TUF's snapshot and timestamp as two C2SP signed notes under the composite; the release signer's two typed requests with every check of their own, and a reader's checks of freshness, mix-and-match, rollback and a pin |
| `atomos-hardware` | What an image needs of a machine's hardware, at a minimum and a recommended level, as its manifest carries it; what a machine has, read from its kernel's files and its processor; what carries a disk; the one comparison of the two the installer, the updater and `atomos doctor` make (decision 0099); and the parts a machine is made of, each with its serials, their record and what changed between two of them (decision 0308); what a display says it is, read from its EDID by the one reader the compositor and the hardware harness share; and what holds its GPUs and processors back for heat or power, as their drivers say it (roadmap M7.83) |
| `atomos-test-world` | The world file `atomos test` hands the prober, the escaped, tab-separated line it shares with the claims, the test daemons' answer line with its values, the summary each round is held to, the breaking run's line of each claim, and the record each of their lines travels to the harness in: each kind of line and how many fields it has, written and read by one definition for both sides of the workspace |
| `atomos-image-names` | The test-image paths and names one side writes into an image and the other reads -- the image's own command line and the test's layer in its initramfs, the rescue shell's and the breaking run's parameters, the root's writable layer shown and the test's parts listed, and where the ESP is mounted -- each written once, for the build, atomos-init, the test fitting and the test daemon alike |
| `atomos-test-image` | The image a machine under test boots, made from the image that ships: the test fitting, every way the two differ declared once with the decision that makes it, and the test's layer, for `atomos test` and the acceptance tests -- test code, never in an image that ships |
| `atomos-removal` | A directory taken away whole -- renamed out of its name, the rename synced, and only then removed -- and a directory's names sorted out into what such removals left and the rest, each in order (§5d rule 41) |
| `atomos-cargo` | Cargo's files as the workspace reads them -- a manifest and the lock, on a small reading of TOML, the features cargo resolves in each build root as the CI's driver writes them down, and what `cargo tree` answers they are read from -- the checksum file of a crate laid as a directory source, and the one reader of Cargo's configuration, `.cargo/config.toml`, the keys the repository's configuration may hold read strictly and every other line refused: a leaf, which the cache epochs' crate, the CI's driver, the recipes, the recipe runner and the image programs' build read and write with |
| `atomos-epoch` | What the build scripts share to work out a cache epoch from source: the modules a kind of result's code reaches, read from the source, the crates beneath them by the manifests and the lock, closed over on `atomos-graph`, the features cargo resolves in them as the CI's driver writes them down, and the one framed SHA-256 over every file they compile, each path and its bytes a field |
| `atomos-tree-digest` | The content digest of a tree of files: every entry -- its path, its kind, its permission bits, its owner, its time, its extended attributes and the digest of its content -- in one canonical form under the one framed SHA-256, whatever order the tree was read in, so that one tree has one name wherever it is read |
| `atomos-version` | The exact atomos a program is: the workspace's version and the commit it was built from, said one way by every program |
| `atomos-revision` | The revision a build is made from, as the tooling states it from Git: the commit, whether the tree was not shown to be it, and the day it was committed, read and their form checked for the build script of atomos-version |
| `atomos-xtask` | The one entry to the workspace's own tasks, run as `cargo xtask`: the CI's driver, the judge of times, the host's setup, the desktop's fluidity harness, the hardware test harness, what cargo resolves written down for the cache epochs, and the manual's, the desktop's, the website's, the oracles', the Wayland protocols' code's and the PDF corpus's tasks handed to their own program; never shipped |
| `atomos-ci` | The CI's driver, run as `cargo xtask ci`: the stages planned as jobs on the machine's measured cores and memory, the one jobserver every cargo shares, each program started supervised, each run's times kept and judged, and the host's tools checked before a job starts and set up on asking; adopted code's record and the advisories against it judged for the `deps` stage, as `cargo xtask adopted`; the toolchain's pin held in the release tier to Rust's stable release once the intake's hold of it has passed; atomos's builds and tests measured by phase, the version before and the candidate in turn, as `cargo xtask bench`; the desktop's fluidity harness given its commands' grammar, as `cargo xtask frametrace`; the hardware test harness's program copied to a machine under test over SSH, its records kept as the machine's trend, as `cargo xtask hardware`; and the features cargo resolves in each build root written down for the cache epochs, as `cargo xtask features`; never shipped |
| `atomos-secret-patterns` | The secrets scan of one file (decision 0059): what reads as a key, a password or a token, and the one redaction of evidence, each finding withheld |
| `atomos-conformance` | The repository's rules as pure functions over the tree a commit holds, each read from the syntax tree of its files -- Rust by syn, Markdown by its CommonMark parser, a settings schema by the one XML reader -- each with the breakers that show it can fail |
| `atomos-manual-build` | The atomos Manual built and checked, the atomos Desktop gathered as a release lays it, the website built with the manual, the Debian packages the oracles ask pinned and laid out, the Wayland protocols' code generated, checked and updated, the PDF engine's corpus surveyed and fetched, and the Grundschutz++ catalogue pinned and checked: the workspace's tasks that link the product, started by `cargo xtask` as a program of their own; never shipped |
| `atomos-openssl` | OpenSSL's binding, libssl and libcrypto of OpenSSL 3.5 (the LTS series): rust-openssl adopted, trimmed to what atomos calls and to OpenSSL 3.5, its bindings generated once from OpenSSL's headers -- the one crate whose `unsafe` touches OpenSSL, which `atomos-cryptography` alone depends on (decision 0261) |
| `atomos-cryptography` | The one place atomos's own code chooses cryptography (decision 0074): the policy as data, and the digests, randomness, secrets, seals, password and key derivation, MACs and TLS every other crate asks it for -- with the socket TLS is made over, which every socket given a timeout is read through (§5d rule 38) |
| `atomos-secret` | A secret in memory, the one way (decisions 0156 and 0074): the box every secret of atomos's own is held in, wiped when it goes and never printed, and the one reader of a credential systemd hands a service -- a leaf on nothing of this project and no OpenSSL, which every crate reaches, PID 1 among them |
| `atomos-kiosk-options` | What a kiosk's configuration hands its compositor, in the one form both take: the administrator's key chord -- modifiers held and a function key pressed with them -- read and written, and the longest the screen may stay lit before it blanks |
| `atomos-brake` | The velocity brake (decision 0097): security-critical acts counted per actor and class over an hour and a day from the executor's chained ledger, alerted at half a limit and blocked at it, and released or planned by approvals administrators sign |
| `atomos-ledger` | The one append-only log engine (decision 0307): entries and their Merkle tree as C2SP tiles under write-once keys, the head a C2SP checkpoint signed by RFC 10073's composite and moved by compare and swap, RFC 9162's inclusion and consistency proofs, and a log's anchor in the TPM |
| `atomos-register` | The admission register (decision 0379): one append-only log of signed acts per project -- admit, supersede, lock, unlock, revoke, lift, wipe, suspend, release and the administrator list's grants, renewals, scopes and removals and the recovery key it names -- judged by one rule of who signs, which reads the register alone, braked by its writer, and kept on the one log engine |
| `atomos-machine-ledger` | The ledger per machine (roadmap M16.2, update-compatibility §2.5): the path a machine took -- each version written with its manifest's digest, its leaving service, its trial, its blessing or fallback, each conversion with its snapshot and result -- one line an event in one form, appended to a log of the one engine (decision 0307) only where the path takes it, read back by the planner and the plane; nothing from the build side, so that the machine's updater writes it |
| `atomos-replication` | The decisions of atomos's own replication of the volumes that do not replicate themselves (decision 0127): the fencing token, the node agent's Lease held on the boot clock with its self-fence, the takeover and the drain's handover, whom a copy is pulled from and how, the snapshots' thinning grid and the interval a recovery point asks; model-checked against every fault of three machines |
| `atomos-kubernetes` | The one client of Kubernetes' API (decision 0389): synchronous, over the one HTTPS client by its caller's policy, with the cluster's servers' authority as its only anchor and a client certificate the cluster's clients' authority issued, no redirect followed and every request bounded; the API's Status read as the refusal it is, and the objects atomos reads -- a Lease, a node, a pod -- each a view of its own on the one reader, and an object written back whole as it was read |
| `atomos-pgwire` | PostgreSQL's frontend and backend protocol as the atomos pooler speaks it (decision 0158): the messages of protocols 3.0 and 3.2 read and written without any input or output, the startup packets and cancel keys, and the SQL a client sends lexed and classified by what it leaves behind in a session |
| `atomos-pooler` | The atomos pooler for PostgreSQL (decision 0158): sessions lent a server connection a transaction at a time, their settings and prepared statements carried to the next, state that cannot be carried pinned by what the classifier and the database's catalogue say, and the fence that resolves a commit in flight when its primary failed |
| `atomos-reactor` | The one engine that moves bytes for atomos's servers and proxies: a thread per processor, each with its own listener and event loop, every connection's buffers and deadlines bounded, TLS without blocking, and datagrams steered to the thread that holds their connection |
| `atomos-gettext` | GNU gettext's message catalogues: a PO file read and held complete, and the MO file the C library looks a translation up in, written |
| `atomos-activation` | An app reached by D-Bus activation, as the Desktop Entry Specification has it: the bus name and object path a desktop file ID makes, and a launcher's `Activate`, `Open` and `ActivateAction` with the activation token, on GIO alone (decision 0239) |
| `atomos-desktop-kit` | What every app of the atomos Desktop is built on: the application's skeleton, its primary menu, help, about dialog, keyboard shortcuts, layout widths, window state, translations and settings, on GTK 4 and libadwaita |
| `atomos-motion` | The desktop's one motion (decision 0257): the one duration, the pulse and the two curves -- what fades and what moves -- a leaf on nothing, which the kit gives libadwaita's animations and the compositor computes its frames by |
| `atomos-palette` | The atomos Desktop's colours: libadwaita's nine accent colours, one type by their words and sRGB bytes -- the label colour a person gives an item they name (decision 0267, R23.16), the accent the portal tells apps -- the overview's backdrop and the background where no window is; a leaf on nothing, which the compositor draws by, the kit draws label colours by, the apps' and the desktop shell's models keep them by, and the tests look for |
| `atomos-namespace` | One namespace for every name atomos coins (Q-417, decision 0319): atomos.ts13.de and its reverse, de.ts13.atomos, spelled once, the text of a name built from them as the program is compiled, and a reverse-domain name typed -- atomos's own within the namespace, a standard's naming its standard -- which a Varlink service serves and a program asks a bus for, and a name Kubernetes qualifies by the domain (decision 0386); a leaf on nothing |
| `atomos-openapi` | An OpenAPI 3.2 document of the atomos API Standard's profile, read (Q-355): an I-JSON text into a typed model of the specification's objects and the JSON Schema keywords the standard's rules use, what the standard forbids -- a webhook, a PUT, a discriminator, an extension it does not name -- refused where it stands by its rule; the one reader of an API's description, on atomos-error and the workspace's one matcher of patterns |
| `atomos-ecmascript-pattern` | The regular expression of a JSON Schema's pattern keyword, ECMA-262's Pattern in Unicode mode: read, every construct it does not hold refused by name, and matched by a Pike machine that never backtracks, each step granted by its caller -- the workspace's one matcher of that dialect, which CycloneDX's schema and an OpenAPI document's are held to; a leaf on nothing |
| `atomos-monitor` | The monitors of a machine without a device (decision 0341): a monitor known by its EDID as `atomos-hardware` reads it, its mode and scale chosen, a set of monitors recognised by who they are, each set's arrangement the machine's and its scales and primary each person's, remembered and read back, arrivals settled before anything moves, every window's place kept per set, and a change by hand taken back unless confirmed -- pure, no input or output |
| `atomos-display-scale` | The scale a monitor is shown at, in 120ths from 1 to 4 as wp_fractional_scale_v1 says a scale (decision 0341): the one type of it, from the monitor's choice through an output's state to every client, and the integer arithmetic it is drawn by -- an Apache leaf on nothing, which atomos-monitor decides by, atomos-wayland tells clients and the compositor draws at |
| `atomos-desktop-testkit` | The atomos Desktop's test harness: a headless display a GTK test draws on, a widget's rendering held to its reference image, its accessibility tree asserted, a label colour measured as drawn and by its contrast, an app's translations compiled for a test and held to the template its sources make, fakes of the session's services -- the session manager's inhibitions, notifications, an app reached by D-Bus activation -- read back, and an app held to the rulebook's interaction patterns |
| `atomos-multiprecision` | GNU GMP, MPFR and MPC, Debian's, behind a safe interface: exact integers and fractions, and floating-point and complex numbers of any precision, correctly rounded, as the Calculator counts with them (adopted from rug) |
| `atomos-giac` | Giac, Debian's computer algebra, behind a safe interface: one session per process, a text in and Giac's answer out, its watchdog never armed -- linked only by the Calculator's helper process and the model's tests (decision 0204) |
| `atomos-calculator-model` | The Calculator's engine, without a screen: GNOME Calculator's language, numbers, units, functions and editing ported, every evaluation bounded in work |
| `atomos-calculator` | The Calculator of the atomos Desktop: GNOME Calculator ported to Rust on GTK 4 and libadwaita |
| `atomos-calculator-answers` | The helper that answers the shell's search for the Calculator: a calculation or a conversion of units evaluated by the Calculator's engine under the search's budget, in a confinement it lays before it reads a question, over one channel it was handed |
| `atomos-clocks-model` | The Clocks' engine, without a screen: GNOME Clocks' world clocks, times, alarms, timers and stopwatch ported, every place's time computed over the system's tz database |
| `atomos-clocks-interface` | What the atomos Clocks and their alarm service share: the service's interface on the session bus, the engine's records as GVariants, and the files of a person's state |
| `atomos-clocks-alarms` | The Clocks' alarm service of the atomos Desktop: a person's alarms and timers kept and rung with a sound and a notification while Clocks is closed, and the machine woken for them through atomos-wake |
| `atomos-clocks` | The Clocks of the atomos Desktop: GNOME Clocks ported to Rust on GTK 4 and libadwaita |
| `atomos-places` | The places of the atomos Desktop: libgweather's cities and named time zones compiled into a table, each with its zone and coordinates, found by the desktop's one matching, and the sun at a place, which the Clocks and the Weather read alike (decisions 0108 and 0206) |
| `atomos-weather-model` | The Weather's engine, without a screen: GNOME Weather 50.0's days, hours, conditions, units, kept places and search ported over MET Norway's forecasts as the forecast service answers them, with the current conditions and the forecast's trends |
| `atomos-weather` | The Weather of the atomos Desktop: GNOME Weather ported to Rust on GTK 4 and libadwaita, its forecasts from the machine's forecast service and its search provider answering from what that service holds |
| `atomos-sound-recorder-model` | The Sound Recorder's model, without a screen: GNOME Sound Recorder's clock, ages, names, profiles, waveforms and the states of recording and playback ported, its waveform cache read and written |
| `atomos-sound-recorder` | The Sound Recorder of the atomos Desktop: GNOME Sound Recorder ported to Rust on GTK 4, libadwaita and GStreamer |
| `atomos-console-model` | The Console's model, without a screen: GNOME Console's titles, working directories, links, process status, zoom, paste, search and command line ported, each read as the untrusted text it is, and the host service's interface named |
| `atomos-console-host` | The Console's host service: the person's shell started outside the app's sandbox as a user service of their own, on a pseudo-terminal whose controlling side it passes to the Console over the session bus |
| `atomos-console` | The Console of the atomos Desktop: GNOME Console ported to Rust on GTK 4, libadwaita and VTE |
| `atomos-image-viewer-model` | The Image Viewer's model, without a screen: a picture's zoom, place and turns in the window and the pictures of its folder in order; a photo's edit as parameters in one fixed order, its geometry and its pixels rendered in linear light by region and scale, its automatic correction and styles, its histogram, undo, draft and save plan, its metadata written on export through `atomos-metadata` |
| `atomos-metadata` | A picture's metadata, the one reader and writer of it: the EXIF of a JPEG, a PNG or a TIFF read bounded through its allow-list, the orientation the picture is shown in, and a fresh EXIF block written into a JPEG or a PNG |
| `atomos-picture` | A picture a program must not trust, opened through the decode helper: the protocol the helper answers in, and the parent's side of it -- the helper started, asked for a frame at the size it is shown at, and its answer held to the protocol before a pixel is read |
| `atomos-picture-loader` | The decode helper: a picture a program must not trust decoded, its metadata read, its colours managed and its first frame sized to the screen, in a confinement it lays before it reads a byte |
| `atomos-colour` | ICC profiles read and the colour transforms made of them, by one engine, for every program that manages colours: the decode helper's pictures and the PDF engine's colours; no type of the engine in its interface |
| `atomos-archive` | The archive formats atomos writes itself, tar as ustar with pax where it must and ZIP with ZIP64, byte for byte the same from the same entries; and what a reader and a writer of either share |
| `atomos-archive-read` | The archive formats atomos reads itself: tar -- ustar, pax and GNU's, sparse files among them -- read as a stream, ZIP with ZIP64 read from its central directory, and RAR 4 and RAR 5, each under one set of bounds against hostile input |
| `atomos-debian` | Debian's own formats, read once (decision 0273): a control file's paragraphs, the fields of the archive's Packages and Release files, relationships, the order of versions, dpkg's status and a package's members, pure |
| `atomos-archive-decoder` | Each compression a stream is read in, decoded by Debian's libraries -- gzip, zlib and raw deflate, xz and lzma, Zstandard, bzip2 -- within a bound of what it expands to and of the memory it takes, refused at the byte past the bound and never cut short; and nothing that encodes one |
| `atomos-archive-encoder` | Each compression a stream is written in, encoded by Debian's libraries -- gzip, bzip2, xz, lzma and Zstandard -- and nothing that decodes one |
| `atomos-archive-manager-model` | The Archive Manager's engine, without a screen: archives listed and read by a confined reader of their own, every name, size and link it answers checked again, extracted beneath their destination and written, every operation bounded and cancellable |
| `atomos-archive-manager` | The Archive Manager of the atomos Desktop: GNOME's File Roller ported to Rust on GTK 4 and libadwaita |
| `atomos-archive-reader` | The helper that reads an archive for the Archive Manager: its format told, its entries listed and decoded in a confinement it lays before it reads a byte, and answered over a channel of fixed messages |
| `atomos-syscall` | The kernel's interface as atomos calls it: every system call atomos makes beyond the standard library's, safe to call, and the one crate whose unsafe code makes them |
| `atomos-dbus` | The D-Bus protocol as atomos speaks it: types and signatures, marshalling and validation in both byte orders, messages, names, match rules, SASL EXTERNAL, bus addresses and the service files that make a name activatable, and a synchronous client for the programs that link no GLib (decision 0150) |
| `atomos-bluetooth` | Bluetooth as the atomos Desktop asks BlueZ for it: adapters and devices read from BlueZ's objects on the system bus and kept current, a radio switched, a machine made discoverable for a bounded time, devices found, paired only with the person's consent, connected and forgotten, over atomos-dbus, and served to Settings and the desktop shell over Varlink |
| `atomos-systemd-client` | systemd's service manager as atomos asks it over D-Bus: each method of org.freedesktop.systemd1 atomos calls, as a message and the typed reading of its answer for any transport, its units' properties and signals typed, a unit's object path escaped once, and its refusals as errors |
| `atomos-bus` | atomos's own D-Bus broker, its core: one bus's connections, names and their queues, match rules, every message routed and checked in full, the bus's own interface, file descriptors, monitoring, credentials and the queue of what waits for an activatable name's start (decision 0228); who may own which name, and each connection's budget (decision 0240) |
| `atomos-bus-launch` | The launcher of atomos's own D-Bus broker (roadmap M22.37): the program that takes the bus's socket from systemd, compiles its policy, starts the broker confined with its end of the controller, judges each connection by its unit before its `Hello` is answered and starts a person's activatable names as the person's units of the system's manager (decision 0228); its work is `atomos-bus`'s `launcher` |
| `atomos-portal` | atomos's own portal front end (decision 0227): org.freedesktop.portal.Desktop on the person's session bus, each caller told by the unit it runs in, the Settings portal read from dconf without GLib and the Trash portal by descriptor |
| `atomos-document-store` | atomos's own document store (decision 0334): org.freedesktop.portal.Documents on the person's session bus, each file a confined app was given seen in a FUSE file system of that app's alone, mounted by the store in a user namespace of its own with no setuid fusermount3 |
| `atomos-confinement` | The confinement of the atomos Desktop's helpers and of the Network Manager's engines: a helper started with an explicit map of descriptors, the layers it confines itself by before its work -- limits, no new privileges, a Landlock domain without paths and a seccomp allow-list, a call on it restricted by its arguments where the program says so -- and the trace its allow-list is made from |
| `atomos-mdns` | DNS-SD over multicast DNS, asked once (decision 0224): a question for a service sent as a legacy-unicast query from a port of its own (RFC 6762 section 6.7), the answers read -- PTR, SRV, TXT, A, AAAA -- and the instances they describe, bounded in number, size and rate, with no listener left behind; and what multicast DNS sent on a link is held to (RFC 6762), which the traffic classification and the reflector ask alike |
| `atomos-escl` | eSCL, the scan protocol of AirScan and Mopria, as a client speaks it (decision 0224): a scanner's capabilities and status read, a job's settings chosen and written, its pages fetched as a stream, retried, and cancelled as devices need, over the one HTTPS client |
| `atomos-ipp` | IPP as atomos speaks it (decision 0249): one encoding of its messages for the client and the print service, a printer's description and a job read from its answers, a job held to what the printer supports, and the printer named by its ipps URI asked over IPPS alone through the one HTTPS client |
| `atomos-printd` | The atomos print service (decision 0249): an IPP printer on one local socket, its caller named by the kernel and held to its print right, each job queued, retried and sent onward over IPPS alone to the ipps address the device directory names for its printer, on the local networks, by the key confirmed for it, its outcome said on the journal |
| `atomos-identity` | atomos Identity's engine, with no input or output (decision 0388): the directory's persons, groups, devices and assignments of roles, the role catalogue and the system accounts' names the published configuration gives it, and every act on them a decision that keeps the references whole or a refusal that names its rule |
| `atomos-device-simulator` | A device of the local network simulated, as its one HTTP/1.1 server -- over TCP at an address it is given and may move from, its port kept refusing once it is gone, plainly or over TLS, or over IPP over USB's in-memory interfaces -- which the eSCL scanner and the IPP printer simulators answer through (decision 0224) -- test code, never shipped |
| `atomos-escl-simulator` | An eSCL scanner simulated, as real devices answer and fail, on the one simulated device's server: the scan's tests' and the test daemon's scanners (decision 0224) -- test code, never shipped |
| `atomos-ipp-simulator` | An IPP Everywhere printer simulated, as real printers answer and fail, on the one simulated device's server: the print's tests' and the test daemon's printers (decision 0249) -- test code, never shipped |
| `atomos-scand` | The atomos scan service (decision 0224): the one owner of every scanner the machine reaches, found by DNS-SD, spoken to in eSCL over TLS held to a key a person confirmed, and served to the desktop's apps over Varlink as de.ts13.atomos.Scanner, each page a descriptor streamed in bounded pieces |
| `atomos-reflect` | mDNS and SSDP reflected one way along the firewall's allowances (decision 0284): a router's announcements heard on one network it provides re-sent into another only where that network's clients may reach what is announced, its questions passed the other way, from a table the build computes, rate-limited, by a service with no capability |
| `atomos-usb` | USB as the scan service reaches it (roadmap M22.95): the devices attached, read from sysfs with their descriptors, a device's node opened, an interface claimed at its setting through the kernel's usbfs, and IPP over USB's interfaces chosen of a configuration, their transfers carried in whole packets and its devices' quirks as rows |
| `atomos-syscall-process` | A process's own system calls, beneath atomos-syscall, which each caller names here: the error number, the signals it notes and sends, the process groups and children it ends and waits for, the orphans it reaps, the parent whose end it hears, its mask and its terminal, the namespaces it leaves, a network card's index and flags, and `openat2(2)`, a file opened beneath a directory through no symbolic link; and the one way a file's content is replaced and a name moved, with the temporary directory; moved there so that the CI's driver builds while atomos-syscall does not, and replaces as every program does (§3, decision 0200) |
| `atomos-graphics` | The one place atomos talks to Mesa: EGL displays and contexts, GLES textures, clients' DMA-BUFs imported as textures, frames and their pixels read back, and GBM surfaces for scanout, behind a safe interface |
| `atomos-event-loop` | atomos's event loop, the compositor's and the reactor's: descriptors, timers, signals and wakeups from other threads waited for on epoll, each source's events handed to its callback (adopted from calloop) |
| `atomos-wayland` | The Wayland protocol as the atomos compositor serves it: Smithay's protocol frontend, adopted and trimmed |
| `atomos-wayland-scanner` | Rust code generated from the XML of Wayland protocols, read strictly and laid out as one file an interface and side: wayland-scanner adopted, run by cargo xtask, never at build time |
| `atomos-wayland-protocols` | The Wayland protocols the atomos Desktop speaks: each interface's table, and its server and client side behind the feature of the side's name, generated from their pinned XML and checked in; the wire's string and the desktop's roles written beside them |
| `atomos-compositor` | The atomos Desktop's compositor: one program for the desktop, the login screen and the kiosk, drawing on the GPU |
| `atomos-shell-model` | The desktop shell's engine, without a screen: gnome-shell's top bar, overview, dock and window switcher state ported |
| `atomos-shell-interface` | What the desktop shell, its providers and the apps that show files share: what an installed desktop entry declares, the live items' and the date menu's interfaces on the session bus, their items as GVariants both ways, a provider's list served on its connection, and the actions apps offer on files, read, offered in a menu and run |
| `atomos-shell` | The desktop shell of the atomos Desktop: gnome-shell's top bar, activities overview, dock and window switcher, each a GTK 4 process of a unit of its own |
| `atomos-clipboard-history` | The atomos Desktop's clipboard history: the text a program copied kept in memory and handed to the compositor as the copy's stand-in, so that it is still pasted after the program has closed |
| `atomos-notifications` | The atomos Desktop's notification daemon: both notification interfaces served without GTK, Do Not Disturb and the unread count kept on disk |
| `atomos-settingsd` | The settings daemon of the atomos Desktop: a person's session's power -- the panel's brightness, the dim, lock, dark display and suspend of an absence with logind's inhibitors honoured, the lid and the battery's warnings -- ported from gnome-settings-daemon, Bluetooth hosted for Settings and the desktop shell, and the sound server's volumes for the shell |
| `atomos-cyclonedx` | A bill of materials held to CycloneDX's own JSON Schema: the schema as CycloneDX published it, pinned by its hashes, and the part of JSON Schema draft 7 it uses, and the same part of 2020-12, the dialect of the release document's schema (decision 0314), every other keyword refused |
| `atomos-report-oracles` | The reports of atomos test held to their formats' own specifications: CTRF 0.4's normative schema written out, CTRF Stream's lifecycle and TAP 14's grammar, each reader held to its specification's own examples |
| `atomos-suite-report` | What people's own test suites report, read: JUnit's XML, CTRF 0.4 and TAP 14, each by what the document is and never by its file's name, each total -- every input read or refused |
| `atomos-textdomain` | The C library's locale: a message domain bound to the directory its catalogues are under and its messages to UTF-8, by bindtextdomain(3) and bind_textdomain_codeset(3), and the locale's radix, digit group separator and first weekday read by nl_langinfo_l(3), behind a safe interface |
| `atomos-text-editor-model` | The Text Editor's model, without a screen: the settings a document discovers from its modelines, its EditorConfig files and its language, and the session, drafts and recent documents kept between runs, every input bounded |
| `atomos-text-editor` | The Text Editor of the atomos Desktop: GNOME Text Editor ported to Rust on GTK 4, libadwaita and GtkSourceView |
| `atomos-graph` | The one dependency model's engine (decision 0159): nodes of the caller's own types, the relations atomos names, and the analyses every graph of atomos is read by -- an order in levels with every cycle and why, closures and the chain that explains each, list scheduling by a priority under resources with a schedule's lower bounds, and k-of-n structure functions with their minimal cut sets -- pure, and the same to the byte for the same graph |
| `atomos-migrate` | The planner of migrations (roadmap M16.2) -- generation vectors, paths over declared edges, mixed-version windows, phases and the order inside a cluster, the breaking-change check, a plan graph in one canonical text, budgets derived by the structure function, the schedule back from the deadline with its shortage explained, impact per service from cost models, the re-plan comparison, and the isolated windows a machine's ledger measured -- the executor (roadmap M16.7) and its contract with the fleet and the world (M16.12): a planner handed the fleet and answering with the plan, and a reconciler handed the signed plan, an observation and a context of time, life and chance, and deciding effects fenced by the plan's digest and the lease's generation and holder, each written under an optimistic precondition, and waits each with its limit and its declared consequence -- no input or output of its own, so that the device, the cluster controller and the driver host it alike |
| `atomos-migrate-simulator` | The deterministic simulation of the planner and the executor (roadmap M16.12): an in-memory fleet of units, groups, budgets and a clock, a seeded adversary that crashes units, delays, reorders and repeats observations, fails steps, cuts the driver off, takes the reconciler down between any two effects and takes it for dead while it decides on, a scheduler of its own, the invariants judged over every trace against the fleet, and the planner of M16.2 with a reference reconciler and a breaker for each invariant -- test code, never shipped |
| `atomos-composition` | The composition model's vocabulary and record (decisions 0264 and 0275): what an image is made of -- artefacts, roots of intent, components, the interfaces they need and provide, the objects a resource owns, and files -- with every edge's derivation and evidence, a file's owner and its writer apart, a resource's provenance, the accounts and groups Debian makes, and the record in one canonical text with its digest, read back by a fuzzed reader; and the resource vocabulary modules declare in (decision 0275, M3.136): the closed set of resource kinds with validated parameters, each kind's footprint, place and grants derived, keyed in `atomos-objects`'s owned objects, a machine's catalogue of declarations in one canonical text with its digest, and the realisers' interface, each kind's realisation read through one view and held to its resource's footprint (M3.137), each kind's realiser's epoch worked out of the code its module reaches, and the content key of a computed resource and of a command (M15.78) -- pure, no input or output |
| `atomos-objects` | The owned objects of decision 0275 and the words they are spelled in, for both sides of the workspace: the validated names and paths of the vocabulary, a socket's key as the kernel decides whether two binds overlap, a bus name, the one table of namespaces, every object in one spelling with containment and the locked core's mark -- pure, no input or output; the composition keys an image's declarations in them, and the test daemon a booted machine's sockets and bus names (roadmap M3.170) |
| `atomos-programs` | atomos's own programs, each declared once with its crate (`[package.metadata.atomos]`): the role that starts each and so where it lives, the kinds of data it carries, the programs it needs, the Debian packages of what it links, an app's set, whether an image carries it yet and the shared objects a shipped one links -- the one table, derived from the workspace's manifests by its test and never typed by hand, and the sets the Desktop root and the release derive from it |
| `atomos-name-order` | The order a person reads file names in, written one way: numbers by their value, a dot before any other character, case and accents weighed only between names alike -- GLib's filename collation key and GNOME Files's names sorted last -- for every list of files of the atomos Desktop, Files's and the Image Viewer's |
| `atomos-files-model` | Files's model, without a screen: folders listed and sorted, locations read, names checked, a folder searched, files copied, moved, renamed and put in the trash with undo, starred files, and the thumbnailer's protocol, every input bounded |
| `atomos-files` | Files of the atomos Desktop: GNOME Files ported to Rust on GTK 4 and libadwaita |
| `atomos-files-thumbnailer` | The helper that makes Files's thumbnails: an image it must not trust decoded and scaled in a confinement it lays before it reads a byte |
| `atomos-operations` | The operations service of the atomos Desktop: the long work of every app of a person's, described and handed over with its folders, run beyond the app's process in one service of the person's, each job in a confined helper, journaled, staged and published whole, so that it survives the app's crash, its own and the machine's restart |
| `atomos-operations-interface` | What the operations service and the notification server share (decision 0335): the call by which the service asks the person about work that waits for them, recorded once as its bytes, the vector the service's tests hold its call to and the server's tests take as their input |
| `atomos-crc` | The one CRC-32 of atomos: the reflected IEEE polynomial a GPT, a PNG and a ZIP check with, and Castagnoli's the btrfs writer does until it is removed (M19.12), from tables made at compile time and read eight bytes a step; and the one FNV-1a, of 64 and of 128 bits, a non-cryptographic hash the cache epochs, a cache root's file, a USB device's mark and a test's directory are named by |
| `atomos-erasure` | The erasure code of atomos's S3: a Cauchy Reed-Solomon code over GF(2^8) in its XOR form, systematic, its first parity the exclusive or and its parity shards stable as more are added, each codec recorded per blob, in safe Rust with no dependency |
| `atomos-png` | The one reader of a PNG's framing: its signature and its chunks, each held to its length bound, its four letters and its CRC-32, up to its end and what follows it, and a chunk framed for writing |
| `atomos-openraster` | OpenRaster, the image editor's project file: the layer stack, the layers' PNG framing and the SVG subset of its editable drawings, read strictly under stated limits and written byte for byte the same from the same project, through atomos's own ZIP |
| `atomos-xml` | The one XML reader of atomos: a document from anyone read into a tree of elements, each with the comment before it, names resolved by their namespace's URI into the caller's own, under bounds the caller states, with no document type and no entity of its own, every element and every refusal at its line and column; and the escaping it is written with |
| `atomos-accounts` | The one reader of the account databases' lines: an entry of passwd(5) and of group(5) read into its fields and written back, and the system accounts sysusers.d(5) declares with the four databases they make, as text, without input or output |
| `atomos-desktop-entry` | The one reader of the Desktop Entry Specification's files and the one tokenizer of their command lines: a key file read as GLib reads it and written back, a desktop entry held to the specification, and Exec read, expanded and prefixed without a shell |
| `atomos-camera-model` | The Camera's model, without a screen: GNOME Camera's choice of a camera and its mode, the pictures' and videos' names, their orientation and the states of capture ported |
| `atomos-encoding` | The one catalogue of encodings (decision 0296, roadmap M22.213): formats, what each container accepts, the encoders of each codec in order with the graphics card first, the five quality steps measured at equal perceived quality, the machine's ability read at run time, and the sentence that explains each choice's effect on quality, size and load -- without GTK or GStreamer, which the Camera records by and Files converts by |
| `atomos-camera` | The Camera of the atomos Desktop: GNOME Camera ported to Rust on GTK 4, libadwaita and GStreamer, reaching the camera through the Camera portal and PipeWire |
| `atomos-matching` | How every list, filter and search of the atomos Desktop matches what a person types: one folding of case, accents and compatibility forms, the words of a text, one score for a fuzzy or a contained match, the same for every source, and the ranking from what a person used and chose before |
| `atomos-search` | The atomos Desktop's central search: every name of a person's home and the datasets beneath it held in memory, kept current by the fanotify feed atomos-search-feed relays, and searched by the one match of atomos-matching as the desktop shell's search provider |
| `atomos-search-feed` | The central search's one privileged step: a fanotify group marking a person's home dataset and its child datasets, granted over Varlink where the home is a home dataset atomos made and the person's, its events relayed after every capability is given up |
| `atomos-search-feed-interface` | What the central search's feed service and the person's search speak (decision 0205): de.ts13.atomos.SearchFeed's description, its refusals and its frames written and read, and the client that asks for the feed and reads it |
| `atomos-document-scanner-model` | The Document Scanner's model, without a screen: GNOME Document Scanner's page sets, rotation, crop and saving ported, and the records of the scans it asks of the scan service |
| `atomos-scanner-interface` | The Document Scanner's client of the scan service: de.ts13.atomos.Scanner's calls and replies on the wire, read into the model's records, each page read from the descriptor the service hands over |
| `atomos-document-scanner` | The Document Scanner of the atomos Desktop: GNOME Document Scanner ported to Rust on GTK 4 and libadwaita, scanning through the scan service alone |
| `atomos-scan` | The vulnerability scan (round 16): the feeds it reads -- Debian's security tracker, OSV, NVD, CISA's KEV and FIRST's EPSS -- fetched over `atomos-https`, held to their digests and kept; what an image's bill of materials names, read by `atomos-security-documents`, matched against them; and the findings, one model for every kind a scan reports |
| `atomos-compositor-interface` | What the atomos Desktop's compositor and the programs that read it share: its frame records (decision 0225), their fields, their reader and their writer, one JSON object a line |
| `atomos-frametrace` | The fluidity harness of the atomos Desktop: the kernel's frame trace recorded through tracefs and read, frames, dropped frames, slack and input to latch measured from it alone, each with its noise model, runs judged valid and a batch gated, and the compositor's own frame records held to the kernel's; never shipped |
| `atomos-hardware-harness` | The hardware test harness: the program a machine under test runs as root, copied there for one run and never installed, that asks the machine's hardware its claims -- sleep and resume, power, heat, the GPU, the compositor's renderer, input to latch through uinput, the lid, the camera, sound and Wi-Fi, and a rollback through the machine's own boot counting -- each a record traced to its requirements, said to the machine's journal and handed to `cargo xtask hardware`, which keeps their trend; and captures what the hardware is into an archive written only where no identifier of the machine occurs in it; never shipped |
| `atomos-system-monitor-model` | The System Monitor's model, without a screen: GNOME System Monitor's processes, resources and file systems ported, the kernel's files under /proc read by pure parsers and signals sent through a process's pidfd |
| `atomos-system-monitor` | The System Monitor of the atomos Desktop: GNOME System Monitor ported to Rust on GTK 4 and libadwaita |
| `atomos-pulseaudio` | The PulseAudio native protocol, without a socket: a client's packets and tagstructs written and read, bounded, as PipeWire's PulseAudio server speaks them |
| `atomos-system-settings-model` | The Settings' model, without a screen: GNOME Settings' panels, their search and what each page shows, made of the state the service that owns each setting reports |
| `atomos-system-settings` | The Settings of the atomos Desktop: GNOME Settings ported to Rust on GTK 4 and libadwaita, each page read and written through the service that owns its setting |
| `atomos-polkit-agent-model` | The polkit authentication agent's model, without a screen: polkit's agent helper protocol, a request judged and bounded, the identities named and GNOME Shell's authentication conversation |
| `atomos-polkit-agent` | The polkit authentication agent of the atomos Desktop: a person's session's agent on the system bus, GNOME Shell's authentication dialog on GTK 4 and libadwaita, and polkit's socket-activated helper asked |
| `atomos-microphones` | The microphones of the apps that record sound, the Sound Recorder and the Camera: one reader of what a source of the sound server is, one follower of the sources a device provider lists, and one choice of what a recording captures from -- the chosen source where it is connected, else the default |
| `atomos-gstreamer` | GStreamer's one start: once, first in the main of every program that uses it, before its application and its second thread, with the types of GStreamer's base libraries that register a value transformation as they are first used; and its outcome, read wherever GStreamer is used |
| `atomos-qr` | QR codes read from a greyscale image: each symbol's finder patterns found, its grid sampled through the perspective it is seen in, its codewords corrected by Reed-Solomon and its segments decoded, every input bounded (adopted from rqrr) |
| `atomos-greeter-model` | The greeter's model, without a screen: GNOME's login screen as one state machine, the login daemon's replies read and bounded for the call they answer, the people's order and the messages |
| `atomos-greeter` | The greeter of the atomos Desktop: GNOME's login screen on GTK 4 and libadwaita, a unit of its own that connects to the login daemon's socket itself, with the top bar's clock, accessibility and power menus |
| `atomos-login-client` | The login daemon's client of the atomos Desktop: the connection to the daemon's socket, watched on GLib's main loop, and GNOME Shell's prompt of a login conversation, which the greeter and the lock screen show |
| `atomos-realtime` | The one process that holds CAP_SYS_NICE (decision 0253): realtime scheduling granted, as RealtimeKit's interface asks for it, to a thread of the compositor of the session at a seat's screen and of that person's sound server, within bounds, and to nobody else |
| `atomos-toolchain-file` | The workspace's one reader of rustup's toolchain file, `rust-toolchain.toml`: a release of Rust's by its whole version, and the components, targets and profile rustup installs from that release, every other line refused -- for the CI's deps stage and the image programs' build |
| `atomos-git-configuration` | The one reader of Git's configuration file, `.git/config`, read as Git reads it -- sections, subsections, variables and their values, every refusal at Git's line -- and a value written in its grammar, so that what atomos tells a repository reads back as meant |
| `atomos-pki` | The project CA (decision 0346, Q-485): one certificate profile per purpose over atomos-cryptography's one encoder, the name constraints of the project domain (Q-365) and its matcher, SPIFFE IDs in the project's trust domain, chain verification for a profile's handshake and names, and the authorities that issue -- the project's root, each machine's issuing intermediate, a router pair's and a cluster's |
| `atomos-security-documents` | What software's suppliers and tools say about it, read (decision 0281): the one reader of each format of security documents -- CycloneDX's bills and statements, OSV's records, package URLs -- pure, bounded and fuzzed, and the evidence model they are read into, where a document comes from, which bytes it is about and who wrote it kept apart |
| `atomos-s3` | The S3 protocol as atomos serves it, adopted from s3s (decision 0348): a request read and verified without input or output -- SigV4 in its header or its query, an aws-chunked body pushed through a bounded decoder, every header and body read by a fuzzed parser -- and the operations generated from AWS's model, each one atomos does not serve refused |
| `atomos-s3-generator` | Rust code generated from AWS's Smithy model of S3, the model held to its pin: the operations atomos serves and refuses, each served one's members as a request carries them, read or refused, and the errors and enumerations, adopted from s3s's generator and run by cargo xtask, never at build time |
| `atomos-arguments` | atomos's one reader of command lines: GNU's getopt_long exactly, beneath a command tree declared as data, from which the help, the completion and the surface are written |
| `atomos-pipewire` | PipeWire's native protocol as atomos speaks it: SPA's POD read and written, bounded and checked in full, the protocol's messages and their footer, and a synchronous client on one thread that reads the registry and reads and sets a client's permissions (decision 0332) |
| `atomos-attestation` | What a machine's TPM attests, worked out without a TPM: the firmware's event log read, replayed into the PCRs it yields and held to the values a TPM reads, and PCR 7 predicted after a change of PK, KEK, db or dbx, by one computation every sealer and verifier of atomos's asks |
| `atomos-program-manifest` | One manifest per program (decision 0323): identity -- one of atomos's own programs by its entry in their one table --, start and end, paths, devices, network and its address families, capabilities, system calls and the helpers that confine themselves, resources and credentials, the baseline, the facts a unit and its claims share, and the compiler that writes from it at build the unit's walls -- a leaf but for that table, nothing of it on the machine |
| `atomos-recovery` | The one engine for every recovery code of atomos: its kinds as types, the one format -- 24 words of a list of 2,048 and three Reed-Solomon check words over GF(2048) bound to a header -- the one reader, the derivation of a code's keys, the ceremony that makes one, and the words of every passphrase atomos proposes |
| `atomos-intake` | The intake rule of the one upstream watch (roadmap M24.9): an upstream's version read and ordered, its cadence class, whether a release is taken now, held until a day, passed over or put to a person, and the dated work item it makes -- one pure function, for the CI's driver and the product alike |
| `atomos-radius` | RADIUS as atomos speaks it inside TLS, read and written once (decision 0390): RADIUS/1.1's packets (RFC 9765) with RFC 2865's attributes, EAP carried in them (RFC 3579), Status-Server (RFC 5997) and Protocol-Error (RFC 7930), and a stream's packets told apart by their Length (RFC 6614), with no input or output of its own |
| `atomos-radiusd` | The atomos RADIUS server (decision 0390): RADIUS/TLS on the stream sockets systemd hands it, TLS 1.3 alone with RADIUS/1.1 agreed, each authenticator admitted by the certificate the project's authority for authenticators issued it, every connection bounded, and each request answered or handed to the authentication it is built with |
| `atomos-user-database` | systemd's user database, asked over Varlink through its multiplexer: a user's and a group's JSON record read and held to systemd's rules, by number, by name or all of them, each answer bounded -- the one way atomos's programs find an account |
| `atomos-statistics` | The statistics every measurement atomos judges is said in: a sample of finite values, one definition of a quantile (Hyndman and Fan's eighth), the robust spread, the shift between two versions with its exact distribution-free interval, and a quantile's confidence sequence, valid at whatever sample a run stops; a leaf |
| `atomos-system-clock` | The machine's clocks as the atomos Desktop watches them, on GLib without GTK: the wall clock's ticks and instants, the time since boot and its deadlines, and the zone, each a kernel timer or a file monitor rather than a poll, and a fixed clock a test moves (decision 0331) |
| `atomos-status` | What a machine says of itself, as a model (decision 0302): its items by stable identifiers from one table, a reading judged into a verdict by one function alone, the two tiers that see a value, the summary and its exit code, a deviation from the plan, and the pages and the JSON of `atomos status`; it reads nothing |
| `atomos-doc-model` | The release document's model, atomos.doc/1 (decision 0314): its parts each present or not applicable with the reason, its canonical JSON by RFC 8785 for integers and strings alone, read back exactly, its JSON Schema 2020-12 generated from the types, and the design part's SHA-512 -- pure |
| `atomos-tsv` | Tab-separated values, read once: a table's rows by the columns its reader declares, each row refused at its line where a column is missing, empty or one too many, and written by the same form; and the repository's lists, their declaration and their rows -- for the CI's driver and the product alike |
| `atomos-directories` | A person's directories, read once for every program: the base directories of the XDG Base Directory Specification 0.8 as the process's environment variables name them, with the specification's defaults, and the user directories of xdg-user-dirs as user-dirs.dirs names them, each a typed value and every line the format does not hold refused by its number; a leaf on nothing |
| `atomos-protobuf` | Protocol buffers' binary wire format, once for the workspace (decision 0384): fields written and a message read field by field within what remains of it, every error naming the message and the byte, with no code generator, no runtime and no input or output |
| `atomos-kms` | etcd's encryption at rest through Kubernetes' KMS v2 (roadmap M5.36, decision 0384): the plugin's messages read and written, a data encryption key's seed sealed with AES-256-GCM-SIV under a key derived of the cluster's key encryption key and bound to its key ID and cluster, the key ID named by its generation, and the three calls answered with no input or output |
| `atomos-font` | The typefaces atomos's documents are set in (decision 0314): Liberation Sans, regular and bold, and Liberation Mono, from the Liberation project's release 2.1.5, compiled in once for everything that embeds or measures them, and a font's metrics -- its em, its line and each character's advance -- read by the one reader of TrueType and OpenType (decision 0254) |
| `atomos-diagram` | atomos's one diagram engine (decision 0314): the drawing model -- nodes, clusters, edges and buses with the ids, meanings and links of their caller's model --, every text measured from the face the page embeds, the geometric check every drawing passes before it is written, and the SVG writer with semantic classes and the house style sheet |
| `atomos-oscal` | NIST's Open Security Controls Assessment Language (OSCAL) 1.x, the one reader of its documents: a catalogue's metadata and every control of it, its groups' and its enhancements' among them, with each control's identifier, class, title and properties (decision 0088, roadmap M14.30) |
| `atomos-compliance` | The one compliance data set of decision 0088 and roadmap M4.8, M14.30 and M17.30: every requirement of a framework atomos follows -- ISO/IEC 27001:2022 Annex A, the BSI's Grundschutz++ pinned by its catalogue's digest -- mapped once to the decisions and claims that carry it, the gap and the row that closes it, or what the operator answers |
| `atomos-test-harness` | The test harness of the targets of harness = false: a test program's tests chosen, run and said as libtest does, with libtest's options read by atomos-arguments, on the program's main thread where its tests need it (adopted from libtest-mimic) |

Dependency direction is a rule the pipeline enforces, not an intention, on
every edge a manifest declares as Cargo reads it (`cargo metadata`): one
renamed with `package =`, one under `[target.'cfg(...)'.dependencies]`, one
inherited from the workspace, each by the crate it is:

- `atomos-config` does not know `atomos-engine`. Configuration is data; it does
  not reach forward into execution.
- `atomos-modulekit` does not know a single concrete module. The moment it does,
  the kit and its modules are one unit, and a module can no longer be added
  beside the others without changing the kit (decision 0311). The one
  thing it names is the closed list of what a build may run (decision
  0311, as amended 2026-12-25): the recipes of the build facility
  (`recipes`, §3 and §15.11), each written as code and named by what it
  builds -- its programs and their options -- since sealing the list there
  is what the compiler holds. It knows no module beyond that and depends on
  no module's crate. A new thing built from source edits that list, and
  that is intended: the list is what a reviewer reads. A module that runs
  no recipe is added beside the others as before.
- `atomos-modules` depends on `atomos-modulekit`, never the other way round.
- **What two programs share is an interface crate, never one program's
  library** (§5d rule 4; archreview-r3 R3-7). A protocol between two
  programs -- a Varlink or D-Bus interface, a record one writes and the
  other reads, where a socket is and whom it answers -- lives in one pure
  leaf, `atomos-<service>-interface`, named for the program that serves it:
  its types, its reader and its writer, its description, the client its
  consumers call and the tests that are its vectors, once. The producer
  and every consumer depend on it and on nothing of each other's: the
  person's search links nothing of the privileged feed's program
  (`atomos-search-feed-interface`), the alarm service nothing of the wake
  broker's (`atomos-wake-interface`), the fluidity harness nothing of the
  compositor (`atomos-compositor-interface`), the Weather nothing of the
  forecast service (`atomos-forecasts-interface`), the notification
  server's tests nothing of the operations service, whose notification
  they take as its recorded bytes (`atomos-operations-interface`). An
  interface crate holds no
  program and no service's state -- the transports beneath it and what its
  types are made of, no more -- so linking it grants nothing of the
  producer's privilege, and a change of the producer's program relinks no
  consumer. A second copy of a protocol, held to the same vectors, is not
  written: it is a second definition that drifts wherever the vectors do
  not reach. `atomos-clocks-interface`, `atomos-shell-interface`,
  `atomos-scanner-interface`, `atomos-network-plan` and
  `atomos-time-record` are of this kind, named before the rule was.
- `atomos-init`, `atomos-pools`, `atomos-connection-table`,
  `atomos-trial-generator`, `atomos-update`, `atomos-feeds`, `atomos-ingress`,
  `atomos-ingress-definition`, `atomos-wake`, `atomos-hotplug`, `atomos-peer`, `atomos-location`,
  `atomos-portal`, `atomos-document-store`, `atomos-settingsd`,
  `atomos-scand`, `atomos-escl`, `atomos-ipp`, `atomos-printd`, `atomos-mdns`,
  `atomos-reflect`, `atomos-usb`, `atomos-testd`,
  `atomos-vault`, `atomos-keyring`, `atomos-secret-service`,
  `atomos-dyndns`, `atomos-login`, `atomos-node`, `atomos-forecasts`,
  `atomos-tpm`, `atomos-signer`, `atomos-device-signer`,
  `atomos-device-plugin`, `atomos-kubernetes`, `atomos-exchange-rates`,
  `atomos-installer`, `atomos-setup` and `atomos-radiusd` depend on nothing
  from the build side.
  They run on the target
  system and must stay small and independently auditable.
- `atomos-pools` depends on `atomos-init`, whose reader of a partition table
  it reads every disk's with, on `atomos-hardware`, whose one definition of
  what carries a disk it holds a member to (decision 0099) and whose share
  of the memory the ARC's most is worked out by, on `atomos-syscall`, whose
  `sysinfo(2)` counts the memory, and on `atomos-journal`. It runs on the
  target, as the units that create and import a pool, and the ARC's unit,
  ask it.
- `atomos-connection-table` depends on `atomos-hardware`, whose share of
  the memory the table is sized by, as the ARC's most is, and on
  `atomos-syscall` for the memory the kernel counts, with
  `atomos-syscall-process` for the kernel's answer where it does not; the
  ruleset's loader
  (roadmap M21.19) will reach the same arithmetic. It runs on the target,
  as its unit asks it before `systemd-sysctl` and the ruleset.
- `atomos-trial-generator` depends on `atomos-init`, whose names of
  systemd-boot's variables, of the ESP's places and of a UKI's count, whose
  one reader of a boot's state on trial, and whose reading of which unit
  stops the machine, PID 1 reads the same boot by. systemd runs it before
  any unit.
- `atomos-image` depends on `atomos-init`, whose code reads and writes an
  ESP in place -- FAT32, its long names, the disk it goes through: PID 1
  repairs the ESP it booted from with it before it mounts the volume, and
  `atomos install --beside` writes another system's ESP with it. The lower
  crate holds what both need, as `atomos-pools` reads a partition table by
  PID 1's reader; `atomos-init` never depends on the image crate but in its
  tests. `atomos-modules` reads the commands the updater's units keep the
  minimum version and the ledger's anchor in the TPM with, and the partition
  types its udev rules link the slots by (decisions 0078, 0097) -- pure
  functions and data -- so that the units the `updates` module writes and
  the program they run are one description.
- `atomos-attestation` depends on `atomos-image` -- the one extend of a
  PCR, the SHA-256 bank's identifier and the reader of the Secure Boot
  databases' signature lists -- and on `atomos-cryptography`, and on
  nothing else of the workspace: a pure computation, which the updater on
  the target, the command line and a verifier ask alike. `atomos-image`
  never depends on it.
- `atomos-installer` is the installer's core (roadmap M8.18, M8.29): what
  `atomos install`, `atomos installer write` and atomos Setup's install
  program each call, in one order, rather than three copies. It depends on
  `atomos-image` -- the one layout and the tables, the FAT and the UKI it
  writes -- on `atomos-init`, whose FAT and reader of systemd-boot's
  variables PID 1 reads with, on `atomos-settings`, whose file names the
  disks, on `atomos-hardware`, whose one definition of what carries a disk
  it holds a member to, on `atomos-pools`, whose name a member is found by,
  on `atomos-mounts`, `atomos-cryptography` and `atomos-output`, on
  `atomos-update`, whose check of the manifest that proves a version, by
  the administrators the front end hands it, the installation holds an
  image that takes updates to as the machine will at its start -- never on
  `atomos-vault` itself, so that no secret passes through it -- and on
  nothing from the build side: what it holds an installation to and lays
  out is what the image declares (`atomos_installer::declared`), which the
  `setup` module derives from the configuration and writes into every
  image, so that the program on the target knows nothing of the
  configuration. `atomos-cli`, `atomos-engine` -- for the one rule a
  disk's derived identifiers and the system's verity salt are named by --
  and `atomos-modules` depend on it, in that direction alone.
- `atomos-setup` depends on `atomos-installer` and on what it reads the
  machine it runs on with -- `atomos-init`, `atomos-image`,
  `atomos-settings`, `atomos-hardware` for its processor, `atomos-mounts`
  for the kernel's mount table, `atomos-update` for whom its image takes
  the proof of its version from -- and on nothing
  from the build side. It runs on the target, in atomos Setup, as the
  `setup` module's service asks it.
- `atomos-update` depends on `atomos-image` -- the reader of a partition
  table udev's `slot-of` reads the boot disk's with, the slots' names, and
  the reader of a UKI's command line, pure functions with no process and no
  file system -- on `atomos-vault`, whose reader of keys and signatures
  checks an update's manifest, on `atomos-cryptography`, whose SHA-256
  checks its parts, on `atomos-init`, whose reader of systemd-boot's
  variables PID 1 reads the entry it started with, and whose one reader of
  a boot's state on trial PID 1 decides its start again by, on
  `atomos-ledger`, whose
  protocol holds the brake's ledger to its anchor in the TPM, on
  `atomos-time-interface`, whose one client's wait for the clock the
  check of the minimum version waits by where its verdict needs a clock
  its keeper set (decision 0078, as amended 2026-12-26) -- never on
  `atomos-time`, a program (§5d rule 4) -- on `atomos-etcd`, the one
  reader of a cluster's etcd, which a server of a cluster's restart into
  a version is admitted by (roadmap M5.244), and on `atomos-journal`. It
  runs on the target,
  as the units of the `updates` module ask it (decision 0067).
- `atomos-brake` depends on `atomos-vault`, whose reader of keys and
  signatures checks an approval, on `atomos-cryptography`, whose SHA-256
  names a statement and an unread ledger, on `atomos-error`, and on
  `atomos-metrics`, by whose family type and checked names it says its
  counts as the brake's provider answers them (decision 0324) -- and so,
  through it, on `atomos-varlink` and `atomos-json`: `atomos-cli` and
  `atomos-config`, which read the brake, link Varlink's messages, server
  and client with it, though neither serves nor reads a provider. It is
  pure -- no process, no file, no clock read -- so that every executor, on
  the target or beside it, counts and decides by one function, and the
  command line signs what they check: `atomos-update` executes it on the
  machine, `atomos-config` reads a project's limits into it, `atomos-cli`
  signs its approvals (decision 0097). `atomos-modules` reads where its
  clock is kept and the commands that read it, which the updater's units
  run -- one format between the units and the program.
- `atomos-ledger` depends on `atomos-cryptography`, whose SHA-256 hashes
  the tree, whose base64 writes a checkpoint and whose composite signs it,
  on `atomos-secret`, which holds the seed a software signer is made from,
  on `atomos-syscall`, whose lock a writer holds its directory by, and on
  nothing from the build side: every executor that keeps evidence -- the
  updater on the machine, the CA, the Management Server, the journal's
  checkpointer -- logs with it, on the target or beside it (decision
  0307). `atomos-update` keeps the brake's ledger as a log of it on the
  ESP and holds it to its anchor in the TPM by its protocol (`anchor`),
  the machine's reading of the brake unit's files the first instance of
  its `Anchor`.
- `atomos-register` depends on `atomos-ledger`, whose log keeps the
  register and whose checkpoint is its head, on `atomos-vault`, whose
  reader of administrators' keys and signatures and whose catalogue of
  rights every act is judged by, on `atomos-brake`, whose classes and
  limits its writer counts each act against, and on `atomos-cryptography`,
  whose SHA-256 makes an identity id (decision 0379). Its rule of who
  signs reads no clock and no state but the register's, so that the
  writer and every acceptor judge an act alike; `atomos-cli` writes and
  reads the register of a project without a plane (item 15).
- `atomos-machine-ledger` depends on `atomos-ledger`, whose log the ledger
  per machine is (decision 0307; R8-5: one engine, no chain of its own),
  and on nothing from the build side, so that the machine's updater writes
  it where it runs and the planner (`atomos-migrate`) and the plane read
  it by one format. Its own types say a version, a snapshot, a name and a
  generation, so that every entry made reads back; which key signs a
  machine's ledger on the device -- the TPM's signer of roadmap M18.4,
  which decision 0307 lets sign behind the engine's `Signer`, or a
  composite whose seed the vault holds -- no decision says yet (roadmap
  M16.2's row keeps it open).
- `atomos-replication` depends on nothing of this project. It decides and
  does nothing -- no process, no file, no clock read, no Kubernetes client
  -- so that the node agent that holds a Lease, the program a copy is
  pulled by and the model check that holds both to their properties run
  one function each, and a successor, the holder and a copy weigh a
  generation alike (decision 0127).
- `atomos-kubernetes` depends on `atomos-https`, the one HTTPS client its
  requests go over by its caller's policy, and `atomos-cryptography`,
  whose TLS holds the cluster's servers' authority as the only anchor and
  the client's certificate and key; on `serde` and `serde_json`, the API's
  JSON, on `jiff`, the one calendar (decision 0107), whose instants a
  Lease's times are written in, and on `thiserror`. It is the one client
  of Kubernetes' API in the workspace (decision 0389): synchronous, every
  request bounded, no redirect followed, and an object written back whole
  as it was read. It runs on the target.
- `atomos-dbus` depends on `atomos-syscall`, whose sockets carry its
  messages and their descriptors, on `atomos-syscall-process`, whose
  error number they fail with, and on `atomos-namespace`, whose typed
  name is what a program asks the bus for (decision 0319). It holds no `unsafe`, starts no process
  and runs no executor, so that every program that links no GLib -- the
  keyring now, the bus broker with it -- speaks D-Bus through the one codec
  and the one client (decision 0150).
- `atomos-bluetooth` depends on `atomos-dbus`, over which it asks BlueZ
  and answers as its pairing agent, on `atomos-varlink`, over which the
  settings daemon serves that one client and its one agent to Settings and
  the desktop shell (`de.ts13.atomos.Bluetooth`), on `atomos-syscall` for the flags of
  the descriptors the daemon waits on, on `atomos-error`, which says an
  error whole, on `atomos-journal` for the priority the journal hears
  it at, and on `atomos-peer`, by which it names who connected and the
  unit of the person's manager its process runs in -- Settings' alone may
  pair (decision 0216). It holds no `unsafe` and links no GLib: the GTK programs
  speak D-Bus through GDBus (decision 0150), and reach Bluetooth through
  the daemon (decision 0226); nothing of the build side reads it.
- `atomos-systemd-client` depends on `atomos-dbus`, whose messages,
  values and connections its calls are made of and its answers read
  from, and on nothing else of this project. It holds the one copy of
  `org.freedesktop.systemd1`'s names, private to it, its calls carried
  by whichever connection a caller holds -- the system bus and the
  manager's private socket; and the person's bus only until the person's
  units move to the system manager (D-20261223-0822, the block
  12-appunits), after which no call of it is made there -- so that no
  program names systemd's interface again (decision 0150;
  D-20261223-0653).
- `atomos-bus` depends on `atomos-dbus`, whose codec reads and writes every
  message it routes and its controller's, on `atomos-syscall` and
  `atomos-syscall-process`, whose sockets, credentials and wait it runs on
  and whose error number they fail with, on `atomos-error`, which says a
  refusal's causes, on `atomos-journal`, whose priorities its programs say
  lines at, on `atomos-peer`, the one reader of a process's unit, by which
  each connection is judged (decision 0216) and whose one mapping names
  the person's unit that starts an activatable name, on
  `atomos-systemd-client`, the one client of systemd's manager, which the
  launcher asks to start that unit (D-20261223-0653), and on
  `atomos-confinement`, by which the launcher starts the broker and the
  broker confines itself (decision 0139). It holds no `unsafe`. Its
  program, the broker, reads no file and starts no process: what it needs
  its launcher hands it over the controller (decision 0228); the
  launcher's work, `launcher`, is the one part that reads -- the socket
  from systemd, the machine's ID, each connection's control group, a
  person's bus's service files -- and starts the broker, and a person's
  activatable names by the system's manager.
- `atomos-bus-launch` depends on `atomos-bus` alone: its program is the
  launcher's work, `atomos_bus::launcher`, run.
- `atomos-pgwire` depends on nothing of this project; of the libraries, on
  `thiserror` alone. It reads and writes PostgreSQL's messages and lexes and
  classifies SQL, and does no input or output, so that the pooler, its fuzz
  targets and its tests read a message and a statement alike (decision
  0158).
- `atomos-pooler` depends on `atomos-pgwire`, whose messages and classifier
  its engine is made of, and on `atomos-error`, which says its errors
  (§5d rule 39); of the libraries, on `thiserror` alone. The engine reads no socket and no clock -- bytes in,
  actions out -- so that the program that will run it (roadmap M5.139)
  holds the sockets, and the tests and the fuzz target drive it whole
  (decision 0158).
- `atomos-reactor` depends on `atomos-event-loop`, whose loop each of its
  threads runs (decision 0381), on `atomos-syscall` and
  `atomos-syscall-process`, whose sockets, their options, the threads'
  processors and the error number they fail with it calls, and on
  `atomos-cryptography`, whose TLS it speaks without blocking under the
  one policy; of the libraries, on `thiserror` alone. It holds the
  sockets, the buffers and the deadlines of the servers and proxies that
  serve on it, and knows no protocol: the pooler, the HTTP server and the
  edge are its services (roadmap M5.139, M4.204).
- `atomos-portal` depends on `atomos-dbus`, the session's bus it serves
  on and asks who a caller is, on `atomos-peer`, which reads the unit a
  caller's pidfd runs in, on `atomos-syscall` and `atomos-syscall-process`,
  whose descriptors, `openat2` and `renameat2` move a file to the trash and
  whose error number they fail with, on `atomos-error`, which says
  an error whole, on `atomos-palette`, whose libadwaita accent colours it
  tells apps the person's accent in, on `atomos-desktop-entry`, the one
  writer of a trashed file's record (decision 0342), and on
  `atomos-journal` and `atomos-version`, as every program of atomos does;
  of the libraries, on
  `hex`, which escapes a path, and `jiff`, the local time a trashed file's
  record says (decision 0227). It runs on the target, a user service of
  the person's in `session.slice`, and links no GLib: it reads dconf's
  databases and the compiled schemas itself. None of the atomos Desktop's
  GTK crates is its, and it starts no program.
- `atomos-document-store` depends on `atomos-dbus`, the session's bus it
  serves on and asks who a caller is, on `atomos-peer`, which reads the
  unit a caller's pidfd runs in, on `atomos-syscall` and
  `atomos-syscall-process`, whose descriptors, `openat2`, user namespace
  and `fsopen`/`fsmount` reach a document's file and mount an app's view
  and whose error number a FUSE reply carries, on `atomos-error`, which
  says an error whole, and on `atomos-journal` and `atomos-version`, as
  every program of atomos does; of the libraries, on `bitflags` for its
  permissions (decision 0334). It runs on the target, a service of the
  person's beside the portal front end, links no GLib and no libfuse, and
  holds no capability outside a user namespace of its own.
- `atomos-forecasts` depends on `atomos-https`, over which it asks MET
  Norway, on `atomos-forecasts-interface`, the interface it serves by the
  one definition the Weather reads (§5d rule 4), on `atomos-varlink`, over
  which it serves the forecasts, on
  `atomos-peer`, by which it names who connected (decision 0216) and by
  whose one rule of an account's name it takes the persons it keeps
  forecasts for, on
  `atomos-syscall`, whose descriptors systemd handed it it takes, and
  `atomos-syscall-process`, the error number they fail with, on
  `atomos-error`, which says an error whole, on `atomos-user-database`,
  which it finds the accounts it keeps forecasts for with (decision 0317),
  on `atomos-journal` and on `atomos-version`, whose line it says to
  `--version`; of the libraries, on `flate2` over Debian's zlib, which unpacks
  MET's answer (decision 0206), and on `jiff`, the one calendar (decision
  0107), whose days a forecast's moments are counted in. It runs where the
  atomos Desktop's Weather app does, the one process with the network for
  the weather; nothing depends on it, and the Weather reads its answers
  through its interface alone.
- `atomos-exchange-rates` depends on `atomos-https`, over which its
  fetcher asks the ECB, on `atomos-xml`, the one reader of the ECB's
  document, and `atomos-text-location`, whose place a refusal names, on
  `atomos-varlink`, over which its answerer answers the rates, on
  `atomos-namespace`, whose names its interface and socket are, on
  `atomos-syscall`, whose poll(2) an answerer waits on its connection
  in, and `atomos-syscall-process`, the error number it fails with and
  the replacement its document is kept by, on `atomos-error`, which says
  an error whole, on `atomos-journal` and on `atomos-version`, whose
  line it says to `--version`; of the libraries, on `jiff`, the days the
  ECB publishes on (decision 0369). It runs where the atomos Desktop's
  Calculator does, as two processes of one program: the fetcher, the one
  process with the network for the rates and no caller, and an answerer
  for each connection, without network; nothing depends on it, and the
  Calculator and the central search read the rates through its interface
  alone.
- `atomos-graphics` depends on `atomos-syscall` alone, which asks each
  descriptor a client hands over as a DMA-BUF what it is and how long,
  without waiting on any other process, before EGL imports it (decision
  0113, amended 2026-12-22): Mesa's software rasteriser reads a DMA-BUF as
  far as its planes say. Nothing else of atomos's is beneath it.
- `atomos-compositor` depends on `atomos-graphics`, which it draws through,
  `atomos-wayland`, whose protocol it serves, `atomos-event-loop`,
  `atomos-error`, `atomos-journal`, `atomos-syscall` and
  `atomos-syscall-process`; on `atomos-dbus`, which it speaks to logind
  and to the session's bus through; on `atomos-systemd-client`, by whose
  calls it asks the person's service manager which unit a caller runs in
  and to stop the graphical session at its end -- the person's manager
  until the person's units move to the system manager (D-20261223-0822,
  the block 12-appunits); on `atomos-peer`, by which it
  judges every caller of its privileged interfaces by the pidfd the bus
  hands over (decision 0219); on `atomos-motion`, whose duration and
  curves its overview and a capture's flash move by, as the apps do
  (decision 0257); on `atomos-palette`, whose colours it draws where
  no stylesheet reaches; on `atomos-hardware`, whose one reader of
  EDIDs it reads a connector's monitor with -- an Apache leaf, which the
  hardware test harness reads and scrubs a captured panel's with too
  (§11, §5d rule 28); on `atomos-monitor`, which decides every
  monitor's mode, scale and place and each set's configuration without a
  device (decision 0341); on `atomos-display-scale`, the one type of
  the scale it keeps in each output's state and draws at; and on
  `atomos-hardware`, whose one reader of the hardware's throttling says
  what holds the GPU it draws on and the processors back as a frame-rate
  drop begins (roadmap M7.83).
- `atomos-modules` reads the compositor's bounds on what its clients have
  it hold from `atomos-wayland`'s `quota` -- constants, no process -- so
  that the descriptor limit the desktop's unit gives the compositor is
  derived from them in one place, never written as a number of its own
  (roadmap M22.8); as with `atomos-wake`'s socket, the edge points from
  the build to what it builds.
- `atomos-motion` depends on nothing: the desktop's one motion, which the
  kit and the compositor both reach.
- `atomos-monitor` depends on `atomos-display-scale` and on
  `atomos-hardware`, whose one reader of EDIDs gives it a monitor's
  identity and preferred timing, alone of this
  project: the monitors' decisions without a device -- a monitor's EDID,
  its mode and scale, the set it makes, the machine's layouts and each
  person's preferences, read and written -- in the one place the
  compositor applies them from and the Settings' Displays page shows them
  from, so that the two never decide apart (decision 0341). GPL, as the
  Mutter it follows (§11).
- `atomos-display-scale` depends on nothing: the one type of a monitor's
  scale, in 120ths from 1 to 4, and the arithmetic it is drawn by -- its
  ceiling for a client without fractional scaling, a logical coordinate on
  the nearest pixel and a mode's logical size -- which `atomos-monitor`
  chooses and keeps, `atomos-wayland` tells clients and the compositor
  draws at, so that no part of the desktop holds a scale of another kind
  (decision 0341). An Apache leaf, so that the GPL monitors' crate and
  compositor and the Apache `atomos-wayland` all reach it (§11).
- `atomos-palette` depends on nothing: the desktop's colours --
  libadwaita's nine accents, one type by their words and their bytes, the
  overview's backdrop, the background where no window is -- in the one
  place the compositor draws them from, the portal tells apps the accent
  from, the kit draws a label colour by, an app's model and the shell's
  model keep one by its word (decision 0267), and a test that looks for
  one on the screen takes it from. An Apache leaf, so that the GPL
  compositor and the Apache crates that test it both reach it (§11), and
  the kit, an app's model and the desktop shell's model -- none of which may
  depend on another -- all reach the one palette.
- `atomos-encoding` depends on `atomos-gettext` alone, whose message type
  names its sentences: the one catalogue of encodings, which an app's
  model and its program -- the Camera's, Files' converting, the Sound
  Recorder's -- all reach, none of which may depend on another (decision
  0296, M22.213). Apache-2.0 and free of GTK and `GStreamer`, so that it is
  tested to every line; the kit shows its choices by `choice_row`, which
  takes an app's words and depends on nothing of it.
- `atomos-namespace` depends on nothing: the one namespace, which every
  crate that coins a name, serves an interface or owns a bus name reaches,
  PID 1's side and the build's alike (decision 0319).
- `atomos-openapi` depends on `atomos-error`, which says a malformed
  text's reason whole, on `atomos-ecmascript-pattern`, which reads a
  schema's patterns, and on `atomos-json`, the one JSON reader its text
  is read by: the one reader of an API's description, which
  `atomos-conformance`'s lint of the API Standard reads by, as the
  standard's diff and the APIs' builders will (Q-355).
- `atomos-ecmascript-pattern` depends on nothing of this project: the
  workspace's one matcher of ECMA-262's patterns, which JSON Schema asks a
  `pattern` to be read as, so that CycloneDX's schema and an API's
  description mean one thing by a pattern (decision 0119, Q-418).
- `atomos-erasure` depends on nothing, as its roadmap row asks (M23.9):
  the code its S3 keeps every blob in is a format kept for as long as the
  data exists, so nothing of another's decides a byte of it; the gateway
  that stripes a blob and the storage daemons that rebuild a shard both
  reach it.
- `atomos-feeds` depends on `atomos-https`, which it fetches the feeds
  over, on `atomos-cryptography`, whose SHA-256 numbers a zone's version, on
  `atomos-journal`, on `atomos-version` and on `atomos-dns`, which reads a
  zone's answer (decision 0271), and on `atomos-unbound-control`, over
  which its loader tells the resolver to read a zone again (decision
  0313); of the libraries, on `flate2`
  over Debian's zlib, which unpacks DB-IP's database, on `jiff`, the one
  calendar (decision 0107), whose months name DB-IP's versions and whose
  days a STIX object's time is counted in, and on `atomos-syscall`'s
  netlink, which the kernel's connection tracker is asked over (decision
  0092), each request framed and its answer read by `atomos-netlink`, the
  tracker's attributes walked by `netlink-packet-core`'s iterator (decision
  0312). It
  runs on the target, as the units of the `threats` module ask it
  (decisions 0089 and 0092). `atomos-config` and `atomos-modules` read its
  catalogue of feeds, its reader of a name, its writer of a zone and its
  names of the firewall's sets -- pure functions, no process and no file
  system -- so that what the build writes and what the program keeps are
  one format.
- `atomos-ingress-definition` depends on `atomos-programs`, whose one
  table says where the loader lies, and on nothing else of this project; of
  the libraries, on `thiserror` alone. It holds the XDP ingress program's
  one definition -- its sources and the layout of its maps and pins, the
  budgets, a network's attachment and its reader, Kea's leases, each
  network's statement and the units' names -- as data and pure readers,
  with no call to the kernel, so that what the build derives, what it
  compiles, what the machine loads and what the daemon asks are one
  description, and the build links none of the loader (decision 0086).
- `atomos-ingress` depends on `atomos-journal` and `atomos-version`, on
  `atomos-ingress-definition`, whose definition it loads and attaches by,
  on `atomos-syscall`, whose `bpf` calls load it -- a reader of the one
  object of its own, map relocations alone, no BPF library (decision 0086,
  roadmap M5.159) -- and on `atomos-netlink`, whose route netlink a
  network on a bond waits on for its cards. It runs on the target, as the units of the `ingress` module and Kea's
  start ask it, each for one job (decision 0086). `atomos-config`,
  `atomos-modules` and `atomos-engine` read none of it but the definition
  crate; `atomos-testd` reads the definition, and the loader too, which it
  loads an instance of its own with, and what the assessment says of a
  network not there.
- `atomos-node` depends on `atomos-https`, which it ships over with the
  machine's certificate, on `atomos-cryptography`, whose TLS holds that
  certificate and its key, on `atomos-journal`, whose reader of journald's
  files it reads the journal with, on `atomos-version`, on `atomos-vault`,
  whose reader of the project's vault reads the cluster's entry, and on
  `atomos-init`'s library, whose arithmetic of the layers' bounds (decision
  0152) the kubelet's reservation of a cluster member is worked out by. It
  runs on the target, as the unit of the `telemetry` module asks it
  (roadmap M7.5) and as k3s's units ask it on a member of a cluster
  (`cluster-authorities`, `cluster-join`, `cluster-pods`; decision 0148).
  `atomos-modules` reads its writer of the shipper's settings and the name
  of its credential -- pure functions and data -- so that what the build
  writes and what the shipper reads are one format. It depends on
  `atomos-metrics` and `atomos-varlink`, by which it reads the providers of
  the machine's metrics, and on `atomos-power`, whose reader of the power
  supplies doubles its interval on the battery.
- `atomos-metrics` depends on `atomos-varlink`, whose messages and client
  it speaks `io.systemd.Metrics` with; on `atomos-namespace`, from which
  `metric_name!` builds the interface of every family atomos names and by
  whose standard `io.systemd` systemd's interface is named (decision
  0319); and on `atomos-json`. Every program
  that is a provider -- `atomos-update` for the brake (`atomos-brake` writes
  the brake's families with it), `atomos-feeds` for the firewall's sets --
  and `atomos-node`, the one reader, depend on it; `atomos-modules` reads
  its path of a provider's socket, so that the socket the build writes and
  the one the shipper connects to are one name.
- `atomos-device-plugin` depends on `atomos-namespace`, whose domain its
  resource's name is qualified by, and on `atomos-syscall`, which reads a
  device number's major and minor (decision 0386). It is the core of the
  kubelet's device plugin for `/dev/kvm` on a cluster's nodes, to be a
  program of its own beside `atomos-node`, which has no listener (Q-497),
  as the OTLP receiver is (reconciliation R-63). Nothing depends on it yet: what
  renders a job's pod (roadmap M9.50) asks it the resource's name.
- `atomos-hotplug` depends on `atomos-init`, whose decision of which
  interface of a USB device gets its driver PID 1 makes too, so that one
  decision holds before and after the root is entered (decision 0310) --
  as `atomos-pools` and `atomos-update` take its readers; on
  `atomos-hardware-admission-interface`, whose reading and writing of the
  kernel's switches PID 1 makes too and whose Landlock domain it lays on
  itself; on `atomos-dbus`,
  over which its relay hears logind; on `atomos-varlink`, `atomos-namespace`
  and `atomos-json`, the interface and protocol the relay tells the service
  in, and `atomos-peer`, by whose credentials the service judges the
  relay's connection (roadmap M4.176); on `atomos-journal`, `atomos-error` and
  `atomos-version`; on `atomos-syscall` and `atomos-syscall-process`,
  whose netlink socket of the kernel's announcements and `poll(2)` it
  waits in (decision 0125); and on `atomos-crc`, whose FNV-1a a device's
  mark is named by (roadmap M0.296), a leaf on nothing. It runs on the
  target, nothing from the build side.
- `atomos-hardware-admission-interface` depends on `atomos-syscall` and
  `atomos-syscall-process`, through which it opens the bus's directories
  and lays the Landlock domain (decision 0125), and on `atomos-namespace`,
  which its relay's socket is named in (decision 0319): what PID 1, the
  USB admission service, its relay, the hardening module and the test
  daemon share of a device's admission, so that none links another's
  program (§5d rule 4). The decision is PID 1's and the service's rounds
  its own; `atomos-testd` lays the domain as the service lays it, to break
  it from inside.
- `atomos-wake` depends on `atomos-journal`, `atomos-error`,
  `atomos-version`, `atomos-peer`, by which it judges a caller (decision
  0216), and `atomos-syscall` and `atomos-syscall-process`, whose timers
  and `poll(2)` it holds a wake by
  (decision 0125), and on `atomos-wake-interface`, what it and the alarm
  service speak. It runs on the target as the one
  holder of `CAP_WAKE_ALARM`, started by its socket (decision 0138).
  `atomos-wake-interface` depends on nothing of this project: where the
  broker listens, the one unit it answers, and the protocol -- a pure
  reader and writer of a request and an answer, the format decision 0138
  states -- which the broker, the alarm service and `atomos-modules`, whose
  units the desktop writes where the broker listens, each link in place of
  the broker's library (§5d rule 4). Where
  its program is, the table of programs says, with the desktop's other
  internal programs (`atomos_programs::WAKE`): it reaches
  an image in the atomos Desktop's bundle.
- `atomos-tpm` depends on `atomos-cryptography`, whose module `tpm` --
  behind the feature of that name -- is the one binding of the TPM
  Software Stack (decision 0074 as amended 2026-12-23), and on
  `atomos-init`, whose `sealed_key` names the PCRs the moment binds. It
  does no cryptography itself and hands no type of the binding's on.
- `atomos-signer` depends on `atomos-cryptography` and `atomos-syscall`
  alone: the device signer's protocol, its admissions and a caller's
  client, linking no TPM, so that `atomos-modules` writes the admissions
  as the signer reads them and a caller asks it by the same records,
  neither depending on the signer's program (§5d rule 4).
  `atomos-device-signer` depends on it, on `atomos-tpm`, on `atomos-peer`,
  by which it judges a caller (decision 0216), on `atomos-init`, which
  says where PID 1 hands on the image's PCR policy, and on
  `atomos-journal`, `atomos-error`, `atomos-version`, `atomos-syscall` and
  `atomos-cryptography`. It runs on the target as the one unit given the
  TPM through a role (roadmap M4.69), in an image whose modules ask it.
- `atomos-access` depends on `atomos-error`, which says a failure whole
  as a refusal's reason, and on `atomos-journal`, whose one writer of
  journald's native protocol an access record is written by, and on
  nothing else of this project ([decision
  0297](docs/decisions/0297-one-protected-dialog-for-every-secret-and-approval.md)
  point 6): presence, the verdict and the record are pure, so that the
  authority, the keyring, the permission service, the Network Manager, the
  Bluetooth agent and the login daemon decide by one code, each on its own
  tables. A process's identity is the caller's type, atomos-peer's.
- `atomos-authority-model` depends on `atomos-access`, whose presence,
  verdict and record its decisions end in; on `atomos-accounts`, by which
  an action's owners and a rule's account are named by their uid
  (decision 0290); on `atomos-dbus`, whose values a subject and its
  details arrive in (decision 0150); on `atomos-error`, by which a
  refusal says every cause under it; and on `atomos-xml`, the one XML
  reader, by which the build reads the packages' actions' files. A
  package's rules file is read by its own reader of the declarative forms,
  which runs no JavaScript and refuses any other. It runs
  no program and opens no file: the build compiles the table with it, and
  `atomos-authority` (M4.125) answers by it.
- `atomos-permissions` depends on `atomos-peer` alone, whose reading of a
  unit's name as an app's or a terminal's it refuses a unit of the
  person's by, so that no second spelling of an app's unit exists. It is
  the permission model's one definition -- its resources and subjects, the
  table of grants and the access history with their readers and writers,
  and the decision (decision 0274) -- which the build writes the project's
  grants by, and the permission service and every mediator on the machine
  decide by: whoever reads a grant inherits nothing through it, and no
  mediator decides a second way.
- `atomos-peer` depends on `atomos-syscall`, whose `SO_PEERCRED`,
  `SO_PEERPIDFD` and `poll(2)` name the peer and tell that it is still
  there (decision 0216), on `atomos-syscall-process`, the error number
  they fail with, and on `atomos-user-database`, systemd's user database
  (decision 0317), by which it names the account a caller is.
  It reads the files that say who a process is -- its
  pidfd's information, logind's record of its person and its sessions, the
  processes of a control group, the process's own control group -- and
  decides nothing else: whoever names or judges a caller by it, the one
  way every service does, inherits no policy through it. A service that
  judges the user alone takes a `User` and opens nothing; one that judges
  the process takes a `Caller`, whose judgment closes the pidfd and leaves
  a `Judged` caller; each service's handler takes the one or the other.
  `atomos-testd` depends on it too, to place the machine's processes in
  the units that hold them by the same reader. `atomos-modules` reads its
  writer of an app's unit's name, `unit::app_unit` -- a pure function --
  so that the unit the image writes and the name every service reads back
  to the app are one description (decisions 0227 and 0239).
  `atomos-console-model` and `atomos-console` read its `unit::Unit`, a
  unit as its manager describes it, and its one judgement of whether the
  image installed that unit, `Unit::installed` (R22.35) -- pure, over
  what the manager said -- by which the Console and its host service hold
  each other's unit and the permission model remembers a grant to an app
  only for its installed unit (decision 0274).
- `atomos-ntp` depends on nothing of this project but
  `atomos-cryptography`, whose AEAD proves NTS's packets and whose
  randomness draws their nonces and the server's cookie keys (decision
  0153), and `atomos-secret`, the box a cookie's session keys are held in.
  It is ntp-proto's protocol core adopted -- packets, the key exchange's
  records, cookies, the sources' filter, selection and the clock's control
  -- with the server's half of atomos's own (decision 0207: a client's
  request and key exchange read, answered, the cookie key set), and pure:
  no process, no socket, no clock read, so that what it decides is tested
  and fuzzed alone. `atomos-time` depends on it, and `atomos-testd`, whose
  own NTS client asks a machine's server from a network as a device does
  (`time:nts_served`), apart from the synchroniser it judges.
- `atomos-time` depends on `atomos-ntp`, the protocol it keeps time by, on
  `atomos-cryptography`, whose TLS its key exchange is made over, on
  `atomos-publicsuffix`, whose reader of the Public Suffix List tells a
  server's operator, on `atomos-dns`, whose one codec asks a server's
  addresses with checking disabled (decision 0271), on `atomos-journal`
  and `atomos-error`, which say what it did and why it failed, on
  `atomos-syscall` and `atomos-syscall-process`, whose calls set and read
  the kernel's clock, read the hypervisor's, time a packet's arrival and
  take the socket systemd hands, on `atomos-peer`, which names the
  steerer's caller (decision 0216), on `atomos-secret`, the one reader of
  the credentials its server's certificate and key are handed in (decision
  0156), on `atomos-time-interface`, its interface's one definition, its
  one server and its one client (D-20261224-1329-4), on
  `jiff`, which writes a saved time as RFC 3339 says it, on
  `atomos-version` and on `atomos-yaml`, which reads the file the build
  writes for it (decision 0207). It runs on the target,
  as the units of the `time` module ask it, and depends on nothing above it -- not the
  keyring, not the vault, nothing from the build side: a clock is what
  every certificate and signature beneath them is judged by.
  `atomos-modules` reads its writer of that file and the places of the
  machine its units name -- the steerer's socket, the interface's, the
  lists it reads (`program::Context::of_the_machine`) -- pure functions and data,
  so that what the build writes and what the program reads are one format.
  `atomos-testd` links none of it, as a program's library is no other
  program's dependency (§5d rule 4): it reads the hypervisor's clock and
  sets and marks the prober's through `atomos-syscall`, and serves the
  world's clock to the world's time servers -- `atomos-time serve` itself
  -- over the time service's interface through `atomos-time-interface`'s
  server (decision 0132); the oracle of its own
  NTS client runs the server's function, a development dependency alone.
- `atomos-time-interface` depends on `atomos-varlink`, the protocol it is
  carried by (decision 0136), on `atomos-peer`, by which its server names
  every caller's user (decision 0216), on `atomos-syscall` for the flags
  its server's owner waits with and the eventfd that wakes a server on a
  thread of its own, on `atomos-syscall-process`, whose error number a
  wait fails with (decision 0200), on `atomos-error`, which says why a
  connection was ended, on `atomos-json`, in which Varlink carries a
  synchronisation, and on `atomos-namespace`, which builds the
  interface's name and its socket's (decision 0319). It is the time service's interface's one
  definition -- its types, their wire form and printed form, its one
  client and its one server -- which the synchronising process serves,
  `atomos-time wait`, `status` and `serve` ask, `atomos-update` asks
  whether the clock is set that it judges by (D-20261224-1329-4), the
  Settings' Date & Time page follows, and `atomos-testd` serves for the
  world's time servers (decision 0132) and asks for a claim of a source's
  part in the clock: two programs serve it and more ask it, so it is a
  crate of its own, and whoever serves or asks the interface inherits
  nothing of the time service through it.
- `atomos-release-index` depends on nothing of this project but
  `atomos-cryptography`, whose composite signs each note under a namespace
  of its own and whose SHA-512 names an index in its timestamp, and
  `atomos-ledger`, whose signed note, its one signing and its one trust are
  every note's of atomos (decision 0307). It knows no recipe and no
  build: whoever builds a line hands it each recipe's moment, key and
  digest, the release signer signs through its requests, and a reader
  holds what it fetched to the release key through it.
- `atomos-recipe` depends on nothing of this project but
  `atomos-cryptography`, whose SHA-256 pins a release and keys a recipe,
  `atomos-hardware`, whose one baseline every recipe is compiled for
  (decision 0301), `atomos-yaml`, which reads a recipe as the
  configuration is read, and `atomos-cargo`, the one reader of what
  `cargo tree` answers, a cargo recipe's effective features. It
  is a format of its own, read, planned and keyed, and knows nothing of
  builds: the engine runs a plan, and holds a fetched release to the
  recipe's source with the one verification of a release on its own
  OpenPGP reader (decision 0024). It holds no recipe of the line.
- `atomos-base-line` depends on nothing of this project but
  `atomos-recipe`, whose one reader reads its files, `atomos-hardware`,
  whose one baseline is its line's (decision 0301), and `atomos-graph`, by
  whose engine its recipes are ordered by their inputs (decision 0159). It
  is the line's definition, compiled in, and a crate of its own so that
  the code that carries a recipe's plan out links no recipe of it, and a
  recipe added or changed moves no other recipe's key (roadmap M24.4, as
  amended on 2026-12-25).
- `atomos-recipe-runner` depends on nothing of this project but
  `atomos-recipe`, whose plan it carries out and whose readers hold a
  build's records, `atomos-archive-read`, the one tar reader a release is
  unpacked by (decision 0135), `atomos-archive`, whose member kinds it
  reads, `atomos-archive-decoder`, the one bounded decoder a release is
  decompressed by (roadmap M4.80), `atomos-cryptography`, whose framed digest
  makes its epoch the key's `protocol` part, and `atomos-epoch`, a build
  dependency, which works that epoch out. It starts no process itself:
  the sandbox hands it its one door for a program. It links no recipe of
  the line, so that its epoch moves with the code that carries a plan out
  alone (roadmap M24.4, the coordinator's ruling of 2026-12-25).
- `atomos-settings` depends on nothing of this project but
  `atomos-cryptography`, whose digest names a profile,
  `atomos-network-plan`, the plan it writes for the Network Manager,
  `atomos-error`, which says the plan's refusal whole, and `atomos-yaml`,
  which reads it as the configuration is read. It is a
  file format, and both sides of the machine's life read it: whoever may
  read the settings may not inherit half the build through them.
- `atomos-network-plan` depends on nothing of this project but
  `atomos-graph`, the leaf its links' cycles and the order they are made in
  are found on (decision 0159). It is the network plan's one definition --
  its types, its reader and its writer -- which the settings' writer makes
  at build time and the Network Manager reads on the machine (decision
  0121): whoever reads a plan inherits nothing of the build through it. Its methods of a PPPoE session and the word that
  admits PAP (A-7, Q-547's answer) are read by the configuration and by
  the PPPoE client too, so that what the configuration admits is what the
  profile writer writes and the client agrees to.
- `atomos-ruleset` depends on nothing of this project, and of the
  libraries on `thiserror` alone. It reads the text the kernel loads and
  proves it against an intent its caller says (decision 0309): what
  generates a ruleset may not reach into what proves it, so the proof
  holds of the text, not of the generator's meaning. `atomos-modules`
  depends on it, the `firewall` module proving the ruleset its step
  writes.
- `atomos-user-database` depends on `atomos-varlink`, over which it asks
  the multiplexer, on `atomos-json`, which reads a record, and of the
  libraries on `thiserror` (decision 0317). It is the one way a program
  running on a machine finds who has an account: the System Monitor's
  model, the login daemon, the polkit agent and its model, the network
  manager, the forecast service and the test daemon depend on it, and
  none reads `/etc/passwd` or `/etc/group` to find one. What a line of
  those files says is `atomos-accounts`' (decision 0290), for the build,
  the modules, the configuration's check and the tests of a tree. Its
  test multiplexer is behind the feature `multiplexer`, which only the
  tests turn on.
- `atomos-network-manager` depends on `atomos-network-plan`, the plan it
  drives the kernel towards, on `atomos-journal` and `atomos-error`,
  through which it says what it does and tells systemd, and on
  `atomos-version`; on `atomos-netlink`, which frames the route netlink
  family's messages and reads the kernel's answers into its objects
  (decision 0312); of the libraries, on `netlink-packet-route` and
  `netlink-packet-core`, the route netlink family's messages its writes are
  built in, and on
  `atomos-syscall` and `atomos-syscall-process`, the socket they go over
  and its error number (decisions 0121, 0125), on `atomos-varlink`, over which it
  serves its model (decision 0136), on `atomos-peer`, by which it names
  who connected (decision 0216), and on `atomos-user-database`, which it
  finds its agents' service accounts with (decision 0317); and, for Wi-Fi, on `atomos-dbus`, the
  synchronous client it talks to `wpa_supplicant` with (decisions 0150,
  0243), on `atomos-cryptography`, whose HKDF derives a card's address on
  each network (decision 0137), and on `hex`, the SSID and the file name
  of a person's profile in hexadecimal (decision 0245); on `atomos-dns`,
  DNS's one reader of a host name's text, by which it reads a served
  client's host name (decision 0271); and on `atomos-confinement`, by which
  a link's engine confines itself, its list restricted by arguments to its
  slots, starting no helper (decision 0139 as amended 2026-12-24, roadmap
  M21.6). It runs on the target, the one writer of a machine's links, their
  addresses, routes and rules, and nothing from the build side reaches it.
- `atomos-location` depends on `atomos-varlink`, over which it serves
  `de.ts13.atomos.Location`, on `atomos-peer`, by which it judges a caller
  (decision 0216), on `atomos-syscall` and `atomos-syscall-process`, the
  socket and the loop's wait, on `atomos-https`, the one way a lookup
  leaves the machine, on `atomos-cryptography`, whose randomness draws the
  machine's offset, and on `atomos-journal`, `atomos-error` and
  `atomos-version`, as every program of atomos does
  (decision 0201). It runs on the target, a system service and no GTK
  program: none of the atomos Desktop's crates is its, and it is none of
  theirs. The portal and the desktop shell reach it over its socket alone, and are
  judged by their pidfds as they connect.
- `atomos-dns` depends on nothing of this project. It reads and writes
  DNS's wire format and does nothing else -- no socket, no clock, no
  cryptography: a transaction signature's MAC is computed by its caller
  over what the crate says is covered (decision 0271), and the length
  framing of DNS over TCP and TLS reads and writes a stream its caller
  opened -- so that every crate that speaks DNS reads with one reader and
  inherits nothing through it.
- `atomos-radius` depends on nothing of this project. It reads and writes
  RADIUS's packets and finds where each ends in a stream, and does nothing
  else -- no socket, no TLS, and no MD5: RADIUS/1.1 has none, and no
  packet of RADIUS's older versions is read (decision 0390) -- so that the
  server, and every program of atomos's that comes to speak RADIUS, reads
  with one reader.
- `atomos-radiusd` depends on `atomos-cryptography`, whose RADIUS/TLS
  server makes every connection -- TLS 1.3, `radius/1.1` agreed and the
  authenticator admitted in the handshake -- on `atomos-radius`, which
  reads and writes the packets, on `atomos-secret`, the one reader of the
  credentials its certificate and key come as, on `atomos-syscall`, whose
  descriptors systemd handed it it takes, and `atomos-syscall-process`, the
  error number they fail with, on `atomos-error`, which says an error
  whole, on `atomos-journal` and on `atomos-version`, whose line it says
  to `--version` (decision 0390). It is to run on the target, unprivileged
  and with no capability, by a unit roadmap M18.16's second part owes;
  until that unit is laid it is in no image. Nothing depends on it.
- `atomos-cbor` depends on nothing of this project. It reads and writes
  CBOR and does nothing else -- no input or output, no cryptography: a
  signature over what it writes is its caller's (decision 0322) -- so
  that the attestation's evidence, ACME's device attestation, WebAuthn and
  the passkey store read with one reader and inherit nothing through it.
- `atomos-status` depends on nothing of this project but
  `atomos-catalogue`, whose verdicts and categories a status is said in
  and whose runtime checks an item is judged by, `atomos-output`, the one
  envelope of every `--json` answer and how a size and a span of time are
  written, and `atomos-terminal-text`, through which every text from the
  machine is escaped and every line measured. It reads nothing (decision
  0302): the agent reads and judges, and the command, Settings and the
  attested report render, so that each says one model alike.
- `atomos-diff` depends on nothing of this project. It compares two
  sequences and writes their difference and does nothing else -- no input
  or output (decision 0387) -- so that a fold's merge, which aligns rows
  by it, and a golden file's failure, which is said in its unified format,
  take one algorithm, and the driver still builds while the product does
  not.
- `atomos-acme` depends on `atomos-cryptography`, which makes and checks
  every signature, digest, MAC and base64url of the protocol (decision
  0074); `atomos-cbor`, which reads device-attest-01's attestation object;
  `atomos-yaml`, whose `Location` a refusal of a JSON body names; and
  `atomos-error`, which says a refusal whole in a problem's detail. It does
  no input or output and holds no clock, no randomness and no key: the
  transport, the time, the store and the signer are its caller's -- the
  CA's (roadmap M18.7) and the device's renewing client's (M18.10) --
  so that both ends run the one protocol (decision 0385).
- `atomos-ecosystem` depends on nothing of this project but
  `atomos-cryptography`, whose one reader of base64 reads npm's hashes. It
  reads a project's lock and judges its entries, and does nothing else --
  no input or output: the fetch through the one cache and the form a tool
  reads offline are the engine's (`atomos_engine::ecosystem`) -- so that
  what admits a file into a project's build is one pure function, fuzzed
  (decision 0326 point 21).
- `atomos-netlink` depends on nothing of this project but
  `atomos-network-plan`, whose prefixes and families the route family's
  objects are said in; of the libraries, on `netlink-packet-core` and
  `netlink-packet-route`, netlink's messages and the route family's
  (decisions 0121, 0312). It frames requests and reads the kernel's answers
  and does nothing else -- no socket, no clock; the socket and its waiting
  are each caller's, over `atomos-syscall` (decision 0125) -- so that the
  Network Manager, `atomos-dyndns`, `atomos-feeds`, the test harness and
  every later reader of the kernel's network read netlink one way and
  inherit nothing through it.
- `atomos-budget` depends on nothing of this project. It keeps a
  document's budget, a request's generation and the one byte-bounded
  store, and does no input or output (decision 0254), so that every crate
  of the PDF engine and the display list the drawing kit shares draw on
  one budget and inherit nothing through it.
- `atomos-identity` depends on `atomos-brake` and `atomos-config` alone,
  for the one grammar of names, kept with the entries named by it, and of
  a mail address (docs/schema/rules.md), which a person's, a group's, a
  device's and a role's name are held to as the configuration's are. It
  decides every act on atomos Identity's directory and does no input or
  output (decision 0388), so that the Identity server, the management
  API's preview of an act and the publish of a configuration decide by
  one code, and a store -- the one in memory, PostgreSQL's -- only keeps
  what a decision made.
- `atomos-pdf-syntax` depends on nothing of this project but
  `atomos-budget`, which every decode and table reserves its bytes from
  before it allocates. It reads a PDF file's syntax from bytes it is
  handed and does no input or output and no cryptography (decision
  0254): an encrypted document is refused by name until the security
  handlers of `atomos-cryptography` exist (M22.189).
- `atomos-unbound-control` depends on `atomos-dns` alone, whose names a
  command carries (decision 0313). It speaks Unbound's control protocol
  over a local socket with the standard library's and does nothing else --
  no process, no configuration read, no address family but the local one
  -- so that the threat feeds' loader, and the programs that are to tell
  the resolver after it (the lease names, the Network Manager), do so with
  one client and inherit nothing through it.
  `atomos-modules` reads where the socket is (`SOCKET`) -- a constant, no
  process -- so that the resolver's configuration names the socket the
  client tells it over.
- `atomos-resample` depends on nothing of this project. It resizes a
  raster and does no input or output (decisions 0247, 0254), so that the
  decode helper and the rasteriser resize by one filter and neither links
  the other: the helper does not carry vello_cpu, and the rasteriser no
  decoder.
- `atomos-paint` depends on nothing of this project but `atomos-budget`,
  whose budget, generation and store every block draws on, and
  `atomos-resample`, which resizes its images. It draws a display list
  handed to it and does no input or output and reads no PDF (decision
  0254 §2): the PDF engine, the drawing kit and the image editor each
  make a list, and each draws it the same way.
- `atomos-pdf-lab` depends on `atomos-oci`, whose one fetch scheduler
  fetches every corpus file, on `atomos-archive-read`, which reads a file
  out of the ZIP or tar archive that holds it, on `atomos-archive`, for a
  tar member's kind and a ZIP entry's, on `atomos-archive-decoder`, which
  unpacks a tar archive packed with gzip, on `atomos-cryptography`, whose
  SHA-256 pins each file, and on `atomos-error`. It is never shipped: the
  PDF engine's tests and the workspace's tasks (`atomos-manual-build`)
  depend on it, and no engine it measures against is linked or called by
  it (decision 0254 section 8).
- `atomos-pdf-font` depends on nothing of this project but
  `atomos-budget`, which holds the font programs a document reads in its
  one store, and `atomos-pdf-syntax`, whose objects and streams its fonts
  are read from. It reads fonts from bytes it is handed and the faces of
  the machine's font directory, read-only, and does no other input or
  output (decision 0254), so that the interpreter, the text extraction
  and the appearance writer read glyphs one way and inherit nothing
  through it.
- `atomos-dhcp` depends on nothing of this project but `atomos-error`,
  which says a refused option with its causes, `atomos-dns`, which
  reads and writes option 119's names, `atomos-publicsuffix`, whose
  suffixes a lease refuses as search domains, and `atomos-cryptography`,
  whose seeded stream link-local's candidates and a foreign network's
  order of options are drawn from (rule 28 of §5d). It decides and does
  nothing -- no socket, no clock, no randomness of its own (decision 0137)
  --, so that the Network Manager's engines, `atomos-testd`'s DHCP server
  and the installer's probe speak one codec and whoever runs it inherits
  through it nothing it does not reach already; `atomos-testd` depends on
  it for the server a breaker or the prober stands for and the frames the
  prober floods with.
- `atomos-accounts` depends on nothing of this project ([decision
  0290](docs/decisions/0290-one-reader-of-the-account-databases.md)): it
  reads a line of passwd(5) or group(5) as text and opens no file, so
  that the build reading an image's tree, the modules writing it, the
  configuration's check against base-passwd and the tests of a tree read
  the same lines by one code. It says what a line says; who has an account
  on a running machine is asked of `atomos-user-database` (decision 0317),
  and no program on a machine depends on it.
- `atomos-desktop-entry` depends on nothing of this project ([decision
  0342](docs/decisions/0342-one-reader-of-desktop-entries.md)): it reads
  a key file, a desktop entry and an `Exec` line as text, opens no file
  and starts no program, so that the build reading an image's tree and
  auditing it, the manual's build, the test daemon on a machine, the
  desktop's harness and Files' model read the same files by one code, and
  the build's MIME cache, the desktop module's entry, the portal's and
  Files' trash records are written by one. It links no GLib: the desktop's
  harness, which does, holds it to GLib as an oracle test.
- `atomos-varlink` depends on `atomos-syscall`, the socket's messages with
  the descriptors beside them, on `atomos-syscall-process`, the error
  number they fail with (decision 0136), on `atomos-secret`, whose
  memory, wiped when it goes, holds a call that carries a secret and every
  message until it is sent, on `atomos-namespace`, whose typed name
  every interface a service serves is named by (decision 0319), and on
  `atomos-error`, whose `Sided` its connection's error says on whose side
  it lies by (§6). The Network Manager serves over it, and its
  engines, the firewall's writer and the agents that read the model call
  over it; the forecast service serves over it, and the Weather calls over
  it (decision 0206); the exchange rates' answerer serves over it (decision
  0369); it knows no interface but Varlink's own service
  interface, and names no caller: a service names who connected by
  `atomos-peer` (decision 0216).
- `atomos-power` depends on `atomos-journal`, through which it says what it
  does and tells systemd it is ready, on `atomos-error`, which says an
  error with its causes, on `atomos-syscall` and `atomos-syscall-process`,
  the kernel's announcements of its devices, the poll its loop waits in and
  the error number they fail with, on
  `atomos-varlink`, over which it serves `de.ts13.atomos.Power`, on
  `atomos-peer`, by which it names who connected (decision 0216), on
  `atomos-dbus`, whose connection reaches systemd's manager on its
  private socket, and on `atomos-systemd-client`, by whose call it asks
  that manager to power the machine off at an empty battery (roadmap
  M22.73),
  and on `atomos-version` (decision 0202). It runs on the target, the one
  writer of the knobs its profiles set, and nothing from the build side
  reaches it.
- `atomos-secret-service` depends on `atomos-cryptography`, which seals
  the store and holds the Secret Service API's transfer, on `atomos-dbus`,
  over which it serves the session bus and its own socket, on
  `atomos-peer`, which tells each caller by the unit the process of its
  pidfd runs in, on `atomos-error`, `atomos-journal`, `atomos-syscall` and
  `atomos-version` (decision 0242). It runs on the target in a person's session; it shares
  nothing with `atomos-keyring` and `atomos-vault`, the root keyring kept
  apart.
- `atomos-terminal-text` depends on nothing of this project: what of a
  text a terminal must never be handed, its one escaped form and the
  columns of every character are pure, a table generated from the Unicode
  Character Database's files the crate holds (archreview R26-9), so that
  every crate that shows another's text -- `atomos-output`, the planned
  core commands' quoting -- shares one classification and one width.
- `atomos-catalogue` depends on nothing of this project: the shape of an
  entry of the catalogue of findings and the one severity (decision 0154,
  roadmap M3.114), which `atomos-config` declares its entries in and
  `atomos-output` says every finding by, so that no diagnostic is said
  without its identifier. A crate that names an entry's kind or a severity
  -- `atomos-engine`, `atomos-scan`, `atomos-cli` -- depends on it itself,
  never through `atomos-config` (§5d rule 11). Its runtime entries, the
  checks a running machine judges itself by, and the one table of
  thresholds are in it too (roadmap M7.18), with each check's evaluator, so
  that the node agent, `atomos status`, the power service and the session
  -- none of which may reach the configuration -- judge a reading alike.
- `atomos-output` depends on nothing of this project but
  `atomos-syscall-process`, the terminal's size, `atomos-error`, a leaf
  of nothing, which says a command's timeline that could not be written
  whole (rule 39), `atomos-catalogue`, the entries it says findings by,
  and `atomos-terminal-text`, through which it escapes and measures every
  text it is handed; `atomos-tui` on the first too,
  the terminal's echo, on `atomos-syscall`, which reads a typed line a byte
  at a time, and on `atomos-secret`, a leaf on nothing of this project,
  whose `SecretBox` a typed secret is kept in, the one secret type of
  atomos's own (decision 0156). Every tool shows and asks through them,
  and they cannot reach into what they show.
- `atomos-publicsuffix` depends on nothing of this project. It is the
  Public Suffix List's one reader, for the DHCP client, which refuses a
  public suffix as a search domain, and the time service, whose operator
  is a server's registrable domain (decision 0207): a leaf, so that
  neither inherits the other through it.
- `atomos-template` depends on nothing of this project but `atomos-jinja`,
  and on nothing that can reach a process or a file. That is the split §15.7
  grants: **gathering** a value by running a command is the resolution phase's
  work (§14b), **rendering** a file template with it is this crate's, and a
  library that could do both would put the one dangerous half everywhere the
  safe half is wanted. The configuration itself is not rendered: its
  variables are substituted into the file as read, by `atomos-config`
  (§14b).
- `atomos-jinja` depends on nothing at all. It is a language: a template that
  could reach anything through it would reach it through every template.
- `atomos-yaml` depends of this project on `atomos-text-location` alone,
  the place its events and refusals name, and of the libraries on
  `serde` and `thiserror` alone. It is a language too, read on both sides of
  the workspace -- the build's configuration and the target's settings file
  -- so it carries nothing either side could not, and no process, file or
  clock (decision 0126).
- `atomos-json` depends of this project on `atomos-error`, by which
  `json!` says a value that is no JSON whole, and `atomos-text-location`,
  the place its refusals name, and of the libraries on
  `serde`, `itoa`, `memchr`, `zmij` and `thiserror`: serde_json 1.0.157
  adopted (roadmap M3.104), what the original linked and no more.
  It is the one reader and writer of JSON on every side of the workspace
  -- a Varlink message, a registry's answer, a bill of materials, the
  release document's canonical model -- so it carries no process, file
  or clock (decision 0007 as amended 2026-12-27).
- `atomos-jsonpath` depends of this project on `atomos-matching`, for
  atomos's one Unicode version (`UNICODE_VERSION`), which its General
  Category table is generated for and asserts as it is built, and on
  `atomos-json`, whose value it queries, and of the libraries on
  `thiserror` alone.
  A language as well, read on both sides: the configuration refuses at its
  line a query the prober could not ask, and the prober asks it of a page's
  answer, by one reader (decision 0288).
- `atomos-grafana` depends of this project on `atomos-cryptography`, whose
  framed SHA-256 a uid is taken from, `atomos-error`, whose text of every
  cause a file that is no JSON is refused with, and `atomos-jsonpath`, whose
  Normalized Path names a node of a person's dashboard the check refuses, and
  of the libraries on `hex`, `serde`, `serde_json` and `thiserror`. It does no input or
  output: the configuration hands it a workload's declaration and a file's
  bytes, and writes what it answers (roadmap M5.167).
- `atomos-xml` depends on `atomos-text-location` alone of this project, for
  the one place type of every text format, `Location`, and the lines a
  place is counted over. It is a language as YAML is, read by `atomos-escl`,
  `atomos-openraster`, `atomos-wayland-scanner` and `atomos-exchange-rates`, so it carries no
  process, file or socket either (decision 0248).
- `atomos-code-coverage` depends of this project on `atomos-xml`, whose
  escaping Cobertura's XML is written with, `atomos-error`, by which a
  refusal of V8's JSON is said whole, and `atomos-json`, V8's coverage
  being JSON, and of the libraries on `serde` and `thiserror`. It
  holds no process, file or clock: a format and its model, read wherever a
  person's coverage is read (decision 0277 §9).
- `atomos-https` depends on `atomos-cryptography`, whose TLS client it asks
  over, whose uninterrupted socket its TCP step connects with and whose
  base64 a proxy's credentials are sent in, on `atomos-secret`, whose box
  holds those credentials, on `atomos-http`, by which it reads a proxy's
  answer and rewrites a request's line for a forward proxy, on `ureq`, on
  `ureq-proto`, `ureq`'s own reader of a response's head, by which its
  transport over a link that never closes -- IPP over USB's interface --
  knows where each response ends (decision 0305), on `thiserror`
  for a proxy's address that does not read, on `atomos-syscall`, whose
  socket options watch a device's connection for its network gone
  (`SO_KEEPALIVE`, `TCP_USER_TIMEOUT`), and on `jiff`, the one calendar
  (decision 0107), whose days an HTTP date is counted in, and on nothing
  else. Both sides ask over it --
  `atomos-oci` and `atomos-scan` on the build machine, `atomos-dyndns`,
  `atomos-node`, `atomos-forecasts`, `atomos-exchange-rates` and
  `atomos-kubernetes` on the machine built -- so it carries nothing either
  side could not.
- `atomos-etcd` depends on `atomos-https`, whose one client it asks its
  own member of etcd on the loopback with, under the register's policy
  for it (`QUORUM`), showing k3s's client certificate and taking the
  member by the cluster's authority alone, on `atomos-cryptography`,
  whose base64 its keys and values are in and whose reader takes the
  certificate, on `atomos-secret`, whose box holds the client's key, on
  `atomos-error`, and of the libraries on `serde_json` and `thiserror`
  alone. What it decides -- the quorum's count, the turn's steps -- is a
  state machine over a trait of etcd's questions, so that a model of three
  voters and two publishers runs it without a member (decision 0148,
  amended 2026-12-26). The updater, on the target, and the test daemon,
  in a test's guest, ask through it: one reader of etcd, which neither
  program's library holds (§5d rule 4).
- `atomos-http` depends on nothing of this project; of the libraries, on
  `thiserror` alone. It reads and writes HTTP/1.1's messages and does no
  input or output -- but for `receive`, which takes a head off any reader a
  byte at a time -- so that the HTTPS client's proxy, the test daemon's
  checker, page and provider and the harness's servers read a head alike,
  strictly, as no two readers of one request may differ (decision 0336);
  its client's, server's and intermediary's state machines, adopted from
  ureq-proto, frame every content by one table (decision 0395). Its tests
  hold it to `httparse`, the reader hyper and `ureq` read by, which no
  crate links.
- `atomos-cryptography` depends on nothing of this project but
  `atomos-error`, a leaf whose one form it says OpenSSL's errors in (§5d
  rule 39), and `atomos-openssl`, OpenSSL's binding, which depends on
  nothing of this project and which no other crate may depend on (decision
  0261). Every crate but
  `atomos-init` may reach it -- PID 1 stays free of OpenSSL -- and it
  reaches into none: the policy cannot inherit what it governs. The TLS
  checker's handshake (Q-249), which offers what the policy refuses, is its
  `tls::audit`, behind its feature `audit`, which `atomos-testd` alone
  enables (§4).
- `atomos-pppoe` depends on nothing of this project. It is the protocol
  both ends of a provider's line speak, written once: the product's client
  and the test's provider are each built on it, so that neither drifts
  from the other (decision 0145). Its negotiation automaton serves both
  roles; the concentrator's end of LCP and IPCP -- what it asks for, hands
  out and refuses -- is its options (`negotiation::concentrator`), and the
  client's are the client's own.
- `atomos-network-pppoe` depends on `atomos-pppoe`, on
  `atomos-network-plan`'s methods a session admits, and on
  `atomos-cryptography`'s secret box and CHAP's MD5. It is a pure
  automaton -- events in, actions out, no socket, no clock, randomness
  handed to each step -- that the Network Manager's engine drives over
  the descriptors the reconciler hands it.
- `atomos-provider-simulator` depends on `atomos-pppoe`, on
  `atomos-cryptography`'s randomness and MD5, and on `atomos-qemu`'s
  description of a machine, by which it says what a card is plugged into
  to reach it. It is the world outside an image, simulated (§7): a test
  stands it in front of a network the image dials, and nothing it does
  reaches into what it tests; no crate of the product depends on it.
- `atomos-qemu` depends, of this project, on `atomos-syscall` (and the
  error number of `atomos-syscall-process`) for the kernel's word on a
  running QEMU: its start with exactly the descriptors it is handed and a
  pidfd of it, its end, and its serial line's log as QEMU writes it
  (`serial`, roadmap M0.186); and on `atomos-namespace`, which names its
  ports and the firmware's files (decision 0319). It is the machine
  a test starts an image on -- QEMU and its firmware, at the paths Debian
  installs them, the machine described once (`machine`: its processors,
  memory, disks -- each in the logical block it answers in, in bytes, as
  QEMU's `logical_block_size` takes it, no type of the image crate's --
  cards, slots and identity) and told to QEMU by one
  function, the variables that firmware starts with, a project's db
  certificate enrolled in them (roadmap M0.47), and QMP, which a machine's
  buttons and cables are worked over -- and two sides ask it to start
  one: `atomos test` (§15.9) and the harness. Neither writes a word of QEMU's command
  line of its own, and nothing else in the project does: a switch or a
  provider a card is plugged into hands what the card is plugged into, as
  the description says it, and the description tells QEMU. It holds by
  construction (roadmap M0.265): QEMU is started by `Machine::started`
  alone, which names its program -- a name no other module has -- and tells
  it what `Machine::arguments` says, an `atomos_qemu::machine::CommandLine`
  no other module makes; both sides ask it for their machines and start
  none themselves. Each still reads the command line, for its goldens and
  what it prints, so a test that wrote QEMU's path out itself could start
  one with it: no row refuses that literal (roadmap M0.265). The golden command lines of
  `atomos-cli` and `atomos-testkit` (`tests/golden/machine/`) hold what it
  says. The CI's Debian cloud host, which is no atomos machine, is started
  by a script until roadmap M3.67 starts it through `atomos run`.
  The product holds it, and the harness uses it (§5d rule 3).
- `atomos-hardware` depends on nothing of this project but `atomos-error`,
  the leaf every crate may reach, by which a file of the hardware's
  throttling that does not read is said whole (§5d rule 39), and is handed the
  one cryptography library's SHA-256 by the program that reads a machine's
  parts (decision 0308) rather than reach it. The build derives
  requirements into it (`atomos-config`, `atomos-engine`), the command line
  and the updater on the target judge a machine with it (`atomos-cli`,
  `atomos-update`), the installer and the pools tell by it what carries a
  disk (`atomos-cli`, `atomos-pools`), the test daemon reads a machine with
  it to hold the updater's record to what the machine shows
  (`atomos-testd`), the recipes compile for its baseline (`atomos-recipe`,
  `atomos-base-line`),
  the `updates` module of `atomos-modules` names where the
  updater's units record the hardware, which the writer holds a version to,
  the compositor and the hardware test harness read a display's EDID by
  its one reader (`edid`), and the updater carries none of the
  configuration's dependencies for it (§5d rule 28).
- `atomos-kiosk-options` depends on nothing of this project. A kiosk's
  administrator's chord and the time its screen stays lit are written in
  the configuration and read again by the compositor they are handed to:
  one grammar and one bound in a leaf both reach, or two readers drift
  apart and what the configuration accepted is what the kiosk's compositor
  refuses at its start.
- `atomos-removal` depends on `atomos-syscall-process` alone of this
  project, whose one move takes the directory out of its name (§5d rule
  52), and which the CI's driver links as well (decision 0200). The command
  line takes a kept version and a test's run away whole by it, and `cargo
  xtask` the oracles' tree: one rule of taking a directory away (§5d rule
  41) that no crate both may reach held (§5d rule 28).
- `atomos-error`, `atomos-mounts` and `atomos-test-world` depend on nothing
  of this project but `atomos-crc`, which the test daemon's records are
  checked by (`atomos-test-world`'s alone), and `atomos-journal` on
  `atomos-error` and on `atomos-syscall` alone, whose socket call sends
  systemd's notification with the descriptors a service keeps in its store
  and whose taking of inherited descriptors reads them back by name. Both
  sides
  need them and no crate both may reach holds what they hold (§5d rule 28):
  every program, `atomos` and `cargo xtask` among them, says an error as
  one line through `atomos-error` -- its last word, a journal line, a
  build's refusal, a test's failure (rule 39) -- and so every crate that
  makes an error text may reach it, and the CI's driver reaches it without
  the product (decision 0200); the programs inside an image say their
  journal lines with `atomos-journal`'s priorities -- and a failure to
  accept a connection, waited out, as it decides it, which the harness's
  server waits out the same way; `atomos-mounts` is the one reader of the
  mount table that `atomos installer write`, `atomos install`, the build
  sandbox, the test daemon and the hardware harness's rollback read.
- `atomos-backup-moment` depends on nothing of this project. Both sides
  read a moment of the backup's (§5d rule 28): the configuration names a
  restore order's moments and reads a backup's list by it, and Files, in
  the image, reads the moment of the snapshot an earlier version of a file
  lies in (M22.23); a second reader of the grammar would let the two
  disagree about which snapshots are the backup's.
- `atomos-name-order` depends on nothing of this project. Every list of
  files of the atomos Desktop orders names by it: Files's views and the
  Image Viewer's pictures of a folder, which a person walks in the order
  Files shows them. Both models may reach only leaves (the desktop's
  rulebook, R3.1), and a second copy of the order would let the two
  disagree about which picture comes next.
- `atomos-kernel-modules` depends on `atomos-elf` alone, which finds a
  module's `.modinfo` among its sections. Both sides read the kernel's
  modules (§5d rule 28): PID 1 loads the drivers of the disks and its own
  declarations from the initramfs's `modules.dep`, `modules.softdep` and
  `modules.alias`, in the order modprobe would; the
  build reads the same files of the image's kernel to choose the
  initramfs's modules from their roots and to order the measurement
  image's drivers; `atomos-modules` reads a module's `.modinfo` and the
  modules built in; the composition draws a module's dependencies, soft
  and weak dependencies and the firmware it may ask for as edges by it
  (roadmap M15.71); and `atomos-config`'s module blocklist compares a
  module's name as kmod does, by its `Name`, which `atomos-modules`
  checks the image's modules and the kernel's built-in ones against
  (roadmap M4.144). One reader, so that the initramfs and the image
  cannot read one tree two ways. `atomos-engine` reaches `atomos-init`
  for the modules PID 1 declares it loads -- the initramfs's roots -- as
  `atomos-image` reaches it for the ESP: the lower crate holds what both
  sides need.
- `atomos-elf` depends on nothing of this project: the one reader of ELF
  files (roadmap M15.62), a leaf so that every crate that reads a binary
  reads it by one code, below every edge (the owner's "one way", Q-339,
  roadmap M15.133). The build reads every program and library of a tree
  by it -- what each asks of the loader, the loader's search for each
  library, its dlopen notes, its symbols, how it was hardened and whether
  init keeps LLVM's counters --; `atomos-kernel-modules` finds a module's
  `.modinfo` by it, which `atomos-image` could not hold, since the image's
  crate reaches PID 1's and PID 1 the modules'; the CI's driver asks it
  whether a program its preflight needs static names a loader, which
  takes no crate of the product into the driver (decision 0059); and the
  harness reads by it what a program is linked against, beside the one
  writer of a test's ELF files it holds (`atomos_testkit::elf`). No
  `readelf` is asked (§3): a question about a binary is a function there.
- `atomos-cache` depends on nothing of this project but
  `atomos-cryptography`, whose SHA-256 a root knows the record it is
  anchored at by (decision 0091), and `atomos-syscall` and
  `atomos-syscall-process`, whose `Locked` every lock of the store is
  taken with (§5d rule 42), and `atomos-crc`, whose FNV-1a of 128 bits a
  root's file is named by (roadmap M0.296). It is a store and its collector, and knows
  nothing of what an entry holds. `atomos-oci`'s fetch scheduler reaches it
  for one thing: the lock a file arriving in a place of the cache is written
  under (`atomos_cache::arriving`), which the collection takes part in, so
  that the rule of who may take a file's names away is written once.
- `atomos-scan` depends on `atomos-cache`, the store it keeps the feeds in,
  as long as the scan's root reaches them, on `atomos-https`, the one client it
  fetches them over, on `atomos-config`, whose catalogue names the warnings
  it says, on `atomos-debian`, whose order of Debian's versions -- dpkg's
  own, held to `dpkg --compare-versions` -- it takes rather than a second
  copy (decision 0273), on `atomos-engine`, whose moment as a record writes
  it and whose name for the scan's entries in the store it takes, on
  `atomos-cryptography`, whose SHA-256
  pins each feed (decision 0074), on `atomos-error`, whose one form it
  says a feed's errors in (§5d rule 39), on `atomos-archive-read`, whose
  ZIP reader reads OSV's archive, on `atomos-output`, whose one envelope of
  every `--json` answer its report is written in, on
  `atomos-security-documents`, whose readers read the image's bill and
  OSV's records, on `atomos-intake`, the one upstream watch's intake
  rule, which weighs a release by the vulnerabilities it fixes as the
  scan rates them -- its `urgent` the rule's one predicate of a severe
  fix (roadmap M24.9), and on `atomos-journal`, whose priorities and their
  one pairing with OCSF's severity a finding's rating is said in, as a
  security event shipped to a SIEM is (decision 0356); its build script on
  `atomos-epoch`, which works out the epoch of the form it keeps NVD's
  assessments in (§13). It is the build side's: a scan runs where
  images are built, never on a device (round 16), and nothing on the target
  reaches it. `atomos-cli` runs it as `atomos scan`.
- `atomos-security-documents` depends on nothing of this project but
  `atomos-cryptography`, whose SHA-256 a document is held to, and
  `atomos-error`, whose one form its errors are said in. It is formats and
  the evidence model, pure -- no input or output -- so that every reader of
  a security document, the scan, the engine that writes atomos's own
  namespace of a bill and the advisory step to come, reads each format the
  one way (decision 0281).
- `atomos-protobuf` depends on nothing of this project. It reads and
  writes protocol buffers' wire format and does nothing else -- no
  schema, no code generator, no input or output: what a message is, field
  by field, is its caller's, written against its `.proto` -- so that OTLP's
  requests and answers (atomos-node) and KMS v2's messages (`atomos-kms`)
  read with one reader (decision 0384).
- `atomos-kms` depends on nothing of this project but `atomos-protobuf`,
  whose wire its messages are read and written in, `atomos-cryptography`,
  whose seal under a long-lived key and whose key derivation it takes
  (decision 0074), and `atomos-secret`, whose box holds the key encryption key and
  every seed. It does no input or output: the gRPC server that carries its
  calls and the service on the vault's key are its callers (decision
  0384).
- `atomos-font` depends on nothing of this project but `atomos-error`,
  whose one way of saying an error with every cause under it its reader's
  refusal is said by (§5d rule 39); of the libraries, on `skrifa`, the one
  reader of TrueType and OpenType decision 0254 names for every font
  atomos reads. It is the documents' faces, compiled in, and what a
  text set in a font measures, pure -- no input or output -- so that the
  diagram engine and the page that embeds its figures measure and embed
  the same bytes (decision 0314 section 5).
- `atomos-diagram` depends on nothing of this project but `atomos-font`,
  whose faces it measures every text in, `atomos-matching`, whose one
  table of Unicode's default-ignorable code points it refuses a text that
  holds one by (a browser draws them as nothing), and `atomos-xml`, whose
  one escaping its SVG is written with. It lays out, checks and writes
  figures, pure -- no input or output, no program run -- so that the
  release document, the Management Plane and the manual draw every
  diagram the one way (decision 0314 section 7). The layouts on the one
  dependency model's engine, `atomos-graph`, come with their parts of
  roadmap M14.52.
- `atomos-syscall` depends on nothing of this project but
  `atomos-syscall-process`, and any crate may depend on either, PID 1 among
  them: every system call atomos makes beyond the standard library's goes
  through their safe functions, and their `raw` modules hold the
  exception's `unsafe` (§3, [decision
  0125](docs/decisions/0125-atomos-syscall.md)). `atomos-syscall-process`,
  a process's own calls -- its error number, its signals, its children and
  groups, its terminal -- depends on nothing of this project, so that the
  CI's driver builds while `atomos-syscall` does not (decision 0200); a
  crate that names one of its items depends on it and names it there (§5d
  rule 11).
- `atomos-archive` depends on `atomos-crc` alone of this project, the one
  CRC-32 ([decision 0234](docs/decisions/0234-one-crc-32.md)), which every ZIP
  entry is written with. It is tar and ZIP written, and what a reader and a writer of either share -- a member's
  kind, an entry's method and time, the record an entry is copied by, the
  formats' layouts ([decision 0135](docs/decisions/0135-tar-and-zip-are-atomos-s-own.md)).
  The package writer (`atomos-modules`), the Archive Manager's engine, the
  image editor's project file (`atomos-openraster`), the hardware
  harness's captures, the harness's published feeds (`atomos-testkit`) and
  every test that makes an archive write by it; and every reader depends
  on it for what both sides share -- `atomos-archive-read` itself, the
  package reader (`atomos-engine`), the layer reader (`atomos-oci`), the
  manual's build (`atomos-manual-build`) and the Archive Manager's reader
  (`atomos-archive-reader`), for a member's kind and an entry's method.
- `atomos-archive-read` depends on `atomos-archive`, for what both share,
  on `atomos-archive-decoder`, which inflates a ZIP entry's deflate, and on
  `atomos-crc`, which checks every ZIP and RAR entry. It is tar and ZIP
  read (decision 0135 as amended 2026-12-24), and RAR, read alone and
  adopted from rar-reader ([decision
  0339](docs/decisions/0339-the-rar-reader-adopted-from-rar-reader.md)):
  one crate for the formats atomos reads itself, so that RAR is held to the
  one `Limits` and shares ZIP's CRC-32 and code page, and the 7z reader
  that follows shares its PPMd model; a BLAKE2sp digest RAR 5 stores is
  handed on, not computed, since the crate reaches no cryptography. The
  layer reader (`atomos-oci`), the package reader (`atomos-engine`), the
  scan's OSV archive (`atomos-scan`) and the Archive Manager's reader
  reach the one reader of each under one set of bounds, and a name it
  hands over becomes a path only in the crate that writes it -- the refusal
  of `..` and of a link that leads out stays there. It is a crate of its
  own so that one that writes archives and must parse none, the Archive
  Manager's engine, depends on the writers alone and cannot name a reader
  (REQ-SEC-25): its row of the direction table does not name this crate.
- `atomos-debian` depends on nothing of this project, and of the libraries
  on `thiserror` alone. It is Debian's own formats, read once ([decision
  0273](docs/decisions/0273-debian-s-formats-read-once.md)): a control
  file's paragraphs (Debian Policy 5.1), the archive's `Packages` and
  release files, relationships (7.1), the order of versions (5.6.12),
  dpkg's status and a package's members (deb(5)). The build
  (`atomos-engine`), the modules, the configuration's rule for a package's
  name, the scan and the CI's preflight read each with the one reader of
  it; it does no input or output, so that a reader is held by its tests and
  its fuzz target alone. What it reads of the archive was verified first:
  the signature is the engine's to check (decision 0024).
- `atomos-archive-decoder` depends on nothing of this project. It holds
  every decoder of a compressed stream atomos reads, each held to a bound
  of what the stream expands to and of the memory it takes (roadmap
  M4.80): the OCI layer reader, the package, index, crate and toolchain
  readers, the journal's reader, the kernel modules' reader, the feeds,
  the forecasts and the scan's kept feeds, the image's squashfs, the ZIP
  reader's deflate, the Archive Manager's reader, the manual's build and
  the harness decode through it, and refuse the byte past their bound by
  its one rule. A reader names its stream's format by a type, not a value,
  so that a program links the libraries of the formats it reads and no
  other. It is a crate beside the encoders' and separate from it, so that
  the Archive Manager's model, which depends on those, can name no decoder
  (decision 0114 as amended 2026-12-20); bzip2, which only the Archive
  Manager reads, is its feature, so that no other program builds with
  libbz2's headers. `atomos-archive` depends on it for ZIP's deflate.
- `atomos-archive-encoder` depends on nothing of this project. It holds
  the compressions' encoders as a type of its own, and no decoder: the
  Archive Manager's model, which writes compressed archives and decodes
  none (decision 0114 as amended 2026-12-20), depends on it and on no
  compression's crate, so that a compression's decoder is a name it
  cannot reach.
- `atomos-confinement` depends on `atomos-syscall` and
  `atomos-syscall-process`, the kernel's interface it starts a helper and
  lays each layer through, and on `atomos-journal` and `atomos-error`,
  leaves, to say a layer it could not lay; it has no `unsafe` of its own.
  `atomos-testd` depends on it for the Landlock ABI a helper needs, which the
  claim that the kernel speaks it holds the kernel to, and starts no helper.
  A program of the atomos Desktop that starts a helper
  depends on it, and so does the helper, which confines itself by it --
  the archive reader first (roadmap M12.26), every app's confinement after
  it (M22.3) --, and so does the Network Manager, whose link's engine
  confines itself by it (M21.6) -- and it reaches into none: the mechanism
  cannot inherit what it confines ([decision
  0139](docs/decisions/0139-the-desktop-s-helpers-confine-themselves.md)).
- `atomos-colour` depends on nothing of this project. It is the one
  reader of ICC profiles and the transforms made of them, by `moxcms`
  (ci/formats.tsv): the decode helper manages a picture's colours with it
  and the display list converts an ICC-based colour with it, so that the
  PDF engine links no helper and neither reads a profile its own way. No
  type of the engine is in its interface. It lays no confinement: a
  profile's bytes are untrusted, and each caller reads them inside its
  own -- the decode helper's (decision 0247), the PDF helper's (decision
  0254).
- `atomos-graph` depends on nothing of this project. It decides and does
  nothing -- no process, no file, no clock -- and holds no vocabulary of
  any one side's nodes: the registry orders the modules with it,
  `atomos-epoch` closes what each kind of kept result's code reaches and
  the crates beneath it with it, the engine orders a build's steps by its
  list scheduling, the configuration its accounts and the network plan its
  links, and the build, the command line and the risk analysis
  read their graphs by it alike, so that one graph gives one answer
  wherever it is read ([decision
  0159](docs/decisions/0159-the-dependency-model-s-engine.md)).
- `atomos-migrate` depends on `atomos-modulekit`, whose declared
  migrations, generations and limits a plan is made of (roadmap M16.1), on
  `atomos-graph`, whose structure function derives a group's budget and
  whose list lays a plan in time (decision 0159, roadmap M3.109), and on
  `atomos-machine-ledger`, whose hops measure a unit's isolated window. It
  does no input or output and reads no clock: what it knows of time and
  chance it is handed, so that a simulation can run it whole (roadmap
  M16.12) and every host of it decides alike.
- `atomos-migrate-simulator` depends on `atomos-migrate`, whose contract it
  drives, on `atomos-modulekit`, whose declarations its plans carry, and on
  `atomos-graph`, whose structure function derives each group's budget, so
  that the simulation judges budgets by the one answer to "may these go
  down together" (dependency-model §3.2), and on `hex`, the one way atomos
  writes hexadecimal (decision 0053), for the tape in a run's first line.
  It is test code: its scheduler, fleet and adversary are its own, without
  a dependency (roadmap M16.12), and no program depends on it.
- `atomos-composition` depends on `atomos-graph`, whose graph it keeps,
  on `atomos-cryptography`, for the record's and the catalogue's digests,
  on `atomos-kernel-modules`, whose module tree it draws a module's
  edges from, on `atomos-objects`, the owned objects and the words its
  declarations are keyed in, and, as a build dependency only, on
  `atomos-epoch`, which works out each kind's realiser's epoch from the code
  its module reaches (§5d rule 8), and on nothing else of this project. It
  is the vocabulary of
  what an image is made of -- artefacts, roots of intent, components,
  interfaces, owned objects and files, why each edge is drawn, and the
  record they are kept in -- and of what a module declares ([decision
  0275](docs/decisions/0275-resources-every-change-a-typed-declaration.md))
  and the interface its realisers meet, each read through one view and held
  to its resource's footprint (roadmap M3.137), and the content keys of
  what they realise (roadmap M15.78), and reads no file, resolves
  no package and runs no program: the derivers that draw its edges, the
  checks of every artefact, the bill of materials, the module kit a module
  declares through and the base modules' constructors depend on it, never
  it on them ([decision
  0264](docs/decisions/0264-one-composition-model-for-everything-an-image-ships.md)).
- `atomos-objects` depends on nothing of this project. It holds decision
  0275's owned objects and the words they are spelled in, pure, so that
  the build, which keys a resource's claims in them, and a program on the
  target, the test daemon, which says a booted machine's sockets and bus
  names in them, speak of one object one way -- and the target links
  nothing from the build side to do so (roadmap M3.170).
- `atomos-reflect` depends on `atomos-mdns` and `atomos-dns`, for the
  messages of multicast DNS it filters record by record, read and written
  by the one codec (decision 0271); on `atomos-event-loop`, for its one
  loop (decision 0149); and on `atomos-syscall`, for a socket bound to its
  card (decision 0284). `atomos-modules` reads its table's type and writer,
  so that what the build writes and what the reflector reads are one
  format.
- `atomos-programs` depends on nothing of this project but
  `atomos-namespace`, a leaf on nothing, which an app's identifier in its
  table is built from (decision 0319), so that every
  program may link it -- the atomos Desktop's GPL crates too (§11). Its
  table is derived from the workspace's manifests by its own test, through
  `atomos-cargo`'s reader of them, a test's dependency only: no program
  links the reader (decision 0252's amendment). The command line, the
  engine, the module kit (a module names the programs it runs), the
  modules, the release's gatherer and the programs that start
  one another read a program's name, place and data from it, and from
  nowhere else ([decision
  0264](docs/decisions/0264-one-composition-model-for-everything-an-image-ships.md),
  point 2: below a root nothing is listed by hand).
- `atomos-mdns` depends on `atomos-cryptography`, for a query's random
  identifier, and on `atomos-syscall`, for the cards a query goes out of
  and each named to its socket (`IP_MULTICAST_IF`, `IPV6_MULTICAST_IF`)
  and the wait on both its sockets at once, and on
  `atomos-syscall-process`, the error number those calls fail with, and on
  `atomos-dns`, which reads and writes its messages (decision 0271); the
  scan service browses by it, and `atomos-reflect` (decision 0284) reads
  the same messages by it. What multicast DNS sent on a link is held to
  (RFC 6762) is its `link` module's one judgement: `atomos-config`'s
  traffic classification asks it of what a machine sent
  (`traffic:encrypted`), and `atomos-reflect` holds what it passes on to
  it, so that the two never disagree. `atomos-escl` depends on
  `atomos-xml`, the one XML reader its documents are read by, and on
  `atomos-https`, the one HTTPS client its requests go over: it is handed
  an agent of that client, takes its word on a page cut short -- over TLS,
  a connection ended without the closure (decision 0261, amended
  2026-12-23) -- and knows no socket of its own. `atomos-scand` depends on both, on `atomos-https` and
  `atomos-cryptography` for the agent and the key a scanner is taken by, on
  `atomos-varlink` for its interface, `atomos-peer` for who connected,
  `atomos-syscall` and
  `atomos-syscall-process` for the waits on a connection and a page's pipe
  and the error number they fail with, and on `atomos-journal`,
  `atomos-error` and `atomos-version` as every program, and on `atomos-dns`
  for the names of the services it browses and the hosts it finds
  (decision 0271), and on `atomos-usb` for the scanners plugged in by USB.
  Of the product, `atomos-modules` alone depends on it,
  for the local networks and multicast DNS groups its unit and the
  firewall hold its reach to (`found::LOCAL_NETWORKS`, `found::MDNS_GROUPS`,
  typed as `found::Prefix` and `found::Group`) and the threads it may run
  (`serving::MOST_THREADS`) -- constants and types, no process -- and on `atomos-mdns`
  for multicast DNS's port and a browse's window and pace, which the
  firewall keeps the browse's answers let in for: so that the unit the
  desktop writes and the ruleset are where and what the service is; the
  fuzz target of its calls and the client's tests read it too ([decision
  0224](docs/decisions/0224-the-scan-service-escl-over-tls-to-a-confirmed-key.md)).
  Where its program is, the image programs' table says
  (`atomos_programs::SCAND`), and where its socket is, the configuration
  (`atomos_config::schema::desktop::SCAND_SOCKET`), held equal to
  `serving::PROGRAM` and `serving::SOCKET` by the desktop module's test.
  `atomos-usb` depends on `atomos-syscall`, whose `usb` module makes the
  usbfs calls, and on `atomos-syscall-process`, the error number they fail
  with, and on nothing else of this project: it reads the descriptors and
  carries an interface's transfers, and the HTTP over them is the
  `atomos-https` link transport's, which knows no device (roadmap M22.95).
  `atomos-device-simulator` is a device of the local network simulated, as
  its one HTTP/1.1 server, which every simulated device answers through: it
  depends on `atomos-cryptography`, whose TLS server a device speaks under
  a key of its own and whose uninterrupted socket each connection is read
  through, on `atomos-syscall`, by whose poll(2) a device that is stopped
  or moved stops listening, on `atomos-usb` and `atomos-syscall-process`,
  whose pipe and error numbers its interfaces of IPP over USB are and
  answer with as usbfs does, and on `thiserror` for why a device could not
  be stood up. `atomos-escl-simulator` depends on it and on
  `atomos-cryptography`, for the fingerprint of a scanner's key, alone; and
  so does `atomos-ipp-simulator`, for a printer's. They are the world a
  device is, simulated (§7): test code, never shipped, and no crate of the
  product depends on them -- the scan's and the print's tests as a
  development dependency, and `atomos-testd`, in test images alone, whose
  `serve-scanners` stands its scanners up behind a guest, so that the
  service meets in QEMU the scanner it is tested against in-process.
  `atomos-testd` depends on `atomos-mdns` too, whose reader takes the
  queries its responder answers for those scanners, and on
  `atomos-varlink`, over which its `ask-scanner` asks the scan service as
  an app does and takes each page's descriptor.
- `atomos-event-loop` depends on `atomos-syscall` and
  `atomos-syscall-process` alone, and `atomos-wayland`,
  `atomos-compositor` and `atomos-reactor` on it: the loop waits on the kernel through
  `atomos-syscall`'s epoll, timerfd and signalfd, and knows nothing of
  Wayland ([decision 0149](docs/decisions/0149-the-event-loop-adopted-from-calloop.md)).
- `atomos-toolchain-file` depends on `atomos-cargo` alone, whose reading
  of TOML's basic string and of an array of them it takes -- a crate of
  its own, as the pin is rustup's file and none of Cargo's:
  the one reader of the toolchain's pin, an allow-list of what the
  repository's says, by which `atomos-ci`'s deps stage holds the index's
  pin before any job starts a program rustup chooses by it, and
  `atomos-engine` reads the release the image programs' toolchain is
  fetched as -- a leaf, so that both may link it and the driver still
  links nothing of the product.
- `atomos-ipp` depends on `atomos-https` alone: like `atomos-escl` it is
  handed an agent of it and knows no socket of its own, so that the print
  service and its client reach a printer one way, at the `ipps` URI that
  names it or at an address of it its caller chose ([decision
  0249](docs/decisions/0249-ipp-one-codec-for-the-print-service-and-its-client-printers-by-a-confirmed-key.md)).
- `atomos-printd` depends on `atomos-ipp`, the one encoding of IPP it
  answers its callers in and asks the printers in, and on what
  `atomos-scand` depends on to reach a device of the local network and
  take it by its key -- `atomos-mdns` for the one admission of the
  addresses a device may be reached at (roadmap M12.75), which judges
  every address a printer's `ipps` URI names or its name resolves to,
  `atomos-https` and `atomos-cryptography` for the agent and the key --;
  printers are not searched for, the directory names each by its address
  (the owner, 2026-12-24);
  on `atomos-peer` for who connected and the account it is,
  `atomos-user-database`, the systemd user database that account is
  asked of (decision 0317), `atomos-syscall` and `atomos-syscall-process`
  for the wait on its
  socket, and on `atomos-journal`, `atomos-error` and `atomos-version` as
  every program; nothing depends on it but the fuzz targets of what a
  caller sends and of the directory it is handed ([decision
  0249](docs/decisions/0249-ipp-one-codec-for-the-print-service-and-its-client-printers-by-a-confirmed-key.md)).
- `atomos-intake` depends on nothing of this project: the one upstream
  watch's intake rule (roadmap M24.9) -- an upstream's
  version read and ordered, its cadence class, what becomes of a release
  and the work item it makes -- one pure function of `jiff`'s days, by
  which `atomos-ci`'s landing check and release tier judge the toolchain's
  pin, and which the product's readers of advisories (`atomos-scan`, whose
  vulnerability is its finding) and of recipes decide by too. A
  leaf, so that both may link it and the driver still links nothing of
  the product; severe is no word of its own, but the finding's predicate
  it asks (`Finding::urgent`).
- `atomos-git-configuration` depends on nothing of this project: the
  one reader of Git's configuration file, Git's own grammar read
  character by character, and a value quoted in it, by which
  `atomos-cli` tells a project's repository to sign its commits
  (Q-349) without running Git (§3) and judges whether it already does
  from the values Git takes -- a leaf, so that a fuzz target links it
  and nothing else (roadmap M3.231).
- `atomos-tsv` depends on nothing of this project: the one reader of
  tab-separated values (roadmap M0.296) -- a table's form, the columns its
  reader declares once, every row read and written by it, and the
  repository's lists' declaration and rows (§10) -- which the rules of
  `atomos-conformance`, the CI's driver and the product's readers of their
  own tables read by alike. A leaf on `thiserror` alone, so that both sides
  may link it and the driver still links nothing of the product (§5a, "a
  function both the driver and the product need lives in a leaf").
- `atomos-directories` depends on nothing of this project: a person's
  directories, read once (§5d rule 28; roadmap M22.621) -- the base
  directories of the XDG Base Directory Specification as the environment's
  variables name them, each read only where it names an absolute path, and
  the user directories `user-dirs.dirs` names, read as the shell sources
  the file. A leaf, so that a service, the command line, a model without a
  screen and a GTK program find a person's places by the same rules, and
  none writes them a second time.
- `atomos-epoch` depends on `atomos-cargo`, which reads the workspace
  for it, on `atomos-graph`, the one engine its closures are made by
  (decision 0159), on `atomos-cryptography`, whose one framed SHA-256 an
  epoch is (decision 0007: an epoch is part of every key a result is kept
  under), on `atomos-namespace`, the reverse domain a Varlink interface's
  include names (decision 0319), and on `atomos-error`, the form it says
  why it stops a build in (§5d rule 39), and is never linked into anything
  shipped: it is what the build scripts of `atomos-engine`,
  `atomos-modules`, `atomos-scan`, `atomos-test-image` and
  `atomos-composition` share to work out their cache epochs (§5d rule 8),
  which take it as a build dependency.
- `atomos-tree-digest` depends on `atomos-cryptography` alone: the
  content digest of a tree (roadmap M15.77), a leaf of the build side, so
  that the engine's readers of a project's files and of the programs'
  workspace, a recipe's artefact and a step that reads an image's tree
  name a tree by one function. The CI's driver keys nothing by it until it
  may link a SHA-256 (sharedleaves' question to the owner on decision
  0261 §5).
- `atomos-cargo` depends on nothing of this project but `atomos-tsv`, the
  one reader of tab-separated values, and `atomos-crc`, whose FNV-1a names
  the lock and the manifests the resolved features were written from,
  leaves too (roadmap M0.296): the workspace's one reader of a manifest and
  of a `Cargo.lock`, the one reader and writer of the resolved features and
  the one reader of `cargo tree`'s answer they are made of, which a cargo
  recipe's effective features are read with too -- what the cache epochs
  read the workspace with, and what the CI's driver, shipping nothing,
  reads a fold's locks with (`cargo xtask fold locks`, [decision
  0252](docs/decisions/0252-folding-a-batch-three-way.md)) and writes the
  resolved features with (`cargo xtask features`). It is also the one
  reader of Cargo's configuration, its module `configuration`, an
  allow-list of the keys the repository uses, which `atomos-engine` reads
  the workspace's `.cargo/config.toml` with for the image programs'
  compile, and `atomos-ci`'s deps stage holds every such file of the
  index to (decision 0149); the processor baseline the build holds the
  file to (decision 0301) is handed to it by `atomos-engine`, never
  linked: `atomos-hardware` is a dev-dependency alone, which its tests
  hold the reader to. A leaf, so that the driver reaches no crate of the
  product through it (the architecture review's R9-4).
- `atomos-version` depends on nothing of this project a build links: every
  program says its version through it, PID 1 among them, so it carries
  nothing a program could not. Its build script reads the revision the
  tooling states, `ATOMOS_COMMIT` and `ATOMOS_COMMIT_DATE`, through
  `atomos-revision`, a build dependency ([decision
  0068](docs/decisions/0068-every-program-names-its-commit.md)), and says
  the error it stops on through `atomos-error`, its other (§5d rule 39).
- `atomos-revision` depends on nothing of this project, and is only ever a
  build dependency: it reads the statement and checks its form, and no
  crate reads a Git repository -- the tooling computes the revision with
  Git itself (`ci/revision.py`), where running a program is allowed. The
  `deps` stage's rule of §5's direction holds it to `[build-dependencies]`,
  and the `contract` stage holds `atomos-epoch` to its purpose: no program a release ships links it,
  through whatever crate between (`check_epoch_unshipped`).
- `atomos-xtask` depends on `atomos-ci` alone, and `atomos-ci` on
  `atomos-conformance`, whose rules it runs over the index, on
  `atomos-secret-patterns`, the secrets stage's scan of one file, on
  `atomos-output` and `atomos-error`, as every tool shows what it does
  and says its last word, on `atomos-syscall-process`, whose signals
  it notes and sends and whose children it reaps, on
  `atomos-toolchain-file`, by which it reads the toolchain's pin, on
  `atomos-intake`, by whose rule the landing and its release tier judge
  the pin against the stable releases, on `atomos-frametrace`,
  the desktop's fluidity harness, whose commands its `frametrace` task
  gives their grammar (decision 0225), on `atomos-cargo`, whose reader
  of a lock a fold's merge of one reads each side with, whose writer of
  the resolved features `cargo xtask features` writes with, and whose
  reader of Cargo's configuration its deps stage reads every one with, and on
  `atomos-debian`, the one reader of dpkg's status, which its preflight
  reads the host's tools from (decision 0273), on `atomos-dns`, DNS's
  one reader of a host name's text, by which it reads the name a machine's
  key is made of (decision 0271), and on `atomos-elf`, the one reader of
  ELF, which its preflight asks whether a program it needs linked
  statically names a loader (roadmap M15.133); its `hardware` task starts
  the hardware harness's program on a machine under test over SSH and
  reads its records by its own copy of their format, linking nothing of
  the harness (decision 0263) -- a second definition of a protocol, which
  §5's direction does not allow: an open departure, carried by roadmap
  M3.262 until the records move into an `atomos-hardware-harness-interface`
  both depend on;
  `atomos-secret-patterns`, `atomos-cargo`, `atomos-debian`, `atomos-dns`
  and `atomos-elf` are leaves, and `atomos-conformance` links leaves and
  readers on leaves alone -- Cargo's configuration, the error, the
  namespace, the matcher of patterns, the reader of an OpenAPI document and
  the XML reader. None of them links the product, so that the driver
  compiles in seconds after a change of it and builds while a product crate
  does not, as the commit-msg hook needs (decisions 0059 and 0200); the
  test kit links `atomos-secret-patterns`, its records' redaction, and
  product crates depend on `atomos-dns` and `atomos-elf`, whose own edit
  alone can keep the driver from building (decision 0200, amended
  2026-12-24), and nothing but `atomos-xtask` depends on `atomos-ci`. The
  program runs in the repository, or copied into a test guest to record a
  trace there, never on a machine atomos builds.
- `atomos-manual-build` depends on `atomos-cli`, whose grammar the manual's command
  reference is written from and whose manual pages it holds to that grammar
  (decision 0071), on `atomos-output`, on `atomos-error`, whose one line
  it says its last word in (§5d rule 39), and on `atomos-engine`,
  `atomos-modulekit`, `atomos-modules` and `atomos-oci`, whose resolver,
  fetch scheduler and extractor pin and lay out the oracles' packages (decision
  0077), on `atomos-cryptography`, whose digest names a laid-out
  environment (decision 0074), on `atomos-removal`, by which it takes
  an earlier list's tree away whole (§5d rule 41), and on
  `atomos-gettext`, by which it writes the desktop's message catalogues and
  merges them into each app's desktop entry (decision 0105), the entry read
  and written back by `atomos-desktop-entry` (decision 0342), and on
  `atomos-jinja`, the template engine the website's pages are rendered with
  (decision 0030, §8b), and on `atomos-wayland-scanner` and
  `atomos-archive-read`, by which it generates the Wayland protocols' code
  and takes a release's XML out of its tarball (roadmap M22.74), with
  `atomos-archive` for a member's kind, and on `atomos-pdf-lab`, whose
  survey writes the PDF corpus's table and whose store it fills (decision
  0254 section 8); nothing
  depends on it. It runs in the repository, never on a
  machine atomos builds, and nothing it links is shipped.
- `atomos-cyclonedx` depends on nothing of this project but
  `atomos-ecmascript-pattern`, by which its schema's patterns are read,
  and nothing depends on it but as a development dependency: `atomos-engine`'s tests
  hold every bill of materials a build writes to CycloneDX's own schema
  through it (decision 0119). It is a check, not the product's, and the
  direction table names it on no crate's line.
- `atomos-report-oracles` depends on `atomos-error`, which says what a
  reader could not read, and on `atomos-yaml`, which reads a TAP test
  point's YAML block, and on nothing else of this project; nothing depends
  on it but as a development dependency: `atomos-cli`'s tests hold every
  report `atomos test` writes to it -- each writer's unit tests and the QEMU
  test of a project's run (decision 0277 §6). It is a check, as
  `atomos-cyclonedx` is, and the direction table names it on no crate's
  line.
- `atomos-suite-report` depends on `atomos-xml`, the one XML reader a
  JUnit report is read by, on `atomos-yaml`, which reads a TAP test
  point's YAML block, and on `atomos-json`, the one JSON reader its CTRF
  is read by (roadmap M3.104), and on nothing else of this project.
  `atomos-testd` reads with it the report a person's
  own suite wrote, each case said as a result of its own (decision 0277
  §5). It is the product's reader of people's reports, inside a test
  machine, and kept apart from `atomos-report-oracles`, the check of
  atomos's own reports, which holds them to their specifications strictly
  where a consumer reads what it needs.
- `atomos-frametrace` depends on `atomos-output`, through which its
  commands say what they judged, and on `atomos-statistics`, the
  statistics every measure is said in, on `atomos-compositor-interface`,
  whose frame records it reads, and on nothing else of this project.
  `atomos-ci` depends on it, whose `cargo xtask frametrace` gives its
  commands their grammar -- every tool of the project lives in the CI
  folder -- and `atomos-hardware-harness`, whose latency claims take its
  recorder and judgement onto hardware (decision 0263); nothing else does
  but as a development dependency: the
  desktop's QEMU suites judge their traces with it (roadmap M22.32), and
  no crate of a build reaches it. It reads the kernel's
  trace of the display, never the compositor's own word, so that it judges
  any compositor alike; the compositor's frame records are held to it, and
  the compositor will write them (roadmap M22.6) by the one definition
  the harness reads them by (§5d rule 4, [decision
  0225](docs/decisions/0225-the-fluidity-harness.md), amended
  2026-12-25). `atomos-compositor-interface` depends on nothing of this
  project, on serde, serde_json and thiserror alone: a pure leaf the GPL compositor (roadmap
  M22.6) and the harness both reach, which builds whatever the product
  does, so that the driver still builds while the product does not.
- `atomos-hardware-harness` depends on `atomos-syscall`, whose uinput
  requests its injected input is made through -- and its captures' kernel
  SHA-256, event devices' axes and DRM devices' planes and properties --,
  on `atomos-archive`, whose tar writer writes a capture's archive
  (decision 0135), on `atomos-frametrace`,
  whose recorder and judgement its latency claims take on hardware, on
  `atomos-dbus`, whose synchronous client its `wifi` claim asks
  `wpa_supplicant` over the system bus with, on `atomos-mounts`, whose table
  says where its rollback finds the ESP the boot loader started from, on
  `atomos-cryptography` and `atomos-secret`, whose one password derivation
  its `kdf` capture times on the machine (M19.28, decision 0263 amended
  2026-12-23), on `atomos-journal`, whose entry and catalogue each record
  is said to the machine's journal as (decision 0256), on `atomos-node`,
  whose reader of the journal's files -- the journal's one reader of their
  format (decision 0095) -- its `renderer` claim reads the compositor's
  lines with (decision 0263, amended 2026-12-23), on `atomos-statistics`,
  whose confidence sequence its latency claims measure until their samples
  decide, on `atomos-hardware`, whose one reader of EDIDs its display
  capture reads a panel's EDID with and takes its serials out by -- pure
  Rust, so the program still links the C library alone -- and whose one
  reader of the hardware's throttling its `thermal` claim counts the processors' throttling by
  (roadmap M7.83), on `atomos-peer`, whose app slice and reader of an app's
  unit name its `power` claim reads (decisions 0227 and 0239), on
  `atomos-motion`, a leaf, whose one duration its animation claims judge
  atomos's compositor by, never a copy of it (decision 0257), on
  `atomos-syscall-process`, `atomos-version` and
  `atomos-error`, as every program does; nothing depends on it but its fuzz
  targets. It is a program of its own, not a task of `atomos-ci`, because
  it links `atomos-syscall`,
  which the driver may not (decision 0059): `cargo xtask hardware` copies
  it to the machine under test for one run and keeps the records it writes,
  by its own copy of their format
  ([decision 0263](docs/decisions/0263-the-hardware-test-harness.md)) --
  the open departure from §5's direction that roadmap M3.262 carries,
  until the records move into an interface crate both depend on. No image
  carries it.
- `atomos-testkit` is the exception that proves it: **it
  holds the harness** — the QEMU driver and the pieces it boots — so it may
  depend on the crates it boots, `atomos-image` to build one and `atomos-init`
  to put inside it, on `atomos-qemu`, which it boots them on, and on
  `atomos-journal`, as whose accepting loop the directory it serves a guest
  waits out a failure to accept. Today it links the hypervisor,
  `atomos-elf`, the one reader of ELF, by which it reads what a program is
  linked against and what the loader loads to start one, and the
  journal's crate -- the image's crate only for its acceptance tests --,
  and, for the D-Bus bus of a test's own, `atomos-bus`, the broker it
  hosts, and `atomos-dbus`, its client, and, for the stand-in resolvers of
  a network of a test's own, `atomos-dns`, DNS's wire format (decision
  0271), for the heads its servers read and write, `atomos-http` (decision
  0336), and, for a QEMU test's evidence, `atomos-output`, the one writer
  of a timeline, and
  `atomos-secret-patterns`, the secrets scan, the one redaction of evidence
  -- a leaf on `regex` alone, never the repository's rules, which every
  crate's tests would reach through it; the table in `ci/dependency-direction.tsv` permits those edges alone: one to
  `atomos-init` is added there when it is made. The publisher a scan's tests fetch their feeds from is the harness's
  too, and links what it publishes by: `atomos-cryptography`'s TLS (decision
  0074) and `atomos-archive`'s ZIP writer, OSV's archive written by the one
  writer (decision 0135). It asks the kernel's socket diagnostics through
  `atomos-netlink`, the one reading of netlink (decision 0312). A
  simulation's failing seed is named with the commit the test was built
  from, as every program says it: `atomos-version` (decision 0068, roadmap
  M0.139). It is never linked
  the other way: no crate depends on it but as a development dependency,
  except `atomos-desktop-testkit`, a harness built on it for the timeouts
  every test of atomos waits by, itself a development dependency alone
  (§5d rule 3). An acceptance test lives with the crate whose output it
  boots: `atomos-cli`'s builds the example configurations through the program
  and boots them with the harness.
- **The atomos Desktop's crates** (decision 0103; [the desktop's
  rulebook](docs/desktop/rules.md)) are a family of their own, and nothing
  of the rest of atomos depends on any of them. An app is two crates: its
  model, `atomos-<app>-model`, which depends on no GTK and on nothing of
  this project but `atomos-gettext`, whose filler puts the values into a
  message's placeholders, and `atomos-matching`, by which every list and
  search of the desktop matches what is typed (decision 0205), the
  Calculator's on `atomos-multiprecision`
  too, whose numbers it counts with, the Archive Manager's on
  `atomos-archive`, the formats' writers it writes by and never their
  readers (decision 0135, REQ-SEC-25), and
  the Clocks' and the Weather's on `atomos-places`, the one table of
  places they both show (decision 0206), and the System Monitor's and the
  polkit agent's on `atomos-user-database`, systemd's user database, by
  which they name a user (decision 0317), and the Clocks' on
  `atomos-palette`, whose accents are the colours a person gives what
  they name (decision 0267), a model that keeps a file or a directory of its own
  on `atomos-syscall-process`, whose replacement, move and temporary
  directory are the one way (§5d rule 52), the Console's on
  `atomos-systemd-client`, whose one `Unit` -- what systemd's manager says
  of a unit -- it judges the host service's unit and a caller's by, one
  type and not a second of the model's own (D-20261223-0653), and the
  Image Viewer's on `atomos-metadata`, the one reader and writer of a
  picture's metadata, on `atomos-png` alone and Apache-2.0, which the
  decode helper and Files's thumbnailer link too, as no app's helper may
  link another app's model (decision 0233) --
  what the app knows without a screen, tested to every line and fuzzed --
  and its program, `atomos-<app>`, which may depend
  on its model, on `atomos-gettext` for the same filler, on
  `atomos-matching` for the same match, on
  `atomos-desktop-kit`, which says its version (`--version`) and shows
  it in its about dialog, on `atomos-journal`, whose priorities its lines
  carry, and on `atomos-error`, whose one form it says an error in (§5d
  rule 39); where it launches an app, on `atomos-activation`, the one
  launcher of D-Bus activation, on GLib and GIO alone (decision 0239);
  where it provides the desktop shell or offers the actions apps declare on files,
  on `atomos-shell-interface` and `atomos-shell-model` (decisions 0262
  and 0329);
  where it asks systemd's manager -- the Console, which asks the person's
  manager which unit its host service runs in -- on `atomos-systemd-client`
  and `atomos-dbus`, the one client of the manager writing and reading the
  message GDBus carries (decision 0150, amended 2026-12-23);
  where it watches the machine's clocks, on `atomos-system-clock`, the
  desktop's one watch of them (decision 0331); an
  app whose data a system service of the lower layer holds, on
  `atomos-varlink`, over which it asks it -- the Weather its forecasts
  (decision 0206) -- and the Clocks and the Weather on `atomos-places`,
  whose places they keep by identifier, the Clocks on
  `atomos-palette`, whose accents their rows and live items carry
  (decision 0267); an app that keeps a file or a directory of its own, on
  `atomos-syscall-process`, whose replacement, move and temporary
  directory are the one way (§5d rule 52); no app depends on another app.
  `atomos-places` depends on `atomos-matching` alone of this project, by
  which its search matches (decision 0205): the table, its reader, its
  search and the sun, without GTK, licensed GPL as libgweather's data is. The kit depends on
  `atomos-version`, `atomos-journal`, `atomos-error`, `atomos-textdomain`,
  `atomos-motion`, the desktop's one motion, which it gives libadwaita's
  animations (decision 0257), `atomos-palette`, whose accents it
  draws as the label colours (decision 0267), and
  `atomos-gettext` alone -- the last for the one message type every message
  of the desktop is named by (rule 28) -- and on GTK and libadwaita.
  An app whose work goes on while its window is closed has a service of
  its own beside it (decision 0138): the Clocks' alarm service,
  `atomos-clocks-alarms`, a program on GLib, GIO and GStreamer without
  GTK, which depends on the app's model, on `atomos-activation`, which it
  opens the Clocks by, on `atomos-gettext`,
  `atomos-textdomain`, `atomos-journal`, `atomos-error`, `atomos-version`,
  `atomos-system-clock`, by which it watches the machine's clocks as the
  shell's top bar and the Clocks do (decision 0331), and
  `atomos-wake-interface`, by which it asks the broker that wakes the
  machine (§5d rule 4). `atomos-system-clock` depends on `atomos-syscall`
  and `atomos-syscall-process`, whose timers and clocks it reads, and on
  GLib and GIO alone, no GTK: the one watch of the wall clock, the time
  since boot and the zone the desktop keeps. What the app and its service
  share -- the service's interface on the bus, the records' form and the
  files of a person's state -- is a library of its own,
  `atomos-clocks-interface`, on the model and `atomos-gettext` alone,
  which both programs depend on, as neither may depend on the other's
  library (§5d rule 4).
  The settings daemon of a person's session, `atomos-settingsd`, a program
  without GLib (decision 0215), depends on `atomos-dbus`, the buses it
  serves and calls over, on `atomos-systemd-client`, by which it asks
  systemd's manager whether the machine is virtual, on `atomos-varlink`,
  the power service's socket,
  on `atomos-syscall`, whose `poll(2)` and timer it waits on, on
  `atomos-syscall-process` and `atomos-error`, the error numbers and the
  failures it says, on `atomos-wayland-protocols`, ext-idle-notify-v1's
  client side, on `atomos-bluetooth`, BlueZ's one client and pairing
  agent of the session and the service it hosts for Settings and the desktop shell
  (decision 0226), and on `atomos-journal` and `atomos-version`; it speaks
  the power service's interface by its own client, depending on no crate
  of the power service's -- its tests do, to hold that client to the
  service's own replies --, and nothing depends on it.
  What the desktop shell and the apps that provide it share (decision 0262) -- the
  live items' and the date menu's interfaces on the bus, their items as
  `GVariant`s and a provider's list served, what an installed entry
  declares, and the actions apps offer on files, which Files and the
  viewers read, show and run (decision 0329) -- is
  `atomos-shell-interface`, on `atomos-shell-model`, whose `provided`
  module reads and bounds an item and whose `file_action` module a file
  action, on `atomos-activation`, by which a file action is run, and on
  `atomos-error`; the model depends on `atomos-gettext` and
  `atomos-palette`, whose accent is the colour an item may carry, alone. The desktop shell,
  every provider and every app that offers the file actions depend on
  both, and no provider on the desktop shell.
  The clipboard history, `atomos-clipboard-history`, a program of its own
  that draws nothing, depends on `atomos-wayland-protocols`, whose
  data-control and `atomos_clipboard_history_v1` clients it speaks to the
  compositor through `wayland-client`'s pure-Rust backend (decision 0112),
  on `atomos-secret`, whose buffer, made once at the bound and wiped when
  it goes, holds what was copied (decision 0156), on `atomos-syscall` and
  `atomos-syscall-process`, by which it makes itself undumpable and waits
  on its descriptors, and on `atomos-error`, `atomos-journal` and
  `atomos-version`, as every program does; on no toolkit, and nothing
  depends on it.
  The greeter, `atomos-greeter`, depends on its model,
  `atomos-greeter-model` -- the login screen's state machine, the login
  daemon's replies read and bounded, on `atomos-gettext` alone -- on
  `atomos-desktop-kit`, `atomos-gettext`, `atomos-error`,
  `atomos-journal` and `atomos-version`, as every program of the desktop
  does, on `atomos-shell-model`, whose clock it shows as the desktop shell's top
  bar does, on `atomos-login-client`, over whose connection it speaks to
  the login daemon and whose prompt it shows, and on
  `atomos-syscall-process`, which takes the signals that end it; nothing
  depends on it. The login client, `atomos-login-client`, is what the
  greeter and the lock screen both are to the daemon: it depends on
  `atomos-greeter-model`, whose screens its prompt shows and whose reader
  its replies go to, on `atomos-desktop-kit` for the one motion, on
  `atomos-varlink`, over which it speaks, on `atomos-syscall`, which takes
  the connection a session's leader hands on, and on `atomos-secret`, whose
  box keeps what a person types into its password entry; only programs
  depend on it. Both speak the daemon's interface by the model's reader,
  depending on no crate of the daemon's -- the greeter's tests do, to hold
  that reader to the daemon's own replies.
  `atomos-pam` depends on `atomos-secret` alone of this project, whose box
  wipes the answers a conversation gives PAM, and only `atomos-login`
  depends on it: the one program that links Linux-PAM (decision 0039).
  `atomos-textdomain` depends on nothing of this project: it is the C
  library's two calls that bind a domain and its one reading of the
  locale's conventions, behind a safe interface, and nothing else (§3).
  `atomos-gettext` depends on nothing of this project: the catalogues are a
  file format both a test and, once the desktop module installs an app, the
  build write.
  `atomos-matching` depends on nothing of this project: a folding, a
  score and a ranking from use are pure -- the store of a person's use a
  value whose file its keeper reads and replaces.
  `atomos-arguments` depends on nothing of this project: it reads words,
  and every program with a command line may depend on it.
  `atomos-test-harness` depends on `atomos-arguments`, which reads a test
  program's words with libtest's grammar, on `atomos-output`, through which
  it says the run in the one colour policy, and on `atomos-version`, whose
  line it says to `--version`, and on nothing else of this project. It is
  harness: a development dependency, or a dependency of the harness crates
  `atomos-testkit` and `atomos-desktop-testkit` (§5d rule 3).
  `atomos-password-policy` depends on `atomos-cryptography`, whose SHA-256
  fingerprints its list, and on `atomos-matching`, whose folding compares a
  password with the names it must not be made of, on `atomos-secret`,
  whose type holds a password, and on `atomos-syscall-process`, whose one
  replacement writes its throttle's file (§5d rule 52), and on nothing else
  of this project. Its judgement and its list decide and do nothing; its
  throttle writes the one file its caller gives it. It is the one judge of
  a password, which `atomos-login`,
  `atomos-config` and `atomos-cli` ask, and every place a password is set
  asks it too (decision 0270). `atomos-recovery` depends on
  `atomos-cryptography`, whose HKDF derives a code's keys and whose
  private generator draws a code, and on `atomos-secret`, whose box holds
  it, and on nothing else of this project: it reads, writes, shows and
  records nothing itself, and every program that makes, shows or reads a
  recovery code -- `atomos-vault` and `atomos-cli` for the project's key
  today -- asks it. `atomos-search` depends on `atomos-matching`, on
  `atomos-syscall` for the walk and the changes, and on
  `atomos-search-feed-interface`, the feed's protocol and its client; no
  app depends on it -- an app is a provider the desktop shell asks over
  the session bus (decision 0205). `atomos-search-feed` depends on
  `atomos-syscall`, on `atomos-mounts`, whose table a home's mount and the
  datasets beneath it are judged against, on `atomos-varlink`, which it
  speaks, on `atomos-search-feed-interface`, what it speaks, on
  `atomos-peer`, by which it names who connected, on
  `atomos-journal` and on `atomos-version`, and on nothing of
  the session's: it is the privileged program, and `atomos-search` the
  person's, and neither links the other but the feed's own tests, which
  run the search's index on the feed end to end, the search a development
  dependency of them (§5d rule 4).
  `atomos-search-feed-interface` depends on `atomos-varlink`, whose one
  bounded wait both sides of the feed wait with, on `atomos-namespace`,
  which its names are built from, on `atomos-syscall`, whose fanotify
  flags lay out what a frame carries, and on `atomos-syscall-process`,
  whose error number a refusal of the kernel's carries. `atomos-desktop-testkit` is a harness, as `atomos-testkit`
  is, and is only ever a development dependency (§5d rule 3); it depends on
  `atomos-desktop-kit`, whose program, common keys, widths and smallest
  size its conformance check holds an app to, on `atomos-activation`, by
  which it asks an app as a launcher does, on `atomos-desktop-entry`, by
  which it reads an app's desktop entry (decision 0342), on
  `atomos-gettext`, whose MO files it hands a test, on `atomos-error`, which says the errors its
  checks find, on `atomos-palette`, whose accents it measures as drawn
  and holds to libadwaita's, on `atomos-journal`, whose process's journal
  it gives a place of its own and keeps each entry of for a window test to
  wait for, and on `atomos-testkit`, whose timeouts it
  waits by. Every
  app's tests make its conformance check, which the `lint` stage's rule of
  the desktop's rulebook §23 enforces. The check holds each app to D-Bus activation, the one way the
  desktop launches an app (decisions 0238 and 0239): its entry says
  `DBusActivatable=true`, it registers under its identifier and answers
  there, and every launcher -- Files, the dock, the desktop shell's search, the
  alarm service, a test -- reaches it by `atomos-activation`, never by a
  copy of its own; a launch whose command line asks work of its own runs
  apart (`program::separate`). `atomos-activation` depends on GLib and GIO
  alone, no GTK, so that a service without a display asks an app as an app
  does. `atomos-multiprecision` depends on nothing of this project and
  links GMP, MPFR and MPC alone; the Calculator's model is the one crate
  that depends on it. `atomos-giac` depends on nothing of this project and
  links Giac alone; nothing depends on it but the Calculator's helper
  process and, for its tests, the model (decision 0204). A program that
  links a GPL crate among them is conveyed under the GPL (§11).
- `atomos-statistics` depends on nothing of this project, and of others
  on `thiserror`'s derive alone: a leaf every side of the table may
  reach, so that every measurement atomos judges is said in one
  definition of each statistic ([decision
  0343](docs/decisions/0343-the-statistics-of-every-measurement.md)). The
  CI's driver judges a run's time and compares two versions with it, the
  fluidity harness says its frames and latencies in it, the hardware
  harness measures its latency claims by its confidence sequence, and
  `atomos-cli`'s QEMU test says the desktop's time to serve in it
  ([measurement
  0208](docs/measurements/0208-the-desktop-s-time-to-serve.md)), as a
  development dependency.
- Each on-target service reaches the vault for **its own secret and no other**.
  `atomos-dyndns` gets the credential for the service it updates; it cannot
  enumerate the vault and cannot read anything else in it. That is the first
  requirement placed on vault access by a process that is not the builder, and
  it is the shape every later one takes.

A pull request that violates the direction is rejected by the pipeline, not by a
reviewer. The direction holds for what a build links: a development dependency
is in no build and may reach what its tests need — `atomos-modules`' tests plan
and run a build through `atomos-engine` — but a program's library, which
§5d rule 4 holds for every target. No crate links the harness into a
build: `atomos test` disturbs a machine's hypervisor through
`atomos-qemu`'s QMP client (Q-187), the one the harness uses too, and
`atomos-cli`'s acceptance tests boot through the testkit as a development
dependency (§5d rule 3; finding S3 in
[the code-structure audit](docs/planning/code-structure.md)).

### Shipping

**What is compiled is optimised, not how long compiling takes.** Everything
this workspace compiles assumes **x86-64-v3** — AVX2, BMI1/2, FMA, MOVBE:
`atomos` itself, which runs on build machines and gets every optimisation that
pays, and what goes into an image. A processor without AVX2 is not one atomos
supports ([decision 0301](docs/decisions/0301-x86-64-v3-the-processor-baseline.md),
Q-647), and nothing of atomos's chooses between levels at run time. The
level is one value, `atomos_hardware::level::BASELINE`, which everything
that needs it reads. Where loading costs more than computing — `atomos-init` — size is
optimised instead of speed. The settings live in `.cargo/config.toml` and the
release profile, and each one is measured before it stays.

A single binary, linked dynamically against Debian's libraries (§3).
**atomos's own programs are one table**, `atomos-programs`, derived from
what each binary crate declares in `[package.metadata.atomos]` -- `role`,
`data`, `needs`, `packages` (the Debian packages of the libraries it links
beyond the desktop's toolkit), `identifier`, `desktop` (taken by every
atomos Desktop whatever applications are chosen: its session's services
and the Settings), `set` (an app's set of applications, `utilities`),
`carried`, `tested_on_machines`, `profile`, or `host`
for a program of the build host (the command line, `command-line`; the
workspace's tools, `tool`), beside either the `licence` it is conveyed
under where that is not its crate's own (§11), `libraries` for every
program a release ships (§3, "Linked dynamically"), and `serves` and
`waits`, which the rule of §5 shipping reads and the table carries not --
and never typed by hand: a binary crate that declares neither `role` nor
`host` is refused by the table's test, and so is an installed program that
does not link `atomos-version` ([decision
0068](docs/decisions/0068-every-program-names-its-commit.md)). What an
app's desktop entry says it opens (`MimeType`) the table derives as
`opens`, never declared a second time. **Where a
program lives is its role's**, atomos's own rule: one a unit, D-Bus
activation, the session's supervisor or systemd as a generator starts is a
service, in
`/usr/lib/atomos`; one only another program of atomos's starts is a
helper, in `/usr/libexec/atomos` (the Filesystem Hierarchy Standard 3.0,
§4.7, gives `/usr/libexec` that purpose; the split between the two is
atomos's); one a person starts by name is an app, in `/usr/bin`. A path
is the table's `path`, never a second constant held equal by a test. The
programs an image carries are need edges: a module names the program it
runs, the Desktop root takes its session's own programs (the Settings
among them) and the applications its configuration chooses, with what
each needs, and a program no root reaches yet declares
`carried = false`; one of them a machine's test runs declares
`tested_on_machines = true` too, and the effect stage builds it as it would
ship, after the release's programs and apart from them -- no package carries
it, and a test takes every program of atomos's through the table, which
names one built for no test (`atomos_testkit::measured::program`). **A program is carried with every program whose
interface it asks** (C-SHIPPING-1; §5 shipping, roadmap M22.411): what a program asks
is read from its code -- every name in atomos's namespace the production
code of its crate and of every crate it links spells -- and what a
program serves is declared with it, its `identifier` and, for every other
name it owns on a bus or listens as, `serves`, each held to its own
code, one server a name. The `lint` stage refuses a program an image
carries that asks a name a program no image carries serves, and a
program the Desktop root takes that asks a name a program the root does
not take serves, naming both: its `needs` takes the server along, or,
where it does without a service no image carries until a row lays it, its
`waits` names the server with that roadmap row (`waits = {
atomos-network-manager = "M21.27" }`), and only while no image carries it and the roadmap holds
the row not yet built (under 90 %). A name
made at run time or handed in from outside, one of another namespace,
one read through the table of programs, in an attribute, a data file or
an object path, and the askers of a name a program serves undeclared are
not seen. Those the Desktop root does not take are separate files
beside the `atomos` binary, found by it and never through a shell
([Q-042](docs/QUESTIONS.md#settled)), linked the same way against the
image's own libraries — the build checks the image has them, and
`atomos-init`'s initramfs carries its loader and C library.

**One build for every image** ([decision
0318](docs/decisions/0318-one-build-for-every-image.md), the owner,
2026-12-23). Every program, shared library file, kernel module and data
tree atomos ships is built once for its architecture, and every image that
carries it carries those bytes (by the coordinator's reading, put to the
owner: a crate linked statically into two programs is part of each, and
the compositor's unwinding profile is one build of one program): images
differ by what they carry and by their
configuration, never by a second build of one thing. A recipe is keyed by
its own inputs and the code that keys it, which fixes the processor level,
never by an image, a machine, a project, a target, a device or a role; the
composition of an image compiles nothing. A program that must do less
somewhere reads its configuration, or is a program of its own with a name
of its own; a choice by hardware is made when a program starts, by the
libraries that have one (decision 0301 point 5). What the build signs
with the project's keys is that one build with the project's signature.
Builds instrumented for coverage, fuzzing, mutation or sanitizers are
tools of the tests and are never laid into an image that ships. What ships
or is shown -- a release, a stage-3 run, the test laptop's preview -- is
built from a named commit, never from a tree with uncommitted changes.
**Enforcement:** `atomos_engine::carried::Catalogue`, made only from the
records of a project's images in which one thing at one version is the same
bytes from the same origin -- a program or an object wherever it is laid,
in the system or the initramfs -- and the acceptance test that builds two
machines of one project, each with a cache and a store of recipe results of
its own, and holds them to it. The refusal of a build from uncommitted
changes where it ships or is shown is planned (REQ-BUILD-5).

**A release is a Debian package** for Debian 13 (trixie), amd64
([decision 0069](docs/decisions/0069-a-debian-package-for-debian-13.md)):
`atomos_<version>_amd64.deb`, made by cargo-deb from
`crates/atomos-cli/Cargo.toml`'s metadata through `ci/release-package.sh`,
installed with `apt install ./atomos_<version>_amd64.deb`. The command line
and the image programs beside it live in `/usr/lib/atomos`, `/usr/bin/atomos`
a link to it; the package depends on what the command line's ELF names, and
on nothing else. Until 1.0 Debian 13 is the one system atomos supports and
tests; any other builds from source (`cargo build --release`), unsupported.

**Enforcement:** the `deps` stage's rule C-CRATES-2, §5's direction
(atomos-conformance's `direction`) reads the workspace's manifests from the
index, as TOML, as the stage's other rules of the manifests read them, and
fails on any edge a build links -- `[dependencies]` and
`[build-dependencies]`, a target's among them, by the package each is,
however the entry or the workspace renamed it -- that its crate's row does
not permit, on a member that is no row and on a row that is no member. The
`lint` stage's processor rule C-PROCESSOR-1 fails when `.cargo/config.toml`, read by its one
reader (`atomos-cargo`'s `configuration`) held to the baseline, does not name
`x86-64-v3` for the target, for Rust and for C, or names anything else; a test holds the file to
`BASELINE`, and the build of the image programs refuses a
`.cargo/config.toml` that names another processor or adds an instruction
set. The direction lives in one table,
`ci/dependency-direction.tsv`, each crate's reason for its edges in its row, so adding a
crate means updating the table — a deliberate, reviewable diff.

## §5a Shared logic is a module, not a copy

The owner's rule (2026-10-18): **one standard for every module**, as hard as
law — central, standardised interfaces for its YAML, its documentation, its
tests and its work with other modules (the contract is in §7). Modules use
each other rather than repeating each other, and the build's flow and plan of
execution are optimised across all of them.

Anything two modules both need — writing a systemd unit, installing packages
with dpkg, placing a system configuration file — is **one module**, and that
module is addressable from the configuration like any other. There is no second
implementation of it anywhere, and no private helper that does the same job
slightly differently.

### Modules call modules through Rust, never through YAML

A module that needs another module's work calls it **through a Rust interface**.
It does not assemble a configuration fragment and hand it back to the parser.

That is not a style preference. A module that generates YAML has turned a typed
call with a compiler behind it into a string with a parser behind it: the
argument names are no longer checked, the caller cannot be found by searching
for a function, an error surfaces as a parse failure in a file nobody wrote, and
the schema has quietly become an internal API that must now stay stable for
reasons the documentation does not mention.

```
                     wanted                             forbidden

  systemd-timer  ──calls──▶  systemd-service      systemd-timer
                     │                                  │ renders
                     ▼                                  ▼
             fn unit(&self, Unit) -> …            "kind: systemd-service\n…"
                                                        │ parses
                                                        ▼
                                                  the schema loader
```

A **composer** — a module that expands into sub-steps the planner inserts — is
the *declarative* form of the same thing, and it is fine: what the planner
receives is typed steps, not text. What is forbidden is producing configuration
**source**.

### The standards live inside the shared module

This is the reason the rule pays for itself. Everything the project decided once
and wants everywhere is built into the one implementation, so it applies without
anybody remembering it:

| Shared module | What it carries, unconditionally |
| --- | --- |
| The systemd unit module | The §12 hardening baseline, and a **service user of its own** — never `root` |
| The apt module | No recommends, no interactive prompts, a pinned index, the failure modes handled once |
| The system-file module | The file-placement convention: where a file goes, who owns it, which mode, and that a configuration file is not written into a path a package owns |

A module that wrote its own unit could forget `NoNewPrivileges`. A module that
calls the unit module **cannot**, because there is no argument for it. That is
the difference between a convention and a mechanism, and §12 asks for the
second.

**A shared standard is therefore not a parameter.** If the unit module let a
caller turn the hardening off, the rule would be back to being a convention with
a flag, and the flag would eventually be set. Where a service genuinely cannot
run under the baseline, that is a documented decision in the shared module — one
place, reviewed once, visible to everyone — not an argument each caller passes.

### Worked shape

```rust
// In the module that needs a unit. It says what the program is -- its
// manifest (decision 0323) -- and nothing about how a unit is hardened:
// there is no way for it to say that.
let program = ProgramManifest {
    start: vec!["/usr/lib/atomos/atomos-dyndns".to_owned()],
    // A user of the moment unless it says otherwise, with no shell and no
    // home: every service gets its own. Not an option.
    network: Network::Internet,
    ..ProgramManifest::new("atomos-dyndns", "Tracks the public address")
};
let unit = systemd::Service::declared(program).wanted_by("multi-user.target");
systemd::install(rootfs, &unit)?;
```

versus what this paragraph exists to prevent:

```rust
// Forbidden: a module producing configuration source.
let fragment = format!("kind: systemd-service\nname: {name}\nexec: {path}\n");
engine.run_yaml(&fragment)?;
```

**Enforcement:** by construction for the first (roadmap M0.266): the operator's
file is read by the CLI, which hands the build its `Config`, and the product of
atomos-modules, atomos-modulekit and atomos-engine calls none of the
configuration's readers -- `atomos_config::project`'s, the variables' block,
`atomos_yaml`'s -- each refused there by its resolved path (§7a rule 17,
`clippy/refusals`). A module that writes a `[Unit]` or `[Service]` section
without going through the shared module fails the `contract` stage (§12 already
checks the directives, this checks the route).

### One way, no relocation

The owner's architecture principle (voice, 2026-12-15 ~21:40), for all of
atomos:

- **One way, no relocation.** A function runs in one place, by one code
  path. Configuration may change the source address -- a machine fetching
  its feeds directly from the publisher, or through a site relay acting as
  a plain mirror -- but never where or how the logic runs, and it never
  adds a variant path.
- **A second path only for a real gain**, and false assurance is no gain:
  re-signing the feeds at the Management Server was rejected on this rule,
  because the Management Server can itself sit behind an intercepting
  proxy.
- **No patchwork**: nothing that nobody can administer or develop.
- **One reader per format, and GLib's in GLib's processes** (the owner,
  2026-12-23 03:09): a format is read by one crate of atomos's, and a
  program that links GLib reads what GLib reads for it -- D-Bus by GDBus
  (decision 0150), a desktop entry, `mimeapps.list` and an entry's launch
  by GIO (decision 0342) -- through GLib alone, never by a reader of its
  own beside it.

### What the driver and the product both need

**A function both the CI's driver and the product need lives in a leaf
named in [decision 0200](docs/decisions/0200-the-ci-in-rust.md), never
twice** (the owner's "no separate worlds, shared code", D-20261224-0250;
roadmap M0.296). The driver links nothing of the product (0200), so the
function goes beneath both, into a leaf that depends on nothing of the
project's programs: `atomos-syscall-process` (a process's own calls),
`atomos-directories` (a person's directories, the XDG Base Directory
places among them), `atomos-error` (an error said whole,
and a JSON parser's fault, behind its `serde_json` feature), `atomos-cargo`
(Cargo's files), `atomos-crc` (the one CRC-32 and FNV-1a), `atomos-tsv` (every table of tab-separated
values), `atomos-output`, `atomos-debian`, `atomos-dns`,
`atomos-toolchain-file`, `atomos-epoch`, and `atomos-intake`, a leaf of
the same kind the driver links (roadmap M24.9); the calendar is `jiff`'s,
the workspace's one library of time. A leaf that is wanted and
not there yet is added to 0200's table in the change that needs it, with
its reason -- never a copy in the driver beside the product's own.

Where a construction can hold the rule, it does: `ci/owners.tsv` gives a
library's function to its leaf alone -- serde_json's `classify` to
`atomos-error` -- and Clippy refuses it elsewhere by its resolved path.
Where none can (a hand-written split of a line by tabs, a date computed by
hand), the leaf's row in `ci/formats.tsv` and review hold it.

### The architecture rules

The owner restated them on 2026-12-15 (~00:25, voice), for existing code
too:

1. **A checked dependency model of several layers.** What is needed
   requires what it needs -- a dashboard the Management Server, a module
   another module -- and atomos resolves and checks it, with the
   three-level rule for what is missing. Roles became modules on
   2026-12-16, and on one machine a module pulls in what it needs on its
   own; across machines nothing is placed automatically, and an error or
   a warning names the best-suited machine (Q-464).
2. **One kind of module, and the core apart from it.** Every module is
   atomos's, under the same rules, and the core build engine and its
   facilities are separated from the modules that use them -- a
   building-block principle. There are no external plugins and no
   WebAssembly (decision 0311, the owner, 2026-12-23): whoever wants more
   clones atomos and adds a module to its code, and the structure is kept
   clear enough that anyone understands where (the manual's *Add a
   module*). *(Changed 2026-12-23: this rule said internal
   modules and external plugins were the same thing.)*
3. **Build and cache order for the shortest build**: the order of the
   steps, of the cache and the parallelism are chosen for the shortest
   build of each project and configuration (§13's "The order is worked
   out, never written down").

*(Added 2026-12-20, reconciliation R-16: both stood until then only in
rows that cited them, never as a rule of their own.)*

## §5b Two levels: rich inside, curated outside

Every base module has **two faces**, and they are deliberately not the same
size.

| | The internal interface | The user's block |
| --- | --- | --- |
| Who uses it | Other modules, in Rust | A person, in YAML |
| How much it can express | **Everything the underlying thing can do** | The coarse decisions, and no more |
| What it optimises for | Sufficiency — anything a module might need | Being understandable at a glance |
| Example, for systemd | Every sandboxing, namespacing, capability and resource directive the unit format has | *Isolate this service: yes or no* |

### The outside is small on purpose

The configuration is meant to be read, not configured: large blocks graspable
at a glance, safe defaults, and only the coarse points adjustable. No
over-configuration — [§11b](#11b-the-surface-is-curated-not-configurable) is the
rule, and this is what it looks like in a module. A great deal is achievable;
much of it is simplified.

*Noted 2026-12-23 (roadmap M3.176):* "safe defaults" above is superseded
by [decision 0100](docs/decisions/0100-no-implicit-choices.md): there are
no defaults. What a block would have filled in is atomos's standard, never
written but to depart from it, or a choice written where it applies with
its recommendation ([the rulebook](docs/schema/rules.md#defaults-and-absence),
S-CLASS-1 and S-CLASS-7).

"Isolate this service" is one switch, not thirty directives passed through.
Somebody reading the file should be able to see what the machine will do
without knowing what `ProtectKernelTunables` is, and somebody writing it should
not be able to produce a combination nobody has tested.

### The inside is large on purpose, and that is not a contradiction

A base module is used by other modules, and they need very different things
from it. The one that runs the database, the one that shows a kiosk's page,
the one that keeps the address record current and the one that serves DNS all
want a unit — and they want different units.

**A base module that could only do the simplified user subset would undermine
[§5a](#5a-shared-logic-is-a-module-not-a-copy).** The module that needed the
directive the facade left out would write its own unit, and the standards the
shared module carries would stop applying exactly where they were needed most.
So the internal interface is rich from the beginning, not grown on demand: a
missing option there is not an inconvenience, it is a second implementation
waiting to be written.

### What does not have two levels

The **standards** ([§12](#12-the-hardening-maxim)). The hardening baseline, the
service user, the file conventions — those are built into the one
implementation and neither face can switch them off. A rich internal interface
is rich in what a service *is*, not in how much of the baseline it may skip.

So the rule reads in full: **everything the underlying thing can do, minus
everything the project has already decided.**

**Enforcement:** the `lint` stage's rules of `atomos-conformance` -- §12
baseline, the unit module's baseline matched to its page's table, and §12 one
unit writer -- and review. What review asks of a base module is
the inverse of what it asks of a user-facing field: not *which combinations
does this create*, but *which caller will have to write its own because this
cannot express what they need*.

## §5c Every round leaves less behind

The owner's rule (2026-10-18): **every round of work removes what is no longer
used** — code, crates, files, pages, tests of things that are gone — and looks
for what the architecture would do better, and does it. Old code is held to
the standards new code is held to. Something that can be struck or made
simpler is struck or made simpler, not left for a later round that never
comes.

**Enforcement:** `cargo-machete` and the dead-code lints for what a tool can
see; for the rest, the round's plan names what it took away.

**What is removed is gone by its structure.** A component atomos takes
out goes with its module, its dependency and the configuration's reader of
it, so that nothing is left that could take it again; a scan of the tree
for its name proves nothing the structure does not already hold (§7a rule
17, the owner, 2026-12-22). So
no table of removed components is kept: decision 0259 §14 reversed roadmap
M1.8's guard, and M0.84 deleted it with its tables. The configuration
reader's refusal of a removed key, naming the decision
(`schema::removed`), is no such scan: it says what the reader tells an
operator, and stays. A format read through a foreign library is
read by its one owner (§4, C-FORMATS-1), so it goes with its owner's
code, its library and its row, and no second reader of it is left; one
of atomos's own code is review's to hold so.

## §5d Code structure and conventions

The owner's standing rule (Q-339, 2026-12-10): **the codebase is structured
and uniform as a large, professional Rust project is** — the workspace and
its crates, the modules and files within them, names, and how code is
written and tested. One way for one thing. Where this section is silent,
established Rust practice decides — the Rust API Guidelines, the Rust Style
Guide, and what rustc, cargo and tokio do — and the rule it gives is added
here. Every rule below names its check, which is built in the slice of
M3.31 that brings the code to the rule; until then the rule binds review.
The house style of names that read as English sentences, and of comments
that are whole sentences, is kept everywhere and is not repeated rule by
rule.

### The workspace

1. **Every dependency is versioned once** (C-DEPS-2). The root manifest's
   `[workspace.dependencies]` names each dependency with its version, the
   workspace's own crates included; a member writes `{ workspace = true }`
   and adds only the features it needs. `fuzz/Cargo.lock` is refreshed in the
   same commit, and resolves every crate it shares with the workspace's lock
   at the workspace's version wherever Cargo counts the two compatible, so
   that a parser is fuzzed with the dependencies an image links (the deps
   stage holds it).
2. **A member manifest has one shape** (C-MANIFEST-1): `[package]`,
   `[package.metadata.atomos]` (the crate's place, and for a crate that
   builds a program its facts for atomos's one table of programs, §5's
   "Shipping"), for `atomos-cli` alone `[package.metadata.deb]` (the
   Debian package, decision 0069), `[[bin]]`
   and `[[test]]`, `[dependencies]`, `[dev-dependencies]`,
   `[build-dependencies]`, `[features]`, `[lints]`, in that order, keys sorted within each as the Rust
   Style Guide's "Cargo.toml conventions" says (C-FORM-1): in `[package]`
   `name` and `version` first, `description` last, the rest version-sorted
   between; in every other table -- an inline one, whose `features`
   stands before its `workspace`, and each `[[test]]` -- every key
   version-sorted, the guide's "Sorting" (`v8` before `v16`). `publish = false` is
   inherited from `[workspace.package]`. A crate's `description` is its
   sentence in the §5 table, word for word. A crate whose facts give its
   program a `role` -- an image may carry it -- or install it as
   `host = "command-line"` depends on `atomos-version`, the one answer to
   `--version` (decision 0068), or links `atomos-desktop-kit` and makes
   its application by the kit's `program::application`, which answers by
   it: its `main` ends in a call of its library that calls that function
   -- itself or through at most four functions of its module -- with a
   `static` of the kit's `Program`, as the compiler reads the code. A call
   is read where it is written: one in a branch that not every start
   takes counts as made, which reading the source cannot tell apart, and
   review holds; a start followed through four functions without the call
   is said as the rule's limit, not as a missing `--version`. A
   `host = "tool"` of the workspace's own need not. `[package.metadata.atomos]`
   says where the crate belongs (C-CRATES-3):
   `domain`, its place in the domain table -- `<domain>`, `<domain>/<group>`
   or `<domain>/<group>/<component>` -- and, where a decision renames the
   crate, `renamed`, its name after the move; its other keys are its
   program's facts. The table is `atomos_conformance::domains`, the one
   place that says each domain's sentence, its role (product, harness or
   tool, Q-597), the domains it reaches and the edges named past them
   (repo-structure §3.1 as refined by the coordinator's 12.7 of
   2026-12-22). The move into the domain folders (roadmap M3.82),
   `cargo xtask restructure` ([the CI](docs/ci.md#the-repositorys-move)),
   reads its map from these declarations and deletes them -- `domain` and
   `renamed`, the program's facts staying -- since from then on the path is
   the domain: a member in `crates/<place>/<package>`, its place a row of
   the table, declares no place, and one that declares a place there too is
   a finding. A crate made before the move declares its
   place as any other does: a branch begun before the move is carried over
   it by `restructure carry`, which places the crates the branch makes by
   their declarations and refuses a branch with a crate that declares none.
3. **A crate is product or harness.** `atomos-testkit` is the harness and is
   only ever a development dependency; what the product needs from it is the
   product's. `atomos-desktop-testkit` is the atomos Desktop's harness, built
   on `atomos-testkit` -- a harness may depend on the harness, whose
   timeouts it waits by (rule 35) -- and only ever a development dependency
   too (decision 0104). `atomos-test-harness`, the runner of the targets of
   `harness = false` (roadmap M3.224), is harness too: a development
   dependency, or a dependency of those two. So is `atomos-cyclonedx`, the check of a bill of
   materials against CycloneDX's own schema (decision 0119), and so is
   `atomos-report-oracles`, the check of `atomos test`'s reports against
   their formats' own specifications (decision 0277 §6).
   `atomos-frametrace`, the fluidity harness, which records and judges a
   trace, is harness too, never shipped: no crate of a build depends on
   it, the desktop's QEMU suites only as a development dependency, and its
   other dependents are `atomos-ci`, the CI's driver, itself never
   shipped, whose `cargo xtask frametrace` runs it (decision 0225), and
   the hardware test harness below.
   `atomos-hardware-harness`, the hardware test harness, is harness too:
   a program no crate depends on and no image carries, copied by `cargo
   xtask hardware` to a machine under test for one run (decision 0263).

**Enforcement:** the `deps` stage fails a version written in a member and a
`description` that differs from §5's table; its direction table
(`ci/dependency-direction.tsv`) names `atomos-testkit` for no crate but
`atomos-desktop-testkit`, and `atomos-desktop-testkit` for none, so that
it fails either harness anywhere else but under `[dev-dependencies]`; its
manifest check fails a table of dependencies out of the order of their
names.
These are the deps stage's rules C-DEPS-2 and C-MANIFEST-1 (`atomos-conformance`,
over the files the index holds); its rule C-CRATES-3 fails a member that
declares no place of the domain table, or one that is not the table's,
two members the move would give one name, a member in a folder that is no
place or named other than its package, and one that both lies in its
place's folder and declares it. The `lint` stage's rule `C-FORM-1`
(decision 0286) reads every member manifest as Cargo does, each key with
its place, and fails a table whose keys stand out of rule 2's order, naming
the order it computes. Beside them, the deps stage's job
`deps/binding` (`atomos-ci`'s `binding`) holds the generated bindings to
C libraries -- `atomos-openssl`'s and `atomos-pam`'s `src/raw/ffi.rs` --
to their one generator, `cargo xtask binding`, byte for byte wherever a
binding's inputs, the generator's own code or its library's headers
installed changed (decision 0261).

### A crate

4. **A program is `src/main.rs`.** There is no `src/bin/`. A `src/lib.rs`
   beside it holds what a fuzz target, an integration test or the
   workspace's own tasks (`atomos-manual-build`) must link, and its `//!`
   says which; for a command-line tool that is its whole run, which its
   tests link: its `main` reads its command line by its tree in
   `atomos-arguments`' model and hands over to `program::run` (`atomos`,
   decision 0285, on clap until M3.220; every program, M3.85). **A program's
   library is no other program's dependency** (C-DEPS-3), nor any crate's a
   build links but the workspace's tasks: what another needs of it -- a
   protocol, a record, a socket's place -- moves into the pure interface
   crate §5's direction names, `atomos-<service>-interface`, which the
   program and its consumers depend on alike (archreview-r3 R3-7). Nor is it
   another crate's development dependency: a test that runs the program end
   to end with its consumer is the program's own, the consumer a development
   dependency of it, and the vectors the interface crate's, which both sides
   run.
5. **A crate's documentation is its `//!` and its pages under `docs/`.** (C-RUSTDOC-1) No
   crate has a README. Every source file opens with the SPDX line and a `//!`
   saying what it holds. **A library shows how it is used** (learned from
   calloop, which shows one on each entry point and runs its guide's
   examples in its CI): the `//!` of every library crate -- a crate
   without a `src/main.rs` -- holds at least one example that runs as a
   doc test, starting from the type or the function a caller starts with.
   On this rule's day 95 of the 101 library crates held none; on
   2026-12-25 121 of the 130 (`ci/root-examples.tsv`).
6. **A crate root says, in this order**: its `//!`, the `unsafe` attribute of
   §3, then what else applies to the whole crate (a test target's
   `#![cfg(feature = ...)]`) (C-FORM-2). Lint levels live in
   `[workspace.lints]`, the one place they are set -- `missing_docs` among
   them, which every member inherits through `[lints] workspace = true` --
   so a crate root sets no level but §3's; a lint is suppressed on its item
   (rule 23).
7. **What a library compiles in is in its `data/`.** (C-DATA-1) Nothing but Rust is under
   `src/`. A crate reads nothing from another crate's `src/` or `tests/`. A
   fact a script under `ci/` needs as well is read by the script from there,
   and never written a second time in the script
   (`crates/atomos-engine/data/release-paths`, which the engine's build
   script and `ci/release-flags.sh` both read). **A table of data a
   published source defines is generated from that source, never written
   by hand** (learned from Microsoft Edit, which generates its Unicode
   tables from the Unicode Character Database): the generator and the
   source's version are named beside the table, and a test holds every
   row to the source, not a sample.
8. **Code two build scripts share is written once** (C-HELPERS-1), in a build-dependency
   crate of the workspace's own, named for what it holds: `atomos-epoch`,
   whose `Epochs` every build script that works out a cache epoch asks.

**Enforcement:** the `lint` stage's rule §5d rule 5 (`atomos-conformance`)
fails a source file of `src/` without its `//!` (a file another `include!`s,
where rustc refuses an inner doc, says it in a plain comment); the `deps`
stage's rule C-DEPS-3 (`atomos-conformance`'s `program_libraries`) holds
each crate any target links -- its build, its build script, its tests --
to what it is: a crate that links a program's library -- a member with a
`src/main.rs` -- is one of the workspace's tasks (`atomos-manual-build`),
or a debt of `ci/program-libraries.tsv`, each an edge older than the rule
that M3.262 moves onto an interface crate or into the program's own
tests; the `contract`
stage fails a `src/bin/`, a crate README and a non-Rust file under `src/`
but a property test's kept cases beside its own file (§5d rule 51); the
`lint` stage's rule of rule 7, atomos-conformance's `data_places`, fails a
path that reaches into another crate's `src/` or `tests/`, against
`ci/data-places.tsv`, which only shrinks and has held no file since
M0.164: what a crate needs of another's code it asks through that crate's
API, as the module contract asks `atomos-config` for the claims' ids and the
harness for the tests of other crates, each of which holds its own; and its
rule §5d rule 8 fails a `fn` or a `const`
two build scripts both define.
Stage 1's conformance rule `C-FORM-2` (decision 0286) reads every crate root
-- a library's, a program's, a build script and each test, bench and example
target -- and fails one whose attributes stand out of rule 6's order, and a
lint level a root sets but §3's.

Rule 5's example: the `lint` stage's rule C-EXAMPLES-1, §5d rule 5's
example (`atomos-conformance`, class T), reads each library's `//!` as rustdoc
does and fails a library without a fenced block rustdoc runs -- Rust,
and neither `ignore`, `no_run` nor `compile_fail` -- unless it stands in
`ci/root-examples.tsv`, a debt list of decision 0279 §5 that only
shrinks (roadmap M0.397); the `docbuild` stage's doc tests run it. That
the example starts from the type or function a caller starts with is the
review's. Rule 7's generated tables: stage 1's rule C-GENERATED-1 holds each
table's row of `ci/generated.tsv` to name its generator and, as
`source:`, the published source with every release it is read from,
the table's file to name each release in its first lines, beside its
mark, and the row to name the check that holds it to its source
(`held:`) or to stand as a debt. The test that compares every row of
each table with its source, not a sample, is roadmap M0.407; until then,
and that a table of a published source is a row at all, review holds
it.

### Modules and files

9. **A module with submodules is `foo/mod.rs`**, in `src/` as in `tests/`,
   where `tests/common/mod.rs` has to be it anyway.
10. **No source file is longer than 3,000 lines.** (C-LENGTH-1) A file that must be — a
    generated table — is named in `ci/long-files.tsv` with its reason; the list
    only shrinks.
11. **An item has one public path.** (C-SURFACE-1) A library declares its surface in
    `lib.rs`: a module is `pub`, and its path is part of the item's name, or it
    is private and its items are re-exported from the module that declares it
    -- the root, for a module of `lib.rs` -- never both for one item. A crate
    does not re-export another workspace crate's items; a caller depends on the
    crate that owns them. A foreign type in a public signature is re-exported
    once, at the root, with a comment saying why (`atomos_config::Spanned`).
    A crate whose modules are its vocabulary has `pub` modules and at its root
    only what `lib.rs` defines: access, accounts, acme, archive, attestation, authority-model, archive-read, compliance, config, confinement,
    cryptography, desktop-entry, dns, document-store, dyndns, engine, escl, etcd, hardware, image, init,
    kernel-modules, keyring, location, mdns, migrate, migrate-simulator, modulekit, modules, netlink,
    oci, oscal, paint, peer, permissions, portal, pppoe, qemu, reflect, scan, scand, secret, test-image, testkit, unbound-control, diagram. A crate with a small surface keeps its modules private behind the root: cbor, erasure, http, jinja,
    network-pppoe, output, provider-simulator, resample, settings, statistics, template, terminal-text. A crate may
    have a module of each kind -- vault's `authority` is `pub` beside a
    private rest, jsonpath's `iregexp` beside its query's private modules, device-simulator's `usb` beside its
    server at the root, cache's `arriving`, `collection`, `lease`, `roots` and
    `usage` beside its store at the root, reactor's `counts`, `sockets`
    and `steering` beside its engine at the root and its private rest,
    http's `client`, `server` and `forwarding` machines beside its messages
    at the root, matching's `usage` beside its matching at the root, ecosystem's `npm` beside its pins at the root, directories' `user` beside the
    base directories at the root -- and escl-simulator, font, https, ipp-simulator, revision, tui and version are one file each.
12. **A struct's fields are all public — a record — or all private — a type
    with an invariant.**
13. **Every item visible beyond its module** (C-RUSTDOC-2) (`pub`, `pub(crate)`,
    `pub(super)`) carries a `///`.

**Enforcement:** `clippy::self_named_module_files` and
`clippy::partial_pub_fields` at `deny` in `[workspace.lints.clippy]`;
the `lint` stage's rule of §5d rule 10 (`atomos-conformance`) counts lines
against the list; its rule of §5d rule 11 (class P) counts the public
paths of every item and module of a library -- its declarations' first,
then each re-export of each module a caller reaches, followed through the
re-exports it names, a module re-exported and a glob giving each of their
names one -- and fails each re-export that gives one a second; and it fails
any re-export of another workspace crate's item, and a foreign re-export
below a crate's root or without its comment. The paths are read from the
modules by `syn`, as rustc walks them; rustdoc's JSON, which lists them,
is nightly's alone (§2, decision 0279 §3); the `lint`
stage's rule §5d rule 13 (`atomos-conformance`) fails an undocumented item
visible beyond its module (a field is no item, and `missing_docs` holds those
a crate exports).

### Names

14. **One concept, one word, everywhere.** (C-NAMES-1) The glossary at the end of this
    section lists the word for each concept that has had two, and the
    abbreviations allowed (`fmt`, `str`, `uid`, `gid`, `pid`, protocol and
    format names); no other abbreviation is used.
15. **Identifiers are British English** (C-NAMES-1), as the documentation is — `-ise`,
    `-our`, `-re`, `-lled` — except a name another API or a program fixes
    (`Serialize`, `Authorization`, `canonicalize`, `qemu_img`), each on
    `ci/foreign-words.tsv` with who fixes it.
16. **Errors.** (C-ERROR-2, C-ERROR-3) A module's main error type is `Error`. A further error type
    beside it is named for its condition — `Unresolved`, `Malformed` — never
    with an `Error` suffix. An error value is bound as `error`; `why` only for
    a `String` reason passed on as a message, or for the value that fills an
    error's field of that name; nothing is bound as `e` or `err`, an error or
    anything else.
17. **Parsers are `read`.** (C-NAMES-2) A parser is `pub fn read(input) -> Result<T,
    Error>`, pure; its input is `&[u8]`, or `&str` where the format is text by
    its own definition (this amends §7's signature). A conversion that can
    fail only by "not one of these" is `FromStr`, its error typed. A function
    that cannot fail -- every input has a meaning -- is no parser, and is
    named for what it answers (`dyndns2::outcome`). A fuzz target `read_*`
    feeds a `read`. **A reader of a published grammar refuses at least what
    the grammar's reference tool refuses** (learned from libwayland's
    `wayland-scanner`, which holds the protocol's whole DTD and its own
    semantic refusals): one test per refusal of that tool, its oracle the
    tool's verdict (§7a rule 7, `reference`), so that what atomos accepts
    is never wider than the format's own definition.
18. **The word a variant is written with** (C-NAMES-3) in a file is `fn word(self) ->
    &'static str`. A value's one text for a person is its `Display`; `said()`
    is the sentence it gives the log beside it. No other names for either:
    no `as_str(self)` or `name(self)` for the word, no `shown`, `described`
    or `describe` for the text.
19. **A module that holds one configuration block** (C-NAMES-4) is named for the block's
    key, the same under `schema/`, `coherence/` and `expectations/`; a module
    there that holds no one block's logic is on `ci/cross-block-modules.tsv`
    with what it holds. A CLI subcommand is one module, named for the command
    (`testing` for `atomos test`, as the glossary says why). No two sibling
    modules differ only by inflection.
20. **The module name `tests` is reserved** (C-TESTCODE-2) for `#[cfg(test)]` code. A
    module that holds the operator's `tests:` block is `operator_tests`,
    under `schema/`, `coherence/` and `expectations/` alike; Jinja's `is`
    tests are `predicates`.
21. **A test is named as the sentence it proves.** (C-TESTCODE-1) No `test_` prefix; a test
    per case file or per module reads as a sentence too.

**Enforcement:** in `lint`, `atomos-conformance`'s rules of the names, read
from the files the index holds: §5d rules 14 and 15, beside the language check
of §1, fail an identifier with an abbreviation the glossary does not list
(`idx`, `msg`, `buf`, `cfg`, `err`, `img`), an `-ize` or `-yze` stem or an
American form (`color`, `center`, `dialed`, `armor`) that
`ci/foreign-words.tsv` does not cover, and an entry there that covers nothing;
§5d rule 18 an `as_str(self)` or `name(self)` that returns a `&'static str`,
and a `shown`, `described` or `describe` that returns text; §5d rule 19 a
module of `coherence/` or `expectations/` that is named for no module of
`schema/` and is not on `ci/cross-block-modules.tsv`, and two sibling modules
apart only by inflection; §5d rule 17 a function `parse` or `from_text`
visible beyond its module, and a fuzz target `read_*` that calls no `read`,
against `ci/parser-names.tsv`, a list of data whose stale rows fail and whose
debts expire (§10); §5d rule 16 bindings a value bound as `e` or `err`,
§5d rule 16 a `…Error` type name outside the tests, §5d rule 22 impls a
hand-written `impl Error` against `ci/hand-written-errors.tsv`, which only
shrinks, §5d rules 20 and 29 a module named `tests` without `#[cfg(test)]`,
and §5d rule 21 a test name of fewer than three words; and
`clippy::redundant_test_prefix` is at `deny`. Whether a `why` binds a
`String` the compiler alone knows, and review holds it. Rule 17's published
grammars: for the Wayland scanner, review: until M22.74
(07-scannerstrict); for every other reader, review: until M0.2
(01-standardsregistry).

### Writing

22. **A library's error is a type of its own crate** (C-ERROR-4, C-ERROR-5), made with `thiserror`,
    which says its cause once (§6) — but in `atomos-jinja`, which depends on
    nothing at all (decision 0030), and in `atomos-erasure`, which depends
    on nothing by its roadmap row (M23.9): each writes its one `impl Error`
    by hand, listed in `ci/hand-written-errors.tsv`. `String` and `&str` are never an error
    type outside `atomos-cli` and test code. There is no `type Result` alias:
    a `Result` in a signature the workspace writes names its error, both its
    parameters -- `Result<Vec<u8>, io::Error>`, not `io::Result<Vec<u8>>`;
    `Result<(), fmt::Error>` in a helper a formatter calls -- so that the
    error a function returns is read where it returns it, one spelling for
    one type (C-ERROR-1). anyhow's alias is no exception: `atomos-cli`
    writes `Result<T, Error>` with anyhow's `Error` imported. A foreign
    trait's implementation writes the signature its trait gave it
    (`fmt::Display::fmt` returns `fmt::Result`); the workspace's own traits
    are written in one form, declaration and implementations alike; test
    code is not held.
23. **A lint is suppressed with `#[expect(lint, reason = "…")]`.** (C-LINTS-1) `#[allow]`
    only where the lint fires in some configurations and not in others, with
    its reason; §3's seven `allow(unsafe_code)` stay as §3 words them.
24. **A derive lists** `Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord,
    Hash, Default` as needed, in that order, then `Serialize, Deserialize`,
    then every other crate's derive -- zeroize's `Zeroize`, `ZeroizeOnDrop`
    -- in the alphabetical order of its name, a path before it not counted,
    then `thiserror::Error` last. A `derive` inside a `cfg_attr` is a list
    of its own, in the same order (C-FORM-3).
25. **Imports are three groups**, a blank line between and none inside one:
    `std` (and `core`, `alloc`); external and workspace crates; `crate`,
    `super`, `self` and what the file itself declares -- a test's `common`, an
    enum whose variants a function imports. Re-exports (`pub use`, whatever
    its visibility) come after them, as a fourth. A scope's imports -- a
    file's, a module's, a function's -- stand together, one run, with nothing
    but attributes and comments between them. Within a group rustfmt's
    sorting stands (C-FORM-4).
26. **`#[non_exhaustive]` is not used** (C-FORM-5) inside the workspace: an exhaustive
    match is how a new variant is found everywhere it matters. Nor is
    `#[macro_use]`: a macro is re-exported after its definition with
    `pub(crate) use` and imported by its path, as any item is. An
    `unreachable!` says in its message why the code cannot get there.
27. **A program inside an image writes a journal line through one function** (C-HELPERS-2),
    `say(Priority, …)`, with the priority named, and nowhere else -- its
    own, `#[track_caller]`, over `atomos_journal::say` or a
    `&mut dyn atomos_journal::Journal` it hands through its code, so that
    every entry reaches journald with its fields and its caller's place, and
    an entry that matters is an instance of the catalogue's message
    ([decision 0256](docs/decisions/0256-one-standard-of-logging-and-diagnosis.md)).
    A test reads what a program said through the journal's one recording:
    a program that hands its journal through its code is handed, by a test
    that reads its entries, an `atomos_journal::Recording`, which keeps each
    entry's message, priority, text, fields and line for the test to match
    by the catalogue's message (decision 0256 §2), or, where the program
    runs on another thread, an `atomos_journal::Sending`, which hands each
    entry, kept the same way, to the test's channel as it is said; a test
    that reads none may hand any `std::io::Write`, which takes the entries
    as text (decision 0256 §1, amended 2026-12-27). The tests that still
    read a writer's text are a counted debt that only shrinks (291 call
    sites in 20 crates on 2026-12-27, the amendment's count), paid by the
    block that seals `Journal` (roadmap M7.70). An app whose window test runs it in the
    test's own process says through the process's journal, which the
    desktop's harness gives a place of its own first
    (`atomos_journal::say_to`) that keeps a `Recording`, and the test waits
    for the entry by `atomos_desktop_testkit::journal::awaited` -- by the
    catalogue's message, its text, its priority or a field of its own --
    which fails with everything said when it does not come. A window test
    named for something its app says, said, told or warned of, where the
    app says it to the journal, asserts that entry (the block saidtests).

    **Enforcement** of the window tests' entries: the lint stage's
    repository rule (`atomos-conformance`, decision 0200), C-TESTCODE-7
    (§5d rule 27 said). It reads every Rust file of a test target the desktop's harness
    runs, as §5d rule 44 deadlines does, and fails a test -- made by
    `Test::new` or `Test::ignored`, or by a function of the target that
    hands its parameters to them -- whose name has the word `said`,
    `told` or `warned` and whose body, a function or a closure, neither
    calls `journal::awaited`, `journal::count` or `journal::recorded` nor
    calls a function of the target that does, or hands one on as a value,
    unless `ci/said-tests.tsv` lists it by its crate, its target and its
    name, with why: a test whose word means what the window shows, a peer
    is sent or a check reports, not a journal entry. Each row is a debt
    the list's roadmap row ends -- the test named for what it checks, or
    its entry asserted -- so the list only shrinks, and a row that names
    no such test any more is a finding. A test whose name is no string
    literal, or whose body is neither a function's path nor a closure, is
    a finding too (fail closed). Beyond the reading, and held by review: a
    function kept in a variable of another name and called through it, and
    an entry asserted through a journal a program is handed (the
    greeter's), which the list names.
28. **A helper two modules need is written once** (C-HELPERS-3), in the lowest crate both may
    depend on. Where §5 leaves no crate both may reach, a widely used crate
    that does exactly that (§4, `hex`) is taken; where none does, a leaf
    crate of the workspace's own, named for what it holds — never `util` or
    `common`.

**Enforcement:** `clippy::allow_attributes` and
`clippy::allow_attributes_without_reason` at `deny`; stage 1's conformance
rule `C-ERROR-1` (decision 0286) fails a `Result` of fewer or more than two
parameters in a signature of a function, an inherent method or a trait's
method outside the tests, and in an implementation of the workspace's own
trait, naming the form that says its error; in `lint`,
`atomos-conformance`'s rules §5d rule 22 strings fail a `Result<…, String>`
or `Result<…, &str>` in non-test library code against
`ci/string-errors.tsv`, which only shrinks, §6 causes an error whose
message prints what it returns as `source()`, and §5d rule 27 and §5d
rule 28 a journal priority written as the digits `<N>` at the
start of a string, an `eprint!` of the keyring, `atomos-dyndns` or the
login daemon outside its `say` (rule 27), bytes written as hexadecimal by
hand -- a format of one byte as two digits and nothing else, a table of the
sixteen -- and the kernel's mount table named outside `atomos-mounts` (rule
28); C-LINTS-1 (§5d rule 23) fails an `allow` or an `expect` without its reason -- an
`expect` and one a `cfg_attr` applies too, which Clippy's lint does not hold
-- and §3's `allow(unsafe_code)` without its comment; C-FORM-5 (§5d rule 26) fails
`#[non_exhaustive]`, `#[macro_use]` and an `unreachable!` without its
message; and C-FORM-3 and C-FORM-4 (§5d rules 24 and 25) fail a derive list out of rule 24's
order and an import out of rule 25's groups, read from the syntax tree of
every Rust file the index holds, and
`cargo xtask ci --fix` mends what they find, then runs `cargo fmt`: rustfmt
leaves a derive list as written, and its `group_imports` is unstable, which
§2 rules out. Before it writes a file or starts rustfmt, the fix looks at
every symbolic link of the working tree where its Rust is, whatever its
name and whether Git tracks it, ignores it or neither -- everything beneath
the crates and the fuzz targets, as the file system holds it, and each
directory above them -- and each is the `unsafe` rule's finding
(`atomos_conformance::linked_sources`, the rule's own function): the fix
names it and ends in 1, writing nothing and starting no rustfmt, which
follows a linked module, a linked directory of them or a `#[path]` to
whatever they point at. It reads every file before it writes one, and
opens each beneath the repository's root through no link, to read it and
again to write it (`atomos_syscall_process::file::openat2`,
`RESOLVE_BENEATH` and `RESOLVE_NO_SYMLINKS`).

### Tests

29. **A source file has at most one test module** (C-TESTCODE-2), `#[cfg(test)] mod tests`,
    its last item; topics are nested modules inside it; its imports are named,
    never `super::*`.
30. **A helper two test files of one crate need** (C-TESTCODE-3) is in `tests/common/`, a
    topic a file of its own there. A helper two crates' tests need is in
    `atomos-testkit`, unless the testkit depends on the crate.
31. **A test's directory is a `tempfile::TempDir`**, made under
    `CARGO_TARGET_TMPDIR` in an integration test. No test writes its own drop
    guard. A socket the test binds there is bound through the directory's
    descriptor, `/proc/self/fd/N`. Where another program binds a socket by
    its path, the code under test binds or connects to one at a path it is
    given, or a path the test reads back whole would be cut, the directory
    is `atomos_testkit::shallow::directory` instead -- in the system's
    temporary directory, with room for a socket's name, which every party
    reaches by its path -- and a comment says why ([decision
    0052](docs/decisions/0052-tempfile.md)). A target of window tests whose
    app puts files in the person's trash through GIO makes its tests'
    directories under the harness's home, `glib::home_dir()`, instead: GIO
    takes the home trash only for a file on the home's file system, and for
    one under `target/tmp` the trash of that mount, or none, as the machine
    and its user decide. A test of a deletion where no trash is kept makes
    its directory under `/dev/shm`, a mount GIO counts as the system's own,
    and asserts GIO's answer there, `NOT_SUPPORTED`, first. A test that
    needs a second file system for atomos's own judgement -- a move across
    file systems, a file refused for lying on another than the trash --
    makes its directory under `/dev/shm` too, and asserts first that its
    device is not that of the directory it is compared with (the test's
    directory, or the harness's home for a window target); it never takes
    the system's temporary directory or the target's for one, since on a
    host they may lie on one file system with the test's directory and the
    harness's home (the release host's do, on purpose; 2026-12-27). Where
    the code reaches a socket in a directory deeper than an address holds,
    rule 40's way, the test makes it deep on purpose
    (`atomos_testkit::qemu::deeper_than_an_address`).
    No socket's address depends on where the checkout lies: the coverage
    stage builds its tests -- all of them but the property tests, the
    oracles and the QEMU tests -- in a directory deeper than an address
    holds, so that a socket below `CARGO_TARGET_TMPDIR` fails its test in
    every checkout; and the mutation stage's temporary directory, which
    holds its copies of the workspace, is a short one of its own under
    `/var/tmp`, never in the build directory. A QEMU test's directory is
    `atomos_testkit::qemu::workspace()`, under `/var/tmp`, named by the test
    itself -- digits of its checkout, and of the source file that asks, its
    test program and its own name, never a name its author chose -- so that
    no two tests share one (two named alike built into one, 2026-12-22),
    and locked for as long as the test holds it, so that no two runs share
    one either; a test of several machines gives each a directory of the
    workspace (`Workspace::directory`). A failed test's workspace is kept,
    and the file beside it, `<directory>.test`, names the test. Passed or
    failed, the test keeps its record (`atomos_testkit::evidence`): its
    phases' times and its machines' consoles, bounded and with every secret
    withheld, in the run's evidence; what the harness cannot tell is a
    phase a test marks itself, `evidence::phase`. A QEMU test takes its
    workspace first, before it fetches its parts or does anything else
    that takes time, so that the record holds it. A QEMU test acts on a
    machine's session -- a desktop's or a kiosk's: an app started, the
    screen read for what the session shows, input driven, a login over
    SSH -- only once the claims the machine runs at boot are told: one of
    them, `layers:lower_layers_serve` (decision 0152), stops the session
    and starts it anew, and a test that acted before would fail as if the
    session were at fault (roadmap M0.455). The wait is
    `Machine::claims_told`, which fails naming that claim and answers
    `atomos_testkit::qemu::ClaimsTold`, a proof nothing else makes; every
    session value the desktop's and the kiosks' constructors hand out
    (`DesktopMachine`, `alarms::Desktop`, `realtime::Seated`,
    `OneProgram`, `session_scope::Kiosk`) holds one. A test that watches
    the boot from power-on holds the machine as `qemu::PoweredOn`, which
    hands the session out through that wait alone (`PoweredOn::session`)
    and the machine meanwhile as `qemu::Watched` alone: what it said, its
    screen and QEMU's process, read, never driven. `compile_fail` doc
    tests hold that no test makes the proof, takes the machine out of
    `PoweredOn` without it, or presses a key through `Watched`. Not held
    by the types: a session's machine a test starts by `Machine::start`
    of its own (the kiosk page test waits through `claims_told` all the
    same), the login fixture's machines (`login::a_machine_to_log_in_to`,
    which waits for the summary itself), and the helpers that act on a
    session, which take its machine, port and key.
32. **A test's inputs are in `tests/fixtures/<topic>/`; its goldens in
    `tests/golden/<id>/`** (C-HELPERS-4), blessed only by `ATOMOS_BLESS=1` -- but for a
    golden the manual shows, which is its listing's file under
    `manual/listings/`, the only place the manual includes from (a new
    project's `AGENTS.md`, in the tutorial's project) --, through one
    compare-or-bless: a test hands its output to
    `atomos_testkit::golden::held`, or to `held_by` where it judges two
    outputs alike that are not the same bytes (a picture within its slack,
    a set in another order), and keeps no reading, writing or difference
    message of its own; a difference is said as `diff -u` says it, by the
    workspace's one difference (`atomos-diff`), and a golden that is not
    there is refused unless blessing. Only that module reads the variable
    (`golden::Mode::asked()`), and only the harnesses' own compare-or-bless
    -- a picture's, a translation catalogue's -- names a mode and takes it
    through to `golden::compared`; no test compares a golden file it reads
    in an assertion or by `==` (C-GOLDEN-1, §5d rule 32 blessing). A file an oracle
    test makes with another program -- GLib's compiled schema and resource
    bundle (decision 0109, `atomos_desktop_testkit::compiled`) -- is that
    test's golden, blessed so, and made by no script. A machine a test starts is handed nothing of the
    test's environment (`atomos_testkit::run::cleared`). A golden is blessed
    only from what the code settles in: a picture that differs as the
    machine is quick or slow is a fault to find before any blessing (the
    Document Scanner's turned page was blessed in the cell of the page
    upright, as its view was never told of the turn; 2026-12-23). A blessing
    run holds each output to its golden as a run that does not bless holds
    it, and says what it found; it then writes every output that is not its
    golden byte for byte -- a reference picture within the test's slack
    too, the count still said at the slack -- so that every golden is one
    real output, never one assembled from several or kept from an earlier
    run. A reference picture
    that a drawing does not match keeps the drawing, its reference and
    where they differ in the CI driver's run (`atomos-pictures/` of
    `ATOMOS_CI_RUN`, `atomos_desktop_testkit::picture::Kept`), each test
    under its own name, as a window target's tests share one process; a
    run keeps those of its first 40 failed comparisons, 64 MiB at most,
    and counts and names the rest in `beyond-the-bound.txt` (M0.254). A
    gate brings them home with its evidence: a picture that differs only
    under a gate's load is read from them, never guessed at. A fixture's
    generator sits beside it as `make-fixtures.*` only where no test can
    make it -- a foreign writer's output, a capture of another program --
    and a fixture a test can make is that test's golden. A screen kept from
    a QEMU run is evidence, which no generator makes again: it has its
    source beside it instead, `<name>.source.txt` with the lines `commit:`,
    `test:`, `run:` and `date:`, and the rule holds that for every picture
    under a `tests/fixtures/desktop/` without a generator. A file atomos writes for
    a program of its own to read is made by the writer the product uses,
    never written by hand: a build's record is begun with
    `atomos_engine::manifest::Manifest::of` -- the one way `atomos build`
    begins it too -- and written with `.json()`, and a test of a reader on
    what no build writes changes the value so made. A field the writer adds
    then reaches every test (stage 3 at 0dd5b3f5 found a record written by
    hand that said nothing of what its image needs, and the installer
    refused it). Every YAML file outside `fuzz/` lies beneath a place of
    the YAML differential -- `PLACES` in atomos-yaml's `tests/corpus.rs`,
    each `"../../<path>"`, the one list the test reads its files through
    and its trigger (M0.27) -- so that `make-fixtures.sh`, which freezes
    every YAML file outside `fuzz/`, freezes its readings anew with no edit
    by hand (M0.183); a new YAML file elsewhere names its narrowest
    directory there. **Enforcement:** the lint stage's repository rule
    C-YAML-1 (`atomos-conformance`, decision 0200), over the index;
    `tests/repository.rs` holds the working tree's crates to it alike.
33. **A test that asks a program** (C-TESTCODE-4) is `#[ignore = "an oracle: needs
    <programs>, and the mechanism stage runs it"]`, word for word, and sits
    with its topic: there is no `*_oracle.rs`. The one other reason is a
    measurement's, run by hand: `"a measurement: run it with --ignored when
    <when>"`; a test ignored for anything else is on `ci/ignore-reasons.tsv`
    with why, a list that only shrinks. A budget of processor time (rule
    45) is ignored in the build measured for coverage alone, and with its
    one reason: `#[cfg_attr(coverage, ignore = "a performance budget:
    judged in a build not measured for coverage")]`; no other test is
    ignored there, and none under another condition but a feature's in
    a file the feature's rule below reads, a crate's `tests/` but its
    goldens. The
    check reads libtest's attributes; a `harness = false` target's
    `with_ignored_flag`, and so `atomos_testkit::budget::trial`, it does
    not read yet (roadmap M0.309). **A test that needs something outside
    the machine** is behind the feature named for it — `network`,
    `qemu`, `kms` — once per file with `#![cfg(feature = "…")]`, or by
    `required-features` for a `harness = false` target. A measurement that
    asks services outside the host is behind `real-world` besides its
    `#[ignore]`: a feature no gating stage runs, since a gate's verdict
    never depends on the world outside (§7). clippy compiles it with every
    feature; stage 3's `measurements` stage runs it, rather than a hand,
    with `--ignored`, recorded and never failing the tier (§10), from the
    one module of atomos-cli's acceptance target the feature brings,
    `real_world`; the target's other measurements are a person's waits,
    taken by hand on a quiet machine reserved for them (rule 45). One
    measurement is run as a gate (decision 0270, REQ-CI-607):
    atomos-password-policy's `the_shipped_lists_are_built_from_their_sources`,
    which stage 3's `mechanism` stage runs with `--ignored` over the pinned
    sources of the lists of compromised passwords, fetched where its cache
    lacks them and each held to its SHA-256; a source it cannot have fails
    it, never a skip -- a list whose sources are gone is no list a release
    can show to be what it says. One that must
    reach a crate's private items — atomos-syscall's `kms` tests make the
    buffers they scan out through its `raw` module — is a module of the
    file's `mod tests` behind the same `#[cfg(feature = "…")]`, and so
    are the private helpers only it calls. **A test whose program asks
    the world by itself** -- `atomos validate` asks every resolver a
    configuration names whether it answers -- runs in a network of its
    own: its target is `harness = false`, and its `main` is
    `atomos_testkit::network_namespace::run`, which enters a user and a
    network namespace before any thread is made, the loopback alone, with
    the testkit's stand-ins answering at the addresses the program asks
    and no route beyond them. The program's own probe runs and always
    says the same; a switch in the program or a filter on its output is
    never the way (the documentation's transcripts, red by chance in nine
    lanes, 2026-12-23). And every test program a gate runs runs in a
    network of its own (the CI's runner, `atomos_ci::programs`): a user
    and a network namespace made as it starts, the loopback alone, no route
    and no capability -- so that a test that reaches past the machine fails in
    the gate that adds it, every time. The steps of the tests behind
    `network` alone run on the machine's network, recorded so by
    `ci/legacy.sh`; a test that needs the machine itself -- its other
    users, its set-user-ID programs, its own cards -- is listed in
    `ci/machine-bound.tsv` with why, and runs there alone where a step
    asks for it. **What a test sends, serves or sets beside its oracle is
    Rust's** (roadmap M0.247): a stand-in server -- the testkit's devices
    and its dyndns2 provider, `atomos_testkit::dyndns2` --, a file's
    extended attributes by atomos-syscall, a library's answer by its safe
    binding in the tree, an address a job is told read from what it says.
    Python runs in a test where Python itself is the oracle -- Jinja2
    (atomos-jinja) and CPython's case folding (atomos-matching), these
    alone -- and reaches a library through Python in these places alone,
    each a bridge because no safe binding in the tree has the call, which
    `unsafe` would make outside the crates §3 names, and each with the
    roadmap row that removes it once a binding has the call: the Text
    Editor's statistics oracle (atomos-text-editor-model's
    `tests/fixtures/statistics/oracle.py`) on Pango's
    `pango_get_log_attrs`, which pango-rs does not bind (pango-sys
    declares it), M0.421; and the Text Editor's path oracle beside it
    (`tests/fixtures/path/oracle.py`), upstream's `editor-path.c` line
    for line on glibc's `wordexp`, which no binding in the tree has, and
    on GLib's `g_path_is_absolute` and `g_build_filename`, which glib-rs
    does not bind either, M0.422. No other test reaches a library
    through Python: a call no binding has is the owner's to rule on, with
    the row that removes it. The network oracles' senders and listeners
    -- `packets.py`, `listen.py`, `flood.py`, and the inline `python3 -c`
    of their shell harnesses and of `rule_evaluation.rs` -- stay Python
    until M0.416 makes them threads of the tests' own programs. A program
    of atomos's still written in Python -- the behaviour catalogue's
    generator, the CI's scripts a test sources -- is tested as what it is
    until its port, and a fixture's generator, run by hand and its output
    committed, is no test.
34. **A property test runs its tier's case count**, set by `ci/legacy.sh`
    through `ATOMOS_PROPTEST_CASES` (until a tier sets it, proptest's own
    default, 256), which the testkit's configuration reads (rule 51) --
    never through proptest's own `PROPTEST_CASES`, which proptest lays over
    every block and so over a test's own count too; a test sets its own
    only with `atomos_testkit::properties::with_cases(n, why)`, which takes
    the count together with its reason, so that no count is written without
    one and a blank reason fails the test. Proptest's own `with_cases` is
    refused everywhere else by its row of the owner table (§7a rule 17),
    Clippy's `disallowed-methods`. Not held yet: the configuration written
    by hand, as a struct or a field set on the one `with_cases` hands
    (M0.403). A float is drawn from a range by
    `atomos_testkit::floats::within`, an integer scaled onto the range,
    never by the range itself: proptest 1.12.0's sampler of a range of
    floats fails its own debug assertion at random, before the test's body
    runs (the Image Viewer's model, 2026-12-23). The assertion compares a
    draw's overshoot below the lower bound with a step that is negative
    wherever the lower bound is the lesser in magnitude
    ([measurement 0361](docs/measurements/0361-proptest-s-sampler-of-a-float-range.md):
    which ranges meet it, how often, and a seed that reproduces it). The
    defect is reported upstream (proptest issue 683), and its fix is in no
    release; a proptest release that holds it ends this rule's reason, and
    the rule and `floats` go with the upgrade. The signal is a test:
    `atomos-testkit`'s target `proptest_float_sampler` draws from
    proptest's own sampler until the defect shows, and fails, saying what
    to remove, the day the lock takes a release that holds the fix; its
    file is the rule's one exemption.

    **Enforcement:** of the case count, the owner table's row; of the
    float, the lint stage's repository rule (`atomos-conformance`,
    decision 0200), C-TESTCODE-6 (§5d rule 34). It reads every Rust file of the crates and
    the fuzz targets but the tests' fixtures and goldens and that one test's
    file, and fails a range
    with a float bound -- a float literal, a path through `f32` or `f64`, a
    cast to either, a float constant of the file -- where proptest takes it
    for a strategy: a binding of `proptest!` or `prop_compose!`, an argument
    of `prop_oneof!` or of a call of proptest's, a strategy method's receiver
    or flat-mapped closure, what a function that returns a strategy returns.
    Beyond the reading, and held by review: a bound whose type only the
    compiler knows, and a range handed to a function of the test's own that
    makes a strategy of it.
35. **A timeout is a category**, one of the testkit's named durations, never
    a literal; a test without one gets the strictest (§7). A category's value
    is never shorter than a bound a test of it had: a test that passes is
    not slowed, and one that fails may take up to its category's value to
    say so. This holds by construction for every timed wait the standard
    library offers: each takes a `Timeout`, never a `Duration`. A value on
    a channel, a
    change a condition variable is told of and a connection are waited for
    through `atomos_testkit::waited` -- `received`, `notified`,
    `connected` -- and the standard library's timed waits, which take any
    duration -- `Receiver::recv_timeout`, `Condvar::wait_timeout`,
    `wait_timeout_while` and `wait_timeout_ms`, `TcpStream::connect_timeout`
    -- are refused by their rows of the owner table everywhere but there,
    in a product that keeps a bound of its own and says why in an `expect`,
    and in the kit's own machinery that waits for the rest of a bound the
    code keeps (§7a rule 17). The kit's own waits take a category too:
    `processes::ended_within`, `watched::until` and `made`,
    `heard::awaited`, `received::Received::refused_within`, the QEMU
    machine's `until`, `waiting_for`, `finished` and the rest, and
    `atomos_desktop_testkit::wait::until_within`. A window -- nothing to
    arrive within a while -- is no timeout: it is written as the event it
    waits for (rule 44), or kept as a pause's debt in `ci/pauses.tsv`.
    Every program a test runs to its end -- `atomos`, which
    derives keys, builds and signs, and every program of the system a test
    asks -- is run by `atomos_testkit::run` (`Run`, or the `output` and
    `status` of `run::command`'s `Command`, which speaks the standard
    library's words), its category counted on its own time -- the
    clock less what each of its threads waited for a processor, added --
    not on the clock alone: a category bounds what the program does, not
    the machine's load, and the clock still ends the wait, at ten times the
    category and ten minutes past it at the most. One that overran says
    its delay accounting -- major page faults, the time it waited for
    block I/O, what it had in swap -- so that a wait for memory or a disk,
    which counts as its own, is read rather than guessed. A program a test
    drives while it runs is waited for to its end by
    `atomos_testkit::run::ended` and reaped by `run::reaped`, read to its
    end by `atomos_testkit::run::finished`, or ended at once by
    `run::stopped`, on the same terms. The standard library's own waits for
    a program's end -- `Command::output`, `Command::status`,
    `Child::wait_with_output`, `Child::wait`, and `Child::try_wait`, which
    a loop makes a wait by the clock -- have none, and the owner table
    refuses them outside a product's own child and the kit's machinery,
    each of which says why in an `expect` (§7a rule 17). Not held by any
    check yet, each a row of the roadmap: a wait a test writes itself as a
    loop to a deadline of `Instant`s, and a verdict by the clock (rule 45;
    M0.386); and a started program's pipe read to its end, which waits as
    long as the program holds it (M0.401).
    This is a mechanism, not a cause found: reproduced on one processor
    beside forty busy loops, `atomos admin init`, an Argon2id derivation
    of a second and a half, waited out the 60 s of `Timeout::Start` for a
    processor and failed as a program that never ended; the gate's run
    that failed so is not explained by it -- its five to seven programs a
    processor predict about ten seconds, and its swap was full
    ([measurement 0123](docs/measurements/0123-a-close-is-not-the-moment-and-a-timeout-is-the-program-s.md), Q-536).
    A process a test waits on for something else -- an answer on its
    channel -- is waited for by an `atomos_testkit::run::Bound` set on it,
    each poll given the bound's rest, and its end on its pidfd beside the
    answer, never the answer alone: a datagram socket whose peer closes
    wakes no poll, and a picture helper ended before its first frame was
    waited out for the clock's half minute and said only that nothing came
    (M0.216). Which thread's wait counts where one sleeps on another -- the
    picture helper's first thread on the bands of its resize -- no one
    outside the program can tell, so every thread's does: the own time is
    the clock less what each thread of the process waited for a processor
    (`/proc/<pid>/task/<tid>/schedstat`), added. Waits that overlapped are
    taken away as often, so no overlap makes the own time more than the
    truth -- a band kept from its processor does not make its program
    overrun. The limit, plainly: while a program's threads are runnable and
    wait for processors, its own time may not grow at all, so a program with
    many runnable threads on a loaded machine -- one whose threads spin on
    one another among them -- is bounded by the clock's ceiling alone, not
    by its category; with processors to spare the category holds as strictly
    as the clock (M0.380). The kernel adds a wait to a thread's count when
    it ends and drops the count with the thread, so the bound looks at every
    thread at least every `run::SAMPLING_PERIOD`: a thread that ends takes
    with it at most what it waited since the last look; and where the bound
    is met, a wait still under way -- a runnable thread no look has seen on
    a processor since an earlier one -- is counted from that look before the
    verdict, the longest such span, the stricter side. A wait on another
    process -- one the program started, or the test's own thread, as a
    traced helper on the tracer's listener -- is as strict as the clock.
36. **A file a test starts is written by a process of its own** --
    `atomos_testkit::executable::write` -- never through a descriptor of the
    test process; so is a file the test hands a program to start. Every
    program another test thread starts is a fork that carries a copy of each
    open descriptor until it executes, and a file held open for writing
    cannot be executed: started in that window, it fails as busy (ETXTBSY),
    and the verdict is the harness's, not the code's (rust-lang/rust#114554).
    `O_CLOEXEC` closes the copy only at the exec, and a rename moves the
    name, not the file the copy holds; the testkit's module says why each
    falls short. A program a test needs from the system is read and written
    the same way, not copied -- or copied alone by
    `atomos_testkit::executable::alone`. Every other mode a test gives, and
    every file it copies, goes through `atomos_testkit::mode`, which fails
    the test that gives anything but a directory an execute bit, or copies a
    program: a file the test process makes is never one a fork can start. A
    file a test has another process hold open for writing is opened by that
    process itself, never handed it as a descriptor of the test process:
    every fork made while the test held that descriptor holds the file too,
    and it stays busy past the holder's end
    ([measurement 0242](docs/measurements/0242-the-testkit-s-busy-file-flake.md)).
    Outside the tests, a process writes a file it starts before it has a
    thread that forks, and a comment says so.
37. **A server a test starts listens on a port proven its own.** A port
    found free -- bound to port 0, read, and given up -- is free only while
    it is read: the kernel may hand it to another test's server before this
    one binds it, and a client then asks the wrong server (QA, 2026-12-14).
    A server that binds port 0 itself and says the port it got is told port
    0 and read: `openssl s_server -accept 127.0.0.1:0` and its `ACCEPT`
    line, as atomos-cryptography's test server has it. That form is proven
    by construction -- the kernel picks the port at the server's own bind,
    and no table is read -- and is preferred wherever a server has it. So is
    a server in a network namespace of its own (`unshare --net`), which no
    other test shares and the test's client enters: nothing else binds a
    port there, so a fixed one is the server's -- the Kea and Unbound
    oracles of `atomos-modules/tests/networks.rs`. A server in the test's
    own namespace that must be told its port -- `sshd`, Unbound, busybox's
    `httpd`, QEMU's forwarded ports -- is started by
    `atomos_testkit::listening::started`, which holds for any server: it
    hands the server a candidate, told `127.0.0.1`, and returns once the
    kernel says, at one look, that the server is in the test's network
    namespace, that every socket on the port that takes what a client sends
    to `127.0.0.1` is one of the server's own descriptors, and that there
    is one -- read from the kernel's socket diagnostics
    (`atomos_testkit::sockets`), which list every socket bound there for the
    whole of the look and say whether an IPv6 socket takes IPv4, where the
    tables under `/proc/net` skip a row now and then and cannot say it: a
    system service's IPv6-only socket on the same port number was taken for
    another's (2026-12-18). A server that could not be started, ended, or
    found another's socket there is stopped with what it started and
    started again on another, each attempt said with its cause -- the error
    its start returned, the status it ended with. A candidate is a number
    drawn at random from the unprivileged ports outside the kernel's own
    range (`ip_local_port_range`), never by binding a socket: no socket
    bound to port 0 and no connection is given it meanwhile, and no copy of
    a socket of the test's holds it -- a port found free by a socket bound
    and closed was held by the copy a fork another thread made carried until
    its program executed (rule 36), and five candidates in a row failed so
    (2026-12-18). The process it is named
    is the server itself, never an `unshare` or a shell before it: without
    `--fork` and with `exec` the server keeps the process the test started;
    behind `--fork` it is that process's child. No fixed sleep stands in
    for "listening", and a client that connects proves nothing. The module
    says what the proof does not cover: a socket the kernel lets be shared
    (`SO_REUSEPORT`, a datagram socket's `SO_REUSEADDR`) is proven for the
    moment of the look. A port that is to
    refuse is `listening::refusing`, held bound, never listening and closed
    on `exec`; a port that is to refuse a datagram is
    `listening::refusing_datagrams`, held bound and connected to the
    discard port, so that the kernel answers anybody else's datagram with
    port unreachable; code under test in the test's own process that binds by
    number and says when it cannot takes `listening::candidate`, and is
    asked again on another candidate when it says so. A test whose sockets
    share a port a protocol fixes -- a device that sends from its group's
    port, a client that hears on it, a socket at a group's address or at
    every address that `SO_REUSEADDR` lets another share -- runs
    `atomos_testkit::network_namespace::isolated`: the test's binary run
    again for that test alone in a network namespace of its own, the
    loopback up, the test's user mapped to itself and every capability given
    up, where the protocol's own port is the test's at every address at
    once. A candidate is no such port: the test binary's own network holds
    every test of the binary and the programs they start, another of which
    may draw the same number or bind it at random -- Unbound's outgoing
    queries take any unassigned port above 1024 (`unbound.conf(5)`,
    `outgoing-port-permit`) -- and atomos-testd's multicast probes failed so
    (`AddrInUse`, 2026-12-26). `listening::candidate` is refused by Clippy
    but where `ci/owners.tsv` grants it, and a test binds no port written in
    its code -- a number, a constant, a constant's `port()`, `address:port`
    as text, directly or through a `let` or a constant address of its file
    -- on the network its binary shares: the lint stage finds such a bind
    outside a network of the test's own (`atomos-conformance`, C-PORTS-1,
    §5d rule 37 written ports), and what it cannot see -- a port written
    into a variable first, an address made by formatted text, by a function
    or given as a parameter, a constant of another file, a port handed to
    the code under test, which binds it -- review holds. A port a test reads
    from a socket it bound -- a server of its own thread, told port 0 -- is
    read through `atomos_testkit::port::Port`, the one way to it: the
    standard library's `local_addr` of a listener or a datagram socket is
    refused by its rows of `ci/owners.tsv`. A `Port` holds a duplicate of
    the socket's descriptor, so the socket stays bound while the `Port`
    lives, wherever the socket itself went, and a port found free and given
    up fails at once where it is bound again; a `Port` lives, bound to a
    name, as long as its number is used. That last is held by review alone:
    a `Port` that is a temporary of the statement copying its number out
    compiles, and its port is free again at the statement's end where the
    socket was given up too (M0.402); where the socket moves into a server's
    thread, the socket holds the port and a temporary `Port` is no breach. A
    port that had a server and is to refuse once the server is gone -- a
    device
    switched off, an archive or a receiver away -- is kept, never given up,
    and by one way only: `atomos_device_simulator::port`, by whose
    listeners the device simulator's servers (`gone`) and the harness's
    HTTP server (`away`, `back`) listen, binds a socket beside the listener
    before it goes and holds the port, refusing, until the test lets it go
    or a listener takes it back; a port the kernel picked can be kept so,
    one a server was told cannot. It lives in the device simulator, not in
    atomos-testkit beside `listening`, because the device simulator's
    servers keep their ports by it, and the device simulator is a library
    the other simulators link, where the harness is only ever a development
    dependency (§5d rule 3): it could link no module of testkit's. The
    kept socket sets no `SO_REUSEADDR`, so that no listener that sets it --
    the standard library's does -- shares the port while it is kept. A port
    given up may be given to the next socket that binds port 0 -- a scanner
    gone was answered by another test's in 5 of 735 runs (2026-12-26) -- and a server that binds it again by number may find it
    taken. A listener whose port is to refuse once it goes is shut
    (`port::shut`), not only closed: a closed one takes connections while a
    copy of its descriptor is open, as a fork carries one until its program
    executes.
38. **A socket given a timeout is read through
    `atomos_cryptography::tls::Uninterrupted`** -- the product's, a
    test's and the harness's alike, a stream's or a datagram socket's,
    and every one OpenSSL reads: `Uninterrupted::new(socket, within)`,
    never a timeout set by hand. A socket given a timeout is never
    restarted after a signal (signal(7)): a read on it that a stop and a
    continue interrupt fails as interrupted, with no handler installed --
    `Ctrl-Z` and `fg`, a debugger, a cgroup's freezer. The standard
    library's whole-reads make it again; OpenSSL takes it for a failed
    read and ends the handshake or the connection, `ureq`'s transport
    hands it on, and a loop of bare reads or receives ends there too -- a
    test's HTTPS server lost 57 of 180 handshakes so (2026-12-14). Its
    bound is an idle one, as the socket's own timeout is: each read or
    write waits no longer than it, is made again where a signal
    interrupts it with what is left, and fails as `TimedOut` once none
    is; a kernel's `ETIMEDOUT`, a dead connection, is handed on. A
    datagram socket's receive goes through `Uninterrupted::received`.
    The one HTTPS client connects over a TCP step of its own
    (`atomos-https`'s `TcpConnector`), never `ureq`'s. `ureq` is
    atomos-https's alone (the owners table's `crate` row: no other crate
    depends on it), and every caller asks through atomos-https's own
    types: an `atomos_https::Client` made for its program's `Policy` --
    one constant a program in `atomos_https::policy`, every one in
    `policy::ALL`, made nowhere else (a policy derived by `plain` or
    `within` is the register's own or a test's harness, the owners table
    refusing both elsewhere): the deadline of the whole of a request, its
    steps' times, HTTPS unless a reason for plain HTTP is stated, the
    redirects it follows, the hosts it reaches (every hop of a request, a
    redirect's included, is held to them before its host is looked up,
    and a hop to any other is refused, naming both hosts), its addresses
    and whether a connection is kept -- its `Request`s, each answered as an `Answer`
    whatever its status or failed as an `atomos_https::Failure`, which
    says nothing the request carried (§6). The client finds no proxy for
    itself -- the environment's least of all; a proxy is handed in, as
    `atomos build` reads it from its environment, and asked on that TCP
    step: an HTTPS address through a `CONNECT` tunnel, TLS to the origin
    inside it, a plain-HTTP address in absolute form (RFC 9112 section
    3.2.2), as apt and curl ask a proxy -- and holds each of `ureq`'s
    timeouts to the end of what it bounds, a TLS handshake or read whose
    bytes trickle in included. One socket is read, and one written, by one user at
    a time: its timeout is the socket's, and each read or write puts back
    its bound when it is done. The compiler holds it (decision 0259 §14):
    `clippy.toml`'s `disallowed-methods` refuse every setter of a socket's
    timeout -- the standard library's four sockets', socket2's,
    atomos-syscall's `set_socket_timeout` and `Uninterrupted`'s own
    `Socket` trait's -- and, inside atomos-https, every way of `ureq`'s to
    make an agent but the crate's own: its free functions, its
    constructors, `Config::new_agent`, `with_default_agent`, a
    configuration built (`ConfigBuilder::build`) or read back from an
    agent (`Agent::config`); its `disallowed-types` refuse `ureq`'s
    `Config` by name and each of its connectors; and cargo-deny's `[bans]`
    refuse `ureq` and `ureq-proto` to every other crate. A socket that
    cannot go through it -- of a crate that may not depend on
    atomos-cryptography, one the standard library has no type for, a
    breaker that shows the flaw -- carries an `expect` on its item saying
    why it is safe, as `Uninterrupted` itself and atomos-https's agents
    do. The breaker is atomos-https's `tests/interrupted.rs`, a
    binary of its own, which stops its process while a thread of it waits
    to read: a server's and a client's side. An answer's body is read by
    atomos-https's one bounded read alone: a request is made
    (`Request::call`, `send`, `send_from`) with the `Bound` its caller
    states -- the most bytes it takes, a body that long read whole and one
    byte more refused, and the time the whole body is given -- and its body
    read from the `Answer` within it, whole or as it arrives, a failure
    said as an `Unread` that names which bound it passed; a fetcher's test
    of its bound has one shape, `atomos_testkit::bound::holds`. Inside
    atomos-https, `clippy.toml` refuses `ureq`'s own reads of a body
    (`Body::read_to_vec`, `read_to_string`, `as_reader`, `into_reader`,
    `with_config`, `into_with_config`) everywhere but the bounded read --
    its reader, under the bound -- and the crate's own tests of its
    transport.
39. **An error reported to a person or a test, or made text, is said
    whole** (C-ERROR-7), by `atomos_error::said` -- `said(error.as_ref())` for
    anyhow's: its message, then each cause under it, each once. An error
    says its cause once, as its source when the cause is an error (§6),
    so its `Display` alone leaves out why: a sandbox test failed with "the
    sandbox at …/2330087-0", and the full disk under it was never printed
    (2026-12-14). A report is a panic, an assertion's message, a line on
    standard output or error, a log line or field, a program's journal
    line and a tool's output -- a program's last word and a test helper's
    `unwrap_or_else(|error| panic!(…))` alike. Text is the boundary where
    an error stops being one before it is reported: a `format!`, anyhow's
    `anyhow!` and `bail!`, a `map_err(|error| error.to_string())`, the
    `why` of another error -- an https client's failure flattened to a
    `String` lost the io error under it there. Every error value is held
    to the one form, whether it has a source today or not: a source added
    later must not go unsaid where nobody looks, and anyhow's `{error:#}`,
    which does say the chain, is refused for the same uniformity, not
    because it loses a cause. `Debug` is the fallback only for a value
    that has no `Display` -- an `Err` that holds no error -- since it
    writes every field, those `Display` keeps to itself among them;
    `expect` on a `Result` prints it so, which is the standard library's
    choice. A text that tells nothing but an error's own message -- what
    a test holds its `Display` to -- is read with `to_string()` and
    reported whole beside it; a `String` an error was made into is a
    reason, and bound as `why` (rule 16). `said` passes over a cause whose
    whole text the layer directly above it holds, so a layer of another
    crate's that says its source twice says it once, and a short cause
    that a message further up happens to contain is still said.
40. **A Unix socket in a directory whose path the code does not fix is
    reached by its name in that directory, never by the directory's
    path.** A socket's address holds 107 bytes (`sun_path`, its last byte
    the zero that ends it), and a run's directory under a user's cache, a
    test's workspace and the names a configuration chooses in them are
    longer than that together: `atomos test` could not bind a TPM's socket
    under a cache 109 bytes deep, nor a machine's with a name a label's 63
    bytes long (2026-12-17). This process binds, connects to and sends to
    it through the directory's open descriptor, `/proc/self/fd/N/<name>`,
    by `atomos_qemu::directory::Directory::address` -- Linux has no
    `bindat` -- holding the `Directory` as long as the address is used; a
    program started on it is started in the directory and told the name:
    QEMU in `Machine::directory`, whose `arguments` tell every socket it
    connects to by its name there and refuse one outside it or longer than
    an address holds -- and each socket it serves, bound there by this
    process and listening before it starts, by the number it is handed at
    (`Machine::started`), so that a client connects at once and waits for
    no socket to appear (rule 44); `swtpm`, started in its TPM's directory
    with names alone, is handed its socket bound there as its standard
    input. Two machines on
    one wire are started in a directory both are below. A socket at a path the code fixes --
    `/run/atomos-keyring/give`, one systemd names -- is bound by that
    path; a socket a test binds for itself is rule 31's.
41. **What is decided from a directory's listing is the same in every
    order the listing may come in, and a directory a later listing knows
    by a file in it is taken away whole.** `readdir(3)` -- `read_dir` --
    leaves the order of a directory's entries unspecified, and a program
    relies on none: the same tree read on another machine lists otherwise
    ([measurement 0107](docs/measurements/0107-the-order-a-directory-lists-in.md)).
    What a listing decides -- the first match taken, an output, a digest,
    an archive, the faults a message lists, which entries are kept, taken
    or weighed -- is a pure function of the entries, which puts them in an
    order of its own -- by name, or by the order their meaning gives -- and
    a property test hands it the same entries in every order
    (`prop_shuffle`) and holds it to one result. A listing whose entries are
    each treated alone, or only counted, decides nothing by its order and
    needs none -- a walk that ends at the first entry it cannot read says a
    true error whichever it meets first; where the first match is taken
    from one that is not put in order, that there is only one is what is
    checked. `remove_dir_all` removes in the listing's order and stops at
    the first entry it cannot remove, so what it leaves is no program's
    choice: a directory known by a file in it -- a kept version by its
    record, a test's run by what it tests, the oracles' tree by its name --
    is taken away by `atomos_removal::taken_away`, the one way: renamed out
    of its name first, the rename synced, and only then removed; what such
    a removal left is removed before the next decision.
42. **A close is not the moment a file is let go.** `close(2)` takes a
    descriptor out of the process's table before it returns; the open file
    -- a lock, a socket, a pipe's end -- is let go with its last reference,
    and others hold some: a program another thread starts carries a copy of
    every descriptor until its exec (rule 36), and a process that reads
    `/proc/<pid>/fd` holds the file for the length of its call -- Microsoft
    Defender's agent reads the tests' descriptors as they connect
    ([measurement 0123](docs/measurements/0123-a-close-is-not-the-moment-and-a-timeout-is-the-program-s.md)).
    So a lock that anything may ask for again at once is let go by name,
    `flock(2)`'s `LOCK_UN`, never by its close alone:
    `atomos_syscall_process::locked::Locked`, the one way a lock of the workspace is
    taken -- the cache's, the material's, the vault's, the store's, the
    build sandbox's, the configuration journal's, the pools' record's, the
    advisory snapshot's refresh's. A lock another holds is waited for by
    the kernel, never looked for again after a pause (rule 44): for as long
    as it takes (`Locked::exclusive`), or until a deadline
    (`Locked::exclusive_by`) -- a blocking `flock(2)` that a timer of the
    waiting thread's own ends with `EINTR` at the deadline, `SIGALRM` caught
    by a handler that does nothing and asks no call made again (roadmap
    M0.186). A test asserts what a
    close does on the process's own descriptors
    (`atomos_testkit::sockets::descriptors`), or waits for the event the last
    reference sends -- the peer's end of file, a lock taken -- never on the
    kernel's word on the file the moment the close returned; and the
    connections a client holds are counted by its descriptors
    (`atomos_testkit::hosted`, Q-536). Two tests failed so, a run in
    hundreds, in three lanes' gates on 2026-12-20.
43. **A test knows what is its own by how it came to be, never by what
    it carries.** A build machine runs several gates at once, each the
    same tests: a process found among every process of the machine by
    what it carries -- a word on its command line, a path -- is another
    run's as often as this one's. A test finds the processes it started
    by descent (`atomos_testkit::processes::descendants`: each process's
    parent as its `stat` names it, followed down from the test's own),
    never by what a process carries. The kernel's list of each task's
    children is not whole: it resumes by position, and passes a living
    child by where a sibling before it is reaped while it is read
    (2026-12-24); the listing of `/proc` resumes by process number. A
    test that ends what it finds stops each process it finds (`SIGSTOP`)
    and walks again until nothing new appears
    (`atomos_testkit::processes::stopped_descendants`): a stopped process
    starts nothing, so nothing it forks while the walk reads outlives the
    test. Where one binary's tests run side by side, a test starts the
    walk at the process it started itself, or names its own by a mark
    only it sets -- never by the thread that started them. A
    program that leaves its parent behind (a daemon's double fork) is no
    descendant, and is told the port or the file it was handed instead. A
    port is the server's as the kernel says it is (rule 37), and traffic
    that could reach another's goes in a network namespace of the test's
    own. A mark a test looks for carries the name of the run's own
    directory too, as a second guard, and a mark a test puts on its own
    traffic is matched whole -- every field it set, not one byte of one: a
    DHCP client beside testd's starvation flood drew the flood's one-byte
    mark in its random transaction number one run in 256, and its answers
    were counted as the flood's (measurement 0170). The sandbox's test took another
    gate's held program for its own and left its own held: two cases
    failed 10 runs in 10 on a build machine where another gate's run held
    (2026-12-21).
    A line of the log is a test's own the same way: a test hears the log
    through a capture it opens (`atomos_testkit::heard::listen`), which
    hears what is said on its thread and on the threads that thread's log
    is handed to -- by the test (`atomos_testkit::heard::inherited`), or
    by the code, which runs a thread it starts for a part of its caller's
    work, one it waits for before it answers, under the log of the thread
    that starts it (`atomos-engine` does so for every thread it starts,
    `threads::inherited`; a worker shared by callers is no part of one
    caller's work and keeps the process's log) -- never a log of the whole
    process sifted by what a line says: two tests of `atomos-testkit` read
    each other's lines so, 290 runs in 2,000 (2026-12-24).
44. **A test holds what its result depends on, and waits for events, never
    for a while.** Its files' modes are set, not left to the umask it runs
    under; a zone it reads is named, or taken out of what it asks (a
    caller's `TZ` was read as the machine's zone); it relies on nothing a
    thread of the harness may have done before it (std's `statx` probe left
    EFAULT in a thread's errno, which a test of one thread read). A datagram
    it sends goes to a socket it holds for as long as it sends there, and a
    socket that waits for one peer's datagrams is connected to it: a SYN a
    test's flood sent to a port no socket of its own held reached another
    test's client, which the kernel had given that port, and failed it
    ("index 284 of 60"). What it asks about lives until it has asked -- a
    program a claim looks for runs until the test ends it, never for a
    while: a stand-in that slept 30 s had ended before a claim looking
    through every process of a loaded machine came to it. And what it waits
    for is an event the kernel or the code says -- a waiter the kernel lists
    blocked on a lock, a message the thread sends -- never a pause: a
    second locker given 300 ms had not asked yet under four test threads a
    processor. A server a test starts is ready when it says so -- a
    unit's `READY=1` -- or listens before it is handed over -- the test's
    bus (`atomos_testkit::bus`), bound and listening before its loop runs --
    or, where it says nothing, when the kernel accepts a connection to it
    (`atomos_testkit::accepting::accepts`), never when its socket's file is
    there: the file is made at `bind(2)`, and a client before `listen(2)` is
    refused, as the keyring's tests were under load. A GLib program a test
    starts is called on the bus only once it has said it is there -- a
    well-known name it took, or a signal it sent, such as its actions'
    `org.gtk.Actions.Changed` -- never as soon as the bus lists its unique
    name: the bus lists it at its `Hello`, before GLib has ended the
    connection's start, and GLib answers a call in between with a critical
    message and no answer (measurement 0183). A GLib connection a test
    closes refuses a send only once it has said `closed`, never as soon as
    its close returned: GIO's worker returns the close and marks the
    connection closed as two events in no fixed order (measurement 0214).
    What a program writes on a terminal is read between marks it prints
    itself, made so that the terminal's echo of the typed line cannot show
    them (the shell's own arithmetic, `end-$((N))`), never by where a prompt
    falls: a prompt comes before or after a line's echo as the shell is
    quick or slow (measurement 0170). A window test of an app on GTK waits by
    `atomos_desktop_testkit::wait` -- `until`, `until_within`,
    `until_undrained`, and `until_telling`, whose failure says how the
    window stood -- the main loop blocked until the dispatch that tells of
    the event, never by a copy of its own that sleeps between looks on the
    clock: fourteen apps' copies ended there while the app was kept from a
    processor (2026-12-23). These waits run on, once the event has come,
    until nothing is pending; a window whose loop never idles while it
    works -- a spinner turning, a clock ticking -- is waited for by
    `until_undrained`, which stops at the event: running on there runs the
    work to its end (the Weather's window closed while its forecast is
    fetched, whose fetch ran on to its own deadline). A window that never
    stands still -- a viewfinder drawing each frame of its camera -- is
    waited for by the event the test needs, a dialog opened, a frame
    recorded, never by two equal frames. A window test of an app on
    atomos's own user interface library (decision 0393; the desktop's
    rulebook R15.2) waits by its test world's `run_ready`, `settle` and
    `advance` on the world's virtual clock, which moves only when the test
    moves it; work that waits on the world outside the test is awaited on
    its event within its bound, and time the test lets pass as its subject
    passes by `advance`. On GTK, time a test lets pass as its
    subject -- a pause the app keeps, a recording run on -- passes by
    `wait::ran_for`, a window on the main loop's own timer; a wait off
    the main loop waits on its event where the kernel gives one -- a
    process's end on its pidfd, a file moved in -- and is otherwise bounded
    on the process's own time, the clock less what any of its threads
    waited for a processor (`atomos_testkit::own_time::Within`). The
    compositor's tests drive the clock the session judges by
    (`Screen::now_us`), stepped by the test, so that a frame's lateness is
    the code's and never the machine's. A window test binary records each
    test's start and end beside its run, so that a crash names the test it
    ended and the run prints `FAILED:` with its name. A frame a test sends
    out of a network card it brought up leaves only once the card transmits
    (`atomos_testkit::card::transmitting`, the one rule of
    `atomos_netlink::route::KernelLink::transmits`, REQ-NETLINK-9), never as
    soon as it says `IFF_RUNNING`: a wire's end brought up first is given
    the queue its frames leave by when the kernel's link watch writes its
    state, a moment after it reads as running, and a frame sent before is
    dropped while its send succeeds. A script whose wires are in the test's
    own network asks for its cards on a line of its own
    (`echo 'transmitting: a b'; read -r _`, `atomos_testkit::card::scripted`).
    The `flakes` stage of stage 3 runs the tests under varied threads,
    zones, umasks and networks, beside each other (§10; the flake hunt,
    [measurement 0154](docs/measurements/0154-the-flake-hunt.md)).
    **A pause is refused by construction** (C-TEST-44, roadmap M0.170):
    clippy's `disallowed-methods` (`clippy.toml`) refuses
    `std::thread::sleep`, `sleep_until` and `park_timeout` in every crate,
    so a wait is written on its event -- a value on a channel
    (`atomos_testkit::waited::received`), a
    process's end on its pidfd (`atomos_testkit::processes::ended_within`),
    a program's word on a named pipe (`atomos_testkit::told`), a state of
    the file system as inotify says its directory changed
    (`atomos_testkit::watched`), what a machine says on its serial line as
    QEMU writes it (`atomos_testkit::watched::Growth`, under
    `Machine::waiting_for`; the guest's journal is on that console), a
    program's lines as it says them, `journalctl --follow` over one SSH
    session among them (`atomos_testkit::followed`), a server's readiness,
    a GLib main context
    blocked in `iteration(true)` (`atomos_desktop_testkit::wait`). A window
    test waits through that one module and no copy of it: for a state
    (`until`), a signal (`for_signal`), a property's change
    (`for_notify`), a frame (`next_frame`), a future (`completed`) or the
    end of a burst that says no end, a window with nothing new
    (`until_quiet`), each under one liveness bound; `drained` runs only
    what is ready at once, a
    handler's or an idle's effect, never one that comes later; and a fake's
    thread that changes what a test waits on says so (`announce`), since a
    wait that finds its state only at its bound fails as late. A pause
    that is no wait says why in an `#[expect(clippy::disallowed_methods, reason = "...")]` on its
    statement: a product's backoff or pacing, a window or a slow start that
    is the case's subject, the test kit's own timed wait where the kernel
    says nothing (a socket starting to listen); its file is named in
    `std::thread::sleep`'s row of the owner table (§7a rule 17). A pause that waits for a
    while where an event exists, and is not converted yet, is a debt with
    a row of its function -- named by its inline modules, its type
    (`<Type as Trait>` in a trait's implementation) and, inside another
    function, that one's name -- saying what it waits for and the event
    to wait on instead. A test's pause (in `tests/`, under `#[cfg(test)]`
    or `#[test]`, or in a test kit) begins its reason
    `debt (ci/pauses.tsv): ` and is listed there (C-TEST-44, roadmap
    M0.171); a program's own poll of a state the kernel or a peer says
    when it changes begins it `debt (ci/polls.tsv): ` and is listed there
    with its owner (C-CODE-44): the work that converts it is the owner's
    roadmap row, and its last day that row's, so that no poll fails the
    gates on a day its owner does not keep. atomos-conformance holds each
    list and its marks to each other, both ways, and a debt's row is its
    file's grant in the owner table, which names both lists as ledgers
    (§7a rule 17): the grant ends with the row.

    **Enforcement** of a window test's waits: the lint stage's repository
    rule (`atomos-conformance`, decision 0200), C-WAITS-1 (§5d rule 44
    deadlines). It
    reads every Rust file of a test target the desktop's harness runs -- a
    crate's `tests/<target>.rs` that names `atomos_desktop_testkit::harness`,
    what lies beneath its `tests/<target>/`, and the crate's `tests/common/`
    -- and fails a deadline made on the clock: `Instant::now()`, by any path
    that ends in it, added to or given to `checked_add`, in code or in a
    macro's arguments where they are expressions. A measurement on the clock
    (`elapsed()` read) is no deadline. Beyond the reading, and held by
    review: a deadline made from an `Instant` kept first.
45. **A performance budget in a gate is counted in what the code
    controls, never on the wall clock alone.** A gate shares its machine
    with other gates, and the wall clock counts every wait in their run
    queue: atomos-confinement's start, 0.11 to 0.16 ms of work, was held to
    3 ms at the 95th percentile on the clock and failed 90 of 216 runs on
    four loaded processors, each failure three starts set aside for a slice
    or more (measurement 0170). So a test that holds code to a cost counts
    it as the code spends it: the processor time of the process or thread
    that does the work (`atomos_syscall::time::ClockId::ProcessCpuTime`,
    which reads any process's -- a helper that may not ask is read by its
    parent), the clock less what the thread waited for a processor
    (`atomos_testkit::own_time::own_time`), or a count -- system calls in a trace,
    requests, passes. That nothing waits is held by what is called, never
    by a short clock. A latency on the wall clock, what a person waits, is
    a measurement, run on a quiet machine reserved for it and recorded
    (an ignored test, `"a measurement: ..."`, rule 33), never a gate.
    Three kinds of wall-clock bound stay, since load cannot turn them into
    a verdict on speed: a liveness bound (rule 35's categories), which ends
    a wait that would otherwise hang; a lower bound, that a wait really
    waited, which load only lengthens; and a bound the code under test
    keeps on the wall clock, whose test holds that the bound ended the
    wait, by its cause. A bound written for something else that load can
    reach first -- a precondition "before the deadline", a pause the test
    takes to be long enough -- is a budget too, and is written away: the
    event waited for, or the deadline put beyond any delay. Each budget has
    its breaker in the test itself: the fault laid into the measured span,
    work for a processor time, a timed wait for a trace -- judged as the
    budget is, so that what decides the budget decides its breaker, and
    never by a few runs: the archive reader's listing done twice, half its
    speed, read within the share at the median of three paired runs in
    five of 160 runs on loaded machines, at fifteen in none of 226. A
    share of such runs is decided by a sign test of their median: from
    fifteen runs on, each look's 99 % interval of the median, a run more
    while it holds the floor, up to forty-five, whose median decides. Of
    up to 31 looks, the chance that an interval decides wrongly is above
    one look's 1 in 200 a side and below the looks' sum, 9 % a side; a
    share at the floor itself mostly runs to forty-five, whose median
    decides it as a coin would. The procedure's evidence is measured: 50
    of 50 runs passed on a loaded machine, every breaker beyond
    (measurement 0195's appendix of 2026-12-24). The counts a share
    compares are taken on one processor: one count reads its floor or
    1.6 to 1.85 times it on a loaded machine, and counts taken on
    different processors meet different episodes of the load (measurement
    0343, item 8). The test runs whole in a process started by a thread
    held there (`atomos_testkit::budget::held::done_on`), whose threads
    and helpers inherit the hold -- a thread held while it runs holds no
    helper, which the launcher's own thread starts -- and asserts each
    process it counts held there (measurement 0427). A budget of
    processor time -- a cost or a share of speed the code is held to, not a
    bound that ends a wait -- is judged in every build but the one measured
    for coverage, whose every counter is processor time of its own: what the
    budget counts there is the measurement's work beside the code's. It is
    ignored there by rule 33's one form, or, as the trial of a `harness =
    false` target, by `atomos_testkit::budget::trial`, so that the run lists
    it as ignored rather than passed; the code's lines are covered by the
    tests of its behaviour. An absolute budget -- a cost the code is held
    to in nanoseconds of processor time, not a share of a reference beside
    it -- grows with what runs beside it on a shared machine, a busy
    hardware thread of its core by a third and the cache and memory all
    processors share by a fifth to nearly a half, which no count of the
    kernel's says (flakemends, 2026-12-25). So every absolute budget is
    judged through the one judgement, `atomos_testkit::budget::Absolute`:
    each run the test program run again for the one test, a process of
    its own held to one processor with every thread and helper it starts,
    and its statistic -- the least, or the percentile its source names -- taken
    over the runs whose core's other hardware threads were charged no busy
    tick (`/proc/stat`) and ran a hundredth of their span at the most
    (`/proc/schedstat`, to the nanosecond, but only once a task leaves
    the processor). Where too few were alone, the statistic is every
    run's. Within the limit it passes on any machine; over it, it is not
    judged on a shared machine, enough runs alone or not, said with its
    count and the figure: other cores' work slows even runs alone, as
    slower code would, and load only adds time, so there a figure within
    the limit is proof and one over it is none (measurement 0427). It
    fails on the machine the `budgets` stage of stage 3 reserves, its last
    stage, run alone once the machine is quiet, which says so by
    `ATOMOS_RESERVED_MACHINE=1`: over the limit, or with too few runs
    alone.
    Each is a row of `ci/absolute-budgets.tsv`, which that stage runs and
    the lint stage holds to the code both ways (C-BUDGET-1). A budget
    written past the judgement is found by what it reads: test code that
    reads processor time -- a process's or a thread's clock, the
    judgement's `held::thread_time`, a `schedstat` of `/proc` -- in a file
    that declares no `Absolute` fails the same rule, unless
    `ci/processor-time-tests.tsv` names the file with the kind of its
    reading -- a share, a liveness bound, a lower bound, a bound the code
    keeps, a measurement, or the reader's own test (`subject`) -- and why;
    a row whose file reads none is taken off. A bound of
    processor time orders of magnitude above the work, which finds a hang
    or a quadratic loop and no loss of speed -- the tar reader's blocks
    within an answer's timeout, the vault's refusal within five seconds, the
    engine's refused build before any download -- is no budget: it runs in
    the build measured for coverage too, whose lines it covers. The bounds
    of 2026-12-21 and what became of each are measurement 0170's appendix.
    No check holds this rule yet: a verdict by the clock, or a wait a test
    writes as a loop to a deadline of `Instant`s, passes every gate, and the
    clock cannot be refused in tests alone, since Clippy has no scope of
    tests and every product reads it; the forms found, and the construction
    still to come, are roadmap M0.386.

46. **A macro is for generated code and for clear repetition alone** (C-MACROS-1) (the
    owner's decision of 2026-12-21): the code a generator's macro writes --
    wayland-server's dispatch delegations, until protocol code is generated
    once and checked in (M22.74) -- and the same item written for many
    types or forms, such as an operator's four forms or a trait for each
    tuple arity, or `format!`'s arguments forwarded, which only a macro can
    do. Never a language of its own inside logic: control flow that a
    function, `?` or a method says is written as one, so that a reader
    reads Rust and nothing the file invents. The workspace writes no
    procedural macros. The macros adopted with minijinja that break the
    rule are debt, kept on the list below only until they are rewritten.

**Enforcement of rule 46:** in `lint`, the rule of §5d rule 46 macros
(`atomos_conformance`) reads every crate's Rust files and the fuzz targets
for `macro_rules!`, from their tokens, and the manifests for
`proc-macro = true`, which fails outright. Every file that defines macros is
a row of `ci/macros.tsv`: its count, met exactly, and its reason --
`generated:`, `repetition:` or `debt:`. A new macro is a new row someone
reads; a macro gone lowers its row; the list only shrinks. The rule's tests
answer the fixed cases of the script it replaced. Whether a repetition is
one, and that no macro is a language of its own, review holds.

**Enforcement:** `disallowed-methods` in `clippy.toml` for `std::env::temp_dir`
everywhere -- a unit test makes its directory with `tempfile` too, and code
outside the tests that needs the system's temporary directory says why in an
`expect` -- and for `File::lock`, `lock_shared`, `try_lock`,
`try_lock_shared` and `unlock` everywhere but `atomos_syscall_process::locked::Locked`,
which lets a lock go by name on drop (rule 42); in `lint`,
`atomos-conformance`'s rule of §5d rules 20 and 29 fails a test function
outside the `#[cfg(test)] mod tests` of a file in `src/` -- clippy's
`tests_outside_test_module` cannot be used, since it fires on every test of an
integration test, which no such module holds -- a second or misnamed test
module, one that is not the file's last item or imports `super::*`, a file of
tests of its own, and a module or file named `tests` outside `#[cfg(test)]`;
its rule of §5d rule 30 a helper defined in two files of one crate's `tests/`
that `ci/test-helpers.tsv` does not name; of §5d rule 21 a test named in fewer
than three words; and of §5d rule 33 an `ignore` reason of neither form that
`ci/ignore-reasons.tsv` does not name, an oracle that no group of
`ci/oracles.tsv` -- the mechanism stage's oracle groups -- names, a
`*_oracle.rs`, and a `cfg` that names a feature below the first item of a file
in `tests/`; in `lint`, the rule of rule 7 a file of a crate's `tests/`
that is no Rust
and is in neither `tests/fixtures/<topic>/` nor `tests/golden/<id>/`, but for
a property test's kept cases, `*.proptest-regressions`, which rule 51
holds beside their tests; `lint`'s rule §5d rule 32 build
record of `atomos-conformance` a key only a build's record has -- `durations`, `outputs`,
`hardware_warnings`, `initramfs`, `steps`, `tooling` -- written as a JSON key, in a literal or a `json!`, outside
atomos-engine's manifest module (rule 32; a record of `requirements` alone
is beyond it, since the doctor's answer has that key too, and review holds
it); rule 34 by construction: a test's own case count is an argument of
`atomos_testkit::properties::with_cases`, beside its reason, which may not be
blank, and `disallowed-methods` refuses proptest's `with_cases` everywhere
but there, by its row of `ci/owners.tsv` -- a configuration written as
proptest's struct with a `cases` field (`ProptestConfig { cases: n, .. }`),
which no Clippy list can refuse by a path, is beyond it and held by review,
and there is none in the tree today; rule 35 by construction, in the
`clippy` stage: `disallowed-methods` refuses the standard library's timed
waits -- `Receiver::recv_timeout`, `Condvar::wait_timeout`,
`wait_timeout_while` and `wait_timeout_ms`, `TcpStream::connect_timeout` --
everywhere but `atomos_testkit::waited`, whose `received`, `notified` and
`connected` take a `Timeout`, the kit's own machinery and a product that
keeps a bound of its own, each by its row of `ci/owners.tsv`, and a test's
window kept as a pause's debt by its row of `ci/pauses.tsv`; the kit's
waits rule 35 names take a `Timeout`, never a `Duration` or an `Instant`,
so that a literal is never a test's timeout, and a literal that is a test's
subject -- a value handed to the code, a time computed with, a lower bound
-- stands where it is, listed nowhere. What it does not reach: a product's
own function that takes a `Duration` as its patience, which a test hands a
value of its subject, and the desktop test kit's `picture` and `layout`
waits, whose own tests reach their failure at once with a bound of zero --
review holds both;
rule 36 by construction, in the `clippy` stage: the standard library's ways
for the test process to give a file an execute bit -- `PermissionsExt`'s
`from_mode` and `set_mode`, `OpenOptionsExt::mode`, and `std::fs::copy`,
which keeps a program's mode -- are refused everywhere by their rows of
`ci/owners.tsv`; a test gives a file or a directory its mode through
`atomos_testkit::mode`, which fails the test that gives anything but a
directory an execute bit, writes a file it starts through
`atomos_testkit::executable::write` and copies a program by
`executable::alone`; a product that sets a mode itself -- a secret its
owner's alone, a socket its group's, a file of the image it lays out -- says
why in an `expect`. A mode copied from another file's own metadata, which
names no mode, atomos-syscall's own calls that take a mode, and a file the
test process makes executable by any other means are beyond it, and review
holds them. Rule 37's port found free and given up is made impossible by
construction, in the `clippy` stage: the standard library's `local_addr` of
a listener and of a datagram socket is refused by its rows of the owner
table everywhere but in `atomos_testkit::port` and a product's own server
that binds port 0 and says the address it got, each saying why in an
`expect`; a test reads a port through `atomos_testkit::port::Port`, which
holds a duplicate of the socket's descriptor and so keeps the socket bound
while it lives, wherever the socket itself was moved or dropped -- a port
read from a socket bound to port 0 and handed to a server while its `Port`
lives fails that server's bind at once, never racing another test. A
connection's own end, `TcpStream::local_addr`, is no port found free and is
not refused. What it does not reach: a number copied out of a `Port` --
a `Port` that is a temporary of the statement taking its number among
them -- and used after the `Port` is dropped, which review holds.
Rule 35's bound on a program run to its end is held by construction, in
the `clippy` stage: the standard library's `Command::output`,
`Command::status` and `Child::wait_with_output`, which wait without an end,
are refused by their rows of the owner table everywhere but in a product's
one way to start a program, which says why in an `expect`; a test starts
every program through `atomos_testkit::run::command`, whose `Command`
speaks the standard library's words and runs `output` and `status` within
its `Timeout` category of the program's own time, ending its process group
at the bound, and a program a test drives while it runs is waited for by
`run::ended`, a `run::Bound` or `run::finished`. What it does not reach: a
`Child::wait` of a program not known to have ended, which review holds.
Rule 38
is held by the compiler, not by this stage (its entries in `clippy.toml`,
the `clippy` stage): a socket with no timeout is restarted after a stop, so
what OpenSSL is handed needs no check of its own, and a TLS feature of
`ureq`'s is refused by the `contract` stage's cryptography audit, since it brings a
TLS crate `ci/cryptography-crates.tsv` does not list. And rule 39 is held
by the lint stage's repository rule (`atomos-conformance`, decision 0200),
§5d rule 39, "every error reported or made text is said whole", which
reads every Rust file of a crate from the index as its tokens, in which a
comment or a literal is no report, for a report -- `panic!` and its kin,
an assertion's message (proptest's among them), `print!`, `eprint!` and
their lines, `write!` and `writeln!` to standard error or output,
`tracing`'s log lines and their `%` fields, a program's `say!`, `say(…)`
and PID 1's `last_words(…)`, a tool's `output.error`, `note`, `warning`, `notice` and `outcome` -- and for
text made of an error -- `format!`, `anyhow!`, `bail!`, `ensure!`, and a
closure handed a `Result`'s error that answers `error.to_string()` or is
`ToString::to_string` -- that writes an error value bare: `{error}`,
`{error:#}`, or `{}` with `error`, `*error`, `error.to_string()` or
`error.as_ref()` as its argument, and `{error:?}` in a report (a `format!`
of it is a test of `Debug` itself). An error value is
a name bound as `error` (rule 16); or one an `Err(..)` pattern binds, for
an `if let`'s or `while let`'s body (one that begins at most 300
characters before it) and the block around it otherwise, the parameter of
a closure handed a `Result`'s error (`map_or_else` among them), or a `let`
of a `Result`'s `expect_err(..)` or `unwrap_err()`, each until a later
`let` shadows it; such a name may hold no error, and is held to `Display`
alone. `why`, a `String` reason, is none; a file it cannot read is a
finding. Its breakers are the incident's form as it was written --
`crates/atomos-engine/tests/sandbox.rs`'s report of a full disk, copied
into the rule's first breaker -- and the forms its tests hold (the cases of
the Python check it replaced), and `tests/repository.rs` holds the working
tree to it alike. A
name bound otherwise -- a function's parameter, a field -- and an
`Err(Error::Io { source, .. })` that takes a cause out are beyond it, and
review holds them. Its twin, §6 secret causes, a security invariant, holds
§6's rule on secrets: a `#[source]` or `#[from]` field, or one named
`source`, of an error derived in a crate a secret passes through -- one
that is `atomos-secret` or `atomos-vault`, names either as a dependency its
own code is built with (`[dependencies]` or a target's, in any spelling
Cargo takes, a renamed one included; a dev- or build-dependency is none),
or reads `CREDENTIALS_DIRECTORY` by hand, derived from the manifests and
never listed, and a manifest it cannot read a finding -- is an error of
`std::io`'s or of atomos's own, each of which it reads in turn. A cause's
type is read through the file's `use` declarations and as what a `Box`,
`Arc`, `Rc` or `Option` holds, and a `dyn` cause is refused; a name a glob
imports, and a `source()` written by hand, are beyond it. Rule 40 is held
by the description itself, which tells QEMU no
socket by its path and refuses one outside its directory
(`Error::Socket`), and by the tests of every place that reaches a
machine's sockets -- the TPM's, the switch's, the provider's, the serial
line typed at, the line to the daemon, QMP -- each under a directory whose
path alone is longer than an address holds, with a name a label's 63
bytes long; whether a path handed to `bind` is an address or a directory's
path is beyond a reading of the source, and review holds a new place. Rule
41 is held by review, by the property tests of each decision a listing
reaches, which hand it its entries in every order, and by the tests of
each place that takes a directory away whole, which stop its removal part
of the way; whether the order of a listing reaches a result is beyond a
reading of the source. Rule 43 is held by review: whether a test's reading
of `/proc` finds a process by what it carries is beyond a reading of the
source. Rule 44 is held by the `flakes` stage, which runs the tests under
the conditions they might depend on, and by review; what a test depends
on is beyond a reading of the source.

A secret is held in `atomos_secret`'s types by construction (decision
0156): `SecretBox` and its aliases `SecretString`, `Bytes` and `Key` hold
it on the heap, where a move moves the box and not the bytes, read only
through `expose_secret`, wiped when it goes, their `Debug` the type and
`withheld`. `zeroize` is a dependency of `atomos-secret` alone --
`deny.toml` names it the one wrapper, and the `deps` stage refuses any
other crate that depends on it -- so no crate can hold a secret in
zeroize's `Zeroizing`, which is moved by value, read without a word that
shows it, and printed its value whole before zeroize 1.9.2. A buffer is
wiped in place through the trait `atomos_secret::Zeroize`. What the types
cannot give is a secret held in a plain `String` or `Vec<u8>` and printed
with the rest of its type, which rule 48 holds.

48. **No secret printed: no derived `Debug` prints a secret** (C-SECRET-1). A `Debug` is what a log, a
    panic, an assertion's message, an error's chain and a `{:?}` in a
    journal line print of a value, and a derived one prints every field.
    So a type that derives `Debug` holds no field named as a secret that
    holds it as plain text or bytes -- `String`, `str`, `Vec<u8>`,
    `[u8; N]`, `[u8]`, and those in an `Option`, `Vec`, `Box`, `Arc`, `Rc`
    or `Cow`, behind a reference, in a tuple or an array. Such a field is
    held in `atomos_secret`'s types, whose `Debug` withholds it, or the
    type writes its `Debug` by hand and leaves the secret out, as
    atomos-oci's `Client` does its bearer token. A name is a secret's by
    its words, split at `_` and at capitals: `password`, `passphrase`,
    `secret`, `private`, `token`, `psk` and `authorization`, or their
    plurals, in any carrier; `key` and `credential` only as a field's own
    name, in the singular, held as bytes, and where its documentation does
    not call it public without a secret's word -- as text they name a setting, a map's key, a vault
    entry or a systemd credential, and keys held as bytes are key codes;
    never where a word of the name says it holds none: `public`, `name`,
    `reference`, `handle` (the desktop portal's `handle_token` names a
    request and grants nothing), `no`. A field without a name is named by
    its struct or variant: `struct Password(String)`. The words are
    measured: over the 3,768 fields of a derived `Debug` that carried text
    or bytes on 2026-12-22 they found the nine that held a secret -- two
    WireGuard private keys, a TSIG secret, an HTTP `Authorization` value, a
    PAP password, PostgreSQL's cancel key twice and atomos-login's answers
    twice -- and one file's name called a token, renamed.
    `pin` is no secret's word here: every field it named pins a digest or a
    BPF object. A name says what a field holds: a public key's field says
    `public`.

**Enforcement of rule 48:** the lint stage's repository rule
(`atomos-conformance`, decision 0200), C-SECRET-1, "no secret printed": a
security invariant of decision 0074, read as such -- a secret written to a
log cannot be taken back, and no type makes a plain field unprintable. It
reads every crate's Rust under `src/` and its build script from the index
as the compiler reads it, outside the tests (`tests/`, `benches/`,
`examples/`, `#[cfg(test)]`, `#[test]`), and fails a file it cannot read;
`tests/repository.rs` holds the working tree to it alike, and its breakers
and passers are its own test. It reads `Debug` derived by any path and
under `cfg_attr`. Beyond the reading, and held by review: a type alias of a
plain carrier, a hand-written `Debug` that prints a secret, a secret in a
field whose name says nothing of it (atomos-testd's `Handed.logins`,
private SSH keys, was one: its `Debug` is written by hand now) or whose
type alone is named as one (`struct Password { value: String }`), a key
held as text, and an item a macro writes from its variables.

49. **The desktop's one motion: no program moves by a duration or a curve
    of its own** (C-MOTION-1). The desktop has one duration and two curves -- one for
    what fades, one for what moves -- and they are the leaf crate
    `atomos-motion`'s (decision 0257, the desktop's rulebook R20.6 and
    R20.7). An app moves by the kit's kinds, `atomos_desktop_kit::motion`,
    which give them to libadwaita's animations; the compositor, which
    draws without GTK, computes its frames by them; a surface flashes by
    the kit's stylesheet. So no crate's code but `atomos-motion` and the
    kit's motion module names libadwaita's animations or easings or a
    curve of its own, and no stylesheet but the kit's sets a transition or
    an animation: a control's state moves as libadwaita's stylesheet has
    it, and a size a breakpoint chooses changes at once.
    *For apps on atomos's own user interface library* (decision 0393,
    which amends 0257; the desktop's rulebook R20.4 and R22.10): by
    construction. The library's transitions are the kinds, and they take
    their durations and curves from `atomos-motion`; the library has no
    parameter for a duration, a curve or an animation of an app's own and
    no stylesheet, as the look is `atomos-style`'s typed values, so an
    app on it can name no curve or duration of its own. What no
    construction refuses -- a value an app steps on a timer of its own --
    review holds, as below (R20.12).

**Enforcement of rule 49:** for an app on the library, the construction
above, built with the library's runtime and components; beside it, while
any program is on GTK -- whose names and stylesheets are the scan's
subject, so that the block uirulebook2 (M22.609) replaces or removes it
with the last of them -- the lint stage's repository rule
(`atomos-conformance`, decision 0200), C-MOTION-1, "the desktop's one
motion". It reads every crate's Rust under `src/` and its build script
from the index as the compiler reads it, outside the tests and the
documentation comments, and fails a name of libadwaita's
`TimedAnimation`, `SpringAnimation`, `PropertyAnimationTarget`,
`CallbackAnimationTarget` or `Easing`, however imported or renamed and in
a macro's tokens too, a name `ease`, `ease_...` or `EASE_...`, and a
string that holds a `cubic-bezier`; and every stylesheet under a crate's
`data/` but the kit's, comments aside, for a transition, an animation or
keyframes; the rule's own source, whose cases write what it finds, it
does not read. It fails a file it cannot read; `tests/repository.rs` holds the
working tree to it alike, and its breakers and passers are its own test.
Beyond the reading, and held by review: a motion computed by hand without
a curve's name -- a value stepped on a timer, an opacity set on each tick
(R20.12).

50. **A test releases what it made, and its end proves it** (learned from
    OpenZFS, whose test suite reports the state a test leaked). What a
    test makes beyond its directory, which is released already (rule 31)
    -- a mount namespace, a loop device, a pool, a cgroup -- it holds as a
    handle the testkit made, released when the handle is dropped. At the
    test's end the testkit asserts each one released, by what the handle
    names (that device, that pool, that cgroup), never by a listing of
    the machine's: a build machine runs other gates' tests beside it
    (rule 43). A process a test starts is waited for to its end by what
    started it, before the test ends: one that still runs as its test
    program ends -- a child not waited for, a double fork's grandchild, a
    daemon in a session of its own -- fails the program's step, named on
    its log and ended (REQ-CI-672). A test that leaves one on purpose is
    mended, never excepted.

**Enforcement of rule 50:** in part by construction where a gate runs
the tests: every test program runs as a user that is not root, whom the
kernel refuses a pool and a mount outside a namespace of its own, and a
loop device unless the user is in the group `disk`, which a build
machine's is not; all but the machine-bound ones (`ci/machine-bound.tsv`)
run in a user and a network namespace of their own that end with the
test program, not with each of its tests (`atomos_ci::programs::network`);
and what a test makes inside a machine it boots goes with the machine,
which it holds as an `atomos_testkit::qemu::Machine` whose drop stops
it and its TPM, through a failed assertion too. A
control group is not held so: a test can make one in the tree its user
is delegated, and review alone would see it left. On 2026-12-24 no test
of a crate makes any of the four kinds outside a machine it boots
(`atomos-search`'s namespaced test mounts in a namespace its process
holds alone; the `cgroup.procs` written by `atomos-realtime`'s,
`atomos-peer`'s and `atomos-console-host`'s tests are files of a tree
made in a temporary directory). The testkit's handle of a kind, its
release asserted by what it names (decision 0279's class C), is built
with the first test that makes one, and with it the `lint` rule that
finds such an object made in a test but through its handle -- a
`mount`, a `LOOP_CTL_*`, a `zpool create`, a control group's `mkdir` --
roadmap M0.406; until then review holds it (a handle no test holds is
code no member calls).
A process: by construction, the stage each program of the
test steps and of the flakes stage is started through, `cargo xtask
programs enter`, which is the reaper of everything the program leaves
(`PR_SET_CHILD_SUBREAPER`, a process's own property, the same for a
slot's user on a build VM and for a person without a delegated control
group) and fails the step that left a process running
(`atomos_ci::programs::stage`; roadmap M0.400).


52. **A file's content is replaced one way: whole, and on the disk once
    it is said written; a name is moved one way.** A program that gives a
    name new content -- a state file, a key, a record, a document saved,
    a file a copy or an extraction writes -- writes it through
    `atomos_syscall_process::replacement::replace` (or `Replacement`, for
    a writer that streams): the new content is written into a file of the
    target's own directory that no name reaches (`O_TMPFILE`, or a name of
    its own, `.replacing-<random>` or a prefix its caller sweeps by, where
    the file system has no unnamed file or the process no `/proc`), given
    the owner and the mode its caller states -- exactly
    (`Permissions::Exactly`) for a program's own state, the umask taken
    off (`Permissions::Masked`) for a file a person keeps, as every
    program writes one -- synced, and only then given the target's name:
    by `renameat2(2)` over the target where it is to be
    (`Existing::Replaced`), and, where the caller asks that nothing be
    replaced (`Existing::Refused`), by `linkat(2)` or `RENAME_NOREPLACE`.
    The directory is synced last. Its durability is one of two, each with
    its own rule of when it holds: `Durability::Synced`, a replacement by
    itself, durable when the call returns; and `Durability::Batched`, the
    files of one operation -- the copies of a paste, the members of an
    extraction -- whose data one `syncfs(2)` of each file system puts on
    the disk before the first of them is named (`Batch::synced`; each
    file's own sync on FUSE, whose `syncfs` may do nothing), and whose
    names are durable once the operation syncs each directory it named
    them in, before it says it is done. A reader meets the old content or
    the new, whole, at every point a writer may stop -- an error, a
    crash, a power cut (REQ-FILE-1 to REQ-FILE-4,
    `docs/specification/files.md`). There is no third durability: what a
    program writes is worth one of these syncs or is not written to a
    file. A move of what exists already -- a file renamed by a person, a
    directory into the trash, a laid tree into its name, a folder an
    operation made under a hidden name -- is the same module's `moved`,
    `Existing::Refused` where nothing may be overwritten. A file system
    that refuses `RENAME_NOREPLACE` (NFS, 9p, FUSE) is answered by its one
    fallback, and no program writes another: a file or a link takes the
    name by `linkat(2)`, which a name taken in between refuses, and then
    loses its old one; a directory by `mkdirat(2)`, which a name taken in
    between refuses, and `rename(2)` over the empty directory made, which
    fails rather than replace one filled meanwhile (REQ-FILE-6). A cache
    entry is such a move: its name, the digest of what it holds, is known
    only once it is written, its header says its length, and a reader
    drops one a crash cut short -- syncing each cost what [measurement
    0018](docs/measurements/0018-a-walk-per-write.md) found, for nothing a
    fetch again does not give back. A program's temporary directory is
    `atomos_syscall_process::temporary::TemporaryDirectory`, its owner's
    alone and removed with what it holds; a test's stays a
    `tempfile::TempDir` (rule 31), and `tempfile` is in no program an
    image ships ([decision 0052](docs/decisions/0052-tempfile.md)). The
    module is `atomos-syscall-process`'s, beneath `atomos-syscall`, so
    that the CI's driver, which builds while `atomos-syscall` does not
    ([decision 0200](docs/decisions/0200-the-ci-in-rust.md)), replaces
    and moves by it too. GIO's `g_file_replace`, measured on GLib 2.84.4,
    writes a new file in place unsynced and syncs no directory: the GLib
    programs' own state -- a session, a draft, a list of alarms, laps
    kept -- is replaced the one way too. Two writes stay GIO's until the
    one way covers what they need: the Text Editor's save of a document,
    whose `GtkSourceFileSaver` converts the encoding, compresses and
    reaches `admin://` and remote locations, and the Clocks' export of
    laps to a place the person chooses through the portal, which may be
    no local path.

**Enforcement of rule 52:** the owner table's rows (`ci/owners.tsv`,
rule 17 of §7a) refuse, by `disallowed-methods` in `clippy.toml`,
`std::fs::rename`, the C library's `rename`, `renameat` and `renameat2`,
and `tempfile`'s `persist` and `persist_noclobber` in every crate: no crate
calls them but the module's one call of `renameat2(2)`, in
`atomos-syscall-process`'s `raw` module, under its `expect`. The `deps`
stage's graph job holds the second half over the resolved graph
(REQ-DEP-11): `tempfile` is a development dependency, or a dependency of
the test kits, the CI's driver and the manual's build alone, which no
shipped program reaches. The replacement's own tests inject a crash
before each of its steps and hold the target to its old or its new
content, whole; hold a batch to one `syncfs` before its first name; and
take each fallback through a file system that refuses
`RENAME_NOREPLACE`, on tmpfs and on the disk's, with a name taken
between its two calls.

53. **The compositor hands every interface to its handlers one way:
    through the delegation that accounts it** (C-DISPATCH-1; roadmap
    M22.442, block panelbudget). A dispatch is charged its client's
    requests alone; the clean-up the backend runs after them -- the
    objects of clients gone, and of other clients' objects the compositor
    was done with outside a dispatch -- is no client's, and what tells the
    two apart is the account `atomos_wayland::delegate_dispatch!` and
    `delegate_global_dispatch!` keep as they implement
    `wayland_server::Dispatch` and `GlobalDispatch` for the compositor's
    state. So an interface's handler is written generic over the state
    (`impl<D> Dispatch<I, U, D> for Handler`) and delegated by those
    macros; neither trait is implemented for the state by hand, and
    `wayland-server`'s own delegation macros are not used.

**Enforcement of rule 53:** the lint stage's repository rule
(`atomos-conformance`, decision 0200), C-DISPATCH-1, "the compositor's
one delegation". It reads every crate's Rust under `src/` and its build
script from the index as the compiler reads it, outside the tests, and
fails an `impl` of `wayland_server`'s `Dispatch` or `GlobalDispatch` --
named by its path from `wayland_server` or by a name the file imports
from it, renamed, in a group or by a glob -- whose third parameter is not
one of the `impl`'s own type parameters; `wayland_client`'s traits of the
same names are a client's, and the delegation's own `impl`s are its
macros' tokens. It fails a file it cannot read; `tests/repository.rs`
holds the working tree to it alike, and its breakers and passers are its
own test. The owner table's rows (`ci/owners.tsv`, rule 17 of §7a) refuse
`wayland_server::delegate_dispatch!` and `delegate_global_dispatch!` by
`disallowed-macros` in `clippy.toml`. Beyond the reading, and held by
review: a trait reached through an alias or another crate's re-export.

### Another's code

47. **Another's code is a dependency as published, or adopted** (decision
    0149): there is no third way -- no fork, no `[patch]` table, no copy
    kept as upstream wrote it. Code taken in is adopted: a member under
    `crates/`, atomos's own from then on, restructured and trimmed to what
    atomos uses -- every public item it keeps is called by a member that
    depends on it (archreview-r35; held by review: the standing review
    reads one adopted crate whole each round and shows each item's
    callers) -- held to every rule, and owing upstream no compatibility, as
    `atomos-syscall` adopts rustix (decision 0125), `atomos-wayland`
    Smithay's protocol frontend (decision 0112) and `atomos-event-loop`
    calloop (decision 0149).

    **Every crate declares what it is** (C-ORIGIN-1), once, in its
    manifest's `[package.metadata.atomos.origin]`: its `kind`, one of five,
    each decided by the brief that creates or changes the crate and
    recorded there by its author:

    - **`own`**: atomos's own code. Data or test fixtures of others a crate
      carries (a table generated from the Unicode database, a compliance
      suite) leave it `own`; its `ATTRIBUTION.md` names them.
    - **`adopted`**: another's source files taken in and followed file by
      file, whatever the source language -- a Rust crate's files
      restructured, a C library's functions rewritten line by line -- each
      file of the crate listed against the upstream file it follows, and
      each upstream file kept by its SHA-256 (below).
    - **`ported`**: another's program re-implemented, followed as a whole
      release by release (the desktop's ports, rulebook R19): its behaviour
      and documentation the reference, a module taken over naming its
      origin in its `//!` (R19.1), and no upstream file kept by its hash.
    - **`studied`**: another's work read for its design, and no line of it
      translated.
    - **`generated`**: code generated from another's data (the Wayland
      protocols' XML).

    Every kind but `own` names each upstream in a
    `[[package.metadata.atomos.origin.upstream]]`: its `name` (a crates.io
    crate's, else its repository's), its `source` (`crates.io`, or
    `git+<URL>` of the repository, no commit), the `version` the code comes
    from (a release, or a tag or commit of a Git source), the `licence` as
    upstream states it (SPDX), and for adopted and ported code the release
    or commit it `follows` now -- read, and where it mattered taken over;
    an adopted crates.io upstream adds the `checksum` of that release's
    `.crate`, as a lock names it. An adopted Git upstream that publishes
    its crate on crates.io too names the release `published` nearest below
    the commit it follows, and that release's `checksum`: no advisory
    database names a commit, so the code is judged by that release, a fix
    the commit already has cleared by a row of
    `ci/adopted-advisories.tsv`. One typed reader in `atomos-conformance`
    reads the table: a missing table, an unknown key, a kind of another
    name and a field a kind does not take are each its error.

    **The `ATTRIBUTION.md` template.** A crate of any kind but `own` has an
    `ATTRIBUTION.md` beside its manifest, which begins, after its title,
    with its head: a table of the columns `Upstream`, `Source`, `Version`,
    `Follows` (`-` for studied and generated code) and `Licence`, a row
    for each upstream in the manifest's order, saying what the manifest
    says. The prose follows -- what was taken, from where, by whom, what was
    left out and why, and upstream's notices word for word. An adopted
    crate's ends with its file list, `## Files`, total over its `src/`:
    one line for each pair of an upstream file and the file that follows
    it, `` - `<upstream>:<path>` -> `<file>` ``, the path as the upstream's
    release or repository has it and the file from the crate's directory;
    `` - own -> `<file>` `` for a file no line of which was translated; a
    remark after ` -- `. `ci/adopted/<upstream>.sha256` keeps the SHA-256
    of each upstream file followed, at the version followed, as `sha256sum`
    writes them in the unpacked release or the checkout at the commit; over
    every crate that adopts one upstream, the files listed are exactly
    those it keeps, each listed by one crate. **An adopted crate states
    what of its upstream it did not take, and why**: before its file list,
    `## Not taken` names each unit of the upstream no file of which is
    followed, `` - `<upstream>:<unit>` -- <why> ``, a unit a file or a
    directory ending in `/`. `ci/adopted/<upstream>.units` records the
    upstream's units at the version followed, one a line, none inside
    another -- of a crate `src/`'s entries, its top-level modules, and
    where a module is a collection of independent ones its entries instead
    (Smithay's `src/utils/` and `src/wayland/`, a module a protocol); of a
    project that is no crate the directories or files its code is cut from
    (quirc's `lib/` files, libwayland's `src/scanner.c` and
    `protocol/wayland.dtd`) -- so that the rule reads no network: each unit
    holds a file kept or is said not taken, never both, by one crate. A
    kept file and a unit may be any path from the upstream's root, and
    none outside it: no `/` before it, no segment `..`, `.` or empty. A
    release that changes a kept file is read before it is followed:
    `cargo xtask adopted compare <root> <upstream> <release.sha256>` holds
    the kept files to the release's, as `sha256sum` writes them over its
    tree, and fails each one changed or gone.

    **A reader of a build input written to a published grammar holds the
    whole grammar** (archreview-r25 R25-3, the owner's rule of 2026-12-23
    that an adopted project's better standard becomes atomos's): the
    Wayland DTD, any IDL or schema a generator reads. It holds the
    grammar's order and multiplicity as well as its names, refuses at least
    what the grammar owner's reference tool refuses, and its tests carry
    one case per rule of that tool, as a table: each row the tool's rule,
    where the tool states it, and an input the reader must refuse, with the
    refusal's rendered place. `atomos-wayland-scanner`'s `tests/reader.rs`
    is the first, its table libwayland 1.26.0's `src/scanner.c` and
    `protocol/wayland.dtd`, both inside the release tarball the protocols'
    pins already verify.

    - **Taken in at the full standard** (Nick, 2026-12-23 06:59,
      D-20261223-0659): from its first commit, with no lower stage and
      nothing of it left outside the rules. What it does not meet is
      brought up to them; what cannot be is put to the owner as a list,
      never granted by a block (§15).
    - **Its better standards are taken over, never ours lowered** (Nick,
      2026-12-23 03:05, D-20261223-0305). Where a project atomos adopts or
      takes in holds a higher standard than atomos's -- in its tests, its
      documentation, its error texts, its speed or its structure -- that
      standard becomes a rule for all of atomos: written in this document
      where its subject is ruled, marked "learned from" with the project,
      and naming its check.
    - **It is merged, never set beside** (Nick, 2026-12-23 03:09,
      D-20261223-0309; 04:38, D-20261223-0438-2). Adopted code goes into
      atomos's existing crates wherever they fit or can be extended, never
      as a second way beside them (§5a, one way).
    - **It brings its tests** (learned from calloop). Adopted code arrives
      with every upstream test that applies to the interface atomos keeps,
      ported to atomos's harness and named as §5d names tests. The crate's
      `ATTRIBUTION.md` lists upstream's test files, each with the atomos
      test that ports it or why it does not apply. `atomos-event-loop`
      kept the interface 26 of calloop's 63 tests exercise and ported none
      of them; 25 of the 26, ported in a scratch crate, ran, and 24 passed,
      the one failure an intended difference (archreview-r27). Its
      documentation examples count among those tests (learned from rug,
      whose 1.28.1 sources carry 1,142 examples for 1,454 public
      functions): `ATTRIBUTION.md` gives their number, each ported as a
      doc test or declined with its reason, as for its test files
      (archreview-r43). **And the
      cases of its kind's conformance suite** (learned from Smithay, which
      runs Mir's wlcs in its CI): where such a suite exists, a checklist
      generated from its case names at a pinned upstream commit records
      each case the same way. The suite is read, never run as a standing
      gate (the owner, 2026-12-18; the roadmap's dropped table, A-3).
    - **An adopted program has a name of its own** (Nick, 2026-12-23
      04:26, D-20261223-0426; the names, 06:59, D-20261223-0659-2): fish,
      adopted, is aosh, the atomos Shell; Microsoft Edit is texed; bottom
      is resmon, the resource monitor of the terminal (04:15,
      D-20261223-0415). Upstream's name stays where the origin is said:
      `ATTRIBUTION.md`, the about text and the licence notice. The
      unmodified fish that people get until aosh is ready keeps its name
      (06:59, D-20261223-0659-3), and only for a short time (08:24,
      D-20261223-0824).

**Enforcement of rule 47:** the `deps` stage's graph job
(`atomos-ci`) parses both manifests and fails a `[patch]` or `[replace]`
table there in any spelling TOML allows; holds every configuration Cargo
reads beneath the root to the keys the repository uses, by the one reader
of Cargo's configuration (`atomos-cargo`'s `configuration`, an allow-list: a
`paths` override, a `[source]` replacement, an `include` of another file
and any key Cargo learns later are refused, and Cargo is not asked what it
resolves under one); holds the toolchain's pin, which names the release
every job of the stage runs cargo under, to the one reader of the pin
(`atomos-toolchain-file`, §2), no job starting a program while it is
refused or missing or another toolchain file stands in the tree; and
fails a package of either lock built from a path that is not a member of the workspace under `crates/` -- or the fuzz
targets' own package: Cargo makes any path dependency inside the
workspace's directory a member, and `cargo deny` refuses an unknown
registry or git source, but not a path. `deny.toml` bans tracing's `log`
feature (`[[bans.features]]`), the one change a fork once made, and
`cargo deny` holds both locks to it. Stage 1's conformance rule
C-ORIGIN-1 (the `deps` stage's rules, `atomos-conformance`'s `origin`)
fails a member whose manifest declares no origin that can be read, a crate
of any kind but `own` without its `ATTRIBUTION.md` or with a head that says
other than its manifest, an adopted crate's file of `src/` its list names
in no line, an upstream declared two ways by the crates that adopt it, an
upstream file listed and not kept or kept and not listed, one listed by two
crates, a unit of the upstream neither followed nor said not taken, or
said not taken and followed, a kept file or a unit outside its upstream's
root, and a record of `ci/adopted/` of no adopted upstream. What
adopted code follows is read from the manifests alone, never kept beside
them. The `deps` stage's
`check_adopted_advisories` (the CI driver's `adopted` job, decision 0200)
fails a vulnerability or an unsound advisory
against a version followed -- or, for an upstream followed at a Git commit,
against the release it names as `published` nearest below the commit -- read
from the run's advisory snapshot, unless a
row of `ci/adopted-advisories.tsv` clears it and holds: the fix taken over
in a commit of the history that changes the adopting crate, or the
advisory's file one the crate does not follow. It also fails a snapshot that
holds no advisory and a version followed that upstream yanked (read from the
snapshot's index entries), and says an unmaintained advisory or a notice
without failing it. What the snapshot cannot judge -- every version
followed where no snapshot is current, the yanked versions of a release no
index entry it keeps holds -- it names version by version as a skip
(`cargo xtask adopted unjudged`), never a pass; each upstream followed at a
Git commit it says in a note, judged by its published release or, where it
names none, by nothing, and a yank of a release only nearest below the
commit is a note too, since the commit is not withdrawn with it. A newer upstream release fails no tree: the
upstream watch, the scheduled job `upstream-watch` outside the stages
(`crates/atomos-ci/src/watch/`), reads each upstream followed once,
however many crates follow it -- a crates.io release, a Git tag, or the
commits after a Git commit that change a file followed or name the
upstream -- holds the kept files to the version followed both ways, and
makes a newer release a dated work item, due by the intake's rule (a week
after it came out, at once where it speaks of security or changes a
safety comment), its deadline 14 days after that or 2 where urgent; a
version followed that is yanked, not the file recorded, or recorded with
files not its own is urgent at once (decision 0125 §6, changed 2026-12-22
and 2026-12-26). The same job says each crate of either lock whose newest
release is past the intake's week.
Of what rule 47 asks of adopted code beyond that: the full
standard, the merge and the better standards are held by every check of
this document and by review (decision 0279 §7), and each learned rule
names its own check. Its upstream tests and an adopted program's own
name: review: until M3.88 (06-originmanifest), whose manifest of each
crate reads `ATTRIBUTION.md`'s list of upstream test files, each with
the test that ports it or its reason, and whose register of adopted code
names each program's own name beside upstream's; a suite's checklist of
cases: review: until 06-waylandspec (wlcs) and 01-wlbackend
(libwayland's tests).

51. **A property test keeps its failing cases beside it** (C-TESTCODE-5). proptest keeps
    the seed of every case it found failing, shrunk, in a file it reads
    again before any new case, so that every later run tries that case
    first; committed, the file pins the case for everyone. Every block of
    `proptest!` opens with the testkit's one configuration --
    `#![proptest_config(atomos_testkit::properties::configuration())]`, or
    `atomos_testkit::properties::with_cases(n, why)` with rule 34's reason --
    which keeps them as `<file>.proptest-regressions` beside the test's own
    `<file>.rs`, under `src/` and `tests/` alike. proptest's own default
    looks for a `lib.rs` or a `main.rs` above the test's file, finds none
    above a crate's `tests/`, and says so at every failure before it keeps
    the case beside the test after all (archreview-r27 R27-2). A case a red
    run kept is committed with the change that mends what it found -- the
    code, or the generator where the code is right and the generator said
    something else (§7's rule on a found defect). The CI's driver names
    every case a run's tests added, with its file, in the run's
    `events.jsonl` -- which a gate's virtual machine sends home with every
    run, red or green -- and says it in the run's output, so that a case
    found there is in the record rather than returning, unexplained, in
    another block's run.

**Enforcement of rule 51:** the lint stage's repository rule C-TESTCODE-5
(`atomos-conformance`, decision 0200), §5d rule 51. It reads every Rust
file of the crates but the tests' fixtures and goldens as the compiler
reads it, and fails each invocation of a macro named `proptest` whose first
inner attribute is not `proptest_config` with a call of
`atomos_testkit::properties::configuration()` or `with_cases(n, why)` by that
path -- in the testkit's own code, `crate::properties` -- each
`<file>.proptest-regressions` beside no `<file>.rs` of the index, or
beside one that holds no block of `proptest!` -- the cases of a test
gone or moved -- and a file it cannot read. The lint stage's
rule C-DATA-1 admits such files under `src/` and `tests/`.

### The glossary

| Concept | The word | Not |
| --- | --- | --- |
| A variant's spelling in a file | `word()` | `as_str()`, `name()` |
| A kind of key in the register: its role, holder and home (Q-489) | `KeyKind` (`policy::keys`) | `key::Kind`, which is a key's algorithm and signature scheme |
| A value's one text for a person | its `Display` | `name()`, `described()` |
| A value's sentence for the log | `said()` | `shown()`, `described()`, `describe()` |
| Another's text made safe for a terminal | `escaped()` | `shown()` |
| A parser | `read` | `parse`, `from_text` |
| An error value | `error` (`why` for a passed-on reason) | `e`, `err` |
| An RSA public key's parts | `modulus`, `exponent` | `n`, `e` |
| A configuration block's module | the block's key: `networks`, `users` | `network`, `accounts` |
| The base module that makes an account (§5a), and the block of the people who log in (§5b) | `account`, `users` | -- two things, two words |
| The vault a device keeps of what it makes (decision 0033), and the passphrase the hypervisor passes | `device_vault` (`DeviceVault`), `hypervisor` | `runtime` (Q-356's runtime data alone), `kept`, `credential` |
| OpenPGP's radix-64 wrapping | `armour` | `armor` |
| The module of `atomos test` | `testing`: `test` is Rust's own test crate and attribute, and a module of that name reads as tests | `test` |
| An American spelling, a name another API fixes (`Serialize`) | as that API spells it, on `ci/foreign-words.tsv` | a spelling of our own |
| A test's scratch directory | `TempDir` | `Workspace`, `Scratch` |
| A file given new content whole, synced before it is named | `replace`, `Replacement` (`atomos_syscall_process::replacement`) | `write_atomic`, `persist`, `save_atomically` |
| A program's own directory for a while | `TemporaryDirectory` | `TempDir` (a test's), `scratch` |
| The kernel command line | `cmdline` (the kernel's word) | `command_line` |
| The module of the operator's `tests:` block | `operator_tests` | `tests` |
| Jinja's `is` tests, in the template engine | `predicates` | `tests` |
| The template engine's lexer | `Lexer`, `lex` | `Tokenizer`, `tokenize` |
| A module of what several others need | named for what it holds: `bounds`, `escaping`, `undefined`, `splitting` | `utils`, `util`, `common`, `helpers` |
| The one append-only log engine, `atomos-ledger` (decision 0307), and nothing else | `ledger` | for the CI's share of the machine `ledger` (it is the `allotment`), for the archive manager's marks of half-written files `ledger` (they are its `register`) |
| The one log of signed acts on whether a subject is admitted (decision 0379), and its crate | the admission `register`, `atomos-register` | `approval list` and `device directory` for its acts, which the register replaced (decision 0379 item 1); the archive manager's marks of half-written files keep their own `register` inside that crate |
| A log's signed head (decision 0307), and a secret bound to a machine's TPM | `checkpoint`, `seal` -- two things, two words | `seal` for a checkpoint, `sealing` for a journal's checkpoints |
| The files the build makes over the finished image for its programs to read -- by the image's seven cache builders (`sandbox::Cache`, one of them) and by atomos (the journal's catalogue) -- and the build's own store of what it fetched and made (`store::Cache`) | `image_caches` for the phase that makes the image's, and `Cache` qualified by its module: `sandbox::Cache`, `store::Cache` | `image_caches` for the build's store; a bare `Cache` where both modules are in reach |
| A machine's actual state apart from its plan (§11e) | `deviation` (the owner's word, 04:23); §11e's prose keeps his verb, "departs" | `departure`, `drift` -- the network's records keep `drift` until 47-netreconciler |
| Whoever supplies a piece of software, as CycloneDX, NTIA and CISA say it (decision 0281) | `supplier` | `maker` |
| A Debian userland a person develops and runs foreign programs in ([decision 0298](docs/decisions/0298-development-environments.md)) | `environment` (development environment in prose); every other sense is qualified: environment variables, a test environment, a build environment | `container`, `toolbox`, `box`, `devenv` |
| The atomos Desktop's top bar, activities overview, dock and window switcher (roadmap M22.262), and fish as atomos adopts it, `aosh` (D-20261223-0426, -0659-2) | `desktop shell` (in prose; its identifier `de.ts13.atomos.DesktopShell`, its crates named for it from the repository's move), `the atomos Shell` -- two things, two names | `the atomos shell` or `the atomos Desktop's shell` for the desktop's; its former identifiers `de.ts13.atomos.Shell` and `atomos_shell_v1` |

## §6 Error handling

`thiserror` for library errors, `anyhow` **only** at the CLI boundary. No
`unwrap()` and no `expect()` outside tests, ever (C-PANIC-1). No `panic!` or
`unreachable!` outside tests either, but where a failure is genuinely a
programming error, and there with a message that names the violated
assumption.

**An error says its cause once** (C-ERROR-6). It either names the cause in its own message
or returns it as `source()`, never both. Which one: `source()` when the cause is
another error type a caller might inspect, the message when it is a string that
exists only to be read. A layer that does both makes a printed chain repeat its
innermost cause once per layer above it — a failed package step once said "the
sandbox could not be set up" four times. **Where an error is reported or
made text, it is said whole** — `atomos_error::said`, its message and every
cause under it (§5d rule 39) — since a message alone leaves its source out.
**No cause under an error a secret passes through may carry that secret** (C-ERROR-8). An
error of a crate a secret passes through -- the vault, the keyring, every
reader of a credential, all that hold an `atomos-secret` type -- holds as `#[source]`
an error of `std::io`'s or of atomos's own, never one of another crate's that
may say the input it was handed — a serde or base64 error over secret bytes
would put them in the journal the moment the chain is said; its reason is
said in its own message, in words that name no input (the lint stage's
rule §6 secret causes).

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

**Feedback is part of the tool, at every level** (a principle the owner set,
2026-10-06): sensible feedback while it works, debug information deep enough to
find a fault without re-running it with prints added, and a clear message when
something does not work — implemented as solidly as the build itself, so that
atomos is usable and what it did can be followed. A message that leaves its
reader guessing is a defect, like a wrong result.

**Every refusal says what can be done** (learned from OpenZFS, whose
commands name a remedy with their errors; archreview-r35). This widens the
fourth point above from the build's errors to every refusal: a program of
atomos that refuses an input, a request or a state says what the person
can do about it -- the command to run, the field to change, the page to
read -- and, where nothing can be done, says that. Of the 199 error texts
of the area that review read, 14 suggested an action. **A code another
interface defines is said by its name and its meaning** (archreview-r34
and archreview-r35): an errno, a signal, an exit status, a library's or a
device's return code is shown as `EACCES (13): Permission denied`, never
as a bare number, in `Debug` as in `Display`, since a failed assertion
prints `Debug`. atomos's `Errno` printed `Errno(13)`, where rustix's prints
the code's meaning. **Enforcement:** for warnings and refused findings,
the catalogue, whose entry holds what to do about it (§6a); for other
errors, review, until they have identifiers ([round 14's
W11](docs/planning/round-14.md#w11--the-command-line)); for `Errno`, its
table test, once the soundness work on the system-call crates
(syscallsound) has it print its name; for `Signal`, the same, once the
process crate's rework (06-processhalf, its item 8) has it print its
name; for every other foreign code, review (the coordinator accepted the
rule with these two carriers on 2026-12-23 15:00, archreview-r34 R34-16).

**The line, every value masked** (D-20261225-0413-6, the owner's: a
configuration's refusal helps as Rust's compiler does -- the faulty line, the
place, a suggestion for the mend, never a secret;
[decision 0018](docs/decisions/0018-what-a-template-error-says.md), amended
2026-12-25). A refusal of a configuration is shown as a compiler shows a
diagnostic, by its one renderer (`atomos_config::diagnostic`): the label and
the field's path, the file, line and column, the line itself with what is
refused marked beneath it -- for a contradiction each of its places with its
own line -- what was expected, what was found, and `help:` with the mend where
one is known: the nearest key of the block, the nearest name the project
gives, the words a choice has (`atomos_yaml::near`, the one function every
suggestion is made by). In the line every value and every comment is
asterisks, the keys, the indentation and the punctuation as written
(`atomos_yaml::excerpt`): one asterisk a character, and a fixed number under a
field a secret is referred to in and under every key of the file its block
does not take, so that not even a secret's length is shown; past the last
thing the reader read in a line that stopped it, everything, as that fixed
number. The words of a refusal quote the value of
the field it is about only where the schema knows that field holds no secret,
and name what was typed when it is a name -- a key, a variable, a module;
never the text after `vault:` of a refused reference, where a person who
mistypes pastes the secret itself. Every refusal a reading can tell apart is
said -- every file of a project read whatever another says, every key nobody
knows in one file, every machine assembled whatever another's assembly says
-- and their count after the last; a refusal that follows from one said, a
field missing for a key mistyped, a type's check of itself once a field of it
was refused, is not said again. A removed key is refused at the key, its
reason the mend. The checks of one machine's coherence still stop at their
first contradiction (roadmap M3.293, Left). A
file template is no configuration's YAML: its errors still quote no line
(0018).

**A refusal names its place: file, line and column, in every text format**
(C-REFUSALS-1; archreview-r33 R33-12; libwayland's scanner, which names `file:line:` and
whose tests assert it, set the standard the YAML already met). A refusal of
a text input names the file, the line and the column -- the column in
characters, as an editor counts them -- computed once per format by that
format's one reader, in the one place type, `Location` (atomos-text-location's,
which every reader names there): the reader carries it in its refusal, and a
caller that knows the file names the file beside it. A byte offset is the
place only in a binary format. Every refusal test asserts the rendered
place. `ci/text-readers.tsv` lists the readers of text formats, each
`located` or a named debt with what ends it, and the `lint` stage holds
every located one's refusal type to a struct carrying `Location`
(`atomos-conformance`'s rule §6 places).

**A peer's fault never fails the instance of its connection** (answeredrefusal,
2026-12-27, roadmap M22.627). An instance systemd starts for one connection (`Accept=yes`)
that exits with anything but success is a failed unit, and a failed unit
fails `systemd-boot-check-no-failures` and with it a version's trial: a
person who may connect to the socket would make the machine's update fall
back (the search feed's refusal of a home did, in a desktop's trial). So
an error that ends such an instance says on whose side its fault lies, by its
type -- `atomos_error::Sided`, each variant decided where it is declared,
never by its text -- and the program ends as `atomos_journal::per_connection`
decides: what the peer asked and was answered, sent wrongly or left unsent
(a refusal, a call not known, a message that is none, a peer gone or silent)
with success, said at notice with its reason; a fault of its own (its
connection not taken, a table it could not read, a step the kernel refused
it) with failure, said at error. No unit lists an exit status as a success
(`SuccessExitStatus=`) for it, and no check of the boot makes an exception.
**Enforcement:** review, and each such program's own tests, which run it
over a real connection and assert its exit status for a peer's fault and
for its own; the per-connection services that do not end through
`per_connection` yet, and their carrier, are roadmap M22.627's.

**The same in every build.** What a message says may not depend on the build
profile: a test that proves a message the shipped binary does not print proves
nothing.

**Enforcement:** by construction, held by the compiler. A crate root sets no
lint level but §3's (C-FORM-2, decision 0286), so the clippy stage denies
Clippy's `expect_used` and `unwrap_used` in a pass of its own over the
product's code alone -- `cargo clippy --workspace --lib --bins --exclude
atomos-testkit --exclude atomos-desktop-testkit --all-features -- -D
clippy::unwrap_used -D clippy::expect_used`, every library and program of
the workspace but the two test kits, compiled without its tests, so that a
test needs no allowance to stop where what it expected is not so. The
`lint` stage's rule of §6 (`atomos-conformance`, `panics`) holds that
nothing of the product lifts either, since an attribute in the code
outranks the command line. `deny.toml` lets `anyhow` be a dependency
of `atomos-cli` alone (and of the manual's toolchain, which
`atomos-manual-build` alone reaches), so no other crate can name it.
Validation tests assert on the rendered message, including line and column,
so a lost span breaks the build.

## §6a No silent behaviour

**When in doubt, fail.** Never guess, and never slip in a default where the
intent is unclear — make the user say what they mean.

The distinction that matters is between a recommendation and a guess:

| | |
| --- | --- |
| **A recommendation** | The answer almost everyone wants, with its reason, which `atomos init` writes into the file and a refusal proposes -- never filled in where nothing is written. In the configuration, absence means nothing, never something (the owner, 2026-12-17, [decision 0100](docs/decisions/0100-no-implicit-choices.md)): a choice is written where it applies, and what atomos does without a line is its documented standard or follows from what is written. A site's `timezone` is recommended as the computer's that runs `init` |
| **A guess** | Picking one of several plausible readings because picking is easier than asking. There is no such thing as a safe one |

A guess is worse than a failure in exactly the way that matters here: the
failure happens now, at the line the user wrote, and the guess happens later,
somewhere else, as behaviour nobody asked for. That is the whole reason level
two of the check step exists (§7).

This has teeth beyond configuration. A check that cannot run reports a skip and
is counted (§10). A module that cannot do what it was asked fails the build
rather than doing something close. A value that arrives in a form nobody
anticipated is an error, not a best effort.

**Enforcement:** partly the `contract` stage, which fails a skip under
`--strict`; mostly review, and mostly the habit of asking, of any new branch,
what it does when the input is surprising.

### A decision the build derives is a decision it says out loud

Much of what a machine is follows from the configuration without being written
in it: a machine that serves a network asks its own resolver, a machine with a
pool remembers its first boot, the wireless country comes from the timezone.
Deriving these is right — a field for each would be a field for contradicting
the rest of the file — but a derivation nobody sees is exactly the silent
behaviour this paragraph forbids.

So **every derived, implicit decision is printed on the command line when the
machine is built**, by `atomos validate` and `atomos build` alike: what was
decided, and what it was decided from. Nothing that shapes the machine happens
without a line saying so.

**Enforcement:** the derivations live in one function in `atomos-config`, which
the commands print from, so a derived decision that is not in it is a decision
that is not derived there.

### Nothing is made in the shadow

The owner's rule (2026-10-18), and not one to argue with:

> **atomos makes nothing unasked in the background.** Everything that comes
> into being — accounts, groups, networks, directories, keys, files, units,
> certificates, openings in the firewall — is declared visibly in the
> configuration, or documented and argued.

The second half is not a loophole. What atomos must make to work at all — the
keyring's unit, the journal's directory, the kernel's settings — is listed on
the page of the module that makes it, with its reason, and what follows from
the configuration without being written in it is said on the command line
(above). What a Debian package makes itself stays Debian's (§12a) and is
listed where atomos relies on it. An account, a network or a key that nobody
declared and that no page names is a defect.

What every image has without a line saying so is gathered on one page,
[docs/build/what-every-image-has.md](docs/build/what-every-image-has.md),
each with where it is argued.

**Enforcement:** the build holds every image's **accounts and groups** to
what its composition derives before anything is packed, both ways, and
refuses each difference by name (`atomos_engine::derived`, roadmap M15.108,
[decision 0264](docs/decisions/0264-one-composition-model-for-everything-an-image-ships.md)):
Debian's by decision 0026's tables and the packages installed, the ones
`users` declares, atomos's own (`atomos_config::accounts::ATOMOS`, each with
the module that makes it) where that module ran, and the memberships
`users.groups` declares; each name one line, and base-passwd's names the ids
decision 0026 gives them, which no other name holds. **Units** a package's script enabled are taken back
after every install, so that what starts is the root's, systemd's own or a
module's (Q-398, `package_units`). **Openings** are what one list writes, and
a running machine is scanned for any other (`firewall:answers`, §11c);
**private keys** are refused by the audit. **Files** -- that every file of an
image has one owner, a package's list, a module's write or a build product --
is held with the composition record's checks (roadmap M15.67); until then,
review ([round 14](docs/planning/round-14.md#w1--take-away)).

### Every warning has an identifier

The owner's rule (2026-10-18):

> **A catalogue of warnings and errors, structured by category — security and
> configuration sense at least — an identifier for every entry, documented and
> lookup-able**, kept and extended with the code. Every warning a build raises
> is collected at its end in one overview.

*(Its categories superseded by [decision
0154](docs/decisions/0154-one-taxonomy-of-findings.md), 2026-12-20: an entry
has one of four kinds, below, and no category; the rest of the rule
stands.)*

- A warning is raised through the catalogue alone, never as a line printed
  where it happens: its identifier, kind, text, why it warns and what to
  do about it are one entry, with a page under `docs/warnings/`
  (C-WARNINGS-1).
- Every entry has one of four kinds ([decision
  0154](docs/decisions/0154-one-taxonomy-of-findings.md)): *held until
  acknowledged* (about the configuration's described state), *operational*
  (what an operation met: recorded, signed, shown, never acknowledged),
  *information* (no bearing on security, reliability or correctness: a
  note) and *refused* (an error). There is no tier between them.
- **Every finding about the configuration holds the build until it is
  acknowledged** (the owner's rule 3.1, 2026-10-25, made whole by decision
  0154): `validate`, `build` and, for the hardware, the installer stop at
  it, naming the acknowledgement that lets it build. An acknowledgement
  names the identifier, the `subject` where the entry raises more than one
  -- one for each pool, network, account or port -- and a reason, which is
  required. The risk analysis decides only whether a finding exists and
  how it is worded, never that one stops holding. A hard error can never be
  acknowledged (Q-225), nor an operational finding: four eyes in operation
  are an approval between administrators, not an acknowledgement.
- A warning without an entry, or an entry no code raises, is a defect.
- **A running machine judges itself by entries of the same catalogue**
  (roadmap M7.18, [decision
  0302](docs/decisions/0302-what-a-machine-says-of-itself.md)): each check
  `atomos status` says is a runtime entry of `atomos-catalogue`, *operational*,
  with its check -- the status item and category it belongs to, a row of the
  one table of thresholds in base units with vectors below, at and above
  each bound, or, where there is no threshold, its source's states or marks
  and why, a remedy at every problem verdict, and what to do where its
  source cannot be read (C-WARNINGS-3). Its pages under
  [`docs/warnings/runtime/`](docs/warnings/runtime/README.md) are generated
  from it. As Kea checks its messages, every runtime entry and every
  message of the journal's catalogue is raised at exactly one place --
  its evaluator, its writer -- and every identifier, a finding's, a runtime
  entry's or a message's name, names one entry alone (C-WARNINGS-2).

**Enforcement:** a `Warning` is made from a catalogue entry or not at all
(`crates/atomos-config/src/warnings.rs`, decisions
[0042](docs/decisions/0042-the-warnings-catalogue.md) and
[0154](docs/decisions/0154-one-taxonomy-of-findings.md)); the `docs` stage fails on
an entry without its page in [`docs/warnings/`](docs/warnings/README.md), a page
without its entry, and an entry nothing raises. A warning logged with `warn!`
rather than raised is refused by clippy's `disallowed-macros` (`clippy.toml`),
in tests too: the `clippy` stage, of the feature and release tiers, fails on it,
and the commit tier does not see it. An error has its identifier as a
warning does: a refusal is an entry of the same catalogue, of the kind
*refused*, said as `error[<id>]` at its line
([the findings' catalogue](docs/warnings/README.md#four-kinds),
`atomos-catalogue`).

## §6b The command line speaks one way

Four rules, set by the owner as fixed parts of this contract (2026-10-10),
the fifth, how another's text is shown (archreview R26-9, 2026-12-24), and
the written standard of the `atomos` command line that completes them
(2026-12-13, 2026-12-16). They hold for **every** atomos tool and command —
building an image, writing one to a disk, checking a settings file,
installing a machine — not for one of them.

### One way of showing progress, everywhere

**Every command shows what it does the same way**, from one crate,
`atomos-output`, which every tool prints through and nothing prints around:

- **The route first.** A command works out every step it will take before it
  takes the first, and shows how many there are — *step 3 of 41*, with real
  numbers, and a progress bar over the whole run.
- **One line per running step**, with the activity indicator on that line —
  never a second line for the same step.
- **A finished step is a line of its own with a check mark**, and the next step
  starts below it. A failed one says so in the same place, and the run stops
  there.
- **Steps are named as what they do**, in precise, sober words — "Install
  packages: nftables, unbound", not a phrase that plays — and fine enough that the
  list says what happens.
- **The summary at the end is laid out**, as a table or a framed block, not a
  heap of lines.
- **No emoji.** A check mark is the one symbol, and it is drawn so that it reads
  as professional output. Colour only where a terminal takes it, and never as the
  only carrier of meaning, and decided by `atomos-output` alone: clap is built
  without its `color` feature, so `--help` and a usage error are plain text
  (decision 0156).

**Enforcement:** `ci/deny-shipped.toml` bans clap's `color` feature, and
the `deps` stage's shipped job runs `cargo deny` with it over the graph of
each program a release ships, without its development dependencies. The
compiler refuses a print macro and `dbg!` outside the tests -- Clippy's
`print_stdout`, `print_stderr` and `dbg_macro`, denied for the workspace --
and a handle to standard output or standard error, by `std::io::stdout` and
`std::io::stderr` in `clippy.toml`'s `disallowed-methods`, in every crate but
`atomos-output` and `atomos-tui`, each of which says so in an `expect` at its
root (decision 0259 §14: the construction in place of the `contract`
stage's scan). The daemons that run inside an image, which answer a serial
line or a socket rather than a person, are the named exception, each with
its `expect`, and so is one line: the notice the inside of the build sandbox
gives the build that started it, which that build says as a warning, under
an `expect` on the one function that writes it. A stream's handle that is no
output -- a channel handed to a child, a descriptor duplicated -- says why
in an `expect` on its item. An app of the atomos
Desktop is a program inside an image too, started by the session rather
than run by a person at a terminal: it says its journal line through
`atomos-desktop-kit`'s `journal::say` (§5d rule 27), over atomos-journal's
journal of the process, whose one file writes text on standard error where
no journald listens (decision 0256), and answers on its command line
through GApplication's own `print_literal`, which the session's terminal
shows.

### Another's text is shown escaped, and measured by one table

**What another wrote reaches the terminal only escaped** (archreview R26-9). A
program's output, a file's name, a peer's answer, a logged line's message and
fields: `atomos-output` escapes every text it is handed where it enters -- a
title, a step, a label, an outcome, a summary's cell, relayed output as its
bytes, a logged field kept as typed data -- before it lays it out and colours
it, never where it writes, so that nothing but the display's own colours and
drawing acts on the terminal. What must never reach a terminal raw is one
classification, `atomos-terminal-text`'s `Control` -- the C0 and C1 controls,
DELETE, the bidirectional formatting characters -- with the bytes that are no
part of well-formed UTF-8, and it is shown in one form, `Foreign::escaped`,
injective and keeping line feeds; a value among others on a line is
`Foreign::quoted`. A display path of its own -- a command quoting a name in
another style -- builds on the same crate's pieces, and never filters or
escapes by a rule of its own. atomos's own words pass the same escape: a
note naming `C:\temp` shows `C:\\temp`, its backslash doubled because `\t`
would read as a tab's escape -- and a backslash is doubled only where it
would. The specification is `docs/specification/output.md` (REQ-OUT-1 to 5).

**How wide a text is comes from one table**, `atomos-terminal-text`'s
`columns` and `width`, generated from the Unicode Character Database of the
tree's one Unicode version (decision 0205) by the rules glibc's `wcwidth(3)`
follows, and never narrower than a terminal draws: no hand-written width
table, and no second Unicode version. The database's files are taken in by
`cargo xtask unicode <directory>` from where they were fetched by hand,
checked against their published SHA-256 first; the table is written by
`cargo xtask ci --fix`, never by hand.

**Enforcement:** the lint stage's rule of this section
(`atomos_conformance::character_database`) fails a width table that is not,
byte for byte, what the files beside it make, and files that do not read or
are of two versions; `atomos-terminal-text`'s tests hold every file to its
recorded SHA-256, and the columns to glibc's table over every Unicode scalar
value; `atomos-output`'s property test hands the display any bytes through
every entry and finds nothing that acts.

### One switch for detail

**`-v` / `--verbose`, the same on every command, and nothing between.** There
are no levels: without it, the steps and the summary; with it, everything —
every module's log lines and every diagnostic — between the steps, still laid
out. Every module and every part of the software can log, and verbose is where
it is seen.

**Enforcement:** a test asks every command for `--verbose` and refuses a
counted flag.

### One terminal interface

**Everything interactive is one crate**, `atomos-tui` — the installer, asking
for a secret on a machine without persistence, and whatever comes later — so
that the look, the keys and the quality cannot drift apart. `atomos-output`,
for status that asks nothing, draws its few lines itself (Q-205); `atomos-tui`,
for questions, rests on widely used Rust libraries.

**Enforcement:** `deny.toml` bans every terminal library — `console`,
`indicatif`, `ratatui`, `crossterm`, `termion`, `cursive`, `dialoguer`,
`inquire` — but as a dependency of `atomos-tui` and `atomos-output`, so
that the `deps` stage's `cargo deny check bans` refuses any other crate that
links one, directly or through a crate of its own. Both draw their few lines
themselves today, so every one is banned outright; the crate that takes one
is named as its `wrappers` there in the same change.

### Every command runs without a person

**Every command and every interface can be run completely non-interactively.**
One option, the same everywhere — `--yes` — means that nobody is there: every
confirmation counts as given, and everything that would otherwise be asked comes
from a parameter, a file or the vault. **Before the first step**, a command
checks that a run without a person can finish; what is missing is an error then,
naming every missing answer, and never a question halfway through. Without a
terminal, a command behaves as under `--yes` except that it gives no
confirmation of its own accord: it refuses.

**Enforcement:** a test runs every command with `--yes` and no terminal, and
fails one that waits for input.

### One written standard for the command line

**The `atomos` command line follows [its standard](docs/cli/standard.md)**
(the owner, Q-422 and Q-501): one grammar, `atomos <verb>` or `atomos <noun>
<verb>`, under closed lists of top-level verbs, nouns and verbs; a
positional only for the verb's object; the project as `-p/--project`; the
common flags of one meaning and spelling, `--verbose`, `--yes[=<NAME>]`
and `--json` global; standard output for the answer alone; one exit-code
table; confirmation by what is lost, the typed name for what cannot be
undone; `--dry-run` on every command that changes state; help, manual
pages and completion from the grammar; no alias. Each rule there has its
identifier, `CLI-<n>`, and its check; a rule without one binds review
through the standard's checklist. A new command or flag is a change to
that standard's tables where it adds a word, argued there.

**Options are read one way in all of atomos, and it is GNU's** (the owner,
2026-12-23 06:59, D-20261223-0659-4): every program's command line is read
by `atomos-arguments` as glibc's getopt_long reads it. A program whose
words are an expression or operands where GNU's own program reads no
options (`find`, `test`, `expr`, `echo`, `printf`, `dd`) keeps that
language, declared in the model for its help, completion and surface.

**Enforcement:** the tree test, `atomos_cli::command_line::standard`, walks
the grammar against every mechanical rule (decision 0285), each check
proved on grammars that break and keep it, and fails a departure that
`ci/cli-standard-gaps.tsv` does not list and a row of it no departure
needs -- the list only shrinks. `docs/cli/surface.txt`, the whole surface
written from the grammar, is a golden file, so a change to the command
line is a reviewed diff. Every `$ atomos ...` line of the help, the
README, `docs/` (its dated records aside) and the manual is parsed by the
grammar
(`tests/documented.rs`, `tests/readme.rs`).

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

### Generated configuration is validated by the tool that reads it

Wherever this project writes a configuration file in **somebody else's
grammar** — nftables' ruleset, Unbound's and Kea's configurations, a systemd unit, a
NetworkManager keyfile — it is not enough to assert that we rendered the text we
meant to render. That tests our own intention against itself. **The tool that
reads the file has to say the file is valid**, and where it offers a way to ask,
asking is mandatory:

| The file | The oracle |
| --- | --- |
| The squashfs image | `unsquashfs`, and a differential run against `mksquashfs` |
| `/etc/nftables.conf` | `nft --check -f`, and the ruleset actually loading on a booted machine |
| A systemd unit | `systemd --test`, which loads it unprivileged and prints how it split every command line, and `systemd-analyze verify` — and the unit actually starting; Debian's, pinned (decision 0077) |
| Unbound's configuration and fragments | `unbound-checkconf`, in a mount namespace that puts them where they are read, and a running Unbound asked with `dig` -- over TLS against an upstream of the test's own, refused where the TLS is weaker than the build says |
| Kea's configuration and its parts | `kea-dhcp4 -t`, with the interfaces it serves made in a network namespace |
| A router pair's Kea failover ([decision 0128](docs/decisions/0128-a-router-pair-shares-its-leases-through-kea.md)) | Two Kea as the build configures them, in network namespaces on one wire, with certificates as the keyring issues them, and busybox's `udhcpc` as the clients: hot standby reached, a lease in the standby's file as the primary hands it out, and the standby serving once the primary is killed, its last state no longer hot standby (`two_keas_of_a_pair_share_their_leases_and_the_standby_serves_once_the_primary_is_gone`); the channel cut, the primary serving alone and the standby never taking over (`a_pair_whose_channel_is_cut_is_served_by_its_primary_alone`); both members started while the channel is cut and the network split between them, one address handed to two clients, and one server again once they meet (`a_pair_started_apart_serves_twice_and_comes_back_to_one_server_once_it_meets`); a partner with a server certificate of the project's own CA refused at the handshake, a client without a certificate refused, and a third holder of a pair certificate answered the failover's own commands alone (`a_pair_s_kea_refuses_a_stranger_s_certificate_a_client_without_one_and_all_but_the_failover`); a member given its credentials empty serving alone as the primary and not at all as the standby (`a_member_given_no_certificate_serves_alone_as_the_primary_and_not_at_all_as_the_standby`); each member's own ruleset loaded, the failover through restarts and a storm of clients with no connection refused, and a third address never reaching the handshake (`the_failover_lives_within_the_firewall_s_ceiling_on_its_port`) |
| A router pair member's certificate ([decision 0128](docs/decisions/0128-a-router-pair-shares-its-leases-through-kea.md)) | `openssl verify` takes it as a client's and a server's against its pair's root, and refuses a server certificate of the project's own CA against it (`openssl_verifies_a_pair_member_as_client_and_server_against_its_pair_alone`) |
| The names of the leases ([decision 0076](docs/decisions/0076-lease-names-read-from-kea-s-leases.md)) | Kea, the service that reads its leases and Unbound running, a DHCP client on a wire to them, and `dig` -- and the service fed a lease file written by an adversary |
| sshd's fragment | `sshd -t`, and `sshd -T` for what it would do for a declared account; Debian's, pinned (decision 0077) |
| The file a generated `WireGuard` peer is handed | `wg-quick strip`, and `wg setconf` on a `WireGuard` interface in a namespace of its own, whose `wg show` says back the keys, the endpoint and the network |
| NetworkManager's settings | `NetworkManager --print-config` against empty directories; Debian's, pinned (decision 0077), its run directory a tmpfs of the test's namespace |
| An SSH key pair | `ssh-keygen -y` derives the public half from ours and the two lines have to match; `ssh-keygen -l` says what it is; Debian's, pinned (decision 0077) |
| A `NetworkManager` keyfile, when the network phase writes them (Q-052) | `nmcli --offline connection modify` round-trips it — a value it drops is a value we got wrong; Debian's, pinned (decision 0077) |
| A Debian package name this project can ask for | `apt-cache show` against a real package index — a name without a `Version:` record is a typo, and a typo in a package list is a build that fails after it has already fetched a base image and installed half a system |
| The module blocklist | The kernel's own `modules.builtin` and `modules.dep` — no blocked module is built in, where the kernel's refusal by name never meets it, and nothing that depends on a blocked module was left out |
| Every `modprobe.d` file atomos writes | `modprobe --showconfig` with the file — every line is said back as written: kmod drops a backslash, which garbled a shell's expression once; Debian's, pinned (decision 0077) |
| A GUID partition table | `partx --show` — the partitions are where the table says; Debian's, pinned (decision 0077) |
| A table another system's tool wrote, with the slots added (decision 0061) | `sfdisk --verify`, and `sfdisk --dump` saying every partition it held as it did before; Debian's, pinned (decision 0077) |
| An ESP another system made, atomos's files written into it | `fsck.fat -n` finds nothing wrong, and `mtype` reads atomos's files and the other system's as they are; Debian's, pinned (decision 0077) |
| The firmware's boot entry atomos writes beside another system (decision 0061) | `efibootdump` decodes it as naming atomos's loader on its ESP, and it matches the entry `efibootmgr` writes for the same loader byte for byte |
| The DHCP server a breaker or the prober stands for in a test (`atomos-testd serve-dhcp`) | busybox's `udhcpc` in a network namespace of its own, alone and beside a way out with a default route, is handed the lease on its own network |
| The DHCPv4 client and its codec ([decision 0137](docs/decisions/0137-dhcpv4-a-state-machine-of-atomos-s-own.md)) | Kea, Debian's pinned, in a network namespace of its own, leases to the client, renews its lease from the address, confirms it by INIT-REBOOT, refuses an address of another network and frees a released one, saying so in its log; and the codec reads busybox's `udhcpc`'s discovery off the wire, and writes it again the same |
| A virtual machine's disk as the installer writes it -- one sparse raw file and the flat VMDK descriptor VMware reads it through (Q-427) -- in 512- and 4096-byte sectors | `qemu-img info`, `compare` and `convert` through the descriptor — a monolithic flat disk whose one extent is the raw file, identical to it, and the raw disk QEMU reads out of it holds what atomos reads out of the file: the UKI, the list of members and every partition's GUID |
| A whole virtual machine's disk | `qemu-img`, `partx` and `mtype` together — firmware and a kernel would read it the way it was meant; `partx` and `mtype` Debian's, pinned (decision 0077) |
| A reference table copied into the tree (tzdata's) | Debian's, pinned (decision 0077), as an image installs it — the one in the tree has not drifted |
| The archive's signature, as our own verifier reads it (Q-083) | `sqv`, the verifier apt runs, and `gpgv`, on Debian's own release files with random edits — never more lenient than either |
| A DNS update signed with TSIG over DNS over TLS, and the answers believed ([decision 0038](docs/decisions/0038-the-dyndns-program.md)) | BIND's `nsupdate -S` — the update `atomos-dyndns` signs carries the MAC nsupdate's carries, byte for byte, and an answer nsupdate refuses is refused |
| OpenTelemetry's logs as `atomos-node` writes them ([decision 0122](docs/decisions/0122-the-journal-shipped-by-atomos-node.md)) | Debian's `protoc` (`protobuf-compiler`), Google's C++ runtime, over opentelemetry-proto's own `.proto` files pinned by SHA-256 — every request decoded field by field, encoded again to the same bytes, and read without a schema to the same numbers |
| OpenTelemetry's metrics as `atomos-node` writes them ([decision 0324](docs/decisions/0324-io-systemd-metrics-the-one-way-metrics-are-read.md)) | The same `protoc` over opentelemetry-proto v1.12.0's `metrics_service.proto` and `metrics.proto`, pinned by SHA-256 — every request decoded, encoded again to the same bytes, read without a schema to the same numbers |
| KMS v2's messages as `atomos-kms` reads and writes them ([decision 0384](docs/decisions/0384-kms-v2-at-the-pinned-k3s-the-plugin-s-core-and-one-protobuf-wire.md)) | Debian's `protoc` (`protobuf-compiler`), Google's C++ runtime, over Kubernetes' own `api.proto` of v1.37.4 pinned by SHA-256 — every response decoded to the fields the plugin wrote and encoded again to the same bytes, requests it encodes read as their text says, a field given twice read as its last as protoc reads it |
| A machine's certificate for the telemetry receiver, as the internal CA issues it (decision 0122) | `openssl verify -purpose sslclient` against the project's root — and refused for `sslserver` |
| The provider of a domain the prober stands for in a test (Q-135) | BIND's `nsupdate -S` and `dig +tls` against its zone server, which speaks DNS over TLS alone — an update nsupdate signs is taken and its answer signed so that nsupdate believes it, one another key signs is refused as BADSIG, and dig is answered the address — and `atomos-dyndns`'s own clients, dyndns2's over socat's TLS among them |
| The bill of materials | CycloneDX's own JSON schema, as published and pinned by its hashes, read by `atomos-cyclonedx` -- itself held to every valid and invalid example CycloneDX publishes ([decisions 0046](docs/decisions/0046-cyclonedx-only.md) and [0119](docs/decisions/0119-cyclonedx-held-to-its-schema-by-atomos-s-own-checker.md)) — every document a build writes, and a broken one refused |
| CBOR as `atomos-cbor` reads and writes it ([decision 0322](docs/decisions/0322-cbor-read-and-written-once.md)) | ciborium, a development dependency of the crate alone, reading every serialisation of generated values, bytes broken from them, and every input of one and two bytes and a spread of three, as the same value -- or refusing what the crate refuses as not well-formed -- each difference named in the test |
| A project's dependencies as atomos lays them from its lock, in the form npm reads offline ([decision 0326](docs/decisions/0326-a-project-s-build-time-commands.md) point 21) | Debian's npm and Node.js, pinned (decision 0077), installing a real project from the cache atomos laid and building it, in namespaces of their own whose network has no interface up: every package where the lock places it, and the build's answer the one its packages give |
| A template's answer, as the engine gives it ([decision 0030](docs/decisions/0030-the-template-engine-is-ours.md)) | Jinja2 itself — Debian's `python3-jinja2` — rendering every recorded case again, each answer the same or the difference named |
| A tar or ZIP archive atomos's own writers write, and those its readers read ([decision 0135](docs/decisions/0135-tar-and-zip-are-atomos-s-own.md)) | GNU `tar` and libarchive's `bsdtar` extract and list what the tar writer writes -- in pax and in ustar, long names and links, owners and times past octal -- to the tree it was made from; Info-ZIP's `unzip -t` and `7z t` check every CRC-32 of what the ZIP writer writes, and `unzip`, `7z` and `bsdtar` extract it to its tree; what the pinned `zip` writes today is read back; and every format GNU tar, bsdtar, zip and 7-Zip write, as fixtures the crate's generators make again byte for byte; Debian's, pinned (decision 0077) |
| An archive the Archive Manager writes, and one GNU tar writes for it to read ([decision 0114](docs/decisions/0114-the-archive-manager-reads-archives-in-rust.md)) | GNU `tar` and Info-ZIP's `unzip` extract what the engine writes — `unzip -t` checks every CRC-32 — to the tree it was made from, and the engine extracts GNU and pax archives `tar` writes to theirs; Debian's, pinned (decision 0077) |

The same rule applies to whatever comes next: if the target tool can be asked,
it is asked. A misplaced brace ships otherwise, and the first thing that finds
out is a service failing on somebody else's machine — late, and with the
firewall not loaded.

These are **test-environment oracles** (§3): they run on our machines, never on
a build path, and a machine without one reports a named skip rather than a
silent pass. An oracle on Debian's pinned packages never skips: its stage
lays them out, and fails where it cannot. **The list, its lock and its
groups say one thing** (C-ORACLES-1, C-ORACLES-2): every package
`ci/oracles/packages` names is pinned in `ci/oracles/packages.lock`, which
only `cargo xtask oracles pin` writes; and an oracle test that reaches
`atomos_testkit::oracle::ENVIRONMENT` -- through `run::pinned` or any helper
of its crate or the test kit, as the `lint` stage reads the call graph of
the crates' syntax trees -- is run only by groups of `ci/oracles.tsv` whose
programs say `pinned`, and every such group runs one. Both hold at stage 1,
offline: a list and a lock that parted (2026-12-26: zsh and fish named,
neither pinned) and a test that asks the environment in a group that lays
none out otherwise fail a tier's mechanism stage forty minutes in. The
first holds one way: whether the lock still pins a package the list no
longer names it cannot say -- the lock records no package as asked for,
and the dependencies that would say which are roots are not in the tree --
so such a package stays pinned and laid out, work spent and never a
program missing, until the pin runs again or `cargo xtask oracles lay`
checks the roots from the packages it holds (roadmap M0.462).
What a test lays above them goes
into the same overlay, one a directory (`atomos_testkit::oracle::laid_over_with`):
an overlay over theirs is refused past the kernel's stacking depth, which a
machine whose root is an overlay reaches at once. **A daemon an oracle starts
runs in its unit's sandbox as far as a kernel's filter can say it**: the
address families its unit's `RestrictAddressFamilies=` allows, read from the
unit the build wrote and installed as the seccomp filter systemd installs
(`atomos_testkit::oracle::confined`) -- a family a unit leaves out otherwise
fails the first machine booted, as it failed Unbound's `getifaddrs` on every
router at stage 3.

**An oracle judges atomos's files, and nothing the machine running it
configured for itself.** What it reads of that machine is decided by origin,
never by a list of names. `systemd-analyze verify` is asked through
`atomos_testkit::systemd::verify`. That looks units up in the directories
of the units the test hands and in the vendor directory,
`/usr/lib/systemd/system`. It never looks in the machine's `/etc/systemd`
or `/run/systemd`, the local configuration where its administrator, or a
foreign package's script, enables units. On the build VMs, Microsoft
Defender enables a socket there, and three oracle tests failed on it
(2026-12-18). The vendor directory is still the machine's: a foreign
package that shipped a static link there would be read. The `lint` stage
refuses a verifier started anywhere else, by the program's name or path and
`verify` in one statement or one script (`atomos-conformance`'s rule §7 unit
verifier). A name held in a constant first is beyond the rule; review holds
it. An oracle that asks of a tree asks of one of
the test's own and never walks the machine's: a directory of the test's own
bound over `/run` in a mount namespace, not the machine's `/run`. A walk of
the machine's `/run` crossed into a FUSE mount of a person's session there
and hung for hours (2026-12-18).

### What the installer binds, it proves

Everything the installer writes is a **binding to hardware**: this network to
that socket, this pool to those disks, this machine to that name. Hardware is
the one thing a build cannot check, which is why the binding is not in the image
— and it is also the one thing that is cheap to get right while somebody is
standing in front of the machine and expensive at the next boot, where there is
no console and nobody.

So the installer does not only write. **It confirms that what it wrote works,
live, before it says it is done**: the network it just bound comes up and
carries traffic, the disks it just claimed are the disks it thinks they are, and
the name it was given is the name the machine answers to. A binding it cannot
confirm is one it refuses rather than records.

It is the same rule as the paragraph above, one layer out: there, the tool that reads a file says whether the file is valid;
here, the machine says whether the binding is real.

**Enforcement:** every hardware binding the installer writes has its
confirmation in the same step, and the installer's own acceptance test drives it
against a machine whose sockets and disks the harness chose — including the case
where the confirmation fails, because a refusal nobody has seen is a refusal
nobody can rely on.

### Generated files: checked in, marked, and regenerated by one command

**C-GENERATED-1** (STD-STRUCT-15, STD-UNI-05):
what a program writes -- code, tables, pages -- is generated once into
readable files the repository checks in, never at build time by a macro,
and never edited by hand:

- **Marked.** A generated file says so in its first five lines with the mark
  `@generated`, in a comment of its format -- as Cargo marks `Cargo.lock`,
  and as rustfmt's `format_generated_files` reads it; a file generated in
  part says which part (`part:`) and carries the mark on the line that
  part begins with, past its first five lines where the rest is written by
  hand, so that no tool takes the whole file for generated. Its generator
  writes the mark.
- **Registered.** `ci/generated.tsv` names every generated file -- a file,
  or a directory every file of which is generated -- with the command that
  writes it, what from, and why; a format that holds no comment says so
  (`unmarked:`). The marked files and the rows are one set: stage 1's
  conformance rule C-GENERATED-1 fails a marked file no row names, a row
  whose file carries no mark, a row of nothing, a file two rows name, a
  test named as the generator that the tree does not hold, and a row that
  nothing holds to its source and no debt admits. The registry is a list
  of `ci/` (§10): its rows' form and a debt's day and roadmap row are
  C-LISTS-1's, read by the one reader of the lists.
- **Regenerated by one command.** `cargo xtask generate` runs the command
  every row of the tree names, and `cargo xtask generate <name>...` the
  generators named alone: the driver writes the page of the host's tools itself
  (`host-tools`, from `ci/tools.tsv`, without the product it may not link,
  §5); `atomos-manual-build`, which links the product, writes what its
  generators make from the tree (`requirements`, `vocabulary`, `wayland`,
  `every-construct`), each exactly the files its rows name; and each test
  that writes its files is run by `cargo xtask bless`, the command its rows
  name. `--check` writes nothing and fails where a file differs; a run
  that writes lists every file it changed in `target/bless/written.tsv`,
  as a bless does. In stage
  2 each generator's own test holds its files to it -- the driver's
  (`atomos-ci`'s `tests/tools.rs`) and the product's
  (`every_generated_file_of_the_repository_is_what_its_generator_writes`)
  -- and a test that writes files holds them in its own run; no golden
  test re-runs a generator of its own. A file written from outside the
  tree -- an upstream's data, a package, the network, by a test too --
  names what holds it (`held:`), and the command does not run it, or is a
  debt with its roadmap row and last day (`until:`,
  `row:`, roadmap M0.173); so is a file whose writer does not yet write the
  mark its format holds.

A test's fixtures and expected outputs are its own (§5d rule 32), rows only
where their writer marks them.

### Further obligations

- **Pairwise testing** of configuration combinations instead of true
  permutations. A module with eight switches has 256 permutations and a handful
  of pairwise cases, and pairwise finds nearly every real interaction. This is a
  tool in `atomos-testkit`, not handwork per module.
- **Exhaustive validation tests.** Bad input is mandatory, not optional:
  missing fields, wrong types, contradictory settings, boundary values.
- **Exhaustion attacks are a kind of test of their own** ([decision
  0152](docs/decisions/0152-layer-isolation.md)): every image is set upon from
  above its base -- processes forked without end, memory taken, files opened,
  the journal flooded, `/tmp` and `/dev/shm` filled, the pool filled -- and
  claims that its base keeps serving and that the attacker's slice is the one
  throttled or killed ([the catalogue](docs/boot/exhaustion-attacks.md)). A
  resource the machine's layers share that the catalogue does not set upon
  yet is a row it is missing.
- **Multi-boot tests** are in the harness from the beginning, not retrofitted.
  First boot running exactly once, data surviving a restart, an update swapping
  the UKI without losing the settings YAML, rollback triggering.
- **A reader of captured or foreign-made input holds a corpus of real
  inputs.** Inputs a test draws itself carry none of what a camera, a
  scanner or another program's writer puts into the real ones -- blur,
  glare, compression, a writer's quirks -- so every reader of camera
  frames, scanned pages, documents, pictures and media holds, beside its
  drawn tests:
  1. a **committed corpus of real inputs**, each with its provenance in a
     manifest beside it -- source, commit or release, upstream path,
     licence, SHA-256 -- under a licence that allows it; where the corpus is
     too large to commit, the manifest pins each file by its hash and the
     test fetches nothing: the lab that holds it is named;
  2. its **test in the black-box form** ZXing's `AbstractBlackBoxTestCase`
     set: for each named condition a **floor** of inputs read as expected
     and a **ceiling of zero wrong results**, each input's expected result
     beside it as data, and where the reader can say its margin -- the
     codewords a QR symbol's correction spent -- the margin recorded, so
     that a reader that still reads, but with less to spare, is seen; a
     floor beaten is reported, and raised;
  3. a **recorded measurement** of what it reads and how fast, on a build
     VM, in `docs/measurements/`, from which the floors are set.
  A reader without its corpus is debt in 01-standardsdebt's form -- its
  row names the brief that brings the corpus and the day it ends --,
  never an exemption. Where they stand (2026-12-24): `atomos-qr` holds
  its corpus (ZXing's and rqrr's photographs and a seeded corpus of
  degradations; measurement 0331); the PDF engine's corpora come with
  01-pdfcorpus, the players' with 02-mediacorpus; the picture decoders of
  `atomos-picture-loader` and `atomos-picture` with roadmap row M22.348,
  the Document Scanner's pages (`atomos-scand`,
  `atomos-document-scanner-model`) with M22.349, the Text Editor's files
  in foreign encodings with M22.350, and the black-box form of the
  archives `atomos-archive` reads from other writers with M22.351 -- each
  a debt until its row is done.
- **A program that runs for days keeps nothing of the work it repeats**
  (the owner, 2026-12-24, D-20261224-0557-3). Each long-running program --
  a daemon, a service of a person's session, the compositor, the shell's
  components, every app -- is held, for each unit of its work (a request,
  a connection, a reconnect, a reload, a window opened and closed, a page
  shown, a device plugged), by a test of `atomos_testkit::retained`: the
  program as it ships, started under Valgrind's memcheck, the work done a
  warm-up's worth -- eight times at the least -- and then in three rounds
  each twice as long as the one before, the whole heap searched after
  each. A place of its heap that grows in every round fails the test,
  named by the stack that allocated it; so do descriptors of one kind one
  stack opened, more of them open at any later checkpoint than after the
  warm-up -- memcheck's own list of them, each named by the stack that
  opened it, fewer no leak (the coordinator's ruling of 2026-12-26), so a
  test's unit of work ends only once the program says by an event that it
  let go of what the work opened (a client waits for the program's end of
  its connection) --, and threads counted more at every checkpoint.
  Descriptors the warm-up's list holds past the list after one unit of
  work are said with their stacks, a finding the tests hold empty, so that
  a cache bounded at a few units is read by a person and not passed
  unseen. Memcheck and the program run in a user namespace of the test's
  own, so that a program that made itself undumpable, as the compositor
  does, is asked all the same, and its protection stays as it ships
  (roadmap M0.438). The heap's slope in bytes a repetition is said beside
  the verdict, and a heap that grew with the work in every round with no
  place kept is named with the places that grew most, a finding the tests
  hold empty (roadmap M0.308). Of the heap a slope, never one figure, is
  judged, and memcheck sees every allocation of the process -- Rust's,
  GLib's and GTK's, Mesa's -- so the one instrument serves every program.
  A leak found is mended at its cause, with the test that fails before the
  mend; one in a library of Debian's is named with its upstream report and
  the way atomos keeps from it. The suite runs with the crate's tests in
  the feature tier; the long soaks of M22.32 add what memcheck cannot see
  -- growth driven by time, the allocator's retention and the process's
  size, kernel and GPU memory, real hardware -- over hours of the whole
  session.

### The accuracy statement

**A function that returns a rounded number says how far it may lie from
the exact one**, where its caller reads it: as MPFR states the rounding of
every function it offers and proves it against a reference
(`tests/tgeneric.c`), every such function of atomos states its contract in
its documentation. The crates held, and their
types, are those [`ci/accuracy.tsv`](ci/accuracy.tsv) lists: today
`atomos-multiprecision`'s `Float` and `Complex` and
`atomos-calculator-model`'s `Number`. Of each listed type's inherent `impl`
outside the tests, every function -- a `const fn` too, and whatever its
visibility: a `pub(crate)` or private one is held as a `pub` one, for a
caller inside the crate reads the same contract and a narrower visibility
is no exemption -- whose return type names `Self` or a type listed for
its crate, inside an `Option`, a `Result`, a tuple or a reference as well, carries in
the first paragraph of its documentation exactly one line of four forms:

- `Accuracy: exact` -- no rounding at all;
- `Accuracy: correctly rounded (nearest, ties to even)` -- the exact
  result rounded once to the precision asked;
- `Accuracy: within <n> ulp` -- a proven bound, `<n>` digits with an
  optional fraction, the reason for it given after it;
- `Accuracy: no bound: <reason>` -- no bound holds for every operand: a
  rounding before the last, a cancellation; the reason says why, and where
  one of the other forms holds.

The form is the weakest that holds for every operand, never the best case:
a function correctly rounded on its exact path and unbounded beyond it is
`no bound`. After one of the first three forms comes nothing, or its
qualification and reason after a space, `.`, `,`, `;` or `:`.

**A function that has had a bound keeps it.** `no bound` is the weakest
form, each with its reason, and no function falls back to it: every
function that states it is a row of
[`ci/accuracy-unbounded.tsv`](ci/accuracy-unbounded.tsv), a row leaves
that list when its function gains a bound and is never added back, and a
new function enters it only with the block that writes the function.

Another crate that returns rounded numbers enters the list with the block
that states its contracts; until then it is a debt the list records by
name, as a comment naming the crate and that block, never an exemption by
silence. The list names what exists.

**Enforcement:** the `lint` stage, by `atomos-conformance`'s rule
C-ACCURACY-1 (§7 accuracy statement): it fails a function held without its line, with
two, with its line after the first paragraph or in no form of the four;
a function of no bound that is no row of `ci/accuracy-unbounded.tsv`, and
a row there whose function states a bound or does not exist; and a row of
the list naming a crate without a `src/` or a type its crate does not
define outside its tests.

### A fully testable build, and the simulators that make it one

**Complete tests at every level are the single most important thing this
project has.** An operating system build that cannot be tested end to end is a
build nobody can change with confidence, and everything else here is downstream
of that.

Tests run in QEMU, with the image actually started and everything around it
simulated. Unprivileged where that can be arranged — network namespaces are
enough for much of it, and an unprivileged harness is one more thing a
contributor does not have to be trusted with.

**The world of a gate test is the test's own.** What a machine under test
asks beyond its way out -- its resolvers, its time servers, its threat
feeds -- is answered by the prober standing as the world (Q-144), never by
the real one through QEMU's user network: a verdict that depends on how a
service outside judges the address a cloud hands the host is no verdict
(2026-12-21: Quad9 refused every query from one build machine's address,
and the router's test failed there alone). The real world is measured
instead -- a test ignored as a measurement behind the `real-world` feature
(§5d rule 33), which no gating stage runs, and which stage 3's
`measurements` stage runs and records without gating (§10): the real Quad9 over TLS is [measurement
0176](docs/measurements/0176-dot-to-the-real-quad9.md). A user network
that only carries a port forwarded for the test, on a machine with no
network the internet is behind, asks no world. A machine that has a way out
as well goes out by the prober's wire, and its user network carries only
the test's own -- its host's pages, a port forwarded -- on a network the
internet is not behind, at an address written, so that QEMU names it no
resolver: its card there is captured, and the test holds that the machine
sent there to the host alone (`acceptance::kiosk_world`, roadmap M0.458).
The check reads IPv4 alone, which holds because QEMU's user network starts
without IPv6 (`user,ipv6=off`); a test that turned IPv6 on there would need
the check to read it too.
The tests that still claim the real world through one are roadmap M0.118's
to move.

The things outside the image are simulated by **our own software, written in
Rust**: PPPoE, a DNS provider, external DHCP, and the traffic that
exercises the firewall. Simulators are test code, never shipped, and §3's rule
about external commands does not reach them.

Two rules govern them, and the second is the one that gets forgotten:

- **A simulator must behave like the original.** Simple is good; convenient is
  not. The moment it diverges, the test stops being about the system.
- **A simulator must model the ugly cases**, because that is what it is for.
  DHCP with lease expiry. PPPoE with
  the connection dropping and a different address coming back. A simulator that
  behaves more nicely than the original produces green tests and false
  confidence, which is worse than no test at all — a missing test is a known
  gap, and a lying one is not.

- **Fuzzing** at every parser boundary, with a committed corpus that grows over
  time, on the server around the clock and in none of the three stages
  (§10). What stages 2 and 3 do with the targets is replay them, an ordinary
  regression test and no fuzzing: the `replay` stage builds every target as
  cargo builds it (`--locked`, the fuzz workspace's own lock) and runs it
  once, through its standard-input entry point, over every input its corpus
  holds in the index -- the seeds, and every input that ever crashed it --
  failing on a crash -- an allocation past 4 GiB of address space
  (`RLIMIT_AS`) among them -- on an input past 20 s of the processor (the
  kernel's `RLIMIT_CPU`, both set by `prlimit(1)`) or past 120 s of the
  clock, on a target without a committed corpus and on a corpus of no
  target. A target past a bound is run on none of its later inputs, and the
  finding says how many, so that a loop every input drives it into costs
  the stage one bound rather than one an input. A seed is
  small: each seed of a target
  runs in the instrumented program AFL runs within 250 ms of the processor
  -- user and system time, as the kernel accounts the child, never the
  clock -- and waits no longer than that neither on a processor nor for
  one; the `fuzz` stage fails a seed past the same of the two in two
  measurements in a row, of three at most (a second of the processor ends
  a run), one that ten minutes of the clock ended, and one the program
  fails on (`ci/fuzz-seeds.py
  measure`); what is slow by
  design is a unit test that asserts its bound. AFL's timeout of each
  target, which is the clock's, is derived from that measurement: five
  times the target's slowest seed, times the turns its processor will give
  -- the targets the stage runs on each, and the other work the seeds'
  runs waited for -- in steps of 20 ms. It decides what AFL does, never the
  verdict: AFL runs without its dry run (`AFL_NO_STARTUP_CALIBRATION`),
  whose only verdict on a seed -- crashing, or past the clock -- is the
  measurement's, so no seed is put aside by a loaded machine's clock; a
  target with a seed that fails is not fuzzed, and the stage judges how
  AFL ended and what it saved as a crash (`ci/fuzz-seeds.py judge`;
  measurement 0170: three seeds of 2 to 4 ms of the processor timed out at
  AFL's 1.25 s of a loaded machine's clock and ended their targets' runs,
  and one of 1.9 ms, put aside past a `-t` of 40 ms, left its target
  unfuzzed). The tools are **`afl.rs`** for coverage-guided fuzzing and
  **`proptest`** (with `arbitrary` for structured input) for fast bounded
  property tests that run inside every `cargo test`. `cargo-fuzz` is not used:
  libFuzzer needs Rust's sanitizer flags, which have never been stabilised, and
  §2 is not bent for it. AFL++ pulls a C toolchain into the **test environment
  only** — the instrumented targets are test binaries and never reach an image,
  so §3 is unaffected.
- **Every parser is a pure function** `read(input) -> Result<T, Error>` (§5d
  rule 17): no I/O, no global state. Its input is `&[u8]`, or `&str` where the
  format is text by its own definition -- YAML, a configuration line, a header
  value, the kernel command line (amended under Q-339, 2026-12-10; it said
  `&[u8]` alone). A fuzz target named `read_*` feeds that `read`. That is what
  lets one target serve `afl.rs`, `proptest`, and `cargo-fuzz` should the
  sanitizer flags ever stabilise. It is also why fuzzing a parser is cheap
  enough to do continuously.
- **A parser's depth is bounded, and a stack that runs out is a finding**
  (archreview-r30, archreview-r39 R39-7). A reader of input from outside
  counts every level it recurses -- a bracket, a block or a call nested in
  another, and each link of a chain it reads by recursion, as an `elif` or
  a chained `else` -- against one named bound of its own, and refuses past
  it with its own error. A stack that overflows aborts the process, which no
  caller catches: atomos-jinja's `elif` chain of 10,000 links ended a 2 MiB
  thread so, where Jinja2, whose one recursion limit holds for the whole
  interpreter, refuses the template. A chain is better read as a list,
  which needs no bound at all. The bound's test reaches it and goes one
  past it on a thread of a small fixed stack, and the parser's fuzz target
  runs every input on such a stack, chosen by measurement under
  instrumentation: twice what the deepest input the bounds allow needs, so
  that a level the bound misses overflows within kilobytes of input, not
  past AFL's largest input of 1 MB (`render_template`: 1 MiB, the deepest
  template needs at most 448 KiB in any build, measurement 0247).
- **A protocol a server keeps state for is driven, not only read.** Where
  the parsing is a library's (`wayland-backend` frames every Wayland message)
  and what is atomos's is the state machine the parsed requests drive, the
  boundary is that state machine: a `drive_*` target plays a client whose
  requests are read from the input -- each well framed, on an object the
  client holds, its arguments of any value -- against the crate's own
  reference server, and asserts what the server must answer whatever it is
  sent. The reference server and the driver are the crate's, under a feature
  named `harness` that no program enables (`atomos-wayland`, M22.5); a
  pure check inside the state machine still gets its own `read_*` or
  `check_*` target.
- **A reader behind an outer layer is fuzzed past it** (C-CHECKSUMS-1;
  learned from structure-aware fuzzing as Google's fuzzing guide teaches
  it, whose PNG mutator writes each chunk's CRC anew, and from ntpd-rs and
  rqrr, archreview-r41 and r42). Where the product checks a layer before
  it reads -- a CRC32 over a header, a checksum in each record, FAT's
  long-name checksum, an error-correcting code, a MAC or an AEAD's tag, a
  signature -- a mutated input is turned away before its reader sees it,
  so the target passes the layer in one of two ways: it applies the layer
  to the fuzzer's bytes itself, computing the code or under a key of its
  own, in the target (or, where only the product's crate holds the key's
  derivation, by a function of its harness behind a feature the crate's
  manifest names `fuzzing-only` in `[package.metadata.atomos]`, which no
  build of the main workspace turns on, C-CRYPTO-3, §4:
  `atomos-cryptography`'s `quic::harness`, the binder of the link's
  pre-shared key) and never in the product's code paths, so that a
  mutation reaches the reader as what a disk whose checksums hold, or a peer
  holding a valid key, can send -- and it keeps one path that hands the
  input on unchanged, so that the check itself stays fuzzed; or, where the
  product's reader behind the layer is a function of its own, it calls
  that reader with the fuzzer's bytes directly, and the layer's check,
  where it reads anything, is a target of its own. Never through a switch
  that skips the check in a library: one build is fuzzed, replayed and
  shipped. A partition table's entry whose end overflowed stood behind two
  CRC32s that no fuzzed input passed (archreview-r28 R28-8). Each target
  says which, in a paragraph of its `//!`, beside what it says it reads:
  `Checksums: none.` -- no such layer (`none: <why>.` where a reader checks
  none on purpose, or a dependency none in a fuzzing build) --, or the
  layer and ``recomputed by `<function>`.`` or ``applied by `<function>`
  `` under the target's own key, or the layer and ``the reader behind it
  called directly, `<function>`.``, or the layer alone, a debt of
  `ci/fuzz-checksums.tsv`: on 2026-12-25 28 of 354 targets read a format
  whose checksums their reader holds, and none recomputed them. The
  target's row in `fuzz/README.md` names the layer and the way too.
  **Enforcement:** the `lint` stage's rule C-CHECKSUMS-1, §7 outer layers
  (`atomos-conformance`, decision 0279's class T), holds every target
  `fuzz/Cargo.toml` builds to its one record, an applied layer to a
  function the target defines and calls, a reader called directly to the
  target's call of it, and a layer not yet passed to its row of the list,
  whose debts end with the partition table's and the ESP's readers
  (00-gptbound, roadmap M0.226) and the rest (roadmap M0.398); that `none`
  is true of a format, and that the target keeps its unchanged path, are
  the review's.
- **Every fuzz target runs its input on one fixed small stack** (C-FUZZ-1;
  learned from Jinja2, archreview-r30 and r39). A target's `main` is one
  call of the fuzz workspace's harness, `atomos_fuzz::run(exercise)` --
  `run_with` where something is made once before AFL's loop -- which lowers
  the process's own `RLIMIT_STACK` to `atomos_fuzz::STACK_BYTES`, 512 KiB,
  before anything else and runs every input on the main thread within it,
  whoever runs the target: AFL in its loop, whose fork server's children
  inherit the limit; the `replay` stage; AFL's minimisation; a person
  reproducing a crash from standard input. A recursion a reader does not
  count is then a crash the fuzzer saves and every runner reproduces
  (`SIGSEGV`), never a pass: on a main thread whose stack is whatever its
  runner's limit allows (8 MiB on the gate VMs), a template of 10,000
  chained `elif` passed every fuzzer -- AFL's input ends at 1 MB -- and
  ended a program's worker thread of 2 MiB. The main thread, not a thread of
  the harness's own: a second thread allocates from a heap arena of the C
  library's own, which cost a reader that allocates much up to half of AFL's
  executions. The size is measured (measurement 0249): the smallest of the
  usual sizes on which every committed input of every target, and every
  reader's input at its depth bound, passes in both builds the targets run
  in -- the instrumented one, and the replay's, which the fuzz workspace
  builds at the optimisation level 1 so that its frames are near the
  instrumented build's: at the readers' bounds AFL's build needs from a
  third less stack than the replay's (`read_yaml`, 88 against 132 KiB) to a
  quarter more (`read_json_schema`, 60 against 48), and every one of them
  half the fixed stack or less. An input at the margin may therefore cross
  the limit in one build and not the other: a crash AFL saves that the
  replay passes is reproduced with AFL's own build, its instrumented program
  run with the crash on standard input. The calculator alone runs on more,
  until M0.291's item ends it: its evaluation's bounds need about 1 MiB, and
  its program evaluates on a thread of
  `atomos_calculator_model::budget::STACK_BYTES`, so its two targets run on
  that size and no more (`atomos_fuzz::run_on`, granted by the owner table
  to those two files alone; a third caller fails the clippy stage). No other
  reader is given more: one whose recursion needs more inside its bound
  lowers the bound. AFL's loop is the harness's alone: the owner table
  refuses `afl::fuzz` and AFL's macros of the loop anywhere else (§7a rule
  17), and the fuzz workspace's Clippy lints the configuration AFL builds,
  where the loop is compiled. The harness's own target,
  `hold_the_fixed_stack`, reads the limit its input runs under, so that the
  replay fails a harness that sets none, and the owner table's rule holds
  every target's `main` to one call of the harness, so that none runs its
  input without it.
- **Every reader counts its recursion against a named bound** (C-DEPTH-1;
  learned from Jinja2, which refuses with one limit what would exhaust its
  stack). Every reader of untrusted or person-written input passes each
  recursive step -- a nested value, a parenthesis, an `elif`, a statement
  held in another -- through a depth bound: one constant a reader, named,
  its value and why stated beside it, the reader's other bounds derived
  from it in code rather than mirrored by a comment. Past it the reader
  refuses with an error of its own, and its tests take the depth at the
  bound and one past it. A bound a caller may set has a ceiling checked
  where the limits are made, or it is not public: a nesting bound set to
  `usize::MAX` let a 10,000-deep array end a process (archreview-r40). A
  walk over data that may nest as deep as its input is long -- a chain of
  the kernel's soft dependencies -- takes its steps from a stack of its
  own, never from the thread's. Each reader at its bound fits the fixed
  stack above: its target's corpus holds an input at the bound
  (`at-the-depth-bound-*`), which the replay runs on that stack.
- **atomos's own distributed protocol logic is tested by deterministic
  simulation** (decision 0259, roadmap M0.139; FoundationDB's simulation,
  TigerBeetle's VOPR). The logic is a state machine that reads no clock and
  does no I/O -- the shape of `atomos-replication`'s `Agent` -- and its
  model check in `tests/` runs the shipped code on several members against a
  model of the world that is the oracle: each run's history held to the
  properties the decision states, and every rule taken away shown to break
  the property it protects (a mutant each). Time, faults and seeds are
  `atomos_testkit::simulation`'s, never a model's own: a tick clock, each
  member's clock at its rate and stepped ahead or back; faults of the
  model's kinds on one member or a partition's side, from a tick until a
  tick or for good; every single fault and every pair on a coarse grid
  explored exhaustively, and schedules of more faults drawn by seed,
  swarm-wise, every core checking and the first failure in order reported. A
  seed that fails or panics is named with its test and the commit, and
  `ATOMOS_SIMULATION_SEED=<seed>` with the test named exactly runs it alone
  again, the same way; the gate runs a fixed range of seeds, so that it
  judges the same thing every time. A program whose logic atomos does not
  hold -- a foreign daemon on the kernel's clock and sockets -- is tested in
  network namespaces instead, and a simulated component keeps one such test
  of its own I/O beside its model.
- **Fuzzing without coverage feedback is not fuzzing.** Running inputs and
  having something inspect coverage between runs does not substitute: the
  feedback loop is per-execution and runs millions of times an hour. Nothing
  reproduces it from the outside.
- **A checksum is sealed by the harness, so that what lies behind it is
  fuzzed.** Coverage feedback does not forge a CRC32 or a SHA-256: a
  mutated table whose checksums no longer hold is refused at them, and
  the reading behind them is never reached (archreview-r28 R28-8: an
  entry of a GPT ending on the largest sector number aborted the
  installer and the updater, and no AFL run ever reached the line). So a
  target of a format that carries a checksum reads its input as it is,
  which keeps the check of the checksum itself fuzzed, and with its
  checksums taken anew over the input, in the target and never in the
  product, as the format's specification computes them -- every input,
  or, where sealing costs far more than the reading (a ZFS label's
  SHA-256 over a quarter of a mebibyte), every input that begins with a
  byte the target names. `read_partition_table` reseals a GPT's two
  CRC32s, `repair_esp` a FAT long name's checksum, and `read_esp` lays
  an input beginning with `Z` into ZFS labels sealed with their SHA-256.
  The targets of PNG's chunk CRC32 (`read_png`, `decode_picture_png`,
  `read_picture_metadata`, `read_openraster_png`) do not yet (roadmap
  M0.226).
- **Every line is covered, 100 %** (the owner's decision of 2026-12-05,
  replacing 80 % for the workspace and 100 % for the core): every line of a
  crate's own source, an item marked `#[cfg(test)]` aside, run by fixed tests --
  a line only a property test reaches is covered in one run and not the
  next. Three lists say otherwise, and the `coverage` stage holds each to the
  line: `ci/coverage-exceptions.tsv`, code only a running machine reaches,
  each with what it is, why, and how it is covered instead -- any other
  exception is the owner's to approve, and one that comes out whole is taken
  off; one of some lines alone names them in a column of their own
  (`lines: 130-134`), the rest of its file held to 100 % and a named line a
  test reaches failed, so that it is narrowed; every row names its scope
  in that column, `whole` where the whole file is meant, so that a row
  whose lines were left out is refused and never read as the whole file
  (archreview-r29 R29-9: a row meant for one line exempted 349; the
  lists' rule C-LISTS-1 refuses a row without its scope, §10); every
  entry is a debt or the owner's grant -- on the owner's condition
  (2026-12-22) that an exception goes soon and cannot be forgotten --
  each in a column of its own after the path, and after the column
  naming its lines where it has one:
  `until: <YYYY-MM-DD>`, its last day, no more than 92 days ahead, and
  `row: M<row>`, the roadmap row whose work removes it, or `granted:
  Q-<n>`, a settled question; the lists' rule C-LISTS-1 (§10, "Lists of data
  and lists of exceptions") fails every gate once the day has passed or the
  row is built (90 % or more) while the entry stands (roadmap M0.124,
  M0.161) -- and holds code that stands for a time only alike:
  `ci/temporary-code.tsv`, a row a path with its `until:` and `row:`
  columns (the move's program, roadmap M3.251), whose path the lint stage's
  rule C-TEMPORARY-1 holds to code the tree still has;
  `ci/coverage-machines.tsv`, code only a running machine reaches whose
  machines are measured (roadmap M0.101), each with the QEMU tests that
  reach it -- excepted below the release tier, and in it short by no more
  lines than its entry says (none, or those its tests do not reach, named)
  and by no fewer -- the entry is lowered with them, and a crate's figures,
  summed with its gaps', never raised but by the owner's grant, `granted:
  Q-<n>` before the why, naming the list and new to it, which rule
  C-LISTS-2 holds against the change's base (§10; roadmap M0.124, M0.161),
  each test named by the path cargo's harness lists it under,
  `<crate>/<target>::<module>::<test>` for one in `tests/<target>/<module>.rs`,
  which the contract stage's `check_machine_tests` finds in the target's
  sources before any machine starts -- but where it says
  `varies:` and why, a file its machines reach by their timing, where the
  `coverage` stage boots those tests with the
  release's programs built for measuring -- what `atomos-init` and every
  `atomos-*` unit run, and what they start, counting into a share of each
  machine's own (a file of the host's, given to the machine as persistent
  memory and written directly, so that its counts are exact however the
  machine ends), read back, reported apart from the host's tests and joined
  to their report line by line -- the host's says which lines count, the
  machines' only adds the lines they ran: a program built for the host and
  as a release names its functions alike under different hashes, which one
  report would keep once; an exception those machines cover whole moves to
  it, and a file of it the host's tests cover whole leaves it; and
  `ci/coverage-gaps.tsv`, each file
  measured short when the rule came in with the uncovered lines it may keep,
  lowered as soon as fewer are, until the list is empty -- but where a test
  reaches the file by its timing, which its entry says, `varies:` and why;
  and lines a later row of the roadmap is to cover, which its entry names,
  `open:` and the row (the central search's feed, whose mark of a whole file
  system only the image's root may make, M22.55).
  Where they are judged ([decision
  0358](docs/decisions/0358-what-stops-a-landing.md), the owner's of
  2026-12-25): a landing, stage 2, judges the lines its change adds or
  alters against its base, each covered or granted by an exception or the
  machines' list -- a row of the gaps is no grant to a change's line, and
  no row of the gaps stops it: one of a file it touches, short by fewer
  lines, is said; the whole tree is judged after the landing, by stage 3
  and by the daily job on `develop`
  ([`docs/ci.md`](docs/ci.md#scheduled-jobs)), where a loss is named, gets
  an owner and is mended within a day, and a row short by fewer is said
  and lowered from that run's measure (`ATOMOS_COVERAGE_GAPS=write`). The lists themselves are held
  in either, each read whole and the core naming a file at least (§10,
  "What stops a landing").
  What the stage measures is its own run's alone: the programs its build
  linked, as cargo's messages name them, and the profiles its tests wrote --
  never a program an earlier build left in the build directory, which would
  count the lines of code that is gone as uncovered. A breaker runs first and
  plants such a program; a measurement that reads it is not taken. The
  build's own processes, build scripts, count where no report reads them.
  Each profile is evaluated alone before the profiles are summed: a process
  that ended inside a call counts a region below zero, which summed would
  cancel another test's count of its line, so such a profile is set apart
  and joins the report only by the lines it counted, and a summed count
  below zero fails the stage (`cargo xtask conservation`,
  `atomos_ci::conservation`, measurement 0180); its breaker, atomos-ci's
  `tests/conservation.rs`, plants a fall in a counter -- a process that
  ends inside a call -- and holds racing threads' counts exact. A profile
  LLVM's tools refuse is torn where a process ended while the profiling
  runtime wrote it, before `main`: refused as empty or as shorter than its
  header states, and shorter than the run's whole profiles of its program,
  which its name's module signature (`%m`) tells. It counted nothing, and
  is set apart and said by its program and its length; any other refused
  profile, and more torn ones in a run than chance leaves (three), fail
  the stage (measurement 0180, §7); a measured machine's records are read
  off its share whole, one of no bytes too (`cargo xtask shares`). The
  same test kills a program as the runtime writes, plants a damaged
  profile, and reads an empty record off a share. The core -- planner, cache-key derivation, composer
  expansion, configuration validation, unit rendering, UKI section layout --
  is on no list. Generated code is not measured:
  `crates/atomos-wayland-protocols/src/generated/` holds only a generator's
  output, never edited by hand (roadmap M22.74, the Wayland protocols'
  code), held byte for byte to its generator by stage 2's `cargo xtask
  generate --check` (C-GENERATED-1, below), while the generator is measured
  as all code is. That directory alone: the lint stage's rule C-GENERATED-2 (M22.74)
  refuses a `src/generated/` in any other crate, which coverage would
  measure. A line is covered by a test that claims something of
  what it does, never by rewriting it out of sight: an arm folded into one
  line with another runs untested. A state that cannot occur is made
  unrepresentable, or where it stands says why it cannot; one a raw read can
  still produce is tested.
- **A mutant of the core that survives is a missing test** (round 14).
  `cargo-mutants` changes the core a little at a time — an operator turned
  round, a function made to return its default — and a change the tests do not
  notice is code they run but do not check. Mutation testing runs in none
  of the three stages: the server given to it (§10) tries every mutant of
  all the code, round after round, the crates changed since the last round
  first ([decision 0059](docs/decisions/0059-the-test-strategy.md)); one
  that survives is a task of the plan for its crate -- a test, or an entry
  in `.cargo/mutants.toml` saying why no test can
  tell it from the code — a boundary nothing can stand on, a change in how
  long something takes rather than in what it does.
- **Timeouts are assigned in categories**, not as one number. A unit test gets
  seconds; `dpkg` and `mksquashfs` legitimately run for minutes. A test
  without a category gets the strictest one. The categories are the
  testkit's `Timeout`, named for what is waited for: `Answer`, something
  already running here answers (half a minute, the strictest); `Start`, a
  program or server started here comes up or runs through (a minute);
  `Boot`, a machine under QEMU boots to where it says so or powers off (five
  minutes); `Build`, an image built from the cache the tests share and,
  installed, written -- `atomos install`, OpenZFS compiled first where the
  cache holds none (ten minutes); `Scenario`, a machine through a scenario
  after its boot (a quarter of an hour); `Acceptance`, `atomos test`
  through to its verdict -- each machine of a project built, booted, asked,
  disturbed and broken, one after another (three hours). A category is
  chosen by what the wait holds whole: a run that holds several of the
  others, one after another, is not bounded by any one of them (a quarter
  of an hour for a router's `atomos test` killed every such run in the
  effect stage from 2026-12-20 to 2026-12-21). A timeout is a bound whose end fails the test; a
  duration whose end the test expects, or hands to the code under test, is
  its subject and stays a literal.

### A test writes nothing into the checkout

A test reads the repository's files where they lie and writes only below a
directory of its own -- Cargo's `CARGO_TARGET_TMPDIR`, a temporary
directory, the workspace a machine is started in -- never into the source
tree. A file a test leaves there is taken into the next commit, or changes
what the next test reads, and no gate tells it from a file meant to be
there ([ESC-9](docs/escapes.md)). So what a program writes beside what it
reads is given a copy to read: an example's project is built from a copy
of it in the test's directory (`flagship_in`, atomos-cli's acceptance
tests), since a build writes its lock list, its keys and its machine's
vault beside the project. A file the repository keeps that a program
makes is written by its one command or blessed with `ATOMOS_BLESS=1`
("Generated files" above), never by a test's run.

### A test never reaches the services of the machine it runs on

A test that runs on the build machine -- a unit test, an integration test, an
oracle, the host side of an acceptance test -- never asks that machine's
systemd, polkit or another of its system services: not to start, stop or
restart a unit, not to read one's state. A unit started there is a developer's
machine changed. One its systemd is merely asked about makes the test's
answer the machine's rather than the code's. And systemd asks polkit before it
refuses a unit that does not exist: `systemctl start
atomos-no-such-unit.service` in a test put a password prompt on the owner's
desktop, for a unit no machine has, every time the test ran (2026-12-17).

- **What a claim or a script asks of systemd is asked of a stand-in**: a
  `systemctl`, `journalctl` or `busctl` of the test's own, first on the
  `PATH` the test gives the script, answering as the machine would.
- **What only a running machine can answer is asked of one**, booted in QEMU:
  an acceptance test, never a test of the build machine.
- **Every test that speaks D-Bus speaks it on a bus of its own**, one per
  test (the owner, 2026-12-22): `atomos_testkit::bus::Bus`, atomos's own
  broker -- the one the images run (roadmap M22.39), so that a test meets
  the bus atomos ships and finds its errors -- its loop a thread of the
  test's process, gone with it however it ends. Its configuration says
  which bus it stands for: `Configuration::session()`, every name anyone's,
  or `Configuration::system()`, a name owned only where it lists it
  (`owning`, the service the test stands in for: logind, NetworkManager,
  systemd); `monitored()` where a test watches the bus. It activates
  nothing and reads nothing of the machine's. The bus is named to the code
  under test wherever it would speak on one: `atomos-dbus` reads no
  environment variable and goes to the machine's system bus where it is
  named none (decision 0150), so no guard of the environment stops it.
  The headless display (`atomos-desktop-testkit`) has such a bus as its
  session bus, and a window target whose app is a system service's client
  asks its harness for a system one as well (`Harness::system_bus`: the
  polkit agent's polkitd, the Settings' localed and accountsservice):
  each stand-in on the bus the machine has its service on. `dbus-daemon`
  is the oracle of `atomos-bus`'s differential tests,
  and, while the images run it (until roadmap M22.39), the reader a bus
  policy file an image ships is held on, by one helper,
  `atomos_testkit::dbus_daemon` (Debian's `system.conf` and the policy as
  its `system.d`): `atomos-bus` reads no policy file before M22.37, and
  generated configuration is checked by the program that reads it
  (`atomos-realtime`'s grant, the drivers module's
  `atomos-bluetoothd.conf`; amended 2026-12-24, displaybushooks).
- **What stands on that bus is the testkit's**: a service the test
  stands in for is one `atomos_testkit::bus::Service` -- a connection that
  owns the service's names, waiting its turn in the bus's queue where the
  last stand-in still holds one, answers each call by the test's answerer,
  keeps every call and sends what the test hands it; logind is
  `atomos_testkit::logind`'s, which answers as systemd 257's logind does
  over a machine the test describes, its members held to
  `org.freedesktop.login1(5)` of the pinned systemd by an oracle. Where
  it departs from logind, its module says so: its callers are one user,
  never root, owning every session the test does not mark another's;
  polkit denies only what the test names; a member its table does not
  list is refused as an unknown one; a test's own flood or misanswer is
  its `Fault`. A stand-in keeps the order of a service of one thread:
  what the test hands it is sent once the handing returns, before the
  answer to any call made after (`Outbox`), and a change of what it
  keeps is made and said as one step of its thread (`Logind::announce`),
  never changed at once and said later with calls answered between --
  the order that once gave the compositor a device logind had already
  given, by chance (`DeviceIsTaken`, 168 runs in 20,000). A client's
  refusals of what no bus would send are reached on an
  `atomos_testkit::bus::Scripted` bus, atomos-dbus's own server side,
  whose every byte the test writes. A new stand-in is written on them,
  never as a loop or a scripted bus of a crate's own; those older than
  them move onto them (roadmap M0.248 names what is left).
- **A test starts a program one way, and gives it no bus of the
  machine's**: `atomos_testkit::run::command` -- and `run::cleared`, for a
  program whose environment the test writes whole -- is the one way a
  test makes a program's command, and the testkit's own `Run`,
  `orphanless`, `Kept`, a test's own binary, QEMU and the TPM are made by
  it. It gives the program both buses at `atomos_testkit::bus::CLOSED`, a
  path under `/dev/null` where no socket can ever be, and its state
  directory (`XDG_STATE_HOME`) at `atomos_testkit::run::NO_STATE`, a path
  under `/dev/null` where no directory can ever be made, whatever the
  test's own environment says: a program a test starts never reads or
  writes the state of the person or the gate running the tests (roadmap
  M0.144), and one that keeps state where its test named none finds no
  place for it: atomos refuses at once and says so. The test names its
  own bus and its own state directory over that. std's `Command::new`
  passes the test's environment on, the shell's buses among them, and
  Clippy refuses it (`disallowed-methods` in
  `clippy.toml`, run by every clippy stage): a product's one way to start
  a program -- the CI's driver, the engine's sandbox, `atomos test`'s
  machine, the in-image daemon -- says why in an `expect`. A program the
  testkit started marks its environment (`bus::GIVEN`): its buses and its
  state directory are the testkit's, and a program it starts in turn is
  given the same -- a window test's second instance of its app the
  display's bus and state.
  The test's process itself keeps the environment it was started with:
  under the CI's driver both its buses are closed (the guard, below);
  under a bare `cargo test` they are the shell's, which only code the test
  runs in its own process reaches -- what it speaks on, it is handed
  (roadmap M0.103 names that as left).
  `bus::tests::a_program_the_testkit_starts_reaches_no_bus_of_its_test_s_environment`
  proves it: a test whose environment names a live bus, unmarked, starts
  a client that is refused both buses, and one the testkit started on a
  bus of its own passes that bus on;
  `run::tests::a_program_the_testkit_starts_keeps_no_state_of_its_test_s_environment`
  proves the same of the state directory.
- **The guard:** the CI's driver (`cargo xtask ci`, which `ci/run-all.sh`
  runs) gives every job, and so every program a job runs -- cargo, each
  test's own process, what a test starts, the acceptance tests' programs --
  both buses at an address where nothing listens
  (`DBUS_SYSTEM_BUS_ADDRESS` and `DBUS_SESSION_BUS_ADDRESS`,
  `atomos_ci::task::NO_BUS`), over the shell's. A stage of
  `ci/legacy.sh` runs only as the driver's job, and refuses to run by
  itself. What honours it as an unprivileged user -- `systemctl`,
  `systemd-run` without `--user`, `busctl`, libdbus, sd-bus and GIO -- is
  refused at once, and polkit is never asked. It is no wall: a set-user-ID
  program (`pkexec`) ignores the variable, systemd's tools run as root speak
  to its private socket, and the journal and Varlink are no bus; those the
  first two rules keep out, and roadmap M0.74's sandbox closes. The
  person's own systemd is no bus either: `systemctl --user` and
  `systemd-run --user --scope` reach it through
  `$XDG_RUNTIME_DIR/systemd/private` whatever the variables say -- so the
  acceptance and mutation stages still bound their programs' memory in a
  scope, and hold that the bound is applied in the job's environment
  (`user_scope_bound` in `ci/legacy.sh`) -- and the first two rules keep a
  test from it. The acceptance stage's own delegated scope, made for its
  running shell by the manager's `StartTransientUnit`, is asked by `busctl`,
  which speaks only to a bus: over the person's bus at its socket,
  `$XDG_RUNTIME_DIR/bus`, the CI's own call and never a test's.
  The same environment names no journal's stream (`JOURNAL_STREAM`
  empty, `atomos_ci::task::NO_JOURNAL_STREAM`): a program of atomos's
  under test says its entries as text on standard error, where the test
  and the run's log read them, and never by journald's socket, whatever
  the shell's standard error is (decision 0256).

### Unit test your operating system

The owner's rule (2026-10-18), and not one to argue with: **an atomos machine
is 100 % testable, and tested on two sides.**

| Side | What it is |
| --- | --- |
| **Ours** | Rust tests at every level, every module's virtual-machine scenario, fault injection, the configuration's pairwise variants |
| **The user's** | The claims derived from their configuration, their own tests in a few lines each, and the world disturbed around their machine |

What follows from it:

- **As much as possible is derived**, above all from the composition — what
  modules do together — so that a user writes only what nothing could derive.
- **Every claim has a negative counterpart**, shown to fail where its property
  is broken. A claim never seen to fail proves nothing.
- **Every kept place gets a reboot claim** (decision 0094): a place a
  service keeps state in that has to outlive a start is claimed, on the
  running machine, to hold after a reboot what it held before it -- its
  content, not only its mount -- and the claim is asked again after the
  reboot `atomos test` gives the machine. A mount that is right at boot is
  not yet one that kept anything.
- **Fault injection is a category of its own**: links, disks, clocks, services
  and power taken away while the machine runs, and the recovery asked.
- **Golden files for everything a build generates**, blessed on purpose.
- **Test time is measured** — per test, per run, with its trend — and held to
  budgets: the whole suite under an hour, the long run well under half; each
  section runnable alone; everything as parallel as the machine allows.
- **A flaky test is fixed, never repeated until it passes**: its cause shown.
  The repetitions of §7a rule 15 classify a failure, broken or flaky, and
  never turn it green: a run in which a test failed never exits 0.
- **Every key and artifact a build makes is tested**, with the user's own keys
  and artifacts where they exist.
- **Analysis before tests**: a module's tests follow a written analysis of what
  it promises and how that can fail.
- **The environment is emulated, all of it**: a PPPoE provider, DHCP and DNS
  upstream, networks, machines with several disks and cards, cables plugged
  and pulled, DynDNS, bit flips — the simulators above.
- **A user's own test costs a few lines.**

Whoever finds a gap widens the strategy; it applies to everything that exists,
old code as much as new.

### The module contract

Every module ships, beside its code (Q-230): its part of the schema, its golden
cases, its oracle, its claims each with a negative counterpart and a breaker,
its fault injections, its virtual-machine scenario and its page. The
`contract` stage refuses a module missing any of them, and the module test kit
makes each a few lines.

**Enforcement:** the `lint` stage refuses (C-MODULES-2) a module without golden cases
in `crates/atomos-modules/tests/golden/<id>/`, unless the golden test lists it
among the modules that write nothing of their own, which that test holds true
([golden cases](docs/build/modules.md#golden-cases)). Every claim's breaker is
held by `atomos-config`'s breakers test, and the rest by
`crates/atomos-modules/tests/contract.rs`: a row for every module naming the
tests that are its oracle, its virtual-machine scenario and its fault
injections — each a test that is there — or why it has none
([the contract](docs/build/modules.md#the-rest-of-the-contract)). A test of
another crate is one `atomos-testkit`'s `module_contract::ELSEWHERE` lists
for it, and that crate's `tests/module_contract.rs` holds it to its own
tests.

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
  with a stated reason. A field in neither place fails the build (the
  schema registry's test, `atomos-config`'s `tests/registry`). Without this,
  derivation rots the first time the schema grows — invisibly, because nothing
  breaks when a new field is simply never checked.
- **The expectation set is deterministic** (§13) and is **embedded in the
  image**, so `atomos test <image>` works on an image this machine did not
  build.

Three things follow, and all three are standing rules rather than a description
of section 23:

**(a) The logic of the configuration yields tests.** Every configuration
automatically gets a set of checks derived from what it declares, runnable at
any time against any image. Derivation is expected to be **searched for
systematically** — work through the schema block by block and field by field and
ask what each one can be observed to have done — not settled at the handful of
obvious cases.

**(b) A user may extend that set by hand.** Assertions written directly into the
configuration, attached either to a named build step or globally to the
finished, booted system. They are written against the same trait as any other
module and **can fail the build**. A test that cannot fail the build is
decoration.

**(c) Validation has two levels, and both run before any build work.** Syntax
first — the file parses, fields exist, types match, unknown fields are rejected.
Then **coherence**: does the file make sense as a whole? A block naming a user
no account creates, a service reachable from a network nothing declares, a
certificate for a domain nothing serves. Contradictions are reported naming
**both** lines, before anything is built. Searching for them is the same kind of
work as (a): enumerate what can disagree, module by module and field by field,
and turn each into a check.

A configuration error caught before the build costs seconds. The same error
caught after costs a build cycle, and caught in production costs far more.

Full specification: section 23 of
[the master prompt](docs/planning/master-prompt.md).

**Enforcement:** every line covered in CI, but for the two lists (§7).
The schema registry's test (`crates/atomos-config/tests/registry`) fails
when a schema field — by its full path, as the registry walks it — has
neither a derived expectation nor an argued entry in the unassertable list;
the `contract` stage, when a module is named by no test. The `effect` stage
runs the L3 and L4 tests themselves, and the `replay` stage fails a target
that has no committed corpus.

## §7a The test strategy

**Every test verifies a written requirement, by a named technique, against
a named oracle, to the depth the requirement's risk demands** ([decision
0259](docs/decisions/0259-the-test-strategy-requirements-traced-designed-judged.md),
the owner's brief of 2026-12-22). §7 says what each level proves and
which kinds of test there are, [decision
0059](docs/decisions/0059-the-test-strategy.md) where and when each
runs; this says what each test must establish and how much testing each
part needs. It is a floor on top of §7: every kind §7 and the module
contract require stays required, at every integrity level. The
vocabulary is ISO/IEC/IEEE 29119's (parts 2 and 4, 2021), the
requirements' ISO/IEC/IEEE 29148's and EARS's, the quality model ISO/IEC
25010:2023's.

### The specification

1. **Every requirement is a row of `docs/specification/<area>.md`**, an
   area a feature or a crate's purpose, registered with its code, its ids
   and its crates and modules in `docs/specification/README.md`'s table
   of areas (`docs/requirements.md` is another thing: what a machine
   needs to run atomos). One table a page, and no other:

   | ID | Requirement | Source | Status | Quality | Level | Verified by |
   | --- | --- | --- | --- | --- | --- | --- |
   | `REQ-VAULT-30` | If a line under a vault's seal is changed, added, taken away or put back from another version of the file, then the vault shall refuse to open and use nothing of it. | [0019](docs/decisions/0019-the-vault-sealed-whole.md) | in force | security.integrity | critical | test: partition, property |

   - **ID**: `REQ-`, the area's name in capitals, a number, claimed with
     `claim-number.sh REQ-<AREA>`. A number is never given twice.
   - **Requirement**: one sentence in one of EARS's five patterns --
     `The <system> shall <response>`; `When <trigger>, the <system>
     shall ...`; `While <state>, ...`; `If <unwanted condition>, then
     ...`; `Where <feature is included>, ...` -- or a combination of
     them. Before `shall` stands the system alone, or clauses that begin
     `When`, `While`, `If` or `Where`, a comma and the system (`then`
     the system after an `If`); a comma inside parentheses, a code span
     or a pair of ` -- ` dashes belongs to the words around it, and a
     condition is a clause of a pattern, not an `unless` after the
     response. It is necessary, unambiguous, singular, feasible and
     verifiable (29148, 5.2.5). A quality requirement says its measure,
     its threshold and where it is measured: "the Calculator shall hold
     at most 150 MiB PSS with a typical document, on the test laptop".
   - **Source**: the decision, question, roadmap row or CONTRIBUTING
     paragraph that asks for it, and the latest
     amendment of it (`0059, amended by 0200`); or `derived from
     REQ-...`, a requirement the design adds to meet another -- a
     component's contract, which today often lives in rustdoc alone --
     with the one it serves and the code's path. Each is written so
     that it resolves in the repository: a decision or a measurement
     linked, `Q-123`, `M4.77`, `CONTRIBUTING §7a`, `ESC-2`, `REQ-...`,
     a path in backticks.
   - **Status**: `in force`; `in force; not met until <row>`, where the
     code does not meet it yet and a row of the roadmap's milestones
     carries it -- the table of what was dropped or changed names a row
     again, and carries nothing -- (`in force; not met until M8.30`), so that the traceability check
     tells a requirement not met from one not tested; or `superseded
     by` the decision and, where requirements replaced it, those
     requirements (`superseded by Q-326, REQ-CI-8, REQ-CI-9`). A
     superseded requirement keeps its row: the specification is the
     memory of what was required, not only of what is.
   - **Quality**: the key of its characteristic in rule 13's table
     (`security.integrity`, `performance.resource-utilisation`).
   - **Level**: critical, major or minor (rule 10).
   - **Verified by**: `test`, with the techniques its level demands of
     it; or `inspection:` or `analysis:` and the artefact or check that
     verifies it where no test can -- a licence by the `deps` stage, a
     wording by review.

   **One registry of ids.** Every id a test may name is bare -- no book
   prefix -- and unique across the one registry of ids (roadmap M0.2),
   which knows each book that defines ids: the specification's pages
   (`REQ-SEC-1`), the standards (`STD-SEC-32`), the books' rules
   (`CLI-004`, `API-306`) and the desktop
   rulebook (`R22.35`). The registry refuses an id with a book's prefix,
   an id no book defines, and an id two books define. **The desktop
   rulebook's R-ids are the desktop's requirement ids**: a rule of the
   rulebook gets no second, `REQ-` id, and its tests trace to it as
   `Verifies: R22.35`; what a row of this table adds -- its source,
   status, quality key and level -- the rulebook records beside each of
   its rules, from phase 2 on (M0.129), beginning with its sections 22
   and 16.
2. **Every decision yields its requirements** -- every decision record,
   the oldest included, with its amendments; every settled question of
   `docs/QUESTIONS.md`; every entry of `docs/planning/decided.md`. Each
   "must" one states is a requirement citing it and its latest amendment.
   A superseded decision's requirements stay, marked superseded. A
   decision that yields none -- one of process alone -- says why. The
   inventory of sources, `docs/specification/sources.md`, holds a row
   for every source -- `Source | Newest amendment | Status | Yields` --
   whose yields are the requirements written from it, every one whose
   Source names it among them, `owed:` and the areas whose rows are not
   written yet, or `none:` and why. What
   the owner decides outside the repository reaches the specification
   through the decision record or question it is first written into.

   **Read in stage 1.** The repository's rules C-SPEC-1, C-SPEC-2 and
   C-SPEC-3 (§7a.1, §7a.2 and §7a.10)
   (`atomos-conformance`, class P) read the book: every page one table
   in this form, each requirement an EARS sentence whose sources, status,
   quality key, level and techniques are the ones written here, its id
   given once; every row of the inventory resolved, and the yields of
   each the requirements that cite it; every crate levelled, and every
   module at the level of the requirements it names or above (rule 10).
   The words a cell may hold are this section's own -- rule 13's keys
   and rule 6's techniques -- read from this file. The reader
   is the book's one reader; the rule registry (roadmap M0.2) and the
   traceability check (M0.131) read the book through it.
3. **A requirement is written before the tests that verify it**, in the
   block that brings it (§7's "analysis before tests").

### The trace

4. **Every test names what it verifies, how its inputs were chosen and
   what decides it**, in its doc comment's first line, in the one trace
   form every part of atomos uses, `Verifies: <id>`:

   ```rust
   /// Verifies: REQ-VAULT-30. Technique: partition. Oracle: specification.
   /// Verifies: R22.35, REQ-SEC-1. Technique: decision-table. Oracle: observation.
   ```

   `Verifies: ` is followed by one id or more, each bare and known to the
   registry (rule 1), separated by `, `; the list ends at the first
   character that continues no id. No other key names what a test
   verifies -- no `Holds:`, no `Requirement:`. `Technique:` and
   `Oracle:` follow on the same line, several techniques separated by
   `, `. The line goes on every `#[test]` function, a property
   test's function inside `proptest!`, an oracle test, a measurement, an
   acceptance test, the function a `harness = false` target's test
   calls, and, as `//!`, at the top of each fuzz target. A test whose
   input is a found defect adds `Escape: ESC-<n>.` The planted cases of
   the CI's own checks verify the CONTRIBUTING rule each check holds,
   and are traced through the rule registry (roadmap M0.2), not here.
5. **The kinds of test, and when each is required:**

   | Kind | What it establishes | Required |
   | --- | --- | --- |
   | unit (L1) | a function or module does what its requirement says, alone | for every module (§7) |
   | integration (L1, L2) | a crate's public surface, and the operating system accepting what it sets | for every crate with one (the test-kinds table) |
   | oracle | a program atomos's output is meant for reads it as meant (§7's table) | for every file in somebody else's grammar |
   | system and acceptance (L3, L4) | the setting is effective; the whole stack does what it should, booted | for everything exposed to the outside (§7), every module's scenario |
   | property | an invariant over generated inputs | for every reader, writer and pure decision with an invariant |
   | fuzz | no input crashes, hangs or exhausts a reader | for every parser (§7), whatever its level |
   | golden and reference picture | the exact artefact, approved | for every artefact whose exact form is the requirement |
   | fault injection | what holds when the world fails | for every module (the module contract) and every I/O path |
   | performance and resources | a budget held, no regression beyond noise | for every requirement with a budget |
   | endurance | no resource grows over the long run | for every image of the example library (M0.46), so that every module runs the long run: at least 36 hours of machine time (Q-266, M0.78), its slopes judged (M0.138) |
   | mutation | the tests notice a change of the code | for all code, on the router's VM (§7) |

6. **The techniques** (29119-4), and the coverage items each must
   reach:

   | Technique | 29119-4 | Its coverage items |
   | --- | --- | --- |
   | `partition` | 5.2.1, 5.2.2 | every valid and every invalid class of every input and output, one representative each |
   | `boundary` | 5.2.3 | each boundary of an ordered domain and the value beyond it; for critical requirements the value before it too |
   | `decision-table` | 5.2.6, 5.2.7 | every rule of the table; for critical requirements an MC/DC set among them (rule 12) |
   | `state-transition` | 5.2.8 | every transition; for critical requirements every event refused in every state, and every pair of consecutive transitions |
   | `combinatorial` | 5.2.5 | every pair of values of the interacting parameters (`atomos_testkit::pairwise`); every triple for critical requirements |
   | `syntax` | 5.2.4 | every production of the grammar, and each mutated once |
   | `scenario` | 5.2.9 | every step of a use case or workload, its alternatives and its exceptions |
   | `property` | 5.2.10 | inputs drawn from a generator that reaches every partition, held to an invariant |
   | `metamorphic` | 5.2.11 | each relation between the outputs of related inputs |
   | `differential` | -- | the same inputs given to a reference implementation, every difference a finding |
   | `fault-injection` | -- | every failure the code distinguishes, injected where it occurs |
   | `exhaustive` | -- | every input of a bounded domain |

   Error guessing (5.4.1) is no technique of its own: the fault a guess
   aims at is a class of inputs, and the test names the class. **Every
   implementation of an established format or protocol, adopted or
   atomos's own, has a `differential` test against a reference
   implementation** -- YAML, JSON and Jinja against their upstreams, the
   PDF engine against MuPDF or pdf.js, and DNS against Unbound -- as §7's
   table asks of what atomos writes. **Time is held to no other
   implementation** (the owner, D-20261222-1959, restating 2026-12-20: no
   chrony, nor any other NTP program, in any test): NTP and NTS are tested
   against the specification -- recorded packets of independent servers
   and clients among the inputs, each field's expected value read from the
   RFCs' layout by hand (`specification`, never atomos's own writer) --
   and against a known true time, the virtual clock (`observation`).
7. **The oracles**, of which a test names the one that decides it:

   | Oracle | What decides |
   | --- | --- |
   | `specification` | an expected value derived from the requirement, never from the code |
   | `reference` | another implementation or the program that reads the output -- §7's table; an oracle test (§5d rule 33) is a test with this oracle |
   | `relation` | a metamorphic relation or a round trip |
   | `invariant` | a property every output keeps: a bound, an order, no panic |
   | `observation` | the running system's effect, read through a channel the code under test does not control -- the live service, the kernel |
   | `approved` | a golden, where the requirement is the exact artefact (§5d rule 32) |

   An expected value computed the way the code computes it, or a file
   read back from where the code wrote it, is no oracle (§7, level 1). A
   golden of an output another program reads is paired with that
   program as `reference`, in the same test or another of the same
   requirement.
8. **A test for a found defect is an instance of a class.** The defect
   is an entry of [the escape ledger](docs/escapes.md) first; the test
   names the requirement the defect violated, the technique and the
   class -- the partition, the boundary, the property -- that the
   defect's input stands for, and its name says the class, never the
   instance. Where a property test exists whose generator never reached
   the input, the generator is mended and the input joins the property's
   regression seeds; it is not a test of its own. An incident that shows
   why a partition, a bound or a harness's choice exists is cited by its
   ledger entry or its measurement, which a reader can follow, never by a
   bare date or commit hash, and is told once, where the rule it proves
   is written; other places point there.
9. **A test's name states the behaviour of its class**, as §5d's names
   do; an identifier -- a requirement's, a precondition's, a defect's --
   belongs in the trace line, not in the name. Its data is made by the
   product's own writers and builders (§5d rule 32), and its time by a
   clock the test sets -- the virtual clock of an acceptance test
   ([measurement 0077](docs/measurements/0077-a-test-on-the-virtual-clock.md)),
   a time handed to the code under test -- never by the wall clock's
   moment or a pause (§5d rule 44).

### Depth by integrity level

10. **Every requirement has an integrity level**, by what its failure
    costs, ranked across every characteristic, security not first among
    them:
    - **critical**: a failure can breach the confidentiality, integrity
      or authenticity of a machine or its secrets; lose or silently
      corrupt persistent data; leave a machine unbootable, or
      unrecoverable without physical access; accept or ship an artefact
      other than the one signed; or let a gate pass that should fail.
    - **major**: a function a person or an operator relies on fails,
      visibly and recoverably: a service down, an app that crashes, a
      budget missed, a build refused that should run.
    - **minor**: cosmetic, or for developers alone.

    Input from outside the machine's trust boundary raises its reader to
    at least major. A module or function takes the highest level of the
    requirements its code implements, which the specification's README
    records by path, for the structural criteria; a crate is not
    critical as a whole because one module of it is. Its table of levels
    -- `Path | Level | Requirements | Why` -- gives every crate a row of
    its own, major or minor; names each critical module one by one, at
    the level of every requirement in force its row names or above; and,
    in a crate with critical code -- a critical row, or a row naming a
    critical requirement -- gives every file and directory directly under
    `src/` a row, so that no module of it is levelled by default. The
    longest path that holds a file decides its level. A check of the CI
    still in shell or Python has its breakers (§10) as its depth until
    it is ported to Rust (decision 0200).
11. **The level sets the depth**, beyond §7's obligations, which hold
    at every level:

    | | critical | major | minor |
    | --- | --- | --- | --- |
    | Structural coverage | every region: every operand, every arm, every `?`'s error | every line | every line |
    | A decision of two or more conditions | `decision-table`, an MC/DC set among its rows, every mutant of each condition caught | `decision-table`, every rule | `decision-table`, every rule |
    | An ordered domain | `boundary`, three values | `boundary`, two values | `boundary`, two values |
    | A state machine | `state-transition`: transitions, refused events, pairs | `state-transition`: transitions | `state-transition`: transitions |
    | Interacting parameters | `combinatorial`, triples | `combinatorial`, pairs | `combinatorial`, pairs (§7) |
    | Input from outside the trust boundary | a fuzz target, a `property`, `syntax` where a grammar is read, `differential` where a reference exists | a fuzz target and a `property` | -- (rule 10 raises it to major) |
    | Failures | `fault-injection` of every failure of every I/O; a crash at every durable write | `fault-injection` of every failure the code distinguishes | `fault-injection` of every failure the code distinguishes |
    | Mutants (the router's runs) | none survives: a survivor is the next task, with a red stage-3 run's priority, or excluded in `.cargo/mutants.toml` with why no test can tell it | the module's score never below its last measured | measured; a survivor is a task (§7) |

    Every line covered, every surviving mutant a task and every parser
    fuzzed stay the rule at every level (§7).
12. **MC/DC by design.** MC/DC cannot be measured on the stable
    toolchain: rustc's instrumentation for it was removed in 2025, and
    branch coverage needs nightly (§2). For each critical decision the
    test's table names, for every condition, the pair of rows that
    differ in that condition alone and in the outcome -- n + 1 rows for n
    conditions at least -- and two proxies stand beside it: region
    coverage proves every operand evaluated, and mutation proves each
    condition's replacement caught. None of the three is MC/DC alone,
    and none is called it.

### Every quality characteristic

13. **Each characteristic of ISO/IEC 25010:2023, and what the owner added
    to it, is tested as follows.** A row names its key, what its
    requirements state, the techniques, the oracle, where it runs and
    what holds it; the level, not the characteristic, sets the depth. A
    feature that crosses a trust boundary writes its threat model --
    STRIDE per boundary, Shostack's four questions answered -- in its
    decision record, and each threat it does not accept is a
    requirement of the security row.

    | Key | Quality | Its requirements state | Techniques | Oracle | Where | Held by |
    | --- | --- | --- | --- | --- | --- | --- |
    | `functional` | functional suitability: completeness, correctness, appropriateness | behaviour, in EARS | `partition`, `boundary`, `decision-table`, `state-transition`, `combinatorial`, `syntax`, `property`, `differential` | `specification`, `reference`, `relation` | L1--L4, stages 2 and 3 | the trace, coverage, mutation |
    | `performance.time-behaviour`, `performance.capacity` | performance efficiency: time behaviour, capacity | a latency, throughput, start, boot or frame time at a percentile, on named hardware; the load it holds | `scenario` workloads, `boundary` of load; boot and frame times trended on the test laptop's fixed hardware | `specification` for the budget; for a regression, the release before, measured in turn, repeated, judged by a confidence interval of the ratio beyond the noise of identical builds | stage 3 on the build VM; the test laptop for absolute budgets | the judge of times (§10), M0.137, M0.142 |
    | `performance.resource-utilisation` | performance efficiency: resource utilisation | memory (PSS), processor, power and battery, disk, network, each with its budget | `scenario` | `specification`; a trend | stage 3; the test laptop | the desktop rulebook R16 and R22, M0.137, M0.142 |
    | `compatibility` | compatibility: co-existence, interoperability | the peer, protocol or hardware it works with | `differential` against reference peers (§7's table), `combinatorial` over the hardware a configuration may name | `reference` | the oracles; stage 3; the test laptop | §7's oracles |
    | `interaction` | interaction capability: appropriateness recognisability, learnability, operability, user error protection, user engagement, user assistance, self-descriptiveness | the desktop rulebook's rules; a main task and the steps it may take; for a window, everything reachable and operable by keyboard, in an order that follows the window, and every control named, its role and state said, as tests find it by them | `scenario`: a cognitive walkthrough of each main task, recorded with the manual's screenshots of its steps; a heuristic evaluation against Nielsen's ten by three evaluators or more, each alone; for a window, the keyboard path walked and the tree of names and roles | `observation`; the evaluation's record with its severities; for a window, `invariant` (every actionable element reached once, in reading order; nothing unnamed) and the `approved` tree | window tests; review | the desktop rulebook R11 and R15; rule 16 |
    | `reliability` | reliability: faultlessness, availability, fault tolerance, recoverability | `If <fault>, then ... shall ...`: what holds and how it recovers | `fault-injection` -- no space, an I/O error, no memory, an interrupted call, a short read or write, a peer that dies, a disk that slows -- a crash at every flush of a durable write, partitions | `invariant` (old state or new, never neither), `observation` | L2--L4; a build VM | M0.136, M0.138, M0.139 |
    | `security` | security: confidentiality, integrity, non-repudiation, accountability, authenticity, resistance | from the threat model: `If <threat>, then ... shall refuse ...` | negative claims and breakers (§7), fuzzing, `syntax`, `differential` against reference verifiers (`sqv`, `gpgv`, OpenSSL), `decision-table` for every verdict, `atomos test`'s penetration tests | `reference`, `invariant`, `observation` | every stage; the router's VM | the trace and the critical depth; `deps` for advisories, licences and the bill of materials |
    | `maintainability` | maintainability: modularity, reusability, analysability, modifiability, testability | CONTRIBUTING's rules | static analysis | the rule | stages 1 and 2 | `lint`, `contract`, clippy, the rule registry (M0.2) |
    | `flexibility` | flexibility: adaptability, scalability, installability, replaceability | installation, update, rollback; one language from a kiosk to a cluster | `scenario` and `state-transition` over the update's path -- a version after the one before, one older refused, a rollback after a failed boot, an update cut at each step -- and the example library | `observation` | the `effect` stage; stage 3 | `outstanding` (M9); no data compatibility before 1.0 |
    | `safety` | safety: operational constraint, risk identification, fail safe, hazard warning, safe integration | the state a machine falls back to rather than run unverified, and what it says | `fault-injection`, `state-transition` into the safe state | `observation` | the `effect` stage | the claims |
    | `integrity` | data integrity | every byte checked where it is read: verity, seals, checksums | `property` over every single changed bit, `fault-injection` of corrupted blocks | `invariant` | L1--L4 | the trace |
    | `concurrency` | concurrency | what holds whatever the order of threads; every atomic ordering weaker than `SeqCst` with why, where it is written | a loom model of each critical lock-free protocol with such orderings; varied threads and loads | `invariant` | stage 2; stage 3 | the `flakes` stage (M0.100); review |
    | `endurance` | long-running stability | no growth of memory, descriptors, threads, the journal or disk over the long run | the long run on the virtual clock, at least 36 hours of machine time with faults injected; the slope of each resource judged with its interval | `invariant` | stage 3, on a build VM | Q-266, M0.78, M0.138 |
    | `localisation` | localisation | every string translated and nothing cut | every window in a language other than English, and in a pseudo-locale that lengthens and mirrors; plural forms held to CLDR's samples | `invariant` | window tests | R15.3, M0.141 |
    | `reproducibility` | reproducibility | the same image from the same inputs, byte for byte | two builds of the same inputs on the same machine, the second made anew | `reference` (the other build), diffoscope on a difference | stage 3 | §13 |

    ISO/IEC 25010:2023's inclusivity has no row: nothing for blind, deaf
    or otherwise disabled people is built, planned or tested (the owner,
    2026-12-26, D-20261226-1638; decision 0393 point 2). Its former row
    asked contrast held by Adwaita's named colours, a high-contrast
    reference picture and the text scaled by 1.5; what of it is no
    accessibility feature stands in the `interaction` row, for a window
    -- the keyboard, and the names and roles tests find a control by --
    and the dark reference picture is the desktop rulebook's R15.3.

    **A type a thread pool shares carries a compile-time `Send + Sync`
    assertion and one concurrent-use test against a single-thread
    oracle.** The assertion (`const _: () = { const fn
    assert_send_sync<T: Send + Sync>() {} ... };` beside the crate's
    root) makes a change that stops the sharing fail the crate's own
    build, not a reader's elsewhere; the test starts its threads together
    behind a barrier, each in an order of its own drawn by a property,
    and holds every answer and every side effect -- diagnostics, counts
    -- to what one thread reading alone gave (`relation`), as
    `atomos-pdf-syntax`'s `tests/concurrency.rs` does.

    An atomic ordering weaker than `SeqCst` -- `Relaxed`, `Acquire`,
    `Release`, `AcqRel` -- says why where it is written: a line comment
    `// Ordering: Relaxed -- <why>`, the orderings it explains named first
    (several parted by `, `), in the comments directly above the line that
    names it, or above the innermost statement, match arm, constant or
    static that holds it; a statement that follows one with its reason and
    uses an ordering too shares that reason. `Ordering` and the orderings
    are brought in by their own names. The why names what the ordering
    pairs with or why nothing needs ordering -- a counter read once the
    threads are joined, a flag that publishes no other data. Where no such
    reason holds, the ordering is `SeqCst`. The lint rule
    (`atomos-conformance`, decision 0200), C-ORDERING-1, reads
    every Rust file of the crates and the fuzz targets and finds an
    ordering without its reason; whether the reason is true is review's
    (rule 16).

### Escapes, flaky tests and reviews

14. **Every defect that escaped its stage is an entry of [the escape
    ledger](docs/escapes.md)**, in the block that mends it: found on the
    test laptop, in stage 3 for a defect stage 2 should have found, by
    the owner, or in a released image. The entry gives the symptom, the
    root cause, its defect type and trigger after orthogonal defect
    classification, its escape class, the gate that would have caught it
    and the gate added -- a requirement, a partition, an oracle, a model
    of the environment, a check -- in the same block. The ledger counts
    escapes per month by class.
15. **A flaky test -- one that passes now and then -- is mended at its
    cause, never retried** (§7; decision 0259 §9, Q-643; built by M0.134,
    rules C-QUARANTINE-1 and C-QUARANTINE-2, §10). Once its flakiness is
    proven, and until it is mended, it may
    be in quarantine: a row of `ci/quarantine.tsv` with the test, the
    roadmap row that mends it and who does, its failures and runs as
    measured on a tree without the change that lists it -- the commit the
    proof ran on, of the base's history --, and an expiry seven days after
    it entered (decision 0358). **A test
    of security -- the vault and its keys, signatures, updates, boot,
    login, permissions, the firewall, and any test whose trace names a
    requirement of security -- is never in quarantine**, refused by its
    registry class. A
    quarantined test runs several times in every gate, its outcomes
    counted and shown, which only classifies it: failing each time it is
    broken and fails the gate at once; failing sometimes it makes the run
    exit 2, never 0. After its expiry it fails every gate again. It leaves
    when it has passed 300 times in a row under the condition it failed
    under, which bounds its failures below one in a hundred at 95 % (the
    rule of three). The driver runs every failed test five times in all,
    alone, under the start cargo gave its program; the repetitions only
    classify it -- never retried until it passes -- and a job whose every
    failure is a test in quarantine failing sometimes comes out
    quarantined, counted apart from a skip, the run exiting 2
    (`cargo xtask rerun` runs a test a run's logs name again). A test
    broken or flaky so is run five times more on the base's own build
    (`verdict::base`): where the base fails it of the same cause, and that
    accounts for the change's failure -- every run there, or some there
    while it passed in some here and the change reaches nothing of its
    crate -- it is foreign, the base's red, said with its evidence and its
    two captures and counted in the run's summary; its job stays failed.
16. **A review holds the requirements and the tests of a block to a
    checklist**: every requirement necessary, unambiguous, singular and
    verifiable, in an EARS pattern, with its source, status and level;
    every test's requirement real and its technique's coverage items
    complete -- every partition, both sides of each boundary, every rule
    of the table, every transition; its oracle independent of the code;
    one behaviour per test; nothing waited for by time (§5d rule 44); a
    weak oracle -- one a plausibly wrong output passes -- named as a
    finding; and for each feature, what must hold on hardware no build
    VM has. An app's review adds rule 13's heuristic evaluation and
    walkthroughs.

### Construction before absence checks

17. **A wrong state is made impossible by construction, and a test
    states what a thing is** (C-OWNERS-1; the owner, 2026-12-22). A rule that
    forbids something -- a spelling, an interface, a dependency, a
    pattern -- is held by the structure that leaves no other way: one
    shared component every caller uses, a type that cannot represent the
    wrong value, a dependency removed so that it cannot be named, a file
    generated from its source so that it cannot drift. Its tests state
    positively what the component does, against an oracle (rule 7). A
    *pure absence check* -- a scan for a forbidden spelling, a search
    proving something is gone, a test asserting a past defect's exact
    symptom -- is not added, and each that exists is converted (roadmap
    M0.155) or kept with its reason written beside it. Two kinds are
    kept, and neither is a pure absence check in that sense:
    - **an absence that is the requirement itself**, a security or
      supply-chain invariant -- no secret in an image, no network beside
      a kernel privilege, no unpinned host program in a build, no
      Apache-2.0 crate linking a GPL one -- written as a requirement of
      the security row (rule 13), an unwanted behaviour refused (`If
      <threat>, then ... shall refuse ...`) or a whole stated ("the image
      shall hold exactly the programs its manifest lists"), and verified
      where the property is decided -- the resolved dependency graph,
      the built artefact, the running system -- by `invariant` or
      `observation`, so that one check covers every way the property
      could be lost; a text scan that misses a way is replaced by the
      construction that closes it;
    - **the other half of a positive requirement**: what a requirement
      says an output holds *only*, or what a refused input (an invalid
      partition, rule 6) leaves unchanged, asserted beside what it does
      hold; where the whole output can be stated, equality with it is the
      stronger oracle and replaces both. Never a past instance's symptom
      alone (rule 8).

    Where the forbidden item cannot be removed -- the standard
    library's, or a dependency's -- a refusal at compile time by its
    resolved path (clippy's `disallowed-methods`, `disallowed-types` and
    `disallowed-macros`, a lint denied) is the construction, beside the
    one component that offers the sanctioned way, its single use
    carrying `#[expect]` with its reason; a dependency or a feature is
    refused declaratively over the resolved graph (cargo-deny's
    `wrappers` and `[[bans.features]]`). A text scan is neither.
    Every such refusal is a row of **one owner table**, `ci/owners.tsv`:
    what is refused -- a method, a type, a macro or a crate --, the files
    granted to lift it (or the crates that may wrap the crate) -- named, or
    by a ledger, `ci/<list>.tsv:<column>`, every file that column of the
    list names for as long as its row stands, as a pause kept as a debt is
    granted by its row of `ci/pauses.tsv` or `ci/polls.tsv` (§5d rule 44)
    --, whether
    every crate can name its path, and why. `clippy.toml`'s three lists and
    `deny.toml`'s `deny` list are generated from it between their `BEGIN`
    and `END` lines by `cargo xtask ci --fix`, never written by hand --
    `deny.toml`'s with the libraries of the format table, `ci/formats.tsv`,
    after the table's crates, each refused to all but its format's owner
    (§4, C-FORMATS-1); the
    `lint` stage's rule of this paragraph (`atomos_conformance::owners`)
    fails a file that is not what the tables generate, a lift of
    `clippy::disallowed_*` in a file no row of its kind grants, a grant
    whose file lifts nothing -- a ledger's at the ledger's row --, and a path inside an item that lifts
    `disallowed_methods` that names a row's function the row does not grant
    the file (Clippy lifts a lint for all an attribute stands on, not for
    one path: the path is read through the file's imports, and the tester's
    machine is held to the three programs §15.9 names), and the ways around
    the refusals: a lift or
    lowering of the group that holds them (`clippy::style`, `clippy::all`,
    `warnings`), a lint named by a macro's variable, a Clippy configuration
    but the root's, and a variable of Clippy's named in Cargo's
    configuration or a build script. The `clippy` stage gives the three
    lints their level last on Clippy's command line, so no manifest's
    `[lints]`, workspace lint or `rustflags` lowers them. A row whose path resolves only where its crate is
    a dependency (`where-depended`) is refused by Clippy in those crates
    alone, and a misspelt one there refuses nothing: the C library's rows
    are proved to resolve by atomos-syscall's test that names each, and
    every other such row is the table's review's. The `clippy` stage holds
    the fuzz targets, which are no member of the workspace, to the table's
    three lints alone, and cargo-deny their graph to its crates.
    A path one crate's product may not call, though the rest of the
    workspace calls it -- the standard library's files, sockets and
    variables, which the modules resolve nothing by (§14b) -- is a row
    whose fourth column says `product of <crate>,...` (roadmap M0.263):
    it is in no file of the tree. The `clippy` stage's job
    `clippy/refusals` writes, for each set of crates refused the same
    paths, `clippy.toml` with those rows' refusals beside the workspace's
    (`atomos_conformance::owners::products`) into a place of that set's
    own below the target directory, the same from run to run and written
    again only where it changed, and points Clippy at it
    (`CLIPPY_CONF_DIR`, which no file of the tree names) over those
    crates' libraries, programs and build scripts alone, at the stage's
    levels, building in that place: Clippy takes the configuration as an
    input of every crate it compiles, so a build shared with the stage's
    other pass would be built again by each. Their tests, which make their
    fixtures on the disk, are the other pass's. A crate such a row names
    that is no crate of the workspace is the rule's finding.

### Real peers, recorded

18. **Every protocol implementation that reads another's traffic holds a
    recorded exchange with each peer of its interoperability matrix**
    (learned from Suricata, whose suricata-verify suite holds 1,558
    recorded cases; archreview-r25). The conversation with the real peer
    -- Kea's, ISC dhcpd's, hostapd's, as roadmap M21.26's matrix names
    them for the network -- is a committed fixture, read by a test whose
    oracle is what that peer did (rule 7, `reference`), and given to the
    protocol's fuzz target as seeds. A peer the matrix gains brings its
    recording in the same block.

**Enforcement:** review holds this section until its gates land, each in
the CI's driver with its breakers: the traceability check (M0.131),
on the registry's reader of the trace line (M0.2) and never a second
one, fails a test without its line or naming what does not exist or is superseded,
a requirement in force that no test verifies, a technique a row demands
that no test of it uses, and a decision, question or amendment that
yields nothing unlisted -- `ci/untraced-tests.tsv`, which only shrinks,
lists the tests not yet traced; coverage by level (M0.132) holds critical
code to every region from llvm-cov's export; the mutation thresholds
(M0.133) hold the router's runs to rule 11; the quarantine (M0.134) holds
rule 15; M0.155 converts the absence checks rule 17 does not keep, and
review holds rule 17 for new ones; rule 18 is held by review: until M0.2
(01-standardsregistry), whose check finds a recording for each peer of a
matrix (class T). The test-kinds table and the lint
stage's rule that holds it to the tree ("§7 test kinds") stay beside them. Where the gates and this section disagree, this section is the rule and
the gates the debt.

## §8 Documentation

Documentation is two things, each in one place. **The brain**, under
`docs/`, is the builders': a **densely cross-linked Markdown brain**,
walkable front to back, extremely detailed, every page reachable from
another -- the decisions, the questions, the plans, every module in full.
**The manual**, under `manual/`, is the users': what they need to do a
thing with atomos and to look one up, written for them and nothing else
(§8a). Both are part of the product, not an appendix. What follows binds
the brain; §8a binds the manual.

- Every module has its own human-readable page (C-DOCS-3): what it does, which fields it
  accepts, what it requires, which ports it declares, which tests it brings,
  which pitfalls exist, and a complete example.
- **Very many examples**, and they are real. Every YAML block in a module page
  is extracted by the test suite and put through the check step. An example
  that goes stale fails the build, which is the only way documentation stays
  true — prose about a field drifts silently, and an example that no longer
  parses cannot. A machine's whole file starts with the line naming it,
  `# gw01.atomos.yaml`, and is checked as that machine of the documentation's
  own project, `docs/project/atomos.project.yaml`, which declares every
  network, site and domain the pages' machines are on once; a project's file
  starts with `# atomos.project.yaml`. A pitfall is fenced
  `yaml refused <field>` and has to be refused at that field.
- **Every transcript is run** where its command reads and writes nothing
  but files the repository holds or a page shows: a block of the brain
  that begins with `$ atomos validate` -- `--settings` too -- or
  `$ atomos --version` is run by `atomos-cli`'s `tests/documented.rs`, from
  the repository's root, in the `docbuild` stage. One to be run whose file
  is nowhere fails; one that builds, boots or writes is named in the test's
  output, never a silent count, and so is `atomos --version` in a build no
  revision was stated for, which says `(unknown)` where a page shows a
  commit (decision 0068). A file a transcript names by a path is the
  repository's, beneath `docs/` or `examples/`, the two places the test is
  run again for: the projects the brain's transcripts run on are in
  `docs/listings/<project>/`, a mistake's under `docs/listings/refused/`. A
  file it names by its name alone is the fenced block of a page whose first
  line names it, `# <file>`, and no other page's.
- **A transcript is written as trycmd writes one, and read by one rule**,
  the manual's and the brain's alike: `$ ` before each command, `? failed`
  or `? <status>` after one that does not succeed, then what it prints,
  every line whole and in order, to the end. `...` on a line of its own
  leaves lines out. **What the reader can do nothing with and what moves
  with every change** -- a cache key's prefix, a digest, a time, a
  version, a commit -- is shown as `[..]`, which stands for one field of
  the line: a value without white space, the white space beside it any run
  of it, so that a column keeps its width. Every other character is held as
  it is: `[..]  2 min` does not pass `12 min`, and `error: [..]` does not
  pass an error of several words. The page says once what it stands for.
  The rule has one implementation, `atomos_testkit::transcript`, and one
  reader of a transcript, `atomos-cli`'s `tests/common/transcript.rs`, for
  `tests/documented.rs` and `tests/manual.rs` both (decision 0087).
  **What tells the reader something** -- a count of claims or of steps, a
  decision and its reason -- is shown as it is and held to the tool: a
  changed count is a changed product, and the page changes with it. Never
  paste a value that is true of one commit only.
- **Every module parameter appears in the documentation and has at least one
  example.** Being mentioned in a table is not the same as being shown.
- **Every module its page, and every page a module's** (C-DOCS-3,
  STD-DOC-02): the pages of `docs/modules/` are the modules of
  `atomos_modules::registry` -- the set the build composes -- each linked
  from the index and with the sections the index names; a page of a module
  still to come says `**Status:** planned` under its title, and loses the
  mark when its module is built. The manual's command reference is
  generated from the grammar, so every command has its page by
  construction (§8a).
- **Every command its examples** (C-DOCS-2, STD-DOC-10): every command
  people see, a group of commands included, has at least one example,
  declared once in `atomos_cli::examples` and derived into its `--help`,
  its manual page's EXAMPLES and its page of the manual's command
  reference; each is parsed by the grammar to its own command -- a group's
  to a command in it -- and each that works on the project alone is run in
  a project made as a reader makes one (decision 0072), what it asks
  answered on its standard input, the ones that change the project in the
  order a person runs them; one that builds, boots, writes a disk, reaches
  another machine, needs what a reader's project does not hold yet or asks
  for a terminal's vouching says where it runs instead, and roadmap M0.173
  runs those.
- **Every build ends with what its image needs** (C-DOCS-4, STD-DOC-17):
  the build's last table, *What the image needs*, is the hardware profile
  its record carries, row by row as `atomos-hardware` says it, the table
  `atomos doctor` shows too; the page's build transcript is held to the
  configuration's derivation for the image it shows.
- **CI enforces this.** A module without a documentation page breaks the build.
  A schema field is in the documentation by construction: its type's
  description beside it (`schema::registry::Described`, decision 0320)
  names it with its help, a field without one does not compile or, where
  it would compile all the same, fails the conformance rule C-SCHEMA-1,
  and [the field table](docs/schema/fields.md) is generated from the
  descriptions.
  An example that no longer validates breaks the build.
- Full API documentation as well: every public item carries a doc comment.
  `missing_docs`, set in `[workspace.lints]` (§5d rule 6), is an error in CI.
- **An index's id names one row**: a question's `Q-<n>`, a decision's and
  a measurement's number in its index, a roadmap row's `M<n>.<m>` -- each
  the first cell of its row, and the roadmap read up to its table of what
  was dropped or changed, which names ids again on purpose. Two rows with
  one id are two things under one name, and a fold that keeps both sides'
  rows makes them (§9). A milestone of the roadmap is one section in the
  same way: its heading stands once and its rows are the one table under
  it, by their numbers, so that a row is found where its number says
  (C-RECORDS-1).
- **The records are level with one another** (C-RECORDS-1; the architecture review of
  2026-12-22): the decisions and this rulebook's numbered rules are read
  by their numbers, as the indices' ids are, so a number names one thing
  and points at something. A paragraph's numbered rule is one in its
  paragraph, a rule being an ordered list's item whose text opens with its
  title in bold (in italics once withdrawn) -- the older keeps its number,
  as §15's exceptions do, and a new rule takes the next free one. The decisions agree with their index
  and with one another, in the shape
  [their README](docs/decisions/README.md#shape) sets out: a record's
  header is fields apart by ` · `, and its `Status` begins with its state,
  one of seven; every relation -- supersedes, supersedes in part, amends,
  absorbs -- is a field of both records' headers, never words; a record's
  state is the one its inverse fields make, a proposed record making none
  until it is accepted, and a proposed or withdrawn record staying so; and
  the index has one row a record, in the order of their numbers, saying
  its record's state. Every reference resolves, wherever in the
  repository it is written: a decision named by its number --
  `decision 0125`, `decisions 0120, 0131 and 0204`, the words apart by
  white space and the leaders a comment's line opens with -- is a record
  of `docs/decisions/`, and so is one linked by its file, the file itself
  in a Markdown page and its number elsewhere; and a rule named as
  `§5d rule N`, `§5d's rules 9 and 20` -- the `§5d` a link to its
  paragraph or not -- or `§15.N` is a numbered rule of that paragraph,
  where the paragraph numbers its rules.
  A record a lane has claimed but not landed is named by its roadmap row
  until it lands, never by its number.
- **Dead links break the build** (C-DOCS-6) — internal links, anchors, and referenced file
  paths alike, reference links (`[text][label]` and `[label]: target`) too; a
  reference no line defines is a dead link, and a page that is not UTF-8 is a
  finding of its own rather than the end of the check. So in the code's
  documentation comments (C-DOCS-8; `//!`, `///`, `#[doc]`): a path names a file or a
  directory of the repository from the directory of the file it is written
  in, as a reader of the source follows it and as the repository's move
  rewrites it (roadmap M3.81); a link to an item is an intra-doc link, which
  the docbuild stage holds with rustdoc's warnings denied; and a path to a
  page rustdoc writes (`../atomos_b/index.html`) is told apart by its
  `.html`, a page of rustdoc's layout, which no folder changes.
- The documentation is reachable from the CLI.
- **Every page is reached** (C-DOCS-1, STD-DOC-12): every page under `docs/`
  is reached by links from `docs/README.md` or the manual's
  `manual/src/SUMMARY.md`, through any page the walk passes, the manual's
  too -- a directory's link reaching its `README.md`. A page nothing reaches
  is a finding that names the page that should link it: the nearest index
  -- of the reached pages in the page's directory or the closest above it,
  the one that already links the most pages of that directory.
- **Complete and current, always** (the owner, 2026-10-18): every change
  updates its pages, and every round sweeps the brain for what an earlier one
  forgot.
- **The README is the repository's front door** (the owner, 2026-12-17):
  what atomos is, what is built and what is planned, how to install a
  release, build atomos from source, build its Debian package and take the
  first steps, and where every other document is -- for users,
  administrators and developers alike, in their words, with no question
  number. It is not the manual: what the manual or the brain says is linked,
  never copied. **A change to the command line, to how atomos is built,
  packaged or installed, or to a roadmap row the status table names updates
  the README in the same change**, and the checks hold it to that: every
  `atomos` command it shows is taken by the command line's own grammar,
  every path it names is the tree's, its status table says what the share
  done of the roadmap rows each row names makes it -- `Available` where
  every one is complete, `Planned` where none is begun, `In progress`
  otherwise -- and the blocks it marks `<!-- debian-13: <step> -->` --
  the source fetched, the host set up, the programs built, the package made
  and installed -- are run as written on a new Debian 13 machine in stage 3.

**Enforcement:** `cargo doc` with warnings as errors.
Stage 1's conformance rule C-DOCS-1 walks the links of `docs/` and
`manual/src/` from the two entries (`atomos-conformance`, `pages`), with
its breakers. The `lint` stage holds the records by `atomos-conformance`'s
rule C-RECORDS-1 (§8 records, `crates/atomos-conformance/src/records/`) -- an
index's ids among them -- which fails a record or an index it reads that
is not there rather than pass it.
The `docs` stage verifies module-page coverage and link integrity, the
README's links among them; `atomos-modules`' `tests/pages.rs` holds the
module pages to the registry both ways, and `atomos-cli`'s
`tests/examples.rs` every command's examples to the grammar, in stage 2;
the
`contract` stage, that every schema field appears in `docs/schema/`, and
the README (`check_readme`): its paths, its steps, its clone, the programs
it builds and its status table by `ci/readme.py`, which asks itself its
`FIXED` cases first, and every `atomos` command it shows by `atomos-cli`'s
`tests/readme.rs`, against the grammar `atomos_cli::command_line::command` parses with.
The release tier's `readme` stage follows its marked steps on a new
Debian 13 booted from Debian's cloud image (`ci/readme-install.sh`), the
commit under test handed to its clone as a Git bundle, and holds the atomos
it installs to that commit and to an example's configuration.

## §8a The manual

The manual is the atomos Manual, built from `manual/` by mdBook linked into
the workspace's own task runner (decision 0070): `cargo xtask manual build`
writes it, `cargo xtask manual check` holds it to every rule below. Its
text, theme and generated pages are licensed Apache-2.0, as the code is.
How it is written -- the voice, the templates of each kind of page, the
markers below -- is [`manual/STYLE.md`](manual/STYLE.md).

- **Every page is one kind**, from the Diataxis framework, and says so in
  its front matter: `tutorial`, `how-to`, `reference`, `explanation`,
  `overview` or `troubleshooting`, with its `area` where it has one. A
  tutorial, a how-to and an explanation have the sections their template
  names, in that order; every page has one H1, first, and no level skipped.
- **Every planned page exists** in `manual/src/SUMMARY.md` from the start,
  as its title and one paragraph saying what it will hold, marked `status:
  planned`; the build marks it as planned for the reader. A feature is done
  when its pages are written and pass these rules, and its roadmap row says
  so.
- **The reference is generated, never written**: a page and a manual page
  for `atomos` and each of its commands, from the grammar in
  `atomos-cli`'s library (decision 0071) -- the manual pages by one
  generator, `atomos __manual`, which the Debian package is made with; the
  configuration reference from the configuration types (roadmap M14.7);
  the glossary from `manual/terminology.yaml`. Generated pages are made at
  build time and are never in the source tree; their prose is held to the
  style as `src/` is.
- **Every example is run or read.** A block is fenced `console`, `yaml` or
  `text` -- run, read, or shown as it is -- and read by one reader of the
  manual's blocks, the CommonMark parser with mdBook's extensions, for
  every test that reads them. The configuration a page shows is one
  `{{#include}}` of a whole file in `manual/listings/`, each directory there
  a whole project that `atomos validate` reads; a mistake a page shows is a
  project under `manual/listings/refused/`, fenced `yaml refused <field>`.
  A transcript -- a ```` ```console ```` block, in trycmd's format, `...`
  where it leaves output out -- is run in a project made as its reader
  makes it, `atomos init` and the listing its page names over it, and held
  to what it shows, status and all (decision 0072). One that builds or
  boots is fenced `console,ignore`, with `<!-- stage 3: <why not here> -->`
  above it; stage 3 follows every page that has one, every transcript in
  its order, each command as the page writes it, on an atomos installed as
  the package installs it.
- **One style, one vocabulary.** Vale holds the prose to the Google
  developer documentation style as `manual/.vale.ini` adapts it -- British
  English, no Oxford comma, no contractions -- and to the terminology:
  `manual/terminology.yaml` names each term once, with its definition, the
  words not to use for it, how the code writes it and the page that
  explains it, and generates Vale's vocabulary and the glossary, each term
  linked to the page that explains it (decision 0073).
- **The manual asks nothing of anyone else.** No font, script, stylesheet,
  image or import -- in a page or in a style sheet -- is loaded from another
  site, no analytics, nothing a reader's browser fetches beyond the
  manual's own files. A link out of the manual is counted, not followed,
  by the build.
- **The sidebar is numbered and folded** (Q-503): parts with titles of
  their own, every chapter numbered as every book of the Rust project's
  is -- the pages the build generates too, nested as what they are
  generated from nests them -- and folded to the parts and their
  chapters. No part opens on a chapter of its own name, no two chapters
  share a title, no chapter is more than four levels deep, the folded
  sidebar shows at most 50 lines, and a page names another by a link to
  it, never by its number. Each page is headed by its title in the
  sidebar, and a link that reads a part's title opens the part's first
  chapter. A part that is to come is in its place, its chapters planned
  pages.
- **mdBook's theme, with the least added** (Q-503). What atomos adds is
  `manual/theme/atomos.css` and the diagrams' `manual/theme/diagrams.css`,
  every rule of which is within a diagram's figure. `atomos.css` sets
  mdBook's own variables, the way mdBook's theme documentation says to
  change a theme -- never a palette of its own: a colour in the theme
  mdBook sets it in, and the width and the monospace face where they
  apply. It overrides two rules of mdBook's and no other. `cargo xtask
  manual check` holds all of it: it fails any other override or variable
  set elsewhere, a rule of `diagrams.css` outside a diagram, and anything
  it names that is gone:
  - *The font:* `html`'s `font-family`, the system's own sans-serif face,
    named, as no font is loaded (M14.10).
  - *A link's underline:* `.content main a:link` and `a:visited` are
    underlined, as in four of mdBook's themes, with the corrections in, and
    in its colours without scripts, a link's colour alone does not set it
    3:1 apart from the text around it (WCAG 2.2, success criterion 1.4.1).
    It changes how mdBook's themes look, where Q-503 takes them as they
    are; the owner is asked to keep it (M14.37).
  - *The width:* `--content-max-width` is `calc(100% - 240px)`, the whole
    column where mdBook moves its page-turn arrows below the text (at
    1080 pixels and narrower, and at 1380 with the sidebar open); the
    text, the search bar and the search results follow that one variable.
  - *The colours:* mdBook's five themes as mdBook ships them, the code's
    highlighting among them, and its sixth set of colours, a copy of
    coal's for a reader who prefers dark and runs no scripts
    (`html:not(.js)` within its dark media query), corrected as coal is
    within the same query. A colour measured below WCAG 2.2 AA on what it
    is read on is corrected through mdBook's variable in the theme mdBook
    sets it in, its hue kept; a correction that applies to nothing, or
    that mdBook no longer needs, fails. The highlighting
    sheets have no variables and are taken as they are; their measured
    shortfalls are named in roadmap M14.37.
  - *The notices:* every file the build writes that is not atomos's --
    mdBook's front end, the libraries it bundles, a file of `theme/` that
    replaces one of mdBook's -- is named on the page of third-party
    notices, by its file name or its directory; the check fails a file it
    does not name.
  - *The tests are of this alone*, never of mdBook: the variables apply,
    the text clears the arrows with the search open at five widths, and
    the colours, every diagram's labels and lines, and the links without
    scripts in the dark hold as a browser computes them. The browser's
    check asks its breakers first, views broken on purpose it must
    catch.
- **The manual explains the principles beneath every feature**
  ([decision 0087](docs/decisions/0087-the-documentation-explains-the-principles.md)):
  the standards, protocols and technology a feature rests on, its caveats
  stated openly, in an explanation page every feature adds or extends, its
  diagrams generated in the docs build from text in the sources, never
  pasted as pictures nobody can make again. **The Foundations** teach them
  from the ground up, for a reader who knows none of them (Q-503): a
  chapter's overview, `manual/src/foundations/<chapter>/index.md`, and a
  page per standard, protocol or principle, which draws it, states its
  caveats, links the chapters of atomos that use it and names, by a link,
  the specifications that define it -- in the sections *Caveats*, *Where
  atomos uses it*, *Specifications* and *Related*, last and in that
  order. It says what atomos does with it under *Where atomos uses it*
  alone. `cargo xtask manual check` refuses a page of the Foundations that
  lacks any of them, or that speaks of atomos in a heading elsewhere
  (`manual/STYLE.md`, "Foundations").
- **A diagram is a Graphviz source**, `manual/diagrams/<name>.dot`
  ([`manual/STYLE.md`](manual/STYLE.md#diagrams) says how to write one).
  Graphviz is the one tool for every kind, sequence diagrams too (Q-502).
  - *The source:* one page shows it, the page that explains it, with the
    line `{{#diagram <name>}}` at the start of a line and outside a code
    block. The graph's name is the caption. It sets no colour, no font and
    no style of its own. What stands out has a class by its meaning --
    `accent`, `check`, `good`, `refused`, `atomos`, `external`, `store`,
    `planned` -- which the words say as well as the colour. A node's label
    is its title and, below it, its detail. Its labels are its text
    equivalent.
  - *A sequence diagram* is a graph of the class `sequence`, drawn from the
    house template in STYLE.md: participants, a lifeline of instants under
    each, named `<participant>_<n>` and of the class `instant`, lifelines of
    the class `lifeline`, the messages between them, a reply of the class
    `reply`. Its words are the participants, then each message in order.
  - *Drawing it:* run `ci/manual-diagrams.sh` before
    `cargo xtask manual build` or `check`. The script draws every source
    into the target directory, and the task draws that drawing inline into
    the page with its caption, the drawing's accessible name by
    `aria-labelledby` -- no SVG `<title>`, which a browser shows as a
    tooltip -- and the diagram in words within it as its SVG description,
    for screen readers alone (WCAG 2.2, 1.1.1). The theme's
    `theme/diagrams.css` fills and strokes every shape from the variables
    of the theme the reader picks, by its class. Graphviz is run by the CI
    scripting and never by the task (§3).
  - *The recipe:* `manual/diagrams.recipe` pins Debian 13's Graphviz
    (2.42.4-3) and its packages, its plugins (the core renderer and the dot
    layout alone, so that labels are measured by Graphviz's own tables and
    not by a machine's fonts) and its arguments, the house style among
    them. Each drawing is named by the SHA-256 of the recipe and the source
    together, so a change to either draws anew. A diagram can therefore be
    drawn only on Debian 13 with that Graphviz: another version is refused.
  - *What fails the build:* a source Graphviz refuses or warns about; a
    drawing with a link, a picture, a script, a colour, a font or a class
    of its own, a dashed line or one wider than the recipe draws among
    them; one with no caption; a default set at the source's root that the
    recipe sets, which Graphviz would ignore; an instant named after no
    participant, or a sequence diagram's class in a graph that is none; a
    directive that names no source; and a source no page shows. The
    `docbuild` stage's browser check fails, besides, a label below 4.5:1
    on what it is set on, a line, arrow or outline below 3:1 on what is
    around it (WCAG 2.2, 1.4.11), and a node's label past its box, in any
    of the five themes or without scripts.
- **The same sources give the same manual**, to the byte and the mode,
  wherever they are.
- **A build empties only what is its own**: `--into` is read from the
  working directory, and a destination in or above the sources, or one of
  files no build made outside a cache directory, is refused.

**Enforcement:** the `docs` stage (stage 1) runs the pinned Vale on
`manual/src` and fails on every warning. The `docbuild` stage (stage 2)
draws the diagrams with `ci/manual-diagrams.sh`, then runs
`cargo xtask manual check` -- every diagram drawn
as its source is now and held to what a diagram of the manual may draw,
every command, argument and option with its page and manual page, every
page's front matter and shape, a directive mdBook left unresolved, two
builds from two copies of the sources compared to the byte and the mode,
every link and anchor of the built pages and their style sheets followed
and a request to a third party refused, the sidebar's structure, and
mdBook's five themes with the corrections against WCAG 2.2 AA, read from
the style sheets the build wrote -- then `ci/manual-layout.py`, which opens
that build in Chromium, headless and off the network, run by the CI
scripting as Graphviz is (§3) and a failure where it is missing, and holds
the width, the arrows and the colours to what the browser computes; then
Vale on the pages the build generates, the diagrams' words among them, and
the manual's examples (`atomos-cli`'s `tests/manual.rs`). Stage 3 follows
the pages (`tests/qemu.rs`). The mechanism stage asks `mandoc` and `groff` about every manual page.

## §8b The website

The atomos website is built from `site/` together with the manual, by the
manual build's `cargo xtask site build` (roadmap M14.47), which copies the
manual `cargo xtask manual build` built (`--manual`, by default
`target/manual/html`) rather than building it again. It is written in
English alone (the owner, 2026-12-20).

- **One output, ready to upload.** `ci/site.sh` renders the manual's
  diagrams, builds the manual and then the site into `target/site/` (`--into` names another directory). Its
  `public/` is uploaded whole into a web server's root, or a directory of
  it: the start page, the download page, the Impressum, the page of an
  address that has none, the manual beneath `manual/` (but mdBook's own
  page of an address that has none, which no server sends), the release
  beneath `releases/<version>/`, `sitemap.xml`, `robots.txt`,
  `manifest.webmanifest`, `favicon.ico`, `.well-known/security.txt`
  (RFC 9116: its contact the project's one address,
  `atomos_namespace::ADDRESS` (Q-420), its policy the repository's
  `SECURITY.md` (Q-611), expiring 364 days after the build's day), and a
  gzip and a Brotli copy beside every text file, each where it is the smaller (decision 0237). Every link is relative to its page, but the page of an
  address that has none, whose links are from the site's root on its
  server. Beside `public/` are `README-DEPLOY.txt` -- what to upload, which
  file of headers belongs to which server, which hosts fit, and what is
  still to be done before the site is published -- and the headers for
  nginx (`nginx.conf`); `public/.htaccess` (Apache) and `public/_headers`
  (Netlify, Cloudflare Pages) are in place. All three are written from one
  table in `src/site/serving.rs`: the Content Security
  Policy, HSTS, `Referrer-Policy`, `Permissions-Policy`, `nosniff`, the
  cross-origin policies, and `Cache-Control` -- a year and `immutable` for
  `assets/`, whose every file is named by its digest, and asked again at
  every visit for everything else, so that no page a browser shows names an
  asset an upload took away. Publishing is the owner's; the build uploads
  nothing.
- **What a build is given.** `--url` is the address the site is published
  at, `https://` and ending in `/`; without it the build is for a
  placeholder, `https://atomos.invalid/`. `--date` is the day the build is
  dated by, the revision's as `ci/revision.py` states it, which
  `ci/site.sh` and the `docbuild` stage pass; without it no `security.txt`
  is written. `--impressum` is a text file of the publisher's details, kept
  outside the repository, as section 5 of the German
  Digitale-Dienste-Gesetz asks; without it the page says it is not filled
  in. `--release` makes a build to publish, and refuses the placeholder,
  no day and no Impressum. `--draft` shows a figure not measured yet as its
  gap; without it such a figure fails the build. The same sources and
  settings give the same bytes.
- **Where each part is.** `site/site.yaml` holds what is not prose: the
  repository's addresses, the pages, the figures, the claims. `site/templates/` holds the
  pages, each a template of atomos's own Jinja engine (decision 0030) set
  into `layout.html`, rendered in an environment that escapes every value
  for HTML wherever it is printed -- never by a block a template has to
  remember to open. `site/assets/` holds the one style sheet, the one
  script and the fonts, each written under a name that carries its digest,
  the style sheet naming the fonts by theirs. `site/claims.lock`
  holds the decisions pinned. The generator is the manual build's
  `src/site/`, beside `src/manual/`. No framework and no tool beyond the
  manual build is used.
- **Every number is generated, never typed.** A number on a page is read
  from a measurement or counted in the repository, or it is not on the
  page. A count is made in the
  repository at every build: the crates, their lines of Rust and `#[test]`
  functions, the programs, the fuzz targets, the decisions, the
  measurements, the modules, the example projects, the crates that forbid
  `unsafe` and the manual's pages. A figure is read from a
  measurement at the place `site.yaml` names, a table's cell or the text
  between two strings, with the measurement's date. A measurement that no
  longer holds a figure fails the build and names it; a figure measured
  again in the same words is the new one at the next build. A figure not
  measured yet names only who measures it (`pending`): a template shows it
  as a marked gap, and only a draft is built with one.
- **Every terminal and every picture is made at the build.** A terminal on
  a page is a transcript of the manual's, cut by the build from the command
  `site.yaml` names to a line it names or its block's end, what the
  manual leaves open shown as left open, no step's time shown (one run's
  times on one machine are no claim; a time the site states is a measured
  figure), and drawn by `site/templates/terminal.html`; none is typed by
  hand. A picture is a screenshot in `site/pictures/`, an app's golden
  window picture (PNG), or a screen a QEMU test holds to its golden picture
  (`.ppm.gz`), with its alt text and caption; no mock-up, ever. Each is
  made at each width `site.yaml` offers it at, in linear light,
  written as PNG and as lossless WebP (decision 0070), the WebP offered
  first. The typefaces are subsets of Debian's packages, served from the
  site, their licences and the subsetting in `site/fonts/`.
- **Every claim names its rows and its decisions.** The site describes
  atomos as 1.0 is planned, and marks nothing as in progress (the owner,
  2026-12-20). Each element that says what atomos does carries
  `data-claim`, and `site.yaml` names the roadmap rows that build that claim
  and the decisions its words were written from. The build fails three
  things: a claim no page makes, a page's claim that is not listed, and a
  row or a decision that does not exist. It notes without failing a claim
  whose rows are not done, were dropped or changed, or whose decisions
  changed since `cargo xtask site pin` recorded them. When a decision
  changes, the claims the build names are read again and mended, and only
  then pinned. This mapping is a maintenance aid and never a gate: the
  owner decides when the site is published.
- **A release is offered as its sums describe it.** `--release
  <directory>` puts a release on the download page, which describes the
  release as it is and never as one to come: built without one, it says
  that no release is published yet, how one comes to be there, and the
  files every release holds, and offers the release key alone. The release
  step is to publish a release by building the site with the directory it
  signed (roadmap M14.47), so that nothing on the page is edited by hand.
  A release is held to its own
  `SHA256SUMS`, which lists exactly its five files -- the package, the bill
  of materials, the provenance, `INSTALL.txt` and `CHECKS.txt` -- of one
  version, the bill of materials', a semantic version that names one
  directory; it is copied beneath `releases/<version>/`. The
  release key's fingerprints are computed from `docs/release-key-*.pem` and
  held to the ones [docs/releases.md](docs/releases.md) publishes.
- **Nothing comes from another site.** No font, script, style sheet,
  image or analytics is loaded from elsewhere, nothing is fetched at the
  build, and no cookie is set. A
  Content Security Policy allows the site's own files alone
  (`default-src 'none'`, no inline script or style). It is given as a
  `<meta>` tag, and with `frame-ancestors` as the header the generated
  `.htaccess` sends. A page of the site's own with an inline script, a
  `style` attribute or element, an event handler or a `javascript:`
  address fails the build; a block of data, such as the JSON-LD, is no
  script. The manual's pages get a policy of their own, which allows
  mdBook's inline scripts, style sheets, `style` attributes and handlers by
  their SHA-256 alone, computed from the pages built.
- **Accessible, light and found.** Every text colour of the style sheet
  meets WCAG 2.2 AA against each ground it is set on, on screen and on
  paper, and text is set in those colours alone; an
  element HTML's content model does not allow where it is fails the build.
  Every interaction works by keyboard, and with reduced motion asked for
  nothing moves, a page's change included. What moves by itself stops once
  it is out of view or the page is hidden, plays from its beginning when it
  comes back, and moves nothing else on the page as it plays; without the
  script every claim, terminal and visual stands whole. The start page, with everything
  it loads, stays under 250 kB, and the pictures it loads only as a reader
  scrolls to them under 600 kB besides, or the build fails. Each page has
  its title, its description and, where it is indexed, its canonical
  address, one `<h1>` that opens headings going down a level at a time, an
  `alt` on every image, and links whose words say where they lead; Open
  Graph and X cards with a card the build draws, and JSON-LD. The fonts the
  first view draws with are preloaded, each `font-display: swap`.
  `sitemap.xml` lists the manual's pages too, and `robots.txt` names it.

**Enforcement:** the build refuses a page that breaks the policy, the
content model, the contrast, the budget, its headings, title, description,
canonical address, images' text or links' words, as it refuses a figure no
longer measured or not measured yet. It then checks its own output whole:
every link and anchor followed as the manual's are, a request to a third
party refused, and every file of `assets/` loaded by something. The
`docbuild` stage (stage 2) builds the site with the manual
`cargo xtask manual check` built, dated, and with no `--draft`. The manual
build's own tests hold each rule above, and that two builds of the same
sources are one.

## §9 Commits and Git

**Conventional Commits, machine-checked.** The reason is not taste: with agents
as authors, a checkable format is the only way to keep the history legible.

- **One commit, one thought.** No omnibus commits. If the subject needs an
  "and", it is two commits.
- The message says **why**, not only what — the what is in the diff.
- **Never a `Co-Authored-By` naming a model or an assistant. Never a reference
  to AI authorship in a commit, a pull request, or the source. Without
  exception.**
- **A message's trailers are a closed vocabulary.** Its closing block, as
  Git reads it (`git interpret-trailers --parse --no-divider`), holds only
  the trailers a rule of this book reads, each spelled as here:
  `Languages-Dropped` (below). Anything else is said in the body. A commit
  credits nobody: its author is Git's author field, so no trailer of the
  vocabulary credits anyone. A credit's line naming a model
  (`Co-Authored-By: <a model>`) is a reference to AI authorship wherever it
  stands; a person's credit quoted in the body, a patch's `Reported-by:`,
  is prose. A trailer joins the vocabulary with the rule that reads it.
- **Every commit leaves stage 1 green** (§10). Stage 1 compiles nothing of
  the product -- only the CI's own driver, which the commit-msg hook builds
  from the tree it commits and which builds while a product crate does not
  (decisions 0059 and 0200) -- so a commit on a feature branch may hold
  unfinished code; what may not be
  red is its form -- message, format, rules, dependencies, secrets, the
  documentation's structure. Stage 2 is what §7 means by no merge without a
  green pipeline: `develop` receives only what passed it. A cause is found
  by bisecting a red stage-3 run, to the block and then to the commit, as
  far as that commit builds ([decision
  0059](docs/decisions/0059-the-test-strategy.md)).
- **Three kinds of branch, one line of history** (the owner's decisions of
  2026-12-05 and 2026-12-08, F11). `main` is what is released: it only ever
  moves forward, to a commit of `develop` whose stage 3 passed.
  `develop` is where finished work meets: it moves forward to a finished
  feature once stage 2 passed on it. Stage 3 names, as
  skips, what it asks for and is not built yet (§10); `main` moves on such a
  run, which ends with exit 2, when every other stage passed and the only
  skips are the named ones of `outstanding` -- a list that only shrinks, any
  further skipped check needing the owner's consent, and every release
  naming its gaps in its release notes (Q-322, answered b by the owner on
  2026-12-09). The work itself is done on `feat/<block>`, cut from
  `develop`, several blocks at once, each in a worktree of its own and in
  files the others do not touch. Until 1.0 the build-up phase favours
  throughput (the owner, voice, 2026-12-12): blocks of one to three days run
  in parallel, and quality never drops -- every check still runs, at
  the moment it is efficient, and after 1.0 every change is gated in full.
  Since 2026-12-20 that is about fourteen lanes kept up at all times (the
  owner, voice, 2026-12-20 ~06:50: fourteen lanes, kept up at all times), as
  the roadmap's lanes allow. A finished block is
  rebased onto `develop`, never merged into it, so the history still reads as
  a single argument and every subject in it is one the Conventional-Commits
  check has read. No check is weakened for the number of blocks. Nothing is
  pushed by hand, and nobody pushes: since 2026-12-18 (the owner's decision)
  the repository -- `main`, `develop`, every branch but the agents'
  `worktree-agent-*` ones, and the tags -- is force-mirrored to a public
  repository every ten minutes, a branch removed here removed there too, so a commit that
  reaches `develop` is public within ten minutes and lands only on a stage 2
  that really exited 0.
  *(Amended 2026-12-20, reconciliation R-42. Until then the paragraph
  read, from "Stage 3 names": "whether `main` may move on such a run,
  which ends with exit 2, is the owner's to decide and open (Q-322) --
  until then it does not. The work itself is done on `feat/<block>`, cut
  from `develop`, at most two blocks at once, each in a worktree of its
  own. [...] Where two blocks at once slow the tests, the work drops to
  one; no check is weakened for it. Nothing is pushed: there is no
  remote." Its reasons were the open question, a build machine that two
  blocks at once already slowed, and a repository with no remote; Q-322's
  answer of 2026-12-09, the rhythm of 2026-12-12 with the build VMs, the
  lane count of 2026-12-20 and the public mirror of 2026-12-18 superseded
  each.)*
- **A batch is folded three ways** ([decision
  0252](docs/decisions/0252-folding-a-batch-three-way.md)). QA picks each
  block's commit onto the batch's stack; a conflicted index, lock or file
  of counts is merged with `cargo xtask fold rows|locks|numbers`, which
  read the base, ours and theirs whole from Git's index, never the
  conflict's hunks, and refuse a path whose two sides are not both there;
  and after every pick, whether Git stopped or not, `cargo xtask fold
  check` holds the stack: no line the block deleted kept, no line both
  added standing twice, the rules, both locks current, the whole
  workspace compiled. **No commit holds a conflict's marker** (C-COMMIT-1): a line that
  begins `<<<<<<<`, `|||||||` or `>>>>>>>`, or the old row merge's
  `<<<CONFLICT`, is a conflict nobody resolved.
- The repository starts empty. Nothing is imported from v1. v1 remains readable
  as a reference and is cited where a solution is carried over, but no file,
  no history, and no commit crosses over.
- **v1 is not a compatibility target in any respect** — not the image format,
  not the configuration schema, not the CLI, not the on-disk layout. No v1
  artefact has to be readable, importable or convertible. If a design choice is
  defensible only by resemblance to v1, it is not defensible.

**Nothing is worked on that is on its way out** (the owner, 2026-12-24,
D-20261224-0210: no time on what is on its way out, quality never
lowered). A red of what a decision has already taken away costs a gate
and a lane and buys nothing; leaving it out unseen would hide the next
red with it. So:

1. **Obsolete is a fact on paper**, never a judgement: a recorded decision
   of the owner takes away what a test guards -- a code path, a package's
   handling, an old format -- and a roadmap row removes it. Both are named.
2. **The commit that makes a thing obsolete removes it** with its tests,
   in one step. What is obsolete already is removed by whoever meets its
   red, where that is smaller than repairing it.
3. **Only for the gap until then, `ci/obsolete.tsv`**, a row a test, a
   test program or a claim: its kind, its exact name (never a pattern),
   the owner's decision -- a settled question, or a registered decision
   by its own entry in the base's register, never by a mention -- and,
   as every debt of a list (§10), its last day, the roadmap row that
   removes it and the owner's own grant of the row (`granted: Q-<n>`;
   whether he grants such rows by this rule in advance is his open
   question Q-657). The last day is at most 14 days after the author's day of the
   first commit that wrote the row, read from Git; no lane moves it. The
   contract stage's job `contract/obsolete` refuses a row past its day or
   beyond its 14 days (a commit's day ahead of the run's counting as
   today), a name that is no test of the tree, one the base has not, one
   libtest's `--skip` would match in another test too, or in a program
   whose tests no `#[test]` names, an `#[ignore]`d test, a decision or a
   roadmap row the base does not hold or shows built, and a test its
   class forbids (point 4). The driver judges the same as a run starts
   and leaves out the tests of every row it admits whose day has not
   passed: every test program of the script's stages is handed `--skip`
   and the test's full name, and the run says each test it left out by
   its number, its name and its row in its summary and in
   `events.jsonl`. Every stage still exits by its own verdict. The
   coverage stage runs the left-out tests of each row in a pass of their
   own, whose verdict it tolerates, joins what that pass reached and names
   those lines by their row: no gap while the row lives (until the tests
   are run in Rust, roadmap M0.87). A step that must run a test fails
   where a row leaves out every test it runs.
4. **Never on that list**, by the class the one registry records, not by
   words (decisions 0259 §6 and 0279): a test of a requirement of
   security or of safety, and of every critical requirement -- where
   traffic, data loss, updates, rollback, backup and the installer stand;
   a test of no known class, whose `Verifies:` line names no requirement
   of `docs/specification/`; a claim, which carries no class of its own
   yet; and the new path's own tests, which the base has not. A flaky
   test is a defect, never obsolete: Q-643's quarantine is its place.
5. **Nobody starts work that only serves the old path** -- a repair, a
   feature, a test or a study of what a decision removes. A brief that
   asks for it is answered with the decision's id, and the part that
   stays is done.

**A commit that takes languages out of an app's `po/LINGUAS` names them**,
in a trailer of its message's closing trailer block, one per app, and says
why in its body:

    Languages-Dropped: atomos-calculator ab af am

A trailer, not prose: a language's code is often an English word ("it",
"is", "as"). It names exactly what the commit drops, nothing more; an app
removed whole, its crate with it, drops nothing. Blessing the translations
after a new message empties `LINGUAS` of every language that does not
translate it, unless `po/untranslated.tsv` lists it (the desktop's
rulebook, R9.5); three apps once stopped shipping any language that way,
their commit silent about it.

**Enforcement:** the `lint` stage's rule C-COMMIT-1 (`atomos-conformance`)
fails a conflict's marker in any file of the index. The `commit` stage
validates the Conventional Commits format; holds each trailer of the
closing block to the vocabulary (class P: an attribution trailer fails
because the list holds none, whatever it names); fails a mention of AI
authorship anywhere in the message, a credit's line naming a model among
it, the one part no list can hold; fails a commit that drops languages
its message does not name; and fails a change of the pinned release that
is not a commit of its own (§2) (the driver's `commit/messages` job over
`atomos_conformance::commits`, the shell's breakers its tests). A
trailer that names no crate fails, and so does a change git cannot read:
the check never passes what it did not see. In every tier the stage judges
the block's own commits, those since the base `affected` compares with
(§10). On a branch, those are the commits since it parted from `develop`:
a branch's run never judges a commit `develop` already has, which was
judged when it landed. A clean checkout of `develop` judges its last
commit, the one the run gates.
A block not yet committed, its change staged, has no message: the stage
judges the staged change against `HEAD` with an empty message, so a staged
drop fails, and the failure names the exact trailer its commit is to
carry. A `LINGUAS` changed in the tree and not staged fails there too: the
index is what is judged and what will be committed.
`ci/run-all.sh commit <file>` judges a draft message against the staged
change, and `ci/run-all.sh commit <range>` every commit of a range.
The hook judges the staged change against `HEAD`, and, since it cannot
tell an amend from a new commit, lets a message pass that is exact against
`HEAD`'s parent instead; the stage then judges the commit against its real
parent. `.githooks/commit-msg` runs it before the commit exists; enable
the hooks once with `git config core.hooksPath .githooks`.

## §10 CI and quality tooling

**CI from commit 1.** Not from the point where it starts to pay off — from the
first commit, running against an empty tree.

The pipeline runs at least:

| Tool | Requirement |
| --- | --- |
| `cargo fmt` | Any deviation is an error |
| The order rules | Derive order and import groups (§5d rules 24, 25), which stable rustfmt does not hold; any deviation is an error, `cargo xtask ci --fix` mends it |
| `cargo clippy` | `clippy::pedantic` as errors, no blanket exemptions |
| `cargo test` | L1 and L2: the `mechanism` stage |
| QEMU harness | L3 and L4: the `effect` stage |
| `cargo-deny` | Licences, duplicates, advisories |
| `cargo-audit` | Known vulnerabilities |
| `cargo-machete` | Unused dependencies |
| Coverage | Every line, but for the two lists (§7) |
| Dependency direction | The rules from §5 |
| Documentation check | §8, including dead links |
| The manual | §8a: Vale in stage 1; `cargo xtask manual check`, Vale on the generated pages and the manual's examples in stage 2; its pages followed in stage 3 |
| The website | §8b: `cargo xtask site build`, which checks its own output, in stage 2 |
| Commit format | §9 |
| Fuzzing | `afl.rs` on the server around the clock, `proptest` in stage 2, corpus committed |

A suppressed warning says why in the attribute itself:
**`#[expect(lint, reason = "...")]`, and an `allow` or an `expect` without its
reason is an error** (§5d rule 23). The reason says why this specific case is
sound, not that the lint is annoying. §3's seven `allow(unsafe_code)` keep their
justification as a comment on the same line.

### One driver

The pipeline is one program of the workspace's own, `cargo xtask ci`
([decision 0200](docs/decisions/0200-the-ci-in-rust.md), in place of
Q-005's one shell script): `atomos-ci`'s driver, behind the thin
`atomos-xtask`, compiled in the `tooling` profile and linking nothing of the
product, so that it starts in a fraction of a second warm and compiles in
seconds after any change of the product. It plans a run as jobs, starts
them side by side as the machine has room, and says one outcome:

| | |
| --- | --- |
| `cargo xtask ci` | stage 1, the commit tier; compiles nothing of the product, only the CI's own driver |
| `cargo xtask ci --tier feature` | stage 2, a finished block: stage 1 over it, then the build, the tests of what it changed and of what depends on that, coverage |
| `cargo xtask ci --tier release` | stage 3: everything over the whole code, the images booted on the build VM, the Debian package, and the release built on the release VM (`atomos-build4`) and signed on the test laptop |
| `cargo xtask ci --strict` | as above, but a skipped stage is a failure |
| `cargo xtask ci lint docs` | those stages alone |
| `cargo xtask ci --list` | the stages, in execution order, and the tiers that run each |
| `cargo xtask ci --plan [...]` | the jobs a run would start, in order, each with what it needs of the machine and why it runs, and the stages it leaves out and why -- nothing started |
| `cargo xtask judge <history> <tier> <tree>` | the judge of times below, on a run's results, the tree the run gated named; `--replay <history> <tier>` over a history |
| `cargo xtask coverage <exports> <host\|machines>` | a coverage run's lcov exports judged against the coverage's lists, the change's lines or the whole tree (§7, decision 0358); the coverage stage starts it |
| `cargo xtask adopted lock .` | the crates.io releases adopted code is judged by, derived from the members' manifests (§5d rule 47, decision 0125), as a lock; `unjudged` and `advisories` are the `deps` stage's questions of them, and `compare` holds the files kept to an upstream release's |
| `cargo xtask conservation <run> <lcov> <tools>` | a coverage run's processes that ended inside a call, each profile evaluated alone and set apart (§7); the coverage stage starts it |
| `cargo xtask shares <shares> <run>` | the measured machines' records read off their shares into a coverage run, each whole, an empty one too (§7); the coverage stage's machines start it |
| `cargo xtask setup [--check]` | what this machine lacks of `ci/tools.tsv`, installed (§2) |
| `cargo xtask fold rows\|locks\|numbers <path>...` | a path a pick left in conflict, merged three ways from the versions the index holds (§9, decision 0252) |
| `cargo xtask fold check --onto <stack> <commit>` | the index after a block's commit was picked onto the stack, checked (§9) |
| `cargo xtask bless [--ignored] <package> <test> [<filter>...]` | a test's golden files written again -- `--ignored`, an oracle's -- and every file it wrote listed with its object; `bless --verify <list>` holds them where they arrived |

`ci/run-all.sh` is a shim that hands its arguments to `cargo xtask ci`
until the hook and the gates call it themselves (decision 0200's slice
CI-8). The stages not yet written in Rust run as jobs of the driver, each
`ci/legacy.sh <stage>`, which refuses to run but under the driver. Stage
1's are the driver's own since CI-3 (M0.82): the commit messages, rustfmt,
the secrets scan, the manual's style and the rules of the lint, unsafe and
docs stages, `atomos-conformance`'s, read from the index. The contract
stage's cryptography audit (§4) is the driver's job `contract/cryptography`
beside the script's checks since CI-5c (M0.86).

**New checks are written only in Rust** (decision 0200, from slice CI-2
on): a rule of `atomos-conformance` over the tree the index holds, or a job
of `atomos-ci`, with its breakers -- never a function of `ci/legacy.sh` or a
script of `ci/`. A check of the script is changed there only to mend it,
until its slice ports it.

**One reading of the tree, and stage 1 reads what changed** (roadmap
M0.213, step 4). A run of the rules lexes each Rust file once and builds
its syntax tree from those tokens once, however many rules read it, the
reading kept by the file's path and handed only to a rule that hands in
the same bytes. Every rule declares what its findings in a file rest on
(`atomos_conformance::Reach`): the file alone and the lists it judges
every file by -- its context -- or the tree as a whole. In the commit
tier a rule of a file's reach reads only the files of its kinds the change
touched against its base -- the base `ATOMOS_AFFECTED_BASE` names, or the
one Git's history says, worked out once for the run -- with its context
whole, and every file where the change touched its context; what an
untouched file, or a row of its list that names one, holds is left as the
base has it. Where the base is develop's, it passed under its own rules;
a named base, or a rule the change tightens, has not been held to the
rule there, which is why stage 2 judges every file. A rule of the
tree's reach reads every file in every tier, and stages 2 and 3 read every
file for every rule. So the rules of a file's reach cost a commit's stage 1
what it changed, and a rule a change adds or changes is held to the whole
tree by its stage 2, before any handover. A rule that judges file by file
is tested over its cases and over generated Rust to find the same read
whole as a file at a time, and a file taken out as the whole finds it
(`atomos-conformance`'s registry test). The summary of every run says its
own time -- the clock's over its jobs, and their processor time together
-- which a time measured around it, a build VM's gate counting its sync,
is not.

**How a run goes.** The driver reads the stages a run asks, in order, and
expands each into jobs; a job names what it needs of the machine -- cores,
memory, whether it runs test programs -- and why it runs. The machine is
measured, never assumed: its cores as the scheduler gives them to the
process, `CARGO_BUILD_JOBS` or `ATOMOS_CI_CORES` lower where set, and its
memory as `/proc/meminfo` says it, under the cgroup's `memory.max` where one
is lower, four gigabytes kept for the rest of the machine (half of a small
one). The driver owns one GNU make jobserver of a token a core, and every
cargo it starts inherits it, so that concurrent builds share the cores
rather than each taking all of them; a running job holds one token, and
its cargo draws the rest from the pool. A job starts, in the plan's order,
where its cores and memory fit beside the running ones and no other job
runs test programs where it does; one always runs, so a job larger than the
machine runs alone. What each says is shown in the plan's order, a job's
lines once those before it have ended, and kept: every run writes
`target/ci/<run>/` -- the plan, each job's log, `events.jsonl`, each
job's start and end and outcome, and, where a window test's picture
differed from its reference, `atomos-pictures/` with both and their
difference (§5d rule 32); a job is given the directory as
`ATOMOS_CI_RUN`. The record of each test a test job ran is 02-testrecord's
one record of a test run (archreview-r48 R48-6). A failure ends the jobs
still running -- none with `--keep-going`, which runs every job to its end
and fails all the same, and which a run of the feature tier, stage 2, does
whether asked or not (R48-5) -- and names the one to run again alone.
Before the first job the driver checks
every row of `ci/tools.tsv` the planned stages need -- a package, a cargo
tool and its version, a program and its version, a device, a setting of
the kernel -- and stops at once on any missing, naming each and `cargo
xtask setup`.

**A gate's verdict depends on no switch of its caller's.** A job is handed
of the caller's variables of the project's own (`ATOMOS_*`) only the inputs
`atomos_ci::inputs` lists, each with why a caller sets it and what it
changes, and the plan says each the caller set but the driver's own -- an
input by its value and its effect, any other as handed to no job
([docs/ci.md](docs/ci.md#the-callers-variables)).
A writer's mode is no input: `ATOMOS_BLESS` would make a test write its
golden and pass (§5d rule 32), `ATOMOS_COVERAGE_GAPS=write` the coverage
stage write the list it judges by. Writing either is a person's command of
its own -- `cargo xtask bless`, `cargo xtask ci coverage --write-gaps` --
never a gate's.

The stages, cheap and fast first, so a typo fails in seconds rather
than after a QEMU boot, and the tiers that run each:

| Stage | What it does | Tiers |
| --- | --- | --- |
| `commit` | every commit message of the scope (§9) | commit, feature, release |
| `format` | rustfmt | commit, feature, release |
| `lint` | the order rules -- derive order (C-FORM-3), import groups (C-FORM-4) --, clippy.toml's and deny.toml's refusals what the owner table generates, its every grant used and every lift naming what its file is granted alone, every path dependency a crate of the workspace (C-OWNERS-1, §7a rule 17, which holds §3's and §15's places to start a program and §15.9's three programs), each data format's one owner and its libraries, and every format read fuzzed through its owner (C-FORMATS-1, C-FORMATS-2), a format of ours naming itself -- no first line or magic ending in a digit, no member of a serde type or a `json!` document given a version the program fixes, no member naming a version compared or matched with one or with the program's own -- but a format's that is not ours, the items of its row's `versions:` in `ci/formats.tsv` with its `standard:` (C-FORMATS-3, §13a), one file starting a transient unit and one naming its method (C-PROCESS-3, §3 transient units), no starter's system-call number and no starter declared again (C-PROCESS-2, §3 starters), every YAML file beneath a place of the YAML differential (C-YAML-1, §5d.32), no secret printed (C-SECRET-1, §5d.48), the desktop's one motion (C-MOTION-1, §5d.49), the compositor's one delegation (C-DISPATCH-1, §5d.53), the specification of requirements -- every page one table in §7a rule 1's form, every source of the inventory mapped to its requirements, every crate and every module of a crate with critical code levelled by path (C-SPEC-1 to C-SPEC-3, §7a.1, §7a.2, §7a.10) --, the screen lock no key switches off (the desktop's rulebook, R22.61), no conflict's marker (C-COMMIT-1, §9), the width table the Unicode Character Database's files make (C-UNICODE-1, §6b), every type the configuration's reader reads from text reached from a file a person writes, each field read by its type and destructured by its type's description, bound by its name and given to a `Field::of`, `_` only where serde skips it (C-SCHEMA-1, §11c), each located reader of a text format refusing at its place (C-REFUSALS-1, §6, `ci/text-readers.tsv`), the records level with one another, an index's id naming one row among them (C-RECORDS-1, §8 records), the program behaviour catalogue held to the lock and to its controls (C-BEHAVIOUR-1, §13), the source form of decision 0286 -- a member manifest's keys (C-FORM-1), a crate root's attributes (C-FORM-2), every `Result` in a signature naming its error (C-ERROR-1) -- and every slowdown the bench accepts a line of `ci/bench-accepted.tsv` as its head says (C-BENCH-1, §10); every program an image carries carried with every program whose interface its code asks, or waiting for it by name (C-SHIPPING-1, §5 shipping); since CI-5c (M0.86) the rules of the `contract` stage that read only the tree: English throughout (C-LANGUAGE-1, §1), the processor level (C-PROCESSOR-1, §5), the data's places (C-DATA-1, §5d rules 7 and 32), the licence notices (C-LICENCE-2, §11), the apps' conformance call and the manual's directory (the desktop's rulebook's R15.3, §23), the languages an app ships (R9.5), every search entry joined through the kit's `search::Search`, so that Enter acts on what is typed (R23.4), every key of the desktop's schemas held to its row of `docs/desktop/settings.tsv` within GNOME's bound (R1.8), and the module contract's test (C-MODULES-1, Q-230); no product code lifting Clippy's `unwrap_used` or `expect_used` (C-PANIC-1, §6); an error's form: no binding `e` or `err` and its name (C-ERROR-2 and C-ERROR-3, §5d rule 16), its derive (C-ERROR-4, §5d rule 22), a library's error typed (C-ERROR-5, §5d rule 22), its cause said once (C-ERROR-6, §6), said whole where reported (C-ERROR-7, §5d rule 39) and no error a secret passes through holding a cause that could echo it (C-ERROR-8, §6); how a test is written: its name a sentence (C-TESTCODE-1, §5d rule 21), its one module (C-TESTCODE-2, §5d rules 20 and 29), a helper written once (C-TESTCODE-3, §5d rule 30), an ignored test an oracle a group runs or a measurement (C-TESTCODE-4, §5d rule 33), every package of the oracles' list pinned in its lock (C-ORACLES-1, §7) and an oracle test that asks the pinned environment run by `pinned` groups alone, each such group running one (C-ORACLES-2, §7), every absolute budget a row of `ci/absolute-budgets.tsv` and every row a budget's test, and every other test that reads processor time a row of `ci/processor-time-tests.tsv` by its kind (C-BUDGET-1, §5d rule 45); the names of §5d rules 14 to 19 (C-NAMES-1 to C-NAMES-4), a suppression's reason (C-LINTS-1, §5d rule 23), no `#[non_exhaustive]`, `#[macro_use]` or silent `unreachable!` (C-FORM-5, §5d rule 26), every source file's `//!` and every item's doc beyond its module (C-RUSTDOC-1 and C-RUSTDOC-2, §5d rules 5 and 13), an example a library's root documentation runs, or its debt on `ci/root-examples.tsv` (C-EXAMPLES-1, §5d rule 5's example), every fuzz target's record of its format's checksums, recomputed or a debt on `ci/fuzz-checksums.tsv` (C-CHECKSUMS-1, §7 checksummed formats), one public path an item (C-SURFACE-1, §5d rule 11), no file over 3,000 lines but those listed (C-LENGTH-1, §5d rule 10) and no path of the test build's directory in a source but those listed (C-BINARIES-1, §10), every file that defines macros on its row of `ci/macros.tsv` and no crate of procedural macros (C-MACROS-1, §5d rule 46) and generated code in the protocols' crate alone (C-GENERATED-2, M22.74), every claim the protection matrix names a cell's one the claims' derivation makes, so that a cell without its claim fails here (C-PROTECTION-1, M5.69), a helper two places need written once (C-HELPERS-1 to C-HELPERS-5, §5d rules 8, 27, 28 and 32, §7), a name made by the one framed digest (C-DIGEST-1, §13) and the hardening of the units atomos writes (C-HARDENING-1 to C-HARDENING-3, §12); and the tests' inventory: every module's golden cases (C-MODULES-2, Q-230), every module named by a test (C-INVENTORY-1, §7), the core paths (C-INVENTORY-2, §7), and the test kinds' table (C-INVENTORY-3, §7); and a test's pause and a program's poll kept as a debt each with its row of `ci/pauses.tsv` or `ci/polls.tsv` (C-TEST-44, C-CODE-44), and no deadline on the clock in a window test (C-WAITS-1, §5d rule 44 deadlines), no read of the journal that selects a program that ends by its unit (C-JOURNAL-1, §12d), and a window test named for what is said waiting for its journal entry or listed in `ci/said-tests.tsv` (C-TESTCODE-7, §5d rule 27 said); no port a test writes bound on the network its binary shares (C-PORTS-1, §5d rule 37 written ports); every atomic ordering weaker than `SeqCst` with its reason (C-ORDERING-1, §7a rule 13 orderings); a golden compared and written by `atomos_testkit::golden` alone (C-GOLDEN-1, §5d rule 32 blessing); a float drawn in a property test by `atomos_testkit::floats::within`, never by proptest's range of floats (C-TESTCODE-6, §5d rule 34); every rounded result's accuracy stated and an unbounded one listed (C-ACCURACY-1, §7 accuracy statement); every property test's failing cases kept beside it (C-TESTCODE-5, §5d rule 51); and every OpenAPI document of the workspace keeping each rule of the API Standard its lint checks (C-API-2, Q-355): `atomos-conformance`'s rules read from the files the index holds, Rust by its syntax tree or its tokens; nothing compiled | commit, feature, release |
| `unsafe` | `unsafe` only where §3 allows it, each use under its `SAFETY` comment (C-UNSAFE-1), only the gtk-rs macros `ci/gtk-macros.tsv` allows (the desktop's rulebook R6.5), and every precondition of an exception crate held by a running test (C-UNSAFE-2), read from the tokens of every Rust file the index holds | commit, feature, release |
| `deps` | the dependency rules of `atomos-conformance` over the index (C-DEPS-1, §4; C-CRATES-1 and C-WORKSPACE-1, §5; C-DEPS-2 and C-MANIFEST-1, §5d; every crate's origin declared, C-ORIGIN-1, §5d rule 47; and §4's three fences around the cryptography crate, C-CRYPTO-1, C-CRYPTO-2 and C-CRYPTO-3), and since CI-5c (M0.86) the crates' direction by `ci/dependency-direction.tsv` (C-CRATES-2, §5); the graph both workspaces resolve, from their locks as the index holds them -- Cargo and every tool handed the index's files out of the repository, never the working tree -- the licence rule with each program's licence computed, every package published or adopted, every C library Debian's; `cargo deny` over both and over each program a release ships; `cargo audit` against the local advisory snapshot, never fetched; `cargo machete`; the advisories against adopted code (`cargo xtask adopted`); the features cargo resolves held to the file the cache epochs read (§13) | commit, feature, release |
| `secrets` | private keys, token forms, high-entropy values given to a secret's name, unsealed vault files (`atomos-secret-patterns`' scan, the driver reading with Git); the changed files in a block, staged and as the working tree holds them, every file in a release, and in each every version a commit since the base wrote; `ci/secrets-allowed.tsv` the named exceptions, each one finding by its digest, never a whole file | commit, feature, release |
| `docs` | the documentation's structure: links, references and heading jumps (C-DOCS-6), the links of the code's documentation comments (C-DOCS-8), every module's page (C-DOCS-3) and its cut to atomos (C-DOCS-7, §12e), the warnings catalogue (C-WARNINGS-1), its runtime entries raised once with unique identifiers (C-WARNINGS-2) and each whole (C-WARNINGS-3), the API and database standards' tables (C-API-1, C-DATABASE-1), the register of technology choices (C-TECHNOLOGY-1, §13), `atomos-conformance`'s rules read from the files the index holds; and the manual's style by Vale over the working tree (§8a) | commit, feature, release |
| `contract` | the contracts between configuration, modules, plan and documentation; every test target in the stages of its suite (below, "Every test target is run") | feature, release |
| `clippy` | clippy, all features, every warning an error; one more pass over the product's code alone, without its tests and the two test kits, that denies `unwrap_used` and `expect_used` (§6); and the driver's job `clippy/refusals`, a pass over the product's code of each crate the owner table refuses a path of its own, with the configuration the table generates for it (§7a rule 17) | feature, release |
| `docbuild` | rustdoc without a warning, every documented YAML example, every shown command output; and every crate's doc tests, `cargo test --locked --doc --workspace`, a job the driver starts itself -- rustdoc runs them, outside the runner of test programs (decision 0144), and its `compile_fail` blocks are the proof that a type is not `Send` | feature, release |
| `replay` | every fuzz target built and run once over every input its committed corpus holds: a crash, an input past 20 s of the processor or 120 s of the clock, a target without a corpus and a corpus of no target fail it (§7); the driver's own job, an ordinary test and no fuzzing | feature, release |
| `affected` | the tests of the crates a block changed and of those depending on them, their targets over the network among them | feature |
| `mechanism` | every L1--L2 test, every target over the network among them; and the lists of compromised passwords built again from the sources `crates/atomos-password-policy/data/sources.tsv` pins, a job of the driver's own (`password-lists`): each source taken from the person's cache where its SHA-256 is the one pinned and fetched again otherwise, then the crate's ignored test `the_shipped_lists_are_built_from_their_sources` run over them, which holds every shipped list to what its sources make, byte for byte -- a source that cannot be fetched or has another SHA-256 fails it, never a skip (decision 0270) | release |
| `coverage` | §7's coverage; in the release tier with the machines of the tests `ci/coverage-machines.tsv` names, measured inside them | feature, release |
| `flakes` | the L1--L2 test programs of the crates a change touches itself (stage 2: seven rounds, one a row, within 20 minutes), or of every crate (stage 3: 42 rounds within five hours), every program beside others, each round under another row of thread count, zone, umask, network and a starved processor (`atomos_ci::flakes`); a test that fails in any round fails the stage, named with its rounds, their conditions and the processors' pressure ([measurement 0154](docs/measurements/0154-the-flake-hunt.md)) | feature, release |
| `effect` | the acceptance tests, L3--L4, machines booted: the test targets gated on `qemu` | release |
| `package` | the release's Debian package: made of the effect stage's programs, made again from a second checkout compiled anew and compared byte for byte, its fields and files read, installed with `apt` on a new Debian 13, used and purged, lintian (decision 0069). Until 1.0 Debian 13 is the one system atomos supports and tests; the stage that booted the other distributions waits for 1.0 (roadmap M15.8) | release |
| `readme` | the README's way to atomos followed on a new Debian 13 booted from Debian's cloud image: the source cloned, the host set up, the programs built, the package made and installed with `apt`, every command as the README writes it, and the atomos installed so held to the commit and an example (§8); and on a second new Debian 13, a gate host's slots (§2) made twice by `ci/host-setup.sh --slots 2` and held to its promises (`ci/slots-install.sh`) | release |
| `bench` | the performance of atomos: its builds cold, warm, after an archive move and a kernel update, and `atomos test`, whole and by phase, and of its images -- the processor time a machine spends coming up until its test daemon starts, as the daemon says it, the clock then, the processor time and clock once every claim is answered and its units' memory said, and each image's bytes said (roadmap M0.44) -- the version before (`main`, the last release, alone) and the candidate run in turn on the build VM against the bench's own still copy of the archive, each run naming the load it shared the machine with; a scenario whose processor time is slower beyond its least change at 99 %, measured again and slower again, fails it unless `ci/bench-accepted.tsv` accepts it for this release; a scenario not compared is a skip that holds `main`, and one that waits for a row of the roadmap is said as not measured until it (`cargo xtask bench`, [docs/ci.md](docs/ci.md#the-performance-gate-bench), roadmap M15.49) | release |
| `outstanding` | what stage 3 asks for and is not built yet, each named as a skip | release |
| `measurements` | the measurements that ask services outside the host (§5d rule 33): the ignored tests of atomos-cli's acceptance target built with `real-world`, those of its module `real_world`, as the CI's driver chooses them (`cargo xtask gating --ignored --module real_world`) -- the target's other measurements, a person's waits, are taken by hand on a quiet machine reserved for them (§5d rule 45, [measurement 0208](docs/measurements/0208-the-desktop-s-time-to-serve.md)) -- each run with `--ignored` and recorded -- what it printed in the run's log, its time and verdict in the history -- and never failing the stage: a measurement's verdict is no gate's (§7), but for the one §5d rule 33 names, which the `mechanism` stage runs as a gate. What is the tree's or the host's fails it: the programs or the target not built, a listing that cannot be read or whose module `real_world` lists none, a run that said nothing of how it came out or whose program passed it over. The programs a release ships are built with the effect stage's command, which after it compiles nothing, so that the release step still finds the bytes the effect stage tested; run alone, the stage needs GTK as the effect stage does ([measurement 0176](docs/measurements/0176-dot-to-the-real-quad9.md)) | release |
| `budgets` | every absolute performance budget of `ci/absolute-budgets.tsv` judged on a machine reserved for it (§5d rule 45, roadmap M0.469): the tier's last stage, its one job alone -- started once every job before it has ended, none beside it -- begun once the machine's processors are a hundredth busy at the most over ten seconds, and red, naming the ten busiest processes, where that does not come within ten minutes; the test programs built as the flakes stage built them, and each test run by itself with `ATOMOS_RESERVED_MACHINE=1`, the machine quiet again before each, under which too few runs alone on their core fail its budget; a test not run fails it, and the whole ends within twenty minutes | release |
| `fuzz`, `mutation` | in no tier: the server runs them around the clock, by name -- the fuzz targets' campaigns, and the mutants | -- |

### Every test target is run

A test nobody runs proves nothing, and the requirement it is traced to
counts as verified wrongly: on 2026-12-23 three targets of `atomos-modules`
gated on `network` were named by no stage, two of them red unseen, and five
oracles of files the feature gates were run by no group, whose crate's
general group is built without it (roadmap M0.256). So **no stage names a
test target of its own.** Every target is in the suite its gates give it --
its `required-features`, and the `#![cfg(feature = "...")]` at the head of
its file, the two places §5d rule 33 lets a test target be gated -- read
from `cargo metadata` and the file (`atomos_ci::suites`), and each suite
runs in its stages:

| Suite | Gates | Stages |
| --- | --- | --- |
| ordinary | none | `affected` (stage 2), `coverage` (2, 3), `mechanism`, `flakes` (3) |
| feature-gated | a feature of the product, under which test functions of a crate's library or programs are compiled | `affected` (2), `mechanism` (3) |
| network | `network` | `affected` (2, for the crates it tests), `mechanism` (3) |
| effect | `qemu`, or `qemu` and `network` | `effect` (3) |
| measurements | `real-world` (with what it turns on) | `measurements` (3) |
| by hand | `kms` | none: a guest with a vkms card, decision 0157, until roadmap M22.31 makes them a gate |
| documentation | a library's examples | `docbuild` (2, 3) |
| corpus | a fuzz target | `replay` (2, 3) |

The stages of the shell script ask the driver for the targets of their
suite (`cargo xtask suites network|effect|measurements|feature-gated [<crate>...]`;
`cargo xtask suites list` shows every unit, its suite and its stages): a
target added is run where its suite runs, with no word written anywhere
else. A crate's targets over the network are one step, built once with the
features they need and run beside the stage's other programs (decision
0144); a `harness = false` target says libtest's summary line, and a step
that ran no test fails. Where Debian's archive or the registry is out of
reach, the step is a skip by name, and a registry's limit on anonymous
callers is the registry's, a skip by name too. The contract stage holds the
rest, a job of the driver's own: every test target and every feature of
rule 33 a crate declares in a suite; a gate no suite runs, a bench or an
example (which no stage runs), a test target Cargo passes over (`test =
false`), a feature of rule 33 that gates none of its crate's targets --
whose tests sit where no stage that turns it on looks -- and a
`real-world` feature that turns on none of them fail it, each named with
what to do. A feature of the product gates no test target, but it may
compile test functions within one -- `atomos-wayland`'s `harness`, a
module of its library -- so the driver reads each crate's module graph
for the features every way to a test function requires
(`atomos_conformance::target_gates::within_targets`), and each set of the
product's features found is a unit of the feature-gated suite, its stages
building the crate's library and programs with it beside the ordinary
tests; such tests behind one of rule 33's features as well are a finding,
since no stage turns the two on together, and so are tests behind
`real-world` within a library, whose measurements build only the test
targets they name. An ignored test is §5d rule 33's: an oracle a group
runs, built with the gate its file needs, or a measurement run by hand.

### The snapshots, portable jobs

*(Decided 2026-12-20: Q-625, question 3; built with roadmap M0.83.)*
Stages 1 and 2 judge the advisories, and the release tier the toolchain
as well, against **local snapshots**, never against the network. The `deps` stage runs `cargo deny` and `cargo audit --no-fetch`
offline, both reading the one copy of the RustSec database that `cargo
deny fetch db` keeps under `$CARGO_HOME/advisory-dbs`; the release tier's
`contract` stage and the landing hold `rust-toolchain.toml` to every
stable release the list of Rust's manifests names, each with the day it
came out (§2), kept beside the toolchains under
`$RUSTUP_HOME/atomos-toolchain-snapshot` -- where every user that builds
with the machine's toolchain reads it, a gate host's slots among them. A
snapshot is current for 24 hours from the moment its refresh finished,
which the refresh writes beside it (`atomos-refreshed`); an older one, one
with no such moment, one more than an hour ahead of the machine's clock,
or a place holding no copy or two, fails the stage that judges by it with
the command that refreshes it. Without a current advisory snapshot no
advisory is judged: the audit fails, and `cargo deny` checks the bans,
licences and sources alone. The release tier refreshes both first. An
advisory published within the day is caught at the next refresh rather
than at the commit: the trade that lets a commit be judged with the
network down, and never failed by it. A release of Rust is judged at no
commit at all, only where something lands or is released (§2).

The yanked check of the versions adopted code follows (`cargo audit` of
`cargo xtask adopted lock`, decision 0125 §6) reads crates.io's index entries of
crates no fetch of the workspace's brings. The advisories' refresh keeps
those too, beside the database (`atomos-index`, a cargo home of their own,
fetched by `cargo audit` itself so that they are in the form it reads): the
crates of every checkout a refresh was given (`cargo xtask schedule run
advisory-snapshot .`) -- for a gate host, another user's tree is handed
over as data, a directory holding its members' manifests
(`crates/**/Cargo.toml`) and its `rust-toolchain.toml` alone. A checkout
whose declarations or pin cannot be read fails the refresh, never a note
beside a pass. `atomos-index.lock` records
them, a union by name, with the Rust release the checkout pins, which
names the index's directory; the timer, which has no checkout, refreshes
the recorded ones anew. The database is stamped before them, so that
entries that cannot be fetched fail the refresh without leaving the
advisories stale, and one refresh runs at a time, waiting at most 30
minutes for the one before. A version is kept only where an entry in
cargo's layout holds it (`atomos_ci::snapshot::index::unkept`, the one
judgement of it): the refresh of what it fetched, the check below and the
`deps` stage all ask it. The `deps` stage links them into a cargo home of the
run's own, read-only -- `cargo audit` takes its lock there -- and names
each crate and version no entry of the snapshot holds: its yanked
versions are not judged until a refresh from a checkout that adopts
it.

Every scheduled job of the CI is a **portable job**, defined once in
`atomos_ci::schedule` by what it runs, how often and what it needs, so that
the systemd timers of today become a schedule of GitLab's or GitHub's later
without a second definition. `cargo xtask schedule install` writes the
timers on every machine that runs stage 1 or 2, running a copy of the
task program that installed them, and removes what an install before
left that nothing runs any more; `cargo xtask schedule check <job>` says
whether the snapshot is current and whether its timer runs this program
-- one that does not refreshes what an older program reads, and a stage
that judges by the snapshot names that check. Given a checkout, `check
advisory-snapshot <checkout>` also holds the snapshot to every release
the checkout's adopted code follows, naming each it keeps, and is not
current while one has no entry or the checkout's register of adopted
code cannot be derived. The installed program follows the line it
judges: it holds the files of the schedule's own code as it was built
from them (`atomos_ci::schedule::CODE`, listed by `cargo xtask schedule
code`), the readers of other crates it reads a checkout with among them,
and `cargo xtask schedule code <checkout>` says whether the checkout
holds them the same -- the files themselves compared, no date and no
version -- so that a gate host installs the program anew from the
checkout it is handed where they differ. The jobs and their schedules are
listed in [docs/ci.md](docs/ci.md#scheduled-jobs), written from that
definition.

A whole run starts by sweeping the build directories, `target/`,
`fuzz/target/` and `fuzz/target-afl/` (the driver's `atomos_ci::sweep`), a unit at a time
and with cargo's own lock on each profile directory held, so that no build of
it runs meanwhile. Used is what cargo read: every build reads the fingerprints
of each unit it names, and each sweep arms the fingerprints it keeps so that
the next read is noted; a unit's last use is bounded by the first sweep after
its noted read. A workspace member's unit last used more than an hour ago,
whose slot was compiled anew after that, is superseded and goes; any unit
unused for three days goes, for two when more than 100 GB are left; an
incremental state goes with the unit it belongs to, or by age where that unit
is not certain; what cargo 1.99 laid out goes once unread for three days; what
a measurement left under `target/manual/` goes once nobody has touched it for
a week. Every run holds `target/.atomos-run-lock` shared from start to end,
since the programs it runs are used after cargo let go of its lock, and a
sweep sweeps nothing while a run of the worktree goes, a cargo command works in
it or a program of its build directories runs, nor after the clock jumped; it
follows no link, and stops at once when the run is asked to end. The owner's
bound is 200 GB (2026-10-18). Cargo removes
nothing it built, and a changed dependency or feature makes every unit anew
beside the old one ([measurement 0035](docs/measurements/0035-the-build-directory.md),
[measurement 0096](docs/measurements/0096-the-build-directory-in-cargo-s-new-layout.md)).

### The test stages follow the level hierarchy, not cargo's target kinds

There are two of them and the line between them is §7's:

| Stage | Levels | What it can assume |
| --- | --- | --- |
| `mechanism` | **L1–L2** | Nothing is running. The mechanism works and the system accepted the setting. `affected` is the same tests, for the crates a commit touches and those that depend on them |
| `effect` | **L3–L4** | A machine is booted. The setting is effective, and the whole stack does what it should |

Not `unit` and `integration`. Those are cargo's words for *where a test file
sits* — beside the code or in `tests/` — and where a test sits says nothing
about what it proves. A test in `tests/` that reads back a written file is L1; a
test in `src/` that drives a live service is L3. Splitting on the file's
location put those two in the wrong stages and left the stage names describing
nothing.

A test therefore lives wherever it can reach what it needs to reach — in the
module when it needs a private function, in `tests/` when the public surface is
the point — and its *level* decides which stage runs it.

**A feature that gates tests runs them in a named stage** (learned from
Smithay, which tests with every feature on). A cargo feature under which
tests are compiled -- `atomos-wayland`'s `harness`, `atomos-syscall`'s
`kms` -- is switched on by a stage the CI driver's plan names: a test
behind a feature no stage enables is a test no gate runs. On this rule's
day those two ran in none (archreview-r29 R29-9; `harness` held 17
tests). **Enforcement:** the contract stage's job of the driver
(`atomos_ci::suites`): every feature under which a test target, or a
test function of a crate's library or programs, is compiled is placed in
a suite whose stages turn it on -- the product's in the feature-gated
suite, `kms` by hand (decision 0157) -- and a test behind a feature no
suite runs fails it (decision 0279's class T): `real-world`'s within a
library among them, whatever unit the crate's feature has, as the
measurements build only the test targets they name, and tests of a
library or a program -- the very target whose module graph holds them
-- cargo test is told not to build. A test target's gates are read at
its head and in its manifest; a gate on a function inside a test
target's file is the review's (none is on 2026-12-24). **The lines a
product's feature compiles are held to 100 % as every other line is**
(the coordinator, 2026-12-25): the coverage stage builds each unit of
the feature-gated suite with its features and runs its tests in the
measured run, so that a line only the feature compiles is measured, and
reached or failed (§7). On 2026-12-25 `harness`'s 67 lines that no test
reached were covered, and `audit`'s were whole.

The `effect` stage runs every acceptance test as a process of its own, in
control groups of its own whose processes are killed when it ends, as many
at a time as the machine has room for when the tests start — three threads
each, at least one, and of the memory free then -- the machine's, and no
more than the run's own slice's bound leaves (vmtools, 2026-12-25) -- four
gigabytes kept for the rest of the machine, each the most it held at once in its last five runs, ten
gigabytes where it was never measured (round 15's 3.3, Q-288,
[measurement 0075](docs/measurements/0075-what-each-acceptance-test-holds.md));
the next
that fits where the next in order does not —
`ATOMOS_ACCEPTANCE_JOBS` says how many instead — each to a deadline of three
times the most it took in its last five passing runs, a quarter of an hour
at the least, an hour where it never passed, past which it is taken for
hung, and a night's eight in the release tier, its directory under
`/var/tmp`, never in a `/tmp` that is memory — the slowest first, by
the median of the last five times each passed in the tier, never by a run it
failed, and one not timed yet before all of them; it says what each took and
held in every run's log (Q-188,
[measurements 0050](docs/measurements/0050-acceptance-tests-in-parallel.md),
[0066](docs/measurements/0066-acceptance-tests-four-at-a-time.md),
[0076](docs/measurements/0076-acceptance-tests-five-at-a-time.md) and
[0070](docs/measurements/0070-the-slowest-first-by-the-runs-that-passed.md)),
and each is held to what it took before on the machine it runs on, in the
tier (Q-269): no fixed limit and no line beside a test, but the driver's
judge (`atomos_ci::judge`, `cargo xtask judge`) over the runs it passed there -- its level the median of its last twenty since
its level last moved, in the logarithm of its time, its spread a robust one and
never below the machine's own. A run more than twice its level is said --
below a second only where it is also more than its margin above it,
three of its runs' spreads in seconds, at least three tenths and at most
a second; a stage whose work is the change's size (the commit stage's
commits, the secrets stage's files and versions) against its level for
the work it did, less work than its level's runs did against the fewest's
level and more against the line of its levels up to five spans of its
held counts above the most,
a run beyond that kept and judged by nothing (roadmap M0.440,
[measurement 0437](docs/measurements/0437-a-stage-s-time-for-its-work.md)) --
and the test is run again at once on the same tree; that second run more
than twice its level too fails the run
([decision 0358](docs/decisions/0358-what-stops-a-landing.md), the
owner's of 2026-12-25: a slower test stops a landing only where it takes
more than twice as long in two runs) -- a tree being git's name of the
working tree the run gated, which the driver gives the stages
(`ATOMOS_CI_TREE`) and the history keeps; one more than three spreads above
its level is said; three in a row above it that agree with each other move
its level, and are said ([Q-286](docs/QUESTIONS.md#settled)). A level is
the host's, the tier's and, since each test program is built with one set
of features, theirs. An absolute deadline a test claims of a security or
real-time property is that test's assertion, not a time the judge reads,
and stays as it is.
A run's tests share one scope of the user's service manager, delegated to
the run (`Delegate=yes`), which the stage's shell asks for and the driver
lays its control groups in (`cargo xtask control-groups`,
`atomos_ci::control_groups`): each
test -- its process, the machines it boots and the stand-ins they reach --
in a group of its own under `tests/`, at `cpu.weight` 1000, and the
programs it runs to their end, its image builds above all, which
atomos-testkit's run module starts through a shell that moves itself there
before it becomes the program, so that all they start is born there
(`atomos_testkit::contention`), in one under `builds/`, at 100 and never
more than three quarters of the machine's processors (`cpu.max`). Where
both want every processor the run is given, the tests and their machines
get ten in eleven; where they want fewer, as they mostly do, the builds take
the rest, but for the quarter kept for the host's own work for the
machines -- their memory given as they touch it, a core's other thread.
Against the user's other units -- another checkout's gate on the same
machine -- the scope weighs as many units as it runs tests at once: its
delegation turns the processor controller on among them, which until then
shared the processors thread by thread, and a run weighed as one unit left
its twenty builds 3 to 11 of 64 processors beside two gates and failed
their deadlines. The desktop's compositor, then bounded at 30 s, served at 41.8
s and 39.9 s beside twenty image builds and at 8.1 s alone before (QA,
2026-12-22); with its machine weighed alone and no ceiling, still at 34.2
s, its machine waiting for a processor in 1 to 4 % of its boot but 11.6 s
of it spent while the kernel cleared its memory; with the weights and the
ceiling, at 25.0 s, and at 8.7 s once every build was born in its group,
booting at a load of 416 on 64 processors beside twenty tests and eighteen
builds. It still shares the processors with the other tests' machines,
so that the weights shorten every boot of a run but make none a fit
subject for a bound on its time: that time is what a person waits, a
measurement on a quiet machine (§5d rule 45, [measurement
0208](docs/measurements/0208-the-desktop-s-time-to-serve.md)), and the
weights stay for what they save every test.
The machines `atomos test` boots are its own program's, and run with its
builds. The disks are not weighed: the user's service manager is delegated
no `io` controller on Debian 13, and the build machines' disks run without
a scheduler that honours a weight. A point of a boot is waited for by
`atomos_testkit::timed::reached` and its time read by the kernel's clock on
the console, said in the run's log and judged by nothing; the wait ends
only a boot that hangs, at its liveness bound (`Timeout::Boot`), which
says the whole console -- the journal on it -- its slowest stretch, the
longest silence of its console, with the lines around it, and the load it
met: the host's pressure stall information for processors, disks and
memory, the test's own group's, and how many other tests and builds of its
run ran beside it.
The stage runs whole on one machine, or as `n` parts on `n` machines at
once (`cargo xtask ci --part <index>/<count> effect`, roadmap M0.306): each
target's tests divided by the longest-processing-time rule over the tree's
measured times, `ci/effect-times.tsv` -- which `cargo xtask parts times`
writes from a machine's history, never read from the machine a part runs
on -- so that two machines reach the same division without asking each
other, each test in exactly one part, checked before a part runs any. A
part's run opens its events with its part, its revision, the index Git
names and whether its working tree is that index, its tier, its strictness
and its jobs, writes the whole division and the tests it ran into them, and
closes them with its tree read again; the stage is passed
only by the one verdict over every part's events (`cargo xtask parts
verdict <run>...`, asked in the checkout that lands), which ends as one run
of the whole stage would -- 0, 2 with its skips said, 1 -- and fails a part
missing or twice, runs of two trees, tiers or divisions, a tree other than
the checkout's or staged anew beneath a run, a part that ran other tests
than its share, a run cut short and any job not passed. A landing
lands on that one exit code, never on a part's
([docs/ci.md](docs/ci.md#the-effect-stage-in-parts)).
Every stage says what it took, and a whole run too — a merge that took longer
than the hour the suite is given fails; each run's times are kept outside
the build directory, which a sweep or `cargo clean` empties, under
`$XDG_STATE_HOME/atomos-ci/<machine>/` (`~/.local/state` where it is not
set, `ATOMOS_CI_HISTORY` where named), a line a run, by a key of the
machine's host name (a host renamed starts afresh), in a directory of the
CI's own, made at `0700` before any job runs, as the XDG specification
asks, beside atomos's `$XDG_STATE_HOME/atomos/` and never in it, since two
programs whose state asks different protection share no directory (roadmap
M0.125); and
under the tier that ran: the one `--tier` names, or else the cheapest that
runs every stage the run named, so that a stage of stage 2 named alone is
held to stage 2's times and never to stage 1's. Every job is a program in a
group of its own -- the driver's own work too, `cargo xtask job
<stage>/<name>` -- and what it spent of the processor is what the
kernel accounted to it as the driver reaped it (`wait4(2)`): its processes'
and every process they waited for. A stage's processor time, its jobs'
together, is kept beside its time on the clock, and is what the driver's
judge holds to the stage's runs before (decision 0279 section 4, the cpu
gate): a stage that compiles nothing fails the run where it is slow; a
stage that compiles is said, for now -- provisional, until roadmap M0.213
ends it -- since a cold build directory, not the change, decides what it
spends; the clock's time draws the deadlines alone, which end what hangs.
Each runs alone just as well: `cargo test -p atomos-cli --test qemu --features
atomos-cli/qemu -- --exact <name>`, once the programs a release ships are
built as the stage builds them ([`docs/building.md`](docs/building.md#4-the-programs)).
So an acceptance test keeps to its own
directory: a wire between two machines is a Unix socket in it, never a port on
the loopback that a test beside it could take first; and what tests share is
made once, whichever comes first -- the administrator's key under a lock
beside it (`tests/common/administrator.rs`; a `flock`, which threads of one
process exclude each other by as processes do, but on NFS, where Linux takes
it as a POSIX lock: `target/` is never on NFS). **The stage builds exactly
what its tests use, from one list**:
the programs a release ships are the Debian package's
(`ci/release-flags.sh`'s `release_programs`), the stage builds every one of
them as a release does, and the tests hand every one to every command that
takes it, from one table of which command takes which
(`tests/common/released.rs`) -- and run an `atomos` copied alone into a
directory of its own, so that a program not handed is missing on every
machine: the tests' own `atomos` is a debug build, and a stage that passed
on a machine where an earlier run had left programs in `target/debug` beside
it failed on a new one (2026-12-17). `atomos-cli`'s `tests/released.rs`
holds the table to the package's list, as `release_programs` reads it, and
to the command line's grammar, and that no acceptance test starts any other
`atomos`; `tests/validate.rs` holds every fixture of the acceptance tests to
`atomos validate` as its tests build it -- admitted, but those
`data/built-without-an-administrator.tsv` lists, and in each form a test
changes it into (`tests/common/fixtures.rs`).

**Every step that runs cargo's tests has a deadline of its own, by the
effect stage's deadline rule.** That covers every oracle group, the L1--L2
runs, the suites over the network, the documentation's tests and coverage's
run. Each is built first, bounded only by the run. Its test programs then
run each to three times the most it took in its last five runs in this tree
on the machine, in the tier, and never less than five minutes, counted from
its own start; a program never measured there runs to its step's deadline,
the same rule over the step's runs, and half an hour where the step was
never measured either. The steps run together are bounded by the sum of
theirs. A program past its deadline fails its step, naming the test still
running, or else the test binary. It does not hold its tier for hours, as an
oracle hung in a FUSE mount once did (2026-12-18). A run that hung counts as
one that took its deadline, though it raises the next no further than half
an hour, or three times the most a run that did not hang took. So a test
that grew on purpose fails once and has longer the next time, while a hung
test fails every run, half an hour at most, until it is mended. Each step's
time, the build left out, is its programs' together -- what they take one
after another -- and is kept in `steps.tsv`, under the name of what it runs:
an affected run under its crates, and coverage's breaker apart from
coverage's run. Each program's, with the cores it kept busy and how it came
out, is kept twice: in the tree's `programs.tsv` beside it, which its
deadlines are taken from, and in the machine's own history,
`$XDG_STATE_HOME/atomos-ci/<machine>/programs.tsv`, beside the stages'
times the CI's driver keeps there (the XDG base directories' state
directory, `~/.local/state` by default; decision 0200), which every tree
gated on the machine reads and adds to, under a lock, and which orders the
programs and gives each its cores. A verdict is the tree's alone: another
tree's runs of a program of the same name -- a test split, or hung, on
another branch -- move no deadline. A history that cannot be written is
said, and fails no step.

**Every job the CI's driver starts has a deadline, by the same rule.** The
rule is written in Rust once, `atomos_ci::deadline`; the script's steps
and acceptance tests ask the driver for theirs (`cargo xtask deadlines`),
the runner of the steps' programs draws each program's by it
(`atomos_ci::programs`, CI-6, roadmap M0.87), and the driver draws each job's as
it starts, from its stage's times on the machine in the tier, between the
floor and the bound of the never measured its stage declares ([the
CI](docs/ci.md#from-a-request-to-a-run), [measurement
0194](docs/measurements/0194-stage-durations-and-the-bounds-of-a-job.md)).
A test's own deadline is the first line, which names a hung test; the
stage's is the backstop. Past it, the job's process group is sent
`SIGTERM` and, ten seconds later, `SIGKILL`; the job fails, named with its
deadline, how long it ran and its log, and its stage's time is kept as
`hung` (decisions 0051 and 0200, roadmap M0.159). A stage given new
bounds says why where it declares them, and a stage whose work a variable
scales says by how much there; `cargo xtask deadlines --replay` checks the
bounds against the machines' runs (roadmap M0.179).

**A step's test programs run side by side, and the steps of a stage
together** ([decision
0144](docs/decisions/0144-test-programs-side-by-side.md), Q-334, Q-546,
[measurement 0133](docs/measurements/0133-where-stage-2-s-time-goes.md)).
cargo starts a step's programs one after another, each when the one before
it has ended, and the stages ran their steps so too: a program whose last
test waits on a server held every program after it, and the hundred and more
oracle groups, each a few seconds of one core, ran one at a time on a build
VM of 64. So cargo is asked only how it starts each program: it runs them
through the driver's `cargo xtask programs record` as its runner, which notes each
program's arguments, directory and whole environment and starts nothing,
and the target of its crate each program is built from is written beside
it from cargo's artifact messages (`cargo xtask programs targets`), never
guessed from the program's file; a step fails where cargo says it ran a
program the runner did not note, or doc tests, which rustdoc runs past it,
where its messages name no target of a program, and where its command
starts no `cargo test`, which would run its tests itself; the doc tests are a job of the
docbuild stage's own, which the driver starts as cargo itself. A crate's binary, which its
integration tests start by `CARGO_BIN_EXE_<name>`, is linked to one path by
every build of the crate, whatever the features its dependencies were
resolved with -- `-p` and `--workspace` resolve them apart -- so a step
whose build replaces a binary that a step waiting to run starts lets that
step run first: built again as it was recorded, which links its binary back,
then run, and this step built again after. A program is never started with a
binary another step's build linked there. A test starts its own crate's
binaries by `CARGO_BIN_EXE_<name>` alone, never a binary of the test build's
directory -- `target/debug`, coverage's `llvm-cov-target` -- by its path,
whose replacement by a step built beside it no step would see;
the `lint` stage's rule of §10 own binaries (`atomos-conformance`) holds it,
a source that names such a path for another reason listed with why in
`ci/own-binaries.tsv`. The release build, which
the effect stage's acceptance tests start, is no test step's. A step whose
cargo command differs from one asked before only in the arguments it hands
the programs -- an oracle group naming its tests -- is not asked again: the
programs noted for the earlier one are handed its arguments instead
(`again`). The driver's runner, `cargo xtask programs run`
(`atomos_ci::programs`, ported from the first runner in Python by CI-6),
then starts every program of every step
run together, the slowest first by the median of its last five passing times
in the tier on the machine, one never timed before all of them, and as many
at once as the machine has cores for, as the effect stage admits its tests
by their memory: each program needs the most cores it kept busy in those
runs -- its processes' CPU time over its wall time -- and its share of the
machine (the cores over the most programs at once, started once the one
never measured before it has settled; decision 0144, amended 2026-12-23)
where it never passed there, in any tree: a program is known by what it
runs, not by the tree it was built in, so a tree's first gate runs side by
side as its second does. The next that fits starts where the next in order
does not, while the cores the running programs need, or the threads the
whole machine ran or waited for in the last half second where they were
more, leave room for it; one always runs, and a quarter as many as there are
cores at most (`ATOMOS_TEST_PROGRAMS_JOBS` says how many instead, and a
value that is no count fails the steps, saying so). Asked more of than it
has, the machine made the desktop apps' window tests lose their race with
their own timeouts. Each program runs in a process group of its own, its
standard input closed, ended whole at its deadline and by an interrupt of
the run, and killed by the kernel where the runner dies first (each is
started through the driver's own stage, `cargo xtask programs enter`,
which binds itself to the runner by `PR_SET_PDEATHSIG`, the program to
itself through `cargo xtask programs bond`, and, for a network of its
own, sits between util-linux's `unshare --user --map-current-user --net
--keep-caps`, which makes the namespaces, and `setpriv --inh-caps=-all
--ambient-caps=-all`, which gives every capability up before the program:
the driver forbids `unsafe`, and its own code adds no system call between
a fork and an exec, where std's `Command` makes only its own). The stage
is the reaper of the program's orphans and waits for the program: a
process still running as the program ends fails its step, named on its
log and ended (rule 50); what each said is shown in the order cargo
started them, and one that failed is named as cargo names it. The same tests run as before, with the same arguments, in
the same directories and environments; only programs now run beside each
other. §5d's rules 31, 36, 37 and 40 require every test to be safe for that
-- the tests of one program always ran side by side -- but a test that waits
on time rather than on the event it needs loses its race more often on a
busier machine: measurement 0133 found two, a completion list read before
the frame clock's tick filled it and arms of a bus watch reached only where
`GStreamer`'s messages came in time, and each was mended at its cause, as
were the defects of three more tests the gates of its review found
(decision 0144). Such a test found later is mended so, never given a
slower gate. The contract
stage's checks, each a function that reads the tree, run side by side too:
what each said, its output and its errors in the order said, shown in their
order, and the skip list's breaker asked once for the stage.
The runner's own tests hold it to planted programs (atomos-ci's unit tests
and atomos-xtask's `tests/programs.rs`, through the driver's program):
their output in the recorded order and directory, a failure named, a
program past its deadline ended with its group and one deaf to the end
killed, the order, the room and a whole-machine program alone, the deadline
rule and the deadline the tree's, the cores kept, a program that cannot
start, the history kept short, written under its lock and failing nothing
where it cannot be written, a count that is none refused, `again` and
`record`, a binary built again found and not started, the networks and the
list of what needs the machine's, an interrupt ending every group, and a
runner killed outright leaving no program.
`check_test_steps` holds the shell's half to planted steps and a planted
cargo: a step refused where cargo ran a program past the runner, ran doc
tests, or did not start at all; a group taken `again`, not asked of cargo
twice; a step whose binary another step's build replaced run first, built
again; a test that fails, one that hangs and a runner that says nothing each
failing its step; an interrupt ending the programs; a batch begun inside an
open one refused; a count that is none failing its steps; two trees'
programs kept in the machine's history and each in its own.
`check_side_by_side` holds the checks' own: said in order, one at a time
where so asked, counted even where a check assigns, undeclared, a name the
runner holds, an interrupt ending them, and the skip list's breaker asked
once. A breaker takes each of these guards away, and the check fails; each
breaker runs the planted case that holds its guard alone.

### Three stages

Every check runs in one of exactly three stages, at the moment it is most
effective, and none is dropped ([decision
0059](docs/decisions/0059-the-test-strategy.md), the owner's of 2026-12-12,
replacing Q-326's tiers; its places the owner's of 2026-12-17, Q-516). A
stage is a set of the script's stages, which the script calls a tier; each
stage repeats the one below it over its own scope.

| Stage | When, and where | What |
| --- | --- | --- |
| **1, commit** | every commit, on the development machine; its jobs spend at most the bound of `ci/stage-one.tsv` of the processor together, a bound that fails it and steps down to 60 s, the clock's time said beside it (below) -- the processor's time and not the clock's, so that a machine's load is no fault of the commit, which F11's "said and kept, not failed" kept apart before the owner's grant of 2026-12-23; compiles nothing of the product, only the CI's own driver, so a commit may hold unfinished code | `commit`, `format`, `lint` -- the repository's rules among it, the records' (§8): every number unique, every reference resolving, the decisions level with their index; and stage 1's bound held to the change's base's --, `unsafe`, `deps`, a secrets scan, and `docs` for the documentation's structure: every link and heading jump, every module's page, every warning's page |
| **2, feature end** | a finished block, before `develop` moves to it (§9); on the development machine, which boots no virtual machine | stage 1 over the block; the build without a warning, `clippy`, `contract`; the tests of every crate the block changed and of every crate depending on one; coverage of the lines the block adds or alters to 100 %, but for the owner's exceptions and a named list of lines only a virtual machine reaches -- the whole tree's coverage judged after it lands (decision 0358); every new module feature's checks for `atomos test`; `docs` built -- rustdoc, every crate's doc tests, the YAML examples, the shown command outputs; every fuzz target built and run over every committed input of its corpus, every input that ever crashed one among them, as a regression test (`replay`). No virtual machine, no fuzzing, no mutation |
| **3, release** | continuously against the newest `develop`; every virtual machine on the build VM, the release and the nightly builds on the release VM (`atomos-build4`), signed on the test laptop; one to two days a run; every green run a release candidate, and only a green run published | stages 1 and 2 over the whole code; the acceptance tests in QEMU; a library of example projects, each built and started; `atomos test`'s full arsenal against every image of it, penetration tests and the migration from the last release included; the command line end to end; the performance of atomos and of its images, the release before and the candidate measured in turn; reproducibility, as `package`'s second package of the same commit on the same machine (on two machines until 2026-12-24, struck by the owner's word D-20261224-0010; [0115](docs/decisions/0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md) point 6); `flakes`, the tests of what changed since the last release run 42 rounds under varied conditions; `package`, the release's Debian package made of the tested programs, compared with a second compiled anew from another checkout, installed on a new Debian 13 and held to lintian (decision 0069); `readme`, the README's build, package and install followed as written on a new Debian 13 (§8); signed release artefacts with their bill of materials and provenance; the coverage the QEMU runs reach, of the whole tree, held to the coverage's lists; `measurements`, what asks services outside the host -- the real Quad9 over TLS (measurement 0176) -- run and recorded and never gating; and `outstanding`, which names as a skip each check the stage asks for and is not built yet |

*(Decided 2026-12-20, lands with CI-5: Q-625, question 1.)* The owner
decided on 2026-12-20, between about 21:40 and 22:19, that the about 45
read-only text rules -- those that read the tree and build nothing -- move
into stage 1 once they run in Rust (CI-5, a slice of the CI rewrite whose
first lane, ci1, is in flight), amending
Q-516 and decision 0059's split. Until then they run where the table says.

**Where each runs** (the owner, 2026-12-17, Q-516; amended 2026-12-18, Q-586):

- **The development machine** writes the code and runs stages 1 and 2. It
  boots no virtual machine, ever.
- **The build VM** -- a rented virtual machine with KVM (32 cores,
  125 GiB) -- runs every test that boots a virtual machine: a block's own
  QEMU tests, named one at a time, before the block is handed over, and
  stage 3's acceptance tests in QEMU, with everything else of stage 3 that
  boots an image.
- **The release VM**, `atomos-build4` -- a build VM of its own, reserved
  for the release lane and addressed by its name alone -- makes the releases
  and the nightly builds, where time does not matter.
- **The test laptop** signs: the release key (today Ed25519 with ML-DSA-87,
  made again as Q-410's composite in M2.12) stays sealed in its TPM and never goes to a rented machine, and the laptop
  signs the release's checksums after checking them against the provenance.
  Beside that it is the machine of the hardware tests -- suspend, battery,
  power, the GPU's reset, a dock, the display's fluidity -- asked by
  `cargo xtask hardware` from the development machine, which copies the
  harness's program, built on a build VM, into the laptop's `/run` for
  each run and keeps the
  records in the laptop's trend file ([decision
  0263](docs/decisions/0263-the-hardware-test-harness.md)).
  *(Amended 2026-12-20, reconciliation R-41, Q-586: the owner moved the
  releases off the laptop on 2026-12-18 ~19:10 -- for the releases simply a
  new Azure VM, its price approved, and the laptop to be used on its own
  (the owner's words, spoken in German) -- which amends Q-516; until then
  the laptop made the releases and the nightly builds itself.)*
- **The router's VM** runs fuzzing and mutation, in no stage (below).

This settles part of decision 0059's proposal: a block's own QEMU tests
run on the build VM before the block is handed over, never on the test
laptop. Choosing further acceptance tests per block from a mapping of
modules to tests stays a proposal, not decided.

`outstanding` names three: the update from the last release with its
fallback (M9), reproducibility as Q-328 means it (M2), and the TLS audit
beyond the claims. `main` moves on a release run whose only skips are these
(Q-322); the list only shrinks, a skip added to it needs the owner's consent,
and every release names its gaps in its release notes.

**The driver today.** `cargo xtask ci` names the three stages as its tiers
-- `commit`, `feature` and `release` -- and runs each of its stages in the
tiers the table above gives it (`--list` says them). Its stages move from
`ci/legacy.sh` into Rust slice by slice, each proven to find what the old
did before the old goes (decision 0200, roadmap M0.79 to M0.89, in place
of M0.38); the read-only rules of the `contract` stage move into stage 1
as they do (the owner's answer of 2026-12-20, amending Q-516). Where the
driver and this table disagree, the table is the rule and the driver the
debt.

**What `affected` tests**, the scope of stage 2's tests. Everything since the last point that was tested:
on a branch ahead of `develop`, since the two parted, so that a batch of
commits run once is tested as a whole; on `develop`, the tree against `HEAD`
where it has changes and the last commit otherwise. `ATOMOS_AFFECTED_BASE`
names another base. `ci/affected.py` decides which crates a change is:

- a change inside a crate is that crate's and every crate's that depends on it;
- a change outside `crates/` is the crates' that name its path, read from
  their sources as the compiler and the tests resolve it: a path a test names
  is that crate's alone, one a library or a build script names is its
  dependents' too;
- the workspace's manifest, the lockfile and the toolchain are every crate's;
- a crate that names the repository's root rather than what it reads is
  refused;
- prose no test reads is none's, and so is the pipeline itself -- yet a change
  to `ci/` is checked all the same, by the next run of the pipeline, which is
  that change running.

How much a block is tested rests on that file, so it asks itself fixed
cases before every answer and fails the stage where one comes out wrong.

**Stage 1's bound is the processor's, never the clock's** (the owner's
"one minute", decision 12.2 of 2026-12-22; [decision
0279](docs/decisions/0279-the-rules-and-checks-of-the-test-strategy.md),
section 4; §5d rule 45): a whole run of the commit tier whose jobs spent
more of the processor together than its bound fails, and what the clock
took is said beside it and judges nothing, as a loaded machine stretches
the clock and not the work (`atomos_ci::times`). The bound is written in
`ci/stage-one.tsv` and only ever lowers: the lint stage's rules fail a
bound above the one at the change's base, as the rules over a change read
it. Its goal is 60 s; it was set at the level
stage 1 was measured at on the build VMs, idle and loaded, with that
spread ([measurement
0220](docs/measurements/0220-the-processor-time-of-stage-1.md)), so that
load alone never reddens it, and roadmap M0.213 steps it down to the
goal -- the owner's grant of 2026-12-23 (0279 section 5).

**What the tiers set.** Outside the release
tier -- the `effect` stage named alone -- an acceptance test leaves out
what the release tier adds (`ATOMOS_TIER`, which the `effect` stage sets),
the tests of ageing among them. A fuzz target runs `ATOMOS_FUZZ_SECONDS`,
two minutes unless named. The `mutation` stage's scope is
`ATOMOS_MUTATION_SCOPE`: `changed` in the release tier, against
`ATOMOS_MUTATION_BASE` (`main`, which every release moves); `core` where the
stage is named alone, under two hours four at a time
([measurement 0062](docs/measurements/0062-mutants-of-the-core.md)); `all`,
every file of the workspace. `ATOMOS_MUTATION_SHARDS` splits a run into that
many parts, a part a run by the day of the week, `ATOMOS_MUTATION_SHARD` names
the part and `ATOMOS_MUTATION_JOBS` how many at once; `ATOMOS_MUTATION_AGAIN=1`
tries only what the last run did not catch, for whoever wrote the tests for
it. Its mutants run in a scope of the user's own, bounded to 24 GiB of memory
(`ATOMOS_MUTATION_MEMORY`) and stopped with everything in it when the run is
done: a mutant can make a loop that never ends, and a test a mutant hung can
leave a sandbox behind. The split into stages exists because booting QEMU
images for every commit or every block is slow enough that it stops being
run, and a check nobody runs is a check that does not exist. §11a ranks that friction second
for a reason.

**Fuzzing and mutation: the server, around the clock.** Neither runs in
any of the three stages, not even briefly: what the gates run of the fuzz
targets is the `replay` stage, their build and their corpora as ordinary
regression tests. A virtual machine of the owner's
(the router's, Q-327) runs both for good -- it is permanent, not a
development aid: each fuzz target in campaigns of hours with its corpus
carried forward, rebuilt at a new state of `develop`, the changed crates
first (`cargo xtask ci fuzz` with a long `ATOMOS_FUZZ_SECONDS`); and the
mutants of all the code, round after round (`cargo xtask ci mutation` with
`ATOMOS_MUTATION_SCOPE=all`). Its results are mirrored back and shown in
the dashboard, and a new find counts as loudly as a red test: a new input
joins its corpus, a crash becomes a regression test kept for good and the
next task, a surviving mutant a task of its crate. One task brings them
back, `cargo xtask continuous import <results>` (docs/ci.md, "The router's
finds"): it tries each crash on the targets as they are -- still crashing,
it is a row of `ci/fuzz-crashes.tsv` and its input stays in the router's
results, for a regression test that fails is none; fixed, it joins the
target's corpus as its regression, or, where no file of the repository may
hold it (§1, or past a seed's budget), a unit test holds it, its bytes
escaped, named in `ci/fuzz-regressions.tsv` -- takes the router's new
inputs that add coverage over the committed corpus and run within the
seed's budget the `fuzz` stage measures, and writes the survivors
(`ci/mutants-survived.tsv`: a mutation the table did not list is a find,
each row a task, and no count of them a figure) and each job's last good
run (`ci/continuous-jobs.tsv`). Those tables are the interface the finds
are read by; a job whose last good run is old has stopped, whatever it
found. **A long-running job without a good run in the last 24 hours is
warned of by name (C-CONTINUOUS-1, a budget):** `cargo xtask continuous
watch <repository> <revision>` says each of the router's jobs' last good
run and its age from the table at that commit, read by its one reader --
whose header and rows refuse a table of another form, so that an older
program never reads a newer table unsaid -- and ends 4 where it warned
of any. It fails no gate, for no block's change can mend a job's age: it
runs beside the gates, wherever the project's state is read. The jobs of
times that keep a snapshot are judged by `cargo xtask schedule check
<job>`, the one way.

**A continuous job says what it did not reach**, not only what it found
(archreview-r34; the coordinator accepted it on 2026-12-23). Each round
names the commit it judged and, by name, every target or crate of that
commit it gave no campaign, so that a target never fuzzed reads as a gap,
not as a target without finds: by name, the router's fuzzing reached 100
of `develop`'s 256 targets in its first 14 days and said nothing of the
rest, and 45 targets of line K's folds were never fuzzed. **Enforcement:**
review, until CI-7's port of the fuzz job (01-cirust7, the remainder of
roadmap M0.88) reaches every target from a committed revision and names
those it missed.

A stage is **not** a way to postpone a failing check. A block whose stage 1
passes and whose stage 2 does not is a broken block; stage 2 is where that
is caught, not where it is tolerated. A red stage-3 run is the next task,
and its cause is bisected by the release agent itself.

There is no hosted CI configuration, and that is deliberate rather than
pending: the pipeline needs QEMU with nested virtualisation, which hosted
runners do not give us reliably, and the platform this will run on is being
built separately. Converting the driver into a pipeline definition later is
mechanical — one call per stage, the same names, the same exit codes — and
so is every scheduled job of the CI, each defined once
([`docs/ci.md`](docs/ci.md#scheduled-jobs)). Writing the configuration now
would be work thrown away.

A check that exists only inside a CI provider is a check nobody runs before
pushing. This one has nowhere else to live.

### What stops a landing

A landing -- stage 2 on a finished block, before `develop` moves to it --
is stopped by what the block did, never by what another left
([decision 0358](docs/decisions/0358-what-stops-a-landing.md), the
owner's of 2026-12-25; [`docs/ci.md`](docs/ci.md#what-stops-a-landing)
says how each is run). New work goes on however many blocks wait.

- **Coverage judges the change's own lines.** Every line the change adds
  or alters against its base is covered, or granted by an exception of the
  owner's or by the machines' list; a row of `ci/coverage-gaps.tsv` grants
  nothing to it and stops nothing; a row of a file it touches, short by
  fewer lines than it allows, is said, and lowered after the daily run
  from that run's measure (`ATOMOS_COVERAGE_GAPS=write`). The whole
  tree's coverage is judged after the landing, by stage 3 and at least
  once a day by the scheduled job on `develop`: a loss found there is
  reported by its file, gets an owner and is mended within a day. A
  change that deletes or narrows a test so loses the lines it no longer
  reaches unseen at its landing -- they are no lines it adds or alters --
  and leaves them to the daily run, a day later. The lists are held in
  both: one a change wrote wrong stops it.
- **Slowness is proven twice.** A test's time stops a landing only where
  it took more than twice its level in two runs of the same tree, whatever
  its spread -- below a second, also more than its margin above it, three
  of its runs' spreads in seconds, at least three tenths and at most a
  second, as a time kept in tenths and a job's start are no slowness
  (decision 0358, amended 2026-12-25); a stage whose work is the change's
  size -- the commits it judged, the files and versions it read -- against
  its level for that much work (amended 2026-12-26). One such run is run
  again at once, on the same tree, by the gate that found it -- a stage
  that compiles nothing by the driver, an acceptance test by its stage --
  and fails it where it is slow again; both times are said. Levels stay
  per host, tier and features. An absolute deadline of a security or
  real-time property is a claim of its test, not a duration, and stays as
  it is.
- **A chance red is on one list, with an end.** `ci/quarantine.tsv`
  (below) names the test, the evidence that it is chance -- the runs, the
  cause as far as known, on a commit of the base's history, a tree without
  the change -- its owner, the day it entered and its last day, seven days
  later. A listed red is run again and named, its run exiting 2, never
  counted silently green; past its last day it stops landings again. A
  test of a security property is never on it, refused by its registry
  class. No other list of known reds is honoured by a gate.

### A test that passes now and then is found before it costs a gate

A gate runs each test once, under one set of conditions -- the machine's
thread count, its zone, its umask, its network, the load of that moment. A
test that depends on any of them passes there and fails in another block's
gate, which changed nothing it reads, and the block pays a gate round for
it: three rounds of about 45 minutes each in the night of 2026-12-20/21. So
the `flakes` stage (roadmap M0.100) runs a scope's L1--L2 test programs
again and again, a quarter of the processors' programs at once -- never one
test target twice at once, as no gate runs one -- in orders drawn from the
commit, the run's moment and the round, each round under the next row of
the conditions. A failure is run again as it ran: `ATOMOS_FLAKES_SEED`
gives the seed its run said (its first line, "their orders drawn from"),
`ATOMOS_FLAKES_ROWS` the failure's row and `ATOMOS_FLAKES_ROUNDS` as many
rounds as that row had come round: a round draws its order and its
programs' starved windows by its row and that row's visit, not its number,
so that a run of the row alone draws them as the whole table did.
`ATOMOS_FLAKES_PROGRAMS` names a program alone (`<crate> <kind>/<name>`, a
comma between), which keeps its windows but not the order and load of the
others. More rounds than the tier's are given its budget as many times
over, as the stage's bounds are. Its scope is the tier's, and
asks no branch by its name:

- **Stage 2** repeats the test programs of the crates the change touches
  itself -- a file of `crates/<crate>/` changed since the base the driver
  gives every stage (`ATOMOS_AFFECTED_BASE`, §10's affected base), or not
  tracked yet -- seven rounds, one a row, within 20 minutes; their
  dependents run once in `affected`. A change no crate's own files hold
  (the lock, the toolchain, `ci/`) repeats nothing there, and says so. A
  block's new flake is found in the block's own gate, as a commit queue
  repeats the tests a change touches before it lands.
- **Stage 3** repeats every crate's test programs, 42 rounds
  (`ATOMOS_FLAKES_ROUNDS`) within five hours. A release run checks
  `develop` out as it is, so the driver's base there is its last commit,
  and `main` is a branch the release's checkout does not hold; what stage
  3 is for is what no change's scope names -- a test made flaky by a change
  elsewhere, a shared helper, the toolchain, the machine. (The shell's
  stage took its scope from `git merge-base main HEAD` and failed after
  0.0 s in every release run, archreview-r41 R41-4.)

A base that names no commit fails the stage, naming it.

| Row | Threads | Zone | umask | Network |
|---|---|---|---|---|
| 1 | libtest's own | UTC | 022 | the machine's |
| 2 | one | Pacific/Kiritimati, UTC+14 | 002 | the machine's |
| 3 | four a processor | Etc/GMT+12, UTC-12 | 022 | the machine's |
| 4 | libtest's own | Asia/Kathmandu, UTC+5:45 | 002 | the machine's |
| 5 | one | America/St_Johns, UTC-3:30 | 022 | the machine's |
| 6 | libtest's own | Australia/Lord_Howe, UTC+10:30 or +11 | 002 | its own: a user and a network namespace, the loopback alone, 1,024 ephemeral ports |
| 7 | libtest's own | UTC | 022 | the machine's; the program starved: 1 % of one processor (`cpu.max`) on its own control group in windows of 0.2 to 2 s, between free stretches of 0.5 to 3 s, drawn from the run's seed |

Row 7 makes a timing flake show on purpose: a test that holds a bound of the
clock where it should count its own time (§5d rule 35) fails in a window
the seed says again, not only where a loaded machine happened to stall it;
a failure in it is said with the seed its windows were drawn from. The
driver starts the stage's job in a scope of the user's service manager
whose processor controller is handed to it (`systemd-run --user --scope -p
Delegate=yes`), as the acceptance tests' runs are, and each starved program
runs in a group of its own there, killed whole when it ends.

The atomos Desktop's harness runs its tests on one thread whatever it is
given -- GTK's thread is its main thread -- so its tests meet the rows'
zones, umasks, networks and load, not their threads; so do the harnesses of
`harness = false`. An unprivileged process makes a network namespace only
in a user namespace of its own (unshare(2), user_namespaces(7)), where the
machine's set-user-ID programs are no one's and its other users nobody, and
a network of a test's own has none of the machine's interfaces: a test that
maps the person's subordinate IDs through `newuidmap` and `newgidmap` --
the build sandbox's, decision 0055 -- or that needs the machine's own
owners or interfaces is listed in `ci/machine-bound.tsv` with why, the list
a gate's runner holds to as well (§5d rule 33) -- a whole binary runs row 6
on the machine's network, a test of libtest's is left out of it -- and a
test the list names that its binary does not list fails the stage. The
namespaces are the gate's runner's (`atomos_ci::programs::network`, its
stage `cargo xtask programs enter`), and the flakes stage's are made by the
driver's own program (`cargo xtask flakes enter`), which sets a round's
conditions on itself and becomes the test program; the program is handed
what `cargo test` hands it that a test reads, its crate's directory and
name. The sandbox's rows are temporary: such a test runs
in a namespace of its own once the stage's namespace maps the person's
subordinate range, each ID to itself, and the test keeps CAP_SETUID and
CAP_SETGID there -- the namespace's own capabilities, no privilege over the
machine (measurement 0231) -- the change handed to the stage's Rust port
(M0.87). Every other test must hold in whatever user and network namespace
it runs in: an owner it reads is the one its namespace shows (the overflow
ID for one it does not map, user_namespaces(7)), an ID it writes is one its
namespace maps, and an interface it needs it adds in a network namespace of
its own; one that does not is mended, and listed with why only until it is.
Nor does a test hold by the control group its runner placed it in: a gate's
unit, the flakes stage's scope in `app.slice`, a terminal's shell each
place it elsewhere, and a service that tells its callers by their groups
(R22.35, decision 0227) rightly tells them apart. A target whose tests
start such a program and call it from their own process has
`atomos_testkit::peers::run_rooted` as its `main`, which gives the process
a control group namespace of its own rooted at its own group: the program
reads every process of the test's at the root, the host, under every
runner (notifysender, 2026-12-28: seven tests of the notification daemon
refused in the flakes stage alone); a test of another place writes the
process files the service reads (`atomos_testkit::peers::placed`). The
flakes stage, whose job runs in such a scope, finds a target that holds
by its runner's place: it is refused there and passes in a gate's unit.

A program's run is bounded by three times what it took the first time it
passed under the same row, five minutes at the least, and by half an hour
before that (a test step's bounds, `atomos_ci::deadline::STEP`): one thread is the sum of what libtest's
threads did side by side, and a bound learnt under one row holds no other.
A test that fails in any round fails the stage, named once with every round
it failed in, that round's conditions, and the most the processors'
pressure stall information said while its binary ran (`some`, over ten
seconds) with the load -- as does a binary cut off at its bound, with the
test it was still running, ended by a signal, or failed naming no test. The
logs of the last five runs are kept under the target directory's
`flakes/`. A test `ci/quarantine.tsv` holds in force that failed in some
rounds and not in all, of its row's cause alone, is said with its row and
owner and does not fail the stage: the job comes out quarantined and the run
exits 2, never 0, as in every gate (§7a rule 15); one that failed in every
round is broken, not flaky, and fails it. No program starts once the stage's
budget is spent -- the budget bounds when programs start: one started before
runs to its own bound, so stage 2's job ends within its 20 minutes, that
bound and the tests' build (`atomos_ci::deadline::bounds_of`) -- and the
round it ended in is said with how many of its programs ran. The stage is
a measurement of a stated size, not a check its budget can skip:

- Every run says how many rounds of how many programs it ran and how often
  each ran. It also says what runs without a failure rule out: by the rule
  of three, a failure rate above 3/n for n runs, with 95 % confidence,
  rounded up.
- It adds each program's runs under each row to the target directory's
  kept count (`flakes/runs.tsv`, the last seven days; a target directory
  made anew begins a new count, and the run says so). It does this however
  the rounds ended.
- A run starts with the rows that count holds least run, and each round
  with the programs least run: over every row, then under the round's.
  So a program the budget left behind comes before those that ran, and
  none is out for ever.
- A run whose budget ended its rounds passes and says its numbers, unless
  a program is below the floor. In a run over every crate's programs
  (stage 3), a program run fewer than seven times over the last seven days
  fails the stage, once the count spans them. A change's run (stage 2)
  keeps the count and is not judged by the floor: its programs may be new
  that week.
- A test that failed fails the stage either way
  (`atomos_ci::flakes::record`).

The stage's
breakers are atomos-xtask's tests (`tests/flakes.rs`): fixtures that each
fail under one row alone, fail one run in five, run past their bound, are
deaf to SIGTERM there, are killed, fail two ways, run slower alone, hold
that a test has no capability, are bound to the machine, or are starved,
each of which the stage must name as it fails, and nothing else. No
outcome of theirs hangs on the machine's load: a fixture that is to run
past its bound hangs forever, after a first pass that taught its bound
under the load of that moment, and every other's bound is an hour. A
program's output is read by the one reader of libtest's lines the driver
has (`atomos_ci::verdict::log`).

**Left out, for now: the oracle groups.** The shell's stage repeated the
oracle groups of its scope too. Their resolution -- the programs a group
needs, Debian's pinned packages laid out, a crate's groups' filters -- is
the shell's `oracle_group_resolved`, which the mechanism and affected
stages run; the port writes no second copy of it, and the groups come back
into the rounds when those stages' port makes the one resolution the
driver's (roadmap M0.87), or each oracle test names its own needs (M0.150).

**The count.** A condition a test depends on fails it in the first round
of that row, each row coming round six times in stage 3 and once in
stage 2. A failure that is chance
alone, at a probability p a round, is caught with 1 - (1 - p)^42: 88 % at
one round in twenty, 57 % at one in fifty, 19 % at one in two hundred -- 90
% at one in two hundred would take 460 rounds, more than a day. The rows
make a rare failure common, and that is what the stage relies on: 64 ports
of a network of its own made a stray datagram that a gate met once in
hundreds of runs fail nine in two hundred, and eight binaries at once on
four processors a probe that never failed alone fail 29 in 80. A round of
the whole workspace with its oracles, 4,579 runs of binaries, took four to
six minutes on a build VM's 64 processors with libtest's threads and six
to eleven with one: 42 rounds take about four and a half hours, within
the five hours stage 3 gives them. A second run of the same commit draws
other orders.

**The noise.** The stage loads the machine itself -- a quarter of the
processors' binaries, each with its own threads, four a processor in row 3
-- and that load is one of its conditions; another's is not: in stage 3
it runs on the release VM alone, and in stage 2 on the gate's machine,
which the job takes whole (the planner's need of the stage). A failure is
a failure whatever the pressure. One marked "under overload" (90 % of the time some runnable task
waited, or more) met a bound of the wall clock on a machine the stage
overcommitted: §5d rule 35 counts a program's work on its own time, not the
clock, so such a bound is mended to count what the program does, never
lengthened by a guess. A failure the stage names is mended at its cause,
never by a retry, a pause or a longer wait (§5d rule 44). The flakes it
found and that are not mended yet are each in the quarantine with its
roadmap row and owner (decision 0279's form), and leave it once mended.
What it finds is no list of chance reds: one that a gate is to pass over
goes into the quarantine, with its proof and its last day (below).

### Nothing disables itself silently

A stage that cannot run — no QEMU, no `/dev/kvm`, a tool not installed — reports
`SKIP`, is counted, and appears by name in the summary. **A run with skips never
reports itself as green.** The exit code says which of the three outcomes it was:

| Exit | Meaning |
| --- | --- |
| `0` | everything ran and passed |
| `2` | every executed stage passed, but something was skipped |
| `1` | a stage failed, or the machine lacks a tool a planned stage needs |
| `3` | usage error |
| `128 + n` | the run was ended by signal `n`, every job's process group with it |

`--strict` turns every skip into a failure. **Release builds and the pipeline
use `--strict`.** Skipping is right on a developer laptop without nested
virtualisation; as a blanket behaviour it is wrong, because the skip will
eventually happen on the machine that matters and a green summary would hide it.

This applies to every stage that can self-disable — `qemu`, `fuzz`, `coverage`,
and anything added later. A check that ran and found nothing to inspect is not a
skip and is not counted as one.

**A skip is a failure unless `ci/skips-allowed.tsv` allows it**, a row a
reason with why: stage 3's outstanding checks, another's service out of
reach, §12e's pages due again. A tool missing on a machine that gates is no
such reason: the machine is set up wrong, and says so. An allowed skip still makes the
run exit 2, never 0, and `--strict` fails it too. Before, any skip was an
exit 2 that every run showed and nobody read: fifty checks stop at once on a
machine without Python, and the run looked as it always did (the CI research
of 2026-12-20, D8).

**A place a check reads that is not there fails the check.** A moved
directory or page -- `crates/atomos-modules`, `fuzz/Cargo.toml`,
`manual/book.toml` -- once ended its checks with "nothing to check yet",
which reads as a pass.

**Every check has breakers**, in the script's breaker list (`BREAKERS`): a
breaker lays a small tree that breaks the check's rule -- a Git repository
of its own, under the system's temporary directory -- runs the check over
it, in the environment its row names, and the check must fail there and
say why. A breaker inherits of the
run it is asked in only what a program needs: its environment is closed to
the names `BREAKER_ENVIRONMENT` lists -- what finds and runs a program,
the locale, the toolchain's settings and jobserver, the closed buses, the
driver -- and to what its row sets. Every other variable is kept from its
programs, and unset for the shell's own reads where it holds the run's
value; none is taken out by name. Three things bash keeps it cannot close:
an environment entry whose name is no identifier, which bash hands on
untouched; a function the run exported, still defined in the script's
shell; and a name the script assigns that the run exported with the very
value the script gave it, which reads as the run's and is unset. A gate's
`ATOMOS_AFFECTED_BASE`, a commit no breaker's repository holds, once
stopped `check_machine_figures` before its planted faults, and seven
lanes' contract stage said the check could not fail (2026-12-23). `bash
ci/legacy.sh --breakers <check>`, under the driver as a stage, asks one
check's breakers alone (decision 0200, amended 2026-12-23), until the
breaker runner is ported. A check asks its breakers before it answers; one
a breaker passes fails, and answers nothing of the tree.
`check_breaker_list` holds the list to the script's functions: every
breaker a row, every row's check asks it, and every `check_` function asks
breakers -- but those written before the rule, which
`ci/awaiting-breakers.tsv` names, each a debt on the row of its port to
the driver, and which only shrinks: a check given breakers leaves it, and a new
check without them fails. The research of 2026-12-20 found five checks
that could not fail -- an Argon2 check reading names the code never had, a
secrets scan blind to history, character classes a C locale reads as
nothing, a §3 scan an alias passed, a §12 scan blind to a lone section
line -- and breakers for none of the shell checks. The checks that read
characters run in a UTF-8 locale whatever the caller's, and fail where
there is none; a tool's error is never read as "found nothing".

**The allowed skips are held both ways** (`check_skips_allowed`): a row
that would allow a check whose tool or device is missing is refused, by
fixed cases of each kind the script says; each skip the pipeline makes by
design -- stage 3's outstanding checks -- must be allowed; and a test does not print a skip of its own (`skipped:
`, which the stages read as one): it runs, or fails, saying what installs
what it lacks. And every cargo tool a stage runs is one `ci/host-setup.sh`
installs at a version of its own (`check_host_tools`), so that a machine
the script set up runs every stage.

### Lists of data and lists of exceptions (C-LISTS-1, C-LISTS-2)

Every list in `ci/` -- a `.tsv` file the checks read -- says what its rows
are (decision 0279 §5; the owner, 2026-12-22: exceptions expire and
cannot be forgotten). Its header, the comment lines before its first row,
declares it in two lines, each once, and a third where it applies:

- `# kind: data` -- each row states a fact a rule needs: a word another
  API fixes, a test's literal duration that is its subject, a fixture shaped
  like a secret -- or `# kind: exceptions` -- each row admits a breach of a
  rule: an uncovered file, a check without breakers, a skip. The header's
  prose says why the list is of its kind.
- `# columns:` and its rows' columns, a tab before each: a name for a
  column every row has; `why`, the row's reason, which every list has but
  the coverage gaps'; `#<unit>`, a figure, a whole number of the unit
  (`#lines`); `[<key>:]`, a column a row may have, written `<key>: <value>`
  in its place, the key in lower case.
- `# whole: #<unit>` -- a row may except the whole of its subject in that
  unit, and every row names its scope where its `[key:]` columns stand:
  the word `whole`, or one of them. `ci/coverage-exceptions.tsv` excepts
  a whole file's lines by `whole`, and its `lines: 130-134` narrows a row
  to those lines. C-LISTS-1 refuses a row that names neither, so that a
  row whose lines were left out is never read as the whole
  (archreview-r29 R29-9).

A data row says why. A row that admits a breach -- every row of an
exception list, and a row of a data list that says so -- is a **debt** or
stands by the owner's **grant**, in columns of the rule's own before the
why (at the row's end in a list without one), in this order:

- `until: <YYYY-MM-DD>`, the debt's last day, no more than 92 days ahead,
  and `row: M<milestone>.<item>`, the roadmap row whose work ends it --
  both, or neither;
- `granted: Q-<n>`, a settled question of `docs/QUESTIONS.md`: a standing
  exception the owner granted, or a later day or a rise the owner granted.
  A question carries its date; a grant is never written as a bare date.

A data list whose reasons mark a debt by their first word --
`ci/macros.tsv`'s `debt:` -- gives every row so marked a debt's columns.

**C-LISTS-1** (class P, stage 1, `atomos-conformance`): a list without its
declaration; a row not of its columns -- an empty column, one too many, a
key misspelt or out of place; a data row without its reason; an exception
that is neither a debt nor a grant; a row marked a debt by its reason
without a debt's columns; a debt past its day or more than 92
days ahead; a debt whose row no milestone of the roadmap holds (its table
of what was dropped or changed names a row again, and is not it), whose
row has no Done column or says no share of it, whose row shows built
-- 90 % or more, where a row built and landed waits for stage 3 -- or
whose row is closed unbuilt by the roadmap's own mark, a word and a day
in bold, `**Dropped <YYYY-MM-DD>**`, or `Merged`, `Superseded`,
`Replaced`, `Folded` or `Absorbed` with the rows its work went to, where
no work of it is left to end the debt; and a grant that names no settled
question fail. The driver says
each debt in its last 14 days. A roadmap row the plan counts no days and
no share for (Days 0, Done 0) is closed by its mark, so that a debt tied
to it is never read as waiting on open work: the test of the roadmap's
reader in atomos-conformance names each such row without a mark, but for
the rows whose own work goes on, each named there with why.

**Rules over a change** -- C-LISTS-2, C-QUARANTINE-1 and every rule that
compares what a change does -- judge the change **commit by commit** from
its base: what `ATOMOS_AFFECTED_BASE` names; else, on a branch ahead of
`develop` -- a block's commits, or QA's stack of blocks -- the commit
where the two part; else `HEAD` where the index has changes, and `HEAD~1`
where it has none, whatever the working tree holds besides. Each commit
after the base, along the first parents, that changes a place the rules
compare, and the index last, is judged against the tree just before it,
read from Git's objects as the index is -- a merge is one step against its
first parent, so a line is rebased onto its base, never merged into it --
(`atomos_conformance::check_history`; archreview-r47 R47-3): a breach a
commit adds is found though a later commit of the change takes it out, and
a line of many blocks is judged block by block, not by its sum; what an
earlier commit took out, or left unread -- a list whose declaration does
not read, a ledger that does not read as one -- and a later one puts back
is judged against the base, though a figure summed over lists stays
bounded by what the tree before reached as Git holds it. Beside its
commits, the change's last tree is judged against its base as one commit:
a way through a weakened tree in between -- a list broken, emptied or
moved by one commit and put back by another -- leaves no more than one
commit with the same result could. The owner's grants are read in the **base**,
never in a commit of the change, and a grant the base's list already cites
grants nothing more. A tree before a step that holds nothing the rule
compares -- no declared list of `ci/`, no ledger of the quarantine --
gives no verdict and fails, but for the one commit that introduced it,
named in the rule and said as a `NOTE`; at the history's start, a
repository with no commit before its first, there is nothing to compare.
The lint's verdict names the base and every step it judged.

**C-LISTS-2** (class B, stage 1) compares each step of the change with
the tree before it.

Rows are matched by subject, each base row to one row of the change. A
breach whose subject the base's list has not -- one added, one swapped for
another, one written twice -- fails, unless it takes the place of a base row
gone with every other column the same: a file renamed keeps its day, its
row, its grant, its reason and its keyed columns. A debt's last day moved
later, dropped or written as no day, a debt tied to another roadmap row, a breach made data, a
list of exceptions declared data, and, in a `# whole:` list, a keyed column
changed or dropped (a row without
`lines:` excepts the whole file) fail; and so does a crate's figure of a unit risen, summed over every
list that counts that unit -- the coverage gaps' and the machines' lines
together, so that lines moved from one list to the other, or from file to
file of one crate, are no rise; a file a `# whole:` list excepted whole and
now counted line by line is narrowed, no rise. Each stands only by the
owner's grant beside it: a question settled in the **base's**
`docs/QUESTIONS.md` -- a question the change writes and settles itself
grants nothing (§15) -- that names the list by its path, `ci/<name>.tsv`,
and that the base's list cites on no row: a grant is given for what it
comes with, and a figure rises by no more than the granted rows rose by. A list the tree before has not is new as a whole -- a new
check lists its breaches as debts (decision 0279 §6) -- and only its grants
are asked for. A debt whose columns go is paid, no breach made data, only
where its list's own rule proves from the step's tree that the breach is
over: for `ci/generated.tsv`, that every file of the row carries the mark
as C-GENERATED-1 reads it -- a proof that is the rule's own function, never
a word of the row; a list without one holds a debt made data as before.

What a list may do is judged by the **base's** declaration, never by the
change's alone: a list that declares no longer a figure, a keyed column or
the `# whole:` line its base declares has its rows read by the base's
declaration all the same -- a figure redeclared as a name still counts to
its crate's sum, a `# whole:` dropped with its column still holds the rows'
keyed columns -- and the change fails. A column is renamed or dropped
openly: the new declaration with the owner's grant on a row of the list,
as for any widening.

One list is outside these rules while the owner decides it: the rows of
`ci/coverage-gaps.tsv` (F-C3), whose figures only fall all the same. A list a program of the workspace writes -- `ci/continuous-jobs.tsv`,
`ci/fuzz-crashes.tsv` and `ci/mutants-survived.tsv`, written by `cargo xtask
continuous import` -- is judged as the data it wrote, not as a list kept by
hand: its rows need no reason and admit no breach of their own, and its
figures only fall per crate all the same. `.cargo/mutants.toml`'s exclusions are equivalent mutants, each with
its reason: data, outside `ci/`.

A register of the product's own Rust that admits breaches -- what the
code does not yet do of the cryptography standard,
`atomos_cryptography::policy::Status::Planned`, and what a configuration
says that nothing builds, `atomos_config::unbuilt::PARTS` -- gives each
row its debt, and the owner's grant where one widened it, as typed fields
of the register's own type (`until`, `row`, `granted`), and its crate's
test writes the register into a list of `ci/` --
`ci/cryptography-planned.tsv`, `ci/configuration-unbuilt.tsv`,
`@generated` and written again by `cargo xtask bless` -- and fails where
the two differ. These rules then hold the register as a list of
exceptions kept by hand, not as data a program wrote, against the base
read from Git's objects as every list is: the Rust is never read a second
way, and a row added, dated later or tied to another roadmap row stands
only by the owner's grant that the register's row cites.

### The quarantine of flaky tests (C-QUARANTINE-1, C-QUARANTINE-2)

`ci/quarantine.tsv` is a list of exceptions in this grammar (§7a rule 15;
decision 0259 §9, Q-643): a row is a test -- named in one `test` column by
the lists' one identity, `<crate>/<lib|bin|test>/<target>/<full name>`
(`atomos-files/test/window/browser::tests::a_window_opens`, a library's
unit tests `atomos-files/lib/atomos_files/...`), the target as cargo names
it -- and its failure's signature in normal form (the panic's file and
line, its message's first line, numbers as `<n>`, hashes as `<h>`, paths
as `<path>`), with `failed:` and `runs:` as measured under one
`condition:`, `captured:` the commit the proof ran on and two captures of
it that differ in outcome, `owner:` the lane that mends it, `entered:` its
day, and a debt's `until:` and `row:`, read by the lists' one core as
every list's debt is (archreview-r50 R50-9(a)). The driver knows a failed
test by the same identity: the runner writes into each step's recording
the target cargo built each program from, as cargo's artifact messages
name it, never guessed from the program's file, whose name a crate's
library and its main binary share. Its bound is seven days, the list's
own: its last day is the seventh after it entered (decision 0358). It is
the one list of chance reds: a red a gate is to pass over is on it or is
red. `ci/quarantine-entries.tsv` is its
ledger, data that only grows: every row ever entered, by its test and
cause.

**C-QUARANTINE-1** (class P, stage 1, `atomos-conformance`): a row that
does not read -- a test that is no such identity, or the former columns
crate, target and test, which are refused, never read (decision 0082) --
that is not proven -- failed at least once and less often than it ran, a
commit and two distinct captures -- that has no owner, no debt of its
form, an entry after today or a last day other than its seventh, a
signature not in normal form, or no row of the ledger fails; the ledger
holds one row a cause; and commit by commit, a ledger row taken away or
changed, and a test entered a second time for a cause the ledger before
holds -- a cause being
its file and message without the site's line, so that an edit that moves
the test makes no new one. **C-QUARANTINE-2** (class S): a test of security is
never in quarantine -- the vault and its keys, the keyring and the Secret
Service, signatures, updates and their rollback floor, boot, login,
permissions with polkit and confinement, the firewall: a closed set of
crates, test programs and modules, each with its reason. A test of that
set is admitted only where its `Verifies:` trace names requirements of
`docs/specification/` all outside the security characteristic; a missing
trace refuses it, and so does one not read whole -- a `Verifies:` list that
runs on past its line, or a documentation a macro writes -- since an id
unread may be security's. Every other test is held alike, by its registry
class -- the requirements it verifies: refused where its trace names a
requirement of the quality `security` (the specification's Quality column,
`security.<sub-characteristic>`) or an id of `REQ-SEC-` or `STD-SEC-`, and
where its trace is not found or not read whole, since a class unread may
be security's (decision 0358).
The driver judges only rows that passed that refusal -- its type,
`Admitted`, is built by `quarantine::admit` alone -- and of them only those
whose proof's commit is of the base's history, a tree without the change;
a row it passes over it says. A row may cite `granted: Q-643`, the owner's standing
grant for this list alone, which C-LISTS-2 honours on every row of it,
because C-QUARANTINE-1 proves its conditions on the same row; every other
grant is given once.

**Enforcement:** the script itself. Stage output follows §6: a failure names the
stage, the file, what was expected, and what to do about it.

## §11 Licence

**What atomos writes is Apache-2.0**, uniform, with no dual-licence
construction (the owner, 2026-12-23, D-20261223-0532); the one part that is
not -- the atomos Desktop's ports of GNOME, GPL-3.0-or-later because what
they derive from is -- is described below ("The atomos Desktop's licence
boundary"). MIT was ruled out because it lacks the patent grant that
matters in an enterprise setting. And Apache-2.0 joins every licence a
program of atomos's can carry, the GPL, version 3, among them, so that
atomos's own code never stands between a program and the best library.

**What atomos links may be under any licence whose source is open**,
copyleft linked into atomos's own programs included: the best solution is
chosen whatever its licence, and a program's licence follows what it links
(the owner, 2026-12-23, D-20261223-0809-6, "any licence is fine as long as
the source is open; the bzip2 licence is allowed"; and 2026-12-24,
D-20261224-1329-2). The reasoning this paragraph gave before -- GPLv3 kept
out of atomos because its anti-tivoization clause aims at signed images
and keys sealed to a TPM -- is answered the way the desktop answered it
(decision 0103): section 6 of the GPL, version 3, asks for the installation
information of a *User Product* of whoever conveys one, and atomos conveys
no images -- an operator builds and signs their own, with keys of their
own, reproducibly from this repository. What section 6 asks of an operator
who sells sealed devices carrying a program under the GPL is that
operator's to answer, and the manual says so where it documents the
program's module.

Every licence is classed by how far its terms reach into the program it is
part of, in one table -- `atomos-ci`'s `deps::licences`, which
`deny.toml`'s list is word for word, and which excepts no crate:

| Class | What it asks of the program | Licences |
| --- | --- | --- |
| permissive | its notice kept | 0BSD, Apache-2.0 (with or without the LLVM exception), BSD-2-Clause, BSD-3-Clause, BSL-1.0, bzip2-1.0.6, CC-BY-4.0, CC0-1.0, ISC, MIT, MIT-0, NCSA, Unicode-3.0, Unicode-DFS-2016, Unlicense, Zlib |
| weak copyleft | the source of its own files or library, and, linked statically, what relinking it takes; the program keeps its licence | CDDL-1.0, EPL-2.0, LGPL-2.1 and LGPL-3.0 (`-only`, `-or-later`), MPL-2.0 |
| strong copyleft | the program as a whole is conveyed under it, with its corresponding source | AGPL-3.0 and GPL-3.0 (`-only`, `-or-later`), GPL-2.0-or-later, CC-BY-SA-4.0 (whose ShareAlike reaches every adaptation, and which joins the GPL, version 3, alone) |
| incompatible | none can carry it | GPL-2.0-only and CC-BY-SA-3.0: neither Apache-2.0 nor the GPL, version 3, can be joined with them |

A licence missing from the table is added with its class, whether the GPL,
version 3, takes it in (the Free Software Foundation's list of
GPL-compatible licences), and its line in `deny.toml`; one whose source is
not open has no class. Identifiers are read as SPDX writes them, the
list's deprecated `GPL-2.0` as `GPL-2.0-only`; an exception (`WITH`) is
classed with its licence, one entry of the table. Of an expression with
alternatives a program takes the one of the least reach -- `MIT OR
GPL-2.0-only` is MIT. A crate whose manifest states no expression, only
its licence files, has the expression they say written in `deny.toml`'s
`[[licenses.clarify]]`: without one no program's licence can be computed
over it, and it is refused.

**A program's licence is computed, and declared where it changes.** The
`deps` stage follows each program along its normal dependencies, every
feature on and every platform -- what any build of it could link --,
procedural macros, a build script's and the tests' dependencies being in
no program, and takes the alternative of each package's licence that asks
the least of it. Where strong copyleft remains, the program is conveyed
under the GPL, version 3 (Apache-2.0 joins no earlier one, and
GPL-2.0-or-later is taken under version 3), Affero where a part is
Affero's, `-only` where a part allows no later version (CC-BY-SA-4.0
among them); everything else it links must join that licence. A program
conveyed under another licence than its crate's own says so in its
manifest, `licence = "GPL-3.0-or-later"` in its `[package.metadata.atomos]`,
and declares none otherwise; the
`deps` stage holds the declaration to what the graph says, and the
licence's text to its file in `LICENSES/`. So a library
crate of atomos's that many programs link takes copyleft code only in a
commit that changes the manifest of every program whose licence changes by
it, and the stage's report names each program that links copyleft code
beyond its crate's licence: its licence, and the packages of that code,
whose source goes with it.

**Two licences that cannot be joined in one program are refused by name,
with the way out**: GPL-2.0-only in either graph, the workspace's or the
fuzz targets', a build script's, a procedural macro's and the tests'
dependencies included, as `cargo deny` refuses it over both (take a
release under GPL-2.0-or-later, another crate, or the authors' grant of a
later version), CC-BY-SA-3.0 and a licence the table does not class
likewise, and, in a program conveyed under the
GPL, a licence the GPL cannot take in -- CDDL-1.0, EPL-2.0 (take another
crate for either side), said once for each package with every program it
is linked into.

**How such a program is passed on.** Its licence is marked in its
manifest -- the one place it is shown until the bill of materials carries
it (roadmap M4.75, distribution licences) --; the Debian package's
copyright file names
every crate a shipped program is built from with its licence and its
licence's text (`ci/debian-copyright.py`, decision 0069), and the manual's
third-party notices what the manual carries. Its corresponding source is
offered as the GPL, version 3, section 6(d), allows, from a designated
place: the commit the program names (decision 0068) in the public
repository, and the crates its lock pins, each on crates.io by the
checksum the lock records. A program under the Affero GPL that people use
over a network offers them that source as well (its section 13). Not
written yet: the directions next to the program that section 6(d) asks
for; the bill of materials naming each program's licence; the C library a
`-sys` crate links, which the computation does not read -- only what
Cargo resolves counts, so Debian's copyright file of that library is read
by hand until it is --; and a file inside a crate under another licence
than its crate's (CC-BY-SA-4.0 icons and help pages of a port, an
AppStream file's CC0-1.0), named in its `ATTRIBUTION.md` and not computed:
a program that links such a CC-BY-SA-4.0 file is conveyed under
GPL-3.0-only, which the stage cannot see and its crate's attribution says.

The manual's toolchain needs no exception any more: mdBook, MPL-2.0, and
Font Awesome's icons, CC-BY-4.0, which it writes into the built pages, are
on the list (decision 0070, amended 2026-12-24). The published manual
carries mdBook's files unchanged under MPL-2.0, with where their source is,
and credits Font Awesome on a page of third-party notices (Q-407).

Every source file — Rust, the scripts, the hooks — carries the licence header.
Documents and data do not; the licence covers them as part of the repository.

### The atomos Desktop's licence boundary

**One part of the repository is GPL-3.0-or-later** (the owner's decision of
2026-12-18, by voice: the GNOME desktop rewritten in Rust as a port of
GNOME, read from its code; the licence chosen by the coordinator within the
owner's allowance, [decision 0103](docs/decisions/0103-the-desktop-s-licence-boundary.md)).
A port of GNOME's code, interface definitions, assets or translations is a
derivative work of GPL software and carries the GPL whatever this paragraph
says; and this repository is mirrored publicly every ten minutes, so a port
is published the moment it lands. So **every crate of the atomos Desktop that
ports or derives from GNOME is licensed GPL-3.0-or-later from its first
commit**, as its manifest's `license` says, and **the rest of atomos stays
Apache-2.0**. What atomos writes for the desktop without deriving from
GNOME -- the kit every app is built on (`atomos-desktop-kit`), its test
harness (`atomos-desktop-testkit`) and the message catalogues
(`atomos-gettext`) -- stays Apache-2.0, so that the boundary is no wider
than the port.

- **What links a port is conveyed under the GPL.** A GPL crate may depend
  on atomos's Apache crates -- Apache-2.0 code may be combined into a GPLv3
  work -- and, since D-20261224-1329-2, an Apache crate may depend on a GPL
  crate: its own files stay Apache-2.0, and every program that links it is
  conveyed under the GPL and declares so, as above. (Until 2026-12-24 no
  Apache crate could reach a GPL crate by any edge, decision 0103.)
- **Every file says its licence.** A source file of a GPL crate carries
  `SPDX-License-Identifier: GPL-3.0-or-later`, every other the workspace's
  Apache-2.0, as its crate's manifest publishes it -- the `lint` stage's
  rule of §11 reads the licence from the manifest, a fuzz target taking that
  of a crate of another licence it feeds; the texts are in `LICENSES/`,
  one file per licence by its SPDX identifier (`LICENSE` at the root stays
  the Apache-2.0 text the repository is known by); a file under another
  licence than its crate's -- an AppStream file's metadata, CC0-1.0 --
  names it in the crate's attribution.
- **Every GPL crate says where it comes from**: an `ATTRIBUTION.md` beside
  its manifest names the upstream project, the version ported, its authors
  as upstream lists them, its licence, and what was taken -- code,
  interface definitions, assets, translations -- and what was left out.
  The program's about dialog names its origin too. GNOME is a trademark of
  the GNOME Foundation: it is named as the origin, never in a product name
  (the product is the **atomos Desktop**, its apps keep their generic
  names).

**Enforcement:** the `deps` stage's graph job (`atomos-ci`), on what
`cargo metadata --all-features` resolved from the locks of both workspaces:
`deny.toml`'s list held word for word to the licence table, and no crate
excepted from it; a member licensed anything but `Apache-2.0`,
`GPL-3.0-or-later` or both (the fuzz targets, one of which feeds a GPL
reader); a package whose licence has no alternative on the list, or that
states none and is not clarified, said with its way out; two licences one
program cannot join; a program conveyed under another licence than its
crate's without its declaration, or with one the graph does not call for;
a licence a crate or a program is under without its text in `LICENSES/`;
a GPL crate without its `ATTRIBUTION.md`.
`cargo deny` refuses a licence off the list over both graphs. The
`contract` stage's header check holds every source file to its crate's
licence.

## §11a What ranks above what

Two orderings govern every trade-off in this project, and stating them plainly
is what stops each one being re-argued per pull request.

**First, and never traded away: correctness, stability, integrity, security.**
No optimisation, no convenience and no deadline justifies weakening any of them.
When one of them is on the table, the discussion is over.

**Second, and genuinely important: the time it takes to generate an image.**
Build time is not a nice-to-have to look at eventually. It is a standing
engineering goal ranking immediately behind the four above and **ahead of
everything else**. Design decisions are expected to account for it, performance
regressions are expected to be noticed and justified, and opportunities to
reduce it are expected to be pursued rather than deferred.

The ordering is what makes this workable:

| When build time conflicts with | Build time |
| --- | --- |
| Correctness, determinism, integrity, security | **loses**, every time, without discussion |
| Elegance, convenience, a preferred abstraction | **wins** |

A build that is slow enough to discourage running `--test` costs security
indirectly, which is the argument for the second rank — not speed for its own
sake.

## §11b The surface is curated, not configurable

For everything atomos runs itself — the resolver, the DHCP server, the time
service, the proxy, the firewall — **the configuration exposes only the options
we have tested, and only the combinations we have tested.**

This is stronger than refusing unsafe settings, and the difference is the
point:

| | |
| --- | --- |
| Refusing an unsafe setting | The setting exists; a check says no. The check can be wrong, forgotten, or argued with |
| **Not exposing it** | There is no field. The configuration cannot express it, so nothing has to catch it |

**Anything internal that is not deliberately exposed is not merely
unconfigurable — it is unreachable.** No escape hatch, no passthrough block, no
"advanced" section. A configuration that could express a state we do not test
is a configuration whose guarantees stop at the tested edge without saying so.

The cost is real and accepted: somebody will want a knob that is not there. The
answer is to add it deliberately, with its tests and its documentation, not to
provide a way around the schema. Where that answer is "no", it is a design
conversation (§12), not a flag.

**The atomos Desktop's surface is bounded by GNOME's** (Nick, 2026-12-23
02:51, D-20261223-0251-3; his measure at 03:09: no more customisability
than GNOME has). One tried and tested desktop with few settings: a
setting exists where people really differ -- their language, their
keyboard, accessibility, their hardware -- never for taste in the desktop
shell's form, and of the look only the background picture can be set
(07:42, D-20261223-0742). What GNOME offers, in its Settings and in its
apps' own preferences, is the upper bound, never a list to fill. There
are no replaceable parts of the desktop shell, no themes and no extension
points for it. Where the atomos Desktop differs from GNOME on purpose,
it does so by a decision, never by a setting: the dock holds every app
(07:42). The desktop's rulebook applies the bound to each change
([its R1.8](docs/desktop/rules.md)).

**A choice of what an image carries is offered only where it makes sense
and costs no extra work** (the owner, 2026-12-22 20:19 and 20:21,
D-20261222-2019), for everything that lands in an image. The default is
already the best there is -- in security and in performance -- so nobody
has to choose anything. A part becomes one to take or to leave out only
where people really want it apart and it is no work and no acrobatics for
atomos: it is already a root of the one graph of what an image carries
(decision 0264), so that leaving it out is leaving a root out and nothing
else. What belongs together comes or goes together -- a part brings what
it needs by its need edges, never as a second choice -- and a choice is
never offered between parts that depend on each other, so that the
variants stay few. A set of parts is chosen as a whole, and a part added
to atomos reaches whoever chose the set by itself. *The example:* the
atomos Desktop's applications (roadmap M22.298). A desktop takes every
application by default, the atomos Desktop Utilities whole; `without`
leaves some out, an application atomos adds later still coming;
`applications` names the ones taken alone. The Clocks bring their alarm
service and the broker that wakes the machine, Files its thumbnailer --
never named. The session itself -- the compositor, the Secret Service,
the Settings -- is no choice: no desktop works without it.

**Enforcement:** structural. A field that does not exist needs no check, which
is the whole argument. What review has to ask of every new option is the
inverse question: *which combinations does this create, and are all of them
tested?* The desktop's bound is a check: each new setting is a key of an
app's schema or a row of Settings. Every key has its row in
`docs/desktop/settings.tsv`, which names the way people differ it serves
and the GNOME key it matches -- pinned, as each port's upstream has it, in
`docs/desktop/gnome-keys.tsv` -- or the record that allows a key GNOME
does not have: an accepted decision, a roadmap row or a settled question.
The `lint` stage's rule R1.8 fails a key without its row, a row without
its key, a GNOME key the pin does not hold and a record the tree does not
hold as accepted (the rulebook's R1.8). The rows of Settings, whose GNOME
match is a row of GNOME Settings rather than a key, are not read by the
rule yet (roadmap M22.407, after settingsscope).

## §11c The home zone: one place per thing

Every thing has exactly **one** place where it is created, declared, and its
behaviour described. That place is its **home zone**. Everywhere else in the
configuration, the thing is *referenced* by name and nothing more.

A network is created under the project's `networks`, with its address range and
its VLAN; a machine's file says it is on it, and its role there. A firewall rule
mentions it by name. A WireGuard block joins one by name.
None of those may bring one into being, and none of them may say anything about
how it behaves.

| Thing | Home zone | Everywhere else |
| --- | --- | --- |
| A network | `networks` | A name |
| A user | `users` | A name |
| A storage pool | `pools` | A name |
| A secret | The vault | `vault:<entry>` |
| A variable | `variables` | `${name}`, in a value of the project's file and of its machines' files |

**A variable is the clearest case of the rule.** It is declared once, as an
entry of the `variables` list of the project's file or of a machine's file
-- not in the module that happens to want one first -- and from there it may
be used in any value of another block's field, in a value a third module
reads; a project's variable in every machine file of the project as well.
The list is the home zone; every `${name}` in a value is a reference, and a
name declared in both the project's file and a machine's is refused, naming
both lines, as a second home would be. A key is never a reference. A file
template (decision 0275) is Jinja's and is to get the values another way;
people's own file templates are not built yet. A module that owned the
concept would be a module every other module had to know about.

**The files have homes too** (decision 0282's layout, 2026-12-25; the
owner's word of 2026-12-22 20:23). Every key of the language is written in
exactly one home: the project file's top for what holds for every image,
once; a site for a fact of a place; a machine's entry for where an image
stands and how many there are; an image file for what one build is and
does. What differs between devices installed from one image is an
installation fact, and people are runtime data. No project value is a
default that an image file overrides (Q-518). A new key takes its home
from the layout's table before it takes a name, and the table names the
home of every key a decided brief adds. **Enforcement:** the homes are the
reader's types (`Project`, `Site`, `Entry`, `ImageFile`), so a key written
in another home is refused at its line, and `atomos_config::layout` names
its home from those types; `tests/layout.rs` holds the layout's table to
them.

**What is written and what is assembled are types apart** (C-SCHEMA-1). A
person writes a project file and an image file; each is read into a type of
its own (`project::Project`, `project::ImageFile`), and what atomos
assembles from them -- `schema::Config`, a machine's `Network` -- derives no
`Deserialize`, so nothing reads it from text and no second dialect of the
language can grow. A
test writes the two files, or a machine's file read as the one machine of a
project that declares nothing else (`project::alone`); never a third shape.
**Enforcement:** the types; and the conformance rule C-SCHEMA-1 (§11c,
class C, `atomos-conformance`'s `reached`) reads the reader's source from the two
written types and the variables, which either file's reader reads alone
before the rest of the file can be read, and fails a type read from text that
none of them reaches, and a field read by serde's `deserialize_with`, `with`
or `flatten` rather than by its type, whose shape the schema registry takes
(decision 0320); and every way a field could pass undescribed and still
compile, reading every description in `atomos-config`: a struct read field
by field shaped as one value, and a description that destructures its type
with `..` or not at all, binds a field serde reads to `_` or to another
pattern than its name, or binds it and gives it to no `Field::of`.

The rule removes a class of question rather than answering it. A block that
could *either* reference an existing thing *or* create a new one has to say
which, needs the creating fields to be optional, and leaves every reader asking
which mode a given file is in. Once creation lives in one place, the fields that
belong to creation live there too, and a reference is always just a name.

**Referencing is unrestricted.** Declaring is what belongs in one block;
*using* what was declared belongs wherever it is used, and no block is closed to
a name. A service user is declared under `users` like every other account, with
one line saying what kind it is, and the kiosk that runs as it names it under
`kiosk.user`. Both halves follow from the same sentence: the account comes
into being in the accounts block, and the service refers to it.

It also gives contradictions somewhere to be found. Two definitions of one thing
are two entries in one block, which is a check over a list; two definitions
spread across two blocks is a check over a cross-product that nobody writes.

**Enforcement:** the schema, and the coherence level. A reference to something
no home zone declares is refused, naming what was declared. A block outside a
home zone carrying a field that belongs to creation is a schema error, because
the field is not there to write.

### A block may require what another declares

**A module may presuppose settings that another block declares**, and that is a
rule for every module, not a habit of one. What it presupposes falls into two
kinds, and the module's page names both:

- **A requirement** is a reference the block cannot do without — the kiosk's
  user, the backup target a machine's `backup` sends to. The block names it, and the
  check step refuses the block when the reference is missing or names nothing a
  home zone declares: at the reference, saying what to declare and where.
- **A fallback** is a setting the module takes from where it already lives when
  the block says nothing — the kiosk speaks the machine's locale and types on
  the machine's keyboard. It is read from that one place, never copied into a
  field of the block's own, so changing the place changes everything that falls
  back on it.

A requirement is never filled in silently and a fallback is never a second
place for the same thing: the first would be a decision nobody made, the second
a contradiction waiting to happen (above).

### A VLAN id is a property of the network, not of the wiring

**Every internal network declares one.** Not guessed, not derived, not invented
by the installer: the check step refuses an internal network without a VLAN id.
Two machines on the same network have to agree about that number — it is what
the switch between them is configured with — and the configuration file is
where they agree.

Whether *this* machine's port carries that network tagged or untagged is a
different question, and it is a hardware question: the installer records it
against the machine in front of it (§14, and the Q-034 shape). So "untagged
here" is not the absence of an id; it is a port that was assigned without the
tag.

**An external network may declare one and often must.** It can be the native
VLAN, one this project chose, or — with PPPoE — a specific id the provider
insists on, which is VLAN 7 at most German ones. The asymmetry with internal
networks is deliberate: an internal network's id is *ours* to decide and
therefore always written down; an external one's is somebody else's, and
sometimes there is nothing to write.

**One native network per port, and any number of tagged ones on top.** Every
physical port carries exactly one untagged network — that is required, not
optional — and further networks may be tagged onto the same port. That is what
lets a multi-port machine put the uplink on one socket and trunk the internal
networks onto another, and it is a rule the installer enforces when it assigns
ports rather than one the configuration can express. **One exception, the
provider's line** (Q-121): a socket that carries only PPPoE sessions, each
tagged — VLAN 7 on the modem's port — is named after the first of them and
carries no address of its own.

## §11d atomos's own services always work

The services atomos runs to do its job — the resolver, the DHCP server, the time
service, the keyring — are **infrastructure, not content**. They are a documented black box: the configuration says what the
operator wants, and atomos is responsible for the machinery that delivers it
working.

The operator cannot misconfigure them into failure, because the configuration
has no way to reach them (§11b). They are not weakened by a user-facing setting
either: what keeps them working is atomos's own business, not the operator's.

**What the operator expresses in the configuration is their own business, and it
is considered as a whole.** Not a set of ports and processes to be assembled —
"this application, reachable from there" — with atomos deciding what that
requires.

### A service that hangs is found

**Every long-running service of atomos's own is a notify unit with a
watchdog** (Nick, 2026-12-24 14:34, D-20261224-1434-20: hanging services
and slower starts are reported; learned from systemd, whose own daemons
run so: `systemd-networkd` as `Type=notify-reload` and `systemd-journald`
as `Type=notify`, each with `WatchdogSec=3min`; archreview-r43). A
service that stops answering while its process lives is found by nothing
else: the health checks see a unit that runs. With a watchdog the service
tells systemd at each turn of its loop that it is alive, and systemd ends
it past the bound and starts it again as its unit plans, a restart the
health checks report and no repair of a departure (§11e). A few of
atomos's services do so today -- the ingress, the kiosk, the reflectors,
the node's journal agent and the power service among them -- and the
others do not. The unit builder's `watchdog` is optional; the rule makes
it required for every long-running service of atomos's own, so that one
without cannot be written. **Enforcement:** review: until 05-servicehangs,
which has the unit builder write the watchdog for every long-running
service of atomos's own (decision 0279's class C).

### The boundary

Infrastructure is not sacred. An operator who **actively** writes a rule that
disables an internal service gets that rule: atomos does not silently sweep it
away, because a configuration that says one thing and does another is worse than
one that is wrong (§6a).

But it cannot pass in silence. **The check step, or at the latest the test step,
must report it**, naming the internal service, the rule that breaks it, and what
stops working. An operator who meant it proceeds; one who did not finds out
before the machine does.

The difference from §11b is the direction. §11b is about what the configuration
*cannot say*. This is about what it *can* say and what must then be reported
rather than absorbed.

**Enforcement:** the check step derives the reachability of atomos's own
services from the network roles and the firewall matrix, in both directions, and
the derived expectations assert them at L3. An internal service that the
configuration has made unreachable therefore fails a claim rather than
disappearing quietly.

## §11e Departures from the plan are reported, never repaired

**atomos always detects and warns when a machine's actual state departs
from its planned one, and never repairs a departure by itself** (Nick,
2026-12-23 04:23, D-20261223-0423-2: "simply doing things by itself is
too dangerous", translated from his German). Such a departure is a
*deviation*, the word every name and record uses (the glossary; his
04:23, D-20261223-0423-3). The plan is what the project says and its
build made: the images, the configuration, the disks and pools it names.
A departure -- a disk replaced by hand without its boot side is his
example -- is found, analysed and reported, and what mends it is a
command a person starts, never a program that decides on its own. A
lasting departure is grave (04:21, D-20261223-0421, and 04:22,
D-20261223-0422): a machine that differs from its project unseen is a
machine nobody manages any more. This is §11d's rule seen from the
machine's side: what was not planned is said, never absorbed.

**What runs by itself is what was planned and decided to.** Each such act
is the owner's decision, says what it did, and is part of the plan, not a
repair of a departure from it. The list is closed; a further case is his
to decide, and is added here:

| What runs by itself | Decided |
| --- | --- |
| ZFS heals a block from its second copy | 04:23, with the principle |
| A hot spare the project names is taken into use, and reported | 04:23, with the principle; 05:21, D-20261223-0521 |
| A staged update is applied, and rolled back after a start that failed | 04:23, with the principle |
| The boot partition heals itself, by one proper and thoroughly tested method, and every healing is reported | 04:28, D-20261223-0428 |
| "A virtual machine's disk repairs small damage by itself at start and logs it" | 07:00, D-20261223-0700 |
| A restart restores the network's plan after a change by hand, which needs an administrator's rights and is allowed; nothing watches in between to restore it, and whether watching is worth it is being evaluated | 06:59, D-20261223-0659-5 |

What a person starts is no act of the machine's: whoever types
`fsck -a` has agreed to its repairs (07:00, D-20261223-0700). Nor is a
service's restart after it failed, which its unit plans, a repair of a
departure: the service is planned to run, and the restart is part of
that plan, as the device admission's is (06:24, D-20261223-0624).

**One self-repair stands that was never decided:** before the ESP is
mounted, PID 1 forgets the names a power cut left on it in the middle
of a rename, and removes stray staged UKIs, and says so only in the
journal (`atomos-init`, `machine_id.rs`, under [decision
0067](docs/decisions/0067-atomos-writes-its-own-updates.md)). It is put
to the owner (archreview-r28 R28-5) and goes with the boot set's one
writer of the ESP (bootheal, 63-espwriter).

**One function finds deviations, for one machine as for a fleet** (Nick,
2026-12-23 04:23, D-20261223-0423-3). The machine compares its plan with
what is, itself. A single machine shows its deviations through the
atomos tools (`atomos status`), a fleet in its dashboard (Grafana), both
read from that one source.

**Enforcement:** a deviation has one type, `atomos_status::Deviation`
(roadmap M17.43): its subject, what is wanted and what is, since when, the
project's line that wanted it and its severity; review: until the
detectors that emit it -- 03-nodestatus and 03-metricnames, which export
it, and 05-statusproject, which fills the planned side from the project --
each say what they find through it, and every view only renders it; and,
for the list above, review: until
01-programmanifest, whose description of a program names the act it may
do unattended, so that a program acting unattended without one cannot be
built (decision 0279's class C).

## §12 The hardening maxim

This is the most important substantive paragraph:

> **As secure as is sensibly possible everywhere — kernel, operating system,
> services, network — but never so far that legitimate function or development
> work breaks.**

It follows that:

- **Hardening is not switchable.** There is no flag, no environment variable,
  and no YAML field that loosens it. The few opt-outs the owner decided — NTS
  and DNSSEC — are single named fields, never a mode, and every build that
  uses one warns (below).
- **Hardening is the default, not an option.** Opening something up must be
  explicit and named. The default is closed.
- Where hardening breaks a legitimate function, the trade-off is **documented
  and argued**, not silently loosened. The argument goes into the documentation
  as a paragraph, with its reasoning.
- Every deliberate relaxation is a **named exception under §15**, never a quiet
  omission.

### Everything is closed, and single things are opened

The default state of an atomos system is the maximally secure one: the firewall
blocks everything, and every system service runs with the whole hardening
baseline. Security is then taken away **in single, named points** — this port,
from this network; this directive, for this service; this device, for this
daemon — and never wholesale. There is no "relaxed mode", no profile that
loosens a set of things at once, and no switch whose effect a person has to
look up.

The difference matters because of how the two fail. A single opening is
visible, reviewable and attributable to the line that asked for it. A mode is a
decision somebody made once, for reasons nobody wrote down, about things they
did not enumerate.

### Forbidden, or warned

The owner's line (Q-220, 2026-10-18). **Forbidden** is what atomos can always
avoid and what is never right; **warned** is what an operator may choose
knowingly, and every build that does says so (§6a).

| Forbidden | Warned |
| --- | --- |
| SSH with password login, for any account | DNSSEC turned off by its field |
| Plaintext logins — telnet, FTP and the like — as services atomos writes | No Secure Boot keys |
| Plain NTP for the machine's own clock (Q-243), and unvalidated DNS without the explicit opt-out field | Persistent data without a pool |
| TLS below 1.3 wherever atomos writes the TLS | |
| A kiosk running as root | |
| A service the configuration declares running as root | |
| An unsigned package | |

What is insecure or unsupported and on neither list is forbidden. **NTS is
always on** for the machine's own clock, and has no field (Q-243); **DNSSEC is
on by default**, and only its explicit field turns it off.

### What is exposed is encrypted

The owner's rule (2026-10-18), as Q-183 and Q-200 settled it:

- **What the internet reaches is judged by risk** (Q-336, Q-338, amending
  the rule of 2026-10-18 that only SSH, HTTPS and WireGuard went unwarned):
  the internet is a network like any other, and only exposure that has no
  business there -- DHCP, DNS, NTP, databases, administration interfaces --
  warns, saying why. What it reaches is one list,
  `atomos_config::openings::internet_reachable`, which the build's summary
  says (`exposure`), the risk analysis weighs, and the scan from outside
  holds the running machine to -- each of it a scanner can see answer
  (`Opening::answers_a_scanner`, which says why the rest cannot be).
- **Whatever the configuration exposes is encrypted by default**, with a
  certificate of the internal CA where nothing else is chosen, and plaintext is
  redirected to the encrypted port where that can be done. Exempt by protocol:
  DHCP, DNS (with DNSSEC), NTP (with NTS).
- **atomos's own SSH, WireGuard and NTS are known to be
  encrypted**; the configuration declares no service of the operator's own
  (F12).
- **Security is tested from outside as well as inside**: every port from every
  network, the protocols on them, and the traffic of a test run looked
  through, on the user's side as on ours. **Enforcement (STD-SEC-52,
  STD-SEC-59; class P):** `firewall:answers/<network>`, from the prober's
  namespace on each network -- on one the internet reaches into, the scan
  from outside -- finds open exactly the openings listed there that a
  scanner can see answer, every TCP port and the UDP ports a scanner can
  tell answering asked (SSDP's and NAT-PMP's among them, so that no
  port-mapping service answers unlisted), made from `internet_reachable`
  for every configuration (class C), which the ruleset the image loads
  accepts on a network the internet reaches into, and nothing else (class
  P, atomos-modules' firewall test);
  and `traffic:encrypted` classifies every flow of the machine's own in the
  run's capture of its cards: each is an encrypted or authenticated protocol
  (TLS, SSH, WireGuard, NTP with NTS), or a row of the table of a link's own
  protocols that cannot be encrypted
  (`atomos_config::expectations::traffic::Clear::LINK`, each row with its
  reason), or a row of the protocols §12 exempts (`Clear::EXEMPT`: names
  answered by the machine's validating resolver, the time answered to a
  client that asks without NTS, never setting the machine's own clock; and,
  as debts that lapse on their days, names asked of a resolver the capture
  shows a joined network naming, and names asked in the clear of a resolver
  of the project's own that the configuration names, until the project's router
  offers DNS over TLS (Q-634, M5.132)), or a service the operator declares --
  anything else fails the claim, a question in the clear to a declared
  upstream among it (STD-SEC-59, Q-634). The classification names the
  row of everything it lets pass, and the run keeps its verdicts beside the
  capture.

### What a server reads before it knows who speaks

**A server parses what arrives before authentication in a process of its
own, without rights and without the credential** (learned from OpenSSH:
its pre-authentication process has run without rights since privilege
separation, and its version 10.0 moved user authentication into a
program of its own, `sshd-auth`). Every server atomos writes that
authenticates its peers splits there. The process that reads
unauthenticated bytes holds no capability, no secret and no write to
the system, so that a defect in its parser reaches nothing a stranger
could not reach by sending bytes. Only an authenticated peer reaches
the process that holds the key.

**Enforcement:** review: until M0.2 (01-standardsregistry), whose check
reads the unit graph and finds, for each authenticating server atomos
writes, the parser's unit with an empty set of capabilities and without
the credential. Its class is S (decision 0279 §2): the absence of rights
where unauthenticated bytes are read is the security property itself.

### Service to service over a socket

The owner's rule (2026-10-18): **one service speaks to another on the same
machine over a Unix socket** wherever the software can — a database above
all. 127.0.0.1 only where a socket cannot be had; no TCP listener nobody
needs.

**Enforcement:** the claims of what listens where; the warnings for the rest
are built with the catalogue ([round 14](docs/planning/round-14.md#w4--the-systems-defaults)).

### The build notices when foreign software takes one of our files

A module writes a file; a package installed afterwards replaces it; nothing
says so. That happened — Debian's `tmpfiles` rules replace `/etc/vconsole.conf`
with a symbolic link on every package install, and a keymap written into it
disappeared without a word. Every test in this repository agreed with the
module, because they all look at the tree before the next `dpkg` run.

So the build watches for it. When the package module reads the tree back out of
the sandbox, it compares what it received against what earlier steps wrote, and
a build in which a package replaced one of our files **fails** — naming the
file, the module that wrote it, and the package run that took it.

Some replacements are expected, and they are declared **in the module that
wrote the file**, because that is where somebody reading the code asks why this
path is special. A list beside the package module would be a list nobody
maintains.

The rule this enforces is §11c's: one writer per thing. What is new is that the
other writer no longer has to be one of ours to be noticed.

### A file atomos manages is touched only where the configuration says so

Whoever touches a file atomos writes — changes it, writes over it, takes it away
— stops the build: another module (§11c), a package (above), a copied file.
That is the default, and there is no switch for it on the command line. The one
way past it is written in the configuration, where the file is named, so that
it is visible to everybody who reads the file: `replaces_atomos: true` on a copy
(Q-099). It is for one named file atomos writes of its own accord; a file
another block of the configuration describes is that block's to say, and the
places the hardening lives have no exception at all — a copy there is refused
outright, naming the field that says what is wanted instead.

**Enforcement:** the run loop's one-writer check, which lets through only a
step that declares the path it takes over; the package module's check above;
the `files` module's own refusal, which names the field; and the check step,
which refuses a copy into a hardening place, in a tree as well, and a
`replaces_atomos` over a file another block's claims describe.

### Everything has a rate limit, and nobody has to switch it on

**Every service is rate limited** — the resolver, the DHCP server, the clock,
every internal service, every service a user declares, and every catalogue
template. The purpose is to absorb a million requests and a distributed flood,
and the property that matters is this one: **a single client must never be able
to trigger a limit for everybody else.** A global ceiling that one machine can
exhaust is a denial of service with extra steps, so a limit is counted per
source wherever the mechanism allows it. Where a service reads frames before
the firewall can -- a packet socket, as Kea's DHCP does -- its per-source limit
sits in XDP in front of it, only ever stricter than the ruleset and never a
bypass of it ([decision 0086](docs/decisions/0086-xdp-and-the-dhcp-limit.md)).

The thresholds sit deliberately **high**. Nothing in normal operation should
feel slow, and a limit that interferes with ordinary use is a limit somebody
will turn off — which is the one outcome worse than not having it. But there is
always a ceiling: "no limit" is not a state this project ships.

**They are on by default, everywhere, and a limit is part of the service.**
A limit is built into each internal service and into each template, not
offered as a field somebody remembers to set, and it never has to be switched
*on*. It can be raised or lowered where a service's own slice shows it must
be; it is never switched off (Q-036: a limit always exists). A service
without a limit is not a state the code can express: every opening a machine
answers on is an `atomos_config::openings::Opening`, made by one
constructor, its fields private, whose `limit` is no `Option` -- decided by what the opening is for
(`Limit::of`, an exhaustive match), with a rate and a burst that are non-zero
by type.

What a good value is belongs in the documentation of the service it protects,
with the reasoning: a number in a source file that nobody can argue with is a
number nobody will dare to change. Each limit carries its reason, and the
manual's table of them ([rate limits and
floods](manual/src/concepts/rate-limits-and-floods.md)) is generated from the
same table the firewall writes its rules from.

**Enforcement (STD-SEC-53; class C, and T for the oracles):** the opening's
type, which cannot be made without its limit; the firewall, which writes
nothing but the limit the opening carries; the manual's table, held to
`openings::table` by a golden test; and a flood oracle for every partition
of the kinds of opening -- connections, datagrams, requests counted by
hardware address, WireGuard handshakes begun -- (`atomos-modules --test
limits`, the mechanism stage): the image's own ruleset loaded where the
router is, in network namespaces of the test's own, one source flooding an
opening of each partition past its ceiling is dropped while a second source
is still answered -- and beside a flood of handshakes a second source's own
completes through WireGuard and its tunnel's data passes uncounted -- every
kind of opening (`openings::kinds`, held exhaustive over `Of` by the
compiler) falls in one of the partitions, and every `firewall:limit` claim
holds on nft's own listing of the loaded ruleset and fails once its breaker
has run.

### The base never starves for what runs above it

Every machine's services stand in layers -- the clock, storage, the
network, the keys, the agent that looks after it, and the workload above
them -- and **what a lower layer provides never depends on, nor starves for,
what runs above it**, on every machine alike: no rule for a router, a server
or a desktop ([decision 0152](docs/decisions/0152-layer-isolation.md),
[layers](docs/modules/layers.md)). Each unit atomos writes is placed in its
layer's slice by the typed layer the unit builder takes where the unit is
written (`Service::layer`, `Daemon::layer`, `systemd::place`), the one way a
slice is named; a unit nobody declared is in the workload, because
protection is a privilege and a privilege is declared.
The base keeps a floor of memory and is ahead on a busy processor, and the
workload is bounded, throttled, its swap bounded and its processes counted
below what the machine has, each worked out of the machine's memory at
every start -- what a measurement showed to help, and nothing it did not.
A lower layer ordered after, or requiring, a higher one is a defect: the
network waits for nothing a person has to type.

**Enforcement:** the type: the unit builder writes `Slice=` from a
`Layer` and from nothing else; and
`every_service_says_the_slice_of_the_layer_decision_0152_assigns_it` holds
every service of every golden case to the slice of the layer the decision
assigns it, by an oracle written from the decision; the claims `layers:floor`,
`layers:workload_bounded`, `layers:tasks_from_the_start` and
`layers:lower_layers_serve` hold every running
image to it, and the catalogue of exhaustion attacks sets upon it. Upward
edges are not checked yet: the units' graph checked at build time, and a
claim `layers:no_upward_edge` with it, are still to come (DM-e, decision
0152). Until then, the two left -- a router pair member's Kea ordered after
the keyring, chrony's NTS requiring it -- are named in decision 0152 with
the rows that take them away (M7.34, R-110), and the keyring's own claim
`vault:network_never_waits` holds it before none of the network's units.

### Not every service needs the same hardening

The baseline is what every service gets. Above it, **what a service is allowed
is what that service demonstrably needs** — and finding that is the work, not a
formality: the target is the most restrictive configuration under which the
application runs *without* being impaired. A service that is granted more than
it needs has been given the difference for nothing, and one that is granted
less is one somebody will "fix" with a flag.

So the internal interface of the unit module carries positive grants —
capabilities, devices, writable paths, address families — each of which is
nothing until a caller asks for it and each of which is visible in the unit.
The long-term direction is to narrow these *dynamically*: what a service turned
out to need, observed rather than guessed.

The background: cybersecurity is now hard law, not advice. The orientation is
**ISO 27001** — as a management standard it is not a product standard, but its
technical derivation is binding here:

- hardening not switchable,
- **SBOM mandatory** for every artefact,
- **signed artefacts**,
- **Secure Boot and TPM in the first release**, not a later one — and
  dm-verity under it (Q-403, [decision
  0061](docs/decisions/0061-the-system-on-partitions-of-its-own.md)): the
  root filesystem lies in its slot, and the root hash of its hash tree is on
  the signed UKI's command line, so the signature Secure Boot checks covers
  every byte of the system, each block held to it as it is read and repaired
  from its parity where it can be. An acceptance test holds one changed byte
  of the UKI to the firmware's refusal (Q-137), and one flipped bit of the
  system to its repair.

### Every daemon atomos enables is hardened, by a drop-in

The baseline is written into the units atomos writes. **A daemon a package
ships and atomos enables gets a hardening drop-in of its own** — the standard
strategy for every part of the system, not a case-by-case favour. Each is a
curated set: what that daemon can live with, every relaxation named and argued
like §15.6's exceptions, an exposure ceiling for the unit held by a test against
`systemd-analyze security`, and a boot test proving the daemon still starts,
answers and does what it is there for. Like any configuration it is tested
properly, because a hardening that breaks the daemon is one somebody removes.

The exceptions are written down with their reason, in one list the running
machine is held to (`AS_SHIPPED`, [the hardening module](docs/modules/hardening.md#hardening)):
`sshd`, which starts every session and would confine every shell a user
logs in to -- no console has a login of its own (D-20261226-1715); the bus; systemd's own services, which systemd
confines itself; and the account's service manager logind starts beside a
session on the screen. Every other service that runs is confined or fails the boot
test until it is, or until its reason is on the list. A oneshot needs no entry:
it has finished before anything could reach it. §12a is kept: the package's unit
stays untouched, and the drop-in changes not what the daemon does but what it
may do once it is compromised.

**A wall atomos writes is one the built component enforces:** nothing
atomos writes is silently ignored (§6a; archreview-r29 R29-6). Each
directive of a unit, a drop-in or a program's description is one the
component atomos builds was compiled to carry out -- systemd's
`RestrictFileSystems=`, `RestrictNetworkInterfaces=` and
`SocketBindAllow=` need its BPF framework, and a systemd built without
it accepts them and enforces nothing. **Enforcement:** review: until
01-programmanifest, whose compiler holds each directive to the list of
features the component's build records, and refuses one the build lacks
(decision 0279's class P).

### Two directives, decided

`MemoryDenyWriteExecute=yes` **is in the baseline.** It stops a process making a
page both writable and executable, which is also what every just-in-time
compiler does — so what cannot live without one, a web browser, is a **named
exception under [§15.6](#15-exceptions)**. The exception is the case, not a
field: a caller cannot ask for the directive to be dropped, it can only be a
case this project has looked at.

`PrivateDevices=yes` **is not in the baseline.** Taking every device away and
handing some back is the shape this paragraph argues against: a blanket the
caller then fights. Device access is a **positive grant** in the internal
interface, like a capability — a service says it needs `/dev/net/tun`, that
appears in its unit, and a reviewer sees which services reach hardware at all.
Every unit's device policy is `closed`: one that was granted nothing reaches
the standard pseudo devices and nothing else.

**Enforcement:** the external security scan of §22 of the master prompt runs as
part of `atomos build --test`, and a failed scan fails the build. Schema
validation rejects the attempt to expose DNS, DHCP, or NTP externally.
The `contract` stage fails when a generated unit template loses a directive from
the hardening baseline.

### Module loading stays open — a guarantee given up, on purpose

Images used to **lock module loading** once the machine was up
(`kernel.modules_disabled=1`). That guarantee is **given up, deliberately**, and
it is written here rather than quietly deleted because it was a real one: a
kernel nobody can extend at runtime is a stronger kernel.

It went because it made hardware fail silently. A USB network adapter, a sound
card, a dock, a disk plugged in after boot — each has a driver that cannot load
once the lock is closed, and nothing in the journal says a policy decision is
why the device does nothing. Hot-plug has to work, and a device that silently
does nothing is not an acceptable failure mode.

What replaces it is two things, and both are enforced by the kernel rather than
by us:

- **Only signed modules load.** Every image boots with `lockdown=integrity` and
  `module.sig_enforce=1`. Debian signs every module it builds, so the standard
  kernel loads everything it ships; a module built on the machine — a DKMS
  build such as NVIDIA's proprietary driver — loads only if it is signed with a
  key the kernel trusts. This is the main protection.
- **A blocklist of what no atomos machine needs.** Signed is not the same as
  wanted. Network protocols no atomos machine speaks and no hardware needs
  (`dccp`, `sctp`, `rds`, `tipc` and their relatives — but not CAN, ATM,
  802.15.4, NFC, Phonet, L2TP or `qrtr`, each of which is also how a real device
  talks), FireWire, the old and exotic filesystems (`cramfs`, `freevxfs`,
  `jffs2`, `hfs`, `hfsplus`, `gfs2`, and `adfs` to `ufs`) and the `vivid`
  test driver cannot be loaded at all. `squashfs` is not on it — the image is one —
  nor is `udf` (Q-636: mounted read-only), and Thunderbolt is not on it, because
  docks and displays use it.

The kernel holds the blocklist itself: `module_blacklist=` on the signed command
line, every dependent module named as well, the exact names the Debian kernel's
own. The kernel refuses a listed name with `EPERM` however a load is asked for —
by `modprobe`, by udev, by its own `request_module`, or by `insmod` from any
path — and no shell line runs for it.

**What is blocked is not shipped** (the owner, 2026-12-20): dpkg leaves each
blocked module's file out of the kernel's package as it unpacks it, by a
`path-exclude` of the package module's, and the kernel's own `postinst` lists
what stayed with `depmod`. The kernel's refusal stays, as defence in depth.

**Enforcement:** the running machine is asked — the lockdown file reads
`integrity`, the kernel says it enforces signatures and lists every blocked
module in `module_blacklist`, no blocked category has a file in the module tree
and `modprobe` read with no configuration finds none, every module's needs
are met, and `modprobe squashfs` does not run `/bin/false`. The kernel step
refuses an image in which a blocked module's file arrived, in which one is
built into the kernel, or in which a module that stayed needs one that did not.

## §12a Debian's packages stay Debian's

**This paragraph is not negotiable.** We do not change the behaviour of software
that comes from Debian. If a package ships a systemd unit, that unit stays
exactly as it was shipped. The one thing this project touches is
**configuration** — and there it is free to the point of rewriting a file
completely, because a minimal, closed configuration is what §12 is for.

| | |
| --- | --- |
| A unit a package shipped | **Untouched.** Not edited, not replaced, not removed -- or, where a module runs the service under a unit of its own, or atomos does its work itself, not unpacked at all (below) |
| A **drop-in** that changes what that unit does | **Ours.** It is the mechanism systemd documents for exactly this, the package's own file stays as it was, and what was changed is visible in one small file that says why. A hardening drop-in (§12) is configuration in this sense: it changes what a daemon may do once compromised, not what it does |
| Whether that unit starts | **Ours.** A link in `/etc/systemd/system/<target>.wants/` is what `systemctl enable` and `disable` write, and deciding what starts is not modifying what was shipped |
| A configuration file of our own | **Ours**, to rewrite entirely where that produces a smaller and more closed system |
| A binary, a library, a data file, a script a package installed | **Untouched.** Never deleted — see below; the package tooling is the one thing taken out, whole (below) |

**Confirmed by the owner, for every case** (2026-10-10, for the kiosk in
particular): no unit Debian ships is changed and no shipped file is touched;
what atomos adds are units, drop-ins and files of its own.

*(Amended 2026-12-23, [decision 0300](docs/decisions/0300-the-exit-from-debian.md): the owner, voice, 02:06 -- official
releases only, no patches; old and insecure features left out.)* The
paragraph holds for every component atomos builds from another project's
release, as it held for Debian's packages: **no patch of ours**, and the
units and files the project installs stay untouched. A feature left out by
the project's own build switch (`-Dfoo=disabled`, `--without-foo`), each
with its reason in the recipe, is **not built**: that is no removal from
what the component installs, and no file is deleted afterwards. This is the
plan's reading of 02:06; the owner's veto changes this note and §12c's
alone. Until stage B5 of roadmap M24 the images built from Debian's
packages keep the rule as written for them.

The reason is maintenance, and it is the same reason §3 gives for linking rather
than invoking: a project that starts editing the units of the distribution it is
built on has taken over their maintenance without saying so, and every upgrade
becomes a merge somebody has to do at the wrong moment. Saying what a service is
configured with, and what starts at all, is enough for everything this project
needs.

### Neutralise, never delete

**Nothing a package ships is removed from the image** -- but the package
tooling, whole (below). Where such a file would
do something this machine must not, it is **turned off** by a configuration of
ours beside it — an additive file, a drop-in, a `.wants` link that is not there.

What dpkg is told not to unpack is no removal: dpkg's own `path-exclude`
filters, written before any package arrives, keep a path from ever being
unpacked, and only what is decided, with its reason in the file, is named
there -- lintian's overrides, the help of desktops no image runs, the
kernel modules every image blocks (§12), a package's bus policy for a name
whose policy atomos writes whole (`wpasupplicant`'s, decision 0243), which
the bus would read beside atomos's and widen it; a package's units, with
the helpers only they run, where a module runs the service under a unit of
its own: one description per program makes its unit, and an image holds
one unit of it (the owner, 2026-12-23 07:20) -- Unbound's today, its
System V script with them ([unbound](docs/modules/unbound.md#hardening));
units no module runs, of work atomos does another way (the coordinator,
2026-12-23) -- man-db's, OpenZFS's scrub and trim;
and the scripts of packages that stay which no atomos machine runs: the
SysV init scripts, the message of the day's and the X session's (no shell
program ships, the owner, D-20261223-0745); and the files of packages that
stay which no atomos machine runs, or whose work atomos does itself, each
proven by a test of real dpkg (the owner, D-20261226-1707) -- pppd's hooks,
those of ifupdown, ifplugd and pm-utils, `wg-quick`, networkd, systemd's
System V compatibility and its debug shell, the example scripts of the packages'
documentation, helpers nothing calls, pam_namespace's script, man-db's
cron jobs and reportbug's hooks
([apt](docs/modules/apt.md#what-dpkg-leaves-out)). One exception waits: Kea's own
units, still unpacked and left disabled beside the unit of each network's
Kea that atomos writes, until atomos's own DHCP server takes Kea's place
(roadmap M4.147, M21.41). Nor are the set-user-ID and set-group-ID
programs no caller on any image has, with their manual pages and PAM
services (decision 0325). And what atomos already does itself may leave
the image, each proven by a check (the owner, 2026-12-26 17:07):
NetworkManager's script runner, with its unit, the bus's files for it and
its manual page, as no package the modules install gives it a script to
run ([networkmanager](docs/modules/networkmanager.md#prerequisites)), and
alsa-utils' udev rule and its two units of a stored mixer state an atomos
machine never keeps, whose work the drivers module's own rule does
([drivers](docs/modules/drivers.md#sound-cards-set-to-their-initial-state-as-they-appear),
roadmap M4.165, measurement 0405); Q-598, which asked the owner for that
one item, yields to the same decision (D-20261226-1707). Every package's
translations are kept (the owner, 2026-12-20).

One property of a shipped file is never kept: **a set-user-ID or
set-group-ID bit, or file capabilities.** No file of an image raises a
privilege; every file a package ships is laid without them -- the file
itself stays, its contents untouched -- and the finished image is refused
where one is left
([decision 0325](docs/decisions/0325-no-file-of-an-image-raises-a-privilege.md)).

The two cases that made the rule:

- `/etc/cron.daily/apt-compat` would run a daily package update the day somebody
  installs `cron`. It stayed, and an apt configuration file of ours set every
  `APT::Periodic` key to zero, which is what that script reads -- until the
  package tooling left the finished image (Q-402), and apt's script with it.
- `sshd-keygen.service` asks whether this is a first boot, where the question is
  whether there are host keys. A drop-in replaces the one condition. The unit is
  untouched.

Deleting would be easier in both cases and is what this project did first. What
it costs is that the image stops matching the packages it says it holds: `dpkg
--verify` disagrees, an operator reading a package's file list finds it lying,
and the reason the file went is nowhere near the file. A neutralised file says
what was decided, next to the thing it decides about.

### The package tooling is not part of a finished image

The owner's decision (Q-402, 2026-12-13): **a finished image carries no
package tooling.** apt, dpkg and its database, debconf, ucf, adduser and the
Perl they bring install and configure packages; atomos does that once, at
build time, in the build sandbox, and a machine is replaced whole rather
than upgraded in place (Q-319). On the machine they are weight in every
machine's memory, a database that could only ever say what the build
already wrote down, and a general-purpose language an attacker need not
bring.

So they are **taken out, whole, as Debian would take them out** — the one
exception to "neutralise, never delete", and an exception of packages, never
of a file: by the packages' own lists, read from dpkg's records before dpkg
goes; decided from the packages' relations as dpkg's status file says them,
so that what a package that stays needs at run time stays (Perl for `git`,
the whole of the tooling for `dpkg-dev`); each package's `copyright` kept;
and refused, not worked around, where dpkg still has work to do or a
maintainer script or trigger would have to set something right afterwards.
What read dpkg's database on a running machine reads the build's own list,
`/usr/lib/atomos/packages`. Everything else a package ships stays as above
([decision 0064](docs/decisions/0064-the-package-free-image.md),
[the package tooling](docs/build/packages.md#6-the-package-tooling-taken-out)).

**Enforcement:** the build refuses when a module writes anywhere under
`/usr/lib/systemd/system` or `/lib/systemd/system` — the directories a package's
units live in. It is the same record the anti-clobber check uses (§12), read the
other way round: there it asks which module a package overwrote, here it asks
which packaged unit a module wrote. The tooling step is the only code that takes
a package's file out (`atomos_engine::tooling`), and the claim
`packages:tooling_absent` holds every image to carrying no tool of the tooling
its list does not name.

## §12b A service user is a service user

A service never runs as a person's account, and never as `root` unless there is
no other way. What it runs as is a **service user**, and a service user is one
thing everywhere in this project, made the way Debian makes one:

- a system account, with an id from the system range;
- **a group of the same name**, created with it and containing only it;
- no password, and none possible;
- no login shell, but in the one case below;
- no home directory — `/nonexistent`, because a service that needs somewhere to
  write is given a state directory, and a home is a place things accumulate;
- nothing in it that would let anybody log in, which the check step refuses to
  express in the first place.

**An account logged in at by keys alone takes its one program as its
shell**, and that is the one case of a shell: the git-shell pattern
(`Account::restricted_to`, `Shell::Restricted`). OpenSSH runs a key's forced
command through the account's shell, so the shell is the last word on what a
login may run; a program that answers a fixed set of requests and refuses
everything else, never an interpreter, makes it so whatever the server's
settings or a key's options say. Today one: the backup's endpoint,
`atomos-backup` (Q-454), whose shell sends a snapshot raw and nothing else.
It has no password and no home, like every other.

**It is one line to ask for.** The point of the pattern is that nobody assembles
those six properties by hand — not in the standard library, where
`Account::service` is the whole of it, and not in a configuration, where the
same account is one declaration rather than six. Where that declaration sits in
the schema is [Q-058](docs/QUESTIONS.md).

Our own on-target programs are the reason it matters as much as the operator's
services: the keyring, the dynamic DNS client and whatever comes next each reach
for exactly one secret and one socket (Q-019), and an account bounded the same
way every time is what makes that sentence checkable.

**A directory a service keeps is systemd's to make** (`StateDirectory=` and
its kin), with the unit's owner and mode, as it starts the unit. Where the
place has to be its owner's before -- or without -- a start of its service,
a place of the state model (decision 0094) whose service may not start on
this boot, as a network's Kea does not where its card is absent, it is given
them as well by a `d` rule of `tmpfiles.d(5)`, derived from the model's one
declaration of the place and never written by hand: one file,
`/etc/tmpfiles.d/atomos-state.conf`, the storage module's. The places of a
person's home the programs of their session see -- each a unit of the
system's that cannot make what is hidden from it -- are made the same way,
from the one list the units bind them from (`atomos_programs::SHELL_HOME_PLACES`,
the coordinator's ruling (b) of 2026-12-23): `/etc/tmpfiles.d/atomos-session.conf`, the storage
module's too, each place the person's, `0700`, only where it is not there.
And a person's home a filesystem other than the image's holds -- a mount or
a pool's dataset, at the home or above it, whose top is whoever made it --
is given to its person, `0700`, at every start, from the one list
`Config::held_homes`: `/etc/tmpfiles.d/atomos-homes.conf`, the storage
module's as well, never a right more for a unit of the person's session --
save a dataset of an encrypted pool, mounted after those rules once the pool
has its key, whose home stays root's until roadmap M6.39's open item: the
held finding `unbuilt-encrypted-home`.
No module writes another `tmpfiles.d` rule (held by the modules' contract
test `only_the_storage_module_writes_a_tmpfiles_rule`).

Where a service of atomos's own owns nothing that outlasts it, it runs as a
**user of the moment** (`DynamicUser=yes`), and such a user **leaves nothing
behind**: its uid is handed to the next service systemd starts, so whatever
it left would be that one's. It writes the directories systemd makes for
it, and it makes no pool and no dataset — ZFS gives a filesystem's root to
whoever makes it. One that reaches ZFS, or may write a path beside its own
directories, says why it makes nothing that outlasts it, positively, in its
unit (`X-AtomosLeavesNothing=`, the unit module's `leaves_nothing`): a
declaration a reviewer reads, never a reading of its scripts. A service that
must own what it leaves runs as a service account of its own, made through
the `account` module — the backup's restore as `atomos-restore` — and so
does one whose lines another reads as proof that they are its own by its
number, which outlasts it in the journal: the time service's steerer,
`atomos-time-steer`, whose number is the one its name leads to on every
machine (decision 0295, amended 2026-12-26). **Root is
only ever without a network**: where there is no other way, a service runs as
root, and that is a **case**, never a name — a closed list in the unit
module, each argued there and said in the unit it writes: what makes a
pool or a dataset, what removes the journal's files once the security
evidence's period (`retention.security_evidence`) has passed, from journald's
directories, which are root's (decision 0295), what keeps the SSH host key
sealed to the TPM, the keyring and its early half, which hold the vault's
keys (Q-115, Q-399), systemd's password agent on the serial line, the
updater's units, whose slots, ESP, TPM and firmware variables are root's,
what sizes one of the kernel's tables by the machine's memory at every start
-- the ARC's most, the connection table -- whose module parameter and image
files are root's and ask no capability, so that it holds none, and the USB
admission service and the unit that opens its gates where it cannot run
(decision 0310), whose switches in sysfs -- each device's and interface's
`authorized` -- are files of root's that the kernel checks by owner and no
capability: those two run with no capability and no device at all. Root adds
ownership and nothing else; its powers stay the capabilities it is granted,
under the whole baseline, and it opens no socket of any family
(`RestrictAddressFamilies=none`) but where its case answers or asks over a
local one and says why -- the keyring, its early half and the password agent,
`AF_UNIX` alone, never the network -- and the one case of netlink beside it:
the admission service hears the kernel announce a device on the uevent
netlink socket, received only, which is the kernel's and no network, in a
network namespace of its own (`AF_NETLINK AF_UNIX`, `PrivateNetwork=yes`; the
coordinator, 2026-12-24 10:05): the kernel sends its announcements into every
network namespace the initial user namespace owns (since Linux 4.18), a
system unit's own among them, so the machine's routes, sockets and abstract
sockets stay out of its netlink's and `AF_UNIX`'s reach; its `AF_UNIX` is
for systemd's readiness and its relay's socket alone, which it binds in its
runtime directory -- the system bus is not in its `/run`, as presence
reaches it from a relay of an account of its own (roadmap M4.176). systemd and
D-Bus take any process of
root's that reaches them for an administrator, whatever its capabilities,
and the keyring takes a process of root's in a unit for systemd setting
that unit's credentials up. **Root signals nobody**: each process of a unit
of root's is the first of a PID namespace of its own (`PrivatePIDs=yes`),
since `kill(2)` lets root signal every process of root's -- the keyring and
PID 1 among them -- capability or none; so root runs only what runs to its
end, as the first of a PID namespace is given no signal it has no handler
for. A unit of root's that needs the machine's process numbers says why
(`X-AtomosMachinePIDs=`) in place of the namespace, and is one kind of
root that keeps running: the keyring and its early half, which find who
asks them in `/proc/<pid>`, and the serial line's password agent -- each a
case of the unit module's that writes the declaration itself (the rule of
2026-12-14, roadmap M19.5). The other is the one root unit that keeps
running as the first of its own PID namespace: the USB admission service,
which reads systemd's `SIGTERM` itself from a signalfd, so the stop reaches
it as no other signal but `SIGKILL` does (the argument `Pids::Own` gives a
service account's program; the coordinator, 2026-12-24).

**Enforcement:** the `account` module is the only place an account comes into
existence (§5a), and a service account made through it has no shell, no home and
a group of its own by construction. A test asserts each of the six, because a
pattern nobody checks is a habit. The unit module refuses `root` or `0` as a
named user; root with the network, or with netlink or a local socket its
case gives no reason for -- netlink beside local sockets is the admission
service's case alone, in a network namespace of its own, and a local socket
its case gives no reason for the updater's units' alone that ask the time
service whether the clock is set (`Root::Update`; the owner's
D-20261225-0926-5, the update service may always ask the time service of
its machine), with a `/run` of their own (`TemporaryFileSystem=/run`) that
shows the time service's socket and, beside it, only the directories the
updater's own units keep for one another -- the minimum's read, the
hardware's record and the velocity brake's clock, each a runtime directory
of a unit of the case, which no other unit atomos writes may write, and
in which no unit listens on a socket, as the updates module's tests hold
on every kind of machine (`atomos_modules::systemd::KEPT_BY_THE_UPDATER`,
the one list) -- and a network and a PID namespace of their own, so
that no socket of systemd's or D-Bus's is there to reach; root of the admission
service's two cases, which hold nothing but ownership, with a capability, a
device or the machine's `/dev`; a user of the moment that
reaches ZFS or may write a path beside its own directories without its
declaration; and, as a second guard whatever it declares, one whose commands
— or a script of atomos's own the same step wrote — run `zpool create` or
`split`, or `zfs create`, `clone` or `receive`. It is the one writer of a
unit: the system-file module refuses every path in a directory systemd
reads units from, and writes there only for a value the unit module alone
can make, so that no module and not the engine holds unit text of its own
(links there as well); every golden case's image is held, unit by unit and
link by link, to a record only the unit module adds to. The module kit's
own tree writers are not closed to those directories at compile time: a
unit written through them is caught by that oracle, in the golden cases
alone. Units it never writes — the packages', the units
the engine adds to an image built for a test, and every drop-in over
either — are asked by
the build's audit of the finished image, which reads each service unit as
systemd loads it, with every drop-in in order, and refuses: a unit with
`DynamicUser=yes` that may write a path beside its own state, cache, log and
runtime directories (`ReadWritePaths=`, `BindPaths=`) or open `/dev/zfs`
(`DeviceAllow=` of it or of `char-misc`) and declares nothing; a unit of
root's given a credential by the keyring that may open a socket of the
family `AF_UNIX`, as systemd reads `RestrictAddressFamilies=`; and a unit of
root's written for the machine in the machine's PID namespace that says
nothing of why; and a unit written for the machine that keeps the baseline
(`NoNewPrivileges=yes`) and sees more of `/proc` than its own processes
without saying so (`X-AtomosWholeProc=`), which the unit module writes
beside a granted exception of §15 that lifts `ProcSubset=` and nowhere else
(decision 0099). The unit module writes `PrivatePIDs=yes` for every case of
root that does not declare the machine's process numbers, and refuses root
of a kind that keeps running but for those that do and the case that
handles its own stop; the claim
`hardening:root_in_its_own_pids` asks systemd the same on the running
machine. A
configuration may not declare an account under a name atomos makes for
itself. The claim `storage:owned` holds every dataset atomos makes, on the
running machine, to the owner and mode its module gives it: each is made
so from the start, and nothing re-owns a root afterwards.

## §12c The minimal standard, and only additions

**Nothing is removed from what Debian gives us but what is decided item by
item** ([Q-519](docs/QUESTIONS.md#settled); the owner's newer ruling,
[Q-598](docs/QUESTIONS.md#settled), cancels any sweep of Debian's packages:
a single item is only proposed to the owner, never removed by anyone else),
each named in one place and said in the image's list: the package tooling, which §12a takes out of every
finished image, whole ([Q-402](docs/QUESTIONS.md#settled), [decision
0064](docs/decisions/0064-the-package-free-image.md)); the kernel modules
every image blocks (§12, below); and the rest of Q-519's list, OpenZFS's
Python diagnostics among it, and OpenZFS's test suite (Q-598: what atomos
builds itself). Nothing else goes, and nothing at random. The
image starts from the minimal standard and everything else is *added* —
either because the configuration asked for it, or because something this
project builds needs it. Every addition is opt-in and visible; no subtraction
is hidden: each happens in one step of the build, decided from
the packages' own relations, and the image's list says what it carries.

That is the same rule §12a states for a package's own files, one level up: it
is about the *system* rather than about one file. A project that improves an
image by taking things out of it is a project whose images differ from a Debian
machine in ways nobody wrote down, and every one of those differences is a
surprise waiting for somebody debugging at three in the morning.

Three consequences, and each of them is checkable:

- **The kernel is Debian's, untouched.** The standard kernel and the
  standard modules — all of them but the ones every image blocks (§12), which
  are not shipped (the owner, 2026-12-20; Q-064 and Q-519). No custom build,
  no module surgery beyond that one list, no `depmod` of our own: dpkg leaves
  the blocked files out, the kernel's own postinst runs `depmod` over what
  stayed, and the build proves no module that stayed needs one that went. A
  squashfs decompresses on demand, so modules nobody loads never reach
  memory, and only signed ones can load at all (§12) — so leaving out any
  other module buys a few tens of megabytes on disk and a new class of boot
  failure.
- **All four repository components are read, for every target**: `main`,
  `contrib`, `non-free` and `non-free-firmware`. What reaches an image from
  `non-free` and `non-free-firmware` is the project's one consent for
  everything proprietary (Q-521, amending Q-068; [decision
  0118](docs/decisions/0118-one-consent-for-everything-proprietary.md)):
  `proprietary: true` or `false` in its file, a choice without a default
  that `atomos init` asks for. The build refuses an image of a project
  without consent that holds a package of either component -- by the
  component of the index that named it -- a package of a codec under a
  patent pool, which Debian ships in `main` and atomos names in one list
  of source packages (`atomos_config::proprietary`), or a package of no
  provenance it can tell; before the first step, and again of the finished
  image.
- **Under that consent, every real machine carries the processor's
  microcode**, for both vendors, loaded early from the UKI — nearly every
  update is a published flaw of the processor — and the general firmware
  (`firmware-linux-nonfree`, `firmware-misc-nonfree`); each hardware
  category its own firmware, and each graphics category the video drivers
  that decode H.264 and HEVC. A virtual machine carries neither: the kernel
  loads no microcode under a hypervisor, and virtual hardware needs no
  firmware blobs. `proprietary: false` is a weakening acknowledged as
  [`proprietary-left-out`](docs/warnings/proprietary-left-out.md), which
  names what the machine goes without — and what it keeps: Debian builds
  no Mesa without H.264 and H.265 in its Vulkan drivers.

*(Amended 2026-12-23, [decision 0300](docs/decisions/0300-the-exit-from-debian.md): the owner, voice, 02:06, 02:29, 04:13.)*
Once the base is atomos's own (roadmap M24), **nothing is removed from what
a component's build installs** (§12a), and the image starts from the base
line's minimal standard, everything else added. A feature left out by the
component's own build switch, with its reason in the recipe, is not built
and is no hidden subtraction (§12a, as amended). The three consequences
read so:
- **The kernel is atomos's**, built from kernel.org's longterm release,
  unpatched -- always the newest longterm series compatible with ZFS, now
  7.3 -- with a configuration of atomos's own; the blocked modules (§12,
  Q-064) are not built, the kernel's own build runs `depmod`, and every
  module is signed in the release by that release's ephemeral module key
  (the plan's, 0300 point 7;
  [decision 0054](docs/decisions/0054-zfs-the-one-filesystem.md) as
  amended; M24.13, M24.14). Q-374 is superseded.
- **The archive's components give way to a licence per component**:
  firmware, microcode and the codecs under a patent pool are named by the
  licence field of their recipe or firmware file, and the one consent
  guards them as before ([decision
  0118](docs/decisions/0118-one-consent-for-everything-proprietary.md) as
  amended).
- **Mesa is atomos's build** (M24.17): its H.264 and H.265 in the Vulkan
  drivers are a build option set by that consent.

### Where software comes from

This is a hard rule, not a preference.

**Everything central comes from the official Debian archive** — drivers, kernel
modules, firmware and software in general — including `non-free` and
`non-free-firmware`. No third-party repository, no vendor installer, nothing
fetched from the open internet for any of it. What a package is, the archive's
signed index can say; what a downloaded blob is, nobody can.

**OpenZFS is the one named exception for a kernel module** (Q-371,
[decision 0054](docs/decisions/0054-zfs-the-one-filesystem.md)): upstream's
signed release of the version atomos pins, its key carried by fingerprint,
built in the build sandbox against the headers of Debian's kernel, signed
under the operator's own Secure Boot keys and installed as a package. It
adds a module beside Debian's kernel and changes nothing of it; no other
module comes from anywhere but the archive.

**A few userspace programs may come from another trusted source**, each one
named and argued where it is added, never as a general door.

**Proprietary is acceptable**, above all for hardware, where there is often no
good alternative — **as long as it comes from official Debian**. Where it comes
from decides; whether its source is open does not.

*(Amended 2026-12-23, [decision 0300](docs/decisions/0300-the-exit-from-debian.md): the owner, voice, 02:06, 02:37.)*
**Everything central comes from its project's official release**: the
source pinned by SHA-256 and believed through the project's signature where
it signs, built by atomos with no patch of its own; in the plan's reading
(0300, point 1; the owner's open question Q1), a project's own published
patches and its maintained release branch pinned by tag or hash count as
its release. **Finished binaries only where the maker keeps them well and
they are trustworthy**; which ones is the plan's list (0300, point 2):
firmware from linux-firmware's tags, microcode from Intel and AMD, fonts
and icon data, the build hosts' release toolchains, Chromium's own
toolchain, IANA's data. OpenZFS's module is no
exception any more: it is built in the release with atomos's kernel and
shipped finished beside it. Proprietary stays acceptable, from its maker's
official release and behind the consent. Until stage B5 the images built
from Debian keep the archive as written above.

### One atomos, one Debian

**One atomos version builds on exactly one Debian version** (round 15's 3.5,
[decision 0044](docs/decisions/0044-one-debian-trixie.md)): trixie, Debian 13,
by its name in one place (`atomos_config::debian`), and an image that says
it is another refused, naming both. Its root is laid by atomos's own
extractor from Debian's essential and required packages at the lock list's
state, with no apt and no registry ([decision
0055](docs/decisions/0055-packages-extracted-and-installed-by-dpkg.md),
roadmap M15.28). There is no field for another release, and its point releases are no
other Debian. A new Debian is a **prepared port**: a branch of its own, the
whole suite green on it, every measurement taken again, and then a new atomos
-- the break accepted deliberately, and no code kept for the Debian before. A
compatibility layer for yesterday's Debian is a second system nobody tests.
From half a year before Debian's support for it changes -- its security team
handing it over to LTS, and LTS ending -- every build says so: a pin with no
end said would be a trap nobody sees close.

*(Superseded 2026-12-23, effective at stage B5 of roadmap M24, [decision 0300](docs/decisions/0300-the-exit-from-debian.md): the
owner, voice, 02:06.)* **One atomos version builds exactly one base line**:
the set of components, each at one upstream version, that its recipes pin,
taken by the line's intake ([decision
0300](docs/decisions/0300-the-exit-from-debian.md), point 9). A component's
new series is a prepared change: the whole suite green on it, every
measurement taken again, no code kept for the series before. From half a
year before a component's upstream support for its pinned series ends,
every build says so. Debian stable remains only in the dev environments and
as the host of the command line's package.

### The display server is not ours to decide

Nothing this project installs **binds a machine to the X server**. Graphics
support is the video path — the kernel driver, its firmware, Mesa, Vulkan and
video acceleration — and it serves X and Wayland alike. Which display server a
machine runs is the operator's decision, made by whatever module provides one;
a desktop that runs only Wayland must not arrive with an X server it never asked
for.

**And none of atomos's own things bring one.** Our modules, the packages they
install and the configurations they write never ship an X server: where atomos
itself puts something on a screen — the desktop and the kiosk — it does it on
Wayland, with the atomos Desktop's own compositor. Nothing forbids an
operator to install X; atomos simply never does it on their behalf.

**Enforcement:** the `mechanism` stage fails when the sources file a build
writes does not carry all four components, and the package module is the only place a package is
installed (§5a) — so "only additions" and "only from Debian" are properties of
one module rather than habits spread over twenty.

## §12d Everything logs to the journal

The owner's rule (2026-10-17), and not one to argue with:

> **Everything an atomos machine runs logs to journald** — atomos's own
> services, every service a module enables, the kernel, everything. No log file
> of anybody's own, scattered over the disk.

It follows that:

- **No syslog daemon and no `logrotate`, in any image.** Neither is in Debian's
  minimal system, so nothing is taken away (§12c); one that a package brings
  stops the build, naming the package that asked for it.
- **What keeps a file of its own is turned to the journal**: by its own setting
  where it has one; where it has none, its file is a link to `/dev/null` and
  what it would have said reaches the journal another way — `dpkg` reports each
  package to the journal through its status logger. `wtmp`, `btmp` and
  `lastlog` leave the image; **`wtmp.db` is the one named exception** (Q-145),
  written down on the journal module's page.
- **Logging is never off, and the levels are sensible**: what a service says
  at its default level is what somebody needs the morning after; nothing
  debugs by default.
- **Every configuration atomos writes leaves logging on**, at a level somebody
  can read the morning after. None turns it off, and none makes debugging
  output a default.
- **Where the journal is kept and for how long is decided once**, by the
  [`journal`](docs/modules/journal.md) module: on the first pool, or in memory
  at most 64 MiB, for as long as the project's `retention:` keeps its class,
  security evidence (decision 0160).
- **Who logs where is written down**, program by program, on the journal
  module's page, and checked on a booted machine. A module that adds a program
  adds its row.
- **The journal is not tamper-evident yet, and that is said** (Q-439 as
  amended 2026-12-22): journald seals nothing (`Seal=no`) until atomos seals
  the journal itself (roadmap M4.123), every command says so of a machine
  that keeps its journal on a pool (`unbuilt-journal-sealing`), and no module
  adds a sealing of its own in the meantime.
- **Each person reads the entries of their own programs** (Q-557):
  `SplitMode=uid`, systemd's standard, said in the journal module; the rest
  of the journal is for administrators, through the group `adm`.

**An entry is structured, identified and limited** ([decision
0256](docs/decisions/0256-one-standard-of-logging-and-diagnosis.md)).
Every program inside an image says its entries through `atomos-journal`:
journald's native protocol where its standard error is journald's stream,
with `PRIORITY`, `SYSLOG_IDENTIFIER`, the caller's `CODE_FILE` and
`CODE_LINE`, and a `MESSAGE_ID` where the entry is an instance of
atomos's catalogue of messages, which every image carries for `journalctl
-x`; text with its priority elsewhere. A message a test or a reader matches
is matched by its identity, never by its prose. Each line of the source says
at most 1,000 entries in 30 seconds, and what it leaves out is counted and
said as `entries-left-out`: a loop fills its share and no more; an audit
record -- a secret or a credential handed out or kept -- is no line's share
and is said whole. Some write text, by reason, as the decision says:
`atomos-init`, to the kernel's log, before journald runs; a helper that
confines itself; the keyring, whose units hand its standard error to the
console as well; and a program that ends when its work is done, whose unit
journald could not learn from a datagram sent as it ends.

**A program that ends is read by its writer, never by its unit alone**
(C-JOURNAL-1, [decision
0256](docs/decisions/0256-one-standard-of-logging-and-diagnosis.md) §1,
"Stated openly"). journald learns a datagram's unit from its sender's
`/proc` as it takes the datagram, and a sender that has ended by then
leaves it without `_SYSTEMD_UNIT`; its `SYSLOG_IDENTIFIER`, `_PID` and
`_UID` come with the datagram and stay. A reader of the lines of a
program that says them by datagram and ends -- systemd's
`systemd-pstore`, OpenSSH's `sshd-session` of one connection, the scan
service that ends when idle -- selects them by that identifier, and
syncs the journal (`journalctl --sync`) before a read made once; a
program's stream keeps its unit, which journald knows as the stream is
opened. **Enforcement:** the lint stage's repository rule C-JOURNAL-1
(`atomos-conformance`, decision 0200) reads every Rust file of the
crates and the fuzz targets by its syntax tree and fails a string that
selects one of those units by the unit -- `_SYSTEMD_UNIT=`, `--unit=`,
`--unit` or `-u` and the unit, with its suffix or without, in a literal,
a macro's format string whose constants it finds, or two neighbouring
words of a list -- naming the identifier to read instead; and any unit
where a list of `journalctl`'s words ends in `--unit` or `-u`, the unit
pushed after it at run time, which may be a program that ends: such a read
takes a cursor before the program starts and reads its writer's lines of
no unit beside the unit's (the test daemon's `journal::said_since`).
Beyond the reading, and held by review: a unit's name made at run time
elsewhere, a script outside Rust, and a program that ends and is not on
the rule's list.

**What a program measures is no log line** (Q-461): a state the monitoring
charts -- what a firewall's set holds, when its list was last confirmed --
is answered by the program that knows it as a provider of
`io.systemd.Metrics` over Varlink, the one way a program's metrics are read
(decision 0324): no metrics file and no text exposition. The program
declares itself once, a row of `atomos_config::schema::telemetry::PROVIDERS`
-- its interface, unit, command, account and what of `/run` it reads --
from which the telemetry module writes its socket in
`/run/systemd/report/<interface>`, its instance service in a sandbox of its
own and the line of `atomos-node`'s settings that names it; it writes and
answers its families through `atomos-metrics`, their names and labels
checked by construction, and runs no clock of its own: `atomos-node` reads
every provider at its one clock. A program whose families are known only
while it runs keeps their record (`atomos_metrics::record`), which its
provider answers from. A moment is said as a time, never as an age, so
that a reading of an unchanged state says the truth; a state of several
values as a string, or as one gauge per value, `1` for the one that holds.
No metric names a person (decision 0324, item 7). A machine without the
feature declares no provider. The journal says what happened; the
provider says what is. The first are the brake's and the firewall's sets'.

**Enforcement:** the audit of the finished tree refuses an image with an
installed package that provides `system-log-daemon`, or `logrotate`; every
booted test machine is asked by `journal:no_log_files` whether anything under
`/var/log` is a file beside the journal, and by `journal:read_whole` whether
journald read every line atomos wrote for it; the package step's real install
checks that installing something leaves no log file; and
`journal:read_by_whom` asks a booted machine whose journal is kept on a pool
that a person reads their own lines and neither another person's nor the
system's, and an administrator all of them.

## §12e Every service is cut to atomos

The owner's rule (2026-10-17), and not one to argue with:

> **Every service and every application atomos ships or makes installable —
> databases, web servers, everything — and Debian itself are configured
> exactly for atomos**: as secure as they can be, with the least exposed; as
> stable as this document asks; logging as §12d says; and as fast as the
> software they actually run beside allows — at every level, the kernel, every
> program, every module.

Secure **and** fast: neither is bought with the other. Where they pull apart,
the order is **security, stability, logging, performance** (2026-10-18). For
each of them the work is four steps, and it is never finished:

1. **Research** what its own documentation, its distribution and the recognised
   guides — the vendor's own, the CIS benchmark for Debian, the BSI's — say
   today, and write down where, with the date it was read.
2. **Implement** it as atomos's configuration beside the package's (§12a), every
   decision with its reason.
3. **Measure and test both halves**: what it exposes — its `systemd-analyze
   security` score, what it listens on, what a scanner says of it — and what it
   costs, as a measurement (§13) the page links to.
4. **Check it again**: at the latest after half a year, and whenever a new
   Debian release or a new major version of it arrives.

It is written down in one place: a section **Cut to atomos** on the module's
page, with the sources, what was decided for security, for stability and for
speed, the measurement, and the date of the last check — `**Checked:**
2026-10-17` (C-DOCS-7).

**Enforcement:** the `docs` stage reads that section on the page of every
module that confines a daemon it enables, of the journal, the kernel's settings,
the firewall and the kiosk. A page without it fails; so does one with no
source, no measurement or no date. A page whose last check is more than 183
days old is reported as skipped, so a run with one is not complete. The pages
written before this rule are listed in `ci/legacy.sh` and reported as skipped
until they have the section — a list that only shrinks: one with the section
that is still on it fails.

## §12f Certificates come from the internal CA

The owner's rule of 2026-10-18 made Caddy the one ACME client, for
everything. Caddy went with the apps (F12, 2026-12-08); in a cluster, Traefik
and cert-manager are the ACME client once they are built
([decision 0047](docs/decisions/0047-k3s-and-the-cluster-stack.md)).

- Until then, every certificate a machine serves is the internal CA's.
  The CA's root is in no machine's vault: it is kept in the project's
  vault alone, in the compartment `signing/ca_root`, and every machine of
  the project trusts its certificate ([trust](docs/modules/trust.md)).
  The build is the root's ceremony: it issues each machine that serves
  such a certificate an issuing intermediate of its own,
  `ca_issuing_<machine>`, held to the instance's domain, lasting ninety
  days and issued again with sixty left, carried in that machine's vault
  alone; `atomos-keyring` issues the server's certificate from it at
  every start and again before it ends -- the time server's for NTS
  ([decision 0392](docs/decisions/0392-a-machine-s-issuing-intermediate-held-in-its-vault-for-ninety-days.md)).
  The intermediate's key held in the machine's vault, not born in its
  TPM, is a named debt against Q-343 and Q-489 (roadmap M4.207), and NTS
  its one user: nothing new issues from a vault-held intermediate.
- One server is taken by its key, for now, not by a name a CA vouches
  for: a machine's receiver of pushed versions, which `atomos publish`
  takes by the public half of the key the project made for that machine in
  its vault, and pins
  ([decision 0098](docs/decisions/0098-versions-pushed-without-a-management-server.md)).
  That is interim under the project's key model of 2026-12-16 -- every
  machine identity a key its TPM makes, with a certificate from the
  project's one CA: the receiver's identity moves to the device key, held
  by `atomos-device-signer` and certified by the project CA for the exact
  machine name, and the client checks the CA and the name (M18.32). The
  certificate the receiver shows today is made over the key as it starts
  and says nothing a client reads.
- Tests never reach a real ACME server. The keyring's expiry watch speaks
  from thirty days before the machine's intermediate runs out, and
  `atomos validate` and `atomos build` say `ca-root-ending`
  ([the finding](docs/warnings/ca-root-ending.md)) from sixty days before
  the root does.

**Status:** built for NTS; ACME waits for the cluster. The protocol for
both ends is `atomos-acme` (decision 0385): atomos CA's ACME server and the
device's renewing client build on it (roadmap M18.7, M18.10).

## §12g A database is designed and reached by its two standards

Every application's database on a PostgreSQL atomos runs, a user's included,
keeps the rules both standards open with: one application, one ORM, one
database, written by its own migrations alone, maintained by the
application itself, restorable on its own; three roles -- owner, migrator,
runtime -- and no role that spans applications; a user's database made by
self-service from the project's configuration; and no step of atomos
running an application's code with rights the application does not
have. Every schema a service of
atomos's own keeps in its CloudNativePG cluster (Q-362; a cluster per
service or consistency group, as amended on 2026-12-18) follows the
[Database Design Standard](docs/database/design.md) -- the model, keys,
types, constraints, indexes, retention, partitions, vacuum, history,
personal and secret data, changes without downtime -- and every service
reaches it as the [Database Access Standard](docs/database/access.md)
says: through `atomos-db` alone and the node's pooler (Q-606), which holds
the roles' certificates and opens TLS 1.3 to the cluster, so that no
application holds a database credential; as its three roles, in
serializable transactions retried, with migrations embedded and run by the
update's planner as the migrator, and its maintenance its own. A system
outside the project and a person reach a database through the pooler's
public listener alone, by certificate, by SCRAM inside TLS only
acknowledged, unencrypted never. Each service's schema passes the
[design review](docs/database/review.md) before it lands and every six
months after. The standards' rules carry identifiers (`DDS-`, `DAS-`),
sources and checks (C-DATABASE-1), as the [API Standard](docs/api/standard.md)'s
do (C-API-1); a
departure from a SHOULD is written in the service's data dictionary, and a
MUST is changed only by changing its standard
([decision 0230](docs/decisions/0230-the-database-standards.md)).

**Status:** written; the checks (migration lint, catalogue test, plan
test) are built with `atomos-db` (M0.69--M0.71, M5.29), the pooler with
its rows (M5.135--M5.149), a user's database with the workloads (M5.84,
M5.91), outside systems and people's access with M5.106.

## §13 Reproducibility and cache

**Packages are pinned, by a lock list, and the list moves every day there is
a security update** (Q-372, Q-390, [decision
0055](docs/decisions/0055-packages-extracted-and-installed-by-dpkg.md)). The
list names every package a build takes -- the base's included -- with its
version, its SHA-256 and the archive's state, and a build takes exactly that.
Dependencies are resolved only when the list is raised. atomos checks daily
whether trixie-security has something new and raises the list only then,
never past the pinned Debian release; the raise is a commit of the project,
signed by the scoped machine key where automatic updates are on (Q-381), and
rolled out through the waves (Q-385). A build from a list behind the security
archive says so loudly. So a pin never becomes a pinned vulnerability: it is
the record of what was taken, and it is moved by a rule rather than by
somebody remembering to.

*(Amended 2026-12-23, [decision 0300](docs/decisions/0300-the-exit-from-debian.md): the owner, voice, 02:06, 02:29; Q-372,
Q-381, Q-390 as amended.)* Once the base is atomos's own (stage B5 of
roadmap M24), **the list pins the base line's patch version** the project
builds on, and with it the digest of every artefact atomos delivers, beside
the project's own inputs; it moves whenever a component's project
publishes a fix: atomos's watch and advisory feed find it daily (M24.9,
M24.10), the fix becomes a patch version of the base line, built by both
builders, tested by every tier and **signed autonomously once every test
and analysis is green**, and every Management Server raises its projects'
lists to it and rolls it out through the waves. The scoped machine key's
raise is that patch version and its digests, never the configuration. A
build from a list behind a published patch version says so loudly. Every
upstream source is kept by its SHA-256 in the download store, so a
withdrawn tarball breaks no rebuild.

**A file whose publisher signs nothing is pinned in the same list.** A
module never fetches one itself: its step names it,
`Step::downloading(Wanted { name, template, most })`, and takes its bytes
from the build, `Build::downloaded(name)`. The build pins it by address,
SHA-256 and size before the step is keyed, keeps it by its SHA-256, and
holds every copy a step is given to that pin; `--locked` fetches nothing it
does not pin, and `atomos lock update` fetches it afresh. A step's input
holds the pin, or the template where nothing is fetched -- never a month or
a date read from the clock ([a download pinned in the lock
list](docs/build/packages.md#a-download-pinned-in-the-lock-list)).

This replaces the rule that stood here before -- no pinning, builds against
the packages a mirror serves today -- which made packages a permanent
exception to byte identity. The list is **`atomos.project.lock`**, beside
the project's file in its repository, every machine's packages in one file
([the packages](docs/build/packages.md#the-projects-lock-list), M15.22): a
build takes the archive at the list's
state -- from snapshot.debian.org where the archive has moved on -- adds
what it installs beyond the list and says so, and with `--locked` (CI, and
what is published) takes the list and nothing beyond it; `atomos lock
update` raises it and exits 3 where nothing changed. A build from a record
takes the record's inputs instead. So **packages are an input like any
other**: the same list, the same packages. Everything atomos itself produces — the plan, the units, the
files, the squashfs, the UKI — stays byte-identical from identical inputs,
with the one exception named next.

**A build's record names the atomos that built it by its source state and
its compiler, and a build from the record takes what it names as it names
it** (Q-328, roadmap M2.7). The source state is named by what the build
already states: the commit (decision 0068), `-dirty` after it for a tree
that was not that commit. A dirty tree's own Git tree would tell two dirty
trees of one commit apart, and is not stated: every edit would change it
and build every program anew, which decision 0068 rules out, so a record of
a dirty build is taken by the same dirty atomos with a warning. The
compiler is the Rust release and the compiler's own commit, as `rustc -vV`
says them, which `ci/release-flags.sh` states as `ATOMOS_TOOLCHAIN` for the
release's build; stated, never read (decision 0068's rule;
`atomos-revision` holds its form), and carried in the record as
`toolchain`. The project's own source -- the configuration and every file
it names -- is held by every step's key and by no second mechanism. The
record names every variable the build filled, of every file of the
project, with the file that declares it: a literal's and a command's by
its value, a file's by the file's SHA-256 alone -- a file is the project's
source, a key as like as not, and travels with no image -- and a literal's
or a command's value with a private key's form is refused by every build,
naming the vault; no line says a variable's value. A build from a record
takes a command's value from the record, exactly, running no command, and
reads a file again, held to its SHA-256: a lookup is an input, and the
record is the list of the inputs. A machine's configuration, the check of
what the project's machines need of each other and the record are of one
resolution of every file of the project, so that the record holds the
answers the image was built with.

**Cryptographic material is the exception, and it is there for a reason of
its own.** A key two builds agree on is a key that was derived from
something both builds had, and anything both builds had is in the repository or
in the YAML — which makes it not a secret. So a pair `generate` makes, a self-signed
certificate and the CA that signed it, a WireGuard server key: each is fresh
randomness, and two builds from the same YAML differ in exactly those bytes and
no others. Reproducibility is not a reason to reuse a key. It is the reason not
to.

**Enforcement:** the `effect` stage builds the flagship example twice,
each time in a store of its own so that every step runs, both from
the one machine's keys directory and the one project's vault -- a key is an
input, and what it signs (the UKI, the loader, the OpenZFS modules) is part of
the image, as is the vault of the machine's own that the project's vault keeps
in the machine's compartment, `machines/<machine>` (Q-489), and the image
carries, made once and sealed again only where what it holds changed -- the
second **from the first's record** (`--from-record`, Q-328: a second build uses that list
alone), and fails when the two images differ in one byte or their records in
anything but how the build ran: `built`, when it ran, and `durations`, each
step's time, and where the second took its release files from. `version` is
the moment of the locked inputs (Q-325, amended 2026-12-23), and so the same
for both; the check still sets it aside with `built`, as it did while the
version was the minute the build ran. The first is built on a state of
Debian's archive snapshot.debian.org holds already, which its lock list
names, so that the second never waits on an import. The first's record with
one package's SHA-256 changed is refused, naming the package, before any
step runs. The engine's and the command's tests hold the variables: a
command not run and a file held to its digest in a build from a record, of
every file of the project, and a key's form refused (REQ-BUILD-708,
REQ-BUILD-717).

### The builder's umask reaches nothing

**A file taken from the project has Git's mode, never the checkout's.** Git
records one bit of a file's mode, its owner's executable bit, and nothing of a
directory's; every other bit on the build machine is the umask of whoever
checked the project out -- the same `motd` is `0664` under 002 and `0644`
under 022. So a copy without a declared mode is `0644`, or `0755` where the
owner's executable bit is set, every directory it makes is `0755` -- or, with
a mode declared, that mode with a search bit for each read bit, as `chmod X`
gives one -- and the cache key reads the same bit and nothing more
([files](docs/modules/files.md#parameters); one module owns the rule,
`atomos_modulekit::sources`, with `file_mode` and `directory_mode`). **Git's
mode never widens what a source withholds**: a source outside the project --
at an absolute path, or through a link leading out of it, judged where the link
leads -- and one private on disk -- a file not everybody may read, a directory
not everybody may enter, which no checkout under umask 002 or 022 is --
declare their mode, or the input check refuses them (`atomos_config::inputs`).
The check refuses; it never carries a mode across. The programs the build runs work
under Debian's umask for the same reason ([the
sandbox](docs/build/sandbox.md#why-there-is-one-at-all)). A test that writes a
source at `0664`, `0600` and `0775` in a directory of its own holds it; a mode
read off the working tree anywhere else is a defect.

### What the build relies on, it carries

**Facts the check step or the build relies on are embedded in atomos and
curated, never read from the machine that runs it** — Debian's fixed accounts
and their ids, the accounts packages create, the time zones tzdata knows. Two
build machines with two releases of `base-passwd` would otherwise make two
different answers out of one file, and the configuration would mean whatever
the machine it happened to be checked on said. A test may compare an embedded
table with its source — the build machine's own copy, an archive's — because a
test is where a disagreement should surface; a build path never asks.

### A build hands over two things

A build produces an image **and** the cryptographic material the operator has to
keep: the private half of a generated SSH key, a CA certificate, a WireGuard
server key, a client certificate. The CLI writes both — the image where it is
told to, and that material beside the configuration it was built from, where the
next build of the same machine finds it again — readable by its owner and nobody
else. A build is not finished until both are on disk. Material that exists only
inside the image is material the operator cannot use; material that appeared
only in the output of a command is material they have already lost.

**A second image is an update, not a second machine.** Where that place
already holds material from an earlier build, that material is read
and used again rather than replaced. Otherwise an update silently rotates the
machine's identity: every client that trusted the CA stops trusting it, every
peer that pinned the WireGuard key drops the tunnel, and nothing in the YAML
changed to explain it. Fresh randomness is for material that is not there;
continuity is for material that is.

This is about what the *operator* keeps, and only that. A secret the machine
needs at run time — the SSH host key above all — belongs in the device vault,
is generated on the target at first boot, never leaves it, and is not something
a build hands to anybody.

The price is that the same YAML can produce a different result on a different
day, because the list moved. That is not hidden — it is documented and made
manageable by **recording obligations**:

- Every installed package lands in the build's manifest —
  `<image>.manifest.json`, beside the image — and in the SBOM,
  `<image>.cdx.json` (CycloneDX 1.7), with its version
  and checksum.
- The build timestamp is recorded.
- Any shipped image is therefore explainable after the fact, and with its
  lock list rebuildable byte for byte (Q-328, M2.7).

### Cache key

`Framed("atomos step"; parent, CACHE_EPOCH, module_id, canonical_yaml,
aux...)`: one framed SHA-256 -- the domain, then each part a field of its
own, length-prefixed, each auxiliary input its name and its digest, in the
order of their names. As in v1 but in two points: no part's boundary can
move into the next, and instead of a global atomos version a **per-module
`CACHE_EPOCH`** feeds in.

A global version invalidates every cached layer on every release, which makes
the cache nearly worthless; a per-module epoch invalidates only what actually
changed.

The epoch is **computed, never maintained**: at compile time, from the module's
own source, the modules it reaches, the crates underneath -- every crate
their code names and every crate those link, worked out from the lock and
the manifests: of a crate of the workspace, every file it compiles, its
`src/`, its `data/`, its manifest and build script and what its source
includes from elsewhere; of a crate from a registry, the version the lock
pins (decision 0159) -- the workspace's manifest, the toolchain the
workspace pins, the features cargo resolves, and the package version.
Cargo unifies a crate's features across what one build links, so a member
a module does not reach can change what it links: the features each build
root that builds the crate turns on in it and in every crate beneath are in
the epoch, read from `crates/atomos-epoch/data/resolved-features.tsv`. A
build script may ask cargo nothing (§3), so the driver does -- `cargo xtask
features regenerate` writes the file from `cargo tree` of the workspace, of
the workspace with its tests' dependencies and of each program whose build
works out an epoch, with the hash of the lock and every member's manifest
it read -- and the `deps` stage's `cargo xtask features check` fails a
commit whose file is not what cargo resolves, byte for byte: whoever changes
a manifest or the lock runs the regeneration and commits the file with the
change. A file written from another lock or manifest, a local edit not yet
regenerated, puts the hash of the lock and the manifests themselves into
every epoch and says so as a build warning naming the command. A change to a base module therefore invalidates every module that
calls it, and a release never serves a cache from another release. No
module answers it: the `Module` trait has no method for the epoch or for
whether a module installs packages (Q-082), and the registry is made with
the one derivation that pairs every module with the generated table
(`atomos_modulekit::registry::Derived`, from `atomos_modules::registry`),
which the engine asks -- because a number somebody has to remember to raise
is a number somebody eventually does not, and a module now has nowhere to
write one.

**The engine's own epochs are worked out the same way** (decision 0159,
amended 2026-12-22): a kept step, block, index table, rescue shell and
recipe's result are each named by the epoch of the code that makes it. The
build script names the module of `atomos-engine` whose code makes each kind, and `atomos_epoch::Epochs` works out the rest -- the modules it
reaches, the crates their code names and every crate beneath -- where a
list of places kept by hand stood before and was outgrown unseen (its
resolver read Debian's version order from a module no list named). The
scan's reduced feeds are named so in `atomos-scan`, where a form number was
raised by hand, and a kept test image in `atomos-test-image`, whose code
fits it for a test (roadmap M3.259).

**A recipe of the base line is keyed by what its build reads, never by an
epoch of a module** (02-recipekeys; decision 0056 as amended by 0300, 0275
point 7): the key is a list of named parts -- its release, its plan, the
line, the epoch of the code that carries a plan out, the environment and
its description, its compilers, and of each input it declares, `link` or
`run`, its interface digest or all of it -- and the places its build is
laid with are worked out from the same value by the one function that keys
it (`atomos_recipe::key`), so that what is laid is what the key holds. An
epoch keys only what a module's or the engine's code itself decides: a
step, a block, an index, a test image. The line's run keys a recipe by
that key (`atomos_engine::line`, roadmap M24.4); the store still adds the
engine's epoch of the facility and the line's run -- the sandbox they reach
among it -- to a kept result, the sandbox that lays a plan's places being
the engine's code and no part of the key. [The
recipes](docs/build/recipes.md#its-key) say why and how.

**An epoch is a SHA-256** (decision 0007; REQ-BUILD-728): every
epoch above is the one framed SHA-256 of what it is made of, never a
64-bit hash, since it is part of every key a result is kept and shared
under, and two sources sharing a hash would serve one's result for the
other's (the primitivesplan study's review A2).

**A resource is keyed by its content, never by the chain before it**
(decision 0275 point 7; roadmap M15.77, M15.78): `atomos_composition::key`
keys a computed resource by its realiser's epoch, the facts its declaring
modules read beside their blocks, its canonical parameters and the answers
to exactly the reads its footprint declares -- an aggregate's contributions
with the identifiers of the accounts and groups they are at, the one set
(`Resolved`) its realiser's reads of them are held to -- asked
through the view its realiser reads through; a command by its realiser's
and the sandbox's epochs, its parameters, the content digest of the tree
before it (`atomos-tree-digest`), the project files and pins it reads, its
granted secrets' versions and `SOURCE_DATE_EPOCH`; an install layer, a
generator and the accounts' composer by what the primitivesplan study's
§4.2 lists for each, so that every action kind has its key in one place,
under one scheme. Generated key material
has no key of its own (decision 0013): its private half reaches no module
and no key, and its public half keys what a module declares from it, so
material made afresh keys afresh. **A kind's realiser is the function `realise` of the top-level
module `realiser_<kind>` of `atomos-composition`**, written against
`atomos_composition::realise`'s types alone, and its epoch is made of what
that module reaches (`atomos_epoch::Epochs::apart`): the crate's build
script stops a realiser that reaches another kind's, so that a comment in
the unit realiser moves the unit realiser's epoch and no other. The trait
the registry dispatches through is `atomos_composition::realisers`', which
no realiser reaches: an `impl` of a trait of a module every realiser
reaches would make that module reach each realiser back, and so every
realiser every other. **A tree is named by one function**:
`atomos_tree_digest::Tree::digest`, over every entry's path, kind, mode,
owner, time, attributes and content digest, in the paths' order -- what a
step that reads the project's files, the programs' workspace and a
recipe's artefact (its output and interface digests) are keyed by. Until
the executor (roadmap M15.79) asks them, the legacy steps keep the chained
key above.

**Every name a cache keeps something under is one framed digest**:
`atomos_cryptography::digest::Framed`, SHA-256 over a domain saying what kind
of name it is and each field after it, every one framed by its length, so
that no two lists of fields feed one stream of bytes and no name of one kind
is a name of another. A key hashed from a formatted string, or a
length-prefixing written once more by hand, is a second way of saying the
same thing (§5a). So is every other thing atomos names by its parts -- a
disk's identifiers, a profile's UUID, a test's device key. The `lint`
stage's rule of §13 digests (`atomos-conformance`) fails a length fed to a
digest by hand outside the framing, and holds the rest the other way round,
not by the shapes a hand framing takes: a source a build compiles that
computes a SHA-256 itself is a row of `ci/digests.tsv`, which says why --
the digest of one value's own bytes, bytes a named standard lays out, or a
name a program outside the workspace computes alike -- and a source not
there fails, as does a row whose source computes none.

There is **one store**, a file per key. A btrfs backend was foreseen when the
tree being built lived on disk and a subvolume snapshot would have made "the
image after this step" free; since the tree is data
([decision 0010](docs/decisions/0010-the-tree-is-data.md)) an entry is a layer
of a few kilobytes and there is nothing for a snapshot to be cheap about.

The store is bounded **by reachability** ([decision
0091](docs/decisions/0091-the-cache-kept-by-reachability.md), Q-455): what a
kept record or a running build uses stays, what nothing uses goes an hour
after its last use, and a cap takes the longest unused of what it bounds
after that: the build machine's operator's the whole cache, a project's what
that project's roots alone reach. A build that keeps
or serves an entry without noting it -- a `Store` opened without its usage,
a place missing from `atomos_cache::places::PLACES` -- leaves it to be
collected under the build that needs it.

**Enforcement:** by construction: a module that writes an epoch of its own
does not compile (the trait has no such method), and the registry's own test
holds every module's to the generated table. The build script that computes
the table fails the build if it cannot read a module's source.

### The order is worked out, never written down

Because a key is chained onto the one before it, every step after a changed one
runs again — so the order steps run in is what an edit costs. It is **worked
out from what each step reads and writes in the image**, not written down as
phases or as a list (Q-106, [the plan](docs/build/plan.md#the-order-is-worked-out)):

- **The unit is the step.** A module whose work has a part an operator edits
  and a part that is expensive splits them into two steps — the SSH server and
  who may log in, an account and its keys — so that the cheap one can go last.
- **Every step declares what it reads and writes.** A writer comes before what
  reads it, and the writer of a directory before what writes inside it; a step
  that runs a program — which can write anywhere — comes before every step that
  writes files, so the configuration's word is the last. A module's `after`
  list is the fallback for what no read or write can say, and says why. A
  module that cannot work without another on its machine says so once, as a
  need (`Module::same_machine`, Q-464), never in its `after` list as well: a
  need orders as an `after` does, and puts the other among the modules of
  every machine the module is on, which `validate` says under **Pulled
  in**; one it needs
  somewhere in its project is `Module::in_project`, never placed. A need is
  declared only where it holds for every configuration. Each names a module
  by its one identity, `ModuleId`, never a string. The modules' own order
  -- each one level after the last of those it needs on its machine or
  names, a level in the order of the names -- and a machine's modules, the
  closure of what its file asks for under those needs, are the one
  dependency model's (`atomos-graph`, decision 0159), read from the graph
  the registry keeps: a registry whose declarations name a module that is
  not there, name one module twice where one declaration already says the
  other, or go round, is never made, and the
  circle is named by its shortest way round.
- **Real dependencies are never overridden.** Two declarations that cannot both
  hold stop the plan, naming the steps and why each waits; nothing is guessed.
- **Where the edges leave a choice, the expensive goes first**: a step is as
  urgent as the most expensive step waiting for it; work every image gets
  before work a configuration's line asked for; then names. Static properties
  only, never a field — the order is a property of what the steps do.

**Enforcement:** a step that ran is compared with its declaration, and one that
wrote or read outside it — or ran a program while declaring less than anywhere —
stops the build, naming the path. A read is one of what the step was given,
before it wrote there; a directory made on the way to a declared path, where
there was none, is part of the declaration — one the step made itself, or one
that was there and was changed, is not. The record it is compared with is the
engine's to take, by construction (roadmap M0.266): only the `Record` that
`Rootfs::recorded` hands back takes it, and the engine begins the step's
custody; the modules' product may not call `Rootfs::recorded` (the owner table,
§7a rule 17), and a module that puts another tree in the one's place is refused
at the step. So are the notes of the packages atomos built (Q-084), which a
module adds through `Rootfs::note_built` and which are held beside the tree,
never in it: what the build's record relies on is never read back from a tree
that the step's programs or a configuration's files can write. Property tests
hold the order to every edge, to programs first and to giving the same order for
the same steps however they are listed; the `effect` stage boots what the order
builds and checks that two builds of the flagship example are the same bytes.

### Two caches across every build, and never a stale one

Besides the store of step results there are **two global caches, shared by every
build on the machine**: one for container images, by digest, one for Debian's
packages. Both exist because fetching the same bytes twice is waste, and
neither may ever be the reason a build uses something old:

- **Each is checked for freshness every time.** The mirror is asked what the
  current packages are; a container image is named by its digest, which
  does not go stale. What is newer is fetched at once, and what is cached is
  used only because it *is* the current thing. With the lock list (above),
  what is current is what the list names, and freshness is the daily check
  that raises it; the root is packages of the list, in the same cache.
- **Each build gets its own copy.** What a build takes from a cache shared
  with other projects is cloned where the filesystem can and copied where it
  cannot, never hard-linked: through a hard link a maintainer script of one
  build could change the file another project's build installs.
- **What is cached is verified, not trusted**: a layer by its digest, a package
  by the hash the signed index names. A cache that hands over bytes nobody
  checked is a supply chain with a hole in it.

The store of step results holds atomos's own derived output — a step's
layer — and is checked against nothing anyone
else signed, because nobody else has seen those bytes. What it can check
cheaply it does: a hash noted when an entry was kept, and every path back
through the tree's own checks. Somebody who can rewrite an entry and its hash
together is already on the build machine.

### A signature that can be checked is checked

**Whatever atomos takes from outside with a signature on it is verified before
it is used — always, with no switch to skip it.** The key it is checked against
is one atomos carries — Debian's archive keyring, beside the package module's
code, for Debian's archive — and never one that arrived with the thing being checked.
A signed file past its `Valid-Until` is refused like a forged one: the signature
says who said it, `Valid-Until` says they still say it, and an answer that was
true last month is how a security update is kept away from a machine.

### The extractor's cache, and the lock list's idea of fresh

**atomos fetches, verifies and caches the packages itself, and dpkg installs
them** ([decision
0055](docs/decisions/0055-packages-extracted-and-installed-by-dpkg.md), Q-375):
the extractor fetches every package the lock list names, in parallel, holds
each to the SHA-256 the signed index names, keeps it in the content-addressed
cache (Q-307) and lays out what dpkg starts from; no apt runs, in the build or
in the image. The list's archive state is an input of every step that
installs packages, so exactly those steps run again when the list is raised
and nothing else does.

The extractor resolves what a step installs itself
([`atomos_engine::resolve`](crates/atomos-engine/src/resolve.rs)): Debian's
semantics -- `Essential`, `Priority: required`, `Provides`, `Depends` and
`Pre-Depends` -- read from the indexes this build verified, each package's
one candidate, deterministic, property-tested and fuzzed. dpkg installs in
the order dpkg needs, as debootstrap does: the essential packages' files
laid, then one `dpkg --install --force-depends` of them, then one call per
level of `Pre-Depends` ([measurement
0091](docs/measurements/0091-a-root-from-debians-packages.md)). Each build
is handed its own copy of every package, never a hard link.

The two caches cover different holes, which is why both stay: the step cache the
case "everything is the same", the package cache the case "a step runs after
all, but little is new" — after the list was raised, or for one security
update.

### A record of the archive is of the list's state

**What is measured from Debian's archive names the archive state it was
measured at, and that state is the lock list's.** The program behaviour
catalogue (roadmap M3.165 point 5,
[docs/build/program-behaviour.md](docs/build/program-behaviour.md)) records
what Debian's programs took when they ran; its header holds the list's own
`archive`, `release` and `index` lines, so a raise of the list that moves the
archive also asks for the catalogue to be generated again, on a build VM, in
the same change. Its control table, written by hand, is held to it both
ways: an attempt the catalogue holds has its row, a row said `observed` has
its attempt, and a row said `unobservable:` gives why and has none. Every
run line of the catalogue names the generator's `MEASUREMENT`, which a
change of what the generator records raises; a run of an older one is
measured again. atomos-conformance's rule C-BEHAVIOUR-1 holds all of it.

### Performance is a standing job

Looking for speed is part of the work, not a phase after it: in generation, in
the build, in installation and in the tests, including in code that is already
written. When every feature stands there is one large pass over all of it.
Each gain is measured before and after — a change made for speed that nobody
measured is a change made for a feeling.

**Without compromise, and all of it** (the owner, 2026-10-10). The whole
process is optimised continuously — writing a disk above all (`atomos
installer write`, `atomos install`), which is held to being at least as fast
as `dd`, and every other part as well. The execution plan
(Q-106) keeps being sharpened: when, how, where and what runs, the order of the
steps, their dependencies and their shape. At **every** process somebody comes
across, the question is whether more can be had — within every principle here.

**A machine runs for ever, and as fast as it safely can** (the owner,
2026-10-18). Nothing an atomos machine does may fill its memory or its disks
over time — no log, no cache, no service that grows without a bound — and
nothing it runs may be unstable; every bound is a claim, and a long run proves
it. The network is as fast as it goes without weakening security. The tests
are as parallel and as quick as the machine running them allows, and the
built system has performance tests of its own.

**Both paths, and the unhappy one especially.** Speed is looked for on the path
where everything works and on the path where something does not: a registry or a
mirror that does not answer, a cache miss, a refused signature, a step that
fails. A failure that takes a minute to arrive is a minute somebody waits for
nothing, every time it happens. So waits are bounded deliberately rather than by
a library's default, requests that do not depend on each other do not wait for
each other, and a build that is going to fail says so before it does work it
will throw away.

**Old technology is looked for, everywhere and always** (the owner,
2026-12-24 05:45, D-20261224-0545-5: performance and the newest technology
rank beside security). [The performance
log](docs/planning/performance.md#technology-choices) keeps the register
of technology choices: a row for each choice of a layer -- the kernel's
interfaces, storage and compression, TLS and HTTP, the network, the
journal, the image and its updates, the start of the machine, the build,
the tests, the databases, rendering, input, codecs and power -- with the
decisions and measurements that chose it, the alternatives they compared,
the roadmap row that carries an open gap, and the day it was last looked
at against the newest stable state of the art. Newer alone is no reason to
change: no gain, no row; a decision of the owner's is named, never argued.
Stage 1 holds the register's references (C-TECHNOLOGY-1: every layer with
a row, every decision and measurement it links there and every decision in
force, every question that chose settled, a choice no record made carried,
every carrier a row of the roadmap or an open question that waits for the
owner) and what a change writes (C-TECHNOLOGY-2: a row added or changed
was looked at within 60 days of the run, its day UTC's, and not after it
by more than the day a time zone east of UTC is ahead; a record's file
renamed or a carrier renumbered changes no row). A dated decision of the
coordination's (`D-<date>-<n>`) lives outside the repository: a row names
it for its words, and no rule reaches it. A row nobody touches grows old
with the calendar, and a verdict a date turns red would stop every lane on
one day whatever it changed: the CI's scheduled job `technology-choices`
names each row past its 60 days daily instead ([the CI](docs/ci.md)), the
`lint` stage notes how many there are, and the standing review looks at
them again.

## §13a Our files carry no version

**No file atomos writes and reads back carries a version** — not the
configuration, not the settings file, not the vault, not the record of a build
(the owner, Q-122). A version field is a promise to keep reading old forms that
nothing enforces, and a refusal by number of a file a reader could have
understood.

**From 1.0 on, the part that reads a file keeps itself compatible with every
earlier form of it**: the reader of the settings, the reader of the
configuration, the reader of the vault — each still reads what it finds, and a
newer atomos never refuses a file an older one wrote. That is the contract in
place of a version number, and it binds the reader, because the reader is the
one that knows both forms. **But a reader never rewrites what it reads**: every
rewrite of stored state into a new form is a declared migration
([the migrations](docs/build/migrations.md), roadmap M16.1), which the
executor runs as the plan says. Its progress is marked on the data as the form
the data is in, never as a version number, and it waits for the group's
finalisation if it is irreversible. A reader that rewrites on its own is a
migration inside a service's own start, which happens unplanned, while older
instances still serve, and with nothing to halt it (atomos-migrations §2.3
rule 8, amended here 2026-12-23). **Before 1.0, none of this applies to
atomos's own formats** (Q-452, decision 0082): they break freely, as the next
paragraph says. The migrations built before 1.0 carry third-party state
alone (Q-506).

**Before 1.0 — atomos is 0.x — a format may break.** A change to what a file
says needs no compatibility with what it said before, and the owner says when
the stable line begins. **Nor does anything else keep compatibility before 1.0**
([decision 0082](docs/decisions/0082-no-compatibility-before-1-0.md)): no
migration, no versioning, no former spelling read or translated, and no repair
of state an older image left -- a renamed key is gone, and one the language
does not have is refused at its line.

**A format of ours names itself, and nothing more** (Q-535, C-FORMATS-3):
its first line or its magic is the format's name alone --
`atomos-brake-record`, `atomos-cache` -- one constant its writer writes and
its reader compares. A text format's reader refuses any other first line at
line 1 by that name; a binary one takes a file with another magic for none
of its own. A JSON document of ours has no member naming the version of its
form, and a release's version is never written to decide whether a file is
read.

Formats that are somebody else's keep their own versions: qcow2's header,
Argon2's parameters, OpenPGP's packets, an OCI manifest's media type.

The lint stage holds all three (C-FORMATS-3, `atomos-conformance`'s
`formats::versions` module) in every crate's code outside its tests. A constant or
static of text or bytes that is a format's first line or magic -- by its
name (a word `MAGIC` or `HEADER`, or `FIRST_LINE`), or by its use, written
at a text's start (a template's first placeholder, a whole line; the start
of a buffer) and compared with an input's start in its file -- has a first
line that ends in no digit. A member of a serde type whose name is
`version` or ends in it as a word is refused where its crate builds the
type with a value the program fixes (any literal or constant, whatever
its type), and so is a `json!` document's member given such a value: the
rule cannot tell the version of a form from an upstream version a program
pins as a constant, so a version a format that is not ours pins
(CycloneDX's, Debian's `Version` field) is named by that format's row of
the format table, as below. Two
versions are data and pass: one the program reads at run time from what
the document describes -- a package's, the image's, an upstream
release's -- and the program's own, which says what wrote a document or
answers a question (`env!("CARGO_PKG_VERSION")`, `atomos_version`). A
member naming a version held to the program's own version -- compared by
`==` or `!=`, or matched by a `match`'s arm, `matches!`, `if let` or
`let ... else` -- is a release's version deciding whether a file is read,
and held to a fixed value a reader taking one version of its form: both
are refused. An ordering (`<`, `>=`) and a form's version serde reads as
an enum's tag are not read; review holds them.
Each constant and member of a format that is not ours is an item of
that format's row of `ci/formats.tsv` (§4, its one owner's): `versions:`
names it, beside the `standard:` that defines the format, and an item
that names nothing the rule refuses goes.

## §14 Runtime model

**Synchronous, with threads. No async, no tokio in the engine tree.** The engine
waits on processes, not on network I/O; an async runtime buys nothing here and
costs readability and debuggability. A stack trace through a synchronous call
chain is a stack trace; through an executor it is a puzzle.

atomos's own HTTP is encapsulated: container images and the archive's
signed files in `atomos-oci`, the scan's feeds in `atomos-scan` -- over the
one client as decision 0066 sets it, each held to its digest ([decision
0075](docs/decisions/0075-the-vulnerability-scan.md)) -- and
nothing else speaks HTTP without the same treatment — no async type crosses the
crate boundary, and every wait is bounded on purpose. Most of a build's traffic
is Debian's packages, which the build fetches itself and the sandbox never
does (decisions [0034](docs/decisions/0034-apt-reaches-no-network.md) and
[0055](docs/decisions/0055-packages-extracted-and-installed-by-dpkg.md)).

On a running machine the keyring speaks D-Bus with NetworkManager — and with
systemd, where its expiry watch restarts a unit — through atomos's own
client, `atomos-dbus`, synchronous, each on a thread of its own, every wait
bounded ([decision 0150](docs/decisions/0150-atomos-dbus.md), amending
[decision 0041](docs/decisions/0041-libdbus.md), Q-152, Q-552): outside the
desktop, no executor runs anywhere: `atomos-oci` is synchronous too, and
cargo-deny refuses every runtime crate in every crate (`ci/owners.tsv`).

**The atomos Desktop is the other side of this paragraph, and says so.** A
GTK program *is* an event loop: GLib's main loop dispatches input, drawing,
D-Bus and timers on one thread, and a program that blocks it freezes its
window. So the desktop's crates -- those the owner table lets depend on
GLib or a binding built on it, `ci/owners.tsv`'s rows of `glib`, `gio`,
`gtk4` and their kin, or on the runtime of atomos's own user interface
library (`atomos-view`) -- may write `async`, and only for futures that run
on **GLib's own main context** -- `glib::spawn_future_local`, GIO's `*_future` calls, a blocking
step moved off the loop by `gio::spawn_blocking` -- with no executor of
their own and no runtime crate (`tokio`, `async-std`, `smol`) below
them: the one executor desktop code runs is GLib's (`futures-executor` is linked
below glib; no desktop crate starts one of its executors) ([the desktop's rulebook](docs/desktop/rules.md),
decision 0103). The logic an app computes stays synchronous and GTK-free,
in its model crate, where none of this applies. *For apps on atomos's own
user interface library* (decision 0393, which replaces GTK and GLib in
atomos's programs, each app at its port): the one executor is the
library's own, in its runtime (`atomos-view`) -- a small local executor
for the view thread's `!Send` tasks on `atomos-event-loop` (decision
0149), whose one epoll holds every descriptor the app waits on, and its
workers for what computes -- with no GLib and no runtime crate below it,
and no app writes an executor of its own (the desktop's rulebook R12.1).
Which crates may depend on `atomos-view`, and so run a future on it, is
the owner table's to say, as it says GLib's: its row, granted to the
library's crates and the apps on it, is entered by the block that builds
the runtime (uiview1, roadmap M22.498), as each of the library's crates
enters the direction table with its block (the desktop's rulebook R3.1).

The build runs **linearly** to begin with. Parallelism arrives only when a
measurement shows it pays, and then as its own, evidenced step.

Linearly within one build. **Builds of different configurations run on one
machine at once**, sharing the downloads — Debian's packages and container
images — and nothing else: each build's working area is its own, and what
a build takes from the shared caches is its own copy, never a hard link, so
nothing queues. Two builds
of the same configuration at once are not a case this has to serve.

### The build sandbox

Namespaces are entered from inside the binary; `unshare(2)` is called
directly, and the shell-out to the `unshare` *command* that the design
originally specified is gone.

**The package path's namespace maps a range of subordinate ids** ([decision
0055](docs/decisions/0055-packages-extracted-and-installed-by-dpkg.md), Q-375,
roadmap M15.20 and M15.23) -- dpkg's, the facility's Debian environment and
the image programs' cargo build until the exit's stage B5 (M24.29); a
recipe's is below: 0 is the person building, and 1 to 65535 the
range `/etc/subuid` and `/etc/subgid` give them, mapped through `newuidmap`
and `newgidmap` (§15's exception 4), so that dpkg and the maintainer scripts
meet real ids and the kernel answers for them. Nothing is intercepted and
nothing is emulated: no seccomp filter, no owners kept as data
([decision 0050](docs/decisions/0050-owners-as-data.md), superseded). Where
the range cannot be mapped -- `no_new_privs` set, a helper missing, no
range -- no program runs: a step that would run one is refused before the
tree is written out, naming the cause and the fix, and a build there succeeds
only from cache hits. There is no fallback.

**A recipe's sandbox maps one id** (roadmap M24.6, 0055 as
amended 2026-12-23): the build facility builds a recipe in a namespace that
maps the person building, as root, and no other id, written by the build
itself for a namespace it owns -- no helper, so under `no_new_privs` too.
Its root, the toolchain, is bound read-only without set-ID files or
devices; its sources are in `/build`; `/out` is the one directory that comes
back, every path root's but what the recipe declares
(`atomos_modulekit::facility::Declared`), and an undeclared set-ID bit or a
file capability refuses the build. The range of subordinate ids above is
the package path's alone, and leaves with it (M24.29).

**A build composes; it runs nothing.** What runs in the sandbox is what
installing a package runs -- its maintainer scripts -- and what a step that
builds from source runs to compile. No service is started in a build, and no
container. So nothing in a build needs a sandbox of its own inside this one --
a container runtime, bwrap, `unshare` -- and none is offered: the programs'
namespace may make no user namespace of its own, and their bounding set has
no `CAP_SYS_ADMIN` for any other. A step that would need one is designed
another way.

**A step that runs programs declares its room** (Q-308, roadmap M15.11), as
it declares its limit (decision 0051): `Step::bounded` with a
`atomos_modulekit::room::Room`, so many mebibytes in so many files, which a
step that installs packages has from `apt::installing` and which grows by
what the packages it installs say they take. Under a gibibyte it is
`Room::mebibytes`; past one it is `Room::large` with the reason written where
it is set. The programs write into a tmpfs the kernel holds to it; a step
that runs programs and declares none is refused when the build is planned
(`plan::Error::Roomless`), a grant without one when it would run, and there
is no default.

The sandbox relies only on what Linux documents and keeps stable -- pidfds,
`openat2`, `statx`, the procfs files proc(5) describes, the bounding set and
the namespaces' sysctls -- and never on an error code or a behaviour no
manual promises: the kernel changes those between releases, and a sandbox
that depended on one would break with an update nobody here made.

**Enforcement:** by construction over the resolved dependency graph
(decision 0259 §14, measurement 0182): the owner table (`ci/owners.tsv`, §7a
rule 17) has cargo-deny refuse every async runtime and executor --
`tokio`, `async-std`, `smol`, `async-executor`, `async-io`, `pollster`,
`futures` -- and `zbus` and `zvariant` in every crate, and `futures-executor`
in every crate but `glib`, so that the one executor any crate can run a
future on is GLib's main context -- and, for apps on atomos's own user
interface library, its runtime's (the desktop's rulebook R12.1); and it
refuses GLib and every binding built on it -- each gives its dependents
GLib as `glib`, and `glib::MainContext::block_on` with it -- to every
crate but the desktop's and the bindings' own, and the library's runtime
to every crate but the library's and its apps' (the row its block
enters), so that no crate outside the desktop can run a future at all. An `async fn` with no executor does
nothing; one that hand-writes an executor of its own is held by review, as
no construction refuses a few lines of the standard library's `Wake`: the
library's runtime holds the one such executor, written with its block
(decision 0393).

## §14a Every target is optimised for where it runs

atomos supports **one machine type** (Q-404, Q-405, [decision
0063](docs/decisions/0063-one-machine-type.md)): an x86-64 PC that boots by
UEFI from one or more disks, its system read from a verified slot, with TPM
2.0 and Secure Boot under the project's keys always. There is no network
boot and no second boot path. An image reaches that machine one of two ways,
and the way is declared: `installation` or `vm`. They are not two packagings
of one image — **each gets the optimisations that make it run as well as
possible where it runs**, and a target that is merely tolerated is a target
somebody works around:

| Target | What it is optimised for |
| --- | --- |
| `installation` | Real hardware: the drivers a physical machine needs, and an installer that makes its pools on the disks in front of it |
| `vm` | The same PC on a hypervisor, with a vTPM: `virtio` rather than emulated hardware, the console where a pipeline reads it, and none of the ballast a physical machine needs; delivered as the one raw disk image the installer writes for every hypervisor, in its sectors (Q-427, decision 0141) |

The list is closed and each entry is one module's business, which is what keeps
this from becoming a set of switches: a target is asked for by name, and what
follows from it is decided in one place (§11b).

**Whether anything outlives a boot is the configuration's, not the target's**
(Q-063, Q-114): **with a pool, a machine remembers its first boot; without one
it repeats it, whatever it is delivered as** — and a stateless image says that
it is one. That is derived, not configured, and — like every derived decision
(§6a) — printed when the machine is built.

### One machine type, and no kind of machine

atomos never knows what a machine is for. Whether it is a server or a
desktop cannot be known -- server is a role, no property of hardware -- and
neither can whether it stands in a rack, on a desk, in a bag, or hangs on a
wall as a gateway (the owner, 2026-12-23 08:28, D-20261223-0828; said
before as Q-344, Q-465, Q-594 and Q-623; recorded at
[Q-499](docs/QUESTIONS.md#settled)). So **nothing is built on that
distinction**: no field, setup question or flag asks for a machine's kind,
role, purpose or place; no code guesses it from the hardware (a chassis
type, a battery, a lid, a screen, the number of network cards, the memory);
no default is written "on servers" or "on desktops"; no device is forced
into a role (D-20261223-0852); and the risk analysis never argues from an
assumed place ("a server stands in a locked room", "a laptop is stolen").

What atomos knows in its place, and what every rule follows:

- the named components the configuration contains -- a desktop session, a
  kiosk, a served network, a pool, a backup hub, k3s, containers;
- its open listeners, and from where each is reached;
- who may log in -- persons' accounts and service accounts;
- the physical-access protection declared for it (`physical_access`,
  decision 0080; read once M8.21 builds it);
- `sleep`;
- hardware that is really present, used only for rules about that hardware
  itself (a battery's charge limit, a lid).

**Names of images and machines are identity only**: free text that tells
one from another, never read for what it says. A machine with a desktop
session and services gets both sets of rules, never a choice between them.

**Enforcement:** by construction where code reads the configuration: a
machine's name is `atomos_config::name::MachineName`, which offers
equality, order, a hash, display and a path component but no view of its
text a branch could inspect -- the host name, the one use that needs the
text, has its own method. Review carries the rule wherever no type reaches
-- the prose of the records and the manual: a rule there stated per kind of
machine is a defect, restated where it is found by the fact it follows.

### One layout, the same sizes on every boot disk

Every boot disk atomos makes -- a virtual machine's disk and the disks of an
installed machine, each laid out by the installer, whatever writes one
next -- is **one layout of fixed
sizes** (Q-403, [decision
0061](docs/decisions/0061-the-system-on-partitions-of-its-own.md)): an EFI
System Partition of 1 GiB, two slots for the system of 8 GiB with a verity
partition of 256 MiB each, then the pools. The sizes are a requirement of
the system, never a parameter, and not worked out from what a build made:
they are the same across builds, formats and machines and known before
anything is built, so that an update never meets a slot too small. A system
image larger than its slot is refused when it is made, naming both sizes. A
disk that already holds another system keeps its ESP and gives the slots
only free space or the end of a partition of atomos's own; a foreign
partition is never touched. The requirement stated for every boot disk is
**20 GB at least** ([the requirements](docs/requirements.md)): 17.5 GiB
fixed for the system, the rest for data.

**Enforcement:** the constants `atomos_image::disk::ESP`, `SYSTEM` and
`VERITY`, used by everything that lays out a disk; a test that a full slot's
hash tree and parity fit its verity partition, that the ESP holds two boot
images, and that a system one block too large is refused; and
`atomos_image::disk::beside`, whose tests hold that no foreign partition is
ever given up.

### Only a machine that needs configuration fails for the want of it

A machine whose **configuration-bearing** target is unconfigured must fail
visibly — an installation with no pool where its data belongs is broken, and a
broken machine that boots quietly is worse than one that says so.

`vm` is **deliberately unconfigured**, and that is not the same situation:
there is no installer, nothing asks anybody anything, and the machine boots
all the way through. The rule is about a machine that is missing something it
was promised, never about one that was never promised it.

**Enforcement:** the acceptance test names each failure a target is *expected*
to have, with the reason beside it, and a failure outside that list fails it.
A target that boots unconfigured has no entries, which is how "deliberately
unconfigured" is written down in a way a check can read.

## §14b Everything is resolved once, at the start

A build has a **resolution phase** before it has any steps at all. Every
variable is resolved there — a literal, a file read, a command run on the build
machine (§15.7) — and then the values are substituted into the file as read:
the file is YAML first, read by atomos's reader, and a `${name}` in a value
takes its variable's value as a node of the parsed tree, never as text
spliced into the file before it is read. What comes out of that phase is a
configuration with nothing left to look up, and everything after it only
*executes*.

Why it is a phase rather than a convenience: a value that is resolved late is a
value that can be resolved differently twice in one build. Two modules reading
the same variable would then write two different files, and nothing in the
build would say which one the machine got.

- **A changed variable invalidates everything it feeds**, not only the value
  that mentions it. The variables are part of what the configuration *is*, so
  they are in the cache key of every step derived from it — anything else is
  the §13 defect of serving a file built from the previous value.
- **Nothing is resolved on the target machine.** No command runs at boot to
  find something out. A machine whose configuration depended on what the
  network was doing that morning is a machine nobody can reason about, and the
  cascade of failures it produces starts somewhere nobody is looking.
- **The file as read, with the values substituted, is what is checked,
  planned, cached and built.** The check step, the plan, the cache key and
  the manifest all see the same configuration, and `atomos validate` shows
  the operator each variable and where its value came from -- never the
  value, which no line says (REQ-BUILD-717; decision 0282, T5 as amended
  2026-12-26).

**Enforcement:** by construction (roadmap M0.263). A step is handed the sources
as far as it declared them (`Sources::declared`): a read of anything else is
refused by its path, so what a step reads is what its key was derived over. The
modules' product -- the library and build script of atomos-modules -- names none
of the standard library's ways to a file, a socket, a directory or a variable of
the build machine's, none of the readers of a path its dependencies offer that
the owner table lists (atomos-time's), and makes no `Sources` of its own: the
owner table refuses each by its resolved path in their product's code (§7a rule
17, `clippy/refusals`). It is a list, not a capability: a dependency that comes
to offer another reader of a path is a row the table gains with it. The modules
run no process but through the sandbox they are handed (§15.5), and the
resolution phase is the only place values that came from outside enter the
configuration (§15.7). The template library is called only for file templates;
the configuration is never rendered.

## §15 Exceptions

There are exactly **thirteen** granted exceptions, and all thirteen are named
here — under the numbers they were granted with, so that what cites one by
its number still finds it; the second, the eighth, the tenth and the
fourteenth places are withdrawn ones. The fourth was withdrawn and is
granted again, the eleventh and the nineteenth are granted and not
built yet, the twelfth is built and leaves with atomos Setup (M8.24),
and the fifth narrowed to dpkg when apt left:

1. **The `raw` modules of `atomos-syscall`, `atomos-graphics`,
   `atomos-textdomain`, `atomos-multiprecision`, `atomos-giac`,
   `atomos-openssl` and `atomos-media-codec` may use `unsafe`** (§3; SC the owner's
   decision A-2 of 2026-12-18, decision 0125, in place of atomos-init's own
   syscall module, part of it moved beneath it into `atomos-syscall-process`
   by decision 0200 with nothing added but the calls named there, and its
   Linux-PAM binding moved out beside it into `atomos-pam`, the login
   daemon's alone, by decision 0039's amendment of 2026-12-24; GR the
   owner's of 2026-12-18, decision 0113; TD, MP and GI the owner's of
   2026-12-20, decisions 0120, 0131 and 0204 -- TD widened by the owner to
   `nl_langinfo` on 2026-12-22 (D-20261222-2056-13, item 14.2 (a)) and to
   `newlocale(3)`, `nl_langinfo_l(3)`, `freelocale(3)` and the item
   `_NL_TIME_WEEK_1STDAY` on 2026-12-24 (D-20261224-0545-3; §3, decision
   0331); OS the owner's of 2026-12-22, decision 0261; MC the owner's of
   2026-12-26 under his rule for C libraries, in the coordinator's ruling,
   decision 0399).
2. **Withdrawn 2026-12-20** with the live installer image (reconciliation
   R-39). The live installer system logged in automatically without a
   password and ran the TUI as the payload of PID 1, because the live system
   had no state, no secrets and no network services, and a login prompt in
   front of it protected nothing. The owner amended Q-370 on 2026-12-18
   (voice, night, read back and confirmed): every image contains the
   installer, except the images of atomos's own VMs, and there is no
   separate installer image that wraps an image. atomos Setup is a profile of every
   image's signed UKI (roadmap M8.24, which absorbed M8.3), so there is no
   live system left to log into. The number stays, so that the exceptions
   after it keep theirs.
3. **The rescue shell exists**, but is reachable only through an explicit kernel
   parameter (and is enabled automatically in `--test` runs). Every initramfs
   carries it — Debian's `busybox-static`, fetched and verified like any
   package (Q-094) — and the command line that opens it is part of the signed
   UKI.
4. **The build sandbox may invoke `newuidmap` and `newgidmap`**, and nothing
   else, to map the person building's range of subordinate ids into its
   namespace -- at `/usr/bin`, never through `PATH`, with an empty
   environment. Withdrawn on 2026-12-06 (Q-302, [decision
   0050](docs/decisions/0050-owners-as-data.md)), **granted again on
   2026-12-12** (Q-375, [decision
   0055](docs/decisions/0055-packages-extracted-and-installed-by-dpkg.md)), and
   built: the owners emulation 0050 brought is gone (§14). **Narrowed
   2026-12-23** (roadmap M24.6): for the package path alone -- dpkg
   and what it runs, the build facility's Debian environment laid by it,
   and the image programs' cargo build until it is a recipe (M24.4) --
   which the exit's stage B5 removes (M24.29); a recipe of the build
   facility maps the builder's own id with no helper. **Amended
   2026-12-24** (the owner, D-20261224-0205, -0207; [decision
   0055](docs/decisions/0055-packages-extracted-and-installed-by-dpkg.md)
   as amended): the Debian environments atomos's one bootstrapper lays --
   the build environment, which gives tools only, and the start of the
   development environments (`atomos_engine::environment`) -- stay after
   stage B5, and dpkg installs inside their roots under these ids, so the
   exception stays for laying them; stage B5 removes the images' package
   path, and the image programs' cargo build leaves it once it is a recipe
   (M24.4).

5. **The package module may invoke `dpkg`** — and what it runs, which is
   the maintainer scripts the packages carry — under the four conditions in
   [§3](#3-unsafe-and-the-no-c-policy): inside the build sandbox, from the
   image being built, with no network of its own at all — the build fetches
   from the configured mirror for it — and in an environment the module
   fixes, with atomos's own `policy-rc.d` forbidding every service to start
   while it runs (M15.30). atomos's own extractor fetches, verifies, caches
   and orders the packages (M15.21); `apt` is invoked nowhere.

   The justification is that this module's declared work *is* the controlled
   execution of foreign software, and the only alternative is reimplementing
   Debian. It does not widen: one module, two binaries, and the conditions are
   the module's own contract rather than a promise made elsewhere.

6. **`MemoryDenyWriteExecute` may be lifted for a web browser, a named case of
   its own.** A just-in-time compiler cannot run under it, and a browser — the
   kiosk's (Q-109) — has one, and three needs beside it, each measured, because Chromium does not start
   without any of them: `ProcSubset` lifted, since it reads the processor and
   the memory from `/proc`; `RestrictNamespaces` narrowed to `user pid net`,
   the three its own sandbox confines every page in, rather than lifted; and
   `chroot`, the one system call it makes beyond the baseline's set. A caller
   asks for the case, never for a directive — which is what
   keeps this an exception rather than a switch (§12).

7. **A variable may be filled by running a command** — and only that, under
   conditions that are its own contract:

   - **Never through a shell.** A program and an explicit argument list, however
     long, no `sh -c`, no string that gets split, no `PATH` lookup. A
     configuration that could reach a shell would reopen the one door §3 closes
     everywhere else, and it would be the operator's own file holding it open.
   - **On the build machine**, not in the image: the values an operator wants
   are
     the revision the source tree is at, a file beside the configuration, the
     name of a branch — none of which exist inside the image, and a command that
     ran there would need the image finished before the variable that decides
     what goes into it. The working directory is the configuration's own unless
     the declaration names another.
   - **In the build log**, by name and arguments, because a value that came from
     somewhere is a value somebody will want to trace — and in the manifest,
     which is what keeps §13 intact: a command's output is an *input*, recorded
     like a package version, not a third exception to byte identity.
   - **Never on the target machine.** Nothing this project builds runs a command
     to find something out at boot. Resolution happens once, at the start
     (§14b),
     and a machine that re-resolved would be a machine whose configuration
     depends on what the network was doing that morning.
   - **Nowhere in the library.** The substitution -- a file as read and the
     values, deterministic, no side effects -- is pure, in `atomos-config`,
     which runs no process; the template library, `atomos-template`, which
     renders file templates alone, knows no process and no filesystem
     either. Gathering is the work of the engine's resolution phase;
     putting the values in is the libraries', and the split is what makes
     the interesting half testable.

   The justification is the same shape as the package module's: filling a
   variable from the world the configuration describes is *declared work*, and
   the alternative is an operator who cannot express something real and
   therefore
   writes a wrapper script we never see.

8. *Withdrawn 2026-10-19.* The keyring spoke D-Bus through `zbus` and its
   executor (Q-120). It spoke it through Debian's libdbus from then (Q-152,
   [decision 0041](docs/decisions/0041-libdbus.md)), and through atomos's own
   `atomos-dbus` since 2026-12-20 ([decision 0150](docs/decisions/0150-atomos-dbus.md)),
   synchronous, with nothing async in it, and needs no exception.

9. **`atomos test` and `atomos build --test` may start QEMU** -- Debian's
   `qemu-system-x86_64`, on Debian's OVMF firmware built for Secure Boot
   (decision 0063: no machine starts on any other), with Debian's `swtpm`
   as each machine's TPM (decision 0063, Q-343: no machine without one) and
   `swtpm_setup`, which manufactures it as a PC's TPM is -- its endorsement
   keys certified by a certificate authority of the run's own, its PCR banks
   SHA-256 and SHA-384 -- from the paths Debian installs them at and never
   along `PATH` -- and nothing else, from one file (Q-144).

   A test of a machine is a machine started, and a second one on every wire
   to ask what only a network can answer. There is no starting one without a
   hypervisor, and writing one is not this project's work. What the exception
   asks in return: the image under test is never written to -- its disk is a
   snapshot QEMU throws away -- a wire is a Unix socket in a directory only
   the user running the command can open, which QEMU is started in and
   told each socket by its name (§5d rule 40), and both machines are
   stopped when the command ends, however it ends. A machine's TPM is as
   fresh as its disk at every start, manufactured anew, its state in the
   run's directory, and taken away with the machine. `swtpm_setup` is
   started with `PATH` set to `/usr/bin` alone and nothing else of the
   environment: the certificate authority it has certify a TPM's keys,
   Debian's `swtpm_localca`, finds `certtool` and `swtpm_cert` along it.

   It does not widen: two commands, one hypervisor with its firmware and
   its TPM emulator with what manufactures it, started from one file --
   `crates/atomos-cli/src/testing/qemu/mod.rs` -- and these three alone: QEMU
   by `atomos_qemu::machine::Machine::started`, where QEMU's start is made
   and its program named (roadmap M0.265), and `SWTPM` and `SWTPM_SETUP` by
   `Command::new` with their constants, as the `lint` stage's rule of §7a
   rule 17 holds it. QEMU's path, what it is told of a machine and what
   `swtpm` and `swtpm_setup` are told of a TPM are named once, in
   `atomos-qemu` (`machine`, `tpm`), by which the acceptance tests' harness
   starts its machines too; and the command says what is missing, and that
   KVM is, before it builds anything. No build starts QEMU: an image is
   built without it.

10. **Withdrawn** with the apps module (F12, 2026-12-08). An app's build
    command ran through a shell in the sandbox (Q-252); atomos builds no app
    any more. The number stays, so that the exceptions after it keep theirs.

11. **The build facility may run foreign build systems** (Q-376, [decision
    0056](docs/decisions/0056-the-build-sandbox-a-central-facility.md)): a
    recipe's fixed commands over a verified source -- the OpenZFS module
    first (§12c) -- in a sandbox of its own, its environment from the
    verified archive state alone, no network, no private key inside, and
    only its declared outputs leaving it; a configuration never supplies
    the commands. Granted 2026-12-12. As built for its first recipe
    (M19.2, `atomos_modulekit::facility`, `atomos_engine::facility`):
    - **The source** is pinned in the code by its version, its SHA-256 and
      its size, and believed only through its project's signed list of
      checksums, under the release key atomos carries and holds to a
      fingerprint written beside it; fetched over HTTPS once, and kept
      with the downloads.
    - **The environment** is a root of Debian's essential and required
      packages at the lock list's state (Q-400) -- never the image -- given
      the recipe's packages by dpkg, under the same rules as every package
      step, the extractor resolving them; so it is held to exactly the
      packages, versions and checksums the verified indexes named for it.
    - **The commands** are the recipe's, fixed in the code: no shell, no
      network, in a namespace of the builder's own id with the environment
      read-only (2026-12-23, M24.6), the step's time limit -- written in
      the one closed list of recipes, `atomos_modulekit::recipes`, whose
      doors alone call the facility's, each recipe built or run only from
      the files the owner table grants it (§3, §7a rule 17, M15.127): built
      over a recipe's root, or run in an environment, a type the image is
      not. The type stops a mistake, not a swap: `Environment::tree_mut`
      hands out the tree, so a granted file could exchange it for the
      image's (`std::mem::swap`) -- held by review of the granted files.
    - **What leaves it** is its output directory, `/out`, every path root's
      but what the recipe declares; the build directory and `/tmp` are
      taken away with the rest.
    - **No private key enters it**: what is signed is signed outside, by
      the engine, with the machine's db key.
    - **The result is kept** under a key of the recipe's code, its source,
      and every package of the environment -- not the archive's whole state
      -- so a second build with the same inputs builds nothing.
    - **What a recipe asks is what its build took, and every switch says
      why** (brief recipeeffective; `atomos_recipe::effective`,
      `atomos_recipe::reason`). A recipe's switch states its reason -- a
      decision, a roadmap row, a measurement, an upstream constraint with
      its citation, or an open departure from a decision, which the recipe
      never decides -- or the recipe does not parse. Once a build is
      configured, its plan holds the build system's own record of what it
      took (the kernel's `.config`, meson's options, autoconf's
      `config.log`, OpenSSL's `configdata.pm --options`, CMake's cache,
      cargo's resolved features) to every switch the recipe asks, and keeps
      what it read as the recipe's effective switches, a typed field of the
      plan (`plan::Record`): a switch taken otherwise is to fail the build,
      named with its requested and its effective value, as the kernel's
      `merge_config.sh` does in its strict mode. The plan says the step,
      and the runner takes it in the build sandbox (`atomos-recipe-runner`,
      roadmap M24.4, the one build path); the tests of `atomos-base-line`
      hold it over records real builds wrote, and a fuzz target each
      record's reader. So that the record holds every choice, none is the build
      host's: meson runs with `-Dauto_features=disabled`, which no recipe
      sets itself, autotools with `--enable-option-checking=fatal` and its
      `auto` and `check` defaults that reach what is built written as
      switches. Every switch is held: an autotools switch whose package
      keeps its result in no conditional or definition of its own is held
      to its line of the summary `configure` logs last, so that none the
      build ignores passes. And the hold step reads the configuration's log
      of its checks (`atomos_recipe::checks`): a run-check whose program did
      not run -- the loader refused a library it loads, as it refuses one
      laid `noexec` -- fails, naming the check, its status and the library,
      whose input is then declared one the build runs.
    - **Clang compiles a recipe, unless it says why GCC** (D-20261224-0014,
      D-20261224-0016; `atomos_recipe::compiler`). The default is never
      written; a recipe that the project prefers built by GCC -- glibc,
      until its release supports Clang -- says `compiler: {gcc: <reason>}`,
      with a reason of a switch's kinds, or it does not parse. The plan
      names the compiler (`CC`, `CXX`, the kernel's `LLVM=1`), so the key
      holds it; the reason is in neither.

    And for atomos's own image programs (decision 0045, M2.2,
    `atomos_engine::programs`), the clean build decision 0056 names: the
    same environment, at the environment's own lock list's state; the
    source the workspace itself, its crates each held to the checksum
    `Cargo.lock` pins and Rust's toolchain to the release manifest its
    project signs, under the key atomos carries and pins by the SHA-256 of
    its key packet (Q-283);
    cargo run once with fixed arguments, `--locked --offline`, under
    the package path's subordinate ids (a recipe from M24.4 on) and never
    as the machine's root; and the programs alone
    leaving it, each held to what the environment holds for every library
    it links ([the image programs](docs/build/programs.md)).

12. **A machine creates its ZFS pools at its first start** (Q-370, [decision
    0054](docs/decisions/0054-zfs-the-one-filesystem.md)), the one
    boot-time action Q-119 otherwise rules out: only partitions the build
    or the installer marked with atomos's own GPT type, only where every
    member is present and none carries a ZFS label, with the machine's own
    key, never with `-f`, never degraded, and safe against a crash in
    between. Granted 2026-12-12; built with M19.5: `atomos-pools` checks
    the members, `atomos-pool-create-<pool>` creates the pool. The
    one label it clears is one whose pool never committed a transaction --
    what a creation cut short leaves -- and only where every member is
    there and none holds a pool: the crash safety asked for, without `-f`.
    It fails closed, on two checks of its own, independent of each other:
    each of the four places is noughts or a label as `zpool create` writes
    it, at least one is, and no uberblock in any is past transaction group
    nought -- the label's boot environment, configuration and uberblock
    ring each carrying ZFS's embedded checksum, SHA-256 keyed to its place
    on the device and taken by OpenSSL, and the checksum holding, with
    noughts where ZFS writes nothing; and no signature of another format --
    a file system, LUKS, swap, md RAID, LVM2, bcache, VDO, a partition
    table -- is where libblkid looks for it, by a table of atomos's own. A
    member that fails either is never cleared and never taken: a stray
    magic, a broken checksum, data beside a label, or another format's
    signature refuses the pool, naming the format where it is one. No
    other program is run (§3). A mark says where a pool may be created,
    never which pool is the machine's: a member is a partition whose GUID
    whoever marked it listed on the ESP, of the type and name listed --
    a GUID nobody foresees, derived from the machine's own key or drawn at
    random -- carried as listed, internal or external, one external taken
    only for a pool whose configuration, signed in the image, says
    `external: true`, and said at the journal's notice level, and its GUID
    on no other partition, at the
    creation and the import alike; a pool counts
    as made only of its name and this machine's host ID; and the GUID it
    was created with is kept on the ESP before it is imported, the import
    taking that GUID alone -- a pool whose GUID is kept is never created
    again.
    *(Amended 2026-12-20, reconciliation R-39: the owner amended Q-370 on
    2026-12-18: the installer creates the pools, on the device and with
    the device's own key, with no separate first-start step afterwards;
    and the host creates the pools of atomos's own VMs when
    it provisions them. This exception, and Q-119's, are taken out when
    atomos Setup moves pool creation there (roadmap M8.24); until it lands,
    the built first-start unit is what this text describes.)*
13. **Withdrawn** with journald's sealing (the owner, 2026-12-22; Q-439 as
    amended). `ProcSubset` was lifted for `atomos-journal-seal`, the unit
    that made the journal's key pair (`Exception::JournalSealing`, granted
    2026-12-15), as `journalctl --setup-keys` reads the boot ID from
    `/proc/sys`; journald seals nothing now, and the unit and the case are
    gone. The number stays, so that the exceptions after it keep theirs.

14. **Withdrawn** with atomos's own verifier of a sealed journal (decision
    0095, 2026-12-16, the owner's decision). `atomos journal verify` ran
    journalctl in the build sandbox, from a root laid from the lock list
    (decision 0093); it then verified every file itself -- systemd's FSPRG
    ported onto OpenSSL, the file format and `journal_file_verify` ported --
    and ran no program; that verifier went with journald's sealing on
    2026-12-22.
    The number stays, so that the exceptions after it keep theirs.
15. **The CI's driver may start programs, from one module**
    (`atomos_ci::process`; the owner's decision of 2026-12-20, between
    about 21:40 and 22:19, Q-625, question 2 of research `ci-in-rust.md`;
    [decision 0200](docs/decisions/0200-the-ci-in-rust.md)). A pipeline is programs
    run in order -- cargo, git, the tools `ci/tools.tsv` lists with their
    versions, and its own stages -- and none of it is a build an operator
    runs: the driver is in no image and linked into no product binary, and
    nothing of the product depends on it. Each program is started in a
    process group of its own, its standard input closed, in a fixed
    environment (`LC_ALL=C.UTF-8`, `TZ=UTC`, the caller's locale and what
    `cargo run` set removed, mask `022`), its output to its job's log, to a
    deadline after which its group is sent TERM and then KILL. Only that
    module starts one: it is the one file of the CI's crates that
    `ci/owners.tsv` grants to lift Clippy's refusal of
    `std::process::Command::new`, which with the C library's starters and
    `atomos-syscall`'s is refused in every crate of the workspace by its
    resolved path -- a renamed import, a glob, a macro's expansion, an
    `include!`d file, a function pointer alike -- and the CI's tests make a
    program's command through `atomos_testkit::run`, as every test does
    (§3's Enforcement, §7a rule 17). This replaced, on 2026-12-23
    (roadmap M0.85), the rule of `atomos-conformance` that read the four
    tooling crates' syntax for the same paths beside the `contract` stage's
    scan of the rest: one construction holds every crate.
16. **The compositor may start the desktop shell's components** ([Q-641](docs/QUESTIONS.md),
    granted by the owner on 2026-12-21; the desktop rulebook's R22.34 and
    R22.38). **Ended 2026-12-24** (D-20261222-2030, D-20261223-0720-3,
    D-20261223-0822; block 00-shellinimage): the desktop shell's components are
    system units of the person's session, started by the system's service
    manager and granted their roles by the compositor by their units, and
    `shell::supervisor` is gone, with its restart budget of at most five
    starts in 60 s -- a part's unit starts it again after waits growing to
    5 s, never given up. Its widening for the input method's front end
    (Q-551) was never built, and ends with it: the front end's route is
    to be decided anew. **The greeter's interim start ended 2026-12-25**
    (block greeterunit; Q-652 answered): the start of the greeter that
    block greetermode left in greeter mode (`shell::greeter`) is gone; the
    greeter is a unit of the system manager, `atomos-greeter.service`,
    granted its role by its unit, and the compositor starts no program.
18. **The build may run the image's seven cache builders, last**
    ([Q-664](docs/QUESTIONS.md), granted by the owner on 2026-12-24,
    D-20261224-1427; roadmap M22.390). Exactly these seven programs, each
    the image's own, never the host's: `fc-cache`, the icon cache's
    builder of the GTK the image ships (`gtk-update-icon-cache`, which
    GTK 4 names `gtk4-update-icon-cache`: one program under its two
    names), `glib-compile-schemas`, `gio-querymodules`,
    `update-mime-database`, `gdk-pixbuf-query-loaders` and `ldconfig`.
    Each is called by its absolute path in the image, with the arguments a
    closed type of these seven fixes, in the build sandbox (§14): no shell,
    no `PATH`, no network. They run once, after every step and after
    atomos's own files are laid, over the finished tree at the times it
    ships with, each only where the image holds its program's package and
    the data it reads. The tree is compared before and after: a change
    outside the caches' declared paths stops the build, naming it. Two
    builds of one state make the same bytes. The seven are the whole of
    it: an eighth program takes a new word of the owner's, and neither the
    type nor this text admits one. It replaces the caches dpkg's triggers
    make during the steps, which fontconfig deletes again under the
    build's `SOURCE_DATE_EPOCH` and which name the tree as it stood before
    later packages and atomos's own files.

17. **k3s's unit, the container host of a member of a site's cluster, may
    lift §12's baseline, `NoNewPrivileges` with it** ([Q-550](docs/QUESTIONS.md),
    granted by the owner on 2026-12-21; roadmap M5.1,
    [decision 0148](docs/decisions/0148-k3s-the-cluster-of-a-site.md)). It
    runs as root, keeps running and reaches the network, and it makes each
    container's namespaces, mounts, control groups, interfaces and rules and
    runs what the container is: every directive of the baseline is lifted,
    and it sees the machine's process numbers and the whole of `/proc`.
    `NoNewPrivileges` goes too, as every process the unit starts inherits
    it and KubeVirt's components need what it takes away -- a privileged
    `virt-handler`, `virt-launcher`'s file capabilities; each container is
    held to it by its admission instead. The scope is one unit, written by
    one module through the unit builder by one named case
    (`Exception::ContainerHost` with `Root::ContainerHost`), each refused
    without the other; the risk is a root process on the network whose
    confinement is the containers' own, held to Kubernetes's restricted
    pod security standard in every namespace, none excepted by its name
    (KubeVirt's and CDI's exception comes with their operators, bound to
    the installer's identity, roadmap M11); the alternative is no cluster. Granted by the owner by voice, about
    04:30 on 2026-12-21: k3s as the container-host exception, run as it is
    properly meant to run -- professional operation first, hardening only
    where it does not get in the way.
19. **The development environments' command may start the person's own
    programs** (the owner, 2026-12-23 06:52, D-20261223-0652-6; [decision
    0298](docs/decisions/0298-development-environments.md); the clause of
    §3, "The development environments' command starts the person's own
    programs") -- only one file of `atomos-environment`, which executes the
    person's command inside the environment it joined, by
    `atomos-syscall`'s exec, and has the system manager place it in the
    environment's unit; and one file of the environments' privileged
    service, which asks the system manager for the environment's one unit
    form, whose one command is the environment's init. Why: an environment
    exists to run what the person installs there, and no confinement of
    atomos's can start it -- §3's helper clause refuses `setns` and
    `mount`, and a confined start would confine the person's development
    itself. Granted 2026-12-23 and not built yet (M3.201, M3.202); the
    half of the grant that names §15.16 is not used (decision 0298,
    section 12).

A further exception comes into being only one way: you describe it in
`docs/QUESTIONS.md` with occasion, scope, risk, and alternative, and the owner
grants it. Until then, the rule applies.

**An exception you grant yourself is a rule violation.**

**Enforcement:** the `unsafe` stage and the owner table, `ci/owners.tsv`
(§7a rule 17), whose grants the `lint` stage holds, carry exactly these
entries and no others -- the sixteenth's none since its start of the
greeter ended (block greeterunit), and the nineteenth's two files come
with the blocks that write them -- and more that are test
environment, never on a build path: `atomos-testkit/src/qemu/mod.rs` starts QEMU for the
acceptance tests, `atomos-testkit/src/run/` runs a program a test runs
to its end -- `atomos` as a reader of the manual runs it -- and ends its
process group at its deadline, `atomos-desktop-testkit/src/display.rs` starts, each
under `setpriv --pdeathsig KILL` and by that one program, the headless
compositor and the bus daemon a test of a window draws and registers on and
the test binary again on them, its environment written whole (decision
0104), `atomos-testd/src/answer/running.rs` runs a command inside a test
image when a test asks it to, and `atomos-engine/src/deliver.rs` writes the
test daemon's unit without the hardening baseline into a test image's own
layer only, because a checker the baseline confines would answer a different
question. And `atomos-config/src/expectations/unit_files.rs` writes the
unit files every claim's breaker lays over a machine under test for a moment
and takes away again (Q-230), in one place for all of them: a script a test
runs, which no image carries. systemd and udev read `/etc` before `/run`, so
a unit or a rule of the image's name written whole under `/run` is
overridden by the image's and breaks nothing -- the first late-port breaker
held while broken so. The module writes two forms and no third: a drop-in
(`/run/systemd/system/<unit>.d/<name>.conf`), read after the image's unit
whatever its name, and an added unit of a name the image does not carry --
a push socket on a machine updated by stick alone -- always under
`/etc/systemd/system`, which systemd reads first, so that nothing of the
image's shadows it; a section is a word systemd reads. What it does not
hold: an added unit's name is not checked against the image's units, and a
breaker's free shell text can still write any file (a unit, a udev rule
under `/run/udev/rules.d`), or change the image's file under `/etc` in
place, keeping the original under `/run` until the mend puts it back; the
breaking run's oracle in stage 3, that no claim holds while broken, holds
those. And `atomos-ci/src/process.rs` starts
the programs of the CI, by §15.15. The fifth's and the eighteenth's
programs run through the build sandbox, whose one start of a program is
its entry: each holds its programs by a closed type of
`atomos-modulekit`'s sandbox -- `Dpkg`, `Cache` -- whose door alone makes
its grant, so that a program outside the type does not compile. Adding an entry is a visible row of
`ci/owners.tsv`, which is the point.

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

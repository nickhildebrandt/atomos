# The code structure: audit and the order to mend it in (M3.31)

Audited at `ed146402`, read-only, on 2026-12-10,
against Q-339 (one way for one thing, as a large professional Rust project has
it) and the rules CONTRIBUTING.md already makes. Nothing was compiled; every
count below comes from a script or `grep`/`find` over the whole tree, not from
a sample. Clippy lint names were checked with `cargo clippy --explain` on the
installed toolchain.

**The tree.** 22 crates. 514 `.rs` files: 362 under `src/` (177,679 lines),
149 under `tests/` (87,208 lines), 3 build scripts. 3,155 `#[test]`
functions (991 in `src/`, 2,164 in `tests/`), 95 property tests.

**What is already uniform, and needs only to stay so** (no finding):

| Rule | Evidence |
| --- | --- |
| SPDX header (§11) | 546 of 546 tracked `.rs`, `.sh`, `.py` and hook files |
| `#![forbid(unsafe_code)]` (§3) | 24 of 25 crate roots; `atomos-init/src/main.rs` carries `deny` as §3 says |
| Crate-level `//!` docs | 25 of 25 crate roots; 144 of 144 `tests/*.rs` files |
| `#[allow]` justified on its line (§10) | 31 of 31 |
| No `unwrap`/`expect` outside tests (§6) | 0 outside `#[cfg(test)]`, the test kit aside (12 `expect`, 6 `panic!` there); all 23 `unreachable!` carry a message |
| Printing only where §6b permits | print macros only in `atomos-output`, `atomos-tui` and the four daemons; one `writeln!(stderr)` in the sandbox, the named exception |
| Error messages | 157 `#[error("…")]` strings: none capitalised, none with a trailing period (C-GOOD-ERR style) |
| Workspace inheritance of package fields | 22 of 22 manifests inherit `version`, `edition`, `rust-version`, `license`, `repository` and `[lints]` |
| No `type Result` aliases | 0 in the workspace; `atomos-cli` uses `anyhow::Result` |
| Integration-test helpers as `tests/<name>/mod.rs` | 5 of 5, the form Cargo requires so that a helper is not a test target |
| Test names as English sentences | 3,108 of 3,155 (98.5 %); median 11 words; 1,610 begin with `a_` |
| Import groups | 457 of 472 files: std, then external and workspace crates, then `crate`/`super` |

---

## 1. Findings

33 findings in six areas. Effort: **S** under half a day, **M** about a day,
**L** more than a day.

| Area | Findings |
| --- | --- |
| Workspace and crates | S1–S4 |
| Modules and files | S5–S10 |
| Names | S11–S17 |
| Ways of writing | S18–S26 |
| Tests | S27–S30 |
| Duplication | S31–S33 |

### Workspace and crates

#### S1 — Dependency versions are written per crate, and have drifted

- **Evidence.** The root `Cargo.toml` has no `[workspace.dependencies]`. Every
  external dependency is versioned in each member: `openssl` 10 times,
  `proptest` 14 times (with the same `default-features = false, features =
  ["std"]` each time), `thiserror` 12, `rustix` 8 (with 7 feature sets).
  Three have already drifted:
  - `serde_json`: `1.0.151` in cli, jinja, template; `1.0.145` in engine,
    modules, oci;
  - `thiserror`: `2.0.21` in keyring and vault, `2.0.20` in ten others;
  - `zeroize`: `1.9.0` in keyring, `1.8.2` in cli, engine, tui.

  The 43 internal edges each repeat `{ version = "0.1.0", path = "../…" }`.
- **Established practice.** The Cargo Book, "The `[workspace.dependencies]`
  table" (since Cargo 1.64): one version for the workspace, and members write
  `dep = { workspace = true, features = [...] }`. rust-analyzer, uv, ruff and
  bevy work this way.
- **Proposed rule.** *Every dependency, the workspace's own crates included,
  is named with its version once, in the root manifest's
  `[workspace.dependencies]`. A member writes `{ workspace = true }` and adds
  only the features it needs. A version written in a member's manifest is an
  error.*
- **Mend.** M. Move the 49 external and 22 internal names into the root, and
  run `cargo xtask build derived` in the same commit, which derives
  `fuzz/Cargo.lock` (fuzz has its own lock) from the moved manifests.
- **CI guard.** `deps` stage: a member `Cargo.toml` with `version =` inside a
  dependency table fails. `cargo deny`'s duplicate check already catches drift
  across versions in the lock file, but not two minor versions that resolve to
  one.

#### S2 — Manifests have five shapes

- **Evidence.**
  - **Section order.** `[lints]` comes before `[dev-dependencies]` in config
    and image and after it in 15 crates. `[features]` comes after `[[test]]`
    in engine and modules.
  - **Key order.** 10 of 31 dependency tables are not sorted (config, dyndns,
    engine ×2, keyring, modules, oci, settings, testd, vault). For example,
    engine lists `atomos-template` before `atomos-image`, and `proptest`
    before `atomos-keyring`.
  - **`publish`.** No crate sets `publish = false`, though every crate names
    a `repository`.
  - **`description`.** It takes three grammatical forms: noun phrases ("PID 1
    inside the built image"), gerunds ("Fetching and unpacking container
    images") and verbs ("Determines the public address…"). Some descriptions
    disagree with the §5 table. oci's leaves out "what Debian's archive
    signs"; tui's describes only a secret and a confirmation.
  - **Duplicate edge.** `atomos-cli` declares `atomos-testkit` twice, under
    `[dependencies]` and under `[dev-dependencies]`.
- **Established practice.**
  - The Rust Style Guide, "Cargo.toml conventions": `[package]` first, with
    `name` and `version` first and `description` last. Keys are sorted
    alphabetically within every other section.
  - API Guidelines C-METADATA.
  - `publish = false` for crates that are never published, as rust-analyzer
    and rustc's in-tree crates do.
- **Proposed rule.** *A member manifest has the sections `[package]`,
  `[[bin]]`/`[[test]]`, `[dependencies]`, `[dev-dependencies]`,
  `[build-dependencies]`, `[features]`, `[lints]`, in that order. Keys are
  sorted within each, as the Rust Style Guide says. `publish = false` is
  inherited from `[workspace.package]`. A crate's `description` is its
  sentence in the §5 table, word for word.*
- **Mend.** S.
- **CI guard.** `cargo-sort --workspace --check` (or `taplo fmt --check` with
  `reorder_keys`) in the `format` stage. A few lines in `deps` compare
  `description` with the §5 table.

#### S3 — The test harness ships in the `atomos` binary, and there are two QEMU drivers

- **Evidence.**
  - `atomos-cli` takes `atomos-testkit` as a normal dependency
    (`crates/atomos-cli/Cargo.toml:30`) and calls
    `atomos_testkit::monitor::{cable, reset, reboots_in_place}` from product
    code (`crates/atomos-cli/src/testing/qemu/mod.rs:515,525,535`).
  - The whole of `atomos-testkit` is nonetheless exempted from the
    unwrap/expect check (§6 enforcement, `ci/run-all.sh:1290`). It is
    described as "a development dependency of one crate and is in no image"
    (`ci/run-all.sh:1193`).
  - The direction table also allows normal edges `atomos-modulekit →
    atomos-testkit` and `atomos-modules → atomos-testkit`, which §5 does not
    argue (`ci/run-all.sh:545-546`).
  - There are two QEMU launchers. `crates/atomos-cli/src/testing/qemu/mod.rs` (994
    lines) starts `/usr/bin/qemu-system-x86_64` by absolute path.
    `crates/atomos-testkit/src/qemu.rs` (1,360 lines) runs
    `Command::new("qemu-system-x86_64")` through `PATH` (line 622).
  - Debian's OVMF paths are written in three places
    (`atomos-cli/src/testing/qemu/mod.rs:33`, `atomos-testkit/src/qemu.rs:55`,
    `atomos-testkit/tests/qemu.rs:96`).
- **Established practice.** A test-support crate is a dev-dependency only, as
  `tokio-test` and rustc's `run-make-support` are. A crate's exemption from a
  rule holds only while the crate stays where the exemption assumes it is.
- **Proposed rule.** *A crate is either product or harness. A harness crate
  (`atomos-testkit`) is only ever a development dependency. What the product
  needs from it moves into the product.*
- **Mend.** M.
  - Move the QMP client (`monitor.rs`) into `atomos-cli/src/testing/` (it is
    `atomos test`'s, under §15.9), or into a product crate the testkit then
    uses.
  - Take `atomos-testkit` out of the three normal-edge entries of the
    direction table.
  - Give QEMU's and OVMF's paths one definition: §15.9's file.
  - Start the testkit's QEMU by absolute path, as §15.9 asks of the product.
- **CI guard.** The `contract` stage's direction table: `atomos-testkit` may
  appear only under `[dev-dependencies]`.

#### S4 — No rule says what shape a program crate has

- **Evidence.** There are two shapes, each consistent where it is used:
  - **bin-only:** `atomos-cli` (`main.rs` 1,240 lines), `atomos-testd`,
    `atomos-installer`;
  - **`lib.rs` beside `main.rs`:** `atomos-dyndns`, `atomos-init`,
    `atomos-keyring`. Each `lib.rs` says why it exists ("so that the fuzz
    crate can link the parser", "so that a test can put the keyring on a
    bus").

  No crate uses `src/bin/`, and no crate has a README. Nothing writes either
  convention down.
- **Established practice.** The Cargo Book, "Package Layout". Thin binaries
  with a library for what tests and fuzzers link (ripgrep, cargo).
- **Proposed rule.** *A program crate is `src/main.rs`. A `src/lib.rs` beside
  it exists only for what a fuzz target or an integration test must link, and
  its `//!` says which. There is no `src/bin/`. A crate has no README: its
  `//!` and its pages under `docs/` are its documentation.*
- **Mend.** None. Write the rule.
- **CI guard.** `contract`: a `src/bin/` directory or a `README*` under
  `crates/*/` (outside `tests/`) fails.

### Modules and files

#### S5 — Two module-file styles

- **Evidence.**
  - **`foo/mod.rs`, 9:** `atomos-cli/src/testing`,
    `atomos-config/src/{expectations,schema}`,
    `atomos-engine/src/{openpgp,sandbox}`, `atomos-image/src/squashfs`,
    `atomos-jinja/src/{compiler,value,vm}`.
  - **`foo.rs` + `foo/`, 3:** `atomos-config/src/coherence.rs`,
    `atomos-config/src/project.rs`, `atomos-oci/src/client.rs`.
  - **Under `tests/`,** all five helper modules are `mod.rs`, which Cargo
    requires there.
- **Established practice.** The Rust Reference, "Module source filenames",
  allows both. The Book (ch. 7.5) warns that mixing them "might be confusing".
  rustc, cargo and tokio use `mod.rs`. Clippy has one restriction lint for
  each choice: `self_named_module_files` enforces `mod.rs`, and
  `mod_module_files` forbids it.
- **Proposed rule.** *A module with submodules is a directory with `mod.rs`,
  in `src/` as in `tests/`.* This needs 3 moves rather than 9, and it is the
  one form both places can share. The owner may choose the other form; what
  matters is that there is one.
- **Mend.** S (3 `git mv`).
- **CI guard.** `clippy::self_named_module_files = "deny"` in
  `[workspace.lints.clippy]`.

#### S6 — Eight files over 3,000 lines

- **Evidence.** 22 files are over 1,500 lines and 8 are over 3,000.
  - **Over 3,000:**

    | File | Lines |
    | --- | --- |
    | `atomos-config/tests/expectations.rs` | 5,990 |
    | `atomos-testd/src/probe.rs` | 5,940 |
    | `atomos-cli/tests/qemu.rs` | 5,401 |
    | `atomos-engine/src/sandbox/owners.rs` | 4,576 |
    | `atomos-config/tests/schema.rs` | 4,402 |
    | `atomos-cli/src/testing/mod.rs` | 3,700 |
    | `atomos-config/tests/coherence.rs` | 3,670 |
    | `atomos-config/tests/project.rs` | 3,365 |

  - **Between 1,500 and 3,000:**

    | File | Lines |
    | --- | --- |
    | `engine/src/sandbox/mod.rs` | 2,733 |
    | `modules/tests/systemd.rs` | 2,520 |
    | `jinja/src/filters.rs` | 2,488 |
    | `jinja/src/entities.rs` | 2,301 (a data table) |
    | `modules/tests/firewall.rs` | 2,152 |
    | `modules/src/systemd.rs` | 2,127 |
    | `config/src/expectations/wire.rs` | 2,043 |
    | `testd/src/answer.rs` | 2,030 |
    | `modules/src/firewall.rs` | 1,835 |
    | `engine/src/build.rs` | 1,797 |
    | `engine/tests/sandbox.rs` | 1,747 |
    | `config/src/coherence.rs` | 1,688 |
    | `config/src/project.rs` | 1,653 |
    | `engine/src/deliver.rs` | 1,532 |

- **Established practice.** rustc's `tidy` fails a file over 3,000 lines
  (`src/tools/tidy/src/style.rs`, `LINES = 3000`) unless the file says
  `// ignore-tidy-filelength`.
- **Proposed rule.** *No source file is longer than 3,000 lines. A file that
  must be longer, such as a generated table, is named in
  `ci/long-files.tsv` with the reason. A test file is split along the blocks
  or claims it tests, as `tests/<topic>/` modules or separate test files.*
- **Mend.** L (about three days for the eight). The seams already exist:
  `expectations.rs` and `schema.rs` per block; `probe.rs` per kind of check;
  `owners.rs` along its system-call families.
- **CI guard.** `contract` counts lines and holds them to the list, and the
  list only shrinks, like `coverage-gaps.tsv`.

#### S7 — Four ways to shape a library's public surface

- **Evidence.**
  - **(a) Every module `pub`, nothing re-exported:** dyndns, image, init,
    keyring, modules, testkit.
  - **(b) `pub mod` and a `pub use` of the same item, so the item has two
    paths:** config, engine, modulekit, oci. Callers use both:
    `atomos_modulekit::Rootfs` 108 times and `atomos_modulekit::rootfs::Rootfs`
    2; `::Sandbox` 20 and `::sandbox::Sandbox` 3; `atomos_oci::Digest` 5 and
    `::digest::Digest` 1.
  - **(c) Private modules with a `pub use` facade:** jinja, output, settings,
    vault, pppoe.
  - **(d) One file:** cache, tui, template, https.

  Four modules also re-export another workspace crate's items: `engine::store`
  re-exports `atomos_cache::CEILING`, `engine::world` re-exports
  `atomos_config::…::NAMES`, `engine::outputs` re-exports
  `atomos_image::sparse::Sink`, and `modules::systemd` re-exports
  `atomos_config::…::escaped_path`. `config::schema` re-exports
  `serde_saphyr::Spanned` into its public API. jinja alone writes
  `pub use self::…`.
- **Established practice.** The rustdoc book, "Re-exports": an item has one
  canonical path. API Guidelines C-HIDDEN. The `unreachable_pub` lint, which
  the workspace already sets, catches the opposite error.
- **Proposed rule.** *A library declares its surface in `lib.rs`. A module is
  either `pub`, and its path is the item's name, or private, and its items
  are re-exported from the root — never both for one item. A crate does not
  re-export another workspace crate's items: a caller depends on the crate
  that owns them. A foreign type in a public signature is re-exported once, at
  the root, with a comment saying why.*
- **Mend.** M. Shape (c) suits a crate with a small surface, (a) a crate whose
  modules are its vocabulary (`atomos_image::squashfs`). Pick per crate in
  the rule, then remove the second paths.
- **CI guard.** A script in `contract` fails on a `pub use X::…` where `X` is a
  `pub mod` of the same crate, and on any `pub use atomos_*` outside a crate
  root.

#### S8 — Unit-test modules: one per file is the convention, and 25 files depart from it

- **Evidence.**
  - **Names.** 206 inline `#[cfg(test)] mod` blocks: 191 are named `tests`,
    and 15 have other names (`properties` ×3, `unread_indexes`, `vault`,
    `dyndns`, `unchecked`, `told`, `fingerprints`, `records`, `paths`,
    `inside`, `described`, `credentials`, `rounds`).
  - **Several per file.** 10 files carry 2–5 test modules each:
    `engine/src/build.rs` has 5, `engine/src/sandbox/kept.rs` 3,
    `testkit/src/qemu.rs` 3, and `engine/src/order.rs`,
    `engine/src/sandbox/{mod,tree}.rs`, `modules/src/lib.rs`,
    `oci/src/client.rs`, `testd/src/claim.rs` and `vault/src/format.rs` 2 each.
  - **Separate files.** 2 test modules are files of their own:
    `modules/src/reach.rs` and `oci/src/client/conversation.rs`.
  - **Imports.** 181 test modules import by name, 17 use `use super::*`, and
    8 import nothing at their head.
- **Established practice.**
  - The Book, ch. 11.3: "the convention is to create a module named `tests` in
    each file".
  - Clippy `items_after_test_module`, which this workspace already gets, and
    `tests_outside_test_module`.
- **Proposed rule.** *A source file has at most one test module,
  `#[cfg(test)] mod tests`, and it is the file's last item. Topics within it
  are nested modules. Its imports are named, never `super::*`.*
- **Mend.** S–M (about 20 files).
- **CI guard.** Clippy `tests_outside_test_module = "deny"`. `contract`: more
  than one `#[cfg(test)] mod`, or one not named `tests`, fails.

#### S9 — Four modules called `tests` are not tests

- **Evidence.**
  - `atomos-config/src/schema/tests.rs` (a `pub mod`),
    `coherence/tests.rs` and `expectations/tests.rs` hold the operator's
    `tests:` block.
  - `atomos-jinja/src/tests.rs` holds Jinja's `is …` tests.
  - Each collides with S8's reserved name, for readers and for tools that
    match paths.
- **Established practice.** As in S8.
- **Proposed rule.** *The module name `tests` is reserved for `#[cfg(test)]`
  code.* A block's module takes the block's name with a qualifier the
  glossary records (for example `operator_tests`). jinja's becomes
  `predicates`.
- **Mend.** S.
- **CI guard.** `contract`: a file or module named `tests` without
  `#[cfg(test)]` fails.

#### S10 — Data and fixtures in six kinds of place, and read across crates

- **Evidence.**
  - **Six places:**
    - `tests/fixtures/` (cli, modules, vault);
    - `tests/cases/` (jinja);
    - `tests/golden/<id>/` (modules);
    - `tests/<topic>/` (engine: `index/`, `openpgp/`, `cyclonedx/`);
    - a crate-level `data/` (config, read by `src` through
      `include_str!("../data/…")`);
    - data files in `src/`: `atomos-cli/src/testing/prober.atomos.yaml` and
      `atomos-testd/src/nft_answered.json`.
  - **Reads across crates:**
    - `cli/tests/vault.rs:1412` reads
      `../../atomos-vault/tests/fixtures/before-openssl.vault` (the
      fixture and its test removed 2026-12-20, decision 0082);
    - `cli/tests/ssh_limit.rs:14` uses `include_str!` on
      `atomos-testd/src/probe.rs`;
    - the unit test in `engine/src/openpgp/key.rs:652` reads
      `../../tests/openpgp/`.
  - **Generators:** fixture generators sit among the fixtures
    (`engine/tests/openpgp/make-fixtures.sh`,
    `config/data/package-accounts.py`).
- **Established practice.**
  - Cargo prescribes no layout. Large projects keep one: rustc's `tests/ui`,
    with goldens blessed through `--bless`, or `tests/fixtures`.
  - A crate's own `tests/` is private to it. Another crate's tests reading
    from it is a hidden dependency that `cargo package` would not ship and
    that the affected selection (`atomos_ci::affected`) must special-case.
- **Proposed rule.** *A library's compiled-in data is in the crate's `data/`.
  A test's inputs are in `tests/fixtures/<topic>/`, and its goldens in
  `tests/golden/<id>/`, blessed only by `ATOMOS_BLESS=1`. Nothing but Rust is
  under `src/`. A crate reads no other crate's `tests/` or `src/`: what two
  crates need sits in the `data/` of the crate that owns it, and the other
  reaches it through that crate's API, or through a constant path its tests
  name. A fixture's generator sits beside it, named `make-fixtures.*`.*
- **Mend.** M.
- **CI guard.** `contract`: a non-`.rs` file under `src/`, or an
  `include_str!`/`include_bytes!`/path literal that climbs into
  `atomos-*/tests` or `atomos-*/src` of another crate, fails.

### Names

#### S11 — Error types are named three ways

- **Evidence.** 64 `thiserror` types:
  - **42 named `Error`**;
  - **4 named `XxxError`:** `config::error::ConfigError`,
    `modulekit::rootfs::PathError`, `modulekit::sources::SourceError`,
    `oci::reference::ParseError`;
  - **18 named for their condition:**
    - `Malformed` ×3: keyring `credentials`, keyring `secrets`, dyndns `wire`;
    - `Refusal(pub String)` ×2, the same shape in
      `engine::recorded` and `modulekit::sandbox`;
    - `Failure` ×2;
    - `Unbelieved`, `Unprovided`, `Unbacked`, `Unresolved`, `Refused`,
      `Unbound`, `Missing`, `Carries`, `Contradiction`, `TwoNames`, `Invalid`.

  Three error types implement `Error` by hand: `engine::watchdog::Overran`,
  `image::disk::TooSmall`, `jinja::Error`.
- **Established practice.**
  - std's module-scoped `Error` (`io::Error`, `fmt::Error`).
  - API Guidelines C-WORD-ORDER (`ParseIntError`) and C-GOOD-ERR.
  - The house style of naming by condition fits the English-phrase
    convention, and is kept.
- **Proposed rule.** *A module's main error type is `Error`. Another error
  type beside it is named for its condition (`Unresolved`, `Malformed`), and
  never with an `Error` suffix. Every error type derives `thiserror::Error`;
  none implements `std::error::Error` by hand.*
- **Mend.** S. Rename 4 and convert 3.
- **CI guard.** `contract` greps `(struct|enum) \w+Error\b` and
  `impl (std::)?(error::)?Error for`.

#### S12 — One concept, several method names

- **Evidence.**
  - **The word a variant is written with in a file.** It is `word()` 9 times
    (config `bonds`, `units`, `networks`, `firewall`; settings ×2; testd ×3),
    `as_str()` 8 times (config `accounts`, `expectations`, `vault`,
    `delivery` ×2, `drivers`, `dyndns`, `firewall`) and `name()` 4 times.
    `config/src/schema/firewall.rs` has both (`as_str` at 259, `word` at 312).
    The doc comments say the same thing: "The word the configuration writes"
    and "The name as the configuration spells it".
  - **A value as text for a person.** It is `impl Display` 31 times,
    `said()` 22, `shown()` 5, `described()` 5 and `describe()` 2.
- **Established practice.** API Guidelines C-CONV (`as_` is a cheap borrowed
  view) and C-COMMON-TRAITS (`Display` is the text for a person).
- **Proposed rule.** *A variant's spelling in a file is `fn word(self) ->
  &'static str`. A value's one text for a person is its `Display`. `said()`
  is the sentence a value gives the log beside its `Display`, and no other
  name is used for it. The glossary (§5d) lists each such name.*
- **Mend.** S.
- **CI guard.** A script over method signatures: `fn as_str(self) -> &'static
  str` or `fn shown|described|describe(&self) -> String` fails.

#### S13 — Parsers have three names and five return shapes

- **Evidence.**
  - **Names.** `pub fn read` (18), `parse` (6), `from_text` (8). Inside
    `atomos-config`, a machine's file is `config::parse(path, source)` and a
    project's is `project::read(path, source)`.
  - **Inputs.** Of the `read`/`parse`/`from_text` functions, 23 take `&str`
    and 4 take `&[u8]`.
  - **Outputs:**
    - a typed `Result`;
    - `Result<_, String>` (`dyndns::settings::read`, `init::boot::parse`);
    - `Result<_, &'static str>` (`image::elf::read`, `config` `kiosk::read`);
    - `Option` (13, including all 8 `from_text`, `engine::peers::read`,
      `oci::challenge::parse`);
    - a custom enum (`dyndns::dyndns2::read → Outcome`).

  The fuzz targets are named `read_*` in 15 of 23 cases (`parse_config` is the one parser target that is not).
- **Established practice.** `FromStr`/`TryFrom` for conversions (C-CONV-TRAITS)
  and C-GOOD-ERR. §7 itself asks for `&[u8] -> Result<T, E>`.
- **Proposed rule.** *A parser is `pub fn read(input) -> Result<T, Error>`,
  pure. Its input is `&[u8]`, or `&str` where the format is text by its own
  definition (a §7 amendment the owner decides). A `from_text` that cannot
  fail by more than "not one of these" becomes `FromStr`.*
- **Mend.** M, after the §7 decision.
- **CI guard.** `contract`: each `fuzz/src/bin/read_*.rs` calls a function
  named `read`; a `pub fn parse` or `from_text` fails.

#### S14 — An error is bound under four names

- **Evidence.** `Err(error)` 364 and `map_err(|error|` 300; `why` 165
  (`Err(why)` 122, `|why|` 43); `e`/`err` 46 (`|e|` 22, `Err(err)` 18,
  `|err|` 6), mostly in jinja.
- **Established practice.** Clippy `min_ident_chars` (restriction); the
  English-phrase convention already prefers whole words.
- **Proposed rule.** *An error value is bound as `error`. `why` is used only
  for a `String` reason passed on as a message. `e` and `err` are never used.*
- **Mend.** S.
- **CI guard.** `contract` greps `\|e\||\|err\||Err\(e\)|Err\(err\)`.

#### S15 — Abbreviations, and two spellings of English

- **Evidence.**
  - **Abbreviations.** They are concentrated in jinja: `idx` 86 of 86
    occurrences, `msg` 8 of 10, `buf` 11 of 21, `args` 188 of 325.
  - **British and American spelling.** Both are used in identifiers:

    | British | Count | American | Count |
    | --- | --- | --- | --- |
    | `normalis-` | 10 | `normaliz-` | 6 |
    | `materialis-` | 14 | `materializ-` | 2 |
    | `dialling` | 6 | `dialing` | 3 |
    | `centre` | 5 | `center` | 2 |
    | `initialis-` | 1 | `initializ-` | 1 |
    | `optimis-` | 1 | `optimiz-` | 1 |
    | `colour` | 27 | `color` | 1 |

    CONTRIBUTING's prose is British ("optimised", "behaviour", "licence").
  - **German.** The identifier scan against a dictionary found none.
- **Established practice.** RFC 430 / API Guidelines C-CASE ask for words,
  not abbreviations. A project picks one English, as rustc's docs do.
- **Proposed rule.** *Identifiers are spelled in British English, as the
  documentation is (-ise, -our, -re, -lled). The exception is a name another
  API fixes (`Serialize`, `Authorization`, `canonicalize`). Abbreviations are
  the ones the glossary lists (`fmt`, `str`, `uid`, `gid`, `pid`, protocol
  names) and no others.*
- **Mend.** S outside jinja; jinja's are part of S24.
- **CI guard.** A word-list check in `contract`, beside the language check: a
  deny list of abbreviations (`idx`, `msg`, `buf`, `cfg`, `err`, `img`) and of
  `-iz(e|ed|es|ing|ation)` stems, with an allowlist for foreign API names.

#### S16 — 47 test names depart from the sentence convention

- **Evidence.**
  - 21 are `test_*`, all in jinja: `test_unescape`, `test_sizes`,
    `test_neg`, `test_adding`, `test_subtracting` and so on.
  - 12 are one word in `jinja/tests/jinja2.rs` (`syntax`, `corners`, `edges`,
    named after case files).
  - 14 are one word in `modules/tests/golden.rs` (`hostname`, `timezone`,
    `memory`, named after module ids).
- **Established practice.** Clippy `redundant_test_prefix`. The house
  convention is a sentence (3,108 of 3,155).
- **Proposed rule.** *A test is named as the sentence it proves. A test per
  case file or per module reads as a sentence too:
  `the_syntax_cases_render_as_jinja2_does`, `hostname_writes_its_goldens`.*
- **Mend.** S.
- **CI guard.** `clippy::redundant_test_prefix = "deny"`. `contract`: a
  `#[test]` name of fewer than three words fails.

#### S17 — One block, three module names

- **Evidence.**
  - **atomos-config** has three parallel hierarchies, one module per block.
    `coherence/network.rs` matches `schema/networks.rs` and
    `expectations/networks.rs`. `coherence/accounts.rs` matches
    `schema/users.rs` and `expectations/users.rs`.
  - **atomos-modules** has both `account.rs` and `users.rs`.
  - **atomos-keyring** has `credential.rs` and `credentials.rs` side by side,
    and `keep.rs` beside `kept.rs`.
  - **atomos-cli.** The subcommand modules are named for the command
    (`build`, `init`, `install`, `installer`, `validate`, `vault`), except
    `testing/` for `atomos test`. Helpers are gerunds (`placing`, `reading`)
    beside nouns (`material`, `machine`, `peers`).
- **Established practice.** The API Guidelines rule only case (C-CASE). Large
  codebases keep one name per concept across parallel trees (rustc's
  `rustc_*` crates mirror each other's module names).
- **Proposed rule.**
  - *A module that holds one configuration block's logic is named for the
    block's key, the same in `schema/`, `coherence/` and `expectations/`.*
  - *A CLI subcommand is one module named for the command (`testing` stays
    only if the glossary records why `test` is not used).*
  - *No two sibling modules differ only by inflection.*
- **Mend.** S.
- **CI guard.** `contract`: the file names in `coherence/` and
  `expectations/` are a subset of `schema/`'s, plus a listed set of
  cross-block modules.

### Ways of writing

#### S18 — String-typed errors in the libraries

- **Evidence.**
  - **`Result<_, String>`.** 252 functions return it outside tests: 128 in
    the crates that have a library (engine 35, image 34, testkit 17, dyndns
    11, init 8, keyring 8, template 8, config 4, https 3), 52 of them `pub`.
    The other 124 are in testd (106) and cli (18).
  - **Other string-shaped errors:**
    - `Result<_, &'static str>`: 4;
    - newtypes over a string: `Refusal(pub String)` ×2,
      `Malformed(pub &'static str)`;
    - 26 `io::Error::other(…)` that carry a message through an I/O error.
  - **Where to start.** The `pub` ones are concentrated in
    `engine/src/store.rs` (8) and `testkit/src/{qemu,monitor,screen}.rs`
    (14).
- **Established practice.** API Guidelines C-GOOD-ERR: a `String` cannot be
  matched, has no `source()` chain, and cannot carry the location §6 asks for.
- **Proposed rule.** *A library function's error is a type of its own crate,
  made with `thiserror`. `String` and `&str` are never an error type outside
  `atomos-cli` and test code.*
- **Mend.** L (about three days: engine, image, then the rest).
- **CI guard.** `contract`: `Result<…, String>` or `Result<…, &'static str>`
  in non-test library code fails, against a list
  (`ci/string-errors.tsv`) that only shrinks.

#### S19 — 13 errors say their cause twice (§6)

- **Evidence.** Each of these variants has a `#[source]` or `#[from]` field
  and also prints it in its message:
  - `engine::outputs::TooSmall` "the disk: {0}";
  - `image::read::Error::Io` "{}: {source}";
  - `keyring::credential` `Unreadable` "…cannot be read: {0}";
  - `keyring::kept` `File` and `Vault` "…: {source}";
  - in `keyring/src/main.rs`, `Unreadable`, `Asking`, `Vault`, `Table`,
    `Tables`, `Credentials`, and `Socket` "…cannot be made: {1}";
  - `tui::Error::Terminal` "{what}: {source}".

  Through `anyhow`'s `{:#}`, each prints its innermost cause twice.
- **Established practice.** The rule is §6's. The Rust error-handling project
  group's guidance (2021) is the same: return the cause as the source *or*
  print it, not both.
- **Proposed rule.** Already in §6. The enforcement is missing.
- **Mend.** S.
- **CI guard.** A test in each crate, or a `contract` script, fails a variant
  whose format string names its `#[source]`/`#[from]` field.

#### S20 — Suppressions are `#[allow]`, which never notices it has gone stale

- **Evidence.** 31 `#[allow]` and 0 `#[expect]`. All 31 are justified, and
  §10 is upheld. Of them, 15 are in jinja, 8 in engine, 3 `deprecated` on one
  sandbox call, and 2 `dead_code`.
- **Established practice.** `#[expect(lint, reason = "…")]`, stable since
  Rust 1.81 (RFC 2383), warns when the lint no longer fires. Clippy's
  `allow_attributes` and `allow_attributes_without_reason` (restriction)
  enforce it.
- **Proposed rule.** *A lint is suppressed with `#[expect(lint, reason =
  "…")]`. `#[allow]` only where a lint fires in some configurations and not in
  others (a shared test helper), with the reason. The one `allow(unsafe_code)`
  of §3 stays as §3 words it.*
- **Mend.** S.
- **CI guard.** `clippy::allow_attributes_without_reason = "deny"` and
  `clippy::allow_attributes = "deny"` in the workspace lints. The reason then
  sits in the attribute, and the `lint` stage's rule §5d rule 23
  (`atomos-conformance`) holds an `expect`, one a `cfg_attr` applies, and the
  `unsafe` case.

#### S21 — Derive lists in no fixed order

- **Evidence.**
  - 769 `#[derive]`; 674 begin with `Debug`.
  - 10 trait sets appear in several orders:
    - `Debug, Clone, Copy, PartialEq, Eq` 64 times, and 8 times in four
      other orders;
    - `Clone, Copy` 12 times against `Copy, Clone` 6;
    - `Default` at positions 2, 3 or 5.
  - 48 derives list std traits out of std's documented order.
- **Established practice.** No stable rustfmt option. The common convention
  follows the order in which std documents its derivable traits.
- **Proposed rule.** *A derive lists `Debug, Clone, Copy, PartialEq, Eq,
  PartialOrd, Ord, Hash, Default`, as needed, in that order. Then `Serialize,
  Deserialize`, then `thiserror::Error`.*
- **Mend.** S (mechanical, scriptable with an autofix).
- **CI guard.** A script in the `format` stage.

#### S22 — Import groups: 15 files depart, and the rule is unwritten

- **Evidence.**
  - 457 of 472 files group imports as std, then external and workspace
    crates, then `crate`/`super`, separated by blank lines.
  - 15 depart:
    - `cli/tests/{keys,recorded,settings,vault}.rs` put `use common::…`
      first;
    - `engine/src/openpgp/key.rs` and `jinja/src/vm/fuel.rs` put `super`
      before std;
    - `config/src/project.rs`, `engine/src/store.rs` and
      `modules/src/systemd.rs` put `pub use` after the private groups;
    - `config/src/lib.rs` puts `pub use` before `use std`.
  - Workspace crates share the external group in 48 files and have a group
    of their own in 2 (`engine/src/store.rs`, `engine/src/sandbox/mod.rs`).
- **Established practice.** rustfmt's `group_imports = "StdExternalCrate"` is
  unstable, and §2 forbids it. rust-analyzer inserts imports in the same
  three groups.
- **Proposed rule.** *Imports are three groups, separated by a blank line:
  `std`; external and workspace crates; `crate`, `super` and test-local
  modules such as `common`. Re-exports (`pub use`) come after them, as a
  fourth group.*
- **Mend.** S.
- **CI guard.** A script in the `format` stage, since rustfmt cannot hold it
  on stable.

#### S23 — The daemons write journald priorities as magic digits

- **Evidence.** 32 `eprintln!("<N>atomos-…: …")` in `atomos-dyndns` (13
  lines) and `atomos-keyring` (19). Each has its own literal priority
  (`<2>`…`<6>`) and its own copy of the program name. Generated shell in
  `modules/src/{health,storage}.rs` writes `<2>` and `<4>` the same way.
- **Established practice.** sd-daemon(3) names the prefixes (`SD_ERR` and
  so on). One function per program for a log line.
- **Proposed rule.** *A program inside an image writes a journal line through
  one function of its own, `say(Priority, …)`, with the priority named. No
  `eprintln!` elsewhere in it.*
- **Mend.** S.
- **CI guard.** `contract`: `eprintln!("<` outside that function fails.

#### S24 — atomos-jinja is held to a different style

- **Evidence.** Decision 0030 says jinja is "held to this repository's rules
  like any other crate". The tree says otherwise:
  - `#![deny(missing_docs)]` where every other root has `warn`;
  - 23 of the 24 `src` files that lack a `//!` module doc;
  - 65 of its 477 `pub(crate)` items undocumented, where the other crates
    document about 100 %;
  - all 21 `test_*` test names;
  - all 4 `#[non_exhaustive]`;
  - the workspace's only `#[macro_use]` and its only `utils` module;
  - 15 of the 31 `#[allow]`s and 21 of the 23 `unreachable!`s;
  - most of the abbreviations and the `e`/`err` bindings (S14, S15);
  - the only `pub use self::…`.
- **Established practice.** An adopted codebase is converted to the house
  rules when it is adopted, or kept as an unmodified vendored dependency —
  not left half-way.
- **Proposed rule.** *No crate is exempt from this section. Code adopted from
  elsewhere is brought to it in the round it is adopted. `#[non_exhaustive]`
  is not used inside the workspace: an exhaustive match is how a new variant
  is found everywhere it matters.*
- **Mend.** L (2–3 days), largely covered by the guards of S8, S14–S16 and
  S20.
- **CI guard.** `contract`: every `src` file has `//!` after its SPDX line,
  and `#[non_exhaustive]` and `#[macro_use]` fail.

#### S25 — Six structs mix public and private fields

- **Evidence.** Of 322 public structs with named fields, 243 have all fields
  `pub` (records), 73 have all fields private (types with an invariant), and
  6 mix the two (engine 5, jinja 1).
- **Established practice.** API Guidelines C-STRUCT-PRIVATE. Clippy
  `partial_pub_fields` (restriction).
- **Proposed rule.** *A struct's fields are all public, a record, or all
  private, a type with an invariant and its methods.*
- **Mend.** S.
- **CI guard.** `clippy::partial_pub_fields = "deny"`.

#### S26 — Documentation of crate-internal items is a habit, not a rule

- **Evidence.** `missing_docs` covers only exported items, and those are
  documented. `pub(crate)` items are documented by habit: cli 178 of 178,
  testd 110 of 111, jinja 412 of 477. Private items: 3,090 of 4,285 (72 %).
- **Established practice.** Clippy `missing_docs_in_private_items`
  (restriction) for the strict form. Most large projects require docs only on
  what crosses a module boundary.
- **Proposed rule.** *Every item visible beyond its module (`pub`,
  `pub(crate)`, `pub(super)`) carries a `///`.*
- **Mend.** S, beyond jinja's share in S24.
- **CI guard.** A script, since there is no lint for "crosses a module".

### Tests

#### S27 — Sixteen hand-written temporary-directory types

- **Evidence.**
  - No `tempfile`.
  - 177 calls to `std::env::temp_dir()` in 101 files across 14 crates.
  - 16 RAII types that remove a directory on drop (`Workspace` ×12,
    `Scratch` ×4) and 21 `impl Drop` doing `remove_dir_all`. Engine alone has
    5 `Workspace` copies in `tests/`.
  - Directory names are built by hand as `atomos-<topic>-<name>-<pid>`.
  - Only 4 uses of `CARGO_TARGET_TMPDIR`.
  - `/tmp` is a memory file system on the build machine, and §10 keeps the
    acceptance tests' directories under `/var/tmp` for that reason.
- **Established practice.** `tempfile::TempDir` (used by cargo and the rest of
  the ecosystem). `CARGO_TARGET_TMPDIR`, which Cargo sets for integration
  tests since 1.54.
- **Proposed rule.** *A test's directory is a `tempfile::TempDir`, made under
  `CARGO_TARGET_TMPDIR` in an integration test and under `env::temp_dir()`
  only in a unit test. No test writes its own drop guard.* This needs a
  decision record for `tempfile` as a dev-dependency (§4).
- **Mend.** M (mechanical, 101 files).
- **CI guard.** In `clippy.toml`, `disallowed-methods = [{ path =
  "std::env::temp_dir", reason = "use tempfile under CARGO_TARGET_TMPDIR" }]`.

#### S28 — Test helpers copied between a crate's test files

- **Evidence.**
  - **atomos-modules:** `fn build` is defined in 21 test files, `fn text` in
    13, and the fake sandbox `struct Recording` in 10, although
    `tests/base/mod.rs` exists.
  - **atomos-engine:** `Workspace` ×5, `workspace` ×3, and `registry`,
    `moment`, `image`, `fixture` ×3 each. It has no `tests/common`.
  - **atomos-config:** `refused`, `expect_invalid` ×3.
  - **atomos-image:** `written`, `guid` ×3.
  - **Names of the shared module:** `tests/common/` (cli, config, keyring),
    `tests/base/` (modules), `tests/squashfs_reader/` (image).
  - **Across crates:** five copies of `tests/linked.rs` (180 lines), one
    each in cli, dyndns, init, keyring and testd.
- **Established practice.** The Book, ch. 11.3: helpers in
  `tests/common/mod.rs`.
- **Proposed rule.** *A helper two test files of one crate need is in that
  crate's `tests/common/` (topics as `tests/common/<topic>.rs`). A helper two
  crates' tests need is in `atomos-testkit`, unless the testkit depends on
  the crate, in which case it goes in that crate's `tests/common/`.*
- **Mend.** M. Do it after S27, which removes a third of the copies.
- **CI guard.** `contract`: a non-test `fn` or `struct` name defined in two
  files of one crate's `tests/` fails. `main` in `harness = false` targets is
  excepted.

#### S29 — Three ways to gate a test, and five ways to say why it is ignored

- **Evidence.**
  - **Features.** Cargo features `network` (engine, modules, oci) and `qemu`
    (cli, testkit). They are gated once per file (`#![cfg(feature)]`, 5
    files), but 40+ times item by item in `modules/tests/apt.rs` and
    `flood.rs` (`harness = false`).
  - **Ignore reasons.** 110 `#[ignore = "…"]` give them in five phrasings:

    | Phrasing | Count |
    | --- | --- |
    | "an oracle: needs X, and the mechanism stage runs it" | 71+ |
    | "oracle: needs python3 with Jinja2" (jinja) | 10 |
    | "needs X; the mechanism stage runs it or reports a skip" | 5 |
    | "… where that is installed" | 3 |
    | "… where that is there" | 2 |

    One names an "oracle stage" that does not exist
    (`config/src/expectations/backup.rs:310`).
  - **Oracle file names.** Oracle tests sit in `*_oracle.rs` files in three
    places (`engine/tests/{keys,peers}_oracle.rs`,
    `image/tests/squashfs_oracle.rs`) and in topic files elsewhere
    (`image/tests/{gpt,fat,qcow2}.rs`).
- **Established practice.** libtest's `#[ignore = "reason"]`. The Cargo Book,
  "Features": features are additive. `required-features` on a `[[test]]`
  gates a whole target.
- **Proposed rule.**
  - *A test that asks a program is `#[ignore = "an oracle: needs <programs>,
    and the mechanism stage runs it"]`, word for word.*
  - *A test that needs something outside the machine is behind the feature
    named for it (`network`, `qemu`): once per file with
    `#![cfg(feature = "…")]`, or with `required-features` for a
    `harness = false` target.*
  - *Oracle tests sit with their topic; there is no `_oracle` file suffix.*
- **Mend.** S.
- **CI guard.** `contract`: an `ignore` reason must match the pattern (with
  the measurement form as the one other), and `cfg(feature` must not appear
  below a file's first item.

#### S30 — Property tests choose their own case counts

- **Evidence.** 9 files set a count (64, 300, 400, 512 ×3, 2,048, 4,096) in
  two spellings (`with_cases(n)` and `{ cases: n, ..default() }`). 16 use
  proptest's default, 256. No rule says which.
- **Established practice.** proptest reads `PROPTEST_CASES`, so a run sets
  the depth and a file sets only a ratio it needs.
- **Proposed rule.** *A property test runs the case count of its tier, which
  `ci/run-all.sh` sets with `PROPTEST_CASES`. A file sets its own only with
  `ProptestConfig::with_cases` and a comment saying why.*
- **Mend.** S.
- **CI guard.** `contract` greps for the struct spelling and for an uncommented
  `with_cases`.

### Duplication

#### S31 — Bytes to hex, a dozen times

- **Evidence.**
  - **In atomos-engine alone,** five versions:
    - `manifest::hex` (`pub(crate)`);
    - `openpgp::hex` (upper case);
    - `store::hex(&Digest)`, which strips `"sha256:"` from a `Display`;
    - an inline loop at `store.rs:847`;
    - `index::sha256`;
    - and the `Display` of `keys::Key`.
  - **In other crates:** cli `install.rs:494`, init `esp.rs:375`, oci
    `client.rs:702`, settings `profiles.rs:861`, vault `lib.rs:140`, pppoe
    `beyond.rs:191`.
  - **In tests:** `engine/tests/index.rs:25`, `oci/tests/tar.rs:67`.
- **Established practice.** The `hex` crate, which is ubiquitous, or one
  function per side.
- **Proposed rule.** *A helper that two modules need is written once, in the
  lowest crate both may depend on.* Where §5 leaves no crate both may reach,
  the owner decides: a widely used crate (§4: `hex`), or a leaf crate of the
  workspace's own.
- **Mend.** S inside engine now, M across crates after the decision.
- **CI guard.** `contract`: `{byte:02x}`/`{:02x}` outside the one place fails.

#### S32 — The kernel's tables, parsed three times

- **Evidence.** `/proc/self/mountinfo` is read by three parsers with
  different rules:
  - `cli/src/device.rs`, `in_use` and `mounted` (the reader of
    `atomos write-image` when this was found, removed by decision 0133);
  - `engine/src/sandbox/mod.rs:2027`, which unescapes octal;
  - `testd/src/full.rs:38`, which splits on `" - "` and does not unescape.

  `/proc/meminfo` is read by five generated shell snippets in
  `config/src/expectations/{memory,kiosk,tests}.rs`.
- **Established practice.** One pure, fuzzed parser per format (§7). The
  `procfs` crate is the ecosystem's.
- **Proposed rule.** As in S31: one reader per kernel table, a pure function,
  fuzzed.
- **Mend.** M. This needs the same leaf-crate decision, because cli, engine
  and testd are on both sides of §5.
- **CI guard.** `contract`: the path literal outside its one module fails.

#### S33 — Two build scripts share code by copy

- **Evidence.** `engine/build.rs` (161 lines) and `modules/build.rs` (263)
  both define `rust_files`, `read` and `unreadable`, and the same FNV-1a
  `hash` with the same `START = 0xcbf2_9ce4_8422_2325`.
- **Established practice.** A `[build-dependencies]` path crate, or one file
  both scripts include.
- **Proposed rule.** *Code that two build scripts share is written once.* The
  owner decides between a build-dependency crate (`atomos-epoch`, against
  §5's bar) and one file both include with `#[path]`.
- **Mend.** S.
- **CI guard.** None beyond the duplicate-function check of S28 extended to
  `build.rs`.

---

## 2. Rules in CONTRIBUTING that the code breaks

| # | Rule | Evidence |
| --- | --- | --- |
| R1 | §5: "All twenty-one crates" | 22 crates, and the §5 table has 22 rows. The root `Cargo.toml` comment says "The twenty crates". The growth sentence stops at twenty-one. |
| R2 | §5 dependency prose | (a) "`atomos-installer` depends on `atomos-settings`": its manifest depends on `atomos-output` only. (b) "`atomos-testkit` … may depend on `atomos-image` … and `atomos-init`": it has no normal internal dependency (only `atomos-image` for its tests). (c) "`atomos-cli`'s [tests] boot one with `atomos-testkit`" as a development dependency: it is also a normal dependency of the shipped binary (S3). |
| R3 | §6 enforcement: the test kit is exempt from the panic check because it is "the acceptance tests' harness" | Part of it is linked into `atomos` (S3). `ci/run-all.sh:1193` says it "is in no image" and "a development dependency of one crate". |
| R4 | §6: "`thiserror` for library errors" | 128 non-test functions in library crates return `Result<_, String>`, 52 of them `pub`. Also 4 `Result<_, &'static str>` and 3 newtypes over strings (S18). |
| R5 | §6: "An error says its cause once" | 13 variants print their `#[source]`/`#[from]` field (S19). |
| R6 | §7: "Every parser is a pure function `&[u8] -> Result<T, E>`" | 23 of the 27 `read`/`parse`/`from_text` take `&str`. 13 return `Option`, 2 `Result<_, String>`, 2 `Result<_, &'static str>` (S13). Either the code or the sentence changes; the owner decides which. |
| R7 | §7: "Timeouts are assigned in categories … A test without a category gets the strictest one" | No category type, table or default exists. `tests/` holds 92 literal `Duration::from_*` values with 21 distinct values (10 ms to 300 s). Only the acceptance tests' deadlines are measured (Q-188). |
| R8 | §3: "Every program is built for the GNU target"; §5c: nothing unused stays | `rust-toolchain.toml` still installs `x86_64-unknown-linux-musl`, which no build, script or test names. |
| R9 | Decision 0030: jinja "held to this repository's rules like any other crate" | S24. |
| R10 | §8: full API docs | Exported items: 100 %, held by the lint. 24 `src` files have no module doc (23 in jinja), and jinja's crate-internal surface is 86 % documented. The lint cannot see either (S24, S26). |

Upheld, for contrast: §3's roots and allow; §6's unwrap/expect outside the
harness; §6b's print rule; §10's justified allows; §11's SPDX.

---

## 3. The rules

Written into CONTRIBUTING as §5d (2026-12-10).

---

## 4. The order to mend in

Slices of about a day. Each leaves the tree green and adds its guard in the
same commit, so that what it mends cannot come back. Slices with no arrow
between them are independent.

| Slice | What | Findings | Needs |
| --- | --- | --- | --- |
| 1 | **Lints that are free now.** `partial_pub_fields`, `tests_outside_test_module`, `redundant_test_prefix`, `allow_attributes(_without_reason)` to `deny`; turn the 31 `allow`s into `expect`; rename jinja's 21 `test_*`; fix the 6 mixed structs; the 3 module moves with `self_named_module_files`. **Done (2026-12-10).** Five lints at `deny`; `tests_outside_test_module` left out, since it fires on every `#[test]` of an integration test (2,135 in 138 files), which no `#[cfg(test)]` module holds. Of the 31 `allow`s, 27 are `expect`s, one turned out stale and went (a cast clippy now sees is masked to 32 bits), one is an `expect` on the one expansion of a macro where it fires, one expects `non_snake_case` alone (the `unused` beside it never fired), and §3's `allow(unsafe_code)` stays, under an `expect` of the two attribute lints. The lint sees two structs; the four public ones of mixed fields are mended (`Entry`, `Resolved` records; `Keyring`, `Stages` all private). | S5, S16 (part), S20, S25 | Owner: S5's form |
| 2 | **Manifests.** `[workspace.dependencies]`, the order of sections and keys, `publish = false`, descriptions equal to §5, the duplicate testkit edge, the fuzz lock refreshed; and R1, R2, R8 (the text of §5, the musl target). **Done (2026-12-10).** The 28 external dependencies and the 18 crates another depends on are named once, in the root's `[workspace.dependencies]`; every member writes `{ workspace = true }` and adds only its own features, while default features, and the features every member needs (flate2's and zstd's Debian libraries, proptest's and tracing's `std`), are the workspace's. The three drifts are closed at the newer version the lock already resolved: serde_json 1.0.151, thiserror 2.0.21, zeroize 1.9.0. `Cargo.lock` and `fuzz/Cargo.lock` needed no change, every crate resolves the same features, and `cargo tree -d` lists the same 7 entries before and after (the fuzz project 4). Every member has the one section order with sorted keys and inherits `publish = false`; 12 descriptions and 14 rows of §5's table changed until all 22 say the same sentence. Two duplicate edges are gone: atomos-cli's testkit under `[dev-dependencies]` (the product's use of it stays for slice 3), and atomos-image's zstd likewise. §5 counts twenty-two crates, and its prose on the installer, the settings and the testkit says what the manifests do; the musl target is gone. Guard: `check_manifests` in the `deps` stage. | S1, S2, R1, R2, R8 | — |
| 3 | **The harness boundary.** QMP into the product; testkit to dev-only; one definition of QEMU's and OVMF's paths; the direction table tightened; R3's comment. **Done (2026-12-10).** The testkit's own driver and screen use QMP too, so the client could not move into `atomos-cli`, a program no crate links; §5d rule 28 puts a helper both sides need in a leaf crate named for what it holds where no crate both may reach holds that responsibility, and the one both could reach, `atomos-image`, encodes images. So `monitor.rs` moved into a twenty-third crate, `atomos-qemu`, which depends on nothing of this project and also names QEMU's and OVMF's paths once (`QEMU`, `FIRMWARE`, `VARIABLES`); `atomos-cli` and `atomos-testkit` both link it, and the testkit starts QEMU by that absolute path now, as `atomos test` does. The testkit's QMP test stays in its `tests/monitor.rs`, where one fake QMP holds the client and the screen's keys. Edges a build links: `atomos-cli -> atomos-testkit` gone, `atomos-cli -> atomos-qemu` and `atomos-testkit -> atomos-qemu` new; `atomos-cli` takes the testkit under `[dev-dependencies]`. `atomos-modulekit` and `atomos-modules` had no normal edge to the testkit, so only the table changed. Guard: the `contract` stage's direction table names `atomos-testkit` on no crate's line, says how to mend such an edge, and lost the seven entries no manifest uses besides (`atomos-modulekit` and `atomos-modules` -> testkit; testkit -> config, image, init; installer -> settings, tui), §5's prose saying the last four are added there when made. R3's two comments say what is true. | S3, R3 | — |
| 4 | **Error names and causes.** The 13 double causes; 4 `…Error` renamed; 3 hand-written impls to `thiserror`; their guards. **Done (2026-12-10).** Fourteen variants said their cause twice: S19's thirteen and `dyndns::update::Error::Unreachable`, "{server}: {source}", which came after the audit. Each keeps its cause as `source()`, an error a caller may inspect, and its message no longer prints it (§6): "the disk", "{path}", "the runtime vault at {path}", "{what}", "{server}", and the keyring's "... cannot be read", "... cannot be made" without the cause after a colon. A chain printed through anyhow's `{:#}` says each cause once now. Where such an error became text by its message alone -- the keyring's last journal line and its answer to a unit handing a secret over, dyndns's line on an update that failed -- it is said with every cause under it, by a `said` of the crate's own as `atomos_modulekit::said` does; §5 leaves the two daemons and modulekit no crate all three may reach, so the three copies are slice 22's. The four `...Error` types were each their module's one error and are `Error` (rule 16): `atomos_config::Error`, `rootfs::Error` and `sources::Error` in modulekit, `reference::Error` in oci. `image::disk::TooSmall` and `engine::watchdog::Overran` derive `thiserror::Error`, their messages the same; `jinja::Error` stays written by hand, on `ci/hand-written-errors.tsv`: §5 and decision 0030 have atomos-jinja depend on nothing at all, thiserror would be its first dependency, and that is the owner's to decide. The files touched bind an error as `error`. Guards in `contract`: `check_error_causes` (a message that prints what it returns as `source()`), `check_error_names` (a type `...Error` outside tests), `check_error_impls` (an `impl Error` written by hand, against the list, which only shrinks). | S11, S19, R5 | — |
| 5–7 | **Typed errors.** Write `ci/string-errors.tsv` and its guard first, then engine (day 5), image (day 6), and dyndns, init, keyring, template, https, config, testkit (day 7). **Slice 5 done (2026-12-10).** The list holds every function of a library crate's `src/` outside `atomos-cli` and tests whose return type has a `Result<_, String>` or `Result<_, &str>` in it, also inside `io::Result<...>` or an `impl Fn` it returns, by path and by name, `<Type>::` before it in an impl or a trait: 136 at first, 4 more than S18 counts beside its four `&'static str` -- two engine functions that return a closure, `keyring::keep::hand_over`'s `io::Result<Result<(), String>>`, and two in init -- and `atomos-qemu`'s 6, which slice 3 moved out of the testkit (engine 36, image 36, dyndns 11, testkit 11, init 10, keyring 9, template 8, qemu 6, config 5, https 3, modules 1). The engine's 35 of its own are typed, one `thiserror` enum a module, each variant named for its condition and saying its cause in its message, not as `source()`, so that what a person reads is word for word what the string said: `deb::Error`, `integrity::Error`, `index::Error` and `Malformed`, `material`'s private `openssh::Error`, `rescue::Error` and `Unusable` (gone 2026-12-24 with the rescue shell, D-20261224-1352), `sandbox::owners::Unready`, `snapshot::Error`, `store::Error`, `upstream::Error` and `Unfetched`. `Unfetched` is also the error of the two fetch callbacks, `upstream::Fetch` and `run::Download`, which every engine function that fetches passes on, and which the tests' fakes now give as the archive client's own error. The 36th, `store::Remembering::compress`, implements image's `squashfs::Compressor` and keeps its row until slice 6 types that trait. Where a typed error meets a record that keeps its text -- `store::Unstored::why`, `upstream::Asked::why`, `build::Error::Indexes`/`IndexesUnread`, `recorded::Refusal` -- it is said there with `to_string()`; those fields are a later slice's. The sandbox's error keeps `owners::Unready` whole, as `sandbox::Error::Unready`. Three tests more hold what was new and unreached: a keyring that does not read, lists that cannot be made or written or tidied, a release file no import answers with; `upstream.rs` is covered whole and off `ci/coverage-gaps.tsv`. 101 rows remain. Guard in `contract`: `check_string_errors` fails such a function not on the list, and a row whose function returns a string error no longer. **Slice 6 done (2026-12-10).** atomos-image's 36 are typed, and with them the `squashfs::Compressor` trait, whose `compress` gives `squashfs::Uncompressed` -- so the engine's `store::Remembering::compress` row went too, and the tests' compressors give the same type: `elf::Error`, `read::Unreadable` (the `why` of `read::Error::Unreadable`), `squashfs::Uncompressed` and `Undecompressed`, `squashfs::metadata::Error`, the tables' `squashfs::Undescribable` and the listings' `squashfs::Unnameable`, both re-exported beside `squashfs::Error`, whose `Unsupported(String)` and `Encoding(String)` became variants that keep the typed cause -- `LongLink`, `Owners`, `Attributes`, `Unnameable`, `Uncompressed`, `Stopped`. Every text is the string it replaces; the engine's `deliver::Error::Unusable` keeps an `elf::Error`. **Slice 7 done (2026-12-10).** The rest are typed, crate by crate: template's `yaml::Unprintable` and `Misplaced` (the `why` of `Unplaceable`, said as text where the crate's `Error` keeps it); https's `tls::Error`; config's `expectations::wire::Error`, `schema::kiosk::Unlistable` and `schema::variables::Unstructured`, which the engine's `variables::Error::Unparsable` keeps; modules' `backend_of` gives `atomos_modulekit::Error::Unsupported`, the error its one caller, the module's `run`, gives by the `Module` trait; qemu's `monitor::Error`; dyndns's `address::Error` and `Unlisted`, `dyndns2::Error`, `settings::Error`, `tsig::Unkeyed` and the program's own `Error`, an update said with every cause under it as before; init's `boot::Error` and `Unsized`, and `machine_id`'s `Error`; keyring's `credentials::Unnamed` and `GivenTwice`, `peer::Untold`, `issue::Error`, `keep::Refused` for what a unit is answered, and the private `give::Error` and `keep::Error`; testkit's `screen::Error` and `qemu::Unstopped`. `thiserror` is new to atomos-https, atomos-qemu, atomos-init and atomos-testkit. `ci/string-errors.tsv` holds no row, and its guard keeps it so. Text a field still keeps -- `credentials::Malformed::why`, `tls::Met::verified`, the template's `Error::Unrenderable::why` -- is a later slice's. | S18, R4 | 4 |
| 8 | **Temporary directories.** Decision record for `tempfile`; `disallowed-methods`; 101 files. **Done (2026-12-10).** `tempfile` 3.27.0 is a development dependency of the 16 crates whose tests make a directory or a file, named once in `[workspace.dependencies]`, with decision record 0052; it brings `fastrand` into the lock and nothing else, and the fuzz lock does not change. 180 calls to `std::env::temp_dir()` in 102 files of 14 crates became `tempfile::Builder::new().prefix("atomos-<topic>-")` -- `.tempdir_in(env!("CARGO_TARGET_TMPDIR"))` in an integration test, `.tempdir()` in a unit test, a `NamedTempFile` for a file on its own -- and the two hand-made names under `CARGO_TARGET_TMPDIR` that were a test's own (atomos-oci's tar oracle, atomos-dyndns's announcement oracle) with them -- the acceptance tests' shared prober and downloads keep theirs; the counters that kept names apart went with the pid. Every hand-written type that removed a directory on drop is gone or now wraps a `TempDir` for its methods; a helper that made a directory returns its `TempDir`, so that the directory lives as long as the test uses it. A socket a test binds is bound through the directory's descriptor, `/proc/self/fd/N/<name>` (the concentrator's tests, the keyring's runtime tests, the motd socket in `atomos validate`'s tests, the testkit's QMP fake); three directories stay under the system's temporary directory with a comment saying why: the keyring's D-Bus session and the PostgreSQL oracle's, whose sockets another program binds by their paths, and one CLI test that reads `pwd` back whole from a summary that cuts a line at its width. Outside the tests, the testkit's acceptance workspace keeps `temp_dir()` where a machine has no `/var/tmp`, under an `expect` with its reason; the test daemon's TSIG MAC, which wrote its message to a temporary file for `openssl mac`, is computed by the OpenSSL library the daemon already links. Held by `disallowed-methods` in `clippy.toml`, which refuses `std::env::temp_dir` on every target. | S27 | Owner/§4 |
| 9 | **Shared test helpers.** `tests/common/` in engine; `build`, `text` and `Recording` into modules' `common`; the duplicate-helper guard. **Done (2026-12-10).** Every crate's shared test module is `tests/common/mod.rs`, its topics files beside it: atomos-modules' `tests/base/` moved there, with `build` (and `build_config`, `build_into` beneath it) in place of 21 copies, `files.rs` (`text`, `line`) and `sandboxes.rs` (`Nothing`, `Recording`); the fake sandbox keeps every call whole, and a test reads it as it did before, as commands, as words or as calls. atomos-engine has one now: `directory`, a `TempDir`, in place of five `Workspace` types and three `workspace` functions, and `cache`, `config`, `registry`, `moment`, `then`, `fixture`, with the stand-in modules `Reads` and `Writes` in `modules.rs`. atomos-config's gained `refusals.rs` (`expect_invalid`, `expect_contradiction`), `claims.rs`, `projects.rs` (`machine`, which `assembled` was too) and `caveats.rs`; atomos-image's `tests/squashfs_reader/` is `tests/common/squashfs_reader.rs`, beside `guid`, the little-endian readers, `file`, `noise` and `qemu_img`; atomos-cli's has `run`. Where copies differed only in what they parsed a file as or in a panic's text, they are one; where one name meant two things -- a `Recording` that keeps package lists and one that produces files, an `image` of a GPT table and one of a qcow2 disk, the big-endian readers of qcow2 -- each is named for what it is, in 10 crates. The five `tests/linked.rs` stay copies: what they share is reading a program's ELF header, which is `atomos_image::elf`, and the testkit links no `atomos-image` -- §5 permits that edge, the direction table does not hold it yet, and adding it is the owner's (rule 30). Guard: `check_test_helpers` in `contract` fails a `fn`, `struct` or `enum` defined at the top level of two files of one crate's `tests/` -- `#[test]` functions, `main` of a `harness = false` target and `tests/common/` not counted -- against `ci/test-helpers.tsv`, which holds no row and only shrinks. | S28 | 8 |
| 10 | **Test conventions.** One test module per file; the four `tests` modules renamed; the ignore reasons; feature gating; proptest counts; one-word test names. **Done (2026-12-10).** Every file under `src/` has at most one test module, `#[cfg(test)] mod tests`, its last item, its topics nested modules inside it: `engine/src/build.rs`'s five, `sandbox/kept.rs`'s three, `testkit/src/qemu.rs`'s three, and `order.rs`, `sandbox/tree.rs`, `testd/src/claim.rs` and `vault/src/format.rs`'s two each gathered, a nested module reaching its file's items by `crate::` paths; `squashfs/mod.rs`'s `described` is `tests`; the sandbox's coverage module, whose own test module sat inside it, has its tests in the file's, under `#[cfg(coverage)]`, its `copied` and `LARGEST` `pub(super)` for them; the two test modules that were files of their own are topics of their module's: atomos-oci's conversation inline, and `modules/src/reach.rs` included there as the build script includes it, its row on `ci/coverage-gaps.tsv` gone with the file. The 17 `use super::*` name what they use, a name of `std` or another crate imported from there and not through `super`. The four modules called `tests` that are not tests are `operator_tests` in `schema/`, `coherence/` and `expectations/` alike, and atomos-jinja's `predicates`, both in the glossary; cargo-llvm-cov leaves a file called `tests.rs` unmeasured, so `predicates.rs` was measured for the first time, and the one line it had that no test reached -- an iterable that may not know its length, asked `is sequence` -- has a test now. The 26 tests named in fewer than three words read as sentences: jinja's `the_<cases>_cases_render_as_jinja2_does`, the goldens' `<module>_writes_its_goldens`; none of them is ignored, so no filter of the mechanism stage changed. Every oracle says `an oracle: needs <programs>, and the mechanism stage runs it` -- 21 reasons in five files rephrased, the "oracle stage" among them -- and the measurement's is the one other form; the test that needs root to make a loop device is neither, and is on `ci/ignore-reasons.tsv` for the owner. `keys_oracle.rs` and `peers_oracle.rs` are atomos-engine's `keys.rs` and `peers.rs`, and `squashfs_oracle.rs` is part of atomos-image's `squashfs.rs`; the test names are the same, so the oracle groups run them as before. atomos-modules' `apt` and `flood`, `harness = false`, are gated by `required-features = ["network"]` in place of 42 item-by-item `cfg`s. The nine case counts a property test sets are `ProptestConfig::with_cases`, the three struct literals among them, each with a comment saying why it departs from the tier's; their values are as they were. Guards in `contract`: `check_test_modules` (S8, S9), `check_test_names` (S16), `check_test_gates` (S29) against `ci/ignore-reasons.tsv`, which only shrinks, and `check_property_cases` (S30). No tier sets `PROPTEST_CASES` yet, so every tier runs proptest's 256; setting it is the pipeline's. | S8, S9, S16, S29, S30 | — |
| 11 | **Names.** `word`/`said`; error bindings; British spelling; block-named modules in config; keyring's `credential(s)`; the word-list guard; the glossary. **Done (2026-12-10).** Only Rust identifiers changed: every message, serde name, YAML key, flag and file on disk reads as before. *S12:* the eight `as_str(self) -> &'static str` are `word`, and so are the two `name(self)` that spell a variant in a file, the UKI's PE section and the armour's `Hash:` header; the two `name(self)` a person reads, a warning's category and PPP's proof, are their `Display`, as are `delivery::Artefact`'s and `squashfs::Zstd`'s `described`; the vault's `Unlock::described`, a sentence for the summary, is `said`. Of the free functions, six that say a value for a person or the log are `said` (a disk, a recorded package, a kept address, a variable's value, an nftables value, a tar member's kind); oci's `shown`, which escapes a registry's text for the terminal, is `escaped`, the board's line `rendered`, the goldens' entry `golden_entry`. *S14:* nothing is bound as `e` or `err`: 365 tokens outside atomos-jinja and 108 in it, the error ones `error`, the rest named for what they are -- `expectation` (139 closures in config's tests), `entry`, `extension`, `expression`, `earliest`, `stderr`, `debug` for jinja's `DebugStruct`, and an RSA key's `n`, `e` as `modulus`, `exponent`. Of the 332 `why` bindings, the compiler was asked each one's type (a pattern `why @ ()` and a closure `|why: ()|`, undone after): 116 bind a string and stay; 78 bind a typed error and are `error` now; 115 fill an error's field that is itself called `why`, and stay, as the field init shorthand reads; 23 more bind a string too. *S15:* `dialed`, `dialing` are `dialled`, `dialling` (a field, parameters, locals, `DIALLED`, `DIALLING_CONFIGURATION`, and the test `a_session_dialled_again_moves_the_machine_where_the_world_asks_it`, which no filter of the mechanism stage names); the sandbox's `materialize` is `materialise`; atomos-modules' `account::authorize` is `authorise`, its locals `authorised`; `openpgp/armor.rs` is `armour.rs`, as its `armoured` and `armour` were already. A name another API or a program fixes is on `ci/foreign-words.tsv` with who fixes it: `Err`, `PathBuf`, `BufRead`, serde's `Serialize`, zeroize's names, `canonicalize`, HTTP's `Authorization`, `qemu-img`, `systemd-analyze`, and three for one file alone (nix's `PollFlags::ERR`, `Result::err` as a function, aead's `Payload { msg }`); atomos-jinja's 16 files with such a word are listed whole for slices 14-16. *S17:* `coherence/network.rs` is `networks.rs` and `coherence/accounts.rs` `users.rs`, as `schema/` names the blocks; the keyring's `credential.rs` is `hypervisor.rs` (the passphrase the hypervisor passes) and `kept.rs` `runtime.rs` (the runtime vault, which its tests were already called), so `atomos_keyring::runtime`, its row on `ci/coverage-gaps.tsv` following it, as `CORE_PATHS` follows `coherence/networks.rs`. atomos-modules' `account` and `users` stay: the §5a base module that makes an account and the §5b block of the people who log in are two things, and both names are module ids a plan and its goldens show; `testing` stays, its reason in the glossary. Guards in `contract`: `check_error_bindings` (S14), `check_text_methods` (S12), `check_identifier_words` (S15) against `ci/foreign-words.tsv`, which only shrinks, and `check_module_names` (S17) against `ci/cross-block-modules.tsv`, the 13 modules of `expectations/` that hold no one block's claims; the glossary has nine rows more. Error fields named `why` that hold a typed cause -- `why: std::io::Error` and the like, 65 -- stay `why`: thiserror makes a field named `source` the error's `source()`, and slice 4 says each cause once, in the message, so a reporter walking the chain would say it twice. | S12, S14, S15, S17 | Owner: S15's English |
| 12 | **Parsers.** `read`, its input and its error, after §7 is decided. **Done (2026-12-10).** §7 says what Q-339 decided: a parser is `read(input) -> Result<T, Error>`, its input `&str` where the format is text by its own definition and `&[u8]` for the rest, and §5d rule 17 adds that a function that cannot fail is named for what it answers. Only Rust names and signatures changed; every message and format reads as before. *Named `read`:* `atomos_config::parse`, beside `project::read`; `init::boot::parse`; oci's `Digest::parse` and `Reference::parse`; the test daemon's `json::parse`; and two parsers whose names said less, `engine::deb::shipped` and `image::squashfs::metadata::read_block`, so that `read_deb` and `read_metadata` feed a `read`. *`Option` to a typed `Result`:* `oci::challenge::Challenge::read` (`challenge::Error`, `NotBearer` and `Realmless`), `engine::peers::read` (`peers::Error`, `Missing` and `Portless`), `engine::sandbox::owners::read` (`owners::Malformed`); their callers say what they said. *`FromStr`:* the eight `from_text` of config's `units` -- `Size`, `Share`, `Memory`, `Duration`, `Limit`, `Rate`, `Speed`, `TimeOfDay` -- and backup's private `Every::from_text`, with the module's one error `units::Malformed { expected }`, "expected <EXPECTED>", the serde helper reading any `FromStr`; and dyndns's `update::Server::parse`, which fails only by a port that is none, with `update::Portless`. *Named for what it answers:* `dyndns2::read`, which gives every answer an `Outcome` and cannot fail, is `dyndns2::outcome`; `image::gpt::Guid::from_text`, which builds the module's own constants and panics on a typo there, is `Guid::from_written`, beside `from_bytes`. *Input:* no signature was wrong by the rule; three keep `&[u8]` for a format of text inside bytes that are the unit -- `oci::manifest::read`'s JSON body, the bytes its digest is checked over; `vault::authority::Root::read`, a vault entry; `owners::read`, an extended attribute's value. The fuzz target `parse_config` is `read_config`, its corpus with it; `.cargo/mutants.toml` and the §5a check's pattern follow the names. Guard: `check_parser_names` in `contract` fails a `parse` or `from_text` visible beyond its module and a fuzz target `read_*` that calls no `read`, against `ci/parser-names.tsv`, which only shrinks: atomos-jinja's compiler (slices 14-16), and seven targets that read their format through more than one function or a streaming reader -- `read_dns_answer`, `read_esp`, `read_https_head`, `read_image`, `read_pppoe_frame`, `read_tar`, `read_vault`. | S13, R6 | Owner: §7 |
| 13 | **Format scripts.** Derive order and import groups, with an autofix run once. **Done (2026-12-10).** Only attribute order, import order and blank lines changed. `ci/source-order.py` reads every tracked Rust file, its comments and literals masked so that a derive in a string or a golden is not one, and holds both rules; `derives --fix` and `imports --fix` mend what they find, and were run once, then `cargo fmt`, which keeps what they wrote. *S21:* §5d rule 24 now places the derives it did not name: after serde's, every other crate's -- clap's `Parser`, `Args`, `Subcommand`, `ValueEnum`, zeroize's `Zeroize`, `ZeroizeOnDrop` -- in the alphabetical order of its name, its path not counted, and the error derive last; a `derive` inside a `cfg_attr` is a list of its own, in the same order (the tree has none), and a macro's `$trait` is passed over. A list that spans lines is mended in place, each name moved into the slot its order gives it. 55 of 814 lists were out of order, in 39 files; the five clap derives were in order already. *S22:* the audit's 15 counted the file scope by a looser reading; held to rule 25 as written -- every scope, a test module's and a function's too; a test's `common`, a module or an enum the file declares in the third group; no blank line inside a group; `pub(crate) use` a re-export; and a scope's imports one run, nothing but attributes and comments between them -- 180 departures in 83 files: 52 at a file's scope (the 15, the integration tests that wrote `use common::` beside the crates, eight of atomos-config's tests whose `use common::` stood after `mod common;` and apart from the rest, the `pub use` written between functions in atomos-oci, atomos-output, atomos-vault and atomos-modules' `systemd.rs`, the Jinja engine's `pub(crate) use self::builtins::*` at the end of three files, `engine/src/store.rs`'s workspace crates in a group apart from openssl, and a std group split by a blank line in `run.rs`), and 31 only inside a `mod tests` or a function, where `use super::` came before `use std::`. Where a scope's imports were split by `mod` declarations alone, they stand after them, so that `mod common;` comes first; three tests' comments that explain the test stand above the imports again. Rule 25 says the one run and the third group's members, which it did not. Guards in `format`: `check_derive_order` and `check_import_groups`; §10's tool table names the script. | S21, S22 | — |
| 14–16 | **atomos-jinja.** Module docs, internal docs, abbreviations, bindings, `non_exhaustive`, `macro_use`, `utils`; most of its guards are in by now. **Slice 14 done (2026-12-10).** Only comments changed. Every file of a crate's `src/` says what it holds in a `//!` after its SPDX line: the 23 of atomos-jinja that did not, its `macros.rs` among them, whose plain comment became that doc; atomos-modules' `reach.rs`, which its build script and its tests `include!` and so can carry no inner doc, says it in the plain comment it had. Every item visible beyond its module -- `pub`, `pub(crate)`, `pub(super)`, `pub(in ...)`, 2,912 in all -- carries a `///`: 91 did not, 66 of them in atomos-jinja (the constant folding of its syntax tree, its tables of filters, tests and globals, the machine's stack and frames, the operators, the erased object's methods) and 25 in six other crates (atomos-config's `derive` of five expectation modules and `known_networks`, the OpenPGP reader's integers, squashfs's six inode kinds, atomos-output's four accessors, two constructors of the PPPoE simulator, the test daemon's `RECORD`). A field is no item and is not counted; `missing_docs` holds those a crate exports. atomos-jinja's root had `#![warn(missing_docs)]` already, as every root has. Guards in `contract`: `check_module_docs` fails a file of `src/` without its `//!`, and an `include!`d file without the plain comment that stands for it; `check_item_docs` fails an item visible beyond its module without a `///` -- a fn, struct, enum, union, trait, type, const, static, an inline module (whose `//!` counts) and a `macro_rules!` its file re-exports -- outside the `#[cfg(test)]` module, a `#[doc]` attribute counting as a doc. No lint draws the line at the module: `missing_docs` stops at what a crate exports, `missing_docs_in_private_items` asks for every private item too. **Slice 15 done (2026-12-10).** Only Rust identifiers changed in atomos-jinja, and one answer of `|split` (below); every filter, test and message a template author reads is as it was. *Words:* the 16 files listed whole on `ci/foreign-words.tsv` are off it, some 180 tokens renamed: `idx` is `index` (a loop's counter, its field and `loop`'s debug form among them; `position` in `Value::get_item_opt`, where `index` is the function that works it out), `current_idx`, `idx_span` are `current_index`, `index_span`, `msg` is `message`, `buf` is `bytes` (the inline string's), `encoded` and `joined`; the lexer's `Tokenizer`, `tokenizer`, `tokenize`, `tokenize_root` and `tokenize_block_or_var` are `Lexer`, `lexer`, `lex`, `lex_root` and `lex_block_or_variable`, as its module and its `LexerState` were already; `normalize*` and `materialize_seq_concat` are British, `not_serializable` `not_serialisable`; `process_err`, which gives an error its place in the template and fuel as its reason, is `place_error`, and `call_err`, `take_err`, `io_err` are `call_error`, `take_error`, `io_error`. Two names a template writes stay, on the list by file with that reason: the filters `center` and `capitalize`, Jinja2's own, in `filters.rs` and in `defaults.rs`, which registers them -- 4 rows for the 16. No `e` or `err` was left, nor a `test_` name. *Parser:* `compiler::parser::parse` and `Parser::parse` are `read`, and atomos-jinja's row on `ci/parser-names.tsv` is gone. *Re-exports:* the root's six `pub use self::...` are `pub use <module>::...`, as every other root writes them, and so are the three `pub(crate) use self::builtins::*`. *`utils`* is gone, its 500 lines to where they belong: `bounds` (the 16 MiB and 100,000-item bounds, their errors, `push_bounded`, `text_of`, `collect_bounded`, the hint taken only to 1,024), `escaping` (`AutoEscape`, `write_escaped`, `HtmlEscape`), `undefined` (Jinja2's `StrictUndefined`: `assert_defined`, `is_true`, `try_iter`, `undefined_lookup`) and `splitting` (Python's lines and whitespace words), each a module of the crate's root with its `//!`; the lexer's own `memchr`, `memstr` and string-literal `unescape` private in `lexer.rs`, `SealedMarker` in `functions.rs`, the poisoned-or-not `lock` beside the objects that take it in `value::object`, the keys' debug form private in `environment.rs`; each test with its code. The two lines of `utils.rs` no test reached each have one now, and its row on `ci/coverage-gaps.tsv` is gone: a value whose own formatting fails is a write failure, not text too long; and a word of more than one character split off by `|split(none, n)` -- which found that `' ab cd '|split(none, 2)` answered `['ab', 'cd', ' ']` where Python's `str.split` answers `['ab', 'cd']`: what is left after the last piece is dropped where it is only space, as Python drops it. The glossary has two rows more. **Slice 16 done (2026-12-10).** The four `#[non_exhaustive]` are gone -- atomos-jinja's `ValueKind`, `ErrorKind`, `ObjectRepr` and `Enumerator` -- and with them the one match beyond the crate that a wildcard closed, atomos-template's printing of a value into YAML, which names `String`, `Plain` and `Invalid` now, as it printed them before. The workspace's one `#[macro_use]` is gone: `ok!` and `some!` are re-exported from `macros.rs` with `pub(crate) use`, each with its `///`, and imported by path in the 17 files and the three `builtins` modules that use them. atomos-jinja had no `#[allow]` left since slice 1, and its 14 `#[expect]`s each name why; of its 21 `unreachable!`s one went -- the code generator's constant, which the folding above it took and which it loads itself now, so that `codegen.rs` is down to 10 uncovered lines on `ci/coverage-gaps.tsv` -- and the 20 that stay are the generator's and the machine's invariants on what an earlier instruction pushed or began, each saying so. Guard in `contract`: `check_attributes` fails `#[non_exhaustive]`, `#[macro_use]` and an `unreachable!` without its message, anywhere in the crates and the fuzz targets; rule 26 says the last two. Left for the owner: the abbreviations the deny list does not name -- `rv`, `ctx`, `val`, `expr`, `stmt`, `args`, `kwargs`, `lhs`, `rhs`, `op` -- which atomos-jinja writes most and other crates too (`args` 137 times outside it), a wider list being the workspace's; and jinja's hand-written error, on `ci/hand-written-errors.tsv`. | S24, S26, R9, R10 | 1, 11 |
| 17–19 | **Long files.** The eight over 3,000, one seam at a time; `ci/long-files.tsv`. **Done (2026-12-10).** atomos-config's four test files over 3,000 are `tests/<target>/main.rs` with a module a block beside it (projects' by claim), every target keeping its name and its tests, the largest file 948 lines. testd's `probe.rs` is `probe/`, a file a kind of check (17, the largest its `mod.rs`, 1,223); the sandbox's `owners.rs` is `owners/`, a file a family of system calls (10, the largest `switching.rs`, 1,109), its types and public surface in `mod.rs`; the cli's `testing/mod.rs` is seven files (the largest 1,046). The acceptance tests' `tests/qemu.rs` keeps every test in its root, so that the effect stage's exact names, `RELEASE_TIER_TESTS` (then `AGEING_TESTS`) and the times kept by name hold, and its helpers are `tests/acceptance/` (the effect stage's `tests/qemu*.rs` would take a `tests/qemu/` for targets): 2,340 lines, the tests alone. Two coverage rows rose by signature lines llvm-cov counts, which `pub(super)` made rustfmt wrap on functions no unit test reaches (probe +22, testing +7), with QA's leave. Guard: the `lint` stage's rule of §5d rule 10 (`atomos-conformance`, formerly `check_long_files` in `contract`) fails a file over 3,000 lines not on `ci/long-files.tsv`, which holds its header alone and only shrinks; counter-example `FAIL  crates/atomos-testd/src/counter_example.rs is 3001 lines long, over 3000 (§5d rule 10)`. | S6 | — |
| 20 | **Public surfaces.** One path per item; no re-export of another workspace crate. **Done (2026-12-11).** Only Rust paths changed. *Second paths:* 62 items had two -- a `pub use` beside the `pub mod` it came from -- and keep the one through their module, the shape §5d rule 11 now names per crate: config's root `Error`, `Location` (`error::`) and `Config` (`schema::`), and 33 its `schema` re-exported from its own `pub` block modules (`schema::networks::Network`, `schema::firewall::Port`, ...); engine's `Built`, `Plan`, `Planned`, `Report`; modulekit's 15 (`rootfs::Rootfs`, `sandbox::Sandbox`, `module::{Error, Module}`, `step::Step`, ...); oci's 7 (`digest::Digest`, `reference::Reference`, ...). A crate whose modules are its vocabulary keeps them `pub` and nothing at its root but what `lib.rs` defines; modulekit could not take the other shape, a facade at its root, since four of its modules each have an `Error`. A module that is private and re-exported from the `pub` module above it -- schema's `delivery`, `ssh`, `users`; engine's `openpgp` and `sandbox` parts; image's `squashfs` parts -- has one path already, and rule 11 says "from the module that declares it" rather than "from the root". *Another crate's items:* `engine::store::CEILING` is `atomos_cache::CEILING`, which atomos-cli now depends on (§5 permits the edge); `engine::outputs::Sink` is `atomos_image::sparse::Sink`; `engine::world::NAMES` and `modules::systemd::escaped_path` are private imports, their callers naming `atomos_config`'s. *A foreign type:* `serde_saphyr::Spanned` is re-exported at config's root, `atomos_config::Spanned`, with its comment, and no longer from `schema`. Since [decision 0126](../decisions/0126-atomos-yaml.md) there is no foreign type to re-export: `Spanned` is `atomos_yaml::Spanned`, named so by every caller, and config's root re-exports nothing. 227 files follow (fuzz's `apply_layer`, `read_names`, `read_registry_answer`, `render_config` among them), decision 0051 names `step::Step::new`, and the plan keys in `docs/cli.md` are the new source's. Guard: the `lint` stage's rule of §5d rule 11 (`atomos-conformance`, formerly `check_public_surfaces` in `contract`) walks each crate's modules from `lib.rs` and fails a `pub use` in a module a caller reaches of an item whose module a caller reaches too, any `pub use atomos_*`, and a foreign re-export below the root or with no comment above it. | S7 | — |
| 21 | **Data and fixtures.** `data/`, `tests/fixtures/`, no data in `src/`, no reading of another crate's tests. **Done (2026-12-11).** 83 files moved, their content unchanged, and every path that names them follows -- `include_str!`/`include_bytes!`, the paths tests join, three fuzz targets, seven pages under `docs/`. *Out of `src/`:* the prober's image, compiled into atomos-cli, is `atomos-cli/data/prober.atomos.yaml`; testd's `nft_answered.json`, a unit test's input, is `atomos-testd/tests/fixtures/nft/answered.json`. *What two crates need, in the owner's `data/`:* the four machines and nine projects (28 files) atomos-cli's acceptance tests boot, which atomos-config's and atomos-modules' tests read too, are `atomos-cli/data/machines/`; the vault written before OpenSSL, which atomos-cli's tests convert too, is `atomos-vault/data/before-openssl.vault`, and its runtime vault, the vault's tests' alone, `tests/fixtures/conversion/`; the prober's SSH limit, which atomos-cli's `ssh_limit` test read out of `atomos-testd/src/probe/audits.rs`, is testd's own `data/ssh-per-minute` and `data/ssh-burst`, compiled in by a `const` that stops the build on a file without a number -- a library of testd's, the other way, would have made its 94 functions of a `String` error a library's. atomos-config's test of every configuration reads each crate's `data/` where it read each crate's `src/` and `tests/`. *Into `tests/fixtures/<topic>/`:* engine's `index/`, `openpgp/` (with its `make-fixtures.sh`) and `cyclonedx/`; jinja's `tests/cases/` as `jinja2/`, the test that reads them; modules' six Debian units as `units/`; cli's three kiosk pages as `kiosk/`. Proptest's `*.proptest-regressions` stay where proptest keeps them; `config/data/package-accounts.py` writes compiled-in data, not a fixture, and keeps its name. Guard: `check_data_places` in `contract` fails a file under `src/` that is not Rust, one under `tests/` outside `tests/fixtures/<topic>/` and `tests/golden/<id>/`, and a string literal that climbs into another crate's `src/` or `tests/`, against `ci/data-places.tsv`, which only shrinks: the two build scripts that hash other crates' source into their epochs (slice 22's), atomos-modules' contract test, which reads the names of the tests a row names in atomos-settings' and atomos-cli's tests and the claims in atomos-config's source, and testkit's test of the schema's blocks. | S10 | — |
| 22 | **Shared helpers.** Hex, mountinfo, the build scripts' epoch code, the daemons' journal function. **Done (2026-12-11).** Three crates more, twenty-six, each a row of §5's table and a line of the direction table, depending on nothing of this project, by items 3 and 6 below. *S31:* bytes become hexadecimal through `hex` 0.4.3 (decision 0053), named once in `[workspace.dependencies]` and taken by atomos-cli, -engine, -init, -oci, -settings, -testd, -vault and atomos-modules' tests: the 23 hand-written `{byte:02x}` -- engine's `manifest::hex`, `openpgp::hex` and the two upper-case folds of `openpgp::key` (now `encode_upper`), `store::named`, `index::sha256` (gone; its callers use `manifest::digest`, the one SHA-256 in hex), the `Display` of `keys::Key`, the machine IDs of `atomos install` and of atomos-init (whose table of sixteen digits went), the test image's name, oci's `render`, settings' uuid, testd's SSID, the vault's passphrase and eight in tests (pppoe's hardware address aside, below), engine's two `sha256` of `tests/index.rs` and `tests/upstream.rs` one in its `tests/common/` -- and three readers of hex, the OCI digest's nibbles, the recorded state's `unhex` and the test keys', by `decode_to_slice`. A byte inside a wider format stays that format: pppoe's hardware address is one `format!` now. `store::hex(&Digest)`, which strips `sha256:` from a digest's text and writes no hex, stays. *S32:* `atomos-mounts` is the one reader of `/proc/self/mountinfo`: `read(&[u8]) -> Result<Vec<Mount>, Error>`, pure, bytes in since a path is bytes, each `Mount` its device, its place unescaped (the octal of a space, tab, newline and backslash, a backslash before anything else kept), its options and its type, a line that is no mount `Error::Malformed` with its number; `table()` reads the calling process's. `atomos write-image` (`atomos installer write` since decision 0133), the sandbox's `read_only_all_the_way_down` and the test daemon's `full::places` read it, each as before (an unreadable table is still none for the first and the last); the fuzz target `read_mountinfo` feeds it, with a corpus of two. `/proc/meminfo` is read in Rust by one test alone and stays; config's five readers are shell it generates. *S33:* `atomos-epoch`, a build dependency of atomos-engine and atomos-modules only, holds `START`, `hash` (FNV-1a), `rust_files`, `read` and `of(version, sources)`, its one error `Error` naming the path; each build script stops the build over it with its own sentence, as before, and the epochs are the numbers they were. cargo-machete reads no build script, so both manifests ignore the crate for it, with why. *S23:* `atomos-journal` holds `Priority` -- `Critical`, `Error`, `Warning`, `Notice`, `Info`, the five a program says, as sd-daemon(3) names them, its `Display` the `<N>` -- and `said`, an error with every cause under it, whose three copies (modulekit's, the keyring's, dyndns's) slice 4 left here; the engine and the modules' tests say errors through it. atomos-keyring writes every line through its one `say(Priority, ...)`, called as `say!(Priority::Info, "...")` with the words as `format!` takes them, the watch giving its lines with their priority; atomos-dyndns through its program's `say` and `say!` alike; atomos-init's `said(message, priority)` is `say(priority, message)`, its own `Priority` gone. Every line reads as before. The generated shell of modules' `health` and `storage`, which writes `<2>`, `<4>` and `<5>` with `echo`, is shell, not a program of ours, and stays. Guard: `check_shared_helpers` in `contract` fails a format string of one byte as two hex digits alone and a table of the sixteen digits (S31), the mount table's path outside atomos-mounts (S32), a string in code a build compiles that begins with a priority's digits, and an `eprint!` of atomos-keyring's or atomos-dyndns's outside its `say` (S23), and a `fn` or `const` two build scripts both define (S33); counter-examples, each FAIL: `crates/atomos-testd/src/counter_example.rs:6 writes bytes as hexadecimal by hand, "{byte:02x}" (§5d rule 28)`, `... names the kernel's mount table, /proc/self/mountinfo, outside atomos-mounts (§5d rule 28)`, `... writes a journal priority as the digits <3> (§5d rule 27)`, `crates/atomos-keyring/src/counter_example.rs:6 writes to standard error with eprintln! outside the program's say (§5d rule 27)`, `crates/atomos-mounts/build.rs and crates/atomos-engine/build.rs both define fn literal (§5d rule 8)`. | S23, S31, S32, S33 | Owner: leaf crate or `hex` |
| 23 | **Timeout categories.** A testkit type of named durations; literals moved onto it; the guard. **Done (2026-12-11).** `atomos_testkit::timeout::Timeout` names four categories for what a test waits for, each a `const fn duration`: `Answer`, something already running here answers -- a socket, a thread's channel, the bus, a server of the test's own -- 30 s, the strictest and the `Default`; `Start`, a program or server the test starts here comes up or runs through, 1 min; `Boot`, a machine under QEMU boots to where it says so, answers over its network or powers off, 5 min; `Scenario`, a machine through a scenario after its boot -- disturbed and answering again, dialling its provider, probing another, its breakers run -- 15 min. Each value is the longest literal moved onto it, so no bound is shorter than it was and a test that passes waits no longer; one that fails may take up to its category's value to say so (a 5 s wait moved onto `Answer` fails after 30 s, QA, 2026-12-11): 75 literals moved, `Answer` 19 (2 to 30 s), `Start` 14 (10 to 60 s), `Boot` 30 (30 s to 5 min), `Scenario` 12 (2 to 15 min), in 29 files of 11 crates; a constant such as the keyring tests' `PATIENCE` is its category's `duration()`. How a timeout was told from a subject: a timeout is a bound whose end fails the test -- a deadline in a loop, a read or receive timeout the test passes through, `until`, `finished`, `power_off`, `ask_again` -- and a test that passes never reaches it. Everything else is the subject and stays a literal: a duration handed to the code under test (a command's limit, a watch's patience), a time computed with (`UNIX_EPOCH +`, a file's age), a window whose end is what the test expects (nothing arrives within 300 ms, the screen never shows a colour within 10 s), and a bound asserted on what the code took (`started.elapsed() < 5 s`); and a pause, `sleep(...)`, which is neither. 66 such literals in 59 rows of `ci/test-durations.tsv`, by file and literal, each with why; 51 pauses. The testkit is a development dependency of atomos-engine, -https, -oci, -pppoe and -template now too. Guard: `check_test_durations` in `contract` fails a literal `Duration` in a file of `tests/` or a `#[cfg(test)]` module that is neither a pause nor on the list, and a row that covers nothing; counter-examples: `FAIL  crates/atomos-testd/tests/counter_example.rs:6 waits Duration::from_secs(30), a literal, where a timeout is a category (§7, §5d rule 35)` (the `sleep` beside it passed over), `FAIL  ci/test-durations.tsv lists Duration::from_secs(7) in crates/atomos-vault/tests/vault.rs, which is written there no more (§5d rule 35)`. | R7 | — |

**Decided under Q-339** (the owner left what he did not fix to established
practice, 2026-12-10), each written into §5d:

1. `foo/mod.rs` throughout (S5): three moves rather than nine, and the form
   `tests/common/` has to take anyway.
2. `&str` for formats that are text by their own definition, `&[u8]` for the
   rest (S13, R6).
3. A helper both sides of §5 need: a widely used crate that does exactly that
   (`hex`), else a leaf crate of the workspace's own named for what it holds
   (S31-S33). **Amended 2026-12-27** ([decision
   0053](../decisions/0053-hex.md)'s amendment, roadmap M3.236): a widely
   used crate only while it is maintained -- `hex` went unmaintained, so
   bytes written as hexadecimal go through the leaf `atomos-hexadecimal`,
   as §5d rule 28 now says.
4. `tempfile` as a development dependency, with its §4 decision record in
   slice 8 (S27).
5. British spelling for identifiers, as the documentation has (S15).
6. Code two build scripts share: a build-dependency crate (S23).

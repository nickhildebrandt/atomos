// SPDX-License-Identifier: Apache-2.0

//! The files that make a fixture's repository one stage 1 passes, beside
//! its own: each crate's sources and manifests, the lists of `ci/` and the
//! pages the rules read, each at the least text its rule holds it to.

use std::fmt::Write as _;

/// The processor's level for rustc, rustdoc and C, as §5's rule asks it of
/// `.cargo/config.toml`, and the debug sections' compression, as §2's.
const PROCESSOR: &str = "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=x86-64-v3\", \"-C\", \"link-arg=-Wl,--compress-debug-sections=zlib\"]\n\
                         rustdocflags = [\"-C\", \"target-cpu=x86-64-v3\", \"-C\", \"link-arg=-Wl,--compress-debug-sections=zlib\"]\n\n\
                         [env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-march=x86-64-v3\"\n";

/// The deps fixture's `atomos-hardware`'s module of the level: both guards
/// whole, as C-PROCESSOR-2 asks them, in rustfmt's form, which the format
/// job holds the fixture to.
pub(crate) const LEVEL: &str = "// SPDX-License-Identifier: Apache-2.0\n\n//! The level.\n\n\
                                #[cfg(not(all(\n    target_feature = \"avx\",\n    \
                                target_feature = \"avx2\",\n    target_feature = \"bmi1\",\n    \
                                target_feature = \"bmi2\",\n    target_feature = \"cmpxchg16b\",\n    \
                                target_feature = \"f16c\",\n    target_feature = \"fma\",\n    \
                                target_feature = \"lzcnt\",\n    target_feature = \"movbe\",\n    \
                                target_feature = \"popcnt\",\n    target_feature = \"sse3\",\n    \
                                target_feature = \"sse4.1\",\n    target_feature = \"sse4.2\",\n    \
                                target_feature = \"ssse3\",\n    target_feature = \"xsave\"\n)))]\n\
                                compile_error!(\"not built for x86-64-v3\");\n\n\
                                #[cfg(any(\n    target_feature = \"aes\",\n    \
                                target_feature = \"pclmulqdq\",\n    \
                                target_feature = \"avx512f\"\n))]\n\
                                compile_error!(\"built beyond x86-64-v3\");\n";

/// The fuzz targets' project, of no target yet, linking the crate of the
/// level's guards (C-PROCESSOR-2); the deps fixture writes it the same, so
/// that its lock stays the one cargo wrote.
pub(crate) const FUZZ: &str = "[package]\nname = \"atomos-fuzz\"\nedition = \"2024\"\nlicense = \
                               \"Apache-2.0\"\npublish = false\nversion = \"0.0.0\"\n\n[workspace]\n\n\
                               [dependencies]\natomos-hardware = { path = \"../crates/atomos-hardware\" }\n\n\
                               [profile.dev]\ndebug = \"line-tables-only\"\n\n\
                               [profile.dev.build-override]\ndebug = \"line-tables-only\"\n";

/// What makes a fixture's repository one stage 1 passes, beside its own
/// files: each file and its text.
pub(crate) const CONFORMANT: &[(&str, &str)] = &[
    (
        "crates/atomos-xtask/src/main.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! The tasks.\n\n#![forbid(unsafe_code)]\n\nfn main() {}\n",
    ),
    (
        "rust-toolchain.toml",
        include_str!("../../../../rust-toolchain.toml"),
    ),
    // The record the toolchain's file cites (decision 0069), and its
    // index's row: the records' rule resolves every citation (\u{a7}8 records).
    (
        "docs/decisions/README.md",
        concat!(
            "# Decisions\n\n## Shape\n\n**Status:** proposed | accepted | amended | superseded \
             in part | superseded | absorbed | withdrawn\n\n## Index\n\n",
            "| Document | Decision |\n| --- | --- |\n",
            "| [0069](0069-a-debian-package-for-debian-13.md) | A Debian package for Debian 13 |\n",
            // The deps fixture's record (the resolved features' header
            // cites it), kept where this index is written again.
            "| [0159](0159-the-dependency-model-s-engine.md) | One engine for every graph atomos \
             reads |\n",
            // The deps fixture's decision whose table lists what the CI's
            // driver links (C-CRATES-5), kept here too.
            "| [0200](0200-the-ci-in-rust.md) | The CI in Rust |\n",
            // The record of the decision the release set's header names,
            // which every fixture's tree holds, kept here too.
            "| [0318](0318-one-build-for-every-image.md) | One build for every image |\n",
        ),
    ),
    (
        "docs/decisions/0069-a-debian-package-for-debian-13.md",
        "# 0069 -- A Debian package for Debian 13\n\n**Date:** 2026-12-13 \u{b7} **Status:** \
         accepted\n\n## Context\n",
    ),
    (".cargo/config.toml", PROCESSOR),
    (
        "ci/gtk-macros.tsv",
        "# The gtk-rs macros atomos code may use.\n# kind: data\n# columns:\tname\twhy\n",
    ),
    (
        "ci/macros.tsv",
        "# The files that define macros.\n# kind: data\n# columns:\tpath\tmacros\twhy\n",
    ),
    (
        "ci/long-files.tsv",
        "# The Rust sources longer than 3,000 lines.\n# kind: exceptions\n# columns:\tpath\twhy\n",
    ),
    (
        "ci/temporary-code.tsv",
        "# The code that stands for a time.\n# kind: exceptions\n# columns:\tpath\twhy\n",
    ),
    (
        "ci/own-binaries.tsv",
        "# The sources that name the test build's directory.\n# kind: data\n# columns:\tpath\twhy\n",
    ),
    (
        "ci/foreign-words.tsv",
        "# The words another API fixes.\n# kind: data\n# columns:\twords\twhy\n\
         Err\tstd's Result::Err\n",
    ),
    (
        "ci/parser-names.tsv",
        "# The parsers named otherwise.\n# kind: data\n# columns:\tpath\twhy\n",
    ),
    (
        "ci/cross-block-modules.tsv",
        "# The modules of no one block.\n# kind: data\n# columns:\tpath\twhy\n\
         crates/atomos-config/src/expectations/unit_files.rs\tthe unit files a breaker lays\n",
    ),
    // The fuzz targets' project, of no target yet, the debts of the
    // checksummed formats' rule and of the libraries' examples, and the
    // outermost readers of no row (\u{a7}7, \u{a7}5d rule 5).
    ("fuzz/Cargo.toml", FUZZ),
    (
        "ci/fuzz-checksums.tsv",
        "# The targets not past their checksums.\n# kind: exceptions\n# columns:\ttarget\twhy\n",
    ),
    (
        "ci/outermost-readers.tsv",
        "# The outermost readers.\n# kind: data\n# columns:\treader\traw\tbeside\twhy\n",
    ),
    // The bounds of the answers to a datagram anyone may send, of no row
    // (\u{a7}12).
    (
        "ci/datagram-answers.tsv",
        "# The bounds of the answers to a datagram.\n# kind: data\n\
         # columns:\tbound\tfactor\twhy\n",
    ),
    (
        "ci/root-examples.tsv",
        "# The libraries without their example.\n# kind: exceptions\n# columns:\tcrate\twhy\n",
    ),
    (
        "crates/atomos-config/src/schema/users.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! The users' block.\n",
    ),
    (
        "crates/atomos-config/src/coherence/users.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! The users' block's coherence.\n",
    ),
    // The programs that write the journal on their standard error
    // (\u{a7}5d rule 27), the unit module's baseline and its page, and the
    // unit writers it excepts (\u{a7}12).
    (
        "crates/atomos-dyndns/src/say.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! Saying.\n",
    ),
    (
        "crates/atomos-keyring/src/say.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! Saying.\n",
    ),
    (
        "crates/atomos-login/src/say.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! Saying.\n",
    ),
    (
        "crates/atomos-program-manifest/src/baseline.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! The baseline.\n\n/// The directives every unit gets.\npub const BASELINE: &[(&str, &str)] = &[(\"NoNewPrivileges\", \"yes\")];\n",
    ),
    (
        "docs/modules/systemd-unit.md",
        "Every unit gets these:\n\n| Directive | Value | Why |\n| --- | --- | --- |\n\
         | `NoNewPrivileges` | `yes` | |\n",
    ),
    (
        "crates/atomos-config/src/expectations/unit_files.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! The expectations.\n\nconst UNIT: &str = \"[Unit]\\nDescription=a unit\\n\";\n",
    ),
    (
        "crates/atomos-engine/src/deliver.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! The delivery.\n\nconst UNIT: &str = \"[Unit]\\nDescription=a unit\\n\";\n",
    ),
    // The engine a member (C-CRATES-9), its one calendar where the rule of
    // one calendar declares it (C-CALENDAR-1).
    (
        "crates/atomos-engine/src/moment.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! The one calendar.\n\nconst PERIOD: u64 = 146_097 * 86_400;\n",
    ),
    (
        "crates/atomos-wayland-protocols/src/generated/mod.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! Generated.\n",
    ),
    // R1.8's words have one home, which the rule reads whole.
    (
        "crates/atomos-preferences-model/src/definition.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! The model.\n\n/// The way people differ.\npub enum Way {\n    /// Each person's.\n    Own,\n}\n\nimpl Way {\n    /// The way's word.\n    #[must_use]\n    pub const fn word(self) -> &'static str {\n        match self {\n            Self::Own => \"own\",\n        }\n    }\n}\n",
    ),
    (
        "ci/text-readers.tsv",
        "# The readers of text formats.\n# kind: data\n# columns:\tpath\ttype\tstate\twhy\n",
    ),
    (
        "ci/accuracy.tsv",
        "# The crates held to the accuracy statement.\n# kind: data\n# columns:\tcrate\ttypes\twhy\n",
    ),
    (
        "ci/secrets-allowed.tsv",
        "# The findings made on purpose.\n# kind: data\n# columns:\tpath\tdigest\twhy\n",
    ),
    ("manual/.vale.ini", "MinAlertLevel = warning\n"),
    ("manual/src/index.md", "# The manual\n"),
    // The documents the docs rules read, each in its form.
    (
        "crates/atomos-config/src/warnings/security.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! The warnings.\n\nentries! {\n    S;\n    A = \"a\", S, H, C, None, \"t\", says: \"s\", matters: \"m\", remedy: \"r\";\n}\n\nfn f() {\n    A;\n}\n",
    ),
    ("docs/warnings/README.md", "- [a](a.md)\n"),
    ("docs/warnings/a.md", "# a\n"),
    (
        "docs/api/standard.md",
        concat!(
            "| ID | Level | Rule | Source | Check |\n| --- | --- | --- | --- | --- |\n",
            "| API-001 | MUST | A rule. | RFC 9110 | review |\n",
        ),
    ),
    (
        "docs/database/design.md",
        concat!(
            "| ID | Level | Rule | Source | Check |\n| --- | --- | --- | --- | --- |\n",
            "| DDS-001 | MUST | A rule. | A source | review |\n",
        ),
    ),
    (
        "docs/database/access.md",
        concat!(
            "| ID | Level | Rule | Source | Check |\n| --- | --- | --- | --- | --- |\n",
            "| DAS-001 | MUST | A rule. | A source | test |\n",
        ),
    ),
    ("docs/database/review.md", "Holds DDS-001 and DAS-001.\n"),
    (
        "crates/atomos-modules/src/lib.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! The modules.\n//!\n//! ```\n//! assert_eq!(atomos_modules::ssh::ID, \"ssh\");\n//! ```\n\n#![forbid(unsafe_code)]\n\npub mod ssh;\n",
    ),
    (
        "crates/atomos-modules/src/ssh.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! The module.\n\n/// Its id.\npub const ID: ModuleId = ModuleId::new(\"ssh\");\n",
    ),
    (
        "crates/atomos-modules/tests/contract.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! The contract.\n",
    ),
    // The manual's one directory, which the kit's Help and a desktop
    // session both name.
    (
        "crates/atomos-desktop-kit/src/help.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! Help.\n\n\
         /// The manual's directory.\npub const DIRECTORY: &str = \"/usr/share/doc/atomos/html\";\n",
    ),
    (
        "crates/atomos-config/src/schema/desktop.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! The desktop.\n\n\
         /// Where the manual is laid.\npub const MANUAL: &str = \"/usr/share/doc/atomos/html\";\n",
    ),
    (
        "docs/modules/README.md",
        "| [ssh](ssh.md#summary) | the shell |\n\nThe units' baseline: [systemd-unit](systemd-unit.md).\n",
    ),
    // The maintainers' part: its index and a runbook of the eleven sections
    // (C-DOCS-3, decision 0412).
    (
        "docs/upkeep/README.md",
        "# Upkeep\n\n[The sources](sources.md)\n",
    ),
    (
        "docs/upkeep/sources.md",
        "# Sources\n\n## Trigger\n\n## Roles\n\n## Before\n\n## Steps\n\n\
         ## Checks after\n\n## Automatic or a person's\n\n## Undo\n\n\
         ## Records written\n\n## Signs of failure\n\n## Deadlines\n\n## Examples\n",
    ),
    // The brain's entry, every page above linked from it, and the page of
    // the dependency tables the deps fixture writes (C-DOCS-1).
    (
        "docs/README.md",
        "# The brain\n\n[The questions](QUESTIONS.md), [the roadmap](planning/roadmap.md), \
         [the decisions](decisions/README.md), [the measurements](measurements/README.md), \
         [the modules](modules/README.md), [the warnings](warnings/README.md), \
         [a warning](warnings/a.md), [performance](planning/performance.md), [the API standard](api/standard.md), \
         [the database's design](database/design.md), [its access](database/access.md), \
         [its review](database/review.md), [the test kinds](test-kinds.md), \
         [the specification](specification/README.md), \
         [its sources](specification/sources.md), [the upkeep](upkeep/README.md), [the escape ledger](escapes.md), \
         [the dependency tables](dependencies.md), [the threat model](threat-model.md)\n",
    ),
    // The specification's book at its least (CONTRIBUTING §7a): an area, the
    // deps fixture's crates levelled, and an inventory of one source.
    (
        "docs/specification/README.md",
        "# The specification\n\n\
         | Code | Area | Ids | Page | Crates and modules |\n| --- | --- | --- | --- | --- |\n\
         | FIXTURE | the fixture | `REQ-FIXTURE-<n>` | -- | `atomos-alpha` |\n\n\
         | Path | Level | Requirements | Why |\n| --- | --- | --- | --- |\n\
         | crates/atomos-alpha/ | minor | CONTRIBUTING §5 | the library |\n\
         | crates/atomos-cli/ | minor | CONTRIBUTING §5 | the program |\n\
         | crates/atomos-config/ | minor | CONTRIBUTING §5 | the configuration |\n\
         | crates/atomos-desktop-kit/ | minor | CONTRIBUTING §5 | the app kit |\n\
         | crates/atomos-dyndns/ | minor | CONTRIBUTING §5 | the address's record |\n\
         | crates/atomos-engine/ | minor | CONTRIBUTING §5 | the planner |\n\
         | crates/atomos-epoch/ | minor | CONTRIBUTING §5 | the epochs |\n\
         | crates/atomos-hardware/ | minor | CONTRIBUTING §5 | the processor's level |\n\
         | crates/atomos-keyring/ | minor | CONTRIBUTING §5 | the open vault |\n\
         | crates/atomos-login/ | minor | CONTRIBUTING §5 | the login daemon |\n\
         | crates/atomos-modules/ | minor | CONTRIBUTING §5 | the modules |\n\
         | crates/atomos-preferences-model/ | minor | CONTRIBUTING §5 | the preferences' model |\n\
         | crates/atomos-program-manifest/ | minor | CONTRIBUTING §5 | the programs' manifests |\n\
         | crates/atomos-programs/ | minor | CONTRIBUTING §5 | the programs |\n\
         | crates/atomos-secret/ | minor | CONTRIBUTING §5 | the secrets |\n\
         | crates/atomos-terminal-emulator/ | minor | CONTRIBUTING §5 | the terminal's emulator |\n\
         | crates/atomos-terminal-text/ | minor | CONTRIBUTING §5 | text as a terminal shows it |\n\
         | crates/atomos-wayland/ | minor | CONTRIBUTING §5 | the protocol |\n\
         | crates/atomos-wayland-protocols/ | minor | CONTRIBUTING §5 | the protocols |\n\
         | crates/atomos-wayland-server/ | minor | CONTRIBUTING §5 | the server's wire |\n\
         | crates/atomos-web-protocol/ | minor | CONTRIBUTING §5 | the browser's seam protocol |\n\
         | crates/atomos-xtask/ | minor | CONTRIBUTING §5 | the tasks |\n",
    ),
    (
        "docs/specification/sources.md",
        "# Sources\n\n| Source | Newest amendment | Status | Yields |\n| --- | --- | --- | --- |\n\
         | CONTRIBUTING §5 | - | in force | none: the fixture's crates, no requirement |\n\n\
         ## Cited standards\n\n| Standard | Edition | State | Checked |\n| --- | --- | --- | --- |\n\
         | RFC 9846 | 2026-07 | current | 2026-12-01 |\n",
    ),
    (
        "docs/modules/ssh.md",
        "# ssh\n\n## Summary\n\n## Parameters\n\n## Prerequisites\n\n## Declared ports\n\n\
         ## Hardening\n\n## Tests\n\n## Pitfalls\n\n## Example\n\n## See also\n",
    ),
    // The lists and the table the lint rules hold the tree to, and the
    // module's golden cases; the crate a secret passes through is the deps
    // fixture's member, its manifest the one the workspace's lock holds.
    (
        "ci/core-paths.tsv",
        "# The core.\n# kind: data\n# columns:\tpath\twhy\ncrates/atomos-modules/src/ssh.rs\tthe module\n",
    ),
    (
        "ci/oracles.tsv",
        "# The oracle groups.\n# kind: data\n# columns:\tcrate\tprograms\t[filter:]\twhy\n",
    ),
    (
        "crates/atomos-modules/tests/golden.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n#[test]\nfn each_module_writes_its_cases() {\n    \
         let _ = \"ssh\";\n}\n",
    ),
    ("crates/atomos-modules/tests/golden/ssh/a.txt", "x\n"),
    (
        "docs/test-kinds.md",
        concat!(
            "| Crate | Unit | Integration | Property | Fuzz |\n| --- | --- | --- | --- | --- |\n",
            "| atomos-alpha | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
            "| atomos-cli | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
            "| atomos-config | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
            "| atomos-desktop-kit | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
            "| atomos-dyndns | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
            "| atomos-engine | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
            "| atomos-epoch | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
            "| atomos-hardware | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
            "| atomos-keyring | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
            "| atomos-login | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
            "| atomos-modules | no -- a fixture | yes | no -- a fixture | no -- a fixture |\n",
            "| atomos-preferences-model | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
            "| atomos-program-manifest | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
            "| atomos-programs | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
            "| atomos-secret | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
            "| atomos-terminal-emulator | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
            "| atomos-terminal-text | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
            "| atomos-wayland | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
            "| atomos-wayland-protocols | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
            "| atomos-wayland-server | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
            "| atomos-web-protocol | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
            "| atomos-xtask | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
        ),
    ),
];

/// What C-STATE-1 asks of a fixture's repository beside [`CONFORMANT`]
/// (\u{a7}3, "A state is set once"): the owner table of the rows of each
/// function that changes persistent state, granted nowhere, and the entries
/// it generates (\u{a7}7a rule 17). The book's section of the owner's acts
/// (\u{a7}11e) goes on the fixture's book, [`booked`].
pub(crate) fn stateful() -> [(&'static str, String); 2] {
    let mut owners = "# The one owner table.\n# kind: data\n\
                      # columns:\tkind\titem\towners\tresolves\twhy\n"
        .to_owned();
    for change in atomos_conformance::state::CHANGES {
        let resolves = if change.starts_with("std::") {
            "everywhere"
        } else {
            "where-depended"
        };
        let _ = writeln!(
            owners,
            "method\t{change}\t-\t{resolves}\tchanges persistent state"
        );
    }
    let (table, unread) = atomos_conformance::owners::read(&owners);
    assert!(unread.is_empty(), "{unread:?}");
    [
        (
            atomos_conformance::owners::CLIPPY,
            atomos_conformance::owners::clippy_entries(&table),
        ),
        (atomos_conformance::owners::TABLE, owners),
    ]
}

/// The book `held`, with the section of the owner's acts C-STATE-1 holds
/// the act list to (\u{a7}11e), once.
pub(crate) fn booked(held: &str) -> String {
    let section = atomos_conformance::state::section();
    if held.contains(&section) {
        held.to_owned()
    } else {
        format!("{held}\n{section}")
    }
}

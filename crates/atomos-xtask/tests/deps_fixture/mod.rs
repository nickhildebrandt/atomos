// SPDX-License-Identifier: Apache-2.0

//! What a test of a whole tier needs of the deps stage (decision 0200,
//! roadmap M0.83): a workspace every rule and job of the stage passes --
//! and stage 1's, which read the same crates -- a cargo of the test's own
//! whose tools pass, and a current advisory snapshot; and what a test that
//! runs the contract stage needs of its cryptography audit (CI-5c), which
//! reads the same graph. Its crates carry what stage 1's rules hold every
//! crate to: a row of the test kinds' table (§7), its licence notice
//! (§11), its `//!` (§5d rule 5), and the owner table's region in
//! `deny.toml` (§7a rule 17), beside §11's list of licences. The stages'
//! findings are tested in
//! `atomos-ci`'s own tests. Its `atomos-epoch` member is what the resolved
//! features' job holds the workspace to: the file the cache epochs read,
//! written by the driver's own program (decision 0159's amendment of
//! 2026-12-22).

use std::path::{Path, PathBuf};

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The cargo that built the tests: the one that says the graph.
const CARGO: &str = env!("CARGO");

/// The driver's program, as cargo built it for these tests.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-xtask");

/// The test's cargo: the graph and the resolved features asked of the
/// real one (`metadata`, `tree`), every tool passing -- the driver's cargo
/// handed its global `--locked` first, which it hands on.
const PASSING: &str = "#!/bin/bash\nlocked=()\n[ \"$1\" != --locked ] || { locked=(--locked); shift; }\n\
                       case \"$1\" in metadata|tree) exec @CARGO@ \"${locked[@]}\" \"$@\" ;; esac\n\
                       echo \"$1: ok\"\n";

/// A member's manifest: `name`, at `place` of the domain table (§5d rule
/// 2), described by `sentence`, atomos's own
/// code (C-ORIGIN-1), with `more` after its declaration.
fn member(name: &str, place: &str, sentence: &str, more: &str) -> String {
    format!(
        "[package]\nname = \"{name}\"\nversion.workspace = true\nedition.workspace = true\nlicense.workspace = true\npublish.workspace = true\ndescription = \"{sentence}\"\n\n[package.metadata.atomos]\ndomain = \"{place}\"\n\n[package.metadata.atomos.origin]\nkind = \"own\"\n{more}"
    )
}

/// The workspace's `deny.toml`: the licence rule's list word for word, as
/// the graph job holds it to §11's table, and the owner table's region.
pub(crate) fn deny() -> String {
    let listed: Vec<String> = atomos_ci::deps::licences::listed()
        .map(|id| format!("\"{id}\""))
        .collect();
    format!(
        "[licenses]\nallow = [{}]\n\n[bans]\n# BEGIN ci/owners.tsv: written by `cargo xtask \
         format` -- change the table, never these lines\ndeny = [\n]\n# END ci/owners.tsv\n",
        listed.join(", ")
    )
}

/// Both locks of the workspace at `root`, the fuzz targets' and its own,
/// written by the real cargo.
fn locked(root: &Path) {
    for project in [root.to_owned(), root.join("fuzz")] {
        let said = Run::new(CARGO)
            .args(["generate-lockfile", "--offline"])
            .current_dir(&project)
            .timeout(Timeout::Start)
            .output()
            .expect("cargo ran");
        assert!(
            said.status.success(),
            "the lock of {}: {said:?}",
            project.display()
        );
    }
}

/// Stage 1's table of test kinds (\u{a7}7 test kinds), which the tree the
/// workspace at `root` joins holds: a row for each of its crates added.
fn test_kinds(root: &Path) {
    let kinds = root.join("docs/test-kinds.md");
    let mut table = std::fs::read_to_string(&kinds).expect("the tree's table of test kinds");
    table.push_str(
        &[
            "atomos-alpha",
            "atomos-cli",
            "atomos-epoch",
            "atomos-hardware",
            "atomos-syscall",
            "atomos-syscall-process",
            "atomos-terminal-emulator",
            "atomos-wayland",
            "atomos-wayland-server",
        ]
        .map(|name| {
            format!(
                "| {name} | no -- a fixture | no -- a fixture | no -- a fixture | no -- a \
                     fixture |\n"
            )
        })
        .concat(),
    );
    std::fs::write(&kinds, table).expect("written");
}

/// The root of a crate that forbids `unsafe`, as every crate but a
/// binding crate's does (C-UNSAFE-1).
const FORBIDS: &str = "#![forbid(unsafe_code)]\n";

/// The root of a crate of the kernel's interface: binding crates of the
/// table C-UNSAFE-1 reads, whose roots deny `unsafe` rather than forbid
/// it, and the wrappers of `openat2(2)` C-HARDENING-4 sets aside, each held
/// to define a function of the call's name.
const WRAPS: &str = "#![deny(unsafe_code)]\n\n/// The call's one wrapper, which C-HARDENING-4 \
                     holds the crate to define.\npub fn openat2() {}\n";

/// The crates the clippy stage holds free of reachable panics
/// (`atomos_ci::plan::PANIC_FREE`, whose rows name them), each with its
/// place of the domain table, its sentence and what its root holds after
/// its documentation: every crate of the table, as its jobs ask each by
/// name of the real cargo, which fails a name the workspace has not.
const PANIC_FREE: [(&str, &str, &str, &str); 4] = [
    (
        "atomos-wayland",
        "desktop/session/compositor",
        "The protocol.",
        FORBIDS,
    ),
    (
        "atomos-wayland-server",
        "desktop/libraries",
        "The server's wire.",
        FORBIDS,
    ),
    (
        "atomos-syscall",
        "foundation",
        "The kernel's interface.",
        WRAPS,
    ),
    (
        "atomos-syscall-process",
        "foundation",
        "A process's own system calls.",
        WRAPS,
    ),
];

/// The crates of [`PANIC_FREE`] written into the workspace at `root`,
/// each a library that passes its row's lints, and atomos-syscall's
/// binding ([`syscall_binding`]); a crate of the table the fixture does not
/// write is said here rather than as the job's failure.
fn panic_free(root: &Path) {
    for row in atomos_ci::plan::PANIC_FREE {
        for name in row.crates {
            assert!(
                PANIC_FREE.iter().any(|(written, ..)| written == name),
                "the deps fixture writes no {name}, a crate of the clippy stage's {}",
                row.job
            );
        }
    }
    for (name, place, said, holds) in PANIC_FREE {
        let crate_root = root.join("crates").join(name);
        std::fs::create_dir_all(crate_root.join("src")).expect("made");
        std::fs::write(crate_root.join("Cargo.toml"), member(name, place, said, ""))
            .expect("written");
        std::fs::write(
            crate_root.join("src/lib.rs"),
            format!(
                "// SPDX-License-Identifier: Apache-2.0\n\n//! {said}\n//!\n//! ```\n//! \
                 assert_eq!(1 + 1, 2);\n//! ```\n\n{holds}"
            ),
        )
        .expect("written");
    }
    syscall_binding(root);
}

/// atomos-syscall's generated binding in the workspace at `root`, which
/// the deps stage's binding job reads wherever the crate's directory is
/// (decision 0422): the licence and documentation every source file
/// holds, and the header's line naming the C library's headers dpkg says
/// are installed, as the generator writes it -- with nothing it is
/// generated from changed, the job holds the file to that line and
/// generates nothing.
fn syscall_binding(root: &Path) {
    let Some(binding) = atomos_ci::binding::BINDINGS
        .iter()
        .find(|binding| binding.name() == "atomos-syscall")
    else {
        panic!("atomos-syscall is a binding of the generator's table");
    };
    let atomos_ci::binding::Source::Package {
        package, headers, ..
    } = binding.source
    else {
        panic!("atomos-syscall's binding is of a package's headers");
    };
    let said = Run::new("dpkg-query")
        .args(["-W", "-f", "${Version}", package])
        .output()
        .expect("dpkg asked");
    let version = String::from_utf8(said.stdout).expect("a version");
    let file = root.join(binding.path).join(atomos_ci::binding::BINDING);
    std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
    std::fs::write(
        file,
        format!(
            "// SPDX-License-Identifier: Apache-2.0\n\n//! The C library's declarations, \
             generated.\n\n// {package} {version}, {headers}\n"
        ),
    )
    .expect("written");
}

/// The workspace every rule and job of the deps stage passes, written
/// into the repository at `root`, both locks written by the real cargo and
/// the resolved features by the driver.
pub(crate) fn workspace(root: &Path) {
    let cli = member(
        "atomos-cli",
        "cli",
        "The program.",
        "\n[package.metadata.deb]\nassets = [[\"target/release/atomos-cli\", \"usr/bin/\", \"755\"]]\n",
    );
    for (path, text) in [
        (
            "ci/deny-shipped.toml",
            "[[bans.features]]\ncrate = \"clap_builder\"\ndeny = [\"color\"]\n",
        ),
        ("deny.toml", &deny()),
        (
            "CONTRIBUTING.md",
            "# Contributing\n\n## §5 Workspace\n\n| Crate | Responsibility |\n| --- | --- |\n| `atomos-alpha` | The library. |\n| `atomos-cli` | The program. |\n| `atomos-epoch` | The epochs. |\n| `atomos-hardware` | The processor's level. |\n| `atomos-secret` | The secrets. |\n| `atomos-syscall` | The kernel's interface. |\n| `atomos-syscall-process` | A process's own system calls. |\n| `atomos-terminal-emulator` | The terminal's emulator. |\n| `atomos-wayland` | The protocol. |\n| `atomos-wayland-server` | The server's wire. |\n| `atomos-xtask` | The tasks. |\n\n## §6 Next\n\n## §7a The test strategy\n\n| Technique | 29119-4 | Its coverage items |\n| --- | --- | --- |\n| `partition` | 5.2.1 | every class |\n\n| Key | Quality | Its requirements state |\n| --- | --- | --- |\n| `functional` | functional suitability: completeness, correctness | behaviour |\n| `performance.time-behaviour`, `performance.capacity` | a | b |\n| `performance.resource-utilisation` | a | b |\n| `compatibility` | a | b |\n| `interaction` | a | b |\n| `reliability` | a | b |\n| `security` | a | b |\n| `maintainability` | a | b |\n| `flexibility` | a | b |\n| `safety` | a | b |\n| `integrity` | a | b |\n| `concurrency` | a | b |\n| `endurance` | a | b |\n| `localisation` | a | b |\n| `reproducibility` | a | b |\n",
        ),
        (
            "Cargo.toml",
            "[workspace]\nresolver = \"3\"\nmembers = [\"crates/atomos-alpha\", \"crates/atomos-cli\", \"crates/atomos-epoch\", \"crates/atomos-hardware\", \"crates/atomos-secret\", \"crates/atomos-syscall\", \"crates/atomos-syscall-process\", \"crates/atomos-terminal-emulator\", \"crates/atomos-wayland\", \"crates/atomos-wayland-server\", \"crates/atomos-xtask\"]\n\n[workspace.package]\nedition = \"2024\"\nlicense = \"Apache-2.0\"\npublish = false\nversion = \"0.1.0\"\n\n[profile.dev]\ndebug = \"line-tables-only\"\n\n[profile.dev.build-override]\ndebug = \"line-tables-only\"\n",
        ),
        (
            "crates/atomos-alpha/Cargo.toml",
            &member("atomos-alpha", "foundation", "The library.", ""),
        ),
        (
            "crates/atomos-alpha/src/lib.rs",
            "// SPDX-License-Identifier: Apache-2.0\n\n//! The library.\n//!\n//! ```\n//! assert_eq!(1 + 1, 2);\n//! ```\n\n#![forbid(unsafe_code)]\n",
        ),
        ("crates/atomos-cli/Cargo.toml", &cli),
        (
            "crates/atomos-epoch/Cargo.toml",
            &member("atomos-epoch", "build", "The epochs.", ""),
        ),
        (
            "crates/atomos-epoch/src/lib.rs",
            "// SPDX-License-Identifier: Apache-2.0\n\n//! The epochs.\n//!\n//! ```\n//! assert_eq!(1 + 1, 2);\n//! ```\n\n#![forbid(unsafe_code)]\n",
        ),
        // The crate a secret passes through, which \u{a7}6 secret causes reads.
        (
            "crates/atomos-secret/Cargo.toml",
            &member("atomos-secret", "foundation", "The secrets.", ""),
        ),
        (
            "crates/atomos-secret/src/lib.rs",
            "// SPDX-License-Identifier: Apache-2.0\n\n//! The secrets.\n//!\n//! ```\n//! assert_eq!(1 + 1, 2);\n//! ```\n\n#![forbid(unsafe_code)]\n",
        ),
        (
            "crates/atomos-xtask/Cargo.toml",
            &member("atomos-xtask", "tools", "The tasks.", ""),
        ),
        // The table of programs the release set takes the Desktop's from:
        // none, for the fixture builds no image.
        (
            "crates/atomos-programs/programs.tsv",
            "# The fixture's programs: none an image carries.\n",
        ),
        ("fuzz/Cargo.toml", crate::conformant_fixture::FUZZ),
        (
            "fuzz/src/lib.rs",
            "// SPDX-License-Identifier: Apache-2.0\n",
        ),
        (
            "ci/dependency-direction.tsv",
            "# The fixture's crates, none depending on another.\n# kind: data\n\
             # columns:\tcrate\t[links:]\t[unreached:]\twhy\n\
             atomos-alpha\ta leaf\natomos-cli\ta leaf\natomos-epoch\ta leaf\n\
             atomos-hardware\ta leaf\natomos-secret\ta leaf\natomos-syscall\ta leaf\n\
             atomos-syscall-process\ta leaf\natomos-terminal-emulator\ta leaf\n\
             atomos-wayland\ta leaf\natomos-wayland-server\ta leaf\natomos-xtask\ta leaf\n",
        ),
        // The README's first step, which says, with ci/tools.tsv, which C
        // libraries the build program may link: Git, a C toolchain and
        // rustup, as the README's own.
        (
            "README.md",
            "# atomos\n\n<!-- debian-13: source -->\n```sh\nsudo apt install git \
             build-essential rustup\n```\n",
        ),
        // No crate links the program's library (\u{a7}5d rule 4): the list of
        // older edges, its header alone.
        (
            "ci/program-libraries.tsv",
            "# The fixture's older edges onto a program's library: none.\n\
             # kind: exceptions\n# columns:\tcrate\tprogram\twhy\n",
        ),
    ] {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("a file in a directory")).expect("made");
        std::fs::write(path, text).expect("written");
    }
    hardware(root);
    program(root);
    emulator(root);
    panic_free(root);
    test_kinds(root);
    locked(root);
    features(root);
    cited(root);
    judged(root);
    paged(root);
}

/// The page of the dependency tables of the workspace at `root`, which the
/// graph job holds to its writing: written by the driver's writer, from
/// the licences the real cargo says -- tables of no row, since no crate of
/// the fixture depends on one not its own.
fn paged(root: &Path) {
    let licences = atomos_ci::generate::licences(root, &atomos_ci::process::Program::new(CARGO))
        .expect("the licences, from Cargo");
    atomos_ci::generate::dependencies(root, &licences, true).expect("the page written");
}

/// The crate of the processor's level in the workspace at `root`: the
/// module whose guards every build holds (C-PROCESSOR-2), which the fuzz
/// targets' project links.
fn hardware(root: &Path) {
    for (path, text) in [
        (
            "crates/atomos-hardware/Cargo.toml",
            member(
                "atomos-hardware",
                "foundation",
                "The processor's level.",
                "",
            ),
        ),
        (
            "crates/atomos-hardware/src/lib.rs",
            "// SPDX-License-Identifier: Apache-2.0\n\n//! The processor's level.\n//!\n//! ```\n//! assert_eq!(1 + 1, 2);\n//! ```\n\n#![forbid(unsafe_code)]\n\nmod level;\n"
                .to_owned(),
        ),
        (
            "crates/atomos-hardware/src/level.rs",
            crate::conformant_fixture::LEVEL.to_owned(),
        ),
    ] {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("a file in a directory")).expect("made");
        std::fs::write(path, text).expect("written");
    }
}

/// The program's sources, written into the repository at `root`: its
/// `main.rs`, and the writers the rule of what is said names (C-SECRET-3)
/// in `testing/handing.rs`, where the rule names them -- a tree that holds
/// atomos-cli without them is red by that rule.
fn program(root: &Path) {
    for (path, text) in [
        (
            "crates/atomos-cli/src/main.rs",
            "// SPDX-License-Identifier: Apache-2.0\n\n//! The program.\n\n#![forbid(unsafe_code)]\n\n\
             mod testing;\n\nfn main() {\n    testing::handing::devices();\n    \
             testing::handing::lent();\n}\n",
        ),
        (
            "crates/atomos-cli/src/testing/mod.rs",
            "// SPDX-License-Identifier: Apache-2.0\n\n//! The tests' hand-overs.\n\n\
             pub(crate) mod handing;\n",
        ),
        (
            "crates/atomos-cli/src/testing/handing.rs",
            "// SPDX-License-Identifier: Apache-2.0\n\n//! The hand-over of the devices' keys to \
             the machine under test.\n\n/// Writes each device's key for the machine under \
             test.\npub(crate) fn devices() {}\n\n/// Writes a borrowed device's key for the \
             machine under test.\npub(crate) fn lent() {}\n",
        ),
    ] {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("a file in a directory")).expect("made");
        std::fs::write(path, text).expect("written");
    }
}

/// The crate under GPL-3.0-or-later in the workspace at `root`, in a place
/// of the desktop that may be (decision 0103): the terminal emulator, whose
/// generated table of colour names the tree holds and which carries its
/// licence (C-TERMINAL-1, C-LICENCE-2), with what the deps stage asks of a
/// port -- its `ATTRIBUTION.md` and the licence's text in `LICENSES/`
/// (\u{a7}11).
fn emulator(root: &Path) {
    let manifest = member(
        "atomos-terminal-emulator",
        "desktop/libraries",
        "The terminal's emulator.",
        "",
    )
    .replace("license.workspace = true", "license = \"GPL-3.0-or-later\"");
    for (path, text) in [
        (
            "crates/atomos-terminal-emulator/Cargo.toml",
            manifest.as_str(),
        ),
        (
            "crates/atomos-terminal-emulator/src/lib.rs",
            "// SPDX-License-Identifier: GPL-3.0-or-later\n\n//! The terminal's emulator.\n//!\n//! ```\n//! assert_eq!(1 + 1, 2);\n//! ```\n\n#![forbid(unsafe_code)]\n",
        ),
        (
            "crates/atomos-terminal-emulator/ATTRIBUTION.md",
            "# Attribution\n\nThe fixture's emulator ports VTE.\n",
        ),
        (
            "LICENSES/GPL-3.0-or-later.txt",
            "The GNU General Public License, version 3: the fixture's stand-in.\n",
        ),
    ] {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("a file in a directory")).expect("made");
        std::fs::write(path, text).expect("written");
    }
}

/// The resolved features of the workspace at `root`, written by the
/// driver.
fn features(root: &Path) {
    std::fs::create_dir_all(root.join("crates/atomos-epoch/data")).expect("made");
    let said = Run::new(PROGRAM)
        .args(["build", "features"])
        .current_dir(root)
        .timeout(Timeout::Start)
        .output()
        .expect("the driver ran");
    assert!(said.status.success(), "the resolved features: {said:?}");
}

/// The judgements of the workspace at `root` (C-DEPS-1): a list with no
/// row, since no crate of the fixture depends on a crate not its own.
fn judged(root: &Path) {
    std::fs::write(
        root.join("ci/dependencies.tsv"),
        "# The fixture's judgements: no crate of it depends on one not its own.\n\
         # kind: data\n\
         # columns:\tcrate\tjudged\tdecision\twhat\talternative\tcost\thealth\tpain\t\
         recommendation\twhy\n",
    )
    .expect("written");
}

/// The record the resolved features' header cites, and the decision whose
/// table lists the crates the CI's driver links -- the fixture's entry,
/// which links nothing (C-CRATES-5) -- each with its row in the
/// repository's index at `root`: the records' rule resolves every citation
/// (\u{a7}8 records).
fn cited(root: &Path) {
    let decisions = root.join("docs/decisions");
    std::fs::write(
        decisions.join("0159-the-dependency-model-s-engine.md"),
        "# 0159 -- One engine for every graph atomos reads\n\n**Date:** 2026-12-21 \u{b7} \
         **Status:** accepted\n\n## Context\n",
    )
    .expect("written");
    std::fs::write(
        decisions.join("0200-the-ci-in-rust.md"),
        "# 0200 -- The CI in Rust\n\n**Date:** 2026-12-21 \u{b7} **Status:** accepted\n\n\
         ## Decision\n\n| Crate | Holds | Links |\n| --- | --- | --- |\n\
         | `atomos-xtask` | the tasks | nothing |\n",
    )
    .expect("written");
    let index = decisions.join("README.md");
    let mut text = std::fs::read_to_string(&index).expect("the index read");
    assert!(
        text.ends_with(" |\n"),
        "an index ending in its table: {text}"
    );
    text.push_str(
        "| [0159](0159-the-dependency-model-s-engine.md) | One engine for every graph atomos reads |\n\
         | [0200](0200-the-ci-in-rust.md) | The CI in Rust |\n",
    );
    std::fs::write(index, text).expect("written");
}

/// The workspace above written into the repository at `root`, with what
/// the contract stage's cryptography audit reads beside the graph: its two
/// tables, no cryptography crate and no row in them, and the policy's
/// source, no standing exception in it -- so that the audit passes.
pub(crate) fn audited(root: &Path) {
    workspace(root);
    for (path, text) in [
        (
            "ci/cryptography-crates.tsv",
            "# kind: data\n# columns:\tcrate\tkind\twhy\n",
        ),
        (
            "ci/cryptography-dependents.tsv",
            "# kind: data\n# columns:\tkind\tsubject\tscope\tends\twhy\n",
        ),
        (
            "crates/atomos-cryptography/src/policy/mod.rs",
            "// SPDX-License-Identifier: Apache-2.0\n\n//! The policy.\n",
        ),
    ] {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("a file in a directory")).expect("made");
        std::fs::write(path, text).expect("written");
    }
}

/// The test's cargo written into `directory`, and a current advisory
/// snapshot into `cargo_home`: the directory to put first along `PATH`.
pub(crate) fn tools(directory: &Path, cargo_home: &Path) -> PathBuf {
    std::fs::create_dir_all(directory).expect("made");
    atomos_testkit::executable::write(
        directory.join("cargo"),
        PASSING.replace("@CARGO@", CARGO),
        0o755,
    );
    let said = Run::new("date")
        .args(["-u", "+%Y-%m-%dT%H:%M:%SZ"])
        .output()
        .expect("date ran");
    let place = cargo_home.join("advisory-dbs");
    std::fs::create_dir_all(place.join("advisory-db-0123/crates")).expect("made");
    std::fs::write(place.join("atomos-refreshed"), &said.stdout).expect("stamped");
    directory.to_owned()
}

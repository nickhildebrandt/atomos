// SPDX-License-Identifier: Apache-2.0

//! What a test of a whole tier needs of the deps stage (decision 0200,
//! roadmap M0.83): a workspace every rule and job of the stage passes --
//! and stage 1's, which read the same crates -- a cargo of the test's own
//! whose tools pass, and a current advisory snapshot. The stage's findings
//! are tested in `atomos-ci`'s own tests.

use std::path::{Path, PathBuf};

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The cargo that built the tests: the one that says the graph.
const CARGO: &str = env!("CARGO");

/// The test's cargo: the graph and the resolved features asked of the real
/// one, every tool passing.
const PASSING: &str =
    "#!/bin/bash\ncase \"$1\" in metadata | tree) exec @CARGO@ \"$@\" ;; esac\necho \"$1: ok\"\n";

/// A member's manifest: `name`, described by `sentence`, with `more`.
fn member(name: &str, sentence: &str, more: &str) -> String {
    format!(
        "[package]\nname = \"{name}\"\nedition.workspace = true\nlicense.workspace = true\npublish.workspace = true\nversion.workspace = true\ndescription = \"{sentence}\"\n{more}"
    )
}

/// The workspace every rule and job of the deps stage passes, written
/// into the repository at `root`, both locks written by the real cargo.
pub(crate) fn workspace(root: &Path) {
    let cli = member(
        "atomos-cli",
        "The program.",
        "\n[package.metadata.deb]\nassets = [[\"target/release/atomos-cli\", \"usr/bin/\", \"755\"]]\n",
    );
    for (path, text) in [
        (
            "ci/deny-shipped.toml",
            "[[bans.features]]\ncrate = \"clap_builder\"\ndeny = [\"color\"]\n",
        ),
        ("deny.toml", "[licenses]\nallow = [\"Apache-2.0\"]\n"),
        (
            "CONTRIBUTING.md",
            "# Contributing\n\n## §5 Workspace\n\n| Crate | Responsibility |\n| --- | --- |\n| `atomos-alpha` | The library. |\n| `atomos-cli` | The program. |\n| `atomos-epoch` | The epochs. |\n| `atomos-xtask` | The tasks. |\n\n## §6 Next\n",
        ),
        (
            "docs/decisions/0001-nothing.md",
            "# 0001 -- nothing external\n",
        ),
        (
            "Cargo.toml",
            "[workspace]\nresolver = \"3\"\nmembers = [\"crates/atomos-alpha\", \"crates/atomos-cli\", \"crates/atomos-epoch\", \"crates/atomos-xtask\"]\n\n[workspace.package]\nedition = \"2024\"\nlicense = \"Apache-2.0\"\npublish = false\nversion = \"0.1.0\"\n",
        ),
        (
            "crates/atomos-alpha/Cargo.toml",
            &member("atomos-alpha", "The library.", ""),
        ),
        (
            "crates/atomos-alpha/src/lib.rs",
            "#![forbid(unsafe_code)]\n",
        ),
        ("crates/atomos-cli/Cargo.toml", &cli),
        (
            "crates/atomos-epoch/Cargo.toml",
            &member("atomos-epoch", "The epochs.", ""),
        ),
        (
            "crates/atomos-epoch/src/lib.rs",
            "#![forbid(unsafe_code)]\n",
        ),
        (
            "crates/atomos-cli/src/main.rs",
            "#![forbid(unsafe_code)]\n\nfn main() {}\n",
        ),
        (
            "crates/atomos-xtask/Cargo.toml",
            &member("atomos-xtask", "The tasks.", ""),
        ),
        (
            "fuzz/Cargo.toml",
            "[package]\nname = \"atomos-fuzz\"\nedition = \"2024\"\nlicense = \"Apache-2.0\"\npublish = false\nversion = \"0.0.0\"\n\n[workspace]\n",
        ),
        ("fuzz/src/lib.rs", ""),
    ] {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("a file in a directory")).expect("made");
        std::fs::write(path, text).expect("written");
    }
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
    // What cargo resolves in it, written where the cache epochs read it,
    // as `cargo xtask features regenerate` writes it.
    std::fs::create_dir_all(root.join("crates/atomos-epoch/data")).expect("made");
    let root = root.to_str().expect("a UTF-8 path").to_owned();
    assert_eq!(
        atomos_ci::features::main(&["regenerate".to_owned(), "--workspace".to_owned(), root]),
        std::process::ExitCode::SUCCESS,
        "the resolved features written"
    );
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

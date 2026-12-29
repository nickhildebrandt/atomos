// SPDX-License-Identifier: Apache-2.0

//! The display of a process's own streams is made at a program's entry
//! alone (CONTRIBUTING §6b, §7a rule 17, roadmap M0.544): the repository's
//! `clippy.toml`, which the owner table writes, refuses
//! `atomos_output::Output::new` in every crate that depends on
//! atomos-output -- in a test of it, which would hand the work it runs a
//! display that writes past libtest's capture into a CI job's log -- and
//! an entry granted it makes it under its `expect`. Judged by the real
//! Clippy of the pinned toolchain, as the clippy stage asks it, over a
//! workspace of the test's own: a stand-in `atomos-output`, whose display
//! is the path the owner table's row names, and a crate that depends on it.

use std::path::Path;

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The repository's Clippy configuration, its refusals as the owner table
/// writes them.
const CLIPPY: &str = include_str!("../../../clippy.toml");

/// The workspace's pin of the toolchain: the planted workspace's Clippy is
/// the one the gates run.
const PIN: &str = include_str!("../../../rust-toolchain.toml");

/// The cargo that built the tests.
const CARGO: &str = env!("CARGO");

/// The stand-in for atomos-output: a display of the process's own streams,
/// made by `new`, and one that keeps, by `kept`.
const STAND_IN: &str = "//! The display.\n\n/// A display.\npub struct Output;\n\nimpl Output {\n    \
                        /// Of the process's own streams.\n    #[must_use]\n    pub fn new(_verbose: \
                        bool) -> Self {\n        Self\n    }\n\n    /// One that keeps.\n    \
                        #[must_use]\n    pub fn kept(_verbose: bool) -> Self {\n        Self\n    \
                        }\n}\n";

/// A program's entry, granted the display: its `main` makes it under the
/// `expect` the owner table's grant asks.
const ENTRY: &str = "//! A program.\n\n#[expect(clippy::disallowed_methods, reason = \"the \
                     program's entry makes the process's one display\")]\nfn main() {\n    let _ = \
                     atomos_output::Output::new(false);\n}\n";

/// The lint the owner table's refusals are, as the clippy stage gives it
/// its level last.
const REFUSED: &str = "clippy::disallowed_methods";

/// A workspace of the test's own, in a directory removed when the test
/// ends: the stand-in, and atomos-alpha, which depends on it, with the
/// program [`ENTRY`] and the test `tests/said.rs` holding `test`.
fn planted(test: &str) -> tempfile::TempDir {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let manifest = |name: &str, more: &str| {
        format!(
            "[package]\nname = \"{name}\"\nedition = \"2024\"\nlicense = \"Apache-2.0\"\npublish = \
             false\nversion = \"0.1.0\"\n{more}"
        )
    };
    for (path, text) in [
        (
            "Cargo.toml",
            "[workspace]\nresolver = \"3\"\nmembers = [\"atomos-output\", \"atomos-alpha\"]\n"
                .to_owned(),
        ),
        ("clippy.toml", CLIPPY.to_owned()),
        ("rust-toolchain.toml", PIN.to_owned()),
        ("atomos-output/Cargo.toml", manifest("atomos-output", "")),
        ("atomos-output/src/lib.rs", STAND_IN.to_owned()),
        (
            "atomos-alpha/Cargo.toml",
            manifest(
                "atomos-alpha",
                "\n[dependencies]\natomos-output = { path = \"../atomos-output\" }\n",
            ),
        ),
        ("atomos-alpha/src/main.rs", ENTRY.to_owned()),
        ("atomos-alpha/tests/said.rs", test.to_owned()),
    ] {
        let path = directory.path().join(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
        std::fs::write(path, text).expect("written");
    }
    directory
}

/// What the real Clippy says of every target of the workspace at `root`,
/// the owner table's lint denied as the clippy stage denies it: its status
/// and what it said. Nothing of the run that started this test reaches it
/// -- its wrapper, its flags, its jobserver -- but the toolchain's place;
/// Clippy reads the configuration of the workspace it judges, as the
/// workspace names no other.
fn judged(root: &Path) -> (bool, String) {
    let said = Run::new(CARGO)
        .args([
            "clippy",
            "--offline",
            "--quiet",
            "--all-targets",
            "--",
            "-D",
            REFUSED,
        ])
        .current_dir(root)
        .env("CARGO_TARGET_DIR", root.join("target"))
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("CARGO_MAKEFLAGS")
        .env_remove("MAKEFLAGS")
        .env_remove("MFLAGS")
        .stderr_to_stdout()
        .timeout(Timeout::Start)
        .output()
        .expect("cargo ran");
    (
        said.status.success(),
        String::from_utf8_lossy(&said.stdout).into_owned(),
    )
}

/// Verifies: REQ-CI-6115. Technique: equivalence partitioning -- a test
/// that makes the display of the process's own streams, and one that
/// makes a display that keeps, beside an entry granted it under its
/// `expect`. Oracle: specification, judged by the real Clippy over the
/// repository's own `clippy.toml`: the refusal at the test's line, with
/// the owner table's reason, and nothing else.
#[test]
fn a_display_s_maker_is_refused_where_no_entry_is() {
    let refused = planted(
        "#[test]\nfn hands_its_work_the_process_s_streams() {\n    let _ = \
         atomos_output::Output::new(false);\n}\n",
    );
    let (passed, said) = judged(refused.path());
    assert!(!passed, "{said}");
    let refusals: Vec<&str> = said
        .lines()
        .filter(|line| line.contains("use of a disallowed method"))
        .collect();
    assert_eq!(
        refusals,
        ["error: use of a disallowed method `atomos_output::Output::new`"],
        "{said}"
    );
    assert!(said.contains("atomos-alpha/tests/said.rs:3:13"), "{said}");
    assert!(
        said.contains(
            "a display of the process's own standard streams is made once, at a program's \
             entry, and handed down"
        ),
        "the owner table's reason: {said}"
    );
    let kept = planted(
        "#[test]\nfn hands_its_work_a_display_that_keeps() {\n    let _ = \
         atomos_output::Output::kept(false);\n}\n",
    );
    let (passed, said) = judged(kept.path());
    assert!(passed, "{said}");
}

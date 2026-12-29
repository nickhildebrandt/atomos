// SPDX-License-Identifier: Apache-2.0

//! The commit-msg hook commits a tree whose product crates do not build
//! (decisions 0059 and 0200): the tree the index holds, laid out apart,
//! atomos-syscall, atomos-journal and atomos-engine broken in it, and
//! committed through the hook, which builds the driver from that very tree.
//! The driver links none of the three, so the commit is made -- where it
//! linked one, its build would fail and the hook with it. The one crate of
//! the product it links, atomos-cryptography, and what that links, are no
//! longer among them: the driver takes its SHA-256 there (the owner's
//! ruling of 2026-12-27, decision 0200's amendment of 2026-12-29), so a
//! tree whose cryptography does not build is not committed through the
//! hook.
//!
//! The tree's build is kept under the tests' own target directory, so that
//! a run after the first builds only what changed.

use std::path::{Path, PathBuf};

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The workspace's manifest: the root of the tree the index holds is the
/// directory it is in.
const WORKSPACE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.toml");

/// The crates of the product the tree is committed with broken, each its
/// library's root.
const BROKEN: [&str; 3] = [
    "crates/atomos-syscall/src/lib.rs",
    "crates/atomos-journal/src/lib.rs",
    "crates/atomos-engine/src/lib.rs",
];

/// What breaks a crate: a compile error at its root.
const BREAK: &str = "\ncompile_error!(\"broken on purpose: the hook must commit regardless\");\n";

/// The variables of the run these tests are part of that would reach the
/// tree's build and change it: the flags and the profile files of a
/// measured run, a cargo of another target directory, the locks of the
/// outer cargo.
const OUTER: [&str; 10] = [
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_BUILD_RUSTFLAGS",
    "RUSTDOCFLAGS",
    "RUSTC_WRAPPER",
    "LLVM_PROFILE_FILE",
    "CARGO_LLVM_COV",
    "CARGO_LLVM_COV_TARGET_DIR",
    "CARGO_TARGET_DIR",
    "CARGO_MAKEFLAGS",
];

/// `program` with `arguments`, to run in `directory`, cleared of
/// [`OUTER`], its build under `target`, offline, its times kept under
/// `target` too, never in the machine's history.
fn prepared(program: &str, arguments: &[&str], directory: &Path, target: &Path) -> Run {
    let mut run = Run::new(program)
        .args(arguments)
        .current_dir(directory)
        .timeout(Timeout::Build)
        .stderr_to_stdout();
    for name in OUTER {
        run = run.env_remove(name);
    }
    run.env("CARGO_TARGET_DIR", target)
        .env("CARGO_NET_OFFLINE", "true")
        .env("ATOMOS_CI_HISTORY", target.join("history"))
}

/// What `program` with `arguments` said, [`prepared`] and run, after it
/// passed.
fn ran(program: &str, arguments: &[&str], directory: &Path, target: &Path) -> String {
    let output = prepared(program, arguments, directory, target)
        .output()
        .expect("it ran");
    let said = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(output.status.success(), "{program} {arguments:?}: {said}");
    said
}

#[test]
fn the_hook_commits_a_tree_whose_product_crates_do_not_build() {
    let root = Path::new(WORKSPACE)
        .parent()
        .expect("the workspace's directory");
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let tree: PathBuf = directory.path().join("tree");
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("hook-breaker");
    // The tree the index holds, as a commit would hold it.
    let prefix = format!("{}/", tree.display());
    ran(
        "git",
        &["checkout-index", "--all", "--prefix", &prefix],
        root,
        &target,
    );
    for library in BROKEN {
        let path = tree.join(library);
        let mut text = std::fs::read_to_string(&path).expect("the crate's root");
        text.push_str(BREAK);
        std::fs::write(&path, text).expect("broken");
    }
    // Broken indeed: the crate does not build.
    let checked = prepared(
        "cargo",
        &["check", "--quiet", "--package", "atomos-syscall"],
        &tree,
        &target,
    )
    .output()
    .expect("cargo ran");
    let said = String::from_utf8_lossy(&checked.stdout);
    assert!(!checked.status.success(), "{said}");
    assert!(said.contains("broken on purpose"), "{said}");
    // Committed through the hook.
    atomos_testkit::repository::made(&tree, &[]);
    for arguments in [
        &["config", "user.name", "atomos tests"][..],
        &["config", "user.email", "tests@atomos.invalid"],
        &["config", "core.hooksPath", ".githooks"],
        &["add", "--all"],
    ] {
        ran("git", arguments, &tree, &target);
    }
    let said = ran(
        "git",
        &[
            "commit",
            "--quiet",
            "--message",
            "test(ci): commit a tree whose product does not build",
        ],
        &tree,
        &target,
    );
    let head = ran("git", &["log", "-1", "--format=%s"], &tree, &target);
    assert_eq!(
        head.trim(),
        "test(ci): commit a tree whose product does not build",
        "{said}"
    );
}

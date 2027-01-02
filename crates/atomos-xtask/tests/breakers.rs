// SPDX-License-Identifier: Apache-2.0

//! The breakers of `ci/legacy.sh` (CONTRIBUTING §10) in the environment a
//! gate runs them in: a breaker lays a tree of its own, a Git repository of
//! its own, and is handed of the run's environment only what
//! `BREAKER_ENVIRONMENT` names, and what its row sets. A variable of the
//! gate's that points a check at the gate's own tree -- the base the
//! `affected` stage compares with, a commit the breaker's repository does
//! not hold -- stopped `check_machine_figures` before the fault each of
//! four breakers planted, and the contract stage of seven lanes said the
//! check could not fail (2026-12-23). The script is asked under this
//! crate's program, the driver, as every stage of it is. A stage is asked
//! too in a repository of the test's own, where what it holds is the
//! repository's and not the script's: the clippy stage under the
//! repository's `clippy.toml`, which the owner table writes.

use std::path::Path;

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The script of this checkout whose breakers the test asks: it runs in the
/// checkout it is part of, wherever it is started.
const PIPELINE_SCRIPT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/legacy.sh");

/// The driver, which the script asks as a stage does.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-xtask");

/// What `git` said in `directory`, asked with `arguments`, where it ended 0.
fn git(directory: &Path, arguments: &[&str]) -> String {
    let said = Run::new("git")
        .args(arguments)
        .current_dir(directory)
        .env_remove("GIT_DIR")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_WORK_TREE")
        .timeout(Timeout::Answer)
        .output()
        .expect("git ran");
    assert!(said.status.success(), "git {arguments:?}: {said:?}");
    String::from_utf8(said.stdout)
        .expect("git says text")
        .trim()
        .to_owned()
}

/// A real commit, as a gate's base is, of a repository in `directory`,
/// which no breaker's repository holds.
fn a_commit_elsewhere(directory: &Path) -> String {
    atomos_testkit::repository::made(directory, &[]);
    git(
        directory,
        &[
            "-c",
            "user.name=gate",
            "-c",
            "user.email=",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "--allow-empty",
            "--no-verify",
            "-m",
            "the gate's base",
        ],
    );
    git(directory, &["rev-parse", "--verify", "HEAD^{commit}"])
}

/// Verifies: REQ-CI-586. Technique: equivalence partitioning of the run's
/// variables -- those `BREAKER_ENVIRONMENT` names and the gate's, each kind
/// a stray no name-by-name unset covers at once: the
/// base `affected` compares with, a real commit of another repository;
/// Git's repository, index and work tree, as a hook runs with them, at that
/// repository; Git's global configuration, a file Git cannot read; and the
/// script's own mark of a breaker's run, which would skip every breaker.
/// Oracle: the breakers' own failures, each as its row says it -- each
/// reading the files of the breaker's repository by Git -- and their count,
/// every row asked.
#[test]
fn each_breaker_is_seen_where_the_gate_s_variables_name_a_repository_of_its_own() {
    let gate =
        tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory of the test's own");
    let base = a_commit_elsewhere(gate.path());
    let broken = gate.path().join("broken.gitconfig");
    std::fs::write(&broken, "[[[ no configuration of Git's\n").expect("written");
    let said = Run::new("bash")
        .args([PIPELINE_SCRIPT, "--breakers", "check_one_power_writer"])
        .current_dir(gate.path())
        .env("ATOMOS_CI_DRIVER", PROGRAM)
        .env("ATOMOS_AFFECTED_BASE", base)
        .env("GIT_DIR", gate.path().join(".git"))
        .env("GIT_INDEX_FILE", gate.path().join(".git/index"))
        .env("GIT_WORK_TREE", gate.path())
        .env("GIT_CONFIG_GLOBAL", &broken)
        .env("ASKING_BREAKER", "1")
        .stderr_to_stdout()
        .timeout(Timeout::Start)
        .output()
        .expect("ci/legacy.sh ran");
    let text = String::from_utf8_lossy(&said.stdout);
    assert!(said.status.success(), "{text}");
    assert!(
        text.contains("check_one_power_writer: its 4 breaker(s) asked, each seen"),
        "{text}"
    );
}

/// Verifies: REQ-CI-586. Technique: error guessing -- the clippy stage's
/// passes stopping at the first crate with findings, which left another's
/// unread until the next round (2026-12-27), and the stage stopping at its
/// first pass's findings, which left a fuzz target that no longer compiled
/// unread (2026-12-30). Oracle: the stage's breakers -- two crates each
/// with a finding, built one at a time, each of its two rows asking one
/// crate's findings named in the one run; and a crate with a finding of the
/// first pass beside a fuzz target that does not compile, its two rows
/// asking both named.
#[test]
fn the_clippy_stage_names_every_crate_s_and_every_pass_s_findings_in_one_run() {
    let gate =
        tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory of the test's own");
    let said = Run::new("bash")
        .args([PIPELINE_SCRIPT, "--breakers", "stage_clippy"])
        .current_dir(gate.path())
        .env("ATOMOS_CI_DRIVER", PROGRAM)
        .stderr_to_stdout()
        .timeout(Timeout::Build)
        .output()
        .expect("ci/legacy.sh ran");
    let text = String::from_utf8_lossy(&said.stdout);
    assert!(said.status.success(), "{text}");
    assert!(
        text.contains("stage_clippy: its 4 breaker(s) asked, each seen"),
        "{text}"
    );
}

/// Verifies: REQ-CI-586. Technique: partition (the invalid class, no
/// driver named). Oracle: specification -- the usage error's status, 3,
/// and its reason. The script refuses to ask a check's breakers outside the
/// driver, as a stage refuses to run: the test steps' breakers ask the
/// driver, and would otherwise say their check cannot fail.
#[test]
fn the_breakers_are_asked_under_the_driver_alone() {
    let said = Run::new("bash")
        .args([PIPELINE_SCRIPT, "--breakers", "check_one_power_writer"])
        .env_remove("ATOMOS_CI_DRIVER")
        .stderr_to_stdout()
        .timeout(Timeout::Start)
        .output()
        .expect("ci/legacy.sh ran");
    let text = String::from_utf8_lossy(&said.stdout);
    assert_eq!(said.status.code(), Some(3), "{text}");
    assert!(text.contains("ATOMOS_CI_DRIVER names no driver"), "{text}");
}

/// The script's `stage` run in a repository of the test's own at `root` --
/// the script copied into it -- as the driver runs a stage: its status and
/// what it said. What cargo builds there is built below `root`, with no
/// flags of the run the test is in: the stage's tree is its own.
fn stage(root: &Path, stage: &str) -> (Option<i32>, String) {
    let run = Run::new("bash")
        .args([root.join("ci/legacy.sh").to_str().expect("a path"), stage])
        .current_dir(root)
        .env("ATOMOS_CI_DRIVER", PROGRAM)
        .env("ATOMOS_CI_HISTORY", root.join("times"))
        .env("ATOMOS_CI_KEPT", "commit")
        .env("ATOMOS_CI_TIER", "commit")
        .env("ATOMOS_CI_SKIPS", root.join("skips"))
        .env("CARGO_TARGET_DIR", root.join("target"))
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("ATOMOS_AFFECTED_BASE")
        .env_remove("GIT_DIR")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_WORK_TREE")
        .stderr_to_stdout()
        .timeout(Timeout::Build);
    let said = run.output().expect("ci/legacy.sh ran");
    (
        said.status.code(),
        String::from_utf8_lossy(&said.stdout).into_owned(),
    )
}

/// The function `ci/owners.tsv` refuses outside atomos-syscall and the event
/// loop (decision 0149).
const POLL: &str = "atomos_syscall::event::poll";

/// The owner table, whose row of [`POLL`] the clippy stage refuses it by.
const OWNERS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/owners.tsv");

/// The repository's Clippy configuration, which the table generates.
const CLIPPY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../clippy.toml");

/// The repository's toolchain, which the stage's clippy runs under.
const TOOLCHAIN: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../rust-toolchain.toml");

/// What the row of `item` in `ci/owners.tsv` says why.
fn row_reason(item: &str) -> String {
    let table = std::fs::read_to_string(OWNERS).expect("the owner table read");
    table
        .lines()
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .find(|columns| columns.len() == 5 && columns[1] == item)
        .map(|columns| columns[4].to_owned())
        .expect("the row of the item")
}

/// A repository of the test's own, as a gate runs the clippy stage in:
/// the repository's stage script, toolchain and `clippy.toml`, a stand-in
/// crate `stand_in` whose library is `library`, and a crate `atomos-a`
/// that depends on it, whose library each case writes.
fn planted(stand_in: &str, library: &str) -> tempfile::TempDir {
    let directory =
        tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory of the test's own");
    let root = directory.path();
    std::fs::create_dir_all(root.join("ci")).expect("made");
    std::fs::copy(PIPELINE_SCRIPT, root.join("ci/legacy.sh")).expect("copied");
    std::fs::copy(TOOLCHAIN, root.join("rust-toolchain.toml")).expect("copied");
    std::fs::copy(CLIPPY, root.join("clippy.toml")).expect("copied");
    std::fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/*\"]\nresolver = \"3\"\n",
    )
    .expect("written");
    // The crates' paths made from their folder and a name: never written
    // whole, which the repository's move reads as one of its own crates.
    let crates = root.join("crates");
    let made = crates.join(stand_in);
    let caller = crates.join("atomos-a");
    for directory in [&made, &caller] {
        std::fs::create_dir_all(directory.join("src")).expect("made");
    }
    std::fs::write(
        made.join("Cargo.toml"),
        format!("[package]\nname = \"{stand_in}\"\nversion = \"0.0.0\"\nedition = \"2024\"\n"),
    )
    .expect("written");
    std::fs::write(made.join("src/lib.rs"), library).expect("written");
    std::fs::write(
        caller.join("Cargo.toml"),
        format!(
            "[package]\nname = \"atomos-a\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n\
             [dependencies]\n{stand_in} = {{ path = \"../{stand_in}\" }}\n"
        ),
    )
    .expect("written");
    std::fs::write(
        root.join("Cargo.lock"),
        format!(
            "version = 4\n\n[[package]]\nname = \"atomos-a\"\nversion = \"0.0.0\"\n\
             dependencies = [\n \"{stand_in}\",\n]\n\n[[package]]\nname = \
             \"{stand_in}\"\nversion = \"0.0.0\"\n"
        ),
    )
    .expect("written");
    std::fs::write(root.join(".gitignore"), "/times\n/skips\n/target\n").expect("written");
    atomos_testkit::repository::made(root, &[]);
    directory
}

/// Verifies: REQ-CI-6252. Technique: fault injection -- a wait of a
/// program's own over poll(2). Oracle: the row of `ci/owners.tsv` -- the
/// clippy stage, under the repository's `clippy.toml`, is red at the call
/// of a stand-in of atomos-syscall's `event::poll`, saying the row's
/// reason; and the same call under an `expect` that lifts the refusal
/// passes it, Clippy reading no path: which files may lift it is
/// C-OWNERS-1's to hold (atomos-conformance's `owners::lifted`).
#[test]
fn a_poll_turns_the_clippy_stage_red_with_the_row_s_reason_until_a_lift() {
    let directory = planted(
        "atomos-syscall",
        "//! A stand-in of the one poll(2).\n\n/// The waits.\npub mod event {\n    \
         /// A stand-in of poll(2).\n    pub fn poll() {}\n}\n",
    );
    let root = directory.path();
    let caller = root.join("crates").join("atomos-a");
    let reason = row_reason(POLL);
    // A wait of its own, lifted nowhere: red at the call, with the reason.
    std::fs::write(
        caller.join("src/lib.rs"),
        "//! A crate.\n\n/// A wait of its own over poll(2).\npub fn waited() {\n    \
         atomos_syscall::event::poll();\n}\n",
    )
    .expect("written");
    let (status, said) = stage(root, "clippy");
    assert_eq!(status, Some(1), "{said}");
    assert!(
        said.contains(&format!("use of a disallowed method `{POLL}`"))
            && said.contains(&reason)
            && said.contains("src/lib.rs:5:5"),
        "{said}"
    );
    // The same call where an expect lifts it: passed, whatever the file --
    // C-OWNERS-1, not Clippy, holds a lift to the row's files.
    std::fs::write(
        caller.join("src/lib.rs"),
        "//! A crate.\n\n/// A wait of its own over poll(2), granted.\n#[expect(\n    \
         clippy::disallowed_methods,\n    reason = \"granted\"\n)]\npub fn waited() {\n    \
         atomos_syscall::event::poll();\n}\n",
    )
    .expect("written");
    let (status, said) = stage(root, "clippy");
    assert_eq!(status, Some(0), "{said}");
    assert!(said.contains("cargo clippy passed"), "{said}");
}

/// OpenSSL's chain verification, which the one chain verifier alone calls.
const VERIFY_CERT: &str = "atomos_openssl::x509::X509StoreContext::verify_cert";

/// Verifies: REQ-REVOCATION-37. Technique: fault injection -- a second
/// caller of OpenSSL's chain verification planted, calling it as a method
/// on the context, the form no reading of the source's text resolves, on
/// a stand-in of atomos-openssl that exports it again as the binding does
/// (`pub use raw::x509`). Oracle: the row of `ci/owners.tsv`, decision
/// 0415 item 5 -- the clippy stage, under the repository's `clippy.toml`,
/// is red at the call, saying the row's reason; and the same call under an
/// `expect` that lifts the refusal passes it: which files may lift it is
/// C-OWNERS-1's to hold (atomos-conformance's `owners::lifted`).
#[test]
fn a_second_chain_verifier_turns_the_clippy_stage_red_with_the_row_s_reason_until_a_lift() {
    let directory = planted(
        "atomos-openssl",
        "//! A stand-in of the binding.\n\nmod raw {\n    /// X.509.\n    pub mod x509 {\n        \
         /// A stand-in of the verification's context.\n        pub struct \
         X509StoreContext;\n\n        impl X509StoreContext {\n            /// A \
         stand-in of `X509_verify_cert`.\n            #[must_use]\n            pub const fn \
         verify_cert(&mut self) -> bool {\n                true\n            }\n        \
         }\n    }\n}\n\npub use raw::x509;\n",
    );
    let root = directory.path();
    let caller = root.join("crates").join("atomos-a");
    let reason = row_reason(VERIFY_CERT);
    // A verifier of its own, lifted nowhere: red at the call, with the
    // reason.
    std::fs::write(
        caller.join("src/lib.rs"),
        "//! A crate.\n\n/// A chain verified by a verifier of its own.\n#[must_use]\npub fn \
         verified(context: &mut atomos_openssl::x509::X509StoreContext) -> bool {\n    \
         context.verify_cert()\n}\n",
    )
    .expect("written");
    let (status, said) = stage(root, "clippy");
    assert_eq!(status, Some(1), "{said}");
    assert!(
        said.contains(&format!("use of a disallowed method `{VERIFY_CERT}`"))
            && said.contains(&reason)
            && said.contains("src/lib.rs:6:13"),
        "{said}"
    );
    // The same call where an expect lifts it: passed, whatever the file.
    std::fs::write(
        caller.join("src/lib.rs"),
        "//! A crate.\n\n/// A chain verified, granted.\n#[must_use]\n#[expect(\n    \
         clippy::disallowed_methods,\n    reason = \"granted\"\n)]\npub fn verified(context: &mut \
         atomos_openssl::x509::X509StoreContext) -> bool {\n    context.verify_cert()\n}\n",
    )
    .expect("written");
    let (status, said) = stage(root, "clippy");
    assert_eq!(status, Some(0), "{said}");
    assert!(said.contains("cargo clippy passed"), "{said}");
}

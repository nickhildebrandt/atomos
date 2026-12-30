// SPDX-License-Identifier: Apache-2.0

//! The README's way to atomos, followed on a new Debian 13 machine (the
//! owner's of 2026-12-17: the front door of the repository is kept
//! current, always): the steps the README marks -- the source fetched, the
//! host set up, the programs built, the package made and installed -- in
//! one shell session, in order, every command as written
//! (`common::readme::script`; `tests/readme.rs` holds which steps there
//! are). Every confirmation a reader would give is given: standard input
//! answers yes. Then the atomos installed so has to name the commit under
//! test and check an example's configuration.
//!
//! The source is the commit checked out here: the machine is handed it as
//! a Git bundle, and Git there is told to fetch the address the README
//! clones -- the workspace's repository, `CARGO_PKG_REPOSITORY`, which
//! `tests/readme.rs` holds the clone to -- from that bundle (`url.<bundle>.insteadOf`). The clone so
//! runs as written and gets the commit under test, which no remote holds
//! yet. What is not committed is not in it, and is said.
//!
//! What the machine fetches -- Debian's packages, the pinned Rust release,
//! the crates of the lock list, cargo-deb and Vale -- is what a reader's
//! machine fetches.

use std::ffi::OsStr;
use std::num::{NonZeroU32, NonZeroU64};
use std::path::{Path, PathBuf};

use atomos_testkit::cloud::{DEBIAN_13, Machine, Size};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

use super::common::readme::script;
use super::{both_streams, introduction, pinned_images, repository_root, shell_word};

/// Room for two release builds of the programs a release ships -- once as
/// the README builds them, once with the release's flags for the package
/// -- and the host's packages: sixteen processors, 32 GiB, 80 GiB of disk.
const SIZE: Size = Size {
    processors: NonZeroU32::new(16).expect("not zero"),
    memory: NonZeroU64::new(32 * 1024).expect("not zero"),
    disk: 80,
};

/// What the line before each step says, before the step's name
/// (`common::readme::script`).
const STEP: &str = "### step: ";

/// atomos, installed so on `machine`: the package's, the commit under
/// test, `commit`, clean, and an example's configuration of the checkout
/// at `root` checked -- what it said.
fn installed_as_the_readme_says(machine: &Machine, root: &Path, commit: &str) -> String {
    // atomos, installed so: the package's, the commit under test, and an
    // example's configuration checked.
    machine.reach().copy(&root.join("examples/ci"), "example");
    let checked = machine.reach().run(
        &format!(
            "dpkg-query -W -f={} atomos && command -v atomos && atomos --version && cd example \
             && atomos validate",
            shell_word("${Status} ${Version}\n")
        ),
        Timeout::Build,
    );
    let checked_said = both_streams(&checked);
    assert!(
        checked.status.success(),
        "atomos, installed as the README says, does not run:\n{checked_said}"
    );
    assert!(
        checked_said
            .lines()
            .any(|line| line.starts_with("install ok installed ")),
        "the package is not installed:\n{checked_said}"
    );
    assert!(
        checked_said.lines().any(|line| line == "/usr/bin/atomos"),
        "the atomos on the path is not the package's /usr/bin/atomos:\n{checked_said}"
    );
    // What it says it is: a release's identity, held to the one pattern
    // (decision 0068, `ci/release-identity.ere`, as grep reads it), and the
    // commit under test, clean.
    let pattern = root.join("ci/release-identity.ere");
    let identified = Run::new("grep")
        .args([OsStr::new("-E"), OsStr::new("-f"), pattern.as_os_str()])
        .stdin(checked_said.clone())
        .timeout(Timeout::Answer)
        .output()
        .expect("grep ran");
    let identity = format!(" ({commit} ");
    assert!(
        String::from_utf8_lossy(&identified.stdout)
            .lines()
            .any(|line| line.starts_with("atomos ") && line.contains(&identity)),
        "the atomos installed does not say a release's identity naming the commit under test, \
         {commit}, clean:\n{checked_said}"
    );
    checked_said
}

/// The step that was under way when the session ended: the last one whose
/// line it said, none where it said none.
fn failed_step(said: &str) -> Option<&str> {
    said.lines().rev().find_map(|line| line.strip_prefix(STEP))
}

/// The commit checked out at `root`, as a Git bundle written in `at`
/// that the machine's clone is answered from: the commit, the bundle, and
/// whether the checkout holds nothing that is not committed.
fn bundled(root: &Path, at: &Path) -> (String, PathBuf, bool) {
    let git = |arguments: &[&str]| {
        Run::new("git")
            .args([OsStr::new("-C"), root.as_os_str()])
            .args(arguments)
            .timeout(Timeout::Start)
            .output()
            .expect("git ran")
    };
    let head = git(&["rev-parse", "HEAD"]);
    assert!(head.status.success(), "{}", both_streams(&head));
    let commit = String::from_utf8_lossy(&head.stdout).trim().to_owned();
    let bundle = at.join("atomos.bundle");
    let made = git(&[
        "bundle",
        "create",
        "--quiet",
        &bundle.display().to_string(),
        "HEAD",
    ]);
    assert!(made.status.success(), "{}", both_streams(&made));
    let clean = git(&["diff", "--quiet", "HEAD", "--"]).status.success();
    (commit, bundle, clean)
}

#[test]
#[ignore = "a rehearsal: the release tier's readme stage runs it"]
fn the_readme_s_way_builds_packages_and_installs_atomos_on_a_new_debian_13() {
    let workspace = atomos_testkit::qemu::workspace();
    let at = workspace.directory("readme");
    let root = repository_root();
    let readme = std::fs::read_to_string(super::README).expect("the README");
    let steps = at.join("readme-steps.sh");
    std::fs::write(&steps, script(&readme)).expect("the steps written");
    println!(
        "  the README's steps: {}",
        script(&readme)
            .lines()
            .filter_map(|line| line.strip_prefix("printf '%s\\n' '### step: "))
            .map(|step| step.trim_end_matches('\''))
            .collect::<Vec<_>>()
            .join(" ")
    );

    let (commit, bundle, clean) = bundled(&root, &at);
    if !clean {
        println!(
            "  note: the checkout has changes not committed; the machine builds {commit} without \
             them"
        );
    }

    let machine = Machine::booted("readme", &DEBIAN_13, &pinned_images(), SIZE, &at);
    println!("{}", introduction(&machine));
    let home = String::from_utf8_lossy(
        &machine
            .reach()
            .run("printf %s \"$HOME\"", Timeout::Answer)
            .stdout,
    )
    .into_owned();
    machine.reach().copy(&bundle, "atomos.bundle");
    machine.reach().copy(&steps, "readme-steps.sh");
    let configured = machine
        .reach()
        .ssh("cat > .gitconfig")
        .stdin(format!(
            "[url \"{home}/atomos.bundle\"]\n\tinsteadOf = {}.git\n",
            env!("CARGO_PKG_REPOSITORY")
        ))
        .output()
        .expect("ssh ran");
    assert!(configured.status.success(), "{}", both_streams(&configured));

    // The steps, one shell session, stopped at the first command that
    // fails; every confirmation answered yes.
    let ran = machine
        .reach()
        .ssh("yes | bash -e -o pipefail readme-steps.sh")
        .timeout(Timeout::Rehearsal)
        .stderr_to_stdout()
        .output()
        .expect("the steps ran within their time");
    let out = at.join("steps.out");
    std::fs::write(&out, &ran.stdout).expect("the steps' output kept");
    let steps_said = both_streams(&ran);
    let tail: Vec<&str> = steps_said.lines().rev().take(200).collect();
    for line in tail.iter().rev() {
        println!("{line}");
    }
    assert!(
        ran.status.success(),
        "the README's step {} failed on a new Debian 13 ({}; all of it in {})",
        failed_step(&steps_said).unwrap_or("before the first"),
        ran.status,
        out.display()
    );

    println!("{}", installed_as_the_readme_says(&machine, &root, &commit));
    println!("  built, packaged and installed on a new Debian 13 as the README says, and it runs");
}

#[test]
fn the_step_under_way_is_the_last_one_said() {
    assert_eq!(
        failed_step("### step: source\ncloned\n### step: host\nE: no package\n"),
        Some("host")
    );
    assert_eq!(failed_step("bash: readme-steps.sh: not found\n"), None);
}

// SPDX-License-Identifier: Apache-2.0

//! The rehearsals: what a person does on a computer of their own, done on
//! a new Debian 13 machine booted from Debian's own cloud image -- a
//! foreign host (`atomos_qemu::machine::foreign`), set up by its seed and
//! reached over SSH as that person (`atomos_testkit::cloud`).
//!
//! - **The README's way to atomos** (`readme`): the source cloned, the
//!   host set up, the programs built, the package made and installed with
//!   apt, every command as the README writes it, in one shell session; then
//!   the atomos installed so names the commit under test and checks an
//!   example.
//! - **A gate host's accounts** (`slots`): `ci/host-setup.sh --slots 100
//!   --runs qa,research` run twice, the run accounts, the keepers and
//!   root's places held to what it promises; a third time over an account
//!   that made its cargo home a link to another's, and further runs that
//!   refuse each account that is no plain run account and take one that
//!   is.
//! - **A release installed as its `INSTALL.txt` says** (`release`): every
//!   command it shows, in order, as written, given the release's files and
//!   nothing else.
//!
//! Each is ignored as a rehearsal (CONTRIBUTING §5d rule 33): the release
//! tier's `readme` stage runs the first two, each a job of its own, and
//! the release's loop the third, handed the release's files. Nothing in
//! them is skipped: what cannot run here -- QEMU, KVM, the pinned image --
//! fails it as a failed step does, as a README whose way was not followed
//! is not let through. Behind the `qemu` feature, because they boot a
//! machine.

#![cfg(feature = "qemu")]

#[expect(
    dead_code,
    reason = "the README's steps alone: this target checks nothing else of the README"
)]
mod common;
#[path = "rehearsal/readme.rs"]
mod readme;
#[path = "rehearsal/release.rs"]
mod release;
#[path = "rehearsal/slots.rs"]
mod slots;

use std::path::{Path, PathBuf};
use std::process::Output;

use atomos_testkit::cloud::{IMAGES, IMAGES_BY_DEFAULT};

/// The README, at the checkout's root: what the readme rehearsal follows.
const README: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../README.md");

/// The directory the vendors' images are in: the one
/// `ATOMOS_DISTRO_IMAGES` names, else the default beside the tests'
/// workspaces (`atomos_testkit::cloud`'s [`IMAGES`] and
/// [`IMAGES_BY_DEFAULT`]).
fn pinned_images() -> PathBuf {
    std::env::var_os(IMAGES).map_or_else(|| PathBuf::from(IMAGES_BY_DEFAULT), PathBuf::from)
}

/// The checkout's root, where the README is: what the rehearsals hand the
/// machine -- the commit, an example, the scripts the README names -- is
/// read beneath it.
fn repository_root() -> PathBuf {
    Path::new(README)
        .parent()
        .expect("the README is in the checkout")
        .to_path_buf()
}

/// What a program said on both its streams, as text.
fn both_streams(output: &Output) -> String {
    let mut said = String::from_utf8_lossy(&output.stdout).into_owned();
    said.push_str(&String::from_utf8_lossy(&output.stderr));
    said
}

/// `text` as one word of a POSIX shell: in single quotes, each of its own
/// closed, escaped and opened again -- what the machine's shell reads back
/// as `text` whole, whatever it holds.
fn shell_word(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

/// What the machine is: its Debian release and its processors, a line
/// each, for the rehearsal to say where its output is read.
fn introduction(machine: &atomos_testkit::cloud::Machine) -> String {
    both_streams(&machine.reach().run(
        "cat /etc/debian_version; nproc",
        atomos_testkit::timeout::Timeout::Answer,
    ))
    .lines()
    .map(|line| format!("  machine: {line}"))
    .collect::<Vec<_>>()
    .join("\n")
}

#[test]
fn a_word_is_quoted_so_the_machine_s_shell_reads_it_back_whole() {
    assert_eq!(shell_word("atomos validate"), "'atomos validate'");
    assert_eq!(shell_word("it's"), r"'it'\''s'");
    assert_eq!(shell_word(""), "''");
}

/// Each rehearsal the release tier's readme stage runs, as
/// `data/rehearsals.txt` lists it -- the list atomos-ci's plan holds its
/// jobs to -- is a test of this target ignored as the stage's: one renamed
/// or moved fails here, never leaves its job a run of no test.
#[test]
fn each_rehearsal_the_readme_stage_runs_is_a_test_here_ignored_as_the_stage_s() {
    let listed: Vec<&str> = include_str!("../data/rehearsals.txt")
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    assert_eq!(listed.len(), 2, "{listed:?}");
    for whole in listed {
        let (module, test) = whole.split_once("::").expect("a module's test");
        let source = std::fs::read_to_string(
            repository_root().join(format!("crates/atomos-cli/tests/rehearsal/{module}.rs")),
        )
        .unwrap_or_else(|error| panic!("{module}.rs: {}", atomos_error::said(&error)));
        assert!(
            source.contains(&format!(
                "#[test]\n#[ignore = \"a rehearsal: the release tier's readme stage runs \
                 it\"]\nfn {test}() {{"
            )),
            "{whole} is no test of tests/rehearsal/{module}.rs ignored as the readme stage's"
        );
    }
}

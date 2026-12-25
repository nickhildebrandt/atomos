// SPDX-License-Identifier: Apache-2.0

//! What the CI's driver reads of the machine before a run (decision 0200):
//! dpkg's status file, the packages installed; `/proc/meminfo`, the total
//! memory; and `/proc/self/cgroup`, the control group whose limits bound
//! it; and a program that must be linked statically, read for its ELF
//! headers; and what the bench reads beside each run (roadmap M15.49): a
//! run's `/proc/<pid>/stat`, its own and its children's processor time,
//! `/proc/stat`'s busy time and `/proc/loadavg`'s one-minute average. The
//! kernel and dpkg write them, and a broken package's status -- or a
//! program put in another's place -- can be anything. Whatever the bytes, a
//! package is named installed only where a paragraph of it says so -- its
//! `Package` field, the name in any case Debian Policy 5.1 allows --, the
//! memory is whole kibibytes, a group's limit is read under the root alone
//! -- one that does not exist here, so that none is found --, a program is
//! linked dynamically only where its header is an ELF header, and a time or
//! a load is a finite number not below nought.
//!
//! Checksums: none.

use std::path::Path;

use atomos_ci::bench::host::{busy_of, load_of, own_of};
use atomos_ci::machine::{group_limit, total_memory};
use atomos_ci::tools::{Linked, installed, linking};

/// A root of control groups no machine has: every limit under it unread.
const NO_ROOT: &str = "/nonexistent/atomos-fuzz/cgroup";

/// One run: the input read as each of the seven files.
fn exercise(data: &[u8]) {
    if linking(data) == Linked::Dynamically {
        assert!(
            data.starts_with(b"\x7fELF"),
            "only an ELF program asks for a loader"
        );
    }
    let text = String::from_utf8_lossy(data);
    for package in installed(&text).unwrap_or_default() {
        assert!(
            text.split('\n')
                .any(|line| line.split_once(':').is_some_and(|(field, value)| {
                    field.eq_ignore_ascii_case("Package")
                        && value.trim_matches([' ', '\t']) == package
                })),
            "{package:?} is named on a line of the status"
        );
    }
    if let Some(memory) = total_memory(&text) {
        assert_eq!(memory % 1024, 0, "whole kibibytes");
    }
    assert_eq!(group_limit(Path::new(NO_ROOT), &text), None);
    for read in [own_of(&text), busy_of(&text)].into_iter().flatten() {
        assert!(read.is_finite() && read >= 0.0, "a count of ticks: {read}");
    }
    if let Some(load) = load_of(&text) {
        assert!(!load.is_nan(), "a load average is a number");
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_ci_host: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

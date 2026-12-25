// SPDX-License-Identifier: Apache-2.0

//! A record of OSV as atomos reads every one (decision 0281, §7: every
//! parser boundary): its JSON, GitHub's assessment of it scored, and what
//! each package it affects says of a version, in the orders a scan holds a
//! record to -- dpkg's of a Debian package's, an upstream release held to
//! Debian's versions of it, SemVer's of a crate's. A record comes from
//! OSV over the network: the reading ends in a record or in a message,
//! never in a panic.
//!
//! Checksums: none.

/// One run: the record, read, scored, and each package it affects held to
/// a version in each order.
fn exercise(data: &[u8]) {
    if let Ok(record) = atomos_security_documents::osv::read(data) {
        drop(atomos_scan::finding::Cvss::of_github(&record));
        let order = atomos_debian::version::compare;
        for affected in &record.affected {
            let _ = affected.verdict(|other| order("1:9.2p1-2", other), order);
            let _ = affected.verdict(|other| atomos_scan::upstream::order("2.4.5", other), order);
            let semver = atomos_scan::semver::order;
            let _ = affected.verdict(|other| semver("0.6.5", other), semver);
        }
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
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
        eprintln!("read_osv_record: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

// SPDX-License-Identifier: Apache-2.0

//! The real feeds, fetched from their publishers over the network: what the
//! scan reads of each still reads as each publisher writes it today -- the
//! test that found OSV's records of commits alone, FIRST's scientific
//! notation and NVD's SSVC decisions beside its CVSS -- and each is current
//! by what its content says, within the freshness lifetime measurement 0135
//! gives its publisher: a publisher that stops writing a path, as OSV did
//! `Debian:13/all.zip` on 2024-10-04, fails it.
//!
//! Behind the `network` feature, because it fetches some hundreds of
//! megabytes from five publishers: `cargo test -p atomos-scan --features
//! network --test network`.

use std::collections::BTreeSet;
use std::time::SystemTime;

use atomos_cryptography::tls::revocation::Checked;
use atomos_revocation_reader::machine::Machine;
use atomos_scan::confined::Reader;
use atomos_scan::feeds::Addresses;
use atomos_scan::fetch::{Keeper, Taken, Taking};

/// That `taken` is current by its content: dated, and no older than its
/// publisher is ever left unchanged.
fn current(taken: &[Taken]) {
    let now = SystemTime::now();
    for took in taken {
        let dated = took
            .dated
            .unwrap_or_else(|| panic!("{} says no moment its content is of", took.kept.feed));
        let age = now.duration_since(dated).unwrap_or_default();
        assert!(
            age <= took.feed.freshness_lifetime(),
            "{} is of {:?}, {} hours old",
            took.kept.feed,
            took.kept.dated,
            age.as_secs() / 3600
        );
    }
}

/// The real feeds, from their publishers: what the scan reads of each still
/// reads, each by the feeds' reader -- this program, started again as it.
/// Run with `--features network`.
fn the_publishers_feeds_are_fetched_and_read_as_they_are_today() {
    let directory = tempfile::tempdir().expect("a directory");
    let keeper = Keeper::open(
        directory.path(),
        &atomos_cache::usage::Usage::new(),
        // The real publishers, judged as the scan's program judges them:
        // by the machine's revocation source.
        atomos_https::Client::new(
            atomos_http_agent::policy::SCAN,
            Checked::By(
                Machine::open(atomos_revocation::journaled)
                    .expect("the machine's revocation source"),
            ),
        ),
        Addresses::default(),
        Reader::at(std::env::current_exe().expect("this test's program")),
    )
    .expect("a keeper");
    let wanted = BTreeSet::from(["openssl".to_owned(), "linux".to_owned()]);
    // Crates RustSec and GitHub have long had advisories of.
    let crates = BTreeSet::from(["smallvec".to_owned(), "time".to_owned()]);
    // Go's standard library and a module of Go's own that Go's database has
    // long had records of.
    let modules = BTreeSet::from(["stdlib".to_owned(), "golang.org/x/net".to_owned()]);
    let feeds = keeper
        .feeds("Debian:13", &wanted, &crates, &modules, &Taking::Live)
        .expect("the feeds");
    assert!(feeds.tracker.packages.contains_key("openssl"));
    assert!(feeds.records.len() > 100);
    for id in [
        "RUSTSEC-2021-0003",
        "GHSA-43w2-9j62-hq99",
        "RUSTSEC-2020-0071",
    ] {
        assert!(
            feeds.crates.iter().any(|record| record.id == id),
            "{id} among OSV's records of crates.io"
        );
    }
    for module in &modules {
        assert!(
            feeds
                .modules
                .iter()
                .any(|record| record.id.starts_with("GO-")
                    && record
                        .affected
                        .iter()
                        .any(|affected| affected.package.ecosystem == "Go"
                            && affected.package.name == *module)),
            "Go's records of {module} among OSV's records of Go"
        );
    }
    assert!(feeds.catalogue.entries.contains_key("CVE-2021-44228"));
    assert!(feeds.scores.scores.len() > 100_000);
    current(&feeds.taken);
    let (assessed, assessing) = keeper
        .assessments(
            &BTreeSet::from(["CVE-2024-6387".to_owned()]),
            &BTreeSet::from([2024]),
            &Taking::Live,
        )
        .expect("NVD's assessments");
    assert!(assessed.contains_key("CVE-2024-6387"));
    current(&assessing);
}

/// The test, where this program is not started as the feeds' reader: its
/// keeper starts this program as its reader (`atomos_scan::confined`),
/// which a libtest harness, starting its threads first, could not be.
fn main() -> std::process::ExitCode {
    atomos_scan::confined::entered();
    atomos_test_harness::main(atomos_test_harness::Threads::Asked, |_| {
        vec![atomos_test_harness::Trial::test(
            "the_publishers_feeds_are_fetched_and_read_as_they_are_today",
            || {
                the_publishers_feeds_are_fetched_and_read_as_they_are_today();
                Ok(())
            },
        )]
    })
}

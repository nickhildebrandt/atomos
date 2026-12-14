// SPDX-License-Identifier: Apache-2.0

//! The real feeds, fetched from their publishers over the network: what the
//! scan reads of each still reads as each publisher writes it today -- the
//! test that found OSV's records of commits alone, FIRST's scientific
//! notation and NVD's SSVC decisions beside its CVSS.
//!
//! Behind the `network` feature, because it fetches some hundreds of
//! megabytes from five publishers: `cargo test -p atomos-scan --features
//! network --test network`.

#![cfg(feature = "network")]

use std::collections::BTreeSet;

use atomos_scan::feeds::Addresses;
use atomos_scan::fetch::{Keeper, Taking};

/// The real feeds, from their publishers: what the scan reads of each still
/// reads. Run with `--features network`.
#[test]
fn the_publishers_feeds_are_fetched_and_read_as_they_are_today() {
    let directory = tempfile::tempdir().expect("a directory");
    let keeper = Keeper::open(
        directory.path(),
        &atomos_cache::Ceiling::new(8 << 30),
        Keeper::agent(),
        Addresses::default(),
    )
    .expect("a keeper");
    let wanted = BTreeSet::from(["openssl".to_owned(), "linux".to_owned()]);
    let feeds = keeper
        .feeds("Debian:13", &wanted, &Taking::Live)
        .expect("the feeds");
    assert!(feeds.tracker.packages.contains_key("openssl"));
    assert!(feeds.records.len() > 100);
    assert!(feeds.catalogue.entries.contains_key("CVE-2021-44228"));
    assert!(feeds.scores.scores.len() > 100_000);
    let (assessed, _) = keeper
        .assessments(
            &BTreeSet::from(["CVE-2024-6387".to_owned()]),
            &BTreeSet::from([2024]),
            &Taking::Live,
        )
        .expect("NVD's assessments");
    assert!(assessed.contains_key("CVE-2024-6387"));
}

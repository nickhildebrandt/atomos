// SPDX-License-Identifier: Apache-2.0

//! The reader held to the whole of the W3C's XML Conformance Test Suite,
//! at the release atomos-suites' table pins as `w3c-xml` (decision 0442;
//! REQ-FORMAT-285): every case of every catalogue the release's
//! `xmlconf.xml` includes is read, and each that judges an XML 1.0
//! processor of the fifth edition meets its verdict as `xmlconf` judges it,
//! or differs only by the clause that lets this reader differ. How many
//! cases of the pinned release end each way is written below and asserted
//! in a test of its own, so that a change of any is seen; a newer release
//! the upstream watch tries is held to every case's verdict, its counts
//! being its own.
//!
//! The release is read from the store the stage lays before its tests
//! (`cargo xtask setup corpora`), offline, held to its pin: its contributors
//! but the University of Edinburgh grant no redistribution, so the
//! repository keeps none of their cases. The test asks no network and
//! runs in a network of its own; the feature `network` is the stage that
//! lays the store.
//!
//! Technique: specification conformance over the suite's corpus, each case
//! an example. Oracle: each case's `TYPE` in its catalogue.

#![cfg(feature = "network")]

mod xmlconf;

use std::collections::BTreeMap;

use atomos_corpora::laid::pinned;
use atomos_suites::{Suites, VARIABLE};

use xmlconf::{Ending, Totals, unpacked, verdicts};

/// The collection's name in atomos-suites' table.
const SUITE: &str = "w3c-xml";

/// The catalogue that includes every other.
const INCLUDING: &str = "xmlconf.xml";

/// The catalogues `xmlconf.xml` includes, as its internal subset declares
/// each, in its order: the one catalogue a release names its others in.
fn included(files: &BTreeMap<String, Vec<u8>>) -> Vec<String> {
    let text = std::str::from_utf8(&files[INCLUDING]).expect("the catalogue in UTF-8");
    text.split("<!ENTITY")
        .skip(1)
        .filter_map(|declaration| {
            let (_, system) = declaration.split_once("SYSTEM")?;
            let quoted = system.trim_start();
            let quote = quoted.chars().next()?;
            let (path, _) = quoted[1..].split_once(quote)?;
            Some(path.to_owned())
        })
        .collect()
}

/// How the cases of the pinned release end, by the suite's type, in that
/// order: read, refused by design, refused for another reason -- measured
/// on 2026-12-31, the release's 2,585 cases, on the reader that reads an
/// internal subset of element types and attribute lists and applies its
/// attribute types (first measured on 2026-12-29, before it did). A case
/// whose internal subset declares more is refused by design; the reader's
/// own work shows in the not well-formed cases it refuses for another
/// reason than a document type's, and in the valid and invalid ones it
/// reads. A not well-formed case read is one whose fault lies in an
/// external entity, which this reader never reads (XML 1.0 section 5.1). A
/// valid case refused for another reason is marked as no namespace's and
/// breaks Namespaces in XML, which the reader always holds; an invalid one
/// is that, or breaks the validity constraint "Root Element Type" alone,
/// which a processor may report (section 1.2) -- as the verdicts' test
/// holds each case.
const RELEASE_ENDINGS: [(&str, Ending); 4] = [
    (
        "error",
        Ending {
            read: 9,
            designed: 18,
            refused: 0,
        },
    ),
    (
        "invalid",
        Ending {
            read: 186,
            designed: 38,
            refused: 5,
        },
    ),
    (
        "not-wf",
        Ending {
            read: 42,
            designed: 306,
            refused: 669,
        },
    ),
    (
        "valid",
        Ending {
            read: 291,
            designed: 432,
            refused: 5,
        },
    ),
];

/// How many cases of the pinned release judge another processor: of
/// another edition than XML 1.0's fifth, or of XML 1.1 or Namespaces 1.1
/// alone -- read, and counted here rather than judged.
const RELEASE_OTHER: usize = 584;

/// The files of the release the table pins, read from the store, and the
/// catalogues `xmlconf.xml` includes.
fn release() -> (BTreeMap<String, Vec<u8>>, Vec<String>) {
    let release = pinned(SUITE, std::env::var_os(VARIABLE))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let suites = Suites::pinned().expect("the table of collections");
    let pin = suites.named(SUITE).expect("the W3C's XML suite is pinned");
    let files = unpacked(&release, pin.sha256);
    let catalogues = included(&files);
    assert!(
        catalogues.len() >= 16,
        "xmlconf.xml includes the catalogues: {catalogues:?}"
    );
    (files, catalogues)
}

/// Verifies: REQ-FORMAT-285. Technique: specification conformance.
/// Oracle: each case's `TYPE` in its catalogue -- the verdict a newer
/// release's trial asks too, whatever its counts.
#[test]
fn every_case_of_the_pinned_w3c_release_meets_its_verdict() {
    let (files, catalogues) = release();
    verdicts(&files, &catalogues);
}

/// Verifies: REQ-FORMAT-285. Technique: regression against the counts
/// measured. Oracle: how many cases of the pinned release ended each way
/// when it was pinned -- a test a newer release's trial skips
/// ([`atomos_suites::PINNED_COUNTS`]), its counts being the old release's.
#[test]
fn pinned_counts_of_the_w3c_release_stand_as_measured() {
    let (files, catalogues) = release();
    assert_eq!(
        verdicts(&files, &catalogues),
        Totals {
            endings: RELEASE_ENDINGS.to_vec(),
            other: RELEASE_OTHER,
        }
    );
}

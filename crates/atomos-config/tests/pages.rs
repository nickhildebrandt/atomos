// SPDX-License-Identifier: Apache-2.0

//! The catalogue's pages in the repository, written by its one writer,
//! `atomos_catalogue::page`, from the entries and nothing else, and held
//! equal to `docs/warnings/` -- written again under `ATOMOS_BLESS=1`
//! (CONTRIBUTING §5d rule 32), never by hand (roadmap M14.8): a page for
//! each finding a command raises, each check a running machine judges
//! itself by and each identifier no longer raised; the runtime catalogue's
//! index with the one table of thresholds; and the catalogue's index,
//! `docs/warnings/README.md`, its tables. What a finding is -- its kinds,
//! its severity, its acknowledgement -- is written by hand beside them, in
//! `docs/findings.md`, so that every page of `docs/warnings/` is the
//! writer's (C-GENERATED-1, one row of the directory).

use std::collections::BTreeSet;
use std::path::Path;

use atomos_catalogue::Entry;
use atomos_catalogue::page::{self, Place};
use atomos_config::warnings::{self, REMOVED};

/// The directory of the pages.
const PAGES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/warnings");

/// Every finding a command raises.
fn raised_by_commands() -> Vec<&'static Entry> {
    warnings::catalogue().collect()
}

/// The names of the pages a directory holds.
fn kept(directory: &Path) -> BTreeSet<String> {
    std::fs::read_dir(directory)
        .expect("the pages' directory")
        .map(|found| found.expect("an entry"))
        .filter(|found| found.file_type().is_ok_and(|kind| kind.is_file()))
        .map(|found| found.file_name().to_string_lossy().into_owned())
        .collect()
}

/// Verifies: REQ-OBSERVE-375. Technique: exhaustive. Oracle: specification
/// -- each page is its entry written out, and the directory holds those
/// pages and the index alone.
#[test]
fn every_page_is_its_entry_written_and_every_page_an_entry_s() {
    let directory = Path::new(PAGES);
    let runtime = directory.join("runtime");
    let mut written = BTreeSet::from(["README.md".to_owned()]);
    let mut checks = BTreeSet::from(["README.md".to_owned()]);
    atomos_testkit::golden::held(runtime.join("README.md"), page::checks(Place::Repository));
    for entry in warnings::every() {
        let name = format!("{}.md", entry.id);
        // A check's page beside the runtime catalogue's index.
        let (beneath, names) = if entry.check().is_some() {
            (runtime.as_path(), &mut checks)
        } else {
            (directory, &mut written)
        };
        atomos_testkit::golden::held(beneath.join(&name), page::page(entry, Place::Repository));
        names.insert(name);
    }
    for (id, why) in REMOVED {
        let name = format!("{id}.md");
        atomos_testkit::golden::held(
            directory.join(&name),
            page::retired(id, why, Place::Repository),
        );
        written.insert(name);
    }
    assert_eq!(
        kept(directory),
        written,
        "docs/warnings: a page of no entry is taken out of the tree"
    );
    assert_eq!(
        kept(&runtime),
        checks,
        "docs/warnings/runtime: a page of no entry is taken out of the tree"
    );
}

/// Verifies: REQ-OBSERVE-394. Technique: exhaustive. Oracle: specification
/// -- the journal's messages, entries of the same catalogue, keep their one
/// page beneath the findings' (decision 0256), written by the journal's own
/// writer, so that every page of `docs/warnings/` is held by this test.
#[test]
fn the_journal_s_messages_keep_their_page_beneath_the_findings() {
    atomos_testkit::golden::held(
        Path::new(PAGES).join("journal/README.md"),
        atomos_journal::message::page(),
    );
}

/// Verifies: REQ-OBSERVE-394. Technique: exhaustive. Oracle: specification
/// -- the index's tables written from every entry and every identifier no
/// longer raised.
#[test]
fn the_index_is_the_catalogue_s_tables() {
    atomos_testkit::golden::held(
        Path::new(PAGES).join("README.md"),
        page::index(&raised_by_commands(), REMOVED),
    );
}

/// Verifies: REQ-OBSERVE-375. Technique: partition -- an entry of each
/// kind. Oracle: specification -- what each kind does.
#[test]
fn a_page_says_what_its_entry_s_kind_does() {
    for (id, said) in [
        (
            "clients-not-isolated",
            "`validate` and `build` stop at it until the configuration",
        ),
        (
            "known-vulnerability",
            "the software-advisory step holds the image back until the machine's file",
        ),
        (
            "below-recommended-memory",
            "`atomos install` writes nothing until the machine's file",
        ),
        (
            "archive-not-asked",
            "recorded with the run and shown, never acknowledged",
        ),
        (
            "pool-room",
            "raised by a running machine, never acknowledged",
        ),
        ("not-kept", "said as a note, never acknowledged"),
        (
            "schema-mismatch",
            "an error at its line, never acknowledged",
        ),
    ] {
        let entry = warnings::entry(id).expect("an entry");
        let page = page::page(entry, Place::Repository);
        assert!(page.contains(said), "{id}: {page}");
    }
}

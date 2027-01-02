// SPDX-License-Identifier: Apache-2.0

//! Files' search where the person's search service cannot be asked
//! (roadmap M22.54; decision 0205 as amended on 2026-12-29): said to the
//! journal, and the search ended cut short with nothing found -- no walk in
//! its place, so that a broken index is seen. Files' search as Files makes
//! it (`atomos_files_model::engine::searched`), with this program's
//! service served behind it and then ended. The process's journal is given
//! a place of the test's own before its first entry (decision 0256 §1),
//! which is why this test is a program of its own.

mod common;

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, PoisonError};

use atomos_files_model::engine;
use atomos_files_model::hidden::{self, Saying};
use atomos_files_model::search::{Outcome, Query, SearchBounds};
use atomos_journal::entry::Entry;
use atomos_journal::message::files::FILES_INDEX_NOT_ASKED;
use atomos_journal::{Journal, Priority};
use atomos_search::serving;
use atomos_testkit::bus::Bus;

use common::{serving_on, walked_index};

/// Each entry said in the test's process: its message's name, its
/// priority and its text.
type Said = Vec<(Option<&'static str>, Priority, String)>;

/// The place the test gives the process's journal.
#[derive(Clone, Default)]
struct Kept(Arc<Mutex<Said>>);

impl Journal for Kept {
    fn record(&mut self, entry: &Entry<'_>) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).push((
            entry.identity.map(|message| message.id),
            entry.priority,
            entry.message.to_owned(),
        ));
    }
}

/// What Files' search of `home` for "report" lists, as Files makes it on
/// the bus at `bus`, and how it ended.
fn searched_as_files(home: &Path, bus: &str) -> (Vec<PathBuf>, Outcome) {
    let query = Query::new("report").expect("a query");
    let mut listed = Vec::new();
    let said = hidden::Said::new();
    let outcome = engine::searched(
        home,
        Saying::new(home, &said),
        Ok(bus),
        &query,
        &SearchBounds::DEFAULT,
        &AtomicBool::new(false),
        &mut |hit| listed.push(hit.path),
    )
    .expect("searched");
    (listed, outcome)
}

/// Verifies: R13.2. Technique: state-transition. Oracle: observation.
///
/// A search the person's search service cannot be asked for is said to the
/// journal and ends cut short with nothing found (the coordinator's ruling
/// on the independent review of filesonsearch, finding 2: the bus and the
/// journal line, with the real service behind them). States: the service
/// served -- the home's file found through it, nothing said of it -- and
/// the service ended, its name owned by none on the bus still named.
/// Judged by: the hits and the outcome of each, and the journal's one
/// `files-index-not-asked` warning, which names no folder.
#[test]
fn a_search_the_service_cannot_be_asked_for_is_said_and_ends_cut_short() {
    let kept = Kept::default();
    assert!(
        atomos_journal::say_to(kept.clone()),
        "the journal's place, given before its first entry"
    );
    let home = tempfile::tempdir().expect("a home");
    let report = home.path().join("report.odt");
    std::fs::write(&report, b"").expect("a file");
    let index = walked_index(home.path());
    let bus = Bus::start("search-files-unasked");
    let (stop, served) = serving_on(&bus, &index, home.path());
    assert_eq!(
        searched_as_files(home.path(), bus.address()),
        (vec![report], Outcome::Complete),
        "found through the service"
    );
    serving::stopped(&stop).expect("stopped");
    served.join().expect("served").expect("ended as asked");
    assert_eq!(
        searched_as_files(home.path(), bus.address()),
        (Vec::new(), Outcome::Truncated),
        "cut short with nothing found, no walk in its place"
    );
    let said = kept
        .0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let not_asked: Vec<&(Option<&str>, Priority, String)> = said
        .iter()
        .filter(|(name, ..)| *name == Some(FILES_INDEX_NOT_ASKED.id))
        .collect();
    assert_eq!(not_asked.len(), 1, "{said:?}");
    let (_, priority, text) = not_asked[0];
    assert_eq!(*priority, Priority::Warning);
    assert!(
        text.starts_with("a folder's search was not asked of the person's search: "),
        "{text}"
    );
    assert!(!text.contains(&home.path().display().to_string()), "{text}");
}

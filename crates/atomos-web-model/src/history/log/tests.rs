// SPDX-License-Identifier: Apache-2.0

//! The log as it is opened and appended to.

use std::fs::File;

use super::{
    Cleared, History, framed, read, site_cleared_record, span_cleared_record, visit_record, written,
};
use crate::address::{Address, Origin, Site};
use crate::history::{Index, Retitled, Transition, Visit};
use crate::moment::{Moment, Span};
use crate::stored::{Error, map, text_value};

/// A visit of `https://<host>/<path>`, `micros` after the epoch.
fn visit_at(host: &str, path: &str, micros: i64) -> Visit {
    Visit::new(
        Address::new(
            &format!("https://{host}/{path}"),
            Some(Origin::new("https", host, 443).unwrap()),
        )
        .unwrap(),
        None,
        Moment::from_microseconds(micros),
        Transition::Link,
    )
}

fn visit(path: &str) -> Visit {
    visit_at("a.org", path, 1)
}

#[test]
fn after_an_append_that_failed_the_next_change_writes_the_log_anew() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("history");
    let mut history = History::open(&path).unwrap().history;
    history.record(&visit("one")).unwrap();
    // The log opened to read alone: its next write fails, as a full disk
    // fails one.
    history.log = atomos_append::Log::from(File::open(&path).unwrap());
    let error = history.record(&visit("two")).unwrap_err();
    assert!(matches!(
        error,
        Error::Io {
            action: "appended to",
            ..
        }
    ));
    assert!(history.broken);
    assert_eq!(
        read(&std::fs::read(&path).unwrap())
            .unwrap()
            .index
            .visits()
            .len(),
        1
    );
    history.record(&visit("three")).unwrap();
    assert!(!history.broken);
    let read = read(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(read.index, *history.index());
    assert_eq!(read.index.visits().len(), 3);
    assert_eq!(read.torn, None);
}

#[test]
fn a_log_written_whole_is_not_replaced_for_being_opened() {
    use std::os::unix::fs::MetadataExt as _;

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("history");
    drop(History::open(&path).unwrap());
    let before = std::fs::metadata(&path).unwrap().ino();
    let opened = History::open(&path).unwrap();
    assert_eq!(opened.torn, None);
    assert_eq!(std::fs::metadata(&path).unwrap().ino(), before);
}

#[test]
fn a_clear_the_log_could_not_be_written_anew_for_is_recorded_and_freed_at_the_next_change() {
    let directory = tempfile::tempdir().unwrap();
    let inner = directory.path().join("inner");
    std::fs::create_dir(&inner).unwrap();
    let path = inner.join("history");
    let mut history = History::open(&path).unwrap().history;
    history.record(&visit("one")).unwrap();
    // The directory gone: no replacement can be made in it, and the log
    // open to append takes the clear's record.
    std::fs::remove_file(&path).unwrap();
    std::fs::remove_dir(&inner).unwrap();
    assert_eq!(history.clear(Span::ALL).unwrap(), Cleared::Recorded);
    assert!(history.pending);
    assert!(!history.broken);
    assert_eq!(history.index().visits().len(), 0);
    std::fs::create_dir(&inner).unwrap();
    history.record(&visit("two")).unwrap();
    assert!(!history.pending);
    let read = read(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(read.index, *history.index());
    assert_eq!(read.index.visits().len(), 1);
}

#[test]
fn a_clear_on_a_log_an_append_broke_is_refused_whole_where_it_cannot_be_written_anew() {
    let directory = tempfile::tempdir().unwrap();
    let inner = directory.path().join("inner");
    std::fs::create_dir(&inner).unwrap();
    let path = inner.join("history");
    let mut history = History::open(&path).unwrap().history;
    history.record(&visit("one")).unwrap();
    // A log that may end inside a record, and no replacement to be made.
    history.broken = true;
    std::fs::remove_file(&path).unwrap();
    std::fs::remove_dir(&inner).unwrap();
    let site = Site::named("a.org").unwrap();
    assert!(history.clear_site(&site).is_err());
    assert_eq!(history.index().visits().len(), 1);
    assert!(!history.pending);
}

#[test]
fn a_log_holding_clears_reads_with_each_applied_to_what_came_before_it() {
    let mut index = Index::new();
    index.add(&visit_at("a.org", "x", 10));
    index.add(&visit_at("b.org", "y", 20));
    index.add(&visit_at("c.org", "z", 30));
    let mut bytes = written(&index).unwrap();
    bytes.extend(
        framed(&[
            span_cleared_record(Span {
                start: Moment::from_microseconds(15),
                end: Moment::from_microseconds(25),
            }),
            // A visit after the clear stays, though it falls within its span.
            visit_record(&visit_at("b.org", "y", 20)),
            site_cleared_record(&Site::named("c.org").unwrap()),
        ])
        .unwrap(),
    );
    assert!(!read(&written(&index).unwrap()).unwrap().cleared);
    let read = read(&bytes).unwrap();
    assert!(read.cleared);
    let kept: Vec<(&str, Moment)> = read
        .index
        .visits()
        .iter()
        .map(|visited| {
            (
                read.index.pages()[visited.page].address().text(),
                visited.at,
            )
        })
        .collect();
    assert_eq!(
        kept,
        [
            ("https://a.org/x", Moment::from_microseconds(10)),
            ("https://b.org/y", Moment::from_microseconds(20)),
        ]
    );
    let mut refused = written(&Index::new()).unwrap();
    refused.extend(framed(&[map([("cleared", map([("site", text_value(" no site"))]))])]).unwrap());
    assert!(matches!(
        super::read(&refused),
        Err(Error::Malformed { place, .. }) if place == "history[0].cleared.site"
    ));
}

#[test]
fn an_append_past_what_the_reader_reads_compacts_the_log_instead() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("history");
    let mut history = History::open(&path).unwrap().history;
    history.record(&visit("one")).unwrap();
    // The log as long as its reader reads: the next record would pass it.
    history.length = (super::FORMAT.most + super::FORMAT.magic.len()) as u64;
    history.record(&visit("two")).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(history.length, bytes.len() as u64);
    assert_eq!(read(&bytes).unwrap().index.visits().len(), 2);
}

#[test]
fn a_change_larger_than_a_record_may_hold_is_refused_and_not_taken() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("history");
    let mut history = History::open(&path).unwrap().history;
    history.record(&visit("one")).unwrap();
    let title = "t".repeat(atomos_append::RECORD);
    let error = history
        .retitle(&Retitled::new("https://a.org/one".to_owned(), title))
        .unwrap_err();
    assert!(matches!(error, Error::RecordTooLarge { .. }));
    assert_eq!(
        error.to_string(),
        "a record of the atomos-web-history file is larger than a record may hold"
    );
    assert_eq!(history.index().pages()[0].title, None);
    let read = read(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(read.index, *history.index());
}

#[test]
fn a_record_that_fails_its_checksum_before_another_refuses_the_log() {
    let mut index = Index::new();
    index.add(&visit_at("a.org", "x", 10));
    index.add(&visit_at("b.org", "y", 20));
    let mut bytes = written(&index).unwrap();
    // The first record's payload, the second whole behind it.
    bytes[super::FORMAT.magic.len() + atomos_append::FRAME] ^= 1;
    let refused = read(&bytes).unwrap_err();
    assert!(matches!(refused, Error::Record { at: 19, .. }));
    assert_eq!(
        refused.to_string(),
        "the atomos-web-history file's record at byte 19 is refused"
    );
}

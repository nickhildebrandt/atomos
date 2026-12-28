// SPDX-License-Identifier: Apache-2.0

//! A GNOME Web profile read once and taken over: its bookmarks and history
//! as GNOME Web's own writers made them (`fixtures/gnome-web`), damaged
//! copies of them, and a profile GNOME Web still has open.

use std::fs;
use std::path::Path;

use atomos_web_model::address::{Address, Origin};
use atomos_web_model::bookmarks::{Bookmarks, Tag};
use atomos_web_model::history::{History, Transition};
use atomos_web_model::import::gnome_web::{self, BOOKMARKS, Error, HISTORY, HISTORY_LOG, LARGEST};
use atomos_web_model::moment::Moment;

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/gnome-web");

/// A profile directory holding the fixtures named, each under the name
/// GNOME Web gives it.
fn profile(bookmarks: Option<&str>, history: Option<&str>) -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    if let Some(name) = bookmarks {
        fs::copy(
            Path::new(FIXTURES).join(name),
            directory.path().join(BOOKMARKS),
        )
        .unwrap();
    }
    if let Some(name) = history {
        fs::copy(
            Path::new(FIXTURES).join(name),
            directory.path().join(HISTORY),
        )
        .unwrap();
    }
    directory
}

/// The canonical address the engine would give of `text`, an `https`
/// address of its host and path.
fn canonical(text: &str) -> Address {
    let host = text
        .strip_prefix("https://")
        .and_then(|rest| rest.split('/').next())
        .unwrap();
    Address::new(text, Some(Origin::new("https", host, 443).unwrap())).unwrap()
}

#[test]
fn a_profile_s_bookmarks_and_tags_read_as_gnome_web_wrote_them() {
    for name in ["bookmarks.gvdb", "bookmarks-big-endian.gvdb"] {
        let directory = profile(Some(name), None);
        let read = gnome_web::open(directory.path()).unwrap();
        assert_eq!(read.tags, ["Favorites", "Reading", "Unused", "Work"]);
        let addresses: Vec<&str> = read
            .bookmarks
            .iter()
            .map(|bookmark| bookmark.address.as_str())
            .collect();
        assert_eq!(
            addresses,
            [
                "https://www.gnome.org/",
                "https://example.org/news",
                "https://example.org/untitled"
            ]
        );
        let news = &read.bookmarks[1];
        assert_eq!(news.title.as_deref(), Some("News & more"));
        assert_eq!(news.tags, ["Reading", "Work"]);
        assert_eq!(
            news.added,
            Some(Moment::from_microseconds(1_700_000_100_000_000))
        );
        assert_eq!(read.bookmarks[2].title, None);
        assert_eq!(read.visits, Vec::new());
    }
}

#[test]
fn a_profile_s_history_reads_every_visit_in_order_and_counts_the_orphaned() {
    for name in ["ephy-history.db", "ephy-history-altered.db"] {
        let directory = profile(None, Some(name));
        let read = gnome_web::open(directory.path()).unwrap();
        assert_eq!(read.visits.len(), 2000);
        assert_eq!(read.orphaned_visits, 1);
        assert_eq!(read.bookmarks, Vec::new());
        assert!(read.visits.windows(2).all(|pair| pair[0].at < pair[1].at));
        let first = &read.visits[0];
        assert_eq!(first.address, "https://example.org/page/1");
        assert_eq!(first.title.as_deref(), Some("Page 1"));
        assert_eq!(first.transition, Transition::Link);
        assert_eq!(read.visits[9].transition, Transition::Typed);
        assert_eq!(read.visits[4].transition, Transition::Bookmark);
        assert_eq!(read.visits[6].title.as_deref().map(str::len), Some(10_000));
        assert_eq!(read.visits[7].title, None);
    }
}

#[test]
fn a_profile_is_taken_over_into_the_bookmarks_and_the_history() {
    let directory = profile(Some("bookmarks.gvdb"), Some("ephy-history.db"));
    let read = gnome_web::open(directory.path()).unwrap();
    let mut bookmarks = Bookmarks::new();
    for imported in &read.bookmarks {
        let taken = bookmarks
            .add_imported(
                canonical(&imported.address),
                imported,
                "Favorites",
                Moment::from_microseconds(0),
            )
            .unwrap()
            .unwrap();
        assert_eq!(taken.refused_tags, Vec::<String>::new());
    }
    assert_eq!(
        bookmarks
            .tagged(&Tag::Favourites)
            .map(|bookmark| bookmark.address().text())
            .collect::<Vec<_>>(),
        ["https://www.gnome.org/"]
    );
    let state = tempfile::tempdir().unwrap();
    let mut history = History::open(&state.path().join("history"))
        .unwrap()
        .history;
    let visits: Vec<_> = read
        .visits
        .iter()
        .map(|visit| visit.recorded(canonical(&visit.address)))
        .collect();
    history.record_all(&visits).unwrap();
    assert_eq!(history.index().pages().len(), 300);
    assert_eq!(history.index().visits().len(), 2000);
    let reopened = History::open(&state.path().join("history"))
        .unwrap()
        .history;
    assert_eq!(reopened.index(), history.index());
}

#[test]
fn an_empty_profile_holds_nothing_and_an_empty_log_beside_the_history_is_no_open_one() {
    let directory = profile(None, Some("ephy-history.db"));
    assert_eq!(
        gnome_web::open(tempfile::tempdir().unwrap().path()).unwrap(),
        gnome_web::Profile::default()
    );
    fs::write(directory.path().join(HISTORY_LOG), b"").unwrap();
    assert_eq!(
        gnome_web::open(directory.path()).unwrap().visits.len(),
        2000
    );
}

#[test]
fn a_history_gnome_web_still_has_open_is_refused() {
    let directory = profile(None, Some("ephy-history.db"));
    let log = directory.path().join(HISTORY_LOG);
    fs::write(&log, b"newer visits").unwrap();
    let error = gnome_web::open(directory.path()).unwrap_err();
    assert!(matches!(&error, Error::Open { path } if *path == log));
    assert_eq!(
        error.to_string(),
        "GNOME Web still has its history open (its history's write-ahead log is not empty): close GNOME Web, then import again"
    );
}

/// What an error of a profile's file says, checked to name the file by
/// its role alone and never by its place (decision 0122).
fn said_by_role(error: &Error, directory: &std::path::Path) -> String {
    let text = error.to_string();
    let place = directory.to_string_lossy();
    assert!(!text.contains(place.as_ref()), "{text}");
    text
}

#[test]
fn a_file_that_cannot_be_read_or_is_too_large_is_refused_by_its_role_keeping_its_path() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let error = gnome_web::open(file.path()).unwrap_err();
    assert!(matches!(&error, Error::Io { path, .. } if *path == file.path().join(HISTORY_LOG)));
    assert_eq!(
        said_by_role(&error, file.path()),
        "GNOME Web's history's write-ahead log could not be read"
    );
    let looped = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(looped.path().join(BOOKMARKS), looped.path().join(BOOKMARKS))
        .unwrap();
    assert!(matches!(
        gnome_web::open(looped.path()),
        Err(Error::Io { .. })
    ));
    let directory = tempfile::tempdir().unwrap();
    let bookmarks = directory.path().join(BOOKMARKS);
    fs::create_dir(&bookmarks).unwrap();
    let error = gnome_web::open(directory.path()).unwrap_err();
    assert!(matches!(&error, Error::Io { path, .. } if *path == bookmarks));
    assert_eq!(
        said_by_role(&error, directory.path()),
        "GNOME Web's bookmarks file could not be read"
    );
    let large = tempfile::tempdir().unwrap();
    fs::File::create(large.path().join(HISTORY))
        .unwrap()
        .set_len(LARGEST + 1)
        .unwrap();
    let error = gnome_web::open(large.path()).unwrap_err();
    assert!(matches!(
        &error,
        Error::TooLarge { length, path, .. }
            if *length == LARGEST + 1 && *path == large.path().join(HISTORY)
    ));
    assert!(said_by_role(&error, large.path()).starts_with("GNOME Web's history database is "));
}

/// The fixture `name` with every `from` in its bytes made `to`, as the
/// file GNOME Web keeps at `place`.
fn altered(name: &str, place: &str, from: &[u8], to: &[u8]) -> tempfile::TempDir {
    let mut bytes = fs::read(Path::new(FIXTURES).join(name)).unwrap();
    let mut changed = 0;
    let mut at = 0;
    while let Some(found) = bytes[at..]
        .windows(from.len())
        .position(|window| window == from)
    {
        bytes[at + found..at + found + to.len()].copy_from_slice(to);
        at += found + from.len();
        changed += 1;
    }
    assert!(changed > 0, "{name} holds no {from:?}");
    let directory = tempfile::tempdir().unwrap();
    fs::write(directory.path().join(place), bytes).unwrap();
    directory
}

#[test]
fn a_bookmarks_file_that_is_not_gnome_web_s_is_refused() {
    let refused = |directory: &tempfile::TempDir| gnome_web::open(directory.path()).unwrap_err();
    let not_gvdb = tempfile::tempdir().unwrap();
    fs::write(
        not_gvdb.path().join(BOOKMARKS),
        b"not a GVDB file at all, no",
    )
    .unwrap();
    assert!(matches!(refused(&not_gvdb), Error::Bookmarks(_)));
    let no_tags = altered("bookmarks.gvdb", BOOKMARKS, b"tags", b"tagz");
    assert!(matches!(refused(&no_tags), Error::MissingTable("tags")));
    let no_bookmarks = altered(
        "bookmarks.gvdb",
        BOOKMARKS,
        b"bookmarkstags",
        b"bookmarkztags",
    );
    let error = refused(&no_bookmarks);
    assert!(matches!(error, Error::MissingTable("bookmarks")));
    let other_type = altered("bookmarks.gvdb", BOOKMARKS, b"(xssxbas)", b"(xssxsas)");
    assert!(matches!(refused(&other_type), Error::Bookmarks(_)));
    // The first bookmark's title's end, a framing offset, made to lie
    // beyond its record.
    let mut bytes = fs::read(Path::new(FIXTURES).join("bookmarks.gvdb")).unwrap();
    let record = bytes
        .windows(5)
        .position(|window| window == b"GNOME")
        .unwrap();
    let end = bytes[record..]
        .windows(2)
        .position(|window| window == b"\0(")
        .unwrap()
        + record;
    bytes[end - 1] = 0xff;
    let damaged = tempfile::tempdir().unwrap();
    fs::write(damaged.path().join(BOOKMARKS), bytes).unwrap();
    assert!(matches!(refused(&damaged), Error::Bookmarks(_)));
}

#[test]
fn a_history_database_that_is_not_gnome_web_s_is_refused() {
    let refused = |directory: &tempfile::TempDir| gnome_web::open(directory.path()).unwrap_err();
    let not_sqlite = tempfile::tempdir().unwrap();
    fs::write(not_sqlite.path().join(HISTORY), b"not a database").unwrap();
    let error = refused(&not_sqlite);
    assert!(matches!(error, Error::History(_)));
    assert_eq!(error.to_string(), "the history database is not read");
    let no_urls = altered("ephy-history.db", HISTORY, b"urls", b"urlz");
    assert!(matches!(refused(&no_urls), Error::History(_)));
    let no_visits = altered("ephy-history.db", HISTORY, b"visits", b"visitz");
    assert!(matches!(refused(&no_visits), Error::History(_)));
    let no_time = altered("ephy-history.db", HISTORY, b"visit_time", b"visit_tima");
    let error = refused(&no_time);
    assert!(matches!(
        error,
        Error::MissingColumn {
            table: "visits",
            column: "visit_time"
        }
    ));
    assert_eq!(
        error.to_string(),
        "the history database's table visits has no column visit_time"
    );
    let no_title = altered(
        "ephy-history.db",
        HISTORY,
        b"title LONGVARCAR",
        b"titlf LONGVARCAR",
    );
    assert!(matches!(
        refused(&no_title),
        Error::MissingColumn {
            table: "urls",
            column: "title"
        }
    ));
}

#[test]
fn an_item_of_the_bookmarks_table_that_is_no_value_is_passed_over() {
    let mut bytes = fs::read(Path::new(FIXTURES).join("bookmarks.gvdb")).unwrap();
    let key = b"https://example.org/untitled";
    let key_start = bytes
        .windows(key.len())
        .position(|window| window == key)
        .unwrap();
    // The item naming it: its key's start and size at 8 and 12 of its 24
    // bytes, its kind at 14, here made a kind GNOME Web never writes.
    let mut named = u32::try_from(key_start).unwrap().to_le_bytes().to_vec();
    named.extend(u16::try_from(key.len()).unwrap().to_le_bytes());
    let field = bytes
        .windows(named.len())
        .position(|window| window == named.as_slice())
        .unwrap();
    assert_eq!(bytes[field + 6], b'v');
    bytes[field + 6] = b'?';
    let directory = tempfile::tempdir().unwrap();
    fs::write(directory.path().join(BOOKMARKS), bytes).unwrap();
    let read = gnome_web::open(directory.path()).unwrap();
    let addresses: Vec<&str> = read
        .bookmarks
        .iter()
        .map(|bookmark| bookmark.address.as_str())
        .collect();
    assert_eq!(
        addresses,
        ["https://www.gnome.org/", "https://example.org/news"]
    );
}

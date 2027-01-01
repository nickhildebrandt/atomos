// SPDX-License-Identifier: Apache-2.0

//! What the tests of the service share: a journal read back by the
//! messages' identities, a clock the test moves, MET's answer for Oslo, and
//! a publisher on the loopback that stands for MET.

#![allow(
    dead_code,
    reason = "each test file uses a part of what is shared, and the rest is dead in it"
)]

use std::cell::RefCell;
use std::io::Write;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, mpsc};

use atomos_archive_encoder::{Encoder, Encoding};
use atomos_archive_methods::Gzip;
use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_forecasts::accounts::Accounts;
use atomos_forecasts::cache::Cache;
use atomos_forecasts::cell::Cell;
use atomos_forecasts::fetch::Fetcher;
use atomos_forecasts::service::{Clock, Journal, Service};
use atomos_journal::{Priority, Recorded, Recording, Sending};
use atomos_testkit::published::{Document, Published};
use atomos_user_database::user;

/// Where MET publishes its complete forecasts, on the publisher.
pub(crate) const PATH: &str = "/weatherapi/locationforecast/2.0/complete";

/// A moment of the tests', in seconds since 1970.
pub(crate) const NOW: i64 = 1_797_816_664;

/// The accounts of the tests' machine: a person for every number from
/// 1000 to 2999, named after it (`person1000`).
pub(crate) fn accounts() -> Accounts {
    let users: Vec<user::Record> = (1_000..3_000)
        .map(|uid| {
            user::read(format!(r#"{{"userName":"person{uid}","uid":{uid}}}"#).as_bytes())
                .expect("a record")
        })
        .collect();
    Accounts::of(&users)
}

/// The cache in `directory`, of [`accounts`].
pub(crate) fn cache_in(directory: &std::path::Path) -> Cache {
    Cache::new(directory.to_owned(), accounts())
}

/// The `Last-Modified` of the forecasts published.
pub(crate) const MODIFIED: &str = "Mon, 21 Dec 2026 01:07:01 GMT";

/// A journal a test reads back by the messages' identities: each entry
/// heard as it is said, on whichever thread the service says it, and kept,
/// so that each read is everything said so far.
pub(crate) struct Said {
    /// The end the service's journals send their entries to.
    sender: mpsc::Sender<Recorded>,
    /// Where the test hears them.
    heard: mpsc::Receiver<Recorded>,
    /// What was heard so far.
    kept: RefCell<Recording>,
}

impl Default for Said {
    fn default() -> Self {
        let (sender, heard) = mpsc::channel();
        Self {
            sender,
            heard,
            kept: RefCell::default(),
        }
    }
}

impl Said {
    /// A journal that says here.
    pub(crate) fn journal(&self) -> Journal {
        Journal::new(Sending(self.sender.clone()))
    }

    /// What was said so far.
    pub(crate) fn recording(&self) -> Recording {
        let mut kept = self.kept.borrow_mut();
        kept.entries.extend(self.heard.try_iter());
        kept.clone()
    }

    /// The names of the messages said so far, in order.
    pub(crate) fn said(&self) -> Vec<&'static str> {
        self.recording().said()
    }

    /// The texts of the entries of `message` said so far, in order, each
    /// asserted said at `priority`: what a test reads of an entry besides
    /// its identity is the data its text carries.
    pub(crate) fn texts(
        &self,
        message: &atomos_catalogue::Entry,
        priority: Priority,
    ) -> Vec<String> {
        self.recording()
            .of(message)
            .into_iter()
            .map(|entry| {
                assert_eq!(entry.priority, priority, "{entry:?}");
                entry.text.clone()
            })
            .collect()
    }

    /// Every text said so far, whatever its message, a line each: what a
    /// test reads for what no entry may name.
    pub(crate) fn every_text(&self) -> String {
        let texts: Vec<String> = self
            .recording()
            .entries
            .into_iter()
            .map(|entry| entry.text)
            .collect();
        texts.join("\n")
    }

    /// Whether an entry said so far is of `message` at `priority`, its
    /// text carrying each of `data`.
    pub(crate) fn carried(
        &self,
        message: &atomos_catalogue::Entry,
        priority: Priority,
        data: &[&str],
    ) -> bool {
        self.recording()
            .entries
            .iter()
            .any(|entry| carries(entry, message, priority, data))
    }

    /// The last entry said, where one was.
    pub(crate) fn last(&self) -> Option<Recorded> {
        self.recording().entries.pop()
    }

    /// How many entries were said so far: the mark a test reads what is
    /// said after from.
    pub(crate) fn mark(&self) -> usize {
        self.recording().entries.len()
    }

    /// The entries said after `mark`.
    pub(crate) fn since(&self, mark: usize) -> Vec<Recorded> {
        self.recording().entries.split_off(mark)
    }
}

/// Whether `entry` is of `message` at `priority`, its text carrying each of
/// `data` -- a status, a wait, a cause -- however its words put them.
pub(crate) fn carries(
    entry: &Recorded,
    message: &atomos_catalogue::Entry,
    priority: Priority,
    data: &[&str],
) -> bool {
    entry.message.is_some_and(|said| said.id == message.id)
        && entry.priority == priority
        && data.iter().all(|datum| entry.text.contains(datum))
}

/// A clock the test sets.
#[derive(Clone)]
pub(crate) struct Moved(Arc<AtomicI64>);

impl Moved {
    /// A clock at [`NOW`].
    pub(crate) fn new() -> Self {
        Self(Arc::new(AtomicI64::new(NOW)))
    }

    /// The clock moved to `seconds` after [`NOW`].
    pub(crate) fn to(&self, seconds: i64) {
        self.0.store(NOW + seconds, Ordering::SeqCst);
    }

    /// The service's clock.
    pub(crate) fn clock(&self) -> Clock {
        let moment = Arc::clone(&self.0);
        Arc::new(move || moment.load(Ordering::SeqCst))
    }
}

/// MET's complete answer for Oslo, trimmed.
pub(crate) fn oslo_answer() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/met/oslo-complete.json"
    ))
    .expect("the fixture")
}

/// `bytes` packed with gzip.
pub(crate) fn packed(bytes: &[u8]) -> Vec<u8> {
    let mut packing = Encoder::new(Encoding::Gzip(Gzip(6)), Vec::new()).expect("an encoder");
    packing.write_all(bytes).expect("packed");
    packing.finish().expect("packed")
}

/// The path `cell` is asked at.
pub(crate) fn path_of(cell: &Cell) -> String {
    format!("{PATH}?{}", cell.query())
}

/// The cell of Oslo's centre.
pub(crate) fn oslo() -> Cell {
    Cell::of(59.913_868, 10.752_245).expect("a cell")
}

/// A document of MET's forecast for Oslo, packed where it is asked for so.
pub(crate) fn forecast_document() -> Document {
    Document {
        body: oslo_answer(),
        gzip: Some(packed(&oslo_answer())),
        modified: Some(MODIFIED.to_owned()),
        ..Document::default()
    }
}

/// A document of `status` alone.
pub(crate) fn status(status: u16) -> Document {
    Document {
        status: Some(status),
        ..Document::default()
    }
}

/// Nothing judged by revocation: every server of these tests is the
/// test's own.
pub(crate) fn unchecked() -> Checked {
    Checked::Not(Unchecked::TestAuthority)
}

/// A fetcher that asks `published`, trusting it alone, under the
/// forecasts' policy, its host handed in.
pub(crate) fn fetcher(published: &Published) -> Fetcher {
    let url = published.url(PATH);
    Fetcher::new(
        atomos_https::Client::trusting_only(
            atomos_http_agent::policy::FORECASTS,
            published.pem(),
            atomos_cryptography::tls::revocation::Authority::Project,
            unchecked(),
        )
        .expect("a client")
        .reaching(&url),
        &url,
    )
}

/// A service of the cache in `directory`, asking `published`, by `clock`,
/// saying what it does in `said`.
pub(crate) fn service(
    directory: &std::path::Path,
    published: &Published,
    clock: &Moved,
    said: &Said,
) -> Service {
    Service::new(
        cache_in(directory),
        fetcher(published),
        clock.clock(),
        said.journal(),
    )
}

/// The paths `published` heard asked, in order.
pub(crate) fn asked(published: &Published) -> Vec<String> {
    published
        .heard()
        .into_iter()
        .map(|heard| heard.path)
        .collect()
}

// SPDX-License-Identifier: Apache-2.0

//! What the tests of the service share: a journal read back, a clock the
//! test moves, MET's answer for Oslo, and a publisher on the loopback that
//! stands for MET.

#![allow(
    dead_code,
    reason = "each test file uses a part of what is shared, and the rest is dead in it"
)]

use std::io::Write;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use atomos_forecasts::accounts::Accounts;
use atomos_forecasts::cache::Cache;
use atomos_forecasts::cell::Cell;
use atomos_forecasts::fetch::Fetcher;
use atomos_forecasts::journal::{Journal, PROGRAM};
use atomos_forecasts::service::{Clock, Service};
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

/// A journal whose lines a test reads back.
#[derive(Clone, Default)]
pub(crate) struct Said(Arc<Mutex<Vec<u8>>>);

impl Write for Said {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Said {
    /// A journal that writes here.
    pub(crate) fn journal(&self) -> Journal {
        Journal::new(PROGRAM, self.clone())
    }

    /// Every line said so far.
    pub(crate) fn lines(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap_or_else(PoisonError::into_inner)).into_owned()
    }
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
    let mut packing = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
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

/// A fetcher that asks `published`, trusting it alone, under the
/// forecasts' policy, its host handed in.
pub(crate) fn fetcher(published: &Published) -> Fetcher {
    let url = published.url(PATH);
    Fetcher::new(
        atomos_https::Client::trusting_only(atomos_http_agent::policy::FORECASTS, published.pem())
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

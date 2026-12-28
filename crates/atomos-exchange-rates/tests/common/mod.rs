// SPDX-License-Identifier: Apache-2.0

//! What the integration tests share: the ECB's document as it was fetched,
//! a directory of a test's own, and a journal whose lines a test reads.

#![allow(dead_code, reason = "each test target uses a part of this")]

use std::io::Write;
use std::sync::{Arc, Mutex, PoisonError};

/// The ECB's `eurofxref-daily.xml` of 24 December 2026, fetched on
/// 25 December 2026 at 08:01 UTC from its address as it is (`curl`, its
/// answer's body byte for byte): `Last-Modified: Thu, 24 Dec 2026 14:56:32
/// GMT`, 1,546 bytes, not packed.
pub(crate) fn fetched() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/ecb/eurofxref-daily-2026-12-24.xml"
    ))
    .expect("the fixture")
}

/// The same document, said to be of `date` instead.
pub(crate) fn of_day(date: &str) -> Vec<u8> {
    String::from_utf8(fetched())
        .expect("text")
        .replace("2026-12-24", date)
        .into_bytes()
}

/// A directory of the test's own, removed when it ends.
pub(crate) fn directory() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("atomos-exchange-rates-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own")
}

/// The instant `text` writes, in RFC 3339.
pub(crate) fn at(text: &str) -> jiff::Timestamp {
    text.parse().expect("an instant")
}

/// A journal whose lines, as text, a test reads back.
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

/// A journal into `said` at debug: the program's debug lines said too, as
/// a machine whose image raises the component's detail says them.
pub(crate) fn raised(said: &Said) -> atomos_journal::Detailed<Said> {
    atomos_journal::Detailed {
        journal: said.clone(),
        detail: atomos_journal::detail::Detail::Debug,
    }
}

impl Said {
    /// Every line said, as text.
    pub(crate) fn lines(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap_or_else(PoisonError::into_inner)).into_owned()
    }
}

/// Nothing is said of a cache held well.
pub(crate) fn unsaid(error: &atomos_exchange_rates::cache::Error) {
    panic!(
        "nothing held is unreadable here: {}",
        atomos_error::said(error)
    );
}

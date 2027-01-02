// SPDX-License-Identifier: Apache-2.0

//! The rates held: the last document of the ECB's the fetcher took, kept
//! as the ECB published it in the cache directory systemd names
//! (`CACHE_DIRECTORY`), as [`DOCUMENT`] -- so that what is held is read by
//! the one reader the ECB's answer is read by ([`crate::rates::read`]),
//! and no second format of atomos's own exists for the same rates.
//!
//! The fetcher keeps a document only once it read it whole, by replacing
//! the one held whole (`atomos_syscall_process::replacement`): a reader
//! meets the old rates or the new, never a part, and a loss of power
//! after the replacement keeps the new. A document held that does not
//! read is set aside by the fetcher once it said so ([`Cache::discard`]),
//! so that the state is said once, as it changes, and not at every run.
//! The answerer only reads.

use std::path::{Path, PathBuf};

use atomos_syscall_process::bounded;
use atomos_syscall_process::replacement::{self, Attributes, Existing};

use crate::rates::{self, LARGEST, Malformed, Rates};

/// The name of the document held in the cache directory.
pub const DOCUMENT: &str = "eurofxref-daily.xml";

atomos_error::error! {
    /// Why the rates held could not be read or kept.
    #[derive(Debug)]
    pub enum Error {
        /// The document held could not be read.
        #[error("the rates held could not be read")]
        Unread(#[source] std::io::Error),
        /// The document held is no day's reference rates.
        #[error("the rates held are no day's reference rates")]
        Malformed(#[source] Malformed),
        /// A document could not be kept.
        #[error("the rates fetched could not be kept")]
        Unkept(#[source] std::io::Error),
        /// A document held that does not read could not be set aside.
        #[error("the rates held that do not read could not be set aside")]
        Undiscarded(#[source] std::io::Error),
    }
}

/// The cache directory the rates are held in.
#[derive(Debug, Clone)]
pub struct Cache {
    directory: PathBuf,
}

impl Cache {
    /// The cache in `directory`.
    #[must_use]
    pub fn new(directory: PathBuf) -> Self {
        Self { directory }
    }

    /// Where the document is held.
    #[must_use]
    pub fn path(&self) -> PathBuf {
        self.directory.join(DOCUMENT)
    }

    /// The rates held; none where no document is.
    ///
    /// # Errors
    ///
    /// [`Error::Unread`] where the document cannot be read or is longer
    /// than [`LARGEST`], and [`Error::Malformed`] where it is no day's
    /// reference rates.
    pub fn held(&self) -> Result<Option<Rates>, Error> {
        let path = self.path();
        let file = match std::fs::File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(Error::Unread(error)),
        };
        // Read through the one bounded read (`atomos_syscall_process::bounded`)
        // to the most the reader takes: a document too large is refused,
        // never cut to a size it takes.
        let document = bounded::read(file, u64::try_from(LARGEST).unwrap_or(u64::MAX))
            .map_err(|error| Error::Unread(error.at(&path).into()))?;
        rates::read(&document).map(Some).map_err(Error::Malformed)
    }

    /// `document`, which was read whole, kept in place of the one held.
    ///
    /// # Errors
    ///
    /// [`Error::Unkept`], the document held as it was.
    pub fn keep(&self, document: &[u8]) -> Result<(), Error> {
        replacement::replace(
            &self.path(),
            Attributes::mode(0o600),
            Existing::Replaced,
            |mut file| std::io::Write::write_all(&mut file, document),
        )
        .map_err(Error::Unkept)
    }

    /// The document held set aside: none held after it, so that a document
    /// that does not read is said once, as it is found, and the next fetch
    /// keeps the ECB's in its place. None held already is no error.
    ///
    /// # Errors
    ///
    /// [`Error::Undiscarded`], where it could not be removed.
    pub fn discard(&self) -> Result<(), Error> {
        match std::fs::remove_file(self.path()) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(Error::Undiscarded(error)),
        }
    }

    /// The directory it is in.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::{Cache, DOCUMENT, Error};
    use crate::rates::LARGEST;

    /// The ECB's document of 24 December 2026, as fetched.
    fn fetched() -> Vec<u8> {
        std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/ecb/eurofxref-daily-2026-12-24.xml"
        ))
        .expect("the fixture")
    }

    fn directory() -> tempfile::TempDir {
        tempfile::tempdir().expect("a directory")
    }

    /// Verifies: REQ-RATES-7. Technique: state transition, nothing held,
    /// a document kept, another kept in its place. Oracle: specification,
    /// what is held is the document last kept, the service's alone.
    #[test]
    fn a_document_kept_replaces_the_one_held_and_is_the_service_s_alone() {
        let directory = directory();
        let cache = Cache::new(directory.path().to_owned());
        assert_eq!(cache.directory(), directory.path());
        assert!(cache.held().expect("read").is_none());
        let document = fetched();
        cache.keep(&document).expect("kept");
        let held = cache.held().expect("read").expect("held");
        assert_eq!(held.date.to_string(), "2026-12-24");
        assert_eq!(
            std::fs::read(directory.path().join(DOCUMENT)).expect("the file"),
            document
        );
        let mode = std::fs::metadata(cache.path())
            .expect("its metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let later = String::from_utf8(document)
            .expect("text")
            .replace("2026-12-24", "2026-12-28");
        cache.keep(later.as_bytes()).expect("kept");
        assert_eq!(
            cache.held().expect("read").expect("held").date.to_string(),
            "2026-12-28"
        );
        // Nothing beside it: the replacement left no file of its own.
        assert_eq!(
            std::fs::read_dir(directory.path()).expect("listed").count(),
            1
        );
    }

    /// Verifies: REQ-RATES-8. Technique: fault injection, a held document
    /// that does not read, one that is no ECB's, one too large (refused as
    /// unread by the bounded read, saying its bound), set aside once and
    /// when none is, and a directory the document can be neither kept in
    /// nor set aside from. Oracle: specification, each is its own
    /// error, said whole.
    #[test]
    fn a_held_document_that_does_not_read_and_one_not_kept_are_errors() {
        let directory = directory();
        let cache = Cache::new(directory.path().to_owned());
        std::fs::create_dir(cache.path()).expect("a directory in its place");
        assert!(matches!(cache.held(), Err(Error::Unread(_))));
        assert!(matches!(cache.keep(&fetched()), Err(Error::Unkept(_))));
        // A directory in the document's place is not set aside.
        assert!(matches!(cache.discard(), Err(Error::Undiscarded(_))));
        std::fs::remove_dir(cache.path()).expect("removed");
        std::fs::write(cache.path(), b"<html/>").expect("written");
        let malformed = cache.held().expect_err("refused");
        assert!(matches!(malformed, Error::Malformed(_)));
        assert!(
            atomos_error::said(&malformed).starts_with(
                "the rates held are no day's reference rates: the reference rates' document, at \
                 line 1, column 1: "
            ),
            "{}",
            atomos_error::said(&malformed)
        );
        std::fs::write(cache.path(), vec![b' '; LARGEST + 1]).expect("written");
        let large = cache.held().expect_err("refused");
        assert!(matches!(large, Error::Unread(_)));
        assert_eq!(
            atomos_error::said(&large),
            format!(
                "the rates held could not be read: {} holds more than the {LARGEST} \
                 bytes it is read to",
                cache.path().display()
            )
        );
        // Set aside: none held, and setting none aside is no error.
        cache.discard().expect("set aside");
        assert!(cache.held().expect("read").is_none());
        cache.discard().expect("none to set aside");
        // A cache whose directory is a file: the document cannot be
        // opened.
        std::fs::write(directory.path().join("plain"), b"").expect("written");
        let plain = Cache::new(directory.path().join("plain"));
        assert!(matches!(plain.held(), Err(Error::Unread(_))));
        let gone = Cache::new(directory.path().join("gone"));
        assert!(gone.held().expect("read").is_none());
        assert!(matches!(gone.keep(&fetched()), Err(Error::Unkept(_))));
    }
}

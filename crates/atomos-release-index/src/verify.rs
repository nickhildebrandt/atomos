// SPDX-License-Identifier: Apache-2.0

//! A reader's checks of the notes it fetched, against the release key it
//! trusts (TUF 1.0.37 §5.4 and §5.5, the timestamp and the snapshot, as
//! atomos's own profile restricts them; the root's rotation is roadmap
//! M2.24's).
//!
//! - [`newest`]: the newest index of the line the reader follows, taken
//!   only through a timestamp of that line that names its note's bytes --
//!   size and SHA-512 -- and its version, both signed by a trusted key under
//!   their own namespaces, both unexpired by the reader's clock, and neither
//!   below the highest versions the reader has seen of the line ([`Seen`]):
//!   freshness, mix-and-match, another line's notes and rollback in one
//!   check. A timestamp past [`TIMESTAMP_LARGEST`] bytes is refused unread,
//!   and an index past the signed note's bound, `atomos_ledger::note::LENGTH`.
//! - [`pinned`]: an index a build pinned, by the SHA-512 of its note: its
//!   signature holds, and its expiry is no question -- a pin claims nothing
//!   about freshness, and an expired index never stops a build.

use std::time::SystemTime;

use atomos_cryptography::digest::Pinned;
use atomos_cryptography::signature::Namespace;
use atomos_ledger::key::{self, Distrusted, Verifier};
use atomos_ledger::note;

use crate::index::{self, Index};
use crate::timestamp::{self, Timestamp};
use crate::{Word, seconds};

/// The largest timestamp note read: its text is a few lines, and its
/// signature the composite's, 4731 bytes in base64 (hostupdate §4.3,
/// "endless data": a timestamp of at most 4 KiB, its signature beside).
pub const TIMESTAMP_LARGEST: usize = 8 * 1024;

/// The highest versions a reader has seen of one line's notes: what it
/// keeps of each line it follows between two checks, so that no source can
/// hand it an older one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Seen {
    /// The highest timestamp's version.
    pub timestamp: u64,
    /// The highest index's version.
    pub index: u64,
}

atomos_error::error! {
    /// Why a note is not taken.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unverified {
        /// It is no signed note.
        #[error("the {what} is no signed note")]
        Note {
            /// Which note.
            what: &'static str,
            /// Why.
            #[source]
            cause: note::Error,
        },
        /// No trusted key signed it, or a trusted key's signature over it does
        /// not verify.
        #[error("the {what} is not signed by the release key")]
        Distrusted {
            /// Which note.
            what: &'static str,
            /// Why.
            #[source]
            cause: Distrusted,
        },
        /// The index's text does not read.
        #[error("the index does not read")]
        Index(#[source] index::Unread),
        /// The timestamp's text does not read.
        #[error("the timestamp does not read")]
        Timestamp(#[source] timestamp::Unread),
        /// It has expired.
        #[error("the {what} expired at {expires}, and the reader's clock says {now}")]
        Expired {
            /// Which note.
            what: &'static str,
            /// When it expired.
            expires: u64,
            /// The reader's clock.
            now: u64,
        },
        /// Its version is below the highest the reader has seen.
        #[error("the {what}'s version {version} is below the {seen} the reader has seen")]
        Rollback {
            /// Which note.
            what: &'static str,
            /// Its version.
            version: u64,
            /// The highest seen.
            seen: u64,
        },
        /// The index is not the one the timestamp names.
        #[error(
            "the index is not the one the timestamp names: version {named}, {size} bytes and its \
             SHA-512"
        )]
        Unnamed {
            /// The version named.
            named: u64,
            /// The size named.
            size: u64,
        },
        /// A note is of another line than the one the reader follows.
        #[error("the {what} is of the line {found}, and the reader follows {line}")]
        Line {
            /// Which note.
            what: &'static str,
            /// Its line.
            found: String,
            /// The line followed.
            line: String,
        },
        /// The note is larger than its kind is.
        #[error("the {what} has {bytes} bytes, past the {largest} it may have")]
        Large {
            /// Which note.
            what: &'static str,
            /// Its size.
            bytes: usize,
            /// The bound.
            largest: usize,
        },
        /// The index is not the one pinned.
        #[error("the index is not the one pinned by its SHA-512")]
        Unpinned,
    }
}

/// The newest index of the line `line`, as of `now`: the index note
/// `index` taken through the timestamp note `timestamp`, each of the line
/// and signed by a key of `trusted`, neither expired nor below `seen`, the
/// highest versions the reader kept of the line. Returns it with the
/// highest versions seen now, for the reader to keep.
///
/// # Errors
///
/// [`Unverified`], naming the first check that does not hold.
pub fn newest(
    line: &Word,
    (timestamp, index): (&str, &str),
    trusted: &[Verifier],
    now: SystemTime,
    seen: Seen,
) -> Result<(Index, Seen), Unverified> {
    if timestamp.len() > TIMESTAMP_LARGEST {
        return Err(Unverified::Large {
            what: "timestamp",
            bytes: timestamp.len(),
            largest: TIMESTAMP_LARGEST,
        });
    }
    let stamp = self::timestamp(timestamp, trusted)?;
    if stamp.line != *line {
        return Err(Unverified::Line {
            what: "timestamp",
            found: stamp.line.to_string(),
            line: line.to_string(),
        });
    }
    expired("timestamp", stamp.expires, now)?;
    if stamp.version < seen.timestamp {
        return Err(Unverified::Rollback {
            what: "timestamp",
            version: stamp.version,
            seen: seen.timestamp,
        });
    }
    if !stamp.index.names(index) {
        return Err(Unverified::Unnamed {
            named: stamp.index.version,
            size: stamp.index.size,
        });
    }
    let read = unexpired(self::index(index, trusted)?, now)?;
    if read.version() != stamp.index.version {
        return Err(Unverified::Unnamed {
            named: stamp.index.version,
            size: stamp.index.size,
        });
    }
    if read.line() != line {
        return Err(Unverified::Line {
            what: "index",
            found: read.line().to_string(),
            line: line.to_string(),
        });
    }
    if read.version() < seen.index {
        return Err(Unverified::Rollback {
            what: "index",
            version: read.version(),
            seen: seen.index,
        });
    }
    let seen = Seen {
        timestamp: stamp.version,
        index: read.version(),
    };
    Ok((read, seen))
}

/// The index note `index` a build pinned by its note's SHA-512 `sha512`,
/// signed by a key of `trusted`, whatever its expiry.
///
/// # Errors
///
/// [`Unverified::Unpinned`] where its note is not the one pinned, and
/// [`index()`]'s errors.
pub fn pinned(index: &str, trusted: &[Verifier], sha512: &Pinned) -> Result<Index, Unverified> {
    if !sha512.pins(index.as_bytes()) {
        return Err(Unverified::Unpinned);
    }
    self::index(index, trusted)
}

/// The index the note `note` holds, signed under the index's namespace by a
/// key of `trusted`, whatever its expiry.
///
/// # Errors
///
/// [`Unverified::Note`], [`Unverified::Distrusted`] and
/// [`Unverified::Index`].
pub fn index(note: &str, trusted: &[Verifier]) -> Result<Index, Unverified> {
    let text = signed(note, "index", Namespace::ReleaseIndex, trusted)?;
    index::read(&text).map_err(Unverified::Index)
}

/// The timestamp the note `note` holds, signed under the timestamp's
/// namespace by a key of `trusted`, whatever its expiry.
///
/// # Errors
///
/// [`Unverified::Note`], [`Unverified::Distrusted`] and
/// [`Unverified::Timestamp`].
pub fn timestamp(note: &str, trusted: &[Verifier]) -> Result<Timestamp, Unverified> {
    let text = signed(note, "timestamp", Namespace::ReleaseTimestamp, trusted)?;
    timestamp::read(&text).map_err(Unverified::Timestamp)
}

/// `index`, where it has not expired at `now`.
///
/// # Errors
///
/// [`Unverified::Expired`] from its expiry on.
pub fn unexpired(index: Index, now: SystemTime) -> Result<Index, Unverified> {
    expired("index", index.expires(), now)?;
    Ok(index)
}

/// Whether a note `what` expiring at `expires` has expired at `now`: from
/// that second on.
fn expired(what: &'static str, expires: u64, now: SystemTime) -> Result<(), Unverified> {
    let now = seconds(now);
    if now >= expires {
        return Err(Unverified::Expired { what, expires, now });
    }
    Ok(())
}

/// The text of the note `note`, a `what`, trusted under `namespace`.
fn signed(
    note: &str,
    what: &'static str,
    namespace: Namespace,
    trusted: &[Verifier],
) -> Result<String, Unverified> {
    let note = note::read(note).map_err(|cause| Unverified::Note { what, cause })?;
    key::trusted(&note, namespace, trusted)
        .map_err(|cause| Unverified::Distrusted { what, cause })?;
    Ok(note.text)
}

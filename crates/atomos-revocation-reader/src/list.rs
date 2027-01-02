// SPDX-License-Identifier: Apache-2.0

//! The machine's revocation list: one file, `atomos-revocation-list`,
//! written by the fetcher once Mozilla's signature holds, read by every
//! program and asked where it lies.
//!
//! The file names its format in its first line and holds, every integer
//! little-endian:
//!
//! 1. `atomos-revocation-list` and a line feed;
//! 2. the CRLite filters' signed moment and OneCRL's, each a `u64` of
//!    milliseconds since the Unix epoch, as Remote Settings signs its
//!    collections' `last_modified`;
//! 3. OneCRL's entries by issuer and serial, a `u32` count and as many
//!    SHA-256 digests, each of the issuer's DER Name followed by the
//!    serial's octets, in increasing order, each once;
//! 4. OneCRL's entries by subject and key, the same, each digest of the
//!    subject's DER Name followed by the SHA-256 of the DER
//!    `SubjectPublicKeyInfo`;
//! 5. the CRLite filters, a `u32` count and each a `u64` length and the
//!    filter as Mozilla published it, in encoding 3 -- the full filter and
//!    the deltas after it.
//!
//! A list is read once, every bound held, a window of it at a time
//! ([`Place`]): what is kept is OneCRL's two tables, a few dozen
//! kilobytes, the issuers of every filter, each once, and where each
//! filter's parts lie -- its coverage, its blocks' places in the order of
//! those issuers, and its columns'. Then it answers from where it lies: the
//! leaf's issuer searched once, in memory; a filter asked only where it
//! covers one of the leaf's moments -- Mozilla's full filter and each delta
//! cover every log they read over the same span, so that in practice each
//! is asked -- and then its block's fields and one window of each column
//! the block is asked in copied out, a few bytes a read.
//! On the machine the place is the list's file, kept open and read by
//! position from the page cache every program shares, so that no program
//! holds a copy of the filters (decision 0415 item 5).

use std::io;

use atomos_clubcard::{Clubcard, Digest, Place, Status};
use atomos_cryptography::tls::revocation::{Certificate, Moment};

use crate::bytes::Cursor;
use crate::crlite::Layout;
use crate::{Leaf, Unread};

/// Where the machine keeps its revocation list: the directory whose
/// events tell a program of a new one, which the list's writer alone
/// writes (decision 0415 item 4, amended 2026-12-29). The register's table
/// of standing lies in a directory of its own, which its own writer alone
/// writes, so that neither writer can replace the other's file.
pub const DIRECTORY: &str = "/var/lib/atomos/revocation";

/// The machine's list, as the fetcher writes it: written, synced and
/// renamed into place.
pub const PATH: &str = "/var/lib/atomos/revocation/list";

/// The image's list, verified when the image was built: the floor a
/// machine starts from, read where it is newer than [`PATH`].
pub const FLOOR: &str = "/usr/share/atomos/revocation/list";

/// The format's name, its first line.
const NAME: &[u8] = b"atomos-revocation-list\n";

/// The longest list read: about ten times Mozilla's whole set at the end
/// of a 45-day cycle (22 MB, decision 0415).
pub const LONGEST: usize = 256 << 20;

/// The most filters a list holds: a full filter and a 45-day cycle's
/// deltas at two a day, ten times over.
pub(crate) const MOST_FILTERS: usize = 1_024;

/// The most a list may have its reader hold, one bound over the whole
/// list: its filters times the issuers of all of them -- each filter
/// holds a place for every issuer ([`Layout::indexed`]), four bytes
/// each -- and the exceptions of all its filters' blocks, each one a read
/// a question of its block may make. Mozilla's channel of 2026-12-30 held
/// 57 filters over about 1,000 issuers, some 57,000 places, and blocks of
/// at most 25 exceptions (revocationturned's measurement): the bound is
/// about eighteen times that, so that a list holds a program's memory to
/// 4 MiB of places and a handshake's reads of exceptions to a million at
/// the very most (review R2, 2026-12-30).
pub(crate) const MOST_HELD: u64 = 1 << 20;

/// How long after its signed moment a list is late: three of Mozilla's
/// publications missed (decision 0415 item 7).
pub const LATE: u64 = 36 * 60 * 60 * 1_000;

/// A list read, where it lies.
#[derive(Debug)]
pub struct List<P> {
    /// Where the list lies: its bytes, or its file.
    place: P,
    /// The CRLite filters' signed moment.
    crlite_moment: Moment,
    /// OneCRL's signed moment.
    onecrl_moment: Moment,
    /// OneCRL's entries by issuer and serial, in increasing order.
    issuer_serial: Vec<Digest>,
    /// OneCRL's entries by subject and key, in increasing order.
    subject_and_key: Vec<Digest>,
    /// The issuers of every filter, each once, in increasing order: what
    /// each filter's blocks are laid in the order of.
    issuers: Vec<Digest>,
    /// Where each filter begins, and where its parts lie within it.
    filters: Vec<(u64, Layout)>,
}

impl<P: Place> List<P> {
    /// Reads the list at `place`, every bound held, its filters each read
    /// -- a window at a time, nothing of the filters kept but where their
    /// parts lie.
    ///
    /// # Errors
    ///
    /// [`Unread`], naming the byte where the list, or a filter of it,
    /// departs from its form, or where a read of it failed.
    pub fn read(place: P) -> Result<Self, Unread> {
        let length = place.length().map_err(|error| Unread::Failed {
            at: 0,
            field: "the list's length",
            kind: error.kind(),
        })?;
        let length = usize::try_from(length).unwrap_or(usize::MAX);
        if length > LONGEST {
            return Err(Unread::Long {
                at: LONGEST,
                length,
                bound: LONGEST,
                format: "atomos-revocation-list",
            });
        }
        let mut cursor = Cursor::on(&place, 0, length);
        if cursor.take(NAME.len(), "the name").ok() != Some(NAME) {
            return Err(Unread::Name {
                format: "atomos-revocation-list",
            });
        }
        let crlite_moment = Moment(cursor.u64("the CRLite filters' moment")?);
        let onecrl_moment = Moment(cursor.u64("OneCRL's moment")?);
        let issuer_serial = digests(&mut cursor, "OneCRL's entries by issuer and serial")?;
        let subject_and_key = digests(&mut cursor, "OneCRL's entries by subject and key")?;
        let at = cursor.at();
        let count = cursor.count(Cursor::u32_wide, 8, "the filters")?;
        if count > MOST_FILTERS {
            return Err(Unread::Filters { at, count });
        }
        let mut filters = Vec::with_capacity(count);
        let mut owned = Vec::with_capacity(count);
        for index in 0..count {
            let length = cursor.count(Cursor::u64, 1, "a filter")?;
            let start = cursor.at();
            let base = u64::try_from(start).unwrap_or(u64::MAX);
            let (layout, own) =
                Layout::read(&place, base, length).map_err(|unread| Unread::Filter {
                    index,
                    at: start,
                    unread: Box::new(unread),
                })?;
            cursor.skip(length, "a filter")?;
            filters.push((base, layout));
            owned.push(own);
        }
        cursor.end()?;
        let mut issuers: Vec<Digest> = owned.iter().flatten().copied().collect();
        issuers.sort_unstable();
        issuers.dedup();
        let places = u64::try_from(filters.len().saturating_mul(issuers.len())).unwrap_or(u64::MAX);
        let held = filters
            .iter()
            .map(|(_, layout)| layout.excepted())
            .fold(places, u64::saturating_add);
        if held > MOST_HELD {
            return Err(Unread::Held { at, held });
        }
        for ((_, layout), own) in filters.iter_mut().zip(&owned) {
            layout.indexed(own, &issuers);
        }
        Ok(Self {
            place,
            crlite_moment,
            onecrl_moment,
            issuer_serial,
            subject_and_key,
            issuers,
            filters,
        })
    }

    /// Where the list lies.
    #[must_use]
    pub fn place(&self) -> &P {
        &self.place
    }

    /// The CRLite filters' signed moment.
    #[must_use]
    pub fn crlite_moment(&self) -> Moment {
        self.crlite_moment
    }

    /// OneCRL's signed moment.
    #[must_use]
    pub fn onecrl_moment(&self) -> Moment {
        self.onecrl_moment
    }

    /// Whether the list is late at `now`: its filters' signed moment more
    /// than [`LATE`] before it. Said by whoever keeps the list, never
    /// enforced: a late list is still right about what it lists.
    #[must_use]
    pub fn late(&self, now: Moment) -> bool {
        now.0.saturating_sub(self.crlite_moment.0) > LATE
    }

    /// Whether OneCRL lists `certificate`, by its issuer and serial or by
    /// its subject and key.
    #[must_use]
    pub fn onecrl(&self, certificate: &Certificate) -> bool {
        [
            (&self.issuer_serial, &certificate.issuer_serial),
            (&self.subject_and_key, &certificate.subject_and_key),
        ]
        .into_iter()
        .any(|(table, digest)| table.binary_search(digest).is_ok())
    }

    /// What the CRLite filters answer of `leaf`: revoked where any filter
    /// says so; else not revoked where any says so; else not enrolled where
    /// any covers the moment; else not covered -- the order of Firefox's
    /// certificate storage. None where the list holds no filter. A filter
    /// that covers none of the leaf's moments is answered from its
    /// coverage alone, nothing of it read. A filter that says revoked
    /// answers so whatever another's read answered: a failed read never
    /// hides a revocation.
    ///
    /// # Errors
    ///
    /// What the list's place answered, where a read of a filter failed and
    /// none said revoked.
    pub fn crlite(&self, leaf: &Leaf<'_>) -> Result<Option<Status>, io::Error> {
        let mut answer = None;
        let mut failed = None;
        for (base, layout) in &self.filters {
            let status = match layout
                .on(&self.place, *base, &self.issuers)
                .status(leaf.key(), leaf.timestamps())
            {
                Ok(Status::Revoked) => return Ok(Some(Status::Revoked)),
                Ok(status) => status,
                Err(error) => {
                    failed = Some(error);
                    continue;
                }
            };
            answer = Some(match answer {
                None => status,
                Some(first) => [Status::Revoked, Status::Good, Status::NotEnrolled]
                    .into_iter()
                    .find(|each| *each == first || *each == status)
                    .unwrap_or(Status::NotCovered),
            });
        }
        failed.map_or(Ok(answer), Err)
    }
}

/// A table of digests: a `u32` count and as many, in increasing order,
/// each once, kept.
fn digests(cursor: &mut Cursor<'_>, field: &'static str) -> Result<Vec<Digest>, Unread> {
    let count = cursor.count(Cursor::u32_wide, 32, field)?;
    let mut table: Vec<Digest> = Vec::with_capacity(count);
    for _ in 0..count {
        let at = cursor.at();
        let digest = cursor.array::<32>(field)?;
        if table.last().is_some_and(|last| *last >= digest) {
            return Err(Unread::Order { at, field });
        }
        table.push(digest);
    }
    Ok(table)
}

/// What a list holds, as the fetcher hands it over once Mozilla's
/// signature holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contents<'a> {
    /// The CRLite filters' signed moment.
    pub crlite_moment: Moment,
    /// OneCRL's signed moment.
    pub onecrl_moment: Moment,
    /// OneCRL's entries by issuer and serial, in any order.
    pub issuer_serial: Vec<Digest>,
    /// OneCRL's entries by subject and key, in any order.
    pub subject_and_key: Vec<Digest>,
    /// The filters as Mozilla published them, the full filter first.
    pub filters: Vec<&'a [u8]>,
}

/// The list of `contents`: its tables sorted, each entry once, and the
/// whole read back before it is handed over, so that a list written is a
/// list read.
///
/// # Errors
///
/// [`Unread`]: a filter that does not read, or a list past its bounds.
pub fn write(contents: &Contents<'_>) -> Result<Vec<u8>, Unread> {
    let bytes = laid(contents);
    List::read(bytes.as_slice())?;
    Ok(bytes)
}

/// `contents` laid out as a list, read by nothing: what [`write`] checks
/// by reading it, and what a test hands a reader to refuse.
pub(crate) fn laid(contents: &Contents<'_>) -> Vec<u8> {
    let mut bytes = NAME.to_vec();
    bytes.extend_from_slice(&contents.crlite_moment.0.to_le_bytes());
    bytes.extend_from_slice(&contents.onecrl_moment.0.to_le_bytes());
    for table in [&contents.issuer_serial, &contents.subject_and_key] {
        let mut table = table.clone();
        table.sort_unstable();
        table.dedup();
        bytes.extend_from_slice(&u32::try_from(table.len()).unwrap_or(u32::MAX).to_le_bytes());
        for digest in &table {
            bytes.extend_from_slice(digest);
        }
    }
    bytes.extend_from_slice(
        &u32::try_from(contents.filters.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    for filter in &contents.filters {
        bytes.extend_from_slice(
            &u64::try_from(filter.len())
                .unwrap_or(u64::MAX)
                .to_le_bytes(),
        );
        bytes.extend_from_slice(filter);
    }
    bytes
}

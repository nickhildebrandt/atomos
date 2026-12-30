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
//! Nothing but each filter's coverage -- its few dozen logs, copied and
//! sorted -- is copied out to be asked: a list is read once, which holds
//! every bound and keeps where each filter's parts lie, and then answers
//! from the bytes themselves, so that the bytes may be held once
//! for every program that reads them. OneCRL's tables are searched by
//! halves where they lie.

use std::ops::Range;

use atomos_clubcard::{Clubcard, Digest, Status};

use crate::bytes::Cursor;
use crate::crlite::Layout;
use crate::{Certificate, Leaf, Moment, Unread};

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
const MOST_FILTERS: usize = 1_024;

/// How long after its signed moment a list is late: three of Mozilla's
/// publications missed (decision 0415 item 7).
pub const LATE: u64 = 36 * 60 * 60 * 1_000;

/// A list read, on its bytes.
#[derive(Debug, Clone)]
pub struct List<B> {
    /// The file's bytes.
    bytes: B,
    /// The CRLite filters' signed moment.
    crlite_moment: Moment,
    /// OneCRL's signed moment.
    onecrl_moment: Moment,
    /// Where OneCRL's entries by issuer and serial lie.
    issuer_serial: Range<usize>,
    /// Where OneCRL's entries by subject and key lie.
    subject_and_key: Range<usize>,
    /// Where each filter lies, and where its parts lie within it.
    filters: Vec<(Range<usize>, Layout)>,
}

impl<B: AsRef<[u8]>> List<B> {
    /// Reads `bytes` as a list, every bound held, its filters each read.
    ///
    /// # Errors
    ///
    /// [`Unread`], naming the byte where the list, or a filter of it,
    /// departs from its form.
    pub fn read(bytes: B) -> Result<Self, Unread> {
        let all = bytes.as_ref();
        if all.len() > LONGEST {
            return Err(Unread::Long {
                at: LONGEST,
                length: all.len(),
                bound: LONGEST,
                format: "atomos-revocation-list",
            });
        }
        let mut cursor = Cursor::new(all);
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
        for index in 0..count {
            let length = cursor.count(Cursor::u64, 1, "a filter")?;
            let start = cursor.at();
            let filter = cursor.take(length, "a filter")?;
            let layout = Layout::read(filter).map_err(|unread| Unread::Filter {
                index,
                at: start,
                unread: Box::new(unread),
            })?;
            filters.push((start..cursor.at(), layout));
        }
        cursor.end()?;
        Ok(Self {
            bytes,
            crlite_moment,
            onecrl_moment,
            issuer_serial,
            subject_and_key,
            filters,
        })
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
        let bytes = self.bytes.as_ref();
        [
            (&self.issuer_serial, &certificate.issuer_serial),
            (&self.subject_and_key, &certificate.subject_and_key),
        ]
        .into_iter()
        .any(|(table, digest)| {
            let (entries, _) = bytes
                .get(table.clone())
                .unwrap_or_default()
                .as_chunks::<32>();
            entries.binary_search(digest).is_ok()
        })
    }

    /// What the CRLite filters answer of `leaf`: revoked where any filter says so; else not revoked
    /// where any says so; else not enrolled where any covers the moment;
    /// else not covered -- the order of Firefox's certificate storage. None
    /// where the list holds no filter.
    #[must_use]
    pub fn crlite(&self, leaf: &Leaf<'_>) -> Option<Status> {
        let bytes = self.bytes.as_ref();
        let answers = self.filters.iter().map(|(place, layout)| {
            layout
                .on(bytes.get(place.clone()).unwrap_or_default())
                .status(leaf.key(), leaf.timestamps())
        });
        answers.reduce(|first, second| {
            [Status::Revoked, Status::Good, Status::NotEnrolled]
                .into_iter()
                .find(|status| [first, second].contains(status))
                .unwrap_or(Status::NotCovered)
        })
    }
}

/// A table of digests: a `u32` count and as many, in increasing order,
/// each once.
fn digests(cursor: &mut Cursor<'_>, field: &'static str) -> Result<Range<usize>, Unread> {
    let count = cursor.count(Cursor::u32_wide, 32, field)?;
    let start = cursor.at();
    let table = cursor.take(count * 32, field)?;
    let (entries, _) = table.as_chunks::<32>();
    if let Some(place) = entries.windows(2).position(|pair| pair[0] >= pair[1]) {
        return Err(Unread::Order {
            at: start + (place + 1) * 32,
            field,
        });
    }
    Ok(start..cursor.at())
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
    List::read(bytes.as_slice())?;
    Ok(bytes)
}

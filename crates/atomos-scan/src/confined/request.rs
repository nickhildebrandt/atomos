// SPDX-License-Identifier: Apache-2.0

//! What the scan asks of the feeds' reader: where in the file it was
//! handed the document lies, and what to read of it -- written by the
//! scan into the sealed memory file the reader is handed beside the
//! document, and read by the reader after it confined itself.
//!
//! A request is one CBOR item in the deterministic form (`atomos-cbor`,
//! decision 0322): `[at, length, work, ...]`, the work's number and its
//! fields after it, as [`Work`] lists them; a set of names is an array of
//! texts in their order, a moment `[seconds, nanoseconds]` as an answer
//! writes one ([`super::answer`]). Its reader is total: bytes that are no
//! request of this form are refused, and the reader's work ends
//! unanswered, as a request its parent never sends.

use std::collections::BTreeSet;
use std::time::SystemTime;

use atomos_cbor::{Admission, Form, Value};

use super::answer::{moment, moment_value, text, texts, unsigned};

/// The most bytes a request may take: the names of the packages of the
/// largest image, some thousands of a few tens of bytes, with room.
pub const MOST: usize = 16 << 20;

/// What a request is read within: no more than [`MOST`] bytes, nested two
/// deep -- the request and a set of names or a moment --, no tag, no float,
/// in the deterministic form.
const ADMITTED: Admission<'static> = Admission {
    depth: 2,
    length: MOST,
    tags: &[],
    floats: false,
    form: Some(Form::Deterministic),
};

/// A request: where the document lies in the file handed beside it, and
/// what to read of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// Where the document begins in the file.
    pub at: u64,
    /// How long it is.
    pub length: u64,
    /// What to read of it.
    pub work: Work,
}

/// What the reader reads of a document, each held to a digest the scan
/// took of it -- or, of what a gzip file its publisher sent unpacks to, to
/// a reader's word kept beside it -- and each by the feed's one reader
/// (`crate::feeds`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Work {
    /// 0: a gzip file, unpacked: the digest and size of what it unpacks to,
    /// within the bound of a feed's document -- a JSON feed its publisher
    /// sent packed, and NVD's feed, held to its `.meta` --: the reader's
    /// word, kept beside the document, never its name in the store.
    Unpacked,
    /// 1: NVD's `.meta`, as it came.
    Meta,
    /// 2: Debian's tracker, kept gzip-packed, of the source packages
    /// `wanted`.
    Tracker {
        /// The source packages wanted.
        wanted: BTreeSet<String>,
    },
    /// 3: CISA's catalogue, kept gzip-packed.
    Kev,
    /// 4: FIRST's scores, a gzip file as it came.
    Epss,
    /// 5: NVD's feed of a year, a gzip file as it came.
    Nvd,
    /// 6: OSV's archive of an ecosystem, as it came, for `ecosystem`'s
    /// records of the packages `wanted`, a record's moment credible by the
    /// scan's clock at `now`.
    Osv {
        /// The ecosystem, as a record names it: `Debian:13`, `crates.io`,
        /// `Go`.
        ecosystem: String,
        /// The packages wanted.
        wanted: BTreeSet<String>,
        /// The scan's clock, when it asked.
        now: SystemTime,
    },
    /// 7: Google's releases of Chromium's Stable channel for Linux, kept
    /// gzip-packed.
    Chromium,
}

impl Work {
    /// Whether the document this work reads is held to the digest of its
    /// bytes as they came -- a compressed file kept as it came, which the
    /// scan can hash itself without reading a byte of it for meaning --
    /// rather than to what it unpacks to, which only the reader takes.
    #[must_use]
    pub const fn as_it_came(&self) -> bool {
        matches!(self, Self::Epss | Self::Nvd | Self::Osv { .. })
    }
}

/// Why a request does not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unread {
    /// No CBOR the request admits.
    #[error("the request is no CBOR it admits")]
    Cbor(#[source] atomos_cbor::Error),
    /// Not of a request's shape.
    #[error("the request is no [at, length, work, ...] of a work the reader does")]
    Shape,
}

/// `names` as an array of texts, in their order.
fn names_value(names: &BTreeSet<String>) -> Value {
    Value::from(
        names
            .iter()
            .map(|name| Value::from(name.as_str()))
            .collect::<Vec<_>>(),
    )
}

/// `request`, written as the scan hands it to the reader.
#[must_use]
pub fn written(request: &Request) -> Vec<u8> {
    let mut fields = vec![Value::from(request.at), Value::from(request.length)];
    let (number, rest): (u64, Vec<Value>) = match &request.work {
        Work::Unpacked => (0, Vec::new()),
        Work::Meta => (1, Vec::new()),
        Work::Tracker { wanted } => (2, vec![names_value(wanted)]),
        Work::Kev => (3, Vec::new()),
        Work::Epss => (4, Vec::new()),
        Work::Nvd => (5, Vec::new()),
        Work::Osv {
            ecosystem,
            wanted,
            now,
        } => (
            6,
            vec![
                Value::from(ecosystem.as_str()),
                names_value(wanted),
                moment_value(*now),
            ],
        ),
        Work::Chromium => (7, Vec::new()),
    };
    fields.push(Value::from(number));
    fields.extend(rest);
    // Every value has a writing in the deterministic form.
    atomos_cbor::write(&Value::from(fields), Form::Deterministic).unwrap_or_default()
}

/// The request `bytes` hold.
///
/// # Errors
///
/// [`Unread`]: no CBOR a request admits, or not of a request's shape.
pub fn read(bytes: &[u8]) -> Result<Request, Unread> {
    let value = atomos_cbor::read(bytes, &ADMITTED)
        .map_err(Unread::Cbor)?
        .value;
    let names = |value: &Value| texts(value).map(BTreeSet::from_iter);
    let shaped = || {
        let ([at, length, number], rest) = value.as_array()?.split_first_chunk::<3>()?;
        let work = match (unsigned(number)?, rest) {
            (0, []) => Work::Unpacked,
            (1, []) => Work::Meta,
            (2, [wanted]) => Work::Tracker {
                wanted: names(wanted)?,
            },
            (3, []) => Work::Kev,
            (4, []) => Work::Epss,
            (5, []) => Work::Nvd,
            (6, [ecosystem, wanted, now]) => Work::Osv {
                ecosystem: text(ecosystem)?,
                wanted: names(wanted)?,
                now: moment(now)?,
            },
            (7, []) => Work::Chromium,
            _ => return None,
        };
        Some(Request {
            at: unsigned(at)?,
            length: unsigned(length)?,
            work,
        })
    };
    shaped().ok_or(Unread::Shape)
}

#[cfg(test)]
mod tests {
    //! A request written by the scan and read by the reader. Technique:
    //! round trip of every work, and a partition of what is no request.
    //! Oracle: the request written; the reader's refusal.

    use std::collections::BTreeSet;
    use std::time::{Duration, SystemTime};

    use proptest::prelude::{any, proptest};

    use super::{Request, Unread, Work, read, written};

    fn names(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    #[test]
    fn every_work_is_read_back_as_it_was_written() {
        let now = SystemTime::UNIX_EPOCH + Duration::new(1_797_791_407, 62_642_614);
        for work in [
            Work::Unpacked,
            Work::Meta,
            Work::Tracker {
                wanted: names(&["openssh", "zlib"]),
            },
            Work::Kev,
            Work::Epss,
            Work::Nvd,
            Work::Osv {
                ecosystem: "Debian:13".to_owned(),
                wanted: names(&[]),
                now,
            },
            Work::Chromium,
        ] {
            let request = Request {
                at: 21,
                length: u64::MAX,
                work,
            };
            assert_eq!(read(&written(&request)), Ok(request));
        }
    }

    #[test]
    fn what_is_no_request_is_refused() {
        // No CBOR, CBOR too deep, and CBOR not of a request's shape.
        assert!(matches!(read(b"\xff"), Err(Unread::Cbor(_))));
        assert!(matches!(read(b"\x81\x81\x81\x00"), Err(Unread::Cbor(_))));
        for shape in [
            // [] -- no head.
            &b"\x80"[..],
            // [0, 0, 8] -- no work of that number.
            b"\x83\x00\x00\x08",
            // [0, 0, 0, 0] -- a work of no fields, given one.
            b"\x84\x00\x00\x00\x00",
            // [0, 0, 2, [1]] -- names that are no texts.
            b"\x84\x00\x00\x02\x81\x01",
            // [-1, 0, 0] -- a place before the file's start.
            b"\x83\x20\x00\x00",
            // "text" -- no array.
            b"\x64text",
        ] {
            assert_eq!(read(shape), Err(Unread::Shape), "{shape:02x?}");
        }
        assert_eq!(
            Unread::Shape.to_string(),
            "the request is no [at, length, work, ...] of a work the reader does"
        );
        assert!(
            read(b"\xff")
                .map_err(|unread| atomos_error::said(&unread))
                .is_err_and(|said| said.starts_with("the request is no CBOR it admits: "))
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_bytes_end_in_a_request_or_its_refusal(bytes in any::<Vec<u8>>()) {
            let _ = read(&bytes);
        }
    }
}

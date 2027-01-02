// SPDX-License-Identifier: Apache-2.0

//! What the feeds' reader answers: a typed value of the feed it read, or
//! why its reader refused the feed -- written by the reader, read by the
//! scan, which believes nothing of it but what this reader admits.
//!
//! An answer is a CBOR sequence (RFC 8742) in the deterministic form
//! (`atomos-cbor`, decision 0322), each item read on its own and bounded
//! ([`ITEM`]), so that a record is turned into its type as it is read and
//! no answer is held as a tree of values: its first item says how it came
//! out --
//!
//! - `[0, [sha256, size], records]`: read; `sha256` (32 bytes) and `size`
//!   are what the reader held the document to -- what its name in the
//!   store is the digest of ([`Held`]) --, and the kind's head and its
//!   `records` follow, each an item;
//! - `[1, [sha256, size] / null, why]`: refused, `why` the reader's
//!   refusal as it said it, beside what it held the document to where it
//!   could read it to its end
//!
//! -- and nothing follows the last. A record is an array of its fields in
//! their order; an absent text is `null`; a moment is `[seconds,
//! nanoseconds]` from the Unix epoch, the seconds signed and the
//! nanoseconds below a second; a kind of the feed's is a small integer.
//!
//! Every reader here is total: an answer that is no CBOR the reader
//! admits, or whose items are not of their kind's shape, or that holds
//! more than [`RECORDS`] records or bytes past its last is refused
//! ([`Malformed`]), and the scan takes nothing of it -- it ends the reader
//! as one that broke its protocol. The fuzz target `read_feed_reader_answer`
//! reads any bytes as every kind of answer.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};

use atomos_cbor::{Admission, Form, Value};
use atomos_intake::chromiumdash::Published;
use atomos_security_documents::osv;

use crate::feeds::nvd::{Assessment, Scored, meta::Meta};
use crate::feeds::osv::archive::Ecosystem;
use crate::feeds::{epss, kev, tracker};

/// The most bytes an answer may take, every piece of it together: NVD's
/// largest year reduced, FIRST's every score and OSV's records of the
/// packages of the largest image take a few tens of megabytes; a quarter
/// of a gibibyte, with room.
pub const MOST: usize = 256 << 20;

/// The most records an answer holds: FIRST scores some three hundred
/// thousand CVEs, NVD's largest year some forty thousand; two mebi-records,
/// with room, so that a reader taken over cannot make the scan hold more.
pub const RECORDS: u64 = 1 << 21;

/// The most bytes one item of an answer may take: a record of OSV's, as
/// large as its reader reads one ([`osv::BYTES`]), and its fields' heads.
pub const ITEM: usize = (64 << 20) + (1 << 20);

/// The most values an answer holds, every array, text and number of every
/// item counted: what bounds what the scan builds of an answer -- each item
/// decoded whole before it is read as its kind, and each value a few dozen
/// bytes however few bytes it took -- to a quarter of a gibibyte of values
/// at once, where an answer of nothing but nulls would build gibibytes.
/// FIRST's scores, the most values of any feed, are some one and a half
/// million; eight mebi-values, with room.
pub const VALUES: u64 = 1 << 23;

/// What an item of an answer is read within: no more than [`ITEM`] bytes,
/// nested no deeper than a record of OSV's -- its packages' ranges'
/// events' fields --, no tag, no float, and the deterministic form it is
/// written in.
const ADMITTED: Admission<'static> = Admission {
    depth: 8,
    length: ITEM,
    tags: &[],
    floats: false,
    form: Some(Form::Deterministic),
};

/// What the reader held a document to: the SHA-256 of what its name in
/// the store is the digest of -- a JSON feed's text as it unpacks, any
/// other's bytes as they came -- in lowercase hexadecimal, and how many
/// bytes that was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// The digest, in lowercase hexadecimal.
    pub sha256: String,
    /// The bytes it is of.
    pub size: u64,
}

/// How a read came out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer<T> {
    /// Read: what the document was held to, and what it holds.
    Read {
        /// What the document was held to.
        held: Held,
        /// What it holds.
        value: T,
    },
    /// Refused by the feed's reader: why, as it said it.
    Refused {
        /// What the document was held to, where it could be read to its
        /// end: none for a gzip file that does not unpack, or a document
        /// past its bound.
        held: Option<Held>,
        /// Why.
        why: String,
    },
}

atomos_error::error! {
    /// Why an answer is none.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// An item that is no CBOR the answer admits.
        #[error("item {item} of the answer is no CBOR it admits")]
        Cbor {
            /// The item, counted from nought.
            item: u64,
            /// What the reader of CBOR said.
            #[source]
            error: atomos_cbor::Error,
        },
        /// An item not of its place's shape.
        #[error("item {item} of the answer is no {expected}")]
        Shape {
            /// The item, counted from nought.
            item: u64,
            /// What it should have been.
            expected: &'static str,
        },
        /// More records than an answer may hold.
        #[error("the answer says it holds {count} records, more than the {RECORDS} one may")]
        Records {
            /// How many it says.
            count: u64,
        },
        /// Longer than an answer may be.
        #[error("the answer is {length} bytes, more than the {MOST} one may be")]
        Long {
            /// How long it is.
            length: usize,
        },
        /// Bytes after its last item.
        #[error("the answer holds bytes after its last item, at byte {at}")]
        Trailing {
            /// Where they begin.
            at: usize,
        },
        /// More values than an answer may hold, in its items so far.
        #[error("item {item} of the answer holds more values than the {VALUES} an answer may")]
        Values {
            /// The item, counted from nought.
            item: u64,
        },
    }
}

/// A kind of value an answer carries: how the reader writes it, as a head
/// and its records, and how the scan reads it back.
pub trait Answered: Sized {
    /// What its head is, as [`Malformed::Shape`] names it.
    const HEAD: &'static str;
    /// What one of its records is, as [`Malformed::Shape`] names it.
    const RECORD: &'static str;

    /// Its head: what it says beside its records.
    fn head(&self) -> Value;

    /// Its records, each handed to `record` in its order.
    fn records(&self, record: &mut dyn FnMut(Value));

    /// How many records it has.
    fn count(&self) -> u64;

    /// The value `head` and `records` hold, the records read one by one.
    ///
    /// # Errors
    ///
    /// [`Malformed`], for a head or a record not of its shape.
    fn read(head: &Value, records: &mut Records<'_, '_>) -> Result<Self, Malformed>;
}

/// The records of an answer, read one item at a time.
#[derive(Debug)]
pub struct Records<'a, 'b> {
    /// The items.
    items: &'b mut Items<'a>,
    /// The number of the head's item.
    head: u64,
    /// How many are left.
    left: u64,
}

impl Records<'_, '_> {
    /// The head, not of its kind's shape, `expected`.
    #[must_use]
    pub fn no_head(&self, expected: &'static str) -> Malformed {
        Malformed::Shape {
            item: self.head,
            expected,
        }
    }

    /// The next record, or none after the last; `expected` names its shape
    /// as the failure says it where `read` refuses it.
    ///
    /// # Errors
    ///
    /// [`Malformed`], for a record that is no CBOR or not of its shape.
    pub fn next<T>(
        &mut self,
        expected: &'static str,
        read: impl FnOnce(&Value) -> Option<T>,
    ) -> Result<Option<T>, Malformed> {
        if self.left == 0 {
            return Ok(None);
        }
        self.left -= 1;
        let (item, value) = self.items.next()?;
        read(&value)
            .map(Some)
            .ok_or(Malformed::Shape { item, expected })
    }
}

/// The items of an answer, read in their order.
#[derive(Debug)]
struct Items<'a> {
    /// The answer.
    bytes: &'a [u8],
    /// Where the next item begins.
    at: usize,
    /// How many were read.
    read: u64,
    /// How many values the items left may hold ([`VALUES`]).
    values: u64,
}

impl Items<'_> {
    /// The next item, and its number: its values counted before it is
    /// decoded.
    fn next(&mut self) -> Result<(u64, Value), Malformed> {
        let item = self.read;
        let rest = self.bytes.get(self.at..).unwrap_or_default();
        let counted = values_in(rest, self.values).ok_or(Malformed::Values { item })?;
        let (decoded, length) = atomos_cbor::read_first(rest, &ADMITTED)
            .map_err(|error| Malformed::Cbor { item, error })?;
        self.values -= counted;
        self.at += length;
        self.read += 1;
        Ok((item, decoded.value))
    }
}

/// How many values the item `bytes` begin with holds, itself among them --
/// read from the heads of its values alone, nothing decoded --, where that
/// is at most `most`; none where it holds more. Where its heads end or do
/// not read, the values read so far: the reader of CBOR then says what is
/// wrong with it.
fn values_in(bytes: &[u8], most: u64) -> Option<u64> {
    let mut at = 0_usize;
    let mut pending = 1_u64;
    let mut counted = 0_u64;
    while pending > 0 {
        pending -= 1;
        counted += 1;
        if counted > most {
            return None;
        }
        let Some((major, argument, after)) = head(bytes, at) else {
            break;
        };
        at = after;
        match major {
            // A byte string's or a text's bytes.
            2 | 3 => {
                let Some(end) = usize::try_from(argument)
                    .ok()
                    .and_then(|length| at.checked_add(length))
                    .filter(|end| *end <= bytes.len())
                else {
                    break;
                };
                at = end;
            }
            4 => pending = pending.saturating_add(argument),
            5 => pending = pending.saturating_add(argument.saturating_mul(2)),
            6 => pending = pending.saturating_add(1),
            _ => {}
        }
    }
    Some(counted)
}

/// The head of the value at `at` of `bytes`: its major type, its argument
/// and where what follows the head begins; none where it does not read, or
/// says an indefinite length, which no answer holds.
fn head(bytes: &[u8], at: usize) -> Option<(u8, u64, usize)> {
    let initial = *bytes.get(at)?;
    let (major, additional) = (initial >> 5, initial & 0x1f);
    let wide = |width: usize| {
        let end = at.checked_add(1)?.checked_add(width)?;
        let argument = bytes
            .get(at + 1..end)?
            .iter()
            .fold(0_u64, |value, byte| (value << 8) | u64::from(*byte));
        Some((argument, end))
    };
    let (argument, after) = match additional {
        0..=23 => (u64::from(additional), at.checked_add(1)?),
        24 => wide(1)?,
        25 => wide(2)?,
        26 => wide(4)?,
        27 => wide(8)?,
        _ => return None,
    };
    Some((major, argument, after))
}

/// `answer`, written as the reader hands it over.
#[must_use]
pub fn written<T: Answered>(answer: &Answer<T>) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut item = |value: &Value| {
        // Every value has a writing in the deterministic form.
        bytes.extend(atomos_cbor::write(value, Form::Deterministic).unwrap_or_default());
    };
    match answer {
        Answer::Refused { held, why } => item(&array([
            1_u64.into(),
            held.as_ref().map_or(Value::Null, held_value),
            why.as_str().into(),
        ])),
        Answer::Read { held, value } => {
            item(&array([
                0_u64.into(),
                held_value(held),
                value.count().into(),
            ]));
            item(&value.head());
            value.records(&mut |record| item(&record));
        }
    }
    bytes
}

/// `held`, as `[sha256, size]`.
fn held_value(held: &Held) -> Value {
    let digest: Vec<u8> = atomos_hexadecimal::decode(&held.sha256).unwrap_or_default();
    array([digest.into(), held.size.into()])
}

/// What a document was held to, if `value` is `[sha256, size]`.
fn held(value: &Value) -> Option<Held> {
    let [digest, size] = value.as_array()? else {
        return None;
    };
    let digest = digest.as_bytes().filter(|digest| digest.len() == 32)?;
    Some(Held {
        sha256: atomos_hexadecimal::encode(digest),
        size: unsigned(size)?,
    })
}

/// The answer `bytes` hold, of a value of `T`.
///
/// # Errors
///
/// [`Malformed`]: longer than an answer may be, an item that is no CBOR
/// the answer admits or not of its shape, more records than it may hold,
/// or bytes after its last item.
pub fn read<T: Answered>(bytes: &[u8]) -> Result<Answer<T>, Malformed> {
    if bytes.len() > MOST {
        return Err(Malformed::Long {
            length: bytes.len(),
        });
    }
    let mut items = Items {
        bytes,
        at: 0,
        read: 0,
        values: VALUES,
    };
    let (item, first) = items.next()?;
    let shape = |expected| Malformed::Shape { item, expected };
    let (outcome, said, rest) = match first.as_array() {
        Some([outcome, said, rest]) => (unsigned(outcome), said, rest),
        _ => return Err(shape(ANSWER)),
    };
    let answer = match outcome {
        Some(1) => {
            let held = match said {
                Value::Null => None,
                other => Some(held(other).ok_or(shape(REFUSAL))?),
            };
            Answer::Refused {
                held,
                why: text(rest).ok_or(shape(REFUSAL))?,
            }
        }
        Some(0) => {
            let held = held(said).ok_or(shape(READING))?;
            let count = unsigned(rest).ok_or(shape(READING))?;
            if count > RECORDS {
                return Err(Malformed::Records { count });
            }
            let (at, heading) = items.next()?;
            let mut records = Records {
                items: &mut items,
                head: at,
                left: count,
            };
            let value = T::read(&heading, &mut records)?;
            if records.left > 0 {
                let item = records.items.read;
                return Err(Malformed::Shape {
                    item,
                    expected: T::RECORD,
                });
            }
            Answer::Read { held, value }
        }
        _ => return Err(shape(ANSWER)),
    };
    if items.at < bytes.len() {
        return Err(Malformed::Trailing { at: items.at });
    }
    Ok(answer)
}

/// What an answer's first item is.
const ANSWER: &str = "answer: [0, [sha256, size], records] or [1, [sha256, size] / null, why]";

/// What a read's first item is.
const READING: &str = "reading: [0, [sha256, size], records]";

/// What a refusal's first item is.
const REFUSAL: &str = "refusal: [1, [sha256, size] / null, why]";

/// The head of a kind that says nothing beside its records.
fn nothing() -> Value {
    Value::Null
}

/// `head` where it is [`nothing`].
fn is_nothing(head: &Value) -> bool {
    *head == Value::Null
}

/// `values` as an array.
fn array<const N: usize>(values: [Value; N]) -> Value {
    Value::from(Vec::from(values))
}

/// `texts` as an array of texts.
fn texts_value(texts: &[String]) -> Value {
    Value::from(
        texts
            .iter()
            .map(|text| Value::from(text.as_str()))
            .collect::<Vec<_>>(),
    )
}

/// `text`, or `null` where there is none.
fn optional_value(text: Option<&str>) -> Value {
    text.map_or(Value::Null, Value::from)
}

/// `moment`, as `[seconds, nanoseconds]` from the Unix epoch, the
/// nanoseconds below a second and the seconds counted down to the second
/// at or before the moment.
pub(super) fn moment_value(moment: SystemTime) -> Value {
    let (seconds, nanoseconds) = match moment.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(after) => (
            i64::try_from(after.as_secs()).unwrap_or(i64::MAX),
            after.subsec_nanos(),
        ),
        Err(before) => {
            let before = before.duration();
            let seconds = i64::try_from(before.as_secs()).unwrap_or(i64::MAX);
            match before.subsec_nanos() {
                0 => (-seconds, 0),
                nanoseconds => (-seconds - 1, 1_000_000_000 - nanoseconds),
            }
        }
    };
    array([seconds.into(), u64::from(nanoseconds).into()])
}

/// A whole number from nought, if `value` is one.
pub(super) fn unsigned(value: &Value) -> Option<u64> {
    value
        .as_integer()
        .and_then(|integer| u64::try_from(integer).ok())
}

/// A text, if `value` is one.
pub(super) fn text(value: &Value) -> Option<String> {
    value.as_text().map(str::to_owned)
}

/// A text or none, if `value` is one or `null`.
#[expect(
    clippy::option_option,
    reason = "a field a record may leave out, read where the record may not read: no answer where it is neither a text nor null, and none of a text where it is null"
)]
fn optional(value: &Value) -> Option<Option<String>> {
    match value {
        Value::Null => Some(None),
        other => text(other).map(Some),
    }
}

/// Texts, if `value` is an array of them.
pub(super) fn texts(value: &Value) -> Option<Vec<String>> {
    value.as_array()?.iter().map(text).collect()
}

/// `true` or `false`, if `value` is one.
fn boolean(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(boolean) => Some(*boolean),
        _ => None,
    }
}

/// A moment, if `value` is `[seconds, nanoseconds]` of one.
pub(super) fn moment(value: &Value) -> Option<SystemTime> {
    let [seconds, nanoseconds] = value.as_array()? else {
        return None;
    };
    // The first second of the signed range is none: a moment is written
    // back from its distance to the epoch, which the range holds only to
    // the second after it.
    let seconds = i64::try_from(seconds.as_integer()?)
        .ok()
        .filter(|seconds| *seconds > i64::MIN)?;
    let nanoseconds = u32::try_from(unsigned(nanoseconds)?)
        .ok()
        .filter(|nanoseconds| *nanoseconds < 1_000_000_000)?;
    let epoch = SystemTime::UNIX_EPOCH;
    let whole = Duration::from_secs(seconds.unsigned_abs());
    let second = if seconds < 0 {
        epoch.checked_sub(whole)?
    } else {
        epoch.checked_add(whole)?
    };
    second.checked_add(Duration::from_nanos(u64::from(nanoseconds)))
}

/// The digest and size of a document alone: what the reader answers of a
/// gzip file it was asked to unpack, held to nothing more.
impl Answered for () {
    const HEAD: &'static str = "head: null";
    const RECORD: &'static str = "record: none";

    fn head(&self) -> Value {
        nothing()
    }

    fn records(&self, _: &mut dyn FnMut(Value)) {}

    fn count(&self) -> u64 {
        0
    }

    fn read(head: &Value, records: &mut Records<'_, '_>) -> Result<Self, Malformed> {
        is_nothing(head)
            .then_some(())
            .ok_or_else(|| records.no_head(Self::HEAD))
    }
}

/// What NVD's `.meta` says: its head `[modified, size, sha256]`.
impl Answered for Meta {
    const HEAD: &'static str = "head of NVD's .meta: [modified, size, sha256]";
    const RECORD: &'static str = "record: none";

    fn head(&self) -> Value {
        array([
            moment_value(self.modified),
            self.size.into(),
            self.sha256.as_str().into(),
        ])
    }

    fn records(&self, _: &mut dyn FnMut(Value)) {}

    fn count(&self) -> u64 {
        0
    }

    fn read(head: &Value, records: &mut Records<'_, '_>) -> Result<Self, Malformed> {
        let read = || {
            let [modified, size, sha256] = head.as_array()? else {
                return None;
            };
            let sha256 = text(sha256).filter(|sha256| {
                sha256.len() == 64
                    && sha256
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })?;
            Some(Self {
                modified: moment(modified)?,
                size: unsigned(size)?,
                sha256,
            })
        };
        read().ok_or_else(|| records.no_head(Self::HEAD))
    }
}

/// Debian's tracker of the packages asked for: a record
/// `[package, [issue...]]` a package, an issue `[name, description, scope,
/// [[release, status, fixed, urgency, no advisory]...]]`.
impl Answered for tracker::Tracker {
    const HEAD: &'static str = "head: null";
    const RECORD: &'static str = "record of the tracker: [package, [issue...]]";

    fn head(&self) -> Value {
        nothing()
    }

    fn records(&self, record: &mut dyn FnMut(Value)) {
        for (package, issues) in &self.packages {
            let issues = issues.iter().map(issue_value).collect::<Vec<_>>();
            record(array([package.as_str().into(), Value::from(issues)]));
        }
    }

    fn count(&self) -> u64 {
        self.packages.len() as u64
    }

    fn read(head: &Value, records: &mut Records<'_, '_>) -> Result<Self, Malformed> {
        if !is_nothing(head) {
            return Err(records.no_head(Self::HEAD));
        }
        let mut packages = BTreeMap::new();
        while let Some((package, issues)) = records.next(Self::RECORD, |record| {
            let [package, issues] = record.as_array()? else {
                return None;
            };
            let issues = issues
                .as_array()?
                .iter()
                .map(issue)
                .collect::<Option<Vec<_>>>()?;
            Some((text(package)?, issues))
        })? {
            packages.insert(package, issues);
        }
        Ok(Self { packages })
    }
}

/// An issue of the tracker's, as a record holds it.
fn issue_value(issue: &tracker::Issue) -> Value {
    let scope = match issue.scope {
        None => Value::Null,
        Some(tracker::Scope::Local) => 0_u64.into(),
        Some(tracker::Scope::Remote) => 1_u64.into(),
    };
    let releases = issue
        .releases
        .iter()
        .map(|(release, assessment)| {
            let status: u64 = match assessment.status {
                tracker::Status::Resolved => 0,
                tracker::Status::Open => 1,
                tracker::Status::Undetermined => 2,
            };
            let urgency: u64 = match assessment.urgency {
                tracker::Urgency::Unimportant => 0,
                tracker::Urgency::Low => 1,
                tracker::Urgency::Medium => 2,
                tracker::Urgency::High => 3,
                tracker::Urgency::EndOfLife => 4,
                tracker::Urgency::Unassigned => 5,
            };
            array([
                release.as_str().into(),
                status.into(),
                optional_value(assessment.fixed.as_deref()),
                urgency.into(),
                optional_value(assessment.no_advisory.as_deref()),
            ])
        })
        .collect::<Vec<_>>();
    array([
        issue.name.as_str().into(),
        issue.description.as_str().into(),
        scope,
        Value::from(releases),
    ])
}

/// The issue `value` holds, if it holds one.
fn issue(value: &Value) -> Option<tracker::Issue> {
    let [name, description, scope, releases] = value.as_array()? else {
        return None;
    };
    let scope = match scope {
        Value::Null => None,
        other => Some(match unsigned(other)? {
            0 => tracker::Scope::Local,
            1 => tracker::Scope::Remote,
            _ => return None,
        }),
    };
    let releases = releases
        .as_array()?
        .iter()
        .map(|release| {
            let [release, status, fixed, urgency, no_advisory] = release.as_array()? else {
                return None;
            };
            let status = match unsigned(status)? {
                0 => tracker::Status::Resolved,
                1 => tracker::Status::Open,
                2 => tracker::Status::Undetermined,
                _ => return None,
            };
            let urgency = match unsigned(urgency)? {
                0 => tracker::Urgency::Unimportant,
                1 => tracker::Urgency::Low,
                2 => tracker::Urgency::Medium,
                3 => tracker::Urgency::High,
                4 => tracker::Urgency::EndOfLife,
                5 => tracker::Urgency::Unassigned,
                _ => return None,
            };
            Some((
                text(release)?,
                tracker::Assessment {
                    status,
                    fixed: optional(fixed)?,
                    urgency,
                    no_advisory: optional(no_advisory)?,
                },
            ))
        })
        .collect::<Option<BTreeMap<_, _>>>()?;
    Some(tracker::Issue {
        name: text(name)?,
        description: text(description)?,
        scope,
        releases,
    })
}

/// CISA's catalogue: its head `[version, released]`, a record `[cve,
/// added, due, ransomware]`.
impl Answered for kev::Catalogue {
    const HEAD: &'static str = "head of CISA's catalogue: [version, released]";
    const RECORD: &'static str = "record of CISA's catalogue: [cve, added, due, ransomware]";

    fn head(&self) -> Value {
        array([self.version.as_str().into(), moment_value(self.released)])
    }

    fn records(&self, record: &mut dyn FnMut(Value)) {
        for (cve, exploited) in &self.entries {
            record(array([
                cve.as_str().into(),
                exploited.added.as_str().into(),
                optional_value(exploited.due.as_deref()),
                exploited.ransomware.into(),
            ]));
        }
    }

    fn count(&self) -> u64 {
        self.entries.len() as u64
    }

    fn read(head: &Value, records: &mut Records<'_, '_>) -> Result<Self, Malformed> {
        let (version, released) = head
            .as_array()
            .and_then(|head| match head {
                [version, released] => Some((text(version)?, moment(released)?)),
                _ => None,
            })
            .ok_or_else(|| records.no_head(Self::HEAD))?;
        let mut entries = BTreeMap::new();
        while let Some((cve, exploited)) = records.next(Self::RECORD, |record| {
            let [cve, added, due, ransomware] = record.as_array()? else {
                return None;
            };
            Some((
                text(cve)?,
                kev::Exploited {
                    added: text(added)?,
                    due: optional(due)?,
                    ransomware: boolean(ransomware)?,
                },
            ))
        })? {
            entries.insert(cve, exploited);
        }
        Ok(Self {
            version,
            released,
            entries,
        })
    }
}

/// FIRST's scores: its head `[model, scored]`, a record `[cve,
/// probability, percentile]`, each fraction in hundred-thousandths.
impl Answered for epss::Scores {
    const HEAD: &'static str = "head of FIRST's scores: [model, scored]";
    const RECORD: &'static str = "record of FIRST's scores: [cve, probability, percentile]";

    fn head(&self) -> Value {
        array([self.model.as_str().into(), moment_value(self.scored)])
    }

    fn records(&self, record: &mut dyn FnMut(Value)) {
        for (cve, likelihood) in &self.scores {
            record(array([
                cve.as_str().into(),
                u64::from(likelihood.probability).into(),
                u64::from(likelihood.percentile).into(),
            ]));
        }
    }

    fn count(&self) -> u64 {
        self.scores.len() as u64
    }

    fn read(head: &Value, records: &mut Records<'_, '_>) -> Result<Self, Malformed> {
        let (model, scored) = head
            .as_array()
            .and_then(|head| match head {
                [model, scored] => Some((text(model)?, moment(scored)?)),
                _ => None,
            })
            .ok_or_else(|| records.no_head(Self::HEAD))?;
        let fraction = |value: &Value| {
            unsigned(value)
                .and_then(|fraction| u32::try_from(fraction).ok())
                .filter(|fraction| *fraction <= epss::WHOLE)
        };
        let mut likelihoods = BTreeMap::new();
        while let Some((cve, likelihood)) = records.next(Self::RECORD, |record| {
            let [cve, probability, percentile] = record.as_array()? else {
                return None;
            };
            Some((
                text(cve)?,
                epss::Likelihood {
                    probability: fraction(probability)?,
                    percentile: fraction(percentile)?,
                },
            ))
        })? {
            likelihoods.insert(cve, likelihood);
        }
        Ok(Self {
            model,
            scored,
            scores: likelihoods,
        })
    }
}

/// NVD's assessments of one year's CVEs: a record `[id,
/// [[version, vector, score, source, primary]...]]`, the score in tenths
/// from nought to a hundred.
impl Answered for Vec<Scored> {
    const HEAD: &'static str = "head: null";
    const RECORD: &'static str = "record of NVD's feed: [id, [assessment...]]";

    fn head(&self) -> Value {
        nothing()
    }

    fn records(&self, record: &mut dyn FnMut(Value)) {
        for scored in self {
            let assessments = scored
                .assessments
                .iter()
                .map(|assessment| {
                    array([
                        assessment.version.as_str().into(),
                        assessment.vector.as_str().into(),
                        u64::from(assessment.score).into(),
                        assessment.source.as_str().into(),
                        assessment.primary.into(),
                    ])
                })
                .collect::<Vec<_>>();
            record(array([scored.id.as_str().into(), Value::from(assessments)]));
        }
    }

    fn count(&self) -> u64 {
        self.len() as u64
    }

    fn read(head: &Value, records: &mut Records<'_, '_>) -> Result<Self, Malformed> {
        if !is_nothing(head) {
            return Err(records.no_head(Self::HEAD));
        }
        let mut scored = Vec::new();
        while let Some(one) = records.next(Self::RECORD, |record| {
            let [id, assessments] = record.as_array()? else {
                return None;
            };
            let assessments = assessments
                .as_array()?
                .iter()
                .map(|assessment| {
                    let [version, vector, score, source, primary] = assessment.as_array()? else {
                        return None;
                    };
                    Some(Assessment {
                        version: text(version)?,
                        vector: text(vector)?,
                        score: unsigned(score)
                            .and_then(|score| u8::try_from(score).ok())
                            .filter(|score| *score <= 100)?,
                        source: text(source)?,
                        primary: boolean(primary)?,
                    })
                })
                .collect::<Option<Vec<_>>>()?;
            Some(Scored {
                id: text(id)?,
                assessments,
            })
        })? {
            scored.push(one);
        }
        Ok(scored)
    }
}

/// OSV's records of an ecosystem's packages asked for: its head the
/// newest moment of the ecosystem's records, or `null`; a record every
/// field of OSV's record that the scan reads, in the order
/// [`osv::Record`] declares them.
impl Answered for Ecosystem {
    const HEAD: &'static str = "head of OSV's archive: its newest moment, or null";
    const RECORD: &'static str = "record of OSV's";

    fn head(&self) -> Value {
        self.newest.map_or(Value::Null, moment_value)
    }

    fn records(&self, record: &mut dyn FnMut(Value)) {
        for one in &self.records {
            record(osv_value(one));
        }
    }

    fn count(&self) -> u64 {
        self.records.len() as u64
    }

    fn read(head: &Value, records: &mut Records<'_, '_>) -> Result<Self, Malformed> {
        let newest = match head {
            Value::Null => None,
            other => Some(moment(other).ok_or_else(|| records.no_head(Self::HEAD))?),
        };
        let mut read = Vec::new();
        while let Some(record) = records.next(Self::RECORD, osv_record)? {
            read.push(record);
        }
        Ok(Self {
            records: read,
            newest,
        })
    }
}

/// What a database says beyond the schema: `[severity, informational,
/// [category...]]`.
fn specific_value(specific: &osv::Specific) -> Value {
    array([
        optional_value(specific.severity.as_deref()),
        optional_value(specific.informational.as_deref()),
        texts_value(&specific.categories),
    ])
}

/// What a database says beyond the schema, if `value` holds it.
fn specific(value: &Value) -> Option<osv::Specific> {
    let [severity, informational, categories] = value.as_array()? else {
        return None;
    };
    Some(osv::Specific {
        severity: optional(severity)?,
        informational: optional(informational)?,
        categories: texts(categories)?,
    })
}

/// An OSV record as an answer holds it.
fn osv_value(record: &osv::Record) -> Value {
    let affected = record
        .affected
        .iter()
        .map(|affected| {
            let ranges = affected
                .ranges
                .iter()
                .map(|range| {
                    let events = range
                        .events
                        .iter()
                        .map(|event| {
                            array([
                                optional_value(event.introduced.as_deref()),
                                optional_value(event.fixed.as_deref()),
                                optional_value(event.last_affected.as_deref()),
                                optional_value(event.limit.as_deref()),
                            ])
                        })
                        .collect::<Vec<_>>();
                    array([range.kind.as_str().into(), Value::from(events)])
                })
                .collect::<Vec<_>>();
            array([
                array([
                    affected.package.ecosystem.as_str().into(),
                    affected.package.name.as_str().into(),
                ]),
                Value::from(ranges),
                texts_value(&affected.versions),
                specific_value(&affected.database_specific),
            ])
        })
        .collect::<Vec<_>>();
    let severity = record
        .severity
        .iter()
        .map(|scoring| array([scoring.kind.as_str().into(), scoring.vector.as_str().into()]))
        .collect::<Vec<_>>();
    array([
        record.id.as_str().into(),
        texts_value(&record.aliases),
        texts_value(&record.related),
        texts_value(&record.upstream),
        optional_value(record.modified.as_deref()),
        optional_value(record.withdrawn.as_deref()),
        optional_value(record.summary.as_deref()),
        optional_value(record.details.as_deref()),
        Value::from(affected),
        Value::from(severity),
        specific_value(&record.database_specific),
    ])
}

/// The OSV record `value` holds, if it holds one.
fn osv_record(value: &Value) -> Option<osv::Record> {
    let [
        id,
        aliases,
        related,
        upstream,
        modified,
        withdrawn,
        summary,
        details,
        affected,
        severity,
        database_specific,
    ] = value.as_array()?
    else {
        return None;
    };
    let affected = affected
        .as_array()?
        .iter()
        .map(|affected| {
            let [package, ranges, versions, database_specific] = affected.as_array()? else {
                return None;
            };
            let [ecosystem, name] = package.as_array()? else {
                return None;
            };
            let ranges = ranges
                .as_array()?
                .iter()
                .map(|range| {
                    let [kind, events] = range.as_array()? else {
                        return None;
                    };
                    let events = events
                        .as_array()?
                        .iter()
                        .map(|event| {
                            let [introduced, fixed, last_affected, limit] = event.as_array()?
                            else {
                                return None;
                            };
                            Some(osv::Event {
                                introduced: optional(introduced)?,
                                fixed: optional(fixed)?,
                                last_affected: optional(last_affected)?,
                                limit: optional(limit)?,
                            })
                        })
                        .collect::<Option<Vec<_>>>()?;
                    Some(osv::Range {
                        kind: text(kind)?,
                        events,
                    })
                })
                .collect::<Option<Vec<_>>>()?;
            Some(osv::Affected {
                package: osv::Package {
                    ecosystem: text(ecosystem)?,
                    name: text(name)?,
                },
                ranges,
                versions: texts(versions)?,
                database_specific: specific(database_specific)?,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    let severity = severity
        .as_array()?
        .iter()
        .map(|scoring| {
            let [kind, vector] = scoring.as_array()? else {
                return None;
            };
            Some(osv::Scoring {
                kind: text(kind)?,
                vector: text(vector)?,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    Some(osv::Record {
        id: text(id)?,
        aliases: texts(aliases)?,
        related: texts(related)?,
        upstream: texts(upstream)?,
        modified: optional(modified)?,
        withdrawn: optional(withdrawn)?,
        summary: optional(summary)?,
        details: optional(details)?,
        affected,
        severity,
        database_specific: specific(database_specific)?,
    })
}

/// Google's releases of Chromium: a record `[version, at]`, the version as
/// the listing wrote it and the moment in milliseconds from the Unix
/// epoch, as the listing says it.
impl Answered for Vec<Published> {
    const HEAD: &'static str = "head: null";
    const RECORD: &'static str = "record of Google's releases: [version, milliseconds]";

    fn head(&self) -> Value {
        nothing()
    }

    fn records(&self, record: &mut dyn FnMut(Value)) {
        for published in self {
            let milliseconds = u64::try_from(published.at.as_millisecond()).unwrap_or_default();
            record(array([
                published.version.to_string().as_str().into(),
                milliseconds.into(),
            ]));
        }
    }

    fn count(&self) -> u64 {
        self.len() as u64
    }

    fn read(head: &Value, records: &mut Records<'_, '_>) -> Result<Self, Malformed> {
        if !is_nothing(head) {
            return Err(records.no_head(Self::HEAD));
        }
        let mut listed = Vec::new();
        while let Some(published) = records.next(Self::RECORD, |record| {
            let [version, milliseconds] = record.as_array()? else {
                return None;
            };
            let milliseconds = i64::try_from(unsigned(milliseconds)?).ok()?;
            Some(Published {
                version: atomos_intake::version::read(&text(version)?).ok()?,
                at: jiff::Timestamp::from_millisecond(milliseconds).ok()?,
            })
        })? {
            listed.push(published);
        }
        Ok(listed)
    }
}

#[cfg(test)]
mod tests;

// SPDX-License-Identifier: Apache-2.0

//! A send cut short and resumed on the inter-site copy path alone (roadmap
//! M10.40; M10.24: "no resumable receive" on the hub's pull and the
//! restore, "a token is one more input a receiver must trust"). The copy
//! reads its own kernel's resume token: its header checked before libzfs
//! reads it, and the list libzfs makes of it
//! (`zfs_send_resume_token_to_nvlist()`, `lib/libzfs/libzfs_sendrecv.c`,
//! OpenZFS 2.4.5) read as a typed token. Of it the copy asks the sender
//! the [`Remainder`]: the snapshot, the GUID the send goes on from, the
//! object and the offset -- what `lzc_send_resume()` takes, nothing more --
//! in atomos's own words, which the sender holds to the scope it serves
//! ([`scoped`]). No token crosses between machines: no resume token
//! another machine wrote is parsed anywhere (D-20261231-0818-4).
//!
//! A token is `<version>-<checksum>-<length>-<payload>`: version 1, the
//! Fletcher-4 checksum of the payload and the length of the list it
//! inflates to, both hexadecimal, and the payload, the list zlib-deflated
//! and written in hexadecimal. libzfs allocates the length the token says
//! before it checks anything, so [`header`] holds the token and that
//! length to their bounds first, even of the machine's own kernel's.

use std::fmt;
use std::num::NonZeroU64;
use std::str::FromStr;

use crate::answer::Unread;
use crate::names::{Dataset, Snapshot};
use crate::nvlist::{NvList, Value};

/// The longest token taken, in characters: a list with a snapshot's name
/// and a few numbers deflates to some hundred bytes, written twice as
/// long, and `receive_resume_token` is a property's text, at most
/// `ZFS_MAXPROPLEN` (4096).
pub const MOST_TOKEN: usize = 4096;

/// The longest list a token may say it inflates to, in bytes: the most a
/// token's own list -- a snapshot's name, eleven numbers and flags --
/// takes with room to spare.
pub const MOST_LIST: u64 = 16_384;

/// The one version of a token, `ZFS_SEND_RESUME_TOKEN_VERSION`.
pub const VERSION: u32 = 1;

atomos_error::error! {
    /// Why a token was refused before libzfs read it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// Longer than [`MOST_TOKEN`].
        #[error("a resume token of {0} characters, more than {MOST_TOKEN}")]
        Long(usize),
        /// Not four parts joined by dashes, each of its digits.
        #[error("a resume token is <version>-<checksum>-<length>-<payload>, in hexadecimal")]
        Shape,
        /// Of another version than [`VERSION`].
        #[error("a resume token of version {0}, not {VERSION}")]
        Version(u32),
        /// Saying its list is longer than [`MOST_LIST`].
        #[error("a resume token whose list is {0} bytes, more than {MOST_LIST}")]
        List(u64),
    }
}

/// A token's header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// The payload's checksum, as the token says it.
    pub checksum: u64,
    /// The length of the list the payload inflates to.
    pub length: u64,
}

/// The header of `token`, checked: its shape, its version, its length and
/// the length of the list it says.
///
/// # Errors
///
/// [`Malformed`].
pub fn header(token: &str) -> Result<Header, Malformed> {
    if token.len() > MOST_TOKEN {
        return Err(Malformed::Long(token.len()));
    }
    let parts: Vec<&str> = token.split('-').collect();
    let [version, checksum, length, payload] = parts.as_slice() else {
        return Err(Malformed::Shape);
    };
    let decimal = |part: &str| {
        (!part.is_empty() && part.len() <= 9 && part.bytes().all(|b| b.is_ascii_digit()))
            .then(|| part.parse::<u32>().ok())
            .flatten()
    };
    let hexadecimal = |part: &str| {
        (!part.is_empty() && part.len() <= 16 && part.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| u64::from_str_radix(part, 16).ok())
            .flatten()
    };
    let (Some(version), Some(checksum), Some(length)) =
        (decimal(version), hexadecimal(checksum), hexadecimal(length))
    else {
        return Err(Malformed::Shape);
    };
    if payload.is_empty()
        || payload.len() % 2 != 0
        || !payload.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(Malformed::Shape);
    }
    if version != VERSION {
        return Err(Malformed::Version(version));
    }
    if length > MOST_LIST {
        return Err(Malformed::List(length));
    }
    Ok(Header { checksum, length })
}

/// What a token says: where the send that was cut short stood.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    /// The snapshot it sends, by name (`toname`).
    pub to_name: String,
    /// That snapshot's GUID (`toguid`).
    pub to_guid: u64,
    /// The GUID of the snapshot or bookmark an incremental starts from
    /// (`fromguid`); none for a whole send.
    pub from_guid: Option<u64>,
    /// The object it stopped at (`object`).
    pub object: u64,
    /// The offset in it (`offset`).
    pub offset: u64,
    /// The bytes received so far (`bytes`).
    pub bytes: u64,
    /// Whether the send was raw (`rawok`).
    pub raw: bool,
    /// Whether it names a redaction, which atomos never sends
    /// (`book_redact_snaps`, `redact_snaps`).
    pub redacted: bool,
}

/// The token `list`, what `zfs_send_resume_token_to_nvlist()` made of one,
/// says.
///
/// # Errors
///
/// [`Unread`] for a list without what `zfs_send_resume_impl()` reads of
/// it, or with it of another kind.
pub fn read(list: &NvList) -> Result<Token, Unread> {
    const WHAT: &str = "a resume token";
    let number = |name: &str| match list.get(name) {
        Some(Value::Uint64(value)) => Ok(*value),
        None => Err(Unread::Missing {
            what: WHAT,
            name: name.to_owned(),
        }),
        Some(_) => Err(Unread::Kind {
            what: WHAT,
            name: name.to_owned(),
        }),
    };
    let to_name = match list.get("toname") {
        Some(Value::String(name)) => name.clone(),
        None => {
            return Err(Unread::Missing {
                what: WHAT,
                name: "toname".to_owned(),
            });
        }
        Some(_) => {
            return Err(Unread::Kind {
                what: WHAT,
                name: "toname".to_owned(),
            });
        }
    };
    let from_guid = match list.get("fromguid") {
        None => None,
        Some(_) => Some(number("fromguid")?),
    };
    Ok(Token {
        to_name,
        to_guid: number("toguid")?,
        from_guid,
        object: number("object")?,
        offset: number("offset")?,
        bytes: number("bytes")?,
        raw: list.get("rawok").is_some(),
        redacted: list.get("book_redact_snaps").is_some() || list.get("redact_snaps").is_some(),
    })
}

/// What a copy asks of its sender to resume a send cut short: the
/// snapshot, its GUID, the GUID the send goes on from, the object and the
/// offset at which the copy's receive stood -- what `lzc_send_resume()`
/// and the sender's judgement of it take, nothing more. Neither the bytes
/// received nor the stream's flags: a sender of atomos's sends raw and
/// unredacted alone.
///
/// Written and read as the words of the backup's request, `<snapshot>
/// <guid> <guid|-> <object> <offset>`, the numbers in decimal without a
/// leading zero, `-` for a whole send; made on the copy from its own
/// kernel's token ([`Remainder::of`]), never from a token's text:
///
/// ```
/// use atomos_zfs_model::resume::Remainder;
///
/// let words = "data/vm@atomos-2 7 5 9 4096";
/// let remainder: Remainder = words.parse()?;
/// assert_eq!(remainder.snapshot().as_str(), "data/vm@atomos-2");
/// assert_eq!((remainder.to_guid(), remainder.from_guid()), (7, Some(5)));
/// assert_eq!((remainder.object(), remainder.offset()), (9, 4096));
/// assert_eq!(remainder.to_string(), words);
/// # Ok::<(), atomos_zfs_model::resume::Unasked>(())
/// ```
///
/// Its fields are its constructor's to fill, each held to its form, so
/// this does not compile:
///
/// ```compile_fail,E0451
/// use std::num::NonZeroU64;
/// use atomos_zfs_model::names::Snapshot;
/// use atomos_zfs_model::resume::Remainder;
///
/// fn made(snapshot: Snapshot) -> Remainder {
///     Remainder {
///         snapshot,
///         to_guid: NonZeroU64::MIN,
///         from_guid: None,
///         object: 0,
///         offset: 0,
///     }
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remainder {
    /// The snapshot the send ends at, by its whole name.
    snapshot: Snapshot,
    /// That snapshot's GUID.
    to_guid: NonZeroU64,
    /// The GUID of the snapshot or bookmark an incremental goes on from;
    /// none for a whole send.
    from_guid: Option<NonZeroU64>,
    /// The object the receive stood at.
    object: u64,
    /// The offset in it.
    offset: u64,
}

/// The word a whole send's start is written as.
const WHOLE: &str = "-";

atomos_error::error! {
    /// Why words are no remainder: a field out of its form. A word is said as
    /// the crate says every name it refuses, quoted and escaped as Rust's
    /// `Debug` writes it, so that a line feed or an escape sequence in it
    /// writes nothing of its own; an endpoint that answers a client says the
    /// word in its own words.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unasked {
        /// Not five words one space apart.
        #[error("a remainder is <snapshot> <guid> <guid|-> <object> <offset>, one space apart")]
        Shape,
        /// A snapshot's name ZFS does not take, or one with a space.
        #[error("{0:?} is no snapshot's name of one word")]
        Snapshot(String),
        /// A GUID that is none: no whole number from 1, or written with a
        /// leading zero.
        #[error("{0:?} is no GUID")]
        Guid(String),
        /// A start that is neither a GUID nor `-`.
        #[error("{0:?} is neither a GUID nor -")]
        Start(String),
        /// An object's number that is none.
        #[error("{0:?} is no object's number")]
        Object(String),
        /// An offset that is none.
        #[error("{0:?} is no offset")]
        Offset(String),
    }
}

atomos_error::error! {
    /// Why the machine's own resume token asks no remainder: a send atomos
    /// does not resume, or fields out of their form. The copy's alone: no
    /// request carries a token (D-20261231-0818-4).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unaskable {
        /// A token of a send that was not raw: what it resumes would be
        /// plaintext.
        #[error("the token is of a send that was not raw")]
        Plaintext,
        /// A token naming a redaction, which atomos never sends.
        #[error("the token is of a redacted send")]
        Redacted,
        /// A token whose fields are no remainder's.
        #[error("the token's fields are no remainder")]
        Fields(#[from] Unasked),
    }
}

/// `word` as a number in decimal, its first digit no `0` unless it is
/// `0` itself: the one way [`Remainder`] writes one.
fn decimal(word: &str) -> Option<u64> {
    let canonical = !word.is_empty()
        && word.bytes().all(|byte| byte.is_ascii_digit())
        && (word == "0" || !word.starts_with('0'));
    canonical.then(|| word.parse().ok()).flatten()
}

/// `snapshot` as a snapshot's name of one word, as a remainder names it.
fn named(snapshot: &str) -> Result<Snapshot, Unasked> {
    Snapshot::new(snapshot)
        .ok()
        .filter(|_| !snapshot.contains(' '))
        .ok_or_else(|| Unasked::Snapshot(snapshot.to_owned()))
}

impl Remainder {
    /// The remainder of the send of the snapshot `snapshot`, of the GUID
    /// `to_guid`, going on from the GUID `from_guid` -- none for a whole
    /// send -- at the object `object` and its offset `offset`.
    ///
    /// # Errors
    ///
    /// [`Unasked::Snapshot`] for a name ZFS does not take as a snapshot's
    /// or one with a space, [`Unasked::Guid`] and [`Unasked::Start`] for a
    /// GUID of 0, which no snapshot or bookmark has.
    pub fn new(
        snapshot: &str,
        to_guid: u64,
        from_guid: Option<u64>,
        object: u64,
        offset: u64,
    ) -> Result<Self, Unasked> {
        let named = named(snapshot)?;
        let to_guid = NonZeroU64::new(to_guid).ok_or_else(|| Unasked::Guid(to_guid.to_string()))?;
        let from_guid = from_guid
            .map(|guid| NonZeroU64::new(guid).ok_or_else(|| Unasked::Start(guid.to_string())))
            .transpose()?;
        Ok(Self {
            snapshot: named,
            to_guid,
            from_guid,
            object,
            offset,
        })
    }

    /// The remainder the machine's own kernel's `token` says: exactly its
    /// snapshot, its GUIDs, its object and its offset.
    ///
    /// # Errors
    ///
    /// [`Unaskable::Plaintext`] and [`Unaskable::Redacted`] for a token
    /// of a send atomos does not resume; [`Unaskable::Fields`] as
    /// [`Remainder::new`] refuses.
    pub fn of(token: &Token) -> Result<Self, Unaskable> {
        if !token.raw {
            return Err(Unaskable::Plaintext);
        }
        if token.redacted {
            return Err(Unaskable::Redacted);
        }
        Ok(Self::new(
            &token.to_name,
            token.to_guid,
            token.from_guid,
            token.object,
            token.offset,
        )?)
    }

    /// The snapshot the send ends at.
    #[must_use]
    pub fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }

    /// That snapshot's GUID.
    #[must_use]
    pub fn to_guid(&self) -> u64 {
        self.to_guid.get()
    }

    /// The GUID of the snapshot or bookmark the send goes on from; none
    /// for a whole send.
    #[must_use]
    pub fn from_guid(&self) -> Option<u64> {
        self.from_guid.map(NonZeroU64::get)
    }

    /// The object the receive stood at.
    #[must_use]
    pub fn object(&self) -> u64 {
        self.object
    }

    /// The offset in it.
    #[must_use]
    pub fn offset(&self) -> u64 {
        self.offset
    }
}

impl FromStr for Remainder {
    type Err = Unasked;

    /// `<snapshot> <guid> <guid|-> <object> <offset>`, as
    /// [`Remainder`]'s `Display` writes it.
    fn from_str(words: &str) -> Result<Self, Unasked> {
        let words: Vec<&str> = words.split(' ').collect();
        let [snapshot, to_guid, from_guid, object, offset] = words[..] else {
            return Err(Unasked::Shape);
        };
        named(snapshot)?;
        let to = decimal(to_guid)
            .filter(|guid| *guid != 0)
            .ok_or_else(|| Unasked::Guid(to_guid.to_owned()))?;
        let from = match from_guid {
            WHOLE => None,
            word => Some(
                decimal(word)
                    .filter(|guid| *guid != 0)
                    .ok_or_else(|| Unasked::Start(word.to_owned()))?,
            ),
        };
        let object_number = decimal(object).ok_or_else(|| Unasked::Object(object.to_owned()))?;
        let offset_number = decimal(offset).ok_or_else(|| Unasked::Offset(offset.to_owned()))?;
        Self::new(snapshot, to, from, object_number, offset_number)
    }
}

impl fmt::Display for Remainder {
    /// `data/vm@atomos-2 7 5 9 4096`, or `data/vm@atomos-2 7 - 9 4096` for
    /// a whole send.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} {} ", self.snapshot, self.to_guid)?;
        match self.from_guid {
            Some(guid) => write!(formatter, "{guid}")?,
            None => formatter.write_str(WHOLE)?,
        }
        write!(formatter, " {} {}", self.object, self.offset)
    }
}

atomos_error::error! {
    /// Why a sender refused a remainder for its scope.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum OutOfScope {
        /// Naming no snapshot of the dataset served.
        #[error("the remainder names {named}, no snapshot of {scope}")]
        Elsewhere {
            /// What it names.
            named: String,
            /// The dataset served.
            scope: String,
        },
        /// Naming the snapshot by another GUID than it has: another one of
        /// that name, or none.
        #[error("the remainder names {snapshot} by the GUID {said}, which it does not have")]
        Guid {
            /// The snapshot.
            snapshot: String,
            /// The GUID the remainder says.
            said: u64,
        },
    }
}

/// The snapshot `remainder` resumes the send of, where it is one of
/// `scope` the sender serves, of the GUID it has; `guid` is what the
/// sender reads of the snapshot of that name, none where it has none.
///
/// # Errors
///
/// [`OutOfScope`].
pub fn scoped<'a>(
    remainder: &'a Remainder,
    scope: &Dataset,
    guid: impl FnOnce(&Snapshot) -> Option<u64>,
) -> Result<&'a Snapshot, OutOfScope> {
    let snapshot = remainder.snapshot();
    if snapshot.dataset() != *scope {
        return Err(OutOfScope::Elsewhere {
            named: snapshot.to_string(),
            scope: scope.to_string(),
        });
    }
    if guid(snapshot) != Some(remainder.to_guid()) {
        return Err(OutOfScope::Guid {
            snapshot: snapshot.to_string(),
            said: remainder.to_guid(),
        });
    }
    Ok(snapshot)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, proptest};

    use super::{
        Header, Malformed, OutOfScope, Remainder, Token, Unaskable, Unasked, header, read, scoped,
    };
    use crate::answer::Unread;
    use crate::names::{Dataset, Snapshot};
    use crate::nvlist::{NvList, Value};

    /// Verifies: REQ-ZFS-15. Technique: partition, boundary. Oracle: specification.
    ///
    /// The header `zfs_send_resume_token_to_nvlist()` reads, and each way
    /// a token is not one, refused before libzfs sees it; the token's and
    /// the list's lengths at their most and beyond.
    #[test]
    fn a_token_s_header_is_held_to_its_shape_and_bounds_before_libzfs_reads_it() {
        assert_eq!(
            header("1-1a2b-3c-789c"),
            Ok(Header {
                checksum: 0x1a2b,
                length: 0x3c
            })
        );
        for shape in [
            "",
            "1-1-1",
            "1-1-1-1-1",
            "x-1-1-ab",
            "1-g-1-ab",
            "1-1-1-a",
            "1-1-1-zz",
            "1--1-ab",
            "1-1-1-",
            "1-11111111111111111-1-ab",
            "1234567890-1-1-ab",
        ] {
            assert_eq!(header(shape), Err(Malformed::Shape), "{shape}");
        }
        assert_eq!(header("2-1-1-ab"), Err(Malformed::Version(2)));
        assert!(header("1-1-4000-ab").is_ok());
        assert_eq!(header("1-1-4001-ab"), Err(Malformed::List(0x4001)));
        let longest = format!("1-1-1-{}", "ab".repeat((super::MOST_TOKEN - 6) / 2));
        assert_eq!(longest.len(), super::MOST_TOKEN);
        assert!(header(&longest).is_ok());
        assert_eq!(header(&format!("{longest}ab")), Err(Malformed::Long(4098)));
    }

    /// The list libzfs makes of a raw incremental's token.
    fn list() -> NvList {
        NvList::new()
            .with("fromguid", Value::Uint64(5))
            .with("object", Value::Uint64(9))
            .with("offset", Value::Uint64(4096))
            .with("bytes", Value::Uint64(8192))
            .with("toguid", Value::Uint64(7))
            .with("toname", Value::String("data/vm@atomos-2".to_owned()))
            .with("rawok", Value::Boolean)
    }

    /// Verifies: REQ-ZFS-15. Technique: partition. Oracle: specification.
    ///
    /// What `zfs_send_resume_impl()` reads of the list: each field, the
    /// optional start, the flags by their presence; a field missing or of
    /// another kind refused by its name.
    #[test]
    fn a_token_s_list_is_read_as_zfs_send_resume_reads_it() {
        assert_eq!(
            read(&list()),
            Ok(Token {
                to_name: "data/vm@atomos-2".to_owned(),
                to_guid: 7,
                from_guid: Some(5),
                object: 9,
                offset: 4096,
                bytes: 8192,
                raw: true,
                redacted: false
            })
        );
        let whole = NvList::new()
            .with("object", Value::Uint64(1))
            .with("offset", Value::Uint64(0))
            .with("bytes", Value::Uint64(0))
            .with("toguid", Value::Uint64(7))
            .with("toname", Value::String("data/vm@a".to_owned()))
            .with("redact_snaps", Value::Uint64Array(vec![1]));
        let whole = read(&whole).expect("read");
        assert_eq!(
            (whole.from_guid, whole.raw, whole.redacted),
            (None, false, true)
        );
        assert_eq!(
            read(&NvList::new().with("toname", Value::String("a@b".to_owned()))),
            Err(Unread::Missing {
                what: "a resume token",
                name: "toguid".to_owned()
            })
        );
        assert!(
            matches!(read(&NvList::new()), Err(Unread::Missing { name, .. }) if name == "toname")
        );
        assert!(
            matches!(read(&NvList::new().with("toname", Value::Uint64(1))), Err(Unread::Kind { name, .. }) if name == "toname")
        );
        assert!(
            matches!(read(&list().with("fromguid", Value::String("5".to_owned()))), Err(Unread::Kind { name, .. }) if name == "fromguid")
        );
    }

    /// Verifies: REQ-BACKUP-184. Technique: partition, boundary. Oracle:
    /// specification.
    ///
    /// A remainder made of well-formed fields, whole and incremental, at
    /// the numbers' bounds; each field out of its form refused by its own
    /// refusal: a name ZFS does not take as a snapshot's, one of two words,
    /// a GUID of 0 to end at or to go on from.
    #[test]
    fn a_remainder_is_made_of_fields_each_in_its_form() {
        let incremental = Remainder::new("data/vm@atomos-2", 7, Some(5), 9, 4096).expect("made");
        assert_eq!(
            (
                incremental.snapshot().as_str(),
                incremental.to_guid(),
                incremental.from_guid(),
                incremental.object(),
                incremental.offset()
            ),
            ("data/vm@atomos-2", 7, Some(5), 9, 4096)
        );
        let whole = Remainder::new("data/vm@a", u64::MAX, None, 0, u64::MAX).expect("made");
        assert_eq!(
            (
                whole.to_guid(),
                whole.from_guid(),
                whole.object(),
                whole.offset()
            ),
            (u64::MAX, None, 0, u64::MAX)
        );
        for name in ["data/vm", "data/vm#a", "data/vm@a b", "data/vm@a@b", ""] {
            assert_eq!(
                Remainder::new(name, 7, None, 0, 0),
                Err(Unasked::Snapshot(name.to_owned())),
                "{name:?}"
            );
        }
        assert_eq!(
            Remainder::new("data/vm@a", 0, None, 0, 0),
            Err(Unasked::Guid("0".to_owned()))
        );
        assert_eq!(
            Remainder::new("data/vm@a", 7, Some(0), 0, 0),
            Err(Unasked::Start("0".to_owned()))
        );
        assert!(Remainder::new("data/vm@a", 1, Some(1), 0, 0).is_ok());
    }

    /// Verifies: REQ-BACKUP-184. Technique: partition, syntax. Oracle:
    /// specification.
    ///
    /// The words a remainder is read from, whole and incremental, written
    /// again as themselves; each word out of its form refused by its own
    /// refusal, the first in their order, and every other count of words
    /// refused as the shape.
    #[test]
    fn a_remainder_is_read_from_its_words_and_written_as_them() {
        for words in [
            "data/vm@atomos-2 7 5 9 4096",
            "data/vm@atomos-2 18446744073709551615 - 0 0",
        ] {
            let read: Remainder = words.parse().expect(words);
            assert_eq!(read.to_string(), words);
        }
        for (words, refusal) in [
            ("data/vm@a 7 - 0", Unasked::Shape),
            ("data/vm@a 7 - 0 0 0", Unasked::Shape),
            ("data/vm@a  7 - 0 0", Unasked::Shape),
            ("", Unasked::Shape),
            ("data/vm 7 - 0 0", Unasked::Snapshot("data/vm".to_owned())),
            ("data/vm@a 0 - 0 0", Unasked::Guid("0".to_owned())),
            ("data/vm@a 07 - 0 0", Unasked::Guid("07".to_owned())),
            ("data/vm@a +7 - 0 0", Unasked::Guid("+7".to_owned())),
            (
                "data/vm@a 18446744073709551616 - 0 0",
                Unasked::Guid("18446744073709551616".to_owned()),
            ),
            ("data/vm@a 7 0 0 0", Unasked::Start("0".to_owned())),
            ("data/vm@a 7 05 0 0", Unasked::Start("05".to_owned())),
            ("data/vm@a 7 -- 0 0", Unasked::Start("--".to_owned())),
            ("data/vm@a 7 - 00 0", Unasked::Object("00".to_owned())),
            ("data/vm@a 7 - x 0", Unasked::Object("x".to_owned())),
            ("data/vm@a 7 - 0 01", Unasked::Offset("01".to_owned())),
            ("data/vm@a 7 - 0 \n", Unasked::Offset("\n".to_owned())),
            ("data/vm 0 0 x x", Unasked::Snapshot("data/vm".to_owned())),
            ("data/vm@a 0 0 x x", Unasked::Guid("0".to_owned())),
            ("data/vm@a 7 0 x x", Unasked::Start("0".to_owned())),
            ("data/vm@a 7 - x x", Unasked::Object("x".to_owned())),
        ] {
            assert_eq!(words.parse::<Remainder>(), Err(refusal), "{words:?}");
        }
        assert_eq!(
            Unasked::Offset("a\"\n\u{e9}".to_owned()).to_string(),
            "\"a\\\"\\n\u{e9}\" is no offset",
            "quoted and escaped as names.rs says a name"
        );
    }

    /// Verifies: REQ-BACKUP-184. Technique: partition. Oracle:
    /// specification.
    ///
    /// The remainder of the machine's own token: exactly its snapshot, its
    /// GUIDs, its object and its offset; a token of a plaintext or a
    /// redacted send asks none, and one naming no snapshot of one word is
    /// refused as the fields are, each refusal its own words -- the token's
    /// alone, apart from the words a request's fields are refused in.
    #[test]
    fn a_remainder_is_made_of_exactly_what_the_machine_s_own_token_says() {
        let token = read(&list()).expect("read");
        assert_eq!(
            Remainder::of(&token),
            Ok(Remainder::new("data/vm@atomos-2", 7, Some(5), 9, 4096).expect("made"))
        );
        let plaintext = Token {
            raw: false,
            ..token.clone()
        };
        assert_eq!(Remainder::of(&plaintext), Err(Unaskable::Plaintext));
        let redacted = Token {
            redacted: true,
            ..token.clone()
        };
        assert_eq!(Remainder::of(&redacted), Err(Unaskable::Redacted));
        let spaced = Token {
            to_name: "data/vm@a b".to_owned(),
            ..token
        };
        assert_eq!(
            Remainder::of(&spaced),
            Err(Unaskable::Fields(Unasked::Snapshot(
                "data/vm@a b".to_owned()
            )))
        );
        let fields = Unaskable::from(Unasked::Guid("0".to_owned()));
        let said = (
            fields.to_string(),
            std::error::Error::source(&fields).map(ToString::to_string),
        );
        assert_eq!(
            said,
            (
                "the token's fields are no remainder".to_owned(),
                Some("\"0\" is no GUID".to_owned())
            )
        );
        assert_eq!(
            (
                Unaskable::Plaintext.to_string(),
                Unaskable::Redacted.to_string()
            ),
            (
                "the token is of a send that was not raw".to_owned(),
                "the token is of a redacted send".to_owned()
            )
        );
    }

    /// Verifies: REQ-ZFS-15, REQ-BACKUP-185. Technique: decision-table.
    /// Oracle: specification.
    ///
    /// A remainder is taken only for a snapshot of the dataset served, of
    /// the GUID that snapshot has: each rule refused by itself, and both
    /// met taken.
    #[test]
    fn a_remainder_is_taken_only_for_a_snapshot_the_sender_serves_of_its_guid() {
        let scope = Dataset::new("data/vm").expect("a dataset");
        let remainder = Remainder::new("data/vm@atomos-2", 7, Some(5), 9, 4096).expect("made");
        assert_eq!(
            scoped(&remainder, &scope, |_| Some(7)).map(Snapshot::as_str),
            Ok("data/vm@atomos-2")
        );
        for elsewhere in ["data/other@atomos-2", "data/vm/child@a", "data@a"] {
            let other = Remainder::new(elsewhere, 7, None, 0, 0).expect("made");
            assert_eq!(
                scoped(&other, &scope, |_| Some(7)),
                Err(OutOfScope::Elsewhere {
                    named: elsewhere.to_owned(),
                    scope: "data/vm".to_owned()
                }),
                "{elsewhere}"
            );
        }
        assert_eq!(
            scoped(&remainder, &scope, |_| Some(8)),
            Err(OutOfScope::Guid {
                snapshot: "data/vm@atomos-2".to_owned(),
                said: 7
            })
        );
        assert!(matches!(
            scoped(&remainder, &scope, |_| None),
            Err(OutOfScope::Guid { .. })
        ));
    }

    /// Whether `word` is written as [`Remainder`] writes a number: decimal
    /// digits, no leading zero but in `0` itself, within 2^64 - 1 -- the
    /// oracle the property tests hold the reader to, written apart from
    /// it.
    fn canonical(word: &str) -> bool {
        let digits = !word.is_empty() && word.chars().all(|c| c.is_ascii_digit());
        digits
            && (word == "0" || !word.starts_with('0'))
            && (word.len() < 20 || (word.len() == 20 && word <= "18446744073709551615"))
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-ZFS-15. Technique: property. Oracle: invariant.
        ///
        /// Any text is a header or refused, never a panic; a header taken
        /// is within its bounds.
        #[test]
        fn any_text_is_a_header_within_bounds_or_refused(token in any::<String>()) {
            if let Ok(header) = header(&token) {
                assert!(header.length <= super::MOST_LIST);
                assert!(token.len() <= super::MOST_TOKEN);
            }
        }

        /// Verifies: REQ-BACKUP-184. Technique: property. Oracle: relation.
        ///
        /// For any token of a raw, unredacted send whose name is a
        /// snapshot's of one word and whose GUIDs are not 0, the remainder
        /// made of it carries its five fields unchanged.
        #[test]
        fn a_remainder_carries_its_token_s_five_fields_unchanged(
            dataset in "[a-z][a-z0-9_.:-]{0,20}(/[a-z0-9][a-z0-9_.:-]{0,19}){0,3}",
            short in "[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,39}",
            to_guid in 1..=u64::MAX,
            from_guid in proptest::option::of(1..=u64::MAX),
            object in any::<u64>(),
            offset in any::<u64>(),
            bytes in any::<u64>(),
        ) {
            let to_name = format!("{dataset}@{short}");
            let token = Token {
                to_name: to_name.clone(),
                to_guid,
                from_guid,
                object,
                offset,
                bytes,
                raw: true,
                redacted: false,
            };
            let remainder = Remainder::of(&token).expect("made");
            assert_eq!(remainder.snapshot().as_str(), to_name);
            assert_eq!(
                (
                    remainder.to_guid(),
                    remainder.from_guid(),
                    remainder.object(),
                    remainder.offset()
                ),
                (to_guid, from_guid, object, offset)
            );
        }

        /// Verifies: REQ-BACKUP-184. Technique: property. Oracle: relation.
        ///
        /// Any text of five words is read exactly where each word holds its
        /// form, by an oracle written apart from the reader, and is then
        /// written as that very text; a text of any other count of words
        /// is refused as the shape.
        #[test]
        fn a_remainder_is_read_exactly_where_each_word_holds_its_form(
            snapshot in "(data/vm@[a-z0-9]{1,8}|data/vm|data@a#b|data/vm@a@b|[ -~]{0,6})",
            to_guid in "(0|[1-9][0-9]{0,19}|0[0-9]{1,3}|[ -~]{0,4})",
            from_guid in "(-|0|[1-9][0-9]{0,19}|0[0-9]{1,3}|[ -~]{0,4})",
            object in "(0|[1-9][0-9]{0,19}|0[0-9]{1,3}|[ -~]{0,4})",
            offset in "(0|[1-9][0-9]{0,19}|0[0-9]{1,3}|[ -~]{0,4})",
        ) {
            let text = format!("{snapshot} {to_guid} {from_guid} {object} {offset}");
            let read = text.parse::<Remainder>();
            let five = text.split(' ').count() == 5;
            let named = Snapshot::new(&snapshot).is_ok();
            let guid = |word: &str| canonical(word) && word != "0";
            let formed = five
                && named
                && guid(&to_guid)
                && (from_guid == "-" || guid(&from_guid))
                && canonical(&object)
                && canonical(&offset);
            assert_eq!(read.is_ok(), formed, "{text:?}: {read:?}");
            if let Ok(remainder) = read {
                assert_eq!(remainder.to_string(), text);
            }
            if !five {
                assert_eq!(text.parse::<Remainder>(), Err(Unasked::Shape));
            }
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! A receive's resume token, as a sender takes it from a receiver on the
//! inter-site copy path alone (roadmap M10.40; M10.24: "no resumable
//! receive" on the hub's pull and the restore, "a token is one more input
//! a receiver must trust"): its header checked before libzfs reads it, the
//! list libzfs makes of it (`zfs_send_resume_token_to_nvlist()`,
//! `lib/libzfs/libzfs_sendrecv.c`, OpenZFS 2.4.5) read as a typed token,
//! and the token held to the scope the sender serves.
//!
//! A token is `<version>-<checksum>-<length>-<payload>`: version 1, the
//! Fletcher-4 checksum of the payload and the length of the list it
//! inflates to, both hexadecimal, and the payload, the list zlib-deflated
//! and written in hexadecimal. libzfs allocates the length the token says
//! before it checks anything, so [`header`] holds the token and that
//! length to their bounds first: a receiver cannot make the sender
//! allocate what it likes.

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

atomos_error::error! {
    /// Why a sender refused a token for its scope.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum OutOfScope {
        /// Of a send that was not raw: what it resumes would be plaintext.
        #[error("the token resumes a send that was not raw")]
        Plaintext,
        /// Naming a redaction, which atomos never sends.
        #[error("the token resumes a redacted send")]
        Redacted,
        /// Naming no snapshot of the dataset served.
        #[error("the token names {named:?}, no snapshot of {scope}")]
        Elsewhere {
            /// What it names.
            named: String,
            /// The dataset served.
            scope: String,
        },
        /// Naming the snapshot by another GUID than it has: another one of
        /// that name, or none.
        #[error("the token names {snapshot} by the GUID {said}, which it does not have")]
        Guid {
            /// The snapshot.
            snapshot: String,
            /// The GUID the token says.
            said: u64,
        },
    }
}

/// The snapshot `token` resumes the send of, where it is one of `scope`
/// the sender serves, raw and unredacted; `guid` is what the sender reads
/// of the snapshot of that name, none where it has none.
///
/// # Errors
///
/// [`OutOfScope`].
pub fn scoped(
    token: &Token,
    scope: &Dataset,
    guid: impl FnOnce(&Snapshot) -> Option<u64>,
) -> Result<Snapshot, OutOfScope> {
    if !token.raw {
        return Err(OutOfScope::Plaintext);
    }
    if token.redacted {
        return Err(OutOfScope::Redacted);
    }
    let snapshot = Snapshot::new(&token.to_name)
        .ok()
        .filter(|snapshot| snapshot.dataset() == *scope)
        .ok_or_else(|| OutOfScope::Elsewhere {
            named: token.to_name.clone(),
            scope: scope.to_string(),
        })?;
    if guid(&snapshot) != Some(token.to_guid) {
        return Err(OutOfScope::Guid {
            snapshot: snapshot.to_string(),
            said: token.to_guid,
        });
    }
    Ok(snapshot)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, proptest};

    use super::{Header, Malformed, OutOfScope, Token, header, read, scoped};
    use crate::answer::Unread;
    use crate::names::Dataset;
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

    /// Verifies: REQ-ZFS-15. Technique: decision-table. Oracle: specification.
    ///
    /// A token resumes only a raw, unredacted send of a snapshot of the
    /// dataset served, of the GUID that snapshot has: each rule refused by
    /// itself, and all met taken (M10.40's breaker "a plaintext token").
    #[test]
    fn a_token_is_taken_only_for_a_raw_send_of_a_snapshot_the_sender_serves() {
        let scope = Dataset::new("data/vm").expect("a dataset");
        let token = read(&list()).expect("read");
        assert_eq!(
            scoped(&token, &scope, |_| Some(7))
                .map(|s| s.to_string())
                .as_deref(),
            Ok("data/vm@atomos-2")
        );
        let plaintext = Token {
            raw: false,
            ..token.clone()
        };
        assert_eq!(
            scoped(&plaintext, &scope, |_| Some(7)),
            Err(OutOfScope::Plaintext)
        );
        let redacted = Token {
            redacted: true,
            ..token.clone()
        };
        assert_eq!(
            scoped(&redacted, &scope, |_| Some(7)),
            Err(OutOfScope::Redacted)
        );
        for elsewhere in [
            "data/other@atomos-2",
            "data/vm/child@a",
            "data/vm",
            "data/vm#a",
        ] {
            let other = Token {
                to_name: elsewhere.to_owned(),
                ..token.clone()
            };
            assert!(
                matches!(
                    scoped(&other, &scope, |_| Some(7)),
                    Err(OutOfScope::Elsewhere { .. })
                ),
                "{elsewhere}"
            );
        }
        assert_eq!(
            scoped(&token, &scope, |_| Some(8)),
            Err(OutOfScope::Guid {
                snapshot: "data/vm@atomos-2".to_owned(),
                said: 7
            })
        );
        assert!(matches!(
            scoped(&token, &scope, |_| None),
            Err(OutOfScope::Guid { .. })
        ));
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
    }
}

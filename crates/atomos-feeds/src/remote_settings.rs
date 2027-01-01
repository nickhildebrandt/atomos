// SPDX-License-Identifier: Apache-2.0

//! Mozilla's Remote Settings changesets, the form Mozilla publishes the
//! revocations of its root program in -- CRLite's filters and OneCRL
//! (D-20261227-1555-6; roadmap M4.270) -- read, and taken only as
//! Firefox takes them: signed by Mozilla, never older than the changeset
//! held, never of a moment yet to come, each attachment the one its signed
//! record names.
//!
//! A changeset is what a collection's `changeset` endpoint answers
//! (Mozilla's `remote-settings` server, `kinto-remote-settings`): an object
//! of the collection's moment, `timestamp`, in milliseconds since 1970; its
//! `metadata`, whose `signatures` are autograph's, each a base64url
//! signature and the URL of its signer's chain (`x5u`); and its records,
//! `changes`, each an object with an `id` and a `last_modified`. [`read`]
//! reads one whole -- every record of the collection, as the endpoint
//! answers without `_since`: a deleted record's tombstone is a changeset
//! read against another, which the reader refuses, so that what is taken
//! is the whole collection the signature covers. It is strict on what it
//! uses and open to the rest: a member it does not read passes, and stays
//! in its record as it was. The bytes are bounded ([`HEAVIEST`]), their
//! nesting by the canonical form's own bound, and every number is an
//! integer JSON carries exactly, which the signed text needs.
//!
//! [`verify`] takes a changeset of a [`Collection`] only where one of its
//! signatures (`mode` `p384ecdsa`, or none said) verifies over the text
//! Firefox signs (`RemoteSettings.worker.mjs`'s `canonicalStringify`,
//! mozilla-central 652e50498933 of 2026-12-27): the canonical JSON Firefox
//! writes ([`atomos_json::canonical::to_ascii_string`]) of an object of
//! the collection's name, `<bucket>/<collection>`, its records sorted by
//! their ids, and its moment as a string -- so that a changeset of one
//! collection is no changeset of another its signer signs -- by
//! `atomos_cryptography::content_signature`, with the chain its `x5u`
//! served, to the root Firefox holds. Then its moment is held to two
//! rules: no older than the moment of the changeset held, so that a copy
//! served late or replayed cannot take back what Mozilla published; and no
//! later than [`SKEW`] past this machine's clock, decision 0147's rule
//! that a moment of the future dates nothing -- a changeset that cannot be
//! dated is not taken, so that no wrong clock orders the changesets after
//! it. A changeset [`Verified`] answers for its records, and for each
//! attachment by the SHA-256 and the size its signed record names.
//!
//! Where the changeset comes from -- the router of a project or Mozilla
//! itself, as the study certificaterevocation has it -- and its chain fetched, are the
//! fetcher's; this module is pure.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::{Duration, SystemTime};

use atomos_cryptography::content_signature::{self, Root, Unverified};
use atomos_json::canonical;
use atomos_json::{Map, Value};

/// The most bytes a changeset may hold: Mozilla's largest collection of
/// its root program, `intermediates`, answered 1.2 MB on 2026-12-28, OneCRL
/// 400 kB and CRLite's 83 kB -- room for each to grow tenfold, and a bound
/// for what a server serves.
pub const HEAVIEST: usize = 16 * 1024 * 1024;

/// The most signatures of the mode Firefox verifies a changeset may name:
/// Mozilla's name two on 2026-12-28, the form naming the collection beside
/// the older one -- room for forms to come, and a bound for the chains a
/// server could name for a machine to fetch and verify.
pub const SIGNATURES: usize = 8;

/// How far past this machine's clock a changeset's moment may lie and still
/// date it (decision 0147): two clocks that keep time are seconds apart.
pub const SKEW: Duration = Duration::from_hours(1);

/// A collection of Mozilla's Remote Settings: its bucket, its name and the
/// signer whose documents it holds, as Firefox names them
/// (`RemoteSecuritySettings.sys.mjs`, mozilla-central 652e50498933).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Collection {
    /// The bucket: `security-state`.
    pub bucket: &'static str,
    /// The collection's name in it.
    pub name: &'static str,
    /// The DNS name its signer's certificate holds.
    pub signer: &'static str,
}

/// Mozilla's revocations of intermediate certificates, OneCRL.
pub const ONECRL: Collection = Collection {
    bucket: "security-state",
    name: "onecrl",
    signer: "onecrl.content-signature.mozilla.org",
};

/// Mozilla's CRLite filters: every revocation of every certificate its
/// root program's issuers log.
pub const CERT_REVOCATIONS: Collection = Collection {
    bucket: "security-state",
    name: "cert-revocations",
    signer: "onecrl.content-signature.mozilla.org",
};

/// A changeset read: its moment, its signatures and its records.
#[derive(Debug, Clone, PartialEq)]
pub struct Changeset {
    /// The collection's moment, in milliseconds since 1970.
    timestamp: u64,
    /// The signatures Firefox would try, in their order.
    signatures: Vec<Signature>,
    /// The records, in the order the changeset holds them.
    records: Vec<Record>,
}

/// One of a changeset's signatures: autograph's, by a signer whose chain
/// its URL serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    /// The URL of the signer's chain, PEM, the signer's certificate first.
    pub x5u: String,
    /// The signature, base64url.
    pub signature: String,
}

/// One record of a changeset: its id, its moment, its attachment where it
/// has one, and the record whole.
#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    /// Its id.
    id: String,
    /// Its moment, in milliseconds since 1970.
    last_modified: u64,
    /// The file it names, where it names one.
    attachment: Option<Attachment>,
    /// The record whole, as it was read.
    members: Map<String, Value>,
}

/// The file a record names: where it is, and the SHA-256 and the size it
/// is held to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attachment {
    /// Its place below the server's attachments' base URL.
    pub location: String,
    /// The SHA-256 of its bytes.
    pub sha256: [u8; 32],
    /// How many bytes it is.
    pub size: u64,
}

impl Changeset {
    /// The collection's moment, in milliseconds since 1970.
    #[must_use]
    pub fn timestamp(&self) -> u64 {
        self.timestamp
    }

    /// Its signatures that Firefox would try, in their order.
    #[must_use]
    pub fn signatures(&self) -> &[Signature] {
        &self.signatures
    }

    /// The URLs of the chains its signatures need, each once, in their
    /// order: what a fetcher fetches before [`verify`].
    #[must_use]
    pub fn chains(&self) -> Vec<&str> {
        let mut seen = BTreeSet::new();
        self.signatures
            .iter()
            .map(|signature| signature.x5u.as_str())
            .filter(|x5u| seen.insert(*x5u))
            .collect()
    }

    /// Its records, in their order.
    #[must_use]
    pub fn records(&self) -> &[Record] {
        &self.records
    }

    /// The text a signature of `collection`'s is taken over: Firefox's
    /// canonical JSON of the collection's name, the records sorted by their
    /// ids' UTF-16 code units, and the moment as a string.
    ///
    /// # Errors
    ///
    /// [`canonical::Error`] where a value has no canonical text, which no
    /// changeset [`read`] holds: every value was read as one of the
    /// canonical form's, and the name and the moment are strings.
    pub fn signed(&self, collection: &Collection) -> Result<String, canonical::Error> {
        let mut records: Vec<&Record> = self.records.iter().collect();
        records.sort_by(|left, right| left.id.encode_utf16().cmp(right.id.encode_utf16()));
        let mut signed = Map::new();
        signed.insert(
            "collection".to_owned(),
            Value::String(format!("{}/{}", collection.bucket, collection.name)),
        );
        signed.insert(
            "data".to_owned(),
            Value::Array(
                records
                    .into_iter()
                    .map(|record| Value::Object(record.members.clone()))
                    .collect(),
            ),
        );
        signed.insert(
            "last_modified".to_owned(),
            Value::String(self.timestamp.to_string()),
        );
        canonical::to_ascii_string(&Value::Object(signed))
    }
}

impl Record {
    /// Its id.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Its moment, in milliseconds since 1970.
    #[must_use]
    pub fn last_modified(&self) -> u64 {
        self.last_modified
    }

    /// The file it names, where it names one.
    #[must_use]
    pub fn attachment(&self) -> Option<&Attachment> {
        self.attachment.as_ref()
    }

    /// The record whole, every member as it was read.
    #[must_use]
    pub fn members(&self) -> &Map<String, Value> {
        &self.members
    }
}

atomos_error::error! {
    /// Why bytes are no changeset; a place is a JSON pointer (RFC 6901) into
    /// the changeset.
    #[derive(Debug)]
    pub enum Unread {
        /// More bytes than [`HEAVIEST`].
        #[error("the changeset is {size} bytes, more than the {HEAVIEST} a changeset may be")]
        Heavy {
            /// How many bytes it is.
            size: usize,
        },
        /// No JSON, or JSON of values the signed text cannot hold: a number
        /// with a fraction, an integer beyond 2^53 - 1, a member named twice, a
        /// nesting too deep.
        #[error("the changeset is no JSON of exact values")]
        Json(#[source] canonical::Error),
        /// A member it reads is missing, or not of its kind.
        #[error("the changeset's {pointer} is not {what}")]
        Member {
            /// Where, a JSON pointer.
            pointer: String,
            /// What it must be.
            what: &'static str,
        },
        /// A record deleted: a tombstone, which only a changeset read against
        /// another holds.
        #[error(
            "the changeset's record {pointer} is deleted: a changeset read whole holds no \
             tombstone"
        )]
        Deleted {
            /// Where, a JSON pointer.
            pointer: String,
        },
        /// More signatures of the mode Firefox verifies than [`SIGNATURES`].
        #[error(
            "the changeset names {count} signatures of the mode p384ecdsa, more than the \
             {SIGNATURES} a changeset may name"
        )]
        Signatures {
            /// How many it names.
            count: usize,
        },
        /// Two records of one id.
        #[error("the changeset holds two records of the id {id:?}, the second at {pointer}")]
        Twice {
            /// The id.
            id: String,
            /// Where the second is, a JSON pointer.
            pointer: String,
        },
    }
}

/// `bytes` read as a changeset, whole.
///
/// # Errors
///
/// [`Unread`], the first thing that is not a changeset's.
pub fn read(bytes: &[u8]) -> Result<Changeset, Unread> {
    if bytes.len() > HEAVIEST {
        return Err(Unread::Heavy { size: bytes.len() });
    }
    let read = canonical::value_of(bytes).map_err(Unread::Json)?;
    let changeset = object(&read, "")?;
    let timestamp = count(changeset.get("timestamp"), "/timestamp")?;
    let metadata = object_at(changeset.get("metadata"), "/metadata")?;
    let listed = list(metadata.get("signatures"), "/metadata/signatures", 1)?;
    let mut signatures = Vec::new();
    for (index, entry) in listed.iter().enumerate() {
        let pointer = format!("/metadata/signatures/{index}");
        let entry = object(entry, &pointer)?;
        // Firefox passes over a signature of another mode, whatever else it
        // holds: a mode to come is no refusal of the changeset.
        match entry.get("mode") {
            None => {}
            Some(Value::String(mode)) if mode == "p384ecdsa" => {}
            Some(Value::String(_)) => continue,
            Some(_) => {
                return Err(Unread::Member {
                    pointer: format!("{pointer}/mode"),
                    what: "a string",
                });
            }
        }
        signatures.push(Signature {
            x5u: text(entry.get("x5u"), &format!("{pointer}/x5u"))?.to_owned(),
            signature: text(entry.get("signature"), &format!("{pointer}/signature"))?.to_owned(),
        });
    }
    if signatures.len() > SIGNATURES {
        return Err(Unread::Signatures {
            count: signatures.len(),
        });
    }
    let mut ids = BTreeSet::new();
    let mut records = Vec::new();
    for (index, member) in list(changeset.get("changes"), "/changes", 0)?
        .iter()
        .enumerate()
    {
        let pointer = format!("/changes/{index}");
        let record = object(member, &pointer)?;
        match record.get("deleted") {
            None | Some(Value::Bool(false)) => {}
            Some(Value::Bool(true)) => return Err(Unread::Deleted { pointer }),
            Some(_) => {
                return Err(Unread::Member {
                    pointer: format!("{pointer}/deleted"),
                    what: "a boolean",
                });
            }
        }
        let id = text(record.get("id"), &format!("{pointer}/id"))?.to_owned();
        if !ids.insert(id.clone()) {
            return Err(Unread::Twice { id, pointer });
        }
        let last_modified = count(
            record.get("last_modified"),
            &format!("{pointer}/last_modified"),
        )?;
        let attachment = match record.get("attachment") {
            None => None,
            Some(attachment) => Some(attached(attachment, &format!("{pointer}/attachment"))?),
        };
        records.push(Record {
            id,
            last_modified,
            attachment,
            members: record.clone(),
        });
    }
    Ok(Changeset {
        timestamp,
        signatures,
        records,
    })
}

/// The attachment `value` names, at `pointer`.
fn attached(value: &Value, pointer: &str) -> Result<Attachment, Unread> {
    let attachment = object(value, pointer)?;
    let location = text(attachment.get("location"), &format!("{pointer}/location"))?.to_owned();
    let hash = text(attachment.get("hash"), &format!("{pointer}/hash"))?;
    // Lowercase alone, as Remote Settings writes it.
    let sha256 = atomos_hexadecimal::decode::<[u8; 32]>(hash).map_err(|_| Unread::Member {
        pointer: format!("{pointer}/hash"),
        what: "a SHA-256 in lowercase hexadecimal",
    })?;
    let size = count(attachment.get("size"), &format!("{pointer}/size"))?;
    Ok(Attachment {
        location,
        sha256,
        size,
    })
}

/// `value` as an object, at `pointer`.
fn object<'a>(value: &'a Value, pointer: &str) -> Result<&'a Map<String, Value>, Unread> {
    value.as_object().ok_or_else(|| Unread::Member {
        pointer: whole(pointer),
        what: "an object",
    })
}

/// The member `value`, at `pointer`, as an object.
fn object_at<'a>(
    value: Option<&'a Value>,
    pointer: &str,
) -> Result<&'a Map<String, Value>, Unread> {
    value
        .and_then(Value::as_object)
        .ok_or_else(|| Unread::Member {
            pointer: pointer.to_owned(),
            what: "an object",
        })
}

/// The member `value`, at `pointer`, as a list of `least` items or more:
/// none or one.
fn list<'a>(value: Option<&'a Value>, pointer: &str, least: usize) -> Result<&'a [Value], Unread> {
    match value {
        Some(Value::Array(items)) if items.len() >= least => Ok(items),
        _ => Err(Unread::Member {
            pointer: pointer.to_owned(),
            what: if least == 0 {
                "a list"
            } else {
                "a list of one item at least"
            },
        }),
    }
}

/// The member `value`, at `pointer`, as a string.
fn text<'a>(value: Option<&'a Value>, pointer: &str) -> Result<&'a str, Unread> {
    value.and_then(Value::as_str).ok_or_else(|| Unread::Member {
        pointer: pointer.to_owned(),
        what: "a string",
    })
}

/// The member `value`, at `pointer`, as an integer of nought or more.
fn count(value: Option<&Value>, pointer: &str) -> Result<u64, Unread> {
    value.and_then(Value::as_u64).ok_or_else(|| Unread::Member {
        pointer: pointer.to_owned(),
        what: "an integer of nought or more",
    })
}

/// The JSON pointer of the whole document, which RFC 6901 writes as no
/// text at all, said as a person reads it.
fn whole(pointer: &str) -> String {
    if pointer.is_empty() {
        "top-level value".to_owned()
    } else {
        pointer.to_owned()
    }
}

/// A changeset taken: Mozilla's, of its collection, no older than the one
/// held and of a moment past.
#[derive(Debug, Clone, PartialEq)]
pub struct Verified {
    /// The changeset taken.
    changeset: Changeset,
    /// The address of the chain its signature verified with.
    x5u: String,
}

atomos_error::error! {
    /// Why a changeset is not taken.
    #[derive(Debug)]
    pub enum Untaken {
        /// The text the signatures are over is not written: no changeset
        /// [`read`] holds a value without a canonical text.
        #[error("the text the changeset's signatures are over is not written")]
        Unwritten(#[source] canonical::Error),
        /// No signature Firefox would try.
        #[error("the changeset holds no signature of the mode p384ecdsa, the one Firefox verifies")]
        NoSignature,
        /// No signature verifies: each tried, with why.
        #[error("no signature of the changeset is Mozilla's over the {collection} collection: {tried}")]
        Unsigned {
            /// The collection asked, `<bucket>/<name>`.
            collection: String,
            /// Each signature tried, with why it was not taken.
            tried: Tried,
        },
        /// Older than the changeset held.
        #[error(
            "the changeset is of {moment} ms since 1970, older than the {held} of the changeset \
             held: a copy served late or replayed, which would take back what Mozilla published"
        )]
        Older {
            /// Its moment, in milliseconds since 1970.
            moment: u64,
            /// The held changeset's.
            held: u64,
        },
        /// Of a moment more than [`SKEW`] past this machine's clock.
        #[error(
            "the changeset is of {moment} ms since 1970, more than an hour past this machine's \
             clock at {now}: a moment yet to come dates nothing (decision 0147), so this \
             machine's clock or Mozilla's is wrong"
        )]
        Future {
            /// Its moment, in milliseconds since 1970.
            moment: u64,
            /// This machine's clock, in milliseconds since 1970.
            now: u64,
        },
    }
}

/// Each signature tried, by its chain's URL, and why it was not taken.
#[derive(Debug)]
pub struct Tried(pub Vec<(String, Why)>);

/// Why one signature was not taken.
#[derive(Debug)]
pub enum Why {
    /// Its chain was not at hand: the fetcher could not fetch it.
    NoChain,
    /// It does not verify.
    Unverified(Unverified),
}

impl fmt::Display for Tried {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, (x5u, why)) in self.0.iter().enumerate() {
            if index > 0 {
                formatter.write_str("; ")?;
            }
            match why {
                Why::NoChain => write!(formatter, "{x5u}: its chain is not at hand")?,
                Why::Unverified(unverified) => {
                    write!(formatter, "{x5u}: {}", atomos_error::said(unverified))?;
                }
            }
        }
        Ok(())
    }
}

/// `changeset` taken as `collection`'s where a signature of it verifies
/// with its chain of `chains` -- each by its URL, PEM as the URL served it
/// -- to `root` at `now`, its moment no older than `held`'s, the moment of
/// the changeset held, in milliseconds since 1970, and no more than
/// [`SKEW`] past `now`.
///
/// # Errors
///
/// [`Untaken`]: no signature verifies, or the moment is older or of the
/// future -- said only once a signature verified, so that every moment a
/// refusal names is Mozilla's.
pub fn verify(
    changeset: Changeset,
    collection: &Collection,
    chains: &BTreeMap<String, Vec<u8>>,
    root: &Root,
    held: Option<u64>,
    now: SystemTime,
) -> Result<Verified, Untaken> {
    if changeset.signatures.is_empty() {
        return Err(Untaken::NoSignature);
    }
    let now_milliseconds = milliseconds(now);
    let at = i64::try_from(now_milliseconds / 1000).unwrap_or(i64::MAX);
    let signed = changeset.signed(collection).map_err(Untaken::Unwritten)?;
    let mut tried = Vec::new();
    let mut verified = None;
    for signature in &changeset.signatures {
        let why = match chains.get(&signature.x5u) {
            None => Why::NoChain,
            Some(chain) => match content_signature::verify(
                signed.as_bytes(),
                &signature.signature,
                chain,
                collection.signer,
                root,
                at,
            ) {
                Ok(()) => {
                    verified = Some(signature.x5u.clone());
                    break;
                }
                Err(unverified) => Why::Unverified(unverified),
            },
        };
        tried.push((signature.x5u.clone(), why));
    }
    let Some(x5u) = verified else {
        return Err(Untaken::Unsigned {
            collection: format!("{}/{}", collection.bucket, collection.name),
            tried: Tried(tried),
        });
    };
    let moment = changeset.timestamp;
    let skew = u64::try_from(SKEW.as_millis()).unwrap_or(u64::MAX);
    if moment > now_milliseconds.saturating_add(skew) {
        return Err(Untaken::Future {
            moment,
            now: now_milliseconds,
        });
    }
    if let Some(held) = held.filter(|held| moment < *held) {
        return Err(Untaken::Older { moment, held });
    }
    Ok(Verified { changeset, x5u })
}

/// `moment` in milliseconds since 1970; nought before.
fn milliseconds(moment: SystemTime) -> u64 {
    moment
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        })
}

atomos_error::error! {
    /// Why an attachment is not the one its signed record names.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unmatched {
        /// No record of the id.
        #[error("the changeset holds no record of the id {id:?}")]
        NoRecord {
            /// The id asked.
            id: String,
        },
        /// The record names no attachment.
        #[error("the record {id:?} names no attachment")]
        NoAttachment {
            /// The record's id.
            id: String,
        },
        /// Another size than the record's.
        #[error(
            "the attachment of the record {id:?} is {found} bytes, not the {named} its record names"
        )]
        Size {
            /// The record's id.
            id: String,
            /// The size the record names.
            named: u64,
            /// The size of the bytes.
            found: u64,
        },
        /// Another SHA-256 than the record's.
        #[error(
            "the attachment of the record {id:?} is not the file its record names: its SHA-256 differs"
        )]
        Digest {
            /// The record's id.
            id: String,
        },
    }
}

impl Verified {
    /// The changeset taken.
    #[must_use]
    pub fn changeset(&self) -> &Changeset {
        &self.changeset
    }

    /// The address of the chain its signature verified with: the one
    /// chain of its signatures' worth keeping.
    #[must_use]
    pub fn x5u(&self) -> &str {
        &self.x5u
    }

    /// The record `id`, where `bytes` are the attachment its signed record
    /// names: as many bytes, of its SHA-256.
    ///
    /// # Errors
    ///
    /// [`Unmatched`] where there is no such record, it names no attachment,
    /// or `bytes` are another size or of another SHA-256.
    pub fn attachment(&self, id: &str, bytes: &[u8]) -> Result<&Record, Unmatched> {
        let record = self
            .changeset
            .records
            .iter()
            .find(|record| record.id == id)
            .ok_or_else(|| Unmatched::NoRecord { id: id.to_owned() })?;
        let attachment = record
            .attachment
            .as_ref()
            .ok_or_else(|| Unmatched::NoAttachment { id: id.to_owned() })?;
        let found = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if found != attachment.size {
            return Err(Unmatched::Size {
                id: id.to_owned(),
                named: attachment.size,
                found,
            });
        }
        if atomos_cryptography::digest::content(bytes) != attachment.sha256 {
            return Err(Unmatched::Digest { id: id.to_owned() });
        }
        Ok(record)
    }
}

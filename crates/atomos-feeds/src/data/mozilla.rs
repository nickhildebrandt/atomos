// SPDX-License-Identifier: Apache-2.0

//! What the machine takes of Mozilla's two collections once their
//! signatures hold ([`crate::remote_settings::verify`]), and the list it
//! writes of them (decision 0415 item 1): CRLite's filters of the
//! [`CHANNEL`] Firefox asks -- its newest full filter and the deltas that
//! follow it, each the child of the one before -- and OneCRL's revoked
//! intermediates as the two tables of digests the one reader searches
//! ([`atomos_revocation::list`]).
//!
//! Where each file is: Mozilla's addresses ([`changeset`],
//! [`attachment`]), which a machine outside any project and a project's
//! router ask; and the names the set keeps them under
//! ([`changeset_name`], [`chain_name`], [`attachment_name`]), the files
//! byte for byte as Mozilla served them -- the names a router's set is
//! served by, which its machines ask.

use std::collections::BTreeMap;

use atomos_cryptography::tls::revocation::Moment;
use atomos_json::Value;
use atomos_revocation::list::{self, Contents};

use crate::remote_settings::{Attachment, Collection, Record, Unmatched, Verified};

/// CRLite's channel Firefox reads by default and atomos takes: every
/// revocation of every certificate the filters cover (decision 0415 item
/// 1), not the `compat` channel Firefox keeps for its older versions.
pub const CHANNEL: &str = "default";

/// The host Mozilla's Remote Settings answer at: each collection's
/// changeset.
pub const SETTINGS_HOST: &str = "firefox.settings.services.mozilla.com";

/// The host Mozilla serves the collections' attachments from: CRLite's
/// filters.
pub const ATTACHMENTS_HOST: &str = "firefox-settings-attachments.cdn.mozilla.net";

/// The host Mozilla serves its signers' chains from, each signature's
/// `x5u`.
pub const CHAINS_HOST: &str = "content-signature-2.cdn.mozilla.net";

/// The address of `collection`'s changeset at Mozilla: every record of it,
/// read whole (`_expected=0`, as the reader takes it).
#[must_use]
pub fn changeset(collection: &Collection) -> String {
    format!(
        "https://{SETTINGS_HOST}/v1/buckets/{}/collections/{}/changeset?_expected=0",
        collection.bucket, collection.name
    )
}

/// The address of the attachment at `location`, as its signed record names
/// it, at Mozilla's server of attachments: none where `location` is no
/// relative path of the characters Mozilla names its files with.
#[must_use]
pub fn attachment(location: &str) -> Option<String> {
    let plain = location.split('/').all(|part| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    });
    plain.then(|| format!("https://{ATTACHMENTS_HOST}/{location}"))
}

/// The name the set keeps `collection`'s changeset under: `<name>.json`.
#[must_use]
pub fn changeset_name(collection: &Collection) -> String {
    format!("{}.json", collection.name)
}

/// The name the set keeps the chain at `x5u` under: its address's last
/// part, as Mozilla names its chains --
/// `onecrl.content-signature.mozilla.org-2027-02-14-01-15-27.chain` --
/// where that is a plain name a set may hold, of at most [`NAME_MOST`]
/// lower-case letters, digits, `.` and `-`, ending in `.chain`; none for
/// any other address, which a machine asks of no router.
#[must_use]
pub fn chain_name(x5u: &str) -> Option<&str> {
    let rest = x5u.strip_prefix(&format!("https://{CHAINS_HOST}/"))?;
    let name = rest.rsplit('/').next()?;
    let plain = name.len() > ".chain".len()
        && name.len() <= NAME_MOST
        && std::path::Path::new(name)
            .extension()
            .is_some_and(|extension| extension == "chain")
        && name
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b".-".contains(&byte)
        })
        && rest.split('/').all(|part| !part.is_empty() && part != "..");
    plain.then_some(name)
}

/// The most characters a name of the set may have
/// ([`crate::data::set::Staged::write`]).
pub const NAME_MOST: usize = 64;

/// The name the set keeps an attachment under: the first half of its
/// signed SHA-256 in lowercase hexadecimal, `.attachment` after it -- a
/// name a set may hold; the file it names is held to the whole SHA-256
/// its record signs whenever it is read.
#[must_use]
pub fn attachment_name(sha256: &[u8; 32]) -> String {
    format!("{}.attachment", atomos_hexadecimal::encode(&sha256[..16]))
}

atomos_error::error! {
    /// Why CRLite's changeset names no filters to take.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unchained {
        /// No full filter of the channel.
        #[error("CRLite's changeset holds no full filter of the channel {CHANNEL:?}")]
        NoFull,
        /// A filter of the channel whose description is not read.
        #[error(
            "CRLite's record {id:?} of the channel {CHANNEL:?} does not say {member} as Firefox reads it"
        )]
        Member {
            /// The record's id.
            id: String,
            /// The member.
            member: &'static str,
        },
        /// Two full filters of one moment, or two deltas of one parent: which is
        /// the chain is not said.
        #[error(
            "CRLite's records {first:?} and {second:?} of the channel {CHANNEL:?} both follow \
             {after}: the chain of filters forks"
        )]
        Fork {
            /// The first record.
            first: String,
            /// The second.
            second: String,
            /// What both follow: a moment or a record.
            after: String,
        },
    }
}

/// A filter taken: its signed record, and the attachment the record names.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Filter<'a> {
    /// Its record.
    pub record: &'a Record,
    /// The file its record names.
    pub attachment: &'a Attachment,
}

/// A filter of the channel as its record describes it.
#[derive(Debug, Clone, Copy)]
struct Described<'a> {
    /// The filter.
    filter: Filter<'a>,
    /// Whether it is a delta.
    incremental: bool,
    /// The record it follows, a delta's.
    parent: Option<&'a str>,
    /// The moment of its data, in milliseconds since 1970.
    effective: u64,
}

/// `record` described, where it is of the channel; an error where one of
/// the channel is not described as Firefox reads it.
fn described(record: &Record) -> Result<Option<Described<'_>>, Unchained> {
    let members = record.members();
    if members.get("channel").and_then(Value::as_str) != Some(CHANNEL) {
        return Ok(None);
    }
    let unread = |member| Unchained::Member {
        id: record.id().to_owned(),
        member,
    };
    let incremental = members
        .get("incremental")
        .and_then(Value::as_bool)
        .ok_or_else(|| unread("whether it is incremental"))?;
    let effective = members
        .get("effectiveTimestamp")
        .and_then(Value::as_u64)
        .ok_or_else(|| unread("its effective moment"))?;
    let parent = if incremental {
        Some(
            members
                .get("parent")
                .and_then(Value::as_str)
                .ok_or_else(|| unread("its parent"))?,
        )
    } else {
        None
    };
    let attachment = record
        .attachment()
        .ok_or_else(|| unread("its attachment"))?;
    Ok(Some(Described {
        filter: Filter { record, attachment },
        incremental,
        parent,
        effective,
    }))
}

/// The filters of CRLite's `changeset` the machine takes, in the order
/// they are asked: the channel's newest full filter, then each delta whose
/// parent is the filter before it, as Firefox chains them. A delta whose
/// chain does not reach the full filter is not taken.
///
/// # Errors
///
/// [`Unchained`] where the channel holds no full filter, a record of it is
/// not described as Firefox reads it, or the chain forks.
pub fn filters(changeset: &Verified) -> Result<Vec<Filter<'_>>, Unchained> {
    let mut channel = Vec::new();
    for record in changeset.changeset().records() {
        if let Some(filter) = described(record)? {
            channel.push(filter);
        }
    }
    let mut fulls: Vec<&Described<'_>> = channel
        .iter()
        .filter(|filter| !filter.incremental)
        .collect();
    fulls.sort_by_key(|filter| filter.effective);
    let full = fulls.pop().ok_or(Unchained::NoFull)?;
    if let Some(twin) = fulls.last().filter(|twin| twin.effective == full.effective) {
        return Err(Unchained::Fork {
            first: twin.filter.record.id().to_owned(),
            second: full.filter.record.id().to_owned(),
            after: format!("the moment {}", full.effective),
        });
    }
    let mut children: BTreeMap<&str, &Described<'_>> = BTreeMap::new();
    for delta in channel.iter().filter(|filter| filter.incremental) {
        let parent = delta.parent.unwrap_or_default();
        if let Some(sibling) = children.insert(parent, delta) {
            return Err(Unchained::Fork {
                first: sibling.filter.record.id().to_owned(),
                second: delta.filter.record.id().to_owned(),
                after: format!("the record {parent:?}"),
            });
        }
    }
    let mut chain = vec![full.filter];
    let mut last = full.filter.record.id();
    while let Some(child) = children.remove(last) {
        chain.push(child.filter);
        last = child.filter.record.id();
    }
    Ok(chain)
}

/// OneCRL's entries as the reader searches them: by issuer and serial, and
/// by subject and key -- each the SHA-256 of what Firefox compares -- with
/// the entries not taken counted.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OneCrl {
    /// Of each entry's issuer's DER Name followed by its serial's octets.
    pub issuer_serial: Vec<[u8; 32]>,
    /// Of each entry's subject's DER Name followed by the SHA-256 of its
    /// subject public key info.
    pub subject_and_spki: Vec<[u8; 32]>,
    /// The entries Mozilla holds as not enabled (`"enabled": false`): a
    /// blocking rule switched off, which blocks nothing.
    pub disabled: usize,
    /// The entries that say neither an issuer and a serial nor a subject
    /// and a key's hash in base64, by their ids: passed over, and said.
    pub unread: Vec<String>,
}

/// OneCRL's `changeset` as the reader searches it.
#[must_use]
pub fn onecrl(changeset: &Verified) -> OneCrl {
    let mut taken = OneCrl::default();
    for record in changeset.changeset().records() {
        let members = record.members();
        if members.get("enabled").and_then(Value::as_bool) == Some(false) {
            taken.disabled += 1;
            continue;
        }
        let decoded = |member: &str| {
            members
                .get(member)
                .and_then(Value::as_str)
                .and_then(|text| atomos_cryptography::base64::decode(text).ok())
                .filter(|bytes| !bytes.is_empty())
        };
        match (
            decoded("issuerName"),
            decoded("serialNumber"),
            decoded("subject"),
            decoded("pubKeyHash"),
        ) {
            (Some(mut issuer), Some(serial), _, _) => {
                issuer.extend_from_slice(&serial);
                taken
                    .issuer_serial
                    .push(atomos_cryptography::digest::content(&issuer));
            }
            (_, _, Some(mut subject), Some(key)) if key.len() == 32 => {
                subject.extend_from_slice(&key);
                taken
                    .subject_and_spki
                    .push(atomos_cryptography::digest::content(&subject));
            }
            _ => taken.unread.push(record.id().to_owned()),
        }
    }
    taken
}

atomos_error::error! {
    /// Why no list is written of two changesets taken.
    #[derive(Debug)]
    pub enum Uncompiled {
        /// CRLite's filters are not chained.
        #[error(transparent)]
        Unchained(#[from] Unchained),
        /// A filter's attachment is not at hand.
        #[error("the attachment of CRLite's record {id:?} is not at hand")]
        Missing {
            /// The record's id.
            id: String,
        },
        /// A filter's attachment did not arrive.
        #[error("the attachment of CRLite's record {id:?} did not arrive: {why}")]
        Unfetched {
            /// The record's id.
            id: String,
            /// Why not.
            why: String,
        },
        /// A filter's attachment is not the file its record names.
        #[error(transparent)]
        Unmatched(#[from] Unmatched),
        /// The filters do not read as a list.
        #[error("the list of the filters does not read")]
        Unread(#[from] atomos_revocation::Unread),
    }
}

/// The machine's list of OneCRL's changeset and CRLite's, both taken, with
/// each filter's attachment of `attachments`, by its signed SHA-256, held
/// to its record: its bytes, and the filters it was written of, by their
/// ids.
///
/// # Errors
///
/// [`Uncompiled`] where the filters are not chained, an attachment is
/// missing or not the one its record names, or the list does not read.
pub fn compiled(
    onecrl_changeset: &Verified,
    crlite: &Verified,
    attachments: &BTreeMap<[u8; 32], Vec<u8>>,
) -> Result<Vec<u8>, Uncompiled> {
    let chosen = filters(crlite)?;
    let mut bytes: Vec<&[u8]> = Vec::with_capacity(chosen.len());
    for filter in &chosen {
        let id = filter.record.id();
        let held = attachments
            .get(&filter.attachment.sha256)
            .ok_or_else(|| Uncompiled::Missing { id: id.to_owned() })?;
        crlite.attachment(id, held)?;
        bytes.push(held);
    }
    let entries = onecrl(onecrl_changeset);
    Ok(list::write(&Contents {
        crlite_moment: Moment(crlite.changeset().timestamp()),
        onecrl_moment: Moment(onecrl_changeset.changeset().timestamp()),
        issuer_serial: entries.issuer_serial,
        subject_and_key: entries.subject_and_spki,
        filters: bytes,
    })?)
}

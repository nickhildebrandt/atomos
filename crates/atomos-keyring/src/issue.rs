// SPDX-License-Identifier: Apache-2.0

//! What the keyring issues rather than keeps: the certificates of the
//! machine's servers -- the intermediate's two users, its clock's NTS key
//! exchange (Q-263) and, on a router that carries the intermediate for
//! its clock, its DNS-over-TLS front (decision 0392 point 2 as amended,
//! D-20261231-2226) -- issued afresh at
//! every start from the machine's issuing intermediate its vault holds
//! (Q-485, roadmap M4.59), which a build issued from the project's root:
//! the root itself is in no machine's vault; and a router pair's members'
//! certificates, issued the same way from a peers' intermediate the pair's
//! own authority issues at every start (decision 0128). Nothing renewed by
//! hand.
//!
//! The issuing is temporary in the keyring, whose job is custody: atomos
//! CA's host service (roadmap M18.7) takes it over where the project's plane
//! runs, and the intermediate's key is born in the machine's TPM, issued
//! against its attestation (roadmap M4.207, which ends the vault-held key
//! for both users); until then it is a key of the machine's vault, which
//! its TPM opens at boot.
//!
//! Issued only where the table gives a server's certificate, or a pair's
//! certificate, to a unit: a machine whose units ask for none of them makes
//! no key for nobody.
//!
//! A pair member's certificate is the one thing issued that is also kept:
//! in the device vault, each time it is issued, so that a vault
//! that no longer holds the pair's authority, or one that does not issue,
//! never leaves the member's DHCP server without the certificate it
//! fails over with (decision 0128, F11). That one, the last issued, is
//! given then, and said as critical until another is issued.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::SystemTime;

use atomos_journal::message::Message;
use atomos_journal::message::keyring::{
    KEYRING_DEVICE_VAULT_WRITE_UNFINISHED, KEYRING_INTERMEDIATE_ISSUED,
    KEYRING_INTERMEDIATE_NOT_ISSUED, KEYRING_PAIR_CERTIFICATE_FROM_BEFORE,
    KEYRING_PAIR_CERTIFICATE_NONE, KEYRING_PAIR_CERTIFICATE_NOT_KEPT,
};
use atomos_journal::{Priority, Said};
use atomos_pki::authority::{Issued as Intermediate, PairAuthority};
use atomos_secret::Buffer;
use atomos_vault::Vault;

use crate::credentials::{Peer, Table};
use crate::device_vault::Kept;
use crate::periods::Periods;

/// What was issued, by the name a table gives it under, and when it is
/// valid.
#[derive(Debug, Default)]
pub struct Issued {
    given: BTreeMap<String, Buffer>,
    validity: Option<Validity>,
    /// Whether a pair member's certificate is the one kept from before, as
    /// another could not be issued.
    kept: bool,
    /// The vault entry of the authority that ends first, of those issued
    /// from.
    ending: Option<String>,
}

/// When what was issued begins and ends, and when the authority it was
/// issued from ends -- the machine's issuing intermediate, or a router
/// pair's authority: in seconds since 1970.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Validity {
    /// When what was issued begins.
    pub begins: i64,
    /// When it ends.
    pub ends: i64,
    /// When the authority ends, which nothing issued again outlives.
    pub authority_ends: i64,
}

impl Issued {
    /// What was issued under `name`, if anything was.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Buffer> {
        self.given.get(name)
    }

    /// Whether nothing was.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.given.is_empty()
    }

    /// When it is valid; nothing where nothing was issued.
    #[must_use]
    pub fn validity(&self) -> Option<Validity> {
        self.validity
    }

    /// Whether the keyring keeps watch over it: something issued, which
    /// ends with its authority, or a pair member's certificate kept from
    /// before, which it issues again at its next look.
    #[must_use]
    pub fn watched(&self) -> bool {
        self.validity.is_some() || self.kept
    }

    /// Whether a pair member is given the certificate kept from before, as
    /// another could not be issued: what the watch issues again at its next
    /// look.
    #[must_use]
    pub fn holds_a_kept_one(&self) -> bool {
        self.kept
    }

    /// The vault entry of the authority that ends first of those it was
    /// issued from -- the machine's issuing intermediate, or a router pair's
    /// authority -- whose end [`Validity::authority_ends`] is; nothing where
    /// nothing was issued.
    #[must_use]
    pub fn ending_authority(&self) -> Option<&str> {
        self.ending.as_deref()
    }

    /// `validity`, of what was issued from the authority in the vault entry
    /// `authority`, taken in: what is valid now lies within it as well.
    fn valid_within(&mut self, validity: Validity, authority: &str) {
        let within = within(self.validity, validity);
        if within.authority_ends == validity.authority_ends
            && self
                .validity
                .is_none_or(|before| before.authority_ends > validity.authority_ends)
        {
            self.ending = Some(authority.to_owned());
        }
        self.validity = Some(within);
    }
}

/// Whether `name` is one the keyring issues rather than finds in a vault:
/// each certificate a table asks for (Q-263, decision 0128).
#[must_use]
pub fn issues(name: &str) -> bool {
    name.starts_with(crate::credentials::ISSUED)
}

atomos_error::error! {
    /// Why a certificate could not be issued, in words for the journal.
    #[derive(Debug)]
    pub enum Error {
        /// The vault holds no issuing intermediate, or no pair's authority, to
        /// issue from.
        #[error(
            "a unit is to be given a certificate of {entry}'s, and the vault holds none to issue it \
             from ({why}): the build of a machine that needs one makes it"
        )]
        Absent {
            /// The entry the authority was to be.
            entry: String,
            /// What the vault said.
            why: atomos_vault::Error,
        },
        /// The authority cannot be read, or cannot issue.
        #[error("{why}")]
        Unissued {
            /// What the authority said.
            why: atomos_pki::authority::Error,
        },
    }
}

/// What `table` asks the keyring to issue, issued from the authorities in
/// `vault`, at `now`, for as long as `periods` say (Q-266): nothing where it
/// asks for nothing.
///
/// # Errors
///
/// [`Error`], in words for the journal: the vault holds no authority to
/// issue from, or one that cannot be read or issue.
pub fn issued(
    table: &Table,
    vault: &Vault,
    now: SystemTime,
    periods: Periods,
) -> Result<Issued, Error> {
    let lasts = periods.lasts();
    let mut issued = Issued::default();
    served(table, vault, now, lasts, &mut issued)?;
    for peer in table.peers() {
        member(&peer, vault, now, lasts, &mut issued)?;
    }
    Ok(issued)
}

/// [`issued`], each part on its own (decision 0128, F11), as the keyring
/// starts: the internal CA's, where it does not issue, given to nobody
/// while each pair member's certificate is issued all the same. What there
/// is to say, each line for the journal with its priority and its message;
/// and each member whose certificate was not issued, with why -- given the
/// one kept the last time once the device vault is placed
/// ([`kept_as_placed`]), which this asks nothing of.
#[must_use]
pub fn issued_at_start(
    table: &Table,
    vault: &Vault,
    now: SystemTime,
    periods: Periods,
) -> (Issued, Vec<Said>, Vec<Unissued>) {
    let lasts = periods.lasts();
    let mut issued = Issued::default();
    let mut said = Vec::new();
    match served(table, vault, now, lasts, &mut issued) {
        Err(error) => said.push((
            Priority::Error,
            &KEYRING_INTERMEDIATE_NOT_ISSUED,
            atomos_error::said(&error),
        )),
        Ok(()) if table.servers().next().is_some() => said.push((
            Priority::Info,
            &KEYRING_INTERMEDIATE_ISSUED,
            "issued the servers' certificates for this boot from the machine's issuing \
             intermediate"
                .to_owned(),
        )),
        Ok(()) => {}
    }
    let unissued = table
        .peers()
        .filter_map(|peer| {
            member(&peer, vault, now, lasts, &mut issued)
                .err()
                .map(|error| Unissued {
                    unit: peer.unit.to_owned(),
                    why: atomos_error::said(&error),
                })
        })
        .collect();
    (issued, said, unissued)
}

/// A router pair member whose certificate was not issued as the keyring
/// started (decision 0128): given the one kept the last time once the
/// device vault is placed, or none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unissued {
    /// The member's unit.
    pub unit: String,
    /// Why it was not issued, said whole.
    pub why: String,
}

/// Whether what the keyring issued as it started, `issued`, is watched from
/// then on: something of it ends ([`Issued::watched`]), or, where the device
/// vault is not placed yet -- `unplaced` --, a pair member was not issued a
/// certificate, `unissued`, and is given the one kept before once it is
/// placed, which the watch issues again once it can (decision 0128 F11).
#[must_use]
pub fn watched_from_the_start(issued: &Issued, unplaced: bool, unissued: &[Unissued]) -> bool {
    issued.watched() || (unplaced && !unissued.is_empty())
}

/// What the keyring does with the device vault `kept` once it is placed,
/// of what [`issued_at_start`] left it: each pair member's certificate in
/// `issued` kept -- one the watch issued since the start among them -- and
/// each member `unissued` and still not issued given the one kept the last
/// time in its place, in `issued`. What there is to say, each line for the
/// journal with its priority and its message: critical where a member is
/// given a kept certificate or none.
pub fn kept_as_placed(
    table: &Table,
    issued: &mut Issued,
    unissued: &[Unissued],
    kept: &mut Kept,
) -> Vec<Said> {
    let mut said = Vec::new();
    for peer in table.peers() {
        let unit = peer.unit;
        let issued_since = entries(&peer)
            .iter()
            .all(|entry| issued.given.contains_key(entry));
        match unissued
            .iter()
            .find(|member| member.unit == unit)
            .filter(|_| !issued_since)
        {
            None => {
                if let Err(failure) = keep_member(&peer, issued, kept) {
                    let (message, line) = unkept(
                        &format!("{unit}'s certificate for its router pair was issued"),
                        &failure,
                    );
                    said.push((Priority::Warning, message, line));
                }
            }
            Some(member) => {
                let (message, line) = given_kept(&peer, unit, kept, issued, &member.why);
                said.push((Priority::Critical, message, line));
            }
        }
    }
    said
}

/// What is said, as a warning, where a pair member's certificate was
/// `issued` -- the clause that says so -- and keeping it failed: kept all
/// the same, and what was left undone
/// ([`crate::device_vault::Failure::is_kept`]); or not kept, and an older one
/// given where a later one cannot be issued -- with the message each is said
/// as.
#[must_use]
pub fn unkept(issued: &str, failure: &crate::device_vault::Failure) -> (&'static Message, String) {
    let why = atomos_error::said(failure);
    if failure.is_kept() {
        (
            &KEYRING_DEVICE_VAULT_WRITE_UNFINISHED,
            format!("{issued} and kept: {why}"),
        )
    } else {
        (
            &KEYRING_PAIR_CERTIFICATE_NOT_KEPT,
            format!(
                "{issued} and could not be kept, and an older one is given where a later one \
                 cannot be issued: {why}"
            ),
        )
    }
}

/// Every pair member's certificate in `issued` kept in `kept`, in place of
/// the ones before, in one write: what the watch does with what it issued
/// again. All are kept or none, so that what is said of it -- kept, or not
/// ([`unkept`]) -- is true of every member.
///
/// # Errors
///
/// What the device vault said: nothing kept then, or, where
/// [`crate::device_vault::Failure::is_kept`], everything kept and only the
/// directory's flush or a mark left undone.
pub fn keep_members(
    table: &Table,
    issued: &Issued,
    kept: &mut Kept,
) -> Result<(), crate::device_vault::Failure> {
    let members: Vec<(String, &Buffer)> = table
        .peers()
        .flat_map(|peer| member_entries(&peer, issued))
        .collect();
    kept.keep(&members)
}

/// The name a pair member's credential `entry` -- an entry the keyring
/// issues, `issued/<unit>/<credential>` -- is kept as in the device vault:
/// `peer_`, then every letter, digit and hyphen as it is and anything else
/// as an underscore and its two hex digits, which no two entries share.
#[must_use]
pub fn kept_as(entry: &str) -> String {
    let issued = entry
        .strip_prefix(crate::credentials::ISSUED)
        .unwrap_or(entry);
    let mut name = String::from(KEPT);
    for byte in issued.bytes() {
        if byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' {
            name.push(char::from(byte));
        } else {
            let _ = write!(name, "_{byte:02x}");
        }
    }
    name
}

/// What the names a pair member's credentials are kept as begin with.
pub const KEPT: &str = "peer_";

/// Whether `entry` is a credential of a router pair member's that `table`
/// names -- its certificate, key or authority: issued, and given from the
/// device vault where it does not issue (decision 0128, F11).
#[must_use]
pub fn of_a_member(table: &Table, entry: &str) -> bool {
    table
        .peers()
        .any(|peer| entries(&peer).iter().any(|named| named == entry))
}

/// The certificate, key and authority of `peer`, as the table gives them.
fn entries(peer: &Peer<'_>) -> [String; 3] {
    [
        peer.certificate.to_owned(),
        peer.key.clone(),
        peer.anchor.clone(),
    ]
}

/// `peer`'s credentials in `issued`, kept in `kept` in one write: the
/// certificate, its key and its authority replaced together or not at all,
/// so that what is kept is always one member's matching set.
fn keep_member(
    peer: &Peer<'_>,
    issued: &Issued,
    kept: &mut Kept,
) -> Result<(), crate::device_vault::Failure> {
    kept.keep(&member_entries(peer, issued))
}

/// `peer`'s credentials in `issued`, each by the name it is kept as.
fn member_entries<'a>(peer: &Peer<'_>, issued: &'a Issued) -> Vec<(String, &'a Buffer)> {
    let entries = entries(peer);
    issued
        .given
        .iter()
        .filter(|(entry, _)| entries.contains(entry))
        .map(|(entry, secret)| (kept_as(entry), secret))
        .collect()
}

/// `peer`'s credentials, which could not be issued for `why`, given from
/// `kept` where it holds them all: what is said of it, as critical, and the
/// message it is an instance of.
fn given_kept(
    peer: &Peer<'_>,
    unit: &str,
    kept: &Kept,
    issued: &mut Issued,
    why: &str,
) -> (&'static Message, String) {
    let found: Option<Vec<(String, Buffer)>> = entries(peer)
        .into_iter()
        .map(|entry| {
            let name = kept_as(&entry);
            kept.holds(&name)
                .then(|| kept.get(&name).ok())
                .flatten()
                .map(|secret| (entry, secret))
        })
        .collect();
    if let Some(found) = found {
        issued.given.extend(found);
        issued.kept = true;
        (
            &KEYRING_PAIR_CERTIFICATE_FROM_BEFORE,
            format!(
                "{unit} is given the certificate for its router pair kept from when it was last \
             issued, as another could not be: {why}. Its partner refuses it once it has ended; \
             another is issued at the keyring's next look"
            ),
        )
    } else {
        (
            &KEYRING_PAIR_CERTIFICATE_NONE,
            format!(
                "{unit} is given no certificate for its router pair: none could be issued ({why}), \
             and none is kept from before. Its partner serves alone; the pair's primary serves \
             without its partner, its standby not at all"
            ),
        )
    }
}

/// Each server's certificate `table` asks for, issued into `issued` from
/// the machine's issuing intermediate its line names, lasting `lasts`
/// seconds and never past the intermediate.
fn served(
    table: &Table,
    vault: &Vault,
    now: SystemTime,
    lasts: i64,
    issued: &mut Issued,
) -> Result<(), Error> {
    let unissued = |why| Error::Unissued { why };
    let bytes = |text: &str| Buffer::from(text.as_bytes());
    let mut given = BTreeMap::new();
    let mut validities = Vec::new();
    for server in table.servers() {
        let entry = vault.get(server.issuing).map_err(|why| Error::Absent {
            entry: server.issuing.to_owned(),
            why,
        })?;
        let issuing = Intermediate::read(entry.expose_secret()).map_err(unissued)?;
        let names: Vec<&str> = server.names.iter().map(String::as_str).collect();
        let certificate = match issuing.server(&names, now, lasts) {
            Ok(certificate) => certificate,
            Err(why) => {
                // One that has ended issues nothing, and is said by the
                // watch every day as one that ends soon is: taken in as
                // what would be valid, given to nobody.
                let at = now
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .ok()
                    .and_then(|since| i64::try_from(since.as_secs()).ok())
                    .unwrap_or_default();
                if issuing.ends() <= at {
                    issued.valid_within(
                        Validity {
                            begins: issuing.begins(),
                            ends: issuing.ends(),
                            authority_ends: issuing.ends(),
                        },
                        server.issuing,
                    );
                }
                return Err(unissued(why));
            }
        };
        given.insert(
            server.certificate.to_owned(),
            bytes(certificate.certificate()),
        );
        given.insert(server.key, bytes(certificate.key().expose_secret()));
        validities.push((
            Validity {
                begins: certificate.begins(),
                ends: certificate.ends(),
                authority_ends: issuing.ends(),
            },
            server.issuing,
        ));
    }
    // Given all or none: a server is given no certificate beside a key of
    // another.
    issued.given.extend(given);
    for (validity, authority) in validities {
        issued.valid_within(validity, authority);
    }
    Ok(())
}

/// A pair member's certificate (decision 0128), issued into `issued` from a
/// peers' intermediate its pair's authority issues just now: a root of its
/// own, which no other machine's certificate chains to.
fn member(
    peer: &Peer<'_>,
    vault: &Vault,
    now: SystemTime,
    lasts: i64,
    issued: &mut Issued,
) -> Result<(), Error> {
    let unissued = |why| Error::Unissued { why };
    let bytes = |text: &str| Buffer::from(text.as_bytes());
    let entry = vault.get(peer.authority).map_err(|why| Error::Absent {
        entry: peer.authority.to_owned(),
        why,
    })?;
    let authority = PairAuthority::read(entry.expose_secret()).map_err(unissued)?;
    let peers = authority.peers_lasting(now, lasts).map_err(unissued)?;
    let names: Vec<&str> = peer.names.iter().map(String::as_str).collect();
    let issued_member = peers.peer(&names, now).map_err(unissued)?;
    let anchor = bytes(&authority.certificate().map_err(unissued)?);
    let validity = Validity {
        begins: peers.begins(),
        ends: peers.ends(),
        authority_ends: authority.ends().map_err(unissued)?,
    };
    issued.given.extend([
        (
            peer.certificate.to_owned(),
            bytes(issued_member.certificate()),
        ),
        (peer.key.clone(), bytes(issued_member.key().expose_secret())),
        (peer.anchor.clone(), anchor),
    ]);
    issued.valid_within(validity, peer.authority);
    Ok(())
}

/// What lies within both: of `earlier`, where something was issued before,
/// and `these`, the later beginning and each sooner end on its own.
fn within(earlier: Option<Validity>, these: Validity) -> Validity {
    earlier.map_or(these, |earlier| Validity {
        begins: earlier.begins.max(these.begins),
        ends: earlier.ends.min(these.ends),
        authority_ends: earlier.authority_ends.min(these.authority_ends),
    })
}

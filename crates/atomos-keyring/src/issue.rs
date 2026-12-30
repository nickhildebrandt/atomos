// SPDX-License-Identifier: Apache-2.0

//! What the keyring issues rather than keeps (Q-201): the internal CA's
//! servers' intermediate, issued from the root the vault holds afresh at every
//! start -- nothing stored, nothing renewed by hand -- and given, with the
//! root's certificate, to the units the table says may have them; and a
//! router pair's members' certificates, issued the same way from the pair's
//! own authority (decision 0128).
//!
//! Issued only where the table gives one of the CA's names, or a pair's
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
use atomos_secret::Buffer;
use atomos_vault::Vault;
use atomos_vault::authority::{ENTRY, ROOT_CERTIFICATE, Root, SERVERS_CERTIFICATE, SERVERS_KEY};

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
    /// The vault entry of the root that ends first, of those issued from.
    ending: Option<String>,
}

/// When the intermediate issued begins and ends, and when the root it was
/// issued from ends: in seconds since 1970.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Validity {
    /// When the servers' intermediate begins.
    pub begins: i64,
    /// When it ends.
    pub ends: i64,
    /// When the root ends.
    pub root_ends: i64,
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

    /// Whether the keyring keeps watch over it: something issued, whose
    /// root and intermediate end, or a pair member's certificate kept from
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

    /// The vault entry of the root that ends first of those it was issued
    /// from -- the internal CA's, or a router pair's authority -- whose end
    /// [`Validity::root_ends`] is; nothing where nothing was issued.
    #[must_use]
    pub fn ending_root(&self) -> Option<&str> {
        self.ending.as_deref()
    }

    /// `validity`, of what was issued from the root in the vault entry
    /// `root`, taken in: what is valid now lies within it as well.
    fn valid_within(&mut self, validity: Validity, root: &str) {
        let within = within(self.validity, validity);
        if within.root_ends == validity.root_ends
            && self
                .validity
                .is_none_or(|before| before.root_ends > validity.root_ends)
        {
            self.ending = Some(root.to_owned());
        }
        self.validity = Some(within);
    }
}

/// The CA's names, as a table gives them.
const NAMES: [&str; 3] = [ROOT_CERTIFICATE, SERVERS_CERTIFICATE, SERVERS_KEY];

/// Whether `name` is one the keyring issues rather than finds in a vault: the
/// CA's, and each server's certificate a table asks for (Q-263).
#[must_use]
pub fn issues(name: &str) -> bool {
    NAMES.contains(&name) || name.starts_with(crate::credentials::ISSUED)
}

/// Why the internal CA's could not be issued, in words for the journal.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The vault holds no root, or no pair's authority, to issue from.
    #[error(
        "a unit is to be given a certificate of {entry}'s, and the vault holds none to issue it \
         from ({why}): the build of a machine that needs one makes it"
    )]
    Rootless {
        /// The entry the authority was to be.
        entry: String,
        /// What the vault said.
        why: atomos_vault::Error,
    },
    /// The root cannot be read, or cannot issue.
    #[error("{why}")]
    Unissued {
        /// What the authority said.
        why: atomos_vault::authority::Error,
    },
}

/// What `table` asks the keyring to issue, issued from the root in `vault`,
/// at `now`, for as long as `periods` say (Q-266): nothing where it asks
/// for nothing.
///
/// # Errors
///
/// [`Error`], in words for the journal: the vault holds no root, or one
/// that cannot be read or issue.
pub fn issued(
    table: &Table,
    vault: &Vault,
    now: SystemTime,
    periods: Periods,
) -> Result<Issued, Error> {
    let lasts = periods.lasts();
    let mut issued = Issued::default();
    rooted(table, vault, now, lasts, &mut issued)?;
    for peer in table.peers() {
        member(&peer, vault, now, lasts, &mut issued)?;
    }
    Ok(issued)
}

/// [`issued`], each part on its own (decision 0128, F11): the internal
/// CA's, where it does not issue, given to nobody while each pair member's
/// certificate is issued all the same -- and kept in `kept` once it is, or,
/// where it is not, the one kept the last time given in its place. What
/// there is to say, each line for the journal with its priority and its
/// message: critical where a member is given a kept certificate or none.
pub fn issued_or_kept(
    table: &Table,
    vault: &Vault,
    kept: &mut Kept,
    now: SystemTime,
    periods: Periods,
) -> (Issued, Vec<Said>) {
    let lasts = periods.lasts();
    let mut issued = Issued::default();
    let mut said = Vec::new();
    match rooted(table, vault, now, lasts, &mut issued) {
        Err(error) => said.push((
            Priority::Error,
            &KEYRING_INTERMEDIATE_NOT_ISSUED,
            atomos_error::said(&error),
        )),
        Ok(()) if issued.get(SERVERS_CERTIFICATE).is_some() => said.push((
            Priority::Info,
            &KEYRING_INTERMEDIATE_ISSUED,
            "issued the internal CA's servers' intermediate for this boot".to_owned(),
        )),
        Ok(()) => {}
    }
    for peer in table.peers() {
        let unit = peer.unit;
        match member(&peer, vault, now, lasts, &mut issued) {
            Ok(()) => {
                if let Err(failure) = keep_member(&peer, &issued, kept) {
                    let (message, line) = unkept(
                        &format!("{unit}'s certificate for its router pair was issued"),
                        &failure,
                    );
                    said.push((Priority::Warning, message, line));
                }
            }
            Err(error) => {
                let why = atomos_error::said(&error);
                let (message, line) = given_kept(&peer, unit, kept, &mut issued, &why);
                said.push((Priority::Critical, message, line));
            }
        }
    }
    (issued, said)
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

/// The names `peer`'s certificate, key and authority are kept as in the
/// device vault ([`kept_as`]).
#[must_use]
pub fn kept_names(peer: &Peer<'_>) -> [String; 3] {
    entries(peer).map(|entry| kept_as(&entry))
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

/// The internal CA's, issued into `issued` where `table` gives a unit one
/// of its names or a server's certificate.
fn rooted(
    table: &Table,
    vault: &Vault,
    now: SystemTime,
    lasts: i64,
    issued: &mut Issued,
) -> Result<(), Error> {
    let unissued = |why| Error::Unissued { why };
    let bytes = |text: &str| Buffer::from(text.as_bytes());
    // The internal CA's, where a unit is given one of its names or a
    // server's certificate.
    let rooted =
        table.entries_given().any(|name| NAMES.contains(&name)) || table.servers().next().is_some();
    if !rooted {
        return Ok(());
    }
    let entry = vault.get(ENTRY).map_err(|why| Error::Rootless {
        entry: ENTRY.to_owned(),
        why,
    })?;
    let root = Root::read(entry.expose_secret()).map_err(unissued)?;
    let servers = root.servers_lasting(now, lasts).map_err(unissued)?;
    let mut given = BTreeMap::new();
    given.extend([
        (
            ROOT_CERTIFICATE.to_owned(),
            bytes(&root.certificate().map_err(unissued)?),
        ),
        (SERVERS_CERTIFICATE.to_owned(), bytes(servers.certificate())),
        (SERVERS_KEY.to_owned(), bytes(servers.key().expose_secret())),
    ]);
    // Each server's certificate, from the intermediate issued just now,
    // for as long as it lasts.
    for (certificate, key, names) in table.servers() {
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let server = servers.server(&names, now).map_err(unissued)?;
        given.insert(certificate.to_owned(), bytes(server.certificate()));
        given.insert(key, bytes(server.key().expose_secret()));
    }
    issued.given.extend(given);
    issued.valid_within(
        Validity {
            begins: servers.begins(),
            ends: servers.ends(),
            root_ends: root.ends().map_err(unissued)?,
        },
        ENTRY,
    );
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
    let entry = vault.get(peer.authority).map_err(|why| Error::Rootless {
        entry: peer.authority.to_owned(),
        why,
    })?;
    let authority = Root::read(entry.expose_secret()).map_err(unissued)?;
    let peers = authority.peers_lasting(now, lasts).map_err(unissued)?;
    let names: Vec<&str> = peer.names.iter().map(String::as_str).collect();
    let issued_member = peers.peer(&names, now).map_err(unissued)?;
    let anchor = bytes(&authority.certificate().map_err(unissued)?);
    let validity = Validity {
        begins: peers.begins(),
        ends: peers.ends(),
        root_ends: authority.ends().map_err(unissued)?,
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
        root_ends: earlier.root_ends.min(these.root_ends),
    })
}

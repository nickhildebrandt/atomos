// SPDX-License-Identifier: Apache-2.0

//! The support snapshot (research atomos-network-manager, section 4.17
//! item 6; roadmap M21.23): the whole model as one bounded document, for an
//! administrator to hand to whoever helps them -- the program, the plan's
//! digest and machine, every object, the transactions kept with every cause they
//! carried, every connection and the firewall writer's acknowledgement.
//!
//! **No secret can be in it, by construction.** A [`Document`] is made of
//! the model's own types -- its objects, its transactions -- and of the
//! server's view of its connections, each serialised by its type, and none
//! of them holds a secret: the model holds references and facts, never a
//! passphrase or a key. A person's profiles, whose passphrases and keys are
//! written to their files, are no kind of the model's (layer U is the
//! transactions', [`crate::profile::layer`]), and the key of the snapshot's
//! own pseudonyms is drawn into `atomos-secret`'s wiped box, handed to
//! OpenSSL as the HMAC's key, held by no type of the document and dropped
//! once the document is made.
//!
//! **Pseudonymised by default** ([`Form::Pseudonymised`]), as sos's
//! `--clean` does: what names a person or their machine -- a client's
//! address, a hardware address, the name a client gave, the free text an
//! agent said an element's cause in, all a neighbour says of itself (its
//! identifiers, names, descriptions and management addresses) -- is
//! replaced by its pseudonym,
//! `<what>-<16 hexadecimal digits>`, the first 64 bits of the HMAC
//! (RFC 2104, `atomos-cryptography`'s, through OpenSSL) of what it is and
//! its value under a key drawn for the snapshot alone and kept nowhere. One
//! value is one pseudonym throughout a snapshot -- the client of a served
//! lease and of a quarantine is seen to be one --, and two snapshots share
//! none. What is the machine's own -- its links, its addresses and those
//! of its ways out, the routes it learnt -- stays, as support needs it.
//! The full form ([`Form::Full`]) is an administrator's to ask for.
//!
//! **Bounded.** A document holds [`BOUND`] bytes at most: each object is
//! taken, in the order of the keys it is said by -- the pseudonymised
//! ones in the pseudonymised form, so that no object's rank tells a
//! client's address --, where it fits in what is left -- a
//! smaller one after one left out may still be --, and how many of each
//! kind were left out is said ([`Document::omitted`]); the transactions
//! (1,000 at most) and the connections are bounded already.

use std::collections::BTreeMap;
use std::net::IpAddr;

use atomos_cryptography::mac;
use atomos_json::Value;
use serde::Serialize;

use crate::model::{
    EnforcementObject, Key, Kind, Model, NeighbourObject, Object, ServedLeaseObject, Transaction,
};
use crate::server::wire;

/// The most bytes a document holds: half of the 16 MiB systemd's Varlink
/// reads of one message at most (`VARLINK_BUFFER_MAX`, systemd 257's
/// `sd-varlink.c`), so that `varlinkctl` reads it whole with its envelope.
pub const BOUND: usize = 8 * 1024 * 1024;

/// How many bytes of the HMAC a pseudonym keeps: 64 bits, which a model's
/// clients -- 4,096 served leases a network, 4,096 elements a set -- share
/// by chance with a probability below one in 10^9 for a million values.
pub const PSEUDONYM: usize = 8;

/// The bytes of the key a snapshot's pseudonyms are made under: a MAC key
/// of atomos's own, 256 bits.
pub const KEY: usize = atomos_secret::KEY;

/// The forms of the document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Form {
    /// What names a person or their machine replaced by its pseudonym.
    Pseudonymised,
    /// Everything as the model holds it.
    Full,
}

/// A connection, as the snapshot says it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Connection {
    /// Who is on its other end: an account's name, `root`, or a uid.
    pub who: String,
    /// Its uid, as the kernel says it.
    pub uid: u32,
    /// The kinds its stream carries; none where it holds no subscription.
    pub subscribed: Vec<&'static str>,
    /// Whether a call of its waits for a transaction.
    pub waiting: bool,
}

/// The document.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Document {
    /// Its form.
    pub form: Form,
    /// The program, as it says itself.
    pub version: &'static str,
    /// The SHA-256 of the plan the service read, in hexadecimal.
    pub plan: Option<String>,
    /// The machine the plan is for.
    pub machine: String,
    /// The model's generation.
    pub generation: u64,
    /// The model's lineage.
    pub lineage: String,
    /// Every object, as the interface carries it, in the order of their
    /// keys, as many as [`BOUND`] leaves room for.
    pub objects: Vec<Value>,
    /// How many objects of each kind were left out to keep the bound; none
    /// where every object is in.
    pub omitted: BTreeMap<Kind, usize>,
    /// The transactions the model keeps, the latest last.
    pub transactions: Vec<Transaction>,
    /// Every connection, as the round began.
    pub connections: Vec<Connection>,
    /// The latest generation the firewall's writer acknowledged.
    pub acknowledged: Option<u64>,
}

atomos_error::error! {
    /// Why no snapshot could be made.
    #[derive(Debug)]
    pub enum Withheld {
        /// No key could be drawn for its pseudonyms.
        #[error("no key could be drawn for the snapshot's pseudonyms")]
        Randomness(#[source] atomos_cryptography::random::Unavailable),
        /// OpenSSL would not hold the key, or would not make a pseudonym.
        #[error("the snapshot's pseudonyms could not be made")]
        Pseudonym(#[source] mac::Refused),
    }
}

/// The pseudonyms of one snapshot: the HMAC of each value under its key.
pub struct Pseudonyms {
    key: mac::Key,
}

impl std::fmt::Debug for Pseudonyms {
    /// Nothing of the key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Pseudonyms { .. }")
    }
}

impl Pseudonyms {
    /// Pseudonyms under a key drawn from the machine's randomness for
    /// what is secret, held wiped when it goes.
    ///
    /// # Errors
    ///
    /// [`Withheld`]: no randomness, or a key OpenSSL would not hold.
    pub fn drawn() -> Result<Self, Withheld> {
        let mut secret = atomos_secret::Key::default();
        atomos_cryptography::random::private(secret.expose_secret_mut())
            .map_err(Withheld::Randomness)?;
        Self::under(&secret)
    }

    /// Pseudonyms under the key `secret`, of [`KEY`] bytes by its type: a
    /// MAC key of atomos's own.
    ///
    /// # Errors
    ///
    /// [`Withheld::Pseudonym`]: a key OpenSSL would not hold.
    pub fn under(secret: &atomos_secret::Key) -> Result<Self, Withheld> {
        let key = mac::Key::new(secret).map_err(Withheld::Pseudonym)?;
        Ok(Self { key })
    }

    /// The pseudonym of `value`, a `what`: the word, a dash and the
    /// first [`PSEUDONYM`] bytes of the HMAC of the word, a NUL and the
    /// value, in hexadecimal -- so that one value of two kinds is two
    /// pseudonyms.
    ///
    /// # Errors
    ///
    /// [`Withheld::Pseudonym`]: OpenSSL would not make the HMAC.
    pub fn of(&self, what: &str, value: &str) -> Result<String, Withheld> {
        let message = [what.as_bytes(), &[0], value.as_bytes()].concat();
        let kept: [u8; PSEUDONYM] = self
            .key
            .sign_truncated(&message)
            .map_err(Withheld::Pseudonym)?;
        Ok(format!("{what}-{}", atomos_hexadecimal::encode(kept)))
    }
}

/// The word an address is pseudonymised as.
const ADDRESS: &str = "address";

/// The word a hardware address is pseudonymised as.
const HARDWARE: &str = "hardware";

/// The word a name a client gave, or a neighbour's system, is
/// pseudonymised as.
const NAME: &str = "name";

/// The word a neighbour's identifier of any other kind is pseudonymised as.
const IDENTIFIER: &str = "identifier";

/// The word a neighbour's description of its system or port is
/// pseudonymised as.
const DESCRIPTION: &str = "description";

/// The word the free text of an element's cause is pseudonymised as.
const CAUSE: &str = "cause";

/// The subtype of a neighbour's identifier that is a hardware address.
const MAC_ADDRESS: &str = "macAddress";

/// `element`, a prefix as the model writes one, `a.b.c.d/n`, its address
/// pseudonymised and its length kept: a host's element is the pseudonym
/// its address has elsewhere.
fn prefix(pseudonyms: &Pseudonyms, element: &str) -> Result<String, Withheld> {
    let (address, length) = element.rsplit_once('/').unwrap_or((element, "32"));
    Ok(format!("{}/{length}", pseudonyms.of(ADDRESS, address)?))
}

/// The word a neighbour's identifier of `subtype`, shown as `shown`, is
/// pseudonymised as: a hardware address and an IP address as a served
/// lease's are, so that one value is one pseudonym, the rest as an
/// identifier.
fn identified(subtype: &str, shown: &str) -> &'static str {
    if subtype == MAC_ADDRESS {
        HARDWARE
    } else if shown.parse::<IpAddr>().is_ok() {
        ADDRESS
    } else {
        IDENTIFIER
    }
}

/// A neighbour's identifier of `subtype`, shown as `shown`, in octets
/// `octets`: both its pseudonym, of the shown form -- the one a served
/// lease's hardware address and an address are in.
fn identifier(
    pseudonyms: &Pseudonyms,
    subtype: &str,
    (octets, shown): (&mut String, &mut String),
) -> Result<(), Withheld> {
    let pseudonym = pseudonyms.of(identified(subtype, shown), shown)?;
    octets.clone_from(&pseudonym);
    *shown = pseudonym;
    Ok(())
}

/// `text`, where there is one, its pseudonym as a `what`.
fn optional(
    pseudonyms: &Pseudonyms,
    what: &str,
    text: &mut Option<String>,
) -> Result<(), Withheld> {
    if let Some(text) = text {
        *text = pseudonyms.of(what, text)?;
    }
    Ok(())
}

/// The object of `key` as the pseudonymised form says it, with its key:
/// a served lease's client, an element's addresses and cause, all a
/// neighbour said of itself but its subtypes, time to live and
/// capabilities replaced; the rest as it is.
fn pseudonymised(
    pseudonyms: &Pseudonyms,
    key: &Key,
    object: &Object,
) -> Result<(Key, Object), Withheld> {
    let mut object = object.clone();
    let word = match &mut object {
        Object::ServedLease(ServedLeaseObject {
            network,
            address,
            hardware,
            hostname,
            ..
        }) => {
            *address = pseudonyms.of(ADDRESS, address)?;
            *hardware = pseudonyms.of(HARDWARE, hardware)?;
            optional(pseudonyms, NAME, hostname)?;
            format!("{network}/{address}")
        }
        Object::Enforcement(EnforcementObject {
            set,
            element,
            cause,
            ..
        }) => {
            *element = prefix(pseudonyms, element)?;
            *cause = pseudonyms.of(CAUSE, cause)?;
            format!("{set}/{element}")
        }
        Object::Neighbour(NeighbourObject {
            link,
            chassis_subtype,
            chassis_identifier,
            chassis,
            port_subtype,
            port_identifier,
            port,
            port_description,
            system_name,
            system_description,
            management_addresses,
            ..
        }) => {
            identifier(pseudonyms, chassis_subtype, (chassis_identifier, chassis))?;
            identifier(pseudonyms, port_subtype, (port_identifier, port))?;
            optional(pseudonyms, DESCRIPTION, port_description)?;
            optional(pseudonyms, NAME, system_name)?;
            optional(pseudonyms, DESCRIPTION, system_description)?;
            for address in management_addresses {
                *address = pseudonyms.of(ADDRESS, address)?;
            }
            format!(
                "{link}/{chassis_subtype}/{chassis_identifier}/{port_subtype}/{port_identifier}"
            )
        }
        _ => key.1.clone(),
    };
    Ok(((key.0, word), object))
}

/// What the document holds but its objects: the server's part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Served {
    /// The machine the plan is for.
    pub machine: String,
    /// The SHA-256 of the plan the service read, in hexadecimal.
    pub plan: Option<String>,
    /// Every connection, as the round began.
    pub connections: Vec<Connection>,
    /// The latest generation the firewall's writer acknowledged.
    pub acknowledged: Option<u64>,
}

/// The document of `model` and `served`, in the form `pseudonyms` say --
/// pseudonymised under them, whole without them --, of `bound` bytes at
/// most ([`BOUND`] for the service's).
///
/// # Errors
///
/// [`Withheld::Pseudonym`]: OpenSSL would not make a pseudonym.
pub fn document(
    model: &Model,
    served: Served,
    pseudonyms: Option<&Pseudonyms>,
    bound: usize,
) -> Result<Document, Withheld> {
    let mut document = Document {
        form: if pseudonyms.is_some() {
            Form::Pseudonymised
        } else {
            Form::Full
        },
        version: atomos_version::STATED,
        plan: served.plan,
        machine: served.machine,
        generation: model.generation,
        lineage: model.lineage.clone(),
        objects: Vec::new(),
        omitted: BTreeMap::new(),
        transactions: model.history.iter().cloned().collect(),
        connections: served.connections,
        acknowledged: served.acknowledged,
    };
    let mut said: Vec<(Key, Value)> = Vec::with_capacity(model.entries.len());
    for (key, entry) in &model.entries {
        said.push(match pseudonyms {
            Some(pseudonyms) => {
                let (key, object) = pseudonymised(pseudonyms, key, &entry.object)?;
                let wired = wire(&key, entry.generation(), Some(&object));
                (key, wired)
            }
            None => (
                key.clone(),
                wire(key, entry.generation(), Some(&entry.object)),
            ),
        });
    }
    // In the order of the keys said: in the pseudonymised form, of the
    // pseudonymised keys -- the model's own order, which a client's address
    // decides, would tell the clients apart by their objects' ranks.
    said.sort_by(|(one, _), (other, _)| one.cmp(other));
    let mut size = length(&document);
    for (key, wired) in said {
        // An object, and the comma before it where one is in already.
        let added = wired.to_string().len() + usize::from(!document.objects.is_empty());
        if size.saturating_add(added) <= bound {
            size += added;
            document.objects.push(wired);
        } else {
            *document.omitted.entry(key.0).or_default() += 1;
        }
    }
    Ok(document)
}

/// How many bytes `document` is as JSON, with room for how many objects
/// it leaves out of each kind.
fn length(document: &Document) -> usize {
    let room = Kind::ALL
        .iter()
        .map(|kind| format!("\"{}\":{},", kind.word(), usize::MAX).len())
        .sum::<usize>();
    atomos_json::to_string(document)
        .map_or(usize::MAX, |text| text.len())
        .saturating_add(room)
}

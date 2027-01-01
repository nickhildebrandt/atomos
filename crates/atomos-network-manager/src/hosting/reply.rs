// SPDX-License-Identifier: Apache-2.0

//! The one reader of what an engine answers the reconciler: [`read`], a
//! reply to the engine's one call read into the facts it tells, every value
//! held to the bounds the engine itself keeps, or refused whole (roadmap
//! M21.6; fuzzed as `read_engine_reply`).
//!
//! **Where a compromised engine meets the privileged process.** An engine
//! parses what anyone on its link sends; one that was made to run code of
//! that party's choosing can answer the reconciler anything. So nothing it
//! says is taken on trust: a reply is a stream's reply whose one parameter
//! is `facts`, at most [`MOST_FACTS`] of them, each exactly one of a
//! neighbour present or gone, or a PPPoE line's fact, read by the one
//! reader of those ([`crate::engine::sessions`]); a neighbour's key is its identifiers'
//! subtypes, words of the interface's, and their octets in lower-case
//! hexadecimal, 1 to 255 octets each; what it is shown by and what it says
//! of itself are texts of the lengths the engine's reader allows, with no
//! control character and no mark of bidirectional text where the engine
//! shows none; its time to live is 1 to 65,535 seconds; its capabilities
//! words of the interface's, each once; a refusal is the interface's one
//! error with a reason held to the same rules, [`LONGEST_REASON`] bytes at
//! most. A reply that breaks any of it
//! breaks the interface, and the reconciler ends the engine's connection
//! ([`super`]). Which link a fact is of is never read from a reply: it is
//! the link the reconciler served the connection for.

use std::collections::BTreeSet;

use atomos_json::{Map, Value};
use atomos_varlink::message::Reply;

use crate::engine::interface::{
    CAPABILITY_WORDS, CHASSIS_SUBTYPE_WORDS, LONGEST_CALL, PORT_SUBTYPE_WORDS, REFUSED,
};
use crate::engine::lldp::{LONGEST_STRING, MOST_MANAGEMENT_ADDRESSES, may_show};
use crate::engine::neighbours::MOST;
use crate::engine::serve::FRAMES_A_TURN;

/// The most facts one reply tells: an engine tells each neighbour's last
/// change of a turn alone, and a turn reads [`FRAMES_A_TURN`] frames at
/// most -- each changing one neighbour -- and ages out at most every one of
/// the [`MOST`] its table holds.
pub const MOST_FACTS: usize = FRAMES_A_TURN + MOST;

/// The longest form a neighbour's identifier or management address is
/// shown by: an identifier of the longest, 255 octets, in hexadecimal.
pub const LONGEST_SHOWN: usize = 2 * LONGEST_STRING;

/// The longest reason a refusal is read with: what the engine says of the
/// one call it refused, which it reads [`LONGEST_CALL`] bytes of at most,
/// and its words around it.
pub const LONGEST_REASON: usize = 2 * LONGEST_CALL;

/// A neighbour's key (IEEE 802.1AB-2016 clause 6.5, the MSAP identifier),
/// as the engine's interface tells it: each identifier's subtype, a word
/// of the interface's, and its octets in lower-case hexadecimal.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NeighbourKey {
    /// The chassis's identifier's subtype.
    pub chassis_subtype: String,
    /// The chassis's identifier's octets.
    pub chassis_identifier: String,
    /// The port's identifier's subtype.
    pub port_subtype: String,
    /// The port's identifier's octets.
    pub port_identifier: String,
}

/// A neighbour of a link, as its engine tells it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Neighbour {
    /// Its key.
    pub key: NeighbourKey,
    /// Its chassis, as it is shown.
    pub chassis: String,
    /// Its port, as it is shown.
    pub port: String,
    /// How many seconds what it said holds.
    pub time_to_live: u16,
    /// Its port's description.
    pub port_description: Option<String>,
    /// Its system's name.
    pub system_name: Option<String>,
    /// Its system's description.
    pub system_description: Option<String>,
    /// The capabilities it has enabled, where it said them.
    pub capabilities: Option<Vec<String>>,
    /// The addresses it is managed at, as they are shown.
    pub management_addresses: Vec<String>,
}

/// One fact an engine told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Told {
    /// A fact of the PPPoE line dialled over the link (decision 0145).
    Line(atomos_network_pppoe::Fact),
    /// A neighbour heard of, or told otherwise than before.
    Present(Neighbour),
    /// A neighbour gone, by its key.
    Gone(NeighbourKey),
}

atomos_error::error! {
    /// Why a reply breaks the engine's interface.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Broken {
        /// The engine refused its call, saying why.
        #[error("the engine refused its call: {reason}")]
        Refused {
            /// What it said, held to the bounds of a text it shows.
            reason: String,
        },
        /// The reply ends the stream the one call opened.
        #[error("the engine's reply ends the stream of its one call")]
        Ended,
        /// A value of the reply is none the interface allows.
        #[error("the engine's reply breaks its interface at {0}")]
        Value(&'static str),
        /// More facts than one reply tells.
        #[error("the engine's reply tells {0} facts, and one tells {MOST_FACTS} at most")]
        Many(usize),
    }
}

/// What `reply`, an engine's answer to its one call, tells.
///
/// # Errors
///
/// [`Broken`]: the engine's refusal, a reply that ends its stream, too many
/// facts, or a value the interface does not allow, named.
pub fn read(reply: &Reply) -> Result<Vec<Told>, Broken> {
    if let Some(error) = &reply.error {
        if error != REFUSED {
            return Err(Broken::Value("its error"));
        }
        let refusal = only(&reply.parameters, &["reason"], &["reason"], "its refusal")?;
        let reason = refusal
            .get("reason")
            .ok_or(Broken::Value("reason"))
            .and_then(|reason| text(reason, 1..=LONGEST_REASON, false, "reason"))?;
        return Err(Broken::Refused { reason });
    }
    if !reply.continues {
        return Err(Broken::Ended);
    }
    let facts = only(&reply.parameters, &["facts"], &["facts"], "its parameters")?;
    let Some(Value::Array(facts)) = facts.get("facts") else {
        return Err(Broken::Value("facts"));
    };
    if facts.len() > MOST_FACTS {
        return Err(Broken::Many(facts.len()));
    }
    facts.iter().map(fact).collect()
}

/// `value` as an object of `required` fields and those of `allowed` beside
/// them, and no other.
fn only<'a>(
    value: &'a Map<String, Value>,
    required: &[&str],
    allowed: &[&str],
    named: &'static str,
) -> Result<&'a Map<String, Value>, Broken> {
    let known = value.keys().all(|key| allowed.contains(&key.as_str()));
    let whole = required.iter().all(|field| value.contains_key(*field));
    if known && whole {
        Ok(value)
    } else {
        Err(Broken::Value(named))
    }
}

/// `value` as an object.
fn object<'a>(value: &'a Value, named: &'static str) -> Result<&'a Map<String, Value>, Broken> {
    value.as_object().ok_or(Broken::Value(named))
}

/// One fact: exactly one of a neighbour present, a neighbour gone and a
/// line's fact.
fn fact(value: &Value) -> Result<Told, Broken> {
    let fact = object(value, "a fact")?;
    let field = |name: &str| fact.get(name).filter(|_| fact.len() == 1);
    if let Some(present) = field("neighbour") {
        return neighbour(object(present, "a neighbour")?).map(Told::Present);
    }
    if let Some(gone) = field("neighbourGone") {
        let gone = only(
            object(gone, "a neighbour gone")?,
            KEY,
            KEY,
            "a neighbour gone",
        )?;
        return key(gone).map(Told::Gone);
    }
    if let Some(line) = field("line") {
        return crate::engine::sessions::read(line)
            .map(Told::Line)
            .map_err(Broken::Value);
    }
    Err(Broken::Value("a fact"))
}

/// The fields of a neighbour's key.
const KEY: &[&str] = &[
    "chassisSubtype",
    "chassisIdentifier",
    "portSubtype",
    "portIdentifier",
];

/// The fields a neighbour present has beside its key.
const PRESENT: &[&str] = &["chassis", "port", "timeToLive", "managementAddresses"];

/// The fields a neighbour present may have beside them.
const SAID: &[&str] = &[
    "portDescription",
    "systemName",
    "systemDescription",
    "capabilities",
];

/// A neighbour's key, of the fields of `fields`.
fn key(fields: &Map<String, Value>) -> Result<NeighbourKey, Broken> {
    Ok(NeighbourKey {
        chassis_subtype: word(fields, "chassisSubtype", &CHASSIS_SUBTYPE_WORDS)?,
        chassis_identifier: identifier(fields, "chassisIdentifier")?,
        port_subtype: word(fields, "portSubtype", &PORT_SUBTYPE_WORDS)?,
        port_identifier: identifier(fields, "portIdentifier")?,
    })
}

/// The word of `fields`' `name`, one of `words`.
fn word<T>(
    fields: &Map<String, Value>,
    name: &'static str,
    words: &[(T, &str)],
) -> Result<String, Broken> {
    fields
        .get(name)
        .and_then(Value::as_str)
        .filter(|told| words.iter().any(|(_, word)| word == told))
        .map(str::to_owned)
        .ok_or(Broken::Value(name))
}

/// The identifier of `fields`' `name`: 1 to 255 octets in lower-case
/// hexadecimal.
fn identifier(fields: &Map<String, Value>, name: &'static str) -> Result<String, Broken> {
    fields
        .get(name)
        .and_then(Value::as_str)
        .filter(|told| {
            (2..=LONGEST_SHOWN).contains(&told.len())
                && told.len() % 2 == 0
                && told
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
        .map(str::to_owned)
        .ok_or(Broken::Value(name))
}

/// `value` as a text of `lengths` bytes that shows only what may be shown
/// -- lines among it where `lines`.
fn text(
    value: &Value,
    lengths: std::ops::RangeInclusive<usize>,
    lines: bool,
    name: &'static str,
) -> Result<String, Broken> {
    value
        .as_str()
        .filter(|told| {
            lengths.contains(&told.len())
                && told.chars().all(|character| may_show(character, lines))
        })
        .map(str::to_owned)
        .ok_or(Broken::Value(name))
}

/// The text of `fields`' `name`, where it is there: what a neighbour says
/// of itself, 0 to 255 octets, as IEEE 802.1AB-2016 clauses 8.5.5 to 8.5.7
/// allow and the engine's reader keeps -- an unconfigured port's empty
/// description among them.
fn said(fields: &Map<String, Value>, name: &'static str) -> Result<Option<String>, Broken> {
    fields
        .get(name)
        .map(|value| text(value, 0..=LONGEST_STRING, true, name))
        .transpose()
}

/// A neighbour present.
fn neighbour(fields: &Map<String, Value>) -> Result<Neighbour, Broken> {
    let allowed: Vec<&str> = KEY.iter().chain(PRESENT).chain(SAID).copied().collect();
    let required: Vec<&str> = KEY.iter().chain(PRESENT).copied().collect();
    let fields = only(fields, &required, &allowed, "a neighbour")?;
    let shown = |name: &'static str| {
        fields
            .get(name)
            .ok_or(Broken::Value(name))
            .and_then(|value| text(value, 1..=LONGEST_SHOWN, false, name))
    };
    let time_to_live = fields
        .get("timeToLive")
        .and_then(Value::as_u64)
        .and_then(|seconds| u16::try_from(seconds).ok())
        .filter(|seconds| *seconds > 0)
        .ok_or(Broken::Value("timeToLive"))?;
    let capabilities = fields
        .get("capabilities")
        .map(|value| {
            let words = value.as_array().ok_or(Broken::Value("capabilities"))?;
            let told = words
                .iter()
                .map(|word| {
                    word.as_str()
                        .filter(|told| CAPABILITY_WORDS.iter().any(|(_, known)| known == told))
                        .map(str::to_owned)
                        .ok_or(Broken::Value("capabilities"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let distinct: BTreeSet<&String> = told.iter().collect();
            if distinct.len() == told.len() {
                Ok(told)
            } else {
                Err(Broken::Value("capabilities"))
            }
        })
        .transpose()?;
    let addresses = fields
        .get("managementAddresses")
        .and_then(Value::as_array)
        .filter(|addresses| addresses.len() <= MOST_MANAGEMENT_ADDRESSES)
        .ok_or(Broken::Value("managementAddresses"))?
        .iter()
        .map(|address| text(address, 1..=LONGEST_SHOWN, false, "managementAddresses"))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Neighbour {
        key: key(fields)?,
        chassis: shown("chassis")?,
        port: shown("port")?,
        time_to_live,
        port_description: said(fields, "portDescription")?,
        system_name: said(fields, "systemName")?,
        system_description: said(fields, "systemDescription")?,
        capabilities,
        management_addresses: addresses,
    })
}

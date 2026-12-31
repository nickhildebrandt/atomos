// SPDX-License-Identifier: Apache-2.0

//! The three sections of an app profile, each a typed place one block
//! fills (Q-591): what the app may do on the bus ([`BusSection`]), what its
//! confinement holds ([`ConfinementSection`]) and what it may reach of the
//! network ([`NetworkSection`]). One owner a section, one reader for all: a
//! block adds its fields to its section's type and nothing else.
//!
//! A section whose fields are still to come holds none, and reads only as
//! an empty table: a key in it is refused at its line, naming the roadmap
//! row that brings the section's keys ([`Unbuilt`]) -- as the workload
//! core leaves a key to its row -- never read past and never kept for later
//! (decision 0082). An empty section is the closed end: nothing granted.

use std::fmt;

use serde::Deserialize;
use serde::de::{DeserializeSeed, Deserializer, MapAccess, Visitor};

/// What an app may do on the session's and the system's bus: the names it
/// may own, the methods it may call and the peers it may see -- `own`,
/// `call = "interface.member@path"` and `see`, as research
/// `dbus-broker.md` §4.3 has them. Its owner is the broker's policy by unit
/// (roadmap M22.37, its part 3); empty until then: the app owns, calls and
/// sees nothing by its profile.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BusSection {}

/// What holds an app in its confinement: its program, its view of the
/// files, its devices, its sound and capture, its helpers, its kind, its
/// user namespaces and its system calls -- each right with its
/// [`Reason`](crate::Reason) (rulebook R22.14). Its owner is the sandbox
/// (roadmap M22.3, its part 3); empty until then: the app is granted
/// nothing by its profile.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConfinementSection {}

/// What an app declares it reaches of the network, with its reason
/// (rulebook R18.8). Its owner is the apps' network by declaration
/// (roadmap M22.157), which brings its fields; the local network is never
/// among them, as it is a permission the person grants each app and takes
/// back (decision 0274 as amended 2026-12-23, D-20261223-0640-3, block
/// appnetgrant), not a declaration of the profile. Empty until then: the
/// app declares no network.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NetworkSection {}

impl<'de> Deserialize<'de> for BusSection {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(Unbuilt::BUS).map(|()| Self {})
    }
}

impl<'de> Deserialize<'de> for ConfinementSection {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer
            .deserialize_map(Unbuilt::CONFINEMENT)
            .map(|()| Self {})
    }
}

impl<'de> Deserialize<'de> for NetworkSection {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer
            .deserialize_map(Unbuilt::NETWORK)
            .map(|()| Self {})
    }
}

/// A section whose keys a later roadmap row brings: read as a table that
/// holds none, its first key refused at the key itself.
#[derive(Debug, Clone, Copy)]
struct Unbuilt {
    /// The section's key in the profile.
    section: &'static str,
    /// The roadmap row that brings its keys.
    row: &'static str,
    /// What that row brings the section, as a sentence names it after a
    /// comma.
    brings: &'static str,
}

impl Unbuilt {
    /// The bus section's.
    const BUS: Self = Self {
        section: "bus",
        row: "M22.37",
        brings: "`own`, `call` and `see`",
    };

    /// The confinement section's.
    const CONFINEMENT: Self = Self {
        section: "confinement",
        row: "M22.3",
        brings: "`program`, `view`, `devices`, `audio`, `capture`, `helpers`, `kind`, \
               `user_namespaces` and `system_calls`",
    };

    /// The network section's.
    const NETWORK: Self = Self {
        section: "network",
        row: "M22.157",
        brings: "what the app declares it reaches of the network -- never the local network, \
                 which the person grants (decision 0274)",
    };
}

/// What a key of an [`Unbuilt`] section reads as: nothing, since every key
/// is refused as it is read.
enum Never {}

impl<'de> Visitor<'de> for Unbuilt {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "the `{}` section, a table", self.section)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        // The first key is refused where it is written; with none, the
        // section is empty.
        map.next_key_seed(Key(self))
            .map(|key: Option<Never>| key.map_or((), |never| match never {}))
    }
}

/// The key of an [`Unbuilt`] section, refused as it is read, so that the
/// refusal is placed at the key.
struct Key(Unbuilt);

impl<'de> DeserializeSeed<'de> for Key {
    type Value = Never;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Never, D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl Visitor<'_> for Key {
    type Value = Never;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "no key: the `{}` section holds none yet",
            self.0.section
        )
    }

    /// The key read is not said: what an app profile's author wrote there
    /// stays out of the refusal, which says the section and the row that
    /// brings its keys (D-20261225-0413-6); its place says where the key
    /// stands.
    fn visit_str<E: serde::de::Error>(self, _key: &str) -> Result<Never, E> {
        let Unbuilt {
            section,
            row,
            brings,
        } = self.0;
        Err(E::custom(format!(
            "an app profile's `{section}` section takes no key yet: it holds none until roadmap \
             {row} brings its keys, {brings}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;
    use serde::de::value::{Error, MapDeserializer, StrDeserializer};

    use super::{BusSection, ConfinementSection, NetworkSection};

    /// Verifies: REQ-PERM-271. Technique: partition. Oracle: specification.
    ///
    /// Each section as a reader of another format than atomos's YAML has it
    /// refused, in serde's own words around the section's: a value that is
    /// no table, as what the section is; a key that is no text, as what the
    /// section holds; and a key of text, naming the row that brings its
    /// keys -- so that a section says what it takes whoever reads it.
    #[test]
    fn each_section_refuses_what_it_does_not_take_whoever_reads_it() {
        let word = || StrDeserializer::<Error>::new("own");
        let number = || MapDeserializer::<_, Error>::new([(1_u64, 2_u64)].into_iter());
        let text = || MapDeserializer::<_, Error>::new([("own", "x")].into_iter());
        for (section, refused) in [
            (
                "bus",
                [
                    BusSection::deserialize(word()),
                    BusSection::deserialize(number()),
                    BusSection::deserialize(text()),
                ]
                .map(|read| read.map(|_| ())),
            ),
            (
                "confinement",
                [
                    ConfinementSection::deserialize(word()),
                    ConfinementSection::deserialize(number()),
                    ConfinementSection::deserialize(text()),
                ]
                .map(|read| read.map(|_| ())),
            ),
            (
                "network",
                [
                    NetworkSection::deserialize(word()),
                    NetworkSection::deserialize(number()),
                    NetworkSection::deserialize(text()),
                ]
                .map(|read| read.map(|_| ())),
            ),
        ] {
            let [no_table, no_text, a_key] =
                refused.map(|read| read.expect_err("refused").to_string());
            assert_eq!(
                no_table,
                format!("invalid type: string \"own\", expected the `{section}` section, a table")
            );
            assert_eq!(
                no_text,
                format!(
                    "invalid type: integer `1`, expected no key: the `{section}` section holds none yet"
                )
            );
            assert!(
                a_key.starts_with(&format!(
                    "an app profile's `{section}` section takes no key yet: it holds none until \
                     roadmap M22."
                )),
                "{a_key}"
            );
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! Layer U of the model (research atomos-network-manager, sections 4.6,
//! 4.8 and 4.10; roadmap M21.31): the profiles a machine's persons keep,
//! the link each joined one is joined on, and the automatic profile of a
//! wired socket no declared network uses.
//!
//! **Only where persons sit.** A machine has layer U where it has a desktop
//! session (Q-465: derived, never a label). Elsewhere the plan is the whole
//! of what the machine is to be: every change of the layer is refused at
//! T0 ([`Refusal::Unseated`]), and no automatic profile is made -- a socket
//! no declared network uses stays down, by construction.
//!
//! **What the plan declares is left to nobody.** A profile of a wireless
//! network the plan joins, or on a link the plan declares, is refused at
//! T0 ([`crate::profile::admit`]), as is a join on such a link; and the
//! intended state takes nothing of the layer for a link the plan declares
//! ([`crate::intended::intended`]), so that not even a layer T0 never saw
//! changes a declared network or a served one.
//!
//! **The automatic profile** (research section 4.8, NetworkManager's
//! "Wired connection 1"): on a machine where persons sit, every card the
//! kernel has that the plan does not declare is brought up, so that its
//! carrier can be seen; a wired card with a carrier that no profile is
//! joined on is joined by a profile of its own that joins by itself -- a
//! kept wired profile of the card's, where one is kept, else one made for
//! it and kept nowhere ([`Layer::autoconnect`]). Whether a card is wireless
//! the kernel says (`crate::netlink::radios`), never what is joined on it:
//! a wireless card's carrier is its station's association, which outlasts
//! the wireless profile that asked for it leaving, and no wired profile is
//! ever joined on one.
//! The network of an automatic profile is foreign by construction: no
//! network of the plan's, it is never declared the project's own, and
//! `atomos_dhcp::privacy::Proof::of` makes it so only by the server
//! certificate an 802.1X authentication verified (the firewall-profiles
//! rule, decision 0137; roadmap M21.13).

use std::collections::{BTreeMap, BTreeSet};

use atomos_network_plan::{InterfaceName, Plan};
use serde::{Deserialize, Serialize};

use crate::intended::Card;
use crate::profile::{self, Kind, MOST_PROFILES, Owner, Profile, Wired};
use crate::wifi::{rfkill, station};

/// A profile's place in the layer: its owner and its name, as its file is
/// named ([`crate::profile::file_name`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Key {
    /// Whose it is.
    pub owner: Owner,
    /// Its name.
    pub name: String,
}

impl Profile {
    /// Its place in the layer.
    #[must_use]
    pub fn key(&self) -> Key {
        Key {
            owner: self.owner,
            name: self.name.clone(),
        }
    }
}

impl Key {
    /// How a journal line names it: by its owner alone, never by its
    /// name, which a person gave it -- a person for themselves, or an
    /// administrator for everyone -- and is their content (CONTRIBUTING
    /// §12d).
    #[must_use]
    pub fn said(&self) -> String {
        match self.owner {
            Owner::User(uid) => format!("a profile of uid {uid}"),
            Owner::Everyone => "a profile of everyone".to_owned(),
        }
    }
}

impl std::fmt::Display for Key {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.owner {
            Owner::User(uid) => write!(formatter, "the profile {:?} of uid {uid}", self.name),
            Owner::Everyone => write!(formatter, "the profile {:?} of everyone", self.name),
        }
    }
}

/// A change of the layer a person asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// A profile kept: added, or put in place of the one of its key -- one
    /// joined where the new one cannot be is left first.
    Keep(Profile),
    /// The profile of a key forgotten, left first where it is joined.
    Forget(Key),
    /// A profile joined on a link.
    Join {
        /// The profile.
        key: Key,
        /// The link: a wired profile's card, the card a wireless one is
        /// joined with.
        link: InterfaceName,
    },
    /// What is joined on a link left.
    Leave(InterfaceName),
    /// Every radio of a kind blocked by software, or let go (rfkill): the
    /// airplane mode of the desktop's network interface (roadmap M21.31),
    /// Wi-Fi off and on. The reconciler is the one writer of the radios'
    /// soft blocks (research atomos-network-manager, section 4.5).
    Block {
        /// The kind.
        kind: rfkill::Kind,
        /// Whether its radios are to be blocked.
        blocked: bool,
    },
}

atomos_error::error! {
    /// Why a change of the layer is refused at T0, before anything of it is
    /// held.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refusal {
        /// The machine has no desktop session.
        #[error(
            "the machine has no desktop session: its plan is the whole of its network, and no person \
             joins networks of their own on it"
        )]
        Unseated,
        /// The plan declares what the profile joins.
        #[error(transparent)]
        Declared(#[from] profile::Refusal),
        /// The layer holds as many kept profiles as the directory does.
        #[error("{MOST_PROFILES} profiles are kept already, the most the directory holds")]
        Full,
        /// No profile of the key.
        #[error("there is no {0}")]
        Unknown(Key),
        /// A wired profile asked to join another card than its own.
        #[error("{key} joins the card {card}, not {link}")]
        Elsewhere {
            /// The profile.
            key: Key,
            /// Its card.
            card: InterfaceName,
            /// The link it was asked to join.
            link: InterfaceName,
        },
        /// A `WireGuard` client, whose link is made with its keys.
        #[error(
            "{0} is a WireGuard client, whose link is made by the writer of WireGuard's keys (roadmap \
             M21.10), not by a join"
        )]
        Tunnel(Key),
        /// A link another profile is joined on.
        #[error("{by} is joined on {link}: it is left first")]
        Occupied {
            /// The link.
            link: InterfaceName,
            /// The profile joined on it.
            by: Key,
        },
        /// A profile joined already, on another link.
        #[error("{key} is joined on {link} already")]
        Joined {
            /// The profile.
            key: Key,
            /// Where.
            link: InterfaceName,
        },
        /// Nothing joined on the link.
        #[error("nothing is joined on {0}")]
        NotJoined(InterfaceName),
    }
}

/// Layer U: whether persons sit at the machine, their profiles, the link
/// each joined profile is joined on, which of the profiles were made for a
/// card and are kept nowhere, and the soft block a person asked of each
/// kind of radio.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Layer {
    seated: bool,
    profiles: BTreeMap<Key, Profile>,
    joined: BTreeMap<InterfaceName, Key>,
    made: BTreeSet<Key>,
    radios: BTreeMap<rfkill::Kind, bool>,
}

impl Layer {
    /// The layer of a machine where persons sit -- a desktop session -- or
    /// not, holding `profiles`, the ones its directory keeps; none joined.
    #[must_use]
    pub fn new(seated: bool, profiles: impl IntoIterator<Item = Profile>) -> Self {
        Self {
            seated,
            profiles: if seated {
                profiles
                    .into_iter()
                    .map(|profile| (profile.key(), profile))
                    .collect()
            } else {
                BTreeMap::new()
            },
            joined: BTreeMap::new(),
            made: BTreeSet::new(),
            radios: BTreeMap::new(),
        }
    }

    /// The soft block a person asked of each kind of radio: none of a kind
    /// no one asked about.
    #[must_use]
    pub const fn radios(&self) -> &BTreeMap<rfkill::Kind, bool> {
        &self.radios
    }

    /// Whether persons sit at the machine.
    #[must_use]
    pub const fn seated(&self) -> bool {
        self.seated
    }

    /// The profiles, by their keys.
    #[must_use]
    pub const fn profiles(&self) -> &BTreeMap<Key, Profile> {
        &self.profiles
    }

    /// The profile joined on each link.
    #[must_use]
    pub const fn joined(&self) -> &BTreeMap<InterfaceName, Key> {
        &self.joined
    }

    /// Whether the profile of `key` was made for its card and is kept
    /// nowhere.
    #[must_use]
    pub fn made(&self, key: &Key) -> bool {
        self.made.contains(key)
    }

    /// The profile joined on `link`, where one is.
    #[must_use]
    pub fn joined_on(&self, link: &InterfaceName) -> Option<&Profile> {
        self.joined.get(link).and_then(|key| self.profiles.get(key))
    }

    /// The profiles the directory keeps: every one but those made for a
    /// card.
    pub fn kept(&self) -> impl Iterator<Item = &Profile> {
        self.profiles
            .iter()
            .filter(|(key, _)| !self.made.contains(*key))
            .map(|(_, profile)| profile)
    }

    /// The links `key` is joined on.
    fn link_of(&self, key: &Key) -> Option<&InterfaceName> {
        self.joined
            .iter()
            .find(|(_, joined)| *joined == key)
            .map(|(link, _)| link)
    }

    /// T0: why `change` cannot be made to the layer, given `plan`; none
    /// where it can.
    #[must_use]
    pub fn refusal(&self, change: &Change, plan: &Plan) -> Option<Refusal> {
        if !self.seated {
            return Some(Refusal::Unseated);
        }
        let declared = |link: &InterfaceName| plan.links.iter().any(|known| known.name == *link);
        match change {
            Change::Keep(profile) => {
                if let Err(refusal) = profile::admit(profile, plan) {
                    return Some(refusal.into());
                }
                let key = profile.key();
                let new = !self.profiles.contains_key(&key) || self.made.contains(&key);
                (new && self.kept().count() >= MOST_PROFILES).then_some(Refusal::Full)
            }
            Change::Forget(key) => {
                (!self.profiles.contains_key(key)).then(|| Refusal::Unknown(key.clone()))
            }
            Change::Join { key, link } => {
                let Some(profile) = self.profiles.get(key) else {
                    return Some(Refusal::Unknown(key.clone()));
                };
                if declared(link) {
                    return Some(
                        profile::Refusal::DeclaredLink {
                            link: link.word().to_owned(),
                        }
                        .into(),
                    );
                }
                match &profile.kind {
                    Kind::Wired(Wired { card }) if card != link => {
                        return Some(Refusal::Elsewhere {
                            key: key.clone(),
                            card: card.clone(),
                            link: link.clone(),
                        });
                    }
                    Kind::Wireguard(_) => return Some(Refusal::Tunnel(key.clone())),
                    Kind::Wired(_) | Kind::Wlan(_) => {}
                }
                if let Some(by) = self.joined.get(link).filter(|by| *by != key) {
                    return Some(Refusal::Occupied {
                        link: link.clone(),
                        by: by.clone(),
                    });
                }
                self.link_of(key)
                    .filter(|joined| *joined != link)
                    .map(|joined| Refusal::Joined {
                        key: key.clone(),
                        link: joined.clone(),
                    })
            }
            Change::Leave(link) => {
                (!self.joined.contains_key(link)).then(|| Refusal::NotJoined(link.clone()))
            }
            Change::Block { .. } => None,
        }
    }

    /// `change` made, which [`Layer::refusal`] admitted.
    pub fn apply(&mut self, change: Change) {
        match change {
            Change::Keep(mut profile) => {
                let key = profile.key();
                self.made.remove(&key);
                let before = self.profiles.get(&key);
                // What the profile learnt of its network is the service's,
                // not the caller's: kept across a change of the same
                // network, what it proved raised and never lowered.
                if let Some(Kind::Wlan(was)) = before.map(|before| &before.kind)
                    && let Kind::Wlan(wlan) = &mut profile.kind
                    && wlan.ssid == was.ssid
                {
                    wlan.proven = wlan.proven.max(was.proven);
                    wlan.frequencies.clone_from(&was.frequencies);
                }
                // A profile joined where its new form cannot be -- a wired
                // profile's card changed, a wired profile made a wireless
                // one or the other way round, a profile made a tunnel --
                // is left.
                let same_kind = before.is_some_and(|before| {
                    std::mem::discriminant(&before.kind) == std::mem::discriminant(&profile.kind)
                });
                let stays = match &profile.kind {
                    Kind::Wired(Wired { card }) => {
                        self.link_of(&key).is_none_or(|on| same_kind && on == card)
                    }
                    Kind::Wlan(_) => self.link_of(&key).is_none() || same_kind,
                    Kind::Wireguard(_) => self.link_of(&key).is_none(),
                };
                if !stays {
                    self.joined.retain(|_, joined| *joined != key);
                }
                self.profiles.insert(key, profile);
            }
            Change::Forget(key) => {
                self.joined.retain(|_, joined| *joined != key);
                self.made.remove(&key);
                self.profiles.remove(&key);
            }
            Change::Join { key, link } => {
                self.joined.insert(link, key);
            }
            Change::Leave(link) => {
                if let Some(key) = self.joined.remove(&link)
                    && self.made.remove(&key)
                {
                    self.profiles.remove(&key);
                }
            }
            // A word of every kind's is said over each kind's own: airplane
            // mode blocks the Wi-Fi let go before it too.
            Change::Block { kind, blocked } => {
                if kind == rfkill::Kind::All {
                    self.radios.clear();
                }
                self.radios.insert(kind, blocked);
            }
        }
    }

    /// The links joined as a restart kept them taken up again, each where
    /// the layer still holds its profile and could join it there.
    pub fn rejoin(&mut self, joined: impl IntoIterator<Item = (InterfaceName, Key)>, plan: &Plan) {
        for (link, key) in joined {
            let change = Change::Join { key, link };
            if self.refusal(&change, plan).is_none() {
                self.apply(change);
            }
        }
    }

    /// The automatic profiles (the module's rule): on a machine where
    /// persons sit, each wired card of `cards` -- the cards the kernel has
    /// that the plan does not declare, as it says them -- with a carrier
    /// and nothing joined on it joined by the first kept wired
    /// profile of the card's that joins by itself, or else by a profile
    /// made for it; and what is joined on a card the kernel no longer has
    /// left, a profile made for it taken away with it. What changed, in
    /// words, each change once.
    pub fn autoconnect(&mut self, cards: &BTreeMap<InterfaceName, Card>) -> Vec<String> {
        let mut said = Vec::new();
        if !self.seated {
            return said;
        }
        let gone: Vec<InterfaceName> = self
            .joined
            .iter()
            .filter(|(link, key)| {
                !cards.contains_key(*link)
                    && matches!(
                        self.profiles.get(*key),
                        Some(Profile {
                            kind: Kind::Wired(_),
                            ..
                        })
                    )
            })
            .map(|(link, _)| link.clone())
            .collect();
        for link in gone {
            said.push(format!(
                "the card {link} is gone, and what was joined on it is left"
            ));
            self.apply(Change::Leave(link));
        }
        for (card, found) in cards {
            // A wireless card's carrier is its station's association, which
            // a wireless profile asked for: no wired profile is joined on
            // it, though the carrier outlasts the profile's leaving.
            if found.wireless || !found.carrier || self.joined.contains_key(card) {
                continue;
            }
            let kept = self.profiles.iter().find(|(key, profile)| {
                profile.autoconnect
                    && self.link_of(key).is_none()
                    && matches!(&profile.kind, Kind::Wired(Wired { card: own }) if own == card)
            });
            let (key, joined) = if let Some((key, _)) = kept {
                (key.clone(), key.said())
            } else {
                let profile = automatic(card);
                let key = profile.key();
                if self.profiles.contains_key(&key) {
                    // A kept profile of the automatic one's key, of
                    // another network or not joining by itself: the
                    // person's choice, which no automatic one overrides.
                    continue;
                }
                self.profiles.insert(key.clone(), profile);
                self.made.insert(key.clone());
                // Made by the service and named for the card, which the
                // line names already.
                (key, "the profile made for it".to_owned())
            };
            said.push(format!(
                "the card {card} has a carrier, and {joined} is joined on it by itself"
            ));
            self.joined.insert(card.clone(), key);
        }
        said
    }

    /// What `key`'s profile learnt by being joined, as its station tells
    /// it ([`crate::wifi::driver::Driver::profile`]), taken in: whether its
    /// network asks a secret and takes SAE, raised and never lowered, and
    /// the frequencies it was last joined on, as the profile's reader
    /// bounds them. The profile where it changed.
    pub fn learn(&mut self, key: &Key, station: &station::Profile) -> Option<&Profile> {
        let profile = self.profiles.get_mut(key)?;
        let Kind::Wlan(wlan) = &mut profile.kind else {
            return None;
        };
        if wlan.ssid() != station.ssid {
            return None;
        }
        let proven = wlan.proven.max(station.proven);
        let mut frequencies: Vec<u32> = Vec::new();
        for frequency in &station.frequencies {
            if profile::heard_on_a_channel(*frequency) && !frequencies.contains(frequency) {
                frequencies.push(*frequency);
            }
        }
        frequencies.truncate(station::REMEMBERED_FREQUENCIES);
        if proven == wlan.proven && frequencies == wlan.frequencies {
            return None;
        }
        wlan.proven = proven;
        wlan.frequencies = frequencies;
        Some(profile)
    }
}

/// The profile made for `card`, a wired socket no declared network uses:
/// everyone's, named after the card, joining by itself, a client of the
/// network's DHCP.
#[must_use]
pub fn automatic(card: &InterfaceName) -> Profile {
    Profile {
        name: card.word().to_owned(),
        owner: Owner::Everyone,
        autoconnect: true,
        kind: Kind::Wired(Wired { card: card.clone() }),
    }
}

/// A write of the profiles' directory a change of the layer asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stored {
    /// A profile written whole, in place of the one of its key.
    Keep(Profile),
    /// The profile of a key taken away.
    Forget(Key),
}

/// The writes that make a directory keeping `from`'s profiles keep `to`'s:
/// each profile `to` keeps that `from` does not keep as it is, written, and
/// each `from` keeps that `to` does not, taken away -- a profile made for a
/// card neither.
#[must_use]
pub fn stored(from: &Layer, to: &Layer) -> Vec<Stored> {
    let kept: BTreeMap<Key, &Profile> = from
        .kept()
        .map(|profile| (profile.key(), profile))
        .collect();
    let mut writes: Vec<Stored> = to
        .kept()
        .filter(|profile| kept.get(&profile.key()) != Some(profile))
        .cloned()
        .map(Stored::Keep)
        .collect();
    let keeps: BTreeSet<Key> = to.kept().map(Profile::key).collect();
    writes.extend(
        kept.into_keys()
            .filter(|key| !keeps.contains(key))
            .map(Stored::Forget),
    );
    writes
}

/// A link a profile is joined on, as a restart keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RetainedJoin {
    /// The link.
    pub link: InterfaceName,
    /// The profile.
    pub profile: Key,
}

/// An open checkpoint, as a restart keeps it: a restart rolls it back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RetainedCheckpoint {
    /// Its number.
    pub number: u64,
    /// The links joined as it was taken, which its rollback joins again.
    pub joined: Vec<RetainedJoin>,
}

/// What of the layer a restart of the service keeps, beside the model in
/// the file-descriptor store: the links joined, the open checkpoint, and
/// how many checkpoints were taken -- never a profile, which its directory
/// keeps, and so never a secret.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Retained {
    /// The links joined.
    pub joined: Vec<RetainedJoin>,
    /// The open checkpoint.
    pub checkpoint: Option<RetainedCheckpoint>,
    /// How many checkpoints were taken: the next is numbered one higher.
    pub checkpoints: u64,
}

impl Retained {
    /// Whether every profile it names is one a directory can keep: a name
    /// of 1 to [`crate::profile::LONGEST_NAME`] bytes without a control
    /// character, and no more joins than [`MOST_PROFILES`] -- what a kept
    /// model's reader holds it to.
    #[must_use]
    pub fn holds_together(&self) -> bool {
        let joins = |joined: &[RetainedJoin]| {
            joined.len() <= MOST_PROFILES
                && joined.iter().all(|join| {
                    !join.profile.name.is_empty()
                        && join.profile.name.len() <= profile::LONGEST_NAME
                        && !join.profile.name.chars().any(char::is_control)
                })
        };
        joins(&self.joined)
            && self
                .checkpoint
                .as_ref()
                .is_none_or(|checkpoint| joins(&checkpoint.joined))
    }
}

/// The joins of `joined`, as a restart keeps them.
#[must_use]
pub fn retained_joins(joined: &BTreeMap<InterfaceName, Key>) -> Vec<RetainedJoin> {
    joined
        .iter()
        .map(|(link, key)| RetainedJoin {
            link: link.clone(),
            profile: key.clone(),
        })
        .collect()
}

impl Layer {
    /// What a restart kept taken up, into a layer read from the directory:
    /// the links joined again -- those of the checkpoint where one was
    /// open, which the restart rolls back, as nothing changed under it was
    /// written to the directory (RFC 6241 section 8.4 asks as much of a
    /// restart within a confirmation's time). The number of the checkpoint
    /// rolled back, where one was.
    pub fn take_up(&mut self, kept: &Retained, plan: &Plan) -> Option<u64> {
        let (joined, rolled) = match &kept.checkpoint {
            Some(checkpoint) => (&checkpoint.joined, Some(checkpoint.number)),
            None => (&kept.joined, None),
        };
        self.rejoin(
            joined
                .iter()
                .map(|join| (join.link.clone(), join.profile.clone())),
            plan,
        );
        rolled
    }
}

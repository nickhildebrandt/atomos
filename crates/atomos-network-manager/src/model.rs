// SPDX-License-Identifier: Apache-2.0

//! The model the reconciler publishes (research atomos-network-manager,
//! sections 4.6 and 4.7): every object by its kind and key, each with the
//! generation it last changed in, and the transactions that changed them.
//!
//! **A generation per transaction.** [`Model::commit`] takes the objects
//! as a transaction left them -- computed whole, by [`objects`], a pure
//! function of the plan, the intended state, what the kernel has, the
//! facts and the enforcement -- and compares them with those it holds:
//! where any differs, the model's generation goes up by one, and the
//! changes are the [`Delta`] every subscriber is sent, whole objects and
//! the keys taken away. An agent that applies the latest object it saw for
//! each key is right whatever it missed (Kubernetes' level-triggered rule).
//!
//! **What explains an object.** Each object keeps the generations of the
//! last [`CAUSES`] transactions that changed it; the model keeps the last
//! [`HISTORY`] transactions, each with its cause, when it was committed,
//! and what came of it. `Explain` reads both.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::net::Ipv4Addr;

use atomos_ip_address::Prefix;
use atomos_netlink::route::{KernelKind, Observed};
use atomos_network_plan::{Addressing, InterfaceName, LinkKind, Plan};
use serde::{Deserialize, Serialize};

use crate::departure::Planned;
use crate::hosting::reply::NeighbourKey;
use crate::intended::{Facts, Intended, IntendedRadio, learnt_tables};
use crate::kernel::{Devices, Worded};
use crate::reconciler::{Holding, Reconciler, compare};
use crate::wifi::rfkill;

/// How many transactions the model keeps.
pub const HISTORY: usize = 1000;

/// How many of the transactions that changed it each object keeps.
pub const CAUSES: usize = 8;

/// A kind of the model's objects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Kind {
    /// A network of the plan.
    Network,
    /// A link the kernel has or the plan declares.
    Link,
    /// A learnt network's lease.
    Lease,
    /// A lease a DHCP server of the machine gave a client.
    ServedLease,
    /// An element of one of the firewall's sets.
    Enforcement,
    /// A route of a learnt network's own table, as the kernel holds it.
    LearntRoute,
    /// A neighbour a link's engine heard of by LLDP.
    Neighbour,
    /// The radios of one kind the machine has.
    Radio,
}

impl Kind {
    /// Every kind.
    pub const ALL: [Self; 8] = [
        Self::Network,
        Self::Link,
        Self::Lease,
        Self::ServedLease,
        Self::Enforcement,
        Self::LearntRoute,
        Self::Neighbour,
        Self::Radio,
    ];

    /// The word the interface names it by.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Network => "network",
            Self::Link => "link",
            Self::Lease => "lease",
            Self::ServedLease => "servedLease",
            Self::Enforcement => "enforcement",
            Self::LearntRoute => "learntRoute",
            Self::Neighbour => "neighbour",
            Self::Radio => "radio",
        }
    }
}

impl std::str::FromStr for Kind {
    type Err = Unkind;

    fn from_str(word: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.word() == word)
            .ok_or_else(|| Unkind(word.to_owned()))
    }
}

/// A word that names no kind.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} names no kind of the model's objects")]
pub struct Unkind(pub String);

/// How a network is addressed, as the interface says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum NetworkAddressing {
    /// By the plan.
    Fixed,
    /// By its DHCP server.
    Learnt,
    /// By its session.
    Session,
}

/// A network of the plan, and whether it is configured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetworkObject {
    /// Its name.
    pub name: String,
    /// The link its addresses are on.
    pub link: String,
    /// How it is addressed.
    pub addressing: NetworkAddressing,
    /// Whether the machine leaves through it.
    pub way_out: bool,
    /// Whether it is configured: its link held as declared, and the
    /// addresses the plan or its lease gives it on that link.
    pub configured: bool,
    /// The addresses intended on its link that the kernel holds.
    pub addresses: Vec<String>,
}

/// A link's state, as the reconciler compares it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum LinkState {
    /// As declared: there, of its kind, in its master, up or down as
    /// intended.
    Held,
    /// There and of its kind, and still to be written towards the plan.
    Settling,
    /// To be made, and not made yet.
    Absent,
    /// A card the hardware has not brought.
    Missing,
    /// Another link under its name, left as it is.
    Conflict,
    /// Held as declared once, and since then something of it or on it --
    /// its state, an address, a route -- changed by another, or taken away:
    /// left as it is until the service starts again (the owner's decisions
    /// D-20261223-0423-2 and D-20261223-0659-5).
    Departed,
    /// Not the plan's: only read.
    Foreign,
}

/// A link the kernel has or the plan declares.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LinkObject {
    /// Its name.
    pub name: String,
    /// Its index, where the kernel has it.
    pub index: Option<u32>,
    /// What it is: the plan's word for a link it declares, the kernel's
    /// for one it does not.
    pub kind: String,
    /// Whether the plan declares it.
    pub managed: bool,
    /// Whether it is administratively up.
    pub up: bool,
    /// Whether it has a carrier, as the kernel says it (`IFF_LOWER_UP`,
    /// rtnetlink(7)): up, with a cable plugged in and a partner at its
    /// other end, a radio associated; a link that is down has none. A
    /// driver that does not track a carrier keeps it on; none is where the
    /// kernel does not have the link. Read at every look, never inferred --
    /// not from `up`, which is the administrative state, nor from
    /// addresses, which the kernel keeps on a link that lost its carrier.
    pub carrier: Option<bool>,
    /// The bond or bridge it is in.
    pub master: Option<String>,
    /// The link it is on, for a VLAN device or a macvlan link: the plan's
    /// for a link it declares, the kernel's for one it does not.
    pub parent: Option<String>,
    /// Its state.
    pub state: LinkState,
    /// The addresses the kernel holds on it.
    pub addresses: Vec<String>,
    /// What another changed of it or on it that the kernel held as planned,
    /// each how it is to be and how it is: empty but where it departed.
    pub departures: Vec<String>,
}

/// The radios of one kind the machine has, as the kernel's switches say
/// them (rfkill): whether software blocks them, whether the hardware does,
/// whether a person's layer asks them blocked -- airplane mode (roadmap
/// M21.31) is that request, which the reconciler alone writes --, and what
/// another changed of their soft block since the reconciler held it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RadioObject {
    /// Their kind, by the kernel's word (`wlan`, `bluetooth`, `wwan`).
    pub kind: String,
    /// Whether software blocks every one of them: none where some are
    /// blocked and some not.
    pub soft_blocked: Option<bool>,
    /// Whether the hardware blocks one of them -- a switch on the case,
    /// the firmware --, which no software lets go.
    pub hard_blocked: bool,
    /// Whether a layer asks them blocked: none where none asks, and the
    /// kernel's block is left as it is.
    pub intended: Option<bool>,
    /// What another changed of their soft block that the kernel held as
    /// intended, each how it is to be and how it is.
    pub departures: Vec<String>,
}

/// A learnt network's lease, as its link's engine holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LeaseObject {
    /// The network.
    pub network: String,
    /// The address it gives the machine, and its network's prefix length.
    pub address: String,
    /// The router of its default route.
    pub router: Option<String>,
    /// Its other routes (option 121, RFC 3442), in the order it named them:
    /// what the machine learnt, of which the intended state takes those
    /// that carry nothing another table is for.
    pub routes: Vec<LeaseRouteObject>,
}

/// A route a lease names but the default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LeaseRouteObject {
    /// Where to.
    pub destination: String,
    /// The router it goes through; none where the destination is on the
    /// link.
    pub gateway: Option<String>,
}

/// A route of a learnt network's own table as the kernel holds it: read
/// back at every look, never what the lease asked for -- the default and
/// the route to its router, the routes it named that stand, and whatever
/// else the table holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LearntRouteObject {
    /// The learnt network whose table it is in.
    pub network: String,
    /// The table.
    pub table: u32,
    /// Where to.
    pub destination: String,
    /// The router it goes through.
    pub gateway: Option<String>,
    /// The link it leaves by, where the kernel names one.
    pub link: Option<String>,
    /// Its metric.
    pub metric: u32,
}

/// A lease a DHCP server of the machine gave a client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServedLeaseObject {
    /// The network it is of.
    pub network: String,
    /// The address it gives the client.
    pub address: String,
    /// The client's hardware address.
    pub hardware: String,
    /// The name the client gave, as Kea kept it.
    pub hostname: Option<String>,
    /// When it ends, in seconds since 1970.
    pub expires: u64,
}

/// An element of one of the firewall's sets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnforcementObject {
    /// The set.
    pub set: String,
    /// The addresses it holds.
    pub element: String,
    /// When it expires, in seconds since 1970; none for as long as the
    /// machine runs.
    pub expires: Option<u64>,
    /// Why, as the requester said it.
    pub cause: String,
    /// Who asked for it: the account.
    pub requester: String,
}

/// A neighbour a link's engine heard of by LLDP (IEEE 802.1AB): its key --
/// its chassis's and its port's identifier, each by its subtype and its
/// octets in hexadecimal --, the two as they are shown, and what it says of
/// itself, as the engine told it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NeighbourObject {
    /// The link it was heard on.
    pub link: String,
    /// Its chassis's identifier's subtype.
    pub chassis_subtype: String,
    /// Its chassis's identifier's octets.
    pub chassis_identifier: String,
    /// Its port's identifier's subtype.
    pub port_subtype: String,
    /// Its port's identifier's octets.
    pub port_identifier: String,
    /// Its chassis, as it is shown.
    pub chassis: String,
    /// Its port, as it is shown.
    pub port: String,
    /// How many seconds what it last said holds.
    pub time_to_live: u16,
    /// Its port's description.
    pub port_description: Option<String>,
    /// Its system's name.
    pub system_name: Option<String>,
    /// Its system's description.
    pub system_description: Option<String>,
    /// The capabilities it has enabled, where it said them.
    pub capabilities: Option<Vec<String>>,
    /// The addresses it is managed at.
    pub management_addresses: Vec<String>,
}

/// An object of the model, in the field of its kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum Object {
    /// A network.
    Network(NetworkObject),
    /// A link.
    Link(LinkObject),
    /// A learnt network's lease.
    Lease(LeaseObject),
    /// A served lease.
    ServedLease(ServedLeaseObject),
    /// An enforcement element.
    Enforcement(EnforcementObject),
    /// A route of a learnt network's own table.
    LearntRoute(LearntRouteObject),
    /// A neighbour of a link.
    Neighbour(NeighbourObject),
    /// The radios of one kind.
    Radio(RadioObject),
}

impl Object {
    /// Its kind.
    #[must_use]
    pub fn kind(&self) -> Kind {
        match self {
            Self::Network(_) => Kind::Network,
            Self::Link(_) => Kind::Link,
            Self::Lease(_) => Kind::Lease,
            Self::ServedLease(_) => Kind::ServedLease,
            Self::Enforcement(_) => Kind::Enforcement,
            Self::LearntRoute(_) => Kind::LearntRoute,
            Self::Neighbour(_) => Kind::Neighbour,
            Self::Radio(_) => Kind::Radio,
        }
    }
}

/// An object's place in the model: its kind and its key -- a network's or
/// a link's name, a lease's network, a served lease's network and address,
/// an enforcement element's set and addresses, a learnt route's network,
/// destination and metric.
pub type Key = (Kind, String);

/// The key of a served lease.
#[must_use]
pub fn served_key(network: &str, address: Ipv4Addr) -> String {
    format!("{network}/{address}")
}

/// The key of a route of the learnt network `network`'s table: the kernel
/// tells routes of one table apart by their destination and metric.
#[must_use]
pub fn learnt_route_key(network: &str, destination: Prefix, metric: u32) -> String {
    format!("{network}/{destination}/{metric}")
}

/// The key of the neighbour of `link` keyed by `key`: the link, and each
/// identifier's subtype and octets, as the standard tells neighbours apart
/// (IEEE 802.1AB-2016 clause 6.5).
#[must_use]
pub fn neighbour_key(link: &InterfaceName, key: &NeighbourKey) -> String {
    format!(
        "{link}/{}/{}/{}/{}",
        key.chassis_subtype, key.chassis_identifier, key.port_subtype, key.port_identifier
    )
}

/// The key of an enforcement element.
#[must_use]
pub fn enforcement_key(set: &str, element: Prefix) -> String {
    format!("{set}/{element}")
}

/// What a transaction was made for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Cause {
    /// What kind of cause.
    pub kind: CauseKind,
    /// By whom, where an account or an engine asked.
    pub from: Option<String>,
}

/// The kinds of cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CauseKind {
    /// The service started.
    Start,
    /// The kernel announced a change.
    Kernel,
    /// A pass that did not converge, made again.
    Retry,
    /// A fact came.
    Fact,
    /// A request came.
    Request,
    /// An element or a lease expired.
    Expiry,
    /// A hold-down ended.
    HoldDown,
}

impl Cause {
    /// A cause no account made.
    #[must_use]
    pub fn of(kind: CauseKind) -> Self {
        Self { kind, from: None }
    }

    /// A cause `from` made.
    #[must_use]
    pub fn from(kind: CauseKind, from: &str) -> Self {
        Self {
            kind,
            from: Some(from.to_owned()),
        }
    }
}

impl fmt::Display for Cause {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let word = match self.kind {
            CauseKind::Start => "the start",
            CauseKind::Kernel => "the kernel's announcement",
            CauseKind::Retry => "a retry",
            CauseKind::Fact => "a fact",
            CauseKind::Request => "a request",
            CauseKind::Expiry => "an expiry",
            CauseKind::HoldDown => "a hold-down's end",
        };
        match &self.from {
            Some(from) => write!(formatter, "{word} of {from}"),
            None => formatter.write_str(word),
        }
    }
}

/// Every cause a transaction was made for -- each fact, request, expiry or
/// announcement that one transaction carries, in the order of their kinds
/// and who made them, each once --, never none: a transaction is said by
/// what made it, whatever it coalesced (REQ-OBSERVE-287).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<Cause>", into = "Vec<Cause>")]
pub struct Causes {
    /// The first.
    first: Cause,
    /// The others, after it.
    rest: Vec<Cause>,
}

/// A transaction said to be made for no cause, as a kept model's may not
/// be.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("a transaction names no cause")]
pub struct Uncaused;

impl Causes {
    /// The causes of `causes`, in the order of their kinds and who made
    /// them, each once; none where it is empty.
    #[must_use]
    pub fn of(causes: impl IntoIterator<Item = Cause>) -> Option<Self> {
        let mut said: Vec<Cause> = causes.into_iter().collect();
        said.sort_by(|one, other| (one.kind, &one.from).cmp(&(other.kind, &other.from)));
        said.dedup();
        let mut said = said.into_iter();
        let first = said.next()?;
        Some(Self {
            first,
            rest: said.collect(),
        })
    }

    /// Each cause, the first first.
    pub fn iter(&self) -> impl Iterator<Item = &Cause> {
        std::iter::once(&self.first).chain(&self.rest)
    }

    /// These causes and `more`, in order, each once.
    #[must_use]
    pub fn with(self, more: impl IntoIterator<Item = Cause>) -> Self {
        let all = Self::of(self.iter().cloned().chain(more));
        // Never none: these are one at least.
        all.unwrap_or(self)
    }
}

impl From<Cause> for Causes {
    fn from(cause: Cause) -> Self {
        Self {
            first: cause,
            rest: Vec::new(),
        }
    }
}

impl TryFrom<Vec<Cause>> for Causes {
    type Error = Uncaused;

    fn try_from(causes: Vec<Cause>) -> Result<Self, Self::Error> {
        Self::of(causes).ok_or(Uncaused)
    }
}

impl From<Causes> for Vec<Cause> {
    fn from(causes: Causes) -> Self {
        std::iter::once(causes.first).chain(causes.rest).collect()
    }
}

impl fmt::Display for Causes {
    /// Each cause, and the last after "and".
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = 1 + self.rest.len();
        for (place, cause) in self.iter().enumerate() {
            match place {
                0 => {}
                _ if place + 1 == count => formatter.write_str(" and ")?,
                _ => formatter.write_str(", ")?,
            }
            write!(formatter, "{cause}")?;
        }
        Ok(())
    }
}

/// A transaction the model keeps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Transaction {
    /// The generation it made.
    pub generation: u64,
    /// When it was committed, in seconds since 1970.
    pub at: u64,
    /// Why: every cause it carries.
    pub causes: Causes,
    /// What came of it, in words.
    pub outcome: String,
}

/// An object as the model holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Entry {
    /// The object.
    pub object: Object,
    /// The generations of the last transactions that changed it, the
    /// latest last.
    pub changed: Vec<u64>,
}

impl Entry {
    /// The generation it last changed in.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.changed.last().copied().unwrap_or(0)
    }
}

/// One change a delta carries: the object of a key as it now is, or none
/// where it was taken away.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// Its kind and key.
    pub key: Key,
    /// The object, none for one taken away.
    pub object: Option<Object>,
}

/// The changes of one generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delta {
    /// The generation.
    pub generation: u64,
    /// The changes, in the order of their keys.
    pub changes: Vec<Change>,
}

/// The digits of a lineage: 128 bits, in lowercase hexadecimal.
pub const LINEAGE_DIGITS: usize = 32;

/// Whether `lineage` is one: [`LINEAGE_DIGITS`] lowercase hexadecimal
/// digits.
#[must_use]
pub fn is_lineage(lineage: &str) -> bool {
    lineage.len() == LINEAGE_DIGITS
        && lineage
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// A lineage drawn from `bytes`, 128 bits of randomness.
#[must_use]
pub fn lineage_of(bytes: [u8; LINEAGE_DIGITS / 2]) -> String {
    bytes
        .iter()
        .flat_map(|byte| [byte >> 4, byte & 0x0f])
        .filter_map(|digit| char::from_digit(u32::from(digit), 16))
        .collect()
}

/// The lineage numbered after `lineage`, as a number of [`LINEAGE_DIGITS`]
/// digits: another, where no randomness can be had for a new one.
#[must_use]
pub fn lineage_after(lineage: &str) -> String {
    let number = u128::from_str_radix(lineage, 16).unwrap_or_default();
    format!(
        "{:0width$x}",
        number.wrapping_add(1),
        width = LINEAGE_DIGITS
    )
}

/// The model.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Model {
    /// The generation of its last change.
    pub generation: u64,
    /// Which model this is ([`LINEAGE_DIGITS`] hexadecimal digits): drawn
    /// at a start that takes no model up, and kept across a restart that
    /// takes one up. Generations are counted within a lineage; a
    /// subscriber that sees another starts over, and a snapshot of the
    /// lineage it follows, at a generation not below the last it saw, is
    /// the whole truth of its kinds.
    pub lineage: String,
    /// Every object, by its key.
    #[serde(with = "entries")]
    pub entries: BTreeMap<Key, Entry>,
    /// The last transactions, the latest last.
    pub history: VecDeque<Transaction>,
}

/// The entries as a list, since a key of two parts is no JSON object's.
mod entries {
    use std::collections::BTreeMap;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::{Entry, Key};

    /// The entries written as a list of key and entry.
    pub(super) fn serialize<S: Serializer>(
        entries: &BTreeMap<Key, Entry>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        entries.iter().collect::<Vec<_>>().serialize(serializer)
    }

    /// The entries read from a list of key and entry.
    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<BTreeMap<Key, Entry>, D::Error> {
        Ok(Vec::<(Key, Entry)>::deserialize(deserializer)?
            .into_iter()
            .collect())
    }
}

impl Model {
    /// `objects`, the whole of what the model is to hold after a
    /// transaction made for `causes`, committed at `at` with `outcome`:
    /// the changes, where there are any, at a generation one above the
    /// last.
    pub fn commit(
        &mut self,
        objects: &BTreeMap<Key, Object>,
        causes: impl Into<Causes>,
        at: u64,
        outcome: &str,
    ) -> Option<Delta> {
        let mut changes = Vec::new();
        for (key, object) in objects {
            if self
                .entries
                .get(key)
                .is_none_or(|entry| entry.object != *object)
            {
                changes.push(Change {
                    key: key.clone(),
                    object: Some(object.clone()),
                });
            }
        }
        for key in self.entries.keys() {
            if !objects.contains_key(key) {
                changes.push(Change {
                    key: key.clone(),
                    object: None,
                });
            }
        }
        if changes.is_empty() {
            return None;
        }
        changes.sort_by(|one, other| one.key.cmp(&other.key));
        self.generation += 1;
        let generation = self.generation;
        for change in &changes {
            match &change.object {
                Some(object) => {
                    let entry = self.entries.entry(change.key.clone()).or_insert(Entry {
                        object: object.clone(),
                        changed: Vec::new(),
                    });
                    entry.object = object.clone();
                    entry.changed.push(generation);
                    if entry.changed.len() > CAUSES {
                        entry.changed.remove(0);
                    }
                }
                None => {
                    self.entries.remove(&change.key);
                }
            }
        }
        self.history.push_back(Transaction {
            generation,
            at,
            causes: causes.into(),
            outcome: outcome.to_owned(),
        });
        while self.history.len() > HISTORY {
            self.history.pop_front();
        }
        Some(Delta {
            generation,
            changes,
        })
    }

    /// The transactions that changed the object of `key` that the model
    /// still keeps, the latest last.
    #[must_use]
    pub fn explained(&self, key: &Key) -> Vec<&Transaction> {
        let Some(entry) = self.entries.get(key) else {
            return Vec::new();
        };
        self.history
            .iter()
            .filter(|transaction| entry.changed.contains(&transaction.generation))
            .collect()
    }
}

/// The enforcement the model holds (layer E): each element by its set and
/// addresses.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Enforcement {
    /// The elements, by their set and addresses.
    pub elements: BTreeMap<(String, Prefix), Enforced>,
}

/// An element held, with what the model says of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enforced {
    /// When it expires, in seconds since 1970.
    pub expires: Option<u64>,
    /// Why.
    pub cause: String,
    /// Who asked.
    pub requester: String,
}

/// The word the plan's link kind is said by in a link object.
fn link_word(kind: &LinkKind) -> &'static str {
    match kind {
        LinkKind::Ethernet { .. } => "ethernet",
        LinkKind::Wireless { .. } => "wireless",
        LinkKind::Bond { .. } => "bond",
        LinkKind::Vlan { .. } => "vlan",
        LinkKind::Bridge { .. } => "bridge",
        LinkKind::Dummy => "dummy",
        LinkKind::Macvlan { .. } => "macvlan",
        LinkKind::Wireguard { .. } => "wireguard",
    }
}

/// The word the kernel's kind is said by in a link object.
fn kernel_word(kind: &KernelKind) -> String {
    match kind {
        KernelKind::Device => "device".to_owned(),
        KernelKind::Loopback => "loopback".to_owned(),
        KernelKind::Wireless => "wireless".to_owned(),
        KernelKind::Veth => "veth".to_owned(),
        KernelKind::Bond { .. } => "bond".to_owned(),
        KernelKind::Vlan { .. } => "vlan".to_owned(),
        KernelKind::Bridge { .. } => "bridge".to_owned(),
        KernelKind::Dummy => "dummy".to_owned(),
        KernelKind::Macvlan { .. } => "macvlan".to_owned(),
        KernelKind::Wireguard => "wireguard".to_owned(),
        KernelKind::Other(word) => word.clone(),
    }
}

/// The addresses the kernel holds on the link of `index`, in their order.
fn held_on(observed: &Observed, index: Option<u32>) -> Vec<Prefix> {
    let mut held: Vec<Prefix> = observed
        .addresses
        .iter()
        .filter(|address| Some(address.link) == index && !address.failed)
        .map(|address| address.local)
        .collect();
    held.sort();
    held
}

/// What `reconciler`'s departures say another changed of the link `name`
/// or on it: the link's own state, its addresses, the routes by it, its
/// settings and offloads, a bridge's filtering, a port's flags and the
/// VLANs of a port or of a bridge's own.
fn departures_of(reconciler: &Reconciler, name: &str) -> Vec<String> {
    reconciler
        .departures()
        .iter()
        .flat_map(|departure| &departure.departed)
        .filter(|departed| match &departed.planned {
            Planned::Link { name: link, .. } => link.word() == name,
            Planned::Address(address) => address.link.word() == name,
            Planned::Route(route) => route.link.word() == name,
            Planned::Setting(setting) => setting.link.word() == name,
            Planned::Offload(offload) => offload.link.word() == name,
            Planned::Filtering(filtering) => filtering.bridge.word() == name,
            Planned::Port(port) => port.link.word() == name,
            Planned::Vlans(vlans) => vlans.link.word() == name,
            Planned::Rule(_) | Planned::Country(_) | Planned::Radio(_) => false,
        })
        // Whole, with the addresses it names: the model is the machine's
        // own, and holds a lease's addresses in fields beside it.
        .map(|departed| departed.whole().to_string())
        .collect()
}

/// The links: every link the plan declares, with how the kernel holds it
/// -- departed where `reconciler` found another changed it or what is on
/// it --, and every other link the kernel has, foreign; and the names of
/// the declared links the kernel holds as declared.
fn links(
    (intended, observed, devices, reconciler): (&Intended, &Observed, &Devices, &Reconciler),
    objects: &mut BTreeMap<Key, Object>,
) -> BTreeSet<String> {
    let mut declared = BTreeSet::new();
    let mut usable = BTreeSet::new();
    // The reconciler's own judgement of each link, never a second one.
    let holdings = compare(
        intended,
        observed,
        devices,
        false,
        (reconciler.held(), reconciler.asked()),
    )
    .holdings;
    for (link, holding) in intended.links.iter().zip(holdings) {
        declared.insert(link.name.word().to_owned());
        let found = observed.link(link.name.word());
        let departures = departures_of(reconciler, link.name.word());
        let state = match holding {
            Holding::Missing => LinkState::Missing,
            Holding::Absent => LinkState::Absent,
            Holding::Conflict => LinkState::Conflict,
            Holding::Settling => LinkState::Settling,
            Holding::Departed => LinkState::Departed,
            // The link itself held as declared: usable, though something on
            // it -- a route, an address -- departed; a network on it is
            // configured where its own addresses are there.
            Holding::Held => {
                usable.insert(link.name.word().to_owned());
                if departures.is_empty() {
                    LinkState::Held
                } else {
                    LinkState::Departed
                }
            }
        };
        let index = found.map(|found| found.index);
        objects.insert(
            (Kind::Link, link.name.to_string()),
            Object::Link(LinkObject {
                name: link.name.to_string(),
                index,
                kind: link_word(&link.kind).to_owned(),
                managed: true,
                up: found.is_some_and(|found| found.up),
                carrier: found.map(|found| found.carrier),
                master: link.master.as_ref().map(ToString::to_string),
                parent: match &link.kind {
                    LinkKind::Vlan { parent, .. } | LinkKind::Macvlan { parent, .. } => {
                        Some(parent.to_string())
                    }
                    _ => None,
                },
                state,
                addresses: held_on(observed, index)
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                departures,
            }),
        );
    }
    for link in &observed.links {
        if declared.contains(&link.name) {
            continue;
        }
        objects.insert(
            (Kind::Link, link.name.clone()),
            Object::Link(LinkObject {
                name: link.name.clone(),
                index: Some(link.index),
                kind: kernel_word(&link.kind),
                managed: false,
                up: link.up,
                carrier: Some(link.carrier),
                master: link
                    .master
                    .and_then(|master| observed.indexed(master))
                    .map(|master| master.name.clone()),
                // `IFLA_LINK` names a VLAN's or a macvlan link's parent, and
                // of other kinds something else (a pair's other end).
                parent: match link.kind {
                    KernelKind::Vlan { .. } | KernelKind::Macvlan { .. } => link
                        .parent
                        .and_then(|parent| observed.indexed(parent))
                        .map(|parent| parent.name.clone()),
                    _ => None,
                },
                state: LinkState::Foreign,
                addresses: held_on(observed, Some(link.index))
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                departures: Vec::new(),
            }),
        );
    }
    usable
}

/// The plan's networks, each configured where its link is held as
/// declared -- or, for a session's link, which its engine makes, there and
/// up -- and the addresses intended on it are there.
fn networks(
    (plan, intended, observed, facts): (&Plan, &Intended, &Observed, &Facts),
    usable: &BTreeSet<String>,
    objects: &mut BTreeMap<Key, Object>,
) {
    for network in &plan.networks {
        let found = observed.link(network.link.word());
        let held = held_on(observed, found.map(|found| found.index));
        let wanted: Vec<Prefix> = intended
            .addresses
            .iter()
            .filter(|address| address.link == network.link)
            .map(|address| address.local)
            .collect();
        let present: Vec<String> = held
            .iter()
            .filter(|address| wanted.contains(address))
            .map(ToString::to_string)
            .collect();
        let declared = intended.links.iter().any(|link| link.name == network.link);
        let link_ready = if declared {
            usable.contains(network.link.word())
        } else {
            found.is_some_and(|found| found.up)
        };
        let addressed = match network.addressing {
            Addressing::Fixed => wanted.iter().all(|address| held.contains(address)),
            Addressing::Learnt => {
                facts.leases.contains_key(&network.name)
                    && wanted.iter().all(|address| held.contains(address))
            }
            Addressing::Session => !held.is_empty(),
        };
        objects.insert(
            (Kind::Network, network.name.to_string()),
            Object::Network(NetworkObject {
                name: network.name.to_string(),
                link: network.link.to_string(),
                addressing: match network.addressing {
                    Addressing::Fixed => NetworkAddressing::Fixed,
                    Addressing::Learnt => NetworkAddressing::Learnt,
                    Addressing::Session => NetworkAddressing::Session,
                },
                way_out: network.way_out.is_some(),
                configured: link_ready && addressed,
                addresses: present,
            }),
        );
    }
}

/// The layers' objects: the leases, the served leases, the links'
/// neighbours, the enforcement.
fn layered(facts: &Facts, enforcement: &Enforcement, objects: &mut BTreeMap<Key, Object>) {
    for (network, lease) in &facts.leases {
        objects.insert(
            (Kind::Lease, network.to_string()),
            Object::Lease(LeaseObject {
                network: network.to_string(),
                address: lease.local.to_string(),
                router: lease.router.map(|router| router.to_string()),
                routes: lease
                    .routes
                    .iter()
                    .map(|route| LeaseRouteObject {
                        destination: route.destination.to_string(),
                        gateway: route.gateway.map(|gateway| gateway.to_string()),
                    })
                    .collect(),
            }),
        );
    }
    for ((network, address), served) in &facts.served {
        objects.insert(
            (Kind::ServedLease, served_key(network.word(), *address)),
            Object::ServedLease(ServedLeaseObject {
                network: network.to_string(),
                address: address.to_string(),
                hardware: served.hardware.to_string(),
                hostname: served.hostname.clone(),
                expires: served.expires,
            }),
        );
    }
    for ((link, key), neighbour) in &facts.neighbours {
        objects.insert(
            (Kind::Neighbour, neighbour_key(link, key)),
            Object::Neighbour(NeighbourObject {
                link: link.to_string(),
                chassis_subtype: key.chassis_subtype.clone(),
                chassis_identifier: key.chassis_identifier.clone(),
                port_subtype: key.port_subtype.clone(),
                port_identifier: key.port_identifier.clone(),
                chassis: neighbour.chassis.clone(),
                port: neighbour.port.clone(),
                time_to_live: neighbour.time_to_live,
                port_description: neighbour.port_description.clone(),
                system_name: neighbour.system_name.clone(),
                system_description: neighbour.system_description.clone(),
                capabilities: neighbour.capabilities.clone(),
                management_addresses: neighbour.management_addresses.clone(),
            }),
        );
    }
    for ((set, element), enforced) in &enforcement.elements {
        objects.insert(
            (Kind::Enforcement, enforcement_key(set, *element)),
            Object::Enforcement(EnforcementObject {
                set: set.clone(),
                element: element.to_string(),
                expires: enforced.expires,
                cause: enforced.cause.clone(),
                requester: enforced.requester.clone(),
            }),
        );
    }
}

/// Every object a transaction leaves the model with: the plan's networks
/// and every link, as `reconciler` judges it, the leases, the served
/// leases, the enforcement and the radios.
#[must_use]
pub fn objects(
    plan: &Plan,
    (intended, observed, devices, reconciler): (&Intended, &Observed, &Devices, &Reconciler),
    facts: &Facts,
    enforcement: &Enforcement,
) -> BTreeMap<Key, Object> {
    let mut objects = BTreeMap::new();
    let usable = links((intended, observed, devices, reconciler), &mut objects);
    networks((plan, intended, observed, facts), &usable, &mut objects);
    layered(facts, enforcement, &mut objects);
    learnt_routes(plan, observed, &mut objects);
    radios((intended, devices, reconciler), &mut objects);
    objects
}

/// The radios of each kind the kernel's switches say the machine has, a
/// fact read at every look, and what the layers ask of their soft block:
/// a request of one kind's, or of every kind's.
fn radios(
    (intended, devices, reconciler): (&Intended, &Devices, &Reconciler),
    objects: &mut BTreeMap<Key, Object>,
) {
    for kind in devices.radios.kinds() {
        let soft_blocked = [true, false]
            .into_iter()
            .find(|blocked| devices.radios.softly(kind, *blocked, &[]) == Some(true));
        // A block of every kind is of each kind it does not leave apart.
        let of = |radio: &IntendedRadio| {
            radio.kind == kind || (radio.kind == rfkill::Kind::All && !radio.apart.contains(&kind))
        };
        let intended = intended
            .radios
            .iter()
            .rev()
            .find(|radio| of(radio))
            .map(|radio| radio.blocked);
        let departures = reconciler
            .departures()
            .iter()
            .flat_map(|departure| &departure.departed)
            .filter(|departed| matches!(&departed.planned, Planned::Radio(radio) if of(radio)))
            .map(|departed| departed.whole().to_string())
            .collect();
        objects.insert(
            (Kind::Radio, kind.word()),
            Object::Radio(RadioObject {
                kind: kind.word(),
                soft_blocked,
                hard_blocked: devices.radios.hard_blocked(kind),
                intended,
                departures,
            }),
        );
    }
}

/// Every route the kernel holds in a learnt network's own table: a fact the
/// kernel says, as a link's state is, never echoed from the intended state.
fn learnt_routes(plan: &Plan, observed: &Observed, objects: &mut BTreeMap<Key, Object>) {
    for (network, table) in learnt_tables(plan) {
        for route in observed.routes.iter().filter(|route| route.table == table) {
            objects.insert(
                (
                    Kind::LearntRoute,
                    learnt_route_key(network.word(), route.destination, route.metric),
                ),
                Object::LearntRoute(LearntRouteObject {
                    network: network.to_string(),
                    table,
                    destination: route.destination.to_string(),
                    gateway: route.gateway.map(|gateway| gateway.to_string()),
                    link: route
                        .link
                        .and_then(|link| observed.indexed(link))
                        .map(|link| link.name.clone()),
                    metric: route.metric,
                }),
            );
        }
    }
}

/// Whether the network `name` is configured, as `objects` says; none where
/// the plan has no such network.
#[must_use]
pub fn configured(objects: &BTreeMap<Key, Entry>, name: &str) -> Option<bool> {
    match objects.get(&(Kind::Network, name.to_owned())) {
        Some(Entry {
            object: Object::Network(network),
            ..
        }) => Some(network.configured),
        _ => None,
    }
}

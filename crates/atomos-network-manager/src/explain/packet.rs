// SPDX-License-Identifier: Apache-2.0

//! `ExplainPacket`: what the firewall does with a packet, and why (research
//! atomos-network-manager, section 4.17 item 4: "why was this flow
//! dropped?"), answered by the evaluation the build proves the ruleset with
//! (roadmap M21.24, decision 0309) against the running model -- the
//! version's ruleset and the enforcement the model holds -- with no
//! `nftrace` and no capability.
//!
//! **The version's ruleset, one reading.** [`load`] reads the file the
//! kernel loads ([`atomos_ruleset::FILE`]) by `atomos-ruleset`'s one
//! reader, and each file a table of it includes -- the declarations it
//! adds, which the program that sizes them writes at every start -- as the
//! kernel reads them. A file included after the tables fills sets at run
//! time, and fills none that the evaluation reads as fixed: a set the
//! kernel holds constant takes no element once a rule refers to it
//! (`nf_tables_newsetelem`, `EBUSY`), and the tables' rules come first.
//! A pattern included there names the files a program writes as it runs
//! and loads as it writes them -- the pods' own addresses on a member of a
//! cluster, which k3s's unit writes and loads by `nft -f` --, so that they
//! are what the kernel's sets hold: each file it matches is read as it
//! stands when the packet is asked about, in nftables' order, and a set it
//! fills is decided by the elements it gives, as one the model fills is. A
//! file included by its name is the image's -- the sets of countries'
//! floor, which the feeds' loader replaces as it runs -- and what it fills
//! stays run time's.
//!
//! **One packet, its class.** A [`Packet`] fixes every field it says, and
//! what the model knows: what its destination is to the machine and
//! whether its source is one of the machine's own, by the addresses the
//! kernel holds on each link, as the model's links have them; whether it
//! leaves by an interface, by that. What neither says -- the interface a
//! packet crossing the machine leaves by, whether a route leads back to its
//! source, its mark, its window, an unsaid port or flag -- is every value
//! it may have, and each [`Fate`] says what it holds for.
//!
//! **Against the model's enforcement.** The evaluation follows a set the
//! ruleset leaves to run time both ways. Where the set is one the model's
//! enforcement fills ([`crate::scope::enforced_sets`]), the model says
//! which way is the packet's: an element of the set covers its address or
//! none does, and the other way is no fate of it. Any other set -- a threat
//! feed's, a set of countries -- and every limit stay assumptions, said
//! beside the fate they lead to.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

use atomos_ip_address::Prefix;
use atomos_network_plan::InterfaceName;
use atomos_ruleset::evaluation::{self, Assumption, Evaluation, Included, Load, Outcome, Place};
use atomos_ruleset::rules::{self, Field, Interval, Ruleset, families, states};
use atomos_ruleset::space::{
    Atoms, Boundaries, Class, Dimension, Inconsistent, NO_INTERFACE, Space, destination,
    reverse_path,
};
use serde::Serialize;

use crate::model::{Model, Object};

/// The state of a packet's connection, as the connection tracker gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// The first packet of a connection.
    New,
    /// A packet of a connection both ends have spoken in.
    Established,
    /// A packet a connection the tracker knows begets, as an ICMP error.
    Related,
    /// A packet the tracker cannot place.
    Invalid,
}

impl State {
    /// Every state, in the order the interface names them.
    pub const ALL: [Self; 4] = [Self::New, Self::Established, Self::Related, Self::Invalid];

    /// The word the interface names it by.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Established => "established",
            Self::Related => "related",
            Self::Invalid => "invalid",
        }
    }

    /// The number nftables gives it.
    fn number(self) -> u128 {
        match self {
            Self::New => states::NEW,
            Self::Established => states::ESTABLISHED,
            Self::Related => states::RELATED,
            Self::Invalid => states::INVALID,
        }
    }
}

/// The TCP flags, by their words, `fin` the lowest bit: as nftables names
/// them.
pub const FLAGS: [&str; 6] = ["fin", "syn", "rst", "psh", "ack", "urg"];

/// A packet asked about: an IPv4 packet that arrives on an interface, or,
/// with none, that the machine sends itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    /// The interface it arrives on; none for one the machine sends.
    pub input: Option<InterfaceName>,
    /// The interface it leaves by, where the caller knows it.
    pub output: Option<InterfaceName>,
    /// Its transport protocol, by IANA's number.
    pub protocol: u8,
    /// Its source address.
    pub source: Ipv4Addr,
    /// Its destination address.
    pub destination: Ipv4Addr,
    /// Its source port, where it says one.
    pub source_port: Option<u16>,
    /// Its destination port, where it says one.
    pub destination_port: Option<u16>,
    /// Its ICMP type, where it says one.
    pub icmp_type: Option<u8>,
    /// Its TCP flags, [`FLAGS`]' bits, where it says them.
    pub flags: Option<u8>,
    /// Its connection's state.
    pub state: State,
}

/// What becomes of a packet in one of the ways the ruleset may take it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Verdict {
    /// Through every chain it meets.
    Accepted,
    /// Dropped, at a rule or a chain's policy.
    Dropped,
    /// Taken by the SYN proxy, which answers it itself.
    Proxied,
    /// Refused with a reset: dropped, and its sender answered with a TCP
    /// reset, as a connection over its sender's ceiling is.
    Reset,
}

/// A rule of the ruleset, or a chain's policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Rule {
    /// Its table.
    pub table: String,
    /// Its chain.
    pub chain: String,
    /// The line it is written on; none for the chain's policy.
    pub line: Option<usize>,
    /// Its text; none for the chain's policy.
    pub text: Option<String>,
    /// The comment that says why it is there.
    pub comment: Option<String>,
}

/// One way the ruleset may take the packet: what becomes of it, the rule
/// or policy that decides it and the rules that let it through on its way,
/// and what that way holds for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Fate {
    /// What becomes of it.
    pub verdict: Verdict,
    /// Where it is dropped, refused with a reset or proxied; none where it
    /// is accepted.
    pub decided_by: Option<Rule>,
    /// The rules that accepted it in the chains it met, in their order.
    pub accepted_by: Vec<Rule>,
    /// What this way holds for: a value of what the packet does not say,
    /// what a set the model does not fill holds, a limit over or within.
    /// Empty where it is the packet's one fate.
    pub assuming: Vec<String>,
}

atomos_error::error! {
    /// Why a packet cannot be explained.
    #[derive(Debug)]
    pub enum Unexplained {
        /// The image carries no ruleset.
        #[error("the image carries no ruleset at {}", .0.display())]
        NoRuleset(PathBuf),
        /// A file of the ruleset could not be read.
        #[error("{} cannot be read", path.display())]
        Unread {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            source: io::Error,
        },
        /// The ruleset does not read.
        #[error("the ruleset does not read")]
        Unreadable(#[source] rules::Error),
        /// A file the ruleset includes after its tables, which fills its sets,
        /// does not read.
        #[error("{}, which the ruleset includes after its tables, does not read", path.display())]
        Filling {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            source: rules::Error,
        },
        /// A file the ruleset includes by a pattern of a form the explanation
        /// does not expand: every one but `<directory>/*<ending>`, the one form
        /// atomos writes.
        #[error("the ruleset includes {0}, a pattern the explanation does not expand")]
        Pattern(String),
        /// The ruleset cannot be evaluated.
        #[error("the ruleset cannot be evaluated")]
        Unmodelled(#[source] evaluation::Unmodelled),
        /// A packet the machine takes in -- to one of its own addresses, a
        /// broadcast or a multicast group --, said to leave by an interface.
        #[error("a packet to {0} is the machine's to take in, and leaves by no interface")]
        Addressed(Ipv4Addr),
    }
}

/// The version's ruleset, as the image carries it: the file, and the text
/// of each file a table of it includes, by the path it is included by; and
/// what the files a pattern it includes after its tables matches fill as
/// they stand: the sets each include's files fill, by the include's path
/// (none for a file included by its name), and each such set's elements,
/// by its table's name and its own.
#[derive(Debug, Clone)]
pub struct Loaded {
    ruleset: Ruleset,
    declarations: Vec<(String, String)>,
    run_time: Vec<(String, Vec<String>)>,
    elements: BTreeMap<(String, String), Vec<Interval>>,
}

/// The file `path` names under `root`, the machine's root.
fn under(root: &Path, path: &str) -> PathBuf {
    root.join(path.trim_start_matches('/'))
}

/// The text of `path` under `root`.
fn text(root: &Path, path: &str) -> Result<String, Unexplained> {
    let file = under(root, path);
    std::fs::read_to_string(&file).map_err(|source| Unexplained::Unread { path: file, source })
}

/// The ruleset the image carries under `root`, read by `atomos-ruleset`'s
/// reader, with the declarations its tables include.
///
/// # Errors
///
/// [`Unexplained`]: no ruleset, a file that cannot be read, a ruleset that
/// does not read.
pub fn load(root: &Path) -> Result<Loaded, Unexplained> {
    let ruleset = match text(root, atomos_ruleset::FILE) {
        Err(Unexplained::Unread { path, source }) if source.kind() == io::ErrorKind::NotFound => {
            return Err(Unexplained::NoRuleset(path));
        }
        read => rules::read(&read?).map_err(Unexplained::Unreadable)?,
    };
    // Each file once, however many tables include it.
    let paths: BTreeSet<&str> = ruleset
        .tables
        .iter()
        .flat_map(|table| &table.includes)
        .map(|include| include.path.as_str())
        .collect();
    let declarations = paths
        .into_iter()
        .map(|path| Ok((path.to_owned(), text(root, path)?)))
        .collect::<Result<Vec<_>, Unexplained>>()?;
    // What each pattern included after the tables fills, file by file in
    // the order nftables reads them, as they stand now.
    let mut elements = BTreeMap::new();
    let mut run_time = Vec::new();
    for include in &ruleset.includes {
        let mut filled = BTreeSet::new();
        for file in matched(root, &include.path)? {
            let filling = std::fs::read_to_string(&file).map_err(|source| Unexplained::Unread {
                path: file.clone(),
                source,
            })?;
            let named = rules::elements(&filling, &ruleset, &mut elements)
                .map_err(|source| Unexplained::Filling { path: file, source })?;
            filled.extend(named.into_iter().map(|(_, set)| set));
        }
        run_time.push((include.path.clone(), filled.into_iter().collect()));
    }
    Ok(Loaded {
        ruleset,
        declarations,
        run_time,
        elements,
    })
}

/// The files a pattern `path` included after the tables matches under
/// `root`, in the order nftables reads them -- it expands a pattern by
/// glob(3) and includes what it matches in its sorted order, none where it
/// matches nothing --: each file of its directory whose name ends as the
/// pattern does and begins with no dot, as `*` matches none that does,
/// sorted by its bytes, and no directory. None for a file included by its
/// name, whose sets stay run time's. Only the pattern atomos writes,
/// `<directory>/*<ending>`; any other is refused rather than guessed.
fn matched(root: &Path, path: &str) -> Result<Vec<PathBuf>, Unexplained> {
    const WILDCARDS: [char; 3] = ['*', '?', '['];
    if !path.contains(WILDCARDS) {
        return Ok(Vec::new());
    }
    let (directory, pattern) = path.rsplit_once('/').unwrap_or(("", path));
    let ending = pattern
        .strip_prefix('*')
        .filter(|ending| !directory.contains(WILDCARDS) && !ending.contains(WILDCARDS))
        .ok_or_else(|| Unexplained::Pattern(path.to_owned()))?;
    let directory = under(root, directory);
    let entries = match std::fs::read_dir(&directory) {
        Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        listed => listed.and_then(Iterator::collect::<io::Result<Vec<_>>>),
    }
    .map_err(|source| Unexplained::Unread {
        path: directory.clone(),
        source,
    })?;
    let mut files: Vec<PathBuf> = entries
        .iter()
        .filter(|entry| {
            let name = entry.file_name();
            let bytes = name.as_encoded_bytes();
            bytes.ends_with(ending.as_bytes()) && bytes.first() != Some(&b'.')
        })
        .map(std::fs::DirEntry::path)
        // A directory its name matches nftables passes over, as its glob
        // marks one.
        .filter(|path| !path.is_dir())
        .collect();
    files.sort_by(|one, other| one.as_os_str().cmp(other.as_os_str()));
    Ok(files)
}

/// The kinds of address the machine holds on its links, as `model`'s links
/// have them: each address with its link.
fn addresses(model: &Model) -> Vec<(String, Prefix)> {
    model
        .entries
        .values()
        .filter_map(|entry| match &entry.object {
            Object::Link(link) => Some(link),
            _ => None,
        })
        .flat_map(|link| {
            link.addresses
                .iter()
                .filter_map(|address| address.parse::<Prefix>().ok())
                .map(|address| (link.name.clone(), address))
        })
        .collect()
}

/// What `destination` is to the machine, whose addresses are `held`, for a
/// packet that arrives on `input` -- or, with none, that it sends itself:
/// the routing decision's input, as `fib daddr type` answers it. The
/// machine's own are the addresses its links hold, and the whole prefix of
/// a loopback address (the kernel's local route of it); a broadcast is the
/// limited one, and the last address of any link's prefix shorter than 31
/// bits, on whichever link it arrives (`RTN_BROADCAST` of the local table,
/// taken in with `bc_forwarding` off, its default).
fn destination_of(destination: Ipv4Addr, input: Option<&str>, held: &[(String, Prefix)]) -> u128 {
    let address = IpAddr::V4(destination);
    if destination.is_broadcast() {
        return destination::BROADCAST;
    }
    if destination.is_multicast() {
        return destination::MULTICAST;
    }
    let own = |held: &Prefix| {
        held.address() == address || (held.address().is_loopback() && held.contains(address))
    };
    let on = |link: &str| input.is_none_or(|input| input == link);
    if held.iter().any(|(link, held)| own(held) && on(link)) {
        return destination::ARRIVAL;
    }
    if held.iter().any(|(_, held)| own(held)) {
        return destination::ELSEWHERE;
    }
    if held
        .iter()
        .any(|(_, held)| held.length() < 31 && held.last() == address)
    {
        return destination::BROADCAST;
    }
    destination::REMOTE
}

/// The class of `packet` in `space`, with what `model` knows of it.
///
/// # Errors
///
/// [`Unexplained::Addressed`]: a packet to the machine said to leave by an
/// interface.
fn class_of(space: &Space, packet: &Packet, model: &Model) -> Result<Class, Unexplained> {
    let point =
        |dimension: Dimension, number: u128| space.covering(dimension, &[Interval::of(number)]);
    let held = addresses(model);
    let kind = destination_of(
        packet.destination,
        packet.input.as_ref().map(InterfaceName::word),
        &held,
    );
    let own = held
        .iter()
        .any(|(_, held)| held.address() == IpAddr::V4(packet.source));
    let mut class = space
        .everything()
        .narrowed(Dimension::Family, &point(Dimension::Family, families::IPV4))
        .map_err(inconsistent)?
        .narrowed(
            Dimension::Protocol,
            &point(Dimension::Protocol, packet.protocol.into()),
        )
        .map_err(inconsistent)?
        .narrowed(
            Dimension::Ipv4Source,
            &point(Dimension::Ipv4Source, u32::from(packet.source).into()),
        )
        .map_err(inconsistent)?
        .narrowed(
            Dimension::Ipv4Destination,
            &point(
                Dimension::Ipv4Destination,
                u32::from(packet.destination).into(),
            ),
        )
        .map_err(inconsistent)?
        .narrowed(Dimension::Destination, &point(Dimension::Destination, kind))
        .map_err(inconsistent)?
        .narrowed(
            Dimension::Source,
            &point(Dimension::Source, u128::from(!own)),
        )
        .map_err(inconsistent)?
        .narrowed(
            Dimension::State,
            &point(Dimension::State, packet.state.number()),
        )
        .map_err(inconsistent)?
        .narrowed(Dimension::Fragment, &point(Dimension::Fragment, 0))
        .map_err(inconsistent)?;
    let said = [
        (Dimension::SourcePort, packet.source_port.map(u128::from)),
        (
            Dimension::DestinationPort,
            packet.destination_port.map(u128::from),
        ),
        (Dimension::IcmpType, packet.icmp_type.map(u128::from)),
        (Dimension::Flags, packet.flags.map(u128::from)),
    ];
    for (dimension, number) in said {
        if let Some(number) = number {
            class = class
                .narrowed(dimension, &point(dimension, number))
                .map_err(inconsistent)?;
        }
    }
    // A connection's first packet goes its original way, to the port it
    // begins to.
    if packet.state == State::New {
        class = class
            .narrowed(Dimension::Direction, &point(Dimension::Direction, 0))
            .map_err(inconsistent)?;
        if let Some(port) = packet.destination_port {
            class = class
                .narrowed(
                    Dimension::OriginalDestinationPort,
                    &point(Dimension::OriginalDestinationPort, port.into()),
                )
                .map_err(inconsistent)?;
        }
    }
    let none = space.only(Dimension::OutputInterface, NO_INTERFACE);
    let none_in = space.only(Dimension::InputInterface, NO_INTERFACE);
    // What arrives for the machine leaves by no interface; what crosses it,
    // and what it sends, by one.
    let to_the_machine = packet.input.is_some() && kind != destination::REMOTE;
    let leaving = match (&packet.output, to_the_machine) {
        (Some(_), true) => return Err(Unexplained::Addressed(packet.destination)),
        (Some(output), false) => {
            space.only(Dimension::OutputInterface, space.interface(output.word()))
        }
        (None, true) => none,
        (None, false) => none.complement(),
    };
    class = class
        .narrowed(Dimension::OutputInterface, &leaving)
        .map_err(inconsistent)?;
    // What the machine sends arrives on none.
    let arriving = match &packet.input {
        Some(input) => space.only(Dimension::InputInterface, space.interface(input.word())),
        None => none_in,
    };
    class
        .narrowed(Dimension::InputInterface, &arriving)
        .map_err(inconsistent)
}

/// The evaluation's sets found not to hold together, as the explanation
/// refuses them: a ruleset it cannot model.
fn inconsistent(error: Inconsistent) -> Unexplained {
    Unexplained::Unmodelled(error.into())
}

/// The rule or policy `place` names in `evaluation`.
fn rule_at(evaluation: &Evaluation, place: &Place) -> Rule {
    let (table, chain) = evaluation.chain(place);
    let rule = evaluation.rule(place);
    Rule {
        table: table.to_owned(),
        chain: chain.name.clone(),
        line: rule.map(|rule| rule.line),
        text: rule.map(|rule| rule.text.clone()),
        comment: rule.and_then(|rule| rule.comment.clone()),
    }
}

/// The value of `field` `packet` says, where it is an address.
fn address_of(packet: &Packet, field: Field) -> Option<Ipv4Addr> {
    match field {
        Field::Ipv4Source => Some(packet.source),
        Field::Ipv4Destination => Some(packet.destination),
        _ => None,
    }
}

/// Whether `model`'s enforcement holds an element of `set` that covers
/// `address`.
fn enforced(model: &Model, set: &str, address: Ipv4Addr) -> bool {
    model.entries.values().any(|entry| match &entry.object {
        Object::Enforcement(element) => {
            element.set == set
                && element
                    .element
                    .parse::<Prefix>()
                    .is_ok_and(|element| element.contains(IpAddr::V4(address)))
        }
        _ => false,
    })
}

/// The words of a dimension.
fn dimension_word(dimension: Dimension) -> &'static str {
    match dimension {
        Dimension::InputInterface => "the interface it arrives on",
        Dimension::OutputInterface => "the interface it leaves by",
        Dimension::Family => "its family",
        Dimension::Protocol => "its protocol",
        Dimension::Ipv4Source => "its source",
        Dimension::Ipv4Destination => "its destination",
        Dimension::Ipv6Source => "its IPv6 source",
        Dimension::Ipv6Destination => "its IPv6 destination",
        Dimension::HopLimit => "its IPv6 hop limit",
        Dimension::SourcePort => "its source port",
        Dimension::DestinationPort => "its destination port",
        Dimension::OriginalDestinationPort => "the port its connection began to",
        Dimension::IcmpType => "its ICMP type",
        Dimension::Flags => "its TCP flags",
        Dimension::Window => "its TCP window",
        Dimension::State => "its connection's state",
        Dimension::Direction => "its connection's direction",
        Dimension::Mark => "its mark",
        Dimension::Destination => "what its destination is to the machine",
        Dimension::ReversePath => "the route back to its source",
        Dimension::Source => "whether its source is the machine's",
        Dimension::Fragment => "whether it is a fragment",
        Dimension::SocketUser => "the account of its socket",
    }
}

/// The words of the number `number` of `dimension`.
fn number_word(dimension: Dimension, number: u128) -> String {
    match dimension {
        Dimension::ReversePath => match number {
            reverse_path::STRICT => "through the interface it arrives on",
            reverse_path::LOOSE => "through another interface alone",
            _ => "none",
        }
        .to_owned(),
        Dimension::Direction => if number == 0 { "original" } else { "reply" }.to_owned(),
        Dimension::Flags => {
            let words: Vec<&str> = FLAGS
                .iter()
                .enumerate()
                .filter(|(bit, _)| number & (1 << bit) != 0)
                .map(|(_, word)| *word)
                .collect();
            if words.is_empty() {
                "none".to_owned()
            } else {
                words.join("|")
            }
        }
        _ => number.to_string(),
    }
}

/// The values of `dimension` the atoms `atoms` stand for, in words:
/// interfaces and accounts by name, numbers in runs.
fn values(space: &Space, dimension: Dimension, atoms: &Atoms) -> String {
    let mut said: Vec<String> = Vec::new();
    match dimension {
        Dimension::InputInterface | Dimension::OutputInterface => {
            said.extend(
                atoms
                    .iter()
                    .map(|atom| space.interface_at(atom).to_string()),
            );
        }
        Dimension::SocketUser => {
            said.extend(atoms.iter().map(|atom| space.owner_at(atom).to_string()));
        }
        Dimension::ReversePath | Dimension::Direction | Dimension::Flags => {
            for atom in atoms.iter() {
                let interval = space.interval(dimension, atom);
                said.extend(
                    (interval.first..=interval.last).map(|number| number_word(dimension, number)),
                );
            }
        }
        _ => {
            let mut runs: Vec<Interval> = Vec::new();
            for atom in atoms.iter() {
                let interval = space.interval(dimension, atom);
                match runs.last_mut() {
                    Some(run) if run.last.checked_add(1) == Some(interval.first) => {
                        run.last = interval.last;
                    }
                    _ => runs.push(interval),
                }
            }
            said.extend(runs.iter().map(|run| {
                if run.first == run.last {
                    run.first.to_string()
                } else {
                    format!("{} to {}", run.first, run.last)
                }
            }));
        }
    }
    said.join(", ")
}

/// What `outcome` assumed, in words, and whether the model's enforcement
/// and the files `loaded` includes after its tables let it be `packet`'s at
/// all: a set the model fills, or one those files fill, that the way
/// assumed otherwise than it holds is no way of this packet's.
fn assumed(
    outcome: &Outcome,
    (packet, model, enforced_sets): (&Packet, &Model, &BTreeSet<&str>),
    loaded: &Loaded,
) -> Option<Vec<String>> {
    let mut words = Vec::new();
    for assumption in outcome.trail.assumed.iter() {
        match assumption {
            Assumption::Listed {
                table,
                set,
                field,
                held,
            } => {
                let filled = loaded
                    .ruleset
                    .tables
                    .get(*table)
                    .and_then(|table| loaded.elements.get(&(table.name.clone(), set.clone())));
                let known = address_of(packet, *field).and_then(|address| {
                    if enforced_sets.contains(set.as_str()) {
                        Some(enforced(model, set, address))
                    } else {
                        filled.map(|elements| {
                            let number = u128::from(u32::from(address));
                            elements
                                .iter()
                                .any(|element| element.first <= number && number <= element.last)
                        })
                    }
                });
                match known {
                    Some(holds) if holds != *held => return None,
                    Some(_) => {}
                    // A set the model does not say of this value -- one it
                    // does not fill, or one asked of another field than the
                    // packet's addresses -- is taken as unbounded: it may
                    // hold any value, so both ways are followed and the
                    // answer says so.
                    None => words.push(format!(
                        "the set {set}, filled at run time and taken as able to hold any \
                         value, {} its {}",
                        if *held { "holds" } else { "does not hold" },
                        field.word()
                    )),
                }
            }
            Assumption::Loaded { line, matched } => words.push(format!(
                "the limit of the rule at line {line} {}",
                if *matched {
                    "matches"
                } else {
                    "does not match"
                }
            )),
            Assumption::Carried { line, matched } => words.push(format!(
                "what it carries {} the test of the rule at line {line}",
                if *matched { "meets" } else { "does not meet" }
            )),
            Assumption::Expiring { line, matched } => words.push(format!(
                "the time its connection has left {} the test of the rule at line {line}",
                if *matched { "meets" } else { "does not meet" }
            )),
            Assumption::Marked { bit, set } => words.push(format!(
                "its connection's mark, as earlier packets left it, has the bit {bit:#010x} {}",
                if *set { "set" } else { "clear" }
            )),
        }
    }
    Some(words)
}

/// Every way `loaded` may take `packet`, against `model`'s enforcement,
/// whose sets are `enforced_sets`: each fate once, with what it holds for.
///
/// # Errors
///
/// [`Unexplained`]: a ruleset the evaluation cannot model, a packet to the
/// machine said to leave by an interface.
pub fn fates(
    loaded: &Loaded,
    packet: &Packet,
    model: &Model,
    enforced_sets: &BTreeSet<&str>,
) -> Result<Vec<Fate>, Unexplained> {
    let mut included: Vec<(&str, Included<'_>)> = loaded
        .declarations
        .iter()
        .map(|(path, text)| (path.as_str(), Included::Declarations(text)))
        .collect();
    // What a file included after the tables fills is run time's, as every
    // set no rule fixes is: each set its files fill now named.
    included.extend(
        loaded
            .run_time
            .iter()
            .map(|(path, filled)| (path.as_str(), Included::Elements(filled.clone()))),
    );
    // No set is bounded by what its writer may add: the sets the model
    // holds are asked of it, and every other is taken as able to hold
    // anything, the most a packet's way can be.
    let evaluation = Evaluation::new(&loaded.ruleset, &included, &[], &Boundaries::default())
        .map_err(Unexplained::Unmodelled)?;
    let space = evaluation.space();
    let class = class_of(space, packet, model)?;
    let outcomes = if packet.input.is_some() {
        evaluation.arriving(&class, Load::Any)
    } else {
        evaluation.sending(&class, Load::Any)
    }
    .map_err(inconsistent)?;
    let mut fates: Vec<Fate> = Vec::new();
    for outcome in &outcomes {
        let Some(mut assuming) = assumed(outcome, (packet, model, enforced_sets), loaded) else {
            continue;
        };
        for dimension in atomos_ruleset::space::DIMENSIONS {
            let atoms = outcome.class.atoms(dimension);
            if atoms != class.atoms(dimension) {
                assuming.push(format!(
                    "{}: {}",
                    dimension_word(dimension),
                    values(space, dimension, atoms)
                ));
            }
        }
        let (verdict, decided_by) = match &outcome.fate {
            evaluation::Fate::Accepted => (Verdict::Accepted, None),
            evaluation::Fate::Dropped(place) => {
                (Verdict::Dropped, Some(rule_at(&evaluation, place)))
            }
            evaluation::Fate::Proxied(place) => {
                (Verdict::Proxied, Some(rule_at(&evaluation, place)))
            }
            evaluation::Fate::Reset(place) => (Verdict::Reset, Some(rule_at(&evaluation, place))),
        };
        let fate = Fate {
            verdict,
            decided_by,
            accepted_by: outcome
                .trail
                .accepted_by
                .iter()
                .map(|place| rule_at(&evaluation, place))
                .collect(),
            assuming,
        };
        fates.push(fate);
    }
    Ok(distinct(fates))
}

/// `fates`, each once, in the order they first come: two ways that differ
/// in an assumption the model settles are one fate.
fn distinct(fates: Vec<Fate>) -> Vec<Fate> {
    let mut kept: Vec<Fate> = Vec::with_capacity(fates.len());
    for fate in fates {
        if !kept.contains(&fate) {
            kept.push(fate);
        }
    }
    kept
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use atomos_ruleset::rules::{Field, Interval};
    use atomos_ruleset::space::{
        Boundaries, DIMENSIONS, Dimension, NO_INTERFACE, Space, UNNAMED_INTERFACE,
    };

    use super::{Fate, Rule, Verdict, address_of, dimension_word, distinct, number_word, values};

    /// Verifies: REQ-NET-703. Technique: partition. Oracle: specification.
    ///
    /// A fate met twice is said once, where it first came; fates that
    /// differ in anything are each said.
    #[test]
    fn each_fate_is_said_once() {
        let fate = |verdict, line: Option<usize>| Fate {
            verdict,
            decided_by: line.map(|line| Rule {
                table: "atomos".to_owned(),
                chain: "input".to_owned(),
                line: Some(line),
                text: Some("drop".to_owned()),
                comment: None,
            }),
            accepted_by: Vec::new(),
            assuming: Vec::new(),
        };
        let dropped = fate(Verdict::Dropped, Some(4));
        let accepted = fate(Verdict::Accepted, None);
        let elsewhere = fate(Verdict::Dropped, Some(5));
        assert_eq!(
            distinct(vec![
                dropped.clone(),
                accepted.clone(),
                dropped.clone(),
                elsewhere.clone(),
                accepted.clone(),
            ]),
            [dropped, accepted, elsewhere]
        );
        assert_eq!(distinct(Vec::new()), Vec::<Fate>::new());
    }

    /// Verifies: REQ-NET-703. Technique: exhaustive. Oracle: specification.
    ///
    /// Every dimension a fate may hold for is said by words of its own.
    #[test]
    fn every_dimension_has_words_of_its_own() {
        let words: BTreeSet<&str> = DIMENSIONS.iter().map(|one| dimension_word(*one)).collect();
        assert_eq!(words.len(), DIMENSIONS.len());
    }

    /// Verifies: REQ-NET-703. Technique: exhaustive. Oracle: specification.
    ///
    /// The numbers of the dimensions said in words: each way back to a
    /// source, each direction, flags by nftables' words, the rest as
    /// numbers.
    #[test]
    fn numbers_are_said_by_their_meaning() {
        let said: Vec<String> = (0..3)
            .map(|number| number_word(Dimension::ReversePath, number))
            .collect();
        assert_eq!(
            said,
            [
                "through the interface it arrives on",
                "through another interface alone",
                "none"
            ]
        );
        assert_eq!(number_word(Dimension::Direction, 0), "original");
        assert_eq!(number_word(Dimension::Direction, 1), "reply");
        assert_eq!(number_word(Dimension::Flags, 0), "none");
        assert_eq!(number_word(Dimension::Flags, 0b1_0010), "syn|ack");
        assert_eq!(
            number_word(Dimension::Flags, 0b11_1111),
            "fin|syn|rst|psh|ack|urg"
        );
        assert_eq!(number_word(Dimension::Mark, 7), "7");
    }

    /// Verifies: REQ-NET-703. Technique: partition. Oracle: specification.
    ///
    /// Atoms said as values: interfaces and accounts by their names, the
    /// numbers of a dimension of meanings by theirs, the rest in runs.
    #[test]
    fn atoms_are_said_as_their_values() {
        let space = Space::new(&Boundaries {
            names: vec!["wan".to_owned(), "veth*".to_owned()],
            intervals: vec![
                (
                    Dimension::DestinationPort,
                    Interval {
                        first: 22,
                        last: 23,
                    },
                ),
                (Dimension::DestinationPort, Interval::of(80)),
            ],
            accounts: vec!["unbound".to_owned()],
        });
        let mut interfaces = space.none(Dimension::OutputInterface);
        for atom in [
            NO_INTERFACE,
            UNNAMED_INTERFACE,
            space.interface("wan"),
            space.interface("veth0"),
        ] {
            interfaces.insert(atom);
        }
        assert_eq!(
            values(&space, Dimension::OutputInterface, &interfaces),
            "none, an interface the plan does not name, wan, an interface the plan does not \
             name, its name beginning `veth`"
        );
        let accounts = space.all(Dimension::SocketUser);
        assert_eq!(
            values(&space, Dimension::SocketUser, &accounts),
            "no process's socket, an account the plan does not name, unbound"
        );
        let paths = space.all(Dimension::ReversePath);
        assert_eq!(
            values(&space, Dimension::ReversePath, &paths),
            "through the interface it arrives on, through another interface alone, none"
        );
        // 0 to 21, 22 to 23, 24 to 79, 80, 81 to 65535: the runs of all but
        // the first.
        let ports = space
            .all(Dimension::DestinationPort)
            .without(&space.covering(Dimension::DestinationPort, &[Interval::of(0)]))
            .expect("of one cut");
        let gap = ports
            .without(&space.covering(Dimension::DestinationPort, &[Interval::of(80)]))
            .expect("of one cut");
        assert_eq!(
            values(&space, Dimension::DestinationPort, &ports),
            "22 to 65535"
        );
        assert_eq!(
            values(&space, Dimension::DestinationPort, &gap),
            "22 to 79, 81 to 65535"
        );
        let one = space.covering(Dimension::DestinationPort, &[Interval::of(80)]);
        assert_eq!(values(&space, Dimension::DestinationPort, &one), "80");
    }

    /// Verifies: REQ-NET-703. Technique: partition. Oracle: specification.
    ///
    /// The addresses a set of the model's is asked about: a packet's source
    /// and destination; of any other field the packet says none.
    #[test]
    fn a_set_of_the_model_s_is_asked_of_an_address_alone() {
        let packet = super::Packet {
            input: None,
            output: None,
            protocol: 6,
            source: "192.0.2.1".parse().expect("an address"),
            destination: "198.51.100.1".parse().expect("an address"),
            source_port: None,
            destination_port: None,
            icmp_type: None,
            flags: None,
            state: super::State::New,
        };
        assert_eq!(address_of(&packet, Field::Ipv4Source), Some(packet.source));
        assert_eq!(
            address_of(&packet, Field::Ipv4Destination),
            Some(packet.destination)
        );
        assert_eq!(address_of(&packet, Field::HardwareSource), None);
    }
}

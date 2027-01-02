// SPDX-License-Identifier: Apache-2.0

//! The packet space, cut into atoms, and the classes of packets the
//! evaluation runs: products of sets of atoms, one set for each
//! [`Dimension`].
//!
//! A dimension is a field of a packet, of its connection, or of what the
//! routing table says of it. Its values are cut at every boundary a rule,
//! a set the ruleset fills itself or the plan names -- a prefix's first
//! address and the one after its last, a port, a protocol -- so that within
//! an atom no rule and no property tells two values apart: one value of an
//! atom stands for all of it. Interfaces are atoms by their names, beside
//! one atom for every interface no name in the ruleset or the plan is, and
//! one for "no interface" (where a packet leaves by none, as one addressed
//! to the machine does).

use std::fmt;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::rules::{Interval, families, protocols, states};

/// A field of a packet the space is cut along.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Dimension {
    /// The interface it came in on.
    InputInterface,
    /// The interface it leaves by.
    OutputInterface,
    /// Its address family.
    Family,
    /// Its transport protocol.
    Protocol,
    /// Its IPv4 source address.
    Ipv4Source,
    /// Its IPv4 destination address.
    Ipv4Destination,
    /// Its IPv6 source address.
    Ipv6Source,
    /// Its IPv6 destination address.
    Ipv6Destination,
    /// Its IPv6 hop limit.
    HopLimit,
    /// Its transport source port.
    SourcePort,
    /// Its transport destination port: for a protocol with no ports, the
    /// two bytes `th dport` reads there.
    DestinationPort,
    /// The port its connection began to.
    OriginalDestinationPort,
    /// Its ICMP or `ICMPv6` type.
    IcmpType,
    /// Its TCP flags, `fin` the lowest bit to `urg` the sixth.
    Flags,
    /// The window its TCP header announces.
    Window,
    /// Its connection's state as the tracker gives it.
    State,
    /// Which way of its connection it goes: 0 the original, 1 the reply.
    Direction,
    /// Its mark.
    Mark,
    /// What its destination address is to the machine ([`destination`]).
    Destination,
    /// Whether a route leads back to its source ([`reverse_path`]).
    ReversePath,
    /// Whether its source is one of the machine's own addresses: 0 it is,
    /// 1 it is not.
    Source,
    /// Whether it is a fragment: 0 whole, 1 a fragment -- over IPv4 one
    /// whose offset or more-fragments flag is set, over IPv6 one that
    /// carries a fragment header.
    Fragment,
    /// The account whose process opened the socket it leaves by
    /// ([`NO_SOCKET`], [`UNNAMED_ACCOUNT`], then each account the space
    /// names, its atom its place among them).
    SocketUser,
}

/// Every dimension, in the order a class holds them.
pub const DIMENSIONS: [Dimension; 23] = [
    Dimension::InputInterface,
    Dimension::OutputInterface,
    Dimension::Family,
    Dimension::Protocol,
    Dimension::Ipv4Source,
    Dimension::Ipv4Destination,
    Dimension::Ipv6Source,
    Dimension::Ipv6Destination,
    Dimension::HopLimit,
    Dimension::SourcePort,
    Dimension::DestinationPort,
    Dimension::OriginalDestinationPort,
    Dimension::IcmpType,
    Dimension::Flags,
    Dimension::Window,
    Dimension::State,
    Dimension::Direction,
    Dimension::Mark,
    Dimension::Destination,
    Dimension::ReversePath,
    Dimension::Source,
    Dimension::Fragment,
    Dimension::SocketUser,
];

impl Dimension {
    /// Its place in a class.
    #[must_use]
    pub fn index(self) -> usize {
        self as usize
    }

    /// The dimension whose cut of the space it is: its own, but for the
    /// interface a packet leaves by, whose atoms are those of the one it
    /// came in on -- one set of names, cut alike, a set of either the
    /// other's.
    #[must_use]
    pub fn cut(self) -> Self {
        if self == Self::OutputInterface {
            Self::InputInterface
        } else {
            self
        }
    }

    /// Whether its atoms are interfaces' names.
    #[must_use]
    pub fn is_named(self) -> bool {
        matches!(self, Self::InputInterface | Self::OutputInterface)
    }

    /// The values it may take, as closed intervals, for a numbered one.
    fn domain(self) -> Vec<Interval> {
        let up_to = |last: u128| vec![Interval { first: 0, last }];
        let points = |points: &[u128]| points.iter().map(|point| Interval::of(*point)).collect();
        match self {
            Self::InputInterface | Self::OutputInterface => Vec::new(),
            Self::Family => points(&[families::IPV4, families::IPV6]),
            Self::Protocol | Self::IcmpType | Self::HopLimit => up_to(255),
            Self::Ipv4Source | Self::Ipv4Destination | Self::Mark => up_to(u32::MAX.into()),
            Self::Ipv6Source | Self::Ipv6Destination => up_to(u128::MAX),
            Self::SourcePort
            | Self::DestinationPort
            | Self::OriginalDestinationPort
            | Self::Window => up_to(65_535),
            Self::Flags => (0..64).map(Interval::of).collect(),
            Self::State => points(&[
                states::INVALID,
                states::ESTABLISHED,
                states::RELATED,
                states::NEW,
                states::UNTRACKED,
            ]),
            Self::Direction | Self::Source | Self::Fragment => points(&[0, 1]),
            // And one atom for each account the space names, after these.
            Self::SocketUser => points(&[NO_SOCKET as u128, UNNAMED_ACCOUNT as u128]),
            Self::Destination => (0..5).map(Interval::of).collect(),
            Self::ReversePath => (0..3).map(Interval::of).collect(),
        }
    }
}

/// What a packet's destination is to the machine, by the routing table
/// and the interface it came in on: the routing decision's input, and what
/// `fib daddr` answers.
pub mod destination {
    /// One of the machine's addresses on the interface it came in on.
    pub const ARRIVAL: u128 = 0;
    /// One of the machine's addresses on another interface.
    pub const ELSEWHERE: u128 = 1;
    /// A broadcast address of the interface.
    pub const BROADCAST: u128 = 2;
    /// A multicast address.
    pub const MULTICAST: u128 = 3;
    /// An address beyond the machine, which it forwards to.
    pub const REMOTE: u128 = 4;
}

/// Whether a route leads back to a packet's source: what `fib saddr ...
/// oif missing` answers.
pub mod reverse_path {
    /// Through the interface it came in on.
    pub const STRICT: u128 = 0;
    /// Through another interface alone.
    pub const LOOSE: u128 = 1;
    /// Through none.
    pub const NONE: u128 = 2;
}

/// The atoms of the space, and what each stands for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Space {
    /// The names of the interface atoms, the first two standing for "no
    /// interface" and for "an interface no name here is", then the
    /// loopback and each name, then each pattern ([`PATTERN`]): the atom of
    /// a pattern is every interface whose name begins with its prefix, no
    /// name here is, and no longer prefix of a pattern here begins.
    names: Vec<String>,
    /// The atoms of each numbered dimension, in order, each an interval.
    atoms: Vec<Vec<Interval>>,
    /// The accounts the space names, in order: the atom of the `n`th is
    /// `n` after [`UNNAMED_ACCOUNT`]. Two names are two accounts, each of
    /// its own number -- as the account database of an image holds them.
    accounts: Vec<String>,
    /// What every set of its atoms carries of it ([`Of`]): 27 bits of a
    /// hash of its names, atoms and accounts, the bits of [`CUT_BITS`]
    /// clear, so that two spaces cut alike are one to their sets, and two
    /// cut otherwise two, but for a collision of 27 bits -- which a
    /// programming error that hands a set across spaces would have to meet
    /// to pass unseen.
    fingerprint: u32,
    /// How many atoms each dimension has, in [`DIMENSIONS`]' order, as a
    /// set counts them ([`Of`]).
    sizes: [u32; DIMENSIONS.len()],
}

/// The bits of [`Of::cut`] that say the dimension, below the space's
/// fingerprint: as many as hold the index of every dimension.
const CUT_BITS: u32 = 0x1f;

/// The atom of "no interface".
pub const NO_INTERFACE: usize = 0;

/// The atom of [`Dimension::SocketUser`] of a packet no process's socket
/// sends: one the kernel sends itself -- an ICMP error, a reset, a
/// handshake's answer of the SYN proxy -- from a socket of its own that no
/// file holds, or one that arrives before any socket takes it. `meta
/// skuid` reads no owner there, and no test of it holds, `!=` or not.
pub const NO_SOCKET: usize = 0;

/// The atom of [`Dimension::SocketUser`] of a socket whose owner is no
/// account the space names.
pub const UNNAMED_ACCOUNT: usize = 1;

/// The atom of an interface no name of the space is.
pub const UNNAMED_INTERFACE: usize = 1;

/// What ends an interfaces' pattern, as nftables reads one: every name
/// beginning with what comes before it (nft(8), "INTERFACE NAMES").
pub const PATTERN: char = '*';

/// The prefix `name` stands for where it is a pattern: it ends in
/// [`PATTERN`], nothing before it is one or escapes one, and something
/// comes before it -- a bare `*`, every interface, the space does not
/// model apart from the one no name is.
#[must_use]
pub fn prefix_of(name: &str) -> Option<&str> {
    name.strip_suffix(PATTERN)
        .filter(|prefix| !prefix.is_empty() && !prefix.contains([PATTERN, '\\']))
}

/// What the space is cut at: interfaces' names, and for each numbered
/// dimension the intervals whose ends are boundaries.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Boundaries {
    /// Interfaces' names.
    pub names: Vec<String>,
    /// Intervals of a dimension's numbers.
    pub intervals: Vec<(Dimension, Interval)>,
    /// Accounts' names, which own sockets.
    pub accounts: Vec<String>,
}

impl Space {
    /// The space cut at `boundaries`.
    ///
    /// # Panics
    ///
    /// Where a dimension is cut into more atoms than 32 bits count
    /// ([`Of`]): more boundaries than any ruleset held in memory gives.
    #[must_use]
    pub fn new(boundaries: &Boundaries) -> Self {
        let mut names = vec![String::new(), String::new(), "lo".to_owned()];
        let (patterns, exact): (Vec<&String>, Vec<&String>) = boundaries
            .names
            .iter()
            .partition(|name| prefix_of(name).is_some());
        for name in exact.into_iter().chain(patterns) {
            if !names[2..].contains(name) {
                names.push(name.clone());
            }
        }
        let mut accounts: Vec<String> = Vec::new();
        for account in &boundaries.accounts {
            if !accounts.contains(account) {
                accounts.push(account.clone());
            }
        }
        let atoms = DIMENSIONS
            .iter()
            .map(|dimension| {
                if *dimension == Dimension::SocketUser {
                    // A point each: no socket, an account no name here is,
                    // and every name after them.
                    let mut points = dimension.domain();
                    points.extend(
                        (UNNAMED_ACCOUNT + 1..=UNNAMED_ACCOUNT + accounts.len())
                            .map(|atom| Interval::of(atom as u128)),
                    );
                    return points;
                }
                let mut cuts: Vec<u128> = Vec::new();
                for (cut, interval) in &boundaries.intervals {
                    if cut == dimension {
                        cuts.push(interval.first);
                        if let Some(after) = interval.last.checked_add(1) {
                            cuts.push(after);
                        }
                    }
                }
                cuts.sort_unstable();
                cuts.dedup();
                cut_domain(&dimension.domain(), &cuts)
            })
            .collect();
        let mut hasher = DefaultHasher::new();
        (&names, &atoms, &accounts).hash(&mut hasher);
        let [one, two, three, four, ..] = hasher.finish().to_le_bytes();
        let mut space = Self {
            names,
            atoms,
            accounts,
            fingerprint: u32::from_le_bytes([one, two, three, four]) & !CUT_BITS,
            sizes: [0; DIMENSIONS.len()],
        };
        for dimension in DIMENSIONS {
            let size = space.size(dimension);
            space.sizes[dimension.index()] = u32::try_from(size).unwrap_or_else(|_| {
                panic!("{dimension:?} cut into {size} atoms, more than a set counts")
            });
        }
        space
    }

    /// What a set of `dimension`'s atoms is of.
    #[must_use]
    pub fn of(&self, dimension: Dimension) -> Of {
        Of {
            size: self.sizes[dimension.index()],
            cut: self.fingerprint | dimension.cut() as u32,
        }
    }

    /// No atom of `dimension`.
    #[must_use]
    pub fn none(&self, dimension: Dimension) -> Atoms {
        Atoms::none(self.of(dimension))
    }

    /// Every atom of `dimension`.
    #[must_use]
    pub fn all(&self, dimension: Dimension) -> Atoms {
        Atoms::all(self.of(dimension))
    }

    /// The one atom `atom` of `dimension`.
    ///
    /// # Panics
    ///
    /// Where `atom` is not one of the dimension's ([`Atoms::insert`]).
    #[must_use]
    pub fn only(&self, dimension: Dimension, atom: usize) -> Atoms {
        let mut atoms = self.none(dimension);
        atoms.insert(atom);
        atoms
    }

    /// That `class` is of the space: a class of another, handed to an
    /// evaluation of this one, is refused before anything of it is read.
    ///
    /// # Errors
    ///
    /// [`Inconsistent`] where it is of another space.
    pub fn holds(&self, class: &Class) -> Result<(), Inconsistent> {
        let (held, met) = (self.of(DIMENSIONS[0]), class.atoms(DIMENSIONS[0]).of());
        if held == met {
            Ok(())
        } else {
            Err(Inconsistent { held, met })
        }
    }

    /// The atom of [`Dimension::SocketUser`] of the account `name`: its
    /// own, or, where the space names no such account, that of every
    /// account no name here is.
    #[must_use]
    pub fn account(&self, name: &str) -> usize {
        self.accounts
            .iter()
            .position(|account| account == name)
            .map_or(UNNAMED_ACCOUNT, |place| place + UNNAMED_ACCOUNT + 1)
    }

    /// The owner the atom `atom` of [`Dimension::SocketUser`] stands for.
    #[must_use]
    pub fn owner_at(&self, atom: usize) -> Owner {
        match atom {
            NO_SOCKET => Owner::None,
            UNNAMED_ACCOUNT => Owner::Unnamed,
            named => self
                .accounts
                .get(named - UNNAMED_ACCOUNT - 1)
                .map_or(Owner::Unnamed, |name| Owner::Named(name.clone())),
        }
    }

    /// How many atoms `dimension` has.
    #[must_use]
    pub fn size(&self, dimension: Dimension) -> usize {
        if dimension.is_named() {
            self.names.len()
        } else {
            self.atoms[dimension.index()].len()
        }
    }

    /// The atom of the interface `name`: its own; else that of the
    /// longest pattern here whose prefix it begins with; else that of every
    /// interface no name here is.
    #[must_use]
    pub fn interface(&self, name: &str) -> usize {
        let named = (2..self.names.len())
            .find(|atom| prefix_of(&self.names[*atom]).is_none() && self.names[*atom] == name);
        named
            .or_else(|| {
                (2..self.names.len())
                    .filter_map(|atom| Some((atom, prefix_of(&self.names[atom])?)))
                    .filter(|(_, prefix)| name.starts_with(prefix))
                    .max_by_key(|(_, prefix)| prefix.len())
                    .map(|(atom, _)| atom)
            })
            .unwrap_or(UNNAMED_INTERFACE)
    }

    /// The atoms of the interfaces `name` matches as nftables reads it: a
    /// name's own atom, or every atom of a pattern's -- each name here and
    /// each pattern here whose prefix begins with its prefix.
    #[must_use]
    pub fn matching(&self, name: &str) -> Atoms {
        let Some(prefix) = prefix_of(name) else {
            return self.only(Dimension::InputInterface, self.interface(name));
        };
        let mut atoms = self.none(Dimension::InputInterface);
        for (atom, written) in self.names.iter().enumerate().skip(3) {
            if prefix_of(written).unwrap_or(written).starts_with(prefix) {
                atoms.insert(atom);
            }
        }
        if "lo".starts_with(prefix) {
            atoms.insert(2);
        }
        atoms
    }

    /// The name of the interface atom `atom`; `None` for "no interface",
    /// for an interface no name is, and for a pattern's.
    #[must_use]
    pub fn name(&self, atom: usize) -> Option<&str> {
        (atom >= 2 && prefix_of(&self.names[atom]).is_none()).then(|| self.names[atom].as_str())
    }

    /// The interface the atom `atom` stands for.
    #[must_use]
    pub fn interface_at(&self, atom: usize) -> Interface {
        match self.name(atom) {
            Some(name) => Interface::Named(name.to_owned()),
            None if atom == NO_INTERFACE => Interface::None,
            None if atom == UNNAMED_INTERFACE => Interface::Unnamed,
            None => {
                Interface::Beginning(prefix_of(&self.names[atom]).unwrap_or_default().to_owned())
            }
        }
    }

    /// Every atom of an interface with a name, `lo` among them.
    #[must_use]
    pub fn named_interfaces(&self) -> Atoms {
        let mut atoms = self.none(Dimension::InputInterface);
        for atom in 2..self.names.len() {
            if self.name(atom).is_some() {
                atoms.insert(atom);
            }
        }
        atoms
    }

    /// Every atom of an interface but the loopback: each name here, each
    /// pattern's, and every one no name here is.
    #[must_use]
    pub fn any_interface_but_the_loopback(&self) -> Atoms {
        let named = Dimension::InputInterface;
        self.all(named)
            .but(&self.only(named, NO_INTERFACE))
            .but(&self.only(named, self.interface("lo")))
    }

    /// The atoms of `dimension` that `intervals` cover, each wholly: every
    /// interval's ends are boundaries of the space, or the atoms an end
    /// falls in are taken whole. A dimension's atoms are in order and apart,
    /// so the first an interval meets is found by halving, and the rest
    /// follow it up to the interval's end.
    #[must_use]
    pub fn covering(&self, dimension: Dimension, intervals: &[Interval]) -> Atoms {
        let atoms = &self.atoms[dimension.index()];
        let mut covered = self.none(dimension);
        for interval in intervals {
            let first = atoms.partition_point(|atom| atom.last < interval.first);
            for (index, atom) in atoms.iter().enumerate().skip(first) {
                if atom.first > interval.last {
                    break;
                }
                covered.insert(index);
            }
        }
        covered
    }

    /// The interval atom `atom` of `dimension` stands for.
    #[must_use]
    pub fn interval(&self, dimension: Dimension, atom: usize) -> Interval {
        self.atoms[dimension.index()][atom]
    }

    /// The class of every packet.
    #[must_use]
    pub fn everything(&self) -> Class {
        Class {
            dimensions: DIMENSIONS
                .iter()
                .map(|dimension| self.all(*dimension))
                .collect(),
        }
    }
}

/// `domain` cut at `cuts`: its intervals, each split where a cut falls
/// inside it.
fn cut_domain(domain: &[Interval], cuts: &[u128]) -> Vec<Interval> {
    let mut atoms = Vec::new();
    for interval in domain {
        let mut first = interval.first;
        for cut in cuts {
            if *cut > first && *cut <= interval.last {
                atoms.push(Interval {
                    first,
                    last: cut - 1,
                });
                first = *cut;
            }
        }
        atoms.push(Interval {
            first,
            last: interval.last,
        });
    }
    atoms
}

/// What a set of atoms is of: the space that cut them, by its
/// fingerprint, and the cut of one dimension in it ([`Dimension::cut`]),
/// with how many atoms that cut has -- in eight bytes, so that a set is
/// no larger for knowing it and asks it in one comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Of {
    /// How many atoms the cut has.
    size: u32,
    /// The space's fingerprint, 27 bits of a hash of its names, atoms and
    /// accounts, above the index of the dimension whose cut it is
    /// ([`CUT_BITS`]).
    cut: u32,
}

impl Of {
    /// The dimension whose cut it is.
    #[must_use]
    pub fn cut(&self) -> Dimension {
        // An index of `DIMENSIONS`, as the space wrote it.
        DIMENSIONS[(self.cut & CUT_BITS) as usize]
    }

    /// How many atoms the cut has.
    #[must_use]
    pub fn size(&self) -> usize {
        self.size as usize
    }
}

impl fmt::Display for Of {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let cut = self.cut();
        if cut.is_named() {
            formatter.write_str("the interfaces")?;
        } else {
            write!(formatter, "{cut:?}")?;
        }
        write!(
            formatter,
            ", {} atoms, of the space {:07x}",
            self.size,
            self.cut >> CUT_BITS.count_ones()
        )
    }
}

atomos_error::error! {
    /// Two sets of atoms the evaluation was to hold together that are not of
    /// one cut: of two spaces -- a class of one evaluation handed to another
    /// -- or of two dimensions of one space. Refused, never zipped: two such
    /// sets zipped lose the longer's atoms past the shorter's, or say another
    /// packet than either does, and a proof of the firewall that can be wrong
    /// is worse than none.
    #[error(
        "a set of atoms of {met} met one of {held}: the evaluation holds together the sets of one \
         cut alone"
    )]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Inconsistent {
        /// What the set it was held to is of.
        pub held: Of,
        /// What the set it met is of.
        pub met: Of,
    }
}

/// A set of a dimension's atoms, made by the [`Space`] that cut them and
/// knowing what it is of: every set combined with it must be of the same
/// cut ([`Inconsistent`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Atoms {
    /// One bit for each atom.
    words: Vec<u64>,
    /// What it is of.
    of: Of,
}

impl Atoms {
    /// No atom of `of`.
    fn none(of: Of) -> Self {
        Self {
            words: vec![0; of.size().div_ceil(64)],
            of,
        }
    }

    /// Every atom of `of`: each word whole, and the last only up to its
    /// size -- a word at a time, not an atom at a time, as every class of
    /// every packet a proof begins from is made of these.
    fn all(of: Of) -> Self {
        let mut words = vec![u64::MAX; of.size().div_ceil(64)];
        if let Some(last) = words.last_mut()
            && of.size() % 64 != 0
        {
            *last = (1 << (of.size() % 64)) - 1;
        }
        Self { words, of }
    }

    /// What it is of.
    #[must_use]
    pub fn of(&self) -> Of {
        self.of
    }

    /// `atom` added: one of the dimension's, below its size, so that no
    /// bit at or past the size is ever set and [`Atoms::iter`] yields the
    /// dimension's atoms alone.
    ///
    /// # Panics
    ///
    /// Where `atom` is not below the dimension's size: a programming
    /// error, an atom of another dimension.
    pub fn insert(&mut self, atom: usize) {
        assert!(
            atom < self.of.size(),
            "atom {atom} lies outside its dimension of {} atoms",
            self.of.size
        );
        self.words[atom / 64] |= 1 << (atom % 64);
    }

    /// Whether `atom` is in it.
    #[must_use]
    pub fn contains(&self, atom: usize) -> bool {
        self.words[atom / 64] & (1 << (atom % 64)) != 0
    }

    /// Whether it holds no atom.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.words.iter().all(|word| *word == 0)
    }

    /// That `other` is of its cut: the one check of every combination of
    /// two sets, a comparison of what each is of.
    ///
    /// # Errors
    ///
    /// [`Inconsistent`] where `other` is of another space or dimension.
    fn held_with(&self, other: &Self) -> Result<(), Inconsistent> {
        if self.of == other.of {
            Ok(())
        } else {
            Err(Inconsistent {
                held: self.of,
                met: other.of,
            })
        }
    }

    /// Whether an atom is in both: [`Atoms::and`] not empty, asked without
    /// making it.
    ///
    /// # Errors
    ///
    /// [`Inconsistent`] where `other` is of another space or dimension.
    pub fn meets(&self, other: &Self) -> Result<bool, Inconsistent> {
        self.held_with(other)?;
        Ok(self.touches(other))
    }

    /// The atoms in both.
    ///
    /// # Errors
    ///
    /// [`Inconsistent`] where `other` is of another space or dimension.
    pub fn and(&self, other: &Self) -> Result<Self, Inconsistent> {
        self.held_with(other)?;
        Ok(self.both(other))
    }

    /// The atoms in either.
    ///
    /// # Errors
    ///
    /// [`Inconsistent`] where `other` is of another space or dimension.
    pub fn or(&self, other: &Self) -> Result<Self, Inconsistent> {
        self.held_with(other)?;
        Ok(self.combined(other, |one, two| one | two))
    }

    /// The atoms in it and not in `other`.
    ///
    /// # Errors
    ///
    /// [`Inconsistent`] where `other` is of another space or dimension.
    pub fn without(&self, other: &Self) -> Result<Self, Inconsistent> {
        self.held_with(other)?;
        Ok(self.but(other))
    }

    /// The atoms of the dimension it is not: of its own cut, so asked of
    /// nothing else.
    #[must_use]
    pub fn complement(&self) -> Self {
        Self::all(self.of).but(self)
    }

    /// Whether every atom of it is in `other`.
    ///
    /// # Errors
    ///
    /// [`Inconsistent`] where `other` is of another space or dimension.
    pub fn is_within(&self, other: &Self) -> Result<bool, Inconsistent> {
        self.held_with(other)?;
        Ok(self.but(other).is_empty())
    }

    /// Whether an atom is in both, of a set [`Atoms::held_with`] it.
    fn touches(&self, other: &Self) -> bool {
        self.words
            .iter()
            .zip(&other.words)
            .any(|(one, two)| one & two != 0)
    }

    /// The atoms in both, of a set [`Atoms::held_with`] it.
    fn both(&self, other: &Self) -> Self {
        self.combined(other, |one, two| one & two)
    }

    /// The atoms in it and not in `other`, a set [`Atoms::held_with`] it.
    fn but(&self, other: &Self) -> Self {
        self.combined(other, |one, two| one & !two)
    }

    /// Its words and `other`'s, of a set [`Atoms::held_with`] it and so of
    /// as many words, each pair made one by `word`.
    fn combined(&self, other: &Self, word: impl Fn(u64, u64) -> u64) -> Self {
        Self {
            words: self
                .words
                .iter()
                .zip(&other.words)
                .map(|(one, two)| word(*one, *two))
                .collect(),
            of: self.of,
        }
    }

    /// Its atoms, in order: a word at a time, each of its set bits taken
    /// lowest first, not every atom of the dimension asked in turn.
    pub fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        self.words.iter().enumerate().flat_map(|(index, word)| {
            let mut rest = *word;
            std::iter::from_fn(move || {
                (rest != 0).then(|| {
                    let bit = rest.trailing_zeros() as usize;
                    rest &= rest - 1;
                    index * 64 + bit
                })
            })
        })
    }
}

/// A class of packets: those whose value of every dimension is in one of
/// the class's atoms of it -- a product of sets, a cube. Made by its
/// [`Space`] alone, each dimension's set of that dimension's cut, and kept
/// so: a set put in it is held to the one it replaces ([`Class::narrowed`],
/// [`Class::set`]), so that two classes of one space are of one cut in
/// every dimension, and an operation on two asks it once, not a
/// dimension at a time.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Class {
    /// The atoms of each dimension, in [`DIMENSIONS`]' order.
    dimensions: Vec<Atoms>,
}

impl Class {
    /// The atoms of `dimension`.
    #[must_use]
    pub fn atoms(&self, dimension: Dimension) -> &Atoms {
        &self.dimensions[dimension.index()]
    }

    /// That `other` is of its space, and so of its cut in every dimension:
    /// what the first dimension's sets are of compared, which says the
    /// rest's.
    ///
    /// # Errors
    ///
    /// [`Inconsistent`] where `other` is of another space.
    fn held_with(&self, other: &Self) -> Result<(), Inconsistent> {
        self.dimensions[0].held_with(&other.dimensions[0])
    }

    /// The class with `dimension` held to `atoms` of it as well.
    ///
    /// # Errors
    ///
    /// [`Inconsistent`] where `atoms` are of another space, or of another
    /// dimension.
    pub fn narrowed(mut self, dimension: Dimension, atoms: &Atoms) -> Result<Self, Inconsistent> {
        let held = self.dimensions[dimension.index()].and(atoms)?;
        self.dimensions[dimension.index()] = held;
        Ok(self)
    }

    /// The class with `dimension` made `atoms`, whatever it was: what a
    /// statement that sets a field does.
    ///
    /// # Errors
    ///
    /// [`Inconsistent`] where `atoms` are of another space, or of another
    /// dimension.
    pub fn set(mut self, dimension: Dimension, atoms: Atoms) -> Result<Self, Inconsistent> {
        self.dimensions[dimension.index()].held_with(&atoms)?;
        self.dimensions[dimension.index()] = atoms;
        Ok(self)
    }

    /// Whether it holds no packet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.dimensions.iter().any(Atoms::is_empty)
    }

    /// The packets in it and in `other`; `None` where there are none, known
    /// before anything is made where a dimension holds no atom of both.
    ///
    /// # Errors
    ///
    /// [`Inconsistent`] where `other` is of another space.
    pub fn and(&self, other: &Self) -> Result<Option<Self>, Inconsistent> {
        self.held_with(other)?;
        Ok(self.both(other))
    }

    /// The packets in it and in `other`, of a class [`Class::held_with`]
    /// it.
    fn both(&self, other: &Self) -> Option<Self> {
        if !self
            .dimensions
            .iter()
            .zip(&other.dimensions)
            .all(|(one, two)| one.touches(two))
        {
            return None;
        }
        let class = Self {
            dimensions: self
                .dimensions
                .iter()
                .zip(&other.dimensions)
                .map(|(one, two)| one.both(two))
                .collect(),
        };
        Some(class)
    }

    /// The packets in it and not in `other`, as classes no packet is in two
    /// of.
    ///
    /// # Errors
    ///
    /// [`Inconsistent`] where `other` is of another space.
    pub fn without(&self, other: &Self) -> Result<Vec<Self>, Inconsistent> {
        self.held_with(other)?;
        Ok(self.but(other))
    }

    /// The packets in it and not in `other`, of a class
    /// [`Class::held_with`] it.
    fn but(&self, other: &Self) -> Vec<Self> {
        if self.both(other).is_none() {
            // An empty class has no piece.
            return if self.is_empty() {
                Vec::new()
            } else {
                vec![self.clone()]
            };
        }
        let mut pieces = Vec::new();
        let mut kept = self.clone();
        for index in 0..DIMENSIONS.len() {
            let outside = kept.dimensions[index].but(&other.dimensions[index]);
            if !outside.is_empty() {
                let mut piece = kept.clone();
                piece.dimensions[index] = outside;
                pieces.push(piece);
            }
            kept.dimensions[index] = kept.dimensions[index].both(&other.dimensions[index]);
        }
        pieces
    }

    /// The packets in it and in none of `region`'s classes.
    ///
    /// # Errors
    ///
    /// [`Inconsistent`] where a class of `region` is of another space.
    pub fn without_all(&self, region: &[Self]) -> Result<Vec<Self>, Inconsistent> {
        for taken in region {
            self.held_with(taken)?;
        }
        let mut left = vec![self.clone()];
        for taken in region {
            left = left.iter().flat_map(|class| class.but(taken)).collect();
            if left.is_empty() {
                break;
            }
        }
        Ok(left)
    }

    /// Whether every packet of it is in `other`.
    ///
    /// # Errors
    ///
    /// [`Inconsistent`] where `other` is of another space.
    pub fn is_within(&self, other: &Self) -> Result<bool, Inconsistent> {
        self.held_with(other)?;
        Ok(self
            .dimensions
            .iter()
            .zip(&other.dimensions)
            .all(|(one, two)| one.but(two).is_empty()))
    }

    /// One packet of it, which stands for all of it.
    #[must_use]
    pub fn packet(&self, space: &Space) -> Packet {
        let first = |dimension: Dimension| {
            self.atoms(dimension)
                .iter()
                .next()
                .unwrap_or(UNNAMED_INTERFACE)
        };
        let numbers = DIMENSIONS
            .iter()
            .map(|dimension| {
                if dimension.is_named() {
                    return 0;
                }
                let interval = space.interval(*dimension, first(*dimension));
                // Past the first where the atom has room: a prefix's first
                // address names the network, not a host on it.
                if interval.last - interval.first >= 2 {
                    interval.first + 1
                } else {
                    interval.first
                }
            })
            .collect();
        Packet {
            input: space.interface_at(first(Dimension::InputInterface)),
            output: space.interface_at(first(Dimension::OutputInterface)),
            owner: space.owner_at(first(Dimension::SocketUser)),
            numbers,
        }
    }
}

/// An interface a packet arrives on or leaves by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Interface {
    /// None: a packet addressed to the machine leaves by none.
    None,
    /// One no name of the ruleset or the plan is.
    Unnamed,
    /// One no name of the ruleset or the plan is, whose name begins with
    /// the prefix of a pattern of the ruleset's.
    Beginning(String),
    /// One by its name.
    Named(String),
}

impl fmt::Display for Interface {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => formatter.write_str("none"),
            Self::Unnamed => formatter.write_str("an interface the plan does not name"),
            Self::Beginning(prefix) => write!(
                formatter,
                "an interface the plan does not name, its name beginning `{prefix}`"
            ),
            Self::Named(name) => formatter.write_str(name),
        }
    }
}

/// Who owns the socket a packet leaves by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Owner {
    /// No process's socket ([`NO_SOCKET`]).
    None,
    /// An account no name of the ruleset or the plan is.
    Unnamed,
    /// An account by its name.
    Named(String),
}

impl fmt::Display for Owner {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => formatter.write_str("no process's socket"),
            Self::Unnamed => formatter.write_str("an account the plan does not name"),
            Self::Named(name) => formatter.write_str(name),
        }
    }
}

/// One packet, standing for its class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    /// The interface it came in on.
    input: Interface,
    /// The interface it leaves by.
    output: Interface,
    /// Who owns the socket it leaves by.
    owner: Owner,
    /// Its number of each numbered dimension, in [`DIMENSIONS`]' order; 0
    /// at the named ones'.
    numbers: Vec<u128>,
}

impl Packet {
    /// Its number of `dimension`, a numbered one; 0 for a named one.
    #[must_use]
    pub fn number(&self, dimension: Dimension) -> u128 {
        self.numbers[dimension.index()]
    }

    /// The interface it came in on, of [`Dimension::InputInterface`], or
    /// leaves by, of any other.
    #[must_use]
    pub fn interface(&self, dimension: Dimension) -> &Interface {
        if dimension == Dimension::InputInterface {
            &self.input
        } else {
            &self.output
        }
    }
}

impl fmt::Display for Packet {
    /// The packet as a person reads it: `tcp from 192.168.10.2 port 1 to
    /// 10.0.0.1 port 22 (new, flags syn), in on private, out on uplink`;
    /// an IPv6 packet with its hop limit, `(new, hop limit 255)`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let protocol = self.number(Dimension::Protocol);
        let ipv4 = self.number(Dimension::Family) == families::IPV4;
        let address = |dimension: Dimension| -> String {
            let number = self.number(dimension);
            if ipv4 {
                // The space's IPv4 dimensions hold 32-bit numbers alone.
                Ipv4Addr::from(u32::try_from(number).unwrap_or(u32::MAX)).to_string()
            } else {
                Ipv6Addr::from(number).to_string()
            }
        };
        let (source, target) = if ipv4 {
            (Dimension::Ipv4Source, Dimension::Ipv4Destination)
        } else {
            (Dimension::Ipv6Source, Dimension::Ipv6Destination)
        };
        let named = match protocol {
            protocols::TCP => "tcp".to_owned(),
            protocols::UDP => "udp".to_owned(),
            protocols::ICMP => "icmp".to_owned(),
            protocols::ICMPV6 => "icmpv6".to_owned(),
            other => format!("protocol {other}"),
        };
        let ported = matches!(protocol, protocols::TCP | protocols::UDP);
        let port = |dimension: Dimension| {
            if ported {
                format!(" port {}", self.number(dimension))
            } else {
                String::new()
            }
        };
        let icmp = if matches!(protocol, protocols::ICMP | protocols::ICMPV6) {
            format!(" type {}", self.number(Dimension::IcmpType))
        } else {
            String::new()
        };
        let hops = if ipv4 {
            String::new()
        } else {
            format!(", hop limit {}", self.number(Dimension::HopLimit))
        };
        let state = match self.number(Dimension::State) {
            states::NEW => "new",
            states::ESTABLISHED => "established",
            states::RELATED => "related",
            states::INVALID => "invalid",
            _ => "untracked",
        };
        let tcp_flags = if protocol == protocols::TCP {
            format!(", flags {}", flags(self.number(Dimension::Flags)))
        } else {
            String::new()
        };
        let leaving = match self.interface(Dimension::OutputInterface) {
            Interface::None => String::new(),
            other => format!(", out on {other}"),
        };
        // What the machine sends arrives on no interface.
        let arriving = match self.interface(Dimension::InputInterface) {
            Interface::None => String::new(),
            other => format!(", in on {other}"),
        };
        let sent = match &self.owner {
            Owner::None => String::new(),
            owner => format!(", sent by {owner}"),
        };
        write!(
            formatter,
            "{named} from {}{} to {}{}{icmp} ({state}{tcp_flags}{hops}){arriving}{leaving}{sent}",
            address(source),
            port(Dimension::SourcePort),
            address(target),
            port(Dimension::DestinationPort),
        )
    }
}

/// TCP flags as nftables writes them, `syn|ack`; `none` for none.
fn flags(bits: u128) -> String {
    let named: Vec<&str> = ["fin", "syn", "rst", "psh", "ack", "urg"]
        .iter()
        .enumerate()
        .filter(|(bit, _)| bits & (1 << bit) != 0)
        .map(|(_, name)| *name)
        .collect();
    if named.is_empty() {
        "none".to_owned()
    } else {
        named.join("|")
    }
}

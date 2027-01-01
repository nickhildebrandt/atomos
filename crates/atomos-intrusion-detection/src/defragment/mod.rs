// SPDX-License-Identifier: Apache-2.0

//! IPv4's and IPv6's fragments joined into their datagrams as the target
//! joins them (RFC 791 section 3.2, RFC 8200 section 4.5), each overlap
//! resolved by the destination's [`Policy`], within a memory and a time
//! bound.
//!
//! **What a datagram holds.** Each fragment as it came -- the range it
//! reaches and the bytes it lays, the *piece* --, and the *runs*: the
//! places held, each run a stretch of places whose bytes one piece gives,
//! kept in the order of the places. Its memory is the bytes that came and
//! a few words a fragment, never its extent: a fragment far out holds its
//! own bytes and no more. A fragment that comes is laid run by run: places
//! no run holds are taken; a run it overlaps becomes the newer fragment's
//! where the policy, comparing the run's piece's range with the newer
//! fragment's, says the newer wins ([`Policy::newer_wins`]), and stays the
//! original's otherwise. Every overlap is said as it comes, as Suricata
//! says it whatever the bytes: its version's
//! [`DecodeEvent::Ipv4FragmentOverlap`] or
//! [`DecodeEvent::Ipv6FragmentOverlap`], and beside it
//! [`DecodeEvent::FragmentOverlapSame`] where bytes agree. A fragment's work
//! is its length and the runs it meets; a datagram is laid from at most
//! [`DefragmentLimits::most_fragments`] of them.
//!
//! **When it is whole.** Once its last fragment (no more to follow) has
//! said where it ends, every place up to there is held, and its first
//! fragment's header is known: the runs are laid out one after the other
//! under that header, its lengths set and its fragment fields cleared --
//! IPv4's checksum computed again --, so that [`crate::decode::datagram`]
//! reads it whole.
//!
//! **Linux's own rules.** A destination joined by [`Policy::Linux`] is
//! joined by the rules of the kernel atomos boots, not by a rule over two
//! pieces: Linux discards a datagram whole once a fragment overlaps it --
//! since 4.19 for IPv4, as RFC 5722 asks of IPv6 --, ignores a fragment
//! that lies within bytes it holds in one run (an exact duplicate among
//! them), and discards a datagram whose ends disagree, whose fragment holds
//! no byte, or, for IPv6, whose fragment that is not its last is not a
//! multiple of eight bytes long or reaches past 65,535 (Linux 7.3.10's
//! `inet_frag_queue_insert` in `net/ipv4/inet_fragment.c`, `ip_frag_queue`
//! in `net/ipv4/ip_fragment.c` and `ip6_frag_queue` in
//! `net/ipv6/reassembly.c`); whole, it discards one too long under its
//! first fragment's header, or whose fragments' ECN marks mix
//! "not ECN-capable" with another (`ip_frag_ecn_table`); and a fragment
//! header -- atomic or not -- past one a packet crossed already, in its
//! own chain or in the datagram joined from it, is refused with its
//! datagram, never joined (`ipv6_frag_rcv`, its `IP6SKB_FRAGMENTED`;
//! [`Defragmenter::refuse_as_linux`]).
//! A run is Linux's:
//! the fragments that came one after the other, each beginning where the
//! one before it ended at the far end of the datagram; a fragment that comes
//! inside the places held is a run of its own. An IPv4 fragment that is
//! not the last is cut to a multiple of eight bytes, as Linux cuts it. Each
//! datagram discarded is said by an event of its own,
//! [`DecodeEvent::FragmentDiscarded`], at most
//! [`DefragmentLimits::discards_said`] a second of one source among at most
//! [`DefragmentLimits::discarding_sources`] kept, so that one source's
//! flood is not the others' silence, and every one counted; the overlap
//! that discarded it is said as for every policy. Each network watched
//! keeps an equal share of the sources in a room of its own: sources a
//! sender on one network makes up fill that network's room alone. What
//! goes unsaid on its own is never silent: once a second at most, each
//! network where discards went unsaid is said with their count
//! ([`UnsaidDiscards`], [`DecodeEvent::FragmentDiscardsUnsaid`]). A
//! fragment of the same datagram that comes after begins it anew, as Linux
//! begins a new queue.
//!
//! **Bounds.** Every byte a datagram holds -- its pieces' bytes and
//! records, its runs, its header and a fixed cost of its own -- is reserved
//! from the defragmenter's account ([`atomos_budget`]) before it is held. A
//! fragment that finds the account full first gives up the datagrams past
//! their time, then those whose time runs out first, each counted and said
//! ([`DecodeEvent::FragmentTimeout`]), and where that is not enough it gives
//! up its own datagram: never a silent loss. A datagram is given up once
//! its version's wait ([`DefragmentLimits::timeout`]) has passed since its
//! first fragment, as the target gives it up.

use std::collections::BTreeMap;
use std::net::IpAddr;

use atomos_budget::{Budget, Limits, Reservation, Resource};
use atomos_lookup::Lookup;

use crate::decode::{Family, Fragment, Ip, transport_at};
use crate::event::{DecodeEvent, Events};
use crate::network::NetworkId;
use crate::policy::Policy;
use crate::{Moment, SECOND};

/// The bounds of a defragmenter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DefragmentLimits {
    /// The bytes all its datagrams may hold at once.
    pub memory: u64,
    /// The nanoseconds an IPv4 datagram waits for its fragments, counted
    /// from its first.
    pub ipv4_timeout: u64,
    /// The nanoseconds an IPv6 datagram waits for its fragments, counted
    /// from its first.
    pub ipv6_timeout: u64,
    /// The most fragments one datagram is laid from: past them its
    /// datagram is given up, as refused.
    pub most_fragments: u16,
    /// The most datagrams discarded by Linux's rules that one source's
    /// events say in one second: past them each is counted
    /// ([`DefragmentCounters::discards_unsaid`]) and said in its network's
    /// [`UnsaidDiscards`], not on its own.
    pub discards_said: u32,
    /// The most sources whose discards in the current second are kept, so
    /// that the count of them is bounded too, shared equally among the
    /// networks watched ([`Defragmenter::watching`]) -- each network's
    /// share a room of its own, so that sources one network's sender makes
    /// up never take another network's room --, the networks not watched
    /// sharing one share more: a discard of a source past its network's
    /// share, while every one it keeps discarded in this second, is counted
    /// and said in its network's [`UnsaidDiscards`], not on its own.
    pub discarding_sources: u16,
}

impl DefragmentLimits {
    /// The nanoseconds a datagram of `family` waits for its fragments.
    #[must_use]
    pub const fn timeout(&self, family: Family) -> u64 {
        match family {
            Family::V4 => self.ipv4_timeout,
            Family::V6 => self.ipv6_timeout,
        }
    }
}

impl Default for DefragmentLimits {
    /// 16 MiB; the waits of the default target, Linux -- thirty seconds
    /// for IPv4 (`net.ipv4.ipfrag_time`), sixty for IPv6
    /// (`net.ipv6.ip6frag_time`, RFC 8200 section 4.5) --, so that bytes it
    /// no longer joins with a resent datagram are not joined here either;
    /// 256 fragments; and eight discards said a second of each of at most
    /// 1,024 sources.
    fn default() -> Self {
        Self {
            memory: 16 << 20,
            ipv4_timeout: 30 * SECOND,
            ipv6_timeout: 60 * SECOND,
            most_fragments: 256,
            discards_said: 8,
            discarding_sources: 1024,
        }
    }
}

/// What a defragmenter did, counted from its start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DefragmentCounters {
    /// Fragments handed to it.
    pub fragments: u64,
    /// Datagrams it joined and gave out.
    pub joined: u64,
    /// Fragments that overlapped bytes held already.
    pub overlaps: u64,
    /// Datagrams given up because their time ran out.
    pub timed_out: u64,
    /// Datagrams given up to make room within the memory bound.
    pub given_up_for_memory: u64,
    /// Fragments refused: of a datagram too large, or past the most
    /// fragments of one (whose datagram is then given up).
    pub refused: u64,
    /// Datagrams discarded whole by Linux's rules.
    pub discarded: u64,
    /// Of those, the ones past their source's discards said in a second
    /// ([`DefragmentLimits::discards_said`]) or past their network's share
    /// of sources ([`DefragmentLimits::discarding_sources`]): not said on
    /// their own, each counted here and in its network's next
    /// [`UnsaidDiscards`].
    pub discards_unsaid: u64,
    /// Fragments Linux's rules ignore: each within bytes a run holds.
    pub duplicates: u64,
    /// The bytes its datagrams hold now.
    pub held_bytes: u64,
    /// The datagrams it holds now.
    pub datagrams: u64,
}

/// The discards of one network not said on their own since its last such
/// record: said once a second at most for each network where any went
/// unsaid ([`DecodeEvent::FragmentDiscardsUnsaid`]), so that a flood that
/// silences the discards' events is itself said, with its count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnsaidDiscards {
    /// The network whose sources' discards went unsaid; for the networks
    /// not watched, which share a room, the first number past the watched.
    pub network: NetworkId,
    /// How many, since its last record.
    pub discards: u64,
}

/// One network's room for the sources whose discards are said.
#[derive(Debug, Default)]
struct Room {
    /// The sources whose datagrams were discarded by Linux's rules, each
    /// with its second and the discards said in it: at most the network's
    /// share of [`DefragmentLimits::discarding_sources`], the room taken
    /// at the network's first discard.
    sources: Lookup<IpAddr, (u64, u32)>,
    /// The discards not said on their own since the network's last
    /// [`UnsaidDiscards`].
    unsaid: u64,
    /// The second its last [`UnsaidDiscards`] was said in.
    said_in: Option<u64>,
    /// The second in which every source kept had discarded already, so
    /// that a source past them finds no room in it without the sources
    /// being looked through again for each of its discards.
    full_in: Option<u64>,
}

/// What a datagram is known by: its network, its version, its addresses,
/// its identification and, for IPv4, its protocol: IPv6 joins by its
/// addresses and identification alone (RFC 8200 section 4.5), the
/// protocol its first fragment's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Key {
    network: NetworkId,
    family: Family,
    source: IpAddr,
    destination: IpAddr,
    identification: u32,
    protocol: u8,
}

impl Key {
    /// The key of `fragment` of `ip` on `network`.
    const fn of(network: NetworkId, ip: &Ip<'_>, fragment: Fragment) -> Self {
        Self {
            network,
            family: ip.family,
            source: ip.source,
            destination: ip.destination,
            identification: fragment.identification,
            protocol: match ip.family {
                Family::V4 => fragment.protocol,
                Family::V6 => 0,
            },
        }
    }
}

/// A fragment as it came: the range it reaches, from its offset to the
/// place past its data, and the bytes it lays from its offset -- its data
/// cut at the end a last fragment said before.
#[derive(Debug)]
struct Piece {
    range: (u32, u32),
    bytes: Vec<u8>,
}

impl Piece {
    /// Its bytes at the places `first` to `past`, which it lays.
    fn at(&self, (first, past): (u32, u32)) -> &[u8] {
        let from = usize::try_from(first.saturating_sub(self.range.0)).unwrap_or(usize::MAX);
        let to = usize::try_from(past.saturating_sub(self.range.0)).unwrap_or(usize::MAX);
        self.bytes.get(from..to).unwrap_or_default()
    }
}

/// A run of places one piece gives: the place past its last, and the
/// piece's number in the order of arrival.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Run {
    past: u32,
    piece: u16,
}

/// A datagram being joined.
#[derive(Debug)]
struct Datagram {
    /// When its time runs out -- its first fragment's moment and its
    /// version's wait --, and its number in the order of arrival: its
    /// place in [`Defragmenter::order`].
    deadline: (Moment, u64),
    /// Each fragment that laid bytes, in the order they came.
    pieces: Vec<Piece>,
    /// The places held, by the first place of each run.
    runs: BTreeMap<u32, Run>,
    /// The places some run holds.
    filled: u32,
    /// The place past the furthest held.
    reach: u32,
    /// Where it ends, once its last fragment said so.
    end: Option<u32>,
    /// Its first fragment's header, once it came, where in it the byte
    /// lies that names the fragment header ([`crate::decode::Fragment::protocol_at`]),
    /// and the protocol it carries.
    header: Option<(Vec<u8>, u16, u8)>,
    /// Where joined by Linux's rules: its runs as Linux keeps them.
    linux: LinuxRuns,
    /// The bytes reserved for all of the above.
    reservation: Reservation,
}

/// A datagram's runs as Linux keeps them (`inet_frag_queue_insert`): each
/// run's first place and the place past its last, the place past its last
/// fragment's last byte (`fragments_tail`), and the ECN marks its fragments
/// carried, one bit each as `ip4_frag_ecn` and `ip6_frag_ecn` make them.
#[derive(Debug, Default)]
struct LinuxRuns {
    runs: BTreeMap<u32, u32>,
    tail: Option<u32>,
    marks: u8,
}

/// Where Linux lays a fragment of the places `offset` to `end`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Placed {
    /// Past the last fragment, beginning where it ended: its run grows.
    Appended,
    /// A run of its own.
    Run,
    /// Within one run: ignored, its datagram kept.
    Duplicate,
    /// Over places held, not within one run: its datagram discarded.
    Overlap,
}

impl LinuxRuns {
    /// Where a fragment of the places `offset` to `end` goes
    /// (`inet_frag_queue_insert`'s cases).
    fn place(&self, offset: u32, end: u32) -> Placed {
        let Some(tail) = self.tail else {
            return Placed::Run;
        };
        if tail < end {
            return match offset.cmp(&tail) {
                std::cmp::Ordering::Less => Placed::Overlap,
                std::cmp::Ordering::Equal => Placed::Appended,
                std::cmp::Ordering::Greater => Placed::Run,
            };
        }
        // The runs are apart, so at most the last one that begins before
        // `end` holds a place before it; a fragment over two runs meets
        // that one beginning past its start.
        match self.runs.range(..end).next_back() {
            Some((&start, &past)) if past > offset => {
                if offset >= start && end <= past {
                    Placed::Duplicate
                } else {
                    Placed::Overlap
                }
            }
            _ => Placed::Run,
        }
    }

    /// The fragment of the places `offset` to `end` laid where `placed`.
    fn lay(&mut self, offset: u32, end: u32, placed: Placed) {
        match placed {
            Placed::Appended => {
                if let Some(mut last) = self.runs.last_entry() {
                    *last.get_mut() = end;
                }
                self.tail = Some(end);
            }
            Placed::Run => {
                self.runs.insert(offset, end);
                if self.tail.is_none_or(|tail| tail < end) {
                    self.tail = Some(end);
                }
            }
            Placed::Duplicate | Placed::Overlap => {}
        }
    }
}

/// The ECN mark of a fragment's header, a bit each as Linux ORs them
/// (`IPFRAG_ECN_*`): not ECN-capable, ECT(1), ECT(0), congestion; none
/// where the header is too short to hold it.
fn mark(family: Family, header: &[u8]) -> u8 {
    let field = match family {
        Family::V4 => header.get(1).map(|tos| tos & 3),
        Family::V6 => header.get(1).map(|byte| (byte >> 4) & 3),
    };
    field.map_or(0, |ecn| 1 << ecn)
}

/// Whether the marks Linux ORs of a datagram's fragments make it drop the
/// datagram (`ip_frag_ecn_table`'s `0xff`): "not ECN-capable" beside any
/// other mark.
const fn marks_refused(marks: u8) -> bool {
    marks & 1 != 0 && marks & !1 != 0
}

/// An entry of the runs: a run's first place and the run.
const ENTRY: usize = std::mem::size_of::<u32>() + std::mem::size_of::<Run>();

/// The bytes one run costs at most: its entry in a B-tree whose nodes are
/// at least half full, with its share of the inner nodes, under four times
/// the entry.
const RUN: u64 = 4 * ENTRY as u64;

/// The runs a fragment is reserved: every run begins at a fragment's first
/// place or at the place past one, so a datagram holds at most two runs a
/// fragment laid -- though one fragment may add more, between runs that
/// stay their own, the reservation of all its fragments holds them.
const RUNS_A_FRAGMENT: u64 = 2;

/// The fixed bytes a datagram costs beside what it holds: itself, its key
/// in the table and in the order, the tables' own room for them, and the
/// first node of its runs and of Linux's runs -- eleven entries and its
/// links each --, which even one run takes whole. A fragment laid by
/// Linux's rules adds one entry to each, within the two runs reserved for
/// it ([`RUNS_A_FRAGMENT`]): an entry of Linux's runs is two places, under
/// one of the runs.
const OVERHEAD: u64 = (std::mem::size_of::<Datagram>()
    + 2 * std::mem::size_of::<Key>()
    + 64
    + 11 * ENTRY
    + 96
    + 11 * LINUX_ENTRY
    + 96) as u64;

/// An entry of Linux's runs: a run's first place and the place past it.
const LINUX_ENTRY: usize = 2 * std::mem::size_of::<u32>();
const _: () = assert!(LINUX_ENTRY <= ENTRY);

/// The fewest bytes a first fragment must hold of its transport's header
/// (RFC 1858 section 3, RFC 7112): TCP's twenty, and eight of UDP's and
/// of ICMP's for either version; nought for another protocol.
const fn smallest_first(protocol: u8) -> usize {
    match protocol {
        6 => 20,
        1 | 17 | 58 => 8,
        _ => 0,
    }
}

/// Whether a fragment of `family` at `offset`, its data `payload` and its
/// first header `protocol`, is a tiny fragment: a first fragment that does
/// not hold its transport's header -- for IPv6 the whole chain of extension
/// headers before it too (RFC 7112) --, or one of TCP at the eighth byte,
/// over the flags (RFC 1858 section 3).
fn tiny(family: Family, offset: u32, protocol: u8, payload: &[u8]) -> bool {
    if offset == 8 && protocol == 6 {
        return true;
    }
    if offset != 0 {
        return false;
    }
    let transport = match family {
        Family::V4 => Some((protocol, 0)),
        Family::V6 => transport_at(protocol, payload),
    };
    transport
        .is_none_or(|(transport, at)| payload.len().saturating_sub(at) < smallest_first(transport))
}

/// IPv4's and IPv6's fragments joined.
#[derive(Debug)]
pub struct Defragmenter {
    limits: DefragmentLimits,
    budget: Budget,
    datagrams: Lookup<Key, Datagram>,
    order: BTreeMap<(Moment, u64), Key>,
    next: u64,
    counters: DefragmentCounters,
    /// Each network's room of the sources whose discards are said, by its
    /// number, the networks not watched sharing the last: one more than
    /// the networks watched ([`Defragmenter::watching`]).
    rooms: Vec<Room>,
    /// The sources one room keeps at most: an equal share of
    /// [`DefragmentLimits::discarding_sources`] among the networks
    /// watched, so that the rooms together hold no more than the one
    /// room of every network did, and one share more for the networks
    /// not watched.
    share: usize,
}

impl Defragmenter {
    /// A defragmenter of `limits`, its bytes drawn from an account of its
    /// own below `budget`.
    #[must_use]
    pub fn new(limits: DefragmentLimits, budget: &Budget) -> Self {
        Self {
            limits,
            budget: budget.child(Limits {
                bytes: limits.memory,
                work: u64::MAX,
            }),
            datagrams: Lookup::new(),
            order: BTreeMap::new(),
            next: 0,
            counters: DefragmentCounters::default(),
            rooms: Vec::new(),
            share: 0,
        }
        .watching(1)
    }

    /// The defragmenter with a room of sources for each of `networks`
    /// watched -- the numbers below it -- and one for every other network.
    #[must_use]
    pub fn watching(mut self, networks: usize) -> Self {
        let watched = networks.clamp(1, usize::from(u16::MAX));
        self.share = (usize::from(self.limits.discarding_sources) / watched).max(1);
        self.rooms = std::iter::repeat_with(Room::default)
            .take(watched + 1)
            .collect();
        self
    }

    /// What it did, and what it holds now.
    #[must_use]
    pub fn counters(&self) -> DefragmentCounters {
        DefragmentCounters {
            held_bytes: self.budget.drawn(Resource::Bytes),
            datagrams: self.datagrams.len() as u64,
            ..self.counters
        }
    }

    /// The fragment `ip` of `network`, its destination joining by
    /// `policy`, laid at `now`: its datagram's bytes once whole -- its
    /// header and its data, as [`crate::decode::datagram`] reads them --,
    /// else `None`. What was odd is added to `events`. A packet that is no
    /// fragment is none of its business: `None`.
    pub fn insert(
        &mut self,
        network: NetworkId,
        ip: &Ip<'_>,
        policy: Policy,
        now: Moment,
        events: &mut Events,
    ) -> Option<Vec<u8>> {
        let fragment = ip.fragment?;
        self.counters.fragments += 1;
        if policy == Policy::Linux {
            return self.insert_as_linux(network, ip, fragment, now, events);
        }
        let offset = u32::from(fragment.offset);
        let length = u32::try_from(ip.payload.len()).unwrap_or(u32::MAX);
        let reach = offset.saturating_add(length);
        if too_large(ip, reach) {
            events.insert(match ip.family {
                Family::V4 => DecodeEvent::Ipv4FragmentTooLarge,
                Family::V6 => DecodeEvent::Ipv6FragmentTooLarge,
            });
            self.counters.refused += 1;
            return None;
        }
        if fragment.more && length % 8 != 0 {
            events.insert(match ip.family {
                Family::V4 => DecodeEvent::FragmentNotAligned,
                Family::V6 => DecodeEvent::Ipv6FragmentInvalidLength,
            });
        }
        if tiny(ip.family, offset, fragment.protocol, ip.payload) {
            events.insert(DecodeEvent::FragmentTiny);
        }
        let key = Key::of(network, ip, fragment);
        let mut datagram = self.take(&key, now, events)?;
        if datagram.pieces.len() >= usize::from(self.limits.most_fragments) {
            self.counters.refused += 1;
            self.forget(&datagram);
            return None;
        }
        if let Some((first, past)) = bounds(&mut datagram, offset, reach, fragment.more, events) {
            let header = if offset == 0 && datagram.header.is_none() {
                ip.header.len()
            } else {
                0
            };
            if !self.room(&key, &mut datagram, past - first, header, now, events) {
                self.counters.given_up_for_memory += 1;
                events.insert(DecodeEvent::FragmentTimeout);
                self.forget(&datagram);
                return None;
            }
            let newer = Piece {
                range: (offset, reach),
                bytes: ip
                    .payload
                    .get(..usize::try_from(past - first).unwrap_or(usize::MAX))
                    .unwrap_or(ip.payload)
                    .to_vec(),
            };
            lay(
                &mut datagram,
                (first, past),
                newer,
                (policy, ip.family),
                events,
                &mut self.counters,
            );
            if header > 0 {
                datagram.header =
                    Some((ip.header.to_vec(), fragment.protocol_at, fragment.protocol));
            }
            if too_long(&datagram, ip.family) {
                events.insert(match ip.family {
                    Family::V4 => DecodeEvent::Ipv4FragmentTooLarge,
                    Family::V6 => DecodeEvent::Ipv6FragmentTooLarge,
                });
                self.counters.refused += 1;
                self.forget(&datagram);
                return None;
            }
        }
        if let Some(joined) = joined(&datagram, ip.family) {
            self.counters.joined += 1;
            self.forget(&datagram);
            return Some(joined);
        }
        self.datagrams.insert(key, datagram);
        None
    }

    /// The packet `ip` on `network` at `now`, which crossed a fragment
    /// header past another -- inside a datagram this defragmenter joined,
    /// or after an atomic fragment header in its own chain --, for a
    /// destination that joins as Linux joins: refused as the kernel refuses
    /// a fragment header in a packet that crossed one already
    /// (`ipv6_frag_rcv`, a packet marked `IP6SKB_FRAGMENTED`, an atomic
    /// fragment header marking it too), its datagram discarded, counted
    /// and said as every discard of Linux's rules, and nothing laid.
    pub fn refuse_as_linux(
        &mut self,
        network: NetworkId,
        ip: &Ip<'_>,
        now: Moment,
        events: &mut Events,
    ) {
        self.counters.fragments += u64::from(ip.fragment.is_some());
        self.discarded(network, ip.source, now, events);
    }

    /// [`Defragmenter::insert`] of `fragment` of `ip` for a destination
    /// that joins as Linux joins ([`Policy::Linux`]; the module's "Linux's
    /// own rules").
    fn insert_as_linux(
        &mut self,
        network: NetworkId,
        ip: &Ip<'_>,
        fragment: Fragment,
        now: Moment,
        events: &mut Events,
    ) -> Option<Vec<u8>> {
        let offset = u32::from(fragment.offset);
        let length = u32::try_from(ip.payload.len()).unwrap_or(u32::MAX);
        let mut end = offset.saturating_add(length);
        if tiny(ip.family, offset, fragment.protocol, ip.payload) {
            events.insert(DecodeEvent::FragmentTiny);
        }
        let key = Key::of(network, ip, fragment);
        let mut datagram = self.take(&key, now, events)?;
        if datagram.pieces.len() >= usize::from(self.limits.most_fragments) {
            self.counters.refused += 1;
            self.forget(&datagram);
            return None;
        }
        if !linux_ends(
            &mut datagram,
            ip.family,
            (offset, &mut end),
            fragment.more,
            events,
        ) {
            self.discard(&key, &datagram, now, events);
            return None;
        }
        // The fragment's bytes up to its end, cut where Linux cut it.
        let laid = ip
            .payload
            .get(..usize::try_from(end - offset).unwrap_or(usize::MAX))
            .unwrap_or(ip.payload);
        let placed = datagram.linux.place(offset, end);
        if matches!(placed, Placed::Duplicate | Placed::Overlap) {
            events.insert(match ip.family {
                Family::V4 => DecodeEvent::Ipv4FragmentOverlap,
                Family::V6 => DecodeEvent::Ipv6FragmentOverlap,
            });
            if agrees(&datagram, offset, laid) {
                events.insert(DecodeEvent::FragmentOverlapSame);
            }
            self.counters.overlaps += 1;
            if placed == Placed::Overlap {
                self.discard(&key, &datagram, now, events);
                return None;
            }
            self.counters.duplicates += 1;
            self.datagrams.insert(key, datagram);
            return None;
        }
        let header = if offset == 0 && datagram.header.is_none() {
            ip.header.len()
        } else {
            0
        };
        if !self.room(&key, &mut datagram, end - offset, header, now, events) {
            self.counters.given_up_for_memory += 1;
            events.insert(DecodeEvent::FragmentTimeout);
            self.forget(&datagram);
            return None;
        }
        let piece = u16::try_from(datagram.pieces.len()).unwrap_or(u16::MAX);
        datagram.linux.lay(offset, end, placed);
        datagram.linux.marks |= mark(ip.family, ip.header);
        datagram.runs.insert(offset, Run { past: end, piece });
        datagram.filled += end - offset;
        datagram.pieces.push(Piece {
            range: (offset, end),
            bytes: laid.to_vec(),
        });
        if header > 0 {
            datagram.header = Some((ip.header.to_vec(), fragment.protocol_at, fragment.protocol));
        }
        if datagram.end != Some(datagram.filled) || datagram.header.is_none() {
            self.datagrams.insert(key, datagram);
            return None;
        }
        // Whole: Linux's own last refusals, in its order (`ip_frag_reasm`,
        // `ip6_frag_reasm`): the marks, then the length.
        if marks_refused(datagram.linux.marks) {
            self.discard(&key, &datagram, now, events);
            return None;
        }
        if too_long(&datagram, ip.family) {
            events.insert(match ip.family {
                Family::V4 => DecodeEvent::Ipv4FragmentTooLarge,
                Family::V6 => DecodeEvent::Ipv6FragmentTooLarge,
            });
            self.discard(&key, &datagram, now, events);
            return None;
        }
        let Some(joined) = joined(&datagram, ip.family) else {
            self.datagrams.insert(key, datagram);
            return None;
        };
        self.counters.joined += 1;
        self.forget(&datagram);
        Some(joined)
    }

    /// `datagram` of `key` discarded whole by Linux's rules at `now`:
    /// forgotten, and counted and said as [`Defragmenter::discarded`] says.
    fn discard(&mut self, key: &Key, datagram: &Datagram, now: Moment, events: &mut Events) {
        self.forget(datagram);
        self.discarded(key.network, key.source, now, events);
    }

    /// A datagram of `source` on `network` discarded whole by Linux's
    /// rules at `now`: counted, and said where its source's discards said
    /// in this second are fewer than the bound -- and where its source is
    /// kept or finds room among those its network keeps --, else counted
    /// in its network's next [`UnsaidDiscards`].
    fn discarded(&mut self, network: NetworkId, source: IpAddr, now: Moment, events: &mut Events) {
        self.counters.discarded += 1;
        let second = now.0 / SECOND;
        let most = self.share;
        let last = self.rooms.len() - 1;
        // A room for every number up to the last, made by `watching`.
        let room = &mut self.rooms[usize::from(network.0).min(last)];
        if room.sources.capacity() == 0 {
            room.sources.reserve(most);
        }
        if !room.sources.contains(&source)
            && room.sources.len() >= most
            && room.full_in != Some(second)
        {
            room.sources.retain(|_, (kept, _)| *kept == second);
            if room.sources.len() >= most {
                room.full_in = Some(second);
            }
        }
        let said = if let Some((kept, said)) = room.sources.get_mut(&source) {
            if *kept != second {
                *kept = second;
                *said = 0;
            }
            let within = *said < self.limits.discards_said;
            if within {
                *said += 1;
            }
            within
        } else if room.sources.len() < most && self.limits.discards_said > 0 {
            room.sources.insert(source, (second, 1));
            true
        } else {
            false
        };
        if said {
            events.insert(DecodeEvent::FragmentDiscarded);
        } else {
            room.unsaid += 1;
            self.counters.discards_unsaid += 1;
        }
    }

    /// Each network's discards not said on their own since its last
    /// record, said at `now` where any were and its last record is of an
    /// earlier second: once a second at most for each network, so that
    /// the record of a flood is itself no flood.
    pub fn unsaid_discards(&mut self, now: Moment) -> Vec<UnsaidDiscards> {
        let second = now.0 / SECOND;
        let mut said = Vec::new();
        for (network, room) in (0..=u16::MAX).zip(&mut self.rooms) {
            if room.unsaid > 0 && room.said_in.is_none_or(|last| last < second) {
                said.push(UnsaidDiscards {
                    network: NetworkId(network),
                    discards: room.unsaid,
                });
                room.unsaid = 0;
                room.said_in = Some(second);
            }
        }
        said
    }

    /// Gives up every datagram whose wait had passed by `now`: how many.
    pub fn expire(&mut self, now: Moment) -> usize {
        let mut given_up = 0;
        while let Some(entry) = self.order.first_entry() {
            if now <= entry.key().0 {
                break;
            }
            // Every datagram in the order is in the table but the one a
            // fragment works on, whose wait has not passed.
            let key = entry.remove();
            self.datagrams.remove(&key);
            self.counters.timed_out += 1;
            given_up += 1;
        }
        given_up
    }

    /// The datagram of `key` taken out of the table to be worked on -- a
    /// new one where there is none, or where its time ran out --; `None`
    /// where not even a new one finds room.
    fn take(&mut self, key: &Key, now: Moment, events: &mut Events) -> Option<Datagram> {
        if let Some(datagram) = self.datagrams.remove(key) {
            if now <= datagram.deadline.0 {
                return Some(datagram);
            }
            self.order.remove(&datagram.deadline);
            self.counters.timed_out += 1;
            events.insert(DecodeEvent::FragmentTimeout);
        }
        let deadline = (
            Moment(now.0.saturating_add(self.limits.timeout(key.family))),
            self.next,
        );
        self.next += 1;
        let mut datagram = Datagram {
            deadline,
            pieces: Vec::new(),
            runs: BTreeMap::new(),
            filled: 0,
            reach: 0,
            end: None,
            header: None,
            linux: LinuxRuns::default(),
            reservation: self.budget.nothing(),
        };
        self.order.insert(deadline, *key);
        if !self.reserve(key, &mut datagram.reservation, OVERHEAD, now, events) {
            self.counters.given_up_for_memory += 1;
            events.insert(DecodeEvent::FragmentTimeout);
            self.order.remove(&deadline);
            return None;
        }
        Some(datagram)
    }

    /// Reserves what `datagram` needs to lay a fragment of `bytes` -- its
    /// bytes, room for its piece, its runs, and `header` bytes of a first
    /// fragment's header -- and grows its pieces' room; whether it found
    /// room.
    fn room(
        &mut self,
        key: &Key,
        datagram: &mut Datagram,
        bytes: u32,
        header: usize,
        now: Moment,
        events: &mut Events,
    ) -> bool {
        let pieces = datagram.pieces.len();
        let more_pieces = if pieces == datagram.pieces.capacity() {
            pieces
                .max(4)
                .min(usize::from(self.limits.most_fragments) - pieces)
        } else {
            0
        };
        let cost = u64::from(bytes)
            + (more_pieces * std::mem::size_of::<Piece>()) as u64
            + RUNS_A_FRAGMENT * RUN
            + header as u64;
        if !self.reserve(key, &mut datagram.reservation, cost, now, events) {
            return false;
        }
        datagram.pieces.reserve_exact(more_pieces);
        true
    }

    /// Grows `reservation` by `bytes`, giving up first the datagrams past
    /// their time, then those whose time runs out first but `key`'s, each
    /// said, until it fits; whether it did.
    fn reserve(
        &mut self,
        key: &Key,
        reservation: &mut Reservation,
        bytes: u64,
        now: Moment,
        events: &mut Events,
    ) -> bool {
        loop {
            if reservation.grow(bytes).is_ok() {
                return true;
            }
            if self.expire(now) > 0 {
                events.insert(DecodeEvent::FragmentTimeout);
                continue;
            }
            let nearest = self
                .order
                .iter()
                .find(|(_, held)| *held != key)
                .map(|(deadline, held)| (*deadline, *held));
            let Some((deadline, held)) = nearest else {
                return false;
            };
            self.order.remove(&deadline);
            self.datagrams.remove(&held);
            self.counters.given_up_for_memory += 1;
            events.insert(DecodeEvent::FragmentTimeout);
        }
    }

    /// `datagram`, taken out of the table, forgotten: its place in the
    /// order with it, its bytes given back as it drops.
    fn forget(&mut self, datagram: &Datagram) {
        self.order.remove(&datagram.deadline);
    }
}

/// Linux's checks of a fragment's ends against its datagram's
/// (`ip_frag_queue`, `ip6_frag_queue`), the fragment of the places
/// `offset` to `end` of `family`, the last where not `more`: whether it may
/// be laid -- else its datagram is discarded --, its end cut to a multiple
/// of eight where Linux cuts an IPv4 fragment that is not the last, the
/// datagram's end and reach set as Linux sets them, each oddity said.
fn linux_ends(
    datagram: &mut Datagram,
    family: Family,
    (offset, end): (u32, &mut u32),
    more: bool,
    events: &mut Events,
) -> bool {
    if family == Family::V6 && *end > u32::from(u16::MAX) {
        events.insert(DecodeEvent::Ipv6FragmentTooLarge);
        return false;
    }
    if more {
        if *end % 8 != 0 {
            match family {
                Family::V4 => {
                    events.insert(DecodeEvent::FragmentNotAligned);
                    *end &= !7;
                }
                Family::V6 => {
                    events.insert(DecodeEvent::Ipv6FragmentInvalidLength);
                    return false;
                }
            }
        }
        if *end > datagram.reach {
            if datagram.end.is_some() {
                events.insert(DecodeEvent::FragmentAfterLast);
                return false;
            }
            datagram.reach = *end;
        }
    } else {
        if *end < datagram.reach || datagram.end.is_some_and(|known| known != *end) {
            events.insert(DecodeEvent::FragmentAfterLast);
            return false;
        }
        datagram.end = Some(*end);
        datagram.reach = *end;
    }
    *end > offset
}

/// Whether `bytes`, laid from `offset`, agree with a byte `datagram` holds
/// at a place both hold.
fn agrees(datagram: &Datagram, offset: u32, bytes: &[u8]) -> bool {
    let past = offset.saturating_add(u32::try_from(bytes.len()).unwrap_or(u32::MAX));
    datagram
        .runs
        .range(..past)
        .rev()
        .take_while(|(_, run)| run.past > offset)
        .any(|(start, run)| {
            let (from, to) = ((*start).max(offset), run.past.min(past));
            datagram
                .pieces
                .get(usize::from(run.piece))
                .is_some_and(|held| {
                    held.at((from, to))
                        .iter()
                        .zip(
                            bytes
                                .get(usize::try_from(from - offset).unwrap_or(usize::MAX)..)
                                .unwrap_or_default(),
                        )
                        .any(|(one, other)| one == other)
                })
        })
}

/// Whether a fragment reaching `reach` makes a datagram longer than
/// its version allows: IPv4's header and data, or IPv6's payload --
/// the unfragmentable part past the fixed header and the data --,
/// above 65,535 bytes.
fn too_large(ip: &Ip<'_>, reach: u32) -> bool {
    let header = u32::try_from(ip.header.len()).unwrap_or(u32::MAX);
    let length = match ip.family {
        Family::V4 => header.saturating_add(reach),
        Family::V6 => header.saturating_sub(40).saturating_add(reach),
    };
    length > u32::from(u16::MAX)
}

/// Whether `datagram` of `family`, its first fragment's header known,
/// reaches past what its version allows under that header -- which a
/// fragment's own check, under its own header, cannot see where the first
/// fragment's header is the longer.
fn too_long(datagram: &Datagram, family: Family) -> bool {
    let Some((header, _, _)) = &datagram.header else {
        return false;
    };
    let header = u32::try_from(header.len()).unwrap_or(u32::MAX);
    let length = match family {
        Family::V4 => header.saturating_add(datagram.reach),
        Family::V6 => header.saturating_sub(40).saturating_add(datagram.reach),
    };
    length > u32::from(u16::MAX)
}

/// The places a fragment from `offset` to `reach` lays in `datagram`,
/// its end said where it is the last: the fragment cut at the end a
/// last fragment said before, a second end or bytes past the end said
/// ([`DecodeEvent::FragmentAfterLast`]); `None` where it lays nothing.
fn bounds(
    datagram: &mut Datagram,
    offset: u32,
    reach: u32,
    more: bool,
    events: &mut Events,
) -> Option<(u32, u32)> {
    match (datagram.end, more) {
        (Some(end), false) if end != reach => events.insert(DecodeEvent::FragmentAfterLast),
        (Some(end), true) if reach > end => events.insert(DecodeEvent::FragmentAfterLast),
        (None, false) if datagram.reach > reach => events.insert(DecodeEvent::FragmentAfterLast),
        (None, false) => datagram.end = Some(reach),
        _ => {}
    }
    let past = datagram.end.map_or(reach, |end| reach.min(end));
    (offset < past).then_some((offset, past))
}

/// The run `run` from `start` added at the end of `laid`, joined to the
/// last one where that is of the same piece and ends at `start`; a run
/// of no place is none.
fn push(laid: &mut Vec<(u32, Run)>, start: u32, run: Run) {
    if run.past <= start {
        return;
    }
    if let Some((_, last)) = laid.last_mut()
        && last.piece == run.piece
        && last.past == start
    {
        last.past = run.past;
        return;
    }
    laid.push((start, run));
}

/// The fragment `newer`, which lays `datagram`'s places `first` to `past`,
/// laid by `policy`, an overlap said as its `family` says it.
fn lay(
    datagram: &mut Datagram,
    (first, past): (u32, u32),
    newer: Piece,
    (policy, family): (Policy, Family),
    events: &mut Events,
    counters: &mut DefragmentCounters,
) {
    let piece = u16::try_from(datagram.pieces.len()).unwrap_or(u16::MAX);
    datagram.reach = datagram.reach.max(past);
    // The runs the fragment meets, from the last back.
    let met: Vec<(u32, Run)> = datagram
        .runs
        .range(..past)
        .rev()
        .take_while(|(_, run)| run.past > first)
        .map(|(start, run)| (*start, *run))
        .collect();
    if met.is_empty() {
        // A fragment over places no run holds yet, every fragment of a
        // datagram that is not attacked, is one run.
        datagram.runs.insert(first, Run { past, piece });
        datagram.filled += past - first;
        datagram.pieces.push(newer);
        return;
    }
    let mut laid = Vec::with_capacity(2 * met.len() + 1);
    let mut place = first;
    let mut same = false;
    for &(start, run) in met.iter().rev() {
        // Every run names a piece the datagram holds: a piece is numbered
        // by the pieces before it, fewer than `most_fragments`, and pushed
        // as its runs are laid; none is taken away.
        let original = &datagram.pieces[usize::from(run.piece)];
        // The run's places before the fragment stay its own; the places
        // before the run that no run holds are the fragment's.
        push(&mut laid, start, Run { past: first, ..run });
        if start > place {
            datagram.filled += start - place;
            push(&mut laid, place, Run { past: start, piece });
        }
        let (from, to) = (start.max(first), run.past.min(past));
        same |= original
            .at((from, to))
            .iter()
            .zip(newer.at((from, to)))
            .any(|(held, came)| held == came);
        let winner = if policy.newer_wins(original.range, newer.range) {
            piece
        } else {
            run.piece
        };
        push(
            &mut laid,
            from,
            Run {
                past: to,
                piece: winner,
            },
        );
        // The run's places past the fragment stay its own.
        push(&mut laid, past, run);
        place = to;
    }
    if past > place {
        datagram.filled += past - place;
        push(&mut laid, place, Run { past, piece });
    }
    for (start, _) in &met {
        datagram.runs.remove(start);
    }
    datagram.runs.extend(laid);
    datagram.pieces.push(newer);
    events.insert(match family {
        Family::V4 => DecodeEvent::Ipv4FragmentOverlap,
        Family::V6 => DecodeEvent::Ipv6FragmentOverlap,
    });
    if same {
        events.insert(DecodeEvent::FragmentOverlapSame);
    }
    counters.overlaps += 1;
}

/// `datagram` joined, where it is whole and its first fragment's header
/// is known: the header of `family` with its lengths set and its fragment
/// fields cleared -- IPv6's byte that named the fragment header set to the
/// protocol its first fragment carries --, then its runs' bytes in the
/// order of their places; `None` where it is not whole, or its header is
/// too short to be set.
fn joined(datagram: &Datagram, family: Family) -> Option<Vec<u8>> {
    let end = datagram.end?;
    if datagram.filled != end {
        return None;
    }
    let (mut bytes, protocol_at, protocol) = datagram.header.clone()?;
    let data = usize::try_from(end).ok()?;
    match family {
        Family::V4 => {
            let total = u16::try_from(bytes.len() + data).ok()?;
            let fixed = bytes.get_mut(..20)?;
            fixed[2..4].copy_from_slice(&total.to_be_bytes());
            let kept = u16::from_be_bytes([fixed[6], fixed[7]]) & 0xc000;
            fixed[6..8].copy_from_slice(&kept.to_be_bytes());
            fixed[10..12].copy_from_slice(&[0, 0]);
            let checksum = atomos_packet::checksum::checksum(&bytes);
            bytes
                .get_mut(10..12)?
                .copy_from_slice(&checksum.to_be_bytes());
        }
        Family::V6 => {
            let payload = u16::try_from((bytes.len() + data).checked_sub(40)?).ok()?;
            bytes.get_mut(4..6)?.copy_from_slice(&payload.to_be_bytes());
            *bytes.get_mut(usize::from(protocol_at))? = protocol;
        }
    }
    bytes.reserve_exact(data);
    for (start, run) in &datagram.runs {
        let piece = datagram.pieces.get(usize::from(run.piece))?;
        bytes.extend_from_slice(piece.at((*start, run.past)));
    }
    Some(bytes)
}

#[cfg(test)]
mod tests;

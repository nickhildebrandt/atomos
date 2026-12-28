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
//! **Bounds.** Every byte a datagram holds -- its pieces' bytes and
//! records, its runs, its header and a fixed cost of its own -- is reserved
//! from the defragmenter's account ([`atomos_budget`]) before it is held. A
//! fragment that finds the account full first gives up the datagrams past
//! their time, then those whose time runs out first, each counted and said
//! ([`DecodeEvent::FragmentTimeout`]), and where that is not enough it gives
//! up its own datagram: never a silent loss. A datagram is given up once
//! its version's wait ([`DefragmentLimits::timeout`]) has passed since its
//! first fragment, as the target gives it up.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use atomos_budget::{Budget, Limits, Reservation, Resource};

use crate::decode::{Family, Ip, internet_checksum, transport_at};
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
    /// and 256 fragments.
    fn default() -> Self {
        Self {
            memory: 16 << 20,
            ipv4_timeout: 30 * SECOND,
            ipv6_timeout: 60 * SECOND,
            most_fragments: 256,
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
    /// The bytes its datagrams hold now.
    pub held_bytes: u64,
    /// The datagrams it holds now.
    pub datagrams: u64,
}

/// What a datagram is known by: its network, its version, its addresses,
/// its identification and, for IPv4, its protocol: IPv6 joins by its
/// addresses and identification alone (RFC 8200 section 4.5), the
/// protocol its first fragment's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    network: NetworkId,
    family: Family,
    source: IpAddr,
    destination: IpAddr,
    identification: u32,
    protocol: u8,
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
    /// The bytes reserved for all of the above.
    reservation: Reservation,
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
/// first node of its runs -- eleven entries and its links --, which even
/// one run takes whole.
const OVERHEAD: u64 =
    (std::mem::size_of::<Datagram>() + 2 * std::mem::size_of::<Key>() + 64 + 11 * ENTRY + 96)
        as u64;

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
    datagrams: HashMap<Key, Datagram>,
    order: BTreeMap<(Moment, u64), Key>,
    next: u64,
    counters: DefragmentCounters,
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
            datagrams: HashMap::new(),
            order: BTreeMap::new(),
            next: 0,
            counters: DefragmentCounters::default(),
        }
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
        let key = Key {
            network,
            family: ip.family,
            source: ip.source,
            destination: ip.destination,
            identification: fragment.identification,
            protocol: match ip.family {
                Family::V4 => fragment.protocol,
                Family::V6 => 0,
            },
        };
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
            let checksum = internet_checksum(&bytes);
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

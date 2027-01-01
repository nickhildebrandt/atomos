// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The link attestation's pre-filter: what an answering end's transport
//! reads of a datagram before the endpoint does, so that everyone without
//! the project's contact key gets nothing back -- no Version Negotiation,
//! no close, no stateless reset -- and a keyholder's attempts cost no
//! handshake work beyond the budgets.
//!
//! The steps run in the order of D-20261224-1337's design (the link
//! attestation's decision, section 4 as amended on 2026-12-24), each a
//! variant of [`Admission`] or [`Dropped`]:
//!
//! 0. a datagram whose destination ID names a live connection of the
//!    endpoint, in either role, or an attempt it holds, goes to it
//!    ([`Admission::Live`]): that connection's packet protection decides;
//! 1. a long header of a version none of the project's links speaks is
//!    dropped ([`Dropped::Foreign`]), Version Negotiation's version 0
//!    among them, and nothing is sent back;
//! 2. an Initial in a datagram shorter than RFC 9000 section 14.1's 1,200
//!    bytes is dropped ([`Dropped::Short`]), and one whose destination ID
//!    is shorter than section 7.2's 8 bytes or whose payload does not open
//!    under the Initial keys of its version and destination ID
//!    ([`Dropped::Unopened`]): one HKDF, one header-protection block and
//!    one AES-128-GCM open, all OpenSSL's through `atomos-cryptography`;
//! 3. an Initial that opened is a keyholder's and goes to the endpoint
//!    ([`Admission::Initial`]), which answers it with a Retry unless it
//!    carries a valid token of this end's (the link's transport,
//!    `crate::link`, always retries);
//! 4. every other long header -- Handshake, 0-RTT, a Retry no starting
//!    connection awaits -- is dropped ([`Dropped::Unanswered`]);
//! 5. so is every short header ([`Dropped::Unknown`]): no stateless reset
//!    is ever sent for one;
//! 6. an Initial step 3 lets through is held first to the source its
//!    destination ID first came from, for the Retry token's lifetime: a
//!    copy from another source within it is a replay of a keyholder's
//!    captured Initial, dropped ([`Dropped::Replayed`]) before it spends
//!    any budget, so that replays from forged sources lock no holder out;
//!    a full table of IDs holds no new one, so no replay pushes out an ID
//!    it holds. Then it is held to a budget of its source and one over
//!    all sources ([`Dropped::Source`], [`Dropped::Overall`],
//!    [`Dropped::Sources`]) before the endpoint does any work for it.
//!
//! A datagram that does not read as a QUIC packet at all is dropped as
//! [`Dropped::Unreadable`]. Every header is read with the transport's own
//! parser (`crate::packet`), the one the endpoint reads with.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::{NonZeroU32, NonZeroUsize};

use atomos_lookup::Lookup;
use bytes::BytesMut;

use crate::cid_generator::LENGTH;
use crate::crypto::Cryptography;
use crate::endpoint::Endpoint;
use crate::packet::{FixedLengthConnectionIdParser, PartialDecode, ProtectedHeader, Undecoded};
use crate::shared::ConnectionId;
use crate::{Duration, Instant, MIN_INITIAL_SIZE, Side};

/// How often a full table of sources is swept of those whose budget has
/// filled again, at most: a sweep reads every source, so a flood of new
/// sources does not make one a datagram.
const SWEEP_INTERVAL: Duration = Duration::from_secs(1);

/// The nanoseconds of a second, which a rate's interval is a share of.
const NANOSECONDS: u32 = 1_000_000_000;

/// The shortest destination ID a client's first Initial may carry (RFC 9000
/// section 7.2).
const MIN_FIRST_ID: usize = 8;

/// A rate of datagrams: so many a second on average, and so many at once
/// after a quiet spell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate {
    /// Datagrams a second, on average.
    pub per_second: NonZeroU32,
    /// Datagrams at once, after a quiet spell of `burst / per_second`.
    pub burst: NonZeroU32,
}

impl Rate {
    /// The time one datagram uses of the budget: a second shared by
    /// `per_second`, rounded up to the nanosecond, so that the budget never
    /// lets more through than it says and no rate is without a bound.
    fn interval(self) -> Duration {
        Duration::from_nanos(u64::from(NANOSECONDS.div_ceil(self.per_second.get())))
    }

    /// How far ahead of `now` the budget may be spent: `burst - 1`
    /// intervals.
    fn tolerance(self) -> Duration {
        self.interval()
            .checked_mul(self.burst.get() - 1)
            .unwrap_or(Duration::MAX)
    }

    /// The budget's next theoretical arrival time once a datagram is let
    /// through at `now`, where the budget, which was spent up to `spent`,
    /// lets it through (the generic cell rate algorithm of ITU-T I.371);
    /// `None` where it does not.
    fn admit(self, spent: Option<Instant>, now: Instant) -> Option<Instant> {
        let from = spent.map_or(now, |spent| spent.max(now));
        let ahead = from.saturating_duration_since(now);
        if ahead > self.tolerance() {
            return None;
        }
        from.checked_add(self.interval())
    }
}

/// The budgets of step 6: one for each source, one over all sources, and
/// how many sources are held at most.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budgets {
    /// Each source's: an IPv4 address, or an IPv6 address's /64 prefix,
    /// the least one subscriber holds.
    pub per_source: Rate,
    /// The one over all sources.
    pub overall: Rate,
    /// How many sources' budgets are held at once; a new source beyond
    /// them is dropped until a held one's budget has filled again.
    pub sources: NonZeroUsize,
    /// How many first destination IDs are held at once, each with the
    /// source it first came from, for the Retry token's lifetime; a new ID
    /// beyond them goes on to the budgets unheld, so that no replay pushes
    /// out a holder's.
    pub first_destinations: NonZeroUsize,
}

/// Where a datagram goes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// Step 0: to the live connection, or the attempt, it names.
    Live,
    /// Step 3: to the endpoint, an Initial that opened under one of the
    /// project's links, within the budgets.
    Initial,
}

/// Why a datagram was dropped, with nothing sent back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Dropped {
    /// It does not read as a QUIC packet.
    Unreadable,
    /// Step 1: a long header of a version none of the project's links
    /// speaks.
    Foreign,
    /// Step 2: an Initial in a datagram shorter than 1,200 bytes.
    Short,
    /// Step 2: an Initial whose destination ID is shorter than 8 bytes, or
    /// whose payload did not open.
    Unopened,
    /// Step 2: the Initial keys could not be made: OpenSSL failed.
    Unkeyed,
    /// Before step 6: an Initial that opened, whose destination ID came
    /// first from another source within the Retry token's lifetime -- a
    /// replay of a holder's, dropped before it spends any budget.
    Replayed,
    /// Step 4: another long header of no live connection.
    Unanswered,
    /// Step 5: a short header of no live connection.
    Unknown,
    /// Step 6: over its source's budget.
    Source,
    /// Step 6: over the budget of all sources.
    Overall,
    /// Step 6: a new source while the table of sources is full.
    Sources,
}

impl Dropped {
    /// The word the reason is written with, in a count of drops.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Unreadable => "unreadable",
            Self::Foreign => "foreign",
            Self::Short => "short",
            Self::Unopened => "unopened",
            Self::Unkeyed => "unkeyed",
            Self::Replayed => "replayed",
            Self::Unanswered => "unanswered",
            Self::Unknown => "unknown",
            Self::Source => "source",
            Self::Overall => "overall",
            Self::Sources => "sources",
        }
    }
}

/// A source whose datagrams share a budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Source {
    /// An IPv4 address.
    Version4(Ipv4Addr),
    /// The /64 prefix of an IPv6 address.
    Version6([u8; 8]),
}

impl Source {
    /// The source `address` counts against: an IPv4-mapped IPv6 address
    /// as its IPv4 address.
    fn of(address: IpAddr) -> Self {
        match address.to_canonical() {
            IpAddr::V4(address) => Self::Version4(address),
            IpAddr::V6(address) => {
                let mut prefix = [0; 8];
                prefix.copy_from_slice(&address.octets()[..8]);
                Self::Version6(prefix)
            }
        }
    }
}

/// The pre-filter of an answering end: the project's links it answers,
/// and its budgets as they stand.
#[derive(Debug)]
pub struct Prefilter {
    /// The links whose Initials open.
    crypto: Cryptography,
    /// Their version numbers.
    versions: Vec<u32>,
    /// The budgets.
    budgets: Budgets,
    /// Each source's budget, as the time it is spent up to: keyed by the
    /// addresses datagrams claim, so held in a keyed hash.
    sources: Lookup<Source, Instant>,
    /// The overall budget, as the time it is spent up to.
    overall: Option<Instant>,
    /// Each first destination ID held, with the source it first came from
    /// and when it is let go.
    firsts: Lookup<ConnectionId, (Source, Instant)>,
    /// When the table of sources was last swept.
    swept: Option<Instant>,
}

impl Prefilter {
    /// The pre-filter of an end that answers `crypto`'s links, within
    /// `budgets`.
    #[must_use]
    pub fn new(crypto: Cryptography, budgets: Budgets) -> Self {
        let versions = crypto.versions();
        Self {
            crypto,
            versions,
            budgets,
            sources: Lookup::new(),
            overall: None,
            firsts: Lookup::new(),
            swept: None,
        }
    }

    /// Where `datagram`, which came from `remote` to `local_ip` at `now`,
    /// goes, after steps 0 to 6 against `endpoint`, the transport it
    /// guards.
    ///
    /// # Errors
    ///
    /// [`Dropped`], with the step that dropped it; nothing is to be sent
    /// back.
    pub fn admit(
        &mut self,
        endpoint: &Endpoint,
        now: Instant,
        remote: SocketAddr,
        local_ip: Option<IpAddr>,
        datagram: &[u8],
    ) -> Result<Admission, Dropped> {
        if endpoint.routes(remote, local_ip, datagram) {
            return Ok(Admission::Live);
        }
        let destination = self.open(datagram)?;
        let source = Source::of(remote.ip());
        let lifetime = endpoint.retry_token_lifetime().unwrap_or_default();
        self.hold_first(destination, source, now, lifetime)?;
        self.spend(source, now)?;
        Ok(Admission::Initial)
    }

    /// Between steps 2 and 6: holds `destination`, the ID an Initial that
    /// opened names, with `source`, the one it first came from, until
    /// `lifetime` has passed -- the Retry token's, within which a holder
    /// whose address changes draws a new ID. The same ID from another
    /// source within it is a replay of what a holder sent, and dropped
    /// before it spends a budget, so that no replay of a captured Initial
    /// from forged sources spends the budgets a holder needs.
    fn hold_first(
        &mut self,
        destination: ConnectionId,
        source: Source,
        now: Instant,
        lifetime: Duration,
    ) -> Result<(), Dropped> {
        if let Some(&(first, until)) = self.firsts.get(&destination)
            && until > now
        {
            return if first == source {
                Ok(())
            } else {
                Err(Dropped::Replayed)
            };
        }
        // A stale entry is replaced. A full table is swept of stale ones,
        // and an ID that finds it full still goes on unheld: an entry once
        // held stays its lifetime, so that no replay of other captured
        // Initials can push a holder's out.
        self.firsts.remove(&destination);
        let bound = self.budgets.first_destinations.get();
        if self.firsts.len() >= bound {
            self.firsts.retain(|_, &mut (_, until)| until > now);
        }
        if self.firsts.len() < bound {
            let until = now.checked_add(lifetime).unwrap_or(now);
            self.firsts.insert(destination, (source, until));
        }
        Ok(())
    }

    /// Steps 1 to 5: whether `datagram` is an Initial of one of the
    /// project's links that opens.
    fn open(&self, datagram: &[u8]) -> Result<ConnectionId, Dropped> {
        let parser = FixedLengthConnectionIdParser::new(LENGTH);
        let mut cursor = io::Cursor::new(BytesMut::from(datagram));
        match ProtectedHeader::decode(&mut cursor, &parser, &self.versions, false) {
            Ok(ProtectedHeader::Initial(_)) => {}
            Ok(ProtectedHeader::VersionNegotiate { .. })
            | Err(Undecoded::UnsupportedVersion { .. }) => return Err(Dropped::Foreign),
            Ok(ProtectedHeader::Long { .. } | ProtectedHeader::Retry { .. }) => {
                return Err(Dropped::Unanswered);
            }
            Ok(ProtectedHeader::Short { .. }) => return Err(Dropped::Unknown),
            Err(Undecoded::InvalidHeader(_) | Undecoded::Short { .. }) => {
                return Err(Dropped::Unreadable);
            }
        }
        if datagram.len() < usize::from(MIN_INITIAL_SIZE) {
            return Err(Dropped::Short);
        }
        let (decode, _) =
            PartialDecode::new(BytesMut::from(datagram), &parser, &self.versions, false)
                .map_err(|_| Dropped::Unreadable)?;
        let header = decode.initial_header().ok_or(Dropped::Unreadable)?;
        // A client's first destination ID is 8 bytes at least (RFC 9000
        // section 7.2), and the one after a Retry is the server's own; an
        // endpoint would answer a shorter one with a close, which is no
        // Retry, so it is never opened.
        if header.dst_cid.len() < MIN_FIRST_ID {
            return Err(Dropped::Unopened);
        }
        let destination = header.dst_cid;
        let keys = self
            .crypto
            .initial_keys(header.version, &destination, Side::Server)
            .ok_or(Dropped::Unkeyed)?;
        let mut packet = decode
            .finish(Some(&keys.header.remote))
            .map_err(|_| Dropped::Unopened)?;
        let number = packet.header.number().ok_or(Dropped::Unreadable)?.expand(0);
        keys.packet
            .remote
            .decrypt(number, &packet.header_data, &mut packet.payload)
            .map_err(|_| Dropped::Unopened)?;
        Ok(destination)
    }

    /// Step 6: spends a datagram of `source`'s budget and of the
    /// overall one at `now`, where both have it.
    fn spend(&mut self, source: Source, now: Instant) -> Result<(), Dropped> {
        if !self.sources.contains(&source) && self.sources.len() >= self.budgets.sources.get() {
            self.sweep(now);
            if self.sources.len() >= self.budgets.sources.get() {
                return Err(Dropped::Sources);
            }
        }
        let spent = self.sources.get(&source).copied();
        let source_until = self
            .budgets
            .per_source
            .admit(spent, now)
            .ok_or(Dropped::Source)?;
        let overall_until = self
            .budgets
            .overall
            .admit(self.overall, now)
            .ok_or(Dropped::Overall)?;
        self.sources.insert(source, source_until);
        self.overall = Some(overall_until);
        Ok(())
    }

    /// Forgets every source whose budget has filled again by `now`, at
    /// most once a [`SWEEP_INTERVAL`].
    fn sweep(&mut self, now: Instant) {
        if self
            .swept
            .is_some_and(|swept| now.saturating_duration_since(swept) < SWEEP_INTERVAL)
        {
            return;
        }
        self.swept = Some(now);
        self.sources.retain(|_, spent| *spent > now);
    }

    /// How many sources' budgets are held.
    #[must_use]
    pub fn sources(&self) -> usize {
        self.sources.len()
    }
}

#[cfg(test)]
mod tests;

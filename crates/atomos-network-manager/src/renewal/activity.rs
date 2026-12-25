// SPDX-License-Identifier: Apache-2.0

//! The line's quiet time, learnt from the connection tracker's aggregates
//! (research pppoe-experience section 4.2, "Learning the quiet time"): what
//! a renewal would break, read every minute, and one exponentially weighted
//! cost per quarter of an hour of the week.
//!
//! - **What a renewal breaks is what crosses the session:** the connections
//!   the machine translates -- out from its networks (`IPS_SRC_NAT`) or in
//!   to a port it forwards (`IPS_DST_NAT`, research section 4.3: a renewal
//!   ends those too) -- and the machine's own connections over the line,
//!   one of whose ends is the session's own address: a hub pulling the
//!   machine's backup, the machine fetching an update. Its connections
//!   inside its networks are no part of it.
//! - **A sample** ([`Sample`]) counts the established translated TCP
//!   connections, each weighted by its age -- a long one (a remote shell, a
//!   tunnel) hurts most when broken -- and, of every connection that
//!   crosses the session, the bytes a second carried since the last sample
//!   and the media flows: UDP answered both ways at [`MEDIA_PACKETS`]
//!   packets a second each way, under [`MEDIA_BYTES`] bytes a packet, for
//!   at least [`MEDIA_AGE`] (a voice call: RTP's 20 ms packetisation is 50
//!   a second; a video call bundled on one transport more, and larger --
//!   measurement 0376). The machine's own work the plan schedules is a veto
//!   besides ([`atomos_network_plan::Veto`]): it may be due before it runs.
//! - **No address is ever kept.** A [`Flow`] holds none: the tracker's
//!   entry is read into one by the tracker's identifier, its protocol, its
//!   state and its counters alone, and whether one of its ends is the
//!   session's address -- asked of the entry, never held -- and the
//!   counters of the last sample are kept by that identifier until the next.
//!   So nothing the model holds, keeps or says names a machine or a
//!   person's peer.
//!
//! Counters and a connection's start need the tracker's accounting and
//! time stamps (`net.netfilter.nf_conntrack_acct` and
//! `nf_conntrack_timestamp`), which the image switches on wherever a
//! machine dials a `PPPoE` session; a flow without them counts as a
//! connection, never as a media flow or a transfer.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::Duration;

use atomos_netlink::conntrack::{self, Counted, Counters, Tracked};
use atomos_network_plan::{DAY, Span};
use serde::{Deserialize, Serialize};

/// The quarters of an hour of a week.
pub const SLOTS: usize = 7 * 24 * 4;

/// The minutes of a quarter of an hour.
pub const SLOT_MINUTES: u16 = 15;

/// The minutes of a week.
pub const WEEK: u16 = 7 * DAY;

/// The packets a second, each way, of a media flow: from research section
/// 4.2's "about 20" less a fifth, up to the busiest sample of a WebRTC
/// video call measured (132 a second, measurement 0376) and a quarter of
/// room.
pub const MEDIA_PACKETS: (u64, u64) = (16, 165);

/// The bytes a packet of a media flow is under, each way: the busiest
/// sample of a WebRTC video call measured (541 bytes a packet, measurement
/// 0376) and a quarter of room, to the ten above. Research section 4.2's
/// 300 held a voice call alone.
pub const MEDIA_BYTES: u64 = 680;

/// How long a media flow has run at least (research section 4.2).
pub const MEDIA_AGE: Duration = Duration::from_secs(10);

/// The bytes a second of the connections that cross the session that are a
/// sustained transfer: a megabit a second, held for the minute a sample
/// covers.
pub const SUSTAINED: u64 = 125_000;

/// The time a sample covers: a minute. A flow is held to carry its bytes
/// over no less, so that a burst of a connection opened just before a
/// sample is no sustained transfer.
pub const SAMPLE: Duration = Duration::from_mins(1);

/// What a sample's cost weighs: an established translated TCP connection,
/// one more for each hour of its age up to [`OLDEST_HOURS`]; a media flow;
/// and the bytes a second worth one connection.
pub const CONNECTION: f64 = 1.0;
/// The weight of a media flow: a call is broken by any renewal.
pub const MEDIA: f64 = 100.0;
/// The bytes a second that weigh as much as one connection.
pub const BYTES_PER_CONNECTION: f64 = 125_000.0;
/// The age, in hours, past which a connection weighs no more.
pub const OLDEST_HOURS: u64 = 24;

/// The highest cost a sample is counted at: far above any line's -- ten
/// gigabits a second cost ten thousand -- and low enough that the sums of a
/// quarter's samples and of a week's costs are numbers.
pub const CEILING: f64 = 1.0e12;

/// How much a quarter of an hour's newest week weighs in its cost.
pub const WEIGHT: f64 = 0.25;

/// How long the window is the first one before the week's costs choose it
/// (research section 4.2).
pub const LEARNING: Duration = Duration::from_hours(7 * 24);

/// The window before the costs are learnt: 03:00-05:00 (research section
/// 4.2, a named default). A span, or the build fails.
pub const FIRST_WINDOW: Span = match Span::new(3 * 60, 5 * 60) {
    Ok(span) => span,
    Err(_) => panic!("03:00-05:00 is a span of the day"),
};

/// The quarters of an hour a learnt window holds: as long as the first.
pub const WINDOW_SLOTS: usize = 8;

/// A tracked connection, as the model reads it: no address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flow {
    /// The tracker's identifier of it, which the next sample finds it by.
    pub id: Option<u32>,
    /// Its transport.
    pub transport: Transport,
    /// Whether the machine translates it: it crosses the session for one
    /// of its networks.
    pub translated: bool,
    /// Whether it is the machine's own over the line: one of its ends is
    /// the session's address.
    pub own: bool,
    /// Whether it was answered.
    pub replied: bool,
    /// When it began, in nanoseconds since the epoch, where the tracker
    /// stamps it.
    pub started: Option<u64>,
    /// What it carried each way, where the tracker counts it.
    pub counters: Option<Counters>,
}

impl Flow {
    /// The tracker's entry as the model reads it, on a line whose session
    /// has the address `session` where it has one: its identifier,
    /// transport, state, start and counters, and whether either end is the
    /// session's -- never the ends themselves.
    #[must_use]
    pub fn of(entry: &Tracked, session: Option<Ipv4Addr>) -> Self {
        let transport = match entry.protocol {
            Some(TCP) => Transport::Tcp {
                established: entry.tcp_state == Some(conntrack::ESTABLISHED),
            },
            Some(UDP) => Transport::Udp,
            _ => Transport::Other,
        };
        Self {
            id: entry.id,
            transport,
            translated: entry.status & (conntrack::SOURCE_NAT | conntrack::DESTINATION_NAT) != 0,
            own: session
                .is_some_and(|session| entry.source == session || entry.destination == session),
            replied: entry.status & conntrack::SEEN_REPLY != 0,
            started: entry.started,
            counters: entry.counters,
        }
    }
}

/// IANA's protocol numbers of TCP and UDP.
const TCP: u8 = 6;
const UDP: u8 = 17;

/// A flow's transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// TCP, and whether the tracker holds it established.
    Tcp {
        /// Whether it is.
        established: bool,
    },
    /// UDP.
    Udp,
    /// Anything else.
    Other,
}

/// One minute's aggregates.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Sample {
    /// The established translated TCP connections, each weighted by its
    /// age.
    pub connections: f64,
    /// The bytes a second the connections that cross the session carried.
    pub bytes_per_second: u64,
    /// The media flows that cross the session.
    pub media: u32,
}

impl Sample {
    /// What a renewal now would cost.
    #[must_use]
    pub fn cost(&self) -> f64 {
        #[expect(
            clippy::cast_precision_loss,
            reason = "a cost, where a rate's last bits weigh nothing"
        )]
        let bytes = self.bytes_per_second as f64 / BYTES_PER_CONNECTION;
        self.connections + bytes + MEDIA * f64::from(self.media)
    }

    /// Whether a renewal now breaks nothing that runs: no media flow and no
    /// sustained transfer.
    #[must_use]
    pub fn quiet(&self) -> bool {
        self.media == 0 && self.bytes_per_second < SUSTAINED
    }
}

/// The sampler: the last sample's counters by the tracker's identifier, and
/// its moment.
#[derive(Debug, Clone, Default)]
pub struct Sampler {
    previous: BTreeMap<u32, Counters>,
    at: Option<u64>,
}

impl Sampler {
    /// The sample of `flows`, the tracker's entries read at `at`,
    /// nanoseconds since the epoch.
    pub fn sample(&mut self, at: u64, flows: &[Flow]) -> Sample {
        let mut sample = Sample::default();
        let mut carried = 0u128;
        let mut next = BTreeMap::new();
        for flow in flows.iter().filter(|flow| flow.translated || flow.own) {
            let age = flow.started.map(|started| at.saturating_sub(started));
            if flow.translated && flow.transport == (Transport::Tcp { established: true }) {
                let hours = age
                    .map_or(0, |age| age / 3_600_000_000_000)
                    .min(OLDEST_HOURS);
                #[expect(clippy::cast_precision_loss, reason = "at most 24")]
                let weight = hours as f64;
                sample.connections += CONNECTION + weight;
            }
            let Some(counters) = flow.counters else {
                continue;
            };
            if let Some(id) = flow.id {
                next.insert(id, counters);
            }
            let Some((delta, nanoseconds)) = self.since(flow, at, counters) else {
                continue;
            };
            carried += u128::from(delta.original.bytes.saturating_add(delta.reply.bytes))
                * 1_000_000_000
                / u128::from(nanoseconds).max(SAMPLE.as_nanos());
            if flow.transport == Transport::Udp
                && flow.replied
                && age.is_some_and(|age| Duration::from_nanos(age) >= MEDIA_AGE)
                && media(delta, nanoseconds)
            {
                sample.media += 1;
            }
        }
        sample.bytes_per_second = u64::try_from(carried).unwrap_or(u64::MAX);
        self.previous = next;
        self.at = Some(at);
        sample
    }

    /// What `flow` carried since the last sample, and over how many
    /// nanoseconds: since its start where the last sample did not see it.
    fn since(&self, flow: &Flow, at: u64, counters: Counters) -> Option<(Counters, u64)> {
        let seen = flow.id.and_then(|id| self.previous.get(&id));
        let (before, from) = match (seen, self.at) {
            (Some(before), Some(from)) => (*before, from),
            _ => (Counters::default(), flow.started?),
        };
        let nanoseconds = at.checked_sub(from).filter(|elapsed| *elapsed > 0)?;
        let less = |now: Counted, then: Counted| Counted {
            packets: now.packets.saturating_sub(then.packets),
            bytes: now.bytes.saturating_sub(then.bytes),
        };
        Some((
            Counters {
                original: less(counters.original, before.original),
                reply: less(counters.reply, before.reply),
            },
            nanoseconds,
        ))
    }
}

/// Whether `delta`, carried over `nanoseconds`, is a media flow's: each way
/// within [`MEDIA_PACKETS`] a second, its packets under [`MEDIA_BYTES`].
fn media(delta: Counters, nanoseconds: u64) -> bool {
    [delta.original, delta.reply].iter().all(|way| {
        let per_second = u128::from(way.packets) * 1_000_000_000 / u128::from(nanoseconds);
        (u128::from(MEDIA_PACKETS.0)..=u128::from(MEDIA_PACKETS.1)).contains(&per_second)
            && way.bytes < way.packets * MEDIA_BYTES
    })
}

/// The costs of the week's quarters of an hour, each an exponentially
/// weighted mean of its weeks.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Week {
    /// Each quarter's cost, from Monday 00:00 in the machine's timezone.
    pub(crate) costs: Vec<f64>,
    /// How many weeks each was seen in, at most [`u16::MAX`].
    pub(crate) seen: Vec<u16>,
    /// The quarter being sampled: its place, the sum of its samples' costs
    /// and their count.
    pub(crate) current: Option<(u16, f64, u32)>,
    /// When the first sample was taken, in seconds since the epoch.
    pub(crate) since: Option<u64>,
}

impl Default for Week {
    fn default() -> Self {
        Self {
            costs: vec![0.0; SLOTS],
            seen: vec![0; SLOTS],
            current: None,
            since: None,
        }
    }
}

impl Week {
    /// Each quarter's cost, from Monday 00:00 in the machine's timezone.
    #[must_use]
    pub fn costs(&self) -> &[f64] {
        &self.costs
    }

    /// A sample costing `cost`, taken at `at`, seconds since the epoch, in
    /// `minute` of the week: counted at no more than [`CEILING`], and at
    /// the ceiling where it is no number.
    pub fn record(&mut self, at: u64, minute: u16, cost: f64) {
        let cost = if cost.is_nan() {
            CEILING
        } else {
            cost.clamp(0.0, CEILING)
        };
        self.since.get_or_insert(at);
        let slot = (minute % WEEK) / SLOT_MINUTES;
        match &mut self.current {
            Some((current, sum, count)) if *current == slot => {
                if let Some(more) = count.checked_add(1) {
                    *sum += cost;
                    *count = more;
                }
                return;
            }
            Some((current, sum, count)) => {
                let (current, mean) = (usize::from(*current), *sum / f64::from(*count));
                self.costs[current] = if self.seen[current] == 0 {
                    mean
                } else {
                    self.costs[current] + WEIGHT * (mean - self.costs[current])
                };
                self.seen[current] = self.seen[current].saturating_add(1);
            }
            None => {}
        }
        self.current = Some((slot, cost, 1));
    }

    /// The cost learnt for `minute` of the week: the mean of the quarters
    /// seen where its own was never seen.
    #[must_use]
    pub fn cost(&self, minute: u16) -> f64 {
        let slot = usize::from((minute % WEEK) / SLOT_MINUTES);
        if self.seen[slot] > 0 {
            return self.costs[slot];
        }
        let (sum, count) = self
            .costs
            .iter()
            .zip(&self.seen)
            .filter(|(_, seen)| **seen > 0)
            .fold((0.0, 0u32), |(sum, count), (cost, _)| {
                (sum + cost, count + 1)
            });
        if count == 0 {
            0.0
        } else {
            sum / f64::from(count)
        }
    }

    /// The span of the day a renewal is made in where none is written: the
    /// [`WINDOW_SLOTS`] quarters of the day whose costs, summed over the
    /// week, are least, once every quarter was seen and [`LEARNING`] has
    /// passed since the first sample at `now`; until then [`FIRST_WINDOW`].
    #[must_use]
    pub fn window(&self, now: u64) -> Span {
        let learnt = self
            .since
            .is_some_and(|since| now.saturating_sub(since) >= LEARNING.as_secs())
            && self.seen.iter().all(|seen| *seen > 0);
        if !learnt {
            return FIRST_WINDOW;
        }
        {
            let quarters = usize::from(DAY / SLOT_MINUTES);
            let of_day: Vec<f64> = (0..quarters)
                .map(|quarter| (0..7).map(|day| self.costs[day * quarters + quarter]).sum())
                .collect();
            let sum = |start: usize| -> f64 {
                (0..WINDOW_SLOTS)
                    .map(|at| of_day[(start + at) % quarters])
                    .sum()
            };
            // The least, and of equals the one nearest the first window's
            // start from it onwards, so that a week of nothing keeps it.
            let preferred = usize::from(FIRST_WINDOW.from() / SLOT_MINUTES);
            let start = (0..quarters)
                .map(|offset| (preferred + offset) % quarters)
                .fold(
                    preferred,
                    |best, start| if sum(start) < sum(best) { start } else { best },
                );
            let start = u16::try_from(start).unwrap_or(0) * SLOT_MINUTES;
            let slots = u16::try_from(WINDOW_SLOTS).unwrap_or(8);
            // Two hours of a day of 24 begin and end apart: never refused.
            Span::new(start, (start + slots * SLOT_MINUTES) % DAY).unwrap_or(FIRST_WINDOW)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use atomos_netlink::conntrack::{self, Counted, Counters, Tracked};
    use atomos_testkit::floats;
    use proptest::prelude::{any, proptest};

    use super::{
        CEILING, FIRST_WINDOW, Flow, LEARNING, MEDIA, SLOTS, Sample, Sampler, Transport, WEEK, Week,
    };

    const SECOND: u64 = 1_000_000_000;

    fn udp(id: u32, started: u64, packets: (u64, u64), bytes: (u64, u64)) -> Flow {
        Flow {
            id: Some(id),
            transport: Transport::Udp,
            translated: true,
            own: false,
            replied: true,
            started: Some(started),
            counters: Some(Counters {
                original: Counted {
                    packets: packets.0,
                    bytes: bytes.0,
                },
                reply: Counted {
                    packets: packets.1,
                    bytes: bytes.1,
                },
            }),
        }
    }

    /// Verifies: REQ-NET-805. Technique: partition. Oracle: specification (RTP at
    /// 20 ms: 50 packets a second each way of about 200 bytes) -- research section
    /// 4.2's media flow.
    #[test]
    fn a_call_is_a_media_flow_and_a_download_or_a_lone_query_is_not() {
        let at = 1_000 * SECOND;
        let started = at - 60 * SECOND;
        let call = udp(1, started, (3_000, 3_000), (600_000, 600_000));
        let download = udp(2, started, (60_000, 3_000), (84_000_000, 180_000));
        let query = udp(3, at - SECOND, (1, 1), (60, 120));
        let unanswered = Flow {
            replied: false,
            ..udp(4, started, (3_000, 3_000), (600_000, 600_000))
        };
        let large = udp(5, started, (3_000, 3_000), (3_600_000, 3_600_000));
        let sample = Sampler::default().sample(at, &[call, download, query, unanswered, large]);
        assert_eq!(sample.media, 1);
        assert!(!sample.quiet());
        let alone = Sampler::default().sample(at, &[download]);
        assert_eq!(alone.media, 0);
        assert!(alone.bytes_per_second >= 1_000_000);
        assert!(!alone.quiet());
        assert!(Sampler::default().sample(at, &[query]).quiet());
    }

    /// Verifies: REQ-NET-805. Technique: boundary. Oracle: specification
    /// (`SAMPLE`: a flow's bytes are held over a minute at least) -- a burst of a
    /// connection opened just before a sample is no sustained transfer.
    #[test]
    fn a_new_connection_s_burst_is_held_over_a_minute() {
        let at = 1_000 * SECOND;
        let burst = Flow {
            transport: Transport::Tcp { established: true },
            ..udp(1, at - SECOND / 50, (10, 10), (10_000, 10_000))
        };
        let sample = Sampler::default().sample(at, &[burst]);
        assert_eq!(sample.bytes_per_second, 20_000 / 60);
        assert!(sample.quiet());
        let held = |seconds: u64, bytes: u64| {
            let flow = udp(1, at - seconds * SECOND, (1, 1), (bytes, 0));
            Sampler::default().sample(at, &[flow]).bytes_per_second
        };
        assert_eq!(held(59, 60 * super::SUSTAINED), super::SUSTAINED);
        assert_eq!(held(60, 60 * super::SUSTAINED), super::SUSTAINED);
        assert_eq!(held(120, 60 * super::SUSTAINED), super::SUSTAINED / 2);
        // A flow the tracker gives no identifier is counted, and not found
        // again by the next sample.
        let unnamed = Flow {
            id: None,
            ..udp(1, at - 60 * SECOND, (1, 1), (60 * super::SUSTAINED, 0))
        };
        let mut sampler = Sampler::default();
        assert_eq!(
            sampler.sample(at, &[unnamed]).bytes_per_second,
            super::SUSTAINED
        );
        assert!(sampler.previous.is_empty());
        // A flow neither stamped nor seen before, or begun at the very
        // moment of the sample, carried nothing over any time yet.
        let unstamped = Flow {
            started: None,
            ..udp(2, 0, (1, 1), (60 * super::SUSTAINED, 0))
        };
        let begun = udp(3, at, (1, 1), (60 * super::SUSTAINED, 0));
        let sample = Sampler::default().sample(at, &[unstamped, begun]);
        assert_eq!(sample.bytes_per_second, 0);
        assert_eq!(sample.media, 0);
    }

    /// Verifies: REQ-NET-805. Technique: boundary. Oracle: specification
    /// (`MEDIA_AGE`, `MEDIA_PACKETS`, `MEDIA_BYTES`).
    #[test]
    fn a_media_flow_s_bounds_hold_at_their_edges() {
        let at = 1_000 * SECOND;
        let media = |age: u64, packets: u64, bytes: u64| {
            let flow = udp(
                1,
                at - age * SECOND,
                (packets * age, packets * age),
                (bytes * age, bytes * age),
            );
            Sampler::default().sample(at, &[flow]).media
        };
        assert_eq!(media(10, 50, 50 * 200), 1);
        assert_eq!(media(9, 50, 50 * 200), 0);
        assert_eq!(media(60, 16, 16 * 200), 1);
        assert_eq!(media(60, 15, 15 * 200), 0);
        assert_eq!(media(60, 165, 165 * 200), 1);
        assert_eq!(media(60, 166, 166 * 200), 0);
        assert_eq!(media(60, 50, 50 * 679), 1);
        assert_eq!(media(60, 50, 50 * 680), 0);
        // A WebRTC video call's busiest sample measured: 132 packets a
        // second of 541 bytes (measurement 0376).
        assert_eq!(media(60, 132, 132 * 541), 1);
    }

    /// Verifies: REQ-NET-805. Technique: state transition. Oracle: specification (a
    /// sample counts what was carried since the last, found by the tracker's
    /// identifier).
    #[test]
    fn the_next_sample_counts_only_what_was_carried_since() {
        let mut sampler = Sampler::default();
        let at = 10_000 * SECOND;
        let first = udp(
            7,
            at - 3_600 * SECOND,
            (180_000, 180_000),
            (36_000_000, 36_000_000),
        );
        assert_eq!(sampler.sample(at, &[first]).media, 1);
        // A minute later: the call ended an hour's counters ago; nothing
        // since.
        let quiet = udp(
            7,
            at - 3_600 * SECOND,
            (180_000, 180_000),
            (36_000_000, 36_000_000),
        );
        let next = sampler.sample(at + 60 * SECOND, &[quiet]);
        assert_eq!(next.media, 0);
        assert_eq!(next.bytes_per_second, 0);
        assert!(next.quiet());
    }

    /// Verifies: REQ-NET-805. Technique: partition. Oracle: specification -- long
    /// flows weigh most.
    #[test]
    fn an_established_translated_connection_weighs_one_and_its_hours() {
        let at = 100 * 3_600 * SECOND;
        let tcp = |established: bool, translated: bool, hours: u64| Flow {
            id: None,
            transport: Transport::Tcp { established },
            translated,
            own: false,
            replied: true,
            started: Some(at - hours * 3_600 * SECOND),
            counters: None,
        };
        let sample = Sampler::default().sample(
            at,
            &[
                tcp(true, true, 0),
                tcp(true, true, 5),
                tcp(true, true, 90),
                tcp(false, true, 9),
                tcp(true, false, 9),
            ],
        );
        assert!((sample.connections - (1.0 + 6.0 + 25.0)).abs() < f64::EPSILON);
        assert!((Sample { media: 2, ..sample }.cost() - (32.0 + 2.0 * MEDIA)).abs() < 1e-9);
        let unstamped = Flow {
            started: None,
            ..tcp(true, true, 0)
        };
        assert!(
            (Sampler::default().sample(at, &[unstamped]).connections - 1.0).abs() < f64::EPSILON
        );
    }

    /// Verifies: REQ-NET-805. Technique: state transition. Oracle: specification --
    /// an exponentially weighted cost per quarter of an hour.
    #[test]
    fn a_quarter_s_cost_is_its_mean_then_weighted_by_the_week() {
        let mut week = Week::default();
        for minute in 0..15 {
            week.record(60 * u64::from(minute), minute, f64::from(minute));
        }
        week.record(900, 15, 0.0);
        assert!((week.cost(0) - 7.0).abs() < 1e-9);
        assert!((week.cost(14) - 7.0).abs() < 1e-9);
        // An unseen quarter costs the mean of those seen.
        assert!((week.cost(600) - 7.0).abs() < 1e-9);
        // A week later the same quarter costs 15: 7 + 0.25 * (15 - 7).
        for minute in 0..15 {
            week.record(604_800 + 60 * u64::from(minute), minute, 15.0);
        }
        week.record(605_700, 15, 0.0);
        assert!((week.cost(3) - 9.0).abs() < 1e-9);
        assert!((week.cost(WEEK + 3) - 9.0).abs() < 1e-9);
        assert!((week.costs()[0] - 9.0).abs() < 1e-9);
        assert_eq!(week.costs().len(), SLOTS);
    }

    /// Verifies: REQ-NET-805. Technique: boundary. Oracle: specification
    /// (`CEILING`) -- a sample is counted at no more than the ceiling, at it
    /// where it is no number, and a quarter's count stops at its largest.
    #[test]
    fn a_sample_s_cost_is_held_to_the_ceiling() {
        let mut week = Week::default();
        week.record(0, 0, f64::INFINITY);
        week.record(60, 1, f64::NAN);
        week.record(120, 2, -5.0);
        assert_eq!(week.current, Some((0, 2.0 * CEILING, 3)));
        week.current = Some((0, CEILING, u32::MAX));
        week.record(180, 3, 1.0);
        assert_eq!(week.current, Some((0, CEILING, u32::MAX)));
        week.record(900, 15, 0.0);
        assert!((week.cost(0) - CEILING / f64::from(u32::MAX)).abs() < 1e-9);
        assert!(week.cost(600).is_finite());
    }

    /// Verifies: REQ-NET-807. Technique: boundary. Oracle: specification --
    /// research section 4.2: 03:00-05:00 for the first 7 days.
    #[test]
    fn the_window_is_the_first_until_a_week_was_seen_then_the_quietest() {
        let mut week = Week::default();
        assert_eq!(week.window(0).to_string(), "03:00-05:00");
        // Every quarter seen, quiet from 13:00 to 15:00 each day only.
        let mut at = 0;
        for minute in 0..=WEEK {
            let hour = (minute % 1440) / 60;
            let cost = if (13..15).contains(&hour) { 0.0 } else { 10.0 };
            week.record(at, minute % WEEK, cost);
            at += 60;
        }
        assert_eq!(
            week.window(LEARNING.as_secs() - 1).to_string(),
            "03:00-05:00"
        );
        assert_eq!(week.window(LEARNING.as_secs()).to_string(), "13:00-15:00");
        assert_eq!(
            Week::default().window(10 * LEARNING.as_secs()),
            FIRST_WINDOW
        );
        assert_eq!(week.costs.len(), SLOTS);
    }

    /// Verifies: REQ-NET-805. Technique: partition. Oracle: specification
    /// -- the tracker's protocol, state and status bits as the kernel says
    /// them (`nf_conntrack_common.h`, `nf_conntrack_tcp.h`).
    #[test]
    fn a_tracked_entry_is_read_as_a_flow_without_its_ends() {
        let entry = |protocol: Option<u8>, state: Option<u8>, status: u32| Tracked {
            source: Ipv4Addr::new(192, 168, 1, 5),
            destination: Ipv4Addr::new(198, 51, 100, 7),
            protocol,
            id: Some(7),
            status,
            tcp_state: state,
            counters: Some(Counters::default()),
            started: Some(11),
            named: Vec::new(),
        };
        let both = conntrack::SOURCE_NAT | conntrack::SEEN_REPLY;
        let tcp = Flow::of(&entry(Some(6), Some(conntrack::ESTABLISHED), both), None);
        assert_eq!(
            tcp,
            Flow {
                id: Some(7),
                transport: Transport::Tcp { established: true },
                translated: true,
                own: false,
                replied: true,
                started: Some(11),
                counters: Some(Counters::default()),
            }
        );
        let opening = Flow::of(&entry(Some(6), Some(1), 0), None);
        assert_eq!(opening.transport, Transport::Tcp { established: false });
        assert!(!opening.translated && !opening.replied);
        // A port forwarded in crosses the session too (research section 4.3).
        assert!(Flow::of(&entry(Some(6), None, conntrack::DESTINATION_NAT), None).translated);
        assert_eq!(
            Flow::of(&entry(Some(17), None, conntrack::SOURCE_NAT), None).transport,
            Transport::Udp
        );
        assert_eq!(
            Flow::of(&entry(Some(1), None, 0), None).transport,
            Transport::Other
        );
        assert_eq!(
            Flow::of(&entry(None, None, 0), None).transport,
            Transport::Other
        );
        // The machine's own connection over the line: one end is the
        // session's address, the machine's or the peer's side of it alike.
        let session = Some(Ipv4Addr::new(198, 51, 100, 7));
        assert!(Flow::of(&entry(Some(6), None, 0), session).own);
        let mut inbound = entry(Some(6), None, 0);
        (inbound.source, inbound.destination) = (inbound.destination, inbound.source);
        assert!(Flow::of(&inbound, session).own);
        assert!(
            !Flow::of(
                &entry(Some(6), None, 0),
                Some(Ipv4Addr::new(203, 0, 113, 1))
            )
            .own
        );
        assert!(!Flow::of(&entry(Some(6), None, 0), None).own);
    }

    /// Verifies: REQ-NET-805. Technique: scenario. Oracle: specification --
    /// research section 4.2 counts the bytes a second with no limit to
    /// translated connections: a hub pulling this machine's backup over the
    /// line, which no translation and no veto shows, keeps the line busy; the
    /// machine's own connections weigh no age, as only translated ones do, and
    /// its connections inside its networks count nothing.
    #[test]
    fn the_machine_s_own_connections_over_the_line_count_their_bytes() {
        let at = 10_000 * SECOND;
        let pull = |own: bool| Flow {
            transport: Transport::Tcp { established: true },
            translated: false,
            own,
            ..udp(
                9,
                at - 60 * SECOND,
                (90_000, 40_000),
                (120_000_000, 2_000_000),
            )
        };
        let sample = Sampler::default().sample(at, &[pull(true)]);
        assert!(sample.bytes_per_second >= 2 * super::SUSTAINED);
        assert!(!sample.quiet());
        assert!(sample.connections.abs() < f64::EPSILON);
        let inside = Sampler::default().sample(at, &[pull(false)]);
        assert_eq!(inside, Sample::default());
        // A call the machine makes itself is a media flow too.
        let call = Flow {
            translated: false,
            own: true,
            ..udp(10, at - 60 * SECOND, (3_000, 3_000), (600_000, 600_000))
        };
        assert_eq!(Sampler::default().sample(at, &[call]).media, 1);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-NET-805. Technique: metamorphic. Oracle: invariant -- the
        /// model holds no address, so the tracker's entries that differ only in their
        /// ends sample alike; and a sample is the same whichever order the dump gave
        /// its entries in -- research section 4.2: "addresses are never stored".
        #[test]
        fn a_sample_is_the_same_whatever_the_ends_and_the_dump_s_order(
            entries in proptest::collection::vec(
                (
                    (any::<u32>(), any::<u32>(), any::<u32>(), any::<u32>()),
                    (any::<u16>(), 0u64..1_000, 0u64..100_000, 0u64..100_000, any::<bool>()),
                ),
                0..20,
            ),
        ) {
            let at = 10_000 * SECOND;
            let tracked = |index: usize, ends: (u32, u32), (id, age, packets, bytes, udp_flow): (u16, u64, u64, u64, bool)| Tracked {
                source: Ipv4Addr::from(ends.0),
                destination: Ipv4Addr::from(ends.1),
                protocol: Some(if udp_flow { 17 } else { 6 }),
                id: Some(u32::try_from(index).expect("few") * 65_536 + u32::from(id)),
                status: conntrack::SOURCE_NAT | conntrack::SEEN_REPLY,
                tcp_state: Some(conntrack::ESTABLISHED),
                counters: Some(Counters {
                    original: Counted { packets, bytes },
                    reply: Counted { packets, bytes },
                }),
                started: Some(at - age * SECOND),
                named: Vec::new(),
            };
            let read: Vec<Flow> = entries
                .iter()
                .enumerate()
                .map(|(index, (ends, flow))| Flow::of(&tracked(index, (ends.0, ends.1), *flow), None))
                .collect();
            let mut reversed: Vec<Flow> = entries
                .iter()
                .enumerate()
                .map(|(index, (ends, flow))| Flow::of(&tracked(index, (ends.2, ends.3), *flow), None))
                .collect();
            reversed.reverse();
            let one = Sampler::default().sample(at, &read);
            let other = Sampler::default().sample(at, &reversed);
            proptest::prop_assert_eq!(one.media, other.media);
            proptest::prop_assert_eq!(one.bytes_per_second, other.bytes_per_second);
            proptest::prop_assert!((one.connections - other.connections).abs() < 1e-6);
            proptest::prop_assert!(one.cost().is_finite() && one.cost() >= 0.0);
        }

        /// Verifies: REQ-NET-807. Technique: property. Oracle: invariant -- a learnt
        /// window is a span of two hours whatever the week cost.
        #[test]
        fn a_learnt_window_is_two_hours_of_one_day(
            costs in proptest::collection::vec(floats::within(0.0f64..1_000.0), SLOTS),
        ) {
            let week = Week { costs, seen: vec![1; SLOTS], current: None, since: Some(0) };
            let window = week.window(LEARNING.as_secs());
            proptest::prop_assert_eq!(window.minutes(), 120);
            proptest::prop_assert_eq!(window.from() % 15, 0);
        }
    }
}

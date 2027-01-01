// SPDX-License-Identifier: Apache-2.0

//! The reflector's budgets (network-isolation research section 5.1): what
//! one sender, and one network as a whole, may have reflected in a second,
//! each a token bucket -- a rate that refills, and a burst it may spend at
//! once. A packet over either budget is dropped and counted; a flood from
//! one sender spends its own budget and the network's share it is let
//! through by, never another sender's.
//!
//! Two limiters of one kind keep each network: one counts the datagrams
//! heard ([`PER_SENDER`], [`PER_NETWORK`]), a token a datagram; the other
//! the bytes the reflector sends for what was heard ([`PER_SENDER_SENT`],
//! [`PER_NETWORK_SENT`]), a token a byte, so that what a sender is heard
//! with is not multiplied, every place it goes together, beyond what a
//! second of its budget allows.
//!
//! Time is passed in, never read here: the program hands the monotonic
//! clock's now, a test any instant it likes.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

/// What one sender may have reflected: 20 packets a second, 50 at once.
pub const PER_SENDER: Budget = Budget {
    rate: 20,
    burst: 50,
};

/// What one network may have reflected, its senders together: 500 packets
/// a second, and as many at once.
pub const PER_NETWORK: Budget = Budget {
    rate: 500,
    burst: 500,
};

/// What one sender may make the reflector send, every place together, in
/// bytes: as many as 20 datagrams of the most a reflected datagram holds,
/// [`crate::mdns::DATAGRAM`], a second, and 50 such at once -- the
/// datagrams [`PER_SENDER`] admits, at the size the reflector sends.
pub const PER_SENDER_SENT: Budget = Budget {
    rate: 29_440,
    burst: 73_600,
};

/// What one network's senders together may make the reflector send, in
/// bytes: 500 datagrams of [`crate::mdns::DATAGRAM`] a second, and as many
/// at once -- [`PER_NETWORK`] at the size the reflector sends.
pub const PER_NETWORK_SENT: Budget = Budget {
    rate: 736_000,
    burst: 736_000,
};

/// The most senders a network's limiter remembers. A sender beyond them
/// takes the place of the one heard from longest ago, whose bucket was
/// full again long before, as a bucket refills to its burst in
/// [`Budget::refilled_after`] -- unless more than this many send within
/// that time, when the network's own budget is the bound.
pub const SENDERS_KEPT: usize = 4_096;

/// A token bucket's shape: tokens a second, and the most it holds -- a
/// token a packet heard, or a byte sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    /// Tokens a second.
    pub rate: u32,
    /// The most tokens at once.
    pub burst: u32,
}

impl Budget {
    /// How long an empty bucket of this shape takes to be full again.
    #[must_use]
    pub fn refilled_after(self) -> Duration {
        Duration::from_millis(u64::from(self.burst) * 1_000 / u64::from(self.rate.max(1)))
    }
}

/// A whole token, in the millionths a bucket counts in.
const TOKEN: u64 = 1_000_000;

/// One token bucket, its tokens counted in millionths: a microsecond
/// earns exactly `rate` millionths, so a refill never rounds a share away
/// however often it is asked.
#[derive(Debug, Clone, Copy)]
struct Bucket {
    micro_tokens: u64,
    at: Instant,
}

impl Bucket {
    fn full(budget: Budget, now: Instant) -> Self {
        Self {
            micro_tokens: u64::from(budget.burst) * TOKEN,
            at: now,
        }
    }

    /// The bucket refilled to `now`.
    fn refill(&mut self, budget: Budget, now: Instant) {
        let elapsed = now.saturating_duration_since(self.at);
        let micros = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        let earned = micros.saturating_mul(u64::from(budget.rate));
        self.micro_tokens = self
            .micro_tokens
            .saturating_add(earned)
            .min(u64::from(budget.burst) * TOKEN);
        // Only whole microseconds were counted: the part of one left over
        // is earned at the next refill, not lost.
        self.at += Duration::from_micros(micros);
    }

    fn holds_one(&self) -> bool {
        self.micro_tokens >= TOKEN
    }

    fn spend_one(&mut self) {
        self.micro_tokens -= TOKEN;
    }

    /// How many whole tokens it holds.
    fn whole(&self) -> u64 {
        self.micro_tokens / TOKEN
    }

    /// `count` tokens spent, as many as it holds at most.
    fn spend(&mut self, count: u64) {
        self.micro_tokens = self
            .micro_tokens
            .saturating_sub(count.saturating_mul(TOKEN));
    }
}

/// Why a packet was not let through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Its sender spent its budget.
    Sender,
    /// Its network spent its budget.
    Network,
}

/// One network's budgets: its own, and each sender's on it.
#[derive(Debug, Clone)]
pub struct Limiter {
    sender: Budget,
    network: Budget,
    whole: Bucket,
    senders: BTreeMap<Ipv4Addr, Bucket>,
}

impl Limiter {
    /// A limiter of `sender`'s and `network`'s budgets, full at `now`.
    #[must_use]
    pub fn new(sender: Budget, network: Budget, now: Instant) -> Self {
        Self {
            sender,
            network,
            whole: Bucket::full(network, now),
            senders: BTreeMap::new(),
        }
    }

    /// Whether a packet from `from` at `now` is let through, spending one
    /// token of the sender's budget and one of the network's where it is;
    /// a packet refused spends nothing, so that a flood refused costs the
    /// others no share.
    ///
    /// # Errors
    ///
    /// [`Refusal`]: which budget is spent.
    pub fn admit(&mut self, from: Ipv4Addr, now: Instant) -> Result<(), Refusal> {
        if !self.refilled(from, now).holds_one() {
            return Err(Refusal::Sender);
        }
        self.whole.refill(self.network, now);
        if !self.whole.holds_one() {
            return Err(Refusal::Network);
        }
        // Refilled to `now` above: the same bucket, nothing more earned.
        self.refilled(from, now).spend_one();
        self.whole.spend_one();
        Ok(())
    }

    /// How many tokens `from` may spend at `now`: what its bucket and the
    /// network's both hold -- for the bytes sent, how many may be sent for
    /// a datagram it was heard with.
    pub fn allowance(&mut self, from: Ipv4Addr, now: Instant) -> u64 {
        let sender = self.refilled(from, now).whole();
        self.whole.refill(self.network, now);
        sender.min(self.whole.whole())
    }

    /// `count` tokens spent by `from` at `now`, of its bucket and the
    /// network's: no more than [`Limiter::allowance`] said, or each bucket
    /// is emptied.
    pub fn spend(&mut self, from: Ipv4Addr, count: u64, now: Instant) {
        self.refilled(from, now).spend(count);
        self.whole.spend(count);
    }

    /// How many senders it remembers.
    #[must_use]
    pub fn senders(&self) -> usize {
        self.senders.len()
    }

    /// `from`'s bucket, refilled to `now`: a new one full, in the place of
    /// the sender heard from longest ago where [`SENDERS_KEPT`] are kept.
    fn refilled(&mut self, from: Ipv4Addr, now: Instant) -> &mut Bucket {
        if !self.senders.contains_key(&from) && self.senders.len() >= SENDERS_KEPT {
            self.forget_the_oldest();
        }
        let sender_budget = self.sender;
        let bucket = self
            .senders
            .entry(from)
            .or_insert_with(|| Bucket::full(sender_budget, now));
        bucket.refill(sender_budget, now);
        bucket
    }

    fn forget_the_oldest(&mut self) {
        let oldest = self
            .senders
            .iter()
            .min_by_key(|(_, bucket)| bucket.at)
            .map(|(address, _)| *address);
        self.senders.retain(|address, _| Some(*address) != oldest);
    }
}

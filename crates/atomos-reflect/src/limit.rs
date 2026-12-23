// SPDX-License-Identifier: Apache-2.0

//! The reflector's budgets (network-isolation research section 5.1): what
//! one sender, and one network as a whole, may have reflected in a second,
//! each a token bucket -- a rate that refills, and a burst it may spend at
//! once. A packet over either budget is dropped and counted; a flood from
//! one sender spends its own budget and the network's share it is let
//! through by, never another sender's.
//!
//! Time is passed in, never read here: the program hands the monotonic
//! clock's now, a test any instant it likes.

use std::collections::HashMap;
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

/// The most senders a network's limiter remembers. A sender beyond them
/// takes the place of the one heard from longest ago, whose bucket was
/// full again long before, as a bucket refills to its burst in
/// [`Budget::refilled_after`] -- unless more than this many send within
/// that time, when the network's own budget is the bound.
pub const SENDERS_KEPT: usize = 4_096;

/// A token bucket's shape: tokens a second, and the most it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    /// Packets a second.
    pub rate: u32,
    /// The most packets at once.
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
    senders: HashMap<Ipv4Addr, Bucket>,
}

impl Limiter {
    /// A limiter of `sender`'s and `network`'s budgets, full at `now`.
    #[must_use]
    pub fn new(sender: Budget, network: Budget, now: Instant) -> Self {
        Self {
            sender,
            network,
            whole: Bucket::full(network, now),
            senders: HashMap::new(),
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
        if !self.senders.contains_key(&from) && self.senders.len() >= SENDERS_KEPT {
            self.forget_the_oldest();
        }
        let sender_budget = self.sender;
        let bucket = self
            .senders
            .entry(from)
            .or_insert_with(|| Bucket::full(sender_budget, now));
        bucket.refill(sender_budget, now);
        if !bucket.holds_one() {
            return Err(Refusal::Sender);
        }
        self.whole.refill(self.network, now);
        if !self.whole.holds_one() {
            return Err(Refusal::Network);
        }
        bucket.spend_one();
        self.whole.spend_one();
        Ok(())
    }

    /// How many senders it remembers.
    #[must_use]
    pub fn senders(&self) -> usize {
        self.senders.len()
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

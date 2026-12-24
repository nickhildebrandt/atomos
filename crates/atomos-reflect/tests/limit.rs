// SPDX-License-Identifier: Apache-2.0

//! The reflector's budgets (network-isolation research section 5.1): a
//! token bucket for each sender and one for the network, each a rate that
//! refills and a burst spent at once. The oracle throughout is the token
//! bucket's definition -- what is admitted in any span is at most the
//! burst and what the rate earned in the span, and a full bucket admits its
//! burst exactly -- and the module's documented rules: a refusal spends
//! nothing, and a sender beyond those kept takes the place of the one heard
//! from longest ago.
//!
//! Each test names its technique and its oracle in its first comment.

mod common;

use std::net::Ipv4Addr;
use std::time::Instant;

use atomos_reflect::limit::{Budget, Limiter, PER_NETWORK, PER_SENDER, Refusal, SENDERS_KEPT};
use proptest::collection::vec;
use proptest::prelude::*;

use common::{LAPTOP, MICROSECOND, NAS, PHONE, PRINTER, SECOND};

/// A network's budget no test of a sender's reaches.
const UNBOUNDED: Budget = Budget {
    rate: 1_000_000,
    burst: 1_000_000,
};

/// The `index`th of many senders on one network.
fn sender(index: usize) -> Ipv4Addr {
    let index = u32::try_from(index).expect("few senders");
    Ipv4Addr::from(u32::from(Ipv4Addr::new(10, 0, 0, 0)) + index)
}

/// How many of `count` packets from `from` at `now` are admitted, asked
/// one after another.
fn admitted(limiter: &mut Limiter, from: Ipv4Addr, count: u32, now: Instant) -> u32 {
    let mut admitted = 0;
    for _ in 0..count {
        if limiter.admit(from, now).is_ok() {
            admitted += 1;
        }
    }
    admitted
}

#[test]
fn a_sender_s_burst_is_admitted_exactly_and_one_more_is_refused() {
    // Technique: boundary (the burst, and one packet more, at one instant).
    // Oracle: the token bucket's definition -- a full bucket of PER_SENDER
    // admits its burst, 50, and refuses the next as its sender's.
    let now = Instant::now();
    let mut limiter = Limiter::new(PER_SENDER, PER_NETWORK, now);
    assert_eq!(
        admitted(&mut limiter, LAPTOP, PER_SENDER.burst, now),
        PER_SENDER.burst
    );
    assert_eq!(limiter.admit(LAPTOP, now), Err(Refusal::Sender));
    assert_eq!(
        limiter.admit(NAS, now),
        Ok(()),
        "another sender's bucket is its own"
    );
}

#[test]
fn an_empty_bucket_earns_one_packet_in_one_token_s_time() {
    // Technique: boundary (a microsecond before one token's time and at
    // it, after the bucket was emptied). Oracle: the rate -- at 20 a
    // second a token is earned in 50 ms, and no earlier.
    let token = SECOND / PER_SENDER.rate;
    let just_before = token.checked_sub(MICROSECOND).expect("a token takes 50 ms");
    for (after, earned) in [(just_before, 0), (token, 1)] {
        let now = Instant::now();
        let mut limiter = Limiter::new(PER_SENDER, PER_NETWORK, now);
        assert_eq!(
            admitted(&mut limiter, LAPTOP, PER_SENDER.burst, now),
            PER_SENDER.burst
        );
        assert_eq!(
            admitted(&mut limiter, LAPTOP, 2, now + after),
            earned,
            "{after:?} after"
        );
    }
}

#[test]
fn a_bucket_asked_often_earns_its_rate_and_no_share_is_lost() {
    // Technique: boundary (an emptied sender asking every 40 us, and every
    // half microsecond -- far more often than a token's 50 ms -- for a
    // whole number of tokens' time). Oracle: the rate -- whatever the
    // spacing of the asking, a second earns 20 and 100 ms earns 2: a
    // refill between whole packets never rounds a share away.
    for (step, lasting, earned) in [
        (MICROSECOND * 40, SECOND, PER_SENDER.rate),
        (MICROSECOND / 2, SECOND / 10, PER_SENDER.rate / 10),
    ] {
        let now = Instant::now();
        let mut limiter = Limiter::new(PER_SENDER, UNBOUNDED, now);
        assert_eq!(
            admitted(&mut limiter, LAPTOP, PER_SENDER.burst, now),
            PER_SENDER.burst
        );
        let asked = lasting.as_nanos() / step.as_nanos();
        let mut passed = 0;
        for time in 1..=asked {
            let at = now + step * u32::try_from(time).expect("few askings");
            passed += admitted(&mut limiter, LAPTOP, 1, at);
        }
        assert_eq!(passed, earned, "asked every {step:?}");
    }
}

#[test]
fn an_empty_bucket_is_full_again_after_its_refill_time() {
    // Technique: state transition (full, emptied, refilled) at the
    // boundary `refilled_after` names. Oracle: the module's documented
    // `Budget::refilled_after` -- how long an empty bucket takes to be
    // full -- and the burst as the bucket's ceiling: no longer a wait
    // admits more than the burst.
    let now = Instant::now();
    let mut limiter = Limiter::new(PER_SENDER, PER_NETWORK, now);
    assert_eq!(
        admitted(&mut limiter, LAPTOP, PER_SENDER.burst, now),
        PER_SENDER.burst
    );
    let later = now + PER_SENDER.refilled_after();
    assert_eq!(
        admitted(&mut limiter, LAPTOP, PER_SENDER.burst + 1, later),
        PER_SENDER.burst
    );
    let much_later = later + PER_SENDER.refilled_after() * 10;
    assert_eq!(
        admitted(&mut limiter, LAPTOP, PER_SENDER.burst + 1, much_later),
        PER_SENDER.burst,
        "a bucket holds its burst at most"
    );
}

#[test]
fn refill_time_is_the_burst_over_the_rate() {
    // Technique: partition (the two budgets of the module; a rate of 0,
    // the boundary below any rate). Oracle: the token bucket's arithmetic
    // -- burst / rate seconds -- and the module's documented floor of one
    // token a second, so that a rate of 0 divides by nothing.
    for budget in [PER_SENDER, PER_NETWORK] {
        assert_eq!(
            budget.refilled_after() * budget.rate,
            SECOND * budget.burst,
            "{budget:?}"
        );
    }
    let stopped = Budget { rate: 0, burst: 3 };
    assert_eq!(stopped.refilled_after(), SECOND * 3);
}

#[test]
fn the_network_s_budget_bounds_its_senders_together() {
    // Technique: boundary (PER_NETWORK's burst spent by ten senders of
    // PER_SENDER's burst each, then one packet more from an eleventh).
    // Oracle: the module's documented PER_NETWORK -- 500 packets at once,
    // its senders together -- refused as the network's.
    let now = Instant::now();
    let mut limiter = Limiter::new(PER_SENDER, PER_NETWORK, now);
    let senders = usize::try_from(PER_NETWORK.burst / PER_SENDER.burst).expect("ten");
    for index in 0..senders {
        assert_eq!(
            admitted(&mut limiter, sender(index), PER_SENDER.burst, now),
            PER_SENDER.burst
        );
    }
    assert_eq!(limiter.admit(sender(senders), now), Err(Refusal::Network));
    assert_eq!(limiter.senders(), senders + 1);
}

#[test]
fn a_refused_packet_spends_nothing_of_either_budget() {
    // Technique: state transition (a sender refused many times, then
    // another admitted; a packet refused as the network's, then admitted
    // once the network earns one token). Oracle: the module's documented
    // rule -- a packet refused spends nothing, so a refused flood costs
    // the others no share, and a sender refused by its network keeps its
    // own token.
    let now = Instant::now();
    let sender_budget = Budget { rate: 1, burst: 1 };
    let network_budget = Budget {
        rate: 1_000,
        burst: 3,
    };
    let mut limiter = Limiter::new(sender_budget, network_budget, now);
    assert_eq!(limiter.admit(LAPTOP, now), Ok(()));
    for _ in 0..100 {
        assert_eq!(limiter.admit(LAPTOP, now), Err(Refusal::Sender));
    }
    assert_eq!(limiter.admit(NAS, now), Ok(()));
    assert_eq!(
        limiter.admit(PRINTER, now),
        Ok(()),
        "the flood spent none of the network's three tokens"
    );
    assert_eq!(limiter.admit(PHONE, now), Err(Refusal::Network));
    // A millisecond earns the network one token and the phone's bucket,
    // at one token a second, a thousandth of one: had the refusal spent
    // the phone's one token, it would have none.
    assert_eq!(
        limiter.admit(PHONE, now + SECOND / network_budget.rate),
        Ok(())
    );
}

#[test]
fn a_sender_beyond_those_kept_takes_the_oldest_s_place() {
    // Technique: boundary (SENDERS_KEPT remembered, then one more) and a
    // state transition (the oldest forgotten, the second oldest kept).
    // Oracle: the module's documented SENDERS_KEPT -- a sender beyond them
    // takes the place of the one heard from longest ago -- observed by
    // their buckets: a forgotten sender comes back full, a kept one stays
    // empty.
    let now = Instant::now();
    let mut limiter = Limiter::new(PER_SENDER, UNBOUNDED, now);
    let (oldest, second) = (sender(0), sender(1));
    assert_eq!(
        admitted(&mut limiter, oldest, PER_SENDER.burst + 1, now),
        PER_SENDER.burst
    );
    let step = |count: u32| now + MICROSECOND * count;
    assert_eq!(
        admitted(&mut limiter, second, PER_SENDER.burst + 1, step(1)),
        PER_SENDER.burst
    );
    for index in 2..SENDERS_KEPT {
        assert_eq!(limiter.admit(sender(index), step(2)), Ok(()));
    }
    assert_eq!(limiter.senders(), SENDERS_KEPT);
    assert_eq!(limiter.admit(sender(SENDERS_KEPT), step(3)), Ok(()));
    assert_eq!(
        limiter.senders(),
        SENDERS_KEPT,
        "one forgotten for the new one"
    );
    assert_eq!(
        limiter.admit(second, step(4)),
        Err(Refusal::Sender),
        "the second oldest is kept"
    );
    assert_eq!(
        limiter.admit(oldest, step(5)),
        Ok(()),
        "the oldest was forgotten and comes back full"
    );
}

#[test]
fn time_running_backwards_neither_panics_nor_mints_tokens() {
    // Technique: boundary (an instant before the bucket's last, for an
    // empty bucket and for one made full at a later instant). Oracle: the
    // token bucket's definition -- no span, no tokens -- and the module's
    // contract that the caller hands any instant.
    let now = Instant::now();
    let later = now + SECOND;
    let mut limiter = Limiter::new(PER_SENDER, PER_NETWORK, later);
    assert_eq!(
        admitted(&mut limiter, LAPTOP, PER_SENDER.burst, later),
        PER_SENDER.burst
    );
    assert_eq!(
        limiter.admit(LAPTOP, now),
        Err(Refusal::Sender),
        "earlier earns nothing"
    );
    assert_eq!(
        admitted(&mut limiter, NAS, PER_SENDER.burst + 1, now),
        PER_SENDER.burst,
        "a new sender's bucket is full whenever it is asked"
    );
    let token = SECOND / PER_SENDER.rate;
    assert_eq!(
        limiter.admit(LAPTOP, later + token),
        Ok(()),
        "the bucket counts from its latest instant, not the earlier one"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn token_buckets_never_admit_beyond_burst_and_rate(
        asks in vec((0_usize..4, 0_u64..200_000), 1..400),
    ) {
        // Technique: property (any sequence of four senders' packets at any
        // pace). Oracle: the token bucket's bound -- by any instant, a
        // sender has been admitted at most its burst and what its rate
        // earned since the start, and the network as much of its own.
        let start = Instant::now();
        let mut limiter = Limiter::new(PER_SENDER, PER_NETWORK, start);
        let mut now = start;
        let mut each = [0_u64; 4];
        let mut all = 0_u64;
        for (from, pause) in asks {
            now += MICROSECOND * u32::try_from(pause).expect("small");
            if limiter.admit(sender(from), now).is_ok() {
                each[from] += 1;
                all += 1;
            }
            let micros = u64::try_from((now - start).as_micros()).expect("short");
            let bound = |budget: Budget| u64::from(budget.burst) + micros * u64::from(budget.rate) / 1_000_000;
            prop_assert!(each[from] <= bound(PER_SENDER), "{} > {}", each[from], bound(PER_SENDER));
            prop_assert!(all <= bound(PER_NETWORK), "{} > {}", all, bound(PER_NETWORK));
        }
    }
}

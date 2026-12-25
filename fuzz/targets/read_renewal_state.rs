// SPDX-License-Identifier: Apache-2.0

//! What a `PPPoE` line learnt for its scheduled renewal as its file holds
//! it (§7: every parser boundary; roadmap M21.33), read by
//! `atomos_network_manager::renewal::kept::read` -- a file of the Network
//! Manager's state directory, kept across a reboot.
//!
//! What reads holds every bound the reader states -- a week of 672
//! quarters of an hour, every cost a number from nought to the ceiling,
//! the account a SHA-256 in small hexadecimal -- and is written again as
//! what reads back the same. The state read is then used as the Network
//! Manager uses it -- aged, ended, sampled into and asked when to renew,
//! at the ends of their ranges -- and none of it wraps, panics or runs
//! long.

use std::time::Duration;

use atomos_network_manager::renewal::activity::{CEILING, SLOTS, WEEK};
use atomos_network_manager::renewal::kept::{VERSION, read};
use atomos_network_manager::renewal::schedule::{
    Decision, Offset, Pair, Readiness, Situation, decide,
};
use atomos_network_plan::Renewal;

/// A Monday, 2027-01-04 00:00 UTC, in seconds since the epoch.
const MONDAY: u64 = 1_799_020_800;

/// One run: the state read, its bounds, and its file written and read
/// again.
fn exercise(data: &[u8]) {
    let Ok(kept) = read(data) else {
        return;
    };
    assert_eq!(kept.version, VERSION);
    assert_eq!(kept.account.len(), 64);
    assert_eq!(kept.week.costs().len(), SLOTS);
    for minute in (0..WEEK).step_by(15) {
        let cost = kept.week.cost(minute);
        assert!((0.0..=CEILING).contains(&cost));
    }
    let again = read(&kept.bytes());
    assert_eq!(again.ok().as_ref(), Some(&kept));
    used(&kept.learner, &kept.week);
}

/// The state used as the Network Manager uses it, at the ends of the
/// ranges its inputs come in.
fn used(
    learner: &atomos_network_manager::renewal::deadline::Learner,
    week: &atomos_network_manager::renewal::activity::Week,
) {
    for age in [0, 3_600, 86_400, u64::MAX] {
        let mut learner = learner.clone();
        learner.aged(Duration::from_secs(age));
        learner.provider_ended(u64::MAX, Duration::from_secs(age), true);
        learner.time_remaining(u64::MAX, Duration::from_secs(age), u32::MAX);
        // Only a deadline renewed before is probed.
        assert!(!learner.probing(u64::MAX) || learner.deadline().is_some());
        learner.renewed(u64::MAX, Duration::from_secs(age));
    }
    let mut week = week.clone();
    for (at, minute, cost) in [
        (0, 0, 0.0),
        (u64::MAX, WEEK - 1, f64::MAX),
        (u64::MAX, WEEK - 1, f64::NAN),
        (u64::MAX, 0, -1.0),
    ] {
        week.record(at, minute, cost);
        let cost = week.cost(minute);
        assert!((0.0..=CEILING).contains(&cost));
    }
    let zone = Offset { seconds: 0 };
    for now in [MONDAY, MONDAY + 3 * 3_600 + 59 * 60] {
        let decision = decide(&Situation {
            now,
            started: now - 3_600,
            deadline: learner.deadline(),
            probe: learner.probing(now),
            renewal: Renewal::Learnt,
            week: &week,
            zone: &zone,
            quiet: true,
            vetoes: &[],
            readiness: Readiness {
                healthy: true,
                credentials: true,
                pending: false,
                pair: Pair::Alone,
            },
        });
        if let Decision::Wait {
            planned, latest, ..
        } = decision
        {
            assert!(planned <= latest);
        }
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_renewal_state: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

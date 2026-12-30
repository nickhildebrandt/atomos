// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-NET-856, REQ-NET-857, REQ-NET-858. Technique: fuzz. Oracle: invariant.
//! A member's virtual routers over their life (RFC 9568, Q-378, decision
//! 0151), every step the input's: started and stopped, its partner's life
//! signs -- any standing, any priority, any interval --, a group's link's
//! carrier lost and regained, its health, the time passing.
//!
//! The input is a sequence of steps, each a byte and what it takes. The
//! byte's low three bits say what:
//!
//! | Low bits | Step | Takes |
//! | --- | --- | --- |
//! | 0, 1 | started, stopped | |
//! | 2 | a life sign heard: bits 3 and 4 its standing (backup, active, leaving), bit 5 another interval | a byte of its priority (0 and 255, which no standing says, heard as 1), two of the interval's centiseconds where bit 5 says so |
//! | 3 | a link's carrier: bit 3 which of two, bit 7 whether up | |
//! | 4 | its health: bit 7 whether well | |
//! | 5 | woken, after a pause | two bytes of its milliseconds |
//! | 6, 7 | woken at its deadline | |
//!
//! Every run holds: it tells only its own standing -- active only while
//! active and backup only while a backup, its own priority or the
//! ineligible one, and leaving only as it stops from active --, and
//! announces only while active; a life sign of another interval, or of a
//! priority the configuration does not give the partner, and that alone,
//! is said as a disagreement, before anything else; and a member woken
//! asks to be woken later.
//!
//! Checksums: none.

use std::time::Duration;

use atomos_vrrp::life_sign::{Interval, LifeSign, Priority, Standing};
use atomos_vrrp::router::{Configuration, Input, Output, PREEMPTION_DELAY, Router, State};

/// The member: priority 200, its partner's 100, its groups on two links.
fn configuration() -> Option<Configuration> {
    Some(Configuration {
        priority: Priority::new(200)?,
        partner: Priority::new(100)?,
        interval: Interval::SECOND,
        preemption_delay: PREEMPTION_DELAY,
        links: 2,
    })
}

/// One run: the bytes as the member's life.
fn exercise(data: &[u8]) {
    let Some(Ok(mut router)) = configuration().map(Router::new) else {
        unreachable!("the target's configuration runs");
    };
    let own = router.configuration().priority;
    let partner = router.configuration().partner;
    let ineligible = Priority::INELIGIBLE;
    let mut now = Duration::ZERO;
    let mut bytes = data.iter().copied();
    while let Some(step) = bytes.next() {
        let input = match step & 0x07 {
            0 => Input::Start,
            1 => Input::Stop,
            2 => {
                let priority = Priority::new(bytes.next().unwrap_or(0)).unwrap_or(ineligible);
                let standing = match (step >> 3) & 0x03 {
                    0 => Standing::Backup(priority),
                    1 => Standing::Active(priority),
                    _ => Standing::Leaving,
                };
                let interval = if step & 0x20 == 0 {
                    Interval::SECOND
                } else {
                    let centiseconds =
                        u16::from_be_bytes([bytes.next().unwrap_or(0), bytes.next().unwrap_or(0)]);
                    Interval::new(centiseconds).unwrap_or(Interval::LONGEST)
                };
                Input::Heard(LifeSign { standing, interval })
            }
            3 => Input::Carrier {
                link: usize::from((step >> 3) & 0x01),
                up: step & 0x80 != 0,
            },
            4 => Input::Health(step & 0x80 != 0),
            5 => {
                let milliseconds =
                    u16::from_be_bytes([bytes.next().unwrap_or(0), bytes.next().unwrap_or(0)]);
                now += Duration::from_millis(u64::from(milliseconds));
                Input::Woken
            }
            _ => {
                now = now.max(router.deadline().unwrap_or(now));
                Input::Woken
            }
        };
        let state = router.state();
        let disagreed = match input {
            Input::Heard(sign) => {
                sign.interval != Interval::SECOND
                    || matches!(
                        sign.standing,
                        Standing::Backup(priority) | Standing::Active(priority)
                            if priority != partner && priority != ineligible
                    )
            }
            _ => false,
        };
        let out = router.step(input, now);
        let mut current = state;
        for output in &out {
            match *output {
                Output::Became(became) => current = became,
                Output::Tell(Standing::Active(priority)) => assert!(
                    current == State::Active && (priority == own || priority == ineligible),
                    "told active at {priority} in {current:?}"
                ),
                Output::Tell(Standing::Backup(priority)) => assert!(
                    current == State::Backup && (priority == own || priority == ineligible),
                    "told backup at {priority} in {current:?}"
                ),
                Output::Tell(Standing::Leaving) => assert!(
                    input == Input::Stop && state == State::Active,
                    "told leaving after {input:?} in {state:?}"
                ),
                Output::Announce { link } => assert!(
                    current == State::Active && link < 2,
                    "announced {link} in {current:?}"
                ),
                Output::Disagreed(_) => assert!(disagreed, "{input:?} said as a disagreement"),
            }
        }
        if disagreed {
            assert!(
                matches!(out.first(), Some(Output::Disagreed(_))),
                "{input:?} not said as a disagreement"
            );
        }
        if input == Input::Woken
            && let Some(deadline) = router.deadline()
        {
            assert!(
                deadline > now,
                "a member woken at {now:?} in {:?} asks to be woken at {deadline:?}",
                router.state()
            );
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

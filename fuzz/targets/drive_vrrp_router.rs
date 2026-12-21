// SPDX-License-Identifier: Apache-2.0

//! A member's virtual routers over their life (RFC 9568, Q-378, decision
//! 0151), every step the input's: started and stopped, packets heard on
//! its links -- read by the one reader first, as a member reads them --,
//! carrier lost and regained, its health, the time passing. What it is
//! held to whatever it hears: it advertises only its own priority,
//! the ineligible one or, leaving, nought, and only its configured
//! interval; only an active member advertises but for that leaving; a
//! stranger's packet changes nothing; its deadline never lies behind a step
//! it was woken for.
//!
//! The input is a sequence of steps, each a byte saying which and the
//! bytes after it what it carries: a packet as a length byte and that many
//! bytes, a pause as two bytes of milliseconds.

use std::net::Ipv4Addr;
use std::time::Duration;

use atomos_vrrp::advertisement::Interval;
use atomos_vrrp::packet::{self, Heard};
use atomos_vrrp::router::{
    Configuration, Group, INELIGIBLE, Input, Link, Output, PREEMPTION_DELAY, Peer, Router, State,
};

/// The member: priority 200 on a shared link and a link of the pair's own.
const PRIORITY: u8 = 200;
const STRANGER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 66);

fn configuration() -> Configuration {
    Configuration {
        priority: PRIORITY,
        interval: Interval::SECOND,
        preemption_delay: PREEMPTION_DELAY,
        links: vec![
            Link {
                own: Ipv4Addr::new(192, 0, 2, 2),
            },
            Link {
                own: Ipv4Addr::new(198, 51, 100, 1),
            },
        ],
        peer: Peer {
            priority: 100,
            addresses: vec![Ipv4Addr::new(192, 0, 2, 3), Ipv4Addr::new(198, 51, 100, 2)],
        },
        groups: vec![Group {
            id: 10,
            link: 0,
            addresses: vec![Ipv4Addr::new(192, 0, 2, 1)],
        }],
        dedicated: Some(1),
    }
}

/// One run: the bytes as the member's life.
fn exercise(data: &[u8]) {
    let Ok(mut router) = Router::new(configuration()) else {
        unreachable!("the target's configuration runs");
    };
    let mut now = Duration::ZERO;
    let mut bytes = data.iter().copied();
    while let Some(step) = bytes.next() {
        let input = match step % 8 {
            0 => Input::Start,
            1 => Input::Stop,
            2 | 3 => {
                let length = usize::from(bytes.next().unwrap_or(0));
                let packet: Vec<u8> = bytes.by_ref().take(length).collect();
                match packet::read(&packet) {
                    Ok(heard) => Input::Heard {
                        link: usize::from(step >> 3) % 3,
                        heard,
                    },
                    Err(_) => continue,
                }
            }
            4 => Input::Carrier {
                link: usize::from(step >> 3) % 3,
                up: step & 0x80 != 0,
            },
            5 => Input::Health(step & 0x80 != 0),
            6 => {
                let milliseconds =
                    u16::from_be_bytes([bytes.next().unwrap_or(0), bytes.next().unwrap_or(0)]);
                now += Duration::from_millis(u64::from(milliseconds));
                Input::Woken
            }
            _ => Input::Woken,
        };
        let state = router.state();
        let stranger = matches!(&input, Input::Heard { heard: Heard { source, .. }, .. } if *source == STRANGER);
        let deadline = router.deadline();
        let stopping = matches!(input, Input::Stop);
        let woken = matches!(input, Input::Woken);
        let out = router.step(input, now);
        for output in &out {
            if let Output::Advertise { advertisement, .. } = output {
                assert_eq!(
                    advertisement.interval,
                    Interval::SECOND,
                    "another interval advertised"
                );
                let leaving = stopping && state == State::Active && advertisement.priority == 0;
                assert!(
                    leaving
                        || (router.state() == State::Active
                            && (advertisement.priority == PRIORITY
                                || advertisement.priority == INELIGIBLE)),
                    "advertised {} in {:?}",
                    advertisement.priority,
                    router.state()
                );
            }
        }
        if stranger {
            assert_eq!(router.state(), state, "a stranger moved the member");
            assert_eq!(router.deadline(), deadline, "a stranger moved its timers");
        }
        if woken && let Some(deadline) = router.deadline() {
            assert!(
                deadline > now,
                "a member woken at {now:?} in {:?} asks to be woken at {deadline:?}",
                router.state()
            );
        }
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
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
        eprintln!("drive_vrrp_router: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

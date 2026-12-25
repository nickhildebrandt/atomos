// SPDX-License-Identifier: Apache-2.0

//! A PPPoE client dialling, driven by an access concentrator the input
//! plays (M21.9): discovery's answers made to echo the client's Host-Uniq,
//! PPP packets of any bytes, timers expiring in any order, the line idle or
//! not, renewed, stopped and started again, on a clock that moves as the
//! input says -- every packet lost that the input does not deliver. The
//! client may refuse, end and dial again as it likes, and must never panic,
//! nor send the password while PAP is refused (A-7), nor print it, nor send
//! anything into a session it does not have.
//!
//! Checksums: none.

use std::time::Duration;

use atomos_network_plan::Authentication;
use atomos_network_pppoe::{
    Action, Client, Event, Fact, Protocol, Randomness, Settings, Timer, Watch,
};
use atomos_pppoe::discovery::{self, Code, Tag, tag};
use atomos_pppoe::ethernet;

/// The client's card and the concentrator's.
const HOST: ethernet::Address = [0x52, 0x54, 0, 0, 3, 1];
const AC: ethernet::Address = [0x52, 0x54, 0, 0, 0x0f, 1];

/// The password, which must never be sent while PAP is refused.
const PASSWORD: &[u8] = b"a password never sent in the clear";

/// The timers the input may expire.
const TIMERS: [Timer; 9] = [
    Timer::Discovery,
    Timer::Offers,
    Timer::Restart(Protocol::Lcp),
    Timer::Restart(Protocol::Ipcp),
    Timer::Authentication,
    Timer::Echo,
    Timer::Probe,
    Timer::Stable,
    Timer::Redial,
];

/// Randomness the input decides: its first bytes, then a counter.
struct Played(u64);

impl Randomness for Played {
    fn fill(&mut self, bytes: &mut [u8]) {
        for byte in bytes {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            *byte = self.0.to_be_bytes()[0];
        }
    }
}

/// What the client sent and asked, kept for the next event's sake.
#[derive(Default)]
struct Seen {
    host_uniq: Vec<u8>,
    /// Whether a session is confirmed and not yet ended.
    session: bool,
}

impl Seen {
    /// `actions`, held to what a client may never do.
    fn take(&mut self, actions: Vec<Action>) {
        let printed = format!("{actions:?}");
        let password = format!("{PASSWORD:?}");
        assert!(
            !printed.contains(&password[1..password.len() - 1]),
            "the password printed"
        );
        for action in actions {
            match action {
                Action::SendDiscovery(frame) => {
                    let read = ethernet::read(&frame).expect("the client's frame reads");
                    let packet = discovery::read(read.payload).expect("its packet reads");
                    if let Some(uniq) = packet.tag(tag::HOST_UNIQ) {
                        self.host_uniq = uniq.to_vec();
                    }
                }
                Action::SendPpp(packet) => {
                    assert!(self.session, "a PPP packet sent without a session");
                    assert!(
                        !packet
                            .bytes()
                            .windows(PASSWORD.len())
                            .any(|window| window == PASSWORD),
                        "the password sent while PAP is refused"
                    );
                }
                Action::Arm(_, after) => assert!(after <= Duration::from_mins(36)),
                Action::Report(Fact::Discovered(_)) => self.session = true,
                Action::Report(Fact::Ended { .. }) => self.session = false,
                Action::Disarm(_) | Action::Report(_) => {}
            }
        }
    }
}

/// One run: the input as events, each its first byte's kind and what
/// follows it.
fn exercise(data: &[u8]) {
    let Some((seed, mut rest)) = data.split_first_chunk::<8>() else {
        return;
    };
    let settings = Settings {
        hardware: HOST,
        service: Vec::new(),
        concentrator: None,
        preferred: None,
        left_behind: None,
        larger_payload: seed[0] & 1 == 1,
        account: b"atomos".to_vec(),
        password: atomos_secret::bytes(PASSWORD),
        authentication: Authentication::Chap,
        watch: Watch {
            interval: Duration::from_secs(30),
            failures: 3,
        },
    };
    let mut client = Client::new(settings).expect("settings it takes");
    let mut random = Played(u64::from_be_bytes(*seed));
    let mut seen = Seen::default();
    let mut now = Duration::ZERO;
    seen.take(client.step(now, Event::Start, &mut random));
    while let Some((&kind, after)) = rest.split_first() {
        let (&argument, after) = after.split_first().unwrap_or((&0, after));
        let length = usize::from(argument).min(after.len());
        let (body, after) = after.split_at(length);
        rest = after;
        let mut step = |event| client.step(now, event, &mut random);
        let actions = match kind % 9 {
            0 => step(Event::Expired(TIMERS[usize::from(argument) % TIMERS.len()])),
            1 => step(Event::EchoDue {
                received_idle: Duration::from_secs(u64::from(argument)),
            }),
            2 => step(Event::Ppp(body)),
            3 | 4 => {
                // An offer or a confirmation, echoing the Host-Uniq, with
                // tags of the input's.
                let code = if kind % 9 == 3 {
                    Code::Offer
                } else {
                    Code::Confirmation
                };
                let mut tags = vec![
                    Tag {
                        kind: tag::AC_NAME,
                        value: b"BNG",
                    },
                    Tag {
                        kind: tag::HOST_UNIQ,
                        value: &seen.host_uniq,
                    },
                ];
                tags.extend(body.chunks(4).map(|chunk| Tag {
                    kind: u16::from_be_bytes([chunk[0], argument]),
                    value: chunk,
                }));
                let packet = discovery::write(code, u16::from(argument), &tags);
                let frame = ethernet::write(HOST, AC, ethernet::DISCOVERY, &packet);
                step(Event::Discovery(&frame))
            }
            5 => step(Event::Discovery(body)),
            6 => step(Event::Stop),
            7 => step(Event::Renew),
            _ => step(Event::Start),
        };
        seen.take(actions);
        // The clock moves on as far as the argument says, in milliseconds.
        now += Duration::from_millis(u64::from(argument));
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
        eprintln!("dial_pppoe: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

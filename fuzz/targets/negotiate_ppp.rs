// SPDX-License-Identifier: Apache-2.0

//! RFC 1661's automaton, two of it over a link the input plays (M21.9): a
//! packet in flight delivered, lost, duplicated or replaced by bytes of the
//! input's, a Restart timer fired early, the layer taken down, up, opened
//! and closed -- in any order. Neither side may panic, send more
//! Configure-Requests between answers than Max-Configure allows, or say
//! the layer is up twice.
//!
//! Checksums: none.

use std::collections::VecDeque;
use std::time::Duration;

use atomos_pppoe::negotiation::{
    Event, MAX_CONFIGURE, Negotiator, Options, Output, State, Verdict,
};
use atomos_pppoe::ppp::control;
use atomos_pppoe::ppp::options::{self, ConfigurationOption};

/// Options that ask for one option, and Nak or Reject what the input says.
struct Played {
    verdict: u8,
}

impl Options for Played {
    fn request(&mut self) -> Vec<u8> {
        options::write(9, b"v")
    }

    fn judge(&mut self, requested: &[ConfigurationOption<'_>], refusing: bool) -> Verdict {
        match self.verdict % 4 {
            0 | 1 => Verdict::Ack,
            2 if !refusing => Verdict::Nak(options::write_all(requested)),
            _ => Verdict::Reject(options::write_all(requested)),
        }
    }

    fn naked(&mut self, _suggested: &[ConfigurationOption<'_>]) {}

    fn rejected(&mut self, _refused: &[ConfigurationOption<'_>]) {}
}

/// One side: its automaton, what is in flight to it, and whether its layer
/// is up.
struct Side {
    negotiator: Negotiator<Played>,
    incoming: VecDeque<Vec<u8>>,
    up: bool,
    /// Configure-Requests sent since the last packet received, or the last
    /// event that initialised the restart counter.
    unanswered: u8,
}

/// One run: the input's first two bytes the sides' verdicts and Restart
/// timers, then a step a byte.
fn exercise(data: &[u8]) {
    let Some((&[first, second], steps)) = data.split_first_chunk::<2>() else {
        return;
    };
    let mut sides = [first, second].map(|verdict| {
        let mut negotiator = Negotiator::new(Played { verdict });
        negotiator.set_initial(Duration::from_millis(u64::from(verdict) * 12));
        Side {
            negotiator,
            incoming: VecDeque::new(),
            up: false,
            unanswered: 0,
        }
    });
    for side in 0..2 {
        let mut outputs = sides[side].negotiator.event(Event::Open);
        outputs.extend(sides[side].negotiator.event(Event::Up));
        take(&mut sides, side, outputs);
    }
    let mut steps = steps.iter();
    while let Some(&step) = steps.next() {
        let side = usize::from(step & 1);
        let outputs = match step >> 1 {
            0..=59 => {
                let Some(packet) = sides[side].incoming.pop_front() else {
                    continue;
                };
                sides[side].unanswered = 0;
                match control::read(&packet) {
                    Ok(read) => sides[side].negotiator.receive(read, false),
                    Err(_) => continue,
                }
            }
            60..=79 => {
                // Lost.
                sides[side].incoming.pop_front();
                continue;
            }
            80..=89 => {
                if let Some(packet) = sides[side].incoming.front().cloned() {
                    sides[side].incoming.push_back(packet);
                }
                continue;
            }
            90..=99 => {
                // Bytes of the input's, as a packet.
                let length = usize::from(steps.next().copied().unwrap_or(0) % 16);
                let bytes: Vec<u8> = steps.by_ref().take(length).copied().collect();
                match control::read(&bytes) {
                    // A packet received, as any other: a Configure-Request
                    // in Stopped or Closed initialises the restart counter.
                    Ok(read) => {
                        sides[side].unanswered = 0;
                        sides[side].negotiator.receive(read, false)
                    }
                    Err(_) => continue,
                }
            }
            100..=119 => sides[side].negotiator.expired(),
            // An Up, an Open or a Close initialises the restart counter:
            // the count of requests begins again.
            120..=123 => {
                sides[side].unanswered = 0;
                let event = [Event::Down, Event::Up, Event::Close, Event::Open]
                    [usize::from((step >> 1) - 120)];
                sides[side].negotiator.event(event)
            }
            _ => sides[side].negotiator.reject(step & 2 == 2),
        };
        take(&mut sides, side, outputs);
    }
}

/// What `side`'s automaton asked for, done and held to its bounds.
fn take(sides: &mut [Side; 2], side: usize, outputs: Vec<Output>) {
    for output in outputs {
        match output {
            Output::Send(packet) => {
                let read = control::read(&packet).expect("a packet it wrote reads");
                if read.code == 1 {
                    sides[side].unanswered += 1;
                    assert!(sides[side].unanswered <= MAX_CONFIGURE + 1);
                }
                sides[1 - side].incoming.push_back(packet);
            }
            Output::Up => {
                assert!(!sides[side].up, "up twice");
                sides[side].up = true;
            }
            Output::Down => {
                assert!(sides[side].up, "down while not up");
                sides[side].up = false;
            }
            Output::Arm(period) => assert!(period <= Duration::from_secs(3)),
            Output::Disarm | Output::Started | Output::Finished | Output::EchoReply => {}
        }
    }
    assert_eq!(
        sides[side].up,
        sides[side].negotiator.state() == State::Opened,
        "up exactly while Opened"
    );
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
        eprintln!("negotiate_ppp: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

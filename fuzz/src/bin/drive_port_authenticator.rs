// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-NET-812, REQ-NET-815, REQ-NET-817, REQ-NET-822, REQ-NET-829. Technique: fuzz. Oracle: invariant.
//! A port's authenticator over its life (§7: every parser boundary;
//! decision 0433): what any station on its link sends -- whole PDUs of
//! any octets, Starts, Logoffs, responses --, its link going and coming,
//! the server's answers to what it was asked and to what it was not, the
//! times it asked to be woken at, the server's Disconnects and
//! reauthentications, and the stations the kernel saw on the link. The
//! input comes from any station on the port's link, the RADIUS server, and
//! the time between.
//!
//! The input is a run. Its first byte says the most stations the port
//! keeps, one to four; then instructions follow, each a byte and what it
//! takes. The byte's low four bits say what, bits 4 and 5 which of three
//! stations -- or, as 3, the PAE group address -- it is from or for:
//!
//! | Low bits | Instruction | Takes |
//! | --- | --- | --- |
//! | 0, 1 | the link operates, stops | |
//! | 2, 3 | an EAPOL-Start, an EAPOL-Logoff | |
//! | 4 | an EAP response | its identifier, its type, a byte of its data's length and its data |
//! | 5 | octets as a PDU | a byte of their length and them |
//! | 6 | the server's challenge to the station's last attempt asked | two bytes of its length (at most 1600) and its octets |
//! | 7 | an Accept of it | a byte: below 86 the configured lifetime, below 171 reauthenticated, else ended, after its value in seconds |
//! | 8, 9 | a Reject of it, the server unreachable | |
//! | 10 | woken | two bytes of seconds that passed |
//! | 11, 12 | a Disconnect, a reauthentication asked | |
//! | 13, 15 | an Accept of an attempt the input names | a byte of the attempt |
//! | 14 | the station seen on the link by the kernel | |
//!
//! Every run holds: the port opens to a station only in the step that
//! hands it an Accept of the attempt the server was asked for that station
//! and that has not ended; it closes only to a station it was open to; it
//! never opens to the group address; it holds no more sessions than its
//! bound; it never asks to be woken before now; every PDU it sends is
//! EAPOL-EAP carrying one EAP packet a frame carries; every identity it
//! passes on fits a User-Name; a station has at most one attempt asked of
//! the server at once; and every attempt asked ends in exactly one of
//! Authorised, Failed and Withdraw -- the link stopped at the run's end
//! ends every one still open.
//!
//! Checksums: none.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use atomos_port_access::authenticator::{
    Answer, Attempt, Configuration, EAP_LONGEST, Input, Lifetime, Output, Port,
};
use atomos_port_access::eap;
use atomos_port_access::eapol::{self, Kind, PAE_GROUP, Pdu, Station};

/// The stations a run speaks for, and the group address.
const STATIONS: [Station; 4] = [
    Station([0x52, 0x54, 0x00, 0x00, 0x00, 0x01]),
    Station([0x52, 0x54, 0x00, 0x00, 0x00, 0x02]),
    Station([0x52, 0x54, 0x00, 0x00, 0x00, 0x03]),
    PAE_GROUP,
];

/// The bytes of a run, taken from the front.
struct Run<'a> {
    data: &'a [u8],
}

impl<'a> Run<'a> {
    /// The next byte, where the run still holds one.
    fn next(&mut self) -> Option<u8> {
        let (&first, rest) = self.data.split_first()?;
        self.data = rest;
        Some(first)
    }

    /// The next `count` bytes, or as many as the run still holds.
    fn take(&mut self, count: usize) -> &'a [u8] {
        let (taken, rest) = self.data.split_at(count.min(self.data.len()));
        self.data = rest;
        taken
    }

    /// The next two bytes as a number.
    fn wide(&mut self) -> u16 {
        u16::from_be_bytes([self.next().unwrap_or(0), self.next().unwrap_or(0)])
    }
}

/// The attempts of a run: those asked of the server and not yet ended,
/// and those ended.
#[derive(Default)]
struct Ledger {
    pending: BTreeSet<(Station, Attempt)>,
    ended: BTreeSet<(Station, Attempt)>,
}

impl Ledger {
    /// `attempt` of `station` ends: by an Authorised or a Withdraw it must
    /// be pending; by a Failed it may also be one never asked, but never
    /// one that ended already.
    fn end(&mut self, station: Station, attempt: Attempt, asked_only: bool) {
        let key = (station, attempt);
        assert!(!self.ended.contains(&key), "an attempt ends once");
        let was = self.pending.remove(&key);
        assert!(was || !asked_only, "only an attempt asked ends so");
        if was {
            self.ended.insert(key);
        }
    }

    /// What one step asked, held to every invariant of the run.
    fn check(
        &mut self,
        out: &[Output],
        now: Duration,
        accepted: Option<(Station, Attempt)>,
        before: &[bool],
    ) {
        for output in out {
            match output {
                Output::Authorised { station, attempt } => {
                    assert_eq!(
                        Some((*station, *attempt)),
                        accepted,
                        "opened by an Accept alone"
                    );
                    self.end(*station, *attempt, true);
                }
                Output::Withdraw { station, attempt } => self.end(*station, *attempt, true),
                Output::Failed {
                    station, attempt, ..
                } => self.end(*station, *attempt, false),
                Output::Unauthorised { station, .. } => {
                    let index = STATIONS.iter().position(|known| known == station);
                    assert!(
                        index.is_some_and(|index| before[index]),
                        "closed only where open"
                    );
                }
                Output::Ask {
                    station,
                    attempt,
                    identity,
                    eap,
                } => {
                    assert!((1..=eap::IDENTITY_LONGEST).contains(&identity.len()));
                    assert!(eap::Packet::read(eap).is_ok());
                    assert!(!self.ended.contains(&(*station, *attempt)));
                    assert!(
                        self.pending
                            .iter()
                            .all(|(known, other)| known != station || other == attempt),
                        "one attempt of a station asked at once"
                    );
                    self.pending.insert((*station, *attempt));
                }
                Output::Wake(at) => assert!(*at >= now, "never woken in the past"),
                Output::Transmit { pdu, .. } => {
                    let read = Pdu::read(pdu).expect("what is sent reads");
                    assert_eq!(read.kind(), Kind::Eap);
                    assert!(read.body().len() <= EAP_LONGEST);
                    let packet = eap::Packet::read(read.body()).expect("one EAP packet");
                    assert_eq!(packet.octets().len(), read.body().len());
                }
                Output::Kept { .. } | Output::Disregarded { .. } => {}
            }
        }
    }
}

/// The frame instruction `code`, 2 to 5, takes from the run.
fn frame(run: &mut Run<'_>, code: u8) -> Vec<u8> {
    match code {
        2 => eapol::write(Kind::Start, &[]).expect("an empty body writes"),
        3 => eapol::write(Kind::Logoff, &[]).expect("an empty body writes"),
        4 => {
            let identifier = run.next().unwrap_or(0);
            let kind = run.next().unwrap_or(eap::IDENTITY);
            let length = usize::from(run.next().unwrap_or(0));
            let data = run.take(length);
            let mut packet = vec![2, identifier];
            let said = u16::try_from(5 + data.len()).expect("at most 260");
            packet.extend_from_slice(&said.to_be_bytes());
            packet.push(kind);
            packet.extend_from_slice(data);
            eapol::write(Kind::Eap, &packet).expect("a short body writes")
        }
        _ => {
            let length = usize::from(run.next().unwrap_or(0));
            run.take(length).to_vec()
        }
    }
}

/// The server's answer the instruction `code` -- 6 to 9, 13 or 15 -- takes
/// from the run, and the attempt it names: `last`, or one the run names.
fn answer(run: &mut Run<'_>, code: u8, last: Attempt) -> (Attempt, Answer) {
    match code {
        6 => {
            let length = usize::from(run.wide() % 1601);
            (last, Answer::Challenge(run.take(length).to_vec()))
        }
        7 => {
            let choice = run.next().unwrap_or(0);
            let period = Duration::from_secs(u64::from(choice));
            let lifetime = match choice {
                0..86 => Lifetime::Configured,
                86..171 => Lifetime::Reauthenticate(period),
                _ => Lifetime::End(period),
            };
            (
                last,
                Answer::Accept {
                    eap: None,
                    lifetime,
                },
            )
        }
        8 => (last, Answer::Reject { eap: None }),
        9 => (last, Answer::Unreachable),
        _ => (
            Attempt(u64::from(run.next().unwrap_or(0))),
            Answer::Accept {
                eap: None,
                lifetime: Lifetime::Configured,
            },
        ),
    }
}

/// One run.
fn exercise(data: &[u8]) {
    let mut run = Run { data };
    let Some(head) = run.next() else {
        return;
    };
    let configuration = Configuration {
        most_stations: 1 + usize::from(head % 4),
        ..Configuration::default()
    };
    let mut port = Port::new(configuration);
    let mut now = Duration::ZERO;
    let mut asked: BTreeMap<Station, Attempt> = BTreeMap::new();
    let mut ledger = Ledger::default();
    while let Some(instruction) = run.next() {
        let station = STATIONS[usize::from((instruction >> 4) & 3)];
        let last = asked.get(&station).copied().unwrap_or(Attempt(0));
        let mut accepted = None;
        let octets: Vec<u8>;
        let input = match instruction & 0x0f {
            0 => Input::Enabled,
            1 => Input::Disabled,
            code @ 2..=5 => {
                octets = frame(&mut run, code);
                Input::Received {
                    from: station,
                    octets: &octets,
                }
            }
            10 => {
                now += Duration::from_secs(u64::from(run.wide()));
                Input::Woken
            }
            11 => Input::Disconnect(station),
            12 => Input::Reauthenticate(station),
            14 => Input::Seen(station),
            code => {
                let (attempt, answer) = answer(&mut run, code, last);
                if matches!(answer, Answer::Accept { .. }) {
                    accepted = Some((station, attempt));
                }
                Input::Answered {
                    station,
                    attempt,
                    answer,
                }
            }
        };
        let before: Vec<bool> = STATIONS
            .iter()
            .map(|station| port.authorised(*station))
            .collect();
        let out = port.step(now, input);
        for output in &out {
            if let Output::Ask {
                station, attempt, ..
            } = output
            {
                asked.insert(*station, *attempt);
            }
        }
        ledger.check(&out, now, accepted, &before);
        for (index, station) in STATIONS.iter().enumerate() {
            if port.authorised(*station) && !before[index] {
                assert_eq!(accepted.map(|(accepted, _)| accepted), Some(*station));
            }
        }
        assert!(!port.authorised(PAE_GROUP));
        assert!(port.stations() <= configuration.most_stations);
    }
    let before: Vec<bool> = STATIONS
        .iter()
        .map(|station| port.authorised(*station))
        .collect();
    let out = port.step(now, Input::Disabled);
    ledger.check(&out, now, None, &before);
    assert!(ledger.pending.is_empty(), "every attempt asked ended");
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

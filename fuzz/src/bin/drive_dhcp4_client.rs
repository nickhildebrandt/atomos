// SPDX-License-Identifier: Apache-2.0

//! What a DHCPv4 client of a link is told over its life (§7: every parser
//! boundary; M21.8): the servers' messages -- anybody's on the segment --,
//! the times it asked to be woken at, the probes' outcomes, the carrier lost
//! and regained, the network changed, the lease given back; and beside it
//! what conflict detection and link-local addressing hear: ARP's packets. A
//! search domain it is offered is refused where it is a public suffix, as
//! the Public Suffix List names one.
//!
//! The input is a run. Its head says the client's configuration, then
//! instructions follow, each a byte and what it takes:
//!
//! | Bytes | What |
//! | --- | --- |
//! | 1 | bit 0 the project's own network, else a foreign one; bit 1 an address remembered; bit 2 IPv6 on the link; bit 3 the link sends; bits 4 and 5 the detector's authority; bit 6 a way out |
//! | 2 | the card's largest MTU |
//! | 4 | the address remembered, and the one the detector defends |
//! | 16 | the randomness, cycled |
//!
//! An instruction's low four bits say what (below), bit 4 that a message
//! heard is made the client's -- its transaction the last the client sent,
//! its card the client's -- and the top three bits the seconds that passed
//! before it. A time woken at is the later of now and the time asked for,
//! so time only goes forward and stays within what the run's bytes say.
//!
//! | Low bits | Instruction | Takes |
//! | --- | --- | --- |
//! | 0 | started | |
//! | 1 | a message heard | two bytes of its length, then it |
//! | 2 | woken | |
//! | 3 | the probe clear | |
//! | 4 | the probe in conflict | six bytes of the other card |
//! | 5 | the address in conflict | |
//! | 6, 7 | the carrier lost, regained | |
//! | 8 | the network changed, to a foreign one | |
//! | 9 | released | |
//! | 10 | an ARP packet heard by the detector and link-local addressing | 28 bytes |
//! | 11 | the detector and link-local addressing woken, the earlier first | |
//! | 12, 13 | the link sends, sends no more | |
//!
//! What the client sends is its card's, a request, and reads back as itself;
//! on a foreign network it names no host. On a link that is no way out,
//! every route a lease keeps lies inside one of the private ranges
//! (`atomos_ip_address::private_blocks`), so that no union of them holds an
//! address the internet reaches (Q-330; finding acts-r5-1). Nothing asks to be woken before
//! now; what the detector and link-local addressing send is the card's, and
//! link-local addressing claims only addresses of 169.254/16 that RFC 3927
//! hands out.
//!
//! Checksums: none.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use atomos_dhcp::Randomness;
use atomos_dhcp::acd::{self, Authority, Detector};
use atomos_dhcp::client::{Client, Configuration, Input, Output, Probe};
use atomos_dhcp::lease::Link;
use atomos_dhcp::link_local::{self, LinkLocal};
use atomos_dhcp::message::{self, HardwareAddress, Kind, Op};
use atomos_dhcp::option;
use atomos_dhcp::privacy::{Identity, Proof, Standing};
use atomos_packet::arp;

/// The card the client speaks through.
const CARD: HardwareAddress = HardwareAddress([0x02, 0x00, 0x5e, 0x10, 0x20, 0x30]);

/// The public suffixes the client refuses as search domains: few, so that
/// a fuzzed search list meets one.
const SUFFIXES: &str = "com\norg\nco.uk\nuk\n*.ck\n!www.ck\n";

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
    fn up_to(&mut self, count: usize) -> &'a [u8] {
        let (taken, rest) = self.data.split_at(count.min(self.data.len()));
        self.data = rest;
        taken
    }

    /// The next `N` bytes, nought where the run ended.
    fn array<const N: usize>(&mut self) -> [u8; N] {
        let mut bytes = [0; N];
        let taken = self.up_to(N);
        bytes[..taken.len()].copy_from_slice(taken);
        bytes
    }
}

/// Randomness the input says: its sixteen bytes, each round of them moved
/// on by one.
struct Cycled {
    pool: [u8; 16],
    at: usize,
}

impl Randomness for Cycled {
    fn fill(&mut self, bytes: &mut [u8]) {
        for byte in bytes {
            let round = u8::try_from(self.at / 16 % 256).unwrap_or(0);
            *byte = self.pool[self.at % 16].wrapping_add(round);
            self.at = self.at.wrapping_add(1);
        }
    }
}

/// Where a run is: the three machines, the times they asked for, and what
/// the client sent last.
struct Machines {
    now: Duration,
    foreign: bool,
    /// Whether the link is no way out, and the private ranges a lease's
    /// routes are held to there.
    aside: Option<Vec<atomos_ip_address::Prefix>>,
    client: Client,
    client_wake: Option<Duration>,
    transaction: u32,
    detector: Detector,
    detector_wake: Option<Duration>,
    link_local: LinkLocal,
    link_local_wake: Option<Duration>,
}

impl Machines {
    /// The client told `input`, and what it asks held to what it may.
    fn client(&mut self, input: Input, random: &mut Cycled) {
        for output in self.client.step(self.now, input, random) {
            match output {
                Output::Send { message, .. } => {
                    assert_eq!(message.hardware, CARD, "the client speaks through its card");
                    assert_eq!(message.op, Op::Request, "the client only asks");
                    if matches!(message.kind, Kind::Decline | Kind::Release) {
                        assert_eq!(message.seconds, 0, "a decline or release says no seconds");
                    }
                    if self.foreign {
                        for told in [
                            option::HOST_NAME,
                            option::MAXIMUM_MESSAGE_SIZE,
                            option::RAPID_COMMIT,
                        ] {
                            assert!(
                                !message.options.contains(told),
                                "a foreign network is told no option {told} (RFC 7844)"
                            );
                        }
                        assert_eq!(
                            message.options.client_identifier(),
                            Some([&[1][..], &CARD.0[..]].concat().as_slice()),
                            "a foreign network knows the card alone"
                        );
                    }
                    let bytes = message.bytes();
                    assert!(bytes.len() >= message::MINIMUM_LENGTH);
                    assert_eq!(message::read(&bytes).as_ref(), Ok(&message));
                    self.transaction = message.transaction;
                }
                Output::Wake(at) => {
                    assert!(at >= self.now, "the client asks to be woken in the past");
                    self.client_wake = Some(at);
                }
                Output::Bound(lease) | Output::Renewed(lease) => {
                    assert!(lease.prefix_length <= 32);
                    assert!(lease.acquired <= self.now);
                    if let Some(private) = &self.aside {
                        for route in &lease.routes {
                            let kept = atomos_ip_address::Prefix::new(
                                route.destination.into(),
                                route.length,
                            )
                            .expect("a lease's route is a prefix");
                            assert!(
                                private.iter().any(|block| block.covers(kept)),
                                "{kept} kept on a link that is no way out, outside the private ranges"
                            );
                            for edge in [kept.address(), kept.last()] {
                                assert!(
                                    !atomos_ip_address::globally_reachable(edge),
                                    "{kept} reaches {edge}, an address of the internet's"
                                );
                            }
                        }
                    }
                }
                Output::Probe { .. } | Output::Lost { .. } | Output::Unanswered => {}
                Output::Ignored(why) => assert!(!why.is_empty()),
            }
        }
    }

    /// The detector told `input`.
    fn detector(&mut self, input: acd::Input, random: &mut Cycled) {
        for output in self.detector.step(self.now, input, random) {
            match output {
                acd::Output::Send(packet) => {
                    assert_eq!(
                        packet.sender_hardware, CARD.0,
                        "the detector speaks for its card"
                    );
                }
                acd::Output::Wake(at) => {
                    assert!(at >= self.now, "the detector asks to be woken in the past");
                    self.detector_wake = Some(at);
                }
                acd::Output::Usable | acd::Output::Conflict { .. } | acd::Output::GiveUp => {}
            }
        }
    }

    /// Link-local addressing told `input`.
    fn link_local(&mut self, input: link_local::Input, random: &mut Cycled) {
        for output in self.link_local.step(self.now, input, random) {
            match output {
                link_local::Output::Send(packet) => {
                    assert_eq!(
                        packet.sender_hardware, CARD.0,
                        "link-local speaks for its card"
                    );
                }
                link_local::Output::Wake(at) => {
                    assert!(at >= self.now, "link-local asks to be woken in the past");
                    self.link_local_wake = Some(at);
                }
                link_local::Output::Claimed(address) | link_local::Output::Lost(address) => {
                    let [first, second, third, _] = address.octets();
                    assert_eq!([first, second], [169, 254], "{address} is not link-local");
                    assert!(
                        (1..=254).contains(&third),
                        "{address} is reserved (RFC 3927)"
                    );
                }
            }
        }
    }
}

/// One run: the head, then each instruction while the bytes last.
fn exercise(data: &[u8]) {
    let mut run = Run { data };
    let [flags] = run.array::<1>();
    let most_mtu = u16::from_be_bytes(run.array::<2>());
    let address = Ipv4Addr::from(run.array::<4>());
    let mut random = Cycled {
        pool: run.array::<16>(),
        at: 0,
    };
    let standing = if flags & 1 == 0 {
        Standing::Foreign
    } else {
        Standing::Own {
            proof: Proof::ServerCertificate([0x5a; 32]),
            identity: Identity {
                association: 1,
                duid: [&[0, 4][..], &[0x11; 16]].concat(),
                host_name: "workstation".to_owned(),
            },
        }
    };
    let foreign = !standing.is_own();
    let suffixes = atomos_publicsuffix::read(SUFFIXES).expect("the target's own suffixes");
    let transmits = flags & 8 != 0;
    let authority = [
        Authority::Authoritative,
        Authority::Learnt,
        Authority::Confirmed,
        Authority::Manual,
    ][usize::from(flags >> 4 & 3)];
    let configuration = Configuration {
        hardware: CARD,
        standing,
        link: Link {
            most_mtu,
            ipv6: flags & 4 != 0,
            way_out: flags & 64 != 0,
        },
        suffixes: Arc::new(suffixes),
        remembered: (flags & 2 != 0).then_some(address),
    };
    // Another network, a foreign one, as the engine hands it in.
    let elsewhere = Configuration {
        standing: Standing::Foreign,
        remembered: None,
        ..configuration.clone()
    };
    let aside = (flags & 64 == 0)
        .then(|| atomos_ip_address::private_blocks(atomos_ip_address::Family::Ipv4));
    let mut machines = Machines {
        now: Duration::ZERO,
        foreign,
        aside,
        client: Client::new(configuration),
        client_wake: None,
        transaction: 0,
        detector: Detector::new(address, CARD, authority),
        detector_wake: None,
        link_local: LinkLocal::new(CARD),
        link_local_wake: None,
    };
    machines.detector(acd::Input::Started { transmits }, &mut random);
    machines.link_local(link_local::Input::Started { transmits }, &mut random);
    while let Some(instruction) = run.next() {
        machines.now += Duration::from_secs(u64::from(instruction >> 5));
        match instruction & 0x0f {
            0 => machines.client(Input::Started, &mut random),
            1 => {
                let length = usize::from(u16::from_be_bytes(run.array::<2>()));
                if let Ok(mut message) = message::read(run.up_to(length)) {
                    if instruction & 0x10 != 0 {
                        message.transaction = machines.transaction;
                        message.hardware = CARD;
                    }
                    machines.client(Input::Received(message), &mut random);
                }
            }
            2 => {
                if let Some(wake) = machines.client_wake.take() {
                    machines.now = machines.now.max(wake);
                    machines.client(Input::Woken, &mut random);
                }
            }
            3 => machines.client(Input::Probed(Probe::Clear), &mut random),
            4 => {
                let by = HardwareAddress(run.array::<6>());
                machines.client(Input::Probed(Probe::Conflict { by }), &mut random);
            }
            5 => machines.client(Input::Conflicted, &mut random),
            6 => machines.client(Input::CarrierLost, &mut random),
            7 => machines.client(Input::CarrierRegained, &mut random),
            8 => {
                machines.foreign = true;
                let elsewhere = Box::new(elsewhere.clone());
                machines.client(Input::NetworkChanged(elsewhere), &mut random);
            }
            9 => machines.client(Input::Released, &mut random),
            10 => {
                if let Ok(packet) = arp::read(&run.array::<28>()) {
                    machines.detector(acd::Input::Heard(packet), &mut random);
                    machines.link_local(link_local::Input::Heard(packet), &mut random);
                }
            }
            11 => woken_beside(&mut machines, &mut random),
            12 => {
                machines.detector(acd::Input::Transmits(true), &mut random);
                machines.link_local(link_local::Input::Transmits(true), &mut random);
            }
            _ => {
                machines.detector(acd::Input::Transmits(false), &mut random);
                machines.link_local(link_local::Input::Transmits(false), &mut random);
            }
        }
    }
}

/// The detector and link-local addressing woken, the one that asked for
/// the earlier time first.
fn woken_beside(machines: &mut Machines, random: &mut Cycled) {
    let detector_first = match (machines.detector_wake, machines.link_local_wake) {
        (Some(detector), Some(link_local)) => detector <= link_local,
        (detector, _) => detector.is_some(),
    };
    for detector in [detector_first, !detector_first] {
        if detector {
            if let Some(wake) = machines.detector_wake.take() {
                machines.now = machines.now.max(wake);
                machines.detector(acd::Input::Woken, random);
            }
        } else if let Some(wake) = machines.link_local_wake.take() {
            machines.now = machines.now.max(wake);
            machines.link_local(link_local::Input::Woken, random);
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

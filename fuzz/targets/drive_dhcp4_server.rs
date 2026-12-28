// SPDX-License-Identifier: Apache-2.0

//! What a DHCPv4 server of a network is told over its life (§7: every
//! parser boundary; M21.41): anybody's messages on the segment, ARP's
//! packets, the times it asked to be woken at, its kept place's records
//! when the place comes back, and the wall clock stepped.
//!
//! The input is a run. Its head says the server's start, then instructions
//! follow, each a byte and what it takes:
//!
//! | Bytes | What |
//! | --- | --- |
//! | 1 | bit 0 a start from memory, its kept place away; the rest the size of the range, one address at least |
//! | 16 | the randomness, cycled |
//!
//! An instruction's low three bits say what (below), and the top five the
//! seconds that passed before it, four each. A time woken at is the later
//! of now and the time asked for, so the boot clock only goes forward.
//!
//! | Low bits | Instruction | Takes |
//! | --- | --- | --- |
//! | 0 | a message heard | two bytes of its length, then it |
//! | 1 | an ARP packet heard | 28 bytes |
//! | 2 | woken | |
//! | 3 | the kept place back | a byte of how many records, each a byte of its length and it |
//! | 4 | the wall clock stepped | four bytes of seconds, signed |
//! | 5 to 7 | a message heard, made a client's of the range: its card one of eight, its address the range's | a byte of its kind, a byte of the address's place |
//!
//! What the server sends reads back as itself and is a reply; an
//! acknowledgement of a lease leaves only after its record is kept, but
//! from memory; a record kept is of the address it acknowledges; what it
//! probes with is its card's probe; the model is told of no address leased
//! to two cards at once.
//!
//! Its seeds are a discovery and its request, a decline, and a start from
//! memory with its place back. Its input comes from: any client on the
//! segment, or anybody who answers its probes.
//!
//! Checksums: none.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::Duration;

use atomos_dhcp::Randomness;
use atomos_dhcp::message::{self, Kind, Message, Op};
use atomos_dhcp::option;
use atomos_dhcp::server::kept::{self, Record};
use atomos_dhcp::server::network::{Declared, Network, Told};
use atomos_dhcp::server::{Input, Keeping, Now, Output, Server};
use atomos_hardware_address::HardwareAddress;
use atomos_packet::arp;

/// The server's card.
const CARD: HardwareAddress = HardwareAddress([0x02, 0x00, 0x5e, 0x10, 0x20, 0x01]);

/// The server's own address, on 192.0.2.0/24.
const OWN: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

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

/// The server and what the model was told of it.
struct Served {
    server: Server,
    now: Now,
    /// Whether it serves from memory: started so, until its kept place is
    /// back.
    from_memory: bool,
    /// The card each address is leased to, as the model was told.
    leased: BTreeMap<Ipv4Addr, HardwareAddress>,
}

impl Served {
    /// The server told `input`, and what it asks held to what it may.
    fn step(&mut self, input: Input, random: &mut Cycled) {
        if matches!(input, Input::Kept(_)) {
            self.from_memory = false;
        }
        for output in self.server.step(self.now, input, random) {
            match output {
                Output::Send(reply) => {
                    held_to_a_reply(&reply.message);
                    if reply.message.kind == Kind::Ack
                        && !reply.message.your_address.is_unspecified()
                    {
                        assert!(self.from_memory, "an acknowledgement of a lease unkept");
                    }
                }
                Output::Keep { record, then } => {
                    assert_eq!(kept::read(&record.bytes()), Ok(record.clone()));
                    if let Some(reply) = then {
                        held_to_a_reply(&reply.message);
                        assert_eq!(reply.message.kind, Kind::Ack, "only a lease is kept first");
                        let Record::Lease {
                            address, hardware, ..
                        } = record
                        else {
                            panic!("an acknowledgement after a hold kept");
                        };
                        assert_eq!(address, reply.message.your_address);
                        assert_eq!(hardware, reply.message.hardware);
                    }
                }
                Output::Arp(packet) => {
                    assert_eq!(packet, arp::Packet::probe(CARD.0, packet.target_address));
                }
                Output::Leased(lease) => {
                    if let Some(holder) = self.leased.insert(lease.address, lease.hardware) {
                        assert_eq!(
                            holder, lease.hardware,
                            "an address told leased to two cards"
                        );
                    }
                }
                Output::Ended(address) => {
                    self.leased.remove(&address);
                }
                Output::Said(_) => {}
            }
        }
    }
}

/// What every reply holds to: it reads back as itself, from a server.
fn held_to_a_reply(message: &Message) {
    assert_eq!(message.op, Op::Reply, "the server only answers");
    assert_eq!(message::read(&message.bytes()).as_ref(), Ok(message));
}

/// One run.
fn exercise(data: &[u8]) {
    let mut run = Run { data };
    let Some(head) = run.next() else {
        return;
    };
    let size = (head >> 1).max(1);
    let mut random = Cycled {
        pool: run.array(),
        at: 0,
    };
    let Ok(network) = Network::new(Declared {
        own: OWN,
        prefix: 24,
        hardware: CARD,
        first: Ipv4Addr::new(192, 0, 2, 2),
        last: Ipv4Addr::new(192, 0, 2, 1 + size),
        lease: Duration::from_hours(12),
        told: Told::default(),
    }) else {
        return;
    };
    let keeping = if head & 1 == 1 {
        Keeping::Memory
    } else {
        Keeping::Kept(Vec::new())
    };
    let now = Now {
        boot: Duration::from_mins(1),
        wall: Duration::from_secs(1_798_588_822),
    };
    let from_memory = matches!(keeping, Keeping::Memory);
    let (server, _) = Server::start(network, keeping, now);
    let mut served = Served {
        server,
        now,
        from_memory,
        leased: BTreeMap::new(),
    };
    while let Some(instruction) = run.next() {
        let passed = Duration::from_secs(u64::from(instruction >> 3) * 4);
        served.now.boot += passed;
        served.now.wall += passed;
        match instruction & 0b111 {
            0 => {
                let [high, low] = run.array();
                let bytes = run.up_to(usize::from(u16::from_be_bytes([high, low])));
                if let Ok(message) = message::read(bytes) {
                    served.step(Input::Received(message), &mut random);
                }
            }
            1 => {
                if let Ok(packet) = arp::read(&run.array::<28>()) {
                    served.step(Input::Heard(packet), &mut random);
                }
            }
            2 => {
                if let Some(wake) = served.server.wake() {
                    let later = wake.saturating_sub(served.now.boot);
                    served.now.boot += later;
                    served.now.wall += later;
                }
                served.step(Input::Woken, &mut random);
            }
            3 => {
                let count = run.next().unwrap_or(0);
                let records = (0..count)
                    .filter_map(|_| {
                        let length = run.next().unwrap_or(0);
                        kept::read(run.up_to(usize::from(length))).ok()
                    })
                    .collect();
                served.step(Input::Kept(records), &mut random);
            }
            4 => {
                let step = i32::from_be_bytes(run.array());
                let seconds = Duration::from_secs(u64::from(step.unsigned_abs()));
                served.now.wall = if step >= 0 {
                    served.now.wall + seconds
                } else {
                    served.now.wall.saturating_sub(seconds)
                };
            }
            _ => {
                let [kind, place] = run.array();
                let card = HardwareAddress([0x02, 0, 0, 0, 0x10, kind >> 4 & 0b111]);
                let Some(kind) = Kind::of(kind & 0b1111) else {
                    continue;
                };
                let address = Ipv4Addr::new(192, 0, 2, 2 + place % size);
                let mut asked = Message::new(kind, u32::from(place), card);
                match place >> 6 {
                    0 => asked
                        .options
                        .insert(option::REQUESTED_ADDRESS, address.octets().to_vec()),
                    1 => asked.client_address = address,
                    2 => {
                        asked
                            .options
                            .insert(option::REQUESTED_ADDRESS, address.octets().to_vec());
                        asked
                            .options
                            .insert(option::SERVER_IDENTIFIER, OWN.octets().to_vec());
                    }
                    _ => {
                        asked.client_address = address;
                        asked
                            .options
                            .insert(option::SERVER_IDENTIFIER, OWN.octets().to_vec());
                    }
                }
                served.step(Input::Received(asked), &mut random);
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

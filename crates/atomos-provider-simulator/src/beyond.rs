// SPDX-License-Identifier: Apache-2.0

//! The provider's side towards the world beyond it: the second wire, where
//! the prober stands for everything outside.
//!
//! The concentrator answers there for the machine's address -- the one its
//! session has now, while it carries IP -- as a provider's router answers for
//! its customers', ARP (RFC 826), and for its own, and hands what the session
//! carries to the world's card, asking it by ARP first where it is not known
//! yet. What the world sends its card goes into the session, whoever it is
//! for: a session is a link, and what the provider sends down it arrives --
//! an address behind the machine as much as the machine's own, which is what
//! a firewall there is for. It carries IP as a link does: it forwards nothing
//! else, and routes nothing.

use std::net::Ipv4Addr;
use std::sync::PoisonError;

use atomos_hardware_address::HardwareAddress;
use atomos_packet::arp::{self, Operation, Packet};
use atomos_packet::ethernet::{self, ARP, Address, IPV4};
use atomos_packet::ipv4;

use crate::{BEYOND, PROVIDER, Seen};

/// The concentrator's hardware address on the world's wire: locally
/// administered, and not the one it has on the machine's.
pub(crate) const OURS: Address = [0x52, 0x54, 0x00, 0x00, 0x0f, 0x02];

/// How many packets are kept while the world's card is asked for: a session's
/// first few, not a queue.
const KEPT: usize = 16;

/// The world's side.
pub(crate) struct Beyond {
    seen: Seen,
    /// The world's card, once it said where it is.
    world: Option<Address>,
    /// What the session carried before then.
    waiting: Vec<Vec<u8>>,
}

impl Beyond {
    /// The world's side, its card not known yet and nothing waiting.
    pub(crate) fn new(seen: Seen) -> Self {
        Self {
            seen,
            world: None,
            waiting: Vec::new(),
        }
    }

    /// The frames that carry `packet`, from the session, to the world: to its
    /// card where it is known; otherwise the question for it, the packet kept
    /// until it is answered.
    pub(crate) fn out(&mut self, packet: &[u8]) -> Vec<Vec<u8>> {
        if let Some(world) = self.world {
            return vec![ethernet::write(world, OURS, IPV4, packet)];
        }
        if self.waiting.len() < KEPT {
            self.waiting.push(packet.to_vec());
        }
        vec![arp::frame(
            ethernet::BROADCAST,
            OURS,
            &Packet {
                operation: Operation::Request,
                sender_hardware: OURS,
                sender_address: PROVIDER,
                target_hardware: [0; 6],
                target_address: BEYOND,
            },
        )]
    }

    /// What answers `frame`, from the world: the frames to send back on its
    /// wire, and the IP packets for the session -- whose machine is at
    /// `machine` while it carries IP, and nowhere otherwise.
    pub(crate) fn answer(
        &mut self,
        frame: &[u8],
        machine: Option<Ipv4Addr>,
    ) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let Ok(ethernet::Frame {
            destination,
            source,
            ethertype,
            payload,
        }) = ethernet::read(frame)
        else {
            return (Vec::new(), Vec::new());
        };
        match ethertype {
            ARP => (self.arp(source, payload, machine), Vec::new()),
            IPV4 if destination == OURS => {
                let Some(packet) = whole_ipv4(payload) else {
                    return (Vec::new(), Vec::new());
                };
                let learned = self.learn(source);
                let into = machine
                    .is_some()
                    .then(|| packet.to_vec())
                    .into_iter()
                    .collect();
                (learned, into)
            }
            _ => (Vec::new(), Vec::new()),
        }
    }

    /// An ARP packet from `source`: answered where it asks for an address
    /// the concentrator stands for -- its own, and the machine's at
    /// `machine` -- learned from where the world says where it is.
    fn arp(&mut self, source: Address, payload: &[u8], machine: Option<Ipv4Addr>) -> Vec<Vec<u8>> {
        let Ok(asked) = arp::read(payload) else {
            return Vec::new();
        };
        let mut out = if asked.sender_address == BEYOND {
            self.learn(asked.sender_hardware)
        } else {
            Vec::new()
        };
        let target = asked.target_address;
        if asked.operation == Operation::Request && (Some(target) == machine || target == PROVIDER)
        {
            out.push(arp::frame(
                source,
                OURS,
                &Packet {
                    operation: Operation::Reply,
                    sender_hardware: OURS,
                    sender_address: target,
                    target_hardware: asked.sender_hardware,
                    target_address: asked.sender_address,
                },
            ));
        }
        out
    }

    /// The world's card is at `card`: what waited for it, sent there.
    fn learn(&mut self, card: Address) -> Vec<Vec<u8>> {
        if self.world != Some(card) {
            self.world = Some(card);
            self.seen
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(format!("the world beyond at {}", HardwareAddress(card)));
        }
        std::mem::take(&mut self.waiting)
            .iter()
            .map(|packet| ethernet::write(card, OURS, IPV4, packet))
            .collect()
    }
}

/// An IPv4 packet as long as it says it is, without what pads a short frame
/// to Ethernet's least: none where the frame holds less.
fn whole_ipv4(payload: &[u8]) -> Option<&[u8]> {
    let packet = ipv4::read(payload).ok().filter(ipv4::Packet::whole)?;
    payload.get(..usize::from(packet.header.total_length))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use atomos_packet::arp::{self, Operation, Packet};
    use atomos_packet::ethernet::{self, ARP, Address, IPV4};

    use super::{Beyond, KEPT, OURS};
    use crate::{BEYOND, MACHINE, PROVIDER, Seen};

    const WORLD: Address = [0x52, 0x54, 0x00, 0x00, 0x31, 0x01];

    /// A question, and an answer.
    const REQUEST: Operation = Operation::Request;
    const REPLY: Operation = Operation::Reply;

    /// An ARP packet of `operation`, from `sender` at `sender_address` to
    /// `target` about `target_address`, as the leaf writes it.
    fn arp(
        operation: Operation,
        sender: Address,
        sender_address: Ipv4Addr,
        target: Address,
        target_address: Ipv4Addr,
    ) -> Vec<u8> {
        Packet {
            operation,
            sender_hardware: sender,
            sender_address,
            target_hardware: target,
            target_address,
        }
        .bytes()
    }

    /// An ARP packet's operation, sender, sender's address and target's
    /// address, where it is one.
    fn arp_of(payload: &[u8]) -> Option<(Operation, Address, Ipv4Addr, Ipv4Addr)> {
        arp::read(payload).ok().map(|packet| {
            (
                packet.operation,
                packet.sender_hardware,
                packet.sender_address,
                packet.target_address,
            )
        })
    }

    /// An IPv4 packet from `from` to `to`, its header and a few bytes after.
    fn packet(from: Ipv4Addr, to: Ipv4Addr) -> Vec<u8> {
        let mut packet = vec![0x45, 0, 0, 24, 0, 0, 0, 0, 64, 17, 0, 0];
        packet.extend(from.octets());
        packet.extend(to.octets());
        packet.extend(b"data");
        packet
    }

    #[test]
    fn the_session_s_packets_wait_for_the_world_to_say_where_it_is() {
        let mut beyond = Beyond::new(Seen::default());
        let first = packet(MACHINE, Ipv4Addr::new(9, 9, 9, 9));
        let asked = beyond.out(&first);
        let (_, ethertype, question) = ethernet::read(&asked[0])
            .map(|read| (read.source, read.ethertype, read.payload))
            .expect("a frame");
        assert_eq!((&asked[0][..6], ethertype), (&ethernet::BROADCAST[..], ARP));
        assert_eq!(
            arp_of(question),
            Some((REQUEST, OURS, PROVIDER, BEYOND)),
            "who is the world beyond"
        );
        // Its answer: what waited goes to it, and what follows straight there.
        let answered =
            ethernet::write(OURS, WORLD, ARP, &arp(REPLY, WORLD, BEYOND, OURS, PROVIDER));
        let (back, into) = beyond.answer(&answered, Some(MACHINE));
        assert_eq!(into, Vec::<Vec<u8>>::new());
        assert_eq!(back, [ethernet::write(WORLD, OURS, IPV4, &first)]);
        let second = packet(MACHINE, BEYOND);
        assert_eq!(
            beyond.out(&second),
            [ethernet::write(WORLD, OURS, IPV4, &second)]
        );
    }

    #[test]
    fn the_machine_s_address_is_answered_for_and_what_is_for_it_goes_into_the_session() {
        let mut beyond = Beyond::new(Seen::default());
        let question = ethernet::write(
            ethernet::BROADCAST,
            WORLD,
            ARP,
            &arp(REQUEST, WORLD, BEYOND, [0; 6], MACHINE),
        );
        let (replies, into) = beyond.answer(&question, Some(MACHINE));
        assert_eq!(into, Vec::<Vec<u8>>::new());
        let (_, _, reply) = ethernet::read(&replies[0])
            .map(|read| (read.source, read.ethertype, read.payload))
            .expect("a frame");
        assert_eq!(&replies[0][..6], &WORLD);
        assert_eq!(arp_of(reply), Some((REPLY, OURS, MACHINE, BEYOND)));
        // Nobody else's address: no answer.
        let elsewhere = ethernet::write(
            ethernet::BROADCAST,
            WORLD,
            ARP,
            &arp(
                REQUEST,
                WORLD,
                BEYOND,
                [0; 6],
                Ipv4Addr::new(203, 0, 113, 9),
            ),
        );
        assert_eq!(
            beyond.answer(&elsewhere, Some(MACHINE)).0,
            Vec::<Vec<u8>>::new()
        );

        // A packet for the machine, padded to Ethernet's least: into the
        // session, without the padding.
        let for_it = packet(Ipv4Addr::new(9, 9, 9, 9), MACHINE);
        let mut padded = for_it.clone();
        padded.resize(46, 0);
        let (_, into) = beyond.answer(&ethernet::write(OURS, WORLD, IPV4, &padded), Some(MACHINE));
        assert_eq!(into, [for_it]);
        // One for an address behind the machine goes down the session too:
        // whether it gets further is the machine's firewall's to say.
        let behind = packet(BEYOND, Ipv4Addr::new(192, 168, 10, 1));
        let (_, into) = beyond.answer(&ethernet::write(OURS, WORLD, IPV4, &behind), Some(MACHINE));
        assert_eq!(into, [behind]);
        // Not to us: not ours to take.
        let (_, into) = beyond.answer(
            &ethernet::write(WORLD, WORLD, IPV4, &packet(BEYOND, MACHINE)),
            Some(MACHINE),
        );
        assert_eq!(into, Vec::<Vec<u8>>::new());
    }

    #[test]
    fn it_answers_for_the_address_the_session_has_now_and_for_none_while_none_is_up() {
        let mut beyond = Beyond::new(Seen::default());
        let asking = |address| {
            ethernet::write(
                ethernet::BROADCAST,
                WORLD,
                ARP,
                &arp(REQUEST, WORLD, BEYOND, [0; 6], address),
            )
        };
        let next = Ipv4Addr::new(203, 0, 113, 3);
        // A second session's: its address answered for, the first's no more.
        assert_eq!(beyond.answer(&asking(next), Some(next)).0.len(), 1);
        assert_eq!(
            beyond.answer(&asking(MACHINE), Some(next)).0,
            Vec::<Vec<u8>>::new()
        );
        let for_it = packet(BEYOND, next);
        let (_, into) = beyond.answer(&ethernet::write(OURS, WORLD, IPV4, &for_it), Some(next));
        assert_eq!(into, std::slice::from_ref(&for_it));
        // Between sessions: nobody's, and nothing goes into one.
        assert_eq!(beyond.answer(&asking(next), None).0, Vec::<Vec<u8>>::new());
        let (_, into) = beyond.answer(&ethernet::write(OURS, WORLD, IPV4, &for_it), None);
        assert_eq!(into, Vec::<Vec<u8>>::new());
    }

    #[test]
    fn what_is_not_ipv4_or_arp_as_ethernet_carries_it_is_nobody_s() {
        let mut beyond = Beyond::new(Seen::default());
        let nothing = (Vec::<Vec<u8>>::new(), Vec::<Vec<u8>>::new());
        let not_ipv4 = {
            let mut six = packet(BEYOND, MACHINE);
            six[0] = 0x65;
            six
        };
        let not_ethernet_s = {
            let mut asked = arp(REQUEST, WORLD, BEYOND, [0; 6], MACHINE);
            asked[1] = 6;
            asked
        };
        for frame in [
            // Shorter than a frame's header.
            vec![0; 10],
            // An IPv6 packet, and nothing at all, said to be IPv4.
            ethernet::write(OURS, WORLD, IPV4, &not_ipv4),
            ethernet::write(OURS, WORLD, IPV4, &[]),
            // An ARP packet for another kind of network, and one too short.
            ethernet::write(ethernet::BROADCAST, WORLD, ARP, &not_ethernet_s),
            ethernet::write(ethernet::BROADCAST, WORLD, ARP, &[0, 1]),
        ] {
            assert_eq!(
                beyond.answer(&frame, Some(MACHINE)),
                nothing,
                "{frame:02x?}"
            );
        }
        // Asked by somebody other than the world beyond: answered, and not
        // taken for where the world is.
        let other = [0x52, 0x54, 0x00, 0x00, 0x31, 0x09];
        let asked = ethernet::write(
            ethernet::BROADCAST,
            other,
            ARP,
            &arp(
                REQUEST,
                other,
                Ipv4Addr::new(203, 0, 113, 9),
                [0; 6],
                MACHINE,
            ),
        );
        assert_eq!(beyond.answer(&asked, Some(MACHINE)).0.len(), 1);
        assert!(beyond.world.is_none());
    }

    #[test]
    fn no_more_waits_for_the_world_than_it_keeps() {
        let mut beyond = Beyond::new(Seen::default());
        for _ in 0..=KEPT {
            let _ = beyond.out(&packet(MACHINE, BEYOND));
        }
        assert_eq!(beyond.waiting.len(), KEPT);
    }
}

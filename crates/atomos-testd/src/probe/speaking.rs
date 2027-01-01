// SPDX-License-Identifier: Apache-2.0

//! The client that speaks first and whose handshake's last ACK is lost --
//! RFC 4987, 3.6's case a SYN proxy has to bear -- as the prober plays it by
//! hand during `flood-syns`' flood ([`super::forged`]): its SYN, what it
//! sends once the proxy answered in place of the ACK, and whether the proxy
//! hands it on to the server (docs/boot/testd.md: `synproxied`). It sends
//! on the flood's raw socket and sees on a packet socket of its own, which
//! a filter keeps to what comes for it.

use std::net::SocketAddrV4;
use std::os::fd::AsFd;
use std::time::{Duration, Instant};

use atomos_syscall::net::filter::{Instruction, Size};
use atomos_testd::segment::{self, Segment};

use super::connecting::handed_until;
use super::forged::{PROXY_WINDOW, SEQUENCE, sent_once};

/// How many SYNs the flood's client that speaks first sends, each from the
/// port after the last's, until the SYN proxy answers one -- a SYN that
/// came before the port's threshold was passed is a listening socket's to
/// answer -- and how often it sends what it sends next, until it is handed
/// on: as often as a client's retransmission timer of a second (RFC 6298,
/// 2.1) fires within the flood's `answered_within`, each try given its
/// third.
pub(super) const SPOKEN_TRIES: u16 = 3;

/// The first byte the flood's client that speaks first sends, and each of
/// its connections writes once made: a TLS record's of a handshake, as a
/// client's `ClientHello` begins (RFC 8446, 5.1).
pub(super) const FIRST_BYTE: u8 = 0x16;

/// What became of the flood's client that speaks first, whose handshake's
/// last ACK was lost ([`spoke`]): handed on to the server, so long after it
/// first sent what it sent next; answered by the SYN proxy with a window,
/// of a byte or of none, and never handed on; or answered by no SYN-ACK of
/// the proxy's at all, a listening socket answering so many of its SYNs and
/// nothing the rest. Said as the microseconds, `held:<window>` or
/// `unanswered:<listening socket's answers>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Spoken {
    Handed(Duration),
    Held(u16),
    Unanswered(u16),
}

impl std::fmt::Display for Spoken {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Handed(after) => write!(out, "{}", after.as_micros()),
            Self::Held(window) => write!(out, "held:{window}"),
            Self::Unanswered(listened) => write!(out, "unanswered:{listened}"),
        }
    }
}

impl std::str::FromStr for Spoken {
    type Err = std::num::ParseIntError;

    /// A [`Spoken`] read back from its word: the microseconds,
    /// `held:<window>` or `unanswered:<listening socket's answers>`.
    fn from_str(word: &str) -> Result<Self, Self::Err> {
        if let Some(window) = word.strip_prefix("held:") {
            window.parse().map(Self::Held)
        } else if let Some(listened) = word.strip_prefix("unanswered:") {
            listened.parse().map(Self::Unanswered)
        } else {
            word.parse()
                .map(|micros| Self::Handed(Duration::from_micros(micros)))
        }
    }
}

/// What became of a client that speaks first, from `own`'s address, which
/// sends on `sender` and sees on `receiver`, and whose handshake's last ACK
/// to `machine` was lost -- the RFC 4987, 3.6, case a SYN proxy has to
/// bear: it sends a SYN offering the maximum segment size alone, from
/// `own`'s port and, where no SYN-ACK of the proxy's answers within a third
/// of `within`, from the next, [`SPOKEN_TRIES`] times at most; once
/// answered, never the ACK, but what it sends next ([`speech`]), again each
/// third of `within` until the proxy hands it on ([`handed_on`]). A send
/// the kernel refuses, its queue full beside the flood, is a packet lost:
/// the try is used up, as a lost one's would be.
pub(super) fn spoke(
    (sender, receiver): (impl AsFd, impl AsFd),
    (own, machine): (SocketAddrV4, SocketAddrV4),
    within: Duration,
) -> Result<Spoken, std::io::Error> {
    let each = within / u32::from(SPOKEN_TRIES);
    let mut listened = 0;
    for tried in 0..SPOKEN_TRIES {
        let from = SocketAddrV4::new(*own.ip(), own.port().wrapping_add(tried));
        let syn = segment::syn_offering_mss(from, machine, SEQUENCE);
        sent_once(&sender, &syn, machine);
        let mut answer = None;
        handed_until(&receiver, Instant::now() + each, |packet| {
            answer = segment::read(packet).ok().filter(|answer| {
                answer.source == machine && answer.destination == from && answer.is_syn_ack()
            });
            answer.is_some()
        })?;
        // None, or a listening socket's: the next SYN.
        let Some(answer) = answer else {
            continue;
        };
        if answer.window > PROXY_WINDOW {
            listened += 1;
            continue;
        }
        let speech = speech(&answer, SEQUENCE);
        let first = Instant::now();
        for _ in 0..SPOKEN_TRIES {
            sent_once(&sender, &speech, machine);
            let handed = handed_until(&receiver, Instant::now() + each, |packet| {
                segment::read(packet).is_ok_and(|segment| handed_on(&segment, machine, from))
            })?;
            if handed {
                return Ok(Spoken::Handed(first.elapsed()));
            }
        }
        return Ok(Spoken::Held(answer.window));
    }
    Ok(Spoken::Unanswered(listened))
}

/// The filter the speaking client's packet socket hears through: a whole
/// TCP segment -- no fragment of one -- for `own`'s address, at its port
/// or one of the [`SPOKEN_TRIES`] from it, and nothing else. Without it the
/// socket is handed the flood's every SYN and every answer to one, 20,000
/// packets a second, which fill its receive buffer before the client first
/// reads it, a second into the flood, and drop what comes for the client
/// behind them. The offsets are the IPv4 header's, which a packet socket of
/// [`packet_receiver`](super::forged::packet_receiver)'s kind hands over first.
pub(super) fn speaking_filter(own: SocketAddrV4) -> [Instruction; 12] {
    let first = u32::from(own.port());
    let last = first + u32::from(SPOKEN_TRIES) - 1;
    [
        // The destination address, else to the drop, nine on.
        Instruction::load(Size::Word, 16),
        Instruction::jump_if_equal(u32::from(*own.ip()), 0, 9),
        // TCP, else to the drop, seven on.
        Instruction::load(Size::Byte, 9),
        Instruction::jump_if_equal(u32::from(atomos_packet::protocol::TCP), 0, 7),
        // More fragments to come, or an offset: to the drop, five on.
        Instruction::load(Size::Half, 6),
        Instruction::jump_if_any_set(0x3fff, 5, 0),
        // The destination port, past the IPv4 header: below the first, to
        // the drop, two on; above the last, one on.
        Instruction::load_header_length(0),
        Instruction::load_indexed(Size::Half, 2),
        Instruction::jump_if_at_least(first, 0, 2),
        Instruction::jump_if_greater(last, 1, 0),
        Instruction::accept(),
        Instruction::reject(),
    ]
}

/// What a client that speaks first sends once `answer`, the SYN proxy's
/// SYN-ACK to its SYN at `sequence`, came, and its own ACK of it was lost:
/// where the window holds a byte, its first byte, [`FIRST_BYTE`], at the
/// sequence number after its SYN's -- which the proxy checks its cookie
/// against, and hands the client on by; where it holds none, a probe of the
/// window at its SYN's own sequence number, carrying nothing, as Linux
/// probes one, one below the next it would send -- which the cookie's check
/// reads as another handshake's. Either acknowledges the proxy's SYN.
fn speech(answer: &Segment, sequence: u32) -> Vec<u8> {
    let ends = (answer.destination, answer.source);
    let acknowledged = answer.sequence.wrapping_add(1);
    if answer.window == 0 {
        segment::acknowledgment(ends, (sequence, acknowledged), None)
    } else {
        segment::acknowledgment(
            ends,
            (sequence.wrapping_add(1), acknowledged),
            Some(FIRST_BYTE),
        )
    }
}

/// Whether `segment` is the SYN proxy handing `client` on to the server:
/// from `machine` to it, an acknowledgement alone -- neither a SYN nor a
/// reset -- offering more than [`PROXY_WINDOW`]: the server's own window,
/// which the proxy tells the client once the server answered its SYN.
fn handed_on(segment: &Segment, machine: SocketAddrV4, client: SocketAddrV4) -> bool {
    segment.source == machine
        && segment.destination == client
        && segment.flags & (segment::SYN | segment::RST | segment::ACK) == segment::ACK
        && segment.window > PROXY_WINDOW
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
    use std::time::Duration;

    use atomos_testd::segment::{self, ACK, RST, SYN};

    use super::super::forged::{ANSWERED_WITHIN, PROXY_WINDOW, SEQUENCE};
    use super::super::tests::{answer, datagrams};
    use super::{FIRST_BYTE, Spoken, handed_on, speaking_filter, speech, spoke};

    /// The prober's own address, and the machine's.
    const OWN: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
    const MACHINE: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 10);

    #[test]
    fn what_became_of_the_client_is_read_back_from_its_word_or_refused() {
        for spoken in [
            Spoken::Handed(Duration::from_micros(1_250)),
            Spoken::Held(0),
            Spoken::Unanswered(2),
        ] {
            assert_eq!(spoken.to_string().parse(), Ok(spoken));
        }
        for word in ["held", "held:none", "unanswered:", "-", "lost"] {
            assert!(word.parse::<Spoken>().is_err(), "{word}");
        }
    }

    #[test]
    fn a_client_that_speaks_first_sends_its_byte_at_a_window_of_one_and_probes_one_of_none() {
        let (machine, client) = (
            SocketAddrV4::new(MACHINE, 443),
            SocketAddrV4::new(OWN, 3000),
        );
        let proxied =
            |window| segment::read(&answer(machine, client, SYN | ACK, window)).expect("a SYN-ACK");
        // The proxy's SYN-ACK begins at 7: both acknowledge 8. A window of
        // a byte takes the first one, after the SYN's own sequence number.
        assert_eq!(
            speech(&proxied(PROXY_WINDOW), SEQUENCE),
            segment::acknowledgment((client, machine), (2, 8), Some(FIRST_BYTE))
        );
        // A window of none is probed at the SYN's own, carrying nothing:
        // what the proxy's cookie does not check out on.
        assert_eq!(
            speech(&proxied(0), SEQUENCE),
            segment::acknowledgment((client, machine), (1, 8), None)
        );
        // Around the end of the sequence numbers, as anywhere.
        assert_eq!(
            speech(&proxied(PROXY_WINDOW), u32::MAX),
            segment::acknowledgment((client, machine), (0, 8), Some(FIRST_BYTE))
        );
    }

    /// The speaking client's filter is one the kernel takes and locks; what
    /// it lets through is the namespace oracle's to show
    /// (`tests/forged.rs`, whose client is handed on through it), as only a
    /// packet socket, which needs `CAP_NET_RAW`, hands it an IPv4 header
    /// first.
    #[test]
    fn the_speaking_client_hears_through_a_filter_the_kernel_takes() {
        use atomos_syscall::net::filter::{Filter, attach_and_lock};

        for own in [
            SocketAddrV4::new(OWN, 3000),
            SocketAddrV4::new(OWN, u16::MAX),
        ] {
            let filter = Filter::new(&speaking_filter(own)).expect("a filter");
            let (socket, _) = datagrams();
            assert_eq!(attach_and_lock(&socket, &filter), Ok(()));
        }
    }

    #[test]
    fn a_client_is_handed_on_by_an_acknowledgement_alone_with_the_server_s_window() {
        let (machine, client) = (
            SocketAddrV4::new(MACHINE, 443),
            SocketAddrV4::new(OWN, 3000),
        );
        let read = |packet: Vec<u8>| segment::read(&packet).expect("a segment");
        let update = |from, to| read(segment::acknowledgment((from, to), (8, 2), None));
        assert!(handed_on(&update(machine, client), machine, client));
        let elsewhere = SocketAddrV4::new(OWN, 3001);
        for (segment, why) in [
            (update(machine, elsewhere), "for another client"),
            (update(elsewhere, client), "from another"),
            (update(client, machine), "the client's own"),
            (
                read(answer(machine, client, SYN | ACK, 64_240)),
                "a listening socket's SYN-ACK",
            ),
            (read(answer(machine, client, RST | ACK, 64_240)), "a reset"),
            (
                read(answer(machine, client, ACK, PROXY_WINDOW)),
                "the proxy's own window",
            ),
            (read(answer(machine, client, ACK, 0)), "a window of none"),
            (
                read(answer(machine, client, 0, 64_240)),
                "no acknowledgement",
            ),
        ] {
            assert!(!handed_on(&segment, machine, client), "{why}");
        }
    }

    /// The segments `machine` holds, read without a wait: what a client
    /// sent it on the loopback, which delivers a datagram as it is sent.
    fn sent_to(machine: &UdpSocket) -> Vec<Vec<u8>> {
        let mut sent = Vec::new();
        let mut datagram = [0_u8; 64];
        machine
            .set_nonblocking(true)
            .expect("a socket that does not wait");
        while let Ok(length) = machine.recv(&mut datagram) {
            sent.push(datagram[..length].to_vec());
        }
        sent
    }

    #[test]
    fn a_client_whose_handshake_s_ack_was_lost_is_handed_on_held_or_unanswered() {
        let (machine_datagrams, machine) = datagrams();
        let (sender, _) = datagrams();
        let (answering, _) = datagrams();
        let own = SocketAddrV4::new(OWN, 3000);
        let next = SocketAddrV4::new(OWN, 3001);
        let syn = |from| segment::syn_offering_mss(from, machine, SEQUENCE).to_vec();

        // A listening socket answers the first SYN, the proxy the second,
        // with a window of a byte: the client sends its first byte, and is
        // handed on by the proxy's acknowledgement, whatever came before.
        let (receiver, receiving_at) = datagrams();
        for packet in [
            answer(machine, own, SYN | ACK, 64_240),
            answer(machine, next, SYN | ACK, PROXY_WINDOW),
            b"no packet".to_vec(),
            answer(machine, next, ACK, PROXY_WINDOW),
            segment::acknowledgment((machine, next), (8, 2), None),
        ] {
            answering.send_to(&packet, receiving_at).expect("sent");
        }
        let spoken = spoke((&sender, &receiver), (own, machine), ANSWERED_WITHIN).expect("spoken");
        assert!(matches!(spoken, Spoken::Handed(_)), "{spoken:?}");
        let byte = segment::acknowledgment((next, machine), (2, 8), Some(FIRST_BYTE));
        assert_eq!(sent_to(&machine_datagrams), [syn(own), syn(next), byte]);

        // A window of none: the client probes it at each try, and is held.
        let (receiver, receiving_at) = datagrams();
        answering
            .send_to(&answer(machine, own, SYN | ACK, 0), receiving_at)
            .expect("sent");
        assert_eq!(
            spoke((&sender, &receiver), (own, machine), Duration::ZERO).expect("spoken"),
            Spoken::Held(0)
        );
        let probe = segment::acknowledgment((own, machine), (1, 8), None);
        assert_eq!(
            sent_to(&machine_datagrams),
            [syn(own), probe.clone(), probe.clone(), probe]
        );

        // No SYN-ACK at all: a SYN from each of three ports, and none
        // answered.
        let (receiver, _) = datagrams();
        assert_eq!(
            spoke((&sender, &receiver), (own, machine), Duration::ZERO).expect("spoken"),
            Spoken::Unanswered(0)
        );
        let third = SocketAddrV4::new(OWN, 3002);
        assert_eq!(
            sent_to(&machine_datagrams),
            [syn(own), syn(next), syn(third)]
        );
        // A listening socket's SYN-ACK to each of two, nothing to the
        // third: counted and said.
        let (receiver, receiving_at) = datagrams();
        for to in [own, next] {
            answering
                .send_to(&answer(machine, to, SYN | ACK, 64_240), receiving_at)
                .expect("sent");
        }
        assert_eq!(
            spoke((&sender, &receiver), (own, machine), Duration::ZERO).expect("spoken"),
            Spoken::Unanswered(2)
        );
        assert_eq!(sent_to(&machine_datagrams).len(), 3);
        // A send the kernel refuses -- to port 0, which no datagram is sent
        // to -- is a packet lost: the try is used up, and nothing ends.
        let (receiver, _) = datagrams();
        let nowhere = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        assert_eq!(
            spoke((&sender, &receiver), (own, nowhere), Duration::ZERO).expect("spoken"),
            Spoken::Unanswered(0)
        );

        // A socket the kernel says a failure on ends it, and says so.
        let (refusing, refusing_at) = datagrams();
        let (third_party, third_at) = datagrams();
        refusing.connect(third_at).expect("connected elsewhere");
        let (refused, _) = datagrams();
        refused.connect(refusing_at).expect("connected");
        refused.send(b"refused").expect("sent");
        assert_eq!(
            spoke((&sender, &refused), (own, machine), Duration::ZERO)
                .map_err(|error| error.kind()),
            Err(std::io::ErrorKind::ConnectionRefused)
        );
        drop((refusing, third_party));
    }
}

// SPDX-License-Identifier: Apache-2.0

//! A line's session frames (RFC 2516 sections 4 and 6): the PPP packets of
//! the session a concentrator confirmed, taken out of the Ethernet frames a
//! card receives and put into the frames it sends -- the driver's part of
//! [`Event::Ppp`](crate::Event::Ppp) and
//! [`Action::SendPpp`](crate::Action::SendPpp) where the driver reads the
//! session's frames itself (decision 0145, item 2 as amended 2026-12-30):
//! the network manager's engine over its session socket, a test over a wire
//! of its own.
//!
//! A frame is the session's when it comes from the concentrator to the
//! card, in the session the last [`Fact::Discovered`] named, and reads as a
//! session packet; any other -- another session's on the segment, one
//! before a session or after its end, one a stranger sent -- is passed by,
//! as the kernel's PPPoE passes such frames by. A frame sent is written
//! once, at its length, and wiped when it goes: a PAP request carries the
//! password (RFC 1334 section 2.2.1).

use atomos_packet::ethernet::{self, Address};
use atomos_pppoe::session;

use crate::{Established, Fact, Packet};

/// A frame to send, wiped when it goes, printed by its length alone.
#[derive(Clone, PartialEq, Eq)]
pub struct Frame(Vec<u8>);

impl Frame {
    /// The frame's bytes, to be sent.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Frame {
    fn drop(&mut self) {
        atomos_secret::Zeroize::zeroize(&mut self.0);
    }
}

/// Its length: never its bytes.
impl std::fmt::Debug for Frame {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "Frame {{ length: {} }}", self.0.len())
    }
}

/// The session frames of one card's line.
#[derive(Debug, Clone)]
pub struct SessionFrames {
    /// The card's hardware address.
    hardware: Address,
    /// The session, from its [`Fact::Discovered`] to its [`Fact::Ended`].
    established: Option<Established>,
}

impl SessionFrames {
    /// The frames of the card whose hardware address is `hardware`, before
    /// any session.
    #[must_use]
    pub const fn new(hardware: Address) -> Self {
        Self {
            hardware,
            established: None,
        }
    }

    /// `fact` taken in: a session begins with its [`Fact::Discovered`] and
    /// ends with its [`Fact::Ended`].
    pub fn learn(&mut self, fact: &Fact) {
        match fact {
            Fact::Discovered(established) => self.established = Some(established.clone()),
            Fact::Ended { .. } => self.established = None,
            _ => {}
        }
    }

    /// The session now, where there is one.
    #[must_use]
    pub const fn established(&self) -> Option<&Established> {
        self.established.as_ref()
    }

    /// The PPP packet `frame` carries -- its protocol field and what
    /// follows -- where `frame` is the session's.
    #[must_use]
    pub fn ppp<'f>(&self, frame: &'f [u8]) -> Option<&'f [u8]> {
        let established = self.established.as_ref()?;
        let read = ethernet::read(frame).ok()?;
        if read.ethertype != ethernet::PPPOE_SESSION
            || read.destination != self.hardware
            || read.source != established.concentrator
        {
            return None;
        }
        let packet = session::read(read.payload).ok()?;
        (packet.session == established.session).then_some(packet.ppp)
    }

    /// The frame that carries `packet` to the concentrator in the session,
    /// written once at its length; none where there is no session, or the
    /// packet is longer than a session packet's length field says.
    #[must_use]
    pub fn frame(&self, packet: &Packet) -> Option<Frame> {
        let established = self.established.as_ref()?;
        let header = session::header(established.session, packet.bytes().len()).ok()?;
        let length = ethernet::HEADER + header.len() + packet.bytes().len();
        let mut frame = Vec::with_capacity(length);
        frame.extend(ethernet::write(
            established.concentrator,
            self.hardware,
            ethernet::PPPOE_SESSION,
            &[],
        ));
        frame.extend(header);
        frame.extend(packet.bytes());
        Some(Frame(frame))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_packet::ethernet::{self, Address};
    use atomos_pppoe::session::{self, Id};

    use super::SessionFrames;
    use crate::{Established, Fact, Failure, Packet};

    const CARD: Address = [0x52, 0x54, 0, 0, 3, 1];
    const AC: Address = [0x52, 0x54, 0, 0, 0x0f, 1];
    const STRANGER: Address = [0x52, 0x54, 0, 0, 0x0f, 0x66];

    fn established(session: u16) -> Established {
        Established {
            session: Id::new(session).expect("a session"),
            concentrator: AC,
            name: "ac".to_owned(),
            larger_payload: false,
            round_trip: Duration::ZERO,
        }
    }

    fn in_session(session: u16) -> SessionFrames {
        let mut frames = SessionFrames::new(CARD);
        frames.learn(&Fact::Discovered(established(session)));
        frames
    }

    fn frame(destination: Address, source: Address, ethertype: u16, payload: &[u8]) -> Vec<u8> {
        ethernet::write(destination, source, ethertype, payload)
    }

    const LCP_ECHO: [u8; 10] = [0xc0, 0x21, 9, 1, 0, 8, 1, 2, 3, 4];

    /// Verifies: REQ-NET-134. Technique: partition. Oracle:
    /// specification (RFC 2516, sections 4 and 6).
    ///
    /// Of the frames a card hears, only the session's own -- from its
    /// concentrator, to the card, in its session -- carry its PPP packets.
    #[test]
    fn only_the_session_s_own_frames_carry_its_ppp_packets() {
        let frames = in_session(0x42);
        let own = frame(
            CARD,
            AC,
            ethernet::PPPOE_SESSION,
            &session::write(Id::fixed::<0x42>(), &LCP_ECHO),
        );
        assert_eq!(frames.ppp(&own), Some(&LCP_ECHO[..]));
        for other in [
            frame(
                CARD,
                AC,
                ethernet::PPPOE_SESSION,
                &session::write(Id::fixed::<0x43>(), &LCP_ECHO),
            ),
            frame(
                CARD,
                STRANGER,
                ethernet::PPPOE_SESSION,
                &session::write(Id::fixed::<0x42>(), &LCP_ECHO),
            ),
            frame(
                STRANGER,
                AC,
                ethernet::PPPOE_SESSION,
                &session::write(Id::fixed::<0x42>(), &LCP_ECHO),
            ),
            frame(
                CARD,
                AC,
                ethernet::PPPOE_DISCOVERY,
                &session::write(Id::fixed::<0x42>(), &LCP_ECHO),
            ),
            frame(CARD, AC, ethernet::PPPOE_SESSION, &[0x11, 0x07, 0, 0x42]),
            vec![0; 5],
        ] {
            assert_eq!(frames.ppp(&other), None, "{other:02x?}");
        }
        assert_eq!(SessionFrames::new(CARD).ppp(&own), None, "before a session");
    }

    /// Verifies: REQ-NET-134. Technique: state transition. Oracle:
    /// specification (RFC 2516, section 4).
    ///
    /// A session's frames are its from its Discovered to its Ended, and a
    /// renewal's next session's after.
    #[test]
    fn a_session_s_frames_are_its_from_its_discovery_to_its_end() {
        let mut frames = in_session(0x42);
        assert_eq!(frames.established(), Some(&established(0x42)));
        frames.learn(&Fact::Withdrawn);
        assert_eq!(frames.established(), Some(&established(0x42)));
        frames.learn(&Fact::Ended {
            failure: Failure::Renewed,
            redial: Some(Duration::ZERO),
            age: Some(crate::STABLE),
        });
        assert_eq!(frames.established(), None);
        assert!(frames.frame(&Packet::new(LCP_ECHO.to_vec())).is_none());
        frames.learn(&Fact::Discovered(established(0x43)));
        let next = frame(
            CARD,
            AC,
            ethernet::PPPOE_SESSION,
            &session::write(Id::fixed::<0x43>(), &LCP_ECHO),
        );
        assert_eq!(frames.ppp(&next), Some(&LCP_ECHO[..]));
    }

    /// Verifies: REQ-NET-842. Technique: round trip. Oracle:
    /// the composed writers (RFC 2516, section 4).
    ///
    /// The frame sent is the Ethernet frame of the
    /// session packet, and it reads back as the session's from the card's
    /// side.
    #[test]
    fn a_packet_sent_is_the_session_frame_of_it() {
        let frames = in_session(0x42);
        let sent = frames
            .frame(&Packet::new(LCP_ECHO.to_vec()))
            .expect("a session");
        assert_eq!(
            sent.bytes(),
            frame(
                AC,
                CARD,
                ethernet::PPPOE_SESSION,
                &session::write(Id::fixed::<0x42>(), &LCP_ECHO)
            )
        );
        assert_eq!(format!("{sent:?}"), "Frame { length: 30 }");
        let mirrored = SessionFrames {
            hardware: AC,
            established: Some(Established {
                concentrator: CARD,
                ..established(0x42)
            }),
        };
        assert_eq!(mirrored.ppp(sent.bytes()), Some(&LCP_ECHO[..]));
    }

    /// Verifies: REQ-NET-842. Technique: boundary. Oracle:
    /// specification (RFC 2516, section 4).
    ///
    /// A packet longer than a session packet's length field says is never
    /// written.
    #[test]
    fn a_packet_past_the_length_field_is_never_written() {
        let frames = in_session(0x42);
        assert!(frames.frame(&Packet::new(vec![0; 65_535])).is_some());
        assert!(frames.frame(&Packet::new(vec![0; 65_536])).is_none());
    }
}

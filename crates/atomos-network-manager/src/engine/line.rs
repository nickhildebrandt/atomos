// SPDX-License-Identifier: Apache-2.0

//! A PPPoE line, as its link's engine drives the client (roadmap M21.9,
//! decision 0145 items 1 to 4 and 10): `atomos-network-pppoe`'s automaton
//! stepped on the frames of the line's discovery and session sockets, on
//! the expiries of the timers it sets, and answering with the frames it sends and the facts it learnt.
//!
//! - **Discovery** ([`super::slot::Slot::Discovery`]): every frame the
//!   socket receives is handed over whole; a frame the client sends goes
//!   onto the socket as it is.
//! - **The session** ([`super::slot::Slot::Session`]): of the frames the
//!   socket receives, the session's own -- from its concentrator, to the
//!   card, in its session -- are handed over as the PPP packets they carry,
//!   and every packet the client sends goes into a frame of the session
//!   ([`SessionFrames`]). The kernel's unit carries the session's IP; its
//!   control packets are the engine's, read beside the kernel's PPPoE
//!   (decision 0145, item 2 as amended 2026-12-30).
//! - **The watch:** an Echo-Request is due where nothing was received for
//!   the client's interval -- no data packet by the unit
//!   (`PPPIOCGIDLE`), and no control packet of the session.
//! - **Timers** are deadlines on the engine's monotonic clock, one for each
//!   timer the client set, waited on with the engine's other sources:
//!   [`Line::due`]. No time passes for any other reason.
//! - **Randomness** is the kernel's ([`Kernel`]): magic numbers, a
//!   Host-Uniq and the spread of waits, none of them a secret.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use atomos_network_pppoe::frames::{Frame, SessionFrames};
use atomos_network_pppoe::{
    Action, Client, Error as Refused, Established, Event, Fact, Randomness, Settings, Timer,
};
use atomos_syscall_process::Errno;

/// The kernel's randomness (`getrandom(2)`, through
/// `atomos-syscall-process`'s `random`), which waits at a machine's start
/// until the kernel's pool is ready. The kernel refuses it only for a
/// buffer it cannot write or a kernel without the call: either is kept,
/// and the step that drew it is not carried out ([`Line`]).
#[derive(Debug, Default)]
pub struct Kernel {
    /// The kernel's refusal, where it refused.
    refused: Option<Errno>,
}

impl Randomness for Kernel {
    fn fill(&mut self, bytes: &mut [u8]) {
        self.refused = self
            .refused
            .or(atomos_syscall_process::random::fill(bytes).err());
    }
}

/// What a line asks of its engine, in the order the client asked it.
#[derive(Debug, PartialEq, Eq)]
pub enum Out {
    /// This frame, onto the discovery socket.
    Discovery(Vec<u8>),
    /// This frame, onto the session socket.
    Session(Frame),
    /// This fact, told the reconciler.
    Told(Fact),
}

atomos_error::error! {
    /// Why a line cannot go on.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// The kernel gave no randomness: nothing the step decided is sent.
        #[error("the kernel gave no randomness")]
        Randomness(#[source] Errno),
    }
}

/// One PPPoE line of a link: its client, its session's frames, its timers.
#[derive(Debug)]
pub struct Line<R = Kernel> {
    client: Client,
    frames: SessionFrames,
    /// Each timer the client set, and when it expires.
    timers: BTreeMap<Timer, Instant>,
    /// The client's clock's start: what its `now` counts from.
    began: Instant,
    /// When the session's last control packet came.
    heard: Option<Instant>,
    random: R,
}

impl Line<Kernel> {
    /// The line `settings` dials, on the card `settings.hardware`, its
    /// clock begun at `now`, drawing from the kernel.
    ///
    /// # Errors
    ///
    /// What the client refuses `settings` for.
    pub fn new(settings: Settings, now: Instant) -> Result<Self, Refused> {
        Self::drawing(settings, now, Kernel::default())
    }
}

/// Where a line's randomness failed.
pub trait Drawn: Randomness {
    /// The kernel's refusal since the last time, taken.
    fn refused(&mut self) -> Option<Errno>;
}

impl Drawn for Kernel {
    fn refused(&mut self) -> Option<Errno> {
        self.refused.take()
    }
}

impl<R: Drawn> Line<R> {
    /// The line `settings` dials, its clock begun at `now`, drawing from
    /// `random`.
    ///
    /// # Errors
    ///
    /// What the client refuses `settings` for.
    pub fn drawing(settings: Settings, now: Instant, random: R) -> Result<Self, Refused> {
        let frames = SessionFrames::new(settings.hardware);
        Ok(Self {
            client: Client::new(settings)?,
            frames,
            timers: BTreeMap::new(),
            began: now,
            heard: None,
            random,
        })
    }

    /// The client's time at `now`.
    fn since(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.began)
    }

    /// What `actions`, decided at `now`, ask of the engine: the timers set
    /// and stopped here, the frames and facts in their order; none where
    /// the step drew no randomness.
    fn carried(&mut self, now: Instant, actions: Vec<Action>) -> Result<Vec<Out>, Error> {
        if let Some(errno) = self.random.refused() {
            return Err(Error::Randomness(errno));
        }
        let mut out = Vec::new();
        for action in actions {
            match action {
                Action::SendDiscovery(frame) => out.push(Out::Discovery(frame)),
                Action::SendPpp(packet) => {
                    // A packet with no session to carry it -- none the
                    // client sends -- goes nowhere.
                    out.extend(self.frames.frame(&packet).map(Out::Session));
                }
                Action::Arm(timer, after) => {
                    self.timers.insert(timer, now + after);
                }
                Action::Disarm(timer) => {
                    self.timers.remove(&timer);
                }
                Action::Report(fact) => {
                    self.frames.learn(&fact);
                    out.push(Out::Told(fact));
                }
            }
        }
        Ok(out)
    }

    /// `event` handed to the client at `now`.
    fn step(&mut self, now: Instant, event: Event<'_>) -> Result<Vec<Out>, Error> {
        let actions = self.client.step(self.since(now), event, &mut self.random);
        self.carried(now, actions)
    }

    /// Dialled.
    ///
    /// # Errors
    ///
    /// [`Error`]: nothing is sent.
    pub fn start(&mut self, now: Instant) -> Result<Vec<Out>, Error> {
        self.step(now, Event::Start)
    }

    /// The session `established`, which the kernel still carries, taken up
    /// in place of a dial (decision 0145, item 5).
    ///
    /// # Errors
    ///
    /// [`Error`]: nothing is sent.
    pub fn resume(&mut self, now: Instant, established: Established) -> Result<Vec<Out>, Error> {
        let actions = self
            .client
            .resume(self.since(now), established, &mut self.random);
        self.carried(now, actions)
    }

    /// A frame of the discovery socket.
    ///
    /// # Errors
    ///
    /// [`Error`]: nothing is sent.
    pub fn discovery(&mut self, now: Instant, frame: &[u8]) -> Result<Vec<Out>, Error> {
        self.step(now, Event::Discovery(frame))
    }

    /// A frame of the session socket: handed over where it is the
    /// session's.
    ///
    /// # Errors
    ///
    /// [`Error`]: nothing is sent.
    pub fn session(&mut self, now: Instant, frame: &[u8]) -> Result<Vec<Out>, Error> {
        let Some(packet) = self.frames.ppp(frame) else {
            return Ok(Vec::new());
        };
        self.heard = Some(now);
        let packet = packet.to_vec();
        self.step(now, Event::Ppp(&packet))
    }

    /// When the next timer expires, where one is set.
    #[must_use]
    pub fn due(&self) -> Option<Instant> {
        self.timers.values().min().copied()
    }

    /// Every timer expired by `now`, handed over in the order of their
    /// deadlines, timers of one deadline in [`Timer`]'s order; the watch's
    /// with how long nothing was received: the shorter of what `unit_idle`
    /// says of the unit's data packets -- none where it carried none, or
    /// could not say -- and the time since the session's last control
    /// packet.
    ///
    /// # Errors
    ///
    /// [`Error`]: nothing of the step that failed is sent.
    pub fn expire(
        &mut self,
        now: Instant,
        mut unit_idle: impl FnMut() -> Option<Duration>,
    ) -> Result<Vec<Out>, Error> {
        let mut out = Vec::new();
        while let Some((timer, at)) = self
            .timers
            .iter()
            .filter(|(_, at)| **at <= now)
            .min_by_key(|(_, at)| **at)
            .map(|(timer, at)| (*timer, *at))
        {
            self.timers.remove(&timer);
            let event = if timer == Timer::Echo {
                let heard = self.heard.map(|heard| now.saturating_duration_since(heard));
                Event::EchoDue {
                    received_idle: received_idle(unit_idle(), heard, self.since(now)),
                }
            } else {
                Event::Expired(timer)
            };
            out.extend(self.step(at.max(now), event)?);
        }
        Ok(out)
    }

    /// The session now, where there is one.
    #[must_use]
    pub const fn established(&self) -> Option<&Established> {
        self.frames.established()
    }
}

/// How long nothing was received on a line `age` old: the shorter of
/// `unit`, the unit's time since a data packet, and `heard`, the time since
/// the session's last control packet -- either alone where the other is
/// none, and the line's age where neither is.
fn received_idle(unit: Option<Duration>, heard: Option<Duration>, age: Duration) -> Duration {
    match (unit, heard) {
        (Some(unit), Some(heard)) => unit.min(heard),
        (Some(idle), None) | (None, Some(idle)) => idle,
        (None, None) => age,
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use atomos_network_plan::Authentication;
    use atomos_network_pppoe::{Established, Fact, Randomness, Settings, Watch};
    use atomos_packet::ethernet;
    use atomos_pppoe::discovery::{self, Code, Tag, tag};
    use atomos_pppoe::session::{self, Id};
    use atomos_syscall_process::Errno;

    use super::{Drawn, Error, Kernel, Line, Out};

    const CARD: [u8; 6] = [0x52, 0x54, 0, 0, 3, 1];
    const AC: [u8; 6] = [0x52, 0x54, 0, 0, 0x0f, 1];

    /// Randomness the same every run, or refused where told to be.
    #[derive(Debug, Default)]
    struct Counted {
        next: u8,
        refuse: bool,
    }

    impl Randomness for Counted {
        fn fill(&mut self, bytes: &mut [u8]) {
            for byte in bytes {
                self.next = self.next.wrapping_add(37);
                *byte = self.next;
            }
        }
    }

    impl Drawn for Counted {
        fn refused(&mut self) -> Option<Errno> {
            self.refuse.then_some(Errno::NOSYS)
        }
    }

    fn settings() -> Settings {
        Settings {
            hardware: CARD,
            service: Vec::new(),
            concentrator: None,
            preferred: None,
            left_behind: None,
            larger_payload: false,
            account: b"atomos".to_vec(),
            password: atomos_secret::Bytes::from(b"secret".to_vec()),
            authentication: Authentication::Chap,
            watch: Watch {
                interval: atomos_network_plan::WATCH_INTERVAL,
                failures: atomos_network_plan::WATCH_FAILURES,
            },
        }
    }

    fn line(now: Instant) -> Line<Counted> {
        Line::drawing(settings(), now, Counted::default()).expect("settings a client takes")
    }

    fn established() -> Established {
        Established {
            session: Id::fixed::<0x42>(),
            concentrator: AC,
            name: "BNG-1".to_owned(),
            larger_payload: false,
            round_trip: Duration::ZERO,
        }
    }

    /// The discovery frames among `out`: their codes.
    fn codes(out: &[Out]) -> Vec<Code> {
        out.iter()
            .filter_map(|out| match out {
                Out::Discovery(frame) => {
                    let read = ethernet::read(frame).ok()?;
                    Some(discovery::read(read.payload).ok()?.code)
                }
                _ => None,
            })
            .collect()
    }

    /// The facts among `out`.
    fn facts(out: &[Out]) -> Vec<&Fact> {
        out.iter()
            .filter_map(|out| match out {
                Out::Told(fact) => Some(fact),
                _ => None,
            })
            .collect()
    }

    /// The PPP packets the session frames among `out` carry.
    fn packets(out: &[Out]) -> Vec<Vec<u8>> {
        out.iter()
            .filter_map(|out| match out {
                Out::Session(frame) => {
                    let read = ethernet::read(frame.bytes()).ok()?;
                    assert_eq!(
                        (read.destination, read.source, read.ethertype),
                        (AC, CARD, ethernet::PPPOE_SESSION),
                        "to the concentrator, from the card, in the session"
                    );
                    Some(session::read(read.payload).ok()?.ppp.to_vec())
                }
                _ => None,
            })
            .collect()
    }

    /// The concentrator's PADO or PADS to the card, echoing `uniq`.
    fn from_concentrator(code: Code, session: u16, uniq: &[u8]) -> Vec<u8> {
        ethernet::write(
            CARD,
            AC,
            ethernet::PPPOE_DISCOVERY,
            &discovery::write(
                code,
                session,
                &[
                    Tag {
                        kind: tag::AC_NAME,
                        value: b"BNG-1",
                    },
                    Tag {
                        kind: tag::SERVICE_NAME,
                        value: b"",
                    },
                    Tag {
                        kind: tag::HOST_UNIQ,
                        value: uniq,
                    },
                ],
            ),
        )
    }

    /// The Host-Uniq of the last discovery frame among `out`.
    fn uniq(out: &[Out]) -> Vec<u8> {
        out.iter()
            .rev()
            .find_map(|out| match out {
                Out::Discovery(frame) => {
                    let read = ethernet::read(frame).ok()?;
                    let packet = discovery::read(read.payload).ok()?;
                    packet.tag(tag::HOST_UNIQ).map(<[u8]>::to_vec)
                }
                _ => None,
            })
            .expect("a Host-Uniq")
    }

    /// Verifies: REQ-NET-167. Technique: state transition. Oracle:
    /// specification (RFC 2516, section 5).
    ///
    /// A line's discovery goes onto its discovery socket whole, and the
    /// session the concentrator confirms is told the reconciler, its first
    /// LCP packet sent in the session's frame -- the client's frames, the
    /// engine's sockets.
    #[test]
    fn a_line_dials_by_its_sockets_and_tells_the_session_confirmed() {
        let began = Instant::now();
        let mut line = line(began);
        let out = line.start(began).expect("drawn");
        assert_eq!(codes(&out), [Code::Initiation]);
        let at = line.due().expect("the PADI's wait");
        assert!(at > began, "a deadline after the start");
        let out = line
            .discovery(began, &from_concentrator(Code::Offer, 0, &uniq(&out)))
            .expect("drawn");
        assert!(codes(&out).is_empty(), "offers gathered first");
        let out = line
            .expire(line.due().expect("the offers' window"), || None)
            .expect("drawn");
        assert_eq!(codes(&out), [Code::Request]);
        let request = out;
        let out = line
            .discovery(
                began,
                &from_concentrator(Code::Confirmation, 0x42, &uniq(&request)),
            )
            .expect("drawn");
        assert_eq!(facts(&out)[0], &Fact::Discovered(established_by_dial()));
        assert_eq!(line.established(), Some(&established_by_dial()));
        let packets = packets(&out);
        assert_eq!(packets.len(), 1, "LCP's first Configure-Request");
        assert_eq!(&packets[0][..3], [0xc0, 0x21, 1]);
        // The Host-Uniq is the last discovery frame's, past the session's
        // frames and facts after it.
        let first = uniq(&request);
        let mut sent = request;
        sent.extend(out);
        assert_eq!(uniq(&sent), first);
    }

    /// The session [`a_line_dials_by_its_sockets_and_tells_the_session_confirmed`]
    /// is confirmed: its round trip the test's own, measured on no clock
    /// that passed.
    fn established_by_dial() -> Established {
        Established {
            round_trip: Duration::ZERO,
            ..established()
        }
    }

    /// Verifies: REQ-NET-134. Technique: state transition. Oracle:
    /// specification (decision 0145, items 2 and 5).
    ///
    /// A resumed session's frames are the line's at once, and only the
    /// session's own frames reach the client -- a frame of another session
    /// is passed by.
    #[test]
    fn a_resumed_line_reads_only_its_session_s_frames() {
        let began = Instant::now();
        let mut line = line(began);
        let out = line.resume(began, established()).expect("drawn");
        assert!(codes(&out).is_empty(), "no PADT and no PADI");
        assert_eq!(facts(&out), [&Fact::Discovered(established())]);
        let request = packets(&out).pop().expect("LCP's request");
        // The concentrator's Configure-Ack of it, in another session first.
        let mut ack = request.clone();
        ack[2] = 2;
        let in_session = |session: Id| {
            ethernet::write(
                CARD,
                AC,
                ethernet::PPPOE_SESSION,
                &session::write(session, &ack),
            )
        };
        assert!(
            line.session(began, &in_session(Id::fixed::<0x43>()))
                .expect("drawn")
                .is_empty(),
            "another session's frame asks nothing"
        );
        assert_eq!(line.heard, None, "nothing of the session heard");
        line.session(began, &in_session(Id::fixed::<0x42>()))
            .expect("drawn");
        assert_eq!(line.heard, Some(began));
    }

    /// Verifies: REQ-NET-179. Technique: partition. Oracle:
    /// specification (decision 0145, item 4).
    ///
    /// The watch's idle time: the shorter of the unit's and the
    /// session's control packets', either alone where the other is none,
    /// and the line's age where neither said.
    #[test]
    fn the_watch_is_told_the_shorter_of_the_unit_s_and_the_session_s_idle() {
        let secs = Duration::from_secs;
        for ((unit, heard), idle) in [
            ((Some(secs(9)), Some(secs(5))), secs(5)),
            ((Some(secs(2)), Some(secs(5))), secs(2)),
            ((Some(secs(9)), None), secs(9)),
            ((None, Some(secs(5))), secs(5)),
            ((None, None), secs(100)),
        ] {
            assert_eq!(super::received_idle(unit, heard, secs(100)), idle);
        }
    }

    /// Verifies: REQ-NET-179. Technique: state transition. Oracle:
    /// specification (decision 0145, item 4).
    ///
    /// The unit is asked once for each watch's expiry, and not for another
    /// timer's.
    #[test]
    fn the_unit_is_asked_for_the_watch_alone() {
        let began = Instant::now();
        let mut line = line(began);
        line.timers.insert(atomos_network_pppoe::Timer::Echo, began);
        line.timers
            .insert(atomos_network_pppoe::Timer::Stable, began);
        let mut asked = 0;
        line.expire(began, || {
            asked += 1;
            None
        })
        .expect("drawn");
        assert_eq!(asked, 1);
        assert_eq!(line.due(), None, "both expired");
    }

    /// Verifies: REQ-NET-181. Technique: fault injection. Oracle:
    /// specification.
    ///
    /// A step that drew no randomness sends nothing, and says so.
    #[test]
    fn a_step_without_randomness_sends_nothing() {
        let began = Instant::now();
        let mut line = Line::drawing(
            settings(),
            began,
            Counted {
                next: 0,
                refuse: true,
            },
        )
        .expect("settings a client takes");
        assert_eq!(line.start(began), Err(Error::Randomness(Errno::NOSYS)));
        assert_eq!(
            Error::Randomness(Errno::NOSYS).to_string(),
            "the kernel gave no randomness"
        );
    }

    /// Verifies: REQ-NET-181. Technique: partition. Oracle: specification.
    ///
    /// The kernel's randomness -- `atomos-syscall`'s `random::fill` --
    /// fills what it is handed and keeps no refusal where it gave.
    #[test]
    fn the_kernel_s_randomness_fills_every_byte() {
        let mut kernel = Kernel::default();
        let mut bytes = [0_u8; 64];
        kernel.fill(&mut bytes);
        assert!(bytes.iter().any(|byte| *byte != 0), "64 bytes of nought");
        assert_eq!(kernel.refused(), None);
        assert!(Line::new(settings(), Instant::now()).is_ok());
    }
}

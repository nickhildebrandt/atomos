// SPDX-License-Identifier: Apache-2.0

//! A PPPoE line as the reconciler carries it in the kernel (decision 0145,
//! items 2 and 3, as amended 2026-12-30): its unit -- the `ppp` network card
//! its sessions carry IP by -- made once, before its first session, and
//! kept for the line's life, across every renewal and every engine that
//! ends; and each session's `PPPoX` socket, connected to the session its
//! engine tells confirmed, its channel connected to the unit.
//!
//! **One unit a line.** Nothing but [`Carried::new`] makes a unit, and no
//! fact a line's engine tells makes another: a renewal's new session is
//! connected to the same unit, so the network card keeps its index, its
//! routes and the firewall's sets that name it (the research's section
//! 4.1).
//!
//! **What the unit passes.** A new unit drops IPv4 and IPv6; IPv6 is never
//! carried (Q-570). IPv4 passes once IPCP agreed an address
//! ([`Fact::Ipv4`]) on a session the kernel still carries, and is dropped
//! where the address is withdrawn ([`Fact::Withdrawn`]), wherever a session
//! ends ([`Fact::Ended`]) and where the kernel ended it. Never queued: the
//! kernel's `NPMODE_QUEUE` drops what the unit is to send as `NPMODE_DROP`
//! does (`ppp_start_xmit`, Linux 6.12), so a mode of its own for a renewal
//! would change nothing. [`steps`] says it, a pure function of the fact;
//! [`Carried::apply`] does it.
//!
//! **Its card's MTU.** On [`Fact::Link`] the unit's MRU is set, and its
//! network card's MTU (`SIOCSIFMTU` on `ppp<number>`, asked through a
//! datagram socket of IPv4's: a `PPPoX` socket answers the cards' requests
//! with `ENOTTY`, `pppox_ioctl` passing on none of them, as a guest of
//! Linux 6.12 showed on 2026-12-30): the kernel leaves a unit at 1500
//! whatever its session carries, and a packet between the session's MTU
//! and 1500 would be dropped at the card.
//!
//! **Across a restart of the reconciler.** [`Carried::taken_up`] takes up
//! the unit and the session's socket systemd's store kept
//! ([`super::kept`]): the unit keeps its index, and the session is resumed
//! where the kernel still carries it.
//!
//! **The session's kernel side.** On [`Fact::Discovered`] a `PPPoX` socket
//! is made and connected with the session's number, the concentrator and
//! the card the line is dialled over -- the card the reconciler knows,
//! never one an engine names --, its channel attached to `/dev/ppp` and
//! connected to the unit; the channel's own descriptor is closed then, the
//! socket holding the channel. The engine reads the session's control
//! packets on its session socket; the channel carries the unit's IP. On
//! [`Fact::Ended`] the socket is closed, which ends the channel: the
//! client sent its PADT already.
//!
//! **The kernel's word on the session.** The kernel's PPPoE ends every
//! session of a card that goes down, whose hardware address or MTU changes
//! (`pppoe_device_event`), and the engine's control packets, which go by
//! its own sockets, go on as if nothing happened. So the socket is asked
//! whether it still carries its session ([`Line::check`], `PPPIOCGCHAN`),
//! each time the reconciler looks at its engines, and before IPv4 is
//! passed: a session the kernel ended is lost, its IPv4 dropped.

use std::num::NonZeroU16;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use atomos_interface_name::InterfaceName;
use atomos_network_pppoe::{Established, Fact};
use atomos_syscall::net::{self, AddressFamily, SocketAddrPppoe, SocketType, Waiting};
use atomos_syscall::ppp::{self, NetworkProtocol, NetworkProtocolMode, Unit};
use atomos_syscall_process::Errno;

/// What the kernel is to do for a fact of a line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// The session connected: its `PPPoX` socket and channel, the channel
    /// connected to the unit.
    Connect(Established),
    /// The unit's maximum receive unit set.
    Mru(u16),
    /// The unit's network card's MTU set: the kernel leaves it at 1500,
    /// whatever the session carries.
    Mtu(u16),
    /// What the unit does with IPv4's packets.
    Ipv4(NetworkProtocolMode),
    /// The session's socket closed.
    Disconnect,
}

/// The steps the kernel takes for `fact`.
#[must_use]
pub fn steps(fact: &Fact) -> Vec<Step> {
    match fact {
        Fact::Discovered(established) => vec![Step::Connect(established.clone())],
        Fact::Link { mru, mtu } => vec![Step::Mru(*mru), Step::Mtu(*mtu)],
        Fact::Ipv4(_) => vec![Step::Ipv4(NetworkProtocolMode::Pass)],
        Fact::Withdrawn => vec![Step::Ipv4(NetworkProtocolMode::Drop)],
        Fact::Ended { .. } => vec![Step::Ipv4(NetworkProtocolMode::Drop), Step::Disconnect],
        Fact::Authenticated { .. } | Fact::Noted(_) => Vec::new(),
    }
}

/// What the kernel's PPP is asked by a line, as the reconciler asks it.
pub trait Kernel: std::fmt::Debug {
    /// The unit a line's sessions are connected to.
    type Unit: std::fmt::Debug;

    /// A new unit, dropping IPv4 and IPv6 until told otherwise.
    ///
    /// # Errors
    ///
    /// What the kernel answered.
    fn new_unit(&mut self) -> Result<Self::Unit, Errno>;

    /// The session `established` on the card `card` connected to `unit`:
    /// its socket, which holds the session's channel.
    ///
    /// # Errors
    ///
    /// What the kernel answered.
    fn connect(
        &mut self,
        unit: &Self::Unit,
        card: &str,
        established: &Established,
    ) -> Result<OwnedFd, Errno>;

    /// Whether `session`, a socket [`Kernel::connect`] made, still carries
    /// its session.
    ///
    /// # Errors
    ///
    /// What the kernel answered: `ENOTCONN` for a session it ended.
    fn connected(&mut self, session: &OwnedFd) -> Result<(), Errno>;

    /// The unit `handed` -- kept across a restart of the reconciler in
    /// systemd's store --, taken up as the unit it is.
    ///
    /// # Errors
    ///
    /// What the kernel answered: no unit is handed.
    fn handed_unit(&mut self, handed: OwnedFd) -> Result<Self::Unit, Errno>;

    /// `unit`'s maximum receive unit set to `mru`.
    ///
    /// # Errors
    ///
    /// What the kernel answered.
    fn set_mru(&mut self, unit: &Self::Unit, mru: u16) -> Result<(), Errno>;

    /// The MTU of `unit`'s network card set to `mtu`, while `session`,
    /// the socket of the session it carries, is connected.
    ///
    /// # Errors
    ///
    /// What the kernel answered.
    fn set_mtu(&mut self, unit: &Self::Unit, session: &OwnedFd, mtu: u16) -> Result<(), Errno>;

    /// What `unit` does with IPv4's packets.
    ///
    /// # Errors
    ///
    /// What the kernel answered.
    fn set_ipv4(&mut self, unit: &Self::Unit, mode: NetworkProtocolMode) -> Result<(), Errno>;
}

/// The machine's PPP (`ppp_generic`, `pppoe`), through atomos-syscall.
#[derive(Debug, Clone, Copy, Default)]
pub struct Machine;

impl Kernel for Machine {
    type Unit = Unit;

    fn new_unit(&mut self) -> Result<Unit, Errno> {
        let unit = ppp::new_unit(Waiting::Returns)?;
        ppp::set_np_mode(&unit, NetworkProtocol::Ipv4, NetworkProtocolMode::Drop)?;
        ppp::set_np_mode(&unit, NetworkProtocol::Ipv6, NetworkProtocolMode::Drop)?;
        Ok(unit)
    }

    fn connect(
        &mut self,
        unit: &Unit,
        card: &str,
        established: &Established,
    ) -> Result<OwnedFd, Errno> {
        let session = NonZeroU16::new(established.session.get()).ok_or(Errno::INVAL)?;
        // The card as the one reader of a network card's name reads it: a
        // name no card can have is no card.
        let card = InterfaceName::read(card.as_bytes()).map_err(|_| Errno::NODEV)?;
        let address = SocketAddrPppoe::new(session, established.concentrator, &card);
        let socket = net::socket(AddressFamily::PPPOX, SocketType::STREAM, None)?;
        net::connect(&socket, &address)?;
        let channel = ppp::attach_channel(ppp::get_channel(&socket)?, Waiting::Returns)?;
        ppp::connect(&channel, unit)?;
        Ok(socket)
    }

    fn connected(&mut self, session: &OwnedFd) -> Result<(), Errno> {
        ppp::get_channel(session).map(drop)
    }

    fn handed_unit(&mut self, handed: OwnedFd) -> Result<Unit, Errno> {
        ppp::handed_unit(handed)
    }

    fn set_mru(&mut self, unit: &Unit, mru: u16) -> Result<(), Errno> {
        ppp::set_mru(unit, mru)
    }

    fn set_mtu(&mut self, unit: &Unit, _: &OwnedFd, mtu: u16) -> Result<(), Errno> {
        let asked = net::socket(AddressFamily::INET, SocketType::DGRAM, None)?;
        // The unit's interface, `ppp` and its number: a name the reader
        // always takes.
        let interface = InterfaceName::read(format!("ppp{}", unit.number()).as_bytes())
            .map_err(|_| Errno::NODEV)?;
        atomos_syscall_process::netdevice::set_interface_mtu(&asked, &interface, u32::from(mtu))
    }

    fn set_ipv4(&mut self, unit: &Unit, mode: NetworkProtocolMode) -> Result<(), Errno> {
        ppp::set_np_mode(unit, NetworkProtocol::Ipv4, mode)
    }
}

/// A line's kernel side, as the reconciler's hosting holds it whatever
/// kernel carries it.
pub trait Line: std::fmt::Debug {
    /// `fact` carried out: what the kernel refused, step by step.
    fn apply(&mut self, fact: &Fact) -> Vec<(Step, Errno)>;

    /// Whether the kernel still carries the session connected, where one
    /// is: a session it ended is the caller's to lose ([`Line::lost`]).
    ///
    /// # Errors
    ///
    /// What the kernel answered of the session it ended.
    fn check(&mut self) -> Result<(), Errno>;

    /// The session ended by its card's going, going down or being made
    /// again, where one was connected: IPv4 dropped and its socket closed;
    /// what the kernel refused.
    fn lost(&mut self) -> Vec<(Step, Errno)>;

    /// The session connected, where one is.
    fn session(&self) -> Option<&Established>;

    /// The socket of the session connected, where one is: what holds its
    /// channel, kept across a restart of the reconciler.
    fn session_socket(&self) -> Option<BorrowedFd<'_>>;

    /// What the unit does with IPv4's packets, as last set.
    fn ipv4(&self) -> NetworkProtocolMode;

    /// The unit's descriptor, a copy of which the line's engine is handed.
    fn unit(&self) -> BorrowedFd<'_>;
}

/// A line's kernel side, carried by `K`.
#[derive(Debug)]
pub struct Carried<K: Kernel> {
    kernel: K,
    /// The card the line is dialled over.
    card: String,
    unit: K::Unit,
    /// The session connected, and its socket.
    session: Option<(Established, OwnedFd)>,
    /// What the unit does with IPv4's packets, as last set.
    ipv4: NetworkProtocolMode,
}

impl<K: Kernel> Carried<K> {
    /// The line dialled over the card `card`, its unit made by `kernel`,
    /// which carries it from then on.
    ///
    /// # Errors
    ///
    /// What the kernel answered.
    pub fn new(mut kernel: K, card: &str) -> Result<Self, Errno> {
        let unit = kernel.new_unit()?;
        Ok(Self {
            kernel,
            card: card.to_owned(),
            unit,
            session: None,
            ipv4: NetworkProtocolMode::Drop,
        })
    }

    /// The line dialled over the card `card` as a restart of the
    /// reconciler takes it up: its unit `unit` and the session `session`
    /// with its socket, kept in systemd's store, carried by `kernel` from
    /// then on. A session the kernel no longer carries is let go; IPv4 is
    /// dropped until the line's next engine tells it carried again, so
    /// that it never passes by what this reconciler has not seen agreed.
    ///
    /// # Errors
    ///
    /// What the kernel answered: no unit is handed, or its IPv4 cannot be
    /// dropped.
    pub fn taken_up(
        mut kernel: K,
        card: &str,
        unit: OwnedFd,
        session: Option<(Established, OwnedFd)>,
    ) -> Result<Self, Errno> {
        let unit = kernel.handed_unit(unit)?;
        kernel.set_ipv4(&unit, NetworkProtocolMode::Drop)?;
        let session = session.filter(|(_, socket)| kernel.connected(socket).is_ok());
        Ok(Self {
            kernel,
            card: card.to_owned(),
            unit,
            session,
            ipv4: NetworkProtocolMode::Drop,
        })
    }

    /// `step`, taken.
    fn step(&mut self, step: &Step) -> Result<(), Errno> {
        match step {
            Step::Connect(established) => {
                if self
                    .session
                    .as_ref()
                    .is_some_and(|(connected, _)| connected == established)
                {
                    return Ok(());
                }
                self.session = None;
                let socket = self.kernel.connect(&self.unit, &self.card, established)?;
                self.session = Some((established.clone(), socket));
                Ok(())
            }
            Step::Mru(mru) => self.kernel.set_mru(&self.unit, *mru),
            Step::Mtu(mtu) => {
                let Some((_, socket)) = &self.session else {
                    return Err(Errno::NOTCONN);
                };
                self.kernel.set_mtu(&self.unit, socket, *mtu)
            }
            Step::Ipv4(mode) => {
                // IPv4 passes only by a channel the kernel still carries.
                if *mode == NetworkProtocolMode::Pass {
                    let Some((_, socket)) = &self.session else {
                        return Err(Errno::NOTCONN);
                    };
                    if let Err(errno) = self.kernel.connected(socket) {
                        self.session = None;
                        return Err(errno);
                    }
                }
                self.kernel.set_ipv4(&self.unit, *mode)?;
                self.ipv4 = *mode;
                Ok(())
            }
            Step::Disconnect => {
                self.session = None;
                Ok(())
            }
        }
    }
}

impl<K: Kernel> Line for Carried<K>
where
    K::Unit: AsFd,
{
    fn apply(&mut self, fact: &Fact) -> Vec<(Step, Errno)> {
        let mut refused = Vec::new();
        for step in steps(fact) {
            if let Err(errno) = self.step(&step) {
                refused.push((step, errno));
            }
        }
        refused
    }

    fn check(&mut self) -> Result<(), Errno> {
        let Some((_, socket)) = &self.session else {
            return Ok(());
        };
        self.kernel.connected(socket)
    }

    fn lost(&mut self) -> Vec<(Step, Errno)> {
        let mut refused = Vec::new();
        if self.ipv4 != NetworkProtocolMode::Drop {
            let step = Step::Ipv4(NetworkProtocolMode::Drop);
            if let Err(errno) = self.step(&step) {
                refused.push((step, errno));
            }
        }
        self.session = None;
        refused
    }

    fn session(&self) -> Option<&Established> {
        self.session.as_ref().map(|(established, _)| established)
    }

    fn session_socket(&self) -> Option<BorrowedFd<'_>> {
        self.session.as_ref().map(|(_, socket)| socket.as_fd())
    }

    fn ipv4(&self) -> NetworkProtocolMode {
        self.ipv4
    }

    fn unit(&self) -> BorrowedFd<'_> {
        self.unit.as_fd()
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
    use std::time::Duration;

    use atomos_network_pppoe::{Established, Fact, Failure, Ipv4, Notice};
    use atomos_pppoe::session::Id;
    use atomos_syscall::ppp::NetworkProtocolMode;
    use atomos_syscall_process::Errno;
    use proptest::prelude::*;

    use super::{Carried, Kernel, Line as _, Step, steps};

    /// A kernel of the test's own: each unit it made counted, each call
    /// kept, a call refused where told.
    #[derive(Debug, Default)]
    struct Recorded {
        units: u32,
        calls: Vec<String>,
        refuse: Option<Errno>,
        /// Whether the kernel ended the session connected.
        ended: bool,
    }

    impl Recorded {
        fn answer(&mut self, call: String) -> Result<(), Errno> {
            self.calls.push(call);
            self.refuse.map_or(Ok(()), Err)
        }
    }

    /// A unit of the test's own: its number, and a descriptor.
    #[derive(Debug)]
    struct Numbered(u32, OwnedFd);

    impl AsFd for Numbered {
        fn as_fd(&self) -> BorrowedFd<'_> {
            self.1.as_fd()
        }
    }

    impl std::fmt::Display for Numbered {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(formatter, "{}", self.0)
        }
    }

    /// A descriptor of the test's own: a pipe's end.
    fn descriptor() -> OwnedFd {
        OwnedFd::from(std::io::pipe().expect("a pipe").0)
    }

    impl Kernel for Recorded {
        type Unit = Numbered;

        fn new_unit(&mut self) -> Result<Numbered, Errno> {
            self.answer("unit".to_owned())?;
            self.units += 1;
            Ok(Numbered(self.units - 1, descriptor()))
        }

        fn connect(
            &mut self,
            unit: &Numbered,
            card: &str,
            established: &Established,
        ) -> Result<OwnedFd, Errno> {
            self.answer(format!(
                "connect {:#x} on {card} to ppp{unit}",
                established.session.get()
            ))?;
            Ok(descriptor())
        }

        fn connected(&mut self, _: &OwnedFd) -> Result<(), Errno> {
            if self.ended {
                Err(Errno::NOTCONN)
            } else {
                Ok(())
            }
        }

        fn handed_unit(&mut self, handed: OwnedFd) -> Result<Numbered, Errno> {
            self.answer("unit handed".to_owned())?;
            Ok(Numbered(7, handed))
        }

        fn set_mru(&mut self, unit: &Numbered, mru: u16) -> Result<(), Errno> {
            self.answer(format!("mru {mru} of ppp{unit}"))
        }

        fn set_mtu(&mut self, unit: &Numbered, _: &OwnedFd, mtu: u16) -> Result<(), Errno> {
            self.answer(format!("mtu {mtu} of ppp{unit}"))
        }

        fn set_ipv4(&mut self, unit: &Numbered, mode: NetworkProtocolMode) -> Result<(), Errno> {
            self.answer(format!("ipv4 {mode:?} of ppp{unit}"))
        }
    }

    fn established(session: u16) -> Established {
        Established {
            session: Id::new(session).expect("a session"),
            concentrator: [0x52, 0x54, 0, 0, 0x0f, 1],
            name: "BNG-1".to_owned(),
            larger_payload: false,
            round_trip: Duration::ZERO,
        }
    }

    fn ipv4() -> Fact {
        Fact::Ipv4(Ipv4 {
            local: "203.0.113.9".parse().expect("an address"),
            peer: None,
            name_servers: Vec::new(),
        })
    }

    fn ended(redial: Option<Duration>) -> Fact {
        Fact::Ended {
            failure: Failure::Renewed,
            redial,
            age: Some(atomos_network_pppoe::STABLE),
        }
    }

    /// Verifies: REQ-NET-168, REQ-NET-170. Technique: decision table.
    /// Oracle: specification (decision 0145, item 3, as amended
    /// 2026-12-30).
    ///
    /// Each fact's steps: the session connected on `Discovered`, the MRU
    /// and the MTU set on `Link`, IPv4 passed on `Ipv4`, dropped on `Withdrawn` and
    /// on `Ended`, which closes the session too; nothing for the rest.
    #[test]
    fn each_fact_takes_the_steps_decision_0145_names() {
        let drop = Step::Ipv4(NetworkProtocolMode::Drop);
        assert_eq!(
            steps(&Fact::Discovered(established(7))),
            [Step::Connect(established(7))]
        );
        assert_eq!(
            steps(&Fact::Link {
                mru: 1492,
                mtu: 1480
            }),
            [Step::Mru(1492), Step::Mtu(1480)]
        );
        assert_eq!(steps(&ipv4()), [Step::Ipv4(NetworkProtocolMode::Pass)]);
        assert_eq!(steps(&Fact::Withdrawn), std::slice::from_ref(&drop));
        assert_eq!(steps(&ended(None)), [drop, Step::Disconnect]);
        assert_eq!(steps(&Fact::Noted(Notice::Ipv6Offered)), []);
    }

    /// Verifies: REQ-NET-169. Technique: partition. Oracle: specification
    /// (decision 0145, item 3; netdevice(7)).
    ///
    /// The MTU is the session's, set on the unit's card once the session
    /// is connected: none connected, it is refused.
    #[test]
    fn the_unit_s_mtu_is_set_by_its_session_alone() {
        let mut carried = Carried::new(Recorded::default(), "eth0").expect("a unit");
        let told = Fact::Link {
            mru: 1492,
            mtu: 1492,
        };
        assert_eq!(carried.apply(&told), [(Step::Mtu(1492), Errno::NOTCONN)]);
        assert_eq!(carried.apply(&Fact::Discovered(established(7))), []);
        assert_eq!(carried.apply(&told), []);
        assert_eq!(
            carried.kernel.calls[carried.kernel.calls.len() - 2..],
            ["mru 1492 of ppp0", "mtu 1492 of ppp0"]
        );
    }

    /// Verifies: REQ-NET-171. Technique: state transition. Oracle:
    /// specification (decision 0145, item 5).
    ///
    /// A line taken up after a restart of the reconciler keeps the unit it
    /// was handed and its session where the kernel still carries it, IPv4
    /// dropped until the next engine tells it carried; a session the kernel
    /// ended is let go, and a unit that cannot be taken up refuses it.
    #[test]
    fn a_line_taken_up_keeps_its_unit_and_a_session_the_kernel_still_carries() {
        let line = Carried::taken_up(
            Recorded::default(),
            "eth0",
            descriptor(),
            Some((established(7), descriptor())),
        )
        .expect("taken up");
        assert_eq!(line.session(), Some(&established(7)));
        assert!(line.session_socket().is_some());
        assert_eq!(line.ipv4(), NetworkProtocolMode::Drop);
        assert_eq!(line.kernel.calls, ["unit handed", "ipv4 Drop of ppp7"]);
        assert_eq!(line.kernel.units, 0, "no unit made");
        assert_eq!(
            std::os::fd::AsRawFd::as_raw_fd(&line.unit()),
            std::os::fd::AsRawFd::as_raw_fd(&line.unit.1),
            "the unit handed is the one kept"
        );
        let ended = Carried::taken_up(
            Recorded {
                ended: true,
                ..Recorded::default()
            },
            "eth0",
            descriptor(),
            Some((established(7), descriptor())),
        )
        .expect("taken up");
        assert_eq!(ended.session(), None);
        assert!(ended.session_socket().is_none());
        let refused = Carried::taken_up(
            Recorded {
                refuse: Some(Errno::NOTTY),
                ..Recorded::default()
            },
            "eth0",
            descriptor(),
            None,
        );
        assert!(matches!(refused, Err(Errno::NOTTY)), "{refused:?}");
    }

    /// Verifies: REQ-NET-169, REQ-NET-170. Technique: state transition.
    /// Oracle: specification (decision 0145, item 3).
    ///
    /// A renewal's new session is connected to the one unit: IPv4 dropped
    /// as the old session's address is withdrawn and the session ends, and
    /// passed once the new one carries IP; the same session told again
    /// connects nothing anew.
    #[test]
    fn a_renewal_connects_its_new_session_to_the_unit_it_keeps() {
        let mut line = Carried::new(Recorded::default(), "eth0").expect("a unit");
        for fact in [
            Fact::Discovered(established(7)),
            Fact::Link {
                mru: 1492,
                mtu: 1480,
            },
            ipv4(),
            Fact::Withdrawn,
            ended(Some(Duration::ZERO)),
            Fact::Discovered(established(8)),
            Fact::Discovered(established(8)),
            ipv4(),
        ] {
            assert!(line.apply(&fact).is_empty(), "{fact:?} refused");
        }
        assert_eq!(line.ipv4(), NetworkProtocolMode::Pass);
        assert_eq!(line.session(), Some(&established(8)));
        assert_eq!(line.kernel.units, 1);
        assert_eq!(line.unit.0, 0);
        assert_eq!(
            line.kernel.calls,
            [
                "unit",
                "connect 0x7 on eth0 to ppp0",
                "mru 1492 of ppp0",
                "mtu 1480 of ppp0",
                "ipv4 Pass of ppp0",
                "ipv4 Drop of ppp0",
                "ipv4 Drop of ppp0",
                "connect 0x8 on eth0 to ppp0",
                "ipv4 Pass of ppp0",
            ]
        );
    }

    /// Verifies: REQ-NET-170. Technique: state transition. Oracle:
    /// specification (decision 0145, item 3, as amended 2026-12-30).
    ///
    /// A card lost ends the session in the kernel: IPv4 dropped once, the
    /// session gone -- and the unit kept.
    #[test]
    fn a_lost_card_drops_ipv4_once_and_keeps_the_unit() {
        let mut line = Carried::new(Recorded::default(), "eth0").expect("a unit");
        line.apply(&Fact::Discovered(established(7)));
        line.apply(&ipv4());
        assert!(line.lost().is_empty(), "nothing refused");
        assert!(line.lost().is_empty(), "nothing refused again");
        assert_eq!(line.session(), None);
        assert_eq!(line.ipv4(), NetworkProtocolMode::Drop);
        assert_eq!(
            line.kernel.calls,
            [
                "unit",
                "connect 0x7 on eth0 to ppp0",
                "ipv4 Pass of ppp0",
                "ipv4 Drop of ppp0",
            ],
            "dropped once"
        );
    }

    /// Verifies: REQ-NET-170. Technique: fault injection. Oracle:
    /// specification (decision 0145, item 3, as amended 2026-12-30; Linux's
    /// `pppoe_device_event`).
    ///
    /// A session the kernel ended is found by asking it: `check` answers
    /// its refusal, and IPv4 is never passed by a channel it no longer
    /// carries, nor where no session was connected.
    #[test]
    fn ipv4_passes_only_by_a_session_the_kernel_still_carries() {
        let mut line = Carried::new(Recorded::default(), "eth0").expect("a unit");
        assert_eq!(line.check(), Ok(()), "no session to ask of");
        assert_eq!(
            line.apply(&ipv4()),
            [(Step::Ipv4(NetworkProtocolMode::Pass), Errno::NOTCONN)],
            "no session"
        );
        line.apply(&Fact::Discovered(established(7)));
        assert_eq!(line.check(), Ok(()));
        line.kernel.ended = true;
        assert_eq!(line.check(), Err(Errno::NOTCONN));
        assert_eq!(
            line.apply(&ipv4()),
            [(Step::Ipv4(NetworkProtocolMode::Pass), Errno::NOTCONN)],
            "a session the kernel ended"
        );
        assert_eq!(line.session(), None);
        assert_eq!(line.ipv4(), NetworkProtocolMode::Drop);
    }

    /// Verifies: REQ-NET-168. Technique: fault injection. Oracle:
    /// specification.
    ///
    /// What the kernel refuses is returned step by step, and a session it
    /// would not connect is none.
    #[test]
    fn a_refused_step_is_returned_and_changes_nothing() {
        let refusing = || Recorded {
            refuse: Some(Errno::NODEV),
            ..Recorded::default()
        };
        assert_eq!(
            Carried::new(refusing(), "eth0").map(drop),
            Err(Errno::NODEV)
        );
        let mut line = Carried::new(Recorded::default(), "eth0").expect("a unit");
        line.kernel.refuse = Some(Errno::NODEV);
        assert_eq!(
            line.apply(&Fact::Discovered(established(7))),
            [(Step::Connect(established(7)), Errno::NODEV)]
        );
        assert_eq!(line.session(), None);
        assert_eq!(
            line.apply(&Fact::Withdrawn),
            [(Step::Ipv4(NetworkProtocolMode::Drop), Errno::NODEV)]
        );
        assert_eq!(line.ipv4(), NetworkProtocolMode::Drop, "as last set");
        // A session lost while IPv4 passes: the drop the kernel refused is
        // returned, and the session let go all the same.
        let mut lost = Carried::new(Recorded::default(), "eth0").expect("a unit");
        assert_eq!(lost.apply(&Fact::Discovered(established(7))), []);
        assert_eq!(lost.apply(&ipv4()), []);
        assert_eq!(lost.ipv4(), NetworkProtocolMode::Pass);
        lost.kernel.refuse = Some(Errno::NODEV);
        assert_eq!(
            lost.lost(),
            [(Step::Ipv4(NetworkProtocolMode::Drop), Errno::NODEV)]
        );
        assert_eq!(lost.session(), None);
    }

    /// A fact a line's engine may tell.
    fn a_fact() -> impl Strategy<Value = Fact> {
        prop_oneof![
            (1_u16..=4).prop_map(|session| Fact::Discovered(established(session))),
            Just(Fact::Link {
                mru: 1492,
                mtu: 1492
            }),
            Just(ipv4()),
            Just(Fact::Withdrawn),
            Just(ended(None)),
            Just(ended(Some(Duration::ZERO))),
            Just(ended(Some(crate::hosting::LAST_RESTART))),
            Just(Fact::Noted(Notice::LargerPayloadRefused)),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-NET-169, REQ-NET-170. Technique: property.
        /// Oracle: invariant (decision 0145, item 3).
        ///
        /// Whatever a line's engine tells, in whatever order, every Ended
        /// leaves IPv4 dropped and no session connected, IPv4 passes only
        /// by a session connected, and the line keeps the one unit it was
        /// made with -- the network card's index survives every renewal.
        #[test]
        fn every_end_drops_ipv4_and_the_unit_is_never_made_again(
            told in proptest::collection::vec(a_fact(), 0..64),
        ) {
            let mut line = Carried::new(Recorded::default(), "eth0").expect("a unit");
            for fact in told {
                let refused = line.apply(&fact);
                prop_assert!(
                    refused.is_empty()
                        || (matches!(fact, Fact::Ipv4(_) | Fact::Link { .. })
                            && line.session().is_none()),
                    "{:?}", refused
                );
                if line.ipv4() == NetworkProtocolMode::Pass {
                    prop_assert!(line.session().is_some());
                }
                if matches!(fact, Fact::Ended { .. }) {
                    prop_assert_eq!(line.ipv4(), NetworkProtocolMode::Drop);
                    prop_assert!(line.session().is_none());
                }
                prop_assert_eq!(line.kernel.units, 1);
                prop_assert_eq!(line.unit.0, 0);
            }
        }
    }
}

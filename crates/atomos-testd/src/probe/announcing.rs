// SPDX-License-Identifier: Apache-2.0

//! The prober's LLDP agent (IEEE 802.1AB-2016): on the wire of each network
//! it stands on, where a claim asks what the machine holds of its links'
//! neighbours (`neighbour-told`, `neighbour-untold`; roadmap M21.6), a
//! neighbour that tells who it is -- as a switch's port tells it to every
//! card on its segment.
//!
//! Run by the side's listener, in the side's namespace, on its card: the
//! listener is handed [`WORD`] and the network's name beside its ports, and
//! the agent sends its LLDPDU at once and every [`INTERVAL`] after, to the
//! nearest bridge's group address, which no bridge forwards -- so the
//! machine hears it on the card it is wired to that network by, and on no
//! other. It describes itself as the prober on that network
//! ([`crate::neighbours::system_description`]), what the machine's claims look for
//! on the link and on no other.
//!
//! The agent tells and never listens: the machine sends no LLDP (decision
//! 0085), and the prober asks what it heard of the machine's model.

use std::convert::Infallible;
use std::os::fd::OwnedFd;
use std::thread::JoinHandle;
use std::time::Duration;

use atomos_error::said;
use atomos_interface_name::InterfaceName;
use atomos_journal::Priority;
use atomos_syscall::io::{read, retry_on_intr};
use atomos_syscall::net::{self, AddressFamily, SocketAddrLink, SocketType, eth};
use atomos_syscall::time::{
    Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec, timerfd_create,
    timerfd_settime,
};
use atomos_syscall_process::Errno;

/// What a listener is handed, before a network's name, for an agent on its
/// card: `lldp/<network>`.
pub(crate) const WORD: &str = atomos_testd::values::AGENT;

/// The card in a side's namespace: the prober's end of the wire.
pub(super) const CARD: InterfaceName = InterfaceName::new("wire");

/// How often the agent tells, `msgTxInterval` (clause 9.2.5.7: 1 to 3,600
/// s, 30 by default): 5 s, so that an engine started at any time -- the
/// machine booting, a breaker's mend -- hears it within the seconds a
/// claim is given to settle.
pub(crate) const INTERVAL: Duration = Duration::from_secs(5);

/// `msgTxHold` (clause 9.2.5.6: 1 to 100): the time to live it tells is
/// this many intervals and a second, 121 s -- a neighbour held through
/// two dozen lost frames, as a prober slowed by its host loses them.
const HOLD: u16 = 24;

/// The nearest bridge's group address (clause 7.1, Table 7-1).
const NEAREST_BRIDGE: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e];

/// The agents `ports` names started on the side's card, and the ports
/// left for the listener.
///
/// # Errors
///
/// An agent's socket that could not be had.
pub(crate) fn announced(ports: &[String]) -> Result<(Vec<JoinHandle<()>>, Vec<String>), String> {
    started(ports, || opened(&CARD))
}

/// [`announced`], each agent's socket and where its frames go given by
/// `open`.
#[expect(
    clippy::disallowed_methods,
    reason = "the probe's LLDP agents send their frames on a packet socket, the neighbours its claims judge (ci/raw-datagram-senders.tsv)"
)]
fn started(
    ports: &[String],
    open: impl Fn() -> Result<(OwnedFd, SocketAddrLink), Errno>,
) -> Result<(Vec<JoinHandle<()>>, Vec<String>), String> {
    let (agents, ports): (Vec<&String>, Vec<&String>) =
        ports.iter().partition(|written| written.starts_with(WORD));
    let mut running = Vec::new();
    for agent in agents {
        let network = agent[WORD.len()..].to_owned();
        let (socket, to) = open().map_err(|error| {
            format!("the LLDP agent on {network}: its socket: {}", said(&error))
        })?;
        let lldpdu = lldpdu(&network);
        running.push(std::thread::spawn(move || {
            let Err(ended) = told(|| net::sendto(&socket, &lldpdu, &to).map(drop), INTERVAL);
            let ended = format!("the LLDP agent on {network} ended: {}", said(&ended));
            crate::program::say(Priority::Warning, &ended);
        }));
    }
    Ok((running, ports.into_iter().cloned().collect()))
}

/// A packet socket for LLDP's frames on `card`, and the address its frames
/// go to: the card's index asked on a socket any process may make, then the
/// packet socket, which needs `CAP_NET_RAW` -- the prober's where it stands.
fn opened(card: &InterfaceName) -> Result<(OwnedFd, SocketAddrLink), Errno> {
    let asking = net::socket(AddressFamily::INET, SocketType::DGRAM, None)?;
    let index = atomos_syscall_process::netdevice::name_to_index(asking, card)?;
    let link = SocketAddrLink::new(eth::LLDP, index, NEAREST_BRIDGE);
    let socket = net::socket(AddressFamily::PACKET, SocketType::DGRAM, Some(eth::LLDP));
    Ok((socket?, link))
}

/// The frame told by `send` at once and every `interval` after, by a timer
/// of its own, until it cannot be: why.
fn told(
    mut send: impl FnMut() -> Result<(), Errno>,
    interval: Duration,
) -> Result<Infallible, Errno> {
    let every = Timespec {
        tv_sec: i64::try_from(interval.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: i64::from(interval.subsec_nanos()),
    };
    let set = Itimerspec {
        it_interval: every,
        it_value: every,
    };
    let timer = timerfd_create(TimerfdClockId::Monotonic, TimerfdFlags::empty())?;
    timerfd_settime(&timer, TimerfdTimerFlags::empty(), &set)?;
    let mut expired = [0_u8; 8];
    loop {
        send()?;
        retry_on_intr(|| read(&timer, &mut expired))?;
    }
}

/// The LLDPDU the agent on `network` tells (clause 8): its chassis known
/// locally by the network's name, its port by its card's name, its time to
/// live, and its description -- the TLVs, each a type of seven bits and a
/// length of nine, and the end.
pub(crate) fn lldpdu(network: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut tlv = |kind: u16, value: &[u8]| {
        let length = u16::try_from(value.len()).unwrap_or(0) & 0x01ff;
        out.extend_from_slice(&((kind << 9) | length).to_be_bytes());
        out.extend_from_slice(value);
    };
    // Chassis ID, subtype 7: locally assigned.
    tlv(
        1,
        &[&[7][..], format!("prober-{network}").as_bytes()].concat(),
    );
    // Port ID, subtype 5: the interface's name.
    tlv(2, &[&[5][..], CARD.as_bytes()].concat());
    let alive = u16::try_from(INTERVAL.as_secs()).unwrap_or(u16::MAX) * HOLD + 1;
    tlv(3, &alive.to_be_bytes());
    tlv(6, crate::neighbours::system_description(network).as_bytes());
    tlv(0, &[]);
    out
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::time::{Duration, Instant};

    use atomos_interface_name::InterfaceName;
    use atomos_syscall::net::{SocketAddrLink, eth};
    use atomos_syscall_process::Errno;

    use super::{announced, lldpdu, opened, started, told};

    /// Verifies: REQ-NET-809. Technique: specification-based. Oracle: IEEE
    /// 802.1AB-2016 clauses 8.5.2 to 8.5.8 -- each TLV's type and length,
    /// written out by hand.
    #[test]
    fn the_agent_tells_its_chassis_port_time_to_live_and_who_it_is() {
        let told = lldpdu("lan");
        let mut expected = vec![0x02, 11, 7];
        expected.extend_from_slice(b"prober-lan");
        expected.extend_from_slice(&[0x04, 5, 5]);
        expected.extend_from_slice(b"wire");
        expected.extend_from_slice(&[0x06, 2, 0, 121]);
        expected.extend_from_slice(&[0x0c, 17]);
        expected.extend_from_slice(b"the prober on lan");
        expected.extend_from_slice(&[0, 0]);
        assert_eq!(told, expected);
    }

    /// Verifies: REQ-NET-809. Technique: state-transition -- told at once,
    /// again on each expiry, ended by the send that fails. Oracle: the
    /// sends counted against the timer's interval.
    #[test]
    fn the_agent_tells_at_once_and_again_each_interval_until_it_cannot() {
        let sent = Cell::new(0_u32);
        let began = Instant::now();
        let ended = told(
            || {
                sent.set(sent.get() + 1);
                if sent.get() == 3 {
                    Err(Errno::NETDOWN)
                } else {
                    Ok(())
                }
            },
            Duration::from_millis(20),
        );
        assert_eq!((ended, sent.get()), (Err(Errno::NETDOWN), 3));
        assert!(
            began.elapsed() >= Duration::from_millis(40),
            "two intervals waited"
        );
    }

    /// Verifies: REQ-NET-809. Technique: partition -- no agent, an agent
    /// whose socket is had, one whose socket is not. Oracle: the ports
    /// left to the listener, and the agent's end said.
    #[test]
    fn a_listener_starts_an_agent_for_each_network_it_is_handed_and_keeps_its_ports() {
        let ports = [
            "tcp/22".to_owned(),
            "lldp/lan".to_owned(),
            "udp/53".to_owned(),
        ];
        let opening = Cell::new(0);
        let (running, left) = started(&ports, || {
            opening.set(opening.get() + 1);
            // A socket of another family: the first send is refused.
            let (one, _) = std::os::unix::net::UnixDatagram::pair().map_err(|_| Errno::IO)?;
            Ok((one.into(), SocketAddrLink::new(eth::LLDP, 1, [0; 6])))
        })
        .expect("started");
        assert_eq!((running.len(), opening.get()), (1, 1));
        assert_eq!(left, ["tcp/22", "udp/53"]);
        for agent in running {
            agent.join().expect("the agent ended");
        }
        let why = started(&ports, || Err(Errno::PERM)).expect_err("no socket");
        assert!(
            why.starts_with("the LLDP agent on lan: its socket: "),
            "{why}"
        );
        // No agent asked: the ports as they were. One asked where the
        // prober is not: no socket for LLDP on a card named so.
        let (running, left) = announced(&ports[..1]).expect("no agent");
        assert_eq!((running.len(), left.len()), (0, 1));
        assert!(announced(&ports).is_err());
    }

    /// Verifies: REQ-NET-809. Technique: error guessing -- a card that is
    /// not there, and one that is where the test may make no packet socket.
    /// Oracle: netdevice(7) and packet(7).
    #[test]
    fn an_agent_s_socket_is_asked_for_by_its_card_and_needs_the_prober_s_capability() {
        let none = InterfaceName::new("no-such-card");
        assert_eq!(opened(&none).map(drop), Err(Errno::NODEV));
        let looped = opened(&InterfaceName::LOOPBACK).map(drop);
        assert!(matches!(looped, Ok(()) | Err(Errno::PERM)), "{looped:?}");
    }
}

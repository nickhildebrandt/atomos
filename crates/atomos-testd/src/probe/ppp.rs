// SPDX-License-Identifier: Apache-2.0

//! `attach-ppp <card>`: the kernel's PPP driven through atomos-syscall as a
//! PPPoE client drives it after its discovery (decision 0145, roadmap
//! M21.7) -- a session connected on the card, its channel attached to
//! `/dev/ppp` and connected to a new unit, the unit's MRU and network
//! protocols' modes set, a PPP packet written to the channel and one read
//! from it, a data packet each way through the unit and its idle times
//! read before and after -- and every refusal on the way. Run
//! as root in a QEMU test's guest whose kernel has PPP, which a build
//! machine's has not: the test judges what it says.
//!
//! Each step says one line, `<step> ok [<what it gave>]` or `<step> error
//! <errno>`, the number the kernel answered; the frames as hexadecimal.

use std::io::Write as _;
use std::num::NonZeroU16;
use std::os::fd::{AsFd, OwnedFd};
use std::process::ExitCode;

use atomos_interface_name::InterfaceName;
use atomos_syscall::net::filter::{Filter, Instruction};
use atomos_syscall::net::{
    self, AddressFamily, SocketAddrLink, SocketAddrPppoe, SocketType, Waiting, eth,
};
use atomos_syscall::ppp::{self, NetworkProtocol, NetworkProtocolMode};
use atomos_syscall_process::Errno;

use super::heard_within;

/// The number of the session the steps connect.
const SESSION: u16 = 0x1234;

/// The access concentrator's Ethernet address, the prober's own.
const CONCENTRATOR: [u8; 6] = super::hardware::Card::Concentrator.address();

/// A name no card of the prober's namespace has, which the kernel refuses
/// a session's connect on.
const NONE: InterfaceName = InterfaceName::new("atomos-none");

/// An LCP Echo-Request (RFC 1661 5.8), its protocol field first, as a
/// channel's packet is written and read: identifier 1, length 8, magic
/// number nought.
const ECHO_REQUEST: [u8; 10] = [0xc0, 0x21, 0x09, 0x01, 0x00, 0x08, 0, 0, 0, 0];

/// What a step gave, said as its line: `ok`, and what it gave where it
/// gave something worth saying, or the error number.
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn told<T>(step: &str, came: Result<T, Errno>, gave: impl FnOnce(&T) -> String) -> Option<T> {
    match came {
        Ok(value) => {
            let what = gave(&value);
            if what.is_empty() {
                println!("{step} ok");
            } else {
                println!("{step} ok {what}");
            }
            Some(value)
        }
        Err(errno) => {
            println!("{step} error {}", errno.raw_os_error());
            None
        }
    }
}

/// Nothing worth saying beside `ok`.
fn nothing<T>(_: &T) -> String {
    String::new()
}

/// How long a step waits for what the session's other end sends.
const HEARD_WITHIN: std::time::Duration = std::time::Duration::from_secs(30);

/// `attach-ppp CARD`: the steps on `card`, each said; a failure where the
/// card's name is no interface's or a step that every later one needs
/// failed.
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn attach_ppp(card: &str) -> ExitCode {
    let card = match InterfaceName::read(card.as_bytes()) {
        Ok(card) => card,
        Err(error) => {
            println!("card {}", atomos_error::said(&error));
            return ExitCode::FAILURE;
        }
    };
    if attached(&card).is_some() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// The steps on `card`; `None` where one that the rest need failed.
fn attached(card: &InterfaceName) -> Option<()> {
    let lookup = net::socket(AddressFamily::INET, SocketType::DGRAM, None).ok()?;
    let card_index = told(
        "card",
        atomos_syscall_process::netdevice::name_to_index(&lookup, card),
        u32::to_string,
    )?;
    let session = NonZeroU16::new(SESSION)?;
    let address = |card: &InterfaceName| SocketAddrPppoe::new(session, CONCENTRATOR, card);
    let pppox = told(
        "socket",
        net::socket(AddressFamily::PPPOX, SocketType::STREAM, None),
        nothing,
    )?;
    told(
        "channel-unconnected",
        ppp::get_channel(&pppox),
        u32::to_string,
    );
    told(
        "connect-no-card",
        net::connect(&pppox, &address(&NONE)),
        nothing,
    );
    let at = address(card);
    told("connect", net::connect(&pppox, &at), nothing)?;
    told("connect-again", net::connect(&pppox, &at), nothing);
    let index = told("channel", ppp::get_channel(&pppox), u32::to_string)?;
    told(
        "attach-no-channel",
        ppp::attach_channel(index + 1000, Waiting::Returns),
        nothing,
    );
    let channel = told(
        "attach",
        ppp::attach_channel(index, Waiting::Returns),
        nothing,
    )?;
    let unit = told("unit", ppp::new_unit(Waiting::Returns), |unit| {
        unit.number().to_string()
    })?;
    // The unit's interface, `ppp` and its number: a name the reader always
    // takes; were it refused, the step would go unsaid, which the test
    // reads as a failure.
    if let Ok(interface) = InterfaceName::read(format!("ppp{}", unit.number()).as_bytes()) {
        told(
            "interface",
            atomos_syscall_process::netdevice::name_to_index(&lookup, &interface),
            nothing,
        );
    }
    // The unit as a process handed it over takes it: a copy of its
    // descriptor is known by its number, the channel's is no unit.
    told(
        "unit-handed",
        atomos_syscall::io::dup(&unit).and_then(ppp::handed_unit),
        |handed| handed.number().to_string(),
    );
    told(
        "channel-handed",
        atomos_syscall::io::dup(&channel).and_then(ppp::handed_unit),
        nothing,
    );
    told("connect-unit", ppp::connect(&channel, &unit), nothing)?;
    told("connect-unit-again", ppp::connect(&channel, &unit), nothing);
    told("mru", ppp::set_mru(&unit, 1492), nothing);
    told(
        "np-mode-ipv4",
        ppp::set_np_mode(&unit, NetworkProtocol::Ipv4, NetworkProtocolMode::Pass),
        nothing,
    );
    told(
        "np-mode-ipv6",
        ppp::set_np_mode(&unit, NetworkProtocol::Ipv6, NetworkProtocolMode::Drop),
        nothing,
    );
    told("idle-unused", ppp::get_idle(&unit), idle_seconds);
    let wire = frames(card_index)?;
    sent(&channel, &wire);
    // A data packet each way through the unit, then a packet of the
    // channel's arriving: read from the channel, it says the frames sent
    // before it were taken -- the guest has one processor, whose queue of
    // arrived frames the kernel takes in order.
    told(
        "data-written",
        written(&unit, &IPV4_PACKET),
        usize::to_string,
    );
    told(
        "data-injected",
        net::send(&wire, &session_frame(&IPV4_PACKET)),
        usize::to_string,
    );
    received(&channel, &wire);
    tapped(&wire);
    told("idle", ppp::get_idle(&unit), idle_seconds);
    without_capabilities(index);
    Some(())
}

/// Idle times as the step says them: seconds since a data packet was sent,
/// and since one was received, each `never` where none was.
fn idle_seconds(idle: &ppp::Idle) -> String {
    let seconds = |idle: Option<std::time::Duration>| {
        idle.map_or_else(|| "never".to_owned(), |idle| idle.as_secs().to_string())
    };
    format!("{} {}", seconds(idle.sent), seconds(idle.received))
}

/// An IPv4 packet (RFC 791), its PPP protocol field first (RFC 1332): a
/// header alone, from 192.0.2.1 to 192.0.2.2 -- a data packet, which the
/// unit counts, where the channel's LCP is none.
const IPV4_PACKET: [u8; 22] = [
    0x00, 0x21, 0x45, 0x00, 0x00, 0x14, 0, 0, 0, 0, 64, 253, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2,
];

/// `packet` written to `file`, a descriptor of `/dev/ppp`, in one write --
/// one write is one packet --: how many bytes it took.
fn written(file: impl AsFd, packet: &[u8]) -> Result<usize, Errno> {
    let mut file = std::fs::File::from(atomos_syscall::io::dup(file)?);
    file.write(packet)
        .map_err(|error| Errno::from_io_error(&error).unwrap_or(Errno::IO))
}

/// A session frame from the concentrator to the card's own address -- the
/// loopback's, nought -- carrying `packet` (RFC 2516 4): its header, then
/// the packet.
fn session_frame(packet: &[u8]) -> Vec<u8> {
    let length = u16::try_from(packet.len()).unwrap_or(u16::MAX);
    [
        &[0; 6][..],
        &CONCENTRATOR,
        &[0x88, 0x64, 0x11, 0x00],
        &SESSION.to_be_bytes(),
        &length.to_be_bytes(),
        packet,
    ]
    .concat()
}

/// A packet socket on the card of `index` that hears its PPPoE session
/// frames, both ways.
fn frames(index: u32) -> Option<OwnedFd> {
    let everything = Filter::new(&[Instruction::accept()]).ok()?;
    told(
        "session-frames",
        net::packet_socket(
            SocketType::RAW,
            &SocketAddrLink::new(eth::PPP_SES, index, [0; 6]),
            &everything,
            Waiting::Returns,
        ),
        nothing,
    )
}

/// An LCP Echo-Request written to the channel, which leaves by the card as
/// a session frame.
fn sent(channel: &ppp::Channel, wire: &OwnedFd) {
    if told("write", written(channel, &ECHO_REQUEST), usize::to_string).is_some() {
        told("sent", heard_within(wire, HEARD_WITHIN), |frame| {
            atomos_hexadecimal::encode(frame)
        });
    }
}

/// An LCP Echo-Request that arrives by the card from the concentrator in
/// the session, which the channel reads.
fn received(channel: &ppp::Channel, wire: &OwnedFd) {
    told(
        "inject",
        net::send(wire, &session_frame(&ECHO_REQUEST)),
        usize::to_string,
    );
    told("received", heard_within(channel, HEARD_WITHIN), |packet| {
        atomos_hexadecimal::encode(packet)
    });
}

/// The frames the card received of the session after the Echo-Request
/// injected, read from the packet socket that hears them -- each beside
/// the kernel's PPPoE, which handed the same frame's packet to the channel
/// (decision 0145, item 2 as amended 2026-12-30: the engine reads its
/// session's control packets so) --, up to the Echo-Request, which the step
/// says; a few frames at most come before it.
fn tapped(wire: &OwnedFd) {
    let injected = session_frame(&ECHO_REQUEST);
    let heard = (0..8)
        .map(|_| heard_within(wire, HEARD_WITHIN))
        .find(|frame| match frame {
            Ok(frame) => *frame == injected,
            Err(_) => true,
        })
        .unwrap_or(Err(Errno::NOENT));
    told("tapped", heard, |frame| atomos_hexadecimal::encode(frame));
}

/// The calls that need `CAP_NET_ADMIN`, without it: the process's
/// capabilities given up, for good.
fn without_capabilities(index: u32) {
    let dropped = atomos_syscall::thread::give_up_capabilities();
    if told("drop-capabilities", dropped, nothing).is_some() {
        told("unit-unprivileged", ppp::new_unit(Waiting::Blocks), nothing);
        told(
            "attach-unprivileged",
            ppp::attach_channel(index, Waiting::Blocks),
            nothing,
        );
    }
}

#[cfg(test)]
mod tests {
    use std::process::ExitCode;

    /// Verifies: REQ-SYSCALL-4. Technique: partition. Oracle: specification.
    #[test]
    fn a_card_there_is_none_of_ends_the_steps_as_a_failure() {
        // Whether this machine's kernel has PPP or not, a session cannot
        // be connected on a card it has none of: the steps end there.
        let exit = |code: ExitCode| format!("{code:?}");
        assert_eq!(
            exit(super::attach_ppp("atomos-none")),
            exit(ExitCode::FAILURE)
        );
    }
}

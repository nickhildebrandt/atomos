// SPDX-License-Identifier: Apache-2.0

//! The connections the kernel's own client makes during `flood-syns`'
//! flood ([`super::forged`]), each from an address of its own: one made
//! and its first byte written, as a client that speaks first writes its
//! request, and whether the machine handed it on to the server -- heard on
//! a packet socket of their own, which a filter keeps to what comes for
//! them (docs/boot/testd.md: `synproxied`); and the addresses they and
//! the speaking client speak from given to the prober's wire for the
//! while, and taken off again.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::{AsFd, OwnedFd};
use std::time::{Duration, Instant};

use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::net::filter::{Instruction, Size};
use atomos_syscall::net::{AddressFamily, SocketType, Waiting, sockopt};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_testd::segment::{self, Segment};

use super::dhcp::Runner;
use super::forged::PROXY_WINDOW;
use super::handed_until;
use super::speaking::FIRST_BYTE;

/// The filter the socket that hears the flood's connections handed on
/// hears through: a whole TCP segment -- no fragment of one -- for an
/// address from `first` to `last`, those the flood's connections are made
/// from, and nothing else, so that the flood's 20,000 packets a second
/// never fill its buffer before what comes for them. The offsets are the
/// IPv4 header's, which a packet socket of
/// [`packet_receiver`](super::forged::packet_receiver)'s kind hands over
/// first.
pub(super) fn connecting_filter((first, last): (Ipv4Addr, Ipv4Addr)) -> [Instruction; 9] {
    let (first, last) = (u32::from(first), u32::from(last));
    [
        // The destination address: below the first, to the drop, six on;
        // above the last, five on.
        Instruction::load(Size::Word, 16),
        Instruction::jump_if_at_least(first, 0, 6),
        Instruction::jump_if_greater(last, 5, 0),
        // TCP, else to the drop, three on.
        Instruction::load(Size::Byte, 9),
        Instruction::jump_if_equal(u32::from(atomos_packet::protocol::TCP), 0, 3),
        // More fragments to come, or an offset: to the drop, one on.
        Instruction::load(Size::Half, 6),
        Instruction::jump_if_any_set(0x3fff, 1, 0),
        Instruction::accept(),
        Instruction::reject(),
    ]
}

/// The addresses of the flood's connections that `socket` -- its filter
/// keeping what comes for them alone ([`connecting_filter`]) -- heard
/// handed on by `machine` until `until` ([`hand_on`]).
pub(super) fn handed_on_to(
    socket: impl AsFd,
    machine: SocketAddrV4,
    until: Instant,
) -> Result<BTreeSet<Ipv4Addr>, std::io::Error> {
    let mut handed = BTreeSet::new();
    handed_until(socket, until, |packet| {
        if let Some(to) = segment::read(packet)
            .ok()
            .and_then(|segment| hand_on(&segment, machine))
        {
            handed.insert(to);
        }
        false
    })?;
    Ok(handed)
}

/// The address `segment` hands on to the server, where it does: from
/// `machine`, offering a window of more than [`PROXY_WINDOW`] -- a
/// listening socket's SYN-ACK, which answered a SYN below the proxy's
/// threshold itself and is the server; or an acknowledgement alone, neither
/// a SYN nor a reset, the SYN proxy's window update, which tells the client
/// the server's window once the server answered the SYN the proxy sent in
/// its stead. Neither waits on who speaks first on the port -- what is
/// heard is the server's own answer, or the proxy's word that the server
/// answered -- so it holds for every port the flood is sent to; the
/// proxy's own SYN-ACK offers [`PROXY_WINDOW`], or none.
fn hand_on(segment: &Segment, machine: SocketAddrV4) -> Option<Ipv4Addr> {
    let acknowledged = segment.flags & (segment::SYN | segment::RST | segment::ACK);
    let handing = segment.source == machine
        && segment.window > PROXY_WINDOW
        && (segment.is_syn_ack() || acknowledged == segment::ACK);
    handing.then_some(*segment.destination.ip())
}

/// A connection from `from` to `to`, made within `within`, and its first
/// byte written at once, [`FIRST_BYTE`] -- as a client that speaks first
/// writes its request, a TLS client its `ClientHello` and an SSH client its
/// version: where its handshake's last ACK, or the SYN the proxy sends the
/// server in its stead, was lost, that byte carries the proxy's cookie
/// again and is handed on (measurement 0354, section 6). A byte the kernel
/// would not take is passed over: whether the connection was handed on is
/// heard on the wire. None where it was refused or not made in time; an
/// error where no socket could be begun at `from`.
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
)]
pub(super) fn connection(
    from: SocketAddrV4,
    to: SocketAddrV4,
    within: Duration,
) -> Result<Option<OwnedFd>, std::io::Error> {
    let socket = atomos_syscall::net::socket_waiting(
        AddressFamily::INET,
        SocketType::STREAM,
        None,
        Waiting::Returns,
    )?;
    atomos_syscall::net::bind(&socket, &from)?;
    match atomos_syscall::net::connect(&socket, &to) {
        Ok(()) => {}
        Err(Errno::INPROGRESS) => {
            let timeout = Timespec::from(within);
            let mut ready = [PollFd::new(&socket, PollFlags::OUT)];
            let woke = poll(&mut ready, Some(&timeout))?;
            if woke == 0 || sockopt::socket_error(&socket)?.is_some() {
                return Ok(None);
            }
        }
        Err(_) => return Ok(None),
    }
    let _ = atomos_syscall::net::send(&socket, &[FIRST_BYTE]);
    Ok(Some(socket))
}

/// Each of `held`, an address with its prefix, given to the prober's wire
/// in `namespace` or taken off it, as `verb` says (`replace`, `del`), by
/// `runner`, and the first refusal said: a giving ends there, a taking off
/// asks every one all the same.
pub(super) fn holding(
    runner: Runner<'_>,
    namespace: &str,
    held: &[String],
    verb: &str,
) -> Result<(), String> {
    let mut refused = None;
    for address in held {
        let asked = [
            "ip",
            "-n",
            namespace,
            "address",
            verb,
            address.as_str(),
            "dev",
            "wire",
        ];
        if let Err(why) = runner(&asked) {
            refused.get_or_insert(format!("{address}: {why}"));
            if verb == "replace" {
                break;
            }
        }
    }
    refused.map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4};

    use atomos_testd::segment::{self, ACK, RST, SYN};

    use super::super::forged::PROXY_WINDOW;
    use super::super::tests::{answer, datagrams};
    use super::{connecting_filter, hand_on};

    /// The prober's own address on the uplink, and the machine's.
    const OWN: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
    const MACHINE: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 10);

    /// A connection is handed on by the server's own answer -- a listening
    /// socket's SYN-ACK, below the threshold -- or by the SYN proxy's window
    /// update, an acknowledgement alone with the server's window; never by
    /// the proxy's own SYN-ACK of one byte or none, a reset, or what another
    /// sends.
    #[test]
    fn a_connection_is_handed_on_by_the_server_s_answer_or_the_proxy_s_window_update() {
        let machine = SocketAddrV4::new(MACHINE, 443);
        let client = SocketAddrV4::new(Ipv4Addr::new(5, 1, 255, 81), 40_000);
        let read = |packet: Vec<u8>| segment::read(&packet).expect("a segment");
        let to_client = Some(*client.ip());
        assert_eq!(
            hand_on(&read(answer(machine, client, SYN | ACK, 64_240)), machine),
            to_client,
            "a listening socket's SYN-ACK"
        );
        assert_eq!(
            hand_on(
                &read(segment::acknowledgment((machine, client), (8, 2), None)),
                machine
            ),
            to_client,
            "the proxy's window update"
        );
        let elsewhere = SocketAddrV4::new(OWN, 443);
        for (segment, why) in [
            (
                read(answer(machine, client, SYN | ACK, PROXY_WINDOW)),
                "the proxy's SYN-ACK",
            ),
            (
                read(answer(machine, client, SYN | ACK, 0)),
                "its unwritten one",
            ),
            (
                read(answer(machine, client, ACK, PROXY_WINDOW)),
                "a window of one byte",
            ),
            (read(answer(machine, client, RST | ACK, 64_240)), "a reset"),
            (read(answer(elsewhere, client, ACK, 64_240)), "from another"),
            (
                read(segment::acknowledgment((client, machine), (2, 8), None)),
                "the client's own",
            ),
        ] {
            assert_eq!(hand_on(&segment, machine), None, "{why}");
        }
    }

    /// The filter the connections' hand-ons are heard through is one the
    /// kernel takes and locks; what it lets through is the namespace
    /// oracle's to show (`tests/forged.rs`, whose connections are each
    /// handed on through it), as only a packet socket hands it an IPv4
    /// header first.
    #[test]
    fn the_connections_hear_through_a_filter_the_kernel_takes() {
        use atomos_syscall::net::filter::{Filter, attach_and_lock};

        for range in [
            (Ipv4Addr::new(5, 1, 255, 81), Ipv4Addr::new(5, 1, 255, 90)),
            (Ipv4Addr::new(127, 0, 0, 3), Ipv4Addr::new(127, 0, 0, 3)),
        ] {
            let filter = Filter::new(&connecting_filter(range)).expect("a filter");
            let (socket, _) = datagrams();
            assert_eq!(attach_and_lock(&socket, &filter), Ok(()));
        }
    }
}

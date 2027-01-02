// SPDX-License-Identifier: Apache-2.0

//! The connections the kernel's own client makes during `flood-syns`'
//! flood ([`super::forged`]), all begun at once from one address, as
//! people behind an office's or a carrier's one address begin them: each
//! made and its first byte written, as a client that speaks first writes
//! its request, and whether and when the machine handed it on to the
//! server -- heard on a packet socket of their own, which a filter keeps to
//! what comes for them (docs/boot/testd.md: `synproxied`); and the address
//! they share given to the prober's wire for the while, and taken off
//! again.

use std::collections::BTreeMap;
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

/// Linux's least retransmission timeout (`TCP_RTO_MIN`, a fifth of a
/// second): the soonest a client's kernel sends a lost segment again.
const TCP_RTO_MIN: Duration = Duration::from_millis(200);

/// How soon a connection, or the client that speaks first, is to be handed
/// on to the server: within half of [`TCP_RTO_MIN`], so that a hand-on
/// counted at once is one that needed nothing sent again -- not the second
/// a guard's refill takes (decision 0465). A liveness bound in QEMU: what
/// it tells apart is a retransmission, never a speed.
pub(super) const AT_ONCE: Duration = Duration::from_millis(100);

const _: () = assert!(AT_ONCE.as_nanos() * 2 <= TCP_RTO_MIN.as_nanos());

/// The crowd a claim names, `written`: 1 to 256 connections begun at once,
/// as many as one address may have in flight (decision 0465) -- or why it
/// is none.
pub(super) fn crowded(written: &str) -> Result<u32, String> {
    written
        .parse()
        .ok()
        .filter(|crowd| (1..=256).contains(crowd))
        .ok_or_else(|| format!("{written} is no crowd, 1 to 256 connections"))
}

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

/// The ends of the flood's connections that `socket` -- its filter keeping
/// what comes for them alone ([`connecting_filter`]) -- heard handed on by
/// `machine` until `until` ([`hand_on`]), each with when it was first heard
/// so.
pub(super) fn handed_on_to(
    socket: impl AsFd,
    machine: SocketAddrV4,
    until: Instant,
) -> Result<BTreeMap<SocketAddrV4, Instant>, std::io::Error> {
    let mut handed = BTreeMap::new();
    handed_until(socket, until, |packet| {
        if let Some(to) = segment::read(packet)
            .ok()
            .and_then(|segment| hand_on(&segment, machine))
        {
            handed.entry(to).or_insert_with(Instant::now);
        }
        false
    })?;
    Ok(handed)
}

/// The client's end `segment` hands on to the server, where it does: from
/// `machine`, offering a window of more than [`PROXY_WINDOW`] -- a
/// listening socket's SYN-ACK, which answered a SYN below the proxy's
/// threshold itself and is the server; or an acknowledgement alone, neither
/// a SYN nor a reset, the SYN proxy's window update, which tells the client
/// the server's window once the server answered the SYN the proxy sent in
/// its stead. Neither waits on who speaks first on the port -- what is
/// heard is the server's own answer, or the proxy's word that the server
/// answered -- so it holds for every port the flood is sent to; the
/// proxy's own SYN-ACK offers [`PROXY_WINDOW`], or none.
fn hand_on(segment: &Segment, machine: SocketAddrV4) -> Option<SocketAddrV4> {
    let acknowledged = segment.flags & (segment::SYN | segment::RST | segment::ACK);
    let handing = segment.source == machine
        && segment.window > PROXY_WINDOW
        && (segment.is_syn_ack() || acknowledged == segment::ACK);
    handing.then_some(segment.destination)
}

/// Of the connections `made`, each its own end, when it was made and its
/// socket, how many `handed` -- each end the machine handed on, when it
/// was first heard so -- holds as handed on within [`AT_ONCE`] of being
/// made, and how long the slowest it holds at all took: a hand-on heard
/// before its connection's own poll returned took none.
pub(super) fn at_once(
    made: &[Made],
    handed: &BTreeMap<SocketAddrV4, Instant>,
) -> (u32, Option<Duration>) {
    let took: Vec<Duration> = made
        .iter()
        .filter_map(|made| {
            handed
                .get(&made.end)
                .map(|at| at.saturating_duration_since(made.at))
        })
        .collect();
    let within = took.iter().filter(|after| **after <= AT_ONCE).count();
    (
        u32::try_from(within).unwrap_or(u32::MAX),
        took.into_iter().max(),
    )
}

/// A connection of the flood's that was made: its own end, when its
/// connect was seen done, and its socket, kept open until the caller has
/// heard whether it was handed on.
#[derive(Debug)]
pub(super) struct Made {
    /// Its own end, the address and port the machine answers.
    pub(super) end: SocketAddrV4,
    /// When it was seen made.
    pub(super) at: Instant,
    /// Its socket, held open and never read: the connection stays made
    /// while its hand-on is heard.
    pub(super) _held: OwnedFd,
}

/// `count` connections from `from` to `to`, all begun at once -- each
/// socket bound and its connect begun before any is waited on -- and those
/// made within `within`, each seen made as its socket is ready and its
/// first byte written at once, [`FIRST_BYTE`]: as a client that speaks
/// first writes its request, a TLS client its `ClientHello` and an SSH
/// client its version. Where its handshake's last ACK, or the SYN the
/// proxy sends the server in its stead, was lost, that byte carries the
/// proxy's cookie again and is handed on (measurement 0354, section 6). A
/// byte the kernel would not take is passed over: whether the connection
/// was handed on is heard on the wire. One refused or not made in time is
/// none of them; an error where no socket could be begun at `from`.
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
)]
pub(super) fn connected(
    from: Ipv4Addr,
    to: SocketAddrV4,
    (count, within): (u32, Duration),
) -> Result<Vec<Made>, std::io::Error> {
    let mut begun = Vec::new();
    for _ in 0..count {
        let socket = atomos_syscall::net::socket_waiting(
            AddressFamily::INET,
            SocketType::STREAM,
            None,
            Waiting::Returns,
        )?;
        atomos_syscall::net::bind(&socket, &SocketAddrV4::new(from, 0))?;
        let end = SocketAddrV4::try_from(atomos_syscall::net::getsockname(&socket)?)
            .map_err(atomos_syscall::malformed::Unreadable::from)?;
        match atomos_syscall::net::connect(&socket, &to) {
            Ok(()) | Err(Errno::INPROGRESS) => begun.push((end, socket)),
            Err(_) => {}
        }
    }
    let until = Instant::now() + within;
    let mut made = Vec::new();
    while !begun.is_empty() {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        let ready: Vec<bool> = {
            let mut waited: Vec<PollFd<'_>> = begun
                .iter()
                .map(|(_, socket)| PollFd::new(socket, PollFlags::OUT))
                .collect();
            poll(&mut waited, Some(&Timespec::from(left)))?;
            waited
                .iter()
                .map(|waited| !waited.revents().is_empty())
                .collect()
        };
        begun = sorted(begun, &ready, Instant::now(), &mut made)?;
    }
    Ok(made)
}

/// One round of [`connected`]'s waiting: each of `begun` that `ready` says
/// the kernel did not yet answer waits on, and is given back; each it
/// answered without an error is made at `at`, its first byte written, into
/// `made`; each answered with one -- refused -- is none of them.
fn sorted(
    begun: Vec<(SocketAddrV4, OwnedFd)>,
    ready: &[bool],
    at: Instant,
    made: &mut Vec<Made>,
) -> Result<Vec<(SocketAddrV4, OwnedFd)>, std::io::Error> {
    let mut waiting = Vec::new();
    for ((end, socket), ready) in begun.into_iter().zip(ready) {
        if !ready {
            waiting.push((end, socket));
        } else if sockopt::socket_error(&socket)?.is_none() {
            let _ = atomos_syscall::net::send(&socket, &[FIRST_BYTE]);
            made.push(Made {
                end,
                at,
                _held: socket,
            });
        }
    }
    Ok(waiting)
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

/// The first packet `socket` is handed that holds a TCP segment for
/// `watched`, once `then` is done -- waited for until `within` after it --
/// or none. What arrived while `then` ran is read too: the socket was
/// there before it.
pub(super) fn first_for(
    socket: impl AsFd,
    watched: SocketAddrV4,
    within: Duration,
    then: impl FnOnce() -> Result<String, String>,
) -> Result<Option<Vec<u8>>, String> {
    then()?;
    let mut first = None;
    handed_until(socket, Instant::now() + within, |packet| {
        let for_it = segment::read(packet).is_ok_and(|segment| segment.destination == watched);
        if for_it {
            first = Some(packet.to_vec());
        }
        for_it
    })
    .map_err(|error| atomos_error::said(&error))?;
    Ok(first)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::os::fd::OwnedFd;
    use std::time::{Duration, Instant};

    use atomos_testd::segment::{self, ACK, RST, SYN};

    use super::super::forged::PROXY_WINDOW;
    use super::super::tests::{answer, datagrams};
    use super::{AT_ONCE, Made, at_once, connected, connecting_filter, hand_on, sorted};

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
        let to_client = Some(client);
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

    /// Each end the machine hands on is heard once, by when it was first
    /// heard so; what hands nothing on, or comes from another, is passed
    /// over. Technique: scenario. Oracle: [`hand_on`].
    #[test]
    fn a_hand_on_is_heard_by_its_end_at_its_first() {
        let (socket, at) = datagrams();
        let (sender, _) = datagrams();
        let machine = SocketAddrV4::new(MACHINE, 443);
        let shared = Ipv4Addr::new(5, 1, 255, 80);
        let (first, second) = (
            SocketAddrV4::new(shared, 40_000),
            SocketAddrV4::new(shared, 40_001),
        );
        let begun = Instant::now();
        for packet in [
            segment::acknowledgment((machine, first), (8, 2), None),
            answer(machine, second, SYN | ACK, PROXY_WINDOW),
            segment::acknowledgment((machine, first), (9, 2), None),
            b"no packet".to_vec(),
        ] {
            sender.send_to(&packet, at).expect("sent");
        }
        let handed =
            super::handed_on_to(OwnedFd::from(socket), machine, Instant::now() + AT_ONCE * 3)
                .expect("heard");
        assert_eq!(handed.keys().copied().collect::<Vec<_>>(), [first]);
        assert!(handed[&first] >= begun);
    }

    /// Verifies: decision 0465. Technique: boundary -- a hand-on at the
    /// bound, past it, before its connection was seen made, and none.
    /// Oracle: specification (`synproxied`: each connection handed on
    /// within 100 ms of being made).
    #[test]
    fn a_connection_counts_once_handed_on_within_the_bound_and_the_slowest_is_said() {
        let at = Instant::now();
        let end = |port| SocketAddrV4::new(Ipv4Addr::new(5, 1, 255, 80), port);
        let made: Vec<Made> = [40_000, 40_001, 40_002, 40_003]
            .into_iter()
            .map(|port| Made {
                end: end(port),
                at,
                _held: OwnedFd::from(datagrams().0),
            })
            .collect();
        // A microsecond past the bound.
        let past = AT_ONCE + AT_ONCE / 100_000;
        let handed = BTreeMap::from([
            (end(40_000), at + AT_ONCE),
            (end(40_001), at + past),
            // Heard before its own poll returned: none taken.
            (end(40_002), at.checked_sub(AT_ONCE).unwrap_or(at)),
            // An end of none of them, heard within the bound.
            (end(1), at + AT_ONCE),
        ]);
        assert_eq!(at_once(&made, &handed), (2, Some(past)));
        assert_eq!(at_once(&made, &BTreeMap::new()), (0, None));
        assert_eq!(at_once(&[], &handed), (0, None));
    }

    /// Verifies: decision 0465. Technique: boundary -- a connection the
    /// kernel refuses to begin, and a bound already past before any is
    /// waited on. Oracle: specification (`connected`: one refused or not
    /// made in time is none of them).
    #[test]
    fn a_connection_refused_at_its_start_or_past_the_bound_is_none_of_them() {
        // The kernel begins no TCP connection to the broadcast address.
        let broadcast = SocketAddrV4::new(Ipv4Addr::BROADCAST, 9);
        assert_eq!(
            connected(Ipv4Addr::LOCALHOST, broadcast, (2, AT_ONCE))
                .expect("its sockets")
                .len(),
            0
        );
        // A listener that would make them, asked with no time at all.
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let std::net::SocketAddr::V4(listening) = listener.local_addr().expect("its address")
        else {
            panic!("an IPv4 address");
        };
        assert_eq!(
            connected(Ipv4Addr::LOCALHOST, listening, (2, Duration::ZERO))
                .expect("its sockets")
                .len(),
            0
        );
    }

    /// Verifies: decision 0465. Technique: partition -- a socket the kernel
    /// did not answer yet, and one it answered without an error. Oracle:
    /// specification (`connected`: each seen made as its socket is ready,
    /// the rest waited on).
    #[test]
    fn a_round_keeps_the_unanswered_waiting_and_counts_the_answered_once() {
        let end = |port| SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        let at = Instant::now();
        let mut made = Vec::new();
        let waiting = sorted(
            vec![
                (end(40_000), OwnedFd::from(datagrams().0)),
                (end(40_001), OwnedFd::from(datagrams().0)),
            ],
            &[false, true],
            at,
            &mut made,
        )
        .expect("sorted");
        assert_eq!(
            waiting.iter().map(|(end, _)| *end).collect::<Vec<_>>(),
            [end(40_000)]
        );
        assert_eq!(
            made.iter()
                .map(|made| (made.end, made.at))
                .collect::<Vec<_>>(),
            [(end(40_001), at)]
        );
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

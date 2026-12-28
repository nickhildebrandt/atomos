// SPDX-License-Identifier: Apache-2.0

//! The observer of isolation against the kernel's own neighbour table
//! (research network-isolation §6.1, roadmap M5.74): in a user and a
//! network namespace of the test's own, each test's wire a pair of virtual
//! cards (veth(4)), and on the card the observer is told of, neighbours
//! written as the kernel holds them -- every state, the provider's hardware
//! address and a peer's. What the observer reads is the kernel's own dump
//! and its own announcements, through the reader the program uses, without
//! privilege; the test alone writes the table, as the network would.
//!
//! **What the kernel requires.** A process with more than one thread is
//! refused a user namespace (`unshare(2)`), and libtest's harness starts
//! its threads before any test runs: the target is `harness = false`, and
//! its `main` enters the namespace on the one thread there is, then hands
//! the tests to the harness of decision 0104, `atomos-test-harness`. The
//! process's user and group are mapped to themselves alone, so no
//! subordinate ID is asked for (ci/machine-bound.tsv holds no row of it).

use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::OwnedFd;

use atomos_netlink::attributes::Writer;
use atomos_netlink::route::{
    KernelNeighbour, NeighbourMessage, NeighbourState, RouteNetlinkMessage, neighbour_attribute,
};
use atomos_netlink::{Heard, Requests, family, flags};
use atomos_node::isolation::evidence::{self, Change, Findings};
use atomos_node::isolation::kernel::{self, Announcements};
use atomos_node::isolation::program::{Machine, Observer};
use atomos_node::isolation::settings::{Kept, Settings};
use atomos_syscall::net::netlink::SocketAddrNetlink;
use atomos_syscall::net::{RecvFlags, Waiting};
use atomos_syscall_process::thread::UnshareFlags;
use atomos_test_harness::{Failed, Threads, Trial};
use atomos_testkit::timeout::Timeout;

/// The provider's address on every test's network.
const PROVIDER: Ipv4Addr = Ipv4Addr::new(192, 168, 10, 1);

/// The provider's hardware address.
const PROVIDER_HARDWARE: [u8; 6] = [0x02, 0, 0, 0, 0x10, 0x01];

/// A peer's.
const PEER_HARDWARE: [u8; 6] = [0x02, 0, 0, 0, 0x10, 0x17];

/// `NTF_EXT_LEARNED` (`linux/neighbour.h`): a neighbour learned outside
/// the kernel's own discovery.
const LEARNED_OUTSIDE: u8 = 0x10;

/// The number the kernel writes `state` as (`NUD_*`, `linux/neighbour.h`).
fn number(state: NeighbourState) -> u16 {
    match state {
        NeighbourState::None => 0,
        NeighbourState::Incomplete => 0x01,
        NeighbourState::Reachable => 0x02,
        NeighbourState::Stale => 0x04,
        NeighbourState::Delay => 0x08,
        NeighbourState::Probe => 0x10,
        NeighbourState::Failed => 0x20,
        NeighbourState::NoArp => 0x40,
        NeighbourState::Permanent => 0x80,
        NeighbourState::Other(number) => number,
    }
}

/// The kernel of the namespace, asked over route netlink, each request's
/// acknowledgement read by the one reading of netlink (decision 0312).
struct Rtnetlink {
    socket: OwnedFd,
    requests: Requests,
}

impl Rtnetlink {
    fn new() -> Result<Self, String> {
        let socket = atomos_syscall::net::netlink::socket(
            atomos_syscall::net::netlink::ROUTE,
            Waiting::Blocks,
        )
        .map_err(|errno| format!("a route netlink socket: {}", atomos_error::said(&errno)))?;
        Ok(Self {
            socket,
            requests: Requests::default(),
        })
    }

    /// `message` asked with `flags`, and its acknowledgement read: the
    /// kernel's refusal said as `what`'s.
    #[expect(
        clippy::disallowed_methods,
        reason = "its tests set and take away neighbours in their namespace over route netlink, a netlink request (ci/raw-datagram-senders.tsv)"
    )]
    fn requested(
        &mut self,
        message: &RouteNetlinkMessage,
        asked: u16,
        what: &str,
    ) -> Result<(), String> {
        let request = self.requests.framed(message, flags::ACKNOWLEDGE | asked);
        atomos_syscall::net::sendto(&self.socket, request.bytes(), &SocketAddrNetlink::new(0, 0))
            .map_err(|errno| format!("{what}: {}", atomos_error::said(&errno)))?;
        let mut answer = request.answer();
        let mut heard = vec![0; 8192];
        loop {
            let (size, _) = atomos_syscall::net::recv(&self.socket, &mut heard, RecvFlags::empty())
                .map_err(|errno| format!("{what}: {}", atomos_error::said(&errno)))?;
            match answer.read(&heard[..size], |_: RouteNetlinkMessage| {}) {
                Ok(Heard::Acknowledged) => return Ok(()),
                Ok(_) => {}
                Err(error) => return Err(format!("{what}: {}", atomos_error::said(&error))),
            }
        }
    }
}

/// The process given a user and a network namespace of its own, its user
/// and group mapped to themselves: what a process with one thread may --
/// and IPv6 off on every card made in it, so that its neighbour table holds
/// what the tests write alone: a card that is up and has a carrier ([`wire`])
/// otherwise holds an entry for each IPv6 multicast group it sends to
/// (seen on a build VM as 201 of the 200 neighbours written dumped).
fn entered() -> Result<(), String> {
    let (user, group) = (
        atomos_syscall::process::geteuid().as_raw(),
        atomos_syscall::process::getegid().as_raw(),
    );
    atomos_syscall_process::thread::unshare(UnshareFlags::NEWUSER | UnshareFlags::NEWNET).map_err(
        |errno| {
            format!(
                "a user and a network namespace: {}",
                atomos_error::said(&errno)
            )
        },
    )?;
    for (file, written) in [
        ("/proc/self/setgroups", "deny".to_owned()),
        ("/proc/self/uid_map", format!("{user} {user} 1")),
        ("/proc/self/gid_map", format!("{group} {group} 1")),
        (
            "/proc/sys/net/ipv6/conf/default/disable_ipv6",
            "1".to_owned(),
        ),
    ] {
        std::fs::write(file, written)
            .map_err(|error| format!("{file}: {}", atomos_error::said(&error)))?;
    }
    Ok(())
}

/// A wire of the test's own: the card `name` and its other end,
/// `<name>-p`, both up, the other end first; the card's index.
///
/// Both ends up, so that the card has a carrier from the moment it is up:
/// the kernel tells a card's link state late, at most once a second for
/// the whole host (linkwatch), and a card that is up without a carrier when
/// that word comes loses every neighbour it holds (`NETDEV_CHANGE`,
/// `neigh_carrier_down`) -- seen on a build VM as 33 of the 200 neighbours
/// written dumped, in 4 of 1,000 runs, while the card's other end was down.
fn wire(name: &str) -> Result<u32, String> {
    let other = format!("{name}-p");
    atomos_testkit::card::wire(name, &other).map_err(|error| atomos_error::said(&error))?;
    for end in [other.as_str(), name] {
        atomos_testkit::card::up(end).map_err(|error| atomos_error::said(&error))?;
    }
    kernel::link(name)
        .map_err(|error| atomos_error::said(&error))?
        .ok_or_else(|| format!("{name} is not there"))
}

/// The attributes of a neighbour at `address`, under `hardware` where it
/// has one.
fn attributes(address: Ipv4Addr, hardware: Option<[u8; 6]>) -> Result<Vec<u8>, String> {
    let mut writer = Writer::new();
    writer.address(neighbour_attribute::DESTINATION, IpAddr::V4(address));
    if let Some(hardware) = hardware {
        writer.put(neighbour_attribute::LINK_LAYER_ADDRESS, &hardware);
    }
    writer
        .bytes()
        .map(atomos_netlink::Buffer::into_vec)
        .map_err(|error| format!("{address}: {}", atomos_error::said(&error)))
}

/// `address` written on the card `link` in `state`, under `hardware`
/// where it has one -- marked learned outside the kernel's neighbour
/// discovery (`NTF_EXT_LEARNED`), which the rule never reads. The kernel's
/// table of IPv4 neighbours is one for every namespace of the host, its
/// limits too (`gc_thresh2` 512, `gc_thresh3` 1,024): while other tests
/// fill it, the kernel collects an entry it counts at once (forced
/// collection) and refuses new ones (`ENOBUFS`) -- seen on a build VM,
/// whose `forced_gc_runs` rose from none to thousands while these tests
/// ran one after another, a third of the runs failing. An entry learned
/// outside is neither counted nor collected, so the test's table is what
/// it wrote, and its 200 neighbours crowd no other test's out.
fn neighbour_written(
    link: u32,
    address: Ipv4Addr,
    hardware: Option<[u8; 6]>,
    state: NeighbourState,
) -> Result<(), String> {
    let message = NeighbourMessage {
        family: family::INET,
        index: link,
        state: number(state),
        flags: LEARNED_OUTSIDE,
        attributes: attributes(address, hardware)?,
        ..NeighbourMessage::default()
    };
    Rtnetlink::new()?.requested(
        &RouteNetlinkMessage::NewNeighbour(message),
        flags::CREATE | flags::REPLACE,
        &format!("{address} written {state:?}"),
    )
}

/// `address` taken off the card `link`.
fn removed(link: u32, address: Ipv4Addr) -> Result<(), String> {
    let message = NeighbourMessage {
        family: family::INET,
        index: link,
        attributes: attributes(address, None)?,
        ..NeighbourMessage::default()
    };
    Rtnetlink::new()?.requested(
        &RouteNetlinkMessage::DeleteNeighbour(message),
        0,
        &format!("{address} removed"),
    )
}

/// The network `name` kept apart, its provider at [`PROVIDER`].
fn kept(name: &str) -> Kept {
    Kept {
        network: name.to_owned(),
        answers: Vec::new(),
        providers: vec![IpAddr::V4(PROVIDER)],
    }
}

/// The kernel's table now, as the observer reads it.
fn table() -> Result<Vec<KernelNeighbour>, String> {
    kernel::neighbours().map_err(|error| atomos_error::said(&error))
}

/// Verifies: §6.1's evidence rule over the kernel's own entries, each
/// state the kernel takes a neighbour written in, under a peer's hardware
/// address: a leak exactly where the state is one a frame of the peer's
/// puts it in -- and an entry the kernel holds incomplete or failed dumped
/// without a hardware address, even one written with it, as the kernel
/// dumps one for a valid state alone (`NUD_VALID`): so no entry in either
/// state can prove a leak whatever the rule says of its state, and the rule's
/// states are told apart here where the kernel holds an address (permanent,
/// noarp against the four confirmed ones) and by the unit partition of
/// every state ([`evidence::confirmed`]) for the rest. Technique: partition
/// over the kernel's states. Oracle: §6.1 and RFC 4861 §7.3.2.
fn every_state_the_kernel_holds_is_judged_as_the_rule_says() -> Result<(), Failed> {
    let link = wire("states")?;
    neighbour_written(
        link,
        PROVIDER,
        Some(PROVIDER_HARDWARE),
        NeighbourState::Reachable,
    )?;
    let peer = Ipv4Addr::new(192, 168, 10, 23);
    let network = kept("states");
    for (state, leaks) in [
        (NeighbourState::Permanent, false),
        (NeighbourState::NoArp, false),
        (NeighbourState::Failed, false),
        (NeighbourState::Incomplete, false),
        (NeighbourState::Stale, true),
        (NeighbourState::Reachable, true),
        (NeighbourState::Delay, true),
        (NeighbourState::Probe, true),
    ] {
        let hardware = (state != NeighbourState::Incomplete).then_some(PEER_HARDWARE);
        neighbour_written(link, peer, hardware, state)?;
        let now = table()?;
        let entry = now
            .iter()
            .find(|neighbour| neighbour.link == link && neighbour.address == IpAddr::V4(peer));
        let held = entry.map(|neighbour| neighbour.state);
        let unresolved = matches!(state, NeighbourState::Incomplete | NeighbourState::Failed);
        if unresolved && entry.is_some_and(|neighbour| neighbour.link_layer.is_some()) {
            return Err(format!("written {state:?}, held {held:?} with a hardware address").into());
        }
        let found = evidence::leak(&network, link, &now);
        if found.leak().is_some() != leaks {
            return Err(format!(
                "written {state:?}, held {held:?}: a leak {}expected, found {found:?}",
                if leaks { "" } else { "not " }
            )
            .into());
        }
        removed(link, peer)?;
    }
    Ok(())
}

/// Verifies: a change of the table is announced to a process without
/// privilege, and wakes its wait. Technique: state transition (nothing,
/// then a neighbour written). Oracle: rtnetlink(7), `RTNLGRP_NEIGH`.
fn a_neighbour_written_is_announced_to_the_observer() -> Result<(), Failed> {
    let link = wire("heard")?;
    let announcements = Announcements::joined().map_err(|error| atomos_error::said(&error))?;
    neighbour_written(
        link,
        Ipv4Addr::new(192, 168, 10, 30),
        Some(PEER_HARDWARE),
        NeighbourState::Stale,
    )?;
    let bound = Timeout::Answer.duration();
    let woken = announcements
        .waited(bound)
        .map_err(|error| atomos_error::said(&error))?;
    if !woken {
        return Err(format!(
            "no announcement of the neighbour written within {} seconds",
            bound.as_secs()
        )
        .into());
    }
    Ok(())
}

/// Verifies: a flood of changes wakes every wait until it is read away,
/// each wait reading a bounded part of it, and the wait after it says
/// nothing changed; and the table it leaves is dumped whole. Technique:
/// boundary (more announcements than one wait reads). Oracle: the wait's contract -- a round follows each part of a
/// flood, none is lost, and a quiet table is quiet.
fn a_flood_of_announcements_is_read_away_over_several_waits() -> Result<(), Failed> {
    let link = wire("flood")?;
    let announcements = Announcements::joined().map_err(|error| atomos_error::said(&error))?;
    let written: u8 = 200;
    for last in 1..=written {
        neighbour_written(
            link,
            Ipv4Addr::new(192, 168, 20, last),
            Some([2, 0, 0, 0, 20, last]),
            NeighbourState::Stale,
        )?;
    }
    let mut woken = 0_u32;
    while announcements
        .waited(std::time::Duration::ZERO)
        .map_err(|error| atomos_error::said(&error))?
    {
        woken += 1;
        if woken > u32::from(written) {
            return Err(format!("still woken after {woken} waits").into());
        }
    }
    if woken < 2 {
        return Err(format!(
            "{written} neighbours written woke {woken} wait(s), where one wait reads a part"
        )
        .into());
    }
    // And a table that many hold is dumped whole, over the several
    // datagrams the kernel fills.
    let table = kernel::neighbours().map_err(|error| atomos_error::said(&error))?;
    let held = table
        .iter()
        .filter(|neighbour| neighbour.link == link)
        .count();
    if held != usize::from(written) {
        return Err(format!("{held} of the {written} neighbours written dumped").into());
    }
    Ok(())
}

/// Verifies: the observer over the kernel raises the leak once a peer's
/// frame is in the table, says it as the catalogue's entry, and clears it
/// once the peer is gone; nothing before the provider is resolved.
/// Technique: state transition over four rounds. Oracle: §6.1's raise and
/// clear, decision 0256's catalogue.
fn the_observer_raises_and_clears_over_the_kernel_s_table() -> Result<(), Failed> {
    let link = wire("rounds")?;
    let peer = Ipv4Addr::new(192, 168, 10, 40);
    let mut machine = Machine::joined().map_err(|error| atomos_error::said(&error))?;
    let mut observer = Observer::new(
        Settings {
            networks: vec![kept("rounds")],
        },
        "files".to_owned(),
    );
    let mut out: Vec<u8> = Vec::new();
    // A peer seen before the provider is resolved: nothing is judged.
    neighbour_written(link, peer, Some(PEER_HARDWARE), NeighbourState::Stale)?;
    observer
        .round(&mut machine, &mut out)
        .map_err(|error| atomos_error::said(&error))?;
    if !out.is_empty() {
        return Err(format!(
            "said before the provider was resolved: {}",
            String::from_utf8_lossy(&out)
        )
        .into());
    }
    neighbour_written(
        link,
        PROVIDER,
        Some(PROVIDER_HARDWARE),
        NeighbourState::Reachable,
    )?;
    observer
        .round(&mut machine, &mut out)
        .map_err(|error| atomos_error::said(&error))?;
    removed(link, peer)?;
    observer
        .round(&mut machine, &mut out)
        .map_err(|error| atomos_error::said(&error))?;
    let said = String::from_utf8_lossy(&out).into_owned();
    let expected = "<4>[isolation-leak] atomos-node: isolation-leak/rounds: 192.168.10.40 \
                    (02:00:00:00:10:17) reaches files directly on rounds, past its provider \
                    (02:00:00:00:10:01): the switch or access point between them does not keep \
                    its ports apart\n<5>[isolation-leak-cleared] atomos-node: \
                    isolation-leak/rounds cleared: no neighbour on rounds reaches files directly \
                    any more\n";
    if said != expected {
        return Err(format!("said:\n{said}\nexpected:\n{expected}").into());
    }
    if observer.open().count() != 0 {
        return Err("a finding left open".into());
    }
    // And the findings' own moves agree with the kernel's table.
    let mut findings = Findings::default();
    let changes = findings.moved(evidence::leaks(&[(&kept("rounds"), Some(link))], &table()?));
    if changes
        .iter()
        .any(|change| matches!(change, Change::Raised { .. }))
    {
        return Err(format!("raised with the peer gone: {changes:?}").into());
    }
    Ok(())
}

/// A test's body.
type Body = fn() -> Result<(), Failed>;

fn main() -> std::process::ExitCode {
    // The tests run on this thread: the namespaces are the process's.
    atomos_test_harness::main(Threads::Main, |arguments| {
        let entered = if arguments.lists() { Ok(()) } else { entered() };
        let tests: [(&str, Body); 4] = [
            (
                "every_state_the_kernel_holds_is_judged_as_the_rule_says",
                every_state_the_kernel_holds_is_judged_as_the_rule_says,
            ),
            (
                "a_neighbour_written_is_announced_to_the_observer",
                a_neighbour_written_is_announced_to_the_observer,
            ),
            (
                "a_flood_of_announcements_is_read_away_over_several_waits",
                a_flood_of_announcements_is_read_away_over_several_waits,
            ),
            (
                "the_observer_raises_and_clears_over_the_kernel_s_table",
                the_observer_raises_and_clears_over_the_kernel_s_table,
            ),
        ];
        tests
            .into_iter()
            .map(|(name, body)| {
                let entered = entered.clone();
                Trial::test(name, move || {
                    entered.map_err(|why| Failed::from(format!("the test's network: {why}")))?;
                    body()
                })
            })
            .collect()
    })
}

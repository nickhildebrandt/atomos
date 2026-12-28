// SPDX-License-Identifier: Apache-2.0

//! A kiosk of the lobby in a world the test serves (CONTRIBUTING §7,
//! roadmap M0.458, the first step of M0.118). Its office, the network the
//! internet is behind, is a wire to the prober, which stands as the world
//! there ([`the_world`]): it hands the kiosk its address, answers its names
//! from the world's zone and serves the project's time servers over NTS at
//! their addresses, certified by the test world's authority, which only a
//! test image trusts. Its intranet ([`INTRANET`]), a network the internet
//! is not behind, is on QEMU's user network, where the test's host serves
//! the pages and root logs in by a port QEMU forwards. That network is to
//! carry the test's own and nothing else: every frame of the kiosk's card
//! there is captured, and the test holds that each packet the kiosk sent
//! there was a conversation of the test's with the host
//! ([`sent_to_the_host_alone`]) -- for what a guest sends QEMU's user
//! network for anything else, QEMU sends on from this host: to its
//! resolver, to its network, or beyond. The check reads IPv4 alone, and
//! holds so because the tests start QEMU's user network without IPv6
//! (`user,ipv6=off`, `atomos_qemu`'s arguments): were IPv6 on, a packet of
//! it would leave unseen.

#![expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::{Path, PathBuf};

use atomos_config::expectations::traffic::{self, Sent};
use atomos_config::schema::firewall::Protocol;
use atomos_hardware_address::HardwareAddress;
use atomos_qemu::machine::{self, Capture, Card, Display, Network};
use atomos_testkit::qemu::{
    Machine, NETWORK_CARD, asked, booted_from, card, described_with_a_harness_line, enclosing,
};
use atomos_testkit::served::THE_HOST;

use super::building::enrolled_firmware;
use super::prober::{standing, the_prober_built, the_world, the_world_s_wire};
use crate::common::fixtures::INTRANET;

/// The lobby's network the internet is behind, which the kiosk goes out by.
const OFFICE: &str = "office";

/// The kiosk's card on its intranet, beside [`NETWORK_CARD`], its office's.
const INTRANET_CARD: &str = "52:54:00:12:34:57";

/// The prober's card at the other end of the office's wire.
const WORLD_CARD: &str = "52:54:00:12:35:56";

/// The settings a kiosk of the lobby is built with: its office bound to
/// [`NETWORK_CARD`] and its intranet to [`INTRANET_CARD`], each untagged.
pub(crate) fn settings() -> String {
    format!(
        "hostname: kiosk01\nnetworks:\n  - network: {OFFICE}\n    socket: {NETWORK_CARD}\n    \
         tagged: false\n  - network: {INTRANET}\n    socket: {INTRANET_CARD}\n    tagged: false\n"
    )
}

/// `build` run while the prober is built in `world_at`
/// ([`the_prober_built`]), both at once: what `build` answers.
pub(crate) fn built_beside_its_world<T: Send>(
    world_at: &Path,
    build: impl FnOnce() -> T + Send,
) -> T {
    std::thread::scope(|both| {
        let world = both.spawn(|| the_prober_built(world_at));
        let answered = build();
        world.join().expect("the prober built");
        answered
    })
}

/// The world of the kiosk whose file is `kiosk` ([`the_world`] on its
/// office), started in `world_at` and standing on its wire ([`standing`]).
pub(crate) fn the_world_standing(world_at: &Path, kiosk: &Path) -> Machine {
    standing(world_at, &the_world(world_at, kiosk, (OFFICE, WORLD_CARD)))
}

/// The kiosk built in `at`, started from `disk` with `display` on the
/// firmware that enrols its keys: its intranet on `intranet` -- QEMU's user
/// network, with what it forwards -- every frame of that card captured, and
/// its office on the wire of the world in `world_at`
/// ([`the_world_standing`]). The intranet's card first, so that a port QEMU
/// cannot forward fails its start before it reaches the world's wire. Its
/// daemon's line beside them, which a readout asks on ([`asked`]). Started
/// where both directories are.
pub(crate) fn the_kiosk_started(
    (at, world_at): (&Path, &Path),
    disk: &Path,
    display: Display,
    intranet: Network,
) -> Machine {
    let described = machine::Machine {
        disks: vec![booted_from(disk)],
        cards: vec![
            Card {
                capture: Some(Capture {
                    file: the_intranet_s_capture(at),
                    length: traffic::KEPT,
                }),
                ..card(INTRANET_CARD, None, intranet)
            },
            card(NETWORK_CARD, None, the_world_s_wire(world_at)),
        ],
        display,
        ports: vec![asked(at)],
        directory: enclosing(&[at, world_at]),
        // An installation's, whose console is its screen.
        ..described_with_a_harness_line(at)
    };
    Machine::start(&enrolled_firmware(&at.join("keys"), at), at, &described)
}

/// Where the frames of the intranet's card of the kiosk in `at` are kept.
fn the_intranet_s_capture(at: &Path) -> PathBuf {
    at.join("intranet.pcap")
}

/// The conversations of the test's own on a kiosk's intranet: the ports the
/// test's servers listen at on the host, which the kiosk asks, and the
/// kiosk's own ports QEMU forwards a port of the host's to, which it
/// answers from.
#[derive(Debug, Clone, Copy)]
pub(crate) struct OfTheTest<'ports> {
    /// The ports the test's servers listen at.
    pub(crate) served: &'ports [u16],
    /// The kiosk's ports QEMU forwards to.
    pub(crate) forwarded: &'ports [u16],
}

impl OfTheTest<'_> {
    /// Whether `one` is of the test's own: TCP, to the host, to a port a
    /// server of the test's listens at or from a port forwarded.
    fn holds(&self, one: &Sent) -> bool {
        one.to == THE_HOST
            && matches!(
                one.ports,
                Some((Protocol::Tcp, from, to))
                    if self.served.contains(&to) || self.forwarded.contains(&from)
            )
    }

    /// Whether `sent` is the test's own and nothing else, and something:
    /// a card that sent nothing proves no capture was read.
    fn holds_all(&self, sent: &[Sent]) -> bool {
        !sent.is_empty() && sent.iter().all(|one| self.holds(one))
    }
}

/// That the kiosk in `at` ([`the_kiosk_started`]) sent on its intranet the
/// test's own and nothing else, as the capture of its card there shows:
/// every packet a conversation `of_the_test` with the host, and some there
/// -- what it asked of the world, the world on its office's wire answered.
/// What it sent is said, each kind once, and every frame stays in the
/// capture beside the machine's other files for whoever reads a failure.
/// Of IPv4 alone, which [`traffic::sent`] reads: it holds because
/// `atomos_qemu` starts every user network without IPv6 (`user,ipv6=off`),
/// so nothing of IPv6 there reaches beyond QEMU.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
pub(crate) fn sent_to_the_host_alone(at: &Path, of_the_test: OfTheTest<'_>) {
    let file = the_intranet_s_capture(at);
    let read = traffic::read(&std::fs::read(&file).expect("the intranet's capture"))
        .unwrap_or_else(|why| panic!("{}: {why}", file.display()));
    let card = HardwareAddress::read_lower_case(INTRANET_CARD).expect("a test's card");
    let sent = traffic::sent(&read, card);
    eprintln!("the kiosk sent on its intranet, each kind once: {sent:?}");
    assert!(
        of_the_test.holds_all(&sent),
        "the kiosk sent on QEMU's user network what is not the test's own with the host \
         ({of_the_test:?}), which QEMU sends on from this host: {sent:?}; every frame is in {}",
        file.display()
    );
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use atomos_config::expectations::traffic::Sent;
    use atomos_config::schema::firewall::Protocol;
    use atomos_testkit::served::THE_HOST;

    use super::OfTheTest;

    /// QEMU's user network's name server, which asks the host's resolver.
    const QEMU_S_RESOLVER: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 3);

    /// A test that serves a page at 8080 and forwards SSH to the kiosk's 22.
    const OF_THE_TEST: OfTheTest<'static> = OfTheTest {
        served: &[8080],
        forwarded: &[22],
    };

    /// A packet to `to`, of `protocol` from port `from` to port `port`.
    fn sent(to: Ipv4Addr, protocol: Protocol, (from, port): (u16, u16)) -> Sent {
        Sent {
            to,
            ports: Some((protocol, from, port)),
        }
    }

    #[test]
    fn the_test_s_own_is_tcp_with_the_host_to_a_port_served_or_from_one_forwarded() {
        // Class: P.
        // Technique: decision table of address, protocol and port, each
        // condition broken alone (oracle: what QEMU's user network sends
        // on from the host -- its resolver, the host's other ports, every
        // other address -- written out here).
        let asked = sent(THE_HOST, Protocol::Tcp, (51434, 8080));
        let answered = sent(THE_HOST, Protocol::Tcp, (22, 53732));
        assert!(OF_THE_TEST.holds(&asked));
        assert!(OF_THE_TEST.holds(&answered));
        for (beside, why) in [
            (
                sent(THE_HOST, Protocol::Udp, (51434, 8080)),
                "UDP to a port served",
            ),
            (
                sent(THE_HOST, Protocol::Tcp, (51434, 9090)),
                "TCP to a port of the host nothing of the test's listens at",
            ),
            (
                sent(THE_HOST, Protocol::Tcp, (51434, 22)),
                "TCP to the host's port of the number forwarded",
            ),
            (
                sent(QEMU_S_RESOLVER, Protocol::Tcp, (51434, 8080)),
                "TCP to the resolver, at a port served",
            ),
            (
                sent(QEMU_S_RESOLVER, Protocol::Tcp, (22, 53732)),
                "TCP to the resolver, from a port forwarded",
            ),
            (
                sent(QEMU_S_RESOLVER, Protocol::Udp, (41000, 53)),
                "a name asked of QEMU's resolver",
            ),
            (
                Sent {
                    to: THE_HOST,
                    ports: None,
                },
                "ICMP, or a packet whose transport was not read, to the host",
            ),
        ] {
            assert!(!OF_THE_TEST.holds(&beside), "{why}: {beside:?}");
            assert!(
                !OF_THE_TEST.holds_all(&[asked, beside, answered]),
                "{why}, among the test's own"
            );
        }
        assert!(OF_THE_TEST.holds_all(&[asked, answered]));
        // Nothing sent is no proof: no capture was read.
        assert!(!OF_THE_TEST.holds_all(&[]));
    }
}

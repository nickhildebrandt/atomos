// SPDX-License-Identifier: Apache-2.0

//! The names a router answers on a network it runs -- of another machine of
//! its project (round 15), and those its operator's own tests ask (Q-186) --
//! broken as a client on that network asks them: from the network's own
//! view of the resolver, which answers it first.

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, workspace};

use crate::acceptance::atomos_test::{image_at_most, prober};
use crate::common::fixtures::edited;
use crate::{
    FIREWALL_ANSWERS, NEIGHBOURS, PASSPHRASE, atomos_test_told, broken_and_mended, with_its_vault,
};

/// The memory the machine that runs the project's Management Plane is
/// given: the plane's floor, which its image carries and `atomos test`
/// raises it to (Q-513).
const THE_PLANE_S: std::num::NonZeroU64 = crate::acceptance::atomos_test::PLANE;

/// The address the desk is written at on `lan`, outside the range the
/// router hands out (`dhcp: 192.168.30.100-192.168.30.200`).
const DESK: &str = "192.168.30.5";

/// The operator's tests of the router's names, asked from `lan`: the desk's
/// whole name, which `lan`'s view holds, to resolve; its short name, held,
/// not to be at another address; and a name of the world's, held by no
/// view, which the router with no way out refuses (Q-268), not to resolve.
const OPERATOR_S: &str = "\ntests:\n  - name: the-desk-is-found\n    resolves: \
                          desk.home.arpa\n    from: lan\n  - name: the-desk-is-not-elsewhere\n    \
                          resolves: desk\n    address: 192.168.30.9\n    from: lan\n    holds: \
                          false\n  - name: the-world-is-not-found\n    resolves: www.example.org\n    \
                          from: lan\n    holds: false\n";

/// Requirement: round 15, Q-186 and Q-230 -- a router answers each name of a
/// machine of its project with an address of its own on a network it runs,
/// asked from that network, and its operator's tests of names as they say;
/// and every claim it makes fails while it is broken, and holds again once
/// mended. Technique: scenario -- the neighbours' project with the desk at
/// an address of its own and the router given its operator's tests of
/// names, held by `lan`'s view or not, to resolve or not; the router tested
/// by `atomos test`, the desk beside it and the prober asking from `lan`,
/// every claim of the router broken in turn. Oracle: `atomos test`'s
/// breaking run -- both of the desk's names, by itself and whole under the
/// instance's domain, and each of the operator's tests, failed as the
/// prober asked them from `lan` while each was broken and held again once
/// mended, and no claim of the router held while it was broken. Why each
/// failed -- a resolver's `NXDOMAIN`, or the one address it was told, never
/// a silence while it restarted -- is the oracle's
/// (`the_names_a_router_answers_fail_from_the_network_while_their_breakers_hold`,
/// atomos-modules), where Unbound is asked as the prober asks it.
#[test]
fn the_names_a_router_answers_fail_from_its_network_while_broken() {
    // The router, which runs the plane, the desk beside it, held to no
    // floor, and the prober: each boot of the router.
    let _machines = qemu::declared(
        Machines::of(1, THE_PLANE_S, Display::OF_A_MACHINE)
            .and(Machines::of(1, image_at_most(), Display::OF_A_MACHINE))
            .and(prober()),
    );
    let at = workspace();
    let project = with_its_vault(
        NEIGHBOURS,
        &[
            "atomos.project.yaml",
            "router.atomos.yaml",
            "desk.atomos.yaml",
        ],
        &at.join("neighbours"),
    );
    let desk = project.join("desk.atomos.yaml");
    let written = std::fs::read_to_string(&desk).expect("the desk's file");
    std::fs::write(
        &desk,
        edited(
            &written,
            "    address: dhcp\n",
            &format!("    address: {DESK}\n"),
        ),
    )
    .expect("the desk at an address of its own");
    let router = project.join("router.atomos.yaml");
    let written = std::fs::read_to_string(&router).expect("the router's file");
    std::fs::write(&router, format!("{written}{OPERATOR_S}"))
        .expect("the router given its operator's tests of names");
    let (said, passed) = atomos_test_told(
        &router,
        &at,
        &[
            "--yes",
            "--leave-out",
            "disturbing",
            "--unbroken",
            FIREWALL_ANSWERS,
        ],
        &[PASSPHRASE],
    );
    assert!(passed, "the router's claims did not all hold:\n{said}");
    broken_and_mended(
        &said,
        &[
            "networks:answers/lan/desk",
            "networks:answers/lan/desk.home.arpa",
            "tests:the-desk-is-found",
            "tests:the-desk-is-not-elsewhere",
            "tests:the-world-is-not-found",
        ],
    );
}

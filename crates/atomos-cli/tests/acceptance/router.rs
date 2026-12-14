// SPDX-License-Identifier: Apache-2.0

//! A router that serves its network to a machine on it, its cables pulled
//! and put back.

use std::path::Path;
use std::time::Duration;

use atomos_testkit::qemu::{Machine, plain};
use atomos_testkit::timeout::Timeout;

use super::booted::{every_claim_it_makes_about_itself, reported, tail};
use super::building::{built, built_answering};
use super::kept::vault_secret;
use super::projects::with_its_vault;
use super::vaulted::PASSPHRASE;

/// The project of a router and a client (round 15): `router`, a virtual
/// machine that joins the host's network on one card and runs `private` on
/// another, and `client`, one that joins its two networks and runs none.
pub(crate) const WIRED: &str = "data/machines/wired";

/// The files of [`WIRED`].
pub(crate) const WIRED_FILES: [&str; 3] = [
    "atomos.project.yaml",
    "router.atomos.yaml",
    "client.atomos.yaml",
];

/// The router's cards and the client's, by the addresses their settings bind:
/// the router's way out, and two wires between the two machines, which each
/// bundles into one bond (Q-116).
pub(crate) const UPLINK_CARD: &str = "52:54:00:00:01:01";

pub(crate) const PRIVATE_CARDS: [&str; 2] = ["52:54:00:00:01:02", "52:54:00:00:01:03"];

pub(crate) const CLIENT_CARDS: [&str; 2] = ["52:54:00:00:02:01", "52:54:00:00:02:02"];

/// The PCI slots the client's two cards are in, which its configuration names
/// them by -- `pci-0000:00:10.0` and `pci-0000:00:11.0` -- binding its own
/// networks with no settings file (Q-119).
pub(crate) const CLIENT_SLOTS: [u8; 2] = [0x10, 0x11];

/// What the router does not make true when its daemon asks, and why: what is
/// not built yet, by the rule of [`NOT_BUILT_YET`] -- and what needs the
/// machine on the other end of its bond, which boots after it.
pub(crate) const ROUTER_NOT_BUILT_YET: &[(&str, &str)] = &[(
    "networks:aggregated/private",
    "the router's daemon asks before the client on the other end of the bond has booted, so \
         no partner has answered yet; the client, booted after it, claims the same of its bond \
         and proves the two agreed",
)];

/// What the router cannot make true at any time: its way out is QEMU's user
/// network, so its resolver asks the real world rather than the one the
/// prober signs.
pub(crate) const IN_THE_REAL_WORLD: &[(&str, &str)] = &[
    (
        "dns:validates",
        "the real world's a.root-servers.net is in a zone nobody signed, so no answer for it \
         is marked checked",
    ),
    (
        "dns:refuses_forgeries",
        "and the real world has no bogus.example to refuse, only a name that is not there",
    ),
];

/// The router built in `router_at` and the client in `client_at`, both at
/// once, each with a cache of its own, from their project copied into
/// `router_at` with its vault made, as an operator makes it: the router's
/// clock is served over NTS with a certificate of the internal CA, whose
/// root the router's build makes into the vault (M3.5) and the client
/// trusts (Q-263). Two builds of one machine each, not a project's build,
/// which would make the root first: the client's, which opens no vault,
/// begins once the root's certificate is beside the project. The router
/// carries a vault of its own, made from the project's, bound to its cards
/// by its settings; the client binds its networks itself, to the slots its
/// cards are in. The router's own passphrase, which its hypervisor hands it.
pub(crate) fn router_and_client_built(router_at: &Path, client_at: &Path) -> String {
    let project = with_its_vault(WIRED, &WIRED_FILES, &router_at.join("wired"));
    let settings = router_at.join("machine.settings.yaml");
    std::fs::write(
        &settings,
        settings_binding(
            "router",
            &PRIVATE_CARDS,
            &[("uplink", UPLINK_CARD), ("private", "trunk")],
            &[("guests", "trunk")],
        ),
    )
    .expect("a writable settings file");
    std::thread::scope(|both| {
        let router = both.spawn(|| {
            built_answering(
                router_at,
                &project.join("router.atomos.yaml").display().to_string(),
                (true, Some(&settings)),
                &[PASSPHRASE],
            );
        });
        // The root is the router build's first step after reading: within
        // the time a program takes to start, or the build ended without it.
        let root = project.join("atomos.project.keys/ca-root.crt");
        let began = std::time::Instant::now();
        while !root.is_file() {
            assert!(
                !router.is_finished() && began.elapsed() < Timeout::Start.duration(),
                "the router's build made no root at {}",
                root.display()
            );
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        built(
            client_at,
            &project.join("client.atomos.yaml").display().to_string(),
            true,
            None,
        );
    });
    vault_secret(&project, "passphrase_router")
}

/// Settings that bundle these cards into a bond called `trunk`, and bind each
/// named network to the card with this address -- or to the bond -- untagged,
/// and each `tagged` one with its VLAN id.
pub(crate) fn settings_binding(
    hostname: &str,
    trunk: &[&str],
    cards: &[(&str, &str)],
    tagged: &[(&str, &str)],
) -> String {
    use std::fmt::Write as _;
    let mut settings = format!("hostname: {hostname}\n");
    if !trunk.is_empty() {
        let _ = write!(
            settings,
            "bonds:\n  - name: trunk\n    mode: lacp\n    sockets: [{}]\n",
            trunk.join(", ")
        );
    }
    settings.push_str("networks:\n");
    let bound = cards
        .iter()
        .map(|binding| (binding, false))
        .chain(tagged.iter().map(|binding| (binding, true)));
    for ((network, socket), tagged) in bound {
        let _ = write!(
            settings,
            "  - network: {network}\n    socket: {socket}\n    tagged: {tagged}\n"
        );
    }
    settings.push_str("");
    settings
}

/// The router asked again (docs/boot/testd.md, "Asked on its line") once the client
/// is up, with its cables to the client pulled and put back, and after its
/// reset button (round 14, W3: the environment as code). Once its partner is
/// up, every claim holds, the bond's agreement with it among them; with the
/// cables out, the network over them is down; put back, and after a reset,
/// every claim holds again.
pub(crate) fn cables_pulled_and_reset(router: &mut Machine) {
    let settled = plain(&router.ask_again(Timeout::Scenario.duration()));
    every_claim_it_makes_about_itself(&settled, IN_THE_REAL_WORLD, 30);

    for card in [1, 2] {
        router
            .cable(card, false)
            .unwrap_or_else(|why| panic!("pulling the cable of card {card}: {why}"));
    }
    let pulled = plain(&router.ask_again(Timeout::Scenario.duration()));
    assert!(
        reported(&pulled)
            .iter()
            .any(|line| line.starts_with("TESTD failed networks:up/private ")),
        "with its cables out, the network over them was still up:\n{pulled}"
    );

    for card in [1, 2] {
        router
            .cable(card, true)
            .unwrap_or_else(|why| panic!("plugging the cable of card {card} in: {why}"));
    }
    let back = plain(&router.ask_again(Timeout::Scenario.duration()));
    every_claim_it_makes_about_itself(&back, IN_THE_REAL_WORLD, 30);

    // Reset: the machine starts again, nothing shut down, and its daemon
    // answers on the way up as at its first boot.
    let from = router.said().len();
    router
        .reset()
        .unwrap_or_else(|why| panic!("pressing the reset button: {why}"));
    let started = std::time::Instant::now();
    let again = loop {
        let said = router.said();
        let since = said.get(from..).unwrap_or_default();
        if let Some(at) = since.find("TESTD summary ")
            && since[at..].contains('\n')
        {
            break plain(since);
        }
        assert!(
            started.elapsed() < Timeout::Scenario.duration(),
            "it did not answer again after its reset:\n{}",
            tail(since)
        );
        std::thread::sleep(Duration::from_millis(500));
    };
    every_claim_it_makes_about_itself(&again, IN_THE_REAL_WORLD, 30);
}

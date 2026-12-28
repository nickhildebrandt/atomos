// SPDX-License-Identifier: Apache-2.0

//! A router that serves its network to a machine on it, its cables pulled
//! and put back, with the prober standing as the world on its way out --
//! the router measurement 0176 boots on QEMU's user network, too.

use std::path::{Path, PathBuf};

use atomos_qemu::machine::{self, Network};
use atomos_testkit::qemu::{
    Machine, asked, booted_from, card, credential, described, failing, plain,
};
use atomos_testkit::timeout::Timeout;

use super::booted::{console_end, console_past, every_claim_it_makes_about_itself, reported};
use super::building::{built, built_answering, on_what_it_needs, started_from, wire};
use super::kept::vault_secret;
use super::prober::the_prober_built;
use super::projects::with_its_vault;
use super::vaulted::PASSPHRASE;
use crate::common::fixtures::{PRIVATE_CARDS, UPLINK_CARD, wired_router_settings};

/// The project of a router and a client (round 15): `router`, a virtual
/// machine that joins its way out on one card and runs `private` on
/// another, and `client`, one that joins its two networks and runs none.
pub(crate) const WIRED: &str = "data/machines/wired";

/// The files of [`WIRED`].
pub(crate) const WIRED_FILES: [&str; 3] = [
    "atomos.project.yaml",
    "router.atomos.yaml",
    "client.atomos.yaml",
];

/// The client's cards, by their addresses: two wires to the router's
/// ([`PRIVATE_CARDS`]), which each bundles into one bond (Q-116).
pub(crate) const CLIENT_CARDS: [&str; 2] = ["52:54:00:00:02:01", "52:54:00:00:02:02"];

/// The PCI slots the client's two cards are in, which its configuration names
/// them by -- `pci-0000:00:10.0` and `pci-0000:00:11.0` -- binding its own
/// networks with no settings file (Q-119).
pub(crate) const CLIENT_SLOTS: [u8; 2] = [0x10, 0x11];

/// The prober's card, at the other end of the router's way out, where it
/// stands as the world (Q-144).
pub(crate) const WORLD_CARD: &str = "52:54:00:00:01:04";

/// The router's project copied into `router_at` with its vault made, as an
/// operator makes it, and the settings that bind the router's networks to
/// its cards by their addresses -- its way out to [`UPLINK_CARD`], and
/// `private` and `guests` to a bond of [`PRIVATE_CARDS`]: the project's
/// directory and the settings file.
pub(crate) fn the_router_s_project(router_at: &Path) -> (PathBuf, PathBuf) {
    let project = with_its_vault(WIRED, &WIRED_FILES, &router_at.join("wired"));
    let settings = router_at.join("machine.settings.yaml");
    std::fs::write(&settings, wired_router_settings()).expect("a writable settings file");
    (project, settings)
}

/// The router built for a test in `router_at`, from [`the_router_s_project`],
/// its vault opened by `PASSPHRASE` at the build: its file.
pub(crate) fn router_building(router_at: &Path, project: &Path, settings: &Path) -> PathBuf {
    let router = project.join("router.atomos.yaml");
    built_answering(
        router_at,
        &router.display().to_string(),
        (true, Some(settings)),
        &[PASSPHRASE],
    );
    router
}

/// The router built in `router_at`, the client in `client_at` and the
/// prober in `world_at`, all at once, each with a cache of its own -- the
/// router and the client from their project copied into `router_at` with
/// its vault made, as an operator makes it: the router's clock is served
/// over NTS with a certificate of the internal CA, whose root the router's
/// build makes into the vault (M3.5) and the client trusts (Q-263). Two
/// builds of one machine each, not a project's build, which would make the
/// root first: the client's, which opens no vault, begins once the root's
/// certificate is beside the project. The router carries a vault of its
/// own, made from the project's, bound to its cards by its settings; the
/// client binds its networks itself, to the slots its cards are in. The
/// prober is the image every test with a world builds for it. The router's
/// file, and its own passphrase, which its hypervisor hands it.
pub(crate) fn router_client_and_world_built(
    router_at: &Path,
    client_at: &Path,
    world_at: &Path,
) -> (PathBuf, String) {
    let (project, settings) = the_router_s_project(router_at);
    let router = std::thread::scope(|all| {
        let world = all.spawn(|| the_prober_built(world_at));
        let router = all.spawn(|| router_building(router_at, &project, &settings));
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
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): the router build's root certificate, made as its first step, looked for every tenth of a second; the event it should wait on instead: its name made in the project's keys directory, told by inotify's IN_MOVED_TO or IN_CLOSE_WRITE on the directory"
            )]
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        built(
            client_at,
            &project.join("client.atomos.yaml").display().to_string(),
            true,
            None,
        );
        world.join().expect("the prober built");
        router.join().expect("the router built")
    });
    (router, vault_secret(&project, "passphrase_router"))
}

/// The router of `at`, opened by `own`, its way out on `way_out` and its
/// two private cards each on a wire it makes, for the client to connect to
/// -- and told that the claims `failing_where_it_boots` fail where it boots
/// (docs/boot/testd.md): started in its own directory, on the floor its
/// image carries, as it runs the project's Management Plane
/// ([`on_what_it_needs`]).
pub(crate) fn the_router(
    at: &Path,
    own: &str,
    way_out: Network,
    failing_where_it_boots: &[&str],
) -> machine::Machine {
    on_what_it_needs(
        at,
        machine::Machine {
            memory: atomos_qemu::machine::mebibytes(2048),
            disks: vec![booted_from(&started_from(at))],
            cards: vec![
                card(UPLINK_CARD, None, way_out),
                card(PRIVATE_CARDS[0], None, wire(at, 0, true)),
                card(PRIVATE_CARDS[1], None, wire(at, 1, true)),
            ],
            credentials: std::iter::once(credential("atomos.vault", own))
                .chain(failing(failing_where_it_boots))
                .collect(),
            ports: vec![asked(at)],
            ..described(at)
        },
    )
}

/// That no card of `machines` is on QEMU's user network, the one way out of
/// this host a test machine can be given: whatever they ask of the world
/// the prober on their wires answers, and the test's verdict depends on no
/// resolver, time server or feed outside it -- nor on how one judges the
/// address a cloud hands the host it runs on (2026-12-21: Quad9 refused
/// every query from one build machine's, plain and over TLS).
pub(crate) fn on_wires_alone(machines: &[&machine::Machine]) {
    for described in machines {
        let outside: Vec<String> = described
            .cards
            .iter()
            .filter(|plugged| match plugged.network {
                Network::User { .. } => true,
                Network::Stream { .. } | Network::Datagram { .. } => false,
            })
            .map(|plugged| plugged.address.to_string())
            .collect();
        assert!(
            outside.is_empty(),
            "the cards {outside:?} of the machine started in {} go out by QEMU's user network, \
             past the world the test serves",
            described.directory.display()
        );
    }
}

/// The router's claims that take its networks down and bring them up
/// again (`atomos_config::expectations::ingress`): its Kea of `guests`
/// stopped and started again with the Kea of `private` trying its sockets
/// meanwhile (keavlan), the VLAN `guests` made again, and the first card of
/// its bond taken off its bus and found again. A machine on its wires is
/// started past them ([`past_taking_its_networks_down`]), so that it boots
/// into networks that stay up.
pub(crate) const TAKING_ITS_NETWORKS_DOWN: [&str; 3] = [
    "ingress:dhcp_restarted/guests",
    "ingress:vlan_remade/guests",
    "ingress:bond_card/private",
];

/// The kinds of claim that take a machine's networks down and bring them
/// up again, each a prefix of their names: every one of them the router
/// makes is to be one of [`TAKING_ITS_NETWORKS_DOWN`]
/// ([`its_networks_taken_down_only_as_waited_for`]).
const NETWORKS_TAKEN_DOWN: [&str; 4] = [
    "ingress:dhcp_restarted/",
    "ingress:late_port/",
    "ingress:vlan_remade/",
    "ingress:bond_card/",
];

/// The claim a line of the test daemon's inside the machine says its
/// answer of (`atomos_test_world::answer::Answer::read`): written once, and
/// only once the answer is final -- a claim that fails as it is first asked
/// is asked again in its round's settling time, and said then.
fn the_claim_answered(line: &str) -> Option<String> {
    atomos_test_world::answer::Answer::read(line)
        .filter(|answer| answer.speaker == atomos_test_world::answer::Speaker::Machine)
        .map(|answer| answer.id)
}

/// Whether the router's console `said` is past every one of
/// [`TAKING_ITS_NETWORKS_DOWN`] -- a final answer said of each, whichever it
/// was, or its daemon's summary, past which none of them is asked in that
/// round.
pub(crate) fn past_taking_its_networks_down(said: &str) -> bool {
    said.lines().any(|line| line.contains("TESTD summary "))
        || TAKING_ITS_NETWORKS_DOWN.iter().all(|claim| {
            said.lines()
                .any(|line| the_claim_answered(line).as_deref() == Some(*claim))
        })
}

/// That every claim of [`NETWORKS_TAKEN_DOWN`]'s kinds the router `said` it
/// answered is one of [`TAKING_ITS_NETWORKS_DOWN`]: a claim of those kinds
/// the router makes and the client's start does not wait for would take
/// the networks down under the client as it boots.
pub(crate) fn its_networks_taken_down_only_as_waited_for(said: &str) {
    let unwaited: Vec<String> = said
        .lines()
        .filter_map(the_claim_answered)
        .filter(|claim| {
            NETWORKS_TAKEN_DOWN
                .iter()
                .any(|kind| claim.starts_with(kind))
                && !TAKING_ITS_NETWORKS_DOWN.contains(&claim.as_str())
        })
        .collect();
    assert!(
        unwaited.is_empty(),
        "the router took its networks down by claims the client's start did not wait for: {unwaited:?}"
    );
}

/// The router's first round as far as its claims that take its networks
/// down, `dhcp_restarted` failing as it is first asked: held back to its
/// round's settling time, its line comes after `bond_card`'s.
const RESTART_HELD_BACK: &str = "\
[   31.9] atomos-testd[790]: TESTD ok ingress:vlan_remade/guests [atomos.project.yaml: networks.dhcp:31]\t\ttook=600
[   33.2] atomos-testd[790]: TESTD ok ingress:bond_card/private [atomos.project.yaml: networks.dhcp:24]\t\ttook=700
";

/// Verifies: the client is started past every claim that takes the
/// router's networks down. Technique: partition -- one of them said, all
/// said, the summary. Oracle: specification, the daemon's lines.
#[test]
fn a_restart_held_back_to_its_settling_is_waited_for_past_the_bond_card() {
    assert!(!past_taking_its_networks_down(RESTART_HELD_BACK));
    let restarted = format!(
        "{RESTART_HELD_BACK}[   95.1] atomos-testd[790]: TESTD ok ingress:dhcp_restarted/guests [atomos.project.yaml: networks.dhcp:31]\t\ttook=7700\n"
    );
    assert!(past_taking_its_networks_down(&restarted));
    let failed = restarted.replace("TESTD ok ingress:dhcp", "TESTD failed ingress:dhcp");
    assert!(past_taking_its_networks_down(&failed));
    let summary = "[  120.0] atomos-testd[790]: TESTD summary 278 answered, 0 failed, 0 elsewhere, 0 unbuilt, 0 unjudged\n";
    assert!(past_taking_its_networks_down(summary));
    assert!(!past_taking_its_networks_down(
        "[   40.0] atomos-testd[790]: TESTD ok networks:aggregated/private [networks.network:14]\n"
    ));
    // Another speaker's line of the same claim is no answer of the machine's.
    let probed = RESTART_HELD_BACK.to_owned()
        + "[   40.1] atomos-testd[790]: TESTD probed ok ingress:dhcp_restarted/guests [atomos.project.yaml: networks.dhcp:31]\t\ttook=1\n";
    assert!(!past_taking_its_networks_down(&probed));
}

/// Verifies: a claim that takes the router's networks down and that the
/// client's start does not wait for is found. Technique: error guessing --
/// a card of its own plugged in again, a kind it does not make today.
/// Oracle: specification.
#[test]
#[should_panic(
    expected = "the router took its networks down by claims the client's start did not wait for: [\"ingress:late_port/private\"]"
)]
fn a_claim_taking_the_networks_down_unwaited_for_is_found() {
    its_networks_taken_down_only_as_waited_for(RESTART_HELD_BACK);
    its_networks_taken_down_only_as_waited_for(&format!(
        "{RESTART_HELD_BACK}[   34.0] atomos-testd[790]: TESTD ok ingress:late_port/private [atomos.project.yaml: networks.dhcp:24]\t\ttook=900\n"
    ));
}

/// The router asked again (docs/boot/testd.md, "Asked on its line") once the client
/// is up, with its cables to the client pulled and put back, and after its
/// reset button (round 14, W3: the environment as code). Once its partner is
/// up, every claim holds, the bond's agreement with it among them; with the
/// cables out, the network over them is down; put back, and after a reset,
/// every claim holds again.
pub(crate) fn cables_pulled_and_reset(router: &mut Machine) {
    let settled = plain(&router.ask_again(Timeout::Scenario.duration()));
    every_claim_it_makes_about_itself(&settled, &[], 30);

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
    every_claim_it_makes_about_itself(&back, &[], 30);

    // Reset: the machine starts again, nothing shut down, and its daemon
    // answers on the way up as at its first boot.
    let from = console_end(router);
    router
        .reset()
        .unwrap_or_else(|why| panic!("pressing the reset button: {why}"));
    let again = console_past(
        router,
        from,
        (
            "its daemon's summary after its reset",
            Timeout::Scenario.duration(),
        ),
        |since| since.contains("TESTD summary "),
    );
    every_claim_it_makes_about_itself(&again, &[], 30);
}

// SPDX-License-Identifier: Apache-2.0

//! A router that serves its network to a machine on it, its round asked
//! once the machine on its bond stands, the bond's agreement broken from
//! either end, its cables pulled and put back, with the prober standing as
//! the world on its way out -- the router measurement 0176 boots on QEMU's
//! user network, too.

use std::path::{Path, PathBuf};

use atomos_qemu::machine::{self, Network};
use atomos_testkit::qemu::{
    Machine, asked, booted_from, card, credential, described, failing, plain,
};
use atomos_testkit::timeout::Timeout;

use super::booted::{every_claim_it_makes_about_itself, it_handed_over, reported};
use super::building::{
    built, built_answering, on_what_it_needs, setup_credential, started_from, wire,
};
use super::kept::machine_own;
use super::prober::the_prober_built;
use super::projects::with_its_vault;
use super::vaulted::PASSPHRASE;
use super::vm::assembled;
use crate::common::fixtures::{
    PRIVATE_CARDS, UPLINK_CARD, lab_router_settings, wired_router_settings,
};

/// The name of the router's test of its own that has the first card of its
/// bond plugged in again ([`card_returned_asked`]).
pub(crate) const CARD_RETURNED: &str = "a-bond-s-card-plugged-in-again-is-judged";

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

/// What the router's daemon says once its round waits for its line
/// (docs/boot/testd.md, "Asked on its line"): handed `atomos.deferred`
/// ([`atomos_testkit::qemu::deferred`]), the router of a test with the
/// client on its bond is asked once the client stands, which agrees on the
/// bond with it.
pub(crate) const DEFERRING: &str = "TESTD deferred until asked";

/// The router's project copied into `router_at` with its vault made, as an
/// operator makes it, and the settings that bind the router's networks to
/// its cards by their addresses -- its way out to [`UPLINK_CARD`], and
/// `private` and `guests` to a bond of [`PRIVATE_CARDS`]: the project's
/// directory and the settings file.
pub(crate) fn the_router_s_project(router_at: &Path) -> (PathBuf, PathBuf) {
    the_router_s_project_wired(router_at, Wiring::Bonded)
}

/// How the router's private networks reach the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Wiring {
    /// `private` and `guests` on a bond of both [`PRIVATE_CARDS`], and on
    /// the client's of both its cards (Q-116): [`wired_router_settings`].
    Bonded,
    /// `private` untagged and `guests` tagged on the first of
    /// [`PRIVATE_CARDS`] alone, bound by its hardware address, as the lab
    /// binds its router (speed-r29-1): [`lab_router_settings`]. The link
    /// NetworkManager makes for `private` above the card wears the card's
    /// address. The client's two networks on its first card alone, by its
    /// slot.
    OneCard,
}

/// [`the_router_s_project`] with the settings of `wiring`.
fn the_router_s_project_wired(router_at: &Path, wiring: Wiring) -> (PathBuf, PathBuf) {
    let project = with_its_vault(WIRED, &WIRED_FILES, &router_at.join("wired"));
    (project, the_router_s_settings(router_at, wiring))
}

/// [`the_router_s_project`], its router opening its vault by a passphrase
/// asked on its console (Q-115) where its hypervisor hands it none: the
/// fixture copied into `router_at` with that one line changed first.
pub(crate) fn the_router_s_project_asking(router_at: &Path) -> (PathBuf, PathBuf) {
    let fixture = router_at.join("asking");
    std::fs::create_dir_all(&fixture).expect("a directory for the fixture");
    for file in WIRED_FILES {
        let text = std::fs::read_to_string(Path::new(WIRED).join(file)).expect("the fixture");
        let text = if file == "router.atomos.yaml" {
            let asking = text.replace("  unlock: hypervisor\n", "  unlock: passphrase\n");
            assert_ne!(
                asking, text,
                "the router's vault is handed by its hypervisor"
            );
            asking
        } else {
            text
        };
        std::fs::write(fixture.join(file), text).expect("the fixture, copied");
    }
    let project = with_its_vault(
        &fixture.display().to_string(),
        &WIRED_FILES,
        &router_at.join("wired"),
    );
    (project, the_router_s_settings(router_at, Wiring::Bonded))
}

/// The settings file that binds the router's networks to its cards as
/// `wiring` says, in `router_at`.
fn the_router_s_settings(router_at: &Path, wiring: Wiring) -> PathBuf {
    let settings = router_at.join("machine.settings.yaml");
    let text = match wiring {
        Wiring::Bonded => wired_router_settings(),
        Wiring::OneCard => lab_router_settings(),
    };
    std::fs::write(&settings, text).expect("a writable settings file");
    settings
}

/// The client's file of [`WIRED`] with its two networks on the card in its
/// first slot, [`CLIENT_SLOTS`]'s first, and no bond: the client of
/// [`Wiring::OneCard`].
fn on_one_card(client: &str) -> String {
    let slot = format!("pci-0000:00:{:02x}.0", CLIENT_SLOTS[0]);
    let (networks, bonds) = client
        .split_once("\nbonds:\n")
        .expect("the client's file declares its bond");
    let (_, after) = bonds
        .split_once("\nkeyboard:")
        .expect("the client's bond is followed by its keyboard");
    let networks = networks.replace("socket: trunk", &format!("socket: {slot}"));
    assert!(
        !networks.contains("trunk") && networks.matches(&slot).count() == 2,
        "the client's two networks, each on its bond:\n{client}"
    );
    format!("{networks}\nkeyboard:{after}")
}

/// The router's test of its own that takes the first card of its bond,
/// [`PRIVATE_CARDS`]'s first, off its bus and has it plugged in again, the
/// bond and `private` kept: the test daemon's `card-returned`, which takes
/// the program off the card for a moment and so is no claim an image
/// carries (D-20261224-1421; decision 0086, *A card of a bond*). `private`
/// arrives untagged on the bond, numbered by its place among the router's
/// networks in `router`, its file; the card's unit is named by the bond's
/// first network of `private` and `guests`, which the settings put on it
/// ([`wired_router_settings`]), and the card's number there, 1: its entry
/// of the machine's `tests:`.
fn card_returned_asked(router: &Path) -> String {
    let attachments = atomos_config::ingress::attachments(&assembled(router));
    let private = attachments
        .iter()
        .find(|attachment| attachment.interface == "private")
        .expect("the router guards `private` by the ingress program");
    let first = attachments
        .iter()
        .find(|attachment| ["private", "guests"].contains(&attachment.interface.as_str()))
        .expect("the bond's networks");
    card_returned_entry(private.number, &format!("{}-1", first.interface))
}

/// [`card_returned_asked`]'s entry for `private` numbered `number`, the
/// card's unit named by `card`: the card by its socket and where it was
/// found, a PCI slot, as the program's own words say it (`Card::word`).
fn card_returned_entry(number: u32, card: &str) -> String {
    format!(
        "  - name: {CARD_RETURNED}\n    command: [{}, card-returned, private, \"{number}\", \
         \"0\", \"{}~pci\", {card}]\n    timeout: 5min\n",
        atomos_programs::TESTD.path,
        PRIVATE_CARDS[0],
    )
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
/// prober is the image every test with a world builds for it, and the
/// router's project and settings [`the_router_s_project`]'s. The router
/// asks a card of its bond plugged in again by a test of its own
/// ([`card_returned_asked`]) where it has a bond, `wiring`'s
/// [`Wiring::Bonded`]; with [`Wiring::OneCard`] the client's file is
/// [`on_one_card`]. The router's file, and its own vault and passphrase
/// ([`machine_own`]): its hypervisor is handed the passphrase.
pub(crate) fn router_client_and_world_built(
    router_at: &Path,
    client_at: &Path,
    world_at: &Path,
    wiring: Wiring,
) -> (PathBuf, (String, String)) {
    router_client_and_world_built_as(
        the_router_s_project_wired(router_at, wiring),
        router_at,
        client_at,
        world_at,
        wiring,
    )
}

/// [`router_client_and_world_built`], the router's project and settings
/// `project`: [`the_router_s_project`]'s with the settings of `wiring`, or
/// [`the_router_s_project_asking`]'s with [`Wiring::Bonded`]'s.
pub(crate) fn router_client_and_world_built_as(
    (project, settings): (PathBuf, PathBuf),
    router_at: &Path,
    client_at: &Path,
    world_at: &Path,
    wiring: Wiring,
) -> (PathBuf, (String, String)) {
    let file = project.join("router.atomos.yaml");
    match wiring {
        // The router asks a card of its bond plugged in again by a test of
        // its own, written here.
        Wiring::Bonded => {
            let shipped = std::fs::read_to_string(&file).expect("the router's file");
            assert!(
                !shipped.contains("\ntests:"),
                "the router has no tests of its own"
            );
            let entry = card_returned_asked(&file);
            std::fs::write(&file, format!("{shipped}tests:\n{entry}"))
                .expect("the router, with its test");
        }
        Wiring::OneCard => {
            let client = project.join("client.atomos.yaml");
            let shipped = std::fs::read_to_string(&client).expect("the client's file");
            std::fs::write(&client, on_one_card(&shipped)).expect("the client, on one card");
        }
    }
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
    (router, machine_own(&project, "router"))
}

/// The router built in `router_at` and the prober in `world_at`, at once,
/// as [`router_client_and_world_built`] builds them, and no client: the
/// router's file, and its own vault and passphrase ([`machine_own`]): its
/// hypervisor is handed the passphrase.
pub(crate) fn router_and_world_built(
    router_at: &Path,
    world_at: &Path,
) -> (PathBuf, (String, String)) {
    let (project, settings) = the_router_s_project(router_at);
    let router = std::thread::scope(|all| {
        let world = all.spawn(|| the_prober_built(world_at));
        let router = router_building(router_at, &project, &settings);
        world.join().expect("the prober built");
        router
    });
    (router, machine_own(&project, "router"))
}

/// The memory the router is described with ([`the_router`]), in mebibytes:
/// the least it is given, which the floor its image carries raises to the
/// Management Plane's (`atomos_config::requirements::PLANE_MEMORY`) where it
/// runs the plane, as a test of it declares its machine
/// (`atomos_testkit::qemu::Machines`).
pub(crate) const MEMORY: std::num::NonZeroU64 = machine::mebibytes(2048);

/// The router of `at`, opened by `own`, its way out on `way_out` and its
/// two private cards each on a wire it makes, for the client to connect to
/// -- and told that the claims `failing_where_it_boots` fail where it boots
/// (docs/boot/testd.md): started in its own directory, on the floor its
/// image carries, as it runs the project's Management Plane
/// ([`on_what_it_needs`]).
pub(crate) fn the_router(
    at: &Path,
    (vault, own): (&str, &str),
    way_out: Network,
    failing_where_it_boots: &[&str],
) -> machine::Machine {
    on_what_it_needs(
        at,
        machine::Machine {
            memory: MEMORY,
            disks: vec![booted_from(&started_from(at))],
            cards: vec![
                card(UPLINK_CARD, None, way_out),
                card(PRIVATE_CARDS[0], None, wire(at, 0, true)),
                card(PRIVATE_CARDS[1], None, wire(at, 1, true)),
            ],
            // Beside its passphrase, the image's key the stand-in for atomos
            // Setup installs its vault with at the first start
            // (D-20261224-0120).
            credentials: [
                credential("atomos.vault", own),
                setup_credential(at, vault, own),
            ]
            .into_iter()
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

/// The bond's agreement broken from the other end (Q-116): the client's two
/// cables pulled, so that its bond's ports are down while the router's stay
/// up, and put back. The router's `networks:aggregated/private` is the
/// partner's answer as much as its own: with the client's ports down it
/// fails, its own bond still whole (`networks:bonded/private`); with them
/// back, the client's every claim holds again, and the router's round after
/// it waits for the two bonds to agree again ([`cables_pulled_and_reset`]).
///
/// The router is asked once the client's round has ended: a round whose
/// live claims fail goes on sixty seconds past its first pass
/// (docs/boot/testd.md, "A machine is given time to settle"), and the
/// router's bond, in LACP's fast rate (`lacp_rate=fast`), takes a partner
/// that sent nothing for three seconds for gone (IEEE 802.1AX's short
/// timeout): the kernel tells no one when it does.
pub(crate) fn the_partner_gone_and_back(router: &mut Machine, client: &mut Machine) {
    for card in [0, 1] {
        client
            .cable(card, false)
            .unwrap_or_else(|why| panic!("pulling the cable of the client's card {card}: {why}"));
    }
    let down = client.ask_again(Timeout::Scenario.duration());
    assert!(
        reported(&down)
            .iter()
            .any(|line| line.starts_with("TESTD failed networks:bonded/private ")),
        "with its cables out, the client's bond still had its ports up:\n{down}"
    );
    for (id, verdict) in [
        ("networks:aggregated/private", "failed"),
        ("networks:bonded/private", "ok"),
    ] {
        let answer = router.asked_once(id, Timeout::Scenario.duration());
        assert!(
            answer.starts_with(&format!("TESTD {verdict} {id} ")),
            "with the client's cables out, the router answered {answer:?}, not {verdict}"
        );
    }

    for card in [0, 1] {
        client
            .cable(card, true)
            .unwrap_or_else(|why| panic!("plugging the client's card {card} in: {why}"));
    }
    let back = client.ask_again(Timeout::Scenario.duration());
    every_claim_it_makes_about_itself(&back, &[], 20);
}

/// The router asked again (docs/boot/testd.md, "Asked on its line") once the client
/// is up, with its cables to the client pulled and put back, and after its
/// reset button (round 14, W3: the environment as code). Once its partner is
/// up, every claim holds, the bond's agreement with it among them; with the
/// cables out, the network over them is down; put back, and after a reset,
/// every claim holds again -- the router started with its round deferred
/// ([`atomos_testkit::qemu::deferred`]), as it is again after the reset,
/// whose round is asked once its daemon waits.
pub(crate) fn cables_pulled_and_reset(router: &mut Machine) {
    let settled = router.ask_again(Timeout::Scenario.duration());
    every_claim_it_makes_about_itself(&settled, &[], 30);

    for card in [1, 2] {
        router
            .cable(card, false)
            .unwrap_or_else(|why| panic!("pulling the cable of card {card}: {why}"));
    }
    let pulled = router.ask_again(Timeout::Scenario.duration());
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
    let back = router.ask_again(Timeout::Scenario.duration());
    every_claim_it_makes_about_itself(&back, &[], 30);

    // Reset: the machine starts again, nothing shut down, and its daemon
    // answers on the way up as at its first boot: once it waits, its round
    // asked, the client on the bond standing all along.
    // What the console and the daemon's transcript held before the reset,
    // left out: the daemon's earlier start said it waited already.
    let before = router.said();
    let (since, from) = (before.len(), before.transcript().len());
    router
        .reset()
        .unwrap_or_else(|why| panic!("pressing the reset button: {why}"));
    let started_again = router.waiting_for(
        "its daemon waiting for its round again after the reset",
        Timeout::Scenario.duration(),
        |said| {
            said.transcript()
                .get(from..)
                .is_some_and(|own| own.contains(DEFERRING))
        },
    );
    it_handed_over(&plain(started_again.get(since..).unwrap_or_default()));
    let again = router.ask_again(Timeout::Scenario.duration());
    every_claim_it_makes_about_itself(&again, &[], 30);
}

#[cfg(test)]
mod tests {
    /// An entry of the machine's `tests:`, as the workspace's own YAML
    /// reader reads it back.
    #[derive(serde::Deserialize)]
    struct Entry {
        name: String,
        command: Vec<String>,
        timeout: String,
    }

    /// Verifies: REQ-FIREWALL-219. Technique: example. Oracle:
    /// specification of the machine's `tests:` and of the test daemon's
    /// `card-returned`.
    #[test]
    fn a_card_of_the_bond_plugged_in_again_is_asked_by_a_test_running_the_daemon_s_command() {
        let entry = super::card_returned_entry(2, "private-1");
        let read: Vec<Entry> = atomos_yaml::read(&entry).expect("the entry reads as YAML");
        let [read] = <[Entry; 1]>::try_from(read).unwrap_or_else(|_| panic!("one entry: {entry}"));
        assert_eq!(read.name, super::CARD_RETURNED);
        assert_eq!(
            read.command,
            [
                "/usr/lib/atomos/atomos-testd",
                "card-returned",
                "private",
                "2",
                "0",
                "52:54:00:00:01:02~pci",
                "private-1",
            ]
        );
        // As the machine's file is read: a program, by its absolute path,
        // and no control character in any word.
        assert!(
            atomos_config::schema::units::Program::from_words(read.command).is_some(),
            "{entry}"
        );
        assert_eq!(read.timeout, "5min");
    }
}

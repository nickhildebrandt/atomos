// SPDX-License-Identifier: Apache-2.0

//! The atomos Network Manager's preview (decision 0338): a router whose
//! links, addresses and routes it owns, built by `atomos test
//! --network-manager-preview` alone, booted beside the prober, and every
//! claim it carries asked -- the service ready, the kernel's links,
//! addresses and routes the plan's as `ip` reads them over netlink,
//! NetworkManager no unit of the image's -- then broken and mended: each
//! card let go of by its driver while the service starts, judged coming by
//! the hardware's enumeration -- the breaker's mend gives it back only once
//! the service's journal says so at `notice` for that card, the one known
//! by its slot and the one known by its address --, and given back, made
//! on the kernel's announcement of it. The service runs under its
//! `AppArmor` profile, enforced, through all of it, and is refused nothing.

use atomos_testkit::qemu::{self, workspace};

use crate::acceptance::atomos_test::prober;
use crate::{
    FIREWALL_ANSWERS, PASSPHRASE, PREVIEWED, atomos_test_told, the_plane,
    the_prober_held_its_own_claims, with_its_vault,
};

#[test]
fn a_router_the_atomos_network_manager_owns_holds_every_claim_and_takes_a_late_card() {
    // Requirement: decision 0338 items 2 to 4 and 6, REQ-NET-811 -- the preview image
    // carries the atomos Network Manager in place of NetworkManager; ready
    // (`READY=1`), the kernel holds the plan whole; a card whose driver
    // comes late and which udev renames is made on the kernel's
    // announcement, never judged absent (netcardevents' decision 1: each
    // card's mend reads its
    // judgement, "is not there yet", from the unit's journal, and fails the
    // breaking where it is not said). Technique: end-to-end scenario with
    // breakers (each claim broken and mended once every claim held).
    // Oracle: the daemon's and the prober's answers -- `ip` over netlink,
    // systemd's own state, the service's journal. The program is handed as
    // every other a release puts beside `atomos` is.
    // The router, its project's plane, and the prober.
    let _machines = qemu::declared(the_plane().and(prober()));
    let at = workspace();
    let router = with_its_vault(
        PREVIEWED,
        &["atomos.project.yaml", "router.atomos.yaml"],
        &at.join("previewed"),
    )
    .join("router.atomos.yaml");
    let (said, passed) = atomos_test_told(
        &router,
        &at,
        &[
            "--yes",
            "--network-manager-preview",
            "--leave-out",
            "disturbing",
            "--unbroken",
            FIREWALL_ANSWERS,
        ],
        &[PASSPHRASE],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    the_prober_held_its_own_claims(&said);
    for claim in [
        "networks:backend",
        "networks:plan_held",
        "networks:model_socket",
        "networks:one_subsystem",
        "networks:up/fibre",
        "networks:up/lan",
        "networks:way_out/fibre",
        // Its default route names BBR as the kernel holds it, the module
        // loaded as the service wrote it (REQ-NET-811).
        "networks:congestion/fibre",
        "networks:served/lan",
        "firewall:before_the_network",
        "hardening:confined/atomos-network-manager.service",
        // It runs under its profile, enforced, loaded before it, and that
        // profile refuses nothing its workflows do (roadmap M4.9): no
        // service of the router is left unconfined for it.
        "hardening:apparmor/enforced/atomos-network-manager",
        "hardening:apparmor/loaded_before/atomos-network-manager.service",
        "hardening:apparmor/every_process_profiled",
        "hardening:apparmor/nothing_denied",
        // An administrator's `ExplainPacket`, which reads the ruleset under
        // the profile.
        "tests:a-packet-explained",
    ] {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim} did not hold:\n{said}"
        );
    }
    // Booted again to break each: the cards let go of and given back, the
    // late card made as the plan says.
    assert!(said.contains("Breaking passed"), "{said}");
}

// SPDX-License-Identifier: Apache-2.0

//! The gateway built without its settings, as an image is before its
//! installer binds its networks (Q-052, Q-119): what it shows alone, the
//! claims it cannot hold left out of what its daemon asks, each with why,
//! those its unset clock makes untrue, and the start that judges them all,
//! which the target's tests of a configuration that becomes a machine run.
//! Apart from the target's root so that each file stays within
//! CONTRIBUTING.md 5d rule 10's 3,000 lines.

use std::path::Path;

use atomos_qemu::machine::{self, Processor};
use atomos_testkit::qemu::{self, Machine, described, plain};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{
    beside_its_own, every_claim_it_makes_about_itself, hashed_by, it_handed_over, left_out_of,
    nothing_failed_to_start_but, pool_disks, pool_listed, reported, reported_at, tail,
    the_boot_waits_for_no_card, the_system_came_up,
};
use crate::acceptance::building::{
    Starting, after_sealing, around, build_the_image, enrolled_firmware, flagship_sealed, output,
    signing_keys,
};
use crate::acceptance::kept::vault_secret;
use crate::acceptance::slots::said_whole;
use crate::acceptance::vaulted::PASSPHRASE;
use crate::{
    NO_CLOCK, UNSET_WITHOUT_ITS_NETWORKS, its_journal_came_out_of_every_start,
    the_raise_the_clock_holds_back_is_said,
};

/// What the gateway built without its settings shows alone, judged by
/// name besides every claim it holds: its pool, its journal on it, and its
/// vault opened by its TPM.
const BUILT_WITHOUT_ITS_SETTINGS: &[&str] = &[
    "storage:imported/system",
    "storage:disks/system",
    "storage:integrity/system",
    "storage:reserved/system",
    "storage:mounted/srv",
    "storage:owned/srv",
    "storage:owned/var/log/journal",
    "journal:dataset",
    "journal:boot_kept",
    "vault:opened_by/tpm",
    "vault:held_open/tpm",
    "vault:sealed_in_full/tpm",
];

/// Why a network's own claim cannot hold on the gateway built without its
/// settings: the network is bound to no socket, its installer's to bind
/// (Q-052, Q-119), and the image carries no profile of it.
const NO_PROFILE: &str = "bound to no socket, the installer's to bind (Q-052, Q-119): no profile";

/// Why what is served on a network, or reached through it, cannot: no
/// profile brings the network up, so there is no device of it.
const NO_DEVICE: &str = "no profile brings the network up: no device to attach to, serve or ask on";

/// Why what asks the world past the way out cannot: only `external` reaches
/// it, which is bound to nothing.
const NO_WORLD: &str = "the world past the way out, which only the unbound `external` reaches";

/// The claims of the gateway built without its settings that it cannot
/// hold, each with why, left out of what its daemon asks: every other claim
/// it makes is judged -- the three that say its clock is unset asked and
/// held untrue ([`UNSET_WITHOUT_ITS_NETWORKS`]). Measured 2026-12-23: each
/// failed at every second start, and the daemon waited 195 s for them -- the
/// settling window, and `updates:units` two minutes for the clock. Where its
/// networks are bound and its world stands around it, `atomos test` judges
/// them
/// (`the_flagship_bound_by_atomos_test_holds_every_claim`).
const UNBOUND: &[(&str, &str)] = &[
    ("networks:configured/private", NO_PROFILE),
    ("networks:configured/admin", NO_PROFILE),
    ("networks:configured/external", NO_PROFILE),
    ("networks:address/private", NO_PROFILE),
    ("networks:address/admin", NO_PROFILE),
    ("networks:address/external", NO_PROFILE),
    ("networks:vlan/private", NO_PROFILE),
    ("networks:vlan/admin", NO_PROFILE),
    ("networks:pppoe_authentication/external", NO_PROFILE),
    ("networks:pppoe_keepalive/external", NO_PROFILE),
    ("networks:pppoe_secret_not_in_image/external", NO_PROFILE),
    ("networks:pppoe_user/external", NO_PROFILE),
    ("networks:pppoe_weak_methods_refused/external", NO_PROFILE),
    ("networks:secret_from_vault/external", NO_PROFILE),
    (
        "networks:pppoe_dials_with_its_password/external",
        NO_PROFILE,
    ),
    ("vault:known_to_networkmanager", NO_PROFILE),
    ("networks:up/private", NO_DEVICE),
    ("networks:up/admin", NO_DEVICE),
    ("networks:pppoe_session/external", NO_DEVICE),
    ("networks:way_out/external", NO_DEVICE),
    ("ingress:attached/private", NO_DEVICE),
    ("ingress:attached/admin", NO_DEVICE),
    ("ingress:judged/private", NO_DEVICE),
    ("ingress:judged/admin", NO_DEVICE),
    ("ingress:dhcp_held_back/private", NO_DEVICE),
    ("ingress:late_port/private", NO_DEVICE),
    ("ingress:vlan_remade/private", NO_DEVICE),
    ("hardening:running/atomos-kea@private.service", NO_DEVICE),
    ("time:answers/private", NO_DEVICE),
    ("time:answers/admin", NO_DEVICE),
    ("dns:reaches/", NO_WORLD),
    ("dns:refuses_rebinding", NO_WORLD),
    ("dns:answers_for_the_world", NO_WORLD),
    ("dns:validates", NO_WORLD),
    ("dns:refuses_forgeries", NO_WORLD),
    ("dns:explains_refusals", NO_WORLD),
    ("dns:threats/feodo", NO_WORLD),
    ("dns:threats/feodo/version", NO_WORLD),
    ("firewall:blocked/drop", NO_WORLD),
    ("firewall:blocked/feodo", NO_WORLD),
    ("updates:floor", NO_CLOCK),
    ("updates:recorded", NO_CLOCK),
    ("updates:writer_unreached", NO_CLOCK),
    ("updates:writer_alone", NO_CLOCK),
    ("updates:writer_dev_read_only", NO_CLOCK),
    ("ingress:privilege_unheld", NO_CLOCK),
];

/// That the gateway built without its settings answered, in what its daemon
/// `answered` at the start after the sealing, as such a machine does, `asked` claims asked of it:
/// each of [`BUILT_WITHOUT_ITS_SETTINGS`] `ok`, none of [`UNBOUND`] asked,
/// and each of [`UNSET_WITHOUT_ITS_NETWORKS`] failed.
fn answered_as_built_without_its_settings(answered: &atomos_testkit::qemu::Answered, asked: usize) {
    for claim in BUILT_WITHOUT_ITS_SETTINGS {
        assert!(
            reported(answered)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered:\n{}",
            tail(answered)
        );
    }
    // Every claim asked holds but the three told failing -- more than half
    // of them answered `ok`, the rest those only the prober or the
    // installer answers -- and none left out was asked: the credential
    // reached the daemon, which otherwise waits 195 s for what cannot hold.
    every_claim_it_makes_about_itself(answered, &UNSET_WITHOUT_ITS_NETWORKS, asked / 2);
    let unasked: Vec<String> = answered
        .lines()
        .filter_map(atomos_test_world::answer::Answer::read)
        .filter(|answer| {
            UNBOUND
                .iter()
                .any(|(name, _)| atomos_test_world::selection::names(name, &answer.id))
        })
        .map(|answer| answer.id)
        .collect();
    assert!(
        unasked.is_empty(),
        "claims left out were asked: {unasked:?}"
    );
    // Nothing failed to start at either start: the one the stand-in sealed
    // in, whose reboot may come while the pool is created, and the one
    // after -- but the instances its untrue claims were asked in, which
    // fail as their report, at whichever start its daemon answered them.
    for (claim, why) in UNSET_WITHOUT_ITS_NETWORKS {
        assert!(
            reported(answered)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD failed {claim} "))),
            "{claim} is not untrue, where {why}:\n{}",
            tail(answered)
        );
    }
}

/// The gateway's configuration, built in `at`, installed on its disks and
/// started on a machine of `processor`: it hands over, creates its pool and
/// holds every claim it makes but those it cannot built without its
/// settings ([`UNBOUND`]), which its daemon never asks.
pub(crate) fn starts_holding_every_claim_it_can_unbound(at: &Path, processor: Processor) {
    // Its pool is OpenZFS's, whose module loads under `module.sig_enforce=1`
    // signed alone: built with a db key, and started on firmware that
    // enrols it.
    signing_keys(&at.join("keys"));
    let image = build_the_image(at);
    assert_eq!(&image[..2], b"MZ", "what came out is a PE image");

    // On a disk around it, as an installation's: and Q-370, the gateway's
    // pool `system` is two disks, which the installer marks as its members --
    // stood in for here -- and the machine creates the pool on them at its
    // first start.
    let members = pool_disks(at, "system", 2);
    let disk = at.join("gateway.qcow2");
    around(
        &disk,
        &image,
        pool_listed("system", 2).as_bytes(),
        Starting::Built(&output(at, "efi")),
    );
    // Its vault opened by its TPM (decision 0258): handed what the test's
    // stand-in for atomos Setup seals at the first start, which starts the
    // machine again.
    // Of its claims, those it cannot hold built without its settings left
    // out ([`UNBOUND`]), each with why; every other asked and judged.
    let left_out = at.join("left-out.credential");
    let asked = left_out_of(&image, UNBOUND, &left_out);
    let description = machine::Machine {
        processor,
        disks: beside_its_own(&disk, (&members, atomos_qemu::machine::BLOCK)),
        credentials: [flagship_sealed(at), machine::Credential::File(left_out)]
            .into_iter()
            .chain(atomos_testkit::qemu::failing(
                &UNSET_WITHOUT_ITS_NETWORKS.map(|(claim, _)| claim),
            ))
            .collect(),
        // Its daemon's line, which its answers come back on.
        ports: vec![qemu::asked(at)],
        ..described(at)
    };
    let machine = Machine::start(&enrolled_firmware(&at.join("keys"), at), at, &description);
    // Long enough for firmware to read a hundred and eighty megabytes off an
    // emulated disk and for systemd to finish, twice -- the start the
    // stand-in seals in, and the one after; short enough that a hang is a
    // failed test rather than a stopped pipeline.
    //
    // Without the terminal's own half of it: a boot is coloured, and a test
    // asserting on a sentence with escape sequences in the middle of it is a
    // test about a terminal. Its daemon's answers on its own line: the
    // start after the one the stand-in sealed in is its daemon's first,
    // by index -- the stand-in runs before `sysinit.target` and its success
    // starts the reboot, which ends every start still queued behind it,
    // the daemon's among them (it starts after `multi-user.target`), so the
    // sealing start's daemon never begins, and nothing it could have said is
    // read as the start after's.
    said_whole(
        &machine,
        atomos_test_image::fitting::SETUP_SEALED,
        Timeout::Boot,
    );
    let answered = &reported_at(&machine, 0, Timeout::Scenario);
    let _ = machine.waiting_for("the start after the sealing", Timeout::Boot, |said| {
        after_sealing(&plain(said)).contains("Reached target multi-user.target")
    });
    let every_answer = machine.answered();
    let started = plain(&machine.said());
    let said = after_sealing(&started);
    // The claims below are read from the daemon's own line alone, its
    // first start's round whole to its summary (`reported_at`), never from
    // the console, where its journal is said among the kernel's and
    // systemd's lines.

    it_handed_over(said);
    the_system_came_up(said);
    // Its system hashed by the processor's own instructions (roadmap
    // M15.87): the host's, as KVM gives them, or its model's.
    hashed_by(said, &description);
    // At its first start, the one the stand-in sealed in.
    assert!(
        started.contains("creating the pool system on mirror "),
        "the pool was not created on its two disks:\n{}",
        tail(&started)
    );
    // Handed its own passphrase as a file's path alone, and built with the
    // project's typed: neither, nor the ISP's password, said on its
    // console.
    let own = vault_secret(&at.join("office"), "machines/gw01/passphrase");
    assert!(
        ![own.as_str(), PASSPHRASE, "the ISP's password"]
            .iter()
            .any(|secret| started.contains(secret)),
        "a secret was said on the console"
    );
    answered_as_built_without_its_settings(answered, asked);
    // The networks no profile brings up have no card on this machine: what
    // is bound to one is not started with it ([`NO_DEVICE`]).
    let lacking: Vec<&str> = UNBOUND
        .iter()
        .filter(|(_, why)| *why == NO_DEVICE)
        .filter_map(|(claim, _)| claim.strip_prefix("networks:up/"))
        .collect();
    assert_eq!(lacking, ["private", "admin"]);
    nothing_failed_to_start_but(
        &started,
        &every_answer,
        &UNSET_WITHOUT_ITS_NETWORKS,
        &lacking,
    );
    // And the boot after the sealing waited for neither card.
    the_boot_waits_for_no_card(said, &lacking);
    the_raise_the_clock_holds_back_is_said(&machine);
    // Its writer's claim asks the time service first, over its interface,
    // whether the clock is synchronised, and fails at once where it does not
    // say so, the writer never started: it would hear the same, and its
    // start waits behind the raise's five minutes for the clock (roadmap
    // M9.95, asked by the coordinator on 2026-12-26). That a writer refuses a push while the clock is not set
    // is `atomos-update/tests/pushed.rs`'s (`UNSET_CLOCK`).
    let writer_clock = reported(answered)
        .into_iter()
        .find(|line| line.starts_with("TESTD failed updates:writer_clock "))
        .unwrap_or_else(|| panic!("updates:writer_clock not answered:\n{}", tail(answered)));
    assert!(
        writer_clock.contains(
            "the time service does not say that the clock is synchronised, so the writer, which \
             starts after"
        ),
        "{writer_clock}"
    );
    // Its journal handed out as it was written, which a failed run keeps:
    // the second start's. The first, the stand-in's, starts again before
    // its file systems are mounted, before the journal is readable by its
    // group, and is on its console alone.
    its_journal_came_out_of_every_start(at, 1);
}

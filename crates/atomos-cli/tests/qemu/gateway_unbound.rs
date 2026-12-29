// SPDX-License-Identifier: Apache-2.0

//! The gateway's configuration built without its settings, started on a
//! machine of its own: every claim it can hold so held, those it cannot
//! ([`super::UNBOUND`]) never asked. A seam of `qemu.rs`, whose tests start
//! it on the newest processor and on the oldest model atomos runs on.

use std::path::Path;

use atomos_qemu::machine::{self, Processor};
use atomos_testkit::qemu::{Machine, described, plain};
use atomos_testkit::timeout::Timeout;

use super::{
    BUILT_WITHOUT_ITS_SETTINGS, UNBOUND, UNSET_WITHOUT_ITS_NETWORKS,
    its_journal_came_out_of_its_last_start, nothing_to_raise_is_said_outstanding,
};
use crate::acceptance::booted::{
    beside_its_own, every_claim_it_makes_about_itself, hashed_by, it_handed_over, left_out_of,
    nothing_failed_to_start_but, pool_disks, pool_listed, reported, tail, the_system_came_up,
};
use crate::acceptance::building::{
    Starting, after_sealing, around, build_the_image, enrolled_firmware, flagship_sealed, output,
    signing_keys,
};
use crate::acceptance::kept::vault_secret;
use crate::acceptance::vaulted::PASSPHRASE;

/// The gateway's configuration, built in `at`, installed on its disks and
/// started on a machine of `processor`: it hands over, creates its pool and
/// holds every claim it makes but those it cannot built without its
/// settings ([`UNBOUND`]), which its daemon never asks.
pub(super) fn starts_holding_every_claim_it_can_unbound(at: &Path, processor: Processor) {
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
    // test about a terminal.
    let started = plain(&machine.until(
        &["TESTD summary", "Reached target multi-user.target"],
        Timeout::Boot.duration() * 2,
    ));
    let said = after_sealing(&started);
    // The round of the start after the sealing ended: what the claims
    // below are read from is the daemon's whole answer, never a part of it
    // -- the wait above fails where no summary came at all, and the
    // summary it found may be the first start's (2026-12-24: the round of
    // a machine whose clock nothing sets ran past the patience, and the
    // claims asked by then held all the same).
    assert!(
        said.contains("TESTD summary"),
        "the start after the sealing said no summary of its round:\n{}",
        tail(said)
    );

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
    let own = vault_secret(&at.join("office"), "passphrase_gw01");
    assert!(
        ![own.as_str(), PASSPHRASE, "the ISP's password"]
            .iter()
            .any(|secret| started.contains(secret)),
        "a secret was said on the console"
    );
    for claim in BUILT_WITHOUT_ITS_SETTINGS {
        assert!(
            reported(said)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered:\n{}",
            tail(said)
        );
    }
    // Every claim asked holds but the three told failing -- more than half
    // of them answered `ok`, the rest those only the prober or the
    // installer answers -- and none left out was asked: the credential
    // reached the daemon, which otherwise waits 195 s for what cannot hold.
    every_claim_it_makes_about_itself(said, &UNSET_WITHOUT_ITS_NETWORKS, asked / 2);
    let unasked: Vec<String> = said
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
    // fail as their report.
    for (claim, why) in UNSET_WITHOUT_ITS_NETWORKS {
        assert!(
            reported(said)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD failed {claim} "))),
            "{claim} is not untrue, where {why}:\n{}",
            tail(said)
        );
    }
    nothing_failed_to_start_but(&started, &UNSET_WITHOUT_ITS_NETWORKS);
    nothing_to_raise_is_said_outstanding(&machine);
    // Its writer's claim asks the kernel first whether the clock is set,
    // and fails at once where it is not, the writer never started: it would
    // hear the same, and its start waits behind the raise's five minutes
    // for the clock (roadmap M9.95, asked by the coordinator on
    // 2026-12-26). That a writer refuses a push while the clock is not set
    // is `atomos-update/tests/pushed.rs`'s (`UNSET_CLOCK`).
    let writer_clock = reported(said)
        .into_iter()
        .find(|line| line.starts_with("TESTD failed updates:writer_clock "))
        .unwrap_or_else(|| panic!("updates:writer_clock not answered:\n{}", tail(said)));
    assert!(
        writer_clock.contains(
            "the kernel does not say that the clock is set, so the writer, which starts after"
        ),
        "{writer_clock}"
    );
    // Its journal handed out as it was written, which a failed run keeps:
    // that of the start after the sealing, the one held to its claims. The
    // machine starts twice by design -- the stand-in's start, Setup's
    // installation, which ends by starting it again
    // (`SuccessAction=reboot`), and the sealed one after it -- and the
    // first may hand out entries of its own before it ends or none: the
    // stand-in counts the minimum to the installed version's day a step at
    // a time first, which takes the TPM some twenty seconds, while that
    // start mounts its file systems and starts the journal's writer, or not
    // yet; nothing orders the two. Those entries are Setup's start's, not
    // the machine's, and are not counted.
    its_journal_came_out_of_its_last_start(at, said);
}

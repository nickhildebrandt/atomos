// SPDX-License-Identifier: Apache-2.0

//! The vault a machine's TPM opens (decision 0258 as amended 2026-12-23,
//! D-20261223-0242), stage 3: atomos Setup -- stood in for by the test
//! image's program, at the first start alone -- seals the vault's
//! unlock key once, in its final form, for the start after, and the machine
//! starts again. From then on the keyring opens the seal itself, through
//! the TPM, before `sysinit.target`, with nothing typed and no credential
//! to open it by: at the first start of the installed system, which writes
//! nothing -- the seal's bytes and the TPM's NV indices as the stand-in
//! left them -- at every start after, and in each version `atomos publish`
//! pushes; a version that never starts falls back to the one before, which
//! opens it again; and another Secure Boot state -- another certificate in
//! db, so another PCR 7 -- opens nothing, said, asking for nothing (Q-484),
//! and the machine runs on without what needs its secrets (decision 0152,
//! which replaced the halt of decision 0031).

use std::path::Path;

use atomos_config::schema::vault::SEALED;
use atomos_testkit::qemu::{plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{powered_off_at_once, tail};
use crate::acceptance::sealed::{Sealed, sealed_by_its_tpm, the_firmware};
use crate::acceptance::slots::{
    Started, after_the_last, held_with_the_updater, starting, writes_said,
};

/// What the stand-in for atomos Setup says once the seal is on the ESP.
const SEALED_BY_THE_STAND_IN: &str = atomos_test_image::fitting::SETUP_SEALED;

/// What the keyring says of the unlock key it opened from the ESP's seal.
pub(super) fn opened_by_the_tpm() -> String {
    format!("the vault's unlock key is opened by the TPM from {SEALED}")
}

/// The claims a machine the TPM opens makes of its vault, each held at
/// every start that opened it.
const OPENED: [&str; 7] = [
    "vault:held_open/tpm",
    "vault:opened_by/tpm",
    "vault:not_opened_stops_itself/tpm",
    "vault:not_opened_falls_back/tpm",
    "vault:network_never_waits/tpm",
    "vault:sealed/tpm",
    "vault:sealed_moment_closed",
];

/// What PID 1 says once the machine is up, its vault open or not.
const RUNS_ON: &str = "Reached target multi-user.target";

/// What the kernel says where the machine halts, as a vault that did not
/// open made it until decision 0152.
const HALTED: &str = "reboot: System halted";

/// What atomos-init says where a version on trial did not start, each of
/// its tries (`atomos_init::boot::cannot_start`).
const ON_TRIAL: &str = atomos_init::boot::VERSION_CANNOT_START;

/// What a start that opened the vault from its seal says, and what it
/// does not: Setup's stand-in, a question, a place without the seal.
fn opened_from_the_seal(said: &str, start: &str) {
    for line in [
        opened_by_the_tpm(),
        // Ready once the vault is open (`Type=notify`).
        "Started atomos-keyring.service".to_owned(),
        format!("unmet condition check ConditionPathExists=!{SEALED}"),
    ] {
        assert!(said.contains(&line), "{start}: {line}:\n{}", tail(said));
    }
    for line in [
        SEALED_BY_THE_STAND_IN,
        "the vault's seal is written on",
        "lacks the vault's seal",
        "atomos-ask-password-serial",
    ] {
        assert!(!said.contains(line), "{start}: {line}:\n{}", tail(said));
    }
    held_with_the_updater(said, &OPENED);
}

#[test]
fn a_vault_its_tpm_opens_is_sealed_once_by_setup_and_opened_by_the_keyring_at_every_start() {
    let at = workspace();
    let sealed = sealed_by_its_tpm(&at);
    let firmware = the_firmware(&at, false);

    // Setup's start: the stand-in seals the unlock key once, on the ESP,
    // and the machine starts again -- which ends it here, so that what it
    // left is read before the installed system's first start.
    let setup = plain(&sealed.sealing_start(&at, &firmware));
    assert!(setup.contains(&starting(&sealed.first)), "{}", tail(&setup));
    for line in [
        format!("the vault's seal is written on {SEALED}"),
        SEALED_BY_THE_STAND_IN.to_owned(),
    ] {
        assert!(setup.contains(&line), "{line}:\n{}", tail(&setup));
    }
    let left = (sealed.seal(&at), Sealed::nv_indices(&at));
    assert!(!left.0.is_empty(), "a seal on the ESP");

    // The installed system's first start: opened from the seal, nothing
    // asked and nothing of the vault's written -- the seal's bytes as
    // Setup's stand-in left them, and no NV index of the vault's: the only
    // ones the first start defines are the minimum version's and the last
    // version proven, each by its own unit (decision 0094).
    let Started { mut machine, .. } = sealed.started(&at, &firmware);
    let first = plain(
        &machine.waiting_for("TESTD summary", Timeout::Boot.duration(), |said| {
            plain(said).contains("TESTD summary")
        }),
    );
    assert!(first.contains(&starting(&sealed.first)), "{}", tail(&first));
    opened_from_the_seal(&first, "the first start");
    machine
        .power_off(Timeout::Boot.duration())
        .expect("the machine shut down");
    drop(machine);
    assert_eq!(sealed.seal(&at), left.0, "the first start wrote no seal");
    let mut defined = left.1.clone();
    defined.extend([
        atomos_image::floor::INDEX,
        atomos_image::floor::proven::INDEX,
    ]);
    assert_eq!(
        Sealed::nv_indices(&at),
        defined,
        "the first start defined no NV index of the vault's"
    );

    // A start after it: opened again from the same seal, and the second
    // version, pushed, started and opening it alike.
    let Started { mut machine, port } = sealed.started(&at, &firmware);
    let again = plain(
        &machine.waiting_for("TESTD summary", Timeout::Boot.duration(), |said| {
            plain(said).contains("TESTD summary")
        }),
    );
    opened_from_the_seal(&again, "the start after");
    let publishing = Sealed::publishing(&sealed.second, port);
    let second = starting(&sealed.second.version);
    let said = plain(&machine.waiting_for(
        &format!("TESTD summary after the last {second:?}"),
        Timeout::Scenario.duration(),
        |said| after_the_last(&plain(said), &second).contains("TESTD summary"),
    ));
    opened_from_the_seal(after_the_last(&said, &second), "the second version");
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");

    // The third, spoiled past its parity: each try fails, and after three
    // the second starts again and opens the vault as before.
    let publishing = Sealed::publishing(&sealed.third, port);
    let said = plain(&machine.waiting_for(
        &format!("TESTD summary after a third {ON_TRIAL:?}"),
        Timeout::Scenario.duration() * 4,
        |said| {
            let said = plain(said);
            said.matches(ON_TRIAL).count() >= 3
                && after_the_last(&said, ON_TRIAL).contains("TESTD summary")
        },
    ));
    let back = after_the_last(&said, ON_TRIAL);
    assert!(back.contains(&second), "{}", tail(back));
    opened_from_the_seal(back, "the second version, fallen back to");
    assert_eq!(writes_said(&said), 2, "{}", tail(&said));
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(!published, "{publication}");
    assert!(
        publication.contains(&format!("flipped fell back to {}", sealed.second.version)),
        "{publication}"
    );
    // An ordinary shutdown, held up by nothing (measurement 0358).
    powered_off_at_once(&mut machine);
    drop(machine);
    assert_eq!(sealed.seal(&at), left.0, "no start sealed again");

    runs_on_without_its_vault(&sealed, &at);
}

/// The machine `sealed` built in `at` started in another Secure Boot state:
/// the seal is not this start's moment's, the keyring opens nothing, asks
/// for nothing, says how the vault is recovered, its fallback is asked, and
/// the machine runs on: no halt (decision 0152); powered off, its stop is
/// held up by nothing it started.
fn runs_on_without_its_vault(sealed: &Sealed, at: &Path) {
    let Started { mut machine, .. } = sealed.started(at, &the_firmware(at, true));
    // Every line asserted is waited for: the console writes the lines of
    // several units in no order among each other, and the target can be
    // reached before the line in which systemd said the keyring failed is
    // handed on to it -- as in part 4 of QA's look at d13bb87ea43.
    let said_all = [
        "the TPM opened no unlock key of the vault at this start",
        "each seal of the vault was refused",
        "is never asked for on the machine (Q-484): recover it through atomos Setup (M8.24)",
        "Failed to start atomos-keyring.service",
        "atomos-keyring.service: Triggering OnFailure= dependencies.",
        RUNS_ON,
    ];
    let refused = plain(&machine.waiting_for(
        "the machine running on without its vault, every line of it said, or halted",
        Timeout::Boot.duration(),
        |said| {
            let said = plain(said);
            said.contains(HALTED) || said_all.iter().all(|line| said.contains(line))
        },
    ));
    for line in said_all {
        assert!(refused.contains(line), "{line}:\n{}", tail(&refused));
    }
    for line in [HALTED, "atomos-ask-password-serial"] {
        assert!(!refused.contains(line), "{line}:\n{}", tail(&refused));
    }
    // Powered off at once: nothing it started holds its stop up, the
    // failed keyring's fallback among them (measurement 0358). Decision
    // 0152 §7 took away the halt by the keyring's failure, so the power-off
    // is the stop that is left to hold.
    powered_off_at_once(&mut machine);
}

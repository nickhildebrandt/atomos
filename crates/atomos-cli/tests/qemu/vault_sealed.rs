// SPDX-License-Identifier: Apache-2.0

//! The vault a machine's TPM opens (decision 0258), stage 3: the first
//! start opens what atomos Setup staged -- stood in for by the test image,
//! which writes it on the ESP and starts the machine again, so that
//! `atomos-init` reads it there and hands it on -- with nothing typed and no
//! credential to open it by, seals it again in full, and leaves the TPM's
//! mark after which nothing staged opens; `atomos publish` reaches the receiver the vault gives its key, the
//! version pushed starts and opens the vault by the full seal alone; a
//! version that never starts falls back to the one before, which opens it
//! again; and another Secure Boot state -- another certificate in db, so
//! another PCR 7 -- opens nothing, said, asking for nothing (Q-484), and the
//! machine runs on without what needs its secrets (decision 0152, which
//! replaced the halt of decision 0031).

use std::path::Path;

use atomos_testkit::qemu::{plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{
    powered_off_at_once, powered_off_at_once_after_restarts_of_its_own, tail,
};
use crate::acceptance::slots::{
    Sealed, Started, after_the_last, held_with_the_updater, sealed_by_its_tpm, starting,
    the_firmware, writes_said,
};

/// What `atomos-init` says of a full seal it hands on.
const HANDED_IN_FULL: &str = "atomos-init: the vault's passphrase sealed on the ESP is sealed as \
                              atomos seals it, and handed on to be opened";

/// What `atomos-init` says of a staged seal it hands on.
const HANDED_STAGED: &str = "atomos-init: the vault's passphrase sealed on the ESP is the one \
                             staged at installation, handed on to be opened and sealed again in \
                             full";

/// What the stand-in for atomos Setup says once the seal is on the ESP.
const STAGED_BY_THE_STAND_IN: &str = atomos_test_image::fitting::SETUP_STAGED;

/// What the unit that marks says once the TPM keeps the mark.
const MARKED: &str = "the TPM keeps the mark that the vault is sealed in full: a seal atomos \
                      Setup staged is never opened again (decision 0258)";

/// The claims a machine the TPM opens makes of its vault, each held at
/// every start that opened it.
const OPENED: [&str; 7] = [
    "vault:held_open/tpm",
    "vault:opened_by/tpm",
    "vault:not_opened_stops_itself/tpm",
    "vault:not_opened_falls_back/tpm",
    "vault:network_never_waits/tpm",
    "vault:sealed_in_full/tpm",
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

#[test]
fn a_vault_its_tpm_opens_is_sealed_at_the_first_start_and_opens_each_version_after() {
    let at = workspace();
    let sealed = sealed_by_its_tpm(&at);
    let Started { mut machine, port } = sealed.started(&at, &the_firmware(&at, false));

    // The first start: what Setup staged -- on the ESP, the machine
    // started again -- read there and handed on by atomos-init, opened
    // before sysinit.target, nothing asked and no credential the keyring
    // opens it by, sealed again in full -- into the directory Setup made,
    // which the unit that makes one leaves -- and the TPM's mark left.
    let said = plain(&machine.waiting_for(
        &format!("TESTD summary after {STAGED_BY_THE_STAND_IN:?}"),
        Timeout::Boot.duration() * 2,
        |said| {
            let said = plain(said);
            said.contains(STAGED_BY_THE_STAND_IN)
                && after_the_last(&said, STAGED_BY_THE_STAND_IN).contains("TESTD summary")
        },
    ));
    assert!(said.contains(&starting(&sealed.first)), "{}", tail(&said));
    let first = after_the_last(&said, STAGED_BY_THE_STAND_IN);
    for line in [
        HANDED_STAGED,
        "Finished atomos-vault-open.service",
        "unmet condition check ConditionPathIsDirectory=!/efi/EFI/atomos/vault",
        "Finished atomos-vault-seal.service",
        MARKED,
        "Finished atomos-vault-mark.service",
    ] {
        assert!(first.contains(line), "{line}:\n{}", tail(first));
    }
    assert_eq!(
        said.matches(STAGED_BY_THE_STAND_IN).count(),
        1,
        "staged once:\n{}",
        tail(&said)
    );
    assert!(
        !said.contains("atomos-ask-password-serial"),
        "a vault the TPM opens asks for nothing:\n{}",
        tail(&said)
    );
    held_with_the_updater(first, &OPENED);

    // The second version, pushed: started, the vault opened by the full seal
    // alone, nothing sealed again, and marked good.
    let publishing = Sealed::publishing(&sealed.second, port);
    let second = starting(&sealed.second.version);
    let said = plain(&machine.waiting_for(
        &format!("TESTD summary after the last {second:?}"),
        Timeout::Scenario.duration(),
        |said| after_the_last(&plain(said), &second).contains("TESTD summary"),
    ));
    let booted = after_the_last(&said, &second);
    for line in [HANDED_IN_FULL, "Finished atomos-vault-open.service"] {
        assert!(booted.contains(line), "{line}:\n{}", tail(booted));
    }
    for line in [
        "Starting atomos-vault-seal.service",
        "atomos-test: the vault is staged",
        HANDED_STAGED,
        MARKED,
    ] {
        assert!(!booted.contains(line), "{line}:\n{}", tail(booted));
    }
    held_with_the_updater(booted, &OPENED);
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
    assert!(back.contains(HANDED_IN_FULL), "{}", tail(back));
    held_with_the_updater(back, &OPENED);
    assert_eq!(writes_said(&said), 2, "{}", tail(&said));
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(!published, "{publication}");
    assert!(
        publication.contains(&format!("flipped fell back to {}", sealed.second.version)),
        "{publication}"
    );
    // An ordinary shutdown, held up by nothing (measurement 0358); its
    // stops not judged here, the three restarts of the version on trial
    // being atomos-init's, no stop of systemd's, but with the next
    // machine's, which shares the workspace's journal.
    powered_off_at_once_after_restarts_of_its_own(&mut machine);
    drop(machine);

    runs_on_without_its_vault(&sealed, &at);
}

/// The machine `sealed` built in `at` started in another Secure Boot state:
/// the seal is handed on -- its headers hold -- and opens nothing; the
/// keyring opens nothing either, asks for nothing, says how the vault is
/// recovered, its fallback is asked, and the machine runs on: no halt
/// (decision 0152); powered off, its stop is held up by nothing it started.
fn runs_on_without_its_vault(sealed: &Sealed, at: &Path) {
    let Started { mut machine, .. } = sealed.started(at, &the_firmware(at, true));
    // Every line asserted is waited for: the console writes the lines of
    // several units in no order among each other, and the target can be
    // reached before the line in which systemd said the keyring failed is
    // handed on to it -- as in part 4 of QA's look at d13bb87ea43.
    let said_all = [
        HANDED_IN_FULL,
        "Failed to start atomos-vault-open.service",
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

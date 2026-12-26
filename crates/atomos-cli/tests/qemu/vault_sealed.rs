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

use atomos_testkit::qemu::{Machine, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::tail;
use crate::acceptance::building::answered_after_staging;
use crate::acceptance::slots::{
    Sealed, Started, after_the_last, held_with_the_updater, reported_at_the_next_start,
    sealed_by_its_tpm, started_so_far, starting, the_firmware, writes_said,
};

/// What `atomos-init` says of a full seal it hands on.
const HANDED_IN_FULL: &str = "atomos-init: the vault's passphrase sealed on the ESP is sealed as \
                              atomos seals it, and handed on to be opened";

/// What `atomos-init` says of a staged seal it hands on.
const HANDED_STAGED: &str = "atomos-init: the vault's passphrase sealed on the ESP is the one \
                             staged at installation, handed on to be opened and sealed again in \
                             full";

/// What the stand-in for atomos Setup says once the seal is on the ESP.
const STAGED_BY_THE_STAND_IN: &str = atomos_engine::deliver::SETUP_STAGED;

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

/// What PID 1 says where a version on trial did not start.
const ON_TRIAL: &str = "This version is on trial: the machine starts again in a minute";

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
    let answers = answered_after_staging(&machine, Timeout::Boot.duration() * 2);
    let sealed_again = [
        HANDED_STAGED,
        "Finished atomos-vault-open.service",
        "unmet condition check ConditionPathIsDirectory=!/efi/EFI/atomos/vault",
        "Finished atomos-vault-seal.service",
        MARKED,
        "Finished atomos-vault-mark.service",
    ];
    let said = said_after_the_last(&machine, STAGED_BY_THE_STAND_IN, &sealed_again);
    assert!(said.contains(&starting(&sealed.first)), "{}", tail(&said));
    let first = after_the_last(&said, STAGED_BY_THE_STAND_IN);
    for line in sealed_again {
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
    held_with_the_updater(&answers, &OPENED);

    // The second version, pushed: started, the vault opened by the full seal
    // alone, nothing sealed again, and marked good -- its daemon's next
    // start.
    let before = started_so_far(&machine);
    let publishing = Sealed::publishing(&sealed.second, port);
    let second = starting(&sealed.second.version);
    let answers = reported_at_the_next_start(&machine, before, Timeout::Scenario.duration());
    let opened = [HANDED_IN_FULL, "Finished atomos-vault-open.service"];
    let said = said_after_the_last(&machine, &second, &opened);
    let booted = after_the_last(&said, &second);
    for line in opened {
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
    held_with_the_updater(&answers, &OPENED);
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");

    // The third, spoiled past its parity: each try fails, and after three
    // the second starts again and opens the vault as before -- its daemon's
    // next start once the third try restarted, no try having started it.
    let publishing = Sealed::publishing(&sealed.third, port);
    let _tried = machine.waiting_for(
        &format!("a third {ON_TRIAL:?}, then a restart"),
        Timeout::Scenario.duration() * 3,
        |said| {
            let said = plain(said);
            said.matches(ON_TRIAL).count() >= 3
                && after_the_last(&said, ON_TRIAL).contains("reboot: Restarting system")
        },
    );
    let answers = reported_at_the_next_start(
        &machine,
        started_so_far(&machine),
        Timeout::Scenario.duration(),
    );
    let said = said_after_the_last(&machine, ON_TRIAL, &[second.as_str(), HANDED_IN_FULL]);
    let back = after_the_last(&said, ON_TRIAL);
    assert!(back.contains(&second), "{}", tail(back));
    assert!(back.contains(HANDED_IN_FULL), "{}", tail(back));
    held_with_the_updater(&answers, &OPENED);
    assert_eq!(writes_said(&said), 2, "{}", tail(&said));
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(!published, "{publication}");
    assert!(
        publication.contains(&format!("flipped fell back to {}", sealed.second.version)),
        "{publication}"
    );
    machine
        .power_off(Timeout::Boot.duration())
        .expect("the machine shut down");
    drop(machine);

    runs_on_without_its_vault(&sealed, &at);
}

/// The machine `sealed` built in `at` started in another Secure Boot state:
/// the seal is handed on -- its headers hold -- and opens nothing; the
/// keyring opens nothing either, asks for nothing, says how the vault is
/// recovered, its fallback is asked, and the machine runs on: no halt
/// (decision 0152).
fn runs_on_without_its_vault(sealed: &Sealed, at: &Path) {
    let Started { machine, .. } = sealed.started(at, &the_firmware(at, true));
    let refused = plain(&machine.waiting_for(
        "the machine running on without its vault, or halted",
        Timeout::Boot.duration(),
        |said| {
            let said = plain(said);
            said.contains(RUNS_ON) || said.contains(HALTED)
        },
    ));
    for line in [
        HANDED_IN_FULL,
        "Failed to start atomos-vault-open.service",
        "is never asked for on the machine (Q-484): recover it through atomos Setup (M8.24)",
        "Failed to start atomos-keyring.service",
        "atomos-keyring.service: Triggering OnFailure= dependencies.",
        RUNS_ON,
    ] {
        assert!(refused.contains(line), "{line}:\n{}", tail(&refused));
    }
    for line in [HALTED, "atomos-ask-password-serial"] {
        assert!(!refused.contains(line), "{line}:\n{}", tail(&refused));
    }
}

/// What `machine` said, escape sequences gone, once what it said after the
/// last `marker` holds every one of `lines`, within an answer's patience:
/// the boot's own words, which its console may say after its daemon's
/// summary came on its own port.
fn said_after_the_last(machine: &Machine, marker: &str, lines: &[&str]) -> String {
    plain(&machine.waiting_for(
        &format!("{lines:?} after the last {marker:?}"),
        Timeout::Answer.duration(),
        |said| {
            let said = plain(said);
            let after = after_the_last(&said, marker);
            lines.iter().all(|line| after.contains(line))
        },
    ))
}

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
//! opens it again. Where it does not open, the machine runs without its
//! secrets, said, asking for nothing (Q-484, Q-499; decision 0152 §7 as
//! amended 2026-12-26, which replaced the halt of decision 0031): another
//! Secure Boot state -- another certificate in db, so another PCR 7 -- is
//! the machine's, and a version on trial is marked good all the same; a
//! seal that does not read is not, and a version on trial falls back (the
//! coordinator's ruling of 2026-12-24).

use std::path::Path;
use std::time::Duration;

use atomos_config::schema::vault::SEALED;
use atomos_testkit::qemu::{Machine, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{powered_off_at_once, tail};
use crate::acceptance::sealed::{Sealed, sealed_by_its_tpm, the_firmware};
use crate::acceptance::slots::{
    Started, after_the_last, held_with_the_updater, on_the_esp, starting, writes_said,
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
/// open made it until decision 0152; nor does a seal that does not read.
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

    another_secure_boot_state(&at, &sealed);
    a_seal_that_does_not_read(&at, &sealed);
}

/// The version `sealed`'s second, laid on its ESP as on trial: renamed with
/// three tries, as the writer lays a version it wrote; and the name it has
/// there, with `count`.
fn on_trial(sealed: &Sealed) -> impl Fn(&str) -> String + '_ {
    let named = move |count: &str| {
        format!(
            "::/{}/atomos_{}{count}.efi",
            atomos_image::disk::BOOT_IMAGES,
            sealed.second.version
        )
    };
    on_the_esp(
        &sealed.disk,
        &[("/usr/bin/mren", vec![named(""), named("+3")])],
    );
    named
}

/// The machine sealed by its TPM, `sealed` in `at`, started under another
/// Secure Boot state with its version on trial -- an update landing
/// together with a firmware update that moves PCR 7. The keyring tells the
/// seal apart as made for this image under another PCR 7, opens nothing,
/// asks for nothing, says why and how the vault is recovered, and the
/// machine runs without its secrets (Q-499, roadmap M7.34): what needs one
/// -- the receiver of pushed versions, given the vault's key -- does not
/// start, skipped by its condition on the keyring's socket that gives
/// secrets, and it answers its claims. The vault's gate ends with the
/// status declared its success, no unit fails, and the version is marked
/// good: a changed measured state is the machine's, never the version's
/// (the coordinator's ruling of 2026-12-24) -- systemd marks the boot good,
/// `updates:blessed` holds, and the UKI is left on the ESP under its own
/// name, uncounted, the one atomos Setup is the second profile of
/// (`@setup`, decision 0260), from which `atomos machine recover-vault`
/// recovers the vault (M8.24). Powered off, its stop is held up by nothing
/// it started (measurement 0358).
fn another_secure_boot_state(at: &Path, sealed: &Sealed) {
    let named = on_trial(sealed);
    let Started { mut machine, .. } = sealed.started(at, &the_firmware(at, true));
    let started = starting(&sealed.second.version);
    let said = [
        "[keyring-vault-not-opened] the vault did not open at this start: this machine's Secure \
         Boot state is not the one the vault was sealed in",
        "the vault's seal was made for another Secure Boot state of this machine: PCR 7 was",
        "recover it through atomos Setup, `atomos machine recover-vault` (M8.24)",
        // What needs a secret is skipped, not failed.
        "unmet condition check ConditionPathExists=/run/atomos-keyring/give",
        // On trial, and marked good: systemd's unit that renames the UKI
        // runs only where the boot was counted.
        "Finished systemd-bless-boot.service",
        "TESTD ok vault:not_opened_stops_itself/tpm ",
        // Up, and never halted (decision 0152 §7).
        RUNS_ON,
        "TESTD failed vault:held_open/tpm ",
        "TESTD ok updates:blessed ",
        started.as_str(),
        "TESTD summary",
    ];
    let degraded = said_all(
        &machine,
        "the daemon's summary, every line of the start said",
        &said.map(|line| (line, 1)),
        Timeout::Boot.duration() * 2,
    );
    for line in said {
        assert!(degraded.contains(line), "{line}:\n{}", tail(&degraded));
    }
    for line in [
        ON_TRIAL,
        HALTED,
        "atomos-ask-password-serial",
        "Failed to start atomos-keyring.service",
        "Failed to start atomos-vault-opened.service",
        "Dependency failed",
    ] {
        assert!(!degraded.contains(line), "{line}:\n{}", tail(&degraded));
    }
    // Powered off at once: nothing it started holds its stop up
    // (measurement 0358).
    powered_off_at_once(&mut machine);
    drop(machine);
    // Kept under its own name: listed, or the listing fails.
    on_the_esp(&sealed.disk, &[("/usr/bin/mdir", vec![named("")])]);
}

/// The breaker of [`another_secure_boot_state`]: the same version on trial,
/// in the Secure Boot state it was sealed in, its seal on the ESP damaged --
/// a cause that may be the version's, or that the version before may not
/// share. The vault stays shut and the gate fails at each start, so
/// `systemd-boot-check-no-failures` counts the one failed unit, the boot is
/// never marked good, and the updater starts the machine again (decision
/// 0067): the version on trial spends its three tries, and with no version
/// before keeping a try on this disk the machine stays, said, never
/// blessing it.
fn a_seal_that_does_not_read(at: &Path, sealed: &Sealed) {
    let named = on_trial(sealed);
    let damaged = at.join("seal.damaged");
    std::fs::write(&damaged, [0, 5, 1]).expect("written");
    let place = SEALED.strip_prefix("/efi").expect("the seal is on the ESP");
    on_the_esp(
        &sealed.disk,
        &[(
            "/usr/bin/mcopy",
            vec![
                "-o".to_owned(),
                damaged.display().to_string(),
                format!("::{place}"),
            ],
        )],
    );
    // The updater's word once the last try's boot did not complete.
    let stays = "atomos-update: the version that runs is on trial, its boot did not complete, \
                 and no version on the ESP has a try left";
    // And systemd's word on the last try's gate, which the console writes
    // as systemd says it, the updater's as the journal hands it on: either
    // may come first (the capture of 2026-12-28, the updater's line before
    // systemd's of the third start), so the wait ends once both are said.
    let gate_failed = "Failed to start atomos-vault-opened.service";
    let Started { mut machine, .. } = sealed.started(at, &the_firmware(at, false));
    let started = starting(&sealed.second.version);
    let counted = [
        (started.as_str(), 3),
        (
            "[keyring-vault-not-opened] the vault did not open at this start: the TPM opened no \
             unlock key of the vault: no ESP keeps a seal of the vault that reads",
            3,
        ),
        // The gate's failure starts the fallback at once (its `OnFailure=`,
        // decision 0152 §7 as amended 2026-12-26), which counts a try off
        // and starts the machine again -- twice, and then it stays.
        (gate_failed, 3),
        (
            "the version that runs is on trial, and its boot did not complete: the machine \
             starts again, a try counted off",
            2,
        ),
    ];
    // What is said beside them, once at least.
    let fallback = "atomos-vault-opened.service: Triggering OnFailure= dependencies.";
    let refused = said_all(
        &machine,
        &format!("{stays}, and the gate's third failure"),
        &[counted.as_slice(), &[(fallback, 1), (stays, 1)]].concat(),
        Timeout::Scenario.duration() * 4,
    );
    for (line, count) in counted {
        assert_eq!(
            refused.matches(line).count(),
            count,
            "{line}:\n{}",
            tail(&refused)
        );
    }
    for line in [fallback, stays] {
        assert!(refused.contains(line), "{line}:\n{}", tail(&refused));
    }
    for line in ["Finished systemd-bless-boot.service", HALTED] {
        assert!(!refused.contains(line), "{line}:\n{}", tail(&refused));
    }
    // Powered off at once: nothing it started holds its stop up, the
    // failed gate's fallback among them (measurement 0358).
    powered_off_at_once(&mut machine);
    drop(machine);
    // Its tries spent, never marked good: listed, or the listing fails.
    on_the_esp(&sealed.disk, &[("/usr/bin/mdir", vec![named("+0-3")])]);
}

/// What `machine` said once it said each of `lines` at least as often as its
/// count, or halted, within `patience` -- `awaited` saying what -- plain.
/// The console writes the lines of several units in no order among each
/// other, so a wait on one line can end before another line asserted is
/// handed on to it (part 4 of QA's look at d13bb87ea43): every line asserted
/// is waited for, and the assertions read what was said by then.
fn said_all(
    machine: &Machine,
    awaited: &str,
    lines: &[(&str, usize)],
    patience: Duration,
) -> String {
    plain(&machine.waiting_for(awaited, patience, |said| {
        let said = plain(said);
        said.contains(HALTED)
            || lines
                .iter()
                .all(|(line, count)| said.matches(line).count() >= *count)
    }))
}

// SPDX-License-Identifier: Apache-2.0

//! The vault a machine's TPM opens (decision 0258 as amended 2026-12-23,
//! D-20261223-0242), stage 3: atomos Setup -- stood in for by the test
//! image's program, at the first start alone -- seals the vault's
//! unlock key once, in its final form, for the start after, and the machine
//! starts again. From then on the early unit opens the seal, through the
//! TPM, before `sysinit.target`, and hands the keyring the unlock key
//! (decision 0258 as amended 2026-12-29), with nothing typed and no credential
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
use std::sync::LazyLock;
use std::time::Duration;

use atomos_config::schema::vault::SEALED;
use atomos_journal::message::test_setup::{
    TEST_SETUP_KEPT_WRITTEN, TEST_SETUP_MACHINE_RECORD_WRITTEN,
};
use atomos_journal::message::update::TRIAL_NO_TRY_LEFT;
use atomos_machine_record::handed;
use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, DAEMON, Machine, Machines, Said, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{
    powered_off_at_once, powered_off_at_once_after_restarts_of_its_own, tail,
};
use crate::acceptance::esp::records_zeroed;
use crate::acceptance::keyring_order;
use crate::acceptance::sealed::{Sealed, sealed_by_its_tpm, sealed_started_from, the_firmware};
use crate::acceptance::slots::{
    Started, held_with_the_updater, laid, of_the_start, on_the_esp, starting, version_built,
    versions, writes_said,
};
use crate::acceptance::slotted::Fitted;

/// What the stand-in for atomos Setup says once the seal is on the ESP, by
/// its message's name.
static SEALED_BY_THE_STAND_IN: LazyLock<String> =
    LazyLock::new(atomos_test_image::fitting::setup_installed);

/// What the stand-in for atomos Setup says as it writes the seal on a place
/// of the ESP, by its message's name.
static SEAL_WRITTEN: LazyLock<String> = LazyLock::new(|| {
    format!(
        "[{}] the vault's seal is written on ",
        TEST_SETUP_KEPT_WRITTEN.name
    )
});

/// What the early unit says of the unlock key it opened, and hands the
/// keyring -- the keyring too, where it was handed nothing --, from the
/// first set of the vault's files the machine record handed on: a machine
/// whose TPM holds atomos's NV indices -- one that takes updates -- has its
/// record begun at Setup's start, and the sets it hands on are tried before
/// the seal of the ESP's tree (decision 0304 §3).
pub(super) fn opened_by_the_tpm() -> String {
    format!("{OPENED_FROM}{}", handed_seal())
}

/// The words before the place the keyring opened the vault's unlock key
/// from, whichever it was.
pub(super) const OPENED_FROM: &str = "the vault's unlock key is opened by the TPM from ";

/// Where the first set of the vault's files the machine record hands on
/// keeps its seal.
fn handed_seal() -> String {
    format!("{}/{}", handed::set(1), handed::SEAL)
}

/// What the stand-in for atomos Setup says as it begins the machine record
/// on an ESP, by its message's name.
static RECORD_BEGUN: LazyLock<String> = LazyLock::new(|| {
    format!(
        "[{}] the machine record is begun on ",
        TEST_SETUP_MACHINE_RECORD_WRITTEN.name
    )
});

/// The claims a machine the TPM opens makes of its vault, each held at
/// every start that opened it: the seal refused to root once the moment is
/// over among them (roadmap M4.60).
const OPENED: [&str; 8] = [
    "vault:held_open/tpm",
    "vault:opened_by/tpm",
    "vault:not_opened_stops_itself/tpm",
    "vault:not_opened_falls_back/tpm",
    "vault:network_never_waits/tpm",
    "vault:sealed/tpm",
    "vault:seal_shut/tpm",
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
/// does not: Setup's stand-in, a question, a place without the seal -- on
/// its console, and its claims in its daemon's transcript.
fn opened_from_the_seal(said: &Said, start: &str) {
    for line in [
        opened_by_the_tpm(),
        // Ready once the vault is open (`Type=notify`).
        "Started atomos-keyring.service".to_owned(),
        format!("unmet condition check ConditionPathExists=!{SEALED}"),
    ] {
        assert!(said.contains(&line), "{start}: {line}:\n{}", tail(said));
    }
    for line in [
        SEALED_BY_THE_STAND_IN.as_str(),
        SEAL_WRITTEN.as_str(),
        "lacks the vault's seal",
        "atomos-ask-password-serial",
    ] {
        assert!(!said.contains(line), "{start}: {line}:\n{}", tail(said));
    }
    held_with_the_updater(said, &OPENED);
}

#[test]
fn a_vault_its_tpm_opens_is_sealed_once_by_setup_and_opened_by_the_keyring_at_every_start() {
    // One machine at a time, as the harness describes it, each dropped
    // before the next starts.
    let _machines = qemu::declared(Machines::of(1, qemu::MEMORY, Display::OF_A_MACHINE));
    let at = workspace();
    let sealed = sealed_by_its_tpm(&at);
    let firmware = the_firmware(&at, false);

    // Setup's start: the stand-in seals the unlock key once, on the ESP,
    // and the machine starts again -- which ends it here, so that what it
    // left is read before the installed system's first start.
    let setup = plain(&sealed.sealing_start(&at, &firmware));
    assert!(setup.contains(&starting(&sealed.first)), "{}", tail(&setup));
    for line in [
        format!("{}{SEALED}", *SEAL_WRITTEN),
        SEALED_BY_THE_STAND_IN.clone(),
        RECORD_BEGUN.clone(),
    ] {
        assert!(setup.contains(&line), "{line}:\n{}", tail(&setup));
    }
    let left = (sealed.seal(&at), Sealed::nv_indices(&at));
    assert!(!left.0.is_empty(), "a seal on the ESP");

    // The installed system's first start: opened from the seal, nothing
    // asked and nothing of the vault's written -- the seal's bytes as
    // Setup's stand-in left them, and no NV index defined: Setup's stand-in
    // defined every index of atomos's at its start, where the machine takes
    // updates, and nothing at run time defines one (decision 0094 as
    // amended 2026-12-26).
    let Started { mut machine, .. } = sealed.started(&at, &firmware);
    let first = machine
        .waiting_for("TESTD summary", Timeout::Boot.duration(), |said| {
            said.transcript().contains("TESTD summary")
        })
        .plain();
    assert!(first.contains(&starting(&sealed.first)), "{}", tail(&first));
    opened_from_the_seal(&first, "the first start");
    machine
        .power_off(Timeout::Boot.duration())
        .expect("the machine shut down");
    drop(machine);
    assert_eq!(sealed.seal(&at), left.0, "the first start wrote no seal");
    // Nothing at run time defines an NV index: atomos Setup defines each
    // (decision 0094 as amended 2026-12-26).
    assert_eq!(
        Sealed::nv_indices(&at),
        left.1,
        "the first start defined an NV index"
    );

    // A start after it: opened again from the same seal, and the second
    // version, pushed, started and opening it alike.
    let Started { mut machine, port } = sealed.started(&at, &firmware);
    let again = machine
        .waiting_for("TESTD summary", Timeout::Boot.duration(), |said| {
            said.transcript().contains("TESTD summary")
        })
        .plain();
    opened_from_the_seal(&again, "the start after");
    // Taken before the second version that restarts it is pushed: what its
    // daemon says from here on is the second version's start's.
    let from = machine.transcript().len();
    let publishing = Sealed::publishing(&sealed.second, port);
    let second = starting(&sealed.second.version);
    let said = machine
        .waiting_for(
            &format!("{second:?}, and TESTD summary after it"),
            Timeout::Scenario.duration(),
            |said| {
                plain(said).contains(&second) && said.transcript()[from..].contains("TESTD summary")
            },
        )
        .plain();
    opened_from_the_seal(&of_the_start(&said, &second, from), "the second version");
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");

    // The third, spoiled past its parity: each try fails, and after three
    // the second starts again and opens the vault as before.
    // Taken before the third is pushed, the second version's start having
    // reported: its tries never start the daemon, so what it says from here
    // on is the start fallen back to's.
    // Published from the third's copy of the project, which takes over the
    // record the second's publication left: a publish whose project does
    // not record the publication the machine took last stops before it
    // pushes anything (decision 0097 as amended 2026-12-31). A publish that
    // ends before any try ends the wait at once, with its words.
    let from = machine.transcript().len();
    sealed.record_taken_over();
    let publishing = Sealed::publishing(&sealed.third, port);
    let said = machine
        .waiting_for(
            &format!("TESTD summary after a third {ON_TRIAL:?}, or the publish's end before any"),
            Timeout::Scenario.duration() * 4,
            |said| {
                let tries = plain(said).matches(ON_TRIAL).count();
                (tries >= 3 && said.transcript()[from..].contains("TESTD summary"))
                    || (tries == 0 && publishing.has_ended())
            },
        )
        .plain();
    if !said.contains(ON_TRIAL) {
        let (_, publication) = publishing.ended(Timeout::Answer);
        panic!("the third version's publish ended before any try:\n{publication}");
    }
    let back = of_the_start(&said, ON_TRIAL, from);
    assert!(back.contains(&second), "{}", tail(&back));
    opened_from_the_seal(&back, "the second version, fallen back to");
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
    assert_eq!(sealed.seal(&at), left.0, "no start sealed again");

    another_secure_boot_state(&at, &sealed);
    a_seal_that_does_not_read(&at, &sealed);
}

/// The version `sealed`'s second, laid on its ESP as on trial: its system
/// entry renamed with three tries, as the writer lays a version it wrote
/// (roadmap M8.32); and the name the entry has there, with `count`.
fn on_trial(sealed: &Sealed) -> impl Fn(&str) -> String + '_ {
    let named = move |count: &str| {
        format!(
            "::/{}/atomos_{}{count}{}",
            atomos_image::entries::ENTRIES,
            sealed.second.version,
            atomos_image::entries::ENDING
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
/// `updates:blessed` holds, and the version's system entry is left on the
/// ESP under its own name, uncounted, beside atomos Setup's entry of the
/// same UKI, which starts its second profile (`options @1`, decision 0260,
/// roadmap M8.32) and from which `atomos machine recover-vault` recovers
/// the vault (M8.24). Powered off, its stop is held up by nothing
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
        // On trial, and marked good: systemd's unit that renames the
        // system entry runs only where the boot was counted.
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
        assert!(
            count_said(&degraded, line) > 0,
            "{line}:\n{}\nits daemon said:\n{}",
            tail(&degraded),
            tail(degraded.transcript())
        );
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
/// in the ESP's tree, and both copies of the machine record zeroed, which
/// would otherwise hand on the seal they hold ([`records_zeroed`]) --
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
    records_zeroed(&sealed.disk);
    // The updater's word once the last try's boot did not complete: its
    // unit ends by itself, so it says the catalogue's message by its
    // stream, the name before the text (decision 0256 as amended
    // 2026-12-26).
    let stays = format!(
        "[{}] the version that runs is on trial, its boot did not complete, and no version on \
         the ESP has a try left",
        TRIAL_NO_TRY_LEFT.name
    );
    // And systemd's word on the last try's gate, which the console writes
    // as systemd says it, the updater's as its stream hands it on: either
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
        &[counted.as_slice(), &[(fallback, 1), (stays.as_str(), 1)]].concat(),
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
    for line in [fallback, stays.as_str()] {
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

/// What PID 1 says of the sets of the vault's files the machine record
/// hands on, before their count.
const HANDED: &str = "atomos-init: the sets of the vault's files the machine record hands \
                      on to the unit that opens it: ";

/// The keyring's word where no seal it read opened the vault.
const NOT_OPENED: &str = "[keyring-vault-not-opened] the vault did not open at this start: the \
                          TPM opened no unlock key of the vault: no ESP keeps a seal of the \
                          vault that reads";

/// Verifies: REQ-BOOT-249. Technique: scenario, with its breaker -- one
/// machine whose vault its TPM opens, installed by the stand-in for atomos
/// Setup, which begins the machine record on its ESP; then the vault's
/// seal and master wrap in the ESP's tree spoiled in place, as a lost
/// cluster leaves them; then both copies of the record zeroed too. Oracle:
/// what PID 1, the keyring and the daemon say -- with the tree's files
/// spoiled the vault opens by the TPM from the set the record handed on,
/// the tree's seal said lacking; with both copies zeroed the machine keeps
/// no record, PID 1 hands on nothing and says nothing of it, the vault
/// stays shut, said, and the machine runs on without its
/// secrets, never halted (decision 0152 §7). The tree's files are spoiled
/// rather than deleted: a missing seal is the stand-in's sign that Setup
/// has not run, and it would install the machine again; a FAT that lost
/// `EFI/` whole is 64-bootheal's to heal.
#[test]
fn a_vault_whose_files_the_esp_s_tree_spoiled_opens_from_the_machine_record() {
    let _machines = qemu::declared(Machines::of(1, qemu::MEMORY, Display::OF_A_MACHINE));
    let at = workspace();
    let first = at.join("first");
    let [earliest, _, _] = versions();
    let (fitted, version) = version_built(
        &first,
        "",
        Fitted {
            pushed: true,
            breaking: false,
            sealed: true,
            laid_over: &[],
        },
        &earliest,
    );
    let disk = laid(
        &at,
        &first,
        &fitted,
        atomos_boot_disk::sector::Size::Bytes512,
    );
    let firmware = the_firmware(&at, false);
    // Setup's start: the seal, its wraps and the record's first generation.
    let Started { mut machine, .. } =
        sealed_started_from(&disk, &at, &firmware, atomos_qemu::machine::Reboot::Ends);
    let setup = plain(&machine.finished(Timeout::Boot.duration() * 2));
    for line in [SEALED_BY_THE_STAND_IN.as_str(), RECORD_BEGUN.as_str()] {
        assert!(setup.contains(line), "{line}:\n{}", tail(&setup));
    }
    drop(machine);

    // The tree's seal and master wrap spoiled: opened from the record.
    let spoiled = at.join("spoiled");
    std::fs::write(&spoiled, [0, 5, 1]).expect("written");
    let tree = SEALED.strip_prefix("/efi").expect("the seal is on the ESP");
    let master = Path::new(tree)
        .with_file_name(handed::MASTER)
        .display()
        .to_string();
    on_the_esp(
        &disk,
        &[tree, master.as_str()].map(|place| {
            (
                "/usr/bin/mcopy",
                vec![
                    "-o".to_owned(),
                    spoiled.display().to_string(),
                    format!("::{place}"),
                ],
            )
        }),
    );
    let Started { mut machine, .. } = sealed_started_from(
        &disk,
        &at,
        &firmware,
        atomos_qemu::machine::Reboot::Restarts,
    );
    let said = plain(
        &machine.waiting_for("TESTD summary", Timeout::Boot.duration(), |said| {
            let said = plain(said);
            said.contains("TESTD summary") || said.contains(HALTED)
        }),
    );
    assert!(said.contains(&starting(&version)), "{}", tail(&said));
    for line in [
        format!("{HANDED}1"),
        opened_by_the_tpm(),
        format!("{SEALED} lacks the vault's seal"),
        "Started atomos-keyring.service".to_owned(),
        "TESTD ok vault:opened_by/tpm ".to_owned(),
        "TESTD ok vault:held_open/tpm ".to_owned(),
    ] {
        assert!(said.contains(&line), "{line}:\n{}", tail(&said));
    }
    for line in [HALTED, NOT_OPENED, SEAL_WRITTEN.as_str()] {
        assert!(!said.contains(line), "{line}:\n{}", tail(&said));
    }
    powered_off_at_once(&mut machine);
    drop(machine);
    both_copies_zeroed(&at, &disk, &firmware);
}

/// The breaker of
/// [`a_vault_whose_files_the_esp_s_tree_spoiled_opens_from_the_machine_record`]:
/// the machine on `disk` in `at`, its tree's seal and master wrap spoiled,
/// both copies of its record zeroed as well, started in `firmware`.
/// Nothing is handed on, PID 1 says nothing of a record, and the vault
/// stays shut, said.
fn both_copies_zeroed(at: &Path, disk: &Path, firmware: &atomos_testkit::qemu::Firmware) {
    records_zeroed(disk);
    let Started { mut machine, .. } =
        sealed_started_from(disk, at, firmware, atomos_qemu::machine::Reboot::Restarts);
    let shut = said_all(
        &machine,
        "the keyring's word that the vault stayed shut, and the daemon's summary",
        &[(NOT_OPENED, 1), ("TESTD summary", 1)],
        Timeout::Boot.duration() * 2,
    );
    assert!(shut.contains(NOT_OPENED), "{}", tail(&shut));
    // A machine whose rooms are empty keeps no record, and PID 1 says
    // nothing of it (the coordinator, 2026-12-30).
    for line in [HALTED, OPENED_FROM, SEAL_WRITTEN.as_str(), HANDED] {
        assert!(!shut.contains(line), "{line}:\n{}", tail(&shut));
    }
    powered_off_at_once(&mut machine);
}

/// A table of the secrets NetworkManager asks the keyring for, laid over
/// the root of [`a_keyring_its_tpm_opens_before_the_bus_answers_once_the_bus_listens_seconds_later`]'s
/// machine, which makes none of its own: a wireless network's passphrase,
/// by an entry its vault holds -- the receiver's key, which it is made
/// with (`atomos_config::schema::vault::receiver_entry`) -- so that the
/// keyring holds it and its agent asks the bus. No profile has the uuid,
/// and NetworkManager never asks for it: the agent registers, and nothing
/// more.
const A_TABLE: (&str, &str) = (
    "/etc/atomos/secrets",
    "0f4e3c2a-1b2c-8d3e-9f40-aabbccddeeff\tlate\t802-11-wireless-security\tpsk\treceiver_flipped\n",
);

/// The drop-in that holds the system bus's socket back five seconds,
/// after the keyring the TPM opened is ready before `sysinit.target`, and
/// before systemd binds it (`ExecStartPre=` of a
/// socket unit runs before its sockets are made, systemd.socket(5)), laid
/// over the root of the machine of
/// [`a_keyring_its_tpm_opens_before_the_bus_answers_once_the_bus_listens_seconds_later`].
const A_LATE_BUS: (&str, &str) = (
    "/etc/systemd/system/dbus.socket.d/96-atomos-test-late.conf",
    "[Socket]\nExecStartPre=/usr/bin/sleep 5\n",
);

/// What the machine of
/// [`a_keyring_its_tpm_opens_before_the_bus_answers_once_the_bus_listens_seconds_later`]
/// has laid over its root: [`A_TABLE`], [`A_LATE_BUS`], and what asks how
/// its systemd ordered the keyring ([`keyring_order::order_asked_over`]).
static LATE_BUS_LAID_OVER: LazyLock<[(&str, &str); 4]> = LazyLock::new(|| {
    let [unit, wanted] = keyring_order::order_asked_over();
    [A_TABLE, A_LATE_BUS, unit, wanted]
});

/// What systemd says once the system bus's socket listens.
const THE_BUS_LISTENS: &str = "Listening on dbus.socket";

/// What the keyring says once, where it waits for the system bus.
const WAITS_FOR_THE_BUS: &str = "the keyring answers NetworkManager once the system bus listens, and waits for it: the bus at \
     unix:path=/run/dbus/system_bus_socket could not be connected to: No such file or directory";

/// What the keyring says each time NetworkManager took it.
const TAKEN: &str = "NetworkManager took the keyring, and asks it for its networks' secrets";

/// Verifies: REQ-VAULT-351, REQ-BUS-153. Technique: scenario -- the TPM's
/// keyring ready before `sysinit.target`, the system bus's socket held back
/// five seconds after it ([`A_LATE_BUS`]), and a table of
/// secrets for its agent to answer ([`A_TABLE`]). Oracle: the console's
/// order as systemd and the keyring say it -- the keyring started before
/// the bus listens, that it waits said once before it, NetworkManager's
/// taking of it said after it -- and the vault's claims and the updater's
/// held as at every start the TPM opened it; and the keyring's order as
/// the machine's systemd says it ([`keyring_order::ordered`]): nothing
/// `local-fs.target` waits for waits for the keyring, which waits for
/// systemd's tmpfiles (decision 0327 as amended 2026-12-28).
#[test]
fn a_keyring_its_tpm_opens_before_the_bus_answers_once_the_bus_listens_seconds_later() {
    // One machine at a time, as the harness describes it, each dropped
    // before the next starts.
    let _machines = qemu::declared(Machines::of(1, qemu::MEMORY, Display::OF_A_MACHINE));
    let at = workspace();
    let first = at.join("first");
    let [earliest, _, _] = versions();
    let (fitted, version) = version_built(
        &first,
        "",
        Fitted {
            pushed: true,
            breaking: false,
            sealed: true,
            laid_over: &*LATE_BUS_LAID_OVER,
        },
        &earliest,
    );
    let disk = laid(
        &at,
        &first,
        &fitted,
        atomos_boot_disk::sector::Size::Bytes512,
    );
    let firmware = the_firmware(&at, false);
    // Setup's start, which seals the unlock key and ends here.
    let Started { mut machine, .. } =
        sealed_started_from(&disk, &at, &firmware, atomos_qemu::machine::Reboot::Ends);
    let setup = plain(&machine.finished(Timeout::Boot.duration() * 2));
    assert!(
        setup.contains(SEALED_BY_THE_STAND_IN.as_str()),
        "{}",
        tail(&setup)
    );
    drop(machine);
    // The installed system's first start: the keyring the TPM opened is
    // ready, the bus seconds after it.
    let Started { mut machine, .. } = sealed_started_from(
        &disk,
        &at,
        &firmware,
        atomos_qemu::machine::Reboot::Restarts,
    );
    let said = machine
        .waiting_for("TESTD summary", Timeout::Boot.duration(), |said| {
            said.transcript().contains("TESTD summary")
        })
        .plain();
    keyring_order::ordered(&at, "the TPM's keyring, the bus held back");
    assert!(said.contains(&starting(&version)), "{}", tail(&said));
    opened_from_the_seal(&said, "the start with the bus held back");
    let at_line = |line: &str| {
        said.find(line)
            .unwrap_or_else(|| panic!("{line}:\n{}", tail(&said)))
    };
    let (ready, listens, waits, taken) = (
        at_line("Started atomos-keyring.service"),
        at_line(THE_BUS_LISTENS),
        at_line(WAITS_FOR_THE_BUS),
        at_line(TAKEN),
    );
    assert!(
        waits < listens && ready < listens && listens < taken,
        "the keyring ready at {ready}, its wait said at {waits}, the bus listening at \
         {listens}, NetworkManager's taking said at {taken}:\n{}",
        tail(&said)
    );
    assert_eq!(
        said.matches(WAITS_FOR_THE_BUS).count(),
        1,
        "{}",
        tail(&said)
    );
    machine
        .power_off(Timeout::Boot.duration())
        .expect("the machine shut down");
}

/// What `machine` said once it said each of `lines` at least as often as its
/// count ([`count_said`]), or halted, within `patience` -- `awaited` saying
/// what -- its console plain.
/// The console writes the lines of several units in no order among each
/// other, so a wait on one line can end before another line asserted is
/// handed on to it (part 4 of QA's look at d13bb87ea43): every line asserted
/// is waited for, and the assertions read what was said by then.
fn said_all(machine: &Machine, awaited: &str, lines: &[(&str, usize)], patience: Duration) -> Said {
    machine
        .waiting_for(awaited, patience, |said| {
            let said = said.plain();
            said.contains(HALTED)
                || lines
                    .iter()
                    .all(|(line, count)| count_said(&said, line) >= *count)
        })
        .plain()
}

/// How many times `said` says `line`: a line of the daemon's, which begins
/// with [`DAEMON`], as the beginning of a line of its transcript; any other
/// anywhere on its console.
fn count_said(said: &Said, line: &str) -> usize {
    if line.starts_with(DAEMON) {
        said.transcript()
            .lines()
            .filter(|told| told.starts_with(line))
            .count()
    } else {
        said.matches(line).count()
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The SSH host key of a machine whose vault keeps none (decision 0065):
//! sealed to its TPM on the first boot by `atomos-init` in one process, its
//! record beside it, opened at every boot after; where it does not open --
//! another TPM, none, another Secure Boot state, a credential planted in its
//! place, another image's among them -- that start offers no SSH, makes no key, says why with the kept
//! key and the next step its cause names, and leaves the ESP as it was
//! (roadmap M4.278, M4.276); the step taken, the machine answers with its
//! key again. A key is made only at the installation's first start, which
//! the mark every disk atomos installs carries on its ESP tells: a key gone
//! from the ESP, with its record or without, is said and never made anew,
//! and the machine's own put back serves again. A first start without a
//! TPM serves no key it could not seal, and a power cut while a key is
//! sealed leaves a machine whose next start serves the key its ESP keeps.

#![expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;
use std::path::Path;

use atomos_init::host_identity::{Cause, Record};
use atomos_qemu::tpm_commands;
use atomos_testkit::qemu::{self, Firmware, Machines, Said, workspace};

use crate::acceptance::building::with_secure_boot_off;
use crate::{
    Machine, Timeout, acceptance, booted_from, build_from, card, changed_in_its_project,
    claim_held, described, enrolled_firmware, every_claim_it_makes_about_itself, host_keys_at,
    it_handed_over, machine, on_the_esp, plain, signing_keys, started_from, tail,
    with_ssh_forwarded,
};

#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_machine_whose_vault_keeps_no_key_keeps_it_sealed_to_its_tpm_across_reboots() {
    // Decision 0065 on a booted machine with no pool, and so no vault that
    // keeps its host key: the first boot makes the key and seals it to the
    // TPM, on the ESP, its record beside it -- `atomos-init` putting both
    // there in one process, proving the sealing first (M4.279); every boot
    // after opens it before sysinit.target and makes none, and a client is
    // shown the same key. Every boot on a TPM measures past the policy's
    // moment (`ssh:sealed_moment_closed`).
    //
    // Broken, each the way a machine's identity is lost unasked (roadmap
    // M4.276): another TPM -- a board replaced, a TPM cleared -- none, and
    // Secure Boot switched off, which PCR 7 measures. None opens the key:
    // that start says why, the kept key and the next step,
    // makes no key in the kept one's place and offers no SSH; the ESP keeps
    // the sealed key and its record byte for byte, and `ssh:host_key_sealed`
    // says it did not open. The step taken -- its TPM back, Secure Boot on
    // again -- the machine answers with its key again: a person's act, never
    // one of its own.
    //
    // Then a credential planted on the ESP in the key's place, sealed to
    // another image's policy key, or some weaker way: refused by PID 1 before anything opens it, said with the
    // kept key; no key made, the planted file never written over; the
    // machine's own put back, its key served again. Then the sealed key
    // taken away, its record left, and then the record too -- an ESP that
    // lost both: no key made, no SSH, said with the key the record names
    // while it is there; the machine's own put back, its key served again
    // (the owner's requirement of 2026-12-30: a machine's SSH identity never
    // changes by itself). Then a first start without a TPM, the
    // installation's mark laid again: a key made, its sealing refused
    // before the TPM is asked, said, and the key never served. Last, the
    // power cut while a first start seals its key: the start after it
    // serves the key the ESP keeps, its record beside it, the mark gone.
    // One machine at a time, each powered off before the next starts.
    let _machines = qemu::declared(Machines::of(1, MEMORY, machine::Display::OF_A_MACHINE));
    let at = workspace();
    let configuration =
        changed_in_its_project(&at, acceptance::login::BOUNDED_CONFIGURATION, |fixture| {
            fixture
        });
    signing_keys(&at.join("keys"));
    build_from(&at, &configuration.display().to_string());
    let enrolled = enrolled_firmware(&at.join("keys"), &at);
    // Two TPMs, each in a directory of its own.
    let (kept, other) = (at.join("kept"), at.join("other"));

    let first_tpm = Tpm::On(&kept);
    let (key, sealed) = made_once_and_sealed(&at, &enrolled, first_tpm);
    let recorded = recorded_in(&sealed, "first");
    eprintln!("first: the kept key is {key}");
    opened_again(&at, "again", &enrolled, first_tpm, &key);
    opened_once_every_failure_read_again(&kept);

    // Another TPM, none, and Secure Boot off: nothing opens, which the
    // journal says with why, the kept key and the next step;
    // no key made in its place, no SSH offered, and the ESP as it was.
    let (sealed_7, secure_boot_off) = (
        atomos_hexadecimal::encode(recorded.pcr_7),
        with_secure_boot_off(&at),
    );
    for (name, firmware, tpm, failing, cause, next) in [
        (
            "elsewhere",
            &enrolled,
            Tpm::On(&other),
            NO_SSH,
            Cause::OtherTpm.to_string(),
            Cause::OtherTpm.next_step(),
        ),
        (
            "without-a-tpm",
            &enrolled,
            Tpm::None,
            NO_SSH_WITHOUT_A_TPM,
            Cause::NoTpm.to_string(),
            Cause::NoTpm.next_step(),
        ),
        (
            "secure-boot-off",
            &secure_boot_off,
            first_tpm,
            NO_SSH,
            // PCR 7 as Secure Boot off measures it, which the run reads.
            format!("not {sealed_7} as when it was sealed: Secure Boot's state changed"),
            Cause::SecureBoot {
                sealed: [0; 32],
                now: [0; 32],
            }
            .next_step(),
        ),
    ] {
        let (said, none) = booted_sealing(&at, name, firmware, tpm, failing, Serving::None);
        assert_eq!(none, None, "{name} offered a host key");
        kept_unopened(&said, name, &cause, &key, &next);
        // The open unit opened nothing; Debian's unit made nothing.
        assert!(
            said.contains("Failed to start atomos-ssh-host-key-open.service"),
            "{name}:\n{}",
            tail(&said)
        );
        assert_eq!(
            ssh_on_the_esp(&at, name),
            sealed,
            "{name} changed the sealed key or its record"
        );
    }

    // The step taken -- its TPM back, Secure Boot on again: the start after
    // those that offered no SSH serves the key it keeps, opened again, as
    // their journal said it would -- nothing a start that could not open it
    // did stands in the way of the next (roadmap M4.281).
    opened_again(&at, "back", &enrolled, first_tpm, &key);

    refused_where_planted(&at, &enrolled, first_tpm, &key, &sealed);
    lost_and_never_made_anew(&at, &enrolled, first_tpm, &key, &sealed);
    first_without_a_tpm(&at, &enrolled);
    cut_while_sealing(&at, &enrolled, first_tpm);
}

/// The machine built in `at` started for the first time from `firmware` on
/// `tpm`: its key made once and sealed -- its directory on the ESP made
/// first where it is not there, the key sealed into it by `atomos-init`,
/// which says so, nothing opened -- and its record beside it naming the key
/// served and the TPM's storage root key, the installation's mark taken
/// away. The key, and the ESP's `EFI/ATOMOS/ssh` after.
fn made_once_and_sealed(
    at: &Path,
    firmware: &Firmware,
    tpm: Tpm<'_>,
) -> (String, BTreeMap<String, Vec<u8>>) {
    let (first, key) = booted_sealing(at, "first", firmware, tpm, &[], Serving::Key);
    let key = the_key_served(key, "first");
    // The key made is said with its public half, as a client is shown it
    // (D-20261227-1526-11: nothing made silently).
    let made = format!(
        "atomos-init: the SSH host key made at this start, {key}, is sealed at \
         /efi/EFI/ATOMOS/ssh/host.tpm, its record beside it at /efi/EFI/ATOMOS/ssh/host.rec"
    );
    for line in [
        "Finished sshd-keygen.service",
        &made,
        "Finished atomos-ssh-host-key-seal.service",
        // Nothing to open on a first boot: nothing handed on by PID 1, the
        // unit's condition unmet, which systemd says.
        "unmet condition check ConditionPathExists=/run/atomos-init/ssh-host-key.tpm",
    ] {
        assert!(first.contains(line), "{line}:\n{}", tail(&first));
    }
    assert!(
        !first.contains("Starting atomos-ssh-host-key-open.service"),
        "nothing to open on a first boot:\n{}",
        tail(&first)
    );
    sealed_and_held(&first, "first");
    let sealed = ssh_on_the_esp(at, "after-first");
    // The key and its record, and the installation's mark taken away: no
    // start makes a key on this ESP again.
    assert_eq!(
        sealed.keys().map(String::as_str).collect::<Vec<_>>(),
        [
            esp_file_name(atomos_init::host_identity::RECORD).as_str(),
            esp_file_name(atomos_init_interface::sealed_key::HOST_KEY.sealed).as_str()
        ],
        "the ESP after the first start"
    );
    let recorded = recorded_in(&sealed, "first");
    assert_eq!(recorded.key, key, "the record is of another key");
    assert!(
        recorded.storage_key.is_some(),
        "the record names no storage root key"
    );
    (key, sealed)
}

/// The machine built in `at` started as `name` from `firmware` on `tpm`,
/// which keeps `key`: handed on by PID 1, as sealed as atomos seals it,
/// opened, and served -- nothing made, sealed or said missing, the
/// directory the ESP keeps made once in the machine's life, and every claim
/// held.
fn opened_again(at: &Path, name: &str, firmware: &Firmware, tpm: Tpm<'_>, key: &str) {
    let (said, served) = booted_sealing(at, name, firmware, tpm, &[], Serving::Key);
    assert_eq!(
        the_key_served(served, name),
        key,
        "{name} answered with another host key"
    );
    for line in [
        "atomos-init: the SSH host key sealed on the ESP is sealed as atomos seals it, and handed \
         on to be opened",
        "Finished atomos-ssh-host-key-open.service",
    ] {
        assert!(said.contains(line), "{line} on {name}:\n{}", tail(&said));
    }
    for line in [
        "Starting sshd-keygen.service",
        "Starting atomos-ssh-host-key-seal.service",
        "Starting atomos-ssh-host-key-directory.service",
        "no record lies beside",
        "did not open at this start",
    ] {
        assert!(!said.contains(line), "{line} on {name}:\n{}", tail(&said));
    }
    sealed_and_held(&said, name);
}

/// That the boot of `name`, which `said` it could not open the sealed key,
/// made and sealed none in its place: one line in the journal says it
/// whole -- `cause`, the kept `key` and the `next` step --
/// Debian's unit and the sealing unit never started, and the claim says
/// the key did not open and is kept.
fn kept_unopened(said: &Said, name: &str, cause: &str, key: &str, next: &str) {
    let finding = said
        .lines()
        .find(|line| line.contains("did not open at this start, and is kept: "))
        .unwrap_or_else(|| panic!("{name} said no finding:\n{}", tail(said)));
    for part in [
        "atomos-init: the SSH host key sealed on the ESP did not open at this start, and is \
         kept: ",
        cause,
        ". This start offers no SSH, and no key is made in its place. ",
        &format!("The kept key is {key}. {next}"),
    ] {
        assert!(finding.contains(part), "{part} on {name}: {finding}");
    }
    for line in [
        "unmet condition check ConditionPathExists=/run/atomos-init/ssh-host-key-to-make",
        "and is kept: no key is made in its place, and this start offers no SSH",
    ] {
        assert!(said.contains(line), "{line} on {name}:\n{}", tail(said));
    }
    for line in [
        "Starting sshd-keygen.service",
        "Starting atomos-ssh-host-key-seal.service",
    ] {
        assert!(!said.contains(line), "{line} on {name}:\n{}", tail(said));
    }
    assert!(
        !claim_held(said, "ssh:host_key_sealed"),
        "{name}:\n{}",
        tail(said)
    );
}

/// Every file of the ESP's `EFI/ATOMOS/ssh` on the disk the machine built
/// in `at` starts from, by its name in lowercase -- FAT's names are the
/// same in whichever case, and the image writer's and the kernel's are
/// written in each -- as it lies there between two boots: copied out by
/// mtools into a directory named for `name`.
fn ssh_on_the_esp(at: &Path, name: &str) -> BTreeMap<String, Vec<u8>> {
    let into = at.join(format!("{name}.esp"));
    std::fs::create_dir(&into).expect("a directory of its own");
    let directory = Path::new(atomos_init::host_identity::RECORD)
        .parent()
        .expect("the record's directory");
    on_the_esp(
        &started_from(at),
        &[(
            "/usr/bin/mcopy",
            vec![
                "-s".to_owned(),
                "-n".to_owned(),
                format!("::/{}", directory.display()),
                into.display().to_string(),
            ],
        )],
    );
    // The one directory copied out, by whichever case mtools names it.
    let copied: Vec<_> = std::fs::read_dir(&into)
        .expect("the directory copied out")
        .map(|entry| entry.expect("an entry").path())
        .collect();
    let [copied] = &copied[..] else {
        panic!("{name}: mtools copied out {copied:?}")
    };
    std::fs::read_dir(copied)
        .expect("the directory copied out")
        .map(|entry| {
            let entry = entry.expect("an entry");
            (
                entry.file_name().to_string_lossy().to_ascii_lowercase(),
                std::fs::read(entry.path()).expect("a file copied out"),
            )
        })
        .collect()
}

/// The file name of `place` on the ESP, as [`ssh_on_the_esp`] keys it.
fn esp_file_name(place: &str) -> String {
    Path::new(place)
        .file_name()
        .expect("a file")
        .to_string_lossy()
        .into_owned()
}

/// What the record among `files` says: `name`'s.
fn recorded_in(files: &BTreeMap<String, Vec<u8>>, name: &str) -> Record {
    let record = files
        .get(&esp_file_name(atomos_init::host_identity::RECORD))
        .unwrap_or_else(|| panic!("no record on the ESP after {name}: {:?}", files.keys()));
    Record::read(record).unwrap_or_else(|why| panic!("{name}: {why}"))
}

/// The machine built in `at`, on the TPM `tpm`, which keeps `key` -- the
/// ESP's files `sealed` -- started with its sealed key taken off the ESP and
/// its record left, as whoever holds the disk for a moment may, and then
/// with its record taken too, as a damaged ESP may lose both: no key made
/// or served, said as the finding of a key gone -- with the key the record
/// names while it is there -- Debian's unit and the sealing never started,
/// and the ESP as it was left. The machine's own sealed key and record put
/// back, as the finding's next step says, the machine answers with its key
/// again: a machine's SSH identity never changes by itself (the owner's
/// requirement of 2026-12-30).
fn lost_and_never_made_anew(
    at: &Path,
    firmware: &Firmware,
    tpm: Tpm<'_>,
    key: &str,
    sealed: &BTreeMap<String, Vec<u8>>,
) {
    let next = atomos_init::host_identity::Missing::next_step();
    for (name, place, named) in [
        (
            "lost",
            atomos_init_interface::sealed_key::HOST_KEY.sealed,
            format!("The record beside its place names {key}, which the machine had. "),
        ),
        (
            "lost-both",
            atomos_init::host_identity::RECORD,
            "No record on the ESP says which key the machine had: the ESP lost both, was not \
             mounted, or this machine was never installed onto it. "
                .to_owned(),
        ),
    ] {
        on_the_esp(
            &started_from(at),
            &[("/usr/bin/mdel", vec![format!("::/{place}")])],
        );
        let before = ssh_on_the_esp(at, &format!("{name}-before"));
        let (said, none) = booted_sealing(at, name, firmware, tpm, NO_SSH, Serving::None);
        assert_eq!(none, None, "{name} offered a host key");
        let finding = said
            .lines()
            .find(|line| line.contains("no sealed SSH host key is on the ESP, and no "))
            .unwrap_or_else(|| panic!("{name} said no finding:\n{}", tail(&said)));
        for part in [
            "atomos-init: no sealed SSH host key is on the ESP, and no installation's mark says \
             one is to be made at this start: no key is made, as one made would be another \
             identity, and this start offers no SSH. ",
            named.as_str(),
            next.as_str(),
        ] {
            assert!(finding.contains(part), "{part} on {name}: {finding}");
        }
        for line in [
            "unmet condition check ConditionPathExists=/run/atomos-init/ssh-host-key-to-make",
            "unmet condition check ConditionPathExists=/run/atomos-init/ssh-host-key.tpm",
        ] {
            assert!(said.contains(line), "{line} on {name}:\n{}", tail(&said));
        }
        for line in [
            "Starting sshd-keygen.service",
            "Starting atomos-ssh-host-key-seal.service",
            "Starting atomos-ssh-host-key-open.service",
        ] {
            assert!(!said.contains(line), "{line} on {name}:\n{}", tail(&said));
        }
        assert!(
            !claim_held(&said, "ssh:host_key_sealed"),
            "{name}:\n{}",
            tail(&said)
        );
        assert_eq!(
            ssh_on_the_esp(at, name),
            before,
            "{name} changed what the ESP keeps"
        );
    }
    // The way back: the machine's own sealed key and its record put back.
    for (place, name) in [
        (
            atomos_init_interface::sealed_key::HOST_KEY.sealed,
            "lost-key-back",
        ),
        (atomos_init::host_identity::RECORD, "lost-record-back"),
    ] {
        written_on_the_esp(at, name, place, &sealed[&esp_file_name(place)]);
    }
    let (said, back) = booted_sealing(at, "lost-back", firmware, tpm, &[], Serving::Key);
    assert_eq!(
        the_key_served(back, "lost-back"),
        key,
        "the key put back is not the one served"
    );
    sealed_and_held(&said, "lost-back");
    assert_eq!(&ssh_on_the_esp(at, "lost-back"), sealed);
}

/// The machine built in `at` started without a TPM where its ESP keeps no
/// sealed key and the installation's mark -- laid again, as installing
/// anew lays it -- a first start: a key made, its sealing refused before
/// the TPM is asked, which the console says; the key never served, and
/// nothing put on the ESP nor taken from it.
fn first_without_a_tpm(at: &Path, firmware: &Firmware) {
    on_the_esp(
        &started_from(at),
        &[
            atomos_init_interface::sealed_key::HOST_KEY.sealed,
            atomos_init::host_identity::RECORD,
        ]
        .map(|place| ("/usr/bin/mdel", vec![format!("::/{place}")])),
    );
    written_on_the_esp(
        at,
        "mark",
        atomos_init_interface::sealed_key::HOST_KEY.mark,
        atomos_image::disk::HOST_KEY_TO_MAKE_SAYS,
    );
    let (said, none) = booted_sealing(
        at,
        "first-without-a-tpm",
        firmware,
        Tpm::None,
        NO_SSH_WITHOUT_A_TPM,
        Serving::None,
    );
    assert_eq!(none, None, "a key never sealed was served");
    for line in [
        "Finished sshd-keygen.service",
        "this machine has no TPM to seal its SSH host key to",
        "Failed to start atomos-ssh-host-key-seal.service",
    ] {
        assert!(said.contains(line), "{line}:\n{}", tail(&said));
    }
    assert!(
        !said.contains("atomos-init: the SSH host key made at this start, "),
        "{}",
        tail(&said)
    );
    assert_eq!(
        ssh_on_the_esp(at, "first-without-a-tpm"),
        BTreeMap::from([(
            esp_file_name(atomos_init_interface::sealed_key::HOST_KEY.mark),
            atomos_image::disk::HOST_KEY_TO_MAKE_SAYS.to_vec()
        )]),
        "a start without a TPM changed the ESP"
    );
}

/// The machine built in `at`, its ESP keeping no sealed key and the
/// installation's mark, started on
/// the TPM `tpm` and its power cut as soon as its console says the key made
/// at this start may be sealed -- the sealing unit's first command, said
/// through the journal, which reaches the console late: the cut falls
/// during the sealing or after it, where the run happens to be, and the run
/// says what the ESP kept. Whatever it kept is no sealed key and the mark,
/// or one whole with its record beside it
/// ([`atomos_init::sealing::Step::ORDER`]; every cut between two steps is
/// `atomos-init`'s `tests/sealing.rs`); and the start after the cut serves
/// the key the record names, sealed, the mark gone. That no key
/// is served before it is sealed is the units' order, held by
/// `atomos-modules`' `tests/ssh.rs`: the console's lines come by two ways,
/// the journal's and systemd's own, and their order on it is no order of
/// events.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn cut_while_sealing(at: &Path, firmware: &Firmware, tpm: Tpm<'_>) {
    const SEALING: &str = "the SSH host key made at this start may be sealed";
    let (machine, _port) = started_on(at, "cut-while-sealing", firmware, tpm, &[]);
    let said = plain(&machine.until(&[SEALING], Timeout::Boot.duration()));
    it_handed_over(&said);
    // The power cut: QEMU killed, nothing flushed by the machine.
    drop(machine);
    let left = ssh_on_the_esp(at, "cut");
    let (sealed, record, mark) = (
        esp_file_name(atomos_init_interface::sealed_key::HOST_KEY.sealed),
        esp_file_name(atomos_init::host_identity::RECORD),
        esp_file_name(atomos_init_interface::sealed_key::HOST_KEY.mark),
    );
    eprintln!("cut: the ESP kept {:?}", left.keys());
    assert!(
        left.keys().all(|file| *file == sealed
            || *file == record
            || *file == mark
            || file.starts_with(
                &atomos_syscall_process::replacement::STAGING_PREFIX.to_ascii_lowercase()
            )),
        "the cut left {:?}",
        left.keys()
    );
    assert!(
        !left.contains_key(&sealed) || left.contains_key(&record),
        "a sealed key without its record: {:?}",
        left.keys()
    );
    assert!(
        left.contains_key(&sealed) || left.contains_key(&mark),
        "neither a sealed key nor the installation's mark: {:?}",
        left.keys()
    );

    let (said, key) = booted_sealing(at, "after-the-cut", firmware, tpm, &[], Serving::Key);
    let key = the_key_served(key, "after-the-cut");
    sealed_and_held(&said, "after-the-cut");
    let kept = ssh_on_the_esp(at, "after-the-cut");
    assert_eq!(
        kept.keys().collect::<Vec<_>>(),
        [&record, &sealed],
        "what the ESP keeps after the start after the cut"
    );
    assert_eq!(
        recorded_in(&kept, "after-the-cut").key,
        key,
        "the key served is not the one recorded"
    );
    if left.contains_key(&sealed) {
        assert_eq!(
            kept[&sealed], left[&sealed],
            "the key the cut left was replaced"
        );
    }
}

/// The machine built in `at`, on the TPM `tpm`, which keeps `key` -- the
/// ESP's files `sealed` -- started with a credential planted on its ESP in
/// the key's place -- the ESP is not signed -- sealed with systemd's null
/// key, and with a host secret, both of which `systemd-creds decrypt` would
/// open however it is told, and one sealed as atomos seals it, but on
/// another TPM to another image's PCR public key, as an image signed with
/// another machine's policy key seals its own: PID 1 refuses each, saying
/// why with the kept key and the next step its refusal names, nothing opens
/// it, no key is made and the planted file stays as planted. The machine's own put back, as the next step says, the
/// machine answers with its key again.
fn refused_where_planted(
    at: &Path,
    firmware: &Firmware,
    tpm: Tpm<'_>,
    key: &str,
    sealed: &BTreeMap<String, Vec<u8>>,
) {
    use atomos_init_interface::sealed_key::Refusal;
    let kept = recorded_in(sealed, "planted").key;
    for (name, credential, why, refusal) in [
        (
            "planted-other-image",
            atomos_testkit::credentials::SEALED,
            "it is sealed to another public key than the image's",
            Refusal::OtherKey,
        ),
        (
            "planted-null",
            atomos_testkit::credentials::NULL,
            "it is sealed with systemd's null key, which anyone may seal with",
            Refusal::Large,
        ),
        (
            "planted-host",
            atomos_testkit::credentials::HOST,
            "it is sealed with a host secret alone, not to the TPM",
            Refusal::Large,
        ),
    ] {
        let next = Cause::Refused(refusal).next_step();
        planted(at, name, credential);
        let (said, none) = booted_sealing(at, name, firmware, tpm, NO_SSH, Serving::None);
        assert_eq!(none, None, "{name} offered a host key");
        kept_unopened(
            &said,
            name,
            &format!("PID 1 refused it before it was opened, as {why}"),
            &kept,
            &next,
        );
        assert!(
            said.contains(
                "unmet condition check ConditionPathExists=/run/atomos-init/ssh-host-key.tpm"
            ),
            "{name}:\n{}",
            tail(&said)
        );
        assert!(
            !said.contains("Starting atomos-ssh-host-key-open.service"),
            "{name} opened what was planted:\n{}",
            tail(&said)
        );
        let left = ssh_on_the_esp(at, name);
        let sealed_name = esp_file_name(atomos_init_interface::sealed_key::HOST_KEY.sealed);
        assert_eq!(
            left.get(&sealed_name).map(Vec::as_slice),
            Some(credential),
            "{name} wrote over what was planted"
        );
        assert_eq!(left.len(), sealed.len(), "{name} left {:?}", left.keys());
    }
    // The next step: the machine's own sealed key put back.
    let own = &sealed[&esp_file_name(atomos_init_interface::sealed_key::HOST_KEY.sealed)];
    planted(at, "put-back", own);
    let (said, back) = booted_sealing(at, "put-back", firmware, tpm, &[], Serving::Key);
    assert_eq!(
        the_key_served(back, "put-back"),
        key,
        "the key put back is not the one served"
    );
    sealed_and_held(&said, "put-back");
}

/// `credential` planted on the ESP of the disk the machine built in `at`
/// starts from, in its sealed host key's place, as whoever holds the disk
/// for a moment may ([`written_on_the_esp`]).
fn planted(at: &Path, name: &str, credential: &[u8]) {
    written_on_the_esp(
        at,
        name,
        atomos_init_interface::sealed_key::HOST_KEY.sealed,
        credential,
    );
}

/// `contents` written at `place` on the ESP of the disk the machine built
/// in `at` starts from, over what is there: by mtools, outside the machine,
/// through a file named for `name`.
fn written_on_the_esp(at: &Path, name: &str, place: &str, contents: &[u8]) {
    let file = at.join(format!("{name}.esp-file"));
    std::fs::write(&file, contents).expect("a writable workspace");
    on_the_esp(
        &started_from(at),
        &[(
            "/usr/bin/mcopy",
            vec![
                "-o".to_owned(),
                file.display().to_string(),
                format!("::/{place}"),
            ],
        )],
    );
}

/// What a boot that serves no host key says fails where it boots, as its
/// daemon is told (`atomos.failing`): the key it had, the agent that signs
/// with it, and every claim `sshd -T` answers -- the key it serves, the
/// policy, root's keys alone and each user let in -- as it has no key to
/// start with and offers no SSH (roadmap M4.278, M4.276): asked and said,
/// never waited for.
const NO_SSH: &[&str] = &[
    "ssh:host_key_sealed",
    "ssh:host_key_agent",
    "ssh:host_key_ed25519",
    "ssh:policy",
    "ssh:root_by_key_only",
    "ssh:allowed/",
];

/// And one without a TPM besides: no moment of a policy measured past,
/// which only a TPM measures.
const NO_SSH_WITHOUT_A_TPM: &[&str] = &[
    "ssh:host_key_sealed",
    "ssh:host_key_agent",
    "ssh:host_key_ed25519",
    "ssh:policy",
    "ssh:root_by_key_only",
    "ssh:allowed/",
    "ssh:sealed_moment_closed",
];

/// Whether a boot is to serve a host key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Serving {
    /// One, Ed25519.
    Key,
    /// None: the sealed key did not open, or the key made was not sealed,
    /// and nothing was served in its place.
    None,
}

/// The TPM a machine starts on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tpm<'a> {
    /// The one whose directory this is.
    On(&'a Path),
    /// None.
    None,
}

/// The one key a boot that serves its host key answered with, `name`'s.
fn the_key_served(key: Option<String>, name: &str) -> String {
    key.unwrap_or_else(|| panic!("{name} served no host key"))
}

/// The memory each machine of the test is given, in mebibytes.
const MEMORY: NonZeroU64 = machine::mebibytes(1024);

/// The machine built in `at` started as `name` from `firmware`, on `tpm`,
/// its daemon told that the claims `failing` names fail there, and the port
/// its SSH is forwarded to: each TPM in a directory of its own, the
/// machines started on it below it, as QEMU reaches every socket of a
/// machine's by its name in the machine's directory.
fn started_on(
    at: &Path,
    name: &str,
    firmware: &Firmware,
    tpm: Tpm<'_>,
    failing: &[&str],
) -> (Machine, u16) {
    let directory = match tpm {
        Tpm::On(directory) => directory.to_path_buf(),
        Tpm::None => at.join(name),
    };
    let workspace = directory.join(name);
    std::fs::create_dir_all(&workspace).expect("a directory for the machine");
    with_ssh_forwarded(|network| {
        Machine::start(
            firmware,
            &workspace,
            &machine::Machine {
                memory: MEMORY,
                disks: vec![booted_from(&started_from(at))],
                cards: vec![card("52:54:00:00:04:03", Some(0x10), network)],
                tpm: match tpm {
                    Tpm::On(directory) => {
                        Some(atomos_qemu::tpm::Tpm::named(directory, "tpm").expect("a name"))
                    }
                    Tpm::None => None,
                },
                directory: directory.clone(),
                credentials: atomos_testkit::qemu::failing(failing).into_iter().collect(),
                ..described(&workspace)
            },
        )
    })
}

/// What the machine built in `at` said while starting as `name`
/// ([`started_on`]) -- its console's words and its daemon's transcript --
/// and the one Ed25519 host key it showed a client before it was powered
/// off -- none where it was to serve none, which one
/// scan answers once the boot is over.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn booted_sealing(
    at: &Path,
    name: &str,
    firmware: &Firmware,
    tpm: Tpm<'_>,
    failing: &[&str],
    serving: Serving,
) -> (Said, Option<String>) {
    let (mut machine, port) = started_on(at, name, firmware, tpm, failing);
    let said = machine
        .until(
            &["TESTD summary", "Reached target multi-user.target"],
            Timeout::Boot.duration(),
        )
        .plain();
    it_handed_over(&said);
    acceptance::booted::failed_as_told(&said, failing);
    // A boot to serve none never starts sshd: nothing is scanned, and its
    // console never says sshd started.
    let keys = match serving {
        Serving::Key => host_keys_at(&machine, port, "ed25519", Timeout::Boot.duration()),
        Serving::None => {
            assert!(
                !said.contains(crate::acceptance::kept::SSHD_STARTED),
                "{name} started sshd"
            );
            Vec::new()
        }
    };
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    let expected = match serving {
        Serving::Key => 1,
        Serving::None => 0,
    };
    assert_eq!(
        keys.len(),
        expected,
        "Ed25519 host keys on {name}: {keys:?}"
    );
    // What the run shows of each boot: the key a client saw, and every line
    // the host key's units, `systemd-creds`, the PCR 12 check and systemd's
    // TPM units said.
    eprintln!("{name}: {keys:?}");
    for line in said.lines().filter(|line| {
        [
            "ssh-host-key-open",
            "ssh-host-key-seal",
            "the SSH host key sealed on the ESP",
            "systemd-creds",
            "sshd-keygen",
            "TPM to seal",
            "atomos-init: ",
            // What else reaches the TPM around the opening: whatever extends
            // a PCR while a policy session is open makes it start again.
            "Extended PCR",
            "tpm2-setup",
            "pcrmachine",
            "pcrfs",
            "pcrphase",
        ]
        .iter()
        .any(|unit| line.contains(unit))
    }) {
        eprintln!("{name}:   {line}");
    }
    // How often a PCR measured during its policy session made
    // `systemd-creds` start the session again (`TPM_RC_PCR_CHANGED`).
    eprintln!(
        "{name}: policy sessions failed by a PCR measured meanwhile: {}",
        said.lines()
            .filter(|line| line.contains("Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)"))
            .count()
    );
    (said, keys.into_iter().next())
}

/// The PCR the kernel's IMA measures into: Debian's kernel's
/// `CONFIG_IMA_MEASURE_PCR_IDX`, 10, which nothing of systemd's extends.
const IMA_PCR: u32 = 10;

/// What the TPM kept in `kept` was given, the oracle of what failed a policy
/// session, as no log of the machine's names IMA's measurements: one opening
/// in its life -- the first boot seals and opens nothing -- every session of
/// it that failed failed with `TPM_RC_PCR_CHANGED`, by a PCR the kernel's
/// IMA alone measured while it was open (its Secure Boot policy measures
/// each module loaded, never one of systemd's PCRs), and the opening ended
/// in the same unseal's success. `TPM_RC_PCR_CHANGED` is the TPM's "read
/// again", which `systemd-creds` answers with a new session by design
/// (roadmap M4.238): exact, not a count below its bound -- a session
/// failed with any other code is red at its first, and so is one no
/// unseal that succeeded follows.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn opened_once_every_failure_read_again(kept: &Path) {
    let given = std::fs::read_to_string(
        atomos_qemu::tpm::Tpm::named(kept, "tpm")
            .expect("a name")
            .commands(),
    )
    .expect("the TPM's commands");
    let openings =
        tpm_commands::openings(&tpm_commands::exchanges(&given).expect("the TPM's commands read"));
    eprintln!(
        "again: the openings, each failed session with its code and the PCRs measured while it \
         was open: {openings:?}"
    );
    let [opening] = openings.as_slice() else {
        panic!("one opening in the TPM's life, the second boot's, unsealed: {openings:?}");
    };
    assert!(
        opening.unsealed,
        "a failed session no unseal that succeeded follows: {opening:?}"
    );
    for failed in &opening.failed {
        assert_eq!(
            failed.code,
            tpm_commands::PCR_CHANGED,
            "a policy session failed with another code than TPM_RC_PCR_CHANGED: {failed:?}"
        );
        assert_eq!(
            failed.measured,
            BTreeSet::from([IMA_PCR]),
            "a policy session failed by another PCR than IMA's: {failed:?}"
        );
    }
}

/// That the boot of `name` which `said` it holds its host key sealed to
/// its TPM, in the agent, withheld from sshd -- and every other claim.
fn sealed_and_held(said: &Said, name: &str) {
    for claim in [
        "ssh:host_key_sealed",
        "ssh:sealed_moment_closed",
        "ssh:host_key_sealing_proven",
        "ssh:host_key_handed_kept",
        "ssh:host_key_ed25519",
        "ssh:host_key_agent",
        "ssh:host_key_withheld",
    ] {
        assert!(
            claim_held(said, claim),
            "{claim} on {name}:\n{}",
            tail(said)
        );
    }
    every_claim_it_makes_about_itself(said, &[], 20);
}

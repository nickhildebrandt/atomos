// SPDX-License-Identifier: Apache-2.0

//! The SSH host key of a machine whose vault keeps none (decision 0065):
//! sealed to its TPM on the first boot, opened at every boot after, a new
//! one sealed on another TPM -- said by its claim -- one of each boot's own
//! without a TPM, and the sealed one opened again once the TPM is back.

use std::path::Path;

use atomos_testkit::qemu::workspace;

use crate::{
    Machine, Timeout, acceptance, booted_from, build_from, card, changed_in_its_project, described,
    enrolled_firmware, every_claim_it_makes_about_itself, host_keys_at, it_handed_over, machine,
    plain, reported, signing_keys, started_from, tail, with_ssh_forwarded,
};

#[test]
fn a_machine_whose_vault_keeps_no_key_keeps_it_sealed_to_its_tpm_across_reboots() {
    // Decision 0065 on a booted machine with no pool, and so no vault that
    // keeps its host key: the first boot makes the key and seals it to the
    // TPM, on the ESP; every boot after opens it before sysinit.target and
    // makes none, and a client is shown the same key. Broken by another TPM
    // -- a board replaced, a TPM cleared -- which opens nothing: that boot
    // says so on the console, makes a key anew and seals it in place of the
    // old, and `ssh:host_key_sealed` says the key changed. Every boot on a
    // TPM measures past the policy's moment (`ssh:sealed_moment_closed`).
    // And without a TPM, which no atomos machine is: the key lasts
    // until the machine stops, the console and the claim say why, and the
    // key the TPM keeps survives it -- the TPM back, the machine answers
    // with it again.
    let at = workspace("built-sealed");
    let configuration =
        changed_in_its_project(&at, acceptance::login::BOUNDED_CONFIGURATION, |fixture| {
            fixture
        });
    signing_keys(&at.join("keys"));
    build_from(&at, &configuration.display().to_string());
    // Two TPMs, each in a directory of its own.
    let (kept, other) = (at.join("kept"), at.join("other"));

    // Made once, sealed.
    let (first, key) = booted_sealing(&at, "first", Some(&kept));
    // Its directory on the ESP made first, by the unit that does nothing
    // else, and the key sealed into it.
    for line in [
        "Finished atomos-ssh-host-key-directory.service",
        "Finished sshd-keygen.service",
        "Finished atomos-ssh-host-key-seal.service",
    ] {
        assert!(first.contains(line), "{line}:\n{}", tail(&first));
    }
    // Nothing to open on a first boot: the unit's condition unmet, which
    // systemd says, and the unit never started.
    assert!(
        first.contains("unmet condition check ConditionPathExists=/efi/EFI/atomos/ssh/host.tpm"),
        "{}",
        tail(&first)
    );
    assert!(
        !first.contains("Starting atomos-ssh-host-key-open.service"),
        "nothing to open on a first boot:\n{}",
        tail(&first)
    );
    sealed_and_held(&first, "first");

    // Opened, and nothing made.
    let (again, kept_key) = booted_sealing(&at, "again", Some(&kept));
    assert_eq!(
        kept_key, key,
        "the second boot answered with another host key"
    );
    assert!(
        again.contains("Finished atomos-ssh-host-key-open.service"),
        "{}",
        tail(&again)
    );
    for line in [
        "Starting sshd-keygen.service",
        "Starting atomos-ssh-host-key-seal.service",
        // The directory the ESP keeps: made once in the machine's life.
        "Starting atomos-ssh-host-key-directory.service",
    ] {
        assert!(!again.contains(line), "{line}:\n{}", tail(&again));
    }
    sealed_and_held(&again, "again");

    // Another TPM: nothing opens, which the console says; a key anew,
    // sealed in the old one's place.
    let (elsewhere, other_key) = booted_sealing(&at, "elsewhere", Some(&other));
    assert_ne!(other_key, key, "another TPM opened the key");
    for line in [
        "Failed to start atomos-ssh-host-key-open.service",
        "Finished sshd-keygen.service",
        "Finished atomos-ssh-host-key-seal.service",
    ] {
        assert!(elsewhere.contains(line), "{line}:\n{}", tail(&elsewhere));
    }
    // The claim says the machine answers with another key than it had.
    assert!(
        !claim_held(&elsewhere, "ssh:host_key_sealed"),
        "{}",
        tail(&elsewhere)
    );
    assert!(claim_held(&elsewhere, "ssh:sealed_moment_closed"));

    // No TPM at all: a key of the boot's own each time, said on the console
    // and by the claim -- and the sealed one left as it was.
    let mut unkept = Vec::new();
    for name in ["without-a-tpm", "without-a-tpm-again"] {
        let (said, made) = booted_sealing(&at, name, None);
        for line in [
            "Finished sshd-keygen.service",
            "this machine has no TPM to seal its SSH host key to",
            "Failed to start atomos-ssh-host-key-seal.service",
        ] {
            assert!(said.contains(line), "{line} on {name}:\n{}", tail(&said));
        }
        assert!(
            !claim_held(&said, "ssh:host_key_sealed"),
            "{name}:\n{}",
            tail(&said)
        );
        unkept.push(made);
    }
    assert_ne!(
        unkept[0], unkept[1],
        "a key without a TPM outlived its boot"
    );
    assert!(!unkept.contains(&other_key));

    // The TPM back: the key it keeps, opened again.
    let (back, back_key) = booted_sealing(&at, "back", Some(&other));
    assert_eq!(
        back_key, other_key,
        "the TPM's key did not survive a boot without it"
    );
    assert!(
        !back.contains("Starting sshd-keygen.service"),
        "{}",
        tail(&back)
    );
    sealed_and_held(&back, "back");
}

/// What the machine built in `at` said on its console while starting as
/// `name`, on the TPM whose directory is `tpm` or on none, and the one
/// Ed25519 host key it showed a client before it was powered off: each TPM
/// in a directory of its own, the machines started on it below it, as QEMU
/// reaches every socket of a machine's by its name in the machine's
/// directory.
fn booted_sealing(at: &Path, name: &str, tpm: Option<&Path>) -> (String, String) {
    let directory = tpm.map_or_else(|| at.join(name), Path::to_path_buf);
    let workspace = directory.join(name);
    std::fs::create_dir_all(&workspace).expect("a directory for the machine");
    let (mut machine, port) = with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), at),
            &workspace,
            &machine::Machine {
                memory: machine::mebibytes(1024),
                disks: vec![booted_from(&started_from(at))],
                cards: vec![card("52:54:00:00:04:03", Some(0x10), network)],
                tpm: tpm.map(|directory| {
                    atomos_qemu::tpm::Tpm::named(directory, "tpm").expect("a name")
                }),
                directory: directory.clone(),
                ..described(&workspace)
            },
        )
    });
    let said = plain(&machine.until(
        &["TESTD summary", "Reached target multi-user.target"],
        Timeout::Boot.duration(),
    ));
    it_handed_over(&said);
    let keys = host_keys_at(port, "ed25519", Timeout::Boot.duration());
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(keys.len(), 1, "one Ed25519 host key on {name}: {keys:?}");
    // What the run shows of each boot: the key a client saw, and every line
    // the host key's units, `systemd-creds`, the PCR 12 check and systemd's
    // TPM units said.
    eprintln!("{name}: {}", keys[0]);
    for line in said.lines().filter(|line| {
        [
            "ssh-host-key-open",
            "ssh-host-key-seal",
            "systemd-creds",
            "sshd-keygen",
            "TPM to seal",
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
    (said, keys[0].clone())
}

/// Whether the claim `claim` held on the boot that `said` it, failing a
/// boot that answered it not at all.
fn claim_held(said: &str, claim: &str) -> bool {
    reported(said)
        .iter()
        .find(|line| {
            line.starts_with(&format!("TESTD ok {claim} "))
                || line.starts_with(&format!("TESTD failed {claim} "))
        })
        .map_or_else(
            || panic!("{claim} was not answered:\n{}", tail(said)),
            |line| line.starts_with("TESTD ok "),
        )
}

/// That the boot of `name` which `said` it holds its host key sealed to
/// its TPM, in the agent, withheld from sshd -- and every other claim.
fn sealed_and_held(said: &str, name: &str) {
    for claim in [
        "ssh:host_key_sealed",
        "ssh:sealed_moment_closed",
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

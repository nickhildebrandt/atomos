// SPDX-License-Identifier: Apache-2.0

//! The SSH host key a machine's first boot makes (Q-128): kept in its vault
//! and the same at every boot after, and its agent, restarted or ended,
//! taking sshd with it and signing with the same key again; and the
//! machine's power cut hard just after a durable write of its vault at its
//! first start, opening it as last written at the next (Q-335).

use std::path::Path;

use atomos_qemu::machine;
use atomos_testkit::qemu::{
    self, Machine, Machines, Moment, Step, booted_from, card, described, enclosing, workspace,
};
use atomos_testkit::simulation::{Draws, SEED_VARIABLE, seed_of_the_run};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::image_at_most;
use crate::acceptance::booted::{
    every_claim_it_makes_about_itself, it_handed_over, reported, tail,
};
use crate::acceptance::building::{
    built_answering, created_on_its_member, enrolled_firmware, its_raw_disk, setup_credential,
    signing_keys, started_from,
};
use crate::acceptance::kept::{
    KEPT_CLAIMS, agent_and_sshd_after, host_keys_at, kept_in_its_project, machine_id, machine_own,
    with_ssh_forwarded,
};
use crate::acceptance::login::a_machine_to_log_in_to;
use crate::acceptance::slots::after_the_last;
use crate::acceptance::vaulted::PASSPHRASE;

/// The memory the kept machine is started with, at each start, in
/// mebibytes: what the test declares it at.
const MEMORY: std::num::NonZeroU64 = machine::mebibytes(2048);

/// What a machine `said` from its start after the test's stand-in for atomos
/// Setup sealed its vault, where the boot is the `sealing` one: the start the
/// claims are read of. All of it otherwise.
fn since_the_seal(said: &str, sealing: bool) -> &str {
    if sealing {
        after_the_last(said, &atomos_test_image::fitting::setup_installed())
    } else {
        said
    }
}

#[test]
fn a_machine_keeps_the_host_key_its_first_boot_made() {
    // Started twice, the first let go of before the second starts.
    let _machines = qemu::declared(Machines::of(1, MEMORY, machine::Display::OF_A_MACHINE));
    // Q-128 on a booted machine, twice: the first boot creates the pool and
    // its datasets (Q-370), makes the host key -- Ed25519 alone -- hands it
    // to the keyring, which keeps it in the device vault on the
    // pool, and the host key agent is given it as a credential, which sshd
    // signs through and never holds. The second boot makes none, and a
    // client is shown the same key. And Q-130: the first boot
    // makes the machine's ID on the ESP it booted from, and the second reads
    // the same one there.
    //
    // A machine of a project (round 15): its build makes the vault it
    // carries from the project's, under a passphrase of its own -- which
    // gives the unlock key the test's stand-in for atomos Setup seals to its
    // TPM at the first start, and which the project's vault keeps. Both
    // starts share the one TPM, as one machine's do.
    //
    // Its pool is OpenZFS's, whose module loads under `module.sig_enforce=1`
    // signed alone: built with a db key, and started on firmware that
    // enrols it.
    let at = workspace();
    let (vault, own) = kept_built(&at);
    let file = its_raw_disk(&at);

    // The boot named `name`; where `sealing`, the one the stand-in seals in
    // first, its claims read from the start after the seal.
    let boot = |name: &str, sealing: bool| {
        let (mut machine, port) = kept_started(&at, name, &vault, &own);
        // The daemon's lines, as its transcript holds them, are the
        // installed system's alone: the stand-in for atomos Setup starts
        // the machine again before the daemon runs.
        let said = machine
            .until(
                &["TESTD summary", "Reached target multi-user.target"],
                Timeout::Boot.duration() * if sealing { 2 } else { 1 },
            )
            .plain();
        it_handed_over(since_the_seal(&said, sealing));
        for claim in KEPT_CLAIMS {
            assert!(
                reported(&said)
                    .iter()
                    .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
                "{claim} was not answered on the {name} boot:\n{}",
                tail(&said)
            );
        }
        every_claim_it_makes_about_itself(&said, &[], 20);
        let keys = host_keys_at(&machine, port, "ed25519", Timeout::Boot.duration());
        // And no key of another kind: the machine has the one.
        let others = host_keys_at(&machine, port, "rsa,ecdsa", Timeout::Boot.duration());
        machine
            .power_off(Timeout::Boot.duration())
            .unwrap_or_else(|why| panic!("{why}"));
        assert_eq!(keys.len(), 1, "one Ed25519 host key: {keys:?}");
        assert!(keys[0].starts_with("ssh-ed25519 "), "{keys:?}");
        assert!(others.is_empty(), "keys of other kinds: {others:?}");
        (said, keys[0].clone())
    };

    let (first, key) = boot("first", true);
    assert!(
        first.contains("Finished sshd-keygen.service"),
        "the first boot made no key:\n{}",
        tail(&first)
    );
    assert!(
        first.contains("ssh_host_ed25519_key was kept for sshd-keygen.service"),
        "the first boot's key was not handed to the keyring:\n{}",
        tail(&first)
    );

    created_on_its_member(&first, "data", &file, "/dev/vda");
    let (again, kept) = boot("again", false);
    the_first_start_made_the_device_vault_and_said_so(&first, &again);
    assert_eq!(kept, key, "the second boot answered with another host key");
    assert!(
        !again.contains("creating the pool"),
        "the second boot created the pool again:\n{}",
        tail(&again)
    );
    let (id, made) = machine_id(&first);
    assert!(
        made,
        "the first boot found an ID it had not made:\n{}",
        tail(&first)
    );
    assert_eq!(
        machine_id(&again),
        (id, false),
        "the second boot did not read the ID the first made off the ESP"
    );
    assert!(
        !again.contains("Finished sshd-keygen.service"),
        "the second boot made a key again:\n{}",
        tail(&again)
    );
}

/// The first start that said `first` made the device vault and said so,
/// once; the start after it, which said `again`, opened it and said nothing
/// of the kind (decision 0033 as amended 2026-12-27: made once, as the
/// pool's record plans it at its creation). Said at info, which the journal
/// keeps and the keyring's own tests hold it to; the console shows its
/// words.
fn the_first_start_made_the_device_vault_and_said_so(first: &str, again: &str) {
    let made = |said: &str| {
        said.lines()
            .filter(|line| {
                line.contains(
                    "[keyring-device-vault-made] the device vault at \
                     /var/lib/atomos-keyring/vault/vault is made, empty: its pool's record \
                     holds it planned and not yet made",
                )
            })
            .count()
    };
    assert_eq!(
        (made(first), made(again)),
        (1, 0),
        "the device vault made at the first boot and opened at the second:\n{}\n{}",
        tail(first),
        tail(again)
    );
}

/// The kept machine built in `at`, a project of its own, its vault under a
/// passphrase of its own -- which gives the unlock key the test's stand-in
/// for atomos Setup seals to its TPM, and which the project's vault keeps
/// -- and the machine's own vault and that passphrase, as [`machine_own`]
/// reads them.
///
/// Its pool is OpenZFS's, whose module loads under `module.sig_enforce=1`
/// signed alone: built with a db key, and started on firmware that enrols
/// it.
fn kept_built(at: &Path) -> (String, String) {
    let configuration = kept_in_its_project(at, |fixture| fixture);
    signing_keys(&at.join("keys"));
    built_answering(
        at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let (vault, own) = machine_own(at, "kept");
    assert_ne!(own, PASSPHRASE, "the machine's passphrase is its own");
    (vault, own)
}

/// The kept machine built in `at` started from its disk, in a workspace
/// `name` of its own, on the one TPM of `at` that every start of it shares,
/// handed the image's key the stand-in for atomos Setup derives from its
/// vault `vault` by its passphrase `own` and seals to that TPM at the first
/// start, the machine then starting again (D-20261224-0120); and the port
/// of the loopback its sshd is forwarded at.
fn kept_started(at: &Path, name: &str, vault: &str, own: &str) -> (Machine, u16) {
    let workspace = at.join(name);
    std::fs::create_dir_all(&workspace).expect("a directory for the machine");
    with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), at),
            &workspace,
            &machine::Machine {
                memory: MEMORY,
                disks: vec![booted_from(&started_from(at))],
                cards: vec![card("52:54:00:00:04:01", Some(0x10), network)],
                credentials: vec![setup_credential(at, vault, own)],
                tpm: described(at).tpm,
                directory: enclosing(&[workspace.as_path(), at]),
                ..described(&workspace)
            },
        )
    })
}

/// The durable writes of the kept machine's vault at its first start, each
/// the step its writer says once the write is on the disk: the
/// installation's, its key wrap put last (decision 0258, amended
/// 2026-12-24 and 2026-12-27), said by the stand-in for atomos Setup once
/// every file is in place; the device vault's making, written whole before
/// the keyring says it (decision 0033); and the host key's keep into it,
/// said once the device vault holds it.
const VAULT_WRITES: [Moment<'static>; 3] = [
    Moment {
        step: Step {
            program: "atomos-test-setup",
            begins: "[test-setup-installed] ",
        },
        further: 0,
    },
    Moment {
        step: Step {
            program: "atomos-keyring",
            begins: "[keyring-device-vault-made] ",
        },
        further: 0,
    },
    Moment {
        step: Step {
            program: "atomos-keyring",
            begins: "[keyring-entry-kept] ",
        },
        further: 0,
    },
];

/// Verifies: REQ-VAULT-57, REQ-TEST-270. Technique: fault-injection, state-transition. Oracle: specification.
///
/// The specification: decision 0019 (a vault sealed whole: one whose lines
/// are not those its seal was made over does not open, so a write the cut
/// tore shows as a vault that does not open), decision 0033 (the device
/// vault written whole or not at all, its directory synced), decision 0258
/// as amended 2026-12-24 (a cut at any step of the installation leaves no
/// seal or a whole installation) and Q-335 (a machine cut off hard comes up
/// whole, every claim holding).
///
/// The kept machine's power cut hard at its first start just after one of
/// its vault's durable writes, the one the run's seed draws
/// ([`VAULT_WRITES`]), said: the next start opens its vault to what was
/// last written -- an installation said whole is not made again, a device
/// vault said made is opened rather than made again, a host key said kept
/// is the one it signs with and none is made again -- answers every claim,
/// those of what it keeps among them, and a start after it signs with the
/// same key and makes nothing again.
#[test]
fn a_machine_cut_off_as_its_vault_is_written_opens_it_as_last_written_at_its_next_start() {
    // One machine, cut and started again by itself.
    let _machines = qemu::declared(Machines::of(1, MEMORY, machine::Display::OF_A_MACHINE));
    let seed = seed_of_the_run().unwrap_or_else(|why| panic!("{why}"));
    let moment = VAULT_WRITES[Draws::of(seed).below(VAULT_WRITES.len())];
    println!("seed {seed} draws the cut after {moment:?}; {SEED_VARIABLE}={seed} draws it again");
    let at = workspace();
    let (vault, own) = kept_built(&at);

    let (mut machine, port) = kept_started(&at, "cut", &vault, &own);
    // Its first start seals its vault and starts again: the moment drawn
    // may lie in either boot.
    let cut = machine.cut_at(
        &moment,
        machine.console_mark(),
        Timeout::Boot.duration() * 2,
    );
    // Its next start, by itself, as a machine's whose power came back:
    // what it said after the cut.
    let _ = machine.waiting_for(
        "the summary of its start after the cut",
        Timeout::Boot.duration(),
        |_| {
            machine
                .started_after(cut.end)
                .transcript()
                .contains("TESTD summary")
        },
    );
    let next = machine.started_after(cut.end).plain();
    for claim in KEPT_CLAIMS {
        assert!(
            reported(&next)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered at the start after the cut:\n{}",
            tail(&next)
        );
    }
    every_claim_it_makes_about_itself(&next, &[], 20);
    let step = moment.step.begins;
    assert!(
        !next.contains(step),
        "the start after the cut wrote again what was said written ({step}):\n{}",
        tail(&next)
    );
    if step == "[keyring-entry-kept] " {
        assert!(
            !next.contains("Finished sshd-keygen.service"),
            "the start after the cut made a host key though one was said kept:\n{}",
            tail(&next)
        );
    }
    let key = host_keys_at(&machine, port, "ed25519", Timeout::Boot.duration());
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(key.len(), 1, "one Ed25519 host key: {key:?}");

    let (mut machine, port) = kept_started(&at, "after", &vault, &own);
    let after = machine
        .until(
            &["TESTD summary", "Reached target multi-user.target"],
            Timeout::Boot.duration(),
        )
        .plain();
    every_claim_it_makes_about_itself(&after, &[], 20);
    let signed = host_keys_at(&machine, port, "ed25519", Timeout::Boot.duration());
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(signed, key, "the start after signed with another host key");
    for made in [
        "Finished sshd-keygen.service",
        "[keyring-device-vault-made]",
        "[test-setup-installed]",
    ] {
        assert!(
            !after.contains(made),
            "the start after made again what it had ({made}):\n{}",
            tail(&after)
        );
    }
}

#[test]
fn the_host_key_agent_restarted_or_ended_takes_sshd_with_it_and_signs_again() {
    // The machine to log in to, raised to what its build's record says the
    // image needs: no more than an image whose UKI is half the ESP needs.
    let _machines = qemu::declared(Machines::of(
        1,
        crate::acceptance::login::MEMORY.max(image_at_most()),
        machine::Display::OF_A_MACHINE,
    ));
    // Without a pool, the agent killed -- as a crash ends it -- or restarted
    // by hand takes ssh.service with it (`Requires=`, `RestartMode=normal`),
    // a new connection is signed with the same key, and every claim holds.
    let at = workspace();
    let (mut machine, port, _) = a_machine_to_log_in_to(&at);
    let root = at.join("keys/ssh-root");
    let key = host_keys_at(&machine, port, "ed25519", Timeout::Boot.duration());
    assert_eq!(key.len(), 1, "one Ed25519 host key: {key:?}");
    for act in [
        "systemctl kill --signal=SIGKILL atomos-ssh-host-key-agent.service",
        "systemctl restart atomos-ssh-host-key-agent.service",
    ] {
        let after = agent_and_sshd_after(port, &root, act);
        assert_eq!(after, "agent anew ssh anew active", "{act}");
        let signed = host_keys_at(&machine, port, "ed25519", Timeout::Boot.duration());
        assert_eq!(signed, key, "not signed with the same key after: {act}");
    }
    crate::acceptance::connection::ended_before_its_claims(&machine, port);
    let again = machine.ask_again(Timeout::Scenario.duration());
    every_claim_it_makes_about_itself(&again, &[], 20);
    drop(machine);
}

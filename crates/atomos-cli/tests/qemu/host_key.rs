// SPDX-License-Identifier: Apache-2.0

//! The SSH host key a machine's first boot makes (Q-128): kept in its vault
//! and the same at every boot after, and its agent, restarted or ended,
//! taking sshd with it and signing with the same key again.

use atomos_qemu::machine;
use atomos_testkit::qemu::{
    self, Machine, Machines, booted_from, card, credential, described, workspace,
};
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
    KEPT_CLAIMS, agent_and_sshd_after, host_keys_at, kept_in_its_project, machine_id, vault_secret,
    with_ssh_forwarded,
};
use crate::acceptance::login::a_machine_to_log_in_to;
use crate::acceptance::vaulted::PASSPHRASE;

/// The memory the kept machine is started with, at each start, in
/// mebibytes: what the test declares it at.
const MEMORY: std::num::NonZeroU64 = machine::mebibytes(2048);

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
    // carries from the project's, under a passphrase of its own -- which its
    // hypervisor is handed, and which the project's vault keeps.
    //
    // Its pool is OpenZFS's, whose module loads under `module.sig_enforce=1`
    // signed alone: built with a db key, and started on firmware that
    // enrols it.
    let at = workspace();
    let configuration = kept_in_its_project(&at, |fixture| fixture);
    signing_keys(&at.join("keys"));
    built_answering(
        &at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let own = vault_secret(&at, "passphrase_kept");
    assert_ne!(own, PASSPHRASE, "the machine's passphrase is its own");
    let file = its_raw_disk(&at);

    let boot = |name: &str| {
        let workspace = at.join(name);
        std::fs::create_dir_all(&workspace).expect("a directory for the machine");
        let (mut machine, port) = with_ssh_forwarded(|network| {
            Machine::start(
                &enrolled_firmware(&at.join("keys"), &at),
                &workspace,
                &machine::Machine {
                    memory: MEMORY,
                    disks: vec![booted_from(&started_from(&at))],
                    cards: vec![card("52:54:00:00:04:01", Some(0x10), network)],
                    // Beside its passphrase, the image's key the stand-in
                    // for atomos Setup installs its vault with at the first
                    // start (D-20261224-0120).
                    credentials: vec![
                        credential("atomos.vault", &own),
                        setup_credential(&at, &own),
                    ],
                    ..described(&workspace)
                },
            )
        });
        let said = machine
            .until(
                &["TESTD summary", "Reached target multi-user.target"],
                Timeout::Boot.duration(),
            )
            .plain();
        it_handed_over(&said);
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

    let (first, key) = boot("first");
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
    let (again, kept) = boot("again");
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
    let again = machine.ask_again(Timeout::Scenario.duration());
    every_claim_it_makes_about_itself(&again, &[], 20);
    drop(machine);
}

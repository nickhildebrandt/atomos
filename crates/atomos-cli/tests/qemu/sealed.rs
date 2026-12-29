// SPDX-License-Identifier: Apache-2.0

//! The SSH host key of a machine whose vault keeps none (decision 0065):
//! sealed to its TPM on the first boot by `atomos-init` in one process,
//! opened at every boot after; on another TPM and without one nothing
//! opens, no key is made in its place and that start offers no SSH -- the
//! sealed key stays on the ESP as it was, said by its claim (roadmap
//! M4.278) -- and opens again once its TPM is back; a credential planted on
//! the ESP in its place -- another image's among them -- refused by PID 1
//! and never opened; and a first start without a TPM refused the sealing,
//! said.

#![expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::collections::BTreeSet;
use std::path::Path;

use atomos_qemu::tpm_commands;
use atomos_testkit::qemu::{Said, workspace};

use crate::{
    Machine, Timeout, acceptance, booted_from, build_from, card, changed_in_its_project,
    claim_held, described, enrolled_firmware, every_claim_it_makes_about_itself, host_keys_at,
    it_handed_over, machine, on_the_esp, signing_keys, started_from, tail, with_ssh_forwarded,
};

#[test]
fn a_machine_whose_vault_keeps_no_key_keeps_it_sealed_to_its_tpm_across_reboots() {
    // Decision 0065 on a booted machine with no pool, and so no vault that
    // keeps its host key: the first boot makes the key and seals it to the
    // TPM, on the ESP -- `atomos-init` putting it there in one process,
    // proving the sealing first (M4.279); every boot after opens it before
    // sysinit.target and makes none, and a client is shown the same key.
    // Broken by another TPM -- a board replaced, a TPM cleared -- which
    // opens nothing: the result the machine's key needs never comes, as it
    // never comes where the opening is counted done before it ended
    // (earlydone D5). That boot says so on the console, makes no key in the
    // kept one's place and offers no SSH: the sealed key stays on the ESP
    // byte for byte (M4.278), and `ssh:host_key_sealed` says it did not
    // open. Every boot on a TPM
    // measures past the policy's moment (`ssh:sealed_moment_closed`).
    // Without a TPM, which no atomos machine is, the same. Its TPM back,
    // the machine answers with its key again. Then a credential planted on
    // the ESP in the key's place, sealed to another image's policy key, or
    // some weaker way: refused by PID 1 before anything opens it, and a new
    // key sealed in its place. Last, a
    // first start without a TPM: a key made, its sealing refused before the
    // TPM is asked, said.
    let at = workspace();
    let configuration =
        changed_in_its_project(&at, acceptance::login::BOUNDED_CONFIGURATION, |fixture| {
            fixture
        });
    signing_keys(&at.join("keys"));
    build_from(&at, &configuration.display().to_string());
    // Two TPMs, each in a directory of its own.
    let (kept, other) = (at.join("kept"), at.join("other"));

    // Made once, sealed.
    let (first, key) = booted_sealing(&at, "first", Some(&kept), &[], Serving::Key);
    let key = the_key_served(key, "first");
    // Its directory on the ESP made first, by the unit that does nothing
    // else, and the key sealed into it, by atomos-init, which says so.
    for line in [
        "Finished atomos-ssh-host-key-directory.service",
        "Finished sshd-keygen.service",
        "atomos-init: the SSH host key made at this start is sealed at \
         /efi/EFI/atomos/ssh/host.tpm",
        "Finished atomos-ssh-host-key-seal.service",
    ] {
        assert!(first.contains(line), "{line}:\n{}", tail(&first));
    }
    // Nothing to open on a first boot: nothing handed on by PID 1, the
    // unit's condition unmet, which systemd says, and the unit never started.
    assert!(
        first.contains(
            "unmet condition check ConditionPathExists=/run/atomos-init/ssh-host-key.tpm"
        ),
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
    let (again, kept_key) = booted_sealing(&at, "again", Some(&kept), &[], Serving::Key);
    assert_eq!(
        the_key_served(kept_key, "again"),
        key,
        "the second boot answered with another host key"
    );
    // Handed on by PID 1, as sealed as atomos seals it, and opened.
    for line in [
        "atomos-init: the SSH host key sealed on the ESP is sealed as atomos seals it, and handed \
         on to be opened",
        "Finished atomos-ssh-host-key-open.service",
    ] {
        assert!(again.contains(line), "{line}:\n{}", tail(&again));
    }
    for line in [
        "Starting sshd-keygen.service",
        "Starting atomos-ssh-host-key-seal.service",
        // The directory the ESP keeps: made once in the machine's life.
        "Starting atomos-ssh-host-key-directory.service",
    ] {
        assert!(!again.contains(line), "{line}:\n{}", tail(&again));
    }
    sealed_and_held(&again, "again");
    opened_once_every_failure_read_again(&kept);

    // Another TPM, and none: nothing opens, which the console says; no key
    // made in its place, no SSH offered, and the sealed key on the ESP as it
    // was.
    let sealed = sealed_on_the_esp(&at, "before-elsewhere");
    for (name, tpm, failing) in [
        ("elsewhere", Some(other.as_path()), NO_SSH),
        ("without-a-tpm", None, NO_SSH_WITHOUT_A_TPM),
    ] {
        let (said, none) = booted_sealing(&at, name, tpm, failing, Serving::None);
        assert_eq!(none, None, "{name} offered a host key");
        kept_unopened(&said, name);
        assert_eq!(
            sealed_on_the_esp(&at, name),
            sealed,
            "{name} changed the sealed key"
        );
    }

    // Its TPM back: the start after those that offered no SSH serves the
    // key it keeps, opened again, as their journal said it would -- nothing
    // a start that could not open it did stands in the way of the next
    // (roadmap M4.281).
    let (back, back_key) = booted_sealing(&at, "back", Some(&kept), &[], Serving::Key);
    assert_eq!(
        the_key_served(back_key, "back"),
        key,
        "the machine's key did not survive the boots that could not open it"
    );
    assert!(
        !back.contains("did not open at this start"),
        "{}",
        tail(&back)
    );
    assert!(
        !back.contains("Starting sshd-keygen.service"),
        "{}",
        tail(&back)
    );
    sealed_and_held(&back, "back");

    refused_where_planted(&at, &kept, key);
    first_without_a_tpm(&at);
}

/// That the boot of `name`, which `said` it could not open the sealed key
/// PID 1 handed on, made and sealed none in its place: the opening failed,
/// said on the console, Debian's unit and the sealing unit skipped by their
/// condition, which systemd says, and the claim says the key did not open
/// and is kept.
fn kept_unopened(said: &Said, name: &str) {
    for line in [
        "Failed to start atomos-ssh-host-key-open.service",
        "unmet condition check ConditionPathExists=!/run/atomos-init/ssh-host-key.tpm",
        "and is kept: no key is made in its place, and this start offers no SSH",
        // What the journal says once the opening stopped, the next step
        // with it (roadmap M4.281).
        "atomos-init: the SSH host key sealed on the ESP did not open at this start, and is \
         kept: no key is made in its place, and this start offers no SSH. Start the machine \
         again: the start that opens the key serves it again.",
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

/// The sealed key on the ESP of the disk the machine built in `at` starts
/// from, as it lies there between two boots, read out by mtools through a
/// file named for `name`.
fn sealed_on_the_esp(at: &Path, name: &str) -> Vec<u8> {
    on_the_esp_read(at, atomos_init::sealed_key::HOST_KEY.sealed, name)
}

/// The file at `place` of the ESP of the disk the machine built in `at`
/// starts from, read out by mtools through a file named for `name`.
fn on_the_esp_read(at: &Path, place: &str, name: &str) -> Vec<u8> {
    let file = at.join(format!("{name}.read"));
    on_the_esp(
        &started_from(at),
        &[(
            "/usr/bin/mcopy",
            vec![
                "-n".to_owned(),
                format!("::/{place}"),
                file.display().to_string(),
            ],
        )],
    );
    std::fs::read(&file).expect("read off the ESP")
}

/// The machine built in `at` started without a TPM where its ESP keeps no
/// sealed key -- a first start: a key made and served, its sealing refused
/// before the TPM is asked, which the console says, and the claim fails.
fn first_without_a_tpm(at: &Path) {
    on_the_esp(
        &started_from(at),
        &[(
            "/usr/bin/mdel",
            vec![format!("::/{}", atomos_init::sealed_key::HOST_KEY.sealed)],
        )],
    );
    let (said, made) = booted_sealing(
        at,
        "first-without-a-tpm",
        None,
        NOTHING_TO_SEAL_TO,
        Serving::Key,
    );
    the_key_served(made, "first-without-a-tpm");
    for line in [
        "Finished sshd-keygen.service",
        "this machine has no TPM to seal its SSH host key to",
        "Failed to start atomos-ssh-host-key-seal.service",
    ] {
        assert!(said.contains(line), "{line}:\n{}", tail(&said));
    }
    assert!(
        !said.contains("atomos-init: the SSH host key made at this start is sealed"),
        "{}",
        tail(&said)
    );
}

/// The machine built in `at`, on the TPM whose directory is `tpm` and which
/// keeps `key`, started with a credential planted on its ESP in the key's
/// place -- the ESP is not signed -- sealed with systemd's null key, and
/// with a host secret, both of which `systemd-creds decrypt` would open
/// however it is told; and one sealed as atomos seals it, but on another TPM
/// to another image's PCR public key, as an image signed with another
/// machine's policy key, or one made anew, seals its own when it is started
/// from the same ESP: PID 1 refuses each, saying why, nothing opens it,
/// and the machine answers with a new key, sealed in its place, which the
/// claim says.
fn refused_where_planted(at: &Path, tpm: &Path, key: String) {
    let mut answered = vec![key];
    for (name, credential, why) in [
        (
            "planted-other-image",
            atomos_testkit::credentials::SEALED,
            "it is sealed to another public key than the image's",
        ),
        (
            "planted-null",
            atomos_testkit::credentials::NULL,
            "it is sealed with systemd's null key, which anyone may seal with",
        ),
        (
            "planted-host",
            atomos_testkit::credentials::HOST,
            "it is sealed with a host secret alone, not to the TPM",
        ),
    ] {
        planted(at, name, credential);
        let (said, made) = booted_sealing(at, name, Some(tpm), ANOTHER_KEY, Serving::Key);
        let made = the_key_served(made, name);
        for line in [
            &format!("atomos-init: the SSH host key sealed on the ESP is refused, as {why}"),
            "unmet condition check ConditionPathExists=/run/atomos-init/ssh-host-key.tpm",
            "Finished sshd-keygen.service",
            "atomos-init: the SSH host key made at this start is sealed at \
             /efi/EFI/atomos/ssh/host.tpm",
            "Finished atomos-ssh-host-key-seal.service",
        ] {
            assert!(said.contains(line), "{line} on {name}:\n{}", tail(&said));
        }
        assert!(
            !said.contains("Starting atomos-ssh-host-key-open.service"),
            "{name} opened what was planted:\n{}",
            tail(&said)
        );
        // The claim fails: the identity changed. Its reason, PID 1's line,
        // is held word for word where the claim's script is tested; the
        // daemon's line here shortens what the claim said.
        assert!(
            !claim_held(&said, "ssh:host_key_sealed"),
            "{name}:\n{}",
            tail(&said)
        );
        assert!(
            !answered.contains(&made),
            "{name} answered with a key it had"
        );
        answered.push(made);
    }
    // The first sealed key replaced -- the one planted first, another
    // image's, as no key was replaced before -- set aside on the FAT ESP,
    // whole, and never written over by those after it.
    assert_eq!(
        on_the_esp_read(at, atomos_init::sealing::REPLACED, "set-aside"),
        atomos_testkit::credentials::SEALED,
        "the first key replaced is not what is set aside"
    );
}

/// `credential` planted on the ESP of the disk the machine built in `at`
/// starts from, in its sealed host key's place, as whoever holds the disk
/// for a moment may: written by mtools, outside the machine, through a file
/// named for the boot `name` it is planted for.
fn planted(at: &Path, name: &str, credential: &[u8]) {
    let file = at.join(format!("{name}.cred"));
    std::fs::write(&file, credential).expect("a writable workspace");
    on_the_esp(
        &started_from(at),
        &[(
            "/usr/bin/mcopy",
            vec![
                "-o".to_owned(),
                file.display().to_string(),
                format!("::/{}", atomos_init::sealed_key::HOST_KEY.sealed),
            ],
        )],
    );
}

/// What a boot that answers with another host key than it had says fails
/// where it boots, as its daemon is told (`atomos.failing`): the claim that
/// the machine answers with the key it had -- asked and said, and never
/// waited for, as nothing in the boot makes the key it had come back.
const ANOTHER_KEY: &[&str] = &["ssh:host_key_sealed"];

/// What a boot whose sealed key did not open says fails where it boots:
/// the key it had, the agent that signs with it, and every claim `sshd -T`
/// answers -- the key it serves, the policy, root's keys alone and each
/// user let in -- as it has no key to start with and offers no SSH (roadmap
/// M4.278): asked and said, never waited for.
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

/// A first start without a TPM: a key of its own, not sealed, and no
/// moment measured past. What would put a sealed key on the ESP asks for
/// the credential before PCR 12, so it says that nothing was sealed there
/// too, and its claim holds.
const NOTHING_TO_SEAL_TO: &[&str] = &["ssh:host_key_sealed", "ssh:sealed_moment_closed"];

/// Whether a boot is to serve a host key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Serving {
    /// One, Ed25519.
    Key,
    /// None: the sealed key did not open, and nothing was made in its place.
    None,
}

/// The one key a boot that serves its host key answered with, `name`'s.
fn the_key_served(key: Option<String>, name: &str) -> String {
    key.unwrap_or_else(|| panic!("{name} served no host key"))
}

/// The PCR the kernel's IMA measures into: Debian's kernel's
/// `CONFIG_IMA_MEASURE_PCR_IDX`, 10, which nothing of systemd's extends.
const IMA_PCR: u32 = 10;

/// What the machine built in `at` said while starting as `name` -- its
/// console's words and its daemon's transcript -- on the TPM whose
/// directory is `tpm` or on none, its daemon told that the claims
/// `failing` names fail there, and the one Ed25519 host key it showed a
/// client before it was powered off -- none where it was to serve none,
/// which one scan answers once the boot is over: each TPM in a directory
/// of its own, the machines started on it below it, as QEMU reaches every
/// socket of a machine's by its name in the machine's directory.
fn booted_sealing(
    at: &Path,
    name: &str,
    tpm: Option<&Path>,
    failing: &[&str],
    serving: Serving,
) -> (Said, Option<String>) {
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
                credentials: atomos_testkit::qemu::failing(failing).into_iter().collect(),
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
    acceptance::booted::failed_as_told(&said, failing);
    let patience = match serving {
        Serving::Key => Timeout::Boot.duration(),
        Serving::None => std::time::Duration::ZERO,
    };
    let keys = host_keys_at(port, "ed25519", patience);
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

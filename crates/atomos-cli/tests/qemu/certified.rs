// SPDX-License-Identifier: Apache-2.0

//! The project's SSH host certificates on booted machines (decision 0268):
//! a client that trusts the project's authority alone takes a machine by
//! the certificate its image carries, without being asked; a machine
//! re-keyed and certified again by the same one line; a machine answering
//! with a key the authority did not certify refused; and a revoked key
//! refused -- each as the machine's own claims say it too.

#![expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::{Path, PathBuf};

use atomos_testkit::qemu::{self, Machines, Said, workspace};

use crate::common::administrator::acknowledging;
use crate::common::fixtures::{BY_STICK, bounded_updated_by_stick};
use crate::{
    Machine, PASSPHRASE, Timeout, acceptance, admitted, atomos_typed, booted_from, built_answering,
    card, changed_in_its_project, claim_held, described, enrolled_firmware, host_keys_at,
    it_handed_over, machine, on_the_esp, on_the_esp_making, signing_keys, started_from, tail,
    with_ssh_forwarded,
};

/// The memory the machine is started with, each time
/// ([`started_and_asked`]), in mebibytes: what the test declares it at.
const MEMORY: std::num::NonZeroU64 = machine::mebibytes(1024);

/// What `ssh -v` says once it took a host by its certificate.
const TAKEN: &str = "is known and matches the ED25519-CERT host certificate";

/// The bounded machine updated by stick ([`bounded_updated_by_stick`]) in
/// `at`, in a project of its own name, with the tests' administrator and
/// its vault, which the build makes the authority in -- its versions by
/// stick alone acknowledged once the administrator is admitted
/// ([`BY_STICK`]). Answers the machine's file.
fn certified_in_its_project(at: &Path) -> PathBuf {
    let configuration =
        changed_in_its_project(at, acceptance::login::BOUNDED_CONFIGURATION, |fixture| {
            bounded_updated_by_stick(&fixture)
        });
    let project = at.join(atomos_config::project::FILE);
    let renamed = std::fs::read_to_string(&project)
        .expect("the project")
        .replacen("name: bounded\n", "name: certified\n", 1);
    std::fs::write(&project, renamed).expect("renamed");
    admitted(at.as_os_str());
    acknowledging(at, "bounded.atomos.yaml", BY_STICK);
    configuration
}

/// The claims of the machine's own client a first image holds: its
/// uncertified key refused, every host key held to the revocation list, and
/// its configuration read as written.
const OWN_CLIENT: [&str; 3] = [
    "ssh:host_uncertified_refused",
    "ssh:client_revoking/revokedhostkeys",
    "ssh:client/kexalgorithms",
];

#[test]
fn a_machine_is_taken_by_its_host_certificate_re_keyed_too_and_refused_foreign_or_revoked() {
    // Started five times, each powered off and let go of before the next.
    let _machines = qemu::declared(Machines::of(1, MEMORY, machine::Display::OF_A_MACHINE));
    let at = workspace();
    let configuration = certified_in_its_project(&at);
    signing_keys(&at.join("keys"));
    let build = || {
        built_answering(
            &at,
            &configuration.display().to_string(),
            (true, None),
            &[PASSPHRASE],
        );
    };
    let (kept, other) = (at.join("kept"), at.join("other"));

    // The first image: the authority made, no key recorded yet, nothing
    // certified. The machine makes its key and seals it to its TPM.
    build();
    let authority = std::fs::read_to_string(at.join("atomos.project.keys/ssh-host-authority.pub"))
        .expect("the authority's public half, beside the project's keys");
    let directory = at.join("ssh");
    std::fs::create_dir(&directory).expect("the client's directory");
    let known = directory.join("known_hosts");
    std::fs::write(
        &known,
        format!("@cert-authority bounded {}\n", authority.trim_end()),
    )
    .expect("the authority trusted, and nothing else");
    let (first, key, bare) = started_and_asked(&at, "first", &kept, &known, &[]);
    let key = key.expect("the first start's host key");
    assert!(
        bare.contains("Host key verification failed") && !bare.contains(TAKEN),
        "a key nobody certified, refused by a client that trusts the authority alone:\n{bare}"
    );
    assert!(
        !first.transcript().contains("ssh:host_certified"),
        "{}",
        tail(first.transcript())
    );
    // The machine's own client refuses its uncertified key, and reads
    // `/etc/ssh/ssh_config` as written (`ssh -G`): every host key held to the
    // revocation list, the project's machines by the register's lists.
    assert!(
        OWN_CLIENT
            .into_iter()
            .all(|claim| claim_held(&first, claim)),
        "the machine's own client:\n{}",
        tail(&first)
    );

    // Recorded, as the console said it, and certified by the next image --
    // which the machine is updated to, its ESP and so its sealed key kept.
    vouched_for(&at, &key);
    rebuilt_keeping_the_esp(&at, &build);
    let (second, again, taken) = started_and_asked(&at, "certified", &kept, &known, &[]);
    assert_eq!(
        again.as_ref(),
        Some(&key),
        "the machine kept its key across the update"
    );
    assert!(taken.contains(TAKEN), "{taken}");
    assert!(
        claim_held(&second, "ssh:host_certified"),
        "{}",
        tail(&second)
    );

    let rekeyed = re_keyed_on_another_tpm(&at, &build, &other, &known, &key);

    // Re-keyed: the new key admitted and certified, taken by the same line;
    // the key it replaced revoked by the admission.
    vouched_for(&at, &rekeyed);
    rebuilt_keeping_the_esp(&at, &build);
    let (third, still, retaken) = started_and_asked(&at, "re-keyed", &other, &known, &[]);
    assert_eq!(still, Some(rekeyed));
    assert!(retaken.contains(TAKEN), "{retaken}");
    assert!(
        claim_held(&third, "ssh:host_certified") && claim_held(&third, "ssh:hosts_revoked"),
        "taken by its certificate, and the key it replaced refused by the image's list:\n{}",
        tail(&third)
    );

    // Revoked: the client `atomos ssh trust` writes refuses it, certificate
    // and all.
    let said = atomos_typed(
        &[
            "ssh".as_ref(),
            "revoke".as_ref(),
            at.as_os_str(),
            "bounded".as_ref(),
        ],
        &[],
    );
    assert!(said.contains("SSH host key revoked"), "{said}");
    let said = atomos_typed(
        &[
            "ssh".as_ref(),
            "trust".as_ref(),
            at.as_os_str(),
            "--ssh-directory".as_ref(),
            directory.as_os_str(),
        ],
        &[],
    );
    assert!(said.contains("SSH host authority trusted"), "{said}");
    let (_, _, revoked) = started_and_asked(&at, "revoked", &other, &known, &[]);
    assert!(
        revoked.contains("was revoked") && revoked.contains("Host key verification failed"),
        "{revoked}"
    );
}

/// The machine built in `at` started on another TPM, `other`, with the key
/// `key` sealed to its first kept: no SSH there; then installed anew on it,
/// a key of its own that a client trusting the authority in `known` refuses.
/// Answers that key.
fn re_keyed_on_another_tpm(
    at: &Path,
    build: &dyn Fn(),
    other: &Path,
    known: &Path,
    key: &str,
) -> String {
    // Another TPM: the key sealed to the first does not open there, and no
    // key is made in its place -- a key sealed on one TPM is never replaced
    // unasked (roadmap M4.278) -- so that start offers no SSH at all.
    let (elsewhere, none, unanswered) = started_and_asked(at, "elsewhere", other, known, NO_SSH);
    assert_eq!(none, None, "another TPM served a host key");
    assert!(!unanswered.contains(TAKEN), "{unanswered}");
    assert!(
        !claim_held(&elsewhere, "ssh:host_certified"),
        "no key, so no certificate of it:\n{}",
        tail(&elsewhere)
    );

    // Installed anew on that TPM, which is how a person who means the
    // machine to have a new key gives it one: its ESP written afresh, its
    // first start makes and seals a key, which the image's certificate is
    // not of -- refused, as a machine answering with a planted or foreign
    // key is.
    built_anew(at, build);
    let (reinstalled, rekeyed, foreign) =
        started_and_asked(at, "reinstalled", other, known, ANOTHER_KEY);
    let rekeyed = rekeyed.expect("the reinstalled machine's host key");
    assert_ne!(rekeyed, key, "another TPM opened the key");
    assert!(
        foreign.contains("Host key verification failed") && !foreign.contains(TAKEN),
        "{foreign}"
    );
    assert!(
        !claim_held(&reinstalled, "ssh:host_certified"),
        "a certificate of another key is not the machine's:\n{}",
        tail(&reinstalled)
    );
    rekeyed
}

/// `atomos ssh admit` of the machine's key `key`, by its own fingerprint:
/// what the console of the machine said, which `ssh-keyscan` stands in for.
fn vouched_for(at: &Path, key: &str) {
    let fingerprint = atomos_vault::ssh::host_key(key)
        .expect("an Ed25519 key")
        .fingerprint();
    let said = atomos_typed(
        &[
            "ssh".as_ref(),
            "admit".as_ref(),
            at.as_os_str(),
            "bounded".as_ref(),
            "--key".as_ref(),
            key.as_ref(),
            "--fingerprint".as_ref(),
            fingerprint.as_ref(),
        ],
        &[],
    );
    assert!(said.contains("SSH host key admitted"), "{said}");
}

/// The machine built anew, as an update reaches it: the host key it sealed
/// to its TPM, on its ESP, and the record beside it kept from the disk it
/// started from before and put on the disk the build writes -- what an
/// update leaves in place.
fn rebuilt_keeping_the_esp(at: &Path, build: &dyn Fn()) {
    let kept = [
        atomos_init_interface::sealed_key::HOST_KEY.sealed,
        atomos_init::host_identity::RECORD,
    ]
    .map(|place| {
        let file = at.join(Path::new(place).file_name().expect("a file's place"));
        let _ = std::fs::remove_file(&file);
        (place, file)
    });
    on_the_esp(
        &started_from(at),
        &kept
            .iter()
            .map(|(place, file)| {
                (
                    "/usr/bin/mcopy",
                    vec![format!("::/{place}"), file.display().to_string()],
                )
            })
            .collect::<Vec<_>>(),
    );
    built_anew(at, build);
    on_the_esp_making(
        &started_from(at),
        &["::/EFI/ATOMOS", "::/EFI/ATOMOS/ssh"],
        &kept
            .iter()
            .map(|(place, file)| {
                (
                    "/usr/bin/mcopy",
                    vec![
                        "-o".to_owned(),
                        file.display().to_string(),
                        format!("::/{place}"),
                    ],
                )
            })
            .collect::<Vec<_>>(),
    );
}

/// The machine's disk written afresh by a build from nothing but its
/// downloads, as every build of a test is: the steps the build before kept
/// taken out, the shared downloads not -- nor, where the run shares its
/// steps, what the run's tests ran under the same keys and the tables and
/// blocks they made, which the run's share serves (D-20261229-1656,
/// D-20261230-1927-17) -- an ESP with no sealed key on it.
fn built_anew(at: &Path, build: &dyn Fn()) {
    let steps = at.join("cache/steps");
    if steps.exists() {
        std::fs::remove_dir_all(&steps).expect("the steps of the build before taken out");
    }
    build();
}

/// What a boot on another TPM, its sealed key kept, says fails where it
/// boots, as its daemon is told (`atomos.failing`): the key it had, which
/// did not open, the agent that signs with it, the certificate of it, and
/// every claim `sshd -T` answers -- the key it serves, the policy, root's
/// keys alone and each user let in -- as that start offers no SSH: asked
/// and said, and never waited for, as nothing in the boot makes a key.
const NO_SSH: &[&str] = &[
    "ssh:host_key_sealed",
    "ssh:host_key_agent",
    "ssh:host_key_ed25519",
    "ssh:host_certified",
    "ssh:policy",
    "ssh:root_by_key_only",
    "ssh:allowed/",
];

/// What a first start on another TPM, installed anew, says fails: the
/// certificate the image carries of the key it had. Its new key is sealed
/// as a first start's is, which `ssh:host_key_sealed` holds.
const ANOTHER_KEY: &[&str] = &["ssh:host_certified"];

/// The machine built in `at` started as `name` on the TPM whose directory is
/// `tpm`, its daemon told that the claims `failing` names fail there: what
/// it said -- its console's words and its daemon's transcript -- the
/// Ed25519 host key it showed a client -- none where it is told its key
/// fails, which one scan answers once the boot is over -- and what `ssh -v`
/// said connecting as `bounded` with `known` as its one `known_hosts`,
/// `StrictHostKeyChecking yes`.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn started_and_asked(
    at: &Path,
    name: &str,
    tpm: &Path,
    known: &Path,
    failing: &[&str],
) -> (Said, Option<String>, String) {
    let workspace = tpm.join(name);
    std::fs::create_dir_all(&workspace).expect("a directory for the machine");
    let (mut machine, port) = with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), at),
            &workspace,
            &machine::Machine {
                memory: MEMORY,
                disks: vec![booted_from(&started_from(at))],
                cards: vec![card("52:54:00:00:04:05", Some(0x10), network)],
                tpm: Some(atomos_qemu::tpm::Tpm::named(tpm, "tpm").expect("a name")),
                directory: tpm.to_path_buf(),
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
    let serving = !failing.contains(&"ssh:host_key_ed25519");
    let patience = if serving {
        Timeout::Boot.duration()
    } else {
        std::time::Duration::ZERO
    };
    let keys = host_keys_at(&machine, port, "ed25519", patience);
    let turn = acceptance::connection::admitted_by_its_firewall(port);
    let connected = atomos_testkit::run::command("ssh")
        .args(["-v", "-F", "none", "-o", "BatchMode=yes"])
        .args([
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "IdentityAgent=none",
        ])
        .args([
            "-o",
            "IdentityFile=/dev/null",
            "-o",
            "GlobalKnownHostsFile=/dev/null",
        ])
        .args(["-o", "ConnectTimeout=20", "-o", "HostKeyAlias=bounded"])
        .arg("-o")
        .arg(format!("UserKnownHostsFile={}", known.display()))
        .args(["-p", &port.to_string(), "-l", "nobody", "127.0.0.1", "true"])
        .output()
        .expect("ssh runs; the effect stage checks that it is installed");
    drop(turn);
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(
        keys.len(),
        usize::from(serving),
        "Ed25519 host keys on {name}: {keys:?}"
    );
    let client = String::from_utf8_lossy(&connected.stderr).into_owned();
    eprintln!("{name}: {keys:?}");
    for line in client
        .lines()
        .filter(|line| line.contains("host") || line.contains("Host"))
    {
        eprintln!("{name}:   {line}");
    }
    (said, keys.into_iter().next(), client)
}

// An organisation's own authority, held to the project's domain (Q-568):
// its certificates, as this file's are the project's own.
#[path = "certified_organised.rs"]
mod organised;

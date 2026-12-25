// SPDX-License-Identifier: Apache-2.0

//! The project's SSH host authority on booted machines (decision 0268): a
//! client that trusts the project's authority alone refuses a machine whose
//! key no certificate vouches for -- and no build certifies one, since no
//! machine's key is admitted by a person comparing its fingerprint
//! (D-20261222-2038) -- as the machine's own claims say; and a key the
//! project revoked refused by the client `atomos ssh trust` writes and by
//! the list the machine's next image carries. A machine taken by its
//! certificate waits for the one mechanism that admits a device.

#![expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::{Path, PathBuf};

use atomos_testkit::qemu::workspace;

use crate::common::administrator::acknowledging;
use crate::common::fixtures::{BY_STICK, bounded_updated_by_stick};
use crate::{
    Machine, PASSPHRASE, Timeout, acceptance, admitted, atomos_typed, booted_from, built_answering,
    card, changed_in_its_project, claim_held, described, enrolled_firmware, host_keys_at,
    it_handed_over, machine, on_the_esp, plain, signing_keys, started_from, tail,
    with_ssh_forwarded,
};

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

/// Verifies: REQ-VAULT-334, REQ-LOGIN-166, REQ-LOGIN-168. Technique: scenario,
/// state-transition. Oracle: reference -- OpenSSH's own client (`ssh -v`)
/// refusing the machine, as unknown and then as revoked.
#[test]
fn a_machine_nobody_certified_is_refused_and_its_key_once_revoked_refused_as_revoked() {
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
    let kept = at.join("kept");

    // The first image: the authority made, nothing certified. The machine
    // makes its key and seals it to its TPM.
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
    let (first, key, bare) = started_and_asked(&at, "first", &kept, &known);
    assert!(
        bare.contains("Host key verification failed") && !bare.contains(TAKEN),
        "a key nobody certified, refused by a client that trusts the authority alone:\n{bare}"
    );
    assert!(
        claim_held(&first, "ssh:host_uncertified_refused"),
        "the machine's own client refuses its uncertified key:\n{}",
        tail(&first)
    );

    // Revoked: the client `atomos ssh trust` writes refuses it as revoked,
    // and the next image -- which the machine is updated to, its ESP and so
    // its sealed key kept -- carries it in its list.
    let said = atomos_typed(
        &[
            "ssh".as_ref(),
            "revoke".as_ref(),
            at.as_os_str(),
            "--key".as_ref(),
            key.as_ref(),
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
    rebuilt_keeping_the_esp(&at, &build);
    let (second, again, revoked) = started_and_asked(&at, "revoked", &kept, &known);
    assert_eq!(again, key, "the machine kept its key across the update");
    assert!(
        revoked.contains("was revoked") && revoked.contains("Host key verification failed"),
        "{revoked}"
    );
    assert!(
        claim_held(&second, "ssh:hosts_revoked")
            && claim_held(&second, "ssh:host_uncertified_refused"),
        "its key refused by the image's own list:\n{}",
        tail(&second)
    );
}

/// The machine built anew, as an update reaches it: the host key it sealed
/// to its TPM, on its ESP, kept from the disk it started from before and
/// put on the disk the build writes -- what an update leaves in place.
fn rebuilt_keeping_the_esp(at: &Path, build: &dyn Fn()) {
    let sealed = at.join("host.tpm");
    let _ = std::fs::remove_file(&sealed);
    on_the_esp(
        &started_from(at),
        &[(
            "/usr/bin/mcopy",
            vec![
                format!("::/{}", atomos_init::sealed_key::HOST_KEY.sealed),
                sealed.display().to_string(),
            ],
        )],
    );
    // A build from nothing but its downloads, as every build of a test is:
    // the steps the build before kept taken out, the shared downloads not.
    let steps = at.join("cache/steps");
    if steps.exists() {
        std::fs::remove_dir_all(&steps).expect("the steps of the build before taken out");
    }
    build();
    on_the_esp(
        &started_from(at),
        &[
            (
                "/usr/bin/mmd",
                vec![
                    "-D".to_owned(),
                    "s".to_owned(),
                    "::/EFI/atomos".to_owned(),
                    "::/EFI/atomos/ssh".to_owned(),
                ],
            ),
            (
                "/usr/bin/mcopy",
                vec![
                    "-o".to_owned(),
                    sealed.display().to_string(),
                    format!("::/{}", atomos_init::sealed_key::HOST_KEY.sealed),
                ],
            ),
        ],
    );
}

/// The machine built in `at` started as `name` on the TPM whose directory is
/// `tpm`: what it said on its console, the Ed25519 host key it showed a
/// client, and what `ssh -v` said connecting as `bounded` with `known` as
/// its one `known_hosts`, `StrictHostKeyChecking yes`.
fn started_and_asked(at: &Path, name: &str, tpm: &Path, known: &Path) -> (String, String, String) {
    let workspace = tpm.join(name);
    std::fs::create_dir_all(&workspace).expect("a directory for the machine");
    let (mut machine, port) = with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), at),
            &workspace,
            &machine::Machine {
                memory: machine::mebibytes(1024),
                disks: vec![booted_from(&started_from(at))],
                cards: vec![card("52:54:00:00:04:05", Some(0x10), network)],
                tpm: Some(atomos_qemu::tpm::Tpm::named(tpm, "tpm").expect("a name")),
                directory: tpm.to_path_buf(),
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
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(keys.len(), 1, "one Ed25519 host key on {name}: {keys:?}");
    let client = String::from_utf8_lossy(&connected.stderr).into_owned();
    eprintln!("{name}: {}", keys[0]);
    for line in client
        .lines()
        .filter(|line| line.contains("host") || line.contains("Host"))
    {
        eprintln!("{name}:   {line}");
    }
    (said, keys[0].clone(), client)
}

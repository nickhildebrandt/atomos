// SPDX-License-Identifier: Apache-2.0

//! The administrators' rights on a running machine (decision 0096): who
//! reaches it as its diagnostics principal, and who does not.

use std::path::{Path, PathBuf};

use super::vaulted::{PASSPHRASE, atomos_typed};
use crate::common::administrator::acknowledging;
use crate::common::fixtures::{BY_STICK, bounded_updated_by_stick, edited};

/// The account an administrator who holds `diagnostics` logs in to.
pub(crate) const DIAGNOSTICS: &str = "atomos-diagnostics";

/// The claims a machine on which an administrator holds `diagnostics`
/// answers of its principal: the keys exactly those in scope, `sshd` reading
/// them for that account alone and without a terminal, and its one program.
pub(crate) const PRINCIPAL_CLAIMS: &[&str] = &[
    "ssh:principal_keys/atomos-diagnostics",
    "ssh:principal/atomos-diagnostics",
    "ssh:principal_program/atomos-diagnostics",
];

/// The keys of the two administrators [`admitted_to_diagnose`] admits.
pub(crate) struct Diagnosing {
    /// dora's private key: `diagnostics` on `bounded`, the machine booted.
    pub(crate) here: PathBuf,
    /// erin's: `diagnostics` on `elsewhere`, a machine of the same project
    /// that is not booted -- whose scope does not reach `bounded`.
    pub(crate) elsewhere: PathBuf,
}

/// The project of the machine `bounded` in `at`, told what decision 0096
/// is tested with: a second machine, `elsewhere`, of the same file; the
/// project's first administrator, `tester`, who holds `full`; dora, admitted
/// to `diagnostics` on `bounded`; and erin, to `diagnostics` on `elsewhere`
/// alone -- each by a key made here, with no passphrase, that `ssh` logs in
/// with. Answers their keys.
pub(crate) fn admitted_to_diagnose(at: &Path) -> Diagnosing {
    let project = at.join(atomos_config::project::FILE);
    let text = std::fs::read_to_string(&project).expect("the project");
    std::fs::write(
        &project,
        edited(
            &text,
            "  - name: bounded\n    instances: one\n",
            "  - name: bounded\n    instances: one\n  - name: elsewhere\n    instances: one\n",
        ),
    )
    .expect("a writable project");
    // A project with an administrator signs versions (decision 0098): the
    // form of bounded such a project builds.
    let machine = at.join("bounded.atomos.yaml");
    let text = std::fs::read_to_string(&machine).expect("the machine");
    std::fs::write(&machine, bounded_updated_by_stick(&text)).expect("a writable machine");
    std::fs::copy(&machine, at.join("elsewhere.atomos.yaml")).expect("the machine beside");
    // One owner, whatever rights the others are given: the lone
    // administrator a machine that weighs warns of (decision 0097).
    super::vaulted::admitted(at.as_os_str());
    // Admitted, each machine's versions come by stick alone, as each
    // acknowledges.
    for machine in ["bounded.atomos.yaml", "elsewhere.atomos.yaml"] {
        acknowledging(at, machine, BY_STICK);
    }
    let diagnosing = Diagnosing {
        here: admitted_holding_diagnostics(at, "dora", "bounded"),
        elsewhere: admitted_holding_diagnostics(at, "erin", "elsewhere"),
    };
    let listed = std::fs::read_to_string(&project).expect("the project");
    assert!(
        listed.contains("      - right: diagnostics\n        machines:\n          - bounded\n")
            && listed
                .contains("      - right: diagnostics\n        machines:\n          - elsewhere\n"),
        "{listed}"
    );
    diagnosing
}

/// `name`, admitted by `tester` to `diagnostics` on the machine `machine`
/// of the project in `at`, by a key made for them in `at`: its private half.
fn admitted_holding_diagnostics(at: &Path, name: &str, machine: &str) -> PathBuf {
    let key = at.join(format!("{name}.key"));
    let made = atomos_testkit::run::command("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", ""])
        .args(["-C", &format!("{name}@test"), "-f"])
        .arg(&key)
        .status()
        .expect("ssh-keygen runs; the effect stage checks that it is installed");
    assert!(made.success(), "no key was made for {name}");
    let public = std::fs::read_to_string(key.with_extension("key.pub")).expect("its public half");
    atomos_typed(
        &[
            "--yes".as_ref(),
            "admin".as_ref(),
            "add".as_ref(),
            at.as_os_str(),
            name.as_ref(),
            "--key".as_ref(),
            public.trim().as_ref(),
            "--mail".as_ref(),
            format!("{name}@example.org").as_ref(),
            "--right".as_ref(),
            format!("diagnostics:machines={machine}").as_ref(),
        ],
        &[PASSPHRASE],
    );
    key
}

/// Whether `sshd` behind `port` refuses `user` the key `key` -- the login
/// ended by `ssh` itself, `Permission denied (publickey)`, and never by a
/// command's own failure.
pub(crate) fn refused_by_key(user: &str, port: u16, key: &Path) -> bool {
    let out = atomos_testkit::run::command("ssh")
        .args(["-n", "-i"])
        .arg(key)
        .args([
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "BatchMode=yes",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "ConnectTimeout=10",
            "-p",
            &port.to_string(),
            &format!("{user}@127.0.0.1"),
            "true",
        ])
        .output()
        .expect("ssh runs; the effect stage checks that it is installed");
    out.status.code() == Some(255)
        && String::from_utf8_lossy(&out.stderr).contains("Permission denied (publickey)")
}

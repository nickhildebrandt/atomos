// SPDX-License-Identifier: Apache-2.0

//! The administrators' rights on a running machine (decision 0096): who
//! reaches it as its diagnostics principal, and who does not.

use std::path::{Path, PathBuf};
use std::process::Command;

use super::vaulted::{PASSPHRASE, atomos_typed};
use super::vm::edited;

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
    // A project with an administrator signs versions (decision 0098); this
    // one is booted from its first build and pushed none, its vault opened
    // at no boot, so no receiver runs and the stick is acknowledged.
    let machine = at.join("bounded.atomos.yaml");
    let text = std::fs::read_to_string(&machine).expect("the machine");
    std::fs::write(
        &machine,
        edited(
            &text,
            "acknowledge:\n",
            "acknowledge:\n  - warning: updates-by-stick-alone\n    because: the test boots the \
             first build and pushes no version to it\n",
        ),
    )
    .expect("a writable machine");
    std::fs::copy(&machine, at.join("elsewhere.atomos.yaml")).expect("the machine beside");
    atomos_typed(
        &[
            "admin".as_ref(),
            "init".as_ref(),
            at.as_os_str(),
            "tester".as_ref(),
            "--mail".as_ref(),
            "tester@example.org".as_ref(),
        ],
        &[PASSPHRASE, PASSPHRASE],
    );
    let diagnosing = Diagnosing {
        here: admitted(at, "dora", "bounded"),
        elsewhere: admitted(at, "erin", "elsewhere"),
    };
    let listed = std::fs::read_to_string(&project).expect("the project");
    assert!(
        listed.contains("      - right: diagnostics\n        machines: [bounded]\n")
            && listed.contains("      - right: diagnostics\n        machines: [elsewhere]\n"),
        "{listed}"
    );
    diagnosing
}

/// `name`, admitted by `tester` to `diagnostics` on the machine `machine`
/// of the project in `at`, by a key made for them in `at`: its private half.
fn admitted(at: &Path, name: &str, machine: &str) -> PathBuf {
    let key = at.join(format!("{name}.key"));
    let made = Command::new("ssh-keygen")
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
    let out = Command::new("ssh")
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

// SPDX-License-Identifier: Apache-2.0

//! The helpers of `atomos admin`'s tests from the outside: today's day, a
//! plane machine, the project's administrators and vault as their files
//! say them, and Git run as the tests' administrator signs with.

use std::path::Path;

use atomos_secret::{Buffer, SecretBox};
use atomos_vault::administrator::{Administrator, Appointment, Day, PrivateKey, PublicKey};
use atomos_vault::project::Vault;

use super::common::PHRASE;
use super::common::founding::public_of;

/// Today, as the administrators' days are counted.
pub(super) fn today() -> Day {
    Day::today()
}

/// The project's plane written on its one machine, the one `atomos init`
/// made in `at`: a project of two administrators is managed (Q-511), and
/// the machine the plane runs on never sleeps, so the `sleep` line `atomos
/// init` wrote goes.
pub(super) fn plane_on_its_machine(at: &Path) {
    let file = std::fs::read_dir(at)
        .expect("the project's directory")
        .map(|entry| entry.expect("an entry").path())
        .find(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with(".atomos.yaml"))
        })
        .expect("the machine's file");
    let name = file
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_suffix(".atomos.yaml"))
        .expect("a machine's name")
        .to_owned();
    let machine = std::fs::read_to_string(&file).expect("the machine");
    assert!(machine.contains("\nsleep: allowed\n"), "{machine}");
    std::fs::write(&file, machine.replace("\nsleep: allowed\n", "\n")).expect("written");
    // Before the administrators, which a test may add an entry to by hand.
    let project = at.join("atomos.project.yaml");
    let text = std::fs::read_to_string(&project).expect("the project");
    let plane = format!("plane: {name}\n");
    let text = match text.find("\nadministrators:\n") {
        Some(at) => format!("{}\n{plane}{}", &text[..at], &text[at + 1..]),
        None => format!("{text}{plane}"),
    };
    std::fs::write(&project, text).expect("written");
}

/// `text`, each line indented by `spaces`.
pub(super) fn indented(text: &str, spaces: usize) -> String {
    let indent = " ".repeat(spaces);
    text.lines()
        .flat_map(|line| [indent.as_str(), line, "\n"])
        .collect()
}

/// The entry of `name`, whose key is `key`, from `created` to `expires`,
/// admitted by `by` -- their name and key.
pub(super) fn listed(
    name: &str,
    key: &PrivateKey,
    (created, expires): (Day, Day),
    by: (&str, &PrivateKey),
) -> String {
    let record = Administrator {
        name: name.to_owned(),
        key: key.public().expect("public"),
        created,
        expires,
    };
    let owner = Appointment::owner(&format!("{name}@example.org"));
    let signature = record
        .admitted_by(by.1, &owner)
        .expect("signed")
        .to_string();
    format!(
        "  - name: {name}\n    mail: {name}@example.org\n    key: {}\n    created: {created}\n    \
         expires: {expires}\n    rights:\n      - right: full\n    admitted:\n      by: {}\n      \
         signature: |\n{}",
        record.key,
        by.0,
        indented(&signature, 8)
    )
}

/// `key`, kept at `file` under [`PHRASE`], its public half beside it.
pub(super) fn kept(file: &Path, key: &PrivateKey) {
    std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
    let written = key
        .written(&SecretBox::new(Box::from(PHRASE)))
        .expect("encrypted");
    std::fs::write(file, written.expose_secret()).expect("written");
    std::fs::write(
        public_of(file),
        format!("{}\n", key.public().expect("public")),
    )
    .expect("written");
}

/// Who the administrators of the project in `at` are, as its file says
/// them: what a vault written for it keeps.
pub(super) fn anchor_of(at: &Path) -> atomos_vault::project::Anchor {
    let path = at.join("atomos.project.yaml");
    let display = path.display().to_string();
    let source = std::fs::read_to_string(&path).expect("the project");
    let read = atomos_config::project::read(&display, &source).expect("it reads");
    read.with_places(|places| {
        atomos_config::schema::administrators::anchor(
            &display,
            &read.administrators,
            places,
            read.recovery.as_ref(),
        )
    })
}

/// The project's vault in `at`, encrypted to `keys`, holding `isp`, and
/// keeping who the project's file says its administrators are.
pub(super) fn vault_for(at: &Path, keys: &[&PrivateKey]) {
    let public: Vec<PublicKey> = keys
        .iter()
        .map(|key| key.public().expect("public"))
        .collect();
    let mut vault = Vault::create(&public).expect("made");
    vault.anchored(&anchor_of(at)).expect("anchored");
    vault
        .put("isp", &Buffer::from(&b"hunter2"[..]))
        .expect("put");
    std::fs::write(
        at.join("atomos.project.vault"),
        vault.written().expect("sealed"),
    )
    .expect("written");
}

/// Whether `key` opens the project's vault in `at`.
pub(super) fn opens(at: &Path, key: &PrivateKey) -> bool {
    let written = std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault");
    Vault::open(&written, key).is_ok()
}

/// What the project in `at` lists, read as atomos reads it: every
/// administrator it admits.
pub(super) fn admitted_in(at: &Path) -> Vec<Administrator> {
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    let read = atomos_config::project::read("atomos.project.yaml", &project).expect("it reads");
    atomos_config::schema::administrators::admitted("atomos.project.yaml", &read.administrators)
}

/// `git <arguments>` in `at`: whether it succeeded, and what it said. `git`
/// is the machine's -- no image installs it -- started by the pinned
/// environment's `env` in a namespace of the test's own, so that the
/// `ssh-keygen` it signs with is the image's, Debian's, pinned and laid over
/// the machine's own (decision 0077).
pub(super) fn git(at: &Path, arguments: &[&str]) -> (bool, String) {
    let out = atomos_testkit::run::pinned("env")
        .arg("git")
        .args(arguments)
        .current_dir(at)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("SSH_ASKPASS", at.join("askpass"))
        .env("SSH_ASKPASS_REQUIRE", "force")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("unshare runs");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

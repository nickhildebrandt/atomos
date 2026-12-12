// SPDX-License-Identifier: Apache-2.0

//! `atomos admin` from the outside: the key it makes signs a project's Git
//! commits once `--sign-commits` told the repository to, and the commit is
//! verified against the administrators the project lists.

#[expect(
    dead_code,
    reason = "a program's stand-in and another's key: this target runs as one administrator"
)]
mod common;

use std::path::Path;
use std::process::Command;

use atomos_vault::administrator::{Administrator, Commit, Day, PrivateKey, PublicKey};

use common::{Workspace, run};

const PHRASE: &str = "a passphrase for a test";

/// `git <arguments>` in `at`: whether it succeeded, and what it said.
fn git(at: &Path, arguments: &[&str]) -> (bool, String) {
    let out = Command::new("git")
        .args(arguments)
        .current_dir(at)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("SSH_ASKPASS", at.join("askpass"))
        .env("SSH_ASKPASS_REQUIRE", "force")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("git is installed");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

#[test]
#[ignore = "an oracle: needs git and ssh-keygen, and the mechanism stage runs it"]
fn git_signs_with_the_administrator_s_key_and_the_project_s_list_verifies_it() {
    use std::os::unix::fs::PermissionsExt as _;

    let at = Workspace::new("admin-git");
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n  - \
         name: gw\n    instances: one\n",
    )
    .expect("a project");
    for arguments in [
        &["init", "-q"][..],
        &["config", "user.name", "Ada"],
        &["config", "user.email", "ada@example.com"],
    ] {
        let (ok, said) = git(&at, arguments);
        assert!(ok, "git {arguments:?}: {said}");
    }
    let (ok, said) = run(
        &at,
        &["admin", "init", "ada", "--sign-commits"],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    std::fs::write(at.join("askpass"), format!("#!/bin/sh\necho '{PHRASE}'\n")).expect("written");
    std::fs::set_permissions(at.join("askpass"), std::fs::Permissions::from_mode(0o700))
        .expect("mode");
    let (ok, said) = git(&at, &["config", "--get", "gpg.format"]);
    assert_eq!((ok, said.trim()), (true, "ssh"));

    let (ok, said) = git(&at, &["add", "atomos.project.yaml", "atomos.project.vault"]);
    assert!(ok, "{said}");
    let (ok, said) = git(&at, &["commit", "-q", "-m", "the first administrator"]);
    assert!(ok, "{said}");
    let (ok, object) = git(&at, &["cat-file", "commit", "HEAD"]);
    assert!(ok, "{object}");
    let commit = Commit::read(object.as_bytes()).expect("a commit");

    // The list the project says, read as atomos reads it.
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    let read = atomos_config::project::read("atomos.project.yaml", &project).expect("it reads");
    let listed: Vec<Administrator> = atomos_config::schema::administrators::admitted(
        "atomos.project.yaml",
        &read.administrators,
    );
    let public = std::fs::read_to_string(common::administrator_key(&at).with_extension("pub"))
        .expect("the public key");
    assert_eq!(listed[0].key, PublicKey::read(&public).expect("a key"));
    assert_eq!(
        commit
            .signer(&listed, Day::at(commit.committed()))
            .expect("an administrator's")
            .name,
        "ada"
    );
}

#[test]
fn an_administrator_s_key_past_its_day_is_refused_by_validate_at_its_field() {
    let at = Workspace::new("admin-expired");
    let key = PrivateKey::generate().expect("a key");
    let entry = Administrator {
        name: "ada".to_owned(),
        key: key.public().expect("public"),
        created: "2020-01-01".parse().expect("a day"),
        expires: "2021-01-01".parse().expect("a day"),
    };
    let signature: String = entry
        .admitted_by(&key)
        .expect("signed")
        .to_string()
        .lines()
        .flat_map(|line| ["        ", line, "\n"])
        .collect();
    std::fs::write(
        at.join("atomos.project.yaml"),
        format!(
            "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n  - \
             name: gw\n    instances: one\nadministrators:\n  - name: ada\n    key: {}\n    \
             created: 2020-01-01\n    expires: 2021-01-01\n    admitted:\n      by: ada\n      \
             signature: |\n{signature}",
            entry.key
        ),
    )
    .expect("a project");
    let (ok, said) = run(&at, &["validate"], &[]);
    assert!(!ok, "{said}");
    assert!(
        said.contains("administrators.expires") && said.contains("2021-01-01 for ada"),
        "{said}"
    );
}

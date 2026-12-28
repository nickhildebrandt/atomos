// SPDX-License-Identifier: Apache-2.0

//! An administrator's key, signatures and commits, held to what OpenSSH and
//! Git make and read (§7: the tool that reads a file says it is valid).
//!
//! The fixed tests read commits Git signed, kept in
//! `tests/fixtures/commits/` with the script that made them; the oracles
//! ask `git` and `ssh-keygen` themselves, each run: `ssh-keygen` the one an
//! image installs, Debian's, pinned and laid over the machine's own in a
//! namespace of the test's own, and `git`, which no image installs, the
//! machine's, run in that namespace so that the `ssh-keygen` it signs with
//! is the pinned one (decision 0077).

use std::path::{Path, PathBuf};

use atomos_secret::SecretBox;
use atomos_vault::administrator::{
    Administrator, Commit, Day, Error, PrivateKey, PublicKey, Signature,
};

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/commits")
            .join(name),
    )
    .expect("the fixture is there")
}

fn day(written: &str) -> Day {
    written.parse().expect("a day")
}

/// The fixtures' signer, an administrator from 2026-01-01 for two years.
fn the_fixtures_signer() -> Administrator {
    Administrator {
        name: "anna".to_owned(),
        key: PublicKey::read(&String::from_utf8(fixture("signer.pub")).expect("text"))
            .expect("a key"),
        created: day("2026-01-01"),
        expires: day("2028-01-01"),
    }
}

#[test]
fn a_commit_git_signed_names_the_administrator_who_did() {
    let list = [the_fixtures_signer()];
    let commit = Commit::read(&fixture("signed.commit")).expect("a commit");
    let signer = commit
        .signer(&list, Day::at(commit.committed()))
        .expect("signed by anna");
    assert_eq!(signer.name, "anna");
    assert_eq!(Day::at(commit.committed()), day("2026-12-12"));
}

#[test]
fn a_commit_git_did_not_sign_or_one_changed_is_refused() {
    let list = [the_fixtures_signer()];
    let unsigned = Commit::read(&fixture("unsigned.commit")).expect("a commit");
    assert!(matches!(
        unsigned.signer(&list, day("2026-12-12")),
        Err(Error::Commit { .. })
    ));
    let changed = String::from_utf8(fixture("signed.commit"))
        .expect("text")
        .replace("signed by an administrator", "signed by somebody else");
    let changed = Commit::read(changed.as_bytes()).expect("a commit");
    assert!(matches!(
        changed.signer(&list, day("2026-12-12")),
        Err(Error::Signature { .. })
    ));
    // Judged on a day after the key expired: refused, though the signature
    // is good.
    let commit = Commit::read(&fixture("signed.commit")).expect("a commit");
    assert!(matches!(
        commit.signer(&list, day("2028-01-01")),
        Err(Error::Expired { .. })
    ));
    // By nobody on the list.
    assert!(matches!(
        commit.signer(&[], day("2026-12-12")),
        Err(Error::Signer { .. })
    ));
}

// --- what Git and OpenSSH make of it ---------------------------------------

/// A directory of its own, gone again afterwards.
fn scratch(name: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(&format!("atomos-administrator-{name}-"))
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a scratch directory")
}

/// `contents` written to `path` for its owner alone, as OpenSSH wants a
/// private key.
fn private(path: &Path, contents: &str) {
    let mut file = atomos_testkit::mode::creating(
        std::fs::OpenOptions::new().write(true).create_new(true),
        0o600,
    )
    .open(path)
    .expect("made");
    std::io::Write::write_all(&mut file, contents.as_bytes()).expect("written");
}

/// `program` as the oracles start it: `ssh-keygen` and `sh` the pinned
/// environment's, and `git` the machine's, started there by the
/// environment's `env`, so that the programs each starts in turn are the
/// environment's.
fn started(program: &str) -> atomos_testkit::run::Command {
    if program == "git" {
        let mut command = atomos_testkit::run::pinned("env");
        command.arg(program);
        command
    } else {
        atomos_testkit::run::pinned(program)
    }
}

/// What `program` says, and whether it was content.
fn run(program: &str, arguments: &[&str], at: &Path, input: Option<&[u8]>) -> (bool, String) {
    use std::io::Write as _;
    let mut child = started(program)
        .args(arguments)
        .current_dir(at)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("HOME", at)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("unshare runs: {}", atomos_error::said(&error)));
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(input.unwrap_or_default()).expect("written");
    }
    let out = atomos_testkit::run::finished(child, atomos_testkit::timeout::Timeout::Answer)
        .expect("it ran");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// A repository of its own in `at`, signing with the key file `key`, and
/// a script that answers its passphrase where it has one.
fn repository(at: &Path, key: &Path, passphrase: Option<&str>) -> PathBuf {
    let repository = at.join("repository");
    std::fs::create_dir(&repository).expect("made");
    atomos_testkit::repository::made(&repository, &[]);
    for arguments in [
        &["config", "user.name", "A Administrator"][..],
        &["config", "user.email", "administrator@example.com"],
        &["config", "gpg.format", "ssh"],
        &["config", "user.signingkey", &key.display().to_string()],
    ] {
        let (ok, said) = run("git", arguments, &repository, None);
        assert!(ok, "git {arguments:?}: {said}");
    }
    if let Some(passphrase) = passphrase {
        atomos_testkit::executable::write(
            at.join("askpass"),
            format!("#!/bin/sh\necho '{passphrase}'\n"),
            0o700,
        );
    }
    repository
}

/// A commit Git signs in `repository`, as `git cat-file` gives it.
fn committed(repository: &Path, askpass: Option<&Path>) -> Vec<u8> {
    let mut command = started("git");
    command
        .args(["commit", "-q", "--allow-empty", "-S", "-m", "signed"])
        .current_dir(repository)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .stdin(std::process::Stdio::null());
    if let Some(askpass) = askpass {
        command
            .env("SSH_ASKPASS", askpass)
            .env("SSH_ASKPASS_REQUIRE", "force");
    }
    let out = command.output().expect("unshare runs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let (ok, object) = run("git", &["cat-file", "commit", "HEAD"], repository, None);
    assert!(ok, "{object}");
    object.into_bytes()
}

#[test]
#[ignore = "an oracle: needs git and the pinned ssh-keygen, and the mechanism stage runs it"]
fn a_commit_git_signs_with_ssh_keygen_s_key_is_verified_here() {
    let at = scratch("git");
    let (ok, said) = run(
        "ssh-keygen",
        &["-q", "-t", "ed25519", "-N", "", "-f", "signer"],
        at.path(),
        None,
    );
    assert!(ok, "{said}");
    let public = std::fs::read_to_string(at.path().join("signer.pub")).expect("written");
    let administrator = Administrator {
        name: "anna".to_owned(),
        key: PublicKey::read(&public).expect("a key"),
        created: day("2000-01-01"),
        expires: day("2100-01-01"),
    };
    let repository = repository(at.path(), &at.path().join("signer"), None);
    let commit = Commit::read(&committed(&repository, None)).expect("a commit");
    assert_eq!(
        commit
            .signer(
                std::slice::from_ref(&administrator),
                Day::at(commit.committed())
            )
            .expect("verified")
            .name,
        "anna"
    );
}

/// Verifies: REQ-VAULT-193. Technique: scenario. Oracle: reference (Git signing through
/// ssh-keygen with the key atomos wrote).
#[test]
#[ignore = "an oracle: needs git and the pinned ssh-keygen and sh, and the mechanism stage runs it"]
fn git_signs_with_the_key_atomos_wrote_and_it_is_verified_here() {
    let at = scratch("pkcs8");
    let key = PrivateKey::generate().expect("a key");
    let passphrase = SecretBox::new(Box::from("a long passphrase"));
    let file = at.path().join("id_atomos");
    private(
        &file,
        key.written(&passphrase).expect("written").expose_secret(),
    );
    std::fs::write(
        at.path().join("id_atomos.pub"),
        format!("{}\n", key.public().expect("public")),
    )
    .expect("written");
    let repository = repository(at.path(), &file, Some("a long passphrase"));
    let commit =
        Commit::read(&committed(&repository, Some(&at.path().join("askpass")))).expect("a commit");
    let administrator = Administrator {
        name: "nick".to_owned(),
        key: key.public().expect("public"),
        created: day("2000-01-01"),
        expires: day("2100-01-01"),
    };
    commit
        .signer(&[administrator], Day::at(commit.committed()))
        .expect("verified");
}

/// Verifies: REQ-VAULT-193. Technique: partition. Oracle: reference (ssh-keygen).
#[test]
#[ignore = "an oracle: needs the pinned ssh-keygen and sh, and the mechanism stage runs it"]
fn ssh_keygen_opens_the_key_atomos_wrote_and_says_its_public_half() {
    let at = scratch("ssh-keygen");
    let key = PrivateKey::generate().expect("a key");
    let passphrase = SecretBox::new(Box::from("a long passphrase"));
    private(
        &at.path().join("id_atomos"),
        key.written(&passphrase).expect("written").expose_secret(),
    );
    let (ok, said) = run(
        "ssh-keygen",
        &["-y", "-P", "a long passphrase", "-f", "id_atomos"],
        at.path(),
        None,
    );
    assert!(ok, "{said}");
    assert_eq!(said.trim(), key.public().expect("public").to_string());
    let (ok, said) = run(
        "ssh-keygen",
        &["-y", "-P", "not the passphrase", "-f", "id_atomos"],
        at.path(),
        None,
    );
    assert!(!ok, "a wrong passphrase opens nothing: {said}");
    let fingerprint = key.public().expect("public").fingerprint();
    let (ok, listed) = run(
        "sh",
        &[
            "-c",
            "ssh-keygen -y -P 'a long passphrase' -f id_atomos | ssh-keygen -l -f -",
        ],
        at.path(),
        None,
    );
    assert!(ok && listed.contains(&fingerprint), "{listed}");
}

/// Verifies: REQ-SIGN-123. Technique: differential. Oracle: reference (ssh-keygen -Y).
#[test]
#[ignore = "an oracle: needs the pinned ssh-keygen, and the mechanism stage runs it"]
fn a_signature_atomos_makes_ssh_keygen_verifies_and_the_other_way() {
    let at = scratch("sshsig");
    let key = PrivateKey::generate().expect("a key");
    let made = Signature::made(&key, "atomos-administrator", b"a statement\n").expect("made");
    std::fs::write(at.path().join("statement.sig"), made.to_string()).expect("written");
    std::fs::write(
        at.path().join("signer.pub"),
        format!("{}\n", key.public().expect("public")),
    )
    .expect("written");
    let (ok, said) = run(
        "ssh-keygen",
        &[
            "-Y",
            "check-novalidate",
            "-n",
            "atomos-administrator",
            "-s",
            "statement.sig",
        ],
        at.path(),
        Some(b"a statement\n"),
    );
    assert!(ok, "{said}");
    let (ok, said) = run(
        "ssh-keygen",
        &["-Y", "check-novalidate", "-n", "git", "-s", "statement.sig"],
        at.path(),
        Some(b"a statement\n"),
    );
    assert!(!ok, "made for another namespace: {said}");

    // ssh-keygen's, read and verified here.
    let (ok, said) = run(
        "ssh-keygen",
        &["-q", "-t", "ed25519", "-N", "", "-f", "theirs"],
        at.path(),
        None,
    );
    assert!(ok, "{said}");
    std::fs::write(at.path().join("message"), b"a message\n").expect("written");
    let (ok, said) = run(
        "ssh-keygen",
        &["-Y", "sign", "-n", "git", "-f", "theirs", "message"],
        at.path(),
        None,
    );
    assert!(ok, "{said}");
    let theirs =
        Signature::read(&std::fs::read_to_string(at.path().join("message.sig")).expect("written"))
            .expect("read");
    theirs.verify("git", b"a message\n").expect("verified");
    assert_eq!(
        theirs.signer(),
        &PublicKey::read(&std::fs::read_to_string(at.path().join("theirs.pub")).expect("read"))
            .expect("a key")
    );
}

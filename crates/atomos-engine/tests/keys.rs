// SPDX-License-Identifier: Apache-2.0

//! The generated key, read by the program that is going to read it.
//!
//! §7: generated configuration is validated by the tool that reads it, and for
//! an SSH key that tool is OpenSSH itself. Everything else about the key is
//! checked next door without it — that the halves belong together, that a
//! second build keeps what it was given — and none of that would notice a file
//! whose padding, check word or length prefixes are subtly wrong. `ssh-keygen`
//! would, and so would `sshd`, in the middle of the night on somebody's
//! machine.
//!
//! Both directions, because the operator's directory is a place a person puts
//! things: a key this build made must be one OpenSSH reads, and a key OpenSSH
//! made must be one this build reuses.
//!
//! Marked `#[ignore]`, and run by the `mechanism` stage, which lays out the
//! `ssh-keygen` an image installs: Debian's, pinned, laid over the machine's
//! own in a namespace of the test's own, never the machine's (decision 0077).

mod common;

use std::path::{Path, PathBuf};

use atomos_engine::material::{Given, Material, Want};
use atomos_secret::SecretString;

/// One SSH key wanted, as a user of the configuration asks for one.
fn an_ssh_key() -> Vec<Want> {
    vec![Want {
        name: "ssh-ada".to_owned(),
        comment: "ada@gw".to_owned(),
        kind: atomos_cryptography::policy::keys::KeyKind::AccountSsh,
    }]
}

/// Write a private key where OpenSSH will read it, at the mode it insists on.
fn at(directory: &Path, contents: &str) -> PathBuf {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let path = directory.join("key");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&path)
        .expect("a writable file");
    file.write_all(contents.as_bytes()).expect("written");
    path
}

/// The pinned `ssh-keygen` run with `arguments`, its output if it succeeds.
fn ssh_keygen(arguments: &[&str]) -> String {
    let produced = atomos_testkit::run::pinned("ssh-keygen")
        .args(arguments)
        .output()
        .expect("unshare runs");
    assert!(
        produced.status.success(),
        "ssh-keygen {arguments:?}: {}",
        String::from_utf8_lossy(&produced.stderr)
    );
    String::from_utf8_lossy(&produced.stdout).into_owned()
}

#[test]
#[ignore = "an oracle: needs the pinned ssh-keygen, and the mechanism stage runs it"]
fn openssh_reads_what_this_build_writes() {
    let temporary = common::directory("ours");
    let directory = temporary.path();
    let material = Material::produced(&an_ssh_key(), &Given::new()).expect("a key");
    let (_, pair) = material.pairs().next().expect("one pair");
    let path = at(directory, pair.private());

    // The public half, derived by OpenSSH from our private half. If any of the
    // encoding were wrong this is where it would say so -- and if it were
    // subtly wrong, this is where the two lines would differ.
    let derived = ssh_keygen(&["-y", "-f", &path.to_string_lossy()]);
    assert_eq!(derived.trim(), pair.public(), "and with the same comment");

    // And what it thinks it is.
    let named = ssh_keygen(&["-l", "-f", &path.to_string_lossy()]);
    assert!(named.contains("ED25519"), "{named}");
    assert!(named.starts_with("256 "), "a 256-bit key: {named}");
}

/// Verifies: REQ-VAULT-251. Technique: partition. Oracle: reference (what ssh-keygen made).
#[test]
#[ignore = "an oracle: needs the pinned ssh-keygen, and the mechanism stage runs it"]
fn a_key_openssh_made_is_one_this_build_reuses() {
    // The operator's directory is a place a person puts things: a key made with
    // `ssh-keygen` by somebody who prefers their own is a key a build must use
    // again rather than replace.
    let temporary = common::directory("theirs");
    let directory = temporary.path();
    let path = directory.join("made-by-openssh");
    ssh_keygen(&[
        "-q",
        "-t",
        "ed25519",
        "-N",
        "",
        "-C",
        "ada@gw",
        "-f",
        &path.to_string_lossy(),
    ]);

    let private = std::fs::read_to_string(&path).expect("the key it wrote");
    let public = std::fs::read_to_string(path.with_extension("pub")).expect("and its public half");

    let mut given = Given::new();
    given.insert("ssh-ada".to_owned(), SecretString::from(private.as_str()));
    let material = Material::produced(&an_ssh_key(), &given).expect("their key, used again");
    let (_, pair) = material.pairs().next().expect("one pair");

    assert_eq!(pair.private(), private, "byte for byte, not re-encoded");
    assert_eq!(
        pair.public(),
        public.trim(),
        "and the public half is the one OpenSSH derived, comment and all"
    );
    assert!(material.fresh().is_empty(), "nothing was made");
}

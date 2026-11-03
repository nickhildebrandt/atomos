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
//! Marked `#[ignore]`, and run by the `mechanism` stage where `ssh-keygen` is
//! known to be there.

use std::path::{Path, PathBuf};
use std::process::Command;

use atomos_engine::material::{Given, Material, Want};
use zeroize::Zeroizing;

/// A directory of this test's own.
fn workspace(name: &str) -> PathBuf {
    let at = std::env::temp_dir().join(format!("atomos-keygen-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&at);
    std::fs::create_dir_all(&at).expect("a writable temporary directory");
    at
}

fn wanted() -> Vec<Want> {
    vec![Want {
        name: "ssh-ada".to_owned(),
        comment: "ada@gw".to_owned(),
        kind: atomos_engine::material::Kind::Ssh,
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

fn ssh_keygen(arguments: &[&str]) -> String {
    let produced = Command::new("ssh-keygen")
        .args(arguments)
        .output()
        .expect("ssh-keygen, which the mechanism stage checked for");
    assert!(
        produced.status.success(),
        "ssh-keygen {arguments:?}: {}",
        String::from_utf8_lossy(&produced.stderr)
    );
    String::from_utf8_lossy(&produced.stdout).into_owned()
}

#[test]
#[ignore = "needs ssh-keygen; the mechanism stage runs it where that is there"]
fn openssh_reads_what_this_build_writes() {
    let directory = workspace("ours");
    let material = Material::produced(&wanted(), &Given::new()).expect("a key");
    let (_, pair) = material.pairs().next().expect("one pair");
    let path = at(&directory, pair.private());

    // The public half, derived by OpenSSH from our private half. If any of the
    // encoding were wrong this is where it would say so -- and if it were
    // subtly wrong, this is where the two lines would differ.
    let derived = ssh_keygen(&["-y", "-f", &path.to_string_lossy()]);
    assert_eq!(derived.trim(), pair.public(), "and with the same comment");

    // And what it thinks it is.
    let named = ssh_keygen(&["-l", "-f", &path.to_string_lossy()]);
    assert!(named.contains("ED25519"), "{named}");
    assert!(named.starts_with("256 "), "a 256-bit key: {named}");

    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
#[ignore = "needs ssh-keygen; the mechanism stage runs it where that is there"]
fn a_key_openssh_made_is_one_this_build_reuses() {
    // The operator's directory is a place a person puts things: a key made with
    // `ssh-keygen` by somebody who prefers their own is a key a build must use
    // again rather than replace.
    let directory = workspace("theirs");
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
    given.insert("ssh-ada".to_owned(), Zeroizing::new(private.clone()));
    let material = Material::produced(&wanted(), &given).expect("their key, used again");
    let (_, pair) = material.pairs().next().expect("one pair");

    assert_eq!(pair.private(), private, "byte for byte, not re-encoded");
    assert_eq!(
        pair.public(),
        public.trim(),
        "and the public half is the one OpenSSH derived, comment and all"
    );
    assert!(material.fresh().is_empty(), "nothing was made");

    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
#[ignore = "an oracle: needs ssh-keygen, and the mechanism stage runs it"]
fn ssh_keygen_reads_the_world_s_host_key_and_finds_a_key_s_public_half_as_this_does() {
    // The host key the world's SFTP target answers with (V6), as OpenSSH
    // reads it: a private key ssh-keygen takes, whose public half is the one
    // a test image is told.
    let at = workspace("world-target");
    let (private, public) = atomos_engine::world::target_host_key().expect("the host key");
    let file = at.join("target");
    std::fs::write(&file, &private).expect("written");
    let mut permissions = std::fs::metadata(&file).expect("there").permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o600);
    std::fs::set_permissions(&file, permissions).expect("its own");
    let read = |key: &Path| {
        let out = Command::new("ssh-keygen")
            .arg("-y")
            .arg("-f")
            .arg(key)
            .output()
            .expect("ssh-keygen runs");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout)
            .expect("text")
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ")
    };
    assert_eq!(read(&file), public);
    // And a key ssh-keygen made: its public half read off its header as
    // ssh-keygen derives it, which the world lets a backing-up machine in by.
    for kind in ["ed25519", "rsa"] {
        let made = at.join(format!("machine-{kind}"));
        let status = Command::new("ssh-keygen")
            .args(["-q", "-t", kind, "-N", "", "-C", "machine", "-f"])
            .arg(&made)
            .status()
            .expect("ssh-keygen runs");
        assert!(status.success());
        let private = std::fs::read(&made).expect("the key");
        assert_eq!(
            atomos_engine::world::public_of(&private).as_deref(),
            Some(read(&made).as_str()),
            "{kind}"
        );
    }
    let _ = std::fs::remove_dir_all(&at);
}

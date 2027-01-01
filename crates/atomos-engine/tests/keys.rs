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
//! things: a key the signer beside this build made must be one OpenSSH reads,
//! and a key OpenSSH made must be one that signer reuses -- the build itself
//! holds neither's private half (roadmap M15.155).
//!
//! Marked `#[ignore]`, and run by the `mechanism` stage, which lays out the
//! `ssh-keygen` an image installs: Debian's, pinned, laid over the machine's
//! own in a namespace of the test's own, never the machine's (decision 0077).

mod common;

use std::path::{Path, PathBuf};

use atomos_build_signer::ssh::{Error, Keeper, Pair};
use atomos_secret::SecretString;

/// A keeper that keeps the one key OpenSSH made, and keeps nothing more.
#[derive(Debug)]
struct Kept(String);

impl Keeper for Kept {
    fn kept(&self, _: &str) -> Result<Option<SecretString>, Error> {
        Ok(Some(SecretString::from(self.0.as_str())))
    }

    fn keep(&self, name: &str, _: &Pair) -> Result<(), Error> {
        Err(Error::Keeping {
            why: format!("{name} is kept already, and never made over"),
        })
    }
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
    let pair = atomos_build_signer::ssh::made(
        atomos_cryptography::policy::keys::KeyKind::AccountSsh,
        "ada@gw",
    )
    .expect("a key");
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

    let (answered, made) = atomos_build_signer::ssh::pair(&Kept(private), "ssh-ada", "ada@gw")
        .expect("their key, used again, never written over");
    assert_eq!(
        answered,
        public.trim(),
        "and the public half is the one OpenSSH derived, comment and all"
    );
    assert!(!made, "nothing was made");
}

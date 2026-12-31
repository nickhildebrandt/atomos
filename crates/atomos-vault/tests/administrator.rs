// SPDX-License-Identifier: Apache-2.0

//! An administrator's key and signatures, held to what OpenSSH makes and
//! reads (§7: the tool that reads a file says it is valid).
//!
//! The oracles ask `ssh-keygen` itself, each run: the one an image installs,
//! Debian's, pinned and laid over the machine's own in a namespace of the
//! test's own (decision 0077).

use std::path::Path;

use atomos_secret::SecretBox;
use atomos_vault::administrator::{PrivateKey, PublicKey, Signature};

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
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .expect("made");
    std::io::Write::write_all(&mut file, contents.as_bytes()).expect("written");
}

/// What `program` says, and whether it was content: `ssh-keygen` and `sh`
/// the pinned environment's, so that the programs `sh` starts in turn are
/// the environment's too.
fn run(program: &str, arguments: &[&str], at: &Path, input: Option<&[u8]>) -> (bool, String) {
    use std::io::Write as _;
    let mut child = atomos_testkit_oracles::oracle::pinned(program)
        .args(arguments)
        .current_dir(at)
        .env("HOME", at)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("unshare runs: {}", atomos_error::said(&error)));
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(input.unwrap_or_default()).expect("written");
    }
    let out = child.wait_with_output().expect("it ran");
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
        &[
            "-Y",
            "check-novalidate",
            "-n",
            "file",
            "-s",
            "statement.sig",
        ],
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
        &["-Y", "sign", "-n", "file", "-f", "theirs", "message"],
        at.path(),
        None,
    );
    assert!(ok, "{said}");
    let theirs =
        Signature::read(&std::fs::read_to_string(at.path().join("message.sig")).expect("written"))
            .expect("read");
    theirs.verify("file", b"a message\n").expect("verified");
    assert_eq!(
        theirs.signer(),
        &PublicKey::read(&std::fs::read_to_string(at.path().join("theirs.pub")).expect("read"))
            .expect("a key")
    );
}

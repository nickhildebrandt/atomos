// SPDX-License-Identifier: Apache-2.0

//! A signature as `ssh-keygen -Y sign` armours it (PROTOCOL.sshsig): the
//! armour, the base64, the blob and each of its strings -- the signer's key,
//! the namespace, the hash's name and the signature -- then a check of it
//! over nothing. An admission in the project's file and a commit's
//! signature are anyone's who commits to it.
//!
//! Checksums: none.

use atomos_vault::administrator::Signature;

/// One run: the bytes as an armoured signature.
fn exercise(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(signature) = Signature::read(text)
    {
        let _ = signature.verify("git", b"");
        let _ = signature.to_string();
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_ssh_signature: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

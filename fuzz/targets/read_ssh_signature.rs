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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

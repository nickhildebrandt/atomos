// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-SIGN-215. Technique: fuzz. Oracle: invariant.
//! An update's manifest as atomos reads one (decision 0067, §7: every
//! parser boundary; REQ-SIGN-215): bytes a push hands over from the
//! network. The writer holds the lines apart from their signatures by their
//! mark alone, checks the signatures over the lines' raw bytes, and reads
//! the lines only then (`read`, which takes nothing a verifier did not vouch
//! for, the one reader of a manifest, the project's own too). Whatever the
//! bytes are, the reader refuses them or reads a manifest -- never a crash,
//! and never a size it would let past a slot's: what `read` read is written
//! as the lines were, signed by the one who signed them.
//!
//! The lines are the form's first line and the manifest's namespace
//! (decision 0349), the project, the machine, the version, the version it
//! requires, the root hash, each part's size and SHA-256,
//! the two lines of what the version needs of the machine's hardware, the
//! day it expires, and what the version declares -- its administrator
//! lines, the recovery key's line and the velocity brake's limit lines
//! (decision 0097); every size is held to its slot's. The bytes come from
//! whoever hands the machine a version -- the administrator's
//! `atomos publish`, or whoever stands between it and the machine
//! (decisions 0067, 0098).
//!
//! Checksums: the manifest's Ed25519 signature, which the writer holds
//! before it reads a line, applied by `signed` under the target's own key,
//! its administrator's: the input is read as the lines of a manifest that
//! administrator signed, held apart, vouched for on a day the key signs on
//! and then read by `read`, so that a mutation reaches the lines' reader as
//! what an administrator of the image can sign.

use atomos_update::manifest::{Part, read, separated};
use atomos_update::verifier::{Ed25519, Verifier as _};
use atomos_vault::administrator::{Administrator, Day, PrivateKey, Schemed, Signature};

/// The target's own administrator: the key it signs with, and the image's
/// list of it.
struct Signer {
    /// The key.
    key: PrivateKey,
    /// The administrators the image lists: this one alone.
    administrators: [Administrator; 1],
    /// The machine's today: within the key's days.
    today: Day,
}

/// The target's administrator, made once before AFL's loop.
fn signer() -> Signer {
    let key = PrivateKey::generate().expect("a key");
    let administrator = Administrator {
        name: "fuzz".to_owned(),
        key: key.public().expect("its public half"),
        created: "2026-12-01".parse().expect("a day"),
        expires: "2027-12-01".parse().expect("a day"),
    };
    Signer {
        key,
        administrators: [administrator],
        today: "2026-12-13".parse().expect("a day"),
    }
}

/// `lines` signed by `signer` for an update, its signature after them: what
/// an administrator's `atomos publish` hands a machine.
fn signed(signer: &Signer, lines: &[u8]) -> Vec<u8> {
    let signature =
        Signature::made(&signer.key, atomos_update::manifest::NAMESPACE, lines).expect("signed");
    [lines, Schemed::Ed25519(signature).to_string().as_bytes()].concat()
}

/// One run: the bytes as the lines a machine is handed signed, on a day
/// the target's administrator signs on, as the writer opens them.
fn exercise(signer: &Signer, data: &[u8]) {
    // The input as lines, each ended, so that the signature after them
    // begins a line of its own. Lines that hold a signature's mark are held
    // apart at it, and their signature then holds over nothing that was
    // signed.
    let lines = if data.is_empty() || data.ends_with(b"\n") {
        data.to_vec()
    } else {
        [data, b"\n"].concat()
    };
    let handed = signed(signer, &lines);
    let verifier = Ed25519 {
        administrators: &signer.administrators,
    };
    let Ok(apart) = separated(&handed) else {
        return;
    };
    let Ok(vouched) = verifier.signer(&apart, signer.today) else {
        return;
    };
    assert_eq!(vouched.statement(), lines.as_slice());
    if let Ok(read) = read(&vouched) {
        let manifest = read.manifest();
        for part in Part::ALL {
            assert!(manifest.held(part).bytes <= part.largest());
        }
        // Written as the lines were, and signed by the one who signed them.
        let statement = manifest.statement().expect("what was read is a statement");
        assert_eq!(statement.bytes(), lines);
        assert_eq!(read.signer().name, "fuzz");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1), the
/// administrator made once.
fn main() {
    atomos_fuzz::run_with(signer, exercise);
}

// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-VAULT-348, REQ-VAULT-358. Technique: property. Oracle:
//! relation. What a device vault's forfeit carries (section 7: every parser
//! boundary; decision 0033 as amended 2026-12-28), through
//! `atomos_vault::given_up`: the input's first byte chooses which -- 0, the
//! request the receiver hands the keyring's carrier, `Request::read`; 1,
//! what an administrator's `atomos machine forfeit` asks the receiver,
//! `Asked::read`; 2, the statement the machine answers with,
//! `Statement::read` -- and the rest is read or refused, never a panic. A
//! request or a question read is written as the very text it was read from
//! -- one form, so that the signed request kept is the one signed and
//! carried --, and a give-up's names a machine and an id and is signed for
//! the forfeit's namespace by its signer; a statement read is no longer
//! than the longest, and written reads as the same statement. The
//! receiver's peer and the machine's answer are whoever reaches them: an
//! administrator's computer, or what answers in the machine's place.
//!
//! The signed seeds were made by `ssh-keygen -Y sign` with a key made for
//! them and thrown away: whatever the fuzzer changes of what they sign is
//! refused by the signature.
//!
//! Checksums: none: its layer is an SSH signature under an administrator's
//! key, no checksum.

use atomos_vault::given_up::{
    Asked, LONGEST_ADMINISTRATOR, LONGEST_MACHINE, LONGEST_STATEMENT, NAMESPACE, Request, Statement,
};

/// One run.
fn exercise(data: &[u8]) {
    let Some((first, rest)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    match first % 3 {
        0 => {
            if let Ok(request) = Request::read(text) {
                assert_eq!(
                    request.written(),
                    text,
                    "a request written again differs from what it was read from"
                );
                assert!(
                    request.administrator.len() <= LONGEST_ADMINISTRATOR,
                    "a request read names an administrator past the longest"
                );
                signed_as_read(&request.asked);
            }
        }
        1 => {
            if let Ok(asked) = Asked::read(text) {
                assert_eq!(
                    asked.written(),
                    text,
                    "a question written again differs from what it was read from"
                );
                signed_as_read(&asked);
            }
        }
        _ => {
            if let Ok(statement) = Statement::read(text) {
                assert!(
                    text.len() <= LONGEST_STATEMENT,
                    "a statement read beyond the longest"
                );
                assert_eq!(
                    Statement::read(&statement.written()).as_ref(),
                    Ok(&statement),
                    "a statement written reads as another"
                );
            }
        }
    }
}

/// That a give-up `asked` read names a machine of at most the longest name,
/// and its signature is its signer's for [`NAMESPACE`] over its forfeit.
fn signed_as_read(asked: &Asked) {
    if let Asked::GiveUp(signed) = asked {
        assert!(
            !signed.forfeit.machine.is_empty() && signed.forfeit.machine.len() <= LONGEST_MACHINE,
            "a give-up read names no machine, or one past the longest"
        );
        assert!(
            signed
                .signature
                .verify(NAMESPACE, signed.forfeit.message().as_bytes())
                .is_ok(),
            "a give-up read whose signature is not its signer's over its forfeit"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

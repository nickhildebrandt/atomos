// SPDX-License-Identifier: Apache-2.0

//! A subject and its details as a caller of the authority sends them in
//! `CheckAuthorization` (decision 0297 point 4): a `(sa{sv})` and an
//! `a{ss}` in D-Bus's marshalling, little-endian, from anyone on the
//! system bus. What reads names its process so that the kernel can be
//! asked, and details within their bounds.
//!
//! Checksums: none.

use atomos_authority_model::subject::{self, Claim, DETAILS, KEY, TOTAL, VALUE};
use atomos_dbus::marshalling::{Endianness, decode};
use atomos_dbus::signature::Signature;

/// One run: decode the input as a subject and details, and read both.
fn exercise(data: &[u8]) {
    let Ok(signature) = Signature::read("(sa{sv})a{ss}") else {
        return;
    };
    let Ok(values) = decode(data, signature.types(), Endianness::Little, 4) else {
        return;
    };
    if let Ok(claim) = subject::read(&values[0]) {
        match claim {
            Claim::Pidfd { index, uid } => {
                assert!(index < 4);
                assert!(uid.is_none_or(|uid| i32::try_from(uid).is_ok()));
            }
            Claim::Started { pid, start, uid } => {
                assert!(pid > 0 && start > 0);
                assert!(uid.is_none_or(|uid| i32::try_from(uid).is_ok()));
            }
            Claim::BusName(name) => assert!(name.starts_with(':')),
        }
    }
    if let Ok(details) = subject::details(&values[1]) {
        assert!(details.len() <= DETAILS);
        assert!(
            details
                .iter()
                .all(|(key, value)| key.len() <= KEY && value.len() <= VALUE)
        );
        assert!(
            details
                .iter()
                .map(|(key, value)| key.len() + value.len())
                .sum::<usize>()
                <= TOTAL
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

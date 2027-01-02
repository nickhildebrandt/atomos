// SPDX-License-Identifier: Apache-2.0

//! What the seal's root or its state holds, as a TPM answers
//! `TPM2_NV_Read` of it and Setup again reads it to set beside the
//! machine's record (decision 0065 as amended 2027-01-01; §7: every parser
//! boundary): a SHA-256 policy as a `TPMT_HA`, then its generation. Read
//! or refused, never a panic; what reads is written again as the very
//! bytes, its policy and generation where the bytes hold them. Its seeds
//! are a root's content and a policy of another hash.
//!
//! Checksums: none.

use atomos_cryptography::tpm_policy::nv::POLICY_HELD;
use atomos_cryptography::tpm_policy::root::{Error, Held};

/// One run: read the input as what the root or the state holds.
fn exercise(data: &[u8]) {
    match Held::read(data) {
        Ok(held) => {
            assert_eq!(held.bytes().as_slice(), data);
            assert_eq!(held.policy().as_slice(), &data[2..34]);
            assert_eq!(held.generation().to_be_bytes().as_slice(), &data[34..]);
        }
        Err(Error::Held { length }) => {
            assert_eq!(length, data.len());
            assert_ne!(length, usize::from(POLICY_HELD));
        }
        Err(Error::Algorithm { algorithm }) => {
            assert_eq!(data.len(), usize::from(POLICY_HELD));
            assert_ne!(algorithm, 0x000b);
        }
        Err(other) => panic!("a refusal no reading makes: {other}"),
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

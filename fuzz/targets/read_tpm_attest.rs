// SPDX-License-Identifier: Apache-2.0

//! What a TPM attests and its signature, `TPM2B_ATTEST` and
//! `TPMT_SIGNATURE`, as atomos-attestation's one reader reads them (§7:
//! every parser boundary; the coordinator's ruling coretech-r3): a quote,
//! a certification or a session audit a device hands a verifier, and the
//! ECDSA signature beside it. Read or refused, never a panic; an
//! attestation that reads begins with `TPM_GENERATED_VALUE`, is the
//! attestation its `TPMS_ATTEST` alone reads as, and a quote's selection
//! names no PCR beyond its bitmap; a signature that reads is checked, as a
//! verifier checks it, over the input by an attestation key on P-384 whose
//! point is the curve's generator -- the whole check run, OpenSSL's
//! verifier included -- and by the same point as an unrestricted key, which
//! no signature verifies for.
//! Its seeds are a quote of PCRs 7 and 11, a certification and a session
//! audit, each as a TPM marshals it, and a signature of P-384.
//!
//! Checksums: none.

use atomos_attestation::attest::{Attest, Attested, GENERATED, Signature};
use atomos_attestation::public::{Kdf, Parameters, Public, Scheme, Symmetric};
use atomos_cryptography::digest::Sha2;

/// P-384's generator's `x` (SEC 2, §2.5.1).
const X: [u8; 48] = [
    0xaa, 0x87, 0xca, 0x22, 0xbe, 0x8b, 0x05, 0x37, 0x8e, 0xb1, 0xc7, 0x1e, 0xf3, 0x20, 0xad, 0x74,
    0x6e, 0x1d, 0x3b, 0x62, 0x8b, 0xa7, 0x9b, 0x98, 0x59, 0xf7, 0x41, 0xe0, 0x82, 0x54, 0x2a, 0x38,
    0x55, 0x02, 0xf2, 0x5d, 0xbf, 0x55, 0x29, 0x6c, 0x3a, 0x54, 0x5e, 0x38, 0x72, 0x76, 0x0a, 0xb7,
];

/// P-384's generator's `y`.
const Y: [u8; 48] = [
    0x36, 0x17, 0xde, 0x4a, 0x96, 0x26, 0x2c, 0x6f, 0x5d, 0x9e, 0x98, 0xbf, 0x92, 0x92, 0xdc, 0x29,
    0xf8, 0xf4, 0x1d, 0xbd, 0x28, 0x9a, 0x14, 0x7c, 0xe9, 0xda, 0x31, 0x13, 0xb5, 0xf0, 0xb8, 0xc0,
    0x0a, 0x60, 0xb1, 0xce, 0x1d, 0x7e, 0x81, 0x9d, 0x7a, 0x43, 0x1d, 0x7c, 0x90, 0xea, 0x0e, 0x5f,
];

/// An attestation key's area of the generator, of `attributes`.
fn signer(attributes: u32) -> Public {
    Public {
        name_hash: Sha2::Sha256,
        attributes,
        policy: Vec::new(),
        parameters: Parameters::Ecc {
            symmetric: Symmetric::Null,
            scheme: Scheme::Hashed {
                algorithm: 0x0018,
                hash: 0x000c,
            },
            curve: 0x0004,
            kdf: Kdf::Null,
            x: X.to_vec(),
            y: Y.to_vec(),
        },
    }
}

/// One run: read the input as an attestation, and as a signature.
fn exercise(data: &[u8]) {
    if let Ok((attest, inner)) = Attest::read_sized(data) {
        assert!(inner.starts_with(&GENERATED.to_be_bytes()));
        assert_eq!(Attest::read(inner).ok(), Some(attest.clone()));
        if let Attested::Quote { selection, .. } = &attest.attested {
            for bank in selection {
                assert!(bank.pcrs().len() <= bank.bitmap.len() * 8);
            }
        }
    }
    if let Ok(signature) = Signature::read(data) {
        let _verified = signature.verifies(&signer(0x0005_0472), data);
        assert!(!signature.verifies(&signer(0x0004_0472), data));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

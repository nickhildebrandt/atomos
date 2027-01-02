// SPDX-License-Identifier: Apache-2.0

//! A TPM's public area, `TPM2B_PUBLIC`, as atomos-attestation's one reader
//! of the structure reads it (§7: every parser boundary; the coordinator's
//! ruling coretech-r3): the areas a TPM answers -- an endorsement key's, an
//! attestation key's, the storage root key's systemd writes -- and the ones
//! a verifier is handed. Read or refused, never a panic; what reads is
//! written again as the very bytes, its Name is its name algorithm's
//! identifier and digest, and the hardware harness's privacy check (decision
//! 0263), which reads a key's unique part through the same reader, reads the
//! same key from it. A credential made for what reads -- the writer a
//! verifier challenges an endorsement key with, its seed agreed with an ECC
//! key or encrypted to an RSA one -- is made or refused, never a panic, and
//! its two halves read back within the sizes the TPM takes them in. The
//! unique part is an RSA modulus or an ECC point. Its seeds are the TCG's
//! default RSA and ECC endorsement key templates.
//!
//! Checksums: none.

use atomos_attestation::credential;
use atomos_attestation::public::{Parameters, Public};
use atomos_hardware_harness::tpm::identity::read;

/// One run: read the input as a public area.
fn exercise(data: &[u8]) {
    let Ok(public) = Public::read_sized(data) else {
        return;
    };
    assert_eq!(public.marshalled_sized().as_deref(), Ok(data));
    assert_eq!(
        public.name().map(|name| name.len()),
        Ok(2 + public.name_hash.length())
    );
    let unique = match &public.parameters {
        Parameters::Rsa { modulus, .. } => Some(modulus.clone()),
        Parameters::Ecc { x, y, .. } => Some([x.as_slice(), y.as_slice()].concat()),
        Parameters::KeyedHash { .. } | Parameters::SymmetricCipher { .. } => None,
    };
    assert_eq!(read(data).ok(), unique);
    if let Ok(made) = credential::make(&public, &[0x00, 0x0b, 1, 2, 3], &[7; 16]) {
        assert!(credential::halves(&made.blob, &made.encrypted).is_ok());
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! Password-based key derivation: scrypt (RFC 7914, `EVP_PBE_scrypt`).

use crate::cvt;
use crate::error::ErrorStack;
use crate::raw::sys as ffi;

/// `EVP_PBE_scrypt()` (`openssl/evp.h`): fills `key` with scrypt (RFC 7914) of
/// the password `pass` and the salt `salt`, at the cost `n` (a power of two),
/// the block size `r` and the parallelism `p`, in at most `maxmem` bytes of
/// memory (OpenSSL's default of 32 MiB if 0).
///
/// # Errors
///
/// If the costs are outside RFC 7914's bounds (`n` no power of two above
/// 1), or they need more memory than `maxmem`.
#[doc(alias = "EVP_PBE_scrypt")]
pub fn scrypt(
    pass: &[u8],
    salt: &[u8],
    n: u64,
    r: u64,
    p: u64,
    maxmem: u64,
    key: &mut [u8],
) -> Result<(), ErrorStack> {
    crate::init();
    // SAFETY: OS-2: initialised above. OS-6: OpenSSL reads `pass.len()` and
    // `salt.len()` bytes and writes `key.len()`, the slices' own lengths.
    cvt(unsafe {
        ffi::EVP_PBE_scrypt(
            pass.as_ptr().cast(),
            pass.len(),
            salt.as_ptr(),
            salt.len(),
            n,
            r,
            p,
            maxmem,
            key.as_mut_ptr(),
            key.len(),
        )
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::scrypt;

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    #[test]
    fn scrypt_derives_the_key_of_rfc_7914_s_third_vector() {
        let mut key = [0; 64];
        scrypt(
            b"pleaseletmein",
            b"SodiumChloride",
            16384,
            8,
            1,
            0,
            &mut key,
        )
        .expect("derived");
        assert_eq!(
            hex::encode(key),
            concat!(
                "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2",
                "d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887"
            )
        );
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    #[test]
    fn scrypt_refuses_a_cost_of_no_power_of_two_and_too_little_memory() {
        let mut key = [0; 32];
        assert!(scrypt(b"p", b"s", 1000, 8, 1, 0, &mut key).is_err());
        assert!(scrypt(b"p", b"s", 16384, 8, 1, 1024, &mut key).is_err());
    }
}

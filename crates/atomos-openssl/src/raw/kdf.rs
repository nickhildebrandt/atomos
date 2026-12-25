// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! Key derivation functions of OpenSSL 3's providers (`EVP_KDF`): HKDF
//! (RFC 5869), which stretches a secret into keys, and Argon2id
//! (RFC 9106), which makes a key of a password at a cost in memory and
//! time.

use std::ffi::CStr;
use std::ptr;

use crate::error::ErrorStack;
use crate::md::MdRef;
use crate::ossl_param::{OsslParamArray, OsslParamBuilder};
use crate::raw::foreign::ForeignTypeRef;
use crate::raw::sys as ffi;
use crate::{cvt, cvt_p};

/// A KDF fetched from a provider, owned: freed when dropped.
struct EvpKdf(*mut ffi::EVP_KDF);

impl Drop for EvpKdf {
    fn drop(&mut self) {
        // SAFETY: OS-5: the owner frees the KDF it fetched once, here.
        unsafe { ffi::EVP_KDF_free(self.0) };
    }
}

/// The context of one derivation, owned: freed when dropped.
struct EvpKdfCtx(*mut ffi::EVP_KDF_CTX);

impl Drop for EvpKdfCtx {
    fn drop(&mut self) {
        // SAFETY: OS-5: the owner frees the context it made once, here.
        unsafe { ffi::EVP_KDF_CTX_free(self.0) };
    }
}

/// The parameters' names, as OpenSSL's `core_names.h` spells them.
const OSSL_KDF_PARAM_DIGEST: &CStr = c"digest";
const OSSL_KDF_PARAM_KEY: &CStr = c"key";
const OSSL_KDF_PARAM_SALT: &CStr = c"salt";
const OSSL_KDF_PARAM_INFO: &CStr = c"info";
const OSSL_KDF_PARAM_MODE: &CStr = c"mode";
const OSSL_KDF_PARAM_PASSWORD: &CStr = c"pass";
const OSSL_KDF_PARAM_SECRET: &CStr = c"secret";
const OSSL_KDF_PARAM_ITER: &CStr = c"iter";
const OSSL_KDF_PARAM_SIZE: &CStr = c"size";
const OSSL_KDF_PARAM_THREADS: &CStr = c"threads";
const OSSL_KDF_PARAM_ARGON2_AD: &CStr = c"ad";
const OSSL_KDF_PARAM_ARGON2_LANES: &CStr = c"lanes";
const OSSL_KDF_PARAM_ARGON2_MEMCOST: &CStr = c"memcost";

/// Fills `out` with the KDF named `kdf_identifier`, fetched from the
/// default library context's providers, under `params`.
fn kdf_digest(
    kdf_identifier: &CStr,
    params: &OsslParamArray,
    out: &mut [u8],
) -> Result<(), ErrorStack> {
    crate::init();
    // SAFETY: OS-2: initialised above; null library context and property
    // query ask for the defaults. OS-7: the name is a C string. OS-4: the
    // pointer is checked for null and owned at once.
    let kdf = EvpKdf(cvt_p(unsafe {
        ffi::EVP_KDF_fetch(ptr::null_mut(), kdf_identifier.as_ptr(), ptr::null())
    })?);
    // SAFETY: OS-3: the KDF is live, owned above; the context takes a
    // reference of its own to it. OS-4: the pointer is checked for null and
    // owned at once.
    let context = EvpKdfCtx(cvt_p(unsafe { ffi::EVP_KDF_CTX_new(kdf.0) })?);
    // SAFETY: OS-3: the context and the parameters are live for the call.
    // OS-6: OpenSSL writes `out.len()` bytes, the buffer's own length.
    cvt(unsafe { ffi::EVP_KDF_derive(context.0, out.as_mut_ptr(), out.len(), params.as_ptr()) })?;
    Ok(())
}

/// Fills `out` with HKDF over `digest` (RFC 5869, extract and then
/// expand) of the input keying material `key`, the salt `salt` and the
/// information `info`.
///
/// # Errors
///
/// If OpenSSL cannot derive: `out` longer than 255 times the digest's
/// length, or the digest unknown to the provider.
pub fn hkdf(
    digest: &MdRef,
    key: &[u8],
    salt: Option<&[u8]>,
    info: Option<&[u8]>,
    out: &mut [u8],
) -> Result<(), ErrorStack> {
    let mut builder = OsslParamBuilder::new()?;
    let name = digest.type_().short_name()?;
    builder.add_utf8_string(OSSL_KDF_PARAM_DIGEST, name.as_bytes())?;
    builder.add_octet_string(OSSL_KDF_PARAM_KEY, key)?;
    if let Some(salt) = salt {
        builder.add_octet_string(OSSL_KDF_PARAM_SALT, salt)?;
    }
    if let Some(info) = info {
        builder.add_octet_string(OSSL_KDF_PARAM_INFO, info)?;
    }
    builder.add_int(
        OSSL_KDF_PARAM_MODE,
        ffi::EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND,
    )?;
    let params = builder.finish()?;
    kdf_digest(c"HKDF", &params, out)
}

/// Fills `out` with Argon2id (RFC 9106) of the password `pass` and the
/// salt `salt`, with the associated data `ad` and the secret `secret` if
/// any, `iter` passes over `memcost` KiB in `lanes` lanes. The lanes are
/// computed in
/// one thread: OpenSSL spawns none unless a program raises its thread
/// limit, which atomos does not.
///
/// # Errors
///
/// If `out` is longer than a C `unsigned int` counts, or the costs are
/// outside RFC 9106's bounds (`memcost` below eight KiB per lane).
#[expect(
    clippy::too_many_arguments,
    reason = "RFC 9106's inputs, one argument each, as the KDF's parameters name them"
)]
pub fn argon2id(
    pass: &[u8],
    salt: &[u8],
    ad: Option<&[u8]>,
    secret: Option<&[u8]>,
    iter: u32,
    lanes: u32,
    memcost: u32,
    out: &mut [u8],
) -> Result<(), ErrorStack> {
    let size = u32::try_from(out.len())
        .map_err(|_| ErrorStack::internal_error("an Argon2 output longer than OpenSSL counts"))?;
    let mut builder = OsslParamBuilder::new()?;
    builder.add_octet_string(OSSL_KDF_PARAM_PASSWORD, pass)?;
    builder.add_octet_string(OSSL_KDF_PARAM_SALT, salt)?;
    builder.add_uint(OSSL_KDF_PARAM_THREADS, 1)?;
    builder.add_uint(OSSL_KDF_PARAM_ARGON2_LANES, lanes)?;
    builder.add_uint(OSSL_KDF_PARAM_ARGON2_MEMCOST, memcost)?;
    builder.add_uint(OSSL_KDF_PARAM_ITER, iter)?;
    builder.add_uint(OSSL_KDF_PARAM_SIZE, size)?;
    if let Some(ad) = ad {
        builder.add_octet_string(OSSL_KDF_PARAM_ARGON2_AD, ad)?;
    }
    if let Some(secret) = secret {
        builder.add_octet_string(OSSL_KDF_PARAM_SECRET, secret)?;
    }
    let params = builder.finish()?;
    kdf_digest(c"ARGON2ID", &params, out)
}

#[cfg(test)]
mod tests {
    use super::{argon2id, hkdf, kdf_digest};
    use crate::md::Md;
    use crate::ossl_param::OsslParamBuilder;

    /// HKDF-SHA-256 of `key`, `salt` and `info`, as long as `expected`, in
    /// hexadecimal.
    fn hkdf_sha256(key: &str, salt: Option<&str>, info: Option<&str>, expected: &str) -> String {
        let key = atomos_hexadecimal::decode::<Vec<u8>>(key).expect("hex");
        let salt = salt.map(|salt| atomos_hexadecimal::decode::<Vec<u8>>(salt).expect("hex"));
        let info = info.map(|info| atomos_hexadecimal::decode::<Vec<u8>>(info).expect("hex"));
        let mut out = vec![0; expected.len() / 2];
        hkdf(
            Md::sha256(),
            &key,
            salt.as_deref(),
            info.as_deref(),
            &mut out,
        )
        .expect("derived");
        atomos_hexadecimal::encode(out)
    }

    #[test]
    fn hkdf_derives_the_keys_of_rfc_5869_cases_1_and_3() {
        let expected = concat!(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf",
            "34007208d5b887185865"
        );
        assert_eq!(
            hkdf_sha256(
                "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
                Some("000102030405060708090a0b0c"),
                Some("f0f1f2f3f4f5f6f7f8f9"),
                expected
            ),
            expected
        );
        // Case 3: no salt and no information, which RFC 5869 reads as
        // empty.
        let expected = concat!(
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d",
            "9d201395faa4b61a96c8"
        );
        let key = "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b";
        assert_eq!(hkdf_sha256(key, None, None, expected), expected);
        assert_eq!(hkdf_sha256(key, Some(""), Some(""), expected), expected);
    }

    #[test]
    fn hkdf_refuses_more_than_255_blocks() {
        let mut out = vec![0; 255 * 32 + 1];
        assert!(hkdf(Md::sha256(), b"key", None, None, &mut out).is_err());
    }

    #[test]
    fn argon2id_derives_the_key_of_rfc_9106_and_of_openssl_s_own_vector() {
        let mut out = [0; 32];
        argon2id(
            &[1; 32],
            &[2; 16],
            Some(&[4; 12]),
            Some(&[3; 8]),
            3,
            4,
            32,
            &mut out,
        )
        .expect("derived");
        assert_eq!(
            atomos_hexadecimal::encode(out),
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
        );
        argon2id(b"", &[2; 16], None, None, 3, 4, 32, &mut out).expect("derived");
        assert_eq!(
            atomos_hexadecimal::encode(out),
            "0a34f1abde67086c82e785eaf17c68382259a264f4e61b91cd2763cb75ac189a"
        );
    }

    #[test]
    fn argon2id_refuses_costs_below_rfc_9106_s_bounds_and_an_overlong_output() {
        let mut out = [0; 32];
        assert!(argon2id(b"p", &[2; 16], None, None, 3, 4, 7, &mut out).is_err());
        // Zeroed and never touched: the pages are mapped, not filled.
        let mut long = vec![0u8; usize::try_from(u32::MAX).expect("fits") + 1];
        let refused =
            argon2id(b"p", &[2; 16], None, None, 1, 1, 8, &mut long).expect_err("too long");
        assert_eq!(
            refused.errors()[0].data(),
            Some("an Argon2 output longer than OpenSSL counts")
        );
    }

    #[test]
    fn a_kdf_no_provider_has_is_refused() {
        let mut builder = OsslParamBuilder::new().expect("a builder");
        let params = builder.finish().expect("an empty array");
        assert!(kdf_digest(c"NO-SUCH-KDF", &params, &mut [0; 16]).is_err());
    }
}

// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! Key derivation functions of OpenSSL 3's providers (`EVP_KDF`): HKDF
//! (RFC 5869), which stretches a secret into keys, its extraction alone,
//! TLS 1.3's expansion of a secret under a label (RFC 8446 section 7.1),
//! which QUIC's packet keys are made by (RFC 9001 section 5.1), and
//! Argon2id (RFC 9106), which makes a key of a password at a cost in memory
//! and time.

use core::ffi::{c_int, c_uint};
use std::ffi::CStr;
use std::ptr;
use std::sync::OnceLock;

use crate::error::{ErrorStack, Refusal};
use crate::md::MdRef;
use crate::ossl_param::{AsParams, OsslParams};
use crate::raw::sys as ffi;
use crate::{cvt, cvt_p};

/// A KDF fetched from a provider, owned: its one reference, given back
/// when it is dropped -- which a KDF kept in its slot for the program never
/// is.
struct Fetched(*mut ffi::EVP_KDF);

// SAFETY: OS-9: a fetched `EVP_KDF` is never changed after the fetch, and
// OpenSSL lets any thread make contexts of it, several at once
// (openssl-threads(7)).
unsafe impl Send for Fetched {}
// SAFETY: OS-9: as for `Send`.
unsafe impl Sync for Fetched {}

impl Drop for Fetched {
    fn drop(&mut self) {
        // SAFETY: OS-5: the fetch's one reference, owned by this value
        // alone, given back once, here.
        unsafe { ffi::EVP_KDF_free(self.0) };
    }
}

/// A KDF the crate derives with, by its name in OpenSSL's default
/// provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kdf {
    /// HKDF (RFC 5869, EVP_KDF-HKDF(7)).
    Hkdf,
    /// TLS 1.3's `HKDF-Expand-Label` (RFC 8446 section 7.1,
    /// EVP_KDF-TLS13_KDF(7)).
    Tls13,
    /// Argon2id (RFC 9106, EVP_KDF-ARGON2(7)).
    Argon2id,
}

impl Kdf {
    /// Its name in OpenSSL's default provider.
    fn name(self) -> &'static CStr {
        match self {
            Self::Hkdf => c"HKDF",
            Self::Tls13 => c"TLS13-KDF",
            Self::Argon2id => c"ARGON2ID",
        }
    }

    /// The KDF, fetched once for the program (`EVP_KDF_fetch`): a
    /// derivation then costs no lookup in OpenSSL's store of algorithms
    /// (ossl-guide-libcrypto-introduction(7), "Performance"). A fetch that
    /// failed is tried again at the next derivation.
    fn fetched(self) -> Result<*mut ffi::EVP_KDF, ErrorStack> {
        static HKDF: OnceLock<Fetched> = OnceLock::new();
        static TLS13: OnceLock<Fetched> = OnceLock::new();
        static ARGON2ID: OnceLock<Fetched> = OnceLock::new();
        let slot = match self {
            Self::Hkdf => &HKDF,
            Self::Tls13 => &TLS13,
            Self::Argon2id => &ARGON2ID,
        };
        kept(slot, self.name())
    }
}

/// The KDF `slot` keeps, fetched by `name` into it where it holds none yet
/// (`crate::raw::kept`).
fn kept(slot: &'static OnceLock<Fetched>, name: &CStr) -> Result<*mut ffi::EVP_KDF, ErrorStack> {
    crate::raw::kept(slot, || fetch(name)).map(|kept| kept.0)
}

/// The KDF named `name`, fetched from the default library context's
/// providers (`EVP_KDF_fetch`): its one reference, the caller's.
fn fetch(name: &CStr) -> Result<Fetched, ErrorStack> {
    crate::init();
    // SAFETY: OS-2: initialised above; null library context and property
    // query ask for the defaults. OS-7: the name is a C string. OS-4: the
    // pointer is checked for null before it is owned.
    cvt_p(unsafe { ffi::EVP_KDF_fetch(ptr::null_mut(), name.as_ptr(), ptr::null()) }).map(Fetched)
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
const OSSL_KDF_PARAM_PREFIX: &CStr = c"prefix";
const OSSL_KDF_PARAM_LABEL: &CStr = c"label";
const OSSL_KDF_PARAM_DATA: &CStr = c"data";

/// The prefix of every label of TLS 1.3's key schedule (RFC 8446 section
/// 7.1, `HkdfLabel`).
const TLS13_LABEL_PREFIX: &[u8] = b"tls13 ";

/// Fills `out` with `kdf`, fetched once, under `params`.
fn kdf_digest(kdf: Kdf, params: &impl AsParams, out: &mut [u8]) -> Result<(), ErrorStack> {
    let kdf = kdf.fetched()?;
    // SAFETY: OS-3: the KDF is live for the program; the context takes a
    // reference of its own to it. OS-4: the pointer is checked for null and
    // owned at once.
    let context = EvpKdfCtx(cvt_p(unsafe { ffi::EVP_KDF_CTX_new(kdf) })?);
    // SAFETY: OS-3: the context and the parameters are live for the call.
    // OS-6: OpenSSL writes `out.len()` bytes, the buffer's own length.
    cvt(unsafe {
        ffi::EVP_KDF_derive(context.0, out.as_mut_ptr(), out.len(), params.as_params())
    })?;
    Ok(())
}

/// `EVP_KDF_fetch()`, `EVP_KDF_CTX_new()` and `EVP_KDF_derive()`
/// (`openssl/kdf.h`): fills `out` with HKDF over `digest` (RFC 5869, extract
/// and then expand) of the input keying material `key`, the salt `salt` and the
/// information `info`.
///
/// # Errors
///
/// If OpenSSL cannot derive: `out` longer than 255 times the digest's
/// length, or the digest unknown to the provider.
#[doc(alias = "EVP_KDF_fetch")]
#[doc(alias = "EVP_KDF_CTX_new")]
#[doc(alias = "EVP_KDF_derive")]
pub fn hkdf(
    digest: &MdRef,
    key: &[u8],
    salt: Option<&[u8]>,
    info: Option<&[u8]>,
    out: &mut [u8],
) -> Result<(), ErrorStack> {
    let name = digest.type_().short_name_c()?;
    let params = hkdf_params(
        name,
        key,
        salt,
        info,
        &ffi::EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND,
    );
    kdf_digest(Kdf::Hkdf, &params, out)
}

/// `EVP_KDF_fetch()`, `EVP_KDF_CTX_new()` and `EVP_KDF_derive()`
/// (`openssl/kdf.h`): fills `out` with HKDF's first step over `digest` (RFC
/// 5869 section 2.2, HKDF-Extract): the pseudorandom key of the input keying
/// material `key` under the salt `salt`, as long as the digest's output.
///
/// # Errors
///
/// If `out` is not the digest's length, or the digest is unknown to the
/// provider.
#[doc(alias = "EVP_KDF_fetch")]
#[doc(alias = "EVP_KDF_CTX_new")]
#[doc(alias = "EVP_KDF_derive")]
pub fn hkdf_extract(
    digest: &MdRef,
    salt: &[u8],
    key: &[u8],
    out: &mut [u8],
) -> Result<(), ErrorStack> {
    let name = digest.type_().short_name_c()?;
    let params = hkdf_params(
        name,
        key,
        Some(salt),
        None,
        &ffi::EVP_KDF_HKDF_MODE_EXTRACT_ONLY,
    );
    kdf_digest(Kdf::Hkdf, &params, out)
}

/// `EVP_KDF_fetch()`, `EVP_KDF_CTX_new()` and `EVP_KDF_derive()`
/// (`openssl/kdf.h`): fills `out` with TLS 1.3's `HKDF-Expand-Label(secret,
/// label, context, out.len())` over `digest` (RFC 8446 section 7.1; OpenSSL's
/// `TLS13-KDF`, expansion alone): the label after the prefix "tls13 ", and the
/// context as given -- empty where QUIC derives its packet keys (RFC 9001
/// section 5.1), a transcript's hash where `Derive-Secret` asks for one.
///
/// # Errors
///
/// If `out` is longer than 255 times the digest's output, the label longer
/// than 249 bytes, the context longer than 255, or the digest unknown to
/// the provider.
#[doc(alias = "EVP_KDF_fetch")]
#[doc(alias = "EVP_KDF_CTX_new")]
#[doc(alias = "EVP_KDF_derive")]
pub fn tls13_expand_label(
    digest: &MdRef,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), ErrorStack> {
    let name = digest.type_().short_name_c()?;
    let params = tls13_params(name, secret, label, context);
    kdf_digest(Kdf::Tls13, &params, out)
}

/// `EVP_KDF_fetch()`, `EVP_KDF_CTX_new()` and `EVP_KDF_derive()`
/// (`openssl/kdf.h`): fills `out` with Argon2id (RFC 9106) of the password
/// `pass` and the salt `salt`, with the associated data `ad` and the secret
/// `secret` if any, `iter` passes over `memcost` KiB in `lanes` lanes. The
/// lanes are computed in one thread: OpenSSL spawns none unless a program
/// raises its thread limit, which atomos does not.
///
/// # Errors
///
/// If `out` is longer than a C `unsigned int` counts, or the costs are
/// outside RFC 9106's bounds (`memcost` below eight KiB per lane).
#[doc(alias = "EVP_KDF_fetch")]
#[doc(alias = "EVP_KDF_CTX_new")]
#[doc(alias = "EVP_KDF_derive")]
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
    let size = u32::try_from(out.len()).map_err(|_| {
        ErrorStack::refused(Refusal::TooLong(
            "an Argon2 output longer than OpenSSL counts",
        ))
    })?;
    let costs = Argon2Costs {
        threads: 1,
        lanes,
        memcost,
        iter,
        size,
    };
    let params = argon2id_params(pass, salt, ad, secret, &costs);
    kdf_digest(Kdf::Argon2id, &params, out)
}

/// Argon2id's numbers, held for the parameters that point to them.
struct Argon2Costs {
    /// The threads OpenSSL computes the lanes in: one.
    threads: c_uint,
    /// The lanes.
    lanes: c_uint,
    /// The memory, in KiB.
    memcost: c_uint,
    /// The passes.
    iter: c_uint,
    /// The output's length.
    size: c_uint,
}

/// HKDF's parameters over the caller's own bytes (`ossl_param::OsslParams`):
/// the input keying material `key`, a secret, is not copied.
fn hkdf_params<'a>(
    digest: &'a CStr,
    key: &'a [u8],
    salt: Option<&'a [u8]>,
    info: Option<&'a [u8]>,
    mode: &'a c_int,
) -> OsslParams<'a> {
    let mut params = OsslParams::new();
    params.utf8_string(OSSL_KDF_PARAM_DIGEST, digest);
    params.octet_string(OSSL_KDF_PARAM_KEY, key);
    if let Some(salt) = salt {
        params.octet_string(OSSL_KDF_PARAM_SALT, salt);
    }
    if let Some(info) = info {
        params.octet_string(OSSL_KDF_PARAM_INFO, info);
    }
    params.int(OSSL_KDF_PARAM_MODE, mode);
    params
}

/// `TLS13-KDF`'s parameters for an expansion, over the caller's own
/// bytes: the secret is not copied.
fn tls13_params<'a>(
    digest: &'a CStr,
    secret: &'a [u8],
    label: &'a [u8],
    context: &'a [u8],
) -> OsslParams<'a> {
    let mut params = OsslParams::new();
    params.utf8_string(OSSL_KDF_PARAM_DIGEST, digest);
    params.octet_string(OSSL_KDF_PARAM_KEY, secret);
    params.octet_string(OSSL_KDF_PARAM_PREFIX, TLS13_LABEL_PREFIX);
    params.octet_string(OSSL_KDF_PARAM_LABEL, label);
    params.octet_string(OSSL_KDF_PARAM_DATA, context);
    params.int(OSSL_KDF_PARAM_MODE, &ffi::EVP_KDF_HKDF_MODE_EXPAND_ONLY);
    params
}

/// Argon2id's parameters over the caller's own bytes: the password and the
/// secret are not copied.
fn argon2id_params<'a>(
    pass: &'a [u8],
    salt: &'a [u8],
    ad: Option<&'a [u8]>,
    secret: Option<&'a [u8]>,
    costs: &'a Argon2Costs,
) -> OsslParams<'a> {
    let mut params = OsslParams::new();
    params.octet_string(OSSL_KDF_PARAM_PASSWORD, pass);
    params.octet_string(OSSL_KDF_PARAM_SALT, salt);
    params.uint(OSSL_KDF_PARAM_THREADS, &costs.threads);
    params.uint(OSSL_KDF_PARAM_ARGON2_LANES, &costs.lanes);
    params.uint(OSSL_KDF_PARAM_ARGON2_MEMCOST, &costs.memcost);
    params.uint(OSSL_KDF_PARAM_ITER, &costs.iter);
    params.uint(OSSL_KDF_PARAM_SIZE, &costs.size);
    if let Some(ad) = ad {
        params.octet_string(OSSL_KDF_PARAM_ARGON2_AD, ad);
    }
    if let Some(secret) = secret {
        params.octet_string(OSSL_KDF_PARAM_SECRET, secret);
    }
    params
}

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;

    use super::{
        Argon2Costs, Fetched, Kdf, argon2id, argon2id_params, hkdf, hkdf_extract, hkdf_params,
        kept, tls13_expand_label, tls13_params,
    };
    use crate::md::Md;
    use crate::ossl_param::tests::entry;

    /// Verifies: REQ-CRYPTO-274. Technique: partition. Oracle: specification.
    ///
    /// Each derivation hands OpenSSL its secrets as the caller's own bytes:
    /// the parameter of HKDF's key, TLS 1.3's secret, Argon2id's password
    /// and secret points to them, at their length, and no copy is made.
    #[test]
    fn every_secret_of_a_derivation_is_handed_over_uncopied() {
        let (key, salt, info) = ([1_u8; 32], [2_u8; 16], [3_u8; 8]);
        let points_to = |params: &super::OsslParams<'_>, name: &std::ffi::CStr, bytes: &[u8]| {
            let found = entry(params, name);
            assert_eq!(
                found.data.cast_const().cast::<u8>(),
                bytes.as_ptr(),
                "{name:?}"
            );
            assert_eq!(found.data_size, bytes.len(), "{name:?}");
        };
        let hkdf = hkdf_params(c"SHA256", &key, Some(&salt), Some(&info), &1);
        points_to(&hkdf, c"key", &key);
        points_to(&hkdf, c"salt", &salt);
        let tls13 = tls13_params(c"SHA256", &key, b"quic key", &[]);
        points_to(&tls13, c"key", &key);
        let costs = Argon2Costs {
            threads: 1,
            lanes: 1,
            memcost: 8,
            iter: 1,
            size: 32,
        };
        let argon2 = argon2id_params(&key, &salt, None, Some(&info), &costs);
        points_to(&argon2, c"pass", &key);
        points_to(&argon2, c"secret", &info);
        assert_eq!(
            entry(&argon2, c"memcost").data.cast_const().cast(),
            &raw const costs.memcost
        );
    }

    /// HKDF-SHA-256 of `key`, `salt` and `info`, as long as `expected`, in
    /// hexadecimal.
    fn hkdf_sha256(key: &str, salt: Option<&str>, info: Option<&str>, expected: &str) -> String {
        let key = hex::decode(key).expect("hex");
        let salt = salt.map(|salt| hex::decode(salt).expect("hex"));
        let info = info.map(|info| hex::decode(info).expect("hex"));
        let mut out = vec![0; expected.len() / 2];
        hkdf(
            Md::sha256(),
            &key,
            salt.as_deref(),
            info.as_deref(),
            &mut out,
        )
        .expect("derived");
        hex::encode(out)
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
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

    /// Verifies: REQ-CRYPTO-268. Technique: boundary. Oracle: specification.
    #[test]
    fn hkdf_refuses_more_than_255_blocks() {
        let mut out = vec![0; 255 * 32 + 1];
        assert!(hkdf(Md::sha256(), b"key", None, None, &mut out).is_err());
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    #[test]
    fn the_initial_secrets_of_rfc_9001_appendix_a_1_are_extracted_and_expanded() {
        // RFC 9001 appendix A.1: QUIC version 1's salt, the client's
        // Destination Connection ID, and what is derived from them.
        let salt = hex::decode("38762cf7f55934b34d179ae6a4c80cadccbb7f0a").expect("hex");
        let id = hex::decode("8394c8f03e515708").expect("hex");
        let mut initial = [0; 32];
        hkdf_extract(Md::sha256(), &salt, &id, &mut initial).expect("extracted");
        assert_eq!(
            hex::encode(initial),
            "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44"
        );
        let expand = |secret: &[u8], label: &[u8], length: usize| {
            let mut out = vec![0; length];
            tls13_expand_label(Md::sha256(), secret, label, &[], &mut out).expect("expanded");
            hex::encode(out)
        };
        let client = hex::decode(expand(&initial, b"client in", 32)).expect("hex");
        assert_eq!(
            hex::encode(&client),
            "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"
        );
        assert_eq!(
            expand(&client, b"quic key", 16),
            "1f369613dd76d5467730efcbe3b1a22d"
        );
        assert_eq!(expand(&client, b"quic iv", 12), "fa044b2f42a3fd3b46fb255c");
        assert_eq!(
            expand(&client, b"quic hp", 16),
            "9f50449e04a0e810283a1e9933adedd2"
        );
        assert_eq!(
            expand(&initial, b"server in", 32),
            "3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b"
        );
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_secret_is_derived_under_a_transcript_s_hash_as_rfc_8448_derives_the_handshake_s_salt() {
        // RFC 8448 section 3: the early secret of no pre-shared key, then
        // `Derive-Secret(early, "derived", "")`, an expansion whose context
        // is the SHA-256 of nothing.
        let mut early = [0; 32];
        hkdf_extract(Md::sha256(), &[0; 32], &[0; 32], &mut early).expect("extracted");
        assert_eq!(
            hex::encode(early),
            "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"
        );
        let nothing =
            hex::decode("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
                .expect("hex");
        let mut derived = [0; 32];
        tls13_expand_label(Md::sha256(), &early, b"derived", &nothing, &mut derived)
            .expect("expanded");
        assert_eq!(
            hex::encode(derived),
            "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba"
        );
        // A context is at most 255 bytes, its length one byte of the label.
        assert!(
            tls13_expand_label(Md::sha256(), &early, b"derived", &[0; 256], &mut derived).is_err()
        );
    }

    /// Verifies: REQ-CRYPTO-268. Technique: boundary. Oracle: specification.
    #[test]
    fn an_extraction_or_expansion_of_the_wrong_length_is_refused() {
        assert!(hkdf_extract(Md::sha256(), b"salt", b"key", &mut [0; 16]).is_err());
        assert!(
            tls13_expand_label(
                Md::sha256(),
                &[1; 32],
                b"quic key",
                &[],
                &mut vec![0; 255 * 32 + 1]
            )
            .is_err()
        );
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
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
            hex::encode(out),
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
        );
        argon2id(b"", &[2; 16], None, None, 3, 4, 32, &mut out).expect("derived");
        assert_eq!(
            hex::encode(out),
            "0a34f1abde67086c82e785eaf17c68382259a264f4e61b91cd2763cb75ac189a"
        );
    }

    /// Verifies: REQ-CRYPTO-268, REQ-CRYPTO-275, OS-6. Technique: boundary. Oracle: specification.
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

    /// Verifies: REQ-CRYPTO-275. Technique: partition. Oracle: specification.
    #[test]
    fn a_kdf_no_provider_has_is_refused() {
        assert!(super::fetch(c"NO-SUCH-KDF").is_err());
    }

    /// Verifies: REQ-CRYPTO-269, OS-9. Technique: state-transition. Oracle: specification.
    ///
    /// Each KDF is fetched once for the program (archreview-r50 R50-7): the
    /// first derivation fetches, every later one, on any thread, takes the
    /// kept fetch. OpenSSL's own store answers a second fetch of a name with
    /// the same object, so the address alone would not tell a fetch from a
    /// kept one: a slot that holds its KDF is asked for a name no provider
    /// has, and answers what it holds, as it fetches no more.
    #[test]
    fn each_kdf_is_fetched_once_and_kept() {
        static SLOT: OnceLock<Fetched> = OnceLock::new();
        static NONE: OnceLock<Fetched> = OnceLock::new();
        let hkdf = kept(&SLOT, c"HKDF").expect("fetched");
        assert_eq!(
            kept(&SLOT, c"NO-SUCH-KDF").expect("kept, not fetched"),
            hkdf
        );
        assert!(kept(&NONE, c"NO-SUCH-KDF").is_err());
        assert!(NONE.get().is_none(), "a failed fetch is not kept");
        for kdf in [Kdf::Hkdf, Kdf::Tls13, Kdf::Argon2id] {
            let first = kdf.fetched().expect("fetched").addr();
            let others: Vec<usize> = std::thread::scope(|scope| {
                let threads: Vec<_> = (0..4)
                    .map(|_| scope.spawn(move || kdf.fetched().expect("kept").addr()))
                    .collect();
                threads
                    .into_iter()
                    .map(|t| t.join().expect("a thread"))
                    .collect()
            });
            assert!(others.iter().all(|other| *other == first), "{kdf:?}");
        }
    }
}

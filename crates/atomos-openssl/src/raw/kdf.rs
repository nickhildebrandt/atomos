// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! Key derivation functions of OpenSSL 3's providers (`EVP_KDF`): HKDF
//! (RFC 5869), which stretches a secret into keys, its extraction alone
//! and its expansion alone (HPKE's labelled steps, RFC 9180 section 4),
//! TLS 1.3's expansion of a secret under a label (RFC 8446 section 7.1),
//! which QUIC's packet keys are made by (RFC 9001 section 5.1), and
//! Argon2id (RFC 9106), which makes a key of a password at a cost in memory
//! and time.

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
const OSSL_KDF_PARAM_EARLY_CLEAN: &CStr = c"early_clean";
const OSSL_KDF_PARAM_PREFIX: &CStr = c"prefix";
const OSSL_KDF_PARAM_LABEL: &CStr = c"label";
const OSSL_KDF_PARAM_DATA: &CStr = c"data";

/// The prefix of every label of TLS 1.3's key schedule (RFC 8446 section
/// 7.1, `HkdfLabel`).
const TLS13_LABEL_PREFIX: &[u8] = b"tls13 ";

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
    // OS-12: a derivation that runs on OpenSSL's threads (Argon2's lanes,
    // one a lane, `Threads`) has joined every one before the call returns,
    // so nothing lent to it is reached after.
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

/// Fills `out` with HKDF's first step over `digest` (RFC 5869 section
/// 2.2, HKDF-Extract): the pseudorandom key of the input keying material
/// `key` under the salt `salt`, as long as the digest's output.
///
/// # Errors
///
/// If `out` is not the digest's length, or the digest is unknown to the
/// provider.
pub fn hkdf_extract(
    digest: &MdRef,
    salt: &[u8],
    key: &[u8],
    out: &mut [u8],
) -> Result<(), ErrorStack> {
    let mut builder = OsslParamBuilder::new()?;
    let name = digest.type_().short_name()?;
    builder.add_utf8_string(OSSL_KDF_PARAM_DIGEST, name.as_bytes())?;
    builder.add_octet_string(OSSL_KDF_PARAM_KEY, key)?;
    builder.add_octet_string(OSSL_KDF_PARAM_SALT, salt)?;
    builder.add_int(OSSL_KDF_PARAM_MODE, ffi::EVP_KDF_HKDF_MODE_EXTRACT_ONLY)?;
    let params = builder.finish()?;
    kdf_digest(c"HKDF", &params, out)
}

/// Fills `out` with HKDF's second step over `digest` (RFC 5869 section
/// 2.3, HKDF-Expand): the output keying material of the pseudorandom key
/// `key` under the information `info`.
///
/// # Errors
///
/// If `out` is longer than 255 times the digest's length, or the digest is
/// unknown to the provider.
pub fn hkdf_expand(
    digest: &MdRef,
    key: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), ErrorStack> {
    let mut builder = OsslParamBuilder::new()?;
    let name = digest.type_().short_name()?;
    builder.add_utf8_string(OSSL_KDF_PARAM_DIGEST, name.as_bytes())?;
    builder.add_octet_string(OSSL_KDF_PARAM_KEY, key)?;
    builder.add_octet_string(OSSL_KDF_PARAM_INFO, info)?;
    builder.add_int(OSSL_KDF_PARAM_MODE, ffi::EVP_KDF_HKDF_MODE_EXPAND_ONLY)?;
    let params = builder.finish()?;
    kdf_digest(c"HKDF", &params, out)
}

/// Fills `out` with TLS 1.3's `HKDF-Expand-Label(secret, label, context,
/// out.len())` over `digest` (RFC 8446 section 7.1; OpenSSL's `TLS13-KDF`,
/// expansion alone): the label after the prefix "tls13 ", and the context
/// as given -- empty where QUIC derives its packet keys (RFC 9001 section
/// 5.1), a transcript's hash where `Derive-Secret` asks for one.
///
/// # Errors
///
/// If `out` is longer than 255 times the digest's output, the label longer
/// than 249 bytes, the context longer than 255, or the digest unknown to
/// the provider.
pub fn tls13_expand_label(
    digest: &MdRef,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), ErrorStack> {
    let mut builder = OsslParamBuilder::new()?;
    let name = digest.type_().short_name()?;
    builder.add_utf8_string(OSSL_KDF_PARAM_DIGEST, name.as_bytes())?;
    builder.add_octet_string(OSSL_KDF_PARAM_KEY, secret)?;
    builder.add_octet_string(OSSL_KDF_PARAM_PREFIX, TLS13_LABEL_PREFIX)?;
    builder.add_octet_string(OSSL_KDF_PARAM_LABEL, label)?;
    builder.add_octet_string(OSSL_KDF_PARAM_DATA, context)?;
    builder.add_int(OSSL_KDF_PARAM_MODE, ffi::EVP_KDF_HKDF_MODE_EXPAND_ONLY)?;
    let params = builder.finish()?;
    kdf_digest(c"TLS13-KDF", &params, out)
}

/// What computes Argon2id's lanes (`EVP_KDF-ARGON2(7)`, its `threads`
/// parameter): the calling thread, or a thread of OpenSSL's pool for each
/// lane. The threads change when the key is ready, never which key it is:
/// RFC 9106 section 3.2 fills the lanes of a slice independently of each
/// other, whatever computes them.
///
/// The two forms are the ones every OpenSSL release from 3.5.0 computes
/// soundly (OS-12); a count between one and the lanes is not offered.
/// There, OpenSSL 3.5.0 to 3.5.9 reuse a thread's slot for a later lane of
/// the same slice after freeing its handle and without clearing the slot,
/// so a thread that then fails to start makes the derivation join the
/// freed handles (`providers/implementations/kdfs/argon2.c`,
/// `fill_mem_blocks_mt`; 3.5.10 clears the slot first). With one thread
/// the lanes never reach the pool, and with one thread a lane no slot is
/// reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Threads {
    /// The lanes one after another, on the calling thread.
    One,
    /// The lanes at once, a thread of the default library context's pool
    /// each: started for each slice of each pass and joined before the
    /// next (OS-12).
    PerLane,
}

impl Threads {
    /// The KDF's `threads` parameter for a derivation of `lanes` lanes.
    const fn count(self, lanes: u32) -> u32 {
        match self {
            Self::One => 1,
            Self::PerLane => lanes,
        }
    }
}

/// Fills `out` with Argon2id (RFC 9106) of the password `pass` and the
/// salt `salt`, with the associated data `ad` and the secret `secret` if
/// any, `iter` passes over `memcost` KiB in `lanes` lanes, the lanes
/// computed as `threads` says.
///
/// OpenSSL keeps a copy of the password and the secret in the derivation's
/// context; every derivation asks it to wipe them as soon as the first
/// hash of RFC 9106 (H0) is made (`early_clean`, `EVP_KDF-ARGON2(7)`), not
/// when the context is freed after the last pass.
///
/// [`Threads::PerLane`] is refused where fewer than `lanes` threads of the
/// default library context's pool are free when the derivation starts.
/// OpenSSL counts them then and reserves none; a thread started later that
/// finds the pool full waits for another to be joined
/// (`crypto/thread/internal.c`, `ossl_crypto_thread_start`), and a
/// derivation joins its threads only once every lane of the slice has
/// started. Under a limit two derivations at once could pass the count
/// together and then wait for each other without end, so a caller lifts
/// the pool's limit first ([`crate::thread::lift_limit`]), which leaves
/// room for every derivation it may run at once.
///
/// # Errors
///
/// If `out` is longer than a C `unsigned int` counts, the costs are
/// outside RFC 9106's bounds (`memcost` below eight KiB per lane), or, for
/// [`Threads::PerLane`], fewer than `lanes` threads of the pool are free.
#[expect(
    clippy::too_many_arguments,
    reason = "RFC 9106's inputs and what computes them, one argument each, as the KDF's parameters name them"
)]
pub fn argon2id(
    pass: &[u8],
    salt: &[u8],
    ad: Option<&[u8]>,
    secret: Option<&[u8]>,
    iter: u32,
    lanes: u32,
    threads: Threads,
    memcost: u32,
    out: &mut [u8],
) -> Result<(), ErrorStack> {
    let size = u32::try_from(out.len())
        .map_err(|_| ErrorStack::internal_error("an Argon2 output longer than OpenSSL counts"))?;
    let params = argon2id_params(
        pass,
        salt,
        ad,
        secret,
        (iter, lanes, memcost),
        threads,
        size,
    )?;
    kdf_digest(c"ARGON2ID", &params, out)
}

/// The parameters of [`argon2id`]'s derivation: its inputs, its costs
/// `(iter, lanes, memcost)`, its threads and its output's `size`, and the
/// password's and the secret's copies in OpenSSL wiped once the first hash
/// is made (`early_clean`).
fn argon2id_params(
    pass: &[u8],
    salt: &[u8],
    ad: Option<&[u8]>,
    secret: Option<&[u8]>,
    (iter, lanes, memcost): (u32, u32, u32),
    threads: Threads,
    size: u32,
) -> Result<OsslParamArray, ErrorStack> {
    let mut builder = OsslParamBuilder::new()?;
    builder.add_octet_string(OSSL_KDF_PARAM_PASSWORD, pass)?;
    builder.add_octet_string(OSSL_KDF_PARAM_SALT, salt)?;
    builder.add_uint(OSSL_KDF_PARAM_THREADS, threads.count(lanes))?;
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
    builder.add_uint(OSSL_KDF_PARAM_EARLY_CLEAN, 1)?;
    builder.finish()
}

#[cfg(test)]
mod tests {
    use std::ffi::CStr;

    use super::{
        OSSL_KDF_PARAM_EARLY_CLEAN, Threads, argon2id, argon2id_params, hkdf, hkdf_expand,
        hkdf_extract, kdf_digest, tls13_expand_label,
    };
    use crate::md::Md;
    use crate::ossl_param::OsslParamBuilder;
    use crate::raw::foreign::ForeignType as _;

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
    fn hkdf_s_two_steps_apart_derive_rfc_5869_case_1_s_key() {
        // Technique: known answer; oracle: RFC 5869 appendix A.1, its PRK
        // extracted and its OKM expanded, each step alone.
        let key = [0x0b; 22];
        let salt = hex::decode("000102030405060708090a0b0c").expect("hex");
        let mut prk = [0; 32];
        hkdf_extract(Md::sha256(), &salt, &key, &mut prk).expect("extracted");
        assert_eq!(
            hex::encode(prk),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );
        let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").expect("hex");
        let mut okm = [0; 42];
        hkdf_expand(Md::sha256(), &prk, &info, &mut okm).expect("expanded");
        assert_eq!(
            hex::encode(okm),
            concat!(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf",
                "34007208d5b887185865"
            )
        );
        // RFC 5869: at most 255 blocks of the digest.
        assert!(hkdf_expand(Md::sha256(), &prk, &info, &mut vec![0; 255 * 32]).is_ok());
        assert!(hkdf_expand(Md::sha256(), &prk, &info, &mut vec![0; 255 * 32 + 1]).is_err());
    }

    #[test]
    fn hkdf_refuses_more_than_255_blocks() {
        let mut out = vec![0; 255 * 32 + 1];
        assert!(hkdf(Md::sha256(), b"key", None, None, &mut out).is_err());
    }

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

    /// Lifts the pool's limit, as every test of this process that derives
    /// on the pool does (`thread`'s tests too): a lower limit is set only in
    /// a process of its own.
    fn pooled() {
        crate::thread::lift_limit().expect("OpenSSL's thread pool");
    }

    /// Verifies: REQ-CRYPTO-265. Technique: partition. Oracle: specification.
    ///
    /// RFC 9106 section 5.3's vector and OpenSSL's own, their four lanes one
    /// after another and at once: one key each.
    #[test]
    fn argon2id_derives_the_key_of_rfc_9106_and_of_openssl_s_own_vector() {
        pooled();
        for threads in [Threads::One, Threads::PerLane] {
            let mut out = [0; 32];
            argon2id(
                &[1; 32],
                &[2; 16],
                Some(&[4; 12]),
                Some(&[3; 8]),
                3,
                4,
                threads,
                32,
                &mut out,
            )
            .expect("derived");
            assert_eq!(
                hex::encode(out),
                "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659",
                "{threads:?}"
            );
            argon2id(b"", &[2; 16], None, None, 3, 4, threads, 32, &mut out).expect("derived");
            assert_eq!(
                hex::encode(out),
                "0a34f1abde67086c82e785eaf17c68382259a264f4e61b91cd2763cb75ac189a",
                "{threads:?}"
            );
        }
    }

    /// Every derivation asks OpenSSL to wipe its copy of the password and
    /// the secret once the first hash is made: the array the KDF is handed
    /// holds `early_clean` as the 32-bit 1 `EVP_KDF-ARGON2(7)` reads, for
    /// either form of threads -- and the keys of RFC 9106's vector and of
    /// OpenSSL's own are the ones derived with it
    /// (`argon2id_derives_the_key_of_rfc_9106_and_of_openssl_s_own_vector`).
    #[test]
    fn every_derivation_asks_openssl_to_wipe_the_password_after_the_first_hash() {
        for threads in [Threads::One, Threads::PerLane] {
            let params =
                argon2id_params(b"p", &[2; 16], None, Some(&[3; 8]), (3, 4, 32), threads, 32)
                    .expect("the parameters");
            let mut early = Vec::new();
            let mut at = params.as_ptr();
            loop {
                // SAFETY: OS-6: `at` is an entry of the array, which ends with
                // an entry whose name is null, live while `params` is.
                let entry = unsafe { &*at };
                if entry.key.is_null() {
                    break;
                }
                // SAFETY: OS-6: each entry before the last names a C string
                // the array owns.
                let key = unsafe { CStr::from_ptr(entry.key) };
                if key == OSSL_KDF_PARAM_EARLY_CLEAN {
                    // SAFETY: OS-6: the entry points to `data_size` bytes of
                    // its value, which the array owns.
                    let value = unsafe {
                        std::slice::from_raw_parts(entry.data.cast::<u8>(), entry.data_size)
                    };
                    early.push(value.to_vec());
                }
                // SAFETY: OS-6: the entry is not the last, so the next is one
                // of the array's.
                at = unsafe { at.add(1) };
            }
            assert_eq!(early, [1_u32.to_ne_bytes().to_vec()], "{threads:?}");
        }
    }

    #[test]
    fn argon2id_refuses_costs_below_rfc_9106_s_bounds_and_an_overlong_output() {
        let mut out = [0; 32];
        assert!(argon2id(b"p", &[2; 16], None, None, 3, 4, Threads::One, 7, &mut out).is_err());
        // Zeroed and never touched: the pages are mapped, not filled.
        let mut long = vec![0u8; usize::try_from(u32::MAX).expect("fits") + 1];
        let refused = argon2id(b"p", &[2; 16], None, None, 1, 1, Threads::One, 8, &mut long)
            .expect_err("too long");
        assert_eq!(
            refused.errors()[0].data(),
            Some("an Argon2 output longer than OpenSSL counts")
        );
    }

    /// Verifies: REQ-CRYPTO-265, OS-12. Technique: boundary. Oracle: specification.
    ///
    /// The two forms ask the KDF for one thread and for one thread a lane,
    /// at the fewest lanes RFC 9106 allows, at the most and between: never a
    /// count between, which OpenSSL 3.5.0 to 3.5.9 compute on a reused slot.
    #[test]
    fn the_lanes_are_computed_on_one_thread_or_on_one_thread_each() {
        for lanes in [1, 4, 64, (1 << 24) - 1] {
            assert_eq!(Threads::One.count(lanes), 1);
            assert_eq!(Threads::PerLane.count(lanes), lanes);
        }
    }

    /// The variable under which
    /// [`a_derivation_on_threads_has_given_them_all_back_when_it_returns`]
    /// starts the test program again: a process whose pool no other test
    /// sets.
    const OWN_POOL: &str = "ATOMOS_OPENSSL_TEST_OWN_POOL";

    /// Verifies: OS-12. Technique: boundary. Oracle: specification.
    ///
    /// In a process of its own, whose pool no other test sets: a derivation
    /// of four lanes, a thread each, counts the pool's free threads when it
    /// starts -- refused where three are allowed -- and has joined every
    /// thread it started when it returns, as the pool counts them: where
    /// four are allowed, the next such derivation starts, three times over
    /// (the pool would refuse it while one of the last were not joined),
    /// and each gives the key of the lanes one after another.
    #[test]
    fn a_derivation_on_threads_has_given_them_all_back_when_it_returns() {
        if std::env::var_os(OWN_POOL).is_some() {
            let derive = |threads, out: &mut [u8; 32]| {
                argon2id(b"password", &[2; 16], None, None, 3, 4, threads, 4096, out)
            };
            let mut serial = [0; 32];
            derive(Threads::One, &mut serial).expect("on the calling thread");
            crate::thread::set_max_threads(3).expect("OpenSSL's thread pool");
            let refused =
                derive(Threads::PerLane, &mut [0; 32]).expect_err("three threads for four");
            // OpenSSL's own words (argon2.c), which print the free count, a
            // `uint64_t`, by `%u`: read as its low 32 bits on this ABI, 3.
            assert_eq!(
                refused.errors()[0].data(),
                Some("requested 4 threads, available: 3")
            );
            crate::thread::set_max_threads(4).expect("OpenSSL's thread pool");
            for round in 0..3 {
                let mut out = [0; 32];
                derive(Threads::PerLane, &mut out).unwrap_or_else(|refused| {
                    panic!("round {round}: {}", atomos_error::said(&refused))
                });
                assert_eq!(out, serial, "round {round}");
            }
            return;
        }
        let program = std::env::current_exe().expect("the test program");
        let run = atomos_testkit::run::command(&program)
            .args([
                "--exact",
                "raw::kdf::tests::a_derivation_on_threads_has_given_them_all_back_when_it_returns",
                "--test-threads=1",
                "--nocapture",
            ])
            .env(OWN_POOL, "1")
            .output()
            .expect("the test program started again");
        let said = String::from_utf8_lossy(&run.stdout);
        assert!(
            run.status.success() && said.contains("1 passed"),
            "{}\n{said}\n{}",
            run.status,
            String::from_utf8_lossy(&run.stderr)
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-CRYPTO-265. Technique: property. Oracle: relation.
        ///
        /// Any password, salt, number of lanes and passes: the lanes at once,
        /// a thread each, give the key they give one after another on the
        /// calling thread.
        #[test]
        fn argon2id_gives_one_key_on_one_thread_and_on_one_a_lane(
            pass in proptest::collection::vec(proptest::num::u8::ANY, 0..64),
            salt in proptest::collection::vec(proptest::num::u8::ANY, 8..33),
            lanes in 1_u32..9,
            iter in 1_u32..4,
        ) {
            pooled();
            let memcost = 8 * lanes * 4;
            let mut serial = [0; 32];
            argon2id(&pass, &salt, None, None, iter, lanes, Threads::One, memcost, &mut serial)
                .expect("derived");
            let mut threaded = [0; 32];
            argon2id(&pass, &salt, None, None, iter, lanes, Threads::PerLane, memcost, &mut threaded)
                .expect("derived");
            proptest::prop_assert_eq!(threaded, serial);
        }
    }

    #[test]
    fn a_kdf_no_provider_has_is_refused() {
        let mut builder = OsslParamBuilder::new().expect("a builder");
        let params = builder.finish().expect("an empty array");
        assert!(kdf_digest(c"NO-SUCH-KDF", &params, &mut [0; 16]).is_err());
    }
}

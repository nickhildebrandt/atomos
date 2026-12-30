// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! HMAC (RFC 2104) through OpenSSL 3's message authentication codes
//! (`EVP_MAC(3)`): a context keyed once, under a digest, and duplicated
//! for each message, so that a message costs a copy of the keyed state
//! and nothing else -- no key object, no fetch, no signature context.
//!
//! The `EVP_MAC` is fetched once for the program, as every algorithm of
//! the crate is (`crate::raw::kept`): `HMAC`, by name, from the default
//! library context's providers. A context made by
//! [`MacCtx::hmac`] holds its own reference to it, its digest, set as a
//! parameter when it is keyed, and a copy of its key, which OpenSSL wipes
//! when the context is freed (`OPENSSL_clear_free`).

use std::ffi::CStr;
use std::fmt;
use std::ptr;
use std::sync::OnceLock;

use crate::error::{ErrorStack, Refusal};
use crate::md::MdRef;
use crate::raw::sys as ffi;
use crate::{cvt, cvt_p};

/// The name of the parameter a MAC takes its digest by, as OpenSSL's
/// `core_names.h` spells it (`OSSL_MAC_PARAM_DIGEST`).
const OSSL_MAC_PARAM_DIGEST: &CStr = c"digest";

/// The MAC `HMAC`, fetched from a provider, owned: held for the process
/// once fetched.
struct EvpMac(*mut ffi::EVP_MAC);

// SAFETY: OS-9: a fetched algorithm is never changed after its fetch, and
// OpenSSL counts its references atomically: any thread may make a context
// of it, and several at once (openssl-threads(7)).
unsafe impl Send for EvpMac {}
// SAFETY: OS-9: as for `Send`: an object only ever read.
unsafe impl Sync for EvpMac {}

impl Drop for EvpMac {
    fn drop(&mut self) {
        // SAFETY: OS-5: the owner frees the algorithm it fetched once, here.
        unsafe { ffi::EVP_MAC_free(self.0) };
    }
}

/// `HMAC`, fetched from the default library context's providers, owned.
fn fetch() -> Result<EvpMac, ErrorStack> {
    crate::init();
    // SAFETY: OS-2: initialised above; null library context and property
    // query ask for the defaults. OS-7: the name is a C string. OS-4: the
    // pointer is checked for null and owned at once.
    Ok(EvpMac(cvt_p(unsafe {
        ffi::EVP_MAC_fetch(ptr::null_mut(), c"HMAC".as_ptr(), ptr::null())
    })?))
}

/// `HMAC`, fetched once for the program as every algorithm of the crate is
/// (`crate::raw::kept`): a context is then made with no lookup in
/// OpenSSL's store of algorithms (ossl-guide-libcrypto-introduction(7),
/// "Performance"). A fetch that failed is tried again at the next use.
fn hmac() -> Result<&'static EvpMac, ErrorStack> {
    static FETCHED: OnceLock<EvpMac> = OnceLock::new();
    crate::raw::kept(&FETCHED, fetch)
}

/// A MAC's context, keyed, owned: freed when dropped, and its copy of the
/// key wiped with it.
pub struct MacCtx(*mut ffi::EVP_MAC_CTX);

// SAFETY: OS-9: a MAC's context may be used from any thread; it is changed
// through `&mut self` alone, and reached through `&self` only by
// `EVP_MAC_CTX_dup`, which takes it as `const` (openssl-threads(7): an
// object passed as `const` may be read by several threads at once).
unsafe impl Send for MacCtx {}
// SAFETY: OS-9: as for `Send`.
unsafe impl Sync for MacCtx {}

impl Drop for MacCtx {
    fn drop(&mut self) {
        // SAFETY: OS-5: the owner frees the context it made or duplicated
        // once, here; OpenSSL wipes the context's copy of the key.
        unsafe { ffi::EVP_MAC_CTX_free(self.0) };
    }
}

impl fmt::Debug for MacCtx {
    /// Nothing of the key.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MacCtx { .. }")
    }
}

/// The refusal of a key of no bytes ([`refuse_empty`]).
const EMPTY_KEY: Refusal = Refusal::WrongLength("an HMAC key of no bytes");

/// A key of no bytes is refused before OpenSSL sees it: it authenticates
/// nothing, and OpenSSL would copy it with `memcpy` from the pointer of an
/// empty slice, which points at no object (C11 7.24.1: a pointer `memcpy`
/// is given is valid, even for no bytes), where a null pointer instead
/// means "the key the context had".
fn refuse_empty(key: &[u8]) -> Result<(), ErrorStack> {
    if key.is_empty() {
        return Err(ErrorStack::refused(EMPTY_KEY));
    }
    Ok(())
}

impl MacCtx {
    /// A context of HMAC over `digest`, keyed with `key`
    /// (`EVP_MAC_CTX_new`, then `EVP_MAC_init` with the digest's name as
    /// its parameter). A key longer than the digest's block is hashed
    /// first (RFC 2104 section 2).
    ///
    /// # Errors
    ///
    /// If `key` is empty, or OpenSSL cannot fetch HMAC, make the context or
    /// key it over `digest`.
    pub fn hmac(digest: &MdRef, key: &[u8]) -> Result<MacCtx, ErrorStack> {
        refuse_empty(key)?;
        let mac = hmac()?;
        // SAFETY: OS-3: the algorithm is live for the process; the context
        // takes a reference of its own to it. OS-4: the pointer is checked
        // for null and owned at once.
        let context = MacCtx(cvt_p(unsafe { ffi::EVP_MAC_CTX_new(mac.0) })?);
        let nid = digest.type_().as_raw();
        // SAFETY: OS-1: `OBJ_nid2sn` takes any number; it answers one of
        // OpenSSL's static C strings (OS-7), or null for a number it does
        // not know, which is refused.
        let name = cvt_p(unsafe { ffi::OBJ_nid2sn(nid) }.cast_mut())?;
        // SAFETY: OS-7: the parameter's name is a C string, and its value
        // OpenSSL's static one, whose length OpenSSL counts (`bsize` 0);
        // the parameter only points to both, and OpenSSL reads them, never
        // writes, while it sets the context's digest.
        let digest_name = unsafe {
            ffi::OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST.as_ptr(), name, 0)
        };
        // SAFETY: OS-1: the end marker of a list of parameters, made of
        // nothing.
        let end = unsafe { ffi::OSSL_PARAM_construct_end() };
        let params = [digest_name, end];
        // SAFETY: OS-3: the context is owned above, and the key and the
        // parameters, ended by their end marker, are live for the call.
        // OS-6: OpenSSL copies `key.len()` bytes, the slice's own length.
        cvt(unsafe { ffi::EVP_MAC_init(context.0, key.as_ptr(), key.len(), params.as_ptr()) })?;
        Ok(context)
    }

    /// A copy of this context, of its key and of what it has been fed
    /// (`EVP_MAC_CTX_dup`): the copy is fed and finished alone, and this
    /// context is left as it was.
    ///
    /// # Errors
    ///
    /// If OpenSSL cannot copy the context.
    pub fn duplicate(&self) -> Result<MacCtx, ErrorStack> {
        // SAFETY: OS-3: the context is live for the call, which only reads
        // it (OS-9). OS-4: the pointer is checked for null, and `dup` hands
        // its one reference over.
        Ok(MacCtx(cvt_p(unsafe { ffi::EVP_MAC_CTX_dup(self.0) })?))
    }

    /// Keys this context anew with `key`, over the digest it has
    /// (`EVP_MAC_init` without parameters): whatever it was fed is let go.
    ///
    /// # Errors
    ///
    /// If `key` is empty, or OpenSSL cannot key the context.
    pub fn rekey(&mut self, key: &[u8]) -> Result<(), ErrorStack> {
        refuse_empty(key)?;
        // SAFETY: OS-3: the context is live and reached through `&mut`, and
        // the key is live for the call; no parameters. OS-6: OpenSSL copies
        // `key.len()` bytes, the slice's own length.
        cvt(unsafe { ffi::EVP_MAC_init(self.0, key.as_ptr(), key.len(), ptr::null()) })?;
        Ok(())
    }

    /// Feeds `data` to the MAC (`EVP_MAC_update`); nothing is fed of no
    /// bytes.
    ///
    /// # Errors
    ///
    /// If OpenSSL cannot feed the context.
    pub fn update(&mut self, data: &[u8]) -> Result<(), ErrorStack> {
        if data.is_empty() {
            return Ok(());
        }
        // SAFETY: OS-3: the context is live and reached through `&mut`, and
        // the data are live for the call. OS-6: OpenSSL reads `data.len()`
        // bytes, the slice's own length.
        cvt(unsafe { ffi::EVP_MAC_update(self.0, data.as_ptr(), data.len()) })?;
        Ok(())
    }

    /// Writes the MAC of what was fed into the start of `out`
    /// (`EVP_MAC_final`) and answers how many bytes it wrote: the MAC's
    /// whole length, its digest's.
    ///
    /// # Errors
    ///
    /// If `out` is shorter than the MAC, or OpenSSL cannot finish it.
    pub fn finish(&mut self, out: &mut [u8]) -> Result<usize, ErrorStack> {
        let mut written = 0;
        // SAFETY: OS-3: the context is live and reached through `&mut`.
        // OS-6: OpenSSL writes at most `out.len()` bytes, the buffer's own
        // length, refusing a buffer shorter than the MAC, and says how many
        // it wrote, never more.
        cvt(unsafe { ffi::EVP_MAC_final(self.0, out.as_mut_ptr(), &raw mut written, out.len()) })?;
        Ok(written)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{EMPTY_KEY, MacCtx, fetch};
    use crate::hash::{Hasher, MessageDigest};
    use crate::md::{MAX_LENGTH, Md, MdRef};
    use crate::pkey::PKey;
    use crate::sign::Signer;

    /// The MAC of `message` under `key` over `digest`, by a context made
    /// for it.
    fn mac(digest: &MdRef, key: &[u8], message: &[u8]) -> Vec<u8> {
        let mut context = MacCtx::hmac(digest, key).expect("a context");
        context.update(message).expect("fed");
        let mut out = [0; MAX_LENGTH];
        let written = context.finish(&mut out).expect("finished");
        out[..written].to_vec()
    }

    /// RFC 2104 section 2's definition, from the digest alone: `H(K XOR
    /// opad, H(K XOR ipad, text))`, the key hashed first where it is
    /// longer than the digest's block -- an oracle that shares no code with
    /// OpenSSL's MACs (OpenSSL 3's `HMAC()` and its HMAC keys are
    /// `EVP_MAC` too: `crypto/hmac/hmac.c`, `EVP_Q_mac`).
    fn defined(digest: MessageDigest, block: usize, key: &[u8], message: &[u8]) -> Vec<u8> {
        let hash = |parts: &[&[u8]]| -> Vec<u8> {
            let mut hasher = Hasher::new(digest).expect("a hasher");
            for part in parts {
                hasher.update(part).expect("fed");
            }
            hasher.finish().expect("finished").to_vec()
        };
        let mut padded = if key.len() > block {
            hash(&[key])
        } else {
            key.to_vec()
        };
        padded.resize(block, 0);
        let inner: Vec<u8> = padded.iter().map(|byte| byte ^ 0x36).collect();
        let outer: Vec<u8> = padded.iter().map(|byte| byte ^ 0x5c).collect();
        hash(&[&outer, &hash(&[&inner, message])])
    }

    /// The three digests, as each interface takes them, with their block
    /// lengths (FIPS 180-4).
    fn digests() -> [(&'static MdRef, MessageDigest, usize); 3] {
        [
            (Md::sha256(), MessageDigest::sha256(), 64),
            (Md::sha384(), MessageDigest::sha384(), 128),
            (Md::sha512(), MessageDigest::sha512(), 128),
        ]
    }

    /// Verifies: REQ-CRYPTO-281. Technique: partition. Oracle: specification.
    ///
    /// HMAC through `EVP_MAC`, keyed once, under each of the three
    /// digests: RFC 4231 section 4.2's test case 1, the MAC as long as its
    /// digest.
    #[test]
    fn rfc_4231_s_first_case_is_made_under_each_digest() {
        let key = [0x0b; 20];
        for (digest, expected) in [
            (
                Md::sha256(),
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            ),
            (
                Md::sha384(),
                "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59c\
                 faea9ea9076ede7f4af152e8b2fa9cb6",
            ),
            (
                Md::sha512(),
                "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde\
                 daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
            ),
        ] {
            let made = mac(digest, &key, b"Hi There");
            assert_eq!(made.len(), digest.size());
            assert_eq!(atomos_hexadecimal::encode(made), expected);
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CRYPTO-281. Technique: property, differential. Oracle: reference.
        ///
        /// HMAC through `EVP_MAC`, keyed once: RFC 2104's definition over
        /// the digest, and OpenSSL's MAC by an HMAC key and a signer, the
        /// way this crate made MACs before.
        #[test]
        fn a_mac_is_rfc_2104_s_and_the_signer_s(
            key in proptest::collection::vec(any::<u8>(), 1..=200),
            message in proptest::collection::vec(any::<u8>(), 0..=300),
            which in 0..3_usize,
        ) {
            let (digest, message_digest, block) = digests()[which];
            let made = mac(digest, &key, &message);
            prop_assert_eq!(&made, &defined(message_digest, block, &key, &message));
            let pkey = PKey::hmac(&key).expect("an HMAC key");
            let mut signer = Signer::new(message_digest, &pkey).expect("a signer");
            signer.update(&message).expect("fed");
            prop_assert_eq!(made, signer.sign_to_vec().expect("signed"));
        }

        /// Verifies: REQ-CRYPTO-281. Technique: property, state-transition. Oracle: relation.
        ///
        /// A duplicate is fed and finished alone: each message's MAC is
        /// the one a context of its own makes, whatever a duplicate before
        /// it was fed.
        #[test]
        fn a_duplicate_leaves_its_original_as_it_was(
            key in proptest::collection::vec(any::<u8>(), 1..=100),
            messages in proptest::collection::vec(
                proptest::collection::vec(any::<u8>(), 0..=100), 1..=5),
        ) {
            let keyed = MacCtx::hmac(Md::sha256(), &key).expect("a context");
            for message in &messages {
                let mut duplicate = keyed.duplicate().expect("a duplicate");
                duplicate.update(message).expect("fed");
                let mut out = [0; MAX_LENGTH];
                let written = duplicate.finish(&mut out).expect("finished");
                prop_assert_eq!(&out[..written], &mac(Md::sha256(), &key, message)[..]);
            }
        }
    }

    /// Verifies: REQ-CRYPTO-281. Technique: state-transition. Oracle: relation.
    ///
    /// A context keyed anew keeps its digest and forgets what it was fed:
    /// it makes the MAC a context made with the new key makes.
    #[test]
    fn a_context_keyed_anew_keeps_its_digest_and_forgets_what_it_was_fed() {
        let mut context = MacCtx::hmac(Md::sha512(), b"first").expect("a context");
        context.update(b"fed before").expect("fed");
        context.rekey(b"second").expect("keyed anew");
        context.update(b"message").expect("fed");
        let mut out = [0; MAX_LENGTH];
        let written = context.finish(&mut out).expect("finished");
        assert_eq!(written, 64);
        assert_eq!(out[..written], mac(Md::sha512(), b"second", b"message"));
    }

    /// Verifies: REQ-CRYPTO-281, OS-6. Technique: boundary. Oracle: specification.
    ///
    /// A key of no bytes is refused before OpenSSL is given one, and
    /// `EVP_MAC_final` refuses a buffer one byte shorter than the MAC and
    /// writes nothing into it.
    #[test]
    fn a_key_of_no_bytes_and_a_short_buffer_are_refused() {
        let refused = MacCtx::hmac(Md::sha256(), b"").expect_err("refused");
        assert_eq!(refused.refusal(), Some(EMPTY_KEY));
        let mut context = MacCtx::hmac(Md::sha256(), b"k").expect("a context");
        let refused = context.rekey(b"").expect_err("refused");
        assert_eq!(refused.refusal(), Some(EMPTY_KEY));
        let mut short = [0xaa; 32];
        assert!(context.finish(&mut short[..31]).is_err());
        assert!(short.iter().all(|&byte| byte == 0xaa));
        assert_eq!(context.finish(&mut short).expect("finished"), 32);
        assert_eq!(short[..], mac(Md::sha256(), b"k", b""));
        assert_eq!(format!("{context:?}"), "MacCtx { .. }");
    }

    /// Verifies: REQ-CRYPTO-281. Technique: scenario. Oracle: relation.
    ///
    /// Four threads duplicate one context at once: each thread's MAC is
    /// the one a context of its own makes.
    #[test]
    fn threads_duplicate_one_context_at_once() {
        let keyed = MacCtx::hmac(Md::sha256(), b"shared").expect("a context");
        std::thread::scope(|scope| {
            for thread in 0..4_u8 {
                let keyed = &keyed;
                scope.spawn(move || {
                    for round in 0..100_u8 {
                        let message = [thread, round];
                        let mut duplicate = keyed.duplicate().expect("a duplicate");
                        duplicate.update(&message).expect("fed");
                        let mut out = [0; MAX_LENGTH];
                        let written = duplicate.finish(&mut out).expect("finished");
                        assert_eq!(out[..written], mac(Md::sha256(), b"shared", &message));
                    }
                });
            }
        });
    }

    /// Verifies: REQ-CRYPTO-281. Technique: scenario. Oracle: specification.
    ///
    /// `HMAC` fetched, owned and dropped: its owner frees it, and a
    /// context made of the one the process holds still makes its MACs.
    #[test]
    fn a_fetched_mac_is_freed_by_its_owner_and_the_held_one_stays() {
        drop(fetch().expect("HMAC fetched"));
        assert_eq!(
            atomos_hexadecimal::encode(mac(Md::sha256(), &[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }
}

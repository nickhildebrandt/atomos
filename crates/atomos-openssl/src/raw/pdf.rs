// SPDX-License-Identifier: Apache-2.0

//! The ciphers of PDF's security handlers (ISO 32000-2 section 7.6,
//! ISO/TS 32003; decision 0254 section 4; the policy's standing exception
//! EX-10, a format that dictates its ciphers), bound to that one format by
//! this module's name and offered nowhere else in the binding (decision
//! 0261). Each function names its cipher and its mode; none takes a cipher,
//! a mode or a digest of a caller's:
//!
//! - AES-128-CBC and AES-256-CBC with PKCS #7 padding: the `AESV2` and
//!   `AESV3` crypt filters' ciphers, whose IV is the first block of each
//!   string and stream. AES-128 is decrypted alone: atomos writes AES-256
//!   (decision 0254 section 6);
//! - AES-128-CBC and AES-256-CBC without padding, and AES-256 on one block,
//!   the steps of revision 6's key derivation (Algorithms 2.A, 2.B, 8, 9, 10
//!   and 13);
//! - RC4, from OpenSSL's legacy provider in a library context of this
//!   module's own, which nothing else of the binding fetches from: for
//!   reading old files alone. The provider is a module OpenSSL loads at run
//!   time; [`prepare`] loads it before a confined program gives up the
//!   paths it lies under.
//!
//! The authenticated cipher of ISO/TS 32003, AES-256-GCM, is the binding's
//! general AEAD ([`crate::cipher::Cipher::aes_256_gcm`]). The key
//! derivations' digests -- MD5, SHA-1 and SHA-2, by [`crate::hash`]'s
//! algorithms -- are [`digest`]'s, written straight into the caller's
//! room, as every key this module derives or opens is. A key, a password
//! and every step between them that this module hands in or out lies in
//! `atomos-secret`'s secret memory (decision 0156): a fixed room the caller
//! hands in, or a [`Buffer`] -- the caller's, or one of this module's own
//! for the room OpenSSL writes beyond a fixed one. A string's or a stream's
//! content is not a secret of this kind and is written into a vector.
//!
//! What OpenSSL keeps of them while a call runs is its own, on its heap,
//! as for every cipher and digest atomos runs on OpenSSL: a digest's state
//! (MD5's last partial block may hold padded password bytes), an AES key
//! schedule and IV, RC4's state. OpenSSL wipes each as it frees the
//! context (`OPENSSL_clear_free`), which every function here does before it
//! returns; none outlives the call.
//!
//! AES-128 and RC4 are read alone: their decryption compiles,
//!
//! ```
//! use atomos_openssl::pdf::{decrypt_aes_128_cbc, decrypt_rc4};
//!
//! let mut read = Vec::new();
//! assert!(decrypt_rc4(&[1; 5], b"data", &mut read).is_ok());
//! assert!(decrypt_aes_128_cbc(&[0; 16], &[0; 16], b"no whole block", &mut read).is_err());
//! ```
//!
//! and their encryption is not offered:
//!
//! ```compile_fail,E0425
//! use atomos_openssl::pdf::encrypt_aes_128_cbc;
//!
//! // AES-128 is never written: no encryption of it is offered.
//! let written = encrypt_aes_128_cbc(&[0; 16], &[0; 16], b"data");
//! ```
//!
//! ```compile_fail,E0425
//! use atomos_openssl::pdf::encrypt_rc4;
//!
//! // RC4 is read alone: the one function is the keystream's, named for
//! // reading.
//! let written = encrypt_rc4(&[0; 16], b"data");
//! ```

use std::ffi::{CStr, c_int};
use std::ptr;
use std::sync::OnceLock;

use atomos_secret::Buffer;

use crate::cipher::{Cipher as Fetched, CipherRef};
use crate::cipher_ctx::{CipherCtx, CipherCtxRef};
use crate::error::{ErrorStack, Refusal};
use crate::hash::{Hasher, MessageDigest};
use crate::raw::foreign::{ForeignType, ForeignTypeRef};
use crate::raw::sys as ffi;
use crate::symm::{Cipher, Direction, context};
use crate::{cvt, cvt_p};

/// How long an AES block, and so an IV, is, in bytes.
pub const BLOCK: usize = 16;

/// How long an AES-128 key is, in bytes.
pub const AES_128_KEY: usize = 16;

/// How long an AES-256 key is, in bytes.
pub const AES_256_KEY: usize = 32;

/// How long the longest RC4 key PDF derives is, in bytes: 128 bits.
pub const RC4_KEY_MOST: usize = 16;

/// The provider RC4 is fetched from.
const LEGACY: &CStr = c"legacy";

/// The cipher's name in that provider.
const RC4: &CStr = c"RC4";

/// A library context of this module's own, freed when it goes.
struct Context(*mut ffi::OSSL_LIB_CTX);

// SAFETY: OS-9: "it is always safe to use an OSSL_LIB_CTX in multiple
// threads" (ossl-guide-libraries-introduction(7), "Multi-threaded
// applications"); this module touches it only to load the provider into
// it, to fetch from it and to free it, which takes the value itself.
unsafe impl Send for Context {}
// SAFETY: OS-9: as for `Send`; nothing reads the context through a shared
// borrow.
unsafe impl Sync for Context {}

impl Drop for Context {
    fn drop(&mut self) {
        // SAFETY: OS-5: the context is this value's alone, freed once, after
        // the provider loaded into it (`Legacy`'s fields' order).
        unsafe { ffi::OSSL_LIB_CTX_free(self.0) };
    }
}

/// The legacy provider loaded into a [`Context`], unloaded when it goes.
struct Provider(*mut ffi::OSSL_PROVIDER);

// SAFETY: OS-9: the provider is never used through this value but
// unloaded, which takes the value itself; OpenSSL ties no provider to the
// thread that loaded it, and a provider is made for "multiple
// simultaneous uses" through what is fetched from it (provider(7)).
unsafe impl Send for Provider {}
// SAFETY: OS-9: as for `Send`; nothing reads the provider through a
// shared borrow.
unsafe impl Sync for Provider {}

impl Drop for Provider {
    fn drop(&mut self) {
        // SAFETY: OS-5: the provider is this value's alone, unloaded once,
        // after the cipher fetched from it (`Legacy`'s fields' order).
        unsafe { ffi::OSSL_PROVIDER_unload(self.0) };
    }
}

/// The legacy provider loaded into a library context of its own, and RC4
/// fetched from it once: kept for the program's life, never handed out.
/// Its fields go in the order they depend on each other: the cipher fetched
/// from the provider first, then the provider, then the context it was
/// loaded into -- also where a step of [`Legacy::load`] fails.
///
/// Its cipher is shared by every thread that decrypts RC4, each with a
/// cipher context of its own: OpenSSL's objects are "thread-safe as long
/// as the API's being invoked don't modify the object", and a context's
/// initialisation takes the cipher `const`, counting its references under a
/// lock (openssl-threads(7)). A context keeps a reference to the cipher
/// past its initialisation, which outlives no provider or library context
/// only where its `Legacy` is the one kept for the program's life
/// ([`legacy`]): a `Legacy` made and dropped (one that lost a race to be
/// kept) never lends its cipher to a context.
struct Legacy {
    rc4: Fetched,
    /// Held for its release alone.
    _provider: Provider,
    /// Held for its release alone.
    _context: Context,
}

impl Legacy {
    /// A library context of its own, the legacy provider loaded into it
    /// and RC4 fetched from that.
    fn load() -> Result<Self, ErrorStack> {
        crate::init();
        // SAFETY: OS-2: initialised above. OS-4: a null answer is refused
        // before the owner takes the context.
        let context = Context(cvt_p(unsafe { ffi::OSSL_LIB_CTX_new() })?);
        // SAFETY: OS-3: the context was made above and is live. OS-7: the
        // name is a `CStr`. OS-4: a null answer is refused before the owner
        // takes the provider.
        let loaded = unsafe { ffi::OSSL_PROVIDER_load(context.0, LEGACY.as_ptr()) };
        let provider = Provider(cvt_p(loaded)?);
        // SAFETY: OS-3: the context and its provider are live. OS-7: the
        // name is a `CStr`, no property query (null).
        let fetched = unsafe { ffi::EVP_CIPHER_fetch(context.0, RC4.as_ptr(), ptr::null()) };
        let cipher = cvt_p(fetched)?;
        // SAFETY: OS-4: checked for null; the fetch's reference is handed
        // over to the owner.
        let rc4 = unsafe { Fetched::from_ptr(cipher) };
        Ok(Self {
            rc4,
            _provider: provider,
            _context: context,
        })
    }
}

/// The library context RC4 is fetched in, made once.
static KEPT: OnceLock<Legacy> = OnceLock::new();

/// The legacy provider's context, loaded on the first call.
fn legacy() -> Result<&'static Legacy, ErrorStack> {
    if let Some(kept) = KEPT.get() {
        return Ok(kept);
    }
    let made = Legacy::load()?;
    Ok(KEPT.get_or_init(|| made))
}

/// Loads OpenSSL's legacy provider into this module's library context, and
/// fetches RC4 from it: what a confined program calls before it gives up
/// the paths the provider's module lies under. Calling it again does
/// nothing.
///
/// # Errors
///
/// Where OpenSSL has no legacy provider: its module (`legacy.so` under
/// OpenSSL's modules directory) is not installed.
pub fn prepare() -> Result<(), ErrorStack> {
    legacy().map(|_| ())
}

/// `data` run through RC4 under `key` (1 to 16 bytes), written after what
/// `out` holds: RC4's keystream laid over the bytes, which decrypts what
/// was encrypted. For reading old files alone (atomos writes no RC4,
/// decision 0254 section 6), and for the checks of revisions 2 to 4's
/// passwords, which compare its output with the file's.
///
/// # Errors
///
/// Where the key is empty or longer than 16 bytes, or the legacy provider
/// cannot be loaded.
pub fn decrypt_rc4(key: &[u8], data: &[u8], out: &mut Vec<u8>) -> Result<(), ErrorStack> {
    let mut context = rc4(key)?;
    context.cipher_update_vec(data, out)?;
    context.cipher_final_vec(out)?;
    Ok(())
}

/// `data` run through RC4 under `key`, as [`decrypt_rc4`], written after
/// what `out` holds in secret memory: the rounds of Algorithms 3, 5 and 7,
/// whose output is a password or a step towards a key.
///
/// # Errors
///
/// As [`decrypt_rc4`]'s; `out` is then as it was.
pub fn decrypt_rc4_secret(key: &[u8], data: &[u8], out: &mut Buffer) -> Result<(), ErrorStack> {
    let mut context = rc4(key)?;
    run_into(&mut context, data, out)
}

/// A cipher context of RC4 under `key`, 1 to 16 bytes, for decryption.
fn rc4(key: &[u8]) -> Result<CipherCtx, ErrorStack> {
    let length = u8::try_from(key.len())
        .ok()
        .filter(|_| !key.is_empty() && key.len() <= RC4_KEY_MOST);
    let Some(length) = length else {
        return Err(ErrorStack::refused(Refusal::WrongLength(
            "an RC4 key of no length PDF derives",
        )));
    };
    let rc4: &CipherRef = &legacy()?.rc4;
    let mut context = CipherCtx::new()?;
    context.decrypt_init(Some(rc4), None, None)?;
    set_key_length(&mut context, length)?;
    context.decrypt_init(None, Some(key), None)?;
    Ok(context)
}

/// `input` run through `context` and finished, written after what `out`
/// holds: the room OpenSSL may write -- the input and two blocks -- made in
/// `out`'s secret memory, and cut to what it wrote, the rest wiped. Where
/// OpenSSL refuses, `out` is cut back to what it held.
fn run_into(context: &mut CipherCtxRef, input: &[u8], out: &mut Buffer) -> Result<(), ErrorStack> {
    let base = out.len();
    out.resize(base + input.len() + 2 * BLOCK);
    let ran: Result<usize, ErrorStack> = (|| {
        let room = out.expose_secret_mut().get_mut(base..).unwrap_or_default();
        let updated = context.cipher_update(input, Some(&mut *room))?;
        let rest = room.get_mut(updated..).unwrap_or_default();
        Ok(updated + context.cipher_final(rest)?)
    })();
    out.truncate(base + ran.as_ref().map_or(0, |&written| written));
    ran.map(|_| ())
}

/// Sets the length of the key the context's cipher takes
/// (`EVP_CIPHER_CTX_set_key_length`): RC4's, which PDF derives from 5 to 16
/// bytes long.
fn set_key_length(context: &mut CipherCtxRef, length: u8) -> Result<(), ErrorStack> {
    // The call reads the context's cipher, which it does not check: a
    // context of none is refused first.
    context.key_length()?;
    // SAFETY: OS-3: the context is borrowed mutably for the call, and has
    // its cipher, checked above.
    cvt(unsafe { ffi::EVP_CIPHER_CTX_set_key_length(context.as_ptr(), c_int::from(length)) })
        .map(|_| ())
}

/// Turns PKCS #7 padding off for the context (`EVP_CIPHER_CTX_set_padding`):
/// the key derivations' steps, whose inputs are whole blocks.
fn unpadded(context: &mut CipherCtxRef) -> Result<(), ErrorStack> {
    // SAFETY: OS-3: the context is borrowed mutably for the call, and every
    // caller has given it its cipher first, as EVP_EncryptInit(3) asks; the
    // provider's answer is checked.
    cvt(unsafe { ffi::EVP_CIPHER_CTX_set_padding(context.as_ptr(), 0) }).map(|_| ())
}

/// `sealed` decrypted with AES-128-CBC under `key` and `iv`, its PKCS #7
/// padding taken off, written after what `out` holds: the `AESV2` crypt
/// filter's.
///
/// # Errors
///
/// Where `sealed` is no ciphertext of the key: its length is no multiple of
/// the block, or its padding is none.
pub fn decrypt_aes_128_cbc(
    key: &[u8; AES_128_KEY],
    iv: &[u8; BLOCK],
    sealed: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), ErrorStack> {
    let mut context = context(Cipher::aes_128_cbc()?, Direction::Decrypt, key, Some(iv))?;
    context.cipher_update_vec(sealed, out)?;
    context.cipher_final_vec(out)?;
    Ok(())
}

/// `sealed` decrypted with AES-256-CBC under `key` and `iv`, its PKCS #7
/// padding taken off, written after what `out` holds: the `AESV3` crypt
/// filter's.
///
/// # Errors
///
/// As [`decrypt_aes_128_cbc`]'s.
pub fn decrypt_aes_256_cbc(
    key: &[u8; AES_256_KEY],
    iv: &[u8; BLOCK],
    sealed: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), ErrorStack> {
    let mut context = context(Cipher::aes_256_cbc()?, Direction::Decrypt, key, Some(iv))?;
    context.cipher_update_vec(sealed, out)?;
    context.cipher_final_vec(out)?;
    Ok(())
}

/// `plain` encrypted with AES-256-CBC under `key` and `iv`, padded by
/// PKCS #7, written after what `out` holds: the `AESV3` crypt filter's, the
/// one atomos writes.
///
/// # Errors
///
/// Where OpenSSL refuses.
pub fn encrypt_aes_256_cbc(
    key: &[u8; AES_256_KEY],
    iv: &[u8; BLOCK],
    plain: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), ErrorStack> {
    let mut context = context(Cipher::aes_256_cbc()?, Direction::Encrypt, key, Some(iv))?;
    context.cipher_update_vec(plain, out)?;
    context.cipher_final_vec(out)?;
    Ok(())
}

/// `plain`, whole blocks, encrypted with AES-128-CBC under `key` and `iv`
/// without padding, written into `out` in place of what it held: the
/// encryption inside each round of Algorithm 2.B's hash, whose output is
/// derived from the password. `out` is the caller's, made once for every
/// round with room for the input and two blocks, so that no round lays
/// secret memory of its own.
///
/// # Errors
///
/// Where `plain` is no whole blocks, or OpenSSL refuses -- `out` is then
/// empty -- or writes other than the input's blocks.
pub fn encrypt_aes_128_cbc_unpadded(
    key: &[u8; AES_128_KEY],
    iv: &[u8; BLOCK],
    plain: &[u8],
    out: &mut Buffer,
) -> Result<(), ErrorStack> {
    out.clear();
    if !plain.len().is_multiple_of(BLOCK) {
        return Err(ErrorStack::refused(Refusal::WrongLength(
            "an unpadded encryption of other than whole blocks",
        )));
    }
    let mut context = context(Cipher::aes_128_cbc()?, Direction::Encrypt, key, Some(iv))?;
    unpadded(&mut context)?;
    run_into(&mut context, plain, out)?;
    whole(out.expose_secret(), out.len(), plain.len()).map(|_| ())
}

/// The `length` bytes an unpadded run wrote at the start of `out`, of
/// which it says it wrote `written`.
///
/// # Errors
///
/// Where it wrote other than `length` bytes, or `out` holds fewer.
fn whole(out: &[u8], written: usize, length: usize) -> Result<&[u8], ErrorStack> {
    match out.get(..length) {
        Some(whole) if written == length => Ok(whole),
        _ => Err(ErrorStack::refused(Refusal::Malformed(
            "an unpadded run that wrote other than whole blocks",
        ))),
    }
}

/// The 32 bytes `data` run through AES-256-CBC under `key` with an IV of
/// zeros, without padding, in `direction`: the file key's encryption into
/// `/UE` and `/OE` (Algorithms 8 and 9), and its decryption from them
/// (Algorithm 2.A).
fn aes_256_cbc_zero_iv(
    direction: Direction,
    key: &[u8; AES_256_KEY],
    data: &[u8; AES_256_KEY],
    out: &mut [u8; AES_256_KEY],
) -> Result<(), ErrorStack> {
    let mut context = context(Cipher::aes_256_cbc()?, direction, key, Some(&[0; BLOCK]))?;
    unpadded(&mut context)?;
    // The room OpenSSL may write beyond the caller's 32 bytes: secret
    // memory, cut of the shared region, wiped when it goes.
    let mut written = Buffer::with_capacity(AES_256_KEY + 2 * BLOCK);
    run_into(&mut context, data, &mut written)?;
    out.copy_from_slice(whole(written.expose_secret(), written.len(), AES_256_KEY)?);
    Ok(())
}

/// The file key `key` encrypted under the intermediate key `intermediate`
/// with AES-256-CBC, an IV of zeros and no padding: `/UE` or `/OE`
/// (Algorithms 8 and 9), written into `out`.
///
/// # Errors
///
/// Where OpenSSL refuses.
pub fn encrypt_file_key(
    intermediate: &[u8; AES_256_KEY],
    key: &[u8; AES_256_KEY],
    out: &mut [u8; AES_256_KEY],
) -> Result<(), ErrorStack> {
    aes_256_cbc_zero_iv(Direction::Encrypt, intermediate, key, out)
}

/// The file key `/UE` or `/OE` holds, decrypted under the intermediate key
/// `intermediate` with AES-256-CBC, an IV of zeros and no padding
/// (Algorithm 2.A), written into `out`, the caller's room for the key.
///
/// # Errors
///
/// Where OpenSSL refuses.
pub fn decrypt_file_key(
    intermediate: &[u8; AES_256_KEY],
    sealed: &[u8; AES_256_KEY],
    out: &mut [u8; AES_256_KEY],
) -> Result<(), ErrorStack> {
    aes_256_cbc_zero_iv(Direction::Decrypt, intermediate, sealed, out)
}

/// The digest under `algorithm` of `parts`, in order, written straight
/// into `out`, which holds exactly as many bytes as the digest: the key
/// derivations' digests -- MD5 for Algorithms 1 to 7, SHA-2 for 2.B, SHA-1
/// or SHA-256 for the public-key handler's key -- each of which is a key or
/// a step towards one, so that no copy of it stands outside the room the
/// caller holds it in.
///
/// # Errors
///
/// Where `out` is not the digest's length, or OpenSSL refuses: MD5 under
/// a configuration that forbids it.
pub fn digest(algorithm: MessageDigest, parts: &[&[u8]], out: &mut [u8]) -> Result<(), ErrorStack> {
    if out.len() != algorithm.size() {
        return Err(ErrorStack::refused(Refusal::WrongLength(
            "a digest's room of other than its length",
        )));
    }
    // The binding's one digest context, which writes the digest straight
    // into `out` and frees its own state when it goes.
    let mut hasher = Hasher::new(algorithm)?;
    for part in parts {
        hasher.update(part)?;
    }
    hasher.finish_into(out)
}

/// One block run through AES-256 under `key` alone (ECB, no padding), in
/// `direction`: `/Perms` (Algorithms 10 and 13).
fn aes_256_block(
    direction: Direction,
    key: &[u8; AES_256_KEY],
    block: &[u8; BLOCK],
) -> Result<[u8; BLOCK], ErrorStack> {
    let cipher = Fetched::fetch(c"AES-256-ECB")?;
    let borrowed: &CipherRef = &cipher;
    let mut context = CipherCtx::new()?;
    match direction {
        Direction::Encrypt => context.encrypt_init(Some(borrowed), Some(key), None)?,
        Direction::Decrypt => context.decrypt_init(Some(borrowed), Some(key), None)?,
    }
    unpadded(&mut context)?;
    let mut out = [0; BLOCK * 2];
    let written = context.cipher_update(block, Some(&mut out))?;
    let mut answer = [0; BLOCK];
    answer.copy_from_slice(whole(&out, written, BLOCK)?);
    Ok(answer)
}

/// The permissions' block `plain` encrypted under the file key: `/Perms`
/// (Algorithm 10).
///
/// # Errors
///
/// Where OpenSSL refuses.
pub fn encrypt_permissions(
    key: &[u8; AES_256_KEY],
    plain: &[u8; BLOCK],
) -> Result<[u8; BLOCK], ErrorStack> {
    aes_256_block(Direction::Encrypt, key, plain)
}

/// `/Perms` decrypted under the file key (Algorithm 13).
///
/// # Errors
///
/// Where OpenSSL refuses.
pub fn decrypt_permissions(
    key: &[u8; AES_256_KEY],
    sealed: &[u8; BLOCK],
) -> Result<[u8; BLOCK], ErrorStack> {
    aes_256_block(Direction::Decrypt, key, sealed)
}

#[cfg(test)]
mod tests {
    use atomos_secret::Buffer;

    use super::{
        BLOCK, Cipher, Direction, Legacy, MessageDigest, context, decrypt_aes_128_cbc,
        decrypt_aes_256_cbc, decrypt_file_key, decrypt_permissions, decrypt_rc4,
        decrypt_rc4_secret, digest, encrypt_aes_128_cbc_unpadded, encrypt_aes_256_cbc,
        encrypt_file_key, encrypt_permissions, prepare, run_into, unpadded, whole,
    };

    fn bytes<const N: usize>(hexadecimal: &str) -> [u8; N] {
        hex::decode(hexadecimal)
            .expect("hexadecimal")
            .try_into()
            .expect("its length")
    }

    /// Verifies: REQ-PDF-218 (RC4 is OpenSSL's, from the legacy
    /// provider). Technique:
    /// known answer. Oracle: RFC 6229's test vectors (the 40-bit key
    /// `0102030405` and the 128-bit key `0102...10`, the keystream's first
    /// 16 bytes, which RC4 lays over zeros unchanged).
    #[test]
    fn rc4_lays_rfc_6229_s_keystream_over_the_bytes() {
        prepare().expect("the legacy provider");
        for (key, keystream) in [
            ("0102030405", "b2396305f03dc027ccc3524a0a1118a8"),
            (
                "0102030405060708090a0b0c0d0e0f10",
                "9ac7cc9a609d1ef7b2932899cde41b97",
            ),
        ] {
            let key = hex::decode(key).expect("hexadecimal");
            let mut out = Vec::new();
            decrypt_rc4(&key, &[0; BLOCK], &mut out).expect("run");
            assert_eq!(hex::encode(&out), keystream, "{key:?}");
            // The same run into secret memory, after what it held.
            let mut secret = Buffer::from(&b"held"[..]);
            decrypt_rc4_secret(&key, &[0; BLOCK], &mut secret).expect("run");
            let (held, run) = secret.expose_secret().split_at(4);
            assert_eq!(held, b"held");
            assert_eq!(hex::encode(run), keystream, "{key:?}");
        }
    }

    /// Verifies: REQ-PDF-216 (a run into secret memory that OpenSSL
    /// refuses leaves nothing of it behind). Technique: fault injection
    /// (an unpadded AES run over 15 bytes, which OpenSSL's final step
    /// refuses). Oracle: `EVP_EncryptInit(3)`: without padding, a total
    /// length of no whole block is an error.
    #[test]
    fn a_refused_run_leaves_the_secret_room_as_it_was() {
        let cipher = Cipher::aes_128_cbc().expect("AES-128-CBC");
        let mut ran =
            context(cipher, Direction::Encrypt, &[0; 16], Some(&[0; BLOCK])).expect("a context");
        unpadded(&mut ran).expect("unpadded");
        let mut out = Buffer::from(&b"held"[..]);
        assert!(run_into(&mut ran, &[7; BLOCK - 1], &mut out).is_err());
        assert_eq!(out.expose_secret(), b"held");
        assert!(decrypt_rc4_secret(&[1; 17], b"x", &mut out).is_err());
        assert_eq!(out.expose_secret(), b"held");
    }

    /// Verifies: REQ-PDF-218 (no RC4 key of a length PDF never derives
    /// is taken).
    /// Technique: boundary values. Oracle: ISO 32000-2 Algorithm 1 (5 to 16
    /// bytes; RC4 itself takes 1 to 256).
    #[test]
    fn an_rc4_key_of_none_or_seventeen_bytes_is_refused() {
        assert!(decrypt_rc4(&[], b"x", &mut Vec::new()).is_err());
        assert!(decrypt_rc4(&[1; 17], b"x", &mut Vec::new()).is_err());
        let mut one = Vec::new();
        decrypt_rc4(&[1], b"x", &mut one).expect("a one-byte key");
        assert_eq!(one.len(), 1);
    }

    /// Verifies: REQ-PDF-218 (the legacy provider lives in a library
    /// context of this module's own). Technique: state transition (made,
    /// used, released). Oracle: OpenSSL's provider(7): a context of its own
    /// loads and releases the provider without touching the default one.
    #[test]
    fn a_legacy_context_made_beside_the_kept_one_is_released_whole() {
        prepare().expect("the kept context");
        let made = Legacy::load().expect("a second context");
        assert_eq!(made.rc4.key_length(), 16, "RC4's default key length");
        drop(made);
        let mut out = Vec::new();
        decrypt_rc4(&[1; 5], b"x", &mut out).expect("the kept context still serves");
        assert_eq!(out.len(), 1);
    }

    /// Verifies: REQ-PDF-222 (no answer of an unpadded run but its whole
    /// blocks is taken). Technique: boundary values (one byte written too
    /// few, a buffer one byte short). Oracle: ISO 32000-2 Algorithms 2.B, 8
    /// and 10, which take whole blocks alone.
    #[test]
    fn an_unpadded_run_that_wrote_other_than_its_blocks_is_refused() {
        let out = [7; BLOCK];
        assert_eq!(whole(&out, BLOCK, BLOCK).expect("whole"), &out);
        assert!(whole(&out, BLOCK - 1, BLOCK).is_err());
        assert!(whole(&out[..BLOCK - 1], BLOCK, BLOCK).is_err());
    }

    /// Verifies: REQ-PDF-218 (the CBC filters are AES's, padded by
    /// PKCS #7). Technique:
    /// known answer. Oracle: NIST SP 800-38A F.2.1 and F.2.5 (the first
    /// block of each), followed by the padding block OpenSSL's `enc` writes.
    #[test]
    fn aes_cbc_decrypts_sp_800_38a_s_first_block() {
        let iv: [u8; BLOCK] = bytes("000102030405060708090a0b0c0d0e0f");
        let plain = bytes::<16>("6bc1bee22e409f96e93d7e117393172a");
        let key_128: [u8; 16] = bytes("2b7e151628aed2a6abf7158809cf4f3c");
        let key_256: [u8; 32] =
            bytes("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
        let mut sealed = Vec::new();
        encrypt_aes_256_cbc(&key_256, &iv, &plain, &mut sealed).expect("encrypted");
        assert_eq!(
            hex::encode(sealed.get(..BLOCK).expect("a block")),
            "f58c4c04d6e5f1ba779eabfb5f7bfbd6"
        );
        assert_eq!(sealed.len(), 2 * BLOCK);
        let mut opened = Vec::new();
        decrypt_aes_256_cbc(&key_256, &iv, &sealed, &mut opened).expect("decrypted");
        assert_eq!(opened, plain);
        // The round's output takes the place of what its room held.
        let mut first = Buffer::from(&b"a round before"[..]);
        encrypt_aes_128_cbc_unpadded(&key_128, &iv, &plain, &mut first).expect("encrypted");
        assert_eq!(
            hex::encode(first.expose_secret()),
            "7649abac8119b246cee98e9b12e9197d"
        );
        // The 128-bit filter decrypts what an unpadded block and a padding
        // block of sixteen 16s encrypt to.
        let mut padded = plain.to_vec();
        padded.extend([16; BLOCK]);
        let mut two = Buffer::new();
        encrypt_aes_128_cbc_unpadded(&key_128, &iv, &padded, &mut two).expect("encrypted");
        assert_eq!(two.len(), 2 * BLOCK);
        let two = two.expose_secret();
        let mut decrypted = Vec::new();
        decrypt_aes_128_cbc(&key_128, &iv, two, &mut decrypted).expect("decrypted");
        assert_eq!(decrypted, plain);
        // A ciphertext of no whole block, or with no padding, is none.
        let cut = two.get(..20).expect("20 bytes");
        assert!(decrypt_aes_128_cbc(&key_128, &iv, cut, &mut Vec::new()).is_err());
        assert!(
            decrypt_aes_128_cbc(&key_128, &iv, first.expose_secret(), &mut Vec::new()).is_err()
        );
        // Input of no whole blocks is refused, and the room is left empty.
        assert!(encrypt_aes_128_cbc_unpadded(&key_128, &iv, &plain[..15], &mut first).is_err());
        assert!(first.is_empty());
    }

    /// Verifies: REQ-PDF-216, REQ-PDF-217, REQ-PDF-222 (`/UE` and `/OE`
    /// are AES-256-CBC with zero IV and no padding, `/Perms` AES-256 on
    /// one block). Technique: known answer.
    /// Oracle: NIST SP 800-38A F.1.5 (ECB-AES256, its first block) and F.2.5
    /// with the IV's XOR folded into the plaintext.
    #[test]
    fn the_file_key_and_the_permissions_run_through_aes_256_unpadded() {
        let key: [u8; 32] =
            bytes("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
        let block = bytes::<16>("6bc1bee22e409f96e93d7e117393172a");
        let sealed = encrypt_permissions(&key, &block).expect("encrypted");
        assert_eq!(hex::encode(sealed), "f3eed1bdb5d2a03c064b5a7e3db181f8");
        assert_eq!(
            decrypt_permissions(&key, &sealed).expect("decrypted"),
            block
        );
        // CBC with a zero IV: the first block is ECB's of the first plain
        // block.
        let mut two = [0; 32];
        two[..16].copy_from_slice(&block);
        two[16..].copy_from_slice(&block);
        let mut wrapped = [0; 32];
        encrypt_file_key(&key, &two, &mut wrapped).expect("encrypted");
        assert_eq!(
            hex::encode(&wrapped[..16]),
            "f3eed1bdb5d2a03c064b5a7e3db181f8"
        );
        assert_ne!(wrapped[..16], wrapped[16..]);
        let mut opened = [0; 32];
        decrypt_file_key(&key, &wrapped, &mut opened).expect("decrypted");
        assert_eq!(opened, two);
    }

    /// Verifies: REQ-PDF-216 (the key derivations' digests are OpenSSL's,
    /// written into the caller's room alone). Technique: known answer and
    /// boundary values (a room of the digest's length, one byte short,
    /// one byte over). Oracle: RFC 1321 appendix A.5 (MD5 of `abc`) and
    /// FIPS 180-4's example (SHA-256 of `abc`), the parts fed in order as
    /// one message.
    #[test]
    fn a_digest_is_written_into_a_room_of_its_length_alone() {
        let mut md5 = [0; 16];
        digest(MessageDigest::md5(), &[b"a", b"", b"bc"], &mut md5).expect("MD5");
        assert_eq!(hex::encode(md5), "900150983cd24fb0d6963f7d28e17f72");
        let mut sha256 = [0; 32];
        digest(MessageDigest::sha256(), &[b"abc"], &mut sha256).expect("SHA-256");
        assert_eq!(
            hex::encode(sha256),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(digest(MessageDigest::md5(), &[b"abc"], &mut [0; 15]).is_err());
        assert!(digest(MessageDigest::md5(), &[b"abc"], &mut [0; 17]).is_err());
    }
}

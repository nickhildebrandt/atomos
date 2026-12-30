// SPDX-License-Identifier: Apache-2.0

//! Follows `openssl`: `src/cipher_ctx.rs`; an update with no output only for an
//! AEAD cipher.
//!
//! The symmetric cipher context (`EVP_CIPHER_CTX`): a cipher, its key and
//! IV, and the state of one encryption or decryption through it.
//!
//! Every buffer OpenSSL writes is checked against what the cipher may write
//! before it is handed over, and a refusal is an error, never a panic.
//!
//! **Associated data comes before the data, by construction.** An AEAD
//! cipher authenticates its associated data (an update without an output)
//! together with the message; given after the message's data, OpenSSL
//! before 3.5.10 left it out of AES-SIV's tag while it answered success
//! (CVE-2026-120666), so that what the caller meant to authenticate was
//! not. A [`CipherCtx`] keeps the phase of its message beside OpenSSL's
//! object: once data went through it (an update with an output) or the
//! message was finished, associated data is refused
//! ([`Refusal::OutOfOrder`]) until a key or an IV starts the next message.
//! There is no borrowed form of the context: every update goes through the
//! one type that keeps the phase. AES-SIV's associated data stays a vector
//! of strings, one update each (RFC 5297's S2V), as many as come before the
//! data.
//!
//! ```
//! use atomos_openssl::cipher::Cipher;
//! use atomos_openssl::cipher_ctx::CipherCtx;
//! use atomos_openssl::error::Refusal;
//!
//! let cipher = Cipher::aes_256_gcm_siv().expect("AES-256-GCM-SIV");
//! let mut context = CipherCtx::new().expect("a context");
//! context
//!     .encrypt_init(Some(&cipher), Some(&[1; 32]), Some(&[2; 12]))
//!     .expect("ready to encrypt");
//! context.cipher_update(b"bound", None).expect("associated data first");
//! context.cipher_update_vec(b"plain", &mut Vec::new()).expect("then the data");
//! let refused = context.cipher_update(b"late", None).expect_err("after the data");
//! assert!(matches!(refused.refusal(), Some(Refusal::OutOfOrder(_))));
//! ```

use std::ffi::{c_int, c_uchar, c_ulong};
use std::{fmt, ptr};

use crate::cipher::CipherRef;
use crate::error::{ErrorStack, Refusal};
use crate::raw::foreign::{ForeignType, ForeignTypeRef, foreign_type_and_impl_send_sync};
use crate::raw::sys as ffi;
use crate::{cvt, cvt_p};

foreign_type_and_impl_send_sync! {
    type CType = ffi::EVP_CIPHER_CTX;
    fn drop = ffi::EVP_CIPHER_CTX_free;

    /// OpenSSL's cipher context, freed when it is dropped: the object a
    /// [`CipherCtx`] holds, never handed out of it.
    pub(crate) struct Context;
    /// OpenSSL's cipher context, borrowed: the owner's form, which nothing
    /// outside [`Context`] names.
    pub(crate) struct ContextRef;
}

/// Where the message through a context is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Before its data: an AEAD cipher takes associated data.
    Associated,
    /// Data went through, or the message was finished: associated data is
    /// refused until a key or an IV starts the next message.
    Data,
}

/// A symmetric cipher context, freed when it is dropped: OpenSSL's object,
/// and the phase of the message through it.
pub struct CipherCtx {
    /// OpenSSL's object.
    context: Context,
    /// The phase of its message.
    phase: Phase,
}

impl fmt::Debug for CipherCtx {
    /// By its name and its message's phase alone: its state is a key's.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CipherCtx")
            .field("phase", &self.phase)
            .finish_non_exhaustive()
    }
}

/// The type of `EVP_EncryptInit_ex` and `EVP_DecryptInit_ex`.
// SAFETY: OS-1: the type their header declares them by; each call through
// it is an `unsafe` block of its own, with its own comment.
type Initialise = unsafe extern "C" fn(
    *mut ffi::EVP_CIPHER_CTX,
    *const ffi::EVP_CIPHER,
    *mut ffi::ENGINE,
    *const c_uchar,
    *const c_uchar,
) -> c_int;

/// The refusal of a key of another length than the cipher's.
pub(crate) const OTHER_KEY: Refusal =
    Refusal::WrongLength("a key of another length than the cipher's");

/// The refusal of an IV of another length than the cipher's.
pub(crate) const OTHER_IV: Refusal =
    Refusal::WrongLength("an IV of another length than the cipher's");

/// The refusal of an output shorter than the cipher's block, which the
/// last block may fill.
const SHORTER_THAN_A_BLOCK: Refusal =
    Refusal::ShortBuffer("an output shorter than the cipher's block");

/// The length of the tag of every AEAD cipher the crate offers, whole:
/// GCM's and GCM-SIV's (SP 800-38D section 5.2.1.2, RFC 8452 section 4),
/// SIV's V (RFC 5297 section 2.6) and Poly1305's (RFC 8439 section 2.8),
/// 16 bytes each.
pub(crate) const AEAD_TAG_LENGTH: usize = 16;

/// The refusal of associated data after the message's data.
pub(crate) const AFTER_DATA: Refusal = Refusal::OutOfOrder(
    "associated data after the data: give it before the data, or start the next message with a \
     key or an IV",
);

/// A length handed to OpenSSL as a C `int`; refused where it does not fit
/// (OS-6).
fn c_length(length: usize, what: &'static str) -> Result<c_int, ErrorStack> {
    c_int::try_from(length).map_err(|_| ErrorStack::refused(Refusal::TooLong(what)))
}

/// A length OpenSSL answered as a C `int`, never negative; were it, none.
fn answered(length: c_int) -> usize {
    usize::try_from(length).unwrap_or(0)
}

impl CipherCtx {
    /// `EVP_CIPHER_CTX_new()` (`openssl/evp.h`): a new context, of no cipher
    /// yet.
    ///
    /// # Errors
    ///
    /// Where OpenSSL cannot make the context.
    #[doc(alias = "EVP_CIPHER_CTX_new")]
    pub fn new() -> Result<Self, ErrorStack> {
        ffi::init();
        // SAFETY: OS-2: initialised above. OS-4: a null answer is refused by
        // `cvt_p` before the owner takes the new context.
        let context = cvt_p(unsafe { ffi::EVP_CIPHER_CTX_new() })?;
        // SAFETY: OS-4: checked for null above, and the call hands its one
        // reference over to the owner made here.
        let context = unsafe { Context::from_ptr(context) };
        Ok(CipherCtx {
            context,
            phase: Phase::Associated,
        })
    }

    /// OpenSSL's object, owned by the context.
    fn as_ptr(&self) -> *mut ffi::EVP_CIPHER_CTX {
        self.context.as_ptr()
    }

    /// `EVP_EncryptInit_ex()` (`openssl/evp.h`): readies the context to
    /// encrypt: with the cipher, the key and the IV given, each of which may
    /// come in a later call (a cipher first, then a key and IV of lengths set
    /// between). A key or an IV of some bytes starts a message, whose
    /// associated data is taken again; a call with neither, or with the empty
    /// IV of a cipher that takes none (AES-SIV, which OpenSSL then leaves as
    /// it was), leaves the message where it is.
    ///
    /// # Errors
    ///
    /// Where a key or an IV is given before any cipher, either is shorter
    /// than the cipher's, or OpenSSL refuses.
    #[doc(alias = "EVP_EncryptInit_ex")]
    pub fn encrypt_init(
        &mut self,
        cipher: Option<&CipherRef>,
        key: Option<&[u8]>,
        iv: Option<&[u8]>,
    ) -> Result<(), ErrorStack> {
        self.cipher_init(cipher, key, iv, ffi::EVP_EncryptInit_ex)
    }

    /// `EVP_DecryptInit_ex()` (`openssl/evp.h`): readies the context to
    /// decrypt, as [`encrypt_init`](Self::encrypt_init) readies it to encrypt.
    ///
    /// # Errors
    ///
    /// As [`encrypt_init`](Self::encrypt_init)'s.
    #[doc(alias = "EVP_DecryptInit_ex")]
    pub fn decrypt_init(
        &mut self,
        cipher: Option<&CipherRef>,
        key: Option<&[u8]>,
        iv: Option<&[u8]>,
    ) -> Result<(), ErrorStack> {
        self.cipher_init(cipher, key, iv, ffi::EVP_DecryptInit_ex)
    }

    /// The two of them, by their function.
    fn cipher_init(
        &mut self,
        cipher: Option<&CipherRef>,
        key: Option<&[u8]>,
        iv: Option<&[u8]>,
        initialise: Initialise,
    ) -> Result<(), ErrorStack> {
        if key.is_some() || iv.is_some() {
            // The lengths OpenSSL reads the key and the IV by: the new
            // cipher's, or the context's own.
            let (key_length, iv_length) = match cipher {
                Some(cipher) => (cipher.key_length(), cipher.iv_length()),
                None => (self.key_length()?, self.iv_length()?),
            };
            if key.is_some_and(|key| key.len() != key_length) {
                return Err(ErrorStack::refused(OTHER_KEY));
            }
            if iv.is_some_and(|iv| iv.len() != iv_length) {
                return Err(ErrorStack::refused(OTHER_IV));
            }
        }
        // SAFETY: OS-3: the context is borrowed mutably, and the cipher,
        // where given, is live, for the call. OS-6: OpenSSL reads the key
        // and the IV, where given, as the cipher's lengths, which they are
        // (checked above); null leaves each as it is. No engine (null).
        unsafe {
            cvt(initialise(
                self.as_ptr(),
                cipher.map_or(ptr::null(), |cipher| cipher.as_ptr().cast_const()),
                ptr::null_mut(),
                key.map_or(ptr::null(), <[u8]>::as_ptr),
                iv.map_or(ptr::null(), <[u8]>::as_ptr),
            ))?;
        }
        // A key or an IV of some bytes, taken, starts the next message; a
        // refused one left the phase as it was.
        if key.is_some() || iv.is_some_and(|iv| !iv.is_empty()) {
            self.phase = Phase::Associated;
        }
        Ok(())
    }

    /// The context's cipher; refused where none was set.
    fn cipher(&self) -> Result<*const ffi::EVP_CIPHER, ErrorStack> {
        // SAFETY: OS-3: the context is live for the call; OpenSSL answers
        // its cipher, borrowed, or null where it has none.
        let cipher = unsafe { ffi::EVP_CIPHER_CTX_get0_cipher(self.as_ptr()) };
        if cipher.is_null() {
            return Err(ErrorStack::refused(Refusal::NoCipher));
        }
        Ok(cipher)
    }

    /// The flags of the context's cipher (`EVP_CIPHER_get_flags`).
    fn flags(&self) -> Result<c_ulong, ErrorStack> {
        let cipher = self.cipher()?;
        // SAFETY: OS-3: the cipher is the context's, live while it is.
        Ok(unsafe { ffi::EVP_CIPHER_flags(cipher) })
    }

    /// The most bytes the cipher may write for `input` in one update: the
    /// input and a block, or, for a key wrap, which writes its whole output
    /// in the one update, the length OpenSSL answers when asked without an
    /// output (8 bytes more for AES's key wraps).
    fn output_size(&self, input: &[u8], input_length: c_int) -> Result<usize, ErrorStack> {
        if self.flags()? & ffi::EVP_CIPH_MODE as c_ulong == ffi::EVP_CIPH_WRAP_MODE as c_ulong {
            let mut length = 0;
            // SAFETY: OS-3: the context is live for the call. OS-6: a null
            // output asks a wrap only for its output's length; the input is
            // read as `input_length`, its own.
            unsafe {
                cvt(ffi::EVP_CipherUpdate(
                    self.as_ptr(),
                    ptr::null_mut(),
                    &raw mut length,
                    input.as_ptr(),
                    input_length,
                ))?;
            }
            return Ok(answered(length));
        }
        let block_size = self.block_size()?;
        Ok(input
            .len()
            .saturating_add(if block_size == 1 { 0 } else { block_size }))
    }

    /// The block size of the context's cipher, 1 for a stream cipher
    /// (`EVP_CIPHER_CTX_get_block_size`).
    ///
    /// # Errors
    ///
    /// Where the context has no cipher yet.
    pub(crate) fn block_size(&self) -> Result<usize, ErrorStack> {
        self.cipher()?;
        // SAFETY: OS-3: the context is live for the call.
        Ok(answered(unsafe {
            ffi::EVP_CIPHER_CTX_block_size(self.as_ptr())
        }))
    }

    /// The length of the key the context takes
    /// (`EVP_CIPHER_CTX_get_key_length`).
    ///
    /// # Errors
    ///
    /// Where the context has no cipher yet.
    pub(crate) fn key_length(&self) -> Result<usize, ErrorStack> {
        self.cipher()?;
        // SAFETY: OS-3: the context is live for the call.
        Ok(answered(unsafe {
            ffi::EVP_CIPHER_CTX_key_length(self.as_ptr())
        }))
    }

    /// The length of the IV the context takes, 0 for none
    /// (`EVP_CIPHER_CTX_get_iv_length`).
    ///
    /// # Errors
    ///
    /// Where the context has no cipher yet.
    pub(crate) fn iv_length(&self) -> Result<usize, ErrorStack> {
        self.cipher()?;
        // SAFETY: OS-3: the context is live for the call.
        Ok(answered(unsafe {
            ffi::EVP_CIPHER_CTX_iv_length(self.as_ptr())
        }))
    }

    /// Sets the length of the key the context's cipher takes
    /// (`EVP_CIPHER_CTX_set_key_length`): RC4's, which PDF derives from 5
    /// to 16 bytes long (the PDF module's).
    ///
    /// # Errors
    ///
    /// Where the context has no cipher yet, or OpenSSL refuses the length.
    pub(crate) fn set_key_length(&mut self, length: u8) -> Result<(), ErrorStack> {
        // The call reads the context's cipher, which it does not check: a
        // context of none is refused first.
        self.cipher()?;
        // SAFETY: OS-3: the context is borrowed mutably for the call, and
        // has its cipher, checked above.
        cvt(unsafe { ffi::EVP_CIPHER_CTX_set_key_length(self.as_ptr(), c_int::from(length)) })
            .map(|_| ())
    }

    /// Turns PKCS 7 padding off for the context
    /// (`EVP_CIPHER_CTX_set_padding`): the PDF module's key derivations,
    /// whose inputs are whole blocks.
    ///
    /// # Errors
    ///
    /// Where the context has no cipher yet, or OpenSSL refuses.
    pub(crate) fn unpadded(&mut self) -> Result<(), ErrorStack> {
        self.cipher()?;
        // SAFETY: OS-3: the context is borrowed mutably for the call, and
        // has its cipher, checked above, as EVP_EncryptInit(3) asks; the
        // provider's answer is checked.
        cvt(unsafe { ffi::EVP_CIPHER_CTX_set_padding(self.as_ptr(), 0) }).map(|_| ())
    }

    /// The length of `tag` as OpenSSL counts it, where it is the whole tag
    /// of the context's AEAD cipher, [`AEAD_TAG_LENGTH`] bytes: a tag cut
    /// short would be checked as short (`EVP_CTRL_AEAD_SET_TAG` takes 1 to
    /// 16 bytes of GCM's) and a forger's chance grow with every byte cut, so
    /// one binding holds one standard -- the whole tag, as ChaCha20-Poly1305
    /// and RFC 5116's `AEAD_AES_256_GCM` take it.
    fn whole_tag(&self, tag: &[u8]) -> Result<c_int, ErrorStack> {
        let aead = self.flags()? & ffi::EVP_CIPH_FLAG_AEAD_CIPHER as c_ulong != 0;
        if !aead || tag.len() != AEAD_TAG_LENGTH {
            return Err(ErrorStack::refused(Refusal::WrongLength(
                "a tag of another length than its cipher's",
            )));
        }
        c_length(tag.len(), "a tag longer than OpenSSL counts in a C int")
    }

    /// `EVP_CIPHER_CTX_ctrl()` (`openssl/evp.h`): writes the authentication tag
    /// of an AEAD cipher's encryption into `tag`, which is as long as the
    /// cipher's tag (`EVP_CTRL_AEAD_GET_TAG`); called after the encryption was
    /// finished.
    ///
    /// # Errors
    ///
    /// [`Refusal::WrongLength`] for a buffer of another length than the
    /// cipher's tag, or a cipher that is no AEAD one.
    #[doc(alias = "EVP_CIPHER_CTX_ctrl")]
    pub fn tag(&self, tag: &mut [u8]) -> Result<(), ErrorStack> {
        let length = self.whole_tag(tag)?;
        // SAFETY: OS-3: the context is live for the call. OS-6: OpenSSL
        // writes `length` bytes, the buffer's own, or refuses a length its
        // cipher has no tag of.
        unsafe {
            cvt(ffi::EVP_CIPHER_CTX_ctrl(
                self.as_ptr(),
                ffi::EVP_CTRL_GCM_GET_TAG,
                length,
                tag.as_mut_ptr().cast(),
            ))?;
        }
        Ok(())
    }

    /// `EVP_CIPHER_CTX_ctrl()` (`openssl/evp.h`): sets the authentication tag
    /// an AEAD cipher's decryption is checked against, the whole tag
    /// (`EVP_CTRL_AEAD_SET_TAG`).
    ///
    /// # Errors
    ///
    /// [`Refusal::WrongLength`] for a tag of another length than the
    /// cipher's, or a cipher that is no AEAD one.
    #[doc(alias = "EVP_CIPHER_CTX_ctrl")]
    pub fn set_tag(&mut self, tag: &[u8]) -> Result<(), ErrorStack> {
        let length = self.whole_tag(tag)?;
        // SAFETY: OS-3: the context is borrowed mutably for the call. OS-6:
        // OpenSSL copies `length` bytes, the slice's own, and writes none
        // (the header's pointer is not `const` for the controls that do).
        unsafe {
            cvt(ffi::EVP_CIPHER_CTX_ctrl(
                self.as_ptr(),
                ffi::EVP_CTRL_GCM_SET_TAG,
                length,
                tag.as_ptr().cast_mut().cast(),
            ))?;
        }
        Ok(())
    }

    /// `EVP_CipherUpdate()` (`openssl/evp.h`): runs `input` through the cipher,
    /// writing into `output` and answering how many bytes it wrote: the
    /// message's data, after which it takes no associated data. Without an
    /// output, an AEAD cipher takes `input` as additional authenticated data,
    /// before the data alone; AES-SIV takes each such update as one string of
    /// its associated data's vector.
    ///
    /// # Errors
    ///
    /// Where `output` is shorter than the cipher may write for `input` (the
    /// input and a block), no output is given to a cipher that is no AEAD
    /// one or after the message's data went through or it was finished
    /// ([`Refusal::OutOfOrder`]), the context has no cipher yet, or OpenSSL
    /// refuses.
    #[doc(alias = "EVP_CipherUpdate")]
    pub fn cipher_update(
        &mut self,
        input: &[u8],
        output: Option<&mut [u8]>,
    ) -> Result<usize, ErrorStack> {
        let input_length = c_length(
            input.len(),
            "an input longer than OpenSSL counts in a C int",
        )?;
        if let Some(output) = &output {
            if output.len() < self.output_size(input, input_length)? {
                return Err(ErrorStack::refused(Refusal::ShortBuffer(
                    "an output shorter than the cipher may write",
                )));
            }
            // Data handed to OpenSSL is the message's, whether it takes it
            // or not: no associated data follows it.
            self.phase = Phase::Data;
        } else {
            if self.flags()? & ffi::EVP_CIPH_FLAG_AEAD_CIPHER as c_ulong == 0 {
                return Err(ErrorStack::refused(Refusal::Unsupported(
                    "no output for a cipher that takes no authenticated data",
                )));
            }
            if self.phase == Phase::Data {
                return Err(ErrorStack::refused(AFTER_DATA));
            }
        }
        let mut written = 0;
        // SAFETY: OS-3: the context is borrowed mutably for the call. OS-6:
        // OpenSSL reads the input as its length, and writes into the output,
        // where one is given, at most the input and a block, or a wrap's
        // whole output, which it holds (checked above); without one, the
        // cipher is an AEAD one (checked above), which takes the input as
        // authenticated data and writes nothing.
        unsafe {
            cvt(ffi::EVP_CipherUpdate(
                self.as_ptr(),
                output.map_or(ptr::null_mut(), <[u8]>::as_mut_ptr),
                &raw mut written,
                input.as_ptr(),
                input_length,
            ))?;
        }
        Ok(answered(written))
    }

    /// `EVP_CipherUpdate()` (`openssl/evp.h`):
    /// [`cipher_update`](Self::cipher_update) into the end of `output`, which
    /// grows by what the cipher wrote.
    ///
    /// # Errors
    ///
    /// As [`cipher_update`](Self::cipher_update)'s; `output` is then as it
    /// was.
    #[doc(alias = "EVP_CipherUpdate")]
    pub fn cipher_update_vec(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<usize, ErrorStack> {
        let input_length = c_length(
            input.len(),
            "an input longer than OpenSSL counts in a C int",
        )?;
        let base = output.len();
        output.resize(base + self.output_size(input, input_length)?, 0);
        let updated = self.cipher_update(input, Some(&mut output[base..]));
        output.truncate(base + updated.as_ref().map_or(0, |&written| written));
        updated
    }

    /// `EVP_CipherFinal()` (`openssl/evp.h`): finishes the encryption or
    /// decryption, writing what remains -- a padded last block -- at the
    /// start of `output` and answering how many bytes it wrote; a decryption
    /// with an AEAD cipher is checked against its tag here. An output of a
    /// caller's own -- a secret's memory -- is written in place, and nothing
    /// of it is copied.
    /// The message is then over, whether OpenSSL finished it or not: it
    /// takes no more associated data.
    ///
    /// # Errors
    ///
    /// [`Refusal::ShortBuffer`] where `output` is shorter than a block, or
    /// OpenSSL's error stack where the padding or the tag does not check, or
    /// the context has no cipher yet; nothing is written then.
    #[doc(alias = "EVP_CipherFinal")]
    pub fn cipher_final(&mut self, output: &mut [u8]) -> Result<usize, ErrorStack> {
        let block_size = self.block_size()?;
        if output.len() < block_size {
            return Err(ErrorStack::refused(SHORTER_THAN_A_BLOCK));
        }
        self.phase = Phase::Data;
        let mut written = 0;
        // SAFETY: OS-3: the context is borrowed mutably for the call. OS-6:
        // OpenSSL writes at most a block, which the output holds (checked
        // above).
        cvt(unsafe { ffi::EVP_CipherFinal(self.as_ptr(), output.as_mut_ptr(), &raw mut written) })?;
        Ok(answered(written).min(block_size))
    }

    /// `EVP_CipherFinal()` (`openssl/evp.h`), as
    /// [`cipher_final`](Self::cipher_final), into the end of `output`, which
    /// grows by what the cipher wrote.
    ///
    /// # Errors
    ///
    /// As [`cipher_final`](Self::cipher_final)'s; `output` is then as it
    /// was.
    #[doc(alias = "EVP_CipherFinal")]
    pub fn cipher_final_vec(&mut self, output: &mut Vec<u8>) -> Result<usize, ErrorStack> {
        let base = output.len();
        output.resize(base + self.block_size()?, 0);
        let finished = self.cipher_final(&mut output[base..]);
        output.truncate(base + finished.as_ref().map_or(0, |&written| written));
        finished
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::{CStr, c_int};

    use proptest::collection::vec;
    use proptest::prelude::{any, prop_assert_eq, proptest};

    use super::{AFTER_DATA, CipherCtx, OTHER_IV, OTHER_KEY, SHORTER_THAN_A_BLOCK, c_length};
    use crate::cipher::{Cipher, CipherRef};
    use crate::error::{ErrorStack, Refusal};

    /// SP 800-38A's F.2.1, CBC-AES128.Encrypt: its key, IV, two blocks of
    /// plaintext and their ciphertext, in hexadecimal.
    const CBC: [&str; 4] = [
        "2b7e151628aed2a6abf7158809cf4f3c",
        "000102030405060708090a0b0c0d0e0f",
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51",
        "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2",
    ];

    fn bytes(text: &str) -> Vec<u8> {
        atomos_hexadecimal::decode_either_case::<Vec<u8>>(text).expect("hexadecimal")
    }

    /// Verifies: OS-6, REQ-CRYPTO-275. Technique: boundary. Oracle: specification.
    ///
    /// The last block is written into a slice of the caller's own, at its
    /// start, where it holds a block; one byte less is refused before
    /// OpenSSL is called, by its kind, and the slice left as it was.
    #[test]
    fn the_last_block_is_written_into_a_slice_that_holds_a_block() {
        let cipher = Cipher::fetch(c"AES-128-CBC").expect("AES-128-CBC");
        let [key, iv, plain, sealed] = CBC.map(bytes);
        let mut context = CipherCtx::new().expect("a context");
        context
            .encrypt_init(Some(&cipher), Some(&key), Some(&iv))
            .expect("ready to encrypt");
        // What `cipher_update` asks of its output: the input and a block.
        let mut out = [0_u8; 48];
        assert_eq!(
            context
                .cipher_update(&plain, Some(&mut out))
                .expect("updated"),
            32
        );
        let mut short = [0_u8; 15];
        let refused = context.cipher_final(&mut short).expect_err("short");
        assert_eq!(
            refused.refusal(),
            Some(SHORTER_THAN_A_BLOCK),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(short, [0; 15]);
        assert_eq!(context.cipher_final(&mut out[32..]).expect("finished"), 16);
        assert_eq!(&out[..32], &sealed[..]);
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    #[test]
    fn aes_128_cbc_encrypts_sp_800_38a_s_blocks_and_decrypts_them_back() {
        let cipher = Cipher::fetch(c"AES-128-CBC").expect("AES-128-CBC");
        let [key, iv, plain, sealed] = CBC.map(bytes);
        let mut context = CipherCtx::new().expect("a context");
        context
            .encrypt_init(Some(&cipher), Some(&key), Some(&iv))
            .expect("ready to encrypt");
        let mut out = vec![];
        assert_eq!(
            context
                .cipher_update_vec(&plain, &mut out)
                .expect("updated"),
            32
        );
        // PKCS 7 padding: two whole blocks gain a third, of padding.
        assert_eq!(context.cipher_final_vec(&mut out).expect("finished"), 16);
        assert_eq!(&out[..32], &sealed[..]);
        context
            .decrypt_init(Some(&cipher), Some(&key), Some(&iv))
            .expect("ready to decrypt");
        let mut opened = vec![];
        context
            .cipher_update_vec(&out, &mut opened)
            .expect("updated");
        context.cipher_final_vec(&mut opened).expect("finished");
        assert_eq!(opened, plain);
        assert_eq!(context.block_size().expect("a block size"), 16);
    }

    /// Verifies: REQ-CRYPTO-268, OS-6. Technique: partition. Oracle: specification.
    #[test]
    fn bad_padding_is_refused_and_the_output_left_as_it_was() {
        let cipher = Cipher::fetch(c"AES-128-CBC").expect("AES-128-CBC");
        let [key, iv, _, sealed] = CBC.map(bytes);
        let mut context = CipherCtx::new().expect("a context");
        context
            .decrypt_init(Some(&cipher), Some(&key), Some(&iv))
            .expect("ready to decrypt");
        let mut opened = vec![];
        context
            .cipher_update_vec(&sealed, &mut opened)
            .expect("updated");
        let before = opened.clone();
        assert!(
            context.cipher_final_vec(&mut opened).is_err(),
            "no padding at the end"
        );
        assert_eq!(opened, before);
    }

    /// Verifies: OS-6, REQ-CRYPTO-275. Technique: boundary. Oracle: specification.
    #[test]
    fn an_output_shorter_than_the_cipher_may_write_is_refused_before_openssl_writes() {
        let cipher = Cipher::fetch(c"AES-256-CBC").expect("AES-256-CBC");
        let mut context = CipherCtx::new().expect("a context");
        context
            .encrypt_init(Some(&cipher), Some(&[7; 32]), Some(&[9; 16]))
            .expect("ready to encrypt");
        let mut output = [0_u8; 32];
        let refused = context
            .cipher_update(&[0; 17], Some(&mut output))
            .expect_err("refused: 17 bytes and a block need 33");
        assert!(
            matches!(refused.refusal(), Some(Refusal::ShortBuffer(_))),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(output, [0; 32], "nothing written");
        assert_eq!(
            context.cipher_update(&[0; 16], Some(&mut output)).ok(),
            Some(16)
        );
    }

    /// Verifies: REQ-CRYPTO-275, OS-6. Technique: partition. Oracle: specification.
    #[test]
    fn no_output_is_refused_for_a_cipher_that_takes_no_authenticated_data() {
        let cipher = Cipher::fetch(c"AES-256-CBC").expect("AES-256-CBC");
        let mut context = CipherCtx::new().expect("a context");
        context
            .encrypt_init(Some(&cipher), Some(&[7; 32]), Some(&[9; 16]))
            .expect("ready to encrypt");
        let refused = context.cipher_update(&[0; 32], None).expect_err("refused");
        assert!(
            matches!(refused.refusal(), Some(Refusal::Unsupported(_))),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Verifies: REQ-CRYPTO-268, REQ-CRYPTO-271. Technique: partition. Oracle: relation.
    #[test]
    fn aes_256_gcm_binds_its_authenticated_data_and_tag() {
        let cipher = Cipher::fetch(c"AES-256-GCM").expect("AES-256-GCM");
        let (key, nonce) = ([1_u8; 32], [2_u8; 12]);
        let mut context = CipherCtx::new().expect("a context");
        context
            .encrypt_init(Some(&cipher), Some(&key), Some(&nonce))
            .expect("ready to encrypt");
        assert_eq!(context.cipher_update(b"bound", None).ok(), Some(5));
        let mut sealed = vec![];
        context
            .cipher_update_vec(b"plain", &mut sealed)
            .expect("updated");
        context.cipher_final_vec(&mut sealed).expect("finished");
        let mut tag = [0_u8; 16];
        context.tag(&mut tag).expect("the tag");
        let open = |about: &[u8], tag: &[u8]| {
            let mut context = CipherCtx::new().expect("a context");
            context
                .decrypt_init(Some(&cipher), Some(&key), Some(&nonce))
                .expect("ready to decrypt");
            context.set_tag(tag).expect("the tag set");
            context.cipher_update(about, None).expect("bound");
            let mut opened = vec![];
            context
                .cipher_update_vec(&sealed, &mut opened)
                .expect("updated");
            context.cipher_final_vec(&mut opened).map(|_| opened)
        };
        assert_eq!(open(b"bound", &tag).expect("opened"), b"plain");
        assert!(open(b"other", &tag).is_err(), "other authenticated data");
        let mut changed = tag;
        changed[0] ^= 1;
        assert!(open(b"bound", &changed).is_err(), "another tag");
        assert!(context.tag(&mut [0; 17]).is_err(), "no tag of 17 bytes");
    }

    /// Verifies: REQ-CRYPTO-271. Technique: boundary. Oracle: specification.
    ///
    /// One binding, one standard for an AEAD tag: the whole tag (archreview-r91
    /// Q2-2 (i)). Inputs: boundary (0, 1, 15, 16, 17 bytes; each AEAD cipher
    /// the crate offers, and one that is none). Decided by: RFC 5116 section 5.1
    /// and 5.2 (`AEAD_AES_128_GCM`'s and `AEAD_AES_256_GCM`'s tag is 16 octets),
    /// RFC 8439 section 2.8 (Poly1305's is 16), RFC 5297 section 2.6 (SIV's V
    /// is 16).
    #[test]
    fn a_tag_is_taken_and_written_whole_alone() {
        let key = [1_u8; 64];
        for (name, key_length, nonce) in [
            (c"AES-128-GCM", 16, &[2_u8; 12][..]),
            (c"AES-256-GCM", 32, &[2; 12]),
            (c"ChaCha20-Poly1305", 32, &[2; 12]),
            (c"AES-128-SIV", 32, &[]),
        ] {
            let cipher = Cipher::fetch(name).expect("the cipher");
            let nonce = (!nonce.is_empty()).then_some(nonce);
            let mut context = CipherCtx::new().expect("a context");
            context
                .decrypt_init(Some(&cipher), Some(&key[..key_length]), nonce)
                .expect("ready to decrypt");
            for length in [0, 1, 15, 17] {
                let refused = context.set_tag(&vec![0; length]).expect_err("refused");
                assert!(
                    matches!(refused.refusal(), Some(Refusal::WrongLength(_))),
                    "{name:?} {length}"
                );
                let refused = context.tag(&mut vec![0; length]).expect_err("refused");
                assert!(
                    matches!(refused.refusal(), Some(Refusal::WrongLength(_))),
                    "{name:?} {length}"
                );
            }
            context.set_tag(&[0; 16]).expect("the whole tag");
        }
        let cipher = Cipher::fetch(c"AES-128-CBC").expect("AES-128-CBC");
        let mut context = CipherCtx::new().expect("a context");
        context
            .encrypt_init(Some(&cipher), Some(&key[..16]), Some(&[0; 16]))
            .expect("ready");
        let refused = context.set_tag(&[0; 16]).expect_err("no AEAD cipher");
        assert!(matches!(refused.refusal(), Some(Refusal::WrongLength(_))));
    }

    /// Verifies: REQ-CRYPTO-271, OS-6. Technique: boundary. Oracle: specification.
    ///
    /// A key or an IV of another length than the cipher's -- shorter,
    /// which OpenSSL would read past, or longer, whose rest it would leave
    /// unread -- is refused before OpenSSL reads either; the cipher's own
    /// lengths are taken. Inputs: boundary values (length - 1, length,
    /// length + 1).
    #[test]
    fn a_key_or_iv_of_another_length_than_the_cipher_s_is_refused() {
        let cipher = Cipher::fetch(c"AES-256-GCM").expect("AES-256-GCM");
        let mut context = CipherCtx::new().expect("a context");
        for key in [&[1_u8; 31][..], &[1; 33]] {
            let refused = context
                .encrypt_init(Some(&cipher), Some(key), None)
                .expect_err("a key of another length refused");
            assert!(
                refused.refusal() == Some(OTHER_KEY),
                "{}",
                atomos_error::said(&refused)
            );
        }
        for iv in [&[1_u8; 11][..], &[1; 13]] {
            let refused = context
                .encrypt_init(Some(&cipher), None, Some(iv))
                .expect_err("an IV of another length refused");
            assert!(
                refused.refusal() == Some(OTHER_IV),
                "{}",
                atomos_error::said(&refused)
            );
        }
        context
            .encrypt_init(Some(&cipher), Some(&[1; 32]), Some(&[1; 12]))
            .expect("the cipher's own lengths");
        assert!(
            context.encrypt_init(None, Some(&[1; 31]), None).is_err(),
            "its own length"
        );
        assert!(
            context.encrypt_init(None, None, Some(&[1; 13])).is_err(),
            "its own length"
        );
    }

    /// Verifies: REQ-CRYPTO-275. Technique: partition. Oracle: specification.
    #[test]
    fn openssl_refuses_to_ready_a_context_given_no_cipher_at_all() {
        let mut context = CipherCtx::new().expect("a context");
        let refused = context
            .encrypt_init(None, None, None)
            .expect_err("no cipher set");
        assert_eq!(
            refused.errors()[0].reason(),
            Some("no cipher set"),
            "{}",
            atomos_error::said(&refused)
        );
        assert!(context.decrypt_init(None, None, None).is_err());
    }

    /// Verifies: REQ-CRYPTO-275. Technique: partition. Oracle: specification.
    #[test]
    fn a_context_of_no_cipher_refuses_what_needs_one() {
        let mut context = CipherCtx::new().expect("a context");
        for refused in [
            context.block_size().err(),
            context.key_length().err(),
            context.iv_length().err(),
            context.encrypt_init(None, Some(&[0; 32]), None).err(),
            context.cipher_update(b"data", None).err(),
            context.cipher_final_vec(&mut vec![]).err(),
        ] {
            let refused = refused.expect("refused");
            assert!(
                refused.refusal() == Some(Refusal::NoCipher),
                "{}",
                atomos_error::said(&refused)
            );
        }
        assert_eq!(
            format!("{context:?}"),
            "CipherCtx { phase: Associated, .. }"
        );
    }

    /// Verifies: REQ-CRYPTO-268, OS-6. Technique: partition. Oracle: specification.
    #[test]
    fn aes_256_wrap_answers_rfc_3394_s_known_answer() {
        // RFC 3394, 4.3: 128 bits of key data wrapped with a 256-bit key.
        let cipher = Cipher::fetch(c"AES-256-WRAP").expect("AES-256-WRAP");
        let key = bytes("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");
        let data = bytes("00112233445566778899AABBCCDDEEFF");
        let mut context = CipherCtx::new().expect("a context");
        context
            .encrypt_init(Some(&cipher), Some(&key), None)
            .expect("ready to wrap");
        let mut wrapped = vec![];
        context
            .cipher_update_vec(&data, &mut wrapped)
            .expect("wrapped");
        assert_eq!(
            atomos_hexadecimal::encode_upper(&wrapped),
            "64E8C3F9CE0F5BA263E9777905818A2A93C8191E7D6E8AE7"
        );
    }

    /// Verifies: OS-6. Technique: boundary. Oracle: specification.
    #[test]
    fn a_length_beyond_a_c_int_is_refused() {
        assert_eq!(c_length(16, "unused").ok(), Some(16));
        let too_long = usize::try_from(c_int::MAX).expect("a C int") + 1;
        assert!(c_length(too_long, "too long").is_err());
        let mut context = CipherCtx::new().expect("a context");
        // Zeroed, so the pages are mapped and never written.
        let input = vec![0_u8; too_long];
        assert!(context.cipher_update(&input, None).is_err());
        assert!(context.cipher_update_vec(&input, &mut vec![]).is_err());
        assert!(context.tag(&mut []).is_err(), "no cipher yet");
    }

    /// The AEADs a context takes associated data for, by the names the
    /// tests fetch them by: the two of `Cipher`'s own (the seal's and
    /// NTS's) and `symm`'s ChaCha20-Poly1305.
    const AEADS: [&CStr; 3] = [c"ChaCha20-Poly1305", c"AES-256-GCM-SIV", c"AES-128-SIV"];

    /// A context of `cipher` readied to encrypt or decrypt under a key and,
    /// where the cipher takes one, an IV, each of the cipher's length.
    fn ready(cipher: &CipherRef, encrypt: bool) -> CipherCtx {
        let (key, iv) = (
            vec![1_u8; cipher.key_length()],
            vec![2_u8; cipher.iv_length()],
        );
        let iv = (!iv.is_empty()).then_some(&iv[..]);
        let mut context = CipherCtx::new().expect("a context");
        if encrypt {
            context.encrypt_init(Some(cipher), Some(&key), iv)
        } else {
            context.decrypt_init(Some(cipher), Some(&key), iv)
        }
        .expect("ready");
        context
    }

    /// The rest of a message through `context`: its associated data, one
    /// update a piece, then `plain`, finished, and the tag -- the sealed
    /// bytes and the tag.
    fn sealed(context: &mut CipherCtx, associated: &[&[u8]], plain: &[u8]) -> (Vec<u8>, Vec<u8>) {
        for piece in associated {
            context.cipher_update(piece, None).expect("associated data");
        }
        let mut out = vec![];
        context
            .cipher_update_vec(plain, &mut out)
            .expect("the data");
        context.cipher_final_vec(&mut out).expect("finished");
        let mut tag = vec![0; 16];
        context.tag(&mut tag).expect("the tag");
        (out, tag)
    }

    /// Holds that `refused` is the refusal of associated data after the
    /// data.
    fn after_the_data(refused: Result<usize, ErrorStack>) {
        let refused = refused.expect_err("associated data after the data refused");
        assert!(
            refused.refusal() == Some(AFTER_DATA),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(
            AFTER_DATA.to_string(),
            "associated data after the data: give it before the data, or start the next \
             message with a key or an IV"
        );
    }

    /// Verifies: associated data is taken before the message's data alone
    /// (CVE-2026-120666: OpenSSL before 3.5.10 left AES-SIV's late
    /// associated data out of the tag and answered success). Technique:
    /// state transition, every AEAD a context takes associated data for,
    /// both ways: associated data -> data -> associated data refused, and
    /// refused after the message was finished; associated data twice
    /// before the data taken, and the message opens to its plaintext.
    /// Oracle: the refusal named by its type, and the round trip.
    #[test]
    fn associated_data_after_the_data_or_the_message_s_end_is_refused_by_every_aead() {
        for name in AEADS {
            let cipher = Cipher::fetch(name).expect("the AEAD");
            let mut sealing = ready(&cipher, true);
            sealing
                .cipher_update(b"first", None)
                .expect("before the data");
            sealing
                .cipher_update(b"second", None)
                .expect("before the data");
            let mut out = vec![];
            sealing
                .cipher_update_vec(b"the message", &mut out)
                .expect("the data");
            after_the_data(sealing.cipher_update(b"late", None));
            sealing.cipher_final_vec(&mut out).expect("finished");
            after_the_data(sealing.cipher_update(b"later", None));
            let mut tag = [0; 16];
            sealing.tag(&mut tag).expect("the tag");
            // The same message opened: the tag first, as the seal and NTS
            // give it, then its associated data, then the data.
            let mut opening = ready(&cipher, false);
            opening.set_tag(&tag).expect("the tag set");
            opening
                .cipher_update(b"first", None)
                .expect("before the data");
            opening
                .cipher_update(b"second", None)
                .expect("before the data");
            let mut opened = vec![];
            opening
                .cipher_update_vec(&out, &mut opened)
                .expect("the data");
            after_the_data(opening.cipher_update(b"late", None));
            opening
                .cipher_final_vec(&mut opened)
                .expect("the tag holds");
            assert_eq!(opened, b"the message", "{name:?}");
            // A finish with no update of data ends the message too, whether
            // OpenSSL takes it or not: AES-SIV's S2V ends with the plaintext,
            // so OpenSSL refuses to finish one that had none; the other two
            // finish over nothing.
            let mut nothing = ready(&cipher, true);
            nothing
                .cipher_update(b"bound", None)
                .expect("before the data");
            let finished = nothing.cipher_final_vec(&mut vec![]);
            assert_eq!(finished.is_ok(), name != c"AES-128-SIV", "{name:?}");
            after_the_data(nothing.cipher_update(b"", None));
        }
    }

    /// Verifies: a key or an IV starts the next message, which takes its
    /// associated data again and seals as a new context's would; an
    /// initialisation with neither, a refused one, and AES-SIV's empty IV
    /// leave the message where it was. Technique: state transition.
    /// Oracle: the same message through a fresh context.
    #[test]
    fn a_key_or_an_iv_starts_a_message_that_takes_associated_data_again() {
        for name in AEADS {
            let cipher = Cipher::fetch(name).expect("the AEAD");
            let (key, iv) = (
                vec![1_u8; cipher.key_length()],
                vec![2_u8; cipher.iv_length()],
            );
            let fresh = sealed(&mut ready(&cipher, true), &[b"bound"], b"the message");
            let mut context = ready(&cipher, true);
            assert_eq!(sealed(&mut context, &[b"bound"], b"the message"), fresh);
            context
                .encrypt_init(None, None, None)
                .expect("nothing changed");
            after_the_data(context.cipher_update(b"bound", None));
            context
                .encrypt_init(None, Some(&key[1..]), None)
                .expect_err("a key of another length");
            after_the_data(context.cipher_update(b"bound", None));
            if iv.is_empty() {
                // OpenSSL takes AES-SIV's IV of nothing and leaves its S2V
                // where it was: no message starts.
                context
                    .encrypt_init(None, None, Some(&[]))
                    .expect("the empty IV");
                after_the_data(context.cipher_update(b"bound", None));
            }
            context
                .encrypt_init(None, Some(&key), None)
                .expect("the key again");
            if iv.is_empty() {
                assert_eq!(
                    sealed(&mut context, &[b"bound"], b"the message"),
                    fresh,
                    "{name:?}"
                );
            } else {
                // A key alone starts a message; the IV is the one it had.
                context
                    .cipher_update(b"bound", None)
                    .expect("a new message");
                context
                    .cipher_update_vec(b"the message", &mut vec![])
                    .expect("the data");
                context
                    .encrypt_init(None, None, Some(&iv))
                    .expect("the IV again");
                assert_eq!(
                    sealed(&mut context, &[b"bound"], b"the message"),
                    fresh,
                    "{name:?}"
                );
            }
        }
    }

    /// `associated` cut where `cuts` fall, a piece of nothing where two
    /// cuts meet or one falls at an end: one to five pieces.
    fn pieces<'a>(associated: &'a [u8], cuts: &[usize]) -> Vec<&'a [u8]> {
        let mut cuts: Vec<usize> = cuts
            .iter()
            .map(|cut| cut % (associated.len() + 1))
            .collect();
        cuts.sort_unstable();
        let mut pieces = vec![];
        let mut start = 0;
        for cut in cuts.into_iter().chain([associated.len()]) {
            pieces.push(&associated[start..cut]);
            start = cut;
        }
        pieces
    }

    /// Verifies: the property's cutting gives the pieces it says, pieces of
    /// nothing among them, and every byte once. Technique: example-based.
    /// Oracle: the pieces written out by hand.
    #[test]
    fn associated_data_is_cut_where_the_cuts_fall_with_empty_pieces_between() {
        assert_eq!(pieces(b"abcd", &[]), [&b"abcd"[..]]);
        assert_eq!(pieces(b"abcd", &[1, 3]), [&b"a"[..], b"bc", b"d"]);
        assert_eq!(pieces(b"abcd", &[0, 2, 2]), [&b""[..], b"ab", b"", b"cd"]);
        assert_eq!(pieces(b"ab", &[7]), [&b"a"[..], b"b"], "7 mod 3");
        assert_eq!(pieces(b"", &[5, 9]), [&b""[..], b"", b""]);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: an AEAD's associated data is one string, however it is
        /// handed over -- in one update, or in up to five, pieces of
        /// nothing among them -- for every AEAD of one string the binding
        /// reaches (CVE-2026-88823: OpenSSL before 3.5.10 took a piece of
        /// nothing for AES-GCM-SIV as a reset of what came before it).
        /// AES-SIV is not among them: each of its updates is a string of
        /// its own (RFC 5297's S2V over a vector), which NTS's tests hold
        /// against RFC 5297's appendix A.2. Technique: property. Oracle:
        /// the AEAD's definition -- its associated data a string, not a
        /// sequence of calls.
        #[test]
        fn associated_data_in_pieces_seals_as_the_whole_of_it(
            associated in vec(any::<u8>(), 0..64),
            plain in vec(any::<u8>(), 0..64),
            cuts in vec(any::<usize>(), 0..5),
        ) {
            let pieces = pieces(&associated, &cuts);
            for name in [c"ChaCha20-Poly1305", c"AES-256-GCM-SIV", c"AES-256-GCM"] {
                let cipher = Cipher::fetch(name).expect("the AEAD");
                let whole = sealed(&mut ready(&cipher, true), &[&associated], &plain);
                let parts = sealed(&mut ready(&cipher, true), &pieces, &plain);
                prop_assert_eq!(&parts, &whole, "{:?} in {} pieces", name, pieces.len());
            }
        }
    }
}

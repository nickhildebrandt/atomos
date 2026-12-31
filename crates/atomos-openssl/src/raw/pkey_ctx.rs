// SPDX-License-Identifier: Apache-2.0

//! Follows `openssl`: `src/pkey_ctx.rs`; ML-KEM's encapsulation and
//! decapsulation, RSA-OAEP's encryption of a TPM credential's seed, and
//! the checked setter of one parameter.
//!
//! The context of an operation with an asymmetric key (`EVP_PKEY_CTX`):
//! key generation, the verification of a signature over a digest already
//! computed (`verify`), and the key encapsulation and decapsulation of a
//! KEM such as ML-KEM, which atomos added (`encapsulate`, `decapsulate`);
//! the nonce an ECDSA signature takes ([`NonceType`]), which a
//! [`crate::sign::Signer`] sets on its context; crate-private, the
//! encryption to an RSA key under OAEP that
//! [`crate::tpm_credential::encrypt_seed`] alone reaches; and the one way
//! the crate sets a parameter an operation may not know, refused rather
//! than dropped (`set_param`).
//!
//! Every buffer OpenSSL writes is checked against the length OpenSSL
//! itself asks for before it is handed over, so that a short one is
//! refused here whether or not the algorithm's provider bounds its writes
//! by the length it is given.

use core::ffi::c_uint;
use std::ffi::CStr;
use std::fmt;
use std::ptr;

use crate::error::{ErrorStack, Refusal};
use crate::hash::MessageDigest;
use crate::ossl_param::OsslParamArrayRef;
use crate::pkey::{HasPrivate, HasPublic, Id, PKey, PKeyRef, Private};
use crate::raw::foreign::{ForeignType, ForeignTypeRef, generic_foreign_type_and_impl_send_sync};
use crate::raw::sys as ffi;
use crate::{cvt, cvt_p};

/// How ECDSA chooses the nonce k of a signature (the parameter
/// `nonce-type`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct NonceType(c_uint);

impl NonceType {
    /// RFC 6979's deterministic k, derived from the key and the message:
    /// the same signature for the same key and message, and no random
    /// number generator that can fail it.
    pub const DETERMINISTIC_K: NonceType = NonceType(1);

    /// The value OpenSSL's parameter takes.
    pub(crate) fn as_raw(self) -> c_uint {
        self.0
    }
}

impl fmt::Debug for NonceType {
    /// The name the crate gives the value (`NonceType::DETERMINISTIC_K`), or the
    /// number OpenSSL gives one the crate names not.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::DETERMINISTIC_K => f.write_str("NonceType::DETERMINISTIC_K"),
            Self(other) => f.debug_tuple("NonceType").field(&other).finish(),
        }
    }
}

generic_foreign_type_and_impl_send_sync! {
    type CType = ffi::EVP_PKEY_CTX;
    fn drop = ffi::EVP_PKEY_CTX_free;

    /// The context of an operation with an asymmetric key, owned.
    pub struct PkeyCtx<T>;
    /// The context of an operation with an asymmetric key, borrowed.
    pub struct PkeyCtxRef<T>;
}

impl<T> fmt::Debug for PkeyCtxRef<T> {
    /// The type's name alone; nothing of the key the context holds.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PkeyCtx").finish_non_exhaustive()
    }
}

impl<T> fmt::Debug for PkeyCtx<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

/// The parameter `name`, held in `params`, set on the key's context
/// `context` (`EVP_PKEY_CTX_settable_params`, `OSSL_PARAM_locate_const`,
/// `EVP_PKEY_CTX_set_params`). OpenSSL ignores a parameter the key's
/// scheme does not know and answers success (`OSSL_PARAM(3)`); the crate asks
/// the operation's settable parameters first, so that a parameter is either
/// set or refused, never dropped: the one way the crate sets a parameter
/// an operation may not know -- a signer's and a verifier's, and an
/// encryption's label ([`PkeyCtxRef::set_param`]).
///
/// # Safety
///
/// `context` is a live key context -- a signer's or a verifier's, or one
/// this module owns --, reached through its `&mut`.
// SAFETY: OS-3: the caller's contract: a live context, used by one caller.
pub(crate) unsafe fn set_param(
    context: *mut ffi::EVP_PKEY_CTX,
    name: &'static CStr,
    params: &OsslParamArrayRef,
) -> Result<(), ErrorStack> {
    // SAFETY: OS-3: the caller's contract. OpenSSL answers the operation's
    // own constant list, which lives as long as its provider, or null for
    // an operation that takes no parameter.
    let settable = unsafe { ffi::EVP_PKEY_CTX_settable_params(context) };
    let known = !settable.is_null() && {
        // SAFETY: OS-3: the list is live, as above, and ends in OpenSSL's
        // own end marker. OS-7: the name is a C string.
        let found = unsafe { ffi::OSSL_PARAM_locate_const(settable, name.as_ptr()) };
        !found.is_null()
    };
    if !known {
        // An operation of no parameters may queue why; the answer is the
        // refusal.
        drop(ErrorStack::get());
        return Err(ErrorStack::refused(Refusal::Unsettable(
            name.to_str().unwrap_or("a parameter"),
        )));
    }
    // SAFETY: OS-3: the caller's contract; the parameters are live for the
    // call, and OpenSSL copies what it keeps of them.
    cvt(unsafe { ffi::EVP_PKEY_CTX_set_params(context, params.as_ptr()) })?;
    Ok(())
}

impl<T> PkeyCtx<T> {
    /// `EVP_PKEY_CTX_new()` (`openssl/evp.h`): a context for an operation with
    /// `pkey`, which takes a reference of its own to the key.
    ///
    /// # Errors
    ///
    /// If OpenSSL cannot make the context.
    #[doc(alias = "EVP_PKEY_CTX_new")]
    #[inline]
    pub fn new(pkey: &PKeyRef<T>) -> Result<Self, ErrorStack> {
        // SAFETY: OS-3: the key is live for the call, and the context takes
        // a reference of its own to it. OS-4: the pointer is checked for
        // null.
        let made = cvt_p(unsafe { ffi::EVP_PKEY_CTX_new(pkey.as_ptr(), ptr::null_mut()) })?;
        // SAFETY: OS-4, OS-5: `new` hands its one reference over, owned once.
        Ok(unsafe { PkeyCtx::from_ptr(made) })
    }
}

impl PkeyCtx<()> {
    /// A context for an operation of `id`'s kind without a key, such as
    /// generating one (`EVP_PKEY_CTX_new_id`).
    ///
    /// # Errors
    ///
    /// If OpenSSL knows no such kind.
    #[inline]
    pub(crate) fn new_id(id: Id) -> Result<Self, ErrorStack> {
        crate::init();
        // SAFETY: OS-2: initialised above. OS-4: the pointer is checked for
        // null.
        let made = cvt_p(unsafe { ffi::EVP_PKEY_CTX_new_id(id.as_raw(), ptr::null_mut()) })?;
        // SAFETY: OS-4, OS-5: `new` hands its one reference over, owned once.
        Ok(unsafe { PkeyCtx::from_ptr(made) })
    }
}

impl<T> PkeyCtxRef<T>
where
    T: HasPublic,
{
    /// `EVP_PKEY_encapsulate_init()` (`openssl/evp.h`): prepares the context to
    /// encapsulate a secret to its public key.
    ///
    /// # Errors
    ///
    /// If the key's algorithm is no KEM, or needs an operation set first.
    #[doc(alias = "EVP_PKEY_encapsulate_init")]
    #[inline]
    pub fn encapsulate_init(&mut self) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the context is live and reached through `&mut`; no
        // parameters are passed.
        cvt(unsafe { ffi::EVP_PKEY_encapsulate_init(self.as_ptr(), ptr::null()) })?;
        Ok(())
    }

    /// `EVP_PKEY_encapsulate()` (`openssl/evp.h`): makes a shared secret and
    /// encapsulates it to the public key.
    ///
    /// With `out` set to `(wrapped_key, secret)`, the encapsulated key is
    /// written to `wrapped_key` and the shared secret to `secret`, and the
    /// lengths written are returned in that order. With `out` `None`, the
    /// lengths each buffer needs are returned instead.
    ///
    /// # Errors
    ///
    /// If either buffer is shorter than OpenSSL asks for, the context was
    /// not prepared, or OpenSSL cannot encapsulate.
    #[doc(alias = "EVP_PKEY_encapsulate")]
    pub fn encapsulate(
        &mut self,
        out: Option<(&mut [u8], &mut [u8])>,
    ) -> Result<(usize, usize), ErrorStack> {
        let (mut wrapped_length, mut secret_length) = (0, 0);
        // SAFETY: OS-3: the context is live and reached through `&mut`.
        // OS-6: null buffers ask for the two lengths alone, which OpenSSL
        // writes to the two locals.
        cvt(unsafe {
            ffi::EVP_PKEY_encapsulate(
                self.as_ptr(),
                ptr::null_mut(),
                &raw mut wrapped_length,
                ptr::null_mut(),
                &raw mut secret_length,
            )
        })?;
        let Some((wrapped_key, secret)) = out else {
            return Ok((wrapped_length, secret_length));
        };
        if wrapped_key.len() < wrapped_length || secret.len() < secret_length {
            return Err(ErrorStack::refused(Refusal::ShortBuffer(
                "an encapsulation's output buffer is shorter than OpenSSL asks for",
            )));
        }
        let (mut wrapped_length, mut secret_length) = (wrapped_key.len(), secret.len());
        // SAFETY: OS-3: as above. OS-6: each buffer is passed with its own
        // length, at least the length OpenSSL asked for above, and OpenSSL
        // writes back what it wrote.
        cvt(unsafe {
            ffi::EVP_PKEY_encapsulate(
                self.as_ptr(),
                wrapped_key.as_mut_ptr(),
                &raw mut wrapped_length,
                secret.as_mut_ptr(),
                &raw mut secret_length,
            )
        })?;
        Ok((wrapped_length, secret_length))
    }
}

impl<T> PkeyCtxRef<T>
where
    T: HasPrivate,
{
    /// `EVP_PKEY_decapsulate_init()` (`openssl/evp.h`): prepares the context to
    /// decapsulate a secret with its private key.
    ///
    /// # Errors
    ///
    /// If the key's algorithm is no KEM, or needs an operation set first.
    #[doc(alias = "EVP_PKEY_decapsulate_init")]
    #[inline]
    pub fn decapsulate_init(&mut self) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the context is live and reached through `&mut`; no
        // parameters are passed.
        cvt(unsafe { ffi::EVP_PKEY_decapsulate_init(self.as_ptr(), ptr::null()) })?;
        Ok(())
    }

    /// `EVP_PKEY_decapsulate()` (`openssl/evp.h`): recovers the shared secret
    /// of the encapsulated key `wrapped_key` with the private key, writing it
    /// to `secret` and returning its length; with `secret` `None`, the length
    /// the buffer needs is returned instead.
    ///
    /// A KEM with implicit rejection, such as ML-KEM, answers an altered
    /// encapsulated key with a pseudorandom secret rather than an error.
    ///
    /// # Errors
    ///
    /// If `secret` is shorter than OpenSSL asks for, `wrapped_key` is not
    /// of the algorithm's length, or the context was not prepared.
    #[doc(alias = "EVP_PKEY_decapsulate")]
    pub fn decapsulate(
        &mut self,
        wrapped_key: &[u8],
        secret: Option<&mut [u8]>,
    ) -> Result<usize, ErrorStack> {
        let mut needed = 0;
        // SAFETY: OS-3: the context is live and reached through `&mut`.
        // OS-6: a null buffer asks for the secret's length alone, which
        // OpenSSL writes to `needed`; it reads `wrapped_key.len()` bytes,
        // the slice's own length.
        cvt(unsafe {
            ffi::EVP_PKEY_decapsulate(
                self.as_ptr(),
                ptr::null_mut(),
                &raw mut needed,
                wrapped_key.as_ptr(),
                wrapped_key.len(),
            )
        })?;
        let Some(secret) = secret else {
            return Ok(needed);
        };
        if secret.len() < needed {
            return Err(ErrorStack::refused(Refusal::ShortBuffer(
                "a decapsulation's output buffer is shorter than OpenSSL asks for",
            )));
        }
        let mut written = secret.len();
        // SAFETY: OS-3: as above. OS-6: the buffer is passed with its own
        // length, at least the length OpenSSL asked for above, and OpenSSL
        // writes back what it wrote; it reads `wrapped_key.len()` bytes.
        cvt(unsafe {
            ffi::EVP_PKEY_decapsulate(
                self.as_ptr(),
                secret.as_mut_ptr(),
                &raw mut written,
                wrapped_key.as_ptr(),
                wrapped_key.len(),
            )
        })?;
        Ok(written)
    }
}

impl<T> PkeyCtxRef<T>
where
    T: HasPublic,
{
    /// `EVP_PKEY_encrypt_init()` (`openssl/evp.h`): prepares the context to
    /// encrypt to its public key. Crate-private: the one encryption the
    /// binding offers is TPM 2.0's seed for an RSA storage key
    /// ([`crate::tpm_credential::encrypt_seed`]), RSA-OAEP set on the
    /// context by [`Self::set_rsa_oaep`] before anything is encrypted.
    ///
    /// # Errors
    ///
    /// If the key's algorithm encrypts nothing.
    pub(crate) fn encrypt_init(&mut self) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the context is live and reached through `&mut`.
        cvt(unsafe { ffi::EVP_PKEY_encrypt_init(self.as_ptr()) })?;
        Ok(())
    }

    /// `EVP_PKEY_CTX_set_rsa_padding()`, `EVP_PKEY_CTX_set_rsa_oaep_md()` and
    /// `EVP_PKEY_CTX_set_rsa_mgf1_md()` (`openssl/rsa.h`): sets RSAES-OAEP
    /// (RFC 8017, section 7.1) on a context prepared to encrypt, its digest
    /// and its mask's MGF1 digest both `digest`.
    ///
    /// # Errors
    ///
    /// If the context's key is no RSA key, or was not prepared to encrypt.
    pub(crate) fn set_rsa_oaep(&mut self, digest: MessageDigest) -> Result<(), ErrorStack> {
        let digest = digest.as_ptr()?;
        // SAFETY: OS-3: the context is live and reached through `&mut`; the
        // padding is OpenSSL's own constant.
        cvt(unsafe {
            ffi::EVP_PKEY_CTX_set_rsa_padding(self.as_ptr(), ffi::RSA_PKCS1_OAEP_PADDING)
        })?;
        // SAFETY: OS-3: as above; the digest is fetched once for the program
        // and lives as long as it, and is only read during the call: OpenSSL
        // 3 keeps its name, not the object.
        cvt(unsafe { ffi::EVP_PKEY_CTX_set_rsa_oaep_md(self.as_ptr(), digest) })?;
        // SAFETY: OS-3: as above.
        cvt(unsafe { ffi::EVP_PKEY_CTX_set_rsa_mgf1_md(self.as_ptr(), digest) })?;
        Ok(())
    }

    /// `EVP_PKEY_encrypt()` (`openssl/evp.h`): `plain` encrypted to the
    /// context's public key, as the context was set to encrypt: asked first
    /// for the ciphertext's length, then written into a buffer of that
    /// length, cut to what OpenSSL wrote.
    ///
    /// # Errors
    ///
    /// If the context was not prepared to encrypt, or `plain` is longer than
    /// its padding allows.
    pub(crate) fn encrypt(&mut self, plain: &[u8]) -> Result<Vec<u8>, ErrorStack> {
        let mut needed = 0;
        // SAFETY: OS-3: the context is live and reached through `&mut`.
        // OS-6: a null buffer asks for the ciphertext's length alone, which
        // OpenSSL writes to `needed`; it reads `plain.len()` bytes, the
        // slice's own length.
        cvt(unsafe {
            ffi::EVP_PKEY_encrypt(
                self.as_ptr(),
                ptr::null_mut(),
                &raw mut needed,
                plain.as_ptr(),
                plain.len(),
            )
        })?;
        let mut out = vec![0; needed];
        let mut written = out.len();
        // SAFETY: OS-3: as above. OS-6: the buffer is passed with its own
        // length, the length OpenSSL asked for above, and OpenSSL writes
        // back what it wrote; it reads `plain.len()` bytes.
        cvt(unsafe {
            ffi::EVP_PKEY_encrypt(
                self.as_ptr(),
                out.as_mut_ptr(),
                &raw mut written,
                plain.as_ptr(),
                plain.len(),
            )
        })?;
        out.truncate(written);
        Ok(out)
    }

    /// Prepares the context to verify a signature over a digest with its
    /// public key (`EVP_PKEY_verify_init`).
    ///
    /// # Errors
    ///
    /// If the key's algorithm cannot verify.
    #[inline]
    pub fn verify_init(&mut self) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the context is live and reached through `&mut`.
        cvt(unsafe { ffi::EVP_PKEY_verify_init(self.as_ptr()) })?;
        Ok(())
    }

    /// Sets the digest the signature names, whose digest [`Self::verify`]
    /// is handed (`EVP_PKEY_CTX_set_signature_md`): for RSA's PKCS #1
    /// v1.5, the algorithm its `DigestInfo` says.
    ///
    /// # Errors
    ///
    /// If the context was not prepared, or its key takes no such digest.
    #[inline]
    pub fn set_signature_md(&mut self, digest: MessageDigest) -> Result<(), ErrorStack> {
        let digest = digest.as_ptr()?;
        // SAFETY: OS-3: the context is live and reached through `&mut`; the
        // digest is fetched once for the program and lives as long as it,
        // and is only read during the call.
        cvt(unsafe { ffi::EVP_PKEY_CTX_set_signature_md(self.as_ptr(), digest) })?;
        Ok(())
    }

    /// Whether `signature` is the key's over `digest`, the digest already
    /// computed (`EVP_PKEY_verify`). An RSA key's context verifies PKCS #1
    /// v1.5, its padding unless another is set (`EVP_PKEY_CTX_set_rsa_padding(3)`).
    ///
    /// # Errors
    ///
    /// If OpenSSL could not judge it: a context not prepared. A signature
    /// that does not hold -- of another length or value -- is `false`.
    pub fn verify(&mut self, digest: &[u8], signature: &[u8]) -> Result<bool, ErrorStack> {
        // SAFETY: OS-3: the context is live and reached through `&mut`.
        // OS-6: OpenSSL reads `signature` and `digest` as their lengths.
        let answer = unsafe {
            ffi::EVP_PKEY_verify(
                self.as_ptr(),
                signature.as_ptr(),
                signature.len(),
                digest.as_ptr(),
                digest.len(),
            )
        };
        crate::sign::verified(answer)
    }
}

impl<T> PkeyCtxRef<T> {
    /// Sets the parameters `params` on the context
    /// (`EVP_PKEY_CTX_set_params`): a key generation's curve or size.
    ///
    /// # Errors
    ///
    /// If the context's operation takes none of them, or refuses a value.
    pub(crate) fn set_params(&mut self, params: &OsslParamArrayRef) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the context is live and reached through `&mut`; the
        // parameters are live for the call, and OpenSSL copies what it
        // keeps of them.
        cvt(unsafe { ffi::EVP_PKEY_CTX_set_params(self.as_ptr(), params.as_ptr()) })?;
        Ok(())
    }

    /// The parameter `name`, held in `params`, set on the context as
    /// [`set_param`] sets it: set, or refused where the operation does not
    /// take it, never dropped.
    ///
    /// # Errors
    ///
    /// [`Refusal::Unsettable`] where the operation takes no such
    /// parameter; OpenSSL's error where it refuses its value.
    pub(crate) fn set_param(
        &mut self,
        name: &'static CStr,
        params: &OsslParamArrayRef,
    ) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the context is live and reached through `&mut`.
        unsafe { set_param(self.as_ptr(), name, params) }
    }

    /// Prepares the context to generate a key (`EVP_PKEY_keygen_init`).
    ///
    /// # Errors
    ///
    /// If the context's kind cannot generate a key.
    #[inline]
    pub(crate) fn keygen_init(&mut self) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the context is live and reached through `&mut`.
        cvt(unsafe { ffi::EVP_PKEY_keygen_init(self.as_ptr()) })?;
        Ok(())
    }

    /// Generates a key pair (`EVP_PKEY_keygen`).
    ///
    /// # Errors
    ///
    /// If the context was not prepared, or OpenSSL cannot generate the key.
    #[inline]
    pub(crate) fn keygen(&mut self) -> Result<PKey<Private>, ErrorStack> {
        let mut key = ptr::null_mut();
        // SAFETY: OS-3: the context is live and reached through `&mut`;
        // OpenSSL writes the key it made to `key`.
        cvt(unsafe { ffi::EVP_PKEY_keygen(self.as_ptr(), &raw mut key) })?;
        // SAFETY: OS-4: the pointer is checked for null, and `keygen` hands
        // its one reference over.
        Ok(unsafe { PKey::from_ptr(cvt_p(key)?) })
    }
}

#[cfg(test)]
mod tests {
    use super::PkeyCtx;
    use crate::ec::EcGroup;
    use crate::hash::{MessageDigest, hash};
    use crate::nid::Nid;
    use crate::pkey::{HasPublic, Id, KeyType, PKey};
    use crate::sign::Signer;

    /// draft-ietf-hpke-pq-05, appendix A.3 (ML-KEM-1024): the 64-byte seed
    /// (skRm).
    const KNOWN_SEED: &str = "73a9ffe155d39edcc023b11171ad6cf541ff85eff68c33b521ba25cbb1b7079bf848b63f5b8ca53f809255b51f1bef24b342d706a77cb460981e16b2ce737552";

    /// The encapsulation key (pkRm) of [`KNOWN_SEED`].
    const KNOWN_PUBLIC: &str = concat!(
        "aa0a1b451a9aa747370a94ba416aa977c5bac5b19def1a59f1e9182564b1b8d4",
        "c761d30c598415ca200f30c2638d8635e4e8b67df03e207c2dcb2048e01590f5",
        "da7fff8c5d6657c32f5c2cc5e6b807e647a50b252817c9063bc542282cc1fb6f",
        "400b2382e7b39407c5234b6ea2319828348dd1a8b92f506f67eb686726138781",
        "337573b6ae878133b7c8548c307656c817f529d8f068f031c70b044ce1a09d3f",
        "8c8caec215dc3a68ad805617d11aff61c9a2d1632b4b7fdb8b67f37a2814e997",
        "4490b307b3ad3ccc9fbd3c577d9c147cbb69ea55c604f67895e2921f8b75d3b7",
        "1e7126032acac6d2e5cbdad32587b6a99f9b12df949822e6392394a9761cc1be",
        "d0155bf28338e50c8cfaa1f0115f4c5384f6e8c46885588fc79cff4430fe745d",
        "4b74c1bf85cde60236e3b0b87dabac96677ca6c0cb7372bcf39708d5c1aff382",
        "35829b67d6d51eaaf36bcfc4c82980ca024a0495d8c3fd5a8ada25a3f7b33e78",
        "fb86701b710fd0b39f4b9b5649a654d719e5a96d63ca306e3862ccb52937a3bc",
        "1cf8079a996a27ba34bd9c54cc9b99fd504f758abb3ca519c6521095b8964c47",
        "8063a2a5e668c88eac1feda35ae0865b1cd83bc7d1513bb21188b7c81d71cac1",
        "048756680fe15493c79c5b3de8563698cc900a30833793a46a7237623cb70b15",
        "1024855c69ac2124ce426c8375a0874c6718b554875608935124a90357c277a6",
        "c4bc487266066bb0d7a7e76b5d3142a6c2aa8ce6da7540794eceb9329da1244e",
        "8b9fbfa0303ea9511d9c9a5ce39bd3c6358e4914d5a96a1c6bb47e7916b2c711",
        "4078c003d939e4a22118c7626d995b5455c6cb07ad59275e024944d599c81764",
        "8ad0852625525a34fc1343325ebd286cfd2bcfd856cea2078415c49e485abb3b",
        "f8bbde7a93bcdb0a8ab84f4712370f71bc1f80c89fb9c548613ae9b267ade1c5",
        "0915c3b6d9a464a6387ce71e2f268bae278e264acdc8f8ced1d85047aa2ee05a",
        "0c530117e1e06ff75624eae953938a7bac13698bfc0139eb930ff799bad7abab",
        "d85b74babcd6d05212b55db227339694cb72258bc365860d56bae2e21c5c8862",
        "86e9a10f747d9345b9ba25cc741a742dbc1dd1193eea58ab08496f1a8bac7520",
        "c5ad109ff3b8380f764c0ed84008e54cc56c96a32187f6ba972fab323100b851",
        "e0586427223b67b4ec32011b33053bd1ab7d515b3ff02cef9c8994411085abc0",
        "7d4b43c16147f15877703598d5626a85e56e665724d4f62c07590c5354109d30",
        "b46f6b5764fcb45e2630d18b6bc1d767e814ccb215cce3861600d1b17be16cb1",
        "e05b26577ef53c7f1a0c4ea15488fdfc52c5808c9c2854fcf1633f977cd9333f",
        "b97933a9624bfee00872dcaace051c189551a45963d9f20eed23bbcedb37e9b2",
        "9039a294a299795cf416e8990d76f73af6474d157107afe0ac5cbb16a1241fc0",
        "13a7350011b4ba70d9ac50c644b479f23e81ac986bacbd462b980f7a17c8426d",
        "d16a8a1f6289221255a8437a1280bd06b4c8a8f1b566c13a5841abc6aab41426",
        "4932ba7d56f94e8970570d8586ff6c7754822c0a0c21cd2b190a8a3ce6294346",
        "a430757b40361833628b603a9c331165c8c7c55a45ab8b57118c885c93eed7b7",
        "fc8736ddd0a10f8a0d1d4b1d3f4bb41b09c67269493b03ae004917a625c4ccd0",
        "64a21a822d45afb4d30b64a888460c37b1fc23082213cf468b10c60280ba9c91",
        "d68cab57433ab6ccb7474f0c0074ce23ac09e28e7795c72f496581878a999097",
        "fe940582b4af1784267bab2af681119dd58ab35ca006c04e7345091cd489a0e4",
        "c42ad1cdd300bc13b395ee3121a9276ca01b6c2382212872729f9b9d10f2a777",
        "8085a22966f44601c72524b8b168e368cb83466f06746c0df330bcfc7019456a",
        "9740802cf6923b508a3326cb53265a4a3b961077884e38c073d29de9c8118941",
        "0467ac6c46f7c38e5142528a945ad9a510115122f519ca937e84e075260a323d",
        "900bb5e321080c264a95543106481cecc0d48275ebdbb4bdb6b5a9794a42d94b",
        "fc5c644fc8a5f3b7bbef1b3ba09a48473b3d2933b61cb474d292764531821fb7",
        "2a0eb72de454577a126ecd4778722c3c55e3b09d860a0941189e680847112b75",
        "9963a1862612ab7236883d177067ae105d6db70d5aa86aa243004121baae8388",
        "30b87c6ec203168987cbe6a9bf8765bc7ec4a51ca64cd7b22cd5a3877dfecc3c",
    );

    /// An encapsulated key (enc) to [`KNOWN_PUBLIC`].
    const KNOWN_WRAPPED: &str = concat!(
        "a9a4421ea715fc52329204452922e20220e14c1488bdc5f5b9e33916ff8c4b46",
        "481b8cad2a8b383f06b629908c71f7f7816afdb03c0a3e97fb58bcddad60cadd",
        "46582c182e4c75c69283f5797efae3b0ba5d0957a8ee460828c53b925d836a16",
        "16e564e0c2df7342400fe16a2efd0d441764328be60229f172d3244102345367",
        "ace697c8332e931b32adbd47ed63854336a5eeb3128a4b555568dfe926206f93",
        "c52285fc036e26a5d55e1e40939f8504877e0eaf2744549e4c6fcc4bf8e85458",
        "dc66294699fb146d0be363b03444ee85cdf57cc373d463097b8015121f91c00b",
        "66fd805d32ff0fb09a5c8c5af225f3c7c4d7fb7c4a39cf75878b16d3107edcd8",
        "0ad10a450b1035b4144f3d662486b9e05f46f001ff8bf98688ceb4987bb0cdd7",
        "5f58e184419c80ef55bc4ec0295fb290119af95d95ba24c0e2d0c371af7ad7a6",
        "e4a34b635dbcb2961571eb64e8087b8a2c16b2a2a4f71e94129bbd11bb4a2678",
        "dcafbd23bb6add7a3473880773f9b92812637b672edd418fb2630fe94d481789",
        "657d90afa4ceb7617ce2732eaba2c6a019b03ab7976e886ef9b50affc46676e5",
        "36575b46dd39fa95e1f6d242914fde952e07c789a6c41b0c53fa3423173bbaeb",
        "a6b578c1ef84d5a49a044c69aa6cdba1a7c1b373f31ca39216c8713469b1f37a",
        "c6436f4ec3e202176f767416b45421eee5c9603b26be09ddcceadc052bbc71f5",
        "f32867627523772be84e62878bf6882b5b3c863e0a79c89a2efb0744ce880ebe",
        "3f5c729baec24ca2c6541cc79f6e32a8163386a99c527233cfe88521467c6c2d",
        "d786f4957834b4b24729235853622579ddb427929676b8e338de6e08b512c3b2",
        "6bab191a3d7ea2f97f6b5c56d5d92df4e922fbfbe16c748b30ff1d2816d7d843",
        "1b79ae3432a9f8d09e9e2577c1c3cf987cfaa17d699716892d4cbd8d5cb4fed6",
        "56d58e1b3f5acdc6cac8afd31dc50bdfc8260c379b6479df9770fe752a9c1a34",
        "c5da2671fec505d2da1dcfd3f2231d20a812908e73709d144717ba761ce5e200",
        "b65af01ac5fb13e86ccc72cdebbac15e0f45ffba10120b844b5c4619ef546d5b",
        "493bdbe4c90947bbd3023126c099cc6c5a916a46cef0ba465c4d4734f2d0a450",
        "4ecc33f674d3e2560d2df0f201acad2988e454be3247aade5b5d7a2ca3059e75",
        "f1b09cb3653aed9139281aa66b21ad3ff8d8c4f331b253078c70173d907e4114",
        "0307b495cdd83de81b12ada65c441a50d834c32ed661a1686f2bbc57736b2b85",
        "9302b545fb2c4214b5cc9b5b85e56c65ae02a1b15e561670019d477639773026",
        "e3d233578f6a61e721cbb60c17a0d4035704b6dceb65c3e4e28772fd94df756b",
        "6a50931224e6d70f51993031fa96770b1d9df23b6fe1e0b6707e08a95f403571",
        "40287586b18f2cebc36544b90a82f086474fd1728f7d102e9f448f27fc632ec1",
        "805e0afe41061ac0501e91b5711e0431a856490ef6b2ce206d51d40dfcb2c632",
        "0aabf4904b9a58220b70bcc99b6a990a56398560dd0bb78aa84bf45e43e0ee4b",
        "3e03c5ab31608ead929df2e9fff6a4ff9e9f863592c471ab12d944ed3eb4ea10",
        "d80efc7ca22294b54bccc059f04170bdbd6d0a74f2366c0d26b97f0c508b3bbb",
        "913ce024b1bd3a5c6ec5f0643d2cab3cf78055334bd67e065564830a42c75590",
        "bdb5484fe758902ab79192255c250567b761bec6c6605fccaf50aec508103ea0",
        "28065c34a799b208654a4b5260a4ff2ba8100c39ee128eef57ffbe36e009e530",
        "fcf215176184f956d875eca94390fa1b3b264d4ce4d1dc0bc042596e4da23073",
        "a4a6fa4bcd2d95380ceca4b4411a5d3726f3e41e5c8c0792ca5b378414e3044d",
        "f8fe7074245a610c59c8a741a110a54807d172504ba9a0c078a88c33f610f7ac",
        "28e6ca0399fa8dd0a11c4c3bedf6ac81172dd7f6ee5dc6aeb9aaba4f48e0ffd6",
        "04df818f06c09734a546f69661e9d0d544c7e4477dd644aa6ba9a243e5f6c941",
        "405a83216b2cb76e1e58cfc7566bafb11de4025cc40b7c24e0439c6ed791bc79",
        "4b996e7f0473da9a542ff4aa68c14f224400588b6e4337db6a78558a89ac54f9",
        "3d2cc076fd15547f1f7618d738c63217e7453d861a7141019f75cd7ec5a6c0c8",
        "b690290ea3d2b61d142cd4803a3cd36b3b0d0b4ba545a454e23c14c723e7f21b",
        "c1e9d2b571ecdcd21a463a8a793e3013e211a404d414070a1aa635c35e8c8b87",
    );

    /// The shared secret [`KNOWN_WRAPPED`] carries.
    const KNOWN_SECRET: &str = "ef4fb9e654c1f7cfe66da7f2d0ed39429067dfdf3b65723ae941221177f55552";

    /// `NID_hkdf` (OpenSSL's `obj_mac.h`): a kind a context is made for
    /// that derives, and generates no key.
    const HKDF: Id = Id::from_raw(1036);

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: relation.
    #[test]
    fn a_secret_encapsulated_to_an_ml_kem_key_is_decapsulated_by_its_holder() {
        let key = PKey::private_key_from_seed(KeyType::ML_KEM_1024, &[7; 64]).expect("ML-KEM");
        let public = PKey::public_key_from_raw_bytes_ex(
            KeyType::ML_KEM_1024,
            &key.raw_public_key().expect("raw"),
        )
        .expect("the public key");

        let mut context = PkeyCtx::new(&public).expect("a context");
        context.encapsulate_init().expect("prepared");
        assert_eq!(context.encapsulate(None).expect("lengths"), (1568, 32));
        let (mut wrapped, mut secret) = (vec![0; 1568], [0; 32]);
        assert_eq!(
            context
                .encapsulate(Some((&mut wrapped, &mut secret)))
                .expect("encapsulated"),
            (1568, 32)
        );

        let mut context = PkeyCtx::new(&key).expect("a context");
        context.decapsulate_init().expect("prepared");
        assert_eq!(context.decapsulate(&wrapped, None).expect("length"), 32);
        let mut recovered = [0; 32];
        assert_eq!(
            context
                .decapsulate(&wrapped, Some(&mut recovered))
                .expect("decapsulated"),
            32
        );
        assert_eq!(recovered, secret);

        // Implicit rejection: an altered encapsulated key yields another
        // secret, not an error.
        let mut altered = wrapped.clone();
        altered[0] ^= 1;
        let mut rejected = [0; 32];
        context
            .decapsulate(&altered, Some(&mut rejected))
            .expect("a secret");
        assert_ne!(rejected, secret);

        // An encapsulated key of the wrong length is an error.
        assert!(
            context
                .decapsulate(&wrapped[..100], Some(&mut [0; 32]))
                .is_err()
        );
    }

    /// Checks that a context of the ML-KEM-1024 key `key` refuses an
    /// encapsulation into buffers one byte too short, each a prefix of a
    /// longer one, and writes nothing past them.
    fn refuses_short_encapsulation_buffers<T: HasPublic>(key: &PKey<T>) {
        let mut context = PkeyCtx::new(key).expect("a context");
        context.encapsulate_init().expect("prepared");
        let (mut wrapped, mut secret) = ([0xaa_u8; 1568], [0xaa_u8; 32]);
        assert!(
            context
                .encapsulate(Some((&mut wrapped[..1567], &mut secret)))
                .is_err()
        );
        assert!(
            context
                .encapsulate(Some((&mut wrapped, &mut secret[..31])))
                .is_err()
        );
        assert!(wrapped.iter().chain(&secret).all(|byte| *byte == 0xaa));
    }

    /// Verifies: OS-6, REQ-CRYPTO-275. Technique: boundary. Oracle: specification.
    #[test]
    fn a_buffer_shorter_than_openssl_asks_for_is_refused_and_not_written_past() {
        let key = PKey::private_key_from_seed(KeyType::ML_KEM_1024, &[9; 64]).expect("ML-KEM");
        let public = PKey::public_key_from_raw_bytes_ex(
            KeyType::ML_KEM_1024,
            &key.raw_public_key().expect("raw"),
        )
        .expect("the public key");
        refuses_short_encapsulation_buffers(&public);
        refuses_short_encapsulation_buffers(&key);

        let mut context = PkeyCtx::new(&key).expect("a context");
        context.encapsulate_init().expect("prepared");
        // Each short buffer is a prefix of a longer one, so that a write
        // past its end shows in the bytes after it.
        let (mut wrapped, mut secret) = ([0xaa_u8; 1568], [0xaa_u8; 32]);
        let refused = context
            .encapsulate(Some((&mut wrapped[..1567], &mut secret)))
            .expect_err("a short encapsulated key");
        assert_eq!(
            refused.errors()[0].data(),
            Some("an encapsulation's output buffer is shorter than OpenSSL asks for")
        );
        assert!(
            context
                .encapsulate(Some((&mut wrapped, &mut secret[..31])))
                .is_err()
        );
        assert_eq!(wrapped[1567], 0xaa);
        assert_eq!(secret[31], 0xaa);
        assert!(wrapped.iter().chain(&secret).all(|byte| *byte == 0xaa));

        let (made, _) = context
            .encapsulate(Some((&mut wrapped, &mut secret)))
            .expect("the context is still usable");
        assert_eq!(made, 1568);
        context.decapsulate_init().expect("prepared");
        let mut recovered = [0xaa_u8; 32];
        let refused = context
            .decapsulate(&wrapped, Some(&mut recovered[..31]))
            .expect_err("a short secret");
        assert_eq!(
            refused.errors()[0].data(),
            Some("a decapsulation's output buffer is shorter than OpenSSL asks for")
        );
        assert_eq!(recovered, [0xaa; 32]);
        context
            .decapsulate(&wrapped, Some(&mut recovered))
            .expect("decapsulated");
        assert_eq!(recovered, secret);
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    #[test]
    fn the_ml_kem_1024_known_answer_of_the_hpke_draft_is_decapsulated() {
        let seed = atomos_hexadecimal::decode::<Vec<u8>>(KNOWN_SEED).expect("hex");
        let wrapped = atomos_hexadecimal::decode::<Vec<u8>>(KNOWN_WRAPPED).expect("hex");
        let key = PKey::private_key_from_seed(KeyType::ML_KEM_1024, &seed).expect("ML-KEM");
        assert_eq!(
            key.raw_public_key().expect("raw"),
            atomos_hexadecimal::decode::<Vec<u8>>(KNOWN_PUBLIC).expect("hex")
        );
        let mut context = PkeyCtx::new(&key).expect("a context");
        context.decapsulate_init().expect("prepared");
        let mut secret = [0; 32];
        assert_eq!(
            context
                .decapsulate(&wrapped, Some(&mut secret))
                .expect("decapsulated"),
            32
        );
        assert_eq!(atomos_hexadecimal::encode(secret), KNOWN_SECRET);
    }

    /// Verifies: REQ-CRYPTO-268, OS-6. Technique: fault-injection. Oracle: specification.
    #[test]
    fn an_encapsulation_openssl_refuses_after_giving_its_lengths_is_an_error() {
        // An RSA key whose public exponent is its modulus: RSASVE gives the
        // lengths, and its RSA operation refuses the exponent.
        let modulus = PKey::generate_rsa(2048)
            .expect("a key")
            .rsa_modulus()
            .expect("n");
        let key = PKey::public_key_from_rsa_components(&modulus, &modulus).expect("a public key");
        let mut context = PkeyCtx::new(&key).expect("a context");
        context.encapsulate_init().expect("prepared");
        assert_eq!(context.encapsulate(None).expect("lengths"), (256, 256));
        let (mut wrapped, mut secret) = ([0; 256], [0; 256]);
        assert!(
            context
                .encapsulate(Some((&mut wrapped, &mut secret)))
                .is_err()
        );
    }

    /// Verifies: REQ-CRYPTO-273. Technique: partition. Oracle: specification.
    #[test]
    fn a_key_of_no_kem_cannot_be_prepared_to_encapsulate_or_decapsulate() {
        let key = PKey::generate_ed25519().expect("Ed25519");
        let mut context = PkeyCtx::new(&key).expect("a context");
        assert!(context.encapsulate_init().is_err());
        assert!(context.decapsulate_init().is_err());
        assert!(context.encapsulate(None).is_err());
        assert!(context.decapsulate(&[0; 32], None).is_err());
        let public =
            PKey::public_key_from_raw_bytes(&key.raw_public_key().expect("raw"), Id::ED25519)
                .expect("the public key");
        let mut context = PkeyCtx::new(&public).expect("a context");
        assert!(context.encapsulate(None).is_err());
    }

    /// Verifies: REQ-CRYPTO-268. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_key_is_generated_only_by_a_prepared_context_of_a_kind_that_can() {
        let mut context = PkeyCtx::new_id(Id::ED25519).expect("a context");
        assert!(context.keygen().is_err(), "not prepared");
        context.keygen_init().expect("prepared");
        assert_eq!(context.keygen().expect("a key").id(), Id::ED25519);

        let mut context = PkeyCtx::new_id(HKDF).expect("a context");
        assert!(context.keygen_init().is_err());
        assert!(PkeyCtx::new_id(Id::from_raw(0)).is_err());
    }

    /// Technique: known signature and breakers. Oracle: OpenSSL's own
    /// signer, `RSASSA-PKCS1-v1_5` over SHA-256 of the message, whose
    /// digest the context is handed.
    #[test]
    fn an_rsa_signature_over_a_digest_holds_for_that_digest_and_algorithm_alone() {
        let private = PKey::generate_rsa(2048).expect("RSA");
        let public =
            PKey::public_key_from_der(&private.public_key_to_der().expect("DER")).expect("public");
        let mut signer = Signer::new(MessageDigest::sha256(), &private).expect("a signer");
        signer.update(b"a message").expect("fed");
        let signature = signer.sign_to_vec().expect("signed");
        let digest = hash(MessageDigest::sha256(), b"a message").expect("a digest");
        let verifies = |algorithm: MessageDigest, digest: &[u8], signature: &[u8]| {
            let mut context = PkeyCtx::new(&public).expect("a context");
            context.verify_init().expect("prepared");
            context.set_signature_md(algorithm).expect("named");
            context.verify(digest, signature)
        };
        assert!(verifies(MessageDigest::sha256(), &digest, &signature).expect("judged"));
        let other = hash(MessageDigest::sha256(), b"another").expect("a digest");
        assert!(!verifies(MessageDigest::sha256(), &other, &signature).expect("judged"));
        let mut changed = signature.clone();
        changed[100] ^= 1;
        assert!(!verifies(MessageDigest::sha256(), &digest, &changed).expect("judged"));
        // The same 32 bytes said to be another algorithm's digest: its
        // DigestInfo is not the one signed.
        assert!(!verifies(MessageDigest::sha512(), &digest, &signature).unwrap_or(false));
    }

    #[test]
    fn a_context_verifies_only_prepared_and_of_a_key_that_can() {
        let key = PKey::generate_rsa(2048).expect("RSA");
        let mut context = PkeyCtx::new(&key).expect("a context");
        assert!(context.verify(&[0; 32], &[0; 256]).is_err(), "not prepared");
        assert!(
            context.set_signature_md(MessageDigest::sha256()).is_err(),
            "not prepared"
        );
        let agreement = PKey::generate_x25519().expect("X25519");
        let mut context = PkeyCtx::new(&agreement).expect("a context");
        assert!(context.verify_init().is_err(), "X25519 signs nothing");
    }

    /// Verifies: REQ-CRYPTO-274. Technique: partition. Oracle: specification.
    #[test]
    fn debug_shows_nothing_of_the_key() {
        let key = PKey::hmac(b"a secret").expect("HMAC");
        let context = PkeyCtx::new(&key).expect("a context");
        assert_eq!(format!("{context:?}"), "PkeyCtx { .. }");
    }

    /// Verifies: REQ-CRYPTO-275. Technique: partition. Oracle: specification.
    #[test]
    fn a_nonce_type_shows_its_name() {
        assert_eq!(
            format!("{:?}", super::NonceType::DETERMINISTIC_K),
            "NonceType::DETERMINISTIC_K"
        );
        assert_eq!(format!("{:?}", super::NonceType(0)), "NonceType(0)");
    }

    /// Verifies: REQ-TPM-26. Technique: partition. Oracle: specification
    /// (`EVP_PKEY_encrypt(3)`: a context encrypts once it was prepared by
    /// `EVP_PKEY_encrypt_init`, for a key that encrypts).
    ///
    /// The crate's encryption refuses at each step a context not ready for
    /// it -- a key that encrypts nothing (P-256), OAEP set on a context not
    /// prepared to encrypt, OAEP of no digest, an encryption of a context
    /// never prepared -- and a context prepared and set encrypts to the
    /// modulus's length.
    #[test]
    fn an_encryption_is_refused_at_each_step_its_context_is_not_ready_for() {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256");
        let p256 = PKey::generate_ec(&group).expect("a key");
        let mut context = PkeyCtx::new(&p256).expect("a context");
        assert!(context.encrypt_init().is_err(), "P-256 encrypts nothing");
        let rsa = PKey::generate_rsa(2048).expect("a key");
        let mut unprepared = PkeyCtx::new(&rsa).expect("a context");
        assert!(unprepared.set_rsa_oaep(MessageDigest::sha256()).is_err());
        assert!(unprepared.encrypt(&[1; 32]).is_err(), "never prepared");
        let mut prepared = PkeyCtx::new(&rsa).expect("a context");
        prepared.encrypt_init().expect("prepared");
        assert!(prepared.set_rsa_oaep(MessageDigest::null()).is_err());
        prepared
            .set_rsa_oaep(MessageDigest::sha256())
            .expect("OAEP of SHA-256");
        assert_eq!(prepared.encrypt(&[1; 32]).expect("encrypted").len(), 256);
    }
}

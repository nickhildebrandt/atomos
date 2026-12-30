// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! Asymmetric keys and MAC keys: OpenSSL's `EVP_PKEY`.
//!
//! A [`PKey`] is one key of any algorithm OpenSSL knows -- RSA, an elliptic
//! curve key, Ed25519 and Ed448, X25519, ML-KEM, an HMAC key -- and its type
//! parameter says which parts of it the key holds: [`Params`] (a group's or
//! a domain's parameters alone), [`Public`] (the public part) or [`Private`]
//! (the private part, and the public part with it). A function that needs a
//! part is reached only through the trait that says it is there
//! ([`HasParams`], [`HasPublic`], [`HasPrivate`]), so that a public key is
//! never asked for its private part.
//!
//! # Example
//!
//! An RSA key of 2048 bits, its public half written as PEM:
//!
//! ```rust
//! use atomos_openssl::pkey::PKey;
//! use atomos_openssl::rsa::Rsa;
//!
//! # fn main() -> Result<(), atomos_openssl::error::ErrorStack> {
//! let key = PKey::from_rsa(Rsa::generate(2048)?)?;
//! let pem = key.public_key_to_pem()?;
//! assert!(pem.starts_with(b"-----BEGIN PUBLIC KEY-----"));
//! # Ok(()) }
//! ```

use std::ffi::CStr;
use std::fmt;
use std::ptr;

use libc::c_int;

use crate::bio::MemBio;
use crate::ec::EcKey;
use crate::error::ErrorStack;
use crate::ossl_param::{OsslParamArray, OsslParamBuilder};
use crate::pkey_ctx::PkeyCtx;
use crate::raw::foreign::{ForeignType, ForeignTypeRef, generic_foreign_type_and_impl_send_sync};
use crate::raw::macros::{
    from_der, from_pem, private_key_from_pem, private_key_to_pem, to_der, to_pem,
};
use crate::raw::sys as ffi;
use crate::rsa::Rsa;
use crate::util::check_up_ref;
use crate::{LenType, cvt, cvt_p};

/// The tag of a key that holds parameters alone (a group's or a domain's),
/// no public or private part.
#[derive(Debug)]
pub enum Params {}

/// The tag of a key that holds its public part.
#[derive(Debug)]
pub enum Public {}

/// The tag of a key that holds its private part, and the public part with it.
#[derive(Debug)]
pub enum Private {}

/// The kind of a key, as OpenSSL numbers it (`EVP_PKEY_get_id`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Id(c_int);

impl Id {
    /// An RSA key.
    pub const RSA: Id = Id(ffi::EVP_PKEY_RSA);
    /// An RSA key restricted to RSASSA-PSS (RFC 4055, `id-RSASSA-PSS`),
    /// named where a key someone else signed with is read.
    pub const RSA_PSS: Id = Id(ffi::EVP_PKEY_RSA_PSS);
    /// A MAC key of HMAC.
    pub const HMAC: Id = Id(ffi::EVP_PKEY_HMAC);
    /// An elliptic curve key over a Weierstrass curve (ECDSA, ECDH).
    pub const EC: Id = Id(ffi::EVP_PKEY_EC);
    /// An Ed25519 key (RFC 8032).
    pub const ED25519: Id = Id(ffi::EVP_PKEY_ED25519);
    /// An Ed448 key (RFC 8032).
    pub const ED448: Id = Id(ffi::EVP_PKEY_ED448);
    /// An X25519 key (RFC 7748).
    pub const X25519: Id = Id(ffi::EVP_PKEY_X25519);

    /// The kind OpenSSL numbers `value`.
    #[must_use]
    pub const fn from_raw(value: c_int) -> Id {
        Id(value)
    }

    /// OpenSSL's number of the kind.
    #[must_use]
    pub fn as_raw(self) -> c_int {
        self.0
    }
}

/// The name of a key algorithm that OpenSSL 3 knows only by name, from a
/// provider, and that has no [`Id`]: `EVP_PKEY_get_id` answers -1 for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyType(&'static CStr);

impl KeyType {
    /// ML-KEM-1024, the key encapsulation mechanism of FIPS 203.
    pub const ML_KEM_1024: KeyType = KeyType(c"ML-KEM-1024");

    /// ML-DSA-87, the signature of FIPS 204 at its highest category: the
    /// post-quantum half of atomos's composite signature (RFC 10073).
    pub const ML_DSA_87: KeyType = KeyType(c"ML-DSA-87");

    /// The algorithm's name, as OpenSSL's providers spell it.
    pub(crate) fn as_cstr(self) -> &'static CStr {
        self.0
    }
}

/// A key's tag that says the key holds parameters.
///
/// # Safety
///
/// A key whose tag implements the trait holds its parameters: the safe layer
/// hands such a key to OpenSSL functions that read them.
// SAFETY: OS-11: the trait is the promise a tag makes about a key's parts,
// so an implementation must be one that holds.
pub unsafe trait HasParams {}

// SAFETY: OS-11: a key that holds its public part holds the parameters it
// is a key of.
unsafe impl<T> HasParams for T where T: HasPublic {}

/// A key's tag that says the key holds its public part.
///
/// # Safety
///
/// A key whose tag implements the trait holds its public part: the safe
/// layer hands such a key to OpenSSL functions that read it.
// SAFETY: OS-11: the trait is the promise a tag makes about a key's parts,
// so an implementation must be one that holds.
pub unsafe trait HasPublic {}

// SAFETY: OS-11: a key is tagged `Public` only by a function that read or
// made its public part (a SubjectPublicKeyInfo, raw public bytes, a
// certificate's key).
unsafe impl HasPublic for Public {}

// SAFETY: OS-11: a key that holds its private part holds its public part
// with it, which OpenSSL derives from the private one.
unsafe impl<T> HasPublic for T where T: HasPrivate {}

/// A key's tag that says the key holds its private part.
///
/// # Safety
///
/// A key whose tag implements the trait holds its private part: the safe
/// layer hands such a key to OpenSSL functions that read it (signing,
/// writing a PKCS#8 structure).
// SAFETY: OS-11: the trait is the promise a tag makes about a key's parts,
// so an implementation must be one that holds.
pub unsafe trait HasPrivate {}

// SAFETY: OS-11: a key is tagged `Private` only by a function that read or
// made its private part (generation, a PKCS#8 structure, raw private
// bytes, a seed).
unsafe impl HasPrivate for Private {}

generic_foreign_type_and_impl_send_sync! {
    type CType = ffi::EVP_PKEY;
    fn drop = ffi::EVP_PKEY_free;

    /// A key, owned: one reference to OpenSSL's `EVP_PKEY`.
    pub struct PKey<T>;
    /// A key, borrowed.
    pub struct PKeyRef<T>;
}

impl<T> ToOwned for PKeyRef<T> {
    type Owned = PKey<T>;

    fn to_owned(&self) -> PKey<T> {
        // SAFETY: OS-3: `self` is a live key for the call. OS-5: the
        // reference `EVP_PKEY_up_ref` takes is checked (an overflow of the
        // count aborts) before the second owner is made, which gives that
        // reference back when it is dropped.
        check_up_ref(unsafe { ffi::EVP_PKEY_up_ref(self.as_ptr()) });
        // SAFETY: OS-5: the reference taken above is the new owner's, which
        // gives it back when it is dropped.
        unsafe { PKey::from_ptr(self.as_ptr()) }
    }
}

impl<T> PKeyRef<T> {
    /// The key's RSA key, a further reference to it (`EVP_PKEY_get1_RSA`).
    ///
    /// # Errors
    ///
    /// If the key is not an RSA key.
    pub fn rsa(&self) -> Result<Rsa<T>, ErrorStack> {
        // SAFETY: OS-3: `self` is a live key for the call. OS-4: the
        // pointer is checked for null, and `get1` hands a reference over,
        // which the owner gives back.
        let rsa = cvt_p(unsafe { ffi::EVP_PKEY_get1_RSA(self.as_ptr()) })?;
        // SAFETY: OS-4, OS-5: the call hands its one reference over, owned
        // once here.
        Ok(unsafe { Rsa::from_ptr(rsa) })
    }

    /// The key's elliptic curve key, a further reference to it
    /// (`EVP_PKEY_get1_EC_KEY`).
    ///
    /// # Errors
    ///
    /// If the key is not an elliptic curve key.
    pub fn ec_key(&self) -> Result<EcKey<T>, ErrorStack> {
        // SAFETY: OS-3: `self` is a live key for the call. OS-4: the
        // pointer is checked for null, and `get1` hands a reference over,
        // which the owner gives back.
        let ec_key = cvt_p(unsafe { ffi::EVP_PKEY_get1_EC_KEY(self.as_ptr()) })?;
        // SAFETY: OS-4, OS-5: the call hands its one reference over, owned
        // once here.
        Ok(unsafe { EcKey::from_ptr(ec_key) })
    }

    /// The key's kind.
    ///
    /// A key that OpenSSL 3 knows from a provider alone, such as ML-KEM,
    /// has no number, and its kind is -1.
    #[must_use]
    pub fn id(&self) -> Id {
        // SAFETY: OS-3: `self` is a live key for the call.
        Id::from_raw(unsafe { ffi::EVP_PKEY_id(self.as_ptr()) })
    }
}

impl<T> PKeyRef<T>
where
    T: HasPublic,
{
    to_pem! {
        /// The public key as a PEM-encoded `SubjectPublicKeyInfo` structure,
        /// under the header `-----BEGIN PUBLIC KEY-----`.
        ///
        /// # Errors
        ///
        /// If OpenSSL cannot encode the key.
        public_key_to_pem,
        ffi::PEM_write_bio_PUBKEY
    }

    to_der! {
        /// The public key as a DER-encoded `SubjectPublicKeyInfo` structure.
        ///
        /// # Errors
        ///
        /// If OpenSSL cannot encode the key.
        public_key_to_der,
        ffi::i2d_PUBKEY
    }

    /// The key's size in bits: the modulus's of an RSA key, the group
    /// order's of an elliptic curve key.
    #[must_use]
    pub fn bits(&self) -> u32 {
        // SAFETY: OS-3: `self` is a live key for the call.
        let bits = unsafe { ffi::EVP_PKEY_bits(self.as_ptr()) };
        // `EVP_PKEY_get_bits` answers 0 for a key without a size, never less.
        u32::try_from(bits).unwrap_or(0)
    }

    /// Whether `other` has the same public part as this key
    /// (`EVP_PKEY_eq`).
    pub fn public_eq<U>(&self, other: &PKeyRef<U>) -> bool
    where
        U: HasPublic,
    {
        // SAFETY: OS-3: both keys are live for the call.
        let equal = unsafe { ffi::EVP_PKEY_cmp(self.as_ptr(), other.as_ptr()) } == 1;
        // OpenSSL queues an error where the keys are of different kinds;
        // the answer is "not equal", so the queue is emptied.
        drop(ErrorStack::get());
        equal
    }

    /// The public key's raw bytes, for a kind that has them: X25519,
    /// Ed25519, X448, Ed448, ML-KEM.
    ///
    /// # Errors
    ///
    /// If the key's kind has no raw public form.
    pub fn raw_public_key(&self) -> Result<Vec<u8>, ErrorStack> {
        let mut length = 0;
        // SAFETY: OS-3: `self` is a live key for the call. OS-6: a null
        // buffer asks for the length alone, which OpenSSL writes to `length`.
        cvt(unsafe {
            ffi::EVP_PKEY_get_raw_public_key(self.as_ptr(), ptr::null_mut(), &raw mut length)
        })?;
        let mut bytes = vec![0; length];
        // SAFETY: OS-3: as above. OS-6: the buffer is `length` bytes, the
        // length OpenSSL asked for, and it writes back what it wrote.
        cvt(unsafe {
            ffi::EVP_PKEY_get_raw_public_key(self.as_ptr(), bytes.as_mut_ptr(), &raw mut length)
        })?;
        bytes.truncate(length);
        Ok(bytes)
    }
}

impl<T> PKeyRef<T>
where
    T: HasPrivate,
{
    private_key_to_pem! {
        /// The private key as a PEM-encoded PKCS#8 `PrivateKeyInfo` structure,
        /// under the header `-----BEGIN PRIVATE KEY-----`.
        ///
        /// # Errors
        ///
        /// If OpenSSL cannot encode the key.
        private_key_to_pem_pkcs8,
        /// The private key as a PEM-encoded PKCS#8 `EncryptedPrivateKeyInfo`
        /// structure, encrypted under `passphrase` with `cipher`, under the
        /// header `-----BEGIN ENCRYPTED PRIVATE KEY-----`.
        ///
        /// # Errors
        ///
        /// If `passphrase` is longer than a C `int` counts, or OpenSSL
        /// cannot encode or encrypt the key.
        private_key_to_pem_pkcs8_passphrase,
        ffi::PEM_write_bio_PKCS8PrivateKey
    }

    /// The private key as PEM in its kind's traditional structure, which
    /// names the kind in its header: SEC 1's `ECPrivateKey` with its
    /// curve named, under `-----BEGIN EC PRIVATE KEY-----`, for an EC key
    /// (`PEM_write_bio_PrivateKey_traditional`). What a reader that takes
    /// no PKCS#8 reads.
    ///
    /// # Errors
    ///
    /// If the key's kind has no traditional structure, or OpenSSL cannot
    /// encode the key.
    pub fn private_key_to_pem_traditional(&self) -> Result<Vec<u8>, ErrorStack> {
        let bio = MemBio::new()?;
        // SAFETY: OS-3: `bio` and the key `self` borrows live for the call.
        // With no cipher, no passphrase and no callback (all null, the
        // passphrase's length unset), OpenSSL writes the key as it is into
        // the memory BIO, which grows as it is written: no buffer of ours is
        // written (OS-6 does not arise).
        unsafe {
            cvt(ffi::PEM_write_bio_PrivateKey_traditional(
                bio.as_ptr(),
                self.as_ptr(),
                ptr::null(),
                ptr::null(),
                -1,
                None,
                ptr::null_mut(),
            ))?;
        }
        Ok(bio.bytes().to_owned())
    }

    /// The private key's raw bytes, for a kind that has them: HMAC,
    /// X25519, Ed25519, X448, Ed448.
    ///
    /// # Errors
    ///
    /// If the key's kind has no raw private form.
    pub fn raw_private_key(&self) -> Result<Vec<u8>, ErrorStack> {
        let mut length = 0;
        // SAFETY: OS-3: `self` is a live key for the call. OS-6: a null
        // buffer asks for the length alone, which OpenSSL writes to `length`.
        cvt(unsafe {
            ffi::EVP_PKEY_get_raw_private_key(self.as_ptr(), ptr::null_mut(), &raw mut length)
        })?;
        let mut bytes = vec![0; length];
        // SAFETY: OS-3: as above. OS-6: the buffer is `length` bytes, the
        // length OpenSSL asked for, and it writes back what it wrote.
        cvt(unsafe {
            ffi::EVP_PKEY_get_raw_private_key(self.as_ptr(), bytes.as_mut_ptr(), &raw mut length)
        })?;
        bytes.truncate(length);
        Ok(bytes)
    }

    /// The private key as an unencrypted DER-encoded PKCS#8
    /// `PrivateKeyInfo` structure.
    ///
    /// # Errors
    ///
    /// If OpenSSL cannot encode the key.
    pub fn private_key_to_pkcs8(&self) -> Result<Vec<u8>, ErrorStack> {
        let bio = MemBio::new()?;
        // SAFETY: OS-3: the memory BIO and the key are live for the call;
        // null cipher, passphrase and callback ask for no encryption.
        cvt(unsafe {
            ffi::i2d_PKCS8PrivateKey_bio(
                bio.as_ptr(),
                self.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                0,
                None,
                ptr::null_mut(),
            )
        })?;
        Ok(bio.bytes().to_owned())
    }
}

impl<T> fmt::Debug for PKeyRef<T> {
    /// The key's kind alone; nothing of the key itself.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let algorithm = match self.id() {
            Id::RSA => "RSA",
            Id::HMAC => "HMAC",
            Id::EC => "EC",
            Id::ED25519 => "Ed25519",
            Id::ED448 => "Ed448",
            Id::X25519 => "X25519",
            _ => "unknown",
        };
        f.debug_struct("PKey")
            .field("algorithm", &algorithm)
            .finish_non_exhaustive()
    }
}

impl<T> fmt::Debug for PKey<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

impl<T> Clone for PKey<T> {
    fn clone(&self) -> PKey<T> {
        PKeyRef::to_owned(self)
    }
}

impl<T> PKey<T> {
    /// A key that holds `rsa`, taking a further reference to it
    /// (`EVP_PKEY_set1_RSA`).
    ///
    /// # Errors
    ///
    /// If OpenSSL cannot make the key.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the key is made of the RSA key, whose owner the caller hands in and which ends here"
    )]
    pub fn from_rsa(rsa: Rsa<T>) -> Result<PKey<T>, ErrorStack> {
        crate::init();
        // SAFETY: OS-2: initialised above. OS-4: the pointer is checked for
        // null.
        let made = cvt_p(unsafe { ffi::EVP_PKEY_new() })?;
        // SAFETY: OS-4, OS-5: `EVP_PKEY_new` hands its one reference over,
        // owned once here.
        let key = unsafe { PKey::from_ptr(made) };
        // SAFETY: OS-3: both objects are live for the call; `set1` takes a
        // reference of its own to the RSA key, so `rsa` still frees its own.
        cvt(unsafe { ffi::EVP_PKEY_set1_RSA(key.as_ptr(), rsa.as_ptr()) })?;
        Ok(key)
    }

    /// A key that holds `ec_key`, taking a further reference to it
    /// (`EVP_PKEY_set1_EC_KEY`).
    ///
    /// # Errors
    ///
    /// If OpenSSL cannot make the key.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the key is made of the EC key, whose owner the caller hands in and which ends here"
    )]
    pub fn from_ec_key(ec_key: EcKey<T>) -> Result<PKey<T>, ErrorStack> {
        crate::init();
        // SAFETY: OS-2: initialised above. OS-4: the pointer is checked for
        // null.
        let made = cvt_p(unsafe { ffi::EVP_PKEY_new() })?;
        // SAFETY: OS-4, OS-5: `EVP_PKEY_new` hands its one reference over,
        // owned once here.
        let key = unsafe { PKey::from_ptr(made) };
        // SAFETY: OS-3: both objects are live for the call; `set1` takes a
        // reference of its own to the EC key, so `ec_key` still frees its own.
        cvt(unsafe { ffi::EVP_PKEY_set1_EC_KEY(key.as_ptr(), ec_key.as_ptr()) })?;
        Ok(key)
    }
}

impl PKey<Private> {
    /// An HMAC key of the bytes `key`; [`crate::sign::Signer`] computes
    /// its MACs.
    ///
    /// # Errors
    ///
    /// If `key` is longer than a C `int` counts, or OpenSSL cannot make
    /// the key.
    pub fn hmac(key: &[u8]) -> Result<PKey<Private>, ErrorStack> {
        let length = LenType::try_from(key.len())
            .map_err(|_| ErrorStack::internal_error("an HMAC key longer than OpenSSL counts"))?;
        crate::init();
        // SAFETY: OS-2: initialised above. OS-6: OpenSSL copies `length`
        // bytes, the slice's own length. OS-4: the pointer is checked for
        // null, and `new` hands its one reference over.
        let made = cvt_p(unsafe {
            ffi::EVP_PKEY_new_mac_key(ffi::EVP_PKEY_HMAC, ptr::null_mut(), key.as_ptr(), length)
        })?;
        // SAFETY: OS-4, OS-5: the call hands its one reference over, owned
        // once here.
        Ok(unsafe { PKey::from_ptr(made) })
    }

    /// A new key of `id`'s kind, made by OpenSSL's key generation.
    fn generate(id: Id) -> Result<PKey<Private>, ErrorStack> {
        let mut context = PkeyCtx::new_id(id)?;
        context.keygen_init()?;
        context.keygen()
    }

    /// A new X25519 key; [`PKey::private_key_from_raw_bytes`] reads one.
    ///
    /// # Errors
    ///
    /// If OpenSSL cannot make the key.
    ///
    /// # Examples
    ///
    /// ```
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use atomos_openssl::derive::Deriver;
    /// use atomos_openssl::pkey::{Id, PKey};
    ///
    /// let peer = PKey::public_key_from_raw_bytes(
    ///     &PKey::generate_x25519()?.raw_public_key()?,
    ///     Id::X25519,
    /// )?;
    /// let key = PKey::generate_x25519()?;
    /// let mut deriver = Deriver::new(&key)?;
    /// deriver.set_peer(&peer)?;
    /// assert_eq!(deriver.derive(&mut [0; 32])?, 32);
    /// # Ok(()) }
    /// ```
    pub fn generate_x25519() -> Result<PKey<Private>, ErrorStack> {
        PKey::generate(Id::X25519)
    }

    /// A new Ed25519 key; [`PKey::private_key_from_raw_bytes`] reads one.
    ///
    /// # Errors
    ///
    /// If OpenSSL cannot make the key.
    ///
    /// # Examples
    ///
    /// ```
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use atomos_openssl::pkey::PKey;
    /// use atomos_openssl::sign::Signer;
    ///
    /// let key = PKey::generate_ed25519()?;
    /// let mut signer = Signer::new_without_digest(&key)?;
    /// assert_eq!(signer.sign_oneshot_to_vec(b"a message")?.len(), 64);
    /// # Ok(()) }
    /// ```
    pub fn generate_ed25519() -> Result<PKey<Private>, ErrorStack> {
        PKey::generate(Id::ED25519)
    }

    private_key_from_pem! {
        /// The private key of a PEM-encoded structure: PKCS#8, or the
        /// traditional one of its kind (`-----BEGIN EC PRIVATE KEY-----`).
        ///
        /// # Errors
        ///
        /// If `pem` is not such a structure, or it is encrypted.
        private_key_from_pem,

        /// The private key of a PEM-encoded structure that may be encrypted
        /// under `passphrase`.
        ///
        /// # Errors
        ///
        /// If `pem` is not such a structure, `passphrase` is longer than
        /// the buffer OpenSSL reads a passphrase into (`PEM_BUFSIZE`, 1024
        /// bytes), or it does not decrypt the key.
        private_key_from_pem_passphrase,

        /// The private key of a PEM-encoded structure that may be
        /// encrypted, its passphrase asked of `callback`, which writes it
        /// into the buffer it is given and answers its length.
        ///
        /// # Errors
        ///
        /// If `pem` is not such a structure, or the passphrase the callback
        /// gives does not decrypt it.
        private_key_from_pem_callback,
        PKey<Private>,
        ffi::PEM_read_bio_PrivateKey
    }

    /// The private key of the raw bytes `bytes`, of `key_type`'s kind: HMAC,
    /// X25519, Ed25519, X448, Ed448.
    ///
    /// # Errors
    ///
    /// If the kind has no raw private form, or `bytes` is not of its length.
    pub fn private_key_from_raw_bytes(
        bytes: &[u8],
        key_type: Id,
    ) -> Result<PKey<Private>, ErrorStack> {
        crate::init();
        // SAFETY: OS-2: initialised above. OS-6: OpenSSL reads `bytes.len()`
        // bytes, the slice's own length. OS-4: the pointer is checked for
        // null, and `new` hands its one reference over.
        let made = cvt_p(unsafe {
            ffi::EVP_PKEY_new_raw_private_key(
                key_type.as_raw(),
                ptr::null_mut(),
                bytes.as_ptr(),
                bytes.len(),
            )
        })?;
        // SAFETY: OS-4, OS-5: the call hands its one reference over, owned
        // once here.
        Ok(unsafe { PKey::from_ptr(made) })
    }

    /// The key pair an algorithm derives from `seed` (`EVP_PKEY_fromdata`
    /// with the one parameter `seed`): ML-KEM's of 64 bytes, ML-DSA's of
    /// 32, from the default library context's providers.
    ///
    /// # Errors
    ///
    /// If the algorithm takes no seed, or the seed is not of its length.
    pub fn private_key_from_seed(
        key_type: KeyType,
        seed: &[u8],
    ) -> Result<PKey<Private>, ErrorStack> {
        let mut builder = OsslParamBuilder::new()?;
        builder.add_octet_string(c"seed", seed)?;
        let params = builder.finish()?;
        from_data(key_type.as_cstr(), ffi::EVP_PKEY_KEYPAIR, &params)
    }
}

/// The key of the algorithm `name` made of `params` (`EVP_PKEY_fromdata`),
/// of the parts `selection` names -- `EVP_PKEY_KEYPAIR`,
/// `EVP_PKEY_PUBLIC_KEY` or `EVP_PKEY_KEY_PARAMETERS` --, from the default
/// library context's providers. `T` is what the parts are (OS-11): the
/// caller names the selection that holds them.
pub(crate) fn from_data<T>(
    name: &CStr,
    selection: c_int,
    params: &OsslParamArray,
) -> Result<PKey<T>, ErrorStack> {
    crate::init();
    // SAFETY: OS-2: initialised above; null library context and property
    // query ask for the defaults. OS-7: the name is a C string. OS-4: the
    // pointer is checked for null and owned at once, so that it is freed on
    // every path.
    let made_context = cvt_p(unsafe {
        ffi::EVP_PKEY_CTX_new_from_name(ptr::null_mut(), name.as_ptr(), ptr::null())
    })?;
    // SAFETY: OS-4, OS-5: the context's one reference, owned at once, so
    // that it is freed on every path.
    let context = unsafe { PkeyCtx::<()>::from_ptr(made_context) };
    // SAFETY: OS-3: the context is live, owned above.
    cvt(unsafe { ffi::EVP_PKEY_fromdata_init(context.as_ptr()) })?;
    let mut made: *mut ffi::EVP_PKEY = ptr::null_mut();
    // SAFETY: OS-3: the context and the parameters are live for the call;
    // OpenSSL writes the key it made to `made`.
    cvt(unsafe {
        ffi::EVP_PKEY_fromdata(context.as_ptr(), &raw mut made, selection, params.as_ptr())
    })?;
    // SAFETY: OS-4: the pointer is checked for null, and `fromdata` hands
    // its one reference over. OS-11: the caller's selection holds `T`'s
    // parts.
    Ok(unsafe { PKey::from_ptr(cvt_p(made)?) })
}

impl PKey<Public> {
    from_pem! {
        /// The public key of a PEM-encoded `SubjectPublicKeyInfo` structure,
        /// under the header `-----BEGIN PUBLIC KEY-----`.
        ///
        /// # Errors
        ///
        /// If `pem` is not such a structure.
        public_key_from_pem,
        PKey<Public>,
        ffi::PEM_read_bio_PUBKEY
    }

    from_der! {
        /// The public key of a DER-encoded `SubjectPublicKeyInfo` structure.
        ///
        /// # Errors
        ///
        /// If `der` is not such a structure.
        public_key_from_der,
        PKey<Public>,
        ffi::d2i_PUBKEY
    }

    /// The public key of the raw bytes `bytes`, of `key_type`'s kind:
    /// X25519, Ed25519, X448, Ed448.
    ///
    /// # Errors
    ///
    /// If the kind has no raw public form, or `bytes` is not of its length.
    pub fn public_key_from_raw_bytes(
        bytes: &[u8],
        key_type: Id,
    ) -> Result<PKey<Public>, ErrorStack> {
        crate::init();
        // SAFETY: OS-2: initialised above. OS-6: OpenSSL reads `bytes.len()`
        // bytes, the slice's own length. OS-4: the pointer is checked for
        // null, and `new` hands its one reference over.
        let made = cvt_p(unsafe {
            ffi::EVP_PKEY_new_raw_public_key(
                key_type.as_raw(),
                ptr::null_mut(),
                bytes.as_ptr(),
                bytes.len(),
            )
        })?;
        // SAFETY: OS-4, OS-5: the call hands its one reference over, owned
        // once here.
        Ok(unsafe { PKey::from_ptr(made) })
    }

    /// The public key of the raw bytes `bytes`, of the algorithm OpenSSL
    /// knows by name only (ML-KEM, ML-DSA), from the default library
    /// context's providers.
    ///
    /// # Errors
    ///
    /// If the algorithm has no raw public form, or `bytes` is not of its
    /// length.
    pub fn public_key_from_raw_bytes_ex(
        key_type: KeyType,
        bytes: &[u8],
    ) -> Result<PKey<Public>, ErrorStack> {
        crate::init();
        // SAFETY: OS-2: initialised above; null library context and
        // property query ask for the defaults. OS-7: the name is a C string.
        // OS-6: OpenSSL reads `bytes.len()` bytes, the slice's own length.
        // OS-4: the pointer is checked for null, and `new` hands its one
        // reference over.
        let made = cvt_p(unsafe {
            ffi::EVP_PKEY_new_raw_public_key_ex(
                ptr::null_mut(),
                key_type.as_cstr().as_ptr(),
                ptr::null(),
                bytes.as_ptr(),
                bytes.len(),
            )
        })?;
        // SAFETY: OS-4, OS-5: the call hands its one reference over, owned
        // once here.
        Ok(unsafe { PKey::from_ptr(made) })
    }
}

#[cfg(test)]
mod tests {
    use super::{Id, KeyType, PKey, Private, Public};
    use crate::ec::{EcGroup, EcKey};
    use crate::error::Error;
    use crate::nid::Nid;
    use crate::rsa::Rsa;
    use crate::symm::Cipher;

    /// A P-256 key, made anew.
    fn p256() -> PKey<Private> {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256");
        PKey::from_ec_key(EcKey::generate(&group).expect("a key")).expect("a PKey")
    }

    /// An RSA key of 2048 bits, made anew.
    fn rsa() -> PKey<Private> {
        PKey::from_rsa(Rsa::generate(2048).expect("a key")).expect("a PKey")
    }

    #[test]
    fn an_rsa_key_yields_its_rsa_key_and_no_ec_key() {
        let key = rsa();
        assert_eq!(key.id(), Id::RSA);
        assert_eq!(key.bits(), 2048);
        assert_eq!(key.rsa().expect("the RSA key").modulus().num_bits(), 2048);
        assert!(key.ec_key().is_err());
    }

    #[test]
    fn an_ec_key_yields_its_ec_key_and_no_rsa_key() {
        let key = p256();
        assert_eq!(key.id(), Id::EC);
        assert_eq!(key.bits(), 256);
        let group = key.ec_key().expect("the EC key");
        assert_eq!(group.group().curve_name(), Some(Nid::X9_62_PRIME256V1));
        assert!(key.rsa().is_err());
    }

    #[test]
    fn an_hmac_key_has_raw_private_bytes_and_no_raw_public_ones() {
        let bytes = [0x5a; 32];
        let key = PKey::hmac(&bytes).expect("an HMAC key");
        assert_eq!(key.id(), Id::HMAC);
        assert!(key.raw_public_key().is_err());
        assert_eq!(key.raw_private_key().expect("its bytes"), bytes);
    }

    #[test]
    fn an_hmac_key_longer_than_a_c_int_is_refused_before_openssl_reads_it() {
        // Zeroed and never touched: the pages are mapped, not filled.
        let long = vec![0u8; usize::try_from(libc::c_int::MAX).expect("fits") + 1];
        let refused = PKey::hmac(&long).expect_err("refused");
        assert_eq!(
            refused.errors()[0].data(),
            Some("an HMAC key longer than OpenSSL counts")
        );
    }

    #[test]
    fn a_key_without_raw_forms_refuses_both() {
        let key = rsa();
        assert!(key.raw_public_key().is_err());
        assert!(key.raw_private_key().is_err());
    }

    #[test]
    fn raw_ed25519_and_x25519_keys_read_back_as_themselves() {
        let signing = PKey::generate_ed25519().expect("Ed25519");
        let seed = signing.raw_private_key().expect("the seed");
        assert_eq!(seed.len(), 32);
        let again = PKey::private_key_from_raw_bytes(&seed, Id::ED25519).expect("read");
        assert!(again.public_eq(&signing));
        let public =
            PKey::public_key_from_raw_bytes(&signing.raw_public_key().expect("raw"), Id::ED25519)
                .expect("read");
        assert!(public.public_eq(&signing));

        let agreeing = PKey::generate_x25519().expect("X25519");
        assert_eq!(agreeing.id(), Id::X25519);
        assert_eq!(agreeing.raw_public_key().expect("raw").len(), 32);
    }

    #[test]
    fn raw_bytes_of_the_wrong_length_or_kind_are_refused() {
        assert!(PKey::private_key_from_raw_bytes(&[0; 31], Id::ED25519).is_err());
        assert!(PKey::private_key_from_raw_bytes(&[0; 32], Id::RSA).is_err());
        assert!(PKey::public_key_from_raw_bytes(&[0; 33], Id::X25519).is_err());
        assert!(PKey::public_key_from_raw_bytes_ex(KeyType::ML_KEM_1024, &[0; 100]).is_err());
    }

    #[test]
    fn a_seed_is_refused_by_an_algorithm_without_one_and_at_the_wrong_length() {
        assert!(PKey::private_key_from_seed(KeyType(c"RSA"), &[0; 64]).is_err());
        assert!(PKey::private_key_from_seed(KeyType(c"NO-SUCH"), &[0; 64]).is_err());
        assert!(PKey::private_key_from_seed(KeyType::ML_KEM_1024, &[0; 63]).is_err());
    }

    #[test]
    fn keys_of_different_kinds_are_unequal_and_leave_no_error_queued() {
        assert!(!rsa().public_eq(&p256()));
        assert!(Error::get().is_none());
    }

    #[test]
    fn a_clone_is_a_second_reference_to_the_same_key() {
        let key = PKey::generate_ed25519().expect("Ed25519");
        let clone = key.clone();
        drop(key);
        assert_eq!(clone.id(), Id::ED25519);
        assert_eq!(clone.raw_private_key().expect("raw").len(), 32);
    }

    #[test]
    fn debug_names_the_kind_and_nothing_of_the_key() {
        let ed448 = PKey::private_key_from_raw_bytes(&[7; 57], Id::ED448).expect("Ed448");
        let ml_kem = PKey::private_key_from_seed(KeyType::ML_KEM_1024, &[7; 64]).expect("ML-KEM");
        let hmac = PKey::hmac(b"a secret").expect("HMAC");
        let shown = [
            format!("{:?}", rsa()),
            format!("{hmac:?}"),
            format!("{:?}", p256()),
            format!("{:?}", PKey::generate_ed25519().expect("Ed25519")),
            format!("{ed448:?}"),
            format!("{:?}", PKey::generate_x25519().expect("X25519")),
            format!("{ml_kem:?}"),
        ];
        let names = ["RSA", "HMAC", "EC", "Ed25519", "Ed448", "X25519", "unknown"];
        for (shown, name) in shown.iter().zip(names) {
            assert_eq!(*shown, format!("PKey {{ algorithm: {name:?}, .. }}"));
        }
        assert!(!format!("{hmac:?}").contains("secret"));
    }

    #[test]
    fn an_ec_key_is_written_in_sec_1_s_form_with_its_curve_and_reads_back() {
        let key = p256();
        let pem = key.private_key_to_pem_traditional().expect("PEM");
        assert!(pem.starts_with(b"-----BEGIN EC PRIVATE KEY-----"));
        let read = PKey::private_key_from_pem(&pem).expect("read");
        assert!(read.public_eq(&key));
        let curve = read.ec_key().expect("the EC key").group().curve_name();
        assert_eq!(curve, Some(Nid::X9_62_PRIME256V1));
    }

    #[test]
    fn a_private_key_reads_back_from_pkcs8_pem_der_and_encrypted_pem() {
        let key = p256();
        let pem = key.private_key_to_pem_pkcs8().expect("PEM");
        assert!(pem.starts_with(b"-----BEGIN PRIVATE KEY-----"));
        assert!(
            PKey::private_key_from_pem(&pem)
                .expect("read")
                .public_eq(&key)
        );

        let der = key.private_key_to_pkcs8().expect("DER");
        assert_eq!(der[0], 0x30, "a SEQUENCE");

        let encrypted = key
            .private_key_to_pem_pkcs8_passphrase(Cipher::aes_256_cbc(), b"words")
            .expect("encrypted");
        assert!(encrypted.starts_with(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"));
        let read = PKey::private_key_from_pem_passphrase(&encrypted, b"words").expect("read");
        assert!(read.public_eq(&key));
        assert!(PKey::private_key_from_pem_passphrase(&encrypted, b"other").is_err());
        let read = PKey::private_key_from_pem_callback(&encrypted, |buffer| {
            buffer[..5].copy_from_slice(b"words");
            Ok(5)
        })
        .expect("read");
        assert!(read.public_eq(&key));
    }

    #[test]
    fn a_public_key_reads_back_from_pem_and_der() {
        let key = p256();
        let pem = key.public_key_to_pem().expect("PEM");
        assert!(pem.starts_with(b"-----BEGIN PUBLIC KEY-----"));
        let from_pem: PKey<Public> = PKey::public_key_from_pem(&pem).expect("read");
        assert!(from_pem.public_eq(&key));
        let der = key.public_key_to_der().expect("DER");
        let from_der = PKey::public_key_from_der(&der).expect("read");
        assert!(from_der.public_eq(&key));
        assert_eq!(from_der.public_key_to_der().expect("DER"), der);
    }

    #[test]
    fn garbage_is_refused_as_a_key() {
        assert!(PKey::private_key_from_pem(b"-----BEGIN PRIVATE KEY-----\n").is_err());
        assert!(PKey::public_key_from_pem(b"not a key").is_err());
        assert!(PKey::public_key_from_der(&[0x30, 0x03, 0x02, 0x01, 0x01]).is_err());
    }
}

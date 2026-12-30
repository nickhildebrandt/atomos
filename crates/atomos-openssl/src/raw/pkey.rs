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
//!
//! # fn main() -> Result<(), atomos_openssl::error::ErrorStack> {
//! let key = PKey::generate_rsa(2048)?;
//! let pem = key.public_key_to_pem()?;
//! assert!(pem.starts_with(b"-----BEGIN PUBLIC KEY-----"));
//! # Ok(()) }
//! ```

use core::ffi::c_int;
use std::ffi::CStr;
use std::fmt;
use std::ptr;

use crate::bio::MemBio;
use crate::bn::{BigNum, BigNumContext, BigNumRef};
use crate::ec::{EcGroup, EcGroupRef, EcPoint, EcPointRef, PointConversionForm};
use crate::error::{ErrorStack, Refusal};
use crate::nid::Nid;
use crate::ossl_param::{AsParams, OsslParamBuilder, OsslParams};
use crate::pkey_ctx::PkeyCtx;
use crate::raw::foreign::{ForeignType, ForeignTypeRef, generic_foreign_type_and_impl_send_sync};
use crate::raw::macros::{
    from_der, from_pem, private_key_from_pem, private_key_to_pem, to_der, to_pem,
};
use crate::raw::sys as ffi;
use crate::util::check_up_ref;
use crate::{LenType, cvt, cvt_p};

/// The most bits OpenSSL takes in an RSA modulus
/// (`OPENSSL_RSA_MAX_MODULUS_BITS`, `openssl/rsa.h`): a key beyond it is
/// refused by every operation of OpenSSL's.
const RSA_LARGEST_MODULUS: u32 = 16_384;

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
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Id(c_int);

impl Id {
    /// An RSA key.
    pub const RSA: Id = Id(ffi::EVP_PKEY_RSA);
    /// An RSA key restricted to RSASSA-PSS (RFC 4055, `id-RSASSA-PSS`),
    /// named where a key someone else signed with is read.
    pub const RSA_PSS: Id = Id(ffi::EVP_PKEY_RSA_PSS);
    /// A MAC key of HMAC.
    pub(crate) const HMAC: Id = Id(ffi::EVP_PKEY_HMAC);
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

impl fmt::Debug for Id {
    /// The name the crate gives the value (`Id::RSA`), or the
    /// number OpenSSL gives one the crate names not.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::RSA => f.write_str("Id::RSA"),
            Self::HMAC => f.write_str("Id::HMAC"),
            Self::EC => f.write_str("Id::EC"),
            Self::ED25519 => f.write_str("Id::ED25519"),
            Self::ED448 => f.write_str("Id::ED448"),
            Self::X25519 => f.write_str("Id::X25519"),
            Self(other) => f.debug_tuple("Id").field(&other).finish(),
        }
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
    ///
    /// Its type parameter says which parts it holds (OS-11), and only a
    /// key that holds its private part has the writers of it: a public
    /// key has none.
    ///
    /// ```compile_fail,E0599
    /// use atomos_openssl::pkey::PKey;
    ///
    /// let public = PKey::public_key_from_der(b"").expect("a public key");
    /// let written = public.private_key_to_pkcs8();
    /// ```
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
    /// `EVP_PKEY_get_id()` (`openssl/evp.h`): the key's kind.
    ///
    /// A key that OpenSSL 3 knows from a provider alone, such as ML-KEM,
    /// has no number, and its kind is -1.
    #[doc(alias = "EVP_PKEY_get_id")]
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
        /// `PEM_write_bio_PUBKEY()` (`openssl/pem.h`): the public key as a
        /// PEM-encoded `SubjectPublicKeyInfo` structure, under the header
        /// `-----BEGIN PUBLIC KEY-----`.
        ///
        /// # Errors
        ///
        /// If OpenSSL cannot encode the key.
        #[doc(alias = "PEM_write_bio_PUBKEY")]
        public_key_to_pem,
        ffi::PEM_write_bio_PUBKEY
    }

    to_der! {
        /// `i2d_PUBKEY()` (`openssl/x509.h`): the public key as a DER-encoded
        /// `SubjectPublicKeyInfo` structure.
        ///
        /// # Errors
        ///
        /// If OpenSSL cannot encode the key.
        #[doc(alias = "i2d_PUBKEY")]
        public_key_to_der,
        ffi::i2d_PUBKEY
    }

    /// `EVP_PKEY_get_bits()` (`openssl/evp.h`): the key's size in bits: the
    /// modulus's of an RSA key, the group order's of an elliptic curve key.
    #[doc(alias = "EVP_PKEY_get_bits")]
    #[must_use]
    pub fn bits(&self) -> u32 {
        // SAFETY: OS-3: `self` is a live key for the call.
        let bits = unsafe { ffi::EVP_PKEY_bits(self.as_ptr()) };
        // `EVP_PKEY_get_bits` answers 0 for a key without a size, never less.
        u32::try_from(bits).unwrap_or(0)
    }

    /// `EVP_PKEY_eq()` (`openssl/evp.h`): whether `other` has the same
    /// public part as this key.
    #[doc(alias = "EVP_PKEY_eq")]
    pub fn public_eq<U>(&self, other: &PKeyRef<U>) -> bool
    where
        U: HasPublic,
    {
        // SAFETY: OS-3: both keys are live for the call.
        let equal = unsafe { ffi::EVP_PKEY_eq(self.as_ptr(), other.as_ptr()) } == 1;
        // OpenSSL queues an error where the keys are of different kinds;
        // the answer is "not equal", so the queue is emptied.
        drop(ErrorStack::get());
        equal
    }

    /// `EVP_PKEY_get_group_name()` (`openssl/evp.h`) and `OBJ_sn2nid()`
    /// (`openssl/objects.h`): the named curve of an elliptic curve key: none
    /// for a key of another kind, or for one whose group is of explicit
    /// parameters that match no named curve.
    #[doc(alias = "EVP_PKEY_get_group_name")]
    #[doc(alias = "OBJ_sn2nid")]
    #[must_use]
    pub fn ec_curve(&self) -> Option<Nid> {
        if self.id() != Id::EC {
            return None;
        }
        // OpenSSL's curve names are short (`wap-wsg-idm-ecid-wtls12`, the
        // longest, 23 bytes); a longer one is refused, never cut.
        let mut name = [0_u8; 64];
        let mut length = 0;
        // SAFETY: OS-3: the key is live for the call. OS-6: the buffer is
        // passed with its length, and OpenSSL writes a name ended by its NUL
        // into it, and its length, or answers 0.
        let named = unsafe {
            ffi::EVP_PKEY_get_group_name(
                self.as_ptr(),
                name.as_mut_ptr().cast(),
                name.len(),
                &raw mut length,
            )
        };
        if named != 1 {
            // A group of explicit parameters has no name: an answer, not an
            // error the queue keeps.
            drop(ErrorStack::get());
            return None;
        }
        let name = CStr::from_bytes_until_nul(&name).ok()?;
        // SAFETY: OS-7: `name` is a C string, ended by its only NUL.
        let nid = unsafe { ffi::OBJ_sn2nid(name.as_ptr()) };
        (nid > 0).then(|| Nid::from_raw(nid))
    }

    /// `EVP_PKEY_get_octet_string_param()` (`openssl/evp.h`),
    /// `EC_POINT_oct2point()` and `EC_POINT_point2oct()` (`openssl/ec.h`):
    /// the public point of an elliptic curve key on a named curve, in SEC
    /// 1's uncompressed form (section 2.3.3) whatever form the key was read
    /// in (`EVP_PKEY_get_octet_string_param` of `pub`): the one byte string
    /// of the point that
    /// [`EcPoint::from_bytes`](crate::ec::EcPoint::from_bytes) reads.
    ///
    /// # Errors
    ///
    /// [`Refusal::Unsupported`] for a key that is not an elliptic curve
    /// key of a named curve; OpenSSL's error where it cannot write the
    /// point.
    #[doc(alias = "EVP_PKEY_get_octet_string_param")]
    #[doc(alias = "EC_POINT_oct2point")]
    #[doc(alias = "EC_POINT_point2oct")]
    pub fn ec_public_point(&self) -> Result<Vec<u8>, ErrorStack> {
        let Some(curve) = self.ec_curve() else {
            return Err(ErrorStack::refused(Refusal::Unsupported(
                "a point of a key that is no elliptic curve key of a named curve",
            )));
        };
        let group = EcGroup::from_curve_name(curve)?;
        let written = self.octets(c"pub")?;
        let mut context = BigNumContext::new()?;
        EcPoint::from_any_form(&group, &written, &mut context)?.to_bytes(
            &group,
            PointConversionForm::UNCOMPRESSED,
            &mut context,
        )
    }

    /// The key's octet string parameter `name`
    /// (`EVP_PKEY_get_octet_string_param`).
    fn octets(&self, name: &CStr) -> Result<Vec<u8>, ErrorStack> {
        let mut length = 0;
        // SAFETY: OS-3: the key is live for the call. OS-7: the name is a C
        // string. OS-6: a null buffer of no room asks for the length alone,
        // which OpenSSL writes to `length`.
        cvt(unsafe {
            ffi::EVP_PKEY_get_octet_string_param(
                self.as_ptr(),
                name.as_ptr(),
                ptr::null_mut(),
                0,
                &raw mut length,
            )
        })?;
        let mut bytes = vec![0; length];
        // SAFETY: OS-3: as above. OS-6: OpenSSL writes at most `bytes.len()`
        // bytes into the buffer, and their count to `length`.
        cvt(unsafe {
            ffi::EVP_PKEY_get_octet_string_param(
                self.as_ptr(),
                name.as_ptr(),
                bytes.as_mut_ptr(),
                bytes.len(),
                &raw mut length,
            )
        })?;
        bytes.truncate(length);
        Ok(bytes)
    }

    /// `EVP_PKEY_get_bn_param()` (`openssl/evp.h`): the modulus of an RSA
    /// key, its parameter `n`.
    ///
    /// # Errors
    ///
    /// If the key is not an RSA key.
    #[doc(alias = "EVP_PKEY_get_bn_param")]
    pub fn rsa_modulus(&self) -> Result<BigNum, ErrorStack> {
        self.number(c"n")
    }

    /// `EVP_PKEY_get_bn_param()` (`openssl/evp.h`): the public exponent of
    /// an RSA key, its parameter `e`.
    ///
    /// # Errors
    ///
    /// If the key is not an RSA key.
    #[doc(alias = "EVP_PKEY_get_bn_param")]
    pub fn rsa_public_exponent(&self) -> Result<BigNum, ErrorStack> {
        self.number(c"e")
    }

    /// The key's public number `name` (`EVP_PKEY_get_bn_param`).
    fn number(&self, name: &CStr) -> Result<BigNum, ErrorStack> {
        let mut value: *mut ffi::BIGNUM = ptr::null_mut();
        // SAFETY: OS-3: the key is live for the call. OS-7: the name is a C
        // string. OpenSSL writes a new number to `value`, or answers 0.
        cvt(unsafe { ffi::EVP_PKEY_get_bn_param(self.as_ptr(), name.as_ptr(), &raw mut value) })?;
        // SAFETY: OS-4: the pointer is checked for null, and the call hands
        // its one reference over.
        Ok(unsafe { BigNum::from_ptr(cvt_p(value)?) })
    }

    /// `EVP_PKEY_get_raw_public_key()` (`openssl/evp.h`): the public key's
    /// raw bytes, for a kind that has them: X25519, Ed25519, X448, Ed448,
    /// ML-KEM.
    ///
    /// # Errors
    ///
    /// If the key's kind has no raw public form.
    #[doc(alias = "EVP_PKEY_get_raw_public_key")]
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
        /// `PEM_write_bio_PKCS8PrivateKey()` (`openssl/pem.h`): the private
        /// key as a PEM-encoded PKCS#8 `PrivateKeyInfo` structure, under the
        /// header `-----BEGIN PRIVATE KEY-----`.
        ///
        /// # Errors
        ///
        /// If OpenSSL cannot encode the key.
        #[doc(alias = "PEM_write_bio_PKCS8PrivateKey")]
        private_key_to_pem_pkcs8,
        /// `PEM_write_bio_PKCS8PrivateKey()` (`openssl/pem.h`): the private
        /// key as a PEM-encoded PKCS#8 `EncryptedPrivateKeyInfo` structure,
        /// encrypted under `passphrase` with `cipher`, under the header
        /// `-----BEGIN ENCRYPTED PRIVATE KEY-----`.
        ///
        /// # Errors
        ///
        /// If `passphrase` is longer than a C `int` counts, or OpenSSL
        /// cannot encode or encrypt the key.
        #[doc(alias = "PEM_write_bio_PKCS8PrivateKey")]
        private_key_to_pem_pkcs8_passphrase,
        ffi::PEM_write_bio_PKCS8PrivateKey
    }

    /// `PEM_write_bio_PrivateKey_traditional()` (`openssl/pem.h`): the
    /// private key as PEM in its kind's traditional structure, which names
    /// the kind in its header: SEC 1's `ECPrivateKey` with its curve named,
    /// under `-----BEGIN EC PRIVATE KEY-----`, for an EC key. What a reader
    /// that takes no PKCS#8 reads.
    ///
    /// # Errors
    ///
    /// If the key's kind has no traditional structure, or OpenSSL cannot
    /// encode the key.
    #[doc(alias = "PEM_write_bio_PrivateKey_traditional")]
    pub fn private_key_to_pem_traditional(&self) -> Result<atomos_secret::Bytes, ErrorStack> {
        let bio = MemBio::new_secret()?;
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
        Ok(bio.secret())
    }

    /// `EVP_PKEY_get_raw_private_key()` (`openssl/evp.h`): the private key's
    /// raw bytes, for a kind that has them: HMAC, X25519, Ed25519, X448,
    /// Ed448.
    ///
    /// # Errors
    ///
    /// If the key's kind has no raw private form.
    #[doc(alias = "EVP_PKEY_get_raw_private_key")]
    pub fn raw_private_key(&self) -> Result<atomos_secret::Bytes, ErrorStack> {
        let mut length = 0;
        // SAFETY: OS-3: `self` is a live key for the call. OS-6: a null
        // buffer asks for the length alone, which OpenSSL writes to `length`.
        cvt(unsafe {
            ffi::EVP_PKEY_get_raw_private_key(self.as_ptr(), ptr::null_mut(), &raw mut length)
        })?;
        let mut bytes = atomos_secret::Bytes::from(vec![0; length].into_boxed_slice());
        let room = length;
        // SAFETY: OS-3: as above. OS-6: the buffer is `room` bytes, the
        // length OpenSSL asked for, and it writes back what it wrote.
        cvt(unsafe {
            ffi::EVP_PKEY_get_raw_private_key(
                self.as_ptr(),
                bytes.expose_secret_mut().as_mut_ptr(),
                &raw mut length,
            )
        })?;
        // A raw key is as long as its kind says; were it written shorter,
        // the prefix is copied into a box of its own and this one wiped.
        if length < room {
            return Ok(atomos_secret::bytes(
                bytes.expose_secret().get(..length).unwrap_or_default(),
            ));
        }
        Ok(bytes)
    }

    /// `i2d_PKCS8PrivateKey_bio()` (`openssl/pem.h`): the private key as an
    /// unencrypted DER-encoded PKCS#8 `PrivateKeyInfo` structure.
    ///
    /// # Errors
    ///
    /// If OpenSSL cannot encode the key.
    #[doc(alias = "i2d_PKCS8PrivateKey_bio")]
    pub fn private_key_to_pkcs8(&self) -> Result<atomos_secret::Bytes, ErrorStack> {
        let bio = MemBio::new_secret()?;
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
        Ok(bio.secret())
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

impl PKey<Private> {
    /// `EVP_PKEY_new_mac_key()` (`openssl/evp.h`): an HMAC key of the bytes
    /// `key`; [`crate::sign::Signer`] computes its MACs.
    ///
    /// # Errors
    ///
    /// If `key` is longer than a C `int` counts, or OpenSSL cannot make
    /// the key.
    #[doc(alias = "EVP_PKEY_new_mac_key")]
    pub fn hmac(key: &[u8]) -> Result<PKey<Private>, ErrorStack> {
        let length = LenType::try_from(key.len()).map_err(|_| {
            ErrorStack::refused(Refusal::TooLong("an HMAC key longer than OpenSSL counts"))
        })?;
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

    /// `EVP_PKEY_CTX_new_id()`, `EVP_PKEY_keygen_init()` and
    /// `EVP_PKEY_keygen()` (`openssl/evp.h`): a new X25519 key;
    /// [`PKey::private_key_from_raw_bytes`] reads one.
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
    #[doc(alias = "EVP_PKEY_CTX_new_id")]
    #[doc(alias = "EVP_PKEY_keygen_init")]
    #[doc(alias = "EVP_PKEY_keygen")]
    pub fn generate_x25519() -> Result<PKey<Private>, ErrorStack> {
        PKey::generate(Id::X25519)
    }

    /// `EVP_PKEY_CTX_new_id()`, `EVP_PKEY_keygen_init()` and
    /// `EVP_PKEY_keygen()` (`openssl/evp.h`): a new Ed25519 key;
    /// [`PKey::private_key_from_raw_bytes`] reads one.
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
    #[doc(alias = "EVP_PKEY_CTX_new_id")]
    #[doc(alias = "EVP_PKEY_keygen_init")]
    #[doc(alias = "EVP_PKEY_keygen")]
    pub fn generate_ed25519() -> Result<PKey<Private>, ErrorStack> {
        PKey::generate(Id::ED25519)
    }

    /// `EVP_PKEY_keygen_init()`, `EVP_PKEY_CTX_set_params()` and
    /// `EVP_PKEY_keygen()` (`openssl/evp.h`): a new key pair on the named
    /// curve of `group` (`EVP_PKEY_keygen`, its parameter `group` the
    /// curve's short name).
    ///
    /// # Errors
    ///
    /// If OpenSSL cannot make the key.
    #[doc(alias = "EVP_PKEY_keygen_init")]
    #[doc(alias = "EVP_PKEY_CTX_set_params")]
    #[doc(alias = "EVP_PKEY_keygen")]
    pub fn generate_ec(group: &EcGroupRef) -> Result<PKey<Private>, ErrorStack> {
        let name = curve_name(group)?;
        let mut builder = OsslParamBuilder::new()?;
        builder.add_utf8_string(c"group", name.as_bytes())?;
        let params = builder.finish()?;
        let mut context = PkeyCtx::new_id(Id::EC)?;
        context.keygen_init()?;
        context.set_params(&params)?;
        context.keygen()
    }

    /// `EVP_PKEY_keygen_init()`, `EVP_PKEY_CTX_set_params()` and
    /// `EVP_PKEY_keygen()` (`openssl/evp.h`): a new RSA key pair of `bits`
    /// bits and the public exponent 65537 (`EVP_PKEY_keygen`, its parameter
    /// `bits`).
    ///
    /// # Errors
    ///
    /// [`Refusal::OutOfRange`] for more bits than OpenSSL takes in an RSA
    /// modulus at all (`OPENSSL_RSA_MAX_MODULUS_BITS`, 16384), whose key no
    /// operation of OpenSSL's would use; OpenSSL's error below its smallest
    /// (512 bits), or where it cannot make the key.
    #[doc(alias = "EVP_PKEY_keygen_init")]
    #[doc(alias = "EVP_PKEY_CTX_set_params")]
    #[doc(alias = "EVP_PKEY_keygen")]
    pub fn generate_rsa(bits: u32) -> Result<PKey<Private>, ErrorStack> {
        if bits > RSA_LARGEST_MODULUS {
            return Err(ErrorStack::refused(Refusal::OutOfRange(
                "an RSA modulus of more bits than OpenSSL takes",
            )));
        }
        let mut builder = OsslParamBuilder::new()?;
        builder.add_uint(c"bits", bits)?;
        let params = builder.finish()?;
        let mut context = PkeyCtx::new_id(Id::RSA)?;
        context.keygen_init()?;
        context.set_params(&params)?;
        context.keygen()
    }

    /// `EC_POINT_mul()` (`openssl/ec.h`) and `EVP_PKEY_fromdata()`
    /// (`openssl/evp.h`): the key pair of the private scalar `scalar` on the
    /// named curve of `group`, with the public point the scalar gives, `scalar` times the
    /// group's generator (`EC_POINT_mul`; `EVP_PKEY_fromdata`, its
    /// parameters `group`, `pub` and `priv`). The point is computed here,
    /// never taken, so a key's public point is its scalar's by
    /// construction: OpenSSL takes a `pub` and a `priv` that do not belong
    /// together as said.
    ///
    /// # Errors
    ///
    /// [`Refusal::OutOfRange`] for a scalar outside `[1, n - 1]`, `n` the
    /// group's order, which is no private key (SEC 1, section 3.2.1);
    /// OpenSSL's error where it cannot make the key.
    #[doc(alias = "EC_POINT_mul")]
    #[doc(alias = "EVP_PKEY_fromdata")]
    pub fn private_key_from_ec_scalar(
        group: &EcGroupRef,
        scalar: &BigNumRef,
    ) -> Result<PKey<Private>, ErrorStack> {
        // The secure heap's context: its temporaries hold the scalar's
        // multiples.
        let mut context = BigNumContext::new_secure()?;
        let mut order = BigNum::new()?;
        group.order(&mut order, &mut context)?;
        if scalar.is_negative() || scalar.num_bits() == 0 || scalar.ucmp(&order).is_ge() {
            return Err(ErrorStack::refused(Refusal::OutOfRange(
                "a private scalar outside [1, n - 1] of its curve",
            )));
        }
        let mut point = EcPoint::new(group)?;
        point.mul_generator(group, scalar, &mut context)?;
        let name = curve_name(group)?;
        let point = point.to_bytes(group, PointConversionForm::UNCOMPRESSED, &mut context)?;
        let mut builder = OsslParamBuilder::new()?;
        builder.add_utf8_string(c"group", name.as_bytes())?;
        builder.add_octet_string(c"pub", &point)?;
        builder.add_bn(c"priv", scalar)?;
        let params = builder.finish()?;
        from_data(c"EC", ffi::EVP_PKEY_KEYPAIR, &params)
    }

    private_key_from_pem! {
        /// `PEM_read_bio_PrivateKey()` (`openssl/pem.h`): the private key of
        /// a PEM-encoded structure: PKCS#8, or the traditional one of its
        /// kind (`-----BEGIN EC PRIVATE KEY-----`).
        ///
        /// # Errors
        ///
        /// If `pem` is not such a structure, or it is encrypted.
        #[doc(alias = "PEM_read_bio_PrivateKey")]
        private_key_from_pem,

        /// `PEM_read_bio_PrivateKey()` (`openssl/pem.h`): the private key of
        /// a PEM-encoded structure that may be encrypted under `passphrase`.
        ///
        /// # Errors
        ///
        /// If `pem` is not such a structure, `passphrase` is longer than
        /// the buffer OpenSSL reads a passphrase into (`PEM_BUFSIZE`, 1024
        /// bytes), or it does not decrypt the key.
        #[doc(alias = "PEM_read_bio_PrivateKey")]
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

    /// `EVP_PKEY_new_raw_private_key()` (`openssl/evp.h`): the private key of
    /// the raw bytes `bytes`, of `key_type`'s kind: HMAC, X25519, Ed25519,
    /// X448, Ed448.
    ///
    /// # Errors
    ///
    /// If the kind has no raw private form, or `bytes` is not of its length.
    #[doc(alias = "EVP_PKEY_new_raw_private_key")]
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

    /// `EVP_PKEY_CTX_new_from_name()` and `EVP_PKEY_fromdata()`
    /// (`openssl/evp.h`): the key pair an algorithm derives from `seed`
    /// (`EVP_PKEY_fromdata` with the one parameter `seed`): ML-KEM's of 64
    /// bytes, ML-DSA's of 32, from the default library context's providers.
    ///
    /// # Errors
    ///
    /// If the algorithm takes no seed, or the seed is not of its length.
    #[doc(alias = "EVP_PKEY_CTX_new_from_name")]
    #[doc(alias = "EVP_PKEY_fromdata")]
    pub fn private_key_from_seed(
        key_type: KeyType,
        seed: &[u8],
    ) -> Result<PKey<Private>, ErrorStack> {
        from_data(
            key_type.as_cstr(),
            ffi::EVP_PKEY_KEYPAIR,
            &seed_params(seed),
        )
    }
}

/// The parameters of a key made from `seed`, over the caller's own bytes:
/// the seed, the private key's whole secret, is not copied.
fn seed_params(seed: &[u8]) -> OsslParams<'_> {
    let mut params = OsslParams::new();
    params.octet_string(c"seed", seed);
    params
}

/// The key of the algorithm `name` made of `params` (`EVP_PKEY_fromdata`),
/// of the parts `selection` names -- `EVP_PKEY_KEYPAIR`,
/// `EVP_PKEY_PUBLIC_KEY` or `EVP_PKEY_KEY_PARAMETERS` --, from the default
/// library context's providers. `T` is what the parts are (OS-11): the
/// caller names the selection that holds them.
pub(crate) fn from_data<T>(
    name: &CStr,
    selection: c_int,
    params: &impl AsParams,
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
    // OpenSSL writes the key it made to `made`, and only reads the
    // parameters, through a pointer its header declares without `const`.
    cvt(unsafe {
        ffi::EVP_PKEY_fromdata(
            context.as_ptr(),
            &raw mut made,
            selection,
            params.as_params().cast_mut(),
        )
    })?;
    // SAFETY: OS-4: the pointer is checked for null, and `fromdata` hands
    // its one reference over. OS-11: the caller's selection holds `T`'s
    // parts.
    Ok(unsafe { PKey::from_ptr(cvt_p(made)?) })
}

/// The short name of `group`'s named curve (`secp384r1`), as OpenSSL 3's
/// key parameter `group` takes it.
fn curve_name(group: &EcGroupRef) -> Result<&'static str, ErrorStack> {
    group.curve_name().short_name()
}

impl PKey<Public> {
    /// `EC_POINT_point2oct()` (`openssl/ec.h`) and `EVP_PKEY_fromdata()`
    /// (`openssl/evp.h`): the public key of the point `public_key` on the
    /// named curve of `group` (`EVP_PKEY_fromdata`, its parameters `group`
    /// and `pub`).
    ///
    /// # Errors
    ///
    /// [`Refusal::OutOfRange`] for the point at infinity, which is no
    /// public key (SEC 1, section 3.2.2.1); OpenSSL's error where the point
    /// is not of the group.
    #[doc(alias = "EC_POINT_point2oct")]
    #[doc(alias = "EVP_PKEY_fromdata")]
    pub fn public_key_from_ec_point(
        group: &EcGroupRef,
        public_key: &EcPointRef,
    ) -> Result<PKey<Public>, ErrorStack> {
        let name = curve_name(group)?;
        let mut context = BigNumContext::new()?;
        let point = public_key.to_bytes(group, PointConversionForm::UNCOMPRESSED, &mut context)?;
        // SEC 1, section 2.3.3: the point at infinity is written as the one
        // byte 0x00 in every form, any other point as 0x04 and its
        // coordinates.
        if point.as_slice() == [0] {
            return Err(ErrorStack::refused(Refusal::OutOfRange(
                "the point at infinity, which is no public key",
            )));
        }
        let mut builder = OsslParamBuilder::new()?;
        builder.add_utf8_string(c"group", name.as_bytes())?;
        builder.add_octet_string(c"pub", &point)?;
        let params = builder.finish()?;
        from_data(c"EC", ffi::EVP_PKEY_PUBLIC_KEY, &params)
    }

    /// `EVP_PKEY_fromdata()` (`openssl/evp.h`): the RSA public key of
    /// `modulus` and `exponent`, its parameters `n` and `e`.
    ///
    /// # Errors
    ///
    /// If OpenSSL refuses the numbers.
    #[doc(alias = "EVP_PKEY_fromdata")]
    pub fn public_key_from_rsa_components(
        modulus: &BigNumRef,
        exponent: &BigNumRef,
    ) -> Result<PKey<Public>, ErrorStack> {
        let mut builder = OsslParamBuilder::new()?;
        builder.add_bn(c"n", modulus)?;
        builder.add_bn(c"e", exponent)?;
        let params = builder.finish()?;
        from_data(c"RSA", ffi::EVP_PKEY_PUBLIC_KEY, &params)
    }

    from_pem! {
        /// `PEM_read_bio_PUBKEY()` (`openssl/pem.h`): the public key of a
        /// PEM-encoded `SubjectPublicKeyInfo` structure, under the header
        /// `-----BEGIN PUBLIC KEY-----`.
        ///
        /// # Errors
        ///
        /// If `pem` is not such a structure.
        #[doc(alias = "PEM_read_bio_PUBKEY")]
        pub public_key_from_pem,
        PKey<Public>,
        ffi::PEM_read_bio_PUBKEY
    }

    from_der! {
        /// `d2i_PUBKEY()` (`openssl/x509.h`): the public key of a DER-encoded
        /// `SubjectPublicKeyInfo` structure, whole.
        ///
        /// # Errors
        ///
        /// If `der` begins with no such structure;
        /// [`Refusal::TrailingBytes`] where bytes follow it.
        #[doc(alias = "d2i_PUBKEY")]
        pub public_key_from_der,
        PKey<Public>,
        ffi::d2i_PUBKEY
    }

    /// `EVP_PKEY_new_raw_public_key()` (`openssl/evp.h`): the public key of
    /// the raw bytes `bytes`, of `key_type`'s kind: X25519, Ed25519, X448,
    /// Ed448.
    ///
    /// # Errors
    ///
    /// If the kind has no raw public form, or `bytes` is not of its length.
    #[doc(alias = "EVP_PKEY_new_raw_public_key")]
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

    /// `EVP_PKEY_new_raw_public_key_ex()` (`openssl/evp.h`): the public key
    /// of the raw bytes `bytes`, of the algorithm OpenSSL knows by name only
    /// (ML-KEM, ML-DSA), from the default library context's providers.
    ///
    /// # Errors
    ///
    /// If the algorithm has no raw public form, or `bytes` is not of its
    /// length.
    #[doc(alias = "EVP_PKEY_new_raw_public_key_ex")]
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
    use std::panic::{self, AssertUnwindSafe};

    use super::{Id, KeyType, PKey, Private, Public};
    use crate::bn::{BigNum, BigNumContext};
    use crate::ec::{EcGroup, EcPoint, PointConversionForm};
    use crate::error::{Error, ErrorStack, Refusal};
    use crate::nid::Nid;
    use crate::symm::Cipher;

    /// A P-256 key, made anew.
    fn p256() -> PKey<Private> {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256");
        PKey::generate_ec(&group).expect("a key")
    }

    /// An RSA key of 2048 bits, made anew.
    fn rsa() -> PKey<Private> {
        PKey::generate_rsa(2048).expect("a key")
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    #[test]
    fn an_rsa_key_yields_its_numbers_and_no_curve() {
        let key = rsa();
        assert_eq!(key.id(), Id::RSA);
        assert_eq!(key.bits(), 2048);
        assert_eq!(key.rsa_modulus().expect("the modulus").num_bits(), 2048);
        assert_eq!(
            key.rsa_public_exponent().expect("the exponent").to_vec(),
            [0x01, 0x00, 0x01]
        );
        assert_eq!(key.ec_curve(), None);
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    #[test]
    fn an_ec_key_yields_its_curve_and_no_rsa_numbers() {
        let key = p256();
        assert_eq!(key.id(), Id::EC);
        assert_eq!(key.bits(), 256);
        assert_eq!(key.ec_curve(), Some(Nid::X9_62_PRIME256V1));
        assert!(key.rsa_modulus().is_err());
        assert!(key.rsa_public_exponent().is_err());
    }

    /// Verifies: REQ-CRYPTO-268, REQ-CRYPTO-275. Technique: boundary. Oracle: specification.
    ///
    /// A size of RSA key OpenSSL makes or uses none of is refused: below
    /// its smallest by OpenSSL, beyond its largest modulus before OpenSSL
    /// is asked. Inputs: boundary values (one bit beyond the largest
    /// modulus, and the largest size the type holds; a key of 16384 bits
    /// takes minutes to make, and is left to OpenSSL's own tests).
    #[test]
    fn a_length_openssl_makes_no_rsa_key_of_is_refused() {
        assert!(PKey::generate_rsa(256).is_err(), "below 512 bits");
        for bits in [super::RSA_LARGEST_MODULUS + 1, u32::MAX] {
            let refused = PKey::generate_rsa(bits).expect_err("beyond the largest");
            assert!(
                matches!(refused.refusal(), Some(Refusal::OutOfRange(_))),
                "{bits}: {}",
                atomos_error::said(&refused)
            );
        }
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: relation.
    #[test]
    fn an_rsa_public_key_of_components_holds_them_and_is_the_key_they_came_from() {
        let private = rsa();
        let modulus = private.rsa_modulus().expect("n");
        let exponent = private.rsa_public_exponent().expect("e");
        let public =
            PKey::public_key_from_rsa_components(&modulus, &exponent).expect("a public key");
        assert_eq!(*public.rsa_modulus().expect("n"), *modulus);
        assert_eq!(*public.rsa_public_exponent().expect("e"), *exponent);
        assert!(public.public_eq(&private));
        let three = BigNum::from_u32(3).expect("3");
        let other =
            PKey::public_key_from_rsa_components(&modulus, &three).expect("another public key");
        assert!(!other.public_eq(&private));
    }

    /// Verifies: REQ-CRYPTO-272. Technique: partition. Oracle: relation.
    ///
    /// The strict elliptic curve constructors (archreview-r46 Q2-3): the
    /// key made of a scalar and the key made of the point `d * G` (SEC 1,
    /// section 3.2.1) are one key.
    #[test]
    fn an_ec_key_of_its_scalar_is_the_key_its_point_names() {
        let group = EcGroup::from_curve_name(Nid::SECP384R1).expect("P-384");
        let mut context = BigNumContext::new().expect("a context");
        let scalar = BigNum::from_u32(7).expect("7");
        let mut point = EcPoint::new(&group).expect("a point");
        point
            .mul_generator(&group, &scalar, &mut context)
            .expect("multiplied");
        let pair = PKey::private_key_from_ec_scalar(&group, &scalar).expect("a key pair");
        let public = PKey::public_key_from_ec_point(&group, &point).expect("a public key");
        assert_eq!(pair.ec_curve(), Some(Nid::SECP384R1));
        assert!(public.public_eq(&pair));
        assert_eq!(
            pair.ec_public_point().expect("its point"),
            point
                .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut context)
                .expect("written")
        );
        assert!(!public.public_eq(&PKey::generate_ec(&group).expect("another key")));
    }

    /// Verifies: REQ-CRYPTO-272, REQ-CRYPTO-275. Technique: boundary. Oracle: specification.
    ///
    /// The strict elliptic curve constructors (archreview-r46 Q2-3). The
    /// boundary: 0, 1, n - 1, n, n + 1, -1. The specification: SEC 1,
    /// section 3.2.1: a private key lies in `[1, n - 1]`.
    #[test]
    fn a_scalar_is_a_private_key_only_inside_one_to_the_order_less_one() {
        for curve in [Nid::X9_62_PRIME256V1, Nid::SECP384R1] {
            let group = EcGroup::from_curve_name(curve).expect("a group");
            let mut context = BigNumContext::new().expect("a context");
            let mut order = BigNum::new().expect("a number");
            group.order(&mut order, &mut context).expect("its order");
            let one = BigNum::from_u32(1).expect("1");
            let mut less_one = BigNum::new().expect("a number");
            less_one.checked_sub(&order, &one).expect("n - 1");
            let mut more_one = BigNum::from_slice(&order.to_vec()).expect("n");
            more_one.add_word(1).expect("n + 1");
            let mut negative = BigNum::new().expect("a number");
            negative
                .checked_sub(&BigNum::new().expect("0"), &one)
                .expect("-1");
            for inside in [&one, &less_one] {
                let key = PKey::private_key_from_ec_scalar(&group, inside).expect("a key");
                let mut point = EcPoint::new(&group).expect("a point");
                point
                    .mul_generator(&group, inside, &mut context)
                    .expect("multiplied");
                let public = PKey::public_key_from_ec_point(&group, &point).expect("its point");
                assert!(public.public_eq(&key), "{curve:?}");
            }
            for outside in [&BigNum::new().expect("0"), &order, &more_one, &negative] {
                let refused =
                    PKey::private_key_from_ec_scalar(&group, outside).expect_err("refused");
                assert!(
                    matches!(refused.refusal(), Some(Refusal::OutOfRange(_))),
                    "{curve:?}: {}",
                    atomos_error::said(&refused)
                );
            }
        }
    }

    /// Verifies: REQ-CRYPTO-272, REQ-CRYPTO-275. Technique: boundary. Oracle: specification.
    ///
    /// The strict elliptic curve constructors (archreview-r46 Q2-3). The
    /// boundary: the identity element. The specification: SEC 1, section
    /// 3.2.2.1: a public key is not the point at infinity.
    #[test]
    fn the_point_at_infinity_is_no_public_key() {
        let group = EcGroup::from_curve_name(Nid::SECP384R1).expect("P-384");
        let infinity = EcPoint::new(&group).expect("the point at infinity");
        let refused = PKey::public_key_from_ec_point(&group, &infinity).expect_err("refused");
        assert!(matches!(refused.refusal(), Some(Refusal::OutOfRange(_))));
    }

    /// Verifies: REQ-CRYPTO-272, REQ-CRYPTO-275. Technique: partition. Oracle: specification.
    ///
    /// The strict elliptic curve constructors (archreview-r46 Q2-3). The
    /// partition: the uncompressed form a key was read in, the compressed
    /// one, a key of no curve. The specification: SEC 1, section 2.3.3: one
    /// point, one uncompressed byte string.
    #[test]
    fn a_key_s_point_is_written_uncompressed_whatever_form_it_was_read_in() {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256");
        let key = PKey::generate_ec(&group).expect("a key");
        let point = key.ec_public_point().expect("its point");
        assert_eq!(point.len(), 65);
        assert_eq!(point[0], 0x04);
        // The same key's SubjectPublicKeyInfo with its point compressed:
        // the header of a P-256 key with a 33-byte BIT STRING, then the
        // form byte (0x02 for an even y, 0x03 for an odd one) and x.
        let mut compressed = vec![
            0x30, 0x39, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x22, 0x00,
        ];
        compressed.push(0x02 | (point[64] & 1));
        compressed.extend_from_slice(&point[1..33]);
        let read = PKey::public_key_from_der(&compressed).expect("a compressed key");
        assert!(read.public_eq(&key));
        assert_eq!(read.ec_public_point().expect("its point"), point);
        let ed25519 = PKey::generate_ed25519().expect("an Ed25519 key");
        let refused = ed25519.ec_public_point().expect_err("refused");
        assert!(matches!(refused.refusal(), Some(Refusal::Unsupported(_))));
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: relation.
    #[test]
    fn an_hmac_key_has_raw_private_bytes_and_no_raw_public_ones() {
        let bytes = [0x5a; 32];
        let key = PKey::hmac(&bytes).expect("an HMAC key");
        assert_eq!(key.id(), Id::HMAC);
        assert!(key.raw_public_key().is_err());
        assert_eq!(
            key.raw_private_key()
                .expect("its bytes")
                .expose_secret()
                .to_vec(),
            bytes
        );
    }

    /// Verifies: OS-6, REQ-CRYPTO-275. Technique: boundary. Oracle: specification.
    #[test]
    fn an_hmac_key_longer_than_a_c_int_is_refused_before_openssl_reads_it() {
        // Zeroed and never touched: the pages are mapped, not filled.
        let long = vec![0u8; usize::try_from(core::ffi::c_int::MAX).expect("fits") + 1];
        let refused = PKey::hmac(&long).expect_err("refused");
        assert!(
            matches!(refused.refusal(), Some(Refusal::TooLong(_))),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    #[test]
    fn a_key_without_raw_forms_refuses_both() {
        let key = rsa();
        assert!(key.raw_public_key().is_err());
        assert!(key.raw_private_key().is_err());
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: relation.
    #[test]
    fn raw_ed25519_and_x25519_keys_read_back_as_themselves() {
        let signing = PKey::generate_ed25519().expect("Ed25519");
        let seed = signing
            .raw_private_key()
            .expect("the seed")
            .expose_secret()
            .to_vec();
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

    /// Verifies: REQ-CRYPTO-271. Technique: boundary, partition. Oracle: specification.
    #[test]
    fn raw_bytes_of_the_wrong_length_or_kind_are_refused() {
        assert!(PKey::private_key_from_raw_bytes(&[0; 31], Id::ED25519).is_err());
        assert!(PKey::private_key_from_raw_bytes(&[0; 32], Id::RSA).is_err());
        assert!(PKey::public_key_from_raw_bytes(&[0; 33], Id::X25519).is_err());
        assert!(PKey::public_key_from_raw_bytes_ex(KeyType::ML_KEM_1024, &[0; 100]).is_err());
    }

    /// Verifies: REQ-CRYPTO-274. Technique: partition. Oracle: specification.
    ///
    /// A key's seed, its whole secret, is handed to OpenSSL as the caller's
    /// own bytes: the parameter points to them, and no copy is made.
    #[test]
    fn a_seed_is_handed_over_uncopied() {
        let seed = [7_u8; 32];
        let params = super::seed_params(&seed);
        let found = crate::ossl_param::tests::entry(&params, c"seed");
        assert_eq!(found.data.cast_const().cast::<u8>(), seed.as_ptr());
        assert_eq!(found.data_size, seed.len());
    }

    /// Verifies: REQ-CRYPTO-273, REQ-CRYPTO-271. Technique: partition, boundary. Oracle:
    /// specification.
    #[test]
    fn a_seed_is_refused_by_an_algorithm_without_one_and_at_the_wrong_length() {
        assert!(PKey::private_key_from_seed(KeyType(c"RSA"), &[0; 64]).is_err());
        assert!(PKey::private_key_from_seed(KeyType(c"NO-SUCH"), &[0; 64]).is_err());
        assert!(PKey::private_key_from_seed(KeyType::ML_KEM_1024, &[0; 63]).is_err());
    }

    /// Verifies: REQ-CRYPTO-268, REQ-CRYPTO-276. Technique: partition. Oracle: specification.
    #[test]
    fn keys_of_different_kinds_are_unequal_and_leave_no_error_queued() {
        assert!(!rsa().public_eq(&p256()));
        assert!(Error::get().is_none());
    }

    /// Verifies: OS-5. Technique: state-transition. Oracle: invariant.
    #[test]
    fn a_clone_is_a_second_reference_to_the_same_key() {
        let key = PKey::generate_ed25519().expect("Ed25519");
        let clone = key.clone();
        drop(key);
        assert_eq!(clone.id(), Id::ED25519);
        assert_eq!(
            clone
                .raw_private_key()
                .expect("raw")
                .expose_secret()
                .to_vec()
                .len(),
            32
        );
    }

    /// Verifies: REQ-CRYPTO-275, REQ-CRYPTO-274. Technique: partition. Oracle: specification.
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

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: relation.
    #[test]
    fn an_ec_key_is_written_in_sec_1_s_form_with_its_curve_and_reads_back() {
        let key = p256();
        let pem = key
            .private_key_to_pem_traditional()
            .expect("PEM")
            .expose_secret()
            .to_vec();
        assert!(pem.starts_with(b"-----BEGIN EC PRIVATE KEY-----"));
        let read = PKey::private_key_from_pem(&pem).expect("read");
        assert!(read.public_eq(&key));
        assert_eq!(read.ec_curve(), Some(Nid::X9_62_PRIME256V1));
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: relation.
    #[test]
    fn a_private_key_reads_back_from_pkcs8_pem_der_and_encrypted_pem() {
        let key = p256();
        let pem = key
            .private_key_to_pem_pkcs8()
            .expect("PEM")
            .expose_secret()
            .to_vec();
        assert!(pem.starts_with(b"-----BEGIN PRIVATE KEY-----"));
        assert!(
            PKey::private_key_from_pem(&pem)
                .expect("read")
                .public_eq(&key)
        );

        let der = key
            .private_key_to_pkcs8()
            .expect("DER")
            .expose_secret()
            .to_vec();
        assert_eq!(der[0], 0x30, "a SEQUENCE");

        let encrypted = key
            .private_key_to_pem_pkcs8_passphrase(
                Cipher::aes_256_cbc().expect("AES-256-CBC"),
                b"words",
            )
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

    /// Verifies: REQ-CRYPTO-268, REQ-CRYPTO-270. Technique: partition. Oracle: relation.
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
        // The key and the start of another value after it: refused whole.
        let longer = [&der[..], &[0x30]].concat();
        let refused = PKey::public_key_from_der(&longer).expect_err("refused");
        assert_eq!(
            refused.refusal(),
            Some(Refusal::TrailingBytes),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Verifies: REQ-CRYPTO-270, REQ-CRYPTO-268. Technique: syntax. Oracle: specification.
    #[test]
    fn garbage_is_refused_as_a_key() {
        assert!(PKey::private_key_from_pem(b"-----BEGIN PRIVATE KEY-----\n").is_err());
        assert!(PKey::public_key_from_pem(b"not a key").is_err());
        assert!(PKey::public_key_from_der(&[0x30, 0x03, 0x02, 0x01, 0x01]).is_err());
    }

    /// An Ed25519 key, and its PKCS#8 PEM encrypted under `passphrase`.
    fn encrypted(passphrase: &[u8]) -> (PKey<Private>, Vec<u8>) {
        let key = PKey::generate_ed25519().expect("an Ed25519 key");
        let pem = key
            .private_key_to_pem_pkcs8_passphrase(
                Cipher::aes_256_cbc().expect("AES-256-CBC"),
                passphrase,
            )
            .expect("encrypted");
        (key, pem)
    }

    /// Verifies: OS-8, REQ-CRYPTO-268. Technique: partition. Oracle: relation.
    #[test]
    fn an_encrypted_key_opens_under_a_callback_s_passphrase() {
        let (key, pem) = encrypted(b"a passphrase");
        let opened = PKey::private_key_from_pem_callback(&pem, |buffer| {
            buffer[..12].copy_from_slice(b"a passphrase");
            Ok(12)
        })
        .expect("opened");
        assert!(opened.public_eq(&key));
    }

    /// Verifies: OS-8, REQ-CRYPTO-276. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_panic_of_the_passphrase_callback_reaches_the_caller_after_openssl_returned() {
        let (_, pem) = encrypted(b"a passphrase");
        let unwound = panic::catch_unwind(AssertUnwindSafe(|| {
            PKey::private_key_from_pem_callback(&pem, |_| panic!("the callback's own panic"))
        }))
        .expect_err("the panic resumed");
        assert_eq!(
            unwound.downcast_ref::<&str>(),
            Some(&"the callback's own panic")
        );
        // OpenSSL returned normally: its queue on this thread is usable.
        drop(ErrorStack::get());
        assert!(PKey::private_key_from_pem_passphrase(&pem, b"a passphrase").is_ok());
    }

    /// Verifies: OS-8, OS-6. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_callback_s_error_or_overlong_answer_is_no_passphrase() {
        let (_, pem) = encrypted(b"a passphrase");
        let refused = PKey::private_key_from_pem_callback(&pem, |_| Err(ErrorStack::get()));
        assert!(refused.is_err());
        let refused = PKey::private_key_from_pem_callback(&pem, |buffer| Ok(buffer.len() + 1));
        assert!(refused.is_err());
    }

    /// Verifies: REQ-CRYPTO-275. Technique: partition. Oracle: specification.
    ///
    /// Every kind the crate names is shown by its name, and one it names
    /// not by OpenSSL's number. Inputs: equivalence classes, each named
    /// kind one.
    #[test]
    fn a_kind_shows_its_name() {
        for (kind, name) in [
            (Id::RSA, "Id::RSA"),
            (Id::HMAC, "Id::HMAC"),
            (Id::EC, "Id::EC"),
            (Id::ED25519, "Id::ED25519"),
            (Id::ED448, "Id::ED448"),
            (Id::X25519, "Id::X25519"),
        ] {
            assert_eq!(format!("{kind:?}"), name);
        }
        assert_eq!(format!("{:?}", Id::from_raw(-1)), "Id(-1)");
    }
}

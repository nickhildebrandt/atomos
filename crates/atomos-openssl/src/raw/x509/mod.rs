// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! X.509 certificates (RFC 5280): read from DER or PEM, built and signed,
//! and verified against a store of trusted ones.
//!
//! A certificate binds a subject's name to a public key under the
//! signature of an issuer; a chain of them leads from a peer's certificate
//! to one the verifier trusts. The builder ([`X509Builder`]) makes and
//! signs one, [`X509Ref`] reads one, and [`X509StoreContextRef`] verifies a
//! chain with the parameters of [`verify`] against a [`store`].

use std::ffi::{CStr, CString};
use std::fmt;
use std::marker::PhantomData;
use std::net::IpAddr;
use std::ptr;

use bitflags::bitflags;
use libc::{c_int, c_long, c_void};

use crate::asn1::{
    Asn1IntegerRef, Asn1ObjectRef, Asn1OctetStringRef, Asn1String, Asn1StringRef, Asn1TimeRef,
};
use crate::bio::MemBioSlice;
use crate::error::{ErrorStack, Refusal};
use crate::ex_data::Index;
use crate::hash::{DigestBytes, MessageDigest};
use crate::nid::Nid;
use crate::pkey::{HasPrivate, HasPublic, PKey, PKeyRef, Public};
use crate::raw::foreign::{
    ForeignType, ForeignTypeRef, foreign_type_and_impl_send_sync,
    foreign_type_ref_and_impl_send_sync,
};
use crate::raw::macros::{from_der, from_pem, to_der, to_pem};
use crate::raw::sys as ffi;
use crate::ssl::SslRef;
use crate::stack::{Stack, StackRef, Stackable};
use crate::util::{self, ForeignTypeRefExt};
use crate::{cvt, cvt_n, cvt_p};

bitflags! {
    /// The TLS handshakes a certificate's extended key usage admits, as
    /// OpenSSL reads it (`X509_get_extended_key_usage`, `XKU_*`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    #[repr(transparent)]
    pub struct X509ExtendedKeyUsage: u32 {
        /// A TLS server's: `serverAuth`.
        const SSL_SERVER = ffi::XKU_SSL_SERVER.cast_unsigned();
        /// A TLS client's: `clientAuth`.
        const SSL_CLIENT = ffi::XKU_SSL_CLIENT.cast_unsigned();
    }
}

pub mod extension;
pub mod store;
pub mod verify;

/// The error of a value longer than OpenSSL counts a length in (an `int`).
const TOO_LONG: &str = "a value longer than OpenSSL counts";

/// The error of a text with a NUL inside, which OpenSSL would read as its
/// end.
const NUL_INSIDE: &str = "a text with a NUL inside";

foreign_type_and_impl_send_sync! {
    type CType = ffi::X509_STORE_CTX;
    fn drop = ffi::X509_STORE_CTX_free;

    /// The state of one verification of a chain (`X509_STORE_CTX`).
    pub struct X509StoreContext;
    /// A borrowed [`X509StoreContext`]: ours, or the one a TLS handshake
    /// hands its verification callback.
    pub struct X509StoreContextRef;
}

impl X509StoreContext {
    /// The slot of a verification's context that holds the TLS connection
    /// it serves (`SSL_get_ex_data_X509_STORE_CTX_idx`).
    ///
    /// # Errors
    ///
    /// OpenSSL's error where it cannot make the slot.
    pub(crate) fn ssl_index() -> Result<Index<X509StoreContext, SslRef>, ErrorStack> {
        ffi::init();
        // SAFETY: OS-2: OpenSSL is initialised; the call makes the slot once
        // for the process and answers it, or a negative number.
        let index = cvt_n(unsafe { ffi::SSL_get_ex_data_X509_STORE_CTX_idx() })?;
        // SAFETY: OS-8: libssl stores in this slot the `SSL` whose handshake
        // a verification serves, before it verifies and for as long as it
        // does, so the slot holds an `SslRef` where it holds anything.
        Ok(unsafe { Index::from_raw(index) })
    }

    /// A context for one verification (`X509_STORE_CTX_new`).
    ///
    /// # Errors
    ///
    /// OpenSSL's error where it cannot allocate the context.
    pub fn new() -> Result<X509StoreContext, ErrorStack> {
        ffi::init();
        // SAFETY: OS-2, OS-4: OpenSSL is initialised; the context is checked
        // for null before it is owned.
        let context = cvt_p(unsafe { ffi::X509_STORE_CTX_new() })?;
        Ok(X509StoreContext(context))
    }

    /// Prepares the context to verify `cert` with the untrusted
    /// `cert_chain` against `trust` (`X509_STORE_CTX_init`), calls
    /// `with_context` with it, and clears it again
    /// (`X509_STORE_CTX_cleanup`), whatever `with_context` answers.
    ///
    /// The context borrows the store, the certificate and the chain for the
    /// call alone: after it, [`verify_cert`](Self::verify_cert) and
    /// [`current_cert`](X509StoreContextRef::current_cert) find nothing.
    ///
    /// # Errors
    ///
    /// OpenSSL's error where it cannot prepare the context, or the error
    /// `with_context` answers.
    pub fn init<F, T>(
        &mut self,
        trust: &store::X509StoreRef,
        cert: &X509Ref,
        cert_chain: &StackRef<X509>,
        with_context: F,
    ) -> Result<T, ErrorStack>
    where
        F: FnOnce(&mut X509StoreContext) -> Result<T, ErrorStack>,
    {
        /// Clears the context when the call ends, on every path.
        struct Cleanup<'a>(&'a mut X509StoreContext);

        impl Drop for Cleanup<'_> {
            fn drop(&mut self) {
                let context = self.0.as_ptr();
                // SAFETY: OS-3: the context is ours through `&mut`. OpenSSL's
                // cleanup leaves the certificate pointers in place, though
                // they were borrowed for the call alone: they are cleared
                // here, so that nothing after it reaches a certificate that
                // may be gone.
                unsafe {
                    ffi::X509_STORE_CTX_cleanup(context);
                    ffi::X509_STORE_CTX_set_cert(context, ptr::null_mut());
                    ffi::X509_STORE_CTX_set_current_cert(context, ptr::null_mut());
                }
            }
        }

        // SAFETY: OS-3: the context is ours through `&mut`; the store, the
        // certificate and the chain are live for the call, and `Cleanup`
        // clears the context's pointers to them before it returns.
        cvt(unsafe {
            ffi::X509_STORE_CTX_init(
                self.as_ptr(),
                trust.as_ptr(),
                cert.as_ptr(),
                cert_chain.as_ptr(),
            )
        })?;
        let cleanup = Cleanup(self);
        with_context(cleanup.0)
    }

    /// Verifies the chain the context was prepared with
    /// (`X509_verify_cert`): `true` where it is valid; where it is not,
    /// [`error`](X509StoreContextRef::error) says why.
    ///
    /// # Errors
    ///
    /// OpenSSL's error where it could not verify at all -- outside a call
    /// to [`init`](Self::init), where the context holds no certificate.
    ///
    /// Both this and [`init`](Self::init) are the owner's, never the
    /// borrowed form's: a verification callback is handed the borrowed form
    /// of the context OpenSSL is verifying, and preparing or verifying that
    /// context again from inside it would free the chain OpenSSL is in the
    /// middle of walking (OS-3).
    ///
    /// ```compile_fail,E0599
    /// use atomos_openssl::x509::X509StoreContextRef;
    ///
    /// fn inside_a_callback(context: &mut X509StoreContextRef) {
    ///     let _ = context.verify_cert();
    /// }
    /// ```
    pub fn verify_cert(&mut self) -> Result<bool, ErrorStack> {
        // SAFETY: OS-3: the context is ours through `&mut`, and what it
        // points to is live inside `init`, cleared outside it.
        let verified = cvt_n(unsafe { ffi::X509_verify_cert(self.as_ptr()) })?;
        Ok(verified != 0)
    }
}

impl X509StoreContextRef {
    /// The value in the context's slot `index`, or `None` where the slot is
    /// empty (`X509_STORE_CTX_get_ex_data`).
    #[must_use]
    pub(crate) fn ex_data<T>(&self, index: Index<X509StoreContext, T>) -> Option<&T> {
        // SAFETY: OS-3: the context is live for the borrow.
        let data = unsafe { ffi::X509_STORE_CTX_get_ex_data(self.as_ptr(), index.as_raw()) };
        // SAFETY: OS-8: an index's type says what its slot holds (the
        // contract of `Index::from_raw`), and what was stored there lives as
        // long as the context, which `&self` borrows; null is an empty slot.
        unsafe { data.cast::<T>().as_ref() }
    }

    /// The result of the last verification (`X509_STORE_CTX_get_error`).
    #[must_use]
    pub fn error(&self) -> X509VerifyResult {
        // SAFETY: OS-3: the context is live for the borrow.
        X509VerifyResult::from_raw(unsafe { ffi::X509_STORE_CTX_get_error(self.as_ptr()) })
    }

    /// The certificate the last error is about, or `None` where it is
    /// about none (`X509_STORE_CTX_get_current_cert`).
    #[must_use]
    pub fn current_cert(&self) -> Option<&X509Ref> {
        // SAFETY: OS-3, OS-4: the context is live for the borrow, and so is
        // the certificate it points to, borrowed with it; null is `None`.
        unsafe { X509Ref::from_const_ptr_opt(ffi::X509_STORE_CTX_get_current_cert(self.as_ptr())) }
    }

    /// How far up the chain the last error is: 0 for the peer's own
    /// certificate, 1 for its issuer's and so on
    /// (`X509_STORE_CTX_get_error_depth`).
    #[must_use]
    pub fn error_depth(&self) -> u32 {
        // SAFETY: OS-3: the context is live for the borrow.
        let depth = unsafe { ffi::X509_STORE_CTX_get_error_depth(self.as_ptr()) };
        // A depth is never negative.
        u32::try_from(depth).unwrap_or(0)
    }
}

impl fmt::Debug for X509StoreContextRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("X509StoreContext")
            .field("error", &self.error())
            .field("error_depth", &self.error_depth())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for X509StoreContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

/// A certificate being made: its fields are set, its extensions added, and
/// it is signed and built.
pub struct X509Builder(X509);

impl fmt::Debug for X509Builder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("X509Builder").field(&self.0).finish()
    }
}

impl X509Builder {
    /// A certificate with every field empty (`X509_new`).
    ///
    /// # Errors
    ///
    /// OpenSSL's error where it cannot allocate the certificate.
    pub fn new() -> Result<X509Builder, ErrorStack> {
        ffi::init();
        // SAFETY: OS-2, OS-4: OpenSSL is initialised; the certificate is
        // checked for null before it is owned.
        let certificate = cvt_p(unsafe { ffi::X509_new() })?;
        Ok(X509Builder(X509(certificate)))
    }

    /// Sets the end of the validity period; the certificate takes a copy
    /// (`X509_set1_notAfter`).
    ///
    /// # Errors
    ///
    /// OpenSSL's error where it cannot copy the time.
    pub fn set_not_after(&mut self, not_after: &Asn1TimeRef) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the certificate is ours through `&mut`, the time
        // live for the call, which copies it.
        cvt(unsafe { ffi::X509_set1_notAfter(self.0.as_ptr(), not_after.as_ptr()) })?;
        Ok(())
    }

    /// Sets the start of the validity period; the certificate takes a copy
    /// (`X509_set1_notBefore`).
    ///
    /// # Errors
    ///
    /// OpenSSL's error where it cannot copy the time.
    pub fn set_not_before(&mut self, not_before: &Asn1TimeRef) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the certificate is ours through `&mut`, the time
        // live for the call, which copies it.
        cvt(unsafe { ffi::X509_set1_notBefore(self.0.as_ptr(), not_before.as_ptr()) })?;
        Ok(())
    }

    /// Sets the version field, counted from zero: `2` is X.509 version 3
    /// (`X509_set_version`).
    ///
    /// # Errors
    ///
    /// OpenSSL's error where `version` is no version X.509 defines.
    pub fn set_version(&mut self, version: i32) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the certificate is ours through `&mut`.
        cvt(unsafe { ffi::X509_set_version(self.0.as_ptr(), c_long::from(version)) })?;
        Ok(())
    }

    /// Sets the serial number; the certificate takes a copy
    /// (`X509_set_serialNumber`).
    ///
    /// # Errors
    ///
    /// OpenSSL's error where it cannot copy the number.
    pub fn set_serial_number(&mut self, serial_number: &Asn1IntegerRef) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the certificate is ours through `&mut`, the number
        // live for the call, which copies it.
        cvt(unsafe { ffi::X509_set_serialNumber(self.0.as_ptr(), serial_number.as_ptr()) })?;
        Ok(())
    }

    /// Sets the issuer's name; the certificate takes a copy
    /// (`X509_set_issuer_name`).
    ///
    /// # Errors
    ///
    /// OpenSSL's error where it cannot copy the name.
    pub fn set_issuer_name(&mut self, issuer_name: &X509NameRef) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the certificate is ours through `&mut`, the name live
        // for the call, which copies it.
        cvt(unsafe { ffi::X509_set_issuer_name(self.0.as_ptr(), issuer_name.as_ptr()) })?;
        Ok(())
    }

    /// Sets the subject's name; the certificate takes a copy
    /// (`X509_set_subject_name`).
    ///
    /// # Errors
    ///
    /// OpenSSL's error where it cannot copy the name.
    pub fn set_subject_name(&mut self, subject_name: &X509NameRef) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the certificate is ours through `&mut`, the name live
        // for the call, which copies it.
        cvt(unsafe { ffi::X509_set_subject_name(self.0.as_ptr(), subject_name.as_ptr()) })?;
        Ok(())
    }

    /// Sets the subject's public key, the public part of `key`
    /// (`X509_set_pubkey`).
    ///
    /// # Errors
    ///
    /// OpenSSL's error where it cannot encode the key.
    pub fn set_pubkey<T>(&mut self, key: &PKeyRef<T>) -> Result<(), ErrorStack>
    where
        T: HasPublic,
    {
        // SAFETY: OS-3: the certificate is ours through `&mut`, the key live
        // for the call, which encodes its public part.
        cvt(unsafe { ffi::X509_set_pubkey(self.0.as_ptr(), key.as_ptr()) })?;
        Ok(())
    }

    /// The context an extension that refers to the certificates is made in
    /// -- a key identifier, read from the subject's key or the issuer's
    /// certificate (`X509V3_set_ctx`); `issuer` is `None` for a
    /// self-signed certificate.
    #[must_use]
    pub fn x509v3_context<'a>(&'a self, issuer: Option<&'a X509Ref>) -> X509v3Context<'a> {
        let subject = self.0.as_ptr();
        let issuer = issuer.map_or(subject, X509Ref::as_ptr);
        let mut context = X509v3Context::blank();
        // SAFETY: OS-3: the context is ours; both certificates live for
        // `'a`, which the context is bound to, and are only read through
        // it. The call stores the pointers and fails only for a null
        // context.
        unsafe {
            ffi::X509V3_set_ctx(
                &raw mut context,
                issuer,
                subject,
                ptr::null_mut(),
                ptr::null_mut(),
                0,
            );
        }
        X509v3Context(context, PhantomData)
    }

    /// Adds an extension; the certificate takes a copy (`X509_add_ext`).
    ///
    /// # Errors
    ///
    /// OpenSSL's error where it cannot copy the extension.
    pub fn append_extension(
        &mut self,
        extension: impl AsRef<X509ExtensionRef>,
    ) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the certificate is ours through `&mut`, the extension
        // live for the call, which copies it; -1 appends it at the end.
        cvt(unsafe { ffi::X509_add_ext(self.0.as_ptr(), extension.as_ref().as_ptr(), -1) })?;
        Ok(())
    }

    /// Signs the certificate with `key` over the digest `hash`
    /// (`X509_sign`); `MessageDigest::null()` for a key that signs the
    /// message itself (Ed25519).
    ///
    /// # Errors
    ///
    /// OpenSSL's error where the key cannot sign with that digest.
    pub fn sign<T>(&mut self, key: &PKeyRef<T>, hash: MessageDigest) -> Result<(), ErrorStack>
    where
        T: HasPrivate,
    {
        // SAFETY: OS-3: the certificate is ours through `&mut`; the key and
        // the digest are live for the call.
        cvt(unsafe { ffi::X509_sign(self.0.as_ptr(), key.as_ptr(), hash.as_ptr()) })?;
        Ok(())
    }

    /// The certificate as built.
    #[must_use]
    pub fn build(self) -> X509 {
        self.0
    }
}

foreign_type_and_impl_send_sync! {
    type CType = ffi::X509;
    fn drop = ffi::X509_free;

    /// An X.509 certificate, owned.
    pub struct X509;
    /// A borrowed [`X509`]: ours, or one OpenSSL keeps (a peer's, a store's).
    pub struct X509Ref;
}

impl X509Ref {
    /// The subject's name (`X509_get_subject_name`).
    #[must_use]
    pub fn subject_name(&self) -> &X509NameRef {
        // SAFETY: OS-3, OS-10: the certificate is live for the borrow, and
        // its subject, a required field, is not null and lives with it.
        unsafe { X509NameRef::from_ptr(ffi::X509_get_subject_name(self.as_ptr())) }
    }

    /// The hash of the subject's name OpenSSL names a certificate file by
    /// in a hashed directory (`X509_subject_name_hash`).
    #[must_use]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "X509_subject_name_hash builds its value from four bytes of a digest: it is below 2^32 in its unsigned long"
    )]
    pub fn subject_name_hash(&self) -> u32 {
        // SAFETY: OS-3: the certificate is live for the borrow.
        unsafe { ffi::X509_subject_name_hash(self.as_ptr()) as u32 }
    }

    /// The issuer's name (`X509_get_issuer_name`).
    #[must_use]
    pub fn issuer_name(&self) -> &X509NameRef {
        // SAFETY: OS-3, OS-10: the certificate is live for the borrow, and
        // its issuer, a required field, is not null and lives with it.
        unsafe { X509NameRef::from_ptr(ffi::X509_get_issuer_name(self.as_ptr())) }
    }

    /// The names of the subject alternative name extension, or `None`
    /// where the certificate has none, or one OpenSSL cannot decode
    /// (`X509_get_ext_d2i`).
    #[must_use]
    pub fn subject_alt_names(&self) -> Option<Stack<GeneralName>> {
        // SAFETY: OS-3: the certificate is live for the borrow; null for the
        // critical flag and the index ask for the one extension of the kind.
        let names = unsafe {
            ffi::X509_get_ext_d2i(
                self.as_ptr(),
                Nid::SUBJECT_ALT_NAME.as_raw(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if names.is_null() {
            // An extension that does not decode leaves OpenSSL's error,
            // which the next call that reads the queue must not take for its
            // own.
            drop(ErrorStack::get());
            return None;
        }
        // SAFETY: OS-4, OS-5: the stack is decoded for us, a
        // `GENERAL_NAMES`, whose one reference is ours.
        Some(unsafe { Stack::from_ptr(names.cast()) })
    }

    /// The one extension of the identifier `object`, or `None` where the
    /// certificate has none (`X509_get_ext_by_OBJ`, `X509_get_ext`): an
    /// extension OpenSSL has no type of is read by its value's DER
    /// ([`X509ExtensionRef::data`]).
    ///
    /// # Errors
    ///
    /// An error where the certificate carries the extension more than
    /// once, which RFC 5280 section 4.2 forbids.
    pub fn extension_by_object(
        &self,
        object: &Asn1ObjectRef,
    ) -> Result<Option<&X509ExtensionRef>, ErrorStack> {
        // SAFETY: OS-3: the certificate and the object are live for the
        // call; -1 searches from the first extension on, and a negative
        // answer says no extension is of the object.
        let first = unsafe { ffi::X509_get_ext_by_OBJ(self.as_ptr(), object.as_ptr(), -1) };
        if first < 0 {
            return Ok(None);
        }
        // SAFETY: OS-3: as above; the search goes on after the first.
        let second = unsafe { ffi::X509_get_ext_by_OBJ(self.as_ptr(), object.as_ptr(), first) };
        if second >= 0 {
            return Err(ErrorStack::refused(Refusal::Malformed(
                "a certificate that carries an extension more than once",
            )));
        }
        // SAFETY: OS-3: the certificate is live for the call, and `first`
        // an index of its extensions OpenSSL just found.
        let extension = unsafe { ffi::X509_get_ext(self.as_ptr(), first) };
        // SAFETY: OS-4: the extension is checked for null; it is held in the
        // certificate, and borrowed with it.
        Ok(unsafe { X509ExtensionRef::from_const_ptr_opt(extension) })
    }

    /// The TLS handshakes its extended key usage extension admits, or
    /// `None` where it has none (`X509_get_extended_key_usage`, which says
    /// every usage then). An extension that does not decode admits none.
    #[must_use]
    pub fn extended_key_usage(&self) -> Option<X509ExtendedKeyUsage> {
        // SAFETY: OS-3: the certificate is live for the borrow; OpenSSL
        // decodes its extensions once and caches them in it under its own
        // lock, which a shared borrow allows (the same as `X509_check_purpose`
        // during a verification).
        let usages = unsafe { ffi::X509_get_extended_key_usage(self.as_ptr()) };
        // The extension's absence (`UINT32_MAX`, x509v3_cache_extensions).
        (usages != u32::MAX).then(|| X509ExtendedKeyUsage::from_bits_truncate(usages))
    }

    /// Whether its `basicConstraints` extension says it is a certificate
    /// authority (`X509_check_ca` answering 1): not a version-1
    /// certificate that signed itself, nor one that says so by its key's
    /// usage or Netscape's certificate type alone, which OpenSSL also
    /// takes for one, with another answer.
    #[must_use]
    pub fn is_authority(&self) -> bool {
        // SAFETY: OS-3: the certificate is live for the borrow; OpenSSL
        // decodes its extensions once and caches them in it under its own
        // lock, as for `extended_key_usage`.
        unsafe { ffi::X509_check_ca(self.as_ptr()) == 1 }
    }

    /// How many authorities its `basicConstraints` lets stand below it,
    /// or `None` where they say no bound (`X509_get_pathlen`, -1 then).
    #[must_use]
    pub fn path_length(&self) -> Option<u32> {
        // SAFETY: OS-3: as for `is_authority`.
        let length = unsafe { ffi::X509_get_pathlen(self.as_ptr()) };
        u32::try_from(length).ok()
    }

    /// Its `subjectKeyIdentifier`'s value, the key identifier's bytes, or
    /// `None` where it has none (`X509_get0_subject_key_id`).
    #[must_use]
    pub fn subject_key_id(&self) -> Option<&[u8]> {
        // SAFETY: OS-3: as for `is_authority`. The string belongs to the
        // certificate's cached extensions and lives as long as it.
        let identifier = unsafe { ffi::X509_get0_subject_key_id(self.as_ptr()) };
        if identifier.is_null() {
            return None;
        }
        // SAFETY: OS-4, OS-6: checked for null; an octet string is an
        // `ASN1_STRING` (asn1.h), borrowed with `self`.
        let string = unsafe { Asn1StringRef::from_ptr(identifier.cast_mut()) };
        Some(string.as_slice())
    }

    /// The value of its `nameConstraints` extension, the DER of the
    /// `NameConstraints` it holds as written, or `None` where it has none
    /// (`X509_get_ext_by_NID`, `X509_get_ext`, `X509_EXTENSION_get_data`):
    /// read as bytes, never decoded, to be carried over whole.
    #[must_use]
    pub fn name_constraints(&self) -> Option<&[u8]> {
        let kind = Nid::NAME_CONSTRAINTS.as_raw();
        // SAFETY: OS-3: the certificate is live for the borrow; -1 asks for
        // the first extension of the kind.
        let at = unsafe { ffi::X509_get_ext_by_NID(self.as_ptr(), kind, -1) };
        if at < 0 {
            return None;
        }
        // SAFETY: OS-3: `at` is an index the certificate answered with; the
        // extension belongs to the certificate and lives as long as it, and
        // its value, its own octet string, with it.
        // `X509_EXTENSION_get_data` answers null for a null extension.
        let value = unsafe { ffi::X509_EXTENSION_get_data(ffi::X509_get_ext(self.as_ptr(), at)) };
        let value = ptr::NonNull::new(value)?;
        // SAFETY: OS-4, OS-6: not null; an octet string is an
        // `ASN1_STRING` (asn1.h), borrowed with `self`.
        let string = unsafe { Asn1StringRef::from_ptr(value.as_ptr().cast()) };
        Some(string.as_slice())
    }

    /// The subject's public key (`X509_get_pubkey`).
    ///
    /// # Errors
    ///
    /// OpenSSL's error where the certificate holds no key it can decode.
    pub fn public_key(&self) -> Result<PKey<Public>, ErrorStack> {
        // SAFETY: OS-3, OS-4: the certificate is live for the borrow; the
        // key is checked for null before it is owned.
        let key = cvt_p(unsafe { ffi::X509_get_pubkey(self.as_ptr()) })?;
        // SAFETY: OS-4, OS-5: `X509_get_pubkey` hands over a reference of
        // the key's own.
        Ok(unsafe { PKey::from_ptr(key) })
    }

    /// The digest `hash` of the certificate's DER encoding (`X509_digest`).
    ///
    /// # Errors
    ///
    /// OpenSSL's error where it cannot encode or digest the certificate.
    pub fn digest(&self, hash_type: MessageDigest) -> Result<DigestBytes, ErrorStack> {
        DigestBytes::written(|buffer, length| {
            // SAFETY: OS-3, OS-6: the certificate and the digest are live for
            // the call; `buffer` is `EVP_MAX_MD_SIZE` bytes, the most any
            // digest writes, and OpenSSL reports what it wrote in `length`.
            cvt(unsafe { ffi::X509_digest(self.as_ptr(), hash_type.as_ptr(), buffer, length) })
        })
    }

    /// The end of the validity period (`X509_getm_notAfter`).
    #[must_use]
    pub fn not_after(&self) -> &Asn1TimeRef {
        // SAFETY: OS-3, OS-10: the certificate is live for the borrow, and
        // its notAfter, a required field, is not null and lives with it.
        unsafe { Asn1TimeRef::from_ptr(ffi::X509_getm_notAfter(self.as_ptr())) }
    }

    /// The start of the validity period (`X509_getm_notBefore`).
    #[must_use]
    pub fn not_before(&self) -> &Asn1TimeRef {
        // SAFETY: OS-3, OS-10: the certificate is live for the borrow, and
        // its notBefore, a required field, is not null and lives with it.
        unsafe { Asn1TimeRef::from_ptr(ffi::X509_getm_notBefore(self.as_ptr())) }
    }

    /// The algorithm the certificate is signed with
    /// (`X509_get0_signature`).
    #[must_use]
    pub fn signature_algorithm(&self) -> &X509AlgorithmRef {
        let mut algorithm = ptr::null();
        // SAFETY: OS-3: the certificate is live for the borrow; a null
        // signature pointer asks for the algorithm alone.
        unsafe { ffi::X509_get0_signature(ptr::null_mut(), &raw mut algorithm, self.as_ptr()) };
        // SAFETY: OS-10: the algorithm is a field the certificate holds in
        // itself (`&x->sig_alg`), never null, and lives with it.
        unsafe { X509AlgorithmRef::from_const_ptr(algorithm) }
    }

    /// Whether the certificate's signature is `key`'s (`X509_verify`); the
    /// signature alone, nothing of a chain.
    ///
    /// # Errors
    ///
    /// OpenSSL's error where the signature cannot be checked at all.
    pub fn verify<T>(&self, key: &PKeyRef<T>) -> Result<bool, ErrorStack>
    where
        T: HasPublic,
    {
        // SAFETY: OS-3: the certificate and the key are live for the call.
        let verified = cvt_n(unsafe { ffi::X509_verify(self.as_ptr(), key.as_ptr()) })?;
        Ok(verified != 0)
    }

    /// The serial number (`X509_get_serialNumber`).
    #[must_use]
    pub fn serial_number(&self) -> &Asn1IntegerRef {
        // SAFETY: OS-3, OS-10: the certificate is live for the borrow; the
        // number is a field it holds in itself, never null.
        unsafe { Asn1IntegerRef::from_ptr(ffi::X509_get_serialNumber(self.as_ptr())) }
    }

    to_pem! {
        /// The certificate in PEM, under `-----BEGIN CERTIFICATE-----`
        /// (`PEM_write_bio_X509`).
        ///
        /// # Errors
        ///
        /// OpenSSL's error where it cannot encode the certificate.
        to_pem,
        ffi::PEM_write_bio_X509
    }

    to_der! {
        /// The certificate in DER (`i2d_X509`).
        ///
        /// # Errors
        ///
        /// OpenSSL's error where it cannot encode the certificate.
        to_der,
        ffi::i2d_X509
    }

    to_pem! {
        /// The certificate as OpenSSL describes it for a person
        /// (`X509_print`).
        ///
        /// # Errors
        ///
        /// OpenSSL's error where it cannot describe the certificate.
        to_text,
        ffi::X509_print
    }
}

impl fmt::Debug for X509Ref {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let serial = self
            .serial_number()
            .to_bn()
            .and_then(|number| number.to_hex_str())
            .map_or_else(|_| String::new(), |hex| hex.to_string());
        let mut fields = f.debug_struct("X509");
        fields
            .field("serial_number", &serial)
            .field("signature_algorithm", &self.signature_algorithm().object())
            .field("issuer", &self.issuer_name())
            .field("subject", &self.subject_name());
        if let Some(subject_alt_names) = &self.subject_alt_names() {
            fields.field("subject_alt_names", subject_alt_names);
        }
        fields
            .field("not_before", &self.not_before())
            .field("not_after", &self.not_after());
        if let Ok(public_key) = &self.public_key() {
            fields.field("public_key", public_key);
        }
        fields.finish()
    }
}

impl fmt::Debug for X509 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

impl ToOwned for X509Ref {
    type Owned = X509;

    fn to_owned(&self) -> X509 {
        // SAFETY: OS-3, OS-5: the certificate is live for the borrow; a
        // second owner is made only after OpenSSL counted its reference up,
        // and a count that overflowed aborts the process.
        unsafe {
            util::check_up_ref(ffi::X509_up_ref(self.as_ptr()));
            X509::from_ptr(self.as_ptr())
        }
    }
}

impl X509 {
    /// A builder of a certificate.
    ///
    /// # Errors
    ///
    /// OpenSSL's error where it cannot allocate the certificate.
    pub fn builder() -> Result<X509Builder, ErrorStack> {
        X509Builder::new()
    }

    from_pem! {
        /// The first certificate of `pem`, under `-----BEGIN CERTIFICATE-----`
        /// (`PEM_read_bio_X509`).
        ///
        /// # Errors
        ///
        /// OpenSSL's error where `pem` holds no certificate it can read.
        from_pem,
        X509,
        ffi::PEM_read_bio_X509
    }

    from_der! {
        /// The certificate `der` encodes, whole (`d2i_X509`).
        ///
        /// # Errors
        ///
        /// OpenSSL's error where `der` begins with no certificate it can
        /// read; [`Refusal::TrailingBytes`] where bytes follow it.
        from_der,
        X509,
        ffi::d2i_X509
    }

    /// Every certificate of `pem`, in order: none for text without one.
    ///
    /// # Errors
    ///
    /// OpenSSL's error where a certificate's block cannot be read.
    pub fn stack_from_pem(pem: &[u8]) -> Result<Vec<X509>, ErrorStack> {
        ffi::init();
        let bio = MemBioSlice::new(pem)?;
        let mut certificates = Vec::new();
        loop {
            // SAFETY: OS-3: the BIO is live for the call; null for the
            // object and the callback's argument ask for a new certificate.
            // OS-8: `refuse_passphrase` is a `pem_password_cb` as the header
            // declares it, and reads nothing through OpenSSL's pointer, which
            // is null: a block under a passphrase is refused, never asked for
            // on the terminal as OpenSSL's default callback would
            // (pem_password_cb(3); archreview-r35 R35-9 (4)).
            let read = unsafe {
                ffi::PEM_read_bio_X509(
                    bio.as_ptr(),
                    ptr::null_mut(),
                    Some(util::refuse_passphrase),
                    ptr::null_mut(),
                )
            };
            if read.is_null() {
                break;
            }
            // SAFETY: OS-4, OS-5: the certificate is not null, and its one
            // reference is ours.
            certificates.push(unsafe { X509::from_ptr(read) });
        }
        // The reading ends with OpenSSL's error: "no start line" where the
        // text holds no further certificate, another where a block is no
        // certificate.
        let stack = ErrorStack::get();
        let ended = stack.errors().last().is_some_and(|last| {
            last.library_code() == ffi::ERR_LIB_PEM
                && last.reason_code() == ffi::PEM_R_NO_START_LINE
        });
        if ended { Ok(certificates) } else { Err(stack) }
    }
}

impl Clone for X509 {
    fn clone(&self) -> X509 {
        X509Ref::to_owned(self)
    }
}

impl Stackable for X509 {
    type StackType = ffi::stack_st_X509;
}

/// The context an extension that refers to the certificates is made in:
/// the issuer's and the subject's, borrowed for `'a`
/// ([`X509Builder::x509v3_context`]).
pub struct X509v3Context<'a>(ffi::X509V3_CTX, PhantomData<&'a X509Ref>);

impl X509v3Context<'_> {
    /// A context that refers to nothing: OpenSSL's structure, all zero
    /// (bindgen's default of its storage), as `X509V3_set_ctx` with nulls
    /// leaves it.
    fn blank() -> ffi::X509V3_CTX {
        ffi::X509V3_CTX {
            _bindgen_opaque_blob: ffi::__BindgenOpaqueArray8::default(),
        }
    }
}

impl fmt::Debug for X509v3Context<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("X509v3Context").finish_non_exhaustive()
    }
}

foreign_type_and_impl_send_sync! {
    type CType = ffi::X509_EXTENSION;
    fn drop = ffi::X509_EXTENSION_free;

    /// An extension of an X.509 v3 certificate; [`extension`] makes the
    /// ones atomos adds.
    pub struct X509Extension;
    /// A borrowed [`X509Extension`].
    pub struct X509ExtensionRef;
}

impl X509Extension {
    /// The extension `name` as OpenSSL's configuration syntax `value`
    /// describes it (`X509V3_EXT_nconf_nid`), made in `context` where it
    /// refers to the certificates.
    ///
    /// `value` is a language that can read files: only the builders of
    /// [`extension`] hand it one, made of fixed words and numbers.
    fn from_configuration(
        context: Option<&X509v3Context<'_>>,
        name: Nid,
        value: &str,
    ) -> Result<X509Extension, ErrorStack> {
        let value = CString::new(value)
            .map_err(|_| ErrorStack::refused(Refusal::InteriorNul(NUL_INSIDE)))?;
        let mut context = context.map_or_else(X509v3Context::blank, |context| context.0);
        ffi::init();
        // SAFETY: OS-2, OS-3, OS-7: OpenSSL is initialised; the context is a
        // copy of ours, whose certificates live for its `'a`; `value` ends in
        // its only NUL; the extension is checked for null before it is owned.
        let extension = cvt_p(unsafe {
            ffi::X509V3_EXT_nconf_nid(
                ptr::null_mut(),
                &raw mut context,
                name.as_raw(),
                value.as_ptr(),
            )
        })?;
        Ok(X509Extension(extension))
    }

    /// The extension of the object identifier `oid`, critical or not, whose
    /// value is the DER `der_contents` (`X509_EXTENSION_create_by_OBJ`).
    ///
    /// # Errors
    ///
    /// OpenSSL's error where it cannot allocate the extension.
    pub fn new_from_der(
        oid: &Asn1ObjectRef,
        critical: bool,
        der_contents: &Asn1OctetStringRef,
    ) -> Result<X509Extension, ErrorStack> {
        ffi::init();
        // SAFETY: OS-2, OS-3, OS-4: OpenSSL is initialised; the object and
        // the value are live for the call, which copies them; the extension
        // is checked for null before it is owned.
        let extension = cvt_p(unsafe {
            ffi::X509_EXTENSION_create_by_OBJ(
                ptr::null_mut(),
                oid.as_ptr(),
                c_int::from(critical),
                der_contents.as_ptr(),
            )
        })?;
        Ok(X509Extension(extension))
    }

    /// The extension `nid`, critical or not, encoded from `value`, OpenSSL's
    /// internal form of it (`X509V3_EXT_i2d`).
    ///
    /// # Safety
    ///
    /// `value` is live for the call and of the type OpenSSL's method for
    /// `nid` encodes: a `STACK_OF(ASN1_OBJECT)` for extendedKeyUsage, a
    /// `GENERAL_NAMES` for subjectAltName.
    // SAFETY: OS-3: the caller's contract, which the call below rests on.
    unsafe fn encoded(
        nid: Nid,
        critical: bool,
        value: *mut c_void,
    ) -> Result<X509Extension, ErrorStack> {
        ffi::init();
        let critical = c_int::from(critical);
        // SAFETY: OS-2, OS-3, OS-4: OpenSSL is initialised; `value` is of the
        // type `nid`'s method encodes (the caller's contract) and is read,
        // not kept; the extension is checked for null before it is owned.
        let extension = cvt_p(unsafe { ffi::X509V3_EXT_i2d(nid.as_raw(), critical, value) })?;
        Ok(X509Extension(extension))
    }
}

impl X509ExtensionRef {
    /// Whether the extension is marked critical
    /// (`X509_EXTENSION_get_critical`): a reader that does not know it must
    /// refuse the certificate (RFC 5280 section 4.2).
    #[must_use]
    #[doc(alias = "X509_EXTENSION_get_critical")]
    pub fn critical(&self) -> bool {
        // SAFETY: OS-3: the extension is live for the borrow.
        unsafe { ffi::X509_EXTENSION_get_critical(self.as_ptr()) > 0 }
    }

    /// The extension's value, `extnValue`: the DER of the extension's own
    /// type, as the bytes of an OCTET STRING (`X509_EXTENSION_get_data`).
    #[must_use]
    #[doc(alias = "X509_EXTENSION_get_data")]
    pub fn data(&self) -> &Asn1OctetStringRef {
        // SAFETY: OS-3, OS-10: the extension is live for the borrow, and its
        // value, a required field it holds in itself (`&ex->value`), is not
        // null and lives with it.
        unsafe { Asn1OctetStringRef::from_ptr(ffi::X509_EXTENSION_get_data(self.as_ptr())) }
    }
}

impl fmt::Debug for X509ExtensionRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("X509Extension").finish_non_exhaustive()
    }
}

impl fmt::Debug for X509Extension {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

/// A name being made, entry by entry.
pub struct X509NameBuilder(X509Name);

impl fmt::Debug for X509NameBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("X509NameBuilder").field(&self.0).finish()
    }
}

impl X509NameBuilder {
    /// A name of no entries (`X509_NAME_new`).
    ///
    /// # Errors
    ///
    /// OpenSSL's error where it cannot allocate the name.
    pub fn new() -> Result<X509NameBuilder, ErrorStack> {
        ffi::init();
        // SAFETY: OS-2, OS-4: OpenSSL is initialised; the name is checked
        // for null before it is owned.
        let name = cvt_p(unsafe { ffi::X509_NAME_new() })?;
        Ok(X509NameBuilder(X509Name(name)))
    }

    /// Appends the entry `field` of the text `value`
    /// (`X509_NAME_add_entry_by_NID`).
    ///
    /// # Errors
    ///
    /// OpenSSL's error where `field` is no attribute it knows, or `value`
    /// is longer than the attribute allows.
    pub fn append_entry_by_nid(&mut self, field: Nid, value: &str) -> Result<(), ErrorStack> {
        let length = c_int::try_from(value.len())
            .map_err(|_| ErrorStack::refused(Refusal::TooLong(TOO_LONG)))?;
        // SAFETY: OS-3, OS-6: the name is ours through `&mut`; `value` is
        // `length` bytes of UTF-8, which OpenSSL copies; -1 and 0 append the
        // entry as a set of its own.
        cvt(unsafe {
            ffi::X509_NAME_add_entry_by_NID(
                self.0.as_ptr(),
                field.as_raw(),
                ffi::MBSTRING_UTF8,
                value.as_ptr(),
                length,
                -1,
                0,
            )
        })?;
        Ok(())
    }

    /// The name, made.
    ///
    /// It is encoded and read back: a name OpenSSL changed holds its
    /// encoding to be computed when it is next read, a write through a
    /// pointer it hands out as constant, which two threads reading the name
    /// at once would race on; the name read back holds its encoding.
    ///
    /// # Errors
    ///
    /// OpenSSL's error where it cannot encode the name or read it back.
    pub fn build(self) -> Result<X509Name, ErrorStack> {
        X509Name::from_der(&self.0.to_der()?)
    }
}

foreign_type_and_impl_send_sync! {
    type CType = ffi::X509_NAME;
    fn drop = ffi::X509_NAME_free;

    /// A distinguished name: the subject's or the issuer's of a
    /// certificate, a sequence of entries such as `CN=example.org`.
    pub struct X509Name;
    /// A borrowed [`X509Name`]: ours, or a certificate's.
    pub struct X509NameRef;
}

impl X509Name {
    /// A builder of a name.
    ///
    /// # Errors
    ///
    /// OpenSSL's error where it cannot allocate the name.
    pub fn builder() -> Result<X509NameBuilder, ErrorStack> {
        X509NameBuilder::new()
    }

    from_der! {
        /// The name `der` encodes, whole (`d2i_X509_NAME`).
        ///
        /// # Errors
        ///
        /// OpenSSL's error where `der` begins with no name it can read;
        /// [`Refusal::TrailingBytes`] where bytes follow it.
        from_der,
        X509Name,
        ffi::d2i_X509_NAME
    }
}

impl X509NameRef {
    /// The entries of the attribute `nid`, in order.
    #[must_use]
    pub fn entries_by_nid(&self, nid: Nid) -> X509NameEntries<'_> {
        X509NameEntries {
            name: self,
            nid: Some(nid),
            location: -1,
        }
    }

    /// Every entry, in order.
    #[must_use]
    pub fn entries(&self) -> X509NameEntries<'_> {
        X509NameEntries {
            name: self,
            nid: None,
            location: -1,
        }
    }

    to_der! {
        /// The name in DER (`i2d_X509_NAME`).
        ///
        /// # Errors
        ///
        /// OpenSSL's error where it cannot encode the name.
        to_der,
        ffi::i2d_X509_NAME
    }
}

impl fmt::Debug for X509NameRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.entries()).finish()
    }
}

impl fmt::Debug for X509Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

/// An iterator over a name's entries, every one or one attribute's.
pub struct X509NameEntries<'a> {
    name: &'a X509NameRef,
    nid: Option<Nid>,
    location: c_int,
}

impl fmt::Debug for X509NameEntries<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("X509NameEntries")
            .field("nid", &self.nid)
            .field("location", &self.location)
            .finish_non_exhaustive()
    }
}

impl<'a> Iterator for X509NameEntries<'a> {
    type Item = &'a X509NameEntryRef;

    fn next(&mut self) -> Option<&'a X509NameEntryRef> {
        let name = self.name.as_ptr();
        // SAFETY: OS-3: the name is live for `'a`. The next entry of the
        // attribute is found after the last one (a negative number past the
        // last), or the next of all is counted against the number of
        // entries.
        let next = unsafe {
            if let Some(nid) = self.nid {
                ffi::X509_NAME_get_index_by_NID(name, nid.as_raw(), self.location)
            } else {
                let next = self.location + 1;
                if next < ffi::X509_NAME_entry_count(name) {
                    next
                } else {
                    -1
                }
            }
        };
        if next < 0 {
            return None;
        }
        self.location = next;
        // SAFETY: OS-3, OS-4: the name is live for `'a`, and its entry at a
        // location below its count is not null and lives with it.
        unsafe {
            X509NameEntryRef::from_const_ptr_opt(ffi::X509_NAME_get_entry(name, self.location))
        }
    }
}

foreign_type_ref_and_impl_send_sync! {
    type CType = ffi::X509_NAME_ENTRY;

    /// An entry of a name, borrowed with it: an attribute and its value.
    pub struct X509NameEntryRef;
}

impl X509NameEntryRef {
    /// The entry's value (`X509_NAME_ENTRY_get_data`).
    #[must_use]
    pub fn data(&self) -> &Asn1StringRef {
        // SAFETY: OS-3, OS-10: the entry is live for the borrow, and its
        // value, a required field, is not null and lives with it.
        unsafe { Asn1StringRef::from_ptr(ffi::X509_NAME_ENTRY_get_data(self.as_ptr())) }
    }

    /// The entry's attribute (`X509_NAME_ENTRY_get_object`).
    #[must_use]
    pub fn object(&self) -> &Asn1ObjectRef {
        // SAFETY: OS-3, OS-10: the entry is live for the borrow, and its
        // attribute, a required field, is not null and lives with it.
        unsafe { Asn1ObjectRef::from_ptr(ffi::X509_NAME_ENTRY_get_object(self.as_ptr())) }
    }
}

impl fmt::Debug for X509NameEntryRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} = {:?}", self.object(), self.data())
    }
}

/// The result of a certificate's verification: OpenSSL's `X509_V_*` code.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct X509VerifyResult(c_int);

impl fmt::Debug for X509VerifyResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("X509VerifyResult")
            .field("code", &self.0)
            .field("error", &self.error_string())
            .finish()
    }
}

impl fmt::Display for X509VerifyResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.error_string())
    }
}

impl X509VerifyResult {
    /// The result of OpenSSL's code `code`.
    pub(crate) fn from_raw(code: c_int) -> X509VerifyResult {
        X509VerifyResult(code)
    }

    /// OpenSSL's code of the result (`X509_V_OK`, `X509_V_ERR_*`), for a
    /// caller that tells one failure from another.
    #[must_use]
    pub fn as_raw(self) -> c_int {
        self.0
    }

    /// The result's sentence in OpenSSL's words
    /// (`X509_verify_cert_error_string`).
    #[must_use]
    pub fn error_string(self) -> &'static str {
        ffi::init();
        let code = c_long::from(self.0);
        // SAFETY: OS-2, OS-7: OpenSSL is initialised; for every code, one it
        // does not know among them, it answers a constant string of the
        // library, ended by its NUL, that lives as long as the program.
        let sentence = unsafe { CStr::from_ptr(ffi::X509_verify_cert_error_string(code)) };
        sentence
            .to_str()
            .unwrap_or("(a sentence of OpenSSL's that is no UTF-8)")
    }

    /// The chain is valid.
    pub const OK: X509VerifyResult = X509VerifyResult(ffi::X509_V_OK);
}

foreign_type_and_impl_send_sync! {
    type CType = ffi::GENERAL_NAME;
    fn drop = ffi::GENERAL_NAME_free;

    /// A name of a subject alternative name extension: a DNS name, a URI,
    /// an address and the other forms RFC 5280 defines.
    pub struct GeneralName;
    /// A borrowed [`GeneralName`].
    pub struct GeneralNameRef;
}

impl GeneralName {
    /// The name of the form `form` whose value, an ASN.1 string of the
    /// type `string_type`, holds a copy of `value`.
    ///
    /// # Safety
    ///
    /// `string_type` is the type `GENERAL_NAME`'s template holds the form
    /// `form` in: `V_ASN1_IA5STRING` for `GEN_DNS`, `GEN_URI` and
    /// `GEN_EMAIL`, `V_ASN1_OCTET_STRING` for `GEN_IPADD`.
    // SAFETY: OS-5: the caller's contract makes the string the one
    // `GENERAL_NAME_free` frees for the form.
    unsafe fn new(
        form: c_int,
        string_type: c_int,
        value: &[u8],
    ) -> Result<GeneralName, ErrorStack> {
        let string = Asn1String::new(string_type, value)?;
        // SAFETY: OS-2, OS-4: OpenSSL is initialised (`Asn1String::new`); the
        // name is checked for null before it is owned.
        let name = cvt_p(unsafe { ffi::GENERAL_NAME_new() })?;
        // SAFETY: OS-4, OS-5: its one reference is ours: freed, with what it
        // holds, on every path from here on.
        let name = unsafe { GeneralName::from_ptr(name) };
        // SAFETY: OS-3, OS-5: the name is ours; the string's one reference
        // moves into it, of the type its form holds (the caller's contract),
        // and is freed with it: its Rust owner is forgotten below.
        unsafe {
            (*name.as_ptr()).type_ = form;
            (*name.as_ptr()).d.ptr = string.as_ptr().cast();
        }
        std::mem::forget(string);
        Ok(name)
    }

    /// A DNS name.
    fn new_dns(dns: &[u8]) -> Result<GeneralName, ErrorStack> {
        // SAFETY: OS-5: a DNS name is an IA5String (RFC 5280, 4.2.1.6).
        unsafe { GeneralName::new(ffi::GEN_DNS, ffi::V_ASN1_IA5STRING, dns) }
    }

    /// A uniform resource identifier.
    fn new_uri(uri: &[u8]) -> Result<GeneralName, ErrorStack> {
        // SAFETY: OS-5: a URI is an IA5String (RFC 5280, 4.2.1.6).
        unsafe { GeneralName::new(ffi::GEN_URI, ffi::V_ASN1_IA5STRING, uri) }
    }

    /// An IPv4 or IPv6 address.
    fn new_ip(ip: IpAddr) -> Result<GeneralName, ErrorStack> {
        let octets = match ip {
            IpAddr::V4(address) => address.octets().to_vec(),
            IpAddr::V6(address) => address.octets().to_vec(),
        };
        // SAFETY: OS-5: an address is an OCTET STRING (RFC 5280, 4.2.1.6).
        unsafe { GeneralName::new(ffi::GEN_IPADD, ffi::V_ASN1_OCTET_STRING, &octets) }
    }
}

impl GeneralNameRef {
    /// The name's form (`GEN_DNS`, ...).
    fn form(&self) -> c_int {
        // SAFETY: OS-3: the name is live for the borrow.
        unsafe { (*self.as_ptr()).type_ }
    }

    /// The name's value as bytes, where its form is `form`, one held in a
    /// string.
    fn string(&self, form: c_int) -> Option<&[u8]> {
        if self.form() != form {
            return None;
        }
        // SAFETY: OS-3: the name is live for the borrow; every form this is
        // asked for (DNS, URI, e-mail, address) holds an ASN.1 string, which
        // `ia5` and `ip` both name, and which lives with the name.
        let string = unsafe { (*self.as_ptr()).d.ia5 };
        // SAFETY: OS-3: the string is a required field of the name's form,
        // not null, borrowed with the name.
        Some(unsafe { Asn1StringRef::from_ptr(string) }.as_slice())
    }

    /// The text of an `IA5String` of the form `form`: ASCII, read as UTF-8
    /// where it is; `None` where it is not.
    fn ia5_string(&self, form: c_int) -> Option<&str> {
        std::str::from_utf8(self.string(form)?).ok()
    }

    /// The name's e-mail address, where it is an `rfc822Name`.
    #[must_use]
    pub(crate) fn email(&self) -> Option<&str> {
        self.ia5_string(ffi::GEN_EMAIL)
    }

    /// The name's DNS name, where it is a `dNSName`.
    #[must_use]
    pub fn dnsname(&self) -> Option<&str> {
        self.ia5_string(ffi::GEN_DNS)
    }

    /// The name's URI, where it is a `uniformResourceIdentifier`.
    #[must_use]
    pub fn uri(&self) -> Option<&str> {
        self.ia5_string(ffi::GEN_URI)
    }

    /// The name's address, 4 or 16 bytes, where it is an `iPAddress`.
    #[must_use]
    pub(crate) fn ipaddress(&self) -> Option<&[u8]> {
        self.string(ffi::GEN_IPADD)
    }

    /// The name's X.500 name, where it is a `directoryName` (RFC 5280
    /// section 4.2.1.6): what a TPM's certificate names its manufacturer,
    /// model and version in (TCG EK Credential Profile section 3.2.9).
    #[must_use]
    pub fn directory_name(&self) -> Option<&X509NameRef> {
        if self.form() != ffi::GEN_DIRNAME {
            return None;
        }
        // SAFETY: OS-3, OS-10: the name is live for the borrow; the union's
        // member of a `directoryName` is `directoryName`, an `X509_NAME` the
        // form's template requires, not null, which lives with the name.
        Some(unsafe { X509NameRef::from_ptr((*self.as_ptr()).d.directoryName) })
    }
}

impl fmt::Debug for GeneralNameRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(text) = self
            .email()
            .or_else(|| self.dnsname())
            .or_else(|| self.uri())
        {
            return f.write_str(text);
        }
        let Some(address) = self.ipaddress() else {
            return f.write_str("(a name of another form)");
        };
        if let Ok(octets) = <[u8; 16]>::try_from(address) {
            fmt::Debug::fmt(&IpAddr::from(octets), f)
        } else if let Ok(octets) = <[u8; 4]>::try_from(address) {
            fmt::Debug::fmt(&IpAddr::from(octets), f)
        } else {
            fmt::Debug::fmt(address, f)
        }
    }
}

impl fmt::Debug for GeneralName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

impl Stackable for GeneralName {
    type StackType = ffi::stack_st_GENERAL_NAME;
}

foreign_type_ref_and_impl_send_sync! {
    type CType = ffi::X509_ALGOR;

    /// An algorithm and its parameters, as a certificate names its
    /// signature's, borrowed with the certificate.
    pub struct X509AlgorithmRef;
}

impl X509AlgorithmRef {
    /// The algorithm's object identifier (`X509_ALGOR_get0`).
    #[must_use]
    pub fn object(&self) -> &Asn1ObjectRef {
        let mut object = ptr::null();
        // SAFETY: OS-3: the algorithm is live for the borrow; nulls for the
        // parameter's type and value ask for the identifier alone.
        unsafe {
            ffi::X509_ALGOR_get0(
                &raw mut object,
                ptr::null_mut(),
                ptr::null_mut(),
                self.as_ptr(),
            );
        }
        // SAFETY: OS-10: the identifier, a required field, is not null (an
        // empty algorithm holds OpenSSL's object of no identifier) and lives
        // with the algorithm.
        unsafe { Asn1ObjectRef::from_const_ptr(object) }
    }
}

impl fmt::Debug for X509AlgorithmRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.object(), f)
    }
}

#[cfg(test)]
mod tests {
    use super::extension::{
        AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage,
        SubjectAlternativeName, SubjectKeyIdentifier,
    };
    use super::store::X509StoreBuilder;
    use super::verify::{X509CheckFlags, X509VerifyParam};
    use super::{
        GeneralName, X509, X509Builder, X509Extension, X509Name, X509NameBuilder, X509StoreContext,
        X509VerifyResult,
    };
    use crate::asn1::{Asn1Integer, Asn1Object, Asn1OctetString, Asn1Time};
    use crate::bn::BigNum;
    use crate::ec::EcGroup;
    use crate::error::Refusal;
    use crate::hash::{self, MessageDigest};
    use crate::nid::Nid;
    use crate::pkey::{PKey, Private};
    use crate::raw::foreign::ForeignTypeRef;
    use crate::raw::sys as ffi;
    use crate::stack::Stack;

    /// The first second the tests' certificates are valid: 2025-01-01.
    const START: i64 = 1_735_689_600;
    /// The last second a root of theirs is valid: 2035-01-01.
    const END: i64 = 2_051_222_400;
    /// The last second a leaf of theirs is valid: 2034-01-01, before its
    /// root.
    const LEAF_END: i64 = 2_019_686_400;
    /// `X509_V_ERR_CERT_HAS_EXPIRED` (`x509_vfy.h`).
    const EXPIRED: i32 = 10;
    /// `X509_V_ERR_HOSTNAME_MISMATCH` (`x509_vfy.h`).
    const HOSTNAME_MISMATCH: i32 = 62;
    /// `X509_V_ERR_IP_ADDRESS_MISMATCH` (`x509_vfy.h`).
    const IP_ADDRESS_MISMATCH: i32 = 64;

    fn key() -> PKey<Private> {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256");
        PKey::generate_ec(&group).expect("a key")
    }

    fn name(common: &str) -> X509Name {
        let mut name = X509NameBuilder::new().expect("a name");
        name.append_entry_by_nid(Nid::COMMONNAME, common)
            .expect("a common name");
        name.build().expect("the name")
    }

    /// A version 3 certificate of `subject` and `key`, valid from `START` to
    /// `END` (a root) or `LEAF_END` (a leaf), with the extensions atomos gives one: an authority where it
    /// has no `issuer` (and signs itself), a TLS peer's otherwise.
    fn certificate(
        subject: &str,
        key: &PKey<Private>,
        issuer: Option<(&X509, &PKey<Private>)>,
        alternative: Option<&SubjectAlternativeName>,
    ) -> X509 {
        let mut builder = X509::builder().expect("a builder");
        builder.set_version(2).expect("version 3");
        let serial = Asn1Integer::from_bn(&BigNum::from_u32(7).expect("7")).expect("a serial");
        builder.set_serial_number(&serial).expect("the serial");
        builder
            .set_subject_name(&name(subject))
            .expect("the subject");
        match issuer {
            Some((above, _)) => builder.set_issuer_name(above.subject_name()),
            None => builder.set_issuer_name(&name(subject)),
        }
        .expect("the issuer");
        builder.set_pubkey(key).expect("the key");
        let start = Asn1Time::from_unix(START).expect("the start");
        let end =
            Asn1Time::from_unix(if issuer.is_none() { END } else { LEAF_END }).expect("the end");
        builder.set_not_before(&start).expect("the start");
        builder.set_not_after(&end).expect("the end");
        let mut constraints = BasicConstraints::new();
        let mut usage = KeyUsage::new();
        constraints.critical();
        usage.critical();
        if issuer.is_none() {
            constraints.ca().pathlen(0);
            usage.key_cert_sign().crl_sign();
        } else {
            usage.digital_signature();
            let purposes = ExtendedKeyUsage::new()
                .server_auth()
                .client_auth()
                .build()
                .expect("the purposes");
            builder.append_extension(&purposes).expect("added");
        }
        builder
            .append_extension(constraints.build().expect("the constraints"))
            .expect("added");
        builder
            .append_extension(usage.build().expect("the usage"))
            .expect("added");
        let identifier = SubjectKeyIdentifier::new()
            .build(&builder.x509v3_context(None))
            .expect("the key identifier");
        builder.append_extension(identifier).expect("added");
        let authority = AuthorityKeyIdentifier::new()
            .keyid(true)
            .build(&builder.x509v3_context(issuer.map(|(above, _)| &**above)))
            .expect("the authority's key identifier");
        builder.append_extension(authority).expect("added");
        if let Some(alternative) = alternative {
            let names = alternative.build().expect("the alternative names");
            builder.append_extension(names).expect("added");
        }
        let signer = issuer.map_or(key, |(_, above)| above);
        builder
            .sign(signer, MessageDigest::sha256())
            .expect("signed");
        builder.build()
    }

    /// A root and a leaf it signed, of the names `example.org`,
    /// `https://example.org/`, `192.0.2.1` and `2001:db8::1`, with their
    /// keys.
    fn chain() -> (X509, PKey<Private>, X509, PKey<Private>) {
        let root_key = key();
        let root = certificate("root", &root_key, None, None);
        let leaf_key = key();
        let mut names = SubjectAlternativeName::new();
        names
            .dns("example.org")
            .uri("https://example.org/")
            .ip("192.0.2.1")
            .ip("2001:db8::1");
        let leaf = certificate("leaf", &leaf_key, Some((&root, &root_key)), Some(&names));
        (root, root_key, leaf, leaf_key)
    }

    /// A certificate of no field but the extension of `oid`, its value the
    /// DER `value`.
    fn with_extension(oid: &str, value: &[u8]) -> X509 {
        with_extensions(&[(oid, false, value)])
    }

    /// A certificate of no field but its validity, which DER cannot leave
    /// out, and `extensions`, in their order: each its object identifier,
    /// whether it is critical, and its value's DER.
    fn with_extensions(extensions: &[(&str, bool, &[u8])]) -> X509 {
        let key = key();
        let mut builder = X509Builder::new().expect("a builder");
        let start = Asn1Time::from_unix(START).expect("the start");
        let end = Asn1Time::from_unix(END).expect("the end");
        builder.set_not_before(&start).expect("the start");
        builder.set_not_after(&end).expect("the end");
        for (oid, critical, value) in extensions {
            let extension = X509Extension::new_from_der(
                &Asn1Object::from_str(oid).expect("an identifier"),
                *critical,
                &Asn1OctetString::new_from_bytes(value).expect("a value"),
            )
            .expect("an extension");
            builder.append_extension(&extension).expect("added");
        }
        builder.set_pubkey(&key).expect("the key");
        builder.sign(&key, MessageDigest::sha256()).expect("signed");
        builder.build()
    }

    fn text(certificate: &X509) -> String {
        String::from_utf8(certificate.to_text().expect("the text")).expect("UTF-8")
    }

    #[test]
    fn a_built_certificate_reads_back_what_it_was_given() {
        let (root, root_key, leaf, leaf_key) = chain();
        let common = |name: &super::X509NameRef| {
            let mut entries = name.entries_by_nid(Nid::COMMONNAME);
            let first = entries.next().expect("a common name").data().to_string();
            assert!(entries.next().is_none());
            assert!(entries.next().is_none(), "the end stays the end");
            first.expect("text")
        };
        assert_eq!(common(leaf.subject_name()), "leaf");
        assert_eq!(common(leaf.issuer_name()), "root");
        assert_eq!(
            leaf.serial_number().to_bn().expect("a number").to_vec(),
            [7]
        );
        assert_eq!(
            leaf.not_before(),
            Asn1Time::from_unix(START).expect("the start")
        );
        assert_eq!(
            leaf.not_after(),
            Asn1Time::from_unix(LEAF_END).expect("the end")
        );
        assert_eq!(
            leaf.signature_algorithm()
                .object()
                .nid()
                .short_name()
                .expect("a name"),
            "ecdsa-with-SHA256"
        );
        assert!(leaf.public_key().expect("its key").public_eq(&leaf_key));
        assert!(leaf.verify(&root_key).expect("checked"));
        assert!(!leaf.verify(&leaf_key).expect("checked"));
        let der = leaf.to_der().expect("DER");
        let digest = leaf.digest(MessageDigest::sha256()).expect("a digest");
        assert_eq!(
            &*digest,
            &*hash::hash(MessageDigest::sha256(), &der).expect("the digest")
        );
        assert!(
            leaf.to_pem()
                .expect("PEM")
                .starts_with(b"-----BEGIN CERTIFICATE-----\n")
        );
        let read = X509::from_der(&der).expect("read back");
        assert_eq!(read.subject_name_hash(), leaf.subject_name_hash());
        assert_eq!(read.to_der().expect("DER"), der);
        assert_ne!(root.to_der().expect("DER"), der);
        assert_eq!(leaf.clone().to_der().expect("DER"), der);
        assert_eq!((*leaf).to_owned().to_der().expect("DER"), der);
        let leaf_text = text(&leaf);
        let root_text = text(&root);
        assert!(root_text.contains("CA:TRUE, pathlen:0"), "{root_text}");
        assert!(
            root_text.contains("Certificate Sign, CRL Sign"),
            "{root_text}"
        );
        assert!(leaf_text.contains("CA:FALSE"), "{leaf_text}");
        assert!(
            leaf_text.contains("X509v3 Key Usage: critical\n                Digital Signature"),
            "{leaf_text}"
        );
        assert!(
            leaf_text.contains("TLS Web Server Authentication, TLS Web Client Authentication"),
            "{leaf_text}"
        );
        assert!(
            leaf_text.contains("X509v3 Authority Key Identifier"),
            "{leaf_text}"
        );
    }

    #[test]
    fn a_certificate_s_alternative_names_read_back_by_their_forms() {
        let (root, _, leaf, _) = chain();
        assert!(root.subject_alt_names().is_none());
        let names = leaf.subject_alt_names().expect("alternative names");
        let names: Vec<_> = names.iter().collect();
        assert_eq!(names[0].dnsname(), Some("example.org"));
        assert_eq!(names[0].email(), None);
        assert_eq!(names[0].ipaddress(), None);
        assert_eq!(names[1].uri(), Some("https://example.org/"));
        assert_eq!(names[2].ipaddress(), Some(&[192, 0, 2, 1][..]));
        assert_eq!(
            format!("{names:?}"),
            "[example.org, https://example.org/, 192.0.2.1, 2001:db8::1]"
        );
    }

    #[test]
    fn alternative_names_of_other_forms_are_shown_by_their_form() {
        let shown = |value: &[u8]| {
            let certificate = with_extension("2.5.29.17", value);
            let names = certificate.subject_alt_names().expect("alternative names");
            let name = names.iter().next().expect("a name");
            (format!("{name:?}"), name.email().map(ToOwned::to_owned))
        };
        assert_eq!(
            shown(b"\x30\x05\x81\x03a@b"),
            ("a@b".to_owned(), Some("a@b".to_owned()))
        );
        assert_eq!(
            shown(b"\x30\x07\x87\x05\x01\x02\x03\x04\x05").0,
            "[1, 2, 3, 4, 5]"
        );
        assert_eq!(
            shown(b"\x30\x04\x88\x02\x2a\x03").0,
            "(a name of another form)"
        );
        assert_eq!(shown(b"\x30\x03\x82\x01\xff").0, "(a name of another form)");
    }

    /// A root without the extension says none; a leaf of both handshakes
    /// says both.
    #[test]
    fn a_certificate_s_extended_key_usage_reads_back_as_built() {
        let (root, _, leaf, _) = chain();
        assert_eq!(root.extended_key_usage(), None);
        assert_eq!(
            leaf.extended_key_usage(),
            Some(super::X509ExtendedKeyUsage::SSL_SERVER | super::X509ExtendedKeyUsage::SSL_CLIENT)
        );
        assert!(crate::error::ErrorStack::get().errors().is_empty());
    }

    /// Verifies: an authority, its path length and its key's identifier
    /// read back as built, and a certificate without them reads none.
    /// Technique: equivalence classes -- an authority bounded to none below
    /// it, an authority with no bound, a leaf, and a certificate of no
    /// extension. Oracle: the extensions as built (RFC 5280, 4.2.1.2 and
    /// 4.2.1.9).
    #[test]
    fn an_authority_its_path_length_and_its_key_identifier_read_back_as_built() {
        let (root, _, leaf, _) = chain();
        assert!(root.is_authority());
        assert_eq!(root.path_length(), Some(0));
        let identifier = root.subject_key_id().expect("an identifier");
        assert_eq!(
            identifier.len(),
            20,
            "a SHA-1 of the key, RFC 5280's first way"
        );
        assert!(!leaf.is_authority());
        assert_eq!(leaf.path_length(), None);
        // basicConstraints, an authority with no path length: 30 03 01 01 ff.
        let unbounded = with_extension("2.5.29.19", b"\x30\x03\x01\x01\xff");
        assert!(unbounded.is_authority());
        assert_eq!(unbounded.path_length(), None);
        // subjectKeyIdentifier, the octets 01 02 03: 04 03 01 02 03.
        let named = with_extension("2.5.29.14", b"\x04\x03\x01\x02\x03");
        assert_eq!(named.subject_key_id(), Some(&[1, 2, 3][..]));
        assert!(!named.is_authority());
        assert!(crate::error::ErrorStack::get().errors().is_empty());
    }

    /// Verifies: a certificate's `nameConstraints` is read back as the
    /// bytes of its value, and one without has none. Technique:
    /// specification-based. Oracle: the DER written into the extension.
    #[test]
    fn name_constraints_read_back_as_written() {
        // NameConstraints, permittedSubtrees [0] of one GeneralSubtree, the
        // dNSName [2] `a.test`: 30 0c a0 0a 30 08 82 06 "a.test".
        let written = b"\x30\x0c\xa0\x0a\x30\x08\x82\x06a.test";
        let constrained = with_extension("2.5.29.30", written);
        assert_eq!(constrained.name_constraints(), Some(&written[..]));
        let (root, _, _, _) = chain();
        assert_eq!(root.name_constraints(), None);
    }

    /// An extension that does not decode is no alternative name, and leaves
    /// no error of OpenSSL's behind for the next call to take for its own.
    #[test]
    fn an_alternative_name_extension_that_does_not_decode_is_none() {
        let certificate = with_extension("2.5.29.17", b"\x05\x00");
        assert!(certificate.subject_alt_names().is_none());
        assert!(crate::error::ErrorStack::get().errors().is_empty());
    }

    /// Pins OS-10 for `X509_EXTENSION_get_data`: an extension is found by
    /// its identifier, critical or not, with its value's DER, in a
    /// certificate built and in one read back from DER; one it does not
    /// carry is none, and one it carries twice is refused (RFC 5280
    /// section 4.2).
    #[test]
    fn an_extension_is_found_once_by_its_identifier_with_its_criticality_and_value() {
        let aaguid = "1.3.6.1.4.1.45724.1.1.4";
        let value: &[u8] =
            b"\x04\x10\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff";
        let built = with_extensions(&[(aaguid, false, value), ("1.2.3.4", true, &b"\x05\x00"[..])]);
        let read = X509::from_der(&built.to_der().expect("DER")).expect("read back");
        let object = |oid: &str| Asn1Object::from_str(oid).expect("an identifier");
        for certificate in [&built, &read] {
            let found = certificate
                .extension_by_object(&object(aaguid))
                .expect("once")
                .expect("found");
            assert!(!found.critical());
            assert_eq!(found.data().as_slice(), value);
            let critical = certificate
                .extension_by_object(&object("1.2.3.4"))
                .expect("once")
                .expect("found");
            assert!(critical.critical());
            assert_eq!(critical.data().as_slice(), b"\x05\x00");
            assert!(
                certificate
                    .extension_by_object(&object("2.5.29.17"))
                    .expect("not twice")
                    .is_none()
            );
        }
        let twice = with_extensions(&[(aaguid, false, value), (aaguid, false, value)]);
        let refused = twice
            .extension_by_object(&object(aaguid))
            .expect_err("refused");
        assert_eq!(
            refused.errors()[0].data(),
            Some("a certificate that carries an extension more than once")
        );
        assert!(crate::error::ErrorStack::get().errors().is_empty());
    }

    /// A `directoryName` is read as the X.500 name it holds, its entries'
    /// attributes and values as written; a name of another form has none,
    /// and a directory name is no name of another form.
    #[test]
    fn a_directory_name_is_read_as_its_name_and_no_other_form() {
        // GeneralNames { directoryName [4] { RDNSequence { SET { SEQUENCE {
        // 2.23.133.2.1, UTF8String "AB" } } } }, dNSName [2] "a" }
        let certificate = with_extension(
            "2.5.29.17",
            b"\x30\x16\xa4\x11\x30\x0f\x31\x0d\x30\x0b\x06\x05\x67\x81\x05\x02\x01\
              \x0c\x02AB\x82\x01a",
        );
        let names = certificate.subject_alt_names().expect("alternative names");
        let names: Vec<_> = names.iter().collect();
        let directory = names[0].directory_name().expect("a directory name");
        let entries: Vec<_> = directory.entries().collect();
        assert_eq!(entries.len(), 1);
        let manufacturer = Asn1Object::from_str("2.23.133.2.1").expect("an identifier");
        assert_eq!(*entries[0].object(), *manufacturer);
        assert_eq!(entries[0].data().to_string().expect("text"), "AB");
        assert_eq!(names[0].dnsname(), None);
        assert_eq!(names[1].dnsname(), Some("a"));
        assert!(names[1].directory_name().is_none());
    }

    /// Every required field a reader returns borrowed is there, in a
    /// certificate `X509_new` made and in one `d2i_X509` read.
    ///
    /// Verifies: OS-10
    #[test]
    fn an_empty_certificate_holds_every_required_field() {
        let empty = X509Builder::new().expect("a builder").build();
        let (_, _, leaf, _) = chain();
        let read = X509::from_der(&leaf.to_der().expect("DER")).expect("read back");
        for certificate in [&empty, &read] {
            let raw = certificate.as_ptr();
            let mut algorithm = std::ptr::null();
            // SAFETY: OS-3: the certificate is live; each call reads a field.
            let fields = unsafe {
                ffi::X509_get0_signature(std::ptr::null_mut(), &raw mut algorithm, raw);
                [
                    ffi::X509_get_subject_name(raw).cast::<u8>(),
                    ffi::X509_get_issuer_name(raw).cast(),
                    ffi::X509_getm_notBefore(raw).cast(),
                    ffi::X509_getm_notAfter(raw).cast(),
                    ffi::X509_get_serialNumber(raw).cast(),
                    algorithm.cast_mut().cast(),
                ]
            };
            assert!(fields.iter().all(|field| !field.is_null()));
            let mut object = std::ptr::null();
            // SAFETY: OS-3: the algorithm is the certificate's, live.
            unsafe {
                ffi::X509_ALGOR_get0(
                    &raw mut object,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    algorithm,
                );
            }
            assert!(!object.is_null());
        }
        assert_eq!(empty.signature_algorithm().object().to_string(), "");
        assert_eq!(
            empty.not_after().to_string(),
            "(a time OpenSSL cannot print)"
        );
        let now = Asn1Time::days_from_now(0).expect("now");
        assert!(empty.not_after().diff(&now).is_err());
        assert!(empty.public_key().is_err());
        let shown = format!("{empty:?}");
        assert!(shown.starts_with("X509 { serial_number: \"0\", signature_algorithm: , issuer: [], subject: [], not_before: (a time"), "{shown}");
        assert!(!shown.contains("public_key"), "{shown}");
    }

    #[test]
    fn a_certificate_is_shown_with_its_fields() {
        let (root, _, leaf, _) = chain();
        let leaf_shown = format!("{leaf:?}");
        assert!(leaf_shown.starts_with("X509 { serial_number: \"07\", signature_algorithm: ecdsa-with-SHA256, issuer: [commonName = \"root\"], subject: [commonName = \"leaf\"], subject_alt_names: [example.org"), "{leaf_shown}");
        assert!(leaf_shown.contains("not_before: Jan  1 00:00:00 2025 GMT, not_after: Jan  1 00:00:00 2034 GMT, public_key: "), "{leaf_shown}");
        assert!(!format!("{root:?}").contains("subject_alt_names"));
        let mut builder = X509Builder::new().expect("a builder");
        builder.set_version(2).expect("version 3");
        assert!(format!("{builder:?}").starts_with("X509Builder(X509 { "));
        assert_eq!(
            format!("{:?}", builder.x509v3_context(None)),
            "X509v3Context { .. }"
        );
        assert_eq!(
            format!("{:?}", root.signature_algorithm()),
            "ecdsa-with-SHA256"
        );
    }

    /// A configuration text with a NUL inside, which OpenSSL would read up
    /// to the NUL alone, is refused before OpenSSL reads it (OS-7).
    #[test]
    fn an_extension_s_configuration_with_a_nul_inside_is_refused() {
        let refused = X509Extension::from_configuration(None, Nid::BASIC_CONSTRAINTS, "CA:FALSE\0")
            .expect_err("a NUL inside");
        assert!(
            matches!(refused.refusal(), Some(Refusal::InteriorNul(_))),
            "{}",
            atomos_error::said(&refused)
        );
        assert!(
            X509Extension::from_configuration(None, Nid::BASIC_CONSTRAINTS, "CA:FALSE").is_ok()
        );
    }

    #[test]
    fn a_certificate_is_read_from_der_and_pem_and_refused_from_other_bytes() {
        let (_, _, leaf, _) = chain();
        let from_der = X509::from_der(&leaf.to_der().expect("DER")).expect("from DER");
        let from_pem = X509::from_pem(&leaf.to_pem().expect("PEM")).expect("from PEM");
        assert_eq!(from_der.to_der().expect("DER"), leaf.to_der().expect("DER"));
        assert_eq!(from_pem.to_der().expect("DER"), leaf.to_der().expect("DER"));
        assert!(X509::from_der(b"").is_err());
        assert!(X509::from_der(b"\x30\x03\x02\x01\x00").is_err());
        // The certificate and a byte after it: one DER value is the whole.
        let mut longer = leaf.to_der().expect("DER");
        longer.push(0);
        let refused = X509::from_der(&longer).expect_err("a byte after the certificate");
        assert_eq!(
            refused.refusal(),
            Some(Refusal::TrailingBytes),
            "{}",
            atomos_error::said(&refused)
        );
        assert!(X509::from_pem(b"no certificate").is_err());
    }

    #[test]
    fn every_certificate_of_a_pem_text_is_read_in_order() {
        let (root, _, leaf, _) = chain();
        let mut pem = root.to_pem().expect("PEM");
        pem.extend(leaf.to_pem().expect("PEM"));
        let read = X509::stack_from_pem(&pem).expect("two certificates");
        assert_eq!(read.len(), 2);
        assert_eq!(read[0].to_der().expect("DER"), root.to_der().expect("DER"));
        assert_eq!(read[1].to_der().expect("DER"), leaf.to_der().expect("DER"));
        assert!(X509::stack_from_pem(b"").expect("none").is_empty());
        assert!(
            X509::stack_from_pem(b"no certificate here")
                .expect("none")
                .is_empty()
        );
    }

    /// Verifies: a certificate's block under a passphrase is refused by the
    /// reader of a chain at once, its passphrase asked of nobody -- OpenSSL's
    /// default callback would ask the terminal, and say first that it could
    /// not where there is none. Technique: error guessing, the one input
    /// that calls the callback. Oracle: `pem_password_cb(3)` and `PEM_do_header`
    /// -- a callback answering below zero fails the read with "bad password
    /// read" alone.
    #[test]
    fn a_certificate_block_under_a_passphrase_is_refused_unasked() {
        let (root, _, _, _) = chain();
        let pem = String::from_utf8(root.to_pem().expect("PEM")).expect("text");
        let encrypted = pem.replacen(
            "-----BEGIN CERTIFICATE-----\n",
            "-----BEGIN CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: \
             AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\n",
            1,
        );
        let refused = X509::stack_from_pem(encrypted.as_bytes()).expect_err("refused");
        let reasons: Vec<_> = refused
            .errors()
            .iter()
            .map(crate::error::Error::reason)
            .collect();
        assert_eq!(
            reasons,
            [Some("bad password read")],
            "{}",
            atomos_error::said(&refused)
        );
    }

    #[test]
    fn a_certificate_block_that_is_no_certificate_is_refused() {
        let (root, _, _, _) = chain();
        let mut pem = root.to_pem().expect("PEM");
        pem.extend(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
        assert!(X509::stack_from_pem(&pem).is_err());
    }

    /// Verifies `leaf` against a store of `root` at the time `at`, with
    /// `prepare` setting the parameters' further asks; the verification's
    /// result, its depth and the certificate it is about.
    fn verified(
        root: &X509,
        leaf: &X509,
        at: i64,
        prepare: impl FnOnce(&mut X509VerifyParam),
    ) -> (bool, X509VerifyResult, u32, Option<X509>) {
        let mut store = X509StoreBuilder::new().expect("a store");
        store.add_cert(root).expect("the root");
        let mut parameters = X509VerifyParam::new().expect("parameters");
        parameters.set_time(at);
        prepare(&mut parameters);
        store.set_param(&parameters).expect("the parameters");
        let store = store.build();
        let chain = Stack::new().expect("an empty chain");
        let mut context = X509StoreContext::new().expect("a context");
        let found = context
            .init(&store, leaf, &chain, |context| {
                let index = X509StoreContext::ssl_index().expect("the slot");
                assert!(context.ex_data(index).is_none(), "no connection");
                let valid = context.verify_cert()?;
                let current = context.current_cert().map(ToOwned::to_owned);
                Ok((valid, context.error(), context.error_depth(), current))
            })
            .expect("verified");
        // Pins OS-3 for `init`: outside it the context reaches no
        // certificate it borrowed.
        assert!(context.verify_cert().is_err());
        assert!(context.current_cert().is_none());
        found
    }

    #[test]
    fn a_chain_to_a_trusted_root_verifies_within_its_validity_alone() {
        let (root, _, leaf, _) = chain();
        let (valid, result, depth, _) = verified(&root, &leaf, START + 1_000, |_| {});
        assert!(valid);
        assert_eq!(result, X509VerifyResult::OK);
        assert_eq!(depth, 0);
        let (valid, result, depth, current) = verified(&root, &leaf, LEAF_END + 1, |_| {});
        assert!(!valid);
        assert_eq!(result, X509VerifyResult::from_raw(EXPIRED));
        assert_eq!(result.as_raw(), EXPIRED);
        assert_eq!(result.to_string(), "certificate has expired");
        assert_eq!(depth, 0);
        assert_eq!(
            current
                .expect("the certificate it is about")
                .to_der()
                .expect("DER"),
            leaf.to_der().expect("DER")
        );
    }

    #[test]
    fn a_host_or_address_the_certificate_does_not_carry_fails_verification() {
        let (root, _, leaf, _) = chain();
        let at = START + 1_000;
        let host = |host: &'static str| {
            move |parameters: &mut X509VerifyParam| parameters.set_host(host).expect("a host")
        };
        let address = |ip: &'static str| {
            move |parameters: &mut X509VerifyParam| {
                parameters
                    .set_ip(ip.parse().expect("an address"))
                    .expect("an address");
            }
        };
        assert!(verified(&root, &leaf, at, host("example.org")).0);
        let mismatch = verified(&root, &leaf, at, host("example.com"));
        assert_eq!(mismatch.1, X509VerifyResult::from_raw(HOSTNAME_MISMATCH));
        assert!(verified(&root, &leaf, at, address("2001:db8::1")).0);
        let mismatch = verified(&root, &leaf, at, address("192.0.2.2"));
        assert_eq!(mismatch.1, X509VerifyResult::from_raw(IP_ADDRESS_MISMATCH));
    }

    #[test]
    fn a_partial_wildcard_matches_only_where_the_flags_allow_it() {
        let root_key = key();
        let root = certificate("root", &root_key, None, None);
        let mut names = SubjectAlternativeName::new();
        names.critical().dns("f*.example.org");
        let leaf = certificate("leaf", &key(), Some((&root, &root_key)), Some(&names));
        assert!(text(&leaf).contains("X509v3 Subject Alternative Name: critical"));
        let at = START + 1_000;
        assert!(
            verified(&root, &leaf, at, |parameters| parameters
                .set_host("foo.example.org")
                .expect("a host"))
            .0
        );
        let refused = verified(&root, &leaf, at, |parameters| {
            parameters.set_hostflags(X509CheckFlags::NO_PARTIAL_WILDCARDS);
            parameters.set_host("foo.example.org").expect("a host");
        });
        assert_eq!(refused.1, X509VerifyResult::from_raw(HOSTNAME_MISMATCH));
    }

    #[test]
    fn a_store_shows_and_hands_out_its_certificates() {
        let (root, _, _, _) = chain();
        let mut builder = X509StoreBuilder::new().expect("a store");
        assert_eq!(format!("{builder:?}"), "X509StoreBuilder { .. }");
        builder.add_cert(root.clone()).expect("the root");
        let store = builder.build();
        let certificates = store.all_certificates().expect("its certificates");
        assert_eq!(certificates.len(), 1);
        assert_eq!(
            certificates
                .iter()
                .next()
                .expect("the root")
                .to_der()
                .expect("DER"),
            root.to_der().expect("DER")
        );
        assert!(
            format!("{store:?}")
                .starts_with("X509Store { certificates: Some([X509 { serial_number: \"07\"")
        );
        let context = X509StoreContext::new().expect("a context");
        assert_eq!(
            format!("{context:?}"),
            "X509StoreContext { error: X509VerifyResult { code: 0, error: \"ok\" }, error_depth: 0, .. }"
        );
    }

    #[test]
    fn a_verification_s_code_reads_as_openssl_s_sentence() {
        assert_eq!(X509VerifyResult::OK.to_string(), "ok");
        assert_eq!(
            format!("{:?}", X509VerifyResult::OK),
            "X509VerifyResult { code: 0, error: \"ok\" }"
        );
        assert_eq!(
            X509VerifyResult::from_raw(12_345).error_string(),
            "unknown certificate verification error"
        );
    }

    #[test]
    fn each_extension_builder_writes_the_extension_asked_for() {
        let key = key();
        let mut builder = X509Builder::new().expect("a builder");
        builder.set_pubkey(&key).expect("the key");
        let issuer = X509Builder::new().expect("an issuer").build();
        assert!(
            AuthorityKeyIdentifier::new()
                .keyid(true)
                .build(&builder.x509v3_context(Some(&issuer)))
                .is_err(),
            "an issuer without a key identifier, asked for always"
        );
        let nothing = AuthorityKeyIdentifier::new().build(&builder.x509v3_context(Some(&issuer)));
        assert!(
            nothing.is_err(),
            "an identifier that asks for nothing is refused"
        );
        let unasked = AuthorityKeyIdentifier::new()
            .keyid(false)
            .build(&builder.x509v3_context(Some(&issuer)));
        assert!(unasked.is_ok());
        assert!(KeyUsage::new().build().is_err(), "a key usage of no usage");
        assert!(
            SubjectAlternativeName::new()
                .ip("no address")
                .build()
                .is_err()
        );
        assert_eq!(
            format!("{:?}", BasicConstraints::new().critical().ca().pathlen(3)),
            "BasicConstraints { critical: true, ca: true, pathlen: Some(3) }"
        );
        assert_eq!(
            format!("{:?}", KeyUsage::new().digital_signature()),
            "KeyUsage { critical: false, usages: [\"digitalSignature\"] }"
        );
        assert_eq!(
            format!("{:?}", ExtendedKeyUsage::new().server_auth()),
            "ExtendedKeyUsage { purposes: [\"serverAuth\"] }"
        );
        assert_eq!(
            format!("{:?}", SubjectKeyIdentifier::new()),
            "SubjectKeyIdentifier"
        );
        assert_eq!(
            format!("{:?}", AuthorityKeyIdentifier::new().keyid(true)),
            "AuthorityKeyIdentifier { keyid: Some(true) }"
        );
        assert_eq!(
            format!(
                "{:?}",
                SubjectAlternativeName::new().dns("a").uri("b").ip("c")
            ),
            "SubjectAlternativeName { critical: false, entries: [Dns(\"a\"), Uri(\"b\"), Ip(\"c\")] }"
        );
        let unconstrained = BasicConstraints::new().build().expect("an extension");
        assert_eq!(format!("{unconstrained:?}"), "X509Extension { .. }");
        assert_eq!(format!("{:?}", *unconstrained), "X509Extension { .. }");
    }

    #[test]
    fn an_extension_is_made_from_its_identifier_and_der() {
        let certificate = with_extension("2.5.29.19", b"\x30\x03\x01\x01\xff");
        let der = certificate.to_der().expect("DER");
        let expected = b"\x30\x0c\x06\x03\x55\x1d\x13\x04\x05\x30\x03\x01\x01\xff";
        assert!(der.windows(expected.len()).any(|window| window == expected));
    }

    #[test]
    fn a_certificate_that_cannot_be_signed_or_checked_is_refused() {
        let key = key();
        let mut builder = X509Builder::new().expect("a builder");
        builder.set_pubkey(&key).expect("the key");
        assert!(builder.sign(&key, MessageDigest::null()).is_err());
    }

    /// The subject of rust-openssl's test certificate.
    const SUBJECT_DER: &[u8] = &[
        48, 90, 49, 11, 48, 9, 6, 3, 85, 4, 6, 19, 2, 65, 85, 49, 19, 48, 17, 6, 3, 85, 4, 8, 12,
        10, 83, 111, 109, 101, 45, 83, 116, 97, 116, 101, 49, 33, 48, 31, 6, 3, 85, 4, 10, 12, 24,
        73, 110, 116, 101, 114, 110, 101, 116, 32, 87, 105, 100, 103, 105, 116, 115, 32, 80, 116,
        121, 32, 76, 116, 100, 49, 19, 48, 17, 6, 3, 85, 4, 3, 12, 10, 102, 111, 111, 98, 97, 114,
        46, 99, 111, 109,
    ];

    #[test]
    fn a_name_is_read_from_der_and_written_back_as_itself() {
        let name = X509Name::from_der(SUBJECT_DER).expect("a name");
        assert_eq!(name.to_der().expect("DER"), SUBJECT_DER);
        assert!(X509Name::from_der(&[SUBJECT_DER, &[0x30, 0x00]].concat()).is_err());
        let mut entries = name.entries();
        assert_eq!(
            format!("{entries:?}"),
            "X509NameEntries { nid: None, location: -1, .. }"
        );
        assert_eq!(entries.by_ref().count(), 4);
        assert!(entries.next().is_none(), "the end stays the end");
        assert_eq!(
            format!("{name:?}"),
            "[countryName = \"AU\", stateOrProvinceName = \"Some-State\", organizationName = \"Internet Widgits Pty Ltd\", commonName = \"foobar.com\"]"
        );
        let mut builder = X509Name::builder().expect("a builder");
        builder
            .append_entry_by_nid(Nid::COMMONNAME, "a")
            .expect("an entry");
        assert_eq!(
            format!("{builder:?}"),
            "X509NameBuilder([commonName = \"a\"])"
        );
        assert!(X509Name::from_der(b"\x30").is_err());
    }

    #[test]
    fn a_name_entry_openssl_refuses_is_an_error() {
        let mut builder = X509NameBuilder::new().expect("a builder");
        assert!(builder.append_entry_by_nid(Nid::from_raw(-1), "a").is_err());
        assert!(
            builder
                .append_entry_by_nid(Nid::COMMONNAME, &"a".repeat(65))
                .is_err()
        );
    }

    /// Pins OS-6 for the lengths a name and an alternative name are handed
    /// over with: a value longer than an `int` counts is refused, never cut
    /// to what a cast would leave. Zeroed pages the allocator maps and
    /// nothing writes: no memory is used.
    #[test]
    fn a_value_longer_than_openssl_counts_is_refused() {
        let long = vec![0_u8; usize::try_from(i32::MAX).expect("fits") + 1];
        assert!(GeneralName::new_dns(&long).is_err());
        let short = GeneralName::new_dns(b"example.org").expect("a name");
        assert_eq!(format!("{short:?}"), "example.org");
        let text = std::str::from_utf8(&long).expect("NUL bytes are UTF-8");
        let mut builder = X509NameBuilder::new().expect("a builder");
        assert!(builder.append_entry_by_nid(Nid::COMMONNAME, text).is_err());
    }
}

// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! A store of trusted certificates, the anchors a chain is verified
//! against, built once and then only read.

use std::fmt;
use std::mem;

use crate::error::ErrorStack;
use crate::raw::foreign::{ForeignType, ForeignTypeRef, foreign_type_and_impl_send_sync};
use crate::raw::sys as ffi;
use crate::stack::Stack;
use crate::x509::verify::X509VerifyParamRef;
use crate::x509::{X509, X509Ref};
use crate::{cvt, cvt_p};

foreign_type_and_impl_send_sync! {
    type CType = ffi::X509_STORE;
    fn drop = ffi::X509_STORE_free;

    /// A store being built: certificates and parameters are added to it,
    /// then [`build`](Self::build) makes it an [`X509Store`].
    pub struct X509StoreBuilder;
    /// A borrowed [`X509StoreBuilder`].
    pub struct X509StoreBuilderRef;
}

impl X509StoreBuilder {
    /// `X509_STORE_new()` (`openssl/x509_vfy.h`): an empty store.
    ///
    /// # Errors
    ///
    /// OpenSSL's error where it cannot allocate the store.
    #[doc(alias = "X509_STORE_new")]
    pub fn new() -> Result<X509StoreBuilder, ErrorStack> {
        ffi::init();
        // SAFETY: OS-2, OS-4: OpenSSL is initialised; the store is checked
        // for null before it is owned.
        let store = cvt_p(unsafe { ffi::X509_STORE_new() })?;
        Ok(X509StoreBuilder(store))
    }

    /// The store, built: from here on it is only read.
    #[must_use]
    pub fn build(self) -> X509Store {
        let store = X509Store(self.0);
        // The store's one reference moves to `store`: the builder must not
        // free it too (OS-5).
        mem::forget(self);
        store
    }
}

impl X509StoreBuilderRef {
    /// `X509_STORE_add_cert()` (`openssl/x509_vfy.h`): adds `certificate` to
    /// the trusted ones; the store takes a reference of its own.
    ///
    /// # Errors
    ///
    /// OpenSSL's error where it cannot add the certificate.
    #[doc(alias = "X509_STORE_add_cert")]
    pub fn add_cert(&mut self, certificate: impl AsRef<X509Ref>) -> Result<(), ErrorStack> {
        // SAFETY: OS-3, OS-5: the store is ours through `&mut`, the
        // certificate live for the call; the store takes its own reference
        // (`X509_STORE_add_cert` counts it up), ours stays with the caller.
        cvt(unsafe { ffi::X509_STORE_add_cert(self.as_ptr(), certificate.as_ref().as_ptr()) })?;
        Ok(())
    }

    /// `X509_STORE_set1_param()` (`openssl/x509_vfy.h`): sets the parameters
    /// a chain is verified with; the store takes a copy.
    ///
    /// # Errors
    ///
    /// OpenSSL's error where it cannot copy them.
    #[doc(alias = "X509_STORE_set1_param")]
    pub fn set_param(&mut self, param: &X509VerifyParamRef) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the store is ours through `&mut`, the parameters
        // live for the call, which copies them.
        cvt(unsafe { ffi::X509_STORE_set1_param(self.as_ptr(), param.as_ptr()) })?;
        Ok(())
    }
}

impl fmt::Debug for X509StoreBuilderRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("X509StoreBuilder").finish_non_exhaustive()
    }
}

impl fmt::Debug for X509StoreBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

foreign_type_and_impl_send_sync! {
    type CType = ffi::X509_STORE;
    fn drop = ffi::X509_STORE_free;

    /// A store of trusted certificates, built.
    pub struct X509Store;
    /// A borrowed [`X509Store`]: ours, or a TLS context's.
    pub struct X509StoreRef;
}

impl X509StoreRef {
    /// `X509_STORE_get1_all_certs()` (`openssl/x509_vfy.h`): the certificates
    /// in the store, each with a reference of its own.
    ///
    /// # Errors
    ///
    /// OpenSSL's error where it cannot allocate the stack.
    #[doc(alias = "X509_STORE_get1_all_certs")]
    pub fn all_certificates(&self) -> Result<Stack<X509>, ErrorStack> {
        // SAFETY: OS-3, OS-4: the store is live for the borrow; the new
        // stack is checked for null before it is owned.
        let certificates = cvt_p(unsafe { ffi::X509_STORE_get1_all_certs(self.as_ptr()) })?;
        // SAFETY: OS-4, OS-5: the stack and a reference of each certificate
        // in it are ours (`get1`).
        Ok(unsafe { Stack::from_ptr(certificates) })
    }
}

impl fmt::Debug for X509StoreRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("X509Store")
            .field("certificates", &self.all_certificates().ok())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for X509Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

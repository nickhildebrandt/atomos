// SPDX-License-Identifier: Apache-2.0

//! Follows `openssl`: `src/x509/verify.rs`; changed by atomos as the crate's
//! `ATTRIBUTION.md` says file by file.
//!
//! The parameters of a certificate's verification: the name or address
//! the peer's certificate must carry, how a wildcard in it may match, the
//! handshake it must be good for, and the time the chain is verified at.

use core::ffi::{c_int, c_uint};
use std::fmt;
use std::net::IpAddr;

use bitflags::bitflags;
use libc::time_t;

use crate::error::ErrorStack;
use crate::raw::foreign::{ForeignTypeRef, foreign_type_and_impl_send_sync};
use crate::raw::sys as ffi;
use crate::{cvt, cvt_p};

bitflags! {
    /// How a host name is matched against a certificate's names
    /// (`X509_VERIFY_PARAM_set_hostflags`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    #[repr(transparent)]
    pub struct X509CheckFlags: c_uint {
        /// A wildcard matches a whole label only: `*.example.org`, never
        /// `w*.example.org`.
        const NO_PARTIAL_WILDCARDS = ffi::X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS.cast_unsigned();
        /// The subject's common name is never taken for a DNS name, also
        /// where the certificate carries no alternative DNS name (RFC 6125
        /// section 6.4.4 permits that fallback; atomos's certificates never
        /// need it).
        const NEVER_CHECK_SUBJECT = ffi::X509_CHECK_FLAG_NEVER_CHECK_SUBJECT.cast_unsigned();
    }
}

/// The handshake a chain must be good for (`X509_PURPOSE_*`): OpenSSL
/// holds the leaf's key usage and every certificate's extended key usage of
/// the chain to it, an authority's included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum X509Purpose {
    /// A TLS client's (`X509_PURPOSE_SSL_CLIENT`).
    SslClient,
    /// A TLS server's (`X509_PURPOSE_SSL_SERVER`).
    SslServer,
}

impl X509Purpose {
    /// OpenSSL's number for it.
    fn id(self) -> c_int {
        match self {
            Self::SslClient => ffi::X509_PURPOSE_SSL_CLIENT,
            Self::SslServer => ffi::X509_PURPOSE_SSL_SERVER,
        }
    }
}

foreign_type_and_impl_send_sync! {
    type CType = ffi::X509_VERIFY_PARAM;
    fn drop = ffi::X509_VERIFY_PARAM_free;

    /// The parameters of a verification, owned: a store takes a copy of
    /// them ([`X509StoreBuilderRef::set_param`](crate::x509::store::X509StoreBuilderRef::set_param)).
    pub struct X509VerifyParam;
    /// Borrowed parameters of a verification: ours, or a TLS connection's.
    pub struct X509VerifyParamRef;
}

impl X509VerifyParam {
    /// `X509_VERIFY_PARAM_new()` (`openssl/x509_vfy.h`): parameters that ask
    /// for nothing beyond the chain itself.
    ///
    /// # Errors
    ///
    /// OpenSSL's error where it cannot allocate them.
    #[doc(alias = "X509_VERIFY_PARAM_new")]
    pub fn new() -> Result<X509VerifyParam, ErrorStack> {
        ffi::init();
        // SAFETY: OS-2, OS-4: OpenSSL is initialised; the parameters are
        // checked for null before they are owned.
        let parameters = cvt_p(unsafe { ffi::X509_VERIFY_PARAM_new() })?;
        Ok(X509VerifyParam(parameters))
    }
}

impl fmt::Debug for X509VerifyParamRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("X509VerifyParam").finish_non_exhaustive()
    }
}

impl fmt::Debug for X509VerifyParam {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

impl X509VerifyParamRef {
    /// `X509_VERIFY_PARAM_set_hostflags()` (`openssl/x509_vfy.h`): how the
    /// host name is matched.
    #[doc(alias = "X509_VERIFY_PARAM_set_hostflags")]
    pub fn set_hostflags(&mut self, hostflags: X509CheckFlags) {
        // SAFETY: OS-3: the parameters are ours through `&mut`.
        unsafe { ffi::X509_VERIFY_PARAM_set_hostflags(self.as_ptr(), hostflags.bits()) }
    }

    /// `X509_VERIFY_PARAM_set1_host()` (`openssl/x509_vfy.h`): the DNS name
    /// the certificate must carry; the empty name asks for none.
    ///
    /// # Errors
    ///
    /// OpenSSL's error where `host` holds a NUL, or it cannot copy it.
    #[doc(alias = "X509_VERIFY_PARAM_set1_host")]
    pub fn set_host(&mut self, host: &str) -> Result<(), ErrorStack> {
        // A length of 0 makes OpenSSL measure the name with `strlen`: the
        // empty name is handed over as a string of its NUL alone.
        let name = if host.is_empty() { "\0" } else { host };
        // SAFETY: OS-3, OS-6: the parameters are ours through `&mut`; `name`
        // holds at least `host.len()` bytes, which OpenSSL copies, and for
        // the empty name the NUL `strlen` stops at.
        cvt(unsafe {
            ffi::X509_VERIFY_PARAM_set1_host(self.as_ptr(), name.as_ptr().cast(), host.len())
        })?;
        Ok(())
    }

    /// The IPv4 or IPv6 address the certificate must carry
    /// (`X509_VERIFY_PARAM_set1_ip`).
    ///
    /// # Errors
    ///
    /// OpenSSL's error where it cannot copy the address.
    pub(crate) fn set_ip(&mut self, ip: IpAddr) -> Result<(), ErrorStack> {
        let octets = match ip {
            IpAddr::V4(address) => address.octets().to_vec(),
            IpAddr::V6(address) => address.octets().to_vec(),
        };
        // SAFETY: OS-3, OS-6: the parameters are ours through `&mut`;
        // `octets` is the address's 4 or 16 bytes, which OpenSSL copies.
        cvt(unsafe {
            ffi::X509_VERIFY_PARAM_set1_ip(self.as_ptr(), octets.as_ptr(), octets.len())
        })?;
        Ok(())
    }

    /// `X509_VERIFY_PARAM_set_auth_level()` (`openssl/x509_vfy.h`): the
    /// security level a chain is held to outside TLS, as OpenSSL's security
    /// levels count it: from 1, no signature over SHA-1 or MD5; from 2, no
    /// key weaker than 112 bits (RSA of 2048 bits). Where none is set, a
    /// chain is held to none.
    #[doc(alias = "X509_VERIFY_PARAM_set_auth_level")]
    pub fn set_auth_level(&mut self, level: c_int) {
        // SAFETY: OS-3: the parameters are ours through `&mut`.
        unsafe { ffi::X509_VERIFY_PARAM_set_auth_level(self.as_ptr(), level) }
    }

    /// `X509_VERIFY_PARAM_set_purpose()` (`openssl/x509_vfy.h`): the
    /// handshake the chain must be good for.
    ///
    /// # Errors
    ///
    /// OpenSSL's error where it knows no such purpose.
    #[doc(alias = "X509_VERIFY_PARAM_set_purpose")]
    pub fn set_purpose(&mut self, purpose: X509Purpose) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the parameters are ours through `&mut`; the purpose
        // is one of OpenSSL's own numbers, which it looks up.
        cvt(unsafe { ffi::X509_VERIFY_PARAM_set_purpose(self.as_ptr(), purpose.id()) })?;
        Ok(())
    }

    /// `X509_VERIFY_PARAM_set_time()` (`openssl/x509_vfy.h`): the time the
    /// chain is verified at, in seconds after the Unix epoch, in place of the
    /// present.
    #[doc(alias = "X509_VERIFY_PARAM_set_time")]
    pub fn set_time(&mut self, time: time_t) {
        // SAFETY: OS-3: the parameters are ours through `&mut`.
        unsafe { ffi::X509_VERIFY_PARAM_set_time(self.as_ptr(), time) }
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::{X509CheckFlags, X509Purpose, X509VerifyParam};

    /// Verifies: OS-3, OS-6, REQ-CRYPTO-278. Technique: partition. Oracle: specification.
    #[test]
    fn parameters_take_a_host_an_address_a_time_a_level_and_flags() {
        let mut parameters = X509VerifyParam::new().expect("parameters");
        parameters.set_host("example.org").expect("a host");
        parameters.set_host("").expect("no host");
        parameters
            .set_ip("192.0.2.1".parse::<IpAddr>().expect("an IPv4 address"))
            .expect("an IPv4 address");
        parameters
            .set_ip("2001:db8::1".parse::<IpAddr>().expect("an IPv6 address"))
            .expect("an IPv6 address");
        parameters.set_hostflags(
            X509CheckFlags::NO_PARTIAL_WILDCARDS | X509CheckFlags::NEVER_CHECK_SUBJECT,
        );
        parameters.set_time(0);
        parameters.set_auth_level(2);
        for purpose in [X509Purpose::SslClient, X509Purpose::SslServer] {
            parameters
                .set_purpose(purpose)
                .expect("a purpose OpenSSL knows");
        }
        assert_eq!(format!("{parameters:?}"), "X509VerifyParam { .. }");
    }

    /// Verifies: OS-6, OS-7. Technique: partition. Oracle: specification.
    ///
    /// Pins OS-6 for `X509_VERIFY_PARAM_set1_host`: a name with a NUL inside
    /// is refused, never cut at the NUL.
    #[test]
    fn a_host_with_a_nul_inside_is_refused() {
        let mut parameters = X509VerifyParam::new().expect("parameters");
        assert!(parameters.set_host("example.org\0evil.example").is_err());
    }
}

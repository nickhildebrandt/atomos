// SPDX-License-Identifier: Apache-2.0

//! Follows `openssl`: `src/x509/verify.rs`; changed by atomos as the crate's
//! `ATTRIBUTION.md` says file by file.
//!
//! The parameters of a certificate's verification: the name or address
//! the peer's certificate must carry, matched in the one way RFC 9525
//! allows, the handshake it must be good for, and the time the chain is
//! verified at.

use core::ffi::{c_int, c_uint};
use std::fmt;
use std::net::IpAddr;

use libc::time_t;

use crate::error::ErrorStack;
use crate::raw::foreign::{ForeignTypeRef, foreign_type_and_impl_send_sync};
use crate::raw::sys as ffi;
use crate::{cvt, cvt_p};

/// How a host name is matched against a certificate's names
/// (`X509_VERIFY_PARAM_set_hostflags`), the one way every verification of
/// a name takes, set with the name itself ([`X509VerifyParamRef::set_host`]):
/// the certificate's subject alternative names of the DNS kind alone, never
/// its subject's Common Name -- which OpenSSL otherwise consults where the
/// certificate carries no DNS name (RFC 9525 section 2 and Appendix A: a
/// client must not seek a match in the Common Name) -- and a wildcard only
/// as a whole left-most label, `*.example.org`, never `w*.example.org`
/// (RFC 9525 section 6.3).
const HOST_CHECK: c_uint = ffi::X509_CHECK_FLAG_NEVER_CHECK_SUBJECT.cast_unsigned()
    | ffi::X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS.cast_unsigned();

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
    /// `X509_VERIFY_PARAM_set1_host()` (`openssl/x509_vfy.h`): the DNS name
    /// the certificate must carry, matched by `HOST_CHECK`
    /// (`X509_VERIFY_PARAM_set_hostflags()`); the empty name asks for none.
    ///
    /// # Errors
    ///
    /// OpenSSL's error where `host` holds a NUL, or it cannot copy it.
    #[doc(alias = "X509_VERIFY_PARAM_set1_host")]
    #[doc(alias = "X509_VERIFY_PARAM_set_hostflags")]
    pub fn set_host(&mut self, host: &str) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the parameters are ours through `&mut`.
        unsafe { ffi::X509_VERIFY_PARAM_set_hostflags(self.as_ptr(), HOST_CHECK) }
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

    use super::{HOST_CHECK, X509Purpose, X509VerifyParam};

    /// Verifies: REQ-CRYPTO-278. Technique: decision-table. Oracle: specification.
    ///
    /// Each flag of `X509_check_host(3)`, as `<openssl/x509v3.h>` defines it: the Common Name never
    /// consulted (`X509_CHECK_FLAG_NEVER_CHECK_SUBJECT`, `0x20`, RFC 9525 section 2), a partial
    /// wildcard never matched (`X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS`, `0x4`, section 6.3), and
    /// nothing else asked -- not the subject always (`0x1`), not every wildcard refused (`0x2`),
    /// not a wildcard over several labels (`0x8`), not one name's subdomains (`0x10`).
    #[test]
    fn a_host_is_matched_by_its_alternative_names_alone_and_whole_label_wildcards() {
        assert_eq!(HOST_CHECK, 0x20 | 0x4);
    }

    /// Verifies: OS-3, OS-6, REQ-CRYPTO-278. Technique: partition. Oracle: specification.
    #[test]
    fn parameters_take_a_host_an_address_a_time_and_a_level() {
        let mut parameters = X509VerifyParam::new().expect("parameters");
        parameters.set_host("example.org").expect("a host");
        parameters.set_host("").expect("no host");
        parameters
            .set_ip("192.0.2.1".parse::<IpAddr>().expect("an IPv4 address"))
            .expect("an IPv4 address");
        parameters
            .set_ip("2001:db8::1".parse::<IpAddr>().expect("an IPv6 address"))
            .expect("an IPv6 address");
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

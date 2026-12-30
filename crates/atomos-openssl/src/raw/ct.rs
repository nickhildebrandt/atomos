// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Certificate Transparency's signed certificate timestamps (RFC 6962
//! section 3.2) as a certificate embeds them, read by OpenSSL 3.5's `ct`
//! part (`<openssl/ct.h>`; `SCT_new(3)`, `X509_get_ext_d2i(3)`): which
//! log took the certificate in, and at which moment.
//!
//! A certificate a public authority issues carries the timestamps its logs
//! gave it in an extension of its own (RFC 6962 section 3.3,
//! `1.3.6.1.4.1.11129.2.4.2`, OpenSSL's `NID_ct_precert_scts`). Mozilla's
//! CRLite asks a certificate by them -- whether the moment a log gave lies
//! in what the revocation list has read of that log (decision 0415) -- so
//! they are read here, by OpenSSL's own decoder, and never by a parser of
//! atomos's. Only what a timestamp says is read: its version, its log and
//! its moment; its signature is the log's, which no client of atomos's
//! judges (a timestamp counts for the revocation list's coverage alone).
//!
//! ```
//! use atomos_openssl::asn1::Asn1Time;
//! use atomos_openssl::ec::EcGroup;
//! use atomos_openssl::hash::MessageDigest;
//! use atomos_openssl::nid::Nid;
//! use atomos_openssl::pkey::PKey;
//! use atomos_openssl::x509::{X509, X509Name};
//!
//! let curve = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
//! let key = PKey::generate_ec(&curve)?;
//! let mut name = X509Name::builder()?;
//! name.append_entry_by_nid(Nid::COMMONNAME, "a root")?;
//! let name = name.build()?;
//! let not_before = Asn1Time::from_unix(1_767_225_600)?;
//! let not_after = Asn1Time::from_unix(2_082_758_400)?;
//! let mut builder = X509::builder()?;
//! builder.set_version(2)?;
//! builder.set_subject_name(&name)?;
//! builder.set_issuer_name(&name)?;
//! builder.set_pubkey(&key)?;
//! builder.set_not_before(&not_before)?;
//! builder.set_not_after(&not_after)?;
//! builder.sign(&key, MessageDigest::sha256())?;
//!
//! // A certificate of no log's embeds no timestamp.
//! assert!(builder.build().signed_certificate_timestamps().is_none());
//! # Ok::<(), atomos_openssl::error::ErrorStack>(())
//! ```

use std::fmt;
use std::ptr;
use std::slice;

use crate::raw::foreign::{ForeignTypeRef, foreign_type_and_impl_send_sync};
use crate::raw::sys as ffi;
use crate::stack::Stackable;

foreign_type_and_impl_send_sync! {
    type CType = ffi::SCT;
    fn drop = ffi::SCT_free;

    /// A signed certificate timestamp (RFC 6962 section 3.2; `SCT_new(3)`):
    /// a log's promise to publish a certificate, and the moment it gave.
    pub struct Sct;
    /// A borrowed [`Sct`].
    pub struct SctRef;
}

impl Stackable for Sct {
    type StackType = ffi::stack_st_SCT;
}

impl SctRef {
    /// `SCT_get_version()` (`openssl/ct.h`): whether it is of version 1,
    /// the one RFC 6962 defines and the only one whose log and moment are
    /// read.
    #[must_use]
    #[doc(alias = "SCT_get_version")]
    pub fn is_v1(&self) -> bool {
        // SAFETY: OS-3: the timestamp is live for the borrow.
        unsafe { ffi::SCT_get_version(self.as_ptr()) == ffi::sct_version_t_SCT_VERSION_V1 }
    }

    /// `SCT_get0_log_id()` (`openssl/ct.h`): the identifier of the log
    /// that gave it -- for version 1 the SHA-256 of the log's key, 32 bytes
    /// (RFC 6962 section 3.2) -- empty where it holds none.
    #[must_use]
    #[doc(alias = "SCT_get0_log_id")]
    pub fn log_id(&self) -> &[u8] {
        let mut identifier: *mut u8 = ptr::null_mut();
        // SAFETY: OS-3: the timestamp is live for the borrow, `identifier`
        // for the call, which points it at the timestamp's own bytes and
        // answers their length.
        let length = unsafe { ffi::SCT_get0_log_id(self.as_ptr(), &raw mut identifier) };
        if identifier.is_null() || length == 0 {
            return &[];
        }
        // SAFETY: OS-4, OS-6: OpenSSL answered the timestamp's own
        // `length` bytes, not null, which live as long as the timestamp the
        // borrow holds.
        unsafe { slice::from_raw_parts(identifier, length) }
    }

    /// `SCT_get_timestamp()` (`openssl/ct.h`): the moment the log gave, in
    /// milliseconds since 1970 (RFC 6962 section 3.2).
    #[must_use]
    #[doc(alias = "SCT_get_timestamp")]
    pub fn timestamp(&self) -> u64 {
        // SAFETY: OS-3: the timestamp is live for the borrow.
        unsafe { ffi::SCT_get_timestamp(self.as_ptr()) }
    }
}

impl fmt::Debug for SctRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sct")
            .field("v1", &self.is_v1())
            .field("log_id", &self.log_id())
            .field("timestamp", &self.timestamp())
            .finish()
    }
}

impl fmt::Debug for Sct {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

#[cfg(test)]
mod tests {
    use crate::raw::sys as ffi;

    /// Verifies: REQ-REVOCATION-24. Technique: partition. Oracle: specification.
    ///
    /// A timestamp's version is RFC 6962's v1, 0 on the wire, or OpenSSL's
    /// own mark of one not set, -1: the two values `SctRef::is_v1` tells
    /// apart.
    #[test]
    fn the_versions_are_rfc_6962_s_and_openssl_s_unset_one() {
        // RFC 6962 3.2: `enum { v1(0), (255) } Version`; OpenSSL marks a
        // timestamp of no version read with -1 (`<openssl/ct.h>`).
        assert_eq!(ffi::sct_version_t_SCT_VERSION_V1, 0);
        assert_eq!(ffi::sct_version_t_SCT_VERSION_NOT_SET, -1);
    }

    /// Verifies: OS-4. Technique: partition. Oracle: specification.
    ///
    /// A timestamp that holds nothing yet -- `SCT_new(3)`'s, its version
    /// not set -- names no log and no moment, and shows so, owned and
    /// borrowed alike.
    #[test]
    fn a_timestamp_of_no_log_names_none_and_shows_so() {
        use crate::raw::foreign::ForeignType;

        // SAFETY: OS-4: `SCT_new` answers a timestamp of its own, or null.
        let made = unsafe { ffi::SCT_new() };
        assert!(!made.is_null(), "a timestamp");
        // SAFETY: OS-4: `made` is not null and the timestamp is its own,
        // which the owner frees once.
        let empty = unsafe { super::Sct::from_ptr(made) };
        assert!(!empty.is_v1());
        assert_eq!(empty.log_id(), b"");
        assert_eq!(empty.timestamp(), 0);
        let shown = "Sct { v1: false, log_id: [], timestamp: 0 }";
        assert_eq!(format!("{empty:?}"), shown);
        assert_eq!(format!("{:?}", *empty), shown);
    }
}

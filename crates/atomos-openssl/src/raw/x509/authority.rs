// SPDX-License-Identifier: Apache-2.0

//! Follows `openssl`: `src/x509/mod.rs`; changed by atomos as the crate's
//! `ATTRIBUTION.md` says file by file.
//!
//! What a certificate says of itself as an authority: whether its
//! `basicConstraints` make it one and how many authorities they let stand
//! below it (RFC 5280, 4.2.1.9), whether its key may sign certificates
//! (4.2.1.3), and its key's identifier (4.2.1.2).

use super::X509Ref;
use crate::asn1::Asn1StringRef;
use crate::raw::foreign::ForeignTypeRef;
use crate::raw::sys as ffi;

impl X509Ref {
    /// `X509_get_extension_flags()` (`openssl/x509v3.h`): whether the
    /// certificate is an authority's: its `basicConstraints` says `cA` (RFC
    /// 5280, 4.2.1.9; the flag `EXFLAG_CA`), whatever its key usage says.
    #[doc(alias = "X509_get_extension_flags")]
    #[must_use]
    pub fn is_authority(&self) -> bool {
        // SAFETY: OS-3: the certificate is live for the borrow; OpenSSL
        // decodes its extensions into the certificate's own cache once,
        // under the certificate's lock, and reads it.
        let flags = unsafe { ffi::X509_get_extension_flags(self.as_ptr()) };
        flags & ffi::EXFLAG_CA.cast_unsigned() != 0
    }

    /// `X509_get_key_usage()` (`openssl/x509v3.h`): whether its key may
    /// sign certificates -- its `keyUsage` says `keyCertSign` (RFC 5280,
    /// 4.2.1.3), or it has no `keyUsage`, which allows every use.
    #[doc(alias = "X509_get_key_usage")]
    #[must_use]
    pub fn signs_certificates(&self) -> bool {
        // SAFETY: OS-3: as for `is_authority`.
        let usages = unsafe { ffi::X509_get_key_usage(self.as_ptr()) };
        // The extension's absence is `UINT32_MAX`, every bit set.
        usages & ffi::KU_KEY_CERT_SIGN.cast_unsigned() != 0
    }

    /// `X509_get_pathlen()` (`openssl/x509.h`): how many authorities its
    /// `basicConstraints` lets stand below it, or `None` where they say no
    /// bound (-1 then).
    #[doc(alias = "X509_get_pathlen")]
    #[must_use]
    pub fn path_length(&self) -> Option<u32> {
        // SAFETY: OS-3: as for `is_authority`.
        let length = unsafe { ffi::X509_get_pathlen(self.as_ptr()) };
        u32::try_from(length).ok()
    }

    /// `X509_get0_subject_key_id()` (`openssl/x509v3.h`): its
    /// `subjectKeyIdentifier`'s value, the key identifier's bytes, or `None`
    /// where it has none.
    #[doc(alias = "X509_get0_subject_key_id")]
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
}

#[cfg(test)]
mod tests {
    use super::super::tests::{chain, with_extension, with_extensions};

    /// Verifies: an authority's path length and its key's identifier read
    /// back as built, and a certificate without them reads none.
    /// Technique: equivalence classes -- an authority bounded to none below
    /// it, an authority with no bound, a leaf, and a certificate of no
    /// extension. Oracle: the extensions as built (RFC 5280, 4.2.1.2 and
    /// 4.2.1.9).
    #[test]
    fn an_authority_s_path_length_and_its_key_identifier_read_back_as_built() {
        let (root, _, leaf, _) = chain();
        assert_eq!(root.path_length(), Some(0));
        let identifier = root.subject_key_id().expect("an identifier");
        assert_eq!(
            identifier.len(),
            20,
            "a SHA-1 of the key, RFC 5280's first way"
        );
        assert_eq!(leaf.path_length(), None);
        // basicConstraints, an authority with no path length: 30 03 01 01 ff.
        let unbounded = with_extension("2.5.29.19", b"\x30\x03\x01\x01\xff");
        assert!(unbounded.is_authority());
        assert_eq!(unbounded.path_length(), None);
        // subjectKeyIdentifier, the octets 01 02 03: 04 03 01 02 03.
        let named = with_extension("2.5.29.14", b"\x04\x03\x01\x02\x03");
        assert_eq!(named.subject_key_id(), Some(&[1, 2, 3][..]));
        assert!(crate::error::ErrorStack::get().errors().is_empty());
    }

    /// Verifies: an authority whose `keyUsage` leaves `keyCertSign` out
    /// signs no certificates, while one whose `keyUsage` says it, or that
    /// has no `keyUsage`, does. Technique: equivalence classes of the key
    /// usage. Oracle: RFC 5280, 4.2.1.3.
    #[test]
    fn an_authority_signs_certificates_unless_its_key_usage_leaves_it_out() {
        // basicConstraints, an authority: 30 03 01 01 ff.
        let authority = ("2.5.29.19", false, &b"\x30\x03\x01\x01\xff"[..]);
        // keyUsage, digitalSignature alone (bit 0): 03 02 07 80.
        let signing = ("2.5.29.15", false, &b"\x03\x02\x07\x80"[..]);
        // keyUsage, keyCertSign alone (bit 5): 03 02 02 04.
        let certifying = ("2.5.29.15", false, &b"\x03\x02\x02\x04"[..]);
        let left_out = with_extensions(&[authority, signing]);
        assert!(left_out.is_authority(), "its basicConstraints say so");
        assert!(!left_out.signs_certificates());
        assert!(with_extensions(&[authority, certifying]).signs_certificates());
        assert!(with_extensions(&[authority]).signs_certificates());
        let (root, _, _, _) = chain();
        assert!(root.signs_certificates());
        assert!(crate::error::ErrorStack::get().errors().is_empty());
    }
}

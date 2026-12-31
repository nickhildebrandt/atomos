// SPDX-License-Identifier: Apache-2.0

//! Follows `openssl`: `src/nid.rs`; changed by atomos as the crate's
//! `ATTRIBUTION.md` says file by file.
//!
//! OpenSSL's numeric identifiers of objects (NIDs): the number OpenSSL
//! knows an algorithm, a curve, an extension or a name's attribute by, with
//! its short and long names from OpenSSL's table of objects.

use core::ffi::c_int;
use std::ffi::CStr;
use std::fmt;
use std::str;

use crate::cvt_p;
use crate::error::{ErrorStack, Refusal};
use crate::raw::sys as ffi;

/// The algorithms a signature algorithm is made of, as OpenSSL's table of
/// signature identifiers (`OBJ_find_sigid_algs`) pairs them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignatureAlgorithms {
    /// The signature's digest, or OpenSSL's `NID_undef` where the
    /// algorithm names none (Ed25519 signs the message itself).
    pub digest: Nid,
}

/// A numeric identifier of an OpenSSL object.
///
/// An object of OpenSSL's -- an algorithm, a curve, an extension, an
/// attribute of a name -- has a short name, a long name and a number, its
/// NID; code names one by the number, as the constants below do.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Nid(c_int);

impl Nid {
    /// The identifier OpenSSL numbers `raw`.
    #[must_use]
    pub const fn from_raw(raw: c_int) -> Nid {
        Nid(raw)
    }

    /// The number OpenSSL knows this identifier by.
    #[must_use]
    pub(crate) const fn as_raw(self) -> c_int {
        self.0
    }

    /// `OBJ_find_sigid_algs()` (`openssl/objects.h`): the algorithms a
    /// signature algorithm is made of, or `None` where this identifier is no
    /// signature algorithm.
    #[doc(alias = "OBJ_find_sigid_algs")]
    #[must_use]
    pub fn signature_algorithms(self) -> Option<SignatureAlgorithms> {
        let mut digest = 0;
        let mut key = 0;
        // SAFETY: OS-1, OS-6: two integers of ours for OpenSSL's answers,
        // each borrowed for the call alone.
        let found = unsafe { ffi::OBJ_find_sigid_algs(self.0, &raw mut digest, &raw mut key) };
        (found == 1).then_some(SignatureAlgorithms {
            digest: Nid(digest),
        })
    }

    /// `OBJ_nid2ln()` (`openssl/objects.h`): the identifier's long name in
    /// OpenSSL's table.
    ///
    /// # Errors
    ///
    /// OpenSSL's error where the table holds no object of this number.
    #[doc(alias = "OBJ_nid2ln")]
    pub fn long_name(self) -> Result<&'static str, ErrorStack> {
        // SAFETY: OS-1: `OBJ_nid2ln` takes any number and answers null for
        // one it does not know, which `name` refuses.
        name(unsafe { ffi::OBJ_nid2ln(self.0) })
    }

    /// `OBJ_nid2sn()` (`openssl/objects.h`): the identifier's short name in
    /// OpenSSL's table.
    ///
    /// # Errors
    ///
    /// OpenSSL's error where the table holds no object of this number.
    #[doc(alias = "OBJ_nid2sn")]
    pub fn short_name(self) -> Result<&'static str, ErrorStack> {
        self.short_name_c()?
            .to_str()
            .map_err(|_| ErrorStack::refused(Refusal::NotUtf8(NOT_UTF8)))
    }

    /// `OBJ_nid2sn()` (`openssl/objects.h`): the identifier's short name as
    /// OpenSSL's C string, for a parameter that names it (a provider reads
    /// a UTF-8 parameter up to its NUL).
    ///
    /// # Errors
    ///
    /// OpenSSL's error where the table holds no object of this number.
    #[doc(alias = "OBJ_nid2sn")]
    pub(crate) fn short_name_c(self) -> Result<&'static CStr, ErrorStack> {
        // SAFETY: OS-1: `OBJ_nid2sn` takes any number and answers null for
        // one it does not know, which `c_name` refuses.
        c_name(unsafe { ffi::OBJ_nid2sn(self.0) })
    }

    /// The elliptic curve NIST P-256 (`prime256v1`, `secp256r1`).
    pub const X9_62_PRIME256V1: Nid = Nid(ffi::NID_X9_62_prime256v1);
    /// The elliptic curve NIST P-384 (`secp384r1`).
    pub const SECP384R1: Nid = Nid(ffi::NID_secp384r1);
    /// The elliptic curve NIST P-521 (`secp521r1`), named where a key
    /// someone else signed with is read, never a key atomos makes.
    pub const SECP521R1: Nid = Nid(ffi::NID_secp521r1);
    /// The signature algorithm ECDSA over SHA-384.
    pub const ECDSA_WITH_SHA384: Nid = Nid(ffi::NID_ecdsa_with_SHA384);
    /// The digest MD5, named where a certificate is read, never signed with.
    pub const MD5: Nid = Nid(ffi::NID_md5);
    /// The digest SHA-1, named where a certificate is read, never signed
    /// with.
    pub const SHA1: Nid = Nid(ffi::NID_sha1);
    /// The digest SHA-256.
    pub const SHA256: Nid = Nid(ffi::NID_sha256);
    /// The digest SHA-384.
    pub const SHA384: Nid = Nid(ffi::NID_sha384);
    /// The digest SHA-512.
    pub const SHA512: Nid = Nid(ffi::NID_sha512);
    /// A certification request's attribute `extensionRequest` (PKCS 9, RFC
    /// 2985 section 5.4.2): the extensions it asks its certificate to carry.
    pub const EXT_REQ: Nid = Nid(ffi::NID_ext_req);
    /// A name's attribute `commonName` (CN).
    pub const COMMONNAME: Nid = Nid(ffi::NID_commonName);
    /// A name's attribute `countryName` (C), ISO 3166-1's two letters.
    pub const COUNTRYNAME: Nid = Nid(ffi::NID_countryName);
    /// The certificate extension subjectKeyIdentifier.
    pub(crate) const SUBJECT_KEY_IDENTIFIER: Nid = Nid(ffi::NID_subject_key_identifier);
    /// The certificate extension keyUsage.
    pub const KEY_USAGE: Nid = Nid(ffi::NID_key_usage);
    /// The certificate extension subjectAltName.
    pub const SUBJECT_ALT_NAME: Nid = Nid(ffi::NID_subject_alt_name);
    /// The certificate extension basicConstraints.
    pub const BASIC_CONSTRAINTS: Nid = Nid(ffi::NID_basic_constraints);
    /// The certificate extension authorityKeyIdentifier.
    pub(crate) const AUTHORITY_KEY_IDENTIFIER: Nid = Nid(ffi::NID_authority_key_identifier);
    /// The certificate extension extendedKeyUsage.
    pub const EXT_KEY_USAGE: Nid = Nid(ffi::NID_ext_key_usage);
    /// The extended key usage's purpose of code signing, `id-kp-codeSigning`.
    pub const CODE_SIGN: Nid = Nid(ffi::NID_code_sign);
}

/// The error of a name in OpenSSL's table that is no UTF-8: the table's
/// own names are all ASCII, and only an object added at run time
/// (`OBJ_create`, which this crate never calls) could be named otherwise;
/// the tests hand `name` such a string of their own.
const NOT_UTF8: &str = "an object's name in OpenSSL's table is not UTF-8";

/// A name `OBJ_nid2ln` or `OBJ_nid2sn` answered: an error where it is null,
/// the name otherwise.
fn name(answer: *const core::ffi::c_char) -> Result<&'static str, ErrorStack> {
    c_name(answer)?
        .to_str()
        .map_err(|_| ErrorStack::refused(Refusal::NotUtf8(NOT_UTF8)))
}

/// A name `OBJ_nid2ln` or `OBJ_nid2sn` answered, as OpenSSL's C string: an
/// error where it is null.
fn c_name(answer: *const core::ffi::c_char) -> Result<&'static CStr, ErrorStack> {
    let name = cvt_p(answer.cast_mut())?;
    // SAFETY: OS-4, OS-7: `name` is not null (`cvt_p`), and a name of
    // OpenSSL's table of objects is a constant string of the library, ended
    // by its NUL, that lives as long as the program.
    Ok(unsafe { CStr::from_ptr(name) })
}

impl fmt::Debug for Nid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut fields = f.debug_struct("Nid");
        fields.field("nid", &self.0);
        if let Ok(short_name) = self.short_name() {
            fields.field("short_name", &short_name);
        }
        fields.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::{Nid, SignatureAlgorithms};
    use crate::error::Refusal;

    /// Verifies: OS-7, REQ-CRYPTO-275. Technique: partition. Oracle: specification.
    ///
    /// A name that is no UTF-8 is refused, never read as text: the
    /// string is a constant of the test's own, ended by its NUL, that
    /// lives as long as the program, as OS-7 asks of OpenSSL's.
    #[test]
    fn a_name_that_is_no_utf_8_is_refused() {
        let refused = super::name(c"\xff\xfe".as_ptr()).expect_err("no UTF-8");
        assert!(
            matches!(refused.refusal(), Some(Refusal::NotUtf8(_))),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(super::name(c"sha1".as_ptr()).ok(), Some("sha1"));
    }

    /// Verifies: REQ-CRYPTO-275. Technique: partition. Oracle: specification.
    #[test]
    fn a_known_identifier_has_its_short_and_long_names() {
        assert_eq!(Nid::SHA1.short_name().expect("SHA-1's short name"), "SHA1");
        assert_eq!(Nid::SHA1.long_name().expect("SHA-1's long name"), "sha1");
        assert_eq!(Nid::from_raw(Nid::SHA1.as_raw()), Nid::SHA1);
    }

    /// Verifies: REQ-SIGN-154, REQ-SIGN-158. Technique: partition. Oracle: reference.
    ///
    /// The curve and the name's attribute a certificate someone else
    /// issued is read by are OpenSSL's own: its object table's short and
    /// long names (RFC 5480's `secp521r1`, X.520's `countryName`).
    #[test]
    fn p_521_and_a_name_s_country_are_openssl_s_identifiers() {
        assert_eq!(Nid::SECP521R1.short_name().expect("P-521"), "secp521r1");
        assert_eq!(Nid::COUNTRYNAME.short_name().expect("C"), "C");
        assert_eq!(
            Nid::COUNTRYNAME.long_name().expect("countryName"),
            "countryName"
        );
    }

    /// Verifies: OS-4, REQ-CRYPTO-275. Technique: partition. Oracle: specification.
    ///
    /// Pins OS-4 for `OBJ_nid2ln` and `OBJ_nid2sn`: the null they answer
    /// for a number they do not know is an error, never a name read from
    /// it.
    #[test]
    fn an_unknown_identifier_has_no_name_and_is_shown_by_number() {
        let unknown = Nid::from_raw(-1);
        assert!(unknown.long_name().is_err());
        assert!(unknown.short_name().is_err());
        assert_eq!(format!("{unknown:?}"), "Nid { nid: -1 }");
        assert_eq!(
            format!("{:?}", Nid::SHA1),
            format!(
                "Nid {{ nid: {}, short_name: \"SHA1\" }}",
                Nid::SHA1.as_raw()
            )
        );
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    #[test]
    fn a_signature_algorithm_names_its_digest_and_another_object_none() {
        let SignatureAlgorithms { digest } = Nid::ECDSA_WITH_SHA384
            .signature_algorithms()
            .expect("ECDSA over SHA-384 is a signature algorithm");
        assert_eq!(digest.short_name().expect("SHA-384's short name"), "SHA384");
        assert_eq!(Nid::COMMONNAME.signature_algorithms(), None);
    }
}

// SPDX-License-Identifier: Apache-2.0

//! Follows `openssl`: `src/x509/mod.rs`; changed by atomos as the crate's
//! `ATTRIBUTION.md` says file by file.
//!
//! A certification request (PKCS 10, RFC 2986): a subject's name and
//! public key, the attributes it asks its certificate to carry, and its
//! signature by the key it names. [`X509Req`] reads one from DER and says
//! each of its parts; atomos writes a request's DER itself, with a
//! signature made outside OpenSSL (a TPM's), so no builder is bound.

use core::ffi::{c_int, c_long};
use std::fmt;
use std::ptr;

use crate::asn1::Asn1ObjectRef;
use crate::error::{ErrorStack, Refusal};
use crate::pkey::{HasPublic, PKey, PKeyRef, Public};
use crate::raw::foreign::{
    ForeignType, ForeignTypeRef, foreign_type_and_impl_send_sync,
    foreign_type_ref_and_impl_send_sync,
};
use crate::raw::macros::{from_der, to_der};
use crate::raw::sys as ffi;
use crate::stack::{Stack, StackRef};
use crate::util::ForeignTypeRefExt;
use crate::x509::{GeneralName, X509AlgorithmRef, X509Extension, X509NameRef};
use crate::{cvt_n, cvt_p};

/// The refusal of extensions that hold one extension twice or more (RFC
/// 5280, 4.2), which OpenSSL reads as no extension of its own.
const EXTENSION_TWICE: Refusal =
    Refusal::Malformed("extensions holding one extension twice or more");

foreign_type_and_impl_send_sync! {
    type CType = ffi::X509_REQ;
    fn drop = ffi::X509_REQ_free;

    /// A certification request (PKCS 10, RFC 2986), owned.
    pub struct X509Req;
    /// A borrowed [`X509Req`].
    pub struct X509ReqRef;
}

impl X509Req {
    from_der! {
        /// `d2i_X509_REQ()` (`openssl/x509.h`): the request `der` encodes,
        /// whole.
        ///
        /// # Errors
        ///
        /// OpenSSL's error where `der` begins with no request it can read;
        /// [`Refusal::TrailingBytes`] where bytes follow it.
        #[doc(alias = "d2i_X509_REQ")]
        pub from_der,
        X509Req,
        ffi::d2i_X509_REQ
    }
}

impl X509ReqRef {
    to_der! {
        /// `i2d_X509_REQ()` (`openssl/x509.h`): the request in DER -- the
        /// part its signature covers as it was read, OpenSSL keeping that
        /// part's encoding, the rest written again.
        ///
        /// # Errors
        ///
        /// OpenSSL's error where it cannot encode the request.
        #[doc(alias = "i2d_X509_REQ")]
        to_der,
        ffi::i2d_X509_REQ
    }

    /// `X509_REQ_get_version()` (`openssl/x509.h`): the request's version
    /// as written, 0 for RFC 2986's one version, `v1`.
    #[doc(alias = "X509_REQ_get_version")]
    #[must_use]
    pub fn version(&self) -> c_long {
        // SAFETY: OS-3: the request is live for the call.
        unsafe { ffi::X509_REQ_get_version(self.as_ptr()) }
    }

    /// `X509_REQ_get_subject_name()` (`openssl/x509.h`): the subject's name.
    #[doc(alias = "X509_REQ_get_subject_name")]
    #[must_use]
    pub fn subject_name(&self) -> &X509NameRef {
        // SAFETY: OS-3, OS-10: the request is live for the borrow, and its
        // subject, a required field, is not null and lives with it.
        let name = unsafe { ffi::X509_REQ_get_subject_name(self.as_ptr()) };
        // SAFETY: OS-10: a required field, not null as above, borrowed with what holds it.
        unsafe { X509NameRef::from_ptr(name) }
    }

    /// `X509_REQ_get_pubkey()` (`openssl/x509.h`): the subject's public key.
    ///
    /// # Errors
    ///
    /// OpenSSL's error where the request holds no key it can decode.
    #[doc(alias = "X509_REQ_get_pubkey")]
    pub fn public_key(&self) -> Result<PKey<Public>, ErrorStack> {
        // SAFETY: OS-3, OS-4: the request is live for the borrow; the key
        // is checked for null before it is owned.
        let key = cvt_p(unsafe { ffi::X509_REQ_get_pubkey(self.as_ptr()) })?;
        // SAFETY: OS-4, OS-5: `X509_REQ_get_pubkey` hands over a reference of
        // the key's own.
        Ok(unsafe { PKey::from_ptr(key) })
    }

    /// `X509_REQ_get0_signature()` (`openssl/x509.h`): the algorithm the
    /// request is signed with.
    #[doc(alias = "X509_REQ_get0_signature")]
    #[must_use]
    pub fn signature_algorithm(&self) -> &X509AlgorithmRef {
        let mut algorithm = ptr::null();
        // SAFETY: OS-3: the request is live for the borrow; a null
        // signature pointer asks for the algorithm alone.
        unsafe { ffi::X509_REQ_get0_signature(self.as_ptr(), ptr::null_mut(), &raw mut algorithm) };
        // SAFETY: OS-10: the algorithm is a field the request holds in
        // itself (`&req->sig_alg`), never null, and lives with it.
        unsafe { X509AlgorithmRef::from_const_ptr(algorithm) }
    }

    /// `X509_REQ_verify()` (`openssl/x509.h`): whether the request's
    /// signature is `key`'s, in the algorithm the request names.
    ///
    /// # Errors
    ///
    /// OpenSSL's error where the signature cannot be checked at all: an
    /// algorithm it does not know, or one of another kind than the key's.
    #[doc(alias = "X509_REQ_verify")]
    pub fn verify<T>(&self, key: &PKeyRef<T>) -> Result<bool, ErrorStack>
    where
        T: HasPublic,
    {
        // SAFETY: OS-3: the request and the key are live for the call.
        let verified = cvt_n(unsafe { ffi::X509_REQ_verify(self.as_ptr(), key.as_ptr()) })?;
        if verified == 0 {
            // A signature that is not the key's leaves OpenSSL's error,
            // which the next call that reads the queue must not take for
            // its own.
            drop(ErrorStack::get());
        }
        Ok(verified != 0)
    }

    /// `X509_REQ_get_attr_count()` and `X509_REQ_get_attr()`
    /// (`openssl/x509.h`): the request's attributes, in their order.
    #[doc(alias = "X509_REQ_get_attr_count")]
    #[doc(alias = "X509_REQ_get_attr")]
    #[must_use]
    pub fn attributes(&self) -> Vec<&X509AttributeRef> {
        // SAFETY: OS-3: the request is live for the call.
        let count = unsafe { ffi::X509_REQ_get_attr_count(self.as_ptr()) };
        (0..count)
            .map(|at| {
                // SAFETY: OS-3, OS-10: the request is live for the borrow, and
                // `at` lies below the count it said, so the attribute is one
                // it holds, not null, and lives with it.
                let attribute = unsafe { ffi::X509_REQ_get_attr(self.as_ptr(), at) };
                // SAFETY: OS-10: held by the request, as above, borrowed with it.
                unsafe { X509AttributeRef::from_ptr(attribute) }
            })
            .collect()
    }

    /// `X509_REQ_get_extensions()` (`openssl/x509.h`): the extensions its
    /// `extensionRequest` attribute asks for, in their order; none where
    /// it has no such attribute.
    ///
    /// # Errors
    ///
    /// OpenSSL's error where the attribute's value is no extensions it can
    /// decode.
    #[doc(alias = "X509_REQ_get_extensions")]
    pub fn extensions(&self) -> Result<Stack<X509Extension>, ErrorStack> {
        // SAFETY: OS-3, OS-4: the request is live for the call, which reads
        // it alone; the stack is checked for null before it is owned.
        let extensions = cvt_p(unsafe { ffi::X509_REQ_get_extensions(self.as_ptr()) })?;
        // SAFETY: OS-4, OS-5: the stack is decoded for us, every extension
        // a copy, its one reference ours.
        Ok(unsafe { Stack::from_ptr(extensions) })
    }
}

impl StackRef<X509Extension> {
    /// `X509V3_get_d2i()` (`openssl/x509v3.h`): the names of the subject
    /// alternative name extension among these, or `None` where none is.
    ///
    /// # Errors
    ///
    /// [`Refusal::Malformed`] where the extension is among them twice or
    /// more, which OpenSSL reads as none; OpenSSL's error where it cannot
    /// decode the one there is.
    #[doc(alias = "X509V3_get_d2i")]
    pub fn subject_alt_names(&self) -> Result<Option<Stack<GeneralName>>, ErrorStack> {
        let mut found: c_int = 0;
        // SAFETY: OS-3: the stack is live for the call, `found` too, into
        // which it writes -1 where none is, -2 where several are, and the
        // one's critical flag otherwise; null for the index asks for the
        // one extension of the kind.
        let names = unsafe {
            ffi::X509V3_get_d2i(
                self.as_ptr(),
                crate::nid::Nid::SUBJECT_ALT_NAME.as_raw(),
                &raw mut found,
                ptr::null_mut(),
            )
        };
        if names.is_null() {
            // What OpenSSL queued is taken here, so that the next call that
            // reads the queue does not take it for its own.
            let queued = ErrorStack::get();
            return match found {
                -1 => Ok(None),
                -2 => Err(ErrorStack::refused(EXTENSION_TWICE)),
                _ => Err(queued),
            };
        }
        // SAFETY: OS-4, OS-5: the names are decoded for us, a
        // `GENERAL_NAMES`, whose one reference is ours.
        Ok(Some(unsafe { Stack::from_ptr(names.cast()) }))
    }
}

impl fmt::Debug for X509ReqRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("X509Req")
            .field("subject_name", &self.subject_name())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for X509Req {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

foreign_type_ref_and_impl_send_sync! {
    type CType = ffi::X509_ATTRIBUTE;

    /// An attribute of a request (RFC 2986, 4.1): its type and its set of
    /// values, borrowed with the request.
    pub struct X509AttributeRef;
}

impl X509AttributeRef {
    /// `X509_ATTRIBUTE_get0_object()` (`openssl/x509.h`): the attribute's
    /// type, an object identifier.
    #[doc(alias = "X509_ATTRIBUTE_get0_object")]
    #[must_use]
    pub fn object(&self) -> &Asn1ObjectRef {
        // SAFETY: OS-3, OS-10: the attribute is live for the borrow; its
        // type, a required field, is not null and lives with it.
        let object = unsafe { ffi::X509_ATTRIBUTE_get0_object(self.as_ptr()) };
        // SAFETY: OS-10: a required field, not null as above, borrowed with what holds it.
        unsafe { Asn1ObjectRef::from_ptr(object) }
    }

    /// `X509_ATTRIBUTE_count()` (`openssl/x509.h`): how many values its set
    /// holds.
    #[doc(alias = "X509_ATTRIBUTE_count")]
    #[must_use]
    pub fn count(&self) -> usize {
        // SAFETY: OS-3: the attribute is live for the call.
        let count = unsafe { ffi::X509_ATTRIBUTE_count(self.as_ptr()) };
        usize::try_from(count).unwrap_or(0)
    }
}

impl fmt::Debug for X509AttributeRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("X509Attribute")
            .field("object", &self.object())
            .field("count", &self.count())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::X509Req;
    use crate::base64::decode_block;
    use crate::error::Refusal;
    use crate::nid::Nid;
    use crate::pkey::PKey;

    /// A request `openssl req -new` (OpenSSL 3.5.10) wrote on 2026-12-31 for
    /// an Ed25519 key: its subject `CN=example.test`, a `challengePassword`
    /// attribute, and an `extensionRequest` asking for a subject
    /// alternative name -- `DNS:example.test`,
    /// `URI:spiffe://example.test/a`, `IP:192.0.2.1` -- and a key usage.
    const FULL: &str = "MIIBCDCBuwIBADAXMRUwEwYDVQQDDAxleGFtcGxlLnRlc3QwKjAFBgMrZXADIQB1Eh0m7j+sd65G7CCiRcMkRApPXdQ7fSodgxLdiCnGI6BxMBkGCSqGSIb3DQEJBzEMDAphIHBhc3N3b3JkMFQGCSqGSIb3DQEJDjFHMEUwNgYDVR0RBC8wLYIMZXhhbXBsZS50ZXN0hhdzcGlmZmU6Ly9leGFtcGxlLnRlc3QvYYcEwAACATALBgNVHQ8EBAMCB4AwBQYDK2VwA0EAnW7uKj7MiAJ7xHNszItMiYItvirZdPtVP1CIHw5QCwAqNWIus14osG6hF2WjIc408I11Q793BSmBi4G8F/38DA==";

    /// A request the same command wrote for the same key, its subject
    /// `CN=bare.test`, of no attribute.
    const BARE: &str = "MIGTMEcCAQAwFDESMBAGA1UEAwwJYmFyZS50ZXN0MCowBQYDK2VwAyEAdRIdJu4/rHeuRuwgokXDJEQKT13UO30qHYMS3YgpxiOgADAFBgMrZXADQQAXYpPaG/rdIMFwyvDx242qg1Uum5W4N3Zf4sX+mH9AaqZJSxvxoT6tjg2up+1MhQDyOdY/HGHhaNczw0bLPDUN";

    /// [`FULL`]'s DER, with its one run of `from`, written in hexadecimal,
    /// made `to`, as long: every length around it stays right.
    fn changed(from: &str, to: &str) -> Vec<u8> {
        let mut der = decode_block(FULL).expect("base64");
        let from: Vec<u8> = atomos_hexadecimal::decode(from).expect("hexadecimal");
        let to: Vec<u8> = atomos_hexadecimal::decode(to).expect("hexadecimal");
        let at = der
            .windows(from.len())
            .position(|window| window == from)
            .expect("in the request");
        der[at..at + to.len()].copy_from_slice(&to);
        der
    }

    /// Verifies: REQ-CRYPTO-290, REQ-CRYPTO-270. Technique: partition.
    /// Oracle: reference (the request `openssl req` wrote, and what
    /// `openssl req -text` says of it).
    #[test]
    fn a_request_is_read_whole_and_says_each_of_its_parts() {
        let der = decode_block(FULL).expect("base64");
        let request = X509Req::from_der(&der).expect("read");
        assert_eq!(request.to_der().expect("written"), der);
        assert_eq!(request.version(), 0);
        let common = request
            .subject_name()
            .entries_by_nid(Nid::COMMONNAME)
            .next()
            .expect("a common name")
            .data()
            .to_string()
            .expect("text");
        assert_eq!(common, "example.test");
        assert_eq!(
            request.signature_algorithm().object().to_string(),
            "ED25519"
        );
        let key = request.public_key().expect("its key");
        assert!(request.verify(&key).expect("checked"));
        let attributes = request.attributes();
        let read: Vec<(String, usize)> = attributes
            .iter()
            .map(|attribute| (attribute.object().to_string(), attribute.count()))
            .collect();
        assert_eq!(
            read,
            [
                ("challengePassword".to_owned(), 1),
                ("Extension Request".to_owned(), 1)
            ]
        );
        assert_eq!(attributes[1].object().nid(), Nid::EXT_REQ);
        assert!(format!("{:?}", attributes[0]).starts_with("X509Attribute { object: "));
        assert!(format!("{request:?}").starts_with("X509Req { subject_name: "));
        let extensions = request.extensions().expect("its extensions");
        let objects: Vec<Nid> = extensions
            .iter()
            .map(|extension| extension.object().nid())
            .collect();
        assert_eq!(objects, [Nid::SUBJECT_ALT_NAME, Nid::KEY_USAGE]);
        let names = extensions
            .subject_alt_names()
            .expect("decoded")
            .expect("named");
        assert_eq!(
            format!("{names:?}"),
            "[example.test, spiffe://example.test/a, 192.0.2.1]"
        );
        // An extension written again is the bytes the request holds.
        let written = extensions
            .iter()
            .next()
            .expect("an extension")
            .to_der()
            .expect("DER");
        assert!(der.windows(written.len()).any(|window| window == written));
        assert!(crate::error::ErrorStack::get().errors().is_empty());
    }

    /// Verifies: REQ-CRYPTO-290. Technique: partition. Oracle: reference.
    #[test]
    fn a_request_of_no_attribute_asks_for_no_extension() {
        let request = X509Req::from_der(&decode_block(BARE).expect("base64")).expect("read");
        assert!(request.attributes().is_empty());
        let extensions = request.extensions().expect("none");
        assert_eq!(extensions.len(), 0);
        assert!(extensions.subject_alt_names().expect("none").is_none());
        assert!(crate::error::ErrorStack::get().errors().is_empty());
    }

    /// Verifies: REQ-CRYPTO-290, REQ-CRYPTO-276. Technique: syntax,
    /// partition. Oracle: specification (RFC 2986, RFC 5280 4.2).
    ///
    /// What a request holds that its readers cannot take is refused by
    /// each of them, and leaves no error of OpenSSL's behind: a subject
    /// alternative name asked for twice, one whose value is no names, an
    /// `extensionRequest` whose value is no extensions, a key of an
    /// algorithm OpenSSL does not know, and a signature with a bit changed,
    /// which is no signature of the key's -- while the request itself is
    /// read.
    #[test]
    fn a_part_of_a_request_its_reader_cannot_take_is_refused() {
        let read = |der: &[u8]| X509Req::from_der(der).expect("read");
        let twice = read(&changed("0603551d0f", "0603551d11"));
        let refused = twice
            .extensions()
            .expect("decoded")
            .subject_alt_names()
            .expect_err("twice");
        assert!(
            matches!(refused.refusal(), Some(Refusal::Malformed(_))),
            "{}",
            atomos_error::said(&refused)
        );
        let undecoded = read(&changed("042f302d", "042f042d"));
        let refused = undecoded
            .extensions()
            .expect("decoded")
            .subject_alt_names()
            .expect_err("no names");
        assert_ne!(atomos_error::said(&refused), "");
        let unextended = read(&changed(
            "2a864886f70d01090e31473045",
            "2a864886f70d01090e31470445",
        ));
        assert!(unextended.extensions().is_err());
        let keyless = read(&changed("06032b6570032100", "06032b657f032100"));
        assert!(keyless.public_key().is_err());
        let mut der = decode_block(FULL).expect("base64");
        let last = der.len() - 1;
        der[last] ^= 1;
        let forged = read(&der);
        let key = forged.public_key().expect("its key");
        assert!(!forged.verify(&key).expect("checked"));
        // A key of another algorithm than the signature's cannot check it.
        let other = PKey::generate_x25519().expect("a key");
        assert!(forged.verify(&other).is_err());
        assert!(crate::error::ErrorStack::get().errors().is_empty());
    }

    /// Verifies: REQ-CRYPTO-270. Technique: syntax. Oracle: specification.
    #[test]
    fn bytes_that_are_no_request_or_follow_one_are_refused() {
        assert!(X509Req::from_der(b"no request").is_err());
        let mut der = decode_block(BARE).expect("base64");
        der.push(0);
        let refused = X509Req::from_der(&der).expect_err("bytes after it");
        assert_eq!(refused.refusal(), Some(Refusal::TrailingBytes));
        assert!(crate::error::ErrorStack::get().errors().is_empty());
    }
}

// SPDX-License-Identifier: Apache-2.0

//! CMS's `SignedData` (RFC 5652), written and read: the one structure a
//! signature of atomos's travels in where a format asks for CMS or PKCS #7
//! (decision 0368) -- Authenticode in a UKI and in systemd-boot, the
//! signature appended to a kernel module, and the PDF signatures, EFI's
//! authenticated variables and RFC 3161's timestamps as their work comes.
//!
//! The structure is DER written and read field by field here
//! (CONTRIBUTING §4: "a structure around cryptography ... may be written
//! here, tested against the standard tool that reads it"); every digest
//! and every signature is OpenSSL's, through [`crate::key`] and
//! [`crate::signature`]. Which signatures a `SignerInfo` may be made with
//! is data, the policy's [`CMS`](crate::policy::CMS): the reader verifies
//! RSA and ECDSA P-384 as today's writers make them and the post-quantum
//! signatures from their first day -- ML-DSA as RFC 9882 puts it in CMS,
//! and RFC 10073's composite as draft-ietf-lamps-cms-composite-sigs does --
//! and the writer writes what the profile's `written` names, the switch
//! the owner set for a PDF's post-quantum co-signature.
//!
//! A [`Draft`] is a `SignedData` before its signatures: it says what each
//! signer signs ([`Draft::to_be_signed`]), takes the signatures made
//! elsewhere -- by a TPM, by a token -- ([`Draft::finish`]), or signs with
//! keys held here ([`Draft::sign`]). [`read`] reads one, each value it
//! reads in DER (what it hands on whole, a carried certificate say, it
//! holds to its tag and length alone), and [`SignedData::verify`] verifies
//! a signer of it under the policy, with a key the caller trusts: a
//! certificate the `SignedData` carries is found
//! ([`SignedData::certificate`]), never trusted.
//!
//! ```
//! use atomos_cryptography::certificate::Certificate;
//! use atomos_cryptography::cms::{self, Attributes, Content, Draft, Identifier, Key, Signer};
//! use atomos_cryptography::key::PrivateKey;
//!
//! /// `document` signed by `key`, the signer's whose certificate is
//! /// `certificate` -- one atomos-pki's profile issued -- and read back and
//! /// verified as its reader would.
//! fn signed(
//!     certificate: &Certificate,
//!     key: &PrivateKey,
//!     document: &[u8],
//! ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
//!     let signer = Signer {
//!         identifier: Identifier::of(certificate)?,
//!         algorithm: Key::Private(key).algorithm().ok_or("a key the policy signs CMS with")?,
//!     };
//!     let draft = Draft::new(
//!         Content::Detached(document),
//!         vec![signer],
//!         &[&certificate.der()?],
//!         Attributes::Signed,
//!     )?;
//!     let written = draft.sign(&[Key::Private(key)])?;
//!     let signed = cms::read(&written)?;
//!     // The key the reader trusts, known before the SignedData came -- never
//!     // one a certificate the SignedData carries holds, which its writer
//!     // chose.
//!     let trusted = key.public()?;
//!     signed.verify(0, Some(document), cms::Verifying::Key(&trusted))?;
//!     Ok(written)
//! }
//! ```

mod read;
mod write;

use crate::der::{self, Arcs};
use crate::policy::{CmsSignature, Digest};

pub use read::{Error, SignedData, SignerInfo, Unverified, Verifying, read};
pub use write::{Draft, Key, Unwritten};

/// `id-signedData` (RFC 5652 section 5.1): what a `ContentInfo` holding a
/// `SignedData` names.
const SIGNED_DATA: Arcs = Arcs(1, 2, &[840, 113_549, 1, 7, 2]);
/// `id-data` (RFC 5652 section 4): plain bytes.
const DATA: Arcs = Arcs(1, 2, &[840, 113_549, 1, 7, 1]);
/// `SPC_INDIRECT_DATA_OBJID`: what Authenticode signs.
const INDIRECT_DATA: Arcs = Arcs(1, 3, &[6, 1, 4, 1, 311, 2, 1, 4]);
/// `SPC_PE_IMAGE_DATAOBJ`: that it is a PE image's hash.
const PE_IMAGE_DATA: Arcs = Arcs(1, 3, &[6, 1, 4, 1, 311, 2, 1, 15]);
/// `id-contentType` (RFC 5652 section 11.1).
const CONTENT_TYPE: Arcs = Arcs(1, 2, &[840, 113_549, 1, 9, 3]);
/// `id-messageDigest` (RFC 5652 section 11.2).
const MESSAGE_DIGEST: Arcs = Arcs(1, 2, &[840, 113_549, 1, 9, 4]);
/// `id-sha256` (RFC 5754 section 2).
const SHA256: Arcs = Arcs(2, 16, &[840, 1, 101, 3, 4, 2, 1]);
/// `id-sha384` (RFC 5754 section 2).
const SHA384: Arcs = Arcs(2, 16, &[840, 1, 101, 3, 4, 2, 2]);
/// `id-sha512` (RFC 5754 section 2).
const SHA512: Arcs = Arcs(2, 16, &[840, 1, 101, 3, 4, 2, 3]);
/// `rsaEncryption` (RFC 3370 section 3.2): what an RSA `SignerInfo` names,
/// its digest named beside it.
const RSA_ENCRYPTION: Arcs = Arcs(1, 2, &[840, 113_549, 1, 1, 1]);
/// `sha256WithRSAEncryption` (RFC 4056, RFC 5754 section 3.2), which a
/// `SignerInfo` may name for RSA over SHA-256 as well.
pub(crate) const SHA256_WITH_RSA: Arcs = Arcs(1, 2, &[840, 113_549, 1, 1, 11]);
/// `ecdsa-with-SHA384` (RFC 5758 section 3.2).
pub(crate) const ECDSA_WITH_SHA384: Arcs = Arcs(1, 2, &[840, 10_045, 4, 3, 3]);
/// `id-ml-dsa-44` (FIPS 204's, as RFC 9882 names it).
const ML_DSA_44: Arcs = Arcs(2, 16, &[840, 1, 101, 3, 4, 3, 17]);
/// `id-ml-dsa-65`.
const ML_DSA_65: Arcs = Arcs(2, 16, &[840, 1, 101, 3, 4, 3, 18]);
/// `id-ml-dsa-87`.
const ML_DSA_87: Arcs = Arcs(2, 16, &[840, 1, 101, 3, 4, 3, 19]);
/// `id-MLDSA87-ECDSA-P384-SHA512` (RFC 10073), the composite's
/// [`crate::signature::OID`].
const COMPOSITE: Arcs = Arcs(1, 3, &[6, 1, 5, 5, 7, 6, 49]);

/// What a `SignedData` signs: its `eContentType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentType {
    /// `id-data`: plain bytes -- a kernel module, a PDF's byte range.
    Data,
    /// Authenticode's `SpcIndirectDataContent`: the hash of a PE image.
    AuthenticodeIndirectData,
}

impl ContentType {
    /// Its object identifier's arcs.
    fn arcs(self) -> &'static Arcs {
        match self {
            Self::Data => &DATA,
            Self::AuthenticodeIndirectData => &INDIRECT_DATA,
        }
    }
}

/// What a [`Draft`] signs.
#[derive(Debug, Clone, Copy)]
pub enum Content<'a> {
    /// These bytes, as `id-data`, signed detached: the `SignedData` names
    /// them and carries none of them, as a kernel module's signature and a
    /// PDF's do.
    Detached(&'a [u8]),
    /// A PE image of this SHA-256 (Authenticode's hash, as
    /// [`atomos_image`'s `authenticode`] covers it), in Authenticode's
    /// `SpcIndirectDataContent`, carried within -- PKCS #7 version 1.5, as
    /// firmware reads it.
    ///
    /// [`atomos_image`'s `authenticode`]: ../../atomos_image/authenticode/index.html
    Authenticode(&'a [u8; 32]),
}

impl Content<'_> {
    /// Its content type.
    fn content_type(&self) -> ContentType {
        match self {
            Self::Detached(_) => ContentType::Data,
            Self::Authenticode(_) => ContentType::AuthenticodeIndirectData,
        }
    }
}

/// How a `SignerInfo` names its signer (RFC 5652 section 5.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Identifier {
    /// By its certificate's issuer and serial number: `SignerInfo` version
    /// 1.
    IssuerAndSerialNumber {
        /// The issuer's `Name`, in DER.
        issuer: Vec<u8>,
        /// The serial number's content octets, as DER writes them.
        serial: Vec<u8>,
    },
    /// By its key's identifier: `SignerInfo` version 3.
    SubjectKeyIdentifier(Vec<u8>),
}

impl Identifier {
    /// `certificate`'s issuer and serial number.
    ///
    /// # Errors
    ///
    /// [`crate::Refused`] where OpenSSL would not write either.
    pub fn of(certificate: &crate::certificate::Certificate) -> Result<Self, crate::Refused> {
        Ok(Self::IssuerAndSerialNumber {
            issuer: certificate.issuer_der()?,
            serial: certificate.serial()?,
        })
    }

    /// How a `SignerInfo` writes it.
    fn written(&self) -> Vec<u8> {
        match self {
            Self::IssuerAndSerialNumber { issuer, serial } => {
                der::sequence(&[issuer, &der::tagged(der::INTEGER, serial)])
            }
            Self::SubjectKeyIdentifier(identifier) => der::tagged(der::CONTEXT, identifier),
        }
    }

    /// The `SignerInfo` version it is named in.
    fn version(&self) -> u8 {
        match self {
            Self::IssuerAndSerialNumber { .. } => 1,
            Self::SubjectKeyIdentifier(_) => 3,
        }
    }
}

/// One who signs a [`Draft`]: how it is named, and what it signs with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signer {
    /// How its `SignerInfo` names it.
    pub identifier: Identifier,
    /// The signature it makes, which names the digest its `SignerInfo`
    /// names: the first of [`CmsSignature::digests`].
    pub algorithm: CmsSignature,
}

/// Which attributes a signer signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attributes {
    /// The two every signed attribute set holds, and nothing else: the
    /// content's type and its digest (RFC 5652 section 5.3). No signing
    /// time, so that the same content signed twice in a deterministic
    /// scheme is the same bytes.
    Signed,
    /// None: the signature is over the content itself, as a kernel module's
    /// is. Only for [`Content::Detached`], whose type is `id-data`.
    None,
}

/// The object identifier of `digest`.
fn digest_arcs(digest: Digest) -> &'static Arcs {
    match digest {
        Digest::Sha256 => &SHA256,
        Digest::Sha384 => &SHA384,
        Digest::Sha512 => &SHA512,
    }
}

/// The digest of `bytes` by `digest`.
fn digest_of(digest: Digest, bytes: &[u8]) -> Vec<u8> {
    digest.sha2().of(crate::digest::SignatureFormat::Cms, bytes)
}

/// The object identifier a `SignerInfo` written here names `algorithm` by.
fn signature_arcs(algorithm: CmsSignature) -> &'static Arcs {
    match algorithm {
        CmsSignature::RsaPkcs1Sha256 => &RSA_ENCRYPTION,
        CmsSignature::EcdsaP384Sha384 => &ECDSA_WITH_SHA384,
        CmsSignature::MlDsa44 => &ML_DSA_44,
        CmsSignature::MlDsa65 => &ML_DSA_65,
        CmsSignature::MlDsa87 => &ML_DSA_87,
        CmsSignature::CompositeMlDsa87EcdsaP384 => &COMPOSITE,
    }
}

/// `SpcIndirectDataContent`'s contents -- without its own header: a PE
/// image's hash, as Authenticode says it.
fn indirect_data(hash: &[u8; 32]) -> Vec<u8> {
    use der::{bmp, explicit, implicit, no_bits, octets, oid, sequence};
    // SpcPeImageData: no flags, and the file named the one way the format
    // still writes it.
    let file = explicit(2, &implicit(0, &bmp("<<<Obsolete>>>")));
    let data = sequence(&[
        &oid(&PE_IMAGE_DATA),
        &sequence(&[&no_bits(), &explicit(0, &file)]),
    ]);
    let digest = sequence(&[&sequence(&[&oid(&SHA256), &der::null()]), &octets(hash)]);
    [data, digest].concat()
}

#[cfg(test)]
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
mod tests {
    use super::{
        COMPOSITE, Content, ContentType, Identifier, Signer, digest_arcs, digest_of, indirect_data,
        signature_arcs,
    };
    use crate::certificate::{Certificate, Issuer, Request, Role, Serial};
    use crate::der;
    use crate::key::{Kind, PrivateKey, RsaBits};
    use crate::policy::{CMS, CmsProfile, CmsSignature, Digest};

    /// The policy's profile once the owner's switch is set: the composite
    /// written beside today's two.
    pub(super) const SWITCHED: CmsProfile = CmsProfile {
        verified: CMS.verified,
        written: &[
            CmsSignature::RsaPkcs1Sha256,
            CmsSignature::EcdsaP384Sha384,
            CmsSignature::CompositeMlDsa87EcdsaP384,
        ],
    };

    /// A key of `kind` and its certificate, self-signed, its serial
    /// `serial`.
    pub(super) fn certified(kind: Kind, serial: u32) -> (PrivateKey, Certificate) {
        let key = PrivateKey::made(crate::policy::keys::KeyKind::probe(kind)).expect("a key");
        let request = Request {
            subject: Some("a signer"),
            serial: Serial::Fixed(serial),
            from: 0,
            until: 86_400,
            role: Role::Leaf,
            usage: None,
            names: &[],
            constraints: None,
            cross: None,
        };
        let public = key.public().expect("its public half");
        let certificate = crate::certificate::tests::issued_below_the_profiles(
            &request,
            &public,
            Issuer::Itself(&key),
        )
        .expect("issued");
        (key, certificate)
    }

    /// The signer `certificate` names, signing in `algorithm`.
    pub(super) fn named(certificate: &Certificate, algorithm: CmsSignature) -> Signer {
        Signer {
            identifier: Identifier::of(certificate).expect("named"),
            algorithm,
        }
    }

    /// Verifies: REQ-SIGN-198. Technique: partition. Oracle: specification.
    /// The object identifiers as RFC 5754, RFC 5758, RFC 3370, FIPS 204's
    /// registration and RFC 10073 give them, written in DER by hand.
    #[test]
    fn each_algorithm_is_named_by_the_identifier_its_standard_gives_it() {
        let written = |arcs| atomos_hexadecimal::encode(der::oid(arcs));
        for (digest, identifier) in [
            (Digest::Sha256, "0609608648016503040201"),
            (Digest::Sha384, "0609608648016503040202"),
            (Digest::Sha512, "0609608648016503040203"),
        ] {
            assert_eq!(written(digest_arcs(digest)), identifier, "{digest:?}");
        }
        for (algorithm, identifier) in [
            (CmsSignature::RsaPkcs1Sha256, "06092a864886f70d010101"),
            (CmsSignature::EcdsaP384Sha384, "06082a8648ce3d040303"),
            (CmsSignature::MlDsa44, "0609608648016503040311"),
            (CmsSignature::MlDsa65, "0609608648016503040312"),
            (CmsSignature::MlDsa87, "0609608648016503040313"),
            (
                CmsSignature::CompositeMlDsa87EcdsaP384,
                "06082b06010505070631",
            ),
        ] {
            assert_eq!(
                written(signature_arcs(algorithm)),
                identifier,
                "{algorithm:?}"
            );
        }
        assert_eq!(der::oid(&COMPOSITE), crate::signature::OID);
    }

    /// Verifies: REQ-SIGN-197. Technique: partition. Oracle: specification.
    /// The policy's words (decision 0368): every signature the reader verifies
    /// is one whose digest its scheme or RFC 9882 fixes, and the post-quantum
    /// co-signature is not written until the PDF standard publishes it.
    #[test]
    fn the_profile_verifies_six_signatures_and_writes_today_s_two() {
        assert_eq!(CMS.verified.len(), 6);
        assert_eq!(
            CMS.written,
            [CmsSignature::RsaPkcs1Sha256, CmsSignature::EcdsaP384Sha384]
        );
        for (algorithm, word, digests) in [
            (
                CmsSignature::RsaPkcs1Sha256,
                "RSA PKCS#1 v1.5 over SHA-256",
                &[Digest::Sha256][..],
            ),
            (
                CmsSignature::EcdsaP384Sha384,
                "ECDSA P-384 with SHA-384",
                &[Digest::Sha384],
            ),
            (
                CmsSignature::MlDsa44,
                "ML-DSA-44",
                &[Digest::Sha512, Digest::Sha384, Digest::Sha256],
            ),
            (
                CmsSignature::MlDsa65,
                "ML-DSA-65",
                &[Digest::Sha512, Digest::Sha384],
            ),
            (CmsSignature::MlDsa87, "ML-DSA-87", &[Digest::Sha512]),
            (
                CmsSignature::CompositeMlDsa87EcdsaP384,
                "COMPSIG-MLDSA87-ECDSA-P384-SHA512",
                &[Digest::Sha512],
            ),
        ] {
            assert!(CMS.verified.contains(&algorithm), "{algorithm:?}");
            assert_eq!((algorithm.word(), algorithm.digests()), (word, digests));
        }
    }

    /// Verifies: REQ-SIGN-198. Technique: partition. Oracle: specification.
    /// FIPS 180-2's digests of "abc" (its examples B.1, D.1 and C.1; 180-4
    /// prints none).
    #[test]
    fn a_digest_is_the_one_its_identifier_names() {
        for (digest, starts) in [
            (Digest::Sha256, "ba7816bf"),
            (Digest::Sha384, "cb00753f"),
            (Digest::Sha512, "ddaf35a1"),
        ] {
            let made = digest_of(digest, b"abc");
            assert_eq!(
                (made.len(), &atomos_hexadecimal::encode(&made)[..8]),
                (digest.length(), starts)
            );
        }
    }

    /// Verifies: REQ-SIGN-198. Technique: partition. Oracle: specification.
    /// The `SpcIndirectDataContent` `sbsign` and firmware read, as decision
    /// 0037 recorded it from go-uefi's writer.
    #[test]
    fn authenticode_s_content_is_the_pe_image_s_hash_in_its_indirect_data() {
        let hash = [0xab; 32];
        // SpcAttributeTypeAndOptionalValue: SPC_PE_IMAGE_DATAOBJ, and
        // SpcPeImageData of no flags and the file "<<<Obsolete>>>" as a
        // BMPString; then DigestInfo: SHA-256 with NULL, and the hash.
        assert_eq!(
            atomos_hexadecimal::encode(indirect_data(&hash)),
            [
                "3033060a2b06010401823702010f",
                "3025030100a020a21e801c",
                "003c003c003c004f00620073006f006c006500740065003e003e003e",
                "3031300d060960864801650304020105000420",
                &"ab".repeat(32),
            ]
            .concat()
        );
        assert_eq!(
            Content::Authenticode(&hash).content_type(),
            ContentType::AuthenticodeIndirectData
        );
        assert_eq!(Content::Detached(b"").content_type(), ContentType::Data);
        assert_eq!(
            Identifier::SubjectKeyIdentifier(vec![1]).written(),
            [0x80, 1, 1]
        );
    }

    /// Whether `openssl cms -verify` believes the `SignedData` in `signed` over
    /// `content`, its signer's certificate `certificate`.
    fn openssl_believes(
        at: &std::path::Path,
        signed: &[u8],
        content: &[u8],
        certificate: &Certificate,
    ) -> bool {
        std::fs::write(at.join("signed.p7s"), signed).expect("written");
        std::fs::write(at.join("content"), content).expect("written");
        std::fs::write(at.join("signer.pem"), certificate.pem().expect("PEM")).expect("written");
        let done = atomos_testkit::run::command("openssl")
            .args([
                "cms",
                "-verify",
                "-binary",
                "-inform",
                "DER",
                "-noverify",
                "-nointern",
                "-in",
                "signed.p7s",
                "-content",
                "content",
                "-certfile",
                "signer.pem",
                "-out",
                "/dev/null",
            ])
            .current_dir(at)
            .output()
            .expect("openssl is installed; the mechanism stage checks for it");
        done.status.success()
    }

    /// Verifies: REQ-SIGN-198. Technique: differential. Oracle: reference.
    /// OpenSSL's `cms -verify`, the standard tool that reads CMS (REQ-SIGN-138).
    #[test]
    #[ignore = "an oracle: needs openssl, and the mechanism stage runs it"]
    fn openssl_cms_believes_what_the_module_writes_in_each_written_signature_and_nothing_changed() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        for (kind, algorithm) in [
            (Kind::Rsa(RsaBits::B2048), CmsSignature::RsaPkcs1Sha256),
            (Kind::Rsa(RsaBits::B4096), CmsSignature::RsaPkcs1Sha256),
            (Kind::EcdsaP384, CmsSignature::EcdsaP384Sha384),
        ] {
            let (key, certificate) = certified(kind, 1);
            for attributes in [super::Attributes::Signed, super::Attributes::None] {
                let by = named(&certificate, algorithm);
                let signed =
                    super::Draft::new(Content::Detached(b"a document"), vec![by], &[], attributes)
                        .expect("a draft")
                        .sign(&[super::Key::Private(&key)])
                        .expect("signed");
                assert!(
                    openssl_believes(at, &signed, b"a document", &certificate),
                    "{kind:?} {attributes:?}"
                );
                assert!(
                    !openssl_believes(at, &signed, b"a documenT", &certificate),
                    "{kind:?} {attributes:?}: a changed content is believed"
                );
            }
        }
    }
}

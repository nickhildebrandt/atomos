// SPDX-License-Identifier: Apache-2.0

//! A `SignedData` written: a [`Draft`] says what each signer signs, and
//! becomes the DER once the signatures are in.

#![expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]

use super::{
    Attributes, CONTENT_TYPE, Content, MESSAGE_DIGEST, SIGNED_DATA, Signer, digest_arcs, digest_of,
    indirect_data, signature_arcs,
};
use crate::der::{self, explicit, implicit, integer, octets, oid, sequence, set_of};
use crate::key::{Kind, PrivateKey};
use crate::policy::{CMS, CmsProfile, CmsSignature, Digest};

atomos_error::error! {
    /// Why a `SignedData` was not written.
    #[derive(Debug)]
    pub enum Unwritten {
        /// No signer was given.
        #[error("a SignedData is signed by one signer at the least, and none was given")]
        Signerless,
        /// A signer's signature is one the policy does not write.
        #[error("the policy's CMS writes no {word} signature")]
        Algorithm {
            /// The signature, as the policy names it.
            word: &'static str,
        },
        /// Authenticode's content without signed attributes.
        #[error(
            "Authenticode's SignedData signs its attributes, which name its content and its \
             digest; it is never signed without them"
        )]
        Attributeless,
        /// Not one signature or key for each signer.
        #[error("{signers} signers, and {given} signatures or keys for them")]
        Count {
            /// How many signers the draft has.
            signers: usize,
            /// How many signatures or keys were given.
            given: usize,
        },
        /// A key that does not sign in its signer's algorithm.
        #[error("a key does not sign in the algorithm its signer names, {word}")]
        Mismatched {
            /// The signer's algorithm, as the policy names it.
            word: &'static str,
        },
        /// OpenSSL refused to sign.
        #[error("the signature could not be made: {why}")]
        Refused {
            /// What OpenSSL said.
            why: crate::Refused,
        },
    }
}

impl From<crate::Refused> for Unwritten {
    fn from(why: crate::Refused) -> Self {
        Self::Refused { why }
    }
}

impl From<crate::signature::Unsigned> for Unwritten {
    fn from(unsigned: crate::signature::Unsigned) -> Self {
        Self::Refused { why: unsigned.why }
    }
}

/// A key held here that signs a [`Draft`].
#[derive(Debug, Clone, Copy)]
pub enum Key<'a> {
    /// A key of [`crate::key`]'s kinds: RSA signs RSA PKCS #1 v1.5 over
    /// SHA-256, ECDSA P-384 with SHA-384; Ed25519 signs no CMS here.
    Private(&'a PrivateKey),
    /// A composite key, which signs under the empty context.
    Composite(&'a crate::signature::SigningKey),
}

impl Key<'_> {
    /// The signature it makes in CMS; `None` for a key of a kind that
    /// makes none.
    #[must_use]
    pub fn algorithm(&self) -> Option<CmsSignature> {
        match self {
            Self::Private(key) => match key.kind()? {
                Kind::Rsa(_) => Some(CmsSignature::RsaPkcs1Sha256),
                Kind::EcdsaP384 => Some(CmsSignature::EcdsaP384Sha384),
                Kind::Ed25519 => None,
            },
            Self::Composite(_) => Some(CmsSignature::CompositeMlDsa87EcdsaP384),
        }
    }

    /// `message`, signed in its scheme.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Unwritten> {
        Ok(match self {
            Self::Private(key) => key.sign(message)?,
            Self::Composite(key) => key.sign_without_context(message)?.into_bytes(),
        })
    }
}

/// One signer of a draft, with what it signs.
#[derive(Debug)]
struct Prepared {
    signer: Signer,
    /// The digest its `SignerInfo` names.
    digest: Digest,
    /// Its signed attributes, as the `SET` it signs; `None` where it
    /// signs the content itself.
    attributes: Option<Vec<u8>>,
}

/// A `SignedData` before its signatures: everything but them written.
#[derive(Debug)]
pub struct Draft<'a> {
    content: Content<'a>,
    /// What a signer that signs no attributes signs: the detached
    /// content's bytes. Authenticode's signers always sign attributes.
    unattributed: &'a [u8],
    certificates: Vec<Vec<u8>>,
    signers: Vec<Prepared>,
}

impl<'a> Draft<'a> {
    /// A `SignedData` of `content`, by `signers`, carrying `certificates`
    /// (DER, each whole), each signer signing `attributes`.
    ///
    /// # Errors
    ///
    /// [`Unwritten::Signerless`] for no signer,
    /// [`Unwritten::Algorithm`] for a signer whose signature the policy
    /// does not write, and [`Unwritten::Attributeless`] for Authenticode's
    /// content without signed attributes.
    pub fn new(
        content: Content<'a>,
        signers: Vec<Signer>,
        certificates: &[&[u8]],
        attributes: Attributes,
    ) -> Result<Self, Unwritten> {
        Self::under(&CMS, content, signers, certificates, attributes)
    }

    /// [`Self::new`] under `profile`'s written signatures: the policy's,
    /// or, in a test, the one the switch turns it into.
    pub(super) fn under(
        profile: &CmsProfile,
        content: Content<'a>,
        signers: Vec<Signer>,
        certificates: &[&[u8]],
        attributes: Attributes,
    ) -> Result<Self, Unwritten> {
        if signers.is_empty() {
            return Err(Unwritten::Signerless);
        }
        if matches!(
            (content, attributes),
            (Content::Authenticode(_), Attributes::None)
        ) {
            return Err(Unwritten::Attributeless);
        }
        let signers = signers
            .into_iter()
            .map(|signer| {
                if !profile.written.contains(&signer.algorithm) {
                    return Err(Unwritten::Algorithm {
                        word: signer.algorithm.word(),
                    });
                }
                let digest = signer.algorithm.digests()[0];
                let attributes = match attributes {
                    Attributes::Signed => Some(signed_attributes(content, digest)),
                    Attributes::None => None,
                };
                Ok(Prepared {
                    signer,
                    digest,
                    attributes,
                })
            })
            .collect::<Result<_, _>>()?;
        let unattributed = match content {
            Content::Detached(bytes) => bytes,
            Content::Authenticode(_) => &[],
        };
        Ok(Self {
            content,
            unattributed,
            certificates: certificates.iter().map(|der| der.to_vec()).collect(),
            signers,
        })
    }

    /// What the signer at `index` signs: its signed attributes, as the
    /// `SET` they are, or the content itself where it signs none. `None`
    /// for no signer at `index`.
    #[must_use]
    pub fn to_be_signed(&self, index: usize) -> Option<&[u8]> {
        self.signers
            .get(index)
            .map(|prepared| self.message(prepared))
    }

    /// What `prepared` signs.
    fn message<'s>(&'s self, prepared: &'s Prepared) -> &'s [u8] {
        prepared.attributes.as_deref().unwrap_or(self.unattributed)
    }

    /// The `SignedData`, in its `ContentInfo`, with `signatures`, one for
    /// each signer in their order.
    ///
    /// # Errors
    ///
    /// [`Unwritten::Count`] where not one signature is given for each
    /// signer.
    pub fn finish(&self, signatures: &[&[u8]]) -> Result<Vec<u8>, Unwritten> {
        if signatures.len() != self.signers.len() {
            return Err(Unwritten::Count {
                signers: self.signers.len(),
                given: signatures.len(),
            });
        }
        // Authenticode writes a digest's parameters as NULL, as its signers
        // and the firmware's verifier have them; CMS leaves them out (RFC
        // 5754 section 2), as OpenSSL does.
        let digest_identifier = |digest: Digest| match self.content {
            Content::Authenticode(_) => sequence(&[&oid(digest_arcs(digest)), &der::null()]),
            Content::Detached(_) => sequence(&[&oid(digest_arcs(digest))]),
        };
        let mut digests: Vec<Vec<u8>> = self
            .signers
            .iter()
            .map(|prepared| digest_identifier(prepared.digest))
            .collect();
        digests.sort_unstable();
        digests.dedup();
        let infos: Vec<Vec<u8>> = self
            .signers
            .iter()
            .zip(signatures)
            .map(|(prepared, signature)| {
                let mut fields = vec![
                    integer(u64::from(prepared.signer.identifier.version())),
                    prepared.signer.identifier.written(),
                    digest_identifier(prepared.digest),
                ];
                if let Some(attributes) = &prepared.attributes {
                    // Signed as the SET they are, carried as the signer's
                    // [0] IMPLICIT: the same bytes, the first one a
                    // context tag.
                    fields.push(implicit(0, attributes));
                }
                fields.push(signature_identifier(prepared.signer.algorithm));
                fields.push(octets(signature));
                sequence(&fields.iter().map(Vec::as_slice).collect::<Vec<_>>())
            })
            .collect();
        // Version 3 where a signer is named by its key's identifier (RFC
        // 5652 section 5.1), its SignerInfo's version, and 1 where none is;
        // Authenticode is PKCS #7 version 1.5's, and writes version 1
        // whatever its content type.
        let version = self
            .signers
            .iter()
            .map(|prepared| prepared.signer.identifier.version())
            .fold(1, u8::max);
        let encapsulated = match self.content {
            Content::Detached(_) => sequence(&[&oid(super::ContentType::Data.arcs())]),
            Content::Authenticode(hash) => sequence(&[
                &oid(super::ContentType::AuthenticodeIndirectData.arcs()),
                &explicit(0, &der::tagged(der::SEQUENCE, &indirect_data(hash))),
            ]),
        };
        let mut fields = vec![
            integer(u64::from(version)),
            set_of(&digests.iter().map(Vec::as_slice).collect::<Vec<_>>()),
            encapsulated,
        ];
        if !self.certificates.is_empty() {
            fields.push(implicit(
                0,
                &set_of(
                    &self
                        .certificates
                        .iter()
                        .map(Vec::as_slice)
                        .collect::<Vec<_>>(),
                ),
            ));
        }
        fields.push(set_of(&infos.iter().map(Vec::as_slice).collect::<Vec<_>>()));
        let data = sequence(&fields.iter().map(Vec::as_slice).collect::<Vec<_>>());
        Ok(sequence(&[&oid(&SIGNED_DATA), &explicit(0, &data)]))
    }

    /// The `SignedData`, each signer's signature made with `keys`, one for
    /// each signer in their order.
    ///
    /// # Errors
    ///
    /// [`Unwritten::Count`] where not one key is given for each signer,
    /// [`Unwritten::Mismatched`] for a key that does not sign in its
    /// signer's algorithm, and [`Unwritten::Refused`] where OpenSSL would
    /// not sign.
    pub fn sign(&self, keys: &[Key<'_>]) -> Result<Vec<u8>, Unwritten> {
        if keys.len() != self.signers.len() {
            return Err(Unwritten::Count {
                signers: self.signers.len(),
                given: keys.len(),
            });
        }
        let mut signatures = Vec::with_capacity(keys.len());
        for (key, prepared) in keys.iter().zip(&self.signers) {
            if key.algorithm() != Some(prepared.signer.algorithm) {
                return Err(Unwritten::Mismatched {
                    word: prepared.signer.algorithm.word(),
                });
            }
            signatures.push(key.sign(self.message(prepared))?);
        }
        self.finish(&signatures.iter().map(Vec::as_slice).collect::<Vec<_>>())
    }
}

/// The two attributes every signed attribute set holds -- the content's
/// type, and its digest by `digest` -- as the `SET` that is signed.
fn signed_attributes(content: Content<'_>, digest: Digest) -> Vec<u8> {
    // The digest is of the content's octets: id-data's bytes, and
    // Authenticode's SpcIndirectDataContent without its own header (PKCS
    // #7 version 1.5, section 9.3).
    let digested = match content {
        Content::Detached(bytes) => digest_of(digest, bytes),
        Content::Authenticode(hash) => digest_of(digest, &indirect_data(hash)),
    };
    set_of(&[
        &sequence(&[
            &oid(&CONTENT_TYPE),
            &set_of(&[&oid(content.content_type().arcs())]),
        ]),
        &sequence(&[&oid(&MESSAGE_DIGEST), &set_of(&[&octets(&digested)])]),
    ])
}

/// How a `SignerInfo` written here names `algorithm`: RSA's parameters
/// NULL (RFC 3370 section 3.2), every other's absent (RFC 5758 section
/// 3.2, RFC 9882, RFC 10073).
fn signature_identifier(algorithm: CmsSignature) -> Vec<u8> {
    let arcs = signature_arcs(algorithm);
    match algorithm {
        CmsSignature::RsaPkcs1Sha256 => sequence(&[&oid(arcs), &der::null()]),
        _ => sequence(&[&oid(arcs)]),
    }
}

#[cfg(test)]
mod tests {
    use super::{Draft, Key, Unwritten};
    use crate::cms::tests::{SWITCHED, certified, named};
    use crate::cms::{Attributes, Content, Identifier, Signer};
    use crate::key::{Kind, PrivateKey, RsaBits};
    use crate::policy::CmsSignature;

    /// Verifies: REQ-SIGN-197. Technique: decision-table. Oracle: specification.
    /// The policy's CMS profile (decision 0368) -- the composite written only
    /// once the switch is set -- and RFC 5652 section 5.3, whose content other
    /// than id-data is signed with attributes.
    #[test]
    fn a_draft_needs_a_signer_in_a_written_signature_and_authenticode_its_attributes() {
        let (_, certificate) = certified(Kind::EcdsaP384, 1);
        let refused = |content, signers, attributes| {
            Draft::new(content, signers, &[], attributes)
                .map(|_| ())
                .expect_err("refused")
                .to_string()
        };
        assert_eq!(
            refused(Content::Detached(b"x"), vec![], Attributes::Signed),
            "a SignedData is signed by one signer at the least, and none was given"
        );
        for (algorithm, word) in [
            (
                CmsSignature::CompositeMlDsa87EcdsaP384,
                "COMPSIG-MLDSA87-ECDSA-P384-SHA512",
            ),
            (CmsSignature::MlDsa87, "ML-DSA-87"),
        ] {
            assert_eq!(
                refused(
                    Content::Detached(b"x"),
                    vec![named(&certificate, algorithm)],
                    Attributes::Signed
                ),
                format!("the policy's CMS writes no {word} signature")
            );
        }
        assert_eq!(
            refused(
                Content::Authenticode(&[0; 32]),
                vec![named(&certificate, CmsSignature::RsaPkcs1Sha256)],
                Attributes::None
            ),
            "Authenticode's SignedData signs its attributes, which name its content and its \
             digest; it is never signed without them"
        );
        // Once the switch is set, the composite is written.
        let composite = named(&certificate, CmsSignature::CompositeMlDsa87EcdsaP384);
        assert!(
            Draft::under(
                &SWITCHED,
                Content::Detached(b"x"),
                vec![composite],
                &[],
                Attributes::Signed
            )
            .is_ok()
        );
    }

    /// Verifies: REQ-SIGN-197. Technique: partition. Oracle: specification.
    /// Specification (decision 0368): one signature or one key for each signer,
    /// each key signing in its signer's algorithm, and what a signer signs its
    /// attributes or, without them, the content itself (RFC 5652 section 5.4).
    #[test]
    fn every_signer_takes_one_signature_or_one_key_that_signs_in_its_algorithm() {
        let (rsa, certificate) = certified(Kind::Rsa(RsaBits::B2048), 2);
        let ecdsa =
            PrivateKey::made(crate::policy::keys::KeyKind::probe(Kind::EcdsaP384)).expect("a key");
        let ed25519 =
            PrivateKey::made(crate::policy::keys::KeyKind::probe(Kind::Ed25519)).expect("a key");
        let signer = named(&certificate, CmsSignature::RsaPkcs1Sha256);
        let plain = Draft::new(
            Content::Detached(b"a module"),
            vec![signer.clone()],
            &[],
            Attributes::None,
        )
        .expect("a draft");
        assert_eq!(plain.to_be_signed(0), Some(&b"a module"[..]));
        assert_eq!(plain.to_be_signed(1), None);
        let attributed = Draft::new(
            Content::Detached(b"a module"),
            vec![signer],
            &[],
            Attributes::Signed,
        )
        .expect("a draft");
        assert_eq!(attributed.to_be_signed(0).map(|set| set[0]), Some(0x31));
        for given in [0, 2] {
            assert_eq!(
                plain
                    .finish(&vec![&b"s"[..]; given])
                    .expect_err("refused")
                    .to_string(),
                format!("1 signers, and {given} signatures or keys for them")
            );
        }
        assert!(matches!(
            plain.sign(&[Key::Private(&rsa), Key::Private(&rsa)]),
            Err(Unwritten::Count {
                signers: 1,
                given: 2
            })
        ));
        assert_eq!(
            plain
                .sign(&[Key::Private(&ecdsa)])
                .expect_err("refused")
                .to_string(),
            "a key does not sign in the algorithm its signer names, RSA PKCS#1 v1.5 over SHA-256"
        );
        assert!(plain.sign(&[Key::Private(&rsa)]).is_ok());
        let composite = crate::signature::SigningKey::from_seed(&atomos_secret::SecretBox::new(
            Box::new([3; 32]),
        ))
        .expect("a key");
        for (key, algorithm) in [
            (Key::Private(&rsa), Some(CmsSignature::RsaPkcs1Sha256)),
            (Key::Private(&ecdsa), Some(CmsSignature::EcdsaP384Sha384)),
            (Key::Private(&ed25519), None),
            (
                Key::Composite(&composite),
                Some(CmsSignature::CompositeMlDsa87EcdsaP384),
            ),
        ] {
            assert_eq!(key.algorithm(), algorithm, "{key:?}");
        }
        assert_eq!(
            Unwritten::from(crate::Refused::policy("no")).to_string(),
            "the signature could not be made: no"
        );
        assert_eq!(
            Unwritten::from(crate::signature::Unsigned {
                why: crate::Refused::policy("not signed")
            })
            .to_string(),
            "the signature could not be made: not signed"
        );
    }

    /// Verifies: REQ-SIGN-198. Technique: partition. Oracle: specification.
    /// RFC 5652 sections 5.1 and 5.3 (a signer named by its key's identifier is
    /// version 3, and so is the `SignedData`) and RFC 5754 section 2 (a SHA-2
    /// identifier's parameters left out), the bytes written by hand.
    #[test]
    fn a_signer_named_by_its_key_s_identifier_is_version_3_and_so_is_its_signed_data() {
        let signer = Signer {
            identifier: Identifier::SubjectKeyIdentifier(vec![0xaa]),
            algorithm: CmsSignature::EcdsaP384Sha384,
        };
        let draft = Draft::new(Content::Detached(b"x"), vec![signer], &[], Attributes::None)
            .expect("a draft");
        let written = atomos_hexadecimal::encode(draft.finish(&[b"s"]).expect("written"));
        // ContentInfo, id-signedData, [0], SignedData: version 3, the set
        // of SHA-384 without parameters, id-data detached, and the one
        // SignerInfo: version 3, [0] the identifier, SHA-384,
        // ecdsa-with-SHA384 without parameters, and the signature.
        assert_eq!(
            written,
            [
                "3054",
                "06092a864886f70d010702",
                "a047",
                "3045",
                "020103",
                "310d300b0609608648016503040202",
                "300b06092a864886f70d010701",
                "3124",
                "3022",
                "020103",
                "8001aa",
                "300b0609608648016503040202",
                "300a06082a8648ce3d040303",
                "040173",
            ]
            .concat()
        );
    }
}

// SPDX-License-Identifier: Apache-2.0

//! A `SignedData` read, and a signer of it verified.
//!
//! The reader takes what RFC 5652 lets a `SignedData` say of the contents
//! this module knows, each value it reads in DER; everything else is
//! refused with the byte it stands at: another version, a content type or
//! an algorithm it does not know, a set of digests, signers or attributes
//! out of DER's order, revocation information, signed attributes without
//! the content's type or digest or with an attribute twice, a digest a
//! signer's algorithm is not made with. What it hands on whole it holds to
//! its tag and its length alone, and reads no further: a certificate it
//! carries, a signer's issuer and serial number, the values of an
//! attribute other than the content's type and digest. The certificates
//! are read in the order they come, as OpenSSL's PKCS #7 writes them --
//! `sbsign`'s and `osslsigncode`'s among them -- whose `SEQUENCE OF` puts
//! them in no order of DER's.

use std::collections::BTreeSet;

use super::{
    COMPOSITE, CONTENT_TYPE, ContentType, DATA, ECDSA_WITH_SHA384, INDIRECT_DATA, Identifier,
    MESSAGE_DIGEST, ML_DSA_44, ML_DSA_65, ML_DSA_87, RSA_ENCRYPTION, SHA256_WITH_RSA, SIGNED_DATA,
    digest_arcs, digest_of, signature_arcs,
};
use crate::Refused;
use crate::certificate::Certificate;
use crate::der::{
    CONSTRUCTED, CONTEXT, INTEGER, Malformed, NULL, OBJECT_IDENTIFIER, OCTET_STRING, Reader,
    SEQUENCE, SET, Value,
};
use crate::key::{Kind, PublicKey};
use crate::policy::{CMS, CmsProfile, CmsSignature, Digest};

atomos_error::error! {
    /// Why bytes are no `SignedData` this reader reads, and the byte it
    /// stands at.
    #[error("not a CMS SignedData atomos reads: byte {at}: {why}")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Error {
        /// The byte, counted from the start of what was read.
        pub at: usize,
        /// What is wrong there.
        pub why: &'static str,
    }
}

impl From<Malformed> for Error {
    fn from(Malformed { at, why }: Malformed) -> Self {
        Self { at, why }
    }
}

atomos_error::error! {
    /// Why a signer of a `SignedData` read was not believed.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Unverified {
        /// Neither carried nor given: nothing to verify the signature over.
        #[error("the SignedData carries no content, and none was given to verify it over")]
        Contentless,
        /// Carried and given: which one is signed would be a guess.
        #[error("a content was given for a SignedData that carries its own")]
        ContentTwice,
        /// A signature the policy does not verify.
        #[error("the policy's CMS verifies no {word} signature")]
        Algorithm {
            /// The signature, as the policy names it.
            word: &'static str,
        },
        /// The content is not the one the signed attributes name.
        #[error("the content's digest is not the one the signer's attributes name")]
        Digest,
        /// The key is of another algorithm than the signature's.
        #[error("the key given is not of the signer's algorithm, {word}")]
        Key {
            /// The signer's algorithm, as the policy names it.
            word: &'static str,
        },
        /// The signature is not the key's over what the signer signed.
        #[error("the signature does not verify with the key given")]
        Signature,
        /// No signer of the `SignedData` is at the index asked for.
        #[error("the SignedData has {signers} signers, and none at {index}")]
        Signer {
            /// The index asked for.
            index: usize,
            /// How many signers it has.
            signers: usize,
        },
    }
}

/// The key a signer's signature is verified with.
#[derive(Debug, Clone, Copy)]
pub enum Verifying<'a> {
    /// A key OpenSSL reads -- RSA, ECDSA P-384, ML-DSA -- as a certificate
    /// holds it.
    Key(&'a PublicKey),
    /// A composite key, which no certificate OpenSSL reads holds.
    Composite(&'a crate::signature::PublicKey),
}

/// A `SignedData` read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedData {
    content_type: ContentType,
    content: Option<Vec<u8>>,
    certificates: Vec<Vec<u8>>,
    signers: Vec<SignerInfo>,
}

/// A signer of a `SignedData` read: its `SignerInfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerInfo {
    identifier: Identifier,
    digest: Digest,
    algorithm: CmsSignature,
    attributes: Option<SignedAttributes>,
    signature: Vec<u8>,
}

/// A signer's signed attributes: the `SET` that is signed, and the digest
/// of the content it names.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SignedAttributes {
    set: Vec<u8>,
    message_digest: Vec<u8>,
}

impl SignedData {
    /// What it signs.
    #[must_use]
    pub fn content_type(&self) -> ContentType {
        self.content_type
    }

    /// The content's octets it carries -- id-data's bytes,
    /// `SpcIndirectDataContent`'s contents -- or `None` where it is
    /// detached.
    #[must_use]
    pub fn content(&self) -> Option<&[u8]> {
        self.content.as_deref()
    }

    /// The certificates it carries, each in DER, in its order.
    pub fn certificates(&self) -> impl Iterator<Item = &[u8]> {
        self.certificates.iter().map(Vec::as_slice)
    }

    /// Its signers, in its order.
    #[must_use]
    pub fn signers(&self) -> &[SignerInfo] {
        &self.signers
    }

    /// The certificate it carries of `signer`, named by its issuer and
    /// serial number; `None` where it carries none of it, or names the
    /// signer by its key's identifier.
    ///
    /// Found, not trusted: whoever wrote the `SignedData` chose what it
    /// carries, and a certificate in it vouches for nothing. Its key
    /// verifies a signer only once the caller has validated the
    /// certificate's chain to an anchor it trusts
    /// ([`crate::certificate::verify`]), or holds the very certificate
    /// already; until then a signature verified with it proves only that
    /// the writer of the `SignedData` signed.
    ///
    /// Every certificate it carries before the signer's is read, and none
    /// is passed over: `None` says that it carries none of the signer's,
    /// never that one could not be read.
    ///
    /// # Errors
    ///
    /// [`Refused`], where a certificate it carries is none
    /// [`Certificate::read_der`] reads -- one with bytes after it, or its
    /// outer structure not in DER -- or names no issuer and serial number
    /// OpenSSL writes.
    pub fn certificate(&self, signer: &SignerInfo) -> Result<Option<Certificate>, Refused> {
        for der in &self.certificates {
            let certificate = Certificate::read_der(der)?;
            if Identifier::of(&certificate)? == signer.identifier {
                return Ok(Some(certificate));
            }
        }
        Ok(None)
    }

    /// Whether its signer at `signer`, an index into [`Self::signers`],
    /// signed the content -- the one it carries, or `detached` where it
    /// carries none -- with `key`, in a signature the policy verifies.
    /// `key` is one the caller trusts, never one only this `SignedData`
    /// vouches for ([`Self::certificate`]).
    ///
    /// # Errors
    ///
    /// [`Unverified`], saying why not; [`Unverified::Signer`] where it has
    /// no signer at `signer`.
    pub fn verify(
        &self,
        signer: usize,
        detached: Option<&[u8]>,
        key: Verifying<'_>,
    ) -> Result<(), Unverified> {
        self.verify_under(&CMS, signer, detached, key)
    }

    /// [`Self::verify`] under `profile`'s verified signatures.
    pub(super) fn verify_under(
        &self,
        profile: &CmsProfile,
        signer: usize,
        detached: Option<&[u8]>,
        key: Verifying<'_>,
    ) -> Result<(), Unverified> {
        let signer = self.signers.get(signer).ok_or(Unverified::Signer {
            index: signer,
            signers: self.signers.len(),
        })?;
        let content = match (&self.content, detached) {
            (Some(carried), None) => carried.as_slice(),
            (None, Some(given)) => given,
            (Some(_), Some(_)) => return Err(Unverified::ContentTwice),
            (None, None) => return Err(Unverified::Contentless),
        };
        let word = signer.algorithm.word();
        if !profile.verified.contains(&signer.algorithm) {
            return Err(Unverified::Algorithm { word });
        }
        let message = match &signer.attributes {
            Some(attributes) => {
                if digest_of(signer.digest, content) != attributes.message_digest {
                    return Err(Unverified::Digest);
                }
                attributes.set.as_slice()
            }
            None => content,
        };
        let verified = match (signer.algorithm, key) {
            (CmsSignature::RsaPkcs1Sha256, Verifying::Key(key))
                if matches!(key.kind(), Some(Kind::Rsa(_))) =>
            {
                key.verify(message, &signer.signature)
            }
            (CmsSignature::EcdsaP384Sha384, Verifying::Key(key))
                if key.kind() == Some(Kind::EcdsaP384) =>
            {
                key.verify(message, &signer.signature)
            }
            (
                CmsSignature::MlDsa44 | CmsSignature::MlDsa65 | CmsSignature::MlDsa87,
                Verifying::Key(key),
            ) if is_ml_dsa(key, signer.algorithm) => {
                // Pure ML-DSA, its context empty (RFC 9882).
                key.verify_pure(message, &signer.signature)
            }
            (CmsSignature::CompositeMlDsa87EcdsaP384, Verifying::Composite(key)) => {
                key.verify_without_context(message, &signer.signature)
            }
            _ => return Err(Unverified::Key { word }),
        };
        if verified {
            Ok(())
        } else {
            Err(Unverified::Signature)
        }
    }
}

impl SignerInfo {
    /// How it names its signer.
    #[must_use]
    pub fn identifier(&self) -> &Identifier {
        &self.identifier
    }

    /// The signature it was made with.
    #[must_use]
    pub fn algorithm(&self) -> CmsSignature {
        self.algorithm
    }

    /// The digest it names.
    #[must_use]
    pub fn digest(&self) -> Digest {
        self.digest
    }

    /// Whether it signs attributes, rather than the content itself.
    #[must_use]
    pub fn signs_attributes(&self) -> bool {
        self.attributes.is_some()
    }

    /// The signature's bytes.
    #[must_use]
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
}

/// Whether `key` is an ML-DSA key of `algorithm`'s parameter set: its
/// `SubjectPublicKeyInfo` names the algorithm's identifier.
fn is_ml_dsa(key: &PublicKey, algorithm: CmsSignature) -> bool {
    let named = || -> Option<bool> {
        let info = key.der().ok()?;
        let mut outer = Reader::new(&info);
        let mut fields = outer.take(SEQUENCE, "").ok()?.reader();
        let mut identifier = fields.take(SEQUENCE, "").ok()?.reader();
        Some(identifier.any().ok()?.is(signature_arcs(algorithm)))
    };
    named() == Some(true)
}

/// The `SignedData` `input` holds, in its `ContentInfo` (RFC 5652 section
/// 3): DER, and nothing after it.
///
/// # Errors
///
/// [`Error`] for what is not one, or says what this reader does not read.
pub fn read(input: &[u8]) -> Result<SignedData, Error> {
    let mut outer = Reader::new(input);
    let info = outer.take(SEQUENCE, "no ContentInfo, a SEQUENCE, where one belongs")?;
    outer.end("something after the ContentInfo")?;
    let mut fields = info.reader();
    let kind = fields.take(
        OBJECT_IDENTIFIER,
        "no content type where the ContentInfo's belongs",
    )?;
    if !kind.is(&SIGNED_DATA) {
        return Err(kind
            .refused("a ContentInfo of another type than id-signedData")
            .into());
    }
    let wrapped = fields.take(
        CONTEXT | CONSTRUCTED,
        "no [0] content where the ContentInfo's belongs",
    )?;
    fields.end("something after the ContentInfo's content")?;
    let mut inside = wrapped.reader();
    let data = inside.take(SEQUENCE, "no SignedData, a SEQUENCE, in the ContentInfo")?;
    inside.end("something after the SignedData")?;
    signed_data(&data)
}

/// A `SignedData`'s fields (RFC 5652 section 5.1).
fn signed_data(data: &Value<'_>) -> Result<SignedData, Error> {
    let mut fields = data.reader();
    let version = fields.take(INTEGER, "no version where the SignedData's belongs")?;
    let number = version.small()?;
    if number != 1 && number != 3 {
        return Err(version
            .refused("a SignedData of another version than 1 or 3, which this reader does not read")
            .into());
    }
    let digests = fields
        .take(
            SET,
            "no set of digest algorithms where the SignedData's belongs",
        )?
        .reader()
        .set_of()?
        .iter()
        .map(digest_algorithm)
        .collect::<Result<Vec<_>, _>>()?;
    let (content_type, content) = encapsulated(&fields.take(
        SEQUENCE,
        "no encapsulated content where the SignedData's belongs",
    )?)?;
    let mut certificates = Vec::new();
    if let Some(set) = fields.optional(CONTEXT | CONSTRUCTED)? {
        // In the order they come: OpenSSL's PKCS #7 writes them as a
        // SEQUENCE OF, unsorted, and what its tools sign must read. RFC
        // 5652 asks DER of the signed attributes alone (section 5.3), and
        // BER's SET OF is in any order.
        let mut carried = set.reader();
        while !carried.is_empty() {
            let certificate = carried.any()?;
            if certificate.tag != SEQUENCE {
                return Err(certificate
                    .refused("a certificate of another kind than X.509's, which this reader does not read")
                    .into());
            }
            certificates.push(certificate.whole.to_vec());
        }
    }
    if let Some(revocation) = fields.optional(CONTEXT | CONSTRUCTED | 1)? {
        return Err(revocation
            .refused("revocation information, which this reader does not read")
            .into());
    }
    let set = fields.take(SET, "no set of signers where the SignedData's belongs")?;
    fields.end("something after the SignedData's signers")?;
    let infos = set.reader().set_of()?;
    if infos.is_empty() {
        return Err(set.refused("a SignedData with no signer").into());
    }
    let signers = infos
        .iter()
        .map(|info| signer_info(info, &digests, content_type))
        .collect::<Result<Vec<_>, _>>()?;
    let named_by_key = signers
        .iter()
        .any(|signer| matches!(signer.identifier, Identifier::SubjectKeyIdentifier(_)));
    if number == 1 && named_by_key {
        return Err(version
            .refused(
                "version 1, though a signer is named by its key's identifier, which needs \
                 version 3 (RFC 5652 section 5.1)",
            )
            .into());
    }
    Ok(SignedData {
        content_type,
        content,
        certificates,
        signers,
    })
}

/// The encapsulated content's type, and its octets where it is carried.
fn encapsulated(value: &Value<'_>) -> Result<(ContentType, Option<Vec<u8>>), Error> {
    let mut fields = value.reader();
    let kind = fields.take(
        OBJECT_IDENTIFIER,
        "no content type where the encapsulated content's belongs",
    )?;
    let content_type = if kind.is(&DATA) {
        ContentType::Data
    } else if kind.is(&INDIRECT_DATA) {
        ContentType::AuthenticodeIndirectData
    } else {
        return Err(kind
            .refused("a content of a type this reader does not read")
            .into());
    };
    let mut content = None;
    if let Some(wrapper) = fields.optional(CONTEXT | CONSTRUCTED)? {
        // CMS carries id-data's bytes in an OCTET STRING; PKCS #7 version
        // 1.5, which Authenticode is, carries its content as it is.
        let (tag, what) = match content_type {
            ContentType::Data => (OCTET_STRING, "no OCTET STRING where id-data's bytes belong"),
            ContentType::AuthenticodeIndirectData => {
                (SEQUENCE, "no SEQUENCE where Authenticode's content belongs")
            }
        };
        let mut inner = wrapper.reader();
        content = Some(inner.take(tag, what)?.contents.to_vec());
        inner.end("something after the carried content")?;
    }
    fields.end("something after the encapsulated content")?;
    Ok((content_type, content))
}

/// An `AlgorithmIdentifier`: its object identifier and its parameters,
/// where it has them.
fn algorithm<'a>(value: &Value<'a>) -> Result<(Value<'a>, Option<Value<'a>>), Error> {
    if value.tag != SEQUENCE {
        return Err(value
            .refused("no AlgorithmIdentifier, a SEQUENCE, where one belongs")
            .into());
    }
    let mut fields = value.reader();
    let identifier = fields.take(
        OBJECT_IDENTIFIER,
        "no object identifier where an algorithm's belongs",
    )?;
    let parameters = if fields.is_empty() {
        None
    } else {
        Some(fields.any()?)
    };
    fields.end("something after an algorithm's parameters")?;
    Ok((identifier, parameters))
}

/// Whether `parameters` are none or `NULL`.
fn none_or_null(parameters: Option<&Value<'_>>) -> bool {
    parameters.is_none_or(|parameters| parameters.tag == NULL && parameters.contents.is_empty())
}

/// A digest algorithm: SHA-256, SHA-384 or SHA-512, its parameters none
/// or `NULL` (RFC 5754 section 2: both are to be read).
fn digest_algorithm(value: &Value<'_>) -> Result<Digest, Error> {
    let (identifier, parameters) = algorithm(value)?;
    let digest = [Digest::Sha256, Digest::Sha384, Digest::Sha512]
        .into_iter()
        .find(|digest| identifier.is(digest_arcs(*digest)))
        .ok_or(identifier.refused("a digest algorithm this reader does not know"))?;
    if !none_or_null(parameters.as_ref()) {
        return Err(identifier
            .refused("a digest algorithm's parameters other than none or NULL")
            .into());
    }
    Ok(digest)
}

/// A signature algorithm: RSA's parameters none or `NULL`, every other's
/// none (RFC 5758 section 3.2, RFC 9882, RFC 10073).
fn signature_algorithm(value: &Value<'_>) -> Result<CmsSignature, Error> {
    let (identifier, parameters) = algorithm(value)?;
    let (algorithm, fit) = if identifier.is(&RSA_ENCRYPTION) || identifier.is(&SHA256_WITH_RSA) {
        (
            CmsSignature::RsaPkcs1Sha256,
            none_or_null(parameters.as_ref()),
        )
    } else {
        let algorithm = [
            (&ECDSA_WITH_SHA384, CmsSignature::EcdsaP384Sha384),
            (&ML_DSA_44, CmsSignature::MlDsa44),
            (&ML_DSA_65, CmsSignature::MlDsa65),
            (&ML_DSA_87, CmsSignature::MlDsa87),
            (&COMPOSITE, CmsSignature::CompositeMlDsa87EcdsaP384),
        ]
        .into_iter()
        .find_map(|(arcs, algorithm)| identifier.is(arcs).then_some(algorithm))
        .ok_or(identifier.refused("a signature algorithm this reader does not know"))?;
        (algorithm, parameters.is_none())
    };
    if !fit {
        return Err(identifier
            .refused("a signature algorithm's parameters other than its standard writes")
            .into());
    }
    Ok(algorithm)
}

/// A `SignerInfo` (RFC 5652 section 5.3), of a `SignedData` whose digests
/// are `digests` and whose content is of `content_type`.
fn signer_info(
    value: &Value<'_>,
    digests: &[Digest],
    content_type: ContentType,
) -> Result<SignerInfo, Error> {
    if value.tag != SEQUENCE {
        return Err(value
            .refused("no SignerInfo, a SEQUENCE, where one belongs")
            .into());
    }
    let mut fields = value.reader();
    let version = fields.take(INTEGER, "no version where the SignerInfo's belongs")?;
    let number = version.small()?;
    let named = fields.any()?;
    let identifier = match (number, named.tag) {
        (1, SEQUENCE) => {
            let mut parts = named.reader();
            let issuer = parts.take(SEQUENCE, "no issuer, a Name, where the signer's belongs")?;
            let serial = parts.take(INTEGER, "no serial number where the signer's belongs")?;
            parts.end("something after the signer's serial number")?;
            if serial.contents.is_empty() {
                return Err(serial.refused("a serial number of no bytes").into());
            }
            Identifier::IssuerAndSerialNumber {
                issuer: issuer.whole.to_vec(),
                serial: serial.contents.to_vec(),
            }
        }
        (3, CONTEXT) => Identifier::SubjectKeyIdentifier(named.contents.to_vec()),
        (1 | 3, _) => {
            return Err(named
                .refused("a signer named otherwise than its SignerInfo's version says")
                .into());
        }
        _ => {
            return Err(version
                .refused(
                    "a SignerInfo of another version than 1 or 3, which this reader does not read",
                )
                .into());
        }
    };
    let digest_value = fields.any()?;
    let digest = digest_algorithm(&digest_value)?;
    if !digests.contains(&digest) {
        return Err(digest_value
            .refused("a signer's digest that the SignedData's set of digests does not name")
            .into());
    }
    let attributes = match fields.optional(CONTEXT | CONSTRUCTED)? {
        Some(set) => Some(signed_attributes(&set, content_type)?),
        None if content_type == ContentType::Data => None,
        None => {
            return Err(value
                .refused(
                    "a signer of a content other than id-data that signs no attributes (RFC \
                     5652 section 5.3)",
                )
                .into());
        }
    };
    let algorithm = signature_algorithm(&fields.any()?)?;
    if !algorithm.digests().contains(&digest) {
        return Err(digest_value
            .refused("a digest the signer's algorithm is not made with")
            .into());
    }
    let signature = fields.take(
        OCTET_STRING,
        "no signature, an OCTET STRING, where the SignerInfo's belongs",
    )?;
    if let Some(unsigned) = fields.optional(CONTEXT | CONSTRUCTED | 1)? {
        attribute_set(&unsigned)?;
    }
    fields.end("something after the SignerInfo's last field")?;
    Ok(SignerInfo {
        identifier,
        digest,
        algorithm,
        attributes,
        signature: signature.contents.to_vec(),
    })
}

/// An attribute's type, and its values.
type Attribute<'a> = (Value<'a>, Vec<Value<'a>>);

/// A set of attributes (RFC 5652 section 5.3): in DER's order, each type
/// once, each with a value at the least. A type is looked for among those
/// before it in a sorted set: the time grows with the number of
/// attributes as `n log n`, never as its square.
fn attribute_set<'a>(set: &Value<'a>) -> Result<Vec<Attribute<'a>>, Error> {
    let mut read: Vec<Attribute<'a>> = Vec::new();
    let mut types: BTreeSet<&'a [u8]> = BTreeSet::new();
    for attribute in set.reader().set_of()? {
        if attribute.tag != SEQUENCE {
            return Err(attribute
                .refused("no Attribute, a SEQUENCE, where one belongs")
                .into());
        }
        let mut fields = attribute.reader();
        let kind = fields.take(
            OBJECT_IDENTIFIER,
            "no attribute type where an Attribute's belongs",
        )?;
        let values = fields
            .take(SET, "no set of values where an Attribute's belongs")?
            .reader()
            .set_of()?;
        fields.end("something after an Attribute's values")?;
        if values.is_empty() {
            return Err(kind.refused("an attribute of no value").into());
        }
        if !types.insert(kind.whole) {
            return Err(kind.refused("an attribute type named twice").into());
        }
        read.push((kind, values));
    }
    Ok(read)
}

/// A signer's signed attributes, which must name `content_type` and the
/// content's digest.
fn signed_attributes(
    set: &Value<'_>,
    content_type: ContentType,
) -> Result<SignedAttributes, Error> {
    let mut named_type = false;
    let mut message_digest = None;
    for (kind, values) in attribute_set(set)? {
        if kind.is(&CONTENT_TYPE) {
            let [named] = values.as_slice() else {
                return Err(kind
                    .refused("a content-type attribute of more than one value")
                    .into());
            };
            if !named.is(content_type.arcs()) {
                return Err(named
                    .refused("a content-type attribute that names another type than the content's")
                    .into());
            }
            named_type = true;
        } else if kind.is(&MESSAGE_DIGEST) {
            let [digest] = values.as_slice() else {
                return Err(kind
                    .refused("a message-digest attribute of more than one value")
                    .into());
            };
            if digest.tag != OCTET_STRING {
                return Err(digest
                    .refused("a message digest that is no OCTET STRING")
                    .into());
            }
            message_digest = Some(digest.contents.to_vec());
        }
    }
    if !named_type {
        return Err(set
            .refused("signed attributes that do not name the content's type")
            .into());
    }
    let message_digest = message_digest
        .ok_or(set.refused("signed attributes that do not name the content's digest"))?;
    // What was signed is the SET the attributes are: the same bytes, the
    // first one SET's tag in place of the context's.
    let written = std::iter::once(SET)
        .chain(set.whole.iter().skip(1).copied())
        .collect();
    Ok(SignedAttributes {
        set: written,
        message_digest,
    })
}

#[cfg(test)]
mod tests {
    use super::{Error, SignedData, Unverified, Verifying, read};
    use crate::certificate::Certificate;
    use crate::cms::tests::{SWITCHED, certified, named};
    use crate::cms::{
        Attributes, Content, ContentType, Draft, Identifier, Key, SIGNED_DATA, Signer,
    };
    use crate::der::{
        Arcs, BIT_STRING, Reader, SET, explicit, implicit, integer, null, octets, oid, sequence,
        set_of, tagged,
    };
    use crate::key::{Kind, RsaBits};
    use crate::policy::{CMS, CmsProfile, CmsSignature, Digest};
    use crate::signature::SigningKey;

    /// A composite key of a seed of `byte`s.
    fn composite(byte: u8) -> SigningKey {
        SigningKey::from_seed(&atomos_secret::SecretBox::new(Box::new([byte; 32]))).expect("a key")
    }

    /// `content`, signed detached by a new RSA key with `attributes`, read,
    /// and the key's certificate's public key.
    fn rsa_signed(
        content: Content<'_>,
        attributes: Attributes,
    ) -> (SignedData, crate::key::PublicKey) {
        let (rsa, certificate) = certified(Kind::Rsa(RsaBits::B2048), 3);
        let draft = Draft::new(
            content,
            vec![named(&certificate, CmsSignature::RsaPkcs1Sha256)],
            &[],
            attributes,
        )
        .expect("a draft");
        let signed = read(&draft.sign(&[Key::Private(&rsa)]).expect("signed")).expect("read");
        (signed, certificate.public_key().expect("its key"))
    }

    /// Whether `data`'s first signer signed `detached` with `key`.
    fn verified(
        data: &SignedData,
        detached: Option<&[u8]>,
        key: Verifying<'_>,
    ) -> Result<(), Unverified> {
        data.verify(0, detached, key)
    }

    /// Verifies: REQ-SIGN-196, REQ-SIGN-198. Technique: partition. Oracle: relation.
    /// Specification (RFC 5652 sections 5.1 to 5.4, Authenticode's PKCS #7
    /// version 1.5): the two shapes Secure Boot writes are read as they were
    /// written, and verify with the signer's key.
    #[test]
    fn a_module_s_and_authenticode_s_signed_data_read_back_and_verify() {
        let (rsa, rsa_certificate) = certified(Kind::Rsa(RsaBits::B2048), 1);
        let rsa_public = rsa_certificate.public_key().expect("its key");
        // A kernel module's: detached, no certificate, no attributes.
        let module = Draft::new(
            Content::Detached(b"a module"),
            vec![named(&rsa_certificate, CmsSignature::RsaPkcs1Sha256)],
            &[],
            Attributes::None,
        )
        .expect("a draft")
        .sign(&[Key::Private(&rsa)])
        .expect("signed");
        let read_module = read(&module).expect("read");
        assert_eq!(read_module.content_type(), ContentType::Data);
        assert_eq!(read_module.content(), None);
        assert_eq!(read_module.certificates().count(), 0);
        let info = &read_module.signers()[0];
        assert_eq!(
            (info.algorithm(), info.digest(), info.signs_attributes()),
            (CmsSignature::RsaPkcs1Sha256, Digest::Sha256, false)
        );
        assert_eq!(
            info.identifier(),
            &Identifier::of(&rsa_certificate).expect("named")
        );
        assert!(
            read_module
                .certificate(info)
                .expect("every carried certificate read")
                .is_none()
        );
        assert!(rsa_public.verify(b"a module", info.signature()));
        read_module
            .verify(0, Some(&b"a module"[..]), Verifying::Key(&rsa_public))
            .expect("believed");
        // Authenticode's: its content carried, its certificate beside it.
        let hash = [7; 32];
        let image = Draft::new(
            Content::Authenticode(&hash),
            vec![named(&rsa_certificate, CmsSignature::RsaPkcs1Sha256)],
            &[&rsa_certificate.der().expect("DER")],
            Attributes::Signed,
        )
        .expect("a draft")
        .sign(&[Key::Private(&rsa)])
        .expect("signed");
        let read_image = read(&image).expect("read");
        assert_eq!(
            read_image.content_type(),
            ContentType::AuthenticodeIndirectData
        );
        assert!(
            read_image
                .content()
                .is_some_and(|content| content.ends_with(&hash))
        );
        let info = &read_image.signers()[0];
        let carried = read_image
            .certificate(info)
            .expect("every carried certificate read")
            .expect("carried");
        assert_eq!(carried.der().ok(), rsa_certificate.der().ok());
        assert_eq!(
            read_image.certificates().collect::<Vec<_>>(),
            [rsa_certificate.der().expect("DER").as_slice()]
        );
        read_image
            .verify(0, None, Verifying::Key(&rsa_public))
            .expect("believed");
    }

    /// Verifies: REQ-SIGN-196, REQ-SIGN-197, REQ-SIGN-199. Technique: partition. Oracle: relation.
    /// Specification (RFC 5652 sections 5.1 and 5.3, decision 0368): a PDF's
    /// ECDSA P-384 signature and, once the switch is set, a composite
    /// co-signature by a key named by its identifier, read as written and
    /// each verified with its own key.
    #[test]
    fn a_pdf_s_ecdsa_signature_and_its_composite_co_signature_read_back_and_verify() {
        let (ecdsa, ecdsa_certificate) = certified(Kind::EcdsaP384, 2);
        let composite = composite(4);
        let by_key = Signer {
            identifier: Identifier::SubjectKeyIdentifier(vec![1, 2, 3]),
            algorithm: CmsSignature::CompositeMlDsa87EcdsaP384,
        };
        let document = Draft::under(
            &SWITCHED,
            Content::Detached(b"a document"),
            vec![
                named(&ecdsa_certificate, CmsSignature::EcdsaP384Sha384),
                by_key.clone(),
            ],
            &[&ecdsa_certificate.der().expect("DER")],
            Attributes::Signed,
        )
        .expect("a draft")
        .sign(&[Key::Private(&ecdsa), Key::Composite(&composite)])
        .expect("signed");
        let read_document = read(&document).expect("read");
        let signers = read_document.signers();
        let (classical, post_quantum) = if signers[0].algorithm() == CmsSignature::EcdsaP384Sha384 {
            (0, 1)
        } else {
            (1, 0)
        };
        // The signer's certificate is found, and its key, which the test
        // holds already, verifies it.
        let carried = read_document
            .certificate(&signers[classical])
            .expect("every carried certificate read")
            .expect("carried");
        assert_eq!(carried.der().ok(), ecdsa_certificate.der().ok());
        let ecdsa_public = ecdsa_certificate.public_key().expect("its key");
        read_document
            .verify(
                classical,
                Some(&b"a document"[..]),
                Verifying::Key(&ecdsa_public),
            )
            .expect("believed");
        assert_eq!(signers[post_quantum].identifier(), &by_key.identifier);
        assert_eq!(signers[post_quantum].digest(), Digest::Sha512);
        assert!(
            read_document
                .certificate(&signers[post_quantum])
                .expect("every carried certificate read")
                .is_none()
        );
        read_document
            .verify(
                post_quantum,
                Some(&b"a document"[..]),
                Verifying::Composite(&composite.public()),
            )
            .expect("believed");
        // Each signer verifies with its own key alone, and no index past
        // the last names one.
        assert_eq!(
            read_document.verify(
                post_quantum,
                Some(&b"a document"[..]),
                Verifying::Key(&ecdsa_public),
            ),
            Err(Unverified::Key {
                word: "COMPSIG-MLDSA87-ECDSA-P384-SHA512"
            })
        );
        let absent = read_document
            .verify(2, Some(&b"a document"[..]), Verifying::Key(&ecdsa_public))
            .expect_err("no third signer");
        assert_eq!(
            absent,
            Unverified::Signer {
                index: 2,
                signers: 2
            }
        );
        assert_eq!(
            absent.to_string(),
            "the SignedData has 2 signers, and none at 2"
        );
    }

    /// One verification refused: what is verified, over what, with which
    /// key, why it is refused, and the words that say so.
    type Refused<'a> = (
        &'a SignedData,
        Option<&'a [u8]>,
        Verifying<'a>,
        Unverified,
        &'static str,
    );

    /// Verifies: REQ-SIGN-196. Technique: decision-table. Oracle: specification.
    /// RFC 5652 section 5.4: the digest the attributes name is the content's,
    /// and the signature is over the attributes, or the content without them.
    #[test]
    fn a_signer_is_believed_only_over_its_content_with_its_key() {
        let (attributed, public) = rsa_signed(Content::Detached(b"bytes"), Attributes::Signed);
        let (plain, plain_public) = rsa_signed(Content::Detached(b"bytes"), Attributes::None);
        let (carried, carried_public) =
            rsa_signed(Content::Authenticode(&[1; 32]), Attributes::Signed);
        let (_, ecdsa) = certified(Kind::EcdsaP384, 5);
        let ecdsa = ecdsa.public_key().expect("its key");
        let composite = composite(6).public();
        let key = Verifying::Key(&public);
        assert_eq!(verified(&attributed, Some(&b"bytes"[..]), key), Ok(()));
        let plain_key = Verifying::Key(&plain_public);
        assert_eq!(verified(&plain, Some(&b"bytes"[..]), plain_key), Ok(()));
        assert_eq!(
            verified(&carried, None, Verifying::Key(&carried_public)),
            Ok(())
        );
        let rsa = "RSA PKCS#1 v1.5 over SHA-256";
        let wrong_key =
            "the key given is not of the signer's algorithm, RSA PKCS#1 v1.5 over SHA-256";
        let cases: &[Refused<'_>] = &[
            (
                &attributed,
                None,
                key,
                Unverified::Contentless,
                "the SignedData carries no content, and none was given to verify it over",
            ),
            (
                &carried,
                Some(&b"bytes"[..]),
                key,
                Unverified::ContentTwice,
                "a content was given for a SignedData that carries its own",
            ),
            (
                &attributed,
                Some(&b"other"[..]),
                key,
                Unverified::Digest,
                "the content's digest is not the one the signer's attributes name",
            ),
            (
                &plain,
                Some(&b"other"[..]),
                plain_key,
                Unverified::Signature,
                "the signature does not verify with the key given",
            ),
            (
                &attributed,
                Some(&b"bytes"[..]),
                plain_key,
                Unverified::Signature,
                "the signature does not verify with the key given",
            ),
            (
                &attributed,
                Some(&b"bytes"[..]),
                Verifying::Key(&ecdsa),
                Unverified::Key { word: rsa },
                wrong_key,
            ),
            (
                &attributed,
                Some(&b"bytes"[..]),
                Verifying::Composite(&composite),
                Unverified::Key { word: rsa },
                wrong_key,
            ),
        ];
        for &(data, detached, key, refused, says) in cases {
            assert_eq!(verified(data, detached, key), Err(refused));
            assert_eq!(refused.to_string(), says);
        }
    }

    /// Verifies: REQ-SIGN-197. Technique: partition. Oracle: specification.
    /// The policy's verified signatures (decision 0368), and FIPS 204's
    /// identifier in a key's `SubjectPublicKeyInfo`.
    #[test]
    fn what_the_policy_does_not_verify_is_refused_before_anything_else() {
        let (attributed, public) = rsa_signed(Content::Detached(b"bytes"), Attributes::Signed);
        let none = CmsProfile {
            verified: &[],
            written: CMS.written,
        };
        let refused = attributed
            .verify_under(&none, 0, Some(&b"bytes"[..]), Verifying::Key(&public))
            .expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "the policy's CMS verifies no RSA PKCS#1 v1.5 over SHA-256 signature"
        );
        assert!(
            !super::is_ml_dsa(&public, CmsSignature::MlDsa87),
            "an RSA key is no ML-DSA key"
        );
    }

    /// The parts of a `SignedData` a refusal changes, each written.
    #[derive(Clone)]
    struct Parts {
        version: Vec<u8>,
        digests: Vec<u8>,
        encapsulated: Vec<u8>,
        between: Vec<Vec<u8>>,
        signers: Vec<u8>,
        after: Vec<u8>,
    }

    /// The parts of a `SignerInfo` a refusal changes, each written.
    #[derive(Clone)]
    struct Info {
        version: Vec<u8>,
        named: Vec<u8>,
        digest: Vec<u8>,
        attributes: Option<Vec<u8>>,
        algorithm: Vec<u8>,
        signature: Vec<u8>,
        after: Vec<Vec<u8>>,
    }

    /// A change of a `SignedData`'s parts, and the words it is refused in.
    type PartsRefused<'a> = (&'a dyn Fn(&mut Parts), &'static str);

    /// A change of a `SignerInfo`'s parts, and the words it is refused in.
    type InfoRefused<'a> = (&'a dyn Fn(&mut Info), &'static str);

    /// An algorithm's identifier of `arcs`, its parameters left out.
    fn identifier(arcs: &Arcs) -> Vec<u8> {
        sequence(&[&oid(arcs)])
    }

    /// An identifier no algorithm and no content type has.
    const UNKNOWN: Arcs = Arcs(1, 2, &[3]);

    impl Info {
        /// An RSA signer of id-data, named by issuer and serial number,
        /// signing no attributes.
        fn new() -> Self {
            Self {
                version: integer(1),
                named: sequence(&[&sequence(&[]), &integer(1)]),
                digest: identifier(&crate::cms::SHA256),
                attributes: None,
                algorithm: sequence(&[&oid(&crate::cms::RSA_ENCRYPTION), &null()]),
                signature: octets(b"signature"),
                after: Vec::new(),
            }
        }

        /// Its parts, as the `SignerInfo` they make.
        fn written(&self) -> Vec<u8> {
            let mut fields = vec![
                self.version.clone(),
                self.named.clone(),
                self.digest.clone(),
            ];
            fields.extend(self.attributes.clone());
            fields.push(self.algorithm.clone());
            fields.push(self.signature.clone());
            fields.extend(self.after.clone());
            sequence(&fields.iter().map(Vec::as_slice).collect::<Vec<_>>())
        }
    }

    impl Parts {
        /// A detached `SignedData` of id-data by `info`.
        fn new(info: &Info) -> Self {
            Self {
                version: integer(1),
                digests: set_of(&[&identifier(&crate::cms::SHA256)]),
                encapsulated: identifier(&crate::cms::DATA),
                between: Vec::new(),
                signers: set_of(&[&info.written()]),
                after: Vec::new(),
            }
        }

        /// Its parts, as the `ContentInfo` they make.
        fn written(&self) -> Vec<u8> {
            let mut fields = vec![
                self.version.clone(),
                self.digests.clone(),
                self.encapsulated.clone(),
            ];
            fields.extend(self.between.clone());
            fields.push(self.signers.clone());
            fields.push(self.after.clone());
            let data = sequence(&fields.iter().map(Vec::as_slice).collect::<Vec<_>>());
            sequence(&[&oid(&SIGNED_DATA), &explicit(0, &data)])
        }
    }

    /// Signed attributes, as the `[0]` a `SignerInfo` carries them in.
    fn attributes(attributes: &[&[u8]]) -> Vec<u8> {
        implicit(0, &set_of(attributes))
    }

    /// An attribute of `arcs` and `values`.
    fn attribute(arcs: &Arcs, values: &[&[u8]]) -> Vec<u8> {
        sequence(&[&oid(arcs), &set_of(values)])
    }

    /// The content-type attribute of id-data.
    fn data_type() -> Vec<u8> {
        attribute(&crate::cms::CONTENT_TYPE, &[&oid(&crate::cms::DATA)])
    }

    /// A message-digest attribute of 32 noughts.
    fn digest_attribute() -> Vec<u8> {
        attribute(&crate::cms::MESSAGE_DIGEST, &[&octets(&[0; 32])])
    }

    /// Why `input` is refused.
    fn refusal(input: &[u8]) -> &'static str {
        read(input).map(|_| ()).expect_err("refused").why
    }

    /// Each change of a `SignedData` of [`Info::new`] refused in its words.
    fn holds_parts(cases: &[PartsRefused<'_>]) {
        let parts = Parts::new(&Info::new());
        assert!(read(&parts.written()).is_ok(), "the base reads");
        for (change, why) in cases {
            let mut changed = parts.clone();
            change(&mut changed);
            assert_eq!(refusal(&changed.written()), *why);
        }
    }

    /// Each change of [`Info::new`] refused in its words.
    fn holds_info(cases: &[InfoRefused<'_>]) {
        for (change, why) in cases {
            let mut changed = Info::new();
            change(&mut changed);
            assert_eq!(refusal(&Parts::new(&changed).written()), *why);
        }
    }

    /// Verifies: REQ-SIGN-195. Technique: syntax, partition. Oracle: specification.
    /// RFC 5652 section 3 (`ContentInfo`), and DER, which has nothing after a
    /// value.
    #[test]
    fn a_content_info_out_of_rfc_5652_s_shape_is_refused_by_its_words_at_its_byte() {
        let wrapped = |inside: &[u8]| sequence(&[&oid(&SIGNED_DATA), &explicit(0, inside)]);
        let base = Parts::new(&Info::new()).written();
        for (input, why) in [
            (null(), "no ContentInfo, a SEQUENCE, where one belongs"),
            (
                [base.as_slice(), &[0]].concat(),
                "something after the ContentInfo",
            ),
            (
                sequence(&[&null()]),
                "no content type where the ContentInfo's belongs",
            ),
            (
                sequence(&[&oid(&crate::cms::DATA), &explicit(0, &null())]),
                "a ContentInfo of another type than id-signedData",
            ),
            (
                sequence(&[&oid(&SIGNED_DATA), &null()]),
                "no [0] content where the ContentInfo's belongs",
            ),
            (
                sequence(&[&oid(&SIGNED_DATA), &explicit(0, &sequence(&[])), &null()]),
                "something after the ContentInfo's content",
            ),
            (
                wrapped(&null()),
                "no SignedData, a SEQUENCE, in the ContentInfo",
            ),
            (
                wrapped(&[sequence(&[]), null()].concat()),
                "something after the SignedData",
            ),
            (
                wrapped(&sequence(&[&null()])),
                "no version where the SignedData's belongs",
            ),
        ] {
            assert_eq!(refusal(&input), why);
        }
        let error = read(&null()).map(|_| ()).expect_err("refused");
        assert_eq!(
            error,
            Error {
                at: 0,
                why: "no ContentInfo, a SEQUENCE, where one belongs"
            }
        );
        assert_eq!(
            error.to_string(),
            "not a CMS SignedData atomos reads: byte 0: no ContentInfo, a SEQUENCE, where one \
             belongs"
        );
        // The byte of a refusal is the value's own.
        let mut late = Parts::new(&Info::new());
        late.after = null();
        let error = read(&late.written()).map(|_| ()).expect_err("refused");
        assert_eq!(error.at, late.written().len() - 2);
    }

    /// Verifies: REQ-SIGN-195. Technique: fault injection of a carried
    /// certificate OpenSSL reads and DER does not write -- its signature
    /// value's length in the long form, which this search took while
    /// `Certificate::read_der` held nothing to DER. Oracle: refusal by
    /// name -- such a certificate, the signer's own or another one, refuses
    /// the search with `read_der`'s words, and is never passed over as
    /// though it were not carried.
    #[test]
    fn a_carried_certificate_not_in_der_is_refused_by_name_never_passed_over() {
        let (key, own) = certified(Kind::EcdsaP384, 11);
        let (_, other) = certified(Kind::EcdsaP384, 12);
        let (own, other) = (own.der().expect("DER"), other.der().expect("DER"));
        let (own_respelled, other_respelled) = (respelled(&own), respelled(&other));
        // OpenSSL reads both, as the search did before.
        for bytes in [&own_respelled, &other_respelled] {
            assert!(atomos_openssl::x509::X509::from_der(bytes).is_ok());
        }
        let signer = named(
            &Certificate::read_der(&own).expect("DER"),
            CmsSignature::EcdsaP384Sha384,
        );
        let searched = |carried: &[&[u8]]| {
            let written = Draft::under(
                &SWITCHED,
                Content::Detached(b"a document"),
                vec![signer.clone()],
                carried,
                Attributes::Signed,
            )
            .expect("a draft")
            .sign(&[Key::Private(&key)])
            .expect("signed");
            let document = read(&written).expect("read");
            document
                .certificate(&document.signers()[0])
                .map(|found| found.map(|certificate| certificate.der().expect("DER")))
        };
        // The writer sorts what it carries, as DER's SET OF is: each case
        // below holds in any order.
        assert_eq!(searched(&[&other, &own]).expect("read"), Some(own));
        assert_eq!(searched(&[&other]).expect("read"), None);
        for carried in [&own_respelled, &other_respelled] {
            let carried: &[&[u8]] = &[carried.as_slice()];
            let refused = searched(carried).expect_err("refused");
            assert!(
                atomos_error::said(&refused).contains("its outer structure is not in DER"),
                "{}",
                atomos_error::said(&refused)
            );
        }
    }

    /// `der`, a certificate, its signature value's length -- under 128,
    /// an ECDSA signature's -- written in the long form: BER, not DER
    /// (X.690, section 10.1).
    fn respelled(der: &[u8]) -> Vec<u8> {
        let outer = Reader::new(der).any().expect("a certificate");
        let mut fields = outer.reader();
        let signed = fields.any().expect("its tbsCertificate");
        let algorithm = fields.any().expect("its signature's algorithm");
        let value = fields
            .take(BIT_STRING, "its signature value")
            .expect("a BIT STRING");
        let length = u8::try_from(value.contents.len()).expect("a length");
        assert!(length < 0x80, "a length DER writes short");
        let longer = [&[BIT_STRING, 0x81, length][..], value.contents].concat();
        sequence(&[signed.whole, algorithm.whole, &longer])
    }

    /// Verifies: REQ-SIGN-195. Technique: partition (the certificates in
    /// DER's order, against it, and one twice). Oracle: specification
    /// (RFC 5652 section 5.1: `certificates` is BER's SET OF, DER asked of
    /// the signed attributes alone; OpenSSL's PKCS #7 writes them as a
    /// SEQUENCE OF, in the order they were added). The certificates a
    /// `SignedData` carries are read in any order, each in its place.
    #[test]
    fn the_certificates_a_signed_data_carries_are_read_in_the_order_they_come() {
        let (_, first) = certified(Kind::EcdsaP384, 7);
        let (_, second) = certified(Kind::EcdsaP384, 8);
        let (first, second) = (first.der().expect("DER"), second.der().expect("DER"));
        let (low, high) = if first < second {
            (first, second)
        } else {
            (second, first)
        };
        for carried in [
            vec![&low, &high],
            vec![&high, &low],
            vec![&high, &low, &high],
        ] {
            let mut parts = Parts::new(&Info::new());
            let concatenated: Vec<u8> =
                carried.iter().flat_map(|der| der.iter().copied()).collect();
            parts.between = vec![implicit(0, &tagged(SET, &concatenated))];
            let signed = read(&parts.written()).expect("read");
            assert_eq!(
                signed.certificates().collect::<Vec<_>>(),
                carried.iter().map(|der| der.as_slice()).collect::<Vec<_>>()
            );
        }
    }

    /// Verifies: REQ-SIGN-195. Technique: syntax, partition. Oracle: specification.
    /// RFC 5652 sections 5.1 and 5.2 (`SignedData` and its encapsulated
    /// content), and decision 0368's bounds of what is read.
    #[test]
    fn a_signed_data_s_fields_out_of_rfc_5652_s_shape_are_refused_by_their_words() {
        holds_parts(&[
            (
                &|parts| parts.version = integer(2),
                "a SignedData of another version than 1 or 3, which this reader does not read",
            ),
            (
                &|parts| parts.version = tagged(0x02, &[0xff]),
                "an integer that is negative, longer than a byte or not in its fewest bytes",
            ),
            (
                &|parts| parts.digests = null(),
                "no set of digest algorithms where the SignedData's belongs",
            ),
            (
                &|parts| parts.encapsulated = null(),
                "no encapsulated content where the SignedData's belongs",
            ),
            (
                &|parts| parts.between = vec![implicit(0, &set_of(&[&explicit(1, &null())]))],
                "a certificate of another kind than X.509's, which this reader does not read",
            ),
            (
                &|parts| parts.between = vec![explicit(1, &null())],
                "revocation information, which this reader does not read",
            ),
            (
                &|parts| parts.signers = null(),
                "no set of signers where the SignedData's belongs",
            ),
            (
                &|parts| parts.after = null(),
                "something after the SignedData's signers",
            ),
            (
                &|parts| parts.signers = set_of(&[]),
                "a SignedData with no signer",
            ),
            (
                &|parts| parts.signers = set_of(&[&null()]),
                "no SignerInfo, a SEQUENCE, where one belongs",
            ),
        ]);
    }

    /// Verifies: REQ-SIGN-195. Technique: syntax, partition. Oracle: specification.
    /// RFC 5652 section 5.2 (the encapsulated content: CMS's in an OCTET
    /// STRING, Authenticode's PKCS #7 version 1.5 as it is), RFC 5754 section 2
    /// (a digest's parameters none or NULL) and RFC 5280's
    /// `AlgorithmIdentifier`.
    #[test]
    fn an_encapsulated_content_or_a_digest_algorithm_out_of_shape_is_refused_by_its_words() {
        holds_parts(&[
            (
                &|parts| parts.encapsulated = sequence(&[&null()]),
                "no content type where the encapsulated content's belongs",
            ),
            (
                &|parts| parts.encapsulated = identifier(&UNKNOWN),
                "a content of a type this reader does not read",
            ),
            (
                &|parts| {
                    parts.encapsulated =
                        sequence(&[&oid(&crate::cms::DATA), &explicit(0, &sequence(&[]))]);
                },
                "no OCTET STRING where id-data's bytes belong",
            ),
            (
                &|parts| {
                    parts.encapsulated =
                        sequence(&[&oid(&crate::cms::INDIRECT_DATA), &explicit(0, &octets(b""))]);
                },
                "no SEQUENCE where Authenticode's content belongs",
            ),
            (
                &|parts| {
                    parts.encapsulated = sequence(&[
                        &oid(&crate::cms::DATA),
                        &explicit(0, &[octets(b""), null()].concat()),
                    ]);
                },
                "something after the carried content",
            ),
            (
                &|parts| parts.encapsulated = sequence(&[&oid(&crate::cms::DATA), &null()]),
                "something after the encapsulated content",
            ),
            (
                &|parts| parts.digests = set_of(&[&null()]),
                "no AlgorithmIdentifier, a SEQUENCE, where one belongs",
            ),
            (
                &|parts| parts.digests = set_of(&[&sequence(&[&null()])]),
                "no object identifier where an algorithm's belongs",
            ),
            (
                &|parts| {
                    parts.digests =
                        set_of(&[&sequence(&[&oid(&crate::cms::SHA256), &null(), &null()])]);
                },
                "something after an algorithm's parameters",
            ),
            (
                &|parts| parts.digests = set_of(&[&identifier(&UNKNOWN)]),
                "a digest algorithm this reader does not know",
            ),
            (
                &|parts| {
                    let sha256 = identifier(&crate::cms::SHA256);
                    parts.digests = tagged(SET, &[sha256.as_slice(), &sha256].concat());
                },
                "a set whose values are not in DER's order, or hold one value twice",
            ),
            (
                &|parts| {
                    parts.digests =
                        set_of(&[&sequence(&[&oid(&crate::cms::SHA256), &octets(b"")])]);
                },
                "a digest algorithm's parameters other than none or NULL",
            ),
        ]);
        // Carried id-data, and a digest with NULL parameters, are read.
        let mut carried = Parts::new(&Info::new());
        carried.encapsulated =
            sequence(&[&oid(&crate::cms::DATA), &explicit(0, &octets(b"carried"))]);
        carried.digests = set_of(&[&sequence(&[&oid(&crate::cms::SHA256), &null()])]);
        let read_carried = read(&carried.written()).expect("read");
        assert_eq!(read_carried.content(), Some(&b"carried"[..]));
    }

    /// Verifies: REQ-SIGN-195. Technique: syntax, partition. Oracle: specification.
    /// RFC 5652 sections 5.1 and 5.3: a signer named by issuer and serial
    /// number in version 1, by its key's identifier in version 3, which makes
    /// the `SignedData` version 3 too.
    #[test]
    fn a_signer_info_s_version_and_naming_out_of_shape_are_refused_by_their_words() {
        holds_info(&[
            (
                &|info| info.version = null(),
                "no version where the SignerInfo's belongs",
            ),
            (
                &|info| info.named = sequence(&[&null()]),
                "no issuer, a Name, where the signer's belongs",
            ),
            (
                &|info| info.named = sequence(&[&sequence(&[]), &null()]),
                "no serial number where the signer's belongs",
            ),
            (
                &|info| info.named = sequence(&[&sequence(&[]), &integer(1), &null()]),
                "something after the signer's serial number",
            ),
            (
                &|info| info.named = sequence(&[&sequence(&[]), &tagged(0x02, &[])]),
                "a serial number of no bytes",
            ),
            (
                &|info| info.named = tagged(0x80, &[1]),
                "a signer named otherwise than its SignerInfo's version says",
            ),
            (
                &|info| info.version = integer(2),
                "a SignerInfo of another version than 1 or 3, which this reader does not read",
            ),
        ]);
        let mut by_key = Info::new();
        by_key.version = integer(3);
        by_key.named = tagged(0x80, &[9]);
        let mut three = Parts::new(&by_key);
        assert_eq!(
            refusal(&three.written()),
            "version 1, though a signer is named by its key's identifier, which needs version 3 \
             (RFC 5652 section 5.1)"
        );
        three.version = integer(3);
        let read_three = read(&three.written()).expect("read");
        assert_eq!(
            read_three.signers()[0].identifier(),
            &Identifier::SubjectKeyIdentifier(vec![9])
        );
    }

    /// Verifies: REQ-SIGN-195, REQ-SIGN-197. Technique: syntax, partition. Oracle: specification.
    /// RFC 5652 section 5.3, RFC 3370, RFC 5754, RFC 5758, RFC 9882 and RFC
    /// 10073: each algorithm's identifier, its parameters and the digests it is
    /// made with.
    #[test]
    fn a_signer_info_s_algorithms_and_signature_out_of_shape_are_refused_by_their_words() {
        holds_info(&[
            (
                &|info| info.digest = identifier(&crate::cms::SHA384),
                "a signer's digest that the SignedData's set of digests does not name",
            ),
            (
                &|info| info.algorithm = identifier(&UNKNOWN),
                "a signature algorithm this reader does not know",
            ),
            (
                &|info| {
                    info.algorithm = sequence(&[&oid(&crate::cms::ECDSA_WITH_SHA384), &null()]);
                },
                "a signature algorithm's parameters other than its standard writes",
            ),
            (
                &|info| {
                    info.algorithm = sequence(&[&oid(&crate::cms::RSA_ENCRYPTION), &octets(b"")]);
                },
                "a signature algorithm's parameters other than its standard writes",
            ),
            (
                &|info| info.algorithm = identifier(&crate::cms::ECDSA_WITH_SHA384),
                "a digest the signer's algorithm is not made with",
            ),
            (
                &|info| info.signature = null(),
                "no signature, an OCTET STRING, where the SignerInfo's belongs",
            ),
            (
                &|info| info.after = vec![null()],
                "something after the SignerInfo's last field",
            ),
        ]);
        // Each algorithm, with a digest it is made with, other attributes
        // beside the two, and unsigned attributes, is read.
        let signing_time = attribute(
            &Arcs(1, 2, &[840, 113_549, 1, 9, 5]),
            &[&tagged(0x17, b"700101000000Z")],
        );
        for (algorithm, digest, read_as) in [
            (
                &crate::cms::SHA256_WITH_RSA,
                crate::cms::SHA256,
                CmsSignature::RsaPkcs1Sha256,
            ),
            (
                &crate::cms::ECDSA_WITH_SHA384,
                crate::cms::SHA384,
                CmsSignature::EcdsaP384Sha384,
            ),
            (
                &crate::cms::ML_DSA_44,
                crate::cms::SHA256,
                CmsSignature::MlDsa44,
            ),
            (
                &crate::cms::ML_DSA_65,
                crate::cms::SHA384,
                CmsSignature::MlDsa65,
            ),
            (
                &crate::cms::ML_DSA_87,
                crate::cms::SHA512,
                CmsSignature::MlDsa87,
            ),
            (
                &crate::cms::COMPOSITE,
                crate::cms::SHA512,
                CmsSignature::CompositeMlDsa87EcdsaP384,
            ),
        ] {
            let mut signer = Info::new();
            signer.algorithm = identifier(algorithm);
            signer.digest = identifier(&digest);
            signer.attributes = Some(attributes(&[
                &data_type(),
                &digest_attribute(),
                &signing_time,
            ]));
            signer.after = vec![implicit(1, &set_of(&[&signing_time]))];
            let mut parts = Parts::new(&signer);
            parts.digests = set_of(&[&identifier(&digest)]);
            let read = read(&parts.written()).expect("read");
            assert_eq!(read.signers()[0].algorithm(), read_as);
            assert!(read.signers()[0].signs_attributes());
        }
    }

    /// Verifies: REQ-SIGN-195. Technique: syntax. Oracle: specification.
    /// RFC 5652 section 5.3: each attribute a SEQUENCE of its type and a SET
    /// of its values in DER's order, a value at the least, and nothing after.
    #[test]
    fn an_attribute_out_of_rfc_5652_s_shape_is_refused_by_its_words() {
        holds_info(&[
            (
                &|info| info.attributes = Some(attributes(&[&null()])),
                "no Attribute, a SEQUENCE, where one belongs",
            ),
            (
                &|info| info.attributes = Some(attributes(&[&sequence(&[&null()])])),
                "no attribute type where an Attribute's belongs",
            ),
            (
                &|info| {
                    info.attributes = Some(attributes(&[&sequence(&[
                        &oid(&crate::cms::CONTENT_TYPE),
                        &null(),
                    ])]));
                },
                "no set of values where an Attribute's belongs",
            ),
            (
                &|info| {
                    info.attributes = Some(attributes(&[&sequence(&[
                        &oid(&crate::cms::CONTENT_TYPE),
                        &set_of(&[&oid(&crate::cms::DATA)]),
                        &null(),
                    ])]));
                },
                "something after an Attribute's values",
            ),
            (
                &|info| {
                    let data = oid(&crate::cms::DATA);
                    info.attributes = Some(attributes(&[&sequence(&[
                        &oid(&crate::cms::CONTENT_TYPE),
                        &tagged(SET, &[data.as_slice(), &data].concat()),
                    ])]));
                },
                "a set whose values are not in DER's order, or hold one value twice",
            ),
            (
                &|info| {
                    info.attributes =
                        Some(attributes(&[&attribute(&crate::cms::CONTENT_TYPE, &[])]));
                },
                "an attribute of no value",
            ),
        ]);
    }

    /// Verifies: REQ-SIGN-195. Technique: syntax, partition. Oracle: specification.
    /// RFC 5652 sections 5.3, 11.1 and 11.2: signed attributes in DER's order,
    /// each type once, the content type the content's and the digest one
    /// OCTET STRING, both there -- and for a content other than id-data, there
    /// at all.
    #[test]
    fn signed_attributes_that_say_other_than_rfc_5652_asks_are_refused_by_their_words() {
        holds_info(&[
            (
                &|info| {
                    let image = oid(&crate::cms::INDIRECT_DATA);
                    let second = attribute(&crate::cms::CONTENT_TYPE, &[&image]);
                    info.attributes =
                        Some(attributes(&[&data_type(), &second, &digest_attribute()]));
                },
                "an attribute type named twice",
            ),
            (
                &|info| {
                    // The second content type longer than the digest's
                    // attribute: in DER's order the two stand apart.
                    let long = attribute(&crate::cms::CONTENT_TYPE, &[&octets(&[0; 40])]);
                    info.attributes = Some(attributes(&[&data_type(), &digest_attribute(), &long]));
                },
                "an attribute type named twice",
            ),
            (
                &|info| {
                    let types = [oid(&crate::cms::DATA), oid(&crate::cms::INDIRECT_DATA)];
                    let both = attribute(&crate::cms::CONTENT_TYPE, &[&types[0], &types[1]]);
                    info.attributes = Some(attributes(&[&both, &digest_attribute()]));
                },
                "a content-type attribute of more than one value",
            ),
            (
                &|info| {
                    let image = oid(&crate::cms::INDIRECT_DATA);
                    let other = attribute(&crate::cms::CONTENT_TYPE, &[&image]);
                    info.attributes = Some(attributes(&[&other, &digest_attribute()]));
                },
                "a content-type attribute that names another type than the content's",
            ),
            (
                &|info| {
                    let two = [octets(b"a"), octets(b"b")];
                    let digests = attribute(&crate::cms::MESSAGE_DIGEST, &[&two[0], &two[1]]);
                    info.attributes = Some(attributes(&[&data_type(), &digests]));
                },
                "a message-digest attribute of more than one value",
            ),
            (
                &|info| {
                    let digest = attribute(&crate::cms::MESSAGE_DIGEST, &[&null()]);
                    info.attributes = Some(attributes(&[&data_type(), &digest]));
                },
                "a message digest that is no OCTET STRING",
            ),
            (
                &|info| info.attributes = Some(attributes(&[&digest_attribute()])),
                "signed attributes that do not name the content's type",
            ),
            (
                &|info| info.attributes = Some(attributes(&[&data_type()])),
                "signed attributes that do not name the content's digest",
            ),
        ]);
        let mut image = Parts::new(&Info::new());
        image.encapsulated = identifier(&crate::cms::INDIRECT_DATA);
        assert_eq!(
            refusal(&image.written()),
            "a signer of a content other than id-data that signs no attributes (RFC 5652 \
             section 5.3)"
        );
    }
}

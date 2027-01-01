// SPDX-License-Identifier: Apache-2.0

//! A trusted list's signature: an enveloped `XAdES` signature (ETSI EN 319
//! 132-1, baseline B) over the whole list, in the profile ETSI TS 119 612
//! clause 5.7.1 and annex B give it, verified on atomos's exclusive
//! canonicalisation ([`atomos_xml::canonical`]) and OpenSSL's digests and
//! signatures ([`atomos_cryptography::certificate`]).
//!
//! The profile is held exactly, and everything outside it refused: a
//! signature verified under rules looser than the signer's is how XML
//! signatures are broken (signature wrapping: Somorovsky et al., "On
//! Breaking SAML", USENIX Security 2012). So:
//!
//! - the list's root element holds exactly one `ds:Signature`;
//! - its `ds:SignedInfo` is canonicalised by exclusive canonicalisation and
//!   names a signature algorithm [`Algorithm`] knows;
//! - it holds exactly two references: one to the whole list (`URI=""`)
//!   through exactly the enveloped-signature transform and exclusive
//!   canonicalisation, and one, of `XAdES`'s type, to the signature's own
//!   `xades:SignedProperties` by an `Id` no other element of the list
//!   carries, through exclusive canonicalisation;
//! - the signing certificate is the one `ds:KeyInfo` carries whose digest
//!   the signed properties' `SigningCertificate` or `SigningCertificateV2`
//!   name, and it is one of the signers the caller trusts, named by the
//!   SHA-256 of its DER ([`Signers`]);
//! - each reference's digest is the digest of what it names, and the
//!   signature value is the signer's over the canonical `ds:SignedInfo`.

use atomos_cryptography::Refused;
use atomos_cryptography::certificate::{Algorithm, Certificate, Unverifiable};
use atomos_cryptography::digest::{Sha2, SignatureFormat};
use atomos_xml::canonical::{Inclusive, Overlong, Subset, exclusive};
use atomos_xml::document::{Document, ElementNode};

use crate::list::BOUNDS;

/// XML Signature's namespace.
pub const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
/// `XAdES` 1.3.2's namespace.
pub const XADES: &str = "http://uri.etsi.org/01903/v1.3.2#";
/// Exclusive canonicalisation's namespace and algorithm.
const EXCLUSIVE: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
/// The enveloped-signature transform.
const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
/// The type of a reference to `XAdES`'s signed properties.
const SIGNED_PROPERTIES: &str = "http://uri.etsi.org/01903#SignedProperties";

/// The signers a list is accepted from: the SHA-256 of each one's
/// certificate, in DER.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signers(pub Vec<[u8; 32]>);

/// What a verified signature says.
#[derive(Debug, Clone)]
pub struct Verified {
    /// The certificate that signed.
    pub signer: Certificate,
    /// The signing time the signed properties claim, as written.
    pub signing_time: Option<String>,
}

atomos_error::error! {
    /// Why a list's signature is refused.
    #[derive(Debug)]
    pub enum Error {
        /// Not one `ds:Signature` in the root element.
        #[error("the list's root element holds {0} signatures, and must hold one")]
        Signatures(usize),
        /// Something the profile requires missing.
        #[error("the signature has no {0}")]
        Missing(&'static str),
        /// Something the profile requires once given more often.
        #[error("the signature has {1} {0}, and may have one")]
        Repeated(&'static str, usize),
        /// Qualifying properties of another signature than the one they stand
        /// in.
        #[error("the signature's qualifying properties name `{0}` as theirs, not the signature")]
        Target(String),
        /// An algorithm outside the profile.
        #[error("the signature names `{0}`, an algorithm outside trusted lists' profile")]
        Algorithm(String),
        /// References other than the profile's two.
        #[error("the signature's references are not the list itself and its signed properties")]
        References,
        /// A reference's transforms other than the profile's.
        #[error("a reference is transformed by other than the profile's transforms")]
        Transforms,
        /// An `Id` that names no element, or more than one.
        #[error("the signed properties' Id `{0}` names {1} elements, and must name one")]
        Identifier(String, usize),
        /// A part the signature names that has no canonical form: an apex no
        /// element of the document.
        #[error("{0} has no canonical form in the document")]
        Canonical(&'static str),
        /// An `InclusiveNamespaces` `PrefixList` of more prefixes than the
        /// list's bounds hold declared in scope.
        #[error("the signature's canonicalisation")]
        Prefixes(#[from] Overlong),
        /// Base64 that is none.
        #[error("the signature's {0} is no base64")]
        Base64(&'static str),
        /// No certificate of `ds:KeyInfo` is the one the signed properties
        /// name, or more than one.
        #[error(
            "the signed properties name {0} certificates of the key information, and must name one"
        )]
        Signer(usize),
        /// A certificate of the key information that is none atomos reads.
        #[error("a certificate of the signature's key information is none atomos reads")]
        Unread(#[source] Refused),
        /// A signer's certificate whose key cannot judge the signature: beneath
        /// the floor, or of another kind than its algorithm.
        #[error("the signer's certificate")]
        Certificate(#[from] Unverifiable),
        /// A signer the caller does not trust.
        #[error(
            "the list is signed by `{subject}`, whose certificate (SHA-256 {fingerprint}) is no signer it is accepted from"
        )]
        Untrusted {
            /// The signer's subject.
            subject: String,
            /// The SHA-256 of its certificate, in hexadecimal.
            fingerprint: String,
        },
        /// A reference whose digest is not the digest of what it names.
        #[error(
            "the digest of {0} is not the digest the signature holds: it was changed after signing"
        )]
        Digest(&'static str),
        /// What OpenSSL refused.
        #[error("OpenSSL refused a digest")]
        Refused(#[from] Refused),
        /// A signature value that is not the signer's.
        #[error("the signature value is not the signer's over what it signed")]
        Value,
    }
}

/// The signature algorithm `uri` names (RFC 9231, sections 2.3.2 to 2.3.4, 2.3.6
/// and 2.3.10).
fn algorithm(uri: &str) -> Option<Algorithm> {
    Some(match uri {
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" => Algorithm::Pkcs1(Sha2::Sha256),
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384" => Algorithm::Pkcs1(Sha2::Sha384),
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512" => Algorithm::Pkcs1(Sha2::Sha512),
        "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1" => Algorithm::Pss(Sha2::Sha256),
        "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1" => Algorithm::Pss(Sha2::Sha384),
        "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1" => Algorithm::Pss(Sha2::Sha512),
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256" => Algorithm::Ecdsa(Sha2::Sha256),
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384" => Algorithm::Ecdsa(Sha2::Sha384),
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512" => Algorithm::Ecdsa(Sha2::Sha512),
        _ => return None,
    })
}

/// The digest `uri` names (RFC 9231, section 2.1.3; XML
/// Encryption 1.0, section 5.7.2).
fn digest(uri: &str) -> Option<Sha2> {
    match uri {
        "http://www.w3.org/2001/04/xmlenc#sha256" => Some(Sha2::Sha256),
        "http://www.w3.org/2001/04/xmldsig-more#sha384" => Some(Sha2::Sha384),
        "http://www.w3.org/2001/04/xmlenc#sha512" => Some(Sha2::Sha512),
        _ => None,
    }
}

/// A view of the document's elements that knows its namespaces.
struct View<'d> {
    /// The document.
    document: &'d Document,
}

impl<'d> View<'d> {
    /// Whether `node` is `name` in the namespace `uri`.
    fn is(&self, node: &ElementNode, uri: &str, name: &str) -> bool {
        node.name == name && self.document.uri_of(node.namespace) == uri
    }

    /// The elements directly inside `node` named `name` in `uri`.
    fn all(&self, node: &'d ElementNode, uri: &'d str, name: &'d str) -> Vec<&'d ElementNode> {
        node.elements()
            .filter(|child| self.is(child, uri, name))
            .collect()
    }

    /// The one element directly inside `node` named `name` in `uri`.
    fn one(
        &self,
        node: &'d ElementNode,
        uri: &'d str,
        name: &'static str,
    ) -> Result<&'d ElementNode, Error> {
        match self.all(node, uri, name)[..] {
            [one] => Ok(one),
            [] => Err(Error::Missing(name)),
            ref many => Err(Error::Repeated(name, many.len())),
        }
    }

    /// The `Algorithm` of `node`'s one child `name` in XML Signature's
    /// namespace.
    fn algorithm(&self, node: &'d ElementNode, name: &'static str) -> Result<&'d str, Error> {
        self.one(node, DSIG, name)?
            .attribute("Algorithm")
            .ok_or(Error::Missing("algorithm"))
    }

    /// The `InclusiveNamespaces` `PrefixList` of a canonicalisation or a
    /// transform `node`, which names exclusive canonicalisation; refused
    /// where it names another.
    fn exclusive(&self, node: &ElementNode) -> Result<Inclusive, Error> {
        let named = node.attribute("Algorithm").unwrap_or_default();
        if named != EXCLUSIVE {
            return Err(Error::Algorithm(named.to_owned()));
        }
        match self.all(node, EXCLUSIVE, "InclusiveNamespaces")[..] {
            [] => Ok(Inclusive::default()),
            [list] => Ok(list
                .attribute("PrefixList")
                .map(|prefixes| Inclusive::parsed(prefixes, &BOUNDS))
                .transpose()?
                .unwrap_or_default()),
            ref many => Err(Error::Repeated("InclusiveNamespaces", many.len())),
        }
    }
}

/// The bytes base64 `text` writes, XML's whitespace in it passed over.
fn base64(text: &str, what: &'static str) -> Result<Vec<u8>, Error> {
    let packed: String = text
        .chars()
        .filter(|character| !matches!(character, ' ' | '\t' | '\n' | '\r'))
        .collect();
    atomos_cryptography::base64::decode(&packed).map_err(|_| Error::Base64(what))
}

/// A reference as the profile has it: what it names, how it is
/// canonicalised, and the digest it holds.
struct Reference {
    /// The subset it names.
    subset: Subset,
    /// Its exclusive canonicalisation's `PrefixList`.
    inclusive: Inclusive,
    /// Its digest.
    digest: Sha2,
    /// The digest it holds.
    value: Vec<u8>,
    /// What it names, for a refusal.
    what: &'static str,
}

/// The enveloped signature of `document`, a trusted list, verified, its
/// signer one of `signers`.
///
/// # Errors
///
/// [`Error`], naming what is outside the profile, untrusted or changed.
pub fn verified(document: &Document, signers: &Signers) -> Result<Verified, Error> {
    let view = View { document };
    let root = &document.root;
    let signatures = view.all(root, DSIG, "Signature");
    let [signature] = signatures[..] else {
        return Err(Error::Signatures(signatures.len()));
    };
    let info = view.one(signature, DSIG, "SignedInfo")?;
    let canonical = view.exclusive(view.one(info, DSIG, "CanonicalizationMethod")?)?;
    let named = view.algorithm(info, "SignatureMethod")?;
    let algorithm = algorithm(named).ok_or_else(|| Error::Algorithm(named.to_owned()))?;
    let properties = signed_properties(&view, signature)?;
    let mut list = None;
    let mut properties_reference = None;
    for reference in view.all(info, DSIG, "Reference") {
        let read = self::reference(&view, reference, signature, properties)?;
        let slot = if read.subset.apex.is_none() {
            &mut list
        } else {
            &mut properties_reference
        };
        if slot.replace(read).is_some() {
            return Err(Error::References);
        }
    }
    let (Some(list), Some(properties_reference)) = (list, properties_reference) else {
        return Err(Error::References);
    };
    let signer = signer(&view, signature, properties)?;
    let fingerprint = signer.fingerprint()?;
    if !signers.0.contains(&fingerprint) {
        return Err(Error::Untrusted {
            subject: signer.subject(),
            fingerprint: atomos_hexadecimal::encode(fingerprint),
        });
    }
    for reference in [list, properties_reference] {
        let bytes = exclusive(document, reference.subset, &reference.inclusive)
            .ok_or(Error::Canonical(reference.what))?;
        if reference.digest.of(SignatureFormat::Xades, &bytes) != reference.value {
            return Err(Error::Digest(reference.what));
        }
    }
    let value = base64(
        &view.one(signature, DSIG, "SignatureValue")?.text(),
        "value",
    )?;
    let info = Subset {
        apex: Some(info.ordinal),
        omitted: None,
    };
    let bytes =
        exclusive(document, info, &canonical).ok_or(Error::Canonical("the signed information"))?;
    if !signer.verifies(algorithm, &bytes, &value)? {
        return Err(Error::Value);
    }
    let signing_time = properties
        .elements()
        .find(|child| view.is(child, XADES, "SignedSignatureProperties"))
        .and_then(|signed| {
            signed
                .elements()
                .find(|child| view.is(child, XADES, "SigningTime"))
        })
        .map(|time| time.text().trim().to_owned());
    Ok(Verified {
        signer,
        signing_time,
    })
}

/// The signed properties of `signature`: `ds:Object`,
/// `xades:QualifyingProperties` -- one, whose `Target` names the signature
/// by its `Id` (`XAdES`, clause 4.3.1) -- and its one
/// `xades:SignedProperties`.
fn signed_properties<'d>(
    view: &View<'d>,
    signature: &'d ElementNode,
) -> Result<&'d ElementNode, Error> {
    let qualifying: Vec<&ElementNode> = signature
        .elements()
        .filter(|object| view.is(object, DSIG, "Object"))
        .flat_map(|object| view.all(object, XADES, "QualifyingProperties"))
        .collect();
    let qualifying = match qualifying[..] {
        [one] => one,
        [] => return Err(Error::Missing("QualifyingProperties")),
        ref many => return Err(Error::Repeated("QualifyingProperties", many.len())),
    };
    let id = signature.attribute("Id").ok_or(Error::Missing("Id"))?;
    let target = qualifying.attribute("Target").unwrap_or_default();
    if target.strip_prefix('#') != Some(id) {
        return Err(Error::Target(target.to_owned()));
    }
    view.one(qualifying, XADES, "SignedProperties")
}

/// `reference`, of `signature`, held to the profile.
fn reference(
    view: &View<'_>,
    reference: &ElementNode,
    signature: &ElementNode,
    properties: &ElementNode,
) -> Result<Reference, Error> {
    let named = view.algorithm(reference, "DigestMethod")?;
    let digest = digest(named).ok_or_else(|| Error::Algorithm(named.to_owned()))?;
    let value = base64(&view.one(reference, DSIG, "DigestValue")?.text(), "digest")?;
    let transforms = view.one(reference, DSIG, "Transforms")?;
    let transform = view.all(transforms, DSIG, "Transform");
    if transforms.elements().count() != transform.len() {
        return Err(Error::Transforms);
    }
    let uri = reference.attribute("URI").ok_or(Error::Missing("URI"))?;
    match (uri, reference.attribute("Type"), &transform[..]) {
        ("", _, [enveloped, canonical]) if enveloped.attribute("Algorithm") == Some(ENVELOPED) => {
            Ok(Reference {
                subset: Subset {
                    apex: None,
                    omitted: Some(signature.ordinal),
                },
                inclusive: view.exclusive(canonical)?,
                digest,
                value,
                what: "the list",
            })
        }
        (uri, Some(SIGNED_PROPERTIES), [canonical]) if uri.starts_with('#') => {
            let id = &uri[1..];
            let mut named = Vec::new();
            collect(&view.document.root, id, &mut named);
            if named.len() != 1 {
                return Err(Error::Identifier(id.to_owned(), named.len()));
            }
            if named[0] != properties.ordinal {
                return Err(Error::References);
            }
            Ok(Reference {
                subset: Subset {
                    apex: Some(properties.ordinal),
                    omitted: None,
                },
                inclusive: view.exclusive(canonical)?,
                digest,
                value,
                what: "the signed properties",
            })
        }
        ("", ..) | (_, Some(SIGNED_PROPERTIES), _) => Err(Error::Transforms),
        _ => Err(Error::References),
    }
}

/// The ordinals of the elements at or below `node` whose `Id` is `id`.
fn collect(node: &ElementNode, id: &str, named: &mut Vec<usize>) {
    if node.attribute("Id") == Some(id) {
        named.push(node.ordinal);
    }
    for child in node.elements() {
        collect(child, id, named);
    }
}

/// The certificate of `signature`'s key information that its signed
/// `properties` name.
fn signer(
    view: &View<'_>,
    signature: &ElementNode,
    properties: &ElementNode,
) -> Result<Certificate, Error> {
    let carried: Vec<Certificate> = view
        .all(view.one(signature, DSIG, "KeyInfo")?, DSIG, "X509Data")
        .into_iter()
        .flat_map(|data| view.all(data, DSIG, "X509Certificate"))
        .map(|certificate| {
            Certificate::read_der(&base64(&certificate.text(), "certificate")?)
                .map_err(Error::Unread)
        })
        .collect::<Result<_, _>>()?;
    let signed = view.one(properties, XADES, "SignedSignatureProperties")?;
    let named = view
        .all(signed, XADES, "SigningCertificateV2")
        .into_iter()
        .chain(view.all(signed, XADES, "SigningCertificate"))
        .flat_map(|named| view.all(named, XADES, "Cert"))
        .map(|cert| {
            let digested = view.one(cert, XADES, "CertDigest")?;
            let uri = view.algorithm(digested, "DigestMethod")?;
            let digest = digest(uri).ok_or_else(|| Error::Algorithm(uri.to_owned()))?;
            let value = base64(
                &view.one(digested, DSIG, "DigestValue")?.text(),
                "certificate digest",
            )?;
            Ok((digest, value))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let mut matched = Vec::new();
    for certificate in carried {
        for (digest, value) in &named {
            if certificate.digest(*digest)? == *value {
                matched.push(certificate);
                break;
            }
        }
    }
    match matched.len() {
        1 => Ok(matched.remove(0)),
        count => Err(Error::Signer(count)),
    }
}

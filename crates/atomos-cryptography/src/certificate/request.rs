// SPDX-License-Identifier: Apache-2.0

//! A certification request (PKCS #10, RFC 2986): [`SigningRequest`], the
//! one writer and reader of one in atomos, for every caller that asks an
//! authority for a certificate or is asked for one -- written for a
//! subject, alternative names and a public key, signed through a callback
//! by whoever holds the private half (a TPM, `atomos-signer`), and read
//! back with its self-signature verified, its key and names handed out,
//! and any extension its reader does not admit refused.

use std::net::IpAddr;

use atomos_dns::name::HostName;
use atomos_openssl::nid::Nid;
use atomos_openssl::pkey::Id;
use atomos_openssl::x509::request::X509Req;
use atomos_openssl::x509::{GeneralNameRef, X509AlgorithmRef, X509NameRef};

use super::{AlternativeName, absolute, alternative_names, common_named};
use crate::Refused;
use crate::der::{self, Arcs};
use crate::key::{Kind, PublicKey};
use crate::policy::FOREIGN_SIGNATURES;
use crate::public_key::Curve;

/// `ecdsa-with-SHA256` (RFC 5758 section 3.2): the signature a key inside
/// a TPM on P-256 makes.
const ECDSA_WITH_SHA256: Arcs = Arcs(1, 2, &[840, 10_045, 4, 3, 2]);
/// `id-Ed25519` (RFC 8410 section 3).
const ED25519: Arcs = Arcs(1, 3, &[101, 112]);
/// PKCS #9's `extensionRequest` (RFC 2985 section 5.4.2): the attribute a
/// request asks for its certificate's extensions in.
const EXTENSION_REQUEST: Arcs = Arcs(1, 2, &[840, 113_549, 1, 9, 14]);

/// The scheme a request is signed in: its key's, as the key's [`Kind`]
/// signs -- Ed25519 pure, ECDSA P-384 over SHA-384, RSA PKCS #1 v1.5 over
/// SHA-256 -- or ECDSA P-256 over SHA-256, a key inside a TPM's (the
/// standing exception "what the TPM offers"): a P-256 key is of no
/// [`Kind`], so nothing of atomos's but a TPM's signer signs with one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scheme {
    /// Ed25519, pure (RFC 8032; RFC 8410).
    Ed25519,
    /// ECDSA on P-256 over SHA-256, the signature in DER.
    EcdsaP256,
    /// ECDSA on P-384 over SHA-384, the signature in DER.
    EcdsaP384,
    /// RSA PKCS #1 v1.5 over SHA-256.
    Rsa,
}

impl Scheme {
    /// The scheme `key` signs a request in; `None` for a key of a kind the
    /// policy does not name that is no TPM's either.
    fn of(key: &PublicKey) -> Option<Self> {
        match key.kind() {
            Some(Kind::Ed25519) => Some(Self::Ed25519),
            Some(Kind::EcdsaP384) => Some(Self::EcdsaP384),
            Some(Kind::Rsa(_)) => Some(Self::Rsa),
            None => (key.key.ec_curve() == Some(Curve::P256.nid())).then_some(Self::EcdsaP256),
        }
    }

    /// Its `AlgorithmIdentifier`: RSA's parameters NULL (RFC 4055 section
    /// 5), ECDSA's and Ed25519's absent (RFC 5758 section 3.2, RFC 8410
    /// section 3).
    fn identifier(self) -> Vec<u8> {
        match self {
            Self::Ed25519 => der::sequence(&[&der::oid(&ED25519)]),
            Self::EcdsaP256 => der::sequence(&[&der::oid(&ECDSA_WITH_SHA256)]),
            Self::EcdsaP384 => der::sequence(&[&der::oid(&crate::cms::ECDSA_WITH_SHA384)]),
            Self::Rsa => der::sequence(&[&der::oid(&crate::cms::SHA256_WITH_RSA), &der::null()]),
        }
    }
}

/// An extension a request may ask its certificate to carry, which its
/// reader admits by naming it: a request asking for any other is refused.
/// The alternative names alone are read ([`SigningRequest::names`]); what
/// the others ask is the issuer's profile's to grant or not, never read
/// from the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestedExtension {
    /// `subjectAltName` (RFC 5280, 4.2.1.6).
    AlternativeNames,
    /// `keyUsage` (RFC 5280, 4.2.1.3).
    Usage,
    /// `extKeyUsage` (RFC 5280, 4.2.1.12).
    ExtendedUsage,
    /// `basicConstraints` (RFC 5280, 4.2.1.9).
    Constraints,
}

impl RequestedExtension {
    /// OpenSSL's identifier of it.
    fn nid(self) -> Nid {
        match self {
            Self::AlternativeNames => Nid::SUBJECT_ALT_NAME,
            Self::Usage => Nid::KEY_USAGE,
            Self::ExtendedUsage => Nid::EXT_KEY_USAGE,
            Self::Constraints => Nid::BASIC_CONSTRAINTS,
        }
    }
}

/// One alternative name a request asks for, as it was read.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Named {
    /// A `dNSName`, a host's name.
    Dns(HostName),
    /// An `iPAddress`.
    Address(IpAddr),
    /// A `uniformResourceIdentifier`.
    Uri(String),
}

/// A certification request (PKCS #10, RFC 2986), written or read: its
/// subject's common name, the alternative names it asks for, its public
/// key -- whose private half signed it, verified -- and its DER as it was
/// written. The one type of a request in atomos: an authority reads its
/// requests as one, a device, a node or an edge writes its as one.
#[derive(Clone)]
pub struct SigningRequest {
    der: Vec<u8>,
    key: PublicKey,
    subject: Option<String>,
    names: Vec<Named>,
}

impl std::fmt::Debug for SigningRequest {
    /// By its subject and its names.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SigningRequest")
            .field("subject", &self.subject)
            .field("names", &self.names)
            .finish_non_exhaustive()
    }
}

impl SigningRequest {
    /// A request, version 1, for `key`, its subject named by `subject` as
    /// its common name alone or by nothing, asking for `names` as its
    /// `subjectAltName` -- critical where the subject is unnamed (RFC 5280,
    /// 4.2.1.6) -- in an `extensionRequest`, and for nothing else; signed
    /// by `sign`, which is handed the `CertificationRequestInfo`'s DER and
    /// answers its signature in the scheme of `key`: Ed25519's 64 bytes,
    /// ECDSA's DER over SHA-384 on P-384 and over SHA-256 on a TPM's P-256,
    /// RSA PKCS #1 v1.5's over SHA-256. The private half is never handed
    /// here: a TPM, `atomos-signer` or a key of [`crate::key`] signs.
    ///
    /// What is written is read back as [`Self::read_der`] reads a request
    /// admitting its alternative names, so a request written is one every
    /// reader of atomos's takes, its signature verified by `key`.
    ///
    /// # Errors
    ///
    /// The callback's error; and, as `E`, [`Refused`] for a key of a kind
    /// the policy does not name that is no TPM's P-256 key, a URI that is no
    /// absolute URI, a common name empty or holding a control character, a
    /// request of no subject and no name -- each before `sign` is called --
    /// a signature `key` does not verify -- `sign` signed with another key,
    /// or in another scheme -- and where OpenSSL would not write a part. A
    /// DNS name is a host's name already read ([`AlternativeName::Dns`]), so
    /// none is written empty or out of the preferred name syntax.
    pub fn signed<E: From<Refused>>(
        subject: Option<&str>,
        names: &[AlternativeName<'_>],
        key: &PublicKey,
        sign: impl FnOnce(&[u8]) -> Result<Vec<u8>, E>,
    ) -> Result<Self, E> {
        let scheme = Scheme::of(key).ok_or_else(|| {
            Refused::policy(
                "a key of a kind the policy does not name, nor a TPM's P-256 key, signs no request",
            )
        })?;
        let information = request_information(subject, names, key)?;
        let signature = sign(&information)?;
        let written = der::sequence(&[&information, &scheme.identifier(), &der::bits(&signature)]);
        Ok(Self::read_der(
            &written,
            &[RequestedExtension::AlternativeNames],
        )?)
    }

    /// The request `der` is, its outer structure held to DER as
    /// [`Certificate::read_der`](super::Certificate::read_der) holds a certificate's -- the information
    /// is held as it was signed -- and judged: version 1, its signature its
    /// own key's -- in a scheme and by a key at or above the floor of the
    /// policy's [`crate::policy::Purpose::ForeignSignatures`] (Ed25519;
    /// ECDSA on NIST's curves and RSA PKCS #1 v1.5 of
    /// [`crate::policy::ForeignSignatureProfile::rsa_floor`] bits and more,
    /// over SHA-256, SHA-384 or SHA-512; RSASSA-PSS, whose parameters name
    /// its hash apart, is not taken in a request) -- a subject of one common
    /// name or nothing, the name text of no control character and not
    /// empty, no attribute but one `extensionRequest` of one value, no
    /// extension it asks for but those `admitted` names, each alternative
    /// name a host's name by DNS's one rule, an address of either family or
    /// an absolute URI -- what the writer writes -- and something named: a
    /// subject's common name, or an alternative name.
    ///
    /// # Errors
    ///
    /// [`Refused`], naming what of the request is refused, or what OpenSSL
    /// would not read.
    pub fn read_der(der: &[u8], admitted: &[RequestedExtension]) -> Result<Self, Refused> {
        let request = X509Req::from_der(der)?;
        if request.to_der()? != der {
            return Err(Refused::policy(
                "the request's outer structure is not in DER",
            ));
        }
        if request.version() != 0 {
            return Err(Refused::policy(
                "a request of another version than RFC 2986's one, v1",
            ));
        }
        let key = PublicKey {
            key: request.public_key()?,
        };
        judged(&key, request.signature_algorithm())?;
        if !request.verify(&key.key)? {
            return Err(Refused::policy(
                "the request's signature is not its own key's",
            ));
        }
        match request.attributes().as_slice() {
            [] => {}
            [one] if one.object().nid() == Nid::EXT_REQ && one.count() == 1 => {}
            _ => {
                return Err(Refused::policy(
                    "a request with an attribute other than one extensionRequest of one value",
                ));
            }
        }
        let extensions = request.extensions()?;
        if extensions.iter().any(|extension| {
            let nid = extension.object().nid();
            !admitted.iter().any(|named| named.nid() == nid)
        }) {
            return Err(Refused::policy(
                "a request asking for an extension its reader does not admit",
            ));
        }
        let names = match extensions.subject_alt_names()? {
            None => Vec::new(),
            Some(names) => names.iter().map(named).collect::<Result<_, _>>()?,
        };
        let subject = requested_common_name(request.subject_name())?;
        if subject.is_none() && names.is_empty() {
            return Err(Refused::policy(NAMES_NOTHING));
        }
        Ok(Self {
            der: der.to_vec(),
            key,
            subject,
            names,
        })
    }

    /// The request in DER, as it was written or read.
    #[must_use]
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// The key it is for, whose private half signed it.
    #[must_use]
    pub fn public_key(&self) -> &PublicKey {
        &self.key
    }

    /// The common name of its subject, where it has one.
    #[must_use]
    pub fn subject_common_name(&self) -> Option<&str> {
        self.subject.as_deref()
    }

    /// The alternative names it asks for, in its order: what an issuer
    /// hands [`issue`](super::issue)'s [`Request::names`](super::Request::names) where its profile grants them.
    #[must_use]
    pub fn names(&self) -> Vec<AlternativeName<'_>> {
        self.names
            .iter()
            .map(|name| match name {
                Named::Dns(host) => AlternativeName::Dns(host),
                Named::Address(address) => AlternativeName::Address(*address),
                Named::Uri(uri) => AlternativeName::Uri(uri),
            })
            .collect()
    }
}

/// The `CertificationRequestInfo` (RFC 2986, 4.1) of a request for `key`,
/// its subject `subject`'s common name or empty, asking for `names` in an
/// `extensionRequest` where there are any: what is signed.
fn request_information(
    subject: Option<&str>,
    names: &[AlternativeName<'_>],
    key: &PublicKey,
) -> Result<Vec<u8>, Refused> {
    match subject {
        None if names.is_empty() => return Err(Refused::policy(NAMES_NOTHING)),
        None => {}
        Some(subject) => held_common_name(subject)?,
    }
    let attributes = if names.is_empty() {
        Vec::new()
    } else {
        let extension = alternative_names(names, subject.is_none())?.to_der()?;
        vec![der::sequence(&[
            &der::oid(&EXTENSION_REQUEST),
            &der::set_of(&[&der::sequence(&[&extension])]),
        ])]
    };
    let attributes: Vec<&[u8]> = attributes.iter().map(Vec::as_slice).collect();
    Ok(der::sequence(&[
        &der::integer(0),
        &common_named(subject)?.to_der()?,
        &key.der()?,
        &der::implicit(0, &der::set_of(&attributes)),
    ]))
}

/// A request that names nothing, refused as it is written and as it is
/// read.
const NAMES_NOTHING: &str =
    "a request that names nothing: no subject's common name and no alternative name";

/// The common name of a request's subject `name`, which holds it alone or
/// nothing, held as [`held_common_name`] holds it.
fn requested_common_name(name: &X509NameRef) -> Result<Option<String>, Refused> {
    let mut entries = name.entries();
    let Some(entry) = entries.next() else {
        return Ok(None);
    };
    if entries.next().is_some() || entry.object().nid() != Nid::COMMONNAME {
        return Err(Refused::policy(
            "a request whose subject holds anything but one common name",
        ));
    }
    let text = entry.data().to_string()?;
    held_common_name(&text)?;
    Ok(Some(text))
}

/// `Ok` where `text` is a request's common name: not empty, and holding no
/// control character -- what the writer writes and the reader takes.
fn held_common_name(text: &str) -> Result<(), Refused> {
    if text.is_empty() || text.chars().any(char::is_control) {
        return Err(Refused::policy(
            "a request's common name that is empty or holds a control character",
        ));
    }
    Ok(())
}

/// Whether a request signed by `key` in `algorithm` is at or above the
/// floor of the policy's [`crate::policy::Purpose::ForeignSignatures`]:
/// Ed25519, which hashes nothing first; ECDSA on one of its curves and RSA
/// PKCS #1 v1.5 of its floor and more, each over SHA-256, SHA-384 or
/// SHA-512. RSASSA-PSS, whose hash its parameters name apart from its
/// identifier, is not taken. That the algorithm is the key's kind's is
/// OpenSSL's to hold as it verifies.
fn judged(key: &PublicKey, algorithm: &X509AlgorithmRef) -> Result<(), Refused> {
    let digest = algorithm
        .object()
        .nid()
        .signature_algorithms()
        .map(|algorithms| algorithms.digest);
    let sha2 =
        digest.is_some_and(|digest| [Nid::SHA256, Nid::SHA384, Nid::SHA512].contains(&digest));
    let fits = match key.key.id() {
        Id::ED25519 => digest == Some(Nid::from_raw(0)),
        Id::EC => {
            sha2 && FOREIGN_SIGNATURES
                .curves
                .iter()
                .any(|curve| key.key.ec_curve() == Some(curve.nid()))
        }
        Id::RSA => sha2 && key.bits() >= FOREIGN_SIGNATURES.rsa_floor,
        _ => false,
    };
    if fits {
        Ok(())
    } else {
        Err(Refused::policy(
            "a request signed in a scheme, or by a key, beneath the policy's floor or RSASSA-PSS",
        ))
    }
}

/// `name`, one of a request's alternative names, as it is handed out: a
/// DNS name read as a host's name, a URI held to be absolute, as the
/// writer holds them.
fn named(name: &GeneralNameRef) -> Result<Named, Refused> {
    if let Some(dns) = name.dnsname()? {
        return HostName::read(dns).map(Named::Dns).map_err(|why| {
            Refused::name(
                "an alternative DNS name that is no host's name by DNS's one rule (RFC 5280, \
                 4.2.1.6)",
                dns,
                why,
            )
        });
    }
    if let Some(uri) = name.uri()? {
        return Ok(Named::Uri(absolute(uri)?.to_owned()));
    }
    match name.ipaddress() {
        Some(&[a, b, c, d]) => Ok(Named::Address(IpAddr::from([a, b, c, d]))),
        Some(address) => <[u8; 16]>::try_from(address)
            .map(|octets| Named::Address(IpAddr::from(octets)))
            .map_err(|_| {
                Refused::policy("an alternative address of neither four nor sixteen bytes")
            }),
        None => Err(Refused::policy(
            "an alternative name of a form other than a DNS name, an address or a URI",
        )),
    }
}

#[cfg(test)]
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
mod tests {
    use atomos_dns::name::HostName;

    use super::{EXTENSION_REQUEST, RequestedExtension, Scheme, SigningRequest};
    use crate::certificate::{AlternativeName, common_named};
    use crate::der::{self, Arcs};
    use crate::key::tests::{foreign, openssl};
    use crate::key::{Kind, PrivateKey, PublicKey, RsaBits};

    /// Every extension a request may be admitted to ask for.
    const EVERY_EXTENSION: [RequestedExtension; 4] = [
        RequestedExtension::AlternativeNames,
        RequestedExtension::Usage,
        RequestedExtension::ExtendedUsage,
        RequestedExtension::Constraints,
    ];

    /// What a request is refused for, in its words.
    fn refused_request(der: &[u8], admitted: &[RequestedExtension]) -> String {
        atomos_error::said(
            &SigningRequest::read_der(der, admitted)
                .map(|_| ())
                .expect_err("refused"),
        )
    }

    /// A request for `key` written field by field as RFC 2986 lays it out
    /// -- its version `version`, its subject `subject`'s common name, its
    /// `attributes` (each an `Attribute`'s DER) -- and signed by `signer`
    /// in `key`'s scheme: what the writer would not write, for its reader
    /// to judge.
    fn assembled(
        version: u64,
        subject: Option<&str>,
        attributes: &[&[u8]],
        key: &PublicKey,
        signer: &PrivateKey,
    ) -> Vec<u8> {
        let subject = common_named(subject)
            .expect("a name")
            .to_der()
            .expect("DER");
        assembled_of(version, &subject, attributes, key, signer)
    }

    /// A request as [`assembled`] writes one, its subject the `Name`
    /// `subject` (its DER).
    fn assembled_of(
        version: u64,
        subject: &[u8],
        attributes: &[&[u8]],
        key: &PublicKey,
        signer: &PrivateKey,
    ) -> Vec<u8> {
        let information = der::sequence(&[
            &der::integer(version),
            subject,
            &key.der().expect("DER"),
            &der::implicit(0, &der::set_of(attributes)),
        ]);
        let signature = signer.sign(&information).expect("signed");
        der::sequence(&[
            &information,
            &Scheme::of(key).expect("a scheme").identifier(),
            &der::bits(&signature),
        ])
    }

    /// An `extensionRequest` attribute of `extensions`, each an
    /// `Extension`'s DER.
    fn extension_request(extensions: &[&[u8]]) -> Vec<u8> {
        der::sequence(&[
            &der::oid(&EXTENSION_REQUEST),
            &der::set_of(&[&der::sequence(extensions)]),
        ])
    }

    /// A `subjectAltName` extension of `names`, each a `GeneralName`'s DER.
    fn requested_names(names: &[&[u8]]) -> Vec<u8> {
        der::sequence(&[
            &der::oid(&Arcs(2, 5, &[29, 17])),
            &der::octets(&der::sequence(names)),
        ])
    }

    /// Verifies: REQ-CRYPTO-290. Technique: partition. Oracle: reference
    /// (`openssl req -verify`, which checks the self-signature and says
    /// the names it read).
    ///
    /// A request of each scheme -- Ed25519, ECDSA P-384, RSA, and ECDSA
    /// P-256 signed outside atomos's keys, by the `openssl` command, as a
    /// TPM signs -- is one the `openssl` command verifies, naming its
    /// subject and its names, and reads back as it was written.
    #[test]
    fn a_request_written_here_is_one_openssl_verifies_and_reads_back_as_written() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path();
        let node = HostName::read("node.example.test").expect("a host's name");
        let names = [
            AlternativeName::Dns(&node),
            AlternativeName::Address("192.0.2.7".parse().expect("an address")),
            AlternativeName::Address("2001:db8::7".parse().expect("an address")),
            AlternativeName::Uri("spiffe://example.test/node"),
        ];
        let check = |request: &SigningRequest, key: &PublicKey| {
            assert_eq!(request.subject_common_name(), Some("node.example.test"));
            assert_eq!(request.names(), names);
            assert_eq!(
                request.public_key().der().expect("DER"),
                key.der().expect("DER")
            );
            let again =
                SigningRequest::read_der(request.der(), &[RequestedExtension::AlternativeNames])
                    .expect("read again");
            assert_eq!(again.der(), request.der());
            std::fs::write(path.join("request.der"), request.der()).expect("written");
            let text = openssl(
                path,
                &[
                    "req",
                    "-inform",
                    "DER",
                    "-in",
                    "request.der",
                    "-noout",
                    "-verify",
                    "-text",
                ],
            );
            for meant in [
                "Subject: CN=node.example.test",
                "DNS:node.example.test, IP Address:192.0.2.7, IP Address:2001:DB8:0:0:0:0:0:7, \
                 URI:spiffe://example.test/node",
            ] {
                assert!(text.contains(meant), "{meant}: {text}");
            }
        };
        for kind in [Kind::Ed25519, Kind::EcdsaP384, Kind::Rsa(RsaBits::B2048)] {
            let key = PrivateKey::generated(kind).expect("a key");
            let public = key.public().expect("public");
            let request =
                SigningRequest::signed(Some("node.example.test"), &names, &public, |information| {
                    key.sign(information)
                })
                .expect("signed");
            check(&request, &public);
        }
        let p256 = foreign(
            path,
            &["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
        );
        let public = p256.public().expect("public");
        let request = SigningRequest::signed(
            Some("node.example.test"),
            &names,
            &public,
            |information| -> Result<Vec<u8>, crate::Refused> {
                std::fs::write(path.join("information"), information).expect("written");
                openssl(
                    path,
                    &[
                        "dgst",
                        "-sha256",
                        "-sign",
                        "foreign.pem",
                        "-out",
                        "signature",
                        "information",
                    ],
                );
                Ok(std::fs::read(path.join("signature")).expect("signed"))
            },
        )
        .expect("signed");
        check(&request, &public);
        assert_eq!(
            format!("{request:?}"),
            "SigningRequest { subject: Some(\"node.example.test\"), names: \
             [Dns(HostName(\"node.example.test\")), Address(192.0.2.7), Address(2001:db8::7), \
             Uri(\"spiffe://example.test/node\")], .. }"
        );
    }

    /// Verifies: REQ-CRYPTO-290, REQ-CRYPTO-294. Technique: partition,
    /// fault-injection. Oracle: specification (RFC 2986, 4.2: the signature
    /// is the subject's key's; RFC 5280, 4.2.1.6).
    ///
    /// Breakers of the writer: a signer that signs with another key than
    /// the request's, or fails; a key of a kind no request is signed by; a
    /// request of no name, a common name empty or of a control character,
    /// and a URI that is no absolute URI -- empty, relative, or holding a
    /// byte RFC 3986's grammar has none of -- each refused before it is
    /// signed. A DNS name is a host's name already read, the one form the
    /// writer takes.
    #[test]
    fn a_request_whose_signer_is_not_its_key_or_names_nothing_is_never_written() {
        let key = PrivateKey::generated(Kind::EcdsaP384).expect("a key");
        let other = PrivateKey::generated(Kind::EcdsaP384).expect("a key");
        let public = key.public().expect("public");
        let host = HostName::read("a.example.test").expect("a host's name");
        let names = [AlternativeName::Dns(&host)];
        // A request for `bad name_` or for an empty name cannot be written:
        // `AlternativeName::Dns` takes a host's name already read, and
        // `atomos_dns::name::HostName::read` refuses both (its test
        // `a_host_name_keeps_the_text_host_reads_and_refuses_what_host_refuses`).
        // A request that asks for either is refused as it is read:
        // `a_request_whose_names_or_form_its_reader_does_not_take_is_refused`.
        let signatures = std::cell::Cell::new(0);
        let unsigned = |subject, names: &[AlternativeName<'_>], signer: &PrivateKey| {
            atomos_error::said(
                &SigningRequest::signed(subject, names, &public, |information| {
                    signatures.set(signatures.get() + 1);
                    signer.sign(information)
                })
                .map(|_| ())
                .expect_err("refused"),
            )
        };
        assert_eq!(
            unsigned(Some("a"), &names, &other),
            "the request's signature is not its own key's"
        );
        assert_eq!(signatures.take(), 1);
        assert_eq!(
            unsigned(None, &[], &key),
            "a request that names nothing: no subject's common name and no alternative name"
        );
        for subject in ["", "a\0b", "a\u{1}b", "a\nb"] {
            assert_eq!(
                unsigned(Some(subject), &names, &key),
                "a request's common name that is empty or holds a control character",
                "{subject:?}"
            );
        }
        for (uri, why) in [
            ("spiffe://example.test/\u{e9}", "at byte 22"),
            ("spiffe://a\0b", "at byte 10"),
            ("", "a reference relative to another, with no scheme"),
            (
                "example.test/node",
                "a reference relative to another, with no scheme",
            ),
            ("update gw", "at byte 6"),
            ("update:", "nothing after its scheme"),
        ] {
            let said = unsigned(None, &[AlternativeName::Uri(uri)], &key);
            assert!(
                said.starts_with(&format!(
                    "an alternative URI that is no absolute URI of RFC 3986 (RFC 5280, 4.2.1.6) \
                     {uri:?}: "
                )) && said.ends_with(why),
                "{uri:?}: {said}"
            );
        }
        assert_eq!(signatures.get(), 0);
        let failed = SigningRequest::signed(None, &names, &public, |_| {
            Err(crate::Refused::policy("the signer is gone"))
        })
        .map(|_| ())
        .expect_err("refused");
        assert_eq!(atomos_error::said(&failed), "the signer is gone");
        let directory = tempfile::tempdir().expect("a directory");
        let p521 = foreign(
            directory.path(),
            &["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-521"],
        );
        // One signer, which signs a request of its own key and is never
        // asked by one of P-521's: a refusal before anything is signed,
        // the signer asked once in all.
        let sign = |information: &[u8]| {
            signatures.set(signatures.get() + 1);
            key.sign(information)
        };
        SigningRequest::signed(None, &names, &public, sign).expect("signed");
        let refused = SigningRequest::signed(None, &names, &p521.public().expect("public"), sign)
            .map(|_| ())
            .expect_err("refused");
        assert_eq!(
            atomos_error::said(&refused),
            "a key of a kind the policy does not name, nor a TPM's P-256 key, signs no request"
        );
        assert_eq!(signatures.take(), 1);
    }

    /// Verifies: REQ-CRYPTO-290. Technique: syntax, partition. Oracle:
    /// specification (RFC 2986, 4.1 and 4.2; RFC 2985, 5.4.2; RFC 5280,
    /// 4.2.1.6).
    ///
    /// Breakers of the reader's signature, version, attributes and
    /// extensions, each a request written field by field: a signature
    /// another key made over its information; a version other than v1; an
    /// attribute other than `extensionRequest`, two of it, or one of two
    /// values; an extension the reader does not admit, which it reads once
    /// admitted.
    #[test]
    fn a_request_its_reader_does_not_take_is_refused_by_name() {
        let key = PrivateKey::generated(Kind::Ed25519).expect("a key");
        let other = PrivateKey::generated(Kind::Ed25519).expect("a key");
        let public = key.public().expect("public");
        let dns = der::tagged(0x82, b"a.example.test");
        let names = extension_request(&[&requested_names(&[&dns])]);
        let read = assembled(0, Some("a"), &[&names], &public, &key);
        let request =
            SigningRequest::read_der(&read, &[RequestedExtension::AlternativeNames]).expect("read");
        let host = HostName::read("a.example.test").expect("a host's name");
        assert_eq!(request.names(), [AlternativeName::Dns(&host)]);
        let refused = |der: &[u8]| refused_request(der, &EVERY_EXTENSION);
        assert_eq!(
            refused(&assembled(0, Some("a"), &[], &public, &other)),
            "the request's signature is not its own key's"
        );
        assert_eq!(
            refused(&assembled(1, Some("a"), &[], &public, &key)),
            "a request of another version than RFC 2986's one, v1"
        );
        let password = der::sequence(&[
            &der::oid(&Arcs(1, 2, &[840, 113_549, 1, 9, 7])),
            &der::set_of(&[&der::tagged(0x0c, b"a password")]),
        ]);
        let twice = der::sequence(&[
            &der::oid(&EXTENSION_REQUEST),
            &der::set_of(&[
                &der::sequence(&[]),
                &der::sequence(&[&requested_names(&[&dns])]),
            ]),
        ]);
        let empty = extension_request(&[]);
        for attributes in [
            vec![password.as_slice()],
            vec![names.as_slice(), password.as_slice()],
            vec![names.as_slice(), empty.as_slice()],
            vec![twice.as_slice()],
        ] {
            assert_eq!(
                refused(&assembled(0, Some("a"), &attributes, &public, &key)),
                "a request with an attribute other than one extensionRequest of one value"
            );
        }
        let usages = [
            atomos_openssl::x509::extension::KeyUsage::new()
                .digital_signature()
                .build()
                .expect("built"),
            atomos_openssl::x509::extension::ExtendedKeyUsage::new()
                .server_auth()
                .build()
                .expect("built"),
            atomos_openssl::x509::extension::BasicConstraints::new()
                .build()
                .expect("built"),
        ];
        for (usage, admitted) in usages.iter().zip(&EVERY_EXTENSION[1..]) {
            let written = usage.to_der().expect("DER");
            let der = assembled(
                0,
                Some("a"),
                &[&extension_request(&[&written])],
                &public,
                &key,
            );
            assert_eq!(
                refused_request(&der, &[RequestedExtension::AlternativeNames]),
                "a request asking for an extension its reader does not admit"
            );
            SigningRequest::read_der(&der, &[*admitted]).expect("admitted");
        }
    }

    /// Verifies: REQ-CRYPTO-290, REQ-CRYPTO-291, REQ-CRYPTO-294. Technique:
    /// syntax, partition. Oracle: specification (RFC 5280, 4.2 and 4.2.1.6;
    /// X.690, 10.1).
    ///
    /// Breakers of the reader's names and form, each a request written
    /// field by field: an extension no reader admits; an alternative name
    /// of another form, an address of five bytes, a DNS name or a URI no
    /// `IA5String` holds; a DNS name that is no host's name -- empty, or
    /// out of the preferred name syntax -- and a URI that is no absolute
    /// URI, which the writer writes neither of; the names asked twice; a
    /// subject and names of none; and a request whose outer structure is
    /// BER.
    #[test]
    fn a_request_whose_names_or_form_its_reader_does_not_take_is_refused() {
        let key = PrivateKey::generated(Kind::Ed25519).expect("a key");
        let public = key.public().expect("public");
        let dns = der::tagged(0x82, b"a.example.test");
        let names = extension_request(&[&requested_names(&[&dns])]);
        let read = assembled(0, Some("a"), &[&names], &public, &key);
        let refused = |der: &[u8]| refused_request(der, &EVERY_EXTENSION);
        let unknown = der::sequence(&[&der::oid(&Arcs(1, 2, &[3, 4])), &der::octets(&[5, 0])]);
        assert_eq!(
            refused(&assembled(
                0,
                Some("a"),
                &[&extension_request(&[&unknown])],
                &public,
                &key
            )),
            "a request asking for an extension its reader does not admit"
        );
        for (name, words) in [
            (
                der::tagged(0x81, b"a@example.test"),
                "an alternative name of a form other than a DNS name, an address or a URI",
            ),
            (
                der::tagged(0x87, &[192, 0, 2, 1, 7]),
                "an alternative address of neither four nor sixteen bytes",
            ),
            (
                der::tagged(0x82, b"a\0b.example.test"),
                "a DNS name holding a NUL or a byte past 0x7F",
            ),
            (
                der::tagged(0x82, b"\xc3"),
                "a DNS name holding a NUL or a byte past 0x7F",
            ),
            (
                der::tagged(0x86, b"spiffe://a\0b"),
                "a URI holding a NUL or a byte past 0x7F",
            ),
            (
                der::tagged(0x82, b"bad name_"),
                "an alternative DNS name that is no host's name by DNS's one rule (RFC 5280, \
                 4.2.1.6) \"bad name_\": a character no host name has at byte 3",
            ),
            (
                der::tagged(0x82, b""),
                "an alternative DNS name that is no host's name by DNS's one rule (RFC 5280, \
                 4.2.1.6) \"\": an empty label at byte 0",
            ),
            (
                der::tagged(0x86, b""),
                "an alternative URI that is no absolute URI of RFC 3986 (RFC 5280, 4.2.1.6) \
                 \"\": a reference relative to another, with no scheme",
            ),
            (
                der::tagged(0x86, b"example.test/node"),
                "an alternative URI that is no absolute URI of RFC 3986 (RFC 5280, 4.2.1.6) \
                 \"example.test/node\": a reference relative to another, with no scheme",
            ),
        ] {
            let attribute = extension_request(&[&requested_names(&[&name])]);
            let said = refused(&assembled(0, None, &[&attribute], &public, &key));
            assert!(said.contains(words), "{words}: {said}");
        }
        let doubled = extension_request(&[&requested_names(&[&dns]), &requested_names(&[&dns])]);
        assert!(
            refused(&assembled(0, None, &[&doubled], &public, &key))
                .contains("extensions holding one extension twice or more")
        );
        assert_eq!(
            refused(&assembled(0, None, &[], &public, &key)),
            "a request that names nothing: no subject's common name and no alternative name"
        );
        // The signature's value's length in the long form: BER, which a
        // reader writes back as DER, other bytes than were signed for.
        let mut outer = der::Reader::new(&read);
        let mut parts = outer.any().expect("a request").reader();
        let (information, algorithm) = (
            parts.any().expect("its information"),
            parts.any().expect("its algorithm"),
        );
        let signature = parts.any().expect("its signature");
        let long = [
            &[
                der::BIT_STRING,
                0x81,
                u8::try_from(signature.contents.len()).expect("short"),
            ][..],
            signature.contents,
        ]
        .concat();
        let respelled = der::sequence(&[information.whole, algorithm.whole, &long]);
        assert_eq!(
            refused(&respelled),
            "the request's outer structure is not in DER"
        );
        assert_ne!(refused(b"no request"), "");
    }

    /// A `Name` (its DER) of one relative name per attribute of
    /// `attributes`: the last arc of its type under 2.5.4, its value's tag
    /// and its value's bytes.
    fn subject_of(attributes: &[(u8, u8, &[u8])]) -> Vec<u8> {
        let relative: Vec<Vec<u8>> = attributes
            .iter()
            .map(|(arc, tag, value)| {
                der::set_of(&[&der::sequence(&[
                    &der::tagged(der::OBJECT_IDENTIFIER, &[0x55, 0x04, *arc]),
                    &der::tagged(*tag, value),
                ])])
            })
            .collect();
        let relative: Vec<&[u8]> = relative.iter().map(Vec::as_slice).collect();
        der::sequence(&relative)
    }

    /// Verifies: REQ-CRYPTO-290. Technique: partition, boundary. Oracle:
    /// relation (the reader takes what the writer writes: a subject of one
    /// common name or nothing, of text neither empty nor holding a control
    /// character).
    ///
    /// Breakers of the reader's subject, each a request written field by
    /// field: an organisation beside the common name, or alone; two common
    /// names; an empty one; one holding a NUL or another control
    /// character; one that is no UTF-8. A common name as a
    /// `PrintableString`, as other writers spell it, is read.
    #[test]
    fn a_request_whose_subject_is_more_than_one_common_name_is_refused() {
        let key = PrivateKey::generated(Kind::Ed25519).expect("a key");
        let public = key.public().expect("public");
        let names = extension_request(&[&requested_names(&[&der::tagged(0x82, b"a.test")])]);
        let request = |subject: &[(u8, u8, &[u8])]| {
            assembled_of(0, &subject_of(subject), &[&names], &public, &key)
        };
        let (common, organisation, utf8) = (3, 10, 0x0c);
        for subject in [
            &[(organisation, utf8, &b"Example"[..]), (common, utf8, b"a")][..],
            &[(organisation, utf8, b"Example")],
            &[(common, utf8, b"a"), (common, utf8, b"b")],
        ] {
            assert_eq!(
                refused_request(&request(subject), &EVERY_EXTENSION),
                "a request whose subject holds anything but one common name",
                "{subject:?}"
            );
        }
        for value in [&b""[..], b"a\0b", b"a\x01b", b"a\x7fb"] {
            assert_eq!(
                refused_request(&request(&[(common, utf8, value)]), &EVERY_EXTENSION),
                "a request's common name that is empty or holds a control character",
                "{value:?}"
            );
        }
        assert_ne!(
            refused_request(&request(&[(common, utf8, b"\xc3")]), &EVERY_EXTENSION),
            ""
        );
        let printable = SigningRequest::read_der(
            &request(&[(common, 0x13, b"a")]),
            &[RequestedExtension::AlternativeNames],
        )
        .expect("read");
        assert_eq!(printable.subject_common_name(), Some("a"));
    }

    /// Verifies: REQ-CRYPTO-290. Technique: partition. Oracle: reference
    /// (requests the `openssl` command signed in schemes atomos never
    /// writes).
    ///
    /// The self-signature is held to the floor of the policy's
    /// `ForeignSignatures`: a request signed over SHA-1, by an RSA key of
    /// 1024 bits or by an Ed448 key, a kind the policy names nowhere, is
    /// refused, as is one in RSASSA-PSS, which a request is not taken in;
    /// the same request over SHA-256 by a key of P-256 or 2048 bits is
    /// read.
    #[test]
    fn a_request_signed_beneath_the_policy_s_floor_is_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path();
        // The `openssl` command's options of each request, apart by spaces.
        let requested = |options: &str| {
            let common =
                "req -new -nodes -keyout key.pem -subj /CN=a -outform DER -out request.der";
            let arguments: Vec<&str> = common.split(' ').chain(options.split(' ')).collect();
            openssl(path, &arguments);
            std::fs::read(path.join("request.der")).expect("written")
        };
        let p256 = "-newkey ec -pkeyopt ec_paramgen_curve:P-256";
        for (options, read) in [
            (format!("{p256} -sha256"), true),
            (format!("{p256} -sha1"), false),
            ("-newkey rsa:2048 -sha256".to_owned(), true),
            ("-newkey rsa:1024 -sha256".to_owned(), false),
            ("-newkey ed448".to_owned(), false),
            (
                "-newkey rsa:2048 -sha256 -sigopt rsa_padding_mode:pss".to_owned(),
                false,
            ),
        ] {
            let der = requested(&options);
            match SigningRequest::read_der(&der, &[]) {
                Ok(request) => {
                    assert!(read, "{options:?}");
                    assert_eq!(request.subject_common_name(), Some("a"));
                }
                Err(refused) => {
                    assert!(!read, "{options:?}: {}", atomos_error::said(&refused));
                    assert_eq!(
                        atomos_error::said(&refused),
                        "a request signed in a scheme, or by a key, beneath the policy's floor or \
                         RSASSA-PSS"
                    );
                }
            }
        }
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CRYPTO-290. Technique: property. Oracle: relation
        /// (written, then read).
        ///
        /// Over generated subjects, sets of alternative names of each form
        /// and keys of each kind -- a TPM's P-256 among them, signed outside
        /// the crate's keys -- a request is written exactly where it names
        /// something, and reads back with the same subject, names and key,
        /// its self-signature verified.
        #[test]
        fn a_request_reads_back_with_the_subject_names_and_key_it_was_written_with(
            subject in proptest::option::of("[a-z0-9]{1,12}(\\.[a-z0-9]{1,12}){0,2}"),
            dns in proptest::collection::vec("([a-z0-9]{1,12}\\.){0,2}[a-z][a-z0-9]{0,11}", 0..3),
            v4 in proptest::collection::vec(proptest::prelude::any::<[u8; 4]>(), 0..2),
            v6 in proptest::collection::vec(proptest::prelude::any::<[u8; 16]>(), 0..2),
            uris in proptest::collection::vec("spiffe://[a-z]{1,8}\\.test/[a-z0-9]{1,8}", 0..2),
            kind in 0..4_usize,
        ) {
            let key = keys()[kind].clone();
            let hosts: Vec<HostName> = dns
                .iter()
                .map(|name| HostName::read(name).expect("a host's name"))
                .collect();
            let mut names: Vec<AlternativeName<'_>> = hosts.iter().map(AlternativeName::Dns).collect();
            names.extend(v4.iter().map(|octets| AlternativeName::Address((*octets).into())));
            names.extend(v6.iter().map(|octets| AlternativeName::Address((*octets).into())));
            names.extend(uris.iter().map(|uri| AlternativeName::Uri(uri)));
            let public = key.public().expect("public");
            let written = SigningRequest::signed(subject.as_deref(), &names, &public, |information| {
                signed_by(&key, information)
            });
            proptest::prop_assert_eq!(written.is_ok(), subject.is_some() || !names.is_empty());
            if let Ok(request) = written {
                let read = SigningRequest::read_der(
                    request.der(),
                    &[RequestedExtension::AlternativeNames],
                )
                .expect("read");
                proptest::prop_assert_eq!(read.subject_common_name(), subject.as_deref());
                proptest::prop_assert_eq!(read.names(), names);
                proptest::prop_assert!(read.public_key().is_public_half_of(&key));
            }
        }
    }

    /// A key of each kind a request is signed by, made once for every case
    /// of a property: Ed25519, ECDSA P-384 and RSA of 2048 bits, the kinds
    /// the policy names, and a P-256 key as a TPM holds one.
    fn keys() -> &'static [PrivateKey; 4] {
        static KEYS: std::sync::OnceLock<[PrivateKey; 4]> = std::sync::OnceLock::new();
        KEYS.get_or_init(|| {
            let [ed25519, p384, rsa] = [Kind::Ed25519, Kind::EcdsaP384, Kind::Rsa(RsaBits::B2048)]
                .map(|kind| PrivateKey::generated(kind).expect("a key"));
            let curve =
                atomos_openssl::ec::EcGroup::from_curve_name(crate::public_key::Curve::P256.nid())
                    .expect("a curve");
            let p256 = PrivateKey {
                key: atomos_openssl::pkey::PKey::generate_ec(&curve).expect("a key"),
            };
            [ed25519, p384, rsa, p256]
        })
    }

    /// `information` signed by `key` in its scheme: by the crate's own
    /// signing for a kind the policy names, and for a TPM's P-256 key by
    /// ECDSA over SHA-256, as the TPM signs.
    fn signed_by(key: &PrivateKey, information: &[u8]) -> Result<Vec<u8>, crate::Refused> {
        if key.kind().is_some() {
            return key.sign(information);
        }
        let digest = crate::public_key::Curve::P256.sha2().message_digest();
        Ok(
            atomos_openssl::sign::Signer::new(digest, &key.key)?
                .sign_oneshot_to_vec(information)?,
        )
    }
}

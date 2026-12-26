// SPDX-License-Identifier: Apache-2.0

//! X.509 certificates: read, said, issued and verified.
//!
//! A [`Certificate`] is read from PEM or DER and says what a caller asks of
//! it -- its names, its times, its key, its serial, as the formats around
//! it take them (Authenticode's `IssuerAndSerialNumber`, `c_rehash`'s file
//! name, RFC 8705's `x5t#S256` thumbprint) -- and the extensions WebAuthn
//! reads of an attestation's certificate: the authenticator's AAGUID and a
//! TPM's manufacturer, model and version (decision 0280 section 5), read
//! through OpenSSL, never by a parser of atomos's own. [`issue`] is the one
//! encoder of a certificate in atomos, and `atomos-pki`'s profiles its one
//! caller (decision 0346, ci/owners.tsv): version 3, a subject named by its
//! common name alone or by nothing, its key's use said by a [`Role`] -- an
//! authority's `keyCertSign` and `cRLSign` under a critical
//! `basicConstraints` with a path length, `digitalSignature` beside them
//! for an authority that signs in its own name too, or a leaf's
//! `digitalSignature` under a critical one that is no authority -- its
//! handshakes by an [`ExtendedKeyUsage`], its [`AlternativeName`]s, a
//! permitted DNS subtree and URI host where one is given -- and with it
//! every address excluded -- a `subjectKeyIdentifier` always and an
//! `authorityKeyIdentifier` where an authority's certificate signs. It is
//! signed in the scheme of the issuing key's [`Kind`]: Ed25519 pure, ECDSA
//! P-384 over SHA-384, RSA PKCS #1 v1.5 over SHA-256. [`verify`] asks
//! whether a leaf chains to anchors a caller names and to nothing else --
//! never the system's store -- for the handshake and the name a
//! [`Verification`] asks.
//!
//! [`Kind`]: crate::key::Kind

use std::net::IpAddr;

use atomos_openssl::asn1::{Asn1Integer, Asn1Object, Asn1OctetString, Asn1Time};
use atomos_openssl::bn::{BigNum, MsbOption};
use atomos_openssl::nid::Nid;
use atomos_openssl::stack::Stack;
use atomos_openssl::x509::extension::{
    AuthorityKeyIdentifier, BasicConstraints, KeyUsage, SubjectAlternativeName,
    SubjectKeyIdentifier,
};
use atomos_openssl::x509::store::X509StoreBuilder;
use atomos_openssl::x509::verify::{X509CheckFlags, X509Purpose, X509VerifyParam};
use atomos_openssl::x509::{
    GeneralNameRef, X509, X509Builder, X509ExtendedKeyUsage, X509Extension, X509ExtensionRef,
    X509Name, X509NameBuilder, X509NameRef, X509StoreContext,
};

use crate::Refused;
use crate::der::element;
use crate::key::{PrivateKey, PublicKey, certificate_digest};

/// How many seconds a day has: what OpenSSL counts a time's distance in,
/// with the seconds over.
const DAY: i64 = 86_400;

/// FIDO's extension that names an authenticator's model,
/// `id-fido-gen-ce-aaguid` (WebAuthn Level 3 section 8.2.1).
const AAGUID: &str = "1.3.6.1.4.1.45724.1.1.4";

/// The subject alternative name extension (RFC 5280 section 4.2.1.6).
const SUBJECT_ALTERNATIVE_NAME: &str = "2.5.29.17";

/// The attributes of a TPM's directory name, `tcpaTpmManufacturer`,
/// `tcpaTpmModel` and `tcpaTpmVersion` (TCG EK Credential Profile section
/// 3.2.9), in [`TpmAttributes`]' order.
const TPM_ATTRIBUTES: [&str; 3] = ["2.23.133.2.1", "2.23.133.2.2", "2.23.133.2.3"];

/// An X.509 certificate.
#[derive(Clone)]
pub struct Certificate {
    pub(crate) x509: X509,
}

impl std::fmt::Debug for Certificate {
    /// By its subject's common name.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_tuple("Certificate")
            .field(&self.subject_common_name())
            .finish()
    }
}

/// The common name of `name`, where it has one that is text.
fn common_name(name: &X509NameRef) -> Option<String> {
    name.entries_by_nid(Nid::COMMONNAME)
        .next()
        .and_then(|entry| entry.data().to_string().ok())
}

/// `time` in seconds since 1970.
fn seconds(time: &atomos_openssl::asn1::Asn1TimeRef) -> Result<i64, Refused> {
    let difference = Asn1Time::from_unix(0)?.diff(time)?;
    Ok(i64::from(difference.days) * DAY + i64::from(difference.secs))
}

impl Certificate {
    /// The first certificate of `pem`.
    ///
    /// # Errors
    ///
    /// [`Refused`] where `pem` holds no certificate OpenSSL reads.
    pub fn read_pem(pem: &[u8]) -> Result<Self, Refused> {
        Ok(Self {
            x509: X509::from_pem(pem)?,
        })
    }

    /// Every certificate of `pem`, in its order: a chain as a server hands
    /// it, the leaf first. None where `pem` holds none.
    ///
    /// # Errors
    ///
    /// [`Refused`] for a certificate OpenSSL cannot read.
    pub fn read_pem_chain(pem: &[u8]) -> Result<Vec<Self>, Refused> {
        Ok(X509::stack_from_pem(pem)?
            .into_iter()
            .map(|x509| Self { x509 })
            .collect())
    }

    /// The certificate `der` is.
    ///
    /// # Errors
    ///
    /// [`Refused`] where `der` is no certificate OpenSSL reads.
    pub fn read_der(der: &[u8]) -> Result<Self, Refused> {
        Ok(Self {
            x509: X509::from_der(der)?,
        })
    }

    /// The certificate in PEM.
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL would not write it.
    pub fn pem(&self) -> Result<String, Refused> {
        Ok(String::from_utf8_lossy(&self.x509.to_pem()?).into_owned())
    }

    /// The certificate in DER.
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL would not write it.
    pub fn der(&self) -> Result<Vec<u8>, Refused> {
        Ok(self.x509.to_der()?)
    }

    /// The common name of its subject, where it has one.
    #[must_use]
    pub fn subject_common_name(&self) -> Option<String> {
        common_name(self.x509.subject_name())
    }

    /// The common name of its issuer, where it has one.
    #[must_use]
    pub fn issuer_common_name(&self) -> Option<String> {
        common_name(self.x509.issuer_name())
    }

    /// The issuer's `Name`, DER: half of what Authenticode and the
    /// kernel's module signatures name their signer by
    /// (`IssuerAndSerialNumber`).
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL would not write it.
    pub fn issuer_der(&self) -> Result<Vec<u8>, Refused> {
        Ok(self.x509.issuer_name().to_der()?)
    }

    /// The serial number's content octets, big-endian, two's complement as
    /// DER has them: a leading zero where the first bit of a positive
    /// number is set, zero as one byte -- the other half of
    /// `IssuerAndSerialNumber`, with an `INTEGER`'s tag and length before
    /// it.
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL would not read it.
    pub fn serial(&self) -> Result<Vec<u8>, Refused> {
        let number = self.x509.serial_number().to_bn()?;
        let magnitude = number.to_vec();
        if !number.is_negative() {
            let mut contents = Vec::with_capacity(magnitude.len() + 1);
            if magnitude.first().is_none_or(|first| *first & 0x80 != 0) {
                contents.push(0);
            }
            contents.extend_from_slice(&magnitude);
            return Ok(contents);
        }
        // The two's complement of the magnitude in as many bytes, then a
        // byte of ones before it where its first bit would read positive.
        let mut contents: Vec<u8> = magnitude.iter().map(|byte| !byte).collect();
        for byte in contents.iter_mut().rev() {
            let (sum, carried) = byte.overflowing_add(1);
            *byte = sum;
            if !carried {
                break;
            }
        }
        if contents.first().is_some_and(|first| *first & 0x80 == 0) {
            contents.insert(0, 0xff);
        }
        Ok(contents)
    }

    /// OpenSSL's hash of the subject name, as `c_rehash` names a file of a
    /// directory of certificates `<hash>.0`: what a program that reads
    /// `SSL_CERT_DIR` through OpenSSL finds it as.
    #[must_use]
    pub fn subject_name_hash(&self) -> u32 {
        self.x509.subject_name_hash()
    }

    /// Its `notBefore`, in seconds since 1970.
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL would not count it.
    pub fn not_before(&self) -> Result<i64, Refused> {
        seconds(self.x509.not_before())
    }

    /// Its `notAfter`, in seconds since 1970.
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL would not count it.
    pub fn not_after(&self) -> Result<i64, Refused> {
        seconds(self.x509.not_after())
    }

    /// The key it certifies.
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL would not read it.
    pub fn public_key(&self) -> Result<PublicKey, Refused> {
        Ok(PublicKey {
            key: self.x509.public_key()?,
        })
    }

    /// Whether it signed itself, as a root does: its issuer is its subject,
    /// and its own key verifies its signature (RFC 5280, 6.1) -- not merely
    /// self-issued, which another key may sign. A signature its own key
    /// cannot check at all -- one of another algorithm than the key's, which
    /// OpenSSL counts an error rather than a mismatch -- is another key's
    /// too.
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL would not write its names or read its key.
    pub fn signed_itself(&self) -> Result<bool, Refused> {
        let issued_itself =
            self.x509.subject_name().to_der()? == self.x509.issuer_name().to_der()?;
        let key = self.x509.public_key()?;
        Ok(issued_itself && self.x509.verify(&key).is_ok_and(|verified| verified))
    }

    /// Whether `issuer` issued this: it names `issuer`'s subject as its
    /// issuer, and its signature verifies under `issuer`'s key -- a root
    /// made anew under the same name issued none of what the old one did.
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL would not write their names or read the
    /// issuer's key.
    pub fn signed_by(&self, issuer: &Self) -> Result<bool, Refused> {
        let named = self.x509.issuer_name().to_der()? == issuer.x509.subject_name().to_der()?;
        let key = issuer.x509.public_key()?;
        Ok(named && self.x509.verify(&key).is_ok_and(|verified| verified))
    }

    /// Whether `key` is the private half of the key this certifies.
    #[must_use]
    pub fn certifies(&self, key: &PrivateKey) -> bool {
        self.x509
            .public_key()
            .is_ok_and(|public| public.public_eq(&key.key))
    }

    /// The SHA-256 of its DER: what a browser and a device's page call its
    /// fingerprint.
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL would not write it.
    pub fn fingerprint(&self) -> Result<[u8; 32], Refused> {
        Ok(crate::digest::content(&self.der()?))
    }

    /// The DNS names of its `subjectAltName`, in its order; none where it
    /// has none.
    #[must_use]
    pub fn dns_names(&self) -> Vec<String> {
        self.x509
            .subject_alt_names()
            .map_or_else(Vec::new, |names| {
                names
                    .iter()
                    .filter_map(|name| name.dnsname().map(str::to_owned))
                    .collect()
            })
    }

    /// The URIs of its `subjectAltName`, in its order; none where it has
    /// none: a SPIFFE ID, or an admission's principal.
    #[must_use]
    pub fn uris(&self) -> Vec<String> {
        self.x509
            .subject_alt_names()
            .map_or_else(Vec::new, |names| {
                names
                    .iter()
                    .filter_map(|name| name.uri().map(str::to_owned))
                    .collect()
            })
    }

    /// The handshakes its `extendedKeyUsage` admits: `None` where it has
    /// none -- a root's, or a certificate of neither TLS handshake -- or
    /// one that does not decode.
    #[must_use]
    pub fn extended_key_usage(&self) -> Option<ExtendedKeyUsage> {
        let usages = self.x509.extended_key_usage()?;
        let client = usages.contains(X509ExtendedKeyUsage::SSL_CLIENT);
        if usages.contains(X509ExtendedKeyUsage::SSL_SERVER) {
            Some(if client {
                ExtendedKeyUsage::ServerAndClient
            } else {
                ExtendedKeyUsage::Server
            })
        } else {
            client.then_some(ExtendedKeyUsage::Client)
        }
    }

    /// How many names its `subjectAltName` holds, of every kind: what a
    /// profile that allows one name alone counts.
    #[must_use]
    pub fn alternative_names(&self) -> usize {
        self.x509.subject_alt_names().map_or(0, |names| names.len())
    }

    /// Its thumbprint as RFC 8705 section 3.1's confirmation method
    /// `x5t#S256` writes it: its [`fingerprint`](Self::fingerprint), the
    /// SHA-256 of its DER, in base64url without padding.
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL would not write it.
    pub fn thumbprint(&self) -> Result<String, Refused> {
        Ok(crate::base64::encode_url(&self.fingerprint()?))
    }

    /// The one extension of the object identifier `oid` it carries, or
    /// `None`; `twice` is the refusal where it carries it more than once
    /// (RFC 5280 section 4.2).
    fn extension(
        &self,
        oid: &str,
        twice: &'static str,
    ) -> Result<Option<&X509ExtensionRef>, Refused> {
        let object = Asn1Object::from_str(oid)?;
        self.x509
            .extension_by_object(&object)
            .map_err(|_| Refused::policy(twice))
    }

    /// The AAGUID of the authenticator model it certifies, from FIDO's
    /// extension `id-fido-gen-ce-aaguid` (1.3.6.1.4.1.45724.1.1.4), which
    /// WebAuthn asks of a packed or TPM attestation's certificate whose root
    /// serves several models (WebAuthn Level 3 sections 8.2.1 and 8.3.1):
    /// "containing the AAGUID as a 16-byte OCTET STRING. The extension MUST
    /// NOT be marked as critical." `None` where it has no such extension.
    ///
    /// # Errors
    ///
    /// [`Refused`] where it carries the extension more than once, marks it
    /// critical, or its value is not one DER OCTET STRING of 16 bytes and
    /// nothing after it.
    pub fn aaguid(&self) -> Result<Option<[u8; 16]>, Refused> {
        let Some(extension) = self.extension(
            AAGUID,
            "the certificate carries the AAGUID extension more than once",
        )?
        else {
            return Ok(None);
        };
        if extension.critical() {
            return Err(Refused::policy(
                "the AAGUID extension is marked critical, which WebAuthn forbids",
            ));
        }
        let der = extension.data().as_slice();
        let value = Asn1OctetString::from_der(der).map_err(|_| {
            Refused::policy("the AAGUID extension's value is not one DER OCTET STRING")
        })?;
        let aaguid = <[u8; 16]>::try_from(value.as_slice())
            .map_err(|_| Refused::policy("the AAGUID is not 16 bytes long"))?;
        // OpenSSL reads BER: a length in the long form, or the string
        // constructed of parts. DER writes 16 bytes in one way alone, its
        // tag, its length and the bytes: 18 bytes, nothing else.
        if der.len() != 2 + aaguid.len() {
            return Err(Refused::policy(
                "the AAGUID extension's value is not one DER OCTET STRING",
            ));
        }
        Ok(Some(aaguid))
    }

    /// The TPM it certifies, by the manufacturer, model and version a TPM
    /// attestation's certificate names it by: the attributes
    /// `tcpaTpmManufacturer`, `tcpaTpmModel` and `tcpaTpmVersion`
    /// (2.23.133.2.1 to 2.23.133.2.3) of the `directoryName` of its subject
    /// alternative name (WebAuthn Level 3 section 8.3.1; TCG EK Credential
    /// Profile section 3.2.9), each as text; another attribute beside them
    /// and a name of another form are passed over. `None` where it has no
    /// subject alternative name, or one that holds no `directoryName`.
    ///
    /// # Errors
    ///
    /// [`Refused`] where it carries the subject alternative name extension
    /// more than once or OpenSSL cannot decode it, where the extension holds
    /// more than one `directoryName`, and where that name lacks one of the
    /// three attributes, holds one twice, or holds one whose value is no
    /// text.
    pub fn tpm_attributes(&self) -> Result<Option<TpmAttributes>, Refused> {
        let carried = self.extension(
            SUBJECT_ALTERNATIVE_NAME,
            "the certificate carries the subject alternative name extension more than once",
        )?;
        if carried.is_none() {
            return Ok(None);
        }
        let names = self.x509.subject_alt_names().ok_or_else(|| {
            Refused::policy("the certificate's subject alternative name does not decode")
        })?;
        let mut directories = names.iter().filter_map(GeneralNameRef::directory_name);
        let Some(directory) = directories.next() else {
            return Ok(None);
        };
        if directories.next().is_some() {
            return Err(Refused::policy(
                "the subject alternative name holds more than one directory name",
            ));
        }
        let attributes = TPM_ATTRIBUTES
            .into_iter()
            .map(Asn1Object::from_str)
            .collect::<Result<Vec<_>, _>>()?;
        let mut values: [Option<String>; 3] = [None, None, None];
        for entry in directory.entries() {
            let Some(at) = attributes
                .iter()
                .position(|attribute| **attribute == *entry.object())
            else {
                continue;
            };
            let text = entry
                .data()
                .to_string()
                .map_err(|_| Refused::policy("a TPM attribute's value is no text"))?;
            if values[at].replace(text).is_some() {
                return Err(Refused::policy(
                    "the TPM's directory name holds one of its attributes twice",
                ));
            }
        }
        let [Some(manufacturer), Some(model), Some(version)] = values else {
            return Err(Refused::policy(
                "the TPM's directory name lacks its manufacturer, its model or its version",
            ));
        };
        Ok(Some(TpmAttributes {
            manufacturer,
            model,
            version,
        }))
    }

    /// Whether its `basicConstraints` say it is a certificate authority
    /// (RFC 5280, 4.2.1.9): what may sign certificates others trust.
    #[must_use]
    pub fn is_authority(&self) -> bool {
        self.x509.is_authority()
    }

    /// How many authorities its `basicConstraints` let stand below it;
    /// `None` where they set no bound, or it has none.
    #[must_use]
    pub fn path_length(&self) -> Option<u32> {
        self.x509.path_length()
    }

    /// The DER of its `nameConstraints` (RFC 5280, 4.2.1.10) as written,
    /// or `None` where it carries none.
    #[must_use]
    pub fn name_constraints(&self) -> Option<&[u8]> {
        self.x509.name_constraints()
    }
}

/// A TPM as its attestation certificate names it (TCG EK Credential
/// Profile section 3.2.9), each value as the certificate writes it -- the
/// manufacturer and the version as `id:` and their hexadecimal digits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmAttributes {
    /// `tcpaTpmManufacturer` (2.23.133.2.1): the vendor's identifier of the
    /// TCG's registry, `id:49465800` for Infineon.
    pub manufacturer: String,
    /// `tcpaTpmModel` (2.23.133.2.2): the vendor's name of the part.
    pub model: String,
    /// `tcpaTpmVersion` (2.23.133.2.3): its firmware's version.
    pub version: String,
}

/// A moment, in seconds since 1970, as certificates write it for a person
/// to read: `Dec 19 10:00:00 2036 GMT`.
///
/// # Errors
///
/// [`Refused`] for a moment OpenSSL cannot write as a certificate's time.
pub fn written(at: i64) -> Result<String, Refused> {
    Ok(Asn1Time::from_unix(at)?.to_string())
}

/// What the certified key may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Signs certificates (`keyCertSign`, `cRLSign`; `basicConstraints` an
    /// authority, critical) with at most `path_length` authorities below
    /// it, or any number where it is `None`.
    Authority {
        /// How many authorities may stand between it and a leaf; any
        /// number where it is `None`.
        path_length: Option<u32>,
    },
    /// Signs certificates and handshakes of its own as well
    /// (`digitalSignature` beside `keyCertSign` and `cRLSign`;
    /// `basicConstraints` an authority, critical), with at most
    /// `path_length` authorities below it: an authority as k3s makes its
    /// own, whose key signs in its own name too.
    AuthorityAndSigner {
        /// How many authorities may stand between it and a leaf.
        path_length: u32,
    },
    /// Signs handshakes (`digitalSignature`; `basicConstraints` no
    /// authority, critical).
    Leaf,
}

/// The handshakes a certificate's extended key usage admits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtendedKeyUsage {
    /// A TLS server's: `serverAuth`.
    Server,
    /// A TLS client's: `clientAuth`.
    Client,
    /// Both ends' of a connection: `serverAuth` and `clientAuth`.
    ServerAndClient,
}

impl ExtendedKeyUsage {
    /// Whether it admits a server's handshake.
    #[must_use]
    pub const fn serves(self) -> bool {
        matches!(self, Self::Server | Self::ServerAndClient)
    }

    /// Whether it admits a client's handshake.
    #[must_use]
    pub const fn asks(self) -> bool {
        matches!(self, Self::Client | Self::ServerAndClient)
    }
}

/// The serial: random, positive, below 2^159 (RFC 5280, 4.1.2.2), or a
/// fixed number -- a certificate made from a seed, the same at every run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Serial {
    /// Drawn from the machine's randomness, so that nobody can guess it.
    Random,
    /// This number.
    Fixed(u32),
}

/// One name of a certificate's `subjectAltName` (RFC 5280, 4.2.1.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlternativeName<'a> {
    /// A `dNSName`.
    Dns(&'a str),
    /// An `iPAddress`, of either family.
    Address(IpAddr),
    /// A `uniformResourceIdentifier`: a SPIFFE ID, or an admission's
    /// principal.
    Uri(&'a str),
}

/// What a certificate is to say of its subject.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    /// The subject's common name, the one entry of its name; or no name at
    /// all, where the certificate is for its alternative names alone --
    /// which are then critical (RFC 5280, 4.2.1.6), and at least one.
    pub subject: Option<&'a str>,
    /// Its serial number.
    pub serial: Serial,
    /// Its `notBefore`, in seconds since 1970.
    pub from: i64,
    /// Its `notAfter`, in seconds since 1970.
    pub until: i64,
    /// What its key may do.
    pub role: Role,
    /// Its `extendedKeyUsage`, where it has one.
    pub usage: Option<ExtendedKeyUsage>,
    /// Its `subjectAltName`, in this order. None where it is empty.
    pub names: &'a [AlternativeName<'a>],
    /// Its `nameConstraints`, critical, where it has them: this DNS subtree
    /// alone is permitted below it, a URI only of this very host -- a
    /// SPIFFE ID of this trust domain --, a mailbox only at this host or
    /// below it, and every IPv4 and IPv6 address is excluded: a constraint holds only the forms it names (RFC 5280,
    /// 4.2.1.10), so a DNS subtree alone would leave addresses and URIs
    /// free, and a server below it is asked by its name.
    pub permitted: Option<&'a str>,
    /// The certificate this one certifies the key of anew, under another
    /// issuer: a cross-certificate (RFC 5280, 3.2; RFC 4158, 1.5.1),
    /// whose subject, `subjectKeyIdentifier` and subject key are that
    /// certificate's, so that what it signed chains to this one as to it.
    /// Its `subject` is then unwritten, and its key that certificate's.
    pub cross: Option<Crossed<'a>>,
}

/// What a cross-certificate certifies anew, and the `nameConstraints` it
/// holds it to.
#[derive(Debug, Clone, Copy)]
pub struct Crossed<'a> {
    /// The certificate whose subject, key and key identifier it carries.
    pub authority: &'a Certificate,
    /// The DER of the `NameConstraints` (RFC 5280, 4.2.1.10) it carries,
    /// critical: what is permitted below it, which a reader that takes it
    /// as its trust anchor holds the chain to alone.
    pub constraints: &'a [u8],
}

/// Who signs a certificate.
#[derive(Debug, Clone, Copy)]
pub enum Issuer<'a> {
    /// The subject's own key: a root, signed by itself.
    Itself(&'a PrivateKey),
    /// An authority, by its certificate and its key.
    Authority(&'a Certificate, &'a PrivateKey),
    /// A key with no certificate of its own, by the name it is known by --
    /// the issuer's common name -- and its private half: an
    /// administrator's, whom a machine knows by the key its image lists.
    Named(&'a str, &'a PrivateKey),
}

/// A certificate, version 3, for `subject_key` as `request` says, signed
/// by `issuer` in the scheme of the issuing key's kind (Ed25519 pure,
/// ECDSA P-384 with SHA-384, RSA PKCS #1 v1.5 with SHA-256). Its
/// extensions, in this order: `keyUsage` and `basicConstraints` as the
/// [`Role`] says, `subjectKeyIdentifier` always, `authorityKeyIdentifier`
/// (`keyid`) where an authority's certificate signs, `extendedKeyUsage`
/// where an [`ExtendedKeyUsage`] is given, `subjectAltName` where names
/// are -- critical where the subject is unnamed -- and `nameConstraints`
/// where a subtree is permitted, every address excluded.
///
/// The encoder alone: which of these a certificate of atomos's says is a
/// profile's to choose, `atomos-pki`'s (decision 0346).
///
/// # Errors
///
/// [`Refused`] for a signing key of no [`Kind`], a root whose subject key
/// is not its own key's public half, an authority whose certificate is not
/// its key's, an unnamed subject without an alternative name, and where
/// OpenSSL would not make or sign it.
///
/// [`Kind`]: crate::key::Kind
pub fn issue(
    request: &Request<'_>,
    subject_key: &PublicKey,
    issuer: Issuer<'_>,
) -> Result<Certificate, Refused> {
    let (authority, issuer_common_name, signing) = match issuer {
        Issuer::Itself(key) => {
            if !subject_key.is_public_half_of(key) {
                return Err(Refused::policy(
                    "a root is signed by its own key, and the subject's key is another",
                ));
            }
            (None, None, key)
        }
        Issuer::Authority(certificate, key) => {
            if !certificate.certifies(key) {
                return Err(Refused::policy(
                    "the authority's key is not the key its certificate certifies",
                ));
            }
            (Some(certificate.x509.as_ref()), None, key)
        }
        Issuer::Named(name, key) => (None, Some(name), key),
    };
    let kind = signing.kind().ok_or_else(|| {
        Refused::policy("a key of a kind the policy does not name signs no certificate")
    })?;
    if let Some(crossed) = request.cross.map(|crossed| crossed.authority) {
        if request.subject.is_some() || !crossed.public_key()?.key.public_eq(&subject_key.key) {
            return Err(Refused::policy(
                "a cross-certificate carries the subject and the key of the certificate it \
                 certifies anew, and this one is given another",
            ));
        }
    } else if request.subject.is_none() && request.names.is_empty() {
        return Err(Refused::policy(
            "a certificate whose subject is unnamed is for its alternative names, and it has none",
        ));
    }

    let named = common_named(request.subject)?;
    let subject: &X509NameRef = request
        .cross
        .map_or(&named, |crossed| crossed.authority.x509.subject_name());
    let mut builder = X509Builder::new()?;
    builder.set_version(2)?;
    builder.set_serial_number(&*Asn1Integer::from_bn(&*serial(request.serial)?)?)?;
    builder.set_subject_name(subject)?;
    match (authority, issuer_common_name) {
        (Some(certificate), _) => builder.set_issuer_name(certificate.subject_name())?,
        (None, Some(common_name)) => builder.set_issuer_name(&*common_named(Some(common_name))?)?,
        (None, None) => builder.set_issuer_name(subject)?,
    }
    builder.set_pubkey(&subject_key.key)?;
    builder.set_not_before(&*Asn1Time::from_unix(request.from)?)?;
    builder.set_not_after(&*Asn1Time::from_unix(request.until)?)?;
    let (usage, constraints) = marked(request.role)?;
    builder.append_extension(usage)?;
    builder.append_extension(constraints)?;
    match request
        .cross
        .map(|crossed| crossed.authority.x509.subject_key_id())
    {
        // The identifier of the key as its own certificate names it, which
        // what it signed names its issuer's key by (RFC 5280, 4.2.1.1):
        // whatever way of the standard's it was made by.
        Some(Some(identifier)) => {
            builder.append_extension(extension("2.5.29.14", false, &element(0x04, identifier))?)?;
        }
        // A key its own certificate names by no identifier is named by
        // none here either: what it signed names its issuer by its name.
        Some(None) => {}
        None => {
            let identifier =
                SubjectKeyIdentifier::new().build(&builder.x509v3_context(authority))?;
            builder.append_extension(identifier)?;
        }
    }
    if let Some(certificate) = authority {
        let identifier = AuthorityKeyIdentifier::new()
            .keyid(true)
            .build(&builder.x509v3_context(Some(certificate)))?;
        builder.append_extension(identifier)?;
    }
    if let Some(handshakes) = request.usage {
        let mut usage = atomos_openssl::x509::extension::ExtendedKeyUsage::new();
        if handshakes.serves() {
            usage.server_auth();
        }
        if handshakes.asks() {
            usage.client_auth();
        }
        builder.append_extension(usage.build()?)?;
    }
    if !request.names.is_empty() {
        builder.append_extension(alternative_names(request)?)?;
    }
    if let Some(constraints) = constrained(request)? {
        builder.append_extension(constraints)?;
    }
    builder.sign(&signing.key, certificate_digest(kind))?;
    Ok(Certificate {
        x509: builder.build(),
    })
}

/// The key's usage and basic constraints a certificate of `role` carries,
/// both critical.
fn marked(role: Role) -> Result<(X509Extension, X509Extension), Refused> {
    Ok(match role {
        Role::Authority { path_length } => (
            KeyUsage::new()
                .critical()
                .key_cert_sign()
                .crl_sign()
                .build()?,
            {
                let mut constraints = BasicConstraints::new();
                constraints.critical().ca();
                if let Some(path_length) = path_length {
                    constraints.pathlen(path_length);
                }
                constraints.build()?
            },
        ),
        Role::AuthorityAndSigner { path_length } => (
            KeyUsage::new()
                .critical()
                .digital_signature()
                .key_cert_sign()
                .crl_sign()
                .build()?,
            BasicConstraints::new()
                .critical()
                .ca()
                .pathlen(path_length)
                .build()?,
        ),
        Role::Leaf => (
            KeyUsage::new().critical().digital_signature().build()?,
            BasicConstraints::new().critical().build()?,
        ),
    })
}

/// A name of `common_name` its one entry, or the empty name.
fn common_named(common_name: Option<&str>) -> Result<X509Name, Refused> {
    let mut name = X509NameBuilder::new()?;
    if let Some(common_name) = common_name {
        name.append_entry_by_nid(Nid::COMMONNAME, common_name)?;
    }
    Ok(name.build()?)
}

/// The serial `serial` says: a fixed number, or one nobody can guess,
/// positive and below 2^159, as RFC 5280 asks -- the policy's bits
/// (decision 0346).
fn serial(serial: Serial) -> Result<BigNum, Refused> {
    Ok(match serial {
        Serial::Random => {
            let mut random = BigNum::new()?;
            random.rand(
                crate::policy::INTERNAL_CERTIFICATES.serial_bits,
                MsbOption::MAYBE_ZERO,
                false,
            )?;
            random
        }
        Serial::Fixed(number) => BigNum::from_u32(number)?,
    })
}

/// `request`'s `subjectAltName`, in its order: critical where its subject
/// is unnamed (RFC 5280, 4.2.1.6).
fn alternative_names(request: &Request<'_>) -> Result<X509Extension, Refused> {
    let mut extension = SubjectAlternativeName::new();
    if request.subject.is_none() {
        extension.critical();
    }
    for name in request.names {
        match name {
            AlternativeName::Dns(dns) => extension.dns(dns),
            AlternativeName::Address(address) => extension.ip(&address.to_string()),
            AlternativeName::Uri(uri) => extension.uri(uri),
        };
    }
    Ok(extension.build()?)
}

/// The `nameConstraints` `request` gives a certificate: those a
/// cross-certificate is given ([`Crossed::constraints`]), else the subtree
/// it permits ([`within`]); none where it permits none.
fn constrained(request: &Request<'_>) -> Result<Option<X509Extension>, Refused> {
    match request.cross {
        Some(crossed) => extension("2.5.29.30", true, crossed.constraints).map(Some),
        None => request.permitted.map(within).transpose(),
    }
}

/// Names under `domain`, and no others, URIs of its host alone, mailboxes
/// at it or below it, and no address at all: the name constraints
/// extension (RFC 5280, 4.2.1.10), critical, permitting the one DNS subtree,
/// the URIs whose host is `domain` itself (a host without a leading dot is
/// matched whole, 4.2.1.10), and the `rfc822Name`s of a mailbox at `domain`
/// and at any host below it (`.domain`), and excluding every IPv4 and every
/// IPv6 address. Its DER is
/// written here -- a structure, not cryptography -- since OpenSSL's
/// builders have none for it.
fn within(domain: &str) -> Result<X509Extension, Refused> {
    // permittedSubtrees [0]: four GeneralSubtrees, a dNSName [2] IMPLICIT
    // and a uniformResourceIdentifier [6] IMPLICIT, each the domain, and two
    // rfc822Name [1] IMPLICIT, the domain and below it.
    let below = format!(".{domain}");
    let permitted = element(
        0xa0,
        &[
            element(0x30, &element(0x82, domain.as_bytes())),
            element(0x30, &element(0x86, domain.as_bytes())),
            element(0x30, &element(0x81, domain.as_bytes())),
            element(0x30, &element(0x81, below.as_bytes())),
        ]
        .concat(),
    );
    // excludedSubtrees [1]: two GeneralSubtrees, each an iPAddress [7]
    // IMPLICIT of an address and its mask, all noughts -- 0.0.0.0/0 and
    // ::/0, every address of either family.
    let every = |bytes: usize| element(0x30, &element(0x87, &vec![0; bytes]));
    let excluded = element(0xa1, &[every(8), every(32)].concat());
    let constraints = element(0x30, &[permitted, excluded].concat());
    extension("2.5.29.30", true, &constraints)
}

/// The extension of object identifier `oid`, `critical` or not, whose
/// value is `der`, the extension's own encoding (RFC 5280, 4.1).
fn extension(oid: &str, critical: bool, der: &[u8]) -> Result<X509Extension, Refused> {
    let name = Asn1Object::from_str(oid)?;
    let value = Asn1OctetString::new_from_bytes(der)?;
    Ok(X509Extension::new_from_der(&name, critical, &value)?)
}

/// Why a chain does not verify, in OpenSSL's words.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Unverified(String);

impl From<atomos_openssl::error::ErrorStack> for Unverified {
    fn from(stack: atomos_openssl::error::ErrorStack) -> Self {
        Self(stack.to_string())
    }
}

/// The security level a chain is verified at: OpenSSL's level 2, the one
/// Debian's OpenSSL holds TLS to -- no signature over SHA-1 or MD5, and no
/// key weaker than 112 bits (RSA under 2048 bits). Outside TLS, OpenSSL
/// holds a chain to no level unless it is asked.
const AUTH_LEVEL: i32 = 2;

/// What a chain is verified for, beyond its signatures, times and
/// constraints: the moment, the handshake the leaf is to be good for, and
/// the DNS name it is to carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Verification<'a> {
    /// The time it is verified at, in seconds since 1970; now where it is
    /// `None`.
    pub at: Option<i64>,
    /// The handshakes every certificate of the chain is to admit -- the
    /// leaf's key usage and every extended key usage on the way, an
    /// authority's included, held by OpenSSL's TLS purposes; both of them
    /// for [`ExtendedKeyUsage::ServerAndClient`]. None asks for none.
    pub usage: Option<ExtendedKeyUsage>,
    /// The DNS name the leaf is to carry, matched as OpenSSL matches a
    /// server's (RFC 6125), a wildcard a whole label alone, and among its
    /// alternative DNS names only: never its subject's common name.
    pub host: Option<&'a str>,
}

/// Whether `leaf`, with `intermediates` above it, chains to one of
/// `anchors` -- and to nothing else: no system store -- as `verification`
/// asks. The chain's signatures, times, `basicConstraints`, path lengths,
/// name constraints, purpose and name are OpenSSL's to check, at OpenSSL's
/// security level 2 -- no signature over SHA-1 or MD5, no key under 112
/// bits.
///
/// OpenSSL's verdict is not RFC 5280's everywhere. It accepts a chain
/// whose end entity carries name constraints, one with a dNSName of
/// invalid syntax inside a permitted subtree, and a DNS constraint with a
/// leading period, read as the names below it; it refuses a certificate
/// at its `notAfter` second and a chain whose first path breaks a name
/// constraint where another would meet it. `tests/certificate.rs` holds
/// each against x509-limbo's case.
///
/// # Errors
///
/// [`Unverified`], with what OpenSSL found and at which depth of the
/// chain, or what it would not do.
pub fn verify(
    leaf: &Certificate,
    intermediates: &[Certificate],
    anchors: &[Certificate],
    verification: &Verification<'_>,
) -> Result<(), Unverified> {
    let purposes: &[X509Purpose] = match verification.usage {
        None => &[],
        Some(ExtendedKeyUsage::Server) => &[X509Purpose::SslServer],
        Some(ExtendedKeyUsage::Client) => &[X509Purpose::SslClient],
        Some(ExtendedKeyUsage::ServerAndClient) => {
            &[X509Purpose::SslServer, X509Purpose::SslClient]
        }
    };
    match purposes {
        [] => verified(leaf, intermediates, anchors, verification, None),
        _ => purposes.iter().try_for_each(|purpose| {
            verified(leaf, intermediates, anchors, verification, Some(*purpose))
        }),
    }
}

/// [`verify`] for one purpose, or none.
fn verified(
    leaf: &Certificate,
    intermediates: &[Certificate],
    anchors: &[Certificate],
    verification: &Verification<'_>,
    purpose: Option<X509Purpose>,
) -> Result<(), Unverified> {
    let mut store = X509StoreBuilder::new()?;
    for anchor in anchors {
        store.add_cert(anchor.x509.clone())?;
    }
    let mut parameters = X509VerifyParam::new()?;
    parameters.set_auth_level(AUTH_LEVEL);
    if let Some(at) = verification.at {
        parameters.set_time(at);
    }
    if let Some(purpose) = purpose {
        parameters.set_purpose(purpose)?;
    }
    if let Some(host) = verification.host {
        parameters.set_hostflags(
            X509CheckFlags::NO_PARTIAL_WILDCARDS | X509CheckFlags::NEVER_CHECK_SUBJECT,
        );
        parameters.set_host(host)?;
    }
    store.set_param(&parameters)?;
    let store = store.build();
    let mut chain = Stack::new()?;
    for intermediate in intermediates {
        chain.push(intermediate.x509.clone())?;
    }
    let mut context = X509StoreContext::new()?;
    let found = context.init(&store, &leaf.x509, &chain, |context| {
        let verified = context.verify_cert()?;
        Ok((verified, context.error(), context.error_depth()))
    })?;
    match found {
        (true, _, _) => Ok(()),
        (false, error, depth) => Err(Unverified(format!(
            "{} (at depth {depth} of the chain)",
            error.error_string()
        ))),
    }
}

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "the encoder's own tests, below every profile (decision 0346)"
)]
mod tests {
    use std::path::Path;

    use atomos_openssl::asn1::{Asn1Object, Asn1OctetString};
    use atomos_openssl::x509::{X509Builder, X509Extension};

    use super::{
        AlternativeName, Certificate, Crossed, ExtendedKeyUsage, Issuer, Request, Role, Serial,
        TpmAttributes, Verification, issue, verify, written,
    };
    use crate::key::tests::{foreign, openssl};
    use crate::key::{Kind, PrivateKey, RsaBits};

    /// 2026-12-22 00:00:00 UTC, and a year after.
    const FROM: i64 = 1_797_897_600;
    const UNTIL: i64 = FROM + 365 * 86_400;

    /// A request for `subject` in `role`, from [`FROM`] until [`UNTIL`], a
    /// random serial, no purpose, no names, no constraints.
    fn request(subject: &str, role: Role) -> Request<'_> {
        Request {
            subject: Some(subject),
            serial: Serial::Random,
            from: FROM,
            until: UNTIL,
            role,
            usage: None,
            names: &[],
            permitted: None,
            cross: None,
        }
    }

    /// A verification at `at` alone.
    fn when(at: Option<i64>) -> Verification<'static> {
        Verification {
            at,
            ..Verification::default()
        }
    }

    /// `names` as a certificate carries them: an address of either family
    /// as an `iPAddress`, anything else a `dNSName`.
    fn alternative<'a>(names: &[&'a str]) -> Vec<AlternativeName<'a>> {
        names
            .iter()
            .map(|name| {
                name.parse()
                    .map_or(AlternativeName::Dns(name), AlternativeName::Address)
            })
            .collect()
    }

    /// A root of `kind`, signed by itself, permitting `example.test` below
    /// it, and its key.
    fn rooted(kind: Kind) -> (Certificate, PrivateKey) {
        let key = PrivateKey::generated(kind).expect("a key");
        let certificate = issue(
            &Request {
                serial: Serial::Fixed(1),
                permitted: Some("example.test"),
                ..request(
                    "a root",
                    Role::Authority {
                        path_length: Some(1),
                    },
                )
            },
            &key.public().expect("public"),
            Issuer::Itself(&key),
        )
        .expect("issued");
        (certificate, key)
    }

    /// `certificate` written into `path`'s `name`.
    fn kept(path: &Path, name: &str, certificate: &Certificate) {
        std::fs::write(path.join(name), certificate.pem().expect("PEM")).expect("written");
    }

    /// A server's leaf under `names`, Ed25519, issued by `middle`.
    fn served(names: &[&str], middle: &Certificate, middle_key: &PrivateKey) -> Certificate {
        let key = PrivateKey::generated(Kind::Ed25519).expect("a key");
        issue(
            &Request {
                usage: Some(ExtendedKeyUsage::Server),
                names: &alternative(names),
                ..request(names[0], Role::Leaf)
            },
            &key.public().expect("public"),
            Issuer::Authority(middle, middle_key),
        )
        .expect("issued")
    }

    /// A chain of every kind: a P-384 root, an RSA intermediate, an
    /// Ed25519 server; with the intermediate's key.
    fn chain() -> (Certificate, Certificate, PrivateKey, Certificate) {
        let (root, root_key) = rooted(Kind::EcdsaP384);
        let middle_key = PrivateKey::generated(Kind::Rsa(RsaBits::B2048)).expect("a key");
        let middle = issue(
            &Request {
                usage: Some(ExtendedKeyUsage::ServerAndClient),
                ..request(
                    "an intermediate",
                    Role::Authority {
                        path_length: Some(0),
                    },
                )
            },
            &middle_key.public().expect("public"),
            Issuer::Authority(&root, &root_key),
        )
        .expect("issued");
        let leaf = served(&["a.example.test"], &middle, &middle_key);
        (root, middle, middle_key, leaf)
    }

    #[test]
    fn an_authority_that_signs_too_has_each_use_of_its_key_and_is_an_authority() {
        let key = PrivateKey::generated(Kind::EcdsaP384).expect("a key");
        let certificate = issue(
            &request(
                "a signing root",
                Role::AuthorityAndSigner { path_length: 0 },
            ),
            &key.public().expect("public"),
            Issuer::Itself(&key),
        )
        .expect("issued");
        assert!(certificate.signed_itself().expect("checked"));
        let directory = tempfile::tempdir().expect("a directory");
        kept(directory.path(), "root.pem", &certificate);
        let text = openssl(
            directory.path(),
            &["x509", "-noout", "-text", "-in", "root.pem"],
        );
        for meant in [
            "X509v3 Key Usage: critical\n                Digital Signature, Certificate Sign, CRL Sign",
            "X509v3 Basic Constraints: critical\n                CA:TRUE, pathlen:0",
        ] {
            assert!(text.contains(meant), "{meant}: {text}");
        }
    }

    #[test]
    fn a_chain_issued_here_is_one_the_openssl_command_verifies_with_the_extensions_meant() {
        let (root, middle, _, leaf) = chain();
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path();
        kept(path, "root.pem", &root);
        kept(path, "middle.pem", &middle);
        kept(path, "leaf.pem", &leaf);
        let (ok, said) = verified_by_the_command(path, "leaf.pem");
        assert!(ok && said.contains("leaf.pem: OK"), "{said}");
        let text = |name: &str| openssl(path, &["x509", "-noout", "-text", "-in", name]);
        let root_text = text("root.pem");
        for meant in [
            "Signature Algorithm: ecdsa-with-SHA384",
            "X509v3 Key Usage: critical\n                Certificate Sign, CRL Sign",
            "X509v3 Basic Constraints: critical\n                CA:TRUE, pathlen:1",
            "X509v3 Subject Key Identifier",
            "X509v3 Name Constraints: critical",
            "Permitted:\n                  DNS:example.test\n                  URI:example.test\n                  \
             email:example.test\n                  email:.example.test\n                \
             Excluded:\n                  \
             IP:0.0.0.0/0.0.0.0\n                  IP:0:0:0:0:0:0:0:0/0:0:0:0:0:0:0:0\n",
            "Serial Number: 1 (0x1)",
            "Issuer: CN=a root",
        ] {
            assert!(root_text.contains(meant), "{meant}: {root_text}");
        }
        assert!(
            !root_text.contains("Authority Key Identifier"),
            "{root_text}"
        );
        let middle_text = text("middle.pem");
        for meant in [
            "Signature Algorithm: ecdsa-with-SHA384",
            "CA:TRUE, pathlen:0",
            "TLS Web Server Authentication, TLS Web Client Authentication",
            "X509v3 Authority Key Identifier",
        ] {
            assert!(middle_text.contains(meant), "{meant}: {middle_text}");
        }
        let leaf_text = text("leaf.pem");
        for meant in [
            "Signature Algorithm: sha256WithRSAEncryption",
            "Public Key Algorithm: ED25519",
            "X509v3 Key Usage: critical\n                Digital Signature",
            "X509v3 Basic Constraints: critical\n                CA:FALSE",
            "X509v3 Extended Key Usage: \n                TLS Web Server Authentication\n",
            "DNS:a.example.test\n",
            "X509v3 Subject Key Identifier",
            "X509v3 Authority Key Identifier",
        ] {
            assert!(leaf_text.contains(meant), "{meant}: {leaf_text}");
        }
        assert!(!leaf_text.contains("Name Constraints"), "{leaf_text}");
        // A root of Ed25519 signs as Ed25519 does, hashing nothing first.
        let (ed25519, _) = rooted(Kind::Ed25519);
        kept(path, "ed25519.pem", &ed25519);
        assert!(text("ed25519.pem").contains("Signature Algorithm: ED25519"));
    }

    /// Whether the `openssl` command verifies `leaf` in `path` against
    /// `root.pem` there, with `middle.pem` above it, for a TLS server, a day
    /// after [`FROM`]; and all it said.
    fn verified_by_the_command(path: &Path, leaf: &str) -> (bool, String) {
        let at = (FROM + 86_400).to_string();
        let done = atomos_testkit::run::command("openssl")
            .args([
                "verify",
                "-attime",
                &at,
                "-CAfile",
                "root.pem",
                "-untrusted",
                "middle.pem",
                "-purpose",
                "sslserver",
                leaf,
            ])
            .current_dir(path)
            .output()
            .expect("openssl runs");
        (
            done.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&done.stdout),
                String::from_utf8_lossy(&done.stderr)
            ),
        )
    }

    #[test]
    fn an_address_below_a_permitted_subtree_is_written_and_refused_by_the_openssl_command() {
        // Boundary of the name constraints (RFC 5280, 4.2.1.10), the oracle
        // the `openssl` command: a leaf naming an address of either family
        // beside a name under the subtree is issued, the address written as
        // one, and refused by the chain as an excluded subtree.
        let (root, middle, middle_key, _) = chain();
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path();
        kept(path, "root.pem", &root);
        kept(path, "middle.pem", &middle);
        for (leaf, address, written) in [
            (
                "v4.pem",
                "192.0.2.1",
                "DNS:a.example.test, IP Address:192.0.2.1\n",
            ),
            (
                "v6.pem",
                "2001:db8::1",
                "DNS:a.example.test, IP Address:2001:DB8:0:0:0:0:0:1\n",
            ),
        ] {
            kept(
                path,
                leaf,
                &served(&["a.example.test", address], &middle, &middle_key),
            );
            let text = openssl(path, &["x509", "-noout", "-text", "-in", leaf]);
            assert!(text.contains(written), "{written}: {text}");
            let (ok, said) = verified_by_the_command(path, leaf);
            assert!(
                !ok && said.contains("excluded subtree violation"),
                "{leaf}: {said}"
            );
        }
    }

    #[test]
    fn a_chain_verifies_to_its_anchor_alone_within_its_time_and_its_constraints() {
        let (root, middle, middle_key, leaf) = chain();
        let at = Some(FROM + 86_400);
        verify(
            &leaf,
            std::slice::from_ref(&middle),
            std::slice::from_ref(&root),
            &when(at),
        )
        .expect("verified");
        // Now is within the year from 2026-12-22 only for a while: the
        // time given is the one checked, and none given means now.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs();
        let now = i64::try_from(now).expect("in range");
        let today = verify(
            &leaf,
            std::slice::from_ref(&middle),
            std::slice::from_ref(&root),
            &when(None),
        );
        assert_eq!(today.is_ok(), (FROM..UNTIL).contains(&now));
        let unverified =
            |found: Result<(), super::Unverified>| found.expect_err("unverified").to_string();
        let (other, _) = rooted(Kind::EcdsaP384);
        let said = unverified(verify(
            &leaf,
            std::slice::from_ref(&middle),
            &[other],
            &when(at),
        ));
        assert!(
            said.contains("unable to get local issuer certificate"),
            "{said}"
        );
        let said = unverified(verify(&leaf, &[], std::slice::from_ref(&root), &when(at)));
        assert!(
            said.contains("unable to get local issuer certificate"),
            "{said}"
        );
        let said = unverified(verify(
            &leaf,
            std::slice::from_ref(&middle),
            std::slice::from_ref(&root),
            &when(Some(FROM - 86_400)),
        ));
        assert!(
            said.contains("not yet valid") && said.contains("depth"),
            "{said}"
        );
        // A name outside the subtree the root permits.
        let key = PrivateKey::generated(Kind::Ed25519).expect("a key");
        let outside = issue(
            &Request {
                names: &[AlternativeName::Dns("b.elsewhere.test")],
                ..request("b.elsewhere.test", Role::Leaf)
            },
            &key.public().expect("public"),
            Issuer::Authority(&middle, &middle_key),
        )
        .expect("issued");
        let said = unverified(verify(
            &outside,
            std::slice::from_ref(&middle),
            std::slice::from_ref(&root),
            &when(at),
        ));
        assert!(said.contains("permitted subtree"), "{said}");
        // An address beside a name under it, of either family: every one
        // is excluded.
        for address in ["192.0.2.1", "2001:db8::1"] {
            let addressed = served(&["a.example.test", address], &middle, &middle_key);
            let said = unverified(verify(
                &addressed,
                std::slice::from_ref(&middle),
                std::slice::from_ref(&root),
                &when(at),
            ));
            assert!(
                said.contains("excluded subtree violation"),
                "{address}: {said}"
            );
        }
        // What a leaf issued is no certificate: a leaf is no authority.
        let below = issue(
            &request("below a leaf", Role::Leaf),
            &key.public().expect("public"),
            Issuer::Authority(&outside, &key),
        )
        .expect("issued");
        let said = unverified(verify(
            &below,
            &[outside, middle],
            std::slice::from_ref(&root),
            &when(at),
        ));
        assert!(said.contains("invalid CA certificate"), "{said}");
    }

    /// A chain the `openssl` command issued: a leaf signed over SHA-1, and
    /// one of an RSA key of 1024 bits, are refused for it; the same leaf
    /// signed over SHA-256 verifies, so the refusal is the digest's and the
    /// key's alone.
    #[test]
    fn a_signature_over_sha_1_or_a_key_weaker_than_112_bits_is_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path();
        openssl(
            path,
            &[
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-384",
                "-nodes",
                "-keyout",
                "root.key",
                "-subj",
                "/CN=root",
                "-days",
                "2",
                "-out",
                "root.pem",
            ],
        );
        let issued = |key: &[&str], digest: &str, name: &str| {
            let mut request = vec!["req", "-new", "-newkey"];
            request.extend_from_slice(key);
            request.extend_from_slice(&[
                "-nodes", "-keyout", "leaf.key", "-subj", "/CN=leaf", "-out", "leaf.csr",
            ]);
            openssl(path, &request);
            openssl(
                path,
                &[
                    "x509", "-req", "-in", "leaf.csr", "-CA", "root.pem", "-CAkey", "root.key",
                    digest, "-days", "2", "-out", name,
                ],
            );
            let pem = std::fs::read(path.join(name)).expect("written");
            Certificate::read_pem(&pem).expect("read")
        };
        let root = Certificate::read_pem(&std::fs::read(path.join("root.pem")).expect("root"))
            .expect("read");
        let anchors = std::slice::from_ref(&root);
        let p384 = ["ec", "-pkeyopt", "ec_paramgen_curve:P-384"];
        let sha256 = issued(&p384, "-sha256", "sha256.pem");
        verify(&sha256, &[], anchors, &when(None)).expect("verified");
        let sha1 = issued(&p384, "-sha1", "sha1.pem");
        let said = verify(&sha1, &[], anchors, &when(None))
            .expect_err("refused")
            .to_string();
        assert!(said.contains("digest algorithm too weak"), "{said}");
        let small = issued(&["rsa:1024"], "-sha256", "small.pem");
        let said = verify(&small, &[], anchors, &when(None))
            .expect_err("refused")
            .to_string();
        assert!(said.contains("key too weak"), "{said}");
    }

    #[test]
    fn a_certificate_says_its_names_times_key_serial_and_digest() {
        let (root, middle, middle_key, leaf) = chain();
        assert_eq!(
            leaf.subject_common_name().as_deref(),
            Some("a.example.test")
        );
        assert_eq!(
            leaf.issuer_common_name().as_deref(),
            Some("an intermediate")
        );
        assert_eq!(format!("{root:?}"), "Certificate(Some(\"a root\"))");
        assert_eq!(leaf.dns_names(), ["a.example.test"]);
        assert_eq!(root.dns_names(), Vec::<String>::new());
        // Both name the root as their issuer, in the same bytes.
        assert_eq!(
            root.issuer_der().expect("DER"),
            middle.issuer_der().expect("DER")
        );
        assert_eq!(root.serial().expect("the serial"), [1]);
        assert_eq!(
            (
                leaf.not_before().expect("from"),
                leaf.not_after().expect("until")
            ),
            (FROM, UNTIL)
        );
        assert_eq!(written(0).expect("written"), "Jan  1 00:00:00 1970 GMT");
        assert_eq!(written(UNTIL).expect("written"), "Dec 22 00:00:00 2027 GMT");
        assert_ne!(written(i64::MAX).expect_err("no such time").to_string(), "");
        assert!(middle.certifies(&middle_key));
        assert!(!leaf.certifies(&middle_key));
        assert!(
            middle
                .public_key()
                .expect("its key")
                .is_public_half_of(&middle_key)
        );
        let der = leaf.der().expect("DER");
        assert_eq!(
            leaf.fingerprint().expect("digest"),
            crate::digest::content(&der)
        );
        assert_eq!(
            Certificate::read_der(&der)
                .expect("read")
                .der()
                .expect("DER"),
            der
        );
        let pem = leaf.pem().expect("PEM");
        assert_eq!(
            Certificate::read_pem(pem.as_bytes())
                .expect("read")
                .der()
                .expect("DER"),
            der
        );
        let both = format!("{pem}{}", middle.pem().expect("PEM"));
        let read = Certificate::read_pem_chain(both.as_bytes()).expect("read");
        assert_eq!(
            read.iter()
                .map(|one| one.der().expect("DER"))
                .collect::<Vec<_>>(),
            [der, middle.der().expect("DER")]
        );
        assert_eq!(Certificate::read_pem_chain(b"").expect("read").len(), 0);
        for refused in [
            Certificate::read_pem(b"not PEM").map(|_| ()),
            Certificate::read_der(b"not DER").map(|_| ()),
            Certificate::read_pem_chain(
                b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
            )
            .map(|_| ()),
        ] {
            assert_ne!(refused.expect_err("refused").to_string(), "");
        }
        // The hash `c_rehash` names the file by, as the command says it.
        let directory = tempfile::tempdir().expect("a directory");
        kept(directory.path(), "root.pem", &root);
        let said = openssl(
            directory.path(),
            &["x509", "-noout", "-subject_hash", "-in", "root.pem"],
        );
        assert_eq!(said.trim(), format!("{:08x}", root.subject_name_hash()));
    }

    #[test]
    fn a_serial_is_written_as_der_writes_an_integer_and_a_random_one_is_positive() {
        let key = PrivateKey::generated(Kind::Ed25519).expect("a key");
        let public = key.public().expect("public");
        for (number, contents) in [
            (0, vec![0]),
            (0x7f, vec![0x7f]),
            (0x80, vec![0, 0x80]),
            (0x0100, vec![1, 0]),
        ] {
            let issued = issue(
                &Request {
                    serial: Serial::Fixed(number),
                    ..request("fixed", Role::Leaf)
                },
                &public,
                Issuer::Itself(&key),
            )
            .expect("issued");
            assert_eq!(issued.serial().expect("the serial"), contents, "{number}");
        }
        // A negative serial, which RFC 5280 forbids and a certificate
        // made elsewhere may still carry: two's complement, minimal.
        for (number, contents) in [
            ("-1", vec![0xff]),
            ("-128", vec![0x80]),
            ("-129", vec![0xff, 0x7f]),
            ("-256", vec![0xff, 0x00]),
            ("-255", vec![0xff, 0x01]),
        ] {
            let mut builder = atomos_openssl::x509::X509Builder::new().expect("a builder");
            let serial = atomos_openssl::bn::BigNum::from_dec_str(number).expect("a number");
            builder
                .set_serial_number(&serial.to_asn1_integer().expect("an INTEGER"))
                .expect("set");
            let made = Certificate {
                x509: builder.build(),
            };
            assert_eq!(made.serial().expect("the serial"), contents, "{number}");
        }
        let random = |_| {
            issue(
                &request("random", Role::Leaf),
                &public,
                Issuer::Itself(&key),
            )
            .expect("issued")
            .serial()
            .expect("the serial")
        };
        let serials: Vec<Vec<u8>> = (0..8).map(random).collect();
        for serial in &serials {
            // Positive and below 2^159: twenty bytes at the most, the
            // first bit clear.
            assert!(serial.len() <= 20 && serial[0] & 0x80 == 0, "{serial:?}");
        }
        assert_ne!(serials[0], serials[1]);
    }

    #[test]
    fn a_certificate_is_refused_for_a_key_that_is_not_the_issuer_s_or_of_no_kind() {
        let key = PrivateKey::generated(Kind::Ed25519).expect("a key");
        let other = PrivateKey::generated(Kind::Ed25519).expect("a key");
        let refused = issue(
            &request("mismatched", Role::Leaf),
            &other.public().expect("public"),
            Issuer::Itself(&key),
        )
        .map(|_| ())
        .expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "a root is signed by its own key, and the subject's key is another"
        );
        let (root, _) = rooted(Kind::Ed25519);
        let refused = issue(
            &request("mismatched", Role::Leaf),
            &key.public().expect("public"),
            Issuer::Authority(&root, &other),
        )
        .map(|_| ())
        .expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "the authority's key is not the key its certificate certifies"
        );
        let directory = tempfile::tempdir().expect("a directory");
        let p256 = foreign(
            directory.path(),
            &["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
        );
        let refused = issue(
            &request("P-256", Role::Leaf),
            &p256.public().expect("public"),
            Issuer::Itself(&p256),
        )
        .map(|_| ())
        .expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "a key of a kind the policy does not name signs no certificate"
        );
    }

    #[test]
    fn a_root_signed_itself_and_neither_an_intermediate_nor_another_key_s_namesake_did() {
        let (root, middle, middle_key, leaf) = chain();
        assert!(root.signed_itself().expect("checked"));
        assert!(!middle.signed_itself().expect("checked"));
        assert!(!leaf.signed_itself().expect("checked"));
        // Self-issued -- its issuer named as its subject -- but signed by
        // another key: of its own key's kind (P-384 by P-384), whose
        // signature verifies false, and of another (P-384 by RSA), which its
        // own key cannot check at all -- no root either way.
        let (other_root, other_root_key) = rooted(Kind::EcdsaP384);
        let key = PrivateKey::generated(Kind::EcdsaP384).expect("a key");
        let namesake = |subject: &str, by: &Certificate, by_key: &PrivateKey| {
            issue(
                &request(
                    subject,
                    Role::Authority {
                        path_length: Some(0),
                    },
                ),
                &key.public().expect("public"),
                Issuer::Authority(by, by_key),
            )
            .expect("issued")
        };
        for (namesake, signer) in [
            (
                namesake("a root", &other_root, &other_root_key),
                "a key of its kind",
            ),
            (
                namesake("an intermediate", &middle, &middle_key),
                "a key of another kind",
            ),
        ] {
            assert_eq!(
                namesake.subject_common_name(),
                namesake.issuer_common_name(),
                "{signer}"
            );
            assert!(!namesake.signed_itself().expect("checked"), "{signer}");
        }
    }

    #[test]
    fn a_client_s_purpose_is_client_authentication_alone() {
        let key = PrivateKey::generated(Kind::Ed25519).expect("a key");
        let issued = issue(
            &Request {
                usage: Some(ExtendedKeyUsage::Client),
                ..request("a client", Role::Leaf)
            },
            &key.public().expect("public"),
            Issuer::Itself(&key),
        )
        .expect("issued");
        let directory = tempfile::tempdir().expect("a directory");
        kept(directory.path(), "client.pem", &issued);
        let text = openssl(
            directory.path(),
            &["x509", "-noout", "-text", "-in", "client.pem"],
        );
        assert!(text.contains("TLS Web Client Authentication"), "{text}");
        assert!(!text.contains("TLS Web Server Authentication"), "{text}");
        // Read back as written, each usage and none (a root's).
        for usage in [
            None,
            Some(ExtendedKeyUsage::Server),
            Some(ExtendedKeyUsage::Client),
            Some(ExtendedKeyUsage::ServerAndClient),
        ] {
            let issued = issue(
                &Request {
                    usage,
                    ..request("a leaf", Role::Leaf)
                },
                &key.public().expect("public"),
                Issuer::Itself(&key),
            )
            .expect("issued");
            assert_eq!(issued.extended_key_usage(), usage);
        }
    }

    #[test]
    fn a_certificate_of_no_subject_and_no_names_is_refused() {
        // Partition of a certificate's names (RFC 5280, 4.2.1.6): no
        // subject needs an alternative name.
        let key = PrivateKey::generated(Kind::Ed25519).expect("a key");
        let refused = issue(
            &Request {
                subject: None,
                ..request("unused", Role::Leaf)
            },
            &key.public().expect("public"),
            Issuer::Itself(&key),
        )
        .map(|_| ())
        .expect_err("nameless");
        assert_eq!(
            refused.to_string(),
            "a certificate whose subject is unnamed is for its alternative names, and it has none"
        );
    }

    /// Verifies: a cross-certificate carries the subject, the key, the key
    /// identifier and the path length of the certificate it certifies
    /// anew, under its issuer, and what that one signed chains through it
    /// to the issuer; one given a subject, or another key, is refused; a
    /// certificate with no key identifier is certified anew with none.
    /// Technique: specification-based, and equivalence classes of the
    /// request. Oracle: RFC 4158, 1.5.1, and OpenSSL's verifier.
    /// Verifies: a cross-certificate carries the name constraints it is
    /// given, as given, rather than the subtree its request permits, so
    /// that what the authority signs counts within them alone: a name
    /// within them chains, one within the issuer's subtree alone does not.
    /// Technique: specification-based. Oracle: RFC 5280, 6.1.3 and 6.1.4,
    /// and OpenSSL's verifier.
    #[test]
    fn a_cross_certificate_carries_the_constraints_it_is_given() {
        let key = PrivateKey::generated(Kind::EcdsaP384).expect("a key");
        let narrow = issue(
            &Request {
                permitted: Some("dev.example.test"),
                ..request(
                    "narrow",
                    Role::Authority {
                        path_length: Some(0),
                    },
                )
            },
            &key.public().expect("public"),
            Issuer::Itself(&key),
        )
        .expect("issued");
        let anchor_key = PrivateKey::generated(Kind::EcdsaP384).expect("a key");
        let anchor = issue(
            &Request {
                permitted: Some("example.test"),
                ..request("anchor", Role::Authority { path_length: None })
            },
            &anchor_key.public().expect("public"),
            Issuer::Itself(&anchor_key),
        )
        .expect("issued");
        let cross = issue(
            &Request {
                subject: None,
                permitted: Some("example.test"),
                cross: Some(Crossed {
                    authority: &narrow,
                    constraints: narrow.name_constraints().expect("its constraints"),
                }),
                ..request(
                    "unused",
                    Role::Authority {
                        path_length: Some(0),
                    },
                )
            },
            &key.public().expect("public"),
            Issuer::Authority(&anchor, &anchor_key),
        )
        .expect("issued");
        assert_eq!(
            cross.x509.name_constraints(),
            narrow.x509.name_constraints()
        );
        assert!(cross.x509.name_constraints().is_some());
        let chained = |name: &str| {
            verify(
                &served(&[name], &narrow, &key),
                std::slice::from_ref(&cross),
                std::slice::from_ref(&anchor),
                &when(Some(FROM)),
            )
        };
        chained("a.dev.example.test").expect("within both");
        assert!(chained("a.example.test").is_err());
    }

    #[test]
    fn a_cross_certificate_carries_its_subject_s_name_key_and_identifier_under_its_issuer() {
        let (theirs, their_key) = rooted(Kind::EcdsaP384);
        let (anchor, anchor_key) = rooted(Kind::Ed25519);
        let crossed = Request {
            subject: None,
            cross: Some(Crossed {
                authority: &theirs,
                constraints: theirs.name_constraints().expect("its constraints"),
            }),
            ..request(
                "unused",
                Role::Authority {
                    path_length: theirs.path_length(),
                },
            )
        };
        let cross = issue(
            &crossed,
            &their_key.public().expect("public"),
            Issuer::Authority(&anchor, &anchor_key),
        )
        .expect("issued");
        assert_eq!(cross.subject_common_name(), theirs.subject_common_name());
        assert_eq!(cross.x509.subject_key_id(), theirs.x509.subject_key_id());
        assert_eq!(cross.path_length(), Some(1));
        assert!(cross.is_authority());
        assert!(cross.signed_by(&anchor).expect("read"));
        assert!(!cross.signed_by(&theirs).expect("read"));
        let leaf = served(&["a.example.test"], &theirs, &their_key);
        verify(
            &leaf,
            std::slice::from_ref(&cross),
            std::slice::from_ref(&anchor),
            &when(Some(FROM)),
        )
        .expect("chained");

        let named = Request {
            subject: Some("another"),
            ..crossed
        };
        let refused = issue(
            &named,
            &their_key.public().expect("public"),
            Issuer::Authority(&anchor, &anchor_key),
        )
        .map(|_| ())
        .expect_err("named");
        assert!(
            atomos_error::said(&refused).contains("cross-certificate"),
            "{}",
            atomos_error::said(&refused)
        );
        let another = PrivateKey::generated(Kind::EcdsaP384).expect("a key");
        let refused = issue(
            &crossed,
            &another.public().expect("public"),
            Issuer::Authority(&anchor, &anchor_key),
        )
        .map(|_| ())
        .expect_err("another key");
        assert!(
            atomos_error::said(&refused).contains("cross-certificate"),
            "{}",
            atomos_error::said(&refused)
        );

        // A certificate of no key identifier: an authority with no bound,
        // as OpenSSL's builder makes one without the extension.
        let bare_key = PrivateKey::generated(Kind::EcdsaP384).expect("a key");
        let mut builder = atomos_openssl::x509::X509Builder::new().expect("a builder");
        builder.set_version(2).expect("version 3");
        builder
            .set_pubkey(&bare_key.public().expect("public").key)
            .expect("the key");
        builder
            .append_extension(
                atomos_openssl::x509::extension::BasicConstraints::new()
                    .critical()
                    .ca()
                    .build()
                    .expect("built"),
            )
            .expect("added");
        builder
            .sign(&bare_key.key, atomos_openssl::hash::MessageDigest::sha384())
            .expect("signed");
        let bare = Certificate {
            x509: builder.build(),
        };
        assert!(bare.is_authority());
        assert_eq!(bare.path_length(), None);
        let cross = issue(
            &Request {
                cross: Some(Crossed {
                    authority: &bare,
                    constraints: theirs.name_constraints().expect("its constraints"),
                }),
                ..crossed
            },
            &bare_key.public().expect("public"),
            Issuer::Authority(&anchor, &anchor_key),
        )
        .expect("issued");
        assert_eq!(cross.x509.subject_key_id(), None);
    }

    #[test]
    fn what_openssl_would_not_do_while_verifying_is_said_in_its_words() {
        let stack =
            atomos_openssl::bn::BigNum::from_hex_str("not hexadecimal").expect_err("refused");
        let words = stack.to_string();
        assert_ne!(words, "");
        assert_eq!(super::Unverified::from(stack).to_string(), words);
    }

    /// The `openssl` command's configuration of the certificates WebAuthn's
    /// extensions are read from: a section of extensions for each, which
    /// `req -extensions` names. An attribute of a directory name is keyed
    /// `<n>.<identifier>`, since OpenSSL reads a key's text up to its first
    /// dot as a prefix that lets an attribute repeat, and `+` adds it to the
    /// relative distinguished name before it.
    const WEBAUTHN: &str = "\
[req]
distinguished_name = subject
[subject]
[plain]
basicConstraints = CA:FALSE
[aaguid]
1.3.6.1.4.1.45724.1.1.4 = DER:04:10:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff
[aaguid_critical]
1.3.6.1.4.1.45724.1.1.4 = critical, DER:04:10:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff
[aaguid_short]
1.3.6.1.4.1.45724.1.1.4 = DER:04:0f:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee
[aaguid_long]
1.3.6.1.4.1.45724.1.1.4 = DER:04:11:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00
[aaguid_after]
1.3.6.1.4.1.45724.1.1.4 = DER:04:10:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00
[aaguid_null]
1.3.6.1.4.1.45724.1.1.4 = DER:05:00
[tpm]
subjectAltName = critical, dirName:tpm_name
[tpm_name]
1.2.23.133.2.3 = id:00020065
1.+2.23.133.2.2 = SLB9670
1.+2.23.133.2.1 = id:49465800
[tpm_apart]
subjectAltName = DNS:tpm.example, dirName:tpm_apart_name
[tpm_apart_name]
CN = a TPM
1.2.23.133.2.1 = id:49465800
2.2.23.133.2.2 = SLB9670
3.2.23.133.2.3 = id:00020065
[dns]
subjectAltName = DNS:tpm.example
[tpm_no_manufacturer]
subjectAltName = dirName:tpm_no_manufacturer_name
[tpm_no_manufacturer_name]
2.2.23.133.2.2 = SLB9670
3.2.23.133.2.3 = id:00020065
[tpm_no_model]
subjectAltName = dirName:tpm_no_model_name
[tpm_no_model_name]
1.2.23.133.2.1 = id:49465800
3.2.23.133.2.3 = id:00020065
[tpm_no_version]
subjectAltName = dirName:tpm_no_version_name
[tpm_no_version_name]
1.2.23.133.2.1 = id:49465800
2.2.23.133.2.2 = SLB9670
[tpm_twice]
subjectAltName = dirName:tpm_twice_name
[tpm_twice_name]
1.2.23.133.2.1 = id:49465800
2.2.23.133.2.2 = SLB9670
3.2.23.133.2.3 = id:00020065
4.2.23.133.2.2 = SLB9672
[tpm_two_names]
subjectAltName = dirName:tpm_apart_name, dirName:tpm_apart_name
[tpm_no_text]
2.5.29.17 = ASN1:SEQUENCE:general_names
[general_names]
directory = EXPLICIT:4,SEQUENCE:relative_names
[relative_names]
manufacturer = SET:manufacturer_set
[manufacturer_set]
attribute = SEQUENCE:manufacturer_attribute
[manufacturer_attribute]
type = OID:2.23.133.2.1
value = FORMAT:HEX,BITSTRING:49
[no_der]
2.5.29.17 = DER:05:00
";

    /// The certificate the `openssl` command makes in `path` with the
    /// extensions of [`WEBAUTHN`]'s `section`, signed by `key.pem` there.
    fn made(path: &Path, section: &str) -> Certificate {
        let name = format!("{section}.pem");
        openssl(
            path,
            &[
                "req",
                "-x509",
                "-new",
                "-key",
                "key.pem",
                "-subj",
                "/CN=webauthn",
                "-days",
                "2",
                "-config",
                "webauthn.cnf",
                "-extensions",
                section,
                "-out",
                &name,
            ],
        );
        Certificate::read_pem(&std::fs::read(path.join(&name)).expect("written")).expect("read")
    }

    /// A directory for [`made`]: [`WEBAUTHN`] and a P-384 key.
    fn webauthn() -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::write(directory.path().join("webauthn.cnf"), WEBAUTHN).expect("written");
        openssl(
            directory.path(),
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                "ec_paramgen_curve:P-384",
                "-out",
                "key.pem",
            ],
        );
        directory
    }

    /// A certificate of no field but the extension `oid` `times` times, its
    /// value the bytes `value` each time, which the `openssl` command will
    /// not make.
    fn carrying(oid: &str, value: &[u8], times: usize) -> Certificate {
        let extension = X509Extension::new_from_der(
            &Asn1Object::from_str(oid).expect("an identifier"),
            false,
            &Asn1OctetString::new_from_bytes(value).expect("a value"),
        )
        .expect("an extension");
        let mut builder = X509Builder::new().expect("a builder");
        for _ in 0..times {
            builder.append_extension(&extension).expect("added");
        }
        Certificate {
            x509: builder.build(),
        }
    }

    /// Verifies: REQ-CRYPTO-264. Technique: partition (no extension, one,
    /// one marked critical, one carried twice, and a value too short, too
    /// long, followed by a byte, of another type, or in BER's other forms:
    /// a long length, a string constructed of one part). Oracle: specification
    /// (WebAuthn Level 3 section 8.2.1: "the AAGUID as a 16-byte OCTET
    /// STRING. The extension MUST NOT be marked as critical"), the
    /// certificates made by the `openssl` command.
    #[test]
    fn an_aaguid_is_read_from_its_extension_and_refused_where_webauthn_forbids_it() {
        let directory = webauthn();
        let path = directory.path();
        assert_eq!(made(path, "plain").aaguid().expect("read"), None);
        assert_eq!(
            made(path, "aaguid").aaguid().expect("read"),
            Some([
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff
            ])
        );
        let refused =
            |certificate: &Certificate| certificate.aaguid().expect_err("refused").to_string();
        for (section, words) in [
            (
                "aaguid_critical",
                "the AAGUID extension is marked critical, which WebAuthn forbids",
            ),
            ("aaguid_short", "the AAGUID is not 16 bytes long"),
            ("aaguid_long", "the AAGUID is not 16 bytes long"),
            (
                "aaguid_after",
                "the AAGUID extension's value is not one DER OCTET STRING",
            ),
            (
                "aaguid_null",
                "the AAGUID extension's value is not one DER OCTET STRING",
            ),
        ] {
            assert_eq!(refused(&made(path, section)), words, "{section}");
        }
        let aaguid = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff";
        let der = [&b"\x04\x10"[..], aaguid].concat();
        assert_eq!(
            refused(&carrying("1.3.6.1.4.1.45724.1.1.4", &der, 2)),
            "the certificate carries the AAGUID extension more than once"
        );
        assert_eq!(
            carrying("1.3.6.1.4.1.45724.1.1.4", &der, 1)
                .aaguid()
                .expect("read"),
            Some(*aaguid)
        );
        for ber in [
            [&b"\x04\x81\x10"[..], aaguid].concat(),
            [&b"\x24\x80\x04\x10"[..], aaguid, b"\x00\x00"].concat(),
            [&b"\x24\x12\x04\x10"[..], aaguid].concat(),
        ] {
            assert_eq!(
                refused(&carrying("1.3.6.1.4.1.45724.1.1.4", &ber, 1)),
                "the AAGUID extension's value is not one DER OCTET STRING",
                "{ber:02x?}"
            );
        }
    }

    /// Verifies: REQ-CRYPTO-264. Technique: partition (the three attributes
    /// in one relative distinguished name and in three, beside another
    /// attribute and a DNS name; no subject alternative name; one of no
    /// directory name). Oracle: specification (WebAuthn Level 3 section
    /// 8.3.1; TCG EK Credential Profile section 3.2.9), the certificates
    /// made by the `openssl` command.
    #[test]
    fn a_tpm_s_manufacturer_model_and_version_are_read_from_its_directory_name() {
        let directory = webauthn();
        let path = directory.path();
        let infineon = TpmAttributes {
            manufacturer: "id:49465800".to_owned(),
            model: "SLB9670".to_owned(),
            version: "id:00020065".to_owned(),
        };
        for section in ["tpm", "tpm_apart"] {
            assert_eq!(
                made(path, section).tpm_attributes().expect("read"),
                Some(infineon.clone()),
                "{section}"
            );
        }
        for section in ["plain", "dns"] {
            assert_eq!(
                made(path, section).tpm_attributes().expect("read"),
                None,
                "{section}"
            );
        }
    }

    /// Verifies: REQ-CRYPTO-264. Technique: partition (each attribute
    /// missing, one twice, one that is no text, two directory names, an
    /// extension that does not decode and one carried twice). Oracle:
    /// specification (TCG EK Credential Profile section 3.2.9: the one
    /// directory name holds each of the three; RFC 5280 section 4.2), the
    /// certificates made by the `openssl` command.
    #[test]
    fn a_tpm_s_directory_name_that_lacks_or_repeats_an_attribute_is_refused() {
        let directory = webauthn();
        let path = directory.path();
        let refused = |certificate: &Certificate| {
            certificate
                .tpm_attributes()
                .expect_err("refused")
                .to_string()
        };
        let lacking = "the TPM's directory name lacks its manufacturer, its model or its version";
        for (section, words) in [
            ("tpm_no_manufacturer", lacking),
            ("tpm_no_model", lacking),
            ("tpm_no_version", lacking),
            (
                "tpm_twice",
                "the TPM's directory name holds one of its attributes twice",
            ),
            ("tpm_no_text", "a TPM attribute's value is no text"),
            (
                "tpm_two_names",
                "the subject alternative name holds more than one directory name",
            ),
            (
                "no_der",
                "the certificate's subject alternative name does not decode",
            ),
        ] {
            assert_eq!(refused(&made(path, section)), words, "{section}");
        }
        assert_eq!(
            refused(&carrying("2.5.29.17", b"\x30\x03\x82\x01a", 2)),
            "the certificate carries the subject alternative name extension more than once"
        );
    }

    /// Verifies: REQ-CRYPTO-264. Technique: equivalence of two computations
    /// over a certificate of each kind of key. Oracle: reference, the
    /// `openssl` command's SHA-256 of the certificate's DER in base64,
    /// written in base64url without padding as RFC 8705 section 3.1 asks
    /// (RFC 4648 section 5).
    #[test]
    fn a_thumbprint_is_the_unpadded_base64url_of_the_sha_256_of_the_der() {
        let (root, middle, _, leaf) = chain();
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path();
        for (name, certificate) in [("root", root), ("middle", middle), ("leaf", leaf)] {
            kept(path, &format!("{name}.pem"), &certificate);
            openssl(
                path,
                &[
                    "x509",
                    "-in",
                    &format!("{name}.pem"),
                    "-outform",
                    "DER",
                    "-out",
                    &format!("{name}.der"),
                ],
            );
            openssl(
                path,
                &[
                    "dgst",
                    "-sha256",
                    "-binary",
                    "-out",
                    &format!("{name}.sha256"),
                    &format!("{name}.der"),
                ],
            );
            let base64 = openssl(path, &["base64", "-A", "-in", &format!("{name}.sha256")]);
            let meant = base64
                .trim()
                .trim_end_matches('=')
                .replace('+', "-")
                .replace('/', "_");
            let thumbprint = certificate.thumbprint().expect("a thumbprint");
            assert_eq!(thumbprint, meant, "{name}");
            assert_eq!(thumbprint.len(), 43, "{name}: 32 bytes, unpadded");
        }
    }
}

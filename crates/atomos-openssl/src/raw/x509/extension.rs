// SPDX-License-Identifier: Apache-2.0

//! Follows `openssl`: `src/x509/extension.rs`; changed by atomos as the crate's
//! `ATTRIBUTION.md` says file by file.
//!
//! The extensions of an X.509 v3 certificate atomos adds (RFC 5280,
//! 4.2.1): whether it is an authority, what its key may do, the
//! identifiers of its key and its issuer's, and its subject's other names.
//!
//! Each is a builder whose `build` makes the [`X509Extension`] a
//! certificate's builder appends.

use crate::asn1::Asn1Object;
use crate::error::{ErrorStack, Refusal};
use crate::nid::Nid;
use crate::raw::foreign::ForeignType;
use crate::x509::{GeneralName, Stack, X509Extension, X509v3Context};

/// basicConstraints: whether the subject is a certificate authority, and
/// how many authorities may stand below it.
#[derive(Debug, Clone, Default)]
pub struct BasicConstraints {
    critical: bool,
    ca: bool,
    pathlen: Option<u32>,
}

impl BasicConstraints {
    /// The extension of a subject that is no authority, not critical.
    #[must_use]
    pub fn new() -> BasicConstraints {
        BasicConstraints::default()
    }

    /// Makes the extension critical.
    pub fn critical(&mut self) -> &mut BasicConstraints {
        self.critical = true;
        self
    }

    /// Makes the subject a certificate authority.
    pub fn ca(&mut self) -> &mut BasicConstraints {
        self.ca = true;
        self
    }

    /// Allows at most `pathlen` authorities below the subject in a chain.
    pub fn pathlen(&mut self, pathlen: u32) -> &mut BasicConstraints {
        self.pathlen = Some(pathlen);
        self
    }

    /// `X509V3_EXT_nconf_nid()` (`openssl/x509v3.h`): the extension.
    ///
    /// # Errors
    ///
    /// OpenSSL's error where it cannot make it.
    #[doc(alias = "X509V3_EXT_nconf_nid")]
    pub fn build(&self) -> Result<X509Extension, ErrorStack> {
        let mut value = Vec::new();
        if self.critical {
            value.push("critical".to_owned());
        }
        value.push(if self.ca { "CA:TRUE" } else { "CA:FALSE" }.to_owned());
        if let Some(pathlen) = self.pathlen {
            value.push(format!("pathlen:{pathlen}"));
        }
        X509Extension::from_configuration(None, Nid::BASIC_CONSTRAINTS, &value.join(","))
    }
}

/// keyUsage: what the subject's key may be used for.
#[derive(Debug, Clone, Default)]
pub struct KeyUsage {
    critical: bool,
    usages: Vec<&'static str>,
}

impl KeyUsage {
    /// The extension of no usage, not critical.
    #[must_use]
    pub fn new() -> KeyUsage {
        KeyUsage::default()
    }

    /// Makes the extension critical.
    pub fn critical(&mut self) -> &mut KeyUsage {
        self.critical = true;
        self
    }

    /// Allows the key to sign: digitalSignature.
    pub fn digital_signature(&mut self) -> &mut KeyUsage {
        self.usages.push("digitalSignature");
        self
    }

    /// Allows the key to sign certificates: keyCertSign.
    pub fn key_cert_sign(&mut self) -> &mut KeyUsage {
        self.usages.push("keyCertSign");
        self
    }

    /// Allows the key to sign revocation lists: cRLSign.
    pub fn crl_sign(&mut self) -> &mut KeyUsage {
        self.usages.push("cRLSign");
        self
    }

    /// `X509V3_EXT_nconf_nid()` (`openssl/x509v3.h`): the extension.
    ///
    /// # Errors
    ///
    /// OpenSSL's error where it cannot make it, or no usage is allowed.
    #[doc(alias = "X509V3_EXT_nconf_nid")]
    pub fn build(&self) -> Result<X509Extension, ErrorStack> {
        let critical = self.critical.then_some("critical");
        let value: Vec<&str> = critical
            .into_iter()
            .chain(self.usages.iter().copied())
            .collect();
        X509Extension::from_configuration(None, Nid::KEY_USAGE, &value.join(","))
    }
}

/// extendedKeyUsage: the purposes the subject's key serves, not critical.
#[derive(Debug, Clone, Default)]
pub struct ExtendedKeyUsage {
    purposes: Vec<&'static str>,
}

impl ExtendedKeyUsage {
    /// The extension of no purpose.
    #[must_use]
    pub fn new() -> ExtendedKeyUsage {
        ExtendedKeyUsage::default()
    }

    /// Adds the purpose of a TLS server: serverAuth.
    pub fn server_auth(&mut self) -> &mut ExtendedKeyUsage {
        self.purposes.push("serverAuth");
        self
    }

    /// Adds the purpose of a TLS client: clientAuth.
    pub fn client_auth(&mut self) -> &mut ExtendedKeyUsage {
        self.purposes.push("clientAuth");
        self
    }

    /// Adds the purpose of signing code: codeSigning.
    pub fn code_signing(&mut self) -> &mut ExtendedKeyUsage {
        self.purposes.push("codeSigning");
        self
    }

    /// `X509V3_EXT_i2d()` (`openssl/x509v3.h`): the extension.
    ///
    /// # Errors
    ///
    /// OpenSSL's error where it cannot make it.
    #[doc(alias = "X509V3_EXT_i2d")]
    pub fn build(&self) -> Result<X509Extension, ErrorStack> {
        let mut purposes = Stack::new()?;
        for purpose in &self.purposes {
            purposes.push(Asn1Object::from_str(purpose)?)?;
        }
        // SAFETY: OS-3: extendedKeyUsage's method encodes a
        // `STACK_OF(ASN1_OBJECT)`, which `purposes` is, live for the call.
        unsafe { X509Extension::encoded(Nid::EXT_KEY_USAGE, false, purposes.as_ptr().cast()) }
    }
}

/// subjectKeyIdentifier: the hash of the subject's public key, not
/// critical (RFC 5280, 4.2.1.2, method 1).
#[derive(Debug, Clone, Copy, Default)]
pub struct SubjectKeyIdentifier;

impl SubjectKeyIdentifier {
    /// The extension.
    #[must_use]
    pub fn new() -> SubjectKeyIdentifier {
        SubjectKeyIdentifier
    }

    /// `X509V3_EXT_nconf_nid()` (`openssl/x509v3.h`): the extension of the
    /// subject `context` names.
    ///
    /// # Errors
    ///
    /// OpenSSL's error where the subject has no public key yet.
    #[doc(alias = "X509V3_EXT_nconf_nid")]
    pub fn build(self, context: &X509v3Context<'_>) -> Result<X509Extension, ErrorStack> {
        X509Extension::from_configuration(Some(context), Nid::SUBJECT_KEY_IDENTIFIER, "hash")
    }
}

/// authorityKeyIdentifier: the identifier of the issuer's key, not
/// critical.
#[derive(Debug, Clone, Default)]
pub struct AuthorityKeyIdentifier {
    keyid: Option<bool>,
}

impl AuthorityKeyIdentifier {
    /// The extension of no identifier.
    #[must_use]
    pub fn new() -> AuthorityKeyIdentifier {
        AuthorityKeyIdentifier::default()
    }

    /// Names the issuer's key by its subjectKeyIdentifier; `always` refuses
    /// an issuer without one, where otherwise the extension leaves it out.
    pub fn keyid(&mut self, always: bool) -> &mut AuthorityKeyIdentifier {
        self.keyid = Some(always);
        self
    }

    /// `X509V3_EXT_nconf_nid()` (`openssl/x509v3.h`): the extension of the
    /// issuer `context` names.
    ///
    /// # Errors
    ///
    /// OpenSSL's error where it cannot make it, or the issuer has no key
    /// identifier and one is asked for always.
    #[doc(alias = "X509V3_EXT_nconf_nid")]
    pub fn build(&self, context: &X509v3Context<'_>) -> Result<X509Extension, ErrorStack> {
        let value = match self.keyid {
            Some(true) => "keyid:always",
            Some(false) => "keyid",
            None => "",
        };
        X509Extension::from_configuration(Some(context), Nid::AUTHORITY_KEY_IDENTIFIER, value)
    }
}

/// A name of a subject alternative name extension, as it was given.
#[derive(Debug, Clone)]
enum Entry {
    /// A DNS name.
    Dns(String),
    /// A uniform resource identifier.
    Uri(String),
    /// An IPv4 or IPv6 address, as text.
    Ip(String),
}

/// subjectAltName: the subject's names beyond its distinguished name.
#[derive(Debug, Clone, Default)]
pub struct SubjectAlternativeName {
    critical: bool,
    entries: Vec<Entry>,
}

impl SubjectAlternativeName {
    /// The extension of no name, not critical.
    #[must_use]
    pub fn new() -> SubjectAlternativeName {
        SubjectAlternativeName::default()
    }

    /// Makes the extension critical.
    pub fn critical(&mut self) -> &mut SubjectAlternativeName {
        self.critical = true;
        self
    }

    /// Adds a uniform resource identifier; one holding a NUL or a byte past
    /// 0x7F, which no `IA5String` holds, is refused as the extension is
    /// built.
    pub fn uri(&mut self, uri: &str) -> &mut SubjectAlternativeName {
        self.entries.push(Entry::Uri(uri.to_owned()));
        self
    }

    /// Adds a DNS name; one holding a NUL or a byte past 0x7F, which no
    /// `IA5String` holds, is refused as the extension is built.
    pub fn dns(&mut self, dns: &str) -> &mut SubjectAlternativeName {
        self.entries.push(Entry::Dns(dns.to_owned()));
        self
    }

    /// Adds an IPv4 or IPv6 address, written as text.
    pub fn ip(&mut self, ip: &str) -> &mut SubjectAlternativeName {
        self.entries.push(Entry::Ip(ip.to_owned()));
        self
    }

    /// `GENERAL_NAME_new()` and `X509V3_EXT_i2d()` (`openssl/x509v3.h`): the
    /// extension: it names its own subject's names alone, so, unlike the key
    /// identifiers, it needs no certificate's context.
    ///
    /// # Errors
    ///
    /// An error where an address is no address, where a DNS name or a URI
    /// holds a NUL or a byte past 0x7F (RFC 5280, 4.2.1.6), and OpenSSL's
    /// where it cannot make the extension.
    #[doc(alias = "GENERAL_NAME_new")]
    #[doc(alias = "X509V3_EXT_i2d")]
    pub fn build(&self) -> Result<X509Extension, ErrorStack> {
        let mut names = Stack::new()?;
        for entry in &self.entries {
            let name = match entry {
                Entry::Dns(dns) => GeneralName::new_dns(dns.as_bytes())?,
                Entry::Uri(uri) => GeneralName::new_uri(uri.as_bytes())?,
                Entry::Ip(ip) => GeneralName::new_ip(ip.parse().map_err(|_| {
                    ErrorStack::refused(Refusal::Malformed(
                        "an alternative name's address is no address",
                    ))
                })?)?,
            };
            names.push(name)?;
        }
        // SAFETY: OS-3: subjectAltName's method encodes a `GENERAL_NAMES`, a
        // `STACK_OF(GENERAL_NAME)`, which `names` is, live for the call.
        unsafe {
            X509Extension::encoded(Nid::SUBJECT_ALT_NAME, self.critical, names.as_ptr().cast())
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The internal CA (Q-134, as Q-201 changed it): a root, made once and kept
//! in the vault, and the intermediates the keyring issues from it at every
//! boot.
//!
//! The root signs intermediates and nothing else, and its key lives in the
//! vault on the machine, as one entry, [`ENTRY`], with its certificate and the
//! domain it is for: what the build makes, and what `atomos-keyring`
//! reads when the vault opens. From it the keyring issues the **servers'**
//! intermediate afresh at every boot -- no stored state, nothing renewed by
//! hand -- which signs what the machine's TLS servers show: its time
//! server's NTS keys. Here, rather than on either side,
//! because both the command and the keyring link this crate and neither may
//! link the other.
//!
//! What is decided here:
//!
//! - **ECDSA over P-384 with SHA-384** (Q-202), which every TLS client
//!   verifies; an Ed25519 certificate is one browsers do not. Made by OpenSSL,
//!   the one cryptography library (decision 0040).
//! - **The instance's domain, and nothing else** (name constraints): the root
//!   and the servers' intermediate may vouch for names under it alone, so that
//!   trusting the root is trusting it for this instance's names, and a key
//!   taken from the machine issues nothing for anybody else's.
//! - **One intermediate below the root, none below an intermediate**
//!   (`pathLenConstraint` 1 and 0), and each intermediate for one purpose.
//! - **How long each lives**: [`ROOT_DAYS`] and [`INTERMEDIATE_DAYS`] (Q-162,
//!   Q-201), an intermediate never past its root.

use std::time::SystemTime;

use openssl::asn1::{Asn1Integer, Asn1Object, Asn1OctetString, Asn1Time};
use openssl::bn::{BigNum, MsbOption};
use openssl::ec::{EcGroup, EcKey};
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::x509::extension::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
    SubjectKeyIdentifier,
};
use openssl::x509::{X509, X509Builder, X509Extension, X509NameBuilder};
use secrecy::{ExposeSecret as _, ExposeSecretMut as _, SecretBox, SecretString};

/// The vault entry the root is: its domain, its certificate and its key.
pub const ENTRY: &str = "ca_root";

/// What the vault entry of a router pair's authority begins with, before
/// the pair's name (decision 0128): a root of its own, which its members'
/// certificates are issued from, and never the project's.
pub const PAIR_ENTRY: &str = "pair_";

/// What the keyring gives in the root's name, issued or read from it rather
/// than kept: the root's certificate, and the servers' intermediate's
/// certificate and key. Names no entry the vault holds may have, as every
/// name beginning `ca_` is the CA's.
pub const ROOT_CERTIFICATE: &str = "ca_root_certificate";
/// The servers' intermediate's certificate.
pub const SERVERS_CERTIFICATE: &str = "ca_servers_certificate";
/// The servers' intermediate's key.
pub const SERVERS_KEY: &str = "ca_servers_key";

/// How long the root is good for: ten years (Q-162, Q-201).
pub const ROOT_DAYS: i64 = 3650;

/// How long an intermediate is good for at most: a year, never past its
/// root (Q-201) -- issued again at every boot.
pub const INTERMEDIATE_DAYS: i64 = 365;

/// How far back a certificate is valid from: an hour before it was made, so
/// that a client whose clock is a little behind does not refuse it.
const SKEW: i64 = 60 * 60;

/// A day, in the seconds certificates count in.
const DAY: i64 = 24 * 60 * 60;

/// What could not be made or read.
#[derive(Debug, thiserror::Error)]
#[error("the internal CA: {what}: {why}")]
pub struct Error {
    what: &'static str,
    why: String,
}

/// The root: the domain it vouches for, its certificate and its key.
pub struct Root {
    domain: String,
    certificate: X509,
    key: PKey<Private>,
}

impl std::fmt::Debug for Root {
    /// Without the key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Root")
            .field("domain", &self.domain)
            .finish_non_exhaustive()
    }
}

/// An intermediate the root issued: its certificate, which anybody may have,
/// and its key, which only the unit it is given to.
pub struct Issued {
    certificate: String,
    key: SecretString,
    begins: i64,
    ends: i64,
}

impl std::fmt::Debug for Issued {
    /// Without the key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Issued")
            .field("certificate", &self.certificate)
            .finish_non_exhaustive()
    }
}

impl Issued {
    /// The certificate, in PEM.
    #[must_use]
    pub fn certificate(&self) -> &str {
        &self.certificate
    }

    /// The key, as PKCS #8 in PEM.
    #[must_use]
    pub fn key(&self) -> &SecretString {
        &self.key
    }

    /// When it begins, in seconds since 1970: an hour before the clock it
    /// was issued by said it was issued. A clock set back past it since
    /// finds it not yet valid, and the keyring's watch issues another.
    #[must_use]
    pub fn begins(&self) -> i64 {
        self.begins
    }

    /// When it ends, in seconds since 1970: what the keyring's watch issues
    /// another before.
    #[must_use]
    pub fn ends(&self) -> i64 {
        self.ends
    }

    /// A certificate for a server of the machine's, under `names` -- each a
    /// name under the instance's domain, which is all this intermediate may
    /// vouch for -- issued by this intermediate at `now`, until it ends: it
    /// is issued again at every start, as the intermediate is (Q-263). Its
    /// certificate is the chain a client is handed, the leaf first and this
    /// intermediate after it.
    ///
    /// # Errors
    ///
    /// [`Error`] if there is no name, if this intermediate or its key do not
    /// read, or if the certificate cannot be made or signed.
    pub fn server(&self, names: &[&str], now: SystemTime) -> Result<Self, Error> {
        self.leaf(names, now, Purpose::Serving)
    }

    /// A certificate for one member of a router pair (decision 0128), under
    /// `names`: as [`Self::server`]'s, issued by a pair's peers'
    /// intermediate ([`Root::peers_lasting`]), and good for both ends of a
    /// connection -- a member's DHCP server answers its partner's, and asks
    /// it, with the one certificate.
    ///
    /// # Errors
    ///
    /// As [`Self::server`].
    pub fn peer(&self, names: &[&str], now: SystemTime) -> Result<Self, Error> {
        self.leaf(names, now, Purpose::Peering)
    }

    /// A certificate for a machine as a client, under its `name` under the
    /// instance's domain, issued by this intermediate -- the clients' one,
    /// [`Root::clients`] -- at `now`, until it ends: what the machine shows
    /// a receiver that asks it who it is, the shipper of its journal's
    /// (roadmap M7.5). Its certificate is the chain the machine presents,
    /// the leaf first and this intermediate after it.
    ///
    /// # Errors
    ///
    /// As [`Self::server`].
    pub fn client(&self, name: &str, now: SystemTime) -> Result<Self, Error> {
        self.leaf(&[name], now, Purpose::Client)
    }

    /// A leaf for `names`, used as `purpose` says, issued by this
    /// intermediate at `now` until it ends.
    fn leaf(&self, names: &[&str], now: SystemTime, purpose: Purpose) -> Result<Self, Error> {
        let (doing, reading, reading_key) = purpose.said();
        let Some(first) = names.first() else {
            return Err(Error {
                what: doing,
                why: "it names no server".to_owned(),
            });
        };
        let issuer = X509::from_pem(self.certificate.as_bytes()).map_err(failed(reading))?;
        let issuing = PKey::private_key_from_pem(self.key.expose_secret().as_bytes())
            .map_err(failed(reading_key))?;
        let from = seconds(now)? - SKEW;
        let key = key()?;
        let certificate = signed(
            first,
            (from, self.ends),
            &key,
            Some((&issuer, &issuing)),
            Usage::Leaf,
            |builder| {
                builder.append_extension(BasicConstraints::new().critical().build()?)?;
                builder.append_extension(purpose.extended()?)?;
                let mut alternative = SubjectAlternativeName::new();
                for name in names {
                    alternative.dns(name);
                }
                let alternative =
                    alternative.build(&builder.x509v3_context(Some(&issuer), None))?;
                builder.append_extension(alternative)
            },
        )
        .map_err(failed(doing))?;
        Ok(Self {
            certificate: format!(
                "{}{}",
                pem(&certificate).map_err(failed("writing a certificate"))?,
                self.certificate
            ),
            key: secret_pem(&key, "writing a certificate's key")?,
            begins: from,
            ends: self.ends,
        })
    }
}

/// What an intermediate and the leaves it issues are for: a server's
/// handshake alone, both ends' of a connection between a pair's members, or
/// a client's alone.
#[derive(Clone, Copy)]
enum Purpose {
    /// TLS servers: `serverAuth`.
    Serving,
    /// A pair's members, each a server and a client to the other:
    /// `serverAuth` and `clientAuth`.
    Peering,
    /// Machines proving who they are to a server that asks: `clientAuth`.
    Client,
}

impl Purpose {
    /// What a leaf of it is issued as, and what issues it -- its
    /// intermediate and that one's key -- as an error says them.
    fn said(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Serving => (
                "issuing a server's certificate",
                "reading the servers' intermediate",
                "reading the servers' intermediate's key",
            ),
            Self::Peering => (
                "issuing a pair member's certificate",
                "reading the peers' intermediate",
                "reading the peers' intermediate's key",
            ),
            Self::Client => (
                "issuing a client's certificate",
                "reading the clients' intermediate",
                "reading the clients' intermediate's key",
            ),
        }
    }

    /// What its intermediate is named for, after the instance's name.
    fn group(self) -> &'static str {
        match self {
            Self::Serving => "servers",
            Self::Peering => "peers",
            Self::Client => "clients",
        }
    }

    /// The extended key usage it is.
    fn extended(self) -> Result<X509Extension, ErrorStack> {
        let mut usage = ExtendedKeyUsage::new();
        if matches!(self, Self::Serving | Self::Peering) {
            usage.server_auth();
        }
        if matches!(self, Self::Peering | Self::Client) {
            usage.client_auth();
        }
        usage.build()
    }
}

/// The service accounts' key, in SEC 1's form (`EC PRIVATE KEY`), held as a
/// secret: the API server reads the public half of its service accounts'
/// key from the private key's file, and its reader takes an EC key in
/// SEC 1's form alone, never PKCS #8's -- k3s's own is RSA, where both
/// pass (measured: "data does not contain any valid RSA or ECDSA public
/// keys", decision 0148).
fn service_key(key: &PKey<Private>) -> Result<SecretString, Error> {
    let what = "writing the service accounts' key";
    let written = key
        .ec_key()
        .and_then(|key| key.private_key_to_pem())
        .map_err(failed(what))?;
    pem_text(written, what)
}

/// `key`, as PKCS #8 in PEM, held as a secret.
fn secret_pem(key: &PKey<Private>, what: &'static str) -> Result<SecretString, Error> {
    let written = key.private_key_to_pem_pkcs8().map_err(failed(what))?;
    pem_text(written, what)
}

/// The PEM `written` for `what`, as text held as a secret.
fn pem_text(written: Vec<u8>, what: &'static str) -> Result<SecretString, Error> {
    String::from_utf8(written)
        .map(SecretString::from)
        .map_err(|_| Error {
            what,
            why: "it is not text".to_owned(),
        })
}

/// What a certificate's key may be used for: signing certificates, or
/// proving a handshake -- a server's, a client's, or both.
#[derive(Clone, Copy)]
enum Usage {
    Authority,
    /// An authority of a cluster's, which k3s signs with: its key signs
    /// certificates and lists, and its own handshakes' -- as the
    /// authorities k3s makes itself are.
    ClusterAuthority,
    Leaf,
}

impl Root {
    /// A root nobody has seen before, for the instance `instance` and its
    /// `domain` -- as the configuration's check accepted it, which is what
    /// makes it a name -- valid from `now`.
    ///
    /// # Errors
    ///
    /// [`Error`] if the key cannot be made -- the machine's randomness -- or
    /// the certificate cannot be signed.
    pub fn made(instance: &str, domain: &str, now: SystemTime) -> Result<Self, Error> {
        let from = seconds(now)? - SKEW;
        let key = key()?;
        let certificate = signed(
            &format!("atomos {instance} root"),
            (from, from + ROOT_DAYS * DAY),
            &key,
            None,
            Usage::Authority,
            |builder| {
                within(builder, domain)?;
                builder
                    .append_extension(BasicConstraints::new().critical().ca().pathlen(1).build()?)
            },
        )
        .map_err(failed("signing the root"))?;
        Ok(Self {
            domain: domain.to_owned(),
            certificate,
            key,
        })
    }

    /// The root as [`Root::entry`] wrote it into the vault.
    ///
    /// # Errors
    ///
    /// [`Error`] for an entry that does not begin with the domain, or holds no
    /// certificate or no key, or a key that is not the certificate's.
    pub fn read(entry: &[u8]) -> Result<Self, Error> {
        let unreadable = |why: &str| Error {
            what: "reading the root from the vault",
            why: why.to_owned(),
        };
        let text = std::str::from_utf8(entry).map_err(|_| unreadable("it is not text"))?;
        let (first, _) = text
            .split_once('\n')
            .ok_or_else(|| unreadable("it is one line"))?;
        let domain = first
            .strip_prefix("domain ")
            .filter(|domain| !domain.is_empty())
            .ok_or_else(|| unreadable("its first line names no domain"))?;
        let certificate =
            X509::from_pem(entry).map_err(failed("reading the root's certificate"))?;
        let key = PKey::private_key_from_pem(entry).map_err(failed("reading the root's key"))?;
        let ours = certificate
            .public_key()
            .map(|public| public.public_eq(&key))
            .map_err(failed("reading the root's public key"))?;
        if !ours {
            return Err(unreadable("its key is not its certificate's"));
        }
        Ok(Self {
            domain: domain.to_owned(),
            certificate,
            key,
        })
    }

    /// What the vault keeps of it, as [`ENTRY`]: the domain on a line of its
    /// own, the certificate, and the key -- PKCS #8 in PEM.
    ///
    /// # Errors
    ///
    /// [`Error`] where OpenSSL cannot write either.
    pub fn entry(&self) -> Result<SecretBox<Vec<u8>>, Error> {
        let mut out = format!("domain {}\n", self.domain).into_bytes();
        out.extend(self.certificate()?.into_bytes());
        let key = SecretBox::new(Box::new(
            self.key
                .private_key_to_pem_pkcs8()
                .map_err(failed("writing the root's key"))?,
        ));
        out.extend_from_slice(key.expose_secret());
        Ok(SecretBox::new(Box::new(out)))
    }

    /// The domain it vouches for names under.
    #[must_use]
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// The certificate, in PEM: what the devices that are to trust it trust.
    ///
    /// # Errors
    ///
    /// [`Error`] where OpenSSL cannot write it.
    pub fn certificate(&self) -> Result<String, Error> {
        pem(&self.certificate).map_err(failed("writing the root's certificate"))
    }

    /// The servers' intermediate, issued now: for names under the domain,
    /// to serve them, from an hour ago for [`INTERMEDIATE_DAYS`] -- or until
    /// the root ends, where that is sooner.
    ///
    /// # Errors
    ///
    /// [`Error`] if its key cannot be made or it cannot be signed.
    pub fn servers(&self, now: SystemTime) -> Result<Issued, Error> {
        self.servers_lasting(now, INTERMEDIATE_DAYS * DAY)
    }

    /// [`Self::servers`], lasting `lasts` seconds from an hour ago, as a
    /// clock an hour behind still takes it -- the long run's short periods
    /// (Q-266), more than that hour -- and never past the root.
    ///
    /// # Errors
    ///
    /// As [`Self::servers`].
    pub fn servers_lasting(&self, now: SystemTime, lasts: i64) -> Result<Issued, Error> {
        self.intermediate(now, lasts, Purpose::Serving)
    }

    /// A router pair's peers' intermediate (decision 0128), issued now from
    /// the pair's own authority -- a root of its own, which no other
    /// machine's certificate chains to -- as [`Self::servers_lasting`]'s, for
    /// the members' certificates that serve and ask their partner alike.
    ///
    /// # Errors
    ///
    /// As [`Self::servers`].
    pub fn peers_lasting(&self, now: SystemTime, lasts: i64) -> Result<Issued, Error> {
        self.intermediate(now, lasts, Purpose::Peering)
    }

    /// The clients' intermediate, issued now: for machines under the domain
    /// to prove who they are to a receiver that asks -- the telemetry
    /// receiver the journal is shipped to (roadmap M7.5) -- from an hour
    /// ago for [`INTERMEDIATE_DAYS`], or until the root ends, where that is
    /// sooner. An intermediate of its own, so that a receiver that trusts
    /// it for clients trusts no server's certificate as a client's, and the
    /// reverse.
    ///
    /// # Errors
    ///
    /// As [`Self::servers`].
    pub fn clients(&self, now: SystemTime) -> Result<Issued, Error> {
        self.intermediate(now, INTERMEDIATE_DAYS * DAY, Purpose::Client)
    }

    /// An intermediate for `purpose`, issued now, lasting `lasts` seconds
    /// from an hour ago and never past the root.
    fn intermediate(&self, now: SystemTime, lasts: i64, purpose: Purpose) -> Result<Issued, Error> {
        let from = seconds(now)? - SKEW;
        let ends = self.ends()?;
        let name = self.named();
        let key = key()?;
        let until = (from + lasts).min(ends);
        let certificate = signed(
            &format!("{name} {}", purpose.group()),
            (from, until),
            &key,
            Some((&self.certificate, &self.key)),
            Usage::Authority,
            |builder| {
                builder.append_extension(
                    BasicConstraints::new().critical().ca().pathlen(0).build()?,
                )?;
                builder.append_extension(purpose.extended()?)?;
                within(builder, &self.domain)
            },
        )
        .map_err(failed("signing an intermediate"))?;
        Ok(Issued {
            certificate: pem(&certificate).map_err(failed("writing an intermediate"))?,
            key: secret_pem(&key, "writing an intermediate's key")?,
            begins: from,
            ends: until,
        })
    }

    /// The instance's name, as the root's own carries it.
    fn named(&self) -> String {
        let name = self
            .certificate
            .subject_name()
            .entries_by_nid(Nid::COMMONNAME)
            .next()
            .and_then(|entry| entry.data().to_string().ok())
            .unwrap_or_default();
        name.strip_suffix(" root").unwrap_or(&name).to_owned()
    }

    /// When the root ends, in seconds since 1970: what the keyring's watch
    /// counts down to.
    ///
    /// # Errors
    ///
    /// [`Error`] where OpenSSL cannot read the certificate's end.
    pub fn ends(&self) -> Result<i64, Error> {
        ending(&self.certificate).map_err(failed("reading the root's lifetime"))
    }
}

/// What the vault entry of a site's Kubernetes cluster's authorities begins
/// with, before the site's name (roadmap M5.1, decision 0148): the token its
/// members join with, the five authorities k3s signs its own certificates
/// with and the key its service accounts' tokens are signed with -- a set of
/// the cluster's own, never the internal CA's, whose name constraints would
/// refuse the names Kubernetes gives itself (`kubernetes.default.svc`) and
/// whose machines' certificates must never log in to the API server
/// (roadmap M18.13). One entry, as the token names its servers' authority's
/// hash: the one made anew is the other made anew.
pub const CLUSTER_ENTRY: &str = "k3s_";

/// The vault entry of the authorities of the cluster of `site`.
#[must_use]
pub fn cluster_entry(site: &str) -> String {
    format!("{CLUSTER_ENTRY}{site}")
}

/// One file of a cluster's authorities, as k3s finds it under its servers'
/// `tls` directory ([k3s's custom certificate authorities]): each
/// authority's certificate and key, and the service accounts' key, which has
/// no certificate.
///
/// [k3s's custom certificate authorities]: https://docs.k3s.io/cli/certificate
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClusterFile {
    /// The authority of the API server's and the supervisor's certificates.
    ServerCertificate,
    /// Its key.
    ServerKey,
    /// The authority of every client of the API server: the kubelets, the
    /// controllers, an administrator.
    ClientCertificate,
    /// Its key.
    ClientKey,
    /// The authority of the front proxy, whose requests the API server takes
    /// in the name of a user the request header names.
    RequestHeaderCertificate,
    /// Its key.
    RequestHeaderKey,
    /// The authority of etcd's peers, each voter to every other.
    EtcdPeerCertificate,
    /// Its key.
    EtcdPeerKey,
    /// The authority of etcd as a server, which the API servers ask.
    EtcdServerCertificate,
    /// Its key.
    EtcdServerKey,
    /// The key the service accounts' tokens are signed with.
    ServiceKey,
}

impl ClusterFile {
    /// Every file, in the order the entry holds them.
    pub const ALL: [Self; 11] = [
        Self::ServerCertificate,
        Self::ServerKey,
        Self::ClientCertificate,
        Self::ClientKey,
        Self::RequestHeaderCertificate,
        Self::RequestHeaderKey,
        Self::EtcdPeerCertificate,
        Self::EtcdPeerKey,
        Self::EtcdServerCertificate,
        Self::EtcdServerKey,
        Self::ServiceKey,
    ];

    /// Its path below k3s's servers' `tls` directory.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::ServerCertificate => "server-ca.crt",
            Self::ServerKey => "server-ca.key",
            Self::ClientCertificate => "client-ca.crt",
            Self::ClientKey => "client-ca.key",
            Self::RequestHeaderCertificate => "request-header-ca.crt",
            Self::RequestHeaderKey => "request-header-ca.key",
            Self::EtcdPeerCertificate => "etcd/peer-ca.crt",
            Self::EtcdPeerKey => "etcd/peer-ca.key",
            Self::EtcdServerCertificate => "etcd/server-ca.crt",
            Self::EtcdServerKey => "etcd/server-ca.key",
            Self::ServiceKey => "service.key",
        }
    }

    /// Whether it is a key, which nobody but k3s may read.
    #[must_use]
    pub fn secret(self) -> bool {
        !matches!(
            self,
            Self::ServerCertificate
                | Self::ClientCertificate
                | Self::RequestHeaderCertificate
                | Self::EtcdPeerCertificate
                | Self::EtcdServerCertificate
        )
    }

    /// The certificate a key is the key of: none for a certificate, or for
    /// the service accounts' key.
    fn certified_by(self) -> Option<Self> {
        AUTHORITIES
            .into_iter()
            .find(|(_, key)| *key == self)
            .map(|(certificate, _)| certificate)
    }

    /// The name an authority's certificate carries, after the cluster's: a
    /// certificate's own.
    fn named(self) -> &'static str {
        match self {
            Self::ServerCertificate | Self::ServerKey => "server-ca",
            Self::ClientCertificate | Self::ClientKey => "client-ca",
            Self::RequestHeaderCertificate | Self::RequestHeaderKey => "request-header-ca",
            Self::EtcdPeerCertificate | Self::EtcdPeerKey => "etcd-peer-ca",
            Self::EtcdServerCertificate | Self::EtcdServerKey => "etcd-server-ca",
            Self::ServiceKey => "service-account",
        }
    }
}

/// The five authorities, each its certificate's file and its key's, in the
/// order of [`ClusterFile::ALL`].
const AUTHORITIES: [(ClusterFile, ClusterFile); 5] = [
    (ClusterFile::ServerCertificate, ClusterFile::ServerKey),
    (ClusterFile::ClientCertificate, ClusterFile::ClientKey),
    (
        ClusterFile::RequestHeaderCertificate,
        ClusterFile::RequestHeaderKey,
    ),
    (ClusterFile::EtcdPeerCertificate, ClusterFile::EtcdPeerKey),
    (
        ClusterFile::EtcdServerCertificate,
        ClusterFile::EtcdServerKey,
    ),
];

/// What the line before each file of the entry begins with, before the
/// file's word.
const FILE_LINE: &str = "file ";

/// What the entry's first line begins with, before the token.
const TOKEN_LINE: &str = "token ";

/// A cluster's authorities (decision 0148): the five k3s signs with, each a
/// root of its own over P-384 lasting [`ROOT_DAYS`] -- k3s's own defaults
/// are its own roots too, one per purpose, so that a certificate of one
/// purpose is never taken for another's -- and the service accounts' key,
/// P-384, which the API server signs their tokens with as ES384 -- and the
/// token its members join with ([`Cluster::token`]). Made once by a build
/// into the project's vault, and given to k3s by the keyring.
pub struct Cluster {
    /// The token, in k3s's secure form.
    token: SecretString,
    /// Each file, in [`ClusterFile::ALL`]'s order, in PEM.
    files: Vec<(ClusterFile, SecretString)>,
}

impl std::fmt::Debug for Cluster {
    /// Without the keys.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Cluster").finish_non_exhaustive()
    }
}

impl Cluster {
    /// The authorities of a cluster nobody has seen before, called `site`
    /// after its site, valid from `now`.
    ///
    /// # Errors
    ///
    /// [`Error`] if a key cannot be made or a certificate signed.
    pub fn made(site: &str, now: SystemTime) -> Result<Self, Error> {
        let from = seconds(now)? - SKEW;
        let mut files = Vec::with_capacity(ClusterFile::ALL.len());
        for (certificate_file, key_file) in AUTHORITIES {
            let key = key()?;
            let certificate = signed(
                &format!("atomos {site} {}", certificate_file.named()),
                (from, from + ROOT_DAYS * DAY),
                &key,
                None,
                Usage::ClusterAuthority,
                |builder| {
                    builder.append_extension(
                        BasicConstraints::new().critical().ca().pathlen(0).build()?,
                    )
                },
            )
            .map_err(failed("signing a cluster's authority"))?;
            let certificate = pem(&certificate).map_err(failed("writing a cluster's authority"))?;
            files.push((certificate_file, SecretString::from(certificate)));
            files.push((key_file, secret_pem(&key, "writing an authority's key")?));
        }
        files.push((ClusterFile::ServiceKey, service_key(&key()?)?));
        let servers = files
            .first()
            .map_or("", |(_, certificate)| certificate.expose_secret());
        let token = token(servers)?;
        Ok(Self { token, files })
    }

    /// The authorities as [`Cluster::entry`] wrote them into the vault: a
    /// line `token <token>`, then for each file of [`ClusterFile::ALL`] a
    /// line `file <word>` and its PEM.
    ///
    /// # Errors
    ///
    /// [`Error`] for an entry that is not text, does not begin with a token
    /// in k3s's secure form, holds a file twice, one k3s does not take or
    /// not every one, or a file that is not what its word says -- a
    /// certificate signed by its own key, a P-384 key -- a key that is not
    /// its certificate's, or a token that names another authority's hash.
    pub fn read(entry: &[u8]) -> Result<Self, Error> {
        let unreadable = |why: String| Error {
            what: "reading a cluster's authorities from the vault",
            why,
        };
        let text =
            std::str::from_utf8(entry).map_err(|_| unreadable("it is not text".to_owned()))?;
        let (first, text) = text.split_once('\n').unwrap_or((text, ""));
        let token = first
            .strip_prefix(TOKEN_LINE)
            .filter(|token| secure(token).is_some())
            .ok_or_else(|| {
                unreadable("it does not begin with a token in k3s's secure form".to_owned())
            })?;
        let mut files: Vec<(ClusterFile, String)> = Vec::with_capacity(ClusterFile::ALL.len());
        for line in text.split_inclusive('\n') {
            if let Some(word) = line.strip_prefix(FILE_LINE) {
                let word = word.trim_end_matches('\n');
                let file = ClusterFile::ALL
                    .into_iter()
                    .find(|file| file.word() == word)
                    .ok_or_else(|| unreadable(format!("{word:?} is no file k3s takes")))?;
                if files.iter().any(|(held, _)| *held == file) {
                    return Err(unreadable(format!("{word} is in it twice")));
                }
                files.push((file, String::new()));
                continue;
            }
            let Some((_, contents)) = files.last_mut() else {
                return Err(unreadable("no file follows its token".to_owned()));
            };
            contents.push_str(line);
        }
        if let Some(missing) = ClusterFile::ALL
            .into_iter()
            .find(|file| files.iter().all(|(held, _)| held != file))
        {
            return Err(unreadable(format!("{} is not in it", missing.word())));
        }
        for (file, contents) in &files {
            checked(&files, *file, contents)?;
        }
        files.sort_by_key(|(file, _)| {
            ClusterFile::ALL
                .iter()
                .position(|other| other == file)
                .unwrap_or(usize::MAX)
        });
        let servers = files
            .first()
            .map_or("", |(_, certificate)| certificate.as_str());
        if secure(token)
            != Some(hex::encode(atomos_cryptography::digest::sha256(servers.as_bytes())).as_str())
        {
            return Err(unreadable(
                "its token names the hash of another servers' authority".to_owned(),
            ));
        }
        Ok(Self {
            token: SecretString::from(token.to_owned()),
            files: files
                .into_iter()
                .map(|(file, contents)| (file, SecretString::from(contents)))
                .collect(),
        })
    }

    /// What the vault keeps of them: a line `token <token>`, then for each
    /// file a line `file <word>` and its PEM.
    #[must_use]
    pub fn entry(&self) -> SecretBox<Vec<u8>> {
        let mut out = format!("{TOKEN_LINE}{}\n", self.token.expose_secret()).into_bytes();
        for (file, contents) in &self.files {
            out.extend_from_slice(format!("{FILE_LINE}{}\n", file.word()).as_bytes());
            out.extend_from_slice(contents.expose_secret().as_bytes());
        }
        SecretBox::new(Box::new(out))
    }

    /// The token its members join with, in k3s's secure form
    /// (`K10<hash>::server:<password>`): the SHA-256 of the servers'
    /// authority's certificate, as the file k3s serves at `/cacerts` holds
    /// it -- which a joining member holds the certificate it is handed to --
    /// and [`TOKEN_BYTES`] of OpenSSL's private randomness in hexadecimal,
    /// the password it is admitted with.
    #[must_use]
    pub fn token(&self) -> &SecretString {
        &self.token
    }

    /// Each file and what it holds, in [`ClusterFile::ALL`]'s order.
    pub fn files(&self) -> impl Iterator<Item = (ClusterFile, &SecretString)> {
        self.files.iter().map(|(file, contents)| (*file, contents))
    }

    /// The servers' authority's certificate, in PEM: what a member asks
    /// another's API server against, and what the token names the hash of.
    #[must_use]
    pub fn servers(&self) -> &str {
        self.files
            .iter()
            .find(|(file, _)| *file == ClusterFile::ServerCertificate)
            .map_or("", |(_, contents)| contents.expose_secret())
    }
}

/// A file of a cluster's authorities, held to what its word says: an
/// authority's certificate, a P-384 key, and a key its certificate's.
fn checked(
    files: &[(ClusterFile, String)],
    file: ClusterFile,
    contents: &str,
) -> Result<(), Error> {
    let wrong = |why: &str| Error {
        what: "reading a cluster's authorities from the vault",
        why: format!("{} {why}", file.word()),
    };
    if !file.secret() {
        let certificate =
            X509::from_pem(contents.as_bytes()).map_err(|_| wrong("is no certificate"))?;
        let own = certificate
            .public_key()
            .and_then(|public| certificate.verify(&public))
            .unwrap_or(false);
        if !own {
            return Err(wrong("is not signed by its own key"));
        }
        return Ok(());
    }
    let key = PKey::private_key_from_pem(contents.as_bytes()).map_err(|_| wrong("is no key"))?;
    let curve = key.ec_key().ok().and_then(|key| key.group().curve_name());
    if curve != Some(Nid::SECP384R1) {
        return Err(wrong("is no P-384 key"));
    }
    let Some(certified) = file.certified_by() else {
        return Ok(());
    };
    let certificate = files
        .iter()
        .find(|(held, _)| *held == certified)
        .and_then(|(_, pem)| X509::from_pem(pem.as_bytes()).ok())
        .ok_or_else(|| wrong("has no certificate beside it"))?;
    let ours = certificate
        .public_key()
        .is_ok_and(|public| public.public_eq(&key));
    if !ours {
        return Err(wrong("is not its certificate's key"));
    }
    Ok(())
}

/// How many bytes of randomness a cluster's token's password is.
pub const TOKEN_BYTES: usize = 32;

/// A new token for the cluster whose servers' authority's certificate is
/// `servers` ([`Cluster::token`]).
fn token(servers: &str) -> Result<SecretString, Error> {
    let digest = atomos_cryptography::digest::sha256(servers.as_bytes());
    let mut secret = SecretBox::new(Box::new([0_u8; TOKEN_BYTES]));
    atomos_cryptography::random::private(secret.expose_secret_mut())
        .map_err(failed("drawing a cluster's token"))?;
    Ok(SecretString::from(format!(
        "K10{}::server:{}",
        hex::encode(digest),
        hex::encode(secret.expose_secret())
    )))
}

/// The hash a token in k3s's secure form names, where it is one: `K10`, 64
/// lower-case hexadecimal digits, `::server:`, and a password of
/// [`TOKEN_BYTES`] in lower-case hexadecimal.
fn secure(token: &str) -> Option<&str> {
    let (hash, password) = token.strip_prefix("K10")?.split_once("::server:")?;
    let hexadecimal = |text: &str, length: usize| {
        text.len() == length
            && text
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    };
    (hexadecimal(hash, 64) && hexadecimal(password, 2 * TOKEN_BYTES)).then_some(hash)
}

/// When the first certificate of `pem` ends, in seconds since 1970: what a
/// build reads of a machine's certificate it keeps beside the project's
/// keys, to issue it again before it does (roadmap M7.5).
///
/// # Errors
///
/// [`Error`] where `pem` holds no certificate OpenSSL reads.
pub fn ends_of(pem: &[u8]) -> Result<i64, Error> {
    let certificate = X509::from_pem(pem).map_err(failed("reading a certificate"))?;
    ending(&certificate).map_err(failed("reading a certificate's lifetime"))
}

/// When `certificate` ends, in seconds since 1970.
fn ending(certificate: &X509) -> Result<i64, ErrorStack> {
    let difference = Asn1Time::from_unix(0)?.diff(certificate.not_after())?;
    Ok(i64::from(difference.days) * DAY + i64::from(difference.secs))
}

/// A moment in seconds since 1970 as a certificate's times are written --
/// `Dec 19 10:00:00 2036 GMT` -- for a person to read.
#[must_use]
pub fn written(at: i64) -> String {
    Asn1Time::from_unix(at).map_or_else(
        |_| format!("{at} seconds after 1970"),
        |time| time.to_string(),
    )
}

/// `now`, in the seconds certificates count in.
fn seconds(now: SystemTime) -> Result<i64, Error> {
    now.duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .and_then(|since| i64::try_from(since.as_secs()).ok())
        .ok_or(Error {
            what: "the time",
            why: "this machine's clock is before 1970".to_owned(),
        })
}

/// A certificate for `name`, valid between the two times, for the public
/// half of `key`, its key used as `usage` says: signed by `issuer` and its
/// key, or by `key` itself where there is none. `extended` adds what is
/// particular to it.
fn signed(
    name: &str,
    (from, until): (i64, i64),
    key: &PKey<Private>,
    issuer: Option<(&X509, &PKey<Private>)>,
    usage: Usage,
    extended: impl FnOnce(&mut X509Builder) -> Result<(), ErrorStack>,
) -> Result<X509, ErrorStack> {
    let mut subject = X509NameBuilder::new()?;
    subject.append_entry_by_nid(Nid::COMMONNAME, name)?;
    let subject = subject.build();

    let mut builder = X509Builder::new()?;
    builder.set_version(2)?;
    // A serial nobody can guess, positive and below 2^159, as RFC 5280 asks.
    let mut serial = BigNum::new()?;
    serial.rand(159, MsbOption::MAYBE_ZERO, false)?;
    let serial: Asn1Integer = Asn1Integer::from_bn(&serial)?;
    builder.set_serial_number(&serial)?;
    builder.set_subject_name(&subject)?;
    builder
        .set_issuer_name(issuer.map_or(&subject, |(certificate, _)| certificate.subject_name()))?;
    builder.set_pubkey(key)?;
    let (before, after) = (Asn1Time::from_unix(from)?, Asn1Time::from_unix(until)?);
    builder.set_not_before(&before)?;
    builder.set_not_after(&after)?;
    builder.append_extension(match usage {
        Usage::Authority => KeyUsage::new()
            .critical()
            .key_cert_sign()
            .crl_sign()
            .build()?,
        Usage::ClusterAuthority => KeyUsage::new()
            .critical()
            .digital_signature()
            .key_cert_sign()
            .crl_sign()
            .build()?,
        Usage::Leaf => KeyUsage::new().critical().digital_signature().build()?,
    })?;
    let identifier = SubjectKeyIdentifier::new().build(
        &builder.x509v3_context(issuer.map(|(certificate, _)| certificate.as_ref()), None),
    )?;
    builder.append_extension(identifier)?;
    if let Some((certificate, _)) = issuer {
        let authority = AuthorityKeyIdentifier::new()
            .keyid(true)
            .build(&builder.x509v3_context(Some(certificate), None))?;
        builder.append_extension(authority)?;
    }
    extended(&mut builder)?;
    let signing = issuer.map_or(key, |(_, issuing)| issuing);
    builder.sign(signing, MessageDigest::sha384())?;
    Ok(builder.build())
}

/// Names under `domain`, and no others: the name constraints extension,
/// critical, permitting the one DNS subtree. Its DER is written here -- a
/// structure, not cryptography -- since OpenSSL's builders have none for it,
/// and the build side's DER writer is the build's.
fn within(builder: &mut X509Builder, domain: &str) -> Result<(), ErrorStack> {
    // permittedSubtrees [0], one GeneralSubtree, a dNSName [2] IMPLICIT.
    let name = tagged(0x82, domain.as_bytes());
    let constraints = tagged(0x30, &tagged(0xa0, &tagged(0x30, &name)));
    let name: Asn1Object = Asn1Object::from_str("2.5.29.30")?;
    let value: Asn1OctetString = Asn1OctetString::new_from_bytes(&constraints)?;
    let extension = X509Extension::new_from_der(&name, true, &value)?;
    builder.append_extension(extension)
}

/// A DER value: its tag, its length -- short below 128 bytes, long from there
/// -- and its contents.
fn tagged(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let length = contents.len();
    if length < 0x80 {
        out.push(u8::try_from(length).unwrap_or(0));
    } else {
        let bytes: Vec<u8> = length
            .to_be_bytes()
            .into_iter()
            .skip_while(|byte| *byte == 0)
            .collect();
        out.push(0x80 | u8::try_from(bytes.len()).unwrap_or(0));
        out.extend(bytes);
    }
    out.extend_from_slice(contents);
    out
}

/// A P-384 key from the machine's randomness.
fn key() -> Result<PKey<Private>, Error> {
    EcGroup::from_curve_name(Nid::SECP384R1)
        .and_then(|group| EcKey::generate(&group))
        .and_then(PKey::from_ec_key)
        .map_err(failed("making a key"))
}

/// A certificate, in PEM.
fn pem(certificate: &X509) -> Result<String, ErrorStack> {
    certificate
        .to_pem()
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
}

/// What OpenSSL could not do, while doing `what`.
fn failed<E: std::error::Error>(what: &'static str) -> impl Fn(E) -> Error {
    move |error| Error {
        what,
        why: atomos_journal::said(&error),
    }
}

#[cfg(test)]
mod tests {
    use super::ClusterFile;

    #[test]
    fn each_file_is_named_after_the_authority_it_is_part_of() {
        let named: Vec<&str> = ClusterFile::ALL
            .into_iter()
            .map(ClusterFile::named)
            .collect();
        assert_eq!(
            named,
            [
                "server-ca",
                "server-ca",
                "client-ca",
                "client-ca",
                "request-header-ca",
                "request-header-ca",
                "etcd-peer-ca",
                "etcd-peer-ca",
                "etcd-server-ca",
                "etcd-server-ca",
                "service-account",
            ]
        );
    }
}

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
//!   verifies; an Ed25519 certificate is one browsers do not. Issued by
//!   `atomos-cryptography`'s one way of making a certificate (decision 0074),
//!   OpenSSL's beneath it (decision 0040).
//! - **The instance's domain, and nothing else** (name constraints): the root
//!   and the servers' intermediate may vouch for names under it alone, so that
//!   trusting the root is trusting it for this instance's names, and a key
//!   taken from the machine issues no name of anybody else's (Q-365). And
//!   no address at all: the root and every intermediate exclude every IPv4
//!   and IPv6 address (RFC 5280, 4.2.1.10), so that a certificate an
//!   intermediate's key taken from a machine signs for an address -- one a
//!   client asks a server by, the journal's receiver's, say -- verifies
//!   nowhere; and a leaf is issued for names alone. A server is asked by
//!   its name.
//! - **One intermediate below the root, none below an intermediate**
//!   (`pathLenConstraint` 1 and 0), and each intermediate for one purpose.
//! - **How long each lives**: [`ROOT_DAYS`] and [`INTERMEDIATE_DAYS`] (Q-162,
//!   Q-201), an intermediate never past its root.

use std::time::SystemTime;

use atomos_cryptography::Refused;
use atomos_cryptography::certificate::{self, Certificate, Issuer, Request, Role, Serial};
use atomos_cryptography::key::{Kind, PrivateKey};
use atomos_secret::{SecretBox, SecretString};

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
    certificate: Certificate,
    key: PrivateKey,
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
    /// vouch for, and never an address -- issued by this intermediate at
    /// `now`, until it ends: it is issued again at every start, as the
    /// intermediate is (Q-263). Its certificate is the chain a client is
    /// handed, the leaf first and this intermediate after it.
    ///
    /// # Errors
    ///
    /// [`Error`] if there is no name or one is an address, if this
    /// intermediate or its key do not read, or if the certificate cannot be
    /// made or signed.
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
        // Names alone: every address is excluded by the constraints above
        // it (see the module's documentation), and a leaf for one would
        // verify nowhere.
        if let Some(address) = names
            .iter()
            .find(|name| name.parse::<std::net::IpAddr>().is_ok())
        {
            return Err(Error {
                what: doing,
                why: format!(
                    "{address} is an address, which the instance's CA certifies for nobody: \
                     a server is asked by its name under the instance's domain"
                ),
            });
        }
        let issuer = Certificate::read_pem(self.certificate.as_bytes()).map_err(failed(reading))?;
        let issuing = PrivateKey::read_pem(self.key.expose_secret().as_bytes())
            .map_err(failed(reading_key))?;
        let from = seconds(now)? - SKEW;
        let key = key()?;
        let request = Request {
            subject: first,
            serial: Serial::Random,
            from,
            until: self.ends,
            role: Role::Leaf,
            purpose: Some(purpose.extended()),
            names,
            permitted: None,
        };
        let certificate =
            issued(&request, &key, Issuer::Authority(&issuer, &issuing)).map_err(failed(doing))?;
        Ok(Self {
            certificate: format!(
                "{}{}",
                certificate.pem().map_err(failed("writing a certificate"))?,
                self.certificate
            ),
            key: key.pem().map_err(failed("writing a certificate's key"))?,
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
    fn extended(self) -> certificate::Purpose {
        match self {
            Self::Serving => certificate::Purpose::Server,
            Self::Peering => certificate::Purpose::ServerAndClient,
            Self::Client => certificate::Purpose::Client,
        }
    }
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
        let request = Request {
            subject: &format!("atomos {instance} root"),
            serial: Serial::Random,
            from,
            until: from + ROOT_DAYS * DAY,
            role: Role::Authority { path_length: 1 },
            purpose: None,
            names: &[],
            permitted: Some(domain),
        };
        let certificate =
            issued(&request, &key, Issuer::Itself(&key)).map_err(failed("signing the root"))?;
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
            Certificate::read_pem(entry).map_err(failed("reading the root's certificate"))?;
        let key = PrivateKey::read_pem(entry).map_err(failed("reading the root's key"))?;
        if !certificate.certifies(&key) {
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
        let key = self.key.pem().map_err(failed("writing the root's key"))?;
        out.extend_from_slice(key.expose_secret().as_bytes());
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
        self.certificate
            .pem()
            .map_err(failed("writing the root's certificate"))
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
        let request = Request {
            subject: &format!("{name} {}", purpose.group()),
            serial: Serial::Random,
            from,
            until,
            role: Role::Authority { path_length: 0 },
            purpose: Some(purpose.extended()),
            names: &[],
            permitted: Some(&self.domain),
        };
        let certificate = issued(
            &request,
            &key,
            Issuer::Authority(&self.certificate, &self.key),
        )
        .map_err(failed("signing an intermediate"))?;
        Ok(Issued {
            certificate: certificate
                .pem()
                .map_err(failed("writing an intermediate"))?,
            key: key.pem().map_err(failed("writing an intermediate's key"))?,
            begins: from,
            ends: until,
        })
    }

    /// The instance's name, as the root's own carries it.
    fn named(&self) -> String {
        let name = self.certificate.subject_common_name().unwrap_or_default();
        name.strip_suffix(" root").unwrap_or(&name).to_owned()
    }

    /// When the root ends, in seconds since 1970: what the keyring's watch
    /// counts down to.
    ///
    /// # Errors
    ///
    /// [`Error`] where OpenSSL cannot read the certificate's end.
    pub fn ends(&self) -> Result<i64, Error> {
        self.certificate
            .not_after()
            .map_err(failed("reading the root's lifetime"))
    }
}

/// When the first certificate of `pem` ends, in seconds since 1970: what a
/// build reads of a machine's certificate it keeps beside the project's
/// keys, to issue it again before it does (roadmap M7.5).
///
/// # Errors
///
/// [`Error`] where `pem` holds no certificate OpenSSL reads.
pub fn ends_of(pem: &[u8]) -> Result<i64, Error> {
    Certificate::read_pem(pem)
        .map_err(failed("reading a certificate"))?
        .not_after()
        .map_err(failed("reading a certificate's lifetime"))
}

/// Whether `pem` is a root a client may take a server by alone, at `now`:
/// one certificate in PEM and nothing beside it -- no key, no second
/// certificate -- which signed itself, as only a root does, so that a
/// client trusting it alone completes the chain a server shows, and which
/// has begun and not ended. An intermediate, or a server's own
/// certificate, is refused: a client given it alone finds no root above
/// it.
///
/// # Errors
///
/// [`Error`] saying which of these `pem` is not.
pub fn a_root_alone(pem: &str, now: SystemTime) -> Result<(), Error> {
    const DOING: &str = "taking a root alone";
    let refused = |why: String| Error { what: DOING, why };
    let blocks = pem.matches("-----BEGIN ").count();
    if blocks != 1 || pem.matches("-----BEGIN CERTIFICATE-----").count() != 1 {
        return Err(refused(format!(
            "it holds {blocks} PEM block(s), not one certificate and nothing beside it"
        )));
    }
    let certificate =
        Certificate::read_pem(pem.as_bytes()).map_err(failed("reading a certificate"))?;
    if !certificate
        .signed_itself()
        .map_err(failed("checking a certificate's signature"))?
    {
        return Err(refused(
            "it did not sign itself: an intermediate, or a server's own certificate, above \
             which a client trusting it alone finds no root -- the root above it is the one"
                .to_owned(),
        ));
    }
    let now = seconds(now)?;
    let lifetime = failed("reading a certificate's lifetime");
    if certificate.not_before().map_err(&lifetime)? > now {
        return Err(refused("it has not begun".to_owned()));
    }
    if certificate.not_after().map_err(&lifetime)? < now {
        return Err(refused("it has ended".to_owned()));
    }
    Ok(())
}

/// A moment in seconds since 1970 as a certificate's times are written --
/// `Dec 19 10:00:00 2036 GMT` -- for a person to read.
#[must_use]
pub fn written(at: i64) -> String {
    certificate::written(at).unwrap_or_else(|_| format!("{at} seconds after 1970"))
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

/// A certificate for the public half of `key`, as `request` says, signed by
/// `issuer`: ECDSA over P-384 with SHA-384, the issuing key's scheme.
fn issued(
    request: &Request<'_>,
    key: &PrivateKey,
    issuer: Issuer<'_>,
) -> Result<Certificate, Refused> {
    certificate::issue(request, &key.public()?, issuer)
}

/// A P-384 key from the machine's randomness.
fn key() -> Result<PrivateKey, Error> {
    PrivateKey::generate(Kind::EcdsaP384).map_err(failed("making a key"))
}

/// What the cryptography could not do, while doing `what`.
fn failed(what: &'static str) -> impl Fn(Refused) -> Error {
    move |error| Error {
        what,
        why: error.to_string(),
    }
}

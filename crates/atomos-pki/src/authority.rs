// SPDX-License-Identifier: Apache-2.0

//! The project's CA (Q-485, roadmap M4.59): its root, which only the
//! administrators hold, and the intermediate each machine that issues is
//! given of its own -- and a router pair's authority (decision 0128) and a
//! cluster's (decision 0148), each a root of its own.
//!
//! **The root** ([`Root`]) is made once by a build and kept in the project's
//! vault alone, in a compartment of its own, `signing/ca_root` (Q-485: "one
//! trust root per project, offline in the vault with the administrators
//! ... the offline CA's key in a compartment of its own"; Q-489). No
//! machine's vault is made of a compartment, so no machine holds its key:
//! a machine is given its certificate, to trust, and nothing of it else.
//! It signs at a build -- the root's ceremony, on the administrator's
//! computer -- what the machines are given: each machine's issuing
//! intermediate, and the certificates machines ship their journals with.
//!
//! **A machine's issuing intermediate** ([`Root::issuing`], an [`Issued`]
//! read back by [`Issued::read`]) is what a machine that serves TLS issues
//! its servers' certificates from: its time server's NTS keys. Issued by
//! the root for that machine alone, named for it, held to the project's
//! domain, lasting the policy's ninety days and issued again by a build in
//! its last [`ISSUED_AGAIN_WITHIN`] days -- never shorter than a device's certificate
//! issued under it lasts (D-20261225-1325: 30 days). Kept in the
//! project's vault as [`issuing_entry`] and carried in that machine's vault
//! alone, where the keyring issues from it at every start. Whoever is root
//! on the machine can sign names of the domain until it ends, and no
//! longer -- never for the root's ten years, never another machine's
//! intermediate.
//!
//! What each certificate says is the [`crate::profile`]s' (decision 0346):
//! the root, an intermediate for one [`Usage`] and a leaf of it, each held
//! to the instance's domain (Q-365) -- the root and every intermediate
//! permit its subtree and exclude every address, a leaf is issued for names
//! under it alone, never an address -- and each made with the key and
//! lived for the days the cryptography policy says
//! ([`atomos_cryptography::policy::INTERNAL_CERTIFICATES`]): ECDSA over
//! P-384 with SHA-384 (Q-202), a root ten years (Q-162) and never past
//! 2035-12-31, an intermediate a year and never past its root. This module
//! holds the authorities' moments and their written form: what an entry or
//! a compartment of a vault holds, when each is issued, and from when. It
//! keeps nothing: the keys are the vault's, and the vault keeps them.

use std::time::SystemTime;

use atomos_cryptography::certificate::{self, Certificate, Issuer};
use atomos_cryptography::key::PrivateKey;
use atomos_cryptography::policy;
use atomos_cryptography::policy::keys::{Algorithm, KeyKind};
use atomos_namespace::{REVERSE_DOMAIN, ReverseDomainName};
use atomos_secret::{SecretBox, SecretString};

use crate::domain::ProjectDomain;
use crate::profile::{self, BACKDATING, DAY, Profile, Unissued, Usage};

/// What the vault entry of a machine's issuing intermediate begins with,
/// before the machine's name ([`issuing_entry`]). Every name beginning `ca_`
/// is the CA's, which no person puts in.
pub const ISSUING_ENTRY: &str = "ca_issuing_";

/// The vault entry the issuing intermediate of the machine `machine` is
/// kept as: in the project's vault, and in that machine's alone.
#[must_use]
pub fn issuing_entry(machine: &str) -> String {
    format!("{ISSUING_ENTRY}{machine}")
}

/// What the vault entry of a router pair's authority begins with, before
/// the pair's name (decision 0128): a root of its own, which its members'
/// certificates are issued from, and never the project's.
pub const PAIR_ENTRY: &str = "pair_";

/// How many days before a machine's issuing intermediate ends a build
/// issues it again: the policy's two months of its three
/// ([`policy::CertificateProfile::issuing_again_days`]), so that every
/// monthly build -- as a security update builds it -- issues another, and
/// a machine updated monthly never issues from one that has ended.
pub const ISSUED_AGAIN_WITHIN: i64 = policy::INTERNAL_CERTIFICATES.issuing_again_days;

/// How many days before a machine's issuing intermediate ends the keyring
/// that issues from it says it lags: a month after a build issued another
/// ([`ISSUED_AGAIN_WITHIN`]), which an update of the machine has not
/// delivered since -- said every day for the month before it ends, and
/// never on a machine whose updates come.
pub const LAGGING_WITHIN: i64 = 30;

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

/// An authority: the domain it vouches for, its certificate and its key.
/// What a [`Root`], a [`PairAuthority`] and an issuing intermediate each
/// are, apart by their types alone.
struct Authority {
    domain: ProjectDomain,
    certificate: Certificate,
    key: PrivateKey,
}

/// What an authority's entry is read as: the project's root or a router
/// pair's authority, each a root whose certificate signed itself, or a
/// machine's issuing intermediate, whose certificate the root signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reading {
    /// The project's root.
    Root,
    /// A router pair's authority.
    Pair,
    /// A machine's issuing intermediate.
    Issuing,
}

impl Reading {
    /// What reading it is, as an error says it; what reading its
    /// certificate and its key are.
    const fn said(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Root => (
                "reading the root from the vault",
                "reading the root's certificate",
                "reading the root's key",
            ),
            Self::Pair => (
                "reading a router pair's authority from the vault",
                "reading the pair's authority's certificate",
                "reading the pair's authority's key",
            ),
            Self::Issuing => (
                "reading the machine's issuing intermediate from the vault",
                "reading the issuing intermediate's certificate",
                "reading the issuing intermediate's key",
            ),
        }
    }
}

impl Authority {
    /// One made for `profile` -- the root's, or a pair's authority's -- for
    /// `domain`, its key of the register's `kind`, from `now` for its days
    /// and never past the policy's last day ([`profile::root_until`]).
    fn made(kind: KeyKind, name: &str, domain: &str, now: SystemTime) -> Result<Self, Error> {
        let domain = ProjectDomain::read(domain).map_err(|why| Error {
            what: "making the root",
            why: format!("{domain:?} is no domain: {why}"),
        })?;
        let from = seconds(now)? - BACKDATING;
        let key = profile::key(kind).map_err(unissued("making a key"))?;
        let certificate = profile::issue(
            &Profile::Root {
                domain: &domain,
                name,
            },
            &key.public()
                .map_err(failed("reading a key's public half"))?,
            Issuer::Itself(&key),
            from,
            profile::root_until(from),
        )
        .map_err(unissued("signing the root"))?;
        Ok(Self {
            domain,
            certificate,
            key,
        })
    }

    /// One as [`Authority::entry`] wrote it, read as `reading` says: a
    /// root's certificate signed by its own key, an intermediate's by
    /// another's.
    fn read(entry: &[u8], reading: Reading) -> Result<Self, Error> {
        let (doing, certificate, key) = reading.said();
        let unreadable = |why: &str| Error {
            what: doing,
            why: why.to_owned(),
        };
        let text = std::str::from_utf8(entry).map_err(|_| unreadable("it is not text"))?;
        let (first, _) = text
            .split_once('\n')
            .ok_or_else(|| unreadable("it is one line"))?;
        let domain = first
            .strip_prefix("domain ")
            .ok_or_else(|| unreadable("its first line names no domain"))?;
        let domain = ProjectDomain::read(domain).map_err(|why| {
            unreadable(&format!(
                "its first line names {domain:?}, no domain: {why}"
            ))
        })?;
        let certificate = Certificate::read_pem(entry).map_err(failed(certificate))?;
        let key = PrivateKey::read_pem(entry).map_err(failed(key))?;
        if !certificate.certifies(&key) {
            return Err(unreadable("its key is not its certificate's"));
        }
        let itself = certificate.signed_itself().map_err(failed(doing))?;
        match (reading, itself) {
            (Reading::Root | Reading::Pair, false) => Err(unreadable(
                "its certificate is not signed by its own key: an intermediate, never a root",
            )),
            (Reading::Issuing, true) => Err(unreadable(
                "its certificate is signed by its own key: a root, never an intermediate",
            )),
            _ => Ok(Self {
                domain,
                certificate,
                key,
            }),
        }
    }

    /// What a vault keeps of it: the domain on a line of its own, the
    /// certificate, and the key -- PKCS #8 in PEM.
    fn entry(&self) -> Result<SecretBox<Vec<u8>>, Error> {
        let mut out = format!("domain {}\n", self.domain).into_bytes();
        out.extend(self.certificate()?.into_bytes());
        let key = self
            .key
            .pem()
            .map_err(failed("writing an authority's key"))?;
        out.extend_from_slice(key.expose_secret().as_bytes());
        Ok(SecretBox::new(Box::new(out)))
    }

    fn certificate(&self) -> Result<String, Error> {
        self.certificate
            .pem()
            .map_err(failed("writing an authority's certificate"))
    }

    fn ends(&self) -> Result<i64, Error> {
        self.certificate
            .not_after()
            .map_err(failed("reading an authority's lifetime"))
    }

    /// The instance's name, as the root's own carries it.
    fn named(&self) -> String {
        let name = self.certificate.subject_common_name().unwrap_or_default();
        name.strip_suffix(" root").unwrap_or(&name).to_owned()
    }

    /// An intermediate for `usage`, called `name`, its key of the
    /// register's `kind`, issued now, lasting `lasts` seconds from an hour
    /// ago and never past this authority.
    fn intermediate(
        &self,
        name: &str,
        now: SystemTime,
        lasts: i64,
        (usage, kind): (Usage, KeyKind),
    ) -> Result<Issued, Error> {
        let from = seconds(now)? - BACKDATING;
        let ends = self.ends()?;
        let key = profile::key(kind).map_err(unissued("making a key"))?;
        let until = from.saturating_add(lasts).min(ends);
        let certificate = profile::issue(
            &Profile::Intermediate {
                domain: &self.domain,
                name,
                usage,
            },
            &key.public()
                .map_err(failed("reading a key's public half"))?,
            Issuer::Authority(&self.certificate, &self.key),
            from,
            until,
        )
        .map_err(unissued("signing an intermediate"))?;
        Ok(Issued {
            certificate: certificate
                .pem()
                .map_err(failed("writing an intermediate"))?,
            key: key.pem().map_err(failed("writing an intermediate's key"))?,
            begins: from,
            ends: until,
            domain: self.domain.clone(),
            usage,
        })
    }
}

/// The project's root: the domain it vouches for, its certificate and its
/// key. Kept in the project's vault alone, in its compartment
/// `signing/ca_root`, and read there by the command line alone:
/// the keyring of a machine has no way to it, as no machine's vault holds
/// it.
pub struct Root {
    authority: Authority,
}

impl std::fmt::Debug for Root {
    /// Without the key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Root")
            .field("domain", &self.authority.domain)
            .finish_non_exhaustive()
    }
}

impl Root {
    /// A root nobody has seen before, for the instance `instance` and its
    /// `domain`, valid from `now` for its days and never past the policy's
    /// last day ([`profile::root_until`]).
    ///
    /// # Errors
    ///
    /// [`Error`] if `domain` is no host's name, the key cannot be made --
    /// the machine's randomness -- or the certificate cannot be signed.
    pub fn made(instance: &str, domain: &str, now: SystemTime) -> Result<Self, Error> {
        Authority::made(
            KeyKind::InternalRoot,
            &format!("atomos {instance} root"),
            domain,
            now,
        )
        .map(|authority| Self { authority })
    }

    /// The root as [`Root::entry`] wrote it.
    ///
    /// # Errors
    ///
    /// [`Error`] for an entry that does not begin with the domain, holds no
    /// certificate or no key, a key that is not the certificate's, or a
    /// certificate its own key did not sign.
    pub fn read(entry: &[u8]) -> Result<Self, Error> {
        Authority::read(entry, Reading::Root).map(|authority| Self { authority })
    }

    /// What the project's vault keeps of it, in its compartment: the domain
    /// on a line of its own, the certificate, and the key -- PKCS #8 in
    /// PEM.
    ///
    /// # Errors
    ///
    /// [`Error`] where OpenSSL cannot write either.
    pub fn entry(&self) -> Result<SecretBox<Vec<u8>>, Error> {
        self.authority.entry()
    }

    /// The domain it vouches for names under.
    #[must_use]
    pub fn domain(&self) -> &str {
        self.authority.domain.as_str()
    }

    /// The certificate, in PEM: what the devices that are to trust it trust.
    ///
    /// # Errors
    ///
    /// [`Error`] where OpenSSL cannot write it.
    pub fn certificate(&self) -> Result<String, Error> {
        self.authority.certificate()
    }

    /// The issuing intermediate of the machine `machine` (Q-485: "several
    /// issuing CA servers, each with ... an intermediate of its own"),
    /// issued now -- at a build, the root's ceremony -- for names under
    /// the domain, to serve them, from an hour ago for the policy's ninety
    /// days (`issuing_days` of [`policy::INTERNAL_CERTIFICATES`]), or until
    /// the root ends, where that is sooner. What the machine's keyring
    /// issues its servers' certificates from ([`Issued::server`]). Named as
    /// the instance's servers' intermediate, never by the machine: a
    /// machine's name may take the 63 bytes of a DNS label, and a common
    /// name holds 64 (RFC 5280, ub-common-name); the vault's entry names the
    /// machine ([`issuing_entry`]), and every leaf it issues the machine's
    /// own names.
    ///
    /// # Errors
    ///
    /// [`Error`] if its key cannot be made or it cannot be signed.
    pub fn issuing(&self, now: SystemTime) -> Result<Issued, Error> {
        let name = format!("{} {}", self.authority.named(), Usage::Serving.group());
        self.authority.intermediate(
            &name,
            now,
            ISSUING,
            (Usage::Serving, KeyKind::IssuingIntermediate),
        )
    }

    /// The clients' intermediate, issued now: for machines under the domain
    /// to prove who they are to a receiver that asks -- the telemetry
    /// receiver the journal is shipped to (roadmap M7.5) -- from an hour
    /// ago for the policy's days, or until the root ends, where that is
    /// sooner. An intermediate of its own, so that a receiver that trusts
    /// it for clients trusts no server's certificate as a client's, and the
    /// reverse.
    ///
    /// # Errors
    ///
    /// As [`Self::issuing`].
    pub fn clients(&self, now: SystemTime) -> Result<Issued, Error> {
        let name = format!("{} {}", self.authority.named(), Usage::Client.group());
        self.authority.intermediate(
            &name,
            now,
            INTERMEDIATE,
            (Usage::Client, KeyKind::Intermediate),
        )
    }

    /// When the root ends, in seconds since 1970.
    ///
    /// # Errors
    ///
    /// [`Error`] where OpenSSL cannot read the certificate's end.
    pub fn ends(&self) -> Result<i64, Error> {
        self.authority.ends()
    }
}

/// A router pair's authority (decision 0128): a root of its own, which no
/// other machine's certificate chains to -- Kea takes any certificate of its
/// trust anchor's and checks no name -- carried in both members' vaults,
/// from which each member's keyring issues its certificate for the pair's
/// DHCP failover.
pub struct PairAuthority {
    authority: Authority,
}

impl std::fmt::Debug for PairAuthority {
    /// Without the key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PairAuthority")
            .field("domain", &self.authority.domain)
            .finish_non_exhaustive()
    }
}

impl PairAuthority {
    /// An authority nobody has seen before, for the pair `pair` of the
    /// instance `instance` and its `domain`, valid from `now` as a root is.
    ///
    /// # Errors
    ///
    /// As [`Root::made`].
    pub fn made(instance: &str, pair: &str, domain: &str, now: SystemTime) -> Result<Self, Error> {
        Authority::made(
            KeyKind::PairAuthority,
            &format!("atomos {instance} pair {pair} root"),
            domain,
            now,
        )
        .map(|authority| Self { authority })
    }

    /// The authority as [`PairAuthority::entry`] wrote it into the vault.
    ///
    /// # Errors
    ///
    /// As [`Root::read`].
    pub fn read(entry: &[u8]) -> Result<Self, Error> {
        Authority::read(entry, Reading::Pair).map(|authority| Self { authority })
    }

    /// What the vault keeps of it, as [`Root::entry`] says of the root.
    ///
    /// # Errors
    ///
    /// As [`Root::entry`].
    pub fn entry(&self) -> Result<SecretBox<Vec<u8>>, Error> {
        self.authority.entry()
    }

    /// The certificate, in PEM: what each member's partner's must chain to.
    ///
    /// # Errors
    ///
    /// As [`Root::certificate`].
    pub fn certificate(&self) -> Result<String, Error> {
        self.authority.certificate()
    }

    /// The pair's peers' intermediate, issued now, for the members'
    /// certificates that serve and ask their partner alike, lasting `lasts`
    /// seconds from an hour ago -- the keyring's periods (Q-266) -- and
    /// never past the authority.
    ///
    /// # Errors
    ///
    /// As [`Root::issuing`].
    pub fn peers_lasting(&self, now: SystemTime, lasts: i64) -> Result<Issued, Error> {
        let name = format!("{} {}", self.authority.named(), Usage::Peering.group());
        self.authority
            .intermediate(&name, now, lasts, (Usage::Peering, KeyKind::Intermediate))
    }

    /// When the authority ends, in seconds since 1970.
    ///
    /// # Errors
    ///
    /// As [`Root::ends`].
    pub fn ends(&self) -> Result<i64, Error> {
        self.authority.ends()
    }
}

/// An intermediate an authority issued, or a leaf an intermediate issued:
/// its certificate, which anybody may have, and its key, which only the
/// machine or the unit it is given to; with the domain it vouches for names
/// under, and what it is for.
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
    /// A machine's issuing intermediate as [`Issued::entry`] wrote it into
    /// its vault ([`Root::issuing`]): an intermediate to serve with, and
    /// never a root.
    ///
    /// # Errors
    ///
    /// [`Error`] for an entry that does not begin with the domain, holds no
    /// certificate or no key, a key that is not the certificate's, or a
    /// certificate its own key signed -- a root.
    pub fn read(entry: &[u8]) -> Result<Self, Error> {
        let (doing, _, _) = Reading::Issuing.said();
        let authority = Authority::read(entry, Reading::Issuing)?;
        Ok(Self {
            certificate: authority.certificate()?,
            key: authority
                .key
                .pem()
                .map_err(failed("writing an intermediate's key"))?,
            begins: authority.certificate.not_before().map_err(failed(doing))?,
            ends: authority.ends()?,
            domain: authority.domain,
            usage: Usage::Serving,
        })
    }

    /// What a vault keeps of it: the domain on a line of its own, the
    /// certificate, and the key -- as [`Root::entry`] writes the root's.
    #[must_use]
    pub fn entry(&self) -> SecretBox<Vec<u8>> {
        let mut out = format!("domain {}\n", self.domain).into_bytes();
        out.extend_from_slice(self.certificate.as_bytes());
        out.extend_from_slice(self.key.expose_secret().as_bytes());
        SecretBox::new(Box::new(out))
    }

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
    /// `now`, lasting `lasts` seconds from an hour before and never past
    /// this intermediate: it is issued again at every start (Q-263). Its
    /// certificate is the chain a client is handed, the leaf first and this
    /// intermediate after it.
    ///
    /// # Errors
    ///
    /// [`Error`] if there is no name or one is an address, if this
    /// intermediate or its key do not read, or if the certificate cannot be
    /// made or signed.
    pub fn server(&self, names: &[&str], now: SystemTime, lasts: i64) -> Result<Self, Error> {
        self.leaf(names, now, lasts, Usage::Serving)
    }

    /// A certificate for one member of a router pair (decision 0128), under
    /// `names`: as [`Self::server`]'s, issued by a pair's peers'
    /// intermediate ([`PairAuthority::peers_lasting`]) until it ends, and
    /// good for both ends of a connection -- a member's DHCP server answers
    /// its partner's, and asks it, with the one certificate.
    ///
    /// # Errors
    ///
    /// As [`Self::server`].
    pub fn peer(&self, names: &[&str], now: SystemTime) -> Result<Self, Error> {
        self.leaf(names, now, i64::MAX, Usage::Peering)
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
        self.leaf(&[name], now, i64::MAX, Usage::Client)
    }

    /// A leaf for `names`, used as `usage` says -- this intermediate's --
    /// issued by this intermediate at `now`, lasting `lasts` seconds from an
    /// hour before and never past this intermediate.
    fn leaf(
        &self,
        names: &[&str],
        now: SystemTime,
        lasts: i64,
        usage: Usage,
    ) -> Result<Self, Error> {
        let (doing, reading, reading_key) = said(usage);
        let issuer = Certificate::read_pem(self.certificate.as_bytes()).map_err(failed(reading))?;
        let issuing = PrivateKey::read_pem(self.key.expose_secret().as_bytes())
            .map_err(failed(reading_key))?;
        let from = seconds(now)? - BACKDATING;
        let until = from.saturating_add(lasts).min(self.ends);
        let kind = match usage {
            Usage::Serving => KeyKind::ServerCertificate,
            Usage::Peering => KeyKind::PairMember,
            Usage::Client => KeyKind::TelemetryClient,
        };
        let key = profile::key(kind).map_err(unissued("making a key"))?;
        let certificate = profile::issue(
            &Profile::Leaf {
                domain: &self.domain,
                usage,
                names,
            },
            &key.public()
                .map_err(failed("reading a key's public half"))?,
            Issuer::Authority(&issuer, &issuing),
            from,
            until,
        )
        .map_err(unissued(doing))?;
        Ok(Self {
            certificate: format!(
                "{}{}",
                certificate.pem().map_err(failed("writing a certificate"))?,
                self.certificate
            ),
            key: key.pem().map_err(failed("writing a certificate's key"))?,
            begins: from,
            ends: until,
            domain: self.domain.clone(),
            usage,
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

/// The service accounts' key, in SEC 1's form (`EC PRIVATE KEY`), held as a
/// secret: the API server reads the public half of its service accounts'
/// key from the private key's file, and its reader takes an EC key in
/// SEC 1's form alone, never PKCS #8's -- k3s's own is RSA, where both
/// pass (measured: "data does not contain any valid RSA or ECDSA public
/// keys", decision 0148).
fn service_key(key: &PrivateKey) -> Result<SecretString, Error> {
    key.sec1_pem()
        .map_err(failed("writing the service accounts' key"))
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
            let key = profile::key(KeyKind::ClusterAuthority).map_err(unissued("making a key"))?;
            let certificate = profile::issue(
                &Profile::ClusterAuthority {
                    name: &format!("atomos {site} {}", certificate_file.named()),
                },
                &key.public()
                    .map_err(failed("reading a key's public half"))?,
                Issuer::Itself(&key),
                from,
                until: from + ROOT_DAYS * DAY,
                role: Role::AuthorityAndSigner { path_length: 0 },
                purpose: None,
                names: &[],
                permitted: None,
            };
            let certificate = issued(&request, &key, Issuer::Itself(&key))
                .map_err(failed("signing a cluster's authority"))?
                .pem()
                .map_err(failed("writing a cluster's authority"))?;
            files.push((certificate_file, SecretString::from(certificate)));
            let written = key.pem().map_err(failed("writing an authority's key"))?;
            files.push((key_file, written));
        }
        let service =
            PrivateKey::made(KeyKind::ClusterServiceAccount).map_err(failed("making a key"))?;
        files.push((ClusterFile::ServiceKey, service_key(&service)?));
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
            != Some(
                hex::encode(atomos_cryptography::digest::shared(
                    atomos_cryptography::digest::Shared::K3sJoinToken,
                    servers.as_bytes(),
                ))
                .as_str(),
            )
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
        self.held(ClusterFile::ServerCertificate)
    }

    /// A certificate of the clients' authority for the program `program`
    /// of atomos's as a user of the cluster's API server -- its common
    /// name, which Kubernetes takes for the user's name, is the program's
    /// name in atomos's own namespace (decision 0319), and no group -- issued
    /// at `now` for [`INTERMEDIATE_DAYS`], k3s's own clients' span, and a
    /// key of its own: what a program of the member's asks the API server
    /// with in a name of its own, which the cluster's roles grant what it
    /// may do, through the one Kubernetes client (decision 0389). A name
    /// in atomos's namespace is one no user Kubernetes or k3s binds a role
    /// to is ever called, so that no certificate it issues asks with
    /// another's rights. In PEM, the certificate and the key after it, as
    /// a client presents them.
    ///
    /// # Errors
    ///
    /// [`Error`] if `program` is a name a standard defines rather than one
    /// within atomos's namespace, if the clients' authority or its key do
    /// not read, or if a key cannot be made or the certificate signed.
    pub fn user(&self, program: ReverseDomainName, now: SystemTime) -> Result<SecretString, Error> {
        const ISSUING: &str = "issuing a user's certificate of the cluster's";
        let user = program.word();
        if !atomos_namespace::is_within(user, REVERSE_DOMAIN) {
            return Err(Error {
                what: ISSUING,
                why: format!(
                    "{user} is a standard's name: a user of the cluster's is a program of \
                     atomos's, named within {REVERSE_DOMAIN}"
                ),
            });
        }
        let issuer = Certificate::read_pem(self.held(ClusterFile::ClientCertificate).as_bytes())
            .map_err(failed("reading the cluster's clients' authority"))?;
        let issuing = PrivateKey::read_pem(self.held(ClusterFile::ClientKey).as_bytes()).map_err(
            failed("reading the key of the cluster's clients' authority"),
        )?;
        let from = seconds(now)? - BACKDATING;
        let key = profile::key(KeyKind::ClusterUser).map_err(unissued("making a key"))?;
        let until = from.saturating_add(
            policy::INTERNAL_CERTIFICATES
                .intermediate_days
                .saturating_mul(DAY),
        );
        let certificate = profile::issue(
            &Profile::ClusterUser { name: user },
            &key.public()
                .map_err(failed("reading a key's public half"))?,
            Issuer::Authority(&issuer, &issuing),
            from,
            until: from + INTERMEDIATE_DAYS * DAY,
            role: Role::Leaf,
            purpose: Some(certificate::Purpose::Client),
            names: &[],
            permitted: None,
        };
        let certificate = issued(&request, &key, Issuer::Authority(&issuer, &issuing))
            .map_err(failed(ISSUING))?
            .pem()
            .map_err(failed(ISSUING))?;
        let key = key.pem().map_err(failed(ISSUING))?;
        Ok(SecretString::from(format!(
            "{certificate}{}",
            key.expose_secret()
        )))
    }

    /// What the entry holds of `file`: every file is in it, as
    /// [`Cluster::read`] and [`Cluster::made`] hold.
    fn held(&self, file: ClusterFile) -> &str {
        self.files
            .iter()
            .find(|(held, _)| *held == file)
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
            Certificate::read_pem(contents.as_bytes()).map_err(|_| wrong("is no certificate"))?;
        if !certificate.signed_itself().unwrap_or(false) {
            return Err(wrong("is not signed by its own key"));
        }
        return Ok(());
    }
    let key = PrivateKey::read_pem(contents.as_bytes()).map_err(|_| wrong("is no key"))?;
    if key.kind().map(Algorithm::Key) != KeyKind::ClusterAuthority.algorithm() {
        return Err(wrong("is no key of the algorithm a cluster's keys are"));
    }
    let Some(certified) = file.certified_by() else {
        return Ok(());
    };
    let certificate = files
        .iter()
        .find(|(held, _)| *held == certified)
        .and_then(|(_, pem)| Certificate::read_pem(pem.as_bytes()).ok())
        .ok_or_else(|| wrong("has no certificate beside it"))?;
    if !certificate.certifies(&key) {
        return Err(wrong("is not its certificate's key"));
    }
    Ok(())
}

/// How many bytes of randomness a cluster's token's password is.
pub const TOKEN_BYTES: usize = atomos_secret::KEY;

/// A new token for the cluster whose servers' authority's certificate is
/// `servers` ([`Cluster::token`]).
fn token(servers: &str) -> Result<SecretString, Error> {
    let digest = atomos_cryptography::digest::shared(
        atomos_cryptography::digest::Shared::K3sJoinToken,
        servers.as_bytes(),
    );
    let secret = atomos_cryptography::random::key(KeyKind::ClusterToken)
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
    Certificate::read_pem(pem)
        .map_err(failed("reading a certificate"))?
        .not_after()
        .map_err(failed("reading a certificate's lifetime"))
}

/// Whether the first certificate of `pem` was issued by the first of
/// `root`'s: what a build reads of a machine's issuing intermediate kept
/// beside the project's keys, to issue it again under a root made anew
/// since (roadmap M4.59).
///
/// # Errors
///
/// [`Error`] where either holds no certificate OpenSSL reads.
pub fn issued_by(pem: &[u8], root: &[u8]) -> Result<bool, Error> {
    let read = |pem: &[u8]| Certificate::read_pem(pem).map_err(failed("reading a certificate"));
    read(pem)?
        .signed_by(&read(root)?)
        .map_err(failed("reading who issued a certificate"))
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

/// How long an intermediate lives, in seconds: the policy's days, and never
/// past its root.
const INTERMEDIATE: i64 = policy::INTERNAL_CERTIFICATES.intermediate_days * DAY;

/// How long a machine's issuing intermediate lives, in seconds: the
/// policy's days for it (Q-485, roadmap M4.59), and never past its root.
const ISSUING: i64 = policy::INTERNAL_CERTIFICATES.issuing_days * DAY;

/// What a profile refused, while doing `what`.
fn unissued(what: &'static str) -> impl Fn(Unissued) -> Error {
    move |refusal| Error {
        what,
        why: atomos_error::said(&refusal),
    }
}

/// What the cryptography could not do, while doing `what`.
fn failed<E: std::error::Error>(what: &'static str) -> impl Fn(E) -> Error {
    move |error| Error {
        what,
        why: atomos_error::said(&error),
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

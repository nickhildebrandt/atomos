// SPDX-License-Identifier: Apache-2.0

//! The one check of revocation (decision 0415 item 5): every chain a TLS
//! handshake of atomos's verifies -- a [`super::Client`]'s, an
//! [`super::NtsClient`]'s, the client certificate a
//! [`super::Server::presenting_and_asking`] asks for -- is described here,
//! in OpenSSL's verification callback, once OpenSSL has found it valid, and
//! asked of the program's [`Revocation`] source; and a key without a chain
//! -- a [`super::Pinned`] client's machine, a [`super::Receiver`]'s
//! administrator -- of the same source's register standing
//! ([`Revocation::standing_of`]). A chain verified outside a handshake --
//! [`crate::certificate::verify`], and every verifier over it, atomos-pki's
//! and a content signature's -- takes a [`Checked`] as a constructor does
//! and is judged by the same function, once OpenSSL has found it valid
//! (`judged_chain`): no chain atomos verifies forgets the list.
//!
//! **Where the answers come from.** Not from here: this crate holds no
//! list, reads no file and watches no directory. A program makes its source
//! once, in its `main` -- the machine's, `atomos_revocation`'s, which reads
//! the machine's revocation list and the register's table of standing --
//! and hands it to every constructor that verifies a peer as
//! [`Checked::By`]. Where nothing can be checked, the constructor is handed
//! [`Checked::Not`] with its reason, one of a closed list ([`Unchecked`]);
//! there is no default (the coordinator's ruling of 2026-12-30, which turned
//! the edge between the two crates round so that the cryptography crate
//! links nothing it does not choose cryptography by).
//!
//! **What a chain is asked by** ([`Description`]). Each certificate by the
//! hashes the list and the table hold, computed here by [`crate::digest`]
//! over OpenSSL (decision 0261): its `SubjectPublicKeyInfo`'s
//! ([`crate::digest::Standard::SpkiPin`]), its issuer and serial's and its
//! subject and key's for OneCRL; the peer's own certificate besides by its
//! key in Mozilla's CRLite -- its issuer's key and its serial -- and the
//! Certificate Transparency timestamps it embeds, read by OpenSSL. The root
//! it ends at is the source's to tell apart: the project's, an
//! organisation's, the public web's.
//!
//! **What a verdict does.** Revoked: the handshake ends, OpenSSL's result
//! is `X509_V_ERR_CERT_REVOKED`, the peer hears TLS's `certificate_revoked`
//! alert, and the error names the certificate, who said so and as of which
//! moment ([`super::Error::Revoked`]). A chain OpenSSL found valid that
//! cannot be described is refused too ([`super::Error::Unjudged`]): nothing
//! passes unjudged. Anything else rides on the connection
//! ([`super::Stream::revocation`]): not revoked as of a moment, or not
//! known and why -- said, never refused: a late list or a stale standing
//! is said by the [`Judgement`] that rests on it ([`Late`]), and is still
//! right about what it holds ("detect and warn", D-20261223-0423-2;
//! decision 0379 item 8).
//!
//! **What a judgement costs.** The source answers from what it holds: it
//! reads no file and waits for no lock held while a file is read (the
//! source's own contract, [`Revocation`]). What the callback adds is the
//! chain's description: two digests and a few short buffers for each
//! certificate, and the peer's timestamps -- what is kept to judge the
//! connection again ([`super::Stream::judged_again`]); the peer's name is
//! made only where it is refused.
//!
//! **Not checked here**, each by its type: [`super::Device`], a device of
//! the local network taken by the key a person confirmed (decision 0224),
//! whose certificate no authority issued and no list can name; the
//! checker's own handshake (`tls::audit`), which asks a server what it
//! still takes and verifies nothing; and a server that asks no client for a
//! certificate, which has no chain to judge.

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use atomos_openssl::error::ErrorStack;
use atomos_openssl::stack::{Stack, StackRef};
use atomos_openssl::x509::{X509, X509Ref, X509StoreContextRef, X509VerifyResult};

use crate::digest::{self, Hashing, Shared, Standard};

/// A SHA-256, as the list and the table hold one.
pub type Digest = [u8; 32];

/// A moment, in milliseconds since the Unix epoch: a signed moment of
/// Mozilla's (Remote Settings' `last_modified`), a Certificate Transparency
/// timestamp, the last register state that reached the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Moment(pub u64);

impl Moment {
    /// `time` as the list's and the table's moments count it: milliseconds
    /// since 1970, nought before it.
    #[must_use]
    pub fn at(time: SystemTime) -> Self {
        let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
        Self(u64::try_from(since.as_millis()).unwrap_or(u64::MAX))
    }
}

/// Who answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// Mozilla's CRLite filters: a server certificate.
    Crlite,
    /// Mozilla's OneCRL: an intermediate, or a key by its subject.
    OneCrl,
    /// The project's admission register, by its table of standing.
    Register,
}

impl Source {
    /// Who said it, as an error and a message name it.
    #[must_use]
    pub const fn said(self) -> &'static str {
        match self {
            Self::Crlite => "Mozilla's CRLite",
            Self::OneCrl => "Mozilla's OneCRL",
            Self::Register => "the project's admission register",
        }
    }
}

/// Why a verdict is not known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// The leaf carries no Certificate Transparency timestamp, which
    /// CRLite asks by.
    NoTimestamp,
    /// No timestamp of the leaf lies in what the filters have read of its
    /// logs: a certificate newer than the list, or of a log it does not
    /// read.
    NotCovered,
    /// The leaf's issuer is in no filter: an issuer outside the root
    /// program's revocation data.
    NotEnrolled,
    /// The chain ends at an organisation's root, whose revocation lists
    /// are not configured (decision 0415 item 8).
    PrivateAnchor,
    /// The part the chain is asked of is not on the machine: no list, or
    /// no table of standing.
    NoList,
    /// The list is on the machine, but a read of it where it lies failed
    /// -- the system's answer, said by the source --, so that it answered
    /// nothing.
    Unreadable,
    /// The chain ends at a cluster's own authority, the vault's, which
    /// k3s's and etcd's certificates end at: the register is not asked of
    /// it yet (03-clientstanding brings that), and no list names it.
    ClusterAuthority,
    /// The chain ends at a private authority, named: a server's own or one
    /// the project names for it, which no list names and the register
    /// does not hold -- not checked for withdrawal.
    PrivateAuthority {
        /// Whose authority it is.
        name: &'static str,
    },
}

impl Reason {
    /// Why not known, as a connection's verdict says it.
    #[must_use]
    pub const fn said(self) -> &'static str {
        match self {
            Self::NoTimestamp => "the certificate carries no Certificate Transparency timestamp",
            Self::NotCovered => {
                "the certificate is newer than the list, or of a log it does not read"
            }
            Self::NotEnrolled => "the certificate's issuer is in no filter of the list",
            Self::PrivateAnchor => {
                "the chain ends at an organisation's root, whose revocation lists are not configured"
            }
            Self::NoList => "the list or the table of standing is not on the machine",
            Self::Unreadable => "the list could not be read where it lies",
            Self::ClusterAuthority => {
                "a cluster's own authority: its chain, name and term are judged, the register is \
                 not asked yet (03-clientstanding)"
            }
            Self::PrivateAuthority { .. } => "a private authority, not checked for withdrawal",
        }
    }
}

/// What a chain is, by its certificates' revocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// A certificate of the chain is revoked -- by the register, it is not
    /// held admitted and unlocked -- as the source said at its moment.
    Revoked {
        /// Who said so.
        source: Source,
        /// The moment of what said so.
        as_of: Moment,
    },
    /// No certificate of the chain is revoked, as of the source's moment.
    NotRevoked {
        /// Who answered.
        source: Source,
        /// The moment of the answer.
        as_of: Moment,
    },
    /// Not known.
    Unknown {
        /// Why.
        reason: Reason,
    },
}

/// Which clock a judgement rests on is late: never a refusal, said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Late {
    /// The list: its filters' signed moment more than 36 hours before now
    /// (decision 0415 item 7).
    List {
        /// The list's moment.
        as_of: Moment,
    },
    /// The register's standing: no connected table for more than fifteen
    /// minutes (decision 0379 item 8).
    Standing {
        /// The last connected table's moment.
        as_of: Moment,
    },
}

/// A peer's verdict, and whether the part it rests on is late.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Judgement {
    /// Revoked, not revoked as of a moment, or not known and why.
    pub verdict: Verdict,
    /// The clock that is late, where one is: the list's for a chain of the
    /// public web, the standing's for one of the project's.
    pub late: Option<Late>,
}

/// A certificate of a chain, by the hashes it is asked by (each SHA-256).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Certificate {
    /// Of its DER `SubjectPublicKeyInfo`: what the register's standing holds.
    pub subject_key: Digest,
    /// Of its issuer's DER Name followed by its serial's octets: OneCRL's
    /// entry by issuer and serial.
    pub issuer_serial: Digest,
    /// Of its subject's DER Name followed by the SHA-256 of its DER
    /// `SubjectPublicKeyInfo`: OneCRL's entry by subject and key.
    pub subject_and_key: Digest,
}

/// A verified chain, as a [`Revocation`] source asks it: each certificate
/// by its hashes, the peer's own first and the root it ends at last, and
/// the peer's own besides by its key in CRLite and the timestamps it
/// embeds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Description {
    /// Each certificate, the peer's own first, the root last; never none.
    certificates: Vec<Certificate>,
    /// The root's key digest.
    root: Digest,
    /// The peer's issuer's key digest.
    issuer: Digest,
    /// The peer's key in CRLite ([`Shared::CrliteKey`]).
    crlite_key: Digest,
    /// The peer's serial's content octets.
    serial: Vec<u8>,
    /// The Certificate Transparency timestamps it embeds: each log and the
    /// moment it gave, in milliseconds.
    timestamps: Vec<(Digest, u64)>,
}

impl Description {
    /// The chain OpenSSL built, `chain`, the peer's own certificate first
    /// and its root last.
    pub(crate) fn of(chain: &StackRef<X509>) -> Result<Self, ErrorStack> {
        let certificates = chain.iter().map(described).collect::<Result<Vec<_>, _>>()?;
        let leaf = chain.iter().next().ok_or_else(ErrorStack::get)?;
        let mine = certificates.first().ok_or_else(ErrorStack::get)?;
        // A peer's certificate is issued by the next of the chain; one
        // alone is its own issuer.
        let issuer = certificates.get(1).unwrap_or(mine).subject_key;
        let root = certificates.last().unwrap_or(mine).subject_key;
        let serial = crate::certificate::serial_octets(leaf)?;
        let mut crlite_key = Hashing::shared(Shared::CrliteKey);
        crlite_key.update(&issuer);
        crlite_key.update(&serial);
        let timestamps = leaf
            .signed_certificate_timestamps()
            .map_or_else(Vec::new, |timestamps| {
                timestamps
                    .iter()
                    .filter(|timestamp| timestamp.is_v1())
                    .filter_map(|timestamp| {
                        let log = Digest::try_from(timestamp.log_id()).ok()?;
                        Some((log, timestamp.timestamp()))
                    })
                    .collect()
            });
        Ok(Self {
            root,
            issuer,
            crlite_key: crlite_key.finish(),
            serial,
            timestamps,
            certificates,
        })
    }

    /// The chain a server presents, `pem` -- its own certificate first,
    /// then those above it --, described as a peer's verification describes
    /// it: what a server asks of its own chain (decision 0415 item 5, the
    /// coordinator's ruling of 2026-12-29 19:15). A chain one of `roots`
    /// issued is completed by that root, as a peer's verification finds it;
    /// any other ends at the last certificate it holds.
    ///
    /// # Errors
    ///
    /// [`super::Error::Unmade`] where `pem` holds no certificate, or
    /// OpenSSL cannot read or describe one.
    pub fn presented(pem: &[u8], roots: &Roots) -> Result<Self, super::Error> {
        let presented = X509::stack_from_pem(pem).map_err(super::unmade)?;
        let mut chain = Stack::new().map_err(super::unmade)?;
        let last = presented.last().cloned();
        for certificate in presented {
            chain.push(certificate).map_err(super::unmade)?;
        }
        if let Some(root) = last
            .map(|last| roots.above(&last))
            .transpose()
            .map_err(super::unmade)?
            .flatten()
        {
            chain.push(root).map_err(super::unmade)?;
        }
        Self::of(&chain).map_err(super::unmade)
    }

    /// Each certificate, the peer's own first, the root last.
    #[must_use]
    pub fn certificates(&self) -> &[Certificate] {
        &self.certificates
    }

    /// The key digest of the root the chain ends at: what tells a chain to
    /// the project's root, or an organisation's, from one of the public
    /// web's.
    #[must_use]
    pub const fn root(&self) -> &Digest {
        &self.root
    }

    /// The key digest of the peer's issuer: the next of the chain, or the
    /// peer itself where it stands alone.
    #[must_use]
    pub const fn issuer(&self) -> &Digest {
        &self.issuer
    }

    /// The peer's key in Mozilla's CRLite: the SHA-256 of its issuer's key
    /// digest and then its serial's content octets.
    #[must_use]
    pub const fn crlite_key(&self) -> &Digest {
        &self.crlite_key
    }

    /// The peer's serial's content octets, big-endian, as DER holds them.
    #[must_use]
    pub fn serial(&self) -> &[u8] {
        &self.serial
    }

    /// The Certificate Transparency timestamps (RFC 6962, version 1) the
    /// peer's certificate embeds: each log's identifier and the moment it
    /// gave, in milliseconds since the Unix epoch.
    #[must_use]
    pub fn timestamps(&self) -> &[(Digest, u64)] {
        &self.timestamps
    }
}

/// Roots a source tells chains apart by -- the project's, as the machine
/// keeps them --, each by its key digest; and what a chain a server
/// presents without its root is completed by ([`Description::presented`]).
#[derive(Clone, Default)]
pub struct Roots {
    /// Each root's `SubjectPublicKeyInfo` digest.
    keys: Vec<Digest>,
    /// The roots themselves.
    certificates: Vec<X509>,
}

impl fmt::Debug for Roots {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_list()
            .entries(self.keys.iter().map(atomos_hexadecimal::encode))
            .finish()
    }
}

impl Roots {
    /// The roots `pem` holds, any number of certificates.
    ///
    /// # Errors
    ///
    /// [`super::Error::Unmade`] where OpenSSL cannot read a root or its
    /// key, and [`super::Error::Rootless`] where `pem` holds no certificate:
    /// a file of roots that names none is a broken file, not an empty set.
    pub fn read(pem: &[u8]) -> Result<Self, super::Error> {
        let certificates = X509::stack_from_pem(pem).map_err(super::unmade)?;
        if certificates.is_empty() {
            return Err(super::Error::Rootless);
        }
        let keys = certificates
            .iter()
            .map(|root| subject_key(root))
            .collect::<Result<_, _>>()
            .map_err(super::unmade)?;
        Ok(Self { keys, certificates })
    }

    /// Whether a root of these has the key digest `key`.
    #[must_use]
    pub fn holds(&self, key: &Digest) -> bool {
        self.keys.contains(key)
    }

    /// The root of these that issued `certificate`, where one did and it is
    /// not that root itself.
    fn above(&self, certificate: &X509Ref) -> Result<Option<X509>, ErrorStack> {
        let key = subject_key(certificate)?;
        for (root, root_key) in self.certificates.iter().zip(&self.keys) {
            if *root_key != key && certificate.verify(&*root.public_key()?).unwrap_or(false) {
                return Ok(Some(root.clone()));
            }
        }
        Ok(None)
    }
}

/// What a program's every verified chain and key is asked of: the
/// machine's revocation list and the register's table of standing, as
/// `atomos_revocation` reads them, or a test's own source.
///
/// A source answers from what it holds: a judgement reads no file, waits
/// for no lock held while a part is read, and allocates nothing beyond what
/// its answer is -- the parts are renewed beside the handshakes, never
/// inside one. Each source states its bound per judgement.
pub trait Revocation: Send + Sync {
    /// The verified chain `chain` judged at `now`: revoked, not revoked as
    /// of a moment, or not known and why, and which clock it rests on is
    /// late.
    fn judge(&self, chain: &Description, now: SystemTime) -> Judgement;

    /// The register's standing of the subject whose key -- the digest of
    /// its `SubjectPublicKeyInfo`, [`key_of`] -- is `key`, at `now`: a key
    /// without a chain in a handshake, and the form outside one, for an
    /// issuer before it issues or renews and a port without TLS. The same
    /// standing and the same answer as a chain to the project's root has: a
    /// key the table does not hold is not admitted.
    fn standing_of(&self, key: &Digest, now: SystemTime) -> Judgement;
}

/// Whether a client, a server that asks for a client's certificate, a
/// receiver or a pinned client asks what it verifies of a revocation
/// source: every constructor of one takes this, and none has a default.
#[derive(Clone)]
pub enum Checked {
    /// Asked of this source: the program's one, made in its `main`.
    By(Arc<dyn Revocation>),
    /// Not asked, for the reason named.
    Not(Unchecked),
}

impl fmt::Debug for Checked {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::By(_) => formatter.write_str("By(..)"),
            Self::Not(reason) => formatter.debug_tuple("Not").field(reason).finish(),
        }
    }
}

impl Checked {
    /// The source asked, where one is.
    pub(crate) fn source(&self) -> Option<&Arc<dyn Revocation>> {
        match self {
            Self::By(source) => Some(source),
            Self::Not(_) => None,
        }
    }

    /// What a client that takes its servers by `authority` asks, and a
    /// chain verified outside a handshake to anchors of `authority`
    /// ([`crate::certificate::verify`]): the source itself for the
    /// project's authority, which tells the project's root apart; for a
    /// cluster's or a private authority, an answer that says which it is,
    /// never one of the public web's lists, which name neither. Nothing
    /// checked stays nothing checked.
    pub(crate) fn for_authority(self, authority: Authority) -> Self {
        let reason = match (&self, authority) {
            (Self::Not(_), _) | (_, Authority::Public | Authority::Project) => return self,
            (Self::By(_), Authority::Cluster) => Reason::ClusterAuthority,
            (Self::By(_), Authority::Named(name)) => Reason::PrivateAuthority { name },
        };
        Self::By(Arc::new(Unasked(reason)))
    }
}

/// Whose authority a client that trusts only the roots it is handed takes
/// its servers' chains by: stated once, at the client's constructor -- or,
/// outside a handshake, at each verification to anchors a caller names
/// ([`crate::certificate::verify`]) -- and never left out: what decides
/// what a chain is asked of. A client of the machine's store takes the
/// public web's roots and asks their lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Authority {
    /// An authority that may be a root of the public web's -- the one the
    /// project names for a receiver outside its domain: a chain is asked
    /// of the source as a client of the machine's store asks it, by the
    /// public web's lists for a public root.
    Public,
    /// The project's own authority, by its root: a chain to it is asked of
    /// the register's standing.
    Project,
    /// A cluster's own authority, the vault's (k3s's servers, etcd's
    /// members and peers): answered [`Reason::ClusterAuthority`] until the
    /// register is asked of it (03-clientstanding).
    Cluster,
    /// A private authority, named: a server's own, one the project names
    /// for it, or a world a test stands up -- answered
    /// [`Reason::PrivateAuthority`], not checked for withdrawal.
    Named(&'static str),
}

/// The answer for a chain no source is asked of: not known, for its
/// reason.
struct Unasked(Reason);

impl Revocation for Unasked {
    fn judge(&self, _: &Description, _: SystemTime) -> Judgement {
        self.standing_of(&[0; 32], SystemTime::now())
    }

    fn standing_of(&self, _: &Digest, _: SystemTime) -> Judgement {
        Judgement {
            verdict: Verdict::Unknown { reason: self.0 },
            late: None,
        }
    }
}

/// Why nothing can be checked where a peer is verified: a closed list,
/// each with its reason ([`Unchecked::why`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unchecked {
    /// A world a test stands up itself.
    TestAuthority,
}

impl Unchecked {
    /// Why nothing can be checked there.
    #[must_use]
    pub const fn why(self) -> &'static str {
        match self {
            Self::TestAuthority => {
                "a world a test stands up itself: its own root issued every certificate in it, \
                 which no revocation list names and no register holds; a test that asks \
                 revocation hands a source of its own"
            }
        }
    }
}

/// The digest of a key's DER `SubjectPublicKeyInfo`, `spki`: what the
/// register names a subject by, and [`Revocation::standing_of`] asks it by.
#[must_use]
pub fn key_of(spki: &[u8]) -> Digest {
    digest::standard(Standard::SpkiPin, spki)
}

/// A certificate by the hashes the list and the table hold it by.
fn described(certificate: &X509Ref) -> Result<Certificate, ErrorStack> {
    let subject_key = subject_key(certificate)?;
    let serial = crate::certificate::serial_octets(certificate)?;
    let mut issuer_serial = Hashing::shared(Shared::OneCrlIssuerSerial);
    issuer_serial.update(&certificate.issuer_name().to_der()?);
    issuer_serial.update(&serial);
    let mut subject_and_key = Hashing::shared(Shared::OneCrlSubjectKey);
    subject_and_key.update(&certificate.subject_name().to_der()?);
    subject_and_key.update(&subject_key);
    Ok(Certificate {
        subject_key,
        issuer_serial: issuer_serial.finish(),
        subject_and_key: subject_and_key.finish(),
    })
}

/// The digest of `certificate`'s `SubjectPublicKeyInfo`.
fn subject_key(certificate: &X509Ref) -> Result<Digest, ErrorStack> {
    Ok(key_of(&certificate.public_key()?.public_key_to_der()?))
}

/// `certificate`'s subject as an error names it: its common name, or its
/// whole name where it has none.
fn subject(certificate: &X509Ref) -> String {
    let name = certificate.subject_name();
    name.entries_by_nid(atomos_openssl::nid::Nid::COMMONNAME)
        .next()
        .and_then(|entry| entry.data().to_string().ok())
        .unwrap_or_else(|| format!("{name:?}"))
}

/// What a peer was judged as: a chain, or a key alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Judged {
    /// A verified chain.
    Chain(Description),
    /// A key the register names a subject by, without a chain.
    Key(Digest),
}

impl Judged {
    /// It judged by `source` at `now`: the one call every path judges a
    /// peer by.
    pub(crate) fn by(&self, source: &dyn Revocation, now: SystemTime) -> Judgement {
        match self {
            Self::Chain(chain) => source.judge(chain, now),
            Self::Key(key) => source.standing_of(key, now),
        }
    }
}

/// What the callback of one handshake found, where it judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Found {
    /// The peer taken, and its judgement: what the connection keeps.
    Judged(Judged, Judgement),
    /// The peer refused as revoked: its name, who said so and as of when.
    Revoked {
        /// The peer's certificate by its subject's name, or the key it was
        /// taken by.
        subject: String,
        /// Who said so.
        source: Source,
        /// The moment of what said so.
        as_of: Moment,
    },
    /// A chain OpenSSL found valid that could not be described: refused.
    Undescribed(String),
}

/// What one handshake's callback leaves for the handshake to read.
pub(crate) type Slot = Arc<Mutex<Option<Found>>>;

/// The chain `context` holds judged by `source`, once OpenSSL found it
/// valid (`verified`, at the peer's own certificate): what every
/// verification callback of atomos's that checks ends with. Refused where
/// it is revoked, with `X509_V_ERR_CERT_REVOKED`, or where it cannot be
/// described, with `X509_V_ERR_APPLICATION_VERIFICATION`; what it found
/// left in `slot` either way. Any other verdict of OpenSSL's is handed on
/// unchanged.
pub(crate) fn verified(
    source: &dyn Revocation,
    verified: bool,
    context: &mut X509StoreContextRef,
    slot: &Slot,
) -> bool {
    if !verified || context.error_depth() != 0 {
        return verified;
    }
    let (found, refusal) = judged_chain(source, context);
    if let Some(refusal) = refusal {
        context.set_error(refusal);
    }
    *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(found);
    refusal.is_none()
}

/// The chain OpenSSL found valid in `context`, judged by `source` now: the
/// one function both forms of a verification that checks end with -- a
/// handshake's callback ([`verified`]) and a chain verified outside one
/// ([`crate::certificate::verify`]) -- so that a chain is asked the same
/// of the list and the register's standing wherever atomos verifies it
/// (decision 0415 item 5). What it found, and the result it is refused
/// with where it is.
pub(crate) fn judged_chain(
    source: &dyn Revocation,
    context: &X509StoreContextRef,
) -> (Found, Option<X509VerifyResult>) {
    let chain = context.chain();
    judged_outcome(
        chain.ok_or_else(ErrorStack::get).and_then(Description::of),
        |description| source.judge(description, SystemTime::now()),
        || {
            chain
                .and_then(|chain| chain.iter().next())
                .map_or_else(String::new, subject)
        },
    )
}

/// What the callback finds of a chain `described`, judged by `judge`, and
/// the result it refuses it with, where it does: revoked -- the peer named
/// by `subject`, made only then --, or not described at all: nothing
/// passes unjudged.
fn judged_outcome(
    described: Result<Description, ErrorStack>,
    judge: impl FnOnce(&Description) -> Judgement,
    subject: impl FnOnce() -> String,
) -> (Found, Option<X509VerifyResult>) {
    match described {
        Ok(description) => {
            let judgement = judge(&description);
            match judgement.verdict {
                Verdict::Revoked { source, as_of } => (
                    Found::Revoked {
                        subject: subject(),
                        source,
                        as_of,
                    },
                    Some(X509VerifyResult::CERT_REVOKED),
                ),
                Verdict::NotRevoked { .. } | Verdict::Unknown { .. } => {
                    (Found::Judged(Judged::Chain(description), judgement), None)
                }
            }
        }
        Err(why) => (
            Found::Undescribed(atomos_error::said(&why)),
            Some(X509VerifyResult::APPLICATION_VERIFICATION),
        ),
    }
}

/// A key without a chain -- a [`super::Pinned`] client's machine, a
/// [`super::Receiver`]'s administrator -- judged by `source`'s register
/// standing in the handshake `context` verifies, what it found left in
/// `slot`: whether it stands; where it does not, refused with
/// `X509_V_ERR_CERT_REVOKED`, as a revoked chain is.
pub(crate) fn keyed(
    source: &dyn Revocation,
    key: Digest,
    context: &mut X509StoreContextRef,
    slot: &Slot,
) -> bool {
    let judgement = source.standing_of(&key, SystemTime::now());
    let found = match judgement.verdict {
        Verdict::Revoked { source, as_of } => {
            context.set_error(X509VerifyResult::CERT_REVOKED);
            Found::Revoked {
                subject: format!("the key {}", atomos_hexadecimal::encode(key)),
                source,
                as_of,
            }
        }
        Verdict::NotRevoked { .. } | Verdict::Unknown { .. } => {
            Found::Judged(Judged::Key(key), judgement)
        }
    };
    let standing = !matches!(found, Found::Revoked { .. });
    *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(found);
    standing
}

/// The error of a handshake whose revocation check refused the peer:
/// [`super::Error::Revoked`] or [`super::Error::Unjudged`], where `slot`
/// says so.
pub(crate) fn refusal(peer: &str, slot: &Slot) -> Option<super::Error> {
    match slot
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()?
    {
        Found::Judged(..) => None,
        Found::Revoked {
            subject,
            source,
            as_of,
        } => Some(super::Error::Revoked {
            peer: peer.to_owned(),
            subject: subject.clone(),
            authority: *source,
            as_of: *as_of,
        }),
        Found::Undescribed(why) => Some(super::Error::Unjudged {
            peer: peer.to_owned(),
            why: why.clone(),
        }),
    }
}

/// What a connection keeps of its peer's judgement: the peer as judged,
/// the judgement, and the source that judges it again.
pub(crate) struct Kept {
    /// The peer as the handshake judged it.
    judged: Judged,
    /// Its judgement, the newest.
    judgement: Judgement,
    /// The source it was judged by.
    source: Arc<dyn Revocation>,
}

impl Kept {
    /// What the callback of a handshake checked by `checked` left in
    /// `slot`, taken: none where nothing was checked or nothing judged.
    pub(crate) fn taken(slot: &Slot, checked: &Checked) -> Option<Self> {
        let source = checked.source()?;
        match slot.lock().unwrap_or_else(PoisonError::into_inner).take()? {
            Found::Judged(judged, judgement) => Some(Self {
                judged,
                judgement,
                source: Arc::clone(source),
            }),
            Found::Revoked { .. } | Found::Undescribed(_) => None,
        }
    }

    /// The judgement the handshake, or the last judging again, made.
    pub(crate) const fn judgement(&self) -> &Judgement {
        &self.judgement
    }

    /// The peer judged again by its source as it holds the parts now.
    pub(crate) fn judged_again(&mut self) -> Judgement {
        self.judgement = self.judged.by(&*self.source, SystemTime::now());
        self.judgement
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::os::unix::net::UnixStream;
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::SystemTime;

    use atomos_openssl::asn1::{Asn1Object, Asn1OctetString, Asn1Time};
    use atomos_openssl::bn::BigNum;
    use atomos_openssl::ec::EcGroup;
    use atomos_openssl::error::ErrorStack;
    use atomos_openssl::nid::Nid;
    use atomos_openssl::pkey::{PKey, Private};
    use atomos_openssl::x509::extension::{BasicConstraints, SubjectAlternativeName};
    use atomos_openssl::x509::{X509, X509Extension, X509NameBuilder, X509VerifyResult};

    use super::{
        Authority, Checked, Description, Digest, Found, Judged, Judgement, Kept, Late, Moment,
        Reason, Revocation, Roots, Slot, Source, Unchecked, Verdict, judged_outcome, key_of,
    };
    use crate::tls::{Client, Error, Server};

    /// The name the world's server is asked by.
    pub(crate) const HOST: &str = "revoked.test";

    /// The log the world's leaves were logged in.
    const LOG: Digest = [7; 32];

    /// The moment the world's log gave its leaves, in milliseconds.
    const LOGGED: u64 = 1_767_225_600_000;

    /// The moment every answer of a [`Fake`] is as of.
    pub(crate) const AS_OF: Moment = Moment(5);

    /// What a test hands a constructor that checks nothing: its own world.
    pub(crate) fn unchecked() -> Checked {
        Checked::Not(Unchecked::TestAuthority)
    }

    /// A source of a test's own: chains revoked by their peer's CRLite key
    /// or any certificate's key it lists, keys standing by the table it
    /// holds -- none, or some keys -- and every chain it was asked kept.
    #[derive(Default)]
    pub(crate) struct Fake {
        /// The keys the register's table holds; none where there is no
        /// table.
        held: Mutex<Option<Vec<Digest>>>,
        /// The CRLite keys and certificate keys revoked.
        revoked: Mutex<Vec<Digest>>,
        /// The late clock every answer carries, where one is.
        late: Option<Late>,
        /// Every chain asked, in order.
        asked: Mutex<Vec<Description>>,
    }

    impl Fake {
        /// A source revoking `revoked` and holding `held` in its table, if
        /// any.
        pub(crate) fn new(held: Option<&[Digest]>, revoked: &[Digest]) -> Arc<Self> {
            Arc::new(Self {
                held: Mutex::new(held.map(<[Digest]>::to_vec)),
                revoked: Mutex::new(revoked.to_vec()),
                ..Self::default()
            })
        }

        /// It, as what a constructor is handed.
        pub(crate) fn checked(self: &Arc<Self>) -> Checked {
            Checked::By(Arc::clone(self) as Arc<dyn Revocation>)
        }

        /// `key` revoked from now on.
        pub(crate) fn revoke(&self, key: Digest) {
            self.revoked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(key);
        }

        /// The chains it was asked, in order.
        pub(crate) fn asked(&self) -> Vec<Description> {
            self.asked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }
    }

    impl Revocation for Fake {
        fn judge(&self, chain: &Description, _: SystemTime) -> Judgement {
            self.asked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(chain.clone());
            let revoked = self.revoked.lock().unwrap_or_else(PoisonError::into_inner);
            let listed = revoked.contains(chain.crlite_key())
                || chain
                    .certificates()
                    .iter()
                    .any(|certificate| revoked.contains(&certificate.subject_key));
            let verdict = if listed {
                Verdict::Revoked {
                    source: Source::Crlite,
                    as_of: AS_OF,
                }
            } else {
                Verdict::NotRevoked {
                    source: Source::Crlite,
                    as_of: AS_OF,
                }
            };
            Judgement {
                verdict,
                late: self.late,
            }
        }

        fn standing_of(&self, key: &Digest, _: SystemTime) -> Judgement {
            let held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
            let verdict = match held.as_ref() {
                None => Verdict::Unknown {
                    reason: Reason::NoList,
                },
                Some(held) if held.contains(key) => Verdict::NotRevoked {
                    source: Source::Register,
                    as_of: AS_OF,
                },
                Some(_) => Verdict::Revoked {
                    source: Source::Register,
                    as_of: AS_OF,
                },
            };
            Judgement {
                verdict,
                late: self.late,
            }
        }
    }

    /// A source of a test's own answering as Mozilla's OneCRL does: a chain
    /// revoked as of [`AS_OF`] where a certificate of it is listed by the
    /// digest of its issuer and serial, else not known for want of a
    /// Certificate Transparency timestamp, as a chain of no log is to
    /// CRLite; every chain it was asked counted.
    #[derive(Default)]
    pub(crate) struct OneCrlListing {
        /// The certificates listed, each by its issuer and serial.
        pub(crate) listed: Vec<Digest>,
        /// How many chains it was asked.
        pub(crate) asked: std::sync::atomic::AtomicUsize,
    }

    impl OneCrlListing {
        /// It, listing `listed`, as what a verifier is handed.
        pub(crate) fn checked(listed: &[Digest]) -> (Arc<Self>, Checked) {
            let source = Arc::new(Self {
                listed: listed.to_vec(),
                ..Self::default()
            });
            let checked = Checked::By(Arc::clone(&source) as Arc<dyn Revocation>);
            (source, checked)
        }

        /// How many chains it was asked.
        pub(crate) fn asked(&self) -> usize {
            self.asked.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl Revocation for OneCrlListing {
        fn judge(&self, chain: &Description, _: SystemTime) -> Judgement {
            self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let listed = chain
                .certificates()
                .iter()
                .any(|certificate| self.listed.contains(&certificate.issuer_serial));
            let verdict = if listed {
                Verdict::Revoked {
                    source: Source::OneCrl,
                    as_of: AS_OF,
                }
            } else {
                Verdict::Unknown {
                    reason: Reason::NoTimestamp,
                }
            };
            Judgement {
                verdict,
                late: None,
            }
        }

        fn standing_of(&self, _: &Digest, _: SystemTime) -> Judgement {
            Judgement {
                verdict: Verdict::Unknown {
                    reason: Reason::NoList,
                },
                late: None,
            }
        }
    }

    /// A certificate of the world: its key, and itself.
    pub(crate) struct Minted {
        key: PKey<Private>,
        certificate: X509,
    }

    impl Minted {
        /// Its key digest, as the register names it.
        pub(crate) fn key(&self) -> Digest {
            key_of(&self.key.public_key_to_der().expect("its key"))
        }

        /// Its private key's PKCS #8 PEM.
        pub(crate) fn key_pem(&self) -> Vec<u8> {
            self.key
                .private_key_to_pem_pkcs8()
                .expect("its key")
                .expose_secret()
                .to_vec()
        }

        /// Its PEM.
        pub(crate) fn pem(&self) -> Vec<u8> {
            self.certificate.to_pem().expect("its PEM")
        }
    }

    /// A certificate named `name`, its serial `serial`, issued by `issuer`
    /// -- itself where none --, an authority where `authority`, else a
    /// server's for [`HOST`] embedding `logged`'s timestamps.
    pub(crate) fn minted(
        name: &str,
        serial: u32,
        issuer: Option<&Minted>,
        authority: bool,
        logged: &[(Digest, u64)],
    ) -> Minted {
        let curve = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256");
        let key = PKey::generate_ec(&curve).expect("a key");
        let mut subject = X509NameBuilder::new().expect("a name");
        subject
            .append_entry_by_nid(Nid::COMMONNAME, name)
            .expect("named");
        let subject = subject.build().expect("a name");
        let mut builder = X509::builder().expect("a certificate");
        builder.set_version(2).expect("version 3");
        let number = BigNum::from_u32(serial).expect("a serial");
        builder
            .set_serial_number(number.to_asn1_integer().expect("a serial").as_ref())
            .expect("its serial");
        builder.set_subject_name(&subject).expect("its subject");
        let (signer, issued_by): (&PKey<Private>, &atomos_openssl::x509::X509NameRef) = issuer
            .map_or((&key, subject.as_ref()), |issuer| {
                (&issuer.key, issuer.certificate.subject_name())
            });
        builder.set_issuer_name(issued_by).expect("its issuer");
        builder.set_pubkey(&key).expect("its key");
        let now = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs();
        let now = i64::try_from(now).expect("a moment");
        builder
            .set_not_before(&Asn1Time::from_unix(now - 3_600).expect("a time"))
            .expect("its start");
        builder
            .set_not_after(&Asn1Time::from_unix(now + 86_400).expect("a time"))
            .expect("its end");
        if authority {
            let constraints = BasicConstraints::new().critical().ca().build();
            builder
                .append_extension(constraints.expect("an authority"))
                .expect("an authority");
        } else {
            let names = SubjectAlternativeName::new().dns(HOST).build();
            builder
                .append_extension(names.expect("named"))
                .expect("named");
        }
        if !logged.is_empty() {
            let extension = X509Extension::new_from_der(
                &Asn1Object::from_str("1.3.6.1.4.1.11129.2.4.2").expect("RFC 6962's"),
                false,
                &Asn1OctetString::new_from_bytes(&timestamps(logged)).expect("a value"),
            );
            builder
                .append_extension(extension.expect("an extension"))
                .expect("logged");
        }
        builder
            .sign(signer, crate::policy::Digest::Sha256.message_digest())
            .expect("signed");
        Minted {
            key,
            certificate: builder.build(),
        }
    }

    /// RFC 6962 section 3.3's extension value of `logged`: an OCTET STRING
    /// of the TLS list of version 1 timestamps, each signed with two bytes.
    fn timestamps(logged: &[(Digest, u64)]) -> Vec<u8> {
        let mut list = Vec::new();
        for (log, moment) in logged {
            let mut one = vec![0];
            one.extend_from_slice(log);
            one.extend_from_slice(&moment.to_be_bytes());
            one.extend_from_slice(&[0, 0, 4, 3, 0, 2, 0xab, 0xcd]);
            list.extend_from_slice(&u16::try_from(one.len()).expect("short").to_be_bytes());
            list.extend_from_slice(&one);
        }
        let mut value = u16::try_from(list.len())
            .expect("short")
            .to_be_bytes()
            .to_vec();
        value.extend_from_slice(&list);
        let mut octets = vec![0x04, u8::try_from(value.len()).expect("short")];
        octets.extend_from_slice(&value);
        octets
    }

    /// The world: a root, an intermediate under it, and two servers under
    /// that, logged in [`LOG`].
    pub(crate) struct World {
        pub(crate) root: Minted,
        pub(crate) intermediate: Minted,
        pub(crate) revoked: Minted,
        pub(crate) standing: Minted,
    }

    impl World {
        pub(crate) fn new() -> Self {
            let root = minted("a root", 1, None, true, &[]);
            let intermediate = minted("an intermediate", 2, Some(&root), true, &[]);
            let revoked = minted("revoked", 3, Some(&intermediate), false, &[(LOG, LOGGED)]);
            let standing = minted("standing", 4, Some(&intermediate), false, &[(LOG, LOGGED)]);
            Self {
                root,
                intermediate,
                revoked,
                standing,
            }
        }

        /// `server`'s chain as it presents it: itself and the intermediate.
        pub(crate) fn chain(&self, server: &Minted) -> Vec<u8> {
            let mut chain = server.pem();
            chain.extend(self.intermediate.pem());
            chain
        }

        /// A handshake with the server presenting `server`, its client
        /// checked as `checked` says: the client's outcome -- the stream's
        /// verdict -- and the server's.
        pub(crate) fn handshake(
            &self,
            server: &Minted,
            checked: Checked,
        ) -> (Result<Option<Judgement>, Error>, Result<(), Error>) {
            self.handshake_as(server, Authority::Project, checked)
        }

        /// [`World::handshake`], by a client that takes the world's root
        /// as `authority`.
        pub(crate) fn handshake_as(
            &self,
            server: &Minted,
            authority: Authority,
            checked: Checked,
        ) -> (Result<Option<Judgement>, Error>, Result<(), Error>) {
            let serving =
                Server::presenting(&self.chain(server), &server.key_pem()).expect("a server");
            let client =
                Client::trusting_only(&self.root.pem(), authority, checked).expect("a client");
            let (near, far) = UnixStream::pair().expect("a pair");
            let accepted = std::thread::spawn(move || serving.accept(far).map(|_| ()));
            let connected = client
                .connect(HOST, near)
                .map(|stream| stream.revocation().copied());
            (connected, accepted.join().expect("the server"))
        }
    }

    /// The CRLite key of `server` under the world's intermediate.
    pub(crate) fn crlite_key(world: &World, serial: &[u8]) -> Digest {
        let mut key = world.intermediate.key().to_vec();
        key.extend_from_slice(serial);
        crate::digest::content(&key)
    }

    /// Verifies: REQ-REVOCATION-20. Technique: partition. Oracle: specification.
    ///
    /// Its classes are a revoked leaf and a standing one. By decision 0415
    /// item 5 and RFC 8446 section 6.2: a server its source says revoked
    /// is refused with `certificate_revoked`, named, with who said so and
    /// its moment; another is taken with its verdict, the chain handed to
    /// the source as OpenSSL built it.
    #[test]
    fn a_server_its_source_says_revoked_is_refused_with_certificate_revoked() {
        let world = World::new();
        let source = Fake::new(None, &[crlite_key(&world, &[3])]);
        let (client, server) = world.handshake(&world.revoked, source.checked());
        match client {
            Err(Error::Revoked {
                peer,
                subject,
                authority,
                as_of,
            }) => {
                assert_eq!((peer.as_str(), subject.as_str()), (HOST, "revoked"));
                assert_eq!((authority, as_of), (Source::Crlite, AS_OF));
            }
            other => panic!("refused as revoked, not {other:?}"),
        }
        let alert = server
            .expect_err("the server heard the refusal")
            .to_string();
        assert!(alert.contains("certificate revoked"), "{alert}");
        let (client, server) = world.handshake(&world.standing, source.checked());
        server.expect("the standing server's handshake");
        assert_eq!(
            client.expect("taken"),
            Some(Judgement {
                verdict: Verdict::NotRevoked {
                    source: Source::Crlite,
                    as_of: AS_OF
                },
                late: None
            })
        );
        let asked = source.asked();
        assert_eq!(asked.len(), 2, "one judgement a handshake");
        let standing = asked.last().expect("asked");
        assert_eq!(standing.certificates().len(), 3, "the root built on");
        assert_eq!(standing.root(), &world.root.key());
        assert_eq!(standing.crlite_key(), &crlite_key(&world, &[4]));
    }

    /// Verifies: REQ-REVOCATION-32. Technique: partition. Oracle: specification.
    ///
    /// Its classes are the four authorities a client that trusts only its
    /// roots takes them as (the coordinator's ruling of 2026-12-31 on
    /// foldtrainb28-3): the project's, and one that may be public, ask the
    /// source, which refuses the revoked server; a cluster's own and a private one ask it nothing and
    /// take the same server, its verdict not known for its reason, said as
    /// such. The breaker: a cluster's or a private authority's chain asked
    /// of the source -- the public web's lists, which name neither -- is
    /// refused here, or answered by another reason.
    #[test]
    fn a_client_s_authority_decides_what_its_chain_is_asked_of_and_says_why_not() {
        let world = World::new();
        let source = Fake::new(None, &[crlite_key(&world, &[3])]);
        for authority in [Authority::Project, Authority::Public] {
            let (refused, _) = world.handshake_as(&world.revoked, authority, source.checked());
            assert!(
                matches!(refused, Err(Error::Revoked { .. })),
                "{authority:?} asks the source: {refused:?}"
            );
        }
        let asked = source.asked().len();
        for (authority, reason, said) in [
            (
                Authority::Cluster,
                Reason::ClusterAuthority,
                "a cluster's own authority: its chain, name and term are judged, the register is \
                 not asked yet (03-clientstanding)",
            ),
            (
                Authority::Named("a world this test stands up"),
                Reason::PrivateAuthority {
                    name: "a world this test stands up",
                },
                "a private authority, not checked for withdrawal",
            ),
        ] {
            let (client, server) = world.handshake_as(&world.revoked, authority, source.checked());
            server.expect("the server's handshake");
            assert_eq!(
                client.expect("taken"),
                Some(Judgement {
                    verdict: Verdict::Unknown { reason },
                    late: None
                }),
                "{authority:?}"
            );
            assert_eq!(reason.said(), said);
        }
        assert_eq!(source.asked().len(), asked, "neither asked the source");
        let (client, _) = world.handshake_as(
            &world.revoked,
            Authority::Cluster,
            Checked::Not(Unchecked::TestAuthority),
        );
        assert_eq!(
            client.expect("taken"),
            None,
            "nothing checked stays nothing checked"
        );
    }

    /// Verifies: REQ-REVOCATION-20. Technique: partition. Oracle: specification.
    ///
    /// By the coordinator's ruling of 2026-12-30 (no default): a client
    /// handed no source -- a test's own authority, its reason named --
    /// installs no check, asks nothing and keeps no verdict, whatever a
    /// source would have said.
    #[test]
    fn a_client_checked_by_nothing_asks_nothing_and_keeps_no_verdict() {
        let world = World::new();
        let (client, server) = world.handshake(&world.revoked, unchecked());
        server.expect("accepted");
        assert_eq!(client.expect("taken"), None);
        assert_ne!(Unchecked::TestAuthority.why(), "");
        assert_eq!(
            format!("{:?}", unchecked()),
            "Not(TestAuthority)",
            "the reason shows"
        );
        assert_eq!(format!("{:?}", Fake::new(None, &[]).checked()), "By(..)");
    }

    /// Verifies: REQ-REVOCATION-22. Technique: state-transition. Oracle: specification.
    ///
    /// By decision 0415 item 6 and 0379 item 6: a connection open is judged
    /// again by the source its handshake was judged by, as that holds the
    /// parts now, and found revoked once its source says so.
    #[test]
    fn a_connection_open_is_judged_again_by_its_own_source() {
        let world = World::new();
        let source = Fake::new(None, &[]);
        let serving = Server::presenting(&world.chain(&world.standing), &world.standing.key_pem())
            .expect("a server");
        let client = Client::trusting_only(&world.root.pem(), Authority::Project, source.checked())
            .expect("a client");
        let (near, far) = UnixStream::pair().expect("a pair");
        let accepted = std::thread::spawn(move || serving.accept(far).map(|_| ()));
        let mut open = client.connect(HOST, near).expect("connected");
        accepted.join().expect("the server").expect("accepted");
        source.revoke(world.intermediate.key());
        let again = open.judged_again().expect("judged");
        assert!(
            matches!(again.verdict, Verdict::Revoked { .. }),
            "{again:?}"
        );
        assert_eq!(open.revocation(), Some(&again));
    }

    /// Verifies: REQ-REVOCATION-20. Technique: partition. Oracle: specification.
    ///
    /// By decision 0415 item 5: a server that asks for a client's
    /// certificate and checks it refuses one whose chain its source says
    /// revoked, and the stream says the verdict of one it takes.
    #[test]
    fn a_server_asking_for_a_client_s_certificate_refuses_a_revoked_one() {
        use crate::tls::Certified;
        let world = World::new();
        let source = Fake::new(None, &[crlite_key(&world, &[3])]);
        let server_side = minted("a server", 8, Some(&world.root), false, &[]);
        let asked = |client: &Minted, checked: Checked| {
            let serving = Server::presenting_and_asking(
                &server_side.pem(),
                &server_side.key_pem(),
                &world.root.pem(),
                checked,
            )
            .expect("a server");
            let key = client.key_pem();
            let certified = Certified::read(&world.chain(client), &atomos_secret::bytes(&key))
                .expect("certified");
            let presenting = Client::trusting_only_presenting(
                &world.root.pem(),
                &certified,
                Authority::Project,
                unchecked(),
            )
            .expect("a client");
            let (near, far) = UnixStream::pair().expect("a pair");
            let accepted = std::thread::spawn(move || {
                serving
                    .accept(far)
                    .map(|stream| stream.revocation().copied())
            });
            let connected = presenting.connect(HOST, near).map(|mut stream| {
                // A read makes TLS 1.3's client hear the server's verdict.
                let mut byte = [0_u8; 1];
                let _ = std::io::Read::read(&mut stream, &mut byte);
            });
            drop(connected);
            accepted.join().expect("the server")
        };
        match asked(&world.revoked, source.checked()) {
            Err(Error::Revoked {
                peer, authority, ..
            }) => assert_eq!((peer.as_str(), authority), ("a client", Source::Crlite)),
            other => panic!("refused as revoked, not {other:?}"),
        }
        assert_eq!(
            asked(&world.standing, source.checked())
                .expect("taken")
                .map(|judged| judged.verdict),
            Some(Verdict::NotRevoked {
                source: Source::Crlite,
                as_of: AS_OF
            })
        );
        // Asking, but checking nothing: taken, and no verdict kept.
        assert_eq!(asked(&world.revoked, unchecked()).expect("taken"), None);
    }

    /// Verifies: REQ-REVOCATION-20. Technique: fault-injection. Oracle: specification.
    ///
    /// The fault, a chain that cannot be described, is injected where it
    /// occurs. By decision 0415 item 7 ("never passed in silence"): a chain
    /// that cannot be described is refused, as an application's
    /// verification, never let through unjudged; one described and revoked
    /// is refused as revoked, its peer named only then.
    #[test]
    fn a_chain_that_cannot_be_described_is_refused_never_let_through() {
        let (found, refusal) = judged_outcome(
            Err(ErrorStack::get()),
            |_| panic!("nothing undescribed is judged"),
            || panic!("nobody named"),
        );
        assert!(matches!(found, Found::Undescribed(_)));
        assert_eq!(refusal, Some(X509VerifyResult::APPLICATION_VERIFICATION));
        let world = World::new();
        let mut chain = atomos_openssl::stack::Stack::new().expect("a stack");
        chain
            .push(world.revoked.certificate.clone())
            .expect("pushed");
        let described = Description::of(&chain).expect("described");
        let revoked = Judgement {
            verdict: Verdict::Revoked {
                source: Source::OneCrl,
                as_of: AS_OF,
            },
            late: None,
        };
        let (found, refusal) = judged_outcome(Ok(described), |_| revoked, || "a peer".to_owned());
        assert_eq!(refusal, Some(X509VerifyResult::CERT_REVOKED));
        let slot = Slot::default();
        *slot.lock().expect("the slot") = Some(found);
        assert!(Kept::taken(&slot, &Fake::new(None, &[]).checked()).is_none());
        *slot.lock().expect("the slot") = Some(Found::Revoked {
            subject: "a peer".to_owned(),
            source: Source::OneCrl,
            as_of: AS_OF,
        });
        let revoked = super::refusal("a host", &slot).expect("refused");
        assert_eq!(
            revoked.to_string(),
            "TLS with a host: the certificate of a peer is revoked, as Mozilla's OneCRL said, as \
             of 5 (milliseconds since 1970)"
        );
        *slot.lock().expect("the slot") = Some(Found::Undescribed("why".to_owned()));
        assert_eq!(
            super::refusal("a peer", &slot)
                .expect("refused")
                .to_string(),
            "TLS with a peer: its chain could not be asked of the revocation list: why"
        );
        assert!(Kept::taken(&slot, &Fake::new(None, &[]).checked()).is_none());
        let empty = Slot::default();
        assert!(super::refusal("a peer", &empty).is_none());
        assert!(Kept::taken(&empty, &unchecked()).is_none());
    }

    /// Verifies: REQ-REVOCATION-24. Technique: partition. Oracle: specification.
    ///
    /// Its classes are the leaf, an intermediate and the root. By
    /// clubcard-crlite 0.6.2's `CRLiteKey` (SHA-256 of the issuer's key
    /// digest and the serial), RFC 7469's key pin, and the list's OneCRL
    /// keys as `atomos-revocation` names them: each certificate described
    /// by those digests, the leaf by its issuer's key, its serial and its
    /// version 1 timestamps.
    #[test]
    fn a_chain_is_described_by_the_digests_the_list_and_the_table_hold() {
        let world = World::new();
        let other = minted(
            "two logs",
            0x80,
            Some(&world.intermediate),
            false,
            &[(LOG, 5), ([8; 32], 6)],
        );
        let mut chain = atomos_openssl::stack::Stack::new().expect("a stack");
        for certificate in [&other, &world.intermediate, &world.root] {
            chain.push(certificate.certificate.clone()).expect("pushed");
        }
        let described = Description::of(&chain).expect("described");
        assert_eq!(described.serial(), [0, 0x80]);
        assert_eq!(described.issuer(), &world.intermediate.key());
        assert_eq!(described.root(), &world.root.key());
        assert_eq!(described.crlite_key(), &crlite_key(&world, &[0, 0x80]));
        assert_eq!(described.timestamps(), [(LOG, 5), ([8; 32], 6)]);
        let leaf = described.certificates()[0];
        assert_eq!(leaf.subject_key, other.key());
        let mut issuer_serial = other
            .certificate
            .issuer_name()
            .to_der()
            .expect("its issuer");
        issuer_serial.extend_from_slice(&[0, 0x80]);
        assert_eq!(leaf.issuer_serial, crate::digest::content(&issuer_serial));
        let mut subject_key = other
            .certificate
            .subject_name()
            .to_der()
            .expect("its subject");
        subject_key.extend_from_slice(&other.key());
        assert_eq!(leaf.subject_and_key, crate::digest::content(&subject_key));
        assert_eq!(described.certificates().len(), 3);
        // One certificate alone is its own issuer and root.
        let mut alone = atomos_openssl::stack::Stack::new().expect("a stack");
        alone.push(world.root.certificate.clone()).expect("pushed");
        let alone = Description::of(&alone).expect("described");
        assert_eq!(
            (alone.issuer(), alone.root()),
            (&world.root.key(), &world.root.key())
        );
        assert_eq!(alone.timestamps(), []);
        assert_eq!(Moment::at(SystemTime::UNIX_EPOCH), Moment(0));
        assert_eq!(Source::Register.said(), "the project's admission register");
        assert_eq!(Source::Crlite.said(), "Mozilla's CRLite");
        // A subject without a common name is named by its whole name.
        let mut name = X509NameBuilder::new().expect("a name");
        name.append_entry_by_nid(Nid::COUNTRYNAME, "DE")
            .expect("a country");
        let name = name.build().expect("a name");
        let mut nameless = X509::builder().expect("a certificate");
        nameless.set_subject_name(&name).expect("its subject");
        let nameless = nameless.build();
        let named = super::subject(&nameless);
        assert_eq!(named, format!("{:?}", nameless.subject_name()));
        assert!(named.contains("DE"), "{named}");
    }

    /// Verifies: REQ-REVOCATION-27. Technique: partition. Oracle: specification.
    ///
    /// By decision 0415 items 5 and 6: a chain a server presents without
    /// its root is completed by the root of those given that issued it, as
    /// a peer's verification finds it; one that holds the root is not
    /// completed twice; one no given root issued ends at its last
    /// certificate. A text without a certificate is refused.
    #[test]
    fn a_presented_chain_is_completed_by_the_root_that_issued_it() {
        let world = World::new();
        let leaf = minted("a project server", 9, Some(&world.root), false, &[]);
        let roots = Roots::read(&world.root.pem()).expect("the roots");
        assert!(roots.holds(&world.root.key()));
        assert!(!roots.holds(&leaf.key()));
        assert_eq!(
            format!("{roots:?}"),
            format!("[\"{}\"]", atomos_hexadecimal::encode(world.root.key()))
        );
        let presented = Description::presented(&leaf.pem(), &roots).expect("described");
        assert_eq!(presented.certificates().len(), 2);
        assert_eq!(presented.root(), &world.root.key());
        let mut whole = leaf.pem();
        whole.extend(world.root.pem());
        let whole = Description::presented(&whole, &roots).expect("described");
        assert_eq!(whole.certificates().len(), 2, "not completed twice");
        let elsewhere = minted("elsewhere", 11, None, false, &[]);
        let alone = Description::presented(&elsewhere.pem(), &roots).expect("described");
        assert_eq!(alone.root(), &elsewhere.key());
        assert_eq!(
            Description::presented(&elsewhere.pem(), &Roots::default())
                .expect("described")
                .root(),
            &elsewhere.key()
        );
        assert!(matches!(
            Description::presented(b"", &roots),
            Err(Error::Unmade { .. })
        ));
        assert!(matches!(Roots::read(b"x"), Err(Error::Rootless)));
    }

    /// Verifies: REQ-REVOCATION-20. Technique: partition. Oracle: specification.
    ///
    /// Its classes are the clock set and the clock not set. By decision
    /// 0415 item 5: NTS's key exchange asks its source always, its callback
    /// installed whether or not the image's dates judge the server's; a
    /// revoked server is refused, another taken with its verdict; checked
    /// by nothing, it keeps none.
    #[test]
    fn nts_s_key_exchange_refuses_a_revoked_server_whether_the_clock_is_set_or_not() {
        use crate::tls::{Dates, NTS_PROTOCOL, NtsClient, NtsServer};
        let world = World::new();
        let source = Fake::new(None, &[crlite_key(&world, &[3])]);
        let exchange = |server: &Minted, unsynchronised: bool, checked: Checked| {
            let serving =
                NtsServer::presenting(&world.chain(server), &server.key_pem()).expect("a server");
            let client = NtsClient::trusting_only(&world.root.pem(), Authority::Project, checked)
                .expect("a client");
            let (near, far) = UnixStream::pair().expect("a pair");
            let accepted = std::thread::spawn(move || serving.accept(far).map(|_| ()));
            let dates = Dates {
                floor: 0,
                unsynchronised,
            };
            let connected = client.connect(HOST, near, dates).map(|(stream, _)| {
                (
                    stream.protocol() == Some(NTS_PROTOCOL),
                    stream.revocation().copied(),
                )
            });
            drop(accepted.join().expect("the server"));
            connected
        };
        for unsynchronised in [false, true] {
            assert!(
                matches!(
                    exchange(&world.revoked, unsynchronised, source.checked()),
                    Err(Error::Revoked {
                        authority: Source::Crlite,
                        ..
                    })
                ),
                "the clock {}set",
                if unsynchronised { "not " } else { "" }
            );
            let (agreed, judged) =
                exchange(&world.standing, unsynchronised, source.checked()).expect("taken");
            assert!(agreed);
            assert_eq!(
                judged.map(|judged| judged.verdict),
                Some(Verdict::NotRevoked {
                    source: Source::Crlite,
                    as_of: AS_OF
                })
            );
            let (agreed, judged) =
                exchange(&world.revoked, unsynchronised, unchecked()).expect("taken");
            assert!(agreed);
            assert_eq!(judged, None);
        }
    }

    /// Verifies: REQ-REVOCATION-20. Technique: partition. Oracle: specification.
    ///
    /// By decision 0415 item 5: a session made a step at a time asks its
    /// source as a blocking client does: a revoked server ends its
    /// handshake, named, and another's verdict is the session's once it is
    /// established, though the client's socket hands it the server's
    /// flight a piece at a time, so that the callback judges in a step
    /// that waits; judged again once its source revokes it, it is revoked
    /// -- a server's session judges no client, and a session checked by
    /// nothing keeps no verdict.
    #[test]
    fn a_session_made_a_step_at_a_time_refuses_a_revoked_server() {
        use std::io::{self, Read, Write};

        use crate::tls::nonblocking::{Acceptor, Error as Stepped, Session, Step};

        /// A socket that answers every other read "would block", and the
        /// others with at most 64 bytes.
        struct Trickling {
            stream: UnixStream,
            rested: bool,
        }
        impl Read for Trickling {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                self.rested = !self.rested;
                if self.rested {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                let most = buffer.len().min(64);
                self.stream.read(&mut buffer[..most])
            }
        }
        impl Write for Trickling {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.stream.write(bytes)
            }
            fn flush(&mut self) -> io::Result<()> {
                self.stream.flush()
            }
        }

        let world = World::new();
        let source = Fake::new(None, &[crlite_key(&world, &[3])]);
        let session = |server: &Minted, checked: Checked| {
            let acceptor = Acceptor::presenting(&world.chain(server), &server.key_pem(), &[])
                .expect("an acceptor");
            let client = Client::trusting_only(&world.root.pem(), Authority::Project, checked)
                .expect("a client");
            let (near, far) = UnixStream::pair().expect("a pair");
            for end in [&near, &far] {
                end.set_nonblocking(true).expect("not waiting");
            }
            let mut serving = acceptor.session(far).expect("a session");
            let trickling = Trickling {
                stream: near,
                rested: false,
            };
            let mut asking = client.session(HOST, trickling, &[]).expect("a session");
            let mut waited = 0;
            for _ in 0..10_000 {
                let served = serving.handshake();
                match asking.handshake() {
                    Ok(Step::Done(())) if matches!(served, Ok(Step::Done(()))) => {
                        assert_eq!(serving.revocation(), None);
                        assert!(waited > 2, "the client waited {waited} times");
                        return Ok(asking);
                    }
                    Ok(Step::Wants(_)) => waited += 1,
                    Ok(Step::Done(())) => {}
                    Err(error) => return Err(error),
                }
            }
            panic!("the handshake did not end in ten thousand steps");
        };
        let verdict =
            |session: &Session<Trickling>| session.revocation().map(|judged| judged.verdict);
        // Refused as a blocking client refuses it: typed, naming the host
        // asked for, who said it is revoked and as of when.
        match session(&world.revoked, source.checked()) {
            Err(Stepped::Revocation(Error::Revoked {
                peer,
                subject,
                authority,
                as_of,
            })) => assert_eq!(
                (peer.as_str(), subject.as_str(), authority, as_of),
                (HOST, "revoked", Source::Crlite, AS_OF)
            ),
            other => panic!("refused as revoked, not {other:?}"),
        }
        let mut standing = session(&world.standing, source.checked()).expect("established");
        assert_eq!(
            verdict(&standing),
            Some(Verdict::NotRevoked {
                source: Source::Crlite,
                as_of: AS_OF
            })
        );
        source.revoke(world.intermediate.key());
        let again = standing.judged_again().map(|judged| judged.verdict);
        assert_eq!(
            again,
            Some(Verdict::Revoked {
                source: Source::Crlite,
                as_of: AS_OF
            })
        );
        assert_eq!(verdict(&standing), again);
        let mut unchecked = session(&world.revoked, unchecked()).expect("established");
        assert_eq!(verdict(&unchecked), None);
        assert_eq!(unchecked.judged_again(), None);
    }

    /// Verifies: REQ-REVOCATION-21. Technique: partition. Oracle: specification.
    ///
    /// By decision 0415 item 7: what a source cannot answer, or answers by
    /// a late part, rides on the connection, taken and said -- never
    /// refused -- and a key judged without a chain is named by its digest
    /// where it is refused.
    #[test]
    fn what_a_source_cannot_answer_or_answers_late_is_taken_and_said() {
        let world = World::new();
        let late = Late::List { as_of: AS_OF };
        let source = Arc::new(Fake {
            late: Some(late),
            ..Fake::default()
        });
        let (client, _) = world.handshake(&world.standing, source.checked());
        assert_eq!(
            client.expect("taken").and_then(|judged| judged.late),
            Some(late)
        );
        let key = Judged::Key([0xab; 32]);
        assert_eq!(
            key.by(&*Fake::new(None, &[]), SystemTime::now()).verdict,
            Verdict::Unknown {
                reason: Reason::NoList
            }
        );
    }
}

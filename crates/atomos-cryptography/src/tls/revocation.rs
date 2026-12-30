// SPDX-License-Identifier: Apache-2.0

//! The one check of revocation (decision 0415 item 5): every chain a TLS
//! handshake of atomos's verifies -- a [`super::Client`]'s, an
//! [`super::NtsClient`]'s, the client certificate a [`super::Server`]
//! asks for -- is asked, in OpenSSL's verification callback, once OpenSSL
//! has found it valid, of the machine's revocation list and of the
//! project's register's standing, by `atomos_revocation`'s one call; and a
//! key without a chain -- a [`super::Pinned`] client's machine, a
//! [`super::Receiver`]'s administrator, a subject an issuer is about to
//! certify, a port that speaks no TLS -- of the register's standing by the
//! same reader ([`Revocations::standing_of`]).
//!
//! **What a chain is asked by.** Each certificate by the hashes the list
//! and the table hold, computed here by [`crate::digest`] over OpenSSL
//! (decision 0261): its `SubjectPublicKeyInfo`'s
//! ([`crate::digest::Standard::SpkiPin`]), its issuer and serial's and its
//! subject and key's for OneCRL; the peer's own certificate besides by its
//! key in Mozilla's CRLite -- its issuer's key and its serial -- and the
//! Certificate Transparency timestamps it embeds, read by OpenSSL
//! (`atomos_openssl::ct`). The root it ends at says which part answers
//! (`Anchors`): the project's root the register's standing, an
//! organisation's root nothing yet (05-privaterevocation), any other root
//! -- the public web's -- the list.
//!
//! **What a verdict does.** Revoked: the handshake ends, OpenSSL's result
//! is `X509_V_ERR_CERT_REVOKED`, the peer hears TLS's
//! `certificate_revoked` alert, and the error names the certificate, who
//! said so and as of which moment ([`super::Error::Revoked`]). Anything
//! else rides on the connection ([`super::Stream::revocation`]): not
//! revoked as of a moment, or not known and why -- said, never passed in
//! silence, and never refused: a late list or a stale standing is said by
//! the [`Judgement`] that rests on it, which of the two clocks is late
//! ([`Late`]), and is still right about what it holds ("detect and warn",
//! D-20261223-0423-2; decision 0379 item 8).
//!
//! **Where the parts come from.** The machine's list and the register's
//! table lie each in a directory of its own, written, synced and renamed
//! into place by its one writer alone, so that neither writer can put the
//! other's part in place: the list in
//! [`atomos_revocation::list::DIRECTORY`] by the fetcher
//! (04-revocationfetch), the table in
//! [`atomos_revocation::standing::DIRECTORY`] by the register's answers
//! (47-registeranswer), each read in its own directory alone (the
//! coordinator's ruling of 2026-12-29 23:52). The image's list
//! ([`atomos_revocation::list::FLOOR`]) is the floor, read once at the
//! start, as it cannot change while the machine runs; no list older than
//! the one taken -- the floor's, or the machine's -- is taken, so that
//! nothing rolls the check back. The project's root, which tells a chain
//! to it apart (`Anchors`), is a part too, read again at each change of
//! it. A process reads them once and learns of a new one by its
//! directory's own events (inotify(7), one instance watching every
//! directory, its events read by `atomos_syscall::fs::inotify::read_events`),
//! which the next check reads without waiting -- no `stat` per handshake,
//! no polling; a directory not there yet is waited for through the
//! directory above it. Only a regular file is read, opened without
//! waiting. Every client and server of a process shares one
//! [`Revocations::machine`], so that one standing is followed from table to
//! table ([`atomos_revocation::standing::Standing::follow`]): what a table
//! carried in by hand takes away acts at once, what it grants waits. A
//! part that does not read, or is removed, keeps the last that did, and
//! the refusal is kept to be said ([`Revocations::unread`]); a directory
//! that cannot be watched, or whose watch ends, is said and watched again
//! once it is there, its part read again then. A program that holds connections open can be woken by its own
//! [`Revocations::watch`] and judge each again
//! ([`super::Stream::judged_again`]), to close those no longer standing
//! (decision 0379 item 6); no program of atomos's does so yet.
//!
//! **A server's own chain** is judged by the same function as a peer's
//! ([`Revocations::presented`]): followed at the server's load and at each
//! change of the parts ([`OwnChain`]), each change of how it stands said
//! once, and the server serving on -- its clients refuse it by themselves
//! (the coordinator's ruling of 2026-12-29 19:15).
//!
//! **Not checked here**, each with its reason: [`super::Device`], a device
//! of the local network taken by the key a person confirmed (decision
//! 0224), whose certificate no authority issued and no list can name; and
//! the checker's own handshake (`tls::audit`), which asks a server what it
//! still takes and verifies nothing.

use std::ffi::OsStr;
use std::fmt;
use std::fs::File;
use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use atomos_openssl::error::ErrorStack;
use atomos_openssl::stack::{Stack, StackRef};
use atomos_openssl::x509::{X509, X509Ref, X509StoreContextRef, X509VerifyResult};
use atomos_revocation::list::{self, List};
use atomos_revocation::standing::{self, Standing, Table};
use atomos_revocation::{Anchor, Certificate, Chain, Leaf, Moment, Verdict};
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::fs::OFlags;
use atomos_syscall::fs::inotify::{self, CreateFlags, EventFlags, WatchFlags};

use crate::digest::{self, Hashing, Shared, Standard};

/// A SHA-256, as the list and the table hold one.
pub type Digest = [u8; 32];

/// The list's name in its directory: [`list::PATH`]'s.
const LIST: &str = "list";

/// The table's name in its directory: [`standing::PATH`]'s.
const PROJECT: &str = "project";

/// What a directory's events are watched for: a file renamed into place,
/// written in place, or taken away, and the directory itself taken away.
const TOLD: WatchFlags = WatchFlags::MOVED_TO
    .union(WatchFlags::CLOSE_WRITE)
    .union(WatchFlags::DELETE)
    .union(WatchFlags::MOVED_FROM)
    .union(WatchFlags::DELETE_SELF)
    .union(WatchFlags::MOVE_SELF);

/// What a directory not there yet is waited for by, through the directory
/// above it: a name made or moved in.
const ABOVE: WatchFlags = WatchFlags::CREATE.union(WatchFlags::MOVED_TO);

/// What ends a watch: the directory removed or moved away, or the kernel's
/// word that the watch is gone.
const UNWATCHED: EventFlags = EventFlags::DELETE_SELF
    .union(EventFlags::MOVE_SELF)
    .union(EventFlags::IGNORED);

/// A read of the directories' events: room for many, and at least one
/// whole event of the longest name (inotify(7)).
const EVENTS_READ: usize = 4096;

/// The roots a verified chain is told apart by: whose authority it ends
/// at, and so which part answers for it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Anchors {
    /// The `SubjectPublicKeyInfo` digests of the project's roots.
    project: Vec<Digest>,
    /// The project's roots themselves, DER: what a chain a server presents
    /// without its root is completed by ([`Revocations::presented`]).
    project_roots: Vec<Vec<u8>>,
    /// Those of the organisations' roots the project trusts.
    organisation: Vec<Digest>,
}

impl Anchors {
    /// The project's roots the file at `path` holds, and no organisation's
    /// yet -- their roots and their lists are 05-privaterevocation's: none
    /// where it is not there, a machine of no project's (yet).
    ///
    /// # Errors
    ///
    /// The root's path and why, where it is there and does not read.
    fn project_root(path: &Path) -> Result<Self, Unread> {
        let unread = |why: String| Unread {
            path: path.to_path_buf(),
            why,
        };
        let project = match std::fs::read(path) {
            Ok(pem) => Self::roots(&pem).map_err(|error| unread(atomos_error::said(&error)))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(unread(atomos_error::said(&error))),
        };
        Ok(Self::project(project))
    }

    /// The project's roots `project`, each its key digest and its DER, and
    /// no organisation's.
    fn project(project: Vec<(Digest, Vec<u8>)>) -> Self {
        let (project, project_roots) = project.into_iter().unzip();
        Self {
            project,
            project_roots,
            organisation: Vec::new(),
        }
    }

    /// The roots `project` and `organisation` hold, each PEM, any number
    /// of certificates.
    ///
    /// # Errors
    ///
    /// [`super::Error::Unmade`] where OpenSSL cannot read a root or its key.
    #[cfg(test)]
    pub(crate) fn of(project: &[u8], organisation: &[u8]) -> Result<Self, super::Error> {
        Ok(Self {
            organisation: Self::roots(organisation)?
                .into_iter()
                .map(|(key, _)| key)
                .collect(),
            ..Self::project(Self::roots(project)?)
        })
    }

    /// The certificates `pem` holds, each its key digest and its DER.
    fn roots(pem: &[u8]) -> Result<Vec<(Digest, Vec<u8>)>, super::Error> {
        let roots = X509::stack_from_pem(pem).map_err(super::unmade)?;
        roots
            .iter()
            .map(|root| Ok((subject_key(root)?, root.to_der()?)))
            .collect::<Result<_, ErrorStack>>()
            .map_err(super::unmade)
    }

    /// The project's root that issued `certificate`, where one did and it
    /// is not that root itself: what a chain a server presents is completed
    /// by, as a peer's verification finds it.
    fn project_root_above(&self, certificate: &X509Ref) -> Result<Option<X509>, ErrorStack> {
        let key = subject_key(certificate)?;
        for der in &self.project_roots {
            let root = X509::from_der(der)?;
            if subject_key(&root)? != key
                && certificate.verify(&*root.public_key()?).unwrap_or(false)
            {
                return Ok(Some(root));
            }
        }
        Ok(None)
    }

    /// The anchor of a chain whose root's key digest is `root`.
    fn anchor(&self, root: &Digest) -> Anchor {
        if self.project.contains(root) {
            Anchor::Project
        } else if self.organisation.contains(root) {
            Anchor::Organisation
        } else {
            Anchor::Public
        }
    }
}

/// Where the parts are read from: two directories, each written by its one
/// writer alone, so that neither writer can put the other's part in place
/// (the coordinator's ruling of 2026-12-29 23:52).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Place {
    /// The list's directory, the fetcher's, whose events are watched: its
    /// list alone is read there.
    pub(crate) lists: PathBuf,
    /// The table's directory, the register's writer's, whose events are
    /// watched: its table alone is read there.
    pub(crate) standing: PathBuf,
    /// The image's list, the floor.
    pub(crate) floor: PathBuf,
    /// The project's root, which tells a chain to it from one of the public
    /// web's, read again at each change of it ([`Anchors::project_root`]);
    /// none where the roots are given once, as a test's world gives them.
    pub(crate) root: Option<PathBuf>,
}

impl Place {
    /// The machine's: [`list::DIRECTORY`], [`standing::DIRECTORY`],
    /// [`list::FLOOR`] and [`super::trust::PROJECT_ROOT`].
    #[must_use]
    pub(crate) fn machine() -> Self {
        Self {
            lists: PathBuf::from(list::DIRECTORY),
            standing: PathBuf::from(standing::DIRECTORY),
            floor: PathBuf::from(list::FLOOR),
            root: Some(PathBuf::from(super::trust::PROJECT_ROOT)),
        }
    }

    /// The directory `part` lies in, and its name there: none for a root
    /// the place does not read.
    fn of(&self, part: Part) -> Option<(&Path, &OsStr)> {
        match part {
            Part::List => Some((&self.lists, OsStr::new(LIST))),
            Part::Table => Some((&self.standing, OsStr::new(PROJECT))),
            Part::Root => {
                let root = self.root.as_deref()?;
                Some((root.parent()?, root.file_name()?))
            }
        }
    }

    /// The list's path in its directory.
    fn list(&self) -> PathBuf {
        self.lists.join(LIST)
    }

    /// The table's path in its directory.
    fn project(&self) -> PathBuf {
        self.standing.join(PROJECT)
    }
}

/// Which clock a judgement rests on is late: never a refusal, said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Late {
    /// The list: its filters' signed moment more than
    /// [`list::LATE`] before now (decision 0415 item 7).
    List {
        /// The list's moment.
        as_of: Moment,
    },
    /// The register's standing: no connected table for more than
    /// [`standing::STALE`] (decision 0379 item 8).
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

/// A part that did not read: kept to be said, while the last that read
/// answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unread {
    /// The file.
    pub path: PathBuf,
    /// Why, as the reader or the system said it.
    pub why: String,
}

impl fmt::Display for Unread {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.path.display(), self.why)
    }
}

/// A verified chain, as the one call asks it: each certificate by its
/// hashes, the peer's own besides by its key in CRLite and the timestamps
/// it embeds, and the root it ends at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Described {
    /// The root it ends at.
    anchor: Anchor,
    /// Each certificate, the peer's own first.
    certificates: Vec<Certificate>,
    /// The peer's issuer's key digest.
    issuer: Digest,
    /// The peer's key in CRLite ([`Shared::CrliteKey`]).
    hash: Digest,
    /// The peer's serial's content octets.
    serial: Vec<u8>,
    /// The Certificate Transparency timestamps it embeds: each log and the
    /// moment it gave.
    timestamps: Vec<(Digest, u64)>,
    /// The peer's certificate's subject, as an error names it.
    subject: String,
}

impl Described {
    /// The chain OpenSSL built, `chain`, the peer's own certificate first
    /// and its root last, told apart by `anchors`.
    fn of(chain: &StackRef<X509>, anchors: &Anchors) -> Result<Self, ErrorStack> {
        let certificates = chain.iter().map(described).collect::<Result<Vec<_>, _>>()?;
        let leaf = chain.iter().next().ok_or_else(ErrorStack::get)?;
        let mine = certificates.first().ok_or_else(ErrorStack::get)?;
        // A peer's certificate is issued by the next of the chain; one
        // alone is its own issuer.
        let issuer = certificates.get(1).unwrap_or(mine).subject_key;
        let root = certificates.last().unwrap_or(mine).subject_key;
        let serial = crate::certificate::serial_octets(leaf)?;
        let mut hash = Hashing::shared(Shared::CrliteKey);
        hash.update(&issuer);
        hash.update(&serial);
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
            anchor: anchors.anchor(&root),
            issuer,
            hash: hash.finish(),
            serial,
            timestamps,
            subject: subject(leaf),
            certificates,
        })
    }

    /// The chain as the one call asks it.
    fn chain(&self) -> Chain<'_> {
        Chain {
            anchor: self.anchor,
            leaf: Leaf::new(self.issuer, self.hash, &self.serial, &self.timestamps),
            certificates: &self.certificates,
        }
    }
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

/// The digest of `certificate`'s `SubjectPublicKeyInfo`: what the register
/// names a subject's key by.
fn subject_key(certificate: &X509Ref) -> Result<Digest, ErrorStack> {
    let spki = certificate.public_key()?.public_key_to_der()?;
    Ok(digest::standard(Standard::SpkiPin, &spki))
}

/// The digest of a key's DER `SubjectPublicKeyInfo`, `spki`: what
/// [`Revocations::standing_of`] asks a subject by.
#[must_use]
pub fn key_of(spki: &[u8]) -> Digest {
    digest::standard(Standard::SpkiPin, spki)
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
    Chain(Box<Described>),
    /// A key the register names a subject by, without a chain.
    Key(Digest),
}

impl Judged {
    /// The name an error gives the peer.
    pub(crate) fn subject(&self) -> String {
        match self {
            Self::Chain(described) => described.subject.clone(),
            Self::Key(key) => format!("the key {}", hex::encode(key)),
        }
    }
}

/// What the callback of one handshake found, where it judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Found {
    /// The peer, and its judgement.
    Judged(Judged, Judgement),
    /// A chain OpenSSL found valid that could not be described: refused.
    Undescribed(String),
}

impl Found {
    /// The peer and its judgement, where it was judged: what a connection
    /// made keeps. None for a chain that could not be described, which no
    /// connection is made with.
    pub(crate) fn judged(self) -> Option<(Judged, Judgement)> {
        match self {
            Self::Judged(judged, judgement) => Some((judged, judgement)),
            Self::Undescribed(_) => None,
        }
    }
}

/// What one handshake's callback leaves for the handshake to read.
pub(crate) type Slot = Arc<Mutex<Option<Found>>>;

/// A part the check reads, each from a directory of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    /// The revocation list, in its fetcher's directory.
    List,
    /// The register's table of standing, in its writer's directory.
    Table,
    /// The project's root, which tells a chain to it apart.
    Root,
}

impl Part {
    /// Every part, in the order [`Held::watches`] keeps them.
    const ALL: [Self; 3] = [Self::List, Self::Table, Self::Root];

    /// Its place in [`Held::watches`].
    const fn index(self) -> usize {
        self as usize
    }
}

/// How a part's directory is watched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Watch {
    /// Not: the kernel refused the watch of it and of the directory above,
    /// which each check tries again.
    #[default]
    Not,
    /// Its own directory, by the number inotify gave the watch.
    Directory(i32),
    /// The directory above it, while it is not there: it is watched once
    /// it is made.
    Above(i32),
}

/// What the parts are at the moment, as read.
#[derive(Debug, Default)]
struct Held {
    /// The directories' events, one inotify instance read without
    /// waiting; none while the kernel gives none, which
    /// [`Revocations::unread`] says and each check tries again.
    events: Option<OwnedFd>,
    /// Each part's watch, by [`Part::index`].
    watches: [Watch; 3],
    /// The roots chains are told apart by, as last read.
    anchors: Arc<Anchors>,
    /// The list: the image's floor, or a newer one of the machine's.
    list: Option<Arc<List<Vec<u8>>>>,
    /// Whether the list held is the machine's, not the floor.
    listed: bool,
    /// The standing, followed from table to table.
    standing: Option<Standing>,
    /// The refusals of what did not read, the newest of each file.
    unread: Vec<Unread>,
}

/// The revocation list and the register's standing a process judges by,
/// read from their directories and renewed at each of their events.
pub struct Revocations {
    /// Where the parts lie.
    place: Place,
    /// The parts, and their directories' events.
    held: Mutex<Held>,
}

impl fmt::Debug for Revocations {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Revocations")
            .field("place", &self.place)
            .finish_non_exhaustive()
    }
}

impl Revocations {
    /// The machine's, one for the process: every client and server of it
    /// judges by the same list and follows the same standing.
    #[must_use]
    pub fn machine() -> Arc<Self> {
        static MACHINE: OnceLock<Arc<Revocations>> = OnceLock::new();
        Arc::clone(
            MACHINE.get_or_init(|| Arc::new(Self::watching(Place::machine(), Anchors::default()))),
        )
    }

    /// The parts `place` holds, chains told apart by `anchors` -- or by the
    /// project's root `place` names, where it names one: the directories
    /// watched first, then each part read, so that no part renamed into
    /// place between the two is missed.
    #[must_use]
    pub(crate) fn watching(place: Place, anchors: Anchors) -> Self {
        let revocations = Self {
            place,
            held: Mutex::new(Held {
                anchors: Arc::new(anchors),
                ..Held::default()
            }),
        };
        {
            let mut held = revocations.held();
            revocations.rewatched(&mut held, [false; 3]);
            revocations.read_floor(&mut held);
            revocations.read_list(&mut held);
            revocations.read_table(&mut held);
            revocations.read_root(&mut held);
        }
        revocations
    }

    /// Each part's directory not watched watched anew -- and one whose
    /// directory above told it was `made` --: which are watched now, each
    /// part then to be read again. A directory not there is waited for
    /// through the directory above it; where neither can be watched, why
    /// is kept to be said, in place of its last refusal, and the next
    /// check tries again.
    fn rewatched(&self, held: &mut Held, made: [bool; 3]) -> [bool; 3] {
        let mut anew = [false; 3];
        let due: Vec<(Part, &Path)> = Part::ALL
            .into_iter()
            .filter_map(|part| Some((part, self.place.of(part)?.0)))
            .filter(|(part, _)| match held.watches[part.index()] {
                Watch::Not => true,
                Watch::Above(_) => made[part.index()],
                Watch::Directory(_) => false,
            })
            .collect();
        if due.is_empty() {
            return anew;
        }
        let Held {
            events,
            watches,
            unread,
            ..
        } = held;
        // The instance, made where there is none yet: where the kernel
        // gives none, each directory is said not watched by its answer.
        let events = match events {
            Some(events) => Ok(&*events),
            None => inotify::init(CreateFlags::NONBLOCK).map(|made| &*events.insert(made)),
        };
        for (part, directory) in due {
            let watch = &mut watches[part.index()];
            match events.and_then(|events| inotify::add_watch(events, directory, TOLD)) {
                Ok(number) => {
                    unread.retain(|unread| unread.path != directory);
                    *watch = Watch::Directory(number);
                    anew[part.index()] = true;
                }
                Err(errno) => {
                    *watch = events
                        .ok()
                        .zip(directory.parent())
                        .and_then(|(events, above)| inotify::add_watch(events, above, ABOVE).ok())
                        .map_or(Watch::Not, Watch::Above);
                    refused(unread, directory, errno, *watch != Watch::Not);
                }
            }
        }
        anew
    }

    /// The parts, locked.
    fn held(&self) -> std::sync::MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The parts renewed by their directories' events since the last
    /// check: each part a name of which was told read again, in its own
    /// directory alone. Waits for nothing. A directory made where it was
    /// waited for is watched, and its part read; a watch the directory's
    /// removal ended is dropped, its part read again, and the directory
    /// waited for anew. A queue that overflowed lost names: every part is
    /// read again.
    fn renewed(&self) -> std::sync::MutexGuard<'_, Held> {
        let mut held = self.held();
        let mut new = self.rewatched(&mut held, [false; 3]);
        let (mut made, mut ended) = ([false; 3], [false; 3]);
        for event in held.events.as_ref().map_or_default(told) {
            let overflowed = event.mask.contains(EventFlags::Q_OVERFLOW);
            let gone = event.mask.intersects(UNWATCHED);
            for part in Part::ALL {
                let Some((directory, name)) = self.place.of(part) else {
                    continue;
                };
                let index = part.index();
                match held.watches[index] {
                    Watch::Directory(number) if number == event.watch => {
                        ended[index] |= gone;
                        new[index] |= gone || event.name.as_deref() == Some(name);
                    }
                    Watch::Above(number) if number == event.watch => {
                        ended[index] |= gone;
                        made[index] |= event.name.as_deref() == directory.file_name();
                    }
                    Watch::Directory(_) | Watch::Above(_) | Watch::Not => {}
                }
                new[index] |= overflowed;
                made[index] |= overflowed;
            }
        }
        for part in Part::ALL {
            if ended[part.index()] {
                held.watches[part.index()] = Watch::Not;
            }
        }
        if made.contains(&true) || ended.contains(&true) {
            let anew = self.rewatched(&mut held, made);
            new = std::array::from_fn(|index| new[index] || anew[index]);
        }
        if new[Part::List.index()] {
            self.read_list(&mut held);
        }
        if new[Part::Table.index()] {
            self.read_table(&mut held);
        }
        if new[Part::Root.index()] {
            self.read_root(&mut held);
        }
        held
    }

    /// The machine's list read again: taken where it is no older than the
    /// list held by its filters' moment -- the image's floor at the start
    /// --, refused and said where it is older, so that nothing rolls the
    /// check back to a list before one it took; where it does not read,
    /// the one held answers, the floor where none is.
    fn read_list(&self, held: &mut Held) {
        let path = self.place.list();
        let holding = held.listed;
        match listed(held, &path, holding) {
            Some(list) => match held.list.as_ref().map(|taken| taken.crlite_moment()) {
                Some(taken) if list.crlite_moment() < taken => held.unread.push(Unread {
                    why: format!(
                        "older than the list taken, of {} (milliseconds since 1970): not taken",
                        taken.0
                    ),
                    path,
                }),
                Some(_) | None => {
                    held.list = Some(Arc::new(list));
                    held.listed = true;
                }
            },
            None if held.list.is_none() => self.read_floor(held),
            None => {}
        }
    }

    /// The image's list, the floor, read and held: at the start, and where
    /// no list is held -- it cannot change while the machine runs.
    fn read_floor(&self, held: &mut Held) {
        if let Some(floor) = listed(held, &self.place.floor, false) {
            held.list = Some(Arc::new(floor));
            held.listed = false;
        }
    }

    /// The table read again and followed: what it takes away at once, what
    /// it grants as [`Standing::follow`] says.
    fn read_table(&self, held: &mut Held) {
        let path = self.place.project();
        let read = bounded(&path, standing::LONGEST)
            .map_err(|error| atomos_error::said(&error))
            .and_then(|bytes| Table::read(&bytes).map_err(|unread| atomos_error::said(&unread)));
        let holding = held.standing.is_some();
        if let Some(table) = kept(held, &path, read, holding) {
            match &mut held.standing {
                Some(standing) => {
                    standing.follow(table);
                }
                None => held.standing = Some(Standing::new(table)),
            }
        }
    }

    /// The project's root read again, where the place names one: the roots
    /// it holds, none where it is not there; where it does not read, the
    /// roots last read, and the refusal kept to be said.
    fn read_root(&self, held: &mut Held) {
        let Some(path) = &self.place.root else {
            return;
        };
        held.unread.retain(|unread| &unread.path != path);
        match Anchors::project_root(path) {
            Ok(anchors) => held.anchors = Arc::new(anchors),
            Err(refused) => held.unread.push(refused),
        }
    }

    /// The refusals of the parts that did not read, the newest of each
    /// file: what a program says while the last part that read answers.
    #[must_use]
    pub fn unread(&self) -> Vec<Unread> {
        self.renewed().unread.clone()
    }

    /// The machine's list's moment, where it holds one, and whether it is
    /// late at `now`.
    #[must_use]
    pub fn list(&self, now: SystemTime) -> Option<(Moment, bool)> {
        let held = self.renewed();
        let list = held.list.as_ref()?;
        Some((list.crlite_moment(), list.late(moment(now))))
    }

    /// A descriptor that becomes readable at each change of the parts'
    /// directories, for a program that holds connections open: woken by
    /// it, it judges each connection again
    /// ([`super::Stream::judged_again`]) and takes a new one, which then
    /// watches a directory made since -- one not there yet is waited for
    /// through the directory above it.
    ///
    /// # Errors
    ///
    /// [`super::Error::Unwatched`] where the kernel gives no inotify
    /// instance, or neither a part's directory nor the one above it can be
    /// watched, by the directory's path.
    pub fn watch(&self) -> Result<OwnedFd, super::Error> {
        let directories: Vec<&Path> = Part::ALL
            .into_iter()
            .filter_map(|part| Some(self.place.of(part)?.0))
            .collect();
        each_watched(inotify::init(CreateFlags::NONBLOCK), &directories)
    }

    /// The register's standing of the subject whose key -- the digest of its
    /// `SubjectPublicKeyInfo`, [`key_of`] -- is `key`: the form outside a
    /// handshake, for an issuer before it issues or renews and a port
    /// without TLS, and a key without a chain in one. The same standing
    /// and the same answer as a chain to the project's root has in a
    /// handshake: a key the table does not hold is not admitted.
    #[must_use]
    pub fn standing_of(&self, key: &Digest) -> Judgement {
        self.judge(&Judged::Key(*key), SystemTime::now())
    }

    /// The chain a server presents, `pem` -- its own certificate first,
    /// then those above it -- judged by the one function, as a peer's
    /// handshake judges it: what a server asks of its own chain at its load
    /// and at each change of the parts ([`OwnChain`]; decision 0415 item 5,
    /// the coordinator's ruling of 2026-12-29 19:15). A chain the project's
    /// root issued is completed by that root, as a peer's verification
    /// finds it; any other is told by the last certificate it holds.
    ///
    /// # Errors
    ///
    /// [`super::Error::Unmade`] where `pem` holds no certificate, or
    /// OpenSSL cannot read or describe one.
    pub fn presented(&self, pem: &[u8]) -> Result<Judgement, super::Error> {
        let held = self.renewed();
        let presented = X509::stack_from_pem(pem).map_err(super::unmade)?;
        let mut chain = Stack::new().map_err(super::unmade)?;
        let last = presented.last().cloned();
        for certificate in presented {
            chain.push(certificate).map_err(super::unmade)?;
        }
        if let Some(root) = last
            .map(|last| held.anchors.project_root_above(&last))
            .transpose()
            .map_err(super::unmade)?
            .flatten()
        {
            chain.push(root).map_err(super::unmade)?;
        }
        let described = Described::of(&chain, &held.anchors).map_err(super::unmade)?;
        Ok(judged_by(
            &held,
            &Judged::Chain(Box::new(described)),
            SystemTime::now(),
        ))
    }

    /// `judged` as the parts say now, renewed first: the one function every
    /// path judges a peer by.
    pub(crate) fn judge(&self, judged: &Judged, now: SystemTime) -> Judgement {
        judged_by(&self.renewed(), judged, now)
    }

    /// The chain `context` holds judged, once OpenSSL found it valid
    /// (`verified`, at the peer's own certificate): what every verification
    /// callback of atomos's ends with. Refused where it is revoked, with
    /// `X509_V_ERR_CERT_REVOKED`, or where it cannot be described; the
    /// judgement left in `slot` either way. Any other verdict of OpenSSL's
    /// is handed on unchanged.
    pub(crate) fn verified(
        &self,
        verified: bool,
        context: &mut X509StoreContextRef,
        slot: &Slot,
    ) -> bool {
        if !verified || context.error_depth() != 0 {
            return verified;
        }
        let held = self.renewed();
        let described = context
            .chain()
            .ok_or_else(ErrorStack::get)
            .and_then(|chain| Described::of(chain, &held.anchors));
        let (found, refusal) = judged_outcome(described, |judged| {
            judged_by(&held, judged, SystemTime::now())
        });
        drop(held);
        if let Some(refusal) = refusal {
            context.set_error(refusal);
        }
        let standing = refusal.is_none();
        *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(found);
        standing
    }

    /// A key without a chain -- a [`super::Pinned`] client's machine, a
    /// [`super::Receiver`]'s administrator -- judged by the register's
    /// standing in the handshake `context` verifies, its judgement left in
    /// `slot`: whether it stands; where it does not, refused with
    /// `X509_V_ERR_CERT_REVOKED`, as a revoked chain is.
    pub(crate) fn keyed(
        &self,
        key: Digest,
        context: &mut X509StoreContextRef,
        slot: &Slot,
    ) -> bool {
        let judged = Judged::Key(key);
        let judgement = self.judge(&judged, SystemTime::now());
        let standing = !matches!(judgement.verdict, Verdict::Revoked { .. });
        if !standing {
            context.set_error(X509VerifyResult::CERT_REVOKED);
        }
        *slot.lock().unwrap_or_else(PoisonError::into_inner) =
            Some(Found::Judged(judged, judgement));
        standing
    }
}

/// How a server's own chain stands, as it was last judged: what a
/// server says of each change by a message of its own, so that the
/// machine's status raises an alert at one and clears it at the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Own {
    /// Not revoked, or not known to be.
    Standing,
    /// Revoked.
    Revoked,
    /// Not to be asked of the list at all.
    Unjudged,
}

/// A server's own chain (decision 0415 item 5, the coordinator's ruling of
/// 2026-12-29 19:15): judged by [`Revocations::presented`] at the server's
/// load and at each change of the parts, and said once at each change of
/// how it stands. A server goes on serving while it says so -- refusing
/// would take its service from every client at once --; its clients refuse
/// a revoked certificate by themselves.
pub struct OwnChain {
    /// The parts it is judged by.
    revocations: Arc<Revocations>,
    /// The chain, as the server presents it.
    pem: Vec<u8>,
    /// The server's certificate, by its subject's name.
    subject: String,
    /// The parts' directory's events, waited for.
    events: OwnedFd,
    /// How it stood when last judged; none before the first judgement.
    last: Option<Own>,
}

impl fmt::Debug for OwnChain {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OwnChain")
            .field("subject", &self.subject)
            .field("last", &self.last)
            .finish_non_exhaustive()
    }
}

impl OwnChain {
    /// The chain `pem` judged by `revocations`, their directory watched.
    ///
    /// # Errors
    ///
    /// [`super::Error::Unmade`] where `pem` holds no certificate OpenSSL
    /// reads; [`super::Error::Unwatched`] where a part's directory cannot
    /// be watched.
    pub(crate) fn of(revocations: Arc<Revocations>, pem: &[u8]) -> Result<Self, super::Error> {
        let certificate = X509::from_pem(pem).map_err(super::unmade)?;
        let events = revocations.watch()?;
        Ok(Self {
            revocations,
            pem: pem.to_vec(),
            subject: subject(&certificate),
            events,
            last: None,
        })
    }

    /// The chain judged again: how it stands now and what is to be said,
    /// where that changed since it was last judged -- revoked, standing
    /// again, or not to be asked of the list -- and nothing where it did
    /// not; at the first judgement, nothing where it stands.
    pub fn judged(&mut self) -> Option<(Own, String)> {
        let subject = &self.subject;
        let (now, said) = match self.revocations.presented(&self.pem) {
            Ok(Judgement {
                verdict: Verdict::Revoked { source, as_of },
                ..
            }) => (
                Own::Revoked,
                format!(
                    "the server's own certificate of {subject} is revoked, as {} said, as of {} \
                     (milliseconds since 1970): it is still served, and its clients refuse it",
                    said_by(source),
                    as_of.0
                ),
            ),
            Ok(_) => (
                Own::Standing,
                format!(
                    "the server's own certificate of {subject} stands again: not revoked, or not \
                     known to be"
                ),
            ),
            Err(error) => (
                Own::Unjudged,
                format!(
                    "the server's own certificate of {subject} could not be asked of the \
                     revocation list: {}",
                    atomos_error::said(&error)
                ),
            ),
        };
        let before = self.last.replace(now);
        (before != Some(now) && (before.is_some() || now != Own::Standing)).then_some((now, said))
    }

    /// Waits until a part's directory tells of a change, reads what was
    /// told, and watches the directories anew, so that one made since --
    /// waited for through the directory above it -- is watched itself; where
    /// the kernel refuses that, the watch kept tells what it can.
    ///
    /// # Errors
    ///
    /// What the kernel answered the wait.
    pub fn wait(&mut self) -> Result<(), atomos_syscall_process::Errno> {
        poll(&mut [PollFd::new(&self.events, PollFlags::IN)], None)?;
        let mut buffer = [0_u8; EVENTS_READ];
        while inotify::read_events(&self.events, &mut buffer).is_ok() {}
        if let Ok(events) = self.revocations.watch() {
            self.events = events;
        }
        Ok(())
    }
}

/// `judged` as `held` says it at `now`: the one function every path
/// judges a peer by, through [`Revocations::judge`] and the callback.
fn judged_by(held: &Held, judged: &Judged, now: SystemTime) -> Judgement {
    let now = moment(now);
    let (list, standing) = (held.list.as_deref(), held.standing.as_ref());
    let stale = || {
        standing
            .filter(|standing| standing.stale(now))
            .map(|standing| Late::Standing {
                as_of: standing.moment(),
            })
    };
    match judged {
        Judged::Key(key) => Judgement {
            verdict: standing.map_or(
                Verdict::Unknown {
                    reason: atomos_revocation::Reason::NoList,
                },
                |standing| standing.judge([key]),
            ),
            late: stale(),
        },
        Judged::Chain(described) => {
            let chain = described.chain();
            let late = match chain.anchor {
                Anchor::Public => list.filter(|list| list.late(now)).map(|list| Late::List {
                    as_of: list.crlite_moment(),
                }),
                Anchor::Project => stale(),
                Anchor::Organisation => None,
            };
            Judgement {
                verdict: atomos_revocation::judge(list, standing, &chain),
                late,
            }
        }
    }
}

/// The instance `events` watching each of `directories` -- or the directory
/// above one not there yet --: [`Revocations::watch`]'s. Where the kernel
/// gave no instance, the first directory is said not watched by its
/// answer -- the list's, or [`list::DIRECTORY`] where none is given.
fn each_watched(
    events: Result<OwnedFd, atomos_syscall_process::Errno>,
    directories: &[&Path],
) -> Result<OwnedFd, super::Error> {
    let unwatched =
        |directory: &Path, errno: atomos_syscall_process::Errno| super::Error::Unwatched {
            directory: directory.to_path_buf(),
            why: atomos_error::said(&errno),
        };
    for &directory in directories {
        let instance = events
            .as_ref()
            .map_err(|errno| unwatched(directory, *errno))?;
        inotify::add_watch(instance, directory, TOLD)
            .or_else(|errno| {
                let above = directory.parent().ok_or(errno)?;
                inotify::add_watch(instance, above, ABOVE)
            })
            .map_err(|errno| unwatched(directory, errno))?;
    }
    events.map_err(|errno| unwatched(Path::new(list::DIRECTORY), errno))
}

/// What the instance `events` told since it was last read, without
/// waiting.
fn told(events: &OwnedFd) -> Vec<inotify::Event> {
    let mut buffer = [0_u8; EVENTS_READ];
    let mut told = Vec::new();
    while let Ok(read) = inotify::read_events(events, &mut buffer) {
        told.extend(read);
    }
    told
}

/// `directory` not watched, as the kernel answered `errno` -- and whether
/// the directory `above` it is watched for it: said in `unread`, in place
/// of its last refusal.
fn refused(
    unread: &mut Vec<Unread>,
    directory: &Path,
    errno: atomos_syscall_process::Errno,
    above: bool,
) {
    unread.retain(|unread| unread.path != directory);
    let waited = if above {
        "; waited for through the directory above it"
    } else {
        ""
    };
    unread.push(Unread {
        path: directory.to_path_buf(),
        why: format!("not watched: {}{waited}", atomos_error::said(&errno)),
    });
}

/// Who said a certificate is revoked, as an error names it.
pub(crate) fn said_by(source: atomos_revocation::Source) -> &'static str {
    match source {
        atomos_revocation::Source::Crlite => "Mozilla's CRLite",
        atomos_revocation::Source::OneCrl => "Mozilla's OneCRL",
        atomos_revocation::Source::Register => "the project's admission register",
    }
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
        Found::Judged(judged, judgement) => match judgement.verdict {
            atomos_revocation::Verdict::Revoked { source, as_of } => Some(super::Error::Revoked {
                peer: peer.to_owned(),
                subject: judged.subject(),
                authority: source,
                as_of,
            }),
            _ => None,
        },
        Found::Undescribed(why) => Some(super::Error::Unjudged {
            peer: peer.to_owned(),
            why: why.clone(),
        }),
    }
}

/// What the callback finds of a chain `described`, judged by `judge`, and
/// the result it refuses it with, where it does: revoked, or not described
/// at all -- nothing passes unjudged.
fn judged_outcome(
    described: Result<Described, ErrorStack>,
    judge: impl FnOnce(&Judged) -> Judgement,
) -> (Found, Option<X509VerifyResult>) {
    match described {
        Ok(described) => {
            let judged = Judged::Chain(Box::new(described));
            let judgement = judge(&judged);
            let refusal = matches!(judgement.verdict, Verdict::Revoked { .. })
                .then_some(X509VerifyResult::CERT_REVOKED);
            (Found::Judged(judged, judgement), refusal)
        }
        Err(why) => (
            Found::Undescribed(atomos_error::said(&why)),
            Some(X509VerifyResult::APPLICATION_VERIFICATION),
        ),
    }
}

/// The list at `path`, where it reads; its refusal kept in `held` where it
/// does not ([`kept`]), and its removal where a list read from it is
/// `holding`.
fn listed(held: &mut Held, path: &Path, holding: bool) -> Option<List<Vec<u8>>> {
    let read = bounded(path, list::LONGEST)
        .map_err(|error| atomos_error::said(&error))
        .and_then(|bytes| List::read(bytes).map_err(|unread| atomos_error::said(&unread)));
    kept(held, path, read, holding)
}

/// `path`'s bytes, at most `bound` and one more -- what a reader refuses
/// as too long --, or what the system answered. Only a regular file is
/// read: it is opened without waiting, so that nothing put in its place --
/// a FIFO -- holds the check, and every handshake waiting on it.
fn bounded(path: &Path, bound: usize) -> Result<Vec<u8>, std::io::Error> {
    let file = File::options()
        .read(true)
        .custom_flags(OFlags::NONBLOCK.bits().cast_signed())
        .open(path)?;
    let kind = file.metadata()?.file_type();
    if !kind.is_file() {
        let what = if kind.is_dir() {
            "a directory, not a file"
        } else {
            "not a regular file"
        };
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, what));
    }
    let mut bytes = Vec::new();
    let most = u64::try_from(bound).unwrap_or(u64::MAX).saturating_add(1);
    file.take(most).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// `read` of `path`: its value, the file's refusal forgotten; or none, its
/// refusal kept in `held`. A file that is not there is no refusal -- the
/// verdict says no part is there --, unless a part read from it is
/// `holding`: then its removal is said, the last that read answering.
fn kept<T>(held: &mut Held, path: &Path, read: Result<T, String>, holding: bool) -> Option<T> {
    held.unread.retain(|unread| unread.path != path);
    match read {
        Ok(value) => Some(value),
        Err(why) => {
            if path.exists() {
                held.unread.push(Unread {
                    path: path.to_path_buf(),
                    why,
                });
            } else if holding {
                held.unread.push(Unread {
                    path: path.to_path_buf(),
                    why: "not there any more: the last that read answers".to_owned(),
                });
            }
            None
        }
    }
}

/// `now` as the list's and the table's moments count: milliseconds since
/// 1970, nought before it.
fn moment(now: SystemTime) -> Moment {
    let since = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    Moment(u64::try_from(since.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::{Duration, SystemTime};

    use atomos_openssl::asn1::{Asn1Object, Asn1OctetString, Asn1Time};
    use atomos_openssl::bn::BigNum;
    use atomos_openssl::ec::EcGroup;
    use atomos_openssl::error::ErrorStack;
    use atomos_openssl::nid::Nid;
    use atomos_openssl::pkey::{PKey, Private};
    use atomos_openssl::x509::extension::{BasicConstraints, SubjectAlternativeName};
    use atomos_openssl::x509::{X509, X509Extension, X509NameBuilder};
    use atomos_revocation::list::{self, Contents};
    use atomos_revocation::standing::{Standing, Table};
    use atomos_revocation::{Moment, Reason, Source, Verdict};
    use proptest::prelude::*;

    use super::{
        Anchors, Described, Digest, Found, Judged, Judgement, Late, Own, OwnChain, Place,
        Revocations, Slot, Unread, judged_outcome, key_of, moment,
    };
    use crate::tls::{Client, Error, Server};

    /// The name the world's server is asked by.
    const HOST: &str = "revoked.test";

    /// The log the world's leaves were logged in, and the moment it gave.
    const LOG: Digest = [7; 32];

    /// The moment the world's log gave its leaves, in milliseconds.
    const LOGGED: u64 = 1_767_225_600_000;

    /// The world's list's moment: the filters' and OneCRL's.
    const LISTED: Moment = Moment(1_767_312_000_000);

    /// A certificate of the world: its key, and itself.
    struct Minted {
        key: PKey<Private>,
        certificate: X509,
    }

    impl Minted {
        /// Its key digest, as the register names it.
        fn key(&self) -> Digest {
            key_of(&self.key.public_key_to_der().expect("its key"))
        }

        /// Its private key's PKCS #8 PEM.
        fn key_pem(&self) -> Vec<u8> {
            self.key
                .private_key_to_pem_pkcs8()
                .expect("its key")
                .expose_secret()
                .to_vec()
        }

        /// Its PEM.
        fn pem(&self) -> Vec<u8> {
            self.certificate.to_pem().expect("its PEM")
        }
    }

    /// A certificate named `name`, its serial `serial`, issued by `issuer`
    /// -- itself where none --, an authority where `authority`, else a
    /// server's for [`HOST`] embedding `logged`'s timestamps.
    fn minted(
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

    /// A CRLite filter in Mozilla's encoding 3 that covers [`LOG`] around
    /// [`LOGGED`] and enrols one issuer, whose `revoked` serials -- each its
    /// content octets -- alone it holds: an inverted block whose exact
    /// column is nought, so that every key of the issuer is in its
    /// complement but those its exceptions list.
    fn filter(issuer: &Digest, revoked: &[&[u8]]) -> Vec<u8> {
        let word = |bytes: &mut Vec<u8>, value: u64| bytes.extend_from_slice(&value.to_le_bytes());
        let mut bytes = vec![3, 0];
        // The coverage: one log.
        word(&mut bytes, 1);
        bytes.extend_from_slice(&LOG);
        word(&mut bytes, LOGGED - 60_000);
        word(&mut bytes, LOGGED + 60_000);
        // The index: one block, its key, its widths and places, inverted.
        word(&mut bytes, 1);
        word(&mut bytes, 32);
        bytes.extend_from_slice(issuer);
        for value in [1, 1, 0, 0, 0] {
            word(&mut bytes, value);
        }
        bytes.push(1);
        word(&mut bytes, u64::try_from(revoked.len()).expect("few"));
        for serial in revoked {
            word(&mut bytes, u64::try_from(serial.len()).expect("short"));
            bytes.extend_from_slice(serial);
        }
        // No approximate column; an exact column of no word.
        word(&mut bytes, 0);
        word(&mut bytes, 0);
        bytes
    }

    /// The world: a root, an intermediate under it, and two servers under
    /// that, logged in [`LOG`] -- one whose serial the filter lists.
    /// Where the parts of a world in `directory` lie: the list's
    /// directory, the table's and the floor, each in it.
    fn place_in(directory: &Path) -> Place {
        Place {
            lists: directory.join("revocation"),
            standing: directory.join("standing"),
            floor: directory.join("floor"),
            root: None,
        }
    }

    /// The place of a world in `directory`, its two directories made, as
    /// the image lays them.
    pub(crate) fn laid_in(directory: &Path) -> Place {
        let place = place_in(directory);
        for directory in [&place.lists, &place.standing] {
            std::fs::create_dir_all(directory).expect("the directory");
        }
        place
    }

    struct World {
        root: Minted,
        intermediate: Minted,
        revoked: Minted,
        standing: Minted,
        directory: tempfile::TempDir,
    }

    impl World {
        /// The world, its directory holding nothing yet.
        fn new() -> Self {
            let root = minted("a root", 1, None, true, &[]);
            let intermediate = minted("an intermediate", 2, Some(&root), true, &[]);
            let revoked = minted("revoked", 3, Some(&intermediate), false, &[(LOG, LOGGED)]);
            let standing = minted("standing", 4, Some(&intermediate), false, &[(LOG, LOGGED)]);
            let directory = tempfile::tempdir().expect("a directory");
            laid_in(directory.path());
            Self {
                root,
                intermediate,
                revoked,
                standing,
                directory,
            }
        }

        /// Where its parts lie, each in its own directory, the floor beside
        /// them.
        fn place(&self) -> Place {
            place_in(self.directory.path())
        }

        /// The list at `moment`, its filter holding the revoked server's
        /// serial and OneCRL listing `onecrl`'s certificates by issuer and
        /// serial, written as the fetcher writes it -- beside, then renamed
        /// into place -- at `path`.
        fn list(&self, path: &Path, moment: Moment, onecrl: &[&Minted]) {
            let issuer = self.intermediate.key();
            let filter = filter(&issuer, &[&[3]]);
            let issuer_serial = onecrl
                .iter()
                .map(|minted| {
                    let described = super::described(&minted.certificate).expect("described");
                    described.issuer_serial
                })
                .collect();
            let bytes = list::write(&Contents {
                crlite_moment: moment,
                onecrl_moment: moment,
                issuer_serial,
                subject_and_key: Vec::new(),
                filters: vec![&filter],
            })
            .expect("a list");
            replaced(path, &bytes);
        }

        /// The table of standing at `moment` holding `subjects`, renamed into
        /// place.
        fn table(&self, moment: Moment, subjects: &[Digest]) {
            let table = Table::new(moment, subjects).expect("a table");
            replaced(&self.place().project(), &table.write());
        }

        /// The revocations of the world, chains to `project` roots its
        /// project's.
        fn revocations(&self, project: &[&Minted]) -> Arc<Revocations> {
            let pem: Vec<u8> = project.iter().flat_map(|root| root.pem()).collect();
            let anchors = Anchors::of(&pem, b"").expect("anchors");
            Arc::new(Revocations::watching(self.place(), anchors))
        }

        /// A handshake with the server presenting `server` and the
        /// intermediate, judged by `revocations`: the client's outcome and
        /// the server's.
        fn handshake(
            &self,
            server: &Minted,
            revocations: &Arc<Revocations>,
        ) -> (Result<Option<Judgement>, Error>, Result<(), Error>) {
            let mut chain = server.pem();
            chain.extend(self.intermediate.pem());
            let key = server.key_pem();
            let serving = Server::presenting(&chain, &key).expect("a server");
            let client = Client::trusting_only(&self.root.pem())
                .expect("a client")
                .judging(Arc::clone(revocations));
            let (near, far) = UnixStream::pair().expect("a pair");
            let accepted = std::thread::spawn(move || serving.accept(far).map(|_| ()));
            let connected = client
                .connect(HOST, near)
                .map(|stream| stream.revocation().copied());
            (connected, accepted.join().expect("the server"))
        }
    }

    /// `bytes` written beside `path`, then renamed onto it: the one event
    /// the directory tells of it.
    fn replaced(path: &Path, bytes: &[u8]) {
        use std::io::Write as _;

        use atomos_syscall_process::replacement::{Attributes, Existing, replace};
        replace(
            path,
            Attributes::mode(0o644),
            Existing::Replaced,
            |mut file| file.write_all(bytes),
        )
        .expect("replaced");
    }

    /// Revocations of `directory` whose table of standing, at `moment`,
    /// holds `subjects`: what a test of a key without a chain judges by.
    pub(crate) fn standing(
        directory: &Path,
        moment: Moment,
        subjects: &[Digest],
    ) -> Arc<Revocations> {
        let table = Table::new(moment, subjects).expect("a table");
        let place = laid_in(directory);
        replaced(&place.project(), &table.write());
        Arc::new(Revocations::watching(place, Anchors::default()))
    }

    /// The verdict of a judgement made.
    fn verdict(made: &Result<Option<Judgement>, Error>) -> Option<Verdict> {
        made.as_ref()
            .ok()
            .and_then(|judgement| judgement.map(|judgement| judgement.verdict))
    }

    /// Verifies: REQ-REVOCATION-20. Technique: partition. Oracle: specification.
    ///
    /// Its classes are a revoked leaf and a standing one. By
    /// decision 0415 item 5 and RFC 8446 section 6.2: a server whose
    /// certificate the list's filter holds is refused with
    /// `certificate_revoked`, named, with CRLite's moment; one it does not
    /// hold is taken, not revoked as of that moment.
    #[test]
    fn a_server_the_filter_holds_is_refused_with_certificate_revoked_and_another_is_taken() {
        let world = World::new();
        world.list(&world.place().list(), LISTED, &[]);
        let revocations = world.revocations(&[]);
        let (client, server) = world.handshake(&world.revoked, &revocations);
        match client {
            Err(Error::Revoked {
                peer,
                subject,
                authority,
                as_of,
            }) => {
                assert_eq!((peer.as_str(), subject.as_str()), (HOST, "revoked"));
                assert_eq!((authority, as_of), (Source::Crlite, LISTED));
            }
            other => panic!("refused as revoked, not {other:?}"),
        }
        let alert = server
            .expect_err("the server heard the refusal")
            .to_string();
        assert!(alert.contains("certificate revoked"), "{alert}");
        let (client, server) = world.handshake(&world.standing, &revocations);
        server.expect("the standing server's handshake");
        assert_eq!(
            client.expect("taken"),
            Some(Judgement {
                verdict: Verdict::NotRevoked {
                    source: Source::Crlite,
                    as_of: LISTED
                },
                late: Some(Late::List { as_of: LISTED })
            })
        );
    }

    /// Verifies: REQ-REVOCATION-20. Technique: partition. Oracle: specification.
    ///
    /// By decision 0415 item 5: an intermediate
    /// OneCRL lists revokes every chain through it, whatever CRLite says
    /// of the leaf.
    #[test]
    fn an_intermediate_onecrl_lists_revokes_the_chain_through_it() {
        let world = World::new();
        world.list(&world.place().list(), LISTED, &[&world.intermediate]);
        let revocations = world.revocations(&[]);
        let (client, _) = world.handshake(&world.standing, &revocations);
        assert!(
            matches!(
                client,
                Err(Error::Revoked {
                    authority: Source::OneCrl,
                    as_of: LISTED,
                    ..
                })
            ),
            "{client:?}"
        );
    }

    /// Verifies: REQ-REVOCATION-21. Technique: partition. Oracle: specification.
    ///
    /// Its classes are the reasons. By decision 0415 item 7:
    /// what the list cannot answer is taken and said with its reason --
    /// no list, no timestamp, a moment outside the coverage, an issuer not
    /// enrolled, an organisation's root.
    #[test]
    fn what_the_list_cannot_answer_is_taken_and_said_with_its_reason() {
        let world = World::new();
        let revocations = world.revocations(&[]);
        let unknown = |reason| Some(Verdict::Unknown { reason });
        let (client, _) = world.handshake(&world.revoked, &revocations);
        assert_eq!(verdict(&client), unknown(Reason::NoList));
        world.list(&world.place().list(), LISTED, &[]);
        let unlogged = minted("unlogged", 5, Some(&world.intermediate), false, &[]);
        assert_eq!(
            verdict(&world.handshake(&unlogged, &revocations).0),
            unknown(Reason::NoTimestamp)
        );
        let later = minted(
            "later",
            6,
            Some(&world.intermediate),
            false,
            &[(LOG, LOGGED + 3_600_000)],
        );
        assert_eq!(
            verdict(&world.handshake(&later, &revocations).0),
            unknown(Reason::NotCovered)
        );
        let elsewhere = minted("another issuer", 7, Some(&world.root), true, &[]);
        let unenrolled = minted("unenrolled", 3, Some(&elsewhere), false, &[(LOG, LOGGED)]);
        let mut chain = unenrolled.pem();
        chain.extend(elsewhere.pem());
        let serving = Server::presenting(&chain, &unenrolled.key_pem()).expect("a server");
        let client = Client::trusting_only(&world.root.pem())
            .expect("a client")
            .judging(Arc::clone(&revocations));
        let (near, far) = UnixStream::pair().expect("a pair");
        let accepted = std::thread::spawn(move || serving.accept(far).map(|_| ()));
        let connected = client
            .connect(HOST, near)
            .map(|stream| stream.revocation().copied());
        accepted.join().expect("the server").expect("accepted");
        assert_eq!(verdict(&connected), unknown(Reason::NotEnrolled));
        let organisation = Arc::new(Revocations::watching(
            world.place(),
            Anchors::of(b"", &world.root.pem()).expect("anchors"),
        ));
        assert_eq!(
            verdict(&world.handshake(&world.revoked, &organisation).0),
            unknown(Reason::PrivateAnchor)
        );
    }

    /// Verifies: REQ-REVOCATION-27. Technique: state-transition. Oracle: specification.
    ///
    /// By decision 0415 item 5 as the coordinator ruled on 2026-12-29: a
    /// server's own chain is judged as its clients judge it, at its load
    /// and again at each change of the parts, and said once at each change
    /// of how it stands -- revoked, no longer revoked, not to be asked --
    /// and nothing where it stands at its load or has not changed.
    #[test]
    fn a_server_s_own_chain_is_judged_at_its_load_and_each_change_and_said_once() {
        use crate::tls::NtsServer;

        let world = World::new();
        world.list(&world.place().list(), LISTED, &[]);
        let revocations = world.revocations(&[]);
        let presented = |server: &Minted| {
            let mut chain = server.pem();
            chain.extend(world.intermediate.pem());
            chain
        };
        // Revoked at its load: said, and not again while it stays so.
        let mut revoked =
            OwnChain::of(Arc::clone(&revocations), &presented(&world.revoked)).expect("watched");
        let (now, said) = revoked.judged().expect("said at its load");
        assert_eq!(now, Own::Revoked);
        assert_eq!(
            said,
            format!(
                "the server's own certificate of revoked is revoked, as Mozilla's CRLite said, as \
                 of {} (milliseconds since 1970): it is still served, and its clients refuse it",
                LISTED.0
            )
        );
        assert_eq!(revoked.judged(), None);
        assert!(format!("{revoked:?}").starts_with("OwnChain { subject: \"revoked\""));
        // Standing at its load, through the NTS server that presents it:
        // nothing said; revoked by a new list, then standing again.
        let key = world.standing.key_pem();
        let server = NtsServer::presenting(&presented(&world.standing), &key)
            .expect("a server")
            .judging(Arc::clone(&revocations));
        let mut standing = server.own_chain().expect("watched");
        assert_eq!(standing.judged(), None);
        world.list(
            &world.place().list(),
            Moment(LISTED.0 + 1),
            &[&world.intermediate],
        );
        standing.wait().expect("told");
        let (now, said) = standing.judged().expect("said at the change");
        assert_eq!(now, Own::Revoked);
        assert!(
            said.contains("is revoked, as Mozilla's OneCRL said"),
            "{said}"
        );
        world.list(&world.place().list(), Moment(LISTED.0 + 2), &[]);
        standing.wait().expect("told");
        assert_eq!(
            standing.judged(),
            Some((
                Own::Standing,
                "the server's own certificate of standing stands again: not revoked, or not known \
                 to be"
                    .to_owned()
            ))
        );
        // A chain that cannot be asked of the list is said so, once.
        let mut broken = presented(&world.standing);
        broken.extend(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
        let mut unjudged = OwnChain::of(Arc::clone(&revocations), &broken).expect("watched");
        let (now, said) = unjudged.judged().expect("said");
        assert_eq!(now, Own::Unjudged);
        assert!(
            said.starts_with(
                "the server's own certificate of standing could not be asked of the revocation \
                 list: "
            ),
            "{said}"
        );
        assert_eq!(unjudged.judged(), None);
        // A directory that cannot be watched, nor the one above it, leaves
        // the server nothing to follow, said by the directory's name; one
        // not there yet is waited for through the one above it.
        let absent = place_in(&world.directory.path().join("absent"));
        let followed = |place: &Place| {
            let revocations = Arc::new(Revocations::watching(place.clone(), Anchors::default()));
            OwnChain::of(revocations, &presented(&world.standing))
        };
        match followed(&absent) {
            Err(Error::Unwatched { directory, .. }) => assert_eq!(directory, absent.lists),
            other => panic!("unwatched, not {other:?}"),
        }
        std::fs::create_dir_all(&absent.lists).expect("the list's directory");
        let mut waiting = followed(&absent).expect("the table's waited for");
        assert_eq!(waiting.judged(), None);
        std::fs::create_dir(&absent.standing).expect("the table's directory");
        waiting.wait().expect("told");
        // Watched now itself: a table put in it wakes the server.
        replaced(
            &absent.project(),
            &Table::new(LISTED, &[[1; 32]]).expect("a table").write(),
        );
        waiting.wait().expect("told");
        // Every directory gone, and the one above them: the wait is told,
        // no new watch can be made, and the one kept is waited on still.
        std::fs::remove_dir_all(world.directory.path().join("absent")).expect("removed");
        waiting.wait().expect("told");
    }

    /// Verifies: REQ-REVOCATION-27. Technique: partition. Oracle: specification.
    ///
    /// By decision 0415 items 5 and 6: a chain a server presents without
    /// its root is completed by the project's root that issued it, as a
    /// peer's verification finds it, and judged by the register's
    /// standing; one that holds the root is not completed twice; one
    /// another root issued is told public.
    #[test]
    fn a_presented_chain_is_completed_by_the_project_s_root_that_issued_it() {
        let world = World::new();
        let leaf = minted("a project server", 9, Some(&world.root), false, &[]);
        let revocations = world.revocations(&[&world.root]);
        let (root, own) = (world.root.key(), leaf.key());
        world.table(LISTED, &[root, own]);
        let standing = |pem: &[u8]| revocations.presented(pem).expect("judged").verdict;
        let register = Verdict::NotRevoked {
            source: Source::Register,
            as_of: LISTED,
        };
        assert_eq!(standing(&leaf.pem()), register);
        let mut whole = leaf.pem();
        whole.extend(world.root.pem());
        assert_eq!(standing(&whole), register);
        world.table(Moment(LISTED.0 + 1), &[root]);
        assert_eq!(
            standing(&leaf.pem()),
            Verdict::Revoked {
                source: Source::Register,
                as_of: Moment(LISTED.0 + 1)
            }
        );
        let other = minted("another root", 10, None, true, &[]);
        let elsewhere = minted("elsewhere", 11, Some(&other), false, &[]);
        assert_eq!(
            standing(&elsewhere.pem()),
            Verdict::Unknown {
                reason: Reason::NoList
            }
        );
        assert!(matches!(
            revocations.presented(b""),
            Err(Error::Unmade { .. })
        ));
    }

    /// Verifies: REQ-REVOCATION-22. Technique: state-transition. Oracle: specification.
    ///
    /// The image's floor cannot change while the machine runs: it is read
    /// at the start alone. No list older than the one taken is taken -- the
    /// floor's, or the machine's -- so that nothing rolls the check back:
    /// it is said, and the list taken answers.
    #[test]
    fn the_floor_is_read_once_and_no_list_older_than_the_one_taken_is_taken() {
        let world = World::new();
        let place = world.place();
        let floor = Moment(LISTED.0 - 1);
        world.list(&place.floor, floor, &[]);
        let revocations = world.revocations(&[]);
        let now = SystemTime::UNIX_EPOCH + Duration::from_millis(LISTED.0);
        assert_eq!(revocations.list(now), Some((floor, false)));
        // The floor broken under the running machine: never read again.
        replaced(&place.floor, b"not a list");
        world.list(&place.list(), LISTED, &[]);
        assert_eq!(revocations.list(now), Some((LISTED, false)));
        assert_eq!(revocations.unread(), []);
        // Older than the list taken, then than the floor: neither taken,
        // each said, and the floor not read.
        for older in [Moment(LISTED.0 - 1), Moment(LISTED.0 - 2)] {
            world.list(&place.list(), older, &[]);
            assert_eq!(revocations.list(now), Some((LISTED, false)));
            let unread = revocations.unread();
            assert_eq!(unread.len(), 1, "{unread:?}");
            assert_eq!(unread[0].path, place.list());
            assert_eq!(
                unread[0].why,
                format!(
                    "older than the list taken, of {} (milliseconds since 1970): not taken",
                    LISTED.0
                )
            );
        }
        // As new as the one taken, or newer: taken, and nothing said.
        for newer in [LISTED, Moment(LISTED.0 + 1)] {
            world.list(&place.list(), newer, &[]);
            assert_eq!(revocations.list(now), Some((newer, false)));
            assert_eq!(revocations.unread(), []);
        }
    }

    /// Verifies: REQ-REVOCATION-27. Technique: fault-injection. Oracle: specification.
    ///
    /// By inotify(7): where the kernel gives no instance -- the user holds
    /// as many as it allows --, a program's watch is refused, said by the
    /// first directory it would have watched.
    #[test]
    fn no_instance_refuses_the_watch_by_the_first_directory() {
        let directory = tempfile::tempdir().expect("a directory");
        for (directories, said) in [
            (vec![directory.path()], directory.path()),
            (Vec::new(), Path::new(list::DIRECTORY)),
        ] {
            match super::each_watched(Err(atomos_syscall_process::Errno::MFILE), &directories) {
                Err(Error::Unwatched { directory, why }) => {
                    assert_eq!(directory, said);
                    assert_eq!(
                        why,
                        atomos_error::said(&atomos_syscall_process::Errno::MFILE)
                    );
                }
                other => panic!("unwatched, not {other:?}"),
            }
        }
    }

    /// Verifies: REQ-REVOCATION-22. Technique: fault-injection. Oracle: specification.
    ///
    /// A part removed is said, the last that read answering; a part that
    /// is no regular file -- a FIFO, which would hold every handshake on
    /// its open -- is refused at once and said.
    #[test]
    fn a_part_removed_or_no_file_is_said_and_the_last_that_read_answers() {
        let world = World::new();
        let place = world.place();
        let now = SystemTime::UNIX_EPOCH + Duration::from_millis(LISTED.0);
        world.list(&place.list(), LISTED, &[]);
        world.table(LISTED, &[[1; 32]]);
        let revocations = world.revocations(&[]);
        assert_eq!(revocations.unread(), []);
        let standing = Verdict::NotRevoked {
            source: Source::Register,
            as_of: LISTED,
        };
        for path in [place.list(), place.project()] {
            std::fs::remove_file(&path).expect("removed");
        }
        assert_eq!(revocations.list(now), Some((LISTED, false)));
        assert_eq!(revocations.standing_of(&[1; 32]).verdict, standing);
        let unread = revocations.unread();
        assert_eq!(
            unread
                .iter()
                .map(|unread| (unread.path.clone(), unread.why.as_str()))
                .collect::<Vec<_>>(),
            [
                (
                    place.list(),
                    "not there any more: the last that read answers"
                ),
                (
                    place.project(),
                    "not there any more: the last that read answers"
                ),
            ]
        );
        // Each made beside and renamed into place, as a part is.
        for path in [place.list(), place.project()] {
            let beside = path.with_extension("fifo");
            atomos_syscall::fs::mknodat(
                atomos_syscall::fs::CWD,
                beside.as_path(),
                atomos_syscall::fs::FileType::Fifo,
                atomos_syscall::fs::Mode::from_raw_mode(0o600),
                0,
            )
            .expect("a FIFO");
            atomos_syscall_process::replacement::moved(
                atomos_syscall_process::replacement::Name::path(&beside),
                atomos_syscall_process::replacement::Name::path(&path),
                atomos_syscall_process::replacement::Existing::Replaced,
            )
            .expect("renamed into place");
        }
        assert_eq!(revocations.list(now), Some((LISTED, false)));
        assert_eq!(revocations.standing_of(&[1; 32]).verdict, standing);
        let unread = revocations.unread();
        assert_eq!(unread.len(), 2, "{unread:?}");
        assert!(
            unread
                .iter()
                .all(|unread| unread.why == "not a regular file"),
            "{unread:?}"
        );
    }

    /// Verifies: REQ-REVOCATION-22. Technique: state-transition. Oracle: specification.
    ///
    /// The project's root is read again at each change of it: a process
    /// that started before its machine was given one tells chains to it
    /// apart from then on -- by the register's standing, not the list's --,
    /// without starting again; a root removed is none again.
    #[test]
    fn a_project_root_given_after_the_start_is_taken_at_its_event() {
        let world = World::new();
        let roots = world.directory.path().join("roots");
        std::fs::create_dir(&roots).expect("the roots' directory");
        let place = Place {
            root: Some(roots.join("root.crt")),
            ..world.place()
        };
        // The table withdrew the leaf: only its root and intermediate stand.
        world.table(LISTED, &[world.root.key(), world.intermediate.key()]);
        let revocations = Revocations::watching(place.clone(), Anchors::default());
        let mut chain = world.standing.pem();
        chain.extend(world.intermediate.pem());
        let unknown = Verdict::Unknown {
            reason: Reason::NoList,
        };
        let withdrawn = Verdict::Revoked {
            source: Source::Register,
            as_of: LISTED,
        };
        let verdict = || revocations.presented(&chain).expect("judged").verdict;
        // No root: a chain of the public web's, which no list answers.
        assert_eq!(verdict(), unknown);
        replaced(place.root.as_ref().expect("a root"), &world.root.pem());
        assert_eq!(verdict(), withdrawn);
        assert_eq!(revocations.unread(), []);
        std::fs::remove_file(place.root.as_ref().expect("a root")).expect("removed");
        assert_eq!(verdict(), unknown);
    }

    /// Verifies: REQ-REVOCATION-22. Technique: state-transition. Oracle: specification.
    ///
    /// By decision 0415 item 4: a list
    /// renamed into place is taken at the next check, by the directory's
    /// event; the newer of it and the floor answers, and no older one is
    /// taken; one that does not read leaves the last that did, and is said.
    #[test]
    fn a_new_list_is_taken_at_the_next_check_and_one_that_does_not_read_is_said() {
        let world = World::new();
        let place = world.place();
        world.list(&place.floor, Moment(LISTED.0 - 1), &[]);
        let revocations = world.revocations(&[]);
        let now = SystemTime::UNIX_EPOCH + Duration::from_millis(LISTED.0);
        assert_eq!(revocations.list(now), Some((Moment(LISTED.0 - 1), false)));
        world.list(&place.list(), LISTED, &[]);
        assert_eq!(revocations.list(now), Some((LISTED, false)));
        // An older list renamed into place is not taken: the one taken
        // answers, late in time, never rolled back.
        let older = Moment(LISTED.0 - 2);
        world.list(&place.list(), older, &[]);
        assert_eq!(revocations.list(now), Some((LISTED, false)));
        replaced(&place.list(), b"not a list");
        let late = now + Duration::from_millis(list::LATE + 1);
        assert_eq!(revocations.list(late), Some((LISTED, true)));
        let unread = revocations.unread();
        assert_eq!(unread.len(), 1, "{unread:?}");
        assert_eq!(unread[0].path, place.list());
        assert_eq!(
            unread[0].to_string(),
            format!(
                "{}: at byte 0: not atomos-revocation-list, whose first line is its name",
                place.list().display()
            )
        );
        world.list(&place.list(), LISTED, &[]);
        assert_eq!(revocations.unread(), []);
        // A list that cannot be read at all -- a directory by its name --
        // is said by the system's word.
        let odd = laid_in(&world.directory.path().join("odd"));
        std::fs::create_dir_all(odd.list()).expect("a directory by the list's name");
        let unread = Revocations::watching(odd.clone(), Anchors::default()).unread();
        assert_eq!(unread.len(), 1, "{unread:?}");
        assert_eq!(unread[0].path, odd.list());
        assert!(unread[0].why.contains("directory"), "{unread:?}");
    }

    /// Verifies: REQ-REVOCATION-22. Technique: partition. Oracle: specification.
    ///
    /// By inotify(7): a directory that is not there is said, not watched,
    /// and the part in it is none; once it is made, the next check
    /// watches it and takes its part -- each directory on its own; moved
    /// away, the watch ends, the last list that read stands, and the
    /// directory made again is watched again.
    #[test]
    fn a_directory_that_is_not_there_is_said_and_holds_nothing() {
        use atomos_syscall_process::replacement::{Existing, Name, moved};

        let world = World::new();
        let above = world.directory.path().join("absent");
        let place = place_in(&above);
        let revocations = Revocations::watching(place.clone(), Anchors::default());
        assert_eq!(
            format!("{revocations:?}"),
            format!("Revocations {{ place: {place:?}, .. }}")
        );
        let unwatched = |revocations: &Revocations, waited: bool| -> Vec<PathBuf> {
            let unread = revocations.unread();
            assert!(
                unread
                    .iter()
                    .all(|unread| unread.why.starts_with("not watched: ")
                        && unread.why.ends_with("through the directory above it") == waited),
                "{unread:?}"
            );
            unread.into_iter().map(|unread| unread.path).collect()
        };
        // Neither the directories nor the one above them: said, and tried
        // again at each check.
        assert_eq!(
            unwatched(&revocations, false),
            [place.lists.clone(), place.standing.clone()]
        );
        assert_eq!(revocations.list(SystemTime::now()), None);
        assert!(revocations.watch().is_err());
        assert_eq!(
            revocations.standing_of(&[1; 32]).verdict,
            Verdict::Unknown {
                reason: Reason::NoList
            }
        );
        // The directory above made: each is waited for through it.
        std::fs::create_dir(&above).expect("the directory above");
        assert_eq!(
            unwatched(&revocations, true),
            [place.lists.clone(), place.standing.clone()]
        );
        assert!(revocations.watch().is_ok());
        let now = SystemTime::UNIX_EPOCH + Duration::from_millis(LISTED.0);
        let made = |moment: Moment| {
            std::fs::create_dir(&place.lists).expect("the directory");
            world.list(&place.list(), moment, &[]);
        };
        // The list's directory made: its list taken, the table's still
        // said.
        made(LISTED);
        assert_eq!(revocations.list(now), Some((LISTED, false)));
        assert_eq!(
            unwatched(&revocations, true),
            std::slice::from_ref(&place.standing)
        );
        // The table's made, with a table: taken at the next check.
        std::fs::create_dir(&place.standing).expect("the directory");
        replaced(
            &place.project(),
            &Table::new(LISTED, &[[1; 32]]).expect("a table").write(),
        );
        assert_eq!(
            revocations.standing_of(&[1; 32]).verdict,
            Verdict::NotRevoked {
                source: Source::Register,
                as_of: LISTED
            }
        );
        assert_eq!(revocations.unread(), []);
        let away = world.directory.path().join("away");
        moved(
            Name::path(&place.lists),
            Name::path(&away),
            Existing::Refused,
        )
        .expect("moved away");
        assert_eq!(revocations.list(now), Some((LISTED, false)));
        let newer = Moment(LISTED.0 + 1);
        made(newer);
        assert_eq!(revocations.list(now), Some((newer, false)));
        let newest = Moment(LISTED.0 + 2);
        world.list(&place.list(), newest, &[]);
        assert_eq!(revocations.list(now), Some((newest, false)));
        assert_eq!(revocations.unread(), []);
    }

    /// Verifies: REQ-REVOCATION-22. Technique: partition. Oracle: specification.
    ///
    /// By the coordinator's ruling of 2026-12-29 23:52: each part is read
    /// in its own directory alone, which its own writer alone writes -- a
    /// table put in the list's directory, by its name, is never read, nor
    /// a list in the table's, whatever their events say.
    #[test]
    fn a_part_in_the_other_part_s_directory_is_not_read() {
        let world = World::new();
        let place = world.place();
        let now = SystemTime::UNIX_EPOCH + Duration::from_millis(LISTED.0);
        let planted = Table::new(LISTED, &[[1; 32]]).expect("a table").write();
        // Planted before the process reads, and again after.
        replaced(&place.lists.join(super::PROJECT), &planted);
        world.list(&place.standing.join(super::LIST), LISTED, &[]);
        let revocations = Revocations::watching(place.clone(), Anchors::default());
        let no_table = Verdict::Unknown {
            reason: Reason::NoList,
        };
        assert_eq!(revocations.standing_of(&[1; 32]).verdict, no_table);
        assert_eq!(revocations.list(now), None);
        replaced(&place.lists.join(super::PROJECT), &planted);
        world.list(&place.standing.join(super::LIST), LISTED, &[]);
        assert_eq!(revocations.standing_of(&[1; 32]).verdict, no_table);
        assert_eq!(revocations.list(now), None);
        assert_eq!(revocations.unread(), []);
        // Each in its own directory: both taken.
        world.table(LISTED, &[[1; 32]]);
        world.list(&place.list(), LISTED, &[]);
        assert_eq!(
            revocations.standing_of(&[1; 32]).verdict,
            Verdict::NotRevoked {
                source: Source::Register,
                as_of: LISTED
            }
        );
        assert_eq!(revocations.list(now), Some((LISTED, false)));
    }

    /// Verifies: REQ-REVOCATION-22. Technique: partition. Oracle: specification.
    ///
    /// The machine's project root, by D-20261223-0423-2 ("detect and
    /// warn"): none where its file is not there, a machine of no project's;
    /// its key where it reads; and where it is there and does not read -- a
    /// directory, a certificate that does not decode -- the refusal, said
    /// beside the parts', and no root taken.
    #[test]
    fn a_project_root_that_does_not_read_is_said_and_no_root_taken() {
        let world = World::new();
        let path = world.directory.path().join("root.crt");
        assert_eq!(Anchors::project_root(&path), Ok(Anchors::default()));
        replaced(&path, &world.root.pem());
        assert_eq!(
            Anchors::project_root(&path),
            Ok(Anchors::of(&world.root.pem(), b"").expect("anchors"))
        );
        replaced(
            &path,
            b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        );
        let broken = Anchors::project_root(&path).expect_err("refused");
        assert_eq!(broken.path, path);
        assert_ne!(broken.why, "");
        let directory = Anchors::project_root(world.directory.path()).expect_err("refused");
        assert_eq!(directory.path, world.directory.path());
        let place = Place {
            root: Some(path),
            ..world.place()
        };
        let revocations = Revocations::watching(place, Anchors::default());
        assert_eq!(revocations.unread(), [broken]);
    }

    /// Verifies: REQ-REVOCATION-23. Technique: state-transition. Oracle: specification.
    ///
    /// Its transitions are 0379 items 6 to 8 and the coordinator's ruling
    /// D-20261228-0255. By decision 0415 item 6: a chain to
    /// the project's root stands while the table holds every key of it,
    /// as of the table's moment however old -- said stale, never refused
    /// for age --; a table carried in by hand withdraws at once and grants
    /// nothing; and a connection open is judged again and found revoked.
    #[test]
    fn a_chain_to_the_project_s_root_is_judged_by_the_standing_carried_removals_at_once() {
        let world = World::new();
        let (root, intermediate, leaf) = (
            world.root.key(),
            world.intermediate.key(),
            world.standing.key(),
        );
        let old = Moment(LISTED.0 - 3_600_000);
        world.table(old, &[root, intermediate, leaf]);
        let revocations = world.revocations(&[&world.root]);
        let mut chain = world.standing.pem();
        chain.extend(world.intermediate.pem());
        let serving = Server::presenting(&chain, &world.standing.key_pem()).expect("a server");
        let client = Client::trusting_only(&world.root.pem())
            .expect("a client")
            .judging(Arc::clone(&revocations));
        let (near, far) = UnixStream::pair().expect("a pair");
        let accepted = std::thread::spawn(move || serving.accept(far).map(|_| ()));
        let mut open = client.connect(HOST, near).expect("connected");
        accepted.join().expect("the server").expect("accepted");
        assert_eq!(
            open.revocation(),
            Some(&Judgement {
                verdict: Verdict::NotRevoked {
                    source: Source::Register,
                    as_of: old
                },
                late: Some(Late::Standing { as_of: old })
            })
        );
        // Carried in by hand: the leaf withdrawn, another key granted.
        let watch = revocations.watch().expect("watched");
        world.table(old, &[root, intermediate, [9; 32]]);
        let mut told = [0_u8; 4096];
        assert!(atomos_syscall::io::read(&watch, &mut told).is_ok_and(|read| read > 0));
        let again = open.judged_again().expect("judged");
        assert_eq!(
            again.verdict,
            Verdict::Revoked {
                source: Source::Register,
                as_of: old
            }
        );
        assert!(matches!(
            revocations.standing_of(&[9; 32]).verdict,
            Verdict::Revoked { .. }
        ));
        assert!(matches!(
            revocations.standing_of(&root).verdict,
            Verdict::NotRevoked { .. }
        ));
        // A connected table, later, grants it.
        world.table(LISTED, &[root, intermediate, [9; 32]]);
        assert_eq!(
            revocations.standing_of(&[9; 32]).verdict,
            Verdict::NotRevoked {
                source: Source::Register,
                as_of: LISTED
            }
        );
        let (client, server) = world.handshake(&world.standing, &revocations);
        assert!(
            matches!(
                client,
                Err(Error::Revoked {
                    authority: Source::Register,
                    ..
                })
            ),
            "{client:?}"
        );
        assert!(server.is_err());
    }

    /// Verifies: REQ-REVOCATION-20. Technique: partition. Oracle: specification.
    ///
    /// By decision 0415 item 5: a server that
    /// asks for a client's certificate refuses one whose chain is revoked,
    /// and the stream says the verdict of one it takes; a server that asks
    /// none judges nothing.
    #[test]
    fn a_server_asking_for_a_client_s_certificate_refuses_a_revoked_one() {
        use crate::tls::Certified;
        let world = World::new();
        world.list(&world.place().list(), LISTED, &[]);
        let revocations = world.revocations(&[]);
        let server_side = minted("a server", 8, Some(&world.root), false, &[]);
        let asked = |client: &Minted| {
            let serving = Server::presenting_and_asking(
                &server_side.pem(),
                &server_side.key_pem(),
                &world.root.pem(),
            )
            .expect("a server")
            .judging(Arc::clone(&revocations));
            let mut chain = client.pem();
            chain.extend(world.intermediate.pem());
            let key = client.key_pem();
            let certified =
                Certified::read(&chain, &atomos_secret::bytes(&key)).expect("certified");
            let presenting = Client::trusting_only_presenting(&world.root.pem(), &certified)
                .expect("a client")
                .judging(Arc::new(Revocations::watching(
                    world.place(),
                    Anchors::default(),
                )));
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
        match asked(&world.revoked) {
            Err(Error::Revoked {
                peer, authority, ..
            }) => assert_eq!((peer.as_str(), authority), ("a client", Source::Crlite)),
            other => panic!("refused as revoked, not {other:?}"),
        }
        assert_eq!(
            asked(&world.standing)
                .expect("taken")
                .map(|judged| judged.verdict),
            Some(Verdict::NotRevoked {
                source: Source::Crlite,
                as_of: LISTED
            })
        );
        // A server that asks for no certificate has no client's to judge.
        let unasking = Server::presenting(&server_side.pem(), &server_side.key_pem())
            .expect("a server")
            .judging(Arc::clone(&revocations));
        let client = Client::trusting_only(&world.root.pem())
            .expect("a client")
            .judging(Arc::clone(&revocations));
        let (near, far) = UnixStream::pair().expect("a pair");
        let accepted = std::thread::spawn(move || {
            unasking
                .accept(far)
                .map(|stream| stream.revocation().copied())
        });
        let connected = client.connect(HOST, near).expect("connected");
        drop(connected);
        assert_eq!(accepted.join().expect("the server").expect("taken"), None);
    }

    /// Verifies: REQ-REVOCATION-20. Technique: fault-injection. Oracle: specification.
    ///
    /// The fault, a chain that cannot be described, is injected where it
    /// occurs. By decision 0415 item 7 ("never
    /// passed in silence"): a chain that cannot be described to the list is
    /// refused, as an application's verification, never let through
    /// unjudged; one described and revoked is refused as revoked.
    #[test]
    fn a_chain_that_cannot_be_described_is_refused_never_let_through() {
        use atomos_openssl::x509::X509VerifyResult;
        let (found, refusal) = judged_outcome(Err(ErrorStack::get()), |_| {
            panic!("nothing undescribed is judged")
        });
        assert!(matches!(found, Found::Undescribed(_)));
        assert_eq!(refusal, Some(X509VerifyResult::APPLICATION_VERIFICATION));
        let described = Described {
            anchor: atomos_revocation::Anchor::Public,
            certificates: Vec::new(),
            issuer: [0; 32],
            hash: [0; 32],
            serial: Vec::new(),
            timestamps: Vec::new(),
            subject: "a peer".to_owned(),
        };
        let revoked = Judgement {
            verdict: Verdict::Revoked {
                source: Source::OneCrl,
                as_of: LISTED,
            },
            late: None,
        };
        let (found, refusal) = judged_outcome(Ok(described), |_| revoked);
        assert_eq!(refusal, Some(X509VerifyResult::CERT_REVOKED));
        let slot: Slot = Slot::default();
        *slot.lock().expect("the slot") = Some(found);
        let revoked = super::refusal("a peer", &slot).expect("refused");
        assert!(
            matches!(
                revoked,
                Error::Revoked {
                    authority: Source::OneCrl,
                    ..
                }
            ),
            "{revoked:?}"
        );
        assert!(
            revoked.to_string().contains("Mozilla's OneCRL"),
            "{}",
            atomos_error::said(&revoked)
        );
        // A chain not described leaves no connection anything to keep.
        assert_eq!(Found::Undescribed("why".to_owned()).judged(), None);
        let slot: Slot = Slot::default();
        *slot.lock().expect("the slot") = Some(Found::Undescribed("why".to_owned()));
        assert_eq!(
            super::refusal("a peer", &slot)
                .expect("refused")
                .to_string(),
            "TLS with a peer: its chain could not be asked of the revocation list: why"
        );
    }

    /// Verifies: REQ-REVOCATION-24. Technique: partition. Oracle: specification.
    ///
    /// Its classes are the leaf, an intermediate and the root. By clubcard-crlite 0.6.2's `CRLiteKey`
    /// (SHA-256 of the issuer's key digest and the serial), RFC 7469's key
    /// pin, and the list's OneCRL keys as `atomos-revocation` names them:
    /// each certificate described by those digests, the leaf by its
    /// issuer's key, its serial and its version 1 timestamps.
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
        let described = Described::of(
            &chain,
            &Anchors::of(&world.root.pem(), b"").expect("anchors"),
        )
        .expect("described");
        assert_eq!(described.anchor, atomos_revocation::Anchor::Project);
        assert_eq!(described.serial, [0, 0x80]);
        assert_eq!(described.issuer, world.intermediate.key());
        let mut crlite = world.intermediate.key().to_vec();
        crlite.extend_from_slice(&[0, 0x80]);
        assert_eq!(
            described.hash,
            crate::digest::content(&crlite),
            "the SHA-256 of the issuer's key digest and the serial"
        );
        assert_eq!(described.timestamps, [(LOG, 5), ([8; 32], 6)]);
        assert_eq!(described.subject, "two logs");
        let leaf = &described.certificates[0];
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
        assert_eq!(described.certificates.len(), 3);
        assert_eq!(
            Judged::Key([0xab; 32]).subject(),
            format!("the key {}", "ab".repeat(32))
        );
        assert_eq!(moment(SystemTime::UNIX_EPOCH), Moment(0));
        let unread = Unread {
            path: "/a".into(),
            why: "why".to_owned(),
        };
        assert_eq!(unread.to_string(), "/a: why");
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

    proptest! {
        // Each case makes a handshake for each table, up to four: 32 cases
        // draw every pattern of three keys held many times over.
        #![proptest_config(atomos_testkit::properties::with_cases(32))]

        /// Verifies: REQ-REVOCATION-23. Technique: property. Oracle: invariant.
        ///
        /// Its inputs are drawn sequences of tables, each connected or
        /// carried, each holding a drawn part of the chain's keys. By
        /// decision 0415 item 6 as the coordinator ruled on 2026-12-28 (D3,
        /// D4): the form outside a handshake answers each key as the
        /// verification callback answers the chain -- a chain stands
        /// exactly where each of its keys does, as of the same moment --
        /// whatever the tables before.
        #[test]
        fn the_form_outside_a_handshake_answers_as_the_callback(
            tables in prop::collection::vec((any::<bool>(), prop::collection::vec(any::<bool>(), 3)), 1..5)
        ) {
            agrees_with_the_callback(&tables, |_, revocations, key| {
                revocations.standing_of(key).verdict
            })?;
        }
    }

    /// Whether, the tables `tables` written one after another, each key of
    /// the world's chain to the project's root asked by `outside` answers
    /// as the verification callback answers the chain after each: the
    /// property above, and what its breaker breaks.
    fn agrees_with_the_callback(
        tables: &[(bool, Vec<bool>)],
        outside: impl Fn(&World, &Revocations, &Digest) -> Verdict,
    ) -> Result<(), TestCaseError> {
        let world = World::new();
        let keys = [
            world.root.key(),
            world.intermediate.key(),
            world.standing.key(),
        ];
        let mut moment = LISTED.0;
        let revocations = world.revocations(&[&world.root]);
        for (connected, held) in tables {
            if *connected {
                moment += 1;
            }
            let mut subjects: Vec<Digest> = keys
                .iter()
                .zip(held)
                .filter(|(_, held)| **held)
                .map(|(key, _)| *key)
                .collect();
            subjects.push([0xee; 32]);
            world.table(Moment(moment), &subjects);
            let outside: Vec<Verdict> = keys
                .iter()
                .map(|key| outside(&world, &revocations, key))
                .collect();
            let (client, _) = world.handshake(&world.standing, &revocations);
            let inside = match client {
                Ok(judged) => judged.map(|judged| judged.verdict),
                Err(Error::Revoked {
                    authority, as_of, ..
                }) => Some(Verdict::Revoked {
                    source: authority,
                    as_of,
                }),
                Err(other) => panic!("{}", atomos_error::said(&other)),
            };
            let as_of = match outside[0] {
                Verdict::Revoked { as_of, .. } | Verdict::NotRevoked { as_of, .. } => as_of,
                Verdict::Unknown { .. } => panic!("a table is held"),
            };
            let standing = outside
                .iter()
                .all(|verdict| matches!(verdict, Verdict::NotRevoked { .. }));
            let expected = if standing {
                Verdict::NotRevoked {
                    source: Source::Register,
                    as_of,
                }
            } else {
                Verdict::Revoked {
                    source: Source::Register,
                    as_of,
                }
            };
            prop_assert_eq!(inside, Some(expected));
        }
        Ok(())
    }

    /// Verifies: REQ-REVOCATION-23. Technique: fault-injection. Oracle: invariant.
    ///
    /// The breaker of the property above, by decision 0415 item 6: the
    /// form outside a handshake given a table read of its own -- a second
    /// reader beside the one the callback asks, which reads the table file
    /// as it lies -- answers otherwise than the callback once a table
    /// carried in by hand grants what the connected one before it did not:
    /// the second reader grants it, the one standing withholds it. So the
    /// property tells one reader from two.
    #[test]
    fn a_second_reader_of_the_table_would_grant_what_a_carried_table_adds() {
        let tables = [(true, vec![false; 3]), (false, vec![true; 3])];
        let second = |world: &World, _: &Revocations, key: &Digest| {
            let bytes = std::fs::read(world.place().project()).expect("the table");
            Standing::new(Table::read(&bytes).expect("a table")).judge([key])
        };
        assert!(agrees_with_the_callback(&tables, second).is_err());
        agrees_with_the_callback(&tables, |_, revocations, key| {
            revocations.standing_of(key).verdict
        })
        .expect("the one reader agrees");
    }

    /// Verifies: REQ-REVOCATION-20. Technique: partition. Oracle: specification.
    ///
    /// Its classes are the clock set and the clock not set. By
    /// decision 0415 item 5: NTS's key exchange asks the list always, its
    /// callback installed whether or not the image's dates judge the
    /// server's; a revoked server is refused, another taken with its
    /// verdict.
    #[test]
    fn nts_s_key_exchange_refuses_a_revoked_server_whether_the_clock_is_set_or_not() {
        use crate::tls::{Dates, NTS_PROTOCOL, NtsClient, NtsServer};
        let world = World::new();
        world.list(&world.place().list(), LISTED, &[]);
        let revocations = world.revocations(&[]);
        let exchange = |server: &Minted, unsynchronised: bool| {
            let mut chain = server.pem();
            chain.extend(world.intermediate.pem());
            let serving = NtsServer::presenting(&chain, &server.key_pem()).expect("a server");
            let client = NtsClient::trusting_only(&world.root.pem())
                .expect("a client")
                .judging(Arc::clone(&revocations));
            let (near, far) = UnixStream::pair().expect("a pair");
            let accepted = std::thread::spawn(move || serving.accept(far).map(|_| ()));
            let dates = Dates {
                epoch: 0,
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
                    exchange(&world.revoked, unsynchronised),
                    Err(Error::Revoked {
                        authority: Source::Crlite,
                        ..
                    })
                ),
                "the clock {}set",
                if unsynchronised { "not " } else { "" }
            );
            let (agreed, judged) = exchange(&world.standing, unsynchronised).expect("taken");
            assert!(agreed);
            assert_eq!(
                judged.map(|judged| judged.verdict),
                Some(Verdict::NotRevoked {
                    source: Source::Crlite,
                    as_of: LISTED
                })
            );
        }
    }

    /// Verifies: REQ-REVOCATION-20. Technique: partition. Oracle: specification.
    ///
    /// By decision 0415 item 5: a session made a step at a time asks the
    /// list as a blocking client does: a revoked server ends its
    /// handshake, named, and another's verdict is the session's once it is
    /// established, though the client's socket hands it the server's
    /// flight a piece at a time, so that the callback judges in a step
    /// that waits; judged again at a new list, it is revoked by it -- a
    /// server's session judges no client.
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
        world.list(&world.place().list(), LISTED, &[]);
        let revocations = world.revocations(&[]);
        let session = |server: &Minted| {
            let mut chain = server.pem();
            chain.extend(world.intermediate.pem());
            let acceptor =
                Acceptor::presenting(&chain, &server.key_pem(), &[]).expect("an acceptor");
            let client = Client::trusting_only(&world.root.pem())
                .expect("a client")
                .judging(Arc::clone(&revocations));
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
        match session(&world.revoked) {
            Err(Stepped::Revocation(Error::Revoked {
                peer,
                subject,
                authority,
                as_of,
            })) => assert_eq!(
                (peer.as_str(), subject.as_str(), authority, as_of),
                (HOST, "revoked", Source::Crlite, LISTED)
            ),
            other => panic!("refused as revoked, not {other:?}"),
        }
        let mut standing = session(&world.standing).expect("established");
        assert_eq!(
            verdict(&standing),
            Some(Verdict::NotRevoked {
                source: Source::Crlite,
                as_of: LISTED
            })
        );
        let later = Moment(LISTED.0 + 1);
        world.list(&world.place().list(), later, &[&world.intermediate]);
        let again = standing.judged_again().map(|judged| judged.verdict);
        assert_eq!(
            again,
            Some(Verdict::Revoked {
                source: Source::OneCrl,
                as_of: later
            })
        );
        assert_eq!(verdict(&standing), again);
    }
}

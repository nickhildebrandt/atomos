// SPDX-License-Identifier: Apache-2.0

//! A replica of the project ledger: the ledger as a log of the one engine
//! in a directory beside the project's file, held to the trust the
//! project's vault keeps of it, and the refusals every replica makes
//! (research `project-store.md` §6.1, §6.6, §6.7).
//!
//! The replica lives beside the project's file, its name the file's with
//! the ending [`ENDING`] -- `atomos.project.store` beside
//! `atomos.project.yaml`, as the vault, the keys and the brake's record lie
//! beside it -- and never under `.atomos/`, which `atomos clean` empties: a
//! lone administrator's replica cannot be made again. In it is `ledger/`,
//! the log's store (`atomos_ledger::store::Directory`): its entries and
//! tiles, and its head, a checkpoint.
//!
//! **Nothing in the directory says what it is trusted by**: whoever can
//! rewrite the directory could rewrite that as well, its own keys and a
//! history rolled back with them. What a replica is held to is its
//! [`Trust`], which the project's vault keeps beside the register's seeds
//! (the coordinator's ruling of 2026-12-29 on decision 0349): the log's
//! origin, the keys whose checkpoints it takes -- made from a seed the vault
//! keeps -- and the highest checkpoint its writer kept, which the vault
//! keeps as it keeps the register's seed, through its one writer. A head
//! another key signed, or of another log, is refused, saying what differs
//! ([`Error::Untrusted`]).
//!
//! **Every replica verifies every entry it takes** ([`crate::verify`]),
//! against the project's admission register it is given (decision 0379),
//! which says who may sign: opened, the whole ledger; appended to, the
//! entry at its position before it is written; shown another's ledger,
//! every entry beyond its own. Its writer appends only an entry judged
//! against the register's newest head it holds. And it
//! refuses, at the highest priority, **a rollback** -- a ledger shorter than
//! the highest checkpoint its trust holds -- and **a fork** -- a ledger
//! whose tree at that size is another than the one held, or that does not
//! extend its own: two appends after one checkpoint.
//!
//! **A register that lags is said, never a verdict** (0379 item 8): where
//! an entry whose signer the register held here knows and allows names a
//! register head beyond it -- the ledger arrived before the register's
//! newest act -- a replica opened to read verifies the entries before it
//! and stops there ([`Behind`]); its writer, and a ledger received, wait
//! until the register here holds that head ([`Error::Behind`]). An entry
//! whose signer the register here does not know or allow, naming a head
//! beyond it, stops the judging the same way and is said apart: not judged
//! ([`Behind::known`]), never counted as holding.

use std::io;
use std::path::{Path, PathBuf};

use atomos_ledger::checkpoint::{self, Checkpoint};
use atomos_ledger::key::{Signer, Verifier};
use atomos_ledger::log::{self, Log, Reader};
use atomos_ledger::store::{Directory, Store};
use atomos_ledger::{note, proof};
use atomos_register::kept::Read;
use atomos_vault::administrator::Day;

use crate::verify::{self, Accepted, Refused, State};

/// The ending of the replica's directory, which lies beside the project's
/// file under the file's name: `atomos.project.store`.
pub const ENDING: &str = "store";

/// What the origin of every project's ledger begins with.
const PREFIX: &str = "atomos-project/";

/// The log's store, in the replica's directory.
const LEDGER: &str = "ledger";

/// The origin of the ledger of the project `project`:
/// `atomos-project/<project>`, as the register's is
/// `atomos-register/<project>`.
#[must_use]
pub fn origin(project: &str) -> String {
    format!("{PREFIX}{project}")
}

/// What a replica is held to, as the project's vault keeps it -- never the
/// replica's directory, which whoever rewrites it would rewrite with it.
#[derive(Debug, Clone)]
pub struct Trust {
    /// The log's origin.
    pub origin: String,
    /// The keys whose checkpoints the replica takes.
    pub keys: Vec<Verifier>,
    /// The highest checkpoint its writer kept, as its signed note: a
    /// replica shorter than it is a rollback, one whose tree at its size is
    /// another a fork.
    pub held: String,
}

/// Where the register held here lags behind the ledger: the first entry
/// that names a register head beyond it, which is judged -- and every
/// entry after it -- once the register here holds that head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Behind {
    /// The entry's position.
    pub position: u64,
    /// The register's size it names.
    pub named: u64,
    /// The size of the register held here.
    pub held: u64,
    /// Whether the register held here knows and allows the entry's signer:
    /// a lag where it does ([`verify::Error::RegisterAhead`]); where it
    /// does not, an entry not judged -- an administrator admitted since, or
    /// a stranger naming any size -- never counted as holding, and refused
    /// at that head if its signer is still unknown there
    /// ([`verify::Error::Unjudged`]).
    pub known: bool,
}

/// A replica's head that is not a checkpoint of the log its trust names,
/// by a key its trust holds, and what differs.
#[derive(Debug, thiserror::Error)]
#[error(
    "{path} holds a head signed by {signed}, and the project's vault trusts the log {origin} \
     signed by {trusted}: the replica's directory was rewritten or is another ledger's, and \
     nothing of it is taken"
)]
pub struct Untrusted {
    /// The log's store.
    pub path: PathBuf,
    /// The keys that signed its head, by name and id.
    pub signed: String,
    /// The origin the trust names.
    pub origin: String,
    /// The keys the trust holds, by name and id.
    pub trusted: String,
    /// Why it is not taken.
    #[source]
    pub why: checkpoint::Error,
}

/// Why a replica cannot be made, opened, appended to or shown another's
/// ledger.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file of the replica could not be read or written.
    #[error("{path} could not be read or written")]
    File {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        why: io::Error,
    },
    /// The replica is there already.
    #[error("{path} is a replica already")]
    Made {
        /// The replica's directory.
        path: PathBuf,
    },
    /// No log where its writer opens a ledger that was begun: none is begun
    /// in its place.
    #[error("{path} holds no ledger, and its writer begins none in place of one that was begun")]
    Absent {
        /// The log's store.
        path: PathBuf,
    },
    /// The replica's head is not a checkpoint of the log its trust names,
    /// by a key its trust holds: the directory was rewritten, or is another
    /// ledger's.
    #[error(transparent)]
    Untrusted(Box<Untrusted>),
    /// The log does not open or append.
    #[error("the ledger's log does not hold")]
    Log(#[source] log::Error),
    /// The highest checkpoint the trust holds is no checkpoint of its log
    /// by a key it holds.
    #[error(
        "the highest checkpoint the project's vault keeps of the ledger is no checkpoint of {origin} \
         by a key it trusts"
    )]
    Held {
        /// The origin the trust names.
        origin: String,
        /// Why.
        #[source]
        why: checkpoint::Error,
    },
    /// A ledger shorter than the highest checkpoint held.
    #[error(
        "the ledger shown holds {found} entries, and the highest checkpoint held of it {kept}: a \
         ledger put back is refused"
    )]
    Rollback {
        /// How many entries the highest checkpoint held counts.
        kept: u64,
        /// How many the ledger shown holds.
        found: u64,
    },
    /// A ledger that does not extend the one held.
    #[error(
        "the ledger shown does not extend the {kept} entries of the highest checkpoint held: \
         another ledger was appended to after the same checkpoint, a fork"
    )]
    Fork {
        /// How many entries the highest checkpoint held counts.
        kept: u64,
    },
    /// An entry that does not hold.
    #[error("the ledger holds an entry that does not hold")]
    Refused(#[source] Refused),
    /// An entry judged against another register head than the newest its
    /// writer holds: an entry is judged where its writer stands (decision
    /// 0349 as amended on 2026-12-27).
    #[error(
        "the entry was judged against the register at {named} acts, and the register here holds \
         {held}: it is signed again against the register's newest head"
    )]
    Stale {
        /// The register's size it names.
        named: u64,
        /// The size of the register its writer holds.
        held: u64,
    },
    /// The register held here lags behind an entry of the ledger, or holds
    /// no head the entry of a signer it does not know names: what it asks
    /// waits until the register holds the head the entry names.
    #[error(
        "entry {} names the register at {} acts, and the register here holds {}{}: the ledger is \
         judged on from there once the register here holds that head",
        .0.position,
        .0.named,
        .0.held,
        unjudged(.0.known)
    )]
    Behind(Behind),
    /// An entry dated after tomorrow by this machine's clock: every entry
    /// after it would have to be dated as late (decision 0349).
    #[error("the entry is dated {day}, after tomorrow ({today} here): it is not appended")]
    Ahead {
        /// The entry's day.
        day: Day,
        /// The day here.
        today: Day,
    },
}

/// What [`Error::Behind`] adds where the register held here knows no signer
/// of the entry.
fn unjudged(known: bool) -> &'static str {
    if known {
        ""
    } else {
        ", and knows and allows no signer of it: it is not judged, and counts for nothing"
    }
}

/// The keys `verifiers` hold, by name and id, as a refusal says them.
fn keys(verifiers: &[Verifier]) -> String {
    let named: Vec<String> = verifiers
        .iter()
        .map(|verifier| format!("{}+{:08x}", verifier.name(), verifier.id()))
        .collect();
    if named.is_empty() {
        "no key".to_owned()
    } else {
        named.join(", ")
    }
}

/// The keys whose signatures the head `bytes` carries, by name and id, as
/// a refusal says them.
fn signers(bytes: &[u8]) -> String {
    let named: Vec<String> = std::str::from_utf8(bytes)
        .ok()
        .and_then(|text| note::read(text).ok())
        .map_or_else(Vec::new, |note| {
            note.signatures
                .iter()
                .map(|signature| format!("{}+{:08x}", signature.name, signature.id))
                .collect()
        });
    if named.is_empty() {
        "no key a signed note names".to_owned()
    } else {
        named.join(", ")
    }
}

/// That the head of the store at `path`, where it holds one, is a
/// checkpoint of the log `trust` names by a key it holds: what differs said
/// where it is not. A store without a head is the log's to refuse.
fn trusted(path: &Path, store: &impl Store, trust: &Trust) -> Result<(), Error> {
    let file = |why| Error::File {
        path: path.to_owned(),
        why,
    };
    let Some(bytes) = store.head().map_err(file)? else {
        return Ok(());
    };
    let note = String::from_utf8_lossy(&bytes);
    match checkpoint::verified(&note, &trust.origin, &trust.keys) {
        Ok(_) => Ok(()),
        Err(why) => Err(Error::Untrusted(Box::new(Untrusted {
            path: path.to_owned(),
            signed: signers(&bytes),
            origin: trust.origin.clone(),
            trusted: keys(&trust.keys),
            why,
        }))),
    }
}

/// The highest checkpoint `trust` holds, held to its own origin and keys.
fn held(trust: &Trust) -> Result<Checkpoint, Error> {
    checkpoint::verified(&trust.held, &trust.origin, &trust.keys).map_err(|why| Error::Held {
        origin: trust.origin.clone(),
        why,
    })
}

/// What [`extended`] verified: the project at the last entry judged, the
/// entries it judged, and where the register held lags, if it does.
type Extended = (State, Vec<Accepted>, Option<Behind>);

/// The entries of the ledger `reader` holds verified at their positions, on
/// from `state` -- the ledger shown first held to extend `kept`, the
/// highest checkpoint held -- up to the first entry that names a register
/// head beyond the register held, where the judging stops.
fn extended<S: Store>(
    reader: &Reader<S>,
    kept: &Checkpoint,
    mut state: State,
) -> Result<Extended, Error> {
    let head = reader.checkpoint();
    if head.size < kept.size {
        return Err(Error::Rollback {
            kept: kept.size,
            found: head.size,
        });
    }
    if kept.size > 0 {
        let proof = reader
            .consistency(kept.size, head.size)
            .map_err(Error::Log)?;
        proof::verify_consistency(kept.size, head.size, &kept.root, &head.root, &proof)
            .map_err(|_| Error::Fork { kept: kept.size })?;
    }
    let mut accepted = Vec::new();
    for index in state.position()..head.size {
        let entry = reader.entry(index).map_err(Error::Log)?;
        let (named, ends, known) = match state.accept(&entry) {
            Ok(one) => {
                accepted.push(one);
                continue;
            }
            Err(Refused {
                why: verify::Error::RegisterAhead { size, held },
                ..
            }) => (size, held, true),
            Err(Refused {
                why: verify::Error::Unjudged { size, held },
                ..
            }) => (size, held, false),
            Err(refused) => return Err(Error::Refused(refused)),
        };
        let behind = Behind {
            position: index,
            named,
            held: ends,
            known,
        };
        return Ok((state, accepted, Some(behind)));
    }
    Ok((state, accepted, None))
}

/// A replica opened to read: its ledger, verified whole -- or as far as the
/// register held here reaches.
#[derive(Debug)]
pub struct Replica {
    reader: Reader<Directory>,
    state: State,
    entries: Vec<Accepted>,
    behind: Option<Behind>,
}

impl Replica {
    /// The replica in `root`, opened to read beside its writer: its head
    /// held to `trust`, the origin, keys and highest checkpoint the
    /// project's vault keeps of it -- of that log, by one of those keys, and
    /// extending that checkpoint -- and every entry verified at its
    /// position against the project's admission register `register`.
    ///
    /// # Errors
    ///
    /// [`Error::File`] where its store does not read,
    /// [`Error::Untrusted`] where its head is not the trusted log's by a
    /// trusted key, [`Error::Log`] where its log does not hold,
    /// [`Error::Held`] where the highest checkpoint held is none of the
    /// trust's, [`Error::Rollback`] and [`Error::Fork`], and
    /// [`Error::Refused`] for the first entry that does not hold. An entry
    /// that names a register head beyond `register` is no error: the
    /// entries before it are verified, and [`Replica::behind`] says where
    /// the judging stopped.
    pub fn open(root: &Path, trust: &Trust, register: Read) -> Result<Self, Error> {
        let path = root.join(LEDGER);
        let store = Directory::read_only(&path).map_err(|why| Error::File {
            path: path.clone(),
            why,
        })?;
        trusted(&path, &store, trust)?;
        let reader = Reader::open(store, &trust.origin, &trust.keys).map_err(Error::Log)?;
        let held = held(trust)?;
        let (state, entries, behind) = extended(&reader, &held, State::new(register))?;
        Ok(Self {
            reader,
            state,
            entries,
            behind,
        })
    }

    /// The project at the last entry judged: the ledger's head, unless the
    /// register held here lags behind it.
    #[must_use]
    pub fn state(&self) -> &State {
        &self.state
    }

    /// Where the register held here lags behind the ledger, if it does: the
    /// entries from there on are not judged yet.
    #[must_use]
    pub fn behind(&self) -> Option<Behind> {
        self.behind
    }

    /// Every entry judged, verified, in order.
    #[must_use]
    pub fn entries(&self) -> &[Accepted] {
        &self.entries
    }

    /// The ledger's head.
    #[must_use]
    pub fn checkpoint(&self) -> &Checkpoint {
        self.reader.checkpoint()
    }

    /// Another replica's or a remote's ledger, `remote`, held to extending
    /// this one's, and every entry beyond this one's verified at its
    /// position: the project at its head. What takes it over -- sync -- is
    /// roadmap M9.40's; this is what every way of taking it over verifies.
    ///
    /// # Errors
    ///
    /// [`Error::Rollback`] where it is shorter, [`Error::Fork`] where it
    /// does not extend this ledger, [`Error::Log`] where its log does not
    /// hold, [`Error::Refused`] for the first entry beyond this one's that
    /// does not hold, and [`Error::Behind`] where an entry names a register
    /// head beyond the register held here: it is taken once that head is.
    pub fn received<S: Store>(&self, remote: &Reader<S>) -> Result<State, Error> {
        let (state, _, behind) = extended(remote, self.reader.checkpoint(), self.state.clone())?;
        behind.map_or(Ok(state), |behind| Err(Error::Behind(behind)))
    }
}

/// A replica opened by its writer, who appends to it. What it keeps is the
/// log alone: its trust -- the seed of its key, and after every append the
/// head it signed, [`Writer::note`] -- is its caller's to keep in the
/// project's vault.
#[derive(Debug)]
pub struct Writer<G: Signer> {
    log: Log<Directory, G>,
    state: State,
}

impl<G: Signer> Writer<G> {
    /// A new replica in `root`, its log `origin` signed by `signer`, its
    /// entries judged against the project's admission register `register`:
    /// empty, its empty checkpoint the one its caller keeps as the highest
    /// held ([`Writer::note`]).
    ///
    /// # Errors
    ///
    /// [`Error::Made`] where `root` holds a replica already,
    /// [`Error::File`] where its store cannot be made, and [`Error::Log`]
    /// where the log cannot be begun.
    pub fn create(root: &Path, origin: &str, signer: G, register: Read) -> Result<Self, Error> {
        let path = root.join(LEDGER);
        if path.exists() {
            return Err(Error::Made {
                path: root.to_owned(),
            });
        }
        let store = Directory::open(&path).map_err(|why| Error::File { path, why })?;
        let log = Log::open(store, signer, origin).map_err(Error::Log)?;
        Ok(Self {
            log,
            state: State::new(register),
        })
    }

    /// The replica in `root`, which was begun, opened by its writer
    /// `signer`, whose key `trust` must hold: held to `trust` and verified
    /// whole against the project's admission register `register`, as
    /// [`Replica::open`] verifies it -- and never begun where its log is
    /// not there.
    ///
    /// # Errors
    ///
    /// As [`Replica::open`]'s, [`Error::Absent`] where `root` holds no log,
    /// nothing made, and [`Error::Behind`] where an entry names a register
    /// head beyond `register`: the writer appends once its register holds
    /// every head the ledger names.
    pub fn open(root: &Path, signer: G, trust: &Trust, register: Read) -> Result<Self, Error> {
        let path = root.join(LEDGER);
        let store = Directory::begun(&path)
            .map_err(|why| Error::File {
                path: path.clone(),
                why,
            })?
            .ok_or_else(|| Error::Absent { path: path.clone() })?;
        trusted(&path, &store, trust)?;
        let log = Log::reopen(store, signer, &trust.origin).map_err(Error::Log)?;
        let held = held(trust)?;
        let (state, _, behind) = extended(log.reader(), &held, State::new(register))?;
        if let Some(behind) = behind {
            return Err(Error::Behind(behind));
        }
        Ok(Self { log, state })
    }

    /// The project at the ledger's head.
    #[must_use]
    pub fn state(&self) -> &State {
        &self.state
    }

    /// The ledger's head, as its signed note: what its caller keeps in the
    /// project's vault as the highest checkpoint held, once it is begun and
    /// after every append.
    #[must_use]
    pub fn note(&self) -> &str {
        self.log.reader().note()
    }

    /// The entry `bytes` verified at the ledger's head and appended.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] where it does not hold there, [`Error::Stale`]
    /// where it was judged against an older register head than the newest
    /// the writer holds, and [`Error::Ahead`] where it is dated after
    /// tomorrow by this machine's clock, nothing written in any; and
    /// [`Error::Log`] where the log does not append it.
    pub fn append(&mut self, bytes: &[u8]) -> Result<Accepted, Error> {
        let mut state = self.state.clone();
        let accepted = state.accept(bytes).map_err(Error::Refused)?;
        // The verifier reads the ledger and the register alone, the same
        // everywhere; the writer here also holds an entry to the register's
        // newest head it holds, so that an entry is judged where its writer
        // stands, and to this machine's clock, so that no entry it appends
        // dates every later one ahead (decision 0349).
        let held = self.state.register_head().size;
        if accepted.entry.register.size != held {
            return Err(Error::Stale {
                named: accepted.entry.register.size,
                held,
            });
        }
        let today = Day::today();
        if accepted.entry.day > today.days_later(1) {
            return Err(Error::Ahead {
                day: accepted.entry.day,
                today,
            });
        }
        self.log.append(&[bytes], None).map_err(Error::Log)?;
        self.state = state;
        Ok(accepted)
    }
}

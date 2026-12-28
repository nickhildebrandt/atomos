// SPDX-License-Identifier: Apache-2.0

//! A replica of the project ledger: the ledger as a log of the one engine
//! in a directory beside the project's file, and the refusals every
//! replica makes (research `project-store.md` §6.1, §6.6, §6.7).
//!
//! The replica lives beside the project's file, its name the file's with
//! the ending [`ENDING`] -- `atomos.project.store` beside
//! `atomos.project.yaml`, as the vault, the keys and the brake's record lie
//! beside it -- and never under `.atomos/`, which `atomos clean` empties: a
//! lone administrator's replica cannot be made again. In it:
//!
//! - `ledger/`, the log's store (`atomos_ledger::store::Directory`): its
//!   entries and tiles, and its head, a checkpoint;
//! - `ledger.trust`, the log's origin and the keys whose checkpoints the
//!   replica takes, written when it was made -- `origin <name>`, then a line
//!   `key <verifier key>` for each, as C2SP's signed note writes one;
//! - `ledger.verified`, the last checkpoint this replica verified, as its
//!   signed note.
//!
//! **Every replica verifies every entry it takes** ([`crate::verify`]),
//! against the project's admission register it is given (decision 0379),
//! which says who may sign: opened, the whole ledger; appended to, the
//! entry at its position before it is written; shown another's ledger,
//! every entry beyond its own. Its writer appends only an entry judged
//! against the register's newest head it holds. And it
//! refuses, at the highest priority, **a rollback** -- a ledger shorter than
//! the last checkpoint it verified -- and **a fork** -- a ledger whose tree
//! at that size is another than the one it verified, or that does not
//! extend its own: two appends after one checkpoint.
//!
//! **A register that lags is said, never a verdict** (0379 item 8): where
//! an entry names a register head beyond the register held here -- the
//! ledger arrived before the register's newest act -- a replica opened to
//! read verifies the entries before it and stops there ([`Behind`]); its
//! writer, and a ledger received, wait until the register here holds that
//! head ([`Error::Behind`]).

use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use atomos_ledger::checkpoint::{self, Checkpoint};
use atomos_ledger::key::{self, Signer, Verifier};
use atomos_ledger::log::{self, Log, Reader};
use atomos_ledger::proof;
use atomos_ledger::store::{Directory, Store};
use atomos_register::kept::Read;
use atomos_syscall_process::replacement::{Attributes, Existing, replace};
use atomos_vault::administrator::Day;

use crate::verify::{self, Accepted, Refused, State};

/// The ending of the replica's directory, which lies beside the project's
/// file under the file's name: `atomos.project.store`.
pub const ENDING: &str = "store";

/// The log's store, in the replica's directory.
const LEDGER: &str = "ledger";

/// The log's origin and trusted keys, in the replica's directory.
const TRUST: &str = "ledger.trust";

/// The last checkpoint verified, in the replica's directory.
const VERIFIED: &str = "ledger.verified";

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
    /// The trust file is not its form.
    #[error("{path} is not `origin <name>`, then a line `key <verifier key>` for each key")]
    Trust {
        /// The file.
        path: PathBuf,
    },
    /// A trusted key that does not read.
    #[error("{path} names a key that does not read")]
    Key {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        why: key::Error,
    },
    /// The log does not open or append.
    #[error("the ledger's log does not hold")]
    Log(#[source] log::Error),
    /// The checkpoint last verified is not one the replica trusts.
    #[error("{path} is no checkpoint of the replica's ledger by a key it trusts")]
    Verified {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        why: checkpoint::Error,
    },
    /// A ledger shorter than the checkpoint last verified.
    #[error(
        "the ledger shown holds {found} entries, and this replica verified {kept}: a ledger put \
         back is refused"
    )]
    Rollback {
        /// How many entries the replica verified.
        kept: u64,
        /// How many the ledger shown holds.
        found: u64,
    },
    /// A ledger that does not extend the one verified.
    #[error(
        "the ledger shown does not extend the {kept} entries this replica verified: another ledger \
         was appended to after the same checkpoint, a fork"
    )]
    Fork {
        /// How many entries the replica verified.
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
    /// The register held here lags behind an entry of the ledger: what it
    /// asks waits until the register holds the head the entry names.
    #[error(
        "entry {} names the register at {} acts, and the register here holds {}: the ledger is \
         judged on from there once the register here holds that head",
        .0.position,
        .0.named,
        .0.held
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

/// The paths of a replica's files.
#[derive(Debug, Clone)]
struct Paths {
    root: PathBuf,
}

impl Paths {
    fn ledger(&self) -> PathBuf {
        self.root.join(LEDGER)
    }

    fn trust(&self) -> PathBuf {
        self.root.join(TRUST)
    }

    fn verified(&self) -> PathBuf {
        self.root.join(VERIFIED)
    }
}

/// What `ledger.trust` says.
struct Trust {
    origin: String,
    keys: Vec<Verifier>,
}

/// The replica's trust, read.
fn trusted(paths: &Paths) -> Result<Trust, Error> {
    let path = paths.trust();
    let text = fs::read_to_string(&path).map_err(|why| Error::File {
        path: path.clone(),
        why,
    })?;
    let malformed = || Error::Trust { path: path.clone() };
    let mut lines = text.lines();
    let origin = lines
        .next()
        .and_then(|line| line.strip_prefix("origin "))
        .ok_or_else(malformed)?;
    let keys = lines
        .map(|line| {
            let written = line.strip_prefix("key ").ok_or_else(malformed)?;
            key::read(written).map_err(|why| Error::Key {
                path: path.clone(),
                why,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    if keys.is_empty() || !text.ends_with('\n') {
        return Err(malformed());
    }
    Ok(Trust {
        origin: origin.to_owned(),
        keys,
    })
}

/// `text` written to `path` whole or not at all: the one replacement of a
/// file's content, synced with its directory before this returns
/// (`atomos_syscall_process::replacement`).
fn written(path: &Path, text: &str) -> Result<(), Error> {
    replace(
        path,
        Attributes::masked(0o666),
        Existing::Replaced,
        |mut file| file.write_all(text.as_bytes()),
    )
    .map_err(|why| Error::File {
        path: path.to_owned(),
        why,
    })
}

/// The checkpoint last verified, held to the replica's trust.
fn kept(paths: &Paths, trust: &Trust) -> Result<Checkpoint, Error> {
    let path = paths.verified();
    let note = fs::read_to_string(&path).map_err(|why| Error::File {
        path: path.clone(),
        why,
    })?;
    checkpoint::verified(&note, &trust.origin, &trust.keys)
        .map_err(|why| Error::Verified { path, why })
}

/// What [`extended`] verified: the project at the last entry judged, the
/// entries it judged, and where the register held lags, if it does.
type Extended = (State, Vec<Accepted>, Option<Behind>);

/// The entries of the ledger `reader` holds verified at their positions, on
/// from `state` -- the ledger shown first held to extend `kept`, the
/// checkpoint verified last -- up to the first entry that names a register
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
        match state.accept(&entry) {
            Ok(one) => accepted.push(one),
            Err(Refused {
                position,
                why: verify::Error::RegisterAhead { size, held },
            }) => {
                let behind = Behind {
                    position,
                    named: size,
                    held,
                };
                return Ok((state, accepted, Some(behind)));
            }
            Err(refused) => return Err(Error::Refused(refused)),
        }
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
    /// held to the keys it trusts and to extending the checkpoint it last
    /// verified, and every entry verified at its position against the
    /// project's admission register `register`.
    ///
    /// # Errors
    ///
    /// [`Error::File`], [`Error::Trust`] and [`Error::Key`] where its files
    /// do not read, [`Error::Log`] where its log does not hold,
    /// [`Error::Verified`] where the checkpoint last verified is none it
    /// trusts, [`Error::Rollback`] and [`Error::Fork`], and
    /// [`Error::Refused`] for the first entry that does not hold. An entry
    /// that names a register head beyond `register` is no error: the
    /// entries before it are verified, and [`Replica::behind`] says where
    /// the judging stopped.
    pub fn open(root: &Path, register: Read) -> Result<Self, Error> {
        let paths = Paths {
            root: root.to_owned(),
        };
        let trust = trusted(&paths)?;
        let store = Directory::read_only(&paths.ledger()).map_err(|why| Error::File {
            path: paths.ledger(),
            why,
        })?;
        let reader = Reader::open(store, &trust.origin, &trust.keys).map_err(Error::Log)?;
        let kept = kept(&paths, &trust)?;
        let (state, entries, behind) = extended(&reader, &kept, State::new(register))?;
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

/// A replica opened by its writer, who appends to it.
#[derive(Debug)]
pub struct Writer<G: Signer> {
    paths: Paths,
    log: Log<Directory, G>,
    state: State,
}

impl<G: Signer> Writer<G> {
    /// A new replica in `root`, its log `origin` signed by `signer`, the
    /// keys it trusts the signer's alone, its entries judged against the
    /// project's admission register `register`: empty, its empty checkpoint
    /// the one verified.
    ///
    /// # Errors
    ///
    /// [`Error::Made`] where `root` holds a replica already,
    /// [`Error::File`] where its files cannot be written, and
    /// [`Error::Log`] where the log cannot be begun.
    pub fn create(root: &Path, origin: &str, signer: G, register: Read) -> Result<Self, Error> {
        let paths = Paths {
            root: root.to_owned(),
        };
        if paths.trust().exists() {
            return Err(Error::Made {
                path: root.to_owned(),
            });
        }
        let verifier = Verifier::of(&signer)
            .map_err(log::Error::Key)
            .map_err(Error::Log)?;
        let store = Directory::open(&paths.ledger()).map_err(|why| Error::File {
            path: paths.ledger(),
            why,
        })?;
        let log = Log::open(store, signer, origin).map_err(Error::Log)?;
        written(
            &paths.trust(),
            &format!("origin {origin}\nkey {}\n", verifier.write()),
        )?;
        written(&paths.verified(), log.reader().note())?;
        Ok(Self {
            paths,
            log,
            state: State::new(register),
        })
    }

    /// The replica in `root`, opened by its writer `signer`, whose key it
    /// must trust: verified whole against the project's admission register
    /// `register`, as [`Replica::open`] verifies it.
    ///
    /// # Errors
    ///
    /// As [`Replica::open`]'s, and [`Error::Behind`] where an entry names a
    /// register head beyond `register`: the writer appends once its
    /// register holds every head the ledger names.
    pub fn open(root: &Path, signer: G, register: Read) -> Result<Self, Error> {
        let paths = Paths {
            root: root.to_owned(),
        };
        let trust = trusted(&paths)?;
        let store = Directory::open(&paths.ledger()).map_err(|why| Error::File {
            path: paths.ledger(),
            why,
        })?;
        let log = Log::open(store, signer, &trust.origin).map_err(Error::Log)?;
        let kept = kept(&paths, &trust)?;
        let (state, _, behind) = extended(log.reader(), &kept, State::new(register))?;
        if let Some(behind) = behind {
            return Err(Error::Behind(behind));
        }
        Ok(Self { paths, log, state })
    }

    /// The project at the ledger's head.
    #[must_use]
    pub fn state(&self) -> &State {
        &self.state
    }

    /// The entry `bytes` verified at the ledger's head and appended, the
    /// new checkpoint kept as the one verified last.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] where it does not hold there, [`Error::Stale`]
    /// where it was judged against an older register head than the newest
    /// the writer holds, and [`Error::Ahead`] where it is dated after
    /// tomorrow by this machine's clock, nothing written in any;
    /// [`Error::Log`] where the log does not append it; and [`Error::File`] where the checkpoint is not kept
    /// -- the entry is appended then, and the next opening verifies it.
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
        let today = Day::of(SystemTime::now());
        if accepted.entry.day > today.days_later(1) {
            return Err(Error::Ahead {
                day: accepted.entry.day,
                today,
            });
        }
        self.log.append(&[bytes], None).map_err(Error::Log)?;
        self.state = state;
        written(&self.paths.verified(), self.log.reader().note())?;
        Ok(accepted)
    }
}

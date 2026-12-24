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
//! **Every replica verifies every entry it takes** ([`crate::verify`]):
//! opened, the whole ledger; appended to, the entry at its position before
//! it is written; shown another's ledger, every entry beyond its own. And it
//! refuses, at the highest priority, **a rollback** -- a ledger shorter than
//! the last checkpoint it verified -- and **a fork** -- a ledger whose tree
//! at that size is another than the one it verified, or that does not
//! extend its own: two appends after one checkpoint.

use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use atomos_ledger::checkpoint::{self, Checkpoint};
use atomos_ledger::key::{self, Signer, Verifier};
use atomos_ledger::log::{self, Log, Reader};
use atomos_ledger::proof;
use atomos_ledger::store::{Directory, Store};
use atomos_syscall_process::replacement::{Attributes, Existing, replace};
use atomos_vault::administrator::Day;

use crate::verify::{Accepted, Refused, State};

/// The ending of the replica's directory, which lies beside the project's
/// file under the file's name: `atomos.project.store`.
pub const ENDING: &str = "store";

/// The log's store, in the replica's directory.
const LEDGER: &str = "ledger";

/// The log's origin and trusted keys, in the replica's directory.
const TRUST: &str = "ledger.trust";

/// The last checkpoint verified, in the replica's directory.
const VERIFIED: &str = "ledger.verified";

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

/// The entries of the ledger `reader` holds verified at their positions, on
/// from `state`, which is the ledger's at `from` -- the ledger shown first
/// held to extend `kept`, the checkpoint verified last.
fn extended<S: Store>(
    reader: &Reader<S>,
    kept: &Checkpoint,
    mut state: State,
) -> Result<(State, Vec<Accepted>), Error> {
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
        accepted.push(state.accept(&entry).map_err(Error::Refused)?);
    }
    Ok((state, accepted))
}

/// A replica opened to read: its ledger, verified whole.
#[derive(Debug)]
pub struct Replica {
    reader: Reader<Directory>,
    state: State,
    entries: Vec<Accepted>,
}

impl Replica {
    /// The replica in `root`, opened to read beside its writer: its head
    /// held to the keys it trusts and to extending the checkpoint it last
    /// verified, and every entry verified at its position.
    ///
    /// # Errors
    ///
    /// [`Error::File`], [`Error::Trust`] and [`Error::Key`] where its files
    /// do not read, [`Error::Log`] where its log does not hold,
    /// [`Error::Verified`] where the checkpoint last verified is none it
    /// trusts, [`Error::Rollback`] and [`Error::Fork`], and
    /// [`Error::Refused`] for the first entry that does not hold.
    pub fn open(root: &Path) -> Result<Self, Error> {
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
        let (state, entries) = extended(&reader, &kept, State::new())?;
        Ok(Self {
            reader,
            state,
            entries,
        })
    }

    /// The project at the ledger's head.
    #[must_use]
    pub fn state(&self) -> &State {
        &self.state
    }

    /// Every entry, verified, in order.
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
    /// hold, and [`Error::Refused`] for the first entry beyond this one's
    /// that does not hold.
    pub fn received<S: Store>(&self, remote: &Reader<S>) -> Result<State, Error> {
        extended(remote, self.reader.checkpoint(), self.state.clone()).map(|(state, _)| state)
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
    /// keys it trusts the signer's alone: empty, its empty checkpoint the
    /// one verified.
    ///
    /// # Errors
    ///
    /// [`Error::Made`] where `root` holds a replica already,
    /// [`Error::File`] where its files cannot be written, and
    /// [`Error::Log`] where the log cannot be begun.
    pub fn create(root: &Path, origin: &str, signer: G) -> Result<Self, Error> {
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
            state: State::new(),
        })
    }

    /// The replica in `root`, opened by its writer `signer`, whose key it
    /// must trust: verified whole, as [`Replica::open`] verifies it.
    ///
    /// # Errors
    ///
    /// As [`Replica::open`]'s.
    pub fn open(root: &Path, signer: G) -> Result<Self, Error> {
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
        let (state, _) = extended(log.reader(), &kept, State::new())?;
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
    /// [`Error::Refused`] where it does not hold there, and
    /// [`Error::Ahead`] where it is dated after tomorrow by this machine's
    /// clock, nothing written in either; [`Error::Log`] where the log does
    /// not append it; and [`Error::File`] where the checkpoint is not kept
    /// -- the entry is appended then, and the next opening verifies it.
    pub fn append(&mut self, bytes: &[u8]) -> Result<Accepted, Error> {
        let mut state = self.state.clone();
        let accepted = state.accept(bytes).map_err(Error::Refused)?;
        // The verifier reads the ledger alone, the same everywhere; the
        // writer here also holds an entry to this machine's clock, so that
        // no entry it appends dates every later one ahead (decision 0349).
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

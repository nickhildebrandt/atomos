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
//! **No entry stops the judging, and none stops the writer** (0379 item 8,
//! and the coordinator's ruling of 2026-12-29, option B): an entry that
//! names a register head beyond the register held here -- a register that
//! lags, a signer known but without the right or suspended at the head
//! held here, or a signer unknown here -- or that depends on one such, is
//! set aside where it stands ([`Aside`]): named and counted, never counted
//! as holding, never called forged, and the entries after it judged on.
//! Its writer opens and appends past it, and a ledger received is taken
//! with it set aside. What a reader says of them is its own: no verdict on
//! them yet.
//!
//! **The writer gives the day** an entry is signed with ([`Writer::day`]):
//! today by its clock, or the latest day the ledger holds where that is
//! later, within the day between that decision 0349 allows, so that an
//! administrator whose clock is behind another's is not refused for it
//! (finding assurance-r17-3). An entry dated more than a day after today
//! here is refused at every reader, whoever signed it (D-20261231-1241): a
//! ledger received with it is not taken, and the replica here goes on; a
//! ledger that holds it is refused until that day at every reader, its own
//! writer's too once that writer's clock is set right.

use std::io;
use std::path::{Path, PathBuf};

use atomos_ledger::checkpoint::{self, Checkpoint};
use atomos_ledger::key::{Signer, Verifier};
use atomos_ledger::log::{self, Log, Reader};
use atomos_ledger::store::{Directory, Store};
use atomos_ledger::{note, proof};
use atomos_register::kept::Read;
use atomos_vault::administrator::Day;

use crate::verify::{Accepted, Aside, Judged, Refused, State};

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
    /// No log where a ledger that was begun is opened -- its store or its
    /// head is not there: none is begun in its place.
    #[error("{path} holds no ledger, and none is begun in place of one that was begun")]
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
    /// An entry of the ledger that does not hold.
    #[error("the ledger holds an entry that does not hold")]
    Refused(#[source] Refused),
    /// An entry offered to be appended that does not hold at the ledger's
    /// head: nothing is written.
    #[error("the entry offered does not hold at the ledger's head, and nothing is written")]
    Unappended(#[source] Refused),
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

/// The entries of the ledger `reader` holds judged at their positions, on
/// from `state` -- the ledger shown first held to extend `kept`, the
/// highest checkpoint held, where one is: the project at its head, and every
/// entry that holds. An entry that waits is set aside in the state, and the
/// judging goes on past it.
fn extended<S: Store>(
    reader: &Reader<S>,
    kept: Option<&Checkpoint>,
    mut state: State,
) -> Result<(State, Vec<Accepted>), Error> {
    let head = reader.checkpoint();
    if let Some(kept) = kept {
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
    }
    // The log held whole, each bundle read once: what a flood of entries
    // costs is linear in them.
    let mut accepted = Vec::new();
    for entry in reader.entries(state.position()).map_err(Error::Log)? {
        if let Judged::Held(one) = state.judge(&entry).map_err(Error::Refused)? {
            accepted.push(*one);
        }
    }
    Ok((state, accepted))
}

/// The store of the log at `path` opened to read, where it is there: a
/// store or a head not there is [`Error::Absent`].
fn stored(path: &Path) -> Result<Directory, Error> {
    let store = Directory::read_only(path).map_err(|why| {
        if why.kind() == io::ErrorKind::NotFound {
            Error::Absent {
                path: path.to_owned(),
            }
        } else {
            Error::File {
                path: path.to_owned(),
                why,
            }
        }
    })?;
    match store.head() {
        Ok(Some(_)) => Ok(store),
        Ok(None) => Err(Error::Absent {
            path: path.to_owned(),
        }),
        Err(why) => Err(Error::File {
            path: path.to_owned(),
            why,
        }),
    }
}

/// A replica opened to read: its ledger, verified whole, the entries that
/// wait set aside.
#[derive(Debug)]
pub struct Replica {
    reader: Reader<Directory>,
    state: State,
    entries: Vec<Accepted>,
}

impl Replica {
    /// The replica in `root`, opened to read beside its writer: its head
    /// held to `trust`, the origin, keys and highest checkpoint the
    /// project's vault keeps of it -- of that log, by one of those keys, and
    /// extending that checkpoint -- and every entry judged at its position
    /// against the project's admission register `register`.
    ///
    /// # Errors
    ///
    /// [`Error::Absent`] where its store or its head is not there,
    /// [`Error::File`] where its store does not read,
    /// [`Error::Untrusted`] where its head is not the trusted log's by a
    /// trusted key, [`Error::Log`] where its log does not hold -- a tile
    /// not there among them -- [`Error::Held`] where the highest checkpoint
    /// held is none of the trust's, [`Error::Rollback`] and
    /// [`Error::Fork`], and [`Error::Refused`] for the first entry that
    /// does not hold. An entry that waits is no error: it is set aside
    /// ([`Replica::aside`]), and the entries after it are judged on.
    pub fn open(root: &Path, trust: &Trust, register: Read) -> Result<Self, Error> {
        let path = root.join(LEDGER);
        let store = stored(&path)?;
        trusted(&path, &store, trust)?;
        let reader = Reader::open(store, &trust.origin, &trust.keys).map_err(Error::Log)?;
        let held = held(trust)?;
        let (state, entries) = extended(&reader, Some(&held), State::new(register))?;
        Ok(Self {
            reader,
            state,
            entries,
        })
    }

    /// The replica in `root` read without the trust the project's vault
    /// keeps of it -- by a reader that cannot open the vault: its head read
    /// as the tree of the log `origin` it names, held to no key and to no
    /// checkpoint held, and every entry proven in that tree and judged at its
    /// position against the project's admission register `register`. What
    /// it cannot say is whose the head is, nor that the ledger was not put
    /// back or forked: [`Replica::open`] says that.
    ///
    /// # Errors
    ///
    /// [`Error::Absent`] where its store or its head is not there,
    /// [`Error::File`] where its store does not read, [`Error::Log`] where
    /// its head is no checkpoint of `origin` or its log does not hold, and
    /// [`Error::Refused`] for the first entry that does not hold.
    pub fn unheld(root: &Path, origin: &str, register: Read) -> Result<Self, Error> {
        let path = root.join(LEDGER);
        let reader = Reader::unsigned(stored(&path)?).map_err(Error::Log)?;
        let found = &reader.checkpoint().origin;
        if found != origin {
            return Err(Error::Log(log::Error::Head(checkpoint::Error::Origin {
                found: found.clone(),
                expected: origin.to_owned(),
            })));
        }
        let (state, entries) = extended(&reader, None, State::new(register))?;
        Ok(Self {
            reader,
            state,
            entries,
        })
    }

    /// The project at the ledger's head, the entries set aside left out.
    #[must_use]
    pub fn state(&self) -> &State {
        &self.state
    }

    /// Every entry set aside, in order: no verdict on them yet.
    #[must_use]
    pub fn aside(&self) -> &[Aside] {
        self.state.aside()
    }

    /// Every entry that holds, verified, in order.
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
    /// this one's, and every entry beyond this one's judged at its
    /// position: the project at its head, an entry that waits set aside in
    /// it. What takes it over -- sync -- is roadmap M9.40's; this is what
    /// every way of taking it over verifies.
    ///
    /// # Errors
    ///
    /// [`Error::Rollback`] where it is shorter, [`Error::Fork`] where it
    /// does not extend this ledger, [`Error::Log`] where its log does not
    /// hold, and [`Error::Refused`] for the first entry beyond this one's
    /// that does not hold.
    pub fn received<S: Store>(&self, remote: &Reader<S>) -> Result<State, Error> {
        let (state, _) = extended(remote, Some(self.reader.checkpoint()), self.state.clone())?;
        Ok(state)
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
    /// entries judged against the project's admission register `register`
    /// on `today`, the day by this machine's clock, which the writer dates
    /// by while it is open -- one open across midnight is opened again to
    /// date by the next day: empty, its empty checkpoint the one its caller
    /// keeps as the highest held ([`Writer::note`]).
    ///
    /// # Errors
    ///
    /// [`Error::Made`] where `root` holds a replica already,
    /// [`Error::File`] where its store cannot be made, and [`Error::Log`]
    /// where the log cannot be begun.
    pub fn create(
        root: &Path,
        origin: &str,
        signer: G,
        register: Read,
        today: Day,
    ) -> Result<Self, Error> {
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
            state: State::on(register, today),
        })
    }

    /// The replica in `root`, which was begun, opened by its writer
    /// `signer`, whose key `trust` must hold: held to `trust` and verified
    /// whole against the project's admission register `register` on
    /// `today`, the day by this machine's clock, which the writer dates by
    /// while it is open, as [`Replica::open`] verifies it -- and never
    /// begun where its log is not there.
    ///
    /// # Errors
    ///
    /// As [`Replica::open`]'s, [`Error::Absent`] where `root` holds no log,
    /// nothing made. An entry that waits is set aside, and stops no append
    /// after it (the coordinator's ruling of 2026-12-29, option B).
    pub fn open(
        root: &Path,
        signer: G,
        trust: &Trust,
        register: Read,
        today: Day,
    ) -> Result<Self, Error> {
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
        let (state, _) = extended(log.reader(), Some(&held), State::on(register, today))?;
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

    /// The day the next entry is dated, which its actor signs it with:
    /// today here, or the latest day of an entry the ledger holds or sets
    /// aside where that is later -- never past tomorrow here, since the
    /// ledger holds no entry dated past it (decision 0349's day between,
    /// said once, here, for every caller; finding assurance-r17-3). So an
    /// administrator whose clock is behind another's within that day is
    /// never refused for a day before the one before it.
    #[must_use]
    pub fn day(&self) -> Day {
        let today = self.state.today();
        self.state.last_day().map_or(today, |last| last.max(today))
    }

    /// The entry `bytes` verified at the ledger's head and appended.
    ///
    /// # Errors
    ///
    /// [`Error::Unappended`] where it does not hold there -- one dated past
    /// tomorrow here among them, or before the day [`Writer::day`] gives --
    /// and [`Error::Stale`] where it was judged against an older register
    /// head than the newest the writer holds, nothing written in either;
    /// and [`Error::Log`] where the log does not append it.
    pub fn append(&mut self, bytes: &[u8]) -> Result<Accepted, Error> {
        let mut state = self.state.clone();
        let accepted = state.accept(bytes).map_err(Error::Unappended)?;
        // The verifier reads the ledger, the register and its own clock
        // alone; the writer here also holds an entry to the register's
        // newest head it holds, so that an entry is judged where its writer
        // stands (decision 0349).
        let held = self.state.register_head().size;
        if accepted.entry.register.size != held {
            return Err(Error::Stale {
                named: accepted.entry.register.size,
                held,
            });
        }
        self.log.append(&[bytes], None).map_err(Error::Log)?;
        self.state = state;
        Ok(accepted)
    }
}

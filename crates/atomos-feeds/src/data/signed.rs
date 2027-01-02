// SPDX-License-Identifier: Apache-2.0

//! A program's lists of the kind [`Kind::Changeset`]: collections of
//! Remote Settings, each a changeset its publisher signs, and the files its
//! signed records name -- today Mozilla's OneCRL and CRLite's filters, of
//! which every machine's revocation list is written (decision 0415). A run
//! of `atomos-feeds data revocation` takes them through the form every
//! program's data takes ([`crate::data::run`]): its rows of the catalogue,
//! its [`Origin`] -- the project's router where it is given one, its
//! publisher where not -- its directory and its set, swapped whole
//! ([`set::Staged`]), and the one conditional fetch ([`fetch::got`]).
//! What differs is what vouches for a list: not its form and its bounds,
//! but its publisher's signature.
//!
//! **What a run asks.** Both collections once a new publication is due:
//! Mozilla publishes CRLite twice a day, so a run asks where the newest
//! changeset held is older than [`EVERY`] and nothing was asked within
//! [`AGAIN`], and asks at the latest [`EVERY`] after it last asked -- a few
//! conditional requests a day, each answered `304` where nothing changed.
//! Behind a router it asks the router alone, at the names its set keeps
//! the files under ([`mozilla::changeset_name`], [`mozilla::chain_name`],
//! [`mozilla::attachment_name`]), never a host of Mozilla's. A server that
//! answers 429 or 503 is left alone until the moment its `Retry-After`
//! names.
//!
//! **What a run takes.** A changeset only where its content signature
//! holds over it with the chain its signature names, to the root its
//! program trusts ([`Signed::root`]) -- never one older than the changeset
//! held, nor than the machine's list's or the image's floor's moment of
//! it, and never one of a moment to come ([`remote_settings::verify`]);
//! each attachment only where it is the file its signed record names. What
//! the set holds from before is held to the same, as it is read again: a
//! set put back older than the list -- a state restored, a disk rolled
//! back -- is not taken, and no set older than the list is staged. What
//! fails keeps the last good version and is said with its reason: a forged
//! or broken signature, a changeset replayed or served late, a cut or
//! changed attachment.
//!
//! **What a run keeps.** The set ([`set::of`]): each changeset taken, byte
//! for byte as served, with what is known of it, the chain its signature
//! verified with and the attachments it names -- on a router, the files
//! 06-edge's route is to serve its machines -- and the licences' file.
//! A run in which nothing new arrived writes what a confirmation made known
//! into the set read, in place; one that took anything stages the set
//! whole and swaps it.
//!
//! **What a run writes.** The machine's list ([`atomos_revocation::list`])
//! of the two changesets taken, where it differs from the list there --
//! written, synced and renamed into its directory, whose event tells every
//! program of it (decision 0415 item 4).
//!
//! **What a run says.** Each collection's new changeset at `info`; a
//! version not taken, and a server not reached, at `warning`; and the
//! list's state where it changed since the run before: late -- its newest
//! signed moment older than [`list::LATE`], three of Mozilla's
//! publications missed -- at `warning`, current at `info`, no list at all
//! at `error`. A late list is still used: what it lists stays revoked, and
//! nothing is refused for its age ("detect and warn", D-20261223-0423-2).
//! A list that could not be fetched is the world's state, not the
//! machine's fault: the run exits 0, as every program's data does; it
//! exits 2 where it is asked to serve, its root does not read, or its set
//! or its list cannot be written.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use atomos_cryptography::content_signature::Root;
use atomos_cryptography::tls::revocation::{Checked, Moment};
use atomos_journal::Priority;
use atomos_revocation::list::{self, List};

use crate::data::catalogue::{Kind, Program, Row};
use crate::data::mozilla::{self, Uncompiled};
use crate::data::run::{Context, Invocation, Origin, licence_of};
use crate::data::set::{self, Staged};
use crate::fetch::{self, Asked, Got};
use crate::kept::{self, Kept};
use crate::program::say;
use crate::remote_settings::{self, CERT_REVOCATIONS, Collection, ONECRL, Untaken, Verified};

/// How long after a changeset's moment the next of Mozilla's publications
/// is due, in seconds: CRLite is published twice a day.
pub const EVERY: u64 = 12 * 3600;

/// The least time between two runs that ask, in seconds: an hour, while a
/// publication is due and has not arrived.
pub const AGAIN: u64 = 3600;

/// The most bytes a signer's chain may be: Mozilla's are about 5 kB.
pub const CHAIN_MOST: u64 = 64 * 1024;

/// The file in the program's directory that remembers the list's state as
/// last said, so that a change of it is said once.
pub const STATE: &str = "state";

/// What a program's signed collections are judged by and written to: the
/// root their signers chain to and how those chains are judged for
/// revocation, the machine's list and the image's.
pub struct Signed {
    /// The root the signers chain to; why not, where the one carried does
    /// not read.
    pub root: Result<Root, atomos_cryptography::Refused>,
    /// How a signer's chain is judged for revocation, as every chain the
    /// program verifies is: by the machine's source, made once in its
    /// `main`, which judges by the list it holds until the one fetched is
    /// taken (decision 0415 items 5 and 7).
    pub checked: Checked,
    /// The machine's list ([`list::PATH`]).
    pub list: PathBuf,
    /// The image's list ([`list::FLOOR`]).
    pub floor: PathBuf,
    /// Where a file a signed record names is asked of its publisher: its
    /// address, on a machine.
    pub named: Box<dyn Fn(&str) -> String>,
}

impl std::fmt::Debug for Signed {
    /// The places.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Signed")
            .field("list", &self.list)
            .field("floor", &self.floor)
            .finish_non_exhaustive()
    }
}

impl Signed {
    /// What a machine judges and writes by: the root Firefox holds
    /// Mozilla's signers to, their chains judged as `checked` says, and the
    /// list's two places.
    #[must_use]
    pub fn of_the_machine(checked: Checked) -> Self {
        Self {
            root: Root::mozilla_production(),
            checked,
            list: PathBuf::from(list::PATH),
            floor: PathBuf::from(list::FLOOR),
            named: Box::new(str::to_owned),
        }
    }
}

/// The filters of a changeset, each by its signed SHA-256.
type Filters = BTreeMap<[u8; 32], Vec<u8>>;

/// A list compiled, with CRLite's and OneCRL's moments.
type Compiled = (Vec<u8>, [Moment; 2]);

/// A collection as the set holds it: its changeset as served, with what is
/// known of it.
#[derive(Debug, Clone)]
struct Held {
    /// The changeset's bytes, as served.
    bytes: Vec<u8>,
    /// What is known of them.
    known: Kept,
}

/// A collection as a run takes it: its changeset verified, as served, what
/// is known of it, the chain its signature verified with, and whether it
/// arrived in this run.
struct Taken {
    /// The changeset, verified.
    verified: Verified,
    /// Its bytes, as served.
    bytes: Vec<u8>,
    /// What is known of them.
    known: Kept,
    /// The chain it verified with, by the name the set keeps it under.
    chains: BTreeMap<String, Vec<u8>>,
    /// Whether it arrived in this run.
    new: bool,
}

/// The run `asked` of `program`'s signed collections, `rows`, kept in
/// `directory`, in `context`, saying what it does to `journal`: its exit
/// status.
pub fn run(
    (program, directory): (Program, &Path),
    asked: &Invocation,
    rows: &[&'static Row],
    context: &Context,
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    // Every machine judges and compiles its signed collections itself, a
    // router's too: a router keeps the same set its machines are served.
    if asked.serving {
        say(
            journal,
            Priority::Error,
            format_args!(
                "{program}: its signed collections are kept, verified and compiled alike on \
                 every machine, a router's too: it is run without `--serving`"
            ),
        );
        return 2;
    }
    let root = match &context.signed.root {
        Ok(root) => root,
        Err(error) => {
            say(
                journal,
                Priority::Error,
                format_args!(
                    "{program}: the root its signers chain to does not read: {}",
                    atomos_error::said(error)
                ),
            );
            return 2;
        }
    };
    let lists = [&context.signed.list, &context.signed.floor].map(|place| read_list(place));
    let Some(rows) = rows_of(rows) else {
        say(
            journal,
            Priority::Error,
            format_args!(
                "{program}: the list is written of OneCRL's and CRLite's changesets together, and \
                 the run is not given both"
            ),
        );
        return settled(program, (directory, None), context, &lists, journal);
    };
    let client = (context.client)(&asked.origin);
    let fetching = Fetching {
        program,
        origin: &asked.origin,
        client: &client,
        context,
        directory,
        set: set::of(directory),
        rows,
        root,
        chains: RefCell::default(),
        waited: Cell::new(None),
    };
    fetched(&fetching, &lists, journal)
}

/// The rows of Mozilla's two collections among `rows`, OneCRL's then
/// CRLite's: none where either is missing.
fn rows_of(rows: &[&'static Row]) -> Option<[&'static Row; 2]> {
    let find = |collection: &Collection| {
        rows.iter()
            .copied()
            .find(|row| row.kind == Kind::Changeset && row.word == collection.name)
    };
    Some([find(&ONECRL)?, find(&CERT_REVOCATIONS)?])
}

/// What `fetching` takes, keeps and writes, `lists` the machine's and the
/// image's: the run's exit status.
fn fetched(
    fetching: &Fetching<'_>,
    lists: &[Option<List<Vec<u8>>>; 2],
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    let (program, context, set) = (fetching.program, fetching.context, &fetching.set);
    let (onecrl, crlite) = (held(set, &ONECRL), held(set, &CERT_REVOCATIONS));
    let asking = due(
        [onecrl.as_ref(), crlite.as_ref()],
        fetching.directory,
        (program, context.now),
        journal,
    );
    // Nothing due, and the machine's list there: nothing is asked, and the
    // list -- written of changesets a run verified -- is only judged.
    if !asking && lists[0].is_some() {
        return settled(program, (fetching.directory, None), context, lists, journal);
    }
    let onecrl = fetching.taken(&ONECRL, onecrl, (asking, lists), journal);
    let crlite = fetching.taken(&CERT_REVOCATIONS, crlite, (asking, lists), journal);
    let (Some(onecrl), Some(crlite)) = (onecrl, crlite) else {
        return settled(program, (fetching.directory, None), context, lists, journal);
    };
    let (crlite, attachments) = match fetching.attachments(&crlite.verified) {
        Ok(attachments) => (crlite, attachments),
        Err(why) => {
            say(
                journal,
                Priority::Warning,
                format_args!(
                    "{program}: CRLite's changeset of {} is not taken: {why}",
                    crlite.verified.changeset().timestamp()
                ),
            );
            // A new changeset whose filters do not arrive whole leaves the
            // one held, where there is one, and its filters as kept.
            match fetching.held_again(lists) {
                Some(again) => again,
                None => {
                    return settled(program, (fetching.directory, None), context, lists, journal);
                }
            }
        }
    };
    if let Err(error) = fetching.kept([&onecrl, &crlite], &attachments) {
        say(
            journal,
            Priority::Error,
            format_args!(
                "{program}: its set could not be written: {}",
                atomos_error::said(&error)
            ),
        );
        return 2;
    }
    let compiled =
        mozilla::compiled(&onecrl.verified, &crlite.verified, &attachments).map(|bytes| {
            let moment = |taken: &Taken| Moment(taken.verified.changeset().timestamp());
            (bytes, [moment(&crlite), moment(&onecrl)])
        });
    settled(
        program,
        (fetching.directory, Some(compiled)),
        context,
        lists,
        journal,
    )
}

/// The list at `place`, where one is there and reads.
fn read_list(place: &Path) -> Option<List<Vec<u8>>> {
    List::read(std::fs::read(place).ok()?).ok()
}

/// What `set` holds of `collection`: its changeset and what is known of it,
/// where both read.
fn held(set: &Path, collection: &Collection) -> Option<Held> {
    let bytes = std::fs::read(set.join(mozilla::changeset_name(collection))).ok()?;
    let known = kept::read_within(&set::kept_file(set, collection.name), kept::KNOWN_MOST)
        .ok()
        .and_then(|text| kept::read(&text).ok())?;
    Some(Held { bytes, known })
}

/// The moment no changeset of `collection` taken may be older than: the
/// one `held`, and the moment each of `lists` has of it.
fn floor(
    collection: &Collection,
    held: Option<&Held>,
    lists: &[Option<List<Vec<u8>>>; 2],
) -> Option<u64> {
    held.and_then(|held| remote_settings::read(&held.bytes).ok())
        .map(|changeset| changeset.timestamp())
        .into_iter()
        .chain(lists.iter().flatten().map(|list| {
            if collection == &ONECRL {
                list.onecrl_moment().0
            } else {
                list.crlite_moment().0
            }
        }))
        .max()
}

/// Whether this run asks, at `now`: not while a server asked to be left
/// alone, as remembered in `directory`; else where either collection is
/// not `held`, nothing was asked within [`EVERY`], or the newest changeset
/// held is older than [`EVERY`] and nothing was asked within [`AGAIN`].
fn due(
    held: [Option<&Held>; 2],
    directory: &Path,
    (program, now): (Program, u64),
    journal: &mut dyn atomos_journal::Journal,
) -> bool {
    // A wait past the longest a server is followed for -- one remembered
    // while the clock was ahead -- is no wait.
    if let Some(until) = kept::waiting(directory, program.word())
        .filter(|until| *until > now && *until <= now.saturating_add(fetch::LONGEST_WAIT))
    {
        say(
            journal,
            Priority::Info,
            format_args!(
                "{program}: its server asked to be left alone for {} more",
                atomos_output::span(Duration::from_secs(until.saturating_sub(now)))
            ),
        );
        return false;
    }
    let [Some(onecrl), Some(crlite)] = held else {
        return true;
    };
    // A moment asked after now -- a clock that was ahead -- asks now.
    let since = now
        .checked_sub(onecrl.known.fetched.min(crlite.known.fetched))
        .unwrap_or(EVERY);
    let newest = onecrl.known.since.max(crlite.known.since);
    since >= EVERY || (now.saturating_sub(newest) >= EVERY && since >= AGAIN)
}

/// What a run fetches with: its program, where it asks, its client, its
/// context, its directory and set, and its rows.
struct Fetching<'a> {
    /// The program.
    program: Program,
    /// Where it asks.
    origin: &'a Origin,
    /// The client.
    client: &'a atomos_https::Client,
    /// The context.
    context: &'a Context,
    /// The program's directory.
    directory: &'a Path,
    /// The set read.
    set: PathBuf,
    /// The rows of OneCRL's collection and of CRLite's.
    rows: [&'static Row; 2],
    /// The root the signers chain to.
    root: &'a Root,
    /// The chains fetched in this run, by the names the set keeps them
    /// under: each asked once.
    chains: RefCell<BTreeMap<String, Vec<u8>>>,
    /// Until when a server asked in this run to be left alone: nothing
    /// more is asked in it.
    waited: Cell<Option<u64>>,
}

/// Why a file asked whole did not arrive.
#[derive(Debug, thiserror::Error)]
enum Unarrived {
    /// A server asked earlier in the run to be left alone: nothing more is
    /// asked in it.
    #[error("{address} is not asked: its server asked to be left alone for {left} more")]
    NotAsked {
        /// The file's address.
        address: String,
        /// What is left of the wait, as a person reads it
        /// ([`atomos_output::span`]).
        left: String,
    },
    /// Its server asked to be left alone, as said.
    #[error("{said}")]
    Waiting {
        /// The wish, as a person reads it.
        said: String,
    },
    /// Its server has nothing there.
    #[error("{address}: its server has nothing there (404)")]
    Absent {
        /// The file's address.
        address: String,
    },
    /// It could not be fetched.
    #[error(transparent)]
    Fetched(fetch::Error),
}

/// Why a changeset sent is not taken.
#[derive(Debug, thiserror::Error)]
enum Why {
    /// It does not read.
    #[error(transparent)]
    Unread(remote_settings::Unread),
    /// It is not its publisher's, or older than the one held, or of a
    /// moment to come.
    #[error(transparent)]
    Untaken(Untaken),
}

impl Fetching<'_> {
    /// Now, as the signature's moments are judged at.
    fn now(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(self.context.now)
    }

    /// The address a file published at `published`, kept under `name`, is
    /// asked at.
    fn address(&self, published: &str, name: &str) -> String {
        match self.origin {
            Origin::Publishers => (self.context.signed.named)(published),
            Origin::Router(base) => format!("{base}{name}"),
        }
    }

    /// The file published at `published`, kept under `name`, of at most
    /// `most` bytes, asked whole; why not, where it does not arrive -- a
    /// server's wish to be left alone remembered.
    fn whole(&self, published: &str, name: &str, most: u64) -> Result<Vec<u8>, Unarrived> {
        let address = self.address(published, name);
        if let Some(until) = self.waited.get() {
            return Err(Unarrived::NotAsked {
                address,
                left: atomos_output::span(Duration::from_secs(
                    until.saturating_sub(self.context.now),
                )),
            });
        }
        let asked = Asked {
            url: &address,
            address: address.clone(),
            key: "",
            packed: false,
        };
        match fetch::got(self.client, &asked, None, (self.context.now, most)) {
            Ok(Got::Bytes { bytes, .. }) => Ok(bytes),
            Ok(Got::Waiting(until)) => Err(Unarrived::Waiting {
                said: self.waiting(until),
            }),
            Ok(Got::Absent | Got::Unchanged(_)) => Err(Unarrived::Absent { address }),
            Err(error) => Err(Unarrived::Fetched(error)),
        }
    }

    /// A server's wish to be left alone until `until` remembered, and said
    /// as a person reads it.
    fn waiting(&self, until: u64) -> String {
        // The later of two wishes heard in one run is the one kept.
        let until = self.waited.get().map_or(until, |before| before.max(until));
        self.waited.set(Some(until));
        let said = format!(
            "its server asked to be left alone for {} minutes",
            until.saturating_sub(self.context.now).div_ceil(60)
        );
        match kept::replaced(
            &kept::waiting_file(self.directory, self.program.word()),
            until.to_string().as_bytes(),
        ) {
            Ok(()) => said,
            Err(error) => format!(
                "{said}, which could not be remembered: {}",
                atomos_error::said(&error)
            ),
        }
    }

    /// The row of `collection`.
    fn row(&self, collection: &Collection) -> &'static Row {
        if collection == &ONECRL {
            self.rows[0]
        } else {
            self.rows[1]
        }
    }

    /// `collection` as this run takes it, `held` from before: asked where
    /// `asking`, a new changeset taken where it verifies and is no older
    /// than what is held or the `lists`' moment of it ([`Fetching::fresh`]);
    /// else the changeset held, verified again as a new one is and held to
    /// the `lists`' moment of it.
    fn taken(
        &self,
        collection: &Collection,
        held: Option<Held>,
        (asking, lists): (bool, &[Option<List<Vec<u8>>>; 2]),
        journal: &mut dyn atomos_journal::Journal,
    ) -> Option<Taken> {
        let (program, name) = (self.program, collection.name);
        let mut confirmed = None;
        // Once a server asked to be left alone, nothing more is asked in
        // this run.
        if asking && self.waited.get().is_none() {
            let address = match self.origin {
                Origin::Publishers => (self.context.source)(self.row(collection)),
                Origin::Router(base) => format!("{base}{}", mozilla::changeset_name(collection)),
            };
            let asked = Asked {
                url: &address,
                address: address.clone(),
                key: "",
                packed: false,
            };
            let most = u64::try_from(remote_settings::HEAVIEST).unwrap_or(u64::MAX);
            match fetch::got(
                self.client,
                &asked,
                held.as_ref().map(|held| &held.known),
                (self.context.now, most),
            ) {
                Ok(Got::Bytes {
                    bytes,
                    tag,
                    modified,
                }) => {
                    let floor = floor(collection, held.as_ref(), lists);
                    if let Some(taken) =
                        self.fresh(collection, (bytes, tag, modified), floor, journal)
                    {
                        return Some(taken);
                    }
                }
                Ok(Got::Unchanged(mut known)) => {
                    known.fetched = self.context.now;
                    confirmed = Some(known);
                }
                Ok(Got::Absent) => say(
                    journal,
                    Priority::Warning,
                    format_args!("{program}: {name}: its server has nothing at {address} (404)"),
                ),
                Ok(Got::Waiting(until)) => {
                    let waited = self.waiting(until);
                    say(
                        journal,
                        Priority::Warning,
                        format_args!("{program}: {name}: {waited}"),
                    );
                }
                Err(error) => say(
                    journal,
                    Priority::Warning,
                    format_args!("{program}: {name}: {}", atomos_error::said(&error)),
                ),
            }
        }
        let held = held?;
        // What the set holds is judged as a changeset that arrives is: a
        // set put back older than the list is not taken.
        let floor = floor(collection, None, lists);
        match self.verified(collection, &held.bytes, floor) {
            Ok((verified, chains)) => Some(Taken {
                verified,
                bytes: held.bytes,
                known: confirmed.unwrap_or(held.known),
                chains,
                new: false,
            }),
            Err(why) => {
                say(
                    journal,
                    Priority::Warning,
                    format_args!("{program}: {name}: the changeset held is not taken again: {why}"),
                );
                None
            }
        }
    }

    /// The changeset of `collection` that arrived -- its bytes, entity tag
    /// and moment of change -- taken where it verifies and is no older than
    /// `floor`; none, said, where not.
    fn fresh(
        &self,
        collection: &Collection,
        (bytes, tag, modified): (Vec<u8>, Option<String>, Option<String>),
        floor: Option<u64>,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Option<Taken> {
        let (program, name) = (self.program, collection.name);
        match self.verified(collection, &bytes, floor) {
            Ok((verified, chains)) => {
                let moment = verified.changeset().timestamp();
                let records = verified.changeset().records().len();
                say(
                    journal,
                    Priority::Info,
                    format_args!(
                        "{program}: {name}: a new changeset of {records} records, of {moment}"
                    ),
                );
                Some(Taken {
                    verified,
                    bytes,
                    known: Kept {
                        fetched: self.context.now,
                        since: moment / 1000,
                        entries: records.max(1),
                        tag,
                        modified,
                        until: None,
                        ends: Vec::new(),
                    },
                    chains,
                    new: true,
                })
            }
            Err(why) => {
                say(
                    journal,
                    Priority::Warning,
                    format_args!("{program}: {name}: the changeset sent is not taken: {why}"),
                );
                None
            }
        }
    }

    /// `bytes` read and verified as `collection`'s changeset, no older than
    /// `floor`, with the chain its signature verified with -- kept in the
    /// set, or fetched -- by the name the set keeps it under.
    fn verified(
        &self,
        collection: &Collection,
        bytes: &[u8],
        floor: Option<u64>,
    ) -> Result<(Verified, BTreeMap<String, Vec<u8>>), Why> {
        let changeset = remote_settings::read(bytes).map_err(Why::Unread)?;
        let mut chains: BTreeMap<String, (String, Vec<u8>)> = BTreeMap::new();
        for x5u in changeset.chains() {
            // A chain at no address its publisher serves its chains at is
            // asked of nobody: its signature is not verified.
            let Some(name) = mozilla::chain_name(x5u) else {
                continue;
            };
            let fetched = self.chains.borrow().get(name).cloned();
            let chain = match fetched.map_or_else(|| std::fs::read(self.set.join(name)), Ok) {
                Ok(kept) => kept,
                Err(_) => match self.whole(x5u, name, CHAIN_MOST) {
                    Ok(fetched) => {
                        self.chains
                            .borrow_mut()
                            .insert(name.to_owned(), fetched.clone());
                        fetched
                    }
                    Err(_) => continue,
                },
            };
            chains.insert(x5u.to_owned(), (name.to_owned(), chain));
        }
        let verified = remote_settings::verify(
            changeset,
            collection,
            &chains
                .iter()
                .map(|(x5u, (_, chain))| (x5u.clone(), chain.clone()))
                .collect(),
            self.root,
            floor,
            self.now(),
            &self.context.signed.checked,
        )
        .map_err(Why::Untaken)?;
        // The chain the signature verified with alone is kept: what else a
        // changeset's signatures name is no file of its publisher's known.
        let kept = chains
            .remove(verified.x5u())
            .into_iter()
            .collect::<BTreeMap<String, Vec<u8>>>();
        Ok((verified, kept))
    }

    /// The filters CRLite's changeset `verified` names, each by its signed
    /// SHA-256: the set's where the one there holds to its record, else
    /// fetched and held to its record -- a file damaged is fetched again.
    fn attachments(&self, verified: &Verified) -> Result<Filters, Uncompiled> {
        let mut attachments = Filters::new();
        for filter in mozilla::filters(verified)? {
            let name = mozilla::attachment_name(&filter.attachment.sha256);
            let id = filter.record.id();
            // A file two filters' records name, by its one SHA-256, is
            // asked once.
            if attachments.contains_key(&filter.attachment.sha256) {
                continue;
            }
            let kept = std::fs::read(self.set.join(&name))
                .ok()
                .filter(|kept| verified.attachment(id, kept).is_ok());
            let bytes = if let Some(kept) = kept {
                kept
            } else {
                let missing = |why: String| Uncompiled::Unfetched {
                    id: id.to_owned(),
                    why,
                };
                let at = mozilla::attachment(&filter.attachment.location)
                    .ok_or_else(|| missing("its location is no plain path".to_owned()))?;
                let fetched = self
                    .whole(&at, &name, filter.attachment.size)
                    .map_err(|unarrived| missing(atomos_error::said(&unarrived)))?;
                verified.attachment(id, &fetched)?;
                fetched
            };
            attachments.insert(filter.attachment.sha256, bytes);
        }
        Ok(attachments)
    }

    /// CRLite's changeset held in the set, verified again and held to the
    /// `lists`' moment of it, with the filters it names as the set keeps
    /// them: what a run falls back to where a new one's filters do not
    /// arrive whole. None where nothing is held, or what is held does not
    /// verify or is not whole.
    fn held_again(&self, lists: &[Option<List<Vec<u8>>>; 2]) -> Option<(Taken, Filters)> {
        let held = held(&self.set, &CERT_REVOCATIONS)?;
        let floor = floor(&CERT_REVOCATIONS, None, lists);
        let (verified, chains) = self.verified(&CERT_REVOCATIONS, &held.bytes, floor).ok()?;
        let mut attachments = Filters::new();
        for filter in mozilla::filters(&verified).ok()? {
            let name = mozilla::attachment_name(&filter.attachment.sha256);
            let kept = std::fs::read(self.set.join(name)).ok()?;
            verified.attachment(filter.record.id(), &kept).ok()?;
            attachments.insert(filter.attachment.sha256, kept);
        }
        Some((
            Taken {
                verified,
                bytes: held.bytes,
                known: held.known,
                chains,
                new: false,
            },
            attachments,
        ))
    }

    /// The two changesets `taken`, OneCRL's then CRLite's, kept with the
    /// chains and the `attachments` they name: where neither is new and the
    /// set read holds every file they name, what is known of each written
    /// into it in place; else a set staged of them and the licences, and
    /// swapped.
    fn kept(&self, taken: [&Taken; 2], attachments: &Filters) -> Result<(), std::io::Error> {
        let mut files: BTreeMap<String, &[u8]> = attachments
            .iter()
            .map(|(sha256, bytes)| (mozilla::attachment_name(sha256), bytes.as_slice()))
            .collect();
        for taken in taken {
            for (name, bytes) in &taken.chains {
                files.insert(name.clone(), bytes);
            }
        }
        let whole = files.keys().all(|name| self.set.join(name).exists());
        if whole && taken.iter().all(|taken| !taken.new) {
            for (collection, taken) in [&ONECRL, &CERT_REVOCATIONS].into_iter().zip(taken) {
                kept::replaced(
                    &set::kept_file(&self.set, collection.name),
                    taken.known.to_string().as_bytes(),
                )?;
            }
            return Ok(());
        }
        let staged = Staged::beside(self.directory)?;
        for (name, bytes) in files {
            staged.write(&name, bytes)?;
        }
        let mut licences = String::new();
        for (collection, taken) in [&ONECRL, &CERT_REVOCATIONS].into_iter().zip(taken) {
            staged.write(&mozilla::changeset_name(collection), &taken.bytes)?;
            staged.write(
                &format!("{}.kept", collection.name),
                taken.known.to_string().as_bytes(),
            )?;
            licences.push_str(&licence_of(self.row(collection)));
        }
        staged.write(set::LICENCES, licences.as_bytes())?;
        staged.swapped()
    }
}

/// The list's state as a person reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Its newest signed moment within [`list::LATE`].
    Current,
    /// Its newest signed moment older.
    Late,
    /// No list.
    Missing,
}

impl State {
    /// The word it is remembered by.
    fn word(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::Late => "late",
            Self::Missing => "missing",
        }
    }
}

/// What follows the changesets taken: the list `compiled`, with CRLite's
/// and OneCRL's moments, written where it differs from the one there, and
/// the list's state said where it changed since the run before, as
/// remembered in `directory`: the run's exit status.
fn settled(
    program: Program,
    (directory, compiled): (&Path, Option<Result<Compiled, Uncompiled>>),
    context: &Context,
    lists: &[Option<List<Vec<u8>>>; 2],
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    let signed = &context.signed;
    let mut newest = lists.iter().flatten().map(List::crlite_moment).max();
    match compiled {
        Some(Ok((bytes, [crlite, onecrl]))) => {
            if std::fs::read(&signed.list).ok().as_deref() != Some(bytes.as_slice()) {
                if let Err(error) = kept::replaced(&signed.list, &bytes) {
                    say(
                        journal,
                        Priority::Error,
                        format_args!(
                            "{program}: the list {} could not be written: {}",
                            signed.list.display(),
                            atomos_error::said(&error)
                        ),
                    );
                    return 2;
                }
                say(
                    journal,
                    Priority::Info,
                    format_args!(
                        "{program}: a new list written, CRLite's of {}, OneCRL's of {}",
                        crlite.0, onecrl.0
                    ),
                );
            }
            newest = newest.max(Some(crlite));
        }
        Some(Err(why)) => say(
            journal,
            Priority::Warning,
            format_args!("{program}: no list is written: {why}"),
        ),
        None => {}
    }
    let now = context.now.saturating_mul(1000);
    let state = match newest {
        None => State::Missing,
        Some(moment) if now.saturating_sub(moment.0) > list::LATE => State::Late,
        Some(_) => State::Current,
    };
    let place = directory.join(STATE);
    let before = kept::read_within(&place, kept::KNOWN_MOST).ok();
    if before.as_deref().map(str::trim) == Some(state.word()) {
        return 0;
    }
    let old = atomos_output::span(Duration::from_millis(
        newest.map_or(0, |moment| now.saturating_sub(moment.0)),
    ));
    let late = atomos_output::span(Duration::from_millis(list::LATE));
    match state {
        State::Late => say(
            journal,
            Priority::Warning,
            format_args!(
                "{program}: the list is late: its newest signed moment is {old} old, more \
                 than {late}; it is used still, and what it lists stays revoked"
            ),
        ),
        State::Current => say(
            journal,
            Priority::Info,
            format_args!("{program}: the list is current: its newest signed moment is {old} old"),
        ),
        State::Missing => say(
            journal,
            Priority::Error,
            format_args!(
                "{program}: there is no list: neither {} nor the image's {} reads, and no \
                 certificate of the public web is known revoked",
                signed.list.display(),
                signed.floor.display()
            ),
        ),
    }
    if let Err(error) = kept::replaced(&place, state.word().as_bytes()) {
        say(
            journal,
            Priority::Warning,
            format_args!(
                "{program}: {}: {}",
                place.display(),
                atomos_error::said(&error)
            ),
        );
    }
    0
}

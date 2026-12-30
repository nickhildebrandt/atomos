// SPDX-License-Identifier: Apache-2.0

//! What the start says of a device vault whose file is not there as the
//! keyring starts (D-20261225-0413-3, decision 0033 as amended 2026-12-27;
//! the coordinator's rulings of 2026-12-29): made, where its pool's record
//! holds it planned; lost, where the record holds it made or has no entry
//! of it; not known, where nothing said.
//!
//! The keyring cannot tell them apart itself: the record of what a pool was
//! given is a property of the pool's root, which ZFS answers in the
//! machine's user namespace alone, and the keyring neither links ZFS nor
//! holds a power of it. So two units ask here, each with a word on a socket
//! of the keyring's own ([`SOCKET`]), and are told apart by the unit of the
//! system's manager the asking process runs in, named by its pidfd
//! (`atomos-peer`, decision 0216) -- never by what it says it is:
//!
//! - [`RECORD_UNIT`] reads the device vault's entry in its pool's record
//!   (`atomos-pools vault`, `atomos_pools_model::datasets::things`) and says
//!   [`MAKE`] where it is planned -- the device vault is made then, empty,
//!   once ([`Kept::make`]), and the unit records it made -- or [`LOST`]
//!   where it says made or has no entry: a device vault whose file is not
//!   there is lost from then on ([`Kept::lost`]); one that is open stays
//!   open. Neither word gives, lists or opens anything. Where it cannot
//!   read the record, it says nothing.
//! - [`KEPT_UNIT`], the device vault's gate, asks [`KEPT`] after the other
//!   had its turn: answered `kept` where it is open, and refused where it is
//!   not -- one still not told apart is not known ([`Kept::decide`]), never
//!   lost: a loss is the grave statement, and needs the record's word --
//!   and said, once, at the error level, on the console and in the journal
//!   as the refusal's own message of the catalogue. What takes its keys
//!   from the device vault, or hands it something to keep, requires the
//!   gate: the SSH server among them is held, and everything else runs.
//!
//! A third asks on an administrator's behalf (decision 0033 as amended
//! 2026-12-28, the coordinator's word of 2026-12-29):
//!
//! - [`GIVEN_UP_UNIT`]'s instances carry an administrator's named act: the
//!   receiver admitted an administrator the image lists for the machine's
//!   `vault:` principal and handed the connection on, and the instance asks
//!   what the receiver says was asked, with the administrator's name
//!   ([`atomos_vault::given_up::Request`]). `statement` is answered what
//!   giving the device vault up loses -- its refusal, the id it was given at
//!   this start, and every entry the machine's tables have it keep, by name
//!   -- and changes nothing. `give-up` carries a request signed by the
//!   administrator's key that names that id: where the device vault is
//!   refused as lost or not made, and the id is the one it was given, the
//!   act is recorded first -- the catalogue's
//!   `keyring-device-vault-given-up`, with the signer's key, the id and the
//!   time, written or nothing is done --, the signed request is kept beside
//!   the device vault's file, the device vault given up ([`Kept::give_up`]),
//!   which uses the id up, and made anew, empty, at once ([`Kept::make`]).
//!   What the device vault held back starts then: the keyring makes the
//!   directory of its marks as it makes it, which a path unit watches.
//!
//! The answer is `made`, `kept`, `lost`, `given-up`, a statement, or
//! `refused:` and why.

use std::io::{Read as _, Write as _};
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, SystemTime};

use atomos_cryptography::tls::Uninterrupted;
use atomos_event_loop::EventLoop;
use atomos_journal::entry::Entry;
use atomos_journal::message::keyring::{
    KEYRING_DECIDING_ENDED, KEYRING_DEVICE_VAULT_GIVEN_UP,
    KEYRING_DEVICE_VAULT_GIVEN_UP_UNFINISHED, KEYRING_DEVICE_VAULT_WRITE_UNFINISHED,
};
use atomos_journal::notify::{Supervisor as _, Systemd};
use atomos_journal::{Journal, Priority, Said};
use atomos_serving::accepting::{Accepted, Accepting};
use atomos_syscall_process::replacement::{Attributes, Existing, Unflushed, replace};
use atomos_vault::Vault;
use atomos_vault::administrator::Day;
use atomos_vault::given_up::{self, Anew, Asked, Given, Id, Kind, Request, Signed, Statement};

use crate::credentials::Table;
use crate::device_vault::{Kept, Refusal, Ungiven};
use crate::issue::Issued;
use crate::keep::Refused;

/// Where the start's two units ask.
pub const SOCKET: &str = "/run/atomos-keyring/device";

/// The unit that reads the device vault's entry in its pool's record and
/// tells the keyring what it says: `atomos-pools vault`.
pub const RECORD_UNIT: &str = crate::device_vault::RECORD_UNIT;

/// The device vault's gate: what asks whether it is kept, and what every
/// unit that takes from it or keeps in it requires.
pub const KEPT_UNIT: &str = "atomos-device-vault-kept.service";

/// What [`RECORD_UNIT`] says where the record holds the device vault
/// planned: make it.
pub const MAKE: &str = "make";

/// What [`RECORD_UNIT`] says where the record holds the device vault made,
/// or has no entry of it on a pool whose record is there.
pub const LOST: &str = "lost";

/// What [`KEPT_UNIT`] asks.
pub const KEPT: &str = "kept";

/// The template whose instances carry an administrator's give-up of the
/// device vault, one a connection the receiver hands on.
pub const GIVEN_UP_UNIT: &str = "atomos-device-vault-given-up@.service";

/// The keyring's verb [`GIVEN_UP_UNIT`]'s instances run: `atomos-keyring
/// given-up`, which carries the receiver's request to the keyring and its
/// answer back ([`carried`]).
pub const CARRY: &str = "given-up";

/// What the file an administrator's signed request is kept in, once it gave
/// the device vault up, is named by, before the id it names: beside the
/// device vault's file, in its dataset, which the site's backup keeps with
/// it. One a request, never written over; read by no start.
pub const KEPT_REQUEST: &str = "forfeit-";

/// What the gate ends with where the keyring refused the device vault:
/// `atomos_config::schema::vault::DEVICE_VAULT_REFUSED`, 69, declared its
/// success -- the refusal is the machine's state, never the version's, and
/// what needs the device vault is not started by its condition on the
/// marks' directory ([`crate::device_vault::MARKS`]), there only where the
/// device vault is open.
pub const REFUSED: u8 = 69;

/// The longest question: a word -- or an administrator's request, carried.
const LONGEST: u64 = given_up::LONGEST_REQUEST as u64;

/// The longest answer: a statement of what a give-up loses.
const LONGEST_ANSWER: u64 = given_up::LONGEST_STATEMENT as u64;

/// How long a unit may take to ask: a line, or a signed request.
const PATIENCE: Duration = Duration::from_secs(10);

/// How long a unit waits for the answer: a device vault made is a file
/// written and flushed, at the one start that makes it, which a slow disk
/// never cuts short -- within the minute the unit that asks is given, so
/// that it says the keyring did not answer before systemd ends it.
const ANSWERED_WITHIN: Duration = Duration::from_secs(50);

/// Who answers: the device vault, and where the kernel's processes are
/// read, the unit a process is in among them; and the keyring's status,
/// which says the device vault as the start's word leaves it.
#[derive(Debug)]
pub struct Decider {
    /// The device vault.
    pub kept: Arc<Mutex<Kept>>,
    /// [`crate::PROCESSES`] -- or, where a test is the one asking, a
    /// directory of the test's own that says the unit it stands for.
    pub processes: PathBuf,
    /// The keyring's status as it stands, which the NetworkManager agent
    /// tells systemd as well: [`Kept::status`].
    pub status: Arc<Mutex<String>>,
    /// The entries of the vault, which the status counts.
    pub entries: usize,
    /// systemd, as the keyring's unit names it: told the status anew once
    /// the device vault is made or refused (`vault:device_vault_kept` reads
    /// it).
    pub systemd: Systemd,
    /// The vault, whose device vault's key a given-up device vault is made
    /// anew with.
    pub vault: Arc<Vault>,
    /// The tables of credentials: what the device vault keeps on this
    /// machine, which a statement names.
    pub table: Table,
    /// What the keyring issued: the router pair members' certificates, kept
    /// in the device vault once it is made anew.
    pub issued: Arc<RwLock<Issued>>,
    /// The mount table ([`atomos_mounts::MOUNTINFO`]): where the pool a
    /// given-up device vault is made anew on is read, for the act's record.
    pub mounts: PathBuf,
}

/// Answers whoever connects to `listener` for as long as it is there, each
/// in turn, on the calling thread, each read and write waiting no longer
/// than `PATIENCE`, saying what it does in `journal`. It accepts as a source
/// of an event loop of the thread's own
/// ([`atomos_serving::accepting::Accepting`], decision 0381): a connection
/// that could not be accepted pauses the socket for a timer of the loop,
/// and is said as [`atomos_serving::accepting`] has it; nothing sleeps. A
/// socket shut for reading, or a loop the kernel refuses, ends it, said:
/// the gate is told nothing then, and says so.
pub fn serve(listener: &UnixListener, decider: &Decider, journal: &mut dyn Journal) {
    if let Err(error) = deciding(listener, decider, journal) {
        journal.say(
            Priority::Error,
            &KEYRING_DECIDING_ENDED,
            format_args!(
                "{SOCKET}: the start's units of the device vault are answered no more: {}",
                atomos_error::said(&error)
            ),
        );
    }
}

/// What [`serve`]'s loop holds between its callbacks: the connections
/// accepted, answered after each turn; whether the socket was shut; and
/// the lines to say, said in the journal after each turn.
#[derive(Debug, Default)]
struct Deciding {
    connections: Vec<UnixStream>,
    shut: bool,
    said: Vec<Said>,
}

/// [`serve`]'s loop: until the socket is shut, or the loop fails.
fn deciding(
    listener: &UnixListener,
    decider: &Decider,
    journal: &mut dyn Journal,
) -> Result<(), atomos_event_loop::Error> {
    let source = |error: std::io::Error| atomos_event_loop::Error::Source(Box::new(error));
    let accepting = listener.try_clone().map_err(source)?;
    accepting.set_nonblocking(true).map_err(source)?;
    let mut event_loop = EventLoop::<Deciding>::new()?;
    event_loop.handle().insert_source(
        Accepting::new(accepting, SOCKET),
        |accepted, deciding: &mut Deciding| match accepted {
            Accepted::Connection(stream) => deciding.connections.push(stream),
            Accepted::Resumed(said)
            | Accepted::Refused {
                said: Some(said), ..
            } => deciding.said.push(said),
            Accepted::Refused { said: None, .. } => {}
            Accepted::Shut(said) => {
                deciding.said.push(said);
                deciding.shut = true;
            }
        },
    )?;
    let mut deciding = Deciding::default();
    while !deciding.shut {
        let dispatched = event_loop.dispatch(None, &mut deciding);
        for (priority, message, line) in deciding.said.drain(..) {
            journal.say(priority, message, line);
        }
        // Accepted from a socket that does not wait, the connection itself
        // waits, each read and write no longer than `PATIENCE`.
        for stream in deciding.connections.drain(..) {
            answer(&mut Uninterrupted::new(stream, PATIENCE), decider, journal);
        }
        dispatched?;
    }
    Ok(())
}

/// What `stream` is answered.
fn answer(stream: &mut Uninterrupted<UnixStream>, decider: &Decider, journal: &mut dyn Journal) {
    let answer = match asked(stream, decider, journal) {
        Ok(answered) if answered.ends_with('\n') => answered,
        Ok(word) => format!("{word}\n"),
        Err(why) => format!("refused: {}\n", atomos_error::said(&why)),
    };
    // A unit that left before the answer is told nothing.
    let _ = stream.write_all(answer.as_bytes());
}

/// Why a unit's word of the device vault is refused.
#[derive(Debug, thiserror::Error)]
pub enum Unanswered {
    /// Who asks could not be told: its process, or the unit it is in.
    #[error("who asks could not be told")]
    Untold(#[source] atomos_peer::Refusal),
    /// The asking process is in no unit of the system's manager.
    #[error("process {pid} of user {uid} asked, and is in no unit of the system's manager")]
    Unplaced {
        /// The asking process.
        pid: u32,
        /// Its user.
        uid: u32,
    },
    /// The word asked could not be read.
    #[error("the word asked could not be read")]
    Unread(#[source] std::io::Error),
    /// The device vault could not be made.
    #[error("the device vault is not made")]
    Unmade(#[source] crate::device_vault::Failure),
    /// The device vault is refused at this start: the refusal, as the
    /// keyring says it.
    #[error(transparent)]
    Refused(Refusal),
    /// The unit may not say that.
    #[error("{unit} may not say {question:?} of the device vault")]
    Unasked {
        /// The unit that asked.
        unit: String,
        /// What it said.
        question: String,
    },
    /// The device vault is not given up: it is not lost, or the request
    /// names another id.
    #[error(transparent)]
    Ungiven(Ungiven),
    /// What the receiver said was asked could not be read.
    #[error("{unit} asked nothing a device vault is asked")]
    Unrequested {
        /// The unit that asked.
        unit: String,
        /// Why.
        #[source]
        source: given_up::Unread,
    },
    /// The device vault's key could not be derived from the vault.
    #[error("the device vault's key")]
    Keyless(#[source] atomos_vault::Error),
    /// The act's record could not be written: nothing is given up.
    #[error(
        "the record of the act could not be written to the journal, and a device vault is given \
         up only once its act is recorded: nothing was changed"
    )]
    Unrecorded(#[source] std::io::Error),
    /// The signed request could not be kept: nothing is given up.
    #[error(
        "the signed request could not be kept at {}, and a device vault is given up only once \
         its request is kept: nothing was changed",
        path.display()
    )]
    Unkept {
        /// Where it was to be kept.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The device vault was given up and made anew, and the act recorded,
    /// but what was held for it was not told: it starts at the next start.
    #[error(
        "the device vault was given up and made anew, empty, and the act is recorded, but what \
         was held for it does not start before the machine starts again"
    )]
    Unstarted(#[source] crate::device_vault::Failure),
}

/// The answer to the unit on the other end of `stream`: the word it is
/// answered with, or why it is refused.
fn asked(
    stream: &mut Uninterrupted<UnixStream>,
    decider: &Decider,
    journal: &mut dyn Journal,
) -> Result<String, Unanswered> {
    // The word read first, bounded, whoever asks: a refusal is then read
    // by the asker whole, never cut by a reset of what it sent unread.
    let mut question = String::new();
    (&mut *stream)
        .take(LONGEST)
        .read_to_string(&mut question)
        .map_err(Unanswered::Unread)?;
    let judged = atomos_peer::Caller::of(stream.get_ref())
        .and_then(|caller| caller.system_unit(&decider.processes))
        .map_err(Unanswered::Untold)?;
    let unit = judged
        .verdict()
        .as_ref()
        .map(|placement| placement.unit.clone())
        .ok_or_else(|| Unanswered::Unplaced {
            pid: judged.pid(),
            uid: judged.user().uid(),
        })?;
    let mut kept = decider.kept.lock().unwrap_or_else(PoisonError::into_inner);
    let answered = if crate::credentials::template_of(&unit).as_deref() == Some(GIVEN_UP_UNIT) {
        let request = Request::read(&question).map_err(|source| Unanswered::Unrequested {
            unit: unit.clone(),
            source,
        });
        request.and_then(|request| forfeited(&request, decider, &mut kept, journal))
    } else {
        decided(&unit, question.trim_end_matches('\n'), &mut kept, journal).map(str::to_owned)
    };
    let status = kept.status(decider.entries);
    drop(kept);
    let mut standing = decider
        .status
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if *standing != status {
        decider.systemd.clone().tell(&format!("STATUS={status}"));
        *standing = status;
    }
    answered
}

/// What `unit` saying `question` of the device vault `kept` is answered:
/// the word it is answered with, or why it is refused -- each word from
/// its one unit alone. Says what is done in `journal`.
///
/// # Errors
///
/// [`Unanswered`]: a word its unit may not say, a device vault that could
/// not be made, or one refused at this start.
pub fn decided(
    unit: &str,
    question: &str,
    kept: &mut Kept,
    journal: &mut dyn Journal,
) -> Result<&'static str, Unanswered> {
    match (unit, question) {
        (RECORD_UNIT, MAKE) => match kept.make() {
            Ok(said) => {
                let made = !said.is_empty();
                for (priority, message, line) in said {
                    journal.say(priority, message, line);
                }
                // Open before it was asked -- its file there, a start cut
                // after its making and before its record -- it is kept,
                // and nothing is made.
                Ok(if made { "made" } else { KEPT })
            }
            // Refused for this start, said once by the gate, which names
            // why ([`crate::device_vault::Refusal::NotMade`]).
            Err(failure) => Err(Unanswered::Unmade(failure)),
        },
        (RECORD_UNIT, LOST) => {
            if kept.lost() {
                Ok(KEPT)
            } else {
                Ok(LOST)
            }
        }
        (KEPT_UNIT, KEPT) => match kept.decide() {
            Ok(()) => Ok(KEPT),
            Err((refusal, first)) => {
                if first {
                    journal.say(Priority::Error, refusal.message(), &refusal);
                }
                Err(Unanswered::Refused(refusal))
            }
        },
        _ => Err(Unanswered::Unasked {
            unit: unit.to_owned(),
            question: question.to_owned(),
        }),
    }
}

/// What the administrator's `request`, carried by an instance of
/// [`GIVEN_UP_UNIT`], of the device vault `kept`, which `decider` holds, is
/// answered: the statement of what giving it up loses, or [`GIVEN_UP`]
/// where it was given up -- or why not. Says what is done in `journal`.
///
/// # Errors
///
/// [`Unanswered`]: a device vault not refused as lost or not made, a
/// request that names another id, its key not derived, its record not
/// written or its request not kept -- nothing changed by any of them --, or
/// one given up and not made anew.
///
/// [`GIVEN_UP`]: given_up::GIVEN_UP
pub fn forfeited(
    request: &Request,
    decider: &Decider,
    kept: &mut Kept,
    journal: &mut dyn Journal,
) -> Result<String, Unanswered> {
    let (kind, path, id) = kept.forfeitable().map_err(Unanswered::Ungiven)?;
    let signed = match &request.asked {
        Asked::Statement => return Ok(stated((kind, path, id), &decider.table).written()),
        Asked::GiveUp(signed) => signed,
    };
    if signed.forfeit.vault != id {
        return Err(Unanswered::Ungiven(Ungiven::Other {
            asked: signed.forfeit.vault,
        }));
    }
    let key = decider
        .vault
        .device_vault_key()
        .map_err(Unanswered::Keyless)?;
    let kept_at = path.with_file_name(format!("{KEPT_REQUEST}{id}"));
    let pool = pool_on(&path, &decider.mounts, journal);
    // Recorded before anything is changed: where it is not written, nothing
    // is given up.
    let act = Act {
        administrator: &request.administrator,
        signed,
        refused: (kind, &path),
        kept_at: &kept_at,
        pool: pool.as_deref(),
        at: SystemTime::now(),
    };
    journal
        .written(
            &Entry::new(
                Priority::Notice,
                &KEYRING_DEVICE_VAULT_GIVEN_UP,
                &act.recorded(),
            )
            .audited(),
        )
        .map_err(Unanswered::Unrecorded)?;
    let unfinished = |journal: &mut dyn Journal, why: &Unanswered| {
        journal.say(
            Priority::Error,
            &KEYRING_DEVICE_VAULT_GIVEN_UP_UNFINISHED,
            format_args!(
                "{} asked to give up the device vault at {}, and it is not made anew: {}",
                request.administrator,
                path.display(),
                atomos_error::said(why)
            ),
        );
    };
    if let Err(source) = replace(
        &kept_at,
        Attributes::mode(0o600),
        Existing::Refused,
        |mut file| file.write_all(signed.written().as_bytes()),
    ) && !Unflushed::is(&source)
    {
        let unkept = Unanswered::Unkept {
            path: kept_at,
            source,
        };
        unfinished(journal, &unkept);
        return Err(unkept);
    }
    if let Err(ungiven) = kept.give_up(id, key) {
        let ungiven = Unanswered::Ungiven(ungiven);
        unfinished(journal, &ungiven);
        return Err(ungiven);
    }
    match made(decider, kept, journal) {
        Ok(()) => Ok(given_up::GIVEN_UP.to_owned()),
        // Made, and only its marks not laid: given up all the same, what was
        // held for it left to the next start.
        Err(failure) if kept.place().is_some() => {
            journal.say(
                Priority::Warning,
                &KEYRING_DEVICE_VAULT_WRITE_UNFINISHED,
                format_args!(
                    "the device vault at {} is given up and made anew, and what was held for it \
                     does not start before the machine starts again: {}",
                    path.display(),
                    atomos_error::said(&failure)
                ),
            );
            Err(Unanswered::Unstarted(failure))
        }
        Err(failure) => {
            let unmade = Unanswered::Unmade(failure);
            unfinished(journal, &unmade);
            Err(unmade)
        }
    }
}

/// The device vault, given up, made anew as [`Kept::make`] makes it, and
/// what is said of it said in `journal`; then the router pair members'
/// certificates the keyring issued at its start, which the device vault
/// given up kept, kept in the new one (decision 0128): a failure to keep
/// them said as a warning, and kept at the watch's next issue.
fn made(
    decider: &Decider,
    kept: &mut Kept,
    journal: &mut dyn Journal,
) -> Result<(), crate::device_vault::Failure> {
    let made = kept.make();
    if let Ok(said) = &made {
        for (priority, message, line) in said {
            journal.say(*priority, message, line);
        }
    }
    // Not made, nothing to keep in it; made, and only its marks not laid,
    // the members are kept all the same.
    if kept.place().is_none() {
        return made.map(|_| ());
    }
    let issued = decider
        .issued
        .read()
        .unwrap_or_else(PoisonError::into_inner);
    if let Err(failure) = crate::issue::keep_members(&decider.table, &issued, kept) {
        let (message, line) = crate::issue::unkept(
            "the device vault is made anew, and the router pair members' certificates were \
             issued at the keyring's start",
            &failure,
        );
        journal.say(Priority::Warning, message, line);
    }
    made.map(|_| ())
}

/// What giving the device vault up, refused as `kind`, its file at `path`
/// and given `id` at this start, loses on a machine whose tables are
/// `table`: every entry a unit keeps in it, made anew by that unit, and
/// every router pair member's certificate, key and authority, issued anew
/// -- by name, never by value.
fn stated((kind, path, id): (Kind, PathBuf, Id), table: &Table) -> Statement {
    let mut given: Vec<Given> = table
        .kept()
        .map(|(unit, entry)| Given {
            name: entry.to_owned(),
            anew: Anew::MadeBy(unit.to_owned()),
        })
        .collect();
    given.extend(table.peers().flat_map(|peer| {
        crate::issue::kept_names(&peer).map(|name| Given {
            name,
            anew: Anew::Issued,
        })
    }));
    Statement {
        kind,
        place: path,
        vault: id,
        given,
    }
}

/// The pool whose dataset is mounted at the directory of the device vault's
/// file `path`, as the mount table at `mounts` says -- none where it is not
/// read, said in `journal`.
fn pool_on(path: &Path, mounts: &Path, journal: &mut dyn Journal) -> Option<String> {
    match atomos_mounts::table_at(mounts) {
        Ok(table) => path
            .parent()
            .and_then(|directory| pool_of(directory, &table)),
        Err(error) => {
            journal.say(
                Priority::Warning,
                &KEYRING_DEVICE_VAULT_GIVEN_UP_UNFINISHED,
                format_args!(
                    "the mount table {} was not read, and the record of the device vault given \
                     up names no pool: {}",
                    mounts.display(),
                    atomos_error::said(&error)
                ),
            );
            None
        }
    }
}

/// The pool whose dataset is mounted at `directory`, as the mount table
/// `mounts` says: the first part of the source of the mount seen there --
/// the last at that place -- where it is ZFS's.
fn pool_of(directory: &Path, mounts: &[atomos_mounts::Mount]) -> Option<String> {
    mounts
        .iter()
        .rev()
        .find(|mount| mount.point == directory)
        .filter(|mount| mount.kind == "zfs")
        .and_then(|mount| mount.source.to_str())
        .and_then(|source| source.split('/').next())
        .map(str::to_owned)
}

/// An administrator's give-up of the device vault, as it is recorded before
/// anything is changed.
#[derive(Debug)]
pub struct Act<'a> {
    /// The administrator the receiver admitted, by the name the image lists.
    pub administrator: &'a str,
    /// Their request, signed.
    pub signed: &'a Signed,
    /// The refusal given up, and the device vault's file.
    pub refused: (Kind, &'a Path),
    /// Where the signed request is kept.
    pub kept_at: &'a Path,
    /// The pool it is made anew on, where the mount table said.
    pub pool: Option<&'a str>,
    /// When.
    pub at: SystemTime,
}

impl Act<'_> {
    /// The record: who, by which key, which device vault by its id, when,
    /// and where the request is kept.
    #[must_use]
    pub fn recorded(&self) -> String {
        let (kind, path) = self.refused;
        let pool = self
            .pool
            .map_or_else(String::new, |pool| format!(" on the pool {pool}"));
        format!(
            "{} gives up the device vault {} at {}{pool}, refused at this start as {}, by a \
             request signed with the key {} at {}: what it kept is lost for good, and it is made \
             anew, empty. The signed request is kept at {}",
            self.administrator,
            self.signed.forfeit.vault,
            path.display(),
            kind.word(),
            self.signed.signer().fingerprint(),
            moment(self.at),
            self.kept_at.display()
        )
    }
}

/// `at`, at UTC, as RFC 3339 writes a moment to the second:
/// `2026-12-29T19:40:05Z`.
///
/// Its date is the vault's own day ([`Day`]), the calendar the program
/// links already, and its time the seconds of that day: the keyring keeps
/// no calendar crate of its own for one moment written (the coordinator's
/// word of 2026-12-31). A moment before 1970 is written as the epoch.
fn moment(at: SystemTime) -> String {
    let at = at.max(SystemTime::UNIX_EPOCH);
    let seconds = at
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |after| after.as_secs());
    let of_the_day = seconds % 86_400;
    format!(
        "{}T{:02}:{:02}:{:02}Z",
        Day::of(at),
        of_the_day / 3600,
        of_the_day % 3600 / 60,
        of_the_day % 60
    )
}

/// What an instance of [`GIVEN_UP_UNIT`] does with the connection the
/// receiver handed it, read from `request` and written to `answer`: the
/// request the receiver wrote -- what the administrator it admitted asked,
/// their name, and a give-up's signed request -- asked of the keyring at
/// `socket`, and what the keyring answered written back whole, a refusal as
/// its one `refused: ` line.
///
/// # Errors
///
/// Where the receiver's request could not be read, or the keyring could
/// not be reached or did not answer: said to the receiver first, as a
/// refusal, so that the administrator is told; a fault of the machine's,
/// which fails the unit.
pub fn carried(
    mut request: impl std::io::Read,
    mut answer: impl std::io::Write,
    socket: &Path,
) -> Result<(), std::io::Error> {
    let asked =
        given_up::taken(&mut request).and_then(|asked| ask(socket, asked.trim_end_matches('\n')));
    let said = match &asked {
        Ok(Ok(answered)) => format!("{answered}\n"),
        Ok(Err(refused)) => format!("refused: {}\n", refused.why),
        Err(error) => format!(
            "refused: the keyring at {} did not answer: {}\n",
            socket.display(),
            atomos_error::said(error)
        ),
    };
    answer.write_all(said.as_bytes())?;
    answer.flush()?;
    asked.map(|_| ())
}

/// Asks the keyring at `socket` `question` -- [`KEPT`], or a word of
/// [`RECORD_UNIT`]'s: what it answered, the word, or why not.
///
/// # Errors
///
/// Where the keyring could not be reached or did not answer -- said
/// nothing, or nothing within the time an asker waits (`ANSWERED_WITHIN`,
/// private); what it answered is [`Refused`] where it refused.
pub fn ask(socket: &Path, question: &str) -> Result<Result<String, Refused>, std::io::Error> {
    let mut stream = Uninterrupted::new(UnixStream::connect(socket)?, ANSWERED_WITHIN);
    stream.write_all(question.as_bytes())?;
    stream.write_all(b"\n")?;
    stream.get_ref().shutdown(Shutdown::Write)?;
    let mut answer = String::new();
    stream.take(LONGEST_ANSWER).read_to_string(&mut answer)?;
    let answer = answer.trim_end_matches('\n');
    Ok(match answer.strip_prefix("refused: ") {
        Some(why) => Err(Refused {
            why: why.to_owned(),
        }),
        // No word is no answer: never taken for a refusal, which the
        // gate ends declared with.
        None if answer.is_empty() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "the keyring said nothing",
            ));
        }
        None => Ok(answer.to_owned()),
    })
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::time::{Duration, SystemTime};

    use atomos_vault::administrator::PrivateKey;
    use atomos_vault::given_up::{Forfeit, Id, Kind};

    use super::{
        Act, CARRY, GIVEN_UP_UNIT, KEPT_UNIT, LOST, MAKE, RECORD_UNIT, REFUSED, SOCKET, moment,
        pool_of,
    };

    /// Verifies: D-20261225-0413-3. Technique: equivalence partitioning,
    /// each name the keyring and the units it is written into share. Oracle:
    /// `atomos_config::schema::vault`, which the modules write the units by,
    /// and `atomos_pools_model::datasets::things`, whose words the record's
    /// unit says.
    #[test]
    fn the_keyring_s_names_are_the_ones_its_units_are_written_with() {
        use atomos_config::schema::vault;
        assert_eq!(SOCKET, vault::DECIDED);
        assert_eq!(RECORD_UNIT, vault::RECORD_UNIT);
        assert_eq!(KEPT_UNIT, vault::KEPT_UNIT);
        assert_eq!(REFUSED, vault::DEVICE_VAULT_REFUSED);
        assert_eq!(crate::device_vault::MARKS, vault::KEPT);
        assert_eq!([MAKE, LOST], ["make", "lost"]);
        assert_eq!(GIVEN_UP_UNIT, vault::GIVEN_UP_UNIT);
        assert_eq!(CARRY, vault::CARRY);
        // The carrier's socket is in the directory the receiver sees.
        assert_eq!(
            Path::new(vault::GIVEN_UP_AT).parent(),
            Some(Path::new(atomos_config::schema::update::SOCKETS))
        );
    }

    /// Verifies: decision 0033 as amended 2026-12-28 and the coordinator's word of
    /// 2026-12-29, REQ-VAULT-350, REQ-VAULT-358. Technique: equivalence
    /// partitioning over the refusals a device vault is given up from, with
    /// a pool and without. Oracle: the coordinator's word -- the record names
    /// the signer's key id, the device vault's id and the time -- and the
    /// brief's: the device vault's file, its pool and the administrator.
    #[test]
    fn the_act_is_recorded_with_who_which_key_which_device_vault_and_when() {
        let key = PrivateKey::generate().expect("a key");
        let signed = Forfeit {
            machine: "gw".to_owned(),
            vault: Id::read("00112233445566778899aabbccddeeff").expect("an id"),
        }
        .signed(&key)
        .expect("signed");
        let fingerprint = key.public().expect("public").fingerprint();
        let file = PathBuf::from("/var/lib/atomos-keyring/vault/vault");
        let kept_at = file.with_file_name("forfeit-00112233445566778899aabbccddeeff");
        for (kind, pool, on) in [
            (Kind::Lost, Some("data"), " on the pool data"),
            (Kind::NotMade, None, ""),
        ] {
            let act = Act {
                administrator: "ada",
                signed: &signed,
                refused: (kind, &file),
                kept_at: &kept_at,
                pool,
                at: SystemTime::UNIX_EPOCH + Duration::from_secs(1_798_573_205),
            };
            assert_eq!(
                act.recorded(),
                format!(
                    "ada gives up the device vault 00112233445566778899aabbccddeeff at \
                     /var/lib/atomos-keyring/vault/vault{on}, refused at this start as {}, by a \
                     request signed with the key {fingerprint} at 2026-12-29T19:40:05Z: what it \
                     kept is lost for good, and it is made anew, empty. The signed request is \
                     kept at /var/lib/atomos-keyring/vault/forfeit-00112233445566778899aabbccddeeff",
                    kind.word()
                )
            );
        }
    }

    /// Verifies: decision 0033 as amended 2026-12-28, REQ-VAULT-358. Technique: boundary
    /// value analysis over moments: the epoch, the last second of a day, the
    /// first of the next. Oracle: RFC 3339 section 5.6, at UTC.
    #[test]
    fn a_moment_is_written_as_rfc_3339_has_it_at_utc() {
        let at = |seconds| moment(SystemTime::UNIX_EPOCH + Duration::from_secs(seconds));
        assert_eq!(at(0), "1970-01-01T00:00:00Z");
        assert_eq!(at(86_399), "1970-01-01T23:59:59Z");
        assert_eq!(at(86_400), "1970-01-02T00:00:00Z");
    }

    /// Verifies: decision 0033 as amended 2026-12-28, REQ-VAULT-350. Technique: equivalence
    /// partitioning over the mount table: the directory a ZFS dataset's, the
    /// same directory mounted over by another file system later, no mount
    /// there. Oracle: `proc_pid_mountinfo(5)`: the last mount at a place is
    /// the one seen, and a ZFS mount's source is its dataset, its pool first.
    #[test]
    fn the_pool_is_the_first_part_of_the_dataset_mounted_at_the_device_vault() {
        let table = atomos_mounts::read(
            b"70 1 0:50 / /var/lib/atomos-keyring/vault rw - zfs data/atomos-keyring rw\n\
              71 1 0:51 / /srv rw - zfs tank/srv rw\n",
        )
        .expect("a table");
        let directory = Path::new("/var/lib/atomos-keyring/vault");
        assert_eq!(pool_of(directory, &table).as_deref(), Some("data"));
        let covered = atomos_mounts::read(
            b"70 1 0:50 / /var/lib/atomos-keyring/vault rw - zfs data/atomos-keyring rw\n\
              72 70 0:52 / /var/lib/atomos-keyring/vault rw - tmpfs tmpfs rw\n",
        )
        .expect("a table");
        assert_eq!(pool_of(directory, &covered), None);
        assert_eq!(pool_of(Path::new("/nowhere"), &table), None);
    }
}

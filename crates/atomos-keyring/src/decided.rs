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
//! The first question of either places the device vault ([`placed`]): both
//! are ordered after the job of its mount, which ends once its dataset is
//! mounted or its pool's import failed, and the keyring opens it where it
//! is at that moment -- on its pool, or refused as not open, never in
//! memory in its place -- rather than as it starts, which waits for no
//! mount of the device vault (the coordinator's K3 of 2026-12-30;
//! D-20261230-0055).
//!
//! The answer is `made`, `kept`, `lost`, or `refused:` and why.

use std::io::Write as _;
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use atomos_cryptography::tls::Uninterrupted;
use atomos_event_loop::EventLoop;
use atomos_journal::message::keyring::KEYRING_DECIDING_ENDED;
use atomos_journal::notify::{Supervisor as _, Systemd};
use atomos_journal::{Journal, Priority, Said};
use atomos_serving::accepting::{Accepted, Accepting};
use atomos_syscall_process::bounded;
use atomos_vault::Vault;

use crate::credentials::Table;
use crate::device_vault::{Kept, Refusal, Status};
use crate::issue::{self, Issued, Unissued};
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

/// What the gate ends with where the keyring refused the device vault:
/// `atomos_config::schema::vault::DEVICE_VAULT_REFUSED`, 69, declared its
/// success -- the refusal is the machine's state, never the version's, and
/// what needs the device vault is not started by its condition on the
/// marks' directory ([`crate::device_vault::MARKS`]), there only where the
/// device vault is open.
pub const REFUSED: u8 = 69;

/// The longest question, its line's end with it: a word, read through the
/// one bounded read (`atomos_syscall_process::bounded`) and refused past it.
const LONGEST: u64 = 16;

/// How long a unit may take to ask: a word.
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
    /// The keyring's status as it stands, whose first part the start's
    /// word sets ([`Kept::status`]) and whose second the NetworkManager
    /// agent does.
    pub status: Arc<Mutex<Status>>,
    /// The entries of the vault, which the status counts.
    pub entries: usize,
    /// systemd, as the keyring's unit names it: told the status anew once
    /// the device vault is placed, made or refused (`vault:device_vault_kept`
    /// reads it).
    pub systemd: Systemd,
    /// What places the device vault at the first question of the start's
    /// two units.
    pub placing: Placing,
}

/// What the device vault is placed with, at the first question of
/// [`RECORD_UNIT`] or [`KEPT_UNIT`] -- each ordered after the job of the
/// device vault's mount, which ends once its dataset is mounted or its
/// pool's import failed (the coordinator's K3 of 2026-12-30): where its
/// directory is on its pool then, and what was issued as the keyring
/// started, kept in it or given from it ([`issue::kept_as_placed`]).
#[derive(Debug)]
pub struct Placing {
    /// The vault, which no name of the device vault may be in as well.
    pub vault: Arc<Vault>,
    /// The table, which names the router pair's members.
    pub table: Table,
    /// What is issued, which the watch issues again: held for the whole
    /// placement, so that what it issues meanwhile is kept by one of them.
    pub issued: Arc<RwLock<Issued>>,
    /// The members whose certificates were not issued as the keyring
    /// started.
    pub unissued: Vec<Unissued>,
    /// Whether a directory is on its pool:
    /// [`crate::device_vault::on_a_pool`], or a test's.
    pub pooled: fn(&Path) -> bool,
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
        Ok(word) => format!("{word}\n"),
        Err(why) => format!("refused: {}\n", atomos_error::said(&why)),
    };
    // A unit that left before the answer is told nothing.
    let _ = stream.write_all(answer.as_bytes());
}

atomos_error::error! {
    /// Why a unit's word of the device vault is refused.
    #[derive(Debug)]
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
    }
}

/// The answer to the unit on the other end of `stream`: the word it is
/// answered with, or why it is refused.
fn asked(
    stream: &mut Uninterrupted<UnixStream>,
    decider: &Decider,
    journal: &mut dyn Journal,
) -> Result<&'static str, Unanswered> {
    // The word read first, bounded, whoever asks: a refusal is then read
    // by the asker whole, never cut by a reset of what it sent unread; one
    // longer than a word is refused, never cut to one.
    let question = bounded::read_text(&mut *stream, LONGEST)
        .map_err(std::io::Error::from)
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
    if unit == RECORD_UNIT || unit == KEPT_UNIT {
        placed(&decider.placing, &decider.kept, journal);
    }
    let mut kept = decider.kept.lock().unwrap_or_else(PoisonError::into_inner);
    let answered = decided(&unit, question.trim_end_matches('\n'), &mut kept, journal);
    let status = kept.status(decider.entries);
    drop(kept);
    let mut standing = decider
        .status
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if let Some(whole) = standing.vault_says(status) {
        decider.systemd.clone().tell(&format!("STATUS={whole}"));
    }
    answered
}

/// Places the device vault `kept` by `placing`, where it is not placed yet
/// ([`Kept::placed`]): what was issued as the keyring started kept in it, or
/// given from it where it was not issued ([`issue::kept_as_placed`]) --
/// where it is refused or not told apart yet, what is then not kept or
/// given none is said, as a start that found it so said it; said in
/// `journal`. What is issued is held
/// first and throughout, as the watch holds it, so that a member's
/// certificate the watch issues again is kept by the one that comes
/// second.
pub fn placed(placing: &Placing, kept: &Mutex<Kept>, journal: &mut dyn Journal) {
    let mut issued = placing
        .issued
        .write()
        .unwrap_or_else(PoisonError::into_inner);
    let mut kept = kept.lock().unwrap_or_else(PoisonError::into_inner);
    if !kept.placed(placing.pooled, &placing.vault) {
        return;
    }
    let said = issue::kept_as_placed(&placing.table, &mut issued, &placing.unissued, &mut kept);
    drop(kept);
    drop(issued);
    for (priority, message, line) in said {
        journal.say(priority, message, line);
    }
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
                return Ok(KEPT);
            }
            // Refused for a cause of its own -- not on its pool, or its
            // file there and not opened --, which the gate says: never
            // taken for lost, so that the record's unit says nothing of
            // it as not there.
            match kept.refusal() {
                Some(refusal) if !matches!(refusal, Refusal::Lost { .. }) => {
                    Err(Unanswered::Refused(refusal.clone()))
                }
                _ => Ok(LOST),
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

/// Asks the keyring at `socket` `question` -- [`KEPT`], or a word of
/// [`RECORD_UNIT`]'s: what it answered, the word, or why not, read through
/// the one bounded read (`atomos_syscall_process::bounded`).
///
/// # Errors
///
/// Where the keyring could not be reached or did not answer -- said
/// nothing, or nothing within the time an asker waits (`ANSWERED_WITHIN`,
/// private), or an answer past 4096 bytes, which none is; what it answered
/// is [`Refused`] where it refused.
pub fn ask(socket: &Path, question: &str) -> Result<Result<String, Refused>, std::io::Error> {
    let mut stream = Uninterrupted::new(UnixStream::connect(socket)?, ANSWERED_WITHIN);
    stream.write_all(question.as_bytes())?;
    stream.write_all(b"\n")?;
    stream.get_ref().shutdown(Shutdown::Write)?;
    let answer = bounded::read_text(stream, 4096)?;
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
    use super::{KEPT_UNIT, LOST, MAKE, RECORD_UNIT, REFUSED, SOCKET};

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
    }
}

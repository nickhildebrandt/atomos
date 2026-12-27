// SPDX-License-Identifier: Apache-2.0

//! What the start says of a device vault whose file is not there as the
//! keyring starts (D-20261225-0413-3, decision 0033 as amended 2026-12-27):
//! made, where the start created its pool, or lost, where it did not.
//!
//! The keyring cannot tell the two apart itself: whether a pool was created
//! at this start is ZFS's to say, and the keyring neither links ZFS nor
//! holds a power of it. So two units of the keyring's, ordered after it, ask
//! here, each one word on a socket of its own ([`SOCKET`]), and are told
//! apart by the unit of the system's manager the asking process runs in,
//! named by its pidfd (`atomos-peer`, decision 0216) -- never by what it
//! says it is:
//!
//! - [`MADE_UNIT`] asks `make`. systemd starts it only where the boot's
//!   first import of the pool marked it created at this start
//!   (`ConditionPathExists=`, `atomos_pools_model::created_mark`): the
//!   device vault is made then, empty, once ([`Kept::make`]).
//! - [`KEPT_UNIT`], the device vault's gate, asks `kept`, after the other
//!   had its turn: answered `kept` where it is open, and refused where it is
//!   not -- a device vault still not there is lost from then on
//!   ([`Kept::decide`]), and said, once, at the error level, on the console
//!   and in the journal as the catalogue's `device-vault-refused`. What
//!   takes its keys from the device vault, or hands it something to keep,
//!   requires the gate: the SSH server among them is held, and everything
//!   else runs.
//!
//! The answer is `made`, `kept`, or `refused:` and why.

use std::io::{Read as _, Write as _};
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use atomos_cryptography::tls::Uninterrupted;
use atomos_journal::Priority;
use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::message::DEVICE_VAULT_REFUSED;
use atomos_journal::notify::{Supervisor as _, Systemd};

use crate::device_vault::{Kept, Refusal};
use crate::keep::Refused;

/// Where the start's two units ask.
pub const SOCKET: &str = "/run/atomos-keyring/device";

/// The unit that asks for the device vault to be made, started only where
/// its pool was created at this start.
pub const MADE_UNIT: &str = "atomos-device-vault-made.service";

/// The device vault's gate: what asks whether it is kept, and what every
/// unit that takes from it or keeps in it requires.
pub const KEPT_UNIT: &str = "atomos-device-vault-kept.service";

/// What [`MADE_UNIT`] asks.
pub const MAKE: &str = "make";

/// What [`KEPT_UNIT`] asks.
pub const KEPT: &str = "kept";

/// The field the refused device vault's file or directory is named in.
pub const FIELD_PLACE: FieldName = FieldName::new("ATOMOS_DEVICE_VAULT");

/// The field why it is refused is named in: `lost`, `unmade` or
/// `unpooled`.
pub const FIELD_REFUSAL: FieldName = FieldName::new("ATOMOS_REFUSAL");

/// What the two units end with where the keyring refused the device vault:
/// `atomos_config::schema::vault::DEVICE_VAULT_REFUSED`, 69, declared
/// their success -- the refusal is the machine's state, never the
/// version's, and what needs the device vault is not started by its
/// condition on the marks' directory ([`crate::device_vault::MARKS`]),
/// there only where the device vault is open.
pub const REFUSED: u8 = 69;

/// The longest question: a word.
const LONGEST: u64 = 16;

/// How long a unit may take to ask: a word.
const PATIENCE: Duration = Duration::from_secs(10);

/// How long a unit waits for the answer: a device vault made is a file
/// written and flushed, at the one start that makes it, which a slow disk
/// never cuts short -- within the minute the unit that asks is given
/// (`atomos-modules`' `MAKE_LIMIT`), so that it says the keyring did not
/// answer before systemd ends it.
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
}

/// Answers whoever connects to `listener` for as long as it is there, each
/// in turn, each read and write waiting no longer than `PATIENCE`. A
/// connection that could not be accepted is waited out and said as
/// [`atomos_journal::accepting`] has it.
pub fn serve(listener: &UnixListener, decider: &Decider) {
    #[expect(
        clippy::disallowed_methods,
        reason = "a failed accept's backoff (atomos_journal::accepting): the descriptor or the \
                  memory it wanted comes back when something is closed, which no event says"
    )]
    atomos_journal::accepting::serve(
        listener
            .incoming()
            .map(|stream| stream.map(|stream| Uninterrupted::new(stream, PATIENCE))),
        SOCKET,
        |mut stream| answer(&mut stream, decider),
        std::thread::sleep,
        |priority, line| crate::say(priority, line),
    );
}

/// What `stream` is answered.
fn answer(stream: &mut Uninterrupted<UnixStream>, decider: &Decider) {
    let answer = match asked(stream, decider) {
        Ok(word) => format!("{word}\n"),
        Err(why) => format!("refused: {}\n", atomos_error::said(&why)),
    };
    // A unit that left before the answer is told nothing.
    let _ = stream.write_all(answer.as_bytes());
}

/// Why a unit's question of the device vault is refused.
#[derive(Debug, thiserror::Error)]
enum Unanswered {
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
    /// The unit's question could not be read.
    #[error("{unit} asked nothing")]
    Unread {
        /// The unit that asked.
        unit: String,
        /// Why it could not be read.
        #[source]
        source: std::io::Error,
    },
    /// The device vault could not be made.
    #[error("the device vault is not made")]
    Unmade(#[source] crate::device_vault::Failure),
    /// The device vault is refused at this start: the refusal, as the
    /// keyring says it.
    #[error(transparent)]
    Refused(Refusal),
    /// The unit may not ask that.
    #[error("{unit} may not ask {question:?} of the device vault")]
    Unasked {
        /// The unit that asked.
        unit: String,
        /// What it asked.
        question: String,
    },
}

/// The answer to the unit on the other end of `stream`: the word it is
/// answered with, or why it is refused.
fn asked(
    stream: &mut Uninterrupted<UnixStream>,
    decider: &Decider,
) -> Result<&'static str, Unanswered> {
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
    let mut question = String::new();
    (&mut *stream)
        .take(LONGEST)
        .read_to_string(&mut question)
        .map_err(|source| Unanswered::Unread {
            unit: unit.clone(),
            source,
        })?;
    let mut kept = decider.kept.lock().unwrap_or_else(PoisonError::into_inner);
    let answered = decided(&unit, question.trim_end_matches('\n'), &mut kept);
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

/// What `unit` asking `question` of the device vault `kept` is answered:
/// what it is answered with, or why it is refused. Says what is done.
fn decided(unit: &str, question: &str, kept: &mut Kept) -> Result<&'static str, Unanswered> {
    match (unit, question) {
        (MADE_UNIT, MAKE) => match kept.make() {
            Ok(said) => {
                for (priority, line) in said {
                    crate::say(priority, line);
                }
                Ok("made")
            }
            Err(failure) => {
                crate::say(Priority::Error, atomos_error::said(&failure));
                Err(Unanswered::Unmade(failure))
            }
        },
        (KEPT_UNIT, KEPT) => match kept.decide() {
            Ok(()) => Ok(KEPT),
            Err((refusal, first)) => {
                if first {
                    refused(&refusal, atomos_journal::record);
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

/// Says that the device vault is refused, for `refusal`: on the console, by
/// the stream, and as the catalogue's [`DEVICE_VAULT_REFUSED`], handed to
/// `record` -- the entry a reader of the journal finds it by -- each at the error
/// level.
pub fn refused(refusal: &Refusal, record: impl FnOnce(&Entry<'_>)) {
    crate::say(Priority::Error, refusal);
    let (place, word) = match refusal {
        Refusal::Lost { path } => (path.display().to_string(), "lost"),
        Refusal::Unmade { path, .. } => (path.display().to_string(), "unmade"),
        Refusal::Unpooled { directory } => (directory.display().to_string(), "unpooled"),
    };
    let sentence = format!("{}{refusal}", crate::SAID_BY);
    let fields = [(FIELD_PLACE, place.as_str()), (FIELD_REFUSAL, word)];
    record(
        &Entry::new(Priority::Error, &sentence)
            .of(&DEVICE_VAULT_REFUSED)
            .with(&fields),
    );
}

/// Asks the keyring at `socket` `question`, [`MAKE`] or [`KEPT`]: what it
/// answered, the word, or why not.
///
/// # Errors
///
/// Where the keyring could not be reached or did not answer -- said
/// nothing, or nothing within the time an asker waits (`ANSWERED_WITHIN`,
/// private); what it answered is
/// [`Refused`] where it refused.
pub fn ask(socket: &Path, question: &str) -> Result<Result<String, Refused>, std::io::Error> {
    let mut stream = Uninterrupted::new(UnixStream::connect(socket)?, ANSWERED_WITHIN);
    stream.write_all(question.as_bytes())?;
    stream.write_all(b"\n")?;
    stream.get_ref().shutdown(Shutdown::Write)?;
    let mut answer = String::new();
    stream.take(4096).read_to_string(&mut answer)?;
    let answer = answer.trim_end_matches('\n');
    Ok(match answer.strip_prefix("refused: ") {
        Some(why) => Err(Refused {
            why: why.to_owned(),
        }),
        // No word is no answer: never taken for a refusal, which the
        // unit ends declared with.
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
    use std::path::PathBuf;

    use atomos_journal::Priority;
    use atomos_journal::message::DEVICE_VAULT_REFUSED;

    use super::{KEPT_UNIT, MADE_UNIT, REFUSED, SOCKET, refused};
    use crate::device_vault::Refusal;

    /// Verifies: D-20261225-0413-3. Technique: equivalence partitioning,
    /// each name the keyring and the units it is written into share. Oracle:
    /// `atomos_config::schema::vault`, which the modules write the units by.
    #[test]
    fn the_keyring_s_names_are_the_ones_its_units_are_written_with() {
        use atomos_config::schema::vault;
        assert_eq!(SOCKET, vault::DECIDED);
        assert_eq!(MADE_UNIT, vault::MADE_UNIT);
        assert_eq!(KEPT_UNIT, vault::KEPT_UNIT);
        assert_eq!(REFUSED, vault::DEVICE_VAULT_REFUSED);
        assert_eq!(crate::device_vault::MARKS, vault::KEPT);
    }

    /// Verifies: D-20261225-0413-3, REQ-VAULT-342, REQ-VAULT-344.
    /// Technique: equivalence partitioning over the three refusals. Oracle:
    /// specification (the catalogue's `device-vault-refused`, by its
    /// identifier and its fields, as decision 0256 has an entry of the
    /// catalogue found).
    #[test]
    fn a_refusal_is_said_as_the_catalogue_s_entry_with_its_place_and_its_kind() {
        let file = PathBuf::from("/var/lib/atomos-keyring/vault/vault");
        for (refusal, place, word) in [
            (
                Refusal::Lost { path: file.clone() },
                "/var/lib/atomos-keyring/vault/vault",
                "lost",
            ),
            (
                Refusal::Unmade {
                    path: file.clone(),
                    why: "no room".to_owned(),
                },
                "/var/lib/atomos-keyring/vault/vault",
                "unmade",
            ),
            (
                Refusal::Unpooled {
                    directory: PathBuf::from("/var/lib/atomos-keyring/vault"),
                },
                "/var/lib/atomos-keyring/vault",
                "unpooled",
            ),
        ] {
            let mut recorded = Vec::new();
            refused(&refusal, |entry| {
                recorded.push((
                    entry.priority,
                    entry.identity,
                    entry
                        .journal_fields()
                        .into_iter()
                        .map(|(name, value)| (name.to_owned(), value.into_owned()))
                        .collect::<Vec<_>>(),
                ));
            });
            let [(priority, identity, fields)] = recorded.as_slice() else {
                panic!("one entry: {recorded:?}");
            };
            assert_eq!(*priority, Priority::Error);
            assert_eq!(*identity, Some(&DEVICE_VAULT_REFUSED));
            let field = |name: &str| {
                fields
                    .iter()
                    .find(|(held, _)| held == name)
                    .map(|(_, value)| value.as_str())
            };
            assert_eq!(field("ATOMOS_DEVICE_VAULT"), Some(place));
            assert_eq!(field("ATOMOS_REFUSAL"), Some(word));
            assert_eq!(
                field("MESSAGE"),
                Some(format!("atomos-keyring: {refusal}").as_str())
            );
        }
    }
}

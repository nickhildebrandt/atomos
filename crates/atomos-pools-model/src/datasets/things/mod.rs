// SPDX-License-Identifier: Apache-2.0

//! A thing made in a dataset of a pool -- a file a program makes there,
//! not a dataset -- recorded in the pool's [`Record`] as `<dataset>#<thing>`
//! (the owner's D-20261225-0413-3; decision 0033 as amended 2026-12-27; the
//! coordinator's rulings of 2026-12-29): made once, by its own maker, and
//! never made again. The device vault is the first ([`VAULT`]); this is
//! the form for every later maker.
//!
//! - **Planned at the creation.** The pool is created with the thing
//!   planned in its record, in the same root property as its root
//!   ([`Record::with_planned`], the one writer of a planned entry), and in
//!   the pool's mark ([`super::BEGUN`]), which the creating transaction
//!   writes, so that no start finds the pool's record without it -- a
//!   creation cut before its root's record is finished from the mark
//!   ([`super::finished`]): an entry absent from a pool whose record is
//!   there is never taken for "not made yet" -- the record cannot tell
//!   what an earlier start made from what this one did.
//! - **Read and written by one act.** [`made_once`], the pools' program's
//!   act in a unit of its own, reads the entry and tells the thing's maker
//!   over its socket one of two words ([`Word`]): [`Word::Make`] where it is
//!   planned, and records it made once the maker answers that it made it
//!   or holds it; [`Word::Lost`] where the record holds it made or found,
//!   or has no entry of it. Where the record cannot be read, or the pool
//!   carries none, it says nothing: the maker takes silence for "not
//!   known", never for a loss, which is the grave statement and needs a
//!   witness.
//! - **The maker keeps its own wall.** It admits the two words from that
//!   one unit alone, by what the kernel says of the process, never by a
//!   word; neither gives, lists or opens anything; it never writes over a
//!   file that is there, and a word of a loss leaves one that is open
//!   open.
//!
//! So a start cut after the creation and before the making finds the entry
//! planned and the file not there: it is made then, once, and said; and one
//! cut after the making and before the record finds the file there and the
//! entry planned: the maker holds it and makes nothing, and it is recorded
//! made.

use std::io::Write as _;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use atomos_cryptography::tls::Uninterrupted;
use atomos_journal::Priority;
use atomos_journal::message::pools::THING_MAKER_NOT_ANSWERED;
use atomos_syscall_process::bounded;

use super::{PROPERTY, Record, Stage, Store, key_of_the_pool, written};
use crate::acts::Told;

pub mod founding;

/// The device vault's thing, in its dataset: the file the keyring makes
/// it in (`atomos_keyring::device_vault::FILE`).
pub const VAULT: &str = "vault";

/// Where the device vault's maker, the keyring, is told
/// (`atomos_keyring::decided::SOCKET`).
pub const SOCKET: &str = "/run/atomos-keyring/device";

/// The key of the thing `thing` made in the dataset `dataset`, as the
/// record holds it: `<dataset>#<thing>`.
#[must_use]
pub fn key(dataset: &str, thing: &str) -> String {
    format!("{dataset}#{thing}")
}

impl Record {
    /// The record with `key` -- a thing made in a dataset of the pool
    /// `pool`, `<dataset>#<thing>` -- planned: the one writer of a planned
    /// entry, which the pool's creation calls with [`Record::created`], so
    /// that the pool and its plan are written in one root property. None
    /// where `key` is no thing of the pool's, or the record holds it
    /// already.
    #[must_use]
    pub fn with_planned(mut self, pool: &str, key: &str) -> Option<Self> {
        let thing = key.contains('#') && key_of_the_pool(pool, key);
        if !thing || self.stage(key).is_some() {
            return None;
        }
        self.put(key, Stage::Planned);
        Some(self)
    }
}

/// What a thing's maker is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Word {
    /// The record holds it planned: make it, where it is not there.
    Make,
    /// The record holds it made or found, or has no entry of it: where it
    /// is not there, it is lost.
    Lost,
}

impl Word {
    /// The word, as the maker reads it.
    #[must_use]
    pub fn said(self) -> &'static str {
        match self {
            Self::Make => "make",
            Self::Lost => "lost",
        }
    }
}

/// What a thing's maker answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// It made it, now.
    Made,
    /// It holds it: it was there.
    Kept,
    /// It is not there, and lost.
    Lost,
    /// It refused, and why.
    Refused(String),
}

impl Answer {
    /// The answer `text` says, as the maker writes it: `made`, `kept`,
    /// `lost`, or `refused: ` and why; none for anything else.
    #[must_use]
    pub fn of(text: &str) -> Option<Self> {
        Some(match text.trim_end_matches('\n') {
            "made" => Self::Made,
            "kept" => Self::Kept,
            "lost" => Self::Lost,
            other => Self::Refused(other.strip_prefix("refused: ")?.to_owned()),
        })
    }
}

/// Who makes a thing: told a [`Word`] and answering, over its socket for
/// the pools' program; a test's own in memory.
pub trait Maker {
    /// Why it did not answer.
    type Error: std::error::Error;

    /// `word` told, and what it answered.
    ///
    /// # Errors
    ///
    /// Why it did not answer.
    fn told(&mut self, word: Word) -> Result<Answer, Self::Error>;
}

/// The keyring, the device vault's maker, told over its socket: one word,
/// one connection, each read and write bounded in time
/// (`atomos_cryptography::tls::Uninterrupted`).
#[derive(Debug)]
pub struct Keyring<'a> {
    /// Its socket.
    socket: &'a Path,
}

impl<'a> Keyring<'a> {
    /// The keyring answering at `socket` -- [`SOCKET`], or a test's.
    #[must_use]
    pub fn at(socket: &'a Path) -> Self {
        Self { socket }
    }
}

/// How long the keyring is waited for: a device vault made is a file
/// written and flushed, at the one start that makes it -- within the minute
/// the unit is given, so that it says the keyring did not answer before
/// systemd ends it.
const ANSWERED_WITHIN: Duration = Duration::from_secs(50);

/// The longest answer read, through the one bounded read
/// (`atomos_syscall_process::bounded`): a word, or a refusal and why. An
/// answer longer is refused, never cut.
const LONGEST: u64 = 4096;

/// Why the keyring did not answer.
#[derive(Debug, thiserror::Error)]
pub enum Unanswered {
    /// Its socket could not be reached, written or read in time.
    #[error("the keyring at {socket} was not reached")]
    Unreached {
        /// Its socket.
        socket: String,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// It said nothing, or nothing it says.
    #[error("the keyring answered {0:?}, which is no answer of its")]
    Unread(String),
}

impl Maker for Keyring<'_> {
    type Error = Unanswered;

    fn told(&mut self, word: Word) -> Result<Answer, Unanswered> {
        let unreached = |source| Unanswered::Unreached {
            socket: self.socket.display().to_string(),
            source,
        };
        let mut stream = Uninterrupted::new(
            UnixStream::connect(self.socket).map_err(unreached)?,
            ANSWERED_WITHIN,
        );
        stream
            .write_all(format!("{}\n", word.said()).as_bytes())
            .and_then(|()| stream.get_ref().shutdown(Shutdown::Write))
            .map_err(unreached)?;
        let answer = bounded::read_text(&mut stream, LONGEST)
            .map_err(std::io::Error::from)
            .map_err(unreached)?;
        Answer::of(&answer).ok_or(Unanswered::Unread(answer))
    }
}

/// What [`made_once`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Done {
    /// The record was not read, or the pool carries none: nothing told.
    Untold,
    /// The maker was told `0` and answered `1`.
    Told(Word, Answer),
}

/// The thing `key` of the pool `pool` made once, by `maker`, as the pool's
/// record in `store` says ([module documentation](self)): what was told,
/// each step said in `told` -- the act failed where the maker did not
/// answer, or the record could not be written after it made the thing.
pub fn made_once<S: Store, M: Maker>(
    store: &mut S,
    (pool, key): (&str, &str),
    maker: &mut M,
    told: &mut Told,
) -> Done {
    let Some(record) = read(store, (pool, key), told) else {
        return Done::Untold;
    };
    let word = match record.stage(key) {
        Some(Stage::Planned) => Word::Make,
        Some(Stage::Made | Stage::Found) | None => Word::Lost,
    };
    let answer = match maker.told(word) {
        Ok(answer) => answer,
        Err(why) => {
            told.fail(
                &THING_MAKER_NOT_ANSWERED,
                format!(
                    "{key} was not told {:?}: its maker did not answer ({}); nothing is \
                     recorded, and the maker takes it for not known",
                    word.said(),
                    atomos_error::said(&why)
                ),
            );
            return Done::Untold;
        }
    };
    match (word, &answer) {
        (Word::Make, Answer::Made | Answer::Kept) => recorded_made(store, (pool, key), told),
        (Word::Make, Answer::Refused(why)) => crate::journal::thing_not_made(
            told,
            format!(
                "{key} is planned and was not made: its maker refused ({why}); it stays planned"
            ),
        ),
        (Word::Lost, Answer::Lost) => crate::journal::thing_lost(
            told,
            Priority::Notice,
            format!(
                "{key} is recorded made, or never planned, and is not there: its maker holds it \
                 lost, and says so"
            ),
        ),
        // Made and there, or refused for a cause of the maker's own, which
        // the maker says.
        (Word::Lost, _) | (Word::Make, Answer::Lost) => {}
    }
    Done::Told(word, answer)
}

/// The record of the pool `pool` in `store`, where it can be read and is
/// there; none, said in `told` for the thing `key` -- whose maker is then
/// told nothing --, otherwise.
fn read<S: Store>(store: &S, (pool, key): (&str, &str), told: &mut Told) -> Option<Record> {
    let untold = "its maker is told nothing, and takes it for not known: nothing is made, and \
                  nothing is taken for lost";
    match store.recorded() {
        Err(why) => {
            crate::journal::record_not_read(
                told,
                format!(
                    "the record of the pool {pool}, which says {key}, was not read ({}): {untold}",
                    atomos_error::said(&why)
                ),
            );
            None
        }
        Ok(None) => {
            crate::journal::record_absent(
                told,
                format!(
                    "the pool {pool} carries no record ({PROPERTY}), which would say {key}: \
                     {untold}"
                ),
            );
            None
        }
        Ok(Some(text)) => match Record::read(pool, &text) {
            Ok(record) => Some(record),
            Err(why) => {
                crate::journal::record_not_read(
                    told,
                    format!("{}: {untold}", atomos_error::said(&why)),
                );
                None
            }
        },
    }
}

/// `key` recorded made in the record of the pool `pool`, read anew from
/// `store` before it is written, and said in `told`. Where it cannot be,
/// said and the act failed: the next start finds it planned and its thing
/// there, and records it then.
fn recorded_made<S: Store>(store: &mut S, (pool, key): (&str, &str), told: &mut Told) {
    let Some(mut record) = read(store, (pool, key), told) else {
        told.failing();
        return;
    };
    if record.stage(key) == Some(Stage::Planned) {
        record.put(key, Stage::Made);
        if !written(store, (pool, &record), told) {
            return;
        }
    }
    crate::journal::thing_made(
        told,
        format!("{key} is made, and recorded made: it is never made again"),
    );
}

#[cfg(test)]
mod tests;

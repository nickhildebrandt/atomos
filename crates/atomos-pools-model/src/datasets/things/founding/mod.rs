// SPDX-License-Identifier: Apache-2.0

//! A site's cluster founded once (the owner's D-20261225-0413-3; the
//! coordinator's note of 2026-12-27 13:35, coretech-r22 strand F find 3):
//! etcd's data on a member, k3s's dataset's thing [`ETCD`], recorded in its
//! pool's [`Record`] as every thing is ([`super`]) -- planned with the
//! dataset it lives in, recorded made once k3s's etcd is up -- so that a
//! member that founded or joined a cluster and finds its etcd's data gone
//! knows it lost them: it joins a member that answers, and founds nothing.
//! Only a member whose record holds the thing planned -- never founded,
//! never joined -- founds the cluster; one whose data are lost and whom no
//! member answers holds k3s, said, until a member with its data is back or
//! the cluster is restored.
//!
//! The maker here is k3s, which only its own unit reaches; and k3s's unit
//! asks, as its program `atomos-node cluster-join` decides how k3s joins
//! before it starts, from what it finds on the network. So the record's one
//! act answers it rather than telling it: [`answered`], the pools'
//! program's act `founding`, started for each connection to [`SOCKET`] and
//! handed the listening socket, takes each connection waiting, reads one
//! [`Question`] on it and answers one [`Answer`] -- the entry written by the
//! creation function's own unit at the maker's request (the brief of
//! madeonce, item 0), never by atomos-node, which links no ZFS:
//!
//! - [`Question::Found`], asked where k3s holds no etcd data: [`Answer::Never`]
//!   where the record holds the thing planned -- the cluster may be founded
//!   by its founder; [`Answer::Founded`] where it holds it made or found, or
//!   holds no entry of it -- a record that is there and lacks it cannot tell
//!   it never planned from planned before it was kept, and nothing but the
//!   creation of its dataset plans --: never founded again; and
//!   [`Answer::Unknown`] where the record cannot be read or the pool carries
//!   none, which founds nothing either: a founding is the one act that
//!   cannot be taken back, and needs the record's word.
//! - [`Question::Founded`], asked once k3s's etcd is up -- k3s's unit has
//!   started --: the entry recorded made where it is planned and etcd's
//!   member directory is there, [`Answer::Recorded`]; [`Answer::Unfounded`]
//!   where it is planned and the directory is not, recording nothing;
//!   [`Answer::Kept`] where it is made or found already, or has no entry,
//!   which only a creation writes.
//!
//! The word records nothing by itself: the act judges it by the fact it
//! names, etcd's member directory, which k3s alone makes as it founds or
//! joins. So the socket, root's, needs to tell no asker from another -- a
//! process that says `founded` before any founding is answered
//! [`Answer::Unfounded`], and never makes a member that has not founded
//! take itself for one that lost its data; and the act reads no other
//! process, running as the pools' other acts do, in a PID namespace of
//! its own.
//!
//! A start cut after k3s founded and before the record finds the entry
//! planned and etcd's data there: k3s starts from them, and the entry is
//! recorded made then; one cut after the record changes nothing.

use std::io::{Read as _, Write as _};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use atomos_cryptography::tls::Uninterrupted;
use atomos_journal::Priority;
use atomos_journal::message::pools::{THING_LOST, THING_MADE, THING_NOT_MADE};

use super::super::{Record, Stage, Store, written};
use crate::acts::Told;

/// etcd's data, the thing k3s makes in its dataset as it founds or joins a
/// cluster: its member's directory.
pub const ETCD: &str = "etcd";

/// Where k3s's unit asks the act: a socket of root's alone, systemd's
/// (`Accept=no`), which starts the act for a connection and hands it the
/// socket to take every one waiting from.
pub const SOCKET: &str = "/run/atomos-founding/socket";

/// What k3s's unit asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Question {
    /// Whether this member may found the cluster: asked where its etcd
    /// holds no data.
    Found,
    /// k3s's etcd is up: its data made.
    Founded,
}

impl Question {
    /// The word it is asked by.
    #[must_use]
    pub fn said(self) -> &'static str {
        match self {
            Self::Found => "found",
            Self::Founded => "founded",
        }
    }

    /// The question `text` asks, a line of its word; none for anything
    /// else.
    #[must_use]
    pub fn of(text: &str) -> Option<Self> {
        match text.strip_suffix('\n').unwrap_or(text) {
            "found" => Some(Self::Found),
            "founded" => Some(Self::Founded),
            _ => None,
        }
    }
}

/// What the act answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// The record holds etcd's data planned: never made, so the cluster
    /// may be founded here.
    Never,
    /// The record holds them made or found, or has no entry of them: made
    /// before, never founded again.
    Founded,
    /// Recorded made now.
    Recorded,
    /// Made or found before, or with no entry: nothing recorded.
    Kept,
    /// Told made, and etcd's member directory is not there: nothing
    /// recorded, the entry still planned.
    Unfounded,
    /// The record says nothing, and why: nothing is founded on it.
    Unknown(String),
}

impl Answer {
    /// The line it is answered with.
    #[must_use]
    pub fn said(&self) -> String {
        match self {
            Self::Never => "never".to_owned(),
            Self::Founded => "founded".to_owned(),
            Self::Recorded => "recorded".to_owned(),
            Self::Kept => "kept".to_owned(),
            Self::Unfounded => "unfounded".to_owned(),
            Self::Unknown(why) => format!("unknown: {why}"),
        }
    }

    /// The answer `text` says, as [`Answer::said`] writes it, a line; none
    /// for anything else.
    #[must_use]
    pub fn of(text: &str) -> Option<Self> {
        Some(match text.strip_suffix('\n').unwrap_or(text) {
            "never" => Self::Never,
            "founded" => Self::Founded,
            "recorded" => Self::Recorded,
            "kept" => Self::Kept,
            "unfounded" => Self::Unfounded,
            other => Self::Unknown(other.strip_prefix("unknown: ")?.to_owned()),
        })
    }
}

/// The thing `key` -- k3s's dataset's [`ETCD`] -- of the pool `pool`, as
/// its record in `store` answers `question` ([module documentation](self)),
/// what is done said in `told`: the act failed where the record could not
/// be written. `member` says whether etcd's member directory is there --
/// asked only of [`Question::Founded`] over a planned entry, the one
/// answer that writes: an error where it could not be told.
pub fn answered<S: Store>(
    store: &mut S,
    (pool, key): (&str, &str),
    question: Question,
    member: impl FnOnce() -> Result<bool, String>,
    told: &mut Told,
) -> Answer {
    let Some(record) = super::read(store, (pool, key), told) else {
        return Answer::Unknown(format!(
            "the record of the pool {pool} says nothing of {key}, as this start's journal says: \
             nothing is founded on it"
        ));
    };
    match (question, record.stage(key)) {
        (Question::Found, Some(Stage::Planned)) => Answer::Never,
        (Question::Found, stage) => {
            let recorded = match stage {
                Some(Stage::Found) => "recorded found",
                Some(_) => "recorded made",
                None => "in no entry of the record, which only the creation of its dataset writes",
            };
            told.say(
                Priority::Warning,
                &THING_LOST,
                format!(
                    "{key} is {recorded}, and k3s holds no etcd data: they are lost, and the \
                     cluster is never founded here again -- this member joins one that answers"
                ),
            );
            Answer::Founded
        }
        (Question::Founded, Some(Stage::Planned)) => match member() {
            Ok(true) => recorded(store, (pool, key), record, told),
            Ok(false) => {
                told.say(
                    Priority::Error,
                    &THING_NOT_MADE,
                    format!(
                        "{key} was told made, and etcd's member directory is not there: nothing \
                         is recorded, and the entry stays planned -- k3s founded or joined \
                         nothing, or its data are gone"
                    ),
                );
                Answer::Unfounded
            }
            Err(why) => Answer::Unknown(format!(
                "whether etcd's member directory is there was not told ({why}): {key} is not \
                 recorded made"
            )),
        },
        (Question::Founded, _) => Answer::Kept,
    }
}

/// `key` recorded made in `record` of the pool `pool`, written through
/// `store` and said in `told`; where it is not written, said and the act
/// failed: the next start finds it planned and etcd's data there, and
/// records it then.
fn recorded<S: Store>(
    store: &mut S,
    (pool, key): (&str, &str),
    mut record: Record,
    told: &mut Told,
) -> Answer {
    record.put(key, Stage::Made);
    if !written(store, (pool, &record), told) {
        return Answer::Unknown(format!("{key} was not recorded made: the journal says why"));
    }
    told.say(
        Priority::Info,
        &THING_MADE,
        format!("{key} is made, and recorded made: the cluster is never founded here again"),
    );
    Answer::Recorded
}

/// How long the act is waited for: a record read and, once, written --
/// within the start k3s's unit is given.
const ANSWERED_WITHIN: Duration = Duration::from_secs(30);

/// The longest answer read: a word, or why the record says nothing.
const LONGEST: u64 = 4096;

atomos_error::error! {
    /// Why the act did not answer.
    #[derive(Debug)]
    pub enum Unanswered {
        /// Its socket could not be reached, written or read in time.
        #[error("the record's act at {socket} was not reached")]
        Unreached {
            /// Its socket.
            socket: String,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// It said nothing, or nothing it says.
        #[error("the record's act answered {0:?}, which is no answer of its")]
        Unread(String),
    }
}

/// `question` asked of the act at `socket` -- [`SOCKET`], or a test's --
/// one line, one connection, each read and write bounded in time
/// (`atomos_cryptography::tls::Uninterrupted`): what it answered.
///
/// # Errors
///
/// [`Unanswered`] where it was not reached, or answered nothing it says.
pub fn asked(socket: &Path, question: Question) -> Result<Answer, Unanswered> {
    let unreached = |source| Unanswered::Unreached {
        socket: socket.display().to_string(),
        source,
    };
    let mut stream = Uninterrupted::new(
        UnixStream::connect(socket).map_err(unreached)?,
        ANSWERED_WITHIN,
    );
    stream
        .write_all(format!("{}\n", question.said()).as_bytes())
        .and_then(|()| stream.get_ref().shutdown(Shutdown::Write))
        .map_err(unreached)?;
    let mut answer = String::new();
    (&mut stream)
        .take(LONGEST)
        .read_to_string(&mut answer)
        .map_err(unreached)?;
    Answer::of(&answer).ok_or(Unanswered::Unread(answer))
}

/// The question read from `connection`, bounded: none where it asks none.
///
/// # Errors
///
/// Where it could not be read.
pub fn question(connection: impl std::io::Read) -> Result<Option<Question>, std::io::Error> {
    let mut text = String::new();
    connection.take(LONGEST).read_to_string(&mut text)?;
    Ok(Question::of(&text))
}

#[cfg(test)]
mod tests;

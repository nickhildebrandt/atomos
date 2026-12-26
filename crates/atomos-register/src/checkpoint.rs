// SPDX-License-Identifier: Apache-2.0

//! The register's checkpoint: the head of its log, a C2SP checkpoint in a
//! signed note (decision 0307) whose origin names the register and its
//! project, `atomos-register/<project>`. [`read`] is what a relying party
//! runs over a checkpoint anyone brings it, before any signature is
//! checked: strict, bounded, and written back as it was read.

use atomos_ledger::checkpoint::{self, Checkpoint};
use atomos_ledger::key::Verifier;
use atomos_ledger::note::{self, Note};

use crate::act::is_name;

/// The most bytes of a register's checkpoint a reader takes: its three
/// lines and the signatures of its writer and acceptors.
pub const LARGEST: usize = 64 * 1024;

/// What every register's origin begins with.
const PREFIX: &str = "atomos-register/";

/// The origin of the register of `project`.
#[must_use]
pub fn origin(project: &str) -> String {
    format!("{PREFIX}{project}")
}

/// A register's checkpoint, as read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    /// The project whose register it is.
    pub project: String,
    /// The note, with its signatures.
    pub note: Note,
    /// The checkpoint its text is.
    pub checkpoint: Checkpoint,
}

/// Why a register's checkpoint does not read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Longer than a register's checkpoint is.
    #[error("the checkpoint is {size} bytes, and a register's is at most {LARGEST}")]
    Large {
        /// Its size.
        size: usize,
    },
    /// Not a signed note.
    #[error("the checkpoint is not a signed note")]
    Note(#[source] note::Error),
    /// Not a checkpoint.
    #[error("the note is not a checkpoint")]
    Checkpoint(#[source] checkpoint::Error),
    /// Another log's.
    #[error("the checkpoint is of {origin:?}, which is no project's register")]
    Origin {
        /// Its origin.
        origin: String,
    },
}

/// The register's checkpoint `text` is, unverified.
///
/// # Errors
///
/// [`Error`] for more than [`LARGEST`] bytes, a text that is no signed
/// note, a note that is no checkpoint, and a checkpoint of another log
/// than a project's register.
pub fn read(text: &str) -> Result<Read, Error> {
    if text.len() > LARGEST {
        return Err(Error::Large { size: text.len() });
    }
    let note = note::read(text).map_err(Error::Note)?;
    let checkpoint = checkpoint::read(&note.text).map_err(Error::Checkpoint)?;
    let project = checkpoint
        .origin
        .strip_prefix(PREFIX)
        .filter(|project| is_name(project))
        .ok_or_else(|| Error::Origin {
            origin: checkpoint.origin.clone(),
        })?
        .to_owned();
    Ok(Read {
        project,
        note,
        checkpoint,
    })
}

/// The checkpoint of `project`'s register `text` is, signed by a key of
/// `trusted`.
///
/// # Errors
///
/// [`read`]'s, [`Error::Origin`] for another project's register, and
/// [`Error::Checkpoint`] where no trusted key signed it.
pub fn verified(text: &str, project: &str, trusted: &[Verifier]) -> Result<Checkpoint, Error> {
    let read = read(text)?;
    if read.project != project {
        return Err(Error::Origin {
            origin: read.checkpoint.origin,
        });
    }
    checkpoint::verified(text, &origin(project), trusted).map_err(Error::Checkpoint)
}

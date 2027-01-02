// SPDX-License-Identifier: Apache-2.0

//! The corpus gates' reading of the corpus the stage laid (decision 0254
//! section 8, REQ-PDF-247), written once for every gate that reads it: the
//! parse-level gate (`atomos-pdf-syntax`'s `tests/corpus.rs`) and the
//! interpretation gate (`atomos-pdf-interpret`'s). Each reads the files
//! [`Manifest::parse_gate`] chooses at its reach from the one store of the
//! pinned corpora `ATOMOS_CORPORA` names ([`Laid`], decision 0442), offline, and hands each file's
//! bytes to a reading of its own -- the syntax's, the interpreter's --
//! whose panics, overruns and counts are the gate's own ([`read_laid`]).
//!
//! What the store cannot give is sorted out here ([`Sorted`]) and judged
//! one way ([`Sorted::held`]): a file not laid fails the gate naming the
//! lay; a file laid that is not the manifest's fails it naming its place
//! to remove before the lay lays it again -- never a fetch, never a skip
//! -- but for a file of a server a `.link` names, a third party's that
//! may be gone ([`Manifest::linked`]), which the lay said it could not
//! have and the gate only says. Before each file is read its path is
//! named in a file of its own ([`Reading`]), so that an abort -- a stack
//! overflow, an allocation that fails -- which ends the process and the
//! output the test harness captured with it, leaves the file being read
//! named.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use atomos_corpora::laid::Laid;
use atomos_corpora::store::{self, LAY};
use atomos_syscall_process::replacement::{Attributes, Existing, replace};

use crate::manifest::{Entry, Manifest, Reach};

/// The file that names the corpus file a gate is reading, so that an
/// abort, which ends the process before the gate can say anything, leaves
/// the file it was reading named.
#[derive(Debug)]
pub struct Reading {
    /// Its path.
    path: PathBuf,
}

impl Reading {
    /// The file in `directory` of the gate that names itself `gate` --
    /// "parse-level gate" --, `<gate>-reading` with each space a hyphen.
    /// Its place is said as the workspace's tools say what they do
    /// (atomos-output, CONTRIBUTING section 6b): on the standard error
    /// itself, which a test harness does not capture -- it captures only
    /// what its tests print -- so that an abort cannot take the line back.
    #[must_use]
    pub fn said_in(directory: &Path, gate: &str) -> Self {
        let path = directory.join(format!("{}-reading", gate.replace(' ', "-")));
        atomos_output::Output::new(false).note(&format!(
            "{gate}: the corpus file being read is named in {}; after an abort it names the \
             file the gate was reading",
            path.display()
        ));
        Self { path }
    }

    /// Where it is.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// `path` named as the file being read, before it is read: the name
    /// replaced whole (CONTRIBUTING §5d rule 52), so that an abort the
    /// reading of the file before brings while it is named -- that file's
    /// thread, past its time, runs on -- leaves the one name or the other,
    /// never a part.
    ///
    /// # Errors
    ///
    /// [`store::Error::File`] where it cannot be written.
    pub fn now(&self, path: &str) -> Result<(), store::Error> {
        replace(
            &self.path,
            Attributes::masked(0o666),
            Existing::Replaced,
            |mut file| file.write_all(format!("{path}\n").as_bytes()),
        )
        .map_err(|source| store::Error::File {
            doing: "naming the file being read in",
            path: self.path.clone(),
            source,
        })
    }

    /// Every file read: nothing is being read. Where none was laid to be
    /// read, none was named either.
    ///
    /// # Errors
    ///
    /// [`store::Error::File`] where it is there and cannot be removed.
    pub fn ended(self) -> Result<(), store::Error> {
        match std::fs::remove_file(&self.path) {
            Err(source) if source.kind() != std::io::ErrorKind::NotFound => {
                Err(store::Error::File {
                    doing: "removing the name of the file being read in",
                    path: self.path,
                    source,
                })
            }
            _ => Ok(()),
        }
    }
}

/// What the laid store gave of the files a gate chose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sorted {
    /// How much of the corpus the gate reads.
    pub reach: Reach,
    /// How many files it chose.
    pub chosen: usize,
    /// How many were handed to its reading.
    pub read: usize,
    /// The files not laid, each with why: the lay's to mend.
    pub unlaid: Vec<String>,
    /// The files laid that cannot be read as the manifest pins them --
    /// other bytes in their place, or a place that cannot be read -- each
    /// with why.
    pub unread: Vec<String>,
    /// The files of a server a `.link` names that the lay could not have.
    pub unlinked: Vec<String>,
}

atomos_error::error! {
    /// Why the laid store fails a gate.
    #[derive(Debug)]
    pub enum Unheld {
        /// Files the gate reads are not laid.
        #[error(
            "{} of the {chosen} files the gate reads are not laid; lay them with `{lay}`: {}",
            unlaid.len(),
            unlaid.join("; ")
        )]
        Unlaid {
            /// How many files the gate chose.
            chosen: usize,
            /// The command that lays them.
            lay: String,
            /// Each file not laid, with why.
            unlaid: Vec<String>,
        },
        /// Files laid are not the manifest's.
        #[error(
            "files laid that cannot be read as the manifest pins them; remove each place named, \
             and `{lay}` lays them again: {}",
            unread.join("; ")
        )]
        Unread {
            /// The command that lays them again.
            lay: String,
            /// Each file, with why.
            unread: Vec<String>,
        },
    }
}

impl Sorted {
    /// The command that lays what the gate reads at its reach: the
    /// release tier's whole corpus by `--tier release`.
    #[must_use]
    pub fn lay(&self) -> String {
        match self.reach {
            Reach::Whole => format!("{LAY} --tier release"),
            Reach::Sample => LAY.to_owned(),
        }
    }

    /// The store's part of a gate's verdict: every file chosen laid as the
    /// manifest pins it, but a linked server's that the lay said it could
    /// not have.
    ///
    /// # Errors
    ///
    /// [`Unheld::Unlaid`] where a file is not laid, naming the lay;
    /// [`Unheld::Unread`] where one laid is not the manifest's, naming its
    /// place.
    pub fn held(&self) -> Result<(), Unheld> {
        if !self.unlaid.is_empty() {
            return Err(Unheld::Unlaid {
                chosen: self.chosen,
                lay: self.lay(),
                unlaid: self.unlaid.clone(),
            });
        }
        if !self.unread.is_empty() {
            return Err(Unheld::Unread {
                lay: self.lay(),
                unread: self.unread.clone(),
            });
        }
        Ok(())
    }
}

/// The files of `manifest` the corpus gates read at `reach`, each read from
/// `laid` -- held to the manifest's size and digest, fetching nothing --,
/// named by `reading` and handed to `read` with its entry; those the store
/// cannot give sorted out. `reading` is ended once every file was handed:
/// a run an abort ends leaves it naming the file.
///
/// # Errors
///
/// [`store::Error::File`] where `reading` cannot name a file or be ended.
pub fn read_laid<'m>(
    manifest: &'m Manifest,
    laid: &Laid,
    reach: Reach,
    reading: Reading,
    mut read: impl FnMut(&'m Entry, Vec<u8>),
) -> Result<Sorted, store::Error> {
    let files = manifest.parse_gate(reach);
    let mut sorted = Sorted {
        reach,
        chosen: files.len(),
        read: 0,
        unlaid: Vec::new(),
        unread: Vec::new(),
        unlinked: Vec::new(),
    };
    for entry in files {
        match laid.read(&entry.pinned()) {
            Ok(bytes) => {
                reading.now(&entry.path)?;
                read(entry, bytes);
                sorted.read += 1;
            }
            Err(store::Error::Unlaid { .. }) if manifest.linked(entry) => {
                sorted.unlinked.push(entry.path.clone());
            }
            Err(error @ store::Error::Unlaid { .. }) => {
                sorted.unlaid.push(atomos_error::said(&error));
            }
            Err(error) => sorted.unread.push(atomos_error::said(&error)),
        }
    }
    reading.ended()?;
    Ok(sorted)
}

// SPDX-License-Identifier: Apache-2.0

//! The service's own folder of journals, `<id>.journal` each: the one
//! place the service writes itself, in the person's state
//! (`$XDG_STATE_HOME/atomos/operations`). A journal is begun -- made
//! whole, on the disk with its name -- before the app is answered; its
//! job's helper is handed it open for appending, and nothing else of it.

use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use atomos_syscall::fs::OFlags;

/// What a journal's file is named with, after its work's id.
pub const SUFFIX: &str = ".journal";

/// The folder of journals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Journals {
    folder: PathBuf,
}

impl Journals {
    /// The journals in `folder`.
    #[must_use]
    pub const fn new(folder: PathBuf) -> Self {
        Self { folder }
    }

    /// The folder.
    #[must_use]
    pub fn folder(&self) -> &Path {
        &self.folder
    }

    /// The journal of work `id`.
    #[must_use]
    pub fn path(&self, id: &str) -> PathBuf {
        self.folder.join(format!("{id}{SUFFIX}"))
    }

    /// The ids of the journals there, in order: none where the folder is
    /// not there yet.
    ///
    /// # Errors
    ///
    /// What the system said of the folder.
    pub fn ids(&self) -> Result<Vec<String>, io::Error> {
        let items = match std::fs::read_dir(&self.folder) {
            Ok(items) => items,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error),
        };
        let mut ids = Vec::new();
        for item in items {
            if let Some(id) = item?
                .file_name()
                .to_str()
                .and_then(|name| name.strip_suffix(SUFFIX))
                .filter(|id| is_id(id))
            {
                ids.push(id.to_owned());
            }
        }
        ids.sort_unstable();
        Ok(ids)
    }

    /// The journal of work `id` begun with `bytes` (its first line and its
    /// first record, `Record::beginning`): the folder made where
    /// it is not, for the person alone, and the journal's data and name on
    /// the disk once this returns.
    ///
    /// # Errors
    ///
    /// What the system said; [`io::ErrorKind::AlreadyExists`] where a
    /// journal of that id is there.
    pub fn begin(&self, id: &str, bytes: &[u8]) -> Result<(), io::Error> {
        DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&self.folder)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.path(id))?;
        file.write_all(bytes)?;
        file.sync_data()?;
        File::open(&self.folder)?.sync_all()
    }

    /// `bytes` appended to work `id`'s journal, on the disk once this
    /// returns.
    ///
    /// # Errors
    ///
    /// What the system said.
    pub fn append(&self, id: &str, bytes: &[u8]) -> Result<(), io::Error> {
        let mut file = OpenOptions::new().append(true).open(self.path(id))?;
        file.write_all(bytes)?;
        file.sync_data()
    }

    /// Work `id`'s journal, open for its helper to append to.
    ///
    /// # Errors
    ///
    /// What the system said.
    pub fn opened(&self, id: &str) -> Result<File, io::Error> {
        OpenOptions::new()
            .read(true)
            .append(true)
            .custom_flags(OFlags::NOFOLLOW.bits().cast_signed())
            .open(self.path(id))
    }

    /// What work `id`'s journal holds.
    ///
    /// # Errors
    ///
    /// What the system said.
    pub fn read(&self, id: &str) -> Result<Vec<u8>, io::Error> {
        std::fs::read(self.path(id))
    }

    /// Work `id`'s journal cut to `length` bytes, on the disk once this
    /// returns.
    ///
    /// # Errors
    ///
    /// What the system said.
    pub fn truncate(&self, id: &str, length: u64) -> Result<(), io::Error> {
        let file = OpenOptions::new().write(true).open(self.path(id))?;
        file.set_len(length)?;
        file.sync_data()
    }

    /// Work `id`'s journal removed; one that is not there is as good as
    /// removed.
    ///
    /// # Errors
    ///
    /// What the system said.
    pub fn remove(&self, id: &str) -> Result<(), io::Error> {
        match std::fs::remove_file(self.path(id)) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            removed => removed,
        }
    }
}

/// Whether `id` is a work's: 16 lowercase hexadecimal digits.
#[must_use]
pub fn is_id(id: &str) -> bool {
    id.len() == 16
        && id
            .bytes()
            .all(|digit| matches!(digit, b'0'..=b'9' | b'a'..=b'f'))
}

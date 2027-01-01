// SPDX-License-Identifier: Apache-2.0

//! The directory a person's profiles are kept in
//! ([`crate::profile::DIRECTORY`], a kept place of decision 0094): one file
//! each, named by [`crate::profile::file_name`], its content replaced whole
//! so that a crash leaves the old profile or the new one,
//! readable by the reconciler alone, and listed in order with a file that
//! cannot be read said, never taken for another.

use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};

use atomos_syscall_process::replacement::{Attributes, Existing, replace};

use crate::profile::{self, LONGEST_FILE, MOST_PROFILES, Owner, Profile, file_name};

atomos_error::error! {
    /// Why the profiles' directory could not be read or written.
    #[derive(Debug)]
    pub enum Error {
        /// The directory or a file of it failed.
        #[error("the profiles' directory failed at {}", profile::file_said(path))]
        Io {
            /// What failed.
            path: PathBuf,
            /// How.
            #[source]
            source: io::Error,
        },
        /// The directory holds as many profiles as it may.
        #[error("the profiles' directory holds {MOST_PROFILES} profiles already")]
        Full,
    }
}

atomos_error::error! {
    /// Why a kept file holds no profile.
    #[derive(Debug)]
    pub enum Unread {
        /// The file could not be read.
        #[error("the profile's file could not be read")]
        File(#[source] io::Error),
        /// What it holds is no profile.
        #[error(transparent)]
        Profile(profile::Error),
    }
}

/// A profile's file, as a listing finds it.
#[derive(Debug)]
pub struct Kept {
    /// The file's name.
    pub file: String,
    /// The profile in it, or why it is none.
    pub profile: Result<Profile, Unread>,
}

/// The directory profiles are kept in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profiles {
    directory: PathBuf,
}

impl Profiles {
    /// The profiles kept in `directory`: [`crate::profile::DIRECTORY`], or a
    /// test's own.
    #[must_use]
    pub fn new(directory: &Path) -> Self {
        Self {
            directory: directory.to_owned(),
        }
    }

    /// Every profile kept, in the order of their files' names, each read
    /// or the reason it is not: a file that cannot be read is said, never
    /// taken for another. Files that are no profile's -- a dot file, a
    /// write's leftover -- are passed over, and no more than
    /// [`MOST_PROFILES`] are read.
    ///
    /// # Errors
    ///
    /// [`Error`] where the directory cannot be listed.
    pub fn list(&self) -> Result<Vec<Kept>, Error> {
        let mut names = self.names()?;
        names.truncate(MOST_PROFILES);
        Ok(names
            .into_iter()
            .map(|file| {
                let profile = self.read(&file);
                Kept { file, profile }
            })
            .collect())
    }

    /// `profile` kept: its file's content replaced whole
    /// ([`atomos_syscall_process::replacement::replace`]), so that a crash leaves the old
    /// profile or the new one, never part of either; readable by the
    /// reconciler alone.
    ///
    /// # Errors
    ///
    /// [`Error`] where the directory is full or the file cannot be
    /// written.
    pub fn save(&self, profile: &Profile) -> Result<(), Error> {
        let name = profile.file_name();
        let names = self.names()?;
        if names.len() >= MOST_PROFILES && !names.contains(&name) {
            return Err(Error::Full);
        }
        let path = self.directory.join(&name);
        replace(
            &path,
            Attributes::mode(0o600),
            Existing::Replaced,
            |mut file| file.write_all(profile.json().expose_secret()),
        )
        .map_err(|source| Error::Io { path, source })
    }

    /// The profile `owner` named `name` taken away; none is no failure.
    ///
    /// # Errors
    ///
    /// [`Error`] where the file is there and cannot be removed.
    pub fn remove(&self, owner: Owner, name: &str) -> Result<(), Error> {
        let path = self.directory.join(file_name(owner, name));
        match fs::remove_file(&path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(Error::Io {
                path,
                source: error,
            }),
            _ => Ok(()),
        }
    }

    /// The names of the profiles' files, sorted.
    fn names(&self) -> Result<Vec<String>, Error> {
        let failed = |source| Error::Io {
            path: self.directory.clone(),
            source,
        };
        let mut names = Vec::new();
        for entry in fs::read_dir(&self.directory).map_err(failed)? {
            let name = entry.map_err(failed)?.file_name();
            if let Some(name) = name.to_str()
                && !name.starts_with('.')
                && Path::new(name).extension().is_some_and(|end| end == "json")
            {
                names.push(name.to_owned());
            }
        }
        names.sort();
        Ok(names)
    }

    /// The profile in the file `name`.
    fn read(&self, name: &str) -> Result<Profile, Unread> {
        let path = self.directory.join(name);
        // Read into secret memory, wiped when it goes: the longest file and
        // one byte more, so that a longer one is refused for what it is.
        let longest =
            usize::try_from(LONGEST_FILE).map_or(usize::MAX, |longest| longest.saturating_add(1));
        let bytes = File::open(&path)
            .and_then(|file| atomos_secret::whole(&mut file.take(LONGEST_FILE + 1), longest))
            .map_err(Unread::File)?;
        profile::read(bytes.expose_secret()).map_err(Unread::Profile)
    }
}

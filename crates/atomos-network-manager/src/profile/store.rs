// SPDX-License-Identifier: Apache-2.0

//! The directory a person's profiles are kept in
//! ([`crate::profile::DIRECTORY`], a kept place of decision 0094): one file
//! each, named by [`crate::profile::file_name`], written whole and renamed
//! over its file so that a crash leaves the old profile or the new one,
//! readable by the reconciler alone, and listed in order with a file that
//! cannot be read said, never taken for another.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use crate::profile::{self, LONGEST_FILE, MOST_PROFILES, Owner, Profile, file_name};

/// Why the profiles' directory could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The directory or a file of it failed.
    #[error("the profiles' directory {path} failed")]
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

/// Why a kept file holds no profile.
#[derive(Debug, thiserror::Error)]
pub enum Unread {
    /// The file could not be read.
    #[error("the profile's file could not be read")]
    File(#[source] io::Error),
    /// What it holds is no profile.
    #[error(transparent)]
    Profile(profile::Error),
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

    /// `profile` kept: written whole beside its file and renamed over it,
    /// so that a crash leaves the old profile or the new one, never part of
    /// either; readable by the reconciler alone.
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
        let partial = self.directory.join(format!(".{name}.partial"));
        let failed = |path: &Path| {
            let path = path.to_owned();
            move |source| Error::Io { path, source }
        };
        // A partial file a crash left -- or anything else under its name,
        // a link included -- is taken away, never written through: the
        // file is made anew (`O_CREAT | O_EXCL`, which follows no symbolic
        // link), so its mode is the one given here and no other.
        match fs::remove_file(&partial) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                return Err(failed(&partial)(error));
            }
            _ => {}
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "a profile holds secrets: the daemon's alone at 0600"
        )]
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&partial)
            .map_err(failed(&partial))?;
        file.write_all(profile.json().expose_secret())
            .and_then(|()| file.sync_all())
            .map_err(failed(&partial))?;
        fs::rename(&partial, &path).map_err(failed(&path))?;
        File::open(&self.directory)
            .and_then(|directory| directory.sync_all())
            .map_err(failed(&self.directory))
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
        // Read into a box wiped when it goes, with room for the longest
        // file and one byte more, so that it never grows and leaves a copy
        // of a secret behind.
        let mut bytes = profile::buffer();
        let opened = File::open(&path).and_then(|file| {
            file.take(LONGEST_FILE + 1)
                .read_to_end(bytes.expose_secret_mut())
                .map(drop)
        });
        opened.map_err(Unread::File)?;
        profile::read(bytes.expose_secret()).map_err(Unread::Profile)
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `vocalis`: `src/application.ts`; ported to Rust, the recordings in the folder the
//! preferences choose and each directory made when it is needed.
//!
//! Where the Sound Recorder keeps its files: the recordings, in the folder
//! the preferences choose -- `Recordings` in the person's music directory
//! by default ([`crate::settings::recordings_folder`]) -- and their
//! waveforms' caches, in the user's cache directory under the app's
//! identifier (upstream's `RecordingsDir` and `CacheDir`,
//! `src/application.ts`, which kept the recordings in the app's own data
//! directory, out of the person's sight: its D2).
//!
//! Upstream made both directories once, at start-up, and ignored a
//! directory that existed as a dangling link, so that every recording then
//! failed (#164). Here the recordings directory is made as each recording
//! starts, and a failure is said; and as the list is first read, so that
//! its monitor watches what is put in it from the start (a failure is said
//! as the listing fails); the cache directory as each cache is written.

use std::path::{Path, PathBuf};

use crate::settings::SCHEMA;

/// The directories of a window's recordings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    /// The recordings.
    recordings: PathBuf,
    /// The waveforms' caches.
    cache: PathBuf,
}

impl Places {
    /// The recordings in `recordings`, their caches in
    /// `$XDG_CACHE_HOME/<id>`.
    #[must_use]
    pub fn of_user(recordings: PathBuf) -> Self {
        Self::new(recordings, glib::user_cache_dir().join(SCHEMA.word()))
    }

    /// The recordings in `recordings`, their caches in `cache`: a test's.
    #[must_use]
    pub fn new(recordings: PathBuf, cache: PathBuf) -> Self {
        Self { recordings, cache }
    }

    /// The recordings' directory.
    #[must_use]
    pub fn recordings(&self) -> &Path {
        &self.recordings
    }

    /// The caches' directory.
    #[must_use]
    pub fn cache(&self) -> &Path {
        &self.cache
    }

    /// The cache of the recording whose file is named `file`: its name
    /// with a suffix that no recording's name can make another's, since a
    /// file's name has no `/` and the cache's suffix is fixed. Recordings
    /// of one name in two folders share it, and the cache of one is held
    /// to the other's size and time and decoded again.
    #[must_use]
    pub fn cache_of(&self, file: &str) -> PathBuf {
        self.cache.join(format!("{file}.waveform"))
    }
}

/// The names of the files in `directory` that are text: none where it
/// cannot be read. Blocking: on a worker thread.
#[must_use]
pub fn files(directory: &Path) -> Vec<String> {
    std::fs::read_dir(directory)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect()
}

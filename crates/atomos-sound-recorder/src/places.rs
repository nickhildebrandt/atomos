// SPDX-License-Identifier: GPL-3.0-or-later

//! Where the Sound Recorder keeps its files: the recordings, in the user's
//! data directory under the app's identifier, and their waveforms' caches,
//! in the user's cache directory (upstream's `RecordingsDir` and
//! `CacheDir`, `src/application.ts`).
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
    /// The user's: `$XDG_DATA_HOME/<id>` and `$XDG_CACHE_HOME/<id>`.
    #[must_use]
    pub fn of_user() -> Self {
        Self::under(&glib::user_data_dir(), &glib::user_cache_dir())
    }

    /// Those under `data` and `cache`, each in a directory of the app's
    /// identifier: a test's.
    #[must_use]
    pub fn under(data: &Path, cache: &Path) -> Self {
        Self {
            recordings: data.join(SCHEMA),
            cache: cache.join(SCHEMA),
        }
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

    /// The cache of the recording named `name`: its name with a suffix
    /// that no recording's name can make another's, since a recording's
    /// name has no `/` and the cache's suffix is fixed.
    #[must_use]
    pub fn cache_of(&self, name: &str) -> PathBuf {
        self.cache.join(format!("{name}.waveform"))
    }
}

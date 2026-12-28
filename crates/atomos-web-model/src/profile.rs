// SPDX-License-Identifier: Apache-2.0

//! Where the model's files lie: one directory, the browser's own state
//! directory in its account (`atomos-apps/<person>/browser`, 0700 on the
//! person's encrypted dataset; browserdesign §8), a file of each format in
//! it under a name of its own.

use std::path::{Path, PathBuf};

/// The session's file.
pub const SESSION: &str = "session";

/// The history's log.
pub const HISTORY: &str = "history";

/// The bookmarks' file.
pub const BOOKMARKS: &str = "bookmarks";

/// The sites' settings.
pub const SITES: &str = "sites";

/// The downloads' list.
pub const DOWNLOADS: &str = "downloads";

/// The search engines.
pub const SEARCH_ENGINES: &str = "search-engines";

/// The directory the model's files lie in.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Profile(PathBuf);

impl Profile {
    /// The profile in `directory`.
    #[must_use]
    pub fn new(directory: &Path) -> Self {
        Self(directory.to_owned())
    }

    /// The directory.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.0
    }

    /// The session's file.
    #[must_use]
    pub fn session(&self) -> PathBuf {
        self.0.join(SESSION)
    }

    /// The history's log.
    #[must_use]
    pub fn history(&self) -> PathBuf {
        self.0.join(HISTORY)
    }

    /// The bookmarks' file.
    #[must_use]
    pub fn bookmarks(&self) -> PathBuf {
        self.0.join(BOOKMARKS)
    }

    /// The sites' settings.
    #[must_use]
    pub fn sites(&self) -> PathBuf {
        self.0.join(SITES)
    }

    /// The downloads' list.
    #[must_use]
    pub fn downloads(&self) -> PathBuf {
        self.0.join(DOWNLOADS)
    }

    /// The search engines.
    #[must_use]
    pub fn search_engines(&self) -> PathBuf {
        self.0.join(SEARCH_ENGINES)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::Profile;

    #[test]
    fn each_file_lies_under_its_own_name_in_the_directory() {
        let profile = Profile::new(Path::new("/state/browser"));
        assert_eq!(profile.directory(), Path::new("/state/browser"));
        assert_eq!(profile.session(), Path::new("/state/browser/session"));
        assert_eq!(profile.history(), Path::new("/state/browser/history"));
        assert_eq!(profile.bookmarks(), Path::new("/state/browser/bookmarks"));
        assert_eq!(profile.sites(), Path::new("/state/browser/sites"));
        assert_eq!(profile.downloads(), Path::new("/state/browser/downloads"));
        assert_eq!(
            profile.search_engines(),
            Path::new("/state/browser/search-engines")
        );
    }
}

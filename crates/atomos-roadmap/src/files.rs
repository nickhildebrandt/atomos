// SPDX-License-Identifier: Apache-2.0

//! The roadmap's pages read from a file system: for a reader that holds the
//! workspace's files on disk -- the manual's build, the tests of other
//! domains -- where the repository's rules read them from Git's tree.

use std::io;
use std::path::Path;

use crate::{DIRECTORY, DONE, DROPPED_OR_CHANGED, Roadmap, milestone_of};

/// The roadmap's pages, each its path from the workspace's root with its
/// text, as read from a workspace on disk ([`Files::read`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Files {
    /// Each page read, in the order of the directory's names.
    pages: Vec<(String, String)>,
}

/// A page of the roadmap that could not be read, or its directory.
#[derive(Debug, thiserror::Error)]
#[error("{path} could not be read")]
pub struct Unread {
    /// What could not be read, from the workspace's root.
    pub path: String,
    /// Why.
    #[source]
    pub source: io::Error,
}

impl Files {
    /// The roadmap's pages in its directory `directory` -- the workspace's
    /// [`DIRECTORY`], named whole by its reader, never climbed to from a
    /// crate's own: every milestone's page, the table of what was dropped
    /// or changed and the ledger of the shares done -- each file of the
    /// directory a [`Roadmap`] reads, in the order of their names, by its
    /// path from the workspace's root.
    ///
    /// # Errors
    ///
    /// [`Unread`]: the directory or one of those files could not be read,
    /// or is no UTF-8 (as [`io::ErrorKind::InvalidData`]).
    pub fn read(directory: &Path) -> Result<Self, Unread> {
        let unread = |path: String| move |source: io::Error| Unread { path, source };
        let itself = || DIRECTORY.trim_end_matches('/').to_owned();
        let mut names = Vec::new();
        for entry in std::fs::read_dir(directory).map_err(unread(itself()))? {
            let entry = entry.map_err(unread(itself()))?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let path = format!("{DIRECTORY}{name}");
            if milestone_of(&path).is_some() || path == DROPPED_OR_CHANGED || path == DONE {
                names.push((path, name));
            }
        }
        names.sort();
        let mut pages = Vec::with_capacity(names.len());
        for (path, name) in names {
            let text =
                std::fs::read_to_string(directory.join(&name)).map_err(unread(path.clone()))?;
            pages.push((path, text));
        }
        Ok(Self { pages })
    }

    /// The roadmap its pages make.
    #[must_use]
    pub fn roadmap(&self) -> Roadmap<'_> {
        Roadmap::new(
            self.pages
                .iter()
                .map(|(path, text)| (path.as_str(), text.as_str())),
        )
    }

    /// Each page read, its path from the workspace's root with its text.
    pub fn pages(&self) -> impl Iterator<Item = (&str, &str)> {
        self.pages
            .iter()
            .map(|(path, text)| (path.as_str(), text.as_str()))
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::os::unix::ffi::OsStrExt;

    use super::Files;

    /// Verifies: REQ-CI-6096. Technique: partition. Oracle: specification
    /// -- the pages a roadmap is read from, and nothing else of its
    /// directory.
    ///
    /// A workspace on disk with a milestone's page, the table, the ledger,
    /// the opening page, a file of no page's name and one whose name is no
    /// UTF-8: the three pages read, in the order of their names; a page
    /// that is no UTF-8 and a missing directory refused, each naming what
    /// could not be read.
    #[test]
    fn the_pages_are_read_from_the_workspace_s_directory() {
        let root = tempfile::tempdir().expect("a directory");
        let directory = root.path().join("docs/planning/roadmap");
        std::fs::create_dir_all(&directory).expect("the roadmap's directory");
        for (name, text) in [
            ("M2.md", "# M2 -- Two\n| M2.1 | a | 1 | s |\n"),
            ("dropped-or-changed.md", "# Dropped or changed\n"),
            ("done.tsv", "M2.1\t40\n"),
            ("README.md", "# Roadmap\n"),
            ("M2.md.orig", "| M2.9 | a | 1 | s |\n"),
        ] {
            std::fs::write(directory.join(name), text).expect("a page");
        }
        let unnamed = std::ffi::OsStr::from_bytes(b"M4\xff.md");
        std::fs::write(directory.join(unnamed), "| M4.1 | a | 1 | s |\n").expect("a file");
        let files = Files::read(&directory).expect("the pages");
        let paths: Vec<&str> = files.pages().map(|(path, _)| path).collect();
        assert_eq!(
            paths,
            [
                "docs/planning/roadmap/M2.md",
                "docs/planning/roadmap/done.tsv",
                "docs/planning/roadmap/dropped-or-changed.md",
            ]
        );
        assert_eq!(files.roadmap().milestones()["M2.1"].share, 40);

        std::fs::write(directory.join("M3.md"), [0xff_u8, 0xfe]).expect("a page");
        let unread = Files::read(&directory).expect_err("no UTF-8");
        assert_eq!(
            (unread.to_string(), unread.source.kind()),
            (
                "docs/planning/roadmap/M3.md could not be read".to_owned(),
                io::ErrorKind::InvalidData
            )
        );
        let unread = Files::read(&root.path().join("elsewhere")).expect_err("no directory");
        assert_eq!(
            (unread.to_string(), unread.source.kind()),
            (
                "docs/planning/roadmap could not be read".to_owned(),
                io::ErrorKind::NotFound
            )
        );
    }
}

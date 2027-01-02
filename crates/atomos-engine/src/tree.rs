// SPDX-License-Identifier: Apache-2.0

//! A directory a release lays beside `atomos` and a build lays into an
//! image whole: the atomos Manual's HTML ([`crate::manual`]) and the atomos
//! Desktop's programs and data ([`crate::desktop`]). Both are atomos's own,
//! built by the release step, and read here the one way: every file by its
//! path under the directory, links followed -- the Debian package lays each
//! directory out as a link to where it installs it -- and a name that begins
//! with a dot left, as no part of what a build lays: mdBook's `.nojekyll`,
//! for a website on GitHub's pages, and the mark a task leaves where it
//! built (decision 0070).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Why a directory could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Unread {
    /// A directory or a file of it could not be read.
    #[error("reading {}", path.display())]
    Io {
        /// What could not be read.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// Something in it that is neither a file nor a directory, or a name
    /// that is not UTF-8: the release step makes neither.
    #[error("{} is no file a release lays out: it makes files and directories with UTF-8 names alone", path.display())]
    Foreign {
        /// What it is.
        path: PathBuf,
    },
}

/// Every file under `directory`, by its path relative to it, in path order,
/// dot files left out (a site's `.nojekyll`).
///
/// # Errors
///
/// [`Unread`]: what could not be read, or what is no file a release lays
/// out.
pub(crate) fn read(directory: &Path) -> Result<BTreeMap<String, Vec<u8>>, Unread> {
    walked(directory, false)
}

/// [`read`] with the dot files kept: for a tree each file of which is its
/// program's, a dot file among them -- the Shell's completion of its `.`
/// command, `completions/..fish` (`crate::places`).
///
/// # Errors
///
/// As [`read`].
pub(crate) fn whole(directory: &Path) -> Result<BTreeMap<String, Vec<u8>>, Unread> {
    walked(directory, true)
}

/// Every file under `directory`, by its path relative to it, in path order;
/// a name that begins with a dot among them when `dots`.
fn walked(directory: &Path, dots: bool) -> Result<BTreeMap<String, Vec<u8>>, Unread> {
    let mut files = BTreeMap::new();
    let mut pending = vec![(String::new(), directory.to_owned())];
    while let Some((prefix, at)) = pending.pop() {
        let unread = |source| Unread::Io {
            path: at.clone(),
            source,
        };
        for entry in std::fs::read_dir(&at).map_err(unread)? {
            let path = entry.map_err(unread)?.path();
            let foreign = || Unread::Foreign { path: path.clone() };
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(foreign)?;
            if !dots && name.starts_with('.') {
                continue;
            }
            let relative = format!("{prefix}{name}");
            let kind = std::fs::metadata(&path).map_err(|source| Unread::Io {
                path: path.clone(),
                source,
            })?;
            if kind.is_dir() {
                pending.push((format!("{relative}/"), path));
            } else if kind.is_file() {
                let contents = std::fs::read(&path).map_err(|source| Unread::Io {
                    path: path.clone(),
                    source,
                })?;
                files.insert(relative, contents);
            } else {
                return Err(foreign());
            }
        }
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    //! A tree read as a release lays it out: links followed, dot files left,
    //! and what no release makes refused.

    use super::{Unread, read, whole};

    #[test]
    fn a_tree_is_its_files_by_path_with_links_followed_and_dot_files_left() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        std::fs::create_dir_all(at.join("a/b")).expect("made");
        std::fs::write(at.join("a/b/c"), "c").expect("written");
        std::fs::write(at.join("top"), "top").expect("written");
        std::fs::write(at.join(".nojekyll"), "").expect("written");
        std::os::unix::fs::symlink("top", at.join("linked")).expect("linked");
        let files = read(at).expect("read");
        assert_eq!(
            files.keys().map(String::as_str).collect::<Vec<_>>(),
            ["a/b/c", "linked", "top"]
        );
        assert_eq!(files.get("linked"), files.get("top"));
        assert_eq!(files.get("a/b/c").map(Vec::as_slice), Some(&b"c"[..]));
        // Read whole, the dot file is one of them.
        assert_eq!(
            whole(at)
                .expect("read whole")
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            [".nojekyll", "a/b/c", "linked", "top"]
        );
    }

    #[test]
    fn what_cannot_be_read_or_no_release_makes_is_refused() {
        // The kit's directory (§5d rule 31), whose path is short wherever it
        // lies: a socket is bound in it by its path.
        let directory = atomos_testkit::shallow::directory("tree").expect("a directory");
        let at = directory.path();
        let missing = read(&at.join("nowhere")).expect_err("missing");
        assert!(matches!(missing, Unread::Io { .. }), "{missing:?}");
        assert!(
            atomos_error::said(&missing).starts_with("reading "),
            "{}",
            atomos_error::said(&missing)
        );

        // A link that leads nowhere cannot be read.
        std::os::unix::fs::symlink("nowhere", at.join("dangling")).expect("linked");
        let dangling = read(at).expect_err("dangling");
        assert!(matches!(dangling, Unread::Io { .. }), "{dangling:?}");
        std::fs::remove_file(at.join("dangling")).expect("removed");

        // A file that cannot be read is said as what could not be read: the
        // kernel's memory of this process, a file to `stat`, read at an
        // address nothing is mapped at.
        std::os::unix::fs::symlink("/proc/self/mem", at.join("unread")).expect("linked");
        let unread = read(at).expect_err("unread");
        assert!(
            matches!(&unread, Unread::Io { path, .. } if path.ends_with("unread")),
            "{unread:?}"
        );
        std::fs::remove_file(at.join("unread")).expect("removed");

        // A socket is no file a release makes, nor a name that is not UTF-8.
        let socket = at.join("socket");
        let listening = std::os::unix::net::UnixListener::bind(&socket).expect("a socket");
        let foreign = read(at).expect_err("foreign");
        assert!(matches!(foreign, Unread::Foreign { .. }), "{foreign:?}");
        assert!(
            foreign
                .to_string()
                .contains("is no file a release lays out"),
            "{}",
            atomos_error::said(&foreign)
        );
        drop(listening);
        std::fs::remove_file(&socket).expect("removed");
        let unnamed =
            at.join(<std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(b"\xff"));
        std::fs::write(&unnamed, "").expect("written");
        let foreign = read(at).expect_err("foreign");
        assert!(matches!(foreign, Unread::Foreign { .. }), "{foreign:?}");
    }
}

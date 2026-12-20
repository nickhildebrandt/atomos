// SPDX-License-Identifier: Apache-2.0

//! The atomos Manual, laid into the image of a machine with a desktop
//! session (Q-465, M12.16): the HTML the release built with its offline
//! search, at `atomos_config::schema::desktop::MANUAL`, where every app's
//! Help opens its page in the browser.
//!
//! The manual is atomos's own, as its programs are, and reaches an image as
//! they do: the command line reads it from beside itself -- the Debian
//! package lays it there -- or from where it is told, and hands it to the
//! build, which writes it once the steps have run. No module builds it, as
//! none compiles a program: the task runner that renders it never ships
//! (decision 0070).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_config::schema::Config;
use atomos_config::schema::desktop::{MANUAL, pages};
use atomos_modulekit::rootfs::{Owner, Rootfs};

use crate::build::Error;

/// The manual's HTML, read: each file by its path under the manual's
/// directory, in path order.
#[derive(Clone, PartialEq, Eq)]
pub struct Manual {
    files: BTreeMap<String, Vec<u8>>,
}

impl std::fmt::Debug for Manual {
    /// By how much it is, which is what a person reading it wants.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "Manual({} files, {} bytes)",
            self.files.len(),
            self.files.values().map(Vec::len).sum::<usize>()
        )
    }
}

/// Why the manual could not be read.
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
    /// that is not UTF-8: a build of the manual makes neither.
    #[error("{} is no file of the manual's: a build of it makes files and directories with UTF-8 names alone", path.display())]
    Foreign {
        /// What it is.
        path: PathBuf,
    },
    /// A page every app's Help opens, missing: the manual is not this
    /// atomos's, or not whole.
    #[error("{} has no {page}, a page of its desktop part: it is no manual this atomos built", directory.display())]
    Unpaged {
        /// The manual's directory.
        directory: PathBuf,
        /// The page.
        page: String,
    },
}

impl Manual {
    /// The manual's HTML in `directory`, as its build laid it out: every
    /// file, by its path under it -- links followed, as the package lays the
    /// directory out as one -- and each page of its desktop part there. A
    /// name that begins with a dot is none of what a reader loads, and is
    /// left: mdBook's `.nojekyll`, for a website on GitHub's pages, and the
    /// mark the task leaves where it built (decision 0070).
    ///
    /// # Errors
    ///
    /// [`Unread`]: what could not be read, what is no file of a manual's,
    /// or the first page of the desktop part that is not there.
    pub fn read(directory: &Path) -> Result<Self, Unread> {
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
                if name.starts_with('.') {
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
        if let Some(page) = pages().into_iter().find(|page| !files.contains_key(page)) {
            return Err(Unread::Unpaged {
                directory: directory.to_owned(),
                page,
            });
        }
        Ok(Self { files })
    }
}

/// The manual written at [`MANUAL`], for a machine with a desktop session:
/// every file everyone's to read, every directory everyone's to enter, all
/// root's. Nothing for a machine without one; a manual handed for the one
/// and missing for the other is the caller's mistake, said.
pub(crate) fn written(
    config: &Config,
    rootfs: &mut Rootfs,
    manual: Option<&Manual>,
) -> Result<(), Error> {
    let manual = match (config.desktop.is_some(), manual) {
        (true, Some(manual)) => manual,
        (false, None) => return Ok(()),
        (desktop, _) => return Err(Error::Manual(desktop)),
    };
    let laid = |error| Error::ManualLaid(Box::new(error));
    rootfs.directory(MANUAL, 0o755, Owner::ROOT).map_err(laid)?;
    for (relative, contents) in &manual.files {
        rootfs
            .write(&format!("{MANUAL}/{relative}"), contents, 0o644)
            .map_err(laid)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    //! The manual, read as its build laid it out, and laid into the image of
    //! a machine with a desktop session.

    use std::path::Path;

    use atomos_config::schema::desktop::{MANUAL, pages};
    use atomos_modulekit::rootfs::{Content, Rootfs};

    use super::{Manual, Unread, written};
    use crate::build::Error;

    /// A person, and a desktop session for her.
    const DESKTOP: &str = "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\n\
                           desktop:\n  users: [ada]\n";

    /// A manual laid out as its build lays it: the desktop part's pages, an
    /// index, a search index and a stylesheet in a directory of its own.
    fn laid(at: &Path) {
        for page in pages() {
            let file = at.join(&page);
            std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
            std::fs::write(file, format!("<p>{page}</p>")).expect("written");
        }
        std::fs::write(at.join("index.html"), "<p>index</p>").expect("written");
        std::fs::write(at.join("searchindex-1.js"), "x").expect("written");
        std::fs::create_dir_all(at.join("css")).expect("made");
        std::fs::write(at.join("css/general.css"), "p {}").expect("written");
        // What a build leaves beside the pages, which no reader loads.
        std::fs::write(at.join(".nojekyll"), "").expect("written");
        std::fs::write(at.join(".atomos-manual-build"), "Built by").expect("written");
    }

    #[test]
    fn a_desktop_session_s_image_carries_the_manual_whole() {
        let directory = tempfile::tempdir().expect("a directory");
        laid(directory.path());
        let manual = Manual::read(directory.path()).expect("read");
        assert_eq!(
            format!("{manual:?}"),
            format!(
                "Manual({} files, {} bytes)",
                pages().len() + 3,
                pages().iter().map(|page| page.len() + 7).sum::<usize>() + 12 + 1 + 4
            )
        );
        let config =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", DESKTOP).expect("assembles");
        let mut rootfs = Rootfs::new();
        written(&config, &mut rootfs, Some(&manual)).expect("written");
        let entry = |path: &str| rootfs.entries().get(&path[1..]).cloned().expect(path);
        assert!(matches!(entry(MANUAL).content, Content::Directory));
        assert_eq!(entry(MANUAL).mode, 0o755);
        assert_eq!(entry(&format!("{MANUAL}/css")).mode, 0o755);
        let page = format!("{MANUAL}/{}", pages()[0]);
        assert_eq!(entry(&page).mode, 0o644);
        assert_eq!(
            rootfs.read(&page),
            Some(format!("<p>{}</p>", pages()[0]).as_bytes())
        );
        assert_eq!(
            rootfs.read(&format!("{MANUAL}/css/general.css")),
            Some(&b"p {}"[..])
        );

        // A machine without one carries nothing of it.
        let bare =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("assembles");
        let mut rootfs = Rootfs::new();
        written(&bare, &mut rootfs, None).expect("nothing");
        assert!(rootfs.entries().is_empty());

        // The one handed for the other is said.
        let handed = written(&bare, &mut Rootfs::new(), Some(&manual)).expect_err("handed");
        assert!(matches!(handed, Error::Manual(false)), "{handed:?}");
        assert_eq!(
            handed.to_string(),
            "the configuration has no desktop session, and the build was handed the atomos \
             Manual for it"
        );
        let missing = written(&config, &mut Rootfs::new(), None).expect_err("none handed");
        assert!(matches!(missing, Error::Manual(true)), "{missing:?}");
        assert_eq!(
            missing.to_string(),
            "the configuration has a desktop session, and the build was handed no atomos Manual \
             for it"
        );

        // Where it goes is held by something else: said.
        let mut rootfs = Rootfs::new();
        rootfs.write(MANUAL, b"a file", 0o644).expect("a file");
        let refused = written(&config, &mut rootfs, Some(&manual)).expect_err("occupied");
        assert!(matches!(refused, Error::ManualLaid(_)), "{refused:?}");
        assert!(
            refused.to_string().contains("the atomos Manual"),
            "{}",
            atomos_journal::said(&refused)
        );
        let mut rootfs = Rootfs::new();
        rootfs
            .write(&format!("{MANUAL}/css"), b"a file", 0o644)
            .expect("a file");
        let refused = written(&config, &mut rootfs, Some(&manual)).expect_err("occupied");
        assert!(matches!(refused, Error::ManualLaid(_)), "{refused:?}");
    }

    #[test]
    fn a_manual_without_its_desktop_pages_or_with_what_no_build_makes_is_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        let missing = Manual::read(&directory.path().join("nowhere")).expect_err("missing");
        assert!(matches!(missing, Unread::Io { .. }), "{missing:?}");
        let said = atomos_journal::said(&missing);
        assert!(said.starts_with("reading "), "{said}");

        laid(directory.path());
        let page = pages().pop().expect("a page");
        std::fs::remove_file(directory.path().join(&page)).expect("removed");
        let unpaged = Manual::read(directory.path()).expect_err("unpaged");
        let said = atomos_journal::said(&unpaged);
        assert!(
            said.ends_with(&format!(
                "has no {page}, a page of its desktop part: it is no manual this atomos built"
            )),
            "{said}"
        );
        std::fs::write(directory.path().join(&page), "<p>back</p>").expect("written");

        // A link is followed, as the package's directory is one; one that
        // leads nowhere is what cannot be read.
        std::os::unix::fs::symlink("nowhere", directory.path().join("dangling")).expect("linked");
        let dangling = Manual::read(directory.path()).expect_err("dangling");
        assert!(matches!(dangling, Unread::Io { .. }), "{dangling:?}");
        std::fs::remove_file(directory.path().join("dangling")).expect("removed");
        std::os::unix::fs::symlink("index.html", directory.path().join("linked.html"))
            .expect("linked");
        let manual = Manual::read(directory.path()).expect("read through a link");
        assert_eq!(
            manual.files.get("linked.html"),
            manual.files.get("index.html")
        );

        // A file that cannot be read is said as what could not be read:
        // the kernel's memory of this process, a file to `stat`, read at an
        // address nothing is mapped at.
        std::os::unix::fs::symlink("/proc/self/mem", directory.path().join("unread.html"))
            .expect("linked");
        let unread = Manual::read(directory.path()).expect_err("unread");
        assert!(
            matches!(&unread, Unread::Io { path, .. } if path.ends_with("unread.html")),
            "{unread:?}"
        );
        std::fs::remove_file(directory.path().join("unread.html")).expect("removed");

        // A socket is no file a build makes, nor a name that is not UTF-8.
        let socket = directory.path().join("socket");
        let listening = std::os::unix::net::UnixListener::bind(&socket).expect("a socket");
        let foreign = Manual::read(directory.path()).expect_err("foreign");
        assert!(matches!(foreign, Unread::Foreign { .. }), "{foreign:?}");
        let said = atomos_journal::said(&foreign);
        assert!(said.contains("no file of the manual's"), "{said}");
        drop(listening);
        std::fs::remove_file(&socket).expect("removed");
        let unnamed = directory
            .path()
            .join(<std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(b"\xff"));
        std::fs::write(&unnamed, "").expect("written");
        let foreign = Manual::read(directory.path()).expect_err("foreign");
        assert!(matches!(foreign, Unread::Foreign { .. }), "{foreign:?}");
    }
}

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

atomos_error::error! {
    /// Why the manual could not be read.
    #[derive(Debug)]
    pub enum Unread {
        /// The directory could not be read as a release lays it out.
        #[error(transparent)]
        Tree(#[from] crate::tree::Unread),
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
}

impl Manual {
    /// The manual's HTML in `directory`, as its build laid it out
    /// (`tree::read`), and each page of its desktop part there.
    ///
    /// # Errors
    ///
    /// [`Unread`]: what could not be read, what is no file a release lays
    /// out, or the first page of the desktop part that is not there.
    pub fn read(directory: &Path) -> Result<Self, Unread> {
        let files = crate::tree::read(directory)?;
        if let Some(page) = pages().into_iter().find(|page| !files.contains_key(page)) {
            return Err(Unread::Unpaged {
                directory: directory.to_owned(),
                page,
            });
        }
        Ok(Self { files })
    }

    /// Each of its files, by its path under the manual's directory, in path
    /// order: what the record names as laid (roadmap M4.102).
    pub(crate) fn files(&self) -> impl Iterator<Item = &str> {
        self.files.keys().map(String::as_str)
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
    let manual = match (config.has_a_desktop(), manual) {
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
pub(crate) mod tests {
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
    pub(crate) fn laid(at: &Path) {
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
            atomos_error::said(&refused)
        );
        let mut rootfs = Rootfs::new();
        rootfs
            .write(&format!("{MANUAL}/css"), b"a file", 0o644)
            .expect("a file");
        let refused = written(&config, &mut rootfs, Some(&manual)).expect_err("occupied");
        assert!(matches!(refused, Error::ManualLaid(_)), "{refused:?}");
    }

    #[test]
    fn a_manual_without_its_desktop_pages_or_unreadable_is_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        let missing = Manual::read(&directory.path().join("nowhere")).expect_err("missing");
        assert!(
            matches!(missing, Unread::Tree(crate::tree::Unread::Io { .. })),
            "{missing:?}"
        );
        let said = atomos_error::said(&missing);
        assert!(said.starts_with("reading "), "{said}");

        laid(directory.path());
        let page = pages().pop().expect("a page");
        std::fs::remove_file(directory.path().join(&page)).expect("removed");
        let unpaged = Manual::read(directory.path()).expect_err("unpaged");
        let said = atomos_error::said(&unpaged);
        assert!(
            said.ends_with(&format!(
                "has no {page}, a page of its desktop part: it is no manual this atomos built"
            )),
            "{said}"
        );
    }
}

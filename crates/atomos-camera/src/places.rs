// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `snapshot`: `src/utils.rs`; ported to Rust, a directory that cannot be made failing
//! the capture, a file never written over.
//!
//! Where the Camera keeps what it takes: pictures in `Camera` under the
//! person's pictures directory, videos in `Camera` under their videos
//! directory (upstream's `pictures_dir` and `videos_dir`, `src/utils.rs`).
//!
//! Upstream made each directory as a capture began and carried on where it
//! could not; here a directory that cannot be made fails the capture, which
//! is said. A file is made new, never written over: a name already taken is
//! numbered (`atomos_camera_model::naming::file_name`'s attempt).

use std::path::{Path, PathBuf};

use atomos_camera_model::naming::{self, Kind};

/// The folder under the pictures and the videos directory, upstream's.
const FOLDER: &str = "Camera";

/// How many names a capture tries before it says it cannot be written.
pub const ATTEMPTS: u32 = 100;

/// Why no file could be made for a capture: by the folder's kind, never
/// its path, which is below the person's home and so their content, which
/// no journal entry holds (CONTRIBUTING §12d).
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The folder could not be made.
    #[error("the {} could not be made", folder(*.kind))]
    Directory {
        /// The kind of capture whose folder it is.
        kind: Kind,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The file could not be made.
    #[error("a file in the {} could not be made", folder(*.kind))]
    File {
        /// The kind of capture the file is for.
        kind: Kind,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// Every name tried is taken.
    #[error("{ATTEMPTS} names in the {} are taken", folder(*.kind))]
    Taken {
        /// The kind of capture whose folder it is.
        kind: Kind,
    },
}

/// The folder of a capture of `kind`, as an error says it: by its kind.
const fn folder(kind: Kind) -> &'static str {
    match kind {
        Kind::Picture => "pictures folder",
        Kind::Video => "videos folder",
    }
}

/// The directories a window's pictures and videos go to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    /// The pictures.
    pictures: PathBuf,
    /// The videos.
    videos: PathBuf,
}

impl Default for Places {
    /// The person's places ([`Places::of_user`]).
    fn default() -> Self {
        Self::of_user()
    }
}

impl Places {
    /// The person's: `Camera` under their pictures and videos directories,
    /// or under their home where the person has none of the kind.
    #[must_use]
    pub fn of_user() -> Self {
        let special = |directory| {
            glib::user_special_dir(directory)
                .unwrap_or_else(glib::home_dir)
                .join(FOLDER)
        };
        Self::new(
            special(glib::UserDirectory::Pictures),
            special(glib::UserDirectory::Videos),
        )
    }

    /// Pictures in `pictures`, videos in `videos`: a test's.
    #[must_use]
    pub fn new(pictures: PathBuf, videos: PathBuf) -> Self {
        Self { pictures, videos }
    }

    /// The directory of a capture of `kind`.
    #[must_use]
    pub fn of(&self, kind: Kind) -> &Path {
        match kind {
            Kind::Picture => &self.pictures,
            Kind::Video => &self.videos,
        }
    }

    /// Both directories: the pictures' and the videos'.
    #[must_use]
    pub fn folders(&self) -> [&Path; 2] {
        [&self.pictures, &self.videos]
    }

    /// A new file for a capture of `kind` in a format of `extension`, named
    /// by the translated `template` and `stamp`: the directory made first,
    /// and the file made empty, never over another, so that no other
    /// capture takes its name. A name taken is numbered, up to
    /// [`ATTEMPTS`] names.
    ///
    /// # Errors
    ///
    /// Where the directory or the file cannot be made, or every name is
    /// taken.
    pub fn reserved(
        &self,
        kind: Kind,
        extension: &str,
        template: &str,
        stamp: &str,
    ) -> Result<PathBuf, Error> {
        let directory = self.of(kind);
        std::fs::create_dir_all(directory).map_err(|source| Error::Directory { kind, source })?;
        for attempt in 1..=ATTEMPTS {
            let path = directory.join(naming::file_name(kind, template, stamp, attempt, extension));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(_) => return Ok(path),
                Err(source) if source.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(source) => return Err(Error::File { kind, source }),
            }
        }
        Err(Error::Taken { kind })
    }
}

/// Gives back the file reserved at `path` for a capture that failed: it is
/// removed where it is a file nothing was written to, and kept, as far as
/// it was written, where something was.
pub fn released(path: &Path) {
    if std::fs::symlink_metadata(path)
        .is_ok_and(|metadata| metadata.is_file() && metadata.len() == 0)
    {
        let _ = std::fs::remove_file(path);
    }
}

/// Takes back the file reserved at `path` for a capture that holds no
/// picture -- a picture that failed, or a video given up before its
/// encoder was handed a frame --: whatever was written of it is no
/// picture, and it is removed -- where it is a file, never a device or a
/// link it might have been replaced by.
pub fn discarded(path: &Path) {
    if std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_file()) {
        let _ = std::fs::remove_file(path);
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_camera_model::naming::{self, Kind};

    use super::{ATTEMPTS, Error, Places, discarded, released};

    /// The places of a test under `root`.
    fn places(root: &Path) -> Places {
        Places::new(root.join("Pictures"), root.join("Videos"))
    }

    #[test]
    fn a_capture_s_directory_is_made_and_its_file_new() {
        let root =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let places = places(root.path());
        let path = places
            .reserved(
                Kind::Video,
                "webm",
                "Recording from %s",
                "2026-12-21 09-00-00.000001",
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            path,
            root.path()
                .join("Videos/Recording from 2026-12-21 09-00-00.000001.webm")
        );
        assert_eq!(std::fs::read(&path).map(|bytes| bytes.len()).ok(), Some(0));
    }

    #[test]
    fn a_taken_name_is_numbered_and_never_written_over() {
        let root =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let places = places(root.path());
        let stamp = "2026-12-21 09-00-00.000001";
        let first = places
            .reserved(Kind::Picture, "jpeg", "Photo from %s", stamp)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        std::fs::write(&first, b"kept")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let second = places
            .reserved(Kind::Picture, "jpeg", "Photo from %s", stamp)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            second.file_name().and_then(|name| name.to_str()),
            Some("Photo from 2026-12-21 09-00-00.000001 (2).jpeg")
        );
        assert_eq!(std::fs::read(&first).ok().as_deref(), Some(&b"kept"[..]));
    }

    #[test]
    fn every_name_taken_is_said() {
        let root =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let places = places(root.path());
        let stamp = "2026-12-21 09-00-00.000001";
        for attempt in 1..=ATTEMPTS {
            let name = naming::file_name(Kind::Picture, "Photo from %s", stamp, attempt, "jpeg");
            std::fs::create_dir_all(root.path().join("Pictures"))
                .and_then(|()| std::fs::write(root.path().join("Pictures").join(name), b""))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        let refused = places.reserved(Kind::Picture, "jpeg", "Photo from %s", stamp);
        assert!(
            matches!(
                refused,
                Err(Error::Taken {
                    kind: Kind::Picture
                })
            ),
            "{refused:?}"
        );
    }

    #[test]
    fn a_directory_that_cannot_be_made_is_said() {
        let root =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        std::fs::write(root.path().join("Pictures"), b"a file")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let refused = places(root.path()).reserved(Kind::Picture, "jpeg", "Photo from %s", "stamp");
        assert!(
            matches!(
                refused,
                Err(Error::Directory {
                    kind: Kind::Picture,
                    ..
                })
            ),
            "{refused:?}"
        );
    }

    #[test]
    fn a_file_that_cannot_be_made_is_said() {
        let root =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let places = Places::new(root.path().join("Pictures"), root.path().join("Videos"));
        // A name longer than a file system takes is refused, not taken.
        let long = "x".repeat(300);
        let refused = places.reserved(Kind::Picture, "jpeg", &format!("{long} %s"), "stamp");
        assert!(
            matches!(
                refused,
                Err(Error::File {
                    kind: Kind::Picture,
                    ..
                })
            ),
            "{refused:?}"
        );
    }

    /// Verifies: REQ-SEC-250. Technique: partition -- each refusal, of a
    /// picture's folder and of a video's. Oracle: the journal's content
    /// rule (CONTRIBUTING §12d): a refusal names the folder by the kind of
    /// capture it holds, never by its path below the person's home.
    #[test]
    fn a_refusal_names_the_folder_by_its_kind_and_never_its_path() {
        let source = || std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert_eq!(
            Error::Directory {
                kind: Kind::Picture,
                source: source(),
            }
            .to_string(),
            "the pictures folder could not be made"
        );
        assert_eq!(
            Error::Directory {
                kind: Kind::Video,
                source: source(),
            }
            .to_string(),
            "the videos folder could not be made"
        );
        assert_eq!(
            Error::File {
                kind: Kind::Picture,
                source: source(),
            }
            .to_string(),
            "a file in the pictures folder could not be made"
        );
        assert_eq!(
            Error::File {
                kind: Kind::Video,
                source: source(),
            }
            .to_string(),
            "a file in the videos folder could not be made"
        );
        assert_eq!(
            Error::Taken {
                kind: Kind::Picture
            }
            .to_string(),
            "100 names in the pictures folder are taken"
        );
        assert_eq!(
            Error::Taken { kind: Kind::Video }.to_string(),
            "100 names in the videos folder are taken"
        );
    }

    #[test]
    fn a_released_file_is_removed_only_where_nothing_was_written() {
        let root =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let empty = root.path().join("empty.jpeg");
        let written = root.path().join("written.webm");
        std::fs::write(&empty, b"")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        std::fs::write(&written, b"part")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        released(&empty);
        released(&written);
        released(&root.path().join("gone.jpeg"));
        released(std::path::Path::new("/dev/null"));
        assert!(!empty.exists());
        assert!(written.exists());
        assert!(
            std::path::Path::new("/dev/null").exists(),
            "a device is no file"
        );
    }

    #[test]
    fn a_discarded_picture_is_removed_however_much_was_written() {
        let root =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let written = root.path().join("cut.jpeg");
        std::fs::write(&written, b"part of a picture")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let kept = root.path().join("kept.jpeg");
        std::fs::write(&kept, b"a picture of the person's own")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let link = root.path().join("link.jpeg");
        std::os::unix::fs::symlink(&kept, &link)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        discarded(&written);
        discarded(&link);
        discarded(&root.path().join("gone.jpeg"));
        discarded(std::path::Path::new("/dev/null"));
        assert!(!written.exists());
        assert!(kept.exists(), "a link's target is left alone");
        assert!(std::path::Path::new("/dev/null").exists());
    }
}

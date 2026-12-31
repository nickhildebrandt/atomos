// SPDX-License-Identifier: GPL-3.0-or-later

//! The archive types the engine reads and writes: upstream's table of MIME
//! types and extensions (`src/fr-init.c`, `mime_type_desc` and
//! `file_ext_type`), cut to the types read and written in the process
//! (decision 0114), and how a file is told to be one of them.
//!
//! A file's type is told by its content first and its name second.
//! Upstream asked GIO for a MIME type guessed from the name and some bytes,
//! and then libarchive or a program guessed again. Here the magic numbers
//! of the container and of the compression decide -- read by the archive
//! reader, which alone reads an archive's bytes -- and only where they
//! cannot -- the raw LZMA stream has none, and a ZIP archive is a JAR, an
//! EPUB or a comic book only by its name -- does the name, which the
//! engine tells the reader ([`by_name`]).

/// How the stream of an archive is compressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Compression {
    /// Not compressed.
    None,
    /// gzip, RFC 1952.
    Gzip,
    /// bzip2.
    Bzip2,
    /// xz.
    Xz,
    /// The raw LZMA stream of LZMA Utils.
    Lzma,
    /// Zstandard, RFC 8878.
    Zstd,
}

/// What holds the entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Container {
    /// A tar archive, POSIX.1-2024's pax and GNU's.
    Tar,
    /// A ZIP archive, PKWARE's APPNOTE.
    Zip,
    /// A 7z archive, 7-Zip's `7zFormat.txt`: read, and not yet written
    /// (roadmap M12.29's second part).
    SevenZ,
    /// One file, compressed: no container at all.
    Single,
}

/// An archive's format: its container and the compression around it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Format {
    /// What holds the entries.
    pub container: Container,
    /// How the stream around it is compressed: ZIP and 7z compress each
    /// entry or folder, and their streams are never compressed.
    pub compression: Compression,
}

/// One type of archive: its format, its MIME type and its extensions, the
/// first of which a new archive is given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Type {
    /// The format.
    pub format: Format,
    /// The shared-mime-info type.
    pub mime: &'static str,
    /// The extensions, with their dot, the one a new archive is given
    /// first.
    pub extensions: &'static [&'static str],
    /// Whether a new archive of the type can be made.
    pub creatable: bool,
}

/// A tar archive compressed as said.
const fn tar(compression: Compression) -> Format {
    Format {
        container: Container::Tar,
        compression,
    }
}

/// A single file compressed as said.
const fn single(compression: Compression) -> Format {
    Format {
        container: Container::Single,
        compression,
    }
}

/// A ZIP archive.
const ZIP: Format = Format {
    container: Container::Zip,
    compression: Compression::None,
};

/// A 7z archive.
const SEVEN_Z: Format = Format {
    container: Container::SevenZ,
    compression: Compression::None,
};

/// Every type the engine reads: first a ZIP's own type, the one a new ZIP
/// is given rather than a comic book archive's, then upstream's order of
/// MIME types.
pub const TYPES: [Type; 19] = [
    Type {
        format: ZIP,
        mime: "application/zip",
        extensions: &[".zip"],
        creatable: true,
    },
    Type {
        format: ZIP,
        mime: "application/epub+zip",
        extensions: &[".epub"],
        creatable: false,
    },
    Type {
        format: ZIP,
        mime: "application/vnd.android.package-archive",
        extensions: &[".apk"],
        creatable: false,
    },
    Type {
        format: SEVEN_Z,
        mime: "application/x-7z-compressed",
        extensions: &[".7z"],
        creatable: false,
    },
    Type {
        format: single(Compression::Bzip2),
        mime: "application/x-bzip",
        extensions: &[".bz2"],
        creatable: true,
    },
    Type {
        format: tar(Compression::Bzip2),
        mime: "application/x-bzip-compressed-tar",
        extensions: &[".tar.bz2", ".tbz2", ".tbz"],
        creatable: true,
    },
    Type {
        format: ZIP,
        mime: "application/x-cbz",
        extensions: &[".cbz"],
        creatable: true,
    },
    Type {
        format: tar(Compression::Gzip),
        mime: "application/x-compressed-tar",
        extensions: &[".tar.gz", ".tgz"],
        creatable: true,
    },
    Type {
        format: ZIP,
        mime: "application/x-ear",
        extensions: &[".ear"],
        creatable: false,
    },
    Type {
        format: single(Compression::Gzip),
        mime: "application/x-gzip",
        extensions: &[".gz"],
        creatable: true,
    },
    Type {
        format: ZIP,
        mime: "application/x-java-archive",
        extensions: &[".jar"],
        creatable: false,
    },
    Type {
        format: single(Compression::Lzma),
        mime: "application/x-lzma",
        extensions: &[".lzma"],
        creatable: true,
    },
    Type {
        format: tar(Compression::Lzma),
        mime: "application/x-lzma-compressed-tar",
        extensions: &[".tar.lzma", ".tzma"],
        creatable: true,
    },
    Type {
        format: tar(Compression::None),
        mime: "application/x-tar",
        extensions: &[".tar"],
        creatable: true,
    },
    Type {
        format: ZIP,
        mime: "application/x-war",
        extensions: &[".war"],
        creatable: false,
    },
    Type {
        format: single(Compression::Xz),
        mime: "application/x-xz",
        extensions: &[".xz"],
        creatable: true,
    },
    Type {
        format: tar(Compression::Xz),
        mime: "application/x-xz-compressed-tar",
        extensions: &[".tar.xz", ".txz"],
        creatable: true,
    },
    Type {
        format: tar(Compression::Zstd),
        mime: "application/x-zstd-compressed-tar",
        extensions: &[".tar.zst", ".tzst"],
        creatable: true,
    },
    Type {
        format: single(Compression::Zstd),
        mime: "application/zstd",
        extensions: &[".zst"],
        creatable: true,
    },
];

impl Format {
    /// Whether an archive of the format can be changed: entries added,
    /// deleted and renamed. A single compressed file holds one file, and a
    /// 7z archive is not yet written (roadmap M12.29's second part).
    #[must_use]
    pub fn is_modifiable(self) -> bool {
        matches!(self.container, Container::Tar | Container::Zip)
    }

    /// The type a new archive of the format is given by default: the first
    /// of the table's types of this format that can be made.
    #[must_use]
    pub fn default_type(self) -> Option<&'static Type> {
        TYPES
            .iter()
            .find(|candidate| candidate.format == self && candidate.creatable)
    }
}

/// The type a file name ends in, and the extension it matched; the longest
/// extension wins, so that `.tar.gz` is not taken for `.gz`. Case aside, as
/// upstream's `get_archive_filename_extension`.
#[must_use]
pub fn by_name(name: &str) -> Option<(&'static Type, &'static str)> {
    let lower = name.to_lowercase();
    TYPES
        .iter()
        .flat_map(|candidate| {
            candidate
                .extensions
                .iter()
                .map(move |extension| (candidate, *extension))
        })
        .filter(|(_, extension)| lower.len() > extension.len() && lower.ends_with(extension))
        .max_by_key(|(_, extension)| extension.len())
}

/// A file name without the extension of its type: what a single
/// compressed file holds, and the folder an archive is extracted into.
#[must_use]
pub fn stem(name: &str) -> &str {
    match by_name(name) {
        Some((_, extension)) => name.get(..name.len() - extension.len()).unwrap_or(name),
        None => name,
    }
}

#[cfg(test)]
mod tests {
    use super::{Compression, Container, TYPES, by_name, stem};

    #[test]
    fn the_longest_extension_names_the_type() {
        let (found, extension) = by_name("Backup.TAR.GZ").unwrap_or_else(|| panic!("no type"));
        assert_eq!(
            (found.mime, extension),
            ("application/x-compressed-tar", ".tar.gz")
        );
        assert_eq!(
            by_name("notes.gz").map(|(found, _)| found.format.container),
            Some(Container::Single)
        );
        assert_eq!(by_name(".zip"), None);
        assert_eq!(by_name("notes.txt"), None);
        assert_eq!(stem("photos.tar.xz"), "photos");
        assert_eq!(stem("notes.txt"), "notes.txt");
        // `.tzma` is upstream's short name of an LZMA tar archive; `.tlz`
        // is lzip's, which the engine does not read.
        assert_eq!(
            by_name("old.tzma").map(|(found, _)| found.mime),
            Some("application/x-lzma-compressed-tar")
        );
        assert_eq!(by_name("old.tlz"), None);
    }

    /// Verifies: M12.29 (7z read, written in its second part). Technique:
    /// partition. Oracle: specification (shared-mime-info's type).
    #[test]
    fn a_7z_archive_is_told_by_its_name_and_read_but_not_changed() {
        let (found, extension) = by_name("Backup.7Z").unwrap_or_else(|| panic!("no type"));
        assert_eq!(
            (found.mime, extension, found.creatable),
            ("application/x-7z-compressed", ".7z", false)
        );
        assert_eq!(found.format.container, Container::SevenZ);
        assert!(!found.format.is_modifiable());
        assert!(found.format.default_type().is_none());
        assert_eq!(stem("Backup.7z"), "Backup");
    }

    #[test]
    fn every_type_has_extensions_and_a_unique_mime_type() {
        for (place, candidate) in TYPES.iter().enumerate() {
            assert!(!candidate.extensions.is_empty(), "{}", candidate.mime);
            assert!(
                TYPES[place + 1..]
                    .iter()
                    .all(|other| other.mime != candidate.mime),
                "{}",
                candidate.mime
            );
        }
        for candidate in &TYPES {
            if candidate.creatable {
                assert!(candidate.format.default_type().is_some());
            }
        }
        assert_eq!(
            super::ZIP.default_type().map(|found| found.mime),
            Some("application/zip")
        );
        assert!(!super::single(Compression::Gzip).is_modifiable());
        assert!(super::tar(Compression::Gzip).is_modifiable());
    }
}

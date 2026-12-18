// SPDX-License-Identifier: GPL-3.0-or-later

//! The archive types the engine reads and writes: upstream's table of MIME
//! types and extensions (`src/fr-init.c`, `mime_type_desc` and
//! `file_ext_type`), cut to the types read and written in the process
//! (decision 0114), and how a file is told to be one of them.
//!
//! A file's type is told by its content first and its name second.
//! Upstream asked GIO for a MIME type guessed from the name and some bytes,
//! and then libarchive or a program guessed again. Here the magic numbers
//! of the container and of the compression decide, and only where they
//! cannot -- the raw LZMA stream has none, and a ZIP archive is a JAR, an
//! EPUB or a comic book only by its name -- does the name.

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
    /// A tar archive, POSIX.1-2001's pax and GNU's.
    Tar,
    /// A ZIP archive, PKWARE's APPNOTE.
    Zip,
    /// One file, compressed: no container at all.
    Single,
}

/// An archive's format: its container and the compression around it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Format {
    /// What holds the entries.
    pub container: Container,
    /// How the stream around it is compressed: ZIP compresses each entry,
    /// and its stream is never compressed.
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

/// Every type the engine reads: first a ZIP's own type, the one a new ZIP
/// is given rather than a comic book archive's, then upstream's order of
/// MIME types.
pub const TYPES: [Type; 18] = [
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
    /// deleted and renamed. A single compressed file holds one file.
    #[must_use]
    pub fn is_modifiable(self) -> bool {
        self.container != Container::Single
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

/// The type of a MIME type.
#[must_use]
pub fn by_mime(mime: &str) -> Option<&'static Type> {
    TYPES.iter().find(|candidate| candidate.mime == mime)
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

/// The compression the first bytes of a stream say; nothing for a stream
/// none says, which may be a plain tar archive or raw LZMA.
#[must_use]
pub fn compression_of(head: &[u8]) -> Option<Compression> {
    if head.starts_with(&[0x1f, 0x8b]) {
        Some(Compression::Gzip)
    } else if head.len() >= 4 && head.starts_with(b"BZh") && (b'1'..=b'9').contains(&head[3]) {
        Some(Compression::Bzip2)
    } else if head.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0x00]) {
        Some(Compression::Xz)
    } else if head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        Some(Compression::Zstd)
    } else {
        None
    }
}

/// Whether the first bytes of a file are a ZIP archive's: a local file
/// header, the end of an empty archive's central directory, or a spanned
/// archive's marker.
#[must_use]
pub fn is_zip(head: &[u8]) -> bool {
    [b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"]
        .iter()
        .any(|magic| head.starts_with(*magic))
}

/// The size of a tar header block.
pub const BLOCK: usize = 512;

/// Whether `block`, the first 512 bytes of a stream, is all zero: the end
/// of a tar archive, which in an archive holding nothing comes first.
#[must_use]
pub fn is_end(block: &[u8]) -> bool {
    block.len() == BLOCK && block.iter().all(|byte| *byte == 0)
}

/// Whether `block`, the first 512 bytes of a stream, is a tar header: the
/// `ustar` magic of POSIX and GNU, or a pre-POSIX header whose checksum
/// holds.
#[must_use]
pub fn is_tar(block: &[u8]) -> bool {
    if block.len() < BLOCK {
        return false;
    }
    if block[257..262] == *b"ustar" {
        return true;
    }
    let written = std::str::from_utf8(&block[148..156])
        .ok()
        .map(|field| field.trim_matches(|byte: char| byte == '\0' || byte == ' '))
        .and_then(|field| u32::from_str_radix(field, 8).ok());
    let computed: u32 = block
        .iter()
        .enumerate()
        .map(|(place, byte)| {
            if (148..156).contains(&place) {
                u32::from(b' ')
            } else {
                u32::from(*byte)
            }
        })
        .sum();
    // An all-zero block is the end of an archive, not an empty header.
    written == Some(computed) && block[0] != 0
}

#[cfg(test)]
mod tests {
    use super::{
        BLOCK, Compression, Container, TYPES, by_mime, by_name, compression_of, is_end, is_tar,
        is_zip, stem,
    };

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
        assert_eq!(
            by_mime("application/zip").map(|found| found.extensions[0]),
            Some(".zip")
        );
        assert_eq!(by_mime("application/x-rar"), None);
        // `.tzma` is upstream's short name of an LZMA tar archive; `.tlz`
        // is lzip's, which the engine does not read.
        assert_eq!(
            by_name("old.tzma").map(|(found, _)| found.mime),
            Some("application/x-lzma-compressed-tar")
        );
        assert_eq!(by_name("old.tlz"), None);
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

    #[test]
    fn magic_numbers_name_the_compression() {
        assert_eq!(compression_of(&[0x1f, 0x8b, 8]), Some(Compression::Gzip));
        assert_eq!(compression_of(b"BZh9"), Some(Compression::Bzip2));
        assert_eq!(compression_of(b"BZh0"), None);
        assert_eq!(compression_of(b"BZh"), None);
        assert_eq!(
            compression_of(&[0xfd, b'7', b'z', b'X', b'Z', 0]),
            Some(Compression::Xz)
        );
        assert_eq!(
            compression_of(&[0x28, 0xb5, 0x2f, 0xfd]),
            Some(Compression::Zstd)
        );
        assert_eq!(compression_of(b"plain"), None);
        assert!(is_zip(b"PK\x03\x04rest"));
        assert!(is_zip(b"PK\x05\x06"));
        assert!(!is_zip(b"PK\x01\x02"));
    }

    #[test]
    fn a_tar_header_is_known_by_magic_or_checksum() {
        let mut block = vec![0_u8; BLOCK];
        assert!(!is_tar(&block));
        assert!(is_end(&block));
        assert!(!is_tar(&block[..100]));
        assert!(!is_end(&block[..100]));
        block[257..262].copy_from_slice(b"ustar");
        assert!(is_tar(&block));
        assert!(!is_end(&block));
        let mut old = vec![0_u8; BLOCK];
        old[..4].copy_from_slice(b"file");
        let sum: u32 = old.iter().map(|byte| u32::from(*byte)).sum::<u32>() + 8 * u32::from(b' ');
        let field = format!("{sum:06o}\0 ");
        old[148..156].copy_from_slice(field.as_bytes());
        assert!(is_tar(&old));
        old[0] = b'g';
        assert!(!is_tar(&old));
    }
}

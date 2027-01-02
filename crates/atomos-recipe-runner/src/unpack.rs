// SPDX-License-Identifier: Apache-2.0

//! A release unpacked into a directory of the build, its one top directory
//! stripped: the recipe's own release into [`atomos_recipe::plan::SOURCE`],
//! and a release beside it where its plan's `Unpack` step says. A pinned
//! crate is none of these: the sandbox lays it unpacked, by
//! `atomos_ecosystem::cargo`'s one unpacking of a crate.
//!
//! The archive is a tar, compressed by gzip, xz, bzip2 or Zstandard, told
//! by the stream's own magic bytes and never by the file's name -- the
//! forms the line's releases are published in. Every member is laid as the
//! archive has it: a directory, a file with its permission bits (no
//! set-user-ID, set-group-ID or sticky bit: nothing of a release raises a
//! privilege), a symbolic link with its target as written, a hard link to a
//! member before it; and every file and directory with **the modification
//! time the archive gives it**, directories last, so that a build whose rules
//! compare times -- automake's, which regenerates `configure` where
//! `configure.ac` looks newer -- sees the release as its project made it.
//!
//! What no release holds is refused, and the build ends there: a member
//! outside the one top directory, a path with an empty, `.` or `..`
//! part -- each name read once, canonical, by the one checked name of an
//! archive's member ([`atomos_archive::name`]), which the release's content
//! pin reads it by too (`atomos_engine::content`), so that the tree laid is
//! the one verified --, a name or a link's target that is no UTF-8, which
//! no step of a build names as a path, a path below a symbolic link the
//! archive itself made (the classic
//! way out of the directory unpacked into), a hard link to a member not
//! laid before it, a device, a pipe, a member named twice -- a directory
//! too where a file or a link of its name was laid, by this release or by
//! one unpacked before it -- so that nothing is written or given a mode
//! through a link a release made, nor a file given a directory's mode.
//!
//! A pinned digest proves whose release it is, not that it is small: what a
//! release unpacks to is bounded too ([`largest`]), and a release past the
//! bound is refused by name before a byte of the member that passes it is
//! written.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

use atomos_archive::name::{Name, Refusal};
use atomos_archive::tar::Kind;
use atomos_archive_decoder::{Bounds, Decoder, Encoding, PRESET_MEMORY};
use atomos_archive_read::limits::Limits;
use atomos_archive_read::tar::{self, Reader};

/// The permission bits a member keeps: no set-ID or sticky bit.
const PERMISSIONS: u32 = 0o777;

/// The most bytes a release's members together unpack to, and so one of
/// them: kernel.org's linux tarball, the line's largest release, unpacks to
/// about 1.5 GiB, and the bound is the one the release's signature over its
/// uncompressed bytes is checked within (the engine's `release`), so that
/// a release that verifies also unpacks.
pub const LARGEST_UNPACKED: u64 = 4 << 30;

/// What a release is read within: [`LARGEST_UNPACKED`] for its members'
/// data, one by one and together, and the archive reader's own bounds for
/// the rest -- a million members, where linux has about ninety thousand
/// and llvm-project about a hundred and seventy thousand.
#[must_use]
pub fn largest() -> Limits {
    Limits {
        entry_bytes: LARGEST_UNPACKED,
        expanded_bytes: LARGEST_UNPACKED,
        ..Limits::default()
    }
}

atomos_error::error! {
    /// Why a release is not unpacked.
    #[derive(Debug)]
    pub enum Refused {
        /// The file is no compressed stream this reader knows.
        #[error(
            "{file} is compressed by nothing a release of the line is published in: gzip, xz, \
             bzip2 or Zstandard"
        )]
        Compression {
            /// The release's file.
            file: String,
        },
        /// The tar inside cannot be read.
        #[error("{file} is no tar that reads")]
        Tar {
            /// The release's file.
            file: String,
            /// What the reader says.
            #[source]
            cause: tar::Error,
        },
        /// A member's data cannot be read.
        #[error("{file}: {member} cannot be read")]
        Data {
            /// The release's file.
            file: String,
            /// The member.
            member: String,
            /// What the reader says.
            #[source]
            cause: std::io::Error,
        },
        /// A member outside the archive's one top directory, or a path with an
        /// empty, `.` or `..` part.
        #[error("{file}: {member} lies outside the release's one top directory")]
        Outside {
            /// The release's file.
            file: String,
            /// The member.
            member: String,
            /// Why its name is none below the top directory.
            #[source]
            refusal: Refusal,
        },
        /// A member's name or a link's target that is not UTF-8.
        #[error("{file}: {member} is named, or links, by bytes that are not UTF-8")]
        NotText {
            /// The release's file.
            file: String,
            /// The member.
            member: String,
        },
        /// A member below a symbolic link the archive made.
        #[error("{file}: {member} lies below the symbolic link {link} the release itself made")]
        BelowLink {
            /// The release's file.
            file: String,
            /// The member.
            member: String,
            /// The link.
            link: String,
        },
        /// A hard link to nothing laid before it.
        #[error(
            "{file}: the hard link {member} names {target}, which the release did not lay before it"
        )]
        Unlinked {
            /// The release's file.
            file: String,
            /// The member.
            member: String,
            /// What it names.
            target: String,
        },
        /// A member no release holds: a device, a pipe, an unknown kind.
        #[error("{file}: {member} is a {kind}, which no release holds")]
        Kind {
            /// The release's file.
            file: String,
            /// The member.
            member: String,
            /// Its kind, in words.
            kind: &'static str,
        },
        /// A member named twice.
        #[error("{file}: {member} is named twice")]
        Twice {
            /// The release's file.
            file: String,
            /// The member.
            member: String,
        },
        /// A release whose members unpack to more than the bound.
        #[error("{file} unpacks to more than the {limit} bytes a release may unpack to")]
        Larger {
            /// The release's file.
            file: String,
            /// The bound it passed.
            limit: u64,
        },
        /// A path that cannot be laid.
        #[error("{} could not be laid", path.display())]
        Io {
            /// The path.
            path: PathBuf,
            /// What the system said.
            #[source]
            cause: std::io::Error,
        },
    }
}

/// The decompressed stream of `bytes`, told by its magic -- the one table
/// of them, [`Encoding::of`] -- by the one bounded decoder (roadmap M4.80):
/// every member of a gzip, bzip2 or xz file and every frame of a Zstandard
/// one, as tar's own decompression reads them; any other magic, or none, is
/// refused as [`Refused::Compression`]. The stream is held to
/// [`stream_bound`] of `limits`, and a decoder to [`PRESET_MEMORY`], the
/// most the formats' own settings ask for -- the bound the engine's release
/// verifier decodes the same releases within.
fn decompressed<'a, R: Read + 'a>(
    file: &str,
    mut bytes: BufReader<R>,
    limits: &Limits,
) -> Result<Decoder<'a>, Refused> {
    use std::io::BufRead as _;
    let bounds = Bounds {
        expanded_bytes: stream_bound(limits),
        memory_bytes: PRESET_MEMORY,
    };
    let start = bytes.fill_buf().map_err(unlaid(Path::new(file)))?;
    let encoding = Encoding::of(start).ok_or_else(|| Refused::Compression {
        file: file.to_owned(),
    })?;
    Ok(Decoder::new(encoding, bytes, bounds))
}

/// The most the tar a release is may decompress to within `limits`: its
/// members' data, and for each member a header of 512 bytes, the padding
/// to the next block and its metadata at the most -- so that the decoder
/// never refuses a tar the reader's own bounds take, and the reader's
/// [`Refused::Larger`] stays the refusal a release past them meets.
fn stream_bound(limits: &Limits) -> u64 {
    let entries = u64::try_from(limits.entries).unwrap_or(u64::MAX);
    limits
        .expanded_bytes
        .saturating_add(entries.saturating_mul(1024))
        .saturating_add(limits.metadata_bytes)
}

/// The release `file`, read from `bytes`, unpacked into `into` with its one
/// top directory stripped. `into` is made where it is not there.
///
/// # Errors
///
/// [`Refused`], naming the member, for what no release holds;
/// [`Refused::Larger`] for a release that unpacks to more than
/// [`largest`]; or a path that could not be laid.
pub fn unpack(file: &str, bytes: impl Read, into: &Path) -> Result<(), Refused> {
    unpack_within(file, bytes, into, largest())
}

/// [`unpack`], with the release read within `limits`.
fn unpack_within(file: &str, bytes: impl Read, into: &Path, limits: Limits) -> Result<(), Refused> {
    own_directory(into)?;
    let mut reader = Reader::bounded(decompressed(file, BufReader::new(bytes), &limits)?, limits);
    let mut top: Option<Name> = None;
    let mut laid: BTreeSet<String> = BTreeSet::new();
    let mut links: BTreeSet<String> = BTreeSet::new();
    // Each directory's time and mode, given once everything below it is
    // laid: laying a file in a directory moves its time.
    let mut directories: BTreeMap<String, (u32, i64)> = BTreeMap::new();
    while let Some(member) = reader.next_member().map_err(|cause| match cause {
        tar::Error::Expanded { limit } => Refused::Larger {
            file: file.to_owned(),
            limit,
        },
        cause => Refused::Tar {
            file: file.to_owned(),
            cause,
        },
    })? {
        let shown = String::from_utf8_lossy(&member.name).into_owned();
        if member.kind == Kind::GlobalHeader {
            continue;
        }
        let path = laid_at(file, &shown, &member.name, &mut top)?;
        if path.is_empty() {
            // The top directory itself: what it holds is laid in `into`.
            if member.kind == Kind::Directory {
                directories.insert(path, (member.mode & PERMISSIONS, member.mtime));
                continue;
            }
            // Below the top directory, it names nothing.
            return Err(Refused::Outside {
                file: file.to_owned(),
                member: shown,
                refusal: Refusal::Empty,
            });
        }
        below_link(file, &shown, &path, &links)?;
        let target = into.join(&path);
        // The directories it is laid in, below `into`, which is made.
        if let Some((directories, _)) = path.rsplit_once('/') {
            let directories = into.join(directories);
            std::fs::create_dir_all(&directories).map_err(unlaid(&directories))?;
        }
        let twice = if member.kind == Kind::Directory {
            laid.contains(&path)
        } else {
            !laid.insert(path.clone())
        };
        if twice {
            return Err(Refused::Twice {
                file: file.to_owned(),
                member: shown,
            });
        }
        match member.kind {
            Kind::Directory => {
                // Made, or one already there kept -- a directory alone,
                // never a file or a link a release unpacked before laid at
                // its name, which its mode would otherwise be given to.
                own_directory(&target)?;
                directories.insert(path, (member.mode & PERMISSIONS, member.mtime));
            }
            Kind::Regular | Kind::Contiguous => {
                let given = (member.mode & PERMISSIONS, member.mtime);
                written(&mut reader.data(), (file, &shown), &target, given)?;
            }
            Kind::Symlink => {
                let written =
                    String::from_utf8(member.link.clone()).map_err(|_| Refused::NotText {
                        file: file.to_owned(),
                        member: shown.clone(),
                    })?;
                std::os::unix::fs::symlink(&written, &target).map_err(unlaid(&target))?;
                links.insert(path);
            }
            Kind::HardLink => {
                let named = Name::read_below_top(&member.link, &mut top)
                    .ok()
                    .and_then(|named| named.text().map(str::to_owned))
                    .filter(|named| laid.contains(named) && !links.contains(named))
                    .ok_or_else(|| Refused::Unlinked {
                        file: file.to_owned(),
                        member: shown.clone(),
                        target: String::from_utf8_lossy(&member.link).into_owned(),
                    })?;
                #[expect(
                    clippy::disallowed_methods,
                    reason = "an unpacked archive's hard link laid as data, as the archive holds it (§5d rule 52)"
                )]
                std::fs::hard_link(into.join(named), &target).map_err(unlaid(&target))?;
            }
            Kind::CharacterDevice => return Err(kind(file, shown, "character device")),
            Kind::BlockDevice => return Err(kind(file, shown, "block device")),
            Kind::Fifo => return Err(kind(file, shown, "named pipe")),
            Kind::GlobalHeader | Kind::Other(_) => {
                return Err(kind(file, shown, "member of a kind no format defines"));
            }
        }
    }
    // The deepest first: a directory's time is set after every one below it.
    for (path, (mode, mtime)) in directories.iter().rev() {
        given(&into.join(path), *mode | 0o700, *mtime)?;
    }
    Ok(())
}

/// [`Refused::BelowLink`] for the member `shown` of `file` laid at `path` below
/// one of the `links` the release laid before it: a link is never a directory
/// a release writes through.
fn below_link(
    file: &str,
    shown: &str,
    path: &str,
    links: &BTreeSet<String>,
) -> Result<(), Refused> {
    if let Some(link) = links.iter().find(|link| {
        path.starts_with(link.as_str()) && path.as_bytes().get(link.len()) == Some(&b'/')
    }) {
        return Err(Refused::BelowLink {
            file: file.to_owned(),
            member: shown.to_owned(),
            link: link.clone(),
        });
    }
    Ok(())
}

/// Where the member `shown` of the release `file`, named `raw`, is laid:
/// its name below the release's one top directory, `top`, read by the one
/// checked name of an archive's member as the release's content pin reads
/// it, as text; the top directory itself is the empty path.
fn laid_at(file: &str, shown: &str, raw: &[u8], top: &mut Option<Name>) -> Result<String, Refused> {
    let path = Name::read_below_top(raw, top).map_err(|refusal| Refused::Outside {
        file: file.to_owned(),
        member: shown.to_owned(),
        refusal,
    })?;
    path.text()
        .map(str::to_owned)
        .ok_or_else(|| Refused::NotText {
            file: file.to_owned(),
            member: shown.to_owned(),
        })
}

/// The member `member` of the release `file`, laid at `target`: made
/// anew -- never through a link or over a file laid before, of this
/// release or of one unpacked earlier -- with `data`, and given its mode
/// and time.
fn written(
    data: &mut dyn Read,
    (file, member): (&str, &str),
    target: &Path,
    (mode, mtime): (u32, i64),
) -> Result<(), Refused> {
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(target)
        .map_err(unlaid(target))?;
    std::io::copy(data, &mut out).map_err(|cause| Refused::Data {
        file: file.to_owned(),
        member: member.to_owned(),
        cause,
    })?;
    given_to(&out, target, mode, mtime)
}

/// `into` made where it is not there, and held to being a directory --
/// never a link, as one an earlier release laid where a release beside it
/// is unpacked would be.
fn own_directory(into: &Path) -> Result<(), Refused> {
    std::fs::create_dir_all(into).map_err(unlaid(into))?;
    let directory = std::fs::symlink_metadata(into).map_err(unlaid(into))?;
    if directory.is_dir() {
        Ok(())
    } else {
        Err(unlaid(into)(std::io::Error::new(
            std::io::ErrorKind::NotADirectory,
            "it is no directory of the build's own",
        )))
    }
}

/// A refusal of `member` of `file` by its kind.
fn kind(file: &str, member: String, kind: &'static str) -> Refused {
    Refused::Kind {
        file: file.to_owned(),
        member,
        kind,
    }
}

/// `path` given `mode` and the modification time `mtime`, seconds since the
/// epoch; a time before it is the epoch's.
fn given(path: &Path, mode: u32, mtime: i64) -> Result<(), Refused> {
    let opened = std::fs::File::open(path).map_err(unlaid(path))?;
    given_to(&opened, path, mode, mtime)
}

/// `opened`, the file at `path`, given `mode` and the modification time
/// `mtime`, seconds since the epoch, a time before it the epoch's -- the
/// time first, through the file already open, so that a mode that does not
/// let its owner read it (`0o200`) is no obstacle.
#[expect(
    clippy::disallowed_methods,
    reason = "made here: an entry just unpacked gets the mode its archive gives it"
)]
fn given_to(opened: &std::fs::File, path: &Path, mode: u32, mtime: i64) -> Result<(), Refused> {
    let seconds = u64::try_from(mtime).unwrap_or(0);
    let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(seconds);
    opened.set_modified(time).map_err(unlaid(path))?;
    opened
        .set_permissions(std::os::unix::fs::PermissionsExt::from_mode(mode))
        .map_err(unlaid(path))
}

/// What the system's refusal to read or lay `path` is: the one form of
/// every such refusal of a release.
fn unlaid(path: &Path) -> impl FnOnce(std::io::Error) -> Refused + use<> {
    let path = path.to_path_buf();
    move |cause| Refused::Io { path, cause }
}

#[cfg(test)]
mod tests {
    use atomos_archive::tar::{Format, Header, Writer};
    use atomos_archive_encoder::compressed;
    use atomos_archive_methods::Gzip;
    use atomos_archive_read::limits::Limits;

    use super::{LARGEST_UNPACKED, Refused, largest, unlaid, unpack_within};

    /// A gzip release `top/` holding the files `members`, each of its size.
    fn release_of(members: &[(&str, usize)]) -> Vec<u8> {
        let mut writer = Writer::new(Vec::new(), Format::Pax);
        writer
            .put(&Header::directory(b"top/"), &mut std::io::empty())
            .unwrap();
        for (name, size) in members {
            let name = format!("top/{name}");
            let data = vec![b'x'; *size];
            writer
                .put(
                    &Header::file(name.as_bytes(), u64::try_from(data.len()).unwrap()),
                    &mut data.as_slice(),
                )
                .unwrap();
        }
        let tar = writer.finish().unwrap();
        compressed(Gzip(1), &tar).unwrap()
    }

    #[test]
    fn a_release_past_the_bound_is_refused_by_name() {
        let limits = Limits {
            entry_bytes: 100,
            expanded_bytes: 100,
            ..Limits::default()
        };
        let within = tempfile::tempdir().unwrap();
        let release = release_of(&[("a", 60), ("b", 40)]);
        unpack_within("small.tar.gz", release.as_slice(), within.path(), limits).unwrap();
        assert_eq!(std::fs::read(within.path().join("b")).unwrap().len(), 40);

        let past = tempfile::tempdir().unwrap();
        let release = release_of(&[("a", 60), ("b", 41)]);
        let refused =
            unpack_within("bomb.tar.gz", release.as_slice(), past.path(), limits).unwrap_err();
        assert!(
            matches!(&refused, Refused::Larger { file, limit: 100 } if file == "bomb.tar.gz"),
            "{refused:?}"
        );
        assert_eq!(
            refused.to_string(),
            "bomb.tar.gz unpacks to more than the 100 bytes a release may unpack to"
        );
        assert!(
            !past.path().join("b").exists(),
            "the member past the bound is not laid"
        );

        let one = tempfile::tempdir().unwrap();
        let release = release_of(&[("a", 101)]);
        let refused =
            unpack_within("one.tar.gz", release.as_slice(), one.path(), limits).unwrap_err();
        assert!(
            matches!(refused, Refused::Larger { limit: 100, .. }),
            "{refused:?}"
        );
    }

    /// The one way a path that could not be laid is said: its path and
    /// what the system said, both kept.
    #[test]
    fn a_path_not_laid_is_said_with_its_path_and_cause() {
        let refused = unlaid(std::path::Path::new("/source/configure"))(std::io::Error::from(
            std::io::ErrorKind::StorageFull,
        ));
        assert!(
            matches!(&refused, Refused::Io { path, cause }
                if path == std::path::Path::new("/source/configure")
                    && cause.kind() == std::io::ErrorKind::StorageFull),
            "{refused:?}"
        );
        assert_eq!(refused.to_string(), "/source/configure could not be laid");
        assert_eq!(
            std::error::Error::source(&refused).map(ToString::to_string),
            Some(std::io::Error::from(std::io::ErrorKind::StorageFull).to_string())
        );
    }

    #[test]
    fn a_release_is_read_within_its_stated_bound() {
        assert_eq!(LARGEST_UNPACKED, 4 << 30);
        assert_eq!(largest().entry_bytes, LARGEST_UNPACKED);
        assert_eq!(largest().expanded_bytes, LARGEST_UNPACKED);
        assert_eq!(largest().entries, Limits::default().entries);
    }
}

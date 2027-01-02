// SPDX-License-Identifier: GPL-3.0-or-later

//! Making and changing archives (upstream's `fr_archive_create`,
//! `fr_archive_add_files`, `fr_archive_remove`, `fr_archive_rename` and
//! "Save As", `src/fr-archive-libarchive.c`'s `_fr_archive_libarchive_save`).
//!
//! An archive is never changed in place. The new one is written beside it,
//! in the same folder -- unnamed, where the file system has such files --,
//! given the old one's permission bits, synced, and only then given its
//! name, the folder synced after ([`Replacement`]): a failure, a full disk,
//! Stop or a killed process leaves the old archive as it was, and a power
//! loss the old one or the new one whole. Upstream wrote beside it too, but
//! renamed the new one over the old even where the old could not be read
//! through, so that a damaged archive lost the entries after the damage
//! (its `_fr_archive_libarchive_save` committed before it looked at the
//! read's result), and gave the new one the default permission bits, so
//! that a private archive became readable by everyone.
//!
//! Between two ZIP archives, an entry kept is copied as it is stored,
//! without decompressing and compressing it again; a tar archive is read
//! through and written anew, as its compression is one stream.

mod sink;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, BufReader};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use atomos_archive::name::Name;
use atomos_archive::zip::{Error as ZipError, Writer as ZipWriter};
use atomos_syscall_process::replacement::{Attributes, Existing, Replacement, directory_of};

use crate::codec::Level;
use crate::control::Control;
use crate::entry::{Entry, EntryKind};
use crate::error::Error;
use crate::format::{Container, Format};
use crate::naming;
use crate::reading::{self, Archive, Stoppable, damaged};
use crate::register::{self, Partial};
use crate::sources::{Addition, AdditionKind, Opener};
use crate::time::Clock;
use sink::{Holder, Meta, Payload, Sink, writer_error};

/// The permission bits of an archive made anew, and of one whose old
/// archive's bits cannot be read: its owner's alone, as the files it holds
/// may be.
const NEW_ARCHIVE_MODE: u32 = 0o600;

/// Makes a new archive of `format` at `target` holding `additions`,
/// replacing what is there.
///
/// # Errors
///
/// [`Error::SingleFile`] where a single compressed file is to hold other
/// than one file, [`Error::Write`] where the archive cannot be written,
/// [`Error::Source`] and [`Error::Changed`] where a file to add cannot be
/// read whole, and [`Error::Cancelled`] where `control` was cancelled.
pub fn create(
    target: &Path,
    format: Format,
    level: Level,
    additions: &[Addition],
    clock: &dyn Clock,
    control: &Control,
) -> Result<(), Error> {
    control.begin(added_size(additions));
    let Some(holder) = Holder::of(format) else {
        let [
            addition @ Addition {
                kind: AdditionKind::File { size },
                ..
            },
        ] = additions
        else {
            return Err(Error::SingleFile { format });
        };
        return written(target, NEW_ARCHIVE_MODE, control, |file| {
            sink::compressed(
                addition,
                *size,
                format.compression,
                level,
                file,
                target,
                control,
            )
        });
    };
    written(target, NEW_ARCHIVE_MODE, control, |file| {
        let mut sink = sink::sink(holder, level, file, target, clock, control)?;
        put_additions(sink.as_mut(), additions)?;
        sink.finish()
    })
}

/// Adds `additions` to `archive`, each replacing an entry of its name.
///
/// # Errors
///
/// [`Error::AddedToItself`] where the archive is among them,
/// [`Error::NotModifiable`] for a single compressed file,
/// [`Error::HasRefused`] for an archive with entries whose names were
/// refused, [`Error::Damaged`] where the archive cannot be read through --
/// and then nothing is renamed --, [`Error::Write`] where the new one
/// cannot be written, and [`Error::Cancelled`].
pub fn add(
    archive: &Archive,
    additions: &[Addition],
    level: Level,
    clock: &dyn Clock,
    control: &Control,
) -> Result<(), Error> {
    let itself = fs::metadata(&archive.path)
        .map(|metadata| (metadata.dev(), metadata.ino()))
        .map_err(|source| Error::Open {
            path: archive.path.clone(),
            source,
        })?;
    if additions.iter().any(|addition| addition.identity == itself) {
        return Err(Error::AddedToItself);
    }
    let replaced: Vec<&Name> = additions.iter().map(|addition| &addition.path).collect();
    let keep = |entry: &Entry| {
        (!replaced
            .iter()
            .any(|path| entry.path == **path && !entry.is_folder()))
        .then(|| entry.path.clone())
    };
    rewrite(
        archive,
        &archive.path,
        archive.format,
        level,
        &keep,
        additions,
        clock,
        control,
    )
}

/// Removes the entries at `positions` from `archive`.
///
/// # Errors
///
/// [`Error::NotModifiable`] for a single compressed file,
/// [`Error::HasRefused`] for an archive with entries whose names were
/// refused, [`Error::Damaged`] where the archive cannot be read through --
/// and then nothing is renamed --, [`Error::Write`] where the new one
/// cannot be written, and [`Error::Cancelled`].
pub fn delete(
    archive: &Archive,
    positions: &[usize],
    level: Level,
    clock: &dyn Clock,
    control: &Control,
) -> Result<(), Error> {
    let removed: BTreeSet<usize> = positions.iter().copied().collect();
    let keep = |entry: &Entry| (!removed.contains(&entry.position)).then(|| entry.path.clone());
    rewrite(
        archive,
        &archive.path,
        archive.format,
        level,
        &keep,
        &[],
        clock,
        control,
    )
}

/// Renames the entry or folder `from` of `archive` to `name`, in the same
/// folder; everything under a folder moves with it.
///
/// # Errors
///
/// [`Error::InvalidName`] where `name` is none, [`Error::NameTaken`] where
/// an entry of the new name is there, [`Error::NotModifiable`] for a single
/// compressed file, [`Error::HasRefused`] for an archive with entries whose
/// names were refused, [`Error::Damaged`] where the archive cannot be read
/// through -- and then nothing is renamed --, [`Error::Write`] where the new
/// one cannot be written, and [`Error::Cancelled`].
pub fn rename(
    archive: &Archive,
    from: &Name,
    name: &str,
    level: Level,
    clock: &dyn Clock,
    control: &Control,
) -> Result<(), Error> {
    let invalid = |refusal| Error::InvalidName {
        name: name.to_owned(),
        refusal,
    };
    naming::checked(name).map_err(invalid)?;
    let to = from.parent().child(name.as_bytes()).map_err(invalid)?;
    if to == *from {
        return Ok(());
    }
    if archive.listing.item(&to).is_some() {
        return Err(Error::NameTaken { path: to });
    }
    let keep = |entry: &Entry| Some(entry.path.moved(from, &to));
    rewrite(
        archive,
        &archive.path,
        archive.format,
        level,
        &keep,
        &[],
        clock,
        control,
    )
}

/// Writes everything `archive` holds as a new archive of `format` at
/// `target` (upstream's "Save As").
///
/// # Errors
///
/// [`Error::NotModifiable`] for a single compressed file,
/// [`Error::HasRefused`] for an archive with entries whose names were
/// refused, [`Error::Damaged`] where the archive cannot be read through --
/// and then nothing is renamed --, [`Error::Write`] where the new one
/// cannot be written, and [`Error::Cancelled`]. A single compressed file
/// is not modifiable, since its size is not known before it is read.
pub fn convert(
    archive: &Archive,
    target: &Path,
    format: Format,
    level: Level,
    clock: &dyn Clock,
    control: &Control,
) -> Result<(), Error> {
    let keep = |entry: &Entry| Some(entry.path.clone());
    rewrite(archive, target, format, level, &keep, &[], clock, control)
}

/// Writes a new archive of `format` at `target` from `archive`'s entries
/// that `keep` names -- each under the name it returns -- and then
/// `additions`, with `archive`'s permission bits, and puts it in place of
/// what is at `target`.
///
/// # Errors
///
/// [`Error::NotModifiable`] for a single compressed file,
/// [`Error::HasRefused`] for an archive with entries whose names were
/// refused, which the new one could not carry, [`Error::Damaged`] where
/// the old one cannot be read through -- and then nothing is renamed --,
/// [`Error::Write`] where the new one cannot be written, and
/// [`Error::Cancelled`].
#[expect(
    clippy::too_many_arguments,
    reason = "one rewrite: from, to, as what, and what it keeps and adds"
)]
fn rewrite(
    archive: &Archive,
    target: &Path,
    format: Format,
    level: Level,
    keep: &dyn Fn(&Entry) -> Option<Name>,
    additions: &[Addition],
    clock: &dyn Clock,
    control: &Control,
) -> Result<(), Error> {
    let (Some(_), Some(holder)) = (Holder::of(archive.format), Holder::of(format)) else {
        return Err(Error::NotModifiable {
            format: archive.format,
        });
    };
    if !archive.listing.refused().is_empty() {
        return Err(Error::HasRefused {
            count: archive.listing.refused().len(),
        });
    }
    let kept: Vec<(&Entry, Name)> = archive
        .listing
        .entries()
        .iter()
        .filter_map(|entry| keep(entry).map(|path| (entry, path)))
        .collect();
    let kept_size: u64 = kept
        .iter()
        .filter(|(entry, _)| entry.kind == EntryKind::File)
        .map(|(entry, _)| entry.size.unwrap_or(0))
        .fold(0, u64::saturating_add);
    control.begin(kept_size.saturating_add(added_size(additions)));
    let mode =
        fs::metadata(&archive.path).map_or(NEW_ARCHIVE_MODE, |metadata| metadata.mode() & 0o7777);
    written(target, mode, control, |file| {
        if archive.format.container == Container::Zip && holder == Holder::Zip {
            copy_zip(
                archive, file, target, level, &kept, additions, clock, control,
            )
        } else {
            let mut sink = sink::sink(holder, level, file, target, clock, control)?;
            let relinked = copy_entries(archive, sink.as_mut(), &kept, additions, clock, control)?;
            put_additions(sink.as_mut(), additions)?;
            relink(sink.as_mut(), &relinked)?;
            sink.finish()
        }
    })
}

/// Copies the kept entries of a ZIP archive into a new one as they are
/// stored, then adds `additions`. The archive's reader answers where each
/// entry's stored bytes are, held to its listing ([`reading::records`]);
/// the bytes themselves are copied from the archive's own descriptor
/// without being decoded or parsed.
#[expect(
    clippy::too_many_arguments,
    reason = "one rewrite of a ZIP archive, as rewrite's"
)]
fn copy_zip(
    archive: &Archive,
    file: &File,
    target: &Path,
    level: Level,
    kept: &[(&Entry, Name)],
    additions: &[Addition],
    clock: &dyn Clock,
    control: &Control,
) -> Result<(), Error> {
    let positions: Vec<usize> = kept.iter().map(|(entry, _)| entry.position).collect();
    let records = reading::records(archive, &positions, control)?;
    // Each entry is copied whole as it is stored, read through a reader
    // that stops when the operation does.
    let mut source = BufReader::new(Stoppable {
        inner: archive.source()?,
        control,
    });
    let failed = |error| copy_failed(control, &archive.path, target, error);
    let mut writer = ZipWriter::new(file).map_err(failed)?;
    for ((entry, path), record) in kept.iter().zip(&records) {
        control.checked()?;
        let name = path.to_string();
        writer
            .copy(&mut source, &record.stored, &name)
            .map_err(failed)?;
        control.advance(entry.size.unwrap_or(0));
    }
    let mut sink = sink::zip(writer, level, target, clock, control);
    put_additions(sink.as_mut(), additions)?;
    sink.finish()
}

/// What a failure of copying a ZIP archive's entries from `source` into
/// `target` is said as: [`Error::Cancelled`] where `control` was
/// cancelled; a failure to write, or an entry the new archive cannot hold,
/// the new archive's; anything else -- its stored bytes cut short -- the
/// old one's.
fn copy_failed(control: &Control, source: &Path, target: &Path, error: ZipError) -> Error {
    reading::settled(
        control,
        match error {
            ZipError::Write(_) | ZipError::Unwritable { .. } => sink::zip_error(target, error),
            other => damaged(
                source,
                sink::zip_cause(other, std::io::ErrorKind::InvalidData),
            ),
        },
    )
}

/// A hard link kept whose file an addition replaces, put after the
/// additions: its name, its permission bits and time, and the addition.
type Relinked<'a> = (Name, Meta, &'a Addition);

/// Reads the kept entries of `archive` through and puts each into `sink`
/// under its new name. A hard link the sink cannot hold is put as a copy
/// of the file it links, read in a second pass; one whose file an addition
/// replaces is returned, to be put after the additions.
fn copy_entries<'a>(
    archive: &Archive,
    sink: &mut dyn Sink,
    kept: &[(&Entry, Name)],
    additions: &'a [Addition],
    clock: &dyn Clock,
    control: &Control,
) -> Result<Vec<Relinked<'a>>, Error> {
    let names: BTreeMap<usize, &Name> = kept
        .iter()
        .map(|(entry, path)| (entry.position, path))
        .collect();
    let mut copies: Vec<(usize, Name, Meta)> = Vec::new();
    let mut relinked: Vec<Relinked<'a>> = Vec::new();
    let unreadable = |source| damaged(&archive.path, source);
    reading::visit(archive, &names, control, &mut |entry, path, data| {
        let meta = meta_of(entry, clock);
        match &entry.kind {
            EntryKind::Folder => sink.put(path, meta, Payload::Folder),
            EntryKind::File => sink.put(
                path,
                meta,
                Payload::File {
                    size: entry.size.unwrap_or(0),
                    data,
                    unreadable: &unreadable,
                },
            ),
            EntryKind::SymbolicLink(target) => sink.put(path, meta, Payload::Link(target)),
            EntryKind::HardLink(original) => {
                // A link to a file an addition replaces links the new file,
                // as the link's name in the folder added from would; one to
                // an entry deleted goes with it (F15); one the format
                // cannot hold becomes a copy of its file.
                if let Some(addition) = additions.iter().find(|addition| {
                    addition.path == *original && matches!(addition.kind, AdditionKind::File { .. })
                }) {
                    relinked.push(((*path).clone(), meta, addition));
                    return Ok(());
                }
                let Some((kept_entry, kept_path)) = kept
                    .iter()
                    .find(|(kept_entry, _)| kept_entry.path == *original)
                else {
                    return Ok(());
                };
                if !sink.hard_link(path, meta, kept_path)? {
                    copies.push((kept_entry.position, (*path).clone(), meta));
                }
                Ok(())
            }
            EntryKind::Special => Ok(()),
        }
    })?;
    // Each copy is read on its own: two links to one file are two copies.
    for (position, path, meta) in copies {
        let one = BTreeMap::from([(position, (path, meta))]);
        reading::visit(archive, &one, control, &mut |entry, (path, meta), data| {
            sink.put(
                path,
                *meta,
                Payload::File {
                    size: entry.size.unwrap_or(0),
                    data,
                    unreadable: &unreadable,
                },
            )
        })?;
    }
    Ok(relinked)
}

/// Puts every addition into `sink`, each file read from its source,
/// opened from the folders the one before it was opened from.
fn put_additions(sink: &mut dyn Sink, additions: &[Addition]) -> Result<(), Error> {
    let mut opener = Opener::default();
    for addition in additions {
        let meta = Meta {
            mode: addition.mode,
            modified: addition.modified,
        };
        put_addition(sink, addition, &addition.path, meta, &mut opener)?;
    }
    Ok(())
}

/// Puts the links whose file an addition replaced, after the additions:
/// each a hard link to the new file, or a copy of it where the sink holds
/// no hard link.
fn relink(sink: &mut dyn Sink, relinked: &[Relinked<'_>]) -> Result<(), Error> {
    let mut opener = Opener::default();
    for (path, meta, addition) in relinked {
        if !sink.hard_link(path, *meta, &addition.path)? {
            put_addition(sink, addition, path, *meta, &mut opener)?;
        }
    }
    Ok(())
}

/// Puts `addition` into `sink` as `path` with `meta`, a file read from its
/// source, opened from the folders `opener` holds.
fn put_addition(
    sink: &mut dyn Sink,
    addition: &Addition,
    path: &Name,
    meta: Meta,
    opener: &mut Opener,
) -> Result<(), Error> {
    match &addition.kind {
        AdditionKind::Folder => sink.put(path, meta, Payload::Folder),
        AdditionKind::Link(target) => sink.put(path, meta, Payload::Link(target)),
        AdditionKind::File { size } => {
            let unreadable = unreadable_source(addition);
            let file = source_file(addition, *size, opener)?;
            let mut data = BufReader::new(file);
            sink.put(
                path,
                meta,
                Payload::File {
                    size: *size,
                    data: &mut data,
                    unreadable: &unreadable,
                },
            )
        }
    }
}

/// The file `addition` adds, opened as the walk reached it -- from the
/// chosen folder, through no link, without waiting on a pipe put there
/// since it was gathered ([`Addition::opened`], from the folders `opener`
/// holds) -- and still the very file gathered -- its device and inode -- of
/// `size` bytes: whatever was put in its place or in the place of a folder
/// above it since, the file read is the one the person chose, or none, and
/// nothing else was opened.
pub(crate) fn source_file(
    addition: &Addition,
    size: u64,
    opener: &mut Opener,
) -> Result<File, Error> {
    let file = File::from(addition.opened(opener)?);
    let metadata = file.metadata().map_err(unreadable_source(addition))?;
    if !metadata.is_file()
        || (metadata.dev(), metadata.ino()) != addition.identity
        || metadata.len() != size
    {
        return Err(Error::Changed {
            path: addition.source(),
        });
    }
    Ok(file)
}

/// The error of `addition`'s source, which could not be read for the
/// error it is given: the one way an addition's file is said unreadable,
/// whether opening or reading it failed.
pub(crate) fn unreadable_source(addition: &Addition) -> impl Fn(io::Error) -> Error + '_ {
    |source| Error::Source {
        path: addition.source(),
        source,
    }
}

/// The permission bits and time an entry is written with.
fn meta_of(entry: &Entry, clock: &dyn Clock) -> Meta {
    let fallback = if entry.is_folder() { 0o755 } else { 0o644 };
    Meta {
        mode: entry.mode.unwrap_or(fallback),
        modified: entry
            .modified
            .and_then(|modified| modified.unix(clock))
            .unwrap_or(0),
    }
}

/// The bytes the additions' files hold.
fn added_size(additions: &[Addition]) -> u64 {
    additions
        .iter()
        .map(|addition| match addition.kind {
            AdditionKind::File { size } => size,
            _ => 0,
        })
        .fold(0, u64::saturating_add)
}

/// A new archive at `target`, given `mode`, written by `write` beside it
/// ([`beside`]) and put in place once whole. Where it is not -- `write` or
/// the commit failed, or Stop -- and the replacement could not remove what
/// it wrote under a name of its own, the register's mark is kept for the next
/// start to sweep.
fn written(
    target: &Path,
    mode: u32,
    control: &Control,
    write: impl FnOnce(&File) -> Result<(), Error>,
) -> Result<(), Error> {
    let (replacement, folder, prefix) = beside(target, mode, control)?;
    let result =
        write(replacement.file()).and_then(|()| replacement.commit().map_err(writer_error(target)));
    if result.is_err()
        && let Some(register) = control.register()
        && left(folder, &prefix)
    {
        register.keep();
    }
    result
}

/// The new archive's replacement of what is at `target`, given `mode`,
/// with its folder and the prefix of a name of its own: the folder
/// recorded in the control's register first ([`crate::register`]), so that
/// where the file system gives the file a name -- one of the mark's
/// token's ([`Partial::Archive`]) -- a later start removes what a process
/// killed before the commit left.
fn beside<'a>(
    target: &'a Path,
    mode: u32,
    control: &Control,
) -> Result<(Replacement, &'a Path, String), Error> {
    let folder = directory_of(target);
    let token = control
        .register()
        .and_then(|register| register.marked(folder).ok())
        .unwrap_or_else(register::unrecorded);
    let prefix = Partial::Archive.prefix(&token);
    let replacement = Replacement::beside_with_prefix(
        target,
        Attributes::mode(mode),
        Existing::Replaced,
        &prefix,
    )
    .map_err(writer_error(target))?;
    Ok((replacement, folder, prefix))
}

/// Whether `folder` holds a name beginning `prefix`: what a replacement
/// could not remove.
fn left(folder: &Path, prefix: &str) -> bool {
    fs::read_dir(folder)
        .into_iter()
        .flatten()
        .flatten()
        .any(|entry| {
            entry
                .file_name()
                .as_encoded_bytes()
                .starts_with(prefix.as_bytes())
        })
}

#[cfg(test)]
mod tests {
    use std::fs::{self, File};
    use std::io::{self, Read, Write as _};
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};

    use atomos_archive::name::{Bounds, Form, Name};
    use atomos_archive::zip;

    use super::sink::{self, Holder, Meta, writer_error};
    use super::{beside, copy_failed, relink, source_file, written};
    use crate::codec::Level;
    use crate::control::{Control, Limits};
    use crate::error::Error;
    use crate::register::{Partial, Register};
    use crate::sources::{self, Addition, AdditionKind, Opener};
    use crate::time::Utc;

    /// The member's name `name`, read normalised within the default bounds.
    fn member_name(name: &str) -> Name {
        Name::read(name.as_bytes(), Form::Normalised, Bounds::default())
            .unwrap_or_else(|refusal| panic!("{refusal:?}"))
    }

    /// Requirement: a file gathered beneath a chosen folder is read as the
    /// walk reached it, never by its path name: a folder on its way replaced
    /// by a symbolic link since it was gathered is refused as changed and
    /// nothing beneath the link is opened -- here the very folder, moved,
    /// so that its file keeps its device, inode and size and only the way
    /// to it tells (technique: state transition, the swap made between
    /// gathering and reading; oracle: open(2)'s `O_NOFOLLOW` on each
    /// name, which refuses the link before anything is opened).
    #[test]
    fn a_folder_swapped_for_a_link_after_gathering_opens_nothing_beneath_it() {
        let folder =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let share = folder.path().join("share");
        fs::create_dir_all(share.join("sub"))
            .and_then(|()| fs::write(share.join("sub/data"), "data"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let found = sources::gathered(
            std::slice::from_ref(&share),
            &Name::root(),
            &Limits::default(),
            &Control::new(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let addition = found
            .additions
            .iter()
            .find(|addition| addition.path.to_string() == "share/sub/data")
            .unwrap_or_else(|| panic!("not gathered: {found:?}"));
        // As gathered, it is read.
        let mut data = String::new();
        source_file(addition, 4, &mut Opener::default())
            .and_then(|mut file| {
                file.read_to_string(&mut data)
                    .map_err(super::unreadable_source(addition))
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(data, "data");
        atomos_syscall_process::replacement::moved(
            atomos_syscall_process::replacement::Name::path(&share.join("sub")),
            atomos_syscall_process::replacement::Name::path(&folder.path().join("moved")),
            atomos_syscall_process::replacement::Existing::Refused,
        )
        .and_then(|()| std::os::unix::fs::symlink(folder.path().join("moved"), share.join("sub")))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        match source_file(addition, 4, &mut Opener::default()) {
            Err(Error::Changed { path }) => assert_eq!(path, share.join("sub/data")),
            other => panic!("not refused: {other:?}"),
        }
    }

    /// Requirement: a file that fails as it is read -- opened as gathered,
    /// still the very file -- is said as a source that cannot be read, with
    /// the system's reason (technique: error guessing; oracle: proc(5), whose
    /// `/proc/self/mem` is a regular file of no size that answers `EIO` at
    /// the address 0, which no process maps). A file compressed alone is
    /// read to its end, whatever size it said; an archive of many reads no
    /// more than the size, here none.
    #[test]
    fn a_file_that_fails_as_it_is_read_is_said_unreadable() {
        let folder =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let memory = PathBuf::from("/proc/self/mem");
        let found = sources::gathered(
            std::slice::from_ref(&memory),
            &Name::root(),
            &Limits::default(),
            &Control::new(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let (kind, _) =
            crate::format::by_name("memory.gz").unwrap_or_else(|| panic!("no type for gzip"));
        match super::create(
            &folder.path().join("memory.gz"),
            kind.format,
            Level::default(),
            &found.additions,
            &Utc,
            &Control::new(),
        ) {
            Err(Error::Source { path, source }) => {
                assert_eq!(path, memory);
                assert_eq!(
                    source.raw_os_error(),
                    Some(atomos_syscall_process::Errno::IO.raw_os_error()),
                    "{source}"
                );
            }
            other => panic!("not said: {other:?}"),
        }
    }

    /// Requirement: a new archive holds every file gathered beneath a
    /// chosen folder, each read through the folders the file before it was
    /// read through (measurement 0538). Technique: scenario -- two files
    /// in one folder three deep and one beside the folder, written as a
    /// tar. Oracle: the tar format, which holds each member's name and
    /// bytes as they are.
    #[test]
    fn a_new_archive_holds_every_file_gathered_beneath_a_folder() {
        let folder =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let top = folder.path().join("top");
        fs::create_dir_all(top.join("a/b/c"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        for (name, content) in [
            ("a/b/c/one", "the first file's bytes"),
            ("a/b/c/two", "the second file's bytes"),
            ("a/beside", "the third file's bytes"),
        ] {
            fs::write(top.join(name), content)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        let found = sources::gathered(
            std::slice::from_ref(&top),
            &Name::root(),
            &Limits::default(),
            &Control::new(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let (kind, _) =
            crate::format::by_name("top.tar").unwrap_or_else(|| panic!("no type for tar"));
        let target = folder.path().join("top.tar");
        super::create(
            &target,
            kind.format,
            Level::default(),
            &found.additions,
            &Utc,
            &Control::new(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let written =
            fs::read(&target).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        for held in [
            "top/a/b/c/one",
            "the first file's bytes",
            "top/a/b/c/two",
            "the second file's bytes",
            "top/a/beside",
            "the third file's bytes",
        ] {
            assert!(
                written
                    .windows(held.len())
                    .any(|window| window == held.as_bytes()),
                "the archive holds no {held:?}"
            );
        }
    }

    #[test]
    fn a_link_to_a_replaced_file_becomes_a_copy_where_links_are_not_held() {
        let folder =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let source = folder.path().join("data");
        fs::write(&source, "new").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let status =
            fs::metadata(&source).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let addition = Addition {
            chosen: source,
            beneath: PathBuf::new(),
            path: member_name("data"),
            kind: AdditionKind::File { size: 3 },
            mode: 0o644,
            modified: 0,
            identity: (status.dev(), status.ino()),
        };
        let target = folder.path().join("links.zip");
        let file =
            File::create(&target).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let control = Control::new();
        let mut zip = sink::sink(Holder::Zip, Level::Fast, &file, &target, &Utc, &control)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let meta = Meta {
            mode: 0o644,
            modified: 0,
        };
        relink(zip.as_mut(), &[(member_name("again"), meta, &addition)])
            .and_then(|()| zip.finish())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut input =
            File::open(&target).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let archive = atomos_archive_read::zip::read(
            &mut input,
            &atomos_archive_read::limits::Limits::default(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let again = archive
            .entries
            .iter()
            .find(|entry| entry.name == "again")
            .unwrap_or_else(|| panic!("no entry `again`"));
        let mut copied = String::new();
        again
            .data(&mut input)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .read_to_string(&mut copied)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(copied, "new");
    }

    #[test]
    fn a_failure_of_copying_a_zip_archive_is_said_as_the_archive_s_it_is() {
        let (source, target) = (Path::new("old.zip"), Path::new("new.zip"));
        let control = Control::new();
        for (error, new) in [
            (zip::Error::Write(io::ErrorKind::StorageFull.into()), true),
            (
                zip::Error::Unwritable {
                    name: "a".to_owned(),
                    why: "has a name ZIP cannot hold",
                },
                true,
            ),
            (zip::Error::Short("entry"), false),
        ] {
            let said = copy_failed(&control, source, target, error);
            let whose = match &said {
                Error::Write { path, .. } => Some((path.as_path(), true)),
                Error::Damaged { path, .. } => Some((path.as_path(), false)),
                _ => None,
            };
            let expected = if new { target } else { source };
            assert_eq!(
                whose,
                Some((expected, new)),
                "{}",
                atomos_error::said(&said)
            );
        }
        control.cancel();
        let stopped = copy_failed(
            &control,
            source,
            target,
            zip::Error::Read(io::Error::other("the operation was stopped")),
        );
        assert!(
            matches!(stopped, Error::Cancelled),
            "{}",
            atomos_error::said(&stopped)
        );
    }

    /// Verifies: REQ-FILE-4; the port's item 24
    /// (`docs/desktop/ports/file-roller.md`). Technique: state transition
    /// -- a new archive's replacement made, its holder ended without
    /// committing it, the next start's sweep; a write that fails where a
    /// file of the replacement's own name stays, and one that leaves none.
    /// Oracle: specification -- the folder is in the holder's mark before
    /// the file is made, a file under the archive prefix of the mark's
    /// token is swept, the mark is kept exactly where such a file stays,
    /// and the replacement committed is the target.
    #[test]
    fn a_new_archive_s_folder_is_recorded_before_its_file_is_made() {
        let folder =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let marks = folder.path().join("register");
        let control = Control::new().recorded_in(Register::at(&marks));
        let target = folder.path().join("new.tar");
        let (replacement, in_folder, prefix) = beside(&target, 0o640, &control)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(in_folder, folder.path());
        let token = fs::read_dir(&marks)
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .next()
            .unwrap_or_else(|| panic!("no mark"));
        assert_eq!(prefix, Partial::Archive.prefix(&token));
        let mut listed = vec![0];
        listed.extend_from_slice(folder.path().as_os_str().as_encoded_bytes());
        listed.push(0);
        assert_eq!(fs::read(marks.join(&token)).ok(), Some(listed));
        // What a writer killed before its commit leaves under a name of the
        // replacement's own, the next start removes.
        let left = folder.path().join(format!("{prefix}0123456789abcdef"));
        fs::write(&left, b"half").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        drop(replacement);
        if let Some(register) = control.register() {
            register.keep();
        }
        drop(control);
        assert_eq!(Register::at(&marks).swept().ok(), Some(vec![left]));
        // A write that fails: the mark kept where a file of the
        // replacement's own name stays -- one it could not remove -- and
        // gone with its holder where none does.
        for stays in [true, false] {
            let control = Control::new().recorded_in(Register::at(&marks));
            let mut stayed = None;
            let failed = written(&target, 0o640, &control, |_| {
                if stays {
                    let token = fs::read_dir(&marks)
                        .into_iter()
                        .flatten()
                        .flatten()
                        .map(|entry| entry.file_name().to_string_lossy().into_owned())
                        .next()
                        .unwrap_or_default();
                    let path = folder.path().join(format!(
                        "{}fedcba9876543210",
                        Partial::Archive.prefix(&token)
                    ));
                    fs::write(&path, b"half")
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                    stayed = Some(path);
                }
                Err(Error::Cancelled)
            });
            assert!(matches!(failed, Err(Error::Cancelled)), "{failed:?}");
            drop(control);
            assert_eq!(
                Register::at(&marks).swept().ok(),
                Some(stayed.into_iter().collect::<Vec<_>>())
            );
            assert_eq!(fs::read_dir(&marks).map(Iterator::count).ok(), Some(0));
        }
        // With no register, or one that cannot be written -- a file where its
        // folder would be --, the replacement is made under a token no sweep
        // takes, and commits all the same.
        let no_folder = folder.path().join("notes.txt");
        fs::write(&no_folder, b"").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        for (control, contents) in [
            (Control::new(), b"first"),
            (
                Control::new().recorded_in(Register::at(&no_folder)),
                b"again",
            ),
        ] {
            written(&target, 0o640, &control, |mut file| {
                file.write_all(contents).map_err(writer_error(&target))
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!(fs::read(&target).ok(), Some(contents.to_vec()));
        }
    }
}

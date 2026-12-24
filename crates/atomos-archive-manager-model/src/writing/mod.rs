// SPDX-License-Identifier: GPL-3.0-or-later

//! Making and changing archives (upstream's `fr_archive_create`,
//! `fr_archive_add_files`, `fr_archive_remove`, `fr_archive_rename` and
//! "Save As", `src/fr-archive-libarchive.c`'s `_fr_archive_libarchive_save`).
//!
//! An archive is never changed in place. The new one is written beside it,
//! in the same folder, flushed to the disk and then renamed over it, with
//! the old one's permission bits: a failure, a full disk or Stop leaves the
//! old archive as it was. Upstream wrote beside it too, but renamed the new
//! one over the old even where the old could not be read through, so that a
//! damaged archive lost the entries after the damage (its
//! `_fr_archive_libarchive_save` committed before it looked at the read's
//! result), and gave the new one the default permission bits, so that a
//! private archive became readable by everyone.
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

use atomos_archive::zip::{Error as ZipError, Writer as ZipWriter};

use crate::codec::Level;
use crate::control::Control;
use crate::entry::{Entry, EntryKind};
use crate::error::Error;
use crate::format::{Container, Format};
use crate::naming;
use crate::path::EntryPath;
use crate::reading::{self, Archive, Stoppable, damaged};
use crate::register::{self, Partial, Register};
use crate::sources::{Addition, AdditionKind};
use crate::time::Clock;
use sink::{Holder, Meta, Payload, Sink, writer_error};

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
        let (file, temporary) = beside(target, control)?;
        sink::compressed(
            addition,
            *size,
            format.compression,
            level,
            file,
            target,
            control,
        )?;
        return settle(temporary, target, None);
    };
    let (file, temporary) = beside(target, control)?;
    let mut sink = sink::sink(holder, level, file, target, clock, control)?;
    put_additions(sink.as_mut(), additions)?;
    sink.finish()?;
    settle(temporary, target, None)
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
    let replaced: Vec<&EntryPath> = additions.iter().map(|addition| &addition.path).collect();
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
    from: &EntryPath,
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
/// `additions`, and renames it over what is at `target`.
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
    keep: &dyn Fn(&Entry) -> Option<EntryPath>,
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
    let kept: Vec<(&Entry, EntryPath)> = archive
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
    let (file, temporary) = beside(target, control)?;
    if archive.format.container == Container::Zip && holder == Holder::Zip {
        copy_zip(
            archive, file, target, level, &kept, additions, clock, control,
        )?;
    } else {
        let mut sink = sink::sink(holder, level, file, target, clock, control)?;
        let relinked = copy_entries(archive, sink.as_mut(), &kept, additions, clock, control)?;
        put_additions(sink.as_mut(), additions)?;
        relink(sink.as_mut(), &relinked)?;
        sink.finish()?;
    }
    let mode = fs::metadata(&archive.path)
        .ok()
        .map(|metadata| metadata.permissions());
    settle(temporary, target, mode)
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
    file: File,
    target: &Path,
    level: Level,
    kept: &[(&Entry, EntryPath)],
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
                std::io::Error::new(std::io::ErrorKind::InvalidData, other),
            ),
        },
    )
}

/// A hard link kept whose file an addition replaces, put after the
/// additions: its name, its permission bits and time, and the addition.
type Relinked<'a> = (EntryPath, Meta, &'a Addition);

/// Reads the kept entries of `archive` through and puts each into `sink`
/// under its new name. A hard link the sink cannot hold is put as a copy
/// of the file it links, read in a second pass; one whose file an addition
/// replaces is returned, to be put after the additions.
fn copy_entries<'a>(
    archive: &Archive,
    sink: &mut dyn Sink,
    kept: &[(&Entry, EntryPath)],
    additions: &'a [Addition],
    clock: &dyn Clock,
    control: &Control,
) -> Result<Vec<Relinked<'a>>, Error> {
    let names: BTreeMap<usize, &EntryPath> = kept
        .iter()
        .map(|(entry, path)| (entry.position, path))
        .collect();
    let mut copies: Vec<(usize, EntryPath, Meta)> = Vec::new();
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

/// Puts every addition into `sink`, each file read from its source.
fn put_additions(sink: &mut dyn Sink, additions: &[Addition]) -> Result<(), Error> {
    for addition in additions {
        let meta = Meta {
            mode: addition.mode,
            modified: addition.modified,
        };
        put_addition(sink, addition, &addition.path, meta)?;
    }
    Ok(())
}

/// Puts the links whose file an addition replaced, after the additions:
/// each a hard link to the new file, or a copy of it where the sink holds
/// no hard link.
fn relink(sink: &mut dyn Sink, relinked: &[Relinked<'_>]) -> Result<(), Error> {
    for (path, meta, addition) in relinked {
        if !sink.hard_link(path, *meta, &addition.path)? {
            put_addition(sink, addition, path, *meta)?;
        }
    }
    Ok(())
}

/// Puts `addition` into `sink` as `path` with `meta`, a file read from its
/// source.
fn put_addition(
    sink: &mut dyn Sink,
    addition: &Addition,
    path: &EntryPath,
    meta: Meta,
) -> Result<(), Error> {
    match &addition.kind {
        AdditionKind::Folder => sink.put(path, meta, Payload::Folder),
        AdditionKind::Link(target) => sink.put(path, meta, Payload::Link(target)),
        AdditionKind::File { size } => {
            let unreadable = unreadable_source(addition);
            let file = source_file(addition, *size)?;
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
/// since it was gathered ([`Addition::opened`]) -- and still the very file
/// gathered -- its device and inode -- of `size` bytes: whatever was put in
/// its place or in the place of a folder above it since, the file read is
/// the one the person chose, or none, and nothing else was opened.
pub(crate) fn source_file(addition: &Addition, size: u64) -> Result<File, Error> {
    let file = File::from(addition.opened()?);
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

/// A new file beside `target`, in its folder, removed again unless it is
/// renamed over it; its folder recorded in the control's register first
/// ([`crate::register`]), so that a later start removes it where this process
/// is killed before.
fn beside<'a>(target: &Path, control: &'a Control) -> Result<(File, Beside<'a>), Error> {
    // A name without a folder is in the current one: the empty path
    // tempfile makes its file under.
    let folder = target.parent().unwrap_or(target);
    let token = control
        .register()
        .and_then(|register| register.marked(folder).ok())
        .unwrap_or_else(register::unrecorded);
    let temporary = tempfile::Builder::new()
        .prefix(&Partial::Archive.prefix(&token))
        .suffix(register::SUFFIX)
        .tempfile_in(folder)
        .map_err(|source| Error::Write {
            path: target.to_owned(),
            source,
        })?;
    let (file, path) = temporary.into_parts();
    Ok((
        file,
        Beside {
            path: Some(path),
            register: control.register(),
        },
    ))
}

/// The new archive's file beside its target while it is written: removed
/// when dropped unless it was renamed over the target, and where it
/// cannot be, its mark kept for the next start to sweep.
struct Beside<'a> {
    /// The file's path, until it is renamed.
    path: Option<tempfile::TempPath>,
    /// The register its folder is recorded in.
    register: Option<&'a Register>,
}

impl Beside<'_> {
    /// The file's path.
    fn path(&self) -> &Path {
        self.path.as_deref().unwrap_or(Path::new(""))
    }
}

impl Drop for Beside<'_> {
    fn drop(&mut self) {
        if let Some(path) = self.path.take()
            && path.close().is_err()
            && let Some(register) = self.register
        {
            register.keep();
        }
    }
}

/// Renames the written archive over `target`, with `permissions` where an
/// old archive had them, and has the folder's own record of the new name
/// written to the disk, so that a power loss after it leaves the new
/// archive, not the old or none.
fn settle(
    mut temporary: Beside<'_>,
    target: &Path,
    permissions: Option<fs::Permissions>,
) -> Result<(), Error> {
    let unwritable = writer_error(target);
    if let Some(permissions) = permissions {
        fs::set_permissions(temporary.path(), permissions).map_err(&unwritable)?;
    }
    let path = temporary
        .path
        .take()
        .ok_or(io::Error::from(io::ErrorKind::NotFound))
        .map_err(&unwritable)?;
    // A file that cannot be renamed goes back, to be removed as it goes.
    path.persist(target).map_err(|error| {
        temporary.path = Some(error.path);
        unwritable(error.error)
    })?;
    synced_folder(target).map_err(unwritable)
}

/// Has the folder `path` is in write its entries to the disk: what a rename
/// in it changed.
fn synced_folder(path: &Path) -> Result<(), io::Error> {
    let folder = match path.parent() {
        Some(folder) if !folder.as_os_str().is_empty() => folder,
        _ => Path::new("."),
    };
    File::open(folder)?.sync_all()
}

#[cfg(test)]
mod tests {
    use std::fs::{self, File};
    use std::io::{self, Read};
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};

    use atomos_archive::zip;

    use super::sink::{self, Holder, Meta};
    use super::{beside, copy_failed, relink, settle, source_file, synced_folder};
    use crate::codec::Level;
    use crate::control::{Control, Limits};
    use crate::error::Error;
    use crate::path::EntryPath;
    use crate::register::{self, Partial, Register, SUFFIX};
    use crate::sources::{self, Addition, AdditionKind};
    use crate::time::Utc;

    /// The entry path of `name`.
    fn entry_path(name: &str) -> EntryPath {
        EntryPath::read(name.as_bytes(), &Limits::default())
            .unwrap_or_else(|refusal| panic!("{refusal:?}"))
    }

    /// Requirement: a file gathered beneath a chosen folder is read as the
    /// walk reached it, never by its path name: a folder on its way replaced
    /// by a symbolic link since it was gathered is refused as changed and
    /// nothing beneath the link is opened -- here the very folder, moved,
    /// so that its file keeps its device, inode and size and only the way
    /// to it tells (technique: state transition, the swap made between
    /// gathering and reading; oracle: openat2(2)'s `RESOLVE_NO_SYMLINKS`,
    /// which refuses the link before anything is opened).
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
            &EntryPath::root(),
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
        source_file(addition, 4)
            .and_then(|mut file| {
                file.read_to_string(&mut data)
                    .map_err(super::unreadable_source(addition))
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(data, "data");
        fs::rename(share.join("sub"), folder.path().join("moved"))
            .and_then(|()| {
                std::os::unix::fs::symlink(folder.path().join("moved"), share.join("sub"))
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        match source_file(addition, 4) {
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
            &EntryPath::root(),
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
            path: entry_path("data"),
            kind: AdditionKind::File { size: 3 },
            mode: 0o644,
            modified: 0,
            identity: (status.dev(), status.ino()),
        };
        let target = folder.path().join("links.zip");
        let file =
            File::create(&target).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let control = Control::new();
        let mut zip = sink::sink(Holder::Zip, Level::Fast, file, &target, &Utc, &control)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let meta = Meta {
            mode: 0o644,
            modified: 0,
        };
        relink(zip.as_mut(), &[(entry_path("again"), meta, &addition)])
            .and_then(|()| zip.finish())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut input =
            File::open(&target).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let archive =
            atomos_archive::zip::read(&mut input, &atomos_archive::limits::Limits::default())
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

    #[test]
    fn a_new_archive_s_folder_is_recorded_before_its_file_is_made() {
        let folder =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let register = folder.path().join("register");
        let control = Control::new().recorded_in(Register::at(&register));
        let target = folder.path().join("new.tar");
        let (file, partial) = beside(&target, &control)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        drop(file);
        let token = fs::read_dir(&register)
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .next()
            .unwrap_or_else(|| panic!("no mark"));
        let mut listed = vec![0];
        listed.extend_from_slice(folder.path().as_os_str().as_encoded_bytes());
        listed.push(0);
        assert_eq!(fs::read(register.join(&token)).ok(), Some(listed));
        let name = partial
            .path()
            .file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
        assert!(
            name.starts_with(&Partial::Archive.prefix(&token)) && name.ends_with(SUFFIX),
            "{name}"
        );
        let written = partial.path().to_path_buf();
        settle(partial, &target, None)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(target.is_file());
        assert!(!written.exists());
        // With no register, or one that cannot be written, the file is made
        // under a token no sweep takes.
        for control in [
            Control::new(),
            Control::new().recorded_in(Register::at(&target)),
        ] {
            let (_, partial) = beside(&target, &control)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let name = partial
                .path()
                .file_name()
                .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
            assert!(
                name.starts_with(&Partial::Archive.prefix(&register::unrecorded())),
                "{name}"
            );
        }
        // One that cannot be removed as it goes keeps its mark for the next
        // start; one renamed is gone from beside its target.
        let register = Register::at(folder.path().join("kept"));
        let kept = Control::new().recorded_in(register);
        let shut = folder.path().join("shut");
        fs::create_dir(&shut).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let (_, partial) = beside(&shut.join("new.tar"), &kept)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let left = partial.path().to_path_buf();
        let permitted = |mode| {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&shut, fs::Permissions::from_mode(mode))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        };
        permitted(0o555);
        drop(partial);
        permitted(0o755);
        assert!(left.exists());
        drop(kept);
        assert_eq!(
            Register::at(folder.path().join("kept")).swept().ok(),
            Some(vec![left])
        );
        // A name without a folder is synced in the current one, the root in
        // itself, and a folder that is not there cannot be.
        for synced in ["new.tar", "/"] {
            synced_folder(Path::new(synced))
                .unwrap_or_else(|error| panic!("{synced}: {}", atomos_error::said(&error)));
        }
        assert!(synced_folder(&folder.path().join("absent/new.tar")).is_err());
    }
}

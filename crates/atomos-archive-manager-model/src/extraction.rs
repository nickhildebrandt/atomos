// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `file-roller`: `src/fr-archive.c`, `src/fr-archive-libarchive.c`,
//! `src/dlg-extract.c`, `src/fr-window.c`; ported to Rust, planned before anything is written,
//! the conflicts asked first and a file cut short removed.
//!
//! Extracting entries into a folder (upstream's `fr_archive_extract`, the
//! extract dialog's options in `src/dlg-extract.c` and the overwrite
//! question of `src/fr-window.c`).
//!
//! An extraction is planned first: where each entry goes, whether it keeps
//! its folders or goes straight into the destination, and which names are
//! taken already -- the [`conflicts`] the program asks the person about
//! before anything is written, where upstream stopped the running command
//! for each one. Then it runs: the room it needs checked against the room
//! the destination has, the folders made, the files written beneath the
//! destination ([`crate::destination`]), the links made last, and each
//! folder's time set after what it holds. A file cut short by a failure or
//! by Stop is removed, never left half-written.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::{self, Write};
use std::time::{Duration, UNIX_EPOCH};

use crate::control::{Control, copied};
use crate::destination::{Batch, Destination, Unpublished};
use crate::entry::{Entry, EntryKind};
use crate::error::Error;
use crate::path::EntryPath;
use crate::reading::{self, Archive, damaged};
use crate::time::Clock;

/// The permission bits of a file whose archive keeps none.
const DEFAULT_MODE: u32 = 0o644;

/// Which files already in the destination an extraction replaces.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Replace {
    /// Every one.
    All,
    /// None.
    #[default]
    Nothing,
    /// Those the person chose, by the name they have in the destination.
    Chosen(HashSet<EntryPath>),
}

/// What to extract, and how.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Request {
    /// The places of the entries to extract; every entry where it is empty.
    pub positions: Vec<usize>,
    /// The folder whose contents go into the destination: the folder the
    /// person was in, so that `docs/a.txt` chosen in `docs` becomes `a.txt`.
    pub base: EntryPath,
    /// Whether entries keep the folders they lie in; otherwise every file
    /// goes straight into the destination.
    pub keep_structure: bool,
    /// Whether a file in the destination newer than the entry is kept.
    pub skip_newer: bool,
    /// Which files already there are replaced.
    pub replace: Replace,
}

/// Why an entry was not extracted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Skip {
    /// A file of its name is there, and was not to be replaced.
    Exists,
    /// A file of its name is there and newer.
    Newer,
    /// A folder is where the file would go.
    Folder,
    /// It is a device, a pipe or another special file.
    Special,
    /// It is encrypted.
    Encrypted,
    /// It is a hard link to an entry that was not extracted.
    LinkTarget,
}

/// A name in the destination that an entry would take.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Conflict {
    /// The name, relative to the destination.
    pub target: EntryPath,
    /// Whether what is there is newer than the entry.
    pub newer: bool,
}

/// What an extraction did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Report {
    /// The files and links made.
    pub made: usize,
    /// What was left out, and why.
    pub skipped: Vec<(EntryPath, Skip)>,
}

/// Where `entry` goes in the destination; nothing for a folder where
/// folders are not kept.
#[must_use]
pub(crate) fn target(entry: &Entry, request: &Request) -> Option<EntryPath> {
    if request.keep_structure {
        return Some(
            entry
                .path
                .below(&request.base)
                .unwrap_or_else(|| entry.path.clone()),
        );
    }
    if entry.is_folder() {
        return None;
    }
    EntryPath::root().child(entry.path.last()).ok()
}

/// The entries the request extracts, in the archive's order, each with
/// where it goes.
fn plan<'a>(archive: &'a Archive, request: &Request) -> Vec<(&'a Entry, EntryPath)> {
    let positions = if request.positions.is_empty() {
        archive.listing.all()
    } else {
        request.positions.clone()
    };
    let chosen: BTreeSet<usize> = positions.into_iter().collect();
    chosen
        .iter()
        .filter_map(|position| archive.listing.at(*position))
        .filter_map(|entry| target(entry, request).map(|target| (entry, target)))
        .collect()
}

/// The names in `destination` the request's files would take, each once.
///
/// # Errors
///
/// [`Error::Open`] where the destination cannot be looked into.
pub fn conflicts(
    archive: &Archive,
    request: &Request,
    destination: &Destination,
    clock: &dyn Clock,
) -> Result<Vec<Conflict>, Error> {
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    for (entry, target) in plan(archive, request) {
        if entry.is_folder() || !seen.insert(target.clone()) {
            continue;
        }
        let existing = destination
            .existing(&target)
            .map_err(|source| looked(destination, &target, source))?;
        if let Some(existing) = existing.filter(|existing| !existing.folder) {
            found.push(Conflict {
                newer: is_newer(existing.modified, entry, clock),
                target,
            });
        }
    }
    Ok(found)
}

/// Extracts what `request` says into `destination`.
///
/// # Errors
///
/// [`Error::NoSpace`] before anything is written where the files would not
/// fit, [`Error::Write`] where one cannot be made, [`Error::Damaged`] where
/// the archive cannot be read through, and [`Error::Cancelled`] where
/// `control` was cancelled.
pub fn extract(
    archive: &Archive,
    request: &Request,
    destination: &Destination,
    clock: &dyn Clock,
    control: &Control,
) -> Result<Report, Error> {
    let planned = plan(archive, request);
    let mut report = Report::default();
    let Writes {
        files,
        targets,
        copies,
        needed,
    } = writes(archive, &planned, &mut report);
    let available = destination.available();
    if let Some(available) = available.filter(|available| needed > *available) {
        return Err(Error::NoSpace { needed, available });
    }
    // What a file whose size the archive does not say -- a single
    // compressed file's -- may take: the room the files of known size
    // leave (F25).
    let spare = available.map_or(u64::MAX, |available| available.saturating_sub(needed));
    control.begin(needed);
    for (entry, target) in &planned {
        if entry.is_folder() {
            control.checked()?;
            destination
                .folder(target)
                .map_err(|source| written(destination, target, source))?;
        }
    }
    let mut made: HashSet<EntryPath> = HashSet::new();
    let mut made_files: HashSet<EntryPath> = HashSet::new();
    let mut batch = destination.batch(control.register());
    let said =
        |unpublished: Unpublished| written(destination, &unpublished.path, unpublished.source);
    let visited = reading::visit(archive, &files, control, &mut |entry, target, data| {
        let replace = match decided(destination, target, entry, request, &made, clock)? {
            Ok(replace) => replace,
            Err(skip) => {
                report.skipped.push((target.clone(), skip));
                return Ok(());
            }
        };
        write_file(
            archive,
            destination,
            entry,
            target,
            data,
            replace,
            entry.size.map_or(spare, |_| u64::MAX),
            clock,
            control,
            &mut batch,
        )?;
        made.insert(target.clone());
        made_files.insert(target.clone());
        report.made += 1;
        Ok(())
    });
    // Every whole file named, and its data on the disk -- where a later
    // entry failed too, as each was before it -- and before a link to it is
    // made: a hard link that replaces a file links data that is there.
    let published = batch.publish().map_err(said);
    visited?;
    published?;
    for (entry, target) in &planned {
        control.checked()?;
        if let EntryKind::SymbolicLink(link) = &entry.kind {
            match decided(destination, target, entry, request, &made, clock)? {
                Ok(replace) => {
                    batch.link(target, link, replace).map_err(said)?;
                    made.insert(target.clone());
                    report.made += 1;
                }
                Err(skip) => report.skipped.push((target.clone(), skip)),
            }
        }
        if let EntryKind::HardLink(original) = &entry.kind
            && !copies.contains(&entry.position)
        {
            let Some(original) = made_original(archive, original, &targets, &made_files) else {
                report.skipped.push((target.clone(), Skip::LinkTarget));
                continue;
            };
            match decided(destination, target, entry, request, &made, clock)? {
                Ok(replace) => {
                    batch.hard_link(target, original, replace).map_err(said)?;
                    made.insert(target.clone());
                    report.made += 1;
                }
                Err(skip) => report.skipped.push((target.clone(), skip)),
            }
        }
    }
    batch.publish().map_err(said)?;
    drop(batch);
    timed_folders(destination, &planned, clock);
    Ok(report)
}

/// What an extraction writes: its files by their places in the archive,
/// where each entry goes, the hard links written as a copy of a file not
/// chosen, and the bytes the files say they take.
#[derive(Debug, Default)]
struct Writes {
    /// Each file's place, and where it goes.
    files: BTreeMap<usize, EntryPath>,
    /// Each entry's place, and where it goes.
    targets: HashMap<usize, EntryPath>,
    /// The places of the hard links written as a copy.
    copies: HashSet<usize>,
    /// The bytes the files say they take.
    needed: u64,
}

/// What the entries `planned` write; those left out are said in `report`.
fn writes(archive: &Archive, planned: &[(&Entry, EntryPath)], report: &mut Report) -> Writes {
    let mut writes = Writes::default();
    let Writes {
        files,
        targets,
        copies,
        needed,
    } = &mut writes;
    let chosen: HashSet<usize> = planned.iter().map(|(entry, _)| entry.position).collect();
    for (entry, target) in planned {
        match &entry.kind {
            EntryKind::Special => report.skipped.push((target.clone(), Skip::Special)),
            _ if entry.encrypted => report.skipped.push((target.clone(), Skip::Encrypted)),
            EntryKind::File => {
                *needed = needed.saturating_add(entry.size.unwrap_or(0));
                files.insert(entry.position, target.clone());
            }
            // A hard link chosen without its file, as a member opened
            // alone is, gets the file's data under its own name; a later
            // link to the same file links that copy (upstream wrote a
            // link to nothing).
            EntryKind::HardLink(original) => {
                if let Some(file) = unchosen_file(archive, original, &chosen, targets) {
                    *needed = needed.saturating_add(file.size.unwrap_or(0));
                    files.insert(file.position, target.clone());
                    targets.insert(file.position, target.clone());
                    copies.insert(entry.position);
                }
            }
            _ => {}
        }
        targets.insert(entry.position, target.clone());
    }
    writes
}

/// The file a hard link names, where it is a file the extraction does not
/// write: not chosen -- before the link or after it, as an entry appended
/// again under the file's name is -- nor a link's copy yet.
fn unchosen_file<'a>(
    archive: &'a Archive,
    original: &EntryPath,
    chosen: &HashSet<usize>,
    targets: &HashMap<usize, EntryPath>,
) -> Option<&'a Entry> {
    archive
        .listing
        .item(original)
        .and_then(|item| item.entry)
        .and_then(|index| archive.listing.entries().get(index))
        .filter(|file| {
            file.kind == EntryKind::File
                && !file.encrypted
                && !chosen.contains(&file.position)
                && !targets.contains_key(&file.position)
        })
}

/// Where the file a hard link names was written by this extraction; `None`
/// where it was not, which the link may not point at.
fn made_original<'a>(
    archive: &Archive,
    original: &EntryPath,
    targets: &'a HashMap<usize, EntryPath>,
    made_files: &HashSet<EntryPath>,
) -> Option<&'a EntryPath> {
    archive
        .listing
        .item(original)
        .and_then(|item| item.entry)
        .and_then(|index| archive.listing.entries().get(index))
        .and_then(|original| targets.get(&original.position))
        .filter(|original| made_files.contains(*original))
}

/// Gives the folders made their times, deepest first, after everything in
/// them was written.
fn timed_folders(destination: &Destination, planned: &[(&Entry, EntryPath)], clock: &dyn Clock) {
    for (entry, target) in planned.iter().rev() {
        if let Some(seconds) = entry
            .is_folder()
            .then(|| entry.modified.and_then(|modified| modified.unix(clock)))
            .flatten()
        {
            // A folder's time is a courtesy: one that cannot be set leaves
            // the folder as it is.
            let _ = destination.touch(target, seconds);
        }
    }
}

/// Whether the entry may take `target`, and whether it replaces what is
/// there; the reason to skip it otherwise.
fn decided(
    destination: &Destination,
    target: &EntryPath,
    entry: &Entry,
    request: &Request,
    made: &HashSet<EntryPath>,
    clock: &dyn Clock,
) -> Result<Result<bool, Skip>, Error> {
    // A name this extraction wrote already is the archive's own: its later
    // entry of that name replaces it, as tar does.
    if made.contains(target) {
        return Ok(Ok(true));
    }
    let existing = destination
        .existing(target)
        .map_err(|source| looked(destination, target, source))?;
    let Some(existing) = existing else {
        return Ok(Ok(false));
    };
    if existing.folder {
        return Ok(Err(Skip::Folder));
    }
    if request.skip_newer && is_newer(existing.modified, entry, clock) {
        return Ok(Err(Skip::Newer));
    }
    let replace = match &request.replace {
        Replace::All => true,
        Replace::Nothing => false,
        Replace::Chosen(chosen) => chosen.contains(target),
    };
    Ok(if replace { Ok(true) } else { Err(Skip::Exists) })
}

/// Writes one file's data, at most `room` bytes of it, under a hidden name,
/// and hands it to `batch` to take its own; removes it again where that
/// fails.
#[expect(
    clippy::too_many_arguments,
    reason = "one file's extraction: where from, where to, and its bounds"
)]
fn write_file(
    archive: &Archive,
    destination: &Destination,
    entry: &Entry,
    target: &EntryPath,
    data: &mut dyn io::BufRead,
    replace: bool,
    room: u64,
    clock: &dyn Clock,
    control: &Control,
    batch: &mut Batch<'_>,
) -> Result<(), Error> {
    let unwritable = |source| written(destination, target, source);
    let unreadable = |source| damaged(&archive.path, source);
    // Written under a hidden name, the file takes its own once whole, in
    // its batch; a failure drops it, and the half-written file goes with
    // it, what was at its name before untouched.
    let mut staged = destination
        .file(
            target,
            entry.mode.unwrap_or(DEFAULT_MODE),
            replace,
            control.register(),
        )
        .map_err(unwritable)?;
    copied(
        data,
        &mut Room {
            file: staged.file(),
            limit: room,
            left: room,
        },
        entry.size,
        control,
        &unreadable,
        &unwritable,
    )?;
    if let Some(seconds) = entry
        .modified
        .and_then(|modified| modified.unix(clock))
        .and_then(|seconds| u64::try_from(seconds).ok())
    {
        let _ = staged
            .file()
            .set_modified(UNIX_EPOCH + Duration::from_secs(seconds));
    }
    batch
        .add(staged)
        .map_err(|unpublished| written(destination, &unpublished.path, unpublished.source))
}

/// Whether a file modified at `existing` is newer than `entry`.
fn is_newer(existing: i64, entry: &Entry, clock: &dyn Clock) -> bool {
    entry
        .modified
        .and_then(|modified| modified.unix(clock))
        .is_some_and(|modified| existing > modified)
}

/// A file being written, held to the room it may take: once it would take
/// more, it is stopped and said to need more than there is, rather than
/// filling the disk first (the porting specification, F25).
struct Room<'a> {
    /// The file.
    file: &'a mut File,
    /// The bytes it may take.
    limit: u64,
    /// The bytes it may still take.
    left: u64,
}

impl Write for Room<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let size = u64::try_from(buffer.len()).unwrap_or(u64::MAX);
        if size > self.left {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                NoRoom {
                    needed: (self.limit - self.left).saturating_add(size),
                    available: self.limit,
                },
            ));
        }
        let written = self.file.write(buffer)?;
        self.left = self
            .left
            .saturating_sub(u64::try_from(written).unwrap_or(u64::MAX));
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

/// A file that would take more room than the destination had for it.
#[derive(Debug, thiserror::Error)]
#[error("{needed} bytes would be written where {available} are free")]
struct NoRoom {
    /// The bytes it would have reached, at least.
    needed: u64,
    /// The bytes free for it.
    available: u64,
}

/// The error of a name in the destination that could not be written: no
/// room where a [`Room`] stopped it.
fn written(destination: &Destination, target: &EntryPath, source: io::Error) -> Error {
    match source
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<NoRoom>())
    {
        Some(no_room) => Error::NoSpace {
            needed: no_room.needed,
            available: no_room.available,
        },
        None => Error::Write {
            path: destination.path_of(target),
            source,
        },
    }
}

/// The error of a name in the destination that could not be looked at.
fn looked(destination: &Destination, target: &EntryPath, source: io::Error) -> Error {
    Error::Open {
        path: destination.path_of(target),
        source,
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::Write;

    use super::{Room, written};
    use crate::control::Limits;
    use crate::destination::Destination;
    use crate::error::Error;
    use crate::path::EntryPath;

    #[test]
    fn a_file_is_stopped_at_the_room_it_may_take() {
        let folder =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut file = File::create(folder.path().join("out"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut room = Room {
            file: &mut file,
            limit: 5,
            left: 5,
        };
        room.write_all(b"abc")
            .and_then(|()| room.flush())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let refused = room
            .write_all(b"def")
            .map_or_else(|error| error, |()| panic!("written beyond its room"));
        assert_eq!(refused.kind(), std::io::ErrorKind::StorageFull);
        let destination = Destination::open(folder.path())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let target = EntryPath::read(b"out", &Limits::default())
            .unwrap_or_else(|refusal| panic!("{refusal:?}"));
        let said = written(&destination, &target, refused);
        assert!(
            matches!(
                said,
                Error::NoSpace {
                    needed: 6,
                    available: 5
                }
            ),
            "{}",
            atomos_error::said(&said)
        );
        assert_eq!(
            std::fs::read(folder.path().join("out"))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            b"abc"
        );
    }
}

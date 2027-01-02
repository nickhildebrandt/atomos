// SPDX-License-Identifier: Apache-2.0

//! The journal of a write of several files: what makes it survive a crash
//! between two of them (decision 0101, "Written whole").
//!
//! A write of several files records, before the first is renamed over its
//! place, every file it writes in a journal beside the first: the file's
//! absolute path, the name of its new text written beside it, and the
//! SHA-256 of what it held and of what it is to hold. The journal is
//! written under a name of its own, synced, and renamed to
//! `.atomos-edit.<id>.journal`: that rename is the point from which the
//! write is the whole of it. A crash before it leaves the files as they
//! were; a crash after it leaves the journal, which the next atomos command
//! that reads a configuration of the directory, or writes there, finishes
//! ([`recovered`]): each file that holds what it held is given its new text,
//! each that holds the new text already is left -- and a file that holds
//! anything else refuses all of it, named, since a person changed it after
//! the crash. The writer holds a lock on the journal and on every file it
//! wrote beside its place for as long as it runs, so that a journal or a
//! file of a writer still running is never taken for one of a crash.
//!
//! The journal is a text of lines: `atomos-edit-journal`, then one line
//! per file, `<path> <name> <before> <after>`, the path and the name in
//! hexadecimal -- a path may hold any byte -- and each digest in
//! hexadecimal, or `-` where there was or is to be no file; and last
//! `tag <tag>`, the tag of everything before it, of the directory it is in
//! and of its write's name, under the running user's journal key (the
//! module `key`), in hexadecimal.
//!
//! A project's directory comes from a repository, so whatever is there
//! under a name the editor writes may be anyone's: recovery honours only
//! what the editor wrote for the running user. Every such name carries its
//! write's name, `<pid>-<n>-<nonce and tag>`, which only the user's key
//! tags; a name whose tag does not hold, a file that is no regular file of
//! the user's own, and a journal whose own tag does not hold are *foreign*:
//! left as they are, read no further, and answered, for the command to say.
//! A journal that is the user's own is honoured only where it is bound to
//! its directory and to its own write -- its first file in the directory it
//! is found in, and every new text it names under the name its own write
//! gives it, `.atomos-edit.<its id>.joined.<the file's name>` -- and a file
//! it names is changed only where it holds the digest recorded before or
//! after. Every file recovery reads is opened as a regular file of its own,
//! never through a link and never waiting on a pipe or a device, and read
//! to at most [`LARGEST`] bytes; what another writer holds is left to it;
//! and a journal whose write never began takes away nothing outside its
//! directory.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs::File;
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use atomos_cryptography::digest::SHA256;
use atomos_syscall_process::bounded;
use atomos_syscall_process::locked::{Locked, Untaken, Unwaited};

use super::Error;
use super::key::{JournalKey, Keyring, TAG};
use super::replace::{Disk, System};

/// What every name the editor writes beside a file begins with.
pub(super) const PREFIX: &str = ".atomos-edit.";

/// The journal's first line, which names its format alone -- no number of
/// a form, as none is written before 1.0 (Q-535).
const HEADER: &str = "atomos-edit-journal";

/// What the journal's last line begins with, its tag after it.
const TAGGED: &str = "tag ";

/// What a journal's tag is made over before its directory: no tag of a
/// name holds as one of a journal.
const BOUND: &[u8] = b"atomos edit journal\0";

/// The largest file recovery reads, a journal or a file one names: 16 MiB,
/// far above any configuration, vault or key atomos writes (the largest
/// file of the editor's corpus holds 17,290 bytes, measurement 0100) -- so
/// that a file planted under such a name, or named by a planted journal,
/// never makes recovery read without end.
pub(super) const LARGEST: u64 = 16 << 20;

/// A SHA-256 digest.
type Digest = [u8; SHA256];

/// The record of a write of several files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Journal {
    /// Every file the write writes, in the order it renames them.
    files: Vec<Recorded>,
}

/// One file of a [`Journal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Recorded {
    /// The file, by its absolute path.
    pub(super) path: PathBuf,
    /// The name of its new text, written beside it; none where it is taken
    /// away.
    pub(super) staged: Option<OsString>,
    /// The digest of what it held; none where it was not there.
    pub(super) before: Option<Digest>,
    /// The digest of what it is to hold; none where it is taken away.
    pub(super) after: Option<Digest>,
}

impl Recorded {
    /// The file `path`, its new text written beside it as `staged`, which
    /// held `before` and is to hold `after`.
    pub(super) fn of(
        path: PathBuf,
        staged: Option<OsString>,
        (before, after): (Option<&str>, Option<&str>),
    ) -> Self {
        Self {
            path,
            staged,
            before: before.map(|text| atomos_cryptography::digest::content(text.as_bytes())),
            after: after.map(|text| atomos_cryptography::digest::content(text.as_bytes())),
        }
    }
}

/// What a journal's tag vouches for: that it is the text `text` the write
/// `id` wrote in `directory`, a canonical path. Neither a directory nor a
/// name holds a NUL byte, so no two of them are bound to the same bytes.
fn about(directory: &Path, id: &[u8], text: &[u8]) -> Vec<u8> {
    [
        BOUND,
        directory.as_os_str().as_bytes(),
        b"\0",
        id,
        b"\0",
        text,
    ]
    .concat()
}

/// `text`, as the write `id` writes a journal in `directory`, a canonical
/// path: then its tag under `key`, on a line of its own.
pub(super) fn tagged_text(
    key: &JournalKey,
    (directory, id): (&Path, &str),
    mut text: String,
) -> Result<String, Error> {
    let tag = key.tag(&about(directory, id.as_bytes(), text.as_bytes()))?;
    let _ = writeln!(text, "{TAGGED}{}", atomos_hexadecimal::encode(tag));
    Ok(text)
}

impl Journal {
    /// The journal of `files`.
    pub(super) fn of(files: Vec<Recorded>) -> Self {
        Self { files }
    }

    /// The files it records, in order.
    pub fn paths(&self) -> impl Iterator<Item = &Path> {
        self.files.iter().map(|file| file.path.as_path())
    }

    /// The journal's text, without its tag: what [`Journal::read`] reads.
    #[must_use]
    pub fn written(&self) -> String {
        let mut text = format!("{HEADER}\n");
        for file in &self.files {
            let digest = |digest: &Option<Digest>| {
                digest.map_or_else(|| "-".to_owned(), atomos_hexadecimal::encode)
            };
            let _ = writeln!(
                text,
                "{} {} {} {}",
                atomos_hexadecimal::encode(file.path.as_os_str().as_bytes()),
                file.staged.as_ref().map_or_else(
                    || "-".to_owned(),
                    |name| atomos_hexadecimal::encode(name.as_bytes())
                ),
                digest(&file.before),
                digest(&file.after),
            );
        }
        text
    }

    /// The journal as the write `id` writes it in `directory`, a canonical
    /// path: its text, then its tag under `key`.
    ///
    /// # Errors
    ///
    /// [`Error::Untaggable`], where no tag could be made.
    pub fn tagged(&self, key: &JournalKey, directory: &Path, id: &str) -> Result<String, Error> {
        tagged_text(key, (directory, id), self.written())
    }

    /// The text of the journal `bytes`, which the write `id` wrote in
    /// `directory`, a canonical path, where its tag holds under `key`: all
    /// of it before its last line. None where it does not -- and nothing of
    /// it is read further.
    #[must_use]
    pub fn authenticated<'a>(
        key: &JournalKey,
        directory: &Path,
        id: &[u8],
        bytes: &'a [u8],
    ) -> Option<&'a [u8]> {
        let lines = bytes.strip_suffix(b"\n")?;
        let last = lines
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(0, |at| at + 1);
        let (text, line) = lines.split_at(last);
        let tag: [u8; TAG] =
            atomos_hexadecimal::decode(line.strip_prefix(TAGGED.as_bytes())?).ok()?;
        key.holds(&tag, &about(directory, id, text)).then_some(text)
    }

    /// The journal at `path` whose text, without its tag, is `bytes`.
    ///
    /// # Errors
    ///
    /// Bytes that are no journal: [`Error::Journal`], with the line.
    pub fn read(path: &Path, bytes: &[u8]) -> Result<Self, Error> {
        let unread = |line: usize, why: Malformed| Error::Journal {
            path: path.display().to_string(),
            line,
            why,
        };
        let text = std::str::from_utf8(bytes).map_err(|_| unread(1, Malformed::NotText))?;
        let Some(body) = text.strip_suffix('\n') else {
            return Err(unread(text.lines().count().max(1), Malformed::Unended));
        };
        let mut lines = body.split('\n');
        if lines.next() != Some(HEADER) {
            return Err(unread(1, Malformed::Unheaded));
        }
        let mut files = Vec::new();
        for (number, line) in lines.enumerate() {
            files.push(recorded(line).map_err(|why| unread(number + 2, why))?);
        }
        if files.is_empty() {
            return Err(unread(1, Malformed::Empty));
        }
        Ok(Self { files })
    }
}

/// What makes bytes no journal ([`Error::Journal`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// Bytes that are no UTF-8.
    #[error("it is not text")]
    NotText,
    /// No line break at its end: written in part.
    #[error("it does not end with a line break")]
    Unended,
    /// Another first line than a journal's.
    #[error("it does not begin with {HEADER:?}, the journal's first line")]
    Unheaded,
    /// A first line alone.
    #[error("it names no file")]
    Empty,
    /// A line of another number of fields than four.
    #[error("a line of four fields was expected")]
    Fields,
    /// A path that is not hexadecimal.
    #[error("a path is not hexadecimal")]
    PathEncoding,
    /// A path that is not an absolute one of a file, or steps up.
    #[error("a path is not an absolute path of a file")]
    PathForm,
    /// A name that is not hexadecimal.
    #[error("a name is not hexadecimal")]
    NameEncoding,
    /// A name the editor does not give a new text.
    #[error("a name is not one the editor writes beside a file")]
    NameForm,
    /// A new text named without one to write, or none named for one.
    #[error("a new text is named where none is written, or not named where one is")]
    Unpaired,
    /// A digest that is not SHA-256's, in hexadecimal.
    #[error("a digest is not one of SHA-256")]
    Digest,
}

/// The file a line of a journal records.
fn recorded(line: &str) -> Result<Recorded, Malformed> {
    let fields: Vec<&str> = line.split(' ').collect();
    let [path, staged, before, after] = fields[..] else {
        return Err(Malformed::Fields);
    };
    let path = PathBuf::from(OsString::from_vec(
        atomos_hexadecimal::decode::<Vec<u8>>(path).map_err(|_| Malformed::PathEncoding)?,
    ));
    let plain = path.components().all(|component| {
        matches!(
            component,
            std::path::Component::RootDir | std::path::Component::Normal(_)
        )
    });
    if !path.is_absolute() || path.file_name().is_none() || !plain {
        return Err(Malformed::PathForm);
    }
    let staged = match staged {
        "-" => None,
        written => {
            let name = OsString::from_vec(
                atomos_hexadecimal::decode::<Vec<u8>>(written)
                    .map_err(|_| Malformed::NameEncoding)?,
            );
            if kind(&name).map(|(_, kind)| kind) != Some(Kind::Joined)
                || name.as_bytes().contains(&b'/')
            {
                return Err(Malformed::NameForm);
            }
            Some(name)
        }
    };
    let (before, after) = (digest(before)?, digest(after)?);
    if staged.is_some() != after.is_some() {
        return Err(Malformed::Unpaired);
    }
    Ok(Recorded {
        path,
        staged,
        before,
        after,
    })
}

/// A digest as a journal writes it: hexadecimal, or `-` for none.
fn digest(written: &str) -> Result<Option<Digest>, Malformed> {
    if written == "-" {
        return Ok(None);
    }
    atomos_hexadecimal::decode(written)
        .map(Some)
        .map_err(|_| Malformed::Digest)
}

/// What a name the editor writes beside a file is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Kind {
    /// A journal, its write begun: `.atomos-edit.<id>.journal`.
    Journal,
    /// A journal being written, its write not begun:
    /// `.atomos-edit.<id>.journal.partial`.
    Partial,
    /// The new text of a file written alone: `.atomos-edit.<id>.staged.<name>`.
    Staged,
    /// The new text of a file written with others, which its journal names:
    /// `.atomos-edit.<id>.joined.<name>`.
    Joined,
}

/// What the name `name` is, where it is one the editor writes, and the name
/// of the write it is of: what lies between the prefix and the next dot.
pub(super) fn kind(name: &OsStr) -> Option<(&[u8], Kind)> {
    let rest = name.as_bytes().strip_prefix(PREFIX.as_bytes())?;
    let dot = rest.iter().position(|byte| *byte == b'.')?;
    let (id, rest) = (&rest[..dot], &rest[dot + 1..]);
    let kind = match rest {
        _ if id.is_empty() => return None,
        b"journal" => Kind::Journal,
        b"journal.partial" => Kind::Partial,
        _ if rest.len() > 7 && rest.starts_with(b"staged.") => Kind::Staged,
        _ if rest.len() > 7 && rest.starts_with(b"joined.") => Kind::Joined,
        _ => return None,
    };
    Some((id, kind))
}

/// What recovery did in a directory, and what it left.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Recovered {
    /// Every file a write cut short gave its new text, finished.
    pub finished: Vec<PathBuf>,
    /// Every file under a name the editor writes that is not what it wrote
    /// for the running user -- a name or a journal whose tag does not hold
    /// under the user's key, another user's file, no regular file: left as
    /// it is, and read no further.
    pub foreign: Vec<PathBuf>,
}

/// Every write of several files cut short in `directory` finished, and
/// every file written beside its place by a write cut short taken away --
/// of what the editor wrote there for the running user, under their
/// journal key ([`Keyring::of_user`]); everything else under its names is
/// answered as foreign, and left.
///
/// A journal, or a file beside its place, whose writer runs still -- it
/// holds its lock -- is left to it.
///
/// # Errors
///
/// The user's journal key refused ([`Error::Key`]) or unread
/// ([`Error::Unkeyed`]); one of their journals that does not read
/// ([`Error::Journal`]), or whose files are not as the write left them
/// ([`Error::Interrupted`]) -- each with nothing changed; or a file that
/// cannot be read, renamed or taken away ([`Error::Unrecovered`]).
pub fn recovered(directory: &Path) -> Result<Recovered, Error> {
    recovered_locked(&System, &Keyring::of_user(), directory)
}

/// [`recovered_on`] under the lock of `directory` every writer takes
/// ([`super::replace::locked`]), where a name the editor writes is there:
/// what is finished or taken away is never a file a write running there
/// compares or renames meanwhile. A directory with none, and one a write
/// holds now, is left as it is: that write recovered it as it began.
///
/// # Errors
///
/// As [`recovered`], and a directory that cannot be locked
/// ([`Error::Unrecovered`]).
pub(super) fn recovered_locked(
    disk: &impl Disk,
    keyring: &Keyring,
    directory: &Path,
) -> Result<Recovered, Error> {
    let canonical = match std::fs::canonicalize(directory) {
        Ok(canonical) => canonical,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Recovered::default());
        }
        Err(error) => return Err(unrecovered(directory, error)),
    };
    if written_beside(&canonical)?.is_empty() {
        return Ok(Recovered::default());
    }
    let directory = File::open(&canonical).map_err(|error| unrecovered(&canonical, error))?;
    let _lock = match Locked::try_exclusive(directory) {
        // A write runs there now, which recovered what a crash left as it
        // began, under this lock: nothing of it is a crash's.
        Err(Untaken::Held(_)) => return Ok(Recovered::default()),
        taken => taken.map_err(|error| unrecovered(&canonical, error.into()))?,
    };
    recovered_on(disk, keyring, &canonical, &[])
}

/// Every directory but `directory` and those of `held` -- each a canonical
/// path its caller locks -- that `journal` names a file in, locked, in the
/// order of their canonical paths, as every writer takes them: none where a
/// write holds one now, whose compare and rename there a journal finished
/// meanwhile would come between; the journal is left for the next write or
/// recovery to finish once it is let go.
///
/// # Errors
///
/// A directory that cannot be opened or locked ([`Error::Unrecovered`]).
fn others_locked(
    directory: &Path,
    journal: &Journal,
    held: &[PathBuf],
) -> Result<Option<Vec<Locked>>, Error> {
    // A directory that cannot be found is one nothing is renamed into
    // either: finishing the journal says why.
    let mut others: Vec<PathBuf> = journal
        .files
        .iter()
        .filter_map(|file| std::fs::canonicalize(file.path.parent()?).ok())
        .filter(|other| other != directory && !held.contains(other))
        .collect();
    others.sort();
    others.dedup();
    let mut locks = Vec::with_capacity(others.len());
    for other in &others {
        let opened = File::open(other).map_err(|error| unrecovered(other, error))?;
        match Locked::try_exclusive(opened) {
            Err(Untaken::Held(_)) => return Ok(None),
            taken => locks.push(taken.map_err(|error| unrecovered(other, error.into()))?),
        }
    }
    Ok(Some(locks))
}

/// What a file or directory recovery could not read, rename or take away
/// says.
fn unrecovered(path: &Path, source: std::io::Error) -> Error {
    Error::Unrecovered {
        path: path.display().to_string(),
        source,
    }
}

/// Every name in `directory`, a canonical path, that begins as the
/// editor's do, in order.
fn written_beside(directory: &Path) -> Result<Vec<OsString>, Error> {
    let entries = std::fs::read_dir(directory).map_err(|error| unrecovered(directory, error))?;
    let mut names: Vec<OsString> = entries
        .flatten()
        .map(|entry| entry.file_name())
        .filter(|name| name.as_bytes().starts_with(PREFIX.as_bytes()))
        .collect();
    names.sort();
    Ok(names)
}

/// How long a lock held on a name the editor writes is waited for before
/// its writer is taken to run still: a writer holds one for the few
/// milliseconds of its write, and a program another thread of the process
/// starts holds a copy of every descriptor until it executes -- a lock
/// held only by such a copy is let go as soon as it does. Waited for by
/// the kernel's own wait in a thread of its own
/// ([`Locked::exclusive_by`]), which a recovery given up leaves blocked
/// until the writer ends -- the command that recovers ends soon after.
const HELD: std::time::Duration = std::time::Duration::from_millis(200);

/// What is at a name the editor writes, as recovery finds it.
enum Found {
    /// Nothing, or no longer what the name says.
    Gone,
    /// A file whose writer runs still.
    Held,
    /// No regular file, or another user's.
    Foreign,
    /// A regular file of the running user's own, opened and locked.
    Own(Locked),
}

/// What is at `path`, a name the editor writes.
fn found(path: &Path) -> Result<Found, Error> {
    // A link is looked at, never followed; what cannot be looked at is said
    // by the open that follows.
    if std::fs::symlink_metadata(path).is_ok_and(|metadata| !metadata.is_file()) {
        return Ok(Found::Foreign);
    }
    let Some(file) = opened(path).map_err(|error| unrecovered(path, error))? else {
        return Ok(Found::Gone);
    };
    let opened = file.metadata().map_err(|error| unrecovered(path, error))?;
    if opened.uid() != atomos_syscall::process::geteuid().as_raw() {
        return Ok(Found::Foreign);
    }
    let file = match Locked::exclusive_by(file, std::time::Instant::now() + HELD) {
        Err(Unwaited::Held(_)) => return Ok(Found::Held),
        waited => waited.map_err(|unwaited| unrecovered(path, std::io::Error::other(unwaited)))?,
    };
    // A writer that ran still took its name away as it ended: what is
    // opened is no longer what the name says.
    let same = std::fs::symlink_metadata(path)
        .is_ok_and(|there| (there.dev(), there.ino()) == (opened.dev(), opened.ino()));
    Ok(if same { Found::Own(file) } else { Found::Gone })
}

/// The file at `path`, opened to be read as a regular file of its own:
/// never through a symbolic link, never waiting on a pipe or a device --
/// and read to at most [`LARGEST`] bytes, however large it says it is --
/// whole through the one bounded read ([`contents`]), or a piece at a time
/// into a digest ([`read_within`]). None where nothing is there.
fn opened(path: &Path) -> Result<Option<File>, std::io::Error> {
    use std::os::unix::fs::OpenOptionsExt as _;

    use atomos_syscall::fs::OFlags;

    let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY;
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits().cast_signed())
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(std::io::Error::other("it is not a regular file"));
    }
    Ok(Some(file))
}

/// What a file larger than recovery reads says.
fn larger() -> std::io::Error {
    std::io::Error::other(format!(
        "it is larger than the {LARGEST} bytes recovery reads"
    ))
}

/// Each part of what `file` holds, to its end, given to `part` in order
/// ([`atomos_cryptography::digest::in_pieces`], an interrupted read read
/// again): refused past `limit` bytes, read no further.
fn read_within(
    file: impl std::io::Read,
    limit: u64,
    mut part: impl FnMut(&[u8]),
) -> Result<(), std::io::Error> {
    let mut total: u64 = 0;
    atomos_cryptography::digest::in_pieces(&mut file.take(limit + 1), |piece| {
        total += piece.len() as u64;
        if total > limit {
            return Err(larger());
        }
        part(piece);
        Ok(())
    })
    .map(drop)
}

/// What `file` holds, where it is no larger than [`LARGEST`] bytes: none
/// where it is. Read whole through the one bounded read
/// (`atomos_syscall_process::bounded`): a file grown past the bound since
/// its length was asked is refused.
fn contents(path: &Path, file: &File) -> Result<Option<Vec<u8>>, std::io::Error> {
    if file.metadata()?.len() > LARGEST {
        return Ok(None);
    }
    Ok(Some(
        bounded::read(file, LARGEST).map_err(|error| error.at(path))?,
    ))
}

/// The digest of what the file at `path` holds, opened as [`opened`] opens
/// it and read a part at a time; none where nothing is there.
fn digest_of(path: &Path) -> Result<Option<Digest>, std::io::Error> {
    let Some(file) = opened(path)? else {
        return Ok(None);
    };
    let mut digest = atomos_cryptography::digest::Hashing::content();
    read_within(file, LARGEST, |part| digest.update(part))?;
    Ok(Some(digest.finish()))
}

/// Whether `path` is a file of `directory`, a canonical path: its parent,
/// made canonical, is the directory.
fn inside(path: &Path, directory: &Path) -> bool {
    path.parent()
        .and_then(|parent| std::fs::canonicalize(parent).ok())
        .is_some_and(|parent| parent == directory)
}

/// The name the write `id` gives the new text of `path`:
/// `.atomos-edit.<id>.joined.<name>`.
fn joined_name(id: &[u8], path: &Path) -> OsString {
    let mut name = PREFIX.as_bytes().to_vec();
    name.extend(id);
    name.extend(b".joined.");
    name.extend(path.file_name().unwrap_or_default().as_bytes());
    OsString::from_vec(name)
}

/// Why the journal of the write `id`, found in `directory`, is not bound to
/// its directory and its own write, where it is not: its first file
/// elsewhere, or a new text named otherwise than its write names it. The
/// file it is said of, and why.
fn unbound<'a>(
    id: &[u8],
    directory: &Path,
    journal: &'a Journal,
) -> Option<(&'a Path, &'static str)> {
    let first = journal.files.first()?;
    if !inside(&first.path, directory) {
        return Some((
            &first.path,
            "is not in the journal's directory, where a journal's first file is",
        ));
    }
    journal.files.iter().find_map(|file| {
        file.staged
            .as_ref()
            .is_some_and(|staged| *staged != joined_name(id, &file.path))
            .then_some((
                file.path.as_path(),
                "is given a new text under a name its journal's write does not give one",
            ))
    })
}

/// [`recovered`] on `disk`, under the key `keyring` holds -- read only
/// where a name the editor writes is there -- by a caller that holds the
/// directory's lock already, and those of `held`, canonical paths: a
/// journal is finished only with every other directory it names locked as
/// well ([`others_locked`]), and left where a write holds one.
pub(super) fn recovered_on(
    disk: &impl Disk,
    keyring: &Keyring,
    directory: &Path,
    held: &[PathBuf],
) -> Result<Recovered, Error> {
    let directory = &match std::fs::canonicalize(directory) {
        Ok(directory) => directory,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Recovered::default());
        }
        Err(error) => return Err(unrecovered(directory, error)),
    };
    let names = written_beside(directory)?;
    let mut recovered = Recovered::default();
    if names.is_empty() {
        return Ok(recovered);
    }
    let key = keyring.read()?;
    for name in &names {
        let path = directory.join(name);
        // A name the user's key did not tag -- or no key, under which
        // nothing was written -- is none of the editor's for them.
        let ours = kind(name)
            .zip(key.as_ref())
            .filter(|((id, _), key)| key.owns(id));
        let Some(((id, kind), key)) = ours else {
            recovered.foreign.push(path);
            continue;
        };
        // A journal's own, finished or taken away with it.
        if kind == Kind::Joined {
            continue;
        }
        let file = match found(&path)? {
            Found::Gone | Found::Held => continue,
            Found::Foreign => {
                recovered.foreign.push(path);
                continue;
            }
            Found::Own(file) => file,
        };
        if kind == Kind::Staged {
            removed(disk, &path)?;
            continue;
        }
        let bytes = contents(&path, file.file()).map_err(|error| unrecovered(&path, error))?;
        let text = bytes
            .as_deref()
            .and_then(|bytes| Journal::authenticated(key, directory, id, bytes));
        if kind == Kind::Journal {
            let Some(text) = text else {
                recovered.foreign.push(path);
                continue;
            };
            let journal = Journal::read(&path, text)?;
            if let Some((file, why)) = unbound(id, directory, &journal) {
                return Err(Error::Interrupted {
                    journal: path.display().to_string(),
                    path: file.display().to_string(),
                    why,
                });
            }
            let Some(_others) = others_locked(directory, &journal, held)? else {
                continue;
            };
            recovered
                .finished
                .extend(finished_on(disk, (&path, directory), &journal)?);
            continue;
        }
        // A journal never renamed: its write had not begun. What it names
        // beside the files of this directory was written after it, whole --
        // and where it was cut short as it was written, nothing was.
        // Nothing outside the directory is taken away by it.
        if let Some(text) = text
            && let Ok(journal) = Journal::read(&path, text)
            && unbound(id, directory, &journal).is_none()
        {
            for file in &journal.files {
                if let Some(staged) = &file.staged
                    && inside(&file.path, directory)
                {
                    left_behind(disk, &beside(&file.path, staged))?;
                }
            }
        }
        removed(disk, &path)?;
    }
    Ok(recovered)
}

/// The new text at `path` a write cut short left behind, taken away --
/// unless another writer holds it still, or it is no regular file of the
/// running user's own, which is left.
fn left_behind(disk: &impl Disk, path: &Path) -> Result<(), Error> {
    if let Found::Own(_) = found(path)? {
        removed(disk, path)?;
    }
    Ok(())
}

/// `path` taken away; nothing where it is not there.
fn removed(disk: &impl Disk, path: &Path) -> Result<(), Error> {
    disk.remove(path).map_err(|error| unrecovered(path, error))
}

/// The file `name` beside `path`.
fn beside(path: &Path, name: &OsStr) -> PathBuf {
    path.with_file_name(name)
}

/// What a recorded file is now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Now {
    /// It holds what it is to hold.
    Done,
    /// It holds what it held, and its new text is beside it.
    Pending,
}

/// The file `file` of the journal at `journal`, in `directory`, as it is
/// now.
fn now(file: &Recorded, (journal, directory): (&Path, &Path)) -> Result<Now, Error> {
    let interrupted = |why: &'static str| Error::Interrupted {
        journal: journal.display().to_string(),
        path: file.path.display().to_string(),
        why,
    };
    let digest_of = |path: &Path| digest_of(path).map_err(|error| unrecovered(path, error));
    if std::fs::symlink_metadata(&file.path).is_ok_and(|metadata| metadata.file_type().is_symlink())
    {
        return Err(interrupted("is a symbolic link now"));
    }
    let held = digest_of(&file.path)?;
    if held == file.after {
        return Ok(Now::Done);
    }
    if held != file.before {
        return Err(interrupted("was changed after the write was cut short"));
    }
    match &file.staged {
        // Taken away by a journal of this directory alone: one planted in a
        // repository never takes away a file anywhere else.
        None if inside(&file.path, directory) => Ok(Now::Pending),
        None => Err(interrupted(
            "is outside the journal's directory, where a journal takes nothing away",
        )),
        Some(staged) if digest_of(&beside(&file.path, staged))? == file.after => Ok(Now::Pending),
        Some(_) => Err(interrupted("has lost the new text written beside it")),
    }
}

/// The write the journal `journal`, at `path` in `directory`, records,
/// finished: answers the files given their new text.
fn finished_on(
    disk: &impl Disk,
    (path, directory): (&Path, &Path),
    journal: &Journal,
) -> Result<Vec<PathBuf>, Error> {
    let mut states = Vec::with_capacity(journal.files.len());
    for file in &journal.files {
        states.push(now(file, (path, directory))?);
    }
    let mut finished = Vec::new();
    for (file, state) in journal.files.iter().zip(&states) {
        match (state, &file.staged) {
            (Now::Pending, Some(staged)) => disk
                .rename(&beside(&file.path, staged), &file.path)
                .map_err(|source| unrecovered(&file.path, source))?,
            (Now::Pending, None) => removed(disk, &file.path)?,
            // Given its new text before the crash: what is beside it -- a
            // text a person wrote again by hand, say -- is the journal's.
            (Now::Done, Some(staged)) => left_behind(disk, &beside(&file.path, staged))?,
            (Now::Done, None) => {}
        }
        if *state == Now::Pending {
            finished.push(file.path.clone());
        }
    }
    let mut directories: BTreeSet<&Path> = journal
        .files
        .iter()
        .filter_map(|file| file.path.parent())
        .collect();
    directories.insert(directory);
    for each in &directories {
        disk.sync(each)
            .map_err(|source| unrecovered(each, source))?;
    }
    removed(disk, path)?;
    disk.sync(directory)
        .map_err(|source| unrecovered(directory, source))?;
    Ok(finished)
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    use atomos_syscall_process::locked::Locked;
    use proptest::prelude::*;

    use super::{
        HEADER, Journal, Kind, Recorded, Recovered, kind, recovered_locked, recovered_on,
        tagged_text,
    };
    use crate::key::{JournalKey, Keyring};
    use crate::{Error, replace::System};

    /// A directory of the test's own.
    fn directory_of_its_own() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-edit-journal-")
            .tempdir()
            .expect("a directory of the test's own")
    }

    /// A user's journal key, made in a state directory of the test's own,
    /// and where it is.
    struct User {
        /// The state directory.
        _state: tempfile::TempDir,
        /// Where the key is.
        keyring: Keyring,
        /// The key.
        key: JournalKey,
    }

    impl User {
        /// A user of the test's own, their key made.
        fn new() -> Self {
            let state = directory_of_its_own();
            let keyring = Keyring::at(state.path().join("atomos/journal.key"));
            let key = keyring.made().expect("a key");
            Self {
                _state: state,
                keyring,
                key,
            }
        }

        /// The name of a write of theirs.
        fn id(&self) -> String {
            self.key.identity().expect("a write's name")
        }

        /// What recovery does in `directory` for them.
        fn recovered(&self, directory: &Path) -> Result<Recovered, Error> {
            recovered_locked(&System, &self.keyring, directory)
        }

        /// The files given their new text in `directory`, nothing foreign
        /// there.
        fn finished(&self, directory: &Path) -> Vec<PathBuf> {
            let recovered = self.recovered(directory).expect("recovered");
            assert_eq!(recovered.foreign, Vec::<PathBuf>::new());
            recovered.finished
        }

        /// The journal `journal` of the write `id` written in `directory`,
        /// tagged, under the name `ending` gives it.
        fn wrote(
            &self,
            directory: &Path,
            (id, ending): (&str, &str),
            journal: &Journal,
        ) -> PathBuf {
            let canonical = std::fs::canonicalize(directory).expect("a directory");
            let path = directory.join(format!(".atomos-edit.{id}.{ending}"));
            std::fs::write(
                &path,
                journal.tagged(&self.key, &canonical, id).expect("tagged"),
            )
            .expect("written");
            path
        }
    }

    /// What is in `directory`, by name, in order.
    fn names(directory: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(directory)
            .expect("read")
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// A journal of the write `id` of `files`: each a file of `directory`,
    /// its name, what it held and what it is to hold; its new text beside
    /// it, written.
    fn journal_of(
        directory: &Path,
        id: &str,
        files: &[(&str, Option<&str>, Option<&str>)],
    ) -> Journal {
        let directory = std::fs::canonicalize(directory).expect("a directory");
        Journal::of(
            files
                .iter()
                .map(|(name, before, after)| {
                    let staged = after.map(|after| {
                        let staged = OsString::from(format!(".atomos-edit.{id}.joined.{name}"));
                        std::fs::write(directory.join(&staged), after).expect("written");
                        staged
                    });
                    Recorded::of(directory.join(name), staged, (*before, *after))
                })
                .collect(),
        )
    }

    #[test]
    fn a_journal_reads_back_as_it_was_written_and_names_its_files() {
        let journal = Journal::of(vec![
            Recorded::of(
                PathBuf::from("/p/atomos.project.yaml"),
                Some(OsString::from(
                    ".atomos-edit.7-2.joined.atomos.project.yaml",
                )),
                (Some("before"), Some("after")),
            ),
            Recorded::of(PathBuf::from("/p/gone"), None, (Some("x"), None)),
            Recorded::of(
                PathBuf::from("/p/new"),
                Some(OsString::from(".atomos-edit.7-2.joined.new")),
                (None, Some("made")),
            ),
        ]);
        let written = journal.written();
        assert!(written.starts_with("atomos-edit-journal\n"), "{written}");
        assert_eq!(
            Journal::read(Path::new("j"), written.as_bytes()).expect("read"),
            journal
        );
        assert_eq!(
            journal.paths().collect::<Vec<_>>(),
            [
                Path::new("/p/atomos.project.yaml"),
                Path::new("/p/gone"),
                Path::new("/p/new")
            ]
        );
    }

    #[test]
    fn a_journal_s_tag_holds_only_under_its_key_its_directory_and_its_write() {
        fn opened<'a>(
            key: &JournalKey,
            directory: &str,
            id: &str,
            bytes: &'a [u8],
        ) -> Option<&'a [u8]> {
            Journal::authenticated(key, Path::new(directory), id.as_bytes(), bytes)
        }
        let key = JournalKey::generated().expect("a key");
        let journal = Journal::of(vec![Recorded::of(
            PathBuf::from("/p/a"),
            None,
            (Some("x"), None),
        )]);
        let tagged = journal
            .tagged(&key, Path::new("/p"), "1-1-x")
            .expect("tagged");
        let (text, tag) = tagged.split_at(journal.written().len());
        assert!(tag.starts_with("tag ") && tag.ends_with('\n'), "{tag}");
        assert_eq!(
            opened(&key, "/p", "1-1-x", tagged.as_bytes()),
            Some(text.as_bytes())
        );
        // Another key, directory or write; a byte of the text changed; the
        // tag shortened, gone, or not the last line.
        let other = JournalKey::generated().expect("another key");
        assert_eq!(opened(&other, "/p", "1-1-x", tagged.as_bytes()), None);
        assert_eq!(opened(&key, "/q", "1-1-x", tagged.as_bytes()), None);
        assert_eq!(opened(&key, "/p", "1-1-y", tagged.as_bytes()), None);
        let changed = tagged.replacen("/p/a", "/p/b", 1).replacen(
            &atomos_hexadecimal::encode("/p/a"),
            &atomos_hexadecimal::encode("/p/b"),
            1,
        );
        assert_eq!(opened(&key, "/p", "1-1-x", changed.as_bytes()), None);
        for broken in [
            format!("{}\n", &tagged[..tagged.len() - 3]),
            text.to_owned(),
            format!("{tagged}{text}"),
            tagged.trim_end().to_owned(),
            format!("{text}tag zz\n"),
        ] {
            assert_eq!(
                opened(&key, "/p", "1-1-x", broken.as_bytes()),
                None,
                "{broken}"
            );
        }
        // A tag alone vouches for an empty text.
        let alone = tagged_text(&key, (Path::new("/p"), "1-1-x"), String::new()).expect("tagged");
        assert_eq!(
            opened(&key, "/p", "1-1-x", alone.as_bytes()),
            Some(&b""[..])
        );
    }

    #[test]
    fn bytes_that_are_no_journal_are_refused_at_their_line() {
        let path = atomos_hexadecimal::encode("/p/a");
        let name = atomos_hexadecimal::encode(".atomos-edit.1-1.joined.a");
        let digest = "00".repeat(32);
        let refused = |text: &[u8]| {
            Journal::read(Path::new("j"), text)
                .expect_err("no journal")
                .to_string()
        };
        let cases: [(Vec<u8>, &str); 14] = [
            (vec![0xff, b'\n'], "j, line 1: it is not text"),
            (
                b"atomos-edit-journal".to_vec(),
                "j, line 1: it does not end with a line break",
            ),
            (
                b"atomos-edit-journals\n".to_vec(),
                "j, line 1: it does not begin with \"atomos-edit-journal\", the journal's first line",
            ),
            (
                b"atomos-edit-journal\n".to_vec(),
                "j, line 1: it names no file",
            ),
            (
                b"atomos-edit-journal\nx y\n".to_vec(),
                "j, line 2: a line of four fields was expected",
            ),
            (
                format!("atomos-edit-journal\nzz - {digest} -\n").into_bytes(),
                "j, line 2: a path is not hexadecimal",
            ),
            (
                format!(
                    "atomos-edit-journal\n{} - {digest} -\n",
                    atomos_hexadecimal::encode("a")
                )
                .into_bytes(),
                "j, line 2: a path is not an absolute path of a file",
            ),
            (
                format!(
                    "atomos-edit-journal\n{} - {digest} -\n",
                    atomos_hexadecimal::encode("/p/../a")
                )
                .into_bytes(),
                "j, line 2: a path is not an absolute path of a file",
            ),
            (
                format!(
                    "atomos-edit-journal\n{path} {} - {digest}\n",
                    atomos_hexadecimal::encode(".atomos-edit.1-1.joined.x/../y")
                )
                .into_bytes(),
                "j, line 2: a name is not one the editor writes beside a file",
            ),
            (
                format!("atomos-edit-journal\n{path} zz - {digest}\n").into_bytes(),
                "j, line 2: a name is not hexadecimal",
            ),
            (
                format!(
                    "atomos-edit-journal\n{path} {} - {digest}\n",
                    atomos_hexadecimal::encode(".atomos-edit.1-1.staged.a")
                )
                .into_bytes(),
                "j, line 2: a name is not one the editor writes beside a file",
            ),
            (
                format!("atomos-edit-journal\n{path} {name} - 12\n").into_bytes(),
                "j, line 2: a digest is not one of SHA-256",
            ),
            (
                format!("atomos-edit-journal\n{path} {name} {digest} -\n").into_bytes(),
                "j, line 2: a new text is named where none is written, or not named where one is",
            ),
            (
                format!("atomos-edit-journal\n{path} - - {digest}\n").into_bytes(),
                "j, line 2: a new text is named where none is written, or not named where one is",
            ),
        ];
        for (text, said) in cases {
            assert!(refused(&text).starts_with(said), "{}", refused(&text));
        }
    }

    #[test]
    fn a_name_the_editor_writes_is_told_by_its_kind_and_its_write() {
        fn of(name: &str) -> Option<(&[u8], Kind)> {
            kind(std::ffi::OsStr::new(name))
        }
        assert_eq!(
            of(".atomos-edit.12-3-ab.journal"),
            Some((&b"12-3-ab"[..], Kind::Journal))
        );
        assert_eq!(
            of(".atomos-edit.12-3.journal.partial"),
            Some((&b"12-3"[..], Kind::Partial))
        );
        assert_eq!(
            of(".atomos-edit.x.staged.a.yaml"),
            Some((&b"x"[..], Kind::Staged))
        );
        assert_eq!(
            of(".atomos-edit.12-3.joined.journal"),
            Some((&b"12-3"[..], Kind::Joined))
        );
        for other in [
            "atomos.project.yaml",
            ".atomos-edit.",
            ".atomos-edit.12-3",
            ".atomos-edit..journal",
            ".atomos-edit.12-3.staged.",
            ".atomos-edit.12-3.other",
        ] {
            assert_eq!(of(other), None, "{other}");
        }
    }

    #[test]
    fn a_write_s_name_is_the_user_s_only_under_their_key() {
        let (one, other) = (User::new(), User::new());
        let id = one.id();
        // Its number, then its nonce's 96 bits and its tag's 128 in
        // hexadecimal.
        let (number, named) = id.rsplit_once('-').expect("a nonce and a tag");
        assert_eq!(named.len(), 56, "{id}");
        assert!(
            number.starts_with(&format!("{}-", std::process::id())),
            "{id}"
        );
        assert!(one.key.owns(id.as_bytes()));
        assert!(!other.key.owns(id.as_bytes()));
        assert_ne!(one.id(), one.id());
        // Its number changed, its nonce or its tag changed or cut, or none.
        let renumbered = format!("1{number}-{named}");
        let retagged = format!("{number}-{}", "0".repeat(56));
        let (nonce, tag) = named.split_at(24);
        let renonced = format!("{number}-{}{tag}", "0".repeat(24));
        let untagged = format!("{number}-{nonce}{}", "0".repeat(32));
        for forged in [
            renumbered.as_str(),
            retagged.as_str(),
            renonced.as_str(),
            untagged.as_str(),
            &id[..id.len() - 2],
            number,
            "",
        ] {
            assert!(!one.key.owns(forged.as_bytes()), "{forged}");
        }
        assert!(!one.key.owns(&[0xff, b'-', b'0']));
    }

    #[test]
    fn a_journal_of_a_write_cut_short_is_finished_and_taken_away() {
        let (at, user) = (directory_of_its_own(), User::new());
        std::fs::write(at.path().join("a"), "new a").expect("written");
        std::fs::write(at.path().join("b"), "old b").expect("written");
        std::fs::write(at.path().join("gone"), "old").expect("written");
        let id = user.id();
        let journal = journal_of(
            at.path(),
            &id,
            &[
                ("a", Some("old a"), Some("new a")),
                ("b", Some("old b"), Some("new b")),
                ("c", None, Some("new c")),
                ("gone", Some("old"), None),
            ],
        );
        user.wrote(at.path(), (&id, "journal"), &journal);
        let finished = user.finished(at.path());
        let canonical = std::fs::canonicalize(at.path()).expect("a directory");
        assert_eq!(
            finished,
            [
                canonical.join("b"),
                canonical.join("c"),
                canonical.join("gone")
            ]
        );
        assert_eq!(names(at.path()), ["a", "b", "c"]);
        for (name, text) in [("a", "new a"), ("b", "new b"), ("c", "new c")] {
            assert_eq!(
                std::fs::read_to_string(at.path().join(name)).expect("read"),
                text
            );
        }
        // Nothing left: run again, nothing is done.
        assert_eq!(
            user.recovered(at.path()).expect("nothing"),
            Recovered::default()
        );
        assert_eq!(
            user.recovered(&at.path().join("no such directory"))
                .expect("nothing"),
            Recovered::default()
        );
    }

    #[test]
    fn a_planted_journal_with_digests_that_fit_is_never_honoured_never_removed_and_said() {
        let (at, user) = (directory_of_its_own(), User::new());
        std::fs::write(at.path().join("vault.yaml"), "kept").expect("written");
        let canonical = std::fs::canonicalize(at.path()).expect("a directory");
        // Tagged under another user's key, under a name of the form the
        // editor gives: every digest fits, and nothing of it is the user's.
        let another = User::new();
        let id = another.id();
        let journal = journal_of(
            at.path(),
            &id,
            &[("vault.yaml", Some("kept"), Some("planted"))],
        );
        let planted = another.wrote(at.path(), (&id, "journal"), &journal);
        let staged = canonical.join(format!(".atomos-edit.{id}.joined.vault.yaml"));
        // A new text alone, a journal that is no journal, and one no write
        // of the editor's names.
        let alone = canonical.join(format!(".atomos-edit.{id}.staged.vault.yaml"));
        std::fs::write(&alone, "planted").expect("written");
        let malformed = canonical.join(".atomos-edit.1-1.journal");
        std::fs::write(&malformed, "no journal\n").expect("written");
        let unnamed = canonical.join(".atomos-edit.other");
        std::fs::write(&unnamed, "x").expect("written");
        let before = names(at.path());
        let recovered = user.recovered(at.path()).expect("read past");
        assert_eq!(recovered.finished, Vec::<PathBuf>::new());
        let mut foreign = vec![
            malformed,
            unnamed,
            canonical.join(planted.file_name().expect("a name")),
            staged,
            alone,
        ];
        foreign.sort();
        assert_eq!(recovered.foreign, foreign);
        assert_eq!(names(at.path()), before);
        assert_eq!(
            std::fs::read_to_string(at.path().join("vault.yaml")).expect("read"),
            "kept"
        );
        // A user with no key yet wrote nothing: all of it is foreign to
        // them, and no key is made by reading.
        let state = directory_of_its_own();
        let keyless = Keyring::at(state.path().join("atomos/journal.key"));
        assert_eq!(
            recovered_on(&System, &keyless, at.path(), &[])
                .expect("read past")
                .foreign,
            foreign
        );
        assert_eq!(names(state.path()), Vec::<String>::new());
        // The user's own name over a journal whose text was changed after
        // it was tagged: no tag of theirs vouches for it.
        let own = user.id();
        let journal = journal_of(
            at.path(),
            &own,
            &[("vault.yaml", Some("kept"), Some("new"))],
        );
        let path = user.wrote(at.path(), (&own, "journal"), &journal);
        let text = std::fs::read_to_string(&path).expect("read");
        let digest = |text: &str| {
            atomos_hexadecimal::encode(atomos_cryptography::digest::content(text.as_bytes()))
        };
        let changed = text.replacen(&digest("new"), &digest("planted"), 1);
        assert_ne!(changed, text);
        std::fs::write(&path, changed).expect("written");
        let recovered = user.recovered(at.path()).expect("read past");
        assert!(
            recovered
                .foreign
                .contains(&canonical.join(path.file_name().expect("a name")))
        );
        assert_eq!(
            std::fs::read_to_string(at.path().join("vault.yaml")).expect("read"),
            "kept"
        );
    }

    #[test]
    fn what_is_not_a_regular_file_of_the_user_s_own_is_foreign() {
        let (at, user) = (directory_of_its_own(), User::new());
        let canonical = std::fs::canonicalize(at.path()).expect("a directory");
        std::fs::write(at.path().join("elsewhere"), "kept").expect("written");
        // A link, a directory and a pipe under the user's own names: none
        // of them the editor writes.
        let linked = canonical.join(format!(".atomos-edit.{}.journal", user.id()));
        std::os::unix::fs::symlink(at.path().join("elsewhere"), &linked).expect("linked");
        let directory = canonical.join(format!(".atomos-edit.{}.staged.a", user.id()));
        std::fs::create_dir(&directory).expect("made");
        let piped = canonical.join(format!(".atomos-edit.{}.journal.partial", user.id()));
        pipe(&piped);
        // A journal of theirs larger than any the editor writes, never read.
        let large = canonical.join(format!(".atomos-edit.{}.journal", user.id()));
        std::fs::File::create(&large)
            .expect("made")
            .set_len(super::LARGEST + 1)
            .expect("sparse");
        let mut foreign = vec![linked, directory, piped, large];
        foreign.sort();
        assert_eq!(
            user.recovered(at.path()).expect("read past").foreign,
            foreign
        );
        assert_eq!(names(at.path()).len(), 5);
        assert_eq!(
            std::fs::read_to_string(at.path().join("elsewhere")).expect("read"),
            "kept"
        );
    }

    #[test]
    fn a_file_another_user_owns_is_foreign() {
        use std::os::unix::fs::MetadataExt as _;

        // Root's own where the test runs as somebody else; where it runs as
        // root, one given to nobody.
        let at = directory_of_its_own();
        let path = if atomos_syscall::process::geteuid().is_root() {
            let path = at.path().join("given");
            std::fs::write(&path, "x").expect("written");
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the test gives the file it just wrote to another user"
            )]
            std::os::unix::fs::chown(&path, Some(65_534), Some(65_534)).expect("given away");
            path
        } else {
            PathBuf::from("/etc/hostname")
        };
        assert_ne!(
            std::fs::metadata(&path).expect("there").uid(),
            atomos_syscall::process::geteuid().as_raw()
        );
        assert!(matches!(super::found(&path), Ok(super::Found::Foreign)));
    }

    #[test]
    fn a_file_changed_after_the_crash_refuses_the_whole_of_it_unchanged() {
        let (at, user) = (directory_of_its_own(), User::new());
        std::fs::write(at.path().join("a"), "old a").expect("written");
        std::fs::write(at.path().join("b"), "a person's").expect("written");
        let id = user.id();
        let journal = journal_of(
            at.path(),
            &id,
            &[
                ("a", Some("old a"), Some("new a")),
                ("b", Some("old b"), Some("new b")),
            ],
        );
        let path = user.wrote(at.path(), (&id, "journal"), &journal);
        let before = names(at.path());
        let error = user.recovered(at.path()).expect_err("refused");
        let said = atomos_error::said(&error);
        assert!(
            matches!(&error, Error::Interrupted { path, why, .. }
                if path.ends_with("/b") && *why == "was changed after the write was cut short"),
            "{said}"
        );
        assert!(said.contains("remove"), "{said}");
        assert_eq!(names(at.path()), before);
        assert_eq!(
            std::fs::read_to_string(at.path().join("a")).expect("read"),
            "old a"
        );
        // Its new text lost; a link in its place; a file taken away
        // elsewhere.
        std::fs::write(at.path().join("b"), "old b").expect("written");
        std::fs::remove_file(at.path().join(format!(".atomos-edit.{id}.joined.b")))
            .expect("removed");
        let error = user.recovered(at.path()).expect_err("refused");
        assert!(
            matches!(&error, Error::Interrupted { why, .. }
                if *why == "has lost the new text written beside it"),
            "{}",
            atomos_error::said(&error)
        );
        std::fs::remove_file(at.path().join("b")).expect("removed");
        std::os::unix::fs::symlink("a", at.path().join("b")).expect("linked");
        let error = user.recovered(at.path()).expect_err("refused");
        assert!(
            matches!(&error, Error::Interrupted { why, .. } if *why == "is a symbolic link now"),
            "{}",
            atomos_error::said(&error)
        );
        let elsewhere = Journal::of(vec![Recorded::of(
            std::fs::canonicalize(at.path())
                .expect("a directory")
                .join("never"),
            None,
            (None, None),
        )]);
        std::fs::remove_file(&path).expect("removed");
        user.wrote(at.path(), (&id, "journal"), &elsewhere);
        // Not there before and not to be: done, nothing to take away.
        user.recovered(at.path()).expect("nothing to do");
        // A file of another directory taken away: refused.
        let outside = directory_of_its_own();
        let elsewhere = Journal::of(vec![
            Recorded::of(
                std::fs::canonicalize(outside.path())
                    .expect("a directory")
                    .join("never"),
                None,
                (None, None),
            ),
            Recorded::of(at.path().join("a"), None, (Some("old a"), None)),
        ]);
        let journal = user.wrote(outside.path(), (&id, "journal"), &elsewhere);
        let error = user.recovered(outside.path()).expect_err("refused");
        assert!(
            matches!(&error, Error::Interrupted { why, .. }
                if why.starts_with("is outside the journal's directory")),
            "{}",
            atomos_error::said(&error)
        );
        assert!(at.path().join("a").exists());
        // The user's own, tagged, and no journal: the crash is real, and
        // the read refused.
        std::fs::write(
            &journal,
            tagged_text(
                &user.key,
                (
                    &std::fs::canonicalize(outside.path()).expect("a directory"),
                    &id,
                ),
                "no journal\n".to_owned(),
            )
            .expect("tagged"),
        )
        .expect("written");
        let error = user.recovered(outside.path()).expect_err("refused");
        assert!(
            matches!(error, Error::Journal { line: 1, .. }),
            "{}",
            atomos_error::said(&error)
        );
    }

    /// A pipe made at `path`.
    fn pipe(path: &Path) {
        atomos_syscall::fs::mknodat(
            atomos_syscall::fs::CWD,
            path,
            atomos_syscall::fs::FileType::Fifo,
            atomos_syscall::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .expect("a pipe");
    }

    /// The error `result` is, said.
    fn refused(result: Result<Recovered, Error>) -> (Error, String) {
        let error = result.expect_err("refused");
        let said = atomos_error::said(&error);
        (error, said)
    }

    #[test]
    fn a_journal_of_the_user_s_own_is_honoured_only_bound_to_its_directory_and_its_write() {
        let (at, user) = (directory_of_its_own(), User::new());
        let outside = directory_of_its_own();
        std::fs::write(outside.path().join("a"), "old a").expect("written");
        std::fs::write(at.path().join("b"), "old b").expect("written");
        // Its first file in another directory: a journal carried from
        // elsewhere.
        let id = user.id();
        let carried = journal_of(outside.path(), &id, &[("a", Some("old a"), Some("new a"))]);
        let path = user.wrote(at.path(), (&id, "journal"), &carried);
        let (error, said) = refused(user.recovered(at.path()));
        assert!(
            matches!(&error, Error::Interrupted { why, .. }
                if why.starts_with("is not in the journal's directory")),
            "{said}"
        );
        assert_eq!(
            std::fs::read_to_string(outside.path().join("a")).expect("read"),
            "old a"
        );
        // A new text named otherwise than its write names it.
        let renamed = journal_of(at.path(), &id, &[("b", Some("old b"), Some("new b"))]);
        let other = user.id();
        user.wrote(at.path(), (&other, "journal"), &renamed);
        std::fs::remove_file(&path).expect("removed");
        let (error, said) = refused(user.recovered(at.path()));
        assert!(
            matches!(&error, Error::Interrupted { why, .. }
                if why.contains("a name its journal's write does not give one")),
            "{said}"
        );
        assert_eq!(
            std::fs::read_to_string(at.path().join("b")).expect("read"),
            "old b"
        );
        // The same, never renamed: the journal goes, and nothing it names.
        std::fs::remove_file(at.path().join(format!(".atomos-edit.{other}.journal")))
            .expect("removed");
        user.wrote(at.path(), (&other, "journal.partial"), &renamed);
        assert_eq!(user.finished(at.path()), Vec::<PathBuf>::new());
        assert_eq!(
            names(at.path()),
            [format!(".atomos-edit.{id}.joined.b"), "b".to_owned()]
        );
        // A journal whose write never began takes nothing away outside its
        // directory -- and nothing another writer holds in it.
        let partial = journal_of(
            at.path(),
            &id,
            &[
                ("b", Some("old b"), Some("new b")),
                ("c", None, Some("c")),
                ("e", None, Some("e")),
            ],
        );
        // A link under the name of a new text: none of the write's, left.
        let linked = at.path().join(format!(".atomos-edit.{id}.joined.e"));
        std::fs::remove_file(&linked).expect("removed");
        std::os::unix::fs::symlink("b", &linked).expect("linked");
        let outside_staged = outside.path().join(format!(".atomos-edit.{id}.joined.a"));
        std::fs::write(&outside_staged, "new a").expect("written");
        let mut files = partial.files.clone();
        files.push(Recorded {
            path: std::fs::canonicalize(outside.path())
                .expect("a directory")
                .join("a"),
            staged: Some(OsString::from(format!(".atomos-edit.{id}.joined.a"))),
            before: None,
            after: Some([0; 32]),
        });
        user.wrote(at.path(), (&id, "journal.partial"), &Journal::of(files));
        let held = Locked::exclusive(
            std::fs::File::open(at.path().join(format!(".atomos-edit.{id}.joined.c")))
                .expect("opened"),
        )
        .expect("locked");
        assert_eq!(user.finished(at.path()), Vec::<PathBuf>::new());
        assert_eq!(
            names(at.path()),
            [
                format!(".atomos-edit.{id}.joined.c"),
                format!(".atomos-edit.{id}.joined.e"),
                "b".to_owned()
            ]
        );
        assert!(outside_staged.exists());
        drop(held);
    }

    #[test]
    fn what_a_journal_names_is_read_only_as_a_regular_file_of_bounded_size() {
        let (at, user) = (directory_of_its_own(), User::new());
        std::fs::write(at.path().join("b"), "old b").expect("written");
        let id = user.id();
        let journal = journal_of(
            at.path(),
            &id,
            &[("b", Some("old b"), Some("new b")), ("a", Some("x"), None)],
        );
        let path = user.wrote(at.path(), (&id, "journal"), &journal);
        let unrecovered = |said_of: &str| {
            let (error, said) = refused(user.recovered(at.path()));
            assert!(
                matches!(&error, Error::Unrecovered { .. }) && said.contains(said_of),
                "{said}"
            );
        };
        // A pipe, which a read would wait on for ever.
        pipe(&at.path().join("a"));
        unrecovered("not a regular file");
        std::fs::remove_file(at.path().join("a")).expect("removed");
        // A file larger than any the editor writes, never read.
        let large = std::fs::File::create(at.path().join("a")).expect("made");
        large.set_len(super::LARGEST + 1).expect("sparse");
        unrecovered("larger than");
        std::fs::remove_file(at.path().join("a")).expect("removed");
        // A link in place of the new text, never followed.
        let staged = at.path().join(format!(".atomos-edit.{id}.joined.b"));
        std::fs::remove_file(&staged).expect("removed");
        std::os::unix::fs::symlink("b", &staged).expect("linked");
        unrecovered(&format!(".atomos-edit.{id}.joined.b"));
        assert_eq!(
            std::fs::read_to_string(at.path().join("b")).expect("read"),
            "old b"
        );
        std::fs::remove_file(&path).expect("removed");
        std::fs::remove_file(&staged).expect("removed");
        assert_eq!(names(at.path()), ["b"]);
    }

    #[test]
    fn a_file_past_the_bound_is_read_no_further_and_refused() {
        let at = directory_of_its_own();
        let path = at.path().join("growing");
        std::fs::write(&path, "1234").expect("written");
        let parts = |limit: u64| {
            let mut read = Vec::new();
            let file = std::fs::File::open(&path).expect("opened");
            super::read_within(file, limit, |part| read.extend_from_slice(part)).map(|()| read)
        };
        assert_eq!(parts(4).expect("within"), b"1234");
        let said = atomos_error::said(&parts(3).expect_err("past it"));
        assert!(said.contains("larger than"), "{said}");
    }

    /// A reader interrupted before every read it answers, a byte at a
    /// time.
    struct Interrupted<'a> {
        held: &'a [u8],
        interrupted: bool,
    }

    impl std::io::Read for Interrupted<'_> {
        fn read(&mut self, into: &mut [u8]) -> Result<usize, std::io::Error> {
            self.interrupted = !self.interrupted;
            if self.interrupted {
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            let length = self.held.len().min(1).min(into.len());
            let (given, rest) = self.held.split_at(length);
            into[..length].copy_from_slice(given);
            self.held = rest;
            Ok(length)
        }
    }

    #[test]
    fn a_read_interrupted_by_a_signal_is_read_again_and_bounded_still() {
        // Requirement: recovery reads a file whole however often a signal
        // interrupts its reads, and still refuses it past the bound.
        // Technique: a reader interrupted before each byte it gives.
        // Oracle: the bytes, and the refusal.
        let parts = |limit: u64| {
            let mut read = Vec::new();
            super::read_within(
                Interrupted {
                    held: b"1234",
                    interrupted: false,
                },
                limit,
                |part| read.extend_from_slice(part),
            )
            .map(|()| read)
        };
        assert_eq!(parts(4).expect("within"), b"1234");
        let said = atomos_error::said(&parts(3).expect_err("past it"));
        assert!(said.contains("larger than"), "{said}");
    }

    #[test]
    fn what_a_writer_running_still_holds_is_left_to_it() {
        let (at, user) = (directory_of_its_own(), User::new());
        let journal = at
            .path()
            .join(format!(".atomos-edit.{}.journal", user.id()));
        let staged = at
            .path()
            .join(format!(".atomos-edit.{}.staged.a", user.id()));
        std::fs::write(&journal, "atomos-edit-journal\n").expect("written");
        std::fs::write(&staged, "new").expect("written");
        let held: Vec<Locked> = [&journal, &staged]
            .into_iter()
            .map(|path| {
                Locked::exclusive(std::fs::File::open(path).expect("opened")).expect("locked")
            })
            .collect();
        assert_eq!(user.finished(at.path()), Vec::<PathBuf>::new());
        let mut both = [&journal, &staged].map(|path| {
            path.file_name()
                .expect("a name")
                .to_string_lossy()
                .into_owned()
        });
        both.sort();
        assert_eq!(names(at.path()), both);
        // Its writer gone, its locks with it -- let go by name as they are
        // dropped (§5d rule 42).
        drop(held);
        std::fs::remove_file(&journal).expect("removed");
        // Its writer gone, a file written beside its place is a crash's.
        user.finished(at.path());
        assert_eq!(names(at.path()), Vec::<String>::new());
        // A writer that ends while its lock is waited for takes its journal
        // away: what was opened is no journal any more, and is left.
        std::fs::write(&journal, "no journal\n").expect("written");
        let file =
            Locked::exclusive(std::fs::File::open(&journal).expect("opened")).expect("locked");
        // Ended while the recovery waits for its lock, or before: what was
        // opened is no journal any more either way, and the kernel's answer
        // to the wait comes as the lock is let go.
        let ending = {
            let journal = journal.clone();
            std::thread::spawn(move || {
                std::fs::remove_file(&journal).expect("removed");
                drop(file);
            })
        };
        assert_eq!(
            user.recovered(at.path()).expect("left"),
            Recovered::default()
        );
        ending.join().expect("ended");
        assert_eq!(names(at.path()), Vec::<String>::new());
    }

    #[test]
    fn a_journal_never_renamed_means_nothing_was_written() {
        let (at, user) = (directory_of_its_own(), User::new());
        std::fs::write(at.path().join("a"), "old a").expect("written");
        std::fs::write(at.path().join("b"), "old b").expect("written");
        let id = user.id();
        let journal = journal_of(
            at.path(),
            &id,
            &[
                ("a", Some("old a"), Some("new a")),
                ("b", Some("old b"), None),
            ],
        );
        user.wrote(at.path(), (&id, "journal.partial"), &journal);
        // One of theirs cut short as it was written -- its tag never
        // written -- and a file of another write's, which its journal is
        // to finish or take away.
        std::fs::write(
            at.path()
                .join(format!(".atomos-edit.{}.journal.partial", user.id())),
            "atomos ed",
        )
        .expect("written");
        let other = format!(".atomos-edit.{}.joined.x", user.id());
        std::fs::write(at.path().join(&other), "x").expect("written");
        assert_eq!(user.finished(at.path()), Vec::<PathBuf>::new());
        assert_eq!(names(at.path()), [other.as_str(), "a", "b"]);
        assert_eq!(
            std::fs::read_to_string(at.path().join("a")).expect("read"),
            "old a"
        );
    }

    #[test]
    fn what_cannot_be_read_is_said_and_nothing_is_done() {
        use std::os::unix::fs::PermissionsExt as _;

        let (at, user) = (directory_of_its_own(), User::new());
        let file = at.path().join("a file");
        std::fs::write(&file, "x").expect("written");
        let unrecovered = |result: Result<Recovered, Error>| {
            let error = result.expect_err("unread");
            assert!(
                matches!(error, Error::Unrecovered { .. }),
                "{}",
                atomos_error::said(&error)
            );
        };
        // No directory; a path through a file.
        unrecovered(user.recovered(&file));
        unrecovered(user.recovered(&file.join("below")));
        let closed = at
            .path()
            .join(format!(".atomos-edit.{}.staged.x", user.id()));
        std::fs::write(&closed, "x").expect("written");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test closes the file it just wrote to provoke a refusal"
        )]
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).expect("closed");
        // Root reads it all the same, and takes it away.
        let unreadable = std::fs::read(&closed).is_err();
        assert_eq!(user.recovered(at.path()).is_err(), unreadable);
        let _ = std::fs::remove_file(&closed);
        let id = user.id();
        let written = journal_of(at.path(), &id, &[("a file", Some("x"), Some("y"))]);
        user.wrote(at.path(), (&id, "journal"), &written);
        // A file of it that is a directory, and a new text beside one that
        // is.
        std::fs::remove_file(&file).expect("removed");
        std::fs::create_dir(&file).expect("made");
        unrecovered(user.recovered(at.path()));
        std::fs::remove_dir(&file).expect("removed");
        std::fs::write(&file, "x").expect("written");
        let staged = at.path().join(format!(".atomos-edit.{id}.joined.a file"));
        std::fs::remove_file(&staged).expect("removed");
        std::fs::create_dir(&staged).expect("made");
        unrecovered(user.recovered(at.path()));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_journal_begins_with_its_name_alone_and_no_other_first_line_reads(
            first in prop_oneof![Just("atomos-edit-journal".to_owned()), "[ -~]{0,30}"],
        ) {
            // Q-535: the first line names the format, with no number of a
            // form, and the reader takes that line alone.
            let journal = Journal::of(vec![Recorded::of(
                PathBuf::from("/p/a"),
                Some(OsString::from(".atomos-edit.1-1.joined.a")),
                (None, Some("made")),
            )]);
            let written = journal.written();
            let (head, rest) = written.split_once('\n').expect("a first line");
            prop_assert_eq!(head, "atomos-edit-journal");
            let read = Journal::read(Path::new("j"), format!("{first}\n{rest}").as_bytes());
            if first == HEADER {
                prop_assert_eq!(read.expect("read"), journal);
            } else {
                let said = read.expect_err("no journal").to_string();
                prop_assert!(
                    said.starts_with(
                        "j, line 1: it does not begin with \"atomos-edit-journal\", the journal's first line --"
                    ),
                    "{}",
                    said
                );
            }
        }

        #[test]
        fn any_bytes_read_as_a_journal_or_refused_never_panic(
            bytes in prop::collection::vec(any::<u8>(), 0..300),
        ) {
            let mut text = b"atomos-edit-journal\n".to_vec();
            text.extend(&bytes);
            for read in [&bytes[..], &text[..]] {
                if let Ok(journal) = Journal::read(Path::new("j"), read) {
                    prop_assert_eq!(
                        Journal::read(Path::new("j"), journal.written().as_bytes()).ok(),
                        Some(journal)
                    );
                }
            }
        }

        #[test]
        fn no_bytes_open_as_a_journal_or_a_name_without_the_key(
            bytes in prop::collection::vec(any::<u8>(), 0..300),
        ) {
            let key = JournalKey::generated().expect("a key");
            let mut tagged = b"atomos-edit-journal\n".to_vec();
            tagged.extend(&bytes);
            tagged.extend(format!("\ntag {}\n", "0".repeat(64)).as_bytes());
            for read in [&bytes[..], &tagged[..]] {
                prop_assert_eq!(
                    Journal::authenticated(&key, Path::new("/p"), b"1-1-x", read),
                    None
                );
                prop_assert!(!key.owns(read));
            }
            // What the key tags holds, whatever its text.
            let text = format!("{}\n", String::from_utf8_lossy(&bytes));
            let tagged = tagged_text(&key, (Path::new("/p"), "1-1-x"), text.clone()).expect("tagged");
            prop_assert_eq!(
                Journal::authenticated(&key, Path::new("/p"), b"1-1-x", tagged.as_bytes()),
                Some(text.as_bytes())
            );
        }
    }

    #[test]
    fn a_file_that_says_it_is_small_and_holds_more_is_refused_naming_it() {
        // Requirement: roadmap M3.403 -- a bounded read's refusal says the
        // bound and the file. Technique: a device whose length is said as
        // none and which never ends. Oracle: the refusal names it and the
        // bound.
        let path = Path::new("/dev/zero");
        let file = std::fs::File::open(path).expect("opened");
        let refused = super::contents(path, &file).expect_err("past its bound");
        assert_eq!(
            refused.to_string(),
            format!(
                "/dev/zero holds more than the {} bytes it is read to",
                super::LARGEST
            )
        );
    }
}

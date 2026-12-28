// SPDX-License-Identifier: GPL-3.0-or-later

//! What a process leaves half-written until it is done, recorded so that
//! the next start removes what a killed process left.
//!
//! An extracted file and a new archive are written in their folders by
//! atomos's one replacement
//! ([`atomos_syscall_process::replacement::Replacement`]): unnamed, which
//! the kernel removes with a process that ends, and, where the file system
//! has no unnamed file -- a stick of FAT or exFAT, NFS --, under a hidden
//! name of the replacement's own; an extracted link that replaces something
//! under a hidden name too. A process that ends in between -- killed, out
//! of memory -- leaves the hidden file, and nothing else knows where it is.
//! So every hidden name carries a token and ends in 16 lowercase
//! hexadecimal digits (`.atomos-extract-<token>-<digits>`,
//! `.atomos-archive-<token>-<digits>`), and the [`Register`] keeps one mark a
//! token: a file named by it that lists every folder its holder writes
//! hidden files in, each written to the mark before the first hidden file
//! is made there. A token is the process's ID and 64 random bits, made
//! with the mark that holds it, which no other mark has: two processes --
//! of one cache or of two, in one PID namespace or in two -- never share
//! one. A folder's entry in a mark is written by [`mark_entry`] and a mark
//! read by [`mark_folders`] alone (C-TECHNOLOGIES-1), a pure function fuzzed as
//! `list_register_mark`.
//!
//! A mark is held under a lock (`flock(2)`, [`Locked`]) for as long as its
//! holder lives: the kernel lets the lock go the moment the process ends,
//! however it ends, so a mark that can be locked is a dead holder's. The
//! next start ([`Register::swept`]) removes, in each folder such a mark
//! lists, the hidden files of its token's form and no other name, and then
//! the mark. A process never opens a mark of its own living holders: on NFS
//! a lock is a POSIX lock, which never stops its own process and which any
//! close of the file lets go.
//!
//! A mark is written to the page cache, not synced: a kill leaves it whole,
//! and a power loss may leave a folder unlisted, its hidden files then
//! left in place -- hidden, never under a name that looks complete. A sync
//! a folder would wait for the disk once a folder (15 ms on the btrfs this
//! was measured on, 75 seconds for 5,000 folders).

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use atomos_syscall::fs::{AtFlags, Dir, Mode, OFlags};
use atomos_syscall_process::locked::{Locked, Untaken};

/// How many hexadecimal digits end the name of every partial file: 64
/// random bits, as a replacement's own name and a hidden link's carry.
const DIGITS: usize = 16;

/// The tokens of this process's living holders, which no sweep of its own
/// opens.
static LIVING: Mutex<Option<BTreeSet<String>>> = Mutex::new(None);

/// What a partial file becomes once whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Partial {
    /// A file extracted from an archive.
    Extracted,
    /// A new archive.
    Archive,
}

impl Partial {
    /// Every kind.
    const ALL: [Self; 2] = [Self::Extracted, Self::Archive];

    /// How the name of every partial file of this kind whose holder has
    /// `token` starts: 16 lowercase hexadecimal digits follow it
    /// ([`atomos_syscall_process::replacement::Replacement::beside_with_prefix`]).
    #[must_use]
    pub fn prefix(self, token: &str) -> String {
        let kind = match self {
            Self::Extracted => "extract",
            Self::Archive => "archive",
        };
        format!(".atomos-{kind}-{token}-")
    }

    /// Whether `name` is a partial file of this kind whose holder has
    /// `token`: its prefix and 16 lowercase hexadecimal digits, and nothing
    /// else.
    fn names(self, name: &str, token: &str) -> bool {
        name.strip_prefix(&self.prefix(token))
            .is_some_and(|digits| {
                digits.len() == DIGITS
                    && digits
                        .bytes()
                        .all(|digit| digit.is_ascii_digit() || (b'a'..=b'f').contains(&digit))
            })
    }
}

/// The token of partial files no register records: never a mark's, so that no
/// sweep takes them.
#[must_use]
pub fn unrecorded() -> String {
    format!("u{}", std::process::id())
}

/// The marks' folder, and this holder's mark once it has one.
#[derive(Debug)]
pub struct Register {
    /// The folder.
    folder: PathBuf,
    /// This holder's mark, made with the first folder it records.
    mark: Mutex<Option<Mark>>,
}

/// One holder's mark: its file, locked, and the folders written to it.
#[derive(Debug)]
struct Mark {
    /// The file's name: the holder's token.
    name: String,
    /// The file's path.
    path: PathBuf,
    /// The file, locked for as long as the holder lives.
    held: Locked,
    /// The folders it lists.
    folders: BTreeSet<PathBuf>,
    /// Whether a partial file could not be removed: the mark is then kept
    /// for the next start to sweep.
    kept: bool,
}

impl Drop for Mark {
    fn drop(&mut self) {
        // Removed while still locked, so that no sweep takes it between,
        // unless a partial file it names may be left; then it is only let
        // go, and the next start sweeps it.
        if !self.kept {
            let _ = fs::remove_file(&self.path);
        }
        living(|tokens| tokens.remove(&self.name));
    }
}

impl Register {
    /// The register whose marks are in `folder`, made when the first mark is.
    #[must_use]
    pub fn at(folder: impl Into<PathBuf>) -> Self {
        Self {
            folder: folder.into(),
            mark: Mutex::new(None),
        }
    }

    /// The token this holder's partial files carry, with `folder` -- where
    /// one is about to be made -- written to its mark first, by its path
    /// from the root.
    ///
    /// # Errors
    ///
    /// What the system says where the mark cannot be made or written, and
    /// `InvalidInput` where the folder's path holds a NUL, which no entry of
    /// a mark carries ([`mark_entry`]): the caller makes its partial file
    /// [`unrecorded`] then.
    pub fn marked(&self, folder: &Path) -> Result<String, io::Error> {
        let folder = std::path::absolute(folder)?;
        let mut mark = self.mark.lock().unwrap_or_else(PoisonError::into_inner);
        let mark = match &mut *mark {
            Some(mark) => mark,
            empty => empty.insert(self.made()?),
        };
        if !mark.folders.contains(&folder) {
            let listed = mark_entry(&folder).ok_or(io::ErrorKind::InvalidInput)?;
            let mut file = mark.held.file();
            file.write_all(&listed)?;
            mark.folders.insert(folder);
        }
        Ok(mark.name.clone())
    }

    /// Keeps this holder's mark when it goes, for the next start to sweep:
    /// a partial file it names could not be removed.
    pub(crate) fn keep(&self) {
        if let Some(mark) = &mut *self.mark.lock().unwrap_or_else(PoisonError::into_inner) {
            mark.kept = true;
        }
    }

    /// A new mark of this holder's, under a new token, locked.
    ///
    /// # Errors
    ///
    /// What the system says where it cannot be made; `NotFound` where a
    /// sweep took it before its lock -- the holder's partial files are
    /// made [`unrecorded`] then.
    fn made(&self) -> Result<Mark, io::Error> {
        fs::create_dir_all(&self.folder)?;
        let token = format!("{}.{:016x}", std::process::id(), random()?);
        // Living before its file exists, so that no sweep of this process
        // ever opens it.
        living(|tokens| tokens.insert(token.clone()));
        let made = self.held(&token);
        if made.is_err() {
            living(|tokens| tokens.remove(&token));
        }
        made.map(|(path, held)| Mark {
            name: token,
            path,
            held,
            folders: BTreeSet::new(),
            kept: false,
        })
    }

    /// The new mark of `token`, made and locked.
    #[expect(
        clippy::disallowed_methods,
        reason = "the extraction's mark, read by the next start's sweep: NUL-framed folders appended unsynced and locked by its holder for its life -- a kill leaves it whole, and a power cut or a torn tail only leaves a folder unlisted, its hidden files hidden and never under a name that looks complete; a sync a folder would cost 15 ms, 75 s for 5,000 folders (§5d rule 52)"
    )]
    fn held(&self, token: &str) -> Result<(PathBuf, Locked), io::Error> {
        let path = self.folder.join(token);
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .create_new(true)
            .open(&path)?;
        let held = locked(file, &path)?.ok_or(io::ErrorKind::NotFound)?;
        Ok((path, held))
    }

    /// Removes the partial files of every holder that has ended, and their
    /// marks; leaves those of a holder that lives. Only a name of a dead
    /// mark's own form ([`Partial::prefix`] and its digits) in a folder it
    /// lists is removed, and never a folder.
    ///
    /// # Errors
    ///
    /// What the system says where the register cannot be read; a mark or a
    /// partial file that cannot be removed is left for the next start.
    pub fn swept(&self) -> Result<Vec<PathBuf>, io::Error> {
        let entries = match fs::read_dir(&self.folder) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error),
        };
        let mut removed = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(token) = entry
                .file_name()
                .to_str()
                .filter(|name| is_token(name) && !living(|tokens| tokens.contains(*name)))
                .map(str::to_owned)
            else {
                continue;
            };
            let Ok(Some(held)) = File::open(&path).and_then(|file| locked(file, &path)) else {
                continue;
            };
            if sweep_mark(&held, &token, &mut removed).is_ok() {
                let _ = fs::remove_file(&path);
            }
        }
        removed.sort();
        Ok(removed)
    }
}

/// What `with` makes of the tokens of this process's living holders.
fn living<T>(with: impl FnOnce(&mut BTreeSet<String>) -> T) -> T {
    with(
        LIVING
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert_with(BTreeSet::new),
    )
}

/// 64 bits of the kernel's randomness (`atomos_syscall_process::random`):
/// a token tells one mark from another and guards nothing, so it need not
/// be secret, only unique -- the reason no cryptographic generator is
/// asked (decision 0074), as for an alarm's identifier
/// (`atomos_clocks_model::alarm::Identifiers`).
///
/// # Errors
///
/// What the kernel answered.
fn random() -> Result<u64, io::Error> {
    let mut bits = [0_u8; 8];
    atomos_syscall_process::random::fill(&mut bits)?;
    Ok(u64::from_ne_bytes(bits))
}

/// `file`, open at `path`, locked where no living holder has it and it is
/// still `path`'s: nothing where a holder has it, or where a sweep removed
/// it before it was locked here.
fn locked(file: File, path: &Path) -> Result<Option<Locked>, io::Error> {
    let held = match Locked::try_exclusive(file) {
        Ok(held) => held,
        Err(Untaken::Held(_)) => return Ok(None),
        Err(Untaken::Failed(error)) => return Err(error),
    };
    let opened = held.file().metadata()?;
    Ok(fs::symlink_metadata(path)
        .is_ok_and(|named| named.dev() == opened.dev() && named.ino() == opened.ino())
        .then_some(held))
}

/// Removes, in every folder the mark `held` lists, the partial files of
/// `token`, each said in `removed`.
///
/// # Errors
///
/// What the system says where the mark cannot be read.
fn sweep_mark(held: &Locked, token: &str, removed: &mut Vec<PathBuf>) -> Result<(), io::Error> {
    let mut listed = Vec::new();
    let mut file = held.file();
    file.read_to_end(&mut listed)?;
    for folder in mark_folders(&listed) {
        sweep_folder(&folder, token, removed);
    }
    Ok(())
}

/// One folder's entry in a mark, which [`Register::marked`] appends to it:
/// a NUL, the bytes of `folder`'s absolute path, and a NUL. Between two
/// NULs, so that an entry a full disk cut short and the next one after it
/// are two names, never one. Nothing where `folder` is not absolute or
/// holds a NUL: no entry could carry it, and [`mark_folders`] would read
/// it as none, or as two.
#[must_use]
pub fn mark_entry(folder: &Path) -> Option<Vec<u8>> {
    let path = folder.as_os_str().as_bytes();
    if !folder.is_absolute() || path.contains(&0) {
        return None;
    }
    let mut entry = Vec::with_capacity(path.len() + 2);
    entry.push(0);
    entry.extend_from_slice(path);
    entry.push(0);
    Some(entry)
}

/// The folders the mark `mark` lists, in the order they were written: every
/// run of bytes between two NULs that is an absolute path. A pure function,
/// the one reader of a mark, which [`mark_entry`] writes the entries of.
///
/// - A run that is empty -- between the NUL that ends one entry and the NUL
///   that starts the next -- is no folder.
/// - A run that an entry cut short by a full disk left, and the next
///   entry's first NUL ended, is a folder of its own -- a path that may
///   name no folder, never the start of the next entry's.
/// - The bytes after the last NUL end no entry, a write cut short, and are
///   not read; nor are those before the first, which no writer puts there.
/// - A run that is no absolute path is not read: the writer writes none,
///   and a relative one would be swept in the working directory.
#[must_use]
pub fn mark_folders(mark: &[u8]) -> Vec<PathBuf> {
    let Some(last) = mark.iter().rposition(|&byte| byte == 0) else {
        return Vec::new();
    };
    mark[..last]
        .split(|&byte| byte == 0)
        .skip(1)
        .map(|run| Path::new(OsStr::from_bytes(run)))
        .filter(|folder| folder.is_absolute())
        .map(Path::to_path_buf)
        .collect()
}

/// Removes in `folder` every name of a partial file of `token`: a link
/// itself and never what it names, and never a folder.
fn sweep_folder(folder: &Path, token: &str, removed: &mut Vec<PathBuf>) {
    // A folder that is gone, or is none, has nothing to sweep.
    let Ok((opened, entries)) = listing(folder) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_bytes();
        let ours = str::from_utf8(name)
            .is_ok_and(|name| Partial::ALL.iter().any(|kind| kind.names(name, token)));
        if ours && atomos_syscall::fs::unlinkat(&opened, name, AtFlags::empty()).is_ok() {
            removed.push(folder.join(OsStr::from_bytes(name)));
        }
    }
}

/// `folder`, open, and its entries, read through the same descriptor the
/// names are removed through.
fn listing(folder: &Path) -> Result<(OwnedFd, Dir), atomos_syscall_process::Errno> {
    let opened =
        atomos_syscall::fs::open(folder, OFlags::DIRECTORY | OFlags::RDONLY, Mode::empty())?;
    let entries = Dir::read_from(&opened)?;
    Ok((opened, entries))
}

/// Whether `name` is a mark's: a process ID, a dot and 16 hexadecimal
/// digits.
fn is_token(name: &str) -> bool {
    name.split_once('.').is_some_and(|(process, bits)| {
        !process.is_empty()
            && process.bytes().all(|byte| byte.is_ascii_digit())
            && bits.len() == 16
            && bits.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::fs;
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};

    use atomos_testkit::golden;

    use super::{Partial, Register, is_token, living, mark_entry, mark_folders, unrecorded};

    /// A dead holder's token.
    const DEAD: &str = "7.00000000000000a1";

    /// A scratch folder of the test's own.
    fn scratch() -> tempfile::TempDir {
        tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// The names in `folder`, sorted.
    fn names(folder: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(folder)
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// Writes `content` to `path`.
    fn written(path: &Path, content: &[u8]) {
        fs::write(path, content).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }

    /// `paths` as a mark lists folders, each between two NULs.
    fn listed(paths: &[&Path]) -> Vec<u8> {
        let mut listed = Vec::new();
        for path in paths {
            listed.push(0);
            listed.extend_from_slice(path.as_os_str().as_encoded_bytes());
            listed.push(0);
        }
        listed
    }

    /// `register`'s token for `folder`.
    fn token(register: &Register, folder: &Path) -> String {
        register
            .marked(folder)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    #[test]
    fn a_mark_lists_each_folder_once_and_goes_with_its_holder() {
        let folder = scratch();
        let register = Register::at(folder.path().join("register"));
        let first = token(&register, folder.path());
        assert!(is_token(&first), "{first}");
        assert!(first.starts_with(&format!("{}.", std::process::id())));
        for again in [folder.path(), Path::new("elsewhere"), folder.path()] {
            assert_eq!(token(&register, again), first);
        }
        let elsewhere = std::env::current_dir()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .join("elsewhere");
        assert_eq!(
            fs::read(folder.path().join("register").join(&first)).ok(),
            Some(listed(&[folder.path(), &elsewhere]))
        );
        // A second holder has a token of its own, and a sweep leaves both:
        // their holders live.
        let second = Register::at(folder.path().join("register"));
        assert_ne!(token(&second, folder.path()), first);
        assert_eq!(register.swept().ok(), Some(Vec::new()));
        assert_eq!(names(&folder.path().join("register")).len(), 2);
        drop(register);
        drop(second);
        assert_eq!(names(&folder.path().join("register")), Vec::<String>::new());
        // No path cannot be recorded, nor anything in a register that is no
        // folder.
        assert!(
            Register::at(folder.path().join("register"))
                .marked(Path::new(""))
                .is_err()
        );
        written(&folder.path().join("file"), b"");
        assert!(
            Register::at(folder.path().join("file"))
                .marked(folder.path())
                .is_err()
        );
        // A register folder that may not be written makes no mark.
        let shut = folder.path().join("shut");
        fs::create_dir(&shut).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let permitted = |mode| {
            use std::os::unix::fs::PermissionsExt;
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the test closes and opens its own folder"
            )]
            fs::set_permissions(&shut, fs::Permissions::from_mode(mode))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        };
        permitted(0o555);
        assert!(Register::at(&shut).marked(folder.path()).is_err());
        permitted(0o755);
    }

    /// Verifies: REQ-FILE-4. Technique: state transition -- a mark kept
    /// before it is made, and after a partial file of its token stays.
    /// Oracle: specification -- the mark outlives its holder, and the next
    /// start sweeps the file and the mark.
    #[test]
    fn a_mark_whose_partial_file_could_not_be_removed_is_kept_for_the_next_start() {
        let folder = scratch();
        let marks = folder.path().join("register");
        let register = Register::at(&marks);
        // Kept before a mark is made: there is none to keep.
        register.keep();
        let held = token(&register, folder.path());
        let left = folder.path().join(format!(
            "{}00000000000000b2",
            Partial::Extracted.prefix(&held)
        ));
        written(&left, b"x");
        register.keep();
        drop(register);
        assert_eq!(names(&marks), [held]);
        assert_eq!(Register::at(&marks).swept().ok(), Some(vec![left]));
        assert_eq!(names(&marks), Vec::<String>::new());
    }

    /// Verifies: REQ-FILE-4. Technique: equivalence partitioning and
    /// boundary value -- names of a dead holder's form, of each kind, as a
    /// file, a link and a folder; names of a living holder's, of another
    /// token's, and names that differ from the form by one digit too few or
    /// too many, an uppercase digit, a letter past `f`, a suffix or another
    /// kind. Oracle: specification -- exactly the prefix and 16 lowercase
    /// hexadecimal digits of a dead holder's token are swept, and never a
    /// folder or what a link names.
    #[test]
    fn the_partial_files_of_ended_holders_are_swept_and_no_other() {
        let folder = scratch();
        let register = folder.path().join("register");
        let out = folder.path().join("out");
        let named = |kind: Partial, token: &str, rest: &str| {
            out.join(format!("{}{rest}", kind.prefix(token)))
        };
        // A folder of a partial file's name is never removed.
        let inner = named(Partial::Extracted, DEAD, "00000000000000a0");
        fs::create_dir_all(&inner).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        fs::create_dir_all(&register)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // 64 bits as a holder writes them, and names that differ from that
        // form by one digit.
        let digits = format!("{:016x}", 0x0123_4567_89ab_cdef_u64);
        let dead = [
            named(Partial::Extracted, DEAD, &digits),
            named(Partial::Archive, DEAD, "00000000000000a5"),
        ];
        let notes = out.join("notes.txt");
        let kept = [
            named(Partial::Extracted, "7.00000000000000a2", &digits),
            named(Partial::Extracted, "7", &digits),
            named(Partial::Extracted, DEAD, &digits[1..]),
            named(Partial::Extracted, DEAD, &format!("{digits}0")),
            named(Partial::Extracted, DEAD, &digits.to_ascii_uppercase()),
            named(Partial::Extracted, DEAD, &format!("{}g", &digits[1..])),
            named(Partial::Extracted, DEAD, &format!("{digits}.partial")),
            named(Partial::Archive, DEAD, ""),
            out.join(format!(".atomos-edit-{DEAD}-{digits}")),
            notes.clone(),
        ];
        for path in dead.iter().chain(&kept) {
            written(path, b"x");
        }
        // A hidden link is removed as itself, never what it names.
        let link = named(Partial::Extracted, DEAD, "00000000000000a1");
        std::os::unix::fs::symlink(&notes, &link)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // The dead holder's mark lists the folder after an entry a full
        // disk cut short, a folder that is gone, and one that is no folder;
        // other names in the register are no marks, and one that cannot be
        // read is left.
        let mut mark = vec![0];
        mark.extend_from_slice(folder.path().join("cut").as_os_str().as_encoded_bytes());
        mark.extend(listed(&[&out, &folder.path().join("gone"), &notes]));
        written(&register.join(DEAD), &mark);
        written(&register.join("notes"), b"");
        written(&register.join("8.x"), b"");
        fs::create_dir(register.join("9.00000000000000b1"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // A living holder's mark of the same folder.
        let living_holder = Register::at(&register);
        let alive = token(&living_holder, &out);
        let writing = named(Partial::Extracted, &alive, "00000000000000d2");
        written(&writing, b"x");
        let mut expected: Vec<PathBuf> = dead.to_vec();
        expected.push(link.clone());
        expected.sort();
        assert_eq!(Register::at(&register).swept().ok(), Some(expected));
        for path in kept.iter().chain([&writing]) {
            assert!(path.exists(), "{}", path.display());
        }
        assert!(link.symlink_metadata().is_err());
        assert!(inner.is_dir());
        let mut left = vec![alive, "8.x".to_owned(), "9.00000000000000b1".to_owned()];
        left.push("notes".to_owned());
        left.sort();
        assert_eq!(names(&register), left);
        // No register yet is nothing to sweep; one that is no folder cannot be
        // read.
        assert_eq!(
            Register::at(folder.path().join("none")).swept().ok(),
            Some(Vec::new())
        );
        assert!(Register::at(&notes).swept().is_err());
    }

    /// Verifies: REQ-FILE-4. Technique: state transition -- a mark this
    /// process says lives, then one it no longer does. Oracle:
    /// specification -- the partial file of a living holder's stays, and
    /// is swept once the holder is no longer living.
    #[test]
    fn a_sweep_never_opens_a_mark_of_its_own_process_s_living_holders() {
        // On NFS a lock is a POSIX lock, which never stops its own process:
        // the mark of a holder this process says lives is left, locked or
        // not.
        let folder = scratch();
        let register = folder.path().join("register");
        fs::create_dir_all(&register)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let token = format!("{}.00000000000000c1", std::process::id());
        let writing = folder.path().join(format!(
            "{}00000000000000c2",
            Partial::Extracted.prefix(&token)
        ));
        written(&writing, b"x");
        written(&register.join(&token), &listed(&[folder.path()]));
        living(|tokens| tokens.insert(token.clone()));
        assert_eq!(Register::at(&register).swept().ok(), Some(Vec::new()));
        assert!(writing.exists());
        living(|tokens| tokens.remove(&token));
        assert_eq!(Register::at(&register).swept().ok(), Some(vec![writing]));
    }

    #[test]
    fn a_token_is_a_process_and_64_bits() {
        for token in ["41.0123456789abcdef", DEAD] {
            assert!(is_token(token), "{token}");
        }
        for name in [
            "41",
            "41.",
            ".0123456789abcdef",
            "x.0123456789abcdef",
            "41.0123456789abcdeg",
            "41.0123456789abcde",
            "",
        ] {
            assert!(!is_token(name), "{name}");
        }
        assert_eq!(unrecorded(), format!("u{}", std::process::id()));
        assert!(!is_token(&unrecorded()));
    }

    /// The path of `bytes`.
    fn path(bytes: &[u8]) -> PathBuf {
        PathBuf::from(OsStr::from_bytes(bytes))
    }

    /// The entry of the folder at `bytes`, which is written.
    fn entry(bytes: &[u8]) -> Vec<u8> {
        mark_entry(&path(bytes))
            .unwrap_or_else(|| panic!("{} is written", String::from_utf8_lossy(bytes)))
    }

    /// Technique: equivalence partitioning -- entries whole, one a full
    /// disk cut short before the next, bytes after the last NUL and before
    /// the first, a relative run, empty runs, a path of no UTF-8 and one
    /// folder twice. Oracle: specification -- every absolute run between
    /// two NULs, in order, and nothing else.
    #[test]
    fn a_mark_lists_every_absolute_run_between_two_nuls_in_order() {
        for (mark, folders) in [
            (&b""[..], Vec::new()),
            (&b"\0/a\0"[..], vec![path(b"/a")]),
            (&b"\0/a\0\0/b\0"[..], vec![path(b"/a"), path(b"/b")]),
            (&b"\0/a/b\0/c\0"[..], vec![path(b"/a/b"), path(b"/c")]),
            (&b"\0/a\0\0/b"[..], vec![path(b"/a")]),
            (&b"\0/a"[..], Vec::new()),
            (&b"/x\0/a\0"[..], vec![path(b"/a")]),
            (&b"\0relative\0\0/a\0"[..], vec![path(b"/a")]),
            (&b"\0\0\0"[..], Vec::new()),
            (&b"\0/caf\xe9\0"[..], vec![path(b"/caf\xe9")]),
            (&b"\0/a\0\0/a\0"[..], vec![path(b"/a"), path(b"/a")]),
        ] {
            assert_eq!(mark_folders(mark), folders, "{mark:?}");
        }
    }

    /// Technique: equivalence partitioning and boundary value -- an
    /// absolute path, the root, a relative path, no path, and a path that
    /// holds a NUL. Oracle: specification -- an absolute path between two
    /// NULs, and nothing an entry could not carry back.
    #[test]
    fn a_folder_s_entry_is_its_absolute_path_between_two_nuls_and_no_other_is_written() {
        assert_eq!(mark_entry(Path::new("/a/b")), Some(b"\0/a/b\0".to_vec()));
        assert_eq!(mark_entry(Path::new("/")), Some(b"\0/\0".to_vec()));
        for unwritten in [&b"relative"[..], &b""[..], &b"/a\0b"[..]] {
            assert_eq!(mark_entry(&path(unwritten)), None, "{unwritten:?}");
        }
        let folder = scratch();
        let refused = Register::at(folder.path().join("register"))
            .marked(&path(b"/a\0b"))
            .err()
            .map(|error| error.kind());
        assert_eq!(refused, Some(io::ErrorKind::InvalidInput));
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Technique: property -- any absolute paths of any bytes but NUL,
        /// their entries written in order, and every proper prefix of the
        /// mark. Oracle: the reader and the writer held to each other: the
        /// mark reads back as the folders written, and a mark cut short
        /// lists the folders whose entries are whole in it, the first ones,
        /// and never another.
        #[test]
        fn a_mark_written_reads_back_and_each_cut_lists_the_entries_whole_in_it(
            names in proptest::collection::vec(proptest::collection::vec(1_u8..=255, 0..12), 0..6),
        ) {
            let folders: Vec<PathBuf> = names
                .iter()
                .map(|name| path(&[&b"/"[..], name.as_slice()].concat()))
                .collect();
            let entries: Vec<Vec<u8>> = folders
                .iter()
                .map(|folder| entry(folder.as_os_str().as_bytes()))
                .collect();
            let mark = entries.concat();
            proptest::prop_assert_eq!(mark_folders(&mark), folders.clone());
            let ends: Vec<usize> = entries
                .iter()
                .scan(0, |end, one| {
                    *end += one.len();
                    Some(*end)
                })
                .collect();
            for end in 0..mark.len() {
                let whole = ends.iter().filter(|&&ended| ended <= end).count();
                proptest::prop_assert_eq!(mark_folders(&mark[..end]), folders[..whole].to_vec());
            }
        }
    }

    /// The seeds of the fuzz target `list_register_mark`, each held to its
    /// file of the corpus; `ATOMOS_BLESS=1` writes them again. Technique:
    /// golden -- the corpus's files. Oracle: the writer, [`mark_entry`] --
    /// a mark of one folder and of two, a path of no UTF-8, the root, a
    /// mark cut within its second entry, and one whose first entry a full
    /// disk cut short before the next was written.
    #[test]
    fn the_register_mark_s_seeds_are_what_its_writer_writes() {
        let downloads = entry(b"/home/person/Downloads");
        let stick = entry(b"/media/person/STICK/photos");
        let two = [downloads.clone(), stick.clone()].concat();
        let seeds = [
            ("one-folder", downloads.clone()),
            ("two-folders", two.clone()),
            ("no-utf-8", entry(b"/home/person/caf\xe9 \xff")),
            ("root", entry(b"/")),
            ("cut-in-the-second", two[..downloads.len() + 8].to_vec()),
            (
                "cut-then-the-next",
                [&downloads[..downloads.len() - 4], &stick[..]].concat(),
            ),
        ];
        let corpus =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/list_register_mark");
        for (file, seed) in &seeds {
            golden::held(corpus.join(file), seed);
        }
    }

    #[test]
    fn a_lock_the_kernel_refuses_is_said() {
        let folder = scratch();
        let path = folder.path().join(DEAD);
        written(&path, b"");
        // A file opened only for its path takes no lock: EBADF.
        let file = std::os::unix::fs::OpenOptionsExt::custom_flags(
            &mut fs::OpenOptions::new(),
            atomos_syscall::fs::OFlags::PATH.bits().cast_signed(),
        )
        .read(true)
        .open(&path)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(super::locked(file, &path).is_err());
    }

    /// Two tokens' bits are two draws of the kernel's randomness.
    #[test]
    fn two_tokens_bits_are_two_draws() {
        let (one, two) = (
            super::random().expect("drawn"),
            super::random().expect("drawn"),
        );
        assert_ne!(one, two);
        assert!(is_token(&format!("{}.{one:016x}", std::process::id())));
    }
}

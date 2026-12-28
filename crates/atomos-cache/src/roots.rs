// SPDX-License-Identifier: Apache-2.0

//! The roots of a cache: what is still wanted, and why.
//!
//! A root is a set of entries ([`Reference`]) and the thing that wants them,
//! its [`Anchor`]. A collection keeps whatever a live root reaches and takes
//! the rest ([`crate::collection`]) -- the garbage collector's roots of Nix,
//! `/nix/var/nix/gcroots`, in a store that has no store paths of its own to
//! keep them in.
//!
//! ## Anchored at what a build left
//!
//! A build's root is anchored at the **record it wrote** beside its image:
//! the root lives as long as a file of the record's bytes is at the
//! record's path, and no longer -- Nix's indirect roots, which live as long
//! as the `result` link a build left. A record taken away, or written anew
//! by the next build of that name, leaves its root dead: nobody can build
//! from it here any more, and what only it reached goes.
//!
//! The record is known by **what it holds**, its SHA-256 ([`Identity`]):
//! a record touched, copied back from a backup or checked out again is the
//! same record, and its root stays. Where the system's word for the file --
//! its device, its number there, its length and its time -- is what it was
//! when the bytes were last read, they are not read again. A record moved
//! or copied elsewhere is registered there with `atomos cache keep`
//! ([`Roots::kept`]), which finds the root of the same bytes.
//!
//! A root may instead be **named**: the feeds of the scan's last fetch,
//! which no record names, are one root a fetch replaces with every fetch.
//!
//! ## Whose it is
//!
//! A root says the **project** whose build registered it, where it is a
//! project's: its file, and the name the file gives it. A project's cap
//! bounds what the roots of that file alone reach, and takes nothing any
//! other root reaches ([`crate::collection`]). The name outlives the file's
//! place: a fresh checkout of the project, somewhere else, is the same
//! project, and a command that builds it holds the roots its earlier
//! checkouts left, dead or not, while it runs ([`crate::lease`]).
//!
//! ## One file a root
//!
//! A root is a file in the cache's `roots/` directory, named by a hash of
//! its anchor and its record's digest: the build that writes a record anew
//! registers the root of the new one beside the old, before it puts the
//! record in place, and the old one dies when the new record takes its
//! place -- a build killed between the two leaves the old record, its root
//! whole. `atomos test` extends a root by the image it tested from it.
//! Written aside and renamed into place: a collection reads the root before
//! it or the root after it, never half of one.

use std::collections::BTreeSet;
use std::io::{Read as _, Write as _};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use atomos_syscall_process::replacement::{Attributes, Existing, replace};

use crate::Error;
use crate::usage::{self, Malformed, Reference};

/// The directory, inside a cache, its roots are in.
pub const DIRECTORY: &str = "roots";

/// What a root is for: what wants the entries it reaches.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Anchor {
    /// A file -- a build's record, a scan's report, an image a test booted
    /// -- for as long as the file at its path holds what it held.
    File(PathBuf),
    /// A name: for as long as the root is not replaced.
    Named(String),
}

impl std::fmt::Display for Anchor {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::File(path) => write!(formatter, "{}", path.display()),
            Self::Named(name) => write!(formatter, "{name} (named)"),
        }
    }
}

/// How long a SHA-256 is.
const DIGEST: usize = 32;

/// A file, by what it holds: its SHA-256, and where the system last said
/// a file of those bytes was ([`Seen`]), so that it is not read again
/// while that is still so.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Identity {
    /// The SHA-256 of its bytes.
    pub digest: [u8; DIGEST],
    /// The file of those bytes as the system said it was, where it was
    /// looked at.
    pub seen: Option<Seen>,
}

/// A file as the system says it is: on which device, its number there,
/// its length, and when it was last changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Seen {
    /// The device it is on.
    pub device: u64,
    /// Its number on that device.
    pub inode: u64,
    /// How long it is.
    pub length: u64,
    /// When it was last changed: seconds since the epoch.
    pub seconds: i64,
    /// And nanoseconds past them.
    pub nanoseconds: i64,
}

impl Seen {
    /// The file at `path` as the system says it is, where it is a file.
    #[must_use]
    pub fn of(path: &Path) -> Option<Self> {
        let metadata = std::fs::metadata(path).ok()?;
        metadata.is_file().then(|| Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            length: metadata.size(),
            seconds: metadata.mtime(),
            nanoseconds: metadata.mtime_nsec(),
        })
    }
}

impl Identity {
    /// The file at `path` as it is now: its bytes read, and the system's
    /// word for it.
    ///
    /// # Errors
    ///
    /// What the system said, where it is no file or cannot be read.
    pub fn of(path: &Path) -> Result<Self, std::io::Error> {
        let seen = Seen::of(path).ok_or_else(|| {
            std::io::Error::other("a root is anchored at a file, and this is none")
        })?;
        // Seen before it is read: a file changed while it is read is seen
        // otherwise the next time, and read again then.
        let digest = digest_of(path)?;
        Ok(Self {
            digest,
            seen: Some(seen),
        })
    }

    /// Of `bytes`, before they are written: a record whose root is
    /// registered before it is put in place.
    #[must_use]
    pub fn of_bytes(bytes: &[u8]) -> Self {
        Self {
            digest: atomos_cryptography::digest::sha256(bytes),
            seen: None,
        }
    }

    /// Whether the file at `path` holds these bytes: without reading it
    /// where the system says of it what it said when they were last read
    /// -- and with what it says now, where they were read again.
    #[must_use]
    pub fn held_at(&self, path: &Path) -> Holding {
        let Some(now) = Seen::of(path) else {
            return Holding::Not;
        };
        if self.seen == Some(now) {
            return Holding::Unchanged;
        }
        match Self::of(path) {
            Ok(again) if again.digest == self.digest => Holding::Again(again),
            _ => Holding::Not,
        }
    }
}

/// What [`Identity::held_at`] answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holding {
    /// The file is as it was seen: its bytes are not read again.
    Unchanged,
    /// The file changed as the system sees it and holds the same bytes:
    /// touched, copied back, checked out again. Seen anew.
    Again(Identity),
    /// No file there, or another one.
    Not,
}

/// The SHA-256 of the file at `path`, read a mebibyte at a time.
fn digest_of(path: &Path) -> Result<[u8; DIGEST], std::io::Error> {
    let mut file = std::fs::File::open(path)?;
    let mut hash = atomos_cryptography::digest::Sha256::new();
    let mut buffer = vec![0u8; 1 << 20];
    loop {
        match file.read(&mut buffer)? {
            0 => return Ok(hash.finish()),
            read => hash.update(&buffer[..read]),
        }
    }
}

/// The project a root is of: its file, as the cache names it, and the name
/// the file gives the project.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Project {
    /// The project's file, every link followed.
    pub file: PathBuf,
    /// The project's name, as its file says it.
    pub name: String,
}

/// One root: what it is anchored at, whose it is, and the entries it
/// reaches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Root {
    /// What it is anchored at.
    pub anchor: Anchor,
    /// What the anchor's file holds; none for a named root.
    pub identity: Option<Identity>,
    /// The project whose build registered it, where it was one's.
    pub project: Option<Project>,
    /// The entries it reaches.
    pub references: BTreeSet<Reference>,
}

impl Root {
    /// Whether it is still anchored: its name, or its file holding what it
    /// held.
    #[must_use]
    pub fn holding(&self) -> Holding {
        match (&self.anchor, &self.identity) {
            (Anchor::Named(_), _) => Holding::Unchanged,
            (Anchor::File(path), Some(identity)) => identity.held_at(path),
            (Anchor::File(_), None) => Holding::Not,
        }
    }

    /// Whether it is still anchored, as [`Root::holding`] says.
    #[must_use]
    pub fn live(&self) -> bool {
        self.holding() != Holding::Not
    }

    /// The root as its file holds it: its anchor's line, its project's,
    /// then its references as [`usage::written`] writes them.
    #[must_use]
    pub fn written(&self) -> String {
        let mut text = anchor_line(&self.anchor);
        if let Anchor::File(_) = self.anchor {
            text.push(' ');
            text.push_str(&identity_line(self.identity.as_ref()));
        }
        text.push_str("\nproject ");
        text.push_str(&self.project.as_ref().map_or_else(
            || "none".to_owned(),
            |project| {
                format!(
                    "{} {}",
                    atomos_hexadecimal::encode(project.file.as_os_str().as_bytes()),
                    atomos_hexadecimal::encode(project.name.as_bytes())
                )
            },
        ));
        text.push('\n');
        text.push_str(&usage::written(&self.references));
        text
    }
}

/// The root `text` holds, as [`Root::written`] writes it.
///
/// # Errors
///
/// [`Malformed`], naming the first line that is not one.
pub fn read(text: &str) -> Result<Root, Malformed> {
    let refuse = |line, why| Malformed { line, why };
    let (first, rest) = text
        .split_once('\n')
        .ok_or(refuse(1, "no line that says what the root is anchored at"))?;
    let (anchor, identity) = match first.strip_prefix("anchor ") {
        Some(rest) => {
            let (path, identity) = rest
                .split_once(' ')
                .ok_or(refuse(1, "not a path and what it held apart by a space"))?;
            let anchor = anchor_read(&format!("anchor {path}"), 1)?;
            let identity = identity_read(identity).ok_or(refuse(1, "not what the file held"))?;
            (anchor, identity)
        }
        None => (anchor_read(first, 1)?, None),
    };
    if matches!(anchor, Anchor::File(_)) && identity.is_none() {
        return Err(refuse(1, "a file whose bytes are not said"));
    }
    let (second, rest) = rest
        .split_once('\n')
        .ok_or(refuse(2, "no line that says whose the root is"))?;
    let project = match second.strip_prefix("project ") {
        Some("none") => None,
        Some(project) => Some(project_read(project).ok_or(refuse(
            2,
            "not an absolute path and a name apart by a space",
        ))?),
        None => return Err(refuse(2, "not `project`")),
    };
    let references = usage::read(rest).map_err(|malformed| Malformed {
        line: malformed.line + 2,
        why: malformed.why,
    })?;
    Ok(Root {
        anchor,
        identity,
        project,
        references,
    })
}

/// The line that says what a root or a lease is anchored at, without its
/// line break: `anchor <path>`, the path's bytes in hexadecimal -- a path
/// may hold any byte but the null, a line break among them -- or `named
/// <name>`.
pub(crate) fn anchor_line(anchor: &Anchor) -> String {
    match anchor {
        Anchor::File(path) => format!(
            "anchor {}",
            atomos_hexadecimal::encode(path.as_os_str().as_bytes())
        ),
        Anchor::Named(name) => format!("named {name}"),
    }
}

/// [`anchor_line`] read, as the `number`th line.
pub(crate) fn anchor_read(line: &str, number: usize) -> Result<Anchor, Malformed> {
    let refuse = |why| Malformed { line: number, why };
    if let Some(name) = line.strip_prefix("named ") {
        return usage::a_name(name)
            .then(|| Anchor::Named(name.to_owned()))
            .ok_or_else(|| refuse("not a name a root can have"));
    }
    let path = line
        .strip_prefix("anchor ")
        .ok_or_else(|| refuse("neither `anchor` nor `named`"))?;
    path_read(path)
        .map(Anchor::File)
        .ok_or_else(|| refuse("not an absolute path in hexadecimal"))
}

/// A project's file, an absolute path, and its name, each in hexadecimal
/// and a space between: the name any text but the empty one.
fn project_read(text: &str) -> Option<Project> {
    let (file, name) = text.split_once(' ')?;
    let name = String::from_utf8(atomos_hexadecimal::decode::<Vec<u8>>(name).ok()?).ok()?;
    (!name.is_empty()).then_some(Project {
        file: path_read(file)?,
        name,
    })
}

/// An absolute path, its bytes in hexadecimal.
fn path_read(text: &str) -> Option<PathBuf> {
    let path = atomos_hexadecimal::decode::<Vec<u8>>(text).ok()?;
    (path.first() == Some(&b'/') && !path.contains(&0))
        .then(|| PathBuf::from(std::ffi::OsStr::from_bytes(&path)))
}

/// `<sha256> <device>:<inode>:<length>:<seconds>.<nanoseconds>`, or the
/// digest and `unseen`.
fn identity_line(identity: Option<&Identity>) -> String {
    let Some(identity) = identity else {
        return "none".to_owned();
    };
    let seen = identity.seen.map_or_else(
        || "unseen".to_owned(),
        |seen| {
            format!(
                "{}:{}:{}:{}.{}",
                seen.device, seen.inode, seen.length, seen.seconds, seen.nanoseconds
            )
        },
    );
    format!("{} {seen}", atomos_hexadecimal::encode(identity.digest))
}

/// [`identity_line`] read: `None` for `none`, and nothing at all for what
/// is not one.
#[expect(
    clippy::option_option,
    reason = "a line that says no identity, and one that is no line of one"
)]
fn identity_read(text: &str) -> Option<Option<Identity>> {
    if text == "none" {
        return Some(None);
    }
    let (digest, seen) = text.split_once(' ')?;
    let digest: [u8; DIGEST] = atomos_hexadecimal::decode(digest).ok()?;
    let seen = match seen {
        "unseen" => None,
        seen => Some(seen_read(seen)?),
    };
    Some(Some(Identity { digest, seen }))
}

/// `<device>:<inode>:<length>:<seconds>.<nanoseconds>`, read.
fn seen_read(text: &str) -> Option<Seen> {
    let mut fields = text.split(':');
    let mut next = || fields.next();
    let device = number(next()?)?;
    let inode = number(next()?)?;
    let length = number(next()?)?;
    let (seconds, nanoseconds) = next()?.split_once('.')?;
    if next().is_some() {
        return None;
    }
    let seconds = signed(seconds)?;
    let nanoseconds = signed(nanoseconds)?;
    (0..1_000_000_000).contains(&nanoseconds).then_some(Seen {
        device,
        inode,
        length,
        seconds,
        nanoseconds,
    })
}

/// Decimal digits, written as Rust writes a number: no sign, and no
/// nought before another digit.
fn number(text: &str) -> Option<u64> {
    let canonical = !text.is_empty()
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    canonical.then(|| text.parse().ok()).flatten()
}

/// [`number`], with a minus before it where it is below nought.
fn signed(text: &str) -> Option<i64> {
    match text.strip_prefix('-') {
        Some(digits) if digits != "0" => number(digits)
            .and_then(|magnitude| i64::try_from(magnitude).ok())
            .map(|magnitude| -magnitude),
        Some(_) => None,
        None => number(text).and_then(|magnitude| i64::try_from(magnitude).ok()),
    }
}

/// How a root is registered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Registration {
    /// In place of the root of the same anchor and the same bytes: a
    /// build, which reaches what it reaches and no longer what the build
    /// before it did.
    Replacing,
    /// Beside what the root of the same anchor and the same bytes reaches:
    /// what a test made from the image a build left, a record kept again.
    Extending,
}

/// A root's file, as a collection finds it: where, and what it says.
#[derive(Debug)]
pub struct Found {
    /// Where its file is.
    pub path: PathBuf,
    /// What it says, or why that does not read.
    pub root: Result<Root, Malformed>,
}

/// The roots of the cache at a directory.
#[derive(Debug, Clone)]
pub struct Roots {
    directory: PathBuf,
}

/// The lock a root is registered and taken away under, so that two
/// extensions of one root at once both stand, and a collection never takes
/// away a root registered again since it looked.
const LOCK: &str = "lock";

impl Roots {
    /// The roots of the cache at `cache`.
    #[must_use]
    pub fn of(cache: &Path) -> Self {
        Self {
            directory: cache.join(DIRECTORY),
        }
    }

    /// Register `root`, `how` says how: its anchor's path made absolute,
    /// and a file anchor's bytes read where `root` does not say them.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`], naming the directory or the anchor: where the
    /// roots cannot be written, or a file anchor whose bytes are not said
    /// is no file.
    pub fn register(&self, root: &Root, how: Registration) -> Result<(), Error> {
        let unusable = |path: &Path| {
            let path = path.display().to_string();
            move |source| Error::Unusable { path, source }
        };
        let mut root = root.clone();
        if let Anchor::File(path) = &root.anchor {
            let path = std::path::absolute(path).map_err(unusable(path))?;
            root.anchor = Anchor::File(path.clone());
            if root.identity.is_none() {
                root.identity = Some(match self.seen_before(&root.anchor, &path) {
                    Some(identity) => identity,
                    None => Identity::of(&path).map_err(unusable(&path))?,
                });
            }
        }
        let _lock = self.locked()?;
        let path = self.directory.join(file_name(&root));
        if how == Registration::Extending
            && let Some(before) = std::fs::read_to_string(&path)
                .ok()
                .and_then(|text| read(&text).ok())
            && before.anchor == root.anchor
            && before.identity.map(|before| before.digest)
                == root.identity.map(|identity| identity.digest)
        {
            root.references.extend(before.references);
            root.identity = root.identity.or(before.identity);
        }
        recorded(&path, &root)
    }

    /// The file `copy` registered as a root of what the root of a file of
    /// the same bytes reaches -- a record moved, copied, archived -- and of
    /// the same project: how many entries it reaches, or none where no
    /// root of those bytes is left.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`], naming the file or the directory, where the
    /// file cannot be read or the root cannot be written.
    pub fn kept(&self, copy: &Path) -> Result<Option<usize>, Error> {
        let unusable = |path: &Path| {
            let path = path.display().to_string();
            move |source| Error::Unusable { path, source }
        };
        let copy = std::path::absolute(copy).map_err(unusable(copy))?;
        let identity = Identity::of(&copy).map_err(unusable(&copy))?;
        let same: Vec<Root> = self
            .all()
            .into_iter()
            .filter_map(|found| found.root.ok())
            .filter(|root| {
                root.identity
                    .is_some_and(|other| other.digest == identity.digest)
            })
            .collect();
        let Some(first) = same.first() else {
            return Ok(None);
        };
        let root = Root {
            anchor: Anchor::File(copy),
            identity: Some(identity),
            project: first.project.clone(),
            references: same
                .iter()
                .flat_map(|root| root.references.clone())
                .collect(),
        };
        let reaches = root.references.len();
        self.register(&root, Registration::Extending)?;
        Ok(Some(reaches))
    }

    /// The roots' files at `dead` taken away, each only where it still
    /// says what it said when it was found dead and `still_dead` holds of
    /// it -- under the lock a root is registered under, so that a root
    /// registered again since is never taken: how many were.
    #[must_use]
    pub fn taken_away(&self, dead: &[PathBuf], still_dead: impl Fn(&Root) -> bool) -> u64 {
        let Ok(_lock) = self.locked() else {
            return 0;
        };
        let mut taken = 0;
        for path in dead {
            if gone(path, &still_dead) && std::fs::remove_file(path).is_ok() {
                taken += 1;
            }
        }
        taken
    }

    /// How many of the roots' files `dead` [`Roots::taken_away`] would take
    /// away now, by `still_dead`, none taken: a collection's rehearsal.
    #[must_use]
    pub fn dead_still(&self, dead: &[PathBuf], still_dead: impl Fn(&Root) -> bool) -> u64 {
        dead.iter().filter(|path| gone(path, &still_dead)).count() as u64
    }

    /// The root at `path` written again with `seen`, where it still says
    /// what `root` says: a record touched or copied back, read once and
    /// not again.
    pub fn seen_again(&self, path: &Path, root: &Root, seen: Identity) {
        let Ok(_lock) = self.locked() else {
            return;
        };
        let current = std::fs::read_to_string(path)
            .ok()
            .and_then(|text| read(&text).ok());
        if current.as_ref() == Some(root) {
            let _ = recorded(
                path,
                &Root {
                    identity: Some(seen),
                    ..root.clone()
                },
            );
        }
    }

    /// What the file at `path` holds, where a root of `anchor` saw it as the
    /// system says it is now: a test's image of gigabytes is read once, not
    /// at every test of it.
    fn seen_before(&self, anchor: &Anchor, path: &Path) -> Option<Identity> {
        let now = Seen::of(path)?;
        self.all()
            .into_iter()
            .filter_map(|found| found.root.ok())
            .filter(|root| root.anchor == *anchor)
            .find_map(|root| root.identity.filter(|identity| identity.seen == Some(now)))
    }

    /// Every root's file, read: a file of the directory named as
    /// [`Roots::register`] names one -- anything else is not a root.
    #[must_use]
    pub fn all(&self) -> Vec<Found> {
        let mut found: Vec<Found> = crate::children(&self.directory)
            .filter(|(path, metadata)| metadata.is_file() && a_root_name(path))
            .map(|(path, _)| {
                let root = std::fs::read(&path)
                    .ok()
                    .and_then(|bytes| String::from_utf8(bytes).ok())
                    .ok_or(Malformed {
                        line: 1,
                        why: "the file cannot be read as text",
                    })
                    .and_then(|text| read(&text));
                Found { path, root }
            })
            .collect();
        found.sort_by(|one, other| one.path.cmp(&other.path));
        found
    }

    /// Where the roots are.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// The lock roots are registered and taken away under, held.
    fn locked(&self) -> Result<atomos_syscall_process::locked::Locked, Error> {
        let unusable = |source| Error::Unusable {
            path: self.directory.display().to_string(),
            source,
        };
        std::fs::create_dir_all(&self.directory).map_err(unusable)?;
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.directory.join(LOCK))
            .map_err(unusable)?;
        atomos_syscall_process::locked::Locked::exclusive(lock).map_err(unusable)
    }
}

/// `root` kept at `path`, its content replaced whole
/// ([`atomos_syscall_process::replacement::replace`]): a name of the replacement's own that
/// a crash left starts with a dot, and goes once it is a day old.
fn recorded(path: &Path, root: &Root) -> Result<(), Error> {
    let written = root.written();
    replace(
        path,
        Attributes::mode(0o644),
        Existing::Replaced,
        |mut file| file.write_all(written.as_bytes()),
    )
    .map_err(|source| Error::Unusable {
        path: path.display().to_string(),
        source,
    })
}

/// The name of the file `root` is kept in: FNV-1a's 128 bits over its
/// anchor's line and the digest of what its file holds, in hexadecimal,
/// by the workspace's one FNV-1a (atomos-crc's). Not a secret and not a
/// defence -- the file says its anchor whole -- only a name a path of any
/// length fits in.
fn file_name(root: &Root) -> String {
    let mut said = anchor_line(&root.anchor);
    if let Some(identity) = &root.identity {
        said.push(' ');
        said.push_str(&atomos_hexadecimal::encode(identity.digest));
    }
    let hash = atomos_crc::fnv::hash128(said.as_bytes(), atomos_crc::fnv::START128);
    format!("{hash:032x}")
}

/// Whether `path` is named as a root's file is: thirty-two hexadecimal
/// digits.
fn a_root_name(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.len() == 32 && name.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

/// Whether the root's file at `path` is to go: there, and a root
/// `still_dead` holds dead, or no root that reads.
fn gone(path: &Path, still_dead: impl Fn(&Root) -> bool) -> bool {
    match std::fs::read(path) {
        Ok(bytes) => String::from_utf8(bytes)
            .ok()
            .and_then(|text| read(&text).ok())
            .is_none_or(|root| still_dead(&root)),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    use super::{
        Anchor, Holding, Identity, Project, Root, Seen, anchor_line, anchor_read, file_name, read,
    };
    use crate::usage::{Malformed, Reference};

    fn seen() -> Seen {
        Seen {
            device: 2049,
            inode: 1_234_567,
            length: 4096,
            seconds: 1_765_800_000,
            nanoseconds: 123_456_789,
        }
    }

    fn identity() -> Identity {
        Identity {
            seen: Some(seen()),
            ..Identity::of_bytes(b"a record")
        }
    }

    #[test]
    fn a_root_written_reads_back_as_itself() {
        let references: BTreeSet<Reference> = [
            Reference::new("steps", "0a1b"),
            Reference::new("packages/pool", "ab.deb"),
        ]
        .into_iter()
        .collect();
        for root in [
            Root {
                anchor: Anchor::File(PathBuf::from("/home/somebody/gw.manifest.json")),
                identity: Some(identity()),
                project: Some(Project {
                    file: PathBuf::from("/home/somebody/atomos.project.yaml"),
                    name: "office".to_owned(),
                }),
                references: references.clone(),
            },
            Root {
                anchor: Anchor::File(PathBuf::from("/a path\nwith a line break")),
                identity: Some(Identity::of_bytes(b"")),
                project: None,
                references: BTreeSet::new(),
            },
            Root {
                anchor: Anchor::Named("scan".to_owned()),
                identity: None,
                project: None,
                references,
            },
        ] {
            assert_eq!(read(&root.written()), Ok(root.clone()), "{root:?}");
        }
    }

    #[test]
    fn a_negative_time_is_a_time_too() {
        let before = Root {
            anchor: Anchor::File(PathBuf::from("/r")),
            identity: Some(Identity {
                seen: Some(Seen {
                    seconds: -86_400,
                    nanoseconds: 0,
                    ..seen()
                }),
                ..identity()
            }),
            project: None,
            references: BTreeSet::new(),
        };
        assert_eq!(read(&before.written()), Ok(before));
    }

    #[test]
    fn a_root_atomos_did_not_write_is_refused_at_its_line() {
        let path = atomos_hexadecimal::encode("/r");
        let office = atomos_hexadecimal::encode("office");
        let digest = "ab".repeat(32);
        for (text, line, why) in [
            ("", 1, "no line that says what the root is anchored at"),
            (
                "named scan",
                1,
                "no line that says what the root is anchored at",
            ),
            ("rooted x\n", 1, "neither `anchor` nor `named`"),
            ("named ../x\n", 1, "not a name a root can have"),
            (
                "anchor 2f72\n",
                1,
                "not a path and what it held apart by a space",
            ),
            ("anchor zz none\n", 1, "not an absolute path in hexadecimal"),
            (
                "anchor 7200 none\n",
                1,
                "not an absolute path in hexadecimal",
            ),
            (
                "anchor 2f00 none\n",
                1,
                "not an absolute path in hexadecimal",
            ),
            ("anchor 2f72 none\n", 1, "a file whose bytes are not said"),
            ("named scan\n", 2, "no line that says whose the root is"),
            ("named scan\nowner none\n", 2, "not `project`"),
            (
                "named scan\nproject 72\n",
                2,
                "not an absolute path and a name apart by a space",
            ),
            // A name, and no file; a relative file; a name that is no text,
            // or none at all.
            (
                format!("named scan\nproject {office}\n").as_str(),
                2,
                "not an absolute path and a name apart by a space",
            ),
            (
                format!("named scan\nproject 72 {office}\n").as_str(),
                2,
                "not an absolute path and a name apart by a space",
            ),
            (
                format!("named scan\nproject {path} ff\n").as_str(),
                2,
                "not an absolute path and a name apart by a space",
            ),
            (
                format!("named scan\nproject {path} zz\n").as_str(),
                2,
                "not an absolute path and a name apart by a space",
            ),
            (
                format!("named scan\nproject {path} \n").as_str(),
                2,
                "not an absolute path and a name apart by a space",
            ),
            (
                "named scan\nproject none\nsteps\n",
                3,
                "not a place and a name apart by a space",
            ),
        ] {
            assert_eq!(read(text), Err(Malformed { line, why }), "{text:?}");
        }
        for identity in [
            "ab",
            "zz unseen",
            &format!("{} unseen", "AB".repeat(32)),
            &format!("{} unseen", "ab".repeat(31)),
            &format!("{digest} 1:2:3"),
            &format!("{digest} 1:2:3:4"),
            &format!("{digest} 1:2:3:4.5:6"),
            &format!("{digest} 01:2:3:4.5"),
            &format!("{digest} 1:2:3:-0.5"),
            &format!("{digest} 1:2:3:4.1000000000"),
            &format!("{digest} 1:2:3:4.-1"),
            &format!("{digest} 1:+2:3:4.5"),
            &format!("{digest} 1:2:3:99999999999999999999.0"),
            &format!("{digest} 1:2:3:-99999999999999999999.0"),
        ] {
            assert_eq!(
                read(&format!("anchor {path} {identity}\nproject none\n")),
                Err(Malformed {
                    line: 1,
                    why: "not what the file held"
                }),
                "{identity}"
            );
        }
    }

    #[test]
    fn a_root_is_named_by_its_anchor_and_the_bytes_of_its_file() {
        let root = |path: &str, bytes: &[u8]| Root {
            anchor: Anchor::File(PathBuf::from(path)),
            identity: Some(Identity::of_bytes(bytes)),
            project: None,
            references: BTreeSet::new(),
        };
        let one = root("/srv/gw.manifest.json", b"one");
        let seen_again = Root {
            identity: Some(Identity {
                seen: Some(seen()),
                ..Identity::of_bytes(b"one")
            }),
            ..one.clone()
        };
        assert_eq!(file_name(&one), file_name(&seen_again), "seen or not");
        assert_ne!(
            file_name(&one),
            file_name(&root("/srv/gw.manifest.json", b"two"))
        );
        assert_ne!(
            file_name(&one),
            file_name(&root("/srv/ap.manifest.json", b"one"))
        );
        let named = Root {
            anchor: Anchor::Named("srv".to_owned()),
            identity: None,
            ..one.clone()
        };
        assert_ne!(file_name(&one), file_name(&named));
        assert_eq!(file_name(&one).len(), 32);
        // Verifies: REQ-CI-6091. Technique: known answer. Oracle: FNV-1a
        // of 128 bits as the IETF draft draft-eastlake-fnv specifies it,
        // computed apart from the workspace over `named srv`.
        assert_eq!(file_name(&named), "6e631ce44405df79e1466408fe2deaff");
        assert_eq!(one.anchor.to_string(), "/srv/gw.manifest.json");
        assert_eq!(named.anchor.to_string(), "srv (named)");
        assert_eq!(
            anchor_read(&anchor_line(&named.anchor), 1),
            Ok(named.anchor.clone())
        );
    }

    #[test]
    fn a_file_root_whose_bytes_are_not_said_is_written_so_and_never_read() {
        let unsaid = Root {
            anchor: Anchor::File(PathBuf::from("/r")),
            identity: None,
            project: None,
            references: BTreeSet::new(),
        };
        let written = unsaid.written();
        assert!(written.starts_with("anchor 2f72 none\n"), "{written}");
        assert_eq!(
            read(&written),
            Err(Malformed {
                line: 1,
                why: "a file whose bytes are not said"
            })
        );
    }

    #[test]
    fn roots_that_cannot_be_locked_are_neither_taken_away_nor_seen_again() {
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::write(directory.path().join(super::DIRECTORY), b"in the way").expect("written");
        let roots = super::Roots::of(directory.path());
        let dead = directory
            .path()
            .join("roots/0123456789abcdef0123456789abcdef");
        assert_eq!(roots.taken_away(std::slice::from_ref(&dead), |_| true), 0);
        let root = Root {
            anchor: Anchor::Named("scan".to_owned()),
            identity: None,
            project: None,
            references: BTreeSet::new(),
        };
        roots.seen_again(&dead, &root, identity());
        assert!(!dead.exists());
    }

    #[test]
    fn a_root_changed_since_it_was_read_is_not_written_again_as_seen() {
        let directory = tempfile::tempdir().expect("a directory");
        let roots = super::Roots::of(directory.path());
        let record = directory.path().join("gw.manifest.json");
        std::fs::write(&record, b"a record").expect("written");
        let root = Root {
            anchor: Anchor::File(record),
            identity: None,
            project: None,
            references: BTreeSet::new(),
        };
        roots
            .register(&root, super::Registration::Replacing)
            .expect("registered");
        let found = roots.all().remove(0);
        let before = std::fs::read(&found.path).expect("read");
        // What a collection read, and what is there now, differ: another
        // registration came between.
        let read = Root {
            references: [Reference::new("steps", "aa")].into_iter().collect(),
            ..found.root.expect("reads")
        };
        roots.seen_again(&found.path, &read, identity());
        assert_eq!(std::fs::read(&found.path).expect("read"), before);
    }

    #[test]
    fn a_file_is_the_same_while_it_holds_the_same_bytes() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("gw.manifest.json");
        std::fs::write(&path, b"a record").expect("written");
        let identity = Identity::of(&path).expect("a file");
        assert_eq!(identity.digest, Identity::of_bytes(b"a record").digest);
        assert_eq!(identity.held_at(&path), Holding::Unchanged);
        // Touched: the same bytes, seen anew.
        std::fs::File::options()
            .write(true)
            .open(&path)
            .and_then(|file| file.set_modified(std::time::SystemTime::UNIX_EPOCH))
            .expect("touched");
        let held = identity.held_at(&path);
        assert!(
            matches!(held, Holding::Again(again)
                if again.digest == identity.digest && again.seen != identity.seen),
            "the same bytes, seen anew: {held:?}"
        );
        // Unseen: read once.
        assert!(matches!(
            Identity::of_bytes(b"a record").held_at(&path),
            Holding::Again(_)
        ));
        // Written anew, or gone: not the same.
        std::fs::write(&path, b"another record").expect("written");
        assert_eq!(identity.held_at(&path), Holding::Not);
        std::fs::remove_file(&path).expect("gone");
        assert_eq!(identity.held_at(&path), Holding::Not);
        assert!(Identity::of(&path).is_err());
        assert!(Identity::of(directory.path()).is_err(), "no file");
        // A named root is held by its name; a file without bytes by nothing.
        let named = Root {
            anchor: Anchor::Named("scan".to_owned()),
            identity: None,
            project: None,
            references: BTreeSet::new(),
        };
        assert!(named.live());
        let unsaid = Root {
            anchor: Anchor::File(path),
            ..named
        };
        assert!(!unsaid.live());
    }
}

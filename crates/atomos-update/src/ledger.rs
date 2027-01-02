// SPDX-License-Identifier: Apache-2.0

//! The velocity brake's ledger on the ESP (decision 0097, amended by
//! decision 0307): a log of the one log engine, `atomos-ledger`, whose
//! leaves are the brake's entries ([`atomos_brake::ledger`]) -- on the ESP,
//! which every machine that takes updates has and the writer alone writes,
//! so that a restart reads it again, a pool or none.
//!
//! ```text
//! EFI/ATOMOS/brake/checkpoint      the head: the tree's size and root, `anchored`, `pruned`
//! EFI/ATOMOS/brake/tile/...        the tree and the entries, as C2SP's tlog-tiles lays them
//! EFI/ATOMOS/brake.key             the seed of the composite key that signs each checkpoint
//! EFI/ATOMOS/brake.vkey            its verifier key, which every reader holds the log to
//! EFI/ATOMOS/brake.unread/<sha256> each log put aside that did not read, under its head's digest
//! EFI/ATOMOS/brake.unread/<sha256>.vkey  the verifier key it was held to then
//! ```
//!
//! **One writer at a time**, under the ESP's lock ([`crate::esp::Esp::locked`]):
//! the writer's pass ([`crate::braked`]) and the keeper's round
//! ([`kept()`]). A reader -- a person, monitoring, the anchor's unit -- opens
//! the log to read beside them, holding it to the verifier key alone.
//!
//! **The key proves the log's own, not who wrote it.** The seed lies on the
//! ESP beside the log, as the TPM's signer (roadmap M18.4) is not built:
//! whoever writes the ESP can sign a log, as whoever wrote it could rewrite
//! the chain of SHA-256 this log replaced. What the anchor in the TPM binds
//! is the count of passes, not the content (decision 0097, "The anchor
//! binds the ledger's count, not its content"; roadmap M4.78).
//!
//! **A log that does not read is put aside**, whole, under the SHA-256 of
//! its head ([`aside`]) with the verifier key it was held to, and begun
//! anew with an epoch that names that digest
//! ([`atomos_brake::ledger::Cause::Unread`]), as the chain was: a log whose head is not its key's checkpoint, whose
//! tiles do not hash to it, whose entries above its signed minimum are gone,
//! or whose leaves are no entries. A store that fails to read or write --
//! the ESP gone, no room on it -- is no such thing: the pass fails, and
//! nothing is put aside or taken away for it ([`Error::Room`]).

use std::path::{Path, PathBuf};

use atomos_brake::clock::Reading;
use atomos_brake::ledger::Ledger;
use atomos_ledger::anchor;
use atomos_ledger::key::{self, Composite, Verifier};
use atomos_ledger::log::{self, Log, Reader};
use atomos_ledger::store::{Directory, HEAD};
use atomos_ledger::tile::WIDTH;
use atomos_secret::Zeroize as _;
use atomos_syscall_process::kept;
use atomos_syscall_process::replacement::{
    Attributes, Existing, Name, directory_of, directory_synced, moved_durably,
};

/// Where the log is, below the ESP: a directory as C2SP's tlog-tiles lays
/// a log out.
pub const LOG: &str = "EFI/ATOMOS/brake";

/// Where each log that did not read is put aside, as it was, with the
/// verifier key it was held to ([`aside`]).
pub const ASIDE: &str = "EFI/ATOMOS/brake.unread";

/// Where the log whose head is `head` is put aside below the ESP, under
/// the SHA-256 its epoch names (decision 0097): `<ASIDE>/<sha256>`, and
/// the verifier key it was held to beside it, `<ASIDE>/<sha256>.vkey` --
/// so that a second log that does not read never takes the first one's
/// place, and each stays checkable whatever key signs the next.
#[must_use]
pub fn aside(head: &[u8]) -> String {
    format!(
        "{ASIDE}/{}",
        atomos_hexadecimal::encode(atomos_cryptography::digest::content(head))
    )
}

/// Where a log begun anew is written, its epoch its first checkpoint,
/// before it is named in place of one that did not read.
pub const STAGED: &str = "EFI/ATOMOS/brake.new";

/// Where the seed of the key that signs the log's checkpoints is.
pub const SEED: &str = "EFI/ATOMOS/brake.key";

/// Where the key that checks them is, as a signed note's verifier key.
pub const VERIFIER: &str = "EFI/ATOMOS/brake.vkey";

/// The log's origin, its checkpoints' first line, and its key's name: the
/// one the TPM's checkpoint key signs under.
pub const ORIGIN: &str = atomos_tpm::checkpoint::ORIGIN;

/// The log as its writer holds it.
type Written = Log<Directory, Composite>;

atomos_error::error! {
    /// Why the ledger could not be read or kept.
    #[derive(Debug)]
    pub enum Error {
        /// The file system refused something.
        #[error("{what} {}", path.display())]
        Io {
            /// What was being done.
            what: &'static str,
            /// To what.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// No room on the ESP for what a pass appends: nothing is taken away
        /// to make room -- evidence is never the room's -- and the brake goes
        /// on refusing by its rules, as an act it cannot record does not pass.
        #[error(
            "the ESP has no room left for the velocity brake's ledger in {}: nothing of it is taken \
             away for room, and no act passes until room is made on the ESP",
            path.display()
        )]
        Room {
            /// The log.
            path: PathBuf,
        },
        /// The log's store or signer failed.
        #[error("the velocity brake's ledger in {} was not kept", path.display())]
        Log {
            /// The log.
            path: PathBuf,
            /// What the engine said.
            #[source]
            source: log::Error,
        },
    }
}

atomos_error::error! {
    /// Why a log did not read.
    #[derive(Debug)]
    pub enum Unread {
        /// Its key's seed makes no key, or the verifier key is none.
        #[error("the key of the velocity brake's ledger does not read")]
        Key(#[source] key::Error),
        /// Its seed is not the length a seed is.
        #[error(
            "the seed of the velocity brake's ledger is not {} bytes",
            atomos_secret::KEY
        )]
        Seed,
        /// A log there, and no key that signs it.
        #[error("the velocity brake's ledger is there, and the key that signed it is not")]
        Keyless,
        /// Its head, tree or entries are not the key's log.
        #[error("the velocity brake's ledger is not the log its key signed")]
        Log(#[source] log::Error),
        /// A leaf is no entry.
        #[error("the velocity brake's ledger holds a leaf that is no entry")]
        Leaf(#[source] atomos_brake::ledger::Error),
    }
}

/// The brake's ledger, held by its writer under the ESP's lock: read, then
/// kept as a pass or the keeper's round adds to it.
#[derive(Debug)]
pub struct Held {
    /// The log.
    log: Written,
    /// Where.
    path: PathBuf,
}

/// The ledger on the ESP mounted at `esp`, for its writer: read from its
/// signed minimum on -- none kept yet reads as a ledger with nothing in
/// it, which the brake holds to the machine's history and to its anchor in
/// the TPM before it counts anything ([`crate::braked`]) -- and one that
/// does not read put aside whole ([`ASIDE`]) and begun anew `at`, saying so
/// ([`Ledger::anew`]), with why it did not read.
///
/// **No cut leaves a ledger with nothing in it** where one did not read:
/// the new log, its epoch its first checkpoint, is written beside
/// ([`STAGED`]) before the old one is put aside, and named in its place
/// after -- a cut before leaves the old one to be found unread again, a cut
/// between leaves the new one to be named in by the next writer.
///
/// # Errors
///
/// [`Error`], where the ESP fails to read or write.
pub fn written(esp: &Path, at: Reading) -> Result<(Ledger, Option<Unread>, Held), Error> {
    let path = esp.join(LOG);
    let staged = esp.join(STAGED);
    finished(&path, &staged)?;
    let unread = match opened(esp, &path)? {
        Ok((ledger, log)) => return Ok((ledger, None, Held { log, path })),
        Err(unread) => unread,
    };
    let found = std::fs::read(path.join(HEAD)).unwrap_or_default();
    let aside = esp.join(self::aside(&found));
    // The verifier key it was held to, kept with it before a new key
    // takes its place -- once: a cut after a new key was made leaves the
    // copy taken before.
    let held_to = aside.with_extension("vkey");
    match std::fs::read(esp.join(VERIFIER)) {
        Ok(verifier) if std::fs::symlink_metadata(&held_to).is_err() => {
            replaced(&held_to, &verifier, 0o644)?;
        }
        Err(source) if source.kind() != std::io::ErrorKind::NotFound => {
            return Err(io("reading", &esp.join(VERIFIER))(source));
        }
        _ => {}
    }
    if matches!(unread, Unread::Key(_) | Unread::Seed) {
        std::fs::remove_file(esp.join(SEED)).map_err(io(
            "taking away the key that did not read at",
            &esp.join(SEED),
        ))?;
    }
    absent(&staged, "taking away a ledger begun before at")?;
    let (_, log) = opened(esp, &staged)?.map_err(|again| begun(&staged, &again))?;
    Held {
        log,
        path: staged.clone(),
    }
    .keep(&Ledger::anew(&found, at), None)?;
    std::fs::create_dir_all(esp.join(ASIDE)).map_err(io("making", &esp.join(ASIDE)))?;
    // A log of the same head put aside before is this one: the same
    // checkpoint signs the same entries.
    if std::fs::symlink_metadata(&aside).is_ok() {
        absent(&path, "taking away the ledger put aside before as")?;
    }
    unless_absent(moved_durably(
        Name::path(&path),
        Name::path(&aside),
        Existing::Refused,
    ))
    .map_err(io("putting aside the ledger that did not read as", &aside))?;
    synced(&esp.join(ASIDE))?;
    moved_durably(Name::path(&staged), Name::path(&path), Existing::Refused)
        .map_err(io("naming the ledger begun anew", &path))?;
    synced(&esp.join(crate::esp::REFUSED_IN))?;
    let (ledger, log) = opened(esp, &path)?.map_err(|again| begun(&path, &again))?;
    Ok((ledger, Some(unread), Held { log, path }))
}

/// A log begun anew at `path` that does not read: the store's fault, as
/// its writer wrote it a moment before.
fn begun(path: &Path, again: &Unread) -> Error {
    Error::Io {
        what: "beginning the ledger anew in",
        path: path.to_path_buf(),
        source: std::io::Error::other(atomos_error::said(again)),
    }
}

/// Nothing at `path`, a directory taken away whole where one was.
fn absent(path: &Path, what: &'static str) -> Result<(), Error> {
    unless_absent(std::fs::remove_dir_all(path)).map_err(io(what, path))
}

/// `done`, where what it was done to was not there: nothing to do.
fn unless_absent(done: Result<(), std::io::Error>) -> Result<(), std::io::Error> {
    match done {
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(()),
        done => done,
    }
}

/// What a cut left of a log begun anew, `staged`, finished: named in where
/// no log is at `path` -- the old one put aside already -- and taken away
/// where one is, the old one not put aside yet, to be found unread again.
fn finished(path: &Path, staged: &Path) -> Result<(), Error> {
    if std::fs::symlink_metadata(staged).is_err() {
        return Ok(());
    }
    if std::fs::symlink_metadata(path).is_ok() {
        return absent(staged, "taking away a ledger begun before at");
    }
    moved_durably(Name::path(staged), Name::path(path), Existing::Refused)
        .map_err(io("naming the ledger begun anew", path))?;
    synced(path.parent().unwrap_or(path))
}

/// The ledger on the ESP mounted at `esp`, for a reader that changes
/// nothing -- a person, monitoring, the anchor's unit -- held to the
/// verifier key alone: none kept yet reads as a ledger with nothing in it,
/// and one that does not read is said, never put aside.
///
/// # Errors
///
/// [`Error`], where the ESP fails to read.
pub fn read(esp: &Path) -> Result<Result<Ledger, Unread>, Error> {
    let path = esp.join(LOG);
    let store = match Directory::read_only(&path) {
        Ok(store) => store,
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Ok(Ledger::default()));
        }
        Err(source) => return Err(io("reading", &path)(source)),
    };
    let vkey = esp.join(VERIFIER);
    let verifier = match std::fs::read_to_string(&vkey) {
        Ok(text) => match key::read(text.trim_end()) {
            Ok(verifier) => verifier,
            Err(error) => return Ok(Err(Unread::Key(error))),
        },
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Err(Unread::Keyless));
        }
        Err(source) => return Err(io("reading", &vkey)(source)),
    };
    match Reader::open(store, ORIGIN, std::slice::from_ref(&verifier)) {
        Ok(reader) => read_again(&reader, &path, &verifier),
        Err(log::Error::Absent { .. }) => Ok(Ok(Ledger::default())),
        Err(error) => unread(error, &path),
    }
}

/// The ledger `reader` holds, read once more from the head in place where
/// that is another: a keeper's round may take away, between the reader's
/// opening and its read, the tiles its older head names -- a prune signs
/// the new minimum before it takes anything away ([`Log::prune`]) -- so
/// that a log does not read only where the head read is the one in place.
fn read_again(
    reader: &Reader<Directory>,
    path: &Path,
    verifier: &Verifier,
) -> Result<Result<Ledger, Unread>, Error> {
    let read = read_from(reader, path)?;
    let Err(Unread::Log(_)) = &read else {
        return Ok(read);
    };
    let store = Directory::read_only(path).map_err(io("reading", path))?;
    match Reader::open(store, ORIGIN, std::slice::from_ref(verifier)) {
        Ok(newer) if newer.checkpoint() != reader.checkpoint() => read_from(&newer, path),
        _ => Ok(read),
    }
}

/// The ledger `reader` holds, from its signed minimum on.
fn read_from(reader: &Reader<Directory>, path: &Path) -> Result<Result<Ledger, Unread>, Error> {
    let head = reader.checkpoint();
    let from = head.pruned.unwrap_or(0);
    match reader.entries(from) {
        Ok(leaves) => Ok(Ledger::of_leaves(from, &leaves, head.anchored).map_err(Unread::Leaf)),
        Err(error) => unread(error, path),
    }
}

/// `error` of the engine as what it says of the log: one that does not
/// read, or a store that failed, which is no verdict on it.
fn unread<T>(error: log::Error, path: &Path) -> Result<Result<T, Unread>, Error> {
    match error {
        log::Error::Store(source) => Err(stored(source, path)),
        error => Ok(Err(Unread::Log(error))),
    }
}

/// A failure of the store at `path`: no room, or another.
fn stored(source: std::io::Error, path: &Path) -> Error {
    if source.kind() == std::io::ErrorKind::StorageFull {
        Error::Room {
            path: path.to_path_buf(),
        }
    } else {
        Error::Io {
            what: "keeping the velocity brake's ledger in",
            path: path.to_path_buf(),
            source,
        }
    }
}

/// The log at `path` on the ESP `esp` opened by its writer, and read: its
/// key made first where neither it nor a log is there yet.
fn opened(esp: &Path, path: &Path) -> Result<Result<(Ledger, Written), Unread>, Error> {
    let seed = esp.join(SEED);
    let held = std::fs::metadata(path.join(HEAD)).is_ok();
    let key = match std::fs::read(&seed) {
        Ok(bytes) => keyed(bytes),
        Err(source) if source.kind() == std::io::ErrorKind::NotFound && !held => Ok(made(esp)?),
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => Err(Unread::Keyless),
        Err(source) => return Err(io("reading", &seed)(source)),
    };
    let signer = match key.and_then(|key| Composite::new(ORIGIN, &key).map_err(Unread::Key)) {
        Ok(signer) => signer,
        Err(unread) => return Ok(Err(unread)),
    };
    let vkey = esp.join(VERIFIER);
    let verifier = Verifier::of(&signer).map_err(failed("checking the key of", &seed))?;
    if std::fs::read_to_string(&vkey).ok().as_deref() != Some(&format!("{}\n", verifier.write())) {
        replaced(&vkey, format!("{}\n", verifier.write()).as_bytes(), 0o644)?;
    }
    let store = Directory::open(path).map_err(io("opening", path))?;
    let log = match Log::open(store, signer, ORIGIN) {
        Ok(log) => log,
        Err(error) => return unread(error, path),
    };
    Ok(read_from(log.reader(), path)?.map(|ledger| (ledger, log)))
}

/// The key of the seed `bytes` read from its file, which are wiped: none
/// where they are not a key's length.
fn keyed(mut bytes: Vec<u8>) -> Result<atomos_secret::Key, Unread> {
    let whole = bytes.len() == atomos_secret::KEY;
    let key = whole.then(|| atomos_secret::Key::init_with_mut(|key| key.copy_from_slice(&bytes)));
    bytes.zeroize();
    key.ok_or(Unread::Seed)
}

/// A key's seed made and kept on the ESP `esp`: the key, wiped when it
/// goes, also where it is not kept.
fn made(esp: &Path) -> Result<atomos_secret::Key, Error> {
    let seed = esp.join(SEED);
    let mut key = atomos_secret::Key::default();
    atomos_cryptography::random::private(key.expose_secret_mut())
        .map_err(failed("making the key of", &seed))?;
    // The mode FAT shows is the mount's; this is what a file system with
    // modes keeps.
    replaced(&seed, key.expose_secret(), 0o600)?;
    Ok(key)
}

/// `bytes` kept whole at `path` on the ESP, through its directory's kept
/// place's handle, by its one write, the one replacement (CONTRIBUTING.md
/// §5d rule 52): beside the one there, under
/// [`atomos_init::esp::STAGING_PREFIX`] -- a FAT volume has no unnamed file
/// -- synced and named over it. A name of that prefix a cut left is never
/// taken away through the kernel's driver, which would give back the
/// clusters a rename cut short left on both names (decision 0067): PID 1
/// forgets those in atomos's own directory before the volume is mounted.
fn replaced(path: &Path, bytes: &[u8], mode: u32) -> Result<(), Error> {
    use std::io::Write as _;
    let directory = directory_of(path);
    std::fs::create_dir_all(directory).map_err(io("making the directory of", path))?;
    kept::Directory::handed(directory)
        .and_then(|kept| {
            kept.replace(
                path.file_name().unwrap_or_default(),
                (Attributes::mode(mode), Existing::Replaced),
                atomos_init::esp::STAGING_PREFIX,
                |content| content.write_all(bytes),
            )
        })
        .map_err(io("keeping", path))
}

/// `directory` synced by the one directory sync (CONTRIBUTING.md §5d rule
/// 52), so that what was renamed in it stays.
fn synced(directory: &Path) -> Result<(), Error> {
    directory_synced(Name::path(directory)).map_err(io("syncing", directory))
}

impl Held {
    /// The leaves `ledger` appended since it was read kept as one
    /// checkpoint, anchored as [`anchor::kept`] says by the counter as it
    /// was read before the pass, `anchor` -- none where the TPM did not
    /// answer, or the keeper's round, which reads none and keeps the last
    /// anchor; begun anew over a log behind it, whose epoch the pass began
    /// ([`atomos_brake::ledger::Cause::Anchor`]). Nothing where nothing was
    /// appended.
    ///
    /// # Errors
    ///
    /// [`Error::Room`] where the ESP has no room for them, [`Error::Log`]
    /// and [`Error::Io`] where the store or the signer failed: nothing is
    /// appended then.
    pub fn keep(&mut self, ledger: &Ledger, anchor: Option<anchor::Reading>) -> Result<(), Error> {
        let leaves: Vec<&[u8]> = ledger.appended().iter().map(Vec::as_slice).collect();
        if leaves.is_empty() {
            return Ok(());
        }
        let kept = match anchor.filter(|reading| self.log.reader().behind(*reading)) {
            Some(reading) => self.log.begin_anew(&leaves, reading).map(|_| ()),
            None => self.log.append(&leaves, anchor).map(|_| ()),
        };
        self.settled(kept)
    }

    /// Every entry below `minimum` taken away, the minimum signed first
    /// ([`Log::prune`]).
    ///
    /// # Errors
    ///
    /// As [`Held::keep`].
    pub fn pruned(&mut self, minimum: u64) -> Result<(), Error> {
        let pruned = self.log.prune(minimum).map(|_| ());
        self.settled(pruned)
    }

    /// The minimum its head signs: below it, every entry is taken away or
    /// is to be.
    #[must_use]
    pub fn minimum(&self) -> u64 {
        self.log.reader().checkpoint().pruned.unwrap_or(0)
    }

    /// What the engine answered, as the pass reads it: appended where only
    /// the tidying after it failed, which the next opening ends.
    fn settled(&self, done: Result<(), log::Error>) -> Result<(), Error> {
        match done {
            Ok(()) | Err(log::Error::Untidied(_)) => Ok(()),
            Err(log::Error::Store(source)) => Err(stored(source, &self.path)),
            Err(source) => Err(Error::Log {
                path: self.path.clone(),
                source,
            }),
        }
    }
}

/// The tiles of the log are this many leaves wide: what the keeper closes
/// with padding and the engine takes away whole.
pub const TILE: u64 = WIDTH;

/// What a keeper's round did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    /// The leaves the log had when the round read it.
    pub before: u64,
    /// The leaves it has now: padding and the entries carried forward
    /// appended.
    pub after: u64,
    /// The minimum the log signs now, below which every entry is taken
    /// away.
    pub minimum: u64,
    /// The minimum the log signed when the round read it.
    pub minimum_before: u64,
    /// The entries a wall clock nobody authenticated says are past the
    /// period, which are kept for want of an authenticated one -- none
    /// where the clock is NTS's.
    pub unauthenticated: usize,
}

/// The ledger on the ESP mounted at `esp` kept for `period` milliseconds as
/// of `now` (decision 0160, the coordinator's ruling of 2026-12-23): its
/// open tile closed, what the brake still needs carried forward -- the
/// last decision of each statement still blocked -- and everything past the period by authenticated time and past every window
/// taken away ([`Ledger::kept`]), with every log put aside ([`aside`]) once
/// anything is: each is older than every entry of the log begun as it was
/// put aside. The round reads no counter, and keeps the log's last anchor.
/// Under the ESP's lock, as a pass.
///
/// # Errors
///
/// [`Error`] where the ESP fails; the ledger's own where a carried entry is
/// refused; [`Unread`] where the log does not read -- put aside and begun
/// anew, as a pass would.
pub fn kept(esp: &Path, now: Reading, period: u64) -> Result<Result<Kept, Unread>, Error> {
    let (mut ledger, unread, mut held) = written(esp, now)?;
    if let Some(unread) = unread {
        return Ok(Err(unread));
    }
    let before = ledger.length();
    let minimum_before = held.minimum();
    let unauthenticated = ledger
        .entries()
        .iter()
        .zip(ledger.authenticated_ages(&now))
        .filter(|(entry, age)| {
            age.is_none()
                && u64::try_from(now.wall.saturating_sub(entry.at.wall)).unwrap_or(0) >= period
        })
        .count();
    let carrying = failed(
        "carrying forward what the velocity brake still needs in",
        &esp.join(LOG),
    );
    let minimum = ledger.kept(&now, (period, TILE)).map_err(carrying)?;
    held.keep(&ledger, None)?;
    // Nought takes nothing away, and is signed by no checkpoint.
    if minimum > 0 {
        held.pruned(minimum)?;
        // Each log put aside is older than every entry of this one, begun
        // anew as it was put aside: with an entry of this one past the
        // period by authenticated time, so is each of them.
        absent(
            &esp.join(ASIDE),
            "taking away the ledgers put aside, past the period, at",
        )?;
    }
    Ok(Ok(Kept {
        before,
        after: ledger.length(),
        minimum: held.minimum(),
        minimum_before,
        unauthenticated,
    }))
}

impl Kept {
    /// Whether the round changed the ledger: appended a leaf -- padding,
    /// or an entry carried forward -- or raised the minimum it signs. A
    /// round that did neither has nothing to say, so that a keeper at rest
    /// writes no line, and the journal nothing to the pool for it
    /// (measurement 0577, REQ-UPDATE-281).
    #[must_use]
    pub fn changed(&self) -> bool {
        self.after != self.before || self.minimum != self.minimum_before
    }
}

/// What failed `what` at `path`, as an [`Error::Io`].
fn io(what: &'static str, path: &Path) -> impl Fn(std::io::Error) -> Error + use<> {
    let path = path.to_path_buf();
    move |source| Error::Io {
        what,
        path: path.clone(),
        source,
    }
}

/// What failed `what` at `path`, as an [`Error::Io`] that says `error`, which
/// is no I/O error of its own.
fn failed<E: std::error::Error>(
    what: &'static str,
    path: &Path,
) -> impl FnOnce(E) -> Error + use<E> {
    let path = path.to_path_buf();
    move |error| Error::Io {
        what,
        path,
        source: std::io::Error::other(atomos_error::said(&error)),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_brake::class::Class;
    use atomos_brake::clock::Reading;
    use atomos_brake::ledger::{Acted, Block, Cause, Outcome, Record};
    use atomos_ledger::anchor;
    use atomos_syscall_process::replacement::{Existing, Name, moved};

    use super::{ASIDE, Error, LOG, SEED, STAGED, Unread, VERIFIER, kept, read, written};

    const DAY: u64 = 86_400_000;

    /// A reading `since` milliseconds on, the wall clock NTS set.
    fn at(since: u64) -> Reading {
        Reading {
            wall: 1_734_300_000_000 + i64::try_from(since).expect("small"),
            synchronised: true,
            boot: None,
            tpm: Some(since),
        }
    }

    /// The publish of `version` in `statement`, decided `outcome`.
    fn published(version: &str, statement: u8, outcome: Outcome) -> Record {
        Record::Act(Acted {
            class: Class::Publications,
            actor: "nick".to_owned(),
            weight: 1,
            objects: vec![version.to_owned()],
            statement: [statement; 32],
            outcome,
        })
    }

    /// `records` appended to the ledger on `esp` and kept, made `now`.
    fn appended(esp: &Path, now: Reading, records: Vec<Record>) {
        let (mut ledger, unread, mut held) = written(esp, now).expect("read");
        assert!(unread.is_none(), "{unread:?}");
        for record in records {
            ledger.append(now, record).expect("appended");
        }
        held.keep(&ledger, None).expect("kept");
    }

    /// Verifies: REQ-UPDATE-101. Technique: state transition. Oracle: the
    /// brake's own entries, written and read.
    ///
    /// A ledger not there reads as empty, its writer makes its key and its
    /// log, and what a pass keeps reads back, held to the verifier key alone.
    #[test]
    fn a_ledger_is_made_with_its_key_kept_and_read_back_by_its_verifier_key_alone() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = directory.path();
        assert_eq!(read(esp).expect("read").expect("empty").length(), 0);
        appended(
            esp,
            at(0),
            vec![published("20261201t0000z", 1, Outcome::Executed)],
        );
        for file in [SEED, VERIFIER] {
            assert!(esp.join(file).is_file(), "{file}");
        }
        // A seed's copy a cut left beside it: never taken away through the
        // kernel's driver -- PID 1 forgets it before the volume is mounted
        // (decision 0067) -- and in no writer's way.
        let left = esp
            .join("EFI/ATOMOS")
            .join(format!("{}left", atomos_init::esp::STAGING_PREFIX));
        std::fs::write(&left, [7; 32]).expect("left");
        assert_eq!(
            std::fs::read(esp.join(SEED)).expect("a seed").len(),
            atomos_secret::KEY
        );
        let ledger = read(esp).expect("read").expect("it reads");
        assert_eq!(ledger.length(), 1);
        assert_eq!(
            ledger.decided(&[1; 32], Class::Publications),
            Some(&Outcome::Executed)
        );
        // A second pass reads what the first kept, and goes on.
        assert!(left.exists());
        appended(
            esp,
            at(1),
            vec![published("20261202t0000z", 2, Outcome::Executed)],
        );
        assert_eq!(read(esp).expect("read").expect("it reads").length(), 2);
        assert_eq!(std::fs::read(&left).expect("left"), [7; 32]);
    }

    /// Verifies: REQ-UPDATE-101, REQ-UPDATE-102. Technique: fault injection.
    /// Oracle: decision 0097, "never taken for one with nothing in it".
    ///
    /// A log whose head is not its key's, or whose key is gone, is said by a
    /// reader and left; its writer puts it aside whole and begins anew with an
    /// epoch.
    #[test]
    fn a_log_that_does_not_read_is_said_by_a_reader_and_put_aside_by_its_writer() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = directory.path();
        appended(
            esp,
            at(0),
            vec![published("20261201t0000z", 1, Outcome::Executed)],
        );
        let checkpoint = esp.join(LOG).join("checkpoint");
        std::fs::write(&checkpoint, b"not a checkpoint\n").expect("spoilt");
        assert!(matches!(read(esp).expect("read"), Err(Unread::Log(_))));
        assert_eq!(
            std::fs::read(&checkpoint).expect("left"),
            b"not a checkpoint\n"
        );
        let (ledger, unread, held) = written(esp, at(1)).expect("begun anew");
        assert!(matches!(unread, Some(Unread::Log(_))), "{unread:?}");
        assert!(matches!(
            ledger.entries()[0].record,
            Record::Broken(Cause::Unread { .. })
        ));
        let first = esp.join(super::aside(b"not a checkpoint\n"));
        assert_eq!(
            std::fs::read(first.join("checkpoint")).expect("aside"),
            b"not a checkpoint\n"
        );
        assert_eq!(
            std::fs::read(first.with_extension("vkey")).expect("its key"),
            std::fs::read(esp.join(VERIFIER)).expect("the key")
        );
        // Its key gone under a log: no key that signed it, put aside with
        // the verifier key it was held to, and a new key made -- the first
        // put aside kept beside it.
        drop(held);
        appended(
            esp,
            at(2),
            vec![published("20261202t0000z", 2, Outcome::Executed)],
        );
        let seed = std::fs::read(esp.join(SEED)).expect("a seed");
        let (signed, held_to) = (
            std::fs::read(esp.join(LOG).join("checkpoint")).expect("its head"),
            std::fs::read(esp.join(VERIFIER)).expect("its key"),
        );
        std::fs::remove_file(esp.join(SEED)).expect("taken away");
        assert!(matches!(
            written(esp, at(3)).expect("begun anew").1,
            Some(Unread::Keyless)
        ));
        assert_ne!(std::fs::read(esp.join(SEED)).expect("a new seed"), seed);
        let second = esp.join(super::aside(&signed));
        assert_eq!(
            std::fs::read(second.join("checkpoint")).expect("aside"),
            signed
        );
        assert_eq!(
            std::fs::read(second.with_extension("vkey")).expect("its key"),
            held_to
        );
        assert_ne!(std::fs::read(esp.join(VERIFIER)).expect("the key"), held_to);
        assert!(first.join("checkpoint").is_file());
        // A seed of another length: no key, a new one made.
        std::fs::write(esp.join(SEED), b"short").expect("spoilt");
        assert!(matches!(
            written(esp, at(4)).expect("begun anew").1,
            Some(Unread::Seed)
        ));
        assert_eq!(
            std::fs::read(esp.join(SEED)).expect("a seed").len(),
            atomos_secret::KEY
        );
        // The verifier key spoilt: a reader cannot hold the log to it; the
        // writer writes it again from its seed.
        std::fs::write(esp.join(VERIFIER), b"no key\n").expect("spoilt");
        assert!(matches!(read(esp).expect("read"), Err(Unread::Key(_))));
        let (_, unread, _) = written(esp, at(5)).expect("read");
        assert!(unread.is_none(), "{unread:?}");
        assert!(read(esp).expect("read").is_ok());
        std::fs::remove_file(esp.join(VERIFIER)).expect("taken away");
        assert!(matches!(read(esp).expect("read"), Err(Unread::Keyless)));
        for unread in [
            Unread::Seed,
            Unread::Keyless,
            Unread::Leaf(atomos_brake::ledger::Error::Leaf { index: 3 }),
        ] {
            assert!(
                atomos_error::said(&unread).contains("velocity brake's ledger"),
                "{unread:?}"
            );
        }
    }

    /// Verifies: REQ-UPDATE-101. Technique: fault injection -- a cut at
    /// each point between the put-aside's renames. Oracle: decision 0097,
    /// "never taken for one with nothing in it".
    ///
    /// A log begun anew is written beside the one that did not read, its
    /// epoch its first checkpoint, before either is renamed: a cut before
    /// the old one is put aside leaves it to be found unread again, the
    /// staged one taken away; a cut between leaves the staged one, named
    /// in by the next writer -- its epoch read, nothing put aside again.
    #[test]
    fn a_cut_while_a_log_is_put_aside_never_leaves_a_ledger_with_nothing_in_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = directory.path();
        appended(
            esp,
            at(0),
            vec![published("20261201t0000z", 1, Outcome::Executed)],
        );
        std::fs::write(esp.join(LOG).join("checkpoint"), b"spoilt\n").expect("spoilt");
        // Put aside and begun anew, then the cut state rebuilt by hand:
        // the new log back where it was staged, no log in place.
        let (_, unread, _) = written(esp, at(1)).expect("begun anew");
        assert!(unread.is_some());
        moved(
            Name::path(&esp.join(LOG)),
            Name::path(&esp.join(STAGED)),
            Existing::Refused,
        )
        .expect("as a cut left it");
        let (ledger, unread, _) = written(esp, at(2)).expect("named in");
        assert!(unread.is_none(), "{unread:?}");
        assert!(matches!(
            ledger.entries()[0].record,
            Record::Broken(Cause::Unread { .. })
        ));
        assert!(!esp.join(STAGED).exists());
        // A staged log beside a log in place: the cut came before the old
        // one was put aside; the staged one is taken away.
        std::fs::create_dir_all(esp.join(STAGED).join("tile")).expect("staged");
        let (_, unread, _) = written(esp, at(3)).expect("read");
        assert!(unread.is_none(), "{unread:?}");
        assert!(!esp.join(STAGED).exists());
        // Nowhere to put it aside, nor its verifier key: nothing staged,
        // the old one in place, and the pass fails.
        std::fs::remove_dir_all(esp.join(ASIDE)).expect("taken away");
        std::fs::write(esp.join(ASIDE), b"a file").expect("a file");
        std::fs::write(esp.join(LOG).join("checkpoint"), b"spoilt\n").expect("spoilt");
        assert!(matches!(
            written(esp, at(4)),
            Err(Error::Io {
                what: "making the directory of",
                ..
            })
        ));
        assert!(!esp.join(STAGED).exists());
        assert_eq!(
            std::fs::read(esp.join(LOG).join("checkpoint")).expect("in place"),
            b"spoilt\n"
        );
        // Somewhere again: put aside under its head, and begun anew.
        std::fs::remove_file(esp.join(ASIDE)).expect("taken away");
        let (_, unread, held) = written(esp, at(5)).expect("begun anew");
        assert!(unread.is_some());
        drop(held);
        let spoilt = esp.join(super::aside(b"spoilt\n"));
        assert!(spoilt.join("checkpoint").is_file());
        // A log of the same head as one put aside before: that one is
        // this one, and stays; the log in place is begun anew.
        std::fs::write(esp.join(LOG).join("checkpoint"), b"spoilt\n").expect("spoilt");
        let (ledger, unread, _) = written(esp, at(6)).expect("begun anew");
        assert!(unread.is_some());
        assert_eq!(ledger.length(), 1);
        assert_eq!(
            std::fs::read(spoilt.join("checkpoint")).expect("aside"),
            b"spoilt\n"
        );
        // A log begun anew that does not read is the store's fault, said
        // with where it is.
        let said = atomos_error::said(&super::begun(&esp.join(LOG), &Unread::Keyless));
        assert!(said.contains("beginning the ledger anew in"), "{said}");
        assert!(said.contains("the key that signed it is not"), "{said}");
    }

    /// Verifies: REQ-UPDATE-101. Technique: equivalence partitioning over the
    /// store's errors. Oracle: the coordinator's ruling of 2026-12-23, "room
    /// never costs evidence".
    ///
    /// A store that fails is no verdict on the log: no room on the ESP is said
    /// as such, and nothing is taken away for it.
    #[test]
    fn no_room_on_the_esp_is_said_as_a_fault_and_another_failure_as_the_store_s() {
        let full = super::stored(
            std::io::Error::from(std::io::ErrorKind::StorageFull),
            Path::new("/efi/EFI/ATOMOS/brake"),
        );
        assert!(matches!(full, Error::Room { .. }));
        assert!(
            atomos_error::said(&full).contains("nothing of it is taken away for room"),
            "{}",
            atomos_error::said(&full)
        );
        let other = super::stored(
            std::io::Error::from(std::io::ErrorKind::PermissionDenied),
            Path::new("/efi/EFI/ATOMOS/brake"),
        );
        assert!(matches!(other, Error::Io { .. }));
        // A directory where the log's directory is to be read: the store's
        // failure, not an unread log.
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::create_dir_all(directory.path().join("EFI/ATOMOS")).expect("made");
        std::fs::write(directory.path().join(LOG), b"a file").expect("a file");
        assert!(matches!(read(directory.path()), Err(Error::Io { .. })));
        assert!(matches!(
            written(directory.path(), at(0)),
            Err(Error::Io { .. })
        ));
        // A file where the ESP's directory of atomos is: the store's
        // failure, said.
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::create_dir_all(directory.path().join("EFI")).expect("made");
        std::fs::write(directory.path().join("EFI/ATOMOS"), b"a file").expect("a file");
        assert!(matches!(
            written(directory.path(), at(0)),
            Err(Error::Io { .. })
        ));
    }

    /// Verifies: REQ-UPDATE-101, REQ-UPDATE-103. Technique: fault injection,
    /// one fault at each file the ledger reads and each answer of the engine.
    /// Oracle: decision 0097, "never taken for one with nothing in it", and
    /// the error that names what failed.
    ///
    /// A log not begun reads as empty; a verifier key or a seed that does not
    /// read is the ESP's failure; an entry that is not the one the head
    /// signs is a log that does not read; a minimum the log refuses, and a
    /// failure that is no I/O error, are said as what failed.
    #[test]
    fn every_read_of_the_ledger_that_fails_is_said_as_the_failure_it_is() {
        // The log's directory there, no head in it yet: nothing in it.
        let directory = tempfile::tempdir().expect("a directory");
        let esp = directory.path();
        appended(
            esp,
            at(0),
            vec![published("20261201t0000z", 1, Outcome::Executed)],
        );
        std::fs::remove_dir_all(esp.join(LOG)).expect("taken away");
        std::fs::create_dir_all(esp.join(LOG)).expect("made");
        assert_eq!(read(esp).expect("read").expect("empty").length(), 0);
        // A directory where the verifier key is: the ESP's failure.
        std::fs::remove_file(esp.join(VERIFIER)).expect("taken away");
        std::fs::create_dir_all(esp.join(VERIFIER)).expect("made");
        assert!(matches!(
            read(esp),
            Err(Error::Io {
                what: "reading",
                ..
            })
        ));
        // A directory where the seed is: the same, for the writer.
        let directory = tempfile::tempdir().expect("a directory");
        let esp = directory.path();
        std::fs::create_dir_all(esp.join(SEED)).expect("made");
        assert!(matches!(
            written(esp, at(0)),
            Err(Error::Io {
                what: "reading",
                ..
            })
        ));
        // An entry not the one the head signs: a log that does not read.
        let directory = tempfile::tempdir().expect("a directory");
        let esp = directory.path();
        appended(
            esp,
            at(0),
            vec![published("20261201t0000z", 1, Outcome::Executed)],
        );
        let forms = esp.join(LOG).join("tile/entries/000.p");
        let form = std::fs::read_dir(&forms)
            .expect("the entries' forms")
            .next()
            .expect("one form")
            .expect("listed");
        let tile = forms.join(form.file_name());
        let mut bytes = std::fs::read(&tile).expect("the entries' tile");
        *bytes.last_mut().expect("an entry") ^= 1;
        std::fs::write(&tile, bytes).expect("spoilt");
        assert!(matches!(read(esp).expect("read"), Err(Unread::Log(_))));
        // A directory where the entries are: the store's failure, no
        // verdict on the log.
        std::fs::remove_file(&tile).expect("taken away");
        std::fs::create_dir_all(&tile).expect("made");
        assert!(matches!(read(esp), Err(Error::Io { .. })));
        // A file where the log's tiles are to be written: the store's
        // failure, said, nothing appended.
        let directory = tempfile::tempdir().expect("a directory");
        let esp = directory.path();
        let (mut ledger, unread, mut held) = written(esp, at(0)).expect("begun");
        assert!(unread.is_none(), "{unread:?}");
        ledger
            .append(at(0), published("20261201t0000z", 1, Outcome::Executed))
            .expect("appended");
        let tiles = esp.join(LOG).join("tile");
        assert!(!tiles.exists(), "a log with nothing in it has no tiles");
        std::fs::write(&tiles, b"a file").expect("a file in their place");
        assert!(matches!(held.keep(&ledger, None), Err(Error::Io { .. })));
        drop(held);
        std::fs::remove_file(&tiles).expect("taken away");
        assert_eq!(read(esp).expect("read").expect("it reads").length(), 0);
        // A minimum above what the log holds: refused by the engine, said
        // as the log's.
        let directory = tempfile::tempdir().expect("a directory");
        let esp = directory.path();
        let (_, unread, mut held) = written(esp, at(0)).expect("begun");
        assert!(unread.is_none(), "{unread:?}");
        assert!(matches!(held.pruned(1_000), Err(Error::Log { .. })));
        // A failure that is no I/O error: said as the cause of one.
        let failed = super::failed("making the key of", Path::new("/efi/EFI/ATOMOS/brake.key"))(
            std::fmt::Error,
        );
        let Error::Io { what, path, source } = &failed else {
            panic!("{failed:?}");
        };
        assert_eq!(*what, "making the key of");
        assert_eq!(path, Path::new("/efi/EFI/ATOMOS/brake.key"));
        assert_eq!(source.to_string(), std::fmt::Error.to_string());
    }

    /// Verifies: REQ-UPDATE-103. Technique: scenario. Oracle: the
    /// coordinator's ruling of 2026-12-23 and decision 0160.
    ///
    /// The keeper's round over a ledger on the ESP: past the period by
    /// authenticated time and every window, taken away whole tile by whole
    /// tile under the minimum signed; a block still waiting carried, the
    /// publish done let go; nothing taken away without authenticated
    /// time, and said.
    #[test]
    fn the_keeper_takes_away_what_is_past_its_period_and_carries_what_the_brake_needs() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = directory.path();
        appended(
            esp,
            at(0),
            vec![
                published("20261201t0000z", 1, Outcome::Executed),
                published("20261202t0000z", 2, Outcome::Blocked(Block::Consent)),
            ],
        );
        // A clock NTS never set: nothing taken away, however old the
        // stamps, and counted for the warning.
        let unset = Reading {
            synchronised: false,
            ..at(30 * DAY)
        };
        let round = kept(esp, unset, 3 * DAY).expect("kept").expect("it reads");
        assert_eq!(
            (
                round.before,
                round.after,
                round.minimum,
                round.unauthenticated
            ),
            (2, 2, 0, 2)
        );
        // Thirty days on by NTS, a period of three: the open tile closed,
        // what the brake needs carried, everything before taken away.
        let round = kept(esp, at(30 * DAY), 3 * DAY)
            .expect("kept")
            .expect("it reads");
        assert_eq!((round.before, round.after, round.minimum), (2, 257, 256));
        assert_eq!(round.unauthenticated, 0);
        let ledger = read(esp).expect("read").expect("it reads");
        assert_eq!(ledger.from(), 256);
        assert_eq!(ledger.decided(&[1; 32], Class::Publications), None);
        assert_eq!(
            ledger.decided(&[2; 32], Class::Publications),
            Some(&Outcome::Blocked(Block::Consent))
        );
        assert!(
            ledger
                .entries()
                .iter()
                .all(|entry| matches!(entry.record, Record::Carried(_)))
        );
        // The first tile, its entries and its leaves, is gone from the ESP.
        assert!(!esp.join(LOG).join("tile/entries/000").exists());
        assert!(!esp.join(LOG).join("tile/0/000").exists());
        // Kept again at once: nothing more to do, the head as it was.
        let before = std::fs::read(esp.join(LOG).join("checkpoint")).expect("a head");
        let again = kept(esp, at(30 * DAY), 3 * DAY)
            .expect("kept")
            .expect("it reads");
        assert_eq!((again.before, again.after, again.minimum), (257, 257, 256));
        assert_eq!(
            std::fs::read(esp.join(LOG).join("checkpoint")).expect("a head"),
            before
        );
        // A pass after it anchors on, the keeper's rounds having kept the
        // last anchor.
        let (mut ledger, _, mut held) = written(esp, at(31 * DAY)).expect("read");
        ledger
            .append(
                at(31 * DAY),
                published("20261203t0000z", 3, Outcome::Executed),
            )
            .expect("appended");
        held.keep(&ledger, Some(anchor::Reading::Undefined))
            .expect("kept");
        assert_eq!(
            read(esp).expect("read").expect("it reads").anchor(),
            Some(anchor::BEGUN)
        );
    }

    /// Every file and directory below `root`, `root` among them, by its
    /// path and modification time, in order.
    fn looked(root: &Path) -> Vec<(std::path::PathBuf, std::time::SystemTime)> {
        let mut found = Vec::new();
        let mut left = vec![root.to_path_buf()];
        while let Some(path) = left.pop() {
            let metadata = std::fs::symlink_metadata(&path).expect("its metadata");
            if metadata.is_dir() {
                for entry in std::fs::read_dir(&path).expect("listed") {
                    left.push(entry.expect("an entry").path());
                }
            }
            found.push((path, metadata.modified().expect("its time")));
        }
        found.sort();
        found
    }

    /// What [`looked`] finds below `root`, each modification time set to
    /// the epoch first: a file written, made or taken away in a
    /// directory, or made anew in its place, moves one of them.
    fn aged(root: &Path) -> Vec<(std::path::PathBuf, std::time::SystemTime)> {
        for (path, _) in looked(root) {
            std::fs::File::open(&path)
                .and_then(|file| file.set_modified(std::time::UNIX_EPOCH))
                .expect("its time set");
        }
        looked(root)
    }

    /// Verifies: REQ-UPDATE-281. Technique: state-transition -- the
    /// keeper's round of an ESP with no ledger yet and of one with a ledger,
    /// each once with something to do and once again with nothing. Oracle:
    /// every file and directory of the ESP, by its modification time
    /// (measurement 0577: the round every hour wrote the ESP with "0 leaves
    /// before, 0 now").
    #[test]
    fn a_keeper_s_round_that_changes_nothing_writes_nothing_to_the_esp_and_a_change_once() {
        // No ledger yet: the first round makes its key and its log, the
        // next writes nothing.
        let directory = tempfile::tempdir().expect("a directory");
        let esp = directory.path();
        let before = aged(esp);
        let round = kept(esp, at(DAY), 3 * DAY)
            .expect("kept")
            .expect("it reads");
        assert_eq!((round.before, round.after), (0, 0));
        assert!(!round.changed(), "no leaf and no minimum: nothing to say");
        assert_ne!(looked(esp), before, "the key and the log made");
        let before = aged(esp);
        let round = kept(esp, at(DAY + 3_600_000), 3 * DAY)
            .expect("kept")
            .expect("it reads");
        assert!(!round.changed(), "{round:?}");
        assert_eq!(
            looked(esp),
            before,
            "0 leaves before, 0 now: nothing written"
        );
        // A ledger past its period: taken away once, and nothing after.
        appended(
            esp,
            at(2 * DAY),
            vec![published("20261201t0000z", 1, Outcome::Executed)],
        );
        let before = aged(esp);
        let round = kept(esp, at(30 * DAY), 3 * DAY)
            .expect("kept")
            .expect("it reads");
        assert!(round.minimum > 0, "{round:?}");
        assert!(round.changed(), "the minimum raised is said: {round:?}");
        assert_ne!(looked(esp), before, "what is past the period taken away");
        let before = aged(esp);
        let again = kept(esp, at(30 * DAY + 3_600_000), 3 * DAY)
            .expect("kept")
            .expect("it reads");
        assert_eq!((again.before, again.after), (round.after, round.after));
        assert!(!again.changed(), "said once: {again:?}");
        assert_eq!(
            looked(esp),
            before,
            "kept again an hour on: nothing written"
        );
    }

    /// Verifies: REQ-UPDATE-103. Technique: scenario -- a log put aside, and
    /// the keeper's rounds before and past the period. Oracle: the
    /// coordinator's ruling of 2026-12-23 (kept exactly for the period, by
    /// authenticated time) and decision 0097 (put aside, never taken for one
    /// with nothing in it).
    ///
    /// A log put aside is kept, with its verifier key, while nothing of the
    /// log begun anew as it was put aside is past the period; once the
    /// keeper takes anything of that log away as past it, it takes every
    /// log put aside away too, each older than that.
    #[test]
    fn a_log_put_aside_is_kept_until_the_log_begun_after_it_is_past_the_period() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = directory.path();
        appended(
            esp,
            at(0),
            vec![published("20261201t0000z", 1, Outcome::Executed)],
        );
        std::fs::write(esp.join(LOG).join("checkpoint"), b"spoilt\n").expect("spoilt");
        let (_, unread, held) = written(esp, at(0)).expect("begun anew");
        assert!(unread.is_some());
        drop(held);
        appended(
            esp,
            at(0),
            vec![published("20261202t0000z", 2, Outcome::Executed)],
        );
        let aside = esp.join(super::aside(b"spoilt\n"));
        let round = kept(esp, at(DAY), 3 * DAY)
            .expect("kept")
            .expect("it reads");
        assert_eq!(round.minimum, 0);
        assert!(aside.join("checkpoint").is_file());
        assert!(aside.with_extension("vkey").is_file());
        let round = kept(esp, at(30 * DAY), 3 * DAY)
            .expect("kept")
            .expect("it reads");
        assert!(round.minimum > 0, "{round:?}");
        assert!(!esp.join(ASIDE).exists());
        // A log whose key is gone and whose verifier key does not read: the
        // ESP's failure, nothing put aside.
        let directory = tempfile::tempdir().expect("a directory");
        let esp = directory.path();
        appended(
            esp,
            at(0),
            vec![published("20261201t0000z", 1, Outcome::Executed)],
        );
        std::fs::remove_file(esp.join(SEED)).expect("taken away");
        std::fs::remove_file(esp.join(VERIFIER)).expect("taken away");
        std::fs::create_dir_all(esp.join(VERIFIER)).expect("a directory in its place");
        assert!(matches!(
            written(esp, at(1)),
            Err(Error::Io {
                what: "reading",
                ..
            })
        ));
        assert!(!esp.join(ASIDE).exists());
    }

    /// Verifies: REQ-UPDATE-101, REQ-UPDATE-103. Technique: boundary -- past
    /// two tile edges in one append. Oracle: tlog-tiles' layout.
    ///
    /// A flood of acts in one pass, more than two tiles' worth: one checkpoint
    /// across the tiles, every act read back at its place, and taken away
    /// whole once past its period, the open tile closed first; a reader that
    /// opened the log before that round reads it once more, from the head
    /// in place, rather than say it does not read.
    #[test]
    fn a_flood_of_acts_in_one_pass_crosses_tiles_and_is_kept_whole() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = directory.path();
        let flood: Vec<Record> = (0..600u64)
            .map(|act| {
                published(
                    &format!("v{act}"),
                    u8::try_from(act % 250).expect("a byte"),
                    Outcome::Executed,
                )
            })
            .collect();
        appended(esp, at(0), flood);
        let ledger = read(esp).expect("read").expect("it reads");
        assert_eq!(ledger.length(), 600);
        assert_eq!(ledger.entries()[599].index, 599);
        assert_eq!(
            ledger.entries()[599]
                .acted()
                .map(|acted| acted.objects.as_slice()),
            Some(["v599".to_owned()].as_slice())
        );
        for tile in ["tile/entries/000", "tile/entries/001", "tile/0/000"] {
            assert!(esp.join(LOG).join(tile).is_file(), "{tile}");
        }
        // A reader that opened the log before the round, and reads it
        // after: its head's tiles are gone.
        let verifier = super::key::read(
            std::fs::read_to_string(esp.join(VERIFIER))
                .expect("its key")
                .trim_end(),
        )
        .expect("a verifier key");
        let before = super::Reader::open(
            super::Directory::read_only(&esp.join(LOG)).expect("opened to read"),
            super::ORIGIN,
            std::slice::from_ref(&verifier),
        )
        .expect("a reader");
        let round = kept(esp, at(30 * DAY), 3 * DAY)
            .expect("kept")
            .expect("it reads");
        assert_eq!((round.before, round.after, round.minimum), (600, 768, 768));
        assert_eq!(read(esp).expect("read").expect("it reads").entries(), []);
        // Read once more from the head in place, it reads; read from its own
        // head alone, it would not.
        assert!(matches!(
            super::read_from(&before, &esp.join(LOG)).expect("read"),
            Err(Unread::Log(_))
        ));
        let again = super::read_again(&before, &esp.join(LOG), &verifier)
            .expect("read")
            .expect("it reads once more");
        assert_eq!((again.from(), again.entries()), (768, [].as_slice()));
        for tile in ["tile/entries/000", "tile/entries/001", "tile/entries/002"] {
            assert!(!esp.join(LOG).join(tile).exists(), "{tile}");
        }
    }

    /// Verifies: REQ-UPDATE-103. Technique: fault injection at the round's one
    /// point between two checkpoints. Oracle: the round that was not cut.
    ///
    /// A round cut off between the checkpoint of what it carries and the prune
    /// -- the power gone, the unit stopped -- loses nothing and carries
    /// nothing twice: the next round takes away what the first would have, its
    /// carried entries already at or above the minimum. The engine's own tests
    /// cut an append and a prune at every step of the store's.
    #[test]
    fn a_round_cut_between_its_carrying_and_its_prune_is_finished_by_the_next() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = directory.path();
        appended(
            esp,
            at(0),
            vec![
                published("20261201t0000z", 1, Outcome::Executed),
                published("20261202t0000z", 2, Outcome::Blocked(Block::Consent)),
            ],
        );
        // The round's carrying kept, its prune never made.
        let now = at(30 * DAY);
        let (mut ledger, _, mut held) = written(esp, now).expect("read");
        let minimum = ledger.kept(&now, (3 * DAY, super::TILE)).expect("carried");
        assert_eq!(minimum, 256);
        held.keep(&ledger, None).expect("kept");
        drop(held);
        assert_eq!(read(esp).expect("read").expect("it reads").from(), 0);
        // The next round: the same minimum, nothing carried again.
        let round = kept(esp, now, 3 * DAY).expect("kept").expect("it reads");
        assert_eq!((round.before, round.after, round.minimum), (257, 257, 256));
        let ledger = read(esp).expect("read").expect("it reads");
        assert_eq!(ledger.entries().len(), 1);
        assert_eq!(
            ledger.decided(&[2; 32], Class::Publications),
            Some(&Outcome::Blocked(Block::Consent))
        );
    }

    /// Verifies: REQ-UPDATE-103. Technique: fault injection. Oracle: decision
    /// 0097.
    ///
    /// The keeper over a log that does not read puts it aside and begins it
    /// anew, as a pass would.
    #[test]
    fn the_keeper_puts_aside_a_log_that_does_not_read_as_a_pass_would() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = directory.path();
        appended(
            esp,
            at(0),
            vec![published("20261201t0000z", 1, Outcome::Executed)],
        );
        std::fs::write(esp.join(LOG).join("checkpoint"), b"spoilt\n").expect("spoilt");
        assert!(matches!(
            kept(esp, at(DAY), DAY).expect("kept"),
            Err(Unread::Log(_))
        ));
        let ledger = read(esp).expect("read").expect("begun anew");
        assert!(matches!(
            ledger.entries()[0].record,
            Record::Broken(Cause::Unread { .. })
        ));
    }

    /// Verifies: REQ-UPDATE-103. Technique: boundary over a year. Oracle: the
    /// tiles a period holds, from tlog-tiles' layout.
    ///
    /// The coordinator's ruling of 2026-12-23, "what the brake needs before
    /// the pools open stays small on the ESP": a year of a publish a day, kept
    /// for ninety days by a round a day, takes no more of the ESP than a
    /// period's tiles -- measured in clusters of 4 KiB, as `atomos_fat::write`
    /// lays the ESP's FAT out.
    #[test]
    #[expect(
        clippy::disallowed_macros,
        reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
    )]
    fn a_year_of_publishes_kept_for_ninety_days_stays_within_a_period_s_tiles_on_the_esp() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = directory.path();
        let mut most = 0;
        for day in 0..365u64 {
            let now = at(day * DAY);
            appended(
                esp,
                now,
                vec![published(
                    &format!("v{day}"),
                    u8::try_from(day % 250).expect("a byte"),
                    Outcome::Executed,
                )],
            );
            kept(esp, now, 90 * DAY).expect("kept").expect("it reads");
            most = most.max(clusters(&esp.join("EFI")));
        }
        // A period's ninety entries, a tile closed every nine days: about
        // eleven tiles of 8 KiB of hashes and their bundles, the tiles
        // above them, one partial form of each, the head and the key --
        // 184 KiB measured.
        eprintln!("the most the ESP held of the brake's ledger in a year: {most} bytes");
        assert!(most <= 256 * 1024, "{most}");
        let ledger = read(esp).expect("read").expect("it reads");
        assert!(ledger.entries().len() <= 100, "{}", ledger.entries().len());
    }

    /// Verifies: REQ-UPDATE-103. Technique: boundary -- past one tile, and
    /// past 256 closed tiles. Oracle: the ESP's clusters, measured.
    ///
    /// The coordinator's ruling of 2026-12-23, "what the brake needs before
    /// the pools open stays small on the ESP" -- its two worst cases: a
    /// machine whose clock NTS never set, a pass an hour, each its own
    /// checkpoint, which keeps every entry and closes no tile early; and the
    /// shortest period a project may set, a day, a tile closed every three
    /// hours, the level above it widened at each. Kept a partial form a
    /// checkpoint, each holding every entry of its tile before it, the first
    /// had taken 6.1 MiB before its tile filled, the second 0.8 MiB and
    /// growing; one form a tile (decision 0307, amended 2026-12-25), both stay
    /// within a quarter of a MiB.
    #[test]
    #[expect(
        clippy::disallowed_macros,
        reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
    )]
    fn the_worst_a_tile_s_partial_forms_take_of_the_esp_is_measured_and_bounded() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = directory.path();
        let hour = 3_600_000;
        let unset = |since: u64| Reading {
            synchronised: false,
            ..at(since)
        };
        let mut most = (0, 0);
        for pass in 0..300u64 {
            let now = unset(pass * hour);
            appended(
                esp,
                now,
                vec![published(
                    &format!("v{pass}"),
                    u8::try_from(pass % 250).expect("a byte"),
                    Outcome::Executed,
                )],
            );
            kept(esp, now, 90 * DAY).expect("kept").expect("it reads");
            let taken = clusters(&esp.join("EFI"));
            if taken > most.0 {
                most = (taken, pass);
            }
        }
        eprintln!(
            "without NTS, a pass an hour: at most {} bytes, after pass {}",
            most.0, most.1
        );
        assert!(most.0 <= 256 * 1024, "{most:?}");
        let directory = tempfile::tempdir().expect("a directory");
        let esp = directory.path();
        let mut most = (0, 0);
        for step in 0..300u64 {
            let now = at(step * 3 * hour);
            appended(
                esp,
                now,
                vec![published(
                    &format!("v{step}"),
                    u8::try_from(step % 250).expect("a byte"),
                    Outcome::Executed,
                )],
            );
            kept(esp, now, DAY).expect("kept").expect("it reads");
            let taken = clusters(&esp.join("EFI"));
            if taken > most.0 {
                most = (taken, step);
            }
        }
        eprintln!(
            "a day's period, a tile closed every three hours: at most {} bytes, after step {}",
            most.0, most.1
        );
        assert!(most.0 <= 256 * 1024, "{most:?}");
    }

    /// What every file below `directory` takes in clusters of 4 KiB, a
    /// cluster at least each, as FAT gives a directory one too.
    fn clusters(directory: &Path) -> u64 {
        let mut taken = 4_096;
        for entry in std::fs::read_dir(directory).expect("listed") {
            let entry = entry.expect("an entry");
            if entry.file_type().expect("a type").is_dir() {
                taken += clusters(&entry.path());
            } else {
                let length = entry.metadata().expect("its length").len();
                taken += length.div_ceil(4_096).max(1) * 4_096;
            }
        }
        taken
    }
}

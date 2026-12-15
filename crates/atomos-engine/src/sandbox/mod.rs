// SPDX-License-Identifier: Apache-2.0

//! Where somebody else's program is allowed to run.
//!
//! §3 forbids a build depending on a program being installed on the operator's
//! machine. The package module is the one thing that cannot obey it: installing
//! Debian packages means running `dpkg` and the maintainer scripts the
//! packages carry, and there is no version of that which does not run somebody
//! else's program. §15.5 grants exactly that, under four conditions — **in the
//! sandbox, from the image being built, no network at all, and an environment
//! the module fixes** — and this is the first of them.
//!
//! ## The shape, and why it is this one
//!
//! The tree a build writes into is data
//! ([decision 0010](../../../../docs/decisions/0010-the-tree-is-data.md)), and
//! `dpkg` needs a filesystem. So the boundary is explicit, and it is the one
//! place where something outside our code touches the image.
//!
//! **The tree is written out once a build, and kept** (Q-117). Each run lays it
//! under the programs as the lower layer of an overlay with a fresh upper
//! layer, so that what they change lands up there and nowhere else; only that
//! comes back, read off the upper layer as what changed, and is folded into the
//! tree on disk for the next run. What modules change between two runs is
//! written beside the tree and moved in before the next one. Each run costs
//! what changed, not what the image is -- and the kept tree is the image as of
//! the last run, which [`Rootfs::mark`] lets this tell.
//!
//! ## Two processes, and a range of ids
//!
//! A build runs unprivileged, and inside a user namespace it can be `root`.
//! Decision 0055: the namespace maps the person building to root and a range
//! of subordinate ids -- the one `/etc/subuid` and `/etc/subgid` give them --
//! to every other id an image can have (`subordinate.rs`). So dpkg and the
//! maintainer scripts meet real ids, change owners themselves, and the kernel
//! answers for them. Mapping more than one id needs `CAP_SETUID` in the
//! *parent* namespace, which only the set-user-ID `newuidmap` and
//! `newgidmap` have (§15's fourth exception) -- and they map somebody
//! *else's* process, so there are two:
//!
//! ```text
//!   the build                          the sandbox
//!   ---------                          -----------
//!   write the tree out, or what
//!   changed since the last run
//!   start the sandbox  ───────────▶    unshare(user, mount, uts, pid, ipc, net)
//!   wait                    ◀───────   "I am in a namespace of my own"
//!   newuidmap, newgidmap
//!   "you are root now" ────────────▶   start the first process of the
//!                                      PID namespace, which:
//!                                        gives what was written its owners
//!                                        lays the overlay, mounts /sys, /dev
//!                                        starts the programs' own process,
//!                                        first of a PID namespace of its own,
//!                                        which mounts /proc, makes the
//!                                        overlay the root and runs them
//!                                        reads the upper layer back
//!   take in what changed    ◀───────   writes it where the build can read it
//!                                        folds it into the tree
//! ```
//!
//! One byte on the sandbox's standard input — go on, or do not — is the only
//! thing that passes through a pipe. Everything else is a file in a directory
//! both sides know, the sandbox's "I have a namespace" included: its standard
//! output is the program's, and a channel that shares a pipe with a program
//! that prints is a channel that deadlocks when it prints enough.

mod kept;
mod subordinate;
pub(crate) mod tree;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read as _, Write as _};
use std::os::fd::AsFd as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use atomos_journal::said;
use atomos_modulekit::rootfs::{Mark, Rootfs};

use tree::empty;

pub use kept::{Fingerprint, Staged, fold, stage, sync};
pub use subordinate::Unready;
pub use tree::{Belongs, Changes, Manifest, materialise, read_upper, take_ownership};

/// What the two halves call the files they share.
///
/// Everything owned by somebody who exists only inside a namespace is under
/// [`ROOT`], so that one directory is what is cleared, from inside one: the
/// tree kept from run to run, the upper layer and overlayfs's own directory,
/// where they are seen as one, and what is staged for the tree.
const ROOT: &str = "root";
const BASE: &str = "base";
const UPPER: &str = "upper";
const OVERLAY: &str = "overlay";
const MERGED: &str = "merged";
const STAGED: &str = "staged";
/// Present when the tree is brought up to date rather than written whole:
/// what was staged for it, and what goes.
const SYNC: &str = "sync";
const MANIFEST: &str = "manifest";
const RESULT: &str = "result";
const STATUS: &str = "status";
const READY: &str = "ready";
/// The lock a sandbox holds for as long as it exists, in its own directory;
/// and the one beside them all that is held while a directory is claimed or
/// cleared.
const LOCK: &str = "lock";

/// Where the files a step installs are handed to its programs, beside the
/// tree, and where that goes in the tree: this build's alone, filled from the
/// pool before the programs run -- each file a copy of its own, never a
/// second name of the pool's -- and gone with the build. The pool itself is
/// the engine's, by each file's hash ([`crate::pool`]), and no program sees
/// it; nothing shared by two builds is in any tree, so no build waits for
/// another's programs.
///
/// Bound over the tree for as long as the programs run and taken away before
/// the tree is read back, so nothing of it is in any image (Q-103).
const HANDED: (&str, &str) = ("archives", "var/cache/atomos/packages");

/// Where a build without the shared cache keeps the packages instead: a
/// directory of its own beside the tree, for as long as the build lasts.
const UNKEPT: &str = "unkept";

/// What a program asked through [`Sandbox::ask`] said, beside the tree, and
/// the mark that tells the inside to keep it there rather than log it.
const ANSWER: &str = "answer";
const ASKING: &str = "asking";

/// The mark that tells the inside a program is heard whole
/// ([`Sandbox::heard_whole`]): its standard error into [`ANSWER`] as well, and
/// how it ended into [`ENDED`] rather than taken for a failure.
const HEARING: &str = "hearing";
const ENDED: &str = "ended";

/// What one program said, heard whole ([`Hearing::heard_whole`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// Everything it said, its standard output and error together, in the
    /// order it said it.
    pub said: Vec<u8>,
    /// Its exit status; none where a signal ended it.
    pub status: Option<i32>,
}

/// What is mounted into the tree besides `/proc`, and therefore not part of
/// it.
///
/// `dpkg` and the scripts it runs expect a system: `/proc` for what is
/// running, `/dev/null` and `/dev/urandom` for the ordinary things, `/sys` for
/// the packages that look at the machine. `/proc` is the programs' own, and
/// shows only their processes -- mounted by their own process, so it is in
/// [`runner`]; `/dev` is a handful of devices on a filesystem of its own
/// rather than the build machine's whole `/dev`; `/sys` is the machine's,
/// read-only. None of it is in the upper layer, because a mount is not a
/// change to the tree it is mounted on.
const MOUNTS: &[&str] = &["sys", "dev"];

/// The devices a `/dev` of the sandbox's own carries: the build machine's,
/// one by one, and nothing that reaches its disks, its terminals or its
/// shared memory.
const DEVICES: &[&str] = &["null", "zero", "full", "random", "urandom", "tty"];

/// Where a build instrumented for coverage writes its record of what ran.
///
/// The sandbox starts this binary again with an environment of the build's
/// making, which had none of this one in it: an instrumented helper then wrote
/// its record under a name of the runtime's own into whatever directory it
/// stood in -- the crate's, when it was a test -- and the coverage stage left
/// thirty thousand of them there. Kept for the sandbox's own processes, which
/// stand outside the tree; not for the programs' process, which stands in it
/// and would make the directories of this path in the image (see [`runner`]).
const PROFILE: &str = "LLVM_PROFILE_FILE";

/// What only a build instrumented for coverage does (`cargo llvm-cov` builds
/// with `--cfg=coverage`): keep the record of what the programs' process ran.
///
/// That process stands in the sandbox's own `/dev` as it ends, so that its
/// record is not the image's ([`runner`]) -- and so it was nobody's, and what
/// it does before the programs start went unmeasured. So a file system of its
/// own, nothing of the host's in it, is mounted in
/// that `/dev` for the record, and the process told to write there; once it
/// has ended, this process copies the records out to where the build keeps
/// its own. Nothing of the host is writable from inside: a program in the
/// sandbox can at most make up numbers. A binary atomos ships is never built
/// so.
#[cfg(coverage)]
mod coverage {
    use std::path::Path;

    use super::OrUnavailable as _;

    /// Where in the sandbox's own `/dev` the records are written.
    const PLACE: &str = ".coverage";

    /// The most a record is copied out at: the instrumented build's largest
    /// is tens of mebibytes.
    pub(super) const LARGEST: u64 = 256 << 20;

    /// A file system of its own for the records, in `dev`: a program can
    /// neither run nor make devices there, and it holds nothing but them.
    /// Made whether or not a record is asked for: the build is one for
    /// measuring, and an empty place costs nothing.
    pub(super) fn mounted_in(dev: &Path) -> Result<(), super::Error> {
        let place = dev.join(PLACE);
        std::fs::create_dir(&place).map_err(|source| super::Error::Io {
            path: place.display().to_string(),
            source,
        })?;
        rustix::mount::mount(
            "tmpfs",
            &place,
            "tmpfs",
            rustix::mount::MountFlags::NOSUID
                | rustix::mount::MountFlags::NODEV
                | rustix::mount::MountFlags::NOEXEC,
            c"mode=0700,size=512m,nr_inodes=64",
        )
        .or_unavailable("the coverage records' place could not be made in /dev")
    }

    /// The record's name, as the programs' process standing in `/dev` reaches
    /// the place for it.
    pub(super) fn as_the_runner_writes_it() -> Option<std::ffi::OsString> {
        let path = std::env::var_os(super::PROFILE)?;
        let name = Path::new(&path).file_name()?;
        Some(Path::new("/dev").join(PLACE).join(name).into_os_string())
    }

    /// The records the programs' process wrote in `dev`, copied out to where
    /// the build keeps its own ([`copied`]).
    pub(super) fn copied_out(dev: &Path) {
        if let Some(directory) = std::env::var_os(super::PROFILE)
            .and_then(|path| Path::new(&path).parent().map(Path::to_path_buf))
        {
            copied(&dev.join(PLACE), &directory);
        }
    }

    /// The records in `place` copied into `directory`, each under a name of
    /// its own: regular files of the record's ending only, opened without
    /// following a link -- the programs could have put one there, or a pipe.
    /// Never an error: a record that is not copied is a line that counts as
    /// not run.
    pub(super) fn copied(place: &Path, directory: &Path) {
        use std::io::Read as _;

        use rustix::fs::{Mode, OFlags};

        let Ok(place) = rustix::fs::open(
            place,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            return;
        };
        let Ok(entries) = rustix::fs::Dir::read_from(&place) else {
            return;
        };
        for (index, entry) in entries.flatten().enumerate() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.ends_with(".profraw") {
                continue;
            }
            let Ok(file) = rustix::fs::openat(
                &place,
                entry.file_name(),
                OFlags::RDONLY
                    | OFlags::NOFOLLOW
                    | OFlags::NOCTTY
                    | OFlags::NONBLOCK
                    | OFlags::CLOEXEC,
                Mode::empty(),
            ) else {
                continue;
            };
            let file = std::fs::File::from(file);
            if !file
                .metadata()
                .is_ok_and(|found| found.is_file() && found.len() <= LARGEST)
            {
                continue;
            }
            // A name no other run's record has: this process's id is the
            // same in every run, being its namespace's, and so is the
            // record's own name. The clock, and the next one where two runs
            // met on it.
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_nanos());
            let Some(mut out) = (0..64).find_map(|again| {
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(directory.join(format!("atomos-sandbox-{now}-{index}-{again}.profraw")))
                    .ok()
            }) else {
                continue;
            };
            let _ = std::io::copy(&mut file.take(LARGEST), &mut out);
        }
    }
}

/// Why a sandbox did not do what was asked.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Something on the way in or out of the tree.
    #[error("the sandbox at {path}")]
    Io {
        /// Where it was working.
        path: String,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },

    /// A namespace could not be made, or could not be given ids.
    ///
    /// The common causes are worth naming: a kernel with unprivileged user
    /// namespaces turned off, and a range of ids `newuidmap` or `newgidmap`
    /// would not map.
    #[error("the sandbox could not be set up: {why}")]
    Unavailable {
        /// What was missing, and what to do about it.
        why: String,
    },

    /// This process cannot map the sandbox's subordinate ids, so no program
    /// runs in it here: a step that installs packages needs its result in
    /// the cache (decision 0055).
    #[error("the sandbox cannot run here: {0}")]
    Unready(Unready),

    /// The program inside said no.
    #[error("{program} in the sandbox: {status}")]
    Refused {
        /// What was run.
        program: String,
        /// How it ended.
        status: String,
    },

    /// The process the programs ran under ended badly, and said why itself,
    /// which the build says before this.
    #[error("the sandbox's first process ended {status}")]
    FirstProcess {
        /// How it ended.
        status: String,
    },

    /// The programs' own process ended badly, and said why itself.
    #[error("the programs' process ended {status}")]
    Programs {
        /// How it ended.
        status: String,
    },

    /// The layer below the programs' tree changed while they ran. They
    /// write to the layer above it, so they reached past what the sandbox
    /// gives them, and nothing of the run is kept.
    #[error(
        "the layer below the programs changed while they ran: {difference}. They write to the \
         layer above it, so what they did is not to be trusted, and nothing of it is kept"
    )]
    LowerLayerChanged {
        /// The first name in it that is not as it was.
        difference: String,
    },
}

/// A place to run somebody else's program.
#[derive(Debug)]
pub struct Sandbox {
    /// This build's own directory: the tree, and the files the two halves
    /// share.
    work: PathBuf,
    /// The program that becomes the inside of the sandbox — this binary, under
    /// another name, because only our own code can be trusted to be what runs
    /// between `unshare` and `pivot_root`.
    helper: PathBuf,
    /// The argument that tells it so.
    sentinel: String,
    /// Where Debian's packages are kept between builds, if anywhere.
    packages: Option<PathBuf>,
    /// Held for as long as this sandbox exists: what tells another build that
    /// the directory is in use rather than left behind.
    held: std::fs::File,
    /// Which image the tree on disk is, and as of when -- or nothing, and it
    /// is written whole at the next run.
    kept: std::sync::Mutex<Option<Mark>>,
    /// The helper of each run in progress, this sandbox's and its siblings',
    /// until it has ended -- taken out before it is reaped: what a step past
    /// its limit ends (decision 0051).
    running: std::sync::Arc<std::sync::Mutex<std::collections::BTreeSet<u32>>>,
}

/// The argument the shipped binary answers to.
pub const SENTINEL: &str = "__sandbox";

/// What tells the parts of the inside apart on their command lines: one,
/// two or three of it after the work directory ([`inside`]). The commands
/// themselves are never on a command line -- every account on the machine
/// reads those in `/proc` -- but on each part's standard input
/// ([`handed_on`]).
pub(crate) const MARK: &str = ";;";

/// The commands as they go to the inside on its standard input, and from
/// each part of it to the next: JSON, a list of commands, each a list of
/// its words. Wiped when it goes, as it may carry a secret.
fn encoded(commands: &[Vec<String>]) -> zeroize::Zeroizing<Vec<u8>> {
    // A list of lists of strings: nothing in it can fail to serialise.
    zeroize::Zeroizing::new(serde_json::to_vec(commands).unwrap_or_default())
}

/// The commands this part of the inside was handed on its standard input,
/// `from`, as [`encoded`] writes them: read to its end.
fn handed(mut from: impl std::io::Read) -> Result<zeroize::Zeroizing<Vec<u8>>, Error> {
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    from.read_to_end(&mut bytes).map_err(|source| Error::Io {
        path: "the commands on standard input".to_owned(),
        source,
    })?;
    Ok(bytes)
}

/// The commands `bytes` hold, as [`encoded`] writes them.
fn decoded(bytes: &[u8]) -> Result<zeroize::Zeroizing<Vec<Vec<String>>>, Error> {
    serde_json::from_slice(bytes)
        .map(zeroize::Zeroizing::new)
        .map_err(|error| Error::Io {
            path: "the commands on standard input".to_owned(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, error),
        })
}

/// Start `command` -- the next part of the inside -- with `commands` on
/// its standard input, and wait for it. A part that ends before it has
/// read them all says how it ended, which says more than the pipe it left.
fn handed_on(command: &mut Command, commands: &[u8]) -> std::io::Result<std::process::ExitStatus> {
    let (reader, mut writer) = std::io::pipe()?;
    let mut child = command.stdin(reader).spawn()?;
    // Closed once written, which is the end of what the part reads.
    let written = writer.write_all(commands);
    drop(writer);
    let status = child.wait()?;
    if status.success() {
        written?;
    }
    Ok(status)
}

impl Sandbox {
    /// A sandbox of its own, among the others in a directory, run by this
    /// binary.
    ///
    /// # Errors
    ///
    /// As [`Self::with_helper`], and [`Error::Unavailable`] if this program
    /// cannot say where it is, which is the one thing it needs to know to start
    /// a copy of itself.
    pub fn new(beside: impl Into<PathBuf>) -> Result<Self, Error> {
        let helper =
            std::env::current_exe().or_unavailable("this program cannot find its own path")?;
        Self::with_helper(beside, helper, SENTINEL)
    }

    /// The same, told what to run as the inside.
    ///
    /// For a test, whose binary is not the shipped one.
    ///
    /// **A directory per build** (Q-077): the tree, the manifest, the result and
    /// the status are this build's alone, so two builds of different
    /// configurations can run on one machine at once without one taking the
    /// other's tree away. The directory is made here, in `beside`, and held
    /// locked until the sandbox is dropped, when it goes.
    ///
    /// **What a build that was killed left behind is cleared here too**: every
    /// directory beside this one whose lock nobody holds belongs to a build
    /// that no longer exists. Clearing it may take a namespace, because its
    /// tree holds files owned by ids that only exist inside one — the same way
    /// a run clears its own.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] if the directory cannot be made or locked, and whatever
    /// clearing a leftover ran into — a build that cannot clear up after a
    /// killed one would not get further with its own tree either.
    pub fn with_helper(
        beside: impl Into<PathBuf>,
        helper: impl Into<PathBuf>,
        sentinel: impl Into<String>,
    ) -> Result<Self, Error> {
        // Absolute, because the inside changes where it stands -- to name the
        // overlay's layers without the path's punctuation -- and a relative
        // path, `--cache ./cache`, would mean somewhere else from then on.
        let beside = std::path::absolute(beside.into()).map_err(|source| Error::Io {
            path: "the sandbox's directory".to_owned(),
            source,
        })?;
        // Claiming and clearing happen under one lock, so that no build ever
        // sees another's directory between being made and being locked, and
        // takes it for left behind.
        let door = lock_file(&beside.join(LOCK), &beside)?;
        door.lock().map_err(|source| Error::Io {
            path: beside.display().to_string(),
            source,
        })?;
        let (work, held) = claim(&beside)?;
        let sandbox = Self {
            work,
            helper: helper.into(),
            sentinel: sentinel.into(),
            packages: None,
            held,
            kept: std::sync::Mutex::new(None),
            running: std::sync::Arc::default(),
        };
        let cleared = sandbox.clear_what_is_left(&beside);
        // Released before a sandbox that failed is dropped: dropping one takes
        // this same lock.
        drop(door);
        cleared.map(|()| sandbox)
    }

    /// The helpers of the runs in progress, for a run to add its own to or
    /// take it from.
    fn running_now(&self) -> std::sync::MutexGuard<'_, std::collections::BTreeSet<u32>> {
        self.running
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Take away every directory beside this one that no build holds.
    fn clear_what_is_left(&self, beside: &Path) -> Result<(), Error> {
        let at = |source| Error::Io {
            path: beside.display().to_string(),
            source,
        };
        for entry in std::fs::read_dir(beside).map_err(at)? {
            let entry = entry.map_err(at)?;
            let path = entry.path();
            if path == self.work || entry.file_name() == LOCK {
                continue;
            }
            if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                // A file the layout before Q-077 left here, when every build
                // shared this directory.
                let _ = std::fs::remove_file(&path);
                continue;
            }
            if in_use(&path) {
                continue;
            }
            if std::fs::remove_dir_all(&path).is_ok() {
                continue;
            }
            // Files only a namespace can remove. Moved to where this sandbox
            // keeps its own tree, and cleared the way it clears that.
            let root = self.work.join(ROOT);
            std::fs::rename(&path, &root).map_err(|source| Error::Io {
                path: path.display().to_string(),
                source,
            })?;
            self.clear(&root)?;
        }
        Ok(())
    }

    /// The same, with Debian's packages kept in a directory every build shares.
    ///
    /// What a build that has already fetched a package does not fetch again.
    /// Nothing in it can be stale — the build asks the archive every time and
    /// holds every file to the signed index — so the only thing it changes is
    /// how long a build takes.
    #[must_use]
    pub fn with_packages(mut self, directory: impl Into<PathBuf>) -> Self {
        self.packages = Some(directory.into());
        self
    }

    /// Where the package cache is: the shared one, or this build's own --
    /// [`UNKEPT`], beside its tree, for a build that keeps none (`--fresh`).
    /// Either way it lasts from one run to the next, since the build fetches
    /// there what the programs install before they run (§15.5).
    fn packages(&self) -> PathBuf {
        self.packages
            .clone()
            .unwrap_or_else(|| self.work.join(UNKEPT))
    }

    /// Run one program and answer what it wrote on its standard output.
    ///
    /// A run's programs speak to the log, every one of them in the order they
    /// said it. Asked, the one program's standard output goes to a file beside
    /// the tree instead -- opened by the inside, this project's own code,
    /// before the root changes, as the status is -- and that file is the
    /// answer; what it says on its standard error still goes to the log. What
    /// the program changed of the image is kept, as for a run.
    ///
    /// # Errors
    ///
    /// As [`Self::run`], and [`Error::Io`] when what it said cannot be read.
    pub fn ask(
        &self,
        image: &mut Rootfs,
        command: &[String],
        environment: &BTreeMap<String, String>,
    ) -> Result<Vec<u8>, Error> {
        let (asking, answer) = (self.work.join(ASKING), self.work.join(ANSWER));
        let _ = std::fs::remove_file(&answer);
        std::fs::write(&asking, b"").map_err(|source| Error::Io {
            path: asking.display().to_string(),
            source,
        })?;
        // Wiped when it goes: a command heard may carry a secret
        // (`journalctl --verify-key`).
        let commands = zeroize::Zeroizing::new(vec![command.to_vec()]);
        let ran = self.run(image, &commands, environment);
        // Taken away whichever way it went: a run after this one is no question.
        let _ = std::fs::remove_file(&asking);
        let said = ran.and_then(|()| {
            std::fs::read(&answer).map_err(|source| Error::Io {
                path: answer.display().to_string(),
                source,
            })
        });
        let _ = std::fs::remove_file(&answer);
        said
    }

    /// Start the inside, give it its ids, and wait for it.
    ///
    /// With no commands it is a sandbox that does nothing, which is what
    /// [`Self::clear`] wants: a namespace where the files a previous run left
    /// behind belong to somebody this process can be.
    fn enter(
        &self,
        commands: &[Vec<String>],
        environment: &BTreeMap<String, String>,
    ) -> Result<(), Error> {
        let at = |source| Error::Io {
            path: self.work.display().to_string(),
            source,
        };
        let _ = std::fs::create_dir_all(&self.work);
        // Not the result: that is [`Self::run`]'s, made before this and read
        // while it runs.
        for leftover in [STATUS, READY] {
            let _ = std::fs::remove_file(self.work.join(leftover));
        }

        let mut child = Command::new(&self.helper)
            .arg(&self.sentinel)
            .arg(&self.work)
            // The commands are not on its command line, which every account
            // on the machine reads, but on its standard input, after the
            // byte that tells it to go on.
            .env_clear()
            .envs(environment)
            .envs(std::env::var_os(PROFILE).map(|path| (PROFILE, path)))
            .stdin(Stdio::piped())
            // Read as it comes -- a pipe nobody drains is a program that stops
            // when it has written sixty-four kilobytes, which is what happened
            // the first time this ran. Two voices: the programs on standard
            // output, both of theirs in the order they said it, to the log
            // line by line and their last lines into the error when one fails;
            // and the sandbox itself on standard error -- a notice, which is
            // a warning, or why it failed, which is the error. What dpkg says
            // is what a person working out a build wants; a person watching
            // one wants the plan going by (decision 0023).
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .or_unavailable(format_args!(
                "{} could not be started",
                self.helper.display()
            ))?;
        let listening = Said::listen(&mut child);
        let helper = child.id();
        self.running_now().insert(helper);

        let mapped = map_the_ids(&self.work, &mut child);
        // Whatever happened, the inside is waiting for a byte: a sandbox that
        // is never told to go on is a process that never ends.
        let go: &[u8] = if mapped.is_ok() { b"g" } else { b"n" };
        // Then the commands: an inside told not to go on reads none of
        // them, and is gone, which is no failure of the telling.
        let told = child.stdin.take().map(|mut pipe| {
            pipe.write_all(go)?;
            pipe.write_all(&encoded(commands))
        });
        // Ended, and not yet reaped: forgotten first, so that an id the set
        // holds is never one the kernel has given to another process.
        let ended = rustix::process::Pid::from_child(&child);
        while rustix::process::waitid(
            rustix::process::WaitId::Pid(ended),
            rustix::process::WaitIdOptions::EXITED | rustix::process::WaitIdOptions::NOWAIT,
        )
        .is_err_and(|error| error == rustix::io::Errno::INTR)
        {}
        self.running_now().remove(&helper);
        let status = child.wait().map_err(at)?;
        let heard = listening.heard();

        mapped.map_err(|error| match error {
            Error::Unavailable { why } => Error::Unavailable {
                why: format!("{why}{}{}", heard.own(), heard.programs()),
            },
            other => other,
        })?;
        if told.is_none() {
            return Err(Error::Unavailable {
                why: format!("the sandbox could not be spoken to{}", heard.own()),
            });
        }
        if status.success() {
            return Ok(());
        }

        // The inside writes the program's own status down, because an exit
        // code cannot carry both "the program failed" and "the sandbox never
        // got that far" without one of them being guessed at.
        let program = commands
            .first()
            .and_then(|command| command.first())
            .cloned()
            .unwrap_or_default();
        let inner = std::fs::read_to_string(self.work.join(STATUS)).unwrap_or_default();
        Err(why_it_failed(&inner, program, status, &heard))
    }

    /// Take away what a previous run left, whoever it belongs to.
    ///
    /// The ordinary case is nothing at all: a sandbox removes its own tree
    /// when it is finished, from inside, where it is root and can. What is
    /// left after a build that was killed halfway is a tree full of files
    /// owned by ids that only exist inside a namespace — and the only thing
    /// that can remove those is another namespace, so that is what this does.
    fn clear(&self, root: &Path) -> Result<(), Error> {
        match std::fs::remove_dir_all(root) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => {
                // Nothing to run and nothing to run it with: what this needs
                // is the namespace, not a program.
                self.enter(&[], &BTreeMap::new())?;
                std::fs::remove_dir_all(root).or_else(|error| {
                    if error.kind() == std::io::ErrorKind::NotFound {
                        return Ok(());
                    }
                    Err(Error::Io {
                        path: root.display().to_string(),
                        source: error,
                    })
                })
            }
        }
    }

    /// Run programs against the image, and make the image what they left.
    ///
    /// What comes back is what they changed -- the overlay's upper layer, the
    /// kernel's account of their work -- and the image
    /// [undergoes](Rootfs::undergo) it. A run that fails changes nothing.
    ///
    /// # Errors
    ///
    /// [`Error`], saying which of the three it was — setting the sandbox up,
    /// the program inside, or the tree on the way in or out -- and
    /// [`Error::Unready`] before anything is written out, where this process
    /// cannot map the sandbox's subordinate ids.
    pub fn run(
        &self,
        image: &mut Rootfs,
        commands: &[Vec<String>],
        environment: &BTreeMap<String, String>,
    ) -> Result<(), Error> {
        // Before the tree is written out: where the ids cannot be mapped, no
        // program runs, and the step is refused saying why and what to do.
        subordinate::ready().map_err(Error::Unready)?;
        let at = |source| Error::Io {
            path: self.work.display().to_string(),
            source,
        };

        // Until this run is through, the tree on disk is not known to be the
        // image: a run that fails part of the way has it written whole again.
        let mut kept = self
            .kept
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let since = kept.take().and_then(|mark| image.since(mark));
        let root = self.work.join(ROOT);
        let manifest = if let Some(changed) = &since {
            let staged = root.join(STAGED);
            let _ = std::fs::remove_dir_all(&staged);
            let (manifest, record) = stage(image, changed, &staged).map_err(at)?;
            std::fs::write(self.work.join(SYNC), record.encode()).map_err(at)?;
            tracing::trace!(
                "the tree on disk is brought up to date: {} paths",
                changed.len()
            );
            manifest
        } else {
            self.clear(&root)?;
            let _ = std::fs::remove_file(self.work.join(SYNC));
            materialise(image, &root.join(BASE)).map_err(at)?
        };
        std::fs::write(self.work.join(MANIFEST), manifest.encode()).map_err(at)?;
        let packages = self.packages();
        std::fs::create_dir_all(&packages).map_err(at)?;
        // The person building's alone, as the sandbox's own directory is: what
        // the build fetched for the programs is kept there, and nobody else's
        // to read or change (sandbox-security.md, R14).
        std::fs::set_permissions(
            &packages,
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .map_err(at)?;
        std::fs::create_dir_all(self.work.join(HANDED.0)).map_err(at)?;
        // What changed comes back written down -- after a large package, a
        // few hundred megabytes: through a named pipe, read while the inside
        // writes it, rather than written to the disk and read back once the
        // programs end ([measurement 0021]).
        //
        // [measurement 0021]: ../../../../docs/measurements/0021-the-tree-through-a-pipe.md
        let path = self.work.join(RESULT);
        let _ = std::fs::remove_file(&path);
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &path,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .map_err(|error| at(error.into()))?;
        // Opened before the inside starts and without waiting, so that the
        // inside's own opening finds a reader and goes on.
        let pipe = rustix::fs::open(
            &path,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map(std::fs::File::from)
        .map_err(|error| at(error.into()));
        let pipe = match pipe {
            Ok(pipe) => pipe,
            Err(error) => {
                let _ = std::fs::remove_file(&path);
                return Err(error);
            }
        };
        let ended = std::sync::atomic::AtomicBool::new(false);
        let (entered, read) = std::thread::scope(|scope| {
            let reading = scope.spawn(|| read_back(&pipe, &ended));
            let entered = self.enter(commands, environment);
            ended.store(true, std::sync::atomic::Ordering::Release);
            (
                entered,
                reading
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
            )
        });
        let _ = std::fs::remove_file(&path);
        entered?;
        let unreadable = |why: String| Error::Io {
            path: path.display().to_string(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, why),
        };
        let (gone, left) = read.map_err(|error| unreadable(said(&error)))?;
        image
            .undergo(&gone, left)
            .map_err(|error| unreadable(said(&error)))?;
        *kept = Some(image.mark());
        Ok(())
    }
}

/// What the inside hands back, as it arrives: its length, then the layer of
/// what the programs changed.
fn read_back(
    pipe: &std::fs::File,
    ended: &std::sync::atomic::AtomicBool,
) -> Result<crate::layer::Record, crate::layer::Error> {
    let mut from = std::io::BufReader::with_capacity(
        1 << 20,
        Waiting {
            pipe,
            ended,
            waits: false,
        },
    );
    let mut length = [0u8; 8];
    std::io::Read::read_exact(&mut from, &mut length).map_err(|_| {
        crate::layer::Error::Truncated {
            what: "the length of what came back",
        }
    })?;
    crate::layer::read_from(from, u64::from_le_bytes(length))
}

/// The read end of the pipe the tree comes back through.
///
/// Opened before anybody writes to it, so a read at first finds nobody there
/// -- and returns nothing at once, which is not the end. Until the inside has
/// opened it, a read waits a moment and asks again, unless the inside has
/// already ended; once it has, a read waits for what it writes, and nothing
/// means it is done.
struct Waiting<'a> {
    pipe: &'a std::fs::File,
    ended: &'a std::sync::atomic::AtomicBool,
    /// Whether reads wait for the writer now, rather than asking again.
    waits: bool,
}

impl std::io::Read for Waiting<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        loop {
            match std::io::Read::read(&mut &*self.pipe, buffer) {
                // Nobody has opened it for writing yet: the inside does as it
                // starts, a few milliseconds from now.
                Ok(0) if !self.waits && !self.ended.load(std::sync::atomic::Ordering::Acquire) => {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                // Somebody has, and has nothing yet: from here on a read waits
                // for it, however long the programs take.
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    rustix::fs::fcntl_setfl(self.pipe, rustix::fs::OFlags::empty())?;
                    self.waits = true;
                }
                answer => return answer,
            }
        }
    }
}

/// What hears one program whole: the build sandbox, and a test's stand-in
/// for it.
pub trait Hearing {
    /// Run one program and hear it whole: what it said on its standard
    /// output and error together, in the order it said it, and how it ended
    /// -- a program that exits with a failure answers as one that succeeds,
    /// since how it ended is part of its answer. For a program whose verdict
    /// is on its standard error and in its exit: `journalctl --verify`
    /// (CONTRIBUTING §15.14). What it changed is not kept: the image is as
    /// it was, so that a program that reads a file an intruder shaped
    /// cannot change what the next one runs. Its words reach it on no
    /// command line of the sandbox's own.
    ///
    /// # Errors
    ///
    /// As [`Sandbox::run`], for everything but the program's own exit, and
    /// [`Error::Io`] when what it said cannot be read.
    fn heard_whole(
        &self,
        image: &mut Rootfs,
        command: &[String],
        environment: &BTreeMap<String, String>,
    ) -> Result<Answer, Error>;
}

impl Hearing for Sandbox {
    fn heard_whole(
        &self,
        image: &mut Rootfs,
        command: &[String],
        environment: &BTreeMap<String, String>,
    ) -> Result<Answer, Error> {
        let (hearing, answer, ended) = (
            self.work.join(HEARING),
            self.work.join(ANSWER),
            self.work.join(ENDED),
        );
        for leftover in [&answer, &ended] {
            let _ = std::fs::remove_file(leftover);
        }
        // Where what went wrong beside the tree happened.
        let io = |path: &Path| {
            let path = path.display().to_string();
            move |source| Error::Io { path, source }
        };
        std::fs::write(&hearing, b"").map_err(io(&hearing))?;
        // Wiped when it goes: a command heard may carry a secret
        // (`journalctl --verify-key`).
        let commands = zeroize::Zeroizing::new(vec![command.to_vec()]);
        let ran = self.run(image, &commands, environment);
        // Taken away whichever way it went: a run after this one is heard as
        // a run is.
        let _ = std::fs::remove_file(&hearing);
        let read = |path: &Path| std::fs::read(path).map_err(io(path));
        let heard = ran.and_then(|()| {
            Ok(Answer {
                said: read(&answer)?,
                status: String::from_utf8_lossy(&read(&ended)?).trim().parse().ok(),
            })
        });
        for leftover in [&answer, &ended] {
            let _ = std::fs::remove_file(leftover);
        }
        heard
    }
}

impl Drop for Sandbox {
    /// The directory goes with the sandbox. Under the lock beside it, so that a
    /// build starting now does not find it half gone and try to clear it too;
    /// and best effort, because whatever is left is cleared by the next build
    /// once this lock is released.
    fn drop(&mut self) {
        let Some(beside) = self.work.parent() else {
            return;
        };
        // Opened, never made: a directory somebody already removed is not one
        // to bring back just to leave a lock file in it.
        let door = std::fs::OpenOptions::new()
            .write(true)
            .open(beside.join(LOCK));
        let _ = door.as_ref().map(std::fs::File::lock);
        // The tree kept from run to run belongs to ids that exist only in a
        // namespace: taken away from inside one, or it would be left for the
        // next build to clear.
        let _ = self.clear(&self.work.join(ROOT));
        let _ = std::fs::remove_dir_all(&self.work);
        let _ = self.held.unlock();
    }
}

/// A directory of its own in `beside`, and the lock that says it is taken.
fn claim(beside: &Path) -> Result<(PathBuf, std::fs::File), Error> {
    let at = |source| Error::Io {
        path: beside.display().to_string(),
        source,
    };
    // Named by the process and a count: unique among the living because the
    // process is, and a name a dead process left is simply skipped.
    let pid = std::process::id();
    let mut count = 0u32;
    let work = loop {
        let candidate = beside.join(format!("{pid}-{count}"));
        match std::fs::create_dir(&candidate) {
            Ok(()) => break candidate,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => count += 1,
            Err(error) => return Err(at(error)),
        }
    };
    // The person building's alone: the tree in it holds files of the
    // subordinate ids, set-user-ID ones among them, and another account of
    // the machine that could reach one could run it as that id.
    std::fs::set_permissions(&work, std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .map_err(at)?;
    let held = lock_file(&work.join(LOCK), &work)?;
    held.try_lock().map_err(|error| {
        at(std::io::Error::other(format!(
            "{} was locked the moment it was made: {}",
            work.display(),
            said(&error)
        )))
    })?;
    Ok((work, held))
}

/// Whether a build still holds a directory.
///
/// A directory with no lock file in it was never a live build's — the file is
/// made under the lock beside them all, together with the directory — so it
/// is not in use. One whose lock cannot be asked about is left alone: not
/// knowing is not a reason to delete somebody's tree.
fn in_use(directory: &Path) -> bool {
    let file = match std::fs::File::open(directory.join(LOCK)) {
        Ok(file) => file,
        Err(error) => return error.kind() != std::io::ErrorKind::NotFound,
    };
    match file.try_lock() {
        Ok(()) => false,
        Err(std::fs::TryLockError::WouldBlock | std::fs::TryLockError::Error(_)) => true,
    }
}

/// Say something to the build that started this sandbox, which it says as
/// what the running step is doing: on this process's standard error, a pipe
/// that build reads, not a person. The one line atomos writes around
/// `atomos-output` (§6b).
///
/// One line, whatever it holds: a notice may carry what a program chose --
/// a path, its environment -- and a line break in that would start a line of
/// the program's choosing, read as another notice or as why the sandbox
/// failed. Every control character is written escaped.
fn notice(text: &str) {
    use std::io::Write as _;
    let text = one_line(text);
    let _ = writeln!(std::io::stderr(), "{NOTICE}{text}");
}

/// A text with its control characters escaped, as Rust writes them: `\n`.
fn one_line(text: &str) -> String {
    text.chars()
        .map(|character| {
            if character.is_control() {
                character.escape_default().to_string()
            } else {
                character.to_string()
            }
        })
        .collect()
}

/// A file to lock, made if it is not there.
fn lock_file(path: &Path, directory: &Path) -> Result<std::fs::File, Error> {
    std::fs::create_dir_all(directory)
        .and_then(|()| {
            std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(path)
        })
        .map_err(|source| Error::Io {
            path: path.display().to_string(),
            source,
        })
}

/// Wait for the sandbox to have a namespace, and give it its ids.
///
/// The half of the setup only a process outside the namespace can do, which is
/// the whole reason there are two of them.
fn map_the_ids(work: &Path, child: &mut std::process::Child) -> Result<(), Error> {
    // A file rather than a pipe, because the pipes are what the sandbox and
    // its programs say, and a channel that shares a pipe with a program that
    // prints is a channel that deadlocks when the program prints enough.
    let ready = work.join(READY);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !ready.exists() {
        if let Ok(Some(status)) = child.try_wait() {
            return Err(Error::Unavailable {
                why: format!(
                    "the sandbox stopped before it had a namespace of its own ({status}): {}",
                    refusing_namespaces()
                ),
            });
        }
        if std::time::Instant::now() > deadline {
            return Err(Error::Unavailable {
                why: "the sandbox never said it had a namespace of its own".to_owned(),
            });
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }

    // §15's fourth exception: these two, at the path the distribution
    // installs them, while the sandbox is set up, and nothing else. Each holds
    // the range to /etc/subuid or /etc/subgid itself, and leaves the
    // namespace able to set its groups, since what it maps is a range given
    // to this user.
    let ranges = subordinate::ready().map_err(Error::Unready)?;
    let pid = child.id().to_string();
    for (program, range) in [
        (subordinate::NEWUIDMAP, ranges.uid()),
        (subordinate::NEWGIDMAP, ranges.gid()),
    ] {
        let mapped = Command::new(program)
            .arg(&pid)
            .args(range.arguments())
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .or_unavailable(format_args!("{program} could not be started"))?;
        if !mapped.status.success() {
            return Err(Error::Unavailable {
                why: format!(
                    "{program} would not map this user's subordinate ids ({}): {}. It maps only \
                     a range /etc/subuid and /etc/subgid give this user, and none another \
                     user's range covers",
                    mapped.status,
                    one_line(String::from_utf8_lossy(&mapped.stderr).trim())
                ),
            });
        }
    }
    Ok(())
}

/// The inside of the sandbox: everything between `unshare` and the result.
///
/// Called by the helper — this binary under another name — once it sees the
/// sentinel, four times: once to make the namespaces and wait for its ids;
/// once more, started by that first call, as the first process of the PID
/// namespace it made, which keeps the tree; once more, started by that, to
/// make the programs a PID namespace of their own; and once more, as the
/// first process of that, which runs them. The last three are told apart by
/// one, two and three marks (`;;`), and nothing else is on their command
/// lines: the commands come on each one's standard input.
///
/// # Errors
///
/// [`Error`], which the helper turns into an exit status and a message.
pub fn inside(work: &Path, arguments: &[String]) -> Result<(), Error> {
    if arguments.iter().any(|argument| argument != MARK) || arguments.len() > 3 {
        return Err(Error::Unavailable {
            why: "the sandbox takes its commands on its standard input, and nothing but its \
                  marks on its command line"
                .to_owned(),
        });
    }
    match arguments.len() {
        3 => runner(work, &decoded(&handed(std::io::stdin())?)?),
        2 => launch(work, &handed(std::io::stdin())?, 3),
        1 => first_process(work, &handed(std::io::stdin())?),
        _ => namespaces(work),
    }
}

/// Make the namespaces, wait for the ids, and start the first process of the
/// PID namespace — which is the one that runs anything.
fn namespaces(work: &Path) -> Result<(), Error> {
    let at = |source| Error::Io {
        path: work.display().to_string(),
        source,
    };

    // A user namespace, and a mount table of our own so that what is mounted
    // for the programs is unmounted by the kernel when they end, whatever
    // happens in between. A name of our own: a maintainer script that asks
    // the machine for its name -- postfix writing its mail name, say -- would
    // otherwise write the build machine's into the image. And processes of
    // their own: with the build machine's in sight, a script could read any
    // of them, the build included, and reach the machine's whole filesystem
    // through it -- the sandbox would be a directory, not a boundary (§15.5).
    // `unshare` is deprecated in favour of an unsafe spelling, and the
    // unsoundness it is about is `UnshareFlags::FILES`: unsharing the
    // descriptor table can leave one thread holding a descriptor another
    // cannot use. None of the flags here is that one (decision 0011).
    #[expect(
        deprecated,
        reason = "only FILES is unsound, and this unshares none of it"
    )]
    rustix::thread::unshare(
        rustix::thread::UnshareFlags::NEWUSER
            | rustix::thread::UnshareFlags::NEWNS
            | rustix::thread::UnshareFlags::NEWUTS
            | rustix::thread::UnshareFlags::NEWPID
            | rustix::thread::UnshareFlags::NEWIPC
            // And a network of their own with nothing in it (§15.5): the
            // build fetches what the programs install from, before they run,
            // and they reach nothing -- not the mirror, not the build machine.
            | rustix::thread::UnshareFlags::NEWNET,
    )
    .map_err(|error| Error::Unavailable {
        why: format!(
            "this process cannot have a namespace of its own: {}: {}",
            said(&error),
            refusing_namespaces()
        ),
    })?;

    // Now the build can give this process its ids, and the file says so. It
    // is a file rather than a byte on the pipe because the pipe belongs to
    // whatever runs in here, and that prints.
    std::fs::write(work.join(READY), b"u").map_err(at)?;
    let mut go = [0u8; 1];
    std::io::stdin().read_exact(&mut go).map_err(at)?;
    if go[0] != b'g' {
        return Err(Error::Unavailable {
            why: "the build could not give this sandbox its ids".to_owned(),
        });
    }
    let commands = handed(std::io::stdin())?;
    // None of the build machine's supplementary groups: ids the namespace
    // does not map, which every program would otherwise hold -- and with them
    // whatever they open on the machine -- without the image saying so.
    rustix::thread::set_thread_groups(&[])
        .or_unavailable("this sandbox could not leave the build's groups")?;

    // A PID namespace is for the children of the process that made it, not
    // for that process itself: so the programs run under a process of their
    // own, which is the first in it -- and when it ends, so does everything
    // a script left running.
    let failed = |error: std::io::Error| {
        unavailable("the sandbox could not start its first process", &error)
    };
    let helper = std::env::current_exe().map_err(failed)?;
    let sentinel = std::env::args_os().nth(1).ok_or_else(|| {
        failed(std::io::Error::other(
            "this process was not started as the sandbox",
        ))
    })?;
    let status = handed_on(
        Command::new(helper).arg(sentinel).arg(work).arg(MARK),
        &commands,
    )
    .map_err(failed)?;
    if status.success() {
        Ok(())
    } else {
        Err(Error::FirstProcess {
            status: status.to_string(),
        })
    }
}

/// The first process of the sandbox's PID namespace, which keeps the tree:
/// brings it up to date, lays it under the programs, starts them, and reads
/// back what they changed.
///
/// It never becomes the tree's root itself. The programs do, in a process of
/// their own; this one stays where the tree is a directory, so that it can
/// read the upper layer and fold it in once they are gone.
fn first_process(work: &Path, commands: &[u8]) -> Result<(), Error> {
    let at = |source| Error::Io {
        path: work.display().to_string(),
        source,
    };

    // With nothing to run, this is a sandbox that exists to take away what a
    // previous one left: files owned by ids that only exist in here, which
    // nothing outside can remove. It is the whole of the job -- on every core,
    // because a tree is tens of thousands of names, and here rather than in
    // the process above, which made a PID namespace and can start no thread.
    if decoded(commands)?.is_empty() {
        let root = work.join(ROOT);
        return match empty(&root).and_then(|()| std::fs::remove_dir(&root)) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(at(error)),
            _ => Ok(()),
        };
    }

    // Debian's own umask, not the builder's: what a maintainer script makes
    // -- debconf's working directory, a directory a package's script creates
    // -- and the mount points made here took the mode of whatever shell the
    // build was started from, and an image built under 022 differed from one
    // built under 002. A process's umask is not in its environment, so fixing
    // the environment had not fixed it.
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));

    let root = work.join(ROOT);
    let base = root.join(BASE);
    let manifest =
        Manifest::decode(&std::fs::read(work.join(MANIFEST)).map_err(at)?).map_err(at)?;
    match std::fs::read(work.join(SYNC)) {
        Ok(record) => sync(
            &base,
            &root.join(STAGED),
            &manifest,
            &Staged::decode(&record).map_err(at)?,
        )
        .map_err(at)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            take_ownership(&base, &manifest).map_err(at)?;
        }
        Err(error) => return Err(at(error)),
    }
    // The layer below, as it is before the programs run: theirs is the one
    // above, and this one is asked again once they are done (M15.6).
    let below = Fingerprint::of(&base).map_err(at)?;
    std::thread::sleep(Fingerprint::SETTLE);

    let result = std::fs::File::create(work.join(RESULT)).map_err(at)?;
    let (merged, mounted) = mount_the_system(work, &root)?;

    let ran = run_the_programs(work, commands);
    #[cfg(coverage)]
    coverage::copied_out(&merged.join("dev"));

    // Whether the programs succeeded or not: anything a program made in the
    // packages handed to it belongs to an id of the range, which on the host
    // the person building cannot remove files as. Handed back to root in
    // here -- who is that person out there -- the directory stays theirs.
    // Then it is taken away, so no image has any of it.
    //
    // An unmount that fails is not ignored, unlike the others: what the
    // programs changed is read back and folded into the tree, and through a
    // bind that is still there it would be the build's packages.
    //
    // Handed back where it is, not where it was bound: a program in the tree
    // can take the bind away and leave a link to anywhere in its place, and
    // this process does not stand in the tree, where the link would lead out.
    for (place, source) in &mounted.cached {
        give_back(source);
        rustix::mount::unmount(
            merged.join(place),
            rustix::mount::UnmountFlags::DETACH | rustix::mount::UnmountFlags::NOFOLLOW,
        )
        .map_err(|error| Error::Unavailable {
            why: format!(
                "the packages could not be taken out of the tree at /{place}: {}. Nothing \
                 was read back, so nothing of it is in the image",
                said(&error)
            ),
        })?;
    }
    take_away_what_was_made(&merged, &mounted.made)?;
    take_the_system_away(&merged)?;
    rustix::mount::unmount(&merged, rustix::mount::UnmountFlags::DETACH)
        .or_unavailable("the overlay could not be taken down")?;

    // Whether they succeeded or not: a run that reached the layer below
    // reached past what the sandbox gives it, and nothing of it is kept. The
    // tree is laid out anew at the next run, which a failed one always is.
    if let Some(difference) = below.first_difference(&Fingerprint::of(&base).map_err(at)?) {
        let _ = discard(&root);
        // Said where the build reads how the run ended, since this process
        // is not the build's and an error of its own reaches it only as text.
        let _ = std::fs::write(
            work.join(STATUS),
            format!("{LOWER_LAYER_CHANGED}\t{difference}"),
        );
        return Err(Error::LowerLayerChanged { difference });
    }

    // Programs that failed leave nothing to read back: what they changed goes,
    // and the tree is as it was.
    let upper = root.join(UPPER);
    if let Err(failed) = ran {
        let _ = discard(&root);
        return Err(failed);
    }
    // A program heard rather than run ([`Hearing::heard_whole`]) changes
    // nothing: what it wrote is not read back, and the tree stays the image
    // as it was -- what a program that reads a file an intruder shaped
    // writes is never what the next program runs.
    if work.join(HEARING).exists() {
        written_back(&result, &Rootfs::new(), &BTreeSet::new()).map_err(at)?;
        drop(result);
        return discard(&root).map_err(at);
    }
    let changes = read_upper(&upper, &base).map_err(at)?;

    // No module wrote any of it: it is what the packages left.
    let mut paths: BTreeSet<String> = changes.kept.entries().keys().cloned().collect();
    paths.extend(changes.gone.iter().cloned());
    written_back(&result, &changes.kept, &paths).map_err(at)?;
    drop(result);

    // And the tree becomes what the programs saw, for the next run.
    fold(&base, &upper, &changes).map_err(at)?;
    discard(&root).map_err(at)
}

/// What the programs changed, `paths` of `kept`, written to `result` as it
/// is encoded, so that it is not held a second time written down; its
/// length first, because what reads it is a pipe, which has no length.
fn written_back(
    result: &std::fs::File,
    kept: &Rootfs,
    paths: &BTreeSet<String>,
) -> std::io::Result<()> {
    let length = crate::layer::encoded_len(kept, paths) as u64;
    (&*result).write_all(&length.to_le_bytes())?;
    crate::layer::write(result, kept, paths, &BTreeSet::new())
}

/// Take away a run's upper layer and overlayfs's own directory, leaving the
/// tree.
fn discard(root: &Path) -> std::io::Result<()> {
    for layer in [UPPER, OVERLAY] {
        match std::fs::remove_dir_all(root.join(layer)) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
    }
    Ok(())
}

/// Start the programs' own process and wait for it.
///
/// The first of a PID namespace of its own: when it ends, the kernel ends
/// everything a maintainer script left running in it, and waits for that
/// before it is gone -- so nothing writes to the upper layer while it is read
/// back. Made by a process in between, because a process that has made one
/// for its children can no longer start threads, and this one reads the upper
/// layer back on every core.
fn run_the_programs(work: &Path, commands: &[u8]) -> Result<(), Error> {
    launch(work, commands, 2)
}

/// Start this binary again as the part of the sandbox `marks` names, with the
/// programs' `commands` on its standard input, and wait for it: the process in between, which makes
/// the programs' PID namespace first, or the programs' own process.
fn launch(work: &Path, commands: &[u8], marks: usize) -> Result<(), Error> {
    let failed = |error: std::io::Error| {
        unavailable("the sandbox could not start the programs' process", &error)
    };
    if marks == 3 {
        #[expect(
            deprecated,
            reason = "only FILES is unsound, and this unshares none of it"
        )]
        rustix::thread::unshare(rustix::thread::UnshareFlags::NEWPID)
            .map_err(|error| failed(error.into()))?;
    }
    let helper = std::env::current_exe().map_err(failed)?;
    let sentinel = std::env::args_os().nth(1).ok_or_else(|| {
        failed(std::io::Error::other(
            "this process was not started as the sandbox",
        ))
    })?;
    let mut command = Command::new(helper);
    command
        .arg(sentinel)
        .arg(work)
        .args(std::iter::repeat_n(MARK, marks));
    if marks == 3 {
        command.env_remove(PROFILE);
        // Where an instrumented build's programs' process writes its record
        // instead: where it stands, in the sandbox's own `/dev`, into the
        // directory of the record bound there.
        #[cfg(coverage)]
        command.envs(coverage::as_the_runner_writes_it().map(|path| (PROFILE, path)));
    }
    let status = handed_on(&mut command, commands).map_err(failed)?;
    if status.success() {
        Ok(())
    } else {
        Err(Error::Programs {
            status: status.to_string(),
        })
    }
}

/// The programs' own process: `/proc` for its namespace, the overlay as the
/// root, the machine named, and the programs in order.
fn runner(work: &Path, commands: &[Vec<String>]) -> Result<(), Error> {
    let at = |source| Error::Io {
        path: work.display().to_string(),
        source,
    };
    // Opened before the overlay becomes the root, because afterwards there is
    // no way back out to where the build is looking for it.
    let mut status_file = std::fs::File::create(work.join(STATUS)).map_err(at)?;
    // And where the one program's standard output goes when it is asked
    // rather than run -- and its standard error and how it ended, when it is
    // heard whole: beside the tree, read by the build.
    let hearing = work.join(HEARING).exists();
    let answer = if hearing || work.join(ASKING).exists() {
        Some(std::fs::File::create(work.join(ANSWER)).map_err(at)?)
    } else {
        None
    };
    let mut ended = if hearing {
        Some(std::fs::File::create(work.join(ENDED)).map_err(at)?)
    } else {
        None
    };
    // A session of its own, with no terminal: the one the build was started
    // from would otherwise be every program's `/dev/tty`, to write to and read
    // a person's keys from.
    rustix::process::setsid()
        .or_unavailable("the programs' process could not leave the build's terminal")?;

    // A mount table of its own, so that what it mounts and the root it
    // changes are its own, and the first process's stay as they were.
    #[expect(
        deprecated,
        reason = "only FILES is unsound, and this unshares none of it"
    )]
    rustix::thread::unshare(rustix::thread::UnshareFlags::NEWNS)
        .or_unavailable("the programs' process could not have mounts of its own")?;
    let merged = work.join(ROOT).join(MERGED);
    // Its own processes, and none of the machine's -- nor the first process,
    // which stands outside the tree.
    let proc = place(&merged, "proc")?;
    rustix::mount::mount(
        "proc",
        &proc,
        "proc",
        rustix::mount::MountFlags::NOSUID
            | rustix::mount::MountFlags::NODEV
            | rustix::mount::MountFlags::NOEXEC,
        None,
    )
    .or_unavailable("/proc could not be mounted in the tree")?;
    become_the_root(&merged)?;
    name_the_machine()?;
    // Standing in the sandbox's own `/dev` rather than in the tree: whatever
    // this process writes where it stands as it ends -- an instrumented
    // build's record of what ran -- is not the image's. The programs start in
    // the root, as they always did.
    std::env::set_current_dir("/dev").map_err(|source| Error::Io {
        path: "/dev".to_owned(),
        source,
    })?;
    // After the namespaces, the mounts, the root and the name, which take
    // what is withheld from here on.
    withhold_from_the_programs(Path::new(USER_NAMESPACES))?;
    // Under the profile atomos ships, what it runs is not atomos: the
    // programs run under the profile without `userns`, `mount` or the
    // capabilities that reach the kernel's own code (sandbox-security.md, R5).
    confine_the_programs(
        Path::new("/proc/thread-self/attr/apparmor/current"),
        Path::new("/proc/thread-self/attr/apparmor/exec"),
    )?;
    run_in_order(
        commands,
        &mut status_file,
        (answer.as_ref(), ended.as_mut()),
    )
}

/// How many user namespaces may be made in the sandbox's, as its own `/proc`
/// says it: a limit of the namespace's own, which its root may lower, and
/// raise again only with `CAP_SYS_RESOURCE` (`user_namespaces(7)`).
const USER_NAMESPACES: &str = "/proc/sys/user/max_user_namespaces";

/// The capabilities the namespace's root holds that no maintainer script
/// needs, and that reach kernel code an unprivileged program cannot: over the
/// sandbox's own mounts and namespaces (`CAP_SYS_ADMIN`), its empty network,
/// the kernel's modules, raw devices, the clock, a reboot, BPF and
/// performance counters, a security module's policy -- the set the `AppArmor`
/// profile `atomos-sandboxed` denies too -- and `CAP_SYS_RESOURCE`, which
/// would raise the limit [`USER_NAMESPACES`] sets.
const WITHHELD: rustix::thread::CapabilitySet = rustix::thread::CapabilitySet::SYS_ADMIN
    .union(rustix::thread::CapabilitySet::NET_ADMIN)
    .union(rustix::thread::CapabilitySet::NET_RAW)
    .union(rustix::thread::CapabilitySet::SYS_MODULE)
    .union(rustix::thread::CapabilitySet::SYS_RAWIO)
    .union(rustix::thread::CapabilitySet::SYS_TIME)
    .union(rustix::thread::CapabilitySet::SYS_BOOT)
    .union(rustix::thread::CapabilitySet::BPF)
    .union(rustix::thread::CapabilitySet::PERFMON)
    .union(rustix::thread::CapabilitySet::MAC_ADMIN)
    .union(rustix::thread::CapabilitySet::MAC_OVERRIDE)
    .union(rustix::thread::CapabilitySet::SYS_RESOURCE);

/// What the namespace's root could do and the programs may not, taken away
/// for good before the first of them starts (sandbox-security.md, R6), each
/// by the kernel:
///
/// - **another user namespace**, which takes no capability and in which a
///   program would be root again: its namespace's limit, at `limit`, is 0;
/// - **the capabilities [`WITHHELD`]**: out of the bounding set, so no
///   program regains one, by `execve` or otherwise -- mounting and every
///   other kind of namespace among them -- and out of this process's own
///   sets, so that a program which attaches to the process that starts it,
///   as root of the namespace may, finds none of them there to borrow;
/// - **privilege gained by running a file**: `no_new_privs`, so a program
///   that became an account of the image becomes nobody else by a
///   set-user-ID or set-group-ID file or file capabilities.
fn withhold_from_the_programs(limit: &Path) -> Result<(), Error> {
    let namespaces = || std::fs::write(limit, b"0");
    let capabilities = || {
        WITHHELD.iter().try_for_each(|capability| {
            rustix::thread::remove_capability_from_bounding_set(capability)
                .map_err(std::io::Error::from)
        })
    };
    let own = || {
        let held = rustix::thread::capabilities(None)?;
        rustix::thread::set_capabilities(
            None,
            rustix::thread::CapabilitySets {
                effective: held.effective.difference(WITHHELD),
                permitted: held.permitted.difference(WITHHELD),
                inheritable: held.inheritable.difference(WITHHELD),
            },
        )
        .map_err(std::io::Error::from)
    };
    let privileges = || rustix::thread::set_no_new_privs(true).map_err(std::io::Error::from);
    let steps: [(&str, &dyn Fn() -> std::io::Result<()>); 4] = [
        ("making another user namespace", &namespaces),
        ("the capabilities the namespace's root has", &capabilities),
        ("the capabilities of the process that starts them", &own),
        ("gaining privileges by running a file", &privileges),
    ];
    for (what, step) in steps {
        step().or_unavailable(format_args!("the programs could not be kept from {what}"))?;
    }
    Ok(())
}

/// Make the tree the root, with the build machine's root gone rather than
/// merely out of sight.
///
/// Not `chroot`: a process that is root in its namespace can climb out of a
/// `chroot` by making a second one below where it stands. After `pivot_root`
/// and the old root detached, there is nothing above the tree to climb to.
fn become_the_root(root: &Path) -> Result<(), Error> {
    let failed = |what: &str, error: rustix::io::Errno| {
        unavailable(
            format_args!("the tree could not become the root: {what}"),
            &error,
        )
    };
    std::env::set_current_dir(root).map_err(|source| Error::Io {
        path: root.display().to_string(),
        source,
    })?;
    // The old root goes where the new one is, and is detached from there at
    // once: no directory of the image's is borrowed to hold it.
    rustix::process::pivot_root(".", ".").map_err(|error| failed("pivot_root", error))?;
    rustix::mount::unmount(".", rustix::mount::UnmountFlags::DETACH)
        .map_err(|error| failed("letting the old root go", error))?;
    std::env::set_current_dir("/").map_err(|source| Error::Io {
        path: "/".to_owned(),
        source,
    })
}

/// Name the machine as the image names it, when it does: what is being
/// installed is being installed onto that machine (§13).
///
/// Read once the tree is the root, so that an `/etc/hostname` that is a link
/// leads somewhere in the image rather than somewhere on the build machine.
fn name_the_machine() -> Result<(), Error> {
    let name = std::fs::read_to_string("/etc/hostname")
        .ok()
        .and_then(|written| written.split_whitespace().next().map(str::to_owned))
        .unwrap_or_else(|| "localhost".to_owned());
    rustix::system::sethostname(name.as_bytes()).or_unavailable(format_args!(
        "this sandbox could not name its machine {name:?}"
    ))
}

/// Take what [`mount_the_system`] put in the tree back out, before the
/// overlay is taken down, so that what comes back is the image and not the
/// machine it was built on.
///
/// Not ignored when one fails, like the package cache: the overlay is taken
/// down with everything mounted in it, and what is read back then would be
/// read through a bind of the build machine's.
fn take_the_system_away(merged: &Path) -> Result<(), Error> {
    for place in MOUNTS {
        rustix::mount::unmount(
            merged.join(place),
            rustix::mount::UnmountFlags::DETACH | rustix::mount::UnmountFlags::NOFOLLOW,
        )
        .map_err(|error| Error::Unavailable {
            why: format!(
                "/{place} could not be taken out of the tree: {}. Nothing was read \
                     back",
                said(&error)
            ),
        })?;
    }
    Ok(())
}

/// Run the programs in order; the first one that fails is the answer.
///
/// An index that could not be updated is not a reason to try to install from
/// it. The status goes into a file opened before the root was changed: the build's own
/// directory is not reachable from in here, and this is the one thing the
/// build cannot work out for itself.
///
/// A program heard whole -- `ended`, where its exit is written -- says its
/// standard error into the answer as well, and its exit, whatever it is, is
/// its answer rather than a failure.
fn run_in_order(
    commands: &[Vec<String>],
    status_file: &mut std::fs::File,
    (answer, mut ended): (Option<&std::fs::File>, Option<&mut std::fs::File>),
) -> Result<(), Error> {
    // Where what went wrong on the way to a program happened.
    let io = |path: &'static str| {
        move |source| Error::Io {
            path: path.to_owned(),
            source,
        }
    };
    let into_the_answer = |answer: &std::fs::File| {
        answer
            .try_clone()
            .map(Stdio::from)
            .map_err(io("the answer"))
    };
    for command in commands {
        // A program's standard error goes where its standard output does,
        // which the build reads as what the programs said, in the order they
        // said it; this process's own standard error is its own (`Said`).
        let errors = match (answer, ended.is_some()) {
            (Some(answer), true) => into_the_answer(answer)?,
            _ => Stdio::from(
                std::io::stdout()
                    .as_fd()
                    .try_clone_to_owned()
                    .map_err(io("standard output"))?,
            ),
        };
        let output = match answer {
            Some(answer) => into_the_answer(answer)?,
            None => Stdio::inherit(),
        };
        let status = Command::new(&command[0])
            .args(&command[1..])
            // An instrumented build's record is this process's, not theirs.
            .env_remove(PROFILE)
            .current_dir("/")
            .stdout(output)
            // Nothing in here has anything to read: a maintainer script that
            // asks a question gets an answer immediately rather than waiting
            // for one that is never coming.
            .stdin(Stdio::null())
            .stderr(errors)
            .status()
            .map_err(|error| {
                // Written down like a status, so that the build says the
                // program could not be started rather than that the sandbox
                // never got as far as trying.
                let status = format!("could not be started: {}", said(&error));
                let _ = status_file.write_all(format!("{} {status}", command[0]).as_bytes());
                Error::Refused {
                    program: command[0].clone(),
                    status,
                }
            })?;
        if let Some(ended) = ended.as_deref_mut() {
            // Its exit code, or how a signal ended it, which reads as no
            // code.
            let said = status
                .code()
                .map_or_else(|| format!("{status}"), |code| code.to_string());
            ended
                .write_all(said.as_bytes())
                .map_err(io("how the program ended"))?;
            continue;
        }
        if !status.success() {
            let _ = status_file.write_all(
                format!("{} {}", command.join(" "), status)
                    .trim()
                    .as_bytes(),
            );
            return Err(Error::Refused {
                program: command[0].clone(),
                status: status.to_string(),
            });
        }
    }
    // Said, so that a failure after this point is not taken for one before it.
    let _ = status_file.write_all(RAN.as_bytes());
    Ok(())
}

/// What the inside writes down when every program succeeded.
const RAN: &str = "ran";

/// What the first process writes down, before the difference it found, when
/// the layer below the programs changed while they ran: over whatever the
/// programs' process wrote, since nothing of the run is kept either way.
const LOWER_LAYER_CHANGED: &str = "lower-layer-changed";

/// Why a run that failed failed, from what the inside wrote down
/// ([`STATUS`]): the program, how the helper ended, and what it said.
fn why_it_failed(
    inner: &str,
    program: String,
    status: std::process::ExitStatus,
    heard: &Heard,
) -> Error {
    if let Some((LOWER_LAYER_CHANGED, difference)) = inner.trim().split_once('\t') {
        return Error::LowerLayerChanged {
            difference: difference.to_owned(),
        };
    }
    match inner.trim() {
        // Empty means the inside never got as far as running anything: the
        // file is made before the root is changed and written after the
        // programs end, whichever way they end.
        "" => Error::Unavailable {
            why: format!(
                "the sandbox stopped before it ran {program} ({status}){}{}",
                heard.own(),
                heard.programs()
            ),
        },
        RAN => Error::Unavailable {
            why: format!(
                "{program} and everything after it ran, and the sandbox failed afterwards, \
                 handing the tree back ({status}){}{}",
                heard.own(),
                heard.programs()
            ),
        },
        // What the sandbox said of it is this status again.
        written => Error::Refused {
            program,
            status: format!("{written}{}", heard.programs()),
        },
    }
}

/// Bind this build's own packages over the tree, [`HANDED`].
///
/// Answers where it is in the tree, so that it can be handed back and taken
/// away again, and the mount points that had to be made for it, which go too.
fn bind_the_package_cache(work: &Path, root: &Path) -> Result<(Vec<Bound>, Vec<String>), Error> {
    let mut made = Vec::new();
    let (handed, inside) = HANDED;
    let source = work.join(handed);
    let target = place_making(root, inside, &mut made)?;
    rustix::mount::mount_bind(&source, &target).or_unavailable(format_args!(
        "the packages {} could not be bound into the tree",
        source.display()
    ))?;
    Ok((vec![(inside.to_owned(), source)], made))
}

/// Where the package cache is bound in the tree, and what is bound there.
type Bound = (String, PathBuf);

/// Take away the mount points the sandbox made, once nothing is mounted on
/// them: deepest first, in the order they were made, so that whether a cache
/// was bound shows nowhere in the image (Q-103).
///
/// One that a program put something in -- a directory made for the mount whose
/// parent a program then wrote beside -- is the programs' work, and stays.
fn take_away_what_was_made(merged: &Path, made: &[String]) -> Result<(), Error> {
    for place in made.iter().rev() {
        let (parent, name) = parent_in_the_tree(merged, place)?;
        match rustix::fs::unlinkat(&parent, name, rustix::fs::AtFlags::REMOVEDIR) {
            Ok(()) | Err(rustix::io::Errno::NOTEMPTY | rustix::io::Errno::EXIST) => {}
            Err(error) => {
                return Err(Error::Io {
                    path: merged.join(place).display().to_string(),
                    source: error.into(),
                });
            }
        }
    }
    Ok(())
}

/// The directory a path in the tree is in, opened with every link on the way
/// resolved inside the tree, and the path's last part.
///
/// This process does not stand in the tree: a path through it resolved the
/// ordinary way would follow a link a program left there to wherever it
/// pointed on the build machine.
fn parent_in_the_tree<'a>(
    merged: &Path,
    place: &'a str,
) -> Result<(std::os::fd::OwnedFd, &'a str), Error> {
    let (parent, name) = place.rsplit_once('/').unwrap_or(("", place));
    let io = |source: rustix::io::Errno| Error::Io {
        path: merged.join(place).display().to_string(),
        source: source.into(),
    };
    let root = rustix::fs::open(
        merged,
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(io)?;
    let opened = rustix::fs::openat2(
        &root,
        if parent.is_empty() { "." } else { parent },
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
        rustix::fs::ResolveFlags::IN_ROOT | rustix::fs::ResolveFlags::NO_MAGICLINKS,
    )
    .map_err(io)?;
    Ok((opened, name))
}

/// Give everything under a directory back to root, which is the person
/// building on the host.
///
/// Best effort: a file that cannot be handed back is in a directory of this
/// build's own, which goes with it.
fn give_back(directory: &Path) {
    let _ = std::os::unix::fs::lchown(directory, Some(0), Some(0));
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            give_back(&path);
        } else {
            let _ = std::os::unix::fs::lchown(&path, Some(0), Some(0));
        }
    }
}

/// What [`mount_the_system`] put in the tree that has to come out again.
struct Mounted {
    /// Where the package cache is bound, in the tree, and what is bound there.
    cached: Vec<Bound>,
    /// The mount points made for it, in the order they were made.
    made: Vec<String>,
}

/// The overlay the programs run on, and what they need that is not part of
/// the image, mounted into it before it becomes their root: answers where it
/// is.
///
/// The tree kept on disk is the lower layer, read-only; a fresh, empty upper
/// layer takes everything the programs change (Q-117). Every place something
/// is mounted on is found through [`place`], a part at a time: the tree is the
/// image's, and a link in it -- `var/cache/atomos` pointing at a directory of the
/// build machine's, say -- would put a mount, or a new directory, wherever it
/// pointed.
fn mount_the_system(work: &Path, root: &Path) -> Result<(PathBuf, Mounted), Error> {
    let failed = |what: String| {
        move |error: rustix::io::Errno| Error::Unavailable {
            why: format!("{what}: {}{}", said(&error), denied(error)),
        }
    };
    // Nothing mounted from here on reaches back out to the build machine's
    // mount table.
    rustix::mount::mount_change(
        "/",
        rustix::mount::MountPropagationFlags::PRIVATE | rustix::mount::MountPropagationFlags::REC,
    )
    .map_err(failed(
        "the sandbox's mounts could not be made its own".to_owned(),
    ))?;
    let root = lay_the_overlay(root)?;
    let root = root.as_path();

    // Recursive, because /sys has filesystems mounted inside it and half of
    // one is worse than none; read-only, because a package has nothing to
    // tell the build machine's kernel -- all the way down, the cgroups the
    // build runs in among them, which a script could otherwise freeze.
    let sys = place(root, "sys")?;
    rustix::mount::mount_bind_recursive("/sys", &sys)
        .map_err(failed("/sys could not be bound into the tree".to_owned()))?;
    read_only_all_the_way_down(&sys)?;

    let dev = place(root, "dev")?;
    a_dev_of_its_own(&dev)?;
    #[cfg(coverage)]
    coverage::mounted_in(&dev)?;

    let (cached, made) = bind_the_package_cache(work, root)?;
    Ok((root.to_path_buf(), Mounted { cached, made }))
}

/// Make every mount at or below a place read-only: a recursive bind is
/// recursive, and a remount of its top is not.
///
/// Each with the flags it carries, as the mount table says them: in a user
/// namespace they are locked, and a remount that leaves one out is refused.
fn read_only_all_the_way_down(place: &Path) -> Result<(), Error> {
    let place =
        std::fs::canonicalize(place).or_unavailable("/sys in the tree could not be found again")?;
    let table = atomos_mounts::table().or_unavailable("the mount table could not be read")?;
    for mount in table.iter().filter(|mount| mount.point.starts_with(&place)) {
        let mut flags = rustix::mount::MountFlags::BIND | rustix::mount::MountFlags::RDONLY;
        for option in &mount.options {
            flags |= match option.as_str() {
                "nosuid" => rustix::mount::MountFlags::NOSUID,
                "nodev" => rustix::mount::MountFlags::NODEV,
                "noexec" => rustix::mount::MountFlags::NOEXEC,
                "noatime" => rustix::mount::MountFlags::NOATIME,
                "nodiratime" => rustix::mount::MountFlags::NODIRATIME,
                "relatime" => rustix::mount::MountFlags::RELATIME,
                "strictatime" => rustix::mount::MountFlags::STRICTATIME,
                _ => rustix::mount::MountFlags::empty(),
            };
        }
        rustix::mount::mount_remount(&mount.point, flags, "").or_unavailable(format_args!(
            "{} could not be made read-only in the tree",
            mount.point.display()
        ))?;
    }
    Ok(())
}

/// Lay the tree kept on disk under a fresh upper layer, and answer where the
/// two are seen as one.
///
/// Mounted with the layers named relative to where they are, so that no path
/// of the build machine's -- a home directory with a comma or a colon in it --
/// is read as overlayfs's own punctuation. And `volatile`: taken down, an
/// overlay otherwise syncs the whole filesystem its upper layer is on -- up to
/// half a second after a kernel's modules were unpacked, measured -- for a
/// layer read back through the page cache moments later and folded into a tree
/// that is a build's scratch copy, cleared after a crash like everything here
/// ([measurement 0030]).
///
/// What the upper layer is read back as is whiteouts, opaque directories and
/// what was copied up, and nothing else: so no index, which would keep a file's
/// other names pointing at its copy, no redirects, which would record a
/// directory renamed rather than copied, and no metadata-only copies -- said in
/// so many words rather than left to how the kernel was configured.
///
/// [measurement 0030]: ../../../../docs/measurements/0030-the-tree-kept-from-run-to-run.md
fn lay_the_overlay(root: &Path) -> Result<PathBuf, Error> {
    let io = |path: PathBuf| {
        move |source| Error::Io {
            path: path.display().to_string(),
            source,
        }
    };
    for layer in [UPPER, OVERLAY, MERGED] {
        let path = root.join(layer);
        match std::fs::remove_dir_all(&path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(io(path)(error));
            }
            _ => {}
        }
        std::fs::create_dir(&path).map_err(io(path))?;
    }
    std::env::set_current_dir(root).map_err(io(root.to_path_buf()))?;
    rustix::mount::mount(
        "overlay",
        MERGED,
        "overlay",
        rustix::mount::MountFlags::empty(),
        c"lowerdir=base,upperdir=upper,workdir=overlay,userxattr,volatile,index=off,\
           redirect_dir=nofollow,metacopy=off",
    )
    .map_err(|error| Error::Unavailable {
        why: format!(
            "the tree could not be laid under the programs as an overlay: {}. A user \
             namespace mounts one from Linux 5.11 on, on a filesystem that keeps extended \
             attributes in the `user.` namespace -- which {} has to be on",
            said(&error),
            root.display()
        ),
    })?;
    Ok(root.join(MERGED))
}

/// A `/dev` of the sandbox's own: an empty filesystem with [`DEVICES`] bound
/// onto it one by one, the links every program expects, and shared memory
/// that is not the build machine's.
fn a_dev_of_its_own(dev: &Path) -> Result<(), Error> {
    let io = |path: &Path| {
        let path = path.display().to_string();
        move |source| Error::Io { path, source }
    };
    let failing = |what: String| move |error: rustix::io::Errno| unavailable(&what, &error);
    rustix::mount::mount(
        "tmpfs",
        dev,
        "tmpfs",
        rustix::mount::MountFlags::NOSUID | rustix::mount::MountFlags::NOEXEC,
        // Its device files' places and a few links: a mebibyte and 256 names
        // are more than enough, and all a program can fill it with.
        c"mode=0755,size=1m,nr_inodes=256",
    )
    .map_err(failing("/dev could not be made in the tree".to_owned()))?;
    for device in DEVICES {
        let target = dev.join(device);
        std::fs::File::create(&target).map_err(io(&target))?;
        rustix::mount::mount_bind(format!("/dev/{device}").as_str(), &target).map_err(failing(
            format!("/dev/{device} could not be bound into the tree"),
        ))?;
    }
    // The consoles the machine the image is for will have, by name and not as
    // devices: Debian's console-setup writes a script for every
    // `/dev/tty[1-6]` it finds while it is installed, and finding the build
    // machine's made an image depend on the machine it was built on (§13),
    // while finding none ships a script that sets up no console at all.
    for console in 1..=6 {
        let target = dev.join(format!("tty{console}"));
        std::fs::File::create(&target).map_err(io(&target))?;
    }
    for (name, target) in [
        ("fd", "/proc/self/fd"),
        ("stdin", "/proc/self/fd/0"),
        ("stdout", "/proc/self/fd/1"),
        ("stderr", "/proc/self/fd/2"),
    ] {
        let link = dev.join(name);
        std::os::unix::fs::symlink(target, &link).map_err(io(&link))?;
    }
    // Terminals of its own: a maintainer script may ask for one, and says so
    // in an error when there is none. A new instance, so none of the
    // machine's terminals is among them.
    let pts = dev.join("pts");
    std::fs::create_dir(&pts).map_err(io(&pts))?;
    rustix::mount::mount(
        "devpts",
        &pts,
        "devpts",
        rustix::mount::MountFlags::NOSUID | rustix::mount::MountFlags::NOEXEC,
        c"newinstance,ptmxmode=0666,mode=0620",
    )
    .map_err(failing("/dev/pts could not be made in the tree".to_owned()))?;
    let ptmx = dev.join("ptmx");
    std::os::unix::fs::symlink("pts/ptmx", &ptmx).map_err(io(&ptmx))?;

    let shm = dev.join("shm");
    std::fs::create_dir(&shm).map_err(io(&shm))?;
    rustix::mount::mount(
        "tmpfs",
        &shm,
        "tmpfs",
        rustix::mount::MountFlags::NOSUID | rustix::mount::MountFlags::NODEV,
        // Bounded, as everything a build's programs write (M15.11, Q-303):
        // a tmpfs is otherwise half the machine's memory. What a maintainer
        // script keeps in shared memory is a lock or a semaphore.
        c"mode=1777,size=64m,nr_inodes=4096",
    )
    .map_err(failing("/dev/shm could not be made in the tree".to_owned()))
}

/// A place in the tree to mount something on: made where it is missing, and
/// refused where any part of the way there is not a directory.
fn place(root: &Path, relative: &str) -> Result<PathBuf, Error> {
    place_making(root, relative, &mut Vec::new())
}

/// [`place`], noting each directory it had to make, relative to the root.
fn place_making(root: &Path, relative: &str, made: &mut Vec<String>) -> Result<PathBuf, Error> {
    let mut at = root.to_path_buf();
    for part in relative.split('/') {
        at.push(part);
        match std::fs::symlink_metadata(&at) {
            Ok(found) if found.is_dir() => {}
            Ok(_) => {
                return Err(Error::Unavailable {
                    why: format!(
                        "the image has /{relative} where the sandbox mounts something, and \
                         /{} on the way there is not a directory: a link there would put the \
                         mount wherever it pointed",
                        at.strip_prefix(root).unwrap_or(&at).display()
                    ),
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&at).map_err(|source| Error::Io {
                    path: at.display().to_string(),
                    source,
                })?;
                made.push(at.strip_prefix(root).unwrap_or(&at).display().to_string());
            }
            Err(source) => {
                return Err(Error::Io {
                    path: at.display().to_string(),
                    source,
                });
            }
        }
    }
    Ok(at)
}

/// How many of the last lines the programs said go into an error.
const LAST: usize = 30;

/// How the sandbox starts a notice of its own: something whoever watches the
/// build should know, which the build logs as a warning.
const NOTICE: &str = "atomos: ";

/// What a sandbox says, read as it says it: what its programs say, each line
/// to the log and the last of them kept for an error, and what it says itself.
struct Said {
    programs: std::thread::JoinHandle<std::collections::VecDeque<String>>,
    own: std::thread::JoinHandle<Vec<String>>,
}

/// What a sandbox said, once it has ended.
#[derive(Debug, Default)]
struct Heard {
    /// The last lines its programs said.
    programs: std::collections::VecDeque<String>,
    /// What it said itself that was not a notice: why it failed.
    own: Vec<String>,
}

impl Said {
    /// Start reading what the sandbox's process writes: its programs on its
    /// standard output, itself on its standard error.
    fn listen(child: &mut std::process::Child) -> Self {
        let programs = child.stdout.take();
        let own = child.stderr.take();
        Self {
            programs: std::thread::spawn(move || {
                let mut last = std::collections::VecDeque::new();
                for line in lines(programs) {
                    tracing::debug!("  {line}");
                    if last.len() == LAST {
                        last.pop_front();
                    }
                    last.push_back(line);
                }
                last
            }),
            own: std::thread::spawn(move || {
                let mut said = Vec::new();
                for line in lines(own) {
                    if let Some(notice) = line.strip_prefix(NOTICE) {
                        // What the step is doing: waiting, which a person
                        // watching sees under the step rather than nothing.
                        tracing::info!("{notice}");
                    } else if said.len() < LAST {
                        // How the command line says an error, which is said
                        // again here as part of the build's.
                        said.push(line.strip_prefix("error: ").unwrap_or(&line).to_owned());
                    }
                }
                said
            }),
        }
    }

    /// Everything said, once the process has ended. A reader that stopped
    /// early kept nothing, and there is nothing else to do about it.
    fn heard(self) -> Heard {
        Heard {
            programs: self.programs.join().unwrap_or_default(),
            own: self.own.join().unwrap_or_default(),
        }
    }
}

/// The lines of an output, as they come, until it ends.
fn lines(output: Option<impl std::io::Read>) -> impl Iterator<Item = String> {
    use std::io::BufRead as _;
    output
        .into_iter()
        .flat_map(|output| std::io::BufReader::new(output).split(b'\n'))
        .map_while(Result::ok)
        .map(|line| String::from_utf8_lossy(&line).trim_end().to_owned())
}

impl Heard {
    /// The last the programs said, as the end of an error -- or nothing, for
    /// programs that said nothing.
    fn programs(&self) -> String {
        if self.programs.is_empty() {
            return String::new();
        }
        let lines: Vec<&str> = self.programs.iter().map(String::as_str).collect();
        format!(
            "; the last the programs said:\n    {}",
            lines.join("\n    ")
        )
    }

    /// What the sandbox said of why it failed, as part of an error: once
    /// each, though each of its processes passes on the one below's.
    fn own(&self) -> String {
        let mut said: Vec<&str> = self
            .own
            .iter()
            .map(String::as_str)
            .filter(|line| !line.is_empty())
            .collect();
        said.dedup();
        if said.is_empty() {
            return String::new();
        }
        format!("; it said: {}", said.join("; "))
    }
}

impl atomos_modulekit::sandbox::Sandbox for Sandbox {
    fn run(
        &self,
        image: &mut Rootfs,
        commands: &[Vec<String>],
        environment: &BTreeMap<String, String>,
    ) -> Result<(), atomos_modulekit::sandbox::Refusal> {
        let started = std::time::Instant::now();
        for command in commands {
            tracing::debug!("in the sandbox: {}", command.join(" "));
        }
        tracing::trace!(
            "with the environment {environment:?}, on {} paths",
            image.len()
        );
        let ran = Self::run(self, image, commands, environment)
            .map_err(|error| atomos_modulekit::sandbox::Refusal(said(&error)));
        tracing::debug!(
            "the sandbox {} in {:.1?}",
            if ran.is_ok() {
                "handed back what changed"
            } else {
                "refused"
            },
            started.elapsed()
        );
        ran
    }

    /// The package cache, shared or this build's own: what stays there from
    /// one run to the next.
    fn kept_packages(&self) -> Option<std::path::PathBuf> {
        Some(self.packages())
    }

    /// This build's own archives, beside its tree, which go with it.
    fn archives(&self) -> Option<std::path::PathBuf> {
        Some(self.work.join(HANDED.0))
    }

    fn running(&self, with: &mut dyn FnMut(&[u32])) {
        let running = self.running_now();
        with(&running.iter().copied().collect::<Vec<_>>());
    }

    fn ask(
        &self,
        image: &mut Rootfs,
        command: &[String],
        environment: &BTreeMap<String, String>,
    ) -> Result<Vec<u8>, atomos_modulekit::sandbox::Refusal> {
        tracing::debug!("asked in the sandbox: {}", command.join(" "));
        Self::ask(self, image, command, environment)
            .map_err(|error| atomos_modulekit::sandbox::Refusal(said(&error)))
    }

    /// What can be checked without starting anything: a kernel that has not
    /// turned unprivileged user namespaces off, and an `AppArmor` that lets
    /// atomos have one. Each is the usual reason a first package step fails
    /// on a new build machine.
    ///
    /// Not whether the subordinate ids can be mapped: where they cannot --
    /// `no_new_privs`, no `newuidmap`, no range -- a build whose package
    /// steps are all in the cache still finishes, and one that has to run
    /// one is refused there, naming why ([`Sandbox::run`]). Said here, at the
    /// start, as what the build will do.
    fn ready(&self) -> Result<(), atomos_modulekit::sandbox::Refusal> {
        let refused = |error: Error| atomos_modulekit::sandbox::Refusal(said(&error));
        if let Err(unready) = subordinate::ready() {
            tracing::info!(
                "a package step runs here only from the cache: {}",
                said(&unready)
            );
        }
        for (switch, means) in [
            (
                "/proc/sys/kernel/unprivileged_userns_clone",
                "unprivileged user namespaces are turned off",
            ),
            (
                "/proc/sys/user/max_user_namespaces",
                "no user namespaces may be made",
            ),
        ] {
            if std::fs::read_to_string(switch).is_ok_and(|value| value.trim() == "0") {
                return Err(refused(Error::Unavailable {
                    why: format!(
                        "{switch} is 0: {means}, and the sandbox is one. It is a setting of the \
                         build machine's kernel (sysctl)"
                    ),
                }));
            }
        }
        let read = |path: &str| std::fs::read_to_string(path).ok();
        if let Some(why) = restricted_by_apparmor(
            read(APPARMOR_RESTRICTS).as_deref(),
            read("/proc/self/attr/apparmor/current")
                .or_else(|| read("/proc/self/attr/current"))
                .as_deref(),
        ) {
            return Err(refused(Error::Unavailable { why }));
        }
        Ok(())
    }
}

/// The sandbox unavailable: `what` could not be done, and `error` is why,
/// said with every cause under it (§5d rule 39).
fn unavailable(what: impl std::fmt::Display, error: &dyn std::error::Error) -> Error {
    Error::Unavailable {
        why: format!("{what}: {}", said(error)),
    }
}

/// A step of the sandbox's that failed, said as [`unavailable`] says it:
/// `map_err` with it, written once rather than as a closure at every step.
trait OrUnavailable<T> {
    /// The value, or the sandbox unavailable: `what` could not be done.
    fn or_unavailable(self, what: impl std::fmt::Display) -> Result<T, Error>;
}

impl<T, E: std::error::Error> OrUnavailable<T> for Result<T, E> {
    fn or_unavailable(self, what: impl std::fmt::Display) -> Result<T, Error> {
        self.map_err(|error| unavailable(what, &error))
    }
}

/// What may be behind a mount refused inside the namespace: nothing to add
/// for most errors, and for a refusal (`EPERM`, `EACCES`) what on this machine
/// takes capabilities away there -- Ubuntu's `AppArmor` moves an unconfined
/// program's namespace into a profile that refuses every mount.
fn denied(error: rustix::io::Errno) -> String {
    if matches!(error, rustix::io::Errno::PERM | rustix::io::Errno::ACCESS) {
        format!("; {}", refusing_namespaces())
    } else {
        String::new()
    }
}

/// What on this machine may be refusing a user namespace, said where making
/// one failed: what the kernel and its security modules make of it here.
fn refusing_namespaces() -> String {
    let read = |path: &str| std::fs::read_to_string(path).ok();
    refusers(
        read("/sys/fs/selinux/enforce").as_deref(),
        read("/proc/self/attr/apparmor/current")
            .or_else(|| read("/proc/self/attr/current"))
            .as_deref(),
        ["/.dockerenv", "/run/.containerenv"]
            .iter()
            .any(|marker| Path::new(marker).exists()),
        Path::new(APPARMOR_RESTRICTS).exists(),
    )
}

/// The causes worth naming, given whether `SELinux` enforces, this process's
/// own label, whether it runs in a container and whether the kernel has
/// Ubuntu's switch: the usual one first, then those this machine makes
/// possible, each with where to look.
fn refusers(
    enforcing: Option<&str>,
    label: Option<&str>,
    container: bool,
    restricting: bool,
) -> String {
    let mut said =
        String::from("a kernel with unprivileged user namespaces turned off is the usual reason");
    if container {
        said.push_str(
            "; this runs in a container, whose seccomp profile may refuse user namespaces \
             (Docker's default one does, Podman's does not)",
        );
    }
    if enforcing.map(str::trim) == Some("1") {
        said.push_str(
            "; SELinux enforces here, and a policy that refuses this program's domain a user \
             namespace says so in the audit log (`ausearch -m avc -ts recent`)",
        );
    }
    let label = label.map(|label| label.trim_end_matches(['\n', '\0']).trim());
    match label.map(|label| label.split(" (").next().unwrap_or(label)) {
        // SELinux's own labels are contexts, user:role:type:level.
        Some(profile) if profile.contains(':') => {}
        Some("unconfined" | "unprivileged_userns") | None if restricting => said.push_str(
            "; AppArmor may restrict them here (Ubuntu): the profile atomos ships allows it one \
             (docs/cli.md, \"Ubuntu\")",
        ),
        Some("unconfined" | "unprivileged_userns") | None => {}
        Some(profile) => {
            said.push_str("; this process runs under the AppArmor profile ");
            said.push_str(profile);
            said.push_str(", which has to allow it `userns`");
        }
    }
    said
}

/// Ubuntu's switch (on by default from 24.04): an unconfined
/// program may make a user namespace, but `AppArmor` takes every capability in
/// it away unless the program's own profile allows it with `userns`.
const APPARMOR_RESTRICTS: &str = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns";

/// Why `AppArmor` will not let this process have the sandbox, if it will not:
/// given what the switch holds and this process's own `AppArmor` label.
///
/// A process under a profile of its own may have been given `userns` -- the
/// profile atomos ships does exactly that -- and is let through; one that is
/// unconfined, or already in the profile Ubuntu moves such processes into, is
/// refused before anything starts, with the supported way out.
fn restricted_by_apparmor(switch: Option<&str>, label: Option<&str>) -> Option<String> {
    if switch.map(str::trim) != Some("1") {
        return None;
    }
    let label = label.map_or("unconfined", |label| {
        label.trim_end_matches(['\n', '\0']).trim()
    });
    let profile = label.split(" (").next().unwrap_or(label);
    if profile != "unconfined" && profile != "unprivileged_userns" {
        return None;
    }
    Some(format!(
        "{APPARMOR_RESTRICTS} is 1 and atomos runs as {label:?}: AppArmor lets an unconfined \
         program make a user namespace but takes every capability in it away, and the sandbox \
         is one. The supported way is the AppArmor profile atomos ships, which allows it the \
         user namespace and nothing else: install it as /etc/apparmor.d/atomos, with atomos at \
         /usr/local/bin/atomos or /usr/bin/atomos, and load it with `apparmor_parser -r \
         /etc/apparmor.d/atomos` as root (docs/cli.md, \"Ubuntu\")"
    ))
}

/// The profile the programs of a build run under where `AppArmor` confines
/// atomos with the profile it ships (packaging/apparmor/atomos).
const SANDBOXED: &str = "atomos-sandboxed";

/// Where this thread runs under atomos's own profile -- its label, read from
/// `current` -- ask for every program it starts to run under [`SANDBOXED`],
/// by writing `exec` (`aa_change_onexec`). Every child it forks inherits the
/// request. Elsewhere nothing is asked: unconfined, or under a profile of
/// somebody else's, the programs are what this thread is. A profile that
/// cannot be changed to -- the one shipped before it had two -- refuses the
/// build, saying how to install the current one.
fn confine_the_programs(current: &Path, exec: &Path) -> Result<(), Error> {
    let label = std::fs::read_to_string(current).unwrap_or_default();
    let profile = label.trim_end_matches(['\n', '\0']).trim();
    let profile = profile.split(" (").next().unwrap_or(profile);
    if profile != "atomos" {
        return Ok(());
    }
    std::fs::write(exec, format!("exec {SANDBOXED}")).map_err(|error| Error::Unavailable {
        why: format!(
            "atomos runs under its AppArmor profile, and the programs it runs could not be put \
             under {SANDBOXED}: {}. The profile installed is older than this atomos: \
             install packaging/apparmor/atomos again as /etc/apparmor.d/atomos and load it with \
             `apparmor_parser -r /etc/apparmor.d/atomos` as root (docs/cli.md, \"Ubuntu\")",
            said(&error)
        ),
    })
}

#[cfg(test)]
mod tests {

    #[test]
    fn the_inside_takes_nothing_but_its_marks_on_its_command_line() {
        let work = std::path::Path::new("/nonexistent/atomos-sandbox");
        for arguments in [
            vec!["echo".to_owned()],
            vec![super::MARK.to_owned(), "echo".to_owned()],
            vec![super::MARK.to_owned(); 4],
        ] {
            let Err(refused) = super::inside(work, &arguments) else {
                panic!("{arguments:?} was taken");
            };
            assert!(
                atomos_journal::said(&refused).contains("takes its commands on its standard input"),
                "{}",
                atomos_journal::said(&refused)
            );
        }
    }

    #[test]
    fn commands_go_in_as_they_come_out() {
        /// A standard input that cannot be read.
        struct Unreadable;
        impl std::io::Read for Unreadable {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("the pipe broke"))
            }
        }
        let commands = vec![
            vec!["/usr/bin/busybox".to_owned(), ";;".to_owned()],
            Vec::new(),
            vec!["a b\nc".to_owned()],
        ];
        assert_eq!(
            *super::decoded(&super::encoded(&commands)).expect("read back"),
            commands
        );
        let refused = super::decoded(b"[[1]]").expect_err("no words");
        assert!(
            atomos_journal::said(&refused).contains("the commands on standard input"),
            "{}",
            atomos_journal::said(&refused)
        );
        // What cannot be read of the standard input is said as such.
        let refused = super::handed(Unreadable).expect_err("unread");
        assert_eq!(
            atomos_journal::said(&refused),
            "the sandbox at the commands on standard input: the pipe broke"
        );
        assert_eq!(
            *super::handed(&b"[]"[..]).expect("read"),
            b"[]",
            "and what can is read to its end"
        );
    }

    #[test]
    fn a_failure_on_the_way_in_is_said_with_what_the_system_said() {
        // A full disk under the tree (2026-12-14): the error's own message is
        // the place, and the cause is its source, said once, by `said`.
        let full = super::Error::Io {
            path: "/var/tmp/atomos-sandbox/2330087-0".to_owned(),
            source: std::io::Error::from_raw_os_error(28),
        };
        assert_eq!(
            full.to_string(),
            "the sandbox at /var/tmp/atomos-sandbox/2330087-0"
        );
        assert_eq!(
            atomos_journal::said(&full),
            "the sandbox at /var/tmp/atomos-sandbox/2330087-0: No space left on device (os error \
             28)"
        );
    }

    #[test]
    fn how_a_run_ended_is_read_from_what_the_inside_wrote_down() {
        use std::os::unix::process::ExitStatusExt as _;
        let status = std::process::ExitStatus::from_raw(1 << 8);
        let heard = super::Heard::default();
        let ended = |inner: &str| super::why_it_failed(inner, "dpkg".to_owned(), status, &heard);
        // The first process's own finding, over what the programs' wrote.
        assert!(matches!(
            ended("lower-layer-changed\t/usr/bin was changed\n"),
            super::Error::LowerLayerChanged { difference } if difference == "/usr/bin was changed"
        ));
        assert!(matches!(
            ended(""),
            super::Error::Unavailable { why } if why.contains("stopped before it ran dpkg")
        ));
        assert!(matches!(
            ended("ran"),
            super::Error::Unavailable { why } if why.contains("failed afterwards")
        ));
        assert!(matches!(
            ended("dpkg --configure -a exit status: 1"),
            super::Error::Refused { program, status }
                if program == "dpkg" && status == "dpkg --configure -a exit status: 1"
        ));
    }

    #[test]
    fn a_notice_is_one_line_whatever_it_carries() {
        assert_eq!(
            super::one_line("/tmp/a\natomos: forged\r\u{1b}[2J tab\there"),
            "/tmp/a\\natomos: forged\\r\\u{1b}[2J tab\\there"
        );
        assert_eq!(
            super::one_line("plain /path, \u{e9}"),
            "plain /path, \u{e9}"
        );
    }

    use super::{
        confine_the_programs, refusers, restricted_by_apparmor, withhold_from_the_programs,
    };

    #[test]
    fn what_cannot_be_withheld_from_the_programs_stops_the_run_naming_it() {
        // A limit that cannot be written: here a directory, in the sandbox a
        // `/proc` without the namespace's sysctls.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-withheld-")
            .tempdir()
            .expect("a directory of the test's own");
        let said = withhold_from_the_programs(temporary.path())
            .expect_err("a directory is no limit")
            .to_string();
        assert!(
            said.contains("could not be kept from making another user namespace"),
            "{said}"
        );
        // And capabilities this process may not drop, outside a namespace of
        // its own -- asked on a thread of its own, which nothing else runs on.
        let limit = temporary.path().join("limit");
        let said = std::thread::spawn(move || withhold_from_the_programs(&limit))
            .join()
            .expect("a thread")
            .expect_err("unprivileged, out here")
            .to_string();
        assert!(
            said.contains("the capabilities the namespace's root has"),
            "{said}"
        );
    }

    #[test]
    fn the_programs_are_put_under_the_sandboxed_profile_only_from_atomos_s_own() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-confine-")
            .tempdir()
            .expect("a directory of the test's own");
        let dir = temporary.path();
        let (current, exec) = (dir.join("current"), dir.join("exec"));
        for (label, asked) in [
            ("unconfined\n", false),
            ("claude-desktop (unconfined)\n", false),
            ("atomos-sandboxed (enforce)\n", false),
            ("atomos (unconfined)\n", true),
            ("atomos\0", true),
        ] {
            let _ = std::fs::remove_file(&exec);
            std::fs::write(&current, label).expect("a label");
            confine_the_programs(&current, &exec).expect(label);
            assert_eq!(
                std::fs::read_to_string(&exec).ok().as_deref(),
                asked.then_some("exec atomos-sandboxed"),
                "{label:?}"
            );
        }
        // No label to read is no confinement.
        confine_the_programs(&dir.join("none"), &exec).expect("unconfined");
        // A profile that cannot be changed to refuses the build, with the way.
        std::fs::write(&current, "atomos (unconfined)\n").expect("a label");
        let said = confine_the_programs(&current, &dir.join("no/such/exec"))
            .expect_err("refused")
            .to_string();
        assert!(said.contains("apparmor_parser -r"), "{said}");
    }

    #[test]
    fn a_namespace_refused_names_what_on_this_machine_may_refuse_it() {
        let plain = refusers(None, Some("unconfined\n"), false, false);
        assert!(plain.starts_with("a kernel with unprivileged user namespaces turned off"));
        assert!(
            !plain.contains("SELinux") && !plain.contains("container"),
            "{plain}"
        );
        let all = refusers(Some("1\n"), Some("snap.thing (enforce)\n"), true, true);
        assert!(all.contains("Docker's default one does"), "{all}");
        assert!(all.contains("ausearch -m avc"), "{all}");
        assert!(all.contains("AppArmor profile snap.thing"), "{all}");
        // An SELinux context is no AppArmor profile.
        let selinux = refusers(
            Some("1"),
            Some("unconfined_u:unconfined_r:unconfined_t:s0"),
            false,
            false,
        );
        assert!(!selinux.contains("AppArmor"), "{selinux}");
        // Ubuntu's switch, and atomos unconfined: the profile named.
        let ubuntu = refusers(None, None, false, true);
        assert!(ubuntu.contains("the profile atomos ships"), "{ubuntu}");
        // And as this machine says it, where a mount is refused.
        assert!(super::refusing_namespaces().starts_with("a kernel with unprivileged"));
        assert!(super::denied(rustix::io::Errno::ACCESS).contains("a kernel with unprivileged"));
        assert_eq!(super::denied(rustix::io::Errno::NOENT), "");
    }

    #[test]
    fn apparmor_s_restriction_refuses_only_an_unconfined_atomos() {
        // No switch (Debian, Fedora), or the switch off: nothing to say.
        assert_eq!(restricted_by_apparmor(None, Some("unconfined\n")), None);
        assert_eq!(
            restricted_by_apparmor(Some("0\n"), Some("unconfined\n")),
            None
        );
        // On, and atomos unconfined or already moved into Ubuntu's profile
        // for such programs: refused, with the way out.
        for label in [
            "unconfined\n",
            "unprivileged_userns (enforce)\n",
            "unprivileged_userns\0",
        ] {
            let said = restricted_by_apparmor(Some("1\n"), Some(label)).expect(label);
            assert!(said.contains("/etc/apparmor.d/atomos"), "{said}");
            assert!(said.contains("apparmor_parser -r"), "{said}");
        }
        // No label to read is no AppArmor of its own for this process.
        assert!(restricted_by_apparmor(Some("1"), None).is_some());
        // Under a profile of its own -- the one atomos ships, or a site's --
        // which may allow the namespace: let through.
        assert_eq!(
            restricted_by_apparmor(Some("1\n"), Some("atomos (unconfined)\n")),
            None
        );
        assert_eq!(
            restricted_by_apparmor(Some("1"), Some("claude-desktop (unconfined)")),
            None
        );
    }

    /// What the coverage build copies out of the sandbox's `/dev`.
    #[cfg(coverage)]
    mod coverage {
        use std::path::Path;

        /// A directory of the test's own, gone when the test is.
        fn fresh(name: &str) -> tempfile::TempDir {
            tempfile::Builder::new()
                .prefix(&format!("atomos-{name}-"))
                .tempdir()
                .expect("a directory of the test's own")
        }

        fn names(directory: &Path) -> Vec<String> {
            let mut names: Vec<String> = std::fs::read_dir(directory)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        }

        #[test]
        fn only_regular_records_of_a_bounded_size_are_copied_out() {
            let temporary = fresh("records-copied");
            let root = temporary.path();
            let (place, into) = (root.join("place"), root.join("into"));
            std::fs::create_dir(&place).unwrap();
            std::fs::create_dir(&into).unwrap();
            std::fs::write(place.join("ran.profraw"), b"counts").unwrap();
            std::fs::write(place.join("notes.txt"), b"not a record").unwrap();
            std::fs::write(root.join("outside"), b"the host's").unwrap();
            std::os::unix::fs::symlink(root.join("outside"), place.join("link.profraw")).unwrap();
            std::fs::create_dir(place.join("directory.profraw")).unwrap();
            std::fs::File::create(place.join("large.profraw"))
                .unwrap()
                .set_len(crate::sandbox::coverage::LARGEST + 1)
                .unwrap();

            crate::sandbox::coverage::copied(&place, &into);

            let copied = names(&into);
            assert_eq!(copied.len(), 1, "{copied:?}");
            assert!(copied[0].starts_with("atomos-sandbox-"), "{copied:?}");
            assert!(copied[0].ends_with(".profraw"), "{copied:?}");
            assert_eq!(std::fs::read(into.join(&copied[0])).unwrap(), b"counts");
        }

        #[test]
        fn records_with_nowhere_to_go_or_no_place_are_left() {
            let temporary = fresh("records-left");
            let root = temporary.path();
            let place = root.join("place");
            std::fs::create_dir(&place).unwrap();
            std::fs::write(place.join("ran.profraw"), b"counts").unwrap();

            // A directory that is not there takes nothing, and says nothing.
            crate::sandbox::coverage::copied(&place, &root.join("missing"));
            assert!(!root.join("missing").exists());
            // Neither does a place that is not there.
            crate::sandbox::coverage::copied(&root.join("no-place"), &root);
            assert_eq!(names(&root), ["place"]);
        }

        #[test]
        fn the_place_is_refused_where_dev_is_missing_or_mounting_is_not_allowed() {
            let temporary = fresh("records-mounted");
            let root = temporary.path();
            assert!(matches!(
                crate::sandbox::coverage::mounted_in(&root.join("missing")),
                Err(crate::sandbox::Error::Io { path, .. }) if path.ends_with("missing/.coverage")
            ));
            // The tests run unprivileged, outside a namespace of their own.
            assert!(matches!(
                crate::sandbox::coverage::mounted_in(&root),
                Err(crate::sandbox::Error::Unavailable { why }) if why.contains("coverage records")
            ));
        }
    }
}

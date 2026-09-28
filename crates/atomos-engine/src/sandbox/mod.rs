// SPDX-License-Identifier: Apache-2.0

//! Where somebody else's program is allowed to run.
//!
//! §3 forbids a build depending on a program being installed on the operator's
//! machine. The package module is the one thing that cannot obey it: installing
//! Debian packages means running `apt`, `dpkg` and the maintainer scripts the
//! packages carry, and there is no version of that which does not run somebody
//! else's program. §15.5 grants exactly that, under four conditions — **in the
//! sandbox, from the image being built, no network beyond the mirror, and an
//! environment the module fixes** — and this is the first of them.
//!
//! ## The shape, and why it is this one
//!
//! The tree a build writes into is data
//! ([decision 0010](../../../docs/decisions/0010-the-tree-is-data.md)), and
//! `dpkg` needs a filesystem. So the boundary is explicit: **materialise the
//! tree, run, read the result back as entries.** It is the one place where
//! something outside our code touches the image, and it costs a copy out and a
//! copy back — which is what makes it visible rather than something that
//! happens to be true.
//!
//! ## Two processes, because one cannot map itself
//!
//! A build runs unprivileged, and inside a user namespace it can be `root`.
//! Mapping more than a single id into that namespace needs `CAP_SETUID` in the
//! *parent* namespace, which on Linux only a setuid binary has — `newuidmap`
//! and `newgidmap`, which §15.4 grants and which Podman, rootless Docker and
//! Buildah all depend on for the same reason.
//!
//! They map somebody *else's* process, so there have to be two:
//!
//! ```text
//!   the build                          the sandbox
//!   ---------                          -----------
//!   write the tree out
//!   start the sandbox  ───────────▶    unshare(user, mount)
//!   wait                    ◀───────   "I am in a namespace of my own"
//!   newuidmap, newgidmap
//!   "you are root now" ────────────▶   take ownership of the tree
//!                                      mount /proc, /sys, /dev
//!                                      chroot
//!                                      run the program
//!                                      read the tree back
//!   read the result         ◀───────   write it where the build can read it
//! ```
//!
//! The one byte each way is the whole protocol. Everything else is a file in a
//! directory both sides know.

mod tree;

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use atomos_modulekit::Rootfs;

pub use tree::{Belongs, Manifest, collect, materialise, take_ownership};

/// What the two halves call the files they share.
const ROOT: &str = "root";
const MANIFEST: &str = "manifest";
const RESULT: &str = "result";
const STATUS: &str = "status";
const READY: &str = "ready";
/// Where the package cache is, when there is one: a path on the host, written
/// down for the inside the way the manifest is.
const PACKAGES: &str = "packages";

/// What the package cache holds, and where each part goes in the tree.
///
/// Debian's packages, and the indexes that say which ones exist. **Shared by
/// every build on the machine, and never stale** (§13), for two reasons that
/// are apt's own rather than ours: `apt-get update` runs every time and asks the
/// mirror for what changed since the indexes it already has, and a newer
/// version of a package is a new file name, so the cache can only ever save a
/// download of exactly the file apt was going to fetch. Every `.deb` is checked
/// against the hash the signed index names, cached or not.
///
/// Bound over the tree for as long as the program runs and taken away before
/// the tree is read back, so nothing of it is in any image.
const CACHED: &[(&str, &str)] = &[
    ("archives", "var/cache/apt/archives"),
    ("lists", "var/lib/apt/lists"),
];

/// What is mounted into the tree, and therefore what is not part of it.
///
/// `dpkg` and the scripts it runs expect a system: `/proc` for what is
/// running, `/dev/null` and `/dev/urandom` for the ordinary things, `/sys` for
/// the packages that look at the machine. They are the host's, bound in — a
/// namespace of our own cannot create them — and they are read back out of the
/// result, because they are not what the image contains.
const MOUNTS: &[&str] = &["proc", "sys", "dev"];

/// How the program inside resolves a name.
///
/// The builder's own file, bound over the image's for as long as the sandbox
/// lasts. Two reasons, and the second is the one that was a defect:
///
/// - **It is their network.** A build that fetches packages resolves through
///   the resolver the build machine uses — which may be the only one that can
///   see an internal mirror, and is in any case the operator's contract (Q-035).
/// - **The image's own file must not be what the build used.** The base image
///   ships one naming Cloudflare, so until this existed every build resolved
///   through a third party nobody had asked, and every image shipped that
///   third party as its resolver. The file is emptied when the base image
///   becomes a tree, and this puts something usable over it for the duration
///   and takes it away again.
///
/// A build machine without one is left alone: glibc with an empty file asks the
/// local machine, which is exactly what it would do with no file at all.
const RESOLVER: &str = "etc/resolv.conf";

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
    /// namespaces turned off, and a user with no range in `/etc/subuid`.
    #[error("the sandbox could not be set up: {why}")]
    Unavailable {
        /// What was missing, and what to do about it.
        why: String,
    },

    /// The program inside said no.
    #[error("{program} in the sandbox: {status}")]
    Refused {
        /// What was run.
        program: String,
        /// How it ended.
        status: String,
    },
}

/// A place to run somebody else's program.
#[derive(Debug)]
pub struct Sandbox {
    /// Where the tree and the two files live.
    work: PathBuf,
    /// The program that becomes the inside of the sandbox — this binary, under
    /// another name, because only our own code can be trusted to be what runs
    /// between `unshare` and `chroot`.
    helper: PathBuf,
    /// The argument that tells it so.
    sentinel: String,
    /// Where Debian's packages are kept between builds, if anywhere.
    packages: Option<PathBuf>,
}

/// The argument the shipped binary answers to.
pub const SENTINEL: &str = "__sandbox";

/// What separates one command from the next on the way in.
///
/// A program name cannot be this, because a program name is a path and a path
/// cannot be empty or hold a newline in the middle of two semicolons.
pub const SEPARATOR: &str = ";;";

impl Sandbox {
    /// A sandbox in a directory, run by this binary.
    ///
    /// # Errors
    ///
    /// [`Error::Unavailable`] if this program cannot say where it is, which is
    /// the one thing it needs to know to start a copy of itself.
    pub fn new(work: impl Into<PathBuf>) -> Result<Self, Error> {
        let helper = std::env::current_exe().map_err(|error| Error::Unavailable {
            why: format!("this program cannot find its own path: {error}"),
        })?;
        Ok(Self::with_helper(work, helper, SENTINEL))
    }

    /// The same, told what to run as the inside.
    ///
    /// For a test, whose binary is not the shipped one.
    #[must_use]
    pub fn with_helper(
        work: impl Into<PathBuf>,
        helper: impl Into<PathBuf>,
        sentinel: impl Into<String>,
    ) -> Self {
        Self {
            work: work.into(),
            helper: helper.into(),
            sentinel: sentinel.into(),
            packages: None,
        }
    }

    /// The same, with Debian's packages kept in a directory every build shares.
    ///
    /// What a build that has already fetched a package does not fetch again.
    /// Nothing in it can be stale — apt asks the mirror every time and checks
    /// every file against the signed index — so the only thing it changes is
    /// how long a build takes.
    #[must_use]
    pub fn with_packages(mut self, directory: impl Into<PathBuf>) -> Self {
        self.packages = Some(directory.into());
        self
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
        for leftover in [RESULT, STATUS, READY] {
            let _ = std::fs::remove_file(self.work.join(leftover));
        }

        let mut child = Command::new(&self.helper)
            .arg(&self.sentinel)
            .arg(&self.work)
            // The commands, one argument each, separated by a marker: a
            // sequence has to survive being written on a command line, and the
            // separator is one a program name cannot be.
            .args(commands.join(&SEPARATOR.to_owned()))
            .env_clear()
            .envs(environment)
            .stdin(Stdio::piped())
            // Its output is the build's: what apt says is what a person
            // building wants to see, and a pipe nobody drains is a program
            // that stops when it has written sixty-four kilobytes -- which is
            // exactly what happened the first time this ran.
            .spawn()
            .map_err(|error| Error::Unavailable {
                why: format!("{} could not be started: {error}", self.helper.display()),
            })?;

        let mapped = map_the_ids(&self.work, &mut child);
        // Whatever happened, the inside is waiting for a byte: a sandbox that
        // is never told to go on is a process that never ends.
        let told = child
            .stdin
            .as_mut()
            .map(|pipe| pipe.write_all(if mapped.is_ok() { b"g" } else { b"n" }));
        let status = child.wait().map_err(at)?;

        mapped?;
        if told.is_none() {
            return Err(Error::Unavailable {
                why: "the sandbox could not be spoken to".to_owned(),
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
        Err(match inner.trim() {
            // Empty means the inside never got as far as running anything: the
            // file is made before the chroot and written after the program
            // ends.
            written if !written.is_empty() => Error::Refused {
                program,
                status: written.to_owned(),
            },
            _ => Error::Unavailable {
                why: format!(
                    "the sandbox stopped before it ran {program} ({status}); what it was doing \
                     is on its standard error"
                ),
            },
        })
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

    /// Run a program against the image, and answer with the image it left.
    ///
    /// The whole tree comes back, not what changed: after a package installs,
    /// the tree is the new truth, and a diff would be a second opinion about
    /// it.
    ///
    /// # Errors
    ///
    /// [`Error`], saying which of the three it was — setting the sandbox up,
    /// the program inside, or the tree on the way in or out.
    pub fn run(
        &self,
        image: &Rootfs,
        commands: &[Vec<String>],
        environment: &BTreeMap<String, String>,
    ) -> Result<Rootfs, Error> {
        let at = |source| Error::Io {
            path: self.work.display().to_string(),
            source,
        };

        let root = self.work.join(ROOT);
        self.clear(&root)?;
        let manifest = materialise(image, &root).map_err(at)?;
        std::fs::write(self.work.join(MANIFEST), manifest.encode()).map_err(at)?;
        let _ = std::fs::remove_file(self.work.join(PACKAGES));
        if let Some(packages) = &self.packages {
            for (part, _) in CACHED {
                std::fs::create_dir_all(packages.join(part)).map_err(at)?;
            }
            std::fs::write(
                self.work.join(PACKAGES),
                packages.as_os_str().as_encoded_bytes(),
            )
            .map_err(at)?;
        }
        for leftover in [RESULT, STATUS, READY] {
            let _ = std::fs::remove_file(self.work.join(leftover));
        }

        self.enter(commands, environment)?;

        let result = std::fs::read(self.work.join(RESULT)).map_err(at)?;
        // It is the whole tree written down, which for a root filesystem is a
        // hundred and fifty megabytes. Keeping it would mean a build leaving
        // one behind every time it ran.
        let _ = std::fs::remove_file(self.work.join(RESULT));
        let mut image = Rootfs::new();
        crate::layer::apply(&mut image, &result).map_err(|error| Error::Io {
            path: self.work.join(RESULT).display().to_string(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, error.to_string()),
        })?;
        image.take_changes();
        Ok(image)
    }
}

/// Wait for the sandbox to have a namespace, and give it its ids.
///
/// The half of the setup only a process outside the namespace can do, which is
/// the whole reason there are two of them.
fn map_the_ids(work: &Path, child: &mut std::process::Child) -> Result<(), Error> {
    // A file rather than a pipe, because the pipes are the sandbox's own: its
    // output is the build's output, and a channel that shares a pipe with a
    // program that prints is a channel that deadlocks when the program prints
    // enough.
    let ready = work.join(READY);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !ready.exists() {
        if let Ok(Some(status)) = child.try_wait() {
            return Err(Error::Unavailable {
                why: format!(
                    "the sandbox stopped before it had a namespace of its own ({status}); what \
                     it was doing is on its standard error. A kernel with unprivileged user \
                     namespaces turned off is the usual reason"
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

    let ranges = Ranges::of_this_user()?;
    let pid = child.id().to_string();
    for (program, range) in [("newuidmap", &ranges.uid), ("newgidmap", &ranges.gid)] {
        // §15.4: these two, while the sandbox is set up, and nothing else.
        let status = Command::new(program)
            .arg(&pid)
            .args(range.arguments())
            .status()
            .map_err(|error| Error::Unavailable {
                why: format!(
                    "{program} could not be run: {error}. It comes with the distribution's \
                     uidmap package, and rootless Podman, Docker and Buildah all need it too"
                ),
            })?;
        if !status.success() {
            return Err(Error::Unavailable {
                why: format!(
                    "{program} refused: {status}. The usual reason is no range for this \
                     user in /etc/subuid and /etc/subgid"
                ),
            });
        }
    }
    Ok(())
}

/// One user's range of ids, as `/etc/subuid` grants it.
#[derive(Debug, PartialEq, Eq)]
struct Range {
    /// The id this user has, which becomes `root` inside.
    own: u32,
    /// The first id of the range that becomes everything else.
    first: u32,
    /// How many there are.
    count: u32,
}

impl Range {
    /// The mapping, as `newuidmap` spells it: inside, outside, how many.
    fn arguments(&self) -> Vec<String> {
        vec![
            // The person building is root inside. Every file the image says is
            // root's is theirs on the host, which is what lets the build read
            // the result back afterwards.
            "0".to_owned(),
            self.own.to_string(),
            "1".to_owned(),
            // And everybody else is somewhere in the range the distribution
            // set aside for exactly this.
            "1".to_owned(),
            self.first.to_string(),
            self.count.to_string(),
        ]
    }
}

/// What this user may map.
#[derive(Debug)]
struct Ranges {
    uid: Range,
    gid: Range,
}

impl Ranges {
    /// Read from `/etc/subuid` and `/etc/subgid`, by name and by number.
    fn of_this_user() -> Result<Self, Error> {
        let uid = rustix::process::getuid().as_raw();
        let gid = rustix::process::getgid().as_raw();
        let name = user_name(uid);

        Ok(Self {
            uid: range("/etc/subuid", uid, name.as_deref())?,
            gid: range("/etc/subgid", gid, name.as_deref())?,
        })
    }
}

/// This user's name, for the file that is usually written with names in it.
fn user_name(uid: u32) -> Option<String> {
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    passwd
        .lines()
        .find(|line| line.split(':').nth(2) == Some(&uid.to_string()))
        .and_then(|line| line.split(':').next())
        .map(str::to_owned)
}

/// One line of `/etc/subuid`, as a range.
fn range(path: &str, own: u32, name: Option<&str>) -> Result<Range, Error> {
    let missing = || Error::Unavailable {
        why: format!(
            "{path} has no range for this user. A build needs one -- it is what lets a \
             process that is not root give a file to root inside its own namespace -- and it \
             is added with `usermod --add-subuids 100000-165535 <user>`"
        ),
    };
    let contents = std::fs::read_to_string(path).map_err(|_| missing())?;

    for line in contents.lines() {
        let mut parts = line.split(':');
        let who = parts.next().unwrap_or_default();
        if who != own.to_string() && Some(who) != name {
            continue;
        }
        let (Some(first), Some(count)) = (parts.next(), parts.next()) else {
            continue;
        };
        let (Ok(first), Ok(count)) = (first.parse(), count.parse()) else {
            continue;
        };
        return Ok(Range { own, first, count });
    }
    Err(missing())
}

/// The inside of the sandbox: everything between `unshare` and the result.
///
/// Called by the helper — this binary under another name — once it sees the
/// sentinel. It talks to the build through its own standard input and output,
/// one byte each way, and through the files in the work directory.
///
/// # Errors
///
/// [`Error`], which the helper turns into an exit status and a message.
pub fn inside(work: &Path, arguments: &[String]) -> Result<(), Error> {
    let commands: Vec<Vec<String>> = arguments
        .split(|argument| argument == SEPARATOR)
        .filter(|command| !command.is_empty())
        .map(<[String]>::to_vec)
        .collect();

    let at = |source| Error::Io {
        path: work.display().to_string(),
        source,
    };

    // A namespace of our own, and a mount table of our own so that what is
    // mounted for the program inside is unmounted by the kernel when this
    // process ends, whatever happens in between.
    // `unshare` is deprecated in favour of an unsafe spelling, and the
    // unsoundness it is about is `UnshareFlags::FILES`: unsharing the
    // descriptor table can leave one thread holding a descriptor another
    // cannot use. Neither flag here is that one (decision 0011).
    #[allow(deprecated)] // only FILES is unsound, and this unshares neither
    rustix::thread::unshare(
        rustix::thread::UnshareFlags::NEWUSER | rustix::thread::UnshareFlags::NEWNS,
    )
    .map_err(|error| Error::Unavailable {
        why: format!(
            "this process cannot have a namespace of its own: {error}. A kernel with \
             unprivileged user namespaces turned off is the usual reason"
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

    let root = work.join(ROOT);

    // With nothing to run, this is a sandbox that exists to take away what a
    // previous one left: files owned by ids that only exist in here, which
    // nothing outside can remove. It is the whole of the job.
    if commands.is_empty() {
        return match std::fs::remove_dir_all(&root) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(at(error)),
            _ => Ok(()),
        };
    }

    let manifest =
        Manifest::decode(&std::fs::read(work.join(MANIFEST)).map_err(at)?).map_err(at)?;
    take_ownership(&root, &manifest).map_err(at)?;

    // Opened before the chroot, because afterwards there is no way back out to
    // where the build is looking for them.
    let result = std::fs::File::create(work.join(RESULT)).map_err(at)?;
    let mut status_file = std::fs::File::create(work.join(STATUS)).map_err(at)?;

    mount_the_system(&root)?;
    let cached = bind_the_package_cache(work, &root)?;
    give_it_a_way_to_resolve(&root);
    rustix::process::chroot(&root).map_err(|error| Error::Unavailable {
        why: format!("the tree could not become the root: {error}"),
    })?;
    std::env::set_current_dir("/").map_err(at)?;

    let ran = run_in_order(&commands, &mut status_file);

    // Whether the programs succeeded or not: what apt downloaded belongs to its
    // own `_apt` account, which on the host is an id the person building cannot
    // remove files as. Handed back to root in here -- who is that person out
    // there -- the cache stays theirs, and apt takes back what it needs on the
    // next run. Then it is taken away, so no image has any of it.
    //
    // An unmount that fails is not ignored, unlike the others: the tree is read
    // back and then emptied, and emptying it through a bind that is still there
    // would empty the cache every build shares.
    for place in &cached {
        give_back(&Path::new("/").join(place));
        rustix::mount::unmount(
            format!("/{place}").as_str(),
            rustix::mount::UnmountFlags::DETACH,
        )
        .map_err(|error| Error::Unavailable {
            why: format!(
                "the package cache could not be taken out of the tree at /{place}: {error}. \
                 Nothing was read back, so nothing of it is in the image"
            ),
        })?;
    }
    ran?;

    // Taken away before the tree is read, so that what comes back is the image
    // and not the machine it was built on.
    for mount in MOUNTS {
        let _ = rustix::mount::unmount(
            format!("/{mount}").as_str(),
            rustix::mount::UnmountFlags::DETACH,
        );
    }
    let _ = rustix::mount::unmount(
        format!("/{RESOLVER}").as_str(),
        rustix::mount::UnmountFlags::DETACH,
    );

    let produced = collect(Path::new("/"), MOUNTS).map_err(at)?;

    let everything: std::collections::BTreeSet<String> =
        produced.entries().keys().cloned().collect();
    let mut result = result;
    result
        .write_all(&crate::layer::encode(&produced, &everything))
        .map_err(at)?;
    result.flush().map_err(at)?;

    // And then the tree goes, from in here where it can: what it holds belongs
    // to ids that exist only inside this namespace, and a build that left it
    // behind would leave something only another sandbox could remove -- as
    // well as a root filesystem per build on somebody's disk.
    //
    // Its contents rather than itself: this process is standing in it.
    empty(Path::new("/")).map_err(at)
}

/// Run the programs in order; the first one that fails is the answer.
///
/// An index that could not be updated is not a reason to try to install from
/// it. The status goes into a file opened before the chroot: the build's own
/// directory is not reachable from in here, and this is the one thing the
/// build cannot work out for itself.
fn run_in_order(commands: &[Vec<String>], status_file: &mut std::fs::File) -> Result<(), Error> {
    for command in commands {
        let status = Command::new(&command[0])
            .args(&command[1..])
            // Nothing in here has anything to read: a maintainer script that
            // asks a question gets an answer immediately rather than waiting
            // for one that is never coming.
            .stdin(Stdio::null())
            .status()
            .map_err(|error| Error::Refused {
                program: command[0].clone(),
                status: format!("could not be started: {error}"),
            })?;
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
    Ok(())
}

/// Bind the package cache over the tree, when the build has one.
///
/// Answers where it is in the tree, so that it can be handed back and taken
/// away again. Not having one is not an error: it is a build that fetches
/// everything, which is what `--fresh` asks for.
fn bind_the_package_cache(work: &Path, root: &Path) -> Result<Vec<String>, Error> {
    let Ok(written) = std::fs::read(work.join(PACKAGES)) else {
        return Ok(Vec::new());
    };
    let packages = PathBuf::from(String::from_utf8_lossy(&written).into_owned());
    let mut bound = Vec::with_capacity(CACHED.len());
    for (part, place) in CACHED {
        let target = root.join(place);
        std::fs::create_dir_all(&target).map_err(|source| Error::Io {
            path: target.display().to_string(),
            source,
        })?;
        rustix::mount::mount_bind(packages.join(part), &target).map_err(|error| {
            Error::Unavailable {
                why: format!(
                    "the package cache {} could not be bound into the tree: {error}",
                    packages.join(part).display()
                ),
            }
        })?;
        bound.push((*place).to_owned());
    }
    Ok(bound)
}

/// Give everything under a directory back to root, which is the person
/// building on the host.
///
/// Best effort: a file that cannot be handed back is one apt made and will
/// take again next time, and a cache that is partly apt's still works.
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

/// Put the builder's resolver over the image's, if the builder has one.
///
/// Not an error when it fails: a build machine with no `/etc/resolv.conf`, or a
/// tree with nothing to bind onto, ends up where it would have been anyway —
/// with an empty file, which glibc reads as "ask the local machine". What a
/// failure here produces is a package fetch that cannot resolve the mirror, and
/// that says so in the words the mirror's own client uses.
fn give_it_a_way_to_resolve(root: &Path) {
    let theirs = PathBuf::from("/").join(RESOLVER);
    if !theirs.is_file() {
        return;
    }
    let target = root.join(RESOLVER);
    if !target.is_file() {
        return;
    }
    let _ = rustix::mount::mount_bind(&theirs, &target);
}

/// Take everything out of a directory, leaving the directory.
///
/// `remove_dir_all` on the directory a process is standing in is refused, and
/// after a `chroot` that is the only directory there is.
fn empty(directory: &Path) -> std::io::Result<()> {
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            std::fs::remove_dir_all(entry.path())?;
        } else {
            std::fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

/// What the program inside needs that is not part of the image.
fn mount_the_system(root: &Path) -> Result<(), Error> {
    for mount in MOUNTS {
        let target = root.join(mount);
        std::fs::create_dir_all(&target).map_err(|source| Error::Io {
            path: target.display().to_string(),
            source,
        })?;
        // Recursive, because /dev and /sys have filesystems mounted inside
        // them and half of one is worse than none.
        rustix::mount::mount_bind_recursive(format!("/{mount}").as_str(), &target).map_err(
            |error| Error::Unavailable {
                why: format!("/{mount} could not be bound into the tree: {error}"),
            },
        )?;
    }
    Ok(())
}

impl atomos_modulekit::Sandbox for Sandbox {
    fn run(
        &self,
        image: &Rootfs,
        commands: &[Vec<String>],
        environment: &BTreeMap<String, String>,
    ) -> Result<Rootfs, atomos_modulekit::sandbox::Refusal> {
        Self::run(self, image, commands, environment)
            .map_err(|error| atomos_modulekit::sandbox::Refusal(atomos_modulekit::said(&error)))
    }
}

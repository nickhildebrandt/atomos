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

pub use tree::{Manifest, collect, materialise, take_ownership};

/// What the two halves call the files they share.
const ROOT: &str = "root";
const MANIFEST: &str = "manifest";
const RESULT: &str = "result";
const STATUS: &str = "status";

/// What is mounted into the tree, and therefore what is not part of it.
///
/// `dpkg` and the scripts it runs expect a system: `/proc` for what is
/// running, `/dev/null` and `/dev/urandom` for the ordinary things, `/sys` for
/// the packages that look at the machine. They are the host's, bound in — a
/// namespace of our own cannot create them — and they are read back out of the
/// result, because they are not what the image contains.
const MOUNTS: &[&str] = &["proc", "sys", "dev"];

/// Why a sandbox did not do what was asked.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Something on the way in or out of the tree.
    #[error("the sandbox at {path}: {source}")]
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
}

/// The argument the shipped binary answers to.
pub const SENTINEL: &str = "__sandbox";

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
        command: &[String],
        environment: &BTreeMap<String, String>,
    ) -> Result<Rootfs, Error> {
        let at = |source| Error::Io {
            path: self.work.display().to_string(),
            source,
        };

        let root = self.work.join(ROOT);
        let _ = std::fs::remove_dir_all(&root);
        let manifest = materialise(image, &root).map_err(at)?;
        std::fs::write(self.work.join(MANIFEST), manifest.encode()).map_err(at)?;
        let _ = std::fs::remove_file(self.work.join(RESULT));
        let _ = std::fs::remove_file(self.work.join(STATUS));

        let mut child = Command::new(&self.helper)
            .arg(&self.sentinel)
            .arg(&self.work)
            .args(command)
            .env_clear()
            .envs(environment)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|error| Error::Unavailable {
                why: format!("{} could not be started: {error}", self.helper.display()),
            })?;

        let mapped = map_the_ids(&mut child);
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
        if !status.success() {
            let program = command.first().cloned().unwrap_or_default();
            // The inside writes the program's own status down, because an exit
            // code cannot carry both "the program failed" and "the sandbox
            // never got that far" without one of them being guessed at.
            let inner = std::fs::read_to_string(self.work.join(STATUS)).unwrap_or_default();
            return Err(match inner.trim() {
                // Empty means the inside never got as far as running anything:
                // the file is made before the chroot and written after the
                // program ends.
                written if !written.is_empty() => Error::Refused {
                    program,
                    status: written.to_owned(),
                },
                _ => Error::Unavailable {
                    why: format!(
                        "the sandbox stopped before it ran {program} ({status}); what it was                          doing is on its standard error"
                    ),
                },
            });
        }

        let result = std::fs::read(self.work.join(RESULT)).map_err(at)?;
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
fn map_the_ids(child: &mut std::process::Child) -> Result<(), Error> {
    let mut ready = [0u8; 1];
    let read = child
        .stdout
        .as_mut()
        .map(|pipe| pipe.read_exact(&mut ready))
        .transpose()
        .map_err(|error| Error::Unavailable {
            why: format!(
                "the sandbox stopped before it had a namespace of its own: {error}. A \
                 kernel with unprivileged user namespaces turned off is the usual reason"
            ),
        })?;
    if read.is_none() || ready[0] != b'u' {
        return Err(Error::Unavailable {
            why: "the sandbox did not say it had a namespace of its own".to_owned(),
        });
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
pub fn inside(work: &Path, command: &[String]) -> Result<(), Error> {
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

    // Now the build can give this process its ids, and says so with one byte.
    std::io::stdout().write_all(b"u").map_err(at)?;
    std::io::stdout().flush().map_err(at)?;
    let mut go = [0u8; 1];
    std::io::stdin().read_exact(&mut go).map_err(at)?;
    if go[0] != b'g' {
        return Err(Error::Unavailable {
            why: "the build could not give this sandbox its ids".to_owned(),
        });
    }

    let root = work.join(ROOT);
    let manifest =
        Manifest::decode(&std::fs::read(work.join(MANIFEST)).map_err(at)?).map_err(at)?;
    take_ownership(&root, &manifest).map_err(at)?;

    // Opened before the chroot, because afterwards there is no way back out to
    // where the build is looking for them.
    let result = std::fs::File::create(work.join(RESULT)).map_err(at)?;
    let mut status_file = std::fs::File::create(work.join(STATUS)).map_err(at)?;

    mount_the_system(&root)?;
    rustix::process::chroot(&root).map_err(|error| Error::Unavailable {
        why: format!("the tree could not become the root: {error}"),
    })?;
    std::env::set_current_dir("/").map_err(at)?;

    let status = Command::new(&command[0])
        .args(&command[1..])
        .status()
        .map_err(|error| Error::Refused {
            program: command[0].clone(),
            status: format!("could not be started: {error}"),
        })?;
    if !status.success() {
        // Through a handle opened before the chroot: the build's own directory
        // is not reachable from in here, and this is the one thing the build
        // cannot work out for itself.
        let _ = status_file.write_all(status.to_string().as_bytes());
        return Err(Error::Refused {
            program: command[0].clone(),
            status: status.to_string(),
        });
    }

    // Taken away before the tree is read, so that what comes back is the image
    // and not the machine it was built on.
    for mount in MOUNTS {
        let _ = rustix::mount::unmount(
            format!("/{mount}").as_str(),
            rustix::mount::UnmountFlags::DETACH,
        );
    }

    let produced = collect(Path::new("/"), MOUNTS).map_err(at)?;
    let everything: std::collections::BTreeSet<String> =
        produced.entries().keys().cloned().collect();
    let mut result = result;
    result
        .write_all(&crate::layer::encode(&produced, &everything))
        .map_err(at)?;
    result.flush().map_err(at)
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
        command: &[String],
        environment: &BTreeMap<String, String>,
    ) -> Result<Rootfs, atomos_modulekit::sandbox::Refusal> {
        Self::run(self, image, command, environment)
            .map_err(|error| atomos_modulekit::sandbox::Refusal(error.to_string()))
    }
}

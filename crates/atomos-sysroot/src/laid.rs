// SPDX-License-Identifier: Apache-2.0

//! The sysroot on disk: held to its components' pins ([`check`]), and laid
//! whole from what the build facility made of them ([`lay`]).
//!
//! **Held, not trusted.** Every file a pin names is read and its SHA-256
//! and mode compared, every link's target read: a sysroot with one byte
//! changed, a file missing or a link moved is refused, by the path it is
//! at. What is in the sysroot beyond its pins is no part of what is linked:
//! a build script only ever points the linker at the libraries the pins
//! name ([`crate::link`]).
//!
//! **Laid whole.** [`lay`] writes every component into a directory beside
//! the sysroot, holds it to the pins there, and only then moves the old
//! sysroot aside, renames the new one into its place and takes the old one
//! away: a sysroot is either the pins' or absent, never half of one -- a
//! stopped setup leaves the old one, or none, and a build refuses what is
//! not there. One laying at a time: a second waits on the first's lock,
//! a file beside the sysroot, and then lays its own.

use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use atomos_syscall_process::replacement::{Existing, Name, moved};

use crate::pin::{Entry, Pin};

/// What the facility made of one path a pin names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    /// A file, by its bytes and its mode.
    File {
        /// What is in it.
        bytes: Vec<u8>,
        /// Its permission bits.
        mode: u32,
    },
    /// A symbolic link to a name in its own directory.
    Link(String),
}

impl Content {
    /// The entry a pin names it by.
    #[must_use]
    pub fn entry(&self) -> Entry {
        match self {
            Self::File { bytes, mode } => Entry::File {
                mode: *mode & 0o777,
                sha256: atomos_cryptography::digest::content(bytes),
            },
            Self::Link(target) => Entry::Link {
                target: target.clone(),
            },
        }
    }
}

/// How a sysroot is not as its pins name it.
#[derive(Debug, thiserror::Error)]
pub enum Stale {
    /// No sysroot at all.
    #[error("there is no sysroot at {}", .0.display())]
    Absent(PathBuf),
    /// A path a pin names is not there.
    #[error("{component}'s {path} is not in the sysroot at {}", root.display())]
    Missing {
        /// The sysroot.
        root: PathBuf,
        /// The component that names it.
        component: String,
        /// The path.
        path: String,
    },
    /// A path is there as another thing, or with other bytes, another mode
    /// or another target.
    #[error("{component}'s {path} in the sysroot at {} is {found}, where its pin names {pinned}", root.display())]
    Changed {
        /// The sysroot.
        root: PathBuf,
        /// The component that names it.
        component: String,
        /// The path.
        path: String,
        /// What is there.
        found: String,
        /// What the pin names.
        pinned: String,
    },
    /// A path could not be read.
    #[error("reading {}", path.display())]
    Unread {
        /// Where.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
}

/// Why a sysroot was not laid.
#[derive(Debug, thiserror::Error)]
pub enum Unlaid {
    /// The facility made nothing at a path a pin names.
    #[error("the facility's {component} has nothing at {path}, which its pin names")]
    Lacking {
        /// The component.
        component: String,
        /// The path.
        path: String,
    },
    /// The facility made something else than the pin names: its build is
    /// not the pinned one.
    #[error("the facility's {component} has {made} at {path}, where its pin names {pinned}")]
    Differs {
        /// The component.
        component: String,
        /// The path.
        path: String,
        /// What it made.
        made: String,
        /// What the pin names.
        pinned: String,
    },
    /// The facility made more than the pin names of the sysroot's paths.
    #[error("the facility's {component} has {path}, which its pin does not name")]
    Unpinned {
        /// The component.
        component: String,
        /// The path.
        path: String,
    },
    /// The directory could not be written.
    #[error("writing {}", path.display())]
    Written {
        /// Where.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// The old sysroot, or a part an earlier laying left, could not be
    /// taken away.
    #[error(transparent)]
    Removed(#[from] atomos_removal::Error),
    /// What was written is not what the pins name.
    #[error(transparent)]
    Stale(#[from] Stale),
}

/// Whether the sysroot at `root` holds everything `pin` names, as it names
/// it.
///
/// # Errors
///
/// [`Stale`], naming the first path of the pin, in its order, that is not.
pub fn check(root: &Path, pin: &Pin) -> Result<(), Stale> {
    present(root)?;
    for (path, pinned) in &pin.entries {
        held(root, pin, (path, pinned))?;
    }
    Ok(())
}

/// What the sysroot at `root` holds of `pin`, held to it: each path the pin
/// names, read back as [`lay`] takes it -- so that a component laid as its
/// pin is carried into a new sysroot as it is, never built again.
///
/// # Errors
///
/// [`Stale`], as [`check`] says it.
pub fn taken(root: &Path, pin: &Pin) -> Result<std::collections::BTreeMap<String, Content>, Stale> {
    present(root)?;
    pin.entries
        .iter()
        .map(|(path, pinned)| Ok((path.clone(), held(root, pin, (path, pinned))?)))
        .collect()
}

/// Whether there is a sysroot at `root` at all.
fn present(root: &Path) -> Result<(), Stale> {
    if root.is_dir() {
        Ok(())
    } else {
        Err(Stale::Absent(root.to_owned()))
    }
}

/// What is at `path` of the sysroot at `root`, which `pin` names `pinned`:
/// read, and held to it.
fn held(root: &Path, pin: &Pin, (path, pinned): (&str, &Entry)) -> Result<Content, Stale> {
    let at = root.join(path);
    let changed = |found: String| Stale::Changed {
        root: root.to_owned(),
        component: pin.component.clone(),
        path: path.to_owned(),
        found,
        pinned: said(pinned),
    };
    let unread = |source| Stale::Unread {
        path: at.clone(),
        source,
    };
    let metadata = match std::fs::symlink_metadata(&at) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(Stale::Missing {
                root: root.to_owned(),
                component: pin.component.clone(),
                path: path.to_owned(),
            });
        }
        Err(source) => return Err(unread(source)),
    };
    let content = if metadata.is_symlink() {
        let target = std::fs::read_link(&at).map_err(unread)?;
        Content::Link(target.to_string_lossy().into_owned())
    } else if metadata.is_file() {
        Content::File {
            bytes: std::fs::read(&at).map_err(unread)?,
            mode: metadata.permissions().mode() & 0o777,
        }
    } else {
        return Err(changed("a directory".to_owned()));
    };
    let found = content.entry();
    if found == *pinned {
        Ok(content)
    } else {
        Err(changed(said(&found)))
    }
}

/// What an entry is, said.
fn said(entry: &Entry) -> String {
    match entry {
        Entry::File { mode, sha256 } => {
            format!(
                "a file of mode {mode:04o} and SHA-256 {}",
                hex::encode(sha256)
            )
        }
        Entry::Link { target } => format!("a link to {target}"),
    }
}

/// One component, as [`lay`] takes it: its pin, and what the facility made
/// of each path of the sysroot -- every path [`crate::is_development`]
/// takes of its result.
#[derive(Debug, Clone, Copy)]
pub struct Made<'a> {
    /// The pin.
    pub pin: &'a Pin,
    /// What the facility made.
    pub made: &'a std::collections::BTreeMap<String, Content>,
}

/// The sysroot at `root` laid whole from `components`: each made exactly
/// as its pin names it, written beside `root`, held to the pins there, and
/// renamed into its place, the old one moved aside first and taken away
/// after -- under the lock `<root>.lock`, which a laying beside this one
/// waits for.
///
/// # Errors
///
/// [`Unlaid`]: a component made otherwise than pinned, or a file that
/// could not be written or taken away.
pub fn lay(root: &Path, components: &[Made<'_>]) -> Result<(), Unlaid> {
    for Made { pin, made } in components {
        agrees(pin, made)?;
    }
    let beside = |suffix: &str| {
        let mut name = root.as_os_str().to_owned();
        name.push(suffix);
        PathBuf::from(name)
    };
    let (part, old, guard) = (beside(".part"), beside(".old"), beside(".lock"));
    let parent = root.parent().unwrap_or(root);
    std::fs::create_dir_all(parent).map_err(unwritten(parent))?;
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&guard)
        .map_err(unwritten(&guard))?;
    let _held =
        atomos_syscall_process::locked::Locked::exclusive(lock).map_err(unwritten(&guard))?;
    atomos_removal::taken_away(&part)?;
    for Made { pin, made } in components {
        for path in pin.entries.keys() {
            let at = part.join(path);
            made.get(path)
                .map_or(Ok(()), |content| write(&at, content))
                .map_err(unwritten(&at))?;
        }
    }
    for Made { pin, .. } in components {
        check(&part, pin)?;
    }
    atomos_removal::absent(&old)?;
    if std::fs::symlink_metadata(root).is_ok() {
        moved(Name::path(root), Name::path(&old), Existing::Refused).map_err(unwritten(root))?;
    }
    moved(Name::path(&part), Name::path(root), Existing::Refused).map_err(unwritten(root))?;
    Ok(atomos_removal::taken_away(&old)?)
}

/// How a path that could not be written is said.
fn unwritten(path: &Path) -> impl FnOnce(std::io::Error) -> Unlaid + '_ {
    move |source| Unlaid::Written {
        path: path.to_owned(),
        source,
    }
}

/// Whether `made` is exactly what `pin` names: every path there as named,
/// and no other.
fn agrees(pin: &Pin, made: &std::collections::BTreeMap<String, Content>) -> Result<(), Unlaid> {
    for (path, pinned) in &pin.entries {
        let content = made.get(path).ok_or_else(|| Unlaid::Lacking {
            component: pin.component.clone(),
            path: path.clone(),
        })?;
        let entry = content.entry();
        if entry != *pinned {
            return Err(Unlaid::Differs {
                component: pin.component.clone(),
                path: path.clone(),
                made: said(&entry),
                pinned: said(pinned),
            });
        }
    }
    if let Some(path) = made.keys().find(|path| !pin.entries.contains_key(*path)) {
        return Err(Unlaid::Unpinned {
            component: pin.component.clone(),
            path: path.clone(),
        });
    }
    Ok(())
}

/// `content` written at `at`, its directories made first.
fn write(at: &Path, content: &Content) -> Result<(), std::io::Error> {
    std::fs::create_dir_all(at.parent().unwrap_or(at))?;
    match content {
        Content::File { bytes, mode } => {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(*mode & 0o777)
                .open(at)?;
            file.write_all(bytes)?;
            // The mode as named, whatever the mask.
            file.set_permissions(std::fs::Permissions::from_mode(*mode & 0o777))?;
            file.sync_all()
        }
        Content::Link(target) => std::os::unix::fs::symlink(target, at),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt as _;

    use super::{Content, Made, Stale, Unlaid, check, lay, taken};
    use crate::pin::Pin;

    /// What the facility made of a component of two files and a link.
    fn made() -> BTreeMap<String, Content> {
        BTreeMap::from([
            (
                "usr/include/libzfs/libzfs.h".to_owned(),
                Content::File {
                    bytes: b"/* libzfs */\n".to_vec(),
                    mode: 0o644,
                },
            ),
            (
                "usr/lib/x86_64-linux-gnu/libzfs.so".to_owned(),
                Content::Link("libzfs.so.7.0.0".to_owned()),
            ),
            (
                "usr/lib/x86_64-linux-gnu/libzfs.so.7.0.0".to_owned(),
                Content::File {
                    bytes: b"\x7fELF libzfs".to_vec(),
                    mode: 0o755,
                },
            ),
        ])
    }

    /// The pin of [`made`].
    fn pinned(made: &BTreeMap<String, Content>) -> Pin {
        let entries = made
            .iter()
            .map(|(path, content)| (path.clone(), content.entry()))
            .collect();
        Pin::new("openzfs", "2.4.5", entries)
    }

    /// A sysroot laid from [`made`], in a directory of its own.
    fn laid() -> (tempfile::TempDir, std::path::PathBuf, Pin) {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path().join("sysroot");
        let made = made();
        let pin = pinned(&made);
        lay(
            &root,
            &[Made {
                pin: &pin,
                made: &made,
            }],
        )
        .expect("laid");
        (directory, root, pin)
    }

    #[test]
    fn a_sysroot_is_laid_as_its_pin_names_it_and_held_to_it() {
        // Requirement: the sysroot is laid from the facility's results and
        // verified (zfssysroot, item 1). Technique: lay, then read back.
        // Oracle: the pin, and the files' own bytes.
        let (_directory, root, pin) = laid();
        check(&root, &pin).expect("as pinned");
        let library = root.join("usr/lib/x86_64-linux-gnu/libzfs.so.7.0.0");
        assert_eq!(std::fs::read(&library).expect("read"), b"\x7fELF libzfs");
        let mode = std::fs::metadata(&library)
            .expect("there")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o755);
        assert_eq!(
            std::fs::read_link(root.join("usr/lib/x86_64-linux-gnu/libzfs.so")).expect("a link"),
            std::path::Path::new("libzfs.so.7.0.0")
        );
        assert!(
            !root.with_file_name("sysroot.part").exists(),
            "nothing left beside it"
        );
    }

    #[test]
    fn a_sysroot_with_one_byte_changed_is_refused_by_the_path_it_is_at() {
        // Requirement: a sysroot with one byte changed is refused
        // (zfssysroot, Tests). Technique: a fault injected after laying.
        // Oracle: the file's pinned SHA-256.
        let (_directory, root, pin) = laid();
        let library = root.join("usr/lib/x86_64-linux-gnu/libzfs.so.7.0.0");
        let mut bytes = std::fs::read(&library).expect("read");
        bytes[0] ^= 1;
        std::fs::write(&library, bytes).expect("changed");
        let refused = check(&root, &pin).expect_err("refused");
        assert!(
            matches!(&refused, Stale::Changed { path, .. } if path == "usr/lib/x86_64-linux-gnu/libzfs.so.7.0.0"),
            "{refused:?}"
        );
        assert!(
            refused
                .to_string()
                .contains("where its pin names a file of mode 0755")
        );
    }

    #[test]
    fn a_missing_file_a_moved_link_another_mode_or_no_sysroot_is_refused() {
        // Requirement: a stale sysroot is refused (zfssysroot, item 3).
        // Technique: one fault per kind. Oracle: the pin.
        let (_directory, root, pin) = laid();
        let header = root.join("usr/include/libzfs/libzfs.h");
        std::fs::set_permissions(&header, std::fs::Permissions::from_mode(0o600)).expect("mode");
        assert!(
            matches!(check(&root, &pin), Err(Stale::Changed { found, .. }) if found.contains("0600"))
        );
        std::fs::remove_file(&header).expect("removed");
        assert!(
            matches!(check(&root, &pin), Err(Stale::Missing { path, .. }) if path.ends_with("libzfs.h"))
        );

        let (_directory, root, pin) = laid();
        let link = root.join("usr/lib/x86_64-linux-gnu/libzfs.so");
        std::fs::remove_file(&link).expect("removed");
        std::os::unix::fs::symlink("/usr/lib/x86_64-linux-gnu/libzfs.so.7", &link).expect("moved");
        assert!(
            matches!(check(&root, &pin), Err(Stale::Changed { found, .. }) if found == "a link to /usr/lib/x86_64-linux-gnu/libzfs.so.7")
        );
        std::fs::remove_file(&link).expect("removed");
        std::fs::create_dir(&link).expect("a directory");
        assert!(
            matches!(check(&root, &pin), Err(Stale::Changed { found, .. }) if found == "a directory")
        );

        assert!(matches!(
            check(&root.join("none"), &pin),
            Err(Stale::Absent(_))
        ));
    }

    #[test]
    fn a_facility_result_other_than_pinned_lays_nothing_and_keeps_the_old_sysroot() {
        // Requirement: laid by content key, verified (zfssysroot, item 1):
        // only the pinned build is laid. Technique: three faulty results.
        // Oracle: the pin; the earlier sysroot as it was.
        let (_directory, root, pin) = laid();
        let mut other = made();
        other.insert(
            "usr/lib/x86_64-linux-gnu/libzfs.so.7.0.0".to_owned(),
            Content::File {
                bytes: b"\x7fELF another build".to_vec(),
                mode: 0o755,
            },
        );
        let refused = lay(
            &root,
            &[Made {
                pin: &pin,
                made: &other,
            }],
        )
        .expect_err("refused");
        assert!(matches!(refused, Unlaid::Differs { .. }), "{refused:?}");

        let mut lacking = made();
        lacking.remove("usr/include/libzfs/libzfs.h");
        let refused = lay(
            &root,
            &[Made {
                pin: &pin,
                made: &lacking,
            }],
        )
        .expect_err("refused");
        assert!(matches!(refused, Unlaid::Lacking { .. }), "{refused:?}");

        let mut more = made();
        more.insert(
            "usr/include/libzfs/more.h".to_owned(),
            Content::Link("x".to_owned()),
        );
        let refused = lay(
            &root,
            &[Made {
                pin: &pin,
                made: &more,
            }],
        )
        .expect_err("refused");
        assert!(
            refused
                .to_string()
                .contains("has usr/include/libzfs/more.h, which its pin does not name"),
            "{}",
            atomos_error::said(&refused)
        );
        check(&root, &pin).expect("the old sysroot as it was");
    }

    #[test]
    fn a_new_laying_replaces_the_old_sysroot_whole() {
        // Requirement: a sysroot is the pins' or absent. Technique: lay
        // over a sysroot holding a file no pin names. Oracle: the pins.
        let (_directory, root, pin) = laid();
        std::fs::write(root.join("left"), b"from before").expect("written");
        let made = made();
        lay(
            &root,
            &[Made {
                pin: &pin,
                made: &made,
            }],
        )
        .expect("laid again");
        assert!(!root.join("left").exists());
        check(&root, &pin).expect("as pinned");
    }

    #[test]
    fn a_part_that_cannot_be_written_is_said_by_its_path() {
        // Requirement: every failure says where. Technique: a component
        // whose file lies beneath another of its files, which the system
        // refuses. Oracle: the path, and the old sysroot as it was.
        let (directory, root, pin) = laid();
        let mut nested = made();
        nested.insert(
            "usr/include/libzfs/libzfs.h/nested.h".to_owned(),
            Content::File {
                bytes: Vec::new(),
                mode: 0o644,
            },
        );
        let nested_pin = pinned(&nested);
        let refused = lay(
            &root,
            &[Made {
                pin: &nested_pin,
                made: &nested,
            }],
        )
        .expect_err("refused");
        assert!(
            matches!(&refused, Unlaid::Written { path, .. }
                if *path == directory.path().join("sysroot.part/usr/include/libzfs/libzfs.h/nested.h")),
            "{refused:?}"
        );
        check(&root, &pin).expect("the old sysroot as it was");
    }

    #[test]
    fn a_path_that_cannot_be_read_is_said_by_its_path() {
        // Requirement: every failure says where. Technique: a directory of
        // the sysroot replaced by a file, so that a path beneath it cannot
        // be looked at. Oracle: the path.
        let (_directory, root, pin) = laid();
        let headers = root.join("usr/include/libzfs");
        std::fs::remove_dir_all(&headers).expect("removed");
        std::fs::write(&headers, b"").expect("a file in its place");
        let refused = check(&root, &pin).expect_err("refused");
        assert!(
            matches!(&refused, Stale::Unread { path, .. } if *path == headers.join("libzfs.h")),
            "{refused:?}"
        );
    }

    #[test]
    fn a_laying_beside_another_waits_for_its_lock_and_lays_after_it() {
        // Requirement: two layings at once do not undo each other.
        // Technique: the lock held by the test while a laying runs on
        // another thread. Oracle: the kernel's own list of locks, which
        // names the laying blocked on the lock's inode before anything
        // moved; and the sysroot as pinned after.
        use atomos_testkit::timeout::Timeout;

        let (directory, root, pin) = laid();
        let lock = directory.path().join("sysroot.lock");
        let guard = atomos_syscall_process::locked::Locked::exclusive(
            std::fs::File::open(&lock).expect("the lock"),
        )
        .expect("held");
        std::fs::write(root.join("left"), b"from before").expect("written");
        let inode = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&lock).expect("there"));
        let (blocked, process) = (format!(":{inode} "), format!(" {} ", std::process::id()));
        std::thread::scope(|scope| {
            let laying = scope.spawn(|| {
                let made = made();
                lay(
                    &root,
                    &[Made {
                        pin: &pin,
                        made: &made,
                    }],
                )
            });
            // A waiter's line names its process and the lock's inode, looked
            // for a poll apart, leaving the processor to the waiter.
            let until = std::time::Instant::now() + Timeout::Answer.duration();
            while !std::fs::read_to_string("/proc/locks")
                .expect("the kernel's locks")
                .lines()
                .any(|line| {
                    line.contains("-> FLOCK") && line.contains(&blocked) && line.contains(&process)
                })
            {
                assert!(
                    std::time::Instant::now() < until,
                    "the laying never blocked on the lock"
                );
                #[expect(
                    clippy::disallowed_methods,
                    reason = "no event says a process waits on a lock: /proc/locks is read every 5 ms until it shows the waiter"
                )]
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            // Blocked, it has moved nothing.
            assert!(root.join("left").exists());
            assert!(!directory.path().join("sysroot.part").exists());
            drop(guard);
            laying.join().expect("the laying ended").expect("laid");
        });
        assert!(!root.join("left").exists());
        check(&root, &pin).expect("as pinned");
        for left in ["sysroot.part", "sysroot.old"] {
            assert!(!directory.path().join(left).exists(), "{left}");
        }
    }

    #[test]
    fn a_component_laid_as_its_pin_is_taken_back_as_it_was_made() {
        // Requirement: a component already laid is carried into a new
        // sysroot, never built again (zfssysroot, item 4). Technique: a
        // laid sysroot read back, then one fault. Oracle: what was laid.
        let (_directory, root, pin) = laid();
        assert_eq!(taken(&root, &pin).expect("as pinned"), made());
        std::fs::remove_file(root.join("usr/include/libzfs/libzfs.h")).expect("removed");
        assert!(matches!(taken(&root, &pin), Err(Stale::Missing { .. })));
        assert!(matches!(
            taken(&root.join("none"), &pin),
            Err(Stale::Absent(_))
        ));
    }
}

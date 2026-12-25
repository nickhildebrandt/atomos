// SPDX-License-Identifier: Apache-2.0

//! A running build's hold on its cache: a [`Lease`], taken before the build
//! reads or keeps anything and given up when it ends.
//!
//! A lease is a file in the cache's `leases/` directory that its build holds
//! locked. While it is locked, a collection takes nothing that was used since
//! it was taken, nor anything the root of its anchor reaches -- what the
//! build is likely to want next -- not even to keep under a cap
//! ([`crate::collection`]). A command that builds a project's machines one
//! after another holds one lease that names the **project** for all of
//! them, taken before any of them collects: every root of that project,
//! dead or not, is wanted while it is held -- the roots an earlier checkout
//! of the project left, somewhere else and since gone, reach what each of
//! its machines is about to ask for. Whatever the build reads or keeps is marked used
//! as it is, so that its lease covers it the moment it does, and a build
//! never loses an entry it holds to a build that ends beside it. Nix's
//! temporary roots, kept for the same reason: a build in progress has not
//! registered what it holds, and a garbage collector that only read the
//! registered roots would take it.
//!
//! The lock is the kernel's, on the open file (flock(2)): a build that is
//! killed gives it up with its last descriptor, and the next collection
//! finds the file unlocked and takes it away. A lease is made where no
//! collection takes it -- unnamed, or under a name of its own starting with a
//! dot ([`atomos_syscall_process::replacement::Replacement`]) -- locked, and only then given its
//! own name, so that no collection ever finds a lease not yet locked and takes
//! it for one left.
//! Which is why no lease is taken on a cache whose filesystem's locks are
//! not the kernel's own ([`crate::suited`]): NFS emulates flock(2) with a
//! lock of the process, and a collection in the build's own process would
//! find the build's lease free, take it away, and release it.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use atomos_syscall_process::replacement::{Attributes, Existing, Replacement};

use crate::Error;
use crate::roots::{self, Anchor};

/// The directory, inside a cache, its leases are in.
pub const DIRECTORY: &str = "leases";

/// Leases' names, unique within this process; across processes by the
/// process's id.
static SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// A running build's hold on its cache, given up when it is dropped.
#[derive(Debug)]
pub struct Lease {
    path: PathBuf,
    /// Held locked for as long as the lease is, let go by name once its
    /// file is taken away (§5d rule 42).
    _file: atomos_syscall_process::locked::Locked,
}

impl Lease {
    /// A lease of the cache at `cache`, for a build whose root is anchored
    /// at `anchor`, where it says, and for a command that builds the
    /// machines of the project named `project`, where it says.
    ///
    /// # Errors
    ///
    /// [`Error::Unsuited`], where the cache is not one a lease holds on
    /// ([`crate::suited`]); [`Error::Unusable`], naming the directory, where
    /// a lease cannot be made or locked there.
    pub fn taken(
        cache: &Path,
        anchor: Option<&Anchor>,
        project: Option<&str>,
    ) -> Result<Self, Error> {
        let directory = cache.join(DIRECTORY);
        let unusable = |source| Error::Unusable {
            path: directory.display().to_string(),
            source,
        };
        std::fs::create_dir_all(&directory).map_err(unusable)?;
        crate::suited(cache)?;
        // Ordering: Relaxed -- a sequence that makes names unique; the read-modify-write
        // alone yields distinct values, and no other data is published through it.
        let name = format!(
            "{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        );
        let path = directory.join(&name);
        let made = || -> std::io::Result<atomos_syscall_process::locked::Locked> {
            // A name taken is a killed build's lease, its process's id
            // given again: replaced.
            let replacement =
                Replacement::beside(&path, Attributes::mode(0o644), Existing::Replaced)?;
            // Locked through a descriptor of its own, which holds the lock
            // once the replacement's goes with its commit. Waited for: a
            // collection may hold one under a name of its own shared for a
            // moment, asking whether anybody holds it.
            let file =
                atomos_syscall_process::locked::Locked::exclusive(replacement.file().try_clone()?)?;
            if let Some(anchor) = anchor {
                let anchor = match anchor {
                    Anchor::File(path) => Anchor::File(std::path::absolute(path)?),
                    named @ Anchor::Named(_) => named.clone(),
                };
                file.file()
                    .write_all(format!("{}\n", roots::anchor_line(&anchor)).as_bytes())?;
            }
            if let Some(project) = project {
                file.file()
                    .write_all(format!("{}\n", project_line(project)).as_bytes())?;
            }
            replacement.commit()?;
            Ok(file)
        };
        let file = made().map_err(unusable)?;
        Ok(Self { path, _file: file })
    }
}

impl Drop for Lease {
    /// Taken away, then let go: a collection that opened it before it went
    /// finds it locked, one after finds nothing.
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// A lease a running build holds, as a collection finds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Held {
    /// When it was taken.
    pub(crate) since: std::time::SystemTime,
    /// What its build's root is anchored at, where it said.
    pub(crate) anchor: Option<Anchor>,
    /// The project whose machines its command builds, by its name, where
    /// it said.
    pub(crate) project: Option<String>,
}

/// The line that names a lease's project: `project <name>`, the name's
/// bytes in hexadecimal.
fn project_line(project: &str) -> String {
    format!("project {}", atomos_hexadecimal::encode(project.as_bytes()))
}

/// What a held lease's file says: its anchor's line, then its project's,
/// each where it has one; a line that is neither names nothing.
fn said(text: &str) -> (Option<Anchor>, Option<String>) {
    let mut lines = text.lines().peekable();
    let anchor = lines
        .next_if(|line| !line.starts_with("project "))
        .and_then(|line| roots::anchor_read(line, 1).ok());
    let project = lines
        .next()
        .and_then(|line| line.strip_prefix("project "))
        .and_then(|name| atomos_hexadecimal::decode::<Vec<u8>>(name).ok())
        .and_then(|name| String::from_utf8(name).ok());
    (anchor, project)
}

/// Every lease of the cache at `cache` that a running build holds; where
/// `tidying`, those nobody holds any more -- their build was killed -- taken
/// away, and so is a lease's file a crash left before it was named, once it
/// is a day old. A rehearsal tidies nothing: it writes nothing.
pub(crate) fn held(cache: &Path, now: std::time::SystemTime, tidying: bool) -> Vec<Held> {
    let directory = cache.join(DIRECTORY);
    let mut held = Vec::new();
    for (path, metadata) in crate::children(&directory) {
        if !metadata.is_file() {
            continue;
        }
        let dotted = path
            .file_name()
            .is_some_and(|name| name.as_encoded_bytes().starts_with(b"."));
        let Ok(file) = std::fs::File::open(&path) else {
            continue;
        };
        // Asked shared, and let go at once: a build's lease that a program
        // started meanwhile carries a copy of is the build's to take again.
        match atomos_syscall_process::locked::Locked::try_shared(file) {
            Err(atomos_syscall_process::locked::Untaken::Held(_)) if !dotted => {
                let (anchor, project) = std::fs::read_to_string(&path)
                    .as_deref()
                    .map_or((None, None), said);
                held.push(Held {
                    since: crate::used(&metadata),
                    anchor,
                    project,
                });
            }
            Ok(_asked) if tidying && (!dotted || crate::abandoned_by(&metadata, now)) => {
                let _ = std::fs::remove_file(&path);
            }
            // Being made, or not to be asked about: not this collection's to
            // take, and no build's to protect -- one being made has used
            // nothing yet.
            _ => {}
        }
    }
    held
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{DIRECTORY, Lease, held};
    use crate::roots::Anchor;

    fn workspace() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-lease-")
            .tempdir()
            .expect("a directory of the test's own")
    }

    #[test]
    fn a_lease_is_held_while_it_is_and_gone_when_it_is_given_up() {
        let cache = workspace();
        let now = std::time::SystemTime::now();
        let anchor = Anchor::File(PathBuf::from("/srv/gw.manifest.json"));
        let lease = Lease::taken(cache.path(), Some(&anchor), None).expect("taken");
        let named = Lease::taken(cache.path(), Some(&Anchor::Named("scan".to_owned())), None)
            .expect("taken");
        let bare = Lease::taken(cache.path(), None, None).expect("taken");
        // A command's, for a project's machines: a name of any text, a line
        // break and a space among it.
        let commanding = Lease::taken(cache.path(), None, Some("office\n2 ")).expect("taken");
        let both = Lease::taken(cache.path(), Some(&anchor), Some("lobby")).expect("taken");
        let found = held(cache.path(), now, true);
        assert_eq!(found.len(), 5, "{found:?}");
        let mut said: Vec<(Option<Anchor>, Option<String>)> = found
            .into_iter()
            .map(|held| (held.anchor, held.project))
            .collect();
        said.sort();
        assert_eq!(
            said,
            [
                (None, None),
                (None, Some("office\n2 ".to_owned())),
                (Some(anchor.clone()), None),
                (Some(anchor), Some("lobby".to_owned())),
                (Some(Anchor::Named("scan".to_owned())), None),
            ]
        );
        drop((lease, named, bare, commanding, both));
        assert_eq!(held(cache.path(), now, true).len(), 0);
        assert_eq!(
            std::fs::read_dir(cache.path().join(DIRECTORY))
                .expect("there")
                .count(),
            0,
            "nothing left"
        );
    }

    #[test]
    fn a_lease_s_file_says_its_anchor_and_its_project_and_a_line_it_cannot_read_says_nothing() {
        // Technique: equivalence classes of a lease's lines. Oracle: the
        // format `Lease::taken` writes, read by `said`.
        let anchor = Anchor::File(PathBuf::from("/srv/gw.manifest.json"));
        let anchor_line = crate::roots::anchor_line(&anchor);
        let project = super::project_line("office");
        assert_eq!(super::said(""), (None, None));
        assert_eq!(
            super::said(&format!("{anchor_line}\n")),
            (Some(anchor.clone()), None)
        );
        assert_eq!(
            super::said(&format!("{project}\n")),
            (None, Some("office".to_owned()))
        );
        assert_eq!(
            super::said(&format!("{anchor_line}\n{project}\n")),
            (Some(anchor), Some("office".to_owned()))
        );
        // Neither an anchor nor a project; a name that is no hexadecimal,
        // or no text.
        assert_eq!(super::said("held\n"), (None, None));
        assert_eq!(super::said("project zz\n"), (None, None));
        assert_eq!(super::said("project ff\n"), (None, None));
    }

    #[test]
    fn a_lease_nobody_holds_is_taken_away_and_one_being_made_is_left_alone() {
        let cache = workspace();
        let now = std::time::SystemTime::now();
        let directory = cache.path().join(DIRECTORY);
        std::fs::create_dir_all(&directory).expect("made");
        // A killed build's: its lock went with it.
        std::fs::write(directory.join("4242-0"), b"").expect("written");
        // One being made, not locked yet, and one a crash left a day ago.
        std::fs::write(directory.join(".4243-0"), b"").expect("written");
        let left = directory.join(".4244-0");
        std::fs::write(&left, b"").expect("written");
        std::fs::File::options()
            .write(true)
            .open(&left)
            .and_then(|file| file.set_modified(now - std::time::Duration::from_hours(48)))
            .expect("aged");
        // Not a file at all.
        std::fs::create_dir(directory.join("4245-0")).expect("made");
        assert_eq!(held(cache.path(), now, true).len(), 0);
        let mut kept: Vec<String> = std::fs::read_dir(&directory)
            .expect("there")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        kept.sort();
        assert_eq!(kept, [".4243-0", "4245-0"]);
    }

    #[test]
    fn a_lease_that_cannot_be_made_names_where() {
        let cache = workspace();
        std::fs::write(cache.path().join(DIRECTORY), b"a file in the way").expect("written");
        let error = Lease::taken(cache.path(), None, None).expect_err("no directory for it");
        assert!(
            error.to_string().ends_with(DIRECTORY),
            "{}",
            atomos_error::said(&error)
        );
    }
}

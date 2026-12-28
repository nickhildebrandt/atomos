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
//!
//! A lease's file names the build that holds it ([`Holder`]): a line of
//! what its root is anchored at and a line of its command's project, each
//! where it has one and each ended by its line break -- written before the
//! lease is named ([`Holder::written`]), and read by every collection that
//! finds it held ([`read`]), which refuses a file of any other form -- a
//! line it cannot read, or one cut short before its line break --, the
//! lease then held and naming nothing.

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
            let holder = Holder {
                anchor: anchor
                    .map(|anchor| match anchor {
                        Anchor::File(path) => std::path::absolute(path).map(Anchor::File),
                        named @ Anchor::Named(_) => Ok(named.clone()),
                    })
                    .transpose()?,
                project: project.map(str::to_owned),
            };
            file.file().write_all(holder.written().as_bytes())?;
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

/// What a lease's file says of the build that holds it: what its root is
/// anchored at, and the project whose machines its command builds, each
/// where it says one. Written by [`Holder::written`] when a lease is taken,
/// read by [`read`] when a collection finds it held.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Holder {
    /// What its build's root is anchored at, where it says.
    pub anchor: Option<Anchor>,
    /// The project whose machines its command builds, by its name, where
    /// it says.
    pub project: Option<String>,
}

impl Holder {
    /// The lease's file, as [`read`] reads it: its anchor's line, as a
    /// root's file writes it -- `anchor <path>`, the path's bytes in
    /// hexadecimal, or `named <name>` -- then its project's line,
    /// `project <name>`, the name's bytes in hexadecimal; each where it has
    /// one, and each ended by its line break.
    #[must_use]
    pub fn written(&self) -> String {
        let mut text = String::new();
        if let Some(anchor) = &self.anchor {
            text.push_str(&roots::anchor_line(anchor));
            text.push('\n');
        }
        if let Some(project) = &self.project {
            text.push_str(&project_line(project));
            text.push('\n');
        }
        text
    }
}

/// The line that names a lease's project: `project <name>`, the name's
/// bytes in hexadecimal.
fn project_line(project: &str) -> String {
    format!("project {}", atomos_hexadecimal::encode(project.as_bytes()))
}

/// Why a lease's file names no holder: the line, from 1, that is not the
/// line its place takes, or that no line break ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("line {line} of a lease is no line of one: {why}")]
pub struct Unread {
    /// The line's number, from 1.
    pub line: usize,
    /// What it is instead.
    pub why: &'static str,
}

/// The holder a lease's file `text` names, as [`Holder::written`] writes
/// it: its anchor's line, then its project's, each where it has one, and
/// each ended by its line break -- the one form its writer writes.
///
/// # Errors
///
/// [`Unread`] at the first line that is neither -- an anchor no root can
/// have, a project's name that is no hexadecimal or no text, a line after
/// the project's -- or that no line break ends: a line a crash cut short,
/// so that a project's name or an anchor's path cut short is never read as
/// a shorter one. A lease whose file does not read is held all the same,
/// and names nothing.
pub fn read(text: &str) -> Result<Holder, Unread> {
    let mut holder = Holder::default();
    for (index, line) in text.split_inclusive('\n').enumerate() {
        let refused = |why| Unread {
            line: index + 1,
            why,
        };
        let line = line
            .strip_suffix('\n')
            .ok_or_else(|| refused("no line break ends it"))?;
        if holder.project.is_some() {
            return Err(refused("a line after the project's"));
        }
        match line.strip_prefix("project ") {
            Some(name) => {
                let name = atomos_hexadecimal::decode::<Vec<u8>>(name)
                    .ok()
                    .and_then(|name| String::from_utf8(name).ok())
                    .ok_or_else(|| refused("a project's name that is no text in hexadecimal"))?;
                holder.project = Some(name);
            }
            None if index == 0 => {
                holder.anchor = Some(
                    roots::anchor_read(line, 1)
                        .map_err(|_| refused("neither an anchor nor a project"))?,
                );
            }
            None => return Err(refused("an anchor after the first line")),
        }
    }
    Ok(holder)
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
                // A file that does not read names nothing: the lease's
                // lock is what holds, and its file only says for whom.
                let Holder { anchor, project } = std::fs::read_to_string(&path)
                    .ok()
                    .and_then(|text| read(&text).ok())
                    .unwrap_or_default();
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

    use super::{DIRECTORY, Holder, Lease, held, read};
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
        // format `Holder::written` writes, read by `read`; a file that does
        // not read names nothing where `held` finds it.
        let anchor = Anchor::File(PathBuf::from("/srv/gw.manifest.json"));
        let anchor_line = crate::roots::anchor_line(&anchor);
        let project = super::project_line("office");
        let holder = |anchor: Option<&Anchor>, project: Option<&str>| Holder {
            anchor: anchor.cloned(),
            project: project.map(str::to_owned),
        };
        assert_eq!(read(""), Ok(holder(None, None)));
        assert_eq!(
            read(&format!("{anchor_line}\n")),
            Ok(holder(Some(&anchor), None))
        );
        assert_eq!(
            read(&format!("{project}\n")),
            Ok(holder(None, Some("office")))
        );
        assert_eq!(
            read(&format!("{anchor_line}\n{project}\n")),
            Ok(holder(Some(&anchor), Some("office")))
        );
        // Neither an anchor nor a project; a name that is no hexadecimal,
        // or no text; a line after the project's, an anchor after the
        // first line.
        let refused = |line, why| Err(super::Unread { line, why });
        assert_eq!(
            read("held\n"),
            refused(1, "neither an anchor nor a project")
        );
        let unnamed = "a project's name that is no text in hexadecimal";
        assert_eq!(read("project zz\n"), refused(1, unnamed));
        assert_eq!(read("project ff\n"), refused(1, unnamed));
        assert_eq!(
            read(&format!("held\n{project}\n")),
            refused(1, "neither an anchor nor a project")
        );
        assert_eq!(
            read(&format!("{project}\n{project}\n")),
            refused(2, "a line after the project's")
        );
        assert_eq!(
            read(&format!("{project}\n{anchor_line}\n")),
            refused(2, "a line after the project's")
        );
        assert_eq!(
            read(&format!("{anchor_line}\n{anchor_line}\n")),
            refused(2, "an anchor after the first line")
        );
    }

    #[test]
    fn a_lease_s_file_is_its_lines_each_ended_and_a_line_cut_before_its_end_says_nothing() {
        // Technique: boundary values -- each line whole, and cut a byte
        // before its line break. Oracle: `read`'s documentation: a line
        // counts only where its line break ends it, so that a name cut short
        // is never read as a shorter one.
        let anchor = Anchor::Named("scan".to_owned());
        let both = Holder {
            anchor: Some(anchor),
            project: Some("office".to_owned()),
        };
        assert_eq!(both.written(), "named scan\nproject 6f6666696365\n");
        assert_eq!(Holder::default().written(), "");
        let cut = |line| {
            Err(super::Unread {
                line,
                why: "no line break ends it",
            })
        };
        assert_eq!(read("named scan"), cut(1));
        assert_eq!(read("named scan\nproject 6f6666"), cut(2));
        assert_eq!(read("project 6f6666696365"), cut(1));
        assert_eq!(read(&both.written()), Ok(both));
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

// SPDX-License-Identifier: Apache-2.0

//! The GUID of each pool the machine created, kept on the ESP it booted
//! from (Q-370): what binds a pool to the machine, so that its import takes
//! that pool and no other of the same name.
//!
//! It is kept where the machine's ID is (Q-130), in [`FILE`] beside
//! `machine.id`: the one place of the machine's own that outlasts a boot
//! and is open before any pool is imported -- the root is the image's and
//! forgets, `/etc/hostid` is made from the ID at every boot, and the pool
//! cannot keep what says which pool it is. `atomos-init` mounts the ESP at
//! `/efi` for the running machine, root's alone, and keeps the ID there.
//! The record is reached through that kept place's one handle
//! ([`atomos_syscall_process::kept`]), read through its reader and written
//! by its one write.
//!
//! A line per pool, `<pool> <guid>`, the GUID as `zpool get guid` and
//! `zpool import` say it, in decimal. A pool is recorded once and never
//! recorded over: a second GUID for it is refused. The record is written
//! whole again with each pool's line, by the one replacement, and synced
//! before the pool is imported: a cut power leaves the record before or
//! after, never a line cut short. A last line without its end, which no
//! writer of atomos leaves, is read as never written. Any other line is
//! refused, and with it every pool: a record that cannot be read binds
//! nothing.

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::io::Write as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use atomos_syscall_process::kept::{Directory, Reader, Reading};
use atomos_syscall_process::replacement::{Attributes, Existing};

/// The record's name in atomos's own directory on the ESP
/// ([`atomos_syscall_process::kept::ESP`]): an eight-and-three name beside
/// the machine's ID.
pub const FILE: &str = "pools.id";

atomos_error::error! {
    /// A whole line of the record that is no pool and its GUID, or a pool's
    /// second.
    #[error("{0:?} is no pool and its GUID")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Malformed(pub String);
}

atomos_error::error! {
    /// Why the record could not be read or written.
    #[derive(Debug)]
    pub enum Unrecorded {
        /// The ESP is not where the record is kept.
        #[error(
            "{directory} is not there, so the ESP the machine booted from is not at /efi, where the \
             GUID of each pool it creates is kept"
        )]
        NoEsp {
            /// The directory the record is in.
            directory: String,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// The record could not be read or written.
        #[error("{path}")]
        Unread {
            /// The record.
            path: String,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// The record could not be written as on a read-only file system, the
        /// kernel naming its directory otherwise than the unit's place
        /// ([`atomos_init::esp::spelt_otherwise`]).
        #[error("{path} is refused as on a read-only file system, because {misspelt}")]
        Misspelt {
            /// The record.
            path: String,
            /// What the system said.
            #[source]
            source: std::io::Error,
            /// The directory as the kernel names it.
            misspelt: atomos_init::esp::Misspelt,
        },
        /// A line of the record is no pool's and its GUID.
        #[error(
            "{path} holds {line:?}, which is no pool and its GUID: a record that cannot be read binds \
             no pool"
        )]
        Unreadable {
            /// The record.
            path: String,
            /// The line.
            line: String,
        },
        /// The pool is recorded already, with another GUID.
        #[error(
            "the pool {pool} is recorded with the GUID {recorded} in {path}, and never recorded over \
             with {guid}"
        )]
        Recorded {
            /// The record.
            path: String,
            /// The pool.
            pool: String,
            /// Its GUID, as recorded.
            recorded: u64,
            /// The GUID it was to be recorded with.
            guid: u64,
        },
    }
}

/// The pools and GUIDs `text` records, in its order: every whole line --
/// a last one without its end, which no writer of atomos leaves, is read as
/// never written.
/// Nothing, with the line, where a whole one is no pool and its GUID, or
/// a pool is recorded twice.
///
/// # Errors
///
/// [`Malformed`]: the first line that is no pool's and its GUID.
pub fn read(text: &str) -> Result<Vec<(&str, u64)>, Malformed> {
    let mut out: Vec<(&str, u64)> = Vec::new();
    let Some(end) = text.rfind('\n') else {
        return Ok(out);
    };
    for line in text[..end].split('\n') {
        let read = line.split_once(' ').and_then(|(pool, written)| {
            // In decimal as `zpool` says it, and nothing else: no sign, no
            // nought before it.
            let guid: u64 = written.parse().ok().filter(|guid| *guid != 0)?;
            let named = !pool.is_empty()
                && pool.len() <= crate::LONGEST_POOL
                && !pool.contains(':')
                && guid.to_string() == written;
            let once = !out.iter().any(|(one, _)| *one == pool);
            (named && once).then_some((pool, guid))
        });
        out.push(read.ok_or_else(|| Malformed(line.to_owned()))?);
    }
    Ok(out)
}

/// atomos's own directory on the ESP mounted at `esp`, where the record is
/// kept, as its kept place's handle.
///
/// # Errors
///
/// [`Unrecorded::NoEsp`]: it cannot be opened -- no ESP is mounted there.
pub fn place(esp: &Path) -> Result<Directory, Unrecorded> {
    Directory::on_esp(esp).map_err(no_esp(esp))
}

/// atomos's own directory on the ESP mounted at `esp`, where the record is
/// kept, held to read the record alone ([`Reading`]): by its path, no
/// reading of the directory itself, which the import's profile does not
/// grant.
///
/// # Errors
///
/// [`Unrecorded::NoEsp`]: it cannot be opened -- no ESP is mounted there.
pub fn read_place(esp: &Path) -> Result<Directory<Reading>, Unrecorded> {
    Directory::reading_on_esp(esp).map_err(no_esp(esp))
}

/// atomos's directory on the ESP mounted at `esp` not opened, as
/// [`Unrecorded::NoEsp`].
fn no_esp(esp: &Path) -> impl FnOnce(std::io::Error) -> Unrecorded + '_ {
    move |source| Unrecorded::NoEsp {
        directory: esp
            .join(atomos_syscall_process::kept::ESP)
            .display()
            .to_string(),
        source,
    }
}

/// The record in `esp`'s error, as [`Unrecorded::Unread`].
fn unread<Kind>(esp: &Directory<Kind>) -> impl FnOnce(std::io::Error) -> Unrecorded + '_ {
    move |source| Unrecorded::Unread {
        path: esp.shown(OsStr::new(FILE)).to_string(),
        source,
    }
}

/// The record in `esp`'s error as it was written: refused as on a
/// read-only file system where the kernel names atomos's directory
/// otherwise than its one spelling, by the mount points `mounts` gives --
/// the process's own, asked only then -- [`Unrecorded::Misspelt`], which
/// says so; else [`Unrecorded::Unread`].
fn unwritten<'a>(
    esp: &'a Directory,
    mounts: impl FnOnce() -> Option<Vec<PathBuf>> + 'a,
) -> impl FnOnce(std::io::Error) -> Unrecorded + 'a {
    move |source| {
        let misspelt = (source.kind() == std::io::ErrorKind::ReadOnlyFilesystem)
            .then(mounts)
            .flatten()
            .and_then(|points| {
                atomos_init::esp::spelt_otherwise(points.iter().map(PathBuf::as_path))
            });
        match misspelt {
            Some(misspelt) => Unrecorded::Misspelt {
                path: esp.shown(OsStr::new(FILE)).to_string(),
                source,
                misspelt,
            },
            None => unread(esp)(source),
        }
    }
}

/// The mount points of this process, as the kernel names them: nothing
/// where its table does not read, and the refusal is said as it is.
fn own_mounts() -> Option<Vec<PathBuf>> {
    atomos_mounts::table()
        .ok()
        .map(|table| table.into_iter().map(|mount| mount.point).collect())
}

/// What the record `file` in `esp` holds, whole lines read.
fn read_whole<Kind>(
    esp: &Directory<Kind>,
    mut file: impl std::io::Read,
) -> Result<String, Unrecorded> {
    let mut text = String::new();
    file.read_to_string(&mut text).map_err(unread(esp))?;
    Ok(text)
}

/// The pools and GUIDs of the record `text` in `esp`.
fn lines<'a, Kind>(
    esp: &Directory<Kind>,
    text: &'a str,
) -> Result<Vec<(&'a str, u64)>, Unrecorded> {
    read(text).map_err(|Malformed(line)| Unrecorded::Unreadable {
        path: esp.shown(OsStr::new(FILE)).to_string(),
        line,
    })
}

/// The GUID the record in `esp`, atomos's own directory on the ESP
/// ([`place`] or [`read_place`]), keeps for `pool`: nothing where it
/// keeps none -- the machine never created it.
///
/// # Errors
///
/// [`Unrecorded`]: the record cannot be read, or a line of it is no
/// pool's.
pub fn recorded<Kind>(esp: &Directory<Kind>, pool: &str) -> Result<Option<u64>, Unrecorded> {
    let text = match esp.open(OsStr::new(FILE)) {
        Ok(file) => read_whole(esp, file)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(unread(esp)(error)),
    };
    Ok(lines(esp, &text)?
        .into_iter()
        .find_map(|(one, guid)| (one == pool).then_some(guid)))
}

/// `pool` recorded in `esp` ([`place`]) with `guid`, held against every
/// other writer of it while it is: the record written whole again with a
/// line of its own after the others, by the place's one write, the one
/// replacement (CONTRIBUTING.md §5d rule 52), synced with its directory --
/// a cut power leaves the record before or the record after, never a line
/// cut short -- and nothing where it is recorded with that GUID already.
///
/// # Errors
///
/// [`Unrecorded`]: the record cannot be read or written, a line of it is
/// no pool's, or the pool is recorded with another GUID.
pub fn record(esp: &Directory, pool: &str, guid: u64) -> Result<(), Unrecorded> {
    // Two pools created at one start write here at once: each holds the
    // record it read until its own is named -- or, for the first, refuses
    // to name it over one another named meanwhile, and reads that one.
    loop {
        let (held, text) = match esp.open(OsStr::new(FILE)) {
            Ok(file) => {
                let Some(mut held) = current(esp, file)? else {
                    continue;
                };
                let text = read_whole(esp, &mut held)?;
                (Some(held), text)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (None, String::new()),
            Err(error) => return Err(unread(esp)(error)),
        };
        let lines = lines(esp, &text)?;
        if let Some((_, recorded)) = lines.iter().find(|(one, _)| *one == pool) {
            return if *recorded == guid {
                Ok(())
            } else {
                Err(Unrecorded::Recorded {
                    path: esp.shown(OsStr::new(FILE)).to_string(),
                    pool: pool.to_owned(),
                    recorded: *recorded,
                    guid,
                })
            };
        }
        let written = lines.iter().copied().chain([(pool, guid)]).fold(
            String::new(),
            |mut written, (one, its)| {
                // Writing to a String cannot fail.
                let _ = writeln!(written, "{one} {its}");
                written
            },
        );
        let existing = if held.is_some() {
            Existing::Replaced
        } else {
            Existing::Refused
        };
        match esp.replace(
            OsStr::new(FILE),
            (Attributes::masked(0o600), existing),
            atomos_init::esp::STAGING_PREFIX,
            |content| content.write_all(written.as_bytes()),
        ) {
            Ok(()) => return Ok(()),
            // The first record, named by another meanwhile: read again.
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(unwritten(esp, own_mounts)(error)),
        }
    }
}

/// `file`, the record `esp` named when it was opened, held against every
/// other writer -- or nothing where another replaced it before the lock
/// was had, so that the one the name holds now is read and held instead.
fn current(esp: &Directory, file: Reader) -> Result<Option<Reader>, Unrecorded> {
    let held = file.exclusive().map_err(unread(esp))?;
    let opened = held.metadata().map_err(unread(esp))?;
    match esp.open(OsStr::new(FILE)) {
        Ok(named) => {
            let named = named.metadata().map_err(unread(esp))?;
            Ok(((named.dev(), named.ino()) == (opened.dev(), opened.ino())).then_some(held))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(unread(esp)(error)),
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::path::Path;

    use atomos_syscall_process::kept::Directory;

    use super::{
        FILE, Malformed, Unrecorded, current, place, read, read_place, record, recorded, unwritten,
    };

    /// The kept place at `directory`, as the program holds the ESP's.
    fn esp(directory: &Path) -> Directory {
        Directory::handed(directory).expect("handed")
    }

    #[test]
    fn the_record_is_on_the_esp_beside_the_machine_s_id() {
        let (directory, _) = atomos_init::esp::ID_FILE
            .rsplit_once('/')
            .expect("a directory");
        assert_eq!(directory, atomos_syscall_process::kept::ESP);
        let (stem, extension) = FILE.split_once('.').expect("eight and three");
        assert!(stem.len() <= 8 && extension.len() <= 3, "{FILE}");
        // Where PID 1 asks whether the machine ran (D-20261225-0413-3).
        assert_eq!(FILE, atomos_init::esp::POOLS);
        assert_eq!(
            atomos_init::esp::POOLS_FILE,
            format!("{}/{FILE}", atomos_syscall_process::kept::ESP)
        );
    }

    /// Verifies: D-20261225-0413-3. Technique: differential, the record
    /// this crate writes against PID 1's question of it. Oracle: the
    /// format's own rule -- a pool recorded is a whole line; a record that
    /// holds none names no pool.
    #[test]
    fn a_pool_recorded_is_what_pid_1_takes_for_a_machine_that_ran() {
        let volume = tempfile::tempdir().expect("a directory");
        let directory = volume.path().join(atomos_syscall_process::kept::ESP);
        std::fs::create_dir_all(&directory).expect("made");
        let esp = place(volume.path()).expect("its place");
        assert!(!atomos_init::esp::names_a_pool(volume.path()).expect("asked"));
        std::fs::write(directory.join(FILE), b"").expect("written");
        assert!(!atomos_init::esp::names_a_pool(volume.path()).expect("asked"));
        record(&esp, "data", 1234).expect("recorded");
        assert!(atomos_init::esp::names_a_pool(volume.path()).expect("asked"));
        assert_eq!(recorded(&esp, "data").expect("read"), Some(1234));
    }

    /// Requirement: a record refused as on a read-only file system says
    /// why where the kernel names its directory otherwise than the unit's
    /// place, and asks the mounts only then. Technique: decision table --
    /// read-only or another refusal, the directory named otherwise, as
    /// spelt, the mounts unread. Oracle: the unit
    /// `atomos-pool-create-data` on d28b778dd4c, whose mount
    /// `/efi/EFI/atomos` the kernel named so against its place
    /// `/efi/EFI/ATOMOS` (qemu run diag1).
    #[test]
    fn a_record_refused_as_read_only_says_the_directory_s_two_spellings() {
        let directory = tempfile::tempdir().expect("a directory");
        let place = esp(directory.path());
        let shown = place.shown(OsStr::new(FILE)).to_string();
        let mounts = |point: &str| {
            Some(vec![
                std::path::PathBuf::from("/efi"),
                std::path::PathBuf::from(point),
            ])
        };
        let refused = || std::io::Error::from(std::io::ErrorKind::ReadOnlyFilesystem);
        let misspelt = unwritten(&place, || mounts("/efi/EFI/atomos"))(refused());
        assert!(
            matches!(&misspelt, Unrecorded::Misspelt { misspelt, .. } if misspelt.named == "/efi/EFI/atomos"),
            "{misspelt:?}"
        );
        assert!(
            atomos_error::said(&misspelt).starts_with(&format!(
                "{shown} is refused as on a read-only file system, because the kernel names \
                 atomos's directory on the ESP /efi/EFI/atomos, and every unit /efi/EFI/ATOMOS"
            )),
            "{}",
            atomos_error::said(&misspelt)
        );
        for (error, points) in [
            (refused(), mounts("/efi/EFI/ATOMOS")),
            (refused(), None),
            (
                std::io::Error::from(std::io::ErrorKind::PermissionDenied),
                mounts("/efi/EFI/atomos"),
            ),
        ] {
            let said = unwritten(&place, || points)(error);
            assert!(matches!(said, Unrecorded::Unread { .. }), "{said:?}");
        }
        let asked = std::cell::Cell::new(false);
        let _ = unwritten(&place, || {
            asked.set(true);
            None
        })(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        assert!(!asked.get(), "the mounts were read for another refusal");
    }

    #[test]
    fn a_pool_is_read_with_its_guid_and_a_line_cut_short_is_never_written() {
        assert_eq!(read(""), Ok(Vec::new()));
        assert_eq!(
            read("data 17\nsystem 18\n"),
            Ok(vec![("data", 17), ("system", 18)])
        );
        // Cut short by a crash: as never written.
        assert_eq!(read("data 17\nsys"), Ok(vec![("data", 17)]));
        assert_eq!(read("data 1"), Ok(Vec::new()));
        for refused in [
            "data\n",
            "data 0\n",
            "data x\n",
            "data -1\n",
            "data +17\n",
            "data 017\n",
            "data 17 18\n",
            " 17\n",
            "da:ta 17\n",
            "data 17\ndata 18\n",
            "data 17\n\n",
            "\n",
        ] {
            assert!(read(refused).is_err(), "{refused:?}");
        }
        let long = format!("{} 1\n", "l".repeat(33));
        assert_eq!(read(&long), Err(Malformed(long.trim_end().to_owned())));
        assert_eq!(
            Malformed("x".to_owned()).to_string(),
            "\"x\" is no pool and its GUID"
        );
    }

    #[test]
    fn a_pool_is_recorded_once_and_never_over_and_read_back() {
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("pools.id");
        let kept = esp(directory.path());
        assert_eq!(recorded(&kept, "data").expect("read"), None);
        record(&kept, "data", 17).expect("recorded");
        record(&kept, "system", 18).expect("recorded");
        record(&kept, "data", 17).expect("recorded already");
        assert_eq!(recorded(&kept, "data").expect("read"), Some(17));
        assert_eq!(recorded(&kept, "system").expect("read"), Some(18));
        assert_eq!(recorded(&kept, "other").expect("read"), None);
        let again = record(&kept, "data", 19).expect_err("never over");
        assert!(matches!(
            again,
            Unrecorded::Recorded {
                recorded: 17,
                guid: 19,
                ..
            }
        ));
        assert!(
            again
                .to_string()
                .starts_with("the pool data is recorded with the GUID 17 in "),
            "{}",
            atomos_error::said(&again)
        );
        // A last line without its end, which no writer leaves, is read as
        // never written.
        let mut text = std::fs::read_to_string(&file).expect("read");
        text.push_str("back");
        std::fs::write(&file, &text).expect("written");
        record(&kept, "backup", 20).expect("recorded");
        assert_eq!(
            std::fs::read_to_string(&file).expect("read"),
            "data 17\nsystem 18\nbackup 20\n"
        );
        // A line that is no pool's binds nothing, read or written.
        std::fs::write(&file, "data 17\nnonsense\n").expect("written");
        for error in [
            recorded(&kept, "data").expect_err("unreadable"),
            record(&kept, "other", 3).expect_err("unreadable"),
        ] {
            assert!(
                error.to_string().ends_with(
                    "holds \"nonsense\", which is no pool and its GUID: a record that cannot be \
                     read binds no pool"
                ),
                "{}",
                atomos_error::said(&error)
            );
        }
    }

    /// Verifies: REQ-FILE-1. Technique: fault injection -- a crash before
    /// each step of the record's write, staged under a name of its own as
    /// on the ESP's FAT, through the replacement's `fault-injection`.
    /// Oracle: the invariant -- every pool recorded before is read after at
    /// every stop, the new one recorded whole or not at all, and the next
    /// writer records it; a file beside the record is a whole record under
    /// the ESP's prefix, which PID 1 forgets before the next mount.
    #[test]
    fn a_power_cut_while_a_pool_is_recorded_keeps_every_pool_recorded_before() {
        use atomos_syscall_process::replacement::{Step, injected};
        for step in Step::ALL {
            let directory = tempfile::tempdir().expect("a directory");
            let file = directory.path().join("pools.id");
            let kept = esp(directory.path());
            record(&kept, "data", 17).expect("recorded");
            let staging = injected::unnamed_files_refused();
            let crash = injected::crash_before(step);
            let stopped = record(&kept, "system", 18);
            drop((crash, staging));
            let case = format!("a crash before {step:?}");
            assert_eq!(stopped.is_err(), step != Step::Link, "{case}");
            assert_eq!(recorded(&kept, "data").expect("read"), Some(17), "{case}");
            let text = std::fs::read_to_string(&file).expect("read");
            assert!(
                text == "data 17\n" || text == "data 17\nsystem 18\n",
                "{case}: {text:?}"
            );
            record(&kept, "system", 18).expect("recorded at the next start");
            assert_eq!(
                std::fs::read_to_string(&file).expect("read"),
                "data 17\nsystem 18\n",
                "{case}"
            );
            for entry in std::fs::read_dir(directory.path()).expect("listed") {
                let name = entry.expect("an entry").file_name();
                let name = name.to_string_lossy();
                if name != "pools.id" {
                    assert!(atomos_init::esp::staged(&name), "{case}: {name}");
                    assert_eq!(
                        std::fs::read_to_string(directory.path().join(&*name)).expect("read"),
                        "data 17\nsystem 18\n",
                        "{case}: a whole record"
                    );
                }
            }
        }
    }

    /// Verifies: REQ-FILE-1. Technique: state transition -- writers of
    /// the first record and of later ones at once, each holding the record
    /// it read until its own is named. Oracle: the invariant -- every pool
    /// recorded once, none lost to another writer's record.
    #[test]
    fn pools_recorded_at_once_are_each_recorded() {
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("pools.id");
        let kept = esp(directory.path());
        let pools: Vec<String> = (0..16).map(|pool| format!("pool{pool}")).collect();
        std::thread::scope(|scope| {
            for (index, pool) in pools.iter().enumerate() {
                let kept = &kept;
                scope.spawn(move || {
                    record(kept, pool, u64::try_from(index).expect("small") + 1).expect("recorded");
                });
            }
        });
        for (index, pool) in pools.iter().enumerate() {
            assert_eq!(
                recorded(&kept, pool).expect("read"),
                Some(u64::try_from(index).expect("small") + 1),
                "{pool}"
            );
        }
        let text = std::fs::read_to_string(&file).expect("read");
        assert_eq!(text.lines().count(), pools.len(), "{text}");
    }

    #[test]
    fn without_the_esp_nothing_is_read_or_recorded() {
        let directory = tempfile::tempdir().expect("a directory");
        let unread = read_place(directory.path()).expect_err("no ESP to read");
        assert!(matches!(unread, Unrecorded::NoEsp { .. }), "{unread:?}");
        let error = place(directory.path()).expect_err("no ESP");
        assert!(
            error.to_string().ends_with(
                "EFI/ATOMOS is not there, so the ESP the machine booted from is not at /efi, \
                 where the GUID of each pool it creates is kept"
            ),
            "{}",
            atomos_error::said(&error)
        );
        std::fs::create_dir_all(directory.path().join(atomos_syscall_process::kept::ESP))
            .expect("made");
        let kept = place(directory.path()).expect("the ESP's place");
        assert_eq!(recorded(&kept, "data").expect("read"), None);
        // Held to be read alone, by its path: the same answers.
        let read = read_place(directory.path()).expect("the ESP's place, to read");
        assert_eq!(recorded(&read, "data").expect("read"), None);
        record(&kept, "data", 7).expect("recorded");
        assert_eq!(recorded(&read, "data").expect("read"), Some(7));
        // A record that is no file to read.
        let directory = tempfile::tempdir().expect("a directory");
        let kept = esp(directory.path());
        std::fs::create_dir(directory.path().join(FILE)).expect("made");
        assert!(matches!(
            recorded(&kept, "data"),
            Err(Unrecorded::Unread { .. })
        ));
        assert!(matches!(
            record(&kept, "data", 1),
            Err(Unrecorded::Unread { .. })
        ));
        // And one that cannot be opened at all: a link, never followed.
        let directory = tempfile::tempdir().expect("a directory");
        let kept = esp(directory.path());
        let looped = directory.path().join(FILE);
        std::os::unix::fs::symlink(&looped, &looped).expect("linked");
        assert!(matches!(
            recorded(&kept, "data"),
            Err(Unrecorded::Unread { .. })
        ));
        assert!(matches!(
            record(&kept, "data", 1),
            Err(Unrecorded::Unread { .. })
        ));
    }

    /// Verifies: REQ-FILE-6. Technique: example-based -- the record a
    /// writer opened, gone from its name or past reading before the lock is
    /// had. Oracle: specification -- a record its path no longer names is
    /// never the one held, and a path that no longer reads is said.
    #[test]
    fn a_record_held_is_the_one_its_path_names_when_the_lock_is_had() {
        use atomos_syscall_process::replacement::{Existing, Name, moved};

        let directory = tempfile::tempdir().expect("a directory");
        let kept = esp(directory.path());
        let file = directory.path().join(FILE);
        std::fs::write(&file, b"data 17\n").expect("written");
        let opened = || kept.open(OsStr::new(FILE)).expect("opened");
        assert!(current(&kept, opened()).expect("held").is_some());
        // Replaced by another writer before the lock: not the one held.
        let first = opened();
        let other = directory.path().join("other");
        std::fs::write(&other, b"data 17\n").expect("written");
        moved(Name::path(&other), Name::path(&file), Existing::Replaced).expect("replaced");
        assert!(current(&kept, first).expect("read").is_none());
        // Taken away: nothing held.
        let second = opened();
        std::fs::remove_file(&file).expect("removed");
        assert!(current(&kept, second).expect("read").is_none());
        // A link in its place, which is never followed: said.
        std::fs::write(&file, b"data 17\n").expect("written");
        let third = opened();
        std::fs::remove_file(&file).expect("removed");
        std::os::unix::fs::symlink(&other, &file).expect("linked");
        assert!(matches!(
            current(&kept, third),
            Err(Unrecorded::Unread { .. })
        ));
    }
}

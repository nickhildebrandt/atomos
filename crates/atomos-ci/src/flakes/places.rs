// SPDX-License-Identifier: Apache-2.0

//! The places a row's temporary directory lies on ([`conditions::Place`]):
//! where each is, its file system's kind held before a program is given a
//! directory on it, and the run's own directory made on each place its
//! rows take -- and, in the row that lies deep, a program's own directory
//! at least [`DEEP`] bytes below it.

use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use super::Error;
use super::conditions;

/// The kind of the file system at `directory`, which a row takes as
/// `place`: nothing where it is that place's, the error naming what it is
/// otherwise.
///
/// # Errors
///
/// [`Error::Place`]: it is not there, or is another kind of file system.
pub fn place_checked(place: conditions::Place, directory: &Path) -> Result<(), Error> {
    let found = std::fs::File::open(directory)
        .map_err(said_whole)
        .and_then(|opened| {
            atomos_syscall_process::file::fstatfs(std::os::fd::AsFd::as_fd(&opened))
                .map_err(said_whole)
        })
        .map_err(|why| format!("not there to be asked its file system ({why})"))
        .and_then(|status| {
            let magic = status.f_type;
            if magic == place.magic() {
                Ok(())
            } else {
                Err(conditions::Place::ALL
                    .iter()
                    .find(|other| other.magic() == magic)
                    .map_or_else(
                        || format!("a file system of magic {magic:#x}"),
                        |other| other.word().to_owned(),
                    ))
            }
        });
    found.map_err(|found| Error::Place {
        place,
        directory: directory.to_path_buf(),
        found,
    })
}

/// `error` said whole, its causes under it.
fn said_whole<E: std::error::Error>(error: E) -> String {
    atomos_error::said(&error)
}

/// The variable that names the directory the places are in, each below it
/// by its file system's name ([`conditions::Place::word`]): a machine that
/// laid them elsewhere, or a test of the stage's own, which has no place
/// of the machine's to take.
pub const PLACES: &str = "ATOMOS_FLAKES_PLACES";

/// Where `place` is: below the directory `places` names, by its file
/// system's name, where it names one; where the machine laid it otherwise
/// ([`conditions::Place::directory`]).
#[must_use]
pub fn place_at(place: conditions::Place, places: Option<&std::ffi::OsStr>) -> PathBuf {
    places.filter(|places| !places.is_empty()).map_or_else(
        || PathBuf::from(place.directory()),
        |places| Path::new(places).join(place.word()),
    )
}

/// [`temporaries`] on the places `rows` take: where the machine laid them,
/// or below the directory the variable [`PLACES`] names.
///
/// # Errors
///
/// What [`temporaries`] meets.
pub fn on_the_places(
    rows: &[usize],
) -> Result<
    Vec<(
        conditions::Place,
        atomos_syscall_process::temporary::TemporaryDirectory,
    )>,
    Error,
> {
    let places = std::env::var_os(PLACES);
    temporaries(rows, &|place| place_at(place, places.as_deref()))
}

/// The run's temporary directory on each place `rows` take, made below
/// the place's directory `at` says once its kind is asserted, removed when
/// what is returned is dropped.
///
/// # Errors
///
/// [`Error::Place`] or [`Error::Temporary`]: a place is not there or not
/// its kind, or no directory could be made on it.
pub fn temporaries(
    rows: &[usize],
    at: &dyn Fn(conditions::Place) -> PathBuf,
) -> Result<
    Vec<(
        conditions::Place,
        atomos_syscall_process::temporary::TemporaryDirectory,
    )>,
    Error,
> {
    let places: BTreeSet<conditions::Place> = rows
        .iter()
        .map(|row| conditions::ROWS[row - 1].place)
        .collect();
    places
        .into_iter()
        .map(|place| {
            let directory = at(place);
            place_checked(place, &directory)?;
            atomos_syscall_process::temporary::TemporaryDirectory::new_in(&directory, "f")
                .map(|made| (place, made))
                .map_err(|source| Error::Temporary {
                    place,
                    directory,
                    source,
                })
        })
        .collect()
}

/// How many bytes long a deep temporary directory is at least: deeper than
/// a socket's address holds (107 bytes), as the release host's was with a
/// test's directory nested in another's (archreview-r128 R128-2), so that
/// a test that reaches a socket or reads a path back below the system's
/// temporary directory fails in the row that gives one, wherever the
/// machine's own lies.
pub const DEEP: usize = 150;

/// The path at least [`DEEP`] bytes long below `below`: as many names of
/// `d` after it as it takes, each at most 64 bytes, or `below` itself
/// where it is that long already.
#[must_use]
pub fn deepened(below: &Path) -> PathBuf {
    let mut deep = below.to_path_buf();
    while deep.as_os_str().len() < DEEP {
        let left = DEEP - deep.as_os_str().len() - "/".len();
        deep.push("d".repeat(left.clamp(1, 64)));
    }
    deep
}

/// The prefix of the directory of its own a deep temporary directory is
/// made in, `deep-XXXXXX`.
const DEEP_PREFIX: &str = "deep-";

/// The deep temporary directory below `temporary`, made: a directory of
/// the program's own there, `deep-XXXXXX`, made exclusively, mode 0700,
/// and [`deepened`] below it -- never a name another run or another user
/// made first, which `temporary`, the shared `/tmp` where `TMPDIR` names
/// none, may hold. It is kept, as the program it is handed to outlives
/// the call: below the run's own temporary directory, it goes with it.
///
/// # Errors
///
/// What the file system answered.
pub fn made_deep(temporary: &Path) -> Result<PathBuf, std::io::Error> {
    let own = tempfile::Builder::new()
        .prefix(DEEP_PREFIX)
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(temporary)?
        .keep();
    let deep = deepened(&own);
    std::fs::create_dir_all(&deep)?;
    Ok(deep)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};

    use super::super::Error;
    use super::super::conditions::Place;
    use super::{DEEP, DEEP_PREFIX, deepened, made_deep};

    /// Verifies: REQ-CI-655. Technique: partition over the places and
    /// what is there. Oracle: `statfs(2)` -- `/dev/shm` is tmpfs on every
    /// Linux system, so it is a tmpfs place and no XFS one, said by its
    /// kind; a place not there is said so; a place is the machine's but
    /// where the variable names a directory of them.
    #[test]
    fn a_place_is_held_to_its_file_system_s_kind() {
        let at =
            |place, places: Option<&str>| super::place_at(place, places.map(std::ffi::OsStr::new));
        assert_eq!(at(Place::Xfs, None), Path::new("/srv/flakes-xfs"));
        assert_eq!(at(Place::Memory, Some("")), Path::new("/srv/flakes-tmpfs"));
        assert_eq!(at(Place::Ext4, Some("/p")), Path::new("/p/ext4"));
        assert!(super::place_checked(Place::Memory, Path::new("/dev/shm")).is_ok());
        assert_eq!(
            super::place_checked(Place::Xfs, Path::new("/dev/shm"))
                .map_err(|error| atomos_error::said(&error)),
            Err("/dev/shm is tmpfs, not xfs: the flakes stage's rows take a temporary directory on it (lay it with: sudo bash ci/host-setup.sh xfsprogs flakes-file-systems)".to_owned())
        );
        assert_eq!(
            super::place_checked(Place::Ext4, Path::new("/nonexistent/atomos-flakes"))
                .map_err(|error| atomos_error::said(&error))
                .err()
                .map(|said| said.starts_with(
                    "/nonexistent/atomos-flakes is not there to be asked its file system ("
                )),
            Some(true)
        );
        // A file system of none of the places' kinds is named by its magic.
        assert_eq!(
            super::place_checked(Place::Memory, Path::new("/proc"))
                .map_err(|error| atomos_error::said(&error))
                .err()
                .map(|said| said.starts_with("/proc is a file system of magic 0x9fa0,")),
            Some(true)
        );
    }

    /// Verifies: REQ-CI-655. Technique: partition over the rows' places
    /// and what each place is. Oracle: specification -- one directory a
    /// place the rows take, made on it and removed with the run's end; a
    /// place of another kind refused, and one that takes no directory said.
    #[test]
    fn the_run_makes_its_directory_on_each_place_its_rows_take() {
        use std::os::unix::fs::PermissionsExt as _;

        let shm = |_: Place| PathBuf::from("/dev/shm");
        let made = super::temporaries(&[1, 2, 1, 7], &shm).expect("made");
        let places: Vec<Place> = made.iter().map(|(place, _)| *place).collect();
        assert_eq!(places, [Place::Memory]);
        let path = made[0].1.path().to_path_buf();
        assert!(path.starts_with("/dev/shm") && path.is_dir(), "{path:?}");
        drop(made);
        assert!(!path.exists(), "{path:?}");
        assert!(matches!(
            super::temporaries(&[1, 8], &shm),
            Err(Error::Place {
                place: Place::Xfs,
                ..
            })
        ));
        // A place of its kind on which no directory can be made.
        let closed = tempfile::tempdir_in("/dev/shm").expect("a directory of the test's own");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the directory this test made, closed to provoke"
        )]
        std::fs::set_permissions(closed.path(), std::fs::Permissions::from_mode(0o500))
            .expect("closed");
        let at = |_: Place| closed.path().to_path_buf();
        let refused = super::temporaries(&[3], &at);
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the directory this test made, opened again"
        )]
        std::fs::set_permissions(closed.path(), std::fs::Permissions::from_mode(0o700))
            .expect("opened");
        assert!(matches!(
            refused,
            Err(Error::Temporary {
                place: Place::Memory,
                ..
            })
        ));
    }

    /// Verifies: REQ-CI-655. Technique: boundary over the depth of the
    /// run's temporary directory. Oracle: arithmetic -- at least
    /// [`DEEP`] bytes below it, no name over 64 bytes, and nothing more
    /// below one that is that deep already; made where it can be, and why
    /// not said where not.
    #[test]
    fn a_deep_temporary_directory_lies_at_least_150_bytes_below_the_run_s() {
        // The release host's job, a build machine's, the root, and one a
        // byte short of the depth, whose last name is a byte past it.
        let short = format!("/{}", "s".repeat(DEEP - 2));
        for base in [
            "/srv/work/release/tmp/ci-AbC123/tmp/cXyZ789/t",
            "/tmp/c1A2b3C/t",
            "/",
            &short,
        ] {
            let deep = deepened(Path::new(base));
            assert!(deep.starts_with(base), "{}", deep.display());
            assert!(
                (DEEP..=DEEP + 1).contains(&deep.as_os_str().len()),
                "{}",
                deep.display()
            );
            assert!(
                deep.strip_prefix(base)
                    .expect("below its base")
                    .components()
                    .all(|name| name.as_os_str().len() <= 64),
                "{}",
                deep.display()
            );
        }
        assert_eq!(deepened(Path::new(&short)).as_os_str().len(), DEEP + 1);
        let long = format!("/{}", "l".repeat(200));
        assert_eq!(deepened(Path::new(&long)), Path::new(&long));
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let made = made_deep(temporary.path()).expect("made");
        assert!(made.is_dir() && made.as_os_str().len() >= DEEP);
        let file = temporary.path().join("file");
        std::fs::write(&file, "").expect("written");
        let said = made_deep(&file)
            .map(|made| made.display().to_string())
            .map_err(|error| atomos_error::said(&error));
        assert!(
            said.as_ref()
                .is_err_and(|said| said.starts_with("Not a directory (os error 20)")),
            "{said:?}"
        );
    }

    /// Verifies: REQ-CI-655. Technique: fault injection, names planted in
    /// the shared temporary directory. Oracle: specification -- each
    /// program's deep directory lies in a directory of its own, made anew
    /// with mode 0700, whatever another run or user left there: neither a
    /// file nor a directory named as the last run's stands in its way or
    /// is taken.
    #[test]
    fn a_deep_temporary_directory_is_its_program_s_own_whatever_lies_there() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        // What another user's run, or a stranger, left: a file at `deep`,
        // and a directory open to all at `deep-`.
        std::fs::write(temporary.path().join("deep"), "").expect("planted");
        let planted = temporary.path().join("deep-");
        std::fs::create_dir(&planted).expect("planted");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test opens the directory it just planted to all, as a stranger's would be"
        )]
        std::fs::set_permissions(&planted, std::fs::Permissions::from_mode(0o777))
            .expect("open to all");
        let first = made_deep(temporary.path()).expect("made");
        let second = made_deep(temporary.path()).expect("made again");
        assert_ne!(first, second, "each program its own");
        for made in [&first, &second] {
            let own = made
                .ancestors()
                .find(|path| path.parent() == Some(temporary.path()))
                .expect("below the temporary directory");
            let name = own
                .file_name()
                .and_then(|name| name.to_str())
                .expect("a name of text");
            assert!(
                name.strip_prefix(DEEP_PREFIX)
                    .is_some_and(|random| random.len() == 6),
                "{name}"
            );
            assert_eq!(
                std::fs::metadata(own).expect("there").permissions().mode() & 0o7777,
                0o700
            );
            assert!(made.is_dir(), "{}", made.display());
        }
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later

//! The service's file, `$XDG_STATE_HOME/atomos-clocks/alarms` (decision
//! 0138): its alarms and timers, read when it starts and written whole after
//! every change, in the form the Clocks keep all their files in -- CBOR
//! in RFC 8949's deterministic form, read under one admission
//! ([`atomos_clocks_interface::files`]).

use std::io::{Read as _, Write as _};
use std::path::Path;

use atomos_clocks_interface::files;
use atomos_clocks_model::moment::Moment;
use atomos_clocks_model::record::{self, Record};
use atomos_clocks_model::schedule::Schedule;
use atomos_syscall_process::file::{Irregular, regular};
use atomos_syscall_process::replacement::{Attributes, Existing, replace};

/// Why the file could not be read or written. The file is named by its
/// role, never by its path, which is below the person's home and which the
/// journal does not hold (CONTRIBUTING §12d).
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The file could not be read.
    #[error("the alarms' store could not be read")]
    Read {
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// It names no regular file -- a directory, a named pipe, a device, a
    /// symbolic link --, judged by the descriptor opened without waiting,
    /// so that none holds the service as it starts.
    #[error("the alarms' store is no regular file")]
    NoFile,
    /// The file is refused whole: no CBOR item within the files'
    /// admission, or not the map of the alarms' and the timers' lists.
    #[error("the alarms' store is refused whole")]
    Refused {
        /// Why.
        #[source]
        source: files::Refused,
    },
    /// The file could not be written.
    #[error("the alarms' store could not be written")]
    Written {
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
}

/// What the file kept: the alarms' records and the timers'.
pub type Kept = (Vec<Record>, Vec<Record>);

/// The lists of the file at `path`; none where there is no file. Read to
/// one byte past the files' bound at most ([`files::LONGEST`]), which the
/// admission refuses.
///
/// # Errors
///
/// [`Error::Read`] where the file is there but cannot be read,
/// [`Error::NoFile`] where it is no regular file, and [`Error::Refused`]
/// where it is refused whole.
pub fn read(path: &Path) -> Result<Option<Kept>, Error> {
    // Opened first, without waiting and through no symbolic link at its
    // name, and judged by what the descriptor is: a named pipe put in the
    // file's place at any time is refused at once, never waited on until
    // somebody writes it -- no look at the name comes before the open.
    let mut bytes = Vec::new();
    let limit = u64::try_from(files::LONGEST).unwrap_or(u64::MAX);
    let read = regular(path).and_then(|opened| opened.take(limit + 1).read_to_end(&mut bytes));
    match read {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) if Irregular::of(&error).is_some() => {
            return Err(Error::NoFile);
        }
        Err(source) => return Err(Error::Read { source }),
    }
    files::alarms(&bytes)
        .map(Some)
        .map_err(|source| Error::Refused { source })
}

/// Writes the lists `kept` to the file at `path` whole, making its directory where
/// it is missing: replaced whole and durable when this returns, readable by
/// the person alone ([`replace`]).
///
/// # Errors
///
/// [`Error::Written`] where the directory or the file cannot be written.
pub fn write(path: &Path, kept: &Kept) -> Result<(), Error> {
    let written = |source| Error::Written { source };
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(written)?;
    }
    let bytes = files::alarms_written(&kept.0, &kept.1);
    replace(
        path,
        Attributes::mode(0o600),
        Existing::Replaced,
        |mut file| file.write_all(&bytes),
    )
    .map_err(written)
}

/// What the service's file says, read `now`: the schedule of the alarms and
/// timers that read, and the error of each record refused, which is left
/// out.
#[must_use]
pub fn schedule(kept: &Kept, now: &Moment) -> (Schedule, Vec<record::Error>) {
    let mut refused = Vec::new();
    let alarms = kept
        .0
        .iter()
        .filter_map(|kept| {
            record::alarm(kept)
                .map_err(|error| refused.push(error))
                .ok()
        })
        .collect();
    let timers = kept
        .1
        .iter()
        .filter_map(|kept| {
            record::timer(kept, now)
                .map_err(|error| refused.push(error))
                .ok()
        })
        .collect();
    (Schedule::new(alarms, timers), refused)
}

/// The lists of the service's file for `schedule`, written `now`.
#[must_use]
pub fn schedule_value(schedule: &Schedule, now: &Moment) -> Kept {
    let alarms: Vec<Record> = schedule.alarms().iter().map(record::alarm_record).collect();
    let timers: Vec<Record> = schedule
        .timers()
        .iter()
        .map(|timer| record::timer_record(timer, now))
        .collect();
    (alarms, timers)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_clocks_interface::files::{ALARMS, LONGEST, path};
    use atomos_clocks_model::Timestamp;
    use atomos_clocks_model::alarm::Alarm;
    use atomos_clocks_model::moment::Moment;
    use atomos_clocks_model::schedule::Schedule;
    use atomos_clocks_model::timer::Timer;
    use atomos_testkit::faults::{Placed, placed};

    use super::{Error, read, schedule, schedule_value, write};

    /// A second, the unit the tests move their clocks and spans by.
    const SECOND: Duration = Duration::from_secs(1);

    /// A moment of a boot.
    fn now() -> Moment {
        Moment {
            boot: "6f1a2b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b".to_owned(),
            since_boot: 100 * SECOND,
            wall: Timestamp::from_second(1_767_225_600).unwrap_or(Timestamp::UNIX_EPOCH),
        }
    }

    /// A directory of the test's own.
    fn directory() -> tempfile::TempDir {
        tempfile::TempDir::new().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    #[test]
    fn a_schedule_written_reads_back_the_same_from_its_file() {
        let directory = directory();
        let file = path(directory.path(), ALARMS);
        assert_eq!(read(&file).ok().flatten(), None, "no file yet");
        let mut timer = Timer::new(
            "fedcba9876543210fedcba9876543210".to_owned(),
            90,
            "Tea".to_owned(),
        );
        timer.start(80 * SECOND);
        let alarm = Alarm::new("0123456789abcdef0123456789abcdef".to_owned(), 7, 30);
        let kept = Schedule::new(vec![alarm], vec![timer]);
        write(&file, &schedule_value(&kept, &now()))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let value = read(&file)
            .ok()
            .flatten()
            .unwrap_or_else(|| panic!("the file reads"));
        let (again, refused) = schedule(&value, &now());
        assert!(refused.is_empty(), "{refused:?}");
        assert_eq!(again.alarms(), kept.alarms());
        assert_eq!(again.timers(), kept.timers());
        let mode = std::fs::metadata(&file).map_or(0, |metadata| {
            std::os::unix::fs::PermissionsExt::mode(&metadata.permissions())
        });
        assert_eq!(mode & 0o777, 0o600, "the person's alone");
        write(&file, &schedule_value(&Schedule::default(), &now()))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let value = read(&file).ok().flatten();
        assert!(value.is_some_and(|value| schedule(&value, &now()).0.is_idle()));
    }

    #[test]
    fn a_file_not_in_its_normal_form_is_refused_whole_and_refused_records_are_said() {
        let directory = directory();
        let file = directory.path().join("garbage");
        std::fs::write(&file, b"\xff\x00not an item at all")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let error = read(&file).map(|_| "read").expect_err("refused");
        assert!(matches!(error, Error::Refused { .. }));
        assert!(error.to_string().ends_with("is refused whole"));
        let bad = (
            vec![vec![(
                "id".to_owned(),
                atomos_clocks_model::record::Value::Text("x".to_owned()),
            )]],
            Vec::new(),
        );
        let (read_back, refused) = schedule(&bad, &now());
        assert!(read_back.is_idle());
        assert_eq!(refused.len(), 1);
        let (read_back, refused) = schedule(&(Vec::new(), Vec::new()), &now());
        assert!(
            read_back.is_idle() && refused.is_empty(),
            "no lists, nothing"
        );
    }

    /// Verifies: REQ-SEC-250. Technique: partition -- a file that cannot be
    /// read, one not in its normal form (in
    /// `a_file_not_in_its_normal_form_is_refused_whole_and_refused_records_are_said`)
    /// and one that cannot be written. Oracle: the journal's content rule
    /// (CONTRIBUTING §12d): each is said of "the alarms' store" and why,
    /// never by its path below the person's home.
    #[test]
    fn a_file_that_cannot_be_read_or_written_says_which_by_its_role_and_why() {
        let directory = directory();
        let error = read(directory.path())
            .map(|_| "read")
            .expect_err("a directory is no file");
        assert!(matches!(error, Error::NoFile));
        assert!(error.to_string().ends_with("is no regular file"));
        // A named pipe nobody writes and a symbolic link, each in the
        // file's place: refused at once by what the descriptor opened
        // without waiting is, the link never followed.
        for kind in [Placed::NamedPipe, Placed::Link] {
            let place = directory.path().join(format!("{kind:?}"));
            placed(kind, &place);
            let refused = read(&place);
            assert!(
                matches!(refused, Err(Error::NoFile)),
                "{kind:?}: {refused:?}"
            );
        }
        let blocker = directory.path().join("blocker");
        std::fs::write(&blocker, b"")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let error = read(&blocker.join("alarms"))
            .map(|_| "read")
            .expect_err("no file under a file");
        assert!(matches!(error, Error::Read { .. }));
        assert!(error.to_string().ends_with("could not be read"));
        // A regular file whose read fails, whoever reads it: the process's
        // own memory, read where nothing is mapped.
        let unread = read(std::path::Path::new("/proc/self/mem"));
        assert!(matches!(unread, Err(Error::Read { .. })), "{unread:?}");
        // One byte past the bound: read no further, and refused whole.
        let long = directory.path().join("long");
        std::fs::write(&long, vec![0; LONGEST + 1])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let refused = read(&long);
        assert!(matches!(refused, Err(Error::Refused { .. })), "{refused:?}");
        let error = write(&blocker.join("alarms"), &(Vec::new(), Vec::new()))
            .map(|()| "written")
            .expect_err("no directory under a file");
        assert!(matches!(error, Error::Written { .. }));
        assert_eq!(error.to_string(), "the alarms' store could not be written");
        // A directory that cannot be made under a file, and the root,
        // which has no directory to make.
        let deeper = write(
            &blocker.join("sub").join("alarms"),
            &(Vec::new(), Vec::new()),
        );
        assert!(matches!(deeper, Err(Error::Written { .. })), "{deeper:?}");
        let root = write(std::path::Path::new("/"), &(Vec::new(), Vec::new()));
        assert!(matches!(root, Err(Error::Written { .. })), "{root:?}");
    }
}

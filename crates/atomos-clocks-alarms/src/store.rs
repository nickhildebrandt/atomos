// SPDX-License-Identifier: GPL-3.0-or-later

//! The service's file, `$XDG_STATE_HOME/atomos-clocks/alarms` (decision
//! 0138): its alarms and timers, read when it starts and written whole after
//! every change, in the form the Clocks keep all their files in
//! ([`atomos_clocks_interface::files`]).

use std::io::Write as _;
use std::path::Path;

use atomos_clocks_interface::{files, records};
use atomos_clocks_model::moment::Moment;
use atomos_clocks_model::record;
use atomos_clocks_model::schedule::Schedule;
use atomos_syscall_process::replacement::{Attributes, Existing, replace};

atomos_error::error! {
    /// Why the file could not be read or written. The file is named by its
    /// role, never by its path, which is below the person's home and which the
    /// journal does not hold (CONTRIBUTING §12d).
    #[derive(Debug)]
    pub enum Error {
        /// The file could not be read.
        #[error("the alarms' store could not be read")]
        Read {
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// The file is not an `(aa{sv}aa{sv})` in its normal form.
        #[error("the alarms' store is no (aa{{sv}}aa{{sv}}) in GVariant's normal form")]
        NotNormal,
        /// The file could not be written.
        #[error("the alarms' store could not be written")]
        Written {
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
    }
}

/// The value of the file at `path`; none where there is no file.
///
/// # Errors
///
/// [`Error::Read`] where the file is there but cannot be read, and
/// [`Error::NotNormal`] where it is not its type's normal form.
pub fn read(path: &Path) -> Result<Option<glib::Variant>, Error> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(Error::Read { source }),
    };
    files::decoded(&bytes, files::ALARMS_TYPE)
        .map(Some)
        .ok_or(Error::NotNormal)
}

/// Writes `value` to the file at `path` whole, making its directory where
/// it is missing: replaced whole and durable when this returns, readable by
/// the person alone ([`replace`]).
///
/// # Errors
///
/// [`Error::Written`] where the directory or the file cannot be written.
pub fn write(path: &Path, value: &glib::Variant) -> Result<(), Error> {
    let written = |source| Error::Written { source };
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(written)?;
    }
    let bytes = files::encoded(value);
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
pub fn schedule(value: &glib::Variant, now: &Moment) -> (Schedule, Vec<record::Error>) {
    let mut refused = Vec::new();
    let list = |index| -> Vec<record::Record> {
        value
            .try_child_value(index)
            .map_or_else(Vec::new, |list| records::read(&list))
    };
    let alarms = list(0)
        .iter()
        .filter_map(|kept| {
            record::alarm(kept)
                .map_err(|error| refused.push(error))
                .ok()
        })
        .collect();
    let timers = list(1)
        .iter()
        .filter_map(|kept| {
            record::timer(kept, now)
                .map_err(|error| refused.push(error))
                .ok()
        })
        .collect();
    (Schedule::new(alarms, timers), refused)
}

/// The value of the service's file for `schedule`, written `now`.
#[must_use]
pub fn schedule_value(schedule: &Schedule, now: &Moment) -> glib::Variant {
    let alarms: Vec<record::Record> = schedule.alarms().iter().map(record::alarm_record).collect();
    let timers: Vec<record::Record> = schedule
        .timers()
        .iter()
        .map(|timer| record::timer_record(timer, now))
        .collect();
    glib::Variant::tuple_from_iter([records::written(&alarms), records::written(&timers)])
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_clocks_interface::files::{ALARMS, path};
    use atomos_clocks_model::Timestamp;
    use atomos_clocks_model::alarm::Alarm;
    use atomos_clocks_model::moment::Moment;
    use atomos_clocks_model::schedule::Schedule;
    use atomos_clocks_model::timer::Timer;
    use glib::prelude::*;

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
        std::fs::write(&file, b"\xff\x00not a variant at all")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let error = read(&file).map(|_| "read").expect_err("not normal");
        assert!(matches!(error, Error::NotNormal));
        assert_eq!(
            error.to_string(),
            "the alarms' store is no (aa{sv}aa{sv}) in GVariant's normal form"
        );
        let bad = glib::Variant::tuple_from_iter([
            atomos_clocks_interface::records::written(&[vec![(
                "id".to_owned(),
                atomos_clocks_model::record::Value::Text("x".to_owned()),
            )]]),
            atomos_clocks_interface::records::written(&[]),
        ]);
        let (read_back, refused) = schedule(&bad, &now());
        assert!(read_back.is_idle());
        assert_eq!(refused.len(), 1);
        let (read_back, refused) = schedule(&().to_variant(), &now());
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
        assert!(matches!(error, Error::Read { .. }));
        assert_eq!(error.to_string(), "the alarms' store could not be read");
        let blocker = directory.path().join("blocker");
        std::fs::write(&blocker, b"")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let error = write(&blocker.join("alarms"), &().to_variant())
            .map(|()| "written")
            .expect_err("no directory under a file");
        assert!(matches!(error, Error::Written { .. }));
        assert_eq!(error.to_string(), "the alarms' store could not be written");
        // A directory that cannot be made under a file, and the root,
        // which has no directory to make.
        let deeper = write(&blocker.join("sub").join("alarms"), &().to_variant());
        assert!(matches!(deeper, Err(Error::Written { .. })), "{deeper:?}");
        let root = write(std::path::Path::new("/"), &().to_variant());
        assert!(matches!(root, Err(Error::Written { .. })), "{root:?}");
    }
}

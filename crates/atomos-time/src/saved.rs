// SPDX-License-Identifier: Apache-2.0

//! The time the clock was last saved at: systemd's clock file,
//! `/var/lib/systemd/timesync/clock`, in systemd-timesyncd's format -- an
//! empty file whose modification time is the time (decision 0207).
//!
//! systemd's PID 1 applies it only as it starts (`clock-warp.c`), in the
//! initrd and right after switching root, when atomos's `/var` is the
//! layer in memory and no pool is imported yet (decision 0094): it never
//! sees a saved time. So the time service applies it, as
//! systemd-timesyncd does as it starts: `synchronise` reads it ([`read`])
//! and asks the steerer to raise the clock to it
//! ([`crate::steering::Request::Raise`]), and while the clock is
//! synchronised it saves the time again ([`Saver`]) -- every
//! [`SAVED_EVERY`], timesyncd's `SaveIntervalSec=` default, and once more as
//! it stops -- only ever a time within the image's dates
//! ([`Bounds::hold`]), so that a clock that ran past the horizon is never
//! made the next boot's.
//!
//! A write needs no file written beside and renamed over it, as the status
//! record does: the file holds no bytes, and the time is its modification
//! time, which `utimensat(2)` replaces whole -- a reader sees the time
//! before or the time after, never a part of either. A file the write
//! creates has the moment of its creation for its time until the time is
//! set, a moment as good as the one set. A write lost to a power cut leaves
//! the time saved before, earlier, which raises the clock less: the safe
//! side.

use std::fs::{FileTimes, OpenOptions, Permissions};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use atomos_error::said;
use atomos_journal::message::time::{SAVED_TIME_FAILED, SAVED_TIME_MODE_DEPARTED};
use atomos_journal::{Journal, Priority};
use atomos_syscall_process::Errno;

use crate::steering::{Bounds, Moment, Refusal};

/// Where the time is saved on the machine: systemd-timesyncd's file.
pub const FILE: &str = "/var/lib/systemd/timesync/clock";

/// How often the time is saved while the clock is synchronised:
/// systemd-timesyncd's `SaveIntervalSec=` default, a minute.
pub const SAVED_EVERY: Duration = Duration::from_secs(60);

/// Why the time saved could not be read or saved.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The file could not be looked at.
    #[error("{path} could not be read")]
    Unread {
        /// The file.
        path: PathBuf,
        /// What the system said.
        source: std::io::Error,
    },
    /// The path names no file: a directory, a link, a device.
    #[error("{path} is no file")]
    NoFile {
        /// The path.
        path: PathBuf,
    },
    /// The file could not be made or its time set.
    #[error("{path} could not be written")]
    Unwritten {
        /// The file.
        path: PathBuf,
        /// What the system said.
        source: std::io::Error,
    },
    /// The time lies outside the image's dates, and is not saved.
    #[error("the time {at} is not saved")]
    Unbounded {
        /// The time.
        at: Moment,
        /// Which of the dates it lies beyond.
        source: Refusal,
    },
}

/// The time saved at `path`: none where there is no file.
///
/// # Errors
///
/// [`Error::Unread`] where it cannot be looked at, [`Error::NoFile`] where
/// the path names something else -- never followed, so that a link names
/// no other file's time.
pub fn read(path: &Path) -> Result<Option<Moment>, Error> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(Error::Unread {
                path: path.to_owned(),
                source,
            });
        }
    };
    if !metadata.file_type().is_file() {
        return Err(Error::NoFile {
            path: path.to_owned(),
        });
    }
    Ok(Some(Moment {
        seconds: metadata.mtime(),
        nanoseconds: u32::try_from(metadata.mtime_nsec()).unwrap_or(0),
    }))
}

/// `at` saved at `path`, where it lies within `bounds`: the file made where
/// there is none, everyone's to read (0644), as systemd-timesyncd makes it,
/// and its modification time set -- on a regular file alone, opened without
/// waiting, so that a FIFO, a socket or a device at the path is refused at
/// once and never written through or waited on. A mode is set once, where
/// the file is made: a file there already of another mode keeps it, and is
/// answered as [`Departed`], for its caller to say.
///
/// # Errors
///
/// [`Error::Unbounded`] for a time outside the image's dates, which is not
/// written; [`Error::NoFile`] where the path names something other than a
/// regular file -- what the open names, a directory, which it refuses
/// with `EISDIR`, or a FIFO with no reader, a socket or a device with none
/// behind it, which it refuses with `ENXIO`;
/// [`Error::Unwritten`] where the file cannot be made, its mode read or its
/// time set.
pub fn write(path: &Path, at: SystemTime, bounds: Bounds) -> Result<Option<Departed>, Error> {
    let moment = moment(at);
    bounds
        .hold(moment)
        .map_err(|source| Error::Unbounded { at: moment, source })?;
    let unwritten = |source| Error::Unwritten {
        path: path.to_owned(),
        source,
    };
    let no_file = || Error::NoFile {
        path: path.to_owned(),
    };
    // A link is never followed, as `read` follows none: the service's mode
    // and time are never set on another file through one. Nothing is
    // waited on: an open that would wait for a FIFO's reader is refused at
    // once, with `ENXIO`, as a socket's and an absent device's is; a
    // directory is refused with `EISDIR`.
    let flags = atomos_syscall::fs::OFlags::NOFOLLOW | atomos_syscall::fs::OFlags::NONBLOCK;
    let opened = |made: bool| {
        OpenOptions::new()
            .write(true)
            .create_new(made)
            .truncate(false)
            .mode(0o644)
            .custom_flags(flags.bits().cast_signed())
            .open(path)
    };
    let no_regular_file = |error: &std::io::Error| {
        [Errno::NXIO, Errno::ISDIR]
            .iter()
            .any(|errno| error.raw_os_error() == Some(errno.raw_os_error()))
    };
    let (file, made) = match opened(true) {
        Ok(file) => (file, true),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => match opened(false) {
            Ok(file) => (file, false),
            Err(error) if no_regular_file(&error) => return Err(no_file()),
            Err(error) => return Err(unwritten(error)),
        },
        Err(error) if no_regular_file(&error) => return Err(no_file()),
        Err(error) => return Err(unwritten(error)),
    };
    // What was opened is a regular file, or nothing is set on it.
    let metadata = file.metadata().map_err(unwritten)?;
    if !metadata.file_type().is_file() {
        return Err(no_file());
    }
    let departed = if made {
        // The mode set on the file this save made: the one it is made
        // with is masked by the service's UMask=0077.
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the clock file this save made, given the mode its UMask masks"
        )]
        file.set_permissions(Permissions::from_mode(0o644))
            .map_err(unwritten)?;
        None
    } else {
        let found = metadata.permissions().mode() & 0o7777;
        (found != 0o644).then(|| Departed {
            path: path.to_owned(),
            mode: found,
        })
    };
    file.set_times(FileTimes::new().set_modified(at))
        .map_err(unwritten)?;
    Ok(departed)
}

/// The file the time is saved in, there already with another mode than the
/// one the service makes it with: a departure from the plan, said and never
/// set right (CONTRIBUTING §3, "A state is set once"; D-20261223-0423-2).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{path} has the mode {mode:o}, not the 644 the time service makes it with: another hand \
     changed it, and it is never set back; the time is saved in it all the same"
)]
pub struct Departed {
    /// The file.
    pub path: PathBuf,
    /// Its mode.
    pub mode: u32,
}

/// `at` as a moment of the clock, before 1970 as after it.
#[must_use]
pub fn moment(at: SystemTime) -> Moment {
    let nanoseconds = match at.duration_since(UNIX_EPOCH) {
        Ok(since) => i64::try_from(since.as_nanos()).unwrap_or(i64::MAX),
        Err(before) => i64::try_from(before.duration().as_nanos()).map_or(i64::MIN, |n| -n),
    };
    Moment::of_nanoseconds_since_1970(nanoseconds)
}

/// The time saved, as `synchronise` saves it: while the clock is
/// synchronised, every [`SAVED_EVERY`] at most, and once more as it stops.
#[derive(Debug)]
pub struct Saver {
    path: PathBuf,
    bounds: Bounds,
    /// When it was saved last, or tried.
    last: Option<Instant>,
    /// Whether the last try failed: a failure is said once, not every
    /// minute it lasts.
    failing: bool,
    /// Whether the file's departed mode is said: once a run.
    departure_said: bool,
}

impl Saver {
    /// A saver of the time at `path`, within `bounds`, that has saved
    /// nothing yet.
    #[must_use]
    pub const fn new(path: PathBuf, bounds: Bounds) -> Self {
        Self {
            path,
            bounds,
            last: None,
            failing: false,
            departure_said: false,
        }
    }

    /// The time `at` saved where the clock is `synchronised` and the last
    /// time was saved [`SAVED_EVERY`] or more before `now`.
    pub fn kept(
        &mut self,
        synchronised: bool,
        at: SystemTime,
        now: Instant,
        journal: &mut dyn Journal,
    ) {
        if !synchronised
            || self
                .last
                .is_some_and(|last| now.saturating_duration_since(last) < SAVED_EVERY)
        {
            return;
        }
        self.save(at, now, journal);
    }

    /// How long a round may wait at most `now` so that the time is saved
    /// on time: while the clock is `synchronised`, no longer than until the
    /// next save falls due -- none where it is due already, or was never
    /// made -- and never longer than `longest`, the round's own bound. A
    /// round that waited its whole bound -- up to 1024 s on a steady clock
    /// -- would otherwise save every quarter of an hour, and a power cut
    /// would cost the next boot that much.
    #[must_use]
    pub fn within(&self, synchronised: bool, now: Instant, longest: Duration) -> Duration {
        if !synchronised {
            return longest;
        }
        self.last
            .map_or(Duration::ZERO, |last| {
                SAVED_EVERY.saturating_sub(now.saturating_duration_since(last))
            })
            .min(longest)
    }

    /// The time `at` saved as the process stops, where the clock is
    /// `synchronised`, however short a while ago it was saved last.
    pub fn stopped(
        &mut self,
        synchronised: bool,
        at: SystemTime,
        now: Instant,
        journal: &mut dyn Journal,
    ) {
        if synchronised {
            self.save(at, now, journal);
        }
    }

    /// The time `at` saved, and a failure said where the one before did
    /// not fail.
    fn save(&mut self, at: SystemTime, now: Instant, journal: &mut dyn Journal) {
        self.last = Some(now);
        match write(&self.path, at, self.bounds) {
            Ok(departed) => {
                self.failing = false;
                if let Some(departed) = departed
                    && !self.departure_said
                {
                    journal.say(
                        Priority::Warning,
                        &SAVED_TIME_MODE_DEPARTED,
                        format_args!("{departed}"),
                    );
                    self.departure_said = true;
                }
            }
            Err(error) => {
                if !self.failing {
                    journal.say(
                        Priority::Warning,
                        &SAVED_TIME_FAILED,
                        format_args!(
                            "the clock's time could not be saved, and the next boot raises the \
                             clock to an earlier one: {}",
                            said(&error)
                        ),
                    );
                }
                self.failing = true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use atomos_journal::message::time::{SAVED_TIME_FAILED, SAVED_TIME_MODE_DEPARTED};
    use atomos_journal::{Priority, Recording};

    use super::{Error, SAVED_EVERY, Saver, moment, read, write};
    use crate::steering::{Bounds, IMAGE_LIFETIME, Moment, Refusal};

    /// The image's date, 2026-12-01, and a moment three weeks after it.
    const EPOCH: i64 = 1_796_083_200;
    const TODAY: i64 = 1_797_897_600;

    fn at(seconds: i64, nanoseconds: u32) -> SystemTime {
        UNIX_EPOCH
            + Duration::from_secs(u64::try_from(seconds).expect("after 1970"))
            + Duration::from_nanos(u64::from(nanoseconds))
    }

    /// Verifies: REQ-TIME-165, REQ-TIME-202. Technique: partition. Oracle: relation.
    #[test]
    fn a_time_saved_reads_back_to_the_nanosecond() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("clock");
        // No file: no time saved, and no error.
        assert_eq!(read(&path).expect("nothing to read"), None);
        let bounds = Bounds::of_the_image(EPOCH);
        write(&path, at(TODAY, 123_456_789), bounds).expect("saved");
        assert_eq!(
            read(&path).expect("read"),
            Some(Moment {
                seconds: TODAY,
                nanoseconds: 123_456_789
            })
        );
        // An empty file, everyone's to read, as systemd-timesyncd makes it.
        let metadata = std::fs::metadata(&path).expect("the file");
        assert_eq!(metadata.len(), 0);
        assert_eq!(metadata.permissions().mode() & 0o777, 0o644);
        // Saved again, the time moves; the file is the same.
        write(&path, at(TODAY + 60, 0), bounds).expect("saved again");
        assert_eq!(
            read(&path).expect("read"),
            Some(Moment {
                seconds: TODAY + 60,
                nanoseconds: 0
            })
        );
    }

    /// Verifies: REQ-TIME-202. Technique: partition. Oracle: observation.
    #[test]
    fn a_file_there_already_of_another_mode_is_said_and_never_set_right() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("clock");
        let bounds = Bounds::of_the_image(EPOCH);
        assert_eq!(write(&path, at(TODAY, 0), bounds).expect("made"), None);
        assert_eq!(write(&path, at(TODAY, 0), bounds).expect("saved"), None);
        for (minute, departed) in [(1, 0o600), (2, 0o666)] {
            // Changed by another hand, which a save never sets right.
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the file this test made, given another hand's mode"
            )]
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(departed))
                .expect("changed");
            let departure = write(&path, at(TODAY + 60 * minute, 0), bounds)
                .expect("saved")
                .expect("departed");
            assert_eq!(departure.mode, departed);
            assert_eq!(
                departure.to_string(),
                format!(
                    "{} has the mode {departed:o}, not the 644 the time service makes it with: \
                     another hand changed it, and it is never set back; the time is saved in it \
                     all the same",
                    path.display()
                )
            );
            let mode = std::fs::metadata(&path)
                .expect("the file")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, departed);
            assert_eq!(
                read(&path).expect("read").map(|moment| moment.seconds),
                Some(TODAY + 60 * minute)
            );
        }
        // The saver says it once a run, however many saves.
        let mut saver = Saver::new(path.clone(), bounds);
        let mut journal = Recording::default();
        let start = Instant::now();
        for minute in 0..3 {
            saver.kept(
                true,
                at(TODAY + 60 * minute, 0),
                start + SAVED_EVERY * u32::try_from(minute).expect("few"),
                &mut journal,
            );
        }
        assert_eq!(journal.said(), ["saved-time-mode-departed"], "{journal:?}");
        let said = journal.of(&SAVED_TIME_MODE_DEPARTED);
        assert_eq!(said[0].priority, Priority::Warning);
        assert!(
            said[0].text.contains("another hand changed it"),
            "{journal:?}"
        );
        assert_eq!(
            read(&path).expect("read").map(|moment| moment.seconds),
            Some(TODAY + 120)
        );
    }

    /// Verifies: REQ-TIME-71. Technique: boundary. Oracle: specification.
    #[test]
    fn a_time_outside_the_image_s_dates_is_not_saved() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("clock");
        let bounds = Bounds::of_the_image(EPOCH);
        let horizon = EPOCH + IMAGE_LIFETIME;
        // At either end: saved.
        for seconds in [EPOCH, horizon] {
            write(&path, at(seconds, 0), bounds).expect("saved");
            assert_eq!(read(&path).expect("read").map(|m| m.seconds), Some(seconds));
        }
        // Past the horizon by a nanosecond, or before the date: neither
        // written nor made.
        std::fs::remove_file(&path).expect("removed");
        for (time, refusal) in [
            (at(horizon, 1), Refusal::PastTheHorizon),
            (at(EPOCH - 1, 0), Refusal::BeforeTheFloor),
        ] {
            let error = write(&path, time, bounds).expect_err("not saved");
            assert!(
                matches!(error, Error::Unbounded { source, .. } if source == refusal),
                "{}",
                atomos_error::said(&error)
            );
            assert_eq!(read(&path).expect("read"), None);
        }
        let error = write(&path, at(horizon + 1, 0), bounds).expect_err("not saved");
        assert_eq!(
            atomos_error::said(&error),
            format!(
                "the time {} is not saved: a step to after the image's horizon, which it is not \
                 built to run at",
                Moment {
                    seconds: horizon + 1,
                    nanoseconds: 0
                }
            )
        );
    }

    /// Verifies: REQ-TIME-201. Technique: fault-injection, partition. Oracle: specification.
    #[test]
    fn what_cannot_be_read_or_written_is_said_by_what_it_is() {
        let directory = tempfile::tempdir().expect("a directory");
        // A directory, and a link to a file, are no file of the time's.
        let error = read(directory.path()).expect_err("a directory");
        assert!(
            matches!(error, Error::NoFile { .. }),
            "{}",
            atomos_error::said(&error)
        );
        let file = directory.path().join("file");
        std::fs::write(&file, "").expect("written");
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(&file, &link).expect("linked");
        let error = read(&link).expect_err("a link");
        assert!(
            error.to_string().ends_with("link is no file"),
            "{}",
            atomos_error::said(&error)
        );
        // Nor is one written through: the file it names keeps its mode and
        // its time.
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the file this test made, its own alone"
        )]
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("set");
        let before = std::fs::metadata(&file)
            .expect("there")
            .modified()
            .expect("a time");
        let error = write(&link, at(TODAY, 0), Bounds::of_the_image(EPOCH)).expect_err("a link");
        assert!(
            matches!(error, Error::Unwritten { .. }),
            "{}",
            atomos_error::said(&error)
        );
        let after = std::fs::metadata(&file).expect("there");
        assert_eq!(after.permissions().mode() & 0o777, 0o600);
        assert_eq!(after.modified().expect("a time"), before);
        // A path under a file cannot be looked at, nor written.
        let under = file.join("clock");
        let error = read(&under).expect_err("under a file");
        assert!(
            matches!(error, Error::Unread { .. }),
            "{}",
            atomos_error::said(&error)
        );
        assert!(
            error.to_string().ends_with("could not be read"),
            "{}",
            atomos_error::said(&error)
        );
        let error =
            write(&under, at(TODAY, 0), Bounds::of_the_image(EPOCH)).expect_err("under a file");
        assert!(
            error.to_string().ends_with("clock could not be written"),
            "{}",
            atomos_error::said(&error)
        );
    }

    /// Verifies: REQ-TIME-201. Technique: partition, fault-injection. Oracle: specification.
    ///
    /// A time is saved on a regular file alone, and the write waits on
    /// nothing: by the kind of what the path names -- a regular file
    /// (saved), a directory, a FIFO no one reads, a FIFO a reader holds
    /// open, and a socket -- each other kind refused as no file, at once,
    /// and none of them given the service's mode or time.
    #[test]
    fn a_time_is_saved_on_a_regular_file_alone_and_waits_on_nothing() {
        let directory = tempfile::tempdir().expect("a directory");
        let bounds = Bounds::of_the_image(EPOCH);
        let fifo = |name: &str| {
            let path = directory.path().join(name);
            atomos_syscall::fs::mknodat(
                atomos_syscall::fs::CWD,
                &path,
                atomos_syscall::fs::FileType::Fifo,
                atomos_syscall::fs::Mode::from_raw_mode(0o600),
                0,
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&std::io::Error::from(error))));
            path
        };
        let regular = directory.path().join("clock");
        write(&regular, at(TODAY, 0), bounds).expect("saved");
        let unread = fifo("unread");
        let held = fifo("held");
        // A reader that waits on nothing either: the FIFO held open for
        // reading while the time is written.
        let _reader = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(atomos_syscall::fs::OFlags::NONBLOCK.bits().cast_signed())
            .open(&held)
            .expect("a reader");
        let socket = directory.path().join("socket");
        let _listening = std::os::unix::net::UnixListener::bind(&socket).expect("bound");
        for path in [directory.path().to_owned(), unread, held, socket] {
            let before = std::fs::symlink_metadata(&path).expect("there");
            let mode = before.permissions().mode();
            let error = write(&path, at(TODAY, 0), bounds).expect_err("no file");
            assert!(
                matches!(&error, Error::NoFile { path: said } if *said == path),
                "{}: {}",
                path.display(),
                atomos_error::said(&error)
            );
            let after = std::fs::symlink_metadata(&path).expect("there");
            assert_eq!(after.permissions().mode(), mode, "{}", path.display());
            assert_eq!(
                after.modified().expect("a time"),
                before.modified().expect("a time"),
                "{}",
                path.display()
            );
        }
        assert_eq!(
            read(&regular).expect("read").map(|m| m.seconds),
            Some(TODAY)
        );
    }

    /// Verifies: REQ-TIME-244. Technique: boundary. Oracle: specification.
    #[test]
    fn a_moment_is_read_from_the_system_s_time_either_side_of_1970() {
        assert_eq!(
            moment(at(5, 7)),
            Moment {
                seconds: 5,
                nanoseconds: 7
            }
        );
        assert_eq!(
            moment(UNIX_EPOCH - Duration::from_nanos(1)),
            Moment {
                seconds: -1,
                nanoseconds: 999_999_999
            }
        );
        // Further than an i64 of nanoseconds reaches: the furthest it does.
        // Some 35,000 years either way, which the system's time holds.
        let far = Duration::from_secs(1 << 40);
        let late = UNIX_EPOCH.checked_add(far).expect("a time it holds");
        assert_eq!(moment(late), Moment::of_nanoseconds_since_1970(i64::MAX));
        let early = UNIX_EPOCH.checked_sub(far).expect("a time it holds");
        assert_eq!(moment(early), Moment::of_nanoseconds_since_1970(i64::MIN));
    }

    /// Verifies: REQ-TIME-71. Technique: state-transition, boundary. Oracle: specification.
    #[test]
    fn the_time_is_saved_while_synchronised_every_minute_and_as_it_stops() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("clock");
        let mut saver = Saver::new(path.clone(), Bounds::of_the_image(EPOCH));
        let mut journal = Recording::default();
        let start = Instant::now();
        let seconds = |path| {
            read(path)
                .expect("read")
                .map(|moment: Moment| moment.seconds)
        };
        // Not synchronised: nothing saved, as long as it lasts.
        saver.kept(false, at(TODAY, 0), start, &mut journal);
        saver.stopped(false, at(TODAY, 0), start, &mut journal);
        assert_eq!(seconds(&path), None);
        // Synchronised: saved at once ...
        saver.kept(true, at(TODAY, 0), start, &mut journal);
        assert_eq!(seconds(&path), Some(TODAY));
        // ... not again within the minute ...
        let later = |by| start + by;
        saver.kept(
            true,
            at(TODAY + 59, 0),
            later(Duration::from_secs(59)),
            &mut journal,
        );
        assert_eq!(seconds(&path), Some(TODAY));
        // ... again once it is up ...
        saver.kept(true, at(TODAY + 60, 0), later(SAVED_EVERY), &mut journal);
        assert_eq!(seconds(&path), Some(TODAY + 60));
        // ... and as it stops, however soon after.
        saver.stopped(true, at(TODAY + 61, 0), later(SAVED_EVERY), &mut journal);
        assert_eq!(seconds(&path), Some(TODAY + 61));
        assert_eq!(journal.said(), Vec::<&str>::new());
    }

    /// Verifies: REQ-TIME-203. Technique: boundary. Oracle: specification.
    #[test]
    fn a_synchronised_round_waits_no_longer_than_until_the_next_save() {
        // The time saved every minute while synchronised (decision 0207),
        // however long a steady clock's round may wait.
        // Boundary values on a model clock, decided by the wait.
        let directory = tempfile::tempdir().expect("a directory");
        let mut saver = Saver::new(directory.path().join("clock"), Bounds::of_the_image(EPOCH));
        let longest = crate::synchronise::LAST_RETRY;
        let start = Instant::now();
        // Not synchronised: the round's own bound, nothing to save.
        assert_eq!(saver.within(false, start, longest), longest);
        // Synchronised and never saved: due at once.
        assert_eq!(saver.within(true, start, longest), Duration::ZERO);
        saver.kept(true, at(TODAY, 0), start, &mut Recording::default());
        // Saved: the rest of the minute, then nothing once it is up.
        assert_eq!(saver.within(true, start, longest), SAVED_EVERY);
        let later = start + Duration::from_secs(50);
        assert_eq!(saver.within(true, later, longest), Duration::from_secs(10));
        assert_eq!(
            saver.within(true, start + SAVED_EVERY, longest),
            Duration::ZERO
        );
        assert_eq!(saver.within(true, start + longest, longest), Duration::ZERO);
        // And never past the round's own bound.
        let short = Duration::from_secs(4);
        assert_eq!(saver.within(true, start, short), short);
    }

    /// Verifies: REQ-TIME-204. Technique: state-transition, fault-injection. Oracle: specification.
    #[test]
    fn a_time_that_cannot_be_saved_is_said_once_until_it_is_saved_again() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("missing").join("clock");
        let mut saver = Saver::new(path.clone(), Bounds::of_the_image(EPOCH));
        let mut journal = Recording::default();
        let start = Instant::now();
        // The directory not there: said once, however many minutes.
        for minute in 0..3 {
            saver.kept(
                true,
                at(TODAY + 60 * minute, 0),
                start + SAVED_EVERY * u32::try_from(minute).expect("few"),
                &mut journal,
            );
        }
        assert_eq!(journal.said(), ["saved-time-failed"], "{journal:?}");
        assert_eq!(journal.entries[0].priority, Priority::Warning);
        // Once it can be, it is; and a failure after that is said again.
        std::fs::create_dir(directory.path().join("missing")).expect("made");
        saver.stopped(true, at(TODAY, 0), start, &mut journal);
        assert_eq!(
            read(&path).expect("read").map(|moment| moment.seconds),
            Some(TODAY)
        );
        saver.stopped(true, at(TODAY + EPOCH, 0), start, &mut journal);
        assert_eq!(journal.of(&SAVED_TIME_FAILED).len(), 2, "{journal:?}");
    }
}

// SPDX-License-Identifier: Apache-2.0

//! What the agent reads for a machine's status, each source by the one
//! reader atomos has of it -- never a second (decision 0302, "one
//! source"): the clock by the time service's own record and its reader
//! (`atomos-time-record`), the power supplies by the power service's one
//! reader of them (`atomos-power`), the room of the machine's own state by
//! the kernel's `statvfs(3)` (`atomos-syscall`), and the machine's name by
//! `uname(2)`'s.
//!
//! The pools (the ZFS library's published pool state), the units (systemd
//! over D-Bus), the pressure (the resource library), the sensors (the
//! hardware library), the certificates and the backups are read by their
//! own items' blocks, each through its one reader once it is on the line
//! (decision 0302; roadmap M17.45): until then the agent says nothing of
//! them, never a reading it does not have.
//!
//! A source that cannot be read is said with why, as its reader says it;
//! nothing here judges.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use atomos_syscall_process::Errno;

/// The longest time record read: the record of a clock with many sources
/// is a few kibibytes.
pub const RECORD: u64 = 64 * 1024;

/// Where the sources are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    /// The kernel's sysfs, where the power supplies are.
    pub sysfs: PathBuf,
    /// The time service's record.
    pub time: PathBuf,
    /// Where the machine's own state is: the root, whose writable layer
    /// holds what changed on the image (decision 0094).
    pub state: PathBuf,
}

impl Places {
    /// The places on a machine.
    #[must_use]
    pub fn machine() -> Self {
        Self {
            sysfs: PathBuf::from("/sys"),
            time: PathBuf::from(atomos_time_record::FILE),
            state: PathBuf::from("/"),
        }
    }

    /// What the agent opens to read: the directory of the time service's
    /// record, which it watches and reads the record in, and the kernel's
    /// list of power supplies. The root's room is asked by `statfs(2)`,
    /// which opens nothing. The unit says them as the paths it reads, and
    /// its profile is compiled from them (decision 0411).
    #[must_use]
    pub fn read(&self) -> [PathBuf; 2] {
        [
            self.time.parent().unwrap_or(&self.time).to_path_buf(),
            self.sysfs.join(atomos_power::supply::CLASS),
        ]
    }
}

/// The room of a file system: how many bytes are still available to
/// write, of how many.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Room {
    /// The bytes available to an unprivileged writer.
    pub available: u64,
    /// The file system's size, in bytes.
    pub size: u64,
}

atomos_error::error! {
    /// Why a source was not read, as its reader says it.
    #[derive(Debug)]
    pub enum Unread {
        /// The kernel did not say the machine's name.
        #[error("the machine's name could not be asked")]
        Name(#[source] Errno),
        /// The name it said is no text.
        #[error("the machine's name is not text")]
        NameNotText,
        /// The time service's record could not be read.
        #[error("{} could not be read", .0.display())]
        Record(PathBuf, #[source] std::io::Error),
        /// It is longer than any record.
        #[error("{} is longer than {RECORD} bytes, which no record is", .0.display())]
        Long(PathBuf),
        /// It is no record.
        #[error("{} is no record", .0.display())]
        Malformed(PathBuf, #[source] atomos_time_record::Malformed),
        /// The kernel did not say a file system's room.
        #[error("the room at {} could not be asked", .0.display())]
        Room(PathBuf, #[source] Errno),
        /// A power supply could not be read.
        #[error(transparent)]
        Supply(#[from] atomos_power::supply::Unread),
    }
}

/// One evaluation's readings, each its value or why it was not read.
#[derive(Debug)]
pub struct Readings {
    /// The machine's name.
    pub machine: Result<String, Unread>,
    /// The time service's record.
    pub clock: Result<atomos_time_record::Status, Unread>,
    /// The room of the machine's own state.
    pub state: Result<Room, Unread>,
    /// What powers the machine.
    pub supply: Result<atomos_power::supply::Supply, Unread>,
}

/// Every source at `places` read, now.
#[must_use]
pub fn read(places: &Places) -> Readings {
    Readings {
        machine: name(),
        clock: clock(&places.time),
        state: room(&places.state),
        supply: supply(&places.sysfs),
    }
}

/// The machine's name, as the kernel holds it.
fn name() -> Result<String, Unread> {
    let name = atomos_syscall::system::nodename().map_err(Unread::Name)?;
    String::from_utf8(name).map_err(|_| Unread::NameNotText)
}

/// The time service's record at `file`, at most [`RECORD`] bytes.
fn clock(file: &Path) -> Result<atomos_time_record::Status, Unread> {
    let mut text = String::new();
    std::fs::File::open(file)
        .and_then(|file| file.take(RECORD + 1).read_to_string(&mut text))
        .map_err(|error| Unread::Record(file.to_owned(), error))?;
    if text.len() as u64 > RECORD {
        return Err(Unread::Long(file.to_owned()));
    }
    atomos_time_record::Status::read(&text)
        .map_err(|malformed| Unread::Malformed(file.to_owned(), malformed))
}

/// The room of the file system `place` is on.
fn room(place: &Path) -> Result<Room, Unread> {
    let room = atomos_syscall::fs::statvfs(place)
        .map_err(|errno| Unread::Room(place.to_owned(), errno))?;
    Ok(Room {
        available: room.f_bavail.saturating_mul(room.f_frsize),
        size: room.f_blocks.saturating_mul(room.f_frsize),
    })
}

/// What powers the machine, by the supplies under `sysfs` the machine
/// itself holds: unread where one of them could not be read, as a battery
/// among them may be.
fn supply(sysfs: &Path) -> Result<atomos_power::supply::Supply, Unread> {
    let listed = atomos_power::supply::listed(sysfs);
    match listed.unread.into_iter().next() {
        Some(unread) => Err(Unread::Supply(unread)),
        None => Ok(atomos_power::supply::Supply::of(&listed.sources)),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_device_place::laying;
    use atomos_error::said;

    use super::{Places, RECORD, Room, clock, read, room, supply};

    /// A record of a synchronised clock, 2 ms behind, as the time service
    /// writes it.
    fn record() -> String {
        atomos_time_record::Status {
            synchronised: true,
            offset: Some(2_000_000),
            ..atomos_time_record::Status::default()
        }
        .written()
    }

    /// Verifies: REQ-STATUS-18. Technique: partition. Oracle: the time
    /// service's own writer.
    #[test]
    fn the_clock_is_read_from_the_time_service_s_record_and_said_where_it_is_not() {
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("status");
        assert!(said(&clock(&file).expect_err("no record")).contains("could not be read"));
        std::fs::write(&file, record()).expect("the record");
        assert_eq!(clock(&file).expect("the record").offset, Some(2_000_000));
        std::fs::write(&file, "a line of no record\n").expect("the file");
        assert!(said(&clock(&file).expect_err("no record")).contains("is no record"));
        let long = usize::try_from(RECORD).expect("a size") + 1;
        std::fs::write(&file, "x".repeat(long)).expect("the file");
        assert!(said(&clock(&file).expect_err("too long")).contains("longer than"));
    }

    /// Verifies: REQ-STATUS-18. Technique: partition. Oracle: the kernel,
    /// asked again.
    #[test]
    fn the_room_of_a_file_system_is_the_kernel_s_and_said_where_it_is_not_there() {
        let directory = tempfile::tempdir().expect("a directory");
        let Room { available, size } = room(directory.path()).expect("the room");
        let asked = atomos_syscall::fs::statvfs(directory.path()).expect("the room");
        assert_eq!(size, asked.f_blocks * asked.f_frsize);
        assert!(available <= size);
        let gone = directory.path().join("gone");
        assert!(said(&room(&gone).expect_err("no file system")).contains("could not be asked"));
    }

    /// Verifies: REQ-STATUS-18. Technique: partition -- no supply, a
    /// battery of the machine's, one unreadable. Oracle: the power
    /// service's reader.
    #[test]
    fn the_power_is_the_power_service_s_reading_and_unread_where_a_supply_is() {
        let sysfs = tempfile::tempdir().expect("a directory");
        let class = sysfs.path().join(atomos_power::supply::CLASS);
        assert_eq!(
            supply(sysfs.path()).expect("no supply"),
            atomos_power::supply::Supply::MAINS
        );
        let battery = laying::member(sysfs.path(), "power_supply", "BAT0", laying::ACPI_BATTERY)
            .expect("the battery");
        std::fs::write(
            battery.join("uevent"),
            "POWER_SUPPLY_NAME=BAT0\nPOWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_SCOPE=System\n\
             POWER_SUPPLY_STATUS=Discharging\nPOWER_SUPPLY_PRESENT=1\nPOWER_SUPPLY_CAPACITY=40\n",
        )
        .expect("its record");
        let read = supply(sysfs.path()).expect("the supply");
        assert!(read.on_battery());
        assert_eq!(read.battery.and_then(|battery| battery.percent), Some(40));
        std::fs::create_dir_all(class.join("AC")).expect("a supply without a record");
        assert!(said(&supply(sysfs.path()).expect_err("unreadable")).contains("AC"));
    }

    /// Verifies: REQ-STATUS-18. Technique: partition. Oracle: specification.
    #[test]
    fn every_source_is_read_at_its_place() {
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::write(directory.path().join("status"), record()).expect("the record");
        let places = Places {
            sysfs: directory.path().to_owned(),
            time: directory.path().join("status"),
            state: directory.path().to_owned(),
        };
        let readings = read(&places);
        assert!(readings.machine.is_ok_and(|name| !name.is_empty()));
        assert!(readings.clock.is_ok());
        assert!(readings.state.is_ok());
        assert_eq!(
            readings.supply.expect("no supply"),
            atomos_power::supply::Supply::MAINS
        );
        assert_eq!(Places::machine().state, Path::new("/"));
        assert_eq!(
            Places::machine().read(),
            [
                std::path::PathBuf::from("/run/atomos-time"),
                std::path::PathBuf::from("/sys/class/power_supply")
            ]
        );
    }
}

// SPDX-License-Identifier: Apache-2.0

//! What the agent reads for a machine's status, each source by the one
//! reader atomos has of it -- never a second (decision 0302, "one
//! source"): the clock by the time service's own interface and its one
//! client (`atomos-time-interface`), followed as the service says it
//! ([`followed`]), the power supplies by the power service's one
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

use std::path::{Path, PathBuf};

use atomos_syscall_process::Errno;
use atomos_time_interface::Synchronisation;
use atomos_time_interface::client::ANSWERED_WITHIN;

/// What the time service said last: how the clock stands, or why it said
/// nothing -- a socket away, no answer within [`ANSWERED_WITHIN`], a
/// connection ended -- as its client says it.
pub type Said = Result<Synchronisation, String>;

/// Where the sources are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    /// The kernel's sysfs, where the power supplies are.
    pub sysfs: PathBuf,
    /// The time service's interface, its socket.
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
            time: PathBuf::from(atomos_time_interface::SOCKET),
            state: PathBuf::from("/"),
        }
    }

    /// What the agent opens: the time service's socket, which it connects
    /// to and opens nothing else of the service's -- its directory, whose
    /// changes its client waits on while the socket is away, is only
    /// watched -- and the kernel's list of power supplies. The root's room
    /// is asked by `statfs(2)`, which opens nothing. The unit says them as
    /// the paths it reads, and its profile is compiled from them (decision
    /// 0411).
    #[must_use]
    pub fn read(&self) -> [PathBuf; 2] {
        [
            self.time.clone(),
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
        /// The time service has said nothing yet since the agent started.
        #[error("the time service at {} has not answered yet", .0.display())]
        Unanswered(PathBuf),
        /// It said no clock, as its client says why.
        #[error("the time service at {} says no clock: {}", .0.display(), .1)]
        Time(PathBuf, String),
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
    /// What the time service said last.
    pub clock: Result<Synchronisation, Unread>,
    /// The room of the machine's own state.
    pub state: Result<Room, Unread>,
    /// What powers the machine.
    pub supply: Result<atomos_power::supply::Supply, Unread>,
}

/// Every source at `places` read, now -- the clock as the time service
/// said it last, `heard` ([`followed`]), none where it said nothing yet.
#[must_use]
pub fn read(places: &Places, heard: Option<&Said>) -> Readings {
    Readings {
        machine: name(),
        clock: clock(&places.time, heard),
        state: room(&places.state),
        supply: supply(&places.sysfs),
    }
}

/// The time service at `socket` followed, each word it says handed to
/// `told` as it says it -- a synchronisation, or why there is none --
/// until `told` answers `false`: its one client's follower
/// ([`atomos_time_interface::client::followed`]), each first answer due
/// within [`ANSWERED_WITHIN`], so that a service that does not answer is
/// said so within it and the clock is unknown, never fine.
pub fn followed(socket: &Path, mut told: impl FnMut(Said) -> bool) {
    atomos_time_interface::client::followed(socket, ANSWERED_WITHIN, &mut |said| {
        told(said.cloned().map_err(|error| atomos_error::said(error)))
    });
}

/// The machine's name, as the kernel holds it.
fn name() -> Result<String, Unread> {
    let name = atomos_syscall::system::nodename().map_err(Unread::Name)?;
    String::from_utf8(name).map_err(|_| Unread::NameNotText)
}

/// The clock as the time service at `socket` said it last, `heard`.
fn clock(socket: &Path, heard: Option<&Said>) -> Result<Synchronisation, Unread> {
    match heard {
        None => Err(Unread::Unanswered(socket.to_owned())),
        Some(Ok(said)) => Ok(said.clone()),
        Some(Err(why)) => Err(Unread::Time(socket.to_owned(), why.clone())),
    }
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
    use atomos_time_interface::{Standing, Synchronisation};

    use super::{Places, Room, clock, read, room, supply};

    /// A synchronised clock, 2 ms behind, as the time service says it.
    fn synchronised() -> Synchronisation {
        Synchronisation {
            standing: Standing::Synchronised,
            offset: Some(2_000_000),
            ..Synchronisation::default()
        }
    }

    /// Verifies: REQ-STATUS-18. Technique: partition -- nothing said yet,
    /// a synchronisation said, why none was said. Oracle: the time
    /// service's interface, as its client says it.
    #[test]
    fn the_clock_is_what_the_time_service_said_last_and_said_where_it_said_none() {
        let socket = Path::new("/run/atomos-time/de.ts13.atomos.Time");
        let unanswered = said(&clock(socket, None).expect_err("nothing said"));
        assert!(unanswered.contains("has not answered yet"), "{unanswered}");
        assert_eq!(
            clock(socket, Some(&Ok(synchronised()))).expect("said"),
            synchronised()
        );
        let away =
            said(&clock(socket, Some(&Err("the socket is away".to_owned()))).expect_err("away"));
        assert!(away.contains("says no clock: the socket is away"), "{away}");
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
        let places = Places {
            sysfs: directory.path().to_owned(),
            time: directory.path().join("de.ts13.atomos.Time"),
            state: directory.path().to_owned(),
        };
        let readings = read(&places, Some(&Ok(synchronised())));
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
                std::path::PathBuf::from("/run/atomos-time/de.ts13.atomos.Time"),
                std::path::PathBuf::from("/sys/class/power_supply")
            ]
        );
    }
}

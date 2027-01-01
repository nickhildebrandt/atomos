// SPDX-License-Identifier: Apache-2.0

//! The hypervisor's clock, on a virtual machine whose hypervisor is KVM
//! (round 16, M5.7): `/dev/ptp_kvm`, a PTP clock the guest reads alone,
//! which the host keeps -- and pauses, and moves to another host -- so that
//! following it is following the host.
//!
//! The kernel is asked for the device's time and the wall clock's at one
//! moment where it can say that (`PTP_SYS_OFFSET_PRECISE`, the host's
//! cross-timestamp), and otherwise for a few readings each between two of
//! the wall clock (`PTP_SYS_OFFSET`), of which the narrowest is taken
//! ([`atomos_syscall::ptp::narrowest`]) -- the order chrony's PHC driver
//! tries them in. KVM's driver answers no
//! `PTP_SYS_OFFSET_EXTENDED`, so that request is not made.
//!
//! The device is opened by the synchronising process once udev has named
//! it, read-only: the unit's `DeviceAllow=char-ptp r` is all it is given.
//! Whether it is to come at all is the kernel's word: the synchronising
//! process starts after the unit that loads KVM's driver has ended
//! (`After=modprobe@ptp_kvm.service`), so a clock the driver registered is
//! in the kernel's list of PTP clocks ([`CLOCKS`]) by then, and one that is
//! not there will not come by itself. A clock the kernel holds and udev has
//! not named yet is awaited by udev's own act -- the name made in `/dev`,
//! told by inotify(7), watched before the first look so that nothing
//! between is missed -- never by looking again on a timer.

#![expect(
    clippy::disallowed_types,
    reason = "a watch of its own of the clock's node, its mask named until 05-servingusers5 takes it onto atomos-event-loop's FileWatch (ci/owners.tsv, roadmap M22.622)"
)]

use std::fs::File;
use std::io::ErrorKind;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

use atomos_syscall::fs::inotify::{self, CreateFlags, WatchFlags};
use atomos_syscall::ptp::{
    OffsetSample, PreciseOffset, Reading, narrowest, ptp_sys_offset, ptp_sys_offset_precise,
};
use atomos_syscall_process::Errno;

/// Where udev names KVM's clock.
pub const DEVICE: &str = "/dev/ptp_kvm";

/// Where the kernel lists the PTP clocks it holds, each with its name.
pub const CLOCKS: &str = "/sys/class/ptp";

/// The name KVM's driver gives its clock (`drivers/ptp/ptp_kvm_common.c`),
/// which udev's rule names the device by too.
pub const KVM_CLOCK: &str = "KVM virtual PTP";

/// How many readings `PTP_SYS_OFFSET` is asked for, of which the narrowest
/// is taken.
pub const SAMPLES: usize = 5;

/// The hypervisor's clock, open.
#[derive(Debug)]
pub struct Hypervisor {
    clock: File,
}

impl Hypervisor {
    /// The clock at `path`, opened to read.
    ///
    /// # Errors
    ///
    /// The system's error, where there is no such device yet, or it may not
    /// be opened.
    pub fn open(path: &Path) -> Result<Self, std::io::Error> {
        Ok(Self {
            clock: File::open(path)?,
        })
    }

    /// The clock read now.
    ///
    /// # Errors
    ///
    /// The kernel's error to the last request, where neither answered.
    pub fn read(&self) -> Result<Reading, Errno> {
        reading(
            || ptp_sys_offset_precise(&self.clock),
            || ptp_sys_offset(&self.clock, SAMPLES),
        )
    }
}

atomos_error::error! {
    /// Why the hypervisor's clock gave no reading.
    #[derive(Debug)]
    pub enum Unread {
        /// The kernel holds no clock of KVM's: its driver, whose unit ended
        /// before the synchronising process started, registered none -- the
        /// machine runs on another hypervisor, or on none, or the driver was
        /// withheld. Nothing comes by itself after.
        #[error("the kernel holds no PTP clock of KVM's")]
        Unregistered,
        /// The kernel holds KVM's clock, and udev has not named it yet.
        #[error("the kernel holds it, and udev has not named it yet")]
        Unnamed,
        /// It is named and could not be opened.
        #[error("it could not be opened")]
        Unopened(#[source] std::io::Error),
        /// The device is there and answered neither request.
        #[error("the kernel refused to read it")]
        Refused(#[source] Errno),
        /// The device was open and the kernel took it away (`ENODEV`): its
        /// driver unloaded.
        #[error("the kernel took it away")]
        Gone,
        /// Its directory could not be watched for udev's naming it, and it is
        /// not there: nothing would wake its reader.
        #[error("udev's naming of it could not be watched")]
        Unwatched(#[source] std::io::Error),
        /// The kernel's list of PTP clocks could not be read.
        #[error("the kernel's list of PTP clocks could not be read")]
        Unlisted(#[source] std::io::Error),
    }
}

/// What the synchronising process reads the hypervisor's clock through:
/// the device on the machine, a stand-in in the tests.
pub trait Reads {
    /// The clock read now.
    ///
    /// # Errors
    ///
    /// [`Unread`]: no device, none yet, or one that did not answer.
    fn read(&mut self) -> Result<Reading, Unread>;

    /// What becomes readable when the device may have come, while none is
    /// open: the process waits on it with the servers' sockets, and reads
    /// again only then. None where nothing tells it -- the tests' stand-ins.
    fn awaited(&self) -> Option<BorrowedFd<'_>> {
        None
    }
}

/// The device at a path, opened at its first reading that finds it; until
/// then its directory watched, so that udev's naming it wakes the reader.
#[derive(Debug)]
pub struct Device {
    path: PathBuf,
    clocks: PathBuf,
    open: Option<Hypervisor>,
    /// The watch on the device's directory, made at the first reading that
    /// finds no device open, before it looks.
    named: Option<OwnedFd>,
}

impl Device {
    /// The device at `path`, not opened yet, the kernel's clocks listed
    /// under `clocks` ([`CLOCKS`] on the machine).
    #[must_use]
    pub fn at(path: &Path, clocks: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            clocks: clocks.to_path_buf(),
            open: None,
            named: None,
        }
    }

    /// The device opened, its directory watched before it is looked for,
    /// and the watch kept only while the device may still come:
    /// [`Unread::Unnamed`] where the kernel holds KVM's clock and the name
    /// is not there yet, [`Unread::Unregistered`] where it holds none --
    /// nothing watched after that, since nothing brings it.
    fn opened(&mut self) -> Result<Hypervisor, Unread> {
        let watch = match self.named.take() {
            // What was made is asked of the device's directory, not of the
            // events.
            Some(named) => inotify::drained(&named, drop)
                .map(|_| named)
                .map_err(std::io::Error::from),
            None => watched(&self.path),
        };
        match Hypervisor::open(&self.path) {
            Ok(opened) => Ok(opened),
            Err(error) if error.kind() == ErrorKind::NotFound => {
                let watch = watch.map_err(Unread::Unwatched)?;
                match registered(&self.clocks) {
                    Ok(false) => Err(Unread::Unregistered),
                    Ok(true) => {
                        self.named = Some(watch);
                        Err(Unread::Unnamed)
                    }
                    Err(error) => {
                        self.named = Some(watch);
                        Err(Unread::Unlisted(error))
                    }
                }
            }
            // Named and closed to this reader: udev's fixing its mode wakes
            // it again.
            Err(error) => {
                self.named = watch.ok();
                Err(Unread::Unopened(error))
            }
        }
    }
}

impl Reads for Device {
    fn read(&mut self) -> Result<Reading, Unread> {
        let device = match self.open.take() {
            Some(device) => device,
            None => self.opened()?,
        };
        let read = device.read();
        let (kept, read) = taken(device, read);
        self.open = kept;
        read
    }

    fn awaited(&self) -> Option<BorrowedFd<'_>> {
        self.named.as_ref().map(OwnedFd::as_fd)
    }
}

/// What a reading of the open `device` came to, and the device where it
/// is kept open: not where the kernel took it away (`ENODEV`), so that the
/// next reading awaits it anew.
fn taken<D>(device: D, read: Result<Reading, Errno>) -> (Option<D>, Result<Reading, Unread>) {
    match read {
        Err(Errno::NODEV) => (None, Err(Unread::Gone)),
        read => (Some(device), read.map_err(Unread::Refused)),
    }
}

/// A watch on the directory of `path`, for a name made or moved there, or
/// a name's mode changed -- udev's acts on a device's node and its links.
///
/// # Errors
///
/// What the kernel answered, where the watch could not be made.
fn watched(path: &Path) -> Result<OwnedFd, std::io::Error> {
    let directory = path.parent().unwrap_or(path);
    #[expect(
        clippy::disallowed_methods,
        reason = "a watch of its own of the clock's node, granted until 05-servingusers5 takes it onto atomos-event-loop's FileWatch (ci/owners.tsv, roadmap M22.622)"
    )]
    let named = inotify::init(CreateFlags::NONBLOCK)?;
    inotify::add_watch(
        &named,
        directory,
        WatchFlags::CREATE | WatchFlags::MOVED_TO | WatchFlags::ATTRIB,
    )?;
    Ok(named)
}

/// Whether the kernel holds a clock of KVM's: one of its PTP clocks under
/// `clocks` named [`KVM_CLOCK`]. No list at all is none: the kernel's PTP
/// support not loaded either.
///
/// # Errors
///
/// What the system answered, where the list or a clock's name could not
/// be read -- a clock gone between the two is passed over.
fn registered(clocks: &Path) -> Result<bool, std::io::Error> {
    let entries = match std::fs::read_dir(clocks) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        entries => entries?,
    };
    for entry in entries {
        match std::fs::read_to_string(entry?.path().join("clock_name")) {
            Ok(name) if name.trim_end() == KVM_CLOCK => return Ok(true),
            Err(error) if error.kind() != ErrorKind::NotFound => return Err(error),
            Ok(_) | Err(_) => {}
        }
    }
    Ok(false)
}

/// A reading from `precise` where it answers, else the narrowest of
/// `samples`.
///
/// # Errors
///
/// What `samples` failed with, or [`Errno::NODATA`] where it gave none.
pub fn reading(
    precise: impl FnOnce() -> Result<PreciseOffset, Errno>,
    samples: impl FnOnce() -> Result<Vec<OffsetSample>, Errno>,
) -> Result<Reading, Errno> {
    if let Ok(precise) = precise() {
        return Ok(precise.reading());
    }
    narrowest(&samples()?).ok_or(Errno::NODATA)
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Duration;

    use atomos_syscall::event::{PollFd, PollFlags, poll};
    use atomos_syscall::ptp::{OffsetSample, PreciseOffset};
    use atomos_syscall::time::Timespec;
    use atomos_syscall_process::Errno;

    use super::{Device, Hypervisor, KVM_CLOCK, Reading, Reads, Unread, reading, taken};

    const fn at(seconds: i64, nanoseconds: i64) -> Timespec {
        Timespec {
            tv_sec: seconds,
            tv_nsec: nanoseconds,
        }
    }

    /// Verifies: REQ-TIME-166. Technique: partition. Oracle: specification.
    #[test]
    fn a_cross_timestamp_is_taken_as_it_is() {
        let read = reading(
            || {
                Ok(PreciseOffset {
                    device: at(100, 500),
                    realtime: at(100, 0),
                    monotonic_raw: at(5, 0),
                })
            },
            || panic!("not asked where the precise reading answered"),
        );
        assert_eq!(
            read,
            Ok(Reading {
                offset: 500,
                uncertainty: 0,
                at: at(100, 0)
            })
        );
    }

    /// Verifies: REQ-TIME-166. Technique: partition. Oracle: specification.
    #[test]
    fn without_one_the_narrowest_window_is_taken_at_its_middle() {
        let read = reading(
            || Err(Errno::OPNOTSUPP),
            || {
                Ok(vec![
                    OffsetSample {
                        before: at(10, 0),
                        device: at(10, 900),
                        after: at(10, 1_000),
                    },
                    OffsetSample {
                        before: at(10, 2_000),
                        device: at(9, 999_999_000),
                        after: at(10, 2_200),
                    },
                ])
            },
        );
        assert_eq!(
            read,
            Ok(Reading {
                offset: -3_100,
                uncertainty: 100,
                at: at(10, 2_100)
            })
        );
    }

    /// Verifies: REQ-TIME-166. Technique: fault-injection, partition. Oracle: specification.
    #[test]
    fn a_clock_that_answers_neither_or_nothing_is_said_so() {
        assert_eq!(
            reading(|| Err(Errno::OPNOTSUPP), || Err(Errno::NOTTY)),
            Err(Errno::NOTTY)
        );
        assert_eq!(
            reading(|| Err(Errno::OPNOTSUPP), || Ok(Vec::new())),
            Err(Errno::NODATA)
        );
        // Samples only of windows the wall clock was stepped back across:
        // none to read by.
        let backwards = OffsetSample {
            before: at(10, 5_000),
            device: at(10, 4_000),
            after: at(10, 0),
        };
        assert_eq!(
            reading(|| Err(Errno::OPNOTSUPP), || Ok(vec![backwards])),
            Err(Errno::NODATA)
        );
    }

    /// Verifies: REQ-TIME-132. Technique: fault-injection. Oracle: observation.
    #[test]
    fn a_device_that_is_no_ptp_clock_answers_neither_request() {
        let null = Hypervisor::open(Path::new("/dev/null")).expect("opened");
        assert!(null.read().is_err());
        assert!(Hypervisor::open(Path::new("/nonexistent/ptp_kvm")).is_err());
    }

    /// A kernel's list of PTP clocks in `clocks`, holding the clock
    /// `clock` named `name`.
    fn listed(clocks: &Path, clock: &str, name: &str) {
        let clock = clocks.join(clock);
        std::fs::create_dir_all(&clock).expect("made");
        std::fs::write(clock.join("clock_name"), format!("{name}\n")).expect("written");
    }

    /// Whether `device`'s watch has something to tell, at once.
    fn told(device: &Device) -> bool {
        let awaited = device.awaited().expect("awaited while none is open");
        let mut asked = [PollFd::new(&awaited, PollFlags::IN)];
        poll(&mut asked, Some(&Timespec::from(Duration::ZERO))).expect("asked") > 0
    }

    /// Verifies: REQ-TIME-196, M5.250. Technique: state-transition. Oracle: specification.
    ///
    /// The device never there: whether the hypervisor's clock is to come
    /// is the kernel's word once its driver's unit ended (decision 0207,
    /// amended 2026-12-27) -- said at the first reading, and nothing
    /// watched after it, since nothing brings it.
    #[test]
    fn a_device_the_kernel_never_registered_is_said_not_to_come_and_not_awaited() {
        let root = tempfile::tempdir().expect("a directory");
        let (dev, clocks) = (root.path().join("dev"), root.path().join("ptp"));
        std::fs::create_dir(&dev).expect("made");
        // No list at all, and a list of another clock's and of one gone
        // while listed: none is KVM's.
        let mut device = Device::at(&dev.join("ptp_kvm"), &clocks);
        assert!(matches!(device.read(), Err(Unread::Unregistered)));
        assert!(device.awaited().is_none());
        listed(&clocks, "ptp0", "ptp_vmw");
        std::fs::create_dir(clocks.join("ptp1")).expect("made");
        assert!(matches!(device.read(), Err(Unread::Unregistered)));
        assert!(device.awaited().is_none());
    }

    /// Verifies: REQ-TIME-196, M5.250. Technique: state-transition. Oracle: specification.
    ///
    /// The device late: the kernel holds KVM's clock, udev names it after
    /// the first look; the watch tells it, the reading after opens it -- a
    /// file that is no PTP clock, which the kernel then refuses to read --
    /// and nothing is awaited while it is open.
    #[test]
    fn a_device_the_kernel_holds_is_awaited_by_udev_s_naming_and_kept_open() {
        let root = tempfile::tempdir().expect("a directory");
        let (dev, clocks) = (root.path().join("dev"), root.path().join("ptp"));
        std::fs::create_dir(&dev).expect("made");
        listed(&clocks, "ptp0", KVM_CLOCK);
        let path = dev.join("ptp_kvm");
        let mut device = Device::at(&path, &clocks);
        assert!(matches!(device.read(), Err(Unread::Unnamed)));
        assert!(!told(&device));
        // Another name made wakes it; looked at again, still not named.
        std::fs::write(dev.join("tty1"), "").expect("made");
        assert!(told(&device));
        assert!(matches!(device.read(), Err(Unread::Unnamed)));
        assert!(!told(&device));
        std::os::unix::fs::symlink("/dev/null", &path).expect("named");
        assert!(told(&device));
        assert!(matches!(device.read(), Err(Unread::Refused(_))));
        assert!(device.open.is_some());
        assert!(device.awaited().is_none());
        // Read again, the device opened before is asked.
        assert!(matches!(device.read(), Err(Unread::Refused(_))));
    }

    /// Verifies: REQ-TIME-196, M5.250. Technique: state-transition. Oracle: specification.
    ///
    /// The device there at once: opened at the first reading.
    #[test]
    fn a_device_there_at_once_is_opened_at_the_first_reading() {
        let root = tempfile::tempdir().expect("a directory");
        let path = root.path().join("ptp_kvm");
        std::os::unix::fs::symlink("/dev/null", &path).expect("named");
        let mut device = Device::at(&path, &root.path().join("ptp"));
        assert!(matches!(device.read(), Err(Unread::Refused(_))));
        assert!(device.awaited().is_none());
    }

    /// Verifies: REQ-TIME-196, M5.250. Technique: partition, fault-injection. Oracle: specification.
    ///
    /// Each way the device cannot be had, said by its own reason: named
    /// where it cannot be opened, and awaited still; in a directory that
    /// cannot be watched, and awaited no more; the kernel's list or a
    /// clock's name unreadable, and awaited still.
    #[test]
    fn each_way_the_device_cannot_be_had_is_said_by_its_own_reason() {
        let root = tempfile::tempdir().expect("a directory");
        // A name that leads through a file.
        let path = root.path().join("ptp_kvm");
        std::os::unix::fs::symlink("/dev/null/ptp0", &path).expect("named");
        let mut device = Device::at(&path, &root.path().join("ptp"));
        assert!(matches!(device.read(), Err(Unread::Unopened(_))));
        assert!(device.awaited().is_some());
        // A directory that is not there cannot be watched.
        let mut nowhere = Device::at(Path::new("/nonexistent/ptp_kvm"), root.path());
        assert!(matches!(nowhere.read(), Err(Unread::Unwatched(_))));
        assert!(nowhere.awaited().is_none());
        // A list that is a file, and a clock whose name is a directory.
        let dev = root.path().join("dev");
        std::fs::create_dir(&dev).expect("made");
        let file = root.path().join("file");
        std::fs::write(&file, "").expect("written");
        let mut unlisted = Device::at(&dev.join("ptp_kvm"), &file);
        assert!(matches!(unlisted.read(), Err(Unread::Unlisted(_))));
        assert!(unlisted.awaited().is_some());
        let clocks = root.path().join("ptp");
        std::fs::create_dir_all(clocks.join("ptp0").join("clock_name")).expect("made");
        let mut unnamed = Device::at(&dev.join("ptp_kvm"), &clocks);
        assert!(matches!(unnamed.read(), Err(Unread::Unlisted(_))));
    }

    /// Verifies: REQ-TIME-196, M5.250. Technique: state-transition. Oracle: specification.
    ///
    /// The device gone again: the kernel's `ENODEV` for a clock
    /// unregistered under an open file lets it go; any other answer keeps
    /// it open.
    #[test]
    fn a_device_the_kernel_takes_away_is_let_go_and_any_other_answer_kept() {
        let reading = Reading {
            offset: 1,
            uncertainty: 0,
            at: at(1, 0),
        };
        assert!(matches!(
            taken("the device", Err(Errno::NODEV)),
            (None, Err(Unread::Gone))
        ));
        assert!(matches!(
            taken("the device", Err(Errno::NOTTY)),
            (Some("the device"), Err(Unread::Refused(Errno::NOTTY)))
        ));
        assert!(matches!(
            taken("the device", Ok(reading)),
            (Some("the device"), Ok(read)) if read == reading
        ));
    }
}

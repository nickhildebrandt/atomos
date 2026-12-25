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

use std::fs::File;
use std::path::{Path, PathBuf};

use atomos_syscall::ptp::{
    OffsetSample, PreciseOffset, Reading, narrowest, ptp_sys_offset, ptp_sys_offset_precise,
};
use atomos_syscall_process::Errno;

/// Where udev names KVM's clock.
pub const DEVICE: &str = "/dev/ptp_kvm";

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

/// Why the hypervisor's clock gave no reading.
#[derive(Debug, thiserror::Error)]
pub enum Unread {
    /// The device is not there, or may not be opened: udev has not named
    /// it yet, or the machine has none.
    #[error("it could not be opened")]
    Unnamed(#[source] std::io::Error),
    /// The device is there and answered neither request.
    #[error("the kernel refused to read it")]
    Refused(#[source] Errno),
}

/// What the synchronising process reads the hypervisor's clock through:
/// the device on the machine, a stand-in in the tests.
pub trait Reads {
    /// The clock read now.
    ///
    /// # Errors
    ///
    /// [`Unread`]: no device yet, or one that did not answer.
    fn read(&mut self) -> Result<Reading, Unread>;
}

/// The device at a path, opened at its first reading that finds it.
#[derive(Debug)]
pub struct Device {
    path: PathBuf,
    open: Option<Hypervisor>,
}

impl Device {
    /// The device at `path`, not opened yet.
    #[must_use]
    pub fn at(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            open: None,
        }
    }
}

impl Reads for Device {
    fn read(&mut self) -> Result<Reading, Unread> {
        let device = match self.open.take() {
            Some(device) => device,
            None => Hypervisor::open(&self.path).map_err(Unread::Unnamed)?,
        };
        let read = device.read().map_err(Unread::Refused);
        self.open = Some(device);
        read
    }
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

    use atomos_syscall::ptp::{OffsetSample, PreciseOffset};
    use atomos_syscall::time::Timespec;
    use atomos_syscall_process::Errno;

    use super::{Device, Hypervisor, Reading, Reads, Unread, reading};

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

    /// Verifies: REQ-TIME-196. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_device_is_opened_once_it_is_there_and_kept_open() {
        let mut missing = Device::at(Path::new("/nonexistent/ptp_kvm"));
        assert!(matches!(missing.read(), Err(Unread::Unnamed(_))));
        assert!(missing.open.is_none());
        let mut null = Device::at(Path::new("/dev/null"));
        assert!(matches!(null.read(), Err(Unread::Refused(_))));
        assert!(null.open.is_some());
        // Read again, the device opened before is asked.
        assert!(matches!(null.read(), Err(Unread::Refused(_))));
    }
}

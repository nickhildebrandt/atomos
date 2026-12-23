// SPDX-License-Identifier: Apache-2.0
//
// atomos's own (decision 0125): rustix has no PTP clock's requests.

//! A PTP hardware clock read against the system's wall clock, through its
//! character device (`linux/ptp_clock.h`): on a virtual machine whose
//! hypervisor is KVM, the host's clock as `/dev/ptp_kvm` offers it.
//!
//! Three requests read it, each where the clock's driver answers it, in the
//! order a reader tries them:
//!
//! - [`ptp_sys_offset_precise`]: the device's time and the system's taken
//!   at one moment by the hardware or the hypervisor -- a cross-timestamp,
//!   with no delay between two readings to estimate. KVM's driver answers
//!   it on x86 (`getcrosststamp`).
//! - [`ptp_sys_offset_extended`]: samples of the device's time, each
//!   between two readings of the system's taken as close to it as the
//!   driver can (`gettimex64`). KVM's driver does not answer it
//!   (`EOPNOTSUPP`).
//! - [`ptp_sys_offset`]: samples of the device's time interleaved with the
//!   system's, read by the generic code around the driver's own reading,
//!   which every PTP clock answers.
//!
//! The structures' sizes are the kernel header's, checked as this crate is
//! built: a request's number encodes its structure's size, and the kernel
//! refuses one whose size is not its own.

use std::os::fd::AsFd;

use atomos_syscall_process::Errno;

use crate::raw;
use crate::time::Timespec;

/// The most samples one request of [`ptp_sys_offset_extended`] or
/// [`ptp_sys_offset`] takes: `PTP_MAX_SAMPLES`.
pub const MAX_SAMPLES: usize = 25;

// The sizes `linux/ptp_clock.h` gives its structures, which the requests'
// numbers encode: `struct ptp_clock_time` is an `__s64` and two `__u32`;
// `ptp_sys_offset_precise` three of them and four reserved words;
// `ptp_sys_offset_extended` four words and 25 samples of three;
// `ptp_sys_offset` four words and 2 * 25 + 1 of them.
const _: () = assert!(std::mem::size_of::<libc::ptp_clock_time>() == 16);
const _: () = assert!(std::mem::size_of::<libc::ptp_sys_offset_precise>() == 3 * 16 + 4 * 4);
const _: () = assert!(std::mem::size_of::<libc::ptp_sys_offset_extended>() == 16 + 25 * 3 * 16);
const _: () = assert!(std::mem::size_of::<libc::ptp_sys_offset>() == 16 + 51 * 16);
const _: () = assert!(libc::PTP_MAX_SAMPLES as usize == MAX_SAMPLES);

/// A cross-timestamp of [`ptp_sys_offset_precise`]: the device's time and
/// the system's, at one moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PreciseOffset {
    /// The device's time.
    pub device: Timespec,
    /// The system's wall clock, `CLOCK_REALTIME`, at the same moment.
    pub realtime: Timespec,
    /// The system's raw monotonic clock, `CLOCK_MONOTONIC_RAW`, at the same
    /// moment.
    pub monotonic_raw: Timespec,
}

/// One sample of [`ptp_sys_offset_extended`] or [`ptp_sys_offset`]: the
/// system's wall clock read before the device, the device, and the wall
/// clock after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OffsetSample {
    /// The wall clock, `CLOCK_REALTIME`, before the device was read.
    pub before: Timespec,
    /// The device's time.
    pub device: Timespec,
    /// The wall clock after the device was read.
    pub after: Timespec,
}

/// A time of the kernel's PTP structures as this crate holds one.
fn time(raw: &libc::ptp_clock_time) -> Timespec {
    Timespec {
        tv_sec: raw.sec,
        tv_nsec: i64::from(raw.nsec),
    }
}

/// The cross-timestamp the kernel wrote.
fn precise(raw: &libc::ptp_sys_offset_precise) -> PreciseOffset {
    PreciseOffset {
        device: time(&raw.device),
        realtime: time(&raw.sys_realtime),
        monotonic_raw: time(&raw.sys_monoraw),
    }
}

/// The samples the kernel wrote for an extended request: each its triple,
/// as many as were asked.
fn extended(raw: &libc::ptp_sys_offset_extended, samples: usize) -> Vec<OffsetSample> {
    raw.ts
        .iter()
        .take(samples)
        .map(|[before, device, after]| OffsetSample {
            before: time(before),
            device: time(device),
            after: time(after),
        })
        .collect()
}

/// The samples the kernel wrote for a basic request: the system's time and
/// the device's interleaved, `2 * samples + 1` of them, the system's first
/// and last -- each sample the device's reading with the system's on
/// either side, the one between two samples shared by both.
fn interleaved(raw: &libc::ptp_sys_offset, samples: usize) -> Vec<OffsetSample> {
    raw.ts
        .windows(3)
        .step_by(2)
        .take(samples)
        .map(|window| OffsetSample {
            before: time(&window[0]),
            device: time(&window[1]),
            after: time(&window[2]),
        })
        .collect()
}

/// A count of samples as the requests take it.
///
/// # Errors
///
/// [`Errno::INVAL`] for none, which measures nothing, or more than
/// [`MAX_SAMPLES`].
fn counted(samples: usize) -> Result<libc::c_uint, Errno> {
    if samples == 0 || samples > MAX_SAMPLES {
        return Err(Errno::INVAL);
    }
    libc::c_uint::try_from(samples).map_err(|_| Errno::INVAL)
}

/// `ioctl(PTP_SYS_OFFSET_PRECISE)`: the clock's time and the system's,
/// taken at one moment.
///
/// # Errors
///
/// What the kernel answered: [`Errno::OPNOTSUPP`] for a clock whose driver
/// cannot take a cross-timestamp, [`Errno::NOTTY`] for a file that is no
/// PTP clock.
pub fn ptp_sys_offset_precise(clock: impl AsFd) -> Result<PreciseOffset, Errno> {
    raw::ptp::ptp_sys_offset_precise(clock.as_fd()).map(|raw| precise(&raw))
}

/// `ioctl(PTP_SYS_OFFSET_EXTENDED)`: `samples` readings of the clock, each
/// between two of the system's wall clock.
///
/// # Errors
///
/// [`Errno::INVAL`] for no sample or more than [`MAX_SAMPLES`]; what the
/// kernel answered: [`Errno::OPNOTSUPP`] for a clock whose driver has no
/// extended reading (KVM's), [`Errno::NOTTY`] for a file that is no PTP
/// clock.
pub fn ptp_sys_offset_extended(
    clock: impl AsFd,
    samples: usize,
) -> Result<Vec<OffsetSample>, Errno> {
    let count = counted(samples)?;
    raw::ptp::ptp_sys_offset_extended(clock.as_fd(), count).map(|raw| extended(&raw, samples))
}

/// `ioctl(PTP_SYS_OFFSET)`: `samples` readings of the clock interleaved
/// with the system's wall clock, which every PTP clock answers.
///
/// # Errors
///
/// [`Errno::INVAL`] for no sample or more than [`MAX_SAMPLES`]; what the
/// kernel answered: [`Errno::NOTTY`] for a file that is no PTP clock.
pub fn ptp_sys_offset(clock: impl AsFd, samples: usize) -> Result<Vec<OffsetSample>, Errno> {
    let count = counted(samples)?;
    raw::ptp::ptp_sys_offset(clock.as_fd(), count).map(|raw| interleaved(&raw, samples))
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::Errno;

    use super::{MAX_SAMPLES, OffsetSample, PreciseOffset};
    use crate::time::Timespec;

    /// A kernel's time of `seconds` and `nanoseconds`.
    fn at(seconds: i64, nanoseconds: u32) -> libc::ptp_clock_time {
        libc::ptp_clock_time {
            sec: seconds,
            nsec: nanoseconds,
            reserved: 0,
        }
    }

    /// This crate's time of `seconds` and `nanoseconds`.
    fn ours(seconds: i64, nanoseconds: i64) -> Timespec {
        Timespec {
            tv_sec: seconds,
            tv_nsec: nanoseconds,
        }
    }

    #[test]
    fn a_file_that_is_no_ptp_clock_is_said_and_never_read() {
        // Neither a character device of another driver nor a plain file
        // answers a PTP clock's request: the kernel refuses each with
        // ENOTTY, before it writes anything.
        let null = std::fs::File::open("/dev/null").expect("opened");
        let directory = tempfile::tempdir().expect("a directory");
        let file = std::fs::File::create(directory.path().join("plain")).expect("made");
        for clock in [&null, &file] {
            assert_eq!(super::ptp_sys_offset_precise(clock), Err(Errno::NOTTY));
            assert_eq!(super::ptp_sys_offset_extended(clock, 5), Err(Errno::NOTTY));
            assert_eq!(super::ptp_sys_offset(clock, MAX_SAMPLES), Err(Errno::NOTTY));
        }
    }

    #[test]
    fn a_count_of_samples_is_held_to_what_the_kernel_takes() {
        // None measures nothing, and more than the header's most would be
        // refused by the kernel: both are refused before the call.
        let null = std::fs::File::open("/dev/null").expect("opened");
        for samples in [0, MAX_SAMPLES + 1, usize::MAX] {
            assert_eq!(
                super::ptp_sys_offset_extended(&null, samples),
                Err(Errno::INVAL)
            );
            assert_eq!(super::ptp_sys_offset(&null, samples), Err(Errno::INVAL));
        }
        // The raw calls hold the bound themselves too (SC-7).
        let over = libc::PTP_MAX_SAMPLES + 1;
        let borrowed = std::os::fd::AsFd::as_fd(&null);
        assert_eq!(
            crate::raw::ptp::ptp_sys_offset_extended(borrowed, over).map(drop),
            Err(Errno::INVAL)
        );
        assert_eq!(
            crate::raw::ptp::ptp_sys_offset(borrowed, over).map(drop),
            Err(Errno::INVAL)
        );
    }

    #[test]
    fn a_cross_timestamp_is_the_three_clocks_the_kernel_wrote() {
        let raw = libc::ptp_sys_offset_precise {
            device: at(1_700_000_000, 5),
            sys_realtime: at(1_700_000_001, 999_999_999),
            sys_monoraw: at(42, 0),
            rsv: [0; 4],
        };
        assert_eq!(
            super::precise(&raw),
            PreciseOffset {
                device: ours(1_700_000_000, 5),
                realtime: ours(1_700_000_001, 999_999_999),
                monotonic_raw: ours(42, 0),
            }
        );
    }

    #[test]
    fn extended_samples_are_the_triples_asked_for_and_no_more() {
        let mut raw = libc::ptp_sys_offset_extended {
            n_samples: 2,
            clockid: 0,
            rsv: [0; 2],
            ts: [[at(0, 0); 3]; 25],
        };
        raw.ts[0] = [at(10, 1), at(10, 2), at(10, 3)];
        raw.ts[1] = [at(11, 1), at(11, 2), at(11, 3)];
        raw.ts[2] = [at(99, 0), at(99, 0), at(99, 0)];
        assert_eq!(
            super::extended(&raw, 2),
            [
                OffsetSample {
                    before: ours(10, 1),
                    device: ours(10, 2),
                    after: ours(10, 3),
                },
                OffsetSample {
                    before: ours(11, 1),
                    device: ours(11, 2),
                    after: ours(11, 3),
                },
            ]
        );
        assert_eq!(super::extended(&raw, MAX_SAMPLES).len(), MAX_SAMPLES);
    }

    #[test]
    fn interleaved_samples_share_the_system_s_reading_between_them() {
        // System, device, system, device, system: two samples, the middle
        // reading of the system's after the first and before the second.
        let mut raw = libc::ptp_sys_offset {
            n_samples: 2,
            rsv: [0; 3],
            ts: [at(0, 0); 51],
        };
        for (index, slot) in raw.ts.iter_mut().take(5).enumerate() {
            *slot = at(100, u32::try_from(index).expect("small"));
        }
        assert_eq!(
            super::interleaved(&raw, 2),
            [
                OffsetSample {
                    before: ours(100, 0),
                    device: ours(100, 1),
                    after: ours(100, 2),
                },
                OffsetSample {
                    before: ours(100, 2),
                    device: ours(100, 3),
                    after: ours(100, 4),
                },
            ]
        );
        // The most the request takes fits the kernel's array exactly.
        assert_eq!(super::interleaved(&raw, MAX_SAMPLES).len(), MAX_SAMPLES);
    }

    #[test]
    fn every_request_is_the_kernel_s() {
        // The request numbers `linux/ptp_clock.h` defines, as bindgen read
        // them from the kernel's own header: each encodes its structure's
        // size, so libc's structures are the kernel's.
        use linux_raw_sys::ioctl as kernel;
        assert_eq!(
            libc::PTP_SYS_OFFSET_PRECISE,
            libc::Ioctl::from(kernel::PTP_SYS_OFFSET_PRECISE)
        );
        assert_eq!(
            libc::PTP_SYS_OFFSET_EXTENDED,
            libc::Ioctl::from(kernel::PTP_SYS_OFFSET_EXTENDED)
        );
        assert_eq!(
            libc::PTP_SYS_OFFSET,
            libc::Ioctl::from(kernel::PTP_SYS_OFFSET)
        );
    }
}

// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! rustix has no PTP clock's requests (decision 0125).
//!
//! A PTP hardware clock read against the system's wall clock, through its
//! character device (`linux/ptp_clock.h`): on a virtual machine whose
//! hypervisor is KVM, the host's clock as `/dev/ptp_kvm` offers it.
//!
//! Two requests read it, in the order a reader tries them:
//!
//! - [`ptp_sys_offset_precise`]: the device's time and the system's taken
//!   at one moment by the hardware or the hypervisor -- a cross-timestamp,
//!   with no delay between two readings to estimate. KVM's driver answers
//!   it on x86 (`getcrosststamp`).
//! - [`ptp_sys_offset`]: samples of the device's time interleaved with the
//!   system's, read by the generic code around the driver's own reading,
//!   which every PTP clock answers; [`narrowest`] reads the clock from the
//!   sample of the narrowest window.
//!
//! `PTP_SYS_OFFSET_EXTENDED`, the driver's own samples, is not asked:
//! KVM's driver does not answer it (`EOPNOTSUPP`), and what it would add
//! over the basic request -- readings of the system's clock nearer the
//! device's -- the cross-timestamp has already.
//!
//! The structures' sizes are the kernel header's, checked as this crate is
//! built: a request's number encodes its structure's size, and the kernel
//! refuses one whose size is not its own.

use std::os::fd::AsFd;

use atomos_syscall_process::Errno;

use crate::raw;
use crate::time::Timespec;

/// The most samples one request of [`ptp_sys_offset`] takes:
/// `PTP_MAX_SAMPLES`.
pub(crate) const MAX_SAMPLES: usize = 25;

/// Nanoseconds in a second.
const NANOSECONDS: i128 = 1_000_000_000;

// The sizes `linux/ptp_clock.h` gives its structures, which the requests'
// numbers encode: `struct ptp_clock_time` is an `__s64` and two `__u32`;
// `ptp_sys_offset_precise` three of them and four reserved words;
// `ptp_sys_offset` four words and 2 * 25 + 1 of them.
const _: () = assert!(std::mem::size_of::<libc::ptp_clock_time>() == 16);
const _: () = assert!(std::mem::size_of::<libc::ptp_sys_offset_precise>() == 3 * 16 + 4 * 4);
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

impl PreciseOffset {
    /// The clock read by this cross-timestamp: the device ahead of the wall
    /// clock by their difference, with no uncertainty of a window, at the
    /// wall clock's time.
    #[must_use]
    pub fn reading(&self) -> Reading {
        Reading {
            offset: difference(self.device, self.realtime),
            uncertainty: 0,
            at: self.realtime,
        }
    }
}

/// One sample of [`ptp_sys_offset`]: the system's wall clock read before
/// the device, the device, and the wall clock after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OffsetSample {
    /// The wall clock, `CLOCK_REALTIME`, before the device was read.
    pub before: Timespec,
    /// The device's time.
    pub device: Timespec,
    /// The wall clock after the device was read.
    pub after: Timespec,
}

/// A PTP clock read against the system's wall clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Reading {
    /// How far the device's clock is ahead of the wall clock, in
    /// nanoseconds.
    pub offset: i64,
    /// How uncertain that is, in nanoseconds: half the window the device
    /// was read in, nought for a cross-timestamp.
    pub uncertainty: i64,
    /// The wall clock's time of the reading.
    pub at: Timespec,
}

/// The reading of the sample read in the narrowest window, the wall clock's
/// time taken as the window's middle -- of the windows that close after
/// they open: one the wall clock was stepped back across says nothing.
/// None where no such window is among `samples`. Every difference
/// saturates at what an `i64` of nanoseconds holds.
#[must_use]
pub fn narrowest(samples: &[OffsetSample]) -> Option<Reading> {
    let sample = samples
        .iter()
        .filter(|sample| difference(sample.after, sample.before) >= 0)
        .min_by_key(|sample| difference(sample.after, sample.before))?;
    let window = i128::from(difference(sample.after, sample.before));
    // Two times of `i64` seconds in nanoseconds, and their differences,
    // are far within an `i128`: no sum here saturates.
    let middle = nanoseconds(sample.before).saturating_add(window / 2);
    let at = Timespec {
        tv_sec: i64::try_from(middle.div_euclid(NANOSECONDS)).unwrap_or(i64::MAX),
        tv_nsec: i64::try_from(middle.rem_euclid(NANOSECONDS)).unwrap_or(0),
    };
    Some(Reading {
        offset: difference(sample.device, at),
        uncertainty: i64::try_from(window / 2).unwrap_or(i64::MAX),
        at,
    })
}

/// `time` in nanoseconds.
fn nanoseconds(time: Timespec) -> i128 {
    // An `i64` of seconds in nanoseconds is far within an `i128`.
    i128::from(time.tv_sec)
        .saturating_mul(NANOSECONDS)
        .saturating_add(i128::from(time.tv_nsec))
}

/// `later` less `earlier`, in nanoseconds, saturating.
fn difference(later: Timespec, earlier: Timespec) -> i64 {
    let difference = nanoseconds(later).saturating_sub(nanoseconds(earlier));
    i64::try_from(difference).unwrap_or(if difference < 0 { i64::MIN } else { i64::MAX })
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

/// The samples the kernel wrote for a basic request: the system's time and
/// the device's interleaved, `2 * samples + 1` of them, the system's first
/// and last -- each sample the device's reading with the system's on
/// either side, the one between two samples shared by both.
fn interleaved(raw: &libc::ptp_sys_offset, samples: usize) -> Vec<OffsetSample> {
    let [first, rest @ ..] = &raw.ts;
    let mut before = first;
    rest.as_chunks::<2>()
        .0
        .iter()
        .take(samples)
        .map(|[device, after]| {
            let sample = OffsetSample {
                before: time(before),
                device: time(device),
                after: time(after),
            };
            before = after;
            sample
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

/// `ioctl(PTP_SYS_OFFSET)`: `samples` readings of the clock interleaved
/// with the system's wall clock, which every PTP clock answers.
///
/// # Errors
///
/// [`Errno::INVAL`] for no sample or more than 25 (`PTP_MAX_SAMPLES`);
/// what the kernel answered: [`Errno::NOTTY`] for a file that is no PTP
/// clock.
pub fn ptp_sys_offset(clock: impl AsFd, samples: usize) -> Result<Vec<OffsetSample>, Errno> {
    let count = counted(samples)?;
    raw::ptp::ptp_sys_offset(clock.as_fd(), count).map(|raw| interleaved(&raw, samples))
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::Errno;

    use super::{MAX_SAMPLES, OffsetSample, PreciseOffset, Reading, difference, narrowest};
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
            assert_eq!(super::ptp_sys_offset(clock, MAX_SAMPLES), Err(Errno::NOTTY));
        }
    }

    #[test]
    fn a_count_of_samples_is_held_to_what_the_kernel_takes() {
        // None measures nothing, and more than the header's most would be
        // refused by the kernel: both are refused before the call.
        let null = std::fs::File::open("/dev/null").expect("opened");
        for samples in [0, MAX_SAMPLES + 1, usize::MAX] {
            assert_eq!(super::ptp_sys_offset(&null, samples), Err(Errno::INVAL));
        }
        // The raw call holds the bound itself too (SC-7).
        let over = libc::PTP_MAX_SAMPLES + 1;
        let borrowed = std::os::fd::AsFd::as_fd(&null);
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
            libc::PTP_SYS_OFFSET,
            libc::Ioctl::from(kernel::PTP_SYS_OFFSET)
        );
    }

    #[test]
    fn a_cross_timestamp_reads_the_clock_at_its_moment_with_no_window() {
        let precise = PreciseOffset {
            device: ours(100, 500),
            realtime: ours(100, 0),
            monotonic_raw: ours(5, 0),
        };
        assert_eq!(
            precise.reading(),
            Reading {
                offset: 500,
                uncertainty: 0,
                at: ours(100, 0)
            }
        );
    }

    #[test]
    fn the_narrowest_window_is_read_at_its_middle() {
        // Two windows: the narrower, 200 ns wide, is taken, the wall clock
        // at its middle, 10.000_002_100 s, the device 3,100 ns behind it.
        let wide = OffsetSample {
            before: ours(10, 0),
            device: ours(10, 900),
            after: ours(10, 1_000),
        };
        let narrow = OffsetSample {
            before: ours(10, 2_000),
            device: ours(9, 999_999_000),
            after: ours(10, 2_200),
        };
        let read = Reading {
            offset: -3_100,
            uncertainty: 100,
            at: ours(10, 2_100),
        };
        assert_eq!(narrowest(&[wide, narrow]), Some(read));
        assert_eq!(narrowest(&[narrow, wide]), Some(read));
        // A tie: the first of the narrowest.
        let later = OffsetSample {
            before: ours(10, 5_000),
            device: ours(10, 5_000),
            after: ours(10, 5_200),
        };
        assert_eq!(narrowest(&[narrow, later]), Some(read));
        // A window of no width: the device at the wall clock's moment.
        let instant = OffsetSample {
            before: ours(10, 0),
            device: ours(10, 7),
            after: ours(10, 0),
        };
        assert_eq!(
            narrowest(&[instant]),
            Some(Reading {
                offset: 7,
                uncertainty: 0,
                at: ours(10, 0)
            })
        );
    }

    #[test]
    fn no_window_or_only_backward_ones_read_nothing() {
        assert_eq!(narrowest(&[]), None);
        // A window the wall clock was stepped back across is passed over.
        let backwards = OffsetSample {
            before: ours(10, 5_000),
            device: ours(10, 4_000),
            after: ours(10, 0),
        };
        assert_eq!(narrowest(&[backwards, backwards]), None);
        let forwards = OffsetSample {
            before: ours(10, 0),
            device: ours(10, 600),
            after: ours(10, 1_000),
        };
        assert_eq!(
            narrowest(&[backwards, forwards]),
            Some(Reading {
                offset: 100,
                uncertainty: 500,
                at: ours(10, 500)
            })
        );
    }

    #[test]
    fn readings_beyond_an_i64_of_nanoseconds_saturate() {
        assert_eq!(difference(ours(i64::MAX, 0), ours(i64::MIN, 0)), i64::MAX);
        assert_eq!(difference(ours(i64::MIN, 0), ours(i64::MAX, 0)), i64::MIN);
        // A device read far beyond the window: the offset saturates.
        let beyond = OffsetSample {
            before: ours(0, 0),
            device: ours(i64::MAX, 0),
            after: ours(0, 0),
        };
        assert_eq!(
            narrowest(&[beyond]),
            Some(Reading {
                offset: i64::MAX,
                uncertainty: 0,
                at: ours(0, 0)
            })
        );
        // A window wider than an i64 holds is as wide as it holds, and its
        // middle past what seconds in an i64 hold is the latest.
        let widest = OffsetSample {
            before: ours(i64::MAX, 0),
            device: ours(i64::MAX, 0),
            after: ours(i64::MAX, 0),
        };
        let read = narrowest(&[widest]).expect("a window of no width");
        assert_eq!((read.at, read.uncertainty), (ours(i64::MAX, 0), 0));
        let wide = OffsetSample {
            before: ours(i64::MIN, 0),
            device: ours(0, 0),
            after: ours(i64::MAX, 0),
        };
        let read = narrowest(&[wide]).expect("a window");
        assert_eq!(read.uncertainty, i64::MAX / 2);
    }
}

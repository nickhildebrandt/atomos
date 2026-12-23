// SPDX-License-Identifier: Apache-2.0
//
// atomos's own (decision 0125): rustix has no PTP clock's requests.

//! A PTP clock's offset from the system's clock, asked of its character
//! device (`linux/ptp_clock.h`).

use std::os::fd::BorrowedFd;

use atomos_syscall_process::Errno;

use super::io::{Written, ioctl_written};
use super::zeroed;

// SAFETY: SC-7 -- `PTP_SYS_OFFSET_PRECISE` is defined with a pointer to a
// `struct ptp_sys_offset_precise`, which the kernel writes whole and no
// more.
unsafe impl Written for libc::ptp_sys_offset_precise {
    const REQUEST: libc::Ioctl = libc::PTP_SYS_OFFSET_PRECISE;
}

// SAFETY: SC-7 -- `PTP_SYS_OFFSET_EXTENDED` is defined with a pointer to a
// `struct ptp_sys_offset_extended`, whose array holds the most samples the
// kernel takes; it refuses a count above that most, and writes no more
// samples than the count.
unsafe impl Written for libc::ptp_sys_offset_extended {
    const REQUEST: libc::Ioctl = libc::PTP_SYS_OFFSET_EXTENDED;
}

// SAFETY: SC-7 -- `PTP_SYS_OFFSET` is defined with a pointer to a `struct
// ptp_sys_offset`, whose array holds twice the most samples the kernel
// takes and one more; it refuses a count above that most, and writes
// `2 * samples + 1` times.
unsafe impl Written for libc::ptp_sys_offset {
    const REQUEST: libc::Ioctl = libc::PTP_SYS_OFFSET;
}

/// `ioctl(PTP_SYS_OFFSET_PRECISE)`: the device's time and the system's,
/// read at one moment by the hardware or the hypervisor.
pub(crate) fn ptp_sys_offset_precise(
    clock: BorrowedFd<'_>,
) -> Result<libc::ptp_sys_offset_precise, Errno> {
    ioctl_written(clock, zeroed())
}

/// `ioctl(PTP_SYS_OFFSET_EXTENDED)`: `samples` readings of the device, each
/// between two of the system's clock -- more than the most the kernel
/// takes refused before the call, as the kernel would.
pub(crate) fn ptp_sys_offset_extended(
    clock: BorrowedFd<'_>,
    samples: libc::c_uint,
) -> Result<libc::ptp_sys_offset_extended, Errno> {
    if samples > libc::PTP_MAX_SAMPLES {
        return Err(Errno::INVAL);
    }
    let mut offset: libc::ptp_sys_offset_extended = zeroed();
    offset.n_samples = samples;
    ioctl_written(clock, offset)
}

/// `ioctl(PTP_SYS_OFFSET)`: `samples` readings of the device, interleaved
/// with the system's clock, which every PTP clock answers -- more than the
/// most the kernel takes refused before the call, as the kernel would.
pub(crate) fn ptp_sys_offset(
    clock: BorrowedFd<'_>,
    samples: libc::c_uint,
) -> Result<libc::ptp_sys_offset, Errno> {
    if samples > libc::PTP_MAX_SAMPLES {
        return Err(Errno::INVAL);
    }
    let mut offset: libc::ptp_sys_offset = zeroed();
    offset.n_samples = samples;
    ioctl_written(clock, offset)
}

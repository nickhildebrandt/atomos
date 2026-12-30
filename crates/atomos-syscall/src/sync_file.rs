// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! Sync files (`linux/sync_file.h`): a descriptor of one or more fences --
//! the points at which a device's work, a GPU's drawing of a buffer among
//! them, is done -- and what they say: whether every fence has signalled,
//! and when the last of them did, as the kernel stamped it on
//! `CLOCK_MONOTONIC` (`dma_fence_timestamp`).
//!
//! A compositor asks this of the fences of a buffer it scanned out, once
//! the page flip that showed it completed: the time its GPU finished
//! drawing the frame, which the frame clock counts in an update's duration
//! (roadmap M22.241).

use std::os::fd::AsFd;

use atomos_syscall_process::Errno;

use crate::raw;
use crate::raw::sync_file::{SyncFenceInfo, SyncFileInfo};

/// What a sync file's fences say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// A fence has not signalled yet: the work goes on.
    Pending,
    /// Every fence signalled, the last at this time, in nanoseconds of
    /// `CLOCK_MONOTONIC`; nought for a file of no fence, which the kernel
    /// never makes (`sync_file_create` takes a fence, and a merge two).
    Signalled {
        /// When the last fence signalled.
        at_ns: u64,
    },
    /// A fence signalled with an error: the work failed -- a GPU's driver
    /// reset the GPU, or cancelled the work -- with this error number.
    Failed(Errno),
}

/// What the fences of the sync file `file` say: the file's status, and
/// where every fence signalled, when the last did.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NOTTY`] for a descriptor that is no
/// sync file.
pub fn state(file: impl AsFd) -> Result<State, Errno> {
    let file = file.as_fd();
    asked(|info, fences| raw::sync_file::file_info(file, info, fences))
}

/// [`state`], the kernel asked by `ask` -- `SYNC_IOC_FILE_INFO` with the
/// fences' room it is handed: first for the file's status and the count of
/// its fences alone, and, where every fence signalled, for each fence's
/// time. A sync file's fences never change, so the count asked first is
/// theirs.
fn asked(
    mut ask: impl FnMut(&mut SyncFileInfo, &mut [SyncFenceInfo]) -> Result<(), Errno>,
) -> Result<State, Errno> {
    let mut info = SyncFileInfo::default();
    ask(&mut info, &mut [])?;
    if info.status != 1 {
        return Ok(unsignalled(info.status));
    }
    let count = usize::try_from(info.num_fences).map_err(|_| Errno::INVAL)?;
    let mut fences = vec![SyncFenceInfo::default(); count];
    ask(&mut info, &mut fences)?;
    Ok(signalled(info.status, &fences))
}

/// The state of a sync file whose status `status` is not "signalled"
/// (`1`): nought is a fence still pending, a negative number the error a
/// fence signalled with; one that is no error's number -- above 1, or
/// below the kernel's lowest -- an I/O error, as [`Errno::last`] reads one.
fn unsignalled(status: i32) -> State {
    if status == 0 {
        State::Pending
    } else {
        State::Failed(Errno::new(status.saturating_neg()).unwrap_or(Errno::IO))
    }
}

/// The state of a sync file whose fences `fences` the kernel said, with
/// the status `status` it said over them: signalled at the last of their
/// times where every one signalled.
fn signalled(status: i32, fences: &[SyncFenceInfo]) -> State {
    if status != 1 {
        return unsignalled(status);
    }
    State::Signalled {
        at_ns: fences
            .iter()
            .map(|fence| fence.timestamp_ns)
            .max()
            .unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;

    use atomos_syscall_process::Errno;

    use super::{State, asked, signalled, unsignalled};
    use crate::raw::sync_file::{SYNC_IOC_FILE_INFO, SyncFenceInfo, SyncFileInfo};
    #[cfg(feature = "kms")]
    use crate::time::{ClockId, clock_gettime};

    #[test]
    fn the_request_and_its_structures_are_the_kernel_s() {
        // linux/sync_file.h: a name of 32 bytes, two 32-bit words, the count
        // and its padding, and the array's address; each fence two names of
        // 32 bytes, its status, its flags and its time.
        assert_eq!(size_of::<SyncFileInfo>(), 56);
        assert_eq!(std::mem::offset_of!(SyncFileInfo, num_fences), 40);
        assert_eq!(std::mem::offset_of!(SyncFileInfo, sync_fence_info), 48);
        assert_eq!(size_of::<SyncFenceInfo>(), 80);
        assert_eq!(std::mem::offset_of!(SyncFenceInfo, status), 64);
        assert_eq!(std::mem::offset_of!(SyncFenceInfo, timestamp_ns), 72);
        assert_eq!(SYNC_IOC_FILE_INFO, 0xc038_3e04);
    }

    #[test]
    fn the_status_says_pending_failed_or_signalled_at_the_last_fence_s_time() {
        let fence = |status, timestamp_ns| SyncFenceInfo {
            status,
            timestamp_ns,
            ..SyncFenceInfo::default()
        };
        assert_eq!(unsignalled(0), State::Pending);
        // `-EIO`, as a driver signals the fence of work a reset cancelled.
        assert_eq!(unsignalled(-5), State::Failed(Errno::IO));
        // A status no error has: above "signalled", or past the kernel's
        // highest error number.
        assert_eq!(unsignalled(2), State::Failed(Errno::IO));
        assert_eq!(unsignalled(-4096), State::Failed(Errno::IO));
        assert_eq!(unsignalled(i32::MIN), State::Failed(Errno::IO));
        assert_eq!(unsignalled(-110), State::Failed(Errno::TIMEDOUT));
        assert_eq!(
            signalled(1, &[fence(1, 7_000), fence(1, 9_000), fence(1, 8_000)]),
            State::Signalled { at_ns: 9_000 },
            "the last fence's time"
        );
        // The status over every fence decides: one failed fails the file.
        assert_eq!(
            signalled(-5, &[fence(1, 7_000), fence(-5, 9_000)]),
            State::Failed(Errno::IO)
        );
    }

    /// A kernel's answers to `SYNC_IOC_FILE_INFO` for a sync file of
    /// `fences` (status, time) and the status `status` over them, as
    /// `sync_file_ioctl_fence_info` writes them, and the room each asking
    /// was handed.
    fn kernel(
        status: i32,
        fences: &[(i32, u64)],
        rooms: &mut Vec<usize>,
    ) -> impl FnMut(&mut SyncFileInfo, &mut [SyncFenceInfo]) -> Result<(), Errno> {
        move |info, room| {
            rooms.push(room.len());
            if room.is_empty() {
                info.status = status;
            } else {
                for ((fence_status, timestamp_ns), slot) in fences.iter().zip(room.iter_mut()) {
                    slot.status = *fence_status;
                    slot.timestamp_ns = *timestamp_ns;
                }
                info.status = fences
                    .iter()
                    .map(|&(fence_status, _)| fence_status)
                    .fold(1, |all, one| if all <= 0 { all } else { one });
            }
            info.num_fences = u32::try_from(fences.len()).expect("a count");
            Ok(())
        }
    }

    #[test]
    fn a_signalled_file_is_asked_for_its_fences_and_another_only_for_its_status() {
        let mut rooms = Vec::new();
        assert_eq!(
            asked(kernel(1, &[(1, 5_000), (1, 6_000)], &mut rooms)),
            Ok(State::Signalled { at_ns: 6_000 })
        );
        assert_eq!(rooms, [0, 2], "the count first, then room for each fence");
        let mut rooms = Vec::new();
        assert_eq!(
            asked(kernel(0, &[(1, 5_000), (0, 0)], &mut rooms)),
            Ok(State::Pending)
        );
        assert_eq!(rooms, [0], "a pending file's times are not asked");
        let mut rooms = Vec::new();
        assert_eq!(
            asked(kernel(-5, &[(-5, 7_000)], &mut rooms)),
            Ok(State::Failed(Errno::IO))
        );
        assert_eq!(rooms, [0]);
        // A signalled file of no fence -- which the kernel never makes: a
        // sync file is made of a fence -- signalled at no time it says.
        let mut rooms = Vec::new();
        assert_eq!(
            asked(kernel(1, &[], &mut rooms)),
            Ok(State::Signalled { at_ns: 0 })
        );
        assert_eq!(rooms, [0, 0]);
        // A refusal of either asking is the answer.
        let mut first = true;
        assert_eq!(
            asked(|info, _| {
                info.status = 1;
                info.num_fences = 1;
                if std::mem::take(&mut first) {
                    Ok(())
                } else {
                    Err(Errno::AGAIN)
                }
            }),
            Err(Errno::AGAIN)
        );
    }

    /// Needs a kernel with sync files (`CONFIG_SYNC_FILE`), which the build
    /// VMs' cloud kernel lacks: the `kms` feature's machine (decision 0157).
    #[cfg(feature = "kms")]
    #[test]
    fn a_dmabuf_s_sync_file_of_no_writer_has_signalled_before_now() {
        let buffer = crate::dmabuf::tests::udmabuf(4096);
        let fences = crate::dmabuf::tests::write_fences(&buffer);
        let now = clock_gettime(ClockId::Monotonic).expect("the clock");
        let now_ns = u64::try_from(now.tv_sec).expect("after boot") * 1_000_000_000
            + u64::try_from(now.tv_nsec).expect("nanoseconds");
        // Nothing writes memory's pages but the processor: the kernel hands
        // its stub fence, signalled once and for good.
        match super::state(&fences).expect("its state") {
            State::Signalled { at_ns } => assert!(at_ns <= now_ns, "{at_ns} after {now_ns}"),
            other => panic!("a stub fence is signalled, not {other:?}"),
        }
    }

    #[test]
    fn a_descriptor_that_is_no_sync_file_is_refused() {
        let null = File::open("/dev/null").expect("/dev/null");
        assert_eq!(super::state(&null), Err(Errno::NOTTY));
        // Asked with room for fences too.
        let mut info = SyncFileInfo::default();
        let mut fences = [SyncFenceInfo::default()];
        assert_eq!(
            crate::raw::sync_file::file_info(
                std::os::fd::AsFd::as_fd(&null),
                &mut info,
                &mut fences
            ),
            Err(Errno::NOTTY)
        );
        assert_eq!(info.num_fences, 1, "the room the kernel was told of");
    }
}

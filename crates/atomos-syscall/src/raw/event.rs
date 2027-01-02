// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/backend/libc/event/syscalls.rs`; changed by atomos as
//! the crate's `ATTRIBUTION.md` says file by file.
//!
//! Waiting for descriptors: poll(2) and epoll(7).

use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd};

use atomos_syscall_process::Errno;

use super::{checked, owned};

/// `ppoll(2)`, with no signal mask: `None` waits for as long as it takes.
pub(crate) fn ppoll(
    descriptors: &mut [libc::pollfd],
    timeout: Option<&libc::timespec>,
) -> Result<usize, Errno> {
    let timeout = timeout.map_or(std::ptr::null(), std::ptr::from_ref);
    let count = libc::nfds_t::try_from(descriptors.len()).map_err(|_| Errno::INVAL)?;
    // SAFETY: SC-3 and SC-4 -- the slice of `pollfd`s the call reads and
    // writes the answers into, and its length; each descriptor in it is
    // borrowed for the slice's life by `event::PollFd` (SC-2). The timeout
    // is a borrowed `timespec` or null, and the signal mask is null, which
    // the call takes as "unchanged".
    let ready = checked(unsafe {
        libc::ppoll(descriptors.as_mut_ptr(), count, timeout, std::ptr::null())
    })?;
    Ok(usize::try_from(ready).unwrap_or(0).min(descriptors.len()))
}

/// `eventfd(2)`, the kernel's `eventfd2`.
pub(crate) fn eventfd(initial: u32, flags: i32) -> Result<OwnedFd, Errno> {
    // SAFETY: SC-16; SC-5 for what it returns.
    owned(unsafe { libc::eventfd(initial, flags) })
}

/// `epoll_create1(2)`.
pub(crate) fn epoll_create1(flags: i32) -> Result<OwnedFd, Errno> {
    // SAFETY: SC-16; SC-5 for what it returns.
    owned(unsafe { libc::epoll_create1(flags) })
}

/// `epoll_ctl(2)`: `event` for `EPOLL_CTL_ADD` and `EPOLL_CTL_MOD`, `None`
/// -- a null pointer, which the kernel reads nothing from -- for
/// `EPOLL_CTL_DEL`.
pub(crate) fn epoll_ctl(
    epoll: BorrowedFd<'_>,
    operation: i32,
    file: BorrowedFd<'_>,
    event: Option<&mut libc::epoll_event>,
) -> Result<(), Errno> {
    let event = event.map_or(std::ptr::null_mut(), std::ptr::from_mut);
    // SAFETY: SC-2 for both descriptors; SC-4 -- a borrowed `epoll_event`
    // the kernel reads, or null for a deletion, which reads none.
    checked(unsafe { libc::epoll_ctl(epoll.as_raw_fd(), operation, file.as_raw_fd(), event) })
        .map(drop)
}

/// `epoll_pwait2(2)`, with no signal mask: `None` waits for as long as it
/// takes. How many events it wrote, at the front of `events`.
///
/// Made through glibc's function, which wraps the call as a thread's
/// cancellation point, a wait that returns at once 8 % dearer than the bare
/// call -- 436.7 against 402.3 ns, and 530.8 against 495.2 ns (the probe
/// below, 2027-01-01) -- but the event loop's own dispatch of a ready
/// descriptor showed no gain from the bare call (archreview-r90 R90-11;
/// measurement 0630 of docs/measurements; docs/planning/performance.md, its
/// kernel interfaces).
pub(crate) fn epoll_pwait2(
    epoll: BorrowedFd<'_>,
    events: &mut [libc::epoll_event],
    timeout: Option<&libc::timespec>,
) -> Result<usize, Errno> {
    let timeout = timeout.map_or(std::ptr::null(), std::ptr::from_ref);
    let room = libc::c_int::try_from(events.len()).map_err(|_| Errno::INVAL)?;
    // SAFETY: SC-2; SC-3 -- the slice of `epoll_event`s the kernel writes
    // the events into, and its length; SC-4 -- the borrowed timeout, or
    // null; the signal mask is null, which the call takes as "unchanged".
    let told = checked(unsafe {
        libc::epoll_pwait2(
            epoll.as_raw_fd(),
            events.as_mut_ptr(),
            room,
            timeout,
            std::ptr::null(),
        )
    })?;
    Ok(usize::try_from(told).unwrap_or(0).min(events.len()))
}

#[cfg(test)]
mod tests {
    use std::os::fd::{AsFd as _, AsRawFd as _};
    use std::time::Instant;

    /// The probe's rounds, and its calls a round of each way.
    const ROUNDS: usize = 15;
    const CALLS: u32 = 200_000;

    /// The median of `values`.
    fn median(mut values: Vec<f64>) -> f64 {
        values.sort_by(f64::total_cmp);
        values.get(values.len() / 2).copied().unwrap_or(f64::NAN)
    }

    /// The probe archreview-r90 R90-11 item 2 asked for, the cause of the
    /// wait's cost proven before its call is changed. Technique:
    /// measurement, a wait that returns at once on one epoll holding a pipe
    /// with nothing in it, made three ways, interleaved: the crate's,
    /// glibc's `epoll_pwait2`, a cancellation point; the same call bare,
    /// through `syscall(2)`; and glibc's `epoll_wait` with a timeout of
    /// nought, rustix's call -- the median of each over rounds of many
    /// calls. Oracle: invariant -- each says no event -- and the figures
    /// said, for measurement 0630 and docs/planning/performance.md's kernel
    /// interfaces.
    #[test]
    #[ignore = "a measurement: run it with --ignored when the epoll wait's call changes, with --nocapture in a release build on a build machine"]
    fn a_wait_that_returns_at_once_is_timed_three_ways_on_one_epoll() {
        let epoll = super::epoll_create1(libc::EPOLL_CLOEXEC).expect("an epoll");
        let (reader, _writer) = std::io::pipe().expect("a pipe");
        let mut asked = libc::epoll_event {
            events: libc::EPOLLIN.cast_unsigned(),
            u64: 1,
        };
        super::epoll_ctl(
            epoll.as_fd(),
            libc::EPOLL_CTL_ADD,
            reader.as_fd(),
            Some(&mut asked),
        )
        .expect("added");
        let zero = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; 16];
        let room = libc::c_int::try_from(events.len()).expect("small");
        let per_call = |started: Instant| started.elapsed().as_secs_f64() * 1e9 / f64::from(CALLS);
        let (mut ours, mut bare, mut plain) = (Vec::new(), Vec::new(), Vec::new());
        for _ in 0..ROUNDS {
            let started = Instant::now();
            for _ in 0..CALLS {
                assert_eq!(
                    super::epoll_pwait2(epoll.as_fd(), &mut events, Some(&zero)),
                    Ok(0)
                );
            }
            ours.push(per_call(started));
            let started = Instant::now();
            for _ in 0..CALLS {
                // SAFETY: SC-2; SC-3 -- the array the kernel writes the
                // events into, and its length; SC-4 -- the borrowed
                // timeout; the signal mask null, "unchanged", and its size,
                // nought, then not read (`set_user_sigmask`).
                let told = unsafe {
                    libc::syscall(
                        libc::SYS_epoll_pwait2,
                        epoll.as_raw_fd(),
                        events.as_mut_ptr(),
                        room,
                        &raw const zero,
                        std::ptr::null::<libc::sigset_t>(),
                        0_usize,
                    )
                };
                assert_eq!(told, 0);
            }
            bare.push(per_call(started));
            let started = Instant::now();
            for _ in 0..CALLS {
                let list = events.as_mut_ptr();
                // SAFETY: SC-2; SC-3 -- the array the kernel writes the
                // events into, and its length.
                let told = unsafe { libc::epoll_wait(epoll.as_raw_fd(), list, room, 0) };
                assert_eq!(told, 0);
            }
            plain.push(per_call(started));
        }
        println!(
            "an epoll wait that returns at once, medians of {ROUNDS} rounds of {CALLS} calls: \
             glibc's epoll_pwait2 {:.1} ns, syscall(2) {:.1} ns, glibc's epoll_wait(0) {:.1} ns",
            median(ours),
            median(bare),
            median(plain)
        );
    }
}

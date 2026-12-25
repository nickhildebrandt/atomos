// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/backend/libc/process/types.rs`,
//! `src/process/rlimit.rs`; one `prlimit64` call beneath all three, a read
//! that answers its failure and the resources named for what they limit are
//! atomos's own.
//!
//! A process's limits of the resources it uses (`getrlimit(2)`): read and
//! set, its own and another's -- beneath atomos-syscall, so that the CI's
//! driver sets the limit of open descriptors every job starts with
//! (decision 0200, its amendment of 2026-12-28). Every caller names them
//! here (§5d rule 11).

use crate::process::Pid;
use crate::{Errno, raw};

/// A resource a process's use of is limited.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Resource {
    /// `RLIMIT_NOFILE`: the descriptors it may have open.
    Nofile,
    /// `RLIMIT_AS`: the bytes of its address space.
    AddressSpace,
    /// `RLIMIT_FSIZE`: the bytes it may make a file grow to; one written
    /// beyond them ends it with [`Signal::XFSZ`](crate::process::Signal::XFSZ).
    FileSize,
    /// `RLIMIT_CORE`: the bytes of a dump of its memory; nought for none.
    Core,
    /// `RLIMIT_CPU`: the seconds of processor time it may use; the soft
    /// limit reached sends `SIGXCPU`, the hard one
    /// [`Signal::KILL`](crate::process::Signal::KILL).
    ProcessorTime,
    /// `RLIMIT_DATA`: the bytes of its data -- every private mapping it
    /// may write, its heap among them -- counted as each is mapped, while
    /// a reservation it may not touch (`PROT_NONE`), which a runtime makes
    /// of address space it may never use, is not counted.
    Data,
    /// `RLIMIT_NPROC`: the processes and threads its real user may have at
    /// once in its user namespace; a `fork` or `clone` past them fails with
    /// `EAGAIN`.
    Processes,
    /// `RLIMIT_MEMLOCK`: the bytes of memory it may lock, which the secret
    /// memory it holds counts against (decision 0156's amendment of
    /// 2026-12-27).
    MemoryLock,
    /// `RLIMIT_STACK`: the bytes the main thread's stack may grow to, its
    /// arguments and environment at its top among them; the kernel reads
    /// it as the stack grows, so a limit lowered while the program runs
    /// holds, and a growth past it ends the program with `SIGSEGV`.
    Stack,
}

impl Resource {
    /// The C library's number of the resource.
    const fn raw(self) -> libc::__rlimit_resource_t {
        match self {
            Self::Nofile => libc::RLIMIT_NOFILE,
            Self::AddressSpace => libc::RLIMIT_AS,
            Self::FileSize => libc::RLIMIT_FSIZE,
            Self::Core => libc::RLIMIT_CORE,
            Self::ProcessorTime => libc::RLIMIT_CPU,
            Self::Data => libc::RLIMIT_DATA,
            Self::Processes => libc::RLIMIT_NPROC,
            Self::MemoryLock => libc::RLIMIT_MEMLOCK,
            Self::Stack => libc::RLIMIT_STACK,
        }
    }
}

/// A limit, `struct rlimit`: `None` for none (`RLIM_INFINITY`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rlimit {
    /// The soft limit, the one enforced.
    pub current: Option<u64>,
    /// The hard limit, the most the soft one may be raised to.
    pub maximum: Option<u64>,
}

impl Rlimit {
    /// The limit as the call reads it.
    fn raw(self) -> libc::rlimit64 {
        libc::rlimit64 {
            rlim_cur: self.current.unwrap_or(libc::RLIM64_INFINITY),
            rlim_max: self.maximum.unwrap_or(libc::RLIM64_INFINITY),
        }
    }

    /// The limit the call wrote.
    fn of(raw: libc::rlimit64) -> Self {
        let limit = |value| (value != libc::RLIM64_INFINITY).then_some(value);
        Self {
            current: limit(raw.rlim_cur),
            maximum: limit(raw.rlim_max),
        }
    }
}

/// `getrlimit(2)`: the process's limit of `resource`.
///
/// # Errors
///
/// What the kernel answered -- for a resource it knows and this process's
/// own limit, nothing it is known to answer; said rather than taken for
/// no limit.
pub fn getrlimit(resource: Resource) -> Result<Rlimit, Errno> {
    raw::process::prlimit(0, resource.raw(), None).map(Rlimit::of)
}

/// `setrlimit(2)`: the process's limit of `resource` set.
///
/// # Errors
///
/// What the kernel answered: [`Errno::PERM`] for a hard limit raised
/// without `CAP_SYS_RESOURCE`, [`Errno::INVAL`] for a soft one above it.
pub fn setrlimit(resource: Resource, limit: Rlimit) -> Result<(), Errno> {
    raw::process::prlimit(0, resource.raw(), Some(&limit.raw())).map(drop)
}

/// `prlimit(2)`: a process's limit of `resource` set -- this process's for
/// `None` -- and the one before.
///
/// # Errors
///
/// What the kernel answered.
pub fn prlimit(pid: Option<Pid>, resource: Resource, limit: Rlimit) -> Result<Rlimit, Errno> {
    let pid = pid.map_or(0, |pid| pid.as_raw_nonzero().get());
    raw::process::prlimit(pid, resource.raw(), Some(&limit.raw())).map(Rlimit::of)
}

/// `prlimit(2)` asked to set nothing: the process `pid`'s limit of
/// `resource`, as it is.
///
/// # Errors
///
/// What the kernel answered: [`Errno::SRCH`] for a process that is gone,
/// [`Errno::PERM`] for another user's without `CAP_SYS_RESOURCE`.
pub fn limit_of(pid: Pid, resource: Resource) -> Result<Rlimit, Errno> {
    raw::process::prlimit(pid.as_raw_nonzero().get(), resource.raw(), None).map(Rlimit::of)
}

#[cfg(test)]
mod tests {
    use super::{Resource, Rlimit};
    use crate::Errno;
    use crate::process::Pid;

    /// Technique: decision table -- every resource. Oracle: the kernel's
    /// UAPI headers, as `linux-raw-sys` generates them.
    #[test]
    fn each_resource_is_the_kernel_s_number() {
        use linux_raw_sys::general as kernel;
        for (resource, number) in [
            (Resource::Nofile, kernel::RLIMIT_NOFILE),
            (Resource::AddressSpace, kernel::RLIMIT_AS),
            (Resource::FileSize, kernel::RLIMIT_FSIZE),
            (Resource::Core, kernel::RLIMIT_CORE),
            (Resource::ProcessorTime, kernel::RLIMIT_CPU),
            (Resource::Data, kernel::RLIMIT_DATA),
            (Resource::Processes, kernel::RLIMIT_NPROC),
            (Resource::MemoryLock, kernel::RLIMIT_MEMLOCK),
            (Resource::Stack, kernel::RLIMIT_STACK),
        ] {
            assert_eq!(resource.raw(), number, "{resource:?}");
        }
    }

    /// Technique: decision table -- each of the two limits a number or
    /// none. Oracle: getrlimit(2), whose `RLIM_INFINITY` is no limit.
    #[test]
    fn no_limit_is_the_kernel_s_infinity_both_ways() {
        let infinity = libc::RLIM64_INFINITY;
        for (current, maximum, raw) in [
            (Some(7), Some(9), (7, 9)),
            (None, Some(9), (infinity, 9)),
            (Some(7), None, (7, infinity)),
            (None, None, (infinity, infinity)),
        ] {
            let limit = Rlimit { current, maximum };
            let written = libc::rlimit64 {
                rlim_cur: raw.0,
                rlim_max: raw.1,
            };
            assert_eq!(
                (limit.raw().rlim_cur, limit.raw().rlim_max),
                raw,
                "{limit:?}"
            );
            assert_eq!(Rlimit::of(written), limit, "{raw:?}");
        }
    }

    /// This process's limit of descriptors set to what it is, which changes
    /// nothing the test's other threads rely on, and a soft limit above the
    /// hard one refused before anything is set.
    #[test]
    fn this_process_s_limit_is_read_set_and_a_soft_one_above_the_hard_refused() {
        let limit = super::getrlimit(Resource::Nofile).expect("read");
        // The kernel's `nr_open` bounds the hard limit of descriptors: it
        // is never none.
        let maximum = limit.maximum.expect("a hard limit of descriptors");
        assert!(limit.current.is_some_and(|current| current <= maximum));
        assert_eq!(super::setrlimit(Resource::Nofile, limit), Ok(()));
        assert_eq!(super::prlimit(None, Resource::Nofile, limit), Ok(limit));
        assert_eq!(
            super::setrlimit(
                Resource::Nofile,
                Rlimit {
                    current: Some(maximum + 1),
                    maximum: Some(maximum),
                }
            ),
            Err(Errno::INVAL)
        );
        assert_eq!(super::getrlimit(Resource::Nofile), Ok(limit));
    }

    /// Another process's limit set by its ID, the one before handed back,
    /// and this process's own left as it was.
    #[test]
    fn another_process_s_limit_is_set_by_its_id() {
        let mut child = atomos_testkit::run::command("/bin/sleep")
            .arg("60")
            .spawn()
            .expect("started");
        let pid = Pid::from_child(child.id()).expect("a child's ID");
        let inherited = super::getrlimit(Resource::Nofile).expect("read");
        let lowered = Rlimit {
            current: Some(64),
            maximum: inherited.maximum,
        };
        assert_eq!(
            super::prlimit(Some(pid), Resource::Nofile, lowered),
            Ok(inherited)
        );
        assert_eq!(
            super::prlimit(Some(pid), Resource::Nofile, lowered),
            Ok(lowered)
        );
        assert_eq!(super::getrlimit(Resource::Nofile), Ok(inherited));
        child.kill().expect("killed");
        child.wait().expect("waited");
    }
}

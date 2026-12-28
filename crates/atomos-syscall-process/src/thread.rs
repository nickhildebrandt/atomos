// SPDX-License-Identifier: Apache-2.0
//
// The interface follows rustix 1.1.6's `thread` by Dan Gohman and the rustix
// contributors, under the Apache License 2.0 (ATTRIBUTION.md); `unshare`
// safe by its flags is atomos's own (decision 0125).

//! The calling thread: the namespaces it leaves.

use bitflags::bitflags;

use crate::{Errno, raw};

bitflags! {
    /// `CLONE_NEW*`: the namespaces [`unshare`] gives the thread its own of.
    ///
    /// It has no constant for `CLONE_FILES`, and [`unshare`] passes only
    /// these: unsharing the descriptor table is the one thing `unshare`
    /// does that can leave another thread holding a descriptor that is no
    /// longer this one's -- rustix made its `unshare` unsafe for it -- and
    /// atomos never asks it, so the call is safe by what it can be told.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct UnshareFlags: u32 {
        /// `CLONE_NEWUSER`: a user namespace.
        const NEWUSER = libc::CLONE_NEWUSER as u32;
        /// `CLONE_NEWNS`: a mount namespace.
        const NEWNS = libc::CLONE_NEWNS as u32;
        /// `CLONE_NEWUTS`: a host name of its own.
        const NEWUTS = libc::CLONE_NEWUTS as u32;
        /// `CLONE_NEWPID`: a PID namespace, for its children.
        const NEWPID = libc::CLONE_NEWPID as u32;
        /// `CLONE_NEWIPC`: System V IPC and POSIX message queues of its own.
        const NEWIPC = libc::CLONE_NEWIPC as u32;
        /// `CLONE_NEWNET`: a network of its own.
        const NEWNET = libc::CLONE_NEWNET as u32;
        /// `CLONE_NEWCGROUP`: a control group namespace, rooted at the
        /// calling process's group: the paths of groups it reads are
        /// relative to that group (`cgroup_namespaces(7)`).
        const NEWCGROUP = libc::CLONE_NEWCGROUP as u32;
    }
}

/// `unshare(2)`: the thread given namespaces of its own. A user namespace
/// is refused to a process with more than one thread.
///
/// # Errors
///
/// [`Errno::INVAL`] for flags this crate does not name -- bits retained by
/// `from_bits_retain`, `CLONE_FILES` among them (SC-8) -- before the
/// kernel is asked; what the kernel answered: [`Errno::INVAL`] for a user
/// namespace asked with threads, [`Errno::PERM`] without the right to.
pub fn unshare(flags: UnshareFlags) -> Result<(), Errno> {
    if !flags.difference(UnshareFlags::all()).is_empty() {
        return Err(Errno::INVAL);
    }
    raw::thread::unshare(flags.bits().cast_signed())
}

#[cfg(test)]
mod tests {
    use super::UnshareFlags;
    use crate::Errno;

    #[test]
    fn a_user_namespace_is_refused_to_a_process_with_threads() {
        // This test's own process has the harness's threads.
        assert_eq!(super::unshare(UnshareFlags::NEWUSER), Err(Errno::INVAL));
    }

    /// `CLONE_FILES`, retained into the flags past their constants, is refused
    /// before `unshare` is made, alone or beside a flag it names.
    ///
    /// Verifies: SC-8
    #[test]
    fn a_flag_this_crate_does_not_name_never_reaches_the_kernel() {
        // CLONE_FILES, retained into the flags past their constants: the
        // descriptor table it would unshare is the one SC-8 keeps whole.
        // Asked of a thread of its own, which ends after it, so that
        // nothing of the test's own changes were it to reach the kernel,
        // which grants it a thread without privilege -- and the answer
        // would be no error at all.
        let files = UnshareFlags::from_bits_retain(libc::CLONE_FILES.cast_unsigned());
        let mixed = UnshareFlags::NEWUTS | files;
        let answers = std::thread::spawn(move || [super::unshare(files), super::unshare(mixed)])
            .join()
            .expect("the thread ended");
        assert_eq!(answers, [Err(Errno::INVAL), Err(Errno::INVAL)]);
    }

    #[test]
    fn the_flags_are_the_kernel_s() {
        use linux_raw_sys::general as kernel;
        for (ours, theirs) in [
            (UnshareFlags::NEWUSER.bits(), kernel::CLONE_NEWUSER),
            (UnshareFlags::NEWNS.bits(), kernel::CLONE_NEWNS),
            (UnshareFlags::NEWUTS.bits(), kernel::CLONE_NEWUTS),
            (UnshareFlags::NEWPID.bits(), kernel::CLONE_NEWPID),
            (UnshareFlags::NEWIPC.bits(), kernel::CLONE_NEWIPC),
            (UnshareFlags::NEWNET.bits(), kernel::CLONE_NEWNET),
            (UnshareFlags::NEWCGROUP.bits(), kernel::CLONE_NEWCGROUP),
        ] {
            assert_eq!(ours, theirs);
        }
        assert_eq!(UnshareFlags::all().bits() & kernel::CLONE_FILES, 0);
    }
}

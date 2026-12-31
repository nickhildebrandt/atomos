// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! What a process may do with its memory, as the kernel is asked to give
//! it: the protection of a mapping's pages (`PROT_*`) and the flags of an
//! attachment of System V shared memory (`SHM_*`) -- the words a confined
//! program's seccomp filter reads to let no call make memory the program
//! can run (decision 0139 as amended 2026-12-30). Words alone: nothing here
//! calls the kernel; memory is mapped by the one mapping of atomos
//! (`atomos_syscall_process::mapping`).

use bitflags::bitflags;

bitflags! {
    /// `PROT_*`: what a mapping's pages may be used for -- none of these,
    /// `PROT_NONE`, is a page nothing may touch.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct Protection: u32 {
        /// `PROT_READ`: read.
        const READ = libc::PROT_READ as u32;
        /// `PROT_WRITE`: written.
        const WRITE = libc::PROT_WRITE as u32;
        /// `PROT_EXEC`: run as the processor's instructions.
        const EXEC = libc::PROT_EXEC as u32;
    }
}

/// `SHM_RDONLY`: `shmat(2)`'s flag that attaches the segment to be read
/// alone.
pub const SHM_RDONLY: i32 = libc::SHM_RDONLY;

/// `SHM_EXEC`: `shmat(2)`'s flag that attaches the segment so that the
/// process may run it.
pub const SHM_EXEC: i32 = libc::SHM_EXEC;

#[cfg(test)]
mod tests {
    use super::{Protection, SHM_EXEC, SHM_RDONLY};

    /// Verifies: REQ-PERM-293. Technique: example. Oracle: the kernel's
    /// UAPI header `asm-generic/mman-common.h`, as linux-raw-sys holds it;
    /// shmop(2) for `SHM_RDONLY` and `SHM_EXEC`, which linux-raw-sys does
    /// not carry.
    #[test]
    fn the_words_are_the_kernel_s() {
        use linux_raw_sys::general::{PROT_EXEC, PROT_NONE, PROT_READ, PROT_WRITE};
        assert_eq!(Protection::READ.bits(), PROT_READ);
        assert_eq!(Protection::WRITE.bits(), PROT_WRITE);
        assert_eq!(Protection::EXEC.bits(), PROT_EXEC);
        assert_eq!(Protection::empty().bits(), PROT_NONE);
        assert_eq!((SHM_RDONLY, SHM_EXEC), (0o10_000, 0o100_000));
    }
}

// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! rustix has no Landlock (decision 0139).
//!
//! Landlock's calls, landlock(7), through `syscall(2)`: glibc wraps none.

use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd};

use atomos_syscall_process::Errno;

use super::{checked_long, owned_long};

/// `struct landlock_ruleset_attr` as Linux 6.12's `<linux/landlock.h>`
/// lays it out: the rights a ruleset handles, ABI 1's, 4's and 6's fields.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RulesetAttr {
    /// `handled_access_fs`.
    pub(crate) handled_access_fs: u64,
    /// `handled_access_net`.
    pub(crate) handled_access_net: u64,
    /// `scoped`.
    pub(crate) scoped: u64,
}

/// `LANDLOCK_CREATE_RULESET_VERSION`: the ABI asked rather than a ruleset
/// made.
const CREATE_RULESET_VERSION: u32 = 1;

/// `landlock_create_ruleset(2)` of a ruleset handling `attr`'s rights.
pub(crate) fn create_ruleset(attr: &RulesetAttr) -> Result<OwnedFd, Errno> {
    // SAFETY: SC-4 -- the kernel's `landlock_ruleset_attr`, borrowed for the
    // call, and its size, which tells the kernel which fields it holds;
    // no flags. SC-5 for the descriptor it returns.
    owned_long(unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::from_ref(attr),
            std::mem::size_of::<RulesetAttr>(),
            0_u32,
        )
    })
}

/// `landlock_create_ruleset(2)` asked for the ABI the kernel speaks.
pub(crate) fn abi_version() -> Result<libc::c_long, Errno> {
    // SAFETY: SC-16 -- a null attribute of size nought and the version
    // flag, which the kernel takes as the question alone: it reads and
    // writes no memory and returns a number, no descriptor.
    checked_long(unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<RulesetAttr>(),
            0_usize,
            CREATE_RULESET_VERSION,
        )
    })
}

/// `struct landlock_path_beneath_attr` as Linux 6.12's `<linux/landlock.h>`
/// lays it out, packed: the rights granted, and the descriptor of the file
/// or directory they are granted beneath.
#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct PathBeneathAttr {
    /// `allowed_access`.
    pub(crate) allowed_access: u64,
    /// `parent_fd`.
    pub(crate) parent_fd: i32,
}

/// `LANDLOCK_RULE_PATH_BENEATH`: a rule of a file hierarchy.
const RULE_PATH_BENEATH: u32 = 1;

/// `landlock_add_rule(2)` of a rule granting `allowed` beneath `parent` to
/// `ruleset`, with no flags.
pub(crate) fn add_path_beneath(
    ruleset: BorrowedFd<'_>,
    allowed: u64,
    parent: BorrowedFd<'_>,
) -> Result<(), Errno> {
    let attr = PathBeneathAttr {
        allowed_access: allowed,
        parent_fd: parent.as_raw_fd(),
    };
    // SAFETY: SC-2 for the two descriptors, borrowed for the call; SC-4 --
    // the kernel's packed `landlock_path_beneath_attr`, borrowed for the
    // call, which it only reads; no flags.
    checked_long(unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset.as_raw_fd(),
            RULE_PATH_BENEATH,
            std::ptr::from_ref(&attr),
            0_u32,
        )
    })
    .map(drop)
}

/// `landlock_restrict_self(2)`: the calling thread confined to `ruleset`,
/// with no flags.
pub(crate) fn restrict_self(ruleset: BorrowedFd<'_>) -> Result<(), Errno> {
    // SAFETY: SC-2; the thread loses access rights, which no memory of
    // this process depends on -- a refused access fails as a call does.
    checked_long(unsafe {
        libc::syscall(libc::SYS_landlock_restrict_self, ruleset.as_raw_fd(), 0_u32)
    })
    .map(drop)
}

#[cfg(test)]
mod tests {
    use super::{CREATE_RULESET_VERSION, PathBeneathAttr, RULE_PATH_BENEATH, RulesetAttr};

    #[test]
    fn the_rule_of_a_hierarchy_is_laid_out_as_the_kernel_reads_it() {
        use linux_raw_sys::landlock as kernel;
        assert_eq!(
            std::mem::size_of::<PathBeneathAttr>(),
            std::mem::size_of::<kernel::landlock_path_beneath_attr>()
        );
        assert_eq!(
            std::mem::offset_of!(PathBeneathAttr, parent_fd),
            std::mem::offset_of!(kernel::landlock_path_beneath_attr, parent_fd)
        );
        assert_eq!(
            RULE_PATH_BENEATH,
            kernel::landlock_rule_type::LANDLOCK_RULE_PATH_BENEATH as u32
        );
    }

    #[test]
    fn the_attribute_is_laid_out_as_the_kernel_reads_it() {
        use linux_raw_sys::landlock as kernel;
        assert_eq!(
            std::mem::size_of::<RulesetAttr>(),
            std::mem::size_of::<kernel::landlock_ruleset_attr>()
        );
        assert_eq!(
            std::mem::offset_of!(RulesetAttr, handled_access_net),
            std::mem::offset_of!(kernel::landlock_ruleset_attr, handled_access_net)
        );
        assert_eq!(
            std::mem::offset_of!(RulesetAttr, scoped),
            std::mem::offset_of!(kernel::landlock_ruleset_attr, scoped)
        );
        assert_eq!(
            CREATE_RULESET_VERSION,
            kernel::LANDLOCK_CREATE_RULESET_VERSION
        );
    }
}

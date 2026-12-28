// SPDX-License-Identifier: Apache-2.0

//! The size of a page of memory, which the kernel counts much of its
//! memory in (`/proc/zoneinfo`, `/proc/vmstat`): moved here from
//! atomos-syscall's `system`, so that the CI's driver, which builds while
//! atomos-syscall does not, reads it as every program does (decision 0200).

use crate::{Errno, raw};

/// `sysconf(_SC_PAGESIZE)`: the size of a page of memory, in bytes.
///
/// # Errors
///
/// [`Errno::INVAL`] where the C library says none, which Linux's never
/// does.
pub fn page_size() -> Result<usize, Errno> {
    raw::memory::page_size()
}

#[cfg(test)]
mod tests {
    /// Verifies: REQ-CI-641. Technique: scenario (this machine). Oracle:
    /// differential: POSIX's `getconf PAGESIZE` asks the same of the C
    /// library.
    #[test]
    fn the_page_size_is_the_one_getconf_says() {
        let said = atomos_testkit::run::command("getconf")
            .arg("PAGESIZE")
            .output()
            .expect("getconf ran");
        assert!(said.status.success(), "{said:?}");
        let said: usize = String::from_utf8(said.stdout)
            .expect("text")
            .trim()
            .parse()
            .expect("a number");
        let size = super::page_size().expect("a size");
        assert_eq!(size, said);
        assert!(size.is_power_of_two());
    }
}

// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/stdx.rs`; its test named by what it shows and
//! laid out as atomos's tests are.
//!
//! What the Shell relies on of Rust's standard library where it works at
//! the level of the system's calls: tests that hold the library to it, so
//! that a change of the library is found here and not in a child process
//! that inherited a descriptor.

#[cfg(test)]
mod tests {
    mod descriptors {
        use std::fs::File;

        use nix::fcntl::{FcntlArg, fcntl};

        use crate::common::BUILD_DIR;

        /// Verifies: REQ-SHELL-335. Technique: scenario. Oracle: POSIX
        /// `fcntl` (`F_GETFD` reads `FD_CLOEXEC`); the Shell starts children
        /// that must not inherit the files it opens.
        #[test]
        fn a_file_the_standard_library_opens_is_closed_on_exec() {
            let path = std::path::Path::new(BUILD_DIR).join("aosh-stdx-cloexec");
            let file = File::create(&path).expect("the file is made");
            let flags = fcntl(&file, FcntlArg::F_GETFD).expect("its flags are read");
            std::fs::remove_file(&path).expect("the file is removed");
            assert_eq!(flags & libc::FD_CLOEXEC, libc::FD_CLOEXEC);
        }
    }
}

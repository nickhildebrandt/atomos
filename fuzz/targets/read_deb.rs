// SPDX-License-Identifier: Apache-2.0

//! A Debian package, as `deb::read` lists it (§7: every parser boundary):
//! the `ar` archive and the form its `data.tar` is in, which it reaches
//! through `deb::contents` -- what an environment's layer zero and the
//! rescue shell take a package apart with -- and the tar under it, for what
//! each file it installs says of its kind, mode and owners. `read` itself
//! is the lister the tests of atomos's own `.deb` writer hold its packages
//! to.
//!
//! The reader answers or refuses, never panics, and stops; each path it
//! lists is read by the one checked name of an archive's member
//! (`deb::path_of`), so none is empty or holds a part that is empty, `.` or
//! `..`, or a zero byte. A seed is a package `dpkg-deb` built in each form
//! it writes, or one cut short.
//!
//! Checksums: the checksum of every tar header of `data.tar`; the CRC32s of
//! an xz stream's headers, index and footer and its integrity check; the
//! CRC32 and the length that end a gzip member.

fn exercise(data: &[u8]) {
    let Ok(shipped) = atomos_engine::deb::read(data) else {
        return;
    };
    for file in shipped {
        assert!(
            !file.path.contains('\0')
                && file
                    .path
                    .split('/')
                    .all(|part| !matches!(part, "" | "." | "..")),
            "{:?}",
            file.path
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

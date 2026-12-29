// SPDX-License-Identifier: Apache-2.0

//! An error of the standard library's said for the programs a test builds
//! from one source of the standard library alone, where the workspace's
//! `atomos_error::said` cannot be linked: each takes this file in as a
//! module of its own.

/// An error of the standard library's, said by its kind and the number the
/// kernel gave, where it gave one.
pub(crate) fn said(error: &std::io::Error) -> String {
    match error.raw_os_error() {
        Some(number) => format!("{:?} (errno {number})", error.kind()),
        None => format!("{:?}", error.kind()),
    }
}

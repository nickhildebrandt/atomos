// SPDX-License-Identifier: Apache-2.0

//! An error of the standard library's, said as a one-file program a test
//! builds can say it (`tests/programs/`): such a program is built with
//! `rustc` of its own file alone, so the workspace's `atomos_error::said`
//! cannot be linked, and each includes this by `#[path]`.

/// `error` said by its kind and the number the kernel gave, where it gave
/// one: every error such a program meets is one the standard library made
/// from a system call's answer, with no cause under it.
pub(crate) fn io_said(error: &std::io::Error) -> String {
    match error.raw_os_error() {
        Some(number) => format!("{} (os error {number})", error.kind()),
        None => error.kind().to_string(),
    }
}

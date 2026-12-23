// SPDX-License-Identifier: Apache-2.0

//! `atomos-sysroot`: whether the sysroot `ATOMOS_SYSROOT` names is every
//! component's pin, said in one line -- what `cargo xtask sysroot check`,
//! `cargo xtask setup --check` and the CI's driver run before anything
//! compiles. It links this crate alone, so that a sysroot already laid costs
//! the compile of this crate and a read of its files, never the build of
//! the program that lays one (`atomos-manual-build`, `cargo xtask sysroot
//! lay`). Never shipped.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::process::ExitCode;

fn main() -> ExitCode {
    let output = atomos_output::Output::new(false);
    if std::env::args_os().len() > 1 {
        output
            .error("atomos-sysroot takes no arguments: it checks the sysroot ATOMOS_SYSROOT names");
        return ExitCode::from(2);
    }
    match atomos_sysroot::verified(std::env::var_os) {
        Ok(sysroot) => {
            output.note(&format!(
                "the sysroot at {} is every component's pin",
                sysroot.display()
            ));
            ExitCode::SUCCESS
        }
        Err(error) => {
            output.error(&format!(
                "{}: `cargo xtask sysroot lay` lays it",
                atomos_error::said(&error)
            ));
            ExitCode::FAILURE
        }
    }
}

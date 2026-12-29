// SPDX-License-Identifier: Apache-2.0

//! `atomos-sysroot-check`: whether the sysroot `ATOMOS_SYSROOT` names is
//! every component's pin, said in one line -- what `cargo xtask sysroot
//! check`, `cargo xtask setup --check` and the CI's driver run before
//! anything compiles. `atomos-sysroot-check components` also answers, on
//! its standard output, the sysroot and each component's release and pin
//! ([`atomos_sysroot::identified`]), what the generator of the bindings
//! reads (atomos-ci's `binding`). It links the sysroot's own crate,
//! `atomos-sysroot`, a library alone, so that a build script may link it
//! too (C-DEPS-3), and a sysroot already laid costs the compile of the two
//! crates and a read of its files, never the build of the program that
//! lays one (`atomos-manual-build`, `cargo xtask sysroot lay`). Never
//! shipped.

#![forbid(unsafe_code)]

use std::process::ExitCode;

#[expect(
    clippy::disallowed_methods,
    reason = "the program's entry makes the process's one display (CONTRIBUTING.md §6b, ci/owners.tsv)"
)]
fn main() -> ExitCode {
    let output = atomos_output::Output::new(false);
    let arguments: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let answering = match arguments.as_slice() {
        [] => false,
        [word] if word == atomos_sysroot::ANSWER => true,
        _ => {
            output.error(&format!(
                "atomos-sysroot-check takes no argument but `{}`: it checks the sysroot \
                 ATOMOS_SYSROOT names, and with `{0}` answers each component's release and pin",
                atomos_sysroot::ANSWER
            ));
            return ExitCode::from(2);
        }
    };
    match atomos_sysroot::verified(std::env::var_os)
        .and_then(|sysroot| Ok((atomos_sysroot::components()?, sysroot)))
    {
        Ok((pins, sysroot)) => {
            if answering {
                output.answer(&atomos_sysroot::identified(&sysroot, &pins));
            }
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

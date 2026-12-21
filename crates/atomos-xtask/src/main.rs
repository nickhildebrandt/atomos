// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask`: the workspace's own tasks, as the alias in
//! `.cargo/config.toml` runs them (decisions 0045, 0070, 0200). Everything
//! it does is `atomos-ci`'s, which reads the command line: the CI's driver,
//! the judge of times, the host's setup, the desktop's fluidity harness
//! (decision 0225), and the manual's and the oracles' tasks, handed to
//! `atomos-manual-build`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

fn main() -> std::process::ExitCode {
    atomos_ci::task::main(std::env::args_os().collect())
}

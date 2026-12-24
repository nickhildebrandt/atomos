// SPDX-License-Identifier: Apache-2.0

//! `atomos-test-setup`: `atomos test`'s stand-in for atomos Setup, run once
//! by its unit at a test machine's first start ([`atomos_test_setup`]).

#![forbid(unsafe_code)]

use std::process::ExitCode;

use atomos_journal::Priority;

fn main() -> ExitCode {
    // Its unit hands its standard error to the console as well, and it ends
    // once it sealed: its lines go by the stream (decision 0256).
    let _ = atomos_journal::keep_the_stream();
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    let mut say = |priority: Priority, line: String| atomos_journal::say(priority, &line);
    match atomos_test_setup::run(atomos_cryptography::tpm::Device::Kernel, &words, &mut say) {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            say(Priority::Error, atomos_error::said(&failure));
            ExitCode::FAILURE
        }
    }
}

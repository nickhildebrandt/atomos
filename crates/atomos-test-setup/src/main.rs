// SPDX-License-Identifier: Apache-2.0

//! `atomos-test-setup`: `atomos test`'s stand-in for atomos Setup, run once
//! by its unit at a test machine's first start ([`atomos_test_setup`]).

#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    // Its unit hands its standard error to the console as well, and it ends
    // once it sealed: its lines go by the stream (decision 0256).
    let _ = atomos_journal::keep_the_stream();
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    let mut journal = atomos_journal::Process;
    let sealed = atomos_test_setup::run(
        atomos_cryptography::tpm::Device::Kernel,
        &words,
        &mut journal,
    );
    atomos_test_setup::ended(sealed, &mut journal)
}

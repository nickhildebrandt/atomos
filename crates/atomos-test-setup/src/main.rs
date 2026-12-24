// SPDX-License-Identifier: Apache-2.0

//! `atomos-test-setup`: `atomos test`'s stand-in for atomos Setup, run once
//! by its unit at a test machine's first start ([`atomos_test_setup`]).

#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    let mut say = |priority: atomos_journal::Priority, line: String| {
        eprintln!("<{}>atomos-test-setup: {line}", priority.level());
    };
    match atomos_test_setup::run(
        atomos_cryptography::tpm::Device::Kernel,
        &words,
        &mut std::io::stdout(),
        &mut say,
    ) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(failure) => {
            say(
                atomos_journal::Priority::Error,
                atomos_error::said(&failure),
            );
            std::process::ExitCode::FAILURE
        }
    }
}

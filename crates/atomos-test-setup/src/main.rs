// SPDX-License-Identifier: Apache-2.0

//! `atomos-test-setup`: `atomos test`'s stand-in for atomos Setup, run once
//! by its unit at a test machine's first start ([`atomos_test_setup`]).

#![forbid(unsafe_code)]

use std::process::ExitCode;

use atomos_journal::Priority;
use atomos_journal::notify::{Systemd, last_words};

fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    // Its whole work is its last words, as it ends once it sealed: each
    // line goes by its stream, which keeps its unit and reaches the console
    // its unit hands its standard error to as well (decision 0256 §1); its
    // journal alone hears the stop, which no service manager waits for.
    last_words(&mut Systemd::default(), || {
        let mut say = |priority: Priority, line: String| atomos_journal::say(priority, &line);
        let sealed =
            atomos_test_setup::run(atomos_cryptography::tpm::Device::Kernel, &words, &mut say);
        atomos_test_setup::ended(sealed, &mut say)
    })
}

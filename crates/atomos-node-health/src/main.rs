// SPDX-License-Identifier: Apache-2.0

//! `atomos-node-health`: the machine's hardware watched (roadmap M7.16),
//! as its unit starts it on every machine, without words
//! ([`atomos_node_health::program`]).

#![forbid(unsafe_code)]

use std::process::ExitCode;

use atomos_journal::Priority;
use atomos_node_health::program::{self, Places};

fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    // Which atomos made it, its one argument `--version` (decision 0068).
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    if !words.is_empty() {
        program::say(
            &mut atomos_journal::Process,
            Priority::Error,
            &atomos_journal::message::node_health::HEALTH_WORDS_REFUSED,
            "it is run as `atomos-node-health`, without words",
        );
        return ExitCode::from(2);
    }
    program::run(&Places::machine())
}

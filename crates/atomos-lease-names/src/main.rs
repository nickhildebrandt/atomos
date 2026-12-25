// SPDX-License-Identifier: Apache-2.0

//! `atomos-lease-names`: the service that tells the resolver the names of
//! the addresses DHCP hands out (decision 0076), started by its unit as
//! `atomos-lease-names <network>...` ([`atomos_lease_names::program`]).

#![forbid(unsafe_code)]

use atomos_lease_names::program::{self, Context};

fn main() -> std::process::ExitCode {
    // Which atomos made it, its one argument `--version` (decision 0068).
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return std::process::ExitCode::from(status);
    }
    let mut journal = atomos_journal::Process;
    let Some(context) = Context::of_the_machine() else {
        atomos_journal::say(
            atomos_journal::Priority::Error,
            &atomos_journal::message::lease_names::LEASE_NAMES_NOT_ASKED,
            "its unit names no state directory (STATE_DIRECTORY), where it keeps what it told",
        );
        return std::process::ExitCode::from(2);
    };
    std::process::ExitCode::from(program::serve(&words, &context, &mut journal, None))
}

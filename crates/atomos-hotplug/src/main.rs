// SPDX-License-Identifier: Apache-2.0

//! `atomos-hotplug`: the service that decides which interface of a USB
//! device gets its driver, and when (decision 0310; the owner, 2026-12-23
//! 06:24), started by systemd on every machine whose kernel holds new USB
//! devices.
//!
//! - `atomos-hotplug serve`: a machine with no local session, where nobody
//!   is ever present -- a server, a router;
//! - `atomos-hotplug serve --seat seat0`: a machine a person sits at, whose
//!   presence logind says, told by the relay;
//! - `atomos-hotplug relay --seat seat0`: the relay, logind heard by an
//!   account that is not root and told to the service
//!   ([`atomos_hotplug::relay`]);
//! - `atomos-hotplug sleep`: the service asked for the round of the sleep,
//!   before the machine sleeps ([`atomos_hotplug::sleep`]);
//! - `atomos-hotplug open`: every gate opened, where the service could not
//!   run ([`atomos_hotplug::opening`]).
//!
//! What each does is [`atomos_hotplug::program::started`]'s, on the
//! machine's root.

#![forbid(unsafe_code)]

use std::path::Path;
use std::process::ExitCode;

use atomos_hotplug::kernel::Kernel;
use atomos_hotplug::program;

#[expect(
    clippy::disallowed_methods,
    reason = "the service says its journal lines on its standard error, which journald reads (CONTRIBUTING.md §6b, §5d rule 27)"
)]
fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    // Which atomos made it, its one argument `--version` (decision 0068).
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let notify = std::env::var("NOTIFY_SOCKET").ok();
    ExitCode::from(program::started(
        &words,
        Path::new("/"),
        program::stopped,
        program::announced,
        notify.as_deref(),
        &mut std::io::stderr().lock(),
    ))
}

// SPDX-License-Identifier: Apache-2.0

//! `atomos-hotplug`: the service that decides which interface of a USB
//! device gets its driver, and when (decision 0310; the owner, 2026-12-23
//! 06:24), started by systemd on every machine whose kernel holds new USB
//! devices.
//!
//! - `atomos-hotplug serve`: a machine with no local session, where nobody
//!   is ever present -- a server, a router;
//! - `atomos-hotplug serve --seat seat0`: a machine a person sits at, whose
//!   presence logind says;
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

fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    // `open`, and words it does not take, end right after their one line:
    // journald learns a datagram's unit from its sender's /proc, which an
    // ended process no longer has, and a stream's as it is opened (decision
    // 0256). The service's own lines go by the native protocol.
    if words.first().is_none_or(|word| word != "serve") {
        let _ = atomos_journal::keep_the_stream();
    }
    // Which atomos made it, its one argument `--version` (decision 0068).
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let notify = std::env::var("NOTIFY_SOCKET").ok();
    ExitCode::from(program::started(
        &words,
        Path::new("/"),
        Kernel::open,
        notify.as_deref(),
        &mut atomos_journal::Process,
    ))
}

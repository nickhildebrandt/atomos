// SPDX-License-Identifier: Apache-2.0

//! `atomos-hotplug`: the service that decides which interface of a USB
//! device gets its driver, and when (decision 0310; the owner, 2026-12-23
//! 06:24), started by systemd on every machine whose kernel holds new USB
//! devices.
//!
//! Its command line ([`atomos_hotplug::command_line`]), which answers
//! `--help` and `--version` too:
//!
//! - `atomos-hotplug serve`: a machine with no local session, where nobody
//!   is ever present -- a server, a router;
//! - `atomos-hotplug serve --seat=seat0`: a machine a person sits at, whose
//!   presence logind says;
//! - `atomos-hotplug open`: every gate opened, where the service could not
//!   run ([`atomos_hotplug::opening`]);
//! - `atomos-hotplug media --seat=seat0`: the media service, a person's
//!   sticks and cards mounted for them ([`atomos_hotplug::media`]);
//! - `atomos-hotplug mounter`: the media service's mounter, on the socket
//!   systemd hands it ([`atomos_hotplug::media::mounter`]).
//!
//! What each does is [`atomos_hotplug::program::started`]'s, on the
//! machine's root.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::path::Path;
use std::process::ExitCode;

use atomos_hotplug::command_line::{COMMAND_LINE, MEDIA};
use atomos_hotplug::kernel::Kernel;
use atomos_hotplug::program;

fn main() -> ExitCode {
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    let invocation = match atomos_output::invoked_with_refusals(
        &COMMAND_LINE,
        &identity,
        &mut atomos_journal::command_line_refusals(
            &mut atomos_journal::Process,
            atomos_journal::Priority::Error,
        ),
    ) {
        ControlFlow::Continue(invocation) => invocation,
        ControlFlow::Break(status) => return ExitCode::from(status),
    };
    let notify = std::env::var("NOTIFY_SOCKET").ok();
    // The media service hears udev, which announces a block device once its
    // record is written; the USB service hears the kernel itself.
    let listen = if std::ptr::eq(invocation.command(), &raw const MEDIA) {
        Kernel::udev
    } else {
        Kernel::open
    };
    ExitCode::from(program::started(
        &invocation,
        Path::new("/"),
        listen,
        program::running_release,
        notify.as_deref(),
        &mut atomos_journal::Process,
    ))
}

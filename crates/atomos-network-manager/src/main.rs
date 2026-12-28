// SPDX-License-Identifier: Apache-2.0

//! The atomos Network Manager: the one writer of the machine's links, their
//! addresses, routes and rules, driving the kernel towards the network
//! plan the image holds ([`atomos_network_manager::program::PLAN`]).
//!
//! Its command line ([`atomos_network_manager::command_line`]), which
//! answers `--help` and `--version` too: `reconcile` makes it the
//! reconciler, which systemd starts, and what it says goes to the journal;
//! `engine` makes it a link's engine ([`atomos_network_manager::engine`]):
//! an instance systemd starts for each connection the reconciler makes to
//! the engines' socket (`Accept=yes`), the connection handed to it as its
//! one descriptor, and what it says goes to its standard error, which
//! systemd connects to the journal.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::process::ExitCode;

use atomos_journal::Priority;
use atomos_journal::notify::{Systemd, inherited};
use atomos_network_manager::command_line::{COMMAND_LINE, ENGINE};
use atomos_network_manager::engine::serve;
use atomos_network_manager::program::Places;
use atomos_network_manager::snapshot::Store;

fn main() -> ExitCode {
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    let invocation = match atomos_arguments::invoked_with(
        &COMMAND_LINE,
        &identity,
        &mut atomos_journal::Lines::new(&mut atomos_journal::Process, Priority::Error),
    ) {
        ControlFlow::Continue(invocation) => invocation,
        ControlFlow::Break(status) => return ExitCode::from(status),
    };
    // The tree gives `engine` or `reconcile`: anything but an engine is the
    // reconciler.
    let engine_asked = std::ptr::eq(invocation.command(), &raw const ENGINE);
    if engine_asked {
        // An engine says what it says on its standard error, the stream
        // systemd connects to the journal, and never by journald's socket,
        // which its filter would not let it send on: kept before anything
        // of the process says a word past its command line. A refusal of
        // the command line, which comes before the tree names the command,
        // is said in the journal at error as every other part of it is
        // (no word is read beside the tree, D-20261226-1701).
        atomos_journal::keep_the_stream();
    }
    // systemd's descriptors first, before the program opens any of its own
    // (`take_inherited`): the model a restart kept, or an engine's
    // connection.
    let handed = inherited(
        std::env::var("LISTEN_PID").ok().as_deref(),
        std::env::var("LISTEN_FDS").ok().as_deref(),
        std::env::var("LISTEN_FDNAMES").ok().as_deref(),
        std::process::id(),
    )
    // Not taken, what systemd holds is not known ([`Store::at`]).
    .ok();
    if engine_asked {
        engine(handed)
    } else {
        reconciler(handed)
    }
}

/// The reconciler, on what systemd handed it.
fn reconciler(handed: Option<Vec<(String, std::os::fd::OwnedFd)>>) -> ExitCode {
    let names: Option<Vec<String>> = handed
        .as_ref()
        .map(|handed| handed.iter().map(|(name, _)| name.clone()).collect());
    ExitCode::from(atomos_network_manager::program::serve(
        Places::machine(),
        (
            &mut Systemd::of_the_process(),
            &mut Store::at(std::env::var("NOTIFY_SOCKET").ok(), names.as_deref()),
        ),
        handed.unwrap_or_default(),
        &mut atomos_journal::Process,
        None,
    ))
}

/// A link's engine, on the one connection systemd handed it.
fn engine(handed: Option<Vec<(String, std::os::fd::OwnedFd)>>) -> ExitCode {
    let mut journal = atomos_journal::Process;
    let mut handed = handed.unwrap_or_default().into_iter();
    let (Some((_, connection)), None) = (handed.next(), handed.next()) else {
        serve::say(
            &mut journal,
            Priority::Error,
            "an engine is started by systemd with its one connection, and was handed another count",
        );
        return ExitCode::FAILURE;
    };
    ExitCode::from(serve::serve(connection, &mut journal))
}

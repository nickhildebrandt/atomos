// SPDX-License-Identifier: Apache-2.0

//! The atomos Network Manager: the one writer of the machine's links, their
//! addresses, routes and rules, driving the kernel towards the network
//! plan the image holds ([`atomos_network_manager::program::PLAN`]).
//!
//! Its command line ([`atomos_network_manager::command_line`]), which
//! answers `--help` and `--version` too: `reconcile` makes it the
//! reconciler, which systemd starts with the model's socket its socket
//! unit listens on, and what it says goes to the journal; `engine` makes
//! it a link's engine ([`atomos_network_manager::engine`]): an instance
//! systemd starts for each connection the reconciler makes to the engines'
//! socket (`Accept=yes`), the connection handed to it as its one
//! descriptor, and what it says goes to its standard error, which systemd
//! connects to the journal.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::process::ExitCode;

use atomos_journal::Priority;
use atomos_journal::notify::{Systemd, inherited};
use atomos_network_manager::command_line::{COMMAND_LINE, ENGINE};
use atomos_network_manager::engine::{serve, slot};
use atomos_network_manager::program::{Places, say};
use atomos_network_manager::snapshot::Store;

fn main() -> ExitCode {
    // What systemd handed, first, on the process's one thread, before any
    // library runs (`take_inherited`): the model's socket and the model a
    // restart kept, or an engine's connection.
    // Its names read first: the take removes them, a refused one too.
    let names = std::env::var("LISTEN_FDNAMES").ok();
    let taken = atomos_syscall::io::take_inherited(&[]).map(|mut taken| taken.listening());
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    let invocation = match atomos_output::invoked_with_refusals(
        &COMMAND_LINE,
        &identity,
        &mut atomos_journal::command_line_refusals(&mut atomos_journal::Process, Priority::Error),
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
    // What systemd handed, taken at the start above: the model's socket and
    // the model a restart kept, or an engine's connection. Not taken, what
    // systemd holds is not known ([`Store::at`]), and that is said -- and the
    // reconciler, handed no socket then, ends.
    let handed = inherited(taken, names.as_deref())
        .inspect_err(|error| {
            say(
                &mut atomos_journal::Process,
                (
                    Priority::Warning,
                    atomos_network_manager::journal::start_refused(),
                ),
                format!(
                    "what systemd handed it could not be taken, and what it keeps is not known: {}",
                    atomos_error::said(error)
                ),
                &[],
            );
        })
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
    // Taken, the connection is a copy at the lowest number free then, and
    // the number systemd handed it at is free again: put back there, where
    // the engine's filter knows it ([`slot::CONNECTION`]).
    ExitCode::from(serve::placed(
        connection,
        slot::CONNECTION,
        &mut journal,
        serve::serve,
    ))
}

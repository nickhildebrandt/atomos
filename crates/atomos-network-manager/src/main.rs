// SPDX-License-Identifier: Apache-2.0

//! The atomos Network Manager: the one writer of the machine's links, their
//! addresses, routes and rules, driving the kernel towards the network
//! plan the image holds ([`atomos_network_manager::program::PLAN`]).
//!
//! Without an argument it is the reconciler, which systemd starts, and what
//! it says goes to the journal. `engine` makes it a link's engine
//! ([`atomos_network_manager::engine`]): an instance systemd starts for
//! each connection the reconciler makes to the engines' socket
//! (`Accept=yes`), the connection handed to it as its one descriptor, and
//! what it says goes to its standard error, which systemd connects to the
//! journal. `--version` says the version.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use atomos_journal::Priority;
use atomos_journal::notify::{Systemd, inherited};
use atomos_network_manager::engine::serve;
use atomos_network_manager::program::{Places, say};
use atomos_network_manager::snapshot::Store;

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if arguments.first().is_some_and(|word| word == "engine") {
        // An engine says what it says on its standard error, the stream
        // systemd connects to the journal, and never by journald's socket,
        // which its filter would not let it open or send on: its journal
        // made so before anything of the process says a word, and before
        // it confines itself (decision 0139).
        atomos_journal::before_confinement();
    }
    if let Some(status) = atomos_version::answered(&arguments, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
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
    match arguments.as_slice() {
        [] => reconciler(handed),
        [command] if command == "engine" => engine(handed),
        _ => {
            say(
                &mut atomos_journal::Process,
                Priority::Error,
                format!(
                    "it takes no argument but engine and --version, and was given {}",
                    arguments.join(" ")
                ),
            );
            ExitCode::from(2)
        }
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
        return ExitCode::from(2);
    };
    ExitCode::from(serve::serve(connection, &mut journal))
}

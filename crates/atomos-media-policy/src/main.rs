// SPDX-License-Identifier: Apache-2.0

//! `atomos-media-policy`: the sound session policy of the person at a
//! seat's screen.
//!
//! Started by the system's service manager in the person's session slice,
//! as the person, with the person's state home, it takes no word but
//! `--help` and `--version`, read by its tree
//! (`atomos_media_policy::command_line`). It tells the service manager it is ready once every card
//! there is hosted and its nodes are made, so that the session's programs,
//! started after it, find the sinks and sources when they first ask for
//! sound; it runs until what it waits on fails, and the service manager
//! starts it again.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::process::ExitCode;

use atomos_journal::Priority;
use atomos_journal::message::media_policy::{MEDIA_POLICY_ENDED, MEDIA_POLICY_NOT_STARTED};
use atomos_journal::notify::{Supervisor as _, Systemd};
use atomos_media_policy::command_line::COMMAND_LINE;
use atomos_media_policy::service::{Places, Policy, Start};

fn main() -> ExitCode {
    // Its words by its tree: `--help`, `--version` (decision 0068), and
    // any other refused in the journal at error, with the usage status.
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    if let ControlFlow::Break(status) = atomos_output::invoked_with_refusals(
        &COMMAND_LINE,
        &identity,
        &mut atomos_journal::command_line_refusals(&mut atomos_journal::Process, Priority::Error),
    ) {
        return ExitCode::from(status);
    }
    let mut policy = match started() {
        Ok(policy) => policy,
        Err(error) => {
            atomos_journal::say(
                Priority::Error,
                &MEDIA_POLICY_NOT_STARTED,
                atomos_error::said(&error),
            );
            return ExitCode::FAILURE;
        }
    };
    Systemd::of_the_process().tell("READY=1");
    let error = policy.run();
    atomos_journal::say(
        Priority::Error,
        &MEDIA_POLICY_ENDED,
        atomos_error::said(&error),
    );
    ExitCode::FAILURE
}

/// Why the policy could not start as its unit starts it.
#[derive(Debug, thiserror::Error)]
enum NotStarted {
    /// Its unit named no state home to keep the person's choices in.
    #[error(
        "its unit named no state home of the person's (XDG_STATE_HOME) to keep the person's \
         choices in"
    )]
    NoStateHome,
    /// Its unit named no runtime directory of the person's.
    #[error("its unit named no runtime directory of the person's (XDG_RUNTIME_DIR)")]
    NoRuntimeDirectory,
    /// The runtime directory its unit named could not be opened.
    #[error("the person's runtime directory")]
    RuntimeDirectory(#[source] std::io::Error),
    /// What the policy waits on could not be reached.
    #[error("what the policy waits on")]
    Policy(#[source] atomos_media_policy::service::Error),
}

/// The policy started as its unit starts it: or why it could not start.
fn started() -> Result<Policy, NotStarted> {
    // The person's choices are the person's, kept in the person's home: the
    // storage module makes `~/.local/state/atomos-media-policy` before the
    // session starts, and the unit binds the state home into the policy's
    // own place and names it (`PersonsOwn`'s home places).
    let state = std::env::var_os("XDG_STATE_HOME")
        .map(|home| PathBuf::from(home).join(env!("CARGO_BIN_NAME")))
        .ok_or(NotStarted::NoStateHome)?;
    let uid = atomos_syscall::process::getuid().as_raw();
    // The person's runtime directory, which holds the daemon's sockets, as
    // its unit binds it into the policy's own place and names it -- the
    // way of every part of the session (`PersonsOwn`'s runtime).
    let runtime = std::env::var_os("XDG_RUNTIME_DIR").ok_or(NotStarted::NoRuntimeDirectory)?;
    let runtime = std::fs::File::open(&runtime)
        .map(OwnedFd::from)
        .map_err(NotStarted::RuntimeDirectory)?;
    Policy::start(Start {
        uid,
        state,
        runtime,
        places: Places::machine(),
        announcements: None,
    })
    .map_err(NotStarted::Policy)
}

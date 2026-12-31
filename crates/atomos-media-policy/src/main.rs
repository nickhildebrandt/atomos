// SPDX-License-Identifier: Apache-2.0

//! `atomos-media-policy`: the sound session policy of the person at a
//! seat's screen.
//!
//! Started by the system's service manager in the person's session slice,
//! as the person, with the person's state home, it takes no argument but
//! `--version`. It tells the service manager it is ready once every card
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
    // Its words read by its tree: `--help` and `--version` answered, any
    // other word refused with the usage status (D-20261223-0659-4).
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    if let ControlFlow::Break(status) = atomos_output::invoked(&COMMAND_LINE, &identity) {
        return ExitCode::from(status);
    }
    let mut policy = match started() {
        Ok(policy) => policy,
        Err(why) => {
            atomos_journal::say(
                Priority::Error,
                &MEDIA_POLICY_NOT_STARTED,
                atomos_error::said(&why),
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

/// The policy started in the places its unit names; else why it could not
/// start.
fn started() -> Result<Policy, Error> {
    // The person's choices are the person's, kept in the person's home: the
    // storage module makes `~/.local/state/atomos-media-policy` before the
    // session starts, and the unit binds the state home into the policy's
    // own place and names it (`PersonsOwn`'s home places).
    let state = std::env::var_os("XDG_STATE_HOME")
        .map(|home| PathBuf::from(home).join(env!("CARGO_BIN_NAME")))
        .ok_or(Error::NoStateHome)?;
    let uid = atomos_syscall::process::getuid().as_raw();
    // The person's runtime directory, which holds the daemon's sockets, as
    // its unit binds it into the policy's own place and names it -- the
    // way of every part of the session (`PersonsOwn`'s runtime).
    let runtime = std::env::var_os("XDG_RUNTIME_DIR").ok_or(Error::NoRuntime)?;
    let runtime = std::fs::File::open(&runtime).map_err(Error::Runtime)?;
    Policy::start(Start {
        uid,
        state,
        runtime: OwnedFd::from(runtime),
        places: Places::machine(),
        announcements: None,
    })
    .map_err(Error::Policy)
}

/// Why the policy did not start.
#[derive(Debug, thiserror::Error)]
enum Error {
    /// Its unit named no state home.
    #[error(
        "its unit named no state home of the person's (XDG_STATE_HOME) to keep the person's \
         choices in"
    )]
    NoStateHome,
    /// Its unit named no runtime directory.
    #[error("its unit named no runtime directory of the person's (XDG_RUNTIME_DIR)")]
    NoRuntime,
    /// The person's runtime directory could not be opened.
    #[error("the person's runtime directory")]
    Runtime(#[source] std::io::Error),
    /// The policy itself could not start.
    #[error("the policy")]
    Policy(#[source] atomos_media_policy::service::Error),
}

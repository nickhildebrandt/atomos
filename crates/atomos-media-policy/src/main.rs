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

use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::process::ExitCode;

use atomos_journal::Priority;
use atomos_journal::message::media_policy::{MEDIA_POLICY_ENDED, MEDIA_POLICY_NOT_STARTED};
use atomos_journal::notify::{Supervisor as _, Systemd};
use atomos_media_policy::service::{Places, Policy, Start};

fn main() -> ExitCode {
    // Which atomos made it, its one argument `--version` (decision 0068).
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    if !words.is_empty() {
        atomos_journal::say(
            Priority::Error,
            &MEDIA_POLICY_NOT_STARTED,
            format_args!(
                "it takes no argument but --version, and was given {}",
                words.join(" ")
            ),
        );
        return ExitCode::from(2);
    }
    // The person's choices are the person's, kept in the person's home: the
    // storage module makes `~/.local/state/atomos-media-policy` before the
    // session starts, and the unit binds the state home into the policy's
    // own place and names it (`PersonsOwn`'s home places).
    let Some(state) = std::env::var_os("XDG_STATE_HOME")
        .map(|home| PathBuf::from(home).join(env!("CARGO_BIN_NAME")))
    else {
        atomos_journal::say(
            Priority::Error,
            &MEDIA_POLICY_NOT_STARTED,
            "its unit named no state home of the person's (XDG_STATE_HOME) to keep the person's choices in",
        );
        return ExitCode::FAILURE;
    };
    let uid = atomos_syscall::process::getuid().as_raw();
    // The person's runtime directory, which holds the daemon's sockets, as
    // its unit binds it into the policy's own place and names it -- the
    // way of every part of the session (`PersonsOwn`'s runtime).
    let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR") else {
        atomos_journal::say(
            Priority::Error,
            &MEDIA_POLICY_NOT_STARTED,
            "its unit named no runtime directory of the person's (XDG_RUNTIME_DIR)",
        );
        return ExitCode::FAILURE;
    };
    let runtime = match std::fs::File::open(&runtime) {
        Ok(runtime) => OwnedFd::from(runtime),
        Err(error) => {
            atomos_journal::say(
                Priority::Error,
                &MEDIA_POLICY_NOT_STARTED,
                format_args!(
                    "the person's runtime directory: {}",
                    atomos_error::said(&error)
                ),
            );
            return ExitCode::FAILURE;
        }
    };
    let mut policy = match Policy::start(Start {
        uid,
        state,
        runtime,
        places: Places::machine(),
        announcements: None,
    }) {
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

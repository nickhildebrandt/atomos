// SPDX-License-Identifier: Apache-2.0

//! `atomos-login`: the login daemon of the atomos Desktop (roadmap M22.16).
//!
//! Its command line ([`atomos_login::command_line`]), which answers
//! `--help` and `--version` too: `atomos-login serve --socket=PATH
//! --attempts=FILE --offline=FILE`, the daemon, which its unit starts, and
//! `atomos-login verify --socket=PATH`, the program `pam_exec` runs for
//! every other service that asks a person's password (decision 0270);
//! what each does is [`atomos_login::program`]'s.
//!
//! It runs as a service account of its own, a member of `shadow` so that
//! `pam_unix`'s helper, `unix_chkpwd`, which it starts for the account
//! asked, reads the passwords' hashes through the daemon's own group: no
//! root, no capability, and no set-group-ID bit, which no file of an image
//! carries (decision 0325) and `NoNewPrivileges` would void anyway.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::process::ExitCode;

use atomos_login::command_line::COMMAND_LINE;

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
    ExitCode::from(atomos_login::program::run(&invocation))
}

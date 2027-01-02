// SPDX-License-Identifier: Apache-2.0

//! `atomos-backup-endpoint`: the backup's endpoint, for a connection its
//! socket accepted, and the one client of it -- one program, which of the
//! two said by its command ([`atomos_backup_endpoint::program`]), its
//! command line read by its tree ([`atomos_backup_endpoint::command_line`]),
//! which answers `--help` and `--version` too.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;

use atomos_backup_endpoint::command_line::COMMAND_LINE;
use atomos_cryptography::tls::revocation::Checked;

fn main() -> std::process::ExitCode {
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
        ControlFlow::Break(status) => return std::process::ExitCode::from(status),
    };
    let credentials = atomos_secret::credential::directory();
    #[expect(
        clippy::disallowed_methods,
        reason = "what an endpoint gave, written whole for the program of the backup's that \
                  asked and reads it: a channel's own stream, no tool's output (the owner's grant, \
                  D-20261231-1909)"
    )]
    let mut given = std::io::BufWriter::with_capacity(1 << 16, std::io::stdout().lock());
    // The machine's revocation source, made once for the process: every
    // peer's key -- a client's issuer the endpoint admits, the key an
    // endpoint asked answers with -- is judged by it (decision 0415).
    let checked = atomos_revocation::machine::Machine::open().map(|source| Checked::By(source));
    std::process::ExitCode::from(atomos_backup_endpoint::program::run(
        &invocation,
        (std::path::Path::new("/"), credentials.as_deref()),
        checked,
        atomos_backup_endpoint_interface::PORT,
        &mut given,
    ))
}

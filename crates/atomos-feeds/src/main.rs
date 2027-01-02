// SPDX-License-Identifier: Apache-2.0

//! `atomos-feeds`: the fetcher of the lists a machine goes by (decisions
//! 0089 and 0092), which its timer starts as `atomos-feeds fetch`, and the
//! firewall's loader, `atomos-feeds load` and `atomos-feeds settle` -- its
//! work said by its command ([`atomos_feeds::command_line`],
//! [`atomos_feeds::program`]). It answers `--help` and `--version`.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::process::ExitCode;

use atomos_feeds::command_line::COMMAND_LINE;
use atomos_journal::notify::{Systemd, last_words};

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
    #[expect(
        clippy::disallowed_methods,
        reason = "`atomos-feeds metrics` answers the connection systemd accepted at the sets' socket, handed as its standard input and output (decision 0324), never a person"
    )]
    let connection: (&mut dyn std::io::BufRead, &mut dyn std::io::Write) =
        (&mut std::io::stdin().lock(), &mut std::io::stdout().lock());
    // Its whole work is its last words, as it ends right after: each line
    // goes by its stream, which keeps its unit (decision 0256 §1); its
    // journal alone hears the stop, which no service manager waits for.
    let status = last_words(&mut Systemd::default(), || {
        // The machine's revocation source, made once and renewed on a
        // thread of its own: each run is one pass, with no loop of its own
        // to take the lists' events.
        let checked =
            match atomos_revocation_reader::machine::Machine::open(atomos_revocation::journaled) {
                Ok(machine) => atomos_cryptography::tls::revocation::Checked::By(machine),
                Err(unopened) => {
                    atomos_feeds::program::say(
                        &mut atomos_journal::Process,
                        atomos_journal::Priority::Error,
                        atomos_error::said(&unopened),
                    );
                    return 1;
                }
            };
        atomos_feeds::program::run(
            &invocation,
            &atomos_feeds::program::Context::of_the_machine(checked),
            connection,
            &mut atomos_journal::Process,
        )
    });
    ExitCode::from(status)
}

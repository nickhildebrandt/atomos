// SPDX-License-Identifier: Apache-2.0

//! `atomos-feeds`: the fetcher of the lists a machine goes by (decisions
//! 0089 and 0092), which its timer starts as `atomos-feeds fetch`, and the
//! firewall's loader, `atomos-feeds load` and `atomos-feeds settle`
//! ([`atomos_feeds::program`]).

#![forbid(unsafe_code)]

use atomos_journal::notify::{Systemd, last_words};

fn main() -> std::process::ExitCode {
    // Which atomos made it, its one argument `--version` (decision 0068).
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return std::process::ExitCode::from(status);
    }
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
        atomos_feeds::program::run(
            std::env::args_os(),
            &atomos_feeds::program::Context::of_the_machine(),
            connection,
            &mut atomos_journal::Process,
        )
    });
    std::process::ExitCode::from(status)
}

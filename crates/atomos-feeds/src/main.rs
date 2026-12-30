// SPDX-License-Identifier: Apache-2.0

//! `atomos-feeds`: the fetcher of the lists a machine goes by (decisions
//! 0089 and 0092), which its timer starts as `atomos-feeds fetch`, and the
//! firewall's loader, `atomos-feeds load` and `atomos-feeds settle`
//! ([`atomos_feeds::program`]).

#![forbid(unsafe_code)]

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
    // The machine's revocation source, made once and renewed on a thread
    // of its own: each run is one pass, with no loop of its own to take
    // the lists' events.
    let checked = match atomos_revocation::machine::Machine::open() {
        Ok(machine) => atomos_cryptography::tls::revocation::Checked::By(machine),
        Err(unopened) => {
            atomos_feeds::program::say(
                &mut atomos_journal::Process,
                atomos_journal::Priority::Error,
                atomos_error::said(&unopened),
            );
            return std::process::ExitCode::from(1);
        }
    };
    std::process::ExitCode::from(atomos_feeds::program::run(
        std::env::args_os(),
        &atomos_feeds::program::Context::of_the_machine(checked),
        connection,
        &mut atomos_journal::Process,
    ))
}

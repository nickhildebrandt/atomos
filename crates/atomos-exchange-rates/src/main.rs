// SPDX-License-Identifier: Apache-2.0

//! `atomos-exchange-rates`, the exchange rates of a desktop machine
//! (decision 0369): `fetch`, the run its timer starts, which asks the ECB
//! where the rates held are not the newest
//! ([`atomos_exchange_rates::program::fetch`]); `answer`, the run its
//! socket starts for each connection, the connection its standard input
//! ([`atomos_exchange_rates::program::answer`]). Both keep the rates in
//! the cache directory systemd names, and say what they did to the
//! journal.

#![forbid(unsafe_code)]

use std::os::fd::AsFd as _;
use std::path::PathBuf;
use std::process::ExitCode;

use atomos_cryptography::tls::revocation::Checked;
use atomos_exchange_rates::fetch::Fetcher;
use atomos_exchange_rates::program;
use atomos_journal::Priority;
use atomos_journal::message::exchange_rates::EXCHANGE_RATES_STARTED_WRONGLY;
use atomos_journal::notify::{Systemd, last_words};
use atomos_revocation_reader::machine::Machine;

/// What the program is asked, where it is asked anything else.
const USAGE: &str = "usage: atomos-exchange-rates fetch | answer (its units run it: the timer \
                     fetch, the socket answer with a connection on standard input)";

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&arguments, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    let mut journal = atomos_journal::Process;
    let cache = std::env::var_os("CACHE_DIRECTORY").map(PathBuf::from);
    // Its whole work is its last words, as it ends right after: each line
    // goes by its stream, which keeps its unit (decision 0256 §1); its
    // journal alone hears the stop, which no service manager waits for.
    let status = last_words(&mut Systemd::default(), || match arguments.as_slice() {
        // The machine's revocation source made once, for the one run that
        // asks over TLS: its own thread renews it while the run lasts.
        [run] if run == "fetch" => match Machine::open(atomos_revocation::journaled) {
            Ok(machine) => program::fetch(
                cache,
                &Fetcher::ecb(Checked::By(machine)),
                jiff::Timestamp::now(),
                &mut journal,
            ),
            Err(unopened) => {
                atomos_exchange_rates::journal::not_fetched(
                    &mut journal,
                    Priority::Error,
                    format!("{}; the rates held stay", atomos_error::said(&unopened)),
                );
                1
            }
        },
        [run] if run == "answer" => program::answer(
            cache,
            std::io::stdin().as_fd().try_clone_to_owned(),
            &jiff::Timestamp::now,
            &mut journal,
        ),
        _ => {
            atomos_journal::say(Priority::Error, &EXCHANGE_RATES_STARTED_WRONGLY, USAGE);
            2
        }
    });
    ExitCode::from(status)
}

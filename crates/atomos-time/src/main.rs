// SPDX-License-Identifier: Apache-2.0

//! `atomos-time`: the time service (decision 0207), its role named by its
//! first argument, as each of its units runs it ([`atomos_time::program`]).

#![forbid(unsafe_code)]

use std::num::NonZeroU32;
use std::os::fd::AsFd as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use atomos_cryptography::tls::NtsClient;
use atomos_cryptography::tls::revocation::Checked;
use atomos_journal::Priority;
use atomos_journal::message::time::TIME_SERVICE_NOT_STARTED;
use atomos_revocation::machine::Machine;
use atomos_time::hypervisor::{self, Device};
use atomos_time::kernel::Clock;
use atomos_time::program::{self, Context, Directory, Keeper, Retained};
use atomos_time::serve::Journal;
use atomos_time::vouched::InTheTpm;

/// How it is called.
const USAGE: &str = "usage: atomos-time synchronise | steer | wait SECONDS | status | trusted \
                     | vouched [forget] | check [FILE] | serve [RECORD] \
                     | retain-journal DAYS steered|unsettable [-]DIRECTORY...";

/// Where the machine's ID is, which journald names the directory of this
/// machine's journal by, in each of its directories.
const MACHINE_ID: &str = "/etc/machine-id";

#[expect(
    clippy::disallowed_methods,
    reason = "a program inside an image answers the unit that runs it on its standard output -- `status` its record -- never a person (CONTRIBUTING.md §6b)"
)]
fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    let context = Context::of_the_machine();
    let journal = &mut atomos_journal::Process;
    match words
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["check"] => program::check(&context.configuration, &context.suffixes, journal),
        ["check", file] => program::check(Path::new(file), &context.suffixes, journal),
        ["status"] => program::status(&context, &mut std::io::stdout(), journal),
        [program::TRUSTED] => program::trusted(
            &context,
            atomos_time::trust::read(),
            &mut std::io::stdout(),
            journal,
        ),
        ["wait", seconds] => match seconds.parse() {
            Ok(seconds) => program::wait_on_the_machine(Duration::from_secs(seconds), journal),
            Err(_) => usage(),
        },
        // systemd's socket, handed as the standard input; the TPM's record
        // of the time the machine vouches for, through the kernel's
        // resource manager.
        ["steer"] => program::steer_handed(
            &context,
            std::io::stdin().as_fd().try_clone_to_owned(),
            (
                Clock,
                Box::new(InTheTpm(atomos_cryptography::tpm::Device::Kernel)),
            ),
            journal,
        ),
        [program::VOUCHED, words @ ..] => match program::forgetting(words) {
            Some(forget) => program::vouched(
                &mut InTheTpm(atomos_cryptography::tpm::Device::Kernel),
                forget,
                &mut std::io::stdout(),
                journal,
            ),
            None => usage(),
        },
        [program::RETAIN_JOURNAL, days, keeper, directories @ ..] if !directories.is_empty() => {
            // A day at least: none would remove every file of the journal.
            match (days.parse::<NonZeroU32>(), Keeper::named(keeper)) {
                (Ok(days), Some(keeper)) => program::retain_journal(
                    &Retained {
                        days: days.get(),
                        keeper,
                        directories: directories
                            .iter()
                            .map(|word| Directory::named(word))
                            .collect(),
                        machine: PathBuf::from(MACHINE_ID),
                        accounts: PathBuf::from(atomos_accounts::Database::Passwd.path()),
                    },
                    &mut Clock,
                    journal,
                ),
                _ => usage(),
            }
        }
        // Until systemd's word to stop, SIGTERM, read from a signalfd -- its
        // mask set first, before any thread is started -- so that the clock's
        // time is saved as it stops; the kernel's routes heard from before
        // the first key exchange, so that none made after it is missed.
        // The machine's revocation source made once, renewed in the loop
        // that waits on the servers' sockets: no thread of its own.
        ["synchronise"] => {
            let stop = atomos_time::synchronise::stop_signal();
            let routes = atomos_time::synchronise::routes::announcements();
            let (client, renewal) = match Machine::open_in_loop() {
                Ok((machine, renewal)) => (NtsClient::machine(Checked::By(machine)), Some(renewal)),
                Err(unopened) => {
                    atomos_journal::say(
                        Priority::Error,
                        &TIME_SERVICE_NOT_STARTED,
                        atomos_error::said(&unopened),
                    );
                    return ExitCode::FAILURE;
                }
            };
            atomos_time::synchronise::synchronise(
                &context,
                (client, renewal, stop, routes),
                &mut Device::at(Path::new(hypervisor::DEVICE), Path::new(hypervisor::CLOCKS)),
                journal,
            )
        }
        ["serve"] => serve(Path::new(atomos_time_record::FILE)),
        ["serve", record] => serve(Path::new(record)),
        _ => usage(),
    }
}

/// `atomos-time serve`, answering with the time the record at `record`
/// says: systemd's sockets taken first, before the program opens any
/// descriptor of its own, and its credentials' directory read.
fn serve(record: &Path) -> ExitCode {
    let handed = atomos_time::serve::handed();
    let credentials = atomos_secret::credential::directory();
    let journal = Arc::new(Journal::new(Box::new(atomos_journal::Process)));
    atomos_time::serve::run(
        handed,
        credentials.as_deref(),
        record,
        &journal,
        Machine::open,
    )
}

/// The usage, said, and the exit code of a call that is not one.
#[expect(
    clippy::print_stderr,
    reason = "the usage goes to standard error, which the unit that runs the program reads (CONTRIBUTING.md §6b)"
)]
fn usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}

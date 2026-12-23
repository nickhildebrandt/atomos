// SPDX-License-Identifier: Apache-2.0

//! `atomos-time`: the time service (decision 0207), its role named by its
//! first argument, as each of its units runs it ([`atomos_time::program`]).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::num::NonZeroU32;
use std::os::fd::AsFd as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atomos_time::hypervisor::{self, Device};
use atomos_time::kernel::{self, Clock};
use atomos_time::program::{self, Context, Directory, Keeper, Retained};

/// How it is called.
const USAGE: &str = "usage: atomos-time synchronise | steer | wait SECONDS | status | check [FILE] \
                     | retain-journal DAYS steered|served|unsettable [-]DIRECTORY...";

/// Where the machine's ID is, which journald names the directory of this
/// machine's journal by, in each of its directories.
const MACHINE_ID: &str = "/etc/machine-id";

fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    if atomos_version::asked(&words) {
        println!("{}", atomos_version::Identity::of(env!("CARGO_BIN_NAME")));
        return ExitCode::SUCCESS;
    }
    let context = Context::of_the_machine();
    let journal = &mut std::io::stderr();
    match words
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["check"] => program::check(&context.configuration, &context.suffixes, journal),
        ["check", file] => program::check(Path::new(file), &context.suffixes, journal),
        ["status"] => program::status(&context, &mut std::io::stdout(), journal),
        ["wait", seconds] => match seconds.parse() {
            Ok(seconds) => program::wait(
                Duration::from_secs(seconds),
                &mut kernel::synchronisation,
                journal,
            ),
            Err(_) => usage(),
        },
        // systemd's socket, handed as the standard input.
        ["steer"] => program::steer_handed(
            &context,
            std::io::stdin().as_fd().try_clone_to_owned(),
            Clock,
            journal,
        ),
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
                    },
                    &mut kernel::synchronisation,
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_or(0, |since| {
                            u64::try_from(since.as_micros()).unwrap_or(u64::MAX)
                        }),
                    journal,
                ),
                _ => usage(),
            }
        }
        ["synchronise"] => atomos_time::synchronise::synchronise(
            &context,
            atomos_cryptography::tls::NtsClient::machine(),
            &mut Device::at(Path::new(hypervisor::DEVICE)),
            journal,
            &mut || true,
        ),
        _ => usage(),
    }
}

/// The usage, said, and the exit code of a call that is not one.
fn usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}

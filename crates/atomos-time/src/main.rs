// SPDX-License-Identifier: Apache-2.0

//! `atomos-time`: the time service (decision 0207), its role named by its
//! first argument, as each of its units runs it ([`atomos_time::program`]).

#![forbid(unsafe_code)]

use std::io::Write;
use std::num::NonZeroU32;
use std::os::fd::AsFd as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use atomos_time::hypervisor::{self, Device};
use atomos_time::kernel::Clock;
use atomos_time::program::{self, Context, Directory, Keeper, Retained};
use atomos_time::serve::Journal;

/// How it is called.
const USAGE: &str = "usage: atomos-time synchronise | steer | wait [SECONDS] | status | trusted \
                     | check [FILE] | serve [INTERFACE] \
                     | retain-journal DAYS steered|unsettable [-]DIRECTORY...";

/// Where the machine's ID is, which journald names the directory of this
/// machine's journal by, in each of its directories.
const MACHINE_ID: &str = "/etc/machine-id";

#[expect(
    clippy::disallowed_methods,
    reason = "a program inside an image answers the unit that runs it on its standard streams -- its journal lines -- never a person (CONTRIBUTING.md §6b)"
)]
fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    run(&words, &Context::of_the_machine(), &mut std::io::stderr())
}

/// The role `words` name, played at `context`'s places -- the machine's,
/// as [`main`] names them -- its journal lines said to `journal`.
#[expect(
    clippy::disallowed_methods,
    reason = "a program inside an image answers the unit that runs it on its standard streams -- its status, and the sockets systemd hands it as its standard input -- never a person (CONTRIBUTING.md §6b)"
)]
fn run(words: &[&str], context: &Context, journal: &mut dyn Write) -> ExitCode {
    match words {
        ["check"] => program::check(&context.configuration, &context.suffixes, journal),
        ["check", file] => program::check(Path::new(file), &context.suffixes, journal),
        ["status"] => program::status(&context.interface, &mut std::io::stdout(), journal),
        [program::TRUSTED] => program::trusted(
            &context.interface,
            atomos_time::trust::read,
            &mut std::io::stdout(),
            journal,
        ),
        // With no bound: what `atomos-time-synchronised.target` is reached by.
        ["wait"] => atomos_time::waiting::until_synchronised(&context.interface, journal),
        ["wait", seconds] => match seconds.parse() {
            Ok(seconds) => atomos_time::waiting::wait(
                &context.interface,
                Duration::from_secs(seconds),
                journal,
            ),
            Err(_) => usage(),
        },
        // systemd's socket, handed as the standard input.
        ["steer"] => program::steer_handed(
            context,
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
                    &mut Clock,
                    journal,
                ),
                _ => usage(),
            }
        }
        // Until systemd's word to stop, SIGTERM, read from a signalfd -- its
        // mask set first, before any thread is started -- so that the clock's
        // time is saved as it stops; the kernel's routes heard from before
        // the first key exchange, so that none made after it is missed; its
        // interface served on the socket systemd hands it as its standard
        // input (`StandardInput=socket`).
        ["synchronise"] => {
            let stop = atomos_time::synchronise::stop_signal();
            let routes = atomos_time::synchronise::routes::announcements();
            atomos_time::synchronise::synchronise(
                context,
                (
                    atomos_cryptography::tls::NtsClient::machine(),
                    stop,
                    routes,
                    std::io::stdin().as_fd().try_clone_to_owned(),
                ),
                &mut Device::at(Path::new(hypervisor::DEVICE), Path::new(hypervisor::CLOCKS)),
                journal,
            )
        }
        ["serve"] => serve(&context.interface),
        ["serve", interface] => serve(Path::new(interface)),
        _ => usage(),
    }
}

/// `atomos-time serve`, answering with the time the time service at
/// `interface` says: systemd's sockets taken first, before the program
/// opens any descriptor of its own, and its credentials' directory read.
#[expect(
    clippy::disallowed_methods,
    reason = "the server's journal lines go to standard error, which its unit reads: the one place it speaks (CONTRIBUTING.md §6b, §5d rule 27)"
)]
fn serve(interface: &Path) -> ExitCode {
    let handed = atomos_time::serve::handed();
    let credentials = atomos_secret::credential::directory();
    let journal = Arc::new(Journal::new(Box::new(std::io::stderr())));
    atomos_time::serve::run(handed, credentials.as_deref(), interface, &journal)
}

/// The usage, said, and the exit code of a call that is not one.
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "the usage goes to standard error, which the unit that runs the program reads (CONTRIBUTING.md §6b)"
)]
fn usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::UnixListener;
    use std::process::ExitCode;

    use atomos_time::program::Context;
    use atomos_time_interface::{INTERFACE, Standing, Synchronisation};

    use super::run;

    /// Requirement: `atomos-time wait`, with no bound -- what reaches
    /// `atomos-time-synchronised.target` -- asks the time service at the
    /// place it is given, the machine's as `main` names it, and ends well
    /// once the service says the clock is synchronised. Technique: a
    /// service of the test's own, at a socket of its own, answering the
    /// watch once. Oracle: the exit status and the journal's line.
    #[test]
    fn the_wait_with_no_bound_asks_the_socket_it_is_given() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut context = Context::of_the_machine();
        context.interface = directory.path().join(INTERFACE);
        let listener = UnixListener::bind(&context.interface).expect("bound");
        let (ended, journal) = std::thread::scope(|scope| {
            let waiter = scope.spawn(|| {
                let mut journal = Vec::new();
                (run(&["wait"], &context, &mut journal), journal)
            });
            let (mut stream, _) = listener.accept().expect("asked");
            let mut byte = [0_u8; 1];
            loop {
                stream.read_exact(&mut byte).expect("a call");
                if byte[0] == 0 {
                    break;
                }
            }
            let said = Synchronisation {
                standing: Standing::Synchronised,
                ..Synchronisation::default()
            };
            let mut reply = said.reply(true).json();
            reply.push(0);
            stream.write_all(&reply).expect("answered");
            waiter.join().expect("waited")
        });
        assert_eq!(ended, ExitCode::SUCCESS);
        let journal = String::from_utf8(journal).expect("text");
        assert!(journal.contains("the clock is synchronised"), "{journal}");
    }
}

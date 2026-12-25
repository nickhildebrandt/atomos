// SPDX-License-Identifier: Apache-2.0

//! `atomos-time wait SECONDS`: until the time service says the clock is
//! synchronised -- what `time-sync.target` is reached by, in place of
//! `chronyc waitsync` -- asked over its interface
//! ([`atomos_time_interface`], the owner's D-20261224-1329-4: the clock's
//! state through an interface of the time service, never a file). And
//! `atomos-time wait`, with no bound: until the clock is synchronised,
//! however late -- what `atomos-time-synchronised.target` is reached by,
//! once it has ended well ([`until_synchronised`]).
//!
//! The waiter watches (`Watch`) and is told the synchronisation at once and
//! again at each change, by the process that keeps the clock; it reads no
//! file and wakes on no timer of its own. The service's word is the kernel's
//! and more: synchronised is the quorum met *and* the kernel saying so --
//! `STA_UNSYNC` clear, a maximum error of a second at most, the standard
//! signal `timedatectl` and `systemd-time-wait-sync` read
//! ([`atomos_syscall::time::synchronised`]) -- so that no waiter is
//! released by a clock its sources no longer agree on. Where the service
//! says nothing this machine reaches can set the clock (`unsettable`), the
//! bounded waiter ends at once, as after its time; the one with no bound
//! waits on, as a hypervisor's clock read later withdraws the word.
//!
//! A waiter started before the time service is answered once it has
//! started: systemd listens on its socket from the boot's start and starts
//! it at the first connection (socket activation), so the waiter waits on
//! the socket, and on nothing else; one started again under it watches
//! again, on a new connection.

use std::io::Write;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use atomos_error::said;
use atomos_journal::Priority;
use atomos_time_interface::Synchronisation;
use atomos_time_interface::client::{self, Presence, Waited};

use crate::program::{ANSWERED_WITHIN, say};

/// The exit status of an `atomos-time wait` whose time ran out with the
/// clock not yet synchronised, or that the service told nothing can set
/// it: its own, apart from 1 -- the time service would not say how the
/// clock stands, a failure -- and 2, the usage, so that the waiter's unit
/// counts this one alone as no failure of its own
/// (`SuccessExitStatus=3`).
pub const NOT_YET: u8 = 3;

/// `atomos-time wait SECONDS`: the time service at `interface` watched
/// until it says the clock is synchronised -- exit 0 -- or that nothing can
/// set it, or `within` is up -- [`NOT_YET`] -- each said to `journal`; the
/// first answer waited for [`ANSWERED_WITHIN`] at least. A service that
/// cannot be reached, or ends the connection before it answers, is a
/// failure: 1.
pub fn wait(interface: &Path, within: Duration, journal: &mut dyn Write) -> ExitCode {
    match client::wait(interface, within, ANSWERED_WITHIN) {
        Ok(Waited::Synchronised(synchronisation)) => synchronised(&synchronisation, journal),
        Ok(Waited::Unsettable { reason }) => {
            say(
                journal,
                Priority::Warning,
                format_args!(
                    "the clock is not synchronised, and nothing this machine reaches can set it: \
                     {reason}"
                ),
            );
            ExitCode::from(NOT_YET)
        }
        Ok(Waited::NotYet(_)) => {
            say(
                journal,
                Priority::Warning,
                format_args!(
                    "the clock is not synchronised after {} s: no source met the quorum yet \
                     (`atomos-time status` says what the service has heard)",
                    within.as_secs()
                ),
            );
            ExitCode::from(NOT_YET)
        }
        Err(error) => unanswered(interface, &error, journal),
    }
}

/// `atomos-time wait`, with no bound: the time service at `interface`
/// watched until it says the clock is synchronised, however late -- exit
/// 0, said to `journal` -- and through every other word it says meanwhile,
/// unsettable among them. Its one good end: the unit that runs it reaches
/// `atomos-time-synchronised.target` by it (`OnSuccess=`), and by nothing
/// else. Its question waits on the socket for as long as the service's
/// start takes, which socket activation may hold behind the network. A
/// socket away -- not there, or its unit stopped -- is waited for, never
/// ended on: said once as it goes, and once as it is back
/// ([`client::Presence`]), so that the journal holds two lines for the
/// whole of it and systemd starts nothing again. A service that cannot be
/// reached otherwise, or ends the connection before it answers, is a
/// failure: 1, which its unit answers by starting it again.
pub fn until_synchronised(interface: &Path, journal: &mut dyn Write) -> ExitCode {
    let waited =
        client::synchronised(
            interface,
            ANSWERED_WITHIN,
            &mut |presence: &Presence| match presence {
                Presence::Away(why) => say(
                    journal,
                    Priority::Warning,
                    format_args!(
                        "the time service at {} is away, and is waited for: {}",
                        interface.display(),
                        said(why)
                    ),
                ),
                Presence::Back => say(
                    journal,
                    Priority::Info,
                    format_args!("the time service at {} is back", interface.display()),
                ),
            },
        );
    match waited {
        Ok(synchronisation) => synchronised(&synchronisation, journal),
        Err(error) => unanswered(interface, &error, journal),
    }
}

/// A wait's good end, said to `journal`: the clock synchronised, as
/// `synchronisation` says how exactly.
fn synchronised(synchronisation: &Synchronisation, journal: &mut dyn Write) -> ExitCode {
    say(
        journal,
        Priority::Info,
        format_args!("the clock is synchronised{}", exactness(synchronisation)),
    );
    ExitCode::SUCCESS
}

/// A wait's failure, said to `journal`: the time service at `interface`
/// said nothing of the clock, for `error`.
fn unanswered(interface: &Path, error: &client::Error, journal: &mut dyn Write) -> ExitCode {
    say(
        journal,
        Priority::Error,
        format_args!(
            "the time service at {} would not say how the clock stands: {}",
            interface.display(),
            said(error)
        ),
    );
    ExitCode::FAILURE
}

/// How exact a synchronised clock is, as the service said it: within its
/// uncertainty, where it said one.
fn exactness(synchronisation: &Synchronisation) -> String {
    synchronisation
        .uncertainty
        .map_or_else(String::new, |uncertainty| {
            format!(", within {} microseconds", uncertainty / 1000)
        })
}

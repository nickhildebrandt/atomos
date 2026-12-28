// SPDX-License-Identifier: Apache-2.0

//! The program's two runs, as its units start them -- [`fetch`] by the
//! timer, [`answer`] for each connection on the socket -- and what each
//! says to the journal: the program's lines, each said whole through
//! [`say`] (§5d rule 27). Nothing said names a caller, and nothing is said
//! for each request: a state is said as it changes -- the fetcher's runs,
//! a document held that does not read as the fetcher finds it -- and the
//! answerer says at Error only what fails it, at Debug what a caller
//! meets.

use std::fmt;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

use atomos_error::said;
use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::field::{Field, Technical};
use atomos_journal::{Priority, debug_to};
use jiff::Timestamp;

use crate::answering::{self, PATIENCE};
use crate::cache::Cache;
use crate::fetch::Fetcher;
use crate::renewal::{self, Renewed};

/// The socket unit: systemd listens at [`crate::interface::SOCKET`],
/// every person's apps may connect, and each connection is given an
/// answerer of its own.
pub const SOCKET_UNIT: &str = include_str!("../data/atomos-exchange-rates.socket");

/// The answerer's unit, a template whose instance is a connection: a user
/// of the moment, the cache directory read, no network.
pub const ANSWER_UNIT: &str = include_str!("../data/atomos-exchange-rates@.service");

/// The fetcher's unit: the same user of the moment, the cache directory
/// written, the network, no caller.
pub const FETCH_UNIT: &str = include_str!("../data/atomos-exchange-rates-fetch.service");

/// The timer that starts the fetcher on working days and at boot.
pub const TIMER_UNIT: &str = include_str!("../data/atomos-exchange-rates-fetch.timer");

/// The day of the rates a debug line names.
const DATE: FieldName = FieldName::new("ATOMOS_RATES_DATE");

/// Why a caller was answered as it was, or its connection ended.
const WHY: FieldName = FieldName::new("ATOMOS_CAUSE");

/// The program's journal line of `priority`, said from the line that calls
/// it: `<6>atomos-exchange-rates: ...` where it is written as text.
#[track_caller]
pub fn say(journal: &mut dyn atomos_journal::Journal, priority: Priority, text: impl fmt::Display) {
    let message = format!("atomos-exchange-rates: {text}");
    journal.record(&Entry::new(priority, &message));
}

/// The fetcher's run at `now`, its rates held in `cache` (systemd's
/// `CACHE_DIRECTORY`), asked of `fetcher`: the exit status, 1 where it
/// has no cache or could not keep what it fetched.
#[must_use]
pub fn fetch(
    cache: Option<PathBuf>,
    fetcher: &Fetcher,
    now: Timestamp,
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    let Some(cache) = cache else {
        say(
            journal,
            Priority::Error,
            "it keeps the rates in the cache directory systemd names, and systemd named none \
             (CACHE_DIRECTORY)",
        );
        return 1;
    };
    let cache = Cache::new(cache);
    let mut unreadable = Vec::new();
    let renewed = renewal::renew(&cache, fetcher, now, &mut |error| {
        unreadable.push(said(error));
    });
    for why in unreadable {
        say(
            journal,
            Priority::Warning,
            format!("{why}; the ECB's are fetched in their place"),
        );
    }
    match renewed {
        Ok(Renewed::Newest(date)) => {
            debug_to(
                journal,
                "atomos-exchange-rates: the rates held are the newest published; the ECB was not \
                 asked",
                || vec![Field::new(DATE, &Technical(&date.to_string()))],
            );
        }
        Ok(Renewed::Kept { date, newest }) => {
            say(
                journal,
                Priority::Info,
                format!("the ECB's rates of {date} are kept"),
            );
            if date < newest {
                say(
                    journal,
                    Priority::Info,
                    format!("the ECB has not published the rates of {newest} yet"),
                );
            }
        }
        Ok(Renewed::Unpublished { answered, newest }) => {
            say(
                journal,
                Priority::Info,
                format!(
                    "the ECB's newest rates are of {answered}, as held; it has not published \
                     those of {newest} yet"
                ),
            );
        }
        Ok(Renewed::Ahead { answered, today }) => {
            say(
                journal,
                Priority::Warning,
                format!(
                    "the ECB's document is of {answered}, after {today}, the day in Frankfurt by \
                     the machine's clock; the rates held stay"
                ),
            );
        }
        Ok(Renewed::Unfetched(error)) => {
            say(
                journal,
                Priority::Warning,
                format!("{}; the rates held stay", said(&error)),
            );
        }
        Ok(Renewed::Malformed(error)) => {
            say(
                journal,
                Priority::Warning,
                format!("{}; the rates held stay", said(&error)),
            );
        }
        Err(error) => {
            say(journal, Priority::Error, said(&error));
            return 1;
        }
    }
    0
}

/// The answerer's run for `connection` (systemd's standard input, as it
/// could be taken), from the rates held in `cache`, by the clock `now`
/// reads: the exit status, 1 where it has no cache or connection, and
/// where the connection could not be waited on -- the service's own
/// faults. A caller's fault ends its connection with status 0.
#[must_use]
pub fn answer(
    cache: Option<PathBuf>,
    connection: Result<OwnedFd, std::io::Error>,
    now: &dyn Fn() -> Timestamp,
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    let Some(cache) = cache else {
        say(
            journal,
            Priority::Error,
            "it reads the rates in the cache directory systemd names, and systemd named none \
             (CACHE_DIRECTORY)",
        );
        return 1;
    };
    let stream = match connection {
        Ok(connection) => UnixStream::from(connection),
        Err(error) => {
            say(
                journal,
                Priority::Error,
                format!(
                    "standard input, the connection, could not be taken: {}",
                    said(&error)
                ),
            );
            return 1;
        }
    };
    let mut unreadable = Vec::new();
    let answered = answering::answer(stream, &Cache::new(cache), now, PATIENCE, &mut |error| {
        unreadable.push(said(error));
    });
    // The state the fetcher says as it finds it: here, a caller's answer,
    // said at Debug, which the unit keeps out of the journal.
    for why in unreadable {
        debug_to(
            journal,
            "atomos-exchange-rates: a caller was answered that no rates are held",
            || vec![Field::new(WHY, &Technical(&why))],
        );
    }
    match answered {
        Ok(()) => 0,
        Err(error) => reported(journal, &error),
    }
}

/// A connection that ended with `error`, said as [`ended`] judges it, and
/// the run's exit status: 0 for its caller's fault, 1 for the service's.
fn reported(journal: &mut dyn atomos_journal::Journal, error: &answering::Error) -> u8 {
    match ended(error) {
        Ended::ByItsCaller => {
            debug_to(
                journal,
                "atomos-exchange-rates: a caller's connection was ended",
                || vec![Field::new(WHY, &Technical(&said(error)))],
            );
            0
        }
        Ended::ByTheService => {
            say(journal, Priority::Error, said(error));
            1
        }
    }
}

/// Whose fault ended a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ended {
    /// The caller's: said at debug, and the run ends well.
    ByItsCaller,
    /// The service's own: said at error, and the run fails.
    ByTheService,
}

/// Whose fault ended a connection with `error`. A caller's fault is said
/// at debug, which the unit's `LogLevelMax=notice` keeps out of the
/// journal with the instance's name, and the run ends well, so that
/// systemd says nothing of a failed instance either; a wait that failed is
/// the service's own fault.
fn ended(error: &answering::Error) -> Ended {
    match error {
        answering::Error::Varlink(_) => Ended::ByItsCaller,
        answering::Error::Waited(_) => Ended::ByTheService,
    }
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::Errno;
    use atomos_varlink::connection;

    use super::{Ended, ended, reported};
    use crate::answering::Error;

    /// Verifies: REQ-RATES-13. Technique: decision table, each way a
    /// connection ends otherwise than by its caller. Oracle: specification,
    /// decision 0369: a caller's fault at Debug with status 0, the
    /// service's own at Error with status 1.
    #[test]
    fn a_caller_s_fault_is_said_at_debug_and_the_service_s_at_error() {
        assert_eq!(
            ended(&Error::Varlink(connection::Error::Ended)),
            Ended::ByItsCaller
        );
        assert_eq!(ended(&Error::Waited(Errno::NOMEM)), Ended::ByTheService);
        // Said so: the service's at error, the run failed; the caller's at
        // debug alone, the run ended well.
        for (error, status, said) in [
            (Error::Waited(Errno::NOMEM), 1, "<3>atomos-exchange-rates: "),
            (
                Error::Varlink(connection::Error::Ended),
                0,
                "<7>atomos-exchange-rates: a caller's connection was ended\n",
            ),
        ] {
            let mut journal = atomos_journal::Detailed {
                journal: Vec::new(),
                detail: atomos_journal::detail::Detail::Debug,
            };
            assert_eq!(reported(&mut journal, &error), status);
            let text = String::from_utf8_lossy(&journal.journal).into_owned();
            assert!(text.starts_with(said), "{text}");
        }
    }
}

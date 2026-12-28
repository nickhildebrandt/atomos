// SPDX-License-Identifier: Apache-2.0

//! The program's two runs, as its units start them -- [`fetch`] by the
//! timer, [`answer`] for each connection on the socket -- and what each
//! says to the journal: the program's lines, each a message of the
//! journal's catalogue (`atomos_journal::message::exchange_rates`, §5d
//! rule 27). Nothing said names a caller, and nothing is said
//! for each request: a state is said as it changes -- the fetcher's runs,
//! a document held that does not read as the fetcher finds it -- and the
//! answerer says at Error only what fails it, at Debug what a caller
//! meets.

use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

use atomos_error::said;
use atomos_journal::entry::FieldName;
use atomos_journal::field::{Field, Technical};
use atomos_journal::message::exchange_rates::{
    EXCHANGE_RATES_AHEAD_OF_THE_CLOCK, EXCHANGE_RATES_CONNECTION_ENDED,
    EXCHANGE_RATES_CONNECTION_UNTAKEN, EXCHANGE_RATES_HELD_UNREADABLE, EXCHANGE_RATES_KEPT,
    EXCHANGE_RATES_NO_CACHE, EXCHANGE_RATES_NOT_FETCHED, EXCHANGE_RATES_NOT_KEPT,
    EXCHANGE_RATES_NOT_PUBLISHED,
};
use atomos_journal::{Journal, Priority, debug_to};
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

/// Why a caller was answered as it was.
const WHY: FieldName = FieldName::new("ATOMOS_CAUSE");

/// The fetcher's run at `now`, its rates held in `cache` (systemd's
/// `CACHE_DIRECTORY`), asked of `fetcher`: the exit status, 1 where it
/// has no cache or could not keep what it fetched.
#[must_use]
pub fn fetch(
    cache: Option<PathBuf>,
    fetcher: &Fetcher,
    now: Timestamp,
    journal: &mut dyn Journal,
) -> u8 {
    let Some(cache) = cache else {
        journal.say(
            Priority::Error,
            &EXCHANGE_RATES_NO_CACHE,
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
        journal.say(
            Priority::Warning,
            &EXCHANGE_RATES_HELD_UNREADABLE,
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
            journal.say(
                Priority::Info,
                &EXCHANGE_RATES_KEPT,
                format!("the ECB's rates of {date} are kept"),
            );
            if date < newest {
                journal.say(
                    Priority::Info,
                    &EXCHANGE_RATES_NOT_PUBLISHED,
                    format!("the ECB has not published the rates of {newest} yet"),
                );
            }
        }
        Ok(Renewed::Unpublished { answered, newest }) => {
            journal.say(
                Priority::Info,
                &EXCHANGE_RATES_NOT_PUBLISHED,
                format!(
                    "the ECB's newest rates are of {answered}, as held; it has not published \
                     those of {newest} yet"
                ),
            );
        }
        Ok(Renewed::Ahead { answered, today }) => {
            journal.say(
                Priority::Warning,
                &EXCHANGE_RATES_AHEAD_OF_THE_CLOCK,
                format!(
                    "the ECB's document is of {answered}, after {today}, the day in Frankfurt by \
                     the machine's clock; the rates held stay"
                ),
            );
        }
        Ok(Renewed::Unfetched(error)) => {
            journal.say(
                Priority::Warning,
                &EXCHANGE_RATES_NOT_FETCHED,
                format!("{}; the rates held stay", said(&error)),
            );
        }
        Ok(Renewed::Malformed(error)) => {
            journal.say(
                Priority::Warning,
                &EXCHANGE_RATES_NOT_FETCHED,
                format!("{}; the rates held stay", said(&error)),
            );
        }
        Err(error) => {
            journal.say(Priority::Error, &EXCHANGE_RATES_NOT_KEPT, said(&error));
            return 1;
        }
    }
    0
}

/// The answerer's run for `connection` (systemd's standard input, as it
/// could be taken), from the rates held in `cache`, by the clock `now`
/// reads: the exit status, 1 where it has no cache or connection, where
/// the connection could not be waited on, and where its socket failed on
/// the service's own side -- the service's own faults. A caller's fault
/// ends its connection with status 0.
#[must_use]
pub fn answer(
    cache: Option<PathBuf>,
    connection: Result<OwnedFd, std::io::Error>,
    now: &dyn Fn() -> Timestamp,
    journal: &mut dyn Journal,
) -> u8 {
    let Some(cache) = cache else {
        journal.say(
            Priority::Error,
            &EXCHANGE_RATES_NO_CACHE,
            "it reads the rates in the cache directory systemd names, and systemd named none \
             (CACHE_DIRECTORY)",
        );
        return 1;
    };
    let stream = match connection {
        Ok(connection) => UnixStream::from(connection),
        Err(error) => {
            journal.say(
                Priority::Error,
                &EXCHANGE_RATES_CONNECTION_UNTAKEN,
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
        // A caller's fault is said at Debug, which the unit's
        // `LogLevelMax=notice` keeps out of the journal with the instance's
        // name, and the run ends well, so that systemd says nothing of a
        // failed instance either; the service's own fault fails it
        // (CONTRIBUTING §6, the one decision for every instance of a
        // connection).
        Err(error) => {
            let (priority, status) = atomos_journal::per_connection::ended(&error);
            journal.say(priority, &EXCHANGE_RATES_CONNECTION_ENDED, said(&error));
            status
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_journal::Priority;
    use atomos_journal::per_connection::ended;
    use atomos_syscall_process::Errno;
    use atomos_varlink::connection;

    use crate::answering::Error;

    /// Verifies: REQ-RATES-13. Technique: decision table, each way a
    /// connection ends otherwise than by its caller. Oracle: specification,
    /// decision 0369: a caller's fault -- the connection ended early or
    /// past its patience -- at Debug with status 0, the service's own -- a
    /// wait that failed, a socket that is none -- at Error with status 1.
    #[test]
    fn a_caller_s_fault_is_said_at_debug_and_the_service_s_at_error() {
        for caller_s in [
            connection::Error::Ended,
            connection::Error::TimedOut(std::time::Duration::ZERO),
            connection::Error::Socket(Errno::PIPE),
        ] {
            assert!(matches!(
                ended(&Error::Varlink(caller_s)),
                (Priority::Debug(_), 0)
            ));
        }
        assert_eq!(ended(&Error::Waited(Errno::NOMEM)), (Priority::Error, 1));
        assert_eq!(
            ended(&Error::Varlink(connection::Error::Socket(Errno::NOTSOCK))),
            (Priority::Error, 1)
        );
    }
}

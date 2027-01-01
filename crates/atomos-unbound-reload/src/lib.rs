// SPDX-License-Identifier: Apache-2.0

//! Unbound's reload as its unit runs it (`ExecReload=`, decision 0313):
//! the resolver told over its control socket, by atomos's own client
//! ([`atomos_unbound_control`]), to read its configuration again -- and the
//! reload done only once the resolver answers again with the configuration
//! read, so that what systemd orders after the reload (the names of the
//! leases, told again by `ReloadPropagatedFrom=`; a breaker's next
//! question) meets the new configuration, by Unbound's code rather than by
//! a race it wins.
//!
//! Unbound answers `reload` with `ok` before it reads anything: it ends its
//! loop after the answer, reads its configuration, builds everything again
//! and says `RELOADING=1` and then `READY=1` to systemd on the way
//! (`daemon/remote.c`, `do_reload`; `daemon/unbound.c`, `run_daemon`;
//! Unbound 1.26.3). Its control socket stays open meanwhile, so the next
//! connection waits in its queue and is accepted only by the loop that
//! runs with the configuration read again. So [`reloaded`] is two
//! exchanges: `reload`, then `status`, whose answer is that loop's.
//! Debian's `unbound-control reload` returned at the first answer, which
//! systemd outran in every reload measured but which no order of
//! Unbound's promised (measurement 0225).
//!
//! A configuration Unbound cannot parse ends it at the reload -- a changed
//! property, accepted by decision 0313's amendment of 2026-12-26: Debian's
//! program parsed the configuration itself before it told Unbound and
//! refused the reload where it could not, and Unbound answered on. This
//! program reads nothing of it (the client reads no configuration, and
//! starts no program) and fails the reload saying the resolver did not
//! answer again ([`Failure::Silent`]), naming the configuration and the
//! directory of its fragments; Unbound's own words, which name the file
//! and the line it could not parse (`<file>:<line>: error: ...`, then
//! `fatal error: Could not read config file`), stand before that line in
//! its unit's journal. systemd then starts the resolver again as its unit
//! says.
//!
//! ## Why it is a crate of its own
//!
//! One job and the least right for it (CONTRIBUTING §5): every image that
//! runs Unbound reloads it, where `atomos-lease-names`, the other program
//! that tells it, runs only where addresses are handed out and has a job
//! of its own; and the client is a library that starts nothing and has no
//! program. It runs as Unbound's account and in Unbound's sandbox, as its
//! unit's reload does, and opens no socket but the local one (`AF_UNIX`):
//! the families the sandbox lets are Unbound's, which this program uses
//! none of. Nothing links it but the program table, which reads its
//! manifest: the oracles that reload Unbound as its unit does run the
//! program built (§5d rule 4).

#![forbid(unsafe_code)]

use std::path::Path;
use std::time::{Duration, Instant};

use atomos_journal::message::unbound_reload::{
    UNBOUND_NOT_RELOADED, UNBOUND_RELOAD_NOT_ASKED, UNBOUND_RELOADED,
};
use atomos_journal::{Journal, Priority};
use atomos_unbound_control::command::Command;
use atomos_unbound_control::reply::Reply;

/// How long the resolver is given to take the reload, read its
/// configuration again and answer: both exchanges together, on a machine
/// under load too, within the 90 s systemd gives a reload by default
/// (`DefaultTimeoutStartSec=`), which would end the program first.
pub const WITHIN: Duration = Duration::from_secs(60);

atomos_error::error! {
    /// Why the reload was not done.
    #[derive(Debug)]
    pub enum Failure {
        /// The resolver could not be told: not running, or not reached.
        #[error("the resolver could not be told to read its configuration again")]
        Untold(#[source] atomos_unbound_control::Error),
        /// The resolver refused the reload, and why, in its words.
        #[error("the resolver refused to read its configuration again: {0}")]
        Refused(String),
        /// The resolver took the reload and did not answer again: it ended --
        /// as it does on a configuration it cannot parse, the file and the line
        /// said in its own words in its unit's journal, before this program's
        /// line -- or did not answer within the time given.
        #[error(
            "the resolver took the reload and did not answer again: it ended, as it does on a \
             configuration it cannot parse -- {configuration} or a fragment of {fragments} -- whose \
             file and line its own words name in its unit's journal, before this line; or it did not \
             answer within the time given", configuration = atomos_unbound_control::CONFIGURATION, fragments = atomos_unbound_control::FRAGMENTS
        )]
        Silent(#[source] atomos_unbound_control::Error),
        /// The resolver answered again, but not with its status.
        #[error("the resolver answered again, and not with its status: {0}")]
        Unlike(String),
    }
}

/// The resolver listening on `socket` told to read its configuration
/// again, and asked its status once it does, both within `within`: the
/// status it then answers with, its lines as it wrote them.
///
/// # Errors
///
/// [`Failure`]: the resolver not told, the reload refused, no answer
/// after it, or an answer that is no status.
pub fn reloaded(socket: &Path, within: Duration) -> Result<String, Failure> {
    let deadline = Instant::now().checked_add(within);
    match atomos_unbound_control::tell(socket, &Command::Reload, within) {
        Ok(Reply::Done) => {}
        Ok(Reply::Said(text) | Reply::Refused(text)) => {
            return Err(Failure::Refused(one_line(&text)));
        }
        Err(error) => return Err(Failure::Untold(error)),
    }
    let left = deadline.map_or(within, |deadline| {
        deadline.saturating_duration_since(Instant::now())
    });
    match atomos_unbound_control::tell(socket, &Command::Status, left) {
        Ok(Reply::Said(status)) => Ok(status),
        Ok(Reply::Done) => Err(Failure::Unlike("ok".to_owned())),
        Ok(Reply::Refused(text)) => Err(Failure::Unlike(one_line(&text))),
        Err(error) => Err(Failure::Silent(error)),
    }
}

/// The program's run with `arguments`, those after its name, on the
/// resolver listening on `socket`, within `within`, saying what it did to
/// `journal`: 0 where the resolver answers again with its configuration
/// read anew; 1 where it does not; 2 where it was given arguments, which
/// it takes none of.
pub fn run(arguments: &[String], socket: &Path, within: Duration, journal: &mut dyn Journal) -> u8 {
    if !arguments.is_empty() {
        journal.say(
            Priority::Error,
            &UNBOUND_RELOAD_NOT_ASKED,
            "usage: atomos-unbound-reload (it takes no arguments: the resolver's unit runs it as \
             its reload)",
        );
        return 2;
    }
    match reloaded(socket, within) {
        Ok(status) => {
            journal.say(
                Priority::Info,
                &UNBOUND_RELOADED,
                format_args!(
                    "the resolver read its configuration again and answers with it: {}",
                    one_line(&status)
                ),
            );
            0
        }
        Err(failure) => {
            journal.say(
                Priority::Error,
                &UNBOUND_NOT_RELOADED,
                atomos_error::said(&failure),
            );
            1
        }
    }
}

/// What Unbound said, its lines joined by `; `: one journal line, whose
/// priority no line of Unbound's can set.
fn one_line(text: &str) -> String {
    text.lines().collect::<Vec<_>>().join("; ")
}

#[cfg(test)]
mod tests;

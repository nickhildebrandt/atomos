// SPDX-License-Identifier: Apache-2.0

//! The program's run, from the kernel's words to the one entry: the words
//! read ([`crate::arguments`]); then, on a thread of its own under the
//! run's deadline ([`DEADLINE`]), the pidfd taken at the descriptor they
//! name, the process read as root ([`crate::process::observed`]), the
//! handler's own account become and every capability given up
//! ([`relinquished`]), and what was read parsed; and the crash said
//! ([`crate::report`]) to journald or, where it does not take it at once,
//! to the kernel's log ([`crate::told`]) -- by the kernel's words alone,
//! and why, where the reading did not end by the deadline. The core's
//! stream, its standard input, is never read: the kernel's write into it
//! fails once the handler ends, and the core goes nowhere.

use std::path::Path;
use std::time::Duration;

use atomos_accounts::Database;
use atomos_journal::entry::Entry;
use atomos_journal::{Journal as _, Priority};
use atomos_syscall::process::{Gid, Uid};
use atomos_syscall::thread::{CapabilitySet, CapabilitySets, set_identity};
use atomos_syscall_process::Errno;

use crate::ACCOUNT;
use crate::arguments::Crash;
use crate::process::{Described, Roots, Unread, observed};
use crate::told::Told;
use crate::{arguments, report};

/// How long the reading of a crashed process may take before the crash
/// is said without it: the kernel holds the process, and one of the
/// sixteen handlers `kernel.core_pipe_limit` lets run at once, until the
/// handler ends, and a read of a file that never answers -- one the
/// handler opened through the process's own links -- would hold both for
/// ever. A read of a process takes milliseconds.
pub const DEADLINE: Duration = Duration::from_secs(10);

/// How the handler gives up root's power: becomes the user and the group
/// given, and holds no capability ([`relinquished`]; a test's stand-in).
pub type Relinquish = fn(Uid, Gid) -> Result<(), Errno>;

/// The program's name: its journal entries' identifier.
pub const NAME: &str = "atomos-crash-handler";

/// The handler's run on `words`, its command line after its name: the
/// process read under `roots` within `deadline`, its entry said to
/// `journal`, what it holds of root's power given up by `relinquish` before
/// anything the crashed process's user wrote is parsed. The status it ends
/// with: 0 once the crash is said, 1 where it went neither to journald nor
/// to the kernel's log, 2 for words that are no crash the kernel said -- or
/// `--version`'s.
#[must_use]
pub fn started(
    words: &[String],
    roots: &Roots,
    mut journal: Told,
    relinquish: Relinquish,
    deadline: Duration,
) -> u8 {
    if let Some(status) = atomos_version::answered(words, NAME) {
        return status;
    }
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let crash = match arguments::read(&words) {
        Ok(crash) => crash,
        Err(error) => {
            journal.record(&Entry::new(
                Priority::Error,
                &format!(
                    "The crash handler was started with words that are no crash the kernel \
                     said, and says nothing: {}. kernel.core_pattern names it otherwise \
                     than the hardening module does.",
                    atomos_error::said(&error)
                ),
            ));
            return 2;
        }
    };
    let (sender, receiver) = std::sync::mpsc::channel();
    let roots = roots.clone();
    let reading = std::thread::Builder::new()
        .name("reading".to_owned())
        .spawn(move || drop(sender.send(read(&crash, &roots, relinquish))));
    let (described, unread) = match reading.map(|_| receiver.recv_timeout(deadline)) {
        Ok(Ok(read)) => read,
        _ => (
            Described::default(),
            Some(format!(
                "the process was not read within {} s, and is said without it",
                deadline.as_secs()
            )),
        ),
    };
    report::said(&crash, &described, unread.as_deref(), &mut journal);
    u8::from(journal.lost())
}

/// What is said of the process `crash` names beyond the kernel's words,
/// read under `roots` as root, then parsed once `relinquish` has made the
/// handler its own account's with no capability; and why nothing more was
/// read, where it was not.
fn read(crash: &Crash, roots: &Roots, relinquish: Relinquish) -> (Described, Option<String>) {
    let observed = atomos_syscall::io::take_inherited_number(crash.pidfd)
        .map_err(|_| Unread::Unnamed)
        .and_then(|pidfd| observed(crash, &pidfd, roots));
    let observed = match observed {
        Ok(observed) => observed,
        Err(why) => return (Described::default(), Some(why.to_string())),
    };
    let Some((user, group)) = own_account(&roots.accounts) else {
        return (
            Described::default(),
            Some(format!(
                "the handler's own account, {ACCOUNT}, is not on the machine, and it parsed \
                 nothing"
            )),
        );
    };
    match relinquish(user, group) {
        Ok(()) => (observed.described(crash.user), None),
        Err(_) => (
            Described::default(),
            Some(
                "the handler could not give up root's user and its capabilities, and parsed \
                 nothing"
                    .to_owned(),
            ),
        ),
    }
}

/// The handler's own account's user and group ([`ACCOUNT`]), as the
/// account databases in `databases` name them, where both do.
fn own_account(databases: &Path) -> Option<(Uid, Gid)> {
    let id = |database: Database, file: &str| {
        let text = std::fs::read_to_string(databases.join(file)).ok()?;
        database
            .identities(&text)
            .find(|identity| identity.name == ACCOUNT)
            .map(|identity| identity.id)
    };
    Some((
        Uid::of_account(id(Database::Passwd, "passwd")?),
        Gid::of_account(id(Database::Group, "group")?),
    ))
}

/// Root's power given up whole: no supplementary group, the real,
/// effective and saved user and group `user`'s and `group`'s -- the
/// handler's own account's, which owns nothing root does and runs no other
/// process -- then every capability ([`capabilities_relinquished`]). The
/// user's change, from root's, empties the capability sets of every thread
/// already (capabilities(7)); they are emptied again in so many words.
///
/// # Errors
///
/// What the kernel answered.
pub fn relinquished(user: Uid, group: Gid) -> Result<(), Errno> {
    own_account_become(user, group).and_then(|()| capabilities_relinquished())
}

/// No supplementary group, and `user` and `group` the process's real,
/// effective and saved IDs, every thread's.
fn own_account_become(user: Uid, group: Gid) -> Result<(), Errno> {
    atomos_syscall::thread::setgroups(&[]).and_then(|()| set_identity(user, group))
}

/// Every capability the process holds given up, and none to be gained by
/// a program it executes (`no_new_privs`).
///
/// # Errors
///
/// What the kernel answered.
pub fn capabilities_relinquished() -> Result<(), Errno> {
    let none = CapabilitySet::empty();
    atomos_syscall::thread::set_capabilities(CapabilitySets {
        effective: none,
        permitted: none,
        inheritable: none,
    })?;
    atomos_syscall::thread::set_no_new_privs(true)
}

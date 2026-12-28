// SPDX-License-Identifier: Apache-2.0

//! The program's run, from the kernel's words to the one entry: the words
//! read ([`crate::arguments`]); then, on a thread of its own under the
//! run's deadline ([`DEADLINE`]), the pidfd taken at the descriptor they
//! name, the process read as root -- only what the kernel writes, the rest
//! kept unread and the files to be parsed opened
//! ([`crate::process::observed`]) -- root's user given up for the
//! handler's own account's ([`relinquished`]), and what was kept parsed by
//! the confined reading helper ([`crate::reading`]); and the crash said
//! ([`crate::report`]) to journald or, where it does not take it at once,
//! to the kernel's log ([`crate::told`]) -- by the kernel's words alone,
//! and why, where the reading did not end by the deadline or the helper
//! did not answer. The core's stream, its standard input, is never read:
//! the kernel's write into it fails once the handler ends, and the core
//! goes nowhere.

use std::time::Duration;

use atomos_journal::entry::Entry;
use atomos_journal::{Journal as _, Priority};
use atomos_syscall::process::{Gid, Uid};
use atomos_syscall::thread::set_identity;
use atomos_syscall_process::Errno;

use crate::ACCOUNT;
use crate::arguments::Crash;
use crate::process::{Described, Roots, Unread, observed};
use crate::reading::{self, Reader};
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
/// given, which takes every capability with root's user
/// ([`relinquished`]; a test's stand-in).
pub type Relinquish = fn(Uid, Gid) -> Result<(), Errno>;

/// The program's name: its journal entries' identifier.
pub const NAME: &str = "atomos-crash-handler";

/// The handler's run on `words`, its command line after its name: the
/// process read under `roots` within `deadline`, its entry said to
/// `journal`, root's power given up by `relinquish` before the reading
/// helper `reader` is started to parse anything the crashed process's user
/// shaped. The status it ends with: 0 once the crash is said, 1 where it
/// went neither to journald nor to the kernel's log, 2 for words that are
/// no crash the kernel said -- or `--version`'s.
#[must_use]
pub fn started(
    words: &[String],
    roots: &Roots,
    mut journal: Told,
    relinquish: Relinquish,
    reader: &Reader,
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
    let (roots, reader) = (roots.clone(), reader.clone());
    let reading = std::thread::Builder::new()
        .name("reading".to_owned())
        .spawn(move || drop(sender.send(read(&crash, &roots, relinquish, &reader))));
    #[expect(
        clippy::disallowed_methods,
        reason = "the reading is waited for within the handler's own bound, `deadline` (DEADLINE on a machine): the kernel holds the crashed process and a slot of core_pipe_limit until the handler ends"
    )]
    let answered = reading.map(|_| receiver.recv_timeout(deadline));
    let (described, unread) = match answered {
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
/// read under `roots` as root, then parsed by the reading helper `reader`
/// once `relinquish` has made the handler its own account's; and why
/// nothing more was said, where it was not. A crash of the handler's own
/// account -- the reading helper's before it confined itself, or the
/// handler's own once it gave up root's user -- is read no further, so
/// that it starts no helper whose crash would start another handler.
fn read(
    crash: &Crash,
    roots: &Roots,
    relinquish: Relinquish,
    reader: &Reader,
) -> (Described, Option<String>) {
    if crash.user == crash.own_user {
        return (Described::default(), Some(OWN.to_owned()));
    }
    let observed = atomos_syscall::io::take_inherited_number(crash.pidfd)
        .map_err(|_| Unread::Unnamed)
        .and_then(|pidfd| observed(crash, &pidfd, roots));
    let observed = match observed {
        Ok(observed) => observed,
        Err(why) => return (Described::default(), Some(why.to_string())),
    };
    let (user, group) = match own_account(crash) {
        Ok(ids) => ids,
        Err(why) => return (Described::default(), Some(atomos_error::said(&why))),
    };
    if relinquish(user, group).is_err() {
        return (
            Described::default(),
            Some("the handler could not give up root's user, and parsed nothing".to_owned()),
        );
    }
    match reading::asked(reader, &observed, crash.user) {
        Ok(described) => (described, None),
        Err(why) => (Described::default(), Some(atomos_error::said(&why))),
    }
}

/// Why a crash of the handler's own account is said by the kernel's words.
pub const OWN: &str = "the process is the crash handler's own account's -- its reading helper's, \
                       or its own -- and is read no further, so that its crash starts no other";

/// The handler's own account's user and its group ([`ACCOUNT`]), as the
/// kernel's pattern names them ([`crate::USER`], [`crate::GROUP`]): words of
/// the pattern, which no service has to answer, so that a crash before any
/// does is read whole (decision 0317 as amended 2026-12-27). Never root's:
/// a pattern that names root's user or group has the handler parse
/// nothing, and say the crash by the kernel's words.
fn own_account(crash: &Crash) -> Result<(Uid, Gid), RootAccount> {
    if crash.own_user == 0 || crash.own_group == 0 {
        return Err(RootAccount {
            user: crash.own_user,
            group: crash.own_group,
        });
    }
    Ok((
        Uid::of_account(crash.own_user),
        Gid::of_account(crash.own_group),
    ))
}

/// The pattern names root's user or group as the handler's own account's:
/// it would parse as root, so it parses nothing.
#[derive(Debug, thiserror::Error)]
#[error(
    "the kernel's pattern names user {user} and group {group} as the handler's own account, \
     {ACCOUNT}, which is root's, and it parsed nothing"
)]
struct RootAccount {
    /// The user the pattern names.
    user: u32,
    /// The group the pattern names.
    group: u32,
}

/// Root's power given up: no supplementary group, and the real, effective
/// and saved user and group `user`'s and `group`'s, every thread's -- the
/// handler's own account's, which owns nothing root does and runs no other
/// process. The user's change, from root's, empties every capability set
/// of every thread (capabilities(7), "Effect of user ID changes on
/// capabilities"); `no_new_privs` and the rest of the confinement are the
/// reading helper's own layers (`crate::reading`). By hand until
/// atomos-confinement has an account layer, its `become_account`
/// (04-selfconfinement), which this becomes then.
///
/// # Errors
///
/// What the kernel answered.
pub fn relinquished(user: Uid, group: Gid) -> Result<(), Errno> {
    atomos_syscall::thread::setgroups(&[]).and_then(|()| set_identity(user, group))
}

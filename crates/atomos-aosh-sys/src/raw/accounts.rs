// SPDX-License-Identifier: GPL-2.0-only

//! The walk of the account database through `setpwent(3)`, `getpwent(3)`
//! and `endpwent(3)`: the C library's name service lists every account of
//! every source the system configures, which neither std nor nix walks
//! (nix reads one account by its name or number alone). The preconditions
//! its `unsafe` relies on, named once here so that each `SAFETY:` comment
//! says which it rests on:
//!
//! - **ACCOUNTS-1** `setpwent(3)`, `getpwent(3)` and `endpwent(3)` share
//!   one walk of the account database per process, and the entry
//!   `getpwent` answers lives in storage the C library reuses at the next
//!   of these calls (POSIX: "may be overwritten by a subsequent call"). So
//!   every call of the three is made while this module's walk lock,
//!   `WALK`, is held, by the one walk that holds it, and a name read from an entry is
//!   borrowed only until the walk is advanced or ended, which the borrow
//!   checker holds: the name borrows the walk.
//! - **ACCOUNTS-2** `getpwent` answers a null pointer at the end of the
//!   database or on an error, and otherwise a pointer to a `struct passwd`
//!   whose `pw_name` is a NUL-terminated string (POSIX `<pwd.h>`); a null
//!   `pw_name`, which no C library is known to answer, is passed over
//!   before it is read.
//! - **ACCOUNTS-3** A walk that has begun with `setpwent` is ended with
//!   `endpwent` on every way out, a visitor's panic among them, by the
//!   walk's `Drop`, so that the next walk starts from the database's first
//!   entry and the C library releases what it holds open.

use std::ffi::{CStr, OsStr};
use std::ops::ControlFlow;
use std::os::unix::ffi::OsStrExt as _;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// The one walk of the account database a process may run at a time
/// (ACCOUNTS-1). It guards no data: the walk's state is the C library's.
static WALK: Mutex<()> = Mutex::new(());

/// A walk of the account database begun: it holds the walk lock from its
/// `setpwent` to its `endpwent` (ACCOUNTS-1, ACCOUNTS-3).
struct Walk {
    /// The walk lock, released after the walk's `endpwent`.
    _held: MutexGuard<'static, ()>,
}

impl Walk {
    /// Takes the walk lock and rewinds the database to its first entry.
    fn begin() -> Self {
        // The lock guards no data, so a walk that panicked while holding
        // it left nothing half-done but the C library's position, which
        // the `setpwent` below rewinds.
        let held = WALK.lock().unwrap_or_else(PoisonError::into_inner);
        // SAFETY: ACCOUNTS-1: the walk lock is held, by this walk alone;
        // `setpwent` takes no argument and rewinds the process's one walk.
        unsafe { libc::setpwent() };
        Self { _held: held }
    }

    /// The next entry's account name, or `None` at the database's end or
    /// on an error of the name service.
    #[expect(
        clippy::unused_self,
        reason = "the walk is borrowed so that the name it answers borrows it (ACCOUNTS-1), and so that only the walk holding the lock calls"
    )]
    fn next_name(&mut self) -> Option<&CStr> {
        loop {
            // SAFETY: ACCOUNTS-1: the walk lock is held by this walk, which
            // `&mut self` proves; the entry an earlier call answered is no
            // longer borrowed, since the name it gave borrowed `self`.
            let entry = unsafe { libc::getpwent() };
            if entry.is_null() {
                return None;
            }
            // SAFETY: ACCOUNTS-2: a non-null answer points to a `struct
            // passwd` the C library keeps until the next call of the walk;
            // only its `pw_name` field is read.
            let name = unsafe { (*entry).pw_name };
            if name.is_null() {
                continue;
            }
            // SAFETY: ACCOUNTS-2: `pw_name` is a NUL-terminated string, alive
            // until the walk's next call (ACCOUNTS-1), which needs `&mut
            // self` and so cannot come while the returned name borrows it.
            return Some(unsafe { CStr::from_ptr(name) });
        }
    }
}

impl Drop for Walk {
    fn drop(&mut self) {
        // SAFETY: ACCOUNTS-3: the walk lock is still held (the field drops
        // after this body); `endpwent` takes no argument and ends the walk
        // `setpwent` began.
        unsafe { libc::endpwent() };
    }
}

/// Calls `visit` with each account's name until the list ends or `visit`
/// answers `Break` (the safe face is `crate::accounts::for_each_name`).
pub(crate) fn for_each_name(mut visit: impl FnMut(&OsStr) -> ControlFlow<()>) {
    let mut walk = Walk::begin();
    while let Some(name) = walk.next_name() {
        if visit(OsStr::from_bytes(name.to_bytes())).is_break() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::ops::ControlFlow;
    use std::panic;
    use std::thread;

    // The walk as the crate hands it out, through its safe face.
    use crate::accounts::for_each_name;

    /// Every account's name, in the walk's order.
    fn every_name() -> Vec<OsString> {
        let mut names = Vec::new();
        for_each_name(|name| {
            names.push(name.to_owned());
            ControlFlow::Continue(())
        });
        names
    }

    /// Verifies: REQ-SHELL-86, ACCOUNTS-2. Technique: partition. Oracle: observation.
    #[test]
    fn every_account_of_the_password_file_is_walked() {
        // The name service's `files` source reads /etc/passwd (passwd(5)):
        // each line's first field is an account the walk lists.
        let file = std::fs::read_to_string("/etc/passwd").unwrap();
        let names = every_name();
        let listed: Vec<&str> = file
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .filter_map(|line| line.split(':').next())
            .collect();
        assert!(
            listed.contains(&"root"),
            "passwd(5) of the machine lists root"
        );
        for account in listed {
            assert!(
                names.iter().any(|name| name == account),
                "{account} of /etc/passwd is missing from the walk {names:?}"
            );
        }
    }

    /// Verifies: REQ-SHELL-86, ACCOUNTS-1. Technique: scenario. Oracle: relation.
    #[test]
    fn walks_on_four_threads_at_once_each_see_the_whole_list() {
        // ACCOUNTS-1: without the walk lock the threads would advance one
        // another's walk and each see a part of the list.
        let whole = every_name();
        let walks: Vec<_> = (0..4).map(|_| thread::spawn(every_name)).collect();
        for walk in walks {
            assert_eq!(walk.join().unwrap(), whole);
        }
    }

    /// Verifies: REQ-SHELL-86, ACCOUNTS-3. Technique: state-transition. Oracle: relation.
    #[test]
    fn a_walk_stopped_after_its_first_name_leaves_the_next_walk_whole() {
        // ACCOUNTS-3: the stopped walk's `endpwent` rewinds, so the next
        // walk starts again at the first entry.
        let whole = every_name();
        let mut first = None;
        for_each_name(|name| {
            first = Some(name.to_owned());
            ControlFlow::Break(())
        });
        assert_eq!(first.as_ref(), whole.first());
        assert_eq!(every_name(), whole);
    }

    /// Verifies: REQ-SHELL-86, ACCOUNTS-3. Technique: fault-injection. Oracle: relation.
    #[test]
    fn a_visitor_that_panics_leaves_the_next_walk_whole() {
        // ACCOUNTS-3: the walk ends on the panic's way out too, and the
        // walk lock it poisoned is taken again (it guards no data).
        let whole = every_name();
        let outcome = panic::catch_unwind(|| {
            for_each_name(|_| panic!("a visitor fails at the first name"));
        });
        assert!(outcome.is_err());
        assert_eq!(every_name(), whole);
    }
}

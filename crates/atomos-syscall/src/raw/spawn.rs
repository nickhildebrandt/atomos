// SPDX-License-Identifier: Apache-2.0
//
// atomos's own: rustix starts no program (decision 0139).

//! A program started as a child: the C library's `pidfd_spawn(3)`, the
//! directory its child works in and the descriptor actions it takes before
//! it executes the program, and the signal state it starts with.

use std::ffi::CStr;
use std::os::fd::{FromRawFd as _, OwnedFd};

use atomos_syscall_process::Errno;

use super::{Zeroable, zeroed};

// SAFETY: SC-4 -- integers, padding and a pointer, null when zero, which
// `posix_spawn_file_actions_init` sets before it is used (SC-13). Here, in
// the one file the contract lets name the spawn's types.
unsafe impl Zeroable for libc::posix_spawn_file_actions_t {}
// SAFETY: SC-4 -- integers, `sigset_t`s and a `sched_param` of integers.
unsafe impl Zeroable for libc::posix_spawnattr_t {}

// SAFETY: SC-17 -- a declaration, no call: glibc's own prototype of the
// function, whose every call below names the preconditions it rests on.
unsafe extern "C" {
    /// glibc 2.39's `pidfd_spawn(3)`: `posix_spawn(3)` answering a pidfd of
    /// the child rather than its ID. The `libc` crate does not declare it;
    /// the declaration is glibc's `<spawn.h>`, word for word.
    fn pidfd_spawn(
        pidfd: *mut libc::c_int,
        path: *const libc::c_char,
        file_actions: *const libc::posix_spawn_file_actions_t,
        attributes: *const libc::posix_spawnattr_t,
        arguments: *const *mut libc::c_char,
        environment: *const *mut libc::c_char,
    ) -> libc::c_int;
}

/// What the child does to its table of descriptors before it executes the
/// program, in order: `dup2(2)`, `close(2)`, and every descriptor from a
/// number on closed (`close_range(2)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum FileAction {
    /// `from` copied to `to`, which loses close-on-exec.
    Duplicate {
        /// The child's descriptor copied.
        from: libc::c_int,
        /// The number it is copied to.
        to: libc::c_int,
    },
    /// The number closed, where it is open.
    Close(libc::c_int),
    /// Every number from this one on closed.
    CloseFrom(libc::c_int),
}

/// A C library's answer of an error number: nought for success (SC-13).
fn answered(number: libc::c_int) -> Result<(), Errno> {
    if number == 0 {
        Ok(())
    } else {
        Err(Errno::from_raw_os_error(number))
    }
}

/// `posix_spawn_file_actions_t`, initialised, and destroyed when dropped
/// (SC-13).
struct FileActions(libc::posix_spawn_file_actions_t);

impl FileActions {
    /// The working directory changed to `directory`, where one is given --
    /// first, so that the program's path, where it is relative, is resolved
    /// from it -- then the actions, in their order.
    fn of(directory: Option<&CStr>, actions: &[FileAction]) -> Result<Self, Errno> {
        let mut raw: libc::posix_spawn_file_actions_t = zeroed();
        // SAFETY: SC-13 -- a value the call initialises, borrowed for it;
        // an all-zero one is a valid value of the type (SC-4), and it is
        // destroyed by `Drop` alone, once it is initialised.
        answered(unsafe { libc::posix_spawn_file_actions_init(&raw mut raw) })?;
        let mut owned = Self(raw);
        if let Some(directory) = directory {
            // SAFETY: SC-13 -- the initialised object, owned here and
            // borrowed for the call; SC-1 for the directory, a C string
            // ended by its zero and borrowed for the call, which the C
            // library copies before it returns
            // (`posix_spawn_file_actions_addchdir_np(3)`, glibc 2.29).
            answered(unsafe {
                libc::posix_spawn_file_actions_addchdir_np(&raw mut owned.0, directory.as_ptr())
            })?;
        }
        for action in actions {
            let pointer = &raw mut owned.0;
            // SAFETY: SC-13 -- an initialised object, owned here and borrowed
            // for the call; each call records the action with integers, and
            // the C library checks each number before it records it.
            answered(unsafe {
                match *action {
                    FileAction::Duplicate { from, to } => {
                        libc::posix_spawn_file_actions_adddup2(pointer, from, to)
                    }
                    FileAction::Close(number) => {
                        libc::posix_spawn_file_actions_addclose(pointer, number)
                    }
                    FileAction::CloseFrom(number) => {
                        libc::posix_spawn_file_actions_addclosefrom_np(pointer, number)
                    }
                }
            })?;
        }
        Ok(owned)
    }
}

impl Drop for FileActions {
    fn drop(&mut self) {
        // SAFETY: SC-13 -- initialised by `of` and destroyed here, once.
        unsafe { libc::posix_spawn_file_actions_destroy(&raw mut self.0) };
    }
}

/// `posix_spawnattr_t`, initialised to the child's signal state -- no
/// signal blocked, every signal's action the default -- and destroyed when
/// dropped (SC-13).
struct Attributes(libc::posix_spawnattr_t);

impl Attributes {
    /// The attributes a child of atomos's starts with.
    fn clean() -> Result<Self, Errno> {
        let mut raw: libc::posix_spawnattr_t = zeroed();
        // SAFETY: SC-13 -- as `FileActions::of`.
        answered(unsafe { libc::posix_spawnattr_init(&raw mut raw) })?;
        let mut owned = Self(raw);
        let mut none: libc::sigset_t = zeroed();
        let mut every: libc::sigset_t = zeroed();
        // SAFETY: SC-4 -- two `sigset_t`s the calls fill, borrowed for them;
        // they cannot fail for a valid pointer.
        unsafe {
            libc::sigemptyset(&raw mut none);
            libc::sigfillset(&raw mut every);
        }
        let flags = libc::POSIX_SPAWN_SETSIGMASK | libc::POSIX_SPAWN_SETSIGDEF;
        let flags = libc::c_short::try_from(flags).map_err(|_| Errno::INVAL)?;
        // SAFETY: SC-13 -- the initialised object, owned here; the sets are
        // read, borrowed for the calls.
        unsafe {
            answered(libc::posix_spawnattr_setsigmask(
                &raw mut owned.0,
                &raw const none,
            ))?;
            answered(libc::posix_spawnattr_setsigdefault(
                &raw mut owned.0,
                &raw const every,
            ))?;
            answered(libc::posix_spawnattr_setflags(&raw mut owned.0, flags))?;
        }
        Ok(owned)
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: SC-13 -- initialised by `clean` and destroyed here, once.
        unsafe { libc::posix_spawnattr_destroy(&raw mut self.0) };
    }
}

/// A vector of C strings the C library reads, ended by a null pointer
/// (SC-9), borrowed from `strings` for as long as it lives.
fn vector(strings: &[&CStr]) -> Vec<*mut libc::c_char> {
    strings
        .iter()
        .map(|string| string.as_ptr().cast_mut())
        .chain(std::iter::once(std::ptr::null_mut()))
        .collect()
}

/// `pidfd_spawn(3)`: the program at `path` started as a child with
/// `arguments` and `environment` alone, in `directory` where one is given,
/// after `actions`, with no signal blocked and every one at its default; a
/// pidfd of it, close-on-exec.
///
/// The one function here that makes several calls: the C library's two
/// objects are initialised, filled, handed to the call and destroyed, a
/// precondition of the set (SC-13).
pub(crate) fn spawn(
    path: &CStr,
    arguments: &[&CStr],
    environment: &[&CStr],
    directory: Option<&CStr>,
    actions: &[FileAction],
) -> Result<OwnedFd, Errno> {
    let actions = FileActions::of(directory, actions)?;
    let attributes = Attributes::clean()?;
    let arguments = vector(arguments);
    let environment = vector(environment);
    let mut pidfd: libc::c_int = -1;
    // SAFETY: SC-1 for the path; SC-9 for both vectors, which outlive the
    // call; SC-13 for the two initialised objects, borrowed; SC-2 -- every
    // descriptor an action names is the child's copy of one the caller
    // borrows for this call, and the actions act on the child's table
    // alone, never on this process's; SC-5 for the pidfd, which the C
    // library writes on success alone.
    answered(unsafe {
        pidfd_spawn(
            &raw mut pidfd,
            path.as_ptr(),
            &raw const actions.0,
            &raw const attributes.0,
            arguments.as_ptr(),
            environment.as_ptr(),
        )
    })?;
    spawned(pidfd)
}

/// The pidfd a successful spawn wrote, owned (SC-5); one below nought,
/// which the C library never writes on success, refused rather than owned.
fn spawned(pidfd: libc::c_int) -> Result<OwnedFd, Errno> {
    if pidfd < 0 {
        return Err(Errno::INVAL);
    }
    // SAFETY: SC-5 -- the C library made this descriptor for this call,
    // checked non-negative above, and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(pidfd) })
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::Errno;

    use super::{FileAction, answered, spawn, spawned};

    /// A pidfd number below nought is refused as an error, never owned by an
    /// `OwnedFd`.
    ///
    /// Verifies: SC-5
    #[test]
    fn a_pidfd_below_nought_is_refused_rather_than_owned() {
        assert_eq!(spawned(-1).map(drop), Err(Errno::INVAL));
    }

    /// The error of a spawn's function is the number it returns, never `errno`.
    ///
    /// Verifies: SC-13
    #[test]
    fn a_number_the_c_library_answers_is_its_error() {
        assert_eq!(answered(0), Ok(()));
        assert_eq!(
            answered(libc::ENOMEM),
            Err(Errno::from_raw_os_error(libc::ENOMEM))
        );
    }

    #[test]
    fn an_action_on_a_negative_number_is_refused_before_any_child() {
        for action in [
            FileAction::Duplicate { from: -1, to: 3 },
            FileAction::Close(-1),
            FileAction::CloseFrom(-1),
        ] {
            assert_eq!(
                spawn(c"/bin/true", &[c"true"], &[], None, &[action]).map(drop),
                Err(Errno::BADF),
                "{action:?}"
            );
        }
    }
}

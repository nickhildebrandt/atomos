// SPDX-License-Identifier: Apache-2.0

//! What a service reads of the descriptors systemd hands it
//! (`atomos_syscall::io::Listened`, the reading `take_inherited` makes of
//! the process's environment; `sd_listen_fds(3)`): the first four bytes the
//! process's own ID, the rest `LISTEN_PID`, `LISTEN_FDS` and
//! `LISTEN_FDNAMES` separated by byte 255, as the environment holds them,
//! bytes of any kind; a variable missing where the rest has fewer parts.
//! Anything is read or refused, never a panic: a count only for the process
//! `LISTEN_PID` names, a `LISTEN_FDS` that is no count of the numbers a
//! process has refused, and the names -- asked for a count a process's
//! table holds, as `take_inherited` asks once the highest number is open
//! -- one for each descriptor or refused.
//!
//! Checksums: none.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;

use atomos_syscall::io::{INHERITED_START, Inheritance, Listened};

/// The most descriptors a count is held to here: what a process's table of
/// descriptors holds by default (`RLIMIT_NOFILE`'s soft limit, 1,024) four
/// times over. `take_inherited` asks for the names only once the highest
/// number the count says is open.
const TABLE: i32 = 4096;

/// One run.
fn exercise(data: &[u8]) {
    let Some((ours, rest)) = data.split_first_chunk::<4>() else {
        return;
    };
    let ours = u32::from_le_bytes(*ours).to_string();
    let parts: Vec<&[u8]> = rest.split(|byte| *byte == 255).collect();
    let part = |index: usize| parts.get(index).copied();
    let (pid, fds, names) = (part(0), part(1), part(2));
    let read = Listened::read(
        pid.map(OsStr::from_bytes),
        fds.map(OsStr::from_bytes),
        names.map(OsStr::from_bytes),
        &ours,
    );
    // The oracle: a count for this process alone, of the numbers a
    // process has from the first inherited one on.
    let counted = match fds {
        Some(fds) if pid == Some(ours.as_bytes()) => std::str::from_utf8(fds)
            .ok()
            .and_then(|fds| fds.parse::<i64>().ok())
            .filter(|&count| (0..=i64::from(i32::MAX - INHERITED_START)).contains(&count)),
        _ => Some(0),
    };
    let listened = match (read, counted) {
        (Ok(listened), Some(count)) => {
            assert_eq!(i64::from(listened.count()), count, "{pid:?} {fds:?}");
            listened
        }
        (Err(Inheritance::Number { variable, .. }), None) => {
            assert_eq!(variable, "LISTEN_FDS");
            return;
        }
        (read, counted) => panic!("{read:?} of {pid:?} {fds:?} for {ours}, counted {counted:?}"),
    };
    if listened.count() > TABLE {
        return;
    }
    let count = usize::try_from(listened.count()).unwrap_or_default();
    let given: Option<Vec<String>> = names.map(|names| {
        String::from_utf8_lossy(names)
            .split(':')
            .map(str::to_owned)
            .collect()
    });
    match (listened.names(), given) {
        (Ok(named), _) if count == 0 => assert_eq!(named, Vec::<String>::new()),
        (Ok(named), None) => {
            assert_eq!(named.len(), count);
            assert!(named.iter().all(|name| name == "unknown"), "{named:?}");
        }
        (Ok(named), Some(given)) => assert_eq!(named, given),
        (Err(Inheritance::Names { names, count: of }), Some(given)) => {
            assert_eq!((names, of), (given.len(), count));
            assert_ne!(names, count);
        }
        (named, given) => panic!("{named:?} for {count} of {given:?}"),
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

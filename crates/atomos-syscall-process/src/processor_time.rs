// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! The kernel's account of a process's processor time, as proc(5) writes
//! it: `/proc/<pid>/stat`. The one reader of it -- the CI's bench's share
//! of the machine, the `budgets` stage's wait for a quiet machine and
//! `atomos test`'s processors to spare for the worlds it boots beside each
//! other (roadmap M0.491) read the same fields the same way -- of the
//! standard library alone, moved unchanged from the CI's driver into the
//! crate both the driver and the product link, beside the reader of a
//! process's other fields ([`crate::proc_pid`]) and the machine's own
//! account, `/proc/stat`, read by [`crate::processor_ticks`].
//!
//! The counts are ticks of `USER_HZ`; what a tick is in seconds is the
//! caller's. A sum past `u64` is no account the kernel writes, and reads as
//! none.

/// A process's account of its processor time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Process {
    /// Its command's name.
    pub name: String,
    /// The ticks it ran itself, in user and in system mode.
    pub own: u64,
    /// The ticks the children it waited for ran, in user and in system
    /// mode.
    pub children: u64,
}

/// A process's account, as its `/proc/<pid>/stat`, `stat`, says it: its
/// command's name, between the first `(` and the last `)` -- a name may
/// hold both and spaces -- and its `utime`, `stime`, `cutime` and `cstime`,
/// the 14th to the 17th fields. None where it is not of that form, or its
/// sums pass `u64`.
#[must_use]
pub fn process(stat: &str) -> Option<Process> {
    let opened = stat.find('(')?;
    let closed = stat.rfind(')')?;
    let name = stat.get(opened + 1..closed)?.to_owned();
    // After the name the state is the 3rd field, so `utime` is the 12th word.
    let ticks: Vec<u64> = stat
        .get(closed + 1..)?
        .split_whitespace()
        .skip(11)
        .take(4)
        .map(|word| word.parse().ok())
        .collect::<Option<_>>()?;
    let [user, system, children_user, children_system] = ticks[..] else {
        return None;
    };
    Some(Process {
        name,
        own: user.checked_add(system)?,
        children: children_user.checked_add(children_system)?,
    })
}

#[cfg(test)]
mod tests {
    use super::{Process, process};

    /// Verifies: REQ-CI-6086. Technique: partition (a name with spaces and
    /// parentheses, a line cut short, no name, a word for a count) and
    /// boundary (sums past `u64`). Oracle: specification -- proc(5),
    /// `/proc/<pid>/stat`: the name between the first `(` and the last `)`,
    /// `utime`, `stime`, `cutime` and `cstime` the 14th to 17th fields.
    #[test]
    fn a_process_is_named_by_its_command_and_counted_by_its_own_and_its_children_s_ticks() {
        let stat = "1731 (wdav (daemon)) S 1 1731 1731 0 -1 4194560 1 2 3 4 700 55 9 1 20 0 30";
        assert_eq!(
            process(stat),
            Some(Process {
                name: "wdav (daemon)".to_owned(),
                own: 755,
                children: 10,
            })
        );
        for not in [
            "12 (sh) S 1 2 3",
            "12 sh S",
            "4242 (unended",
            "1 (x) Z 1 1 1 0 -1 0 0 0 0 0 7 x 1 1 0",
            "1 (x) S 1 1 1 0 -1 0 0 0 0 0 18446744073709551615 1 0 0",
            "1 (x) S 1 1 1 0 -1 0 0 0 0 0 0 0 18446744073709551615 1",
        ] {
            assert_eq!(process(not), None, "{not:?}");
        }
    }
}

// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! The kernel's accounts of processor time, as proc(5) writes them: the
//! machine's, `/proc/stat`'s first line, and a process's,
//! `/proc/<pid>/stat`. The one reader of both -- the CI's bench's share of
//! the machine, the `budgets` stage's wait for a quiet machine and `atomos
//! test`'s processors to spare for the worlds it boots beside each other
//! (roadmap M0.491) read the same fields the same way -- of the standard
//! library alone, moved unchanged from the CI's driver into the crate both
//! the driver and the product link, beside the reader of a process's other
//! fields ([`crate::proc_pid`]).
//!
//! The counts are ticks of `USER_HZ`; what a tick is in seconds is the
//! caller's. A sum past `u64` is no account the kernel writes, and reads as
//! none.

/// The ticks all processors spent since the machine's start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Machine {
    /// In every state but idle and the wait for input and output: user,
    /// nice, system, interrupt, soft interrupt and stolen time -- the
    /// guests' time is within the user's already.
    pub busy: u64,
    /// In every state.
    pub all: u64,
}

/// The machine's ticks, as `/proc/stat`'s first line, `stat`, says them:
/// its user, nice, system, idle, input and output, interrupt, soft
/// interrupt and stolen time. None where the line is not that `cpu` line,
/// or its sums pass `u64`.
#[must_use]
pub fn machine(stat: &str) -> Option<Machine> {
    let mut fields = stat.lines().next()?.split_whitespace();
    if fields.next()? != "cpu" {
        return None;
    }
    let numbers: Vec<u64> = fields
        .take(8)
        .map(|field| field.parse().ok())
        .collect::<Option<_>>()?;
    let [user, nice, system, idle, waiting, interrupt, soft, stolen] = numbers[..] else {
        return None;
    };
    let busy = [nice, system, interrupt, soft, stolen]
        .into_iter()
        .try_fold(user, u64::checked_add)?;
    let all = busy.checked_add(idle)?.checked_add(waiting)?;
    Some(Machine { busy, all })
}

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
    use super::{Machine, Process, machine, process};

    /// Verifies: REQ-CI-6086. Technique: partition (a line of its form,
    /// another processor's, too short, of words, none) and boundary (sums
    /// past `u64`, busy and in all). Oracle: specification -- proc(5),
    /// `/proc/stat`'s `cpu` line.
    #[test]
    fn the_machine_s_ticks_are_every_state_s_and_busy_all_but_idle_and_waiting() {
        assert_eq!(
            machine("cpu  10 1 5 900 50 2 3 4 0 0\ncpu0 1 1 1 1 1 1 1 1 0 0\n"),
            Some(Machine { busy: 25, all: 975 })
        );
        for not in [
            "cpu0 10 1 5 900 50 2 3 4 0 0\n",
            "cpu 10 1 5\n",
            "cpu 10 1 5 x 50 2 3 4\n",
            "",
            "cpu 18446744073709551615 1 0 0 0 0 0 0\n",
            "cpu 1 0 0 18446744073709551615 0 0 0 0\n",
        ] {
            assert_eq!(machine(not), None, "{not:?}");
        }
    }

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

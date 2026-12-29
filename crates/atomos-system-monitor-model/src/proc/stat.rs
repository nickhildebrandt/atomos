// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-system-monitor`: `src/util.cpp`; ported to Rust, the state's name beside the
//! port's own parser of the line.
//!
//! `/proc/<pid>/stat` (`proc_pid_stat(5)`): a process's ID, name, state,
//! processor times and start.
//!
//! The name, `comm`, is the second field, in parentheses, and whoever runs
//! the process chooses it: a name may hold spaces, parentheses and
//! newlines. So it is read as the kernel's own readers read it (procps's
//! `stat2proc`): from the first `(` to the *last* `)`, and every field after
//! it counted from there. A parser that split the line at spaces reads the
//! fields of a process named `a) R 1` from inside its name.

use atomos_gettext::Message;

use super::{Error, fields, number, signed};

/// The file, as an error names it.
const FILE: &str = "/proc/<pid>/stat";

/// A process's state, as the kernel's letter for it says
/// (`fs/proc/array.c`, `task_state_array`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum State {
    /// `R`: running, or ready to.
    Running,
    /// `S`: waiting for an event, and woken by a signal.
    Sleeping,
    /// `D`: waiting for an event, usually a disk's, and not woken by a
    /// signal.
    Uninterruptible,
    /// `Z`: ended, and not yet waited for by its parent.
    Zombie,
    /// `T` and `t`: stopped by a signal or by a tracer.
    Stopped,
    /// `I` and `P`: a kernel thread idle, or parked.
    Idle,
    /// `X` and `x`: being taken away.
    Dead,
}

/// The status of a running process (upstream's `format_process_state`).
pub(crate) const RUNNING: Message = Message::new("Running");
/// Of a stopped one.
pub(crate) const STOPPED: Message = Message::new("Stopped");
/// Of one that ended and was not waited for.
pub(crate) const ZOMBIE: Message = Message::new("Zombie");
/// Of one waiting without being woken by a signal.
pub(crate) const UNINTERRUPTIBLE: Message = Message::new("Uninterruptible");
/// Of every other: sleeping, idle, being taken away.
pub(crate) const SLEEPING: Message = Message::new("Sleeping");

/// Every message of this module.
pub(crate) fn messages() -> Vec<Message> {
    vec![RUNNING, STOPPED, ZOMBIE, UNINTERRUPTIBLE, SLEEPING]
}

impl State {
    /// The status a person reads, upstream's words: an idle kernel thread
    /// and one being taken away read as sleeping, as libgtop gives them.
    #[must_use]
    pub const fn status(self) -> Message {
        match self {
            Self::Running => RUNNING,
            Self::Stopped => STOPPED,
            Self::Zombie => ZOMBIE,
            Self::Uninterruptible => UNINTERRUPTIBLE,
            Self::Sleeping | Self::Idle | Self::Dead => SLEEPING,
        }
    }

    /// The state the kernel's letter says, if it is one.
    #[must_use]
    pub(crate) const fn of_letter(letter: u8) -> Option<Self> {
        Some(match letter {
            b'R' => Self::Running,
            b'S' => Self::Sleeping,
            b'D' => Self::Uninterruptible,
            b'Z' => Self::Zombie,
            b'T' | b't' => Self::Stopped,
            b'I' | b'P' => Self::Idle,
            b'X' | b'x' => Self::Dead,
            _ => return None,
        })
    }
}

/// What the file says of a process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stat {
    /// Its ID.
    pub pid: u32,
    /// Its name, `comm`: at most 15 bytes of its program's name, or what it
    /// set, made text lossily.
    pub name: String,
    /// Its state.
    pub state: State,
    /// Its parent's ID; nought for the first process and the kernel's
    /// own threads' parent.
    pub parent: u32,
    /// The processor time it spent in user mode, in clock ticks.
    pub user_ticks: u64,
    /// The processor time it spent in the kernel, in clock ticks.
    pub system_ticks: u64,
    /// The kernel's priority of it: for a process of the normal
    /// scheduler its nice value plus twenty, for a real-time one the
    /// negated real-time priority less one.
    pub priority: i64,
    /// Its nice value, from -20, the most favoured, to 19.
    pub nice: i32,
    /// When it started, in clock ticks after the machine booted: with its
    /// ID, what tells it apart from a later process given the same ID.
    pub start_ticks: u64,
}

/// The fields after the name, counted from the state (the file's third
/// field) as nought: the parent's, the processor times', the priority's,
/// the nice value's and the start's.
const PARENT: usize = 1;
const USER_TICKS: usize = 11;
const SYSTEM_TICKS: usize = 12;
const PRIORITY: usize = 15;
const NICE: usize = 16;
const START_TICKS: usize = 19;

/// Reads the file.
///
/// # Errors
///
/// [`Error::Malformed`] where the bytes are not one process's line.
pub fn read(written: &[u8]) -> Result<Stat, Error> {
    let malformed = |why| Error::Malformed { file: FILE, why };
    let open = written
        .iter()
        .position(|byte| *byte == b'(')
        .ok_or_else(|| malformed("it has no name in parentheses"))?;
    let close = written
        .iter()
        .rposition(|byte| *byte == b')')
        .filter(|close| *close > open)
        .ok_or_else(|| malformed("its name is not closed"))?;
    let pid = written[..open]
        .strip_suffix(b" ")
        .and_then(number)
        .ok_or_else(|| malformed("it does not begin with a process ID"))?;
    let name = String::from_utf8_lossy(&written[open + 1..close]).into_owned();
    let rest = written[close + 1..]
        .strip_suffix(b"\n")
        .unwrap_or(&written[close + 1..]);
    let after: Vec<&[u8]> = fields(rest).collect();
    if after.len() <= START_TICKS {
        return Err(malformed("it ends before the process's start"));
    }
    let state = match after[0] {
        [letter] => State::of_letter(*letter),
        _ => None,
    }
    .ok_or_else(|| malformed("its state is no state the kernel writes"))?;
    let unsigned =
        |at: usize| number::<u64>(after[at]).ok_or_else(|| malformed("a count is no number"));
    let parent = number::<u32>(after[PARENT]).ok_or_else(|| malformed("a count is no number"))?;
    let priority =
        signed::<i64>(after[PRIORITY]).ok_or_else(|| malformed("its priority is no number"))?;
    let nice = signed::<i32>(after[NICE])
        .filter(|nice| (-20..=19).contains(nice))
        .ok_or_else(|| malformed("its nice value is none the kernel gives"))?;
    Ok(Stat {
        pid,
        name,
        state,
        parent,
        user_ticks: unsigned(USER_TICKS)?,
        system_ticks: unsigned(SYSTEM_TICKS)?,
        priority,
        nice,
        start_ticks: unsigned(START_TICKS)?,
    })
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::prelude::{any, prop_assert_eq, proptest};

    use super::{Error, Stat, State, read};

    /// A line as Linux 6.12 writes it, for a shell.
    const SHELL: &[u8] = b"4242 (bash) S 4200 4242 4242 34816 4300 4194560 4313 22795 0 3 7 5 21 9 20 0 1 0 123456 8970240 1365 18446744073709551615 1 1 0 0 0 0 65536 3686404 1266761467 0 0 0 17 3 0 0 0 0 0 0 0 0 0 0 0 0 0\n";

    /// The line of a process named `name`, otherwise [`SHELL`]'s.
    fn named(name: &[u8]) -> Vec<u8> {
        let mut line = b"7 (".to_vec();
        line.extend_from_slice(name);
        line.extend_from_slice(&SHELL[b"4242 (bash".len()..]);
        line
    }

    #[test]
    fn a_line_the_kernel_writes_is_read_field_by_field() {
        assert_eq!(
            read(SHELL).expect("a line"),
            Stat {
                pid: 4242,
                name: "bash".to_owned(),
                state: State::Sleeping,
                parent: 4200,
                user_ticks: 7,
                system_ticks: 5,
                priority: 20,
                nice: 0,
                start_ticks: 123_456,
            }
        );
    }

    #[test]
    fn a_name_is_read_to_the_last_parenthesis() {
        let read = read(&named(b"a) R 1 (x)")).expect("a line");
        assert_eq!(read.name, "a) R 1 (x)");
        assert_eq!(read.state, State::Sleeping);
        assert_eq!(read.start_ticks, 123_456);
        assert_eq!(super::read(&named(b"")).expect("a line").name, "");
        assert_eq!(
            super::read(&named(b"\xff\n")).expect("a line").name,
            "\u{fffd}\n"
        );
    }

    #[test]
    fn every_letter_the_kernel_writes_is_a_state() {
        for (letter, state) in [
            (b'R', State::Running),
            (b'S', State::Sleeping),
            (b'D', State::Uninterruptible),
            (b'Z', State::Zombie),
            (b'T', State::Stopped),
            (b't', State::Stopped),
            (b'I', State::Idle),
            (b'P', State::Idle),
            (b'X', State::Dead),
            (b'x', State::Dead),
        ] {
            assert_eq!(State::of_letter(letter), Some(state));
        }
        assert_eq!(State::of_letter(b'Q'), None);
    }

    #[test]
    fn each_state_reads_as_upstream_s_status() {
        for (state, status) in [
            (State::Running, "Running"),
            (State::Stopped, "Stopped"),
            (State::Zombie, "Zombie"),
            (State::Uninterruptible, "Uninterruptible"),
            (State::Sleeping, "Sleeping"),
            (State::Idle, "Sleeping"),
            (State::Dead, "Sleeping"),
        ] {
            assert_eq!(state.status().identifier, status);
        }
        assert_eq!(super::messages().len(), 5);
    }

    #[test]
    fn a_line_that_is_no_process_s_is_refused_with_why() {
        let line = String::from_utf8_lossy(SHELL).into_owned();
        for (written, why) in [
            ("4242 bash S".to_owned(), "it has no name in parentheses"),
            ("4242 (bash S".to_owned(), "its name is not closed"),
            (") 4242 (bash S".to_owned(), "its name is not closed"),
            (
                line.replacen("4242 ", "", 1),
                "it does not begin with a process ID",
            ),
            (
                line.replacen("4242 (", "x (", 1),
                "it does not begin with a process ID",
            ),
            (
                "4242 (bash) S 1 2 3\n".to_owned(),
                "it ends before the process's start",
            ),
            (
                line.replace(") S ", ") Q "),
                "its state is no state the kernel writes",
            ),
            (
                line.replace(") S ", ") SS "),
                "its state is no state the kernel writes",
            ),
            (line.replace(" 7 5 21 ", " x 5 21 "), "a count is no number"),
            (line.replace(" 123456 ", " x "), "a count is no number"),
            (line.replace(") S 4200 ", ") S x "), "a count is no number"),
            (
                line.replace(" 20 0 1 0 ", " x 0 1 0 "),
                "its priority is no number",
            ),
            (
                line.replace(" 20 0 1 0 ", " 20 -21 1 0 "),
                "its nice value is none the kernel gives",
            ),
            (
                line.replace(" 20 0 1 0 ", " 20 x 1 0 "),
                "its nice value is none the kernel gives",
            ),
        ] {
            assert_eq!(
                read(written.as_bytes()),
                Err(Error::Malformed {
                    file: "/proc/<pid>/stat",
                    why
                }),
                "{written}"
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_name_reads_back_whole_with_the_fields_after_it(
            name in vec(any::<u8>(), 0..32),
            pid in 1_u32..=4_194_304,
            start in any::<u64>(),
        ) {
            let mut line = format!("{pid} (").into_bytes();
            line.extend_from_slice(&name);
            line.extend_from_slice(
                format!(") R 1 0 0 0 0 0 0 0 0 0 3 4 0 0 20 -5 2 0 {start} 0 0\n").as_bytes(),
            );
            let read = read(&line).expect("a line");
            prop_assert_eq!(read.name, String::from_utf8_lossy(&name).into_owned());
            prop_assert_eq!(read.pid, pid);
            prop_assert_eq!(read.state, State::Running);
            prop_assert_eq!((read.user_ticks, read.system_ticks), (3, 4));
            prop_assert_eq!(read.start_ticks, start);
            prop_assert_eq!((read.parent, read.priority, read.nice), (1, 20, -5));
        }

        #[test]
        fn any_stat_bytes_parse_or_are_refused(bytes in vec(any::<u8>(), 0..256)) {
            let _ = read(&bytes);
        }
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later

//! The Processes page's table: each process of a [`Sample`] as a row, its
//! processor share and its storage rates taken from the sample before
//! (upstream's `src/proctable.cpp`, `update_info`), and which rows are shown,
//! how a search matches them and how a column orders them.

use std::cmp::Ordering;
use std::str::FromStr;

use atomos_matching::folded;

use crate::accounts::Accounts;
use crate::proc::stat::State;
use crate::ratio::{fraction, real};
use crate::sample::{ProcessSample, Sample};

/// A row of the table.
#[derive(Debug, Clone, PartialEq)]
pub struct Process {
    /// Its ID.
    pub pid: u32,
    /// Its name ([`name`]).
    pub name: String,
    /// Its real user ID.
    pub uid: u32,
    /// Its user's account name, or the number where there is none.
    pub user: String,
    /// Its state: running where it used the processor since the sample
    /// before, whatever the kernel's letter said at the moment it was read
    /// (upstream's #606579), so that a busy process is not shown asleep.
    pub state: State,
    /// Its share of all the processors' time since the sample before, in
    /// percent of the whole machine -- upstream's default ("Divide CPU
    /// usage by CPU count") -- from nought to a hundred; nought in the
    /// first sample.
    pub cpu: f64,
    /// Its memory, upstream's Memory column: resident less shared, in
    /// bytes.
    pub memory: u64,
    /// The bytes a second it read since the sample before.
    pub disk_read: Option<f64>,
    /// The bytes a second it wrote since the sample before.
    pub disk_write: Option<f64>,
    /// When it started, in clock ticks after boot.
    pub start_ticks: u64,
    /// Its command line, the arguments joined by spaces.
    pub arguments: String,
}

/// The rows of `current`, in the order of their IDs, each set against its
/// own row of `previous` -- the same ID and start -- where there is one.
#[must_use]
pub fn table(previous: Option<&Sample>, current: &Sample, accounts: &Accounts) -> Vec<Process> {
    let elapsed = previous.map(|previous| Elapsed::between(previous, current));
    current
        .processes
        .iter()
        .map(|process| {
            let before = previous.and_then(|previous| {
                previous
                    .processes
                    .binary_search_by_key(&process.stat.pid, |before| before.stat.pid)
                    .ok()
                    .map(|at| &previous.processes[at])
                    .filter(|before| before.stat.start_ticks == process.stat.start_ticks)
            });
            row(process, before, elapsed.unwrap_or_default(), accounts)
        })
        .collect()
}

/// The time between two samples: the processors' ticks, all of them
/// together, and the seconds.
#[derive(Debug, Clone, Copy, Default)]
struct Elapsed {
    ticks: u64,
    seconds: f64,
}

impl Elapsed {
    fn between(previous: &Sample, current: &Sample) -> Self {
        let centiseconds = current
            .uptime
            .centiseconds
            .saturating_sub(previous.uptime.centiseconds);
        Self {
            ticks: current
                .cpus
                .total
                .total()
                .saturating_sub(previous.cpus.total.total()),
            seconds: real(centiseconds) / 100.0,
        }
    }
}

/// One process's row.
fn row(
    process: &ProcessSample,
    before: Option<&ProcessSample>,
    elapsed: Elapsed,
    accounts: &Accounts,
) -> Process {
    let stat = &process.stat;
    let cpu_ticks = stat.user_ticks.saturating_add(stat.system_ticks);
    let used = before.map_or(0, |before| {
        cpu_ticks.saturating_sub(
            before
                .stat
                .user_ticks
                .saturating_add(before.stat.system_ticks),
        )
    });
    let cpu = fraction(used, elapsed.ticks) * 100.0;
    let rate = |now: Option<u64>, then: Option<u64>| match (now, then) {
        (Some(now), Some(then)) if elapsed.seconds > 0.0 => {
            Some(real(now.saturating_sub(then)) / elapsed.seconds)
        }
        (Some(_), _) => Some(0.0),
        (None, _) => None,
    };
    let io = process.io;
    let io_before = before.and_then(|before| before.io);
    Process {
        pid: stat.pid,
        name: name(&stat.name, &process.arguments),
        uid: process.uid,
        user: accounts.name_of(process.uid),
        state: if used > 0 { State::Running } else { stat.state },
        cpu,
        memory: process.resident.saturating_sub(process.shared),
        disk_read: rate(
            io.map(|io| io.read_bytes),
            io_before.map(|io| io.read_bytes),
        ),
        disk_write: rate(
            io.map(|io| io.write_bytes),
            io_before.map(|io| io.write_bytes),
        ),
        start_ticks: stat.start_ticks,
        arguments: process.arguments.join(" "),
    }
}

/// A process's name as upstream's `get_process_name` makes it: the kernel
/// keeps only the first 15 bytes of a program's name, so where the last
/// part of the first or second argument -- the program, or the script an
/// interpreter runs -- begins with that name, it is the name in full.
#[must_use]
pub fn name(comm: &str, arguments: &[String]) -> String {
    arguments
        .iter()
        .take(2)
        .map(|argument| base_name(argument))
        .find(|base| base.starts_with(comm))
        .map_or_else(|| comm.to_owned(), str::to_owned)
}

/// The last part of a path, as `g_path_get_basename` gives it: trailing
/// slashes passed over, `/` for slashes alone and `.` for nothing.
fn base_name(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    match (trimmed.rsplit('/').next(), path.is_empty()) {
        (_, true) => ".",
        (Some("") | None, false) => "/",
        (Some(base), false) => base,
    }
}

/// Whose processes the table shows (upstream's `show-whose-processes`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Shown {
    /// Every process.
    All,
    /// The person's own: upstream's default.
    #[default]
    Mine,
    /// Those running, or that used the processor since the sample before.
    Active,
}

/// A word that names no [`Shown`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("\"{word}\" names no choice of whose processes are shown: all, user or active")]
pub struct Unknown {
    /// The word.
    pub word: String,
}

impl Shown {
    /// The word upstream's setting stores it as.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Mine => "user",
            Self::Active => "active",
        }
    }

    /// Whether `process` is shown to the person whose user ID is `own_uid`.
    #[must_use]
    pub fn shows(self, process: &Process, own_uid: u32) -> bool {
        match self {
            Self::All => true,
            Self::Mine => process.uid == own_uid,
            Self::Active => process.state == State::Running,
        }
    }
}

impl FromStr for Shown {
    type Err = Unknown;

    fn from_str(word: &str) -> Result<Self, Unknown> {
        [Self::All, Self::Mine, Self::Active]
            .into_iter()
            .find(|shown| shown.word() == word)
            .ok_or_else(|| Unknown {
                word: word.to_owned(),
            })
    }
}

/// Whether `process` matches what a person typed in the search, as
/// upstream's `iter_matches_search_key` does: the query split at bars and
/// white space into words -- any white space, as the desktop's one
/// matching splits, where upstream splits at the ASCII space -- and a row
/// matched where any word is in its name, its user, its ID or its command
/// line, case and accents aside by the desktop's one folding ([`atomos_matching::folded`], decision 0205),
/// where upstream lowers case alone. Upstream joins the words into a
/// regular expression and falls back to the words escaped where that is
/// none; a person types words, so they are matched as written, and `c++`
/// or `[kworker` match rather than fall back. A word that folds to
/// nothing, a mark alone, is no word.
#[must_use]
pub fn matches(process: &Process, query: &str) -> bool {
    let mut words = query
        .split(|character: char| character == '|' || character.is_whitespace())
        .map(folded)
        .filter(|word| !word.is_empty())
        .peekable();
    if words.peek().is_none() {
        return true;
    }
    let pid = process.pid.to_string();
    let fields = [
        folded(&process.name),
        folded(&process.user),
        pid,
        folded(&process.arguments),
    ];
    words.any(|word| fields.iter().any(|field| field.contains(&word)))
}

/// A column of the table, which the table may be ordered by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Column {
    /// The name.
    Name,
    /// The processor share.
    Cpu,
    /// The ID.
    Pid,
    /// The memory.
    Memory,
    /// The bytes read a second.
    DiskRead,
    /// The bytes written a second.
    DiskWrite,
}

/// How `column` orders `one` before `other`, ascending: text by its
/// letters, case aside, then as written; numbers by value, a rate the
/// person may not know lowest; and rows that are equal there by
/// their IDs, so that the order never depends on the order the rows came
/// in.
#[must_use]
pub fn compare(column: Column, one: &Process, other: &Process) -> Ordering {
    let text = |one: &str, other: &str| {
        one.to_lowercase()
            .cmp(&other.to_lowercase())
            .then_with(|| one.cmp(other))
    };
    let by = match column {
        Column::Name => text(&one.name, &other.name),
        Column::Cpu => one.cpu.total_cmp(&other.cpu),
        Column::Pid => Ordering::Equal,
        Column::Memory => one.memory.cmp(&other.memory),
        Column::DiskRead => rates(one.disk_read, other.disk_read),
        Column::DiskWrite => rates(one.disk_write, other.disk_write),
    };
    by.then_with(|| one.pid.cmp(&other.pid))
}

/// Two rates, one the person may not know lowest.
fn rates(one: Option<f64>, other: Option<f64>) -> Ordering {
    match (one, other) {
        (Some(one), Some(other)) => one.total_cmp(&other),
        (one, other) => one.is_some().cmp(&other.is_some()),
    }
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;

    use super::{Column, Process, Shown, Unknown, base_name, compare, matches, name, rates};
    use crate::proc::stat::State;

    fn process(pid: u32, name: &str) -> Process {
        Process {
            pid,
            name: name.to_owned(),
            uid: 1000,
            user: "ada".to_owned(),
            state: State::Sleeping,
            cpu: 0.0,
            memory: 0,
            disk_read: None,
            disk_write: None,
            start_ticks: 1,
            arguments: String::new(),
        }
    }

    fn strings(arguments: &[&str]) -> Vec<String> {
        arguments
            .iter()
            .map(|argument| (*argument).to_owned())
            .collect()
    }

    #[test]
    fn a_name_cut_by_the_kernel_is_taken_whole_from_the_arguments() {
        assert_eq!(
            name(
                "gnome-system-mo",
                &strings(&["/usr/bin/gnome-system-monitor"])
            ),
            "gnome-system-monitor"
        );
        assert_eq!(
            name(
                "update-notifie",
                &strings(&["/usr/bin/python3", "/usr/lib/update-notifier"])
            ),
            "update-notifier"
        );
        assert_eq!(name("bash", &strings(&["-bash"])), "bash");
        assert_eq!(name("kworker/0:1", &[]), "kworker/0:1");
        assert_eq!(name("a", &strings(&["x", "y", "/a/abc"])), "a");
        assert_eq!(base_name("/usr/bin/"), "bin");
        assert_eq!(base_name("///"), "/");
        assert_eq!(base_name(""), ".");
        assert_eq!(base_name("plain"), "plain");
    }

    #[test]
    fn whose_processes_are_shown_follows_the_choice() {
        let mut other = process(2, "sshd");
        other.uid = 0;
        let mut running = process(3, "cc1");
        running.state = State::Running;
        let mine = process(1, "bash");
        assert!(Shown::All.shows(&other, 1000));
        assert!(Shown::Mine.shows(&mine, 1000));
        assert!(!Shown::Mine.shows(&other, 1000));
        assert!(Shown::Active.shows(&running, 1000));
        assert!(!Shown::Active.shows(&mine, 1000));
        assert_eq!(Shown::default(), Shown::Mine);
        for shown in [Shown::All, Shown::Mine, Shown::Active] {
            assert_eq!(shown.word().parse::<Shown>(), Ok(shown));
        }
        let unknown = "mine".parse::<Shown>().expect_err("no choice");
        assert_eq!(
            unknown,
            Unknown {
                word: "mine".to_owned()
            }
        );
        assert_eq!(
            unknown.to_string(),
            "\"mine\" names no choice of whose processes are shown: all, user or active"
        );
    }

    #[test]
    fn a_search_matches_any_word_in_any_field_case_aside() {
        let mut row = process(4242, "Firefox");
        row.arguments = "/usr/lib/firefox/firefox -contentproc".to_owned();
        assert!(matches(&row, ""));
        assert!(matches(&row, "  |"));
        assert!(matches(&row, "fire"));
        assert!(matches(&row, "FIREFOX"));
        assert!(matches(&row, "ADA"));
        assert!(matches(&row, "424"));
        assert!(matches(&row, "contentproc"));
        assert!(matches(&row, "nothing|fox"));
        assert!(matches(&row, "nothing fox"));
        assert!(!matches(&row, "chromium"));
        assert!(!matches(&row, "c++"));
        // Accents fold away either way round, as the desktop's every
        // search folds them; a mark alone is no word.
        let mut accented = process(7, "Caf\u{e9}");
        accented.user = "J\u{fc}rgen".to_owned();
        assert!(matches(&accented, "cafe"));
        assert!(matches(&accented, "JURGEN"));
        assert!(matches(&row, "f\u{ee}refox"));
        assert!(matches(&row, "\u{301}"));
        assert!(!matches(&row, "\u{301} chromium"));
        // Any white space parts words, the ideographic space too; a space
        // the folding makes, of the spacing diaeresis, does not.
        assert!(matches(&row, "nothing\u{3000}fox"));
        assert!(
            matches(&accented, "\u{3000}"),
            "white space alone keeps all"
        );
        assert!(!matches(&row, "nothing\u{a8}fox"));
    }

    #[test]
    fn a_column_orders_by_its_values_then_by_id() {
        let mut one = process(1, "b");
        let mut other = process(2, "B");
        assert_eq!(compare(Column::Name, &one, &other), Ordering::Greater);
        assert_eq!(compare(Column::Name, &other, &one), Ordering::Less);
        assert_eq!(compare(Column::Pid, &one, &other), Ordering::Less);
        one.cpu = 2.0;
        assert_eq!(compare(Column::Cpu, &one, &other), Ordering::Greater);
        one.disk_read = None;
        other.disk_read = Some(0.0);
        assert_eq!(compare(Column::DiskRead, &one, &other), Ordering::Less);
        for column in [Column::Memory, Column::DiskWrite] {
            assert_eq!(compare(column, &one, &other), Ordering::Less, "{column:?}");
        }
        assert_eq!(rates(Some(1.0), Some(2.0)), Ordering::Less);
        assert_eq!(rates(Some(1.0), None), Ordering::Greater);
        assert_eq!(rates(None, None), Ordering::Equal);
    }
}

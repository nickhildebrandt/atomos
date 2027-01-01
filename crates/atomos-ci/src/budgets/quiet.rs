// SPDX-License-Identifier: Apache-2.0

//! Whether the machine is quiet: the share of its processors' time that ran
//! anything but their idle task over a window, as the kernel counts it, and
//! the processes that ran the most meanwhile -- what the `budgets` stage
//! waits for before it begins and before each program, and names where it
//! never comes.
//!
//! The machine's load, `/proc/loadavg`, is no measure of it: it counts the
//! tasks that want a processor, averaged over a minute that lags, and a
//! load of thousands was once read at 41 % of the processors busy
//! (2026-12-26). So the stage reads the processors' own counts,
//! `/proc/stat`'s first line -- the ticks all processors spent in each
//! state since the start -- at the window's two ends: its busy time is
//! every state's but the idle and the wait for input and output. No event
//! says that a machine stays idle; the kernel only counts its time, so the
//! window is the measurement's own span. Where it is not quiet, each
//! process's own user and system ticks at the same two ends say which ran:
//! the stage owns its machine, and the processes of other users are as
//! much its concern as its own. The machine's account is read by the one
//! reader of it, `atomos_syscall_process::processor_ticks`, a process's by
//! the one reader of it, [`atomos_syscall_process::processor_time`].

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_syscall_process::processor_ticks::{self, Ticks};
use atomos_syscall_process::processor_time;

/// The span the machine's time is measured over: ten seconds, a tenth of
/// the step's shortest program and long enough for a timer's work of a
/// second's period to show.
pub const WINDOW: Duration = Duration::from_secs(10);

/// The most of the processors' time, in thousandths, that may have run
/// anything while the machine is still quiet: a hundredth -- on the
/// release machine's 64 processors, two thirds of one busy, which a
/// program held to one processor beside it meets on no other thread of its
/// core but by chance a hundredth of the time.
pub const MOST_BUSY: u64 = 10;

/// The processes named where the machine is not quiet.
const NAMED: usize = 10;

/// What a window measured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Window {
    /// The thousandths of the processors' time that ran anything.
    pub busy: u64,
    /// The processes that ran the most meanwhile, the most first: each
    /// process's ID, its name and its ticks in the window.
    pub busiest: Vec<(u32, String, u64)>,
    /// The most of the processors' time, in thousandths, that may have run
    /// anything while the machine is quiet: [`MOST_BUSY`] unless the wait
    /// names its own ([`waited_below`]).
    pub most: u64,
}

impl Window {
    /// The window between two readings of the machine: `before` and
    /// `after` its ticks, `then` and `now` each process's.
    #[must_use]
    pub fn between(
        before: Ticks,
        after: Ticks,
        then: &BTreeMap<u32, (String, u64)>,
        now: &BTreeMap<u32, (String, u64)>,
    ) -> Self {
        let all = after.all.saturating_sub(before.all).max(1);
        let busy = after.busy.saturating_sub(before.busy) * 1000 / all;
        let mut busiest: Vec<(u32, String, u64)> = now
            .iter()
            .map(|(pid, (name, ticks))| {
                let before = then.get(pid).map_or(0, |(_, ticks)| *ticks);
                (*pid, name.clone(), ticks.saturating_sub(before))
            })
            .filter(|(_, _, ticks)| *ticks > 0)
            .collect();
        busiest.sort_by(|a, b| b.2.cmp(&a.2).then(a.0.cmp(&b.0)));
        busiest.truncate(NAMED);
        Self {
            busy,
            busiest,
            most: MOST_BUSY,
        }
    }

    /// Whether the machine was quiet in it: [`Window::most`] busy at the
    /// most.
    #[must_use]
    pub fn quiet(&self) -> bool {
        self.busy <= self.most
    }
}

impl fmt::Display for Window {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let named: Vec<String> = self
            .busiest
            .iter()
            .map(|(pid, name, ticks)| format!("{name} ({pid}) {ticks} ticks"))
            .collect();
        let busiest = if named.is_empty() {
            "no process ran a tick".to_owned()
        } else {
            format!("the busiest: {}", named.join(", "))
        };
        write!(
            formatter,
            "{}.{} % of the processors' time busy, {}.{} % at the most; {busiest}",
            self.busy / 10,
            self.busy % 10,
            self.most / 10,
            self.most % 10
        )
    }
}

/// Where the kernel says the machine's processes and times.
pub const PROC: &str = "/proc";

atomos_error::error! {
    /// Why the machine's time could not be measured, or why the wait for it to
    /// be quiet ended.
    #[derive(Debug)]
    pub enum Error {
        /// A file of the kernel's could not be read.
        #[error("{} could not be read", path.display())]
        Unread {
            /// The file.
            path: PathBuf,
            /// What reading it met.
            #[source]
            source: std::io::Error,
        },
        /// `/proc/stat`'s first line is not of its form.
        #[error("{}'s first line is not of its form", path.display())]
        Unformed {
            /// The file.
            path: PathBuf,
        },
        /// The processes could not be listed.
        #[error("{} could not be listed", path.display())]
        Unlisted {
            /// The directory.
            path: PathBuf,
            /// What listing it met.
            #[source]
            source: std::io::Error,
        },
        /// The wait was ended by a signal to the process before a window was
        /// quiet.
        #[error("the wait for a quiet machine was ended by a signal")]
        Ended,
        /// No window before the wait's end was quiet.
        #[error(
            "the machine was not quiet within {} s: in the last {} s, {last}",
            waited.as_secs(),
            WINDOW.as_secs()
        )]
        Busy {
            /// How long it waited.
            waited: Duration,
            /// The last window measured.
            last: Window,
        },
    }
}

/// The machine's ticks now, as `proc`'s `stat` says them.
///
/// # Errors
///
/// The file could not be read, or is not of its form.
pub fn ticks(proc: &Path) -> Result<Ticks, Error> {
    let path = proc.join("stat");
    match std::fs::read_to_string(&path) {
        Ok(stat) => processor_ticks::read(&stat).ok_or(Error::Unformed { path }),
        Err(source) => Err(Error::Unread { path, source }),
    }
}

/// Every process's name and ticks now, by its ID, as `proc` lists them:
/// those that end between the listing and their reading are passed over.
///
/// # Errors
///
/// `proc` could not be listed.
pub fn processes(proc: &Path) -> Result<BTreeMap<u32, (String, u64)>, Error> {
    let entries = std::fs::read_dir(proc).map_err(|source| Error::Unlisted {
        path: proc.to_owned(),
        source,
    })?;
    Ok(entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let pid: u32 = entry.file_name().to_str()?.parse().ok()?;
            let stat = std::fs::read_to_string(entry.path().join("stat")).ok()?;
            let process = processor_time::process(&stat)?;
            Some((pid, (process.name, process.own)))
        })
        .collect())
}

/// One window of `span` measured on the machine `proc` says.
///
/// # Errors
///
/// What [`ticks`] or [`processes`] met.
pub fn measured(proc: &Path, span: Duration) -> Result<Window, Error> {
    let (before, then) = (ticks(proc)?, processes(proc)?);
    #[expect(
        clippy::disallowed_methods,
        reason = "the window the machine's busy time is measured over: no event says that a \
                  machine stays idle, the kernel only counts its processors' time, and the span \
                  is the measurement's own"
    )]
    std::thread::sleep(span);
    let after = ticks(proc)?;
    Ok(Window::between(before, after, &then, &processes(proc)?))
}

/// The first quiet window of those `measure` measures one after another,
/// each said to `say`, until `until`.
///
/// # Errors
///
/// [`Error::Busy`] where no window before `until` was quiet, with the last;
/// what `measure` met.
pub fn waited(
    until: Instant,
    say: &mut dyn FnMut(&str),
    measure: &mut dyn FnMut() -> Result<Window, Error>,
) -> Result<Window, Error> {
    waited_below(until, MOST_BUSY, say, measure)
}

/// The first window of those `measure` measures one after another, each
/// said to `say`, until `until`, in which the machine was busy `most`
/// thousandths of its processors' time at the most ([`waited`]).
///
/// # Errors
///
/// [`Error::Busy`] where no window before `until` was busy so little, with
/// the last; what `measure` met.
pub fn waited_below(
    until: Instant,
    most: u64,
    say: &mut dyn FnMut(&str),
    measure: &mut dyn FnMut() -> Result<Window, Error>,
) -> Result<Window, Error> {
    let began = Instant::now();
    loop {
        let window = Window { most, ..measure()? };
        if window.quiet() {
            say(&format!("quiet: {window}"));
            return Ok(window);
        }
        say(&format!("not quiet yet: {window}"));
        if Instant::now() + WINDOW > until {
            return Err(Error::Busy {
                waited: began.elapsed(),
                last: window,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::{Duration, Instant};

    use atomos_syscall_process::processor_ticks::Ticks;
    use atomos_testkit::timeout::Timeout;

    use super::{Error, MOST_BUSY, Window, waited};

    /// The machine's ticks, `busy` of `all`, on one processor.
    fn machine(busy: u64, all: u64) -> Ticks {
        Ticks {
            busy,
            all,
            processors: 1,
        }
    }

    fn named(rows: &[(u32, &str, u64)]) -> BTreeMap<u32, (String, u64)> {
        rows.iter()
            .map(|(pid, name, ticks)| (*pid, ((*name).to_owned(), *ticks)))
            .collect()
    }

    /// Verifies: REQ-CI-6086. Technique: boundary (a hundredth of the
    /// processors' time busy, and a thousandth more). Oracle: specification
    /// -- the machine is quiet with a hundredth busy at the most, and the
    /// busiest processes are named, the most first.
    #[test]
    fn a_window_is_quiet_at_a_hundredth_busy_and_names_its_busiest() {
        let before = machine(0, 0);
        let then = named(&[(7, "kworker", 3), (9, "ended", 1), (12, "idle", 5)]);
        let now = named(&[
            (7, "kworker", 4),
            (12, "idle", 5),
            (40, "cargo", 6),
            (41, "rustc", 6),
        ]);
        let quiet = Window::between(before, machine(10, 1000), &then, &now);
        assert_eq!(quiet.busy, MOST_BUSY);
        assert!(quiet.quiet());
        assert_eq!(
            quiet.busiest,
            [
                (40, "cargo".to_owned(), 6),
                (41, "rustc".to_owned(), 6),
                (7, "kworker".to_owned(), 1)
            ]
        );
        let busy = Window::between(before, machine(11, 1000), &then, &now);
        assert!(!busy.quiet());
        assert_eq!(
            busy.to_string(),
            "1.1 % of the processors' time busy, 1.0 % at the most; the busiest: cargo (40) 6 \
             ticks, rustc (41) 6 ticks, kworker (7) 1 ticks"
        );
        let idle = Window::between(before, machine(0, 0), &then, &then);
        assert_eq!(
            idle.to_string(),
            "0.0 % of the processors' time busy, 1.0 % at the most; no process ran a tick"
        );
    }

    /// Verifies: REQ-CI-6086. Technique: partition (this machine's kernel,
    /// a directory of made-up processes, one that is no such directory).
    /// Oracle: the kernel's own counts, and the files written.
    #[test]
    fn a_window_is_measured_from_the_kernel_s_counts_and_its_processes() {
        let proc = std::path::Path::new(super::PROC);
        let measured = super::measured(proc, Duration::from_millis(20)).expect("measured");
        assert!(measured.busy <= 1000, "{measured}");
        let own = super::processes(proc).expect("listed");
        assert!(own.contains_key(&std::process::id()));
        let made = tempfile::tempdir().expect("a directory");
        std::fs::write(
            made.path().join("stat"),
            "cpu  1 0 0 99 0 0 0 0 0 0\ncpu0 1 0 0 99 0 0 0 0 0 0\n",
        )
        .expect("written");
        for (pid, stat) in [
            ("7", "7 (a b) S 1 1 1 0 -1 0 0 0 0 0 3 4 0 0"),
            ("8", "8 (cut"),
            ("x", ""),
        ] {
            std::fs::create_dir(made.path().join(pid)).expect("made");
            std::fs::write(made.path().join(pid).join("stat"), stat).expect("written");
        }
        std::fs::create_dir(made.path().join("9")).expect("made");
        assert_eq!(
            super::ticks(made.path()).ok(),
            Some(Ticks {
                busy: 1,
                all: 100,
                processors: 1
            })
        );
        assert_eq!(
            super::processes(made.path()).ok(),
            Some(named(&[(7, "a b", 7)]))
        );
        let gone = made.path().join("gone");
        let said = |result: Result<(), Error>| result.map_err(|error| atomos_error::said(&error));
        assert!(
            said(super::ticks(&gone).map(drop)).is_err_and(|why| why.contains("could not be read"))
        );
        assert!(
            said(super::processes(&gone).map(drop))
                .is_err_and(|why| why.contains("could not be listed"))
        );
        assert!(super::measured(&gone, Duration::ZERO).is_err());
        std::fs::write(made.path().join("stat"), "intr 1\n").expect("written");
        assert!(
            said(super::ticks(made.path()).map(drop))
                .is_err_and(|why| why.contains("not of its form"))
        );
        // A count past what the kernel writes is no account, as the bench
        // reads it too (`processor_ticks`), never a sum that wraps.
        std::fs::write(
            made.path().join("stat"),
            "cpu  18446744073709551615 1 0 0 0 0 0 0 0 0\ncpu0 1 0 0 0 0 0 0 0 0 0\n",
        )
        .expect("written");
        assert!(
            said(super::ticks(made.path()).map(drop))
                .is_err_and(|why| why.contains("not of its form"))
        );
    }

    fn window(busy: u64) -> Window {
        Window {
            busy,
            busiest: vec![(40, "cargo".to_owned(), 600)],
            most: MOST_BUSY,
        }
    }

    /// Verifies: REQ-CI-6086. Technique: partition (quiet at once, after a
    /// busy window, never before the wait's end, the machine unreadable).
    /// Oracle: specification -- the stage begins in the first quiet window
    /// and is red where none comes, naming what ran.
    #[test]
    fn the_wait_ends_in_the_first_quiet_window_or_at_its_end_naming_what_ran() {
        let mut said = Vec::new();
        let far = Instant::now() + Timeout::Answer.duration();
        let mut windows = vec![window(5), window(400)];
        let found = waited(far, &mut |line| said.push(line.to_owned()), &mut || {
            windows.pop().ok_or_else(|| Error::Unformed {
                path: "no more".into(),
            })
        });
        assert_eq!(found.ok(), Some(window(5)));
        assert_eq!(said.len(), 2);
        assert!(said[0].starts_with("not quiet yet: 40.0 %"), "{said:?}");
        assert!(said[1].starts_with("quiet: 0.5 %"), "{said:?}");
        let Err(Error::Busy { last, .. }) =
            waited(Instant::now(), &mut |_| {}, &mut || Ok(window(400)))
        else {
            panic!("a busy machine waited out");
        };
        assert_eq!(last, window(400));
        let busy = Error::Busy {
            waited: crate::budgets::QUIET_WITHIN,
            last: window(400),
        };
        assert_eq!(
            atomos_error::said(&busy),
            "the machine was not quiet within 600 s: in the last 10 s, 40.0 % of the processors' \
             time busy, 1.0 % at the most; the busiest: cargo (40) 600 ticks"
        );
        let unread = waited(far, &mut |_| {}, &mut || {
            Err(Error::Unformed {
                path: "/proc/stat".into(),
            })
        });
        assert!(matches!(unread, Err(Error::Unformed { .. })));
    }
}

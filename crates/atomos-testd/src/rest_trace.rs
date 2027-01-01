// SPDX-License-Identifier: Apache-2.0

//! `trace-rest <seconds> <person>`: a desktop's rest traced by the kernel,
//! as root in a QEMU test's guest -- the guest's half of the desktop
//! session's claim that an untouched desktop draws nothing and wakes
//! little (`crates/atomos-cli/tests/acceptance/desktop_wakeups.rs` reads
//! what it says).
//!
//! It records through the project's one recorder
//! ([`atomos_frametrace::tracefs::Tracefs::recording`]), with the
//! events that name every wakeup and its source ([`EVENTS`]) and the frame
//! trace's probes beside them, the idle task's arming of its own ticks
//! filtered out ([`FILTERS`]). The recorder takes away what a recording
//! that did not stop left first, and gives the clock and the buffer back
//! as it found them.
//!
//! Before the rest and after it every process's owner, control group and
//! threads are read from `/proc`, so that a task that ended within the rest
//! is known by the first reading. The rest itself is the measure: a window
//! of the guest's clock between the trigger's mark ([`OPENED`]) and the
//! recorder's stop mark, in which nothing of this program's runs. Nothing
//! is said until the rest is over: a line said in it would wake the
//! secure shell that carries it. Then every line at once, on standard
//! output -- `PERSON`, `BEFORE` and `AFTER` (the wall clock's seconds just
//! before the rest's mark and just before its stop's),
//! `PROCESS <pid> <uid> <control group>` and `TASK <pid> <stat>` --,
//! `TRACE`, and the trace.

use std::fmt::Write as _;
use std::io::Write;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, SystemTime};

use atomos_error::said;
use atomos_frametrace::marker::Marker;
use atomos_frametrace::tracefs::{self, GROUP, Tracefs};
use atomos_user_database::Database;

/// The events recorded, as directories under `events/`: who wakes whom,
/// and by which timer's expiry or interrupt; the work a kernel worker runs,
/// so that a wakeup it makes is named by its work's function; the tasks
/// forked; the timers armed and expiring; the interrupts by their handlers
/// and the local timer's; and the frame trace's probes, by their group.
pub(crate) const EVENTS: [&str; 11] = [
    "sched/sched_waking",
    "workqueue/workqueue_execute_start",
    "sched/sched_process_fork",
    "timer/hrtimer_start",
    "timer/hrtimer_expire_entry",
    "timer/hrtimer_expire_exit",
    "timer/timer_expire_entry",
    "timer/timer_expire_exit",
    "irq/irq_handler_entry",
    "irq_vectors/local_timer_entry",
    GROUP,
];

/// The filters set: the timers the idle task arms -- its own ticks, on
/// every processor, every few milliseconds -- left out, which would fill
/// the buffer and wake nobody.
pub(crate) const FILTERS: [(&str, &str); 1] = [("timer/hrtimer_start", "common_pid != 0")];

/// The trigger whose mark opens the rest; the recorder's stop mark closes
/// it.
pub(crate) const OPENED: &str = "rest";

/// The buffer per processor, in KiB: room for ten minutes of a desktop
/// with every app open, some 100 events a second.
const BUFFER_KIB: u32 = 32_768;

/// The longest rest asked: an hour.
const LONGEST: u64 = 3600;

/// Trace a rest as `arguments` ask, and say it on `out`.
pub(crate) fn trace_rest(arguments: &[String], out: &mut impl Write) -> ExitCode {
    crate::program::exited(
        "trace-rest",
        traced(
            arguments,
            &Machine {
                tracefs: Path::new(tracefs::ROOT),
                proc: Path::new("/proc"),
                accounts: &Database::machine(),
            },
            out,
        ),
    )
}

/// Where the machine's tracefs and processes are, and the user database
/// that names its accounts (decision 0317).
struct Machine<'a> {
    tracefs: &'a Path,
    proc: &'a Path,
    accounts: &'a Database,
}

/// The rest `arguments` ask for traced on `machine`, every line said on
/// `out` once it is over: the trace first, where it was read, then the
/// first failure of the recording.
fn traced(arguments: &[String], machine: &Machine<'_>, out: &mut impl Write) -> Result<(), String> {
    let [seconds, person] = arguments else {
        return Err("called as trace-rest <seconds> <person>".to_owned());
    };
    let seconds = seconds
        .parse::<u64>()
        .ok()
        .filter(|seconds| *seconds <= LONGEST)
        .ok_or_else(|| format!("{seconds} is no rest of 0 to {LONGEST} seconds"))?;
    let person = machine
        .accounts
        .user_by_name(person)
        .map_err(|error| said(&error))?
        .map(|record| record.uid)
        .ok_or_else(|| format!("{person} has no account"))?;
    let mut recorder = Tracefs::recording(machine.tracefs, &EVENTS, &FILTERS);
    recorder.start(BUFFER_KIB).map_err(|error| said(&error))?;
    let mut text = format!("PERSON {person}\n");
    seen(machine.proc, &mut text);
    // The wall clock just before the rest's mark and just before its
    // stop's: a turn of the minute it counts is within a second of the
    // rest or in it.
    let _ = writeln!(text, "BEFORE {}", wall_clock());
    let opened = recorder.mark(&Marker::Trigger(OPENED.to_owned()));
    // A rest whose mark was refused is no rest: nothing is waited for.
    let rest = opened
        .as_ref()
        .map_or(Duration::ZERO, |()| Duration::from_secs(seconds));
    #[expect(
        clippy::disallowed_methods,
        reason = "the rest is the measure itself, a window of the guest's clock in which \
                  nothing of the program's runs: no event ends it"
    )]
    std::thread::sleep(rest);
    let _ = writeln!(text, "AFTER {}", wall_clock());
    let stopped = recorder.stop();
    seen(machine.proc, &mut text);
    let trace = stopped.trace.map_err(|error| said(&error))?;
    text.push_str("TRACE\n");
    text.push_str(&trace);
    out.write_all(text.as_bytes())
        .map_err(|error| format!("the rest could not be said: {}", said(&error)))?;
    opened.and(stopped.teardown).map_err(|error| said(&error))
}

/// The wall clock's seconds since 1970: the minute's turns within the rest
/// are counted by it, as the bar's clock shows them.
fn wall_clock() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Every process under `proc` and its threads, said into `text`: a
/// process's owner and control group, each thread's `stat`. A process or a
/// thread gone while it is read is left out.
fn seen(proc: &Path, text: &mut String) {
    let Ok(processes) = std::fs::read_dir(proc) else {
        return;
    };
    let mut pids: Vec<u32> = processes
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
        .collect();
    pids.sort_unstable();
    for pid in pids {
        let process = proc.join(pid.to_string());
        let Ok(owner) = std::fs::metadata(&process).map(|metadata| metadata.uid()) else {
            continue;
        };
        let group = std::fs::read_to_string(process.join("cgroup")).unwrap_or_default();
        let _ = writeln!(text, "PROCESS {pid} {owner} {}", group.trim());
        let Ok(threads) = std::fs::read_dir(process.join("task")) else {
            continue;
        };
        let mut tids: Vec<u32> = threads
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
            .collect();
        tids.sort_unstable();
        for tid in tids {
            if let Ok(stat) =
                std::fs::read_to_string(process.join("task").join(tid.to_string()).join("stat"))
            {
                let _ = writeln!(text, "TASK {pid} {}", stat.trim());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_user_database::multiplexer::{self, Multiplexer, Records};
    use atomos_user_database::{Database, WITHIN};

    use super::{EVENTS, FILTERS, Machine, traced};

    /// A file's text.
    fn text(path: &Path) -> String {
        std::fs::read_to_string(path)
            .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)))
    }

    /// A machine laid out as the kernel's, its files plain: a tracefs that
    /// finds the `local` clock and a buffer of 1408 KiB, a stale probe of
    /// the harness's, and one process of the person's with two threads;
    /// the person's account is the test's user database's ([`accounts`]).
    fn machine(directory: &Path) {
        let tracefs = directory.join("tracing");
        for event in EVENTS {
            std::fs::create_dir_all(tracefs.join("events").join(event)).expect("made");
            std::fs::write(tracefs.join("events").join(event).join("enable"), "0\n")
                .expect("written");
        }
        for (event, _) in FILTERS {
            std::fs::write(tracefs.join("events").join(event).join("filter"), "none\n")
                .expect("written");
        }
        for (file, said) in [
            ("events/enable", "1\n"),
            ("tracing_on", ""),
            ("current_tracer", ""),
            ("trace_clock", "[local] global counter mono\n"),
            ("buffer_size_kb", "1408\n"),
            ("trace_marker", ""),
            ("free_buffer", ""),
            ("trace", "the trace\n"),
            (
                "kprobe_events",
                "p:frametrace/atomic_commit drm_mode_atomic_ioctl flags=+0(%si):x32\n",
            ),
        ] {
            std::fs::write(tracefs.join(file), said).expect("written");
        }
        let process = directory.join("proc/40");
        for (tid, name) in [(40, "atomos-shell"), (41, "gmain")] {
            let task = process.join("task").join(tid.to_string());
            std::fs::create_dir_all(&task).expect("made");
            std::fs::write(
                task.join("stat"),
                format!("{tid} ({name}) S 1 40 40 0 -1 4194560\n"),
            )
            .expect("written");
        }
        std::fs::write(
            process.join("cgroup"),
            "0::/user.slice/app.slice/atomos-panel.service\n",
        )
        .expect("written");
        std::fs::create_dir_all(directory.join("proc/self")).expect("made");
    }

    /// The person's account and root's, as the test's user database at
    /// `directory` answers them for as long as it is kept.
    fn accounts(directory: &Path) -> Multiplexer {
        Multiplexer::serving(
            &directory.join("userdb"),
            Records {
                users: vec![multiplexer::user("root", 0), multiplexer::user("ada", 1000)],
                ..Records::default()
            },
        )
        .expect("the user database served")
    }

    #[test]
    fn a_rest_is_traced_with_its_events_and_filters_and_said_with_the_processes_around_it() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        machine(directory.path());
        let _served = accounts(directory.path());
        let tracefs = directory.path().join("tracing");
        let proc = directory.path().join("proc");
        let database = Database::at(directory.path().join("userdb"), WITHIN);
        let machine = Machine {
            tracefs: &tracefs,
            proc: &proc,
            accounts: &database,
        };
        let mut said = Vec::new();
        let arguments = ["0".to_owned(), "ada".to_owned()];
        assert_eq!(traced(&arguments, &machine, &mut said), Ok(()));
        let said = String::from_utf8(said).expect("UTF-8");
        let owner = std::fs::metadata(proc.join("40"))
            .map(|metadata| std::os::unix::fs::MetadataExt::uid(&metadata))
            .expect("there");
        let process = format!(
            "PROCESS 40 {owner} 0::/user.slice/app.slice/atomos-panel.service\n\
             TASK 40 40 (atomos-shell) S 1 40 40 0 -1 4194560\n\
             TASK 40 41 (gmain) S 1 40 40 0 -1 4194560\n"
        );
        let lines: Vec<&str> = said.lines().collect();
        assert_eq!(lines[0], "PERSON 1000");
        assert!(
            said.contains(&format!("PERSON 1000\n{process}BEFORE ")),
            "{said}"
        );
        assert!(lines[5].starts_with("AFTER "), "{said}");
        assert!(said.ends_with(&format!("{process}TRACE\n\n")), "{said}");
        // The rest's mark was the last before the stop's.
        assert_eq!(text(&tracefs.join("trace_marker")), "frametrace stop\n");
        // Every event disabled and every filter cleared again, the stale
        // probe taken away first and the recorder's own after it, the
        // clock and the buffer as the recording found them.
        for event in EVENTS {
            assert_eq!(
                text(&tracefs.join("events").join(event).join("enable")),
                "0\n"
            );
        }
        // Every event of the trace disabled at the start, whoever left one.
        assert_eq!(text(&tracefs.join("events/enable")), "0\n");
        for (event, _) in FILTERS {
            assert_eq!(
                text(&tracefs.join("events").join(event).join("filter")),
                "0\n"
            );
        }
        let probes = text(&tracefs.join("kprobe_events"));
        assert!(
            probes.starts_with(
                "p:frametrace/atomic_commit drm_mode_atomic_ioctl flags=+0(%si):x32\n\
                 -:frametrace/atomic_commit\n"
            ),
            "{probes}"
        );
        assert!(
            probes.ends_with("-:frametrace/atomic_committed\n"),
            "{probes}"
        );
        assert_eq!(text(&tracefs.join("trace_clock")), "local\n");
        assert_eq!(text(&tracefs.join("buffer_size_kb")), "1408\n");
        assert_eq!(text(&tracefs.join("free_buffer")), "");
    }

    #[test]
    fn a_rest_asked_wrongly_or_of_a_machine_that_cannot_trace_it_is_refused() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        machine(directory.path());
        let _served = accounts(directory.path());
        let tracefs = directory.path().join("tracing");
        let proc = directory.path().join("proc");
        let database = Database::at(directory.path().join("userdb"), WITHIN);
        let nowhere = directory.path().join("nowhere");
        let unreached = Database::at(nowhere.clone(), WITHIN);
        let machine = Machine {
            tracefs: &tracefs,
            proc: &proc,
            accounts: &database,
        };
        let asked = |arguments: &[&str], machine: &Machine<'_>| {
            let arguments: Vec<String> = arguments.iter().map(|word| (*word).to_owned()).collect();
            traced(&arguments, machine, &mut Vec::new())
        };
        assert_eq!(
            asked(&["1"], &machine),
            Err("called as trace-rest <seconds> <person>".to_owned())
        );
        assert_eq!(
            asked(&["3601", "ada"], &machine),
            Err("3601 is no rest of 0 to 3600 seconds".to_owned())
        );
        assert_eq!(
            asked(&["0", "bob"], &machine),
            Err("bob has no account".to_owned())
        );
        let why = asked(
            &["0", "ada"],
            &Machine {
                accounts: &unreached,
                ..machine
            },
        )
        .expect_err("no accounts");
        assert!(why.contains("nowhere"), "{why}");
        // No tracefs: said, and nothing traced.
        let why = asked(
            &["0", "ada"],
            &Machine {
                tracefs: &nowhere,
                ..machine
            },
        )
        .expect_err("no tracefs");
        assert!(why.contains("of tracefs could not be"), "{why}");
        // An event the kernel has no filter for: the start fails, and takes
        // away what it set all the same.
        let filter = tracefs.join("events/timer/hrtimer_start/filter");
        std::fs::remove_file(&filter).expect("removed");
        let why = asked(
            &["0", "ada"],
            &Machine {
                tracefs: &tracefs,
                proc: &proc,
                accounts: &database,
            },
        )
        .expect_err("no filter");
        assert!(why.contains("hrtimer_start/filter"), "{why}");
        assert_eq!(text(&tracefs.join("tracing_on")), "0\n");
        std::fs::write(&filter, "none\n").expect("written");
        // A mark the kernel refuses: the start fails, and nothing is said.
        let marker = tracefs.join("trace_marker");
        std::fs::remove_file(&marker).expect("removed");
        std::fs::create_dir(&marker).expect("made");
        let mut said = Vec::new();
        let refused = traced(
            &["0".to_owned(), "ada".to_owned()],
            &Machine {
                tracefs: &tracefs,
                proc: &proc,
                accounts: &database,
            },
            &mut said,
        );
        assert!(
            refused
                .as_ref()
                .is_err_and(|why| why.contains("trace_marker")),
            "{refused:?}"
        );
        assert_eq!(said, Vec::<u8>::new());
    }

    /// A writer that takes nothing.
    struct Refusing;

    impl std::io::Write for Refusing {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_rest_whose_teardown_or_saying_fails_says_why_after_what_it_could() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        machine(directory.path());
        let _served = accounts(directory.path());
        let tracefs = directory.path().join("tracing");
        let database = Database::at(directory.path().join("userdb"), WITHIN);
        let nowhere = directory.path().join("nowhere");
        // A buffer the kernel never expanded is given back by
        // `free_buffer`, which refuses here: the trace is said all the same,
        // then why. And no `/proc`, nor a process unreadable or without its
        // threads, keeps the rest from being said.
        std::fs::remove_file(tracefs.join("free_buffer")).expect("removed");
        std::fs::create_dir(tracefs.join("free_buffer")).expect("made");
        let proc = directory.path().join("proc");
        std::os::unix::fs::symlink(&nowhere, proc.join("77")).expect("linked");
        std::fs::create_dir(proc.join("78")).expect("made");
        // A thread gone between the reading of its process's threads and
        // of its own state, and a tracefs without the switch of every event.
        std::fs::create_dir(proc.join("40/task/42")).expect("made");
        std::fs::remove_file(tracefs.join("events/enable")).expect("removed");
        let arguments = ["0".to_owned(), "ada".to_owned()];
        for proc in [&proc, &nowhere] {
            // The recording sizes the buffer, which a refused give-back
            // leaves: unexpanded again for each.
            std::fs::write(tracefs.join("buffer_size_kb"), "7 (expanded: 1408)\n")
                .expect("written");
            let mut said = Vec::new();
            let machine = Machine {
                tracefs: &tracefs,
                proc,
                accounts: &database,
            };
            let refused = traced(&arguments, &machine, &mut said);
            assert!(
                refused
                    .as_ref()
                    .is_err_and(|why| why.contains("free_buffer")),
                "{refused:?}"
            );
            let said = String::from_utf8(said).expect("UTF-8");
            assert!(said.ends_with("TRACE\n\n"), "{said}");
            assert!(!said.contains("TASK 40 42"), "{said}");
            assert!(!said.contains("PROCESS 77"), "{said}");
            assert_eq!(
                said.contains("PROCESS 78 "),
                proc == &directory.path().join("proc"),
                "{said}"
            );
        }
        let machine = Machine {
            tracefs: &tracefs,
            proc: &proc,
            accounts: &database,
        };
        let why = traced(&arguments, &machine, &mut Refusing).expect_err("refused");
        assert!(why.starts_with("the rest could not be said: "), "{why}");
    }
}

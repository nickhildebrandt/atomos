// SPDX-License-Identifier: Apache-2.0

//! What journald's file size costs a reader (decisions 0094 and 0100 as
//! amended 2026-12-25), measured inside the machine from the units its
//! test lays (`atomos-test-image`'s `Fitting::Laid`) beside the namespaces
//! the fitting of the journal's sizes lays (`Fitting::JournalSizes`;
//! decision 0414, point 2; roadmap M3.387).
//!
//! The fitting gives each file size a namespace of journald's own, its
//! file size its configuration, so that both sizes stand side by side in
//! one boot and no journald is told another size while it runs. Two verbs
//! of the daemon do the rest:
//!
//! - `flood-journal <lines>` writes as many lines on its standard output as
//!   it is told, each a service's line of some length: run by a namespace's
//!   flood unit, which logs to that namespace (`LogNamespace=`), the
//!   journal it floods is that namespace's alone;
//! - `measure-journals <rounds> <lines> <MiB>...` asks the machine's
//!   manager for each size's flood unit, one after another, says what each
//!   namespace then holds, and reads the namespaces whole by turns,
//!   `rounds` times each, so that the machine's load falls on every size
//!   alike: each read is `journalctl --namespace=<namespace> -o cat`, the
//!   reader a person or a service uses, timed from its start to its end;
//!   then it stops each namespace's journald and takes the namespaces'
//!   journals away, the test's own, so that the machine's journal is again
//!   the only one where journald keeps journals.
//!
//! Every line it says begins [`MEASURED`] and the last is
//! [`MEASURED_DONE`]: on the console, where the harness reads them.

use std::io::{Read as _, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use atomos_test_world::fitted::{
    FLOODING, MEASURED, MEASURED_DONE, MEASURED_FAILED, READING, flood_of, namespace,
};

/// What every line of a flood says after its number: a service saying what
/// it did, at some length, as services do.
const FLOODED: &str =
    "atomos-flood, a line of a service saying what it did, at some length, as services do";

/// How long a namespace's journald is given to stop: its last writes to
/// its files.
const STOPPING: Duration = Duration::from_mins(2);

/// Where journald keeps a namespace's journal of the machine `machine`:
/// `/var/log/journal/<machine-id>.<namespace>` (journald.conf(5)).
fn kept_at(journals: &Path, machine: &str, namespace: &str) -> std::path::PathBuf {
    journals.join(format!("{machine}.{namespace}"))
}

/// `flood-journal <lines>`: `lines` lines on `out`, each numbered from one.
///
/// # Errors
///
/// Where `rest` is no count, or `out` refuses a line.
pub(crate) fn flood(rest: &[String], out: &mut dyn Write) -> Result<(), String> {
    let [lines] = rest else {
        return Err("flood-journal <lines>".to_owned());
    };
    let lines: u64 = lines
        .parse()
        .map_err(|_| format!("{lines:?} is no count of lines"))?;
    let mut out = std::io::BufWriter::new(out);
    for number in 1..=lines {
        writeln!(out, "{FLOODED} {number}").map_err(|error| atomos_error::said(&error))?;
    }
    out.flush().map_err(|error| atomos_error::said(&error))
}

/// How the measurement reaches the machine: what asks its manager, the
/// reader, where journald keeps its journals, the machine's id, and its
/// load.
pub(crate) struct Machine<'a> {
    /// `systemctl`.
    pub(crate) systemctl: &'a str,
    /// `journalctl`.
    pub(crate) journalctl: &'a str,
    /// `/var/log/journal`.
    pub(crate) journals: &'a str,
    /// `/etc/machine-id`.
    pub(crate) identity: &'a str,
    /// `/proc/loadavg`.
    pub(crate) load: &'a str,
}

/// The machine's own.
pub(crate) const MACHINE: Machine<'static> = Machine {
    systemctl: "systemctl",
    journalctl: crate::journal::JOURNALCTL,
    journals: "/var/log/journal",
    identity: "/etc/machine-id",
    load: "/proc/loadavg",
};

/// `measure-journals <rounds> <lines> <MiB>...`, on `machine`, said on
/// `out`: each flood of `<lines>` lines kept whole, or no measurement.
///
/// # Errors
///
/// Where `rest` is no count of rounds, lines and sizes, a flood's unit did
/// not start and end, a namespace kept fewer entries than its flood's
/// lines, a namespace could not be read or taken away, or `out` refuses a
/// line.
pub(crate) fn measure(
    rest: &[String],
    machine: &Machine<'_>,
    out: &mut dyn Write,
) -> Result<(), String> {
    let (rounds, lines, sizes) = asked(rest)?;
    let id = std::fs::read_to_string(machine.identity)
        .map_err(|error| format!("{}: {}", machine.identity, atomos_error::said(&error)))?;
    let id = id.trim();
    let mut say = |line: String| {
        writeln!(out, "{MEASURED}{line}")
            .and_then(|()| out.flush())
            .map_err(|error| atomos_error::said(&error))
    };
    for &size in &sizes {
        let namespace = namespace(size);
        let began = Instant::now();
        started(machine.systemctl, &flood_of(&namespace))?;
        let flooded = began.elapsed().as_secs();
        // Every line the flood wrote, which journald may still be reading
        // from its stream as the flood ends, in the namespace's files.
        synced(machine.journalctl, &namespace)?;
        let (files, bytes) = files_of(&kept_at(Path::new(machine.journals), id, &namespace))?;
        let (entries, _) = read(machine.journalctl, &namespace)?;
        // A reader measured over fewer entries than were sent measures
        // another journal: journald dropped lines (its rate limit).
        if entries < u64::from(lines) {
            return Err(format!(
                "the namespace {namespace} kept {entries} entries of its flood's {lines} lines"
            ));
        }
        say(format!(
            "size {size}M files {files} bytes {bytes} entries {entries} seconds {flooded}"
        ))?;
    }
    for run in 1..=rounds {
        for &size in &sizes {
            let (_, took) = read(machine.journalctl, &namespace(size))?;
            let load = std::fs::read_to_string(machine.load).unwrap_or_default();
            say(format!(
                "size {size}M run {run} ns {} load {}",
                took.as_nanos(),
                load.split_whitespace().next().unwrap_or("unread")
            ))?;
        }
    }
    // Taken away once read, so that where journald keeps journals the
    // machine's own are again the only ones that are no archive -- as the
    // claim `exhaustion:disk_fill` reads them, which asks journald to rotate
    // its own and finds every other file there unrotated. Each namespace's
    // journald stopped first, its sockets with it: one that runs makes its
    // journal again, as it did on a full pool (QEMU, 2026-12-31).
    for &size in &sizes {
        let namespace = namespace(size);
        journald_stopped(machine.systemctl, &namespace)?;
        let kept = kept_at(Path::new(machine.journals), id, &namespace);
        std::fs::remove_dir_all(&kept)
            .map_err(|error| format!("{}: {}", kept.display(), atomos_error::said(&error)))?;
    }
    writeln!(out, "{MEASURED_DONE}")
        .and_then(|()| out.flush())
        .map_err(|error| atomos_error::said(&error))
}

/// The rounds, the lines of each flood and the sizes in MiB `rest` asks
/// for: at least one round and one size, no size twice.
fn asked(rest: &[String]) -> Result<(u32, u32, Vec<u32>), String> {
    const USAGE: &str = "measure-journals <rounds> <lines> <MiB>...";
    let [rounds, lines, sizes @ ..] = rest else {
        return Err(USAGE.to_owned());
    };
    let rounds: u32 = rounds
        .parse()
        .ok()
        .filter(|rounds| *rounds > 0)
        .ok_or_else(|| format!("{USAGE}: {rounds:?} is no count of rounds"))?;
    let lines: u32 = lines
        .parse()
        .map_err(|_| format!("{USAGE}: {lines:?} is no count of lines"))?;
    let mut read = Vec::new();
    for size in sizes {
        let size: u32 = size
            .parse()
            .ok()
            .filter(|size| *size > 0)
            .ok_or_else(|| format!("{USAGE}: {size:?} is no size in MiB"))?;
        if read.contains(&size) {
            return Err(format!("{USAGE}: {size} MiB twice"));
        }
        read.push(size);
    }
    if read.is_empty() {
        return Err(USAGE.to_owned());
    }
    Ok((rounds, lines, read))
}

/// `unit` started by the manager `systemctl` asks, waited for until it
/// ended as a oneshot's start does.
fn started(systemctl: &str, unit: &str) -> Result<(), String> {
    let ran = crate::answer::output_within(&[systemctl, "start", "--", unit], FLOODING)?;
    if ran.worked {
        Ok(())
    } else {
        Err(format!(
            "{unit} did not start and end: {} {}",
            ran.status(),
            crate::answer::shorten(ran.said.trim())
        ))
    }
}

/// The namespace `namespace`'s journald stopped by the manager `systemctl`
/// asks, and the sockets that would start it again
/// (`systemd-journald@.service(8)`).
fn journald_stopped(systemctl: &str, namespace: &str) -> Result<(), String> {
    let units = [
        format!("systemd-journald@{namespace}.socket"),
        format!("systemd-journald-varlink@{namespace}.socket"),
        format!("systemd-journald@{namespace}.service"),
    ];
    let mut argv = vec![systemctl, "stop", "--"];
    argv.extend(units.iter().map(String::as_str));
    let ran = crate::answer::output_within(&argv, STOPPING)?;
    if ran.worked {
        Ok(())
    } else {
        Err(format!(
            "the namespace {namespace}'s journald was not stopped: {} {}",
            ran.status(),
            crate::answer::shorten(ran.said.trim())
        ))
    }
}

/// The namespace `namespace`'s journald has written every line sent to it
/// before: `journalctl --namespace=<namespace> --sync` (journalctl(1)).
fn synced(journalctl: &str, namespace: &str) -> Result<(), String> {
    let option = format!("--namespace={namespace}");
    let ran = crate::answer::output_within(&[journalctl, &option, "--sync"], READING)?;
    if ran.worked {
        Ok(())
    } else {
        Err(format!(
            "the namespace {namespace} was not synced: {} {}",
            ran.status(),
            crate::answer::shorten(ran.said.trim())
        ))
    }
}

/// The files of the directory `at` and their bytes, its own and none
/// below.
fn files_of(at: &Path) -> Result<(u64, u64), String> {
    let said = |error: std::io::Error| format!("{}: {}", at.display(), atomos_error::said(&error));
    let mut files = 0;
    let mut bytes = 0;
    for entry in std::fs::read_dir(at).map_err(said)? {
        let metadata = entry.and_then(|entry| entry.metadata()).map_err(said)?;
        if metadata.is_file() {
            files += 1;
            bytes += metadata.len();
        }
    }
    Ok((files, bytes))
}

/// The namespace `namespace` read whole by `journalctl` at `journalctl`,
/// every entry's message: how many lines it gave, and how long the read
/// took from its start to its end.
fn read(journalctl: &str, namespace: &str) -> Result<(u64, Duration), String> {
    let option = format!("--namespace={namespace}");
    let argv = [journalctl, &option, "--quiet", "--no-pager", "-o", "cat"];
    let began = Instant::now();
    let mut running = crate::answer::talk_to(&argv)?;
    let mut output = running.output().ok_or("no standard output to read")?;
    let counting = std::thread::spawn(move || {
        let mut lines = 0;
        let mut buffer = vec![0; 1 << 16];
        loop {
            match output.read(&mut buffer) {
                Ok(0) | Err(_) => break lines,
                Ok(read) => {
                    lines += buffer.get(..read).map_or(0, |read| {
                        read.iter()
                            .map(|byte| u64::from(*byte == b'\n'))
                            .sum::<u64>()
                    });
                }
            }
        }
    });
    let ended = running.waited(READING);
    let took = began.elapsed();
    let lines = counting.join().map_err(|_| "its count broke")?;
    match ended {
        Some(status) if status.success() => Ok((lines, took)),
        ended => Err(format!(
            "{} ended as {}",
            argv.join(" "),
            ended.map_or(format!("nothing within {READING:?}"), |status| status
                .to_string())
        )),
    }
}

/// How a verb of the measurement ended: what it could not do, said by
/// `exited`.
pub(crate) fn flood_verb(rest: &[String], out: &mut dyn Write) -> ExitCode {
    crate::program::exited(atomos_test_world::fitted::FLOOD_VERB, flood(rest, out))
}

/// [`measure`] on `machine` -- the machine's own, [`MACHINE`] -- said on
/// `out`, and where it could not go on, [`MEASURED_FAILED`] and why, which
/// the test waits for beside its end.
pub(crate) fn measure_verb(
    rest: &[String],
    machine: &Machine<'_>,
    out: &mut dyn Write,
) -> ExitCode {
    let measured = measure(rest, machine, out);
    if let Err(why) = &measured {
        let _ = writeln!(out, "{MEASURED_FAILED}: {why}").and_then(|()| out.flush());
    }
    crate::program::exited(atomos_test_world::fitted::MEASURE_VERB, measured)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Machine, asked, files_of, flood, measure, measure_verb};

    /// Verifies: decision 0414, point 2. Technique: boundary -- none, one,
    /// three, and no number. Oracle: specification.
    /// The flood writes exactly the lines it is told, each numbered, and
    /// refuses what is no count.
    #[test]
    fn a_flood_writes_as_many_numbered_lines_as_it_is_told() {
        let flooded = |count: &str| {
            let mut out = Vec::new();
            flood(&[count.to_owned()], &mut out).map(|()| String::from_utf8(out).expect("text"))
        };
        assert_eq!(flooded("0"), Ok(String::new()));
        let three = flooded("3").expect("flooded");
        assert_eq!(three.lines().count(), 3);
        for (number, line) in three.lines().enumerate() {
            assert_eq!(line, format!("{} {}", super::FLOODED, number + 1));
        }
        assert!(flooded("many").is_err());
        assert!(flood(&[], &mut Vec::new()).is_err());
    }

    /// Verifies: decision 0414, point 2. Technique: partition. Oracle:
    /// specification.
    /// The measurement asks at least one round of at least one size, each
    /// once.
    #[test]
    fn the_measurement_asks_rounds_of_sizes_each_once() {
        let words = |words: &[&str]| {
            words
                .iter()
                .map(|word| (*word).to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            asked(&words(&["5", "600", "8", "1"])),
            Ok((5, 600, vec![8, 1]))
        );
        for refused in [
            &[][..],
            &["5"],
            &["5", "600"],
            &["0", "600", "8"],
            &["five", "600", "8"],
            &["5", "many", "8"],
            &["5", "600", "0"],
            &["5", "600", "8", "8"],
            &["5", "600", "8M"],
        ] {
            assert!(asked(&words(refused)).is_err(), "{refused:?}");
        }
    }

    /// The places a measurement of the test's own reads, under `at`: a
    /// stand-in manager that logs what it is asked to `asked`, a stand-in
    /// reader that logs it too and prints two entries, two namespaces'
    /// journal files, the machine's id and its load.
    struct Stood {
        /// The stand-ins' log.
        log: std::path::PathBuf,
        /// `systemctl`'s stand-in.
        systemctl: String,
        /// `journalctl`'s stand-in.
        journalctl: String,
        /// The journals' directory.
        journals: String,
        /// The machine's id.
        identity: String,
        /// The load.
        load: String,
    }

    /// [`Stood`], laid under `at`.
    fn stood(at: &Path) -> Stood {
        let log = at.join("asked");
        let (systemctl, journalctl) = (at.join("systemctl"), at.join("journalctl"));
        atomos_testkit::executable::write(
            &systemctl,
            format!("#!/bin/sh\necho \"$*\" >> {}\n", log.display()),
            0o755,
        );
        atomos_testkit::executable::write(
            &journalctl,
            format!(
                "#!/bin/sh\necho \"$*\" >> {}\nprintf 'one\\ntwo\\n'\n",
                log.display()
            ),
            0o755,
        );
        let journals = at.join("journal");
        for (namespace, files) in [("atomos-test-8mib", 2), ("atomos-test-1mib", 3)] {
            let kept = journals.join(format!("0123.{namespace}"));
            std::fs::create_dir_all(&kept).expect("a namespace's directory");
            for file in 0..files {
                std::fs::write(kept.join(format!("system@{file}.journal")), b"12345")
                    .expect("a journal's file");
            }
            // A directory beside its files, which is none of them.
            std::fs::create_dir(kept.join("archived")).expect("a directory in it");
        }
        let (machine_id, load) = (at.join("machine-id"), at.join("loadavg"));
        std::fs::write(&machine_id, "0123\n").expect("the machine's id");
        std::fs::write(&load, "0.42 0.30 0.20 1/100 99\n").expect("the load");
        let text = |path: std::path::PathBuf| path.to_str().expect("a path in UTF-8").to_owned();
        Stood {
            log,
            systemctl: text(systemctl),
            journalctl: text(journalctl),
            journals: text(journals),
            identity: text(machine_id),
            load: text(load),
        }
    }

    /// Verifies: decision 0414, point 2; decisions 0094 and 0100 as amended
    /// 2026-12-25. Technique: example-based over a stand-in manager that
    /// logs what it is asked, a stand-in reader that prints two entries,
    /// and a journal directory of the test's own. Oracle: journald.conf(5),
    /// a namespace's journal at `<machine-id>.<namespace>`.
    /// Each size's flood asked of its manager, one after another, its
    /// namespace synced and what it holds said, then every namespace read
    /// by turns, each read said with its time and the load, each
    /// namespace's journald stopped and its journal taken away, and the end
    /// said last.
    #[test]
    fn each_size_is_flooded_by_its_unit_then_every_namespace_read_by_turns() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = directory.path();
        let stood = stood(at);
        let log = stood.log.clone();
        let machine = Machine {
            systemctl: &stood.systemctl,
            journalctl: &stood.journalctl,
            journals: &stood.journals,
            identity: &stood.identity,
            load: &stood.load,
        };
        let mut out = Vec::new();
        assert_eq!(
            measure_verb(
                &[
                    "2".to_owned(),
                    "2".to_owned(),
                    "8".to_owned(),
                    "1".to_owned(),
                ],
                &machine,
                &mut out,
            ),
            std::process::ExitCode::SUCCESS
        );
        let said = String::from_utf8(out).expect("text");
        let lines: Vec<String> = said
            .lines()
            .map(|line| {
                // A read's time is the clock's; its place is the test's.
                match line.split_once(" ns ") {
                    Some((before, after)) => format!(
                        "{before} ns N {}",
                        after.split_once(' ').map_or("", |(_, load)| load)
                    ),
                    None => line.to_owned(),
                }
            })
            .collect();
        assert_eq!(
            lines,
            [
                "MEASURED reader size 8M files 2 bytes 10 entries 2 seconds 0",
                "MEASURED reader size 1M files 3 bytes 15 entries 2 seconds 0",
                "MEASURED reader size 8M run 1 ns N load 0.42",
                "MEASURED reader size 1M run 1 ns N load 0.42",
                "MEASURED reader size 8M run 2 ns N load 0.42",
                "MEASURED reader size 1M run 2 ns N load 0.42",
                "MEASURED reader done",
            ]
        );
        for namespace in ["atomos-test-8mib", "atomos-test-1mib"] {
            assert!(
                !Path::new(&stood.journals)
                    .join(format!("0123.{namespace}"))
                    .exists(),
                "{namespace}'s journal taken away once read"
            );
        }
        let namespaced =
            |namespace: &str| format!("--namespace={namespace} --quiet --no-pager -o cat");
        let stopped = |namespace: &str| {
            format!(
                "stop -- systemd-journald@{namespace}.socket \
                 systemd-journald-varlink@{namespace}.socket systemd-journald@{namespace}.service"
            )
        };
        assert_eq!(
            std::fs::read_to_string(&log)
                .expect("what was asked")
                .lines()
                .collect::<Vec<_>>(),
            [
                "start -- atomos-test-flood@atomos-test-8mib.service".to_owned(),
                "--namespace=atomos-test-8mib --sync".to_owned(),
                namespaced("atomos-test-8mib"),
                "start -- atomos-test-flood@atomos-test-1mib.service".to_owned(),
                "--namespace=atomos-test-1mib --sync".to_owned(),
                namespaced("atomos-test-1mib"),
                namespaced("atomos-test-8mib"),
                namespaced("atomos-test-1mib"),
                namespaced("atomos-test-8mib"),
                namespaced("atomos-test-1mib"),
                stopped("atomos-test-8mib"),
                stopped("atomos-test-1mib"),
            ]
        );
    }

    /// Verifies: decision 0414, point 2; decisions 0094 and 0100 as amended
    /// 2026-12-25. Technique: example-based, each refusal. Oracle:
    /// specification.
    /// A reader measured over a flood's every line: a namespace that kept
    /// fewer entries than its flood's lines -- the stand-in reader's two of
    /// three -- is no measurement, said before any read is timed; nor is
    /// one whose flood its manager refused, nor a directory not there.
    #[test]
    fn a_flood_not_kept_whole_or_not_run_ends_the_measurement() {
        let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
        let dropping = stood(elsewhere.path());
        let mut said = Vec::new();
        let why = measure(
            &["1".to_owned(), "3".to_owned(), "8".to_owned()],
            &Machine {
                systemctl: &dropping.systemctl,
                journalctl: &dropping.journalctl,
                journals: &dropping.journals,
                identity: &dropping.identity,
                load: &dropping.load,
            },
            &mut said,
        )
        .expect_err("a flood not kept whole");
        assert_eq!(
            why,
            "the namespace atomos-test-8mib kept 2 entries of its flood's 3 lines"
        );
        assert!(said.is_empty(), "{}", String::from_utf8_lossy(&said));
        // The verb says why after its mark, and fails.
        let mut said = Vec::new();
        assert_eq!(
            measure_verb(
                &["1".to_owned(), "3".to_owned(), "8".to_owned()],
                &Machine {
                    systemctl: &dropping.systemctl,
                    journalctl: &dropping.journalctl,
                    journals: &dropping.journals,
                    identity: &dropping.identity,
                    load: &dropping.load,
                },
                &mut said,
            ),
            std::process::ExitCode::FAILURE
        );
        assert_eq!(
            String::from_utf8(said).expect("text"),
            format!(
                "{}: the namespace atomos-test-8mib kept 2 entries of its flood's 3 lines\n",
                super::MEASURED_FAILED
            )
        );
        // A flood its manager refused ends the measurement, said.
        let refusing = elsewhere.path().join("refusing");
        atomos_testkit::executable::write(&refusing, "#!/bin/sh\nexit 4\n", 0o755);
        let refused = Machine {
            systemctl: refusing.to_str().expect("a path in UTF-8"),
            journalctl: &dropping.journalctl,
            journals: &dropping.journals,
            identity: &dropping.identity,
            load: &dropping.load,
        };
        let why = measure(
            &["1".to_owned(), "2".to_owned(), "8".to_owned()],
            &refused,
            &mut Vec::new(),
        )
        .expect_err("a flood that did not start");
        assert!(
            why.starts_with("atomos-test-flood@atomos-test-8mib.service did not start and end: "),
            "{why}"
        );
        assert_eq!(
            files_of(Path::new("/nonexistent/atomos-test"))
                .map_err(|why| why.contains("/nonexistent")),
            Err(true)
        );
    }

    /// A stand-in for `out` that refuses each write of a piece holding
    /// `refused`, and takes every other.
    struct Refusing(&'static str);

    impl std::io::Write for Refusing {
        fn write(&mut self, piece: &[u8]) -> std::io::Result<usize> {
            if String::from_utf8_lossy(piece).contains(self.0) {
                Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
            } else {
                Ok(piece.len())
            }
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Verifies: decision 0414, point 2. Technique: example-based, each
    /// step refused in turn over the stand-ins of [`stood`]. Oracle:
    /// specification.
    /// A measurement that cannot go on ends there, saying which step could
    /// not be taken: the machine's id unread, a line refused, the namespace
    /// not synced, its reader failing, its journald not stopped, and its
    /// journal gone before it was taken away.
    #[test]
    fn a_measurement_that_cannot_go_on_says_which_step() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = directory.path();
        let stood = stood(at);
        let asked = ["1".to_owned(), "2".to_owned(), "8".to_owned()];
        let machine = Machine {
            systemctl: &stood.systemctl,
            journalctl: &stood.journalctl,
            journals: &stood.journals,
            identity: &stood.identity,
            load: &stood.load,
        };
        let measured = |machine: &Machine<'_>, out: &mut dyn std::io::Write| {
            measure(&asked, machine, out).expect_err("a step refused")
        };
        let unknown = Machine {
            identity: "/nonexistent/machine-id",
            ..machine
        };
        assert!(
            measured(&unknown, &mut Vec::new()).starts_with("/nonexistent/machine-id: "),
            "the machine's id unread"
        );
        let mut refusing = Refusing("size");
        assert_eq!(
            measured(&machine, &mut refusing),
            atomos_error::said(&std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        );
        let stand_in = |name: &str, text: String| {
            let path = at.join(name);
            atomos_testkit::executable::write(&path, text, 0o755);
            path.to_str().expect("a path in UTF-8").to_owned()
        };
        let unsynced = stand_in(
            "unsynced",
            "#!/bin/sh\n[ \"$2\" = --sync ] && { echo busy >&2; exit 3; }\nexit 0\n".to_owned(),
        );
        let why = measured(
            &Machine {
                journalctl: &unsynced,
                ..machine
            },
            &mut Vec::new(),
        );
        assert!(
            why.starts_with("the namespace atomos-test-8mib was not synced: "),
            "{why}"
        );
        let unread = stand_in(
            "unread",
            "#!/bin/sh\n[ \"$2\" = --sync ] && exit 0\nexit 3\n".to_owned(),
        );
        let why = measured(
            &Machine {
                journalctl: &unread,
                ..machine
            },
            &mut Vec::new(),
        );
        assert!(
            why.contains("--namespace=atomos-test-8mib --quiet --no-pager -o cat ended as "),
            "{why}"
        );
        let unstopped = stand_in(
            "unstopped",
            "#!/bin/sh\n[ \"$1\" = stop ] && { echo refused >&2; exit 4; }\nexit 0\n".to_owned(),
        );
        let why = measured(
            &Machine {
                systemctl: &unstopped,
                ..machine
            },
            &mut Vec::new(),
        );
        assert!(
            why.starts_with("the namespace atomos-test-8mib's journald was not stopped: "),
            "{why}"
        );
        // Its journal gone as its journald stopped: nothing to take away.
        let taking = stand_in(
            "taking",
            format!(
                "#!/bin/sh\n[ \"$1\" = stop ] && rm -r {}\nexit 0\n",
                stood.journals
            ),
        );
        let why = measured(
            &Machine {
                systemctl: &taking,
                ..machine
            },
            &mut Vec::new(),
        );
        assert!(why.contains("0123.atomos-test-8mib: "), "{why}");
    }

    /// Verifies: decision 0414, point 2. Technique: example-based over the
    /// stand-ins of [`stood`] and a line that refuses the measurement's
    /// last word. Oracle: specification.
    /// A measurement whose end cannot be said fails, every namespace taken
    /// away notwithstanding.
    #[test]
    fn a_measurement_whose_end_cannot_be_said_fails() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let stood = stood(directory.path());
        let machine = Machine {
            systemctl: &stood.systemctl,
            journalctl: &stood.journalctl,
            journals: &stood.journals,
            identity: &stood.identity,
            load: &stood.load,
        };
        assert_eq!(
            measure(
                &["1".to_owned(), "2".to_owned(), "8".to_owned()],
                &machine,
                &mut Refusing("done")
            ),
            Err(atomos_error::said(&std::io::Error::from(
                std::io::ErrorKind::BrokenPipe
            )))
        );
    }
}

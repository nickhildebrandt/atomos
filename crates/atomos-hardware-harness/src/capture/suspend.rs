// SPDX-License-Identifier: Apache-2.0

//! `capture suspend`: the timeline of the machine's sleeps -- the
//! decemberplan's #12: what confirms or refutes, offline, the plan's
//! observation that a first sleep after a boot resumes 310 ms slower than
//! the later ones ([`super::timeline`]; roadmap M22.33's S0ix, R22.48's
//! resume bound). The capture says how many sleeps the machine had since
//! its boot before its first cycle: only a capture whose first cycle is
//! the first sleep since a boot can show that resume.
//!
//! The `suspend` claim runs as it runs alone ([`crate::claims::suspend`]),
//! its cycles of s2idle each woken by the RTC's alarm, with the kernel
//! told to say each device's callback and each phase's time:
//! `/sys/power/pm_print_times` and `/sys/power/pm_debug_messages`
//! ([`claim::TIMELINE`]) set to 1 for the cycles and put back after, each
//! read back. For each sleep ([`Traced`]) the kernel's log is opened where
//! it stands before the sleep and read, once the claim has measured the
//! cycle -- so that no reading of the capture's is timed as the resume --
//! to where it stands then, and only a sleep's lines are kept
//! ([`timeline::lines`]); before the first sleep and after each, the
//! counters the platform keeps of its sleeps are copied:
//!
//! - `/sys/power/suspend_stats`, the kernel's counts, the time in the
//!   deepest hardware state among them;
//! - `intel_pmc_core`'s files in debugfs, the read-only ones the kernel's
//!   lockdown leaves readable: the S0ix residency, each low-power mode's
//!   residency and requirements, the package C-states;
//! - the low-power idle residencies of the processor and the platform
//!   (`/sys/devices/system/cpu/cpuidle`), the wakeup sources (debugfs) and
//!   the interrupt that last woke the machine -- never
//!   `/sys/power/wakeup_count`, whose read waits until no wakeup event is
//!   in progress.
//!
//! The archive holds, under `capture/suspend/`, the counters before
//! (`0/`), each cycle's counters, kept log and timeline (`<n>/`), and the
//! claim's record; the capture's record says each cycle's phases, how
//! long it slept and its slowest callback, how many sleeps the machine had
//! since its boot before the first, and, where several cycles slept, what
//! the first of them took more than the later ones.

use std::io::{Seek as _, SeekFrom};

use atomos_syscall::fs::{Mode, OFlags};
use atomos_test_record::Verdict;

use super::Captured;
use super::archive::Archive;
use super::firmware::{KERNEL_LOG, step};
use super::timeline::{self, Timeline};
use crate::claims::suspend::{self as claim, Kernel, Sleep};
use crate::command::Settings;
use crate::machine::{self, Machine};
use crate::pace::{Pace, Wall};
use crate::resume::recorder::Instance;
use crate::sleep::STATISTICS;

/// `intel_pmc_core`'s directory in debugfs.
pub const PMC_CORE: &str = "/sys/kernel/debug/pmc_core";

/// The single files of a sleep's counters.
pub const COUNTERS: [&str; 4] = [
    "/sys/devices/system/cpu/cpuidle/low_power_idle_cpu_residency_us",
    "/sys/devices/system/cpu/cpuidle/low_power_idle_system_residency_us",
    "/sys/kernel/debug/wakeup_sources",
    "/sys/power/pm_wakeup_irq",
];

/// The most callbacks the comparison of the first sleep with the later
/// ones names.
pub const MOST_NAMED: usize = 5;

/// A sleep whose timeline is kept: each of `S`'s sleeps with the kernel's
/// log opened where it stands before it, read once the cycle is measured,
/// and the counters copied then.
#[derive(Debug)]
pub struct Traced<S> {
    sleep: S,
    pending: Option<Result<std::fs::File, std::io::Error>>,
    archive: Archive,
    /// The cycles woken, each one, whether it slept or not: the claim's
    /// number of the cycle.
    woken: usize,
    /// Each cycle that slept, by the claim's number, and its timeline.
    cycles: Vec<(usize, Timeline)>,
    evidence: Vec<String>,
}

impl<S> Traced<S> {
    /// `sleep`, its timeline kept.
    pub fn new(sleep: S) -> Self {
        Self {
            sleep,
            pending: None,
            archive: Archive::default(),
            woken: 0,
            cycles: Vec::new(),
            evidence: Vec::new(),
        }
    }
}

impl<S: Sleep> Sleep for Traced<S> {
    fn sleep(&mut self, machine: &Machine) -> Result<(), machine::Error> {
        self.pending = Some(from_end(machine));
        self.sleep.sleep(machine)
    }

    fn woken(&mut self, machine: &Machine) {
        self.woken += 1;
        let Some(log) = self.pending.take() else {
            return;
        };
        let cycle = self.woken;
        let at = format!("capture/suspend/{cycle}");
        match log.and_then(rest_of) {
            Ok((text, lost)) => {
                let kept = timeline::lines(&text);
                let read = timeline::of(&kept);
                self.archive.put(
                    format!("{at}/timeline.tsv"),
                    timeline::table(&read).into_bytes(),
                );
                self.archive.put(format!("{at}/kmsg"), kept.into_bytes());
                self.cycles.push((cycle, read));
                self.evidence.extend(overwritten(cycle, lost));
            }
            Err(error) => {
                self.evidence.push(format!(
                    "cycle {cycle}: the kernel's log was not read: {}",
                    atomos_error::said(&error)
                ));
                self.cycles.push((cycle, Timeline::default()));
            }
        }
        counters(machine, &mut self.archive, &at);
    }
}

/// The kernel's log opened without waiting, at its end: what it says from
/// now on.
///
/// # Errors
///
/// Where it cannot be opened or its end found.
fn from_end(machine: &Machine) -> Result<std::fs::File, std::io::Error> {
    let descriptor = atomos_syscall::fs::open(
        machine.path(KERNEL_LOG),
        OFlags::RDONLY | OFlags::NONBLOCK,
        Mode::empty(),
    )?;
    let mut log = std::fs::File::from(descriptor);
    log.seek(SeekFrom::End(0))?;
    Ok(log)
}

/// What `log` says from where it stands to its end, its records a line
/// each, and how many reads found records the kernel overwrote before
/// they were read -- a sleep that says more than the kernel's ring holds.
///
/// # Errors
///
/// Where it cannot be read.
fn rest_of(mut log: impl std::io::Read) -> Result<(String, usize), std::io::Error> {
    let (mut bytes, mut lost) = (Vec::new(), 0);
    let mut record = vec![0_u8; 8_192];
    while let Some(length) = step(log.read(&mut record))? {
        if length == 0 {
            lost += 1;
        }
        bytes.extend_from_slice(&record[..length]);
    }
    Ok((String::from_utf8_lossy(&bytes).into_owned(), lost))
}

/// What cycle `cycle`'s timeline lacks where `lost` reads of the kernel's
/// log found records overwritten: a sentence, or none where none were.
fn overwritten(cycle: usize, lost: usize) -> Option<String> {
    (lost > 0).then(|| {
        format!(
            "cycle {cycle}: {lost} reads of the kernel's log found records overwritten before they were read: the timeline lacks them"
        )
    })
}

/// The machine's sleep counters copied into `archive` under `at`, each
/// file by its path: those that read; a file the kernel's lockdown or its
/// mode keeps from being read is left out.
fn counters(machine: &Machine, archive: &mut Archive, at: &str) {
    let mut files: Vec<String> = [STATISTICS, PMC_CORE]
        .into_iter()
        .flat_map(|directory| {
            machine
                .names(directory)
                .into_iter()
                .map(move |name| format!("{directory}/{name}"))
        })
        .collect();
    files.extend(COUNTERS.iter().map(|&file| file.to_owned()));
    for file in files {
        if let Ok(bytes) = std::fs::read(machine.path(&file)) {
            archive.put(format!("{at}{file}"), bytes);
        }
    }
}

/// The sleeps' timeline captured on the machine.
#[must_use]
pub fn captured(machine: &Machine, settings: &Settings) -> Captured {
    measured(machine, settings, &mut Wall, Kernel)
}

/// The sleeps' timeline captured on `machine`, its time read and its
/// waits made by `pace` and its sleeps by `sleep`.
pub fn measured(
    machine: &Machine,
    settings: &Settings,
    pace: &mut impl Pace,
    sleep: impl Sleep,
) -> Captured {
    let mut evidence = Vec::new();
    let mut switched = Vec::new();
    for switch in claim::TIMELINE {
        let was = machine.text(switch).map(|text| text.trim().to_owned());
        match was.and_then(|was| machine.write(switch, "1").map(|()| was)) {
            Ok(was) => switched.push((switch, was)),
            Err(error) => evidence.push(format!(
                "{switch} was not switched on, so the timeline lacks what it says: {}",
                atomos_error::said(&error)
            )),
        }
    }
    let mut traced = Traced::new(sleep);
    counters(machine, &mut traced.archive, "capture/suspend/0");
    if let (Ok(success), Ok(fail)) = (
        machine.integer(&format!("{STATISTICS}/success")),
        machine.integer(&format!("{STATISTICS}/fail")),
    ) {
        evidence.push(format!(
            "before the first cycle, the machine slept {success} times since its boot, and failed to {fail} times"
        ));
    }
    // The kernel's own timeline of each sleep is this capture's record of
    // it: no tracefs instance splits the resumes beside it, whose events
    // would be timed into the sleeps the timeline keeps.
    let record = claim::measured(machine, settings, pace, &mut traced, None::<&mut Instance>);
    for (switch, was) in switched {
        let back = machine
            .write(switch, &was)
            .and_then(|()| machine.text(switch));
        evidence.push(match back {
            Ok(back) if back.trim() == was => format!("{switch} put back to {was}, read back"),
            Ok(back) => format!(
                "{switch} reads {:?} after it was put back to {was}",
                back.trim()
            ),
            Err(error) => format!(
                "{switch} was not put back to {was}: {}",
                atomos_error::said(&error)
            ),
        });
    }
    let Traced {
        mut archive,
        cycles,
        evidence: traced,
        ..
    } = traced;
    evidence.extend(traced);
    archive.put(
        "capture/suspend/record.json",
        format!("{}\n", record.line()).into_bytes(),
    );
    evidence.push(format!(
        "suspend {}, {} cycles traced",
        record.verdict.told(),
        cycles.len()
    ));
    for (number, cycle) in &cycles {
        evidence.push(said(*number, cycle));
    }
    if let Some(((number, first), later)) = cycles.split_first()
        && !later.is_empty()
    {
        let later: Vec<Timeline> = later.iter().map(|(_, cycle)| cycle.clone()).collect();
        evidence.extend(
            timeline::compared(first, &later, MOST_NAMED)
                .into_iter()
                .map(|more| format!("cycle {number} against the later ones: {more}")),
        );
    }
    let unmet = (record.verdict == Verdict::Unmet)
        .then(|| record.evidence.last().cloned().unwrap_or_default());
    Captured {
        archive,
        evidence,
        unmet,
    }
}

/// What cycle `number`'s timeline says, a sentence: each phase's time,
/// how long the machine slept, and its slowest callback.
fn said(number: usize, cycle: &Timeline) -> String {
    let phases: Vec<String> = cycle
        .phases
        .iter()
        .map(|(phase, microseconds)| format!("{phase} {} ms", microseconds / 1_000))
        .collect();
    let slowest = cycle
        .callbacks
        .iter()
        .max_by_key(|callback| callback.microseconds)
        .map_or_else(
            || "no callback timed".to_owned(),
            |callback| {
                format!(
                    "the slowest callback {} {} {} ms",
                    callback.device,
                    callback.callback,
                    callback.microseconds / 1_000
                )
            },
        );
    format!(
        "cycle {number}: {}; asleep {}; {slowest}",
        if phases.is_empty() {
            "no phase timed".to_owned()
        } else {
            phases.join(", ")
        },
        cycle.suspended.map_or_else(
            || "for a time the log does not say".to_owned(),
            |microseconds| format!("{} ms", microseconds / 1_000)
        )
    )
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::{Traced, measured};
    use crate::claims::suspend::{MEM_SLEEP, Sleep, TIMELINE as SWITCHES};
    use crate::command::Settings;
    use crate::machine::{self, Machine};
    use crate::sleep::tests::{Ticking, laid_out};

    /// A sleep of a test's own: the kernel's log grows by a sleep's lines,
    /// the clock moves past the alarm and the kernel counts the sleep.
    struct Logged {
        /// The resume's milliseconds, the first sleep's and the later ones'.
        resumes: Vec<u64>,
        /// Whether the log is taken away after the first sleep.
        lost: bool,
    }

    impl Sleep for Logged {
        #[expect(
            clippy::disallowed_methods,
            reason = "the hardware harness's capture on the machine under test, appended as it is read: no state of atomos's (§5d rule 52)"
        )]
        fn sleep(&mut self, machine: &Machine) -> Result<(), machine::Error> {
            let resume = if self.resumes.len() > 1 {
                self.resumes.remove(0)
            } else {
                self.resumes[0]
            };
            // Once the log is taken away, the sleep says nothing.
            if let Ok(mut log) = std::fs::OpenOptions::new()
                .append(true)
                .open(machine.path("/dev/kmsg"))
            {
                write!(
                    log,
                    "6,1,1,-;PM: suspend entry (s2idle)\n\
                 6,2,2,-;wlp0s20f3: something else\n\
                 6,3,3,-;PM: Timekeeping suspended for 9.500 seconds\n\
                 6,4,4,-;i915 0000:00:02.0: PM: pci_pm_resume returned 0 after {resume}000 usecs\n\
                 6,5,5,-;PM: resume of devices complete after {resume}.000 msecs\n"
                )
                .expect("written");
                if self.lost {
                    std::fs::remove_file(machine.path("/dev/kmsg")).expect("removed");
                }
            }
            let alarm: i64 = machine.integer("/sys/class/rtc/rtc0/wakealarm")?;
            machine.write("/sys/class/rtc/rtc0/since_epoch", &alarm.to_string())?;
            let success = machine.integer("/sys/power/suspend_stats/success")?;
            machine.write(
                "/sys/power/suspend_stats/success",
                &(success + 1).to_string(),
            )
        }
    }

    /// A machine that sleeps in s2idle, its log and its switches laid out.
    fn sleeper(directory: &std::path::Path) -> Machine {
        let machine = laid_out(directory);
        machine
            .write(MEM_SLEEP, "[s2idle] deep\n")
            .expect("written");
        for (path, text) in [
            ("/dev/kmsg", "6,0,0,-;before the capture\n"),
            (SWITCHES[0], "0\n"),
            (SWITCHES[1], "0\n"),
            ("/sys/kernel/debug/pmc_core/slp_s0_residency_usec", "0\n"),
            ("/sys/power/pm_wakeup_irq", "9\n"),
        ] {
            std::fs::create_dir_all(machine.path(path).parent().expect("a parent"))
                .expect("laid out");
            machine.write(path, text).expect("written");
        }
        machine
    }

    fn settings(cycles: u32) -> Settings {
        Settings {
            cycles: Some(cycles),
            seconds: Some(10),
            samples: None,
            app: None,
        }
    }

    fn clock(machine: &Machine) -> Ticking {
        Ticking {
            machine: machine.clone(),
            now: 1_000_700_000_000,
            step: 1_000_000,
        }
    }

    #[test]
    fn each_cycle_s_timeline_and_counters_are_kept_and_the_first_is_compared() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = sleeper(directory.path());
        let captured = measured(
            &machine,
            &settings(3),
            &mut clock(&machine),
            Logged {
                resumes: vec![310, 100, 120],
                lost: false,
            },
        );
        assert_eq!(captured.unmet, None, "{captured:?}");
        let names: Vec<&str> = captured.archive.members().map(|(name, _)| name).collect();
        assert!(names.contains(&"capture/suspend/0/sys/power/suspend_stats/success"));
        assert!(
            names.contains(&"capture/suspend/0/sys/kernel/debug/pmc_core/slp_s0_residency_usec")
        );
        assert!(names.contains(&"capture/suspend/3/sys/power/pm_wakeup_irq"));
        assert!(names.contains(&"capture/suspend/record.json"));
        let kept = captured
            .archive
            .members()
            .find(|(name, _)| *name == "capture/suspend/1/kmsg")
            .map(|(_, bytes)| String::from_utf8_lossy(bytes).into_owned())
            .expect("the first cycle's log");
        assert!(!kept.contains("before the capture"), "{kept}");
        assert!(!kept.contains("something else"), "{kept}");
        assert_eq!(kept.lines().count(), 4, "{kept}");
        assert_eq!(
            captured.evidence[0],
            "before the first cycle, the machine slept 4 times since its boot, and failed to 1 times"
        );
        assert_eq!(
            captured.evidence[1..3],
            [
                "/sys/power/pm_print_times put back to 0, read back",
                "/sys/power/pm_debug_messages put back to 0, read back",
            ]
        );
        assert_eq!(
            captured.evidence[4],
            "cycle 1: resume 310 ms; asleep 9500 ms; the slowest callback i915 0000:00:02.0 pci_pm_resume 310 ms"
        );
        assert_eq!(
            captured.evidence[7..],
            [
                "cycle 1 against the later ones: resume took 200 ms more than the later sleeps' median",
                "cycle 1 against the later ones: i915 0000:00:02.0 pci_pm_resume in resume took 200 ms more",
            ]
        );
        assert!(
            captured.evidence[3].starts_with("suspend "),
            "{:?}",
            captured.evidence
        );
        assert_eq!(machine.text(SWITCHES[0]).expect("read"), "0");
    }

    #[test]
    fn a_log_that_cannot_be_read_and_switches_that_are_not_there_are_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = sleeper(directory.path());
        std::fs::remove_file(machine.path(SWITCHES[1])).expect("removed");
        // The second switch, a directory: written, it refuses.
        std::fs::create_dir(machine.path(SWITCHES[1])).expect("made");
        let captured = measured(
            &machine,
            &settings(2),
            &mut clock(&machine),
            Logged {
                resumes: vec![100],
                lost: true,
            },
        );
        assert!(
            captured.evidence[0].starts_with(
                "/sys/power/pm_debug_messages was not switched on, so the timeline lacks what it says: "
            ),
            "{:?}",
            captured.evidence
        );
        assert!(
            captured
                .evidence
                .iter()
                .any(|said| said.starts_with("cycle 2: the kernel's log was not read: ")),
            "{:?}",
            captured.evidence
        );
        assert!(
            captured
                .evidence
                .contains(&"cycle 2: no phase timed; asleep for a time the log does not say; no callback timed".to_owned()),
            "{:?}",
            captured.evidence
        );
    }

    #[test]
    fn a_cycle_that_never_slept_keeps_nothing_and_the_next_keeps_its_number() {
        // A cycle that failed before its sleep -- its counts unread, its
        // alarm not armed -- is woken all the same, and keeps nothing.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = sleeper(directory.path());
        let mut traced = Traced::new(Logged {
            resumes: vec![100],
            lost: false,
        });
        traced.woken(&machine);
        assert_eq!(traced.cycles.len(), 0);
        assert_eq!(traced.archive.members().count(), 0);
        assert_eq!(traced.evidence, Vec::<String>::new());
        // The claim's second cycle sleeps, its alarm armed: it is kept as
        // the second.
        machine
            .write("/sys/class/rtc/rtc0/wakealarm", "1010")
            .expect("armed");
        traced.sleep(&machine).expect("slept");
        traced.woken(&machine);
        assert_eq!(traced.cycles.len(), 1);
        assert_eq!(traced.cycles[0].0, 2);
        assert!(
            traced
                .archive
                .members()
                .any(|(name, _)| name == "capture/suspend/2/timeline.tsv")
        );
    }

    #[test]
    fn records_overwritten_before_they_were_read_are_counted() {
        /// A log whose first read finds its oldest record overwritten.
        struct Overrun(u8);
        impl std::io::Read for Overrun {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                self.0 += 1;
                match self.0 {
                    1 => Err(std::io::Error::from_raw_os_error(
                        atomos_syscall_process::Errno::PIPE.raw_os_error(),
                    )),
                    2 => {
                        buffer[..4].copy_from_slice(b"6,9;");
                        Ok(4)
                    }
                    _ => Ok(0),
                }
            }
        }
        assert_eq!(
            super::rest_of(Overrun(0)).ok(),
            Some(("6,9;".to_owned(), 1))
        );
        assert_eq!(super::overwritten(2, 0), None);
        assert_eq!(
            super::overwritten(2, 1).as_deref(),
            Some(
                "cycle 2: 1 reads of the kernel's log found records overwritten before they were read: the timeline lacks them"
            )
        );
    }

    #[test]
    fn a_switch_that_is_not_put_back_is_said() {
        // A switch that cannot be written back: its file taken away, and
        // a directory in its place, during the sleep.
        struct Taking;
        impl Sleep for Taking {
            fn sleep(&mut self, machine: &Machine) -> Result<(), machine::Error> {
                std::fs::remove_file(machine.path(SWITCHES[0])).expect("removed");
                std::fs::create_dir(machine.path(SWITCHES[0])).expect("made");
                // The second's writes taken by a file that keeps nothing.
                std::fs::remove_file(machine.path(SWITCHES[1])).expect("removed");
                std::os::unix::fs::symlink("/dev/null", machine.path(SWITCHES[1])).expect("linked");
                Err(machine::Error::NoInteger {
                    path: "a refused sleep".to_owned(),
                    text: String::new(),
                })
            }
        }
        let directory = tempfile::tempdir().expect("a directory");
        let machine = sleeper(directory.path());
        let captured = measured(&machine, &settings(1), &mut clock(&machine), Taking);
        assert!(
            captured.evidence[1].starts_with("/sys/power/pm_print_times was not put back to 0: "),
            "{:?}",
            captured.evidence
        );
        assert_eq!(
            captured.evidence[2],
            "/sys/power/pm_debug_messages reads \"\" after it was put back to 0"
        );
        // A machine without s2idle: the claim is unmet, and so the capture.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = sleeper(directory.path());
        machine.write(MEM_SLEEP, "[deep]\n").expect("written");
        let captured = measured(&machine, &settings(1), &mut clock(&machine), Taking);
        assert_eq!(
            captured.unmet.as_deref(),
            Some("the machine offers no s2idle: [deep]")
        );
    }
}

// SPDX-License-Identifier: Apache-2.0

//! A sleep's timeline, as the kernel's log says it while
//! `/sys/power/pm_print_times` and `/sys/power/pm_debug_messages` are on:
//! each device's suspend and resume callback and its microseconds
//! (`<driver> <device>: PM: <callback> returned <error> after <n> usecs`,
//! `drivers/base/power/main.c` in Linux 6.12), each phase of the devices'
//! suspend and resume and its milliseconds (`PM: <phase> of devices
//! complete after <ms> msecs`), and how long the machine slept: from
//! `PM: suspend-to-idle` to `PM: resume from suspend-to-idle` by the log's
//! own clock, which runs on in s2idle, or, where the log has neither -- a
//! sleep its clock stops in, deep's --, `PM: Timekeeping suspended for <s>
//! seconds`, added up -- the decemberplan's #12: what confirms or refutes,
//! offline, the plan's observation that the laptop's first sleep after a
//! boot resumes 310 ms slower than the later ones (roadmap M22.33,
//! R22.48).
//!
//! The log is `/dev/kmsg`'s records, `<priority>,<sequence>,<microseconds>,<flags>;
//! <text>` a line. [`lines`] keeps those of a sleep's timeline and drops
//! every other, so that nothing the kernel says of anything else is kept;
//! [`of`] reads the kept lines. Every line has a meaning or none, so
//! neither can fail: a line that says nothing of a sleep is passed over.

use std::fmt::Write as _;

use atomos_statistics::Sample;

/// The beginnings of the lines of a sleep's timeline the kernel writes
/// without a device's name, after the record's header.
pub const BEGINNINGS: [&str; 12] = [
    "PM: ",
    "ACPI: PM: ",
    "ACPI: EC: ",
    "Freezing ",
    "Restarting tasks",
    "OOM killer ",
    "Filesystems sync",
    "printk: Suspending console",
    "Disabling non-boot CPUs",
    "Enabling non-boot CPUs",
    "random: crng reseeded on system resumption",
    "s2idle ",
];

/// A device's callback in a sleep.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Callback {
    /// The phase it ran in, as the phase's end names it (`resume`,
    /// `noirq resume`); empty where the log ended before the phase did.
    pub phase: String,
    /// The device, its driver's name and its own (`i915 0000:00:02.0`).
    pub device: String,
    /// The callback, its symbol and, for a module's, the module
    /// (`pci_pm_resume`, `usb_dev_resume [usbcore]`).
    pub callback: String,
    /// How long it ran.
    pub microseconds: u64,
}

/// A sleep's timeline.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Timeline {
    /// Each phase and how long it took, in microseconds, in the log's
    /// order.
    pub phases: Vec<(String, u64)>,
    /// Each device's callback, in the log's order.
    pub callbacks: Vec<Callback>,
    /// How long the machine slept, in microseconds: each span from s2idle's
    /// entry to its resume added up, or, where the log has none, each time
    /// timekeeping says it was suspended; none where the log says neither.
    pub suspended: Option<u64>,
}

/// The records of `log`, `/dev/kmsg`'s lines, that belong to a sleep's
/// timeline, each whole with its header: those that begin as
/// [`BEGINNINGS`] says and the devices' callbacks.
#[must_use]
pub fn lines(log: &str) -> String {
    let mut kept = String::new();
    for line in log.lines() {
        let Some(text) = record(line) else {
            continue;
        };
        if BEGINNINGS
            .iter()
            .any(|beginning| text.starts_with(beginning))
            || returned(text).is_some()
            || text.contains(": PM: calling ") && text.contains(" @ ")
        {
            let _ = writeln!(kept, "{line}");
        }
    }
    kept
}

/// The timeline `log`'s records say.
#[must_use]
pub fn of(log: &str) -> Timeline {
    let mut timeline = Timeline::default();
    // The callbacks of the phase that has not ended yet.
    let mut pending: Vec<Callback> = Vec::new();
    // Where s2idle was entered, by the log's clock; the spans it slept;
    // the times timekeeping was suspended.
    let (mut entered, mut idle, mut stopped) = (None, None::<u64>, None::<u64>);
    for line in log.lines() {
        let Some(text) = record(line) else {
            continue;
        };
        if let Some((device, callback, microseconds)) = returned(text) {
            pending.push(Callback {
                phase: String::new(),
                device: device.to_owned(),
                callback: callback.to_owned(),
                microseconds,
            });
        } else if let Some((phase, microseconds)) = phase(text) {
            for mut callback in pending.drain(..) {
                phase.clone_into(&mut callback.phase);
                timeline.callbacks.push(callback);
            }
            timeline.phases.push((phase.to_owned(), microseconds));
        } else if text == "PM: suspend-to-idle" {
            entered = stamp(line);
        } else if text == "PM: resume from suspend-to-idle" {
            let span = entered
                .take()
                .zip(stamp(line))
                .and_then(|(from, to)| to.checked_sub(from));
            idle = span
                .map(|span| idle.unwrap_or(0).saturating_add(span))
                .or(idle);
        } else if let Some(microseconds) = text
            .strip_prefix("PM: Timekeeping suspended for ")
            .and_then(|rest| rest.strip_suffix(" seconds"))
            .and_then(|seconds| fixed(seconds, 6))
        {
            stopped = Some(stopped.unwrap_or(0).saturating_add(microseconds));
        }
    }
    timeline.callbacks.extend(pending);
    timeline.suspended = idle.or(stopped);
    timeline
}

/// The text of `line`, a record of the log after its header; none for a
/// line without a header, or one that continues a record (` KEY=value`).
fn record(line: &str) -> Option<&str> {
    line.split_once(';')
        .filter(|_| !line.starts_with(' '))
        .map(|(_, text)| text)
}

/// The microseconds since boot a record's header says.
fn stamp(line: &str) -> Option<u64> {
    let (header, _) = line.split_once(';')?;
    header.split(',').nth(2)?.parse().ok()
}

/// A callback's return in `text`: the device, the callback, and its
/// microseconds.
fn returned(text: &str) -> Option<(&str, &str, u64)> {
    let (device, rest) = text.split_once(": PM: ")?;
    let (callback, rest) = rest.split_once(" returned ")?;
    let (_, rest) = rest.split_once(" after ")?;
    let microseconds = rest.strip_suffix(" usecs")?.parse().ok()?;
    (!device.is_empty() && !callback.is_empty()).then_some((device, callback, microseconds))
}

/// A phase's end in `text`: its name and its microseconds.
fn phase(text: &str) -> Option<(&str, u64)> {
    let rest = text.strip_prefix("PM: ")?;
    let (name, rest) = rest.split_once(" of devices ")?;
    let (_, after) = rest.split_once(" after ")?;
    let microseconds = fixed(after.strip_suffix(" msecs")?, 3)?;
    Some((name, microseconds))
}

/// `text`, a decimal number of digits with a fraction of up to `places`
/// digits, in units of 10^-`places`.
fn fixed(text: &str, places: u32) -> Option<u64> {
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    if !whole
        .bytes()
        .chain(fraction.bytes())
        .all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let digits = u32::try_from(fraction.len())
        .ok()
        .filter(|digits| *digits <= places)?;
    let whole: u64 = whole.parse().ok()?;
    let fraction: u64 = if fraction.is_empty() {
        0
    } else {
        fraction.parse().ok()?
    };
    whole
        .checked_mul(10_u64.pow(places))?
        .checked_add(fraction.checked_mul(10_u64.pow(places - digits))?)
}

/// `timeline` as a table: each phase, then each callback, a line.
#[must_use]
pub fn table(timeline: &Timeline) -> String {
    let mut table = String::from("phase\tdevice\tcallback\tmicroseconds\n");
    for (phase, microseconds) in &timeline.phases {
        let _ = writeln!(table, "{phase}\t-\t-\t{microseconds}");
    }
    for callback in &timeline.callbacks {
        let _ = writeln!(
            table,
            "{}\t{}\t{}\t{}",
            if callback.phase.is_empty() {
                "-"
            } else {
                &callback.phase
            },
            callback.device,
            callback.callback,
            callback.microseconds
        );
    }
    table
}

/// What took longer in `first` than in the median of `later`, the most
/// first, a sentence each: each phase that did, then at most `most`
/// callbacks, each by its device, its callback and the microseconds it
/// took more. Nothing below a millisecond is said.
#[must_use]
pub fn compared(first: &Timeline, later: &[Timeline], most: usize) -> Vec<String> {
    // The middle value, or the mean of the two middle ones, by the one
    // definition (`atomos_statistics::Sample::median`), to the nearest
    // microsecond; nought of none.
    let median = |values: &[u64]| {
        let values: Vec<i64> = values
            .iter()
            .map(|&value| i64::try_from(value).unwrap_or(i64::MAX))
            .collect();
        Sample::of_integers(&values)
            .ok()
            .and_then(|sample| u64::try_from(sample.median_rounded()).ok())
            .unwrap_or(0)
    };
    let mut said = Vec::new();
    for (phase, microseconds) in &first.phases {
        let others: Vec<u64> = later
            .iter()
            .filter_map(|timeline| {
                timeline
                    .phases
                    .iter()
                    .find(|(each, _)| each == phase)
                    .map(|(_, value)| *value)
            })
            .collect();
        let more = microseconds.saturating_sub(median(&others));
        if more >= 1_000 {
            said.push(format!(
                "{phase} took {} ms more than the later sleeps' median",
                more / 1_000
            ));
        }
    }
    let mut longer: Vec<(u64, &Callback)> = first
        .callbacks
        .iter()
        .filter_map(|callback| {
            let others: Vec<u64> = later
                .iter()
                .filter_map(|timeline| {
                    timeline
                        .callbacks
                        .iter()
                        .find(|each| {
                            each.device == callback.device && each.callback == callback.callback
                        })
                        .map(|each| each.microseconds)
                })
                .collect();
            let more = callback.microseconds.saturating_sub(median(&others));
            (more >= 1_000).then_some((more, callback))
        })
        .collect();
    longer.sort_by_key(|&(more, _)| std::cmp::Reverse(more));
    said.extend(longer.into_iter().take(most).map(|(more, callback)| {
        format!(
            "{} {} in {} took {} ms more",
            callback.device,
            callback.callback,
            if callback.phase.is_empty() {
                "a phase that did not end"
            } else {
                &callback.phase
            },
            more / 1_000
        )
    }));
    said
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{BEGINNINGS, Callback, Timeline, compared, fixed, lines, of, table};

    /// A sleep's records as the laptop's kernel writes them, with records
    /// of other matters among them.
    const LOG: &str = "\
6,2001,100000000,-;PM: suspend entry (s2idle)
6,2002,100870000,-;Filesystems sync: 0.870 seconds
6,2003,100871000,-;wlp0s20f3: deauthenticating from 02:00:00:00:00:01 by local choice
6,2004,100880000,-;Freezing user space processes
6,2005,100890000,-;i915 0000:00:02.0: PM: calling pci_pm_suspend @ 812, parent: pci0000:00
 SUBSYSTEM=pci
 DEVICE=+pci:0000:00:02.0;PM: not a record
6,2006,100950000,-;i915 0000:00:02.0: PM: pci_pm_suspend returned 0 after 60123 usecs
7,2007,100960000,-;PM: suspend of devices complete after 70.456 msecs
7,2008,101000000,-;PM: suspend-to-idle
7,2009,130873000,-;PM: resume from suspend-to-idle
6,2010,130900000,-;xhci_hcd 0000:00:14.0: PM: pci_pm_resume_noirq returned 0 after 2000 usecs
7,2011,130920000,-;PM: noirq resume of devices complete after 20.010 msecs
6,2012,131100000,-;i915 0000:00:02.0: PM: pci_pm_resume returned 0 after 250000 usecs
6,2013,131110000,-;usb 3-1: PM: usb_dev_resume [usbcore] returned 0 after 900 usecs
7,2014,131200000,-;PM: resume of devices complete after 310.250 msecs
6,2015,131210000,-;Restarting tasks ... done.
6,2016,131220000,-;PM: suspend exit
";

    /// The test laptop's fifth, sixth and seventh sleeps since its boot,
    /// as its `suspend` captures kept them (tests/fixtures/suspend).
    const LAPTOP: [&str; 3] = [
        include_str!("../../tests/fixtures/suspend/sleep-5.kmsg"),
        include_str!("../../tests/fixtures/suspend/sleep-6.kmsg"),
        include_str!("../../tests/fixtures/suspend/sleep-7.kmsg"),
    ];

    #[test]
    fn the_laptop_resumes_in_the_time_its_ethernet_controller_takes() {
        let [fifth, sixth, seventh] = LAPTOP.map(|log| {
            // What the capture kept, it keeps again whole.
            assert_eq!(lines(log), log);
            of(log)
        });
        for sleep in [&fifth, &sixth, &seventh] {
            let phases: Vec<&str> = sleep.phases.iter().map(|(name, _)| name.as_str()).collect();
            assert_eq!(
                phases,
                [
                    "suspend",
                    "start suspend",
                    "late suspend",
                    "noirq suspend",
                    "noirq resume",
                    "early resume",
                    "resume",
                ]
            );
            assert_eq!(sleep.callbacks.len(), 444);
            // The resume of the devices is e1000e's, less than a millisecond
            // short of it: every other device resumes beside it, i915's
            // among them.
            let resume = sleep.phases[6].1;
            let slowest = sleep
                .callbacks
                .iter()
                .filter(|callback| callback.phase == "resume")
                .max_by_key(|callback| callback.microseconds)
                .expect("a callback of the resume");
            assert_eq!(
                (slowest.device.as_str(), slowest.callback.as_str()),
                ("e1000e 0000:00:1f.6", "pci_pm_resume")
            );
            assert!(resume - slowest.microseconds < 1_000, "{resume}");
        }
        assert_eq!(
            [fifth.suspended, sixth.suspended, seventh.suspended],
            [Some(29_513_375), Some(29_527_382), Some(28_813_376)]
        );
        // The fifth sleep's resume against the later two: 7 ms, no first
        // resume's penalty after the first sleeps since boot.
        assert_eq!(
            compared(&fifth, &[sixth, seventh], 5),
            [
                "late suspend took 21 ms more than the later sleeps' median",
                "resume took 7 ms more than the later sleeps' median",
                "pcieport 0000:00:07.0 pci_pm_suspend in suspend took 21 ms more",
                "i915 0000:00:02.0 pci_pm_suspend_late in late suspend took 21 ms more",
                "tpm_tis NTC0702:00 acpi_subsys_suspend in suspend took 11 ms more",
                "e1000e 0000:00:1f.6 pci_pm_resume in resume took 7 ms more",
                "usb usb2 usb_dev_suspend [usbcore] in suspend took 5 ms more",
            ]
        );
    }

    #[test]
    fn a_sleep_s_lines_are_kept_whole_and_nothing_else() {
        let kept = lines(LOG);
        assert!(!kept.contains("deauthenticating"), "{kept}");
        assert!(!kept.contains("SUBSYSTEM"), "{kept}");
        assert_eq!(kept.lines().count(), 15, "{kept}");
        assert!(kept.starts_with("6,2001,100000000,-;PM: suspend entry (s2idle)\n"));
        assert!(kept.contains("@ 812, parent: pci0000:00\n"));
        assert_eq!(lines("no header at all\n"), "");
    }

    #[test]
    fn the_timeline_holds_each_phase_each_callback_in_its_phase_and_the_time_asleep() {
        let timeline = of(&lines(LOG));
        assert_eq!(
            timeline.phases,
            [
                ("suspend".to_owned(), 70_456),
                ("noirq resume".to_owned(), 20_010),
                ("resume".to_owned(), 310_250),
            ]
        );
        // From s2idle's entry to its resume, by the log's own clock.
        assert_eq!(timeline.suspended, Some(29_873_000));
        assert_eq!(
            timeline.callbacks[2],
            Callback {
                phase: "resume".to_owned(),
                device: "i915 0000:00:02.0".to_owned(),
                callback: "pci_pm_resume".to_owned(),
                microseconds: 250_000,
            }
        );
        assert_eq!(timeline.callbacks.len(), 4);
        assert_eq!(timeline.callbacks[3].callback, "usb_dev_resume [usbcore]");
        assert_eq!(
            table(&timeline).lines().nth(4),
            Some("suspend\ti915 0000:00:02.0\tpci_pm_suspend\t60123")
        );
        // A log that ends inside a phase keeps its callbacks, of no phase.
        let cut = of("6,1,1,-;usb 3-1: PM: usb_dev_resume returned 0 after 900 usecs\n");
        assert_eq!(cut.callbacks[0].phase, "");
        assert_eq!(
            table(&cut),
            "phase\tdevice\tcallback\tmicroseconds\n-\tusb 3-1\tusb_dev_resume\t900\n"
        );
    }

    #[test]
    fn a_sleep_the_log_s_clock_stops_in_is_timed_by_timekeeping() {
        // Deep: no span of s2idle, each time timekeeping was suspended
        // added up.
        let deep = of("6,1,1,-;PM: suspend entry (deep)\n\
             6,2,2,-;PM: Timekeeping suspended for 29.873 seconds\n\
             6,3,3,-;PM: Timekeeping suspended for 30.000 seconds\n");
        assert_eq!(deep.suspended, Some(59_873_000));
        // Where s2idle's span is said, it is the time asleep.
        let both = of(&format!(
            "{LOG}6,2017,131230000,-;PM: Timekeeping suspended for 1.000 seconds\n"
        ));
        assert_eq!(both.suspended, Some(29_873_000));
    }

    #[test]
    fn lines_that_only_look_like_a_sleep_s_say_nothing() {
        for text in [
            ": PM: x returned 0 after 5 usecs",
            "dev: PM:  returned 0 after 5 usecs",
            "dev: f returned 0 after 5 usecs",
            "dev: PM: f returned 0 after many usecs",
            "dev: PM: f returned 0 after 5",
            "dev: PM: f returned 0",
            "dev PM: f returned",
            "PM: resume of devices complete after 1.2345 msecs",
            "PM: resume of devices complete after x.5 msecs",
            "PM: resume of devices complete after 1.x msecs",
            "PM: resume of devices complete after 1.5",
            "PM: resume of devices complete",
            "PM: resume complete",
            "PM: Timekeeping suspended for a while",
            // A resume from s2idle with no entry before it, or its entry
            // after it, or no header to time it by.
            "7,5,500,-;PM: resume from suspend-to-idle",
            "7,5,500,-;PM: suspend-to-idle\n7,6,400,-;PM: resume from suspend-to-idle",
            "PM: suspend-to-idle\n7,6,400,-;PM: resume from suspend-to-idle",
        ] {
            assert_eq!(of(text), Timeline::default(), "{text}");
        }
        assert_eq!(fixed("7", 3), Some(7_000));
        assert_eq!(fixed("18446744073709551615.5", 3), None);
        assert_eq!(fixed("1.+5", 3), None);
        assert_eq!(fixed("+1", 3), None);
    }

    #[test]
    fn the_first_sleep_is_compared_with_the_later_ones_median() {
        let first = of(&lines(LOG));
        let later: Vec<Timeline> = [60_000_u64, 61_000, 300_000]
            .iter()
            .map(|graphics| {
                of(&LOG
                    .replace("after 250000 usecs", &format!("after {graphics} usecs"))
                    .replace("after 310.250 msecs", "after 120.000 msecs"))
            })
            .collect();
        assert_eq!(
            compared(&first, &later, 2),
            [
                "resume took 190 ms more than the later sleeps' median",
                "i915 0000:00:02.0 pci_pm_resume in resume took 189 ms more",
            ]
        );
        // Of two later sleeps, the median is the mean of the two.
        assert_eq!(
            compared(&first, &later[1..], 2),
            [
                "resume took 190 ms more than the later sleeps' median",
                "i915 0000:00:02.0 pci_pm_resume in resume took 69 ms more",
            ]
        );
        // Against no later sleep, everything the first took is more.
        let alone = compared(&first, &[], 1);
        assert_eq!(alone.len(), 4, "{alone:?}");
        assert_eq!(
            alone[3],
            "i915 0000:00:02.0 pci_pm_resume in resume took 250 ms more"
        );
        let cut = of("6,1,1,-;usb 3-1: PM: usb_dev_resume returned 0 after 9000 usecs\n");
        assert_eq!(
            compared(&cut, &[], 1),
            ["usb 3-1 usb_dev_resume in a phase that did not end took 9 ms more"]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        #[test]
        fn any_log_reads_and_keeps_only_lines_it_was_given(
            records in prop::collection::vec(
                (
                    prop::sample::select(vec!["6,1,1,-;", " ", ""]),
                    prop::sample::select(BEGINNINGS.to_vec()),
                    "[^\\p{Cc};]{0,40}",
                ),
                0..12,
            ),
            // `/dev/kmsg` writes no control character -- the kernel
            // escapes each as `\xNN` -- so neither does a drawn log.
            noise in "\\PC{0,200}",
        ) {
            // Of records that begin as a timeline's do, those with a
            // header are kept, and neither a continuation nor a line
            // without one.
            let laid: String = records
                .iter()
                .flat_map(|(header, beginning, text)| [*header, *beginning, text.as_str(), "\n"])
                .collect();
            let headed = records.iter().filter(|(header, ..)| *header == "6,1,1,-;").count();
            prop_assert_eq!(lines(&laid).lines().count(), headed);
            let log = format!("{laid}{noise}");
            let kept = lines(&log);
            for line in kept.lines() {
                prop_assert!(log.lines().any(|given| given == line));
            }
            let read = of(&log);
            prop_assert_eq!(
                table(&read).lines().count(),
                1 + read.phases.len() + read.callbacks.len()
            );
        }
    }
}

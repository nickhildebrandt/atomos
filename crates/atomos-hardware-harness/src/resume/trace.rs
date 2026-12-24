// SPDX-License-Identifier: Apache-2.0

//! The kernel's trace of a sleep and its resume, as the harness's recorder
//! ([`super::recorder`]) has tracefs write it out: the power-management
//! tracepoints' events, DRM's delivered blanks and the recorder's marks of
//! the wall clock, each with its time on the instance's clock (`boot`, the
//! one that counts the time asleep).
//!
//! Each line is read by the one reader of tracefs's lines
//! (`atomos_frametrace::line`), each event's own text here, as Linux 6.12
//! writes it (`include/trace/events/power.h`, `drm_trace.h`):
//!
//! ```text
//!    systemd-sleep-4130    [003] .....   386.238016: suspend_resume: dpm_resume_noirq[16] end
//!   kworker/u48:47-1400    [006] .....   385.933612: device_pm_callback_start: e1000e 0000:00:1f.6, parent: pci0000:00, noirq bus [resume]
//!   kworker/u48:47-1400    [006] .....   385.944816: device_pm_callback_end: e1000e 0000:00:1f.6, err=0
//!           <idle>-0       [011] d.h2.   386.526864: drm_vblank_event: crtc=0, seq=8317, time=149970373240, high-prec=true
//!             bash-4040    [010] .....   317.366566: tracing_mark_write: hardware-harness wall-clock 1798022814439374482
//! ```
//!
//! [`read`] reads exactly that and refuses everything else with its line:
//! an event the recorder does not enable is not in a trace it made. The
//! header's account and the kernel's words of a loss are kept
//! ([`Trace::lost`]): a trace that lost an event cannot say a resume's
//! phases whole.

use atomos_frametrace::line::{self, Line, decimal, digits};

use super::recorder::MARK;

/// A trace, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trace {
    /// The events the kernel wrote into the buffer while tracing.
    pub written: u64,
    /// The events the buffer still held when it was read.
    pub kept: u64,
    /// The lines in which the kernel said it lost events.
    pub losses: u64,
    /// The events, in the order of their times.
    pub events: Vec<Event>,
}

impl Trace {
    /// The events the trace is known to have lost: those overwritten
    /// before it was read, and one at least for each line in which the
    /// kernel said it lost some.
    #[must_use]
    pub fn lost(&self) -> u64 {
        self.written
            .saturating_sub(self.kept)
            .saturating_add(self.losses)
    }
}

/// One event of the trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// When, on the boot clock, in nanoseconds; the trace says it to the
    /// microsecond.
    pub time_ns: i64,
    /// What happened.
    pub kind: Kind,
}

/// What an event says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// `suspend_resume`: a step of the sleep or of the resume began or
    /// ended -- `machine_suspend`, `dpm_resume_noirq`, `thaw_processes`.
    Step {
        /// The step, by the kernel's name for it.
        step: String,
        /// The number the kernel writes in brackets beside it: for
        /// `machine_suspend` the state slept in (1 to idle, 3 to memory),
        /// for the devices' steps the event of power management.
        value: u64,
        /// Whether it began; it ended otherwise.
        begun: bool,
    },
    /// `device_pm_callback_start`: a device's callback began.
    CallbackBegun {
        /// The device, as its driver and its name: `e1000e 0000:00:1f.6`.
        device: String,
        /// What the callback is for: `resume`, `suspend`.
        event: String,
    },
    /// `device_pm_callback_end`: a device's callback ended.
    CallbackEnded {
        /// The device, as its driver and its name.
        device: String,
        /// What it returned: zero, or a negated error number.
        error: i32,
    },
    /// `drm_vblank_event`: a blank delivered to a client of the display --
    /// a page flip completed, or a wait for a blank ended.
    Blank,
    /// The recorder's mark: the wall clock as it was read just before the
    /// mark was written, in nanoseconds since the epoch.
    Wall(i64),
}

/// Why a trace does not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A line is not one of the trace's.
    #[error("line {line} of the trace: {fault}")]
    Malformed {
        /// The line, counting from one.
        line: usize,
        /// What is wrong with it.
        fault: Fault,
    },
    /// The header does not say how many events were written and kept, so
    /// that a loss could not be seen.
    #[error(
        "the trace says nowhere how many events were written and kept \
         (\"# entries-in-buffer/entries-written:\"), so a loss could not be seen"
    )]
    Unaccounted,
    /// The events are not in the order of their times.
    #[error("line {line} of the trace is earlier than the line before it")]
    Disordered {
        /// The line, counting from one.
        line: usize,
    },
}

/// What is wrong with a line ([`Error::Malformed`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Fault {
    /// It is no line of tracefs's.
    #[error("{0}")]
    Line(line::Error),
    /// Its event is not one the recorder enables.
    #[error("the event {0} is none the recorder enables")]
    Event(String),
    /// Its event's text is not what the kernel writes for it.
    #[error("the {event} event's text is not \"{expected}\"")]
    Fields {
        /// The event's name.
        event: &'static str,
        /// What the kernel writes for it.
        expected: &'static str,
    },
}

/// Read a trace.
///
/// # Errors
///
/// [`Error::Malformed`] for a line that is no event the recorder enables in
/// the kernel's format, [`Error::Unaccounted`] for a trace without the
/// header that accounts for its events, [`Error::Disordered`] for an event
/// earlier than the one before it.
pub fn read(text: &str) -> Result<Trace, Error> {
    let mut account = None;
    let mut losses = 0_u64;
    let mut events: Vec<Event> = Vec::new();
    for (index, text) in text.lines().enumerate() {
        let number = index + 1;
        let malformed = |fault| Error::Malformed {
            line: number,
            fault,
        };
        let stamped = match line::read(text).map_err(|error| malformed(Fault::Line(error)))? {
            Line::Blank | Line::Header => continue,
            Line::Account { kept, written } => {
                account = Some((kept, written));
                continue;
            }
            Line::Loss => {
                losses += 1;
                continue;
            }
            Line::Event(stamped) => stamped,
        };
        let kind = kind(stamped.name, stamped.text).map_err(malformed)?;
        if events
            .last()
            .is_some_and(|last| last.time_ns > stamped.time_ns)
        {
            return Err(Error::Disordered { line: number });
        }
        events.push(Event {
            time_ns: stamped.time_ns,
            kind,
        });
    }
    let (kept, written) = account.ok_or(Error::Unaccounted)?;
    Ok(Trace {
        written,
        kept,
        losses,
        events,
    })
}

/// The event `name`'s own `text`.
fn kind(name: &str, text: &str) -> Result<Kind, Fault> {
    match name {
        "suspend_resume" => step(text).ok_or(Fault::Fields {
            event: "suspend_resume",
            expected: "<step>[<n>] begin|end",
        }),
        "device_pm_callback_start" => callback_begun(text).ok_or(Fault::Fields {
            event: "device_pm_callback_start",
            expected: "<driver> <device>, parent: <parent>, <callback>[<event>]",
        }),
        "device_pm_callback_end" => text
            .rsplit_once(", err=")
            .and_then(|(device, error)| {
                Some(Kind::CallbackEnded {
                    device: named(device)?.to_owned(),
                    error: decimal(error)?,
                })
            })
            .ok_or(Fault::Fields {
                event: "device_pm_callback_end",
                expected: "<driver> <device>, err=<decimal>",
            }),
        "drm_vblank_event" => {
            text.starts_with("crtc=")
                .then_some(Kind::Blank)
                .ok_or(Fault::Fields {
                    event: "drm_vblank_event",
                    expected: "crtc=<n>, seq=<n>, time=<ns>, high-prec=true|false",
                })
        }
        "tracing_mark_write" => text
            .strip_prefix(MARK)
            .and_then(digits)
            .and_then(|wall| i64::try_from(wall).ok())
            .map(Kind::Wall)
            .ok_or(Fault::Fields {
                event: "tracing_mark_write",
                expected: "hardware-harness wall-clock <ns since the epoch>",
            }),
        other => Err(Fault::Event(other.to_owned())),
    }
}

/// `suspend_resume`'s text: `<step>[<n>] begin` or `end`.
fn step(text: &str) -> Option<Kind> {
    let (step, edge) = text.rsplit_once(' ')?;
    let begun = match edge {
        "begin" => true,
        "end" => false,
        _ => return None,
    };
    let (step, value) = step.strip_suffix(']')?.rsplit_once('[')?;
    let value = digits(value)?;
    (!step.is_empty() && !step.contains(char::is_whitespace)).then(|| Kind::Step {
        step: step.to_owned(),
        value,
        begun,
    })
}

/// `device_pm_callback_start`'s text: `<driver> <device>, parent:
/// <parent>, <callback>[<event>]`, where the callback names the phase and
/// whose callback it is (`noirq bus `, `early power domain `) or nothing.
fn callback_begun(text: &str) -> Option<Kind> {
    let (device, rest) = text.split_once(", parent: ")?;
    let (_parent, called) = rest.split_once(", ")?;
    let (_callback, event) = called.strip_suffix(']')?.rsplit_once('[')?;
    let device = named(device)?;
    (!event.is_empty()).then(|| Kind::CallbackBegun {
        device: device.to_owned(),
        event: event.to_owned(),
    })
}

/// A device as the callbacks' events name it, its driver and its name, or
/// none where that is empty.
fn named(device: &str) -> Option<&str> {
    (!device.trim().is_empty()).then_some(device)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::proptest;

    use super::{Error, Event, Fault, Kind, read};

    /// The header tracefs writes for `nop`, with an account.
    const HEADER: &str = "# tracer: nop\n#\n# entries-in-buffer/entries-written: 6/6   #P:12\n#\n";

    #[test]
    fn every_event_the_recorder_enables_is_read_as_the_kernel_writes_it() {
        let trace = read(&format!(
            "{HEADER}\
             \x20           bash-4040    [010] .....   317.366566: tracing_mark_write: hardware-harness wall-clock 1798022814439374482\n\
             \x20  systemd-sleep-4130    [007] .....   326.005347: suspend_resume: suspend_enter[1] begin\n\
             \x20 kworker/u48:47-1400    [006] .....   385.933612: device_pm_callback_start: e1000e 0000:00:1f.6, parent: pci0000:00, noirq bus [resume]\n\
             \x20 kworker/u48:47-1400    [006] .....   385.944816: device_pm_callback_end: e1000e 0000:00:1f.6, err=-16\n\
             \x20  systemd-sleep-4130    [000] .....   386.653006: device_pm_callback_start: net home, parent: 0000:00:1f.6, [resume]\n\
             \x20         <idle>-0       [011] d.h2.   386.943120: drm_vblank_event: crtc=0, seq=8342, time=150386769804, high-prec=true\n"
        ))
        .expect("reads");
        assert_eq!(trace.lost(), 0);
        assert_eq!(
            trace.events,
            [
                Event {
                    time_ns: 317_366_566_000,
                    kind: Kind::Wall(1_798_022_814_439_374_482)
                },
                Event {
                    time_ns: 326_005_347_000,
                    kind: Kind::Step {
                        step: "suspend_enter".to_owned(),
                        value: 1,
                        begun: true
                    }
                },
                Event {
                    time_ns: 385_933_612_000,
                    kind: Kind::CallbackBegun {
                        device: "e1000e 0000:00:1f.6".to_owned(),
                        event: "resume".to_owned()
                    }
                },
                Event {
                    time_ns: 385_944_816_000,
                    kind: Kind::CallbackEnded {
                        device: "e1000e 0000:00:1f.6".to_owned(),
                        error: -16
                    }
                },
                Event {
                    time_ns: 386_653_006_000,
                    kind: Kind::CallbackBegun {
                        device: "net home".to_owned(),
                        event: "resume".to_owned()
                    }
                },
                Event {
                    time_ns: 386_943_120_000,
                    kind: Kind::Blank
                },
            ]
        );
    }

    #[test]
    fn the_kernel_s_words_for_lost_events_are_counted() {
        let trace = read(
            "# entries-in-buffer/entries-written: 4/9   #P:12\n\
             ##### CPU 2 buffer started ####\n\
             CPU:2 [LOST 31 EVENTS]\n",
        )
        .expect("reads");
        assert_eq!(trace.lost(), 5 + 2);
        assert_eq!(trace.events, []);
    }

    #[test]
    fn a_line_the_recorder_did_not_make_is_refused_by_its_line() {
        let refused = |line: &str| read(&format!("{HEADER}{line}\n")).expect_err("refused");
        let malformed = |fault| Error::Malformed { line: 5, fault };
        assert_eq!(
            refused("  a-1 [000] 1.000000: irq_handler_entry: irq=171 name=home"),
            malformed(Fault::Event("irq_handler_entry".to_owned()))
        );
        assert_eq!(
            refused("  a-1 [000] 1.000000"),
            malformed(Fault::Line(atomos_frametrace::line::Error::Context))
        );
        for (line, event) in [
            ("suspend_resume: dpm_resume[16] going", "suspend_resume"),
            ("suspend_resume: dpm_resume[x] end", "suspend_resume"),
            ("suspend_resume: dpm_resume 16 end", "suspend_resume"),
            ("suspend_resume: [16] end", "suspend_resume"),
            ("suspend_resume: end", "suspend_resume"),
            (
                "device_pm_callback_start: e1000e 0000:00:1f.6, noirq bus [resume]",
                "device_pm_callback_start",
            ),
            (
                "device_pm_callback_start: e1000e 0000:00:1f.6, parent: pci0000:00 [resume]",
                "device_pm_callback_start",
            ),
            (
                "device_pm_callback_start: e1000e 0000:00:1f.6, parent: pci0000:00, noirq bus resume",
                "device_pm_callback_start",
            ),
            (
                "device_pm_callback_start: e1000e 0000:00:1f.6, parent: pci0000:00, noirq bus []",
                "device_pm_callback_start",
            ),
            (
                "device_pm_callback_start:  , parent: pci0000:00, [resume]",
                "device_pm_callback_start",
            ),
            (
                "device_pm_callback_end: e1000e 0000:00:1f.6, err=+1",
                "device_pm_callback_end",
            ),
            (
                "device_pm_callback_end: e1000e 0000:00:1f.6",
                "device_pm_callback_end",
            ),
            ("device_pm_callback_end:  , err=0", "device_pm_callback_end"),
            ("drm_vblank_event: seq=1", "drm_vblank_event"),
            (
                "tracing_mark_write: REALTIME 1798022814.439374482",
                "tracing_mark_write",
            ),
            (
                "tracing_mark_write: hardware-harness wall-clock 9223372036854775808",
                "tracing_mark_write",
            ),
        ] {
            let Error::Malformed {
                fault: Fault::Fields { event: said, .. },
                ..
            } = refused(&format!("  a-1 [000] 1.000000: {line}"))
            else {
                panic!("{line} refused as something else");
            };
            assert_eq!(said, event, "{line}");
        }
        assert_eq!(
            read("# entries-in-buffer/entries-written: 9   #P:4\n").expect_err("refused"),
            Error::Malformed {
                line: 1,
                fault: Fault::Line(atomos_frametrace::line::Error::Account)
            }
        );
        assert_eq!(read("").expect_err("refused"), Error::Unaccounted);
        assert_eq!(
            read(&format!(
                "{HEADER}  a-1 [000] 2.000000: drm_vblank_event: crtc=0\n  a-1 [000] 1.000000: drm_vblank_event: crtc=0\n"
            ))
            .expect_err("refused"),
            Error::Disordered { line: 6 }
        );
        assert_eq!(
            refused("  a-1 [000] 1.000000: irq_handler_entry: x").to_string(),
            "line 5 of the trace: the event irq_handler_entry is none the recorder enables"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_text_reads_or_is_refused_and_what_reads_is_in_time_order(text in "(?s).{0,400}") {
            if let Ok(trace) = read(&text) {
                assert!(trace.events.windows(2).all(|pair| pair[0].time_ns <= pair[1].time_ns));
            }
        }
    }
}

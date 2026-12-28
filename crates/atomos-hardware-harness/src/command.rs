// SPDX-License-Identifier: Apache-2.0

//! What the program's command line asks (decision 0263), as its tree reads
//! it ([`crate::command_line`]): a claim, with the few numbers it takes,
//! of the machine it runs on or of the one under `--root`; a capture of a
//! topic ([`crate::capture`]); the list of both; or the script `capture
//! gestures` records ([`crate::capture::gestures::script`]). A claim's or
//! a capture's record is said to the journal and written to standard
//! output as one JSON line, and the program ends with the record's status
//! ([`crate::record::status`]). `cargo xtask hardware` copies the program
//! to the machine under test and starts it there, one claim a run; a
//! person may start it the same way.

use std::io::Write;
use std::path::{Path, PathBuf};

use atomos_arguments::{Flag, Invocation};

use crate::capture::{self, Topic};
use crate::command_line::{
    CAPTURE, CLAIMS, COMMAND_LINE, CYCLES, LIST, ROOT_DIRECTORY, SAMPLES, SCRIPT, SECONDS,
    SLEEP_SECONDS, TOPICS,
};
use crate::journal;
use crate::machine::Machine;
use crate::record::{self, Record};

/// The most sleep cycles a run takes: fifty times the roadmap's 200, so
/// that a soak fits and a typing error does not hold a machine for weeks.
pub const MOST_CYCLES: u32 = 10_000;

/// The longest a claim measures, in seconds: a day.
pub const MOST_SECONDS: u32 = 86_400;

/// The shortest sleep `suspend` takes, in seconds. Its alarm is armed a
/// second after the RTC's tick, and the machine enters the sleep after it:
/// up to 2 s on the laptop, 0.87 s of that the file systems' sync
/// (measurement 0184). An alarm that fires before the sleep is entered is
/// cleared by the suspend and leaves the machine asleep with nothing to
/// wake it, so the sleep is five times the longest entry measured.
pub const LEAST_SLEEP: u32 = 10;

/// The most inputs a run injects: each a recorded phase of eight bytes, so
/// that a run's memory stays under a mebibyte.
pub const MOST_SAMPLES: u32 = 100_000;

/// A claim the program asks the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim {
    /// The machine sleeps in s2idle, reaches its deepest hardware state and
    /// wakes again.
    Suspend,
    /// What the machine draws at idle.
    Power,
    /// How hot the machine runs under load, and whether it throttles.
    Thermal,
    /// The session's compositor draws on the GPU.
    Gpu,
    /// The session's compositor's renderer is a GPU's, on its render node,
    /// and Mesa keeps no shader cache for it.
    Renderer,
    /// A pointer's motion reaches the screen within its budget.
    PointerLatency,
    /// A touchpad's motion reaches the screen within its budget.
    TouchpadLatency,
    /// The overview opens at the display rate.
    Overview,
    /// The window switcher's popup fades out at the display rate.
    WindowSwitcher,
    /// Closing the lid sleeps the machine, and opening it wakes it.
    Lid,
    /// The machine's camera is there and bound to its driver.
    Camera,
    /// The machine's sound card plays and records.
    Sound,
    /// The machine's Wi-Fi is associated by SAE.
    Wifi,
    /// A version that cannot start put on trial through the machine's
    /// boot counting: the first half of `reboot --rollback`.
    RollbackTrial,
    /// The trial started once and the machine fell back to the version it
    /// ran: the second half, after the restart.
    Rollback,
}

impl Claim {
    /// Every claim, in the order `list` says them.
    pub const ALL: [Self; 15] = [
        Self::Suspend,
        Self::Power,
        Self::Thermal,
        Self::Gpu,
        Self::Renderer,
        Self::PointerLatency,
        Self::TouchpadLatency,
        Self::Overview,
        Self::WindowSwitcher,
        Self::Lid,
        Self::Camera,
        Self::Sound,
        Self::Wifi,
        Self::RollbackTrial,
        Self::Rollback,
    ];

    /// The word the claim is asked by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Suspend => "suspend",
            Self::Power => "power",
            Self::Thermal => "thermal",
            Self::Gpu => "gpu",
            Self::Renderer => "renderer",
            Self::PointerLatency => "pointer-latency",
            Self::TouchpadLatency => "touchpad-latency",
            Self::Overview => "overview",
            Self::WindowSwitcher => "window-switcher",
            Self::Lid => "lid",
            Self::Camera => "camera",
            Self::Sound => "sound",
            Self::Wifi => "wifi",
            Self::RollbackTrial => "rollback-trial",
            Self::Rollback => "rollback",
        }
    }
}

impl Claim {
    /// The measures a trend of the claim is drawn by, the first the record
    /// holds of them put first ([`crate::record::Record::led_by`]): its
    /// bounded number -- the slowest resume, the 95th percentile, the
    /// hottest zone, the frames dropped -- never a count of what was done.
    #[must_use]
    pub const fn headline(self) -> &'static [&'static str] {
        match self {
            Self::Suspend => &["resume-max"],
            Self::Power => &["package-power"],
            Self::Thermal => &["hottest"],
            Self::Gpu => &["render-engine-grown", "render-cycles-grown"],
            Self::Renderer => &["shader-cache-lines"],
            Self::PointerLatency | Self::TouchpadLatency => &["latency-p95"],
            Self::Overview | Self::WindowSwitcher => &["dropped"],
            Self::Lid => &["resume"],
            Self::Camera => &["capture-nodes"],
            Self::Sound | Self::RollbackTrial => &[],
            Self::Wifi => &["associated-by-sae"],
            Self::Rollback => &["tries-done"],
        }
    }
}

/// The numbers a run was given; each claim takes its own default for one
/// it was not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Settings {
    /// How many times to repeat what the claim does: sleep cycles.
    pub cycles: Option<u32>,
    /// How long to measure, in seconds: a sleep, an idle or a load.
    pub seconds: Option<u32>,
    /// How many samples to take: injected inputs, or an animation's runs.
    pub samples: Option<u32>,
}

/// What the command line asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// A claim, with its numbers, of the machine under `root` -- `/` where
    /// none is given.
    Claim {
        /// The claim.
        claim: Claim,
        /// Its numbers.
        settings: Settings,
        /// The root the machine's files are under, where one was given.
        root: Option<PathBuf>,
    },
    /// A capture of `topic`, with its numbers, of the machine under
    /// `root` -- `/` where none is given.
    Capture {
        /// What it captures.
        topic: Topic,
        /// Its numbers.
        settings: Settings,
        /// The root the machine's files are under, where one was given.
        root: Option<PathBuf>,
    },
    /// The claims and the captures, a line each.
    List,
    /// The script `capture gestures` records, for the seconds given.
    Script {
        /// Its numbers: the seconds the recording takes.
        settings: Settings,
    },
}

/// What `invocation`, the tree's reading of the command line, asks: none
/// for an invocation of no command, or of `capture` and no topic, which
/// the tree never gives.
#[must_use]
pub fn asked(invocation: &Invocation) -> Option<Asked> {
    let command = invocation.command();
    let number = |flag: &Flag| invocation.value::<u32>(flag).ok().flatten();
    let settings = Settings {
        cycles: number(&CYCLES),
        seconds: number(&SECONDS).or_else(|| number(&SLEEP_SECONDS)),
        samples: number(&SAMPLES),
    };
    let root = invocation.value::<PathBuf>(&ROOT_DIRECTORY).ok().flatten();
    if std::ptr::eq(command, &raw const LIST) {
        return Some(Asked::List);
    }
    if std::ptr::eq(command, &raw const SCRIPT) {
        return Some(Asked::Script { settings });
    }
    if let Some(at) = CLAIMS
        .iter()
        .position(|claim| std::ptr::eq(command, *claim))
    {
        return Some(Asked::Claim {
            claim: Claim::ALL[at],
            settings,
            root,
        });
    }
    let captured = invocation
        .path
        .get(1)
        .is_some_and(|above| std::ptr::eq(*above, &raw const CAPTURE));
    TOPICS
        .iter()
        .position(|topic| captured && std::ptr::eq(command, *topic))
        .map(|at| Asked::Capture {
            topic: Topic::ALL[at],
            settings,
            root,
        })
}

/// The program run as `invocation` asks: a claim or a capture asked of the
/// machine and its record answered ([`answered`]), the list written
/// ([`listed`]) or the script ([`scripted`]), each on standard output,
/// what could not be done on standard error. The status it ends with; the
/// usage status for an invocation the tree never gives ([`asked`]).
#[expect(
    clippy::disallowed_methods,
    reason = "the harness answers the unit and the controller that started it: a JSON line on standard output, a word on standard error, never a person (decision 0263, CONTRIBUTING.md §6b)"
)]
#[must_use]
pub fn run(invocation: &Invocation) -> u8 {
    let (output, errors) = (&mut std::io::stdout().lock(), &mut std::io::stderr());
    match asked(invocation) {
        Some(Asked::Script { settings }) => scripted(&settings, output, errors),
        Some(Asked::List) => listed(output, errors),
        Some(Asked::Claim {
            claim,
            settings,
            root,
        }) => {
            let machine = root.map_or_else(Machine::this, Machine::under);
            let record = crate::claims::run(claim, &machine, &settings);
            answered(
                &record,
                output,
                &machine.path(atomos_journal::SOCKET),
                errors,
            )
        }
        Some(Asked::Capture {
            topic,
            settings,
            root,
        }) => {
            let machine = root.map_or_else(Machine::this, Machine::under);
            let record = capture::run(topic, &machine, &settings);
            answered(
                &record,
                output,
                &machine.path(atomos_journal::SOCKET),
                errors,
            )
        }
        None => COMMAND_LINE.usage,
    }
}

/// The script `capture gestures` records the person following for the
/// seconds `settings` give -- [`capture::gestures::SECONDS`] where they
/// give none -- written to `output`, as `script` asks.
/// The status the program ends with: 0, or 74 (`EX_IOERR`) where it could
/// not be written, said to `errors`.
pub fn scripted(settings: &Settings, output: &mut impl Write, errors: &mut impl Write) -> u8 {
    let script = capture::gestures::script(settings.seconds.unwrap_or(capture::gestures::SECONDS));
    match output
        .write_all(script.as_bytes())
        .and_then(|()| output.flush())
    {
        Ok(()) => 0,
        Err(error) => {
            // Standard error is the last place left to say anything.
            let _ = writeln!(
                errors,
                "atomos-hardware-harness: the script was not written: {}",
                atomos_error::said(&error)
            );
            74
        }
    }
}

/// Every claim's word, one a line, then every capture's, `capture` and its
/// topic, written to `output`, as `list` asks.
/// The status the program ends with: 0, or 74 (`EX_IOERR`) where the list
/// could not be written, said to `errors`.
pub fn listed(output: &mut impl Write, errors: &mut impl Write) -> u8 {
    let written = Claim::ALL
        .iter()
        .try_for_each(|claim| writeln!(output, "{}", claim.word()))
        .and_then(|()| {
            Topic::ALL
                .iter()
                .try_for_each(|topic| writeln!(output, "capture {}", topic.word()))
        })
        .and_then(|()| output.flush());
    match written {
        Ok(()) => 0,
        Err(error) => {
            // Standard error is the last place left to say anything.
            let _ = writeln!(
                errors,
                "atomos-hardware-harness: the list was not written: {}",
                atomos_error::said(&error)
            );
            74
        }
    }
}

/// `record` answered: said to the journal listening at `journal_socket`
/// first, so that the machine keeps it whatever becomes of the program's
/// output, then written to `output` as its JSON line. What could not be
/// done is said to `errors`. The status the program ends with: the
/// record's ([`record::status`]), or 74 (`EX_IOERR`) where the line could
/// not be written -- the record was measured and the asker never read it.
pub fn answered(
    record: &Record,
    output: &mut impl Write,
    journal_socket: &Path,
    errors: &mut impl Write,
) -> u8 {
    if let Err(error) = journal::say(journal_socket, record) {
        // Standard error is the last place left to say anything: where it
        // fails too, nothing is.
        let _ = writeln!(
            errors,
            "atomos-hardware-harness: the record was not said to the journal: {}",
            atomos_error::said(&error)
        );
    }
    match writeln!(output, "{}", record.line()).and_then(|()| output.flush()) {
        Ok(()) => record::status(&[record.verdict]),
        Err(error) => {
            let _ = writeln!(
                errors,
                "atomos-hardware-harness: the record was not written: {}",
                atomos_error::said(&error)
            );
            74
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use atomos_arguments::Invocation;
    use proptest::prelude::*;

    use super::{Asked, Claim, Settings, answered, asked, listed, run, scripted};
    use crate::command_line::{CAPTURE, COMMAND_LINE};
    use crate::record::{Record, Verdict};

    /// What the command line `line` asks, as its tree reads it.
    fn read(line: &str) -> Option<Asked> {
        let words: Vec<&str> = line.split_whitespace().collect();
        let invocation = atomos_testkit::command_line::started(&COMMAND_LINE, &words)
            .unwrap_or_else(|why| panic!("{why}"));
        asked(&invocation)
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- every claim by its
    /// word, and `list`. Oracle: specification (decision 0263).
    #[test]
    fn every_claim_is_asked_by_its_word() {
        for claim in Claim::ALL {
            assert_eq!(
                read(claim.word()),
                Some(Asked::Claim {
                    claim,
                    settings: Settings::default(),
                    root: None
                })
            );
        }
        assert_eq!(read("list"), Some(Asked::List));
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- every topic, and
    /// `frames` with its numbers and a root. Oracle: specification
    /// (decision 0263's captures).
    #[test]
    fn a_capture_is_asked_by_its_topic_with_its_numbers() {
        for topic in crate::capture::Topic::ALL {
            assert_eq!(
                read(&format!("capture {}", topic.word())),
                Some(Asked::Capture {
                    topic,
                    settings: Settings::default(),
                    root: None
                })
            );
        }
        assert_eq!(
            read("capture frames --samples 300 --cycles 10 --root /mnt/laptop"),
            Some(Asked::Capture {
                topic: crate::capture::Topic::Frames,
                settings: Settings {
                    cycles: Some(10),
                    seconds: None,
                    samples: Some(300)
                },
                root: Some(PathBuf::from("/mnt/laptop"))
            })
        );
    }

    /// Verifies: REQ-ARG-17. Technique: partition, boundary -- the sleeps'
    /// capture at its least sleep, the gestures' with its seconds. Oracle:
    /// specification (decision 0263; [`super::LEAST_SLEEP`]).
    #[test]
    fn a_capture_of_the_sleeps_and_of_the_gestures_takes_their_numbers() {
        for (line, topic, cycles, seconds) in [
            (
                "capture suspend --cycles 2 --seconds 10",
                crate::capture::Topic::Suspend,
                Some(2),
                Some(10),
            ),
            (
                "capture gestures --seconds 120",
                crate::capture::Topic::Gestures,
                None,
                Some(120),
            ),
        ] {
            assert_eq!(
                read(line),
                Some(Asked::Capture {
                    topic,
                    settings: Settings {
                        cycles,
                        seconds,
                        samples: None
                    },
                    root: None
                }),
                "{line}"
            );
        }
    }

    /// Verifies: REQ-ARG-17. Technique: partition, boundary -- a claim's
    /// numbers in any order after it, each at its bounds, as the controller
    /// gives them. Oracle: specification (`data/bounds`; `getopt_long`).
    #[test]
    fn a_claim_takes_its_numbers_in_any_order() {
        assert_eq!(
            read("suspend --root /mnt/laptop --seconds 20 --cycles 5"),
            Some(Asked::Claim {
                claim: Claim::Suspend,
                settings: Settings {
                    cycles: Some(5),
                    seconds: Some(20),
                    samples: None
                },
                root: Some(PathBuf::from("/mnt/laptop"))
            })
        );
        assert_eq!(
            read("pointer-latency --samples 100000"),
            Some(Asked::Claim {
                claim: Claim::PointerLatency,
                settings: Settings {
                    samples: Some(100_000),
                    ..Settings::default()
                },
                root: None
            })
        );
        // The least sleep, and the lid and an idle, which sleep nothing of
        // their own, at a second.
        for (line, claim, seconds) in [
            ("suspend --seconds 10", Claim::Suspend, 10),
            ("lid --seconds 1", Claim::Lid, 1),
            ("power --seconds 1", Claim::Power, 1),
            ("thermal --seconds 86400", Claim::Thermal, 86_400),
        ] {
            assert_eq!(
                read(line),
                Some(Asked::Claim {
                    claim,
                    settings: Settings {
                        seconds: Some(seconds),
                        ..Settings::default()
                    },
                    root: None
                }),
                "{line}"
            );
        }
    }

    /// Verifies: REQ-ARG-17. Technique: boundary -- an invocation of no
    /// command, and one of `capture` and no topic, which only hand-made
    /// invocations are. Oracle: specification (the tree's usage status;
    /// nothing asked of the machine).
    #[test]
    fn an_invocation_the_tree_never_gives_ends_with_the_usage_status() {
        for path in [vec![COMMAND_LINE.root], vec![COMMAND_LINE.root, &CAPTURE]] {
            let invocation = Invocation {
                path,
                given: Vec::new(),
                operands: Vec::new(),
                assigned: Vec::new(),
            };
            assert_eq!(asked(&invocation), None);
            assert_eq!(run(&invocation), 2);
        }
    }

    /// The program's bounds are the ones `data/bounds` says, which the
    /// controller, `cargo xtask hardware`, is held to as well: it refuses
    /// before it asks a machine what the program would refuse on it.
    #[test]
    fn the_bounds_are_the_ones_the_controller_is_held_to() {
        let written = include_str!("../data/bounds");
        let bound = |name: &str| {
            written
                .lines()
                .filter(|line| !line.starts_with('#'))
                .find_map(|line| line.strip_prefix(name)?.strip_prefix('\t'))
                .and_then(|value| value.parse::<u32>().ok())
        };
        assert_eq!(bound("most-cycles"), Some(super::MOST_CYCLES));
        assert_eq!(bound("most-seconds"), Some(super::MOST_SECONDS));
        assert_eq!(bound("most-samples"), Some(super::MOST_SAMPLES));
        assert_eq!(bound("least-sleep"), Some(super::LEAST_SLEEP));
    }

    fn record(verdict: Verdict) -> Record {
        Record {
            claim: "camera".to_owned(),
            requirements: vec!["R22.22".to_owned()],
            verdict,
            measures: Vec::new(),
            evidence: Vec::new(),
        }
    }

    #[test]
    fn a_record_is_written_as_its_line_and_ends_with_its_status() {
        let directory = atomos_testkit::shallow::directory("answered").expect("a directory");
        let socket = directory.path().join("socket");
        let journal = std::os::unix::net::UnixDatagram::bind(&socket).expect("bound");
        let mut output = Vec::new();
        let mut errors = Vec::new();
        let status = answered(&record(Verdict::Failed), &mut output, &socket, &mut errors);
        assert_eq!(status, 1);
        assert_eq!(
            String::from_utf8_lossy(&output),
            format!("{}\n", record(Verdict::Failed).line())
        );
        assert!(errors.is_empty(), "{}", String::from_utf8_lossy(&errors));
        let mut received = vec![0; 4096];
        assert!(journal.recv(&mut received).expect("said") > 0);
    }

    #[test]
    fn a_record_that_cannot_be_written_ends_with_seventy_four_and_says_why() {
        let directory = atomos_testkit::shallow::directory("unwritten").expect("a directory");
        let mut errors = Vec::new();
        // A writer with no room left, as a closed pipe has none.
        let mut full: &mut [u8] = &mut [];
        let status = answered(
            &record(Verdict::Held),
            &mut full,
            &directory.path().join("none"),
            &mut errors,
        );
        assert_eq!(status, 74);
        let said = String::from_utf8_lossy(&errors);
        assert!(
            said.starts_with("atomos-hardware-harness: the record was not said to the journal: "),
            "{said}"
        );
        assert!(
            said.contains(
                "atomos-hardware-harness: the record was not written: failed to write whole buffer"
            ),
            "{said}"
        );
    }

    #[test]
    fn the_list_is_every_claim_s_word_a_line_then_every_capture() {
        let mut output = Vec::new();
        let mut errors = Vec::new();
        assert_eq!(listed(&mut output, &mut errors), 0);
        let mut expected: String = Claim::ALL
            .iter()
            .flat_map(|claim| [claim.word(), "\n"])
            .collect();
        for topic in crate::capture::Topic::ALL {
            expected.push_str("capture ");
            expected.push_str(topic.word());
            expected.push('\n');
        }
        assert_eq!(String::from_utf8_lossy(&output), expected);
        assert!(errors.is_empty(), "{}", String::from_utf8_lossy(&errors));
    }

    #[test]
    fn the_script_is_asked_with_the_seconds_it_takes_and_written_whole() {
        assert_eq!(
            read("script"),
            Some(Asked::Script {
                settings: Settings::default()
            })
        );
        assert_eq!(
            read("script --seconds 60"),
            Some(Asked::Script {
                settings: Settings {
                    seconds: Some(60),
                    ..Settings::default()
                }
            })
        );
        let mut output = Vec::new();
        let mut errors = Vec::new();
        assert_eq!(scripted(&Settings::default(), &mut output, &mut errors), 0);
        assert_eq!(
            String::from_utf8_lossy(&output),
            crate::capture::gestures::script(crate::capture::gestures::SECONDS)
        );
        assert_eq!(errors, Vec::<u8>::new());
        let mut full: &mut [u8] = &mut [];
        assert_eq!(scripted(&Settings::default(), &mut full, &mut errors), 74);
        assert_eq!(
            String::from_utf8_lossy(&errors),
            "atomos-hardware-harness: the script was not written: failed to write whole buffer\n"
        );
    }

    #[test]
    fn a_list_that_cannot_be_written_ends_with_seventy_four_and_says_why() {
        let mut full: &mut [u8] = &mut [];
        let mut errors = Vec::new();
        assert_eq!(listed(&mut full, &mut errors), 74);
        assert_eq!(
            String::from_utf8_lossy(&errors),
            "atomos-hardware-harness: the list was not written: failed to write whole buffer\n"
        );
    }

    /// A word of a line: a claim's own as often as any other.
    fn a_word() -> impl Strategy<Value = String> {
        prop_oneof![
            proptest::sample::select(Claim::ALL.map(|claim| claim.word().to_owned()).to_vec()),
            "[a-z0-9-]{0,12}",
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-ARG-17. Technique: property -- any words. Oracle:
        /// specification (a claim is asked by its word alone).
        #[test]
        fn a_claim_read_from_any_words_is_one_of_them(
            line in proptest::collection::vec(a_word(), 0..6)
        ) {
            if let Ok(invocation) = atomos_testkit::command_line::started(&COMMAND_LINE, &line)
                && let Some(Asked::Claim { claim, .. }) = asked(&invocation)
            {
                prop_assert!(line.iter().any(|word| word == claim.word()));
            }
        }
    }
}

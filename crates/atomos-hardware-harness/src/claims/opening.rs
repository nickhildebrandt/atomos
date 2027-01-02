// SPDX-License-Identifier: Apache-2.0

//! `seal-opening`: how this start opened the SSH host key the machine's
//! TPM seals -- how often a policy session was started again because a
//! PCR was measured while it was open, how long the opening took, and
//! what IMA measured since the start (decision 0065's moment; roadmap
//! M8.30, M20.4; decision 0263).
//!
//! A TPM fails a policy session whose PCRs were measured into since its
//! first `TPM2_PolicyPCR` (`TPM_RC_PCR_CHANGED`, 0x128), whatever PCR it
//! was, and the opener starts the session again: systemd 257 up to 30
//! times. Under Secure Boot the kernel's IMA measures every module it
//! loads, and modules load while the opening runs; swtpm answered 0x128
//! at one opening in two of a QEMU guest's starts (the policysession
//! study, 2026-12-28). This claim says how often a real TPM did at this
//! start: it reads the journal of this boot and nothing else, asks the
//! TPM nothing, and writes nothing.
//!
//! - The unit of [`OPENINGS`] that opens the host key: from systemd's
//!   entry that it is starting ([`STARTING`]) to its entry that it started
//!   ([`STARTED`], its job [`DONE`]) or failed ([`FAILED`]), by the boot's
//!   clock, and the TPM Software Stack's lines of its own process that say
//!   a command ended in 0x128 ([`PCR_CHANGED`]) -- one line each refused
//!   session -- until the unit is started again.
//! - IMA's measurements of this start, and how many are of kernel modules
//!   ([`MEASUREMENTS`]).
//! - The firmware's Secure Boot state, by its variable `SecureBoot`.
//!
//! The vault's openers are not read: the keyring's start is no word that
//! the vault opened, and a vault opened by a passphrase waits on a person.
//! Nor is the opening of a pool's early key (Q-399), given to
//! `atomos-early-key.service` as a credential: the test laptop holds no
//! pool, and a claim of it waits for one that does.
//!
//! Recorded, with no bound: run once after each start, the records say
//! how often a start of this machine started its opening again. An
//! opening that failed, or that started and never ended in the journal,
//! fails the claim.

use atomos_node::journal::file::Entry;
use atomos_uefi_identifiers::Variable;
use atomos_uefi_variables::{EFIVARS, Value, Variables};

use crate::command::Settings;
use crate::journal_reader::{self, BATCH, BATCHES, Journals};
use crate::machine::Machine;
use crate::record::{Measure, Record, Unit, Verdict};

/// The claim's word.
pub const CLAIM: &str = "seal-opening";

/// What the claim traces to.
pub const REQUIREMENTS: [&str; 4] = ["0065", "M8.30", "M20.4", "0263"];

/// The units whose opening is read: the one that opens, before
/// `sysinit.target`, the SSH host key of a machine whose vault keeps none
/// (the `ssh` module's).
pub const OPENINGS: [&str; 1] = ["atomos-ssh-host-key-open.service"];

/// systemd's message that a unit's start job begins
/// (`SD_MESSAGE_UNIT_STARTING`).
pub const STARTING: &str = "7d4958e842da4a758f6c1cdc7b36dcc5";

/// systemd's message that a unit's start job ended
/// (`SD_MESSAGE_UNIT_STARTED`): a start only where its `JOB_RESULT` is
/// [`DONE`].
pub const STARTED: &str = "39f53479d3a045ac8e11786248231fbf";

/// The `JOB_RESULT` of a start job that started its unit, or finished a
/// one-shot one.
pub const DONE: &str = "done";

/// systemd's message that a unit failed (`SD_MESSAGE_UNIT_FAILED`).
pub const FAILED: &str = "be02cf6855d2428ba40df7e9d022f03d";

/// What the TPM Software Stack logs of a command the TPM answered
/// `TPM_RC_PCR_CHANGED`: `ERROR:esys:...:Esys_PolicyPCR() Esys Finish
/// ErrorCode (0x00000128)`, once a refused session.
pub const PCR_CHANGED: &str = "ErrorCode (0x00000128)";

/// IMA's list of what it measured since the start, a line each.
pub const MEASUREMENTS: &str = "/sys/kernel/security/ima/ascii_runtime_measurements";

/// The endings of a kernel module's file, as IMA names what it measured.
const MODULE_FILES: [&str; 4] = [".ko", ".ko.xz", ".ko.zst", ".ko.gz"];

atomos_error::error! {
    /// Why the firmware's Secure Boot state is not known.
    #[derive(Debug)]
    pub enum Error {
        /// The variable could not be read.
        #[error(transparent)]
        Unread(#[from] atomos_uefi_variables::Error),
        /// The firmware keeps no such variable: it is no UEFI's, or has no
        /// Secure Boot.
        #[error("the firmware has no variable {}", Variable::SECURE_BOOT)]
        Absent,
        /// The variable holds no state: its data is empty.
        #[error(
            "{} holds no data, and its state is its first byte",
            Variable::SECURE_BOOT
        )]
        Empty,
    }
}

/// What one entry of the journal tells of an opening.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// systemd begins the unit's start.
    Starting,
    /// systemd's start job of the unit is done: it started, or finished.
    Started,
    /// systemd's unit failed.
    Failed,
    /// The unit's own process logs that the TPM refused a session for a
    /// PCR measured while it was open.
    PcrChanged,
}

/// An entry of an opening: whose, what, and when by the boot's clock, in
/// microseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Line {
    /// The unit, one of [`OPENINGS`].
    pub unit: &'static str,
    /// What it tells.
    pub kind: Kind,
    /// When journald received it, in microseconds since the boot began.
    pub at_us: u64,
}

/// What IMA measured since the start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Measured {
    /// Its measurements.
    pub all: usize,
    /// Those of a kernel module's file.
    pub modules: usize,
}

/// `entry` as a line of an opening, where it is one.
#[must_use]
pub fn of_an_opening(entry: &Entry) -> Option<Line> {
    let text = |name: &str| {
        entry
            .field(name)
            .and_then(|value| std::str::from_utf8(value).ok())
    };
    let line = |unit: &str, kind| {
        OPENINGS
            .iter()
            .find(|opening| **opening == unit)
            .map(|unit| Line {
                unit,
                kind,
                at_us: entry.monotonic,
            })
    };
    if let Some(unit) = text("_SYSTEMD_UNIT")
        && text("MESSAGE").is_some_and(|message| message.contains(PCR_CHANGED))
    {
        return line(unit, Kind::PcrChanged);
    }
    let kind = match text("MESSAGE_ID")? {
        STARTING => Kind::Starting,
        STARTED if text("JOB_RESULT") == Some(DONE) => Kind::Started,
        FAILED => Kind::Failed,
        _ => return None,
    };
    line(text("UNIT")?, kind)
}

/// IMA's list read: how many measurements, and how many of them are of a
/// kernel module's file -- the fifth field of a line, the file's name.
#[must_use]
pub fn measured(list: &str) -> Measured {
    let lines: Vec<&str> = list
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    let modules = lines
        .iter()
        .filter(|line| {
            line.split_whitespace()
                .nth(4)
                .is_some_and(|file| MODULE_FILES.iter().any(|ending| file.ends_with(ending)))
        })
        .count();
    Measured {
        all: lines.len(),
        modules,
    }
}

/// The Secure Boot state the firmware's variable `SecureBoot`, as `value`
/// it holds, says: on where its one byte is 1.
///
/// # Errors
///
/// [`Error::Absent`] where there is no variable, [`Error::Empty`] where it
/// holds no data.
pub fn secure_boot(value: Option<&Value>) -> Result<bool, Error> {
    value
        .ok_or(Error::Absent)?
        .data()
        .first()
        .map(|state| *state == 1)
        .ok_or(Error::Empty)
}

/// The lines of this boot's journal that tell of an opening, oldest
/// first, and what of the journal could not be read.
///
/// # Errors
///
/// [`journal_reader::Error`] where the machine's or the boot's identity
/// does not read, or it keeps no journal directory.
pub fn read(machine: &Machine) -> Result<(Vec<Line>, Vec<String>), journal_reader::Error> {
    let held =
        Journals::of(machine)?.read(&|entry| of_an_opening(entry).is_some(), (BATCH, BATCHES));
    Ok((
        held.entries.iter().filter_map(of_an_opening).collect(),
        held.unread,
    ))
}

/// The claim asked of the machine.
#[must_use]
pub fn run(machine: &Machine, _settings: &Settings) -> Record {
    let ima = machine
        .text(MEASUREMENTS)
        .map(|list| measured(&list))
        .map_err(|error| atomos_error::said(&error));
    let secure_boot = Variables::at(machine.path(EFIVARS))
        .read(&Variable::SECURE_BOOT)
        .map_err(Error::from)
        .and_then(|value| secure_boot(value.as_ref()))
        .map_err(|error| atomos_error::said(&error));
    let journal = read(machine).map_err(|error| atomos_error::said(&error));
    judged(journal, ima, secure_boot)
}

/// One unit's opening, as its lines tell it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Opening {
    /// The unit.
    unit: &'static str,
    /// When systemd began its start.
    starting_us: u64,
    /// When it started or failed, and whether it failed.
    ended: Option<(u64, bool)>,
    /// The sessions the TPM refused for a PCR measured meanwhile.
    restarts: usize,
}

impl Opening {
    /// Its time, in milliseconds, where it ended.
    fn milliseconds(&self) -> Option<i64> {
        self.ended.map(|(ended_us, _)| {
            i64::try_from(ended_us.saturating_sub(self.starting_us) / 1_000).unwrap_or(i64::MAX)
        })
    }
}

/// Each unit of [`OPENINGS`] whose start `lines` tell of: its first start
/// at this boot, the first end after it, and the refusals its process
/// logged from that start until the unit's next -- not only until its
/// end, as journald may receive a process's last lines after PID 1's word
/// that it ended.
fn openings(lines: &[Line]) -> Vec<Opening> {
    OPENINGS
        .iter()
        .filter_map(|unit| {
            let own = || lines.iter().filter(move |line| line.unit == *unit);
            let starting_us = own().find(|line| line.kind == Kind::Starting)?.at_us;
            let next_us = own()
                .find(|line| line.kind == Kind::Starting && line.at_us > starting_us)
                .map_or(u64::MAX, |line| line.at_us);
            let ended = own()
                .filter(|line| line.at_us >= starting_us)
                .find_map(|line| match line.kind {
                    Kind::Started => Some((line.at_us, false)),
                    Kind::Failed => Some((line.at_us, true)),
                    Kind::Starting | Kind::PcrChanged => None,
                });
            Some(Opening {
                unit,
                starting_us,
                ended,
                restarts: own()
                    .filter(|line| {
                        line.kind == Kind::PcrChanged
                            && line.at_us >= starting_us
                            && line.at_us < next_us
                    })
                    .count(),
            })
        })
        .collect()
}

/// A count as a measure's value.
fn count(value: usize) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// The claim's record of `verdict`, `measures` and `evidence`.
fn record(verdict: Verdict, measures: Vec<Measure>, evidence: Vec<String>) -> Record {
    Record {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.iter().map(|&id| id.to_owned()).collect(),
        verdict,
        measures,
        evidence,
    }
}

/// The record of `journal` -- its lines of an opening and what of it was
/// unread, or why it was not read -- beside IMA's measurements and the
/// Secure Boot state, or why each is unknown.
#[must_use]
pub fn judged(
    journal: Result<(Vec<Line>, Vec<String>), String>,
    ima: Result<Measured, String>,
    secure_boot: Result<bool, String>,
) -> Record {
    let mut evidence = Vec::new();
    let mut measures = Vec::new();
    let verdict = match journal {
        Err(why) => {
            evidence.push(format!("this start's journal was not read: {why}"));
            Verdict::Unmet
        }
        Ok((lines, unread)) => {
            let openings = openings(&lines);
            evidence.extend(openings.iter().map(|opening| {
                let ended = match opening.ended {
                    Some((ended_us, failed)) => format!(
                        "{} at {} ms",
                        if failed { "failed" } else { "ended" },
                        ended_us / 1_000
                    ),
                    None => "never ended in this start's journal".to_owned(),
                };
                format!(
                    "{}: started at {} ms, {ended}; {} session(s) started again for a PCR \
                     measured while it was open",
                    opening.unit,
                    opening.starting_us / 1_000,
                    opening.restarts
                )
            }));
            evidence.extend(unread.iter().map(|part| format!("unread: {part}")));
            if openings.is_empty() {
                evidence.insert(
                    0,
                    format!(
                        "no unit opened a seal at this start: none of {} started",
                        OPENINGS.join(", ")
                    ),
                );
                Verdict::Unmet
            } else {
                let restarts: usize = openings.iter().map(|opening| opening.restarts).sum();
                measures.push(Measure::new("restarts", count(restarts), Unit::Count));
                measures.push(Measure::new(
                    "attempts",
                    count(restarts + openings.len()),
                    Unit::Count,
                ));
                if let Some(longest) = openings.iter().filter_map(Opening::milliseconds).max() {
                    measures.push(Measure::new("opening-longest", longest, Unit::Milliseconds));
                }
                if openings
                    .iter()
                    .all(|opening| opening.ended.is_some_and(|(_, failed)| !failed))
                {
                    Verdict::Recorded
                } else {
                    Verdict::Failed
                }
            }
        }
    };
    match ima {
        Ok(ima) => {
            evidence.push(format!(
                "IMA measured {} file(s) since the start, {} of them kernel modules",
                ima.all, ima.modules
            ));
            measures.push(Measure::new(
                "ima-measurements",
                count(ima.all),
                Unit::Count,
            ));
            measures.push(Measure::new("ima-modules", count(ima.modules), Unit::Count));
        }
        Err(why) => evidence.push(format!("IMA's measurements are unknown: {why}")),
    }
    match secure_boot {
        Ok(on) => {
            evidence.push(format!("Secure Boot is {}", if on { "on" } else { "off" }));
            measures.push(Measure::new("secure-boot", i64::from(on), Unit::Count));
        }
        Err(why) => evidence.push(format!("the Secure Boot state is unknown: {why}")),
    }
    record(verdict, measures, evidence)
}

#[cfg(test)]
mod tests {
    use atomos_node::journal::file::Entry;

    use super::{
        DONE, Error, FAILED, Kind, Line, MEASUREMENTS, Measured, OPENINGS, PCR_CHANGED, STARTED,
        STARTING, judged, measured, of_an_opening, read, run, secure_boot,
    };
    use crate::command::Settings;
    use crate::journal_reader::{BOOT_ID, JOURNALS, MACHINE_ID};
    use crate::machine::Machine;
    use crate::record::{Measure, Unit, Verdict};

    /// The firmware's Secure Boot state, as efivarfs has it: four bytes of
    /// attributes, then one byte, 1 where it is on.
    const SECURE_BOOT: &str =
        "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c";

    /// The host key's opening unit.
    const HOST_KEY: &str = OPENINGS[0];

    /// An entry of `fields`, received `at_us` after the boot began.
    fn entry(at_us: u64, fields: &[(&str, &str)]) -> Entry {
        Entry {
            sequence: [0; 16],
            seqnum: 1,
            realtime: 0,
            monotonic: at_us,
            boot_id: [0; 16],
            fields: fields
                .iter()
                .map(|(name, value)| ((*name).to_owned(), value.as_bytes().to_vec()))
                .collect(),
            unread: Vec::new(),
        }
    }

    /// A line of the host key's unit telling `kind` at `at_ms`.
    fn line(kind: Kind, at_ms: u64) -> Line {
        Line {
            unit: HOST_KEY,
            kind,
            at_us: at_ms * 1_000,
        }
    }

    mod entries {
        use super::{
            DONE, FAILED, HOST_KEY, Kind, Line, PCR_CHANGED, STARTED, STARTING, entry,
            of_an_opening,
        };

        /// Verifies: 0065 (the moment's opening, told by its journal).
        /// Technique: partition, each kind of entry and its near misses.
        /// Oracle: systemd's message catalogue and tpm2-tss's log line.
        /// systemd's three messages of the opening unit, its start only
        /// with its job done, and the stack's 0x128 line of its process,
        /// are lines of it; another unit's, a start job not done, a
        /// message of no interest and a line of no unit are none.
        #[test]
        fn the_opening_unit_s_messages_and_its_refusals_are_its_lines() {
            for (fields, kind) in [
                (
                    &[("MESSAGE_ID", STARTING), ("UNIT", HOST_KEY)][..],
                    Kind::Starting,
                ),
                (
                    &[
                        ("MESSAGE_ID", STARTED),
                        ("UNIT", HOST_KEY),
                        ("JOB_RESULT", DONE),
                    ],
                    Kind::Started,
                ),
                (&[("MESSAGE_ID", FAILED), ("UNIT", HOST_KEY)], Kind::Failed),
            ] {
                assert_eq!(
                    of_an_opening(&entry(5_000, fields)),
                    Some(Line {
                        unit: HOST_KEY,
                        kind,
                        at_us: 5_000
                    })
                );
            }
            let refused = format!(
                "ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish \
                 {PCR_CHANGED} "
            );
            assert_eq!(
                of_an_opening(&entry(
                    7_000,
                    &[("_SYSTEMD_UNIT", HOST_KEY), ("MESSAGE", &refused)]
                )),
                Some(Line {
                    unit: HOST_KEY,
                    kind: Kind::PcrChanged,
                    at_us: 7_000
                })
            );
            // Another unit's, a start job without a result or with
            // another, an uninteresting message, a refusal of no opening
            // unit, a line of the unit that is no refusal, and systemd's
            // message without a unit.
            for fields in [
                &[("MESSAGE_ID", STARTING), ("UNIT", "atomos-keyring.service")][..],
                &[("MESSAGE_ID", STARTED), ("UNIT", HOST_KEY)],
                &[
                    ("MESSAGE_ID", STARTED),
                    ("UNIT", HOST_KEY),
                    ("JOB_RESULT", "skipped"),
                ],
                &[
                    ("MESSAGE_ID", "f77379a8490b408bbe5f6940505a777b"),
                    ("UNIT", HOST_KEY),
                ],
                &[("_SYSTEMD_UNIT", "other.service"), ("MESSAGE", &refused)],
                &[("_SYSTEMD_UNIT", HOST_KEY), ("MESSAGE", "Opened the key.")],
                &[("MESSAGE_ID", FAILED)],
                &[("MESSAGE", "a line of nothing")],
            ] {
                assert_eq!(of_an_opening(&entry(1, fields)), None, "{fields:?}");
            }
        }
    }

    mod measurements {
        use atomos_uefi_variables::{Attributes, Value, Variables};

        use super::{Error, Measured, SECURE_BOOT, measured, secure_boot};

        /// Verifies: 0065 (what is measured while an opening runs).
        /// Technique: partition, a module's file by each of its endings.
        /// Oracle: IMA's list as the laptop's kernel and a Secure Boot
        /// guest's wrote it.
        /// Every measurement is counted, and those of a kernel module's
        /// file apart; an empty line is none.
        #[test]
        fn ima_s_list_counts_its_measurements_and_the_modules_among_them() {
            let list = "10 9a1b ima-sig sha256:00ff boot_aggregate\n\
                        10 2c3d ima-sig sha256:11ee /usr/lib/modules/6.12/kernel/fs/adfs/adfs.ko.xz\n\
                        10 4e5f ima-sig sha256:22dd /usr/lib/modules/6.12/extra/zfs.ko\n\
                        10 6a7b ima-sig sha256:33cc /usr/lib/modules/6.12/kernel/a.ko.zst\n\
                        10 8c9d ima-sig sha256:44bb /usr/lib/modules/6.12/kernel/b.ko.gz\n\
                        10 0e1f ima-ng sha256:55aa /usr/bin/kmod\n\
                        \n";
            assert_eq!(measured(list), Measured { all: 6, modules: 4 });
            assert_eq!(measured(""), Measured { all: 0, modules: 0 });
        }

        /// Verifies: 0065. Technique: partition, on, off and a variable
        /// too short. Oracle: UEFI's `SecureBoot` variable, attributes
        /// then a byte.
        /// The fifth byte is the state; a variable without one says so.
        #[test]
        fn the_secure_boot_variable_s_first_byte_of_data_is_its_state() {
            let value = |data: &[u8]| {
                Value::new(
                    Attributes::BOOTSERVICE_ACCESS | Attributes::RUNTIME_ACCESS,
                    data.to_vec(),
                )
            };
            assert!(secure_boot(Some(&value(&[1]))).expect("read"));
            assert!(!secure_boot(Some(&value(&[0]))).expect("read"));
            let empty = secure_boot(Some(&value(&[]))).expect_err("empty");
            assert!(matches!(empty, Error::Empty), "{empty:?}");
            let name = SECURE_BOOT.rsplit('/').next().expect("a name");
            assert_eq!(
                empty.to_string(),
                format!("{name} holds no data, and its state is its first byte")
            );
            let absent = secure_boot(None).expect_err("absent");
            assert_eq!(
                absent.to_string(),
                format!("the firmware has no variable {name}")
            );
            // A variable that does not read: a directory in its place.
            let directory = tempfile::tempdir().expect("a directory");
            std::fs::create_dir(directory.path().join(name)).expect("made");
            let unread = Error::from(
                Variables::at(directory.path())
                    .read(&atomos_uefi_identifiers::Variable::SECURE_BOOT)
                    .expect_err("a directory"),
            );
            assert!(unread.to_string().starts_with("reading "), "{unread}");
        }
    }

    mod judging {
        use super::{
            HOST_KEY, Kind, Line, Measure, Measured, OPENINGS, Unit, Verdict, judged, line,
        };

        /// The journal's `lines`, all read.
        fn all(lines: &[Line]) -> (Vec<Line>, Vec<String>) {
            (lines.to_vec(), Vec::new())
        }

        /// Verifies: M20.4 (the TPM-only opening's restarts recorded).
        /// Technique: state-transition, an opening refused twice and
        /// ended. Oracle: the policysession study's count of one refused
        /// session a line.
        /// An opening that ended is recorded with its restarts, its
        /// attempts and its time, beside IMA's count and Secure Boot's
        /// state; a refusal logged after the end but before the unit's
        /// next start is its own, and one after that start is not.
        #[test]
        fn an_opening_that_ended_is_recorded_with_its_restarts_and_its_time() {
            let lines = [
                line(Kind::Starting, 593),
                line(Kind::PcrChanged, 1_900),
                line(Kind::Started, 3_763),
                line(Kind::PcrChanged, 3_764),
                line(Kind::Starting, 90_000),
                line(Kind::PcrChanged, 90_500),
            ];
            let record = judged(
                Ok(all(&lines)),
                Ok(Measured {
                    all: 70,
                    modules: 69,
                }),
                Ok(true),
            );
            assert_eq!(record.verdict, Verdict::Recorded, "{record:?}");
            assert_eq!(record.claim, "seal-opening");
            assert_eq!(
                record.measures,
                [
                    Measure::new("restarts", 2, Unit::Count),
                    Measure::new("attempts", 3, Unit::Count),
                    Measure::new("opening-longest", 3_170, Unit::Milliseconds),
                    Measure::new("ima-measurements", 70, Unit::Count),
                    Measure::new("ima-modules", 69, Unit::Count),
                    Measure::new("secure-boot", 1, Unit::Count),
                ]
            );
            assert_eq!(
                record.evidence,
                [
                    format!(
                        "{HOST_KEY}: started at 593 ms, ended at 3763 ms; 2 session(s) started \
                         again for a PCR measured while it was open"
                    ),
                    "IMA measured 70 file(s) since the start, 69 of them kernel modules".to_owned(),
                    "Secure Boot is on".to_owned(),
                ]
            );
        }

        /// Verifies: 0065. Technique: partition, the opening's ends.
        /// Oracle: specification (a failed or unfinished opening is no
        /// measurement of a start that worked).
        /// An opening that failed, or that never ended in the journal,
        /// fails the claim; its time is not measured where it never
        /// ended, a line before its start is not its own, and the
        /// journal's unread parts and what was not known are said.
        #[test]
        fn an_opening_that_failed_or_never_ended_fails_the_claim() {
            let failed = judged(
                Ok(all(&[
                    line(Kind::Starting, 500),
                    line(Kind::Failed, 61_000),
                ])),
                Err("IMA is off".to_owned()),
                Ok(false),
            );
            assert_eq!(failed.verdict, Verdict::Failed, "{failed:?}");
            assert!(
                failed.evidence[0].ends_with(
                    "failed at 61000 ms; 0 session(s) started again for a PCR measured while it \
                     was open"
                ),
                "{failed:?}"
            );
            assert!(failed.evidence.contains(&"Secure Boot is off".to_owned()));
            let unended = judged(
                Ok((
                    vec![
                        line(Kind::PcrChanged, 100),
                        line(Kind::Started, 200),
                        line(Kind::Starting, 400),
                        line(Kind::PcrChanged, 500),
                    ],
                    vec!["/run/log/journal/m: gone".to_owned()],
                )),
                Err(
                    "/sys/kernel/security/ima/ascii_runtime_measurements could not be read"
                        .to_owned(),
                ),
                Err("no variable".to_owned()),
            );
            assert_eq!(unended.verdict, Verdict::Failed, "{unended:?}");
            assert_eq!(
                unended.measures,
                [
                    Measure::new("restarts", 1, Unit::Count),
                    Measure::new("attempts", 2, Unit::Count),
                ]
            );
            assert_eq!(
                unended.evidence,
                [
                    format!(
                        "{HOST_KEY}: started at 400 ms, never ended in this start's journal; 1 \
                         session(s) started again for a PCR measured while it was open"
                    ),
                    "unread: /run/log/journal/m: gone".to_owned(),
                    "IMA's measurements are unknown: \
                     /sys/kernel/security/ima/ascii_runtime_measurements could not be read"
                        .to_owned(),
                    "the Secure Boot state is unknown: no variable".to_owned(),
                ]
            );
        }

        /// Verifies: 0263 (a claim that finds nothing to ask says so).
        /// Technique: partition, no opening and no journal. Oracle:
        /// specification.
        /// A start at which no unit opened a seal is unmet, naming the
        /// units looked for, and one whose journal was not read is unmet
        /// saying why; what was read beside is still said and measured.
        #[test]
        fn a_start_without_an_opening_or_a_journal_is_unmet() {
            let record = judged(Ok(all(&[])), Ok(Measured { all: 1, modules: 0 }), Ok(false));
            assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
            assert_eq!(
                record.evidence[0],
                format!(
                    "no unit opened a seal at this start: none of {} started",
                    OPENINGS.join(", ")
                )
            );
            let measures = [
                Measure::new("ima-measurements", 1, Unit::Count),
                Measure::new("ima-modules", 0, Unit::Count),
                Measure::new("secure-boot", 0, Unit::Count),
            ];
            assert_eq!(record.measures, measures);
            let unread = judged(
                Err("no journal".to_owned()),
                Ok(Measured { all: 1, modules: 0 }),
                Ok(false),
            );
            assert_eq!(unread.verdict, Verdict::Unmet, "{unread:?}");
            assert_eq!(
                unread.evidence,
                [
                    "this start's journal was not read: no journal",
                    "IMA measured 1 file(s) since the start, 0 of them kernel modules",
                    "Secure Boot is off",
                ]
            );
            assert_eq!(unread.measures, measures);
        }
    }

    mod machine {
        use super::{
            BOOT_ID, JOURNALS, MACHINE_ID, MEASUREMENTS, Machine, SECURE_BOOT, Settings, Verdict,
            read, run,
        };

        /// The machine's identity, which names its journal's directories.
        const MACHINE: &str = "0fec05e2f2524efb82411d5b5587b4a5";

        /// Verifies: 0263. Technique: integration, journald's own file of
        /// another start. Oracle: the fixture's entries, none of an
        /// opening's.
        /// A machine whose journal holds no opening's line reads none and
        /// is unmet, with IMA's list and Secure Boot's variable read; one
        /// without a journal, IMA's list or the variable is unmet, saying
        /// why of each.
        #[test]
        fn a_journal_without_an_opening_reads_none_and_one_missing_is_said() {
            let directory = tempfile::tempdir().expect("a directory");
            let machine = Machine::under(directory.path());
            let without = run(&machine, &Settings::default());
            assert_eq!(without.verdict, Verdict::Unmet, "{without:?}");
            assert_eq!(without.evidence.len(), 3, "{without:?}");
            for (told, start) in without.evidence.iter().zip([
                "this start's journal was not read: ",
                "IMA's measurements are unknown: ",
                "the Secure Boot state is unknown: ",
            ]) {
                assert!(told.starts_with(start), "{without:?}");
            }
            let journal = format!("{}/{MACHINE}", JOURNALS[0]);
            for place in [BOOT_ID, MACHINE_ID, MEASUREMENTS, SECURE_BOOT, &journal] {
                let file = machine.path(place);
                std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
            }
            std::fs::create_dir_all(machine.path(&journal)).expect("made");
            machine
                .write(BOOT_ID, "8d2bc5c5-0b2f-4c4a-9b0f-6a3c3e2d1f00\n")
                .expect("written");
            machine
                .write(MACHINE_ID, &format!("{MACHINE}\n"))
                .expect("written");
            machine
                .kept(
                    &format!("{journal}/system.journal"),
                    atomos_testkit::journal_files::ARCHIVED,
                )
                .expect("written");
            machine
                .write(MEASUREMENTS, "10 9a1b ima-ng sha256:00ff boot_aggregate\n")
                .expect("written");
            machine
                .kept(SECURE_BOOT, &[6, 0, 0, 0, 0])
                .expect("written");
            let (lines, unread) = read(&machine).expect("a journal");
            assert!(
                lines.is_empty() && unread.is_empty(),
                "{lines:?} {unread:?}"
            );
            let record = run(&machine, &Settings::default());
            assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
            assert!(
                record.evidence.contains(&"Secure Boot is off".to_owned()),
                "{record:?}"
            );
            assert!(
                record.evidence.contains(
                    &"IMA measured 1 file(s) since the start, 0 of them kernel modules".to_owned()
                ),
                "{record:?}"
            );
        }
    }
}

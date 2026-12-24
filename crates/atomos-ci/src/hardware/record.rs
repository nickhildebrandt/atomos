// SPDX-License-Identifier: Apache-2.0

//! What the hardware harness says of a claim, read by the driver's own copy
//! of its format, and the trend row the driver keeps it in (decision 0263).
//!
//! The harness writes a record as one JSON line
//! (`atomos_hardware_harness::record`); the driver links nothing of the
//! product, the harness's program among it, so it reads the record by this
//! copy, which refuses a field the format does not have and a word it does
//! not know, and is held to records the harness wrote on the test laptop,
//! which the harness keeps in its `data/records.jsonl` (§5d rules 4 and
//! 7). A trend row is a record with
//! what the driver knows of the run: when, on which machine, in which boot
//! of which image, by which version of the harness.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::json::Unparsed;

/// What a claim concluded, in the harness's words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Verdict {
    /// The machine did what the claim says.
    Held,
    /// It did not.
    Failed,
    /// What the claim needs is not there, so it was not asked.
    Unmet,
    /// The measurement could not be trusted.
    Invalid,
    /// Measured and kept, with no bound yet.
    Recorded,
    /// Measured, and decided neither way: to be run again, its evidence
    /// combined with the runs before it.
    Undecided,
}

impl Verdict {
    /// The word the record writes.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Held => "held",
            Self::Failed => "failed",
            Self::Unmet => "unmet",
            Self::Invalid => "invalid",
            Self::Recorded => "recorded",
            Self::Undecided => "undecided",
        }
    }

    /// What the harness's program ends with for it: 1 failed, 75 invalid
    /// or undecided, and 0 for every other
    /// (`atomos_hardware_harness::record::status`).
    #[must_use]
    pub const fn harness_status(self) -> u8 {
        match self {
            Self::Failed => 1,
            Self::Invalid | Self::Undecided => 75,
            Self::Held | Self::Recorded | Self::Unmet => 0,
        }
    }

    /// What `cargo xtask hardware` ends with for it: 0 held or recorded, 1
    /// failed, 2 unmet -- a skip, as the CI's 2 is -- and 75
    /// (`EX_TEMPFAIL`) invalid or undecided, to be run again.
    #[must_use]
    pub const fn status(self) -> u8 {
        match self {
            Self::Held | Self::Recorded => 0,
            Self::Failed => 1,
            Self::Unmet => 2,
            Self::Invalid | Self::Undecided => 75,
        }
    }
}

/// The unit a measure is counted in, in the harness's words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Unit {
    /// Nanoseconds.
    Nanoseconds,
    /// Microseconds.
    Microseconds,
    /// Milliseconds.
    Milliseconds,
    /// Milliwatts.
    Milliwatts,
    /// Thousandths of a degree Celsius.
    Millicelsius,
    /// Thousandths of a whole.
    PerMille,
    /// A count.
    Count,
    /// Bytes.
    Bytes,
}

impl Unit {
    /// The word the record writes.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Nanoseconds => "nanoseconds",
            Self::Microseconds => "microseconds",
            Self::Milliseconds => "milliseconds",
            Self::Milliwatts => "milliwatts",
            Self::Millicelsius => "millicelsius",
            Self::PerMille => "per-mille",
            Self::Count => "count",
            Self::Bytes => "bytes",
        }
    }
}

/// One number a claim measured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Measure {
    /// What it is.
    pub name: String,
    /// Its value, in `unit`.
    pub value: i64,
    /// What it is counted in.
    pub unit: Unit,
}

/// What one claim found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    /// The claim.
    pub claim: String,
    /// The requirements it traces to.
    pub requirements: Vec<String>,
    /// What it concluded.
    pub verdict: Verdict,
    /// Every number it measured.
    pub measures: Vec<Measure>,
    /// Why it concluded what it did, a sentence each.
    pub evidence: Vec<String>,
}

impl Record {
    /// Its measures as a person reads them: `resume-p95 812000
    /// microseconds, ...`.
    #[must_use]
    pub fn measured(&self) -> String {
        self.measures
            .iter()
            .map(|measure| format!("{} {} {}", measure.name, measure.value, measure.unit.word()))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Why what the harness said is no record.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// It said nothing on its standard output.
    #[error("the harness said no record")]
    Silent,
    /// Its last line is no record of the format.
    #[error("the harness's last line is no record: {line}")]
    Malformed {
        /// The line.
        line: String,
        /// Why, and where, without what it held.
        #[source]
        source: Unparsed,
    },
}

/// The record the harness said: the last line of its standard output that
/// is not blank.
///
/// # Errors
///
/// [`Error`] where there is none, or it is no record of the format.
pub fn read(said: &str) -> Result<Record, Error> {
    let line = said
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .ok_or(Error::Silent)?;
    serde_json::from_str(line).map_err(|source| Error::Malformed {
        line: line.to_owned(),
        source: Unparsed::of(&source),
    })
}

/// A record in the machine's trend: one JSON line of its trend file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Row {
    /// When the run ended, in UTC, as RFC 3339 writes it.
    pub time: String,
    /// The machine, as SSH reaches it.
    pub machine: String,
    /// The machine's boot the run was in (`/proc/sys/kernel/random/boot_id`).
    pub boot: String,
    /// The machine's image: the verity root hash its kernel was started
    /// with, none where it has none.
    pub image: Option<String>,
    /// What the harness said to `--version`; none for a claim the driver
    /// asks itself, the reboot.
    pub harness: Option<String>,
    /// The status the harness's program ended with; none for the reboot.
    pub status: Option<i32>,
    /// The record.
    pub record: Record,
}

impl Row {
    /// The row's JSON line, with its line end.
    #[must_use]
    pub fn line(&self) -> String {
        // Strings, integers and words: serde_json writes every such value.
        let mut line = serde_json::to_string(self).unwrap_or_default();
        line.push('\n');
        line
    }
}

/// `row` appended to the trend file `path`, its directory made where it is
/// not there.
///
/// # Errors
///
/// Where the file cannot be written.
pub fn append(path: &Path, row: &Row) -> Result<(), std::io::Error> {
    if let Some(directory) = path.parent() {
        std::fs::create_dir_all(directory)?;
    }
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?
        .write_all(row.line().as_bytes())
}

/// Where what is kept of the machine `host` is: `atomos/hardware/<host>`
/// under the user's state, `XDG_STATE_HOME` where it is absolute -- a
/// relative one is none, as the specification says -- or
/// `~/.local/state`; none where neither is known.
#[must_use]
pub fn machine_state(state: Option<&Path>, home: Option<&Path>, host: &str) -> Option<PathBuf> {
    state
        .filter(|state| state.is_absolute())
        .map(Path::to_path_buf)
        .or_else(|| home.map(|home| home.join(".local/state")))
        .map(|state| state.join("atomos/hardware").join(host))
}

/// Where the trend of the machine `host` is kept: `trend.jsonl` in its
/// [`machine_state`].
#[must_use]
pub fn trend(state: Option<&Path>, home: Option<&Path>, host: &str) -> Option<PathBuf> {
    machine_state(state, home, host).map(|place| place.join("trend.jsonl"))
}

/// `seconds` after the epoch in UTC, as RFC 3339 writes it:
/// `2026-12-22T05:48:06Z`.
#[must_use]
pub fn utc(seconds: u64) -> String {
    let days = seconds / 86_400;
    let rest = seconds % 86_400;
    // Days to a civil date in the proleptic Gregorian calendar (Howard
    // Hinnant's `civil_from_days`), for days from the epoch on.
    let shifted = days + 719_468;
    let era = shifted / 146_097;
    let day_of_era = shifted % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use proptest::prelude::*;

    use super::{Error, Record, Row, Unit, Verdict, append, read, trend, utc};

    /// The records the harness wrote on the test laptop, one of each verdict, a
    /// line each -- `undecided`'s written by hand in its form.
    const WRITTEN: &str = include_str!("../../../atomos-hardware-harness/data/records.jsonl");

    #[test]
    fn every_record_the_harness_wrote_reads_and_writes_back_as_it_was() {
        let mut verdicts = Vec::new();
        for line in WRITTEN.lines() {
            let record =
                read(line).unwrap_or_else(|error| panic!("{line}: {}", atomos_error::said(&error)));
            assert_eq!(serde_json::to_string(&record).expect("written"), line);
            verdicts.push(record.verdict);
        }
        assert_eq!(
            verdicts,
            [
                Verdict::Held,
                Verdict::Failed,
                Verdict::Unmet,
                Verdict::Invalid,
                Verdict::Recorded,
                Verdict::Undecided
            ]
        );
    }

    #[test]
    fn the_last_line_that_is_not_blank_is_the_record() {
        let first = WRITTEN.lines().next().expect("a line");
        let said = format!("starting\n{first}\n\n");
        assert_eq!(read(&said).expect("read").claim, "rollback");
        assert!(matches!(read(" \n\n"), Err(Error::Silent)));
        let wrong = read("{\"claim\":\"suspend\",\"extra\":1}").expect_err("refused");
        assert!(
            wrong
                .to_string()
                .starts_with("the harness's last line is no record: {")
        );
        let unknown = WRITTEN
            .lines()
            .next()
            .expect("a line")
            .replace("held", "kept");
        assert!(matches!(read(&unknown), Err(Error::Malformed { .. })));
    }

    #[test]
    fn every_word_is_the_one_the_harness_writes_and_ends_the_run_so() {
        for (verdict, status) in [
            (Verdict::Held, 0),
            (Verdict::Failed, 1),
            (Verdict::Unmet, 2),
            (Verdict::Invalid, 75),
            (Verdict::Recorded, 0),
            (Verdict::Undecided, 75),
        ] {
            assert_eq!(
                serde_json::to_string(&verdict).expect("a word"),
                format!("\"{}\"", verdict.word())
            );
            assert_eq!(verdict.status(), status, "{verdict:?}");
            assert_eq!(
                verdict.harness_status(),
                match verdict {
                    Verdict::Failed => 1,
                    Verdict::Invalid | Verdict::Undecided => 75,
                    _ => 0,
                },
                "{verdict:?}"
            );
        }
        for unit in [
            Unit::Nanoseconds,
            Unit::Microseconds,
            Unit::Milliseconds,
            Unit::Milliwatts,
            Unit::Millicelsius,
            Unit::PerMille,
            Unit::Count,
            Unit::Bytes,
        ] {
            assert_eq!(
                serde_json::to_string(&unit).expect("a word"),
                format!("\"{}\"", unit.word())
            );
        }
    }

    #[test]
    fn a_record_s_measures_read_as_a_person_reads_them() {
        let record = read(WRITTEN.lines().next().expect("a line")).expect("read");
        assert_eq!(record.measured(), "tries-done 1 count");
    }

    fn row() -> Row {
        Row {
            time: utc(1_797_914_383),
            machine: "root@192.0.2.7".to_owned(),
            boot: "0f6e0c1a-2b3c-4d5e-8f90-a1b2c3d4e5f6".to_owned(),
            image: Some("5ad98194".to_owned()),
            harness: None,
            status: Some(0),
            record: read(WRITTEN.lines().next().expect("a line")).expect("read"),
        }
    }

    #[test]
    fn rows_are_appended_a_line_each_in_a_directory_made_for_them() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("laptop/trend.jsonl");
        append(&path, &row()).expect("appended");
        append(&path, &row()).expect("appended");
        let kept = std::fs::read_to_string(&path).expect("read");
        let rows: Vec<Row> = kept
            .lines()
            .map(|line| serde_json::from_str(line).expect("a row"))
            .collect();
        assert_eq!(rows, [row(), row()]);
        assert!(kept.contains("\"harness\":null"), "{kept}");
        // A directory where the file would go is no file to append to.
        let blocked = directory.path().join("blocked");
        std::fs::create_dir_all(&blocked).expect("made");
        assert!(append(&blocked, &row()).is_err());
        assert!(append(Path::new(""), &row()).is_err());
    }

    #[test]
    fn a_trend_is_kept_in_the_user_s_state_by_the_machine_s_name() {
        assert_eq!(
            trend(
                Some(Path::new("/state")),
                Some(Path::new("/home/a")),
                "laptop"
            ),
            Some(Path::new("/state/atomos/hardware/laptop/trend.jsonl").to_path_buf())
        );
        assert_eq!(
            trend(
                Some(Path::new("state")),
                Some(Path::new("/home/a")),
                "laptop"
            ),
            Some(
                Path::new("/home/a/.local/state/atomos/hardware/laptop/trend.jsonl").to_path_buf()
            )
        );
        assert_eq!(trend(None, None, "laptop"), None);
    }

    #[test]
    fn a_time_is_written_as_rfc_3339_writes_it_in_utc() {
        assert_eq!(utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(utc(1_797_914_383), "2026-12-22T04:39:43Z");
        assert_eq!(utc(4_107_542_399), "2100-02-28T23:59:59Z");
    }

    proptest! {
        #[test]
        fn a_time_written_has_its_form_and_its_seconds(seconds in 0_u64..253_402_300_800) {
            let written = utc(seconds);
            prop_assert_eq!(written.len(), 20);
            prop_assert!(written.ends_with('Z'));
            prop_assert_eq!(&written[17..19], format!("{:02}", seconds % 60));
        }

        #[test]
        fn a_record_read_from_any_text_was_written_in_its_last_line(text in "[\\PC\n]{0,200}") {
            if let Ok(record) = read(&text) {
                prop_assert!(text.contains(&record.claim));
            }
        }
    }

    #[test]
    fn a_record_carries_what_it_was_written_with() {
        let record = Record {
            claim: "reboot".to_owned(),
            requirements: vec!["Q-320".to_owned()],
            verdict: Verdict::Held,
            measures: Vec::new(),
            evidence: Vec::new(),
        };
        assert_eq!(record.measured(), "");
        assert_eq!(
            read(&serde_json::to_string(&record).expect("written")).expect("read"),
            record
        );
    }
}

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
//! of which image, by which version of the harness, and what drew the
//! machine's frames ([`renderer`]). A claim that judges what a GPU draws is
//! judged by that too ([`judged`]): drawn in software it fails, and where
//! nothing says what drew it, a figure it measured is invalid -- never
//! taken for a GPU's.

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
        }
    }

    /// What the harness's program ends with for it: 1 failed, 75 invalid,
    /// and 0 for every other (`atomos_hardware_harness::record::status`).
    #[must_use]
    pub const fn harness_status(self) -> u8 {
        match self {
            Self::Failed => 1,
            Self::Invalid => 75,
            Self::Held | Self::Recorded | Self::Unmet => 0,
        }
    }

    /// What `cargo xtask hardware` ends with for it: 0 held or recorded, 1
    /// failed, 2 unmet -- a skip, as the CI's 2 is -- and 75
    /// (`EX_TEMPFAIL`) invalid, to be run again.
    #[must_use]
    pub const fn status(self) -> u8 {
        match self {
            Self::Held | Self::Recorded => 0,
            Self::Failed => 1,
            Self::Unmet => 2,
            Self::Invalid => 75,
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
    /// What drew the machine's frames in that boot, as the session's
    /// compositor last said it ([`renderer`]): the renderer and its node,
    /// `, on the GPU` or `, in software`; [`UNKNOWN`] where it said nothing
    /// that names one.
    pub renderer: String,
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

/// A row's renderer where nothing in its boot named one.
pub const UNKNOWN: &str = "unknown";

/// The systemd unit the session's compositor runs in, whose journal holds
/// the entry that names its renderer.
pub const SESSION_UNIT: &str = "atomos-desktop.service";

/// The identifier of the compositor's entry where it draws on a GPU's own
/// driver: `atomos_journal::message::compositor`'s
/// `COMPOSITOR_DRAWS_ON_THE_GPU`, written again here, as the driver links
/// nothing of the product; atomos-xtask's tests, which link both, hold it
/// to the catalogue.
pub const DRAWS_ON_THE_GPU: &str = "9b46257fa9d644dcaea644799095ce78";

/// The identifier of the compositor's entry where it draws with a software
/// rasteriser: the catalogue's `COMPOSITOR_DRAWS_IN_SOFTWARE`, written
/// again here as [`DRAWS_ON_THE_GPU`] is.
pub const DRAWS_IN_SOFTWARE: &str = "1b93588ec870468681fcd53150ee436b";

/// The field of those entries that names the renderer: the catalogue's
/// `RENDERER`, written again here as [`DRAWS_ON_THE_GPU`] is.
pub const RENDERER_FIELD: &str = "ATOMOS_COMPOSITOR_RENDERER";

/// The field of those entries that names the DRM node drawn on: the
/// catalogue's `NODE`, written again here as [`DRAWS_ON_THE_GPU`] is.
pub const NODE_FIELD: &str = "ATOMOS_COMPOSITOR_NODE";

/// The fields of the session's unit's entries [`renderer`] reads, as
/// `journalctl --output=export --output-fields=` is asked for them: none
/// written as binary.
pub const FIELDS: &str = "MESSAGE_ID,ATOMOS_COMPOSITOR_RENDERER,ATOMOS_COMPOSITOR_NODE";

/// How a row's renderer ends, after the renderer and its node, for a GPU's
/// own driver.
const ON_THE_GPU: &str = ", on the GPU";

/// How it ends for a software rasteriser.
const IN_SOFTWARE: &str = ", in software";

/// The claims that judge what a GPU draws: a pointer's and a touchpad's way
/// to the screen (decision 0289), whose budget is a GPU's frame.
pub const ON_A_GPU: [&str; 2] = ["pointer-latency", "touchpad-latency"];

/// What drew a machine's frames, as a row's renderer says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Drawn {
    /// A GPU's own driver.
    OnTheGpu,
    /// One of Mesa's software rasterisers.
    InSoftware,
    /// Nothing says.
    Unknown,
}

/// The renderer the session's compositor last named in `exported`, its
/// unit's entries of one boot as `journalctl --output=export` writes them
/// with [`FIELDS`]: of the last entry that is an instance of one of the
/// compositor's two messages that name it -- found by its `MESSAGE_ID`,
/// never by its prose (decision 0256) -- the renderer and the node its
/// fields name and how it drew, `softpipe on /dev/dri/card1, in software`;
/// [`UNKNOWN`] where no such entry names both. Nothing is guessed.
#[must_use]
pub fn renderer(exported: &str) -> String {
    let field = |entry: &str, name: &str| {
        entry
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
            .map(str::to_owned)
    };
    // The last entry of either message, then its fields: an entry that
    // lacks one names nothing, and no earlier entry is taken for it.
    exported
        .split("\n\n")
        .filter_map(|entry| {
            let how = match field(entry, "MESSAGE_ID")?.as_str() {
                DRAWS_ON_THE_GPU => ON_THE_GPU,
                DRAWS_IN_SOFTWARE => IN_SOFTWARE,
                _ => return None,
            };
            Some((entry, how))
        })
        .last()
        .and_then(|(entry, how)| {
            Some(format!(
                "{} on {}{how}",
                field(entry, RENDERER_FIELD)?,
                field(entry, NODE_FIELD)?
            ))
        })
        .unwrap_or_else(|| UNKNOWN.to_owned())
}

/// What drew the frames, by a row's `renderer`.
#[must_use]
pub fn drawn(renderer: &str) -> Drawn {
    if renderer.ends_with(ON_THE_GPU) {
        Drawn::OnTheGpu
    } else if renderer.ends_with(IN_SOFTWARE) {
        Drawn::InSoftware
    } else {
        Drawn::Unknown
    }
}

/// `record` judged by what drew the frames, its row's `renderer`: a claim
/// [`ON_A_GPU`] drawn in software fails -- its figure is a software
/// rasteriser's, which no GPU's budget judges -- unless it was unmet, and
/// one whose renderer is unknown has a figure it held or recorded made
/// invalid, to be run again where the compositor names its renderer. Every
/// other record is as the harness wrote it.
#[must_use]
pub fn judged(mut record: Record, renderer: &str) -> Record {
    if !ON_A_GPU.contains(&record.claim.as_str()) {
        return record;
    }
    match (drawn(renderer), record.verdict) {
        (Drawn::InSoftware, Verdict::Held | Verdict::Recorded | Verdict::Invalid) => {
            record.verdict = Verdict::Failed;
            record.evidence.push(format!(
                "the frames were drawn with {renderer}: the claim judges a GPU's, and fails"
            ));
        }
        (Drawn::Unknown, Verdict::Held | Verdict::Recorded) => {
            record.verdict = Verdict::Invalid;
            record.evidence.push(
                "the session's compositor named no renderer in this boot: the figure is not known \
                 to be a GPU's, and is to be measured again where it names one"
                    .to_owned(),
            );
        }
        _ => {}
    }
    record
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

    use super::{
        Drawn, Error, Record, Row, UNKNOWN, Unit, Verdict, append, drawn, judged, read, renderer,
        trend, utc,
    };

    /// The records the harness wrote on the test laptop, one of each verdict, a
    /// line each.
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
                Verdict::Recorded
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
                    Verdict::Invalid => 75,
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

    /// The compositor's entries for a GPU's driver and for a software
    /// rasteriser, as `journalctl --output=export` writes them with
    /// [`super::FIELDS`] (`atomos_compositor::kms`'s `drawn_with`), each
    /// with the export's own fields before it and an empty line after it.
    const GPU: &str = "__CURSOR=s=1\n__REALTIME_TIMESTAMP=1\nMESSAGE_ID=9b46257fa9d644dcaea644799095ce78\n\
                       ATOMOS_COMPOSITOR_RENDERER=Mesa Intel(R) Graphics (ADL GT2)\n\
                       ATOMOS_COMPOSITOR_NODE=/dev/dri/renderD128\n\n";
    const SOFTWARE: &str = "__CURSOR=s=2\nMESSAGE_ID=1b93588ec870468681fcd53150ee436b\n\
                            ATOMOS_COMPOSITOR_RENDERER=softpipe\n\
                            ATOMOS_COMPOSITOR_NODE=/dev/dri/card1\n\n";
    /// An entry of the unit of no message of those.
    const OTHER: &str = "__CURSOR=s=3\nMESSAGE_ID=0123456789abcdef0123456789abcdef\n\n";

    /// Verifies: a row names what drew the frames, never a guess.
    /// Technique: equivalence classes of the session's entries -- a GPU's
    /// driver, a software rasteriser, the last of several, an entry of
    /// another message after a known one, a last one lacking a field after
    /// a whole one, one with no identity, none; oracle: the compositor's own
    /// fields, or `unknown`.
    #[test]
    fn the_renderer_is_the_compositor_s_last_word_or_unknown() {
        assert_eq!(
            renderer(&format!("__CURSOR=s=0\n\n{GPU}")),
            "Mesa Intel(R) Graphics (ADL GT2) on /dev/dri/renderD128, on the GPU"
        );
        assert_eq!(
            renderer(SOFTWARE),
            "softpipe on /dev/dri/card1, in software"
        );
        assert_eq!(
            renderer(&format!("{SOFTWARE}{GPU}{OTHER}")),
            "Mesa Intel(R) Graphics (ADL GT2) on /dev/dri/renderD128, on the GPU"
        );
        assert_eq!(
            renderer(&format!(
                "{GPU}MESSAGE_ID=1b93588ec870468681fcd53150ee436b\n\
                 ATOMOS_COMPOSITOR_RENDERER=softpipe\n\n"
            )),
            UNKNOWN,
            "the last entry lacks its node: it names nothing, and the GPU's before it is no guess"
        );
        assert_eq!(
            renderer(
                "ATOMOS_COMPOSITOR_RENDERER=softpipe\nATOMOS_COMPOSITOR_NODE=/dev/dri/card1\n\n"
            ),
            UNKNOWN
        );
        assert_eq!(renderer(OTHER), UNKNOWN);
        assert_eq!(renderer(""), UNKNOWN);
        assert_eq!(drawn(&renderer(GPU)), Drawn::OnTheGpu);
        assert_eq!(drawn(&renderer(SOFTWARE)), Drawn::InSoftware);
        assert_eq!(drawn(UNKNOWN), Drawn::Unknown);
    }

    /// Verifies: a claim that judges a GPU's frames is judged by what drew
    /// them. Technique: decision table -- each verdict of each kind of
    /// claim against each renderer; oracle: software fails what was not
    /// unmet, unknown makes a held or recorded figure invalid, a GPU and
    /// every other claim leave the record as the harness wrote it.
    #[test]
    fn a_claim_on_a_gpu_fails_in_software_and_is_invalid_where_its_renderer_is_unknown() {
        let gpu = renderer(GPU);
        let software = renderer(SOFTWARE);
        let record = |claim: &str, verdict| Record {
            claim: claim.to_owned(),
            requirements: vec!["0289".to_owned()],
            verdict,
            measures: Vec::new(),
            evidence: vec!["measured".to_owned()],
        };
        for (claim, drew, verdict, expected) in [
            (
                "pointer-latency",
                gpu.as_str(),
                Verdict::Held,
                Verdict::Held,
            ),
            (
                "pointer-latency",
                gpu.as_str(),
                Verdict::Failed,
                Verdict::Failed,
            ),
            (
                "pointer-latency",
                software.as_str(),
                Verdict::Held,
                Verdict::Failed,
            ),
            (
                "touchpad-latency",
                software.as_str(),
                Verdict::Recorded,
                Verdict::Failed,
            ),
            (
                "touchpad-latency",
                software.as_str(),
                Verdict::Invalid,
                Verdict::Failed,
            ),
            (
                "touchpad-latency",
                software.as_str(),
                Verdict::Unmet,
                Verdict::Unmet,
            ),
            (
                "pointer-latency",
                software.as_str(),
                Verdict::Failed,
                Verdict::Failed,
            ),
            ("pointer-latency", UNKNOWN, Verdict::Held, Verdict::Invalid),
            (
                "touchpad-latency",
                UNKNOWN,
                Verdict::Recorded,
                Verdict::Invalid,
            ),
            ("pointer-latency", UNKNOWN, Verdict::Failed, Verdict::Failed),
            ("pointer-latency", UNKNOWN, Verdict::Unmet, Verdict::Unmet),
            ("camera", software.as_str(), Verdict::Held, Verdict::Held),
            ("power", UNKNOWN, Verdict::Recorded, Verdict::Recorded),
        ] {
            let judged = judged(record(claim, verdict), drew);
            assert_eq!(
                judged.verdict, expected,
                "{claim} {verdict:?} drawn with {drew}"
            );
            let said = judged.evidence.join(" ");
            if expected == verdict {
                assert_eq!(judged.evidence, ["measured"], "{claim} {verdict:?} {drew}");
            } else if drew == UNKNOWN {
                assert!(said.contains("named no renderer"), "{said}");
            } else {
                assert!(
                    said.contains("drawn with softpipe on /dev/dri/card1, in software"),
                    "{said}"
                );
            }
        }
    }

    fn row() -> Row {
        Row {
            time: utc(1_797_914_383),
            machine: "root@192.0.2.7".to_owned(),
            boot: "0f6e0c1a-2b3c-4d5e-8f90-a1b2c3d4e5f6".to_owned(),
            image: Some("5ad98194".to_owned()),
            harness: None,
            status: Some(0),
            renderer: "Mesa Intel(R) Graphics (ADL GT2) on /dev/dri/renderD128, on the GPU"
                .to_owned(),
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
        #![proptest_config(atomos_testkit::properties::configuration())]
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

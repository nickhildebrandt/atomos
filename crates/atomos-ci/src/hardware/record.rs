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

    /// How a person reads it ([`atomos_output::Outcome`]'s one
    /// vocabulary): the one map of the harness's words onto it.
    #[must_use]
    pub const fn told(self) -> atomos_output::Outcome {
        match self {
            Self::Held => atomos_output::Outcome::Held,
            Self::Failed => atomos_output::Outcome::Failed,
            Self::Unmet => atomos_output::Outcome::NotApplicable,
            Self::Invalid => atomos_output::Outcome::Invalid,
            Self::Recorded => atomos_output::Outcome::Recorded,
            Self::Undecided => atomos_output::Outcome::Undecided,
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
    /// Thousandths of a frame a second, as a frame rate is counted.
    Millihertz,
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
            Self::Millihertz => "millihertz",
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
    /// Its last line is no record of the format: said by the place and
    /// the kind of the fault, never by what the line held (C-SECRET-1).
    #[error("the harness's last line is no record")]
    Malformed {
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
    atomos_json::from_str(line).map_err(|source| Error::Malformed {
        source: Unparsed::of(&source),
    })
}

/// A record in the machine's trend: one JSON line of its trend file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Row {
    /// When the run ended: the CI's one whole second of UTC
    /// ([`crate::continuous::tables::Second`]), as RFC 3339 writes it.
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
    /// The row's JSON line, with its line end: the one way a trend's row is
    /// written, which [`trend_rows`] reads back as the same row.
    #[must_use]
    pub fn line(&self) -> String {
        // Strings, integers and words: atomos-json writes every such value.
        let mut line = atomos_json::to_string(self).unwrap_or_default();
        line.push('\n');
        line
    }

    /// The row the trend's line `line` says, without its line end.
    ///
    /// # Errors
    ///
    /// [`Unparsed`] for a line that is no row: no JSON, a field missing,
    /// written twice or of no row, or a word the format does not have.
    pub fn read(line: &str) -> Result<Self, Unparsed> {
        atomos_json::from_str(line).map_err(|source| Unparsed::of(&source))
    }
}

/// A line of a trend that is no row: its number and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("line {line} is no trend row")]
pub struct Unrowed {
    /// The line's number, from one.
    pub line: usize,
    /// Why, and where in the line, without what it held.
    #[source]
    pub source: Unparsed,
}

/// The rows of the trend `text`, each line as [`Row::line`] writes it --
/// a machine's own trend, or the frozen records of another desktop it is
/// compared against (`super::compare`); a blank line is none.
///
/// # Errors
///
/// [`Unrowed`] for the first line that is no row: no JSON, a field
/// missing, written twice or of no row, or a word the format does not
/// have.
pub fn trend_rows(text: &str) -> Result<Vec<Row>, Unrowed> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .map(|(index, line)| {
            Row::read(line).map_err(|source| Unrowed {
                line: index + 1,
                source,
            })
        })
        .collect()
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
/// to the screen (decision 0289), whose budget is a GPU's frame, Files'
/// grid resized a pixel a refresh on the laptop's panel and its reference
/// (roadmap M22.398), a claim of real hardware whose figure the window
/// test already gives in software, and the Camera's frames on their way to
/// the screen and while it records (roadmap M22.33, M22.299; decision
/// 0223), whose way is the graphics processor's.
pub const ON_A_GPU: [&str; 6] = [
    "pointer-latency",
    "touchpad-latency",
    "files-resize",
    "files-resize-reference",
    "camera-path",
    "camera-record",
];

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
/// with [`FIELDS`] -- its bytes as written, nothing trimmed: a last field
/// whose line's end is gone is a cut one, and not read -- read by the
/// format's one reader ([`atomos_journal_export::entries`]): of the last
/// entry that is an instance of one of the
/// compositor's two messages that name it -- found by its `MESSAGE_ID`,
/// never by its prose (decision 0256) -- the renderer and the node its
/// fields name and how it drew, `softpipe on /dev/dri/card1, in software`;
/// [`UNKNOWN`] where no such entry names both. Nothing is guessed.
#[must_use]
pub fn renderer(exported: &[u8]) -> String {
    let entries = atomos_journal_export::entries(exported);
    // The last entry of either message, then its fields: an entry that
    // lacks one names nothing, and no earlier entry is taken for it.
    entries
        .iter()
        .rev()
        .find_map(|entry| {
            let how = match entry.text("MESSAGE_ID")? {
                DRAWS_ON_THE_GPU => ON_THE_GPU,
                DRAWS_IN_SOFTWARE => IN_SOFTWARE,
                _ => return None,
            };
            Some((entry, how))
        })
        .and_then(|(entry, how)| {
            Some(format!(
                "{} on {}{how}",
                entry.text(RENDERER_FIELD)?,
                entry.text(NODE_FIELD)?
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
#[expect(
    clippy::disallowed_methods,
    reason = "the CI's own record, appended a line at a time on the build host: no state of a machine, in no image (§5d rule 52)"
)]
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

/// Where what is kept of the machine `host` is: `atomos-ci/hardware/<host>`
/// in the user's state directory `state_home`
/// (`atomos_directories::Directories::base`) -- the CI's own directory,
/// where its histories are, never atomos's (`crate::history`).
#[must_use]
pub fn machine_state(state_home: &Path, host: &str) -> PathBuf {
    state_home
        .join(crate::history::DIRECTORY)
        .join("hardware")
        .join(host)
}

/// Where the trend of the machine `host` is kept: `trend.jsonl` in its
/// [`machine_state`].
#[must_use]
pub fn trend(state_home: &Path, host: &str) -> PathBuf {
    machine_state(state_home, host).join("trend.jsonl")
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use proptest::prelude::*;

    use super::{
        Drawn, Error, Record, Row, UNKNOWN, Unit, Verdict, append, drawn, judged, read, renderer,
        trend, trend_rows,
    };

    /// The records the harness wrote on the test laptop, one of each verdict, a
    /// line each -- `undecided`'s written by hand in its form.
    const WRITTEN: &str = include_str!("../../../atomos-hardware-harness/data/records.jsonl");

    #[test]
    fn every_record_the_harness_wrote_reads_and_writes_back_as_it_was() {
        let mut verdicts = Vec::new();
        for line in WRITTEN.lines() {
            let record =
                read(line).unwrap_or_else(|error| panic!("{line}: {}", atomos_error::said(&error)));
            assert_eq!(atomos_json::to_string(&record).expect("written"), line);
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
        assert_eq!(wrong.to_string(), "the harness's last line is no record");
        // Said whole by its place, never by what the line held.
        assert!(!format!("{wrong:?}").contains("suspend"), "{wrong:?}");
        let unknown = WRITTEN
            .lines()
            .next()
            .expect("a line")
            .replace("held", "kept");
        assert!(matches!(read(&unknown), Err(Error::Malformed { .. })));
    }

    #[test]
    fn every_word_is_the_one_the_harness_writes_and_ends_the_run_so() {
        // The person's word for each, by the one map onto atomos-output's
        // vocabulary (docs/cli/standard.md, "Outcomes"): the harness's
        // `unmet` is read as not applicable.
        use atomos_output::Outcome;
        for (verdict, status, told) in [
            (Verdict::Held, 0, Outcome::Held),
            (Verdict::Failed, 1, Outcome::Failed),
            (Verdict::Unmet, 2, Outcome::NotApplicable),
            (Verdict::Invalid, 75, Outcome::Invalid),
            (Verdict::Recorded, 0, Outcome::Recorded),
            (Verdict::Undecided, 75, Outcome::Undecided),
        ] {
            assert_eq!(verdict.told(), told, "{verdict:?}");
            assert_eq!(
                atomos_json::to_string(&verdict).expect("a word"),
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
            Unit::Millihertz,
            Unit::Count,
            Unit::Bytes,
        ] {
            assert_eq!(
                atomos_json::to_string(&unit).expect("a word"),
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
                       ATOMOS_COMPOSITOR_NODE=/dev/dri/card0\n\n";
    const SOFTWARE: &str = "__CURSOR=s=2\nMESSAGE_ID=1b93588ec870468681fcd53150ee436b\n\
                            ATOMOS_COMPOSITOR_RENDERER=softpipe\n\
                            ATOMOS_COMPOSITOR_NODE=/dev/dri/card1\n\n";
    /// An entry of the unit of no message of those.
    const OTHER: &str = "__CURSOR=s=3\nMESSAGE_ID=0123456789abcdef0123456789abcdef\n\n";

    /// Verifies: a row names what drew the frames, never a guess.
    /// Technique: equivalence classes of the session's entries -- a GPU's
    /// driver, a software rasteriser, the last of several, an entry of
    /// another message after a known one, a last one lacking either field
    /// after a whole one, one with no identity, none; oracle: the
    /// compositor's own fields, or `unknown`.
    #[test]
    fn the_renderer_is_the_compositor_s_last_word_or_unknown() {
        assert_eq!(
            renderer(format!("__CURSOR=s=0\n\n{GPU}").as_bytes()),
            "Mesa Intel(R) Graphics (ADL GT2) on /dev/dri/card0, on the GPU"
        );
        assert_eq!(
            renderer(SOFTWARE.as_bytes()),
            "softpipe on /dev/dri/card1, in software"
        );
        assert_eq!(
            renderer(format!("{SOFTWARE}{GPU}{OTHER}").as_bytes()),
            "Mesa Intel(R) Graphics (ADL GT2) on /dev/dri/card0, on the GPU"
        );
        assert_eq!(
            renderer(
                format!(
                    "{GPU}MESSAGE_ID=1b93588ec870468681fcd53150ee436b\n\
                     ATOMOS_COMPOSITOR_RENDERER=softpipe\n\n"
                )
                .as_bytes()
            ),
            UNKNOWN,
            "the last entry lacks its node: it names nothing, and the GPU's before it is no guess"
        );
        assert_eq!(
            renderer(
                format!(
                    "{GPU}MESSAGE_ID=1b93588ec870468681fcd53150ee436b\n\
                     ATOMOS_COMPOSITOR_NODE=/dev/dri/card1\n\n"
                )
                .as_bytes()
            ),
            UNKNOWN,
            "the last entry lacks its renderer: it names nothing either"
        );
        assert_eq!(
            renderer(
                b"ATOMOS_COMPOSITOR_RENDERER=softpipe\nATOMOS_COMPOSITOR_NODE=/dev/dri/card1\n\n"
            ),
            UNKNOWN
        );
        assert_eq!(renderer(OTHER.as_bytes()), UNKNOWN);
        assert_eq!(renderer(b""), UNKNOWN);
        assert_eq!(drawn(&renderer(GPU.as_bytes())), Drawn::OnTheGpu);
        assert_eq!(drawn(&renderer(SOFTWARE.as_bytes())), Drawn::InSoftware);
        assert_eq!(drawn(UNKNOWN), Drawn::Unknown);
    }

    /// Verifies: a claim that judges a GPU's frames is judged by what drew
    /// them. Technique: decision table -- each verdict of each kind of
    /// claim against each renderer; oracle: software fails what was not
    /// unmet, unknown makes a held or recorded figure invalid, a GPU and
    /// every other claim leave the record as the harness wrote it.
    #[test]
    fn a_claim_on_a_gpu_fails_in_software_and_is_invalid_where_its_renderer_is_unknown() {
        let gpu = renderer(GPU.as_bytes());
        let software = renderer(SOFTWARE.as_bytes());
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
                "files-resize",
                software.as_str(),
                Verdict::Held,
                Verdict::Failed,
            ),
            (
                "files-resize-reference",
                UNKNOWN,
                Verdict::Recorded,
                Verdict::Invalid,
            ),
            ("files-resize", gpu.as_str(), Verdict::Held, Verdict::Held),
            (
                "touchpad-latency",
                UNKNOWN,
                Verdict::Recorded,
                Verdict::Invalid,
            ),
            ("pointer-latency", UNKNOWN, Verdict::Failed, Verdict::Failed),
            ("pointer-latency", UNKNOWN, Verdict::Unmet, Verdict::Unmet),
            ("camera", software.as_str(), Verdict::Held, Verdict::Held),
            ("camera-path", UNKNOWN, Verdict::Held, Verdict::Invalid),
            ("camera-record", gpu.as_str(), Verdict::Held, Verdict::Held),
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
            time: "2026-12-22T04:39:43Z".to_owned(),
            machine: "root@192.0.2.7".to_owned(),
            boot: "0f6e0c1a-2b3c-4d5e-8f90-a1b2c3d4e5f6".to_owned(),
            image: Some("5ad98194".to_owned()),
            harness: None,
            status: Some(0),
            renderer: "Mesa Intel(R) Graphics (ADL GT2) on /dev/dri/card0, on the GPU".to_owned(),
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
            .map(|line| atomos_json::from_str(line).expect("a row"))
            .collect();
        assert_eq!(rows, [row(), row()]);
        assert!(kept.contains("\"harness\":null"), "{kept}");
        // A directory where the file would go is no file to append to.
        let blocked = directory.path().join("blocked");
        std::fs::create_dir_all(&blocked).expect("made");
        assert!(append(&blocked, &row()).is_err());
        assert!(append(Path::new(""), &row()).is_err());
    }

    /// Verifies: REQ-CI-6088. Technique: partition over the state
    /// directory's variables -- absolute, relative, unset. Oracle:
    /// specification (the XDG Base Directory Specification's state
    /// directory, and the CI's own directory in it, `atomos-ci`, never
    /// atomos's: decision 0101, roadmap M0.125).
    #[test]
    fn a_trend_is_kept_in_the_user_s_state_by_the_machine_s_name() {
        let of = |state: Option<&str>, home: Option<&str>| {
            let directories = atomos_directories::Directories::of(|variable| match variable {
                atomos_directories::Variable::StateHome => state.map(std::ffi::OsString::from),
                atomos_directories::Variable::Home => home.map(std::ffi::OsString::from),
                _ => None,
            });
            directories
                .base(atomos_directories::Base::State)
                .ok()
                .map(|state_home| trend(state_home, "laptop"))
        };
        assert_eq!(
            of(Some("/state"), Some("/home/a")),
            Some(Path::new("/state/atomos-ci/hardware/laptop/trend.jsonl").to_path_buf())
        );
        assert_eq!(
            of(Some("state"), Some("/home/a")),
            Some(
                Path::new("/home/a/.local/state/atomos-ci/hardware/laptop/trend.jsonl")
                    .to_path_buf()
            )
        );
        assert_eq!(of(None, None), None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_record_read_from_any_text_was_written_in_its_last_line(text in "[\\PC\n]{0,200}") {
            if let Ok(record) = read(&text) {
                prop_assert!(text.contains(&record.claim));
            }
        }
    }

    /// Verifies: C-FORMATS-1. Technique: partition -- a row of each record
    /// the harness wrote, a blank line between, and the frozen record of
    /// another desktop, of no harness and no image. Oracle: round trip --
    /// each row read is the row written.
    #[test]
    fn a_trend_s_rows_are_read_as_each_line_was_written() {
        let rows: Vec<Row> = WRITTEN
            .lines()
            .map(|line| Row {
                record: read(line).expect("a record"),
                ..row()
            })
            .collect();
        let mut text: String = rows.iter().map(Row::line).collect();
        text.push_str("\n \n");
        let gnome = Row {
            machine: "root@192.0.2.8".to_owned(),
            image: None,
            harness: None,
            status: None,
            renderer: UNKNOWN.to_owned(),
            ..row()
        };
        text.push_str(&gnome.line());
        let read = trend_rows(&text).expect("read");
        assert_eq!(read.len(), rows.len() + 1);
        assert_eq!(read[..rows.len()], rows[..]);
        assert_eq!(read.last(), Some(&gnome));
    }

    /// Verifies: C-FORMATS-1. Technique: boundary -- no input, one byte --
    /// and partition, a field missing, a field doubled, a field of no row,
    /// a word of no verdict. Oracle: specification -- the row's fields,
    /// each refused at its line and its column.
    #[test]
    fn a_line_that_is_no_trend_row_is_refused_at_its_line_and_column() {
        assert_eq!(trend_rows(""), Ok(Vec::new()));
        let good = row().line();
        let refused = |text: &str| trend_rows(text).expect_err("refused");
        let one = refused(&format!("{good}x\n"));
        assert_eq!(
            atomos_error::said(&one),
            "line 2 is no trend row: it is no JSON, at line 1, column 1"
        );
        let whole = good.trim_end();
        for text in [
            // A field the format does not have.
            whole.replacen("\"renderer\":", "\"drawn\":", 1),
            // A field written twice.
            whole.replacen("\"time\":", "\"time\":\"x\",\"time\":", 1),
            // A word the format does not have.
            whole.replacen("\"held\"", "\"kept\"", 1),
            // A field missing.
            whole.replacen(",\"boot\":\"0f6e0c1a-2b3c-4d5e-8f90-a1b2c3d4e5f6\"", "", 1),
        ] {
            assert_ne!(text, whole);
            let unrowed = refused(&format!("{good}\n{text}\n"));
            assert_eq!(unrowed.line, 3, "{text}");
            assert_eq!(
                unrowed.source.why, "a value is not what the document holds there",
                "{text}"
            );
            assert_eq!(unrowed.source.line, 1, "{text}");
            assert!(unrowed.source.column > 1, "{text}: {unrowed:?}");
        }
    }

    /// Verifies: C-FORMATS-1. Technique: boundary -- a row's status of
    /// 2^31 - 1, the most it holds, and 2^31; a measure of 2^63 - 1 and
    /// 2^63; a machine's name of 64 KiB. Oracle: specification -- the
    /// numbers' widths are a row's one bound: the largest of each is read,
    /// one past it refused at its line and the column it ends at; a text
    /// has no bound on its length, so a line of any length is read back
    /// whole and equal, never cut.
    #[test]
    fn a_row_s_numbers_read_up_to_their_largest_and_its_text_at_any_length() {
        let largest = Row {
            status: Some(i32::MAX),
            record: Record {
                measures: vec![super::Measure {
                    name: "most".to_owned(),
                    value: i64::MAX,
                    unit: Unit::Count,
                }],
                ..row().record
            },
            ..row()
        };
        let line = largest.line();
        assert_eq!(trend_rows(&line), Ok(vec![largest]));
        for (most, past) in [
            ("2147483647", "2147483648"),
            ("9223372036854775807", "9223372036854775808"),
        ] {
            let at = line.find(most).expect("the largest written");
            let text = format!("{line}{}", line.replacen(most, past, 1));
            assert_eq!(
                trend_rows(&text),
                Err(super::Unrowed {
                    line: 2,
                    source: crate::json::Unparsed {
                        why: "a value is not what the document holds there",
                        line: 1,
                        column: at + past.len(),
                    },
                }),
                "{past}"
            );
        }
        let long = Row {
            machine: "m".repeat(64 * 1024),
            ..row()
        };
        assert!(long.line().len() > 64 * 1024);
        assert_eq!(trend_rows(&long.line()), Ok(vec![long]));
    }

    /// Any record the harness may write.
    fn any_record() -> impl Strategy<Value = Record> {
        const VERDICTS: [Verdict; 6] = [
            Verdict::Held,
            Verdict::Failed,
            Verdict::Unmet,
            Verdict::Invalid,
            Verdict::Recorded,
            Verdict::Undecided,
        ];
        const UNITS: [Unit; 8] = [
            Unit::Nanoseconds,
            Unit::Microseconds,
            Unit::Milliseconds,
            Unit::Milliwatts,
            Unit::Millicelsius,
            Unit::PerMille,
            Unit::Count,
            Unit::Bytes,
        ];
        let measure =
            (".*", any::<i64>(), 0..UNITS.len()).prop_map(|(name, value, unit)| super::Measure {
                name,
                value,
                unit: UNITS[unit],
            });
        (
            ".*",
            proptest::collection::vec(".*", 0..3),
            0..VERDICTS.len(),
            proptest::collection::vec(measure, 0..3),
            proptest::collection::vec(".*", 0..3),
        )
            .prop_map(
                |(claim, requirements, verdict, measures, evidence)| Record {
                    claim,
                    requirements,
                    verdict: VERDICTS[verdict],
                    measures,
                    evidence,
                },
            )
    }

    /// Any row of a trend.
    fn any_row() -> impl Strategy<Value = Row> {
        (
            (".*", ".*", ".*"),
            (
                proptest::option::of(".*"),
                proptest::option::of(".*"),
                proptest::option::of(any::<i32>()),
            ),
            ".*",
            any_record(),
        )
            .prop_map(
                |((time, machine, boot), (image, harness, status), renderer, record)| Row {
                    time,
                    machine,
                    boot,
                    image,
                    harness,
                    status,
                    renderer,
                    record,
                },
            )
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: C-FORMATS-1. Technique: property. Oracle: round trip
        /// -- any trend written a row a line is read back as its rows.
        #[test]
        fn any_trend_written_is_read_back_as_its_rows(
            rows in proptest::collection::vec(any_row(), 0..4),
        ) {
            let text: String = rows.iter().map(Row::line).collect();
            prop_assert_eq!(trend_rows(&text), Ok(rows));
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
            read(&atomos_json::to_string(&record).expect("written")).expect("read"),
            record
        );
    }
}

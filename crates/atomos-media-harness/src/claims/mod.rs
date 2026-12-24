// SPDX-License-Identifier: Apache-2.0

//! The media claims, a module each (decision 0263, amended 2026-12-24):
//! what each asks the machine through GStreamer, the bound it holds the
//! answer to, and the requirements it traces to. Each is `run(machine,
//! settings, scratch) -> Record`, its arithmetic in pure functions its
//! tests hold to their oracles.

pub mod encoding;
pub mod fluidity;
pub mod hdr;

use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_hardware_harness::machine::Machine;
use atomos_hardware_harness::record::{Measure, Record, Unit, Verdict};

use crate::command::{Claim, Settings};
use crate::encoders::Table;
use crate::graph::Facts;

/// Why one measurement of a claim was not made.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A graph failed or did not end.
    #[error(transparent)]
    Graph(#[from] crate::graph::Error),
    /// An encoder that offers none of the constant-quality modes.
    #[error("{factory} offers no constant-quality mode (it lists {modes:?})")]
    NoQualityMode {
        /// The encoder's factory.
        factory: String,
        /// The rate-control modes it lists.
        modes: Vec<String>,
    },
    /// An encoder that offers none of the bit-rate modes.
    #[error("{factory} offers no bit-rate mode (it lists {modes:?})")]
    NoRateMode {
        /// The encoder's factory.
        factory: String,
        /// The rate-control modes it lists.
        modes: Vec<String>,
    },
    /// Two rates that gave one size, between which nothing is read.
    #[error("its two rates gave one size, {0} bytes")]
    OneSize(u64),
    /// A window that encoded other frames than its source presents in it:
    /// the decoder's timestamps after the window's seek do not follow its
    /// frames (an open group of pictures entered at its leading frames),
    /// so the window's bytes would be no estimate.
    #[error(
        "the window from {start} ms encoded {encoded} frames where the source presents {presented}: the timestamps after its seek do not follow the frames"
    )]
    WindowFrames {
        /// Where the window starts in the clip, in milliseconds.
        start: u64,
        /// The frames it encoded.
        encoded: u64,
        /// The frames the source presents in it.
        presented: u64,
    },
}

/// What every graph of a run is asked with: the machine, the elements,
/// and where encoded files are kept until judged.
#[derive(Debug, Clone, Copy)]
pub struct Bench<'a> {
    /// The machine whose energy is read.
    pub machine: &'a Machine,
    /// The elements measured.
    pub table: &'a Table,
    /// The run's scratch directory.
    pub scratch: &'a Path,
}

/// One clip of the corpus.
#[derive(Debug, Clone, Copy)]
pub struct Clip<'a> {
    /// Its file.
    pub path: &'a Path,
    /// What it is.
    pub facts: &'a Facts,
    /// Its number, from 1.
    pub number: usize,
}

/// `claim` asked of `bench` with `settings`, where GStreamer `started`:
/// its record, led by its headline; unmet where GStreamer did not start.
#[must_use]
pub fn run(
    claim: Claim,
    bench: &Bench<'_>,
    settings: &Settings,
    started: Result<(), crate::graph::Error>,
) -> Record {
    let record = match started {
        Ok(()) => match claim {
            Claim::Encoding => encoding::run(bench, settings),
            Claim::Hdr => hdr::run(bench, settings),
            Claim::EncodeFluidity => fluidity::run(bench, settings),
        },
        Err(error) => record(
            claim,
            Verdict::Unmet,
            Vec::new(),
            vec![format!(
                "GStreamer is not on this machine: {}",
                atomos_error::said(&error)
            )],
        ),
    };
    record.led_by(claim.headline())
}

/// The requirements `claim` traces to.
#[must_use]
pub const fn requirements(claim: Claim) -> &'static [&'static str] {
    match claim {
        Claim::Encoding => &["M22.224", "R22.7", "M22.33", "0263"],
        Claim::Hdr => &["M22.224", "M22.220", "M22.33", "0263"],
        Claim::EncodeFluidity => &["R22.12", "FL-3", "M22.224", "M22.33", "0263"],
    }
}

/// A record of `claim`.
#[must_use]
pub fn record(
    claim: Claim,
    verdict: Verdict,
    measures: Vec<Measure>,
    evidence: Vec<String>,
) -> Record {
    Record {
        claim: claim.word().to_owned(),
        requirements: requirements(claim)
            .iter()
            .map(|r| (*r).to_owned())
            .collect(),
        verdict,
        measures,
        evidence,
    }
}

/// The corpus's clips of `kind` (`sdr` or `hdr`): every file of that
/// directory, by name; none where it is not there.
#[must_use]
pub fn clips(settings: &Settings, kind: &str) -> Vec<PathBuf> {
    let Some(corpus) = &settings.corpus else {
        return Vec::new();
    };
    let mut found: Vec<PathBuf> = std::fs::read_dir(corpus.join(kind)).map_or_default(|entries| {
        entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.is_file())
            .collect()
    });
    found.sort();
    found
}

/// The record of a claim whose corpus holds nothing of `kind`.
#[must_use]
pub fn no_clips(claim: Claim, settings: &Settings, kind: &str) -> Record {
    let why = settings.corpus.as_ref().map_or_else(
        || "no --corpus was given".to_owned(),
        |corpus| format!("{} holds none", corpus.join(kind).display()),
    );
    record(
        claim,
        Verdict::Unmet,
        Vec::new(),
        vec![format!("no clip to measure: {why}")],
    )
}

/// How long a graph over `duration` nanoseconds of video may run: forty
/// times its length, and a minute -- x265 at its medium preset encodes 1080p
/// at a few frames a second on a laptop's processor.
#[must_use]
pub fn limit(duration: u64) -> Duration {
    Duration::from_nanos(duration.saturating_mul(40)).saturating_add(Duration::from_secs(60))
}

/// `wall` nanoseconds over `duration` of video, in thousandths of real
/// time: 2000 encodes twice as fast as the video plays.
#[must_use]
pub fn realtime(duration: u64, wall: u64) -> i64 {
    if wall == 0 {
        return 0;
    }
    i64::try_from(u128::from(duration) * 1000 / u128::from(wall)).unwrap_or(i64::MAX)
}

/// `microjoules` spent on `duration` nanoseconds of video, in millijoules
/// a minute of it.
#[must_use]
pub fn per_minute(microjoules: u64, duration: u64) -> i64 {
    if duration == 0 {
        return 0;
    }
    i64::try_from(u128::from(microjoules) * 60_000_000 / u128::from(duration)).unwrap_or(i64::MAX)
}

/// `decibels` in thousandths, rounded; infinity as the largest.
#[must_use]
pub fn millidecibels(decibels: f64) -> i64 {
    if decibels.is_finite() {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a quality in decibels is far inside i64 when scaled by a thousand"
        )]
        let scaled = (decibels * 1000.0).round() as i64;
        scaled
    } else {
        i64::MAX
    }
}

/// A measure in nanoseconds.
#[must_use]
pub fn nanoseconds(name: &str, value: u64) -> Measure {
    Measure::new(
        name,
        i64::try_from(value).unwrap_or(i64::MAX),
        Unit::Nanoseconds,
    )
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use atomos_hardware_harness::machine::Machine;
    use atomos_hardware_harness::record::Verdict;

    use super::{Bench, clips, limit, millidecibels, no_clips, per_minute, realtime, run};
    use crate::command::{Claim, Settings};

    const MINUTE: u64 = 60_000_000_000;

    #[test]
    fn speed_energy_and_quality_are_integers_in_their_units() {
        assert_eq!(realtime(MINUTE, MINUTE / 2), 2000);
        assert_eq!(realtime(MINUTE, 0), 0);
        // 300 J over three minutes: 100 J a minute.
        assert_eq!(per_minute(300_000_000, 3 * MINUTE), 100_000);
        assert_eq!(per_minute(5, 0), 0);
        assert_eq!(millidecibels(41.23456), 41_235);
        assert_eq!(millidecibels(f64::INFINITY), i64::MAX);
        assert_eq!(limit(MINUTE).as_secs(), 40 * 60 + 60);
    }

    #[test]
    fn a_corpus_s_clips_are_its_kind_s_files_by_name() {
        let directory = tempfile::tempdir().expect("a directory");
        let sdr = directory.path().join("sdr");
        std::fs::create_dir_all(sdr.join("nested")).expect("made");
        for name in ["b.mp4", "a.mp4"] {
            std::fs::write(sdr.join(name), b"").expect("written");
        }
        let settings = Settings {
            corpus: Some(directory.path().to_owned()),
            samples: None,
        };
        assert_eq!(
            clips(&settings, "sdr"),
            [sdr.join("a.mp4"), sdr.join("b.mp4")]
        );
        assert_eq!(clips(&settings, "hdr"), Vec::<PathBuf>::new());
        assert_eq!(clips(&Settings::default(), "sdr"), Vec::<PathBuf>::new());
        let unmet = no_clips(Claim::Hdr, &settings, "hdr");
        assert_eq!(unmet.verdict, Verdict::Unmet);
        assert!(unmet.evidence[0].ends_with("hdr holds none"), "{unmet:?}");
        let none = no_clips(Claim::Hdr, &Settings::default(), "hdr");
        assert_eq!(
            none.evidence[0],
            "no clip to measure: no --corpus was given"
        );
    }

    /// Every claim asked without a corpus says so, under its own word,
    /// and holds nothing.
    #[test]
    fn every_claim_without_a_corpus_is_unmet_under_its_word() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        for claim in Claim::ALL {
            let bench = Bench {
                machine: &machine,
                table: &crate::encoders::TABLE,
                scratch: directory.path(),
            };
            let record = run(claim, &bench, &Settings::default(), crate::graph::started());
            assert_eq!(record.claim, claim.word());
            assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
        }
    }
}

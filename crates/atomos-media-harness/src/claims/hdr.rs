// SPDX-License-Identifier: Apache-2.0

//! `hdr`: HDR video -- a phone's HEVC Main 10 in PQ or HLG -- decoded, and
//! made SDR H.264 of at most 1080 lines, by the graphics card and by the
//! processor (row M22.224; convertdesign §8.3).
//!
//! For each clip of the corpus's `hdr/` (all unless `--samples` says): the
//! decoding alone on each side, then the SDR encode the purposes "Send"
//! and "Plays everywhere" make (8-bit H.264), each timed and its energy
//! read. On the card, `vapostproc` tone-maps where the driver offers it
//! (its `hdr-tone-mapping`, Intel's alone): what it hands the encoder --
//! the caps, their colorimetry `bt709` where it mapped -- is said in the
//! evidence. The processor has no tone mapping in GStreamer:
//! `atomostonemap` (row M22.220, 05-tonemap) is measured on a build
//! machine, so the processor's figure here is its decoding, conversion to
//! 8 bits and encoding, without the mapping's own cost. Recorded: no bound
//! is set before these figures exist.

use std::path::Path;
use std::str::FromStr;

use atomos_hardware_harness::record::{Measure, Record, Unit, Verdict};

use super::{Bench, Clip, Error, clips, limit, no_clips, per_minute, realtime, record};
use crate::command::{Claim, Settings};
use crate::encoders::{Encoder, Rate, Worker};
use crate::graph::{self, Encoding, Job, Measured};

/// The SDR size a clip is made: within 1920 x 1080, its shape kept, each
/// side even.
#[must_use]
pub fn sdr_size(width: u32, height: u32) -> (u32, u32) {
    let (long, short) = (width.max(height), width.min(height));
    let scale = |side: u32, by: u32, of: u32| {
        u32::try_from(u64::from(side) * u64::from(by) / u64::from(of.max(1))).unwrap_or(side)
    };
    let (long_to, short_to) = if long <= 1920 && short <= 1080 {
        (long, short)
    } else if u64::from(long) * 1080 > u64::from(short) * 1920 {
        (1920, scale(short, 1920, long))
    } else {
        (scale(long, 1080, short), 1080)
    };
    let even = |side: u32| (side & !1).max(2);
    if width >= height {
        (even(long_to), even(short_to))
    } else {
        (even(short_to), even(long_to))
    }
}

/// The claim asked of the machine with `bench`'s elements.
#[must_use]
pub fn run(bench: &Bench<'_>, settings: &Settings) -> Record {
    let wanted = usize::try_from(settings.samples.unwrap_or(u32::MAX)).unwrap_or(usize::MAX);
    let clips: Vec<_> = clips(settings, "hdr").into_iter().take(wanted).collect();
    if clips.is_empty() {
        return no_clips(Claim::Hdr, settings, "hdr");
    }
    let mut measures = Vec::new();
    let mut evidence = Vec::new();
    let mut troubles = Vec::new();
    let mut slowest: [Option<i64>; 2] = [None, None];
    for (index, path) in clips.iter().enumerate() {
        let number = index + 1;
        let hide = |text: String| unnamed(&text, path, number);
        let facts = match graph::facts(path, limit(0)) {
            Ok(facts) => facts,
            Err(error) => {
                troubles.push(hide(format!(
                    "clip {number} not read: {}",
                    atomos_error::said(&error)
                )));
                continue;
            }
        };
        let size = sdr_size(facts.width, facts.height);
        evidence.push(format!(
            "clip {number}: {} {} x {} at {} bits, colorimetry {}, {} ms; SDR at {} x {}",
            facts.codec.word(),
            facts.width,
            facts.height,
            facts.depth,
            facts.colorimetry.as_deref().unwrap_or("unsaid"),
            facts.duration / 1_000_000,
            size.0,
            size.1
        ));
        let clip = Clip {
            path,
            facts: &facts,
            number,
        };
        for (slot, worker) in bench.table.workers.iter().enumerate() {
            let found = on_side(bench, &clip, worker, size);
            if let Some(speed) = found.speed {
                slowest[slot] = Some(slowest[slot].map_or(speed, |s: i64| s.min(speed)));
            }
            measures.extend(found.measures);
            evidence.extend(found.evidence.into_iter().map(hide));
            troubles.extend(found.troubles.into_iter().map(hide));
        }
    }
    for (worker, value) in bench.table.workers.iter().zip(slowest) {
        if let Some(value) = value {
            measures.push(Measure::new(
                &format!("sdr-{}-realtime-min", worker.side.word()),
                value,
                Unit::PerMille,
            ));
        }
    }
    let verdict = if !troubles.is_empty() {
        Verdict::Invalid
    } else if measures.is_empty() {
        Verdict::Unmet
    } else {
        Verdict::Recorded
    };
    evidence.extend(troubles);
    record(Claim::Hdr, verdict, measures, evidence)
}

/// `text` with the clip at `path` named by its `number` alone: its path
/// and its file name, which an element's message may quote, replaced. A
/// phone's file name tells when a person recorded it, and the record goes
/// to the journal and the trend (measurement 0341, the corpus).
#[must_use]
pub fn unnamed(text: &str, path: &Path, number: usize) -> String {
    let clip = format!("clip {number}");
    let mut said = text.replace(path.to_string_lossy().as_ref(), &clip);
    if let Some(name) = path.file_name() {
        said = said.replace(name.to_string_lossy().as_ref(), &clip);
    }
    said
}

/// What one side measured of one clip.
#[derive(Debug, Default)]
struct Found {
    /// Its figures.
    measures: Vec<Measure>,
    /// What it says.
    evidence: Vec<String>,
    /// What failed.
    troubles: Vec<String>,
    /// The SDR encode's speed, in thousandths of real time.
    speed: Option<i64>,
}

/// `clip` decoded, and made SDR of `size`, by `worker` and its side's
/// encoder of the delivered codec; not measured where the side lacks
/// either.
fn on_side(bench: &Bench<'_>, clip: &Clip<'_>, worker: &Worker, size: (u32, u32)) -> Found {
    let mut found = Found::default();
    let (number, facts) = (clip.number, clip.facts);
    let who = worker.side.word();
    let delivered = bench.table.delivered;
    let decoder = graph::found(worker.decoders[facts.codec.index()]);
    let encoder = bench
        .table
        .encoders
        .iter()
        .filter(|encoder| encoder.codec == delivered && encoder.side == worker.side)
        .find_map(|encoder| {
            graph::found(encoder.factories)
                .ok()
                .map(|factory| (*encoder, factory))
        });
    let (encoder, factory) = match (decoder, encoder) {
        (Ok(_), Some(usable)) => usable,
        (decoder, _) => {
            let why = decoder.err().map_or_else(
                || format!("it has no {} encoder", delivered.word()),
                |error| atomos_error::said(&error),
            );
            found
                .evidence
                .push(format!("clip {number}: not measured on the {who}: {why}"));
            return found;
        }
    };
    let name = |what: &str| format!("{number}-{who}-{what}");
    match decoded(bench, clip, worker) {
        Ok(decoding) => {
            found
                .measures
                .extend(figures(&name("decode"), &decoding, facts.duration));
            found
                .evidence
                .extend(missing(clip, "decoding", who, &decoding));
        }
        Err(error) => found.troubles.push(format!(
            "clip {number}, decoding on the {who}: {}",
            atomos_error::said(&error)
        )),
    }
    match sdr(bench, clip, worker, (encoder, &factory), size) {
        Ok((converted, asked)) => {
            found.speed = Some(realtime(facts.duration, converted.wall));
            found
                .measures
                .extend(figures(&name("sdr"), &converted, facts.duration));
            found.evidence.extend(missing(clip, "SDR", who, &converted));
            // Mapped is what the encoder was handed, never the switch alone:
            // a converter may map one kind of HDR and pass another on.
            let mapping = mapping(worker, asked, standard_range(&converted.caps));
            found.measures.push(Measure::new(
                &name("tone-mapped"),
                i64::from(mapping.mapped),
                Unit::Count,
            ));
            found.evidence.push(format!(
                "clip {number}, SDR on the {who}, {}: the encoder took {}",
                mapping.said, converted.caps
            ));
        }
        Err(error) => found.troubles.push(format!(
            "clip {number}, SDR on the {who}: {}",
            atomos_error::said(&error)
        )),
    }
    found
}

/// Whether a side's SDR was tone-mapped, and how, in the evidence's words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapping {
    /// The converter was asked to map, and handed the encoder SDR.
    pub mapped: bool,
    /// What the evidence says.
    pub said: String,
}

/// How `worker` made SDR of HDR: `asked` whether its converter's switch
/// was set, `standard` whether the encoder was handed a standard range's
/// transfer.
#[must_use]
pub fn mapping(worker: &Worker, asked: bool, standard: bool) -> Mapping {
    let said = match (worker.tone_mapping, asked, standard) {
        (Some((switch, _)), true, true) => {
            format!("tone-mapped by {}'s {switch}", worker.converter)
        }
        (Some((switch, _)), true, false) => format!(
            "not tone-mapped: {}'s {switch} was set, yet it handed on HDR",
            worker.converter
        ),
        (Some((switch, _)), false, _) => format!(
            "not tone-mapped: {} offers no {switch} here",
            worker.converter
        ),
        (None, _, _) => {
            "not tone-mapped: atomostonemap (M22.220) is measured on a build machine".to_owned()
        }
    };
    Mapping {
        mapped: worker.tone_mapping.is_some() && asked && standard,
        said,
    }
}

/// Whether `caps` -- a video's, as text -- name a standard range's
/// transfer: neither PQ (SMPTE ST 2084) nor HLG (ARIB STD-B67). Caps
/// without a colorimetry, or none that read, are no proof of a mapping.
#[must_use]
pub fn standard_range(caps: &str) -> bool {
    gstreamer::Caps::from_str(caps)
        .ok()
        .and_then(|caps| {
            caps.structure(0)
                .and_then(|structure| structure.get::<String>("colorimetry").ok())
        })
        .and_then(|colorimetry| gstreamer_video::VideoColorimetry::from_str(&colorimetry).ok())
        .is_some_and(|colorimetry| {
            !matches!(
                colorimetry.transfer(),
                gstreamer_video::VideoTransferFunction::Smpte2084
                    | gstreamer_video::VideoTransferFunction::AribStdB67
            )
        })
}

/// A graph's speed, processor time and energy, named `<prefix>-<figure>`.
fn figures(prefix: &str, measured: &Measured, duration: u64) -> Vec<Measure> {
    let mut out = vec![
        Measure::new(
            &format!("{prefix}-realtime"),
            realtime(duration, measured.wall),
            Unit::PerMille,
        ),
        Measure::new(
            &format!("{prefix}-frames"),
            i64::try_from(measured.frames).unwrap_or(i64::MAX),
            Unit::Count,
        ),
    ];
    out.extend(measured.processor.map(|time| {
        Measure::new(
            &format!("{prefix}-processor-time-per-minute"),
            per_minute(time / 1_000, duration),
            Unit::Milliseconds,
        )
    }));
    if let Some(energy) = measured.energy {
        out.push(Measure::new(
            &format!("{prefix}-energy-per-minute"),
            per_minute(energy, duration),
            Unit::Millijoules,
        ));
    }
    out
}

/// What `measured` -- `clip`'s `what` on the `who` -- could not measure,
/// a sentence each.
fn missing(clip: &Clip<'_>, what: &str, who: &str, measured: &Measured) -> Vec<String> {
    measured
        .missing
        .iter()
        .map(|why| format!("clip {}, {what} on the {who}: {why}", clip.number))
        .collect()
}

/// `clip` decoded alone by `worker`.
fn decoded(bench: &Bench<'_>, clip: &Clip<'_>, worker: &Worker) -> Result<Measured, Error> {
    let job = Job {
        path: clip.path,
        facts: clip.facts,
        worker,
        encoder: None,
        size: None,
        converter: Vec::new(),
        window: None,
        output: None,
    };
    Ok(graph::measured(
        bench.machine,
        &job,
        limit(clip.facts.duration),
    )?)
}

/// `clip` made SDR of `size` by `worker` and `encoder`, and whether the
/// worker's converter was asked to tone-map it.
fn sdr(
    bench: &Bench<'_>,
    clip: &Clip<'_>,
    worker: &Worker,
    (encoder, factory): (Encoder, &str),
    (width, height): (u32, u32),
) -> Result<(Measured, bool), Error> {
    let modes = graph::rate_modes(factory)?;
    let settings = encoder
        .settings(Rate::Quality, &modes)
        .ok_or_else(|| Error::NoQualityMode {
            factory: factory.to_owned(),
            modes: modes.clone(),
        })?;
    let mut converter = Vec::new();
    if let Some((switch, value)) = worker.tone_mapping
        && graph::offers(worker.converter, switch)?
    {
        converter.push((switch, value.to_owned()));
    }
    let mapped = !converter.is_empty();
    let job = Job {
        path: clip.path,
        facts: clip.facts,
        worker,
        encoder: Some(Encoding {
            factory: factory.to_owned(),
            codec: encoder.codec,
            settings,
        }),
        size: Some((width, height)),
        converter,
        window: None,
        output: None,
    };
    let measured = graph::measured(bench.machine, &job, limit(clip.facts.duration))?;
    Ok((measured, mapped))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{mapping, sdr_size, standard_range, unnamed};
    use crate::encoders::{Side, TABLE};

    /// Mapped only where the switch was set and SDR came out (decision
    /// table: switch, asked, what came out).
    #[test]
    fn each_side_s_mapping_is_said() {
        let card = TABLE.worker(Side::Card);
        let mapped = mapping(card, true, true);
        assert!(mapped.mapped);
        assert_eq!(mapped.said, "tone-mapped by vapostproc's hdr-tone-mapping");
        let passed = mapping(card, true, false);
        assert!(!passed.mapped);
        assert_eq!(
            passed.said,
            "not tone-mapped: vapostproc's hdr-tone-mapping was set, yet it handed on HDR"
        );
        let unoffered = mapping(card, false, true);
        assert!(!unoffered.mapped);
        assert_eq!(
            unoffered.said,
            "not tone-mapped: vapostproc offers no hdr-tone-mapping here"
        );
        let processor = mapping(TABLE.worker(Side::Processor), true, true);
        assert!(!processor.mapped);
        assert!(processor.said.contains("M22.220"));
    }

    /// PQ and HLG are HDR, BT.709 standard; caps without a colorimetry
    /// prove nothing (equivalence classes of the transfer).
    #[test]
    fn a_standard_range_is_read_from_the_caps() {
        crate::graph::started().expect("GStreamer");
        let caps = |colorimetry: &str| {
            format!(
                "video/x-raw, format=(string)NV12, width=(int)1920, height=(int)1080, colorimetry=(string){colorimetry}"
            )
        };
        assert!(standard_range(&caps("bt709")));
        assert!(!standard_range(&caps("bt2100-pq")));
        assert!(!standard_range(&caps("bt2100-hlg")));
        assert!(!standard_range("video/x-raw, format=(string)NV12"));
        assert!(!standard_range("not caps at all ("));
    }

    /// A clip's path and file name, wherever a message quotes them, become
    /// its number; a text without them stays as it is (equivalence
    /// classes of where the name stands).
    #[test]
    fn a_clip_is_named_by_its_number_alone() {
        let path = Path::new("/srv/work/corpus/hdr/PXL_20261201_183012.mp4");
        assert_eq!(
            unnamed(
                "filesrc0 said: could not open /srv/work/corpus/hdr/PXL_20261201_183012.mp4",
                path,
                3
            ),
            "filesrc0 said: could not open clip 3"
        );
        assert_eq!(
            unnamed(
                "qtdemux0 said: PXL_20261201_183012.mp4 is cut short",
                path,
                3
            ),
            "qtdemux0 said: clip 3 is cut short"
        );
        assert_eq!(unnamed("a graph ended", path, 3), "a graph ended");
        assert_eq!(unnamed("/", Path::new("/"), 1), "clip 1");
    }

    /// A phone's 4K landscape and portrait clips become 1080 lines, their
    /// shape kept; what is within 1080p stays; every side even (boundary
    /// and partition of shapes).
    #[test]
    fn the_sdr_size_fits_1080p_and_keeps_the_shape() {
        assert_eq!(sdr_size(3840, 2160), (1920, 1080));
        assert_eq!(sdr_size(2160, 3840), (1080, 1920));
        assert_eq!(sdr_size(1920, 1080), (1920, 1080));
        assert_eq!(sdr_size(1280, 720), (1280, 720));
        assert_eq!(sdr_size(4096, 1716), (1920, 804));
        assert_eq!(sdr_size(2880, 2160), (1440, 1080));
        assert_eq!(sdr_size(1921, 1081), (1918, 1080));
    }
}

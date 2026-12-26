// SPDX-License-Identifier: Apache-2.0

//! `tone`: the test tone plays on the person's default output, audible --
//! the judgement of a wake that played on (roadmap M22.400's laptop part,
//! measurement 0363; D-20261224-0540). It is the one judgement of the QEMU
//! claim `the_tone_plays_on_after_every_wake` of `atomos-cli`'s acceptance
//! tests and of the laptop's wakes: the QEMU claim hears its recordings
//! with [`heard`] and judges each wake by [`faults`], as [`judged`] does,
//! and adds what only QEMU reads -- the stream's pointer, PipeWire's nodes,
//! the recording's source.
//!
//! The harness starts no program (decision 0263), so what is heard comes
//! from its asker: `cargo xtask hardware` plays [`TONE`] Hz without end in
//! the person's session, records a second of the default sink's monitor --
//! never a microphone -- and hands the samples to `atomos-hardware-harness
//! tone` on standard input, with the sink's name and what `wpctl
//! get-volume` said of it ([`Listened`]); nothing of the recording is kept
//! but this record. The harness reads the kernel's own state of every
//! card's playback stream itself ([`streams`]).
//!
//! A wake played on ([`faults`]) where the monitor carries the tone at its
//! frequency, off by less than [`DEVIATION`] thousandths, at a level above
//! [`LEVEL_LEAST`] ([`heard`]); where the sink is neither muted nor at
//! volume 0 ([`Volume::audible`]) -- a monitor carries what is written
//! before the sink's volume, so a sink a person hears nothing from still
//! carries the tone -- and where a card's playback stream runs and none is
//! left `SUSPENDED`, as the kernel leaves a stream nobody resumed.

use crate::machine::{self, Machine};
use crate::record::{Measure, Record, Unit, Verdict};

/// The record's claim.
pub const CLAIM: &str = "tone";

/// What the judgement traces to.
pub const REQUIREMENTS: [&str; 3] = ["M22.400", "D-20261224-0540", "0263"];

/// The rate the tone is played and the monitor recorded at, in hertz.
pub const RATE: u32 = 48_000;

/// The tone's frequency, in hertz.
pub const TONE: u32 = 1_000;

/// How far a heard frequency may be off the tone, in thousandths of it,
/// exclusive: 1 %.
pub const DEVIATION: i64 = 10;

/// The level a heard tone is above, exclusive: the root mean square in
/// thousandths of the full scale, 0.05. The tone at half the full scale is
/// 353.
pub const LEVEL_LEAST: i64 = 50;

/// How many samples before a rising crossing of zero are looked at for
/// sound: half a period of the tone.
const BEFORE: usize = 24;

/// The magnitude above which a sample is sound and not silence: a
/// hundredth of the full scale.
const QUIET: u16 = 327;

/// What a kernel's stream status says before its stream's state.
const STATE: &str = "state:";

/// What `wpctl get-volume` writes before a volume.
const VOLUME: &str = "Volume: ";

/// What `wpctl get-volume` writes after the volume of a muted node.
const MUTED: &str = "[MUTED]";

/// The tone `frequency` hertz for `seconds`, one channel of 16-bit samples
/// at [`RATE`] at half the full scale: a whole number of its periods in
/// every second where `frequency` divides the rate's periods, so that the
/// samples played again and again are one tone without a seam.
#[must_use]
#[expect(
    clippy::cast_possible_truncation,
    reason = "half of i16's range, rounded: within it by construction"
)]
pub fn samples(frequency: u32, seconds: u32) -> Vec<i16> {
    let frames = RATE.saturating_mul(seconds);
    (0..frames)
        .map(|frame| {
            let phase =
                std::f64::consts::TAU * f64::from(frequency) * f64::from(frame) / f64::from(RATE);
            (phase.sin() * f64::from(i16::MAX) / 2.0).round() as i16
        })
        .collect()
}

/// The samples of `bytes`, 16-bit and little-endian as `pw-record --raw
/// --format s16` writes them; a last odd byte, half a sample, is left out.
#[must_use]
pub fn little_endian(bytes: &[u8]) -> Vec<i16> {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| i16::from_le_bytes(*pair))
        .collect()
}

/// What a recording carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Heard {
    /// Its frequency, in millihertz; nought where nothing was heard.
    pub millihertz: i64,
    /// Its level: the root mean square between the first rising crossing
    /// of zero that is sound and the last, in thousandths of the full
    /// scale; nought where nothing was heard.
    pub level: i64,
}

impl Heard {
    /// Nothing heard.
    pub const NOTHING: Self = Self {
        millihertz: 0,
        level: 0,
    };

    /// How far it is off the tone, in thousandths of the tone, rounded
    /// down.
    #[must_use]
    pub fn deviation(self) -> i64 {
        (self.millihertz - i64::from(TONE) * 1_000).abs() / i64::from(TONE)
    }

    /// Whether it is the tone: its frequency off by less than
    /// [`DEVIATION`] thousandths, its level above [`LEVEL_LEAST`].
    #[must_use]
    pub fn is_the_tone(self) -> bool {
        (self.millihertz - i64::from(TONE) * 1_000).abs() < DEVIATION * i64::from(TONE)
            && self.level > LEVEL_LEAST
    }

    /// Its frequency in hertz, to the millihertz, as a sentence says it.
    #[must_use]
    pub fn hertz(self) -> String {
        format!("{}.{:03}", self.millihertz / 1_000, self.millihertz % 1_000)
    }
}

/// What `samples`, at [`RATE`], carry where they are not silent: the
/// frequency by the median count of samples between two rising crossings
/// of zero -- so that a gap an underrun leaves, silence or a cut, bends one
/// interval and not the frequency -- each crossing one with sound, a
/// hundredth of the full scale, in the half period of the tone ahead of
/// it; and the level between the first such crossing and the last.
#[must_use]
pub fn heard(samples: &[i16]) -> Heard {
    let crossings: Vec<usize> = samples
        .windows(2)
        .enumerate()
        .filter(|(_, pair)| matches!(pair, [before, after] if *before < 0 && *after >= 0))
        .map(|(at, _)| at + 1)
        .filter(|&at| {
            samples[at.saturating_sub(BEFORE)..at]
                .iter()
                .any(|sample| sample.unsigned_abs() > QUIET)
        })
        .collect();
    let mut intervals: Vec<usize> = crossings
        .iter()
        .zip(crossings.iter().skip(1))
        .map(|(before, after)| after - before)
        .collect();
    intervals.sort_unstable();
    let (Some(&first), Some(&last), Some(median)) = (
        crossings.first(),
        crossings.last(),
        intervals
            .get(intervals.len() / 2)
            .and_then(|&median| i64::try_from(median).ok()),
    ) else {
        return Heard::NOTHING;
    };
    let between = &samples[first..last];
    let squares: u64 = between
        .iter()
        .map(|sample| u64::from(sample.unsigned_abs()).pow(2))
        .sum();
    // Two crossings at least: `between` holds a period's samples.
    let mean = squares / u64::try_from(between.len()).unwrap_or(u64::MAX);
    Heard {
        millihertz: i64::from(RATE) * 1_000 / median,
        level: i64::try_from(mean.isqrt() * 1_000 / u64::from(i16::MAX.unsigned_abs()))
            .unwrap_or(i64::MAX),
    }
}

/// A sink's volume, as `wpctl get-volume` says it: `Volume: 0.40`, and
/// ` [MUTED]` after it where the sink is muted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Volume {
    /// Its volume, in thousandths of the session's full volume; wpctl
    /// writes hundredths, and more than the full volume where it is above.
    pub thousandths: u32,
    /// Whether it is muted.
    pub muted: bool,
}

impl Volume {
    /// The volume `said` holds -- the number after `Volume: ` and whether
    /// `[MUTED]` follows it on its line -- or none where it holds no
    /// number there.
    #[must_use]
    pub fn of(said: &str) -> Option<Self> {
        let (_, after) = said.split_once(VOLUME)?;
        let line = after.lines().next().unwrap_or_default();
        let number = line.split_whitespace().next()?.trim_end_matches(',');
        let (whole, fraction) = number.split_once('.').unwrap_or((number, ""));
        if whole.is_empty()
            || !whole.bytes().all(|byte| byte.is_ascii_digit())
            || !fraction.bytes().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        let digits = format!("{fraction:0<3}");
        let thousandths = whole
            .parse::<u32>()
            .ok()?
            .checked_mul(1_000)?
            .checked_add(digits.get(..3)?.parse::<u32>().ok()?)?;
        Some(Self {
            thousandths,
            muted: line.contains(MUTED),
        })
    }

    /// Whether a person hears what the sink plays: neither muted nor at
    /// volume 0.
    #[must_use]
    pub const fn audible(self) -> bool {
        !self.muted && self.thousandths > 0
    }
}

/// A card's playback stream, as the kernel says its state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stream {
    /// Its status file: `/proc/asound/card0/pcm0p/sub0/status`.
    pub path: String,
    /// Its state, as the kernel names it -- `RUNNING`, `SUSPENDED`,
    /// `PREPARED` -- or `closed`; `unread` where its status could not be
    /// read or says neither.
    pub state: String,
}

/// The state a stream's `status` says: the word after `state:`, or
/// `closed`, which the kernel writes alone for a stream nobody holds open
/// (`snd_pcm_substream_proc_status_read`); none where it says neither.
#[must_use]
pub fn state(status: &str) -> Option<&str> {
    let status = status.trim();
    if status == "closed" {
        return Some(status);
    }
    status
        .lines()
        .find_map(|line| line.trim().strip_prefix(STATE))
        .map(str::trim)
        .filter(|state| !state.is_empty())
}

/// Every card's playback streams on `machine`, by their status files
/// under `/proc/asound/card<n>/pcm<d>p/sub<s>/`, in the order of their
/// paths, each with the state it says. The names of cards by their
/// identifiers, links to the same directories, are passed over.
#[must_use]
pub fn streams(machine: &Machine) -> Vec<Stream> {
    let numbered = |name: &str, prefix: &str| {
        name.strip_prefix(prefix)
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|byte| byte.is_ascii_digit()))
    };
    let mut found = Vec::new();
    for card in machine.names("/proc/asound") {
        if !numbered(&card, "card") {
            continue;
        }
        let card = format!("/proc/asound/{card}");
        for pcm in machine.names(&card) {
            if !(pcm.starts_with("pcm") && pcm.ends_with('p')) {
                continue;
            }
            let pcm = format!("{card}/{pcm}");
            for substream in machine.names(&pcm) {
                if !numbered(&substream, "sub") {
                    continue;
                }
                let path = format!("{pcm}/{substream}/status");
                let state = machine
                    .text(&path)
                    .ok()
                    .and_then(|status| state(&status).map(str::to_owned))
                    .unwrap_or_else(|| "unread".to_owned());
                found.push(Stream { path, state });
            }
        }
    }
    found
}

/// What the asker listened to while the tone played.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listened {
    /// The default sink, by the name the session knows it by.
    pub sink: String,
    /// What `wpctl get-volume` said of it.
    pub volume: String,
    /// What its monitor carried: one channel of 16-bit samples at
    /// [`RATE`].
    pub samples: Vec<i16>,
}

/// A wake's listening judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    /// What the monitor carried.
    pub heard: Heard,
    /// What was found, as a sentence.
    pub said: String,
    /// Each fault, as a sentence; none where the tone played on.
    pub faults: Vec<String>,
}

/// The faults of a tone that was to play on, each a sentence: `sink` -- a
/// noun, `the default sink <name>` -- left muted, at volume 0 or with a
/// volume wpctl's words `volume` do not say; its monitor not carrying what
/// was `heard` as the tone ([`Heard::is_the_tone`]); a playback stream of
/// the kernel's `streams` left `SUSPENDED`, or none running. None where
/// the tone played on. The one judgement of a wake, the laptop's and the
/// QEMU claim's alike.
#[must_use]
pub fn faults(heard: Heard, sink: &str, volume: &str, streams: &[Stream]) -> Vec<String> {
    let mut faults = Vec::new();
    match Volume::of(volume) {
        None => faults.push(format!(
            "{sink}'s volume is not what wpctl says of one: {:?}",
            volume.trim()
        )),
        Some(volume) if volume.muted => faults.push(format!("{sink} is muted")),
        Some(volume) if volume.thousandths == 0 => {
            faults.push(format!("{sink} is at volume 0"));
        }
        Some(_) => {}
    }
    if !heard.is_the_tone() {
        faults.push(format!(
            "{sink}'s monitor does not carry the tone: {} Hz at {} per mille, where {TONE} Hz \
             to within {DEVIATION} per mille above {LEVEL_LEAST} per mille is the tone",
            heard.hertz(),
            heard.level
        ));
    }
    faults.extend(
        streams
            .iter()
            .filter(|stream| stream.state == "SUSPENDED")
            .map(|stream| format!("{} is left SUSPENDED", stream.path)),
    );
    if !streams.iter().any(|stream| stream.state == "RUNNING") {
        faults.push(format!(
            "no card's playback stream runs while the tone plays: {}",
            states(streams)
        ));
    }
    faults
}

/// The kernel's `streams`, each its path and its state, as a sentence
/// says them.
fn states(streams: &[Stream]) -> String {
    if streams.is_empty() {
        return "the machine has no playback stream".to_owned();
    }
    streams
        .iter()
        .map(|stream| format!("{} {}", stream.path, stream.state))
        .collect::<Vec<_>>()
        .join(", ")
}

/// What was `listened` to while the tone played, and the kernel's
/// `streams` then, judged ([`faults`]).
#[must_use]
pub fn judged(listened: &Listened, streams: &[Stream]) -> Judged {
    let heard = heard(&listened.samples);
    let sink = &listened.sink;
    let volume = Volume::of(&listened.volume);
    Judged {
        heard,
        said: format!(
            "the default sink {sink} at {} carried {} Hz at {} per mille; {}",
            volume.map_or_else(
                || "an unread volume".to_owned(),
                |volume| format!(
                    "volume {} per mille{}",
                    volume.thousandths,
                    if volume.muted { ", muted," } else { "" }
                )
            ),
            heard.hertz(),
            heard.level,
            states(streams),
        ),
        faults: faults(
            heard,
            &format!("the default sink {sink}"),
            &listened.volume,
            streams,
        ),
    }
}

/// The tone judged on `machine` from what was `listened` to: its record,
/// held where it played on, failed with each fault where it did not, its
/// level and its deviation measured.
#[must_use]
pub fn run(machine: &Machine, listened: &Listened) -> Record {
    let judged = judged(listened, &streams(machine));
    let mut evidence = vec![judged.said];
    let verdict = if judged.faults.is_empty() {
        Verdict::Held
    } else {
        Verdict::Failed
    };
    evidence.extend(judged.faults);
    Record {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.iter().map(|&id| id.to_owned()).collect(),
        verdict,
        measures: vec![
            Measure::new("tone-level", judged.heard.level, Unit::PerMille),
            Measure::new("tone-deviation", judged.heard.deviation(), Unit::PerMille),
        ],
        evidence,
    }
}

/// The words `cargo xtask hardware` runs on a machine for the tone, a step
/// a line (`data/tone`): the controller's and the QEMU claim's one source.
pub const WORDS: &str = include_str!("../../data/tone");

/// The words of `step` in [`WORDS`], each placeholder filled from `filled`
/// -- `("uid", "1000")` fills `{uid}`; none where the file names no such
/// step.
#[must_use]
pub fn words(step: &str, filled: &[(&str, &str)]) -> Option<Vec<String>> {
    WORDS
        .lines()
        .filter(|line| !line.starts_with('#'))
        .find_map(|line| {
            let mut fields = line.split('\t');
            (fields.next()? == step).then(|| {
                fields
                    .map(|word| {
                        filled.iter().fold(word.to_owned(), |word, (name, value)| {
                            word.replace(&format!("{{{name}}}"), value)
                        })
                    })
                    .collect()
            })
        })
}

/// The file the listening of wake `wake` -- 0 before the first sleep -- is
/// handed over in to the `suspend` that holds the wake: its record, one
/// JSON line, in the program's own directory, a memory file system the
/// next boot empties ([`crate::capture::DIRECTORY`]).
#[must_use]
pub fn handed(wake: u32) -> String {
    format!("{}/tone-{wake}.json", crate::capture::DIRECTORY)
}

/// Why a held wake's listening was not taken over.
#[derive(Debug, thiserror::Error)]
pub enum Unhanded {
    /// None was handed over.
    #[error("no listening was handed over")]
    Absent(#[source] machine::Error),
    /// What was handed over is no tone's record.
    #[error("the listening handed over is no tone's record: {0:?}")]
    Unread(String),
    /// A listening handed over before could not be taken away.
    #[error("a listening handed over before was not taken away")]
    Kept(#[source] std::io::Error),
}

/// The listening of wake `wake` handed over on `machine` ([`handed`]),
/// taken away as it is read, so that no later run reads it again.
///
/// # Errors
///
/// [`Unhanded`] where none was handed over, it is no tone's record, or it
/// could not be taken away.
pub fn taken(machine: &Machine, wake: u32) -> Result<Record, Unhanded> {
    let text = machine.text(&handed(wake)).map_err(Unhanded::Absent)?;
    cleared(machine, wake)?;
    serde_json::from_str::<Record>(text.trim_end())
        .ok()
        .filter(|record| record.claim == CLAIM)
        .ok_or_else(|| Unhanded::Unread(text.trim_end().to_owned()))
}

/// Any listening of wake `wake` left on `machine` taken away: one an
/// earlier run left is no listening of this one.
///
/// # Errors
///
/// [`Unhanded::Kept`] where it is there and could not be taken away.
pub fn cleared(machine: &Machine, wake: u32) -> Result<(), Unhanded> {
    match std::fs::remove_file(machine.path(&handed(wake))) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(Unhanded::Kept(error)),
        Ok(()) | Err(_) => Ok(()),
    }
}

/// The tone's record where the asker found nothing to judge, `why`:
/// failed.
#[must_use]
pub fn unheard(why: &str) -> Record {
    Record {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.iter().map(|&id| id.to_owned()).collect(),
        verdict: Verdict::Failed,
        measures: Vec::new(),
        evidence: vec![why.to_owned()],
    }
}

/// `record`, `suspend`'s, with the tone after each wake folded in: the
/// listenings `heard` by their wake -- 0 before the first sleep -- or why
/// there was none, said whole; or, where the wakes were not held for the
/// tone (`None`), that M22.400's check was not made. `tone-played` says
/// which kind of run it is, so that no trend or comparison mixes the two.
/// Each listening's sentences go into the evidence after its wake; the
/// least level, the largest deviation and the listenings that failed into
/// the measures; and a held or recorded record fails where one failed.
#[must_use]
pub fn folded(mut record: Record, heard: Option<&[(u32, Result<Record, String>)]>) -> Record {
    let Some(heard) = heard else {
        record.measures.push(Measure::new(PLAYED, 0, Unit::Count));
        record.evidence.push(
            "M22.400's check of the tone after each wake was not made: the wakes were not held \
             for it (suspend --tone)"
                .to_owned(),
        );
        return record;
    };
    record.measures.push(Measure::new(PLAYED, 1, Unit::Count));
    let (mut levels, mut deviations, mut failed) = (Vec::new(), Vec::new(), 0_i64);
    for (wake, listening) in heard {
        let when = if *wake == 0 {
            "before the first sleep".to_owned()
        } else {
            format!("cycle {wake}")
        };
        match listening {
            Ok(tone) => {
                let measured = |name: &'static str| {
                    tone.measures
                        .iter()
                        .filter(move |measure| measure.name == name)
                        .map(|measure| measure.value)
                };
                levels.extend(measured("tone-level"));
                deviations.extend(measured("tone-deviation"));
                if tone.verdict != Verdict::Held {
                    failed += 1;
                }
                record.evidence.extend(
                    tone.evidence
                        .iter()
                        .map(|line| format!("{when}: the tone: {line}")),
                );
            }
            Err(why) => {
                failed += 1;
                record
                    .evidence
                    .push(format!("{when}: the tone was not listened to: {why}"));
            }
        }
    }
    if let Some(least) = levels.iter().min() {
        record
            .measures
            .push(Measure::new("tone-level-least", *least, Unit::PerMille));
    }
    if let Some(most) = deviations.iter().max() {
        record
            .measures
            .push(Measure::new("tone-deviation-most", *most, Unit::PerMille));
    }
    record
        .measures
        .push(Measure::new("tone-listenings-failed", failed, Unit::Count));
    if failed > 0 && matches!(record.verdict, Verdict::Held | Verdict::Recorded) {
        record.verdict = Verdict::Failed;
    }
    for requirement in REQUIREMENTS {
        if !record.requirements.iter().any(|known| known == requirement) {
            record.requirements.push(requirement.to_owned());
        }
    }
    record
}

/// The measure that says which kind of `suspend` run a record is: 1 where
/// its wakes were held for the tone and the tone listened to after each,
/// 0 where they were not and M22.400's check was not made.
pub const PLAYED: &str = "tone-played";

#[cfg(test)]
pub(crate) mod tests {
    use proptest::prelude::*;

    use super::{
        Heard, LEVEL_LEAST, Listened, PLAYED, RATE, Stream, TONE, Unhanded, Volume, cleared,
        folded, handed, heard, judged, little_endian, run, samples, state, streams, taken, unheard,
        words,
    };
    use crate::machine::Machine;
    use crate::record::{Measure, Record, Unit, Verdict};

    /// A second of the tone as the monitor of the sink `sink` carries it,
    /// `volume` what wpctl said of the sink.
    pub(crate) fn listened(sink: &str, volume: &str) -> Listened {
        Listened {
            sink: sink.to_owned(),
            volume: volume.to_owned(),
            samples: samples(TONE, 1),
        }
    }

    /// `state` written as the status of card 0's first playback stream of
    /// `machine`, as the kernel writes one: its state's line, then others.
    pub(crate) fn status(machine: &Machine, state: &str) {
        std::fs::create_dir_all(machine.path("/proc/asound/card0/pcm0p/sub0")).expect("laid out");
        let status = if state == "closed" {
            "closed\n".to_owned()
        } else {
            format!("state: {state}\nowner_pid   : 2112\n-----\nhw_ptr      : 96000\n")
        };
        machine
            .write("/proc/asound/card0/pcm0p/sub0/status", &status)
            .expect("written");
    }

    #[test]
    fn the_tone_is_heard_at_its_frequency_and_half_the_full_scale() {
        let tone = heard(&samples(TONE, 1));
        assert_eq!(tone.millihertz, 1_000_000);
        assert_eq!(tone.level, 353);
        assert!(tone.is_the_tone());
        assert_eq!(tone.deviation(), 0);
        assert_eq!(tone.hertz(), "1000.000");
        // A second of it starts and ends at a rising crossing of zero: a
        // second played again and again is one tone without a seam.
        let second = samples(TONE, 1);
        assert_eq!(second.len(), 48_000);
        assert_eq!(second.first(), Some(&0));
        assert!(second.last().is_some_and(|last| *last < 0));
    }

    #[test]
    fn silence_another_tone_or_a_whisper_is_not_the_tone() {
        let silence = vec![0; 48_000];
        assert_eq!(heard(&silence), Heard::NOTHING);
        assert_eq!(heard(&[]), Heard::NOTHING);
        assert!(!heard(&silence).is_the_tone());
        // 1200 Hz: a period of 40 samples.
        let other = heard(&samples(1_200, 1));
        assert_eq!(other.millihertz, 1_200_000);
        assert_eq!(other.deviation(), 200);
        assert!(!other.is_the_tone());
        // 1020 Hz is off by 2 %: no whole period of samples is nearer
        // than 47, which is 1021.276 Hz.
        let near = heard(&samples(1_020, 1));
        assert_eq!(near.millihertz, 1_021_276);
        assert!(!near.is_the_tone());
        // 1 % off is no longer the tone, and just under it is: 990 Hz and
        // 1010 Hz are not whole periods of the rate, so the bound is
        // held by the heard frequency itself.
        assert!(
            !Heard {
                millihertz: 1_010_000,
                level: 353
            }
            .is_the_tone()
        );
        assert!(
            Heard {
                millihertz: 1_009_999,
                level: 353
            }
            .is_the_tone()
        );
        // The tone at a twentieth of half the full scale: 17 per mille.
        let whisper: Vec<i16> = samples(TONE, 1).iter().map(|sample| sample / 20).collect();
        let quiet = heard(&whisper);
        assert_eq!(quiet.millihertz, 1_000_000);
        assert!(quiet.level <= LEVEL_LEAST, "{quiet:?}");
        assert!(!quiet.is_the_tone());
        // One crossing alone has no interval.
        assert_eq!(heard(&[-1_000, 1_000, 1_000]), Heard::NOTHING);
    }

    #[test]
    fn a_gap_in_the_tone_bends_one_interval_and_not_the_frequency() {
        let mut cut = samples(TONE, 1);
        cut[10_000..12_400].fill(0);
        let tone = heard(&cut);
        assert_eq!(tone.millihertz, 1_000_000);
        assert!(tone.is_the_tone(), "{tone:?}");
    }

    #[test]
    fn raw_samples_read_little_endian_and_half_a_sample_is_left_out() {
        assert_eq!(
            little_endian(&[0x01, 0x00, 0xff, 0x7f, 0x00, 0x80, 0x07]),
            [1, i16::MAX, i16::MIN]
        );
        assert_eq!(little_endian(&[]), Vec::<i16>::new());
    }

    #[test]
    fn a_volume_reads_as_wpctl_writes_it() {
        assert_eq!(
            Volume::of("Volume: 0.40\n"),
            Some(Volume {
                thousandths: 400,
                muted: false
            })
        );
        assert_eq!(
            Volume::of("alsa_output.pci-0000_00_1f.3.analog-stereo\nVolume: 1.50 [MUTED]\n"),
            Some(Volume {
                thousandths: 1_500,
                muted: true
            })
        );
        assert_eq!(
            Volume::of("Volume: 1"),
            Some(Volume {
                thousandths: 1_000,
                muted: false
            })
        );
        // A muted word on another line is not the volume's.
        assert_eq!(
            Volume::of("Volume: 0.40\n[MUTED]"),
            Some(Volume {
                thousandths: 400,
                muted: false
            })
        );
        assert!(Volume::of("Volume: 0.40").expect("a volume").audible());
        assert!(
            !Volume::of("Volume: 0.40 [MUTED]")
                .expect("a volume")
                .audible()
        );
        assert!(!Volume::of("Volume: 0.00").expect("a volume").audible());
        for unread in [
            "",
            "volume 0.40",
            "Volume: ",
            "Volume: .5",
            "Volume: -0.40",
            "Volume: 0.4x",
            "Volume: 99999999.00",
            "Translate ID failed",
        ] {
            assert_eq!(Volume::of(unread), None, "{unread}");
        }
    }

    #[test]
    fn a_stream_s_state_is_read_as_the_kernel_writes_it() {
        assert_eq!(
            state("state: RUNNING\nowner_pid   : 2112\n"),
            Some("RUNNING")
        );
        assert_eq!(state("closed\n"), Some("closed"));
        assert_eq!(state("state:\n"), None);
        assert_eq!(state("garbage\n"), None);
    }

    #[test]
    fn every_card_s_playback_streams_are_read_and_nothing_else() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        status(&machine, "RUNNING");
        for (directory, status) in [
            ("/proc/asound/card0/pcm3p/sub0", Some("closed\n")),
            ("/proc/asound/card0/pcm0c/sub0", Some("state: RUNNING\n")),
            ("/proc/asound/card1/pcm0p/sub0", Some("garbage\n")),
            ("/proc/asound/card1/pcm0p/sub1", None),
            ("/proc/asound/card1/pcm0p/info", None),
            ("/proc/asound/cardx/pcm0p/sub0", Some("state: RUNNING\n")),
            ("/proc/asound/card/pcm0p/sub0", Some("state: RUNNING\n")),
            (
                "/proc/asound/sofhdadsp/pcm0p/sub0",
                Some("state: SUSPENDED\n"),
            ),
        ] {
            std::fs::create_dir_all(machine.path(directory)).expect("laid out");
            if let Some(status) = status {
                machine
                    .write(&format!("{directory}/status"), status)
                    .expect("written");
            }
        }
        let found = streams(&machine);
        let said: Vec<(&str, &str)> = found
            .iter()
            .map(|stream| (stream.path.as_str(), stream.state.as_str()))
            .collect();
        assert_eq!(
            said,
            [
                ("/proc/asound/card0/pcm0p/sub0/status", "RUNNING"),
                ("/proc/asound/card0/pcm3p/sub0/status", "closed"),
                ("/proc/asound/card1/pcm0p/sub0/status", "unread"),
                ("/proc/asound/card1/pcm0p/sub1/status", "unread"),
            ]
        );
        assert_eq!(
            streams(&Machine::under(directory.path().join("none"))),
            Vec::<Stream>::new()
        );
    }

    fn running() -> Vec<Stream> {
        vec![
            Stream {
                path: "/proc/asound/card0/pcm0p/sub0/status".to_owned(),
                state: "RUNNING".to_owned(),
            },
            Stream {
                path: "/proc/asound/card0/pcm3p/sub0/status".to_owned(),
                state: "closed".to_owned(),
            },
        ]
    }

    #[test]
    fn the_tone_on_an_audible_sink_with_its_stream_running_played_on() {
        let judged = judged(&listened("speaker", "Volume: 0.40\n"), &running());
        assert_eq!(judged.faults, Vec::<String>::new());
        assert_eq!(judged.heard.level, 353);
        assert_eq!(
            judged.said,
            "the default sink speaker at volume 400 per mille carried 1000.000 Hz at 353 per \
             mille; /proc/asound/card0/pcm0p/sub0/status RUNNING, \
             /proc/asound/card0/pcm3p/sub0/status closed"
        );
    }

    /// The breakers, each a fault the QEMU claim fails a wake for: a sink
    /// muted, at volume 0 or whose volume is not read, a monitor that
    /// carries silence, another tone or a whisper, a stream left suspended,
    /// and no stream running.
    #[test]
    fn a_muted_or_silent_sink_or_a_stream_left_suspended_fails() {
        let muted = judged(&listened("speaker", "Volume: 0.40 [MUTED]"), &running());
        assert_eq!(muted.faults, ["the default sink speaker is muted"]);
        assert!(
            muted
                .said
                .contains("speaker at volume 400 per mille, muted, carried")
        );
        let none = judged(&listened("speaker", "Volume: 0.00"), &running());
        assert_eq!(none.faults, ["the default sink speaker is at volume 0"]);
        let unread = judged(&listened("speaker", "no such node"), &running());
        assert_eq!(
            unread.faults,
            ["the default sink speaker's volume is not what wpctl says of one: \"no such node\""]
        );
        assert!(unread.said.contains("speaker at an unread volume carried"));
        let silent = Listened {
            samples: vec![0; 48_000],
            ..listened("speaker", "Volume: 0.40")
        };
        assert_eq!(
            judged(&silent, &running()).faults,
            [
                "the default sink speaker's monitor does not carry the tone: 0.000 Hz at 0 per \
                 mille, where 1000 Hz to within 10 per mille above 50 per mille is the tone"
            ]
        );
        let other = Listened {
            samples: samples(1_200, 1),
            ..listened("speaker", "Volume: 0.40")
        };
        assert!(judged(&other, &running()).faults[0].contains("1200.000 Hz at 353 per mille"));
        let whisper = Listened {
            samples: samples(TONE, 1).iter().map(|sample| sample / 20).collect(),
            ..listened("speaker", "Volume: 0.40")
        };
        assert!(judged(&whisper, &running()).faults[0].contains("1000.000 Hz at 17 per mille"));
        let mut suspended = running();
        suspended[0].state = "SUSPENDED".to_owned();
        assert_eq!(
            judged(&listened("speaker", "Volume: 0.40"), &suspended).faults,
            [
                "/proc/asound/card0/pcm0p/sub0/status is left SUSPENDED",
                "no card's playback stream runs while the tone plays: \
                 /proc/asound/card0/pcm0p/sub0/status SUSPENDED, \
                 /proc/asound/card0/pcm3p/sub0/status closed"
            ]
        );
        let alone = judged(&listened("speaker", "Volume: 0.40"), &[]);
        assert_eq!(
            alone.faults,
            [
                "no card's playback stream runs while the tone plays: the machine has no \
                 playback stream"
            ]
        );
        assert!(alone.said.ends_with("; the machine has no playback stream"));
    }

    #[test]
    fn the_record_holds_where_the_tone_played_on_and_fails_with_each_fault() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        status(&machine, "RUNNING");
        let played = run(&machine, &listened("speaker", "Volume: 0.40"));
        assert_eq!(played.claim, "tone");
        assert_eq!(played.requirements, ["M22.400", "D-20261224-0540", "0263"]);
        assert_eq!(played.verdict, Verdict::Held, "{played:?}");
        assert_eq!(
            played
                .measures
                .iter()
                .map(|measure| (measure.name.as_str(), measure.value))
                .collect::<Vec<_>>(),
            [("tone-level", 353), ("tone-deviation", 0)]
        );
        assert_eq!(played.evidence.len(), 1);
        status(&machine, "SUSPENDED");
        let left = run(&machine, &listened("speaker", "Volume: 0.40 [MUTED]"));
        assert_eq!(left.verdict, Verdict::Failed);
        assert_eq!(
            left.evidence[1..],
            [
                "the default sink speaker is muted",
                "/proc/asound/card0/pcm0p/sub0/status is left SUSPENDED",
                "no card's playback stream runs while the tone plays: \
                 /proc/asound/card0/pcm0p/sub0/status SUSPENDED"
            ]
        );
    }

    /// The controller's and the QEMU claim's words come from one file, a
    /// step a line, each placeholder filled.
    #[test]
    fn every_step_s_words_are_read_from_the_one_file_and_filled() {
        for step in [
            "person",
            "player",
            "playing",
            "silenced",
            "forgotten",
            "inspect",
            "record",
            "volume",
        ] {
            let filled = words(step, &[("uid", "1000"), ("seconds", "60"), ("sink", "s")])
                .unwrap_or_else(|| panic!("{step} is in data/tone"));
            assert!(!filled.is_empty(), "{step}");
            assert!(
                filled.iter().all(|word| ["{uid}", "{seconds}", "{sink}"]
                    .iter()
                    .all(|placeholder| !word.contains(placeholder))),
                "{step}: {filled:?}"
            );
        }
        let player = words("player", &[("uid", "1000"), ("seconds", "60")]).expect("the player");
        assert_eq!(player[0], "systemd-run");
        assert!(player.contains(&"--uid=1000".to_owned()), "{player:?}");
        assert!(
            player.contains(&"--property=RuntimeMaxSec=60".to_owned()),
            "{player:?}"
        );
        assert!(
            player.contains(&"--frequency=1000".to_owned()),
            "{player:?}"
        );
        assert!(player.contains(&"--rate=48000".to_owned()), "{player:?}");
        let record = words("record", &[("sink", "speaker")]).expect("the recording");
        assert!(record.contains(&"speaker".to_owned()), "{record:?}");
        assert!(record.contains(&"48000".to_owned()), "{record:?}");
        assert_eq!(words("sleep", &[]), None);
        assert_eq!(words("# the words", &[]), None);
    }

    /// A held wake's listening is taken over once, taken away as it is
    /// read; what is not there, no tone's record, or cannot be taken away
    /// is said.
    #[test]
    fn a_handed_listening_is_taken_once_and_anything_else_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let path = machine.path(&handed(2));
        assert!(path.ends_with("run/atomos-hardware-harness/tone-2.json"));
        assert!(matches!(taken(&machine, 2), Err(Unhanded::Absent(_))));
        assert!(cleared(&machine, 2).is_ok());
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("laid out");
        status(&machine, "RUNNING");
        let played = run(&machine, &listened("speaker", "Volume: 0.40"));
        std::fs::write(&path, format!("{}\n", played.line())).expect("written");
        assert_eq!(taken(&machine, 2).ok(), Some(played));
        assert!(!path.exists());
        assert!(matches!(taken(&machine, 2), Err(Unhanded::Absent(_))));
        let suspend = Record {
            claim: "suspend".to_owned(),
            ..unheard("x")
        };
        std::fs::write(&path, suspend.line()).expect("written");
        let read = taken(&machine, 2);
        assert!(
            matches!(&read, Err(Unhanded::Unread(text)) if *text == suspend.line()),
            "{read:?}"
        );
        assert!(!path.exists());
        // A directory where the file goes cannot be taken away.
        std::fs::create_dir(&path).expect("laid out");
        assert!(matches!(cleared(&machine, 2), Err(Unhanded::Kept(_))));
        assert_eq!(
            Unhanded::Unread("x".to_owned()).to_string(),
            "the listening handed over is no tone's record: \"x\""
        );
    }

    #[test]
    fn nothing_heard_fails_with_the_asker_s_why() {
        let record = unheard("the session has no default sink");
        assert_eq!(record.claim, "tone");
        assert_eq!(record.verdict, Verdict::Failed);
        assert_eq!(record.requirements, ["M22.400", "D-20261224-0540", "0263"]);
        assert_eq!(record.measures, []);
        assert_eq!(record.evidence, ["the session has no default sink"]);
    }

    fn suspended(verdict: Verdict) -> Record {
        Record {
            claim: "suspend".to_owned(),
            requirements: vec!["M22.33".to_owned()],
            verdict,
            measures: vec![Measure::new("resume-max", 900, Unit::Milliseconds)],
            evidence: vec!["2 cycles".to_owned()],
        }
    }

    /// A run without the tone says the check was not made and is told
    /// apart by `tone-played`; one with it folds each wake's listening in,
    /// and fails where one failed.
    #[test]
    fn each_wake_s_listening_is_folded_in_and_a_run_without_says_it_was_not_made() {
        let alone = folded(suspended(Verdict::Held), None);
        assert_eq!(alone.verdict, Verdict::Held);
        assert_eq!(alone.requirements, ["M22.33"]);
        assert_eq!(
            alone.measures.last().map(|m| (m.name.as_str(), m.value)),
            Some((PLAYED, 0))
        );
        assert_eq!(
            alone.evidence.last().map(String::as_str),
            Some(
                "M22.400's check of the tone after each wake was not made: the wakes were not \
                 held for it (suspend --tone)"
            )
        );
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        status(&machine, "RUNNING");
        let played = run(&machine, &listened("speaker", "Volume: 0.40"));
        let heard = [
            (0, Ok(played.clone())),
            (1, Ok(played.clone())),
            (2, Ok(played)),
        ];
        let held = folded(suspended(Verdict::Held), Some(&heard));
        assert_eq!(held.verdict, Verdict::Held, "{held:?}");
        assert_eq!(
            held.requirements,
            ["M22.33", "M22.400", "D-20261224-0540", "0263"]
        );
        assert_eq!(
            held.measures
                .iter()
                .map(|m| (m.name.as_str(), m.value))
                .collect::<Vec<_>>(),
            [
                ("resume-max", 900),
                (PLAYED, 1),
                ("tone-level-least", 353),
                ("tone-deviation-most", 0),
                ("tone-listenings-failed", 0)
            ]
        );
        assert!(held.evidence[1].starts_with("before the first sleep: the tone: "));
        assert!(held.evidence[3].starts_with("cycle 2: the tone: "));
        let missed = [
            (0, Ok(unheard("no sink"))),
            (1, Err("the wake was not held for it".to_owned())),
        ];
        let failed = folded(suspended(Verdict::Recorded), Some(&missed));
        assert_eq!(failed.verdict, Verdict::Failed);
        assert_eq!(
            failed.evidence[1..],
            [
                "before the first sleep: the tone: no sink",
                "cycle 1: the tone was not listened to: the wake was not held for it"
            ]
        );
        assert_eq!(
            failed.measures.last().map(|m| (m.name.as_str(), m.value)),
            Some(("tone-listenings-failed", 2))
        );
        // A run that failed by its sleeps stays failed by them.
        assert_eq!(
            folded(suspended(Verdict::Unmet), Some(&missed)).verdict,
            Verdict::Unmet
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Any whole frequency the rate holds a whole number of samples of
        /// a period for is heard as itself, and the tone alone is the tone.
        #[test]
        fn a_tone_of_whole_periods_is_heard_at_its_frequency(
            period in proptest::sample::select(vec![24_u32, 30, 32, 40, 48, 50, 60, 64, 80, 96])
        ) {
            let frequency = RATE / period;
            let tone = heard(&samples(frequency, 1));
            prop_assert_eq!(tone.millihertz, i64::from(frequency) * 1_000);
            prop_assert_eq!(tone.is_the_tone(), frequency == TONE);
        }

        /// Whatever the monitor carried, a level is never negative and a
        /// heard frequency is within what the rate can carry.
        #[test]
        fn anything_heard_is_within_the_rate(
            samples in proptest::collection::vec(any::<i16>(), 0..4_000)
        ) {
            let heard = heard(&samples);
            prop_assert!((0..=1_000).contains(&heard.level), "{heard:?}");
            prop_assert!(
                (0..=i64::from(RATE) * 1_000).contains(&heard.millihertz),
                "{heard:?}"
            );
        }

        /// Any volume wpctl writes reads back, muted or not.
        #[test]
        fn a_volume_written_as_wpctl_writes_it_reads_back(
            hundredths in 0_u32..1_000, muted: bool
        ) {
            let said = format!(
                "Volume: {}.{:02}{}",
                hundredths / 100,
                hundredths % 100,
                if muted { " [MUTED]" } else { "" }
            );
            prop_assert_eq!(
                Volume::of(&said),
                Some(Volume { thousandths: hundredths * 10, muted })
            );
        }
    }
}

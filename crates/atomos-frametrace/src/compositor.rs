// SPDX-License-Identifier: Apache-2.0

//! The compositor's own frame records (desktop-quality FL-15), and the
//! kernel's trace they are held to ([`compared`]).
//!
//! The compositor keeps a record of each frame its frame clock dispatched
//! -- in a ring of the last 4,096 frames on its debug Varlink interface,
//! which roadmap M22.6 builds -- and the harness saves what the ring holds
//! after a run, one JSON object a line, the object as Varlink carries it.
//! Until that ring is built, the compositor says the same objects in its
//! journal at debug priority, switched on at run time (decision 0256,
//! amended 2026-12-25), and a run reads them from there.
//! Its fields are the frame clock's own (`atomos-compositor`'s
//! `frame_clock::Target` and `frame_clock::Presentation`), all times in
//! microseconds of `CLOCK_MONOTONIC`, the trace's clock:
//!
//! | Field | What it is |
//! | --- | --- |
//! | `output` | the CRTC's index, as DRM's events name it |
//! | `frame` | the frame clock's count (`Target::count`) |
//! | `target_sequence` | the blank it aimed at, or `null` |
//! | `target_us` | the presentation it aimed at (`Target::presentation_time_us`), or `null` |
//! | `deadline_us` | by when it had to be submitted (`Target::deadline_us`), or `null` |
//! | `dispatch_us` | when it was dispatched |
//! | `lateness_us` | how far after the clock's ready time that was |
//! | `cpu_us` | how long drawing it took on the processor |
//! | `gpu_us` | how long on the GPU, where a timer query said, or `null` |
//! | `submit_us` | when its commit was submitted, or `null` where nothing changed and nothing was committed |
//! | `drawn_us` | when the GPU finished drawing it, as its buffer's fences said once it was shown; `null` where they said nothing or a time before its drawing began (a processor-drawn buffer's stub fence) |
//! | `presented` | the page flip's report, or `null` where it was not shown |
//! | `missed` | whether it was shown later than the blank it aimed at, or `null` where it was not shown |
//! | `planes` | the KMS planes it was shown on, by object id, or `null` |
//! | `rejected` | why each element was refused a plane of its own and composited, or `null` |
//! | `profile` | how a frame drawn was drawn, or `null` where it was not |
//!
//! and `presented` holds `sequence`, the blank it latched at as the flip's
//! event said it, `time_us`, the blank's time (`Presentation::time_us`),
//! `vsync` and `zero_copy` as the presentation reported them -- the fields
//! desktop-quality FL-15 decides for a frame's statistics; and `profile`
//! holds `cpu`, the processor its commit was made on, `run_us`, how long
//! the compositor's thread ran from its dispatch to its commit -- the rest
//! of `cpu_us` it waited --, `render_us`, how much of `cpu_us` its drawing
//! and commit took, and `cpu_khz` and `gpu_mhz`, the processor's and the
//! GPU's clocks as it was committed, each `null` where nothing said it
//! (decision 0225, amended 2026-12-25). A field
//! another than these is refused, as one missing is -- a `null` is written
//! out, never left out: the compositor writes
//! its records by its own copy of this definition, held to this crate's
//! fixtures (a program's library is no other program's dependency,
//! CONTRIBUTING §5d rule 4).
//!
//! The kernel's trace is the judge, the records explain it. They agree
//! where every record shown is of the output that flipped and names a flip
//! at its sequence that latched a new frame, at the blank's time to the
//! microsecond the event gives, and every new frame of the output between
//! the first and last record shown has its record.

use serde::{Deserialize, Serialize};

use crate::frames::{Output, is_before, within};

/// One frame's record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    /// The CRTC's index.
    pub output: u32,
    /// The frame clock's count.
    pub frame: u64,
    /// The blank it aimed at.
    #[serde(deserialize_with = "Option::deserialize")]
    pub target_sequence: Option<u32>,
    /// The presentation aimed at, in microseconds.
    #[serde(deserialize_with = "Option::deserialize")]
    pub target_us: Option<i64>,
    /// By when it had to be submitted, in microseconds.
    #[serde(deserialize_with = "Option::deserialize")]
    pub deadline_us: Option<i64>,
    /// When it was dispatched, in microseconds.
    pub dispatch_us: i64,
    /// How far after the clock's ready time it was dispatched, in
    /// microseconds.
    pub lateness_us: i64,
    /// Its drawing on the processor, in microseconds.
    pub cpu_us: i64,
    /// Its drawing on the GPU, in microseconds, where it was measured.
    #[serde(deserialize_with = "Option::deserialize")]
    pub gpu_us: Option<i64>,
    /// When its commit was submitted, in microseconds; none where nothing
    /// was committed.
    #[serde(deserialize_with = "Option::deserialize")]
    pub submit_us: Option<i64>,
    /// When the GPU finished drawing it, in microseconds, as its buffer's
    /// fences said; none where they said nothing, or a time before its
    /// drawing began, which is no GPU's end of it (a buffer the processor
    /// drew has the kernel's stub fence, signalled once at boot).
    #[serde(deserialize_with = "Option::deserialize")]
    pub drawn_us: Option<i64>,
    /// What its page flip reported; none where it was not shown.
    #[serde(deserialize_with = "Option::deserialize")]
    pub presented: Option<Presented>,
    /// Whether it was shown later than the blank it aimed at; none where
    /// it was not shown.
    #[serde(deserialize_with = "Option::deserialize")]
    pub missed: Option<bool>,
    /// The KMS planes it was shown on, by object id.
    #[serde(deserialize_with = "Option::deserialize")]
    pub planes: Option<Vec<u32>>,
    /// Why each element refused a plane of its own was composited.
    #[serde(deserialize_with = "Option::deserialize")]
    pub rejected: Option<Vec<String>>,
    /// How it was drawn, where it was.
    #[serde(deserialize_with = "Option::deserialize")]
    pub profile: Option<Profile>,
}

/// How a frame drawn was drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// The processor its commit was made on.
    #[serde(deserialize_with = "Option::deserialize")]
    pub cpu: Option<u32>,
    /// How long the compositor's thread ran from its dispatch to its
    /// commit, in microseconds.
    #[serde(deserialize_with = "Option::deserialize")]
    pub run_us: Option<i64>,
    /// How long its drawing and commit took, in microseconds.
    pub render_us: i64,
    /// The processor's clock as it was committed, in kHz.
    #[serde(deserialize_with = "Option::deserialize")]
    pub cpu_khz: Option<u32>,
    /// The GPU's clock as it was committed, in MHz.
    #[serde(deserialize_with = "Option::deserialize")]
    pub gpu_mhz: Option<u32>,
}

/// A page flip's report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Presented {
    /// The blank it latched at.
    pub sequence: u32,
    /// The blank's time, in microseconds.
    pub time_us: i64,
    /// Whether it was synchronised to the blank.
    pub vsync: bool,
    /// Whether a client's buffer was scanned out directly.
    pub zero_copy: bool,
}

/// Why the records do not read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A line is no record.
    #[error("line {line} of the frame records is no record")]
    Malformed {
        /// The line, counting from one.
        line: usize,
        /// What is wrong with it.
        #[source]
        source: serde_json::Error,
    },
}

/// Where the records and the kernel disagree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Disagreement {
    /// A record says a frame was shown at a blank no flip of its output
    /// latched at.
    #[error("frame {frame} says it was shown at blank {sequence}, where nothing flipped")]
    NotFlipped {
        /// The frame clock's count.
        frame: u64,
        /// The blank it names.
        sequence: u32,
    },
    /// The flip it names latched no new frame.
    #[error("frame {frame} says it was shown at blank {sequence}, whose flip latched no new frame")]
    NotNew {
        /// The frame clock's count.
        frame: u64,
        /// The blank it names.
        sequence: u32,
    },
    /// The time it gives is not the blank's.
    #[error(
        "frame {frame} says blank {sequence} was at {said_us} us, and the kernel stamped it {kernel_us} us"
    )]
    Time {
        /// The frame clock's count.
        frame: u64,
        /// The blank.
        sequence: u32,
        /// The record's time.
        said_us: i64,
        /// The blank's own, to the microsecond.
        kernel_us: i64,
    },
    /// A record says a frame was shown on another output than the one
    /// that flipped.
    #[error("frame {frame} says it was shown on output {output}, where nothing flipped")]
    Elsewhere {
        /// The frame clock's count.
        frame: u64,
        /// The output it names.
        output: u32,
    },
    /// The record says the frame missed its target, or did not, and the
    /// blank it was shown at says otherwise.
    #[error(
        "frame {frame} aimed at blank {target}, was shown at blank {sequence} and says it missed: {said}"
    )]
    Missed {
        /// The frame clock's count.
        frame: u64,
        /// The blank it aimed at.
        target: u32,
        /// The blank it was shown at.
        sequence: u32,
        /// What it says.
        said: bool,
    },
    /// A new frame between the first and last record shown has no record.
    #[error("the new frame at blank {sequence} has no record")]
    Unrecorded {
        /// Its blank.
        sequence: u32,
    },
}

/// Read the records, one JSON object a line; empty lines are none, and so
/// is a line that is no JSON object at all: the compositor's diagnosis of
/// clients' ends and of each frame, which its debug detail says at the
/// same priority beside the records (`atomos_compositor::session`'s
/// `set_debug_detail`). A line that opens an object is a record, read
/// whole.
///
/// # Errors
///
/// [`Error::Malformed`] for a line that opens an object and is no record.
pub fn read(text: &str) -> Result<Vec<Record>, Error> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| line.trim_start().starts_with('{'))
        .map(|(index, line)| {
            serde_json::from_str(line).map_err(|source| Error::Malformed {
                line: index + 1,
                source,
            })
        })
        .collect()
}

impl Record {
    /// The record as its line, without the line's end.
    #[must_use]
    pub fn json(&self) -> String {
        // A record of integers, booleans and nulls always writes.
        serde_json::to_string(self).unwrap_or_default()
    }
}

/// Where the records disagree with `output`'s frames.
#[must_use]
pub fn compared(output: &Output, records: &[Record]) -> Vec<Disagreement> {
    let mut disagreements: Vec<Disagreement> = records
        .iter()
        .filter(|record| record.presented.is_some() && Some(record.output) != output.crtc)
        .map(|record| Disagreement::Elsewhere {
            frame: record.frame,
            output: record.output,
        })
        .collect();
    let shown: Vec<(&Record, Presented)> = records
        .iter()
        .filter(|record| Some(record.output) == output.crtc)
        .filter_map(|record| Some((record, record.presented?)))
        .collect();
    for (record, presented) in &shown {
        let frame = &record.frame;
        let sequence = presented.sequence;
        match output.flips.iter().find(|flip| flip.sequence == sequence) {
            None => disagreements.push(Disagreement::NotFlipped {
                frame: *frame,
                sequence,
            }),
            Some(flip) if !flip.new_frame => disagreements.push(Disagreement::NotNew {
                frame: *frame,
                sequence,
            }),
            Some(_) => {}
        }
        if let Some(vblank) = output.vblank(sequence) {
            let kernel_us = vblank.time_ns.div_euclid(1000);
            if presented.time_us.abs_diff(kernel_us) > 1 {
                disagreements.push(Disagreement::Time {
                    frame: *frame,
                    sequence,
                    said_us: presented.time_us,
                    kernel_us,
                });
            }
        }
        if let (Some(target), Some(said)) = (record.target_sequence, record.missed)
            && said != is_before(target, sequence)
        {
            disagreements.push(Disagreement::Missed {
                frame: *frame,
                target,
                sequence,
                said,
            });
        }
    }
    let sequences = shown.iter().map(|(_, presented)| presented.sequence);
    let first = sequences
        .clone()
        .reduce(|a, b| if is_before(b, a) { b } else { a });
    let last = sequences.reduce(|a, b| if is_before(a, b) { b } else { a });
    if let (Some(first), Some(last)) = (first, last) {
        for flip in output.new_frames() {
            let recorded = shown
                .iter()
                .any(|(_, presented)| presented.sequence == flip.sequence);
            if within(flip.sequence, first, last) && !recorded {
                disagreements.push(Disagreement::Unrecorded {
                    sequence: flip.sequence,
                });
            }
        }
    }
    disagreements
}

// SPDX-License-Identifier: Apache-2.0

//! The compositor's own frame records held to the kernel's trace
//! ([`compared`]). The records are `atomos-compositor-interface`'s
//! ([`frame_record`](atomos_compositor_interface::frame_record)), one
//! definition, which the compositor will write (roadmap M22.6) and this
//! harness reads (CONTRIBUTING §5d rule 4).
//!
//! The kernel's trace is the judge, the records explain it. They agree
//! where every record shown is of the output that flipped and names a flip
//! at its sequence that latched a new frame, at the blank's time to the
//! microsecond the event gives, and every new frame of the output between
//! the first and last record shown has its record.

use atomos_compositor_interface::frame_record::{Presented, Record};

use crate::frames::{Output, is_before, within};

atomos_error::error! {
    /// Where the records and the kernel disagree.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

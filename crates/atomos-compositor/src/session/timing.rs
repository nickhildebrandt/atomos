// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! What a head's frames are timed by: the drawing a flip says of its frame
//! ([`drawn`]), and the line said at a head's first frame shown
//! ([`timing_said`]).

use std::io;

use atomos_journal::message::compositor::{
    COMPOSITOR_FRAMES_TIMED_BY_COMMITS, COMPOSITOR_FRAMES_TIMED_BY_FENCES,
};
use atomos_journal::{Priority, Said};

use super::{Drawing, Flip, Waiting};
use crate::statistics::Statistics;

/// What the drawing of the frame `waiting`, shown by `flip`, says for
/// the frame clock and the statistics: where its buffer's fences said
/// when it ended, by the flip, that time is the update's ready time -- the
/// clock takes the later of it and the commit's, as Mutter's takes the
/// later of `kms_ready_time_us` and the flip's -- and counted, by its
/// commit or after it; what of the drawing is a fault to say, where one is.
pub(super) fn drawn(
    waiting: &mut Waiting,
    flip: Flip,
    statistics: &mut Statistics,
) -> Option<String> {
    match flip.drawing {
        Drawing::Unknown => None,
        Drawing::Finished(at_us) if at_us <= flip.time_us => {
            statistics.record_fenced(at_us <= waiting.ready_us);
            waiting.ready_us = at_us;
            None
        }
        // Finished after it was shown, or not yet: the display did not
        // wait, and the time is no update's.
        Drawing::Finished(_) | Drawing::Unfinished => Some(String::from(
            "was shown before the GPU finished drawing it: the display did not wait for \
             its buffer's fences",
        )),
        Drawing::Failed(error) => Some(format!(
            "was shown though the GPU failed to draw it ({}): its driver reset the GPU or \
             cancelled the work",
            io::Error::from(error)
        )),
    }
}

/// The line said of the head `name` at its first frame shown: what its
/// frames are timed by, as its first flip's `drawing` says -- the fences
/// of their buffers, or, where those cannot be read, their commits alone,
/// which leaves a GPU's drawing out of the frame clock's estimate, a
/// fallback said rather than kept silent.
pub(super) fn timing_said(name: &str, drawing: Drawing) -> Said {
    if drawing == Drawing::Unknown {
        (
            Priority::Warning,
            &COMPOSITOR_FRAMES_TIMED_BY_COMMITS,
            format!(
                "the frames of {name} are timed by their commits alone: their buffers' \
                 fences cannot be read, so the time a GPU takes to draw them is not counted"
            ),
        )
    } else {
        (
            Priority::Notice,
            &COMPOSITOR_FRAMES_TIMED_BY_FENCES,
            format!("the frames of {name} are timed by the fences of their buffers"),
        )
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! A recording's way to its encoder watched for bringing it no frame: the
//! bound of frames it may be offered first, a second of them, and the
//! frames that entered its branch and reached its encoder, which the
//! journal says as the video ends.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use atomos_camera_model::mode::Rate;
use atomos_journal::message::camera::Counted;
use gstreamer::prelude::*;

use super::{Error, OFFERED, UNTAKEN};

/// The frames a camera of `rate` offers a recording's branch in a second,
/// one at least: as many as the way to its encoder may be handed and bring
/// none of to it before the video is given up
/// ([`Happened::Untaken`](super::Happened::Untaken)).
///
/// What is judged is a frame handed on to the encoder's sink -- taken, or
/// withheld there until the sound begins --, never one coming out of it:
/// an encoder that needs several frames before its first output, for its
/// look-ahead or its reordered frames, was handed each as it came, and one
/// that starts slowly on its first frame was handed that frame as it
/// starts. What is offered is a frame the branch's queue let through to
/// the conversion before the encoder: one the queue dropped, the encoder
/// still busy with an earlier, was offered nothing. A second of frames is
/// the bound because nothing but that conversion stands between the two,
/// and a conversion that passes no frame in a second passes none: the
/// laptop's post-processor of 2026-12-30 took 598 frames in twenty seconds
/// and gave none, and the video was lost to the person (cameraclaims).
#[must_use]
pub(super) fn untaken_bound(rate: Rate) -> u64 {
    u64::from(rate.numerator)
        .div_ceil(u64::from(rate.denominator).max(1))
        .max(1)
}

/// Watches the recording's branch `bin` for a way to its encoder that
/// brings it no frame: the frames that enter it at `entry`, those handed
/// on to the sink of its encoder, the element of the factory `encoder`,
/// and, as the `bound`th
/// frame leaves the queue behind `entry` with none handed on yet, an
/// [`UNTAKEN`] message posted from the branch. Both are read on the pads
/// before the ones they are judged at, so that no probe there -- the
/// queue's dropping, the encoder's withholding ([`taken`](super::taken)) -- hides a
/// frame from them (`untaken_bound`).
///
/// # Errors
///
/// [`Error::Malformed`] where the branch holds no such encoder linked, or
/// `entry` leads to no queue linked.
pub(super) fn untaken_watched(
    bin: &gstreamer::Bin,
    entry: &gstreamer::GhostPad,
    encoder: &str,
    bound: u64,
) -> Result<Arc<Counts>, Error> {
    let handing = bin
        .iterate_recurse()
        .into_iter()
        .filter_map(Result::ok)
        .find(|element| {
            element
                .factory()
                .is_some_and(|factory| factory.name() == encoder)
        })
        .and_then(|element| element.static_pad("sink"))
        .and_then(|pad| pad.peer())
        .ok_or(Error::Malformed("recording's encoder"))?;
    let offering = entry
        .target()
        .and_then(|pad| pad.parent_element())
        .and_then(|queue| queue.static_pad("src"))
        .and_then(|pad| pad.peer())
        .ok_or(Error::Malformed("recording's queue"))?;
    let counts = Arc::new(Counts::default());
    let entering = Arc::clone(&counts);
    entry.add_probe(gstreamer::PadProbeType::BUFFER, move |_, _| {
        entering.entered.fetch_add(1, Ordering::SeqCst);
        gstreamer::PadProbeReturn::Ok
    });
    let seen = Arc::clone(&counts);
    handing.add_probe(gstreamer::PadProbeType::BUFFER, move |_, _| {
        seen.handed.fetch_add(1, Ordering::SeqCst);
        gstreamer::PadProbeReturn::Ok
    });
    let (offered, waited) = (AtomicU64::new(0), Arc::clone(&counts));
    let branch = bin.downgrade();
    offering.add_probe(gstreamer::PadProbeType::BUFFER, move |_, _| {
        let count = offered.fetch_add(1, Ordering::SeqCst) + 1;
        if count == bound
            && waited.handed.load(Ordering::SeqCst) == 0
            && let Some(branch) = branch.upgrade()
        {
            let untaken = gstreamer::Structure::builder(UNTAKEN)
                .field(OFFERED, count)
                .build();
            let _ = branch.post_message(
                gstreamer::message::Application::builder(untaken)
                    .src(&branch)
                    .build(),
            );
        }
        gstreamer::PadProbeReturn::Ok
    });
    Ok(counts)
}

/// The frames of a recording ([`untaken_watched`]): those that entered its
/// branch from the tee, and those handed on to its encoder's sink.
#[derive(Debug, Default)]
pub(super) struct Counts {
    /// The frames that entered the branch.
    pub(super) entered: AtomicU64,
    /// The frames handed on to the encoder's sink, taken or withheld
    /// there until the sound begins.
    pub(super) handed: AtomicU64,
}

impl Counts {
    /// The counts as the journal says them as the video ends
    /// ([`CAMERA_FRAMES_COUNTED`]): a frame that entered and was not
    /// handed on was dropped on its way.
    ///
    /// [`CAMERA_FRAMES_COUNTED`]: atomos_journal::message::camera::CAMERA_FRAMES_COUNTED
    pub(super) fn counted(&self) -> Counted {
        Counted::Recorded {
            sent: self.entered.load(Ordering::SeqCst),
            taken: self.handed.load(Ordering::SeqCst),
        }
    }
}

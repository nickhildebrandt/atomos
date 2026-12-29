// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! What the session does with a frame its screen showed from a client's
//! buffer as it is ([`crate::kms::scanout`]): the surface's presentation
//! feedback told no copy was made (`zero_copy`) apart from the rest, and a
//! frame held for its blank whose flip the device refused drawn again,
//! composited.

use atomos_wayland::output::Output;
use atomos_wayland::presentation::{self, Presented};
use atomos_wayland_protocols::presentation_time::server::wp_presentation_feedback::{
    Kind, WpPresentationFeedback,
};

use super::{Drew, Screen, Session, Waiting, callback_time};

/// The presentation feedback a frame answers: the surfaces' it
/// composited, and the one's it showed from its client's buffer as it is
/// (`zero_copy`, [`Screen::scanned_out`]).
#[derive(Debug, Default)]
pub(super) struct Feedback {
    pub(super) copied: Vec<WpPresentationFeedback>,
    pub(super) zero_copy: Vec<WpPresentationFeedback>,
    /// Whether the frame showed a client's buffer as it is, scanned out:
    /// its head's frame clock is told so (`Presentation::zero_copy`).
    pub(super) scanned_out: bool,
}

impl Feedback {
    /// The frame was shown on `output` as `presented` says: each feedback
    /// told so, the surface's whose buffer the display showed as it is
    /// with no copy made (`ZERO_COPY`).
    pub(super) fn presented(self, output: Option<&Output>, presented: &Presented) {
        presentation::presented(self.copied, output, presented);
        let zero_copy = Presented {
            flags: presented.flags | Kind::ZERO_COPY,
            ..*presented
        };
        presentation::presented(self.zero_copy, output, &zero_copy);
    }

    /// Nothing of the frame was shown: each feedback is told so.
    pub(super) fn discarded(self) {
        presentation::discarded(self.copied);
        presentation::discarded(self.zero_copy);
    }
}

impl<S: Screen> Session<S> {
    /// The presentation feedback the frame of the head at `index` answers,
    /// taken: the primary head's, which paces the clients, that of the
    /// surface it shows from its client's buffer as it is apart
    /// ([`Screen::scanned_out`]); the others answer none.
    pub(super) fn feedback_of(&mut self, index: usize) -> Feedback {
        if index == 0 {
            let scanned = self.screen.scanned_out(index);
            let (copied, zero_copy) = self.desktop.take_feedback(scanned.as_ref());
            Feedback {
                copied,
                zero_copy,
                scanned_out: false,
            }
        } else {
            Feedback::default()
        }
    }

    /// The frame the head at `index` held for its blank showed a client's
    /// buffer as it is, and the device refused its flip at `now_us`
    /// ([`Error::ScanoutRefused`]): taken out of the frames on their way,
    /// its feedback told it was never shown and its callbacks answered, as
    /// a frame of a head gone is, and the head drawn again at once,
    /// composited -- the screen no longer asks that buffer (roadmap M22.70).
    pub(super) fn scanout_refused(&mut self, index: usize, now_us: i64) {
        let waiting = &mut self.heads[index].waiting;
        let held = waiting
            .iter()
            .rposition(|waiting| waiting.drew != Drew::Nothing && waiting.at_us.is_none())
            .and_then(|position| waiting.remove(position));
        self.never_shown(held, now_us);
        self.heads[index].clock.notify_discarded(now_us);
        self.want_drawn(index, now_us);
    }

    /// The frames `waiting` drew, never to be shown -- their head gone, or
    /// the client's buffer one shows refused by the device --: each
    /// reported as never presented, its first frame's question answered,
    /// its callbacks answered and its feedback told it was discarded.
    pub(super) fn never_shown(&mut self, waiting: impl IntoIterator<Item = Waiting>, now_us: i64) {
        for mut waiting in waiting {
            waiting.drew.unreported(&mut self.frames);
            self.first_shown_presented(&waiting.first_shown, now_us);
            let time = callback_time(now_us);
            for callback in waiting.callbacks {
                callback.done(time);
            }
            waiting.feedback.discarded();
        }
    }
}

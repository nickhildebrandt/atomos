// SPDX-License-Identifier: GPL-3.0-or-later

//! A session's screen casts (roadmap M22.81, decision 0219): the pictures
//! of each cast drawn as what it shows changes, at most one a refresh of
//! the primary output, each read back as a capture's is -- the
//! compositor's thread never waits for the GPU -- and put in the cast's
//! mailbox, the newest alone ([`crate::capture::Mailbox`]).
//!
//! **Damage alone.** Each cast compares what it would draw with what its
//! last picture drew, by a scene of its own ([`Scene::prepare`]), as an
//! output's frames are compared: a picture is drawn only where something
//! changed, so that a still window streams nothing. A cast waits for a
//! change only once the desktop says one came
//! ([`crate::desktop::Desktop::is_damaged`],
//! [`crate::desktop::Desktop::wants_frame`]).
//!
//! **Only while it streams.** A cast draws nothing until a consumer
//! streams it -- linked to its node, the graph running it -- and nothing
//! while its stream is paused ([`Session::stream_cast`]): as it starts to
//! stream, its next picture is drawn whole, whatever changed, so that the
//! first consumer linked gets a picture.
//!
//! **Never held.** A cast's next picture is drawn only once its last was
//! read back; a taker slower than the pictures finds the newest in its
//! mailbox, the older dropped. Nothing of a cast waits for its taker.
//!
//! **Its frames answer callbacks in the dark.** What a cast shows is seen
//! ([`crate::desktop::cast`]); while every monitor is dark, no frame of the
//! screen answers the callbacks of what it shows, and the cast's clock
//! does, at the primary output's refresh.

use std::collections::BTreeMap;
use std::sync::Arc;

use atomos_display_scale::Scale;
use atomos_event_loop::Ping;
use atomos_graphics::{Colour, Size, Ticket};
use atomos_journal::message::compositor::COMPOSITOR_CAST_PICTURE_LOST;
use atomos_journal::{Priority, Said};
use atomos_wayland::geometry::{Logical, Point};

use super::{Screen, Session, screen_space};
use crate::capture::{self, Mailbox, Picture, Shown};
use crate::desktop::cast::{Cast, CastId, Ended};
use crate::paint::{self, View};
use crate::scene::Scene;
use crate::time::callback_time;

/// A cast's pictures: their size, fixed at its start, the scene they are
/// compared by, and where they go.
#[derive(Debug)]
pub(super) struct Streamed {
    /// Whether the pointer is drawn into them.
    cursor: bool,
    /// Their size in pixels.
    size: Size,
    /// What the last one drew: the first is drawn whole.
    scene: Scene,
    /// The read back of the last one, while it is on its way.
    reading: Option<Ticket>,
    /// Whether something may have changed since the last one.
    stale: bool,
    /// Whether a consumer streams them: none is drawn while none does.
    streaming: bool,
    /// How many times the session had locked when it started
    /// ([`crate::desktop::Desktop::locks`]): it hands on nothing once the
    /// count is another.
    locks: u64,
    /// When the next may be drawn, in microseconds.
    next_us: i64,
    /// Where they go, where they go anywhere.
    mailbox: Option<Arc<Mailbox>>,
    /// How many were drawn.
    pictures: u64,
}

/// The casts of a session.
#[derive(Debug, Default)]
pub(super) struct Casts {
    streamed: BTreeMap<CastId, Streamed>,
    /// When the casts' clock next answers callbacks in the dark.
    answer_us: Option<i64>,
    /// The casts the session ended, and why, since last taken.
    ended: Vec<(CastId, Ended)>,
    /// What is woken once one is: the turn of whoever started them.
    woken: Option<Ping>,
}

impl<S: Screen> Session<S> {
    /// Starts a cast of `cast` at `now_us`, the pointer drawn into its
    /// pictures where `cursor` says, each put in `mailbox` once read back:
    /// its name and the size of its pictures, in pixels, fixed from now --
    /// a window's geometry or an area at the highest scale of the outputs
    /// it is on, an output at its own. What it shows is seen from now on
    /// ([`crate::desktop::Desktop::is_cast`]).
    ///
    /// # Errors
    ///
    /// [`capture::Error::Away`] where the session is not in front of its
    /// seat, [`capture::Error::Locked`] or [`capture::Error::Prompting`]
    /// where it is locked or shows a question of the protected dialog
    /// ([`capture::admitted`]: a cast is a capture, refused as one, never
    /// put off), [`capture::Error::Outside`] for an area not wholly on the
    /// screen, [`capture::Error::Unshown`] where the cast shows nothing,
    /// [`capture::Error::Oversized`] where it is wider or higher than a
    /// stream carries, [`capture::Error::TooManyPixels`] where its pictures
    /// hold more pixels than the largest output shows, or a 4K UHD screen
    /// where every output shows fewer ([`capture::LEAST_PIXEL_BUDGET`]).
    pub fn start_cast(
        &mut self,
        cast: Cast,
        cursor: bool,
        mailbox: Option<Arc<Mailbox>>,
        now_us: i64,
    ) -> Result<(CastId, Size), capture::Error> {
        if !self.in_front {
            return Err(capture::Error::Away);
        }
        capture::admitted(&self.desktop)?;
        // An area wholly on the screen, as a capture's.
        if let Cast::Area(area) = &cast {
            capture::area(Some(*area), screen_space(&self.heads))?;
        }
        let id = self.desktop.start_cast(cast, now_us);
        let Some((area, scale)) = self.desktop.cast_area(id) else {
            self.desktop.end_cast(id, now_us);
            return Err(capture::Error::Unshown);
        };
        let (width, height) = (
            scale.physical(area.size.width),
            scale.physical(area.size.height),
        );
        let streamable = |length: i32| {
            u32::try_from(length)
                .ok()
                .filter(|pixels| *pixels <= atomos_pipewire::stream::MOST_SIDE)
        };
        let (Some(columns), Some(rows)) = (streamable(width), streamable(height)) else {
            self.desktop.end_cast(id, now_us);
            return Err(capture::Error::Oversized {
                width,
                height,
                most: atomos_pipewire::stream::MOST_SIDE,
            });
        };
        let most = pixel_budget(self.heads.iter().map(|head| head.view.size));
        if u64::from(columns) * u64::from(rows) > most {
            self.desktop.end_cast(id, now_us);
            return Err(capture::Error::TooManyPixels {
                width,
                height,
                most,
            });
        }
        let size = Size {
            width: columns,
            height: rows,
        };
        self.casts.streamed.insert(
            id,
            Streamed {
                cursor,
                size,
                scene: Scene::new(size),
                reading: None,
                stale: true,
                streaming: false,
                locks: self.desktop.locks(),
                next_us: now_us,
                mailbox,
                pictures: 0,
            },
        );
        Ok((id, size))
    }

    /// Ends the cast `id` at `now_us`: no picture of it is drawn or put in
    /// its mailbox from now, one on its way dropped, and what it alone
    /// showed is seen only as the screen sees it. Whether it ran.
    pub fn end_cast(&mut self, id: CastId, now_us: i64) -> bool {
        let ended = self.casts.streamed.remove(&id);
        // A picture not yet taken from its mailbox is not handed on either.
        let waiting = ended
            .iter()
            .filter_map(|streamed| streamed.mailbox.as_ref());
        waiting.for_each(|mailbox| drop(mailbox.take()));
        self.desktop.end_cast(id, now_us)
    }

    /// Tells the cast `id` whether a consumer streams its node -- linked to
    /// it, the graph running it, not paused --: none of its pictures is
    /// drawn while none does, and as one starts to, its next picture is
    /// drawn whole -- a consumer linked after the last was drawn, or after
    /// its stream was paused, gets a picture of what it shows now.
    pub fn stream_cast(&mut self, id: CastId, streaming: bool) {
        let Some(streamed) = self.casts.streamed.get_mut(&id) else {
            return;
        };
        if streaming && !streamed.streaming {
            streamed.stale = true;
            streamed.scene = Scene::new(streamed.size);
        }
        streamed.streaming = streaming;
    }

    /// Pings `woken` from now on once a cast ends for what it showed is
    /// gone, which [`Session::take_casts_ended`] then says: none is pinged
    /// where it is `None`.
    pub fn wake_once_casts_end(&mut self, woken: Option<Ping>) {
        self.casts.woken = woken;
    }

    /// The casts ended since the last call for what they showed is gone --
    /// a window closed, an output unplugged -- or for the session locked
    /// since they started, and why, taken.
    pub fn take_casts_ended(&mut self) -> Vec<(CastId, Ended)> {
        std::mem::take(&mut self.casts.ended)
    }

    /// How many pictures of the cast `id` were drawn.
    #[must_use]
    pub fn cast_pictures(&self, id: CastId) -> Option<u64> {
        self.casts
            .streamed
            .get(&id)
            .map(|streamed| streamed.pictures)
    }

    /// How long a refresh of the primary output lasts, in microseconds:
    /// the casts draw at most a picture each.
    #[must_use]
    pub fn refresh_interval_us(&self) -> i64 {
        self.heads
            .first()
            .map_or(16_667, |head| head.clock.refresh_interval_us())
            .max(1)
    }

    /// When the casts next have something to do, in microseconds: a
    /// picture to draw where a consumer streams it, something may have
    /// changed and the last was read back -- never while the session is
    /// away from its seat or locked, which draw none --, or callbacks to
    /// answer in the dark.
    #[must_use]
    pub fn cast_deadline(&self) -> Option<i64> {
        let changed = self.desktop.is_damaged() || self.desktop.wants_frame();
        let drawing = self.in_front && !self.desktop.is_locked();
        self.casts
            .streamed
            .values()
            .filter(|streamed| {
                drawing
                    && streamed.streaming
                    && streamed.reading.is_none()
                    && (streamed.stale || changed)
            })
            .map(|streamed| streamed.next_us)
            .chain(self.casts.answer_us)
            .min()
    }

    /// Does what the casts have to do at `now_us`: each streamed cast's
    /// picture drawn and its read back started where what it shows changed
    /// and its time came; a cast whose window or output went ended, whether
    /// or not it streams; in the dark,
    /// the callbacks of what they show answered at the refresh's pace.
    pub(super) fn cast_frames(&mut self, now_us: i64) {
        if self.casts.streamed.is_empty() {
            self.casts.answer_us = None;
            return;
        }
        // A cast started before the session locked hands on nothing of the
        // session once it has, whether or not it was unlocked since (the
        // security list's L13, as a capture's, `capture::released`): it
        // ends, and its taker is told.
        let locks = self.desktop.locks();
        let outlived: Vec<CastId> = self
            .casts
            .streamed
            .iter()
            .filter(|(_, streamed)| streamed.locks != locks)
            .map(|(id, _)| *id)
            .collect();
        for id in outlived {
            self.cast_gone(id, Ended::Locked, now_us);
        }
        // A cast whose window or output went ends, streamed or not.
        let desktop = &self.desktop;
        let gone: Vec<CastId> = self
            .casts
            .streamed
            .keys()
            .copied()
            .filter(|id| desktop.cast_area(*id).is_none())
            .collect();
        for id in gone {
            self.cast_gone(id, Ended::Gone, now_us);
        }
        let interval_us = self.refresh_interval_us();
        self.answer_in_the_dark(now_us, interval_us);
        // Away from its seat or locked, no cast shows anything new: what
        // the screen hides from the person's seat it hides from a stream.
        if !self.in_front || self.desktop.is_locked() {
            return;
        }
        let changed = self.desktop.is_damaged() || self.desktop.wants_frame();
        // The casts streamed whose time came and whose last picture was read
        // back, taken out to be drawn; the others wait, told of the change.
        let (due, waiting): (Vec<_>, Vec<_>) = std::mem::take(&mut self.casts.streamed)
            .into_iter()
            .map(|(id, mut streamed)| {
                streamed.stale |= changed;
                (id, streamed)
            })
            .partition(|(_, streamed)| {
                streamed.streaming
                    && streamed.reading.is_none()
                    && streamed.stale
                    && streamed.next_us <= now_us
            });
        self.casts.streamed = waiting.into_iter().collect();
        if due.is_empty() {
            return;
        }
        self.desktop.upload_kept(self.screen.renderer());
        for (id, mut streamed) in due {
            // Each shows something: one whose window or output went ended
            // above.
            let shown = self.desktop.cast_area(id).zip(self.desktop.cast_shown(id));
            let drawn = shown.map(|((area, scale), shown)| {
                let next_us = now_us.saturating_add(interval_us);
                self.cast_picture(&shown, &mut streamed, (area.location, scale), next_us)
            });
            self.said.extend(drawn.and_then(not_drawn));
            self.casts.streamed.insert(id, streamed);
        }
    }

    /// Ends the cast `id` at `now_us` of the session's own accord, for
    /// `why`, and says so to whoever started it
    /// ([`Session::take_casts_ended`]).
    fn cast_gone(&mut self, id: CastId, why: Ended, now_us: i64) {
        self.end_cast(id, now_us);
        self.casts.ended.push((id, why));
        self.casts.woken.iter().for_each(Ping::ping);
    }

    /// Draws the picture of the cast `id`, `streamed` -- of the area at
    /// `origin`, at `scale` -- where it changed since the last, and starts
    /// its read back; the next waits until `next_us`.
    fn cast_picture(
        &mut self,
        shown: &Shown,
        streamed: &mut Streamed,
        (origin, scale): (Point<Logical>, Scale),
        next_us: i64,
    ) -> Result<(), capture::Error> {
        // Compared now, it is compared again a refresh later at the
        // soonest, whatever the comparison finds.
        streamed.stale = false;
        streamed.next_us = next_us;
        let view = View {
            origin,
            scale,
            size: streamed.size,
        };
        let elements = capture::elements(&self.desktop, shown, &view, streamed.cursor);
        // Compared with the last picture, as a frame with the last frame's
        // buffer: nothing changed, nothing is drawn.
        if !streamed.scene.prepare(elements.as_slice(), 1) {
            return Ok(());
        }
        // A window's picture is the window alone.
        let background = match shown {
            Shown::Window(_) => Colour::TRANSPARENT,
            Shown::Screen => paint::BACKGROUND,
        };
        let ticket = capture::drawn(
            self.screen.renderer(),
            &mut self.readbacks,
            &elements,
            streamed.size,
            background,
        )?;
        streamed.reading = Some(ticket);
        streamed.pictures += 1;
        Ok(())
    }

    /// In the dark, answers the callbacks of what the casts show once a
    /// refresh, which no frame of the screen answers.
    fn answer_in_the_dark(&mut self, now_us: i64, interval_us: i64) {
        if !self.desktop.is_dark() || !self.desktop.has_cast_callbacks() {
            self.casts.answer_us = None;
            return;
        }
        match self.casts.answer_us {
            Some(at_us) if at_us > now_us => {}
            _ => {
                let time = callback_time(now_us);
                for callback in self.desktop.take_cast_callbacks() {
                    callback.done(time);
                }
                self.casts.answer_us = Some(now_us.saturating_add(interval_us));
            }
        }
    }

    /// A picture read back, `ticket`'s, where it is a cast's: put in its
    /// mailbox where it was read, and the cast's next picture let be
    /// drawn. One whose cast ended meanwhile is dropped.
    pub(super) fn cast_read_back(
        &mut self,
        ticket: Ticket,
        pixels: Result<Vec<u8>, atomos_graphics::Error>,
    ) {
        // One read back since the session locked is handed on by no cast
        // started before (L13).
        let locks = self.desktop.locks();
        let reading =
            |streamed: &&mut Streamed| streamed.reading == Some(ticket) && streamed.locks == locks;
        let found = self.casts.streamed.values_mut().find(reading);
        let Some(streamed) = found else { return };
        streamed.reading = None;
        let (width, height) = (streamed.size.width, streamed.size.height);
        let read = pixels.map(|pixels| Picture {
            width,
            height,
            pixels,
        });
        self.said.extend(not_read_back(&read));
        // Put where it was read and the cast has a mailbox.
        for (mailbox, picture) in streamed.mailbox.iter().zip(read.ok()) {
            mailbox.put(picture);
        }
    }
}

/// The most pixels a cast's pictures hold, on a screen of outputs of
/// `sizes`: the largest output's, and never fewer than
/// [`capture::LEAST_PIXEL_BUDGET`]. A cast's picture is drawn and read back
/// at each change, and a window may be made far larger than any screen --
/// to [`atomos_pipewire::stream::MOST_SIDE`] a side, a GiB a picture -- so
/// what one client's window may make the compositor draw and copy is held
/// to what a screen of the seat shows, a 4K UHD screen's at the least
/// (decision 0219).
fn pixel_budget(sizes: impl IntoIterator<Item = Size>) -> u64 {
    sizes
        .into_iter()
        .map(|size| u64::from(size.width) * u64::from(size.height))
        .fold(capture::LEAST_PIXEL_BUDGET, u64::max)
}

/// What a cast's picture not drawn, `drawn`, is said as: a warning, where
/// it was not.
fn not_drawn(drawn: Result<(), capture::Error>) -> Option<Said> {
    drawn.err().map(|error| {
        picture_lost(format!(
            "a cast's picture could not be drawn: {}",
            atomos_error::said(&error)
        ))
    })
}

/// What a cast's picture not read back, `read`, is said as: a warning,
/// where it was not.
fn not_read_back(read: &Result<Picture, atomos_graphics::Error>) -> Option<Said> {
    read.as_ref().err().map(|error| {
        picture_lost(format!(
            "a cast's picture could not be read back: {}",
            atomos_error::said(error)
        ))
    })
}

/// A cast's picture lost, for the reason `said`: a warning, the one place
/// the message is said.
fn picture_lost(said: String) -> Said {
    (Priority::Warning, &COMPOSITOR_CAST_PICTURE_LOST, said)
}

#[cfg(test)]
mod tests {
    use atomos_graphics::Size;
    use atomos_journal::Priority;
    use atomos_journal::message::compositor::COMPOSITOR_CAST_PICTURE_LOST;

    use super::{not_drawn, not_read_back, pixel_budget};
    use crate::capture::{self, Picture};

    /// Verifies: REQ-COMPOSITOR-8. Technique: boundary -- no output, outputs
    /// all smaller than 4K UHD, one exactly so, and one larger beside a
    /// smaller. Oracle: specification (decision 0219: the largest output's
    /// pixels, never fewer than a 4K UHD screen's).
    #[test]
    fn a_cast_s_pixel_budget_is_the_largest_output_s_and_never_less_than_4k_uhd() {
        let of = |width, height| Size { width, height };
        assert_eq!(
            pixel_budget(std::iter::empty()),
            capture::LEAST_PIXEL_BUDGET
        );
        assert_eq!(capture::LEAST_PIXEL_BUDGET, 3_840 * 2_160);
        assert_eq!(
            pixel_budget([of(1_920, 1_080), of(2_560, 1_440)]),
            capture::LEAST_PIXEL_BUDGET
        );
        assert_eq!(pixel_budget([of(3_840, 2_160)]), 3_840 * 2_160);
        assert_eq!(pixel_budget([of(3_840, 2_161)]), 3_840 * 2_161);
        assert_eq!(
            pixel_budget([of(1_920, 1_080), of(5_120, 2_880), of(2_560, 1_440)]),
            5_120 * 2_880
        );
    }

    /// Verifies: REQ-COMPOSITOR-8. Technique: fault-injection -- each
    /// failure handed in, as no GPU a test draws with fails. Oracle:
    /// specification: a picture not drawn or not read back is said as a
    /// warning, one that was is not said.
    #[test]
    fn a_picture_not_drawn_or_not_read_back_is_said_and_one_that_was_is_not() {
        assert_eq!(not_drawn(Ok(())), None);
        assert_eq!(
            not_drawn(Err(capture::Error::Unshown)),
            Some((
                Priority::Warning,
                &COMPOSITOR_CAST_PICTURE_LOST,
                format!(
                    "a cast's picture could not be drawn: {}",
                    atomos_error::said(&capture::Error::Unshown)
                )
            ))
        );
        let picture = Picture {
            width: 1,
            height: 1,
            pixels: vec![0; 4],
        };
        assert_eq!(not_read_back(&Ok(picture)), None);
        let lost = atomos_graphics::Error::WaiterGone;
        let said = format!(
            "a cast's picture could not be read back: {}",
            atomos_error::said(&lost)
        );
        assert_eq!(
            not_read_back(&Err(lost)),
            Some((Priority::Warning, &COMPOSITOR_CAST_PICTURE_LOST, said))
        );
    }
}

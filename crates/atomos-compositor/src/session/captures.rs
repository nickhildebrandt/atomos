// SPDX-License-Identifier: GPL-3.0-or-later

//! A session's captures (decision 0219, roadmap M22.81): a picture of the
//! desktop drawn and its read back started, its pixels taken on as the GPU
//! finishes each step -- the compositor's thread never waits for it -- and
//! delivered to its taker, who is woken.

use std::os::fd::{AsFd as _, BorrowedFd};

use atomos_display_scale::Scale;
use atomos_event_loop::{Generic, LoopHandle, Ping, PostAction};
use atomos_graphics::{Rect, Ticket};

use super::{Error, Screen, Session, screen_space};
use crate::capture::{self, Asked, Delivery, Picture};
use crate::paint::View;

/// A capture whose pixels the GPU has still to finish.
#[derive(Debug)]
pub(super) struct Pending {
    /// The picture's area, in its own pixels.
    area: Rect,
    /// Where its picture goes.
    delivery: Delivery,
    /// How many times the session had locked when it was taken
    /// ([`crate::desktop::Desktop::locks`]): it delivers no picture once
    /// the session has locked again.
    locks: u64,
}

impl<S: Screen> Session<S> {
    /// A picture of the desktop as `asked` -- the whole screen, every
    /// output as they are laid side by side, or an area of it in logical
    /// pixels, the pointer in it or not -- drawn at the highest scale of the
    /// outputs it shows, every surface of a trusted role left out
    /// ([`capture::elements`]), taken at `now_us` and shown to the person
    /// by its flash, which the next frames draw from its start
    /// ([`crate::capture`]). A capture waits for the last one's flash to
    /// end. Its picture comes once the GPU has read it back, through
    /// `delivery`, under the ticket returned ([`Session::read_back`]); the
    /// compositor's thread does not wait for it.
    ///
    /// # Errors
    ///
    /// [`capture::Error`]: the session not in front of its seat, locked,
    /// or showing a question of the protected dialog ([`capture::admitted`]),
    /// an area not wholly on the screen, the last capture still flashing,
    /// or the renderer failing -- one older than OpenGL ES 3.0 among its
    /// failures.
    pub fn capture(
        &mut self,
        asked: Asked,
        now_us: i64,
        delivery: Delivery,
    ) -> Result<Ticket, capture::Error> {
        if !self.in_front {
            return Err(capture::Error::Away);
        }
        capture::admitted(&self.desktop)?;
        let space = screen_space(&self.heads);
        let area = capture::area(asked.area, space)?;
        // The picture at the highest scale of the outputs it shows, as
        // gnome-shell's is: no output's pixels are lost.
        let scale = self
            .heads
            .iter()
            .filter(|head| head.view.area().intersection(area).is_some())
            .map(|head| head.view.scale)
            .max()
            .unwrap_or(Scale::ONE);
        // Drawn at the area alone: a framebuffer of the picture's size,
        // whatever the size of the whole screen.
        let pixels = |length: i32| u32::try_from(scale.physical(length)).unwrap_or_default();
        let view = View {
            origin: area.location,
            scale,
            size: atomos_graphics::Size {
                width: pixels(area.size.width),
                height: pixels(area.size.height),
            },
        };
        // Each capture is shown on its own: the next waits until the last
        // one's flash has ended.
        if self.flashing.is_some() || self.flash.is_some() {
            let since_us = self
                .captured_us
                .map_or(0, |captured_us| now_us.saturating_sub(captured_us));
            return Err(capture::Error::TooSoon { since_us });
        }
        let ticket = capture::start(
            self.screen.renderer(),
            &mut self.readbacks,
            &mut self.desktop,
            &view,
            asked.cursor,
        )?;
        self.capturing.insert(
            ticket,
            Pending {
                area: Rect::of(view.size),
                delivery,
                locks: self.desktop.locks(),
            },
        );
        self.captured_us = Some(now_us);
        self.flashing = Some(area);
        self.want_flash_frames(now_us);
        Ok(ticket)
    }

    /// Takes every capture's read back on by the step the GPU finished
    /// since the last call -- its copy sent once its drawing is done -- and
    /// delivers each picture read back where its capture said, waking its
    /// taker: what the loop does when [`Session::readbacks`] is readable,
    /// and what a taker without a loop calls itself. A capture taken before
    /// the session last locked delivers no picture: its taker is told the
    /// session locked since ([`capture::released`]).
    pub fn read_back(&mut self) {
        let renderer = self.screen.renderer();
        // The read backs are the renderer's own: finished refuses no other.
        let finished = self.readbacks.finished(renderer).unwrap_or_default();
        let mut read = Vec::new();
        for (ticket, pixels) in finished {
            if let Some(pending) = self.capturing.remove(&ticket) {
                read.push((ticket, pending, pixels));
            } else {
                // A cast's picture, or one whose cast ended.
                self.cast_read_back(ticket, pixels);
            }
        }
        let locks = self.desktop.locks();
        for (ticket, pending, pixels) in read {
            let Pending {
                area,
                delivery,
                locks: taken_at,
            } = pending;
            let picture = capture::released(
                pixels.map_err(capture::Error::from).map(|pixels| Picture {
                    width: area.width,
                    height: area.height,
                    pixels,
                }),
                taken_at,
                locks,
            );
            // A taker gone takes nothing: its picture goes with the send.
            let _delivered = delivery.to.send((ticket, picture));
            // Pinged, then dropped: a source whose last ping goes leaves
            // the loop.
            delivery.wake.iter().for_each(Ping::ping);
        }
    }

    /// How many captures started are still read back: none once every
    /// capture's picture, or its refusal, is delivered to its taker.
    #[must_use]
    pub fn capturing(&self) -> usize {
        self.capturing.len()
    }

    /// The descriptor that is readable once a capture's read back took a
    /// step: [`Session::read_back`] takes it on.
    #[must_use]
    pub fn readbacks(&self) -> BorrowedFd<'_> {
        self.readbacks.as_fd()
    }
}

/// Adds the session's read backs to the loop of `handle`: each step a
/// capture's read back took is taken on, and its pixels, once the GPU read
/// them back, kept for their caller, who is woken ([`Session::read_back`]).
///
/// # Errors
///
/// When the descriptor cannot be duplicated, or the loop refuses it.
pub fn watch_read_backs<S: Screen + 'static>(
    handle: &LoopHandle<Session<S>>,
    session: &Session<S>,
) -> Result<(), Error> {
    let told = session.readbacks().try_clone_to_owned()?;
    let source = Generic::<_, std::convert::Infallible>::new(told);
    handle.insert_source(source, |_, session: &mut Session<S>| {
        session.read_back();
        Ok(PostAction::Continue)
    })?;
    Ok(())
}

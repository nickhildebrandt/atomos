// SPDX-License-Identifier: GPL-3.0-or-later

//! What a session's signals switch while it runs ([`Switched`]): the check
//! of every frame drawn against it drawn whole, and the diagnosis of
//! clients' ends and of each frame, said at the journal's debug level --
//! each off as the session starts, and said as it is switched.

use atomos_journal::Priority;
use atomos_journal::message::compositor::{
    COMPOSITOR_CLIENT_CONNECTION_ENDED, COMPOSITOR_DAMAGE_CHECK, COMPOSITOR_DIAGNOSIS,
    COMPOSITOR_FRAME_DIAGNOSED, COMPOSITOR_PICTURES_DESTROYED,
};
use atomos_wayland::clients;

use super::{Screen, Session};
use crate::scene::Painted;

/// What the session's signals switch on and off while it runs, each off
/// as it starts: the check of every frame ([`super::CHECK_SIGNAL`],
/// [`Session::set_checking`]) and the diagnosis of clients' ends and of
/// each frame, said at the journal's debug level ([`super::DIAGNOSIS_SIGNAL`],
/// [`Session::set_diagnosing`]).
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Switched {
    pub(super) checking: bool,
    pub(super) diagnosing: bool,
}

impl<S: Screen> Session<S> {
    /// Says, at the journal's debug level, each client whose connection
    /// ended in the dispatch just done, by its process, and how many
    /// surfaces that showed a picture were destroyed in it (measurement
    /// 0329: what a picture that stays after its client ended is read
    /// from). Such a surface's end damages the desktop, so every head was
    /// asked for a frame: the frame's own line follows when it is drawn.
    pub(super) fn diagnose_ends(&mut self, ended: &[clients::Ended], pictures_gone: usize) {
        for client in ended {
            self.said.push((
                Priority::Debug,
                &COMPOSITOR_CLIENT_CONNECTION_ENDED,
                client.to_string(),
            ));
        }
        if pictures_gone > 0 {
            self.said.push((
                Priority::Debug,
                &COMPOSITOR_PICTURES_DESTROYED,
                format!("{pictures_gone} surface(s) showing a picture destroyed"),
            ));
        }
    }

    /// Switches the check of every frame drawn against it drawn whole on
    /// or off ([`crate::compose`]), and says so.
    pub fn set_checking(&mut self, on: bool) {
        self.switched.checking = on;
        self.screen.set_checking(on);
        let now = if on { "on" } else { "off" };
        self.said.push((
            Priority::Notice,
            &COMPOSITOR_DAMAGE_CHECK,
            format!("the check of every frame against it drawn whole is {now}"),
        ));
    }

    /// Says, at the journal's debug level, the frame of head `index` just
    /// drawn: its time, `took_us`, and what `painted` says of it -- the
    /// pixels damaged and drawn, and the elements.
    pub(super) fn diagnose_frame(&mut self, index: usize, took_us: i64, painted: &Painted) {
        self.said.push((
            Priority::Debug,
            &COMPOSITOR_FRAME_DIAGNOSED,
            format!(
                "a frame of {} drawn in {took_us} us: {} pixel(s) damaged, {} drawn, {} element(s)",
                self.heads[index].name, painted.damaged, painted.drawn, painted.elements
            ),
        ));
    }

    /// Switches the diagnosis on or off, and says so: while it is on, each
    /// client whose connection ended, the surfaces with a picture destroyed
    /// in the same dispatch and every frame drawn -- its time, damage,
    /// pixels drawn and elements -- are said at the journal's debug level.
    /// Off, as it starts, it costs a frame one test of a flag.
    pub fn set_diagnosing(&mut self, on: bool) {
        self.switched.diagnosing = on;
        let now = if on { "on" } else { "off" };
        self.said.push((
            Priority::Notice,
            &COMPOSITOR_DIAGNOSIS,
            format!("the diagnosis of clients' ends and of each frame is {now}"),
        ));
    }

    /// Whether the diagnosis of clients' ends and of each frame is on.
    #[must_use]
    pub const fn is_diagnosing(&self) -> bool {
        self.switched.diagnosing
    }

    /// Whether the check of every frame is on.
    #[must_use]
    pub const fn is_checking(&self) -> bool {
        self.switched.checking
    }
}

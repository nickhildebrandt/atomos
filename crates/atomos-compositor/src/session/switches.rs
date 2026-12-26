// SPDX-License-Identifier: GPL-3.0-or-later

//! What a session's signals switch while it runs ([`Switched`]): the check
//! of every frame drawn against it drawn whole, and the compositor's debug
//! detail -- each frame's record, and each client's end and each frame
//! drawn diagnosed, said at the journal's debug priority -- each off as the
//! session starts, and said as it is switched. The debug detail is switched
//! by the log level's signals as systemd's own programs take them
//! ([`super::log_level_signals`]), the one means for all of it; it never
//! holds a window's title or anything a client drew, and off, none of it is
//! computed: a frame costs the test of a flag.

use atomos_journal::Priority;
use atomos_wayland::clients;

use super::{Screen, Session};
use crate::frame_record::Clocks;
use crate::scene::Painted;

/// What the session's signals switch on and off while it runs, each off
/// as it starts: the check of every frame ([`super::CHECK_SIGNAL`],
/// [`Session::set_checking`]) and the diagnosis of clients' ends and of
/// each frame, part of the debug detail ([`super::log_level_signals`],
/// [`Session::set_debug_detail`]).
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
            self.said.push((Priority::Debug, client.to_string()));
        }
        if pictures_gone > 0 {
            self.said.push((
                Priority::Debug,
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
            format!("the check of every frame against it drawn whole is {now}"),
        ));
    }

    /// Says, at the journal's debug level, the frame of head `index` just
    /// drawn: its time, `took_us`, and what `painted` says of it -- the
    /// pixels damaged and drawn, and the elements.
    pub(super) fn diagnose_frame(&mut self, index: usize, took_us: i64, painted: &Painted) {
        self.said.push((
            Priority::Debug,
            format!(
                "a frame of {} drawn in {took_us} us: {} pixel(s) damaged, {} drawn, {} element(s)",
                self.heads[index].name, painted.damaged, painted.drawn, painted.elements
            ),
        ));
    }

    /// Switches the compositor's debug detail on or off -- the journal's
    /// debug priority asked for, or the level restored
    /// ([`super::log_level_signals`]) -- and says so. While it is on, each
    /// frame's record ([`crate::frame_record`]), each client whose
    /// connection ended, the surfaces with a picture destroyed in the same
    /// dispatch and every frame drawn -- its time, damage, pixels drawn and
    /// elements -- are said at the journal's debug priority; no frame's
    /// record or diagnosis while the session is locked or in a greeter's
    /// ([`Session::records_withheld`]). Off, what was kept is said first,
    /// the frames still on their way unreported, and nothing more is
    /// computed: as it starts, it costs a frame one test of a flag.
    pub fn set_debug_detail(&mut self, on: bool) {
        if !on {
            self.frames_on_their_way_unreported();
        }
        if let Some(lines) = self.frames.set_detail(on.then(Clocks::of_the_machine)) {
            self.said.push((Priority::Debug, lines));
        }
        self.switched.diagnosing = on;
        let now = if on {
            "each frame's record and each client's end are said at debug priority"
        } else {
            "each frame's record and each client's end are no longer said"
        };
        self.said.push((Priority::Notice, now.to_owned()));
    }

    /// Whether the compositor's debug detail is on: each frame's record and
    /// the diagnosis of clients' ends and of each frame.
    #[must_use]
    pub const fn is_debug_detailed(&self) -> bool {
        self.switched.diagnosing
    }

    /// Whether the check of every frame is on.
    #[must_use]
    pub const fn is_checking(&self) -> bool {
        self.switched.checking
    }
}

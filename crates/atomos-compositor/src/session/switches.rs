// SPDX-License-Identifier: GPL-3.0-or-later

//! What a session switches ([`Switched`]): the check of every frame drawn
//! against it drawn whole, switched by its signal while it runs; and its
//! detail ([`Detail`]) -- the diagnosis of clients' ends and of each frame,
//! and the attribution of frames to whom they are for, said at the
//! journal's debug level -- asked for once, at its start, by the
//! compositor's argument `--detail` that only a test image's drop-in gives
//! (no signal changes what a shipped program does: the coordinator's ruling
//! Q1, 2026-12-27). Each is said as it is switched.

use atomos_journal::Priority;
use atomos_wayland::clients;

use super::{Screen, Session};
use crate::scene::Painted;

/// What is switched on in the session, each off as it starts unless asked
/// for: the check of every frame ([`super::CHECK_SIGNAL`],
/// [`Session::set_checking`]) and the diagnosis of clients' ends and of
/// each frame, said at the journal's debug level ([`Detail`],
/// [`Session::set_diagnosing`]).
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Switched {
    pub(super) checking: bool,
    pub(super) diagnosing: bool,
}

/// The compositor's detail a test asks for at its start, by the one
/// argument `--detail PARTS`: its named parts, separated by commas, each
/// once -- `attribution`, the attribution of frames to whom they are for
/// ([`crate::attribution`], roadmap M22.426), and `diagnosis`, the
/// diagnosis of clients' ends and of each frame (roadmap M22.320) -- both
/// said at the journal's debug level. Given only by a drop-in of a test
/// image over the compositor's unit, never by the unit an image ships,
/// which a claim of the desktop's and the kiosk's holds; none asked, as
/// the shipped compositor starts, none is said. At the machine's one
/// switch of detail (roadmap M7.73) the journal's level takes its place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Detail {
    /// The attribution of frames to whom they are for.
    pub attribution: bool,
    /// The diagnosis of clients' ends and of each frame.
    pub diagnosis: bool,
}

/// Why the parts of `--detail` were not read: the part named, as written.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DetailRefused {
    /// A part the compositor does not have, or none between two commas.
    #[error("--detail has no part {0:?}; its parts: attribution, diagnosis, separated by commas")]
    Unknown(String),
    /// A part named twice.
    #[error("--detail names {0} twice")]
    Twice(String),
}

impl Detail {
    /// Every part, by its word.
    pub const PARTS: [&'static str; 2] = ["attribution", "diagnosis"];

    /// The parts `written` names, separated by commas, each once.
    ///
    /// # Errors
    ///
    /// Where it names a part the compositor does not have, an empty one,
    /// or one twice.
    pub fn read(written: &str) -> Result<Self, DetailRefused> {
        let mut detail = Self::default();
        for part in written.split(',') {
            let asked = match part {
                "attribution" => &mut detail.attribution,
                "diagnosis" => &mut detail.diagnosis,
                other => return Err(DetailRefused::Unknown(other.to_owned())),
            };
            if *asked {
                return Err(DetailRefused::Twice(part.to_owned()));
            }
            *asked = true;
        }
        Ok(detail)
    }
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
            format!("the diagnosis of clients' ends and of each frame is {now}"),
        ));
    }

    /// Switches on the parts of the compositor's detail `detail` asks for,
    /// as the session starts, each said ([`Detail`]); those it does not ask
    /// for stay off.
    pub fn set_detail(&mut self, detail: Detail) {
        if detail.attribution {
            self.set_attributing(true);
        }
        if detail.diagnosis {
            self.set_diagnosing(true);
        }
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

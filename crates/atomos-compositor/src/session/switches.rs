// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! What a test asks of a session at its start ([`Switched`]): the check of
//! every frame drawn against it drawn whole, and the compositor's debug
//! detail -- each frame's record, each client's end and each frame drawn
//! diagnosed, and the attribution of frames to whom they are for, said at
//! the journal's debug priority -- the check off unless the compositor's
//! command line asks for it, the debug detail off unless its detail is
//! debug as it starts (decision 0352), each said as it is set. No signal
//! switches either while the session runs (the coordinator's ruling of
//! 2026-12-27, D-20261224-1421). The debug detail never holds a window's title or anything a
//! client drew, and off, none of it is computed: a frame costs the test of
//! a flag.

use atomos_journal::detail::Detail;
use atomos_journal::entry::FieldName;
use atomos_journal::field::{Field, Technical};
use atomos_journal::message::compositor::{COMPOSITOR_DAMAGE_CHECK, COMPOSITOR_DIAGNOSIS};
use atomos_journal::{Journal, Priority};
use atomos_wayland::clients;

use super::{Screen, Session};
use crate::frame_record::Clocks;
use crate::scene::Painted;

/// What a test asked of the session at its start, each off unless asked:
/// the check of every frame ([`Session::set_checking`]) and the diagnosis
/// of clients' ends and of each frame, part of the debug detail
/// ([`Session::set_debug_detail`]).
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Switched {
    pub(super) checking: bool,
    pub(super) diagnosing: bool,
}

/// The process of a client whose connection ended.
const CLIENT_PID: FieldName = FieldName::new("ATOMOS_CLIENT_PID");
/// How many surfaces that showed a picture were destroyed.
const SURFACES: FieldName = FieldName::new("ATOMOS_SURFACES");
/// The output a frame was drawn on.
const OUTPUT: FieldName = FieldName::new("ATOMOS_OUTPUT");
/// What a frame took to draw, in microseconds.
const TOOK: FieldName = FieldName::new("ATOMOS_TOOK_US");
/// The pixels a frame repainted: its damage.
const DAMAGED: FieldName = FieldName::new("ATOMOS_PIXELS_DAMAGED");
/// The pixels a frame drew, each layer's counted.
const DRAWN: FieldName = FieldName::new("ATOMOS_PIXELS_DRAWN");
/// The elements a frame drew in part or whole.
const ELEMENTS: FieldName = FieldName::new("ATOMOS_ELEMENTS");

/// A line of the diagnosis: its message, and its fields.
pub(super) type Diagnosed = (&'static str, Vec<Field>);

impl<S: Screen> Session<S> {
    /// Whether the session's detail says its diagnosis: debug.
    fn diagnosing(&self) -> bool {
        self.detail == Detail::Debug
    }

    /// Says, at the journal's debug level, each client whose connection
    /// ended in the dispatch just done, by its process, and how many
    /// surfaces that showed a picture were destroyed in it (measurement
    /// 0329: what a picture that stays after its client ended is read
    /// from). Such a surface's end damages the desktop, so every head was
    /// asked for a frame: the frame's own line follows when it is drawn.
    pub(super) fn diagnose_ends(&mut self, ended: &[clients::Ended], pictures_gone: usize) {
        if !self.diagnosing() {
            return;
        }
        for client in ended {
            let fields = client
                .pid
                .map(|pid| Field::new(CLIENT_PID, &pid))
                .into_iter()
                .collect();
            self.diagnosed
                .push(("a client ended its connection", fields));
        }
        if pictures_gone > 0 {
            self.diagnosed.push((
                "surfaces showing a picture were destroyed",
                vec![Field::new(SURFACES, &pictures_gone)],
            ));
        }
    }

    /// Says, at the journal's debug level, the frame of head `index` just
    /// drawn: its time, `took_us`, and what `painted` says of it -- the
    /// pixels damaged and drawn, and the elements.
    pub(super) fn diagnose_frame(&mut self, index: usize, took_us: i64, painted: &Painted) {
        if !self.diagnosing() {
            return;
        }
        let fields = vec![
            Field::new(OUTPUT, &Technical(&self.heads[index].name)),
            Field::new(TOOK, &took_us),
            Field::new(DAMAGED, &painted.damaged),
            Field::new(DRAWN, &painted.drawn),
            Field::new(ELEMENTS, &painted.elements),
        ];
        self.diagnosed.push(("a frame was drawn", fields));
    }

    /// Says the diagnosis's lines made since the last call in `journal`,
    /// at debug ([`atomos_journal::debug_to`]).
    pub fn say_diagnosed(&mut self, journal: &mut dyn Journal) {
        for (message, fields) in std::mem::take(&mut self.diagnosed) {
            atomos_journal::debug_to(journal, message, || fields);
        }
    }

    /// Sets the detail the session says its diagnosis at, the process's as
    /// it starts ([`atomos_journal::detail::process`]): for a session made
    /// to be read at a detail of its own, before it serves.
    pub const fn set_detail(&mut self, detail: Detail) {
        self.detail = detail;
    }

    /// Switches the compositor's debug detail on or off -- on at its start
    /// where its detail is debug (decision 0352), off as it gives its
    /// screen up -- and says so. While it is on, each
    /// frame's record ([`crate::frame_record`]), each client whose
    /// connection ended, the surfaces with a picture destroyed in the same
    /// dispatch and every frame drawn -- its time, damage, pixels drawn and
    /// elements -- and whom the frames are for ([`crate::attribution`],
    /// [`Session::set_attributing`]) are said at the journal's debug
    /// priority; no frame's
    /// record or diagnosis while the session is locked or in a greeter's
    /// (`records_withheld`). Off, what was kept is said first,
    /// the frames still on their way unreported, and nothing more is
    /// computed: as it starts, it costs a frame one test of a flag.
    pub fn set_debug_detail(&mut self, on: bool) {
        if !on {
            self.frames_on_their_way_unreported();
        }
        if let Some(lines) = self.frames.set_detail(on.then(Clocks::of_the_machine)) {
            self.frame_records.push(lines);
        }
        self.switched.diagnosing = on;
        self.set_attributing(on);
        let now = if on {
            "each frame's record and each client's end are said at debug priority"
        } else {
            "each frame's record and each client's end are no longer said"
        };
        self.said
            .push((Priority::Notice, &COMPOSITOR_DIAGNOSIS, now.to_owned()));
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

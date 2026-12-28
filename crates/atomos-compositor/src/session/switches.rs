// SPDX-License-Identifier: GPL-3.0-or-later

//! What a session's signal switches while it runs ([`Switched`]): the
//! check of every frame drawn against it drawn whole, off as the session
//! starts and said as it is switched. And the diagnosis of clients' ends
//! and of each frame, said at the journal's debug level where the session's
//! detail is debug: the process's as it starts (decision 0352), never
//! switched while it runs.

use atomos_journal::Journal;
use atomos_journal::detail::Detail;
use atomos_journal::entry::FieldName;
use atomos_journal::field::{Field, Technical};
use atomos_wayland::clients;

use super::{Screen, Session};
use crate::scene::Painted;

/// What the session's signal switches on and off while it runs, off as it
/// starts: the check of every frame ([`super::CHECK_SIGNAL`],
/// [`Session::set_checking`]).
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Switched {
    pub(super) checking: bool,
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

    /// Switches the check of every frame drawn against it drawn whole on
    /// or off ([`crate::compose`]), and says so.
    pub fn set_checking(&mut self, on: bool) {
        self.switched.checking = on;
        self.screen.set_checking(on);
        let now = if on { "on" } else { "off" };
        self.said.push((
            atomos_journal::Priority::Notice,
            format!("the check of every frame against it drawn whole is {now}"),
        ));
    }

    /// Whether the check of every frame is on.
    #[must_use]
    pub const fn is_checking(&self) -> bool {
        self.switched.checking
    }
}

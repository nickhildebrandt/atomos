// SPDX-License-Identifier: GPL-3.0-or-later

//! What is shown of the sound, without a socket: the sound server's word,
//! read whole ([`atomos_pipewire::sound::session::Session`]), with the
//! changes a person asked taken into it until a reading shows them
//! ([`Shown`]). [`super::connection`] moves the bytes; this decides what
//! the object publishes.
//!
//! **Changes held.** A change is written, and taken into what is shown at
//! once ([`super::apply`]). The server takes it after its answer -- a
//! card's route sets its volumes, and then says its parameters changed,
//! which are read anew --, so a reading may still say the state from
//! before it: each change is held over every reading until one shows it --
//! it, and every change before it, then let go -- or until it is older
//! than the bound the connection judges by ([`Shown::settle`]), when the
//! server's word is shown whatever it says. A change replaces the one
//! held of its kind and direction, so a slider dragged holds one change,
//! not each step. So the slider is not pulled back under the person's
//! hand by a reading older than the change, and what is shown is the
//! server's again within the bound. A change the server refuses is said,
//! and every change held let go ([`Shown::refused`]).

use std::time::Instant;

use super::{Published, Snapshot, Write, apply};

/// The name the client gives itself, as the daemon lists its clients.
pub const NAME: &str = "atomos-settingsd";

/// What is shown: the server's word with the changes held.
#[derive(Debug, Clone, Default)]
pub struct Shown {
    /// The changes held, each with when it was written, oldest first.
    held: Vec<(Write, Instant)>,
    /// The state last read whole, as the server said it; none before the
    /// first reading.
    read: Option<Snapshot>,
    /// What is shown: `read` with the changes held taken into it.
    snapshot: Option<Snapshot>,
}

impl Shown {
    /// Nothing read, nothing held.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The state last read whole, with the changes held taken into it;
    /// none before the first reading came.
    #[must_use]
    pub const fn snapshot(&self) -> Option<&Snapshot> {
        self.snapshot.as_ref()
    }

    /// A reading whole taken: the newest change it shows, and every one
    /// before it, let go -- the server took them. Whether what is shown
    /// changed.
    pub fn read(&mut self, read: Snapshot) -> bool {
        if self.read.as_ref() == Some(&read) {
            return false;
        }
        if let Some(seen) = self.held.iter().rposition(|(write, _)| shows(&read, write)) {
            self.held.drain(..=seen);
        }
        let before = Published::of(self.snapshot.as_ref());
        self.read = Some(read);
        self.shown();
        Published::of(self.snapshot.as_ref()) != before
    }

    /// `writes` written at `now`, each taken into the state shown and held
    /// over the readings until one shows it, in the place of the change
    /// held of its kind and direction.
    pub fn change(&mut self, writes: &[Write], now: Instant) {
        for write in writes {
            self.held.retain(|(older, _)| !replaces(write, older));
            self.held.push((write.clone(), now));
        }
        self.shown();
    }

    /// When the change held longest was written; none where none is held.
    #[must_use]
    pub fn held(&self) -> Option<Instant> {
        self.held.first().map(|(_, written)| *written)
    }

    /// Every change written before `before` let go, what the server said
    /// last shown in its place. Whether what is shown changed.
    pub fn settle(&mut self, before: Instant) -> bool {
        let shown = Published::of(self.snapshot.as_ref());
        self.held.retain(|(_, written)| *written >= before);
        self.shown();
        Published::of(self.snapshot.as_ref()) != shown
    }

    /// A change refused by the server: every change held let go, its word
    /// shown again. Whether what is shown changed.
    pub fn refused(&mut self) -> bool {
        let shown = Published::of(self.snapshot.as_ref());
        self.held.clear();
        self.shown();
        Published::of(self.snapshot.as_ref()) != shown
    }

    /// What is shown made again: the state read, the changes held taken
    /// into it in order.
    fn shown(&mut self) {
        self.snapshot = self.read.clone().map(|mut snapshot| {
            for (write, _) in &self.held {
                apply(&mut snapshot, write);
            }
            snapshot
        });
    }
}

/// Whether `newer` replaces `older` among the changes held: the same kind
/// of change to the same direction, the newer saying what is shown.
fn replaces(newer: &Write, older: &Write) -> bool {
    match (newer, older) {
        (Write::Volume(newer, ..), Write::Volume(older, ..))
        | (Write::Mute(newer, ..), Write::Mute(older, ..))
        | (Write::Default(newer, _), Write::Default(older, _)) => newer == older,
        _ => false,
    }
}

/// Whether `read` shows `write` taken: what it publishes is the same with
/// the write taken into it. A change of a device nobody is shown shows at
/// once.
fn shows(read: &Snapshot, write: &Write) -> bool {
    let mut taken = read.clone();
    apply(&mut taken, write);
    Published::of(Some(&taken)) == Published::of(Some(read))
}

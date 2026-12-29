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
//! which are read anew --, so a reading may still say the state from before
//! it: each change is held over every reading until one shows a change that
//! is a word that the server took it -- it, and every change before it,
//! then let go, but a port the reading does not show yet, as PipeWire may
//! move the default before the port -- or until it is older than the bound
//! the connection judges by ([`Shown::settle`]), when the server's word is
//! shown whatever it says. A change is such a word only where it asked what
//! neither the server's last word nor a change of its kind written before
//! it and not yet let go already asked: a reading from before the change,
//! or from before the server took it, may show those too. A change replaces
//! the one held of its kind and direction, so a slider dragged holds one
//! change, not each step. So the slider is not pulled back under the
//! person's hand by a reading older than the change, and what is shown is
//! the server's again within the bound. A change the server refuses is
//! said, and every change held let go ([`Shown::refused`]).

use std::time::Instant;

use super::{Published, Snapshot, Write, apply};

/// The name the client gives itself, as the daemon lists its clients.
pub const NAME: &str = "atomos-settingsd";

/// A change written and not yet shown by a reading.
#[derive(Debug, Clone)]
struct Held {
    /// The change.
    write: Write,
    /// When it was written.
    written: Instant,
    /// The changes of its kind and direction it replaced, and those they
    /// replaced, each once: written before it and not yet let go, the
    /// server may take them after the reading that shows it.
    replaced: Vec<Write>,
    /// Whether it asked what neither the state last read said nor a change
    /// it replaced asked: only then is a reading that shows it a word that
    /// the server took it.
    told: bool,
}

/// What is shown: the server's word with the changes held.
#[derive(Debug, Clone, Default)]
pub struct Shown {
    /// The changes held, oldest first: at most one of each kind and
    /// direction.
    held: Vec<Held>,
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

    /// A reading whole taken: the newest change it shows that asked what
    /// neither the server's last word nor a change it replaced asked, and
    /// every one before it, let go -- the server took them, as it takes
    /// them, in order -- but a port, which the server may take after the
    /// default written behind it, only by a reading that shows it. Whether
    /// what is shown changed.
    pub fn read(&mut self, read: Snapshot) -> bool {
        if self.read.as_ref() == Some(&read) {
            return false;
        }
        // One that asked what was already said -- as an unmuting does of a
        // device the last reading saw unmuted, before the muting held with
        // it was taken, or a muting again after a muting and an unmuting
        // not yet taken -- is shown by a reading from before it too, and
        // lets nothing go.
        if let Some(seen) = self
            .held
            .iter()
            .rposition(|held| held.told && shows(&read, &held.write))
        {
            let mut place = 0;
            self.held.retain(|held| {
                let kept = place > seen
                    || (matches!(held.write, Write::Port(..)) && !shows(&read, &held.write));
                place += 1;
                kept
            });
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
            let mut replaced = Vec::new();
            self.held.retain_mut(|older| {
                if !replaces(write, &older.write) {
                    return true;
                }
                for earlier in older.replaced.drain(..).chain([older.write.clone()]) {
                    if !replaced.contains(&earlier) {
                        replaced.push(earlier);
                    }
                }
                false
            });
            let told = !replaced.contains(write)
                && self.read.as_ref().is_none_or(|read| !shows(read, write));
            self.held.push(Held {
                write: write.clone(),
                written: now,
                replaced,
                told,
            });
        }
        self.shown();
    }

    /// When the change held longest was written; none where none is held.
    #[must_use]
    pub fn held(&self) -> Option<Instant> {
        self.held.first().map(|held| held.written)
    }

    /// Every change written before `before` let go, what the server said
    /// last shown in its place. Whether what is shown changed.
    pub fn settle(&mut self, before: Instant) -> bool {
        let shown = Published::of(self.snapshot.as_ref());
        self.held.retain(|held| held.written >= before);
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
            for held in &self.held {
                apply(&mut snapshot, &held.write);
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
        (Write::Port(newer, device, _), Write::Port(older, earlier, _)) => {
            newer == older && device == earlier
        }
        _ => false,
    }
}

/// Whether `read` shows `write` taken: what it publishes is the same with
/// the write taken into it. A change of a device nobody is shown shows at
/// once -- but a port, which the default written after it shows: it shows
/// where the device's active port is the one asked, or the device is gone.
fn shows(read: &Snapshot, write: &Write) -> bool {
    if let Write::Port(direction, name, port) = write {
        return read
            .named(*direction, name)
            .is_none_or(|device| device.port.as_ref() == Some(port));
    }
    let mut taken = read.clone();
    apply(&mut taken, write);
    Published::of(Some(&taken)) == Published::of(Some(read))
}

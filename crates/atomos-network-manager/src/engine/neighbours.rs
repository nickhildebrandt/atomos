// SPDX-License-Identifier: Apache-2.0

//! The neighbours an engine's link has heard of by LLDP (IEEE 802.1AB-2016
//! §9.2.7.7, the receive state machine's remote systems' data): each by its
//! MSAP identifier, until its time to live has passed since the frame that
//! last told it, or a frame of its says it leaves.
//!
//! The table is bounded, as anyone on the link chooses how many chassis it
//! claims to be: [`MOST`] neighbours at most, a frame of one more counted
//! and passed over until one leaves (the standard's `tooManyNeighbors`,
//! §9.2.7.7.4, which keeps the neighbours it has).

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use super::lldp::{Heard, Msap, Neighbour};

/// The most neighbours a link's table holds.
pub const MOST: usize = 32;

/// A change of the table, as the engine tells it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// A neighbour heard of first, or told otherwise than before.
    Present(Neighbour),
    /// A neighbour gone: left, or its time to live passed.
    Gone(Msap),
}

/// The neighbours of a link.
#[derive(Debug, Default)]
pub struct Neighbours {
    known: BTreeMap<Msap, (Neighbour, Instant)>,
    overflowed: u64,
}

impl Neighbours {
    /// What `heard`, a frame read at `now`, changes: none where it tells a
    /// neighbour as it was told before -- its time to live counted again
    /// from `now` --, where it is one more than [`MOST`], or where it says
    /// a neighbour leaves that the table does not hold.
    pub fn heard(&mut self, heard: Heard, now: Instant) -> Option<Change> {
        match heard {
            Heard::Leaving(msap) => self
                .known
                .remove(&msap)
                .map(|(neighbour, _)| Change::Gone(neighbour.msap)),
            Heard::Present(neighbour) => {
                let until = now + Duration::from_secs(u64::from(neighbour.time_to_live.get()));
                if let Some((known, expires)) = self.known.get_mut(&neighbour.msap) {
                    *expires = until;
                    if *known == neighbour {
                        return None;
                    }
                    known.clone_from(&neighbour);
                    return Some(Change::Present(neighbour));
                }
                if self.known.len() >= MOST {
                    self.overflowed += 1;
                    return None;
                }
                self.known
                    .insert(neighbour.msap.clone(), (neighbour.clone(), until));
                Some(Change::Present(neighbour))
            }
        }
    }

    /// The neighbours whose time to live has passed by `now`, taken away.
    pub fn expired(&mut self, now: Instant) -> Vec<Change> {
        let gone: Vec<Msap> = self
            .known
            .iter()
            .filter(|(_, (_, expires))| *expires <= now)
            .map(|(msap, _)| msap.clone())
            .collect();
        gone.into_iter()
            .map(|msap| {
                self.known.remove(&msap);
                Change::Gone(msap)
            })
            .collect()
    }

    /// When the next neighbour's time to live passes, where one is held.
    #[must_use]
    pub fn next_expiry(&self) -> Option<Instant> {
        self.known.values().map(|(_, expires)| *expires).min()
    }

    /// How many frames of a neighbour more than [`MOST`] were passed over.
    #[must_use]
    pub const fn overflowed(&self) -> u64 {
        self.overflowed
    }
}

impl Change {
    /// The key of the neighbour it changes.
    const fn msap(&self) -> &Msap {
        match self {
            Self::Present(neighbour) => &neighbour.msap,
            Self::Gone(msap) => msap,
        }
    }
}

/// `changes`, in the order they came, each neighbour's last alone: what a
/// turn of the engine tells, so that a reply holds one change for each
/// neighbour at most however often its frames changed it in the turn.
#[must_use]
pub fn latest(changes: impl IntoIterator<Item = Change>) -> Vec<Change> {
    let mut last: BTreeMap<Msap, (usize, Change)> = BTreeMap::new();
    for (order, change) in changes.into_iter().enumerate() {
        last.insert(change.msap().clone(), (order, change));
    }
    let mut kept: Vec<(usize, Change)> = last.into_values().collect();
    kept.sort_unstable_by_key(|(order, _)| *order);
    kept.into_iter().map(|(_, change)| change).collect()
}

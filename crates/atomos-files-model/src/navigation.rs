// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `nautilus`: `src/nautilus-window-slot.c`, `src/nautilus-window.c`; ported to Rust, at
//! most a bounded number of places kept before and after.
//!
//! Where a tab has been: the place it shows, the places before it that
//! Back walks and the places after it that Forward walks (GNOME
//! Files's back and forward lists, `src/nautilus-window-slot.c`), kept
//! whole when the tab is closed, to open again with it
//! (`NautilusNavigationState`, `src/nautilus-window.c`; the window keeps
//! the closed tabs by the kit's one policy, `atomos_desktop_kit::tabs`).
//!
//! Departure from upstream: a tab keeps at most [`MOST_PLACES_WALKED`]
//! places before and after the place shown, the oldest let go first,
//! where upstream's lists have no bound (memory bounded, R4.6).

use crate::location::Location;

/// The most places a tab's history keeps before and after the place
/// shown, together: Firefox's `browser.sessionhistory.max_entries`, the
/// entries it keeps of a tab.
pub const MOST_PLACES_WALKED: usize = 50;

/// A tab's history: the place it shows, and the places before and after
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Navigation {
    /// The places before the place shown, the nearest last.
    back: Vec<Location>,
    /// The place shown.
    place: Location,
    /// The places after the place shown, the nearest last.
    forward: Vec<Location>,
}

impl Navigation {
    /// A history of `place` alone.
    #[must_use]
    pub const fn new(place: Location) -> Self {
        Self {
            back: Vec::new(),
            place,
            forward: Vec::new(),
        }
    }

    /// The place shown.
    #[must_use]
    pub const fn place(&self) -> &Location {
        &self.place
    }

    /// Goes to `place`: the place shown becomes the nearest before it, and
    /// the places after it are let go, as a browser's history does; the
    /// oldest place before is let go where [`MOST_PLACES_WALKED`] are kept.
    /// Back and Forward only move places between the two lists, so the
    /// bound holds for both together.
    pub fn go(&mut self, place: Location) {
        let previous = std::mem::replace(&mut self.place, place);
        self.forward.clear();
        if self.back.len() == MOST_PLACES_WALKED {
            self.back.remove(0);
        }
        self.back.push(previous);
    }

    /// Goes back to the nearest place before; answers whether there was
    /// one.
    pub fn back(&mut self) -> bool {
        let Some(place) = self.back.pop() else {
            return false;
        };
        let previous = std::mem::replace(&mut self.place, place);
        self.forward.push(previous);
        true
    }

    /// Goes forward to the nearest place after; answers whether there was
    /// one.
    pub fn forward(&mut self) -> bool {
        let Some(place) = self.forward.pop() else {
            return false;
        };
        let previous = std::mem::replace(&mut self.place, place);
        self.back.push(previous);
        true
    }

    /// Whether a place is before the place shown.
    #[must_use]
    pub const fn can_go_back(&self) -> bool {
        !self.back.is_empty()
    }

    /// Whether a place is after the place shown.
    #[must_use]
    pub const fn can_go_forward(&self) -> bool {
        !self.forward.is_empty()
    }
}

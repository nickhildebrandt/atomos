// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/vte.cc), by Red Hat, Inc., Egmont Koblinger and
// Christian Persch, under the LGPL-3.0-or-later, conveyed under the
// GPL-3.0-or-later as section 2 of the LGPL lets; the notice is in this
// crate's ATTRIBUTION.md; changed for atomos as
// docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/vte.cc`; translated into Rust, the view's layout of
//! its rows and the swap of the arrow keys alone, always on where VTE has
//! properties to turn them off.
//!
//! What the view and the daemon ask of the terminal about its
//! bidirectional text: the layout of the rows the view shows, and whether
//! the keys Left and Right are swapped at the cursor.

use super::Terminal;
use super::settings::{BIDI_FLAG_AUTO, BIDI_FLAG_IMPLICIT, BIDI_FLAG_RTL};
use crate::bidi::BidiRow;
use crate::modes::PrivateMode;
use crate::ringview::RingView;

impl Terminal {
    /// Lays out `count` rows (at least one) of the screen shown for the
    /// view, from the row `first`, numbered from the screen's top as
    /// [`Terminal::row`] numbers them -- a negative one in the history,
    /// whose rows it thaws to read (VTE's `m_ringview` set up before the
    /// rows are drawn). Bidi and the
    /// joining of letters are always on: VTE's properties `enable-bidi`
    /// and `enable-shaping`, which GNOME's terminals leave on, are not
    /// taken. Its callers: the Console's view, once it is built (roadmap
    /// M22.593), and the crate's own `tests/bidi.rs`.
    pub fn update_ring_view(&mut self, view: &mut RingView, first: i64, count: usize) {
        let width = u16::try_from(self.state.column_count).unwrap_or(u16::MAX);
        let delta = self.state.screen().insert_delta;
        let (ring, clusters) = self.state.ring_and_clusters();
        view.update(ring, clusters, width, first, delta, count);
    }

    /// Whether the keys Left and Right, and those of the keypad, are to be
    /// sent swapped: with mode 1243 set, as it is at the start, where the
    /// cursor's paragraph is right to left, set so or detected so (VTE's
    /// keypress handling under `VTE_BIDI_SWAP_ARROW_KEYS`). Its callers: the
    /// terminal's daemon, once it is built (roadmap M22.593), and the
    /// crate's own `tests/bidi.rs`.
    #[must_use]
    pub fn swaps_arrow_keys(&mut self) -> bool {
        if !self
            .state
            .modes_private
            .get(PrivateMode::VteBidiSwapArrowKeys)
        {
            return false;
        }
        let screen = self.state.screen();
        let (cursor, top) = (screen.cursor.row, screen.insert_delta);
        // VTE makes the cursor's row first (`ensure_row`); here every feed
        // ends with it made (`update_insert_delta`). Where it is not there,
        // it is answered as the row `ensure_row` makes: empty, with the
        // terminal's flags, whose detection falls back to the direction set.
        let Some(row) = self.state.find_row_data(cursor) else {
            return self.state.bidi_flags() & BIDI_FLAG_RTL != 0;
        };
        let flags = row.bidi_flags;
        let detected = BIDI_FLAG_IMPLICIT | BIDI_FLAG_AUTO;
        if flags & detected != detected {
            return flags & BIDI_FLAG_RTL != 0;
        }
        // Detected: the algorithm says, on a view of the cursor's row
        // alone, whatever the view shows.
        let mut view = RingView::new();
        let first = cursor - top;
        self.update_ring_view(&mut view, first, 1);
        view.row(first).is_some_and(BidiRow::base_is_rtl)
    }
}

#[cfg(test)]
mod tests {
    use crate::terminal::{Size, Terminal};

    /// Verifies: REQ-TERMINAL-20. Technique: boundary (the cursor below
    /// the ring's newest row, a state no feed leaves, under detection with
    /// the direction set right to left and left to right). Oracle: VTE
    /// 0.80.1's vte.cc (the keypress handling makes the cursor's row with
    /// the terminal's flags, `ensure_row`, and an empty paragraph is
    /// detected as the direction set).
    #[test]
    fn a_cursor_without_a_row_swaps_as_the_row_vte_makes_for_it() {
        for (input, swapped) in [("\x1b[?2501h\x1b[2 k", true), ("\x1b[?2501h", false)] {
            let mut terminal = Terminal::new(Size::new(8, 8).unwrap(), 0);
            terminal.feed(input.as_bytes());
            let rows = terminal.state.screen().ring.next();
            terminal.state.screen_mut().cursor.row += 3;
            assert_eq!(terminal.state.screen().ring.next(), rows, "no row made");
            assert!(
                terminal
                    .state
                    .find_row_data(terminal.state.screen().cursor.row)
                    .is_none()
            );
            assert_eq!(terminal.swaps_arrow_keys(), swapped, "{input:?}");
        }
    }
}

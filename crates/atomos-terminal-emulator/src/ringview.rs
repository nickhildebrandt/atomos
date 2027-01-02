// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/ringview.cc, src/ringview.hh, src/vtedefines.hh), by
// Egmont Koblinger, under the LGPL-3.0-or-later, conveyed under the
// GPL-3.0-or-later as section 2 of the LGPL lets; the notice is in this
// crate's ATTRIBUTION.md; changed for atomos as
// docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/ringview.cc`, `src/ringview.hh`, `src/vtedefines.hh`;
//! translated into Rust, the writable rows read in the ring where VTE
//! copies them, a frozen row thawed from the history and copied as VTE
//! copies it, and laid out anew at each update where VTE keeps a mark of
//! being out of date.
//!
//! The rows a view shows, with what showing them needs beyond the
//! emulation: each row's bidirectional layout ([`BidiRow`]). It is worked
//! out when the rows are about to be shown, not as they change, and reads
//! the rows around them up to the ends of their paragraphs -- no further
//! than [`PARAGRAPH_LENGTH_MAX`] rows each way.

use crate::bidi::{BidiRow, Paragraph};
use crate::cluster::Clusters;
use crate::ring::Ring;
use crate::row::Row;

/// The most rows of context read on each side of the rows shown, and the
/// most rows a paragraph is resolved as one by the algorithm: a longer one
/// is shown explicitly, whichever part of it a view shows (VTE's
/// `VTE_RINGVIEW_PARAGRAPH_LENGTH_MAX`).
pub const PARAGRAPH_LENGTH_MAX: usize = 500;

/// The layout of the rows a view shows (VTE's `RingView`). Its callers:
/// the Console's view of the terminal, once it is built (roadmap M22.593),
/// and the crate's own `tests/bidi.rs`, which tests its boundary.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RingView {
    /// The number of the first row shown, as the caller numbers rows.
    first: i64,
    /// Each row's layout, from the first.
    rows: Vec<BidiRow>,
}

impl RingView {
    /// A view of no rows.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The layout of the row `row`, numbered as the last update numbered
    /// them; none for a row it did not lay out (VTE's `get_bidirow`).
    #[must_use]
    pub fn row(&self, row: i64) -> Option<&BidiRow> {
        usize::try_from(row.checked_sub(self.first)?)
            .ok()
            .and_then(|at| self.rows.get(at))
    }

    /// Lays out `count` rows (at least one) of `ring`, of `width` columns,
    /// from the row numbered `first`, which is the ring's row `first +
    /// delta`; their cells' clusters are those of `clusters` (VTE's
    /// `set_rows`, `set_width` and `update` at once). The paragraphs'
    /// wraps are read from the rows' records; a row of the history the
    /// layout takes in is thawed to be read and copied, a writable one read
    /// where it is.
    pub(crate) fn update(
        &mut self,
        ring: &mut Ring,
        clusters: &mut Clusters,
        width: u16,
        first: i64,
        delta: i64,
        count: usize,
    ) {
        let count = count.max(1);
        self.first = first;
        self.rows.resize_with(count, BidiRow::default);
        let start = first.saturating_add(delta);
        let count_rows = i64::try_from(count).unwrap_or(i64::MAX);
        let end = start.saturating_add(count_rows);
        let held =
            |ring: &Ring, position: i64| u64::try_from(position).is_ok_and(|at| ring.contains(at));
        let wraps = |ring: &mut Ring, position: i64| {
            u64::try_from(position).is_ok_and(|at| ring.is_soft_wrapped(at))
        };
        // The first row of the topmost paragraph, at most the bound above.
        let mut top = start;
        for _ in 0..PARAGRAPH_LENGTH_MAX {
            if !top.checked_sub(1).is_some_and(|above| wraps(ring, above)) {
                break;
            }
            top -= 1;
        }
        // The rows from there to the end of the last paragraph shown, at
        // most the bound below.
        let limit = end.saturating_add(i64::try_from(PARAGRAPH_LENGTH_MAX).unwrap_or(0));
        let mut stop = top;
        while stop < limit {
            let wrapped = held(ring, stop) && wraps(ring, stop);
            stop += 1;
            if stop >= end && !wrapped {
                break;
            }
        }
        // The frozen rows among them, thawed and copied first; then every
        // row read where it is held.
        let writable = i64::try_from(ring.writable()).unwrap_or(i64::MAX);
        let thawed: Vec<Option<Row>> = (top..stop.min(writable))
            .map(|position| {
                u64::try_from(position)
                    .ok()
                    .and_then(|at| ring.index(at, clusters).cloned())
            })
            .collect();
        let ring = &*ring;
        let rows: Vec<Option<&Row>> = (top..stop)
            .map(|position| {
                let at = usize::try_from(position - top).ok();
                if position < writable {
                    at.and_then(|at| thawed.get(at)).and_then(Option::as_ref)
                } else {
                    u64::try_from(position)
                        .ok()
                        .and_then(|at| ring.writable_index(at))
                }
            })
            .collect();
        let clusters = &*clusters;
        // Each paragraph: a row and those it wraps softly into, the last
        // row read ending one.
        let skipped = usize::try_from(start - top).unwrap_or(0);
        let mut from = 0;
        for index in 0..rows.len() {
            let ends = index + 1 == rows.len()
                || !rows
                    .get(index)
                    .copied()
                    .flatten()
                    .is_some_and(|data| data.soft_wrapped);
            if !ends {
                continue;
            }
            let shown_from = skipped.saturating_sub(from);
            let layouts = self
                .rows
                .get_mut(from.saturating_sub(skipped).min(count)..)
                .unwrap_or_default();
            Paragraph {
                rows: rows.get(from..=index).unwrap_or_default(),
                shown_from,
                layouts,
                clusters,
                width,
            }
            .run();
            from = index + 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::RingView;
    use crate::cell::Cell;
    use crate::cluster::Clusters;
    use crate::ring::Ring;

    /// Verifies: REQ-TERMINAL-19. Technique: boundary (a view of no rows
    /// asked for, a row above it and below it). Oracle: VTE 0.80.1's
    /// ringview.cc (at least one row, which VTE forces; `get_bidirow`
    /// within the rows set).
    #[test]
    fn a_view_lays_out_at_least_one_row_and_only_its_own() {
        let mut clusters = Clusters::new();
        let mut ring = Ring::new(10);
        let hebrew = Cell {
            c: u32::from('\u{5d0}'),
            ..Cell::BASIC
        };
        let row = ring.append(1, &mut clusters).expect("a ring takes a row");
        row.append(hebrew);
        row.append(hebrew);
        let mut view = RingView::new();
        assert_eq!(view.row(0), None);
        view.update(&mut ring, &mut clusters, 3, 5, -5, 0);
        assert_eq!(view.row(4), None);
        assert_eq!(view.row(6), None);
        let layout = view.row(5).expect("the one row laid out");
        assert_eq!(
            (layout.vis2log(0), layout.vis2log(1), layout.vis2log(2)),
            (1, 0, 2)
        );
    }
}

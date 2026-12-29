// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/workspace.js`; ported to Rust, a layout's gain and loss compared
//! by their magnitudes.
//!
//! The overview's windows laid out side by side: gnome-shell's
//! `UnalignedLayoutStrategy` and `WorkspaceLayout._createBestLayout`
//! (`workspace.js`).
//!
//! Windows are sorted top to bottom into rows of about equal width, each
//! row sorted left to right, so that a window travels as little as it can
//! from its place to its slot. Each window is scaled by the same factor,
//! but a short one a little less (from 1.5 times for a window of no
//! height to 1 for one as tall as the output), so that a calculator stays
//! readable beside a browser. One row is tried, then two, and so on, while
//! a row more gives a larger scale or fills more of the area; no window is
//! ever shown larger than 95 % of its size. A single row is centred
//! vertically; in several, each window stands on its row's bottom.

use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};

/// The largest a window is shown in the overview, as a share of its size
/// (`WINDOW_PREVIEW_MAXIMUM_SCALE`).
pub(super) const MAXIMUM_SCALE: f64 = 0.95;

/// The space between two windows, and between two rows: the window
/// picker's `spacing` (6 pixels, `$base_padding`) and the largest part of
/// a preview's chrome beyond its window (`_adjustSpacingAndPadding`): half
/// the close button, 42 pixels tall with its padding and border, and the 5
/// pixels a hovered preview grows by (`chromeHeights`), 26 pixels.
pub(super) const SPACING: f64 = 32.0;

/// How much a larger scale weighs against more of the area filled
/// (`LAYOUT_SCALE_WEIGHT`, `LAYOUT_SPACE_WEIGHT`).
const SCALE_WEIGHT: f64 = 1.0;
const SPACE_WEIGHT: f64 = 0.1;

/// One row of the layout.
#[derive(Debug, Clone, Default)]
struct Row {
    /// The windows, by their index in the input.
    windows: Vec<usize>,
    full_width: f64,
    full_height: f64,
}

/// A layout of so many rows.
#[derive(Debug, Clone)]
struct Layout {
    rows: Vec<Row>,
    grid_width: f64,
    grid_height: f64,
    columns: usize,
}

/// The slot of each of `windows`, their window geometries on the output,
/// in `area`, on an output `output_height` tall: in the order given.
/// Nothing where there is no window or no area.
#[must_use]
pub(super) fn slots(
    windows: &[Rectangle<Logical>],
    area: Rectangle<Logical>,
    output_height: i32,
) -> Vec<Rectangle<Logical>> {
    if windows.is_empty() || area.size.width <= 0 || area.size.height <= 0 {
        return Vec::new();
    }
    let boxes: Vec<Rect> = windows.iter().map(|window| Rect::of(*window)).collect();
    let height = f64::from(output_height.max(1));
    let area = Rect::of(area);
    let mut best: Option<(Layout, f64, f64)> = None;
    let mut last_columns = 0;
    for rows in 1..=boxes.len() {
        let columns = boxes.len().div_ceil(rows);
        if columns == last_columns {
            break;
        }
        let layout = layout(&boxes, rows, height);
        let (scale, space) = scale_and_space(&layout, area);
        if let Some((_, best_scale, best_space)) = &best
            && !better(*best_scale, *best_space, scale, space)
        {
            break;
        }
        best = Some((layout, scale, space));
        last_columns = columns;
    }
    best.map_or_else(Vec::new, |(layout, scale, _)| {
        place(&layout, scale, &boxes, area, height)
    })
}

/// A rectangle in real numbers.
#[derive(Debug, Clone, Copy)]
struct Rect {
    x: f64,
    y: f64,
    width: f64,
    height: f64,
}

impl Rect {
    fn of(rect: Rectangle<Logical>) -> Self {
        Self {
            x: f64::from(rect.location.x),
            y: f64::from(rect.location.y),
            width: f64::from(rect.size.width.max(1)),
            height: f64::from(rect.size.height.max(1)),
        }
    }

    fn centre(self) -> (f64, f64) {
        (self.x + self.width / 2.0, self.y + self.height / 2.0)
    }
}

/// The scale a window `height` tall gets beyond the layout's: from 1.5 for
/// none to 1 for one as tall as the output (`_computeWindowScale`).
fn window_scale(window: Rect, output_height: f64) -> f64 {
    let ratio = (window.height / output_height).min(1.0);
    1.5 + (1.0 - 1.5) * ratio
}

/// `computeLayout`: the windows in `rows` rows of about equal width.
fn layout(boxes: &[Rect], rows: usize, output_height: f64) -> Layout {
    let total: f64 = boxes
        .iter()
        .map(|window| window.width * window_scale(*window, output_height))
        .sum();
    #[expect(
        clippy::cast_precision_loss,
        reason = "a count of rows is far below 2^52"
    )]
    let ideal = total / rows as f64;
    let mut sorted: Vec<usize> = (0..boxes.len()).collect();
    sorted.sort_by(|one, other| boxes[*one].centre().1.total_cmp(&boxes[*other].centre().1));
    let mut built = Vec::with_capacity(rows);
    let mut next = 0;
    for index in 0..rows {
        let mut row = Row::default();
        while let Some(&window) = sorted.get(next) {
            let scale = window_scale(boxes[window], output_height);
            let width = boxes[window].width * scale;
            let height = boxes[window].height * scale;
            row.full_height = row.full_height.max(height);
            if keep_same_row(&row, width, ideal) || index == rows - 1 {
                row.windows.push(window);
                row.full_width += width;
                next += 1;
            } else {
                break;
            }
        }
        row.windows
            .sort_by(|one, other| boxes[*one].centre().0.total_cmp(&boxes[*other].centre().0));
        built.push(row);
    }
    let widest = built
        .iter()
        .max_by(|one, other| one.full_width.total_cmp(&other.full_width))
        .cloned()
        .unwrap_or_default();
    Layout {
        grid_height: built.iter().map(|row| row.full_height).sum(),
        rows: built,
        grid_width: widest.full_width,
        columns: widest.windows.len(),
    }
}

/// `_keepSameRow`: whether a window `width` wide joins `row`.
fn keep_same_row(row: &Row, width: f64, ideal: f64) -> bool {
    if row.full_width + width <= ideal {
        return true;
    }
    let old = row.full_width / ideal;
    let new = (row.full_width + width) / ideal;
    (1.0 - new).abs() < (1.0 - old).abs()
}

/// `computeScaleAndSpace`: the layout's scale in `area`, and how much of
/// the area it fills.
fn scale_and_space(layout: &Layout, area: Rect) -> (f64, f64) {
    let horizontal = gaps(layout.columns) * SPACING;
    let vertical = gaps(layout.rows.len()) * SPACING;
    let scale = ((area.width - horizontal) / layout.grid_width)
        .min((area.height - vertical) / layout.grid_height)
        .clamp(0.0, MAXIMUM_SCALE);
    let width = layout.grid_width * scale + horizontal;
    let height = layout.grid_height * scale + vertical;
    (scale, (width * height) / (area.width * area.height))
}

/// The gaps between `count` things in a line.
fn gaps(count: usize) -> f64 {
    #[expect(
        clippy::cast_precision_loss,
        reason = "a count of windows is far below 2^52"
    )]
    let gaps = count.saturating_sub(1) as f64;
    gaps
}

/// `_isBetterScaleAndSpace`, with its defect fixed: a gain in one and a
/// loss in the other are weighed by their sizes. gnome-shell compares the
/// signed values, so a positive gain always beats a negative loss, and a
/// layout won even when the room it lost far outweighed the scale it won.
fn better(old_scale: f64, old_space: f64, scale: f64, space: f64) -> bool {
    let space_power = ((space - old_space) * SPACE_WEIGHT).abs();
    let scale_power = ((scale - old_scale) * SCALE_WEIGHT).abs();
    if scale > old_scale && space > old_space {
        true
    } else if scale > old_scale {
        scale_power > space_power
    } else {
        space > old_space && space_power > scale_power
    }
}

/// `computeWindowSlots`: each window's slot, in the input's order.
fn place(
    layout: &Layout,
    scale: f64,
    boxes: &[Rect],
    area: Rect,
    output_height: f64,
) -> Vec<Rectangle<Logical>> {
    let row_width = |row: &Row| row.full_width * scale;
    let row_height = |row: &Row| row.full_height * scale;
    let height_alone: f64 = layout.rows.iter().map(row_height).sum();
    let vertical = gaps(layout.rows.len()) * SPACING;
    let extra_vertical = ((area.height - vertical) / height_alone).min(1.0);
    let mut compensation = 0.0;
    let mut y = 0.0;
    let mut rows = Vec::with_capacity(layout.rows.len());
    for row in &layout.rows {
        let horizontal = gaps(row.windows.len()) * SPACING;
        let extra_horizontal = ((area.width - horizontal) / row_width(row)).min(1.0);
        let extra = if extra_horizontal < extra_vertical {
            compensation += (extra_vertical - extra_horizontal) * row_height(row);
            extra_horizontal
        } else {
            extra_vertical
        };
        let x = area.x + ((area.width - (row_width(row) * extra + horizontal)).max(0.0) / 2.0);
        let row_y = area.y + ((area.height - (height_alone + vertical)).max(0.0) / 2.0) + y;
        y += row_height(row) * extra + SPACING;
        rows.push((x, row_y, extra));
    }
    compensation /= 2.0;
    let mut slots = vec![Rectangle::default(); boxes.len()];
    for (row, (row_x, row_y, extra)) in layout.rows.iter().zip(rows) {
        let row_y = row_y + compensation;
        let height = row_height(row) * extra;
        let mut x = row_x;
        for window in &row.windows {
            let full = boxes[*window];
            let cell = scale * window_scale(full, output_height) * extra;
            let (cell_width, cell_height) = (full.width * cell, full.height * cell);
            let shown = cell.min(MAXIMUM_SCALE);
            let (width, height_shown) = (full.width * shown, full.height * shown);
            let slot_x = x + (cell_width - width) / 2.0;
            let slot_y = if layout.rows.len() == 1 {
                row_y + (height - height_shown) / 2.0
            } else {
                row_y + height - cell_height
            };
            slots[*window] = Rectangle::new(
                Point::new(pixel(slot_x.floor()), pixel(slot_y.floor())),
                Size::new(pixel(width.round()), pixel(height_shown.round())),
            );
            x += cell_width + SPACING;
        }
    }
    slots
}

/// A real number of pixels as a whole one, held to `i32`.
fn pixel(value: f64) -> i32 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "held to the range of i32 first"
    )]
    let whole = value.clamp(f64::from(i32::MIN), f64::from(i32::MAX)) as i32;
    whole
}

#[cfg(test)]
mod tests {
    use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
    use proptest::prelude::*;

    use super::{MAXIMUM_SCALE, better, slots};

    fn rect(x: i32, y: i32, width: i32, height: i32) -> Rectangle<Logical> {
        Rectangle::new(Point::new(x, y), Size::new(width, height))
    }

    const AREA: Rectangle<Logical> = Rectangle::new(Point::new(0, 100), Size::new(1280, 560));

    #[test]
    fn nothing_is_laid_out_without_windows_or_area() {
        assert_eq!(slots(&[], AREA, 800), Vec::new());
        assert_eq!(
            slots(&[rect(0, 0, 10, 10)], rect(0, 0, 0, 10), 800),
            Vec::new()
        );
    }

    #[test]
    fn one_window_is_centred_and_never_larger_than_it_is_shown_at_most() {
        let window = rect(100, 100, 400, 300);
        let laid = slots(&[window], AREA, 800);
        assert_eq!(laid.len(), 1);
        let slot = laid[0];
        // A small window is not grown past 95 % of its size.
        assert_eq!(slot.size, Size::new(380, 285));
        assert_eq!(
            slot.location,
            Point::new((1280 - 380) / 2, 100 + (560 - 285) / 2)
        );
    }

    #[test]
    fn two_windows_side_by_side_keep_their_left_to_right_order() {
        let left = rect(0, 0, 1280, 800);
        let right = rect(700, 50, 500, 400);
        // Given right first: the slots come back in the order given.
        let laid = slots(&[right, left], AREA, 800);
        assert!(laid[1].location.x < laid[0].location.x, "{laid:?}");
        // One row: both centred vertically, to the pixel each is floored
        // and rounded to.
        let centre = |slot: Rectangle<Logical>| slot.location.y * 2 + slot.size.height;
        assert!((centre(laid[0]) - centre(laid[1])).abs() <= 2, "{laid:?}");
    }

    #[test]
    fn many_windows_take_several_rows_and_stand_on_their_row_s_bottom() {
        let windows: Vec<_> = (0..6)
            .map(|index| rect(index * 40, index * 60, 900, 600))
            .collect();
        let laid = slots(&windows, AREA, 800);
        let mut tops: Vec<i32> = laid.iter().map(|slot| slot.location.y).collect();
        tops.sort_unstable();
        tops.dedup();
        assert!(tops.len() >= 2, "{laid:?}");
    }

    #[test]
    fn four_windows_alike_take_two_rows_of_two() {
        let windows = [rect(0, 0, 900, 600); 4];
        let laid = slots(&windows, AREA, 800);
        let mut tops: Vec<i32> = laid.iter().map(|slot| slot.location.y).collect();
        let mut lefts: Vec<i32> = laid.iter().map(|slot| slot.location.x).collect();
        tops.sort_unstable();
        tops.dedup();
        lefts.sort_unstable();
        lefts.dedup();
        assert_eq!((tops.len(), lefts.len()), (2, 2), "{laid:?}");
    }

    #[test]
    fn a_tall_window_in_a_wide_short_area_is_held_by_its_height() {
        let area = rect(0, 0, 1280, 200);
        let laid = slots(&[rect(0, 0, 400, 800)], area, 800);
        let slot = laid[0];
        assert!(slot.size.height <= 200, "{slot:?}");
        assert!(slot.location.y >= 0 && slot.location.y + slot.size.height <= 200);
        // Centred across the width it does not fill.
        let centre = slot.location.x * 2 + slot.size.width;
        assert!((centre - 1280).abs() <= 2, "{slot:?}");
    }

    #[test]
    fn a_row_with_more_gaps_than_the_widest_is_narrowed_to_fit() {
        // A wide window above three that are as wide together: the scale is
        // the wide one's, and the three's gaps would push them off the area
        // at it, so their row alone is laid out smaller.
        let area = rect(0, 0, 1280, 2000);
        let windows = [
            rect(0, 0, 2000, 300),
            rect(0, 1000, 660, 300),
            rect(700, 1000, 660, 300),
            rect(1400, 1000, 660, 300),
        ];
        let laid = slots(&windows, area, 800);
        let row = &laid[1..];
        assert!(
            row.iter().all(|slot| slot.location.y == row[0].location.y),
            "{laid:?}"
        );
        assert!(laid[0].location.y < row[0].location.y, "{laid:?}");
        let right = row[2].location.x + row[2].size.width;
        assert!(row[0].location.x >= 0 && right <= 1280, "{laid:?}");
        // Narrower than the wide window's scale would make them.
        assert!(
            row[0].size.width * 2000 < laid[0].size.width * 660,
            "{laid:?}"
        );
    }

    #[test]
    fn a_layout_is_better_by_scale_much_more_than_by_space() {
        // Larger and roomier.
        assert!(better(0.5, 0.5, 0.6, 0.6));
        // Larger alone: better where the scale won outweighs the room lost,
        // the room at a tenth of the scale's weight; gnome-shell took the
        // second too, comparing the signed values.
        assert!(better(0.5, 0.5, 0.6, 0.0));
        assert!(!better(0.5, 0.5, 0.51, -10.0));
        // Roomier alone: better where the room won outweighs the scale
        // lost.
        assert!(better(0.5, 0.5, 0.49, 1.5));
        assert!(!better(0.5, 0.5, 0.0, 0.51));
        // Neither.
        assert!(!better(0.5, 0.5, 0.4, 0.4));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_slot_is_inside_the_area_no_two_overlap_and_none_is_grown(
            windows in proptest::collection::vec(
                (-2000_i32..4000, -2000_i32..4000, 1_i32..4000, 1_i32..3000),
                1..12,
            ),
            (width, height) in (800_i32..4000, 400_i32..3000),
        ) {
            let windows: Vec<_> = windows
                .into_iter()
                .map(|(x, y, width, height)| rect(x, y, width, height))
                .collect();
            let area = rect(10, 20, width, height);
            let laid = slots(&windows, area, height);
            prop_assert_eq!(laid.len(), windows.len());
            for (slot, window) in laid.iter().zip(&windows) {
                prop_assert!(slot.location.x >= area.location.x - 1, "{slot:?} {area:?}");
                prop_assert!(slot.location.y >= area.location.y - 1, "{slot:?} {area:?}");
                prop_assert!(slot.location.x + slot.size.width <= area.location.x + width + 1);
                prop_assert!(slot.location.y + slot.size.height <= area.location.y + height + 1);
                let largest = f64::from(window.size.width) * MAXIMUM_SCALE;
                prop_assert!(f64::from(slot.size.width) <= largest + 1.0);
            }
            for (index, one) in laid.iter().enumerate() {
                for other in &laid[index + 1..] {
                    // The extent shared on each axis; negative where apart.
                    let across = (one.location.x + one.size.width)
                        .min(other.location.x + other.size.width)
                        - one.location.x.max(other.location.x);
                    let down = (one.location.y + one.size.height)
                        .min(other.location.y + other.size.height)
                        - one.location.y.max(other.location.y);
                    prop_assert!(across <= 1 || down <= 1, "{one:?} {other:?}");
                }
            }
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! GTK's flow box (`gtkflowbox.c`, GTK 4.18), its lines horizontal: the
//! items fill a line, then wrap to the next, in columns aligned from line
//! to line. A line holds as many items as fit at their natural widths,
//! between the fewest and the most it may hold; each column is as wide as
//! its widest item, the room left brought to the naturals and then, where
//! the items fill their lines, shared equally. Each line is as tall as its
//! tallest item at its column's width, and the lines share the height as
//! the items share a line.
//!
//! As in GTK, a line's columns are counted from what the flow box is
//! told, not from its items: the natural width of three items in a flow
//! box of seven a line holds six spacings, and the columns no item fills
//! take their share of the room left. Where the items are aligned to the
//! end, the last line's lie under the last columns, which are measured
//! with them there.
//!
//! Two of GTK's ways are not copied. Where items aligned to the end all
//! lie on one line, GTK starts them without the spacing of the empty
//! columns before them, off the columns it measured them in; here they
//! lie under those columns, as on a last line of several. And GTK
//! measures a line's height at widths its items are not given -- their
//! columns' natural shares, a pixel more for the first few -- where here
//! each is measured at the width it is given: the two differ only where
//! an item's height depends on its width.

use crate::content::{largest, total};
use crate::distribution;
use crate::measure;
use crate::pass::{Child, Context};
use crate::{
    Alignment, Breakpoint, Direction, Extent, Height, NodeId, Rectangle, Size, Tree, Wrap,
};

/// How a width is shared: the items a line holds, each column's width,
/// where the first column starts, and whether the last line's items lie
/// under the last columns.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Plan {
    /// The width of each column, as many as a line holds.
    widths: Vec<i32>,
    /// Where the first column starts: in the room the columns leave, as
    /// the items are aligned in it.
    start: i32,
    /// Whether the last line's items lie under the last columns: where the
    /// items are aligned to the end.
    shifted: bool,
}

impl Plan {
    /// The items a line holds.
    fn columns(&self) -> usize {
        self.widths.len().max(1)
    }

    /// The column the item at `index` of `count` lies in.
    fn column(&self, index: usize, count: usize) -> usize {
        column(index, count, self.columns(), self.shifted)
    }

    /// Where the column `column` starts, and its width, with `spacing`
    /// between two.
    fn span(&self, column: usize, spacing: i32) -> (i32, i32) {
        let x = self.start.saturating_add(total(
            self.widths
                .iter()
                .take(column)
                .map(|width| width.saturating_add(spacing)),
        ));
        (x, self.widths.get(column).copied().unwrap_or(0))
    }
}

/// The count `count` as a length's factor.
fn factor(count: usize) -> i32 {
    i32::try_from(count).unwrap_or(i32::MAX)
}

/// The fewest and the most items a line holds: one at least, and never
/// fewer at most than at least.
fn limits(wrap: &Wrap) -> (usize, usize) {
    let fewest = usize::from(wrap.minimum_per_line.max(1));
    (fewest, usize::from(wrap.maximum_per_line).max(fewest))
}

/// The column the item at `index` of `count` lies in, in lines of
/// `columns`: the last line's items under the last columns where they are
/// `shifted` to the end.
fn column(index: usize, count: usize, columns: usize, shifted: bool) -> usize {
    let columns = columns.max(1);
    let rest = count % columns;
    if shifted && rest != 0 && index >= count - rest {
        index % columns + columns - rest
    } else {
        index % columns
    }
}

/// The width of each of `columns` columns: the widest item that lies in
/// it, the last line's items under the last columns where they are
/// `shifted` to the end.
fn aligned(extents: &[Extent], columns: usize, shifted: bool) -> Vec<Extent> {
    let mut widths = vec![Extent::default(); columns.max(1)];
    for (index, extent) in extents.iter().enumerate() {
        // A column is less than `columns` (`column`).
        let width = &mut widths[column(index, extents.len(), columns, shifted)];
        *width = Extent::new(
            width.minimum.max(extent.minimum),
            width.natural.max(extent.natural),
        );
    }
    widths
}

/// A line of `columns` columns' extent: theirs and the spacing between
/// them, the last line's items under the last columns where they are
/// `shifted` to the end.
fn line(wrap: &Wrap, extents: &[Extent], columns: usize, shifted: bool) -> Extent {
    let spaces = wrap
        .item_spacing
        .saturating_mul(factor(columns.saturating_sub(1)));
    if wrap.homogeneous {
        let widest = largest(extents);
        Extent::new(
            widest
                .minimum
                .saturating_mul(factor(columns))
                .saturating_add(spaces),
            widest
                .natural
                .saturating_mul(factor(columns))
                .saturating_add(spaces),
        )
    } else {
        let widths = aligned(extents, columns, shifted);
        Extent::new(
            total(widths.iter().map(|width| width.minimum)).saturating_add(spaces),
            total(widths.iter().map(|width| width.natural)).saturating_add(spaces),
        )
    }
}

/// How the items of `extents` share `room`.
fn plan(wrap: &Wrap, extents: &[Extent], room: i32) -> Plan {
    let (fewest, most) = limits(wrap);
    let widest = largest(extents);
    let spacing = wrap.item_spacing;
    let shifted = wrap.item_alignment == Alignment::End;
    // GTK's count: as many items at the widest natural width as fit.
    let mut columns = if widest.natural <= 0 {
        most
    } else {
        let (room, natural, spacing) = (
            i64::from(room),
            i64::from(widest.natural),
            i64::from(spacing),
        );
        let fit = room / (natural + spacing).max(1);
        let fit = if fit * spacing + (fit + 1) * natural <= room {
            fit + 1
        } else {
            fit
        };
        usize::try_from(fit).unwrap_or(0).clamp(fewest, most)
    };
    let mut widths = if wrap.homogeneous {
        let mut item = (room - spacing * factor(columns - 1)) / factor(columns);
        if !wrap.item_alignment.fills() {
            item = item.min(widest.natural);
        }
        vec![item.max(0); columns]
    } else {
        // GTK's fit of aligned columns: one more item a line while the
        // line is narrower than the room and its aligned natural widths
        // with one more still fit.
        let mut natural = line(wrap, extents, columns, shifted).natural;
        while natural < room && columns < most {
            let wider = line(wrap, extents, columns + 1, shifted).natural;
            if wider > room {
                break;
            }
            columns += 1;
            natural = wider;
        }
        let spaces = spacing * factor(columns - 1);
        distribution::natural(
            room - spaces,
            &aligned(extents, columns, shifted),
            &vec![false; columns],
        )
    };
    let spaces = spacing * factor(columns - 1);
    let left = room
        .saturating_sub(spaces)
        .saturating_sub(total(widths.iter().copied()))
        .max(0);
    let start = match wrap.item_alignment {
        Alignment::Fill | Alignment::BaselineFill => {
            for (width, extra) in widths.iter_mut().zip(distribution::equal(left, columns)) {
                *width += extra;
            }
            0
        }
        Alignment::Start => 0,
        Alignment::Centre | Alignment::BaselineCentre => left / 2,
        Alignment::End => left,
    };
    Plan {
        widths,
        start,
        shifted,
    }
}

/// The shown items' widths.
fn extents(tree: &mut Tree, shown: &[NodeId], breakpoint: Option<Breakpoint>) -> Vec<Extent> {
    shown
        .iter()
        .map(|&child| measure::width(tree, child, breakpoint))
        .collect()
}

/// The least and natural height of each line, each item at its column's
/// width; every line as tall as the tallest where the items are
/// homogeneous.
fn lines(
    tree: &mut Tree,
    wrap: &Wrap,
    shown: &[NodeId],
    breakpoint: Option<Breakpoint>,
    plan: &Plan,
) -> Vec<Extent> {
    let columns = plan.columns();
    let mut lines = vec![Extent::default(); shown.len().div_ceil(columns)];
    for (index, &child) in shown.iter().enumerate() {
        let (_, width) = plan.span(plan.column(index, shown.len()), wrap.item_spacing);
        let height = measure::height(tree, child, breakpoint, width).extent;
        let line = &mut lines[index / columns];
        *line = largest(&[*line, height]);
    }
    if wrap.homogeneous {
        let tallest = largest(&lines);
        lines.fill(tallest);
    }
    lines
}

/// The flow box's least and natural width: a line of the fewest items it
/// may hold at their least widths, and of the most at their natural ones.
pub(crate) fn width(
    tree: &mut Tree,
    wrap: &Wrap,
    children: &[NodeId],
    breakpoint: Option<Breakpoint>,
) -> Extent {
    let shown = measure::shown(tree, children, breakpoint);
    if shown.is_empty() {
        return Extent::default();
    }
    let extents = extents(tree, &shown, breakpoint);
    let (fewest, most) = limits(wrap);
    Extent::new(
        line(wrap, &extents, fewest, false).minimum,
        line(wrap, &extents, most, false).natural,
    )
}

/// The flow box's heights at `width`: its lines' and the spacing between
/// them.
pub(crate) fn height(
    tree: &mut Tree,
    wrap: &Wrap,
    children: &[NodeId],
    breakpoint: Option<Breakpoint>,
    width: i32,
) -> Height {
    let shown = measure::shown(tree, children, breakpoint);
    if shown.is_empty() {
        return Height::default();
    }
    let extents = extents(tree, &shown, breakpoint);
    let plan = plan(wrap, &extents, width);
    let lines = lines(tree, wrap, &shown, breakpoint, &plan);
    let spaces = wrap.line_spacing * factor(lines.len().saturating_sub(1));
    Height::new(Extent::new(
        total(lines.iter().map(|line| line.minimum)).saturating_add(spaces),
        total(lines.iter().map(|line| line.natural)).saturating_add(spaces),
    ))
}

/// Lays the items out in their lines and columns. A flow box has no
/// baseline, as GTK's has none.
pub(crate) fn arrange(
    tree: &mut Tree,
    wrap: &Wrap,
    children: Vec<Child>,
    size: Size,
    context: Context,
) -> Option<i32> {
    let shown: Vec<NodeId> = children.iter().map(Child::node).collect();
    if shown.is_empty() {
        return None;
    }
    let extents = extents(tree, &shown, context.breakpoint);
    let plan = plan(wrap, &extents, size.width);
    let lines = lines(tree, wrap, &shown, context.breakpoint, &plan);
    let count = lines.len();
    let room = size.height - wrap.line_spacing * factor(count.saturating_sub(1));
    let mut heights = if wrap.homogeneous {
        let tallest = largest(&lines);
        let mut each = room / factor(count);
        if !wrap.line_alignment.fills() {
            each = each.min(tallest.natural);
        }
        vec![each.max(0); count]
    } else {
        distribution::natural(room, &lines, &vec![false; count])
    };
    let left = room.saturating_sub(total(heights.iter().copied())).max(0);
    let mut top = match wrap.line_alignment {
        Alignment::Fill | Alignment::BaselineFill => {
            for (height, extra) in heights.iter_mut().zip(distribution::equal(left, count)) {
                *height += extra;
            }
            0
        }
        Alignment::Start => 0,
        Alignment::Centre | Alignment::BaselineCentre => left / 2,
        Alignment::End => left,
    };
    let columns = plan.columns();
    let mut tops = Vec::with_capacity(count);
    for &height in &heights {
        tops.push(top);
        top += height + wrap.line_spacing;
    }
    for (index, child) in children.into_iter().enumerate() {
        let line = index / columns;
        let (x, width) = plan.span(plan.column(index, shown.len()), wrap.item_spacing);
        let slot = Rectangle {
            x,
            y: tops.get(line).copied().unwrap_or(0),
            width,
            height: heights.get(line).copied().unwrap_or(0),
        };
        let slot = match context.direction {
            Direction::LeftToRight => slot,
            Direction::RightToLeft => slot.mirrored(size.width),
        };
        child.place(tree, slot, None, context);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{aligned, column, limits, line, plan};
    use crate::{Alignment, Extent, Wrap};

    fn wrap() -> Wrap {
        Wrap {
            item_spacing: 10,
            line_spacing: 4,
            ..Wrap::default()
        }
    }

    #[test]
    fn a_line_holds_one_item_at_least_and_as_many_as_told_at_most() {
        assert_eq!(limits(&Wrap::default()), (1, 7));
        let bounded = Wrap {
            minimum_per_line: 2,
            maximum_per_line: 5,
            ..Wrap::default()
        };
        assert_eq!(limits(&bounded), (2, 5));
        let crossed = Wrap {
            minimum_per_line: 4,
            maximum_per_line: 0,
            ..Wrap::default()
        };
        assert_eq!(limits(&crossed), (4, 4));
    }

    #[test]
    fn columns_no_item_fills_count_as_in_gtk() {
        // Two items of 30 in a flow box of three a line: the natural line
        // holds three columns and two spacings, the empty one at 0.
        let extents = [Extent::new(10, 30); 2];
        let told = Wrap {
            maximum_per_line: 3,
            ..wrap()
        };
        assert_eq!(line(&told, &extents, 3, false), Extent::new(40, 80));
        // In 100 the three columns fit, and share the 20 left equally.
        let shared = plan(&told, &extents, 100);
        assert_eq!(shared.widths, [37, 37, 6]);
    }

    #[test]
    fn columns_are_as_wide_as_their_widest_item() {
        let extents = [Extent::new(10, 30), Extent::new(20, 20), Extent::new(5, 40)];
        assert_eq!(
            aligned(&extents, 2, false),
            [Extent::new(10, 40), Extent::new(20, 20)]
        );
        assert_eq!(line(&wrap(), &extents, 2, false), Extent::new(40, 70));
        let homogeneous = Wrap {
            homogeneous: true,
            ..wrap()
        };
        assert_eq!(line(&homogeneous, &extents, 2, false), Extent::new(50, 90));
    }

    #[test]
    fn a_line_takes_as_many_items_as_fit_at_their_natural_widths() {
        let extents = [Extent::new(10, 30); 5];
        // 30 + 10 + 30 + 10 + 30 = 110: three fit in 115, four do not.
        let three = plan(&wrap(), &extents, 115);
        assert_eq!(three.widths, [32, 32, 31]);
        assert_eq!(three.start, 0);
        let centred = plan(
            &Wrap {
                item_alignment: Alignment::Centre,
                ..wrap()
            },
            &extents,
            115,
        );
        assert_eq!((centred.widths, centred.start), (vec![30, 30, 30], 2));
    }

    #[test]
    fn the_last_line_lies_under_the_last_columns_where_the_items_end_their_lines() {
        // Five items in lines of three: the last line's two lie in the
        // second and third columns, and widen them.
        assert_eq!(
            (0..5)
                .map(|index| column(index, 5, 3, true))
                .collect::<Vec<_>>(),
            [0, 1, 2, 1, 2]
        );
        assert_eq!(
            (0..5)
                .map(|index| column(index, 5, 3, false))
                .collect::<Vec<_>>(),
            [0, 1, 2, 0, 1]
        );
        let extents = [
            Extent::exactly(10),
            Extent::exactly(10),
            Extent::exactly(10),
            Extent::exactly(40),
            Extent::exactly(20),
        ];
        assert_eq!(
            aligned(&extents, 3, true),
            [
                Extent::exactly(10),
                Extent::exactly(40),
                Extent::exactly(20)
            ]
        );
        assert_eq!(
            aligned(&extents, 3, false),
            [
                Extent::exactly(40),
                Extent::exactly(20),
                Extent::exactly(10)
            ]
        );
        // A full last line is not moved.
        assert_eq!(column(5, 6, 3, true), 2);
    }
}

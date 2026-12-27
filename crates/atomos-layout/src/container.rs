// SPDX-License-Identifier: Apache-2.0

//! The containers a node of the tree can be, each with what it is told,
//! and what a child tells its parent about itself ([`Item`]). The
//! containers are the ones the desktop's apps use (inventory §1.4): GTK's
//! box, grid, stack, overlay and flow box, libadwaita's clamp and its
//! breakpoints, and a box with weights, which GTK lacks.

use crate::{Adaptive, Alignment, Axis, Insets, Size};

/// A node's way of laying out its children.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Container {
    /// The children over one another, one of them shown: a view stack's
    /// pages.
    Stack(Stack),
    /// The children in a line along one axis, as GTK's box lays them
    /// out: each at least its minimum, the room left brought to their
    /// natural sizes, then shared among those that expand.
    Box(Linear),
    /// The children in a line along one axis, the room shared by weights:
    /// each grows from its natural size by its weight to grow, and shrinks
    /// towards its minimum by its weight to shrink times its natural size,
    /// as CSS's flexible box does.
    Flex(Flex),
    /// The children in the cells of a grid, a cell spanning columns and
    /// rows ([`Item::cell`]), as GTK's grid lays them out.
    Grid(Grid),
    /// The first child laid out as the container's content, the others
    /// over it, each placed by its alignment within the first's room: a
    /// toast over a page, a button over a picture.
    Overlay,
    /// The child no wider than a maximum, centred, narrowing smoothly
    /// from the maximum down to a threshold below which it takes the whole
    /// width, as libadwaita's clamp.
    Clamp(Clamp),
    /// The children in lines that wrap, in aligned columns, as GTK's flow
    /// box lays them out.
    Wrap(Wrap),
    /// The node at which a breakpoint is chosen, from the width available
    /// to it: a window's content, or a part of a window that adapts to its
    /// own room. It takes all the width its constraints offer, whatever
    /// its alignment, so its width is the available width (under no
    /// greatest width, its natural one). Its children fill it.
    Breakpoints,
}

/// A stack: which child is shown, and whether the stack is as large as
/// its largest child or as its shown one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Stack {
    /// The place, among the stack's children, of the child shown: none is
    /// where it is no place of a child shown.
    pub visible: Adaptive<usize>,
    /// Whether every child counts for the stack's size, so that it keeps
    /// its size as its pages change -- GTK's stacks are -- or only the
    /// shown one.
    pub homogeneous: bool,
}

impl Default for Stack {
    fn default() -> Self {
        Self {
            visible: Adaptive::new(0),
            homogeneous: true,
        }
    }
}

/// A box: its axis, the space between neighbours, and whether every child
/// gets the same length along the axis.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Linear {
    /// The axis its children follow one another along.
    pub axis: Adaptive<Axis>,
    /// The space between two neighbours.
    pub spacing: i32,
    /// Whether every child gets the length of the longest.
    pub homogeneous: bool,
}

/// A box with weights: its axis and the space between neighbours. The
/// weights are each child's ([`Item::grow`], [`Item::shrink`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Flex {
    /// The axis its children follow one another along.
    pub axis: Adaptive<Axis>,
    /// The space between two neighbours.
    pub spacing: i32,
}

/// A grid: the space between its columns and rows, and whether all
/// columns, or all rows, are as long as the longest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Grid {
    /// The space between two columns.
    pub column_spacing: i32,
    /// The space between two rows.
    pub row_spacing: i32,
    /// Whether every column is as wide as the widest.
    pub column_homogeneous: bool,
    /// Whether every row is as tall as the tallest.
    pub row_homogeneous: bool,
}

/// A clamp: the axis it limits, its maximum and the threshold below which
/// its child takes the whole length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Clamp {
    /// The axis limited.
    pub axis: Axis,
    /// The greatest length the child is given.
    pub maximum: i32,
    /// The length up to which the child takes all of the clamp's; above
    /// it the child grows more slowly than the clamp, until the maximum.
    pub tightening_threshold: i32,
}

/// libadwaita's clamp: 600 wide at most, tightening from 400.
impl Default for Clamp {
    fn default() -> Self {
        Self {
            axis: Axis::Horizontal,
            maximum: 600,
            tightening_threshold: 400,
        }
    }
}

/// Lines that wrap: the spaces, how many items a line holds, whether all
/// items are as wide as the widest, and how items and lines are aligned
/// in the room left.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Wrap {
    /// The space between two items of a line.
    pub item_spacing: i32,
    /// The space between two lines.
    pub line_spacing: i32,
    /// The fewest items a line holds, however narrow the room. A count
    /// of the screen's scale, as every count of a line or a cell here: no
    /// window holds more than 65,535 columns.
    pub minimum_per_line: u16,
    /// The most items a line holds, however wide the room.
    pub maximum_per_line: u16,
    /// Whether every item is as wide as the widest.
    pub homogeneous: bool,
    /// Where the items go along a line in the room left, or whether they
    /// share it.
    pub item_alignment: Alignment,
    /// Where the lines go in the room left below them, or whether they
    /// share it.
    pub line_alignment: Alignment,
}

/// GTK's flow box: no spaces, at most seven items a line, sharing the
/// room.
impl Default for Wrap {
    fn default() -> Self {
        Self {
            item_spacing: 0,
            line_spacing: 0,
            minimum_per_line: 0,
            maximum_per_line: 7,
            homogeneous: false,
            item_alignment: Alignment::Fill,
            line_alignment: Alignment::Fill,
        }
    }
}

/// Whether an item takes a share of the room its line has left, along each
/// axis: said, or, where unsaid, as any of its children does -- a box
/// with a child that expands expands itself, as in GTK.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Expand {
    /// Across.
    pub horizontal: Option<bool>,
    /// Down.
    pub vertical: Option<bool>,
}

/// The cell of a grid an item takes: its first column and row and how
/// many of each it spans.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cell {
    /// Its first column, counted from the start of a line.
    pub column: u16,
    /// Its first row, counted from the top.
    pub row: u16,
    /// How many columns it spans: one at least.
    pub column_span: u16,
    /// How many rows it spans: one at least.
    pub row_span: u16,
}

impl Default for Cell {
    fn default() -> Self {
        Self {
            column: 0,
            row: 0,
            column_span: 1,
            row_span: 1,
        }
    }
}

/// What a node tells its parent about itself: how it is aligned in the
/// room it is given, whether it expands, its margin, the least size asked
/// for it, whether it is shown, and what only some parents read -- its
/// cell in a grid, its weights in a box with weights.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Item {
    /// Across.
    pub horizontal: Alignment,
    /// Down.
    pub vertical: Alignment,
    /// Whether it takes a share of the room left.
    pub expand: Expand,
    /// The space around it.
    pub margin: Insets,
    /// The least size asked for it, beside what its content needs: a
    /// window's 360 by 294 (GTK's width and height requests).
    pub request: Size,
    /// Whether it is shown and takes room.
    pub shown: Adaptive<bool>,
    /// Its cell, in a grid.
    pub cell: Cell,
    /// Its weight to grow, in a box with weights.
    pub grow: u32,
    /// Its weight to shrink, in a box with weights.
    pub shrink: u32,
}

/// Filling its room both ways, expanding as its children do, shown, in the
/// first cell, growing by nothing and shrinking by one: CSS's weights.
impl Default for Item {
    fn default() -> Self {
        Self {
            horizontal: Alignment::Fill,
            vertical: Alignment::Fill,
            expand: Expand::default(),
            margin: Insets::default(),
            request: Size::default(),
            shown: Adaptive::new(true),
            cell: Cell::default(),
            grow: 0,
            shrink: 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Cell, Clamp, Item, Stack, Wrap};
    use crate::{Alignment, Axis};

    #[test]
    fn the_defaults_are_gtk_s_and_libadwaita_s() {
        let clamp = Clamp::default();
        assert_eq!(
            (clamp.axis, clamp.maximum, clamp.tightening_threshold),
            (Axis::Horizontal, 600, 400)
        );
        let wrap = Wrap::default();
        assert_eq!((wrap.minimum_per_line, wrap.maximum_per_line), (0, 7));
        assert_eq!(wrap.item_alignment, Alignment::Fill);
        let stack = Stack::default();
        assert!(stack.homogeneous);
        assert_eq!(*stack.visible.resolve(None), 0);
        let cell = Cell::default();
        assert_eq!((cell.column_span, cell.row_span), (1, 1));
        let item = Item::default();
        assert!(*item.shown.resolve(None));
        assert_eq!((item.grow, item.shrink), (0, 1));
    }
}

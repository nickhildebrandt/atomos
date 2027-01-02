// SPDX-License-Identifier: Apache-2.0

//! A grid: cells that span columns and rows, homogeneous lines, rows set
//! on a baseline, rows as tall as their children at the widths given, and
//! columns read right to left.

mod common;

use atomos_layout::{
    Alignment, Cell, Constraints, Container, Direction, Error, Extent, Grid, Item, NodeId, Size,
    Tree,
};

use common::{Words, at, container, fixed, rectangle};

fn cell(column: u16, row: u16, column_span: u16, row_span: u16) -> Item {
    Item {
        cell: Cell {
            column,
            row,
            column_span,
            row_span,
        },
        ..Item::default()
    }
}

/// A calculator's keypad (the Calculator's `keypad.ui` in GTK's grid):
/// four columns, five rows, homogeneous, 6 apart, the zero key two
/// columns wide and the equals key two rows high.
fn keypad(tree: &mut Tree) -> Result<(NodeId, NodeId, NodeId, NodeId), Error> {
    let mut keys = Vec::new();
    for row in 0..4 {
        for column in 0..4 {
            if column == 3 && row == 3 {
                continue;
            }
            keys.push(fixed(tree, 40, 40, cell(column, row, 1, 1)));
        }
    }
    let zero = fixed(tree, 40, 40, cell(0, 4, 2, 1));
    let point = fixed(tree, 40, 40, cell(2, 4, 1, 1));
    let equals = fixed(tree, 40, 40, cell(3, 3, 1, 2));
    keys.extend([zero, point, equals]);
    let first = keys[0];
    let grid = container(
        tree,
        Container::Grid(Grid {
            column_spacing: 6,
            row_spacing: 6,
            column_homogeneous: true,
            row_homogeneous: true,
        }),
        &keys,
    )?;
    Ok((grid, first, zero, equals))
}

#[test]
fn a_homogeneous_keypad_shares_its_room_equally_and_spanning_keys_take_their_cells()
-> Result<(), Error> {
    let mut tree = Tree::new();
    let (grid, first, zero, equals) = keypad(&mut tree)?;
    assert_eq!(tree.width(grid)?, Extent::exactly(178));
    assert_eq!(tree.height(grid, 178)?.extent, Extent::exactly(224));
    tree.layout(
        grid,
        Constraints::exactly(Size::new(300, 250)),
        Direction::LeftToRight,
    )?;
    assert_eq!(rectangle(&tree, first)?, at(0, 0, 71, 46));
    assert_eq!(rectangle(&tree, zero)?, at(0, 205, 148, 45));
    assert_eq!(rectangle(&tree, equals)?, at(230, 154, 70, 96));
    Ok(())
}

#[test]
fn a_keypad_read_right_to_left_is_its_mirror_image() -> Result<(), Error> {
    let mut tree = Tree::new();
    let (grid, first, zero, equals) = keypad(&mut tree)?;
    tree.layout(
        grid,
        Constraints::exactly(Size::new(300, 250)),
        Direction::RightToLeft,
    )?;
    assert_eq!(rectangle(&tree, first)?, at(229, 0, 71, 46));
    assert_eq!(rectangle(&tree, zero)?, at(152, 205, 148, 45));
    assert_eq!(rectangle(&tree, equals)?, at(0, 154, 70, 96));
    Ok(())
}

#[test]
fn a_spanning_child_that_needs_more_widens_the_columns_it_spans() -> Result<(), Error> {
    let mut tree = Tree::new();
    let left = fixed(&mut tree, 30, 10, cell(0, 0, 1, 1));
    let right = fixed(&mut tree, 30, 10, cell(1, 0, 1, 1));
    let wide = fixed(&mut tree, 100, 10, cell(0, 1, 2, 1));
    let grid = container(
        &mut tree,
        Container::Grid(Grid {
            column_spacing: 6,
            ..Grid::default()
        }),
        &[left, right, wide],
    )?;
    assert_eq!(tree.width(grid)?, Extent::exactly(100));
    tree.layout(
        grid,
        Constraints::exactly(Size::new(100, 20)),
        Direction::LeftToRight,
    )?;
    assert_eq!(rectangle(&tree, left)?, at(0, 0, 47, 10));
    assert_eq!(rectangle(&tree, right)?, at(53, 0, 47, 10));
    assert_eq!(rectangle(&tree, wide)?, at(0, 10, 100, 10));
    Ok(())
}

#[test]
fn a_column_no_child_lies_in_takes_no_room_and_no_spacing() -> Result<(), Error> {
    let mut tree = Tree::new();
    let first = fixed(&mut tree, 20, 10, cell(0, 0, 1, 1));
    let third = fixed(&mut tree, 20, 10, cell(2, 0, 1, 1));
    let grid = container(
        &mut tree,
        Container::Grid(Grid {
            column_spacing: 10,
            ..Grid::default()
        }),
        &[first, third],
    )?;
    assert_eq!(tree.width(grid)?, Extent::exactly(50));
    tree.layout(
        grid,
        Constraints::exactly(Size::new(50, 10)),
        Direction::LeftToRight,
    )?;
    assert_eq!(rectangle(&tree, third)?, at(30, 0, 20, 10));
    Ok(())
}

#[test]
fn a_row_sets_its_aligned_children_on_one_baseline_and_the_first_row_s_is_the_grid_s()
-> Result<(), Error> {
    let mut tree = Tree::new();
    let on_baseline = |column| Item {
        vertical: Alignment::BaselineCentre,
        ..cell(column, 0, 1, 1)
    };
    let small = tree.leaf(Words::of(1, 30), on_baseline(0));
    let large = tree.leaf(
        Words {
            widths: vec![40],
            space: 4,
            line: 40,
        },
        on_baseline(1),
    );
    let below = fixed(&mut tree, 10, 10, cell(0, 1, 1, 1));
    let grid = container(
        &mut tree,
        Container::Grid(Grid::default()),
        &[small, large, below],
    )?;
    let height = tree.height(grid, 70)?;
    assert_eq!(height.extent, Extent::exactly(50));
    assert_eq!(height.baseline.map(|baseline| baseline.natural), Some(32));
    tree.layout(
        grid,
        Constraints::exactly(Size::new(70, 50)),
        Direction::LeftToRight,
    )?;
    assert_eq!(rectangle(&tree, small)?, at(0, 16, 30, 20));
    assert_eq!(rectangle(&tree, large)?, at(30, 0, 40, 40));
    assert_eq!(
        tree.placement(grid)?
            .and_then(|placement| placement.baseline),
        Some(32)
    );
    Ok(())
}

#[test]
fn a_row_is_as_tall_as_its_children_at_the_widths_the_columns_give_them() -> Result<(), Error> {
    let mut tree = Tree::new();
    let label = fixed(&mut tree, 40, 20, cell(0, 0, 1, 1));
    let paragraph = tree.leaf(
        Words::of(4, 20),
        Item {
            expand: atomos_layout::Expand {
                horizontal: Some(true),
                vertical: None,
            },
            ..cell(1, 0, 1, 1)
        },
    );
    let grid = container(
        &mut tree,
        Container::Grid(Grid::default()),
        &[label, paragraph],
    )?;
    // 92 on one line; at 44, two words a line.
    assert_eq!(tree.height(grid, 132)?.extent, Extent::exactly(20));
    assert_eq!(tree.height(grid, 84)?.extent, Extent::exactly(40));
    tree.layout(grid, Constraints::width(84), Direction::LeftToRight)?;
    assert_eq!(rectangle(&tree, paragraph)?, at(40, 0, 44, 40));
    Ok(())
}

#[test]
fn the_lines_start_at_the_first_a_child_lies_in_shown_or_not() -> Result<(), Error> {
    let mut tree = Tree::new();
    let first = fixed(&mut tree, 10, 10, cell(1, 0, 1, 1));
    let second = fixed(&mut tree, 10, 10, cell(2, 0, 1, 1));
    let homogeneous = Container::Grid(Grid {
        column_homogeneous: true,
        ..Grid::default()
    });
    let grid = container(&mut tree, homogeneous.clone(), &[first, second])?;
    // Columns 1 and 2 alone: no empty column 0 before them.
    assert_eq!(tree.width(grid)?, Extent::exactly(20));
    tree.layout(grid, Constraints::width(20), Direction::LeftToRight)?;
    assert_eq!(rectangle(&tree, first)?, at(0, 0, 10, 10));
    assert_eq!(rectangle(&tree, second)?, at(10, 0, 10, 10));
    // A hidden child in column 0 counts the column, as GTK counts every
    // child's cell; a homogeneous grid measures the empty column too.
    let hidden = fixed(
        &mut tree,
        10,
        10,
        Item {
            shown: false.into(),
            ..cell(0, 0, 1, 1)
        },
    );
    let wider = container(&mut tree, homogeneous, &[hidden, first, second])?;
    assert_eq!(tree.width(wider)?, Extent::exactly(30));
    Ok(())
}

#[test]
fn a_row_s_baseline_counts_every_child_with_one_aligned_or_not() -> Result<(), Error> {
    let mut tree = Tree::new();
    // A label filling its cell, 30 high with its baseline at 24, beside
    // one centred on the row's baseline, 25 high with its baseline at 20.
    let filling = tree.leaf(
        Words {
            line: 30,
            ..Words::of(1, 30)
        },
        cell(0, 0, 1, 1),
    );
    let centred = tree.leaf(
        Words {
            line: 25,
            ..Words::of(1, 30)
        },
        Item {
            vertical: Alignment::BaselineCentre,
            ..cell(1, 0, 1, 1)
        },
    );
    let grid = container(
        &mut tree,
        Container::Grid(Grid::default()),
        &[filling, centred],
    )?;
    let height = tree.height(grid, 60)?;
    assert_eq!(height.extent, Extent::exactly(30));
    assert_eq!(height.baseline.map(|baseline| baseline.natural), Some(24));
    tree.layout(
        grid,
        Constraints::exactly(Size::new(60, 30)),
        Direction::LeftToRight,
    )?;
    // The row's baseline is the filling label's, 24: the centred one lies
    // 4 down, as in GTK.
    assert_eq!(rectangle(&tree, centred)?, at(30, 4, 30, 25));
    Ok(())
}

#[test]
fn a_spanning_child_that_expands_widens_every_line_it_spans_where_none_expands() -> Result<(), Error>
{
    let mut tree = Tree::new();
    let first = fixed(&mut tree, 10, 10, cell(0, 0, 1, 1));
    let second = fixed(&mut tree, 10, 10, cell(1, 0, 1, 1));
    let spanning = fixed(
        &mut tree,
        20,
        10,
        Item {
            expand: atomos_layout::Expand {
                horizontal: Some(true),
                vertical: None,
            },
            ..cell(0, 1, 2, 1)
        },
    );
    let grid = container(
        &mut tree,
        Container::Grid(Grid::default()),
        &[first, second, spanning],
    )?;
    tree.layout(grid, Constraints::width(100), Direction::LeftToRight)?;
    assert_eq!(rectangle(&tree, first)?, at(0, 0, 50, 10));
    assert_eq!(rectangle(&tree, second)?, at(50, 0, 50, 10));
    assert_eq!(rectangle(&tree, spanning)?, at(0, 10, 100, 10));
    Ok(())
}

// SPDX-License-Identifier: Apache-2.0

//! A box and a box with weights: how they share their line, how children
//! are aligned across it and set on a baseline, how a height follows a
//! width, and how too little room is shared.

mod common;

use atomos_layout::{
    Adaptive, Alignment, Axis, Constraints, Container, Direction, Error, Expand, Extent, Flex,
    Insets, Item, Linear, Size, Tree,
};

use common::{Words, at, container, elastic, fixed, rectangle};

fn horizontal(spacing: i32) -> Container {
    Container::Box(Linear {
        spacing,
        ..Linear::default()
    })
}

fn vertical(spacing: i32) -> Container {
    Container::Box(Linear {
        axis: Adaptive::new(Axis::Vertical),
        spacing,
        homogeneous: false,
    })
}

fn expanding() -> Item {
    Item {
        expand: Expand {
            horizontal: Some(true),
            vertical: Some(true),
        },
        ..Item::default()
    }
}

#[test]
fn a_box_is_as_wide_as_its_children_and_their_spacing() -> Result<(), Error> {
    let mut tree = Tree::new();
    let first = elastic(&mut tree, 10, 30, 10, Item::default());
    let second = elastic(&mut tree, 20, 25, 12, Item::default());
    let row = container(&mut tree, horizontal(5), &[first, second])?;
    assert_eq!(tree.width(row)?, Extent::new(35, 60));
    assert_eq!(tree.height(row, 60)?.extent, Extent::exactly(12));
    let column = container(&mut tree, vertical(5), &[])?;
    tree.set_children(column, &[first, second])?;
    assert_eq!(tree.width(column)?, Extent::new(20, 30));
    assert_eq!(tree.height(column, 30)?.extent, Extent::exactly(27));
    Ok(())
}

#[test]
fn the_room_brings_children_to_their_natural_widths_then_goes_to_those_that_expand()
-> Result<(), Error> {
    let mut tree = Tree::new();
    let first = elastic(&mut tree, 10, 30, 10, Item::default());
    let second = elastic(&mut tree, 10, 20, 10, expanding());
    let third = elastic(&mut tree, 10, 20, 10, Item::default());
    let row = container(&mut tree, horizontal(0), &[first, second, third])?;

    tree.layout(
        row,
        Constraints::exactly(Size::new(100, 10)),
        Direction::LeftToRight,
    )?;
    assert_eq!(rectangle(&tree, first)?, at(0, 0, 30, 10));
    assert_eq!(rectangle(&tree, second)?, at(30, 0, 50, 10));
    assert_eq!(rectangle(&tree, third)?, at(80, 0, 20, 10));

    // 50: minimums 30, 20 left, the smallest gaps served first.
    tree.layout(
        row,
        Constraints::exactly(Size::new(50, 10)),
        Direction::LeftToRight,
    )?;
    let widths: Vec<i32> = [first, second, third]
        .iter()
        .map(|&node| rectangle(&tree, node).map(|rectangle| rectangle.width))
        .collect::<Result<_, _>>()?;
    assert_eq!(widths, [16, 17, 17]);
    Ok(())
}

#[test]
fn a_box_with_an_expanding_child_expands_itself_unless_it_says_otherwise() -> Result<(), Error> {
    let mut tree = Tree::new();
    let inner_child = fixed(&mut tree, 10, 10, expanding());
    let inner = container(&mut tree, horizontal(0), &[inner_child])?;
    let beside = fixed(&mut tree, 10, 10, Item::default());
    let outer = container(&mut tree, horizontal(0), &[inner, beside])?;
    tree.layout(
        outer,
        Constraints::exactly(Size::new(100, 10)),
        Direction::LeftToRight,
    )?;
    assert_eq!(rectangle(&tree, inner)?, at(0, 0, 90, 10));

    tree.set_item(
        inner,
        Item {
            expand: Expand {
                horizontal: Some(false),
                vertical: None,
            },
            ..Item::default()
        },
    )?;
    tree.layout(
        outer,
        Constraints::exactly(Size::new(100, 10)),
        Direction::LeftToRight,
    )?;
    assert_eq!(rectangle(&tree, inner)?, at(0, 0, 10, 10));
    Ok(())
}

#[test]
fn a_homogeneous_box_gives_every_child_an_equal_share() -> Result<(), Error> {
    let mut tree = Tree::new();
    let children: Vec<_> = (0..3)
        .map(|index| fixed(&mut tree, 10 + index, 10, Item::default()))
        .collect();
    let row = container(
        &mut tree,
        Container::Box(Linear {
            spacing: 2,
            homogeneous: true,
            ..Linear::default()
        }),
        &children,
    )?;
    assert_eq!(tree.width(row)?, Extent::exactly(40));
    tree.layout(
        row,
        Constraints::exactly(Size::new(65, 10)),
        Direction::LeftToRight,
    )?;
    let rectangles: Vec<_> = children
        .iter()
        .map(|&node| rectangle(&tree, node))
        .collect::<Result<_, _>>()?;
    assert_eq!(
        rectangles,
        [at(0, 0, 21, 10), at(23, 0, 20, 10), at(45, 0, 20, 10)]
    );
    Ok(())
}

#[test]
fn a_child_not_filling_its_room_is_placed_by_its_alignment_and_margin() -> Result<(), Error> {
    let mut tree = Tree::new();
    let start = fixed(
        &mut tree,
        10,
        10,
        Item {
            horizontal: Alignment::Start,
            vertical: Alignment::End,
            margin: Insets {
                top: 0,
                end: 0,
                bottom: 2,
                start: 3,
            },
            ..Item::default()
        },
    );
    let centre = fixed(
        &mut tree,
        10,
        10,
        Item {
            horizontal: Alignment::Centre,
            vertical: Alignment::Centre,
            ..Item::default()
        },
    );
    let column = container(&mut tree, vertical(0), &[start, centre])?;
    tree.layout(
        column,
        Constraints::exactly(Size::new(41, 40)),
        Direction::LeftToRight,
    )?;
    // The column gives each child its natural height, 12 with the margin
    // and 10; the 18 left stays below them, as nothing expands.
    assert_eq!(rectangle(&tree, start)?, at(3, 0, 10, 10));
    assert_eq!(rectangle(&tree, centre)?, at(15, 12, 10, 10));

    tree.layout(
        column,
        Constraints::exactly(Size::new(41, 40)),
        Direction::RightToLeft,
    )?;
    assert_eq!(rectangle(&tree, start)?, at(28, 0, 10, 10));
    assert_eq!(rectangle(&tree, centre)?, at(16, 12, 10, 10));
    Ok(())
}

#[test]
fn children_aligned_to_a_baseline_share_one_which_the_row_gives_as_its_own() -> Result<(), Error> {
    let mut tree = Tree::new();
    let on_baseline = Item {
        vertical: Alignment::BaselineCentre,
        ..Item::default()
    };
    // Words 20 high, baseline at 16; a larger face: 40 high, baseline 32.
    let small = tree.leaf(Words::of(1, 30), on_baseline.clone());
    let large = tree.leaf(
        Words {
            widths: vec![40],
            space: 4,
            line: 40,
        },
        on_baseline,
    );
    let icon = fixed(
        &mut tree,
        16,
        16,
        Item {
            vertical: Alignment::Centre,
            ..Item::default()
        },
    );
    let row = container(&mut tree, horizontal(4), &[small, large, icon])?;
    let height = tree.height(row, 200)?;
    assert_eq!(height.extent, Extent::exactly(40));
    assert_eq!(height.baseline.map(|baseline| baseline.natural), Some(32));

    tree.layout(
        row,
        Constraints::exactly(Size::new(200, 50)),
        Direction::LeftToRight,
    )?;
    // The baseline in the middle of the 10 the reaches leave: 32 + 5.
    assert_eq!(
        tree.placement(row)?
            .and_then(|placement| placement.baseline),
        Some(37)
    );
    assert_eq!(rectangle(&tree, small)?, at(0, 21, 30, 20));
    assert_eq!(rectangle(&tree, large)?, at(34, 5, 40, 40));
    assert_eq!(rectangle(&tree, icon)?, at(78, 17, 16, 16));
    Ok(())
}

#[test]
fn a_row_set_on_its_parent_s_baseline_sets_its_children_on_it() -> Result<(), Error> {
    let mut tree = Tree::new();
    let text = tree.leaf(
        Words::of(1, 30),
        Item {
            vertical: Alignment::BaselineCentre,
            ..Item::default()
        },
    );
    let inner = tree.container(
        horizontal(0),
        Item {
            vertical: Alignment::BaselineFill,
            ..Item::default()
        },
        &[text],
    )?;
    let large = tree.leaf(
        Words {
            widths: vec![40],
            space: 4,
            line: 40,
        },
        Item {
            vertical: Alignment::BaselineCentre,
            ..Item::default()
        },
    );
    let outer = container(&mut tree, horizontal(0), &[large, inner])?;
    tree.layout(
        outer,
        Constraints::exactly(Size::new(100, 40)),
        Direction::LeftToRight,
    )?;
    assert_eq!(rectangle(&tree, inner)?, at(40, 0, 30, 40));
    // The inner row's text sits on the outer baseline, 32, not on the
    // middle of its own 40.
    assert_eq!(rectangle(&tree, text)?, at(0, 16, 30, 20));
    Ok(())
}

#[test]
fn a_paragraph_in_a_row_is_as_tall_as_the_width_the_row_gives_it() -> Result<(), Error> {
    let mut tree = Tree::new();
    let label = fixed(&mut tree, 50, 20, Item::default());
    // Five words of 28: 156 on one line, 28 at the least.
    let paragraph = tree.leaf(Words::of(5, 28), expanding());
    let row = container(&mut tree, horizontal(10), &[label, paragraph])?;
    assert_eq!(tree.width(row)?, Extent::new(88, 216));
    // At 216 the paragraph has its natural 156: one line.
    assert_eq!(tree.height(row, 216)?.extent, Extent::exactly(20));
    // At 120 it has 60: two words a line, three lines.
    assert_eq!(tree.height(row, 120)?.extent, Extent::exactly(60));
    tree.layout(row, Constraints::width(120), Direction::LeftToRight)?;
    assert_eq!(rectangle(&tree, paragraph)?, at(60, 0, 60, 60));
    assert_eq!(rectangle(&tree, label)?, at(0, 0, 50, 60));
    Ok(())
}

#[test]
fn a_column_of_paragraphs_grows_as_it_narrows() -> Result<(), Error> {
    let mut tree = Tree::new();
    let first = tree.leaf(Words::of(4, 20), Item::default());
    let second = tree.leaf(Words::of(2, 50), Item::default());
    let column = container(&mut tree, vertical(6), &[first, second])?;
    assert_eq!(tree.height(column, 200)?.extent, Extent::exactly(46));
    assert_eq!(
        tree.height(column, 50)?.extent,
        Extent::exactly(46 + 20 + 20)
    );
    let laid = tree.layout(column, Constraints::width(50), Direction::LeftToRight)?;
    assert_eq!(laid, Size::new(50, 86));
    assert_eq!(rectangle(&tree, second)?, at(0, 46, 50, 40));
    Ok(())
}

#[test]
fn too_little_room_squeezes_the_children_within_the_box_and_says_so() -> Result<(), Error> {
    let mut tree = Tree::new();
    let first = elastic(&mut tree, 40, 60, 10, Item::default());
    let second = elastic(&mut tree, 20, 30, 10, Item::default());
    let row = container(&mut tree, horizontal(0), &[first, second])?;
    tree.layout(
        row,
        Constraints::exactly(Size::new(30, 10)),
        Direction::LeftToRight,
    )?;
    assert_eq!(rectangle(&tree, first)?, at(0, 0, 20, 10));
    assert_eq!(rectangle(&tree, second)?, at(20, 0, 10, 10));
    let squeezed = [row, first, second]
        .iter()
        .map(|&node| {
            tree.placement(node)
                .map(|placement| placement.is_some_and(|placement| placement.squeezed))
        })
        .collect::<Result<Vec<bool>, Error>>()?;
    assert_eq!(squeezed, [true, true, true]);
    Ok(())
}

#[test]
fn a_box_with_weights_shares_growth_and_shrinking_by_them() -> Result<(), Error> {
    let mut tree = Tree::new();
    let weighted = |grow, shrink| Item {
        grow,
        shrink,
        ..Item::default()
    };
    let first = elastic(&mut tree, 10, 40, 10, weighted(1, 1));
    let second = elastic(&mut tree, 10, 20, 10, weighted(2, 1));
    let flex = container(
        &mut tree,
        Container::Flex(Flex {
            axis: Adaptive::new(Axis::Horizontal),
            spacing: 10,
        }),
        &[first, second],
    )?;
    assert_eq!(tree.width(flex)?, Extent::new(30, 70));
    tree.layout(
        flex,
        Constraints::exactly(Size::new(100, 10)),
        Direction::LeftToRight,
    )?;
    assert_eq!(rectangle(&tree, first)?, at(0, 0, 50, 10));
    assert_eq!(rectangle(&tree, second)?, at(60, 0, 40, 10));
    tree.layout(
        flex,
        Constraints::exactly(Size::new(58, 10)),
        Direction::RightToLeft,
    )?;
    assert_eq!(rectangle(&tree, first)?, at(26, 0, 32, 10));
    assert_eq!(rectangle(&tree, second)?, at(0, 0, 16, 10));
    Ok(())
}

#[test]
fn a_hidden_child_takes_no_room_and_has_no_placement() -> Result<(), Error> {
    let mut tree = Tree::new();
    let hidden = fixed(
        &mut tree,
        50,
        10,
        Item {
            shown: Adaptive::new(false),
            ..Item::default()
        },
    );
    let shown = fixed(&mut tree, 10, 10, Item::default());
    let row = container(&mut tree, horizontal(8), &[hidden, shown])?;
    assert_eq!(tree.width(row)?, Extent::exactly(10));
    tree.layout(
        row,
        Constraints::up_to(Size::new(100, 100)),
        Direction::LeftToRight,
    )?;
    assert_eq!(tree.placement(hidden)?, None);
    assert_eq!(rectangle(&tree, shown)?, at(0, 0, 10, 10));
    assert_eq!(rectangle(&tree, row)?, at(0, 0, 10, 10));
    Ok(())
}

#[test]
fn a_child_filling_its_line_on_a_baseline_says_the_line_s_baseline() -> Result<(), Error> {
    let mut tree = Tree::new();
    let small = tree.leaf(
        Words::of(1, 30),
        Item {
            vertical: Alignment::BaselineFill,
            ..Item::default()
        },
    );
    let large = tree.leaf(
        Words {
            line: 40,
            ..Words::of(1, 30)
        },
        Item {
            vertical: Alignment::BaselineCentre,
            ..Item::default()
        },
    );
    let row = container(&mut tree, horizontal(0), &[small, large])?;
    tree.layout(
        row,
        Constraints::exactly(Size::new(60, 50)),
        Direction::LeftToRight,
    )?;
    // The line's baseline: 32 above it at most, 8 below, centred in 50.
    assert_eq!(rectangle(&tree, small)?, at(0, 0, 30, 50));
    assert_eq!(
        tree.placement(small)?
            .and_then(|placement| placement.baseline),
        Some(37)
    );
    assert_eq!(rectangle(&tree, large)?, at(30, 5, 30, 40));
    Ok(())
}

#[test]
fn a_box_says_a_baseline_where_any_child_has_one_aligned_or_not() -> Result<(), Error> {
    let mut tree = Tree::new();
    let first = tree.leaf(Words::of(1, 30), Item::default());
    let second = tree.leaf(Words::of(1, 30), Item::default());
    let row = container(&mut tree, horizontal(0), &[first, second])?;
    let height = tree.height(row, 60)?;
    assert_eq!(height.extent, Extent::exactly(20));
    assert_eq!(height.baseline.map(|baseline| baseline.natural), Some(16));
    Ok(())
}

#[test]
fn a_column_set_on_a_row_s_baseline_lowers_its_first_line_onto_it() -> Result<(), Error> {
    let mut tree = Tree::new();
    let on_line = Item {
        vertical: Alignment::BaselineFill,
        ..Item::default()
    };
    // A label 20 high, its baseline at 16.
    let label = tree.leaf(Words::of(1, 40), on_line.clone());
    // A column: a label 10 high, its baseline at 8, above a picture.
    let first = tree.leaf(
        Words {
            line: 10,
            ..Words::of(1, 30)
        },
        Item::default(),
    );
    let picture = fixed(&mut tree, 30, 10, Item::default());
    let column = tree.container(vertical(0), on_line.clone(), &[first, picture])?;
    // A column whose first child has no baseline stays at the top.
    let icon = fixed(&mut tree, 10, 10, Item::default());
    let plain = tree.container(vertical(0), on_line, &[icon])?;
    let row = container(&mut tree, horizontal(0), &[label, column, plain])?;
    // 16 above the baseline and 12 below it: 28.
    assert_eq!(tree.height(row, 80)?.extent, Extent::exactly(28));
    tree.layout(
        row,
        Constraints::exactly(Size::new(80, 28)),
        Direction::LeftToRight,
    )?;
    assert_eq!(rectangle(&tree, column)?, at(40, 0, 30, 28));
    assert_eq!(rectangle(&tree, first)?, at(0, 8, 30, 10));
    assert_eq!(rectangle(&tree, picture)?, at(0, 18, 30, 10));
    assert_eq!(rectangle(&tree, icon)?, at(0, 0, 10, 10));
    let baseline = |node| {
        tree.placement(node)
            .map(|placement| placement.and_then(|placement| placement.baseline))
    };
    assert_eq!(baseline(label)?, Some(16));
    assert_eq!(baseline(column)?, Some(16));
    Ok(())
}

#[test]
fn heights_beyond_any_screen_are_held_at_the_greatest_rather_than_overflowing() -> Result<(), Error>
{
    let mut tree = Tree::new();
    let tallest = fixed(
        &mut tree,
        1,
        i32::MAX,
        Item {
            margin: Insets {
                top: 1,
                bottom: 1,
                ..Insets::default()
            },
            ..Item::default()
        },
    );
    let beneath = fixed(&mut tree, 1, i32::MAX, Item::default());
    let column = container(&mut tree, vertical(10), &[tallest, beneath])?;
    assert_eq!(tree.height(tallest, 10)?.extent, Extent::exactly(i32::MAX));
    assert_eq!(tree.height(column, 10)?.extent, Extent::exactly(i32::MAX));
    tree.layout(column, Constraints::width(10), Direction::LeftToRight)?;
    assert_eq!(rectangle(&tree, column)?.height, i32::MAX);
    Ok(())
}

#[test]
fn a_subtree_laid_out_alone_is_put_back_by_its_parent_s_next_pass() -> Result<(), Error> {
    let mut tree = Tree::new();
    let first = fixed(&mut tree, 10, 10, Item::default());
    let second = fixed(&mut tree, 10, 10, Item::default());
    let row = container(&mut tree, horizontal(0), &[first, second])?;
    let given = Constraints::exactly(Size::new(20, 10));
    tree.layout(row, given, Direction::LeftToRight)?;
    tree.layout(
        second,
        Constraints::exactly(Size::new(10, 10)),
        Direction::LeftToRight,
    )?;
    assert_eq!(rectangle(&tree, second)?, at(0, 0, 10, 10));
    tree.layout(row, given, Direction::LeftToRight)?;
    assert_eq!(rectangle(&tree, second)?, at(10, 0, 10, 10));
    Ok(())
}

#[test]
fn lengths_beyond_any_screen_are_held_at_the_greatest_rather_than_overflowing() -> Result<(), Error>
{
    let mut tree = Tree::new();
    let huge = [0, 1].map(|_| fixed(&mut tree, 1_200_000_000, 1, Item::default()));
    let row = container(&mut tree, horizontal(0), &huge)?;
    assert_eq!(tree.width(row)?, Extent::exactly(i32::MAX));
    tree.layout(row, Constraints::width(100), Direction::LeftToRight)?;
    let widest = fixed(
        &mut tree,
        i32::MAX,
        1,
        Item {
            margin: Insets {
                start: 1,
                ..Insets::default()
            },
            ..Item::default()
        },
    );
    let column = container(&mut tree, horizontal(0), &[widest])?;
    assert_eq!(tree.width(column)?, Extent::exactly(i32::MAX));
    let shrinking = [0, 1].map(|_| {
        elastic(
            &mut tree,
            0,
            1_000_000,
            1,
            Item {
                shrink: u32::MAX,
                ..Item::default()
            },
        )
    });
    let weighted = container(&mut tree, Container::Flex(Flex::default()), &shrinking)?;
    tree.layout(
        weighted,
        Constraints::width(1_000_000),
        Direction::LeftToRight,
    )?;
    assert_eq!(rectangle(&tree, shrinking[0])?.width, 500_000);
    Ok(())
}

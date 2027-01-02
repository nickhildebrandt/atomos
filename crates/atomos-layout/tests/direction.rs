// SPDX-License-Identifier: Apache-2.0

//! Right to left (design U17, R49, R53; review A16): a layout read right to
//! left is the left-to-right one mirrored, and a subtree that says its own
//! direction -- the Calculator's keypad and display, left to right in an
//! Arabic or a Hebrew session as GTK keeps them -- is laid out in it.

mod common;

use atomos_layout::{
    Adaptive, Alignment, Axis, Cell, Constraints, Container, Direction, Error, Grid, Insets, Item,
    Linear, NodeId, Size, Tree,
};

use common::{at, container, fixed, rectangle};

/// The Calculator's window, cut down: a header (a back button at the
/// start, a menu at the end), a display, and a keypad of two rows of
/// three keys.
struct Calculator {
    window: NodeId,
    back: NodeId,
    menu: NodeId,
    display: NodeId,
    keypad: NodeId,
    seven: NodeId,
    nine: NodeId,
}

fn calculator(tree: &mut Tree) -> Result<Calculator, Error> {
    let back = fixed(
        tree,
        24,
        24,
        Item {
            margin: Insets {
                start: 6,
                ..Insets::default()
            },
            ..Item::default()
        },
    );
    let menu = fixed(
        tree,
        24,
        24,
        Item {
            horizontal: Alignment::End,
            expand: atomos_layout::Expand {
                horizontal: Some(true),
                vertical: None,
            },
            ..Item::default()
        },
    );
    let header = container(tree, Container::Box(Linear::default()), &[back, menu])?;
    let display = fixed(
        tree,
        100,
        40,
        Item {
            horizontal: Alignment::End,
            ..Item::default()
        },
    );
    let keys: Vec<NodeId> = (0..6)
        .map(|index| {
            fixed(
                tree,
                40,
                40,
                Item {
                    cell: Cell {
                        column: index % 3,
                        row: index / 3,
                        ..Cell::default()
                    },
                    ..Item::default()
                },
            )
        })
        .collect();
    let keypad = tree.container(
        Container::Grid(Grid {
            column_spacing: 4,
            row_spacing: 4,
            column_homogeneous: true,
            row_homogeneous: true,
        }),
        Item {
            expand: atomos_layout::Expand {
                horizontal: None,
                vertical: Some(true),
            },
            ..Item::default()
        },
        &keys,
    )?;
    let window = container(
        tree,
        Container::Box(Linear {
            axis: Adaptive::new(Axis::Vertical),
            ..Linear::default()
        }),
        &[header, display, keypad],
    )?;
    Ok(Calculator {
        window,
        back,
        menu,
        display,
        keypad,
        seven: keys[0],
        nine: keys[2],
    })
}

fn lay_calculator(
    tree: &mut Tree,
    calculator: &Calculator,
    direction: Direction,
) -> Result<Size, Error> {
    tree.layout(
        calculator.window,
        Constraints::exactly(Size::new(200, 200)),
        direction,
    )
}

#[test]
fn a_window_read_right_to_left_puts_the_start_on_the_right() -> Result<(), Error> {
    let mut tree = Tree::new();
    let calculator = calculator(&mut tree)?;
    lay_calculator(&mut tree, &calculator, Direction::LeftToRight)?;
    assert_eq!(rectangle(&tree, calculator.back)?, at(6, 0, 24, 24));
    assert_eq!(rectangle(&tree, calculator.menu)?, at(176, 0, 24, 24));
    assert_eq!(rectangle(&tree, calculator.seven)?, at(0, 0, 64, 66));
    lay_calculator(&mut tree, &calculator, Direction::RightToLeft)?;
    assert_eq!(rectangle(&tree, calculator.back)?, at(170, 0, 24, 24));
    assert_eq!(rectangle(&tree, calculator.menu)?, at(0, 0, 24, 24));
    assert_eq!(rectangle(&tree, calculator.seven)?, at(136, 0, 64, 66));
    Ok(())
}

#[test]
fn the_keypad_and_display_stay_left_to_right_in_a_right_to_left_session() -> Result<(), Error> {
    let mut tree = Tree::new();
    let calculator = calculator(&mut tree)?;
    tree.set_direction(calculator.keypad, Some(Direction::LeftToRight))?;
    tree.set_direction(calculator.display, Some(Direction::LeftToRight))?;
    lay_calculator(&mut tree, &calculator, Direction::RightToLeft)?;
    // The header follows the session; the keypad keeps seven on the left
    // and the display its number at the right edge.
    assert_eq!(rectangle(&tree, calculator.back)?, at(170, 0, 24, 24));
    assert_eq!(rectangle(&tree, calculator.seven)?, at(0, 0, 64, 66));
    assert_eq!(rectangle(&tree, calculator.nine)?, at(136, 0, 64, 66));
    assert_eq!(rectangle(&tree, calculator.display)?, at(100, 24, 100, 40));
    let placement = |node| -> Result<Option<Direction>, Error> {
        Ok(tree.placement(node)?.map(|placement| placement.direction))
    };
    assert_eq!(placement(calculator.seven)?, Some(Direction::LeftToRight));
    assert_eq!(placement(calculator.back)?, Some(Direction::RightToLeft));
    Ok(())
}

#[test]
fn a_subtree_without_a_direction_of_its_own_follows_its_parent_again() -> Result<(), Error> {
    let mut tree = Tree::new();
    let calculator = calculator(&mut tree)?;
    tree.set_direction(calculator.keypad, Some(Direction::LeftToRight))?;
    tree.set_direction(calculator.keypad, None)?;
    lay_calculator(&mut tree, &calculator, Direction::RightToLeft)?;
    assert_eq!(rectangle(&tree, calculator.seven)?, at(136, 0, 64, 66));
    Ok(())
}

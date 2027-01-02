// SPDX-License-Identifier: Apache-2.0

//! The stack, the overlay, the clamp and the lines that wrap.

mod common;

use atomos_layout::{
    Adaptive, Alignment, Clamp, Constraints, Container, Direction, Error, Extent, Insets, Item,
    Size, Stack, Tree, Wrap,
};

use common::{at, container, elastic, fixed, rectangle};

#[test]
fn a_stack_shows_one_page_and_is_as_large_as_its_largest_unless_it_says_otherwise()
-> Result<(), Error> {
    let mut tree = Tree::new();
    let pages = [
        fixed(&mut tree, 100, 50, Item::default()),
        fixed(&mut tree, 200, 30, Item::default()),
        fixed(&mut tree, 50, 80, Item::default()),
    ];
    let stack = container(
        &mut tree,
        Container::Stack(Stack {
            visible: Adaptive::new(1),
            homogeneous: true,
        }),
        &pages,
    )?;
    assert_eq!(tree.width(stack)?, Extent::exactly(200));
    assert_eq!(tree.height(stack, 200)?.extent, Extent::exactly(80));
    tree.layout(
        stack,
        Constraints::up_to(Size::new(500, 500)),
        Direction::LeftToRight,
    )?;
    assert_eq!(rectangle(&tree, stack)?, at(0, 0, 200, 80));
    assert_eq!(rectangle(&tree, pages[1])?, at(0, 0, 200, 80));
    assert_eq!(tree.placement(pages[0])?, None);
    assert_eq!(tree.placement(pages[2])?, None);

    tree.set_container(
        stack,
        Container::Stack(Stack {
            visible: Adaptive::new(2),
            homogeneous: false,
        }),
    )?;
    assert_eq!(tree.width(stack)?, Extent::exactly(50));
    tree.layout(
        stack,
        Constraints::up_to(Size::new(500, 500)),
        Direction::LeftToRight,
    )?;
    assert_eq!(rectangle(&tree, pages[2])?, at(0, 0, 50, 80));
    assert_eq!(tree.placement(pages[1])?, None);

    tree.set_container(
        stack,
        Container::Stack(Stack {
            visible: Adaptive::new(3),
            homogeneous: false,
        }),
    )?;
    assert_eq!(tree.width(stack)?, Extent::exactly(0));
    tree.layout(
        stack,
        Constraints::up_to(Size::new(500, 500)),
        Direction::LeftToRight,
    )?;
    for &page in &pages {
        assert_eq!(tree.placement(page)?, None);
    }
    Ok(())
}

#[test]
fn an_overlay_is_its_first_child_s_size_and_places_the_others_over_it() -> Result<(), Error> {
    let mut tree = Tree::new();
    let page = fixed(&mut tree, 100, 60, Item::default());
    let toast = fixed(
        &mut tree,
        20,
        10,
        Item {
            horizontal: Alignment::End,
            vertical: Alignment::End,
            margin: Insets::uniform(4),
            ..Item::default()
        },
    );
    let overlay = container(&mut tree, Container::Overlay, &[page, toast])?;
    assert_eq!(tree.width(overlay)?, Extent::exactly(100));
    assert_eq!(tree.height(overlay, 100)?.extent, Extent::exactly(60));
    tree.layout(
        overlay,
        Constraints::up_to(Size::new(300, 300)),
        Direction::LeftToRight,
    )?;
    assert_eq!(rectangle(&tree, page)?, at(0, 0, 100, 60));
    assert_eq!(rectangle(&tree, toast)?, at(76, 46, 20, 10));
    tree.layout(
        overlay,
        Constraints::up_to(Size::new(300, 300)),
        Direction::RightToLeft,
    )?;
    assert_eq!(rectangle(&tree, toast)?, at(4, 46, 20, 10));
    Ok(())
}

#[test]
fn a_clamp_gives_its_child_the_whole_width_up_to_the_threshold_and_the_maximum_beyond()
-> Result<(), Error> {
    let mut tree = Tree::new();
    let page = elastic(&mut tree, 100, 1000, 10, Item::default());
    let clamp = container(&mut tree, Container::Clamp(Clamp::default()), &[page])?;
    assert_eq!(tree.width(clamp)?, Extent::new(100, 1000));
    tree.layout(
        clamp,
        Constraints::exactly(Size::new(360, 10)),
        Direction::LeftToRight,
    )?;
    assert_eq!(rectangle(&tree, page)?, at(0, 0, 360, 10));
    tree.layout(
        clamp,
        Constraints::exactly(Size::new(1200, 10)),
        Direction::LeftToRight,
    )?;
    assert_eq!(rectangle(&tree, page)?, at(300, 0, 600, 10));
    // On the curve: 602 gives the child 541, the odd pixel on the end side.
    tree.layout(
        clamp,
        Constraints::exactly(Size::new(602, 10)),
        Direction::LeftToRight,
    )?;
    assert_eq!(rectangle(&tree, page)?, at(30, 0, 541, 10));
    tree.layout(
        clamp,
        Constraints::exactly(Size::new(602, 10)),
        Direction::RightToLeft,
    )?;
    assert_eq!(rectangle(&tree, page)?, at(31, 0, 541, 10));
    Ok(())
}

#[test]
fn items_wrap_into_lines_of_aligned_columns() -> Result<(), Error> {
    let mut tree = Tree::new();
    let items: Vec<_> = (0..5)
        .map(|_| fixed(&mut tree, 30, 10, Item::default()))
        .collect();
    let wrap = container(
        &mut tree,
        Container::Wrap(Wrap {
            item_spacing: 10,
            line_spacing: 4,
            ..Wrap::default()
        }),
        &items,
    )?;
    // As in GTK, the natural line is of the seven items a line may hold:
    // five of 30 and six spacings.
    assert_eq!(tree.width(wrap)?, Extent::new(30, 210));
    assert_eq!(tree.height(wrap, 190)?.extent, Extent::exactly(10));
    assert_eq!(tree.height(wrap, 115)?.extent, Extent::exactly(24));
    assert_eq!(tree.height(wrap, 30)?.extent, Extent::exactly(66));
    tree.layout(wrap, Constraints::width(115), Direction::LeftToRight)?;
    let rectangles: Vec<_> = items
        .iter()
        .map(|&item| rectangle(&tree, item))
        .collect::<Result<_, _>>()?;
    assert_eq!(
        rectangles,
        [
            at(0, 0, 32, 10),
            at(42, 0, 32, 10),
            at(84, 0, 31, 10),
            at(0, 14, 32, 10),
            at(42, 14, 32, 10),
        ]
    );
    tree.layout(wrap, Constraints::width(115), Direction::RightToLeft)?;
    assert_eq!(rectangle(&tree, items[0])?, at(83, 0, 32, 10));
    assert_eq!(rectangle(&tree, items[4])?, at(41, 14, 32, 10));
    Ok(())
}

#[test]
fn a_calendar_s_days_wrap_seven_to_a_line_in_equal_columns() -> Result<(), Error> {
    let mut tree = Tree::new();
    let days: Vec<_> = (0..14)
        .map(|_| fixed(&mut tree, 20, 20, Item::default()))
        .collect();
    let month = container(
        &mut tree,
        Container::Wrap(Wrap {
            minimum_per_line: 7,
            maximum_per_line: 7,
            homogeneous: true,
            ..Wrap::default()
        }),
        &days,
    )?;
    assert_eq!(tree.width(month)?, Extent::exactly(140));
    tree.layout(month, Constraints::width(200), Direction::LeftToRight)?;
    assert_eq!(rectangle(&tree, month)?, at(0, 0, 200, 40));
    assert_eq!(rectangle(&tree, days[0])?, at(0, 0, 29, 20));
    assert_eq!(rectangle(&tree, days[8])?, at(29, 20, 29, 20));
    assert_eq!(rectangle(&tree, days[13])?, at(172, 20, 28, 20));
    Ok(())
}

#[test]
fn items_aligned_to_the_end_set_the_last_line_under_the_last_columns() -> Result<(), Error> {
    let mut tree = Tree::new();
    let items: Vec<_> = (0..4)
        .map(|_| fixed(&mut tree, 30, 10, Item::default()))
        .collect();
    let wrap = container(
        &mut tree,
        Container::Wrap(Wrap {
            maximum_per_line: 3,
            item_alignment: Alignment::End,
            ..Wrap::default()
        }),
        &items,
    )?;
    tree.layout(wrap, Constraints::width(100), Direction::LeftToRight)?;
    assert_eq!(rectangle(&tree, items[0])?, at(10, 0, 30, 10));
    assert_eq!(rectangle(&tree, items[3])?, at(70, 10, 30, 10));
    Ok(())
}

#[test]
fn a_stack_and_an_overlay_have_no_baseline_as_gtk_s() -> Result<(), Error> {
    let mut tree = Tree::new();
    let page = tree.leaf(common::Words::of(1, 30), Item::default());
    let stack = container(&mut tree, Container::Stack(Stack::default()), &[page])?;
    assert_eq!(tree.height(stack, 30)?.baseline, None);
    let content = tree.leaf(common::Words::of(1, 30), Item::default());
    let overlay = container(&mut tree, Container::Overlay, &[content])?;
    assert_eq!(tree.height(overlay, 30)?.baseline, None);
    Ok(())
}

#[test]
fn a_flow_box_told_the_most_items_a_line_may_hold_neither_overflows_nor_hangs() -> Result<(), Error>
{
    let mut tree = Tree::new();
    let items: Vec<_> = (0..3)
        .map(|_| fixed(&mut tree, 30, 10, Item::default()))
        .collect();
    for homogeneous in [false, true] {
        let wrap = container(
            &mut tree,
            Container::Wrap(Wrap {
                item_spacing: 1,
                minimum_per_line: u16::MAX,
                maximum_per_line: u16::MAX,
                homogeneous,
                ..Wrap::default()
            }),
            &items,
        )?;
        let width = tree.width(wrap)?;
        // 65,535 columns: three of 30 and 65,534 spacings of 1.
        assert_eq!(
            width.minimum,
            30 * if homogeneous { 65_535 } else { 3 } + 65_534
        );
        tree.layout(wrap, Constraints::width(200), Direction::LeftToRight)?;
    }
    Ok(())
}

#[test]
fn a_vertical_clamp_limits_the_height_and_an_empty_clamp_is_nothing() -> Result<(), Error> {
    let mut tree = Tree::new();
    let vertical = Container::Clamp(Clamp {
        axis: atomos_layout::Axis::Vertical,
        maximum: 100,
        tightening_threshold: 50,
    });
    let words = tree.leaf(common::Words::of(1, 30), Item::default());
    let around = container(&mut tree, vertical.clone(), &[words])?;
    assert_eq!(tree.width(around)?, Extent::exactly(30));
    let height = tree.height(around, 30)?;
    assert_eq!(height.extent, Extent::exactly(20));
    assert_eq!(height.baseline.map(|baseline| baseline.natural), Some(16));
    let page = elastic(&mut tree, 50, 50, 10, Item::default());
    let clamp = container(&mut tree, vertical.clone(), &[page])?;
    tree.layout(
        clamp,
        Constraints::exactly(Size::new(50, 400)),
        Direction::LeftToRight,
    )?;
    // Above the curve's end the child is the maximum, in the middle.
    assert_eq!(rectangle(&tree, page)?, at(0, 150, 50, 100));
    let empty = container(&mut tree, vertical, &[])?;
    assert_eq!(tree.width(empty)?, Extent::default());
    assert_eq!(tree.height(empty, 100)?.extent, Extent::default());
    Ok(())
}

#[test]
fn an_overlay_sets_a_child_at_its_start_or_its_end_at_its_own_size() -> Result<(), Error> {
    let mut tree = Tree::new();
    let main = fixed(&mut tree, 100, 50, Item::default());
    let start = fixed(
        &mut tree,
        10,
        10,
        Item {
            horizontal: Alignment::Start,
            vertical: Alignment::End,
            ..Item::default()
        },
    );
    let end = fixed(
        &mut tree,
        10,
        10,
        Item {
            horizontal: Alignment::End,
            vertical: Alignment::Start,
            ..Item::default()
        },
    );
    let overlay = container(&mut tree, Container::Overlay, &[main, start, end])?;
    tree.layout(overlay, Constraints::width(100), Direction::LeftToRight)?;
    assert_eq!(rectangle(&tree, start)?, at(0, 40, 10, 10));
    assert_eq!(rectangle(&tree, end)?, at(90, 0, 10, 10));
    Ok(())
}

#[test]
fn a_flow_box_aligns_its_items_and_lines_in_the_room_they_leave() -> Result<(), Error> {
    let mut tree = Tree::new();
    let items: Vec<_> = (0..3)
        .map(|_| fixed(&mut tree, 20, 10, Item::default()))
        .collect();
    let room = Constraints::exactly(Size::new(100, 40));
    // Equal columns at their natural width from the start, the line in the
    // middle of the height.
    let homogeneous = container(
        &mut tree,
        Container::Wrap(Wrap {
            homogeneous: true,
            item_alignment: Alignment::Start,
            line_alignment: Alignment::Centre,
            ..Wrap::default()
        }),
        &items,
    )?;
    tree.layout(homogeneous, room, Direction::LeftToRight)?;
    assert_eq!(rectangle(&tree, items[1])?, at(20, 15, 20, 10));
    // Aligned columns from the start, the line at the foot, then at the
    // top.
    for (line_alignment, top) in [(Alignment::End, 30), (Alignment::Start, 0)] {
        let aligned = container(
            &mut tree,
            Container::Wrap(Wrap {
                item_alignment: Alignment::Start,
                line_alignment,
                ..Wrap::default()
            }),
            &items,
        )?;
        tree.layout(aligned, room, Direction::LeftToRight)?;
        assert_eq!(rectangle(&tree, items[2])?, at(40, top, 20, 10));
    }
    // Items of no width, and a flow box of no items.
    let none: Vec<_> = (0..2)
        .map(|_| fixed(&mut tree, 0, 10, Item::default()))
        .collect();
    let thin = container(&mut tree, Container::Wrap(Wrap::default()), &none)?;
    tree.layout(thin, Constraints::width(100), Direction::LeftToRight)?;
    assert_eq!(rectangle(&tree, none[0])?.height, 10);
    let empty = container(&mut tree, Container::Wrap(Wrap::default()), &[])?;
    assert_eq!(tree.width(empty)?, Extent::default());
    assert_eq!(tree.height(empty, 100)?.extent, Extent::default());
    tree.layout(empty, Constraints::width(100), Direction::LeftToRight)?;
    assert_eq!(rectangle(&tree, empty)?, at(0, 0, 100, 0));
    Ok(())
}

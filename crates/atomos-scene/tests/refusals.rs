// SPDX-License-Identifier: Apache-2.0

//! Each rule of the serial form broken once, and refused at the byte that
//! breaks it, or at the first byte of the fragment that does: the inputs
//! are written by hand from the crate's page, a byte at a time.

use atomos_scene::{Error, Fault, MOST_DEPTH, MOST_FRAGMENTS, MOST_ITEMS, MOST_MASKS, Node, read};

/// `value` in LEB128, in its fewest bytes, as the page says the form
/// writes a number.
fn leb128(mut value: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    loop {
        let low = u8::try_from(value & 0x7f).expect("seven bits");
        value >>= 7;
        if value == 0 {
            bytes.push(low);
            return bytes;
        }
        bytes.push(low | 0x80);
    }
}

/// A scene at a scale of one drawn from node 0, holding `fragments`
/// fragments, before the first of them.
fn head(fragments: u64) -> Vec<u8> {
    [[0x78, 0x00].as_slice(), &leb128(fragments)].concat()
}

/// A fragment of `node` within an empty area, before its items.
fn fragment(node: u32) -> Vec<u8> {
    [leb128(node.into()).as_slice(), &[0x00, 0x00, 0x00, 0x00]].concat()
}

/// A scene of one fragment, node 0's, holding the one item `item`.
fn one_item(item: &[u8]) -> Vec<u8> {
    [head(1).as_slice(), &fragment(0), &[0x01], item].concat()
}

/// Where `one_item`'s item begins.
const ITEM: usize = 9;

/// A scene drawn from node 0 to be refused: its fragments, each a node and
/// its items' bytes, and the index of the fragment refused, for what.
type Refusal = (Vec<(u32, Vec<Vec<u8>>)>, usize, Fault);

/// `input` read, its refusal expected at `at` for `fault`.
#[track_caller]
fn refused(input: &[u8], at: usize, fault: Fault) {
    assert_eq!(read(input), Err(Error::new(at, fault)));
}

/// Verifies: REQ-SCENE-7, REQ-SCENE-8. Technique: partition, boundary. Oracle: specification.
#[test]
fn a_number_is_refused_cut_short_written_longer_or_past_its_field() {
    refused(&[], 0, Fault::CutShort);
    refused(&[0xf8, 0x00], 0, Fault::Overlong);
    refused(&[0x80], 1, Fault::CutShort);
    // 2^32 and more, in five bytes and in six.
    refused(&[0xff, 0xff, 0xff, 0xff, 0x10], 0, Fault::Overflow);
    refused(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x00], 0, Fault::Overflow);
    // u32::MAX itself fills the field, but is no scale.
    refused(
        &[0xff, 0xff, 0xff, 0xff, 0x0f, 0x00, 0x00],
        0,
        Fault::ScaleOutOfRange,
    );
}

/// Verifies: REQ-SCENE-7, REQ-SCENE-8. Technique: boundary. Oracle: specification.
#[test]
fn a_scale_outside_1_to_4_is_refused_and_one_within_read() {
    // An empty scene at 0, 119, 120, 480 and 481 120ths.
    refused(&[0x00, 0x00, 0x00], 0, Fault::ScaleOutOfRange);
    refused(&[0x77, 0x00, 0x00], 0, Fault::ScaleOutOfRange);
    refused(&[0xe1, 0x03, 0x00, 0x00], 0, Fault::ScaleOutOfRange);
    let read_at = |input: &[u8]| read(input).map(|scene| scene.scale().in_120ths());
    assert_eq!(read_at(&[0x78, 0x00, 0x00]), Ok(120));
    assert_eq!(read_at(&[0xe0, 0x03, 0x00, 0x00]), Ok(480));
}

/// Verifies: REQ-SCENE-7, REQ-SCENE-8, REQ-SCENE-14. Technique: boundary. Oracle: specification.
#[test]
fn a_reference_s_origin_is_read_over_32_bits_and_refused_past_them() {
    // Node 1, empty, drawn by node 0 at the origin `x`, `y` zigzagged.
    let drawn_at = |x: &[u8], y: &[u8]| {
        [
            head(2).as_slice(),
            &fragment(1),
            &[0x00],
            &fragment(0),
            &[0x01, 0x0a, 0x01],
            x,
            y,
        ]
        .concat()
    };
    let origin = |input: &[u8]| {
        read(input).map(|scene| {
            scene
                .fragment(Node(0))
                .map_or_else(Vec::new, |root| root.items().to_vec())
        })
    };
    let (most, least) = (
        [0xfe, 0xff, 0xff, 0xff, 0x0f],
        [0xff, 0xff, 0xff, 0xff, 0x0f],
    );
    assert_eq!(
        origin(&drawn_at(&most, &least)),
        Ok(vec![atomos_scene::Item::Node(
            Node(1).at(i32::MAX, i32::MIN)
        )])
    );
    let past = [0x80, 0x80, 0x80, 0x80, 0x10];
    let at = drawn_at(&[], &[]).len();
    refused(&drawn_at(&past, &[0x00]), at, Fault::Overflow);
    refused(&drawn_at(&[0x00], &past), at + 1, Fault::Overflow);
    refused(&drawn_at(&[0x00], &[]), at + 1, Fault::CutShort);
}

/// Verifies: REQ-SCENE-7. Technique: partition. Oracle: specification.
#[test]
fn a_tag_that_names_nothing_is_refused_at_its_byte() {
    refused(&one_item(&[0x0b]), ITEM, Fault::UnknownTag(0x0b));
    refused(&one_item(&[0x04, 0x03]), ITEM + 1, Fault::UnknownTag(3));
    refused(&one_item(&[0x05, 0x03]), ITEM + 1, Fault::UnknownTag(3));
    refused(&one_item(&[0x06, 0x02]), ITEM + 1, Fault::UnknownTag(2));
    let shadow = [
        0x03, 0x00, 0x00, 0x02, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ];
    refused(
        &one_item(&[shadow.as_slice(), &[0x02]].concat()),
        ITEM + shadow.len(),
        Fault::UnknownTag(2),
    );
}

/// Verifies: REQ-SCENE-2, REQ-SCENE-4, REQ-SCENE-5, REQ-SCENE-7. Technique: partition, boundary. Oracle: specification.
#[test]
fn a_value_no_scene_holds_is_refused_where_it_begins() {
    // An area whose right edge lies past i32::MAX: left i32::MAX, one
    // wide; and one whose bottom does.
    let widest = [0xfe, 0xff, 0xff, 0xff, 0x0f];
    refused(
        &one_item(&[[0x00].as_slice(), &widest, &[0x00, 0x01, 0x00]].concat()),
        ITEM + 1,
        Fault::Unrepresentable,
    );
    refused(
        &one_item(&[[0x00, 0x00].as_slice(), &widest, &[0x00, 0x01]].concat()),
        ITEM + 1,
        Fault::Unrepresentable,
    );
    // Radii of 2 and 2 pixels along a side of 2.
    refused(
        &one_item(&[
            0x01, 0x00, 0x00, 0x02, 0x02, 0x80, 0x01, 0x80, 0x01, 0x00, 0x00,
        ]),
        ITEM + 1,
        Fault::RadiiUnfitted,
    );
    // Red 2 at an alpha of 1.
    refused(
        &one_item(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x01]),
        ITEM + 5,
        Fault::NotPremultiplied,
    );
    // A border of 2 and 1 down a side of 2.
    refused(
        &one_item(&[
            0x02, 0x00, 0x00, 0x02, 0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00,
            0x00, 0x00, 0x00,
        ]),
        ITEM,
        Fault::BorderWiderThanArea,
    );
    // A mask's step across past i32::MAX, and one written past 64 bits.
    let run = [0x04, 0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
    let first = [0x00, 0xfe, 0xff, 0xff, 0xff, 0x0f, 0x00];
    refused(
        &one_item(&[run.as_slice(), &first, &[0x00, 0x02, 0x00]].concat()),
        ITEM + run.len() + first.len(),
        Fault::Unrepresentable,
    );
    refused(
        &one_item(&[run.as_slice(), &[0x00], &[0x80; 10], &[0x01]].concat()),
        ITEM + run.len() + 1,
        Fault::Overflow,
    );
    refused(
        &one_item(&[run.as_slice(), &[0x00], &[0xff; 9], &[0x02]].concat()),
        ITEM + run.len() + 1,
        Fault::Overflow,
    );
    // A step is 33 bits at most: -2^32, the widest, from nought lies below
    // i32::MIN; +2^32, one wider, is refused as a number.
    refused(
        &one_item(&[run.as_slice(), &[0x00, 0xff, 0xff, 0xff, 0xff, 0x1f, 0x00]].concat()),
        ITEM + run.len(),
        Fault::Unrepresentable,
    );
    refused(
        &one_item(&[run.as_slice(), &[0x00, 0x80, 0x80, 0x80, 0x80, 0x20, 0x00]].concat()),
        ITEM + run.len() + 1,
        Fault::Overflow,
    );
    // From a place of one, a step of i64::MAX, whose sum no 64 bits hold.
    let step = [0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01];
    refused(
        &one_item(&[run.as_slice(), &[0x00, 0x02, 0x00, 0x00], &step, &[0x00]].concat()),
        ITEM + run.len() + 4,
        Fault::Overflow,
    );
}

/// Verifies: REQ-SCENE-7. Technique: partition. Oracle: specification.
#[test]
fn bytes_after_the_scene_are_refused_where_they_begin() {
    refused(&[0x78, 0x00, 0x00, 0x00], 3, Fault::TrailingBytes);
}

/// Verifies: REQ-SCENE-8. Technique: boundary. Oracle: specification.
#[test]
fn items_nested_past_the_bound_are_refused_at_their_count() {
    // A rectangle within opacity groups, one at each depth from nought to
    // the bound: the rectangle lies one past it.
    let mut input = one_item(&[]);
    for _ in 0..=MOST_DEPTH {
        input.extend([0x08, 0xff, 0x01]);
    }
    let count = input.len() - 1;
    input.extend([0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff]);
    refused(&input, count, Fault::TooDeep);
    // Its empty group at the bound is held.
    input.truncate(count);
    input.push(0x00);
    assert_eq!(
        read(&input).map(|scene| scene.totals().depth),
        Ok(MOST_DEPTH)
    );
}

/// Verifies: REQ-SCENE-8. Technique: boundary. Oracle: specification.
#[test]
fn items_and_masks_past_their_bounds_are_refused_before_they_are_held() {
    // References at the origin, four bytes each: the one past the bound
    // is refused where it begins, before any is checked against the
    // scene.
    let items = u64::try_from(MOST_ITEMS).expect("the bound in 64 bits") + 1;
    let mut input = [head(1).as_slice(), &fragment(0), &leb128(items)].concat();
    let first = input.len();
    for _ in 0..items {
        input.extend([0x0a, 0x00, 0x00, 0x00]);
    }
    refused(&input, first + 4 * MOST_ITEMS, Fault::TooManyItems);
    let masks = u64::try_from(MOST_MASKS).expect("the bound in 64 bits") + 1;
    let mut input = [
        one_item(&[0x04, 0x02, 0x00, 0x00, 0x00, 0x00]).as_slice(),
        &leb128(masks),
    ]
    .concat();
    let first = input.len();
    for _ in 0..masks {
        input.extend([0x00, 0x00, 0x00]);
    }
    refused(&input, first + 3 * MOST_MASKS, Fault::TooManyMasks);
}

/// Verifies: REQ-SCENE-8. Technique: boundary. Oracle: specification.
#[test]
fn fragments_past_their_bound_are_refused_at_the_first_past_it() {
    let bound = u32::try_from(MOST_FRAGMENTS).expect("the bound in 32 bits");
    let mut input = head(u64::from(bound) + 1);
    for node in 0..bound {
        input.extend(fragment(node));
        input.push(0x00);
    }
    let past = input.len();
    input.extend(fragment(bound));
    input.push(0x00);
    refused(&input, past, Fault::TooManyFragments);
}

/// Verifies: REQ-SCENE-7, REQ-SCENE-10. Technique: decision-table. Oracle: specification.
#[test]
fn a_fragment_that_breaks_the_tree_or_the_order_is_refused_where_it_begins() {
    // Each scene is drawn from node 0; its fragments are each a node and
    // its items, references or layers, and the refused fragment's index.
    // A reference places its node one pixel left and one down.
    let draws = |node: u32| [[0x0a].as_slice(), &leb128(node.into()), &[0x01, 0x02]].concat();
    let holds = |key: u8| vec![0x09, key, 0x00, 0x00, 0x00, 0x00, 0x00];
    let cases: [Refusal; 8] = [
        (
            vec![(1, vec![]), (1, vec![])],
            1,
            Fault::FragmentTwice(Node(1)),
        ),
        (vec![(1, vec![draws(2)])], 0, Fault::NoFragment(Node(2))),
        (vec![(1, vec![draws(1)])], 0, Fault::Cycle(Node(1))),
        (vec![(1, vec![draws(0)])], 0, Fault::RootDrawn),
        (
            vec![(1, vec![]), (2, vec![draws(1)]), (3, vec![draws(1)])],
            2,
            Fault::DrawnTwice(Node(1)),
        ),
        (
            vec![(1, vec![holds(4)]), (2, vec![holds(4)])],
            1,
            Fault::LayerTwice(4),
        ),
        // Nodes none draws, out of the order of their numbers.
        (vec![(2, vec![]), (1, vec![])], 0, Fault::OutOfOrder),
        // Node 0's children out of the order it draws them in.
        (
            vec![(2, vec![]), (1, vec![]), (0, vec![draws(1), draws(2)])],
            0,
            Fault::OutOfOrder,
        ),
    ];
    for (fragments, index, fault) in cases {
        let mut input = head(u64::try_from(fragments.len()).expect("a count"));
        let mut starts = Vec::new();
        for (node, items) in &fragments {
            starts.push(input.len());
            input.extend(fragment(*node));
            input.extend(leb128(u64::try_from(items.len()).expect("a count")));
            input.extend(items.concat());
        }
        refused(&input, starts[index], fault);
    }
}

/// Verifies: REQ-SCENE-8. Technique: boundary. Oracle: specification.
#[test]
fn fragments_drawn_through_each_other_past_the_bound_are_refused() {
    // Node n + 1 draws node n, from the leaf, node 0's, up: the node
    // drawn at the bound's height plus one is refused.
    let top = MOST_DEPTH + 1;
    let mut input = [
        [0x78].as_slice(),
        &leb128(top.into()),
        &leb128(u64::from(top) + 1),
    ]
    .concat();
    let mut start = 0;
    for node in 0..=top {
        start = input.len();
        input.extend(fragment(node));
        if node == 0 {
            input.push(0x00);
        } else {
            input.extend([0x01, 0x0a]);
            input.extend(leb128((node - 1).into()));
            input.extend([0x00, 0x00]);
        }
    }
    refused(&input, start, Fault::TooDeep);
}

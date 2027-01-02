// SPDX-License-Identifier: GPL-3.0-or-later AND LGPL-3.0-only

//! Each refusal of the reader and the writer, on the smallest bytes and
//! values that earn it, with where it says the fault is.

use std::collections::BTreeMap;

use atomos_icon_pack::{
    Error, FARTHEST_COORDINATE, Field, FillRule, Icon, IconPack, LARGEST_SIDE, Layer, MAGIC,
    MOST_ICONS, MOST_LAYERS, MOST_PICTURES, MOST_SEGMENTS, Picture, Point, Quantity, Role, Segment,
    Symbolic, read, write,
};

/// A pack of `body` after its magic.
fn after_magic(body: &[u8]) -> Vec<u8> {
    MAGIC.iter().chain(body).copied().collect()
}

/// The byte after the magic: where a pack's count is.
const COUNT: usize = 16;

/// One symbolic icon named `x`, 16 by 16, of the layer bytes `layer`.
fn one_layer(layer: &[u8]) -> Vec<u8> {
    after_magic(&[&[1, 1, b'x', 0, 16, 0, 16, 0, 1][..], layer].concat())
}

/// One full-colour icon named `x` of the picture bytes `pictures`.
fn one_colour(pictures: &[u8]) -> Vec<u8> {
    after_magic(&[&[1, 1, b'x', 1][..], pictures].concat())
}

/// A DEFLATE stream of `bytes`, as the writer deflates them.
fn deflated(bytes: &[u8]) -> Vec<u8> {
    let picture = Picture {
        width: 1,
        height: u16::try_from(bytes.len() / 4).expect("a short picture"),
        pixels: bytes.to_vec(),
    };
    let one = IconPack {
        icons: BTreeMap::from([("x".to_owned(), Icon::Colour(vec![picture]))]),
    };
    let written = write(&one).expect("a picture within its bounds");
    // The magic, the count, the name, the kind, the picture count, the
    // two sides, the length, then the stream.
    written[COUNT + 1 + 2 + 1 + 1 + 4 + 1..].to_vec()
}

#[test]
fn bytes_without_the_magic_are_no_pack() {
    assert_eq!(read(b"atomos-icon-pacK\0").unwrap_err(), Error::Magic);
    assert_eq!(read(b"atomos").unwrap_err(), Error::Cut { at: 0 });
    assert_eq!(
        Error::Magic.to_string(),
        "is no icon pack: it does not begin with `atomos-icon-pack`"
    );
}

#[test]
fn a_pack_cut_short_says_where_the_field_it_ends_in_begins() {
    assert_eq!(
        read(&after_magic(&[])).unwrap_err(),
        Error::Cut { at: COUNT }
    );
    assert_eq!(
        read(&after_magic(&[0x80])).unwrap_err(),
        Error::Cut { at: COUNT }
    );
    assert_eq!(
        read(&after_magic(&[1])).unwrap_err(),
        Error::Cut { at: COUNT + 1 }
    );
    assert_eq!(
        read(&after_magic(&[1, 2, b'x'])).unwrap_err(),
        Error::Cut { at: COUNT + 2 }
    );
    assert_eq!(
        read(&after_magic(&[1, 1, b'x', 0, 16])).unwrap_err(),
        Error::Cut { at: COUNT + 4 }
    );
    assert_eq!(Error::Cut { at: 3 }.to_string(), "is cut short at byte 3");
}

#[test]
fn a_number_not_in_its_shortest_form_is_refused() {
    assert_eq!(
        read(&after_magic(&[0x80, 0x00])).unwrap_err(),
        Error::Number { at: COUNT }
    );
    assert_eq!(
        read(&after_magic(&[0xff, 0xff, 0xff, 0xff, 0xff, 0x01])).unwrap_err(),
        Error::Number { at: COUNT }
    );
    // Nought in six bytes; and five bytes that each say more follow, too
    // long for a number of 32 bits whatever follows them, where four are
    // a number cut short.
    assert_eq!(
        read(&after_magic(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x00])).unwrap_err(),
        Error::Number { at: COUNT }
    );
    assert_eq!(
        read(&after_magic(&[0x80; 5])).unwrap_err(),
        Error::Number { at: COUNT }
    );
    assert_eq!(
        read(&after_magic(&[0x80; 4])).unwrap_err(),
        Error::Cut { at: COUNT }
    );
    assert_eq!(
        Error::Number { at: 16 }.to_string(),
        "has a number at byte 16 that is not one in its shortest form"
    );
}

#[test]
fn every_count_and_size_past_its_bound_is_refused_where_it_stands() {
    let too_many = u8::try_from(MOST_ICONS / 128 / 128 + 1).expect("a small byte");
    assert_eq!(
        read(&after_magic(&[0x80, 0x80, too_many])).unwrap_err(),
        Error::Bound {
            at: COUNT,
            quantity: Quantity::Icons
        }
    );
    // A side of nought, then one past the largest.
    let past = (LARGEST_SIDE + 1).to_le_bytes();
    assert_eq!(
        read(&after_magic(&[1, 1, b'x', 0, 0, 0])).unwrap_err(),
        Error::Bound {
            at: COUNT + 4,
            quantity: Quantity::Side
        }
    );
    assert_eq!(
        read(&after_magic(&[1, 1, b'x', 0, 16, 0, past[0], past[1]])).unwrap_err(),
        Error::Bound {
            at: COUNT + 6,
            quantity: Quantity::Side
        }
    );
    let layers = u8::try_from(MOST_LAYERS + 1).expect("a small byte");
    assert_eq!(
        read(&after_magic(&[1, 1, b'x', 0, 16, 0, 16, 0, layers])).unwrap_err(),
        Error::Bound {
            at: COUNT + 8,
            quantity: Quantity::Layers
        }
    );
    // 65,537 segments: 0x81 0x80 0x04.
    assert_eq!(1 + (4 << 14), MOST_SEGMENTS + 1);
    assert_eq!(
        read(&one_layer(&[0, 255, 0, 0x81, 0x80, 0x04])).unwrap_err(),
        Error::Bound {
            at: COUNT + 12,
            quantity: Quantity::Segments
        }
    );
    let pictures = u8::try_from(MOST_PICTURES + 1).expect("a small byte");
    assert_eq!(
        read(&one_colour(&[pictures])).unwrap_err(),
        Error::Bound {
            at: COUNT + 4,
            quantity: Quantity::Pictures
        }
    );
    assert_eq!(
        read(&one_colour(&[0])).unwrap_err(),
        Error::Bound {
            at: COUNT + 4,
            quantity: Quantity::Pictures
        }
    );
    assert_eq!(
        Error::Bound {
            at: 9,
            quantity: Quantity::Pictures
        }
        .to_string(),
        "has pictures at byte 9 past its bound"
    );
    // A picture of one pixel deflates to 4 bytes, a 1,024th of them and
    // 64 more at the most: 68.
    assert_eq!(
        read(&one_colour(&[1, 1, 0, 1, 0, 69])).unwrap_err(),
        Error::Bound {
            at: COUNT + 9,
            quantity: Quantity::Deflated
        }
    );
    assert!(matches!(
        read(&one_colour(&[1, 1, 0, 1, 0, 68])).unwrap_err(),
        Error::Cut { .. }
    ));
    assert_eq!(
        Error::Bound {
            at: 9,
            quantity: Quantity::Deflated
        }
        .to_string(),
        "has deflated bytes at byte 9 past its bound"
    );
}

#[test]
fn a_coordinate_past_its_bound_is_refused_where_its_point_begins() {
    // A move to x one past the farthest: its zigzag form, 2 (x + 1)...
    let mut layer = vec![0, 255, 0, 1, 0];
    let far = u32::try_from(FARTHEST_COORDINATE + 1).expect("a positive coordinate") * 2;
    layer.extend(leb128(far));
    layer.push(0);
    assert_eq!(
        read(&one_layer(&layer)).unwrap_err(),
        Error::Bound {
            at: COUNT + 14,
            quantity: Quantity::Coordinate
        }
    );
    // ... and a difference that leaves 32 bits: a move to the farthest x,
    // then a line 2^31 - 1 beyond it.
    let farthest = u32::try_from(FARTHEST_COORDINATE).expect("a positive coordinate") * 2;
    let mut layer = vec![0, 255, 0, 2, 0];
    layer.extend(leb128(farthest));
    layer.extend([0, 1]);
    layer.extend(leb128(u32::MAX - 1));
    layer.push(0);
    assert_eq!(leb128(farthest).len(), 4);
    assert_eq!(
        read(&one_layer(&layer)).unwrap_err(),
        Error::Bound {
            at: COUNT + 20,
            quantity: Quantity::Coordinate
        }
    );
}

#[test]
fn a_name_that_is_no_icon_s_name_is_refused() {
    assert_eq!(
        read(&after_magic(&[1, 0, 0])).unwrap_err(),
        Error::Name { at: COUNT + 1 }
    );
    assert_eq!(
        read(&after_magic(&[1, 1, b'/', 0])).unwrap_err(),
        Error::Name { at: COUNT + 1 }
    );
    assert_eq!(
        read(&after_magic(&[1, 1, 0xff, 0])).unwrap_err(),
        Error::Name { at: COUNT + 1 }
    );
    // Each byte the error's doc names a name may hold is read past.
    for byte in *b"aZ0._-+" {
        assert_ne!(
            read(&after_magic(&[1, 1, byte, 0])).unwrap_err(),
            Error::Name { at: COUNT + 1 },
            "{}",
            char::from(byte)
        );
    }
    assert_eq!(
        Error::Name { at: 17 }.to_string(),
        "has a name at byte 17 that is no icon's name"
    );
}

#[test]
fn names_out_of_order_or_twice_are_refused() {
    let empty = [0, 1, 0, 1, 0, 0];
    let twice = after_magic(&[&[2, 1, b'x'][..], &empty, &[1, b'x'], &empty].concat());
    assert_eq!(read(&twice).unwrap_err(), Error::Order { at: COUNT + 9 });
    let backwards = after_magic(&[&[2, 1, b'y'][..], &empty, &[1, b'x'], &empty].concat());
    assert_eq!(
        read(&backwards).unwrap_err(),
        Error::Order { at: COUNT + 9 }
    );
    assert_eq!(
        Error::Order { at: 2 }.to_string(),
        "has a name at byte 2 out of order or twice"
    );
}

#[test]
fn an_unknown_code_is_refused_with_its_field() {
    assert_eq!(
        read(&after_magic(&[1, 1, b'x', 2])).unwrap_err(),
        Error::Code {
            at: COUNT + 3,
            field: Field::Kind
        }
    );
    assert_eq!(
        read(&one_layer(&[4, 255, 0, 1])).unwrap_err(),
        Error::Code {
            at: COUNT + 9,
            field: Field::Role
        }
    );
    assert_eq!(
        read(&one_layer(&[0, 255, 2, 1])).unwrap_err(),
        Error::Code {
            at: COUNT + 11,
            field: Field::Rule
        }
    );
    assert_eq!(
        read(&one_layer(&[0, 255, 0, 2, 0, 0, 0, 5])).unwrap_err(),
        Error::Code {
            at: COUNT + 16,
            field: Field::Verb
        }
    );
    for (field, word) in [
        (Field::Kind, "kind"),
        (Field::Role, "role"),
        (Field::Rule, "fill rule"),
        (Field::Verb, "segment"),
    ] {
        assert_eq!(
            Error::Code { at: 1, field }.to_string(),
            format!("has an unknown {word} at byte 1")
        );
    }
}

#[test]
fn a_layer_that_does_not_begin_with_a_move_is_refused() {
    assert_eq!(
        read(&one_layer(&[0, 255, 0, 0])).unwrap_err(),
        Error::Outline { at: COUNT + 9 }
    );
    assert_eq!(
        read(&one_layer(&[0, 255, 0, 1, 4])).unwrap_err(),
        Error::Outline { at: COUNT + 9 }
    );
    assert_eq!(
        read(&one_layer(&[0, 255, 0, 1])).unwrap_err(),
        Error::Cut { at: COUNT + 13 }
    );
    assert_eq!(
        Error::Outline { at: 4 }.to_string(),
        "has a layer at byte 4 that does not begin with a move"
    );
}

#[test]
fn pictures_not_each_larger_than_the_one_before_are_refused() {
    let stream = deflated(&[0; 4]);
    let length = u8::try_from(stream.len()).expect("a short stream");
    let one = [&[1, 0, 1, 0, length][..], &stream].concat();
    let twice = one_colour(&[&[2][..], &one, &one].concat());
    let second = COUNT + 5 + one.len();
    assert_eq!(read(&twice).unwrap_err(), Error::Sizes { at: second });
    assert_eq!(
        Error::Sizes { at: 5 }.to_string(),
        "has a picture at byte 5 no larger than the one before it"
    );
}

#[test]
fn pixels_that_do_not_inflate_to_the_picture_s_size_are_refused_when_asked_for() {
    let at = COUNT + 10;
    // A stream of four bytes for a picture of eight.
    let four = deflated(&[7; 4]);
    let length = u8::try_from(four.len()).expect("a short stream");
    let short = one_colour(&[&[1, 1, 0, 2, 0, length][..], &four].concat());
    let read_short = read(&short).expect("the pixels are read when asked for");
    assert_eq!(read_short.owned().unwrap_err(), Error::Pixels { at });
    // A stream of eight bytes for a picture of four.
    let eight = deflated(&[7; 8]);
    let length = u8::try_from(eight.len()).expect("a short stream");
    let long = one_colour(&[&[1, 1, 0, 1, 0, length][..], &eight].concat());
    assert_eq!(
        read(&long).expect("read").owned().unwrap_err(),
        Error::Pixels { at }
    );
    // Bytes after the stream's end.
    let after = [&four[..], &[0]].concat();
    let length = u8::try_from(after.len()).expect("a short stream");
    let trailing = one_colour(&[&[1, 1, 0, 1, 0, length][..], &after].concat());
    assert_eq!(
        read(&trailing).expect("read").owned().unwrap_err(),
        Error::Pixels { at }
    );
    // No DEFLATE stream at all.
    let garbage = one_colour(&[1, 1, 0, 1, 0, 2, 0xff, 0xff]);
    assert_eq!(
        read(&garbage).expect("read").owned().unwrap_err(),
        Error::Pixels { at }
    );
    assert_eq!(
        Error::Pixels { at: 3 }.to_string(),
        "has a picture at byte 3 whose pixels do not inflate to its size"
    );
}

#[test]
fn bytes_after_the_last_icon_are_refused() {
    assert_eq!(
        read(&after_magic(&[0, 0])).unwrap_err(),
        Error::Trailing { at: COUNT + 1 }
    );
    assert_eq!(
        Error::Trailing { at: 17 }.to_string(),
        "has bytes after its last icon, at byte 17"
    );
}

#[test]
fn the_writer_refuses_what_the_reader_would() {
    let symbolic = |layers: Vec<Layer>, width| {
        Icon::Symbolic(Symbolic {
            width,
            height: 16,
            layers,
        })
    };
    let layer = |segments: Vec<Segment>| Layer {
        role: Role::Foreground,
        alpha: 255,
        fill_rule: FillRule::NonZero,
        segments,
    };
    let origin = Point { x: 0, y: 0 };
    let one = |name: &str, icon: Icon| IconPack {
        icons: BTreeMap::from([(name.to_owned(), icon)]),
    };
    let refused = |pack: &IconPack| write(pack).unwrap_err().to_string();

    assert_eq!(
        refused(&one("a/b", symbolic(vec![], 16))),
        "`a/b` is no icon's name"
    );
    let past = |what: &str| format!("the icon `x` is past a bound of the pack: {what}");
    assert_eq!(
        refused(&one("x", symbolic(vec![], 0))),
        past("a side past its bound")
    );
    assert_eq!(
        refused(&one(
            "x",
            symbolic(
                vec![layer(vec![Segment::Move(origin)]); MOST_LAYERS + 1],
                16
            )
        )),
        past("more layers than an icon holds")
    );
    assert_eq!(
        refused(&one(
            "x",
            symbolic(
                vec![layer(vec![Segment::Move(origin); MOST_SEGMENTS + 1])],
                16
            )
        )),
        past("more segments than a layer holds")
    );
    assert_eq!(
        refused(&one("x", symbolic(vec![layer(vec![Segment::Close])], 16))),
        past("a layer that does not begin with a move")
    );
    let far = Point {
        x: FARTHEST_COORDINATE + 1,
        y: 0,
    };
    assert_eq!(
        refused(&one(
            "x",
            symbolic(
                vec![layer(vec![Segment::Move(origin), Segment::Line(far)])],
                16
            )
        )),
        past("a coordinate past its bound")
    );
    let picture = |side, length| Picture {
        width: side,
        height: side,
        pixels: vec![0; length],
    };
    assert_eq!(
        refused(&one("x", Icon::Colour(vec![]))),
        past("no picture, or more than an icon holds")
    );
    assert_eq!(
        refused(&one(
            "x",
            Icon::Colour(vec![picture(1, 4); MOST_PICTURES + 1])
        )),
        past("no picture, or more than an icon holds")
    );
    assert_eq!(
        refused(&one("x", Icon::Colour(vec![picture(2, 16), picture(1, 4)]))),
        past("pictures not each larger than the one before")
    );
    assert_eq!(
        refused(&one("x", Icon::Colour(vec![picture(1, 3)]))),
        past("pixels other than the picture's size")
    );
    assert_eq!(
        refused(&one("x", Icon::Colour(vec![picture(0, 0)]))),
        past("a side past its bound")
    );
}

#[test]
fn the_writer_refuses_more_icons_than_a_pack_holds() {
    let symbolic = |layers: Vec<Layer>, width| {
        Icon::Symbolic(Symbolic {
            width,
            height: 16,
            layers,
        })
    };
    let refused = |pack: &IconPack| write(pack).unwrap_err().to_string();
    let crowded = IconPack {
        icons: (0..=MOST_ICONS)
            .map(|number| (format!("i{number}"), symbolic(vec![], 16)))
            .collect(),
    };
    assert_eq!(
        refused(&crowded),
        format!("{} icons are more than a pack holds", MOST_ICONS + 1)
    );
}

#[test]
fn the_shipped_pack_is_a_pack() {
    let shipped =
        atomos_icon_pack::shipped().expect("the pack cargo xtask build generated icons wrote");
    assert_eq!(shipped.len(), shipped.names().count());
    assert!(!shipped.is_empty());
}

#[test]
fn every_quantity_and_role_is_said_by_its_own_word() {
    let quantities = [
        Quantity::Icons,
        Quantity::Layers,
        Quantity::Segments,
        Quantity::Pictures,
        Quantity::Deflated,
        Quantity::Side,
        Quantity::Coordinate,
    ]
    .map(Quantity::word);
    assert_eq!(
        quantities,
        [
            "icons",
            "layers",
            "segments",
            "pictures",
            "deflated bytes",
            "side",
            "coordinate"
        ]
    );
    assert_eq!(
        Role::ALL.map(Role::word),
        ["foreground", "success", "warning", "error"]
    );
}

/// `value` as unsigned LEB128.
fn leb128(value: u32) -> Vec<u8> {
    let mut bytes = Vec::new();
    atomos_leb128::write_unsigned(&mut bytes, u64::from(value));
    bytes
}

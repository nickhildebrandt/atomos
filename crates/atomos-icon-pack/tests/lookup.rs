// SPDX-License-Identifier: GPL-3.0-or-later AND LGPL-3.0-only

//! An icon looked up as GTK 4.18 looks it up: by its name, then its
//! generic names and its other style, each first in the text's
//! direction; a full-colour icon's picture by the size it is drawn at.

use std::collections::BTreeMap;

use atomos_icon_pack::{
    Direction, FillRule, Found, Icon, IconPack, Layer, Picture, Point, Request, Role, Segment,
    Symbolic, UNSCALED, read, write,
};

/// A symbolic icon of one layer, its role telling it apart.
fn symbolic(role: Role) -> Icon {
    Icon::Symbolic(Symbolic {
        width: 16,
        height: 16,
        layers: vec![Layer {
            role,
            alpha: 255,
            fill_rule: FillRule::EvenOdd,
            segments: vec![
                Segment::Move(Point { x: 0, y: 0 }),
                Segment::Quad(Point { x: 1, y: 1 }, Point { x: 2, y: 0 }),
                Segment::Cubic(
                    Point { x: 3, y: 1 },
                    Point { x: 4, y: -1 },
                    Point { x: 5, y: 0 },
                ),
                Segment::Close,
            ],
        }],
    })
}

/// A full-colour icon with a picture at each of `sides`.
fn colour(sides: &[u16]) -> Icon {
    Icon::Colour(
        sides
            .iter()
            .map(|&side| Picture {
                width: side,
                height: side,
                pixels: vec![
                    u8::try_from(side % 256).expect("a byte");
                    usize::from(side).pow(2) * 4
                ],
            })
            .collect(),
    )
}

/// The pack the tests look up in, written and read.
fn written(icons: Vec<(&str, Icon)>) -> Vec<u8> {
    let pack = IconPack {
        icons: icons
            .into_iter()
            .map(|(name, icon)| (name.to_owned(), icon))
            .collect::<BTreeMap<_, _>>(),
    };
    write(&pack).expect("a pack within its bounds")
}

/// A request for `name` at 16 logical pixels.
fn request(name: &str, scale: u32, direction: Direction) -> Request<'_> {
    Request {
        name,
        size: 16,
        scale,
        direction,
    }
}

#[test]
fn a_name_the_pack_holds_is_found_as_itself() {
    let bytes = written(vec![("edit-copy-symbolic", symbolic(Role::Foreground))]);
    let pack = read(&bytes).expect("a pack");
    let found = pack
        .lookup(&request(
            "edit-copy-symbolic",
            UNSCALED,
            Direction::LeftToRight,
        ))
        .expect("the icon");
    assert_eq!(found.name(), "edit-copy-symbolic");
    let Found::Symbolic { icon, .. } = found else {
        panic!("a symbolic icon");
    };
    assert_eq!((icon.width(), icon.height()), (16, 16));
    assert_eq!(icon.owned().layers[0].segments.len(), 4);
    let layer = icon.layers().next().expect("a layer");
    assert_eq!(
        (layer.role, layer.alpha, layer.fill_rule),
        (Role::Foreground, 255, FillRule::EvenOdd)
    );
}

#[test]
fn from_right_to_left_the_directed_icon_is_found_first() {
    let bytes = written(vec![
        ("go-next-symbolic", symbolic(Role::Foreground)),
        ("go-next-symbolic-rtl", symbolic(Role::Success)),
    ]);
    let pack = read(&bytes).expect("a pack");
    let found = |direction| {
        pack.lookup(&request("go-next-symbolic", UNSCALED, direction))
            .expect("an icon")
            .name()
    };
    assert_eq!(found(Direction::RightToLeft), "go-next-symbolic-rtl");
    assert_eq!(found(Direction::LeftToRight), "go-next-symbolic");
}

#[test]
fn a_symbolic_generic_name_is_found_before_the_full_colour_name() {
    // The generic symbolic name before the other style: `go-symbolic`
    // before `go-next`.
    let bytes = written(vec![
        ("go-next", colour(&[16])),
        ("go-symbolic", symbolic(Role::Foreground)),
    ]);
    let pack = read(&bytes).expect("a pack");
    let found = pack
        .lookup(&request(
            "go-next-symbolic",
            UNSCALED,
            Direction::LeftToRight,
        ))
        .expect("an icon");
    assert_eq!(found.name(), "go-symbolic");
}

#[test]
fn a_full_colour_name_falls_back_to_its_symbolic_icon() {
    let bytes = written(vec![("folder-symbolic", symbolic(Role::Foreground))]);
    let pack = read(&bytes).expect("a pack");
    let found = pack
        .lookup(&request("folder", UNSCALED, Direction::LeftToRight))
        .expect("an icon");
    assert_eq!(found.name(), "folder-symbolic");
}

#[test]
fn a_name_none_of_whose_fallbacks_the_pack_holds_finds_nothing() {
    let bytes = written(vec![("folder", colour(&[16]))]);
    let pack = read(&bytes).expect("a pack");
    assert_eq!(
        pack.lookup(&request(
            "edit-copy-symbolic",
            UNSCALED,
            Direction::LeftToRight
        )),
        None
    );
}

#[test]
fn a_picture_is_the_smallest_at_least_as_large_as_it_is_drawn_or_the_largest() {
    let bytes = written(vec![("folder", colour(&[16, 32, 64]))]);
    let pack = read(&bytes).expect("a pack");
    let side = |scale| {
        let Some(Found::Picture { picture, .. }) =
            pack.lookup(&request("folder", scale, Direction::LeftToRight))
        else {
            panic!("a picture");
        };
        assert_eq!(picture.width(), picture.height());
        picture.width()
    };
    assert_eq!(side(UNSCALED), 16);
    // 16 by 1.25 is 20 device pixels: the picture of 32 is made smaller.
    assert_eq!(side(150), 32);
    assert_eq!(side(2 * UNSCALED), 32);
    assert_eq!(side(3 * UNSCALED), 64);
    assert_eq!(side(8 * UNSCALED), 64);
    let Some(Found::Picture { picture, .. }) =
        pack.lookup(&request("folder", 2 * UNSCALED, Direction::LeftToRight))
    else {
        panic!("a picture");
    };
    assert_eq!(picture.pixels().expect("its pixels"), vec![32; 32 * 32 * 4]);
}

#[test]
fn a_picture_is_chosen_by_the_longer_of_its_sides() {
    // In the pack's order, by width then height: 8 by 32 before 16 by 16,
    // and 40 by 8 before 40 by 40, whose longer sides are alike.
    let picture = |width: u16, height: u16| Picture {
        width,
        height,
        pixels: vec![0; usize::from(width) * usize::from(height) * 4],
    };
    let pictures = vec![
        picture(8, 32),
        picture(16, 16),
        picture(40, 8),
        picture(40, 40),
    ];
    let bytes = written(vec![("wide", Icon::Colour(pictures))]);
    let pack = read(&bytes).expect("a pack");
    let sides = |size| {
        let Some(Found::Picture { picture, .. }) = pack.lookup(&Request {
            name: "wide",
            size,
            scale: UNSCALED,
            direction: Direction::LeftToRight,
        }) else {
            panic!("a picture");
        };
        (picture.width(), picture.height())
    };
    assert_eq!(sides(16), (16, 16));
    assert_eq!(sides(17), (8, 32));
    assert_eq!(sides(33), (40, 8));
    assert_eq!(sides(64), (40, 8));
}

#[test]
fn a_name_of_a_mime_type_s_icon_is_found() {
    let bytes = written(vec![(
        "application-rss+xml-symbolic",
        symbolic(Role::Foreground),
    )]);
    let pack = read(&bytes).expect("a pack");
    let found = pack.lookup(&request(
        "application-rss+xml-symbolic",
        UNSCALED,
        Direction::LeftToRight,
    ));
    assert_eq!(
        found.map(|found| found.name()),
        Some("application-rss+xml-symbolic")
    );
}

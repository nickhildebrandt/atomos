// SPDX-License-Identifier: Apache-2.0

//! The writer and the reader held to each other on arbitrary projects and
//! drawings: whatever is written reads back as itself and is the same
//! bytes each time, and a written file changed anywhere is read or
//! refused, never a panic.

mod common;

use std::borrow::Cow;
use std::collections::BTreeMap;

use atomos_openraster::limits::Limits;
use atomos_openraster::stack::{Composite, Group, Layer, Node, Properties, Resolution, Stack};
use atomos_openraster::svg::{
    self, Cap, Drawing, Figure, Join, Paint, Point, Segment, Shape, Style, Text,
};
use atomos_openraster::{Content, Editable, Original, Project, read, write};
use atomos_testkit::floats;
use proptest::prelude::*;

use crate::common::{grey, picture, written};

/// Text XML holds, with what it must escape among it.
fn text() -> impl Strategy<Value = String> {
    "[a-zA-Z0-9 \u{e4}\u{fc}<>&\"'\t\n\r\u{1f600}]{0,8}"
}

/// A line of text: what [`text`] makes but a tab or a line break.
fn line() -> impl Strategy<Value = String> {
    "[a-zA-Z0-9 \u{e4}\u{fc}<>&\"'\u{1f600}]{0,8}"
}

/// A coordinate within a million of the origin.
fn coordinate() -> impl Strategy<Value = f64> {
    floats::within(-1e6..1e6_f64)
}

/// A size up to a million.
fn size() -> impl Strategy<Value = f64> {
    floats::within(0.0..1e6_f64)
}

fn paint() -> impl Strategy<Value = Paint> {
    prop_oneof![
        Just(Paint::None),
        (
            any::<[u8; 3]>(),
            prop_oneof![Just(1.0), floats::within(0.0..=1.0_f64)]
        )
            .prop_map(|([red, green, blue], opacity)| Paint::Colour {
                red,
                green,
                blue,
                opacity
            }),
    ]
}

fn style() -> impl Strategy<Value = Style> {
    (
        paint(),
        paint(),
        size(),
        prop_oneof![Just(Cap::Butt), Just(Cap::Round), Just(Cap::Square)],
        prop_oneof![Just(Join::Miter), Just(Join::Round), Just(Join::Bevel)],
    )
        .prop_map(|(fill, stroke, stroke_width, cap, join)| Style {
            fill,
            stroke,
            stroke_width,
            cap,
            join,
        })
}

fn point() -> impl Strategy<Value = Point> {
    (coordinate(), coordinate()).prop_map(|(x, y)| Point { x, y })
}

fn segments() -> impl Strategy<Value = Vec<Segment>> {
    (
        point(),
        prop::collection::vec(
            prop_oneof![
                point().prop_map(Segment::Move),
                point().prop_map(Segment::Line),
                (point(), point(), point())
                    .prop_map(|(first, second, to)| Segment::Cubic(first, second, to)),
                Just(Segment::Close),
            ],
            0..6,
        ),
    )
        .prop_map(|(start, rest)| [vec![Segment::Move(start)], rest].concat())
}

fn shape() -> impl Strategy<Value = Shape> {
    prop_oneof![
        (coordinate(), coordinate(), size(), size(), size(), style()).prop_map(
            |(x, y, width, height, radius, style)| Shape::Rectangle {
                x,
                y,
                width,
                height,
                radius,
                style
            }
        ),
        (coordinate(), coordinate(), size(), size(), style()).prop_map(
            |(centre_x, centre_y, radius_x, radius_y, style)| Shape::Ellipse {
                centre_x,
                centre_y,
                radius_x,
                radius_y,
                style
            }
        ),
        (point(), point(), style()).prop_map(|(from, to, style)| Shape::Line { from, to, style }),
        (segments(), style()).prop_map(|(segments, style)| Shape::Path { segments, style }),
        (
            coordinate(),
            coordinate(),
            "[A-Za-z][A-Za-z &]{0,10}",
            size(),
            1..=1000_u16,
            any::<bool>(),
            paint(),
            size(),
            prop::collection::vec(line(), 0..4),
        )
            .prop_map(
                |(x, y, family, size, weight, italic, fill, line_height, lines)| Shape::Text(
                    Text {
                        x,
                        y,
                        family,
                        size,
                        weight,
                        italic,
                        fill,
                        line_height,
                        lines
                    }
                )
            ),
    ]
}

fn transform() -> impl Strategy<Value = [f64; 6]> {
    prop_oneof![Just(svg::IDENTITY), prop::array::uniform6(coordinate())]
}

fn figure() -> impl Strategy<Value = Figure> {
    let leaf = (
        transform(),
        prop::option::of("[a-z][a-z0-9-]{0,8}"),
        shape(),
    )
        .prop_map(|(transform, role, shape)| Figure {
            transform,
            role,
            shape,
        });
    leaf.prop_recursive(3, 12, 3, |inner| {
        (
            transform(),
            prop::option::of("[a-z][a-z0-9-]{0,8}"),
            prop::collection::vec(inner, 0..3),
        )
            .prop_map(|(transform, role, figures)| Figure {
                transform,
                role,
                shape: Shape::Group(figures),
            })
    })
}

fn drawing() -> impl Strategy<Value = Drawing> {
    (size(), size()).prop_flat_map(|(width, height)| sized(width, height))
}

/// A drawing of `width` by `height`.
fn sized(width: f64, height: f64) -> impl Strategy<Value = Drawing> {
    prop::collection::vec(figure(), 0..4).prop_map(move |figures| Drawing {
        width,
        height,
        figures,
    })
}

fn properties() -> impl Strategy<Value = Properties> {
    (
        text(),
        prop_oneof![Just(1.0), floats::within(0.0..=1.0_f64)],
        any::<bool>(),
        prop::sample::select(Composite::ALL.to_vec()),
        any::<[bool; 3]>(),
    )
        .prop_map(
            |(name, opacity, visible, composite, [selected, edit_locked, alpha_preserve])| {
                Properties {
                    name,
                    opacity,
                    visible,
                    composite,
                    selected,
                    edit_locked,
                    alpha_preserve,
                }
            },
        )
}

fn editable(width: u32, height: u32) -> impl Strategy<Value = Editable<'static>> {
    (
        prop::option::of(("[a-z0-9]{1,8}", prop::collection::vec(any::<u8>(), 0..16))),
        any::<bool>(),
        prop::option::of(sized(f64::from(width), f64::from(height))),
        prop::collection::btree_map("[a-z][a-z0-9-]{0,10}", text(), 0..4),
    )
        .prop_map(move |(original, masked, drawing, parameters)| Editable {
            original: original.map(|(extension, bytes)| Original {
                extension,
                bytes: Cow::Owned(bytes),
            }),
            mask: masked.then(|| {
                Cow::Owned(grey(width, height, |x, y| {
                    u8::try_from((x + y) % 256).expect("a byte")
                }))
            }),
            drawing,
            parameters: parameters
                .into_iter()
                .filter(|(name, _)| !["original", "mask", "drawing"].contains(&name.as_str()))
                .collect::<BTreeMap<_, _>>(),
        })
}

fn layer() -> impl Strategy<Value = Layer<Content<'static>>> {
    (1..4_u32, 1..4_u32, any::<[u8; 4]>()).prop_flat_map(|(width, height, colour)| {
        (
            properties(),
            any::<i32>(),
            any::<i32>(),
            prop::option::of(editable(width, height)),
        )
            .prop_map(move |(properties, x, y, editable)| Layer {
                properties,
                x,
                y,
                content: Content {
                    pixels: Cow::Owned(picture(width, height, |_, _| colour)),
                    editable,
                },
            })
    })
}

fn nodes() -> impl Strategy<Value = Vec<Node<Content<'static>>>> {
    let leaf = layer().prop_map(Node::Layer);
    let node = leaf.prop_recursive(3, 16, 4, |inner| {
        (
            properties(),
            any::<bool>(),
            prop::collection::vec(inner, 0..4),
        )
            .prop_map(|(properties, isolated, nodes)| {
                Node::Group(Group {
                    properties,
                    isolated,
                    nodes,
                })
            })
    });
    prop::collection::vec(node, 0..4)
}

fn project() -> impl Strategy<Value = Project<'static>> {
    (
        1..=65_535_u32,
        1..=65_535_u32,
        prop::option::of((1..=0x7fff_ffff_u32, 1..=0x7fff_ffff_u32)),
        nodes(),
    )
        .prop_map(|(width, height, resolution, nodes)| Project {
            stack: Stack {
                width,
                height,
                resolution: resolution.map(|(horizontal, vertical)| Resolution {
                    horizontal,
                    vertical,
                }),
                nodes,
            },
            merged: Cow::Owned(picture(2, 1, |x, _| [u8::try_from(x).expect("a byte"); 4])),
            thumbnail: Cow::Owned(picture(1, 2, |_, y| [u8::try_from(y).expect("a byte"); 4])),
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_project_written_reads_back_as_itself_and_is_the_same_bytes_each_time(project in project()) {
        let bytes = written(&project);
        prop_assert_eq!(written(&project), bytes.clone());
        let read = read(&bytes, &Limits::default()).map_err(|error| TestCaseError::fail(atomos_error::said(&error)))?;
        prop_assert_eq!(read.project, project);
        prop_assert_eq!(read.notices, []);
    }

    #[test]
    fn a_drawing_written_reads_back_as_itself(drawing in drawing()) {
        let text = svg::write(&drawing).map_err(|error| TestCaseError::fail(atomos_error::said(&error)))?;
        prop_assert_eq!(svg::write(&drawing), Ok(text.clone()));
        let read = svg::read(text.as_bytes(), &Limits::default()).map_err(|error| TestCaseError::fail(atomos_error::said(&error)))?;
        prop_assert_eq!(read, drawing);
    }

    #[test]
    fn a_written_file_changed_anywhere_is_read_or_refused(
        changes in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..8),
    ) {
        let mut bytes = common::written(&common::project());
        for (index, value) in changes {
            let at = index.index(bytes.len());
            bytes[at] = value;
        }
        // Either is an answer; a file read is one the writer writes, and
        // written it reads back the same.
        if let Ok(loaded) = read(&bytes, &Limits::default()) {
            let again = write(&loaded.project, &Limits::default()).map_err(|error| TestCaseError::fail(atomos_error::said(&error)))?;
            let reread = read(&again, &Limits::default()).map_err(|error| TestCaseError::fail(atomos_error::said(&error)))?;
            prop_assert_eq!(reread.project, loaded.project);
        }
    }
}

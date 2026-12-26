// SPDX-License-Identifier: Apache-2.0

//! What the diagram engine's tests build drawings from: ids, points, nodes,
//! texts and lines, made by the crate's own constructors.

#![allow(
    dead_code,
    reason = "each test target uses the part of the helpers its tests need"
)]

use std::collections::BTreeSet;

use atomos_diagram::drawing::{Block, Cluster, Drawing, ElementId, End, Head, Kind, Line, Node};
use atomos_diagram::geometry::{Length, Point, Rectangle};
use atomos_diagram::text::{Role, Setting, Style, Text};

/// The bound every test drawing is held to unless a test says another:
/// 1100 pixels, the release document's column.
pub(crate) const BOUND: i32 = 1100;

/// `id` as an element's id.
pub(crate) fn id(id: &str) -> ElementId {
    ElementId::new(id).unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)))
}

/// The point `x`, `y` in whole pixels.
pub(crate) fn at(x: i32, y: i32) -> Point {
    Point::new(Length::whole(x), Length::whole(y))
}

/// An empty drawing of the figure `figure`, its caption `<figure>-caption`.
pub(crate) fn drawing(figure: &str) -> Drawing {
    Drawing::new(
        id(figure),
        id(&format!("{figure}-caption")),
        Length::whole(BOUND),
    )
}

/// The node `name` titled `title`, in the smallest box that holds it, its
/// corner at `x`, `y`.
pub(crate) fn node(name: &str, title: &str, x: i32, y: i32) -> Node {
    let block = Block::new((title, Setting::Prose), &[])
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
    Node::fitted(id(name), &block, at(x, y))
}

/// A text of `role` set as prose with the corner of its line box at `x`,
/// `y`.
pub(crate) fn text(content: &str, role: Role, x: i32, y: i32) -> Text {
    Text::at_corner(content, Style::new(role, Setting::Prose), at(x, y))
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)))
}

/// The edge `name` through `corners`, from `from` to `to` (an element's
/// name, or `""` for an end in the open), an arrow at its end.
pub(crate) fn edge(name: &str, from: &str, to: &str, corners: &[(i32, i32)]) -> Line {
    let end = |element: &str, head| {
        if element.is_empty() {
            End::open()
        } else {
            End::at(id(element), head)
        }
    };
    Line {
        id: id(name),
        kind: Kind::Edge,
        meanings: BTreeSet::new(),
        corners: corners.iter().map(|(x, y)| at(*x, *y)).collect(),
        radius: Length::ZERO,
        from: end(from, Head::Plain),
        to: end(to, Head::Arrow),
        labels: Vec::new(),
        jumps: false,
        link: None,
    }
}

/// The cluster `name` headed `heading`, its box from `x`, `y`, `width` by
/// `height` pixels, its heading at its top left, holding `members`.
pub(crate) fn cluster(
    name: &str,
    heading: &str,
    (x, y, width, height): (i32, i32, i32, i32),
    members: &[&str],
) -> Cluster {
    Cluster {
        id: id(name),
        meanings: BTreeSet::new(),
        rectangle: Rectangle::new(at(x, y), Length::whole(width), Length::whole(height)),
        heading: text(heading, Role::Heading, x + 8, y + 4),
        members: members.iter().map(|member| id(member)).collect(),
        link: None,
    }
}

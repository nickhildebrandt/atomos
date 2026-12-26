// SPDX-License-Identifier: Apache-2.0

//! The SVG writer: a [`Checked`] drawing as an SVG element for a page to
//! hold inline (decision 0314 sections 5 and 7).
//!
//! - **Semantic classes alone.** Every element carries what it is and what
//!   it means -- `node atomos`, `edge planned`, `title code` -- and no
//!   colour, font, size or style of its own: the house style sheet
//!   ([`crate::style`]) gives each its look, and the SVG holds no `<style>`
//!   element, so a page allows one style sheet by its digest.
//! - **Accessible.** The root is `role="img"`, its accessible name the
//!   page's caption by `aria-labelledby` -- no SVG `<title>`, which a
//!   browser shows as a tooltip -- and its first child the diagram in words
//!   ([`crate::words`]) as its `<desc>`, for screen readers alone (Q-502,
//!   decision 0087).
//! - **Ids of the figure's own.** Every id is the figure's id, a hyphen and
//!   the element's own id from its caller's model (`office-machine-gw01`),
//!   the description's `<figure>-desc`; a drawing refuses an element whose
//!   id would be written as its description's or its caption's
//!   ([`crate::drawing::Duplicate`]). Figures whose ids are not one
//!   another's beginning, followed by a hyphen, share no id on a page.
//! - **Links into the document.** An element with a [`Link`] is wrapped in
//!   an `<a>` to the document's section; nothing else can be written as a
//!   link.
//! - **The same drawing, the same bytes.** Every number is a [`Length`] on
//!   the grid, written as its shortest decimal; the elements are written in
//!   the drawing's order, clusters first, then buses, edges, the edges that
//!   jump the lines they cross, and nodes on top.
//!
//! The SVG is SVG 1.1's (the `svg`, `desc`, `g`, `a`, `rect`, `path` and
//! `text` elements, `xlink:href` for a link) with WAI-ARIA's `role` and
//! `aria-labelledby` on its root, as SVG-AAM maps them.

use std::fmt::Write as _;

use atomos_xml::escaped;

use crate::check::{Checked, Crossing};
use crate::drawing::{DESCRIPTION, ElementId, Head, Kind, Line, Link, Meaning};
use crate::geometry::{Length, Point, Segment};
use crate::text::{Anchor, Text};

/// SVG's namespace.
pub const NAMESPACE: &str = "http://www.w3.org/2000/svg";

/// `XLink`'s namespace, which SVG 1.1's links are in.
pub const XLINK: &str = "http://www.w3.org/1999/xlink";

/// How far an arrowhead reaches back along its line: 9 pixels.
const ARROW_LENGTH: f64 = 9.0;

/// How far an arrowhead reaches to either side of its line: 4 pixels.
const ARROW_HALF_WIDTH: f64 = 4.0;

/// How far the gap of a jump reaches along the jumping line on either
/// side of a crossing: 7 pixels.
const JUMP_HALF_LENGTH: f64 = 7.0;

/// A step of the grid, in pixels.
const STEP: f64 = 0.1;

/// The roundness of a node's corners: 4 pixels.
const NODE_RADIUS: Length = Length::whole(4);

/// The roundness of a cluster's corners: 8 pixels.
const CLUSTER_RADIUS: Length = Length::whole(8);

/// `checked` as an SVG element, one element a line, ending in a line feed.
#[must_use]
pub fn write(checked: &Checked) -> String {
    let drawing = checked.drawing();
    let figure = drawing.figure();
    let mut out = String::with_capacity(16 * 1024);
    let _ = writeln!(
        out,
        "<svg xmlns=\"{NAMESPACE}\" xmlns:xlink=\"{XLINK}\" class=\"diagram\" id=\"{figure}\" width=\"{width}\" \
         height=\"{height}\" viewBox=\"0 0 {width} {height}\" role=\"img\" aria-labelledby=\"{caption}\">",
        width = checked.width(),
        height = checked.height(),
        caption = drawing.caption(),
    );
    let _ = writeln!(
        out,
        "<desc id=\"{figure}-{DESCRIPTION}\">{}</desc>",
        escaped(&crate::words::description(drawing))
    );
    for cluster in drawing.clusters() {
        let group = Group::open(
            &mut out,
            figure,
            "cluster",
            &cluster.id,
            &cluster.meanings,
            cluster.link.as_ref(),
        );
        rectangle(&mut out, &cluster.rectangle, CLUSTER_RADIUS);
        text(&mut out, &cluster.heading);
        group.close(&mut out);
    }
    let lines = drawing.lines();
    let order = lines
        .iter()
        .filter(|line| line.kind == Kind::Bus)
        .chain(
            lines
                .iter()
                .filter(|line| line.kind == Kind::Edge && !line.jumps),
        )
        .chain(
            lines
                .iter()
                .filter(|line| line.kind == Kind::Edge && line.jumps),
        );
    for line in order {
        let group = Group::open(
            &mut out,
            figure,
            line.kind.word(),
            &line.id,
            &line.meanings,
            line.link.as_ref(),
        );
        if line.jumps {
            jumps(&mut out, line, checked.crossings());
        }
        let _ = writeln!(out, "<path d=\"{}\"/>", path(line));
        if line.from.head == Head::Arrow {
            let head: Vec<Point> = line.path().iter().take(2).rev().copied().collect();
            arrowhead(&mut out, &head);
        }
        if line.to.head == Head::Arrow {
            let mut path = line.path();
            let tail = path.split_off(path.len().saturating_sub(2));
            arrowhead(&mut out, &tail);
        }
        for label in &line.labels {
            text(&mut out, label);
        }
        group.close(&mut out);
    }
    for node in drawing.nodes() {
        let group = Group::open(
            &mut out,
            figure,
            "node",
            &node.id,
            &node.meanings,
            node.link.as_ref(),
        );
        rectangle(&mut out, &node.rectangle, NODE_RADIUS);
        for line in &node.texts {
            text(&mut out, line);
        }
        group.close(&mut out);
    }
    out.push_str("</svg>\n");
    out
}

/// An element's group, open, and whether a link was opened around it.
struct Group {
    linked: bool,
}

impl Group {
    /// Opens the group of the element `id` of `figure`, of the class
    /// `kind` and its meanings, inside a link where it has one.
    fn open(
        out: &mut String,
        figure: &ElementId,
        kind: &str,
        id: &ElementId,
        meanings: &std::collections::BTreeSet<Meaning>,
        link: Option<&Link>,
    ) -> Self {
        if let Some(link) = link {
            let _ = writeln!(out, "<a xlink:href=\"#{}\">", link.section());
        }
        let mut classes = kind.to_owned();
        for meaning in meanings {
            classes.push(' ');
            classes.push_str(meaning.word());
        }
        let _ = writeln!(out, "<g class=\"{classes}\" id=\"{figure}-{id}\">");
        Self {
            linked: link.is_some(),
        }
    }

    fn close(self, out: &mut String) {
        out.push_str("</g>\n");
        if self.linked {
            out.push_str("</a>\n");
        }
    }
}

fn rectangle(out: &mut String, rectangle: &crate::geometry::Rectangle, radius: Length) {
    let _ = writeln!(
        out,
        "<rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"{radius}\"/>",
        rectangle.left(),
        rectangle.top(),
        rectangle.width(),
        rectangle.height()
    );
}

fn text(out: &mut String, text: &Text) {
    let anchor = match text.anchor() {
        Anchor::Start => "",
        Anchor::Middle => " text-anchor=\"middle\"",
    };
    let _ = writeln!(
        out,
        "<text class=\"{}\" x=\"{}\" y=\"{}\"{anchor}>{}</text>",
        text.style().classes(),
        text.baseline().x,
        text.baseline().y,
        escaped(text.content())
    );
}

/// A line's path data: its corners, each round one a quadratic curve; no
/// straight piece where two bends meet, or a bend ends at the line's end.
fn path(line: &Line) -> String {
    /// A step of the path: straight to a point, or round a corner to one.
    enum Step {
        To(Point),
        Round(Point, Point),
    }
    let bends = line.bends();
    let steps: Vec<Step> = if bends.is_empty() {
        line.corners
            .iter()
            .map(|&corner| Step::To(corner))
            .collect()
    } else {
        let first = line.corners.first().map(|&corner| Step::To(corner));
        let last = line.corners.last().map(|&corner| Step::To(corner));
        let rounds = bends
            .iter()
            .flat_map(|bend| [Step::To(bend.start), Step::Round(bend.corner, bend.end)]);
        first.into_iter().chain(rounds).chain(last).collect()
    };
    let mut data = String::new();
    let mut here: Option<Point> = None;
    for step in steps {
        let to = match step {
            Step::To(to) if here == Some(to) => to,
            Step::To(to) if here.is_none() => {
                let _ = write!(data, "M{} {}", to.x, to.y);
                to
            }
            Step::To(to) => {
                let _ = write!(data, " L{} {}", to.x, to.y);
                to
            }
            Step::Round(corner, to) => {
                let _ = write!(data, " Q{} {} {} {}", corner.x, corner.y, to.x, to.y);
                to
            }
        };
        here = Some(to);
    }
    data
}

/// A point `t` pixels along the unit vector `(ux, uy)` from `(x, y)` and
/// `s` pixels across it, on the grid.
fn offset((x, y): (f64, f64), (ux, uy): (f64, f64), t: f64, s: f64) -> Point {
    Point::new(
        Length::pixels(x + t * ux - s * uy),
        Length::pixels(y + t * uy + s * ux),
    )
}

/// The direction from `from` to `to`, of length one; `None` where they are
/// one point.
fn direction(from: Point, to: Point) -> Option<(f64, f64)> {
    let segment = Segment::new(from, to);
    let length = segment.length();
    if length == 0.0 {
        return None;
    }
    let (x, y) = segment.at(1.0);
    Some((
        (x - from.x.in_pixels()) / length,
        (y - from.y.in_pixels()) / length,
    ))
}

/// An arrowhead at the second of `two`, pointing away from the first.
fn arrowhead(out: &mut String, two: &[Point]) {
    let [from, tip] = two else {
        return;
    };
    let Some(unit) = direction(*from, *tip) else {
        return;
    };
    let at = (tip.x.in_pixels(), tip.y.in_pixels());
    let left = offset(at, unit, -ARROW_LENGTH, ARROW_HALF_WIDTH);
    let right = offset(at, unit, -ARROW_LENGTH, -ARROW_HALF_WIDTH);
    let _ = writeln!(
        out,
        "<path class=\"arrowhead\" d=\"M{} {} L{} {} L{} {} Z\"/>",
        tip.x, tip.y, left.x, left.y, right.x, right.y
    );
}

/// A gap of the background beneath `line` at each crossing the check
/// counted of it ([`Checked::crossings`]) -- the lines it neither ends on
/// nor is ended on by -- along the pieces of it the crossing lies on, never
/// beyond them: the line jumps them.
fn jumps(out: &mut String, line: &Line, crossings: &[Crossing]) {
    let pieces = line.segments();
    let gaps = crossings
        .iter()
        .filter(|crossing| crossing.lines.0 == line.id || crossing.lines.1 == line.id)
        .flat_map(|crossing| {
            let at = (crossing.at.x.in_pixels(), crossing.at.y.in_pixels());
            // Each piece the crossing lies on, but for its rounding to the
            // grid -- two where it is a joint of the line -- with the gap
            // along it no further than the piece reaches either way.
            pieces
                .iter()
                .filter(move |piece| piece.distance(at) <= STEP)
                .filter_map(move |piece| {
                    let reach = |end: Point| {
                        let (x, y) = (end.x.in_pixels() - at.0, end.y.in_pixels() - at.1);
                        x.hypot(y).min(JUMP_HALF_LENGTH)
                    };
                    let (back, forth) = (reach(piece.from), reach(piece.to));
                    direction(piece.from, piece.to).map(|unit| (at, unit, back, forth))
                })
        });
    for (at, unit, back, forth) in gaps {
        let start = offset(at, unit, -back, 0.0);
        let end = offset(at, unit, forth, 0.0);
        let _ = writeln!(
            out,
            "<path class=\"jump\" d=\"M{} {} L{} {}\"/>",
            start.x, start.y, end.x, end.y
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{arrowhead, direction};
    use crate::geometry::{Length, Point};

    /// Verifies: REQ-DIAGRAM-29. Technique: boundary. Oracle: specification.
    #[test]
    fn an_arrowhead_needs_a_direction_and_points_along_it() {
        let at = |x: i32, y: i32| Point::new(Length::whole(x), Length::whole(y));
        let mut out = String::new();
        arrowhead(&mut out, &[at(1, 1)]);
        arrowhead(&mut out, &[at(1, 1), at(1, 1)]);
        assert_eq!(out, "");
        assert_eq!(direction(at(0, 0), at(0, 0)), None);
        arrowhead(&mut out, &[at(0, 0), at(20, 0)]);
        assert_eq!(
            out,
            "<path class=\"arrowhead\" d=\"M20 0 L11 4 L11 -4 Z\"/>\n"
        );
    }
}

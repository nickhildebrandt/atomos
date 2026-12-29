// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-system-monitor`: `src/gsm-graph.c`, `src/load-graph.cpp`; ported to Rust,
//! drawn as GSK paths, the curves never overshooting, the description the legend's.
//!
//! A graph of the Resources page (upstream's `GsmGraph`,
//! `src/gsm-graph.c`, and the drawing of `src/load-graph.cpp`): lines of
//! the last [`points`](Graph::points) values, the newest at the right,
//! drawn over a grid of quarters as GSK paths -- straight from point to
//! point, or, where [`smooth`](Graph::smooth), as upstream's Bezier
//! curves, each leaving and reaching its points level, so that a curve
//! never overshoots the values it joins; and, where
//! [`stacked`](Graph::stacked), as upstream's stacked area chart: each
//! line the sum of those before it, each its share of the whole, filled
//! down to the bottom from the last line to the first.
//!
//! A line's values are fractions of the graph's height, from nought at the
//! bottom to one at the top; the page scales a rate to its ceiling before
//! it hands it over. The values reach the graph as a whole series each
//! second, from the model's [`Resources`], which notifies nobody: so the
//! page hands them over by [`Graph::set_lines`], a mirror the rulebook
//! allows for a value written from a source that notifies nobody (R4.5),
//! and the graph draws them again.
//!
//! A screen reader reads the graph as an image whose description is what
//! its legend says now (upstream's issue #12), which the page sets.
//!
//! [`Resources`]: atomos_system_monitor_model::resources::Resources

mod imp;

use adw::prelude::*;
use atomos_system_monitor_model::resources;
use glib::subclass::prelude::*;

/// How many points a graph holds at first: a minute of seconds, the
/// default of upstream's `graph-data-points`.
pub const POINTS: usize = 60;

/// The graph's height, upstream's.
const HEIGHT: i32 = 120;

/// The bands of the grid: quarters.
const GRID_LINES: u16 = 4;

glib::wrapper! {
    /// A graph of lines.
    pub struct Graph(ObjectSubclass<imp::Graph>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

/// One line of a graph: its values, oldest first, and its colour.
#[derive(Debug, Clone, PartialEq)]
pub struct Line {
    /// Fractions of the height, oldest first.
    pub values: Vec<f64>,
    /// The line's colour.
    pub colour: gtk::gdk::RGBA,
}

impl Graph {
    /// Draws `lines` from now on.
    pub fn set_lines(&self, lines: Vec<Line>) {
        self.imp().lines.replace(lines);
        self.queue_draw();
    }

    /// The lines drawn now.
    #[must_use]
    pub fn lines(&self) -> Vec<Line> {
        self.imp().lines.borrow().clone()
    }
}

/// The colour `written` names, as CSS writes one; grey where it names
/// none.
#[must_use]
pub fn colour(written: &str) -> gtk::gdk::RGBA {
    gtk::gdk::RGBA::parse(written).unwrap_or(gtk::gdk::RGBA::new(0.5, 0.5, 0.5, 1.0))
}

/// `colour` as the settings keep a colour, `#rrggbb`: an opaque colour as
/// upstream writes one, which every reader of CSS reads.
#[must_use]
pub fn written(colour: &gtk::gdk::RGBA) -> String {
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a channel clamped to nought and one, times 255 and rounded, is a byte"
    )]
    let byte = |channel: f32| (channel.clamp(0.0, 1.0) * 255.0).round() as u8;
    format!(
        "#{:02x}{:02x}{:02x}",
        byte(colour.red()),
        byte(colour.green()),
        byte(colour.blue())
    )
}

/// `lines` stacked as upstream's stacked chart draws them, point by point
/// (the model's [`resources::stacked`]): each point the sum of the
/// lines' up to it, each a share of the whole. The lines are aligned at
/// their newest points, as the graph draws them, and cut to the shortest.
fn stacked(lines: &[Vec<f64>]) -> Vec<Vec<f64>> {
    let length = lines.iter().map(Vec::len).min().unwrap_or(0);
    let mut stacked = vec![Vec::with_capacity(length); lines.len()];
    for point in 0..length {
        let loads: Vec<f64> = lines
            .iter()
            .map(|line| line[line.len() - length + point])
            .collect();
        for (line, load) in stacked.iter_mut().zip(resources::stacked(&loads)) {
            line.push(load);
        }
    }
    stacked
}

/// How a graph draws its lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Drawing {
    /// Bezier curves rather than straight lines.
    smooth: bool,
    /// Closed down to the bottom, to be filled.
    filled: bool,
}

/// The path of `values` across a graph `width` by `height` that holds
/// `points`, the newest at the right edge and each fraction clamped to
/// the graph, drawn as `drawing` says; none for fewer than two values.
fn path(
    values: &[f64],
    points: usize,
    width: f32,
    height: f32,
    drawing: Drawing,
) -> Option<gtk::gsk::Path> {
    let shown = &values[values.len().saturating_sub(points)..];
    if shown.len() < 2 {
        return None;
    }
    #[expect(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        reason = "a graph's points are at most hundreds, and a fraction of a pixel is drawn as one"
    )]
    let place = |index: usize, value: f64| {
        let step = width / (points - 1) as f32;
        let x = width - step * (shown.len() - 1 - index) as f32;
        let y = height - height * value.clamp(0.0, 1.0) as f32;
        (x, y)
    };
    let builder = gtk::gsk::PathBuilder::new();
    let (first, _) = place(0, shown[0]);
    let mut last = place(0, shown[0]);
    builder.move_to(last.0, last.1);
    for (index, value) in shown.iter().enumerate().skip(1) {
        let (x, y) = place(index, *value);
        if drawing.smooth {
            // Upstream's curve: both control points halfway across, the
            // first at the height left, the second at the height reached.
            let middle = f32::midpoint(last.0, x);
            builder.cubic_to(middle, last.1, middle, y, x, y);
        } else {
            builder.line_to(x, y);
        }
        last = (x, y);
    }
    if drawing.filled {
        builder.line_to(last.0, height);
        builder.line_to(first, height);
        builder.close();
    }
    Some(builder.to_path())
}

#[cfg(test)]
mod tests {
    use super::{Drawing, colour, path, stacked, written};

    /// Straight lines, stroked.
    const LINES: Drawing = Drawing {
        smooth: false,
        filled: false,
    };

    fn drawn(values: &[f64], points: usize, drawing: Drawing) -> String {
        path(values, points, 100.0, 50.0, drawing)
            .map_or_else(String::new, |path| path.to_str().to_string())
    }

    #[test]
    fn a_path_needs_two_values_and_holds_the_newest() {
        assert!(path(&[], 60, 100.0, 50.0, LINES).is_none());
        assert!(path(&[0.5], 60, 100.0, 50.0, LINES).is_none());
        // The oldest value falls off the left edge; the newest is at the
        // right, a value above one clamped to the top.
        assert_eq!(
            drawn(&[0.0, 1.0, 2.0, 0.5], 3, LINES),
            "M 0 0 L 50 0 L 100 25"
        );
    }

    #[test]
    fn a_smooth_path_curves_level_between_its_points() {
        let smooth = Drawing {
            smooth: true,
            filled: false,
        };
        assert_eq!(
            drawn(&[0.0, 1.0, 0.5], 3, smooth),
            "M 0 50 C 25 50, 25 0, 50 0 C 75 0, 75 25, 100 25"
        );
    }

    #[test]
    fn a_filled_path_is_closed_along_the_bottom() {
        let filled = Drawing {
            smooth: false,
            filled: true,
        };
        assert_eq!(
            drawn(&[1.0, 0.5], 3, filled),
            "M 50 0 L 100 25 L 100 50 L 50 50 Z"
        );
    }

    #[test]
    fn stacked_lines_add_their_shares_point_by_point() {
        assert_eq!(
            stacked(&[vec![9.0, 0.5, 1.0], vec![0.25, 0.5]]),
            [vec![0.25, 0.5], vec![0.375, 0.75]]
        );
        assert_eq!(stacked(&[]), Vec::<Vec<f64>>::new());
    }

    #[test]
    fn a_colour_is_read_or_grey_and_written_as_upstream_writes_it() {
        assert_eq!(colour("#ff0000"), gtk::gdk::RGBA::new(1.0, 0.0, 0.0, 1.0));
        assert_eq!(colour("no colour"), gtk::gdk::RGBA::new(0.5, 0.5, 0.5, 1.0));
        assert_eq!(written(&colour("#e01b24")), "#e01b24");
        assert_eq!(
            written(&gtk::gdk::RGBA::new(2.0, -1.0, 0.5, 0.3)),
            "#ff0080"
        );
    }
}

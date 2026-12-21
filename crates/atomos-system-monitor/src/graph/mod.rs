// SPDX-License-Identifier: GPL-3.0-or-later

//! A graph of the Resources page (upstream's `GsmGraph`,
//! `src/gsm-graph.c`): lines of the last minute's values, the newest at
//! the right, drawn over a grid of quarters as GSK paths.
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
use glib::subclass::prelude::*;

/// How many points a graph holds: a minute of seconds, upstream's
/// `graph-data-points`.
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

/// The colour `written` names, `#rrggbb`; grey where it names none.
#[must_use]
pub fn colour(written: &str) -> gtk::gdk::RGBA {
    gtk::gdk::RGBA::parse(written).unwrap_or(gtk::gdk::RGBA::new(0.5, 0.5, 0.5, 1.0))
}

/// The path of `values` across a graph `width` by `height` that holds
/// `points`, the newest at the right edge and each fraction clamped to
/// the graph; none for fewer than two values.
fn path(values: &[f64], points: usize, width: f32, height: f32) -> Option<gtk::gsk::Path> {
    let shown = &values[values.len().saturating_sub(points)..];
    if shown.len() < 2 {
        return None;
    }
    #[expect(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        reason = "a graph's points are a few dozen, and a fraction of a pixel is drawn as one"
    )]
    let place = |index: usize, value: f64| {
        let step = width / (points - 1) as f32;
        let x = width - step * (shown.len() - 1 - index) as f32;
        let y = height - height * value.clamp(0.0, 1.0) as f32;
        (x, y)
    };
    let builder = gtk::gsk::PathBuilder::new();
    for (index, value) in shown.iter().enumerate() {
        let (x, y) = place(index, *value);
        if index == 0 {
            builder.move_to(x, y);
        } else {
            builder.line_to(x, y);
        }
    }
    Some(builder.to_path())
}

#[cfg(test)]
mod tests {
    use super::{colour, path};

    #[test]
    fn a_path_needs_two_values_and_holds_the_newest() {
        assert!(path(&[], 60, 100.0, 50.0).is_none());
        assert!(path(&[0.5], 60, 100.0, 50.0).is_none());
        let drawn = path(&[0.0, 1.0, 2.0, 0.5], 3, 100.0, 50.0)
            .map_or_else(String::new, |path| path.to_str().to_string());
        // The oldest value falls off the left edge; the newest is at the
        // right, a value above one clamped to the top.
        assert_eq!(drawn, "M 0 0 L 50 0 L 100 25");
    }

    #[test]
    fn a_colour_is_read_or_grey() {
        assert_eq!(colour("#ff0000"), gtk::gdk::RGBA::new(1.0, 0.0, 0.0, 1.0));
        assert_eq!(colour("no colour"), gtk::gdk::RGBA::new(0.5, 0.5, 0.5, 1.0));
    }
}

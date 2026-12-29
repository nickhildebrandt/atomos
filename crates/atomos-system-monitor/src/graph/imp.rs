// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-system-monitor`: `src/gsm-graph.c`; ported to Rust as a GTK 4 subclass.
//!
//! The graph's subclass: its lines, how many points it holds, how it draws
//! them, and the drawing.

use std::cell::{Cell, RefCell};

use adw::subclass::prelude::*;
use gtk::prelude::*;

use super::{Drawing, Line};

/// The graph's subclass.
#[derive(Debug, glib::Properties)]
#[properties(wrapper_type = super::Graph)]
pub struct Graph {
    /// The lines drawn, each a series of fractions of the graph's height.
    pub(super) lines: RefCell<Vec<Line>>,
    /// How many points the graph holds across its width: upstream's
    /// `graph-data-points`.
    #[property(get, set = Self::set_points, minimum = 2, default = 60)]
    pub(super) points: Cell<i32>,
    /// Whether the lines are smooth curves: upstream's `cpu-smooth-graph`.
    #[property(get, set = Self::set_smooth)]
    pub(super) smooth: Cell<bool>,
    /// Whether the lines are stacked and filled: upstream's
    /// `cpu-stacked-area-chart`, which only the processors' graph follows.
    #[property(get, set = Self::set_stacked)]
    pub(super) stacked: Cell<bool>,
}

impl Default for Graph {
    fn default() -> Self {
        Self {
            lines: RefCell::default(),
            points: Cell::new(60),
            smooth: Cell::default(),
            stacked: Cell::default(),
        }
    }
}

impl Graph {
    /// Holds `points` points across the width from now on.
    fn set_points(&self, points: i32) {
        self.points.set(points);
        self.obj().queue_draw();
    }

    /// Draws smooth curves, or straight lines.
    fn set_smooth(&self, smooth: bool) {
        self.smooth.set(smooth);
        self.obj().queue_draw();
    }

    /// Stacks and fills the lines, or strokes each.
    fn set_stacked(&self, stacked: bool) {
        self.stacked.set(stacked);
        self.obj().queue_draw();
    }
}

#[glib::object_subclass]
impl ObjectSubclass for Graph {
    const NAME: &'static str = "AtomosSystemMonitorGraph";
    type Type = super::Graph;
    type ParentType = gtk::Widget;

    fn class_init(class: &mut Self::Class) {
        class.set_css_name("graph");
        class.set_accessible_role(gtk::AccessibleRole::Img);
    }
}

#[glib::derived_properties]
impl ObjectImpl for Graph {
    fn constructed(&self) {
        self.parent_constructed();
        self.obj().set_height_request(super::HEIGHT);
    }
}

impl WidgetImpl for Graph {
    fn snapshot(&self, snapshot: &gtk::Snapshot) {
        let widget = self.obj();
        #[expect(
            clippy::cast_precision_loss,
            reason = "a widget's size in pixels is far below f32's exact integers"
        )]
        let (width, height) = (widget.width() as f32, widget.height() as f32);
        let grid = widget.color().with_alpha(0.15);
        let frame = gtk::graphene::Rect::new(0.0, 0.0, width, height);
        snapshot.append_border(
            &gtk::gsk::RoundedRect::from_rect(frame, 0.0),
            &[1.0; 4],
            &[grid; 4],
        );
        for step in 1..super::GRID_LINES {
            let y = (height * f32::from(step) / f32::from(super::GRID_LINES)).round();
            snapshot.append_color(&grid, &gtk::graphene::Rect::new(0.0, y, width, 1.0));
        }
        let points = usize::try_from(self.points.get()).unwrap_or(2);
        let drawing = Drawing {
            smooth: self.smooth.get(),
            filled: self.stacked.get(),
        };
        let lines = self.lines.borrow();
        if drawing.filled {
            // Upstream's order: the last line, the sum of all, first, so
            // that each line before it is filled over it.
            let values: Vec<Vec<f64>> = lines.iter().map(|line| line.values.clone()).collect();
            let stacked = super::stacked(&values);
            for (line, values) in lines.iter().zip(&stacked).rev() {
                if let Some(path) = super::path(values, points, width, height, drawing) {
                    snapshot.append_fill(&path, gtk::gsk::FillRule::Winding, &line.colour);
                }
            }
            return;
        }
        let stroke = gtk::gsk::Stroke::new(2.0);
        stroke.set_line_join(gtk::gsk::LineJoin::Round);
        for line in lines.iter() {
            if let Some(path) = super::path(&line.values, points, width, height, drawing) {
                snapshot.append_stroke(&path, &stroke, &line.colour);
            }
        }
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later

//! The graph's subclass: its lines and how it draws them.

use std::cell::{Cell, RefCell};

use adw::subclass::prelude::*;
use gtk::prelude::*;

use super::Line;

/// The graph's subclass.
#[derive(Debug, Default)]
pub struct Graph {
    /// The lines drawn, each a series of fractions of the graph's height.
    pub(super) lines: RefCell<Vec<Line>>,
    /// How many points the graph holds across its width.
    pub(super) points: Cell<usize>,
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

impl ObjectImpl for Graph {
    fn constructed(&self) {
        self.parent_constructed();
        self.points.set(super::POINTS);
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
        let points = self.points.get().max(2);
        let stroke = gtk::gsk::Stroke::new(2.0);
        stroke.set_line_join(gtk::gsk::LineJoin::Round);
        for line in self.lines.borrow().iter() {
            if let Some(path) = super::path(&line.values, points, width, height) {
                snapshot.append_stroke(&path, &stroke, &line.colour);
            }
        }
    }
}

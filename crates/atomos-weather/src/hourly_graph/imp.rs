// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-weather`: `src/app/hourlyForecast.ts`, `data/hour-entry.ui`; ported to Rust as
//! one widget drawn with GSK's paths, its colours the stylesheet's.
//!
//! The hourly graph's subclass: its report, its columns, its style nodes
//! and its drawing.

use std::cell::{Cell, RefCell};

use atomos_weather_model::hours::Scale;
use gtk::graphene::{Point, Rect};
use gtk::gsk;
use gtk::prelude::*;
use gtk::subclass::prelude::*;

use super::{COLUMN, COLUMN_PADDING, Column, ICON, Rows, centre, height};
use crate::messages;
use crate::report::Report;

/// The alpha of the percentiles' band, of the curve's colour.
const BAND: f32 = 0.25;

/// The alpha of a bar of no probability, of the bars' colour; a bar of a
/// certain one is opaque.
const BAR_FAINTEST: f64 = 0.35;

/// The width of the curve, in pixels.
const CURVE_WIDTH: f32 = 2.0;

/// The room between two bars, in pixels.
const BAR_GAP: f64 = 8.0;

/// The hourly graph's subclass.
#[derive(Debug, glib::Properties)]
#[properties(wrapper_type = super::HourlyGraph)]
pub struct HourlyGraph {
    /// The report whose hours are drawn.
    #[property(get, set = Self::set_report, nullable)]
    pub(super) report: RefCell<Option<Report>>,
    /// The columns, written.
    pub(super) columns: RefCell<Vec<Column>>,
    /// The scale the columns are drawn against.
    pub(super) scale: Cell<Option<Scale>>,
    /// The style node of the curve's colour, never shown.
    pub(super) curve: gtk::Box,
    /// The style node of the bars' colour, never shown.
    pub(super) bar: gtk::Box,
}

impl Default for HourlyGraph {
    fn default() -> Self {
        let node = |class: &str| {
            gtk::Box::builder()
                .css_classes([class])
                .accessible_role(gtk::AccessibleRole::Presentation)
                .build()
        };
        Self {
            report: RefCell::default(),
            columns: RefCell::default(),
            scale: Cell::new(None),
            curve: node("temperature-line"),
            bar: node("precipitation-bar"),
        }
    }
}

impl HourlyGraph {
    /// Sets the report, and writes its columns.
    fn set_report(&self, report: Option<Report>) {
        self.obj().written(report.as_ref());
        self.report.replace(report);
    }

    /// A layout of `text` in the graph's font.
    fn layout(&self, text: &str) -> gtk::pango::Layout {
        self.obj().create_pango_layout(Some(text))
    }

    /// The height of a line of text, and the width of a column: the
    /// narrowest, or the widest label's and some room.
    fn metrics(&self) -> (f64, f64) {
        let (_, line) = self.layout("0").pixel_size();
        let widest = self
            .columns
            .borrow()
            .iter()
            .flat_map(|column| [&column.label, &column.temperature])
            .map(|text| self.layout(text).pixel_size().0)
            .max()
            .unwrap_or_default();
        (
            f64::from(line),
            COLUMN.max(f64::from(widest) + COLUMN_PADDING),
        )
    }

    /// Draws `text` centred on `x`, its top at `top`.
    fn centred(
        &self,
        snapshot: &gtk::Snapshot,
        text: &str,
        x: f64,
        top: f64,
        colour: &gtk::gdk::RGBA,
    ) {
        let layout = self.layout(text);
        let (width, _) = layout.pixel_size();
        snapshot.save();
        snapshot.translate(&point(x - f64::from(width) / 2.0, top));
        snapshot.append_layout(&layout, colour);
        snapshot.restore();
    }

    /// Draws the picture `icon` centred on `x`, its top at `top`.
    fn icon(&self, snapshot: &gtk::Snapshot, icon: &str, x: f64, top: f64) {
        let graph = self.obj();
        let theme = gtk::IconTheme::for_display(&graph.display());
        let paintable = theme.lookup_icon(
            icon,
            &[],
            // The picture's side, a whole number of pixels.
            24,
            graph.scale_factor(),
            graph.direction(),
            gtk::IconLookupFlags::empty(),
        );
        snapshot.save();
        snapshot.translate(&point(x - ICON / 2.0, top));
        paintable.snapshot(snapshot, ICON, ICON);
        snapshot.restore();
    }
}

/// A point of the graph.
#[expect(
    clippy::cast_possible_truncation,
    reason = "pixel coordinates of a widget, far within an f32"
)]
fn point(x: f64, y: f64) -> Point {
    Point::new(x as f32, y as f32)
}

/// A rectangle of the graph.
#[expect(
    clippy::cast_possible_truncation,
    reason = "pixel coordinates of a widget, far within an f32"
)]
fn rectangle(x: f64, y: f64, width: f64, height: f64) -> Rect {
    Rect::new(x as f32, y as f32, width as f32, height as f32)
}

#[glib::object_subclass]
impl ObjectSubclass for HourlyGraph {
    const NAME: &'static str = "AtomosWeatherHourlyGraph";
    type Type = super::HourlyGraph;
    type ParentType = gtk::Widget;

    fn class_init(class: &mut Self::Class) {
        class.set_css_name("hourlygraph");
        class.set_accessible_role(gtk::AccessibleRole::Img);
    }
}

#[glib::derived_properties]
impl ObjectImpl for HourlyGraph {
    fn constructed(&self) {
        self.parent_constructed();
        let graph = self.obj();
        self.curve.set_parent(&*graph);
        self.bar.set_parent(&*graph);
        graph.update_property(&[gtk::accessible::Property::Label(&messages::translated(
            messages::HOURLY_FORECAST,
        ))]);
    }

    fn dispose(&self) {
        self.curve.unparent();
        self.bar.unparent();
    }
}

impl WidgetImpl for HourlyGraph {
    fn measure(&self, orientation: gtk::Orientation, _for_size: i32) -> (i32, i32, i32, i32) {
        let (line, column) = self.metrics();
        let count = self.columns.borrow().len();
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_precision_loss,
            reason = "a graph's pixels: at most 200 columns of a few hundred pixels"
        )]
        let size = match orientation {
            gtk::Orientation::Horizontal => (count as f64 * column).ceil() as i32,
            _ => Rows::of(line).height.ceil() as i32,
        };
        (size, size, -1, -1)
    }

    fn size_allocate(&self, _width: i32, _height: i32, _baseline: i32) {
        // The style nodes take no room: only their colours are read.
        let none = gtk::Allocation::new(0, 0, 0, 0);
        self.curve.size_allocate(&none, -1);
        self.bar.size_allocate(&none, -1);
    }

    fn snapshot(&self, snapshot: &gtk::Snapshot) {
        let graph = self.obj();
        let columns = self.columns.borrow();
        let Some(scale) = self.scale.get() else {
            return;
        };
        let (line, width) = self.metrics();
        let rows = Rows::of(line);
        let mirrored = graph.direction() == gtk::TextDirection::Rtl;
        let text = graph.color();
        let dim = text.with_alpha(text.alpha() * 0.7);
        let curve_colour = self.curve.color();
        let bar_colour = self.bar.color();
        let count = columns.len();
        let x = |index: usize| centre(index, count, width, mirrored);
        let y = |degrees: f64| {
            rows.curve_bottom - height(degrees, &scale) * (rows.curve_bottom - rows.curve)
        };
        // The band: a quadrilateral between every two columns that both
        // have their percentiles, filled as one path, so that no seam
        // shows where two meet.
        let band = gsk::PathBuilder::new();
        let mut banded = false;
        for (index, (first, second)) in columns.iter().zip(columns.iter().skip(1)).enumerate() {
            if let (Some((low, high)), Some((next_low, next_high))) = (first.band, second.band) {
                let (from, to) = (x(index), x(index + 1));
                let [start, corners @ ..] = [
                    point(from, y(high)),
                    point(to, y(next_high)),
                    point(to, y(next_low)),
                    point(from, y(low)),
                ];
                band.move_to(start.x(), start.y());
                for corner in corners {
                    band.line_to(corner.x(), corner.y());
                }
                band.close();
                banded = true;
            }
        }
        if banded {
            snapshot.append_fill(
                &band.to_path(),
                gsk::FillRule::Winding,
                &curve_colour.with_alpha(curve_colour.alpha() * BAND),
            );
        }
        // The curve through every column's temperature.
        let curve = gsk::PathBuilder::new();
        for (index, column) in columns.iter().enumerate() {
            let at = point(x(index), y(column.degrees));
            if index == 0 {
                curve.move_to(at.x(), at.y());
            } else {
                curve.line_to(at.x(), at.y());
            }
        }
        let stroke = gsk::Stroke::new(CURVE_WIDTH);
        stroke.set_line_join(gsk::LineJoin::Round);
        stroke.set_line_cap(gsk::LineCap::Round);
        snapshot.append_stroke(&curve.to_path(), &stroke, &curve_colour);
        for (index, column) in columns.iter().enumerate() {
            let centre = x(index);
            self.centred(snapshot, &column.label, centre, rows.label, &dim);
            self.icon(snapshot, column.icon, centre, rows.icon);
            self.centred(
                snapshot,
                &column.temperature,
                centre,
                rows.temperature,
                &text,
            );
            if let Some(precipitation) = column.precipitation.filter(|amount| *amount > 0.0) {
                let full = rows.bars_bottom - rows.bars;
                let tall = (precipitation / scale.wettest).clamp(0.0, 1.0) * full;
                let certainty = column.probability.unwrap_or(1.0);
                #[expect(clippy::cast_possible_truncation, reason = "an alpha between 0 and 1")]
                let alpha = (BAR_FAINTEST + (1.0 - BAR_FAINTEST) * certainty) as f32;
                let bar = rectangle(
                    centre - (width - BAR_GAP) / 2.0,
                    rows.bars_bottom - tall.max(1.0),
                    width - BAR_GAP,
                    tall.max(1.0),
                );
                snapshot.append_color(&bar_colour.with_alpha(bar_colour.alpha() * alpha), &bar);
            }
            if let Some(chance) = &column.chance {
                self.centred(snapshot, chance, centre, rows.chance, &dim);
            }
        }
    }
}

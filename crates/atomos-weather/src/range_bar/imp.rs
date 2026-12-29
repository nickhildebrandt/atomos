// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-weather`: `src/app/thermometer.ts`; ported to Rust, its colours the stylesheet's.
//!
//! The range bar's subclass: its two fractions, its style nodes and its
//! drawing.

use std::cell::Cell;

use gtk::prelude::*;
use gtk::subclass::prelude::*;

/// The bar's height, in pixels.
pub(super) const HEIGHT: i32 = 6;

/// The width the bar asks for at least and at best, in pixels: at least
/// little enough that a day's row in the narrowest window holds its low
/// and its high, each with its unit (CONTRIBUTING §5d rule 55), in every
/// language the Weather ships.
const WIDTH: (i32, i32) = (8, 120);

/// The alpha of the track, of the text's colour.
const TRACK: f32 = 0.15;

/// The range bar's subclass.
#[derive(Debug, glib::Properties)]
#[properties(wrapper_type = super::RangeBar)]
pub struct RangeBar {
    /// Where the day's low lies on the week's scale, 0 to 1.
    #[property(get, set = Self::set_low, minimum = 0.0, maximum = 1.0)]
    pub(super) low: Cell<f64>,
    /// Where the day's high lies on the week's scale, 0 to 1.
    #[property(get, set = Self::set_high, minimum = 0.0, maximum = 1.0)]
    pub(super) high: Cell<f64>,
    /// The style node of the cold end's colour, never shown.
    pub(super) cold: gtk::Box,
    /// The style node of the warm end's colour, never shown.
    pub(super) warm: gtk::Box,
}

impl Default for RangeBar {
    fn default() -> Self {
        let node = |class: &str| {
            gtk::Box::builder()
                .css_classes([class])
                .accessible_role(gtk::AccessibleRole::Presentation)
                .build()
        };
        Self {
            low: Cell::new(0.0),
            high: Cell::new(1.0),
            cold: node("low-temperature"),
            warm: node("high-temperature"),
        }
    }
}

impl RangeBar {
    /// Sets the low, and draws again.
    fn set_low(&self, low: f64) {
        self.low.set(low);
        self.obj().queue_draw();
    }

    /// Sets the high, and draws again.
    fn set_high(&self, high: f64) {
        self.high.set(high);
        self.obj().queue_draw();
    }
}

#[glib::object_subclass]
impl ObjectSubclass for RangeBar {
    const NAME: &'static str = "AtomosWeatherRangeBar";
    type Type = super::RangeBar;
    type ParentType = gtk::Widget;

    fn class_init(class: &mut Self::Class) {
        class.set_css_name("rangebar");
        class.set_accessible_role(gtk::AccessibleRole::Presentation);
    }
}

#[glib::derived_properties]
impl ObjectImpl for RangeBar {
    fn constructed(&self) {
        self.parent_constructed();
        let bar = self.obj();
        bar.set_valign(gtk::Align::Center);
        self.cold.set_parent(&*bar);
        self.warm.set_parent(&*bar);
    }

    fn dispose(&self) {
        self.cold.unparent();
        self.warm.unparent();
    }
}

impl WidgetImpl for RangeBar {
    fn measure(&self, orientation: gtk::Orientation, _for_size: i32) -> (i32, i32, i32, i32) {
        match orientation {
            gtk::Orientation::Horizontal => (WIDTH.0, WIDTH.1, -1, -1),
            _ => (HEIGHT, HEIGHT, -1, -1),
        }
    }

    fn size_allocate(&self, _width: i32, _height: i32, _baseline: i32) {
        // The style nodes take no room: only their colours are read.
        let none = gtk::Allocation::new(0, 0, 0, 0);
        self.cold.size_allocate(&none, -1);
        self.warm.size_allocate(&none, -1);
    }

    fn snapshot(&self, snapshot: &gtk::Snapshot) {
        let bar = self.obj();
        let (width, height) = (bar.width(), bar.height().min(HEIGHT));
        let mirrored = bar.direction() == gtk::TextDirection::Rtl;
        let text = bar.color();
        let radius = f64::from(height) / 2.0;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "pixel coordinates of a widget, far within an f32"
        )]
        let rounded = |start: f64, length: f64| {
            gtk::gsk::RoundedRect::from_rect(
                gtk::graphene::Rect::new(
                    start as f32,
                    0.0,
                    length as f32,
                    f64::from(height) as f32,
                ),
                radius as f32,
            )
        };
        let track = rounded(0.0, f64::from(width));
        snapshot.push_rounded_clip(&track);
        snapshot.append_color(&text.with_alpha(text.alpha() * TRACK), track.bounds());
        snapshot.pop();
        let (start, length) = super::span(
            self.low.get(),
            self.high.get(),
            f64::from(width),
            f64::from(height),
            mirrored,
        );
        let filled = rounded(start, length);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "pixel coordinates of a widget, far within an f32"
        )]
        let end = f64::from(width) as f32;
        let (from, to) = if mirrored { (end, 0.0) } else { (0.0, end) };
        snapshot.push_rounded_clip(&filled);
        snapshot.append_linear_gradient(
            filled.bounds(),
            &gtk::graphene::Point::new(from, 0.0),
            &gtk::graphene::Point::new(to, 0.0),
            &[
                gtk::gsk::ColorStop::new(0.0, self.cold.color()),
                gtk::gsk::ColorStop::new(1.0, self.warm.color()),
            ],
        );
        snapshot.pop();
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The pie's subclass: it draws itself, and holds the spinner it shows
//! instead while the work does not know how far it is.

use std::cell::Cell;

use adw::prelude::*;
use adw::subclass::prelude::*;
use gtk::{graphene, gsk};

/// How opaque the part of the pie still to do is, against the text's
/// colour: the done part is the text's colour itself.
const REMAINING_ALPHA: f32 = 0.25;

/// The pie's subclass.
#[derive(Debug, glib::Properties)]
#[properties(wrapper_type = super::Pie)]
pub struct Pie {
    /// How much is done, from 0 to 1.
    #[property(get, set = Self::set_fraction, explicit_notify, minimum = 0.0, maximum = 1.0)]
    pub(super) fraction: Cell<f64>,
    /// Whether the fraction is known: a spinner turns where it is not.
    #[property(get, set = Self::set_determinate, explicit_notify)]
    pub(super) determinate: Cell<bool>,
    /// Whether assistive technology reads it as a progress bar: an
    /// operation's own pie is one, named by the operation's title; the
    /// indicator button's face is drawn, not told, as the button is named.
    #[property(get, set, construct_only)]
    pub(super) told: Cell<bool>,
    /// What turns while the fraction is unknown: drawn, not told, as the
    /// pie itself is what assistive technology reads.
    pub(super) spinner: adw::Spinner,
}

impl Default for Pie {
    fn default() -> Self {
        Self {
            fraction: Cell::default(),
            determinate: Cell::default(),
            told: Cell::default(),
            spinner: glib::Object::builder()
                .property("accessible-role", gtk::AccessibleRole::Presentation)
                .build(),
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for Pie {
    const NAME: &'static str = "AtomosKitPie";
    type Type = super::Pie;
    type ParentType = gtk::Widget;

    fn class_init(class: &mut Self::Class) {
        class.set_layout_manager_type::<gtk::BinLayout>();
        class.set_css_name("pie");
        // Drawn, not told, unless it is an operation's own (`told`).
        class.set_accessible_role(gtk::AccessibleRole::Presentation);
    }
}

#[glib::derived_properties]
impl ObjectImpl for Pie {
    fn constructed(&self) {
        self.parent_constructed();
        let pie = self.obj();
        // A progress bar, as GTK's own is: how far the work is, from 0 to
        // 1, or no value while that is unknown. Its role is fixed before a
        // child makes its accessible.
        if self.told.get() {
            pie.set_property("accessible-role", gtk::AccessibleRole::ProgressBar);
        }
        self.spinner.set_parent(&*pie);
        pie.bind_property("determinate", &self.spinner, "visible")
            .invert_boolean()
            .sync_create()
            .build();
        self.told();
    }

    fn dispose(&self) {
        self.spinner.unparent();
    }
}

impl WidgetImpl for Pie {
    fn snapshot(&self, snapshot: &gtk::Snapshot) {
        let pie = self.obj();
        if self.determinate.get() {
            #[expect(
                clippy::cast_precision_loss,
                reason = "a widget's size in pixels, far below f32's exact range"
            )]
            let (width, height) = (pie.width() as f32, pie.height() as f32);
            let radius = width.min(height) / 2.0;
            let centre = graphene::Point::new(width / 2.0, height / 2.0);
            let colour = pie.color();
            let whole = gsk::PathBuilder::new();
            whole.add_circle(&centre, radius);
            snapshot.append_fill(
                &whole.to_path(),
                gsk::FillRule::Winding,
                &colour.with_alpha(colour.alpha() * REMAINING_ALPHA),
            );
            if let Some(done) = sector(centre, radius, self.fraction.get()) {
                snapshot.append_fill(&done, gsk::FillRule::Winding, &colour);
            }
        }
        self.parent_snapshot(snapshot);
    }
}

impl Pie {
    /// Sets how much is done, drawn again where it changed.
    fn set_fraction(&self, fraction: f64) {
        if self.fraction.replace(fraction).to_bits() != fraction.to_bits() {
            self.told();
            self.obj().notify_fraction();
            self.obj().queue_draw();
        }
    }

    /// Sets whether it is known.
    fn set_determinate(&self, determinate: bool) {
        if self.determinate.replace(determinate) != determinate {
            self.told();
            self.obj().notify_determinate();
            self.obj().queue_draw();
        }
    }

    /// Tells assistive technology how far the work is: its range and value
    /// where it is known, its range alone where it is not, as GTK's
    /// progress bar does while it pulses.
    fn told(&self) {
        if !self.told.get() {
            return;
        }
        let pie = self.obj();
        pie.update_property(&[
            gtk::accessible::Property::ValueMin(0.0),
            gtk::accessible::Property::ValueMax(1.0),
        ]);
        if self.determinate.get() {
            pie.update_property(&[gtk::accessible::Property::ValueNow(self.fraction.get())]);
        } else {
            pie.reset_property(gtk::AccessibleProperty::ValueNow);
        }
    }
}

/// The done part of a pie of `radius` about `centre`, `fraction` of it,
/// clockwise from the top; nothing where nothing is done.
pub(super) fn sector(centre: graphene::Point, radius: f32, fraction: f64) -> Option<gsk::Path> {
    if fraction <= 0.0 {
        return None;
    }
    let path = gsk::PathBuilder::new();
    if fraction >= 1.0 {
        path.add_circle(&centre, radius);
        return Some(path.to_path());
    }
    let angle = std::f64::consts::TAU * fraction;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a point on a circle a few pixels wide, in GSK's f32"
    )]
    let (x, y) = (
        centre.x() + radius * angle.sin() as f32,
        centre.y() - radius * angle.cos() as f32,
    );
    path.move_to(centre.x(), centre.y());
    path.line_to(centre.x(), centre.y() - radius);
    path.svg_arc_to(radius, radius, 0.0, fraction > 0.5, true, x, y);
    path.close();
    Some(path.to_path())
}

#[cfg(test)]
mod tests {
    use atomos_testkit::floats;
    use proptest::prelude::*;

    use super::sector;

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: R23.5. Technique: property. Oracle: invariant (no point of
        /// the path beyond the radius).
        ///
        /// Whatever the fraction, the sector drawn stays on the disc: no
        /// fraction reported -- however far out of range -- draws beyond
        /// the pie.
        #[test]
        fn every_sector_stays_on_its_disc(fraction in floats::within(-2.0_f64..3.0)) {
            let centre = gtk::graphene::Point::new(8.0, 8.0);
            if let Some(path) = sector(centre, 8.0, fraction) {
                // GSK's bounds take in control points; the path's own
                // points, measured along it, are what is drawn.
                let measure = gtk::gsk::PathMeasure::new(&path);
                let length = measure.length();
                for step in 0_u8..=64 {
                    let along = length * f32::from(step) / 64.0;
                    let point = measure
                        .point(along)
                        .map_or(centre, |point| point.position(&path));
                    prop_assert!(point.distance(&centre).0 <= 8.01, "{point:?} at {along}");
                }
            } else {
                prop_assert!(fraction <= 0.0);
            }
        }
    }

    /// Whether the sector of a pie of `fraction` around (8, 8), 8 wide,
    /// covers the point half way out from its centre `turn` of a full turn
    /// clockwise from the top: what the pie draws there.
    fn covers(fraction: f64, turn: f64) -> bool {
        let centre = gtk::graphene::Point::new(8.0, 8.0);
        let angle = std::f64::consts::TAU * turn;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a point on a circle a few pixels wide, in GSK's f32"
        )]
        let point = gtk::graphene::Point::new(
            8.0 + 4.0 * angle.sin() as f32,
            8.0 - 4.0 * angle.cos() as f32,
        );
        sector(centre, 8.0, fraction)
            .is_some_and(|path| path.in_fill(&point, gtk::gsk::FillRule::Winding))
    }

    /// The sixty-fourths of a turn whose middles a pie of `fraction` covers,
    /// counted clockwise from the top.
    fn covered(fraction: f64) -> Vec<u8> {
        (0_u8..64)
            .filter(|part| covers(fraction, (f64::from(*part) + 0.5) / 64.0))
            .collect()
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: R23.5. Technique: property, partition. Oracle: specification
        /// (the done part runs clockwise from the top through `fraction` of a turn,
        /// the whole disc from 1 on).
        #[test]
        fn a_sector_covers_its_fraction_of_the_turn_from_the_top(
            fraction in floats::within(-2.0_f64..3.0),
        ) {
            for part in 0_u8..64 {
                let turn = (f64::from(part) + 0.5) / 64.0;
                // A point on the sector's edge is neither side of it.
                if (turn - fraction).abs() > 1.0 / 128.0 {
                    prop_assert_eq!(covers(fraction, turn), turn < fraction, "{} of a turn", turn);
                }
            }
        }
    }

    /// Verifies: R23.5. Technique: boundary. Oracle: specification (nothing
    /// done draws nothing).
    #[test]
    fn no_work_done_draws_no_sector() {
        let centre = gtk::graphene::Point::new(8.0, 8.0);
        assert!(sector(centre, 8.0, 0.0).is_none());
        assert!(sector(centre, 8.0, -0.5).is_none());
    }

    /// Verifies: R23.5. Technique: partition. Oracle: specification (the first
    /// quarter of the turn, top to right).
    #[test]
    fn a_quarter_runs_from_the_top_to_the_right() {
        assert_eq!(covered(0.25), (0..16).collect::<Vec<u8>>());
    }

    /// Verifies: R23.5. Technique: partition. Oracle: specification (three
    /// quarters of the turn, the last quarter left open).
    #[test]
    fn more_than_half_takes_the_long_way_round() {
        assert_eq!(covered(0.75), (0..48).collect::<Vec<u8>>());
    }

    /// Verifies: R23.5. Technique: boundary. Oracle: specification (every
    /// part of the turn).
    #[test]
    fn all_of_it_and_more_is_the_whole_disc() {
        assert_eq!(covered(1.0), (0..64).collect::<Vec<u8>>());
        assert_eq!(covered(2.0), (0..64).collect::<Vec<u8>>());
    }
}

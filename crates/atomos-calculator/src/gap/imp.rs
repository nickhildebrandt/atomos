// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/ui/style.css`; ported to Rust, upstream's padding a widget
//! of a natural height and no minimum.
//!
//! The gap's subclass.

use std::cell::Cell;

use gtk::prelude::*;
use gtk::subclass::prelude::*;

/// The gap's subclass.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::Gap)]
pub struct Gap {
    /// Its natural height, in pixels, which it has where there is room.
    #[property(get, set, minimum = 0)]
    pub(super) height: Cell<i32>,
}

#[glib::object_subclass]
impl ObjectSubclass for Gap {
    const NAME: &'static str = "AtomosCalculatorGap";
    type Type = super::Gap;
    type ParentType = gtk::Widget;

    fn class_init(class: &mut Self::Class) {
        // Space, of which a screen reader has nothing to say.
        class.set_accessible_role(gtk::AccessibleRole::Presentation);
    }
}

#[glib::derived_properties]
impl ObjectImpl for Gap {}

impl WidgetImpl for Gap {
    /// No minimum either way; the natural height is the gap's.
    fn measure(&self, orientation: gtk::Orientation, _for_size: i32) -> (i32, i32, i32, i32) {
        let natural = if orientation == gtk::Orientation::Vertical {
            self.height.get()
        } else {
            0
        };
        (0, natural, -1, -1)
    }
}

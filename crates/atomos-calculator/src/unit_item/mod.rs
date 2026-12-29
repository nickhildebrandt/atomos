// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! A unit as the converter's unit lists hold it: the unit and its name,
//! which the lists show and search through an expression in the template.

mod imp;

use atomos_calculator_model::units::Unit;
use gtk::subclass::prelude::*;

use crate::messages::translated;

glib::wrapper! {
    /// A unit of the converter's lists.
    pub struct UnitItem(ObjectSubclass<imp::UnitItem>);
}

impl UnitItem {
    /// The item of a unit, named in the person's language.
    #[must_use]
    pub fn new(unit: &'static Unit) -> Self {
        let item: Self = glib::Object::builder()
            .property("name", translated(unit.name))
            .build();
        let _ = item.imp().unit.set(unit);
        item
    }

    /// The unit; none for an item not made by [`UnitItem::new`].
    #[must_use]
    pub fn unit(&self) -> Option<&'static Unit> {
        self.imp().unit.get().copied()
    }
}

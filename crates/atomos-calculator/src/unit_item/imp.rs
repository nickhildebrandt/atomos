// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The unit item's subclass.

use std::cell::{OnceCell, RefCell};

use atomos_calculator_model::units::Unit;
use gtk::prelude::*;
use gtk::subclass::prelude::*;

/// The unit item's subclass.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::UnitItem)]
pub struct UnitItem {
    /// The unit's name, in the person's language.
    #[property(get, set, construct_only)]
    pub(super) name: RefCell<String>,
    /// The unit, which no property can carry.
    pub(super) unit: OnceCell<&'static Unit>,
}

#[glib::object_subclass]
impl ObjectSubclass for UnitItem {
    const NAME: &'static str = "AtomosCalculatorUnitItem";
    type Type = super::UnitItem;
}

#[glib::derived_properties]
impl ObjectImpl for UnitItem {}

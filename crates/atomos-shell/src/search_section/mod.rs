// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/search.js`; ported to Rust and GTK 4, a provider declared by its
//! desktop entry.
//!
//! A provider's section of the overview's search (decision 0262): its name
//! and icon, which open its own search (`LaunchSearch`), and the results it
//! answered, at most [`SHOWN`], each opened in it (`ActivateResult`) --
//! gnome-shell's `ListSearchResults` (`js/ui/search.js`).

mod imp;

use atomos_shell_model::provided::{Meta, SHOWN};
use glib::subclass::prelude::*;

use crate::provided_item::ProvidedItem;
use crate::providers::Declared;

glib::wrapper! {
    /// A provider's section of the search.
    pub struct SearchSection(ObjectSubclass<imp::SearchSection>);
}

impl SearchSection {
    /// The section of `provider`, with the results `metas` describe for
    /// `terms`, the first [`SHOWN`] of them.
    #[must_use]
    pub fn of(provider: &Declared, terms: &[String], metas: &[Meta]) -> Self {
        let made: Self = glib::Object::builder()
            .property("name", &provider.name)
            .property("icon", &provider.icon)
            .build();
        made.imp().provider.replace(provider.bus_name.clone());
        let results: Vec<ProvidedItem> = metas
            .iter()
            .take(SHOWN)
            .map(|meta| ProvidedItem::of_result(&provider.bus_name, meta))
            .collect();
        made.results().extend_from_slice(&results);
        made.imp().terms.replace(terms.to_vec());
        made
    }

    /// Its provider's bus name: the section's identity among the others,
    /// one to a provider, whatever its place as other answers come; empty
    /// for a section of no provider.
    #[must_use]
    pub fn provider(&self) -> String {
        self.imp().provider.borrow().clone()
    }

    /// The terms its results are of.
    #[must_use]
    pub fn terms(&self) -> Vec<String> {
        self.imp().terms.borrow().clone()
    }
}

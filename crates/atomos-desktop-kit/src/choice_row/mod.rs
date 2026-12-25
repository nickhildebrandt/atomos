// SPDX-License-Identifier: Apache-2.0

//! The row that offers choices and explains each: a combo row whose every
//! choice carries, beside its label, the sentence that says what it does
//! and the facts that differ from choice to choice -- the size a minute
//! takes, who does the work (the owner, 2026-12-24 01:45,
//! D-20261224-0145-3: explain well to the person what affects quality,
//! size and processing load, how and where).
//!
//! The list a person chooses from shows each choice's label, sentence and
//! facts, the chosen one marked; the row itself shows the chosen label, and
//! under its title the chosen one's sentence and facts, so that what a
//! setting does is read without opening it. The kit carries the shape and
//! no word: an app hands every text in its own domain -- for an encoding's
//! choices, `atomos_encoding::explanation`'s sentences, translated, and
//! their facts as `Explanation::facts` writes them.
//!
//! ```no_run
//! use adw::prelude::*;
//! use atomos_desktop_kit::choice_row::{Choice, ChoiceRow};
//!
//! let row = ChoiceRow::new("_Quality");
//! row.set_choices(
//!     &[
//!         Choice::new("Standard", "Good quality at a moderate size.", Some("About 45 MB a minute")),
//!         Choice::new("Best", "The largest files.", Some("About 110 MB a minute")),
//!     ],
//!     0,
//! );
//! assert_eq!(row.subtitle().as_deref(), Some("Good quality at a moderate size.\nAbout 45 MB a minute"));
//! ```

mod imp;
mod item;

use adw::prelude::*;
use adw::subclass::prelude::*;

glib::wrapper! {
    /// A combo row whose choices are each explained.
    pub struct ChoiceRow(ObjectSubclass<imp::ChoiceRow>)
        @extends adw::ComboRow, adw::ActionRow, adw::PreferencesRow, gtk::ListBoxRow, gtk::Widget,
        @implements gtk::Accessible, gtk::Actionable, gtk::Buildable, gtk::ConstraintTarget;
}

/// One choice: its label, the sentence that says what it does, and its
/// facts, where it has any.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Choice {
    /// What the list and the row show for it.
    pub label: String,
    /// What it does, in plain words.
    pub sentence: String,
    /// The facts that differ from choice to choice: a size, the work.
    pub facts: Option<String>,
}

impl Choice {
    /// The choice labelled `label`, which does what `sentence` says, with
    /// `facts`.
    #[must_use]
    pub fn new(label: &str, sentence: &str, facts: Option<&str>) -> Self {
        Self {
            label: label.to_owned(),
            sentence: sentence.to_owned(),
            facts: facts.map(str::to_owned),
        }
    }

    /// Its explanation as the row shows it under its title, and a screen
    /// reader reads it: the sentence, and the facts on a line of their
    /// own.
    #[must_use]
    pub fn explanation(&self) -> String {
        self.facts.as_ref().map_or_else(
            || self.sentence.clone(),
            |facts| format!("{}\n{facts}", self.sentence),
        )
    }
}

impl ChoiceRow {
    /// A row titled `title`, its mnemonic underlined, with no choice yet.
    #[must_use]
    pub fn new(title: &str) -> Self {
        glib::Object::builder()
            .property("title", title)
            .property("use-underline", true)
            .build()
    }

    /// Offers `choices`, the one at `selected` chosen -- the first where
    /// `selected` is past the last. The row's `selected` is notified as
    /// for a person's choice.
    pub fn set_choices(&self, choices: &[Choice], selected: u32) {
        let imp = self.imp();
        imp.choices.replace(choices.to_vec());
        let labels: Vec<&str> = choices.iter().map(|choice| choice.label.as_str()).collect();
        imp.labels.splice(0, imp.labels.n_items(), &labels);
        let last = u32::try_from(choices.len()).unwrap_or(u32::MAX);
        self.set_selected(if selected < last { selected } else { 0 });
        self.explain();
    }

    /// The choices offered.
    #[must_use]
    pub fn choices(&self) -> Vec<Choice> {
        self.imp().choices.borrow().clone()
    }

    /// The choice chosen, where one is offered.
    #[must_use]
    pub fn chosen(&self) -> Option<Choice> {
        let place = usize::try_from(self.selected()).ok()?;
        self.imp().choices.borrow().get(place).cloned()
    }

    /// The chosen choice's explanation under the row's title, and for a
    /// screen reader; its mark in the list.
    fn explain(&self) {
        let selected = self.selected();
        for (item, shown) in self.imp().bound.borrow().iter() {
            shown.mark(item.position() == selected);
        }
        let explanation = self.chosen().map(|choice| choice.explanation());
        self.set_subtitle(explanation.as_deref().unwrap_or_default());
        self.update_property(&[gtk::accessible::Property::Description(
            explanation.as_deref().unwrap_or_default(),
        )]);
    }
}

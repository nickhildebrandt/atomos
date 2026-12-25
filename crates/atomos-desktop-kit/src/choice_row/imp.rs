// SPDX-License-Identifier: Apache-2.0

//! The choice row's subclass: its labels as the combo row's model, the
//! choices they stand for, and the list's items ([`ChoiceItem`]), the
//! chosen one marked.

use std::cell::RefCell;

use adw::prelude::*;
use adw::subclass::prelude::*;

use super::Choice;
use super::item::ChoiceItem;

/// The choice row's subclass.
#[derive(Debug)]
pub struct ChoiceRow {
    /// The choices offered, in the order of their labels.
    pub(super) choices: RefCell<Vec<Choice>>,
    /// Their labels: the combo row's model.
    pub(super) labels: gtk::StringList,
    /// The list's items bound now, each with what it shows, whose marks
    /// follow the choice.
    pub(super) bound: RefCell<Vec<(gtk::ListItem, ChoiceItem)>>,
}

impl Default for ChoiceRow {
    fn default() -> Self {
        Self {
            choices: RefCell::default(),
            labels: gtk::StringList::new(&[]),
            bound: RefCell::default(),
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for ChoiceRow {
    const NAME: &'static str = "AtomosKitChoiceRow";
    type Type = super::ChoiceRow;
    type ParentType = adw::ComboRow;
}

impl ObjectImpl for ChoiceRow {
    fn constructed(&self) {
        self.parent_constructed();
        let row = self.obj();
        // An app's words are text, never markup.
        row.set_use_markup(false);
        row.set_model(Some(&self.labels));
        row.set_list_factory(Some(&list_factory(&row)));
        row.connect_selected_notify(super::ChoiceRow::explain);
    }
}

impl WidgetImpl for ChoiceRow {}
impl ListBoxRowImpl for ChoiceRow {}
impl PreferencesRowImpl for ChoiceRow {}
impl ActionRowImpl for ChoiceRow {}
impl ComboRowImpl for ChoiceRow {}

/// The factory of the list's items, each a [`ChoiceItem`] showing the
/// choice at its place, marked where it is the one chosen.
fn list_factory(row: &super::ChoiceRow) -> gtk::SignalListItemFactory {
    let factory = gtk::SignalListItemFactory::new();
    factory.connect_setup(|_, item| item.set_property("child", ChoiceItem::default()));
    factory.connect_bind(glib::clone!(
        #[weak]
        row,
        move |_, item| {
            let Some(item) = item.downcast_ref::<gtk::ListItem>() else {
                return;
            };
            let place = item.position();
            let choice = usize::try_from(place)
                .ok()
                .and_then(|place| row.imp().choices.borrow().get(place).cloned());
            let shown = item.child().and_downcast::<ChoiceItem>();
            let Some((choice, shown)) = choice.zip(shown) else {
                return;
            };
            shown.show(&choice);
            shown.mark(place == row.selected());
            row.imp().bound.borrow_mut().push((item.clone(), shown));
        }
    ));
    factory.connect_unbind(glib::clone!(
        #[weak]
        row,
        move |_, item| {
            row.imp()
                .bound
                .borrow_mut()
                .retain(|(kept, _)| kept.upcast_ref::<glib::Object>() != item);
        }
    ));
    factory
}

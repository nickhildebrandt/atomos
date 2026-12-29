// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/math-variable-popover.vala`; ported to Rust, filled anew as
//! it opens, from the tab's workspace.
//!
//! The variables key's popover: the answer, the random number, the
//! person's variables, the constants by field, and the display's number
//! stored under a new name (GNOME Calculator's `MathVariablePopover`,
//! `src/math-variable-popover.vala`).

mod imp;

use atomos_calculator_model::constants::CATEGORIES;
use atomos_gettext::Message;
use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::equation::Equation;
use crate::messages::{self, translated};
use crate::name_item::NameItem;
use crate::popover;

glib::wrapper! {
    /// The variables popover.
    pub struct VariablePopover(ObjectSubclass<imp::VariablePopover>)
        @extends gtk::Popover, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Native, gtk::ShortcutManager;
}

#[gtk::template_callbacks]
impl VariablePopover {
    /// The popover of an equation.
    #[must_use]
    pub fn new(equation: &Equation) -> Self {
        let popover: Self = glib::Object::builder()
            .property("equation", equation)
            .build();
        let imp = popover.imp();
        popover.constants();
        imp.variable_list.bind_model(Some(&*imp.variables), |item| {
            let deletable = !popover::RESERVED.contains(&item.property::<String>("name").as_str());
            popover::row_of(item, false, deletable)
        });
        popover.insert_action_group("popover", Some(&popover.actions()));
        popover.connect_show(Self::variables);
        popover.connect_closed(|popover| {
            let imp = popover.imp();
            imp.name_entry.set_text("");
            imp.stack.pages().select_item(0, true);
        });
        popover.variables();
        popover
    }

    /// Lists the fields of constants, each with a page of its constants.
    fn constants(&self) {
        let imp = self.imp();
        for category in CATEGORIES {
            let (row, list) = popover::category_row(&translated(category.name));
            imp.constant_list.append(&row);
            list.add_css_class("category-list");
            for constant in category.constants {
                let row = gtk::Box::new(gtk::Orientation::Horizontal, 0);
                row.append(&gtk::Label::new(Some(&translated(constant.name))));
                let symbol = gtk::Label::new(Some(constant.symbol));
                symbol.set_halign(gtk::Align::End);
                symbol.set_hexpand(true);
                symbol.add_css_class("dimmed");
                row.append(&symbol);
                list.append(&row);
            }
            list.connect_row_activated(glib::clone!(
                #[weak(rename_to = popover)]
                self,
                move |_, row| match row.index() {
                    0 => {
                        popover.imp().stack.pages().select_item(0, true);
                    }
                    index => {
                        let constant = usize::try_from(index - 1)
                            .ok()
                            .and_then(|index| category.constants.get(index));
                        if let Some(constant) = constant {
                            popover.equation().insert_alpha(constant.symbol);
                            popover::close(popover.upcast_ref());
                        }
                    }
                }
            ));
            imp.stack.add_child(&list);
        }
    }

    /// Fills the list model anew: the answer and the random number first,
    /// then the person's variables, by name (upstream's
    /// `name_compare_func`), each written as the display writes numbers.
    fn variables(&self) {
        let equation = self.equation();
        let (answer, mut variables) =
            equation.with_editor(|editor| (editor.answer(), editor.variables()));
        variables.sort_by(|left, right| left.0.cmp(&right.0));
        let written = |value| format!(" = {}", equation.written(value, equation.number_base()));
        let items: Vec<NameItem> = [
            NameItem::new("_", &written(&answer), ""),
            NameItem::new("rand", "", ""),
        ]
        .into_iter()
        .chain(
            variables
                .iter()
                .map(|(name, value)| NameItem::new(name, &written(value), "")),
        )
        .collect();
        let store = &self.imp().variables;
        store.splice(0, store.n_items(), &items);
    }

    /// The popover's actions: `store` stores the display's number under a
    /// name with nothing wrong; a variable's row deletes it.
    fn actions(&self) -> gio::SimpleActionGroup {
        let imp = self.imp();
        let actions = gio::SimpleActionGroup::new();
        let store = gio::SimpleAction::new("store", None);
        store.connect_activate(glib::clone!(
            #[weak(rename_to = popover)]
            self,
            move |_, _| popover.store_variable()
        ));
        let checked = self.equation().downgrade();
        popover::watch_name(
            &imp.name_entry,
            &store,
            &imp.error_label,
            &imp.revealer,
            move |name| {
                checked
                    .upgrade()
                    .and_then(|equation| failure(&equation, name))
            },
        );
        actions.add_action(&store);
        let delete = gio::SimpleAction::new("delete", Some(glib::VariantTy::STRING));
        delete.connect_activate(glib::clone!(
            #[weak(rename_to = popover)]
            self,
            move |_, name| {
                let name = name.and_then(glib::Variant::str).unwrap_or_default();
                popover
                    .equation()
                    .change(|editor| editor.delete_variable(name));
                popover.variables();
            }
        ));
        actions.add_action(&delete);
        actions
    }

    /// Inserts a variable.
    #[template_callback]
    fn insert_variable_cb(&self, row: &gtk::ListBoxRow, #[rest] _values: &[glib::Value]) {
        let name = u32::try_from(row.index())
            .ok()
            .and_then(|index| self.imp().variables.item(index))
            .and_downcast::<NameItem>();
        if let Some(name) = name.map(|item| item.name()) {
            let equation = self.equation();
            equation.insert_alpha(&name);
            popover::close(self.upcast_ref());
        }
    }

    /// Opens a field's page.
    #[template_callback]
    fn open_submenu_cb(&self, row: &gtk::ListBoxRow, #[rest] _values: &[glib::Value]) {
        let imp = self.imp();
        imp.name_entry.set_text("");
        imp.stack
            .pages()
            .select_item(u32::try_from(row.index() + 1).unwrap_or(0), true);
    }

    /// Stores the display's number -- solved first, where it is an
    /// expression -- under the name.
    fn store_variable(&self) {
        let imp = self.imp();
        self.equation().store(&imp.name_entry.text());
        imp.name_entry.set_text("");
        self.variables();
    }
}

/// What is wrong with a new variable's name, if anything, as upstream's
/// `validate_name`.
fn failure(equation: &Equation, name: &str) -> Option<Message> {
    let lowered = name.to_lowercase();
    let (function, constant) =
        equation.with_editor(|editor| (editor.is_function(name), crate::engine::is_constant(name)));
    if function || popover::is_operator(&lowered) {
        Some(messages::VARIABLE_NAMED_AS_FUNCTION)
    } else if popover::RESERVED.contains(&lowered.as_str()) || constant {
        Some(messages::VARIABLE_NAMED_AS_BUILT_IN)
    } else if popover::starts_with_digit(name) {
        Some(messages::VARIABLE_NAME_DIGIT)
    } else if !popover::is_word(name) {
        Some(messages::VARIABLE_NAME_CHARACTERS)
    } else {
        None
    }
}

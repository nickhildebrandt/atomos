// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/math-function-popover.vala`; ported to Rust, filled anew as
//! it opens, from the tab's workspace.
//!
//! The functions key's popover: the built-in functions by kind, the
//! person's own, and a new one started (GNOME Calculator's
//! `MathFunctionPopover`, `src/math-function-popover.vala`).

mod imp;

use atomos_calculator_model::functions::builtin::CATEGORIES;
use atomos_gettext::Message;
use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::equation::Equation;
use crate::messages::{self, translated};
use crate::name_item::NameItem;
use crate::popover;

/// The names a new function's arguments get, as upstream
/// (`FUNCTION_ARGS`).
const ARGUMENTS: [&str; 10] = ["x", "y", "z", "u", "v", "w", "a", "b", "c", "d"];

glib::wrapper! {
    /// The functions popover.
    pub struct FunctionPopover(ObjectSubclass<imp::FunctionPopover>)
        @extends gtk::Popover, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Native, gtk::ShortcutManager;
}

#[gtk::template_callbacks]
impl FunctionPopover {
    /// The popover of an equation.
    #[must_use]
    pub fn new(equation: &Equation) -> Self {
        let popover: Self = glib::Object::builder()
            .property("equation", equation)
            .build();
        let imp = popover.imp();
        imp.add_arguments_button.set_range(1.0, 10.0);
        imp.add_arguments_button.set_increments(1.0, 1.0);
        popover.built_in();
        imp.custom_list.bind_model(Some(&*imp.functions), |item| {
            popover::row_of(item, true, true)
        });
        for shown in [
            imp.separator.upcast_ref::<gtk::Widget>(),
            imp.custom_list.upcast_ref(),
        ] {
            imp.functions
                .bind_property("n-items", shown, "visible")
                .transform_to(|_, count: u32| Some(count > 0))
                .sync_create()
                .build();
        }
        popover.insert_action_group("popover", Some(&popover.actions()));
        popover.connect_show(Self::custom);
        popover.connect_closed(|popover| {
            let imp = popover.imp();
            imp.name_entry.set_text("");
            imp.add_arguments_button.set_value(1.0);
            imp.stack.pages().select_item(0, true);
        });
        popover.custom();
        popover
    }

    /// Lists the kinds of built-in functions, each with a page of its
    /// functions.
    fn built_in(&self) {
        let imp = self.imp();
        for category in CATEGORIES {
            let (row, list) = popover::category_row(&translated(category.name));
            imp.built_in_list.append(&row);
            for function in category.functions {
                let rest = format!("({})", function.arguments.join(";"));
                list.append(&popover::item_row(function.name, &rest, None, None));
            }
            list.connect_row_activated(glib::clone!(
                #[weak(rename_to = popover)]
                self,
                move |_, row| match row.index() {
                    0 => {
                        popover.imp().stack.pages().select_item(0, true);
                    }
                    index => {
                        let name = usize::try_from(index - 1)
                            .ok()
                            .and_then(|index| category.functions.get(index));
                        if let Some(function) = name {
                            popover.equation().insert_function_called(function.name);
                            popover::close(popover.upcast_ref());
                        }
                    }
                }
            ));
            let scrolled = gtk::ScrolledWindow::new();
            scrolled.set_propagate_natural_height(true);
            scrolled.set_max_content_height(336);
            scrolled.set_hscrollbar_policy(gtk::PolicyType::Never);
            scrolled.set_child(Some(&list));
            imp.stack.add_child(&scrolled);
        }
    }

    /// Fills the list model anew with the person's functions, by name.
    fn custom(&self) {
        let mut functions = self
            .equation()
            .with_editor(crate::engine::Editor::user_functions);
        functions.sort_by(|left, right| left.name.cmp(&right.name));
        let items: Vec<NameItem> = functions
            .iter()
            .map(|function| {
                let parameters = function.parameters.join(";");
                NameItem::new(
                    &function.name,
                    &format!("({parameters})"),
                    &format!(
                        "{}({parameters})={}@{}",
                        function.name, function.expression, function.description
                    ),
                )
            })
            .collect();
        let store = &self.imp().functions;
        store.splice(0, store.n_items(), &items);
    }

    /// The popover's actions: `add` starts a new function, for a name with
    /// nothing wrong; a function's row puts its definition in the display
    /// to edit, or deletes it.
    fn actions(&self) -> gio::SimpleActionGroup {
        let imp = self.imp();
        let actions = gio::SimpleActionGroup::new();
        let add = gio::SimpleAction::new("add", None);
        add.connect_activate(glib::clone!(
            #[weak(rename_to = popover)]
            self,
            move |_, _| popover.add_function()
        ));
        let checked = self.equation().downgrade();
        popover::watch_name(
            &imp.name_entry,
            &add,
            &imp.error_label,
            &imp.revealer,
            move |name| {
                checked
                    .upgrade()
                    .and_then(|equation| failure(&equation, name))
            },
        );
        actions.add_action(&add);
        let edit = gio::SimpleAction::new("edit", Some(glib::VariantTy::STRING));
        edit.connect_activate(glib::clone!(
            #[weak(rename_to = popover)]
            self,
            move |_, written| {
                let equation = popover.equation();
                equation.clear();
                equation.insert(written.and_then(glib::Variant::str).unwrap_or_default());
                popover::close(popover.upcast_ref());
            }
        ));
        actions.add_action(&edit);
        let delete = gio::SimpleAction::new("delete", Some(glib::VariantTy::STRING));
        delete.connect_activate(glib::clone!(
            #[weak(rename_to = popover)]
            self,
            move |_, name| {
                let name = name.and_then(glib::Variant::str).unwrap_or_default();
                popover
                    .equation()
                    .change(|editor| editor.delete_function(name));
                popover.custom();
            }
        ));
        actions.add_action(&delete);
        actions
    }

    /// Opens a kind's page.
    #[template_callback]
    fn open_submenu_cb(&self, row: &gtk::ListBoxRow, #[rest] _values: &[glib::Value]) {
        let imp = self.imp();
        imp.name_entry.set_text("");
        imp.stack
            .pages()
            .select_item(u32::try_from(row.index() + 1).unwrap_or(0), true);
    }

    /// Inserts one of the person's functions.
    #[template_callback]
    fn insert_function_cb(&self, row: &gtk::ListBoxRow, #[rest] _values: &[glib::Value]) {
        let name = u32::try_from(row.index())
            .ok()
            .and_then(|index| self.imp().functions.item(index))
            .and_downcast::<NameItem>();
        if let Some(name) = name.map(|item| item.name()) {
            self.equation().insert_function_called(&name);
            popover::close(self.upcast_ref());
        }
    }

    /// Starts a new function: its name and arguments in the display, its
    /// expression to be typed.
    fn add_function(&self) {
        let imp = self.imp();
        let count = usize::try_from(imp.add_arguments_button.value_as_int())
            .unwrap_or(1)
            .min(ARGUMENTS.len());
        let started = format!(
            "{}({})=",
            imp.name_entry.text(),
            ARGUMENTS[..count].join("; ")
        );
        let equation = self.equation();
        equation.clear();
        equation.insert(&started);
        popover::close(self.upcast_ref());
    }
}

/// What is wrong with a new function's name, if anything, as upstream's
/// `validate_name`.
fn failure(equation: &Equation, name: &str) -> Option<Message> {
    let lowered = name.to_lowercase();
    let (variable, built_in) = equation.with_editor(|editor| {
        (
            editor.is_variable_or_constant(name),
            editor.is_built_in_function(name),
        )
    });
    if popover::RESERVED.contains(&lowered.as_str()) || variable {
        Some(messages::FUNCTION_NAMED_AS_VARIABLE)
    } else if built_in || popover::is_operator(&lowered) {
        Some(messages::FUNCTION_NAMED_AS_BUILT_IN)
    } else if popover::starts_with_digit(name) {
        Some(messages::FUNCTION_NAME_DIGIT)
    } else if !popover::is_word(name) {
        Some(messages::FUNCTION_NAME_CHARACTERS)
    } else {
        None
    }
}

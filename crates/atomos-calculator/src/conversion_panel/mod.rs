// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/buttons-conversion.vala`; ported to Rust, the exchange
//! rates' details not ported, with the currencies.
//!
//! The keys of the conversion mode, which edit the converter (GNOME
//! Calculator's `ConversionButtonPanel`,
//! `src/buttons-conversion.vala`). The exchange rates' details are not
//! ported, with the currencies.

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;

use crate::converter::Converter;
use crate::sheet::Sheet;

/// The pages of the key that changes with the unit.
mod page {
    /// The degree, minute and second signs, for angles in degrees.
    pub(super) const DMS: u32 = 0;
    /// Pi, for angles in radians.
    pub(super) const PI: u32 = 1;
    /// The minus sign, for temperatures and the number bases.
    pub(super) const NEGATIVE: u32 = 2;
    /// Nothing.
    pub(super) const BLANK: u32 = 3;
}

glib::wrapper! {
    /// The keys of the conversion mode.
    pub struct ConversionPanel(ObjectSubclass<imp::ConversionPanel>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl ConversionPanel {
    /// The panel of a tab.
    #[must_use]
    pub fn new(sheet: &Sheet) -> Self {
        let panel: Self = glib::Object::new();
        let imp = panel.imp();
        let converter = sheet.converter();
        crate::panel::left_to_right(&[
            imp.basic.upcast_ref(),
            imp.dec_buttons.upcast_ref(),
            imp.hex_buttons.upcast_ref(),
        ]);
        #[expect(
            clippy::disallowed_methods,
            reason = "the decimal point's key shows the locale's radix, a symbol and no command (ci/owners.tsv)"
        )]
        imp.calc_numeric_point_button
            .set_label(&sheet.equation().radix());
        let mut digits: Vec<gtk::Button> =
            std::iter::successors(imp.hex_buttons.first_child(), gtk::Widget::next_sibling)
                .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
                .collect();
        digits.sort_by_key(|button| {
            button
                .action_target_value()
                .and_then(|target| target.get::<i32>())
                .unwrap_or(0)
        });
        imp.digits.replace(digits);
        panel.insert_action_group("cal", Some(&actions(&converter)));
        panel.bind_to(&converter);
        panel
    }

    /// Binds the keys to the converter: the digit keys shown for the
    /// number bases, those the unit's base has, and the key the unit needs,
    /// as upstream's `converter_changed_cb`.
    fn bind_to(&self, converter: &Converter) {
        let imp = self.imp();
        converter
            .bind_property("category", &*imp.hex_buttons, "visible")
            .transform_to(|_, category: String| Some(category == NUMBER_BASE))
            .sync_create()
            .build();
        let unit = || {
            [
                converter.property_expression_weak("category"),
                converter.property_expression_weak("focus-unit"),
            ]
        };
        for button in imp.digits.borrow().iter() {
            let digit = button
                .action_target_value()
                .and_then(|target| target.get::<i32>())
                .unwrap_or(0);
            let sensitive = gtk::ClosureExpression::new::<bool>(
                unit(),
                glib::closure_local!(move |_: Option<glib::Object>,
                                           category: String,
                                           unit: String| {
                    category != NUMBER_BASE || digit < unit.parse::<i32>().unwrap_or(10)
                }),
            );
            sensitive.bind(button, "sensitive", None::<&glib::Object>);
        }
        let stack = imp.calc_mutable_button.downgrade();
        let page = gtk::ClosureExpression::new::<gtk::Widget>(
            unit(),
            glib::closure_local!(
                move |_: Option<glib::Object>, category: String, unit: String| {
                    stack
                        .upgrade()
                        .and_then(|stack| stack.pages().item(page_of(&category, &unit)))
                        .and_downcast::<gtk::StackPage>()
                        .map(|page| page.child())
                }
            ),
        );
        page.bind(
            &*imp.calc_mutable_button,
            "visible-child",
            None::<&glib::Object>,
        );
    }
}

/// The category of the number bases.
const NUMBER_BASE: &str = "numberbase";

/// The page of the key that changes with the unit, for a category and a
/// unit.
fn page_of(category: &str, unit: &str) -> u32 {
    match (category, unit) {
        ("angle", "degree" | "dms") => page::DMS,
        ("angle", "radian") => page::PI,
        ("temperature" | "numberbase", _) => page::NEGATIVE,
        _ => page::BLANK,
    }
}
/// An action that edits the converter.
type Edit = fn(&Converter);

/// The keys' actions, each an edit of the converter.
fn actions(converter: &Converter) -> gio::SimpleActionGroup {
    let actions = gio::SimpleActionGroup::new();
    let general = gio::SimpleAction::new("insert-general", Some(glib::VariantTy::STRING));
    general.connect_activate(glib::clone!(
        #[weak]
        converter,
        move |_, text| {
            if let Some(text) = text.and_then(glib::Variant::str) {
                converter.insert_text(text, true);
            }
        }
    ));
    actions.add_action(&general);
    let digit = gio::SimpleAction::new("insert-digit", Some(glib::VariantTy::INT32));
    digit.connect_activate(glib::clone!(
        #[weak]
        converter,
        move |_, digit| {
            if let Some(digit) = digit.and_then(glib::Variant::get::<i32>) {
                converter.insert_text(&format!("{digit:X}"), true);
            }
        }
    ));
    actions.add_action(&digit);
    let plain: [(&str, Edit); 6] = [
        ("insert-numeric-point", Converter::insert_numeric_point),
        ("insert-dms", Converter::insert_dms),
        ("change-sign", Converter::change_sign),
        ("clear", Converter::clear),
        ("swap-units", Converter::swap_units),
        ("backspace", Converter::backspace),
    ];
    for (name, edit) in plain {
        let action = gio::SimpleAction::new(name, None);
        action.connect_activate(glib::clone!(
            #[weak]
            converter,
            move |_, _| edit(&converter)
        ));
        actions.add_action(&action);
    }
    actions
}

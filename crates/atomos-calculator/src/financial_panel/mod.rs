// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/buttons-financial.vala`; ported to Rust, without the
//! currency conversion key, the basic keys the shared keypad's.
//!
//! The keys of the financial mode: the basic keys, some functions, and the
//! ten financial calculations, each a dialog of its fields (GNOME
//! Calculator's `FinancialButtonPanel`, `src/buttons-financial.vala`).
//! The currency conversion key is not ported: the converter has no
//! currencies.

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_calculator_model::financial::Calculation;

use crate::panel;
use crate::sheet::Sheet;

/// A sign or a radix alone, which a field leaves as zero, as upstream.
const SIGN_RADIX: [&str; 7] = ["+", "-", "\u{2212}", ".", "+.", "-.", "\u{2212}."];

/// A calculation's dialog: its fields in order, and its buttons.
#[derive(Debug, Clone)]
struct Form {
    /// The dialog's name, the target of the action that opens it.
    name: &'static str,
    /// What it calculates.
    calculation: Calculation,
    /// The dialog.
    dialog: adw::Dialog,
    /// Its fields, in the calculation's order.
    fields: Vec<adw::EntryRow>,
}

glib::wrapper! {
    /// The keys of the financial mode.
    pub struct FinancialPanel(ObjectSubclass<imp::FinancialPanel>)
        @extends adw::BreakpointBin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl FinancialPanel {
    /// The panel of a tab.
    #[must_use]
    pub fn new(sheet: &Sheet) -> Self {
        let equation = sheet.equation();
        let panel: Self = glib::Object::builder()
            .property("equation", &equation)
            .build();
        let imp = panel.imp();
        panel::left_to_right(&[
            imp.carousel.upcast_ref(),
            imp.carousel_dots.upcast_ref(),
            imp.math_box.upcast_ref(),
            imp.advanced.upcast_ref(),
            imp.finc_buttons.upcast_ref(),
        ]);
        imp.basic.attach(&equation);
        panel::home(&imp.carousel, sheet);
        panel::bind_inverse(&imp.calc_inverse_modifier_button, sheet);
        for form in panel.forms() {
            panel.wire(&form);
        }
        let actions = gio::SimpleActionGroup::new();
        let launch = gio::SimpleAction::new("launch-finc-dialog", Some(glib::VariantTy::STRING));
        launch.connect_activate(glib::clone!(
            #[weak]
            panel,
            move |_, target| {
                if let Some(name) = target.and_then(glib::Variant::str) {
                    panel.launch(name);
                }
            }
        ));
        actions.add_action(&launch);
        panel.insert_action_group("cal", Some(&actions));
        panel
    }

    /// The dialogs, in upstream's order.
    fn forms(&self) -> Vec<Form> {
        let imp = self.imp();
        vec![
            Form {
                name: "ctrm_dialog",
                calculation: Calculation::CompoundingTerm,
                dialog: imp.ctrm_dialog.get(),
                fields: vec![imp.ctrm_pint.get(), imp.ctrm_fv.get(), imp.ctrm_pv.get()],
            },
            Form {
                name: "ddb_dialog",
                calculation: Calculation::DoubleDecliningDepreciation,
                dialog: imp.ddb_dialog.get(),
                fields: vec![imp.ddb_cost.get(), imp.ddb_life.get(), imp.ddb_period.get()],
            },
            Form {
                name: "fv_dialog",
                calculation: Calculation::FutureValue,
                dialog: imp.fv_dialog.get(),
                fields: vec![imp.fv_pmt.get(), imp.fv_pint.get(), imp.fv_n.get()],
            },
            Form {
                name: "gpm_dialog",
                calculation: Calculation::GrossProfitMargin,
                dialog: imp.gpm_dialog.get(),
                fields: vec![imp.gpm_cost.get(), imp.gpm_margin.get()],
            },
            Form {
                name: "pmt_dialog",
                calculation: Calculation::PeriodicPayment,
                dialog: imp.pmt_dialog.get(),
                fields: vec![imp.pmt_prin.get(), imp.pmt_pint.get(), imp.pmt_n.get()],
            },
            Form {
                name: "pv_dialog",
                calculation: Calculation::PresentValue,
                dialog: imp.pv_dialog.get(),
                fields: vec![imp.pv_pmt.get(), imp.pv_pint.get(), imp.pv_n.get()],
            },
            Form {
                name: "rate_dialog",
                calculation: Calculation::PeriodicInterestRate,
                dialog: imp.rate_dialog.get(),
                fields: vec![imp.rate_fv.get(), imp.rate_pv.get(), imp.rate_n.get()],
            },
            Form {
                name: "sln_dialog",
                calculation: Calculation::StraightLineDepreciation,
                dialog: imp.sln_dialog.get(),
                fields: vec![
                    imp.sln_cost.get(),
                    imp.sln_salvage.get(),
                    imp.sln_life.get(),
                ],
            },
            Form {
                name: "syd_dialog",
                calculation: Calculation::SumOfYearsDigitsDepreciation,
                dialog: imp.syd_dialog.get(),
                fields: vec![
                    imp.syd_cost.get(),
                    imp.syd_salvage.get(),
                    imp.syd_life.get(),
                    imp.syd_period.get(),
                ],
            },
            Form {
                name: "term_dialog",
                calculation: Calculation::PaymentPeriod,
                dialog: imp.term_dialog.get(),
                fields: vec![imp.term_pmt.get(), imp.term_fv.get(), imp.term_pint.get()],
            },
        ]
    }

    /// Gives a dialog its actions, `finc.calculate` and `finc.cancel`,
    /// which its buttons run, and connects its fields: Enter in a field
    /// goes to the next, in the last it calculates; a field left with no
    /// number holds zero. The dialog's parts are held weakly: the panel
    /// holds them.
    fn wire(&self, form: &Form) {
        let actions = gio::SimpleActionGroup::new();
        let cancel = gio::SimpleAction::new("cancel", None);
        cancel.connect_activate(glib::clone!(
            #[weak(rename_to = dialog)]
            form.dialog,
            move |_, _| {
                dialog.close();
            }
        ));
        actions.add_action(&cancel);
        let fields: Vec<glib::WeakRef<adw::EntryRow>> =
            form.fields.iter().map(ObjectExt::downgrade).collect();
        let calculation = form.calculation;
        let calculate = gio::SimpleAction::new("calculate", None);
        calculate.connect_activate(glib::clone!(
            #[weak(rename_to = panel)]
            self,
            #[weak(rename_to = dialog)]
            form.dialog,
            move |_, _| {
                let fields: Vec<adw::EntryRow> =
                    fields.iter().filter_map(glib::WeakRef::upgrade).collect();
                panel.calculate(calculation, &dialog, &fields);
            }
        ));
        actions.add_action(&calculate);
        form.dialog.insert_action_group("finc", Some(&actions));
        for (index, field) in form.fields.iter().enumerate() {
            let next = form.fields.get(index + 1).map(ObjectExt::downgrade);
            let calculate = calculate.clone();
            field.connect_entry_activated(move |_| {
                match next.as_ref().and_then(glib::WeakRef::upgrade) {
                    Some(next) => {
                        next.grab_focus();
                    }
                    None => calculate.activate(None),
                }
            });
            let focus = gtk::EventControllerFocus::new();
            focus.connect_leave(glib::clone!(
                #[weak(rename_to = panel)]
                self,
                move |focus| {
                    if let Some(field) = focus.widget().and_downcast::<adw::EntryRow>() {
                        panel.settle(&field);
                    }
                }
            ));
            field.add_controller(focus);
        }
    }

    /// Opens a dialog, its fields zero.
    fn launch(&self, name: &str) {
        let Some(form) = self.forms().into_iter().find(|form| form.name == name) else {
            return;
        };
        form.dialog.present(Some(self));
        for (index, field) in form.fields.iter().enumerate() {
            field.set_text("0");
            if index == 0 {
                field.grab_focus();
            }
        }
    }

    /// A field's number, read with the language's radix.
    fn number(&self, field: &adw::EntryRow) -> Option<atomos_calculator_model::number::Number> {
        let equation = self.equation();
        let text = field.text().replace(&equation.radix(), ".");
        if text.is_empty() || SIGN_RADIX.contains(&text.as_str()) {
            return None;
        }
        atomos_calculator_model::number::literal::read(&text, 10, equation.precision()).ok()
    }

    /// Sets a field left without a number to zero.
    fn settle(&self, field: &adw::EntryRow) {
        if self.number(field).is_none() {
            field.set_text("0");
        }
    }

    /// Closes a dialog and puts its calculation's result in the display.
    fn calculate(&self, calculation: Calculation, dialog: &adw::Dialog, fields: &[adw::EntryRow]) {
        let equation = self.equation();
        let arguments: Vec<_> = fields
            .iter()
            .map(|field| {
                self.number(field).unwrap_or_else(|| {
                    atomos_calculator_model::number::Number::integer(equation.precision(), 0)
                })
            })
            .collect();
        // Closed after the fields are read: the focus leaving a field
        // settles it to zero.
        dialog.close();
        equation.financial(calculation, &arguments);
    }
}

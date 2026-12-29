// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/buttons-financial.vala`; ported to Rust, without the
//! currency conversion key.
//!
//! The financial panel's subclass.

use std::cell::OnceCell;

use adw::prelude::*;
use adw::subclass::prelude::*;

use crate::equation::Equation;
use crate::keypad::Keypad;

/// The financial panel's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::FinancialPanel)]
#[template(file = "../../data/ui/financial_panel.ui")]
pub struct FinancialPanel {
    /// The narrow window's pages.
    #[template_child]
    pub(super) carousel: TemplateChild<adw::Carousel>,
    /// The carousel's dots.
    #[template_child]
    pub(super) carousel_dots: TemplateChild<adw::CarouselIndicatorDots>,
    /// The wide window's row of the grids.
    #[template_child]
    pub(super) math_box: TemplateChild<gtk::Box>,
    /// The keys of the basic mode.
    #[template_child]
    pub(super) basic: TemplateChild<Keypad>,
    /// The functions.
    #[template_child]
    pub(super) advanced: TemplateChild<gtk::Grid>,
    /// The financial calculations.
    #[template_child]
    pub(super) finc_buttons: TemplateChild<gtk::Grid>,
    /// The inverse key.
    #[template_child]
    pub(super) calc_inverse_modifier_button: TemplateChild<gtk::ToggleButton>,
    /// The dialog of the compounding term.
    #[template_child]
    pub(super) ctrm_dialog: TemplateChild<adw::Dialog>,
    /// Its field 1.
    #[template_child]
    pub(super) ctrm_pint: TemplateChild<adw::EntryRow>,
    /// Its field 2.
    #[template_child]
    pub(super) ctrm_fv: TemplateChild<adw::EntryRow>,
    /// Its field 3.
    #[template_child]
    pub(super) ctrm_pv: TemplateChild<adw::EntryRow>,
    /// The dialog of the double-declining depreciation.
    #[template_child]
    pub(super) ddb_dialog: TemplateChild<adw::Dialog>,
    /// Its field 1.
    #[template_child]
    pub(super) ddb_cost: TemplateChild<adw::EntryRow>,
    /// Its field 2.
    #[template_child]
    pub(super) ddb_life: TemplateChild<adw::EntryRow>,
    /// Its field 3.
    #[template_child]
    pub(super) ddb_period: TemplateChild<adw::EntryRow>,
    /// The dialog of the future value.
    #[template_child]
    pub(super) fv_dialog: TemplateChild<adw::Dialog>,
    /// Its field 1.
    #[template_child]
    pub(super) fv_pmt: TemplateChild<adw::EntryRow>,
    /// Its field 2.
    #[template_child]
    pub(super) fv_pint: TemplateChild<adw::EntryRow>,
    /// Its field 3.
    #[template_child]
    pub(super) fv_n: TemplateChild<adw::EntryRow>,
    /// The dialog of the gross profit margin.
    #[template_child]
    pub(super) gpm_dialog: TemplateChild<adw::Dialog>,
    /// Its field 1.
    #[template_child]
    pub(super) gpm_cost: TemplateChild<adw::EntryRow>,
    /// Its field 2.
    #[template_child]
    pub(super) gpm_margin: TemplateChild<adw::EntryRow>,
    /// The dialog of the periodic payment.
    #[template_child]
    pub(super) pmt_dialog: TemplateChild<adw::Dialog>,
    /// Its field 1.
    #[template_child]
    pub(super) pmt_prin: TemplateChild<adw::EntryRow>,
    /// Its field 2.
    #[template_child]
    pub(super) pmt_pint: TemplateChild<adw::EntryRow>,
    /// Its field 3.
    #[template_child]
    pub(super) pmt_n: TemplateChild<adw::EntryRow>,
    /// The dialog of the present value.
    #[template_child]
    pub(super) pv_dialog: TemplateChild<adw::Dialog>,
    /// Its field 1.
    #[template_child]
    pub(super) pv_pmt: TemplateChild<adw::EntryRow>,
    /// Its field 2.
    #[template_child]
    pub(super) pv_pint: TemplateChild<adw::EntryRow>,
    /// Its field 3.
    #[template_child]
    pub(super) pv_n: TemplateChild<adw::EntryRow>,
    /// The dialog of the periodic interest rate.
    #[template_child]
    pub(super) rate_dialog: TemplateChild<adw::Dialog>,
    /// Its field 1.
    #[template_child]
    pub(super) rate_fv: TemplateChild<adw::EntryRow>,
    /// Its field 2.
    #[template_child]
    pub(super) rate_pv: TemplateChild<adw::EntryRow>,
    /// Its field 3.
    #[template_child]
    pub(super) rate_n: TemplateChild<adw::EntryRow>,
    /// The dialog of the straight-line depreciation.
    #[template_child]
    pub(super) sln_dialog: TemplateChild<adw::Dialog>,
    /// Its field 1.
    #[template_child]
    pub(super) sln_cost: TemplateChild<adw::EntryRow>,
    /// Its field 2.
    #[template_child]
    pub(super) sln_salvage: TemplateChild<adw::EntryRow>,
    /// Its field 3.
    #[template_child]
    pub(super) sln_life: TemplateChild<adw::EntryRow>,
    /// The dialog of the sum-of-the-years'-digits depreciation.
    #[template_child]
    pub(super) syd_dialog: TemplateChild<adw::Dialog>,
    /// Its field 1.
    #[template_child]
    pub(super) syd_cost: TemplateChild<adw::EntryRow>,
    /// Its field 2.
    #[template_child]
    pub(super) syd_salvage: TemplateChild<adw::EntryRow>,
    /// Its field 3.
    #[template_child]
    pub(super) syd_life: TemplateChild<adw::EntryRow>,
    /// Its field 4.
    #[template_child]
    pub(super) syd_period: TemplateChild<adw::EntryRow>,
    /// The dialog of the payment period.
    #[template_child]
    pub(super) term_dialog: TemplateChild<adw::Dialog>,
    /// Its field 1.
    #[template_child]
    pub(super) term_pmt: TemplateChild<adw::EntryRow>,
    /// Its field 2.
    #[template_child]
    pub(super) term_fv: TemplateChild<adw::EntryRow>,
    /// Its field 3.
    #[template_child]
    pub(super) term_pint: TemplateChild<adw::EntryRow>,
    /// The equation the keys edit.
    #[property(get, set, construct_only)]
    pub(super) equation: OnceCell<Equation>,
}

#[glib::object_subclass]
impl ObjectSubclass for FinancialPanel {
    const NAME: &'static str = "AtomosCalculatorFinancialPanel";
    type Type = super::FinancialPanel;
    type ParentType = adw::BreakpointBin;

    fn class_init(class: &mut Self::Class) {
        Keypad::ensure_type();
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for FinancialPanel {}

impl WidgetImpl for FinancialPanel {}

impl BreakpointBinImpl for FinancialPanel {}

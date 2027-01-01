// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/math-window.vala`, `src/math-buttons.vala`; ported to Rust,
//! the window's content made a tab, each tab one workspace with its view's settings.
//!
//! A tab of the Calculator: one workspace, its display, its converter and
//! the panels of keys of its view (roadmap M12.53, M12.54; the window half
//! of GNOME Calculator's `MathWindow`, `src/math-window.vala`, and
//! `MathButtons`, `src/math-buttons.vala`).
//!
//! Each view of the tab works on the one workspace: its equation, its
//! [`Names`], its history. The view's settings are the workspace's -- the
//! angle unit the Scientific view's key steps, the base and word size the
//! Programming view's menus choose -- and so is whether the keys are shown;
//! the preferences that say how a number is written are the person's,
//! bound from the settings. A tab is made of a [`Worksheet`] and written as
//! one ([`Sheet::worksheet`]); what it keeps changing is told by its
//! `changed` signal, which the session follows.
//!
//! The history pane of a tab is the tab's, made here, and shown by the
//! window beside the keys while the tab is selected.

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_calculator_model::equation::Settings;
use atomos_calculator_model::history::Calculation;
use atomos_calculator_model::workspace::worksheet::{Conversion, Worksheet};
use gtk::gdk::{Key, ModifierType};

use crate::converter::Converter;
use crate::display::Display;
use crate::equation::{Answer, Equation};
use crate::history::History;
use crate::history_item::HistoryItem;
use crate::history_view::HistoryView;
use crate::names::Names;
use crate::settings::{AngleUnits, View, keys};

/// Whether a view turns a part's property on.
type ViewTest = fn(View) -> bool;

glib::wrapper! {
    /// A tab of the Calculator.
    pub struct Sheet(ObjectSubclass<imp::Sheet>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl Sheet {
    /// A tab of the workspace a worksheet says, its numbers written as the
    /// settings' preferences say.
    #[must_use]
    pub fn new(settings: &gio::Settings, worksheet: &Worksheet) -> Self {
        let names = Names::new(Settings {
            base: 10,
            word_size: worksheet.word_size,
            angle: worksheet.angle,
            precision: u32::try_from(settings.int(keys::PRECISION))
                .unwrap_or(atomos_calculator_model::number::DEFAULT_PRECISION),
        });
        let equation = Equation::new(&names);
        let sheet: Self = glib::Object::builder()
            .property("settings", settings)
            .property("equation", &equation)
            .build();
        sheet.made(worksheet);
        sheet
    }

    /// Connects the sheet's parts to its settings, its equation and the
    /// worksheet it is made of.
    fn made(&self, worksheet: &Worksheet) {
        let imp = self.imp();
        let settings = self.settings();
        let equation = self.equation();
        bind_preferences(&settings, &equation);
        equation.set_angle_units(AngleUnits::of(worksheet.angle));
        equation.set_word_size(worksheet.word_size);
        imp.programming_base.set(worksheet.base);
        imp.keypad.set(worksheet.keypad);
        imp.display.attach(&equation, &settings);
        let Conversion {
            category,
            sources,
            targets,
        } = &worksheet.conversion;
        imp.converter.attach(&equation, category, sources, targets);
        imp.panel_stack
            .insert_action_group("cal", Some(&crate::button_actions::group(self)));
        self.history_view().attach(&imp.history);
        imp.history.restore(worksheet.calculations.clone());
        self.names()
            .restore(&worksheet.variables, worksheet.definitions.clone());
        self.follow(&equation);
        // The view is the worksheet's before the parts are bound to it,
        // which take its value as they are bound.
        imp.view.set(View::of(worksheet.view));
        self.bind_view(&equation);
        self.view_changed();
    }

    /// Follows the equation and the names: answers into the history, the
    /// history written anew in a new format, the display's changes into the
    /// history's walk and the announcement of an answer, and every change
    /// the workspace keeps into the `changed` signal.
    fn follow(&self, equation: &Equation) {
        equation.connect_answered(glib::clone!(
            #[weak(rename_to = sheet)]
            self,
            move |answer| sheet.answered(answer)
        ));
        equation.connect_reformatted(glib::clone!(
            #[weak(rename_to = sheet)]
            self,
            move || sheet.history().rewrite(&sheet.equation())
        ));
        equation.connect_notify_local(
            Some("display"),
            glib::clone!(
                #[weak(rename_to = sheet)]
                self,
                move |equation, _| {
                    if !sheet.imp().walking.get() {
                        sheet.fork();
                    }
                    sheet.announce_answer(equation);
                }
            ),
        );
        for property in ["angle-units", "word-size"] {
            equation.connect_notify_local(
                Some(property),
                glib::clone!(
                    #[weak(rename_to = sheet)]
                    self,
                    move |_, _| sheet.kept_changed()
                ),
            );
        }
        self.names().connect_changed(glib::clone!(
            #[weak(rename_to = sheet)]
            self,
            move || sheet.kept_changed()
        ));
        self.converter().connect_changed(glib::clone!(
            #[weak(rename_to = sheet)]
            self,
            move || sheet.kept_changed()
        ));
    }

    /// Binds the parts each view shows to the view and the keypad's toggle:
    /// the keys, the display's on-screen keyboard and programming parts,
    /// the converter and the display's card; and the equation's base, the Programming view's, which a base
    /// chosen there is kept as.
    fn bind_view(&self, equation: &Equation) {
        let imp = self.imp();
        self.bind_property("keypad", &*imp.keys, "visible")
            .sync_create()
            .build();
        self.bind_property("keypad", &*imp.display, "enable-osk")
            .transform_to(|_, shown: bool| Some(!shown))
            .sync_create()
            .build();
        let shown: [(&glib::Object, &str, ViewTest); 3] = [
            (imp.display.upcast_ref(), "programming", |view| {
                view == View::Programming
            }),
            (imp.converter.upcast_ref(), "visible", |view| {
                view == View::Conversion
            }),
            (imp.display_box.upcast_ref(), "visible", |view| {
                view.model().has_display()
            }),
        ];
        for (target, property, shown) in shown {
            self.bind_property("view", target, property)
                .transform_to(move |_, view: View| Some(shown(view)))
                .sync_create()
                .build();
        }
        let base = gtk::ClosureExpression::new::<u32>(
            [
                self.property_expression_weak("view"),
                self.property_expression_weak("programming-base"),
            ],
            glib::closure_local!(|_: Option<glib::Object>, view: View, base: u32| {
                if view == View::Programming { base } else { 10 }
            }),
        );
        base.bind(equation, "number-base", None::<&glib::Object>);
        equation
            .bind_property("number-base", self, "programming-base")
            .transform_to(|binding, base: u32| {
                binding
                    .target()
                    .and_downcast::<Self>()
                    .filter(|sheet| sheet.view() == View::Programming)
                    .map(|_| base)
            })
            .build();
    }

    /// Follows the view where no binding can: the display's style, the
    /// panel, and the `changed` signal (upstream's `mode_changed_cb` and
    /// `MathButtons.update_buttons`, whose other parts are bindings).
    //
    // A mirror, not a binding: the programming style is a style class,
    // which no property carries; and a view's panel is made the first time
    // it is shown, so the stack's child is chosen, not bound.
    fn view_changed(&self) {
        let imp = self.imp();
        let view = self.view();
        if view == View::Programming {
            imp.display_box.add_css_class("programming");
        } else {
            imp.display_box.remove_css_class("programming");
        }
        let panel = self.panel(view);
        imp.panel_stack.set_visible_child(&panel);
        self.kept_changed();
    }

    /// Tells the session that what the workspace keeps changed.
    fn kept_changed(&self) {
        self.emit_by_name::<()>("changed", &[]);
    }

    /// Calls `listener` whenever what the workspace keeps changes.
    pub fn connect_changed(&self, listener: impl Fn(&Self) + 'static) -> glib::SignalHandlerId {
        self.connect_closure(
            "changed",
            false,
            glib::closure_local!(move |sheet: Self| listener(&sheet)),
        )
    }

    /// The panel of a view, made when first asked for.
    fn panel(&self, view: View) -> gtk::Widget {
        let imp = self.imp();
        if let Some((_, panel)) = imp.panels.borrow().iter().find(|(made, _)| *made == view) {
            return panel.clone();
        }
        let panel: gtk::Widget = match view {
            View::Scientific => crate::advanced_panel::AdvancedPanel::new(self).upcast(),
            View::Financial => crate::financial_panel::FinancialPanel::new(self).upcast(),
            View::Programming => crate::programming_panel::ProgrammingPanel::new(self).upcast(),
            View::Conversion => crate::conversion_panel::ConversionPanel::new(self).upcast(),
            View::Basic => {
                let keypad = crate::keypad::Keypad::default();
                keypad.attach(&self.equation());
                let bin = adw::Bin::new();
                bin.add_css_class("math-buttons");
                bin.set_child(Some(&keypad));
                bin.upcast()
            }
        };
        imp.panel_stack.add_named(&panel, Some(view.word()));
        imp.panels.borrow_mut().push((view, panel.clone()));
        panel
    }

    /// The workspace as a worksheet says it.
    #[must_use]
    pub fn worksheet(&self) -> Worksheet {
        let equation = self.equation();
        let converter = self.converter();
        let (sources, targets) = converter.chosen_units();
        let (variables, definitions) = self.names().kept();
        Worksheet {
            view: self.view().model(),
            keypad: self.keypad(),
            angle: equation.angle_units().unit(),
            base: self.programming_base(),
            word_size: equation.word_size(),
            conversion: Conversion {
                category: converter.category(),
                sources,
                targets,
            },
            variables,
            definitions,
            calculations: self.history().tape(),
        }
    }

    /// The display.
    #[must_use]
    pub fn display(&self) -> Display {
        self.imp().display.get()
    }

    /// The converter.
    #[must_use]
    pub fn converter(&self) -> Converter {
        self.imp().converter.get()
    }

    /// The workspace's names.
    #[must_use]
    pub fn names(&self) -> Names {
        self.equation().names()
    }

    /// The workspace's history.
    #[must_use]
    pub fn history(&self) -> History {
        self.imp().history.clone()
    }

    /// The workspace's history pane.
    #[must_use]
    pub fn history_view(&self) -> HistoryView {
        self.imp()
            .history_view
            .get_or_init(glib::Object::new)
            .clone()
    }

    /// The panel of keys shown, where the view shows one.
    #[must_use]
    pub fn visible_panel(&self) -> Option<gtk::Widget> {
        let imp = self.imp();
        imp.keys
            .is_visible()
            .then(|| imp.panel_stack.visible_child())
            .flatten()
    }

    /// Gives the display the focus.
    pub fn focus_display(&self) {
        self.imp().display.grab_focus();
    }

    /// The sheet's keys, which its window hands it: Shift shows the inverse
    /// functions, and in the Programming view Ctrl+B, O, D and H choose the
    /// base, as upstream; whether the key was taken.
    pub(crate) fn key_pressed(&self, keyval: Key, state: ModifierType) -> bool {
        if keyval == Key::Shift_L || keyval == Key::Shift_R {
            self.set_inverse(true);
        }
        if self.view() == View::Programming && state.contains(ModifierType::CONTROL_MASK) {
            let base = match keyval {
                Key::b => Some(2),
                Key::o => Some(8),
                Key::d => Some(10),
                Key::h => Some(16),
                _ => None,
            };
            if let Some(base) = base {
                self.set_programming_base(base);
                return true;
            }
        }
        false
    }

    /// Inserts a history row's answer at the cursor, and gives the display
    /// the focus.
    pub(crate) fn insert_answer(&self, answer: &str) {
        self.equation().insert_selected(answer);
        self.focus_display();
    }

    /// Empties the history.
    pub(crate) fn clear_history(&self) {
        self.history().clear();
        self.kept_changed();
    }

    /// Announces the next answer, as a solve from the keys does upstream.
    pub fn announce_next_answer(&self) {
        self.imp().announcing.set(true);
    }

    /// Announces the display, where an answer was asked to be announced
    /// and has come.
    fn announce_answer(&self, equation: &Equation) {
        let imp = self.imp();
        let display = equation.display();
        if imp.announcing.get() && !display.is_empty() && !equation.in_solve() {
            imp.announcing.set(false);
            imp.display
                .announce(&display, gtk::AccessibleAnnouncementPriority::Medium);
        }
    }

    /// Adds a solve's answer to the history, shown as the display first
    /// shows it: in the form the solve asked for, a decimal but for a call
    /// of a function about another form, marked where its text is not its
    /// value; its exact value kept where it offers another form to switch
    /// to, so that the worksheet holds no value longer than a text the
    /// display shows.
    fn answered(&self, answer: &Answer) {
        let equation = self.equation();
        let shown = equation.shown(&answer.number, answer.base, answer.form);
        let value = answer
            .number
            .exact()
            .filter(|_| equation.forms_of(&answer.number, answer.base).len() > 1)
            .cloned();
        let entry = HistoryItem::answered(
            &Calculation::new(&answer.equation, shown, value),
            answer.number.clone(),
            answer.base,
            answer.solve,
        );
        self.history().add(&entry);
        self.fork();
        self.kept_changed();
    }

    /// Switches the display's result to its next form (Q-601), and the
    /// newest calculation, which it shows, with it; the workspace keeps the
    /// change.
    pub fn switch_form(&self) {
        self.equation().switch_form();
        self.follow_form();
    }

    /// Undoes the display's last edit, and shows the newest calculation in
    /// the form the display shows its answer in again (Q-601).
    pub fn undo(&self) {
        self.equation().undo();
        self.follow_form();
    }

    /// Redoes the display's last undone edit, and shows the newest
    /// calculation in the form the display shows its answer in again.
    pub fn redo(&self) {
        self.equation().redo();
        self.follow_form();
    }

    /// Shows the newest calculation in the display's form, where the
    /// display shows its answer; the workspace keeps a change.
    fn follow_form(&self) {
        if self.history().follow_form(&self.equation()) {
            self.kept_changed();
        }
    }

    /// Ends a walk through the history: the next step back starts at the
    /// newest calculation.
    fn fork(&self) {
        let imp = self.imp();
        imp.walked.set(None);
        imp.saved.replace(None);
    }

    /// Shows the previous or next equation of the history in the display,
    /// as Alt+Left and Alt+Right do; past the newest, what the display held.
    pub fn walk_history(&self, back: bool) {
        let imp = self.imp();
        let history = self.history();
        let walked = imp.walked.get();
        let equation = self.equation();
        let shown = if back {
            let older = walked.map_or(0, |position| position + 1);
            let Some(calculation) = history.get(older) else {
                imp.display.keynav_failed(gtk::DirectionType::Up);
                return;
            };
            if imp.saved.borrow().is_none() {
                imp.saved.replace(Some(equation.selected_or_whole()));
            }
            imp.walked.set(Some(older));
            calculation.equation
        } else if let Some((newer, calculation)) = walked
            .and_then(|position| position.checked_sub(1))
            .and_then(|newer| Some((newer, history.get(newer)?)))
        {
            imp.walked.set(Some(newer));
            calculation.equation
        } else {
            let saved = imp.saved.borrow().clone();
            match saved {
                Some(saved) => {
                    imp.walking.set(true);
                    equation.set_text(&saved);
                    imp.walking.set(false);
                    self.fork();
                }
                None => {
                    imp.display.keynav_failed(gtk::DirectionType::Down);
                }
            }
            return;
        };
        imp.walking.set(true);
        equation.set_text(&shown);
        imp.walking.set(false);
    }
}

/// Binds the person's preferences of how numbers are written to the
/// equation: every tab follows them as they change.
fn bind_preferences(settings: &gio::Settings, equation: &Equation) {
    for (key, property) in [
        (keys::NUMBER_FORMAT, "number-format"),
        (keys::ACCURACY, "accuracy"),
        (keys::SHOW_ZEROES, "show-zeroes"),
        (keys::SHOW_THOUSANDS, "show-thousands"),
    ] {
        settings.bind(key, equation, property).get().build();
    }
    // Read once, as upstream: a new precision starts the display anew,
    // which it does before anything is typed.
    settings
        .bind(keys::PRECISION, equation, "precision")
        .get()
        .get_no_changes()
        .build();
}

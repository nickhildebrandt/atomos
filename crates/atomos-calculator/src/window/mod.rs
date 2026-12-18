// SPDX-License-Identifier: GPL-3.0-or-later

//! The Calculator's window: the history, the display, the converter and
//! the panels of keys of the mode (GNOME Calculator 51.1's `MathWindow`,
//! `src/math-window.vala`, and the window half of `MathButtons`).
//!
//! The preferences are written to the settings as they change; the history,
//! the window's size and the converter's units when the window closes, as
//! upstream. A mode chosen on the command line is shown, not saved. The
//! person's names, which every window shares, are read after the window's
//! first frame.

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::journal;
use atomos_journal::Priority;
use gtk::gdk::{Key, ModifierType};

use crate::converter::Converter;
use crate::display::Display;
use crate::equation::{Answer, Equation};
use crate::history_item::HistoryItem;
use crate::messages::{self, translated};
use crate::names::Names;
use crate::settings::{HISTORY_LIMIT, Mode, keys};

/// A narrow mode's default width, in scale-independent pixels, as upstream.
const NARROW: f64 = 360.0;
/// A wide mode's default width.
const WIDE: f64 = 700.0;

/// What one of the window's actions does.
type Command = fn(&Window);
/// Whether a mode turns a part's property on: shows the part, or gives it
/// the mode's role.
type ModeTest = fn(Mode) -> bool;

glib::wrapper! {
    /// The Calculator's window.
    pub struct Window(ObjectSubclass<imp::Window>)
        @extends adw::ApplicationWindow, gtk::ApplicationWindow, gtk::Window, gtk::Widget,
        @implements gio::ActionGroup, gio::ActionMap, gtk::Accessible, gtk::Buildable,
            gtk::ConstraintTarget, gtk::Native, gtk::Root, gtk::ShortcutManager;
}

impl Window {
    /// A window of the application, its preferences, mode and history from
    /// the settings, solving with the application's names.
    #[must_use]
    pub fn new(application: &adw::Application, settings: &gio::Settings, names: &Names) -> Self {
        let window: Self = glib::Object::builder()
            .property("application", application)
            .property("settings", settings)
            .property("equation", Equation::new(names))
            .build();
        window.made();
        window
    }

    /// Connects the window's parts to its settings and its equation.
    fn made(&self) {
        let imp = self.imp();
        name_toggle(&imp.primary_menu);
        let settings = &self.settings();
        let equation = self.equation();
        self.bind_settings(settings, &equation);
        imp.display.attach(&equation, settings);
        let sources: Vec<String> = settings
            .strv(keys::SOURCE_UNITS)
            .iter()
            .map(ToString::to_string)
            .collect();
        let targets: Vec<String> = settings
            .strv(keys::TARGET_UNITS)
            .iter()
            .map(ToString::to_string)
            .collect();
        imp.converter.attach(
            &equation,
            &settings.string(keys::UNIT_CATEGORY),
            &sources,
            &targets,
        );
        imp.panel_stack
            .insert_action_group("cal", Some(&crate::button_actions::group(self)));
        self.follow(&equation);
        self.add_actions(&equation);
        self.bind_mode(&equation);
        self.add_keys();
        let mode = Mode::of_word(&settings.string(keys::BUTTON_MODE));
        self.show_mode_unsaved(mode.unwrap_or_default());
        self.mode_changed();
        glib::idle_add_local_once(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move || window.restore_history()
        ));
        // The first tick comes as the first frame is drawn; the names are
        // read once it is.
        self.add_tick_callback(|window, _| {
            glib::idle_add_local_once(glib::clone!(
                #[weak]
                window,
                move || window.equation().load_names()
            ));
            glib::ControlFlow::Break
        });
        imp.display.grab_focus();
    }

    /// Binds the equation's preferences, the base, the number format's
    /// action and the window's size to the settings.
    fn bind_settings(&self, settings: &gio::Settings, equation: &Equation) {
        for (key, property) in [
            (keys::NUMBER_FORMAT, "number-format"),
            (keys::ACCURACY, "accuracy"),
            (keys::SHOW_ZEROES, "show-zeroes"),
            (keys::SHOW_THOUSANDS, "show-thousands"),
            (keys::ANGLE_UNITS, "angle-units"),
            (keys::WORD_SIZE, "word-size"),
        ] {
            settings.bind(key, equation, property).build();
        }
        // Read once, as upstream: a new precision starts the display anew,
        // which it does before anything is typed.
        settings
            .bind(keys::PRECISION, equation, "precision")
            .get()
            .get_no_changes()
            .build();
        settings.bind(keys::BASE, self, "programming-base").build();
        self.add_action(&settings.create_action(keys::NUMBER_FORMAT));
        let (width, height) = settings.get::<(i32, i32)>(keys::WINDOW_SIZE);
        if width > 0 && height > 0 {
            self.set_default_size(width, height);
        }
        self.set_maximized(settings.boolean(keys::WINDOW_MAXIMIZED));
    }

    /// Follows the equation: answers into the history, the history written
    /// anew in a new format, and the display's changes into the history's
    /// walk and the announcement of an answer.
    fn follow(&self, equation: &Equation) {
        equation.connect_answered(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |answer| window.answered(answer)
        ));
        equation.connect_reformatted(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move || window.imp().history.rewrite(&window.equation())
        ));
        equation.connect_notify_local(
            Some("display"),
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |equation, _| {
                    if !window.imp().walking.get() {
                        window.fork();
                    }
                    window.announce_answer(equation);
                }
            ),
        );
    }

    /// Adds the window's actions whose enabled state follows the equation
    /// and the mode: undo and redo where there is something to undo or
    /// redo, copy and clear outside the conversion mode.
    fn add_actions(&self, equation: &Equation) {
        let actions: [(&str, Command); 4] = [
            ("undo", Self::undo),
            ("redo", Self::redo),
            ("copy", Self::copy),
            ("clear", Self::clear_history),
        ];
        for (name, act) in actions {
            let action = gio::SimpleAction::new(name, None);
            action.connect_activate(glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |_, _| act(&window)
            ));
            match name {
                "undo" => equation.bind_property("can-undo", &action, "enabled"),
                "redo" => equation.bind_property("can-redo", &action, "enabled"),
                _ => self
                    .bind_property("mode", &action, "enabled")
                    .transform_to(|_, mode: Mode| Some(mode != Mode::Conversion)),
            }
            .sync_create()
            .build();
            self.add_action(&action);
        }
    }

    /// Binds the parts each mode shows to the mode: the menu's title, the
    /// default width, the display's keyboard and programming parts, the
    /// panels, the converter, undo and redo; and the equation's base, the
    /// programming mode's, which a base chosen there is kept as.
    fn bind_mode(&self, equation: &Equation) {
        let imp = self.imp();
        self.bind_property("mode", &*imp.menu_button, "label")
            .transform_to(|_, mode: Mode| Some(translated(mode_name(mode))))
            .sync_create()
            .build();
        self.bind_property("mode", self, "default-width")
            .transform_to(|_, mode: Mode| Some(default_width(mode)))
            .sync_create()
            .build();
        let shown: [(&glib::Object, &str, ModeTest); 7] = [
            (imp.display.upcast_ref(), "enable-osk", |mode| {
                mode == Mode::Keyboard
            }),
            (imp.display.upcast_ref(), "programming", |mode| {
                mode == Mode::Programming
            }),
            (imp.panel_stack.upcast_ref(), "visible", |mode| {
                mode != Mode::Keyboard
            }),
            (imp.converter.upcast_ref(), "visible", |mode| {
                mode == Mode::Conversion
            }),
            (imp.display_box.upcast_ref(), "visible", |mode| {
                mode != Mode::Conversion
            }),
            (imp.undo_button.upcast_ref(), "visible", |mode| {
                mode != Mode::Conversion
            }),
            (imp.redo_button.upcast_ref(), "visible", |mode| {
                mode != Mode::Conversion
            }),
        ];
        for (target, property, shown) in shown {
            self.bind_property("mode", target, property)
                .transform_to(move |_, mode: Mode| Some(shown(mode)))
                .sync_create()
                .build();
        }
        let base = gtk::ClosureExpression::new::<u32>(
            [
                self.property_expression_weak("mode"),
                self.property_expression_weak("programming-base"),
            ],
            glib::closure_local!(|_: Option<glib::Object>, mode: Mode, base: u32| {
                if mode == Mode::Programming { base } else { 10 }
            }),
        );
        base.bind(equation, "number-base", None::<&glib::Object>);
        equation
            .bind_property("number-base", self, "programming-base")
            .transform_to(|binding, base: u32| {
                binding
                    .target()
                    .and_downcast::<Self>()
                    .filter(|window| window.mode() == Mode::Programming)
                    .map(|_| base)
            })
            .build();
    }

    /// Adds the keys the window takes before its children.
    fn add_keys(&self) {
        let keys = gtk::EventControllerKey::new();
        keys.connect_key_pressed(glib::clone!(
            #[weak(rename_to = window)]
            self,
            #[upgrade_or]
            glib::Propagation::Proceed,
            move |_, keyval, _, state| window.key_pressed(keyval, state)
        ));
        keys.connect_key_released(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_, keyval, _, _| {
                if keyval == Key::Shift_L || keyval == Key::Shift_R {
                    window.set_inverse(false);
                }
            }
        ));
        self.add_controller(keys);
    }

    /// Says a failed action in a toast.
    pub(crate) fn toast(&self, message: &str) {
        self.imp().toasts.add_toast(adw::Toast::new(message));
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

    /// The history.
    #[must_use]
    pub fn history(&self) -> crate::history_view::HistoryView {
        self.imp().history.get()
    }

    /// The panel of keys shown, where the mode shows one.
    #[must_use]
    pub fn visible_panel(&self) -> Option<gtk::Widget> {
        let stack = &self.imp().panel_stack;
        stack.is_visible().then(|| stack.visible_child()).flatten()
    }

    /// Gives the display the focus.
    pub fn focus_display(&self) {
        self.imp().display.grab_focus();
    }

    /// Puts an equation in the display, as `--equation` does.
    pub fn enter(&self, equation: Option<&str>) {
        if let Some(text) = equation {
            self.equation().set_text(text);
        }
    }

    /// Shows a mode the command line asked for, without saving it.
    pub fn show_mode(&self, mode: Option<Mode>) {
        if let Some(mode) = mode {
            self.show_mode_unsaved(mode);
        }
    }

    /// Sets the mode without writing it to the settings.
    fn show_mode_unsaved(&self, mode: Mode) {
        let imp = self.imp();
        imp.mode_unsaved.set(true);
        self.set_mode(mode);
        imp.mode_unsaved.set(false);
    }

    /// Follows the mode where no binding can: the display's style, the
    /// panel, and the saved mode (upstream's `mode_changed_cb` and
    /// `MathButtons.update_buttons`, whose other parts are bindings).
    //
    // A mirror, not a binding: the programming style is a style class,
    // which no property carries; a mode's panel is made the first time it
    // is shown, so the stack's child is chosen, not bound; and a mode the
    // command line chose is not saved (R8.3), which a settings binding
    // cannot tell from the person's choice.
    fn mode_changed(&self) {
        let imp = self.imp();
        let mode = self.mode();
        if mode == Mode::Programming {
            imp.display_box.add_css_class("programming");
        } else {
            imp.display_box.remove_css_class("programming");
        }
        if mode != Mode::Keyboard {
            let panel = self.panel(mode);
            imp.panel_stack.set_visible_child(&panel);
        }
        if !imp.mode_unsaved.get() {
            written(self.settings().set_string(keys::BUTTON_MODE, mode.word()));
        }
    }

    /// The panel of a mode, made when first asked for.
    fn panel(&self, mode: Mode) -> gtk::Widget {
        let imp = self.imp();
        if let Some((_, panel)) = imp.panels.borrow().iter().find(|(made, _)| *made == mode) {
            return panel.clone();
        }
        let panel: gtk::Widget = match mode {
            Mode::Advanced => crate::advanced_panel::AdvancedPanel::new(self).upcast(),
            Mode::Financial => crate::financial_panel::FinancialPanel::new(self).upcast(),
            Mode::Programming => crate::programming_panel::ProgrammingPanel::new(self).upcast(),
            Mode::Conversion => crate::conversion_panel::ConversionPanel::new(self).upcast(),
            Mode::Basic | Mode::Keyboard => {
                let keypad = crate::keypad::Keypad::default();
                keypad.attach(&self.equation());
                let bin = adw::Bin::new();
                bin.add_css_class("math-buttons");
                bin.set_child(Some(&keypad));
                bin.upcast()
            }
        };
        imp.panel_stack.add_child(&panel);
        imp.panels.borrow_mut().push((mode, panel.clone()));
        panel
    }

    /// The window's keys: Shift shows the inverse functions, and in the
    /// programming mode Ctrl+B, O, D and H choose the base, as upstream.
    fn key_pressed(&self, keyval: Key, state: ModifierType) -> glib::Propagation {
        if keyval == Key::Shift_L || keyval == Key::Shift_R {
            self.set_inverse(true);
        }
        if self.mode() == Mode::Programming && state.contains(ModifierType::CONTROL_MASK) {
            let base = match keyval {
                Key::b => Some(2),
                Key::o => Some(8),
                Key::d => Some(10),
                Key::h => Some(16),
                _ => None,
            };
            if let Some(base) = base {
                self.set_programming_base(base);
                return glib::Propagation::Stop;
            }
        }
        glib::Propagation::Proceed
    }

    /// Copies the display.
    fn copy(&self) {
        self.equation().copy(&self.clipboard());
    }

    /// Pastes into the display, or the converter in the conversion mode.
    fn paste(&self) {
        if self.mode() == Mode::Conversion {
            self.converter().paste();
        } else {
            self.equation().paste(&self.clipboard());
        }
    }

    /// Undoes, outside the conversion mode.
    fn undo(&self) {
        if self.mode() != Mode::Conversion {
            self.equation().undo();
        }
    }

    /// Redoes, outside the conversion mode.
    fn redo(&self) {
        if self.mode() != Mode::Conversion {
            self.equation().redo();
        }
    }

    /// Empties the history, and the saved one.
    fn clear_history(&self) {
        self.imp().history.clear();
        written(self.settings().set_value(
            keys::HISTORY_TAPE,
            &Vec::<(String, String)>::new().to_variant(),
        ));
    }

    /// Opens the preferences.
    fn show_preferences(&self) {
        let imp = self.imp();
        let dialog = imp.preferences.get_or_init(|| {
            crate::preferences::Preferences::new(&self.settings(), &self.equation())
        });
        dialog.pop_subpage();
        dialog.present(Some(self));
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

    /// Adds a solve's answer to the history.
    fn answered(&self, answer: &Answer) {
        let equation = self.equation();
        let written = equation.written(&answer.number, answer.base);
        let entry = HistoryItem::answered(
            &answer.equation,
            answer.number.clone(),
            answer.base,
            &written,
        );
        self.imp().history.add(&entry);
        self.fork();
        self.imp().history.scroll_to_end();
    }

    /// Ends a walk through the history: the next step back starts at its
    /// end.
    fn fork(&self) {
        let imp = self.imp();
        imp.forked_row
            .set(i32::try_from(imp.history.entries().len()).unwrap_or(i32::MAX));
        imp.saved.replace(None);
    }

    /// Shows the previous or next equation of the history in the display,
    /// as Alt+Left and Alt+Right do; past the last, what the display held.
    pub fn walk_history(&self, back: bool) {
        let imp = self.imp();
        let row = imp.forked_row.get();
        let equation = self.equation();
        let shown = if back {
            let Some(entry) = imp.history.entry(row - 1) else {
                imp.display.keynav_failed(gtk::DirectionType::Up);
                return;
            };
            if imp.saved.borrow().is_none() {
                imp.saved.replace(Some(equation.selected_or_whole()));
            }
            imp.forked_row.set(row - 1);
            entry.equation()
        } else if let Some(entry) = imp.history.entry(row + 1) {
            imp.forked_row.set(row + 1);
            entry.equation()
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

    /// Restores the saved history.
    fn restore_history(&self) {
        let imp = self.imp();
        let settings = self.settings();
        let tape = settings
            .value(keys::HISTORY_TAPE)
            .get::<Vec<(String, String)>>()
            .unwrap_or_default();
        for (equation, answer) in tape {
            imp.history.add(&HistoryItem::saved(&equation, &answer));
        }
        self.fork();
        imp.history.scroll_to_end();
    }

    /// Saves the history (its last rows), the window's size and the
    /// converter's units, as the window closes.
    pub(crate) fn save(&self) {
        let imp = self.imp();
        let settings = self.settings();
        let entries = imp.history.entries();
        let kept = entries.len().saturating_sub(HISTORY_LIMIT);
        let tape: Vec<(String, String)> = entries[kept..]
            .iter()
            .map(|entry| (entry.equation(), entry.answer()))
            .collect();
        written(settings.set_value(keys::HISTORY_TAPE, &tape.to_variant()));
        let (width, height) = self.default_size();
        written(settings.set_value(keys::WINDOW_SIZE, &(width, height).to_variant()));
        written(settings.set_boolean(keys::WINDOW_MAXIMIZED, self.is_maximized()));
        let converter = self.converter();
        let (sources, targets) = converter.chosen_units();
        written(settings.set_string(keys::UNIT_CATEGORY, &converter.category()));
        written(settings.set_strv(
            keys::SOURCE_UNITS,
            sources.iter().map(String::as_str).collect::<Vec<_>>(),
        ));
        written(settings.set_strv(
            keys::TARGET_UNITS,
            targets.iter().map(String::as_str).collect::<Vec<_>>(),
        ));
        self.equation().clear();
    }

    /// Opens the manual's page of the Calculator; a toast says where it
    /// could not be.
    pub fn open_manual(&self) {
        let launcher = gtk::UriLauncher::new(crate::application::MANUAL);
        launcher.launch(
            Some(self),
            gio::Cancellable::NONE,
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |result| {
                    if let Err(error) = result {
                        journal::failed(
                            Priority::Warning,
                            "the manual could not be opened",
                            &error,
                        );
                        window.toast(&translated(messages::MANUAL_UNOPENED));
                    }
                }
            ),
        );
    }
}

/// A mode's name, the mode menu's title.
const fn mode_name(mode: Mode) -> atomos_calculator_model::text::Message {
    match mode {
        Mode::Basic => messages::BASIC,
        Mode::Advanced => messages::ADVANCED,
        Mode::Financial => messages::FINANCIAL,
        Mode::Programming => messages::PROGRAMMING,
        Mode::Keyboard => messages::KEYBOARD,
        Mode::Conversion => messages::CONVERSION,
    }
}

/// A mode's default width, in pixels: narrow for the basic and the
/// conversion mode, as upstream.
fn default_width(mode: Mode) -> i32 {
    let width = if matches!(mode, Mode::Basic | Mode::Conversion) {
        NARROW
    } else {
        WIDE
    };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a window's width in pixels"
    )]
    let pixels = adw::LengthUnit::Sp.to_px(width, None) as i32;
    pixels
}

/// Says in the journal a setting that could not be written.
fn written(result: Result<(), glib::BoolError>) {
    if let Err(error) = result {
        journal::failed(Priority::Warning, "a setting could not be written", &error);
    }
}

/// Names a menu button's inner toggle button, the one the focus reaches,
/// by the menu button's tooltip: GTK names the menu button alone, and an
/// icon names nothing.
fn name_toggle(button: &gtk::MenuButton) {
    let name = button.tooltip_text().unwrap_or_default();
    // The menu button's one child is its toggle button.
    let mut child = button.first_child();
    while let Some(toggle) = child {
        toggle.update_property(&[gtk::accessible::Property::Label(&name)]);
        child = toggle.next_sibling();
    }
}

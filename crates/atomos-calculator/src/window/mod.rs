// SPDX-License-Identifier: GPL-3.0-or-later

//! The Calculator's window: the display, the converter and the panels of
//! keys of the mode, and the history pane beside them (GNOME Calculator
//! 51.1's `MathWindow`, `src/math-window.vala`, and the window half of
//! `MathButtons`).
//!
//! The preferences are written to the settings as they change; the history
//! and the converter's units when the window closes, as upstream, and the
//! window's size by the kit's `window_state`. A mode chosen on the command
//! line is shown, not saved. The person's names, which every window shares,
//! are read after the window's first frame.
//!
//! The history pane sits beside the keys from the two-column width up,
//! shown unless the person hid it there, which the settings keep
//! (`show-history`); below that width it overlays the keys, starts hidden
//! and closes once a row is used. Only the person's toggle -- the header's
//! button or F9, `win.show-history` -- writes the setting, and only where
//! the pane sits beside the keys: the width hiding it writes nothing. The
//! conversion mode, which has no display to insert an answer into, has no
//! pane, as upstream's tape was the display's: the pane, its toggle and
//! the insertion leave with the display, and the setting stays.
//!
//! Copy, Paste, Undo and Redo, the window's actions, are a text entry's
//! own while one has the focus -- the history's search, a popover's name:
//! the application's keys are taken before the entry sees them.

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::{journal, window_state};
use atomos_journal::Priority;
use gtk::gdk::{Key, ModifierType};

use crate::converter::Converter;
use crate::display::Display;
use crate::equation::{Answer, Equation};
use crate::history::History;
use crate::history_item::HistoryItem;
use crate::history_view::HistoryView;
use crate::messages::{self, translated};
use crate::names::Names;
use crate::settings::{Mode, keys};

/// A narrow mode's default width, in scale-independent pixels, as upstream.
const NARROW: f64 = 360.0;
/// The history pane's width, in scale-independent pixels: the template's
/// `min-sidebar-width` and `max-sidebar-width`.
const PANE: f64 = 280.0;
/// A wide mode's default width: its keys wider than the kit's two-column
/// width (`layout::TWO_COLUMN`, 720sp), at which the panels of the wide
/// modes set their keys in two columns, and the history pane beside them,
/// so that a wide mode opens with its keys side by side, as upstream's 700
/// opened wider than its 699px. The template's clamp lets the keys grow to
/// 740.
const WIDE: f64 = 740.0 + PANE;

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
        imp.history_view.attach(&imp.history);
        self.restore_history();
        self.follow(&equation);
        self.add_actions(&equation);
        self.add_history_toggle();
        self.bind_mode(&equation);
        self.add_keys();
        let mode = Mode::of_word(&settings.string(keys::BUTTON_MODE));
        self.show_mode_unsaved(mode.unwrap_or_default());
        self.mode_changed();
        self.follow_content(default_width(self.mode()));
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

    /// Binds the equation's preferences and the base to the settings, and
    /// has the kit remember the window's size in them.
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
        remembered(window_state::remember(self, settings));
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
            move || window.history().rewrite(&window.equation())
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
    /// panels, the converter, undo, redo and the history's toggle; and the
    /// equation's base, the programming mode's, which a base chosen there
    /// is kept as.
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
        let shown: [(&glib::Object, &str, ModeTest); 8] = [
            (imp.display.upcast_ref(), "enable-osk", |mode| {
                mode == Mode::Keyboard
            }),
            (imp.display.upcast_ref(), "programming", |mode| {
                mode == Mode::Programming
            }),
            (imp.keys.upcast_ref(), "visible", |mode| {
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
            (imp.redo_slot.upcast_ref(), "visible", |mode| {
                mode != Mode::Conversion
            }),
            (imp.history_button.upcast_ref(), "visible", |mode| {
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

    /// Adds the history pane's toggle, `win.show-history`, its state the
    /// pane's and enabled outside the conversion mode.
    fn add_history_toggle(&self) {
        let split_view = &self.imp().split_view;
        let action = gio::SimpleAction::new_stateful("show-history", None, &true.to_variant());
        action.connect_change_state(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_, state| {
                window.show_history(state.and_then(glib::Variant::get).unwrap_or_default());
            }
        ));
        split_view
            .bind_property("show-sidebar", &action, "state")
            .transform_to(|_, shown: bool| Some(shown.to_variant()))
            .sync_create()
            .build();
        self.bind_property("mode", &action, "enabled")
            .transform_to(|_, mode: Mode| Some(mode != Mode::Conversion))
            .sync_create()
            .build();
        self.add_action(&action);
    }

    /// Shows the history pane as the mode and the settings say: beside the
    /// keys as the person last chose, over them hidden until asked for,
    /// and in the conversion mode not at all.
    ///
    /// libadwaita hides the pane at once as the width collapses it, and
    /// shows it as the width lets it beside the keys again; a pane the
    /// person or the mode hid is pinned, so that the width leaves it
    /// hidden.
    fn place_history(&self) {
        let split_view = &self.imp().split_view;
        let beside = self.mode() != Mode::Conversion && self.settings().boolean(keys::SHOW_HISTORY);
        split_view.set_pin_sidebar(!beside);
        split_view.set_show_sidebar(beside && !split_view.is_collapsed());
    }

    /// Shows or hides the history pane as the person asked, and keeps the
    /// choice where the pane sits beside the keys.
    fn show_history(&self, shown: bool) {
        let split_view = &self.imp().split_view;
        if split_view.is_collapsed() {
            split_view.set_show_sidebar(shown);
        } else {
            written(self.settings().set_boolean(keys::SHOW_HISTORY, shown));
            self.place_history();
        }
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

    /// The window's history.
    #[must_use]
    pub fn history(&self) -> History {
        self.imp().history.clone()
    }

    /// The history pane.
    #[must_use]
    pub fn history_view(&self) -> HistoryView {
        self.imp().history_view.get()
    }

    /// The panel of keys shown, where the mode shows one.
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

    /// Gives the window its content's height while the person has not
    /// sized it: the content's natural height at `width`, taken before the
    /// window is first shown, with no size remembered, at its mode's width,
    /// and after every layout of a window still of its content's height, at
    /// the width it was laid out at -- a mode chosen among them. A window
    /// the person sized, or one that opened at its remembered size, keeps
    /// its height, and its keys scroll where they need more (`keys`).
    ///
    /// After every layout, since the parts take the style and the
    /// breakpoints of their width only when they are laid out at it -- the
    /// clamp's size class, which sets the margins, among them: a mode's
    /// height is known then, and the window is laid out at it in the next
    /// frame.
    ///
    /// Upstream's window is never shorter than 616 (`height-request` in
    /// `src/ui/math-window.blp`), which its history tape fills: the tape is
    /// a scrolled list above the display that expands
    /// (`src/ui/history-view.blp`). Here the history is the pane beside the
    /// keys, and nothing would fill a window of upstream's height, which
    /// left a quarter of it empty below the keys.
    fn follow_content(&self, width: i32) {
        if !self.untouched() {
            return;
        }
        let (_, natural, _, _) = self.measure(gtk::Orientation::Vertical, width);
        if self.imp().fitted.get() != Some(natural) {
            self.imp().fitted.set(Some(natural));
            self.set_default_height(natural);
        }
    }

    /// Whether the window is as high as it last took from its content, or,
    /// before it first did, opens at no height of its own: a window the
    /// person has not sized.
    fn untouched(&self) -> bool {
        let height = self.default_height();
        self.imp()
            .fitted
            .get()
            .map_or(height <= 0, |fitted| fitted == height)
    }

    /// Sets the mode without writing it to the settings.
    fn show_mode_unsaved(&self, mode: Mode) {
        let imp = self.imp();
        imp.mode_unsaved.set(true);
        self.set_mode(mode);
        imp.mode_unsaved.set(false);
    }

    /// Follows the mode where no binding can: the display's style, the
    /// panel, the history pane and its insertion, and the saved mode
    /// (upstream's `mode_changed_cb` and `MathButtons.update_buttons`,
    /// whose other parts are bindings).
    //
    // A mirror, not a binding: the programming style is a style class,
    // which no property carries; a mode's panel is made the first time it
    // is shown, so the stack's child is chosen, not bound; the pane's place
    // follows the width and the settings too; an action the class installs
    // is enabled by the widget, not by a property; and a mode the command
    // line chose is not saved (R8.3), which a settings binding cannot tell
    // from the person's choice.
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
        self.place_history();
        self.action_set_enabled("win.insert-answer", mode != Mode::Conversion);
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

    /// Runs one of the own actions of the text entry with the focus, where
    /// one has it; whether one had.
    fn in_text(&self, action: &str) -> bool {
        let Some(text) = GtkWindowExt::focus(self).and_downcast::<gtk::Text>() else {
            return false;
        };
        // Every text entry has the action; disabled, as Copy without a
        // selection is, it does nothing, as the entry's own key would.
        let _ = text.activate_action(action, None);
        true
    }

    /// Copies what has the focus: a text entry's selection, a row of the
    /// history's answer, or the display.
    fn copy(&self) {
        if self.in_text("clipboard.copy") {
            return;
        }
        match self.imp().history_view.focused() {
            Some(item) => self.clipboard().set_text(&item.answer()),
            None => self.equation().copy(&self.clipboard()),
        }
    }

    /// Inserts a history row's answer at the cursor, and gives the display
    /// the focus; the pane, where it overlays the keys, closes.
    fn insert_answer(&self, answer: &str) {
        let imp = self.imp();
        self.equation().insert_selected(answer);
        if imp.split_view.is_collapsed() {
            imp.split_view.set_show_sidebar(false);
        }
        imp.display.grab_focus();
    }

    /// Pastes into the text entry with the focus, or the display, or the
    /// converter in the conversion mode.
    fn paste(&self) {
        if self.in_text("clipboard.paste") {
            return;
        }
        if self.mode() == Mode::Conversion {
            self.converter().paste();
        } else {
            self.equation().paste(&self.clipboard());
        }
    }

    /// Undoes in the text entry with the focus, or the display outside the
    /// conversion mode.
    fn undo(&self) {
        if !self.in_text("text.undo") && self.mode() != Mode::Conversion {
            self.equation().undo();
        }
    }

    /// Redoes in the text entry with the focus, or the display outside the
    /// conversion mode.
    fn redo(&self) {
        if !self.in_text("text.redo") && self.mode() != Mode::Conversion {
            self.equation().redo();
        }
    }

    /// Empties the history, and the saved one.
    fn clear_history(&self) {
        self.history().clear();
        written(self.settings().set_value(
            keys::HISTORY_TAPE,
            &Vec::<(String, String)>::new().to_variant(),
        ));
    }

    /// Shows the preferences over the window, as `app.preferences` does.
    pub fn show_preferences(&self) {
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
        self.history().add(&entry);
        self.fork();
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

    /// Restores the saved history, the last closed window's.
    fn restore_history(&self) {
        let tape = self
            .settings()
            .value(keys::HISTORY_TAPE)
            .get::<Vec<(String, String)>>()
            .unwrap_or_default();
        self.history().restore(tape);
    }

    /// Saves the history and the converter's units, as the window closes.
    pub(crate) fn save(&self) {
        let settings = self.settings();
        written(settings.set_value(keys::HISTORY_TAPE, &self.history().tape().to_variant()));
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
}

/// A mode's name, the mode menu's title.
const fn mode_name(mode: Mode) -> atomos_gettext::Message {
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

/// Says in the journal a window whose size cannot be remembered, its
/// settings' schema an older one without the keys: the window keeps the
/// size its mode gives it.
fn remembered(result: Result<(), window_state::Error>) {
    if let Err(error) = result {
        journal::failed(
            Priority::Warning,
            "the window's size cannot be remembered",
            &error,
        );
    }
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

#[cfg(test)]
mod tests {
    use atomos_desktop_kit::window_state;

    use super::remembered;

    #[test]
    fn a_window_s_size_not_remembered_is_said_and_nothing_else_happens() {
        remembered(Err(window_state::Error {
            schema: crate::settings::SCHEMA.to_owned(),
            key: window_state::WIDTH,
        }));
        remembered(Ok(()));
    }
}

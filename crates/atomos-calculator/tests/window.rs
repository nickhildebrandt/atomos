// SPDX-License-Identifier: GPL-3.0-or-later

//! The Calculator on a headless display: its window in every mode, as a
//! person and a screen reader meet it, the keys and buttons acting on the
//! equation, the converter, the dialogs, the settings, the translations and
//! the command line.
//!
//! The reference pictures and the accessibility trees are under
//! `tests/golden/<topic>/`; `ATOMOS_BLESS=1` writes them anew.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use adw::prelude::*;
use atomos_calculator::application;
use atomos_calculator::equation::Equation;
use atomos_calculator::keys;
use atomos_calculator::names::Names;
use atomos_calculator::settings::{self, AngleUnits, Mode, NumberFormat, keys as setting};
use atomos_calculator::window::Window;
use atomos_calculator_model::history::Calculation;
use atomos_desktop_kit::program;
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::{accessibility, layout, picture, translations};
use atomos_testkit::timeout::Timeout;

#[path = "window/actions.rs"]
mod actions;
#[path = "window/application.rs"]
mod application_run;
#[path = "window/conformance.rs"]
mod conformance;
#[path = "window/converter.rs"]
mod converter;
#[path = "window/display.rs"]
mod display;
#[path = "window/editing.rs"]
mod editing;
#[path = "window/history.rs"]
mod history;
#[path = "window/names.rs"]
mod names;
#[path = "window/small.rs"]
mod small;

fn main() -> ExitCode {
    let mut tests = vec![
        Test::new("every_mode_is_drawn_and_named", every_mode),
        Test::new(
            "the_keyboard_reaches_every_control_of_every_mode",
            keyboard_walk,
        ),
        Test::new("keys_solve_an_equation_into_the_history", solved_by_keys),
        Test::new("typing_solves_and_a_failure_is_said", typed),
        Test::new(
            "a_failure_is_drawn_under_the_expression_it_leaves",
            failure_drawn,
        ),
        Test::new("undo_and_redo_restore_the_display", undo_redo),
        Test::new(
            "the_answer_is_used_and_a_history_row_inserts_it",
            answer_used,
        ),
        Test::new("a_variable_is_stored_listed_and_deleted", variables),
        Test::new("a_function_is_started_from_the_popover", functions),
        Test::new(
            "the_programming_keys_set_base_word_size_and_bits",
            programming,
        ),
        Test::new("the_angle_key_steps_the_unit", angle_units),
        Test::new("the_converter_converts_both_ways", converter),
        Test::new(
            "a_financial_dialog_puts_its_result_in_the_display",
            financial,
        ),
        Test::new("the_character_dialog_inserts_a_code", character_code),
        Test::new("the_preferences_write_the_settings", preferences),
        Test::new(
            "the_preferences_are_drawn_over_the_window",
            preferences_drawn,
        ),
        Test::new("the_shortcuts_dialog_lists_every_key_set", shortcuts),
        Test::new("the_window_speaks_german", german),
        Test::new("the_history_and_mode_are_kept_across_windows", kept),
        Test::new("the_command_line_answers", command_line),
        Test::new(
            "a_command_line_failure_is_translated",
            command_line_translated,
        ),
        Test::new("the_mirrored_enumerations_are_the_schema_s", enumerations),
        Test::ignored(
            "the_compiled_schema_fixture_is_glib_s",
            "an oracle: needs glib-compile-schemas, and the mechanism stage runs it",
            compiled_schema,
        ),
    ];
    tests.extend(part_tests());
    Harness::new(tests)
        .schemas(fixture("settings"))
        .data(concat!(env!("CARGO_MANIFEST_DIR"), "/data"))
        .run()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The tests of the window's parts, in the modules under `tests/window/`.
fn part_tests() -> Vec<Test> {
    let mut tests = Vec::new();
    tests.extend(editing_tests());
    tests.extend(converter_tests());
    tests.extend(display_tests());
    tests.extend(actions_tests());
    tests.extend(application_run_tests());
    tests.extend(names_tests());
    tests.extend(conformance_tests());
    tests.extend(small_tests());
    tests.extend(history_tests());
    tests
}

/// The tests of the history pane (`tests/window/history.rs`).
fn history_tests() -> Vec<Test> {
    vec![
        Test::new(
            "a_solve_adds_its_row_at_the_top_answer_over_equation",
            history::rows_shown,
        ),
        Test::new(
            "a_row_inserts_its_answer_by_click_enter_and_space",
            history::used,
        ),
        Test::new(
            "a_row_s_menu_and_control_c_copy_its_result_or_calculation",
            history::copied,
        ),
        Test::new(
            "the_search_keeps_what_holds_its_query_or_says_no_results",
            history::searched,
        ),
        Test::new(
            "a_new_window_without_a_tape_says_no_history",
            history::empty,
        ),
        Test::new(
            "the_toggle_and_f9_show_and_hide_the_pane_and_keep_the_choice",
            history::toggled,
        ),
        Test::new(
            "below_the_two_column_width_the_pane_overlays_and_closes_after_use",
            history::narrow,
        ),
        Test::new(
            "the_tape_is_restored_newest_first_capped_and_cleared",
            history::restored_and_cleared,
        ),
        Test::new("a_pane_in_no_window_inserts_nothing", history::alone),
        Test::new(
            "the_pane_is_drawn_beside_the_keys_and_over_them_at_the_smallest_size",
            history::pictures,
        ),
        Test::new(
            "the_keyboard_reaches_the_toggle_the_search_and_the_rows",
            history::keyboard_reached,
        ),
        Test::new(
            "the_search_showing_by_itself_leaves_the_focus_in_the_display",
            history::focus_kept,
        ),
        Test::new(
            "escape_clears_a_long_history_s_search_and_hides_a_short_one_s",
            history::escaped,
        ),
        Test::new(
            "the_conversion_mode_hides_the_pane_and_inserts_nothing",
            history::hidden_while_converting,
        ),
        Test::new(
            "the_editing_keys_act_on_the_search_while_it_has_the_focus",
            history::search_edited,
        ),
        Test::new(
            "a_pane_hidden_beside_the_keys_stays_hidden_after_narrowing",
            history::hidden_kept,
        ),
    ]
}

/// The tests of the window at the smallest height (`tests/window/small.rs`).
fn small_tests() -> Vec<Test> {
    vec![
        Test::new(
            "the_expression_and_result_stay_in_sight_at_the_smallest_height",
            small::in_sight,
        ),
        Test::new(
            "the_keys_scroll_at_full_size_and_the_focus_reaches_the_last_row",
            small::keys_reached,
        ),
        Test::new(
            "the_compact_header_keeps_undo_and_the_whole_title",
            small::compact_header,
        ),
        Test::new(
            "a_mode_chosen_in_a_small_window_keeps_its_height",
            small::mode_keeps_the_size,
        ),
        Test::new(
            "a_window_not_sized_by_the_person_is_as_tall_as_its_content",
            small::fitted_to_its_content,
        ),
    ]
}

/// The tests of the interaction patterns, the rulebook's §23
/// (`tests/window/conformance.rs`).
fn conformance_tests() -> Vec<Test> {
    vec![
        Test::new(
            "the_narrowest_window_fits_every_mode",
            conformance::narrowest,
        ),
        Test::new(
            "a_wide_mode_sets_its_keys_in_two_columns_above_the_two_column_width",
            conformance::two_columns,
        ),
        Test::new(
            "the_calculator_keeps_every_interaction_pattern",
            conformance::conforms,
        ),
        Test::new(
            "the_primary_menu_is_new_window_clear_history_and_the_standard_group",
            conformance::primary_menu,
        ),
        Test::new(
            "the_about_dialog_shows_the_calculator_s_icon",
            conformance::about,
        ),
        Test::new(
            "the_preferences_need_a_calculator_s_window",
            conformance::preferences_elsewhere,
        ),
        Test::new(
            "the_result_format_is_a_row_of_the_preferences",
            conformance::result_format,
        ),
        Test::new(
            "the_result_format_speaks_german",
            conformance::result_format_german,
        ),
        Test::new(
            "an_access_key_is_taken_out_of_a_listed_label",
            conformance::access_keys,
        ),
        Test::new(
            "a_closed_window_s_size_is_remembered",
            conformance::size_remembered,
        ),
    ]
}

/// The tests of the display's keys, completion, status line and scrolling (`tests/window/display.rs`).
fn display_tests() -> Vec<Test> {
    vec![
        Test::new(
            "the_display_clears_on_escape_and_control_delete",
            display::display_cleared,
        ),
        Test::new(
            "the_display_solves_on_return_and_on_equals_unless_a_name_is_defined",
            display::display_solved_or_defined,
        ),
        Test::new(
            "the_display_reads_the_keypad_without_num_lock_and_every_radix_key",
            display::display_keypad_and_radix,
        ),
        Test::new(
            "the_display_writes_the_signs_of_the_operator_keys",
            display::display_operator_signs,
        ),
        Test::new(
            "the_display_takes_hexadecimal_letters_only_in_base_sixteen",
            display::display_hexadecimal_letters,
        ),
        Test::new(
            "the_display_inserts_the_sign_of_every_control_key",
            display::display_control_signs,
        ),
        Test::new(
            "the_display_s_alt_keys_write_floor_brackets_and_walk_the_history",
            display::display_alt_keys,
        ),
        Test::new(
            "the_display_raises_and_lowers_digits_by_modifier_and_number_mode",
            display::display_raised_and_lowered,
        ),
        Test::new(
            "the_display_ignores_keys_while_a_solve_runs",
            display::display_ignored_while_solving,
        ),
        Test::new(
            "the_display_scrolls_sideways_with_a_vertical_wheel",
            display::display_scrolled,
        ),
        Test::new(
            "the_display_s_backspace_key_and_paste_edit_the_equation",
            display::display_backspace_and_paste,
        ),
        Test::new(
            "the_display_shows_or_hides_its_backspace_key_with_the_on_screen_keyboard",
            display::display_on_screen_keyboard,
        ),
        Test::new(
            "the_display_s_status_line_says_failures_progress_and_other_bases",
            display::display_status_line,
        ),
        Test::new(
            "the_display_without_an_equation_does_nothing",
            display::display_unattached,
        ),
        Test::new(
            "the_display_outside_a_window_walks_no_history",
            display::display_outside_a_window,
        ),
        Test::new(
            "the_display_offers_the_completions_the_settings_enable",
            display::display_enabled_completions,
        ),
        Test::new(
            "the_display_s_completion_proposes_and_completes_keywords_functions_and_variables",
            display::display_completed,
        ),
        Test::new(
            "the_display_s_completion_list_is_hidden_by_escape_before_the_equation_clears",
            display::display_completion_escaped,
        ),
        Test::new(
            "the_display_s_completion_provider_describes_and_filters_its_proposals",
            display::display_provider_interface,
        ),
        Test::new(
            "the_display_s_completion_provider_shows_its_proposals_and_leaves_strangers_alone",
            display::display_provider_cells_and_strangers,
        ),
    ]
}

/// The tests of the shared keys' actions, the window's own and the panels' (`tests/window/actions.rs`).
fn actions_tests() -> Vec<Test> {
    vec![
        Test::new(
            "the_shared_actions_insert_what_they_name",
            actions::inserted,
        ),
        Test::new("the_number_mode_key_toggles", actions::number_mode),
        Test::new(
            "the_window_keys_set_the_inverse_and_the_base",
            actions::window_keys,
        ),
        Test::new(
            "copy_and_paste_go_through_the_clipboard",
            actions::copy_and_paste,
        ),
        Test::new("the_conversion_mode_has_no_undo", actions::conversion_undo),
        Test::new("the_history_is_cleared_and_walked", actions::history_walked),
        Test::new("the_factorise_key_factorises", actions::factorised),
        Test::new(
            "a_financial_dialog_is_filled_by_its_fields",
            actions::financial_fields,
        ),
        Test::new(
            "the_command_line_s_absences_change_nothing",
            actions::launched_without,
        ),
        Test::new(
            "the_programming_panel_follows_word_and_base",
            actions::programming_more,
        ),
        Test::new(
            "a_narrow_programming_window_folds_its_bits",
            actions::narrow_bits,
        ),
    ]
}

/// The tests of the application run as the program runs it (`tests/window/application.rs`).
fn application_run_tests() -> Vec<Test> {
    vec![
        Test::new(
            "before_the_command_line_nothing_opens",
            application_run::before_the_command_line,
        ),
        Test::new(
            "the_application_runs_with_a_mode_and_an_equation_and_close_all_ends_it",
            application_run::runs,
        ),
        Test::new(
            "refused_translations_leave_the_messages_english",
            application_run::translations,
        ),
        Test::new(
            "a_window_whose_settings_cannot_be_written_works_on",
            application_run::unwritable,
        ),
        Test::new("the_dark_style_is_drawn", application_run::dark),
        Test::new(
            "the_high_contrast_style_is_drawn",
            application_run::high_contrast,
        ),
        Test::new(
            "the_command_line_without_settings_fails",
            application_run::without_settings,
        ),
        Test::new(
            "control_q_over_the_preferences_closes_them_and_the_only_window",
            application_run::quit_over_preferences,
        ),
    ]
}

/// The tests of the person's names and the history's rows (`tests/window/names.rs`).
fn names_tests() -> Vec<Test> {
    vec![
        Test::new(
            "functions_kept_in_name_order_are_read_whole",
            names::functions_resolved,
        ),
        Test::new("the_windows_share_the_names", names::names_shared),
        Test::new(
            "unreadable_names_are_set_aside_and_said",
            names::names_set_aside,
        ),
        Test::new(
            "names_neither_read_nor_set_aside_are_never_written",
            names::names_refused,
        ),
        Test::new(
            "names_set_early_are_written_and_a_failed_write_is_said",
            names::names_unsaved,
        ),
        Test::new(
            "the_variables_popover_checks_stores_and_inserts",
            names::variable_names,
        ),
        Test::new(
            "the_variables_popover_lists_each_kept_value",
            names::variables_drawn,
        ),
        Test::new("the_variables_popover_inserts_a_constant", names::constants),
        Test::new(
            "the_functions_popover_checks_and_starts_a_function",
            names::function_names,
        ),
        Test::new(
            "the_functions_popover_edits_and_deletes",
            names::function_rows,
        ),
        Test::new(
            "the_functions_popover_inserts_a_built_in_function",
            names::built_in,
        ),
        Test::new("a_row_of_no_list_chooses_nothing", names::stray_rows),
        Test::new("a_popover_outside_a_window_closes", names::closed_alone),
        Test::new(
            "the_rows_read_right_to_left_in_such_a_language",
            names::right_to_left,
        ),
        Test::new(
            "an_object_of_another_type_gets_an_empty_row",
            names::rows_of_other_objects,
        ),
    ]
}

/// The tests of the converter and the conversion panel
/// (`tests/window/converter.rs`).
fn converter_tests() -> Vec<Test> {
    vec![
        Test::new(
            "the_converter_follows_categories_and_units_both_ways",
            converter::categories_and_units,
        ),
        Test::new(
            "the_converter_writes_its_units_to_the_settings",
            converter::units_written,
        ),
        Test::new(
            "the_converter_restores_the_units_of_the_settings",
            converter::units_restored,
        ),
        Test::new(
            "the_converter_writes_degrees_minutes_and_seconds",
            converter::degrees_minutes_seconds,
        ),
        Test::new(
            "the_converter_reads_multiples_of_pi",
            converter::multiples_of_pi,
        ),
        Test::new(
            "the_converter_counts_in_the_number_bases",
            converter::number_bases,
        ),
        Test::new(
            "the_converter_handles_the_keys_of_an_entry",
            converter::entry_keys,
        ),
        Test::new(
            "the_converter_lets_the_other_keys_through",
            converter::keys_let_through,
        ),
        Test::new(
            "the_conversion_panel_actions_edit_the_converter",
            converter::panel_actions,
        ),
        Test::new(
            "the_conversion_panel_shows_the_key_the_unit_needs",
            converter::panel_pages,
        ),
        Test::new(
            "the_conversion_panel_shows_the_digits_of_the_base",
            converter::panel_digits,
        ),
        Test::new(
            "the_converter_reads_an_entry_back_as_the_focus_leaves",
            converter::focus_moves,
        ),
        Test::new(
            "the_converter_reads_its_grouped_digits_back",
            converter::grouped_digits,
        ),
        Test::new(
            "the_converter_writes_the_display_s_format_anew",
            converter::display_format,
        ),
        Test::new(
            "the_converter_menus_copy_and_paste_their_own_entry",
            converter::context_menus,
        ),
        Test::new(
            "the_converter_pastes_only_into_an_edited_entry",
            converter::paste_needs_an_entry,
        ),
        Test::new(
            "the_converter_tells_its_listeners_of_each_change",
            converter::listeners,
        ),
        Test::new(
            "the_converter_writes_nothing_before_it_is_attached",
            converter::never_attached,
        ),
    ]
}

/// The tests of the equation behind the display (`tests/window/editing.rs`).
fn editing_tests() -> Vec<Test> {
    vec![
        Test::new(
            "a_selection_is_kept_replaced_and_deleted",
            editing::selections,
        ),
        Test::new("the_settings_write_the_numbers", editing::number_settings),
        Test::new(
            "nothing_is_solved_and_an_answer_repeats",
            editing::nothing_and_repeated,
        ),
        Test::new(
            "a_long_factorisation_says_it_calculates",
            editing::calculating,
        ),
        Test::new(
            "a_built_in_function_is_not_defined_anew",
            editing::built_in_kept,
        ),
        Test::new(
            "the_person_s_functions_complete_with_their_definitions",
            editing::function_completions,
        ),
        Test::new(
            "the_number_mode_leaves_a_selection",
            editing::number_mode_on_a_selection,
        ),
        Test::new("an_equation_alone_keeps_no_names", editing::equation_alone),
    ]
}

/// A fixture directory of this target's.
fn fixture(topic: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(topic)
}

/// A golden of this target's.
fn golden(topic: &str, file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(topic)
        .join(file)
}

/// Panics with an error said whole.
fn said(error: &dyn std::error::Error) -> String {
    atomos_error::said(error)
}

thread_local! {
    /// The Calculator: one per process, as GApplication exports one object
    /// per identifier on the bus.
    static APPLICATION: adw::Application = application::application();
}

/// The Calculator, registered: its startup has run.
fn registered() -> adw::Application {
    let application = APPLICATION.with(Clone::clone);
    application
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    application
}

/// The settings, reset to their defaults.
fn fresh_settings() -> gio::Settings {
    let settings = gio::Settings::new(settings::SCHEMA);
    if let Some(schema) = settings.settings_schema() {
        for key in schema.list_keys() {
            settings.reset(&key);
        }
    }
    settings
}

/// A window of the Calculator in a mode, presented and drawn.
fn window(mode: Mode) -> Window {
    let application = registered();
    let window = Window::new(&application, &fresh_settings(), &Names::detached());
    window.set_mode(mode);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    settled();
    window
}

/// Runs the main context until nothing is pending.
fn settled() {
    let context = glib::MainContext::default();
    while context.iteration(false) {}
}

/// Runs the main context until a solve ends, within an answer's bound.
fn solved(equation: &Equation) {
    let deadline = Instant::now() + Timeout::Answer.duration();
    let context = glib::MainContext::default();
    while equation.in_solve() {
        assert!(
            Instant::now() < deadline,
            "the solve did not end within an answer's bound"
        );
        context.iteration(true);
    }
    settled();
}

/// Activates a key's action in the visible panel.
fn press(window: &Window, action: &str, target: Option<&glib::Variant>) {
    let panel = window
        .visible_panel()
        .unwrap_or_else(|| panic!("no panel in {:?}", window.mode()));
    panel
        .activate_action(action, target)
        .unwrap_or_else(|error| panic!("{action}: {}", said(&error)));
    settled();
}

/// Emits a key press on each key controller of `widget`, in the order they
/// were added, as GTK delivers one; whether one handled it.
fn key_pressed(
    widget: &impl IsA<gtk::Widget>,
    key: gtk::gdk::Key,
    modifiers: gtk::gdk::ModifierType,
) -> bool {
    let controllers = widget.as_ref().observe_controllers();
    let mut handled = false;
    for position in 0..controllers.n_items() {
        let controller = controllers
            .item(position)
            .and_downcast::<gtk::EventControllerKey>();
        if let Some(controller) = controller.filter(|_| !handled) {
            handled = controller.emit_by_name::<bool>("key-pressed", &[&key, &0_u32, &modifiers]);
        }
    }
    settled();
    handled
}

/// Types digits and operators through the keys' actions.
fn keyed(window: &Window, keys: &str) {
    for key in keys.chars() {
        match key {
            '0'..='9' => {
                let digit = i32::try_from(key.to_digit(10).unwrap_or(0)).unwrap_or(0);
                press(window, "cal.insert-digit", Some(&digit.to_variant()));
            }
            '-' => press(window, "cal.subtract", None),
            '=' => press(window, "cal.solve", None),
            other => press(
                window,
                "cal.insert-general",
                Some(&other.to_string().to_variant()),
            ),
        }
    }
    solved(&window.equation());
}

/// Every mode's window: its picture and its tree, and no control unnamed.
fn every_mode() {
    for mode in Mode::ALL {
        let window = window(mode);
        let word = mode.word();
        let drawn = picture::rendered(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
        picture::compare(&drawn, &golden(word, "window.png"))
            .unwrap_or_else(|error| panic!("{word}: {}", said(&error)));
        let tree = accessibility::tree(&window);
        accessibility::compare(&tree, &golden(word, "tree.txt"))
            .unwrap_or_else(|error| panic!("{word}: {}", said(&error)));
        assert_eq!(
            accessibility::unnamed(&window),
            Vec::<String>::new(),
            "{word}"
        );
        window.destroy();
    }
}

/// Whether a widget is a control a person acts on, shown and enabled.
fn is_control(widget: &gtk::Widget) -> bool {
    accessibility::CONTROLS.contains(&widget.accessible_role())
        && widget.is_visible()
        && widget.is_sensitive()
        && widget.is_child_visible()
        && widget.is_focusable()
        && widget.can_focus()
}

/// The controls under a widget, shown and enabled.
fn controls(root: &gtk::Widget, found: &mut Vec<gtk::Widget>) {
    if !root.is_visible() || !root.is_child_visible() {
        return;
    }
    if is_control(root) && root.is_mapped() {
        found.push(root.clone());
    }
    let mut child = root.first_child();
    while let Some(widget) = child {
        controls(&widget, found);
        child = widget.next_sibling();
    }
}

/// Tab from the window around once, in every mode: every control is
/// reached.
fn keyboard_walk() {
    for mode in Mode::ALL {
        let window = window(mode);
        let mut wanted = Vec::new();
        controls(window.upcast_ref(), &mut wanted);
        let mut reached: Vec<gtk::Widget> = Vec::new();
        for _ in 0..2000 {
            if !window.child_focus(gtk::DirectionType::TabForward) {
                GtkWindowExt::set_focus(&window, None::<&gtk::Widget>);
                continue;
            }
            settled();
            let Some(focused) = gtk::prelude::GtkWindowExt::focus(&window) else {
                continue;
            };
            let control = std::iter::successors(Some(focused), gtk::Widget::parent)
                .find(|widget| wanted.contains(widget));
            if let Some(control) = control.filter(|control| !reached.contains(control)) {
                reached.push(control);
            }
            if reached.len() == wanted.len() {
                break;
            }
        }
        let missed: Vec<String> = wanted
            .iter()
            .filter(|widget| !reached.contains(widget))
            .map(|widget| format!("{} {:?}", widget.type_().name(), widget.buildable_id()))
            .collect();
        assert!(
            missed.is_empty(),
            "{}: not reached by Tab: {missed:?}",
            mode.word()
        );
        window.destroy();
    }
}

/// 2 + 3, solved by the keys, shows 5 and adds a row to the history.
fn solved_by_keys() {
    let window = window(Mode::Basic);
    keyed(&window, "2+3=");
    assert_eq!(window.equation().display(), "5");
    let history = window.history();
    assert_eq!(history.len(), 1);
    assert_eq!(history.get(0), Some(Calculation::new("2+3", "5")));
    keyed(&window, "\u{d7}4=");
    assert_eq!(window.equation().display(), "20");
    press(&window, "cal.clear", None);
    assert_eq!(window.equation().display(), "");
    window.destroy();
}

/// Typing in the display solves on Enter; a failure is said under it and
/// the display is marked invalid.
fn typed() {
    let window = window(Mode::Advanced);
    let equation = window.equation();
    equation.insert("12\u{f7}4");
    equation.solve();
    solved(&equation);
    assert_eq!(equation.display(), "3");
    equation.clear();
    equation.insert("1\u{f7}0");
    equation.solve();
    solved(&equation);
    assert_eq!(equation.status(), "Division by zero is undefined");
    assert!(window.display().has_css_class("error"));
    equation.clear();
    assert_eq!(equation.status(), "");
    assert!(!window.display().has_css_class("error"));
    window.destroy();
}

/// A failure, as a person sees it: the expression stays in the display,
/// marked, and the reason is said under it; its picture is the golden
/// `failure/window.png`.
fn failure_drawn() {
    let window = window(Mode::Basic);
    let equation = window.equation();
    equation.insert("1\u{f7}0");
    equation.solve();
    solved(&equation);
    assert_eq!(equation.display(), "1\u{f7}0");
    assert_eq!(equation.status(), "Division by zero is undefined");
    assert!(window.display().has_css_class("error"));
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden("failure", "window.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    window.destroy();
}

/// Undo and redo, by the window's actions.
fn undo_redo() {
    let window = window(Mode::Basic);
    keyed(&window, "12");
    assert!(window.equation().can_undo());
    WidgetExt::activate_action(&window, "win.undo", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    settled();
    assert_eq!(window.equation().display(), "1");
    WidgetExt::activate_action(&window, "win.redo", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    settled();
    assert_eq!(window.equation().display(), "12");
    window.destroy();
}

/// The answer as `ans`, and a history row's answer inserted by activating
/// the row: the older row is the second, newest first.
fn answer_used() {
    let window = window(Mode::Basic);
    keyed(&window, "6\u{d7}7=");
    keyed(&window, "+1=");
    assert_eq!(window.equation().display(), "43");
    window.equation().clear();
    history::activated(&window, 1);
    assert_eq!(window.equation().display(), "42");
    window.destroy();
}

/// A variable stored from the popover is in its list and in a solve.
fn variables() {
    let window = window(Mode::Basic);
    let equation = window.equation();
    keyed(&window, "7");
    equation.store("width");
    settled();
    let listed = equation.variable_names();
    assert!(listed.iter().any(|name| name == "width"), "{listed:?}");
    equation.clear();
    equation.insert("width\u{d7}2");
    equation.solve();
    solved(&equation);
    assert_eq!(equation.display(), "14");
    window.destroy();
}

/// The functions popover starts a function's definition in the display.
fn functions() {
    let window = window(Mode::Advanced);
    let equation = window.equation();
    equation.insert("f(x)=x\u{d7}2");
    equation.solve();
    solved(&equation);
    equation.clear();
    equation.insert("f(4)");
    equation.solve();
    solved(&equation);
    assert_eq!(equation.display(), "8");
    window.destroy();
}

/// Ctrl+H, the word size menu and a bit's key.
fn programming() {
    let window = window(Mode::Programming);
    let equation = window.equation();
    let panel = window.visible_panel().unwrap_or_else(|| panic!("no panel"));
    let key = |digit: u32| {
        let id = format!("calc_{digit}_button");
        descendants(&panel)
            .into_iter()
            .find(|widget| widget.buildable_id().as_deref() == Some(id.as_str()))
            .unwrap_or_else(|| panic!("no key {id}"))
    };
    assert!(key(9).is_sensitive());
    assert!(!key(10).is_sensitive());
    keyed(&window, "10");
    press(&window, "cal.set-base", Some(&"2".to_variant()));
    assert!(key(1).is_sensitive());
    assert!(!key(2).is_sensitive());
    press(&window, "cal.set-base", Some(&"16".to_variant()));
    assert!(key(15).is_sensitive());
    assert_eq!(equation.number_base(), 16);
    assert_eq!(window.programming_base(), 16);
    // The bits are counted from the most significant: 63 is the least.
    press(&window, "cal.toggle-bit", Some(&63_i32.to_variant()));
    assert_eq!(
        equation.number().map(|number| number.to_integer()),
        Some(11)
    );
    press(&window, "cal.set-word-size", Some(&"8".to_variant()));
    assert_eq!(equation.word_size(), 8);
    assert_ne!(equation.base_label(), "");
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden("programming", "bits.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    window.destroy();
}

/// The angle key steps degrees, radians, gradians and back.
fn angle_units() {
    let window = window(Mode::Advanced);
    let equation = window.equation();
    assert_eq!(equation.angle_units(), AngleUnits::Degrees);
    for expected in [
        AngleUnits::Radians,
        AngleUnits::Gradians,
        AngleUnits::Degrees,
    ] {
        press(&window, "cal.set-angle-units", None);
        assert_eq!(equation.angle_units(), expected);
    }
    window.destroy();
}

/// A length converted from metres to centimetres and back.
fn converter() {
    let window = window(Mode::Conversion);
    let converter = window.converter();
    converter.set_category("length");
    settled();
    assert_eq!(converter.category(), "length");
    press(&window, "cal.clear", None);
    press(&window, "cal.insert-digit", Some(&3_i32.to_variant()));
    let (from, to) = converter.texts();
    assert_eq!(from, "3");
    assert_ne!(to, "");
    press(&window, "cal.swap-units", None);
    let (swapped_from, swapped_to) = converter.texts();
    assert_eq!(
        (swapped_from.as_str(), swapped_to.as_str()),
        (to.as_str(), from.as_str())
    );
    window.destroy();
}

/// The present value dialog's result in the display.
fn financial() {
    let window = window(Mode::Financial);
    press(
        &window,
        "cal.launch-finc-dialog",
        Some(&"gpm_dialog".to_variant()),
    );
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let dialog = window
        .visible_dialog()
        .unwrap_or_else(|| panic!("no dialog"));
    let tree = accessibility::tree(&dialog);
    accessibility::compare(&tree, &golden("financial", "gpm-tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(accessibility::unnamed(&dialog), Vec::<String>::new());
    dialog.close();
    settled();
    window.destroy();
}

/// The character dialog's code point.
fn character_code() {
    let window = window(Mode::Programming);
    press(&window, "cal.insert-character", None);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let dialog = window
        .visible_dialog()
        .unwrap_or_else(|| panic!("no dialog"));
    let tree = accessibility::tree(&dialog);
    accessibility::compare(&tree, &golden("character", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(accessibility::unnamed(&dialog), Vec::<String>::new());
    let entry = descendants(dialog.upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<adw::EntryRow>().ok())
        .unwrap_or_else(|| panic!("no character entry"));
    entry.set_text("A");
    let insert = descendants(dialog.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .find(|button| button.label().as_deref() == Some("_Insert"))
        .unwrap_or_else(|| panic!("no insert button"));
    assert!(insert.is_sensitive());
    insert.emit_clicked();
    settled();
    assert_eq!(window.equation().display(), "65");
    assert!(window.visible_dialog().is_none());
    let combo = descendants(dialog.upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<adw::ComboRow>().ok())
        .unwrap_or_else(|| panic!("no kind of code"));
    for (kind, text, code) in [
        (1, "\u{e9}", "50089"),
        (2, "\u{1f600}", "3627933184"),
        (2, "A", "65"),
    ] {
        window.equation().clear();
        press(&window, "cal.insert-character", None);
        combo.set_selected(kind);
        entry.set_text(text);
        insert.emit_clicked();
        settled();
        assert_eq!(window.equation().display(), code, "{text}");
    }
    window.equation().clear();
    press(&window, "cal.insert-character", None);
    entry.set_text("");
    assert!(!insert.is_sensitive());
    insert.emit_clicked();
    settled();
    assert_eq!(window.equation().display(), "", "no character, no code");
    window.destroy();
}

/// A part of a widget's template, by its identifier.
fn part<T: IsA<gtk::Widget>>(root: &impl IsA<gtk::Widget>, identifier: &str) -> T {
    descendants(root.upcast_ref())
        .into_iter()
        .find(|widget| widget.buildable_id().as_deref() == Some(identifier))
        .and_then(|widget| widget.downcast::<T>().ok())
        .unwrap_or_else(|| panic!("no {identifier}"))
}

/// A directory of the test's own under the target directory, removed
/// when it ends (CONTRIBUTING.md section 5d, rule 31).
fn scratch(prefix: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// Runs the main context until a toast of the window says `words`, a
/// start's timeout at most.
fn toasted(window: &Window, words: &str) {
    let overlay = descendants(window.upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<adw::ToastOverlay>().ok())
        .unwrap_or_else(|| panic!("no toast overlay"));
    let deadline = Instant::now() + Timeout::Start.duration();
    let context = glib::MainContext::default();
    while !descendants(overlay.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
        .any(|label| label.label().contains(words))
    {
        assert!(
            Instant::now() < deadline,
            "no toast saying {words:?} within a start's bound"
        );
        context.iteration(true);
    }
}

/// Runs the main context until `done`, an answer's timeout at most.
fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Timeout::Answer.duration();
    let context = glib::MainContext::default();
    while !done() {
        assert!(Instant::now() < deadline, "{what} did not happen in time");
        context.iteration(false);
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    settled();
}

/// Every widget under `root`, depth first.
fn descendants(root: &gtk::Widget) -> Vec<gtk::Widget> {
    let mut found = Vec::new();
    let mut child = root.first_child();
    while let Some(widget) = child {
        child = widget.next_sibling();
        found.extend(descendants(&widget));
        found.push(widget);
    }
    found
}

/// The preferences, shown by `app.preferences`, write the settings at
/// once.
fn preferences() {
    let window = window(Mode::Basic);
    registered().activate_action("preferences", None);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let dialog = window
        .visible_dialog()
        .unwrap_or_else(|| panic!("no dialog"));
    let tree = accessibility::tree(&dialog);
    accessibility::compare(&tree, &golden("preferences", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(accessibility::unnamed(&dialog), Vec::<String>::new());
    let settings = window.settings();
    window.equation().set_angle_units(AngleUnits::Radians);
    assert_eq!(
        settings::enumerated::<AngleUnits>(&settings, setting::ANGLE_UNITS),
        Some(AngleUnits::Radians)
    );
    window
        .equation()
        .set_number_format(NumberFormat::Scientific);
    assert_eq!(
        settings::enumerated::<NumberFormat>(&settings, setting::NUMBER_FORMAT),
        Some(NumberFormat::Scientific)
    );
    let angles = descendants(dialog.upcast_ref())
        .into_iter()
        .find(|widget| widget.buildable_id().as_deref() == Some("row_angle_units"))
        .and_downcast::<adw::ComboRow>()
        .unwrap_or_else(|| panic!("no angle row"));
    for (position, unit) in [
        (2, AngleUnits::Gradians),
        (1, AngleUnits::Degrees),
        (0, AngleUnits::Radians),
    ] {
        angles.set_selected(position);
        assert_eq!(window.equation().angle_units(), unit);
    }
    window.equation().set_angle_units(AngleUnits::Gradians);
    assert_eq!(angles.selected(), 2);
    let sizes = descendants(dialog.upcast_ref())
        .into_iter()
        .find(|widget| widget.buildable_id().as_deref() == Some("row_word_size"))
        .and_downcast::<adw::ComboRow>()
        .unwrap_or_else(|| panic!("no word size row"));
    for (position, size) in [(0, 8), (3, 64), (1, 16)] {
        sizes.set_selected(position);
        assert_eq!(window.equation().word_size(), size);
        assert_eq!(
            settings.int(setting::WORD_SIZE),
            i32::try_from(size).unwrap_or(0)
        );
    }
    window.equation().set_word_size(32);
    assert_eq!(sizes.selected(), 2);
    settings.reset(setting::ANGLE_UNITS);
    settings.reset(setting::NUMBER_FORMAT);
    settings.reset(setting::WORD_SIZE);
    dialog.close();
    settled();
    window.destroy();
}

/// The preferences over a window large enough to show every row, as a
/// person sees them: their picture is the golden `preferences/window.png`.
fn preferences_drawn() {
    let window = window(Mode::Basic);
    assert_eq!(layout::fits(&window, 720, 616), Vec::<String>::new());
    registered().activate_action("preferences", None);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let dialog = window
        .visible_dialog()
        .unwrap_or_else(|| panic!("no dialog"));
    let drawn = picture::rendered(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden("preferences", "window.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    dialog.close();
    settled();
    window.destroy();
}

/// Every accelerator the table sets is in the shortcuts dialog.
fn shortcuts() {
    let application = registered();
    let window = window(Mode::Basic);
    application.activate_action("shortcuts", None);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let dialog = window
        .visible_dialog()
        .unwrap_or_else(|| panic!("no shortcuts dialog"));
    let tree = accessibility::tree(&dialog);
    accessibility::compare(&tree, &golden("shortcuts", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    for row in keys::TABLE {
        if let Some(action) = row.action {
            assert_eq!(
                application
                    .accels_for_action(action)
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>(),
                row.keys
                    .iter()
                    .map(|key| (*key).to_owned())
                    .collect::<Vec<_>>(),
                "{action}"
            );
        }
        let first = row
            .keys
            .first()
            .unwrap_or_else(|| panic!("a row without keys"));
        let (key, modifiers) =
            gtk::accelerator_parse(*first).unwrap_or_else(|| panic!("{first} is no accelerator"));
        let label = gtk::accelerator_get_label(key, modifiers);
        assert!(
            tree.contains(&label.escape_default().to_string()),
            "{first} ({label}) is not in the dialog"
        );
    }
    dialog.close();
    settled();
    window.destroy();
}

/// The window in German: its picture, its translated mode.
fn german() {
    let compiled = translations::compiled(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("po/de.po"),
        atomos_calculator::messages::DOMAIN,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    application::translate_from(compiled.path());
    let window = window(Mode::Advanced);
    let drawn = picture::rendered(&window);
    let tree = accessibility::tree(&window);
    window.destroy();
    application::translate_from(Path::new(program::LOCALE_DIRECTORY));
    let drawn = drawn.unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden("german", "window.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    accessibility::compare(&tree, &golden("german", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// A closed window's history and mode are in the next one.
fn kept() {
    let application = registered();
    let window = window(Mode::Basic);
    window.set_mode(Mode::Programming);
    keyed(&window, "1+1=");
    window.close();
    settled();
    let next = Window::new(&application, &window.settings(), &Names::detached());
    settled();
    assert_eq!(next.mode(), Mode::Programming);
    assert_eq!(next.history().len(), 1);
    next.show_mode(Some(Mode::Financial));
    assert_eq!(next.settings().string(setting::BUTTON_MODE), "programming");
    next.destroy();
}

/// The program, as a person starts it: `--solve` prints the answer, or the
/// failure with exit code 1.
fn command_line() {
    let program = env!("CARGO_BIN_EXE_atomos-calculator");
    let run = |arguments: &[&str]| {
        atomos_testkit::run::Run::new(program)
            .args(arguments)
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .output()
            .unwrap_or_else(|error| panic!("{}", said(&error)))
    };
    let answered = run(&["--solve", "2+3"]);
    assert_eq!(answered.status.code(), Some(0), "{answered:?}");
    assert_eq!(String::from_utf8_lossy(&answered.stdout), "5\n");
    let failed = run(&["--solve", "1\u{f7}0"]);
    assert_eq!(failed.status.code(), Some(1), "{failed:?}");
    assert_eq!(
        String::from_utf8_lossy(&failed.stderr),
        "Division by zero is undefined\n"
    );
    let empty = run(&["--solve", ""]);
    assert_eq!(empty.status.code(), Some(1), "{empty:?}");
    assert_eq!(
        String::from_utf8_lossy(&empty.stderr),
        "Malformed expression\n"
    );
    let failure = atomos_calculator::command_line::answer("", &fresh_settings());
    assert_eq!(
        failure.map_err(|failure| failure.said),
        Err("Malformed expression".to_owned())
    );
    let version = run(&["--version"]);
    assert_eq!(version.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&version.stdout).starts_with("atomos-calculator "));
}

/// `--solve`'s failure in the person's language: the program binds the
/// image's catalogues, which a test cannot place, so the same answer is
/// asked in the process, bound to the German catalogue.
fn command_line_translated() {
    let compiled = translations::compiled(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("po/de.po"),
        atomos_calculator::messages::DOMAIN,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    application::translate_from(compiled.path());
    let failure = atomos_calculator::command_line::answer("1\u{f7}0", &fresh_settings());
    application::translate_from(Path::new(program::LOCALE_DIRECTORY));
    assert_eq!(
        failure.map_err(|failure| failure.said),
        Err("Division durch null ist nicht definiert".to_owned())
    );
}

/// The nicks and values of an enumeration of the schema.
fn schema_enumeration(schema: &str, identifier: &str) -> Vec<(String, i32)> {
    let start = schema
        .find(&format!("<enum id=\"{identifier}\">"))
        .unwrap_or_else(|| panic!("no enum {identifier}"));
    let body = &schema[start
        ..schema[start..]
            .find("</enum>")
            .map_or(schema.len(), |end| start + end)];
    body.split("<value ")
        .skip(1)
        .map(|value| {
            let attribute = |name: &str| {
                let from = value
                    .find(&format!("{name}=\""))
                    .unwrap_or_else(|| panic!("no {name}"))
                    + name.len()
                    + 2;
                value[from..value[from..]
                    .find('"')
                    .map_or(value.len(), |end| from + end)]
                    .to_owned()
            };
            (
                attribute("nick"),
                attribute("value")
                    .parse()
                    .unwrap_or_else(|_| panic!("a value that is no number")),
            )
        })
        .collect()
}

/// The nicks and values of a mirrored enumeration.
fn mirrored<T: glib::prelude::StaticType>() -> Vec<(String, i32)> {
    let class =
        glib::EnumClass::with_type(T::static_type()).unwrap_or_else(|| panic!("no enumeration"));
    class
        .values()
        .iter()
        .map(|value| (value.nick().to_owned(), value.value()))
        .collect()
}

/// Each enumeration the program mirrors has the schema's nicks and values
/// (the rulebook, R8.1).
fn enumerations() {
    let schema = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("data/de.ts13.atomos.Calculator.gschema.xml"),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        mirrored::<NumberFormat>(),
        schema_enumeration(&schema, "de.ts13.atomos.Calculator.NumberFormat")
    );
    assert_eq!(
        mirrored::<Mode>(),
        schema_enumeration(&schema, "de.ts13.atomos.Calculator.ButtonMode")
    );
    assert_eq!(
        mirrored::<AngleUnits>(),
        schema_enumeration(&schema, "de.ts13.atomos.Calculator.AngleUnit")
    );
}

/// The committed compiled schema is what `glib-compile-schemas` makes of
/// the schema.
fn compiled_schema() {
    let directory = scratch("schemas-");
    let status = std::process::Command::new("/usr/bin/glib-compile-schemas")
        .arg("--strict")
        .arg("--targetdir")
        .arg(directory.path())
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("data"))
        .status()
        .unwrap_or_else(|error| {
            panic!(
                "glib-compile-schemas could not be started: {}",
                said(&error)
            )
        });
    assert!(status.success(), "glib-compile-schemas: {status}");
    let compiled = |path: &Path| {
        std::fs::read(path).unwrap_or_else(|error| panic!("{}: {}", path.display(), said(&error)))
    };
    assert!(
        compiled(&directory.path().join("gschemas.compiled"))
            == compiled(&fixture("settings").join("gschemas.compiled")),
        "the committed gschemas.compiled is not the schema's: run tests/fixtures/settings/make-fixtures.sh"
    );
}

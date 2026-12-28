// SPDX-License-Identifier: Apache-2.0

//! The rulebook's checks (§23) on their own display: each says nothing of a
//! window, a table, a directory or a manual that keeps the rule, and says
//! what breaks it of one that does not -- the controls without which a check
//! that never fails would pass every app. The target asks for no system
//! bus of its own, and so also holds what a test is given then: none.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use adw::prelude::*;
use atomos_desktop_kit::label::Label;
use atomos_desktop_kit::location::PathBar;
use atomos_desktop_kit::menu::FILE_ACTION;
use atomos_desktop_kit::motion::{self as kit_motion, DURATION};
use atomos_desktop_kit::operations::{Indicator, Operation, Operations, Placement, Scope};
use atomos_desktop_kit::program::{self, Keyboard, Licence, Origin, Program};
use atomos_desktop_kit::shortcuts::Shortcut;
use atomos_desktop_kit::sidebar::{Sidebar, SidebarMode};
use atomos_desktop_kit::translation;
use atomos_desktop_kit::utility_pane::UtilityPane;
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::{
    activation, conformance, keys, label, layout, location, manual, menu, motion, operations,
    picture, sidebar, utility_pane, wait, warnings,
};
use atomos_desktop_vocabulary::key::Key;
use atomos_desktop_vocabulary::table::Row;
use atomos_gettext::Message;
use atomos_layout::Breakpoint;
use atomos_layout::MINIMUM_SIZE;
use atomos_testkit::timeout::Timeout;

#[path = "conformance/declared.rs"]
mod declared;
#[path = "conformance/pseudolocale.rs"]
mod pseudolocale;

fn main() -> ExitCode {
    let mut tests = menu_tests();
    tests.extend([
        Test::new("a_key_table_that_keeps_the_rules_is_passed", keys_kept),
        Test::new("every_broken_rule_of_a_key_table_is_said", keys_broken),
        Test::new("breakpoints_at_other_widths_are_said", conditions),
        Test::new(
            "a_page_of_the_manual_written_and_listed_passes",
            manual_kept,
        ),
        Test::new(
            "a_page_unwritten_unlisted_or_outside_the_desktop_directory_is_said",
            manual_missing,
        ),
        Test::new("warnings_are_kept_and_taken_once", warnings_taken),
        Test::new("breakpoints_made_in_code_are_said", coded),
        Test::new("long_work_outside_the_indicator_is_said", long_work),
        Test::new(
            "a_sidebar_without_the_menu_or_uncollapsed_is_said",
            sidebars,
        ),
        Test::new("a_split_view_of_the_app_s_own_is_found", split_views),
        Test::new("a_path_bar_beside_a_search_of_its_own_is_said", path_bars),
        Test::new(
            "stacks_the_kit_moves_pass_and_every_other_motion_is_said",
            motions,
        ),
        Test::new("a_stack_made_by_object_new_is_refused", motion_typed),
        Test::new("motions_given_in_templates_are_said", motion_templates),
        Test::new("motions_given_in_code_are_said", motion_coded),
        Test::new(
            "a_template_s_stack_without_the_kit_s_call_is_said",
            motion_declared,
        ),
        Test::new(
            "work_is_read_at_a_percentile_by_the_one_definition",
            motion_percentiles,
        ),
        Test::new(
            "a_crossfade_s_frames_are_recorded_until_it_ends",
            motion_recorded,
        ),
        Test::new(
            "a_recording_without_a_frame_clock_or_an_end_is_none",
            motion_unrecorded,
        ),
        Test::new(
            "properties_told_once_for_each_change_pass_and_are_set_back",
            declared::told,
        ),
        Test::new(
            "properties_untold_or_told_unchanged_are_said_with_what_gtk_warned_of",
            declared::untold,
        ),
        Test::new(
            "a_window_that_draws_no_frame_after_a_change_ends_the_check",
            declared::undrawn,
        ),
        Test::new("an_app_that_keeps_every_rule_is_passed", conforming),
        Test::new("an_app_is_held_to_every_rule_at_once", departing),
        Test::new("the_system_bus_is_none_of_the_machine_s", no_system_bus),
        Test::new(
            "an_app_no_launcher_can_reach_on_the_bus_is_said",
            unreachable,
        ),
        Test::new(
            "an_app_whose_desktop_entry_the_specification_does_not_allow_is_found",
            invalid_entry,
        ),
        Test::new(
            "an_app_shows_a_window_when_activated_and_refuses_files_it_cannot_open",
            answering,
        ),
        Test::new(
            "an_app_that_opens_no_files_and_takes_open_is_said",
            open_taken,
        ),
    ]);
    tests.extend(context_menu_tests());
    tests.extend(label_tests());
    tests.extend(layout_tests());
    tests.extend(pseudolocale::pseudolocale_tests());
    Harness::new(tests)
        .run()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The menu rule's tests.
fn menu_tests() -> Vec<Test> {
    vec![
        Test::new("a_menu_that_keeps_the_rules_is_passed", menu_kept),
        Test::new(
            "a_menu_with_preferences_leads_the_standard_group_with_them",
            menu_with_preferences,
        ),
        Test::new("a_window_without_one_primary_menu_is_said", menu_counted),
        Test::new("a_primary_button_of_another_look_is_said", menu_button),
        Test::new("every_broken_rule_of_a_menu_is_said", menu_broken),
        Test::new("a_menu_too_large_is_said", menu_large),
        Test::new(
            "the_actions_apps_offer_on_the_file_shown_are_a_group_apart",
            menu_with_file_actions,
        ),
        Test::new(
            "a_view_row_is_the_first_group_alone_and_no_counted_item",
            menu_view_row,
        ),
        Test::new(
            "a_tab_overview_s_own_button_shows_the_primary_menu_or_none",
            menu_tab_overview,
        ),
    ]
}

/// The label rule's tests (the desktop's rulebook, R23.6).
fn label_tests() -> Vec<Test> {
    vec![
        Test::new(
            "commands_labelled_without_an_ellipsis_are_passed",
            labels_kept,
        ),
        Test::new(
            "every_label_a_window_holds_and_every_entry_of_its_menus_is_held_to_the_rule",
            labels_held,
        ),
        Test::new(
            "a_common_act_a_window_holds_in_other_words_than_the_catalogue_s_is_found",
            labels_misworded,
        ),
        Test::new(
            "every_command_an_interface_definition_declares_is_held_to_the_rule",
            labels_declared,
        ),
        Test::new(
            "interface_definitions_that_cannot_be_read_are_found",
            labels_unread,
        ),
    ]
}

/// The tests of the narrowest size's checks.
fn layout_tests() -> Vec<Test> {
    vec![
        Test::new("a_window_that_fits_says_nothing", fits),
        Test::new("a_window_too_wide_for_the_smallest_size_is_said", too_wide),
        Test::new("a_window_given_no_time_to_fit_is_said", unpresented),
        Test::new(
            "a_window_too_wide_while_work_shows_is_found",
            too_wide_working,
        ),
        Test::new(
            "work_that_ended_is_waited_out_of_the_indicator_and_running_work_left",
            settled_after_work,
        ),
        Test::new(
            "a_toast_wider_than_the_smallest_window_is_found",
            toast_too_wide,
        ),
        Test::new(
            "each_language_s_window_is_held_at_the_smallest_size",
            every_language,
        ),
        Test::new(
            "a_language_s_window_that_cannot_be_shown_is_found",
            every_language_unread,
        ),
        Test::new(
            "a_languages_check_given_no_view_fails",
            every_language_viewless,
        ),
        Test::new(
            "each_language_s_window_is_held_at_the_smallest_size_in_each_state",
            every_language_in_states,
        ),
        Test::new(
            "a_finding_met_twice_is_reported_once",
            every_language_reported_once,
        ),
        Test::new(
            "a_languages_check_given_no_state_fails",
            every_language_stateless,
        ),
    ]
}

/// A fixture directory of this target's.
fn fixture(topic: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(topic)
}

/// The section of the conforming app's keys.
const GENERAL: Message = Message::new("General");

/// The conforming app's own key table, after the kit's common rows: a key
/// its view handles itself.
static KEYS: [Shortcut; 1] = [Shortcut::focused(
    GENERAL,
    Label::new("Leave the Search"),
    &[Key::named("Escape")],
)];

/// The departing app's own key table: a key the system reserves.
static RESERVED_KEYS: [Shortcut; 1] = [Shortcut::focused(
    GENERAL,
    Label::new("Switch Windows"),
    &[Key::named("Tab").alt()],
)];

/// An app that keeps every rule of §23.
static CONFORMING: Program = Program {
    identifier: atomos_namespace::name!("TestkitConforming"),
    name: "Conforming",
    summary: "Keeps the rules",
    about: Label::new("_About Conforming"),
    domain: "atomos-testkit-conforming",
    stylesheet: "",
    licence: Licence::Apache20,
    origin: Origin {
        project: "Upstream",
        version: "1.0",
        copyright: "Copyright The Upstream Authors",
        authors: &[],
        licence: Licence::Apache20,
    },
    sources: &[],
    manual: "desktop/conforming",
    preferences: None,
    close: program::CLOSE_WINDOW,
    keys: &KEYS,
    keyboard: Keyboard::Application,
    command_line: &LINE,
};

/// The conforming app's command line: the program alone, as its desktop
/// entry starts it.
static LINE: atomos_arguments::Program = atomos_arguments::Program {
    root: &ROOT,
    usage: atomos_arguments::USAGE.status,
    exits: &[
        &atomos_arguments::SUCCESS,
        &atomos_arguments::FAILURE,
        &atomos_arguments::USAGE,
    ],
};

/// The conforming app's program, in its command line's tree.
static ROOT: atomos_arguments::Command = atomos_arguments::Command {
    flags: &[&atomos_arguments::APP_SERVICE],
    exits: &[
        &atomos_arguments::SUCCESS,
        &atomos_arguments::FAILURE,
        &atomos_arguments::USAGE,
    ],
    ..atomos_arguments::Command::named("atomos-testkit-conforming", "keeps the rules")
};

/// The conforming app with a key the system reserves and a page the manual
/// does not have.
static DEPARTING: Program = Program {
    identifier: atomos_namespace::name!("TestkitDeparting"),
    manual: "desktop/departing",
    keys: &RESERVED_KEYS,
    ..CONFORMING
};

/// The conforming app as one whose window shows long work.
static WORKING: Program = Program {
    identifier: atomos_namespace::name!("TestkitWorking"),
    ..CONFORMING
};

/// The app whose work [`settled_after_work`] runs and ends.
static SETTLING: Program = Program {
    identifier: atomos_namespace::name!("TestkitSettling"),
    ..CONFORMING
};

thread_local! {
    /// The application the menus' `app.` actions belong to.
    static APPLICATION: gtk::Application = gtk::Application::new(
        Some("de.ts13.atomos.TestkitTest"),
        gtk::gio::ApplicationFlags::NON_UNIQUE,
    );
}

/// The test application, registered, with a stateful `app.` action.
fn application() -> gtk::Application {
    let application = APPLICATION.with(Clone::clone);
    application
        .register(gtk::gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    if application.lookup_action("dark").is_none() {
        application.add_action(&gtk::gio::SimpleAction::new_stateful(
            "dark",
            None,
            &false.to_variant(),
        ));
    }
    application
}

/// A group of `(label, action)` items.
#[expect(
    clippy::disallowed_methods,
    reason = "the tests build the menus the checks read as GTK lets any app build them (ci/owners.tsv)"
)]
fn group(items: &[(&str, &str)]) -> gtk::gio::Menu {
    let group = gtk::gio::Menu::new();
    for (label, action) in items {
        group.append(Some(label), Some(action));
    }
    group
}

/// The standard group, Preferences first where `preferences`.
fn standard(preferences: bool) -> gtk::gio::Menu {
    let mut items = vec![
        ("_Keyboard Shortcuts", "app.shortcuts"),
        ("_Help", "app.help"),
        ("_About Test", "app.about"),
    ];
    if preferences {
        items.insert(0, ("_Preferences", "app.preferences"));
    }
    group(&items)
}

/// An application window of the test app whose header holds `button`,
/// presented: the menu's check reads the buttons a person sees.
fn window_with(button: &gtk::MenuButton) -> adw::ApplicationWindow {
    let header = adw::HeaderBar::new();
    header.pack_end(button);
    let view = adw::ToolbarView::new();
    view.add_top_bar(&header);
    let window = adw::ApplicationWindow::builder()
        .application(&application())
        .content(&view)
        .build();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    window
}

/// The context menu check's tests.
fn context_menu_tests() -> [Test; 2] {
    [
        Test::new(
            "a_context_menu_its_host_presents_is_passed_drawn_whole",
            context_menu_kept,
        ),
        Test::new(
            "a_context_menu_a_list_holds_is_said_cut_and_an_empty_one_as_empty",
            context_menu_broken,
        ),
    ]
}

/// A context menu's model of three groups.
fn context_model() -> gtk::gio::Menu {
    let menu = gtk::gio::Menu::new();
    menu.append_section(None, &group(&[("_Open", "app.open")]));
    menu.append_section(None, &group(&[("Cu_t", "app.cut"), ("_Copy", "app.copy")]));
    menu.append_section(None, &group(&[("Mo_ve to Trash", "app.trash")]));
    menu
}

/// A window holding a list in a host that presents popovers: the window,
/// the host and the list.
fn list_in_host() -> (adw::ApplicationWindow, adw::Bin, gtk::ListView) {
    let list = gtk::ListView::new(
        Some(gtk::NoSelection::new(Some(gtk::StringList::new(&["row"])))),
        Some(gtk::SignalListItemFactory::new()),
    );
    let host = adw::Bin::builder().child(&list).build();
    let window = adw::ApplicationWindow::builder()
        .application(&application())
        .default_width(480)
        .default_height(400)
        .content(&host)
        .build();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (window, host, list)
}

/// `menu` opened by the kit without a grab, which Weston grants no menu a
/// press did not ask for, shown, and laid out: a menu is mapped before the
/// frame that allocates it, and until then it is 0 pixels high, so its
/// first frame's `after-paint`, which follows that frame's layout, is
/// awaited before the menu is read.
fn opened(menu: &gtk::PopoverMenu) {
    menu.set_autohide(false);
    atomos_desktop_kit::menu::open(menu);
    wait::until("the menu is shown", || menu.is_mapped());
    wait::next_frame(menu).arrived("the menu's first frame, laid out");
}

/// A context menu the kit's host holds, opened as soon as it is made, is
/// passed once drawn: no violation.
///
/// Verifies: R23.18. Technique: the valid class. Oracle: an empty list of
/// violations.
fn context_menu_kept() {
    let (window, host, list) = list_in_host();
    let held = atomos_desktop_kit::menu::context(&host, &list, &context_model(), None);
    opened(&held);
    wait::until("the menu is drawn whole", || {
        menu::context_violations(&held).is_empty()
    });
    assert_eq!(menu::context_violations(&held), Vec::<String>::new());
    held.popdown();
    window.destroy();
}

/// A context menu a list holds is said cut, with its holder, its height
/// against its content's and its margins; a menu of no item is said to
/// draw none.
///
/// Verifies: R23.18. Technique: the invalid classes, each violation once.
/// Oracle: the exact words and pixels, worked out from libadwaita's
/// style sheet.
fn context_menu_broken() {
    let (window, host, list) = list_in_host();
    // As the apps held and opened their menus until 2026-12-26: by the
    // list, which presents them only as they open, opened at once, before
    // GTK adds the separators.
    let cut = gtk::PopoverMenu::from_model(Some(&context_model()));
    cut.set_parent(&list);
    cut.set_autohide(false);
    cut.popup();
    wait::until("the menu is shown", || cut.is_mapped());
    wait::drained();
    // Two separators short: 13 pixels each, a pixel of line and libadwaita's
    // margins of 6 above and below it. The first item begins below the
    // menu's border of 1 and its box's padding of 6; the last, which should
    // end as far above the lower edge, ends 7 - 2 * 13 = -19 above it.
    assert_eq!(
        menu::context_violations(&cut),
        [
            "the menu is held by a GtkListView, which has no layout manager and presents it only as it opens",
            "the menu is 200 pixels high and its content 226",
            "the last item ends -19 pixels above the menu's lower edge and the first begins 7 below its upper one",
        ]
    );
    cut.popdown();
    cut.unparent();
    let empty = atomos_desktop_kit::menu::context(&host, &list, &gtk::gio::Menu::new(), None);
    opened(&empty);
    assert_eq!(menu::context_violations(&empty), ["the menu draws no item"]);
    empty.popdown();
    window.destroy();
}

/// A primary menu button as the rulebook draws it, showing `menu`.
fn primary(menu: &gtk::gio::Menu) -> gtk::MenuButton {
    let button = gtk::MenuButton::builder()
        .icon_name(menu::ICON)
        .tooltip_text(menu::TOOLTIP)
        .primary(true)
        .menu_model(menu)
        .build();
    button.update_property(&[gtk::accessible::Property::Label(menu::TOOLTIP)]);
    button
}

fn menu_kept() {
    let menu = gtk::gio::Menu::new();
    menu.append_section(None, &group(&[("_New Window", "app.new-window")]));
    menu.append_section(None, &standard(false));
    let window = window_with(&primary(&menu));
    assert_eq!(menu::violations(&window), Vec::<String>::new());
    window.destroy();
}

fn menu_with_preferences() {
    let menu = gtk::gio::Menu::new();
    menu.append_section(None, &standard(true));
    let window = window_with(&primary(&menu));
    assert_eq!(menu::violations(&window), Vec::<String>::new());
    window.destroy();
}

#[expect(
    clippy::disallowed_types,
    reason = "a test makes stacks to prove the test kit's checks of them (rulebook R20.8)"
)]
fn menu_counted() {
    let window = window_with(&gtk::MenuButton::new());
    assert_eq!(
        menu::violations(&window),
        ["the window shows 0 primary menu buttons, and shows one"]
    );
    let header = adw::HeaderBar::new();
    header.pack_start(&primary(&gtk::gio::Menu::new()));
    header.pack_end(&primary(&gtk::gio::Menu::new()));
    window.set_content(Some(&header));
    assert_eq!(
        menu::violations(&window),
        ["the window shows 2 primary menu buttons, and shows one"]
    );
    // One in each view's header, one view shown at a time: the one menu
    // in both passes, two menus do not.
    let menu = gtk::gio::Menu::new();
    menu.append_section(None, &standard(false));
    let stack = gtk::Stack::new();
    for name in ["empty", "archive"] {
        let header = adw::HeaderBar::new();
        header.pack_end(&primary(&menu));
        stack.add_named(&header, Some(name));
    }
    window.set_content(Some(&stack));
    assert_eq!(menu::violations(&window), Vec::<String>::new());
    let other = adw::HeaderBar::new();
    other.pack_end(&primary(&gtk::gio::Menu::new()));
    stack.add_named(&other, Some("other"));
    assert_eq!(
        menu::violations(&window),
        ["the window's primary menu buttons hold different menus"]
    );
    window.destroy();
}

fn menu_button() {
    let button = gtk::MenuButton::builder()
        .icon_name("view-more-symbolic")
        .tooltip_text("Open menu")
        .primary(true)
        .build();
    let window = window_with(&button);
    assert_eq!(
        menu::violations(&window),
        [
            "the primary menu's icon is Some(\"view-more-symbolic\"), and is open-menu-symbolic",
            "the primary menu's tooltip is Some(\"Open menu\"), and is \"Main Menu\"",
            "the primary menu's button has no accessible name",
            "the primary menu has no menu",
        ]
    );
    window.destroy();
}

#[expect(
    clippy::disallowed_methods,
    reason = "the tests build the menus the checks read, refused ones among them (ci/owners.tsv)"
)]
fn menu_broken() {
    let menu = gtk::gio::Menu::new();
    menu.append(Some("_Loose"), Some("app.loose"));
    let first = group(&[
        ("Quit", "app.quit"),
        ("_Close", "window.close"),
        ("_Dark", "app.dark"),
        ("_Wide", "win.wide"),
        ("_Elsewhere", "other.thing"),
    ]);
    first.append(Some("_Nothing"), None);
    let radio = gtk::gio::MenuItem::new(Some("_Basic"), None);
    radio.set_action_and_target_value(Some("win.mode"), Some(&"basic".to_variant()));
    first.append_item(&radio);
    first.append_submenu(Some("_Format"), &group(&[("_Opus", "win.opus")]));
    menu.append_section(None, &first);
    menu.append_section(None, &group(&[("_About Test", "app.about")]));
    let window = window_with(&primary(&menu));
    window.add_action(&gtk::gio::SimpleAction::new_stateful(
        "wide",
        None,
        &true.to_variant(),
    ));
    assert_eq!(
        menu::violations(&window),
        [
            "the primary menu's item \"_Loose\" is in no group",
            "\"Quit\" has no access key",
            "\"Quit\" activates app.quit, which keys and the window's controls do",
            "\"_Close\" activates window.close, which keys and the window's controls do",
            "\"_Dark\" is a setting, which belongs in Preferences or beside the content",
            "\"_Wide\" is a setting, which belongs in Preferences or beside the content",
            "\"_Basic\" is a setting, which belongs in Preferences or beside the content",
            "\"_Format\" is a submenu, which a primary menu has none of",
            "the primary menu's last group is [\"app.about\"], and is the standard group [\"app.shortcuts\", \"app.help\", \"app.about\"], Preferences first where the app has any",
        ]
    );
    window.destroy();
}

/// A group of the actions apps offer on the file shown: `shown` of them,
/// and `more` under the submenu.
#[expect(
    clippy::disallowed_methods,
    reason = "the tests build the actions other apps offer, in those apps' own words, as GTK lets any app set them (ci/owners.tsv)"
)]
fn file_actions(shown: &[&str], more: &[&str]) -> gtk::gio::Menu {
    let item = |label: &str| {
        let item = gtk::gio::MenuItem::new(Some(label), None);
        item.set_action_and_target_value(Some(FILE_ACTION), Some(&label.to_variant()));
        item
    };
    let group = gtk::gio::Menu::new();
    for label in shown {
        group.append_item(&item(label));
    }
    if !more.is_empty() {
        let submenu = gtk::gio::Menu::new();
        for label in more {
            submenu.append_item(&item(label));
        }
        group.append_submenu(Some("More Actio_ns"), &submenu);
    }
    group
}

/// Verifies: R23.2, R23.17. Technique: decision table, the actions'
/// group before the standard group, full, with its submenu, or empty, and
/// elsewhere. Oracle: specification (the apps' names with no access key,
/// targeted and under one submenu, a group apart only there).
#[expect(
    clippy::disallowed_methods,
    reason = "the test builds the menus the rule reads, refused ones among them, as GTK lets any app (ci/owners.tsv)"
)]
fn menu_with_file_actions() {
    let menu = gtk::gio::Menu::new();
    menu.append_section(None, &group(&[("_New Window", "app.new-window")]));
    menu.append_section(
        None,
        &file_actions(
            &["Check Spelling", "Format", "Open in Console"],
            &["Rotate"],
        ),
    );
    menu.append_section(None, &standard(false));
    let window = window_with(&primary(&menu));
    assert_eq!(menu::violations(&window), Vec::<String>::new());
    window.destroy();
    let empty = gtk::gio::Menu::new();
    empty.append_section(None, &group(&[("_New Window", "app.new-window")]));
    empty.append_section(None, &file_actions(&[], &[]));
    empty.append_section(None, &standard(false));
    let window = window_with(&primary(&empty));
    assert_eq!(menu::violations(&window), Vec::<String>::new());
    window.destroy();
    // A submenu of another's items is a submenu still.
    let mixed = gtk::gio::Menu::new();
    mixed.append_section(None, &group(&[("_New Window", "app.new-window")]));
    let actions = file_actions(&["Format"], &[]);
    actions.append_submenu(Some("_Other"), &group(&[("_Opus", "win.opus")]));
    mixed.append_section(None, &actions);
    mixed.append_section(None, &standard(false));
    let window = window_with(&primary(&mixed));
    assert_eq!(
        menu::violations(&window),
        [
            "\"Format\" has no access key",
            "\"Format\" is a setting, which belongs in Preferences or beside the content",
            "\"_Other\" is a submenu, which a primary menu has none of",
        ]
    );
    window.destroy();
    let misplaced = gtk::gio::Menu::new();
    misplaced.append_section(None, &file_actions(&["Format"], &[]));
    misplaced.append_section(None, &group(&[("_New Window", "app.new-window")]));
    misplaced.append_section(None, &standard(false));
    let window = window_with(&primary(&misplaced));
    assert_eq!(
        menu::violations(&window),
        [
            "the actions apps offer on the file shown are a group before the standard group",
            "\"Format\" has no access key",
            "\"Format\" is a setting, which belongs in Preferences or beside the content",
        ]
    );
    window.destroy();
}

/// The finding of a command's label `what` that ends in an ellipsis.
fn ellipsis(what: &str, label: &str) -> String {
    format!("{what} {label:?} ends in an ellipsis, which a command's label never does (R23.6)")
}

/// The finding of `text`, `what` says, that writes the act `name` (its
/// command `command`) in other words than the catalogue's.
fn misworded(what: &str, text: &str, name: &str, command: &str) -> String {
    format!("{what} {text:?} is the act {name:?}, which the catalogue writes {command:?} (R23.6)")
}

/// A button, a tooltip and a menu's entry that write a common act in other
/// words than the catalogue's are found where a window holds them; the
/// catalogue's words, the mnemonic placed otherwise, are kept.
#[expect(
    clippy::disallowed_methods,
    reason = "the tests build the labels the rule reads as GTK lets any app set them (ci/owners.tsv)"
)]
fn labels_misworded() {
    let content = gtk::Box::new(gtk::Orientation::Vertical, 0);
    let kept = gtk::Button::with_mnemonic("Save _As");
    kept.set_tooltip_text(Some("Save As"));
    content.append(&kept);
    let refused = gtk::Button::with_mnemonic("Select _all");
    refused.set_tooltip_text(Some("save as"));
    content.append(&refused);
    content.append(
        &gtk::MenuButton::builder()
            .label("_More")
            .menu_model(&group(&[
                ("Move To _Trash", "win.trash"),
                ("Mo_ve to Trash", "win.trash"),
            ]))
            .build(),
    );
    let window = showing(&content, 360);
    let found = label::violations(&window);
    window.destroy();
    assert_eq!(
        found,
        [
            misworded("GtkButton", "Select _all", "Select All", "Select _All"),
            misworded("GtkButton's tooltip", "save as", "Save As", "Save _As"),
            misworded(
                "the menu of GtkPopoverMenu: the entry",
                "Move To _Trash",
                "Move to Trash",
                "Move to _Trash"
            ),
        ]
    );
}

#[expect(
    clippy::disallowed_methods,
    reason = "the tests build the labels the rule reads as GTK lets any app set them (ci/owners.tsv)"
)]
fn labels_kept() {
    let content = gtk::Box::new(gtk::Orientation::Vertical, 0);
    content.append(&gtk::Button::with_mnemonic("_Open"));
    // A status may end in an ellipsis, and a section's heading: neither is
    // a command.
    content.append(&gtk::Label::new(Some("Loading\u{2026}")));
    let menu = gtk::gio::Menu::new();
    menu.append_section(
        Some("Sort By\u{2026}"),
        &group(&[("_Export Laps", "win.export")]),
    );
    content.append(
        &gtk::MenuButton::builder()
            .label("_More")
            .menu_model(&menu)
            .build(),
    );
    content.append(
        &gtk::Button::builder()
            .child(&adw::ButtonContent::builder().label("_Add").build())
            .build(),
    );
    let window = showing(&content, 360);
    assert_eq!(label::violations(&window), Vec::<String>::new());
    assert_eq!(
        label::declared(&fixture("labels/kept")),
        Vec::<String>::new()
    );
    window.destroy();
}

#[expect(
    clippy::disallowed_methods,
    reason = "the tests build the labels the rule refuses, as GTK lets any app set them (ci/owners.tsv)"
)]
fn labels_held() {
    let content = gtk::Box::new(gtk::Orientation::Vertical, 0);
    content.append(&gtk::Button::with_mnemonic("_Open\u{2026}"));
    content.append(&gtk::ToggleButton::with_label("Save..."));
    content.append(&gtk::CheckButton::with_label("Show\u{2026}"));
    // A split button and a banner are buttons inside.
    content.append(
        &adw::SplitButton::builder()
            .label("_Scan\u{2026}")
            .menu_model(&group(&[("_Rescan\u{2026}", "win.rescan")]))
            .build(),
    );
    let more = gtk::gio::Menu::new();
    more.append_section(
        Some("Sort\u{2026}"),
        &group(&[("_Edit\u{2026}", "win.edit")]),
    );
    more.append_submenu(
        Some("_Deeper\u{2026}"),
        &group(&[("_Deepest\u{2026}", "win.deepest")]),
    );
    content.append(
        &gtk::MenuButton::builder()
            .label("_More\u{2026}")
            .menu_model(&more)
            .build(),
    );
    content.append(
        &gtk::Button::builder()
            .child(&adw::ButtonContent::builder().label("_Add\u{2026}").build())
            .build(),
    );
    let rows = gtk::ListBox::new();
    rows.append(&adw::ButtonRow::builder().title("_Add Row\u{2026}").build());
    content.append(&rows);
    content.append(
        &adw::Banner::builder()
            .button_label("_Empty\u{2026}")
            .build(),
    );
    let file = gtk::gio::Menu::new();
    file.append_submenu(Some("_File"), &group(&[("_Close\u{2026}", "win.close")]));
    content.append(&gtk::PopoverMenuBar::from_model(Some(&file)));
    let text = gtk::Text::new();
    text.set_extra_menu(Some(&group(&[("_Insert\u{2026}", "win.insert")])));
    content.append(&text);
    let view = gtk::TextView::new();
    view.set_extra_menu(Some(&group(&[("_Paste Special\u{2026}", "win.paste")])));
    content.append(&view);
    let link = gtk::Label::new(Some("atomos"));
    link.set_extra_menu(Some(&group(&[("_Copy Link\u{2026}", "win.copy")])));
    content.append(&link);
    let window = showing(&content, 360);
    let application = window
        .application()
        .unwrap_or_else(|| panic!("the window is the test app's"));
    application.set_menubar(Some(&group(&[("_Quit\u{2026}", "app.quit")])));
    let found = label::violations(&window);
    application.set_menubar(None::<&gtk::gio::MenuModel>);
    window.destroy();
    assert_eq!(
        found,
        [
            ellipsis("GtkButton", "_Open\u{2026}"),
            ellipsis("GtkToggleButton", "Save..."),
            ellipsis("GtkCheckButton", "Show\u{2026}"),
            ellipsis("GtkButton", "_Scan\u{2026}"),
            ellipsis("GtkMenuButton", "_More\u{2026}"),
            ellipsis("AdwButtonContent", "_Add\u{2026}"),
            ellipsis("AdwButtonRow", "_Add Row\u{2026}"),
            ellipsis("GtkButton button", "_Empty\u{2026}"),
            ellipsis("the menu of GtkPopoverMenu: the entry", "_Rescan\u{2026}"),
            ellipsis("the menu of GtkPopoverMenu: the entry", "_Edit\u{2026}"),
            ellipsis("the menu of GtkPopoverMenu: the entry", "_Deeper\u{2026}"),
            ellipsis("the menu of GtkPopoverMenu: the entry", "_Deepest\u{2026}"),
            ellipsis("the menu of GtkPopoverMenu: the entry", "_Close\u{2026}"),
            ellipsis("the menu of GtkText: the entry", "_Insert\u{2026}"),
            ellipsis(
                "the menu of GtkTextView: the entry",
                "_Paste Special\u{2026}"
            ),
            ellipsis("the menu of GtkLabel: the entry", "_Copy Link\u{2026}"),
            ellipsis("the application's menu bar: the entry", "_Quit\u{2026}"),
        ]
    );
}

fn labels_declared() {
    assert_eq!(
        label::declared(&fixture("labels/refused")),
        [
            ellipsis("a.ui: the menu's entry", "_Edit\u{2026}"),
            ellipsis("a.ui: the menu's entry", "_More..."),
            ellipsis("a.ui: the menu's entry", "_Export Laps\u{22ef}"),
            ellipsis("a.ui: GtkButton's label", "_Save As\u{2026}"),
            ellipsis(
                "a.ui: the dialog's response \"empty\"",
                "_Empty Trash\u{2026}"
            ),
            ellipsis("b.ui: GtkCheckButton's label", "Show _Hidden Files\u{2026}"),
            ellipsis("b.ui: AdwButtonRow's title", "_Add Alarm\u{2026}"),
            ellipsis("b.ui: AdwBanner's button-label", "_Empty\u{2026}"),
            misworded("b.ui: GtkButton's label", "Save as", "Save As", "Save _As"),
            misworded(
                "b.ui: GtkButton's tooltip",
                "Select all",
                "Select All",
                "Select _All"
            ),
            misworded(
                "b.ui: the accessible name",
                "move to trash",
                "Move to Trash",
                "Move to _Trash"
            ),
            ellipsis("b.ui: AtomosKitEmptyState's label", "_Add Alarm\u{2026}"),
        ]
    );
}

fn labels_unread() {
    let absent = fixture("labels/absent");
    assert_eq!(
        label::declared(&absent),
        [format!(
            "{} could not be read: No such file or directory (os error 2)",
            absent.display()
        )]
    );
    let directory = sources_written("labels-unread-", &[("broken.ui", b"<interface><menu>")]);
    let broken = directory.path().join("src/broken.ui");
    let found = label::declared(&directory.path().join("src"));
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(
        found[0],
        format!(
            "{}, a source the template is made of: line 1, column 18: the document has no \
             root element, or leaves one open",
            broken.display()
        )
    );
}

fn menu_large() {
    let menu = gtk::gio::Menu::new();
    for index in 0..5 {
        let action = format!("app.item-{index}");
        menu.append_section(None, &group(&[("_Item", &action), ("_Other", &action)]));
    }
    menu.append_section(None, &standard(false));
    let window = window_with(&primary(&menu));
    assert_eq!(
        menu::violations(&window),
        [
            "the primary menu has 6 groups, and at most 5",
            "the primary menu has 13 items, and between 3 and 12",
        ]
    );
    let empty = gtk::gio::Menu::new();
    window.set_content(Some(&primary(&empty)));
    assert_eq!(
        menu::violations(&window),
        [
            "the primary menu has 0 items, and between 3 and 12",
            "the primary menu's last group is [], and is the standard group [\"app.shortcuts\", \"app.help\", \"app.about\"], Preferences first where the app has any",
        ]
    );
    window.destroy();
}

/// A row of controls drawn in a menu, named `name` (`custom`).
#[expect(
    clippy::disallowed_methods,
    reason = "the tests build the menus the checks read as GTK lets any app build them (ci/owners.tsv)"
)]
fn row(name: &str) -> gtk::gio::Menu {
    let group = gtk::gio::Menu::new();
    let item = gtk::gio::MenuItem::new(None, None);
    item.set_attribute_value("custom", Some(&name.to_variant()));
    group.append_item(&item);
    group
}

#[expect(
    clippy::disallowed_methods,
    reason = "the tests build the menus the checks read as GTK lets any app build them (ci/owners.tsv)"
)]
fn menu_view_row() {
    // The zoom row, then twelve items: the row is no item of the count,
    // and has no label to hold an access key.
    let menu = gtk::gio::Menu::new();
    menu.append_section(None, &row("zoom"));
    menu.append_section(
        None,
        &group(&[
            ("_New Window", "app.new-window"),
            ("New _Tab", "win.new-tab"),
        ]),
    );
    let actions: Vec<String> = (0..6).map(|index| format!("win.item-{index}")).collect();
    let items: Vec<(&str, &str)> = actions
        .iter()
        .map(|action| ("_Item", action.as_str()))
        .collect();
    menu.append_section(None, &group(&items));
    menu.append_section(None, &standard(false));
    let window = window_with(&primary(&menu));
    assert_eq!(menu::violations(&window), Vec::<String>::new());
    // A row anywhere else, or beside an item, is said; neither is counted.
    let elsewhere = gtk::gio::Menu::new();
    let beside = row("theme");
    beside.append(Some("_New Window"), Some("app.new-window"));
    elsewhere.append_section(None, &beside);
    elsewhere.append_section(None, &row("zoom"));
    elsewhere.append_section(None, &standard(false));
    window.set_content(Some(&primary(&elsewhere)));
    assert_eq!(
        menu::violations(&window),
        [
            "the row \"theme\" is drawn in the menu, which only the first group's one item, the view row, is",
            "the row \"zoom\" is drawn in the menu, which only the first group's one item, the view row, is",
        ]
    );
    window.destroy();
}

fn menu_tab_overview() {
    let menu = gtk::gio::Menu::new();
    menu.append_section(None, &group(&[("_New Window", "app.new-window")]));
    menu.append_section(None, &standard(false));
    let header = adw::HeaderBar::new();
    header.pack_end(&primary(&menu));
    let content = adw::ToolbarView::new();
    content.add_top_bar(&header);
    let tabs = adw::TabView::new();
    content.set_content(Some(&tabs));
    let overview = adw::TabOverview::builder()
        .view(&tabs)
        .child(&content)
        .build();
    let window = adw::ApplicationWindow::builder()
        .application(&application())
        .content(&overview)
        .build();
    // The overview's own button, without a menu or with the window's, is
    // the overview's: the window still has one primary menu.
    assert_eq!(menu::violations(&window), Vec::<String>::new());
    overview.set_secondary_menu(Some(&menu));
    assert_eq!(menu::violations(&window), Vec::<String>::new());
    overview.set_secondary_menu(Some(&gtk::gio::Menu::new()));
    assert_eq!(
        menu::violations(&window),
        ["the tab overview shows a menu other than the primary menu"]
    );
    window.destroy();
}

fn keys_kept() {
    let application = application();
    application.set_accels_for_action("app.quit", &["<Control>q"]);
    application.set_accels_for_action("app.help", &["F1"]);
    application.set_accels_for_action("win.undo", &["<Control>z", "Undo"]);
    let table = [
        key_row(Some("app.quit"), const { &[Key::named("q").control()] }),
        key_row(Some("app.help"), const { &[Key::named("F1")] }),
        key_row(
            Some("win.undo"),
            const { &[Key::named("z").control(), Key::named("Undo")] },
        ),
        key_row(None, const { &[Key::named("Escape")] }),
    ];
    assert_eq!(keys::held(&application, &table), Vec::<String>::new());
    // The conforming app's whole table keeps every rule, the vocabulary's
    // among them.
    let conforming = program::application(&CONFORMING, gtk::gio::ApplicationFlags::NON_UNIQUE);
    assert_eq!(
        keys::violations(&conforming, &CONFORMING),
        Vec::<String>::new()
    );
}

fn keys_broken() {
    let application = application();
    application.set_accels_for_action("app.quit", &["<Control>q"]);
    application.set_accels_for_action("app.help", &[]);
    let table = [
        key_row(Some("app.quit"), const { &[Key::named("q").control()] }),
        key_row(
            Some("win.redo"),
            const { &[Key::named("z").control().shift()] },
        ),
        key_row(None, const { &[Key::named("Bogus")] }),
    ];
    assert_eq!(
        keys::held(&application, &table),
        [
            "win.redo has the keys [], and the table says [\"<Shift><Control>z\"]",
            "a key without an action: \"Bogus\" is no key",
        ]
    );
    // The departing app's reserved key is found by the vocabulary's check,
    // which the key check runs beside GTK's.
    let departing = program::application(&DEPARTING, gtk::gio::ApplicationFlags::NON_UNIQUE);
    assert_eq!(
        keys::violations(&departing, &DEPARTING),
        ["a key without an action: <Alt>Tab is a key the system reserves"]
    );
}

/// A row of a key table as the check reads it, titled as no act is.
fn key_row(action: Option<&'static str>, keys: &'static [Key]) -> Row<'static> {
    Row {
        action,
        title: Message::new("A Row"),
        keys,
    }
}

fn conditions() {
    assert_eq!(
        layout::conditions(&fixture("ui"), &[Breakpoint::Compact, Breakpoint::Narrow]),
        [
            "departing.ui: the breakpoint \"max-width: 699px\" is none of [\"max-width: 400sp\", \"max-width: 600sp\"]",
            "directory.ui could not be read: Is a directory (os error 21)",
        ]
    );
    let absent = fixture("absent");
    assert_eq!(
        layout::conditions(&absent, &[]),
        [format!(
            "{} could not be read: No such file or directory (os error 2)",
            absent.display()
        )]
    );
}

fn fits() {
    let window = adw::ApplicationWindow::builder()
        .application(&application())
        .content(&adw::StatusPage::builder().title("Fits").build())
        .build();
    assert_eq!(
        layout::fits(&window, MINIMUM_SIZE.width, MINIMUM_SIZE.height),
        Vec::<String>::new()
    );
    assert_eq!(
        (window.width(), window.height()),
        (MINIMUM_SIZE.width, MINIMUM_SIZE.height)
    );
    window.destroy();
}

fn too_wide() {
    // Without a breakpoint, GTK makes the window as wide as its content.
    let window = gtk::Window::builder()
        .child(&gtk::Box::builder().width_request(420).build())
        .build();
    let found = layout::fits(&window, MINIMUM_SIZE.width, MINIMUM_SIZE.height);
    assert!(
        found
            .first()
            .is_some_and(|first| first.starts_with("the window is drawn 420 by ")),
        "{found:?}"
    );
    window.destroy();
    // With one, libadwaita holds the window to its size request and warns
    // of the content that exceeds it -- the warning a window test fails on.
    let window = adw::ApplicationWindow::builder()
        .application(&application())
        .width_request(360)
        .height_request(294)
        .content(&gtk::Box::builder().width_request(420).build())
        .build();
    window.add_breakpoint(adw::Breakpoint::new(
        adw::BreakpointCondition::parse("max-width: 600sp")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
    ));
    let found = layout::fits(&window, MINIMUM_SIZE.width, MINIMUM_SIZE.height);
    assert!(
        found.iter().any(|warning| {
            warning.starts_with("Adwaita-WARNING: ") && warning.contains("exceeds")
        }),
        "{found:?}"
    );
    window.destroy();
}

fn unpresented() {
    let window = gtk::Window::new();
    let found = layout::fits_within(
        &window,
        MINIMUM_SIZE.width,
        MINIMUM_SIZE.height,
        Duration::ZERO,
    );
    assert!(
        found
            .first()
            .is_some_and(|first| first.starts_with("the window was not presented: ")),
        "{found:?}"
    );
    window.destroy();
}

/// Verifies: R23.5, R23.7. Technique: partition. Oracle: specification.
/// A window that fits the smallest size without long work and is too wide
/// while its indicator shows work: said only by the check that shows
/// work, which leaves the indicator without it, and by the conformance
/// that makes that check; a narrower one passes both, and an indicator of
/// no application's work is said.
fn too_wide_working() {
    let content = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    let fixed = gtk::Box::builder().width_request(330).build();
    content.append(&fixed);
    content.append(&Indicator::new(Placement::Header));
    let application = registered(&WORKING);
    let window = windowed(&application, content.upcast_ref());
    let operations = atomos_desktop_kit::operations::Operations::of(&application)
        .unwrap_or_else(|| panic!("the kit's app has no operations"));
    assert_eq!(layout::fits(&window, 360, 294), Vec::<String>::new());
    let found = operations::fits_while_working(&window, 360, 294);
    assert!(
        matches!(found.as_slice(), [only] if only.starts_with("the window is drawn ")
            && only.ends_with(", larger than 360 by 294: its content asks for more")),
        "{found:?}"
    );
    assert!(!operations.active(), "the check's work is let go");
    // The conformance's own window, made as the first is.
    let made = || {
        let content = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        content.append(&gtk::Box::builder().width_request(330).build());
        content.append(&Indicator::new(Placement::Header));
        windowed(&application, content.upcast_ref())
    };
    let (its, said) = conformance::violations(&WORKING, &application, &made, &app_crate());
    its.destroy();
    let drawn: Vec<String> = said
        .into_iter()
        .filter(|found| found.starts_with("the window is drawn "))
        .collect();
    assert_eq!(drawn, found, "the conformance's narrow checks");
    fixed.set_width_request(300);
    assert_eq!(
        operations::fits_while_working(&window, 360, 294),
        Vec::<String>::new()
    );
    assert_eq!((window.width(), window.height()), (360, 294));
    window.destroy();
    let alone = showing(&Indicator::new(Placement::Header), 400);
    assert_eq!(
        operations::fits_while_working(&alone, 360, 294),
        ["the operations indicator shows the work of no application"]
    );
    alone.destroy();
}

/// Verifies: R23.5. Technique: state transition. Oracle: specification.
/// Work that ended is waited out of the operations indicator, which shows
/// it its `LINGER` after its end, so that a picture is not of it; work
/// that still runs is left shown, for a test that draws it; a window whose
/// indicator shows no application's work is returned at once.
fn settled_after_work() {
    let content = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    content.append(&Indicator::new(Placement::Header));
    let application = registered(&SETTLING);
    let window = windowed(&application, content.upcast_ref());
    let operations =
        Operations::of(&application).unwrap_or_else(|| panic!("the kit's app has no operations"));
    let ended = operations.start("Work that ends", Scope::View);
    let running = operations.start("Work that runs on", Scope::View);
    let shown = || {
        operations
            .model()
            .iter::<Operation>()
            .flatten()
            .map(|operation| (operation == ended, operation == running))
            .collect::<Vec<_>>()
    };
    wait::until("the indicator shows both works", || shown().len() == 2);
    ended.finish();
    operations::settled(&window);
    assert_eq!(shown(), [(false, true)], "the running work alone is left");
    running.finish();
    operations::settled(&window);
    assert_eq!(shown(), [], "no work is left");
    window.destroy();
    let alone = showing(&Indicator::new(Placement::Header), 400);
    operations::settled(&alone);
    alone.destroy();
}

/// Verifies: R13.2, R23.7. Technique: boundary. Oracle: specification.
/// A toast wider than the smallest window is said: one whose title is a
/// label that cannot shrink, 400 letters no line break can part. The same
/// words as a toast's own title, which libadwaita shortens, fit.
fn toast_too_wide() {
    let words = "W".repeat(400);
    let overlay = adw::ToastOverlay::new();
    overlay.set_child(Some(&adw::StatusPage::builder().title("Fits").build()));
    let window = showing(&overlay, 360);
    let title = gtk::Label::new(Some(&words));
    overlay.add_toast(adw::Toast::builder().custom_title(&title).build());
    let found = layout::fits(&window, 360, 294);
    assert!(title.is_mapped(), "the toast's title is shown");
    assert!(
        found
            .first()
            .is_some_and(|first| first.starts_with("the window is drawn ")),
        "{found:?}"
    );
    window.destroy();
    let overlay = adw::ToastOverlay::new();
    overlay.set_child(Some(&adw::StatusPage::builder().title("Fits").build()));
    let window = showing(&overlay, 360);
    overlay.add_toast(adw::Toast::new(&words));
    assert_eq!(layout::fits(&window, 360, 294), Vec::<String>::new());
    window.destroy();
}

/// The program whose messages the languages' check translates.
static TRANSLATED: Program = Program {
    identifier: atomos_namespace::name!("TestkitTranslated"),
    domain: "atomos-testkit-translated",
    ..CONFORMING
};

/// The program of no domain, whose binding the C library refuses.
static UNBOUND: Program = Program {
    identifier: atomos_namespace::name!("TestkitUnbound"),
    domain: "",
    ..CONFORMING
};

/// The message the languages' check translates.
const FITS: &str = "Fits";

/// A crate's directory of a test's making: its `po/LINGUAS` holding
/// `listed` where it is given, and a catalogue for each of `catalogues`,
/// a language and its words for [`FITS`].
fn languages_written(listed: Option<&str>, catalogues: &[(&str, &str)]) -> tempfile::TempDir {
    let directory = tempfile::Builder::new()
        .prefix("languages-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let po = directory.path().join("po");
    std::fs::create_dir(&po).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    if let Some(listed) = listed {
        std::fs::write(po.join("LINGUAS"), listed)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    for (language, words) in catalogues {
        std::fs::write(
            po.join(format!("{language}.po")),
            format!(
                "msgid \"\"\nmsgstr \"Content-Type: text/plain; charset=UTF-8\\n\"\n\n\
                 msgid \"{FITS}\"\nmsgstr \"{words}\"\n"
            ),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    directory
}

/// Verifies: R23.7. Technique: partition. Oracle: specification.
/// The window of each view in each language the app ships, in its list's
/// order, is held at the smallest size: the one whose words make it too
/// wide is said once with its language and its view, each view apart, and
/// without the addresses GTK names objects by; the one that fits is not
/// said; a view named twice, its two windows breaking the size alike, is
/// said once; each window is destroyed before the next is made; and the
/// domain speaks the image's catalogues again after.
fn every_language() {
    let wide = "W".repeat(60);
    let directory = languages_written(
        Some("# The languages that ship.\nde\n\nfr\n"),
        &[("de", &wide), ("fr", "Passt")],
    );
    let shown = std::cell::RefCell::new(Vec::new());
    let made: std::cell::RefCell<Vec<adw::ApplicationWindow>> = std::cell::RefCell::new(Vec::new());
    // Held to its smallest size by a breakpoint, as an app's window is:
    // libadwaita warns of the content that exceeds it, naming the objects
    // by their addresses, each time it lays the window out.
    let label = || {
        let open = application().windows();
        assert!(
            made.borrow()
                .iter()
                .all(|before| !open.contains(before.upcast_ref())),
            "a window made before is destroyed"
        );
        let words = translation::text(TRANSLATED.domain, FITS);
        shown.borrow_mut().push(words.clone());
        let window = adw::ApplicationWindow::builder()
            .application(&application())
            .width_request(360)
            .height_request(294)
            .content(&gtk::Label::new(Some(&words)))
            .build();
        window.add_breakpoint(adw::Breakpoint::new(
            adw::BreakpointCondition::parse("max-width: 600sp")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        ));
        made.borrow_mut().push(window.clone());
        window
    };
    let found = conformance::every_language(
        &TRANSLATED,
        directory.path(),
        Path::new(env!("CARGO_TARGET_TMPDIR")),
        &[("the label", &label), ("the label again", &label)],
    );
    assert_eq!(
        *shown.borrow(),
        [wide.clone(), wide, "Passt".to_owned(), "Passt".to_owned()]
    );
    let said = |view: &str, line: &str| {
        line.starts_with(&format!(
            "de, {view}: Adwaita-WARNING: GtkLabel exceeds AdwApplicationWindow width: requested "
        )) && line.ends_with(" px, 360 px available")
    };
    assert!(
        matches!(found.as_slice(), [first, second]
            if said("the label", first) && said("the label again", second)),
        "{found:?}"
    );
    let once = conformance::every_language(
        &TRANSLATED,
        directory.path(),
        Path::new(env!("CARGO_TARGET_TMPDIR")),
        &[("the label", &label), ("the label", &label)],
    );
    assert!(
        matches!(once.as_slice(), [only] if said("the label", only)),
        "{once:?}"
    );
    let open = application().windows();
    assert!(
        made.borrow()
            .iter()
            .all(|window| !open.contains(window.upcast_ref())),
        "the last window is destroyed too"
    );
    assert_eq!(translation::text(TRANSLATED.domain, FITS), FITS);
}

/// Verifies: R23.7. Technique: boundary. Oracle: specification.
/// No view given holds no window: it is said, not passed.
fn every_language_viewless() {
    let directory = languages_written(Some("fr\n"), &[("fr", "Passt")]);
    let views: [conformance::View<'_, adw::ApplicationWindow>; 0] = [];
    assert_eq!(
        conformance::every_language(
            &TRANSLATED,
            directory.path(),
            Path::new(env!("CARGO_TARGET_TMPDIR")),
            &views,
        ),
        ["no view was given: name the app's main views"]
    );
}

/// Verifies: R23.7. Technique: partition. Oracle: specification.
/// One window in each language the app ships, in its list's order, made
/// once and held at the smallest size in each state in turn, each state
/// shown as the one before left the window: the state whose words make it
/// too wide is said once with its language and its state, without the
/// addresses GTK names objects by; the state that fits is not said; each
/// language's window is destroyed before the next is made; and the domain
/// speaks the image's catalogues again after.
fn every_language_in_states() {
    let wide = "W".repeat(60);
    let directory = languages_written(Some("de\nfr\n"), &[("de", &wide), ("fr", "Passt")]);
    let made: std::cell::RefCell<Vec<adw::ApplicationWindow>> = std::cell::RefCell::new(Vec::new());
    let shown = std::cell::RefCell::new(Vec::new());
    // Held to its smallest size by a breakpoint, as an app's window is.
    let window = || {
        let open = application().windows();
        assert!(
            made.borrow()
                .iter()
                .all(|before| !open.contains(before.upcast_ref())),
            "a window made before is destroyed"
        );
        let window = adw::ApplicationWindow::builder()
            .application(&application())
            .width_request(360)
            .height_request(294)
            .content(&gtk::Label::new(None))
            .build();
        window.add_breakpoint(adw::Breakpoint::new(
            adw::BreakpointCondition::parse("max-width: 600sp")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        ));
        made.borrow_mut().push(window.clone());
        window
    };
    let labelled = |window: &adw::ApplicationWindow, words: &str| {
        shown.borrow_mut().push(words.to_owned());
        window
            .content()
            .and_downcast::<gtk::Label>()
            .unwrap_or_else(|| panic!("the window shows no label"))
            .set_label(words);
    };
    let translated = |window: &adw::ApplicationWindow| {
        labelled(window, &translation::text(TRANSLATED.domain, FITS));
    };
    let short = |window: &adw::ApplicationWindow| labelled(window, "Kurz");
    let found = conformance::every_language_in_states(
        &TRANSLATED,
        directory.path(),
        Path::new(env!("CARGO_TARGET_TMPDIR")),
        &window,
        &[
            ("the translated words", &translated),
            ("short words", &short),
        ],
    );
    assert_eq!(made.borrow().len(), 2, "one window a language");
    assert_eq!(
        *shown.borrow(),
        [
            wide,
            "Kurz".to_owned(),
            "Passt".to_owned(),
            "Kurz".to_owned()
        ]
    );
    assert!(
        matches!(found.as_slice(), [only] if only.starts_with(
            "de, the translated words: Adwaita-WARNING: GtkLabel exceeds AdwApplicationWindow width: requested "
        ) && only.ends_with(" px, 360 px available")),
        "{found:?}"
    );
    let open = application().windows();
    assert!(
        made.borrow()
            .iter()
            .all(|window| !open.contains(window.upcast_ref())),
        "the last window is destroyed too"
    );
    assert_eq!(translation::text(TRANSLATED.domain, FITS), FITS);
}

/// Verifies: R23.7. Technique: boundary. Oracle: specification.
/// What breaks the smallest size alike twice -- here a state held twice
/// under one name -- is said once, where it was first said.
fn every_language_reported_once() {
    let wide = "W".repeat(60);
    let directory = languages_written(Some("de\n"), &[("de", &wide)]);
    let window = || {
        let window = adw::ApplicationWindow::builder()
            .application(&application())
            .width_request(360)
            .height_request(294)
            .content(&gtk::Label::new(None))
            .build();
        window.add_breakpoint(adw::Breakpoint::new(
            adw::BreakpointCondition::parse("max-width: 600sp")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        ));
        window
    };
    let translated = |window: &adw::ApplicationWindow| {
        window
            .content()
            .and_downcast::<gtk::Label>()
            .unwrap_or_else(|| panic!("the window shows no label"))
            .set_label(&translation::text(TRANSLATED.domain, FITS));
    };
    let found = conformance::every_language_in_states(
        &TRANSLATED,
        directory.path(),
        Path::new(env!("CARGO_TARGET_TMPDIR")),
        &window,
        &[("the words", &translated), ("the words", &translated)],
    );
    assert!(
        matches!(found.as_slice(), [only] if only.starts_with("de, the words: Adwaita-WARNING: ")),
        "{found:?}"
    );
}

/// Verifies: R23.7. Technique: boundary. Oracle: specification.
/// No state given holds no window: it is said, not passed, and no window
/// is made.
fn every_language_stateless() {
    let directory = languages_written(Some("fr\n"), &[("fr", "Passt")]);
    let made = std::cell::Cell::new(0);
    let window = || {
        made.set(made.get() + 1);
        showing(&gtk::Label::new(Some(FITS)), 360)
    };
    let states: [conformance::State<'_, adw::ApplicationWindow>; 0] = [];
    assert_eq!(
        conformance::every_language_in_states(
            &TRANSLATED,
            directory.path(),
            Path::new(env!("CARGO_TARGET_TMPDIR")),
            &window,
            &states,
        ),
        ["no state was given: name the states the window is held in"]
    );
    assert_eq!(made.get(), 0);
}

/// Verifies: R23.7. Technique: error guessing. Oracle: specification.
/// What keeps the languages' check from showing a window is said: a
/// crate without a list of its languages, a language without its
/// catalogue -- the next one still shown -- and a domain the C library
/// does not bind, there and when the image's catalogues are bound again.
fn every_language_unread() {
    let shown = std::cell::Cell::new(0);
    let made = || {
        shown.set(shown.get() + 1);
        showing(&adw::StatusPage::builder().title(FITS).build(), 360)
    };
    let views = &[("the page", made)];
    let under = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let unlisted = languages_written(None, &[]);
    let found = conformance::every_language(&TRANSLATED, unlisted.path(), under, views);
    assert!(
        matches!(found.as_slice(), [only] if only.contains("LINGUAS could not be read")),
        "{found:?}"
    );
    let uncatalogued = languages_written(Some("xx\nfr\n"), &[("fr", "Passt")]);
    let found = conformance::every_language(&TRANSLATED, uncatalogued.path(), under, views);
    assert!(
        matches!(found.as_slice(), [only] if only.starts_with("xx: ")
            && only.contains("xx.po could not be read")),
        "{found:?}"
    );
    assert_eq!(shown.get(), 1, "fr is shown after xx");
    let bound = languages_written(Some("fr\n"), &[("fr", "Passt")]);
    let found = conformance::every_language(&UNBOUND, bound.path(), under, views);
    assert!(
        matches!(found.as_slice(), [refused, again]
            if refused.starts_with("fr: the app's translations could not be bound")
            && again.starts_with("the image's catalogues: the app's translations could not be bound")),
        "{found:?}"
    );
    assert_eq!(shown.get(), 1, "no window where the binding is refused");
}

/// Verifies: R23.11. Technique: partition. Oracle: specification.
fn manual_kept() {
    assert_eq!(
        manual::missing(&fixture("manual"), "desktop/listed"),
        Vec::<String>::new()
    );
}

/// Verifies: R23.11. Technique: partition. Oracle: specification.
fn manual_missing() {
    assert_eq!(
        manual::missing(&fixture("manual"), "desktop/unwritten"),
        [
            "the manual has no page desktop/unwritten.md",
            "the manual's SUMMARY.md does not list desktop/unwritten.md",
        ]
    );
    assert_eq!(
        manual::missing(&fixture("manual"), "desktop/unlisted"),
        ["the manual's SUMMARY.md does not list desktop/unlisted.md"]
    );
    // Written and listed, and not an app's page in the desktop directory:
    // outside it, or below an app's place in it.
    assert_eq!(
        manual::missing(&fixture("manual"), "guides/elsewhere"),
        ["the page guides/elsewhere is not in the manual's desktop directory, desktop/<app>"]
    );
    assert_eq!(
        manual::missing(&fixture("manual"), "desktop/nested/page"),
        ["the page desktop/nested/page is not in the manual's desktop directory, desktop/<app>"]
    );
    assert_eq!(
        manual::missing(&fixture("manual"), "desktop/"),
        [
            "the page desktop/ is not in the manual's desktop directory, desktop/<app>",
            "the manual has no page desktop/.md",
            "the manual's SUMMARY.md does not list desktop/.md",
        ]
    );
    assert_eq!(
        manual::missing(&fixture("ui"), "allowed"),
        [
            "the page allowed is not in the manual's desktop directory, desktop/<app>",
            "the manual has no page allowed.md",
            "the manual's SUMMARY.md could not be read: No such file or directory (os error 2)",
        ]
    );
}

fn warnings_taken() {
    let _ = warnings::taken();
    logged(gtk::glib::LogLevel::Warning, b"a warning 1");
    logged(gtk::glib::LogLevel::Critical, b"a critical message");
    logged(
        gtk::glib::LogLevel::Message,
        b"a message, which is no warning",
    );
    assert_eq!(
        warnings::taken(),
        [
            "atomos-testkit-WARNING: a warning 1",
            "atomos-testkit-CRITICAL: a critical message",
        ]
    );
    assert_eq!(warnings::taken(), Vec::<String>::new());
    // A critical of GObject's is kept as every other, its stack said
    // besides.
    gtk::glib::log_structured_array(
        gtk::glib::LogLevel::Critical,
        &[
            gtk::glib::LogField::new(key(b"GLIB_DOMAIN\0"), b"GLib-GObject"),
            gtk::glib::LogField::new(key(b"MESSAGE\0"), b"a reference to nothing"),
        ],
    );
    assert_eq!(
        warnings::taken(),
        ["GLib-GObject-CRITICAL: a reference to nothing"]
    );
    let fields = [
        gtk::glib::LogField::new(key(b"GLIB_DOMAIN\0"), b"Test"),
        gtk::glib::LogField::new(key(b"MESSAGE\0"), b"fatal"),
    ];
    assert_eq!(
        warnings::line(gtk::glib::LogLevel::Error, &fields),
        "Test-ERROR: fatal"
    );
    assert_eq!(
        warnings::line(gtk::glib::LogLevel::Warning, &[]),
        "-WARNING: "
    );
}

/// A message of the level through GLib's structured log, as the macros
/// that `ci/gtk-macros.tsv` leaves out would write it.
fn logged(level: gtk::glib::LogLevel, message: &[u8]) {
    gtk::glib::log_structured_array(
        level,
        &[
            gtk::glib::LogField::new(key(b"GLIB_DOMAIN\0"), b"atomos-testkit"),
            gtk::glib::LogField::new(key(b"MESSAGE\0"), message),
        ],
    );
}

/// A log field's key, written with its terminating zero.
fn key(name: &'static [u8]) -> &'static gtk::glib::GStr {
    gtk::glib::GStr::from_utf8_with_nul(name).expect("a log field's key is UTF-8 ending in a zero")
}

fn coded() {
    // A Rust source among the fixtures would be held to the project's own
    // rules for sources, so the sources are written for the test.
    let directory = tempfile::Builder::new()
        .prefix("coded-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let src = directory.path().join("src");
    let view = src.join("view");
    std::fs::create_dir_all(&view).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let written = [
        (src.join("lib.rs"), "//! A crate.\n".as_bytes()),
        (
            src.join("window.rs"),
            "let condition = adw::BreakpointCondition::parse(text);\nlet b = adw::Breakpoint::new(condition);\n".as_bytes(),
        ),
        (view.join("mod.rs"), "\n\nwindow.add_breakpoint(b);\n".as_bytes()),
        (view.join("notes.txt"), "add_breakpoint".as_bytes()),
        (src.join("unreadable.rs"), &[0xff, 0xfe][..]),
    ];
    for (path, text) in written {
        std::fs::write(&path, text)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    assert_eq!(
        layout::coded(&src),
        [
            "unreadable.rs could not be read: stream did not contain valid UTF-8",
            "view/mod.rs:3 makes a breakpoint in code; the rulebook's are written in the templates",
            "window.rs:1 makes a breakpoint in code; the rulebook's are written in the templates",
            "window.rs:2 makes a breakpoint in code; the rulebook's are written in the templates",
        ]
    );
    let nowhere = directory.path().join("nowhere");
    assert_eq!(
        layout::coded(&nowhere),
        [format!(
            "{} could not be read: No such file or directory (os error 2)",
            nowhere.display()
        )]
    );
}

/// The application of `program`, registered under its identifier.
fn registered(program: &'static Program) -> adw::Application {
    // Registered under its identifier, as a launcher reaches it.
    let application = program::application(program, gtk::gio::ApplicationFlags::empty());
    application.connect_activate(|application| {
        if let Some(window) = application.active_window() {
            window.present();
        }
    });
    application
        .register(gtk::gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    application
}

/// A window of `application` showing `content` under a header bar with
/// its primary menu, at the smallest size, presented.
fn windowed(application: &adw::Application, content: &gtk::Widget) -> adw::ApplicationWindow {
    let header = adw::HeaderBar::new();
    header.pack_end(&primary(&gtk::gio::Menu::new()));
    let view = adw::ToolbarView::new();
    view.add_top_bar(&header);
    view.set_content(Some(content));
    let window = adw::ApplicationWindow::builder()
        .application(application)
        .width_request(360)
        .height_request(294)
        .content(&view)
        .build();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    window
}

/// The fixture app's crate.
fn app_crate() -> PathBuf {
    fixture("app/crates/conforming")
}

/// The conforming app's content: a status page whose title is a message
/// of its domain.
fn status_page() -> gtk::Widget {
    adw::StatusPage::builder()
        .title(translation::text(CONFORMING.domain, "Fits"))
        .build()
        .upcast()
}

fn conforming() {
    let application = registered(&CONFORMING);
    let (window, found) = conformance::violations(
        &CONFORMING,
        &application,
        &|| windowed(&application, &status_page()),
        &app_crate(),
    );
    assert_eq!(found, Vec::<String>::new());
    assert_eq!(
        (window.width(), window.height()),
        (MINIMUM_SIZE.width, MINIMUM_SIZE.height)
    );
    window.destroy();
}

#[expect(
    clippy::disallowed_types,
    reason = "a test makes stacks to prove the test kit's checks of them (rulebook R20.8)"
)]
fn departing() {
    let content = || {
        let content = gtk::Box::builder().width_request(420).build();
        // A stack of the app's the kit gave no motion.
        content.append(&identified::<gtk::Stack>("GtkStack", "pages"));
        content.upcast::<gtk::Widget>()
    };
    let application = registered(&DEPARTING);
    let (window, found) = conformance::violations(
        &DEPARTING,
        &application,
        &|| windowed(&application, &content()),
        &app_crate(),
    );
    assert_eq!(
        found,
        vec![
            "a key without an action: <Alt>Tab is a key the system reserves".to_owned(),
            "the manual has no page desktop/departing.md".to_owned(),
            "the manual's SUMMARY.md does not list desktop/departing.md".to_owned(),
            "GtkStack pages moves in no way of the kit's (None, 200 ms); a view's content is an \
             AdwViewStack given motion::content, a popover's steps motion::steps, a control's \
             face motion::instant"
                .to_owned(),
            format!(
                "the app has no desktop entry {}: No such file or directory (os error 2)",
                app_crate()
                    .join("data/de.ts13.atomos.TestkitDeparting.desktop.in")
                    .display()
            ),
            "the window is drawn 420 by 294, larger than 360 by 294: its content asks for more"
                .to_owned(),
        ]
    );
    window.destroy();
}

/// A window of the test app showing `content`, presented, `width` wide.
fn showing(content: &impl IsA<gtk::Widget>, width: i32) -> adw::ApplicationWindow {
    let window = adw::ApplicationWindow::builder()
        .application(&application())
        .default_width(width)
        .default_height(400)
        .content(content)
        .build();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    window
}

/// A `T` of the class `class`, made by GtkBuilder with the identifier
/// `identifier`, which a check names it by.
fn identified<T: IsA<gtk::Widget> + IsA<gtk::glib::Object>>(class: &str, identifier: &str) -> T {
    gtk::Builder::from_string(&format!(
        "<interface><object class=\"{class}\" id=\"{identifier}\"/></interface>"
    ))
    .object::<T>(identifier)
    .unwrap_or_else(|| panic!("no {class} {identifier}"))
}

/// A header bar holding `widget` at its end.
fn header_with(widget: &impl IsA<gtk::Widget>) -> adw::HeaderBar {
    let header = adw::HeaderBar::new();
    header.pack_end(widget);
    header
}

fn long_work() {
    // The indicator in its places, and a view's overlay bar: nothing said.
    let content = gtk::Box::new(gtk::Orientation::Vertical, 0);
    content.append(&header_with(&Indicator::new(Placement::Header)));
    let overlay = gtk::ProgressBar::new();
    overlay.add_css_class("osd");
    content.append(&overlay);
    let sidebar = gtk::Box::new(gtk::Orientation::Vertical, 0);
    sidebar.append(&Indicator::new(Placement::Sidebar));
    let split = adw::OverlaySplitView::builder()
        .sidebar(&sidebar)
        .content(&content)
        .build();
    let window = showing(&split, 800);
    assert_eq!(operations::violations(&window), Vec::<String>::new());
    // A bar of its own, and indicators out of their places.
    content.append(&identified::<gtk::ProgressBar>(
        "GtkProgressBar",
        "progress",
    ));
    content.append(&gtk::ProgressBar::new());
    content.append(&Indicator::new(Placement::Header));
    content.append(&header_with(&Indicator::new(Placement::Sidebar)));
    assert_eq!(
        operations::violations(&window),
        [
            "a progress bar (GtkProgressBar progress) is the window's own: long work is the operations indicator's, and the view shows it as an overlay (.osd)",
            "a progress bar (GtkProgressBar) is the window's own: long work is the operations indicator's, and the view shows it as an overlay (.osd)",
            "an operations indicator placed in a header bar is in none",
            "an operations indicator placed at a sidebar's bottom is not in a split view's sidebar",
        ]
    );
    window.destroy();
    let alone = showing(&Indicator::new(Placement::Sidebar), 400);
    assert_eq!(
        operations::violations(&alone),
        ["an operations indicator placed at a sidebar's bottom is not in a split view's sidebar"]
    );
    alone.destroy();
}

/// `split` given a sidebar whose header bar holds `button` above a kit
/// sidebar in `mode`, which it returns, and content.
fn split_with(
    split: &adw::OverlaySplitView,
    button: &gtk::MenuButton,
    mode: SidebarMode,
) -> Sidebar {
    let list = Sidebar::new();
    list.set_mode(mode);
    let pane = adw::ToolbarView::new();
    pane.add_top_bar(&header_with(button));
    pane.set_content(Some(&list));
    split.set_sidebar(Some(&pane));
    split.set_content(Some(&gtk::Label::new(Some("Content"))));
    list
}

fn sidebars() {
    let menu = gtk::gio::Menu::new();
    menu.append_section(None, &standard(false));
    // Wide, with the menu above the sidebar: nothing said.
    let split = identified::<adw::OverlaySplitView>("AdwOverlaySplitView", "split");
    let list = split_with(&split, &primary(&menu), SidebarMode::Sidebar);
    let window = showing(&split, 1024);
    assert_eq!(sidebar::violations(&window, false), Vec::<String>::new());
    // Narrow and not collapsed: said.
    assert_eq!(
        sidebar::violations(&window, true),
        [
            "AdwOverlaySplitView split is not collapsed at the narrow width, where a window shows one pane"
        ]
    );
    // Collapsed, with the list still a sidebar's: said; in page mode, not.
    split.set_collapsed(true);
    assert_eq!(
        sidebar::violations(&window, true),
        ["AtomosKitSidebar in the collapsed AdwOverlaySplitView split is not in its page mode"]
    );
    list.set_mode(SidebarMode::Page);
    assert_eq!(sidebar::violations(&window, true), Vec::<String>::new());
    window.destroy();
    // A sidebar's header without the menu, which sits in the content's.
    let split = adw::OverlaySplitView::new();
    split_with(&split, &gtk::MenuButton::new(), SidebarMode::Sidebar);
    let window = showing(&split, 1024);
    assert_eq!(
        sidebar::violations(&window, false),
        [
            "the sidebar of AdwOverlaySplitView has a header bar without the primary menu, which sits above a sidebar"
        ]
    );
    window.destroy();
    // A navigation split view is read alike; a hidden one not at all.
    let navigation = adw::NavigationSplitView::builder()
        .sidebar(&adw::NavigationPage::new(
            &gtk::Label::new(Some("Sidebar")),
            "Sidebar",
        ))
        .content(&adw::NavigationPage::new(
            &gtk::Label::new(Some("Content")),
            "Content",
        ))
        .build();
    let hidden = adw::OverlaySplitView::builder()
        .sidebar(&gtk::Label::new(Some("Hidden")))
        .visible(false)
        .build();
    let both = gtk::Box::new(gtk::Orientation::Vertical, 0);
    both.append(&navigation);
    both.append(&hidden);
    let window = showing(&both, 1024);
    assert_eq!(
        sidebar::violations(&window, true),
        [
            "AdwNavigationSplitView is not collapsed at the narrow width, where a window shows one pane"
        ]
    );
    navigation.set_collapsed(true);
    assert_eq!(sidebar::violations(&window, true), Vec::<String>::new());
    window.destroy();
}

/// Verifies: R23.7 (a pane that works on the content is the kit's
/// utility pane; navigation beside it the kit's sidebar, K9). Technique:
/// equivalence partitioning -- the kit's pane, a split view of the kit's
/// sidebar, a split view of the app's own beside the content, hidden, and
/// one inside a utility pane's content. Oracle: nothing said of the kit's
/// two, each of the app's own named.
fn split_views() {
    let menu = gtk::gio::Menu::new();
    menu.append_section(None, &standard(false));
    let pane = UtilityPane::new(
        "History",
        gtk::PackType::End,
        &gtk::Label::new(Some("Content")),
        &gtk::Label::new(Some("Pane")),
    );
    let navigation = adw::OverlaySplitView::new();
    split_with(&navigation, &primary(&menu), SidebarMode::Sidebar);
    let all = gtk::Box::new(gtk::Orientation::Vertical, 0);
    all.append(&pane);
    all.append(&navigation);
    let window = showing(&all, 1024);
    assert_eq!(utility_pane::violations(&window), Vec::<String>::new());
    // A split view of the app's own, hidden or not, and one in a utility
    // pane's content, which is the app's: said.
    let own = identified::<adw::OverlaySplitView>("AdwOverlaySplitView", "history");
    own.set_sidebar(Some(&gtk::ListBox::new()));
    own.set_content(Some(&gtk::Label::new(Some("Keys"))));
    own.set_visible(false);
    let inner = identified::<adw::OverlaySplitView>("AdwOverlaySplitView", "properties");
    inner.set_sidebar(Some(&gtk::Label::new(Some("Properties"))));
    let outer = UtilityPane::new(
        "Folder",
        gtk::PackType::Start,
        &inner,
        &gtk::Label::new(Some("Folder")),
    );
    all.append(&own);
    all.append(&outer);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        utility_pane::violations(&window),
        [
            "AdwOverlaySplitView history is a split view of the app's own: a pane that works on the content is the kit's utility pane, and navigation beside it the kit's sidebar",
            "AdwOverlaySplitView properties is a split view of the app's own: a pane that works on the content is the kit's utility pane, and navigation beside it the kit's sidebar",
        ]
    );
    window.destroy();
}

fn path_bars() {
    let application = application();
    // No path bar: nothing to say.
    let plain = showing(&gtk::Label::new(Some("Plain")), 600);
    assert_eq!(
        location::violations(&application, &plain),
        Vec::<String>::new()
    );
    plain.destroy();
    // A path bar in the header, its keys given: nothing said.
    let header = adw::HeaderBar::new();
    header.set_title_widget(Some(&PathBar::new()));
    let content = gtk::Box::new(gtk::Orientation::Vertical, 0);
    content.append(&header);
    let window = showing(&content, 600);
    application.set_accels_for_action("app.dark", &location::KEYS);
    assert_eq!(
        location::violations(&application, &window),
        Vec::<String>::new()
    );
    // Within a tab overview, whose own search bar and entry libadwaita
    // builds whether or not it searches: nothing said while its search
    // is off, both said once it is on.
    let header = adw::HeaderBar::new();
    header.set_title_widget(Some(&PathBar::new()));
    let overview = adw::TabOverview::builder()
        .view(&adw::TabView::new())
        .enable_search(false)
        .child(&header)
        .build();
    let tabbed = showing(&overview, 600);
    assert_eq!(
        location::violations(&application, &tabbed),
        Vec::<String>::new()
    );
    overview.set_enable_search(true);
    assert_eq!(
        location::violations(&application, &tabbed),
        [
            "the window has a search bar beside its path bar, whose search it is",
            "the window has a search entry beside its path bar, whose search it is",
        ]
    );
    tabbed.destroy();
    // A search of its own beside it, a path bar outside a header, and one
    // in a header's end rather than its centre.
    content.append(&gtk::SearchBar::new());
    content.append(&gtk::SearchEntry::new());
    content.append(&PathBar::new());
    let ended = adw::HeaderBar::new();
    ended.pack_end(&PathBar::new());
    content.append(&ended);
    application.set_accels_for_action("app.dark", &[]);
    assert_eq!(
        location::violations(&application, &window),
        [
            "the path bar is not in a header bar's centre",
            "the window has a search bar beside its path bar, whose search it is",
            "the window has a search entry beside its path bar, whose search it is",
            "no action has the path bar's key <Control>f",
            "no action has the path bar's key <Control>l",
        ]
    );
    window.destroy();
}

#[expect(
    clippy::disallowed_types,
    reason = "a test makes stacks to prove the test kit's checks of them (rulebook R20.8)"
)]
fn motions() {
    let content = identified::<adw::ViewStack>("AdwViewStack", "content");
    kit_motion::content(&content);
    let steps = identified::<gtk::Stack>("GtkStack", "steps");
    kit_motion::steps(&steps);
    let menu = gtk::MenuButton::builder()
        .popover(&gtk::Popover::builder().child(&steps).build())
        .build();
    let face = identified::<gtk::Stack>("GtkStack", "face");
    kit_motion::instant(&face);
    // The libraries' own stacks: one made in code, without an identifier,
    // and those of a drop-down's template and of a view switcher's buttons.
    let pages = identified::<adw::ViewStack>("AdwViewStack", "pages");
    kit_motion::content(&pages);
    pages.add_titled(&gtk::Label::new(None), Some("one"), "One");
    let switcher = adw::ViewSwitcher::builder().stack(&pages).build();
    let root = gtk::Box::new(gtk::Orientation::Vertical, 0);
    for widget in [
        content.upcast_ref::<gtk::Widget>(),
        menu.upcast_ref(),
        face.upcast_ref(),
        gtk::Stack::new().upcast_ref(),
        gtk::DropDown::from_strings(&["one", "two"]).upcast_ref(),
        pages.upcast_ref(),
        switcher.upcast_ref(),
        adw::NavigationView::new().upcast_ref(),
        gtk::Revealer::new().upcast_ref(),
    ] {
        root.append(widget);
    }
    assert_eq!(motion::violations(&root), Vec::<String>::new());
    let unmoved = identified::<adw::ViewStack>("AdwViewStack", "unmoved");
    let slid = identified::<gtk::Stack>("GtkStack", "slid");
    slid.set_transition_type(gtk::StackTransitionType::SlideUp);
    // A stack named as a library's, but the app's: no library's widget
    // holds it.
    let named = identified::<gtk::Stack>("GtkStack", "button_stack");
    let astray = identified::<gtk::Stack>("GtkStack", "astray");
    kit_motion::steps(&astray);
    let still = identified::<adw::NavigationView>("AdwNavigationView", "still");
    still.set_animate_transitions(false);
    let nested = gtk::Box::new(gtk::Orientation::Vertical, 0);
    for widget in [
        unmoved.upcast_ref::<gtk::Widget>(),
        slid.upcast_ref(),
        named.upcast_ref(),
        astray.upcast_ref(),
        still.upcast_ref(),
    ] {
        nested.append(widget);
    }
    root.append(&nested);
    assert_eq!(
        motion::violations(&root),
        [
            "AdwViewStack unmoved crossfades in no way of the kit's (transitions off, 200 ms); \
             give it atomos_desktop_kit::motion::content",
            "GtkStack slid moves in no way of the kit's (SlideUp, 200 ms); a view's content is \
             an AdwViewStack given motion::content, a popover's steps motion::steps, a \
             control's face motion::instant",
            "GtkStack button_stack moves in no way of the kit's (None, 200 ms); a view's \
             content is an AdwViewStack given motion::content, a popover's steps \
             motion::steps, a control's face motion::instant",
            "GtkStack astray slides as a popover's steps outside a popover; a view's content \
             is an AdwViewStack given motion::content",
            "AdwNavigationView still pushes and pops without libadwaita's slide; hierarchy \
             always slides",
        ]
    );
    // The root is held to the standard too; a content stack changed since
    // the kit gave it its motion is no longer the kit's.
    content.set_transition_duration(DURATION * 2);
    assert_eq!(
        motion::violations(&content),
        [
            "AdwViewStack content crossfades in no way of the kit's (transitions on, 400 ms); \
          give it atomos_desktop_kit::motion::content"
        ]
    );
}

/// The breaker of R20.8's refusal in code: `glib::Object::new::<gtk::Stack>()`,
/// the spelling `motion::coded`'s words missed, is refused by Clippy by the
/// type its turbofish names (`ci/owners.tsv`, CONTRIBUTING.md §7a rule 17).
/// The statement's own `expect` is fulfilled only while that refusal fires,
/// so a Clippy that stops reading the turbofish fails the gate's clippy
/// stage here. The function lifts nothing else: every other stack it named
/// would be refused too. What the window check makes of such a stack is
/// why the refusal is needed: made in code, it has no identifier, and
/// `motion::violations` takes it for one of GTK's or libadwaita's own.
fn motion_typed() {
    #[expect(
        clippy::disallowed_types,
        reason = "breaker (R20.8): a stack made by glib::Object::new is refused by the type it names"
    )]
    let stack = gtk::glib::Object::new::<gtk::Stack>();
    assert_eq!(stack.type_().name(), "GtkStack");
    assert_eq!(stack.buildable_id(), None);
    let root = gtk::Box::new(gtk::Orientation::Vertical, 0);
    root.append(&stack);
    assert_eq!(motion::violations(&root), Vec::<String>::new());
}

fn motion_templates() {
    assert_eq!(
        motion::templates(&fixture("motion")),
        [
            "departing.ui: GtkRevealer sets transition-duration; the kit gives the desktop's \
             motion",
            "departing.ui: GtkStack sets transition-type; the kit gives the desktop's motion",
            "departing.ui: a binding sets enable-transitions; the kit gives the desktop's motion",
            "departing.ui: GtkStack has no id; the kit gives the desktop's motion",
            "departing.ui: a breakpoint's setter sets transition-duration; the kit gives the \
             desktop's motion",
            "directory.ui could not be read: Is a directory (os error 21)",
        ]
    );
    let absent = fixture("absent");
    assert_eq!(
        motion::templates(&absent),
        [format!(
            "{} could not be read: No such file or directory (os error 2)",
            absent.display()
        )]
    );
}

/// A directory for a test's sources, which it writes: a Rust source among
/// the fixtures would be held to the project's own rules for sources.
fn sources_written(prefix: &str, written: &[(&str, &[u8])]) -> tempfile::TempDir {
    let directory = tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for (name, text) in written {
        let path = directory.path().join("src").join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        std::fs::write(&path, text)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    directory
}

fn motion_coded() {
    let directory = sources_written(
        "motion-coded-",
        &[
            (
                "lib.rs",
                b"//! A crate.\nmotion::content(&stack);\nlet s = adw::ViewStack::new();\n",
            ),
            (
                "window.rs",
                b"stack.set_transition_type(t);\nstack.set_property(\"transition-duration\", 9);\n",
            ),
            ("unreadable.rs", &[0xff, 0xfe]),
        ],
    );
    let src = directory.path().join("src");
    assert_eq!(
        motion::coded(&src),
        [
            "unreadable.rs could not be read: stream did not contain valid UTF-8",
            "lib.rs:3 gives a motion or makes a stack in code; the kit gives the desktop's \
             motion to a template's stacks",
            "window.rs:1 gives a motion or makes a stack in code; the kit gives the desktop's \
             motion to a template's stacks",
            "window.rs:2 gives a motion or makes a stack in code; the kit gives the desktop's \
             motion to a template's stacks",
        ]
    );
    let nowhere = directory.path().join("nowhere");
    assert_eq!(
        motion::coded(&nowhere),
        [format!(
            "{} could not be read: No such file or directory (os error 2)",
            nowhere.display()
        )]
    );
}

fn motion_declared() {
    // allowed.ui's stacks are given their kinds in its widget's module;
    // departing.ui has none of its own, so all of the code is read, which
    // gives `views` its kind and `pages` none.
    let directory = sources_written(
        "motion-declared-",
        &[
            (
                "allowed/imp.rs",
                b"motion::content(&self.content);\natomos_desktop_kit::motion::instant(&self.face);\n",
            ),
            ("lib.rs", b"motion::content(&imp.views);\npages.show();\n"),
            ("unreadable.rs", &[0xff]),
        ],
    );
    let src = directory.path().join("src");
    let unreadable = "unreadable.rs could not be read: stream did not contain valid UTF-8";
    assert_eq!(
        motion::declared(&fixture("motion"), &src),
        [
            unreadable,
            "departing.ui: GtkStack pages is given no motion of the kit's in the code of its \
             widget; give it motion::content, motion::steps or motion::instant",
        ]
    );
    let absent = fixture("absent");
    assert_eq!(
        motion::declared(&absent, &src),
        [
            unreadable.to_owned(),
            format!(
                "{} could not be read: No such file or directory (os error 2)",
                absent.display()
            )
        ]
    );
}

fn motion_percentiles() {
    let [one, two, three, four] = [1, 2, 3, 4].map(Duration::from_millis);
    let frames = motion::Frames {
        work: vec![four, one, three, two],
        span: Duration::ZERO,
    };
    // The median of an even count the mean of the two middle frames; the
    // 99th percentile of four at the most (Hyndman and Fan's eighth).
    assert_eq!(frames.work_at::<50>(), (two + three) / 2);
    assert_eq!(frames.work_at::<99>(), four);
    assert_eq!(frames.work_at::<1>(), one);
    assert_eq!(frames.most_work(), four);
    assert_eq!(motion::Frames::default().work_at::<99>(), Duration::ZERO);
    assert_eq!(motion::Frames::default().most_work(), Duration::ZERO);
}

/// A shown content stack of two pages, the first shown.
#[expect(
    clippy::disallowed_types,
    reason = "a test makes stacks to prove the test kit's checks of them (rulebook R20.8)"
)]
fn crossfading() -> (adw::ApplicationWindow, adw::ViewStack) {
    let stack = adw::ViewStack::new();
    stack.add_named(
        &adw::StatusPage::builder().title("One").build(),
        Some("one"),
    );
    stack.add_named(
        &adw::StatusPage::builder().title("Two").build(),
        Some("two"),
    );
    kit_motion::content(&stack);
    (showing(&stack, 600), stack)
}

fn motion_recorded() {
    let (window, stack) = crossfading();
    let frames = motion::animated(|| {
        motion::recorded(
            &stack,
            || stack.set_visible_child_name("two"),
            || stack.is_transition_running(),
            Timeout::Answer.duration(),
        )
    })
    .unwrap_or_else(|| panic!("the crossfade did not end"));
    // A crossfade of 200 ms draws a frame a refresh or more; a few are
    // enough to say it was drawn, not cut.
    assert!(frames.work.len() >= 3, "{frames:?}");
    // The animation counts from the frame before the change, so its span
    // may be short of the duration by a refresh or two.
    assert!(
        frames.span >= Duration::from_millis((DURATION / 2).into()),
        "{frames:?}"
    );
    // The animations are off again, as the harness has them: nothing runs,
    // and the change is recorded at once.
    let instant = motion::recorded(
        &stack,
        || stack.set_visible_child_name("one"),
        || stack.is_transition_running(),
        Timeout::Answer.duration(),
    )
    .unwrap_or_else(|| panic!("an instant change did not end"));
    assert!(instant.work.is_empty(), "{instant:?}");
    window.destroy();
}

#[expect(
    clippy::disallowed_types,
    reason = "a test makes stacks to prove the test kit's checks of them (rulebook R20.8)"
)]
fn motion_unrecorded() {
    let unrealised = adw::ViewStack::new();
    assert!(motion::recorded(&unrealised, || (), || false, Duration::ZERO).is_none());
    let (window, stack) = crossfading();
    // A transition that never ends, given no time.
    assert!(motion::recorded(&stack, || (), || true, Duration::ZERO).is_none());
    window.destroy();
}

/// The system bus a test on the display is given, where its target asks
/// for none -- as this one does not -- is the testkit's closed address,
/// under which no socket can ever be: asked for it, GIO is refused at
/// once, and nothing reaches the machine's systemd or polkit
/// (CONTRIBUTING §7).
fn no_system_bus() {
    assert_eq!(
        std::env::var("DBUS_SYSTEM_BUS_ADDRESS").as_deref(),
        Ok(atomos_testkit::bus::CLOSED)
    );
    let refused = gtk::gio::bus_get_sync(gtk::gio::BusType::System, gtk::gio::Cancellable::NONE)
        .expect_err("no system bus");
    assert!(
        refused.matches(gtk::gio::IOErrorEnum::NotDirectory),
        "{}",
        atomos_error::said(&refused)
    );
}

/// A program held to D-Bus activation: one whose desktop entry is written
/// by each case.
static ACTIVATED: Program = Program {
    identifier: atomos_namespace::name!("TestkitActivated"),
    ..CONFORMING
};

/// Another program, registered under its own identifier.
static OTHER: Program = Program {
    identifier: atomos_namespace::name!("TestkitOther"),
    ..CONFORMING
};

/// A crate of `ACTIVATED`'s with `entry` as its desktop entry, or none.
fn crate_with(entry: Option<&str>) -> tempfile::TempDir {
    let directory = tempfile::Builder::new()
        .prefix("activated-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let data = directory.path().join("data");
    std::fs::create_dir(&data).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    if let Some(entry) = entry {
        std::fs::write(
            data.join(format!("{}.desktop.in", ACTIVATED.identifier)),
            entry,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    directory
}

fn unreachable() {
    // Registered, activatable, its actions its own, opening the types it
    // names: nothing is said. A key of another group, a comment and spaces
    // around `=` are read as the specification reads them.
    let application = program::application(&ACTIVATED, gtk::gio::ApplicationFlags::HANDLES_OPEN);
    let action = gtk::gio::SimpleAction::new("new-window", None);
    application.add_action(&action);
    application.connect_activate(|application| {
        gtk::Window::builder()
            .application(application)
            .build()
            .present();
    });
    application.connect_open(|_, _, _| {});
    application
        .register(gtk::gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let kept = crate_with(Some(
        "[Desktop Entry]\nType=Application\nName=Activated\n# DBusActivatable=false\n\
         DBusActivatable = true\nActions=new-window;\nMimeType=text/plain;\n\n\
         [Desktop Action new-window]\nName=New Window\nDBusActivatable=false\nActions=other;\n",
    ));
    assert_eq!(
        activation::violations(&ACTIVATED, &application, kept.path()),
        Vec::<String>::new()
    );
    // Not activatable, an action that is none of the app's, types it does
    // not open: each said.
    let plain = program::application(&OTHER, gtk::gio::ApplicationFlags::empty());
    plain
        .register(gtk::gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let broken = crate_with(Some(
        "[Desktop Entry]\nType=Application\nName=Other\nExec=other\nDBusActivatable=false\n\
         Actions=new-tab;\nMimeType=text/plain;\n\
         [Desktop Action new-tab]\nName=New Tab\nExec=other --new-tab\n",
    ));
    assert_eq!(
        activation::violations(&ACTIVATED, &plain, broken.path()),
        [
            "the application is Some(\"de.ts13.atomos.TestkitOther\"), and is \
             de.ts13.atomos.TestkitActivated: a launcher reaches it by its desktop file ID",
            "the application is at Some(\"/de/ts13/atomos/TestkitOther\") on the bus, and \
             is at /de/ts13/atomos/TestkitActivated",
            "its desktop entry does not say DBusActivatable=true: no launcher starts it",
            "its desktop entry's action new-tab is no action of the app's (app.new-tab), which \
             ActivateAction runs",
            "its desktop entry names types of files, and the application opens no files, which \
             Open asks",
        ]
    );
    // An application apart, one not registered, an identifier no launcher
    // reaches, and no desktop entry.
    let apart = gtk::gio::Application::new(
        Some(ACTIVATED.identifier.word()),
        gtk::gio::ApplicationFlags::NON_UNIQUE,
    );
    let missing = crate_with(None);
    assert_eq!(
        activation::violations(&ACTIVATED, &apart, missing.path()),
        [
            "the application runs apart: it registers no name on the bus, and no launcher \
             reaches it"
                .to_owned(),
            format!(
                "the app has no desktop entry {}: No such file or directory (os error 2)",
                missing
                    .path()
                    .join("data/de.ts13.atomos.TestkitActivated.desktop.in")
                    .display()
            ),
        ]
    );
    let unregistered = gtk::gio::Application::new(
        Some(ACTIVATED.identifier.word()),
        gtk::gio::ApplicationFlags::empty(),
    );
    assert_eq!(
        activation::violations(&ACTIVATED, &unregistered, kept.path()),
        [
            "the application is not registered on the bus",
            "its desktop entry's action new-window is no action of the app's (app.new-window), \
             which ActivateAction runs",
            "its desktop entry names types of files, and the application opens no files, which \
             Open asks",
        ]
    );
    assert_eq!(
        activation::violations(&OTHER, &unregistered, kept.path())[..1],
        [
            "the application is Some(\"de.ts13.atomos.TestkitActivated\"), and is \
          de.ts13.atomos.TestkitOther: a launcher reaches it by its desktop file ID"
        ]
    );
}

/// Verifies: REQ-SEC-20. Technique: partition. Oracle: specification.
fn invalid_entry() {
    // An entry the specification does not allow: said, with why.
    let unregistered = gtk::gio::Application::new(
        Some(ACTIVATED.identifier.word()),
        gtk::gio::ApplicationFlags::empty(),
    );
    let invalid = crate_with(Some(
        "[Desktop Entry]\nType=Application\nDBusActivatable=yes\n",
    ));
    assert_eq!(
        activation::violations(&ACTIVATED, &unregistered, invalid.path()),
        [
            "the application is not registered on the bus".to_owned(),
            format!(
                "its desktop entry {} is none the Desktop Entry Specification allows: \
                 DBusActivatable in [Desktop Entry] is \"yes\", and a boolean is true or false",
                invalid
                    .path()
                    .join("data/de.ts13.atomos.TestkitActivated.desktop.in")
                    .display()
            ),
        ]
    );
}

/// An app whose `activate` shows a window of its own, registered as
/// `identifier`, with `flags`.
fn showing_app(identifier: &str, flags: gtk::gio::ApplicationFlags) -> gtk::Application {
    let application = gtk::Application::new(Some(identifier), flags);
    application.connect_activate(|application| {
        gtk::Window::builder()
            .application(application)
            .build()
            .present();
    });
    if flags.contains(gtk::gio::ApplicationFlags::HANDLES_OPEN) {
        application.connect_open(|_, _, _| {});
    }
    application
        .register(gtk::gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    application
}

/// The interface an activatable app serves, as a fake serves it.
const APPLICATION_XML: &str = r#"<node>
  <interface name="org.freedesktop.Application">
    <method name="Activate"><arg type="a{sv}" direction="in"/></method>
    <method name="Open">
      <arg type="as" direction="in"/><arg type="a{sv}" direction="in"/>
    </method>
  </interface>
</node>"#;

/// An app answers a launcher as asked, and each way it does not is said.
fn answering() {
    // Shown, the window it made destroyed again; an app that opens files
    // is not asked to open one.
    let shows = showing_app(
        "de.ts13.atomos.TestkitShows",
        gtk::gio::ApplicationFlags::empty(),
    );
    assert_eq!(activation::answered(&shows), Vec::<String>::new());
    assert_eq!(shows.windows(), [] as [gtk::Window; 0]);
    let kept = gtk::Window::builder().application(&shows).build();
    kept.present();
    assert_eq!(activation::answered(&shows), Vec::<String>::new());
    assert_eq!(shows.windows(), std::slice::from_ref(&kept));
    kept.destroy();
    let opens = showing_app(
        "de.ts13.atomos.TestkitOpens",
        gtk::gio::ApplicationFlags::HANDLES_OPEN,
    );
    assert_eq!(activation::answered(&opens), Vec::<String>::new());
    // Nothing shown: the window already open does not count, and is shown
    // again afterwards.
    let blank = gtk::Application::new(
        Some("de.ts13.atomos.TestkitBlank"),
        gtk::gio::ApplicationFlags::empty(),
    );
    blank.connect_activate(|_| {});
    blank
        .register(gtk::gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let lingering = gtk::Window::builder().application(&blank).build();
    lingering.present();
    assert_eq!(activation::answered(&blank), ["Activate showed no window"]);
    assert!(lingering.is_visible());
    lingering.destroy();
    // No identifier; and one nobody owns on the bus.
    assert_eq!(
        activation::answered(&gtk::Application::new(
            None::<&str>,
            gtk::gio::ApplicationFlags::empty()
        )),
        ["the application has no identifier a launcher reaches it by"]
    );
    let nobody = gtk::Application::new(
        Some("de.ts13.atomos.TestkitNobody"),
        gtk::gio::ApplicationFlags::empty(),
    );
    let said = activation::answered(&nobody);
    assert_eq!(said.len(), 3, "{said:?}");
    assert!(said[0].starts_with("Activate was refused: "), "{said:?}");
    assert_eq!(said[1], "Activate showed no window");
    assert!(
        said[2].starts_with("an app that opens no files refused Open other than as unsupported: "),
        "{said:?}"
    );
}

/// A fake under an app's identifier that answers every call, `Open` too:
/// on a connection of its own, as the app's is the process's shared one.
fn open_taken() {
    let address = gtk::gio::dbus_address_get_for_bus_sync(
        gtk::gio::BusType::Session,
        gtk::gio::Cancellable::NONE,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let connection = gtk::gio::DBusConnection::for_address_sync(
        &address,
        gtk::gio::DBusConnectionFlags::AUTHENTICATION_CLIENT
            | gtk::gio::DBusConnectionFlags::MESSAGE_BUS_CONNECTION,
        None,
        gtk::gio::Cancellable::NONE,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let node = gtk::gio::DBusNodeInfo::for_xml(APPLICATION_XML)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let info = node
        .lookup_interface("org.freedesktop.Application")
        .unwrap_or_else(|| panic!("the interface"));
    let fake = "de.ts13.atomos.TestkitFake";
    // An app of that identifier apart, which the fake shows a window of
    // where it is asked to Activate.
    let apart = gtk::Application::new(Some(fake), gtk::gio::ApplicationFlags::NON_UNIQUE);
    apart
        .register(gtk::gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let activated = apart.clone();
    let registration = connection
        .register_object("/de/ts13/atomos/TestkitFake", &info)
        .method_call(move |_, _, _, _, method, _, invocation| {
            if method == "Activate" {
                gtk::Window::builder()
                    .application(&activated)
                    .build()
                    .present();
            }
            invocation.return_value(None);
        })
        .build()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let owned = connection
        .call_sync(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "RequestName",
            Some(&(fake, 0_u32).to_variant()),
            None,
            gtk::gio::DBusCallFlags::NONE,
            -1,
            gtk::gio::Cancellable::NONE,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(owned.get::<(u32,)>(), Some((1,)));
    assert_eq!(
        activation::answered(&apart),
        ["an app that opens no files took Open, and refuses it as unsupported"]
    );
    assert_eq!(apart.windows(), [] as [gtk::Window; 0]);
    let _ = connection.unregister_object(registration);
    let _ = connection.close_sync(gtk::gio::Cancellable::NONE);
}

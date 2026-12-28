// SPDX-License-Identifier: GPL-3.0-or-later

//! The Console on a headless display, with a shell the tests' own host
//! service starts on the harness's bus: the window as a person and a
//! screen reader meet it, the title and the directory a program sets, the
//! header's colour of each status, the zoom, the search, copy and paste
//! and the paste's question, the tabs and windows and the questions before
//! a running command is closed, a shell that ends and one that never
//! starts, the preferences, the program's command line, and the window
//! held to the rulebook's interaction patterns (§23).
//!
//! The reference pictures and the accessibility trees are under
//! `tests/golden/<topic>/`; `ATOMOS_BLESS=1` writes them anew.

#[path = "window/host.rs"]
mod host;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use adw::prelude::*;
use atomos_activation::Request;
use atomos_console::application::{self, PROGRAM};
use atomos_console::settings::{self, keys};
use atomos_console::tab::Tab;
use atomos_console::window::Window;
use atomos_console_model::status::Status;
use atomos_desktop_kit::{program, shortcuts};
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::wait::{drained, until};
use atomos_desktop_testkit::{accessibility, activation, conformance, picture, window_state};
use atomos_journal::Priority;
use atomos_shell_interface::file_actions;
use atomos_systemd_client::unit::{ActiveState, LoadState, Unit};
use atomos_testkit::run::{Run, ended};
use atomos_testkit::timeout::Timeout;
use vte4::prelude::*;

use host::{Fault, Host};

/// The target's tests, in the order they run.
fn tests() -> Vec<Test> {
    vec![
        Test::new("a_window_opens_a_shell_drawn_and_named", drawn),
        Test::new("the_dark_style_draws_the_terminal_dark", dark),
        Test::new("the_title_and_directory_follow_the_shell", titles),
        Test::new("a_privileged_shell_tints_the_header", privileged),
        Test::new("each_status_has_one_colour_and_one_icon", statuses),
        Test::new("the_zoom_is_the_application_s", zoom),
        Test::new("a_search_finds_text_in_the_scrollback", search),
        Test::new("copy_and_paste_pass_through_the_clipboard", copy_paste),
        Test::new("a_paste_that_runs_as_root_is_shown_first", paste_question),
        Test::new(
            "a_running_command_is_asked_about_before_a_tab_closes",
            close_tab,
        ),
        Test::new(
            "a_running_command_is_asked_about_before_the_window_closes",
            close_window,
        ),
        Test::new(
            "a_shell_that_ends_closes_its_tab_and_the_window",
            shell_ends,
        ),
        Test::new("a_command_that_ends_leaves_its_tab_read_only", command_ends),
        Test::new("a_shell_that_cannot_start_says_why", refused),
        Test::new(
            "a_tab_the_service_refuses_shows_the_service_s_reason_and_no_shell",
            refused_drawn,
        ),
        Test::new(
            "a_service_the_image_did_not_install_is_handed_no_keys",
            impostors,
        ),
        Test::new("a_command_s_end_is_said_with_its_code", ends_with_codes),
        Test::new(
            "a_tab_closed_while_its_service_is_checked_asks_for_no_shell",
            closed_while_checked,
        ),
        Test::new("an_end_another_name_says_is_passed_over", stray_ends),
        Test::new(
            "a_service_started_again_is_checked_and_then_believed",
            restarted,
        ),
        Test::new(
            "a_command_that_ends_before_its_answer_is_said",
            ended_before_answer,
        ),
        Test::new("tabs_and_windows_open_in_the_shell_s_directory", tabs),
        Test::new(
            "a_directory_named_in_no_utf8_starts_the_shell_in_the_home",
            directory_in_no_utf8,
        ),
        Test::new("a_tab_moves_to_a_new_window", move_tab),
        Test::new("the_preferences_change_the_terminals", preferences),
        Test::new("the_window_keeps_the_rulebook", rulebook),
        Test::new(
            "the_shortcuts_dialog_shows_every_key_help_on_ctrl_f1",
            shortcuts,
        ),
        Test::new(
            "the_main_window_opens_at_the_size_the_last_one_closed_at",
            reopened,
        ),
        Test::new(
            "the_window_at_its_narrowest_fits_in_every_shipped_language",
            every_language,
        ),
        Test::new("the_status_icons_are_in_the_resource", icons),
        Test::ignored(
            "the_compiled_schema_fixture_is_glib_s",
            "an oracle: needs glib-compile-schemas, and the mechanism stage runs it",
            compiled_schema,
        ),
        Test::ignored(
            "the_compiled_resource_is_glib_s",
            "an oracle: needs glib-compile-resources and xmllint, and the mechanism stage runs it",
            compiled_resource,
        ),
        Test::new("links_open_on_ctrl_and_a_click", links),
        Test::new("the_shell_s_folder_is_shown_in_files", show_in_files),
        Test::new("a_clipboard_without_text_is_said", clipboard_without_text),
        Test::new("dropped_files_are_pasted_quoted", dropped),
        Test::new("a_refused_inspection_or_terminal_is_borne", refusals),
        Test::new("a_window_without_tabs_or_application_does_nothing", bare),
        Test::new("fullscreen_and_a_torn_off_tab", fullscreen),
        Test::new("a_font_is_chosen_in_the_font_dialog", font_dialog),
        Test::new(
            "the_application_starts_activates_and_says_its_failures",
            application_paths,
        ),
        Test::new("a_second_launch_opens_in_the_first", remote),
        Test::new(
            "folders_a_launcher_hands_over_open_a_tab_each",
            launched_folders,
        ),
        Test::new("the_command_line_is_read_before_glib", command_line),
        Test::new(
            "the_program_says_its_version_and_refuses_a_bad_command",
            program,
        ),
    ]
}

fn main() -> ExitCode {
    Harness::new(tests())
        .language(|directory| atomos_console::application::PROGRAM.translate_from(directory))
        .schemas(fixture("settings"))
        .data(concat!(env!("CARGO_MANIFEST_DIR"), "/data"))
        .run()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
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

/// An error said whole.
fn said(error: &dyn std::error::Error) -> String {
    atomos_error::said(error)
}

thread_local! {
    /// The Console: one per process, as `GApplication` exports one object
    /// per identifier on the bus.
    static APPLICATION: adw::Application = {
        let application = application::application();
        // The settings a launch opens, which the tests' application, never
        // launched, is given as the launch would give them.
        program::set_settings(&application, &gio::Settings::new(settings::SCHEMA.word()));
        application
    };
}

/// The Console, registered, its startup run, and the tests' host service
/// answering with nothing running.
fn registered() -> adw::Application {
    Host::get().reset();
    let application = APPLICATION.with(Clone::clone);
    application
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    // A blinking cursor would draw differently each frame.
    if let Some(settings) = gtk::Settings::default() {
        settings.set_gtk_cursor_blink(false);
    }
    application
}

/// The settings, reset to their defaults.
fn fresh_settings() -> gio::Settings {
    let settings = gio::Settings::new(settings::SCHEMA.word());
    if let Some(schema) = settings.settings_schema() {
        for key in schema.list_keys() {
            settings.reset(&key);
        }
    }
    settings
}

/// Waits until the host's service has answered a ping of the Console's
/// own connection, sent now, and what came before it has run. The service
/// answers on one connection, one call after another, so its answers to
/// whatever the Console asked of it before -- a check of its owner, an
/// inspection, an `Open` -- reach the Console first, and GDBus runs the
/// answers on the main context in the order they came: once this one has
/// run, they have, and the settling after it runs what they set off.
fn host_answered_behind() {
    let connection = APPLICATION
        .with(Clone::clone)
        .dbus_connection()
        .expect("the Console's connection");
    let answered = std::rc::Rc::new(std::cell::Cell::new(false));
    let telling = std::rc::Rc::clone(&answered);
    glib::spawn_future_local(async move {
        let pinged = connection
            .call_future(
                Some(atomos_console_model::interface::NAME.word()),
                atomos_console_model::interface::PATH,
                atomos_console_model::interface::PEER.word(),
                atomos_console_model::interface::PING,
                None,
                None,
                gio::DBusCallFlags::NONE,
                -1,
            )
            .await;
        if let Err(error) = pinged {
            panic!("the host's service: {}", said(&error));
        }
        telling.set(true);
    });
    until("the host's answer behind the Console's calls", || {
        answered.get()
    });
}

/// Waits until the host's service has been asked to describe its unit
/// more than `before` times -- the last step of a check of its owner --
/// and the Console has run the answer ([`host_answered_behind`]).
fn owner_checked_past(before: usize) {
    until("the service's owner checked", || {
        Host::get().state().described > before
    });
    host_answered_behind();
}

/// Waits until the host's service has answered `Inspect` more than
/// `before` times, and the Console has run the answer
/// ([`host_answered_behind`]).
fn inspected_past(before: usize) {
    until("the shell's unit inspected", || {
        Host::get().state().inspected > before
    });
    host_answered_behind();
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

/// A part of a widget's template, by its identifier.
fn part<T: IsA<gtk::Widget>>(root: &impl IsA<gtk::Widget>, identifier: &str) -> T {
    descendants(root.upcast_ref())
        .into_iter()
        .find(|widget| widget.buildable_id().as_deref() == Some(identifier))
        .and_then(|widget| widget.downcast::<T>().ok())
        .unwrap_or_else(|| panic!("no {identifier}"))
}

/// Activates `action` on `widget`, as its key or button does.
fn act(widget: &impl IsA<gtk::Widget>, action: &str) {
    WidgetExt::activate_action(widget, action, None)
        .unwrap_or_else(|error| panic!("{action}: {}", said(&error)));
    drained();
}

/// The requests the host's service was sent, once it was sent `count`: a
/// tab asks for its shell after it is shown.
fn requested(count: usize) -> Vec<atomos_console_host::shell::Request> {
    until(&format!("{count} shells asked for"), || {
        Host::get().state().opened.len() >= count
    });
    Host::get().state().opened.clone()
}

/// The text `tab`'s terminal shows.
fn screen(tab: &Tab) -> String {
    tab.terminal()
        .text_format(vte4::Format::Text)
        .map_or_default(String::from)
}

/// Runs the main context until `tab`'s terminal shows `text`.
fn showing(tab: &Tab, text: &str) {
    until(&format!("the terminal shows {text:?}"), || {
        screen(tab).contains(text)
    });
}

/// Types `line` into `tab`'s shell.
fn typed(tab: &Tab, line: &str) {
    tab.terminal().feed_child(line.as_bytes());
}

/// A window of the Console with one tab titled "Shell", its shell started
/// and showing its prompt: the fallback title's number counts the tabs of
/// the process, and differs as tests are chosen.
fn window() -> (Window, Tab) {
    window_titled(Some("Shell"))
}

/// A window of the Console with one tab titled `title`, its shell started
/// and showing its prompt.
fn window_titled(title: Option<&str>) -> (Window, Tab) {
    let application = registered();
    let window = Window::new(&application, &fresh_settings());
    let tab = window.add_tab(None, None, title);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    showing(&tab, "$ ");
    (window, tab)
}

/// Closes every window of the application, without a question.
fn closed() {
    Host::get().state().running.clear();
    let application = APPLICATION.with(Clone::clone);
    for window in application.windows() {
        window.destroy();
    }
    drained();
}

/// The window's picture and tree compared with the goldens of `topic`, and
/// no control unnamed.
fn drawn_and_named(window: &Window, topic: &str) {
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    let drawn = picture::rendered(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden(topic, "window.png"))
        .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
    let tree = accessibility::tree(window);
    accessibility::compare(&tree, &golden(topic, "tree.txt"))
        .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
    assert_eq!(
        accessibility::unnamed(window),
        Vec::<String>::new(),
        "{topic}"
    );
}

/// Runs the main context until a toast over `tab` says `words`.
fn toasted(tab: &Tab, words: &str) {
    until(&format!("a toast saying {words:?}"), || {
        descendants(tab.upcast_ref())
            .into_iter()
            .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
            .any(|label| label.label().contains(words))
    });
}

/// The first event controller of `T` on `widget`.
fn controller<T: IsA<gtk::EventController> + IsA<glib::Object>>(
    widget: &impl IsA<gtk::Widget>,
) -> T {
    let controllers = widget.observe_controllers();
    (0..controllers.n_items())
        .find_map(|index| controllers.item(index).and_downcast::<T>())
        .expect("the controller")
}

/// The middle of the cell at `column`, `row` of `tab`'s terminal, in the
/// terminal's coordinates (its padding is six pixels on the left).
fn cell(tab: &Tab, column: u32, row: u32) -> (f64, f64) {
    let terminal = tab.terminal();
    #[expect(clippy::cast_precision_loss, reason = "a cell is a few pixels")]
    let (width, height) = (terminal.char_width() as f64, terminal.char_height() as f64);
    (
        6.0 + width * (f64::from(column) + 0.5),
        height * (f64::from(row) + 0.5),
    )
}

/// The heading's title and subtitle.
fn heading(window: &Window) -> (String, String) {
    let heading = part::<adw::WindowTitle>(window, "heading");
    (heading.title().to_string(), heading.subtitle().to_string())
}

/// The shell is started through the service with the options the real
/// service reads, its prompt shown; the window is drawn and named.
fn drawn() {
    let (window, tab) = window_titled(None);
    let opened = Host::get().state().opened.clone();
    assert_eq!(opened.len(), 1);
    assert_eq!(opened[0].directory, None);
    assert_eq!(opened[0].command, Vec::<String>::new());
    assert_eq!(
        opened[0].terminal_version,
        Some(atomos_console::host::TERMINAL_VERSION)
    );
    assert!(
        !opened[0].flow_control,
        "software flow control is off by default"
    );
    assert_eq!(tab.title(), format!("Tab {}", tab.number()));
    assert_eq!(heading(&window).0, tab.title());
    drawn_and_named(&window, "shell");
    closed();
}

/// The dark style draws Console's night palette.
fn dark() {
    let style = adw::StyleManager::default();
    style.set_color_scheme(adw::ColorScheme::ForceDark);
    let (window, tab) = window();
    let background = tab.terminal().color_background_for_draw();
    assert_eq!(
        (background.red(), background.green(), background.blue()),
        (28.0 / 255.0, 28.0 / 255.0, 31.0 / 255.0)
    );
    drawn_and_named(&window, "dark");
    style.set_color_scheme(adw::ColorScheme::Default);
    drained();
    let background = tab.terminal().color_background_for_draw();
    assert_eq!(
        (background.red(), background.green(), background.blue()),
        (1.0, 1.0, 1.0)
    );
    closed();
}

/// A title (OSC 2) names the tab and the window, read by the model; a
/// directory (OSC 7) is the subtitle, `~` for the home, and the tab's
/// tooltip.
fn titles() {
    let (window, tab) = window();
    typed(&tab, "printf '\\033]2;Build   log \\007'\n");
    until("the title", || tab.title() == "Build log");
    assert_eq!(heading(&window).0, "Build log");
    assert_eq!(window.title().as_deref(), Some("Build log"));
    let page = window.tab_view().page(&tab);
    assert_eq!(page.title(), "Build log");
    typed(&tab, "printf '\\033]7;file:///usr/share/doc\\007'\n");
    until("the directory", || tab.subtitle() == "/usr/share/doc");
    assert_eq!(heading(&window).1, "/usr/share/doc");
    assert_eq!(page.tooltip().as_deref(), Some("/usr/share/doc"));
    assert_eq!(page.keyword().as_deref(), Some("/usr/share/doc"));
    assert_eq!(tab.directory(), Some(PathBuf::from("/usr/share/doc")));
    let home = glib::home_dir();
    typed(
        &tab,
        &format!(
            "printf '\\033]7;file://localhost{}/x\\007'\n",
            home.display()
        ),
    );
    until("the home", || tab.subtitle() == "~/x");
    // Another machine's directory is not shown, nor opened.
    typed(&tab, "printf '\\033]7;file://elsewhere.example/srv\\007'\n");
    until("another machine", || tab.subtitle().is_empty());
    assert_eq!(tab.directory(), None);
    assert_eq!(heading(&window).1, "");
    // A title of controls alone is none: the fallback comes back.
    // The shell's word after the title is read after it.
    typed(&tab, "printf '\\033]2;\\033\\\\'; echo untitled-$((1+1))\n");
    showing(&tab, "untitled-2");
    assert_eq!(tab.title(), "Shell");
    closed();
}

/// Root's rights in the shell tint the header red and give the tab the
/// privileged icon.
fn privileged() {
    let (window, tab) = window();
    Host::get().state().status = Status::PRIVILEGED;
    typed(&tab, "echo now\n");
    until("the status", || tab.status() == Status::PRIVILEGED);
    assert!(window.has_css_class("privileged"));
    let page = window.tab_view().page(&tab);
    assert_eq!(
        page.icon()
            .and_downcast::<gio::ThemedIcon>()
            .map(|icon| icon.names()[0].to_string()),
        Some("status-privileged-symbolic".to_owned())
    );
    drawn_and_named(&window, "privileged");
    closed();
}

/// One colour at a time, in the indicator's order: another machine over
/// a container over root's rights.
fn statuses() {
    let (window, tab) = window();
    for (bits, class) in [
        (Status::REMOTE | Status::PRIVILEGED, "remote"),
        (Status::CONTAINER | Status::PRIVILEGED, "container"),
        (Status::REMOTE | Status::CONTAINER, "remote"),
        (0, ""),
    ] {
        Host::get().state().status = bits;
        typed(&tab, "echo\n");
        until("the status", || tab.status() == bits);
        for other in ["privileged", "remote", "container"] {
            assert_eq!(
                window.has_css_class(other),
                other == class,
                "{bits}: {other}"
            );
        }
    }
    // The bell rings in the header and on the tab.
    typed(&tab, "printf '\\a'\n");
    until("the bell", || {
        window.has_css_class(atomos_desktop_kit::motion::FLASH)
    });
    let page = window.tab_view().page(&tab);
    assert!(page.indicator_icon().is_some());
    until("the bell's end", || {
        !window.has_css_class(atomos_desktop_kit::motion::FLASH)
    });
    assert!(page.indicator_icon().is_none());
    // A bell while one rings rings no second time: two of the terminal's
    // bells with no turn of the main loop between them, so that the first
    // one's ring cannot have ended before the second comes.
    let rang = std::rc::Rc::new(std::cell::Cell::new(0));
    tab.connect_notify_local(
        Some("ringing"),
        glib::clone!(
            #[strong]
            rang,
            move |tab, _| rang.set(rang.get() + u32::from(tab.ringing()))
        ),
    );
    tab.terminal().emit_by_name::<()>("bell", &[]);
    tab.terminal().emit_by_name::<()>("bell", &[]);
    assert_eq!(rang.get(), 1, "one ring for two bells");
    until("the ring's end", || !tab.ringing());
    closed();
}

/// The zoom changes one setting, in tenths, which every terminal follows;
/// its actions are disabled at the bounds.
fn zoom() {
    let (window, tab) = window();
    let settings = window.settings();
    let application = APPLICATION.with(Clone::clone);
    let level = part::<gtk::Button>(&window, "zoom_level");
    assert_eq!(level.label().as_deref(), Some("100%"));
    assert!(
        !application
            .lookup_action("zoom-normal")
            .is_some_and(|action| action.is_enabled())
    );
    application.activate_action("zoom-in", None);
    application.activate_action("zoom-in", None);
    drained();
    assert!((settings.double(keys::FONT_SCALE) - 1.2).abs() < 1e-9);
    assert!((tab.terminal().font_scale() - 1.2).abs() < 1e-9);
    assert_eq!(level.label().as_deref(), Some("120%"));
    application.activate_action("zoom-normal", None);
    application.activate_action("zoom-out", None);
    drained();
    assert_eq!(level.label().as_deref(), Some("90%"));
    settings.set_double(keys::FONT_SCALE, 4.0).expect("written");
    drained();
    assert!(
        !application
            .lookup_action("zoom-in")
            .is_some_and(|action| action.is_enabled())
    );
    settings.set_double(keys::FONT_SCALE, 0.5).expect("written");
    drained();
    assert!(
        !application
            .lookup_action("zoom-out")
            .is_some_and(|action| action.is_enabled())
    );
    // VTE's own keys zoom through the application's actions.
    tab.terminal().emit_by_name::<()>("increase-font-size", &[]);
    drained();
    assert!((settings.double(keys::FONT_SCALE) - 0.6).abs() < 1e-9);
    tab.terminal().emit_by_name::<()>("decrease-font-size", &[]);
    drained();
    assert!((settings.double(keys::FONT_SCALE) - 0.5).abs() < 1e-9);
    settings.reset(keys::FONT_SCALE);
    closed();
}

/// The search finds what was typed, literally; the buttons and the
/// entry's keys move between matches, in what is typed even in the turn it
/// is typed; closing it gives the terminal the focus back.
fn search() {
    let (window, tab) = window();
    typed(&tab, "echo 'a.b (x)'; echo 'a.b (x)'\n");
    showing(&tab, "a.b (x)\na.b (x)");
    act(&window, "win.find");
    assert!(tab.search_bar().is_search_mode());
    let find = part::<gtk::ToggleButton>(&window, "find_button");
    assert!(find.is_active(), "the button follows the bar");
    let entry = part::<gtk::SearchEntry>(&tab, "search_entry");
    entry.set_text("a.b (x)");
    until("a match", || tab.terminal().has_selection());
    let first = tab.terminal().text_selected(vte4::Format::Text);
    assert_eq!(first.as_deref(), Some("a.b (x)"));
    part::<gtk::Button>(&tab, "previous_button").emit_clicked();
    part::<gtk::Button>(&tab, "next_button").emit_clicked();
    entry.emit_by_name::<()>("next-match", &[]);
    entry.emit_by_name::<()>("previous-match", &[]);
    drained();
    assert!(tab.terminal().has_selection());
    entry.set_text("");
    until("the search ends", || {
        tab.terminal().search_get_regex().is_none()
    });
    // A match's key pressed in the turn the text is typed, before GTK says
    // it changed, finds in what is typed.
    entry.set_text("a.b");
    entry.emit_next_match();
    assert!(
        tab.terminal().search_get_regex().is_some(),
        "the key searched what is typed first"
    );
    drained();
    assert_eq!(
        tab.terminal().text_selected(vte4::Format::Text).as_deref(),
        Some("a.b")
    );
    entry.set_text("");
    until("the search ends", || {
        tab.terminal().search_get_regex().is_none()
    });
    entry.set_text("A.B");
    until("a search heeding case", || {
        tab.terminal().search_get_regex().is_some()
    });
    act(&window, "win.find");
    assert!(!tab.search_bar().is_search_mode());
    assert!(!find.is_active());
    closed();
}

/// The selection is copied; the clipboard's text is pasted into the
/// shell.
fn copy_paste() {
    let (window, tab) = window();
    typed(&tab, "echo copied-$((6*7))\n");
    showing(&tab, "copied-42");
    act(&tab, "term.select-all");
    assert!(tab.terminal().has_selection());
    act(&tab, "term.copy");
    let clipboard = window.clipboard();
    let copied = std::rc::Rc::new(std::cell::RefCell::new(None));
    glib::spawn_future_local(glib::clone!(
        #[strong]
        clipboard,
        #[strong]
        copied,
        async move {
            copied.replace(clipboard.read_text_future().await.ok().flatten());
        }
    ));
    until("the clipboard's text", || copied.borrow().is_some());
    assert!(
        copied
            .borrow()
            .as_deref()
            .is_some_and(|text| text.contains("copied-42"))
    );
    clipboard.set_text("echo pasted-$((5*5))\n");
    act(&tab, "term.paste");
    showing(&tab, "pasted-25");
    // White space alone is not pasted.
    tab.paste("  \n ");
    closed();
}

/// A paste with `sudo` and a line break is shown first; pasting it from
/// the dialog runs it, cancelling does not.
fn paste_question() {
    let (window, tab) = window();
    tab.paste("echo sudo-$((2+2))\necho second\n");
    drained();
    let dialog = window
        .visible_dialog()
        .and_downcast::<adw::AlertDialog>()
        .expect("the paste's question");
    assert_eq!(
        dialog.heading().as_deref(),
        Some("You are pasting a command that runs as an administrator")
    );
    assert!(
        dialog
            .body()
            .contains("Make sure you know what the command does:\necho sudo-$((2+2))")
    );
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    drawn_and_named(&window, "paste");
    respond(&window, "_Cancel");
    drained();
    // What the shell is given it runs in order: once a line typed after the
    // cancel has run, a paste the cancel had let through would have too.
    typed(&tab, "echo cancelled-$((3+4))\n");
    showing(&tab, "cancelled-7");
    assert!(
        !screen(&tab).contains("sudo-4"),
        "a cancelled paste does not run"
    );
    tab.paste("echo sudo-$((2+2))\n");
    drained();
    question(
        &window,
        "You are pasting a command that runs as an administrator",
    );
    respond(&window, "_Paste");
    showing(&tab, "sudo-4");
    // A long paste is shown cut.
    let long = format!("sudo true\n{}", "word ".repeat(1800));
    tab.paste(&long);
    drained();
    let dialog = window
        .visible_dialog()
        .and_downcast::<adw::AlertDialog>()
        .expect("the paste's question");
    assert!(dialog.body().ends_with('\u{2026}'));
    assert!(dialog.body().len() < 8200);
    respond(&window, "_Cancel");
    closed();
}

/// Clicks the button labelled `label` of the dialog `window` shows.
fn respond(window: &Window, label: &str) {
    let shown = window.visible_dialog().expect("a dialog");
    descendants(shown.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .find(|button| button.label().as_deref() == Some(label))
        .unwrap_or_else(|| panic!("no button {label}"))
        .emit_clicked();
    drained();
}

/// The dialog shown over `window`, its heading `heading`.
fn question(window: &Window, heading: &str) -> adw::AlertDialog {
    until(&format!("the question {heading:?}"), || {
        window
            .visible_dialog()
            .and_downcast::<adw::AlertDialog>()
            .is_some_and(|dialog| dialog.heading().as_deref() == Some(heading))
    });
    window
        .visible_dialog()
        .and_downcast::<adw::AlertDialog>()
        .expect("the question")
}

/// A tab with a command running beside its shell is closed only after a
/// question that lists the commands.
fn close_tab() {
    let (window, first) = window();
    Host::get().state().running = vec!["make -j8".to_owned()];
    act(&window, "win.close-tab");
    let dialog = question(&window, "Close Tab?");
    assert_eq!(
        dialog.body(),
        "A command is still running, closing this tab will kill it and may lead to unexpected outcomes"
    );
    let list = dialog.extra_child().expect("the process list");
    let rows: Vec<String> = descendants(&list)
        .into_iter()
        .filter_map(|widget| widget.downcast::<adw::ActionRow>().ok())
        .map(|row| row.title().to_string())
        .collect();
    assert_eq!(rows, ["make -j8"]);
    drawn_and_named(&window, "close-tab");
    respond(&window, "_Cancel");
    drained();
    assert_eq!(window.tab_view().n_pages(), 1, "cancelled");
    // The tab menu's Close, for the page it was opened on.
    let second = window.add_tab(None, None, None);
    showing(&second, "$ ");
    let view = window.tab_view();
    view.emit_by_name::<()>("setup-menu", &[&view.page(&second)]);
    act(&window, "tab.close");
    question(&window, "Close Tab?");
    respond(&window, "C_lose");
    until("the tab closes", || window.tab_view().n_pages() == 1);
    assert_eq!(window.selected_tab(), Some(first));
    closed();
}

/// The window, with commands running in two tabs, asks once for all.
fn close_window() {
    let (window, _) = window();
    let second = window.add_tab(None, None, None);
    showing(&second, "$ ");
    Host::get().state().running = vec!["vim notes".to_owned()];
    window.close();
    let dialog = question(&window, "Close Window?");
    assert_eq!(
        dialog.body(),
        "Some commands are still running, closing this window will kill them and may lead to unexpected outcomes"
    );
    respond(&window, "_Cancel");
    drained();
    assert!(window.is_visible());
    window.close();
    question(&window, "Close Window?");
    respond(&window, "C_lose");
    until("the window closes", || !window.is_visible());
    closed();
}

/// A shell that exits closes its tab; the last tab closes the window.
fn shell_ends() {
    let (window, tab) = window();
    let second = window.add_tab(None, None, None);
    showing(&second, "$ ");
    typed(&second, "exit\n");
    until("the tab closes", || window.tab_view().n_pages() == 1);
    typed(&tab, "exit\n");
    until("the window closes", || !window.is_visible());
    closed();
}

/// A command's tab stays when it ends, read only, with the banner.
fn command_ends() {
    let application = registered();
    let window = Window::new(&application, &fresh_settings());
    let command = vec![
        "/bin/sh".to_owned(),
        "-c".to_owned(),
        "echo done-$((3*3))".to_owned(),
    ];
    let tab = window.add_tab(Some(PathBuf::from("/")), Some(command.clone()), Some("Job"));
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the command ends", || tab.ended());
    showing(&tab, "done-9");
    let opened = Host::get().state().opened.clone();
    assert_eq!(opened[0].command, command);
    assert_eq!(opened[0].directory, Some(PathBuf::from("/")));
    assert_eq!(tab.title(), "Job");
    let banner = part::<adw::Banner>(&tab, "banner");
    assert!(banner.is_revealed());
    assert_eq!(banner.title(), "<b>Read Only</b> \u{2014} Command exited");
    assert!(!tab.terminal().is_input_enabled());
    assert_eq!(window.tab_view().n_pages(), 1, "it stays");
    drawn_and_named(&window, "ended");
    // Closing an ended tab asks nothing.
    act(&window, "win.close-tab");
    until("the window closes", || !window.is_visible());
    closed();
}

/// A shell the service could not start leaves its tab with the reason,
/// which the journal says as a warning.
fn refused() {
    let application = registered();
    Host::get().state().refusal = Some("no shell today".to_owned());
    let window = Window::new(&application, &fresh_settings());
    let tab = window.add_tab(None, None, None);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the refusal", || tab.ended());
    let banner = part::<adw::Banner>(&tab, "banner");
    assert!(
        banner
            .title()
            .starts_with("<b>Failed to start</b> \u{2014} ")
    );
    assert!(
        banner.title().contains("no shell today"),
        "{}",
        banner.title()
    );
    let failure = journal::awaited(Sought::Failure("a shell could not be started"));
    assert_eq!(failure.priority, Priority::Warning);
    assert!(failure.text.contains("no shell today"), "{}", failure.text);
    assert!(!tab.closes_on_exit());
    assert_eq!(window.tab_view().n_pages(), 1);
    // The inspection of a tab that never started asks nothing.
    closed();
}

/// The tab a person meets where the Console runs in its app unit as a
/// file of the person's own describes it, not the image's: the service
/// refuses that Console with its own words, and the tab's banner shows
/// them, with no shell in it.
fn refused_drawn() {
    let application = registered();
    // The Console's own unit, as systemd's convention names an app's unit
    // (`app-<AppID>.service`) and the host service hands it.
    let console = "app-de.ts13.atomos.Console.service".to_owned();
    let own = Unit {
        id: console.clone(),
        load_state: LoadState::Loaded,
        active_state: ActiveState::Active,
        sub_state: "running".to_owned(),
        transient: false,
        fragment: format!("/home/person/.config/systemd/user/{console}"),
        drop_ins: Vec::new(),
    };
    let refusal = atomos_console_model::unit::console(&own, &console)
        .expect_err("a unit of the person's own file is refused");
    assert_eq!(
        refusal,
        atomos_console_model::unit::Refusal::NotInstalled(console)
    );
    Host::get().state().refusal = Some(said(&atomos_console_host::caller::Refusal::Unit(refusal)));
    let window = Window::new(&application, &fresh_settings());
    let tab = window.add_tab(None, None, Some("Shell"));
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the refusal", || tab.ended());
    let banner = part::<adw::Banner>(&tab, "banner");
    assert!(banner.is_revealed());
    let title = banner.title();
    assert!(
        title.starts_with("<b>Failed to start</b> \u{2014} ")
            && title.contains("the caller may not start a shell")
            && title.contains("is not the one the image installed"),
        "{title}"
    );
    assert!(Host::get().state().opened.is_empty(), "no shell is opened");
    drawn_and_named(&window, "refused");
    closed();
}

/// A service whose process the person's service manager places in any
/// unit but the image's own is asked for no shell, and the tab says why:
/// another unit, a transient one, one read from the person's own files, or
/// the image's changed by a drop-in of theirs.
fn impostors() {
    let application = registered();
    let installed = host::installed();
    let impostors = [
        Unit {
            id: "lane.service".to_owned(),
            ..installed.clone()
        },
        Unit {
            transient: true,
            ..installed.clone()
        },
        Unit {
            fragment: "/home/person/.config/systemd/user/atomos-console-host.service".to_owned(),
            ..installed.clone()
        },
        Unit {
            drop_ins: vec![
                "/home/person/.config/systemd/user/atomos-console-host.service.d/run.conf"
                    .to_owned(),
            ],
            ..installed
        },
    ];
    for unit in impostors {
        Host::get().state().unit = unit.clone();
        let window = Window::new(&application, &fresh_settings());
        let tab = window.add_tab(None, None, None);
        until("the refusal", || tab.ended());
        let banner = part::<adw::Banner>(&tab, "banner").title();
        assert!(
            banner.starts_with("<b>Failed to start</b> \u{2014} ")
                && banner.contains("is not the image&apos;s service"),
            "{unit:?}: {banner}"
        );
        assert!(
            Host::get().state().opened.is_empty(),
            "no shell is asked of {unit:?}"
        );
        closed();
    }
}

/// A command's end is said with its exit status where it ended other than
/// well: as its shell would say it, after an end of its terminal said it
/// ended, and where a job it left holds its terminal open -- the end of
/// the command, not of the terminal, ends the tab, and the terminal's end
/// after it leaves the status said.
fn ends_with_codes() {
    let application = registered();
    let window = Window::new(&application, &fresh_settings());
    // The command closes its terminal, and exits once the test saw the
    // terminal's end: the code comes after it.
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let seen = directory.path().join("seen");
    let closes_first = vec![
        "/bin/sh".to_owned(),
        "-c".to_owned(),
        // The terminal's end closes VTE's side, which hangs it up.
        format!(
            "trap '' HUP; exec </dev/null >/dev/null 2>&1; while [ ! -e '{}' ]; do sleep 0.05; done; exit 3",
            seen.display()
        ),
    ];
    let tab = window.add_tab(None, Some(closes_first), Some("First"));
    until("the terminal ends", || tab.ended());
    let banner = part::<adw::Banner>(&tab, "banner");
    assert_eq!(banner.title(), "<b>Read Only</b> \u{2014} Command exited");
    std::fs::write(&seen, "").expect("written");
    until("the code is said", || {
        banner.title() == "<b>Read Only</b> \u{2014} Command exited with code 3"
    });
    let released = directory.path().join("released");
    let leaves_a_job = vec![
        "/bin/sh".to_owned(),
        "-c".to_owned(),
        // The hangup ignored before the job starts, which inherits it; the
        // job holds the terminal until the test releases it.
        format!(
            "trap '' HUP; while [ ! -e '{}' ]; do sleep 0.05; done & echo left; kill -TERM $$",
            released.display()
        ),
    ];
    let tab = window.add_tab(None, Some(leaves_a_job), Some("Second"));
    showing(&tab, "left");
    until("the command's end ends the tab", || tab.ended());
    let banner = part::<adw::Banner>(&tab, "banner");
    let coded = "<b>Read Only</b> \u{2014} Command exited with code 143";
    assert_eq!(banner.title(), coded);
    assert!(!tab.terminal().is_input_enabled());
    let closed_terminal = std::rc::Rc::new(std::cell::Cell::new(false));
    tab.terminal().connect_eof({
        let closed_terminal = std::rc::Rc::clone(&closed_terminal);
        move |_| closed_terminal.set(true)
    });
    std::fs::write(&released, "").expect("written");
    until("the job's end closes the terminal", || {
        closed_terminal.get()
    });
    assert_eq!(banner.title(), coded, "the terminal's end says nothing new");
    closed();
}

/// An end of the shell said by another name than the service's is passed
/// over: by a stranger, and by anyone while the name's owner is not the
/// image's service; and one of another form than `Exited`'s by anyone. An
/// end of `Exited`'s form passed over is said in the journal as a notice.
/// Error guessing, forged senders and forms; oracle the tab's rule that an
/// end is taken from the owner it checked alone. Each forged end sets off a
/// check of the name's owner, and the tab is held not ended once that check
/// has been answered and run -- the form-less end, sent first by the same
/// sender, has been run before it.
fn stray_ends() {
    let (window, tab) = window();
    let unit = tab.unit().expect("its unit");
    let address = std::env::var("DBUS_SESSION_BUS_ADDRESS").expect("the harness's bus");
    let mut stranger =
        atomos_dbus::connection::Connection::open(&address, Timeout::Answer.duration())
            .expect("a connection");
    let end = atomos_dbus::message::Message::signal(
        atomos_console_model::interface::PATH,
        atomos_console_model::interface::INTERFACE,
        atomos_console_model::interface::EXITED_SIGNAL,
    )
    .and_then(|signal| signal.with_body(vec![unit.as_str().into(), 1_i32.into(), 9_i32.into()]))
    .expect("a signal");
    let formless = atomos_dbus::message::Message::signal(
        atomos_console_model::interface::PATH,
        atomos_console_model::interface::INTERFACE,
        atomos_console_model::interface::EXITED_SIGNAL,
    )
    .and_then(|signal| signal.with_body(vec![unit.as_str().into()]))
    .expect("a signal");
    let before = Host::get().state().described;
    stranger
        .send(&formless, Timeout::Answer.duration())
        .expect("sent");
    stranger
        .send(&end, Timeout::Answer.duration())
        .expect("sent");
    owner_checked_past(before);
    assert!(
        !tab.ended(),
        "an end a stranger says, in its form or another"
    );
    let passed_over = format!(
        "an end of a shell said by {}, not the service, is passed over",
        stranger.unique_name()
    );
    let stray = journal::awaited(Sought::Text(&passed_over));
    assert_eq!(stray.priority, Priority::Notice);
    let before = {
        let mut state = Host::get().state();
        state.unit = Unit {
            transient: true,
            ..host::installed()
        };
        state.described
    };
    stranger
        .send(&end, Timeout::Answer.duration())
        .expect("sent");
    owner_checked_past(before);
    assert!(!tab.ended(), "an end said while the owner is no image's");
    let unchecked = journal::awaited(Sought::Failure(
        "an end of a shell said by another name was not checked",
    ));
    assert_eq!(unchecked.priority, Priority::Notice);
    Host::get().state().unit = host::installed();
    typed(&tab, "exit\n");
    until("the window closes", || !window.is_visible());
    closed();
}

/// A service started again -- after a crash, or a restart -- has another
/// unique name: it is asked about a tab's shell, and believed on its
/// shell's end, once the check admits it; and not while it does not.
/// State transition through the service's restart; oracle the tab's rule
/// that a service is asked only once its owner is checked. While the check
/// refuses, the tab's own inspection -- `Tab::running`, which its timer
/// runs and whose answer alone sets a status -- is asked by the test and
/// answers nothing, so no inspection of the tab gives a status then.
fn restarted() {
    let application = registered();
    let window = Window::new(&application, &fresh_settings());
    let command = |word: &str| {
        vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            // The hangup ignored before the job starts, which inherits it.
            format!("trap '' HUP; sleep 5 & echo {word}; read -r line; exit 4"),
        ]
    };
    let first = window.add_tab(None, Some(command("first")), Some("First"));
    let second = window.add_tab(None, Some(command("second")), Some("Second"));
    showing(&first, "first");
    showing(&second, "second");
    Host::get().state().unit = Unit {
        transient: true,
        ..host::installed()
    };
    Host::get().restart();
    Host::get().state().status = Status::REMOTE;
    typed(&first, "x");
    let connection = application
        .dbus_connection()
        .expect("the Console's connection");
    let found = std::rc::Rc::new(std::cell::RefCell::new(None));
    glib::spawn_future_local({
        let (first, found) = (first.clone(), std::rc::Rc::clone(&found));
        async move {
            found.replace(Some(first.running(&connection).await));
        }
    });
    until("the tab's inspection answered", || found.borrow().is_some());
    assert_eq!(
        found.take(),
        Some(None),
        "no inspection from an owner the check refuses"
    );
    assert_eq!(
        first.status(),
        0,
        "no status from an owner the check refuses"
    );
    Host::get().state().unit = host::installed();
    typed(&first, "y");
    until("the status from the service started again", || {
        first.status() == Status::REMOTE
    });
    typed(&first, "\n");
    until("the first command ends", || first.ended());
    // The second tab still knows the service before: the end its shell's
    // new service says is checked, and taken.
    typed(&second, "\n");
    until("the second command ends", || second.ended());
    for tab in [&first, &second] {
        assert_eq!(
            part::<adw::Banner>(tab, "banner").title(),
            "<b>Read Only</b> \u{2014} Command exited with code 4"
        );
    }
    closed();
}

/// A tab closed while the owner of its service's name is checked asks for
/// no shell: one would start for nobody. State transition, closed during
/// the check; oracle the tab's rule. Held once the check has been answered
/// and run, and once more the service has answered behind anything the
/// check's end could have asked of it: an `Open` would have been answered
/// by then.
fn closed_while_checked() {
    let application = registered();
    let window = Window::new(&application, &fresh_settings());
    let before = Host::get().state().described;
    let tab = window.add_tab(None, None, Some("Gone"));
    // Once: the check begins, and its first answer is still to come.
    glib::MainContext::default().iteration(false);
    let view = window.tab_view();
    view.close_page(&view.page(&tab));
    until("the tab closes", || tab.root().is_none());
    owner_checked_past(before);
    host_answered_behind();
    assert!(
        Host::get().state().opened.is_empty(),
        "no shell for a closed tab"
    );
    closed();
}

/// A command that ends before its answer is read is said as ended all
/// the same, once its unit is known.
fn ended_before_answer() {
    let application = registered();
    Host::get().state().fault = Fault::AnswerAfterEnd;
    let window = Window::new(&application, &fresh_settings());
    let command = vec![
        "/bin/sh".to_owned(),
        "-c".to_owned(),
        "echo early; exit 5".to_owned(),
    ];
    let tab = window.add_tab(None, Some(command), Some("Early"));
    until("the command's end", || tab.ended());
    assert_eq!(
        part::<adw::Banner>(&tab, "banner").title(),
        "<b>Read Only</b> \u{2014} Command exited with code 5"
    );
    closed();
}

/// A directory whose name is no UTF-8 cannot be said to the service, nor
/// by it to systemd: the shell starts in the home rather than nowhere.
fn directory_in_no_utf8() {
    use std::os::unix::ffi::OsStrExt as _;
    let application = registered();
    let parent = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let directory = parent.path().join(std::ffi::OsStr::from_bytes(b"caf\xe9"));
    std::fs::create_dir(&directory).expect("made");
    let window = Window::new(&application, &fresh_settings());
    let tab = window.add_tab(Some(directory), None, Some("Latin-1"));
    showing(&tab, "$ ");
    assert_eq!(requested(1)[0].directory, None, "the home");
    closed();
}

/// A new tab or window starts in the selected tab's directory; the
/// overview makes tabs as well; the application's actions open windows.
fn tabs() {
    let (window, tab) = window();
    typed(&tab, "printf '\\033]7;file:///usr\\007'\n");
    until("the directory", || tab.subtitle() == "/usr");
    act(&window, "win.new-tab");
    assert_eq!(window.tab_view().n_pages(), 2);
    let second = window.selected_tab().expect("the new tab");
    showing(&second, "$ ");
    assert_eq!(
        second.title(),
        tab.title(),
        "it shows the title it opened from"
    );
    act(&window, "win.new-window");
    let application = APPLICATION.with(Clone::clone);
    until("the new window", || application.windows().len() == 2);
    let opened = requested(3);
    assert_eq!(
        opened[1].directory,
        Some(PathBuf::from("/usr")),
        "{opened:?}"
    );
    assert_eq!(opened[2].directory, Some(PathBuf::from("/usr")));
    // The overview's own New Tab button.
    let overview = part::<adw::TabOverview>(&window, "tab_overview");
    act(&overview, "overview.open");
    until("the overview opens", || overview.is_open());
    let content = overview.child().expect("the overview's content");
    descendants(overview.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .find(|button| {
            let icon = button.icon_name().or_else(|| {
                button
                    .child()
                    .and_downcast::<adw::ButtonContent>()
                    .map(|content| content.icon_name())
            });
            !button.is_ancestor(&content) && icon.as_deref() == Some("tab-new-symbolic")
        })
        .expect("the overview's New Tab")
        .emit_clicked();
    until("the overview's tab", || window.tab_view().n_pages() == 3);
    act(&overview, "overview.close");
    application.activate_action("new-tab", None);
    application.activate_action("new-window", None);
    drained();
    assert_eq!(application.windows().len(), 3);
    act(&window, "win.toggle-fullscreen");
    act(&window, "win.unfullscreen");
    act(&window, "win.fullscreen");
    act(&window, "win.toggle-fullscreen");
    closed();
}

/// A tab moves into a window of its own, and closes there as its shell
/// ends.
fn move_tab() {
    let (window, tab) = window();
    let second = window.add_tab(None, None, None);
    showing(&second, "$ ");
    act(&window, "tab.move-to-new-window");
    let application = APPLICATION.with(Clone::clone);
    assert_eq!(application.windows().len(), 2);
    assert_eq!(window.tab_view().n_pages(), 1);
    assert_eq!(window.selected_tab(), Some(tab));
    let moved = application
        .windows()
        .into_iter()
        .filter_map(|other| other.downcast::<Window>().ok())
        .find(|other| *other != window)
        .expect("the new window");
    assert_eq!(moved.selected_tab(), Some(second.clone()));
    typed(&second, "exit\n");
    until("the moved tab closes", || !moved.is_visible());
    closed();
}

/// The preferences change the settings every terminal draws by.
fn preferences() {
    let (window, tab) = window();
    let settings = window.settings();
    act(&window, "app.preferences");
    let dialog = window
        .visible_dialog()
        .and_downcast::<atomos_console::preferences::Preferences>()
        .expect("the preferences");
    let system = part::<adw::SwitchRow>(&dialog, "system_font");
    let custom = part::<adw::ActionRow>(&dialog, "custom_font");
    let label = part::<gtk::Label>(&dialog, "font_label");
    assert!(system.is_active());
    assert!(!custom.is_sensitive());
    assert_eq!(label.label(), "No Font Set");
    drawn_and_named(&window, "preferences");
    system.set_active(false);
    assert!(!settings.boolean(keys::USE_SYSTEM_FONT));
    assert!(custom.is_sensitive());
    settings
        .set_string(keys::CUSTOM_FONT, "Monospace Bold 15")
        .expect("written");
    drained();
    assert_eq!(label.label(), "Monospace Bold 15");
    let font = tab.terminal().font().expect("a font");
    assert_eq!(font.size(), 15 * gtk::pango::SCALE);
    let lines = part::<adw::SpinRow>(&dialog, "scrollback_lines");
    assert!((lines.value() - 10_000.0).abs() < 1e-9);
    lines.set_value(2000.0);
    assert_eq!(settings.int64(keys::SCROLLBACK_LINES), 2000);
    assert_eq!(tab.terminal().scrollback_lines(), 2000);
    part::<adw::SwitchRow>(&dialog, "unlimited_scrollback").set_active(true);
    assert!(settings.boolean(keys::IGNORE_SCROLLBACK_LIMIT));
    drained();
    assert!(!lines.is_sensitive());
    // VTE keeps "every line", -1, as the largest count it has.
    assert_eq!(tab.terminal().scrollback_lines(), i64::MAX);
    part::<adw::SwitchRow>(&dialog, "audible_bell").set_active(false);
    assert!(!tab.terminal().is_audible_bell());
    part::<adw::SwitchRow>(&dialog, "visual_bell").set_active(false);
    let rung = std::rc::Rc::new(std::cell::Cell::new(0));
    tab.connect_notify_local(
        Some("ringing"),
        glib::clone!(
            #[strong]
            rung,
            move |_, _| rung.set(rung.get() + 1)
        ),
    );
    // The terminal's bell, emitted as VTE emits it on reading a BEL; the
    // shell's own BEL reaches the tab in each_status_has_one_colour_and_one_icon.
    // Not written by the shell here: in one stage-2 run (2026-12-22) the
    // tab heard no bell for the BEL written here, the test passed all the
    // same, and the bell's refusal went unmeasured.
    tab.terminal().emit_by_name::<()>("bell", &[]);
    drained();
    assert_eq!(rung.get(), 0, "the visual bell is off");
    assert!(!tab.ringing());
    dialog.close();
    closed();
}

/// The rulebook's interaction patterns: the primary menu, the keys, the
/// breakpoints and the manual.
fn rulebook() {
    let application = APPLICATION.with(Clone::clone);
    let (_window, found) = conformance::violations(
        &PROGRAM,
        &application,
        &|| window().0,
        Path::new(env!("CARGO_MANIFEST_DIR")),
    );
    assert_eq!(found, Vec::<String>::new());
    // Its file action, Files's "Open in Console", reads and names an
    // action of the app's that takes the folders' URIs (decision 0329).
    assert_eq!(
        file_actions::violations(
            &application,
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("data/de.ts13.atomos.Console.desktop.in")
        ),
        Vec::<String>::new()
    );
    closed();
}

/// The shortcuts dialog shows every key of the whole table -- the kit's
/// common rows in the terminal's keyboard and the Console's own -- as the
/// application has them: Help on Ctrl+F1 among the kit's General rows, so
/// that F1 is left to the program in the terminal (the rulebook, R7.1).
/// Technique: golden of the dialog's tree; oracle: the table's first keys,
/// as GTK labels them, and the application's accelerators.
fn shortcuts() {
    let (window, _) = window();
    let application = APPLICATION.with(Clone::clone);
    application.activate_action("shortcuts", None);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let dialog = window
        .visible_dialog()
        .unwrap_or_else(|| panic!("no shortcuts dialog"));
    let tree = accessibility::tree(&dialog);
    accessibility::compare(&tree, &golden("shortcuts", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        application
            .accels_for_action("app.help")
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["<Control>F1"]
    );
    // The label after the row's title is its key.
    let help_key = tree
        .lines()
        .skip_while(|line| !line.ends_with("Label GtkLabel \"Show Help\" [named]"))
        .filter(|line| line.contains("Label GtkLabel"))
        .nth(1)
        .map(str::trim);
    assert_eq!(help_key, Some("Label GtkLabel \"Ctrl+F1\" [named]"));
    for row in shortcuts::table(&PROGRAM) {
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
    drained();
    closed();
}

/// The main window opens at the size the last one closed at, which the kit
/// keeps in the Console's settings (the rulebook, R23.13). Technique:
/// state transition, a window closed and one opened; oracle: the size the
/// first was closed at.
fn reopened() {
    let application = registered();
    let settings = fresh_settings();
    let opened = || {
        let window = Window::new(&application, &settings);
        window.add_tab(None, None, Some("Shell"));
        window.upcast::<gtk::Window>()
    };
    assert_eq!(
        window_state::reopened(&application, &settings, opened),
        Vec::<String>::new()
    );
    fresh_settings();
    program::set_settings(&application, &gio::Settings::new(settings::SCHEMA.word()));
    closed();
}

/// Verifies: R23.7. Technique: partition. Oracle: specification.
/// The window at 360 by 294 in every language the Console ships, its
/// shell showing its prompt, fits and draws nothing GTK or libadwaita
/// warns of (the test kit's `conformance::every_language`).
fn every_language() {
    let found = conformance::every_language(
        &PROGRAM,
        Path::new(env!("CARGO_MANIFEST_DIR")),
        Path::new(env!("CARGO_TARGET_TMPDIR")),
        &[("a shell", || window().0)],
    );
    closed();
    assert_eq!(found, Vec::<String>::new());
}

/// The committed resource is what GLib's compiler makes of its list.
fn compiled_resource() {
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("data/resources");
    atomos_desktop_testkit::compiled::resource(
        &data.join("de.ts13.atomos.Console.gresource.xml"),
        &data.join("console.gresource"),
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")),
    );
}

/// The committed compiled schema is what GLib's compiler makes of the
/// schema.
fn compiled_schema() {
    atomos_desktop_testkit::compiled::schemas(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("data"),
        &fixture("settings"),
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")),
    );
}

/// Every status icon the tabs show is in the program's resource.
fn icons() {
    atomos_console::resources::register().expect("registered");
    for icon in [
        "status-privileged-symbolic",
        "status-remote-symbolic",
        "status-playbox-symbolic",
        "status-regular-symbolic",
        "bell-outline-symbolic",
        "external-link-symbolic",
    ] {
        let path = format!(
            "{}/scalable/status/{icon}.svg",
            atomos_console::resources::ICONS
        );
        assert!(
            gio::resources_lookup_data(&path, gio::ResourceLookupFlags::NONE).is_ok(),
            "{path}"
        );
    }
}

/// A program's hyperlink and a pattern's link are found under the
/// pointer, named by the tooltip, readied for the context menu, and opened
/// on Ctrl and a click; one the model refuses is said.
fn links() {
    let (_, tab) = window();
    typed(
        &tab,
        "printf '\\033[H\\033[2J\\033]8;;https://example.org/x\\033\\\\link\\033]8;;\\033\\\\ www.example.com/path \\033]8;;file://elsewhere/etc\\033\\\\far\\033]8;;\\033\\\\ \\033]8;;X-Handler:run\\033\\\\handler\\033]8;;\\033\\\\ \\n'\n",
    );
    until("the links", || {
        screen(&tab).starts_with("link www.example.com/path far handler")
    });
    let (x, y) = cell(&tab, 1, 0);
    let link = tab.link_at(x, y).expect("a link").expect("read");
    assert_eq!(link.address(), "https://example.org/x");
    let (found_x, found_y) = cell(&tab, 8, 0);
    let found = tab
        .link_at(found_x, found_y)
        .expect("a link")
        .expect("read");
    assert_eq!(found.address(), "http://www.example.com/path");
    let (far_x, far_y) = cell(&tab, 27, 0);
    assert!(
        matches!(tab.link_at(far_x, far_y), Some(Err(_))),
        "another machine's file"
    );
    // A program's mark of a handler no pattern finds opens nothing.
    let (handler_x, handler_y) = cell(&tab, 32, 0);
    assert_eq!(
        tab.link_at(handler_x, handler_y),
        Some(Err(atomos_console_model::link::Refusal::Scheme(
            "x-handler:".to_owned()
        )))
    );
    let (empty_x, empty_y) = cell(&tab, 40, 5);
    assert!(tab.link_at(empty_x, empty_y).is_none());
    // The tooltip, as the pointer moves.
    tab.hovered(x, y);
    assert_eq!(
        tab.terminal().tooltip_text().as_deref(),
        Some("Ctrl-click to open:\nhttps://example.org/x")
    );
    controller::<gtk::EventControllerMotion>(&tab.terminal())
        .emit_by_name::<()>("motion", &[&empty_x, &empty_y]);
    assert_eq!(tab.terminal().tooltip_text(), None);
    // A press without Ctrl readies the menu's actions and leaves the click
    // to VTE.
    assert!(!tab.clicked(1, false, 1, x, y));
    act(&tab, "term.copy-link");
    let clipboard = tab.clipboard();
    let copied = std::rc::Rc::new(std::cell::RefCell::new(None));
    glib::spawn_future_local(glib::clone!(
        #[strong]
        clipboard,
        #[strong]
        copied,
        async move {
            copied.replace(clipboard.read_text_future().await.ok().flatten());
        }
    ));
    until("the copied link", || copied.borrow().is_some());
    assert_eq!(
        copied.borrow().as_deref().map(String::from),
        Some("https://example.org/x".to_owned())
    );
    // No app opens a link in the tests' session: the failure is said.
    act(&tab, "term.open-link");
    toasted(&tab, "Couldn't Open Link");
    assert!(tab.clicked(1, true, 1, x, y));
    assert!(
        tab.clicked(2, true, 1, far_x, far_y),
        "a refused link is said"
    );
    assert!(!tab.clicked(1, true, 1, empty_x, empty_y));
    assert!(
        !tab.clicked(3, true, 1, x, y),
        "the secondary button opens the menu"
    );
    assert!(!tab.clicked(1, true, 2, x, y), "a double click selects");
    // The gesture's own signal, as a press reaches it.
    controller::<gtk::GestureClick>(&tab.terminal())
        .emit_by_name::<()>("pressed", &[&1_i32, &empty_x, &empty_y]);
    // Ctrl and the wheel zoom; the wheel alone scrolls.
    let settings = fresh_settings();
    assert_eq!(tab.scrolled(false, 1.0), glib::Propagation::Proceed);
    assert_eq!(tab.scrolled(true, 0.0), glib::Propagation::Proceed);
    assert_eq!(tab.scrolled(true, -1.0), glib::Propagation::Stop);
    assert!((settings.double(keys::FONT_SCALE) - 1.1).abs() < 1e-9);
    assert_eq!(tab.scrolled(true, 1.0), glib::Propagation::Stop);
    assert!((settings.double(keys::FONT_SCALE) - 1.0).abs() < 1e-9);
    let scrolled = controller::<gtk::EventControllerScroll>(&tab.terminal())
        .emit_by_name::<bool>("scroll", &[&0.0_f64, &1.0_f64]);
    assert!(!scrolled, "without Ctrl the terminal scrolls");
    // A pattern PCRE2 refuses is left out; the five of upstream are not.
    assert_eq!(
        atomos_console::tab::compiled(&[("(", atomos_console_model::link::Flavour::AsIs)]).len(),
        0
    );
    assert_eq!(
        atomos_console::tab::compiled(&atomos_console_model::link::PATTERNS).len(),
        5
    );
    // So is a search's.
    tab.search_for(Some(&atomos_console_model::search::Search {
        pattern: "(".to_owned(),
        caseless: false,
    }));
    closed();
}

/// Show in Files opens the shell's directory, and says so where no app
/// does.
fn show_in_files() {
    let (_, tab) = window();
    typed(&tab, "printf '\\033]7;file:///usr\\007'\n");
    until("the directory", || {
        tab.directory() == Some(PathBuf::from("/usr"))
    });
    act(&tab, "term.show-in-files");
    toasted(&tab, "Couldn't Open Folder");
    // The same place by another address, and the program giving the title
    // the tab has, change nothing.
    let notified = std::rc::Rc::new(std::cell::Cell::new(0));
    for property in ["title", "subtitle", "tooltip"] {
        tab.connect_notify_local(
            Some(property),
            glib::clone!(
                #[strong]
                notified,
                move |_, _| notified.set(notified.get() + 1)
            ),
        );
    }
    // The terminal says each again, to the tab first, whose handlers were
    // connected first: the test waits for both, else it would find nothing
    // notified before the tab heard anything -- under load, the shell's
    // text is shown before the terminal says what changed.
    let heard: Vec<std::rc::Rc<std::cell::Cell<bool>>> = ["vte.cwd", "xterm.title"]
        .into_iter()
        .map(|property| {
            let said = std::rc::Rc::new(std::cell::Cell::new(false));
            tab.terminal().connect_termprop_changed(
                Some(property),
                glib::clone!(
                    #[strong]
                    said,
                    move |_, _| said.set(true)
                ),
            );
            said
        })
        .collect();
    let host = glib::host_name();
    typed(
        &tab,
        &format!("printf '\\033]7;file://{host}/usr\\007\\033]2;Shell\\007'; echo same-$((1+1))\n"),
    );
    // The typed line's echo shows the sum; the shell's answer, its value.
    showing(&tab, "same-2");
    until("the terminal says the place and the title again", || {
        heard.iter().all(|said| said.get())
    });
    drained();
    assert_eq!(
        (tab.title().as_str(), tab.subtitle().as_str()),
        ("Shell", "/usr")
    );
    assert_eq!(notified.get(), 0, "the same title and place notify nothing");
    closed();
}

/// Waits until a read of `clipboard`'s text of the test's own, begun after
/// the tab's paste began its read, has ended: the clipboard is this
/// process's own, whose reads `GTask` ends on the main context in the order
/// they began, so the paste's read has ended first, and the settling after
/// runs what it set off.
fn read_behind(clipboard: &gtk::gdk::Clipboard) {
    let read = std::rc::Rc::new(std::cell::Cell::new(false));
    let telling = std::rc::Rc::clone(&read);
    let clipboard = clipboard.clone();
    glib::spawn_future_local(async move {
        let _ = clipboard.read_text_future().await;
        telling.set(true);
    });
    until("the clipboard read behind the paste's", || read.get());
}

/// A clipboard that holds no text, or nothing, pastes nothing, and says
/// so. Partition of the clipboard's contents (an image, text that is none,
/// nothing); oracle the tab's paste rule. Each paste is let run to its end
/// -- a read of the clipboard behind its own -- before the next.
fn clipboard_without_text() {
    let (window, tab) = window();
    let clipboard = window.clipboard();
    let bytes = glib::Bytes::from_static(b"\x89PNG");
    let provider = gtk::gdk::ContentProvider::for_bytes("image/png", &bytes);
    clipboard.set_content(Some(&provider)).expect("set");
    act(&tab, "term.paste");
    toasted(&tab, "Couldn't Paste Text");
    let failure = journal::awaited(Sought::Failure("the clipboard could not be read"));
    assert_eq!(failure.priority, Priority::Info);
    // Text that is none pastes nothing.
    let nothing = gtk::gdk::ContentProvider::for_value(&None::<String>.to_value());
    clipboard.set_content(Some(&nothing)).expect("set");
    act(&tab, "term.paste");
    read_behind(&clipboard);
    clipboard
        .set_content(None::<&gtk::gdk::ContentProvider>)
        .expect("cleared");
    act(&tab, "term.paste");
    read_behind(&clipboard);
    closed();
}

/// Files dropped on the terminal are pasted as their paths, quoted; text
/// as it is; anything else is refused.
fn dropped() {
    let (_, tab) = window();
    typed(&tab, ": ");
    let files = gtk::gdk::FileList::from_array(&[
        gio::File::for_path("/tmp/a b"),
        gio::File::for_uri("sftp://elsewhere/x"),
    ]);
    assert!(tab.dropped(&files.to_value()));
    showing(&tab, ": '/tmp/a b' 'sftp://elsewhere/x' ");
    assert!(tab.dropped(&"dropped-text".to_value()));
    showing(&tab, "dropped-text");
    assert!(!tab.dropped(&7_i32.to_value()));
    let target = controller::<gtk::DropTarget>(&tab.terminal());
    let accepted = target.emit_by_name::<bool>(
        "drop",
        &[
            &glib::BoxedValue("dropped-again".to_value()),
            &0.0_f64,
            &0.0_f64,
        ],
    );
    assert!(accepted);
    closed();
}

/// An inspection the service refuses leaves the status as it was, and a
/// descriptor that is no terminal ends its tab. Error guessing, a refusal
/// and an answer of another form; oracle the tab's rule that only an
/// answer of the interface's form sets a status. Each is held once the
/// service has answered an inspection of the tab's in that state and the
/// tab has run the answer.
fn refusals() {
    let (window, tab) = window();
    let before = {
        let mut state = Host::get().state();
        state.inspect_refusal = Some("not now".to_owned());
        state.status = Status::REMOTE;
        state.inspected
    };
    typed(&tab, "echo refused\n");
    inspected_past(before);
    assert_eq!(tab.status(), 0);
    let before = {
        let mut state = Host::get().state();
        state.inspect_refusal = None;
        state.fault = Fault::Malformed;
        state.inspected
    };
    typed(&tab, "echo malformed\n");
    inspected_past(before);
    assert_eq!(tab.status(), 0, "an answer of another form is no status");
    let malformed = window.add_tab(None, None, Some("Malformed"));
    until("the malformed answer", || malformed.ended());
    let banner = part::<adw::Banner>(&malformed, "banner");
    assert!(banner.title().contains("no terminal"), "{}", banner.title());
    Host::get().state().fault = Fault::NoDescriptor;
    let bare = window.add_tab(None, None, Some("Bare"));
    until("the answer without a descriptor", || bare.ended());
    Host::get().state().fault = Fault::NoTerminal;
    let second = window.add_tab(None, Some(vec!["/bin/true".to_owned()]), Some("Null"));
    until("the tab without a terminal ends", || second.ended());
    closed();
}

/// A window without tabs, and one without an application, take their
/// actions and do nothing.
fn bare() {
    let application = registered();
    let window = Window::new(&application, &fresh_settings());
    for action in [
        "win.close-tab",
        "win.find",
        "tab.close",
        "tab.move-to-new-window",
    ] {
        act(&window, action);
    }
    assert_eq!(window.tab_view().n_pages(), 0);
    // The preferences are the Console's windows' only.
    atomos_console::preferences::present(window.upcast_ref());
    let plain = gtk::Window::new();
    let toplevels = gtk::Window::list_toplevels().len();
    atomos_console::preferences::present(&plain);
    drained();
    assert_eq!(
        gtk::Window::list_toplevels().len(),
        toplevels,
        "no dialog of its own"
    );
    window.visible_dialog().expect("the preferences").close();
    // A page that is no tab closes without a question.
    let page = window.tab_view().append(&gtk::Label::new(None));
    window.tab_view().close_page(&page);
    assert_eq!(window.tab_view().n_pages(), 0);
    assert_eq!(heading(&window).0, "Console");
    let orphan: Window = glib::Object::builder()
        .property("settings", fresh_settings())
        .build();
    act(&orphan, "win.new-window");
    act(&orphan, "win.new-tab");
    assert!(orphan.torn_off().is_none());
    let view = orphan.tab_view();
    view.emit_by_name::<()>("setup-menu", &[&view.page(&orphan.tabs()[0])]);
    act(&orphan, "tab.move-to-new-window");
    plain.destroy();
    orphan.destroy();
    // Settings without the keys of a window's size, given the kit as a
    // launch gives them, leave a window its template's size
    // (data/ui/window.ui).
    let application = APPLICATION.with(Clone::clone);
    program::set_settings(
        &application,
        &gio::Settings::new("org.gnome.desktop.a11y.interface"),
    );
    let kept = Window::new(&application, &fresh_settings());
    assert_eq!(kept.default_size(), (720, 480));
    kept.destroy();
    program::set_settings(&application, &gio::Settings::new(settings::SCHEMA.word()));
    closed();
}

/// Fullscreen and back, and a tab dragged out into a window of its own.
fn fullscreen() {
    let (window, _) = window();
    act(&window, "win.toggle-fullscreen");
    until("fullscreen", || window.is_fullscreen());
    act(&window, "win.unfullscreen");
    until("not fullscreen", || !window.is_fullscreen());
    act(&window, "win.fullscreen");
    until("fullscreen again", || window.is_fullscreen());
    act(&window, "win.toggle-fullscreen");
    until("not fullscreen again", || !window.is_fullscreen());
    let view = window.torn_off().expect("a window of its own");
    let application = APPLICATION.with(Clone::clone);
    assert_eq!(application.windows().len(), 2);
    assert_eq!(view.n_pages(), 0);
    closed();
}

/// The custom font is chosen in GTK's font dialog, which lists monospaced
/// families; cancelling it chooses nothing.
#[expect(
    deprecated,
    reason = "GtkFontDialog shows itself as a GtkFontChooserDialog without a portal"
)]
fn font_dialog() {
    let (window, _) = window();
    let settings = window.settings();
    settings
        .set_boolean(keys::USE_SYSTEM_FONT, false)
        .expect("written");
    act(&window, "app.preferences");
    let preferences = window.visible_dialog().expect("the preferences");
    let chooser = || {
        gtk::Window::list_toplevels()
            .into_iter()
            .find_map(|toplevel| toplevel.downcast::<gtk::FontChooserDialog>().ok())
    };
    act(&preferences, "prefs.select-font");
    until("the font dialog", || {
        chooser().is_some_and(|dialog| dialog.is_visible())
    });
    let dialog = chooser().expect("the font dialog");
    dialog.set_font("Monospace 13");
    dialog.emit_by_name::<()>(
        "response",
        &[&glib::translate::IntoGlib::into_glib(gtk::ResponseType::Ok)],
    );
    until("the font", || {
        settings.string(keys::CUSTOM_FONT) == "Monospace 13"
    });
    act(&preferences, "prefs.select-font");
    until("the font dialog again", || {
        chooser().is_some_and(|dialog| dialog.is_visible())
    });
    chooser().expect("the font dialog").emit_by_name::<()>(
        "response",
        &[&glib::translate::IntoGlib::into_glib(
            gtk::ResponseType::Cancel,
        )],
    );
    drained();
    assert_eq!(settings.string(keys::CUSTOM_FONT), "Monospace 13");
    // A custom font of neither family nor size is no font.
    settings
        .set_string(keys::CUSTOM_FONT, "Bold")
        .expect("written");
    assert_eq!(
        settings::font(&settings).to_string(),
        gtk::pango::FontDescription::from_string(&settings::system_font()).to_string()
    );
    assert_eq!(settings::or_fallback(""), settings::FALLBACK_FONT);
    assert_eq!(settings::or_fallback("Mono 9"), "Mono 9");
    preferences.close();
    closed();
}

/// The application's start, activation and failures, which the journal
/// says.
fn application_paths() {
    let application = registered();
    application::started(Err(glib::Error::new(gio::IOErrorEnum::Failed, "no bundle")));
    let unregistered =
        journal::awaited(Sought::Failure("the status icons could not be registered"));
    assert_eq!(unregistered.priority, Priority::Error);
    application::started(Ok(()));
    PROGRAM.translate_from(Path::new("in\0valid"));
    let unbound = journal::awaited(Sought::Failure("the translations could not be bound"));
    assert_eq!(unbound.priority, Priority::Warning);
    PROGRAM.translate_from(Path::new(program::LOCALE_DIRECTORY));
    application.activate();
    until("a window", || application.active_window().is_some());
    let first = application.active_window().expect("the window");
    application.activate();
    drained();
    assert_eq!(
        application.windows().len(),
        1,
        "activation shows the window open"
    );
    assert_eq!(application.active_window(), Some(first));
    closed();
}

/// A second launch is a remote instance: its command line opens in this
/// process's application -- a tab with --tab, a window else -- with its
/// title, directory and command.
fn remote() {
    let application = registered();
    let program = env!("CARGO_BIN_EXE_atomos-console");
    let launched = atomos_testkit::run::command(program)
        .args([
            "-T",
            "Remote",
            "--working-directory=share",
            "--",
            "/bin/sh",
            "-c",
            "echo remote-$((6*7)); sleep 30",
        ])
        .current_dir("/usr")
        .spawn()
        .expect("launched");
    until("the remote window", || !application.windows().is_empty());
    let window = application.windows()[0]
        .clone()
        .downcast::<Window>()
        .expect("a window");
    let tab = window.selected_tab().expect("its tab");
    showing(&tab, "remote-42");
    assert_eq!(tab.title(), "Remote");
    let opened = Host::get().state().opened.clone();
    assert_eq!(opened[0].directory, Some(PathBuf::from("/usr/share")));
    handed_on(launched);
    let tabbed = atomos_testkit::run::command(program)
        .args(["--tab", "--working-directory=/tmp"])
        .spawn()
        .expect("launched");
    until("the remote tab", || window.tab_view().n_pages() == 2);
    handed_on(tabbed);
    assert_eq!(requested(2)[1].directory, Some(PathBuf::from("/tmp")));
    closed();
}

/// Folders a launcher hands over the bus (`Open`, decision 0239) open a
/// tab each, in one new window, as upstream's `kgx_application_open` opens
/// them; a URI outside the file system, which has no path, opens none.
fn launched_folders() {
    let application = registered();
    let ask = |uris: &[String]| {
        activation::ask(
            PROGRAM.identifier.word(),
            Request::Open(uris),
            Some(activation::TOKEN),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    };
    ask(&["trash:///".to_owned()]);
    drained();
    assert!(application.windows().is_empty(), "a window for no folder");
    ask(&["/usr", "/tmp"].map(|folder| gio::File::for_path(folder).uri().to_string()));
    until("the window", || application.windows().len() == 1);
    let window = application.windows()[0]
        .clone()
        .downcast::<Window>()
        .expect("a window");
    until("a tab each", || window.tab_view().n_pages() == 2);
    let directories: Vec<Option<PathBuf>> = requested(2)
        .into_iter()
        .map(|request| request.directory)
        .collect();
    assert_eq!(
        directories,
        [Some(PathBuf::from("/usr")), Some(PathBuf::from("/tmp"))]
    );
    closed();
    // Files's "Open in Console" (decision 0329): the entry's file action
    // runs the app's own action with the folders' URIs, which opens them
    // as `Open` does -- a tab each, in one new window.
    let uris: Vec<String> = ["/srv", "/var"]
        .map(|folder| gio::File::for_path(folder).uri().to_string())
        .to_vec();
    let before = Host::get().state().opened.len();
    activation::ask(
        PROGRAM.identifier.word(),
        Request::Action {
            name: application::OPEN_FOLDERS,
            parameter: Some(&uris.to_variant()),
        },
        Some(activation::TOKEN),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the window", || application.windows().len() == 1);
    let window = application.windows()[0]
        .clone()
        .downcast::<Window>()
        .expect("a window");
    until("a tab each", || window.tab_view().n_pages() == 2);
    let directories: Vec<Option<PathBuf>> = requested(before + 2)
        .into_iter()
        .skip(before)
        .map(|request| request.directory)
        .collect();
    assert_eq!(
        directories,
        [Some(PathBuf::from("/srv")), Some(PathBuf::from("/var"))]
    );
    closed();
}

/// Waits until `launch`, a second instance, handed its command line on to
/// this process's and ended: on a thread, while this one runs the main
/// loop that answers it.
fn handed_on(launch: std::process::Child) {
    let waiting = std::thread::spawn(move || {
        let ended = ended(&launch, Timeout::Start);
        (ended, launch)
    });
    until("the second launch ends", || waiting.is_finished());
    let (ended, mut launch) = waiting.join().expect("the wait");
    assert!(ended.expect("waited for"), "the second launch did not end");
    assert!(
        atomos_testkit::run::reaped(&mut launch, atomos_testkit::timeout::Timeout::Answer)
            .expect("reaped")
            .success()
    );
}

/// The command's words after `--` are taken off before GLib reads the
/// options, and handed on as `--argv`; upstream's `-e` is left to GLib,
/// which refuses it.
fn command_line() {
    let words = |words: &[&str]| {
        words
            .iter()
            .map(|word| (*word).to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        application::arguments_of(&words(&[
            "atomos-console",
            "-T",
            "Job",
            "--",
            "vim",
            "/etc/hosts"
        ])),
        Ok(words(&[
            "atomos-console",
            "-T",
            "Job",
            "--argv=vim",
            "--argv=/etc/hosts"
        ]))
    );
    assert_eq!(
        application::arguments_of(&words(&["atomos-console", "--tab"])),
        Ok(words(&["atomos-console", "--tab"]))
    );
    assert_eq!(
        application::arguments_of(&words(&["atomos-console", "-e", "vim"])),
        Ok(words(&["atomos-console", "-e", "vim"]))
    );
}

/// The program prints its version, refuses `--command` without its
/// value, with upstream's message, and says a missing schema; without
/// its schema it still says its version (decision 0068), as the release
/// step asks it in the tree it was built in.
fn program() {
    let program = env!("CARGO_BIN_EXE_atomos-console");
    let empty = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let ran = |run: Run| {
        run.output()
            .unwrap_or_else(|error| panic!("{}", said(&error)))
    };
    let output = ran(Run::new(program).env("GSETTINGS_SCHEMA_DIR", empty.path()));
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains(settings::SCHEMA.word()));
    let unschemed = ran(Run::new(program)
        .env("GSETTINGS_SCHEMA_DIR", empty.path())
        .args(["--version"]));
    assert!(unschemed.status.success(), "{unschemed:?}");
    let output = ran(Run::new(program).args(["--version"]));
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).starts_with("atomos-console "));
    assert_eq!(
        unschemed.stdout, output.stdout,
        "the same line, schema or none"
    );
    let output = ran(Run::new(program).args(["--command"]));
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "Missing argument for --command\n"
    );
    let output = ran(Run::new(program).args(["--command=ls", "--", "vim"]));
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "Cannot use both --command and positional parameters\n"
    );
    // Upstream's `-e` is dropped (the port record's D1): neither the
    // pre-filter nor GLib's parser takes it.
    let output = ran(Run::new(program).args(["-e", "true"]));
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("Unknown option -e"),
        "{output:?}"
    );
}

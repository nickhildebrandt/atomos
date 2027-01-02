// SPDX-License-Identifier: GPL-3.0-or-later

//! The application run as the program runs it: its command line, its
//! window, its keys and shortcuts dialog, its about dialog and its
//! schema.

use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_kit::shortcuts;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::{accessibility, picture};
use atomos_journal::Priority;
use atomos_system_monitor::application::{self, PROGRAM};
use atomos_system_monitor::messages;
use atomos_system_monitor::settings;
use atomos_system_monitor::window;

use super::{drained, fixture, golden, registered, said, scratch, scripted, until};

/// The test that runs before any other gives the application its
/// settings, as a launch does.
pub(crate) fn unlaunched_tests() -> Vec<Test> {
    vec![Test::new(
        "before_the_command_line_nothing_opens",
        before_the_command_line,
    )]
}

/// The tests of this module.
pub(crate) fn application_tests() -> Vec<Test> {
    vec![
        Test::new("the_application_opens_one_window_and_quits", runs),
        Test::new(
            "a_setting_s_action_follows_its_key_in_the_next_window_after_one_closed",
            setting_action_after_a_window,
        ),
        Test::new("the_command_line_names_the_page_shown", page_options),
        Test::new("the_shortcuts_dialog_lists_every_key_set", shortcuts),
        Test::new("the_about_dialog_names_the_system_monitor", about),
        Test::new("the_keys_switch_the_pages", pages),
        Test::new("a_started_window_reads_at_once", started),
        Test::new("the_command_line_says_its_version", version),
        Test::new(
            "a_refused_translation_binding_keeps_english",
            refused_translations,
        ),
        Test::new("the_machine_is_read_from_its_root", machine),
        Test::new("the_command_line_without_settings_fails", without_settings),
        Test::ignored(
            "the_compiled_schema_fixture_is_glib_s",
            "an oracle: needs glib-compile-schemas, and the mechanism stage runs it",
            compiled_schema,
        ),
    ]
}

/// A window of `settings`, fed by the scripted machine: the main window as
/// the application makes it, not yet started.
fn main_window(application: &adw::Application, settings: &gio::Settings) -> window::Window {
    window::Window::new(
        application,
        settings,
        Some(Box::new(super::source::Scripted::new())),
    )
}

/// A key a window shows as its action, changed after a window closed, is
/// followed by the window opened next, and the application runs on
/// (camerafeatures' M22.181: the settings' own action outlived its
/// window).
fn setting_action_after_a_window() {
    let application = registered();
    let settings = super::fresh_settings();
    let key = settings::keys::CPU_SMOOTH_GRAPH;
    let first = main_window(&application, &settings);
    first.present();
    drained();
    first.close();
    first.destroy();
    let turned = !settings.boolean(key);
    settings
        .set_boolean(key, turned)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    let next = main_window(&application, &settings);
    next.present();
    drained();
    assert_eq!(next.action_state(key), Some(turned.to_variant()));
    settings
        .set_boolean(key, !turned)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert_eq!(next.action_state(key), Some((!turned).to_variant()));
    next.destroy();
    settings.reset(key);
    drained();
}

/// Before the command line is read, an activation opens no window.
fn before_the_command_line() {
    let application = registered();
    let before = application.windows().len();
    application.activate();
    drained();
    assert_eq!(application.windows().len(), before);
}

/// The application run as the program is, with `-f`: one window, on the
/// File Systems page without keeping it as the page to open at next (the
/// page a person turns to after is kept), which a second activation or
/// command line shows again; quitting closes it, and the run ends. `GApplication` runs once a
/// process, so this is the one test that runs it.
fn runs() {
    let application = registered();
    let left: Vec<String> = application
        .windows()
        .iter()
        .map(|window| format!("{} {:?}", window.type_().name(), window.title()))
        .collect();
    assert!(left.is_empty(), "windows left by earlier tests: {left:?}");
    let settings = super::fresh_settings();
    let seen = Rc::new(RefCell::new((0, 0)));
    let pages = Rc::new(RefCell::new(Vec::new()));
    let (held, held_pages) = (seen.clone(), pages.clone());
    let body = RefCell::new(Some(move |application: &adw::Application| {
        let window = application
            .active_window()
            .and_downcast::<window::Window>()
            .unwrap_or_else(|| panic!("no window"));
        let kept = || window.settings().string("current-tab").to_string();
        held_pages.borrow_mut().push((window.page(), kept()));
        WidgetExt::activate_action(&window, "win.show-page", Some(&"processes".to_variant()))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        held_pages.borrow_mut().push((window.page(), kept()));
        // A second start's command line, as GApplication hands it to the
        // running one: without an option the window is shown as it is, and
        // the page already shown, named, leaves the next turn kept.
        let commanded = |names: &[&str]| {
            let options = glib::VariantDict::new(None);
            for name in names {
                options.insert_value(name, &true.to_variant());
            }
            let line: gio::ApplicationCommandLine = glib::Object::builder()
                .property("options", options.end())
                .build();
            application.emit_by_name::<i32>("command-line", &[&line])
        };
        assert_eq!(commanded(&[]), 0);
        held_pages.borrow_mut().push((window.page(), kept()));
        assert_eq!(commanded(&["show-processes-tab"]), 0);
        WidgetExt::activate_action(&window, "win.show-page", Some(&"resources".to_variant()))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        held_pages.borrow_mut().push((window.page(), kept()));
        let first = application.windows().len();
        application.activate();
        drained();
        held.replace((first, application.windows().len()));
        application.activate_action("quit", None);
    }));
    let handler = application.connect_window_added(move |application, _| {
        if let Some(body) = body.borrow_mut().take() {
            let application = application.clone();
            glib::idle_add_local_once(move || body(&application));
        }
    });
    let code = application.run_with_args(&["atomos-system-monitor", "-f"]);
    application.disconnect(handler);
    assert_eq!(code, glib::ExitCode::SUCCESS);
    assert_eq!(*seen.borrow(), (1, 1));
    assert_eq!(
        *pages.borrow(),
        [
            ("disks".to_owned(), "resources".to_owned()),
            ("processes".to_owned(), "processes".to_owned()),
            ("processes".to_owned(), "processes".to_owned()),
            ("resources".to_owned(), "resources".to_owned()),
        ]
    );
    settings.reset("current-tab");
}

/// Each option names its page, upstream's first of several: Processes
/// before Resources before File Systems; none names none. GLib's parser
/// takes the page switches by the names and letters of the model's tree.
fn page_options() {
    assert_eq!(
        application::options()
            .into_iter()
            .map(|(name, short, _)| (name, short))
            .collect::<Vec<_>>(),
        [
            ("show-processes-tab", b'p'),
            ("show-resources-tab", b'r'),
            ("show-file-systems-tab", b'f'),
        ]
    );
    let helps: Vec<_> = application::options()
        .into_iter()
        .map(|(_, _, help)| help)
        .collect();
    assert_eq!(
        helps,
        [
            messages::OPTION_PROCESSES,
            messages::OPTION_RESOURCES,
            messages::OPTION_FILE_SYSTEMS,
        ]
    );
    let options = |names: &[&str]| {
        let dictionary = glib::VariantDict::new(None);
        for name in names {
            dictionary.insert_value(name, &true.to_variant());
        }
        application::page(&dictionary)
    };
    assert_eq!(options(&[]), None);
    assert_eq!(options(&["show-processes-tab"]), Some("processes"));
    assert_eq!(options(&["show-resources-tab"]), Some("resources"));
    assert_eq!(options(&["show-file-systems-tab"]), Some("disks"));
    assert_eq!(
        options(&["show-file-systems-tab", "show-resources-tab"]),
        Some("resources")
    );
    assert_eq!(
        options(&["show-resources-tab", "show-processes-tab"]),
        Some("processes")
    );
}

/// Every key of the whole table -- the kit's common rows and the System
/// Monitor's own -- is in the shortcuts dialog, as GTK names it.
fn shortcuts() {
    let application = registered();
    let window = scripted();
    application.activate_action("shortcuts", None);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let dialog = window
        .visible_dialog()
        .unwrap_or_else(|| panic!("no shortcuts dialog"));
    let tree = accessibility::tree(&dialog);
    accessibility::compare(&tree, &golden("shortcuts", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    for row in &shortcuts::table(&PROGRAM) {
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
    window.destroy();
}

/// The about dialog is the kit's, with the System Monitor's icon, which
/// the icon theme finds.
fn about() {
    let application = registered();
    let window = scripted();
    application.activate_action("about", None);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let dialog = window
        .visible_dialog()
        .and_downcast::<adw::AboutDialog>()
        .unwrap_or_else(|| panic!("no about dialog"));
    assert_eq!(dialog.application_name(), "System Monitor");
    assert_eq!(dialog.application_icon(), settings::SCHEMA.word());
    let theme = gtk::IconTheme::for_display(&WidgetExt::display(&window));
    for icon in [
        settings::SCHEMA.word(),
        "de.ts13.atomos.SystemMonitor-processes-symbolic",
        "de.ts13.atomos.SystemMonitor-resources-symbolic",
    ] {
        assert!(theme.has_icon(icon), "the icon theme finds {icon}");
    }
    dialog.close();
    drained();
    window.destroy();
}

/// Alt+1, Alt+2 and Alt+3 show the pages, as upstream's keys do, and the
/// page shown is the setting's.
fn pages() {
    let window = scripted();
    let application = registered();
    for (key, page) in [
        ("<Alt>2", "processes"),
        ("<Alt>3", "disks"),
        ("<Alt>1", "resources"),
    ] {
        let action = application
            .actions_for_accel(key)
            .first()
            .map_or_else(|| panic!("{key} sets no action"), ToString::to_string);
        let (name, target) = gio::Action::parse_detailed_name(&action)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        WidgetExt::activate_action(&window, &name, target.as_ref())
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        assert_eq!(window.page(), page);
        assert_eq!(window.settings().string("current-tab"), page);
    }
    window.destroy();
}

/// A window started as the application starts it reads at once and then
/// each period; its timer goes with it.
fn started() {
    let window = window::Window::new(
        &registered(),
        &super::fresh_settings(),
        Some(Box::new(super::source::Scripted::new())),
    );
    window.present();
    window.start();
    until("the first table is shown", || {
        !window.processes_page().rows().is_empty()
    });
    // Started again, as a second activation might: each timer replaced.
    window.start();
    window.destroy();
    drained();
}

/// Runs the program with `arguments` and the environment's schemas, or
/// those under `schemas`.
fn program(arguments: &[&str], schemas: Option<&Path>) -> std::process::Output {
    let run = atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-system-monitor"))
        .args(arguments)
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY");
    match schemas {
        Some(schemas) => run.env("GSETTINGS_SCHEMA_DIR", schemas),
        None => run,
    }
    .output()
    .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// `--version` prints the program's name and version, and opens nothing.
fn version() {
    let output = program(&["--version"], None);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).starts_with("atomos-system-monitor "));
}

/// The program without its schema says so and fails, before any window.
fn without_settings() {
    let empty = scratch("schemas-");
    let output = program(&[], Some(empty.path()));
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, b"");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(settings::SCHEMA.word()),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The committed compiled schema is what `glib-compile-schemas` makes of
/// the schema.
fn compiled_schema() {
    atomos_desktop_testkit::compiled::schemas(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("data"),
        &fixture("settings"),
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")),
    );
}

/// A directory the C library cannot take leaves the messages as written.
fn refused_translations() {
    PROGRAM.translate_from(Path::new("in\0valid"));
    assert_eq!(
        atomos_system_monitor::messages::translated(
            atomos_system_monitor::messages::SYSTEM_MONITOR
        ),
        "System Monitor"
    );
}

/// The machine's own root reads; a root without `/proc` reads as none; a
/// root whose firmware's word on the memory installed does not read --
/// udev's copy saying a size that is no number -- reads, that word said to
/// the journal and the memory said as what the system can use.
fn machine() {
    assert!(application::machine(Path::new("/")).is_some());
    let empty = scratch("root-");
    assert!(application::machine(empty.path()).is_none());
    let unread = scratch("root-");
    let lay = |path: &str, bytes: &[u8]| {
        let path = unread.path().join(path);
        std::fs::create_dir_all(path.parent().expect("a parent"))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        std::fs::write(&path, bytes).unwrap_or_else(|error| panic!("{}", said(&error)));
    };
    lay("etc/passwd", b"root:x:0:0:root:/root:/bin/bash\n");
    lay("proc/uptime", b"1000.50 3000.00\n");
    lay(
        atomos_hardware::installed::UDEV_COPY,
        b"E:MEMORY_DEVICE_0_SIZE=1M\nE:MEMORY_DEVICE_0_LOCATOR=DIMM 0\n",
    );
    assert!(application::machine(unread.path()).is_some());
    let warned = journal::awaited(Sought::Failure(
        "the memory installed could not be read, so the memory the system can use is said",
    ));
    assert_eq!(warned.priority, Priority::Warning);
}

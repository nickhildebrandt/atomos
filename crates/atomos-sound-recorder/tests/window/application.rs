// SPDX-License-Identifier: GPL-3.0-or-later

//! The application run as the program runs it: its command line, its
//! window, its menu's settings, its keys and shortcuts dialog, its styles
//! and translations, and its schema.

use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_kit::program;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::{accessibility, picture, translations};
use atomos_sound_recorder::application;
use atomos_sound_recorder::keys;
use atomos_sound_recorder::settings::{self, AudioChannel, AudioProfile, keys as setting};
use atomos_sound_recorder::window::Window;
use atomos_sound_recorder_model::profile::{Channels, Profile};

use super::{
    act, fixture, fresh_settings, golden, names, places, registered, said, scratch, settled, three,
    until, window,
};

/// The tests of this module.
pub(crate) fn application_tests() -> Vec<Test> {
    vec![
        Test::new(
            "before_the_command_line_nothing_opens",
            before_the_command_line,
        ),
        Test::new("the_application_opens_one_window_and_quits", runs),
        Test::new("the_menu_s_format_is_the_next_recording_s", formats),
        Test::new("the_shortcuts_dialog_lists_every_key_set", shortcuts),
        Test::new("no_key_of_the_system_is_taken", reserved_keys),
        Test::new("the_window_speaks_german", german),
        Test::new(
            "refused_translations_leave_the_messages_english",
            translations_refused,
        ),
        Test::new("the_dark_style_is_drawn", dark),
        Test::new("the_high_contrast_style_is_drawn", high_contrast),
        Test::new("the_command_line_says_its_version", version),
        Test::new("the_command_line_without_settings_fails", without_settings),
        Test::new("the_mirrored_enumerations_are_the_schema_s", enumerations),
        Test::ignored(
            "the_compiled_schema_fixture_is_glib_s",
            "an oracle: needs glib-compile-schemas, and the mechanism stage runs it",
            compiled_schema,
        ),
    ]
}

/// What a run saw of its windows.
#[derive(Debug, Default)]
struct Seen {
    /// The windows after the first activation and after a second.
    windows: (usize, usize),
}

/// Before the command line is read, an activation opens no window.
fn before_the_command_line() {
    let application = registered();
    let before = application.windows().len();
    application.activate();
    settled();
    assert_eq!(application.windows().len(), before);
}

/// The application run as the program is: one window, which a second
/// activation shows again; quitting closes it, and the run ends.
fn runs() {
    let application = registered();
    let left: Vec<String> = application
        .windows()
        .iter()
        .map(|window| {
            format!(
                "{} {:?} {}",
                window.type_().name(),
                window.title(),
                window.is_visible()
            )
        })
        .collect();
    assert!(left.is_empty(), "windows left by earlier tests: {left:?}");
    let seen = Rc::new(RefCell::new(Seen::default()));
    let held = seen.clone();
    let body = RefCell::new(Some(move |application: &adw::Application| {
        let first = application.windows().len();
        application.activate();
        settled();
        held.borrow_mut().windows = (first, application.windows().len());
        application.activate_action("quit", None);
    }));
    let handler = application.connect_window_added(move |application, _| {
        if let Some(body) = body.borrow_mut().take() {
            let application = application.clone();
            glib::idle_add_local_once(move || body(&application));
        }
    });
    let code = application.run_with_args(&["atomos-sound-recorder"]);
    application.disconnect(handler);
    assert_eq!(code, glib::ExitCode::SUCCESS);
    assert_eq!(seen.borrow().windows, (1, 1));
}

/// The main menu's formats and channels write the settings, and the next
/// recording is in them.
fn formats() {
    let settings = fresh_settings();
    let root = scratch("formats-");
    let places = places(root.path());
    let window = window(&places);
    act(&window, "win.audio-profile", Some(&"flac".to_variant()));
    act(&window, "win.audio-channel", Some(&"mono".to_variant()));
    assert_eq!(settings.string(setting::AUDIO_PROFILE), "flac");
    assert_eq!(window.audio_profile(), AudioProfile::Flac);
    assert_eq!(window.audio_channel(), AudioChannel::Mono);
    super::recording::started(&window);
    act(&window, "recorder.stop", None);
    until("the recording is listed", || names(&window).len() == 1);
    let recording = &window.recordings().recordings()[0];
    assert_eq!(recording.profile(), Some(Profile::Flac));
    settings.reset(setting::AUDIO_PROFILE);
    settings.reset(setting::AUDIO_CHANNEL);
    window.destroy();
}

/// Every accelerator the table sets is the application's, and every key
/// the dialog shows is in it.
fn shortcuts() {
    let application = registered();
    let root = scratch("shortcuts-");
    let window = window(&places(root.path()));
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
            let set: Vec<String> = application
                .accels_for_action(action)
                .iter()
                .map(ToString::to_string)
                .collect();
            assert_eq!(set, row.keys, "{action}");
        }
        if row.shown.is_some() {
            let first = row
                .keys
                .first()
                .unwrap_or_else(|| panic!("a row without keys"));
            let (key, modifiers) = gtk::accelerator_parse(*first)
                .unwrap_or_else(|| panic!("{first} is no accelerator"));
            let label = gtk::accelerator_get_label(key, modifiers);
            assert!(
                tree.contains(&label.escape_default().to_string()),
                "{first} ({label}) is not in the dialog"
            );
        }
    }
    dialog.close();
    settled();
    window.destroy();
}

/// No accelerator is one the desktop keeps: Alt+Tab, Alt+F4, or one with
/// Super.
fn reserved_keys() {
    for row in keys::TABLE {
        for written in row.keys {
            let (key, modifiers) = gtk::accelerator_parse(*written)
                .unwrap_or_else(|| panic!("{written} is no accelerator"));
            let alt = modifiers == gtk::gdk::ModifierType::ALT_MASK;
            assert!(
                !(alt && (key == gtk::gdk::Key::Tab || key == gtk::gdk::Key::F4)),
                "{written}"
            );
            assert!(
                !modifiers.intersects(
                    gtk::gdk::ModifierType::SUPER_MASK | gtk::gdk::ModifierType::META_MASK
                ),
                "{written}"
            );
        }
    }
}

/// The list in German: its picture and its tree.
fn german() {
    let compiled = translations::compiled(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("po/de.po"),
        atomos_sound_recorder::messages::DOMAIN,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    application::translate_from(compiled.path());
    let root = scratch("german-");
    let places = places(root.path());
    three(&places);
    let window = window(&places);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    settled();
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

/// A directory the C library cannot take leaves the messages as written.
fn translations_refused() {
    application::translate_from(Path::new("in\0valid"));
    assert_eq!(
        atomos_sound_recorder::messages::translated(
            atomos_sound_recorder::messages::SOUND_RECORDER
        ),
        "Sound Recorder"
    );
}

/// The list, a row open, drawn in a style, compared with its golden.
fn drawn_in(topic: &str) {
    let root = scratch("styled-");
    let places = places(root.path());
    three(&places);
    let window: Window = window(&places);
    let interview = super::row(&window, "Interview");
    interview.activate();
    until("the waveform is read", || {
        !interview.recording().peaks().is_empty()
    });
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    settled();
    let drawn = picture::rendered(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    window.destroy();
    picture::compare(&drawn, &golden(topic, "window.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// The dark style.
fn dark() {
    let styles = adw::StyleManager::default();
    styles.set_color_scheme(adw::ColorScheme::ForceDark);
    settled();
    assert!(styles.is_dark());
    drawn_in("dark");
    styles.set_color_scheme(adw::ColorScheme::Default);
    settled();
}

/// The high contrast style, the waveform's unplayed bars stronger.
fn high_contrast() {
    // Without a portal, libadwaita reads the desktop's own setting.
    let settings = gio::Settings::new("org.gnome.desktop.a11y.interface");
    settings
        .set_boolean("high-contrast", true)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    settled();
    assert!(adw::StyleManager::default().is_high_contrast());
    drawn_in("high-contrast");
    settings.reset("high-contrast");
    settled();
}

/// Runs the program with `arguments` and the environment's schemas, or
/// those under `schemas`.
fn program(arguments: &[&str], schemas: Option<&Path>) -> std::process::Output {
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_atomos-sound-recorder"));
    command
        .args(arguments)
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY");
    if let Some(schemas) = schemas {
        command.env("GSETTINGS_SCHEMA_DIR", schemas);
    }
    command
        .output()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// `--version` prints the program's name and version, and opens nothing.
fn version() {
    let output = program(&["--version"], None);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).starts_with("atomos-sound-recorder "));
}

/// The program without its schema says so and fails, before any window.
fn without_settings() {
    let empty = scratch("schemas-");
    let output = program(&[], Some(empty.path()));
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, b"");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(settings::SCHEMA),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The nicks of the program's mirror of an enumeration, in order.
fn nicks<T: glib::prelude::StaticType>() -> Vec<String> {
    let class = glib::EnumClass::with_type(T::static_type())
        .unwrap_or_else(|| panic!("{} is no enumeration", T::static_type()));
    class
        .values()
        .iter()
        .map(|value| value.nick().to_owned())
        .collect()
}

/// The nicks of the enumeration `identifier` in `schema`, in order.
fn schema_nicks(schema: &str, identifier: &str) -> Vec<String> {
    let start = schema
        .find(&format!("<enum id=\"{identifier}\">"))
        .unwrap_or_else(|| panic!("no enum {identifier}"));
    let body = &schema[start
        ..schema[start..]
            .find("</enum>")
            .map_or(schema.len(), |end| start + end)];
    body.split("nick=\"")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .map(ToOwned::to_owned)
        .collect()
}

/// The model's profiles and channels are the schema's nicks, in its order
/// (the rulebook, R8.1).
fn enumerations() {
    let schema = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("data/de.ts13.atomos.SoundRecorder.gschema.xml"),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        nicks::<AudioProfile>(),
        schema_nicks(&schema, "de.ts13.atomos.SoundRecorder.AudioProfile")
    );
    assert_eq!(
        nicks::<AudioChannel>(),
        schema_nicks(&schema, "de.ts13.atomos.SoundRecorder.AudioChannel")
    );
    // Each mirrored value is the model's of the same place.
    let profiles = [
        AudioProfile::Vorbis,
        AudioProfile::Opus,
        AudioProfile::Flac,
        AudioProfile::Mp3,
    ];
    assert_eq!(profiles.map(Profile::from), Profile::ALL);
    let channels = [AudioChannel::Stereo, AudioChannel::Mono];
    assert_eq!(channels.map(Channels::from), Channels::ALL);
    assert_eq!(Profile::from(AudioProfile::default()), Profile::default());
    assert_eq!(Channels::from(AudioChannel::default()), Channels::default());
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

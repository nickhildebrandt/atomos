// SPDX-License-Identifier: GPL-3.0-or-later

//! The application run as the program runs it: its command line, its
//! window, its shortcuts dialog, its styles and translations, and its
//! schema.

use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_kit::{program, shortcuts};
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::{accessibility, picture, translations, window_state};
use atomos_sound_recorder::application;
use atomos_sound_recorder::preferences::{self, Choice};
use atomos_sound_recorder::settings::{
    self, AudioChannel, AudioProfile, AudioQuality, keys as key,
};
use atomos_sound_recorder::window::Window;
use atomos_sound_recorder_model::location;
use atomos_sound_recorder_model::profile::{Channels, Profile, Quality};

use super::{
    drained, fixture, fresh_settings, golden, places, registered, said, scratch, three, until,
    window,
};

/// The tests of this module.
pub(crate) fn application_tests() -> Vec<Test> {
    vec![
        Test::new(
            "before_the_command_line_nothing_opens",
            before_the_command_line,
        ),
        Test::new("the_application_opens_one_window_and_quits", runs),
        Test::new(
            "the_main_window_opens_at_the_size_the_last_one_closed_at",
            reopened,
        ),
        Test::new("the_shortcuts_dialog_lists_every_key_set", shortcuts),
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
        Test::new("the_settings_are_read_as_the_recorder_needs", read_settings),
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
    drained();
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
        drained();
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

/// Every key of the table is in the shortcuts dialog, as GTK names it.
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
    for row in &shortcuts::table(&application::PROGRAM) {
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

/// A window closed at a size leaves it in the settings, and the window
/// opened next opens at it (the rulebook, R23.13): the kit's, through the
/// Sound Recorder's own window.
fn reopened() {
    let application = registered();
    let root = scratch("reopened-");
    let places = places(root.path());
    let settings = fresh_settings();
    assert_eq!(
        window_state::reopened(&application, &settings, || {
            Window::new(&application, &settings, &places, super::TONE).upcast()
        }),
        Vec::<String>::new()
    );
    fresh_settings();
}

/// The list in German: its picture and its tree.
fn german() {
    let compiled = translations::compiled(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("po/de.po"),
        atomos_sound_recorder::messages::DOMAIN,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    application::PROGRAM.translate_from(compiled.path());
    let root = scratch("german-");
    let places = places(root.path());
    three(&places);
    let window = window(&places);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    let drawn = picture::rendered(&window);
    let tree = accessibility::tree(&window);
    window.destroy();
    application::PROGRAM.translate_from(Path::new(program::LOCALE_DIRECTORY));
    let drawn = drawn.unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden("german", "window.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    accessibility::compare(&tree, &golden("german", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// A directory the C library cannot take leaves the messages as written.
fn translations_refused() {
    application::PROGRAM.translate_from(Path::new("in\0valid"));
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
    drained();
    let drawn = picture::rendered(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    window.destroy();
    picture::compare(&drawn, &golden(topic, "window.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// The dark style.
fn dark() {
    let styles = adw::StyleManager::default();
    styles.set_color_scheme(adw::ColorScheme::ForceDark);
    drained();
    assert!(styles.is_dark());
    drawn_in("dark");
    styles.set_color_scheme(adw::ColorScheme::Default);
    drained();
}

/// The high contrast style, the waveform's unplayed bars stronger.
fn high_contrast() {
    // Without a portal, libadwaita reads the desktop's own setting.
    let settings = gio::Settings::new("org.gnome.desktop.a11y.interface");
    settings
        .set_boolean("high-contrast", true)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert!(adw::StyleManager::default().is_high_contrast());
    drawn_in("high-contrast");
    settings.reset("high-contrast");
    drained();
}

/// Runs the program with `arguments` and the environment's schemas, or
/// those under `schemas`.
fn program(arguments: &[&str], schemas: Option<&Path>) -> std::process::Output {
    let run = atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-sound-recorder"))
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
    assert_eq!(
        nicks::<AudioQuality>(),
        schema_nicks(&schema, "de.ts13.atomos.SoundRecorder.AudioQuality")
    );
    // Each mirrored value is the model's of the same place.
    let profiles = [
        AudioProfile::Vorbis,
        AudioProfile::Opus,
        AudioProfile::Flac,
        AudioProfile::Mp3,
    ];
    assert_eq!(profiles.map(Profile::from), Profile::ALL);
    let qualities = [
        AudioQuality::Speech,
        AudioQuality::Standard,
        AudioQuality::High,
    ];
    assert_eq!(qualities.map(Quality::from), Quality::ALL);
    // The preferences' rows choose among exactly the schema's values.
    let sorted = |choice: Choice| {
        let mut nicks: Vec<String> = choice.nicks.iter().map(ToString::to_string).collect();
        nicks.sort();
        nicks
    };
    let mut profiles_nicks = nicks::<AudioProfile>();
    profiles_nicks.sort();
    let mut channels_nicks = nicks::<AudioChannel>();
    channels_nicks.sort();
    let mut quality_nicks = nicks::<AudioQuality>();
    quality_nicks.sort();
    assert_eq!(sorted(preferences::FORMAT), profiles_nicks);
    assert_eq!(sorted(preferences::QUALITY), quality_nicks);
    assert_eq!(sorted(preferences::CHANNELS), channels_nicks);
    assert_eq!(Profile::from(AudioProfile::default()), Profile::default());
    assert_eq!(Quality::from(AudioQuality::default()), Quality::default());
    assert_eq!(AudioChannel::default(), AudioChannel::Automatic);
}

/// The channels follow the microphone where they are automatic, and the
/// choice otherwise; the profile is read by its nick; the folder is the
/// default where none is chosen or the chosen one is not of this computer.
fn read_settings() {
    for (count, channels) in [
        (None, Channels::Mono),
        (Some(1), Channels::Mono),
        (Some(2), Channels::Stereo),
        (Some(4), Channels::Mono),
    ] {
        assert_eq!(
            AudioChannel::Automatic.resolved(count),
            channels,
            "{count:?}"
        );
        assert_eq!(AudioChannel::Mono.resolved(count), Channels::Mono);
        assert_eq!(AudioChannel::Stereo.resolved(count), Channels::Stereo);
    }
    let settings = fresh_settings();
    assert_eq!(settings::audio_profile(&settings), AudioProfile::Opus);
    settings
        .set_string(key::AUDIO_PROFILE, "mp3")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(settings::audio_profile(&settings), AudioProfile::Mp3);
    assert_eq!(
        settings::microphone(&settings),
        (String::new(), String::new())
    );
    let default = location::default(
        glib::user_special_dir(glib::UserDirectory::Music).as_deref(),
        &glib::home_dir(),
    );
    assert!(default.ends_with("Recordings"));
    assert_eq!(settings::recordings_folder(&settings), default);
    let chosen = scratch("folder-");
    settings
        .set_string(
            key::RECORDINGS_FOLDER,
            &gio::File::for_path(chosen.path()).uri(),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(settings::recordings_folder(&settings), chosen.path());
    settings
        .set_string(key::RECORDINGS_FOLDER, "atomos-test:///elsewhere")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        settings::recordings_folder(&settings),
        default,
        "a folder of no path is no folder of this computer"
    );
    fresh_settings();
}

/// The committed compiled schema is what `glib-compile-schemas` makes of
/// the schema.
fn compiled_schema() {
    let directory = scratch("schemas-");
    let status = atomos_testkit::run::command("/usr/bin/glib-compile-schemas")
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

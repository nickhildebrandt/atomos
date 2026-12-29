// SPDX-License-Identifier: GPL-3.0-or-later

//! The preferences beyond the format: the session's microphones offered
//! and chosen, one unplugged kept as the choice, the level measured only
//! while the dialog shows, and the folder of recordings chosen, refused
//! and reset, the list following it; the quality FLAC needs not and the
//! folder as a person sees them; the microphones in German too.

use std::path::Path;

use adw::prelude::*;
use atomos_desktop_kit::program;
use atomos_desktop_testkit::chooser::Chooser;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::translations;
use atomos_desktop_testkit::wait::ran_for;
use atomos_desktop_testkit::{accessibility, layout, picture};
use atomos_microphones::Microphones;
use atomos_microphones::choice::Unavailable;
use atomos_sound_recorder::application;
use atomos_sound_recorder::devices::Devices;
use atomos_sound_recorder::places::Places;
use atomos_sound_recorder::preferences::Preferences;
use atomos_sound_recorder::settings::keys;
use atomos_sound_recorder::window::Window;

use super::recording::{finished, started};
use super::{
    DAY, Plugged, act, asked, descendants, drained, file, fresh_settings, golden, kept_tone, made,
    names, no_source, places, posted, provider, row, said, scratch, silence, three, unreadable,
    until, window, window_with,
};

/// The tests of this module.
pub(crate) fn preferences_tests() -> Vec<Test> {
    vec![
        Test::new(
            "the_preferences_offer_the_session_s_microphones",
            microphones_offered,
        ),
        Test::new(
            "the_microphones_are_offered_in_german_by_the_desktop_s_nouns",
            german_microphones,
        ),
        Test::new(
            "without_a_sound_server_the_default_alone_is_offered",
            unanswered,
        ),
        Test::new(
            "the_level_is_measured_only_while_the_preferences_show",
            metered,
        ),
        Test::new("the_folder_is_chosen_and_the_list_follows_it", relocated),
        Test::new("the_quality_is_not_offered_for_flac", lossless_drawn),
        Test::new(
            "the_preferences_show_the_folder_and_its_reset",
            folder_drawn,
        ),
    ]
}

/// The built-in microphone: one channel, the default.
const BUILT_IN: Plugged = Plugged {
    default: true,
    ..Plugged::microphone("alsa_input.pci.analog-mono", "Built-in Audio", 1)
};

/// A headset of two channels.
const HEADSET: Plugged = Plugged::microphone("alsa_input.usb.headset", "Headset", 2);

/// The monitor of the speakers, which is no microphone.
const MONITOR: Plugged = Plugged {
    monitor: true,
    ..Plugged::microphone(
        "alsa_output.pci.analog-stereo.monitor",
        "Monitor of Speakers",
        2,
    )
};

/// The preferences shown over `window`, as the menu shows them.
fn preferences_shown(window: &Window) -> Preferences {
    super::registered().activate_action("preferences", None);
    drained();
    window
        .visible_dialog()
        .and_downcast::<Preferences>()
        .unwrap_or_else(|| panic!("no preferences"))
}

/// The labels of the microphone row's items.
fn microphone_labels(preferences: &Preferences) -> Vec<String> {
    let model = preferences
        .microphone_row()
        .model()
        .and_downcast::<gtk::StringList>()
        .unwrap_or_else(|| panic!("the row's items are strings"));
    (0..model.n_items())
        .filter_map(|position| model.string(position))
        .map(String::from)
        .collect()
}

/// The default first, then the microphones by name, no monitor; a choice
/// written at once; the one chosen kept, said not connected, while it is
/// unplugged; a change from elsewhere shown.
fn microphones_offered() {
    let settings = fresh_settings();
    let root = scratch("microphones-");
    let window = window_with(&places(root.path()), &[HEADSET, BUILT_IN, MONITOR]);
    until("the microphones are found", || {
        window.microphones().found().len() == 3
    });
    let preferences = preferences_shown(&window);
    let row = preferences.microphone_row();
    assert_eq!(row.title(), "Input Device");
    assert_eq!(
        microphone_labels(&preferences),
        ["Default Microphone", "Built-in Audio", "Headset"]
    );
    assert_eq!(row.selected(), 0);
    assert_eq!(
        preferences.offered()[2],
        (HEADSET.name.to_owned(), HEADSET.description.to_owned())
    );
    row.set_selected(2);
    drained();
    assert_eq!(
        settings.get::<(String, String)>(keys::MICROPHONE),
        (HEADSET.name.to_owned(), HEADSET.description.to_owned())
    );
    provider::plug(&[BUILT_IN]);
    until("the headset is unplugged", || {
        window.microphones().found().len() == 1
    });
    drained();
    assert_eq!(
        microphone_labels(&preferences),
        [
            "Default Microphone",
            "Built-in Audio",
            "Headset (not connected)"
        ]
    );
    assert_eq!(row.selected(), 2, "the choice stays");
    row.set_selected(0);
    drained();
    assert_eq!(
        settings.get::<(String, String)>(keys::MICROPHONE),
        (String::new(), String::new())
    );
    assert_eq!(
        microphone_labels(&preferences),
        ["Default Microphone", "Built-in Audio"]
    );
    row.set_selected(1);
    drained();
    assert_eq!(
        settings.get::<(String, String)>(keys::MICROPHONE),
        (BUILT_IN.name.to_owned(), BUILT_IN.description.to_owned())
    );
    settings
        .set(keys::MICROPHONE, ("", ""))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert_eq!(row.selected(), 0, "the default chosen elsewhere shows");
    settings
        .set(keys::MICROPHONE, (BUILT_IN.name, BUILT_IN.description))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert_eq!(row.selected(), 1, "a change from elsewhere shows");
    preferences.close();
    drained();
    fresh_settings();
    window.destroy();
}

/// In German the row is the desktop's input device, the default its
/// default microphone, and an unplugged choice said not connected: the
/// words Settings and the Camera show.
fn german_microphones() {
    let compiled = translations::compiled(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("po/de.po"),
        atomos_sound_recorder::messages::DOMAIN,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    application::PROGRAM.translate_from(compiled.path());
    let settings = fresh_settings();
    let root = scratch("german-microphones-");
    let window = window_with(&places(root.path()), &[HEADSET, BUILT_IN]);
    until("the microphones are found", || {
        window.microphones().found().len() == 2
    });
    let preferences = preferences_shown(&window);
    let row = preferences.microphone_row();
    let title = row.title();
    let offered = microphone_labels(&preferences);
    row.set_selected(2);
    drained();
    provider::plug(&[BUILT_IN]);
    until("the headset is unplugged", || {
        window.microphones().found().len() == 1
    });
    drained();
    let unplugged = microphone_labels(&preferences);
    preferences.close();
    drained();
    window.destroy();
    application::PROGRAM.translate_from(Path::new(program::LOCALE_DIRECTORY));
    settings
        .set(keys::MICROPHONE, ("", ""))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    fresh_settings();
    assert_eq!(title, "Eingabeger\u{e4}t");
    assert_eq!(offered, ["Standardmikrofon", "Built-in Audio", "Headset"]);
    assert_eq!(
        unplugged,
        [
            "Standardmikrofon",
            "Built-in Audio",
            "Headset (nicht verbunden)"
        ]
    );
}

/// A sound server that does not answer lists nothing: the default alone
/// is offered.
fn unanswered() {
    provider::refuse(true);
    fresh_settings();
    let root = scratch("unanswered-");
    let asked = provider::starts();
    let window = window_with(&places(root.path()), &[BUILT_IN]);
    // The refusal comes over the window's own connection, after the window
    // shows: awaited, never a pause (the flake hunt, 2026-12-21).
    until("the server's refusal", || {
        window.unavailable() == Some(Unavailable::NoSoundServer)
    });
    assert_eq!(window.microphones().found(), Vec::new());
    assert_eq!(provider::starts(), asked + 1, "the window's one start");
    let preferences = preferences_shown(&window);
    assert_eq!(microphone_labels(&preferences), ["Default Microphone"]);
    // The tests' server takes its clients again, for the tests after this
    // one.
    provider::refuse(false);
    preferences.close();
    drained();
    window.destroy();
}

/// The level runs while the preferences show, from the microphone a
/// recording would capture, anew where the choice changes; it stops as
/// they close. A source that cannot be made measures nothing, and what
/// the pipeline says beside a level is passed or journaled.
fn metered() {
    fresh_settings();
    let root = scratch("metered-");
    let window = window_with(&places(root.path()), &[BUILT_IN]);
    // Microphones of the dialog's own, which the window follows too:
    // whatever handlers are left on them are the dialog's.
    let microphones = Microphones::new();
    microphones.start(provider::socket());
    until("the microphones are found", || {
        microphones.found().len() == 1
    });
    let devices = Devices {
        source: kept_tone,
        sink: silence,
        server: provider::socket,
    };
    let preferences = Preferences::new(&window.settings(), &microphones, devices);
    assert!(!preferences.measuring(), "nothing before it shows");
    let _ = asked();
    preferences.present(Some(&window));
    until("the meter runs", || preferences.measuring());
    until("the level moves", || preferences.level().value() > 0.0);
    assert_eq!(asked(), [None], "the default's level");
    // Beside the levels: another element's message, and a failure.
    posted(|source| {
        gstreamer::message::Element::builder(gstreamer::Structure::new_empty("atomos-test"))
            .src(source)
            .build()
    });
    posted(|source| {
        gstreamer::message::Error::builder(gstreamer::CoreError::Failed, "a test fails")
            .src(source)
            .build()
    });
    drained();
    assert!(
        preferences.measuring(),
        "what it says beside a level stops nothing"
    );
    preferences.microphone_row().set_selected(1);
    until("the meter runs anew", || {
        preferences.measuring() && asked().contains(&Some(BUILT_IN.name.to_owned()))
    });
    // Another microphone plugged in: the one measured goes on.
    provider::plug(&[BUILT_IN, HEADSET]);
    until("the headset is found", || microphones.found().len() == 2);
    drained();
    assert_eq!(asked(), [], "the meter is not started again");
    assert!(preferences.measuring());
    assert!(
        listened(&microphones, &window.settings()),
        "the dialog follows them while it lives"
    );
    preferences.close();
    drained();
    assert!(!preferences.measuring(), "it stops as the dialog closes");
    assert!(preferences.level().value() <= 0.0);
    // Gone, it leaves nothing on the window's settings and microphones.
    let gone = preferences.downgrade();
    drop(preferences);
    drained();
    assert!(gone.upgrade().is_none(), "the dialog is let go");
    assert!(
        !listened(&microphones, &window.settings()),
        "no handler of its is left"
    );
    // A source that cannot be made, and one that cannot start.
    for source in [no_source as fn(Option<&str>) -> _, unreadable] {
        let broken = Devices {
            source,
            sink: silence,
            server: provider::socket,
        };
        let refused = Preferences::new(&window.settings(), &microphones, broken);
        refused.present(Some(&window));
        // A window in which a meter that could start would.
        ran_for(std::time::Duration::from_millis(250));
        assert!(!refused.measuring());
        refused.close();
        drained();
    }
    microphones.stop();
    fresh_settings();
    window.destroy();
}

/// Whether a handler follows `microphones`, or `settings`' microphone
/// key, as the preferences do.
fn listened(microphones: &Microphones, settings: &gio::Settings) -> bool {
    let changed = |object: &glib::Object| {
        glib::subclass::SignalId::lookup("changed", object.type_())
            .unwrap_or_else(|| panic!("{} has changed", object.type_()))
    };
    glib::signal::signal_has_handler_pending(
        microphones,
        changed(microphones.upcast_ref()),
        None,
        true,
    ) || glib::signal::signal_has_handler_pending(
        settings,
        changed(settings.upcast_ref()),
        Some(glib::Quark::from_str(keys::MICROPHONE)),
        true,
    )
}

/// The labels under `preferences`, its toasts among them.
fn toasts(preferences: &Preferences) -> Vec<String> {
    descendants(preferences.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
        .map(|label| label.label().to_string())
        .collect()
}

/// A folder chosen is the list's at once, the reset button shown; one of
/// no path is refused in a toast; a dismissed chooser changes nothing; a
/// deletion of the folder left is undone there, unlisted; a recording made
/// while the folder changes stays in its own, unlisted; reset, the
/// default is the folder again.
fn relocated() {
    let settings = fresh_settings();
    let root = scratch("relocated-");
    let places = places(root.path());
    three(&places);
    let elsewhere = scratch("relocated-elsewhere-");
    let other = Places::new(elsewhere.path().to_owned(), places.cache().to_owned());
    made(&other, "Elsewhere", 5, DAY);
    let window = window(&places);
    act(&row(&window, "Lecture"), "recording.delete", None);
    let preferences = preferences_shown(&window);
    let folder = preferences.folder_row();
    let default = atomos_sound_recorder::settings::recordings_folder(&settings);
    assert_eq!(
        folder.subtitle().as_deref(),
        Some(default.display().to_string().as_str())
    );
    assert!(!preferences.reset_button().is_visible());
    // The chooser, GTK's own without a portal: dismissed, nothing changes.
    super::part::<gtk::Button>(&preferences, "choose_folder").emit_clicked();
    let chooser = Chooser::only();
    assert_eq!(
        chooser.window().title().as_deref(),
        Some("Recordings Folder")
    );
    chooser.answered(gtk::ResponseType::DeleteEvent);
    preferences.folder_chosen(Err(glib::Error::new(
        gtk::DialogError::Dismissed,
        "dismissed",
    )));
    assert_eq!(settings.string(keys::RECORDINGS_FOLDER), "");
    preferences.folder_chosen(Ok(gio::File::for_uri("atomos-test:///elsewhere")));
    until("the refusal is said", || {
        toasts(&preferences)
            .iter()
            .any(|label| label.contains("on this computer"))
    });
    assert_eq!(settings.string(keys::RECORDINGS_FOLDER), "");
    preferences.folder_chosen(Ok(gio::File::for_path(elsewhere.path())));
    until("the list is the other folder's", || {
        names(&window) == ["Elsewhere"]
    });
    assert_eq!(
        folder.subtitle().as_deref(),
        Some(elsewhere.path().display().to_string().as_str())
    );
    assert!(preferences.reset_button().is_visible());
    window.relocate();
    assert_eq!(
        names(&window),
        ["Elsewhere"],
        "the same folder changes nothing"
    );
    act(&window, "win.undo", Some(&0_u64.to_variant()));
    assert_eq!(names(&window), ["Elsewhere"], "undone where it was");
    assert!(file(&places, "Lecture").exists());
    preferences.close();
    drained();
    // A recording made while the folder changes is kept in its own.
    started(&window);
    settings
        .set_string(
            keys::RECORDINGS_FOLDER,
            &gio::File::for_path(places.recordings()).uri(),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    act(&window, "recorder.stop", None);
    finished(&window);
    until("the list is the first folder's", || {
        names(&window).len() == 3
    });
    drained();
    assert!(elsewhere.path().join("Recording 1.opus").exists());
    assert_eq!(names(&window), ["Interview", "Lecture", "Recording 1"]);
    let preferences = preferences_shown(&window);
    preferences.reset_button().emit_clicked();
    drained();
    assert_eq!(settings.string(keys::RECORDINGS_FOLDER), "");
    assert!(!preferences.reset_button().is_visible());
    preferences.close();
    drained();
    fresh_settings();
    window.destroy();
}

/// The folder every picture of the preferences shows: the same in every
/// run, not the default, which is the machine's music folder.
const SHOWN_FOLDER: &str = "file:///srv/atomos-test/Recordings";

/// The preferences shown over a window of `settings`, its folder
/// [`SHOWN_FOLDER`], the level measured.
fn shown(window: &Window, settings: &gio::Settings) -> Preferences {
    settings
        .set_string(keys::RECORDINGS_FOLDER, SHOWN_FOLDER)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let preferences = preferences_shown(window);
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    // The test tone's level is the same each tenth of a second.
    until("the level shows", || preferences.level().value() > 0.0);
    preferences
}

/// The window's picture and the preferences' tree compared with the
/// goldens of `topic`, and no control of the preferences unnamed.
fn preferences_drawn(window: &Window, preferences: &Preferences, topic: &str) {
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden(topic, "window.png"))
        .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
    let tree = accessibility::tree(preferences);
    accessibility::compare(&tree, &golden(topic, "tree.txt"))
        .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
    assert_eq!(
        accessibility::unnamed(preferences),
        Vec::<String>::new(),
        "{topic}"
    );
}

/// FLAC chosen: the quality row is out of reach, as FLAC keeps every
/// sample, as a person sees it.
fn lossless_drawn() {
    let root = scratch("lossless-drawn-");
    let window = window(&places(root.path()));
    let settings = window.settings();
    settings
        .set_string(keys::AUDIO_PROFILE, "flac")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let preferences = shown(&window, &settings);
    let [(format, _), (quality, _), _] = preferences.rows();
    assert_eq!(format.selected(), 1, "FLAC");
    assert!(!quality.is_sensitive());
    preferences_drawn(&window, &preferences, "preferences-flac");
    preferences.close();
    drained();
    fresh_settings();
    window.destroy();
}

/// The whole of the preferences, down to the folder of the recordings, one
/// not the default, with the button that resets it, as a person sees them.
fn folder_drawn() {
    let root = scratch("folder-drawn-");
    let window = window(&places(root.path()));
    // Tall enough for the whole of the preferences: nothing scrolled, no
    // scroll indicator that fades on a timer.
    assert_eq!(layout::fits(&window, 780, 720), Vec::<String>::new());
    let preferences = shown(&window, &window.settings());
    assert_eq!(
        preferences.folder_row().subtitle().as_deref(),
        Some("/srv/atomos-test/Recordings")
    );
    assert!(preferences.reset_button().is_visible());
    preferences_drawn(&window, &preferences, "preferences-location");
    preferences.close();
    drained();
    fresh_settings();
    window.destroy();
}

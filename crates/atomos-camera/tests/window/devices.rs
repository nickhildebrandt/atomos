// SPDX-License-Identifier: GPL-3.0-or-later

//! The cameras: followed as they are plugged in and out, switched and
//! drawn as they are, the last one opened again, and the microphone a
//! video records from.

use adw::prelude::*;
use atomos_camera::devices;
use atomos_camera::settings::keys;
use atomos_camera_model::capture::State;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_journal::Priority;
use atomos_microphones::choice::Unavailable;

use super::{
    Answers, BACK, FRONT, Plugged, Sends, TESTED, USB, act, closed, drawn_and_named,
    fresh_settings, opened, opened_with, part, places, provider, said, scratch, streaming, until,
};

/// The tests of this module.
pub(crate) fn devices_tests() -> Vec<Test> {
    vec![
        Test::new("cameras_plugged_in_and_out_are_followed", plugged),
        Test::new("the_switch_shows_the_next_camera_and_keeps_it", switched),
        Test::new(
            "the_menu_of_the_cameras_shows_where_more_than_two_are_connected",
            menu_drawn,
        ),
        Test::new(
            "a_camera_mounted_turned_is_shown_upright_and_unmirrored",
            turned_drawn,
        ),
        Test::new("the_last_camera_is_opened_again", last),
        Test::new(
            "the_session_s_microphone_names_itself_a_production",
            microphone,
        ),
        Test::new("the_session_s_speaker_names_itself_an_event_sound", speaker),
        Test::new("a_missing_sound_server_lists_no_microphone", unlisted),
        Test::new(
            "a_camera_whose_source_cannot_say_what_its_stream_is_is_refused_with_a_sentence",
            foreign,
        ),
        Test::new(
            "a_code_s_sheet_closes_and_its_code_is_forgotten_when_its_camera_is_gone",
            code_gone_with_its_camera,
        ),
    ]
}

/// Verifies: R15.3. Technique: state-transition. Oracle: specification.
///
/// A code's sheet open when its camera is unplugged: the page that says no
/// camera is found shows without it, and the code read is forgotten, so
/// that nothing copies or opens what a camera gone read.
fn code_gone_with_its_camera() {
    let root = scratch("code-gone-");
    let settings = fresh_settings();
    settings
        .set_string(keys::CAPTURE_MODE, "qr-detection")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let camera = Plugged {
        sends: Sends::Link,
        ..USB
    };
    let window = opened_with(
        places(root.path()),
        &[camera],
        Answers::Granted,
        TESTED,
        &settings,
    );
    streaming(&window);
    until("the code is read", || window.code().is_some());
    let sheet: adw::BottomSheet = part(&window, "code_sheet");
    assert!(sheet.is_open());
    provider::plug(&[]);
    until("no camera is left", || window.state() == State::Absent);
    assert!(!sheet.is_open());
    assert_eq!(window.code(), None);
    closed(&window);
}

/// Verifies: R22.22. Technique: fault-injection. Oracle: specification. Escape: ESC-17.
///
/// A camera whose source is not `pipewiresrc` -- it takes neither the
/// `client-name` nor the `stream-properties` its stream would say what it
/// is by -- is not played unnamed: the Camera says in the journal, as an
/// error, which property the source lacks and why it matters, and shows
/// the failure's page, the camera left as the one chosen. No hardware and
/// no session manager take part: the refusal is the Camera's own.
fn foreign() {
    let root = scratch("foreign-");
    let camera = Plugged {
        sends: Sends::Foreign,
        ..Plugged::camera("foreign", "Foreign Camera")
    };
    let window = opened_with(
        places(root.path()),
        &[camera],
        Answers::Granted,
        TESTED,
        &fresh_settings(),
    );
    until("the camera is refused", || window.state() == State::Failed);
    assert_eq!(window.page(), "failed");
    assert!(window.pipeline().is_none());
    assert_eq!(window.current().as_deref(), Some("foreign"));
    let refusal = journal::awaited(Sought::Text(
        "the camera could not be shown: the camera's source, a GstBin, takes no client-name, \
         which PipeWire's source takes: its stream cannot say that it is a camera's video capture, by \
         which PipeWire's session manager finds it the camera; the system's GStreamer plugin of \
         PipeWire is to be mended, which nothing in the Camera can do",
    ));
    assert_eq!(refusal.priority, Priority::Error);
    assert_eq!(
        refusal.message.map(|message| message.name),
        Some("camera-failed")
    );
    closed(&window);
}

/// No camera, then one plugged in, a second beside it, the shown one
/// unplugged and the last one too.
fn plugged() {
    let root = scratch("plugged-");
    let window = opened(places(root.path()), &[]);
    until("no camera is listed", || window.state() == State::Absent);
    let switch: gtk::Button = part(&window, "switch_button");
    provider::plug(&[USB]);
    streaming(&window);
    assert_eq!(window.current().as_deref(), Some(USB.name));
    assert!(!switch.is_visible());
    // A device of no PipeWire properties is no camera the model lists.
    let nameless = Plugged::camera("", "Nameless");
    provider::plug(&[USB, FRONT, nameless]);
    until("both are listed", || window.cameras().len() == 2);
    assert_eq!(window.current().as_deref(), Some(USB.name));
    assert!(switch.is_visible());
    assert!(switch.is_sensitive(), "the switch follows its action");
    provider::plug(&[FRONT]);
    until("the front camera shows", || {
        window.current().as_deref() == Some(FRONT.name)
    });
    streaming(&window);
    provider::plug(&[]);
    until("no camera is left", || window.state() == State::Absent);
    assert_eq!(window.page(), "absent");
    assert!(window.pipeline().is_none());
    closed(&window);
}

/// The switch shows the cameras in the model's order, front first, and
/// the settings keep the one shown.
fn switched() {
    let root = scratch("switched-");
    let settings = fresh_settings();
    let window = opened_with(
        places(root.path()),
        &[USB, BACK, FRONT],
        Answers::Granted,
        TESTED,
        &settings,
    );
    streaming(&window);
    let keys_of = |window: &atomos_camera::window::Window| {
        window
            .cameras()
            .into_iter()
            .map(|camera| camera.key)
            .collect::<Vec<_>>()
    };
    assert_eq!(keys_of(&window), [FRONT.name, BACK.name, USB.name]);
    assert_eq!(window.current().as_deref(), Some(FRONT.name));
    act(&window, "win.switch-camera", None);
    streaming(&window);
    assert_eq!(window.current().as_deref(), Some(BACK.name));
    assert_eq!(settings.string(keys::LAST_CAMERA), BACK.name);
    closed(&window);
}

/// The front, the back and a USB camera connected: the front one shows,
/// mirrored, and at the bottom right the button that opens the menu of the
/// cameras in place of the switch two cameras have, as a person sees them.
fn menu_drawn() {
    let root = scratch("menu-drawn-");
    let window = opened(places(root.path()), &[FRONT, BACK, USB]);
    assert_eq!(window.current().as_deref(), Some(FRONT.name));
    let menu: gtk::MenuButton = part(&window, "camera_button");
    assert!(menu.is_visible() && menu.is_sensitive());
    assert_eq!(menu.tooltip_text().as_deref(), Some("Select Camera"));
    assert!(!part::<gtk::Button>(&window, "switch_button").is_visible());
    drawn_and_named(&window, "cameras");
    closed(&window);
}

/// The back camera, mounted a quarter turn, switched to: shown upright and
/// not mirrored, as a person sees it.
fn turned_drawn() {
    let root = scratch("turned-drawn-");
    let window = opened(places(root.path()), &[FRONT, BACK]);
    act(&window, "win.switch-camera", None);
    streaming(&window);
    assert_eq!(window.current().as_deref(), Some(BACK.name));
    let viewfinder: gtk::Picture = part(&window, "viewfinder");
    assert!(!viewfinder.has_css_class("mirrored"));
    drawn_and_named(&window, "back-camera");
    closed(&window);
}

/// The camera last shown is shown again, not the front one.
fn last() {
    let root = scratch("last-");
    let settings = fresh_settings();
    settings
        .set_string(keys::LAST_CAMERA, USB.name)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = opened_with(
        places(root.path()),
        &[FRONT, USB],
        Answers::Granted,
        TESTED,
        &settings,
    );
    streaming(&window);
    assert_eq!(window.current().as_deref(), Some(USB.name));
    closed(&window);
}

/// The session's microphone is `pulsesrc`, named to the sound server as a
/// production with the app's icon, recording from the source of the name
/// asked for, or the default's where none is.
fn microphone() {
    use gstreamer::prelude::*;
    let named = devices::microphone(Some("alsa_input.usb-headset.mono-fallback"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        named.property::<Option<String>>("device").as_deref(),
        Some("alsa_input.usb-headset.mono-fallback")
    );
    let source = devices::microphone(None).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(source.property::<Option<String>>("device"), None);
    assert_eq!(
        source.factory().map(|factory| factory.name().to_string()),
        Some("pulsesrc".to_owned())
    );
    let properties = source.property::<gstreamer::Structure>("stream-properties");
    assert_eq!(
        properties.get::<String>("media.role").ok().as_deref(),
        Some("production")
    );
    assert_eq!(
        properties
            .get::<String>("application.icon_name")
            .ok()
            .as_deref(),
        Some(atomos_camera::settings::SCHEMA.word())
    );
}

/// The session's speaker is `pulsesink`, named to the sound server as an
/// event sound with the app's icon.
fn speaker() {
    use gstreamer::prelude::*;
    let sink = devices::speaker().unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        sink.factory().map(|factory| factory.name().to_string()),
        Some("pulsesink".to_owned())
    );
    let properties = sink.property::<gstreamer::Structure>("stream-properties");
    assert_eq!(
        properties.get::<String>("media.role").ok().as_deref(),
        Some("event")
    );
    assert_eq!(
        properties
            .get::<String>("application.icon_name")
            .ok()
            .as_deref(),
        Some(atomos_camera::settings::SCHEMA.word())
    );
}

/// Where no sound server listens, no microphone is listed -- the
/// preferences offer the default alone -- and none can be found.
fn unlisted() {
    let microphones = atomos_microphones::Microphones::new();
    microphones
        .start(std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("atomos-no-such-socket"));
    until("the microphones are found unlistable", || {
        microphones.unavailable() == Some(Unavailable::NoSoundServer)
    });
    let (offered, _) = microphones.items("", "", atomos_camera::messages::translated);
    assert_eq!(offered.len(), 1, "the default alone");
    microphones.stop();
}

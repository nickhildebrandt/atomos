// SPDX-License-Identifier: GPL-3.0-or-later

//! The cameras: followed as they are plugged in and out, switched, the
//! last one opened again, and the microphone a video records from.

use adw::prelude::*;
use atomos_camera::devices;
use atomos_camera::settings::keys;
use atomos_camera_model::capture::State;
use atomos_desktop_testkit::harness::Test;
use atomos_microphones::choice::Unavailable;

use super::{
    Answers, BACK, FRONT, Plugged, Sends, TESTED, USB, act, closed, fresh_settings, opened,
    opened_with, part, places, provider, said, scratch, streaming, until,
};

/// The tests of this module.
pub(crate) fn devices_tests() -> Vec<Test> {
    vec![
        Test::new("cameras_plugged_in_and_out_are_followed", plugged),
        Test::new("the_switch_shows_the_next_camera_and_keeps_it", switched),
        Test::new("the_last_camera_is_opened_again", last),
        Test::new(
            "the_session_s_microphone_names_itself_a_production",
            microphone,
        ),
        Test::new("the_session_s_speaker_names_itself_an_event_sound", speaker),
        Test::new("a_missing_sound_server_lists_no_microphone", unlisted),
        Test::new(
            "a_camera_whose_source_takes_no_client_name_streams",
            foreign,
        ),
    ]
}

/// A camera whose source is not `pipewiresrc` -- it takes no
/// `client-name` -- streams all the same.
fn foreign() {
    let root = scratch("foreign-");
    let camera = Plugged {
        sends: Sends::Foreign,
        ..Plugged::camera("foreign", "Foreign Camera")
    };
    let window = opened(places(root.path()), &[camera]);
    streaming(&window);
    assert_eq!(window.current().as_deref(), Some("foreign"));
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

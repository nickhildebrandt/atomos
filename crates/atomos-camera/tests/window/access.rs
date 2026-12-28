// SPDX-License-Identifier: GPL-3.0-or-later

//! The camera asked for: what the portal answers and the pages it leads to,
//! the remote handed to the provider, and a provider or a camera that
//! fails.

use adw::prelude::*;
use atomos_camera::devices::Devices;
use atomos_camera::messages::{self, translated};
use atomos_camera_model::capture::State;
use atomos_camera_model::orientation::{Orientation, Rotation};
use atomos_desktop_testkit::harness::Test;

use super::{
    Answers, FRONT, Plugged, Sends, TESTED, asked_turn, closed, drawn_and_named, fresh_settings,
    opened, opened_with, part, places, provider, scratch, streaming, turn, until,
};

/// The tests of this module.
pub(crate) fn access_tests() -> Vec<Test> {
    vec![
        Test::new("a_granted_camera_is_shown_in_the_viewfinder", granted),
        Test::new("a_refused_camera_shows_the_permission_page", refused),
        Test::new("no_camera_listed_shows_the_absent_page", absent),
        Test::new(
            "a_bus_without_the_portal_shows_the_failure_page",
            portal_absent,
        ),
        Test::new("a_failing_portal_shows_the_failure_page", failing),
        Test::new("a_malformed_response_shows_the_failure_page", malformed),
        Test::new(
            "a_remote_without_a_descriptor_shows_the_failure_page",
            undescribed,
        ),
        Test::new(
            "a_remote_that_is_no_handle_shows_the_failure_page",
            unhandled,
        ),
        Test::new(
            "a_provider_that_cannot_start_shows_the_failure_page",
            unstarted,
        ),
        Test::new(
            "a_missing_provider_or_one_past_the_portal_shows_the_failure_page",
            unprovided,
        ),
        Test::new(
            "a_provider_another_window_follows_shows_the_failure_page",
            followed,
        ),
        Test::new(
            "a_portal_that_fails_after_its_answer_keeps_the_answer",
            contradicted,
        ),
        Test::new(
            "a_window_closed_before_its_cameras_are_listed_starts_none",
            early,
        ),
        Test::new(
            "a_camera_whose_stream_fails_or_ends_shows_the_failure_page",
            stream_failed,
        ),
        Test::new(
            "a_camera_without_a_mode_fails_and_a_camera_plugged_beside_shows",
            modeless,
        ),
        Test::new("a_jpeg_camera_is_decoded_for_the_viewfinder", jpeg),
    ]
}

/// The portal grants the front camera: the provider is handed the remote,
/// and the viewfinder shows the camera, mirrored as a front camera is.
fn granted() {
    let root = scratch("granted-");
    let window = opened(places(root.path()), &[FRONT]);
    assert_eq!(window.page(), "camera");
    // The provider was handed the portal's remote: the fake portal's is
    // `/dev/null`, the socket's stand-in.
    let handed = provider::descriptor();
    assert_eq!(
        std::fs::read_link(format!("/proc/self/fd/{handed}")).ok(),
        Some(std::path::PathBuf::from("/dev/null")),
        "descriptor {handed}"
    );
    assert_eq!(window.current().as_deref(), Some(FRONT.name));
    // The source names its stream by the app, as the graph shows it.
    assert_eq!(provider::client(), atomos_camera::settings::SCHEMA.word());
    // And says what it is -- a camera's video capture, with the app's
    // icon -- by which the session manager finds it the camera.
    let stream = provider::stream().unwrap_or_else(|| panic!("the stream is declared"));
    let field = |name: &str| stream.get::<String>(name).ok();
    assert_eq!(
        [
            field("media.type"),
            field("media.category"),
            field("media.role"),
            field("application.icon-name"),
        ],
        [
            Some("Video".to_owned()),
            Some("Capture".to_owned()),
            Some("Camera".to_owned()),
            Some(atomos_camera::settings::SCHEMA.word().to_owned()),
        ]
    );
    assert_eq!(stream.n_fields(), 4, "{stream}");
    let viewfinder: gtk::Picture = part(&window, "viewfinder");
    assert!(viewfinder.paintable().is_some());
    // Mirrored, by GTK as it draws: the frame itself is untouched.
    assert_eq!(
        turn(&viewfinder),
        asked_turn(Orientation {
            rotation: Rotation::Upright,
            mirrored: true
        })
    );
    drawn_and_named(&window, "viewfinder");
    closed(&window);
}

/// The person refused: the permission page.
fn refused() {
    let root = scratch("refused-");
    let window = opened_with(
        places(root.path()),
        &[FRONT],
        Answers::Refused(2),
        TESTED,
        &fresh_settings(),
    );
    assert_eq!(window.state(), State::Refused);
    assert_eq!(window.page(), "refused");
    // A button follows its action's state: the shutter is insensitive.
    assert!(!part::<gtk::Button>(&window, "shutter").is_sensitive());
    drawn_and_named(&window, "refused");
    closed(&window);
}

/// The portal grants a remote on which no camera is listed: the absent
/// page (a camera plugged in then is shown: `devices`' `plugged`).
fn absent() {
    let root = scratch("absent-");
    let window = opened(places(root.path()), &[]);
    until("the cameras are listed", || window.state() == State::Absent);
    assert_eq!(window.page(), "absent");
    drawn_and_named(&window, "absent");
    closed(&window);
}

/// The bus has no portal: no connection owns its name, and the bus starts
/// none (the harness's bus activates nothing). The portal is carried with
/// the Camera (C-SHIPPING-1), so its absence is the portal's failure: the
/// failure's page with the portal's sentence.
fn portal_absent() {
    let root = scratch("portal-absent-");
    let application = super::registered();
    provider::stopped();
    provider::plug(&[FRONT]);
    super::portal::withdrawn();
    let window = atomos_camera::window::Window::new(
        &application,
        &fresh_settings(),
        places(root.path()),
        TESTED,
    );
    window.present();
    window.open();
    until("the bus refuses the call", || {
        window.state() != State::Asking
    });
    failed_with_the_portal_s_sentence(&window);
    assert!(!provider::is_started());
    closed(&window);
}

/// The window is on the failure's page with the portal's sentence.
fn failed_with_the_portal_s_sentence(window: &atomos_camera::window::Window) {
    assert_eq!(window.state(), State::Failed);
    assert_eq!(window.page(), "failed");
    let page: adw::StatusPage = part(window, "failed_page");
    assert_eq!(
        page.description().as_deref(),
        Some(translated(messages::PORTAL_FAILED).as_str())
    );
}

/// The failure's page with the portal's sentence, for `answers`.
fn portal_failure(answers: Answers, topic: &str) {
    let root = scratch(topic);
    let window = opened_with(
        places(root.path()),
        &[FRONT],
        answers,
        TESTED,
        &fresh_settings(),
    );
    failed_with_the_portal_s_sentence(&window);
    closed(&window);
}

/// `AccessCamera` fails.
fn failing() {
    portal_failure(Answers::Failing, "failing-");
}

/// The response is no response.
fn malformed() {
    portal_failure(Answers::Malformed, "malformed-");
}

/// The remote comes without its descriptor.
fn undescribed() {
    portal_failure(Answers::Undescribed, "undescribed-");
}

/// The remote comes as something that is no handle.
fn unhandled() {
    portal_failure(Answers::Unhandled, "unhandled-");
}

/// The provider reaches no `PipeWire`.
fn unstarted() {
    let root = scratch("unstarted-");
    provider::refuse(true);
    let window = opened_with(
        places(root.path()),
        &[FRONT],
        Answers::Granted,
        TESTED,
        &fresh_settings(),
    );
    until("the provider fails", || window.state() == State::Failed);
    provider::refuse(false);
    assert_eq!(window.page(), "failed");
    closed(&window);
}

/// A provider `GStreamer` does not have, and one that would reach the
/// session's graph past the portal -- V4L2's, which takes no remote -- are
/// never started.
fn unprovided() {
    for provider in ["atomosnosuchprovider", "v4l2deviceprovider"] {
        let root = scratch("unprovided-");
        let devices = Devices { provider, ..TESTED };
        let window = opened_with(
            places(root.path()),
            &[FRONT],
            Answers::Granted,
            devices,
            &fresh_settings(),
        );
        until(provider, || window.state() == State::Failed);
        assert_eq!(window.page(), "failed");
        closed(&window);
    }
}

/// The provider's bus is watched already, as by a window that did not let
/// it go: the cameras cannot be followed, and the window says so.
fn followed() {
    let root = scratch("followed-");
    let held = provider::watched();
    let window = opened_with(
        places(root.path()),
        &[FRONT],
        Answers::Granted,
        TESTED,
        &fresh_settings(),
    );
    until("the provider fails", || window.state() == State::Failed);
    assert_eq!(window.page(), "failed");
    closed(&window);
    drop(held);
}

/// The portal refuses, and then fails the call it answered: the refusal
/// stands, said once.
fn contradicted() {
    let root = scratch("contradicted-");
    let window = opened_with(
        places(root.path()),
        &[FRONT],
        Answers::Contradicting,
        TESTED,
        &fresh_settings(),
    );
    super::running(1);
    assert_eq!(window.state(), State::Refused);
    closed(&window);
}

/// A window closed while its provider starts lets the provider go.
fn early() {
    let root = scratch("early-");
    provider::stopped();
    provider::plug(&[FRONT]);
    super::portal::answer(Answers::Granted);
    let settings = fresh_settings();
    let application = super::registered();
    let window =
        atomos_camera::window::Window::new(&application, &settings, places(root.path()), TESTED);
    window.present();
    window.open();
    closed(&window);
    // The portal's answer and the provider's start come after the close.
    super::running(1);
    assert!(!provider::is_started());
    assert!(window.pipeline().is_none());
}

/// The camera's stream fails once it runs, and a camera's stream that
/// ends -- its node gone -- fails alike, as does one that refuses to play.
fn stream_failed() {
    for (sends, topic) in [
        (Sends::Failure, Some("failed")),
        (Sends::Ending, None),
        (Sends::Refusing, None),
    ] {
        let root = scratch("stream-");
        let broken = Plugged {
            sends,
            ..Plugged::camera("v4l2_input.broken", "Broken Camera")
        };
        let window = opened_with(
            places(root.path()),
            &[broken],
            Answers::Granted,
            TESTED,
            &fresh_settings(),
        );
        until(&format!("the stream of {sends:?} fails"), || {
            window.state() == State::Failed
        });
        assert_eq!(window.page(), "failed");
        assert!(window.pipeline().is_none());
        if let Some(topic) = topic {
            drawn_and_named(&window, topic);
        }
        closed(&window);
    }
}

/// A camera of no mode the model takes fails as it is opened; a camera
/// plugged in beside it is opened in its place.
fn modeless() {
    let root = scratch("modeless-");
    let bayer = Plugged {
        sends: Sends::Bayer,
        ..Plugged::camera("v4l2_input.bayer", "Bayer Camera")
    };
    let window = opened_with(
        places(root.path()),
        &[bayer],
        Answers::Granted,
        TESTED,
        &fresh_settings(),
    );
    until("the camera fails", || window.state() == State::Failed);
    assert_eq!(window.page(), "failed");
    assert!(window.pipeline().is_none());
    assert_eq!(window.current().as_deref(), Some(bayer.name));
    provider::plug(&[bayer, FRONT]);
    streaming(&window);
    assert_eq!(window.current().as_deref(), Some(FRONT.name));
    closed(&window);
}

/// A camera that sends JPEG is shown, decoded.
fn jpeg() {
    let root = scratch("jpeg-");
    let camera = Plugged {
        sends: Sends::Jpeg,
        ..Plugged::camera("v4l2_input.jpeg", "JPEG Camera")
    };
    let window = opened(places(root.path()), &[camera]);
    assert_eq!(window.page(), "camera");
    closed(&window);
}

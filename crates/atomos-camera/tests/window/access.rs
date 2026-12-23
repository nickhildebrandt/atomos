// SPDX-License-Identifier: GPL-3.0-or-later

//! The camera asked for: what the portal answers and the pages it leads to,
//! the remote handed to the provider, and a provider or a camera that
//! fails.

use std::cell::Cell;
use std::rc::Rc;

use adw::prelude::*;
use atomos_camera::devices::Devices;
use atomos_camera::messages::{self, translated};
use atomos_camera::window::Window;
use atomos_camera_model::capture::State;
use atomos_camera_model::orientation::{Orientation, Rotation};
use atomos_desktop_kit::empty_state::{EmptyState, Kind};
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
            "a_bus_without_the_portal_shows_its_page_and_asks_the_portal_that_comes",
            unserved,
        ),
        Test::new(
            "a_window_closed_on_a_bus_without_the_portal_asks_none_that_comes",
            unserved_closed,
        ),
        Test::new(
            "a_window_closed_while_the_bus_is_asked_awaits_no_portal",
            unserved_after_closing,
        ),
        Test::new(
            "the_portal_already_on_the_bus_is_told_at_once_and_a_dropped_watch_tells_nobody",
            appearance,
        ),
        Test::new(
            "a_portal_that_came_between_the_refusal_and_the_bus_s_answer_is_asked_again",
            came_between,
        ),
        Test::new("a_failing_portal_shows_the_failure_page", failing),
        Test::new(
            "a_portal_that_answers_as_a_bus_without_it_shows_the_failure_page",
            unknown,
        ),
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

/// Asserts that the page `identifier` is the kit's state of a view that
/// cannot be shown, with the camera's crossed-out icon, `title` and
/// `description`, and that it is shown.
#[track_caller]
fn shown_failure(window: &Window, identifier: &str, title: &str, description: &str) {
    let page: EmptyState = part(window, identifier);
    assert_eq!(
        (
            page.kind(),
            page.icon_name(),
            page.title(),
            page.description()
        ),
        (
            Kind::Failed,
            String::from("camera-disabled-symbolic"),
            String::from(title),
            String::from(description)
        ),
        "{identifier}"
    );
    assert!(page.is_drawable(), "{identifier} is shown");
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
    assert_eq!(provider::client(), atomos_camera::settings::SCHEMA);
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
    shown_failure(
        &window,
        "refused_page",
        "Missing Camera Permission",
        "Allow camera usage in Settings",
    );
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
    shown_failure(
        &window,
        "absent_page",
        "No Camera Found",
        "Connect a camera device",
    );
    drawn_and_named(&window, "absent");
    closed(&window);
}

/// The bus has no portal: no connection owns its name, and the bus starts
/// none (the harness's bus activates nothing, as an image without the
/// portal's service file). The page of a bus without the portal, said as a
/// warning; the portal that comes later is asked, and the camera shown.
fn unserved() {
    let root = scratch("unserved-");
    let window = super::opened_unserved(places(root.path()), &[FRONT]);
    assert_eq!(window.page(), "unserved");
    shown_failure(
        &window,
        "unserved_page",
        "No Camera Portal",
        "This system has no service that gives apps access to cameras",
    );
    // No capture runs, and a camera may come: the modes may be chosen.
    assert!(!part::<gtk::Button>(&window, "shutter").is_sensitive());
    assert!(part::<adw::ToggleGroup>(&window, "mode_toggles").is_sensitive());
    drawn_and_named(&window, "unserved");
    super::portal::answer(Answers::Granted);
    streaming(&window);
    assert_eq!(window.page(), "camera");
    assert_eq!(window.current().as_deref(), Some(FRONT.name));
    closed(&window);
}

/// The application's connection to the session bus.
fn connection() -> gio::DBusConnection {
    super::registered()
        .dbus_connection()
        .unwrap_or_else(|| panic!("the application has no session bus"))
}

/// Serves the portal, and waits until a witness -- a watch of its coming
/// made after every other on the application's connection -- is told: the
/// bus's `NameOwnerChanged` reaches a connection's subscribers in the order
/// they subscribed, so each watch made before the witness has been told
/// by then, or is told never.
fn served_and_witnessed() {
    let told = Rc::new(Cell::new(false));
    let witness = atomos_camera::portal::appearance(&connection(), {
        let told = told.clone();
        move || told.set(true)
    });
    super::portal::answer(Answers::Granted);
    until("the portal's coming is told", || told.get());
    drop(witness);
}

/// A window closed while the bus has no portal lets its watch go: the
/// portal that comes then is asked by nobody, and no provider starts.
fn unserved_closed() {
    let root = scratch("unserved-closed-");
    let window = super::opened_unserved(places(root.path()), &[FRONT]);
    closed(&window);
    served_and_witnessed();
    assert_eq!(window.state(), State::Unserved);
    assert!(!provider::is_started());
}

/// A window closed while the bus is still asked whether it has the portal
/// comes to the state, and awaits no portal: the one that comes then is
/// asked by nobody.
fn unserved_after_closing() {
    let root = scratch("unserved-after-");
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
    closed(&window);
    until("the bus says it has no portal", || {
        window.state() == State::Unserved
    });
    served_and_witnessed();
    assert_eq!(window.state(), State::Unserved);
    assert!(!provider::is_started());
}

/// The watch of the portal's appearance tells of a portal on the bus
/// already at once, as the bus answers who owns the name, and once only;
/// one dropped before the portal comes tells nobody.
fn appearance() {
    let connection = connection();
    super::portal::answer(Answers::Granted);
    let told = Rc::new(Cell::new(0));
    let counted = |told: &Rc<Cell<u32>>| {
        let told = told.clone();
        move || told.set(told.get() + 1)
    };
    let watch = atomos_camera::portal::appearance(&connection, counted(&told));
    assert!(format!("{watch:?}").contains("awaited: true"), "{watch:?}");
    until("the portal on the bus is told", || told.get() == 1);
    assert!(format!("{watch:?}").contains("awaited: false"), "{watch:?}");
    drop(watch);
    super::portal::withdrawn();
    let dropped = Rc::new(Cell::new(0));
    drop(atomos_camera::portal::appearance(
        &connection,
        counted(&dropped),
    ));
    served_and_witnessed();
    assert_eq!((told.get(), dropped.get()), (1, 0));
}

/// The bus refuses the call as one to a name nobody owns, and the portal
/// owns the name by the time the bus is asked -- it came between the two:
/// the portal is asked again, and the camera shown.
fn came_between() {
    let root = scratch("came-between-");
    let window = opened_with(
        places(root.path()),
        &[FRONT],
        Answers::UnknownOnce,
        TESTED,
        &fresh_settings(),
    );
    streaming(&window);
    assert_eq!(window.page(), "camera");
    closed(&window);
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
    assert_eq!(window.state(), State::Failed);
    assert_eq!(window.page(), "failed");
    shown_failure(
        &window,
        "failed_page",
        "Could not play camera stream",
        &translated(messages::PORTAL_FAILED),
    );
    closed(&window);
}

/// `AccessCamera` fails.
fn failing() {
    portal_failure(Answers::Failing, "failing-");
}

/// A portal on the bus refuses `AccessCamera` with `ServiceUnknown`, the
/// bus's word for a name nobody owns: the bus says the name is owned, so it
/// is the portal failing, not a bus without one.
fn unknown() {
    portal_failure(Answers::Unknown, "unknown-");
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
        shown_failure(&window, "failed_page", "Could not play camera stream", "");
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

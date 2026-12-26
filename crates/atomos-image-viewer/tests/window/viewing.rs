// SPDX-License-Identifier: GPL-3.0-or-later

//! A picture viewed (roadmap M22.27, Loupe 48.1's view mode): shown fitted
//! and upright, turned, zoomed and moved by the keys' actions and the
//! gestures, its whole asked of the helper past the screen's frame, the
//! folder's pictures stepped through, the pictures it cannot show, the
//! clipboard, the launches and drops that open pictures, and the
//! fullscreen.

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::picture;
use atomos_desktop_testkit::wait::{drained, until, until_telling};
use atomos_image_viewer::viewer::page;
use atomos_image_viewer::window::Window;
use atomos_image_viewer_model::view::folder::Step;
use atomos_image_viewer_model::view::viewport::{
    BUTTON_FACTOR, DOUBLE_TAP_FACTOR, LARGEST_ZOOM, Point, SURFACE_FACTOR, Scroll, ScrollUnit,
    WHEEL_FACTOR,
};
use gtk::gdk;

use super::pictures::{self, QUADRANTS};
use super::{compared, enabled, once_path, opened, registered, said, scratch, settled, window};

/// The tests of this module.
pub(crate) fn viewing_tests() -> Vec<Test> {
    vec![
        Test::new("a_picture_is_fitted_into_the_window", fitted),
        Test::new("a_photo_is_shown_upright_as_its_file_asks", upright),
        Test::new("turning_the_picture_turns_its_view_alone", turned),
        Test::new("the_zoom_steps_fits_and_stops_as_loupe_s", zoomed),
        Test::new(
            "the_whole_picture_is_asked_for_past_the_screen_s_frame",
            whole,
        ),
        Test::new(
            "a_helper_that_ends_after_its_first_frame_leaves_the_screen_s_frame",
            helper_ended,
        ),
        Test::new(
            "the_folder_s_pictures_are_stepped_through_in_their_order",
            stepped,
        ),
        Test::new("a_picture_it_cannot_show_says_why", refused),
        Test::new("the_picture_is_copied_whole", copied),
        Test::new("the_gestures_move_and_zoom_the_picture", gestures),
        Test::new("a_scroll_zooms_by_wheel_and_moves_by_touchpad", scrolled),
        Test::new("a_launch_shows_its_first_picture", launched),
        Test::new("pictures_dropped_or_chosen_are_opened", dropped),
        Test::new("the_window_goes_fullscreen_and_back", fullscreen),
        Test::new(
            "every_format_space_and_refusal_of_the_helper_is_handed_on",
            handed_on,
        ),
    ]
}

/// A folder of the test's own holding a landscape picture of quadrants,
/// 1200 by 800, and its path.
fn landscape(folder: &Path) -> std::path::PathBuf {
    pictures::written(
        folder,
        "landscape.png",
        &pictures::png(1200, 800, &pictures::quadrant_pixels(1200, 800)),
    )
}

/// The colour of `drawn` at `(x, y)`, in logical pixels of the window.
fn colour_at(drawn: &gdk::Texture, x: f64, y: f64) -> [u8; 3] {
    let width = usize::try_from(drawn.width()).unwrap_or_default();
    let height = usize::try_from(drawn.height()).unwrap_or_default();
    let mut downloader = gdk::TextureDownloader::new(drawn);
    downloader.set_format(gdk::MemoryFormat::R8g8b8a8);
    let (bytes, stride) = downloader.download_bytes();
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a point inside the window, in whole pixels"
    )]
    let (column, row) = (
        (x.round() as usize).min(width - 1),
        (y.round() as usize).min(height - 1),
    );
    let at = row * stride + column * 4;
    [bytes[at], bytes[at + 1], bytes[at + 2]]
}

/// The colours drawn at the centres of the shown picture's quadrants, in
/// the window's coordinates: top left, top right, bottom left, bottom
/// right, as shown.
fn quadrants_shown(window: &Window) -> [[u8; 3]; 4] {
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let (placement, _) = window
        .viewer()
        .placement()
        .unwrap_or_else(|| panic!("no picture placed"));
    let view = super::interaction::part::<atomos_image_viewer::picture_view::PictureView>(
        window,
        "picture_view",
    );
    let origin = view
        .compute_point(window, &gtk::graphene::Point::zero())
        .unwrap_or_else(|| panic!("the picture view is not in the window"));
    let origin = Point {
        x: f64::from(origin.x()),
        y: f64::from(origin.y()),
    };
    let at = |across: f64, down: f64| {
        colour_at(
            &drawn,
            origin.x + placement.x + placement.width * across,
            origin.y + placement.y + placement.height * down,
        )
    };
    [
        at(0.25, 0.25),
        at(0.75, 0.25),
        at(0.25, 0.75),
        at(0.75, 0.75),
    ]
}

/// Verifies: M22.27. Technique: partition. Oracle: specification (the best
/// fit Loupe's `zoom_level_best_fit` defines, computed here from the
/// view's size), approved (the golden `shown/`).
///
/// A picture opened is fitted into the window, never past 100 %, its
/// file's name the window's title and the picture's accessible name
/// (Loupe's `FitMode::BestFit`).
fn fitted() {
    let folder = scratch("fitted-");
    let path = landscape(folder.path());
    let window = window();
    opened(&window, &path);
    let viewer = window.viewer();
    assert_eq!(viewer.page(), page::SHOWN);
    assert_eq!(window.title().as_deref(), Some("landscape.png"));
    let viewport = viewer.viewport().unwrap_or_else(|| panic!("no view"));
    assert!(viewport.is_fitted());
    assert_eq!(viewport.shown_size(), (1200, 800));
    let placement = viewport.placement();
    let fit = viewport.best_fit();
    assert!(fit <= 1.0);
    assert!((placement.width - 1200.0 * fit / viewport_scale(&window)).abs() < 1e-6);
    assert_eq!(viewer.zoom_label(), format!("{} %", viewport.percent()));
    assert!(enabled(&window, "zoom-in"));
    assert!(!enabled(&window, "zoom-out"), "nothing below the best fit");
    compared(&window, "shown");
    window.destroy();
}

/// The device pixels per logical pixel of `window`.
fn viewport_scale(window: &Window) -> f64 {
    f64::from(window.scale_factor())
}

/// Verifies: M22.27. Technique: partition. Oracle: specification (the EXIF
/// specification, CIE/CIPA DC-008, tag 0x0112: value 6, the 0th row the
/// visual right side, the 0th column the visual top).
///
/// A photo whose file asks for EXIF orientation 6 is shown turned a
/// quarter clockwise, its stored left column at the top (the orientation
/// is the one reader's, decision 0233), as the drawing read back from the
/// screen shows.
fn upright() {
    let folder = scratch("upright-");
    let stored = pictures::png(600, 400, &pictures::quadrant_pixels(600, 400));
    let path = pictures::written(folder.path(), "turned.png", &pictures::turned(&stored, 6));
    let window = window();
    opened(&window, &path);
    let viewport = window
        .viewer()
        .viewport()
        .unwrap_or_else(|| panic!("no view"));
    assert_eq!(viewport.shown_size(), (400, 600));
    // Turned clockwise, the stored bottom left comes to the top left.
    let [top_left, top_right, bottom_left, bottom_right] = QUADRANTS;
    assert_eq!(
        quadrants_shown(&window),
        [bottom_left, top_left, bottom_right, top_right]
    );
    // EXIF orientation 2 mirrors it: the stored right half comes left.
    let mirrored = pictures::written(folder.path(), "mirrored.png", &pictures::turned(&stored, 2));
    opened(&window, &mirrored);
    assert_eq!(
        quadrants_shown(&window),
        [top_right, top_left, bottom_right, bottom_left]
    );
    window.destroy();
}

/// Verifies: M22.27. Technique: state-transition. Oracle: specification
/// (the quadrants' places under a quarter turn, and the file's bytes
/// before).
///
/// Ctrl+R turns the view a quarter clockwise, Ctrl+Shift+R back; the file
/// is not changed, as Loupe's view mode changes none. The drawing is read
/// back after each action.
fn turned() {
    let folder = scratch("turned-");
    let path = landscape(folder.path());
    let before = std::fs::read(&path).unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window();
    opened(&window, &path);
    let [top_left, top_right, bottom_left, bottom_right] = QUADRANTS;
    assert_eq!(
        quadrants_shown(&window),
        [top_left, top_right, bottom_left, bottom_right]
    );
    gtk::prelude::WidgetExt::activate_action(&window, "win.rotate-cw", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let viewport = window
        .viewer()
        .viewport()
        .unwrap_or_else(|| panic!("no view"));
    assert_eq!(viewport.shown_size(), (800, 1200));
    assert!(viewport.is_fitted(), "a fitted picture stays fitted");
    assert_eq!(
        quadrants_shown(&window),
        [bottom_left, top_left, bottom_right, top_right]
    );
    gtk::prelude::WidgetExt::activate_action(&window, "win.rotate-ccw", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    gtk::prelude::WidgetExt::activate_action(&window, "win.rotate-ccw", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        quadrants_shown(&window),
        [top_right, bottom_right, top_left, bottom_left]
    );
    assert_eq!(
        std::fs::read(&path).unwrap_or_else(|error| panic!("{}", said(&error))),
        before
    );
    window.destroy();
}

/// Verifies: M22.27. Technique: boundary. Oracle: specification (Loupe
/// 48.1's `src/widgets/image/zoom.rs`).
///
/// The zoom's actions (Loupe's `ZOOM_FACTOR_BUTTON`, `MAX_ZOOM_LEVEL`, its
/// best fit and its exact levels): a step in is the best fit times 1.5, a
/// step out from there fits again, 100 % and 200 % are exact, the toggle
/// goes from the best fit a step in and back, and nothing zooms past
/// 2000 %. The boundaries are reached through the actions.
fn zoomed() {
    let folder = scratch("zoomed-");
    let path = landscape(folder.path());
    let window = window();
    opened(&window, &path);
    let viewer = window.viewer();
    let zoom = || viewer.viewport().map_or(0.0, |viewport| viewport.zoom());
    let fit = viewer
        .viewport()
        .map_or(0.0, |viewport| viewport.best_fit());
    let act = |name: &str| {
        gtk::prelude::WidgetExt::activate_action(&window, name, None)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    };
    act("win.zoom-in");
    assert!((zoom() - fit * BUTTON_FACTOR).abs() < 1e-9, "{}", zoom());
    assert!(enabled(&window, "zoom-out"));
    act("win.zoom-out");
    assert!(
        viewer
            .viewport()
            .is_some_and(|viewport| viewport.is_fitted())
    );
    act("win.zoom-to-exact-100");
    assert!((zoom() - 1.0).abs() < 1e-9);
    assert_eq!(viewer.zoom_label(), "100 %");
    act("win.zoom-to-exact-200");
    assert_eq!(viewer.zoom_label(), "200 %");
    act("win.zoom-best-fit");
    assert!(
        viewer
            .viewport()
            .is_some_and(|viewport| viewport.is_fitted())
    );
    act("win.toggle-zoom");
    assert!(
        (zoom() - fit * BUTTON_FACTOR).abs() < 1e-9,
        "the toggle zooms a step in"
    );
    act("win.toggle-zoom");
    assert!(
        viewer
            .viewport()
            .is_some_and(|viewport| viewport.is_fitted())
    );
    viewer.zoom_to_exact(LARGEST_ZOOM * 4.0, None);
    assert!((zoom() - LARGEST_ZOOM).abs() < 1e-9);
    assert!(!enabled(&window, "zoom-in"));
    assert_eq!(viewer.zoom_label(), "2000 %");
    viewer.fit();
    viewer.step_zoom(true);
    viewer.step_zoom(false);
    assert!(
        viewer
            .viewport()
            .is_some_and(|viewport| viewport.is_fitted())
    );
    window.destroy();
}

/// Verifies: M22.27, M22.112. Technique: state-transition. Oracle:
/// specification (the frame's size, against the monitor's and the
/// picture's).
///
/// A picture larger than the screen is first shown from a frame the
/// screen's size; zoomed to 100 %, the whole picture is asked of the same
/// helper and drawn (the research's §11: the screen-sized frame first,
/// full resolution only on zoom).
fn whole() {
    let folder = scratch("whole-");
    let path = pictures::written(
        folder.path(),
        "large.png",
        &pictures::png(2400, 1800, &pictures::photo_pixels(2400, 1800)),
    );
    let window = window();
    opened(&window, &path);
    let viewer = window.viewer();
    let first = viewer.texture().unwrap_or_else(|| panic!("no frame"));
    assert!(first.width() < 2400, "the first frame is the screen's");
    gtk::prelude::WidgetExt::activate_action(&window, "win.zoom-to-exact-100", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until_telling(
        "the whole picture drawn",
        || viewer.texture().is_some_and(|frame| frame.width() == 2400),
        || {
            format!(
                "the frame {:?}",
                viewer.texture().map(|frame| frame.width())
            )
        },
    );
    assert_eq!(viewer.texture().map(|frame| frame.height()), Some(1800));
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    // Zoomed further, nothing more is asked: the frame is whole.
    gtk::prelude::WidgetExt::activate_action(&window, "win.zoom-in", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(!viewer.asks_whole());
    window.destroy();
}

/// Verifies: M22.27, M22.112. Technique: fault-injection. Oracle:
/// specification (decision 0247: the frame kept, the page kept).
///
/// A helper that ends after its first frame -- as one a picture crashed
/// would -- leaves the screen's frame shown, scaled, when the whole is
/// asked for, and the clipboard untouched (decision 0247: what the program
/// sees is a frame it checks or a helper that ended). The fault is
/// injected by a stand-in helper.
fn helper_ended() {
    let folder = scratch("ended-");
    let path = pictures::written(
        folder.path(),
        "large.png",
        &pictures::png(2400, 1800, &pictures::photo_pixels(2400, 1800)),
    );
    let window = window();
    let viewer = window.viewer();
    viewer.decode_by(&once_path());
    opened(&window, &path);
    let first = viewer.texture().unwrap_or_else(|| panic!("no frame"));
    gtk::prelude::WidgetExt::activate_action(&window, "win.zoom-to-exact-100", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the whole asked for and refused", || !viewer.asks_whole());
    assert_eq!(
        viewer.texture().map(|frame| frame.width()),
        Some(first.width())
    );
    assert_eq!(viewer.page(), page::SHOWN);
    // Zoomed further, the whole that did not come is not asked again.
    gtk::prelude::WidgetExt::activate_action(&window, "win.zoom-in", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(!viewer.asks_whole());
    let copied = glib::MainContext::default().block_on(viewer.whole_texture());
    assert!(copied.is_none(), "the helper is gone: no whole to copy");
    window.destroy();
}

/// Verifies: M22.27. Technique: state-transition. Oracle: specification
/// (the order `img1`, `img2`, `img10` that GLib's filename collation
/// gives, Loupe's ends).
///
/// The folder's pictures in the order a person reads their names, the
/// file opened among them and other files left out; the arrows, Home and
/// End step through them and stop at the ends, as Loupe's (the one name
/// order, `atomos-name-order`). The state machine is walked through every
/// step.
fn stepped() {
    let folder = scratch("stepped-");
    let picture = pictures::png(60, 40, &pictures::quadrant_pixels(60, 40));
    for name in ["img10.png", "img2.png", "img1.png"] {
        let _ = pictures::written(folder.path(), name, &picture);
    }
    let _ = pictures::written(folder.path(), "notes.txt", b"not a picture");
    let window = window();
    opened(&window, &folder.path().join("img2.png"));
    let viewer = window.viewer();
    until("the folder read", || viewer.folder().is_some());
    let shown = || {
        viewer
            .path()
            .and_then(|path| {
                path.file_name()
                    .map(|name| name.to_string_lossy().into_owned())
            })
            .unwrap_or_default()
    };
    assert_eq!(
        viewer.folder().map(|folder| folder.position()),
        Some((1, 3))
    );
    assert!(viewer.has_previous() && viewer.has_next());
    let act = |name: &str| {
        gtk::prelude::WidgetExt::activate_action(&window, name, None)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        settled(&window);
    };
    act("win.next");
    assert_eq!(shown(), "img10.png");
    assert!(!viewer.has_next() && !enabled(&window, "next") && !enabled(&window, "last"));
    act("win.first");
    assert_eq!(shown(), "img1.png");
    assert!(!viewer.has_previous() && !enabled(&window, "image-left"));
    act("win.image-right");
    assert_eq!(shown(), "img2.png");
    act("win.image-left");
    assert_eq!(shown(), "img1.png");
    act("win.last");
    assert_eq!(shown(), "img10.png");
    act("win.previous");
    assert_eq!(shown(), "img2.png");
    // A step where there is none stays.
    viewer.step(Step::Next);
    settled(&window);
    viewer.step(Step::Next);
    settled(&window);
    assert_eq!(shown(), "img10.png");
    // A picture of the folder opened anew moves within the folder read.
    opened(&window, &folder.path().join("img1.png"));
    assert_eq!(
        viewer.folder().map(|folder| folder.position()),
        Some((0, 3))
    );
    assert!(!viewer.has_previous());
    // A picture of another folder has no neighbours of this one, from the
    // moment it is opened until its own folder is read.
    let other = scratch("stepped-other-");
    let alone = pictures::written(other.path(), "alone.png", &picture);
    window.open(&alone);
    assert!(viewer.folder().is_none());
    assert!(!viewer.has_previous() && !viewer.has_next());
    settled(&window);
    until("the other folder read", || viewer.folder().is_some());
    assert_eq!(
        viewer.folder().map(|folder| folder.position()),
        Some((0, 1))
    );
    // A picture opened before the last one's frame came: only the last is
    // shown, the earlier answer dropped.
    window.open(&folder.path().join("img1.png"));
    window.open(&folder.path().join("img2.png"));
    settled(&window);
    assert_eq!(shown(), "img2.png");
    assert_eq!(viewer.page(), page::SHOWN);
    window.destroy();
    // Where text runs right to left, the left arrow moves to the next
    // picture.
    gtk::Widget::set_default_direction(gtk::TextDirection::Rtl);
    let leftwards = super::window();
    opened(&leftwards, &folder.path().join("img1.png"));
    until("the folder read", || leftwards.viewer().folder().is_some());
    assert!(enabled(&leftwards, "image-left") && !enabled(&leftwards, "image-right"));
    leftwards.destroy();
    gtk::Widget::set_default_direction(gtk::TextDirection::Ltr);
    // A folder that cannot be listed -- searchable, not readable -- leaves
    // the picture alone in it, and the journal says why.
    let closed = scratch("stepped-closed-");
    let only = pictures::written(closed.path(), "only.png", &picture);
    let mode = |bits: u32| {
        std::fs::set_permissions(closed.path(), std::fs::Permissions::from_mode(bits))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    };
    mode(0o300);
    let alone = super::window();
    opened(&alone, &only);
    until("the folder given up", || alone.viewer().folder().is_some());
    assert_eq!(
        alone.viewer().folder().map(|folder| folder.position()),
        Some((0, 1))
    );
    alone.destroy();
    mode(0o700);
}

/// Verifies: M22.27, R23.6. Technique: partition. Oracle: specification
/// (the helper's protocol, `Refusal`, mapped to the program's messages),
/// approved (the golden `failed/`).
///
/// A file the helper cannot make a picture of shows why, in the window's
/// words, and no command on a picture is enabled (Loupe's "Could not Load
/// Image" page), also after a picture was shown. The classes are the
/// helper's refusals: a file that is no picture, a damaged PNG, a file
/// longer than the helper reads, a file that is gone.
fn refused() {
    let folder = scratch("refused-");
    let window = window();
    let viewer = window.viewer();
    let words = |path: &Path| {
        opened(&window, path);
        assert_eq!(viewer.page(), page::FAILED, "{}", path.display());
        assert!(!enabled(&window, "zoom-in"));
        assert!(!enabled(&window, "copy-image"));
        viewer.failure()
    };
    // A picture shown first: what it enabled goes with it.
    let picture = pictures::png(200, 100, &pictures::quadrant_pixels(200, 100));
    let shown = pictures::written(folder.path(), "shown.png", &picture);
    opened(&window, &shown);
    assert!(enabled(&window, "zoom-in"));
    let text = pictures::written(folder.path(), "text.png", b"plain text, no picture");
    assert_eq!(words(&text), "The image format is not supported.");
    let cut = pictures::written(folder.path(), "cut.png", &picture[..picture.len() / 2]);
    assert_eq!(words(&cut), "The image is damaged.");
    // Longer than the helper reads: refused before it starts. The file is
    // sparse, so it takes no space.
    let long = folder.path().join("long.png");
    std::fs::File::create(&long)
        .and_then(|file| file.set_len(atomos_picture::protocol::MAXIMUM_IMAGE_BYTES + 1))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(words(&long), "The image is too large to be shown.");
    assert_eq!(
        words(&folder.path().join("gone.png")),
        "The image could not be read."
    );
    compared(&window, "failed");
    window.destroy();
}

/// Verifies: M22.27. Technique: scenario. Oracle: specification (the
/// picture's stored size, Loupe's "Image copied to clipboard").
///
/// Ctrl+C copies the whole picture, every stored pixel, and says so; the
/// clipboard is read back.
fn copied() {
    let folder = scratch("copied-");
    let path = pictures::written(
        folder.path(),
        "large.png",
        &pictures::png(3000, 2000, &pictures::photo_pixels(3000, 2000)),
    );
    let window = window();
    opened(&window, &path);
    gtk::prelude::WidgetExt::activate_action(&window, "win.copy-image", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let clipboard = window.clipboard();
    until("the picture on the clipboard", || {
        clipboard
            .formats()
            .contains_type(gdk::Texture::static_type())
    });
    let copied = glib::MainContext::default()
        .block_on(clipboard.read_texture_future())
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .unwrap_or_else(|| panic!("no picture on the clipboard"));
    assert_eq!((copied.width(), copied.height()), (3000, 2000));
    let overlay = super::interaction::descendants(window.upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<adw::ToastOverlay>().ok())
        .unwrap_or_else(|| panic!("no toast overlay"));
    until("the toast", || {
        super::interaction::descendants(overlay.upcast_ref())
            .into_iter()
            .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
            .any(|label| label.label() == "Image copied to clipboard")
    });
    // A picture smaller than the screen is whole in its first frame: that
    // frame is what is copied, nothing asked again.
    let small = pictures::written(
        folder.path(),
        "small.png",
        &pictures::png(30, 20, &pictures::quadrant_pixels(30, 20)),
    );
    opened(&window, &small);
    let whole = glib::MainContext::default()
        .block_on(window.viewer().whole_texture())
        .unwrap_or_else(|| panic!("no whole picture"));
    assert_eq!((whole.width(), whole.height()), (30, 20));
    assert!(!window.viewer().asks_whole());
    window.destroy();
}

/// Verifies: M22.27. Technique: partition. Oracle: specification (Loupe's
/// `input_handling.rs`: the view's zoom and placement before and after).
///
/// The picture view's controllers, as its gestures drive them: a wheel's
/// notch zooms about the pointer, a drag moves the picture, a pinch zooms,
/// a double click toggles the fullscreen and a finger's double tap zooms.
/// The controllers' signals are emitted as GTK emits them.
fn gestures() {
    let folder = scratch("gestures-");
    let path = landscape(folder.path());
    let window = window();
    opened(&window, &path);
    let viewer = window.viewer();
    let view = super::interaction::part::<atomos_image_viewer::picture_view::PictureView>(
        &window,
        "picture_view",
    );
    let controllers: Vec<gtk::EventController> = view
        .observe_controllers()
        .into_iter()
        .filter_map(Result::ok)
        .filter_map(|controller| controller.downcast::<gtk::EventController>().ok())
        .collect();
    let find = |type_: glib::Type| {
        controllers
            .iter()
            .find(|controller| controller.type_() == type_)
            .cloned()
            .unwrap_or_else(|| panic!("no {}", type_.name()))
    };
    let zoom = || viewer.viewport().map_or(0.0, |viewport| viewport.zoom());
    let fit = zoom();
    let motion = find(gtk::EventControllerMotion::static_type());
    motion.emit_by_name::<()>("motion", &[&100.0_f64, &80.0_f64]);
    let scroll = find(gtk::EventControllerScroll::static_type());
    let _ = scroll.emit_by_name::<bool>("scroll", &[&0.0_f64, &-1.0_f64]);
    assert!(zoom() > fit, "a notch up zooms in");
    motion.emit_by_name::<()>("leave", &[]);
    let drag = find(gtk::GestureDrag::static_type());
    let before = viewer.placement().map(|(placement, _)| placement);
    drag.emit_by_name::<()>("drag-begin", &[&10.0_f64, &10.0_f64]);
    drag.emit_by_name::<()>("drag-update", &[&-30.0_f64, &-20.0_f64]);
    let after = viewer.placement().map(|(placement, _)| placement);
    assert_ne!(
        before.map(|placement| placement.x),
        after.map(|placement| placement.x)
    );
    let pinch = find(gtk::GestureZoom::static_type());
    pinch.emit_by_name::<()>("begin", &[&None::<gdk::EventSequence>]);
    let started = zoom();
    pinch.emit_by_name::<()>("scale-changed", &[&2.0_f64]);
    assert!((zoom() - (started * 2.0).min(LARGEST_ZOOM)).abs() < 1e-9);
    let click = find(gtk::GestureClick::static_type());
    click.emit_by_name::<()>("pressed", &[&1_i32, &5.0_f64, &5.0_f64]);
    assert!(!window.is_fullscreen(), "one click is no double click");
    click.emit_by_name::<()>("pressed", &[&2_i32, &5.0_f64, &5.0_f64]);
    until("the window fullscreen", || window.is_fullscreen());
    window.set_fullscreened(false);
    until("the window back", || !window.is_fullscreen());
    // A finger's double tap zooms in about it, and back to the best fit.
    viewer.fit();
    let best_fit = zoom();
    let tap = Point { x: 100.0, y: 80.0 };
    view.pressed_twice(true, tap);
    assert!((zoom() - best_fit * DOUBLE_TAP_FACTOR).abs() < 1e-9);
    view.pressed_twice(true, tap);
    assert!((zoom() - best_fit).abs() < 1e-9);
    assert!(!window.is_fullscreen(), "a tap is no click");
    // A view without a viewer draws and takes nothing.
    let alone = atomos_image_viewer::picture_view::PictureView::default();
    alone.set_viewer(None::<&atomos_image_viewer::viewer::Viewer>);
    alone.pressed_twice(true, tap);
    let controllers: Vec<gtk::EventController> = alone
        .observe_controllers()
        .into_iter()
        .filter_map(Result::ok)
        .filter_map(|controller| controller.downcast::<gtk::EventController>().ok())
        .collect();
    for controller in &controllers {
        if controller.is::<gtk::EventControllerScroll>() {
            let _ = controller.emit_by_name::<bool>("scroll", &[&0.0_f64, &-1.0_f64]);
        }
        if controller.is::<gtk::GestureDrag>() {
            controller.emit_by_name::<()>("drag-update", &[&3.0_f64, &4.0_f64]);
        }
    }
    // GDK's units, in the model's words.
    assert_eq!(
        atomos_image_viewer::picture_view::scroll_unit(gdk::ScrollUnit::Wheel),
        ScrollUnit::Notches
    );
    assert_eq!(
        atomos_image_viewer::picture_view::scroll_unit(gdk::ScrollUnit::Surface),
        ScrollUnit::Pixels
    );
    let holder = gtk::Window::new();
    holder.set_default_size(100, 100);
    holder.set_child(Some(&alone));
    picture::presented(&holder).unwrap_or_else(|error| panic!("{}", said(&error)));
    holder.destroy();
    window.destroy();
}

/// Verifies: M22.27. Technique: partition. Oracle: specification (Loupe's
/// `input_handling.rs`: the factors and the view's placement).
///
/// A scroll over the picture, through the viewer as the view hands it
/// over: a wheel's notches zoom about the pointer by Loupe's wheel factor;
/// a touchpad's pixels move the picture, and zoom with Ctrl by Loupe's
/// surface factor. The classes are the scroll's device and keys; the
/// model's own tests hold every rule.
fn scrolled() {
    let folder = scratch("scrolled-");
    let path = landscape(folder.path());
    let window = window();
    opened(&window, &path);
    let viewer = window.viewer();
    let zoom = || viewer.viewport().map_or(0.0, |viewport| viewport.zoom());
    let fit = zoom();
    let middle = Some(Point { x: 200.0, y: 150.0 });
    let scroll = |wheel: bool, touchpad: bool, control: bool, dy: f64| Scroll {
        unit: if wheel {
            ScrollUnit::Notches
        } else {
            ScrollUnit::Pixels
        },
        touchpad,
        control,
        shift: false,
        dx: 0.0,
        dy,
    };
    viewer.scrolled(scroll(true, false, false, -2.0), middle);
    let zoomed = fit * WHEEL_FACTOR * WHEEL_FACTOR;
    assert!(
        (zoom() - zoomed).abs() < 1e-9,
        "{} against {zoomed}",
        zoom()
    );
    let before = viewer.placement().map(|(placement, _)| placement.y);
    viewer.scrolled(scroll(false, true, false, 40.0), middle);
    let after = viewer.placement().map(|(placement, _)| placement.y);
    assert_eq!(
        after.zip(before).map(|(after, before)| before - after),
        Some(40.0)
    );
    viewer.scrolled(scroll(false, true, true, -100.0), middle);
    assert!((zoom() - zoomed * SURFACE_FACTOR.powf(100.0)).abs() < 1e-9);
    window.destroy();
}

/// Verifies: M22.27. Technique: state-transition. Oracle: specification
/// (Loupe's `LpApplication::open` and decision 0239: the windows and what
/// each shows).
///
/// A launch with pictures shows the first in the empty window, else in a
/// new one; a launch without presents the window there is. The
/// application's `open` and `activate` are called as GIO calls them.
fn launched() {
    let folder = scratch("launched-");
    let path = landscape(folder.path());
    let application = registered();
    let empty = window();
    application.open(&[gio::File::for_path(&path)], "");
    settled(&empty);
    assert_eq!(empty.viewer().path().as_deref(), Some(path.as_path()));
    let count = application.windows().len();
    application.open(&[gio::File::for_path(&path)], "");
    let second = application
        .windows()
        .into_iter()
        .filter_map(|window| window.downcast::<Window>().ok())
        .find(|window| window != &empty)
        .unwrap_or_else(|| panic!("no second window"));
    settled(&second);
    assert_eq!(application.windows().len(), count + 1);
    application.activate();
    drained();
    assert_eq!(
        application.windows().len(),
        count + 1,
        "activation makes none"
    );
    second.destroy();
    empty.destroy();
    drained();
    application.activate();
    drained();
    for window in application.windows() {
        window.destroy();
    }
}

/// Verifies: M22.27. Technique: partition. Oracle: specification (Loupe's
/// drop target and `win.open`: the path shown).
///
/// Pictures dropped on the window and pictures a file chooser chose are
/// opened, the first shown; a dismissed chooser opens nothing. The drop
/// target's `drop` and the chooser's result are handed over as GTK hands
/// them.
fn dropped() {
    let folder = scratch("dropped-");
    let path = landscape(folder.path());
    let window = window();
    let target = super::interaction::descendants(window.upcast_ref())
        .into_iter()
        .flat_map(|widget| {
            widget
                .observe_controllers()
                .into_iter()
                .filter_map(Result::ok)
                .collect::<Vec<_>>()
        })
        .find_map(|controller| controller.downcast::<gtk::DropTarget>().ok())
        .unwrap_or_else(|| panic!("no drop target"));
    let files = gdk::FileList::from_array(&[gio::File::for_path(&path)]);
    assert!(target.emit_by_name::<bool>(
        "drop",
        &[&glib::BoxedValue(files.to_value()), &1.0_f64, &1.0_f64],
    ));
    settled(&window);
    assert_eq!(window.viewer().path().as_deref(), Some(path.as_path()));
    // A file with no local path -- a web address -- is no picture to open.
    let nothing =
        gdk::FileList::from_array(&[gio::File::for_uri("https://example.org/picture.png")]);
    assert!(!target.emit_by_name::<bool>(
        "drop",
        &[&glib::BoxedValue(nothing.to_value()), &1.0_f64, &1.0_f64],
    ));
    let chosen = gio::ListStore::new::<gio::File>();
    let other = pictures::written(
        folder.path(),
        "other.png",
        &pictures::png(30, 30, &pictures::quadrant_pixels(30, 30)),
    );
    chosen.append(&gio::File::for_path(&other));
    window.open_chosen(Ok(chosen.upcast()));
    settled(&window);
    assert_eq!(window.viewer().path().as_deref(), Some(other.as_path()));
    window.open_chosen(Err(glib::Error::new(
        gtk::DialogError::Dismissed,
        "dismissed",
    )));
    assert_eq!(window.viewer().path().as_deref(), Some(other.as_path()));
    // Open Files: the file chooser -- GTK's own, without a portal --
    // cancelled, as its Cancel button cancels it, opens nothing.
    gtk::prelude::WidgetExt::activate_action(&window, "win.open", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the file chooser shows", || !choosers().is_empty());
    for shown in choosers() {
        shown.emit_by_name::<()>(
            "response",
            &[&glib::translate::IntoGlib::into_glib(
                gtk::ResponseType::Cancel,
            )],
        );
    }
    until("the file chooser closes", || choosers().is_empty());
    settled(&window);
    assert_eq!(window.viewer().path().as_deref(), Some(other.as_path()));
    window.destroy();
}

/// The file choosers GTK shows without a portal.
fn choosers() -> Vec<gtk::Window> {
    gtk::Window::list_toplevels()
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Window>().ok())
        .filter(|shown| shown.is_visible() && shown.type_().name() == "GtkFileChooserDialog")
        .collect()
}

/// Verifies: M22.27. Technique: state-transition. Oracle: specification
/// (Loupe's `win.toggle-fullscreen` and `win.leave-fullscreen`: the
/// window's state and the actions').
///
/// F11 makes the window fullscreen and hides its header bar; Escape leaves
/// it, and is no command while the window is not fullscreen.
fn fullscreen() {
    let window = window();
    assert!(!enabled(&window, "leave-fullscreen"));
    gtk::prelude::WidgetExt::activate_action(&window, "win.toggle-fullscreen", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the window fullscreen", || window.is_fullscreen());
    assert!(enabled(&window, "leave-fullscreen"));
    gtk::prelude::WidgetExt::activate_action(&window, "win.leave-fullscreen", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the window back", || !window.is_fullscreen());
    gtk::prelude::WidgetExt::activate_action(&window, "win.toggle-fullscreen", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the window fullscreen", || window.is_fullscreen());
    gtk::prelude::WidgetExt::activate_action(&window, "win.toggle-fullscreen", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the window back", || !window.is_fullscreen());
    window.destroy();
}

/// Verifies: M22.27, M22.112. Technique: exhaustive, fault-injection.
/// Oracle: specification (the protocol's formats and spaces against GDK's
/// of the same names; the refusals against the program's messages).
///
/// What the program does with the helper's answer, for every value the
/// protocol has: each memory format is GDK's of the same name, each colour
/// space a colour state -- sRGB's own, Display P3's and BT.2020's by their
/// CICP code points --, each refusal and failure the window's words, a
/// frame whose memory cannot be read and a request whose thread panicked
/// said as unreadable.
fn handed_on() {
    use atomos_image_viewer::decoding::{self, Cause, Failure};
    use atomos_image_viewer::messages;
    use atomos_picture::client;
    use atomos_picture::protocol::{Format, Header, MemoryFormat, Refusal, Space};
    for (format, gdk_format) in [
        (MemoryFormat::G8, gdk::MemoryFormat::G8),
        (MemoryFormat::G8a8, gdk::MemoryFormat::G8a8),
        (MemoryFormat::R8g8b8, gdk::MemoryFormat::R8g8b8),
        (MemoryFormat::R8g8b8a8, gdk::MemoryFormat::R8g8b8a8),
        (MemoryFormat::G16, gdk::MemoryFormat::G16),
        (MemoryFormat::G16a16, gdk::MemoryFormat::G16a16),
        (MemoryFormat::R16g16b16, gdk::MemoryFormat::R16g16b16),
        (MemoryFormat::R16g16b16a16, gdk::MemoryFormat::R16g16b16a16),
    ] {
        assert_eq!(decoding::memory_format(format), gdk_format, "{format:?}");
    }
    let state =
        |space| decoding::colour_state(space).unwrap_or_else(|error| panic!("{}", said(&error)));
    let srgb = state(Space::Srgb);
    assert_eq!(srgb, gdk::ColorState::srgb());
    assert_ne!(state(Space::DisplayP3), srgb);
    assert_ne!(state(Space::Rec2020), srgb);
    assert_ne!(state(Space::Rec2020), state(Space::DisplayP3));
    let said_for = |cause: Cause| Failure::from(cause).said;
    let refused = |refusal| Cause::Helper(client::Error::Refused { refusal });
    assert_eq!(
        said_for(refused(Refusal::Unsupported)),
        messages::UNSUPPORTED
    );
    for refusal in [Refusal::Corrupt, Refusal::Colour] {
        assert_eq!(said_for(refused(refusal)), messages::DAMAGED);
    }
    for refusal in [Refusal::TooLarge, Refusal::TooManyPixels] {
        assert_eq!(said_for(refused(refusal)), messages::TOO_LARGE);
    }
    for refusal in [Refusal::Request, Refusal::Unreadable] {
        assert_eq!(said_for(refused(refusal)), messages::UNREADABLE);
    }
    assert_eq!(said_for(Cause::Thread), messages::UNREADABLE);
    let colour = glib::Error::new(glib::FileError::Failed, "no colour state");
    assert_eq!(said_for(Cause::Colour(colour)), messages::UNREADABLE);
    let panicked: Result<Result<(), Cause>, Box<dyn std::any::Any + Send>> = Err(Box::new(()));
    assert!(matches!(decoding::finished(panicked), Err(Cause::Thread)));
    let header = Header {
        format: Format::Png,
        stored_width: 2,
        stored_height: 1,
        width: 2,
        height: 1,
        stride: 6,
        memory: MemoryFormat::R8g8b8,
        space: Space::DisplayP3,
        more_images: false,
    };
    let texture = decoding::texture(&header, Ok(vec![255, 0, 0, 0, 255, 0]))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!((texture.width(), texture.height()), (2, 1));
    let unread = decoding::texture(&header, Err(std::io::Error::other("the memory is gone")));
    assert_eq!(
        unread.map(|_| ()).map_err(|failure| failure.said),
        Err(messages::UNREADABLE)
    );
}

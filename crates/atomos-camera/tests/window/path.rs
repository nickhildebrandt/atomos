// SPDX-License-Identifier: GPL-3.0-or-later

//! The way a camera's frames take to the screen (the owner, 2026-12-22:
//! the best one available for every camera): what was negotiated for a
//! camera in shared memory, the decoder a JPEG camera gets and the
//! processor's taking over where the graphics processor's fails, the
//! viewfinder's turn drawn by GTK as the model corrects a frame, and the
//! frames shown in their order, each once, and at the camera's rate.
//!
//! The tests' cameras hand over system memory, as `PipeWire`'s virtual
//! camera does: no machine that runs the gates has a camera or a graphics
//! processor, and so no DMA-BUF. The DMA-BUF's negotiation is the element's
//! own unit tests' (`atomos_camera::dmadrm`), and a real camera's the test
//! laptop's (roadmap M22.33).

use std::cell::Cell;
use std::rc::Rc;
use std::sync::{Arc, Mutex, PoisonError};

use adw::prelude::*;
use atomos_camera::devices::Devices;
use atomos_camera::pipeline;
use atomos_camera_model::capture::State;
use atomos_camera_model::orientation::{Orientation, Rotation};
use atomos_camera_model::path::{Drawing, Memory, Path, Shown};
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_encoding::unit::Unit;
use gstreamer::prelude::*;

use super::capture::{Image, distance, sent};
use super::common::decoder;
use super::{
    Answers, FRONT, Plugged, Sends, TESTED, USB, closed, drained, fresh_settings, opened_with,
    part, places, provider, running, streaming, until,
};

/// The tests of this module.
pub(crate) fn path_tests() -> Vec<Test> {
    vec![
        Test::new(
            "a_camera_in_shared_memory_is_converted_where_gtk_takes_not_its_format",
            converted,
        ),
        Test::new(
            "a_camera_in_a_format_gtk_takes_is_handed_over_unconverted",
            unconverted,
        ),
        Test::new(
            "a_jpeg_camera_is_decoded_by_the_first_decoder_installed",
            first_installed,
        ),
        Test::new(
            "a_graphics_decoder_that_takes_not_the_camera_leaves_it_to_the_processor",
            unlinked,
        ),
        Test::new(
            "a_graphics_decoder_that_fails_before_the_first_frame_leaves_it_to_the_processor",
            unstreamed,
        ),
        Test::new(
            "a_processor_s_decoder_that_fails_fails_the_camera_once",
            processor_failed,
        ),
        Test::new(
            "a_failure_outside_the_decoder_is_not_left_to_the_processor",
            elsewhere,
        ),
        Test::new("a_jpeg_camera_without_a_decoder_fails", undecoded),
        Test::new(
            "a_graphics_decoder_that_refuses_the_camera_s_caps_leaves_it_to_the_processor",
            caps_refused,
        ),
        Test::new(
            "a_graphics_decoder_that_does_not_open_leaves_it_to_the_processor",
            unopened,
        ),
        Test::new(
            "a_camera_that_does_not_start_is_not_left_to_the_processor",
            unstartable,
        ),
        Test::new(
            "a_format_gtk_does_not_take_is_converted_by_a_graphics_converter_that_can",
            graphics_converted,
        ),
        Test::new(
            "a_format_gtk_takes_passes_a_graphics_converter_by",
            graphics_unneeded,
        ),
        Test::new(
            "a_graphics_converter_that_takes_not_the_frames_leaves_them_to_the_processor",
            graphics_unfit,
        ),
        Test::new(
            "the_viewfinder_s_sink_keeps_no_frame_of_the_camera_s",
            no_last_sample,
        ),
        Test::new(
            "the_window_drawn_by_the_processor_is_said_as_such",
            drawn_by_processor,
        ),
        Test::new(
            "an_invalidation_before_any_frame_is_not_the_first_frame",
            no_frame_yet,
        ),
        Test::new(
            "the_viewfinder_draws_each_turn_as_the_model_corrects_a_frame",
            every_turn,
        ),
        Test::new(
            "a_paintable_without_an_orientation_is_not_turned",
            unturnable,
        ),
        Test::new(
            "the_viewfinder_shows_the_camera_s_frames_in_their_order_each_once",
            in_order,
        ),
        Test::ignored(
            "the_viewfinder_shows_the_camera_s_frames_at_its_rate",
            "a measurement: run it with --ignored when the viewfinder's frame rate is in \
             question, alone, on a quiet machine",
            at_its_rate,
        ),
    ]
}

/// A window on a scratch directory with `camera` plugged in and the JPEG
/// decoders `decoders`, streaming.
fn streamed(
    camera: Plugged,
    decoders: &'static [(&'static str, Unit)],
) -> atomos_camera::window::Window {
    streamed_with(
        camera,
        Devices {
            jpeg_decoders: decoders,
            ..TESTED
        },
    )
}

/// A window on a scratch directory with `camera` plugged in and the
/// graphics processor's converters `converters`, streaming.
fn converting(
    camera: Plugged,
    converters: &'static [(&'static [&'static str], Unit)],
) -> atomos_camera::window::Window {
    streamed_with(
        camera,
        Devices {
            converters,
            ..TESTED
        },
    )
}

/// A window on a scratch directory with `camera` plugged in and
/// `devices`, streaming.
fn streamed_with(camera: Plugged, devices: Devices) -> atomos_camera::window::Window {
    let root = atomos_testkit::directory!();
    let window = opened_with(
        places(root.path()),
        &[camera],
        Answers::Granted,
        devices,
        &fresh_settings(),
    );
    streaming(&window);
    window
}

/// The way the window's frames take, once it streams.
fn path_of(window: &atomos_camera::window::Window) -> Path {
    window
        .path()
        .unwrap_or_else(|| panic!("the streaming camera has no way said"))
}

/// How the tests' window reaches the screen: the tests' compositor takes
/// no DMA-BUF -- the atomos compositor serves shared memory alone until
/// roadmap M22.5 -- so the processor draws it, as Cairo where GTK's
/// renderer is Cairo, as Mesa's software rasteriser otherwise.
fn expected_drawing(window: &atomos_camera::window::Window) -> Drawing {
    let cairo = window
        .renderer()
        .is_some_and(|renderer| renderer.is::<gtk::gsk::CairoRenderer>());
    if cairo {
        Drawing::Cairo
    } else {
        Drawing::Software
    }
}

/// The end of the journal's line for `drawing`.
fn said_of(drawing: Drawing) -> &'static str {
    match drawing {
        Drawing::Cairo => "; GTK draws the window with the processor: its renderer is Cairo",
        Drawing::Software => {
            "; the compositor takes no DMA-BUF: Mesa draws the window with the processor"
        }
        Drawing::Graphics => panic!("the tests' compositor takes no DMA-BUF"),
    }
}

/// A camera that sends I420 in shared memory: GTK takes I420 neither
/// from it nor as a DMA-BUF it is not, and the processor converts it --
/// the one copy the way has, said as such.
fn converted() {
    let window = streamed(USB, TESTED.jpeg_decoders);
    let path = path_of(&window);
    assert_eq!(path.sent, "I420");
    assert_eq!(path.decoder, None);
    assert_eq!(path.fed, Memory::System);
    assert_eq!(path.converter, Some(Unit::Processor), "{path:?}");
    let Shown::System(format) = &path.shown else {
        panic!("{path:?}: system memory's frames reach GTK in system memory")
    };
    assert_ne!(format, "I420", "{path:?}");
    assert!(path.uses_processor());
    assert_eq!(
        path.said(),
        format!(
            "the viewfinder's frames: I420 from the camera as system memory, converted to {format} by the processor, uploaded by GTK from system memory in {format}: the camera hands over no DMA-BUF{}",
            said_of(expected_drawing(&window))
        )
    );
    closed(&window);
}

/// A camera that sends `BGRx`, which GTK takes from system memory: passed
/// on unconverted, GTK's upload the one copy.
fn unconverted() {
    let camera = Plugged {
        sends: Sends::Bgrx,
        ..Plugged::camera("libcamera_soft", "Software ISP Camera")
    };
    let window = streamed(camera, TESTED.jpeg_decoders);
    assert_eq!(
        path_of(&window),
        Path {
            sent: "BGRx".to_owned(),
            decoder: None,
            fed: Memory::System,
            converter: None,
            shown: Shown::System("BGRx".to_owned()),
            drawing: expected_drawing(&window),
        }
    );
    closed(&window);
}

/// A camera that sends JPEG.
const JPEG: Plugged = Plugged {
    sends: Sends::Jpeg,
    ..Plugged::camera("v4l2_input.jpeg", "JPEG Camera")
};

/// The decoders of the list `GStreamer` lacks are passed over: the
/// processor's decodes.
fn first_installed() {
    let window = streamed(
        JPEG,
        &[
            ("atomosnosuchjpegdecoder", Unit::Graphics),
            ("jpegdec", Unit::Processor),
        ],
    );
    let path = path_of(&window);
    assert_eq!(path.sent, "JPEG");
    assert_eq!(path.decoder, Some(Unit::Processor));
    assert!(path.uses_processor());
    assert!(
        path.said()
            .starts_with("the viewfinder's frames: JPEG from the camera, decoded by the processor into system memory"),
        "{}",
        path.said()
    );
    closed(&window);
}

/// A graphics processor's decoder whose pads take no JPEG -- `pngdec`
/// standing in for one -- is given `jpegparse` before it, as its pads take
/// not the camera's caps, and cannot be linked (nor built where the
/// machine has no `jpegparse`): the processor's decodes the camera, which
/// streams.
fn unlinked() {
    let window = streamed(
        JPEG,
        &[("pngdec", Unit::Graphics), ("jpegdec", Unit::Processor)],
    );
    assert_eq!(
        window.pipeline().and_then(|pipeline| pipeline.decoder()),
        Some(Unit::Processor)
    );
    assert_eq!(window.state(), State::Viewing);
    closed(&window);
}

/// A graphics processor's decoder that takes the camera's JPEG and fails
/// on its first frame -- the tests' own, as a VA driver that cannot
/// decode a camera's sampling would -- fails the stream before its first
/// frame: the processor's decodes the camera, which streams.
fn unstreamed() {
    decoder::registered();
    let window = streamed(
        JPEG,
        &[
            (decoder::NAME, Unit::Graphics),
            ("jpegdec", Unit::Processor),
        ],
    );
    assert_eq!(path_of(&window).decoder, Some(Unit::Processor));
    closed(&window);
}

/// A window on a scratch directory with `camera` plugged in and the JPEG
/// decoders `decoders`, once the camera failed: the failure page, the
/// camera's source made once -- it is not played again.
fn failed_once(
    camera: Plugged,
    decoders: &'static [(&'static str, Unit)],
) -> atomos_camera::window::Window {
    let root = atomos_testkit::directory!();
    let devices = Devices {
        jpeg_decoders: decoders,
        ..TESTED
    };
    let before = provider::made();
    let window = opened_with(
        places(root.path()),
        &[camera],
        Answers::Granted,
        devices,
        &fresh_settings(),
    );
    until("the camera fails", || window.state() == State::Failed);
    assert_eq!(window.page(), "failed");
    assert!(window.pipeline().is_none());
    assert_eq!(provider::made() - before, 1, "the camera is played once");
    window
}

/// The processor's decoder failing before the first frame has no other to
/// leave the camera to: it fails, once.
fn processor_failed() {
    decoder::registered();
    closed(&failed_once(JPEG, &[(decoder::NAME, Unit::Processor)]));
}

/// A camera whose stream fails before its first frame, not in the graphics
/// processor's decoder, fails as it would with the processor's: the
/// decoder is not blamed for it, nor the camera played again.
fn elsewhere() {
    let camera = Plugged {
        sends: Sends::JpegFailure,
        ..Plugged::camera("v4l2_input.jpeg-failure", "Failing JPEG Camera")
    };
    closed(&failed_once(
        camera,
        &[("jpegdec", Unit::Graphics), ("jpegdec", Unit::Processor)],
    ));
}

/// A JPEG camera with no decoder installed shows the failure page.
fn undecoded() {
    closed(&failed_once(
        JPEG,
        &[("atomosnosuchjpegdecoder", Unit::Processor)],
    ));
}

/// A graphics processor's decoder whose template takes the camera's JPEG
/// but whose driver refuses its caps as they arrive -- the tests' own, as
/// a VA driver that does not decode the camera's sampling does -- is the
/// decoder's failure, not the stream's: the processor's decodes the
/// camera, which streams.
fn caps_refused() {
    decoder::registered();
    let window = streamed(
        JPEG,
        &[
            (decoder::REFUSING, Unit::Graphics),
            ("jpegdec", Unit::Processor),
        ],
    );
    assert_eq!(path_of(&window).decoder, Some(Unit::Processor));
    closed(&window);
}

/// A graphics processor's decoder that does not open -- a VA driver that
/// fails to initialise -- fails the pipeline's start as the decoder's own
/// failure: the processor's decodes the camera, which streams.
fn unopened() {
    decoder::registered();
    let window = streamed(
        JPEG,
        &[
            (decoder::UNOPENED, Unit::Graphics),
            ("jpegdec", Unit::Processor),
        ],
    );
    assert_eq!(path_of(&window).decoder, Some(Unit::Processor));
    closed(&window);
}

/// A JPEG camera whose source does not start fails as the camera, whichever
/// decoder it has: it is played once, not again by the processor's
/// decoder.
fn unstartable() {
    let camera = Plugged {
        sends: Sends::JpegUnstartable,
        ..Plugged::camera("v4l2_input.unstartable", "Unstartable JPEG Camera")
    };
    closed(&failed_once(
        camera,
        &[("jpegdec", Unit::Graphics), ("jpegdec", Unit::Processor)],
    ));
}

/// The processor's `videoconvert`, standing in for a converter of the
/// graphics processor's -- the machines that run the tests have none --
/// chosen for a camera in shared memory whose I420 GTK takes not: the
/// converter converts, the processor's last conversion is passed by.
fn graphics_converted() {
    let window = converting(USB, &[(&["videoconvert"], Unit::Graphics)]);
    let path = path_of(&window);
    assert_eq!(path.converter, Some(Unit::Graphics), "{path:?}");
    let Shown::System(format) = &path.shown else {
        panic!("{path:?}: the stand-in converts into system memory")
    };
    assert!(
        path.said()
            .contains(&format!("converted to {format} by the graphics processor")),
        "{}",
        path.said()
    );
    closed(&window);
}

/// A camera in a format GTK takes from system memory gets no converter of
/// the graphics processor's, though one is there.
fn graphics_unneeded() {
    let camera = Plugged {
        sends: Sends::Bgrx,
        ..Plugged::camera("libcamera_soft", "Software ISP Camera")
    };
    let window = converting(camera, &[(&["videoconvert"], Unit::Graphics)]);
    assert_eq!(path_of(&window).converter, None);
    closed(&window);
}

/// A converter of the graphics processor's that takes not the camera's
/// frames -- `jpegdec`, standing in for one whose driver serves not the
/// format -- is passed over: the processor converts.
fn graphics_unfit() {
    let window = converting(USB, &[(&["jpegdec"], Unit::Graphics)]);
    assert_eq!(path_of(&window).converter, Some(Unit::Processor));
    closed(&window);
}

/// A picture is the tee's last frame: the viewfinder's sink keeps no
/// frame of the camera's besides the one it shows (its `last-sample` off),
/// one buffer fewer held from the camera.
fn no_last_sample() {
    let window = streamed(USB, TESTED.jpeg_decoders);
    let pipeline = window
        .pipeline()
        .unwrap_or_else(|| panic!("the streaming camera has a pipeline"));
    let sink = pipeline.viewfinder();
    assert!(!sink.property::<bool>("enable-last-sample"));
    assert!(
        sink.property::<Option<gstreamer::Sample>>("last-sample")
            .is_none()
    );
    closed(&window);
}

/// On the tests' compositor, which takes no DMA-BUF, the processor draws
/// the window, and the journal's line says so at notice, whatever way the
/// frames took to GTK.
fn drawn_by_processor() {
    let window = streamed(USB, TESTED.jpeg_decoders);
    let drawing = window.drawing();
    assert_eq!(drawing, expected_drawing(&window));
    assert_ne!(drawing, Drawing::Graphics);
    let path = path_of(&window);
    assert_eq!(path.drawing, drawing);
    assert!(path.said().ends_with(said_of(drawing)), "{}", path.said());
    assert_eq!(pipeline::priority(&path), atomos_journal::Priority::Notice);
    let line = journal::awaited(Sought::Text(&path.said()));
    assert_eq!(line.priority, atomos_journal::Priority::Notice);
    closed(&window);
}

/// The viewfinder's paintable invalidated before any frame has taken the
/// way to it -- as GTK may for its own reasons -- is not the camera
/// streaming: the window waits for the camera's first frame, and streams
/// once it is drawn.
fn no_frame_yet() {
    let root = atomos_testkit::directory!();
    let holding = provider::holding();
    let window = opened_with(
        places(root.path()),
        &[USB],
        Answers::Granted,
        TESTED,
        &fresh_settings(),
    );
    until("the camera plays", || window.pipeline().is_some());
    let pipeline = window
        .pipeline()
        .unwrap_or_else(|| panic!("the camera's pipeline is built"));
    pipeline.paintable().invalidate_contents();
    drained();
    assert_eq!(window.path(), None, "no frame has taken the way");
    assert_ne!(window.state(), State::Viewing);
    drop(holding);
    streaming(&window);
    assert_eq!(path_of(&window).sent, "I420");
    closed(&window);
}

/// Where the model's correction takes the frame's pixel to the pixel
/// `(x, y)` of the corrected frame: the frame `width` by `height`, turned
/// counter-clockwise a quarter at a time, then mirrored left to right.
fn source_of(
    orientation: Orientation,
    width: usize,
    height: usize,
    (x, y): (usize, usize),
) -> (usize, usize) {
    let quarters = orientation.rotation.degrees() / 90;
    let (mut wide, mut high) = if quarters % 2 == 1 {
        (height, width)
    } else {
        (width, height)
    };
    let (mut column, mut row) = (x, y);
    if orientation.mirrored {
        column = wide - 1 - column;
    }
    for _ in 0..quarters {
        // A quarter counter-clockwise took (x, y) of a frame `high` wide
        // to (y, high - 1 - x).
        (column, row) = (high - 1 - row, column);
        (wide, high) = (high, wide);
    }
    (column, row)
}

/// The viewfinder's paintable drawn at the size of the corrected frame,
/// by GTK's software renderer as the window tests draw.
fn drawn(paintable: &gtk::gdk::Paintable, width: u16, height: u16) -> Image {
    let snapshot = gtk::Snapshot::new();
    paintable.snapshot(&snapshot, f64::from(width), f64::from(height));
    let node = snapshot
        .to_node()
        .unwrap_or_else(|| panic!("the paintable draws nothing"));
    let renderer = gtk::gsk::CairoRenderer::new();
    let display = gtk::gdk::Display::default().unwrap_or_else(|| panic!("no display"));
    renderer
        .realize_for_display(&display)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let bounds = gtk::graphene::Rect::new(0.0, 0.0, f32::from(width), f32::from(height));
    let texture = renderer.render_texture(&node, Some(&bounds));
    renderer.unrealize();
    Image::of(&texture)
}

/// Every one of the eight turns the paintable is asked for draws the
/// frame as the model corrects it, and as no other turn does: a front
/// camera's paintable, turned by [`pipeline::orient`] and drawn, held to
/// the frame the camera sends, moved pixel by pixel.
fn every_turn() {
    let root = atomos_testkit::directory!();
    let window = opened_with(
        places(root.path()),
        &[FRONT],
        Answers::Granted,
        TESTED,
        &fresh_settings(),
    );
    streaming(&window);
    let frame = sent(root.path());
    let viewfinder: gtk::Picture = part(&window, "viewfinder");
    let paintable = viewfinder
        .paintable()
        .unwrap_or_else(|| panic!("the viewfinder shows no paintable"));
    let turns: Vec<Orientation> = [false, true]
        .into_iter()
        .flat_map(|mirrored| Rotation::ALL.map(|rotation| Orientation { rotation, mirrored }))
        .collect();
    for asked in &turns {
        pipeline::orient(&paintable, *asked)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let quarter = asked.rotation.degrees() % 180 == 90;
        let (width, height) = if quarter {
            (480_u16, 640_u16)
        } else {
            (640, 480)
        };
        let taken = drawn(&paintable, width, height);
        let distances: Vec<(u64, Orientation)> = turns
            .iter()
            .filter(|other| (other.rotation.degrees() % 180 == 90) == quarter)
            .map(|other| {
                (
                    distance(&taken, &frame, |x, y| source_of(*other, 640, 480, (x, y))),
                    *other,
                )
            })
            .collect();
        let best = distances
            .iter()
            .min_by_key(|(sum, _)| *sum)
            .copied()
            .unwrap_or_else(|| panic!("no turn to compare"));
        assert_eq!(
            best.1, *asked,
            "{asked:?} drawn as {:?}: {distances:?}",
            best.1
        );
        let next = distances
            .iter()
            .filter(|(_, other)| other != asked)
            .map(|(sum, _)| *sum)
            .min()
            .unwrap_or(u64::MAX);
        assert!(best.0 * 4 < next, "{asked:?}: {distances:?}");
    }
    closed(&window);
}

/// A paintable that is not the viewfinder sink's has no orientation to be
/// drawn in: the turn asked is named in the failure. Here and not among
/// the unit tests: GDK's paintable registers its value transformations in
/// GLib's one table as its interface is first used, which GLib writes
/// without a lock, and the unit tests' program starts `GStreamer` -- which
/// writes the same table -- on many threads at once beside it, which
/// corrupted the heap (`realloc(): invalid old size`, measurement 0345).
/// This program starts `GStreamer` first in its `main`, as the Camera
/// does, and makes GDK's objects on GTK's thread alone (roadmap M22.386).
fn unturnable() {
    let paintable = gtk::gdk::Paintable::new_empty(4, 3);
    let turned = Orientation {
        rotation: Rotation::Quarter,
        mirrored: true,
    };
    assert!(matches!(
        pipeline::orient(&paintable, turned),
        Err(pipeline::Error::Unturned("flip-rotate-90"))
    ));
}

/// What load cannot change of the frames the viewfinder shows, judged
/// in every gate where `at_its_rate` cannot be: each frame the camera
/// gives the viewfinder's branch is a time later than the one before;
/// those that reach the sink reach it in the order given, none twice; the
/// viewfinder is drawn anew no more often than frames reached its sink
/// while the drawings were counted, but for the one it held as they began.
/// The frames lost on the way -- every frame given before the last one
/// that reached the sink and not itself reached -- are counted and said in
/// the failure's words, never bounded: a loaded machine loses more.
fn in_order() {
    const FRAMES: usize = 30;
    let window = streamed(USB, TESTED.jpeg_decoders);
    let sink = window
        .pipeline()
        .unwrap_or_else(|| panic!("the streaming camera has a pipeline"))
        .viewfinder()
        .clone();
    let queue = queue_before(&sink);
    let (given, given_probe) = times_at(&queue);
    let (reached, reached_probe) = times_at(&sink);
    let viewfinder: gtk::Picture = part(&window, "viewfinder");
    let paintable = viewfinder
        .paintable()
        .unwrap_or_else(|| panic!("the viewfinder shows no paintable"));
    let count = || reached.lock().unwrap_or_else(PoisonError::into_inner).len();
    // Drawings are counted from a frame that reached the sink under its
    // probe on: the sink keeps one frame for the main context, and the
    // next replaces it where it was not yet drawn, so none that came
    // before the probe is drawn after it.
    until("a frame reaches the viewfinder's sink", || count() > 0);
    let shown = Rc::new(Cell::new(0_usize));
    let counted = Rc::clone(&shown);
    // The drawings are held to the frames that reached the sink while they
    // were counted: read before the handler is connected and after it is
    // let go, both on this thread, which alone draws.
    let reached_before = count();
    let handler = paintable.connect_invalidate_contents(move |_| counted.set(counted.get() + 1));
    until(
        &format!("{FRAMES} frames reach the viewfinder, one drawn"),
        || count() >= reached_before + FRAMES && shown.get() > 0,
    );
    paintable.disconnect(handler);
    let reached_while = count() - reached_before;
    // The sink's probe goes first: a frame is taken at the queue before it
    // reaches the sink, so every frame the sink's list holds was given
    // under the queue's probe or before it.
    let reached_all = removed(&sink, reached_probe, &reached);
    let given = removed(&queue, given_probe, &given);
    let first = *given
        .first()
        .unwrap_or_else(|| panic!("no frame given the viewfinder"));
    // Frames given before the queue's probe ran reach the sink first.
    let reached: Vec<Option<gstreamer::ClockTime>> = reached_all
        .iter()
        .copied()
        .filter(|time| *time >= first)
        .collect();
    assert!(
        given.iter().all(Option::is_some) && given.windows(2).all(|pair| pair[0] < pair[1]),
        "the camera's frames, each a time later: {given:?}"
    );
    let mut rest = given.iter();
    assert!(
        reached.iter().all(|time| rest.any(|other| other == time)),
        "reached in the order given, none twice: {reached:?} of {given:?}"
    );
    let newest = reached
        .last()
        .copied()
        .unwrap_or_else(|| panic!("no frame given reached the sink: {given:?}"));
    let lost = given.iter().filter(|time| **time <= newest).count() - reached.len();
    // One frame more than reached: the one the sink held for the main
    // context as the counting began, drawn once it ran.
    assert!(
        shown.get() <= reached_while + 1,
        "drawn {} times while {reached_while} frames reached the sink, {lost} lost on the way",
        shown.get()
    );
    closed(&window);
}

/// The probe `probe` taken off `element`'s sink pad, and the times it
/// took.
fn removed(
    element: &gstreamer::Element,
    probe: gstreamer::PadProbeId,
    times: &Mutex<Vec<Option<gstreamer::ClockTime>>>,
) -> Vec<Option<gstreamer::ClockTime>> {
    element
        .static_pad("sink")
        .unwrap_or_else(|| panic!("{}'s sink pad", element.name()))
        .remove_probe(probe);
    times.lock().unwrap_or_else(PoisonError::into_inner).clone()
}

/// The queue that heads the viewfinder's branch, upstream of its `sink`.
fn queue_before(sink: &gstreamer::Element) -> gstreamer::Element {
    let mut element = sink.clone();
    loop {
        let factory = element.factory().map(|factory| factory.name());
        if factory.as_deref() == Some("queue") {
            return element;
        }
        element = element
            .static_pad("sink")
            .and_then(|pad| pad.peer())
            .and_then(|peer| peer.parent_element())
            .unwrap_or_else(|| panic!("no queue before the viewfinder's sink"));
    }
}

/// The times of the frames that pass `element`'s sink pad from now on,
/// in order, and the probe that takes them.
fn times_at(
    element: &gstreamer::Element,
) -> (
    Arc<Mutex<Vec<Option<gstreamer::ClockTime>>>>,
    gstreamer::PadProbeId,
) {
    let times = Arc::new(Mutex::new(Vec::new()));
    let probe = element
        .static_pad("sink")
        .and_then(|pad| {
            pad.add_probe(
                gstreamer::PadProbeType::BUFFER | gstreamer::PadProbeType::BUFFER_LIST,
                {
                    let times = Arc::clone(&times);
                    move |_, info| {
                        let mut times = times.lock().unwrap_or_else(PoisonError::into_inner);
                        match &info.data {
                            Some(gstreamer::PadProbeData::Buffer(buffer)) => {
                                times.push(buffer.pts());
                            }
                            Some(gstreamer::PadProbeData::BufferList(list)) => {
                                times.extend(list.iter().map(gstreamer::BufferRef::pts));
                            }
                            _ => {}
                        }
                        gstreamer::PadProbeReturn::Ok
                    }
                },
            )
        })
        .unwrap_or_else(|| panic!("a probe on {}'s sink pad", element.name()));
    (times, probe)
}

/// The frame rate, a measurement (rule 45): the camera's 30 frames a
/// second, I420 converted by the processor on the way, reach the
/// viewfinder at that rate. It is counted on the wall clock, which a gate
/// cannot judge: the leaky queue before the viewfinder drops a frame
/// wherever the main context ran none for two of the camera's periods, as
/// a gate machine at two to four times its processors keeps it from
/// running (2026-12-23: 38 and 43 of 60 frames in two lanes). On a quiet
/// machine three quarters of the frames in two seconds is the floor, and a
/// way whose conversion took more than a period would fall below half.
fn at_its_rate() {
    let window = streamed(USB, TESTED.jpeg_decoders);
    let viewfinder: gtk::Picture = part(&window, "viewfinder");
    let paintable = viewfinder
        .paintable()
        .unwrap_or_else(|| panic!("the viewfinder shows no paintable"));
    let shown = Rc::new(Cell::new(0_u32));
    let counted = Rc::clone(&shown);
    let handler = paintable.connect_invalidate_contents(move |_| counted.set(counted.get() + 1));
    running(2);
    paintable.disconnect(handler);
    assert!(
        shown.get() >= 45,
        "{} of 60 frames shown in two seconds",
        shown.get()
    );
    closed(&window);
}

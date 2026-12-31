// SPDX-License-Identifier: GPL-3.0-or-later

//! A touchpad's gestures in a GTK 4 window (roadmap M22.425): a pinch read
//! by GTK's zoom recogniser, and a hold of the fingers that stops a
//! scrolled window's kinetic scroll.

use std::os::unix::net::UnixListener;
use std::sync::mpsc;

use atomos_compositor::headless::Headless;
use atomos_compositor::input::Event;
use atomos_compositor::session::Session;
use atomos_compositor::time::now_us;
use atomos_wayland::seat::{AxisFrame, AxisValue, Gesture, GestureUpdate};
use atomos_wayland_protocols::wayland::server::wl_pointer::AxisSource;
use gtk::prelude::{
    AdjustmentExt as _, EventControllerExt as _, GtkWindowExt as _, WidgetExt as _,
    WidgetExtManual as _,
};

use super::common::keyboard::us;
use super::{
    CLIENT, PATIENCE, after_painting, client_started, ended, lines_of, listening, small_session,
    turned_until,
};

/// The client of the gestures' test: a tall drawing in a scrolled window,
/// with GTK's pinch recogniser, as an image viewer and a scrolled list have
/// them, and a kinetic scroll controller on the window. It says `ready`
/// once it painted, `zoomed SCALE` at each scale its `GtkGestureZoom`
/// reads, `scroll begun`, `scrolled DY` and `scroll ended` as its scroll
/// controller begins, steps and ends a scroll -- the begin a scrolled
/// window stops its kinetic scroll at, which a hold of the fingers makes
/// (`gtkeventcontrollerscroll.c`, its hold events; `gtkscrolledwindow.c`,
/// `stop_kinetic_scrolling_cb`) -- and `at OFFSET` at each frame, the
/// scrolled window's offset then.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn gesturing_client() {
    gtk::init().expect("GTK on the compositor's display");
    let area = gtk::DrawingArea::builder()
        .content_width(200)
        .content_height(20_000)
        .build();
    let zoom = gtk::GestureZoom::new();
    zoom.connect_scale_changed(|_, scale| println!("zoomed {scale:.2}"));
    area.add_controller(zoom);
    let scroll = gtk::EventControllerScroll::new(
        gtk::EventControllerScrollFlags::VERTICAL | gtk::EventControllerScrollFlags::KINETIC,
    );
    // Ahead of the scrolled window's own, which keeps a scroll's later
    // events from the widgets in it.
    scroll.set_propagation_phase(gtk::PropagationPhase::Capture);
    scroll.connect_scroll_begin(|_| println!("scroll begun"));
    scroll.connect_scroll_end(|_| println!("scroll ended"));
    scroll.connect_scroll(|_, _, dy| {
        println!("scrolled {dy:.1}");
        gtk::glib::Propagation::Proceed
    });
    let scrolled = gtk::ScrolledWindow::builder()
        .kinetic_scrolling(true)
        .child(&area)
        .build();
    let offset = scrolled.vadjustment();
    scrolled.add_tick_callback(move |_, _| {
        println!("at {:.0}", offset.value());
        gtk::glib::ControlFlow::Continue
    });
    let window = gtk::Window::builder()
        .title("atomos")
        .default_width(200)
        .default_height(120)
        .decorated(false)
        .child(&scrolled)
        .build();
    window.add_controller(scroll);
    after_painting(&area, || println!("ready"));
    window.present();
    let main = gtk::glib::MainLoop::new(None, false);
    let quit = main.clone();
    gtk::glib::timeout_add_local_once(PATIENCE, move || quit.quit());
    main.run();
}

/// The offsets among `lines` the gestures' client said at its frames, in
/// order.
fn offsets_said(lines: &[String]) -> Vec<i64> {
    lines
        .iter()
        .filter_map(|line| line.strip_prefix("at "))
        .filter_map(|offset| offset.parse().ok())
        .collect()
}

/// Two fingers flung down `session`'s touchpad: six steps of 30 pixels,
/// 10 ms apart by their times, then the fingers lifted -- a fling a
/// scrolled window carries on kinetically. Each step is handed once the
/// gestures' client said the one before, so that GTK reads each in a frame
/// of its own (it merges the scrolls one frame reads into one): whether
/// the client said each step and the end.
fn flung(
    session: &mut Session<Headless>,
    listener: &UnixListener,
    heard: &mpsc::Receiver<String>,
    lines: &mut Vec<String>,
) -> bool {
    let start = now_us().expect("the clock");
    let scrolled = |lines: &[String]| {
        lines
            .iter()
            .filter(|line| line.starts_with("scrolled "))
            .count()
    };
    let before = scrolled(lines);
    for step in 0..7_usize {
        let lifted = step == 6;
        let offset = i64::try_from(step).expect("a step") * 10_000;
        session.input(
            Event::Scroll {
                time_us: start + offset,
                axes: AxisFrame {
                    source: Some(AxisSource::Finger),
                    vertical: AxisValue {
                        value: if lifted { 0.0 } else { 30.0 },
                        value120: 0,
                        stop: lifted,
                        inverted: false,
                    },
                    horizontal: AxisValue::default(),
                },
            },
            now_us().expect("the clock"),
        );
        let said = turned_until(session, listener, heard, lines, |_, lines| {
            if lifted {
                lines.iter().any(|line| line == "scroll ended")
            } else {
                scrolled(lines) > before + step
            }
        });
        if !said {
            return false;
        }
    }
    true
}

/// A two-finger fling on `session`'s touchpad, and once the gestures'
/// client's list glides on from it, a hold of two fingers begun and,
/// after eight frames from its begin, ended: whether the list glided,
/// whether the hold was begun, said eight frames and ended, and where in
/// `lines` the hold's lines begin.
fn flung_and_held(
    session: &mut Session<Headless>,
    listener: &UnixListener,
    heard: &mpsc::Receiver<String>,
    lines: &mut Vec<String>,
) -> (bool, bool, usize) {
    // The list moves on, frame by frame, once the fingers left.
    let gliding = flung(session, listener, heard, lines)
        && turned_until(session, listener, heard, lines, |_, lines| {
            let after = lines
                .iter()
                .rposition(|line| line == "scroll ended")
                .map_or(&[][..], |ended| &lines[ended..]);
            let offsets = offsets_said(after);
            offsets.windows(2).filter(|pair| pair[0] < pair[1]).count() >= 2
        });
    let before_hold = lines.len();
    if !gliding {
        return (false, false, before_hold);
    }
    let hold_event = |begun| {
        if begun {
            Event::GestureBegin {
                time_us: 0,
                gesture: Gesture::Hold,
                fingers: 2,
            }
        } else {
            Event::GestureEnd {
                time_us: 0,
                cancelled: false,
            }
        }
    };
    touchpad_said(session, &[hold_event(true)]);
    let framed = turned_until(session, listener, heard, lines, |_, lines| {
        let after = &lines[before_hold..];
        after
            .iter()
            .position(|line| line == "scroll begun")
            .is_some_and(|begun| offsets_said(&after[begun..]).len() > 8)
    });
    if framed {
        touchpad_said(session, &[hold_event(false)]);
    }
    let held = framed
        && turned_until(session, listener, heard, lines, |_, lines| {
            lines[before_hold..]
                .iter()
                .any(|line| line == "scroll ended")
        });
    (true, held, before_hold)
}

/// The gestures' client's offsets in `lines` around the hold whose lines
/// begin at `before_hold`: rising at its last two frames before the hold
/// began, the list still gliding, and one offset over eight frames after
/// its begin, the first aside.
fn stopped_by_the_hold(lines: &[String], before_hold: usize) {
    let after = &lines[before_hold..];
    let begun = after
        .iter()
        .position(|line| line == "scroll begun")
        .unwrap_or(after.len());
    // Still gliding when the hold began: its last two frames before rose.
    let before = offsets_said(&lines[..before_hold + begun]);
    assert!(
        before
            .last_chunk::<2>()
            .is_some_and(|[earlier, later]| earlier < later),
        "the list had stopped before the hold: {before:?}"
    );
    let still = offsets_said(&after[begun..]);
    assert!(
        still
            .iter()
            .skip(1)
            .take(8)
            .all(|offset| Some(offset) == still.get(1)),
        "the list moved on after the hold: {still:?}; lines {lines:?}"
    );
}

/// The gesture events `events` handed to `session` as the seat's touchpad
/// says them, each at the clock's time.
fn touchpad_said(session: &mut Session<Headless>, events: &[Event]) {
    for event in events {
        let now = now_us().expect("the clock");
        let event = match *event {
            Event::GestureBegin {
                gesture, fingers, ..
            } => Event::GestureBegin {
                time_us: now,
                gesture,
                fingers,
            },
            Event::GestureUpdate {
                update, fingers, ..
            } => Event::GestureUpdate {
                time_us: now,
                update,
                fingers,
            },
            Event::GestureEnd { cancelled, .. } => Event::GestureEnd {
                time_us: now,
                cancelled,
            },
            other => other,
        };
        session.input(event, now);
    }
}

/// Verifies: M22.425. Technique: example. Oracle: GTK 4 -- `GtkGestureZoom`'s
/// scale, `GtkScrolledWindow`'s kinetic scroll stopped by a hold.
#[test]
fn a_gtk_window_zooms_by_a_pinch_and_a_hold_stops_its_kinetic_scroll() {
    if std::env::var_os(CLIENT).is_some() {
        gesturing_client();
        return;
    }
    let (runtime, listener) = listening();
    let mut session = small_session(us());
    let mut child = client_started(
        &mut session,
        &runtime,
        "gestures::a_gtk_window_zooms_by_a_pinch_and_a_hold_stops_its_kinetic_scroll",
    );
    let (heard, reader) = lines_of(&mut child);
    let mut lines = Vec::new();
    let ready = turned_until(
        &mut session,
        &listener,
        &heard,
        &mut lines,
        |session, lines| {
            lines.iter().any(|line| line == "ready")
                && session
                    .desktop()
                    .visible(session.desktop().areas()[0])
                    .next()
                    .is_some()
        },
    );
    // The window, 200x120, is centred: the pointer at the screen's centre
    // is over it.
    session.input(
        Event::Position {
            time_us: now_us().expect("the clock"),
            x: 160.0,
            y: 120.0,
        },
        now_us().expect("the clock"),
    );
    let pinch = |scale| Event::GestureUpdate {
        time_us: 0,
        update: GestureUpdate::Pinch {
            dx: 0.0,
            dy: 0.0,
            scale,
            rotation: 0.0,
        },
        fingers: None,
    };
    if ready {
        touchpad_said(
            &mut session,
            &[
                Event::GestureBegin {
                    time_us: 0,
                    gesture: Gesture::Pinch,
                    fingers: 2,
                },
                pinch(1.5),
                pinch(2.0),
                Event::GestureEnd {
                    time_us: 0,
                    cancelled: false,
                },
            ],
        );
    }
    let zoomed = ready
        && turned_until(&mut session, &listener, &heard, &mut lines, |_, lines| {
            lines.iter().any(|line| line == "zoomed 2.00")
        });
    let (gliding, held, before_hold) = if zoomed {
        flung_and_held(&mut session, &listener, &heard, &mut lines)
    } else {
        (false, false, lines.len())
    };
    let said = ended(child);
    let _joined = reader.join();
    assert!(
        held,
        "ready {ready}, zoomed {zoomed}, gliding {gliding}; lines {lines:?}; the client {said}"
    );
    stopped_by_the_hold(&lines, before_hold);
    // The pinch's scales in their order, the first its 1.5.
    let scales: Vec<_> = lines
        .iter()
        .filter(|line| line.starts_with("zoomed "))
        .collect();
    assert_eq!(
        scales.first().map(|line| line.as_str()),
        Some("zoomed 1.50"),
        "{lines:?}"
    );
}

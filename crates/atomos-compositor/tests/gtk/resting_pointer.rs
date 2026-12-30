// SPDX-License-Identifier: GPL-3.0-or-later

//! A page under a resting pointer: a GTK window whose value changes on its
//! own commits once a change and never its scrollbar, with the kit's
//! stopper of the motion GTK makes up after a layout and without it; and
//! what GTK does for a resting pointer -- the hover, its cursor, the
//! tooltip -- kept by that stopper (roadmap M22.426).

use std::cell::Cell;
use std::time::Duration;

use atomos_compositor::headless::Headless;
use atomos_compositor::input::Event;
use atomos_compositor::session::Session;
use atomos_compositor::time::now_us;
use atomos_display_scale::Scale;
use atomos_monotonic::Monotonic;
use gtk::prelude::{BoxExt as _, GtkWindowExt as _, WidgetExt as _};

use super::common::keyboard::us;
use super::{PATIENCE, Woken, after_painting, ended, listening, rerun_as_client};

/// Set in the client of the still page: `mended` where its window stops
/// the motion GTK makes up after a layout, as every window of a kit app
/// does (`atomos_desktop_kit::pointer`), `unmended` where it does not.
const PAGE: &str = "ATOMOS_COMPOSITOR_TEST_PAGE";

/// The still page's screen.
const PAGE_SCREEN: (u32, u32) = (640, 520);

/// The still page's window, centred on its screen: as tall as the System
/// Monitor's Resources page on the test laptop, whose scrollbar's strip
/// was 445 pixels tall (image r7, 2026-12-25).
const PAGE_WINDOW: (i32, i32) = (600, 480);

/// How often the page's value changes: half a second, so that a sample
/// falls in each of GTK's half-second looks whether to hide its scrollbar.
const SAMPLE: Duration = Duration::from_millis(500);

/// The samples let pass after the pointer came to rest, before the count:
/// the scrollbar the pointer's coming showed is hidden by then -- GTK shows
/// it for two seconds after the motion, looks each half second and fades
/// it out over one (`INDICATOR_FADE_OUT_DELAY`, `maybe_hide_indicator`,
/// `INDICATOR_FADE_OUT_DURATION`), three and a half at most.
const SETTLING: u32 = 8;

/// The samples the commits are counted over.
const COUNTED: u32 = 8;

/// The samples the commits are counted over after the pointer moved: the
/// scrollbar fades in over the first two.
const MOVED: u32 = 2;

/// The still page's client: a scrolled page taller than its window whose
/// value, a label, changes each [`SAMPLE`]; it says `shown` once it
/// painted, and titles its window `sample N` once the frame that drew the
/// value's Nth change was committed ([`page_titled`]).
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn page_client(mended: bool) {
    gtk::init().expect("GTK on the compositor's display");
    let value = gtk::Label::builder().label("0").xalign(0.0).build();
    let column = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .build();
    column.append(&value);
    // The rest of the page: three windows tall, so that it scrolls.
    column.append(
        &gtk::Box::builder()
            .height_request(PAGE_WINDOW.1 * 3)
            .build(),
    );
    let page = gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::Never)
        .child(&column)
        .build();
    let window = gtk::Window::builder()
        .title("atomos")
        .default_width(PAGE_WINDOW.0)
        .default_height(PAGE_WINDOW.1)
        .decorated(false)
        .child(&page)
        .build();
    if mended {
        atomos_desktop_kit::pointer::synthetic_motion_stopped(&window);
    }
    window.present();
    let sampled = Cell::new(0_u32);
    // The sample changed and not drawn yet, which the frame that draws it
    // names.
    let undrawn = std::rc::Rc::new(Cell::new(None::<u32>));
    let drawn = std::rc::Rc::clone(&undrawn);
    let titled = window.clone();
    after_painting(&window, move || {
        println!("shown");
        // Named after the frame's commit: GDK commits a frame as it paints
        // it, before the frame clock's after-paint handlers connected after
        // its own run, and the compositor reads the title after that commit,
        // as it reads a client's requests, in order.
        let clock = titled
            .frame_clock()
            .expect("the frame clock of the window shown");
        clock.connect_after_paint(move |_| {
            if let Some(sample) = drawn.take() {
                titled.set_title(Some(format!("sample {sample}").as_str()));
            }
        });
        gtk::glib::timeout_add_local(SAMPLE, move || {
            sampled.set(sampled.get() + 1);
            // A value of another width each time, as a rate's is.
            value.set_label(&"8".repeat(usize::try_from(sampled.get() % 7 + 1).unwrap_or(1)));
            undrawn.set(Some(sampled.get()));
            gtk::glib::ControlFlow::Continue
        });
    });
    let main = gtk::glib::MainLoop::new(None, false);
    let quit = main.clone();
    gtk::glib::timeout_add_local_once(PATIENCE, move || quit.quit());
    main.run();
}

/// The still page's window's commits and frames, summed over `summaries`.
fn page_window(summaries: &[atomos_compositor::attribution::Summary]) -> (u64, u64) {
    let window: Vec<_> = summaries
        .iter()
        .flat_map(|summary| &summary.surfaces)
        .filter(|counted| counted.surface.surface.starts_with("xdg_toplevel "))
        .collect();
    assert!(
        !window.is_empty() && window.iter().all(|counted| counted.seen),
        "the page's window was counted, and seen: {summaries:?}"
    );
    (
        window.iter().map(|counted| counted.counts.commits).sum(),
        window.iter().map(|counted| counted.counts.frames()).sum(),
    )
}

/// The still page's window's commits and frames over [`COUNTED`] samples,
/// the pointer at rest over its page, and its commits over the [`MOVED`]
/// samples after the pointer then moved; `mended` or not.
fn page_counted(mended: bool) -> ((u64, u64), u64) {
    let (runtime, listener) = listening();
    let (width, height) = PAGE_SCREEN;
    let mut session = Session::new(
        Headless::new(
            atomos_graphics::Size { width, height },
            Scale::ONE,
            60_000,
            Monotonic,
        )
        .expect("a headless screen"),
        us(),
        None,
    )
    .expect("a session");
    let mut child = rerun_as_client(
        &runtime,
        &runtime.path().join("wayland-0"),
        "resting_pointer::a_page_whose_values_change_under_a_resting_pointer_shows_no_scrollbar",
        (PAGE, if mended { "mended" } else { "unmended" }),
        Some(&super::common::launcher::token(&mut session)),
    );
    let (mut woken, heard, reader) = Woken::reading(listener, &mut child);
    let mut lines = Vec::new();
    // Each span ends on what the compositor read and drew, never on a line
    // of the client's: a line comes on a pipe of its own, read on a thread
    // of the test's, in no order with the client's requests, and the client
    // said each sample's line before it drew the sample. So a span ended
    // on lines -- kept, those heard before it among them -- held none of
    // the window's commits where the client was kept from its processor:
    // the flakes stage's starved row, 1 % of one processor for 0.2 to 2 s,
    // left the span after the pointer's motion its own frames alone (a
    // release run of 2026-12-29, round 14). A span ends once the window's
    // title names the sample `least` or a later one, which the client sets
    // after the commit of the frame that drew it ([`page_client`]), and the
    // frames of every commit read have been drawn, each counted for the
    // window.
    let titled = |woken: &mut Woken, session: &mut Session<Headless>, least: u32| {
        woken.turned_until(session, |session| {
            page_titled(session).is_some_and(|sample| sample >= least)
                && session.desktop().attribution_waiting() == 0
        })
    };
    let pointed = |session: &mut Session<Headless>, x: f64| {
        session.input(
            Event::Position {
                time_us: now_us().expect("the clock"),
                x,
                y: f64::from(height) / 2.0,
            },
            now_us().expect("the clock"),
        );
    };
    let shown = woken.turned_until(&mut session, |_| {
        lines.extend(heard.try_iter());
        lines.iter().any(|said: &String| said == "shown")
    });
    // The pointer comes to rest over the page, at the window's centre.
    pointed(&mut session, f64::from(width) / 2.0);
    let settled = shown && titled(&mut woken, &mut session, SETTLING);
    let from = page_titled(&session).unwrap_or(SETTLING);
    session.set_attributing(true);
    let counted = settled && titled(&mut woken, &mut session, from + COUNTED);
    session.set_attributing(false);
    let resting = session.take_attributed();
    let rested = page_titled(&session).unwrap_or(from + COUNTED);
    // A person moves the pointer over the page: its scrollbar shows.
    session.set_attributing(true);
    pointed(&mut session, f64::from(width) / 2.0 + 8.0);
    let moved = counted && titled(&mut woken, &mut session, rested + MOVED);
    session.set_attributing(false);
    let moving = session.take_attributed();
    let ending = ended(child);
    let _joined = reader.join();
    assert!(
        moved,
        "the page's samples were not drawn: shown {shown}, settled {settled}, counted {counted}; the client {ending}"
    );
    (page_window(&resting), page_window(&moving).0)
}

/// The sample the still page's window's title names, as the compositor
/// read it: the last whose frame its client committed before
/// ([`page_client`]); none before the first.
fn page_titled(session: &Session<Headless>) -> Option<u32> {
    let title = session.desktop().windows().first()?.toplevel.title()?;
    title.as_str().strip_prefix("sample ")?.parse().ok()
}

#[test]
fn a_page_whose_values_change_under_a_resting_pointer_shows_no_scrollbar() {
    // Requirement (M22.426, R22.11): a page whose value changes each
    // sample, the pointer resting over it, commits once a sample and
    // never its scrollbar. Technique: the case of the test laptop's System
    // Monitor (image r7: 478 of 503 commits in 15 s its scrollbar's strip),
    // with its breaker -- the same page without the kit's stopper.
    // Oracle: the compositor's own count of the window's commits and
    // frames (`atomos_compositor::attribution`).
    if let Some(variant) = std::env::var_os(PAGE) {
        page_client(variant == "mended");
        return;
    }
    let samples = u64::from(COUNTED);
    // The breaker: GTK's own motion after each sample's layout shows the
    // scrollbar, which fades in and out at the refresh.
    let ((commits, frames), _) = page_counted(false);
    println!("without the stopper: {commits} commits, {frames} frames over {samples} samples");
    assert!(
        commits > 2 * samples && frames > 2 * samples,
        "without the stopper the scrollbar was not drawn: {commits} commits, {frames} frames over {samples} samples"
    );
    // Mended: the value's change, at most once a sample, and nothing else
    // -- were GTK's own motion no longer marked by its missing time, the
    // stopper would let it through and this would fail as the breaker
    // does. The claim is the bound above: a client held up past a sample
    // (a loaded machine, a coverage build) draws two samples' changes in
    // one commit, so below it only that the page drew at all. And a
    // person's motion, which bears the compositor's time, still shows the
    // scrollbar, faded in at the refresh.
    let ((commits, frames), moving) = page_counted(true);
    let moved = u64::from(MOVED);
    println!(
        "with the stopper: {commits} commits, {frames} frames over {samples} samples; {moving} commits over the {moved} after a motion"
    );
    assert!(
        (1..=samples + 1).contains(&commits) && frames <= samples + 1,
        "{commits} commits, {frames} frames over {samples} samples"
    );
    assert!(
        moving > 4 * moved,
        "a person's motion showed no scrollbar: {moving} commits over {moved} samples"
    );
}

/// Set in the client of the hover test.
const HOVER: &str = "ATOMOS_COMPOSITOR_TEST_HOVER";

/// The hover test's window, centred on [`PAGE_SCREEN`].
const HOVER_WINDOW: (i32, i32) = (300, 200);

/// The hover test's client, its window stopping GTK's own motion as a kit
/// app's does: a strip 100 pixels tall above a button with a tooltip and
/// the `pointer` cursor. It says `shown` once it painted; as the pointer
/// enters it hides the strip, so that the layout moves the button under
/// the resting pointer, and says `hovered CURSOR` once the button is
/// hovered, with the cursor the window then shows; `tooltip` as GTK asks
/// for the button's tooltip.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn hover_client() {
    use gtk::gdk::prelude::{DisplayExt as _, SeatExt as _, SurfaceExt as _};

    gtk::init().expect("GTK on the compositor's display");
    let strip = gtk::Box::builder().height_request(100).build();
    let button = gtk::Button::builder()
        .height_request(80)
        .tooltip_text("a tooltip")
        .build();
    button.set_cursor_from_name(Some("pointer"));
    let column = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .build();
    column.append(&strip);
    column.append(&button);
    column.append(&gtk::Box::builder().vexpand(true).build());
    let window = gtk::Window::builder()
        .title("atomos")
        .default_width(HOVER_WINDOW.0)
        .default_height(HOVER_WINDOW.1)
        .decorated(false)
        .child(&column)
        .build();
    atomos_desktop_kit::pointer::synthetic_motion_stopped(&window);
    let entered = gtk::EventControllerMotion::new();
    entered.connect_enter(move |_, _, _| strip.set_visible(false));
    window.add_controller(entered);
    let watched = window.clone();
    button.connect_state_flags_changed(move |button, _| {
        if button.state_flags().contains(gtk::StateFlags::PRELIGHT) {
            // GTK sets the cursor after the crossing that hovers the
            // button, within the same event: read once it is handled.
            let watched = watched.clone();
            gtk::glib::idle_add_local_once(move || {
                let cursor = gtk::prelude::NativeExt::surface(&watched).and_then(|surface| {
                    let pointer = surface.display().default_seat()?.pointer()?;
                    surface.device_cursor(&pointer)
                });
                println!(
                    "hovered {}",
                    cursor
                        .and_then(|cursor| cursor.name())
                        .map_or_else(String::new, String::from)
                );
            });
        }
    });
    button.connect_query_tooltip(|_, _, _, _, tooltip| {
        println!("tooltip");
        tooltip.set_text(Some("a tooltip"));
        true
    });
    window.present();
    after_painting(&window, || println!("shown"));
    let main = gtk::glib::MainLoop::new(None, false);
    let quit = main.clone();
    gtk::glib::timeout_add_local_once(PATIENCE, move || quit.quit());
    main.run();
}

#[test]
fn what_gtk_does_for_a_resting_pointer_is_kept_by_the_stopper() {
    // Requirement (M22.426): the kit's stopper of GTK's own motion takes
    // nothing GTK does for the pointer before its widgets see an event:
    // after a layout moved a button under the resting pointer, the button
    // is hovered and the window shows the button's cursor; and the pointer
    // resting on it, GTK asks for its tooltip. Technique: example, on the
    // compositor with a pointer to rest. Oracle: GTK's own state -- the
    // button's PRELIGHT flag, the surface's cursor for the pointer, its
    // `query-tooltip`.
    if std::env::var_os(HOVER).is_some() {
        hover_client();
        return;
    }
    let (runtime, listener) = listening();
    let (width, height) = PAGE_SCREEN;
    let mut session = Session::new(
        Headless::new(
            atomos_graphics::Size { width, height },
            Scale::ONE,
            60_000,
            Monotonic,
        )
        .expect("a headless screen"),
        us(),
        None,
    )
    .expect("a session");
    let mut child = rerun_as_client(
        &runtime,
        &runtime.path().join("wayland-0"),
        "resting_pointer::what_gtk_does_for_a_resting_pointer_is_kept_by_the_stopper",
        (HOVER, "1"),
        Some(&super::common::launcher::token(&mut session)),
    );
    let (mut woken, heard, reader) = Woken::reading(listener, &mut child);
    let mut lines = Vec::new();
    let mut said = |woken: &mut Woken, session: &mut Session<Headless>, prefix: &str| {
        woken.turned_until(session, |_| {
            lines.extend(heard.try_iter());
            lines.iter().any(|said: &String| said.starts_with(prefix))
        });
        lines.iter().find(|said| said.starts_with(prefix)).cloned()
    };
    // The window's top left; the pointer rests 40 pixels down its middle,
    // over the strip, where the button comes once the strip is hidden.
    let corner = (
        f64::from((i32::try_from(width).expect("a width") - HOVER_WINDOW.0) / 2),
        f64::from((i32::try_from(height).expect("a height") - HOVER_WINDOW.1) / 2),
    );
    let pointed = |session: &mut Session<Headless>, dx: f64| {
        session.input(
            Event::Position {
                time_us: now_us().expect("the clock"),
                x: corner.0 + f64::from(HOVER_WINDOW.0) / 2.0 + dx,
                y: corner.1 + 40.0,
            },
            now_us().expect("the clock"),
        );
    };
    let shown = said(&mut woken, &mut session, "shown");
    if shown.is_some() {
        pointed(&mut session, 0.0);
    }
    let hovered = shown.and_then(|_| said(&mut woken, &mut session, "hovered "));
    // The pointer comes to rest on the button: its tooltip is asked for.
    if hovered.is_some() {
        pointed(&mut session, 4.0);
    }
    let tooltip = hovered
        .as_ref()
        .and_then(|_| said(&mut woken, &mut session, "tooltip"));
    let ending = ended(child);
    let _joined = reader.join();
    assert_eq!(
        (hovered.as_deref(), tooltip.as_deref()),
        (Some("hovered pointer"), Some("tooltip")),
        "the client {ending}"
    );
}

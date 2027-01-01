// SPDX-License-Identifier: Apache-2.0

//! The kit's motion on a headless display (the desktop's rulebook, R20.6
//! to R20.12): each kind given as the standard says, read back by
//! `Transition::of`; a crossfade that gives input to the view it shows
//! from its first frame and takes none from the view going, given back
//! however the crossfades follow one another; a reload's fade, at once
//! where animations are off; a fade out, a move and a pulse, each at once
//! or not at all where animations are off, a pulse's turn bounded by its
//! curve and by its dim as GTK holds an opacity, in eight bits; the
//! curves, libadwaita's own; and the frames each transition draws, with
//! the app's work for each, recorded and said.

use std::cell::{Cell, RefCell};
use std::process::ExitCode;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_kit::label::{self, Label};
use atomos_desktop_kit::motion::{
    self, DIM, DURATION, FadeOut, Move, PULSE, Pulse, Reload, Transition,
};
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::wait::until_undrained;
use atomos_desktop_testkit::{motion as recording, picture};
use atomos_motion::Curve;
use atomos_testkit::timeout::Timeout;

fn main() -> ExitCode {
    let tests = vec![
        Test::new("each_kind_is_given_and_read_back", kinds),
        Test::new(
            "a_crossfade_gives_input_to_the_view_it_shows_at_once",
            crossfade_input,
        ),
        Test::new(
            "a_view_crossfaded_away_and_back_takes_input_as_it_did",
            crossfade_back,
        ),
        Test::new("a_reload_fades_the_view_in_or_shows_it_at_once", reload),
        Test::new("a_fade_out_shows_whole_and_fades_away", fade_out),
        Test::new(
            "a_popover_fades_in_each_time_it_opens_and_closes_at_once",
            popover_opening,
        ),
        Test::new("a_move_moves_a_property_and_stops_where_it_is", moved),
        Test::new("gtk_holds_an_opacity_in_eight_bits", eight_bits),
        Test::new("a_pulse_dims_by_turns_until_it_stops", pulse),
        Test::new("the_curves_are_libadwaita_s_own", curves),
        Test::new("the_flash_is_the_kit_s_stylesheet_s", flash),
        Test::new("a_motion_keeps_no_widget_alive", released),
        Test::new(
            "a_page_added_later_is_told_once_under_its_own_page",
            told_once,
        ),
        Test::new("every_transition_draws_its_frames", frames),
    ];
    Harness::new(tests)
        .run()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A button filling a page, named `name`.
fn page(name: &'static str) -> gtk::Button {
    let button = gtk::Button::builder().hexpand(true).vexpand(true).build();
    label::set_button(&button, Label::new(name), |message| {
        message.identifier.to_owned()
    });
    button
}

/// A shown window of 400 by 300 holding `child`.
fn holding(child: &impl IsA<gtk::Widget>) -> gtk::Window {
    let window = gtk::Window::builder()
        .default_width(400)
        .default_height(300)
        .child(child)
        .build();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    window
}

/// A content stack of three pages, `one` shown, in a shown window.
#[expect(
    clippy::disallowed_types,
    reason = "a test makes stacks to prove the kit's motions (rulebook R20.8)"
)]
fn three() -> (gtk::Window, adw::ViewStack, [gtk::Button; 3]) {
    let stack = adw::ViewStack::new();
    let pages = [page("one"), page("two"), page("three")];
    for (button, name) in pages.iter().zip(["one", "two", "three"]) {
        stack.add_named(button, Some(name));
    }
    motion::content(&stack);
    (holding(&stack), stack, pages)
}

/// Whether a click at the window's centre reaches `page`: the widget GTK
/// picks there is `page` or inside it.
fn reaches(window: &gtk::Window, page: &gtk::Button) -> bool {
    let (x, y) = (
        f64::from(window.width()) / 2.0,
        f64::from(window.height()) / 2.0,
    );
    window
        .pick(x, y, gtk::PickFlags::DEFAULT)
        .is_some_and(|widget| {
            &widget == page.upcast_ref::<gtk::Widget>() || widget.is_ancestor(page)
        })
}

#[expect(
    clippy::disallowed_types,
    reason = "a test makes stacks to prove the kit's motions (rulebook R20.8)"
)]
/// Verifies: R20.6.
fn kinds() {
    let content = adw::ViewStack::new();
    assert_eq!(Transition::of(content.upcast_ref()), None);
    motion::content(&content);
    assert!(content.enables_transitions());
    assert_eq!(content.transition_duration(), DURATION);
    assert_eq!(
        Transition::of(content.upcast_ref()),
        Some(Transition::Content)
    );

    let steps = gtk::Stack::new();
    // GTK's own stack, as GTK makes it, is no kind of the kit's.
    assert_eq!(Transition::of(steps.upcast_ref()), None);
    motion::steps(&steps);
    assert_eq!(
        steps.transition_type(),
        gtk::StackTransitionType::SlideLeftRight
    );
    assert_eq!(steps.transition_duration(), DURATION);
    assert!(steps.interpolates_size());
    assert_eq!(Transition::of(steps.upcast_ref()), Some(Transition::Steps));
    // A slide without its size following is not the popover menus' slide.
    steps.set_interpolate_size(false);
    assert_eq!(Transition::of(steps.upcast_ref()), None);

    let face = gtk::Stack::new();
    motion::instant(&face);
    assert_eq!(face.transition_type(), gtk::StackTransitionType::None);
    assert_eq!(face.transition_duration(), 0);
    assert_eq!(Transition::of(face.upcast_ref()), Some(Transition::Instant));

    assert_eq!(Transition::of(gtk::Label::new(None).upcast_ref()), None);
}

fn crossfade_input() {
    recording::animated(|| {
        let (window, stack, [one, two, three]) = three();
        assert!(reaches(&window, &one));
        stack.set_visible_child_name("three");
        assert!(stack.is_transition_running());
        // The page going takes no input at once; the page coming is laid
        // out in the change's first frame, as a click comes after it.
        assert!(!one.can_target());
        until_undrained("the page coming is laid out", || three.width() > 0);
        assert!(stack.is_transition_running());
        assert!(reaches(&window, &three));
        until_undrained("the crossfade ends", || !stack.is_transition_running());
        assert!(one.can_target());
        // A later child going, which GTK would pick first: the click
        // reaches the earlier one coming.
        stack.set_visible_child_name("two");
        assert!(!three.can_target());
        until_undrained("the page coming is laid out", || two.width() > 0);
        assert!(stack.is_transition_running());
        assert!(reaches(&window, &two));
        until_undrained("the crossfade ends", || !stack.is_transition_running());
        assert!(three.can_target());
        window.destroy();
    });
}

/// Verifies: R20.10.
fn crossfade_back() {
    recording::animated(|| {
        let (window, stack, [one, two, three]) = three();
        // A page the app keeps from input stays so after it went.
        one.set_can_target(false);
        stack.set_visible_child_name("two");
        assert!(!one.can_target());
        // Back before the crossfade ended: the page coming back takes input
        // again at once, and the page going now takes none.
        stack.set_visible_child_name("three");
        assert!(!one.can_target());
        assert!(!two.can_target());
        stack.set_visible_child_name("two");
        assert!(two.can_target());
        assert!(!three.can_target());
        until_undrained("the crossfade ends", || !stack.is_transition_running());
        assert!(three.can_target());
        assert!(!one.can_target());
        window.destroy();
    });
    // With animations off nothing crossfades: the page shown before is
    // hidden at once, and takes input again when it is shown.
    let (window, stack, [one, _, _]) = three();
    stack.set_visible_child_name("two");
    assert!(!stack.is_transition_running());
    stack.set_visible_child_name("one");
    assert!(one.can_target());
    window.destroy();
}

/// Verifies: R20.6, R20.10.
fn reload() {
    let view = page("files");
    let window = holding(&view);
    let fade = Reload::new(&view);
    // Animations off, as the person may have them: shown at once.
    view.set_opacity(0.5);
    fade.play();
    assert!((view.opacity() - 1.0).abs() < f64::EPSILON);
    recording::animated(|| {
        fade.play();
        // From nothing on the change's own frame, never the new data whole
        // for a frame first.
        assert!(view.opacity() < f64::EPSILON);
        assert!(view.can_target());
        until_undrained("the fade ends", || {
            (view.opacity() - 1.0).abs() < f64::EPSILON
        });
        // Played again, it starts again from nothing.
        fade.play();
        assert!(view.opacity() < f64::EPSILON);
        until_undrained("the fade ends again", || {
            (view.opacity() - 1.0).abs() < f64::EPSILON
        });
    });
    window.destroy();
}

/// Verifies: R20.6, R20.10.
fn popover_opening() {
    // Decision 0257, a popover opened fades in (R20.6).
    // Technique: state transition (shown, hidden, shown again; animations
    // off and on). Oracle: the kind's row -- from nothing on the frame it
    // is shown, whole after the duration, hidden at once.
    let menu = page("menu");
    let window = holding(&menu);
    motion::opening(&menu);
    // Animations off: shown whole at once.
    menu.set_visible(false);
    menu.set_visible(true);
    assert!(exactly(menu.opacity(), 1.0));
    recording::animated(|| {
        menu.set_visible(false);
        menu.set_visible(true);
        assert!(menu.opacity() < f64::EPSILON, "from nothing as it opens");
        until_undrained("the opening ends", || exactly(menu.opacity(), 1.0));
        // Closed at once, and opened again from nothing.
        menu.set_visible(false);
        assert!(!menu.is_visible());
        menu.set_visible(true);
        assert!(menu.opacity() < f64::EPSILON);
        until_undrained("the opening ends again", || exactly(menu.opacity(), 1.0));
    });
    // One that cannot be drawn yet -- in no window, as a popover before
    // its surface is mapped -- is whole, never left at nothing.
    let unmapped = page("unmapped");
    motion::opening(&unmapped);
    recording::animated(|| {
        unmapped.set_visible(false);
        unmapped.set_visible(true);
        assert!(exactly(unmapped.opacity(), 1.0));
    });
    window.destroy();
}

/// Whether `value` is `expected`, to a float's precision.
fn exactly(value: f64, expected: f64) -> bool {
    (value - expected).abs() < f64::EPSILON
}

/// Verifies: R20.6, R20.10.
fn fade_out() {
    let flash = page("flash");
    let window = holding(&flash);
    let fade = FadeOut::new(&flash);
    let ended = Rc::new(Cell::new(0));
    fade.connect_done({
        let ended = Rc::clone(&ended);
        move || ended.set(ended.get() + 1)
    });
    // Animations off: gone at once, and the end said.
    fade.play();
    assert!(exactly(flash.opacity(), 0.0));
    assert_eq!(ended.get(), 1);
    recording::animated(|| {
        fade.play();
        // Whole on the frame it is asked; then each frame draws it no
        // brighter than the one before, until it is gone and its end said.
        assert!(exactly(flash.opacity(), 1.0));
        let drawn = traced(
            &flash,
            "the fade ends",
            {
                let flash = flash.clone();
                move || flash.opacity()
            },
            |_| ended.get() == 2,
        );
        assert!(
            drawn.windows(2).all(|pair| pair[1].1 <= pair[0].1),
            "{drawn:?}"
        );
        assert!(exactly(flash.opacity(), 0.0));
        // Stopped while it plays, it is whole again, and no end is said,
        // nor in the frames after.
        fade.play();
        fade.stop();
        assert!(exactly(flash.opacity(), 1.0));
        framed(&flash, 3);
        assert!(exactly(flash.opacity(), 1.0));
        assert_eq!(ended.get(), 2);
    });
    window.destroy();
}

/// Verifies: R20.6, R20.10.
fn moved() {
    let view = gtk::ScrolledWindow::builder().child(&page("hours")).build();
    let window = holding(&view);
    let adjustment = gtk::Adjustment::new(0.0, 0.0, 100.0, 1.0, 10.0, 0.0);
    let move_ = Move::new(&view, &adjustment, "value");
    // Animations off: there at once.
    move_.play(0.0, 50.0);
    assert!(exactly(adjustment.value(), 50.0));
    recording::animated(|| {
        // Each frame draws it no nearer the start than the one before,
        // until it is there.
        move_.play(50.0, 90.0);
        let drawn = traced(
            &view,
            "the move ends",
            {
                let adjustment = adjustment.clone();
                move || adjustment.value()
            },
            |_| exactly(adjustment.value(), 90.0),
        );
        assert!(
            drawn.windows(2).all(|pair| pair[1].1 >= pair[0].1),
            "{drawn:?}"
        );
        // Stopped after its first frame, wherever that drew it, it stays
        // where it is in the frames after.
        move_.play(90.0, 0.0);
        framed(&view, 1);
        move_.stop();
        let stopped = adjustment.value();
        assert!((0.0..=90.0).contains(&stopped), "{stopped}");
        framed(&view, 3);
        assert!(exactly(adjustment.value(), stopped));
    });
    window.destroy();
}

/// Each frame `widget`'s clock draws from now until `done` holds of the
/// frames drawn: its time, in microseconds, and what `read` gives once it
/// is painted -- a motion's
/// values as its frames draw them, by frames and not by the time between
/// them. Read after the paint, not in a tick: GTK calls a widget's newest
/// tick callback first, before the animation's own, which would read each
/// frame's value from the frame before.
#[track_caller]
fn traced(
    widget: &impl IsA<gtk::Widget>,
    what: &str,
    read: impl Fn() -> f64 + 'static,
    done: impl Fn(&[(i64, f64)]) -> bool,
) -> Vec<(i64, f64)> {
    let clock = widget.frame_clock().expect("a shown widget's clock");
    let drawn = Rc::new(RefCell::new(Vec::new()));
    let painted = clock.connect_after_paint({
        let drawn = Rc::clone(&drawn);
        move |clock| drawn.borrow_mut().push((clock.frame_time(), read()))
    });
    until_undrained(what, || done(&drawn.borrow()));
    clock.disconnect(painted);
    drawn.take()
}

/// Runs the main context until `widget`'s clock has drawn `count` frames.
#[track_caller]
fn framed(widget: &impl IsA<gtk::Widget>, count: u32) {
    let frames = Rc::new(Cell::new(0));
    let tick = widget.add_tick_callback({
        let frames = Rc::clone(&frames);
        move |_, _| {
            frames.set(frames.get() + 1);
            glib::ControlFlow::Continue
        }
    });
    until_undrained("the frames are drawn", || frames.get() >= count);
    tick.remove();
}

/// The opacity GTK holds for `opacity`: set on a widget and read back.
fn held(opacity: f64) -> f64 {
    let probe = gtk::Label::new(None);
    probe.set_opacity(opacity);
    probe.opacity()
}

/// GTK keeps a widget's opacity in eight bits, `round(opacity * 255)`, and
/// gives back that step over 255: 55 %, 140.25 steps, is held as 140, a
/// quarter of a step below [`DIM`]. A bound on an opacity GTK gives back is
/// that opacity as GTK holds it; none and whole are held exactly.
fn eight_bits() {
    for opacity in [0.0, DIM, 1.0] {
        assert!(
            exactly(held(opacity), (opacity * 255.0).round() / 255.0),
            "{opacity} held as {}",
            held(opacity)
        );
    }
    assert!(exactly(held(DIM), 140.0 / 255.0));
    assert!(held(DIM) < DIM);
}

/// The fade's curve at its steepest, per its whole time: over each
/// thousandth of it, the grid libadwaita's whole milliseconds of a
/// [`PULSE`] fall on.
fn steepest() -> f64 {
    (0..1000)
        .map(|step| {
            let (from, to) = (f64::from(step) / 1000.0, f64::from(step + 1) / 1000.0);
            (Curve::Fade.at(to) - Curve::Fade.at(from)) * 1000.0
        })
        .fold(0.0, f64::max)
}

/// The most a pulse's opacity can change between two frames `elapsed`
/// microseconds apart, its curve's slope at most `steepest`: that slope
/// over the time and the millisecond libadwaita counts its time in, across
/// the pulse's range, with the thousandth the curve is libadwaita's to
/// (`curves`) at each frame, and a step of GTK's eight bits for the two
/// frames' rounding.
fn reach(steepest: f64, elapsed: i64) -> f64 {
    let elapsed = f64::from(i32::try_from(elapsed).expect("frames within half an hour"));
    let time = (elapsed / 1000.0 + 1.0) / f64::from(PULSE);
    (1.0 - DIM) * steepest.mul_add(time, 2e-3) + 1.0 / 255.0
}

/// Verifies: R20.6, R20.10.
fn pulse() {
    let time = gtk::Label::new(Some("00:42"));
    let window = holding(&time);
    let pulse = Pulse::new(&time);
    // Animations off, as "reduce animation" has them: no pulse, the time
    // whole.
    pulse.play();
    assert!(!pulse.is_playing());
    assert!(exactly(time.opacity(), 1.0));
    recording::animated(|| {
        // The clock's time before it is asked, no later than the time
        // libadwaita starts the pulse at.
        let asked = time
            .frame_clock()
            .expect("a shown widget's clock")
            .frame_time();
        pulse.play();
        assert!(pulse.is_playing());
        // Traced until it has dimmed below half the way to DIM and a turn
        // and a half has passed.
        let half = f64::midpoint(DIM, 1.0);
        let turn = i64::from(PULSE) * 1000;
        let mut drawn = vec![(asked, time.opacity())];
        drawn.extend(traced(
            &time,
            "a turn and a half of the pulse",
            {
                let time = time.clone();
                move || time.opacity()
            },
            |drawn| {
                drawn.iter().any(|&(_, opacity)| opacity < half)
                    && drawn
                        .last()
                        .is_some_and(|&(at, _)| at - asked >= turn * 3 / 2)
            },
        ));
        // Whole on the frame it is asked, and every frame between DIM, as
        // GTK holds it, and whole.
        assert!(exactly(drawn[0].1, 1.0), "{drawn:?}");
        let dim = held(DIM);
        assert!(
            drawn
                .iter()
                .all(|&(_, opacity)| (dim..=1.0).contains(&opacity)),
            "{drawn:?}"
        );
        // In its first two turns -- libadwaita counts whole milliseconds
        // from a start no earlier than `asked` -- each frame draws it no
        // brighter than the one before down to its trough, and no dimmer
        // after.
        let first: Vec<f64> = drawn
            .iter()
            .take_while(|&&(at, _)| at - asked < 2 * turn - 1000)
            .map(|&(_, opacity)| opacity)
            .collect();
        let trough = first
            .iter()
            .enumerate()
            .min_by(|(_, one), (_, other)| one.total_cmp(other))
            .map_or(0, |(index, _)| index);
        assert!(
            first[..=trough].windows(2).all(|pair| pair[1] <= pair[0])
                && first[trough..].windows(2).all(|pair| pair[1] >= pair[0]),
            "{drawn:?}"
        );
        // No jump, the first frame's neither: from frame to frame no more
        // than its curve goes in the time between them.
        let steepest = steepest();
        assert!(
            drawn.windows(2).all(|pair| {
                (pair[1].1 - pair[0].1).abs() <= reach(steepest, pair[1].0 - pair[0].0)
            }),
            "{drawn:?}"
        );
        // Asked again, it goes on.
        pulse.play();
        assert!(pulse.is_playing());
        // Hidden, it ends, the time whole.
        time.set_visible(false);
        assert!(!pulse.is_playing());
        assert!(exactly(time.opacity(), 1.0));
        time.set_visible(true);
        pulse.play();
        assert!(pulse.is_playing());
        pulse.stop();
        assert!(!pulse.is_playing());
        assert!(exactly(time.opacity(), 1.0));
    });
    window.destroy();
}

/// The kit's stylesheet flashes a window's header bars by the class
/// `FLASH`, over the one duration on the fade's curve -- CSS's `ease` is
/// libadwaita's.
///
/// Verifies: R20.6.
fn flash() {
    let stylesheet = atomos_desktop_kit::program::STYLESHEET;
    assert!(stylesheet.contains(&format!("window.{} .top-bar {{", motion::FLASH)));
    assert!(stylesheet.contains(&format!("animation: flash {DURATION}ms ease;")));
    assert_eq!(motion::easing(Curve::Fade), adw::Easing::Ease);
}

/// A widget may hold its own motion: the kit's motions hold their widget
/// weakly, as libadwaita's animations do, and do nothing once it is gone.
fn released() {
    let label = gtk::Label::new(Some("gone"));
    let weak = label.downgrade();
    let reload = Reload::new(&label);
    let fade = FadeOut::new(&label);
    let pulse = Pulse::new(&label);
    drop(label);
    assert!(weak.upgrade().is_none());
    reload.play();
    fade.play();
    fade.stop();
    pulse.stop();
    assert!(!pulse.is_playing());
}

/// A content stack's page added after the stack is shown -- as the
/// Calculator makes a view's panel when it is first chosen -- is told to
/// assistive technology once, under its own page, and the page shown
/// before under none.
#[expect(
    clippy::disallowed_types,
    reason = "a test makes stacks to prove the kit's motions (rulebook R20.8)"
)]
fn told_once() {
    let stack = adw::ViewStack::new();
    motion::content(&stack);
    stack.add_named(&page("one"), Some("one"));
    let window = holding(&stack);
    stack.add_named(&page("two"), Some("two"));
    stack.set_visible_child_name("two");
    let told = atomos_desktop_testkit::accessibility::tree(&window);
    assert_eq!(
        told.matches("\"two\"").count(),
        2,
        "the button and its label, once:\n{told}"
    );
    assert!(!told.contains("\"one\""));
    window.destroy();
}

fn curves() {
    for curve in [Curve::Fade, Curve::Move] {
        for step in 0..=100 {
            let time = f64::from(step) / 100.0;
            let libadwaita = motion::easing(curve).ease(time);
            assert!(
                (libadwaita - curve.at(time)).abs() < 1e-3,
                "{curve:?} at {time}: libadwaita's {libadwaita}, ours {}",
                curve.at(time)
            );
        }
    }
}

/// Records `change`, its end said by `running`, and says what it drew.
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn recorded_change(
    what: &str,
    widget: &impl IsA<gtk::Widget>,
    change: impl FnOnce(),
    running: impl Fn() -> bool,
) -> recording::Frames {
    let frames = recording::recorded(widget, change, running, Timeout::Answer.duration())
        .unwrap_or_else(|| panic!("{what} did not end in time"));
    eprintln!(
        "{what}: {} frames in {:?}, the app's work per frame p50 {:?}, p99 {:?}, max {:?}",
        frames.work.len(),
        frames.span,
        frames.work_at::<50>(),
        frames.work_at::<99>(),
        frames.most_work()
    );
    // At the headless display's 60 Hz a transition of 200 ms draws about
    // twelve frames; three say it was drawn, not cut short.
    assert!(frames.work.len() >= 3, "{what}: {frames:?}");
    frames
}

#[expect(
    clippy::disallowed_types,
    reason = "a test makes stacks to prove the kit's motions (rulebook R20.8)"
)]
fn frames() {
    recording::animated(|| {
        let (window, stack, _) = three();
        recorded_change(
            "a content crossfade",
            &stack,
            || stack.set_visible_child_name("two"),
            || stack.is_transition_running(),
        );
        window.destroy();

        let steps = gtk::Stack::new();
        steps.add_named(&page("list"), Some("list"));
        steps.add_named(&page("form"), Some("form"));
        motion::steps(&steps);
        let window = holding(&steps);
        recorded_change(
            "a popover's step",
            &steps,
            || steps.set_visible_child_name("form"),
            || steps.is_transition_running(),
        );
        window.destroy();

        let view = page("files");
        let window = holding(&view);
        let fade = Reload::new(&view);
        recorded_change(
            "a reload's fade",
            &view,
            || fade.play(),
            || view.opacity() < 1.0,
        );
        window.destroy();
    });
}

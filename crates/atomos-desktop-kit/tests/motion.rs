// SPDX-License-Identifier: Apache-2.0

//! The kit's motion on a headless display (the desktop's rulebook, R20.6
//! to R20.12): each kind given as the standard says, read back by
//! `Transition::of`; a crossfade that gives input to the view it shows
//! from its first frame and takes none from the view going, given back
//! however the crossfades follow one another; a reload's fade, at once
//! where animations are off; and the frames each transition draws, with
//! the app's work for each, recorded and said.

#[path = "common/waiting.rs"]
mod waiting;

use std::process::ExitCode;

use adw::prelude::*;
use atomos_desktop_kit::motion::{self, DURATION, Reload, Transition};
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::{motion as recording, picture};
use atomos_testkit::timeout::Timeout;

use waiting::awaited;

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
fn page(name: &str) -> gtk::Button {
    gtk::Button::builder()
        .label(name)
        .hexpand(true)
        .vexpand(true)
        .build()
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
        awaited("the page coming is laid out", || three.width() > 0);
        assert!(stack.is_transition_running());
        assert!(reaches(&window, &three));
        awaited("the crossfade ends", || !stack.is_transition_running());
        assert!(one.can_target());
        // A later child going, which GTK would pick first: the click
        // reaches the earlier one coming.
        stack.set_visible_child_name("two");
        assert!(!three.can_target());
        awaited("the page coming is laid out", || two.width() > 0);
        assert!(stack.is_transition_running());
        assert!(reaches(&window, &two));
        awaited("the crossfade ends", || !stack.is_transition_running());
        assert!(three.can_target());
        window.destroy();
    });
}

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
        awaited("the crossfade ends", || !stack.is_transition_running());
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
        awaited("the fade ends", || {
            (view.opacity() - 1.0).abs() < f64::EPSILON
        });
        // Played again, it starts again from nothing.
        fade.play();
        assert!(view.opacity() < f64::EPSILON);
        awaited("the fade ends again", || {
            (view.opacity() - 1.0).abs() < f64::EPSILON
        });
    });
    window.destroy();
}

/// A content stack's page added after the stack is shown -- as the
/// Calculator makes a view's panel when it is first chosen -- is told to
/// assistive technology once, under its own page, and the page shown
/// before under none.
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

/// Records `change`, its end said by `running`, and says what it drew.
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
        frames.work_at(50),
        frames.work_at(99),
        frames.work_at(100)
    );
    // At the headless display's 60 Hz a transition of 200 ms draws about
    // twelve frames; three say it was drawn, not cut short.
    assert!(frames.work.len() >= 3, "{what}: {frames:?}");
    frames
}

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

// SPDX-License-Identifier: Apache-2.0

//! One motion for every app of the atomos Desktop (the desktop's rulebook,
//! R20.6 to R20.12): each kind of change moves one way, at one duration,
//! on one curve, so that the desktop reads as one piece and not as apps of
//! different makers and years.
//!
//! | Change | Motion | Duration and curve | Made by |
//! |---|---|---|---|
//! | [`Transition::Content`]: a view for its peer (a view switcher's page, a sidebar's item), or a view's state for another (empty, loading, its content, an error) | crossfade | [`DURATION`], libadwaita's `ease` | [`content`] on an `adw::ViewStack` |
//! | Hierarchy: a page and its subpage | slide, the new page from the end | libadwaita's spring (damping ratio 1, mass 1, stiffness 1000) | `adw::NavigationView`'s push and pop, as libadwaita makes them |
//! | [`Transition::Steps`]: a step forward or back inside a popover | slide | [`DURATION`], GTK's ease-out cubic | [`steps`] on a `gtk::Stack`, as GTK's popover menus slide to a submenu |
//! | A disclosure: a bar or a row's detail shown | slide from its edge, or a crossfade in place | 250 ms, GTK's ease-out cubic | `gtk::Revealer`, its duration never changed |
//! | A dialog | libadwaita's | libadwaita's | `adw::Dialog` |
//! | [`opening`]: a popover opened -- the top bar's date menu and quick settings | fade in as it opens; closed at once | [`DURATION`], libadwaita's `ease` | [`opening`] on the popover |
//! | A utility pane shown or hidden, beside the content, over it or as a bottom sheet | slide from its edge | libadwaita's spring | `crate::utility_pane::UtilityPane`, its split view and bottom sheet as libadwaita moves them |
//! | A tab for another | none | none | `adw::TabView`, as libadwaita has it |
//! | [`Reload`]: the same view showing new data (another folder), as it arrives | fade in | [`DURATION`], libadwaita's `ease` | [`Reload::play`] |
//! | [`FadeOut`]: what goes -- a passing label, a flash's white | fade out | [`DURATION`], libadwaita's `ease` | [`FadeOut::play`] |
//! | [`Move`]: a thing to another place -- a view paged, a marker to the next item | move | [`DURATION`], libadwaita's ease-out cubic | [`Move::play`] |
//! | [`FLASH`]: a surface flashed -- a console's bell on its header | lit at once, back | [`DURATION`], libadwaita's `ease` | the kit's stylesheet, by the class [`FLASH`] |
//! | [`Pulse`]: a state that asks to be seen -- a paused time | from full to dim and back by turns, until it stops | [`PULSE`] each way, libadwaita's `ease` | [`Pulse::play`] |
//! | A control's state -- hovered, pressed | libadwaita's stylesheet's | libadwaita's | libadwaita; no app's stylesheet sets a transition or an animation |
//! | [`Transition::Instant`]: a control's face (Start becomes Pause), or a size a breakpoint chooses | none | none | [`instant`] on a `gtk::Stack` |
//!
//! The values and the curves are `atomos_motion`'s, which the compositor
//! moves by too: a fade takes `Curve::Fade`, libadwaita's `ease`, and a
//! move `Curve::Move`, its ease-out cubic.
//!
//! Every motion follows the person's "reduce animation" setting
//! (`gtk-enable-animations`): libadwaita's animations and GTK's stack and
//! revealer end at once where it is off. No change waits for its motion:
//! the new view takes input from the change's first frame, and the view
//! that fades out takes none (GTK picks among both while they cross,
//! the later child first, so a click could reach the view going away).

#![expect(
    clippy::disallowed_types,
    reason = "the kit gives every stack of an app's its motion and reads its kind back (rulebook R20.8)"
)]

use std::cell::RefCell;
use std::rc::Rc;

use adw::prelude::*;
use atomos_motion::Curve;

/// How long a crossfade, a step's slide, a fade and a move take, in
/// milliseconds: `atomos_motion`'s one duration, the default of GTK's
/// stack and of libadwaita's view stack, and Material 3's `short4`, the
/// duration of a change within a view.
pub const DURATION: u32 = atomos_motion::MILLISECONDS;

/// How long a [`Pulse`] takes each way, in milliseconds.
pub const PULSE: u32 = atomos_motion::PULSE_MILLISECONDS;

/// The opacity a [`Pulse`] dims to: libadwaita's `.dimmed`, 55 %.
pub const DIM: f64 = atomos_motion::DIM;

/// The class that flashes a window's header bars: lit at once in the
/// colour its app's stylesheet gives as `--flash-color`, and back over
/// [`DURATION`] on libadwaita's `ease`, by the kit's stylesheet. Added
/// again, it flashes again.
pub const FLASH: &str = "flash";

/// libadwaita's easing of a curve: the same curve, which libadwaita
/// computes.
#[must_use]
pub const fn easing(curve: Curve) -> adw::Easing {
    match curve {
        Curve::Fade => adw::Easing::Ease,
        Curve::Move => adw::Easing::EaseOutCubic,
    }
}

/// The kinds of change the kit gives a stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transition {
    /// A view for its peer, or a view's state for another: a crossfade of
    /// [`DURATION`] on libadwaita's `ease`.
    Content,
    /// A step forward or back inside a popover: a slide of [`DURATION`], the
    /// later page from the end.
    Steps,
    /// A control's face for another: at once.
    Instant,
}

impl Transition {
    /// What the kit gave `widget`, read from its properties: `None` for a
    /// stack the kit was not given, as GTK and libadwaita make one, or one
    /// changed since, and for any widget that is no stack.
    #[must_use]
    pub fn of(widget: &gtk::Widget) -> Option<Self> {
        if let Some(stack) = widget.downcast_ref::<adw::ViewStack>() {
            return (stack.enables_transitions() && stack.transition_duration() == DURATION)
                .then_some(Self::Content);
        }
        let stack = widget.downcast_ref::<gtk::Stack>()?;
        match (stack.transition_type(), stack.transition_duration()) {
            (gtk::StackTransitionType::SlideLeftRight, DURATION) if stack.interpolates_size() => {
                Some(Self::Steps)
            }
            (gtk::StackTransitionType::None, 0) => Some(Self::Instant),
            _ => None,
        }
    }
}

/// Gives `stack` the content's crossfade ([`Transition::Content`]), and
/// keeps input from the view that fades out while it does.
pub fn content(stack: &adw::ViewStack) {
    stack.set_transition_duration(DURATION);
    stack.set_enable_transitions(true);
    // libadwaita 1.7 leaves a view added in code the stack's accessible
    // child, where GTK tells it as the sibling of the view before: a view
    // added once the stack has one -- a panel made when first chosen --
    // would be told twice to assistive technology, under its own page and
    // under the page before. Each view is its page's alone.
    let pages = stack.pages();
    pages.connect_items_changed(glib::clone!(
        #[weak]
        stack,
        move |_, _, _, _| alone(&stack)
    ));
    alone(stack);
    let leaving = Leaving {
        shown: Rc::new(RefCell::new(
            stack.visible_child().map(|view| view.downgrade()),
        )),
        fading: Rc::default(),
        _pages: pages,
    };
    stack.connect_visible_child_notify(glib::clone!(
        #[strong]
        leaving,
        move |stack| leaving.changed(stack.visible_child().as_ref())
    ));
    stack.connect_transition_running_notify(move |stack| {
        if !stack.is_transition_running() {
            leaving.arrived();
        }
    });
}

/// Makes every view of `stack` the only accessible child of its page.
fn alone(stack: &adw::ViewStack) {
    for page in stack.pages().iter::<adw::ViewStackPage>().flatten() {
        page.child()
            .set_accessible_parent(Some(&page), None::<&gtk::Accessible>);
    }
}

/// Gives `stack` a popover's steps' slide ([`Transition::Steps`]), its
/// size following the page shown, as GTK's popover menus do.
pub fn steps(stack: &gtk::Stack) {
    stack.set_transition_type(gtk::StackTransitionType::SlideLeftRight);
    stack.set_transition_duration(DURATION);
    stack.set_interpolate_size(true);
}

/// Gives `stack` no motion at all ([`Transition::Instant`]): a control's
/// face changes at once.
pub fn instant(stack: &gtk::Stack) {
    stack.set_transition_type(gtk::StackTransitionType::None);
    stack.set_transition_duration(0);
}

/// The view a content stack's crossfade takes away, untargetable until it
/// has gone, and whether it was targetable before. Both are held weakly: a
/// view taken out of the stack meanwhile is not kept for it.
#[derive(Clone)]
struct Leaving {
    /// The view shown now.
    shown: Rc<RefCell<Option<glib::WeakRef<gtk::Widget>>>>,
    /// The view fading out, and its own `can-target`.
    fading: Rc<RefCell<Option<Fading>>>,
    /// The stack's pages, kept so that their changes are heard: libadwaita
    /// holds the model only while someone does.
    _pages: gtk::SelectionModel,
}

/// A view fading out, held weakly, and its own `can-target`.
type Fading = (glib::WeakRef<gtk::Widget>, bool);

impl Leaving {
    /// The stack shows `next`: the view it showed before takes no input
    /// until the crossfade ends. A view still fading from a change before
    /// is given its input back first, so that a view is never left
    /// untargetable when it is shown again.
    fn changed(&self, next: Option<&gtk::Widget>) {
        self.arrived();
        let before = self
            .shown
            .replace(next.map(ObjectExt::downgrade))
            .and_then(|view| view.upgrade())
            .filter(|view| Some(view) != next);
        if let Some(view) = before {
            let targetable = view.can_target();
            view.set_can_target(false);
            self.fading.replace(Some((view.downgrade(), targetable)));
        }
    }

    /// The crossfade ended, or another began: the view that faded out
    /// takes input as it did before, where it still is.
    fn arrived(&self) {
        let fading = self.fading.take();
        if let Some((view, targetable)) =
            fading.and_then(|(view, targetable)| Some((view.upgrade()?, targetable)))
        {
            view.set_can_target(targetable);
        }
    }
}

/// An animation of `widget`'s `property` on `object` from `from` to `to`,
/// over `duration` on `curve`.
fn animation(
    widget: &gtk::Widget,
    object: &impl IsA<glib::Object>,
    property: &str,
    (from, to): (f64, f64),
    (duration, curve): (u32, Curve),
) -> adw::TimedAnimation {
    adw::TimedAnimation::builder()
        .widget(widget)
        .value_from(from)
        .value_to(to)
        .duration(duration)
        .easing(easing(curve))
        .target(&adw::PropertyAnimationTarget::new(object, property))
        .build()
}

/// An opacity animation of a widget, which it holds weakly, as libadwaita
/// holds the widget of an animation: a widget may keep its own motion
/// without keeping itself.
#[derive(Debug)]
struct Opacity {
    /// The widget.
    widget: glib::WeakRef<gtk::Widget>,
    /// Its opacity's animation.
    animation: adw::TimedAnimation,
}

impl Opacity {
    /// The animation of `widget`'s opacity from `from` to `to`, over
    /// `duration` on the fade's curve.
    fn new(widget: &gtk::Widget, (from, to): (f64, f64), duration: u32) -> Self {
        Self {
            widget: widget.downgrade(),
            animation: animation(
                widget,
                widget,
                "opacity",
                (from, to),
                (duration, Curve::Fade),
            ),
        }
    }

    /// Plays the animation from its start, the widget at its first value on
    /// the frame it is asked: libadwaita sets the first value only at the
    /// first tick, and where nothing animates, playing sets the end at once.
    /// Nothing where the widget is gone.
    fn replay(&self) {
        let Some(widget) = self.widget.upgrade() else {
            return;
        };
        self.animation.reset();
        widget.set_opacity(self.animation.value_from());
        self.animation.play();
    }

    /// Stops the animation, the widget whole; nothing where it is gone.
    fn stop(&self) {
        let Some(widget) = self.widget.upgrade() else {
            return;
        };
        self.animation.reset();
        widget.set_opacity(1.0);
    }
}

/// The same view showing new data -- another folder's files -- faded in
/// over [`DURATION`] on libadwaita's `ease`.
/// The view takes input throughout, as GTK picks a widget whatever its
/// opacity.
#[derive(Debug)]
pub struct Reload(Opacity);

impl Reload {
    /// The fade of `view`, played by [`Reload::play`] each time its data
    /// changes.
    #[must_use]
    pub fn new(view: &impl IsA<gtk::Widget>) -> Self {
        Self(Opacity::new(view.as_ref(), (0.0, 1.0), DURATION))
    }

    /// Fades the view in from nothing on the frame of the change, never
    /// the new data whole for a frame first, starting again where a fade
    /// runs; at once where animations are off or the view is not shown.
    pub fn play(&self) {
        self.0.replay();
    }
}

/// A popover -- the top bar's date menu, its quick settings -- faded in
/// from nothing over [`DURATION`] on libadwaita's `ease` each time it is
/// shown, as gnome-shell's menus open; at once where animations are off or
/// it cannot be drawn yet. It closes at once: GTK hides a popover on the
/// press that closes it, and no change waits for its motion, so a closing
/// menu never takes a press meant for what lies under it. Given any other
/// widget, it fades that in as it is shown.
pub fn opening(popover: &impl IsA<gtk::Widget>) {
    let fade = Opacity::new(popover.as_ref(), (0.0, 1.0), DURATION);
    popover.as_ref().connect_show(move |_| fade.replay());
}

/// What goes -- a label that has said its piece, a flash's white -- faded
/// out from full over [`DURATION`] on libadwaita's `ease`.
#[derive(Debug)]
pub struct FadeOut(Opacity);

impl FadeOut {
    /// The fade of `widget`, played by [`FadeOut::play`].
    #[must_use]
    pub fn new(widget: &impl IsA<gtk::Widget>) -> Self {
        Self(Opacity::new(widget.as_ref(), (1.0, 0.0), DURATION))
    }

    /// Shows the widget whole on the frame it is asked and fades it out,
    /// starting again where a fade runs; at once where animations are off
    /// or the widget is not shown.
    pub fn play(&self) {
        self.0.replay();
    }

    /// Stops a fade that runs, the widget whole again.
    pub fn stop(&self) {
        self.0.stop();
    }

    /// Calls `done` each time the fade ends, played out or skipped; not
    /// where it is stopped.
    pub fn connect_done(&self, done: impl Fn() + 'static) {
        self.0.animation.connect_done(move |_| done());
    }
}

/// A thing moving to another place -- a view paged to later hours, a
/// marker to the item now chosen -- by a property of it, over
/// [`DURATION`] on libadwaita's ease-out cubic.
#[derive(Debug)]
pub struct Move {
    /// The move, of the property.
    animation: adw::TimedAnimation,
}

impl Move {
    /// The move of `object`'s `property`, which `widget` shows, played by
    /// [`Move::play`].
    #[must_use]
    pub fn new(
        widget: &impl IsA<gtk::Widget>,
        object: &impl IsA<glib::Object>,
        property: &str,
    ) -> Self {
        Self {
            animation: animation(
                widget.as_ref(),
                object,
                property,
                (0.0, 0.0),
                (DURATION, Curve::Move),
            ),
        }
    }

    /// Moves the property from `from` to `to`, starting again from `from`
    /// where a move runs; at once where animations are off or the widget is
    /// not shown.
    pub fn play(&self, from: f64, to: f64) {
        self.animation.set_value_from(from);
        self.animation.set_value_to(to);
        self.animation.play();
    }

    /// Stops a move that runs, where it is: the property is the caller's
    /// again.
    pub fn stop(&self) {
        self.animation.pause();
    }
}

/// A state that asks to be seen -- a paused time -- dimmed from full to
/// [`DIM`] and brought back to full by turns, [`PULSE`] each way on
/// libadwaita's `ease`, until it is stopped. It starts from full, as the
/// widget stands where it does not pulse, so that its first frame is no
/// jump, and it ends at full however it ends.
#[derive(Debug)]
pub struct Pulse(Opacity);

impl Pulse {
    /// The pulse of `widget`, played by [`Pulse::play`].
    #[must_use]
    pub fn new(widget: &impl IsA<gtk::Widget>) -> Self {
        let widget = widget.as_ref();
        let opacity = Opacity::new(widget, (1.0, DIM), PULSE);
        opacity.animation.set_repeat_count(0);
        opacity.animation.set_alternate(true);
        // An endless animation ends only where libadwaita skips it --
        // animations off, the widget hidden -- and a skip sets the value
        // of whichever way the turn it lands in goes: the widget whole
        // instead, as where the pulse is stopped.
        opacity.animation.connect_done(glib::clone!(
            #[weak]
            widget,
            move |_| widget.set_opacity(1.0)
        ));
        Self(opacity)
    }

    /// Starts the pulse where it does not run. libadwaita ends it as the
    /// widget hides, and plays none while the widget is hidden or
    /// animations are off.
    pub fn play(&self) {
        if !self.is_playing() {
            self.0.animation.play();
        }
    }

    /// Stops the pulse, the widget at full opacity.
    pub fn stop(&self) {
        self.0.stop();
    }

    /// Whether the pulse runs.
    #[must_use]
    pub fn is_playing(&self) -> bool {
        self.0.animation.state() == adw::AnimationState::Playing
    }
}

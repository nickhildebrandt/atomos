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
//! | A tab for another | none | none | `adw::TabView`, as libadwaita has it |
//! | [`Reload`]: the same view showing new data (another folder), as it arrives | fade in | [`DURATION`], libadwaita's `ease` | [`Reload::play`] |
//! | [`Transition::Instant`]: a control's face (Start becomes Pause), or a size a breakpoint chooses | none | none | [`instant`] on a `gtk::Stack` |
//!
//! Every motion follows the person's "reduce animation" setting
//! (`gtk-enable-animations`): libadwaita's animations and GTK's stack and
//! revealer end at once where it is off. No change waits for its motion:
//! the new view takes input from the change's first frame, and the view
//! that fades out takes none (GTK picks among both while they cross,
//! the later child first, so a click could reach the view going away).

use std::cell::RefCell;
use std::rc::Rc;

use adw::prelude::*;

/// How long a crossfade, a step's slide and a reload's fade take, in
/// milliseconds: the default of GTK's stack and of libadwaita's view
/// stack, and Material 3's `short4`, the duration of a change within a
/// view.
pub const DURATION: u32 = 200;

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

/// The same view showing new data -- another folder's files -- faded in
/// over [`DURATION`] on libadwaita's `ease`.
/// The view takes input throughout, as GTK picks a widget whatever its
/// opacity.
#[derive(Debug)]
pub struct Reload {
    /// The view faded in.
    view: gtk::Widget,
    /// The fade, of the view's opacity from 0 to 1.
    animation: adw::TimedAnimation,
}

impl Reload {
    /// The fade of `view`, played by [`Reload::play`] each time its data
    /// changes.
    #[must_use]
    pub fn new(view: &impl IsA<gtk::Widget>) -> Self {
        let target = adw::PropertyAnimationTarget::new(view.as_ref(), "opacity");
        let animation = adw::TimedAnimation::builder()
            .widget(view)
            .value_from(0.0)
            .value_to(1.0)
            .duration(DURATION)
            .easing(adw::Easing::Ease)
            .target(&target)
            .build();
        Self {
            view: view.as_ref().clone(),
            animation,
        }
    }

    /// Fades the view in from nothing, starting again where a fade runs; at
    /// once where animations are off or the view is not shown.
    pub fn play(&self) {
        self.animation.reset();
        // From nothing on the frame of the change: libadwaita sets the
        // first value at the first tick, so the new data would show whole
        // for a frame before it faded in. Where nothing animates, playing
        // sets the end at once.
        self.view.set_opacity(0.0);
        self.animation.play();
    }
}

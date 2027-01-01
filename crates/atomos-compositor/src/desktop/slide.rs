// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/workspaceAnimation.js`, `js/ui/workspacesView.js`; read for their
//! facts and written anew, no code of gnome-shell's.
//!
//! The workspaces side by side, and the desktop moving between them
//! (roadmap M22.7; the port document's D-20): gnome-shell's
//! `WorkspaceAnimation` on the desktop and its `WorkspacesView` in the
//! overview, read for their facts (`js/ui/workspaceAnimation.js`,
//! `js/ui/workspacesView.js`, gnome-shell 51.0).
//!
//! **One position.** What the desktop shows is a position along the
//! workspaces, laid left to right [`SPACING`] apart: the active
//! workspace's number at rest, between two while it moves from one to the
//! other. Every way to another workspace moves that one position -- a key,
//! a click in the overview's strip, a window focused on another workspace,
//! the shell's request, and the fingers -- so that a way taken while
//! another is under way turns from where the desktop is, and the top
//! bar's mark follows the same position (`atomos_desktop_shell_v1`'s
//! `workspaces` event, its `position`).
//!
//! **Its motion.** Asked to show another workspace, the position goes
//! there over the desktop's one duration on its move's curve, or at once
//! where the person asked for reduced motion (decision 0257) -- where
//! gnome-shell takes 250 ms on `EASE_OUT_CUBIC` (`WINDOW_ANIMATION_TIME`,
//! `workspaceAnimation.js:14`; `WORKSPACE_SWITCH_TIME`,
//! `workspacesView.js:18`). The workspace asked for is the active one at
//! once: its windows take the keyboard and the pointer from the first
//! frame (the rulebook's R20.9), where gnome-shell holds every input of
//! the person's until its motion ends (`pushModal`, :437-439).
//!
//! **Under the fingers** ([`super::swipe`]). A swipe across holds the
//! position where the fingers put it, within a workspace each way of the
//! one it began on -- in the overview, all of them (`allowLongSwipes`,
//! `workspacesView.js:876`) -- and, let go, it goes on to the workspace the
//! swipe ends on at the speed it was let go at, which is the active one
//! from then. A swipe along does the same to the overview's passage: up,
//! the overview opens under the fingers, down, it is left. There is no
//! page above the overview: the dock holds every app, and the overview
//! has no grid of them (the owner's rule of 2026-12-20,
//! `docs/desktop/rules.md`, "GNOME's shell layout, without the app grid").
//! The shell is told how far the overview is open at every frame its
//! passage moves (the `overview` event's `progress`), and its component's
//! parts show as far.
//!
//! **Drawn.** While the position moves, the primary display shows every
//! workspace it passes, each where the position puts it, its background
//! and its windows, and [`super::overview::BACKDROP`] between them; a
//! window carried to the workspace shown stays where it is on the
//! display while the workspaces move beneath it, as gnome-shell's
//! `movingWindow` does. An empty workspace is taken away only once the
//! position rests, as gnome-shell blocks the workspaces' updates while it
//! moves (`blockWorkspaceUpdates`, :432), so that no workspace drawn
//! moving changes its number under it; the empty one added at the end
//! moves none, and is added at once.

use atomos_motion::Curve;
use atomos_wayland::geometry::{Logical, Point, Rectangle};
use atomos_wayland::seat::AxisFrame;
use atomos_wayland_server::ObjectId;

use super::swipe::{self, Axis, Fingers, Tracker};
use super::transition::{FrameTime, Transition};
use super::{Changed, Desktop, Placed};

/// The room between two workspaces side by side, in logical pixels:
/// `WORKSPACE_SPACING`, `workspaceAnimation.js:15`.
pub const SPACING: i32 = 100;

/// The position the desktop shows along the workspaces, and the window
/// carried along, where one is.
#[derive(Debug)]
pub(super) struct Slide {
    /// The position: the active workspace's number at rest.
    position: Transition,
    /// The window carried to the workspace the position goes to, drawn in
    /// its place on the display while it moves.
    carried: Option<ObjectId>,
}

impl Default for Slide {
    fn default() -> Self {
        Self {
            position: Transition::resting(0.0, Curve::Move),
            carried: None,
        }
    }
}

/// A swipe of the desktop's own under way: its fingers, and what they
/// hold once they took their way.
#[derive(Debug, Default)]
pub(super) struct Swipe {
    tracker: Tracker,
    held: Option<Held>,
    /// Whether two fingers' scrolling over the overview makes it, rather
    /// than a swipe of three ([`Desktop::scroll_across`]).
    scrolled: bool,
}

/// What a swipe's fingers hold: the way they took, where it was when they
/// took it, where they put it, and how far it may go.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Held {
    axis: Axis,
    origin: f64,
    position: f64,
    low: f64,
    high: f64,
}

/// `number` as a position along the workspaces.
fn position_of(number: usize) -> f64 {
    #[expect(
        clippy::cast_precision_loss,
        reason = "a workspace's number, a few dozen at most"
    )]
    let position = number as f64;
    position
}

/// The workspace a whole position names: none below the first.
fn number_of(position: f64) -> usize {
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a whole position within the workspaces, rounded and at least nought"
    )]
    let number = position.round().max(0.0) as usize;
    number
}

/// How far the workspace numbered `number` is drawn from its place, the
/// position being `position`, the workspaces `step` apart: a whole pixel.
fn offset(number: usize, position: f64, step: i32) -> i32 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a few workspaces' widths, far within i32"
    )]
    let offset = ((position_of(number) - position) * f64::from(step)).round() as i32;
    offset
}

/// `position` as the shell is told it: in 256ths of a workspace, the
/// wire's fixed-point number exactly, rounded to the nearest.
#[must_use]
pub(super) fn told(position: f64) -> i32 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a position among a few dozen workspaces, far within i32 in 256ths"
    )]
    let told = (position * 256.0).round() as i32;
    told
}

/// The workspaces a position shows on a display `width` wide, each with
/// how far it is drawn from its place: the one it is on at rest; between
/// two, both, of the `count` there are.
#[must_use]
pub(super) fn bands(position: f64, count: usize, width: i32) -> Vec<(usize, i32)> {
    let step = width.saturating_add(SPACING);
    let first = number_of(position.floor());
    let last = number_of(position.ceil());
    (first..=last)
        .filter(|number| *number < count)
        .map(|number| (number, offset(number, position, step)))
        .filter(|(_, dx)| dx.unsigned_abs() < step.unsigned_abs())
        .collect()
}

/// Where the strip's outline of the workspace shown is drawn, the
/// workspaces' pictures being `thumbnails`, at `position`: round the
/// picture of the workspace it is on, and between two pictures, as far
/// from the one as the position is; none where the strip shows nothing
/// there.
#[must_use]
pub(super) fn outline(
    thumbnails: &[Rectangle<Logical>],
    position: f64,
) -> Option<Rectangle<Logical>> {
    let from = *thumbnails.get(number_of(position.floor()))?;
    let to = thumbnails
        .get(number_of(position.ceil()))
        .copied()
        .unwrap_or(from);
    Some(super::overview::between(
        from,
        to,
        position - position.floor(),
    ))
}

impl Placed {
    /// This, drawn `dx` pixels to the right and shown within `within`
    /// alone: none where nothing of it is left there.
    pub(super) fn shifted(self, dx: i32, within: Rectangle<Logical>) -> Option<Self> {
        let moved = |rect: Rectangle<Logical>| {
            Rectangle::new(
                Point::new(rect.location.x.saturating_add(dx), rect.location.y),
                rect.size,
            )
        };
        Some(match self {
            Self::Surface {
                root,
                at,
                clip,
                shadow,
                into,
                opacity,
            } => {
                let shown = clip.map_or(Some(within), |clip| moved(clip).intersection(within))?;
                Self::Surface {
                    root,
                    at: Point::new(at.x.saturating_add(dx), at.y),
                    clip: Some(shown),
                    shadow,
                    into: into.map(moved),
                    opacity,
                }
            }
            Self::Fill { rect, colour } => Self::Fill {
                rect: moved(rect).intersection(within)?,
                colour,
            },
            Self::Shade { of, rect, colour } => Self::Shade {
                of,
                rect: moved(rect).intersection(within)?,
                colour,
            },
            Self::Close {
                of,
                place,
                hovered,
                opacity,
            } => {
                let place = moved(place);
                place.intersection(within)?;
                Self::Close {
                    of,
                    place,
                    hovered,
                    opacity,
                }
            }
        })
    }
}

impl Desktop {
    /// The position the frame being drawn shows along the workspaces: the
    /// active workspace's number at rest.
    #[must_use]
    pub fn workspace_position(&self) -> f64 {
        self.management
            .slide
            .position
            .value(self.management.frame_us)
    }

    /// Whether the desktop moves between workspaces at the frame being
    /// drawn, or is held between two by the fingers, or waits to move.
    #[must_use]
    pub fn is_sliding(&self) -> bool {
        self.slide_moving() || self.fingers_hold(Axis::Across)
    }

    /// Whether the position moves at the frame being drawn, or waits to
    /// move: what asks for frames, where the fingers' steps ask for their
    /// own.
    pub(super) fn slide_moving(&self) -> bool {
        self.management
            .slide
            .position
            .is_moving(self.management.frame_us)
    }

    /// Whether a swipe's fingers hold the way `axis`.
    pub(super) fn fingers_hold(&self, axis: Axis) -> bool {
        self.management
            .swipe
            .as_ref()
            .and_then(|swipe| swipe.held)
            .is_some_and(|held| held.axis == axis)
    }

    /// The position goes to the workspace numbered `number`, over the one
    /// duration, from where the last frame showed it.
    pub(super) fn slide_to(&mut self, number: usize) {
        let duration_us = self.animated(atomos_motion::MICROSECONDS);
        self.slide_within(number, duration_us);
    }

    /// The position goes to the workspace numbered `number` in
    /// `duration_us`, from where the last frame showed it; the shell is
    /// told where it is from the next frame on.
    pub(super) fn slide_within(&mut self, number: usize, duration_us: i64) {
        // A window carried by a move before is carried no more: one
        // carried now is named after (`carry_along`).
        self.management.slide.carried = None;
        self.keep_other_displays_on_active();
        let shown_us = self.management.frame_us;
        self.management
            .slide
            .position
            .go(position_of(number), shown_us, duration_us);
        self.changed = Changed::Places;
        self.tell_position();
    }

    /// Every window on a display other than the primary is on the active
    /// workspace ([`Self::hold_on_active`]).
    pub(super) fn keep_other_displays_on_active(&mut self) {
        for index in 0..self.windows.len() {
            self.hold_on_active(index);
        }
    }

    /// The window at `index`, placed on a display other than the primary,
    /// is on the active workspace, the one shown, and the shell is told
    /// so. The workspaces are the primary
    /// display's alone, and a window elsewhere shows whichever is shown --
    /// GNOME's present default, `workspaces-only-on-primary` on
    /// (gnome-shell 51.0 `data/00_org.gnome.shell.gschema.override:5`,
    /// over mutter's own `false`), as mutter keeps such a window on every
    /// workspace. The one rule holds whenever such a window could take
    /// another: as the workspace shown changes, as a window is given back
    /// there, moved to a workspace and focused. Moved onto the primary
    /// display, a window stays on the workspace it shows on.
    pub(super) fn hold_on_active(&mut self, index: usize) {
        let active = self.management.workspaces.active();
        let window = &self.windows[index];
        if window.part.is_some()
            || window.location.is_none()
            || window.workspace == active
            || self.is_on_primary(window)
        {
            return;
        }
        self.windows[index].workspace = active;
        self.windows[index].put_on = active;
        self.tell_window(index);
    }

    /// The window of `window` is carried along by the move under way: it
    /// stays where it is on the display while the workspaces move.
    pub(super) fn carry_along(&mut self, window: &ObjectId) {
        self.management.slide.carried = Some(window.clone());
    }

    /// The window carried along while the position moves, where one is:
    /// read for the frames of the move alone, as the next move names its
    /// own ([`Self::slide_within`]).
    pub(super) fn carried(&self) -> Option<&ObjectId> {
        self.management.slide.carried.as_ref()
    }

    /// Starts the position's move at `frame`, where it waits for one.
    pub(super) fn start_slide(&mut self, frame: FrameTime) {
        self.management.slide.position.start(frame);
    }

    /// The position came to rest at the frame being drawn: the carried
    /// window lies on its workspace again, and the workspaces are settled
    /// as they were held from while it moved.
    pub(super) fn rest_slide(&mut self) {
        self.management.slide.carried = None;
        self.settle_workspaces();
        self.lay_out_overview();
    }

    /// The position at rest at the active workspace, at once: the
    /// workspaces were settled anew.
    pub(super) fn rest_at_active(&mut self) {
        let active = position_of(self.management.workspaces.active());
        self.management.slide.position.hold(active);
    }

    /// Records for the shell where the position is, where it changed.
    pub(super) fn tell_position(&mut self) {
        let position = told(self.workspace_position());
        if self.management.told_position != Some(position) {
            self.management.told_position = Some(position);
            self.record(super::ShellChange::Position(position));
        }
    }

    /// The workspaces a frame of the primary display shows, with how far
    /// each is drawn from its place.
    pub(super) fn shown_bands(&self) -> Vec<(usize, i32)> {
        bands(
            self.workspace_position(),
            self.management.workspaces.count(),
            self.output_rect().size.width,
        )
    }

    /// A swipe of the desktop's own began: its fingers are followed until
    /// they take their way. One still under way, whose end never came,
    /// ends first, cancelled.
    pub fn swipe_begin(&mut self) {
        self.begin_swipe(false);
    }

    /// A swipe began, of three fingers or, where `scrolled`, of two
    /// fingers' scrolling ([`Self::swipe_begin`]).
    fn begin_swipe(&mut self, scrolled: bool) {
        if self.management.swipe.is_some() {
            self.swipe_end(self.management.frame_us, true);
        }
        self.management.swipe = Some(Swipe {
            scrolled,
            ..Swipe::default()
        });
    }

    /// Two fingers' smooth scrolling `axes` at `time_us`, over the overview
    /// or while their scroll holds the workspaces: the position along them
    /// held under the fingers as three fingers across hold it, from the
    /// first frame of the scroll, and let go at the speed it had where the
    /// scroll stops -- a frame of nought on both axes. gnome-shell's
    /// overview feeds its swipe tracker so (`allowScroll`,
    /// `js/ui/swipeTracker.js:416`; `ScrollGesture`, :211-306;
    /// `js/ui/workspacesView.js:868-876`, gnome-shell 51.0). A scroll's
    /// value is the content's own motion, natural scrolling already in it,
    /// in libinput's units, as `SCROLL_MULTIPLIER` (:18) undoes Clutter's
    /// tenth of them: a workspace for every [`swipe::ACROSS_PAGE`] across.
    /// The tracker is horizontal: what the fingers scroll up or down moves
    /// nothing.
    pub(super) fn scroll_across(&mut self, time_us: i64, axes: &AxisFrame) {
        let (across, along) = (axes.horizontal.value, axes.vertical.value);
        if across == 0.0 && along == 0.0 {
            if self.scroll_holds() {
                self.swipe_end(time_us, false);
            }
            return;
        }
        if !self.scroll_holds() {
            self.begin_swipe(true);
        }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a frame's scroll, a few units, which an f32 holds as libinput reads it"
        )]
        let across = across as f32;
        self.swipe_update(
            time_us,
            Fingers {
                dx: across,
                dy: 0.0,
                natural: false,
            },
        );
    }

    /// Whether two fingers' scrolling holds the workspaces
    /// ([`Self::scroll_across`]).
    pub(super) fn scroll_holds(&self) -> bool {
        self.management
            .swipe
            .as_ref()
            .is_some_and(|swipe| swipe.scrolled)
    }

    /// The fingers of the desktop's swipe moved by `fingers` at `at_us`:
    /// what they hold, once they took their way, goes with them. Locked,
    /// or with a question shown -- a swipe begun beneath it, as one begun
    /// before ended with every grab as it showed -- the swipe ends where
    /// it is, cancelled.
    pub fn swipe_update(&mut self, at_us: i64, fingers: Fingers) {
        if self.is_locked() || self.is_prompting() {
            self.swipe_end(at_us, true);
            return;
        }
        let Some(swipe) = self.management.swipe.as_mut() else {
            return;
        };
        let Some((axis, pages)) = swipe.tracker.step(at_us, fingers) else {
            return;
        };
        // Held already, or taken hold of at the step that took the way.
        let held = swipe.held;
        let held = held.unwrap_or_else(|| self.take_hold(axis));
        let position = (held.position + pages).clamp(held.low, held.high);
        self.management.swipe = self.management.swipe.take().map(|swipe| Swipe {
            held: Some(Held { position, ..held }),
            ..swipe
        });
        self.hold_at(held.axis, position);
    }

    /// What the fingers take hold of the way `axis`: the position along
    /// the workspaces, within one workspace each way of where it is but
    /// in the overview; or the overview's passage, between the desktop and
    /// the overview -- each where the frame being drawn shows it.
    fn take_hold(&self, axis: Axis) -> Held {
        match axis {
            Axis::Across => {
                let origin = self.workspace_position();
                let last = position_of(self.management.workspaces.last());
                let (low, high) = if self.management.overview.shown {
                    (0.0, last)
                } else {
                    (
                        (origin.floor() - 1.0).max(0.0),
                        (origin.ceil() + 1.0).min(last),
                    )
                };
                Held {
                    axis,
                    origin,
                    position: origin,
                    low,
                    high,
                }
            }
            Axis::Along => {
                let origin = self.overview_progress();
                Held {
                    axis,
                    origin,
                    position: origin,
                    low: 0.0,
                    high: 1.0,
                }
            }
        }
    }

    /// Holds what the way `axis` moves at `position`, from the next frame.
    fn hold_at(&mut self, axis: Axis, position: f64) {
        match axis {
            Axis::Across => {
                self.management.slide.position.hold(position);
                self.tell_position();
            }
            Axis::Along => {
                // Open under the fingers from their first step up.
                if position > 0.0 && !self.management.overview.shown {
                    self.show_overview(true);
                }
                self.management.overview.passage.hold(position);
            }
        }
        self.changed = Changed::Places;
        self.pointer.stale = true;
    }

    /// The desktop's swipe ended at `at_us`, its fingers lifted, or
    /// `cancelled`: what they held goes on to where the swipe ends, at the
    /// speed it was let go at -- back where it began where it was
    /// cancelled, or the session is locked. The overview left while the
    /// fingers held its passage -- by a key, by the shell, by the lock --
    /// stays left.
    pub fn swipe_end(&mut self, at_us: i64, cancelled: bool) {
        let Some(swipe) = self.management.swipe.as_ref() else {
            return;
        };
        let Some(held) = swipe.held else {
            self.management.swipe = None;
            return;
        };
        let speed = swipe.tracker.speed(at_us);
        let goal = if held.axis == Axis::Along && !self.management.overview.shown {
            0.0
        } else if cancelled || self.is_locked() {
            held.origin.round().clamp(held.low, held.high)
        } else {
            swipe::goal(held.position, speed, held.axis.fling(), held.low, held.high)
        };
        let way = goal - held.position;
        let duration_us = self.animated(atomos_motion::handed_us(way, speed * way.signum()));
        match held.axis {
            Axis::Across => {
                self.management.swipe = None;
                let number = number_of(goal);
                if number == self.management.workspaces.active() {
                    self.slide_within(number, duration_us);
                } else {
                    self.show_workspace_within(number, duration_us);
                }
                // Let go where it ends: it rests at once.
                if !self.is_sliding() {
                    self.rest_slide();
                }
            }
            Axis::Along => {
                // Let go of first, so that leaving is the fingers' own
                // (`Desktop::show_overview`); the passage goes on from
                // where they let it go, at their speed.
                self.management.swipe = None;
                if goal <= 0.0 && self.management.overview.shown {
                    self.show_overview(false);
                }
                let shown_us = self.management.frame_us;
                self.management
                    .overview
                    .passage
                    .go(goal, shown_us, duration_us);
            }
        }
        self.changed = Changed::Places;
        self.pointer.stale = true;
    }
}

#[cfg(test)]
mod tests {
    use atomos_graphics::Colour;
    use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
    use proptest::prelude::*;

    use super::{SPACING, bands, offset, outline, told};
    use crate::desktop::Placed;

    fn rect(x: i32, y: i32, width: i32, height: i32) -> Rectangle<Logical> {
        Rectangle::new(Point::new(x, y), Size::new(width, height))
    }

    #[test]
    fn at_rest_one_workspace_shows_and_between_two_both_a_display_and_its_room_apart() {
        assert_eq!(bands(1.0, 3, 1920), vec![(1, 0)]);
        // A quarter of the way from the second to the third.
        let step = 1920 + SPACING;
        assert_eq!(
            bands(1.25, 3, 1920),
            vec![(1, -(step / 4)), (2, step - step / 4)]
        );
        // None past the last, and none before the first.
        assert_eq!(bands(2.5, 3, 1920), vec![(2, -(step / 2))]);
        assert_eq!(bands(-0.5, 3, 1920), vec![(0, step / 2)]);
        assert_eq!(offset(0, 0.5, 100), -50);
        // Told the shell in 256ths, the wire's fixed-point number.
        assert_eq!(told(1.5), 384);
        assert_eq!(told(2.0), 512);
        assert_eq!(told(0.001), 0);
    }

    #[test]
    fn the_strip_s_outline_moves_from_one_picture_to_the_next_with_the_desktop() {
        let pictures = [
            rect(0, 0, 40, 30),
            rect(50, 0, 40, 30),
            rect(100, 0, 40, 30),
        ];
        assert_eq!(outline(&pictures, 1.0), Some(pictures[1]));
        assert_eq!(outline(&pictures, 0.5), Some(rect(25, 0, 40, 30)));
        // Past the last picture it stays on the last; none where there is
        // no picture at all.
        assert_eq!(outline(&pictures, 2.0), Some(pictures[2]));
        assert_eq!(outline(&[], 0.0), None);
        assert_eq!(outline(&pictures[..1], 0.5), Some(pictures[0]));
    }

    #[test]
    fn a_shifted_drawing_moves_across_and_is_cut_to_the_display() {
        let display = rect(0, 0, 100, 50);
        let fill = Placed::Fill {
            rect: rect(10, 0, 50, 50),
            colour: Colour::opaque([0, 0, 0]),
        };
        match fill.shifted(70, display) {
            Some(Placed::Fill { rect: shown, .. }) => assert_eq!(shown, rect(80, 0, 20, 50)),
            other => panic!("{other:?}"),
        }
        let gone = Placed::Fill {
            rect: rect(10, 0, 50, 50),
            colour: Colour::opaque([0, 0, 0]),
        };
        assert!(gone.shifted(200, display).is_none());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Wherever the position is, the workspaces drawn are those it is
        /// between, each a display and its room from the next, and the one
        /// it is nearer to is drawn nearer the display's place.
        #[test]
        fn the_workspaces_drawn_are_those_the_position_is_between(
            position in atomos_testkit::floats::within(0.0_f64..9.0),
            count in 1_usize..10,
            width in 1_i32..8000,
        ) {
            let shown = bands(position, count, width);
            prop_assert!(shown.len() <= 2);
            prop_assert!(shown.iter().all(|(number, _)| *number < count));
            for (number, dx) in &shown {
                #[expect(clippy::cast_precision_loss, reason = "a workspace's number")]
                let apart = (*number as f64 - position).abs();
                prop_assert!(apart < 1.0);
                prop_assert!(dx.unsigned_abs() < (width + SPACING).unsigned_abs());
            }
            if let [(first, one), (second, other)] = shown.as_slice() {
                prop_assert_eq!(*second, first + 1);
                prop_assert!((other - one - (width + SPACING)).abs() <= 1);
            }
        }
    }
}

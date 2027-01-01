// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/windowPreview.js`, `js/ui/dnd.js`, `js/ui/workspaceThumbnail.js`,
//! `js/ui/windowManager.js`; read for their facts and written anew, no code of gnome-shell's.
//!
//! A window taken in the overview to another workspace, and the wheel
//! over the overview (roadmap M22.7): gnome-shell's window previews, its
//! drag and drop and its strip of thumbnails, read for their facts
//! (`js/ui/windowPreview.js`, `js/ui/dnd.js`, `js/ui/workspaceThumbnail.js`,
//! `js/ui/windowManager.js`, gnome-shell 51.0).
//!
//! **A press grips.** A press on a window in the overview grips it. Let
//! go before the pointer moved further than [`DRAG_THRESHOLD`], it is a
//! click: the window is activated and the overview left, as a preview's
//! click gesture activates it once recognised, at the release
//! (`windowPreview.js:134`). Moved further with the left button held, the
//! window is dragged.
//!
//! **Dragged.** The window follows the pointer, shrinking on the
//! desktop's one curve to at most [`DRAGGED_MOST`] on its longer side --
//! the point gripped staying under the pointer --, drawn at
//! [`DRAGGED_OPACITY`] above everything of the overview's, its place left
//! empty (`dnd.js:262-294`, `windowPreview.js:121-124`). The shell is told
//! (`atomos_desktop_shell_v1`'s `overview` 2), and shows the strip of the
//! workspaces however many there are, until it ends: the owner's wish of
//! 2026-12-29, as gnome-shell 3.x slid its thumbnails in for a drag --
//! gnome-shell 51.0 shows the neighbouring workspaces beside the one
//! shown instead, which this overview does not show.
//!
//! **Let go.** Over a workspace in the strip, the window goes there; in
//! the gap between two, or at the left edge of the first, a new
//! workspace is put in there for it, those after moving up by one
//! (`ThumbnailsBox.handleDragOver`, `acceptDrop`, `_getPlaceholderTarget`,
//! `_withinWorkspace`, `workspaceThumbnail.js:780-958`; `insertWorkspace`,
//! `windowManager.js:1020`) -- where it goes is marked while it is over
//! the gap. Anywhere else -- its own workspace too --, the window goes
//! back to its place, from where it was let go. The workspace shown stays shown either way.
//!
//! **The wheel.** A wheel's click over the overview, where no surface of
//! the shell's is, shows the workspace before -- up or left -- or after
//! -- down or right --, at most one each [`SCROLL_PAUSE_US`]
//! (`handleWorkspaceScroll`, `windowManager.js`); a touchpad's scrolling
//! changes none, as gnome-shell lets its smooth scrolling pass.

use atomos_motion::Curve;
use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
use atomos_wayland::seat::AxisFrame;
use atomos_wayland_protocols::wayland::server::wl_pointer::AxisSource;
use atomos_wayland_server::ObjectId;

use super::overview::THUMBNAIL_SPACING;
use super::pointer::{BUTTON_LEFT, whole};
use super::shell::ShellChange;
use super::transition::{FrameTime, Transition};
use super::{Changed, Desktop, Placed};

/// How far the pointer moves with the button held before a window is
/// dragged: St's drag threshold, GTK's default `gtk-dnd-drag-threshold`
/// (`dnd.js` `_maybeStartDrag`).
pub(super) const DRAG_THRESHOLD: f64 = 8.0;

/// The longest side a window is dragged at, in logical pixels
/// (`WINDOW_DND_SIZE`, `windowPreview.js`).
pub(super) const DRAGGED_MOST: f64 = 256.0;

/// How opaque a dragged window is drawn (`DRAGGING_WINDOW_OPACITY`, 100 of
/// 255, `windowPreview.js`).
pub(super) const DRAGGED_OPACITY: f64 = 100.0 / 255.0;

/// How far into a workspace of the strip its edge's gap reaches, in
/// logical pixels (`WORKSPACE_CUT_SIZE`, `workspaceThumbnail.js:27`).
pub(super) const CUT: i32 = 10;

/// How long after a wheel's click shows another workspace the next is
/// passed over, in microseconds (`SCROLL_TIMEOUT_TIME`,
/// `windowManager.js`).
pub(super) const SCROLL_PAUSE_US: i64 = 150_000;

/// A wheel's click, in the 120ths its scrolling is told in.
const WHEEL_CLICK: i32 = 120;

/// A window gripped in the overview.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Grip {
    /// The window, by its surface.
    pub(super) window: ObjectId,
    /// Where the press was.
    from: (f64, f64),
    /// Where in its slot the press was, as shares of its width and height.
    share: (f64, f64),
    /// The slot it was gripped in.
    slot: Rectangle<Logical>,
    /// Whether the left button grips it, which may drag it.
    left: bool,
    /// How large it is drawn, as a share of its slot, once dragged.
    scale: Option<Transition>,
}

/// Where a dragged window let go goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Drop {
    /// Onto the workspace of this number.
    Onto(usize),
    /// Into a new workspace put in before the one of this number.
    Between(usize),
}

/// Where a window let go at `point` goes, the strip in `strip` holding
/// `thumbnails`, left to right: the gap before a workspace reaches
/// [`CUT`] into either side of it -- the first's too, a spacing and
/// [`CUT`] to the left of its left edge, as gnome-shell's
/// `_getPlaceholderTarget` reckons every gap alike --, a workspace is the
/// rest of it, the last's to its right edge, as no gap follows it
/// (`workspaceThumbnail.js:780-857`).
pub(super) fn drop_at(
    thumbnails: &[Rectangle<Logical>],
    strip: Rectangle<Logical>,
    point: Point<Logical>,
) -> Option<Drop> {
    if !strip.contains(point) {
        return None;
    }
    let last = thumbnails.len().checked_sub(1)?;
    let x = point.x;
    for (index, thumbnail) in thumbnails.iter().enumerate() {
        let left = thumbnail.location.x;
        if x > left - THUMBNAIL_SPACING - CUT && x <= left + CUT {
            return Some(Drop::Between(index));
        }
        let past = if index == last { CUT } else { 0 };
        if x > left + CUT && x <= left + thumbnail.size.width - CUT + past {
            return Some(Drop::Onto(index));
        }
    }
    None
}

/// Where the gap a window let go now would make a workspace in is marked
/// in the strip, before the workspace numbered `index` of `thumbnails`: a
/// bar as wide as the indicator, in the middle of the gap -- left of the
/// first, as wide again.
pub(super) fn gap_mark(
    thumbnails: &[Rectangle<Logical>],
    index: usize,
) -> Option<Rectangle<Logical>> {
    let thumbnail = thumbnails.get(index)?;
    let width = super::overview::INDICATOR_WIDTH;
    let x = thumbnail.location.x - i32::midpoint(THUMBNAIL_SPACING, width);
    Some(Rectangle::new(
        Point::new(x, thumbnail.location.y),
        Size::new(width, thumbnail.size.height),
    ))
}

/// The share of its slot a dragged window shrinks to: its longer side no
/// longer than [`DRAGGED_MOST`].
fn shrunk(slot: Rectangle<Logical>) -> f64 {
    let longer = f64::from(slot.size.width.max(slot.size.height));
    if longer > DRAGGED_MOST {
        DRAGGED_MOST / longer
    } else {
        1.0
    }
}

impl Desktop {
    /// The press of `button` at `x`, `y` grips the window of `window` in
    /// the overview, which is in `slot`.
    pub(super) fn grip(
        &mut self,
        window: ObjectId,
        slot: Rectangle<Logical>,
        button: u32,
        (x, y): (f64, f64),
    ) {
        // A slot is a pixel or more each way (`expose::slots`).
        let share = |at: f64, from: i32, length: i32| {
            ((at - f64::from(from)) / f64::from(length.max(1))).clamp(0.0, 1.0)
        };
        self.management.overview.grip = Some(Grip {
            window,
            from: (x, y),
            share: (
                share(x, slot.location.x, slot.size.width),
                share(y, slot.location.y, slot.size.height),
            ),
            slot,
            left: button == BUTTON_LEFT,
            scale: None,
        });
    }

    /// The window dragged in the overview, by its surface, where one is.
    pub(super) fn dragged(&self) -> Option<&ObjectId> {
        self.management
            .overview
            .grip
            .as_ref()
            .filter(|grip| grip.scale.is_some())
            .map(|grip| &grip.window)
    }

    /// Whether a window is dragged in the overview.
    #[must_use]
    pub fn is_window_dragged(&self) -> bool {
        self.dragged().is_some()
    }

    /// The pointer moved to `x`, `y` with a window gripped: dragged once
    /// it moved further than the threshold with the left button.
    pub(super) fn move_grip(&mut self, x: f64, y: f64) {
        let frame_us = self.management.frame_us;
        let duration_us = self.animated(atomos_motion::MICROSECONDS);
        let Some(grip) = self.management.overview.grip.as_mut() else {
            return;
        };
        if grip.scale.is_none() {
            // Squared, so that no `hypot` links `libm` (`tests/linked.rs`).
            let (dx, dy) = (x - grip.from.0, y - grip.from.1);
            if !grip.left || dx * dx + dy * dy <= DRAG_THRESHOLD * DRAG_THRESHOLD {
                return;
            }
            let mut scale = Transition::resting(1.0, Curve::Move);
            scale.go(shrunk(grip.slot), frame_us, duration_us);
            grip.scale = Some(scale);
            self.record(ShellChange::Dragging(true));
            self.set_highlight(None);
        }
        self.changed = Changed::Places;
    }

    /// The last button let go at `x`, `y` with a window gripped: a click
    /// activates it and leaves the overview; a drag drops it.
    pub(super) fn let_go_grip(&mut self, x: f64, y: f64) {
        // A window gone, or off the workspace shown, was let go of as it
        // went (`Desktop::lay_out_overview`).
        let Some((grip, at)) = self
            .management
            .overview
            .grip
            .take()
            .and_then(|grip| self.index_of(&grip.window).map(|at| (grip, at)))
        else {
            return;
        };
        if grip.scale.is_none() {
            self.focus(&grip.window, super::Ground::Input);
            self.show_overview(false);
            return;
        }
        let drawn = self.dragged_place(&grip, (x, y));
        self.record(ShellChange::Dragging(false));
        self.changed = Changed::Places;
        let point = Point::new(whole(x), whole(y));
        let strip = self.management.overview.strip_area;
        let on = self.windows[at].workspace;
        // Onto its own workspace, it goes nowhere.
        let drop = drop_at(&self.thumbnails(), strip, point).filter(|drop| *drop != Drop::Onto(on));
        if drop.is_some() && !self.is_on_primary(&self.windows[at]) {
            // A window of another display goes to the primary's workspace
            // on the primary, as gnome-shell moves it to the strip's
            // monitor (`moveWindowToMonitorAndWorkspace`): elsewhere it
            // would show on every workspace.
            self.bring_onto(at, self.output_rect());
        }
        match drop {
            Some(Drop::Onto(index)) => self.move_to_workspace(&grip.window, index, false),
            Some(Drop::Between(index)) => self.put_in_workspace(&grip.window, index),
            None => self.move_back(&grip.window, drawn),
        }
    }

    /// The grip ends without a drop: the overview left, the devices taken
    /// from the session, the window gone or off the workspace shown; a
    /// dragged window is drawn in its place again.
    pub(super) fn drop_grip(&mut self) {
        if let Some(grip) = self.management.overview.grip.take()
            && grip.scale.is_some()
        {
            self.record(ShellChange::Dragging(false));
            self.changed = Changed::Places;
        }
    }

    /// A new workspace put in before the one numbered `index` for the
    /// window of `window`, which goes there: those from `index` on move up
    /// by one, their windows with them, the one shown too.
    fn put_in_workspace(&mut self, window: &ObjectId, index: usize) {
        let index = self.management.workspaces.insert(index);
        for at in 0..self.windows.len() {
            let held = &self.windows[at];
            if held.location.is_none() || held.part.is_some() || held.workspace < index {
                continue;
            }
            if held.put_on == held.workspace {
                self.windows[at].put_on += 1;
            }
            self.windows[at].workspace += 1;
            self.tell_window(at);
        }
        self.rest_at_active();
        self.move_to_workspace(window, index, false);
    }

    /// Where the dragged window of `grip` is drawn with the pointer at
    /// `x`, `y`: its slot shrunk as far as it shrank by now, the point
    /// gripped under the pointer.
    fn dragged_place(&self, grip: &Grip, (x, y): (f64, f64)) -> Rectangle<Logical> {
        let scale = grip
            .scale
            .as_ref()
            .map_or(1.0, |scale| scale.value(self.management.frame_us));
        let width = f64::from(grip.slot.size.width) * scale;
        let height = f64::from(grip.slot.size.height) * scale;
        Rectangle::new(
            Point::new(
                whole(x - grip.share.0 * width),
                whole(y - grip.share.1 * height),
            ),
            Size::new(whole(width), whole(height)),
        )
    }

    /// Starts the dragged window's shrinking at `frame`.
    pub(super) fn start_grip(&mut self, frame: FrameTime) {
        if let Some(scale) = self
            .management
            .overview
            .grip
            .as_mut()
            .and_then(|grip| grip.scale.as_mut())
        {
            scale.start(frame);
        }
    }

    /// Whether the dragged window shrinks at the frame being drawn.
    pub(super) fn grip_moving(&self) -> bool {
        self.management
            .overview
            .grip
            .as_ref()
            .and_then(|grip| grip.scale.as_ref())
            .is_some_and(|scale| scale.is_moving(self.management.frame_us))
    }

    /// The dragged window, above everything of the overview's, and the
    /// gap it would make a workspace in, marked in the strip.
    pub(super) fn place_dragged(&self, placed: &mut Vec<Placed>) {
        // A window gripped is placed and has a slot (`lay_out_overview`).
        let Some((grip, window, at)) = self
            .management
            .overview
            .grip
            .as_ref()
            .filter(|grip| grip.scale.is_some())
            .and_then(|grip| {
                let window = &self.windows[self.index_of(&grip.window)?];
                Some((grip, window, window.location?))
            })
        else {
            return;
        };
        let pointer = self.pointer_position();
        let thumbnails = self.thumbnails();
        let point = Point::new(whole(pointer.0), whole(pointer.1));
        if let Some(Drop::Between(index)) =
            drop_at(&thumbnails, self.management.overview.strip_area, point)
        {
            placed.extend(gap_mark(&thumbnails, index).map(|rect| Placed::Fill {
                rect,
                colour: super::overview::ACCENT,
            }));
        }
        placed.push(Placed::Surface {
            root: window.toplevel.wl_surface().clone(),
            at,
            clip: None,
            shadow: false,
            into: Some(self.dragged_place(grip, pointer)),
            opacity: DRAGGED_OPACITY,
        });
    }

    /// A wheel's scrolling `axes` at `time_us` over the overview, where no
    /// surface of the shell's is: whether it was the overview's. Each whole
    /// click of it -- a high resolution wheel's parts added up, as Clutter
    /// tells a discrete direction for each -- shows the workspace before or
    /// after, where it comes no sooner than [`SCROLL_PAUSE_US`] after the
    /// last that did; `time_us` is the input's milliseconds, which wrap, so
    /// a click told before the last is never passed over.
    pub(super) fn scroll_overview(&mut self, time_us: i64, axes: &AxisFrame) -> bool {
        if axes.source != Some(AxisSource::Wheel) {
            return false;
        }
        let parts = if axes.vertical.value120 == 0 {
            axes.horizontal.value120
        } else {
            axes.vertical.value120
        };
        if parts == 0 {
            return false;
        }
        let overview = &mut self.management.overview;
        let turned = overview.wheel.saturating_add(parts);
        if turned.abs() < WHEEL_CLICK {
            overview.wheel = turned;
            return true;
        }
        overview.wheel = 0;
        if overview
            .scrolled_us
            .is_some_and(|last| (0..SCROLL_PAUSE_US).contains(&time_us.saturating_sub(last)))
        {
            return true;
        }
        overview.scrolled_us = Some(time_us);
        let active = self.management.workspaces.active();
        let next = if turned < 0 {
            active.checked_sub(1)
        } else {
            Some(active + 1).filter(|next| *next <= self.management.workspaces.last())
        };
        if let Some(next) = next {
            self.show_workspace(next);
        }
        true
    }

    /// The window of `window`, dropped where it goes nowhere, goes back to
    /// its place from `drawn`, where it was let go.
    fn move_back(&mut self, window: &ObjectId, drawn: Rectangle<Logical>) {
        self.move_from(window, drawn);
        self.changed = Changed::Places;
    }
}

#[cfg(test)]
mod tests {
    use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};

    use super::{CUT, Drop, drop_at, gap_mark, shrunk};
    use crate::desktop::overview::THUMBNAIL_SPACING;

    /// Three workspaces in a strip, and the strip's area.
    fn strip() -> (Vec<Rectangle<Logical>>, Rectangle<Logical>) {
        let width = 60;
        let thumbnails = (0..3)
            .map(|index| {
                Rectangle::new(
                    Point::new(100 + index * (width + THUMBNAIL_SPACING), 20),
                    Size::new(width, 40),
                )
            })
            .collect();
        (
            thumbnails,
            Rectangle::new(Point::new(0, 10), Size::new(400, 60)),
        )
    }

    #[test]
    fn let_go_on_a_workspace_it_goes_there_and_in_a_gap_into_a_new_one() {
        let (thumbnails, area) = strip();
        let at = |x: i32| drop_at(&thumbnails, area, Point::new(x, 30));
        // The first's left edge, and the gap left of it as wide as any
        // other: a new one before it.
        assert_eq!(at(100), Some(Drop::Between(0)));
        assert_eq!(at(101), Some(Drop::Between(0)));
        assert_eq!(at(100 - THUMBNAIL_SPACING), Some(Drop::Between(0)));
        assert_eq!(
            at(100 - THUMBNAIL_SPACING - CUT + 1),
            Some(Drop::Between(0))
        );
        assert_eq!(at(100 - THUMBNAIL_SPACING - CUT), None);
        assert_eq!(at(100 + CUT), Some(Drop::Between(0)));
        assert_eq!(at(100 + CUT + 1), Some(Drop::Onto(0)));
        // The gap between the first and the second, reaching into both.
        let second = 100 + 60 + THUMBNAIL_SPACING;
        assert_eq!(at(second - THUMBNAIL_SPACING - CUT), Some(Drop::Onto(0)));
        assert_eq!(
            at(second - THUMBNAIL_SPACING - CUT + 1),
            Some(Drop::Between(1))
        );
        assert_eq!(at(second + CUT), Some(Drop::Between(1)));
        assert_eq!(at(second + CUT + 1), Some(Drop::Onto(1)));
        // The last reaches to its right edge, having no gap after it;
        // beyond, nothing.
        let third_end = 100 + 3 * 60 + 2 * THUMBNAIL_SPACING;
        assert_eq!(at(third_end - CUT + 1), Some(Drop::Onto(2)));
        assert_eq!(at(third_end), Some(Drop::Onto(2)));
        assert_eq!(at(third_end + 1), None);
        assert_eq!(at(50), None);
        // Outside the strip, nothing; with no strip, nothing.
        assert_eq!(drop_at(&thumbnails, area, Point::new(130, 90)), None);
        assert_eq!(drop_at(&[], area, Point::new(130, 30)), None);
    }

    #[test]
    fn the_gap_s_mark_stands_in_the_middle_of_it() {
        let (thumbnails, _) = strip();
        let mark = gap_mark(&thumbnails, 1).unwrap_or_default();
        let gap_left = 100 + 60;
        assert!(mark.location.x >= gap_left - 1);
        assert!(mark.location.x + mark.size.width <= gap_left + THUMBNAIL_SPACING + 1);
        assert_eq!(mark.size.height, 40);
        assert_eq!(gap_mark(&thumbnails, 3), None);
    }

    #[test]
    fn a_dragged_window_shrinks_to_its_longest_side_at_the_most() {
        let slot = |width, height| Rectangle::new(Point::new(0, 0), Size::new(width, height));
        assert!((shrunk(slot(512, 300)) - 0.5).abs() < 1e-9);
        assert!((shrunk(slot(200, 640)) - 0.4).abs() < 1e-9);
        assert!((shrunk(slot(200, 100)) - 1.0).abs() < 1e-9);
    }
}

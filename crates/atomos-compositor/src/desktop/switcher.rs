// SPDX-License-Identifier: GPL-3.0-or-later

//! The window switcher's popup as the compositor shows it: what the input's
//! switcher chooses ([`crate::input::switcher`]), told to the shell's
//! switcher component, and drawn here where no component of the shell's
//! shows it -- gnome-shell's `SwitcherPopup` (`switcherPopup.js`, 48).
//!
//! The popup shows 150 ms after the switch starts (`POPUP_DELAY_TIMEOUT`),
//! so that a quick Alt+Tab switches with nothing flashing on the screen,
//! or at once when a key moves the choice before then (`_showImmediately`);
//! the shell is told of it only then. An application of several windows
//! chosen for 500 ms shows its windows below without choosing one
//! (`THUMBNAIL_POPUP_TIME`). Once the choice is made the popup fades out
//! as the desktop fades a thing: over its one duration, 200 ms, on its
//! fade's curve (`atomos_motion`, decision 0257), where gnome-shell's
//! `POPUP_FADE_OUT_TIME` is 100 ms.
//!
//! Drawn here, it is gnome-shell's dark list centred on the output -- the
//! `.switcher-list` of `#2e2e33` with 12 pixels of padding and 12 between
//! the items -- of a picture of each application's most recently used
//! window, scaled into a square of 128 pixels (`WINDOW_PREVIEW_SIZE`) as
//! far as the output's width allows, the chosen one on gnome-shell's
//! `:selected` tile, and an arrow under each application with more than
//! one window (`.switcher-arrow`); its windows shown, a second list 24
//! pixels below (`.switcher-popup`'s spacing) of each of its windows in a
//! square of 256 (`THUMBNAIL_DEFAULT_SIZE`), the chosen one selected and
//! its application outlined. The windows' pixels never leave the
//! compositor: the shell's component, once it shows the popup, is told
//! only the windows' numbers, and draws icons and names.

use atomos_graphics::Colour;
use atomos_motion::Curve;
use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
use wayland_server::backend::ObjectId;

use super::overview::fitted;
use super::shell::ShellSurface;
use super::transition::Transition;
use super::{Desktop, Placed, border, translucent};
use crate::input::switcher::Switcher;

/// How long after a switch starts its popup shows, in microseconds
/// (`POPUP_DELAY_TIMEOUT`, 150 ms).
pub const POPUP_DELAY_US: i64 = 150_000;

/// How long the popup takes to fade out once the choice is made, in
/// microseconds: the desktop's one duration, on its fade's curve
/// (`atomos_motion`, decision 0257), where gnome-shell's
/// `POPUP_FADE_OUT_TIME` is 100 ms.
pub const POPUP_FADE_US: i64 = atomos_motion::MICROSECONDS;

/// How long an application of several windows is chosen before its
/// windows show below it, in microseconds (`THUMBNAIL_POPUP_TIME`, 500 ms).
pub(super) const THUMBNAILS_US: i64 = 500_000;

/// The list's padding, and the space between two items.
const PADDING: i32 = 12;

/// The space between two items of a list.
const SPACING: i32 = 12;

/// An item's padding round its picture (`.item-box`).
const ITEM_PADDING: i32 = 6;

/// The space between the applications' list and the windows' (the
/// popup's `spacing`).
const LISTS_SPACING: i32 = 24;

/// The largest side of an application's picture (`WINDOW_PREVIEW_SIZE`).
const APPLICATION_SIZE: i32 = 128;

/// The largest side of a window's picture (`THUMBNAIL_DEFAULT_SIZE`).
const WINDOW_SIZE: i32 = 256;

/// The smallest side a picture is drawn at, however many there are.
const SMALLEST: i32 = 16;

/// How far from the output's edges the popup stays, as long as its
/// pictures fit at [`SMALLEST`] (porting record D-38).
const MARGIN: i32 = 24;

/// The list's colour, `#2e2e33` (`$osd_bg_color`).
const LIST: Colour = Colour {
    red: 46.0 / 255.0,
    green: 46.0 / 255.0,
    blue: 51.0 / 255.0,
    alpha: 1.0,
};

/// White, of which the chosen item's tile and the arrows are made.
const WHITE: Colour = Colour {
    red: 1.0,
    green: 1.0,
    blue: 1.0,
    alpha: 1.0,
};

/// The chosen item's tile: white at 0.2 (`.item-box:selected`).
const SELECTED: f64 = 0.2;

/// An arrow under an application of several windows: white at 0.8
/// (`.switcher-arrow`); white, under the one chosen.
const ARROW: f64 = 0.8;

/// The width of the outline round the application whose windows are shown.
const OUTLINE: i32 = 2;

/// The switcher's choice as it is shown: the applications, each its
/// windows most recently used first, the index of the one chosen, and that
/// of the window chosen of it where its windows are shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwitcherView {
    /// The applications, each its windows by their surfaces.
    pub applications: Vec<Vec<ObjectId>>,
    /// The index of the application chosen.
    pub application: usize,
    /// The index of the window chosen of it, where one is.
    pub window: Option<usize>,
    /// Whether its windows show below, a window chosen or not.
    pub windows_shown: bool,
}

/// The popup: the switcher's choice, when it shows, and how far it has
/// faded.
#[derive(Debug)]
pub(super) struct Popup {
    /// The choice, among the windows by their surfaces.
    switcher: Switcher<ObjectId>,
    /// When it shows, in microseconds of `CLOCK_MONOTONIC`.
    reveal_us: i64,
    /// Whether it shows.
    pub(super) revealed: bool,
    /// Whether the choice is made: it fades out.
    pub(super) ended: bool,
    /// When the chosen application's windows show by themselves, in
    /// microseconds of `CLOCK_MONOTONIC`, where they will.
    thumbnails_us: Option<i64>,
    /// Whether they show, with none of them chosen.
    thumbnails: bool,
    /// How opaque it is.
    opacity: Transition,
}

impl Popup {
    /// The view of its choice.
    fn view(&self) -> SwitcherView {
        let (applications, application, window) = self.switcher.view();
        SwitcherView {
            applications: applications.to_vec(),
            application,
            window,
            windows_shown: window.is_some() || self.thumbnails,
        }
    }

    /// The chosen application's windows to show by themselves
    /// [`THUMBNAILS_US`] after `now_us`, where it has several and none is
    /// chosen; hidden till then.
    fn time_thumbnails(&mut self, now_us: i64) {
        let (applications, application, window) = self.switcher.view();
        self.thumbnails = false;
        self.thumbnails_us = (window.is_none() && applications[application].len() > 1)
            .then(|| now_us.saturating_add(THUMBNAILS_US));
    }
}

/// An item of a list and the square of its picture inside it.
type Item = (Rectangle<Logical>, Rectangle<Logical>);

/// Where the popup's parts go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Layout {
    /// The applications' list.
    pub(super) list: Rectangle<Logical>,
    /// Each application's item, its picture's square inside it.
    pub(super) items: Vec<Item>,
    /// The windows' list, where the windows are shown.
    pub(super) windows_list: Option<Rectangle<Logical>>,
    /// Each window's item and square.
    pub(super) windows: Vec<Item>,
}

/// A row of `count` items, each a square of at most `largest` with its
/// padding, as wide as `room` allows: the list's rectangle, at the origin,
/// and each item with its square.
fn row(count: usize, largest: i32, room: i32) -> (Rectangle<Logical>, Vec<Item>) {
    let count_i32 = i32::try_from(count).unwrap_or(i32::MAX).max(1);
    let fixed = 2 * PADDING + SPACING.saturating_mul(count_i32 - 1) + 2 * ITEM_PADDING * count_i32;
    let side = (room.saturating_sub(fixed) / count_i32).clamp(SMALLEST, largest);
    let item = side + 2 * ITEM_PADDING;
    let width = 2 * PADDING + item * count_i32 + SPACING * (count_i32 - 1);
    let list = Rectangle::new(Point::new(0, 0), Size::new(width, item + 2 * PADDING));
    let items = (0..count_i32)
        .map(|index| {
            let left = PADDING + index * (item + SPACING);
            (
                Rectangle::new(Point::new(left, PADDING), Size::new(item, item)),
                Rectangle::new(
                    Point::new(left + ITEM_PADDING, PADDING + ITEM_PADDING),
                    Size::new(side, side),
                ),
            )
        })
        .collect();
    (list, items)
}

/// `rect` moved by `by`.
fn moved(rect: Rectangle<Logical>, by: Point<Logical>) -> Rectangle<Logical> {
    Rectangle::new(
        Point::new(
            rect.location.x.saturating_add(by.x),
            rect.location.y.saturating_add(by.y),
        ),
        rect.size,
    )
}

/// The popup of `applications` items -- and, where they are shown, of
/// `windows` items below -- on `output`: each list centred across, the
/// two together centred up and down.
#[must_use]
pub(super) fn layout(
    output: Rectangle<Logical>,
    applications: usize,
    windows: Option<usize>,
) -> Layout {
    let room = output.size.width.saturating_sub(2 * MARGIN);
    let (list, items) = row(applications, APPLICATION_SIZE, room);
    let below = windows.map(|count| row(count, WINDOW_SIZE, room));
    let height = list.size.height
        + below
            .as_ref()
            .map_or(0, |(list, _)| LISTS_SPACING + list.size.height);
    let top = output.location.y + (output.size.height - height) / 2;
    let across = |width: i32| output.location.x + (output.size.width - width) / 2;
    let at = Point::new(across(list.size.width), top);
    let place = |pairs: Vec<Item>, by| {
        pairs
            .into_iter()
            .map(|(item, square)| (moved(item, by), moved(square, by)))
            .collect()
    };
    let (windows_list, windows) = match below {
        Some((windows_list, windows_items)) => {
            let by = Point::new(
                across(windows_list.size.width),
                top + list.size.height + LISTS_SPACING,
            );
            (Some(moved(windows_list, by)), place(windows_items, by))
        }
        None => (None, Vec::new()),
    };
    Layout {
        list: moved(list, at),
        items: place(items, at),
        windows_list,
        windows,
    }
}

/// A small arrow pointing down, centred on `x` with its top at `top`:
/// rows of 7, 5, 3 and 1 pixels, as `.switcher-arrow` draws its triangle.
fn arrow(x: i32, top: i32, colour: Colour) -> [Placed; 4] {
    let row = |width: i32, down: i32| Placed::Fill {
        rect: Rectangle::new(Point::new(x - width / 2, top + down), Size::new(width, 1)),
        colour,
    };
    [row(7, 0), row(5, 1), row(3, 2), row(1, 3)]
}

impl Desktop {
    /// A switch starts with `switcher`'s choice at `now_us`: its popup shows
    /// [`POPUP_DELAY_US`] later. The keyboard is the compositor's while it
    /// chooses ([`Desktop::hold_keyboard`]).
    pub fn start_switcher(&mut self, switcher: Switcher<ObjectId>, now_us: i64) {
        let mut popup = Popup {
            switcher,
            reveal_us: now_us.saturating_add(POPUP_DELAY_US),
            revealed: false,
            ended: false,
            thumbnails_us: None,
            thumbnails: false,
            opacity: Transition::resting(1.0, Curve::Fade),
        };
        popup.time_thumbnails(now_us);
        self.management.switcher = Some(popup);
        self.damaged = true;
    }

    /// Changes the choice by `change` at `now_us`, while the switcher
    /// chooses: what the popup shows and the shell is told follow, the
    /// windows shown by themselves go, and another application chosen
    /// times its own. Whether the choice changed.
    pub fn change_switcher(
        &mut self,
        now_us: i64,
        change: impl FnOnce(&mut Switcher<ObjectId>),
    ) -> bool {
        let Some(popup) = self
            .management
            .switcher
            .as_mut()
            .filter(|popup| !popup.ended)
        else {
            return false;
        };
        let before = popup.switcher.clone();
        change(&mut popup.switcher);
        if popup.switcher == before {
            return false;
        }
        let other = popup.switcher.view().1 != before.view().1;
        if other {
            popup.time_thumbnails(now_us);
        } else {
            // Up, back from the windows: they go, and stay gone
            // (`forceAppFocus`).
            popup.thumbnails = false;
            popup.thumbnails_us = None;
        }
        if popup.revealed {
            self.tell_switcher();
            self.damaged = true;
        }
        true
    }

    /// Shows the popup now, where it waits to show: a key moved the choice
    /// before its delay ran out (`_showImmediately`).
    pub fn show_switcher_now(&mut self) {
        if let Some(popup) = &mut self.management.switcher
            && !popup.revealed
        {
            popup.revealed = true;
            self.tell_switcher();
            self.damaged = true;
        }
    }

    /// Ends the switch: a popup shown fades out, the shell told at once;
    /// one not shown yet never shows. Answers the window chosen, where a
    /// switch went on.
    pub fn end_switcher(&mut self) -> Option<ObjectId> {
        let fade_us = self.animated(POPUP_FADE_US);
        let popup = self
            .management
            .switcher
            .as_mut()
            .filter(|popup| !popup.ended)?;
        let chosen = popup.switcher.chosen().clone();
        if popup.revealed {
            popup.ended = true;
            popup.opacity.go(0.0, self.management.frame_us, fade_us);
            self.tell_switcher();
            self.damaged = true;
        } else {
            self.management.switcher = None;
        }
        Some(chosen)
    }

    /// The windows gone or hidden are left out of the switch, the choice
    /// kept where it can be -- on the application now in the place of one
    /// gone whole, as gnome-shell's `_itemRemovedHandler` moves it; with
    /// none left, the switch ends.
    pub(super) fn keep_switchable(&mut self) {
        let shown: Vec<ObjectId> = self
            .recent_windows()
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        let Some(popup) = self
            .management
            .switcher
            .as_ref()
            .filter(|popup| !popup.ended)
        else {
            return;
        };
        if let Some(kept) = popup.switcher.kept(|id| shown.contains(id)) {
            let _changed = self.change_switcher(self.dispatched_us, |switcher| *switcher = kept);
        } else {
            // Nothing left to choose: the popup fades out as one ended
            // does, gnome-shell's `fadeAndDestroy`, the windows gone from
            // it, and the keyboard is given back at once, not at the next
            // key.
            let _ended = self.end_switcher();
            self.hold_keyboard(false);
        }
    }

    /// The switcher's choice, while it chooses.
    #[must_use]
    pub fn switcher(&self) -> Option<SwitcherView> {
        self.management
            .switcher
            .as_ref()
            .filter(|popup| !popup.ended)
            .map(Popup::view)
    }

    /// Whether the switcher's popup shows, or still fades out.
    #[must_use]
    pub fn is_switcher_shown(&self) -> bool {
        self.management
            .switcher
            .as_ref()
            .is_some_and(|popup| popup.revealed)
    }

    /// When the desktop next has something to do of its own, in
    /// microseconds: the switcher's popup to show, or its windows.
    #[must_use]
    pub fn deadline(&self) -> Option<i64> {
        let popup = self
            .management
            .switcher
            .as_ref()
            .filter(|popup| !popup.ended)?;
        let reveal = (!popup.revealed).then_some(popup.reveal_us);
        reveal.into_iter().chain(popup.thumbnails_us).min()
    }

    /// Does what is due at `now_us`: the switcher's popup shows, and the
    /// shell is told of it; the chosen application's windows show.
    pub fn advance(&mut self, now_us: i64) {
        if self
            .management
            .switcher
            .as_ref()
            .is_some_and(|popup| popup.reveal_us <= now_us)
        {
            self.show_switcher_now();
        }
        if let Some(popup) = &mut self.management.switcher
            && popup.thumbnails_us.is_some_and(|at| at <= now_us)
        {
            popup.thumbnails_us = None;
            popup.thumbnails = true;
            self.damaged = true;
        }
    }

    /// Whether the popup fades at the frame being drawn.
    pub(super) fn switcher_fading(&self) -> bool {
        self.management
            .switcher
            .as_ref()
            .is_some_and(|popup| popup.opacity.is_moving(self.management.frame_us))
    }

    /// Starts the popup's fade at the frame of `frame_us`, and forgets a
    /// popup faded out.
    pub(super) fn start_switcher_fade(&mut self, frame_us: i64, interval_us: i64) {
        if let Some(popup) = &mut self.management.switcher {
            popup.opacity.start(frame_us, interval_us);
            if popup.ended && !popup.opacity.is_moving(frame_us) {
                self.management.switcher = None;
            }
        }
    }

    /// Records for the shell what its switcher shows.
    fn tell_switcher(&mut self) {
        let change = self.told_switcher();
        self.record(change);
    }

    /// The popup, where the compositor draws it: shown, and no switcher of
    /// the shell's shows it instead. Its lists, the chosen item's tile, the
    /// arrows, and each window's picture in its square.
    pub(super) fn place_switcher(&self, placed: &mut Vec<Placed>) {
        let Some(popup) = self
            .management
            .switcher
            .as_ref()
            .filter(|popup| popup.revealed)
        else {
            return;
        };
        let component = self
            .windows
            .iter()
            .any(|window| window.part == Some(ShellSurface::Switcher) && window.location.is_some());
        if component {
            return;
        }
        let opacity = popup.opacity.value(self.management.frame_us);
        let chosen = popup.view();
        // A window gone or hidden left the switch as it went
        // ([`Desktop::keep_switchable`]): every one here is shown.
        let applications = &chosen.applications;
        let windows = chosen
            .windows_shown
            .then(|| &applications[chosen.application]);
        let layout = layout(
            self.output_rect(),
            applications.len(),
            windows.map(Vec::len),
        );
        let faded = |colour: Colour| translucent(colour, f64::from(colour.alpha) * opacity);
        placed.push(Placed::Fill {
            rect: layout.list,
            colour: faded(LIST),
        });
        for (index, ((item, square), windows_of)) in
            layout.items.iter().zip(applications).enumerate()
        {
            let picked = index == chosen.application;
            if picked && chosen.window.is_none() {
                placed.push(Placed::Fill {
                    rect: *item,
                    colour: translucent(WHITE, SELECTED * opacity),
                });
            } else if picked {
                placed.extend(border(
                    *item,
                    OUTLINE,
                    translucent(WHITE, SELECTED * opacity),
                ));
            }
            // No application is without a window (`Switcher`).
            self.place_picture(&windows_of[0], *square, opacity, placed);
            if windows_of.len() > 1 {
                let x = item.location.x + item.size.width / 2;
                let top = item.location.y + item.size.height + (PADDING - 4) / 2;
                let alpha = if picked { 1.0 } else { ARROW };
                placed.extend(arrow(x, top, translucent(WHITE, alpha * opacity)));
            }
        }
        if let (Some(list), Some(windows)) = (layout.windows_list, windows) {
            placed.push(Placed::Fill {
                rect: list,
                colour: faded(LIST),
            });
            for (index, ((item, square), window)) in layout.windows.iter().zip(windows).enumerate()
            {
                if Some(index) == chosen.window {
                    placed.push(Placed::Fill {
                        rect: *item,
                        colour: translucent(WHITE, SELECTED * opacity),
                    });
                }
                self.place_picture(window, *square, opacity, placed);
            }
        }
    }

    /// The window of `id`'s picture, fitted into `square`, at the popup's
    /// `opacity`: the whole popup fades, as `fadeAndDestroy` fades its
    /// actor; none for a window gone while the popup fades out.
    fn place_picture(
        &self,
        id: &ObjectId,
        square: Rectangle<Logical>,
        opacity: f64,
        placed: &mut Vec<Placed>,
    ) {
        if let Some((window, at)) = self
            .index_of(id)
            .and_then(|index| Some((&self.windows[index], self.windows[index].location?)))
        {
            let root = window.toplevel.wl_surface();
            placed.push(Placed::Surface {
                root: root.clone(),
                at,
                clip: Some(square),
                into: Some(fitted(self.geometry(root).size, square)),
                opacity,
            });
        }
    }

    /// The windows of the switcher's applications as the shell is told
    /// them: each application's most recently used, and the index chosen.
    pub(super) fn switcher_entries(&self) -> (Vec<ObjectId>, usize) {
        self.management
            .switcher
            .as_ref()
            .filter(|popup| popup.revealed && !popup.ended)
            .map_or_else(
                || (Vec::new(), 0),
                |popup| {
                    let (applications, application, _) = popup.switcher.view();
                    (
                        applications
                            .iter()
                            .filter_map(|windows| windows.first().cloned())
                            .collect(),
                        application,
                    )
                },
            )
    }
}

#[cfg(test)]
mod tests {
    use atomos_wayland::geometry::{Point, Rectangle, Size};

    use super::{arrow, layout};
    use crate::desktop::Placed;

    #[test]
    fn the_applications_list_is_centred_with_its_items_at_their_largest() {
        let output = Rectangle::new(Point::new(0, 0), Size::new(1280, 800));
        let laid = layout(output, 3, None);
        // Three items of 128 + 2 x 6, two spaces of 12, padding 12 each side.
        assert_eq!(laid.list.size, Size::new(3 * 140 + 2 * 12 + 24, 164));
        assert_eq!(
            laid.list.location,
            Point::new((1280 - 468) / 2, (800 - 164) / 2)
        );
        assert_eq!(laid.items.len(), 3);
        let (item, square) = laid.items[1];
        assert_eq!(item.location, Point::new(406 + 12 + 140 + 12, 318 + 12));
        assert_eq!(square.size, Size::new(128, 128));
        assert_eq!(
            square.location,
            Point::new(item.location.x + 6, item.location.y + 6)
        );
        assert_eq!(laid.windows_list, None);
        assert_eq!(laid.windows, []);
    }

    #[test]
    fn many_items_shrink_to_the_output_s_width_and_windows_go_below() {
        let output = Rectangle::new(Point::new(0, 0), Size::new(640, 480));
        let laid = layout(output, 12, Some(2));
        assert!(laid.list.size.width <= 640 - 48, "{:?}", laid.list);
        let side = laid.items[0].1.size.width;
        assert!((16..128).contains(&side), "{side}");
        // Two windows of at most 256, shrunk to the room left.
        let list = laid.windows_list.expect("the windows' list");
        assert_eq!(laid.windows.len(), 2);
        assert!(list.size.width <= 640 - 48);
        assert_eq!(
            list.location.y,
            laid.list.location.y + laid.list.size.height + 24
        );
        // Together centred up and down.
        let bottom = list.location.y + list.size.height;
        assert!((laid.list.location.y - (480 - bottom)).abs() <= 1);
        // However many, an item is never smaller than 16.
        let crowded = layout(output, 1000, None);
        assert_eq!(crowded.items[0].1.size.width, 16);
    }

    #[test]
    fn an_arrow_is_four_rows_narrowing_to_a_point() {
        let colour = super::WHITE;
        let rows = arrow(50, 10, colour);
        let rects: Vec<_> = rows
            .iter()
            .map(|placed| match placed {
                Placed::Fill { rect, .. } => *rect,
                _ => unreachable!("fills"),
            })
            .collect();
        assert_eq!(
            rects,
            [
                Rectangle::new(Point::new(47, 10), Size::new(7, 1)),
                Rectangle::new(Point::new(48, 11), Size::new(5, 1)),
                Rectangle::new(Point::new(49, 12), Size::new(3, 1)),
                Rectangle::new(Point::new(50, 13), Size::new(1, 1)),
            ]
        );
    }
}

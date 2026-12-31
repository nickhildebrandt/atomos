// SPDX-License-Identifier: GPL-3.0-or-later

//! Popups: menus, popovers and tooltips, placed against their parent as
//! their positioner says and kept on the output, and the grab a menu holds
//! -- Mutter's `MetaWaylandPopup`, its grab, and the constraints of
//! `meta-window-wayland.c`'s placement.
//!
//! A popup is configured at its first commit, at the place its positioner
//! names, moved where that place leaves the output by the adjustments the
//! positioner allows, in the protocol's order: flipped, then slid, then
//! resized. It is stacked directly above its window, a child above its
//! parent, drawn with a bounded margin for its shadow around the geometry
//! it was configured with, and takes input only inside that geometry; a
//! popup whose parent is no longer shown is dismissed.
//!
//! A popup has the grab it asks for with the last press its client was
//! told of, or with the release of a key its client was told of since --
//! GTK names the release where the key was let go before the menu it
//! opened is shown -- while its client still has the focus of the device
//! that serial came from: the pointer's for a button, the keyboard's for a
//! key. Mutter's `meta_wayland_seat_can_popup` takes the same serials, at
//! the popup's first commit, and asks no focus. A press grants as often as
//! it is asked, until the next press -- GTK asks again with the same serial
//! where a menu bar moves from one menu to the next, and a submenu with the
//! key's release that came after its menu was granted --, a press outside
//! that dismisses a grab among them; the focus gone
//! to another client, the keyboard taken by the switcher, the session away
//! or locked, the overview opened, it grants nothing more, so that a client
//! cannot steal the focus later with an old serial. A popup of the topmost
//! grabbing popup, asking with the serial that grab was granted for, nests
//! in it, as menus open submenus. Granted, it takes the keyboard, its
//! client alone has the pointer, and a press anywhere else dismisses it and
//! every popup above it; the lock, a question of the protected dialog and
//! the overview opening dismiss it too -- the overview every popup holding
//! a grab but its own component's, so that what is typed after Super is
//! the search's alone (attack-r33-1). A grab asked for otherwise is
//! refused, said with the serials that decided it, and the popup
//! dismissed, as the protocol lets a compositor do. A popup holding the
//! grab goes with its window, shown or not yet: no grab outlives the window
//! it was asked over.

use atomos_journal::Priority;
use atomos_journal::message::compositor::COMPOSITOR_GRAB_REFUSED;
use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
use atomos_wayland::serial::Serial;
use atomos_wayland::xdg::{PopupSurface, Positioner};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_protocols::xdg_shell::server::xdg_positioner::{
    Anchor, ConstraintAdjustment, Gravity,
};
use atomos_wayland_server::ClientId;
use atomos_wayland_server::Resource;

use super::{Changed, Desktop};

/// A popup, and where its window geometry's corner is on the output once
/// it is shown.
#[derive(Debug)]
pub struct Popup {
    /// The popup.
    pub popup: PopupSurface,
    /// Its place, once shown.
    pub location: Option<Point<Logical>>,
    /// The size it was configured with, once shown: what of it shows and
    /// takes input.
    pub size: Size<Logical>,
    /// The serial its grab was granted for, while it holds the seat's grab.
    pub grab: Option<Serial>,
}

impl Desktop {
    /// The popups, oldest first: each above its parent.
    #[must_use]
    pub fn popups(&self) -> &[Popup] {
        &self.popups
    }

    /// A new popup, to be configured at its first commit.
    pub(super) fn popup_made(&mut self, popup: PopupSurface) {
        self.popups.push(Popup {
            popup,
            location: None,
            size: Size::default(),
            grab: None,
        });
    }

    /// The popup of `surface` committed: placed where it is shown,
    /// forgotten from the screen -- its grab let go -- where it no longer
    /// is, and configured where it is new or unmapped before.
    pub(super) fn popup_committed(&mut self, surface: &WlSurface) {
        let Some(index) = self.popup_index(surface) else {
            return;
        };
        let popup = self.popups[index].popup.clone();
        let configured = popup.acknowledged().unwrap_or_default().geometry;
        let location = if popup.is_mapped() {
            popup
                .parent()
                .and_then(|parent| self.corner_of(&parent))
                .map(|corner| corner.offset(configured.location))
        } else {
            None
        };
        self.popups[index].size = configured.size;
        if self.popups[index].location == location {
            // Its first commit, or the first after it was unmapped.
            if !popup.is_configure_sent() {
                self.configure_popup(&popup);
            }
            return;
        }
        if location.is_none() {
            self.popups[index].grab = None;
        }
        self.popups[index].location = location;
        self.changed = Changed::Places;
        self.pointer.stale = true;
        self.dismiss_orphans();
        self.focus_keyboard();
    }

    /// Unplaces and dismisses every popup shown whose parent is not, the
    /// children with their parents, and every popup granted the grab but
    /// not yet shown whose parent is neither shown nor holding the grab: a
    /// grab never outlives the window or the menu it was asked over.
    pub(super) fn dismiss_orphans(&mut self) {
        // Oldest first: a parent was made before its children.
        for index in 0..self.popups.len() {
            let popup = &self.popups[index];
            let orphaned = if popup.location.is_some() {
                popup
                    .popup
                    .parent()
                    .is_none_or(|parent| self.corner_of(&parent).is_none())
            } else {
                // Granted and not yet shown: orphaned where its parent is
                // neither shown nor a popup holding the grab it nests in.
                popup.grab.is_some()
                    && popup.popup.parent().is_none_or(|parent| {
                        self.corner_of(&parent).is_none()
                            && self
                                .popup_index(&parent)
                                .is_none_or(|index| self.popups[index].grab.is_none())
                    })
            };
            if orphaned {
                let popup = &mut self.popups[index];
                popup.location = None;
                popup.grab = None;
                popup.popup.send_popup_done();
                self.changed = Changed::Places;
                self.pointer.stale = true;
            }
        }
    }

    /// The surface of the window `popup` belongs to: its parent's window,
    /// where its parent is a popup.
    pub(super) fn window_under(&self, popup: &PopupSurface) -> Option<WlSurface> {
        let mut parent = popup.parent()?;
        // Each step goes to an older popup, as a parent is made before its
        // children: the walk ends.
        while let Some(index) = self.popup_index(&parent) {
            parent = self.popups[index].popup.parent()?;
        }
        Some(parent)
    }

    /// Sends `popup` its place: its positioner's, kept on the output its
    /// parent is on.
    pub(super) fn configure_popup(&self, popup: &PopupSurface) {
        let positioner = popup.positioner().unwrap_or_default();
        let parent = popup.parent();
        let corner = parent
            .as_ref()
            .and_then(|parent| self.corner_of(parent))
            .unwrap_or_default();
        // The output the parent's middle is on, or is nearest -- a window
        // larger than its output reaches past it --, in the parent's space.
        let size = parent
            .as_ref()
            .map_or_default(|parent| self.geometry(parent).size);
        let area = self.area_at((
            f64::from(corner.x) + f64::from(size.width) / 2.0,
            f64::from(corner.y) + f64::from(size.height) / 2.0,
        ));
        let bounds = Rectangle::new(
            Point::new(
                area.location.x.saturating_sub(corner.x),
                area.location.y.saturating_sub(corner.y),
            ),
            area.size,
        );
        let geometry = unconstrained(&positioner, bounds);
        popup.with_pending(|pending| pending.geometry = geometry);
        let _serial = popup.send_configure();
    }

    /// The popup asked for the grab for `serial`: granted where it names
    /// the last press its client was told of -- its own serial, or one
    /// since, up to the last key's release (`Press::named_by`) -- and its
    /// client still has the focus of the device that serial came from, or
    /// where the popup nests in the topmost grab, which `serial` granted;
    /// refused, said, and the popup dismissed, otherwise.
    pub(super) fn grant_grab(&mut self, popup: &PopupSurface, serial: Serial) {
        let client = popup.wl_surface().client().map(|client| client.id());
        // While a client holds a grab, no other client is told of a press:
        // its buttons are dismissing the grab, and its keys need a window
        // focused, which ends the grab first.
        let pressed = self.pressed.as_ref().is_some_and(|press| {
            press.named_by(serial).is_some_and(|pointer| {
                client.as_ref() == Some(&press.client) && self.has_focus(&press.client, pointer)
            })
        });
        let topmost = self.popups.iter().rposition(|held| held.grab.is_some());
        let nested = popup
            .parent()
            .and_then(|parent| self.popup_index(&parent))
            .is_some_and(|parent| {
                Some(parent) == topmost && self.popups[parent].grab == Some(serial)
            });
        match self.popup_index(popup.wl_surface()) {
            Some(index) if pressed || nested => {
                self.popups[index].grab = Some(serial);
            }
            _ => {
                self.grab_refused(client.as_ref(), serial);
                popup.send_popup_done();
            }
        }
    }

    /// A popup's grab asked for by `client` with `serial` was refused:
    /// said, with what a person debugging a toolkit needs to tell why --
    /// the last press that grants a grab, the release of a key since, whose
    /// they were, and whether that client still has the focus of the device
    /// the serial came from, or where it names neither, of the device
    /// pressed.
    fn grab_refused(&mut self, client: Option<&ClientId>, serial: Serial) {
        let line = match &self.pressed {
            None => format!(
                "a popup's grab was refused: it named the serial {}, and no press grants one",
                u32::from(serial)
            ),
            Some(press) => {
                let pointer = press.named_by(serial).unwrap_or(press.button);
                format!(
                    "a popup's grab was refused: it named the serial {}; the last press was {}, \
                     a key's release since {}, of {} client, which {} the {} focus",
                    u32::from(serial),
                    u32::from(press.serial),
                    press.released.map_or_else(
                        || "none".to_owned(),
                        |released| u32::from(released).to_string()
                    ),
                    if client == Some(&press.client) {
                        "its"
                    } else {
                        "another"
                    },
                    if self.has_focus(&press.client, pointer) {
                        "has"
                    } else {
                        "no longer has"
                    },
                    if pointer { "pointer's" } else { "keyboard's" }
                )
            }
        };
        self.said
            .push((Priority::Info, &COMPOSITOR_GRAB_REFUSED, line));
    }

    /// Dismisses the popups over the window `root` -- shown, or granted the
    /// grab and not yet shown --, the topmost first: the overview's
    /// component's menus as the overview is left, which hides the
    /// component's window but keeps it shown (`ready`), so that no menu
    /// nobody sees keeps the keyboard.
    pub(super) fn dismiss_popups_over(&mut self, root: &WlSurface) {
        let over: Vec<usize> = (0..self.popups.len())
            .rev()
            .filter(|index| {
                let popup = &self.popups[*index];
                (popup.location.is_some() || popup.grab.is_some())
                    && self.window_under(&popup.popup).as_ref() == Some(root)
            })
            .collect();
        self.unplace_and_dismiss(&over);
    }

    /// The overview opens: every popup holding a grab -- shown, or granted
    /// and not yet shown -- over a window other than the overview's
    /// component's is dismissed, the topmost first, and the last press
    /// spent, so that no client keeps the keyboard from the overview's
    /// search by a menu, nor takes a grab again with a serial of before
    /// (attack-r33-1), as at the lock and the protected dialog. A popup
    /// holding none, a tooltip, stays. The keyboard is not moved here: the
    /// opening gives it once, as it ends (`overview`).
    pub(super) fn dismiss_grabs_at_opening(&mut self) {
        let component = self.overview_surface();
        let grabbing: Vec<usize> = (0..self.popups.len())
            .rev()
            .filter(|index| {
                let popup = &self.popups[*index];
                popup.grab.is_some() && self.window_under(&popup.popup) != component
            })
            .collect();
        self.pressed = None;
        self.unplace_and_dismiss(&grabbing);
        // A popup above one dismissed goes with it, a tooltip of a menu
        // among them.
        self.dismiss_orphans();
    }

    /// Unplaces the popups at `indices` and tells each it is dismissed, in
    /// the order given.
    fn unplace_and_dismiss(&mut self, indices: &[usize]) {
        for index in indices {
            let popup = &mut self.popups[*index];
            popup.location = None;
            popup.grab = None;
            popup.popup.send_popup_done();
            self.changed = Changed::Places;
            self.pointer.stale = true;
        }
    }

    /// Dismisses every popup holding a grab, the topmost first.
    pub fn dismiss_popups(&mut self) {
        for popup in self
            .popups
            .iter_mut()
            .rev()
            .filter(|popup| popup.grab.is_some())
        {
            popup.grab = None;
            popup.popup.send_popup_done();
        }
        self.focus_keyboard();
        self.pointer.stale = true;
    }

    /// The client whose popup holds the grab, where one does: from the
    /// grab's grant, as Mutter's begins, before the popup is shown.
    pub(super) fn grab_client(&self) -> Option<ClientId> {
        self.popups
            .iter()
            .find(|popup| popup.grab.is_some())
            .and_then(|popup| popup.popup.wl_surface().client())
            .map(|client| client.id())
    }

    /// The popup `popup` went.
    pub(super) fn popup_gone(&mut self, popup: &PopupSurface) {
        self.popups.retain(|held| held.popup != *popup);
        self.changed = Changed::Places;
        self.pointer.stale = true;
        self.dismiss_orphans();
        self.focus_keyboard();
    }

    /// Where the window geometry's corner of the window or popup of
    /// `surface` is on the output, once it is shown.
    fn corner_of(&self, surface: &WlSurface) -> Option<Point<Logical>> {
        match self.index_of(&surface.id()) {
            Some(index) => self.windows[index].location,
            None => self
                .popup_index(surface)
                .and_then(|index| self.popups[index].location),
        }
    }

    fn popup_index(&self, surface: &WlSurface) -> Option<usize> {
        self.popups
            .iter()
            .position(|popup| popup.popup.wl_surface() == surface)
    }
}

/// Where a popup of `positioner` goes, relative to its parent's window
/// geometry, kept within `bounds` -- the output, in the same space -- as far
/// as its adjustments allow, in the protocol's order on each axis: flipped
/// where the flip fits, slid into the bounds, and cut to them.
#[must_use]
fn unconstrained(positioner: &Positioner, bounds: Rectangle<Logical>) -> Rectangle<Logical> {
    let allowed = positioner.constraint_adjustment;
    let mut placed = positioner.geometry();
    let (left, right) = (
        bounds.location.x,
        bounds.location.x.saturating_add(bounds.size.width),
    );
    let (top, bottom) = (
        bounds.location.y,
        bounds.location.y.saturating_add(bounds.size.height),
    );
    let fits = |start: i32, length: i32, low: i32, high: i32| {
        start >= low && start.saturating_add(length) <= high
    };
    if !fits(placed.location.x, placed.size.width, left, right)
        && allowed.contains(ConstraintAdjustment::FLIP_X)
    {
        let flipped = Positioner {
            anchor: flip_anchor(positioner.anchor, true),
            gravity: flip_gravity(positioner.gravity, true),
            offset: Point::new(positioner.offset.x.saturating_neg(), positioner.offset.y),
            ..*positioner
        }
        .geometry();
        if fits(flipped.location.x, flipped.size.width, left, right) {
            placed.location.x = flipped.location.x;
        }
    }
    if !fits(placed.location.y, placed.size.height, top, bottom)
        && allowed.contains(ConstraintAdjustment::FLIP_Y)
    {
        let flipped = Positioner {
            anchor: flip_anchor(positioner.anchor, false),
            gravity: flip_gravity(positioner.gravity, false),
            offset: Point::new(positioner.offset.x, positioner.offset.y.saturating_neg()),
            ..*positioner
        }
        .geometry();
        if fits(flipped.location.y, flipped.size.height, top, bottom) {
            placed.location.y = flipped.location.y;
        }
    }
    if allowed.contains(ConstraintAdjustment::SLIDE_X) {
        placed.location.x = slid(placed.location.x, placed.size.width, left, right);
    }
    if allowed.contains(ConstraintAdjustment::SLIDE_Y) {
        placed.location.y = slid(placed.location.y, placed.size.height, top, bottom);
    }
    if allowed.contains(ConstraintAdjustment::RESIZE_X) {
        (placed.location.x, placed.size.width) =
            cut(placed.location.x, placed.size.width, left, right);
    }
    if allowed.contains(ConstraintAdjustment::RESIZE_Y) {
        (placed.location.y, placed.size.height) =
            cut(placed.location.y, placed.size.height, top, bottom);
    }
    placed
}

/// `start` of a span of `length` moved into `low`..`high`; to `low` where
/// it is longer than the bounds.
fn slid(start: i32, length: i32, low: i32, high: i32) -> i32 {
    start.min(high.saturating_sub(length)).max(low)
}

/// A span cut to `low`..`high`, where something of it is left; as it was
/// where nothing would be.
fn cut(start: i32, length: i32, low: i32, high: i32) -> (i32, i32) {
    let from = start.max(low);
    let to = start.saturating_add(length).min(high);
    if to > from {
        (from, to - from)
    } else {
        (start, length)
    }
}

/// `anchor` mirrored across the vertical axis (`horizontal`), or the
/// horizontal one.
fn flip_anchor(anchor: Anchor, horizontal: bool) -> Anchor {
    let pairs = if horizontal {
        [
            (Anchor::Left, Anchor::Right),
            (Anchor::TopLeft, Anchor::TopRight),
            (Anchor::BottomLeft, Anchor::BottomRight),
        ]
    } else {
        [
            (Anchor::Top, Anchor::Bottom),
            (Anchor::TopLeft, Anchor::BottomLeft),
            (Anchor::TopRight, Anchor::BottomRight),
        ]
    };
    mirrored(anchor, &pairs)
}

/// `gravity` mirrored as [`flip_anchor`] mirrors an anchor.
fn flip_gravity(gravity: Gravity, horizontal: bool) -> Gravity {
    let pairs = if horizontal {
        [
            (Gravity::Left, Gravity::Right),
            (Gravity::TopLeft, Gravity::TopRight),
            (Gravity::BottomLeft, Gravity::BottomRight),
        ]
    } else {
        [
            (Gravity::Top, Gravity::Bottom),
            (Gravity::TopLeft, Gravity::BottomLeft),
            (Gravity::TopRight, Gravity::BottomRight),
        ]
    };
    mirrored(gravity, &pairs)
}

/// `value`'s other half among `pairs`, or itself where it is in none.
fn mirrored<T: Copy + PartialEq>(value: T, pairs: &[(T, T)]) -> T {
    pairs
        .iter()
        .find_map(|&(one, other)| {
            if value == one {
                Some(other)
            } else {
                (value == other).then_some(one)
            }
        })
        .unwrap_or(value)
}

#[cfg(test)]
mod tests {
    use atomos_wayland::geometry::{Point, Rectangle, Size};
    use atomos_wayland::xdg::Positioner;
    use atomos_wayland_protocols::xdg_shell::server::xdg_positioner::{
        Anchor, ConstraintAdjustment, Gravity,
    };

    use super::{cut, flip_anchor, flip_gravity, slid, unconstrained};

    /// A menu of 100x200 hanging below a button at `x`, `y` of 20x10.
    fn menu(x: i32, y: i32, allowed: ConstraintAdjustment) -> Positioner {
        Positioner {
            size: Size::new(100, 200),
            anchor_rectangle: Some(Rectangle::new(Point::new(x, y), Size::new(20, 10))),
            anchor: Anchor::BottomLeft,
            gravity: Gravity::BottomRight,
            constraint_adjustment: allowed,
            ..Positioner::default()
        }
    }

    fn screen() -> Rectangle<atomos_wayland::geometry::Logical> {
        Rectangle::new(Point::new(0, 0), Size::new(400, 300))
    }

    #[test]
    fn a_popup_that_fits_stays_where_its_positioner_puts_it() {
        let placed = unconstrained(&menu(10, 10, ConstraintAdjustment::all()), screen());
        assert_eq!(
            placed,
            Rectangle::new(Point::new(10, 20), Size::new(100, 200))
        );
    }

    #[test]
    fn a_popup_past_the_bottom_flips_above_its_anchor() {
        let placed = unconstrained(&menu(10, 250, ConstraintAdjustment::FLIP_Y), screen());
        assert_eq!(placed.location, Point::new(10, 50));
    }

    #[test]
    fn a_popup_past_the_right_edge_flips_or_slides_back() {
        let flipped = unconstrained(&menu(350, 10, ConstraintAdjustment::FLIP_X), screen());
        assert_eq!(flipped.location.x, 270);
        let slid = unconstrained(&menu(350, 10, ConstraintAdjustment::SLIDE_X), screen());
        assert_eq!(slid.location.x, 300);
        let left_alone = unconstrained(&menu(350, 10, ConstraintAdjustment::empty()), screen());
        assert_eq!(left_alone.location.x, 350);
    }

    #[test]
    fn a_flip_that_does_not_fit_either_is_not_taken_and_the_slide_comes_after() {
        // Too tall for either side of an anchor in the middle.
        let tall = Positioner {
            size: Size::new(100, 290),
            ..menu(
                10,
                150,
                ConstraintAdjustment::FLIP_Y | ConstraintAdjustment::SLIDE_Y,
            )
        };
        let placed = unconstrained(&tall, screen());
        assert_eq!(placed.location.y, 10);
        let no_slide = Positioner {
            constraint_adjustment: ConstraintAdjustment::FLIP_Y,
            ..tall
        };
        assert_eq!(unconstrained(&no_slide, screen()).location.y, 160);
        // The same horizontally.
        let wide = Positioner {
            size: Size::new(390, 10),
            ..menu(200, 10, ConstraintAdjustment::FLIP_X)
        };
        assert_eq!(unconstrained(&wide, screen()).location.x, 200);
    }

    #[test]
    fn a_popup_larger_than_the_screen_is_cut_where_it_may_be_resized() {
        let huge = Positioner {
            size: Size::new(500, 400),
            ..menu(
                -50,
                -50,
                ConstraintAdjustment::RESIZE_X | ConstraintAdjustment::RESIZE_Y,
            )
        };
        let placed = unconstrained(&huge, screen());
        assert_eq!(
            placed,
            Rectangle::new(Point::new(0, 0), Size::new(400, 300))
        );
        // Wholly outside: nothing is left to cut to, so it stays.
        assert_eq!(cut(500, 10, 0, 400), (500, 10));
        assert_eq!(slid(-10, 500, 0, 400), 0);
    }

    #[test]
    fn every_anchor_and_gravity_flips_back_to_itself() {
        let anchors = [
            Anchor::None,
            Anchor::Top,
            Anchor::Bottom,
            Anchor::Left,
            Anchor::Right,
            Anchor::TopLeft,
            Anchor::BottomLeft,
            Anchor::TopRight,
            Anchor::BottomRight,
        ];
        for anchor in anchors {
            for horizontal in [true, false] {
                assert_eq!(
                    flip_anchor(flip_anchor(anchor, horizontal), horizontal),
                    anchor
                );
            }
        }
        let gravities = [
            Gravity::None,
            Gravity::Top,
            Gravity::Bottom,
            Gravity::Left,
            Gravity::Right,
            Gravity::TopLeft,
            Gravity::BottomLeft,
            Gravity::TopRight,
            Gravity::BottomRight,
        ];
        for gravity in gravities {
            for horizontal in [true, false] {
                assert_eq!(
                    flip_gravity(flip_gravity(gravity, horizontal), horizontal),
                    gravity
                );
            }
        }
        assert_eq!(flip_anchor(Anchor::Left, true), Anchor::Right);
        assert_eq!(flip_gravity(Gravity::Top, false), Gravity::Bottom);
    }

    mod properties {
        //! A popup that may slide on both axes and is no larger than the
        //! screen ends inside it, whatever its positioner says.

        use atomos_wayland::geometry::{Point, Rectangle, Size};
        use atomos_wayland::xdg::Positioner;
        use atomos_wayland_protocols::xdg_shell::server::xdg_positioner::{
            Anchor, ConstraintAdjustment, Gravity,
        };
        use proptest::prelude::*;

        use super::super::unconstrained;

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]
            #[test]
            fn a_sliding_popup_that_fits_ends_on_the_screen(
                x in -2000i32..2000,
                y in -2000i32..2000,
                width in 1i32..400,
                height in 1i32..300,
                offset_x in -500i32..500,
                offset_y in -500i32..500,
                flips in any::<bool>(),
            ) {
                let mut allowed = ConstraintAdjustment::SLIDE_X | ConstraintAdjustment::SLIDE_Y;
                if flips {
                    allowed |= ConstraintAdjustment::FLIP_X | ConstraintAdjustment::FLIP_Y;
                }
                let positioner = Positioner {
                    size: Size::new(width, height),
                    anchor_rectangle: Some(Rectangle::new(Point::new(x, y), Size::new(10, 10))),
                    anchor: Anchor::BottomRight,
                    gravity: Gravity::BottomRight,
                    constraint_adjustment: allowed,
                    offset: Point::new(offset_x, offset_y),
                    ..Positioner::default()
                };
                let screen = Rectangle::new(Point::new(-30, -40), Size::new(400, 300));
                let placed = unconstrained(&positioner, screen);
                prop_assert!(placed.location.x >= -30 && placed.location.x + width <= 370);
                prop_assert!(placed.location.y >= -40 && placed.location.y + height <= 260);
                prop_assert_eq!(placed.size, Size::new(width, height));
            }
        }
    }
}

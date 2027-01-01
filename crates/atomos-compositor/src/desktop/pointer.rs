// SPDX-License-Identifier: GPL-3.0-or-later

//! The pointer: where it is, the surface under it, its buttons and its
//! scrolling, the image it shows, and a window moved with it -- the part of
//! Mutter's `MetaWaylandPointer`, its implicit grab and its window drag
//! this desktop needs.
//!
//! The surface under the pointer is the topmost one shown whose input
//! region holds the point. While a button is held, the surface it was
//! pressed on keeps the focus wherever the pointer goes, but for another
//! surface of the same window, as Mutter's implicit grab does. A press on a
//! window focuses and raises it, and reaches its client too (Mutter's
//! `raise-on-click`). While a popup holds a grab, only its client's
//! surfaces have the pointer, and a press outside them dismisses the
//! popups and reaches no one. A window moves with the pointer while its
//! client asks for it (`xdg_toplevel.move`) for a button still held, or
//! while Super is held with the left button (Mutter's
//! `mouse-button-modifier`). Dragged to the left or right edge of the work
//! area it is tiled to that half when let go, and to the top it is
//! maximised, the place it would take shown beneath it meanwhile (Mutter's
//! `edge-tiling`, which gnome-shell turns on); a maximised or tiled window
//! dragged further than the shake threshold floats again under the pointer
//! (`meta-window-drag.c`). A window is resized from the edges its client
//! asks for (`xdg_toplevel.resize`), the opposite edges standing still.
//! While the overview shows, a press that reaches no shell surface is the
//! overview's; asked for and its passage not yet moved, the windows beneath
//! it take no pointer, and such a press reaches no one. A touchpad's gesture
//! goes to the surface with the pointer's focus, and ends for it,
//! cancelled, when the focus leaves it. While a drag goes on (`transfer`),
//! the pointer is the drag's: it goes to the surface under the pointer, the
//! buttons reach no client, and the last let go drops it; the session
//! locked or away cancels it.

use atomos_display_scale::Scale;
use atomos_graphics::{Format, Renderer, Texture};
use atomos_journal::Said;
use atomos_wayland::compositor::{Role, role, root_of, surface_tree, with_state};
use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
use atomos_wayland::seat::{AxisFrame, CursorImage, Gesture, GestureUpdate, Hold, RelativeMotion};
use atomos_wayland::serial::Serial;
use atomos_wayland_protocols::wayland::server::wl_pointer::AxisSource;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_protocols::xdg_shell::server::xdg_toplevel;
use atomos_wayland_server::Resource;
use atomos_wayland_server::{ClientId, ObjectId};

use super::dock::DockPress;
use super::outputs::centred;
use super::prompt::takes_pointer;
use super::ready::Typed;
use super::responsiveness::Awaited;
use super::window::{Mode, Side, Snap};
use super::{Changed, Desktop, Placed, Press};
use crate::cursor;

/// The kernel's number of the left button (`BTN_LEFT`).
pub(super) const BUTTON_LEFT: u32 = 0x110;

/// How far a maximised or tiled window is dragged before it floats again,
/// and how near an edge of the work area a dragged window is tiled to it:
/// GNOME's drag threshold, 8 pixels, six times
/// (`DRAG_THRESHOLD_TO_SHAKE_THRESHOLD_FACTOR`).
pub(super) const SHAKE_THRESHOLD: f64 = 48.0;

/// What the pointer shows.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Shown {
    /// The theme's cursor.
    Theme,
    /// Nothing: a client hid it.
    Hidden,
    /// A surface a client set, its hotspot at this point of it.
    Surface {
        surface: WlSurface,
        hotspot: Point<Logical>,
    },
}

/// A window following the pointer: where the pointer and the window were
/// when it started.
#[derive(Debug, Clone, PartialEq)]
struct Moving {
    window: ObjectId,
    pointer: (f64, f64),
    location: Point<Logical>,
}

impl Resizing {
    /// Where the window goes at `size`: the edges opposite those dragged
    /// where they were when the resize started.
    fn anchored(&self, size: Size<Logical>) -> Point<Logical> {
        let start = self.start;
        let x = if self.edges.across == Some(Side::Left) {
            start
                .location
                .x
                .saturating_add(start.size.width)
                .saturating_sub(size.width)
        } else {
            start.location.x
        };
        let y = if self.edges.down == Some(End::Top) {
            start
                .location
                .y
                .saturating_add(start.size.height)
                .saturating_sub(size.height)
        } else {
            start.location.y
        };
        Point::new(x, y)
    }
}

/// The edges a resize moves: on each axis one, or neither.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Edges {
    /// The left or the right edge.
    across: Option<Side>,
    /// The top or the bottom edge.
    down: Option<End>,
}

/// The top or the bottom edge of a window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    /// Its top edge.
    Top,
    /// Its bottom edge.
    Bottom,
}

/// The edges `edge` names; none for `none`.
fn edges_of(edge: xdg_toplevel::ResizeEdge) -> Option<Edges> {
    use xdg_toplevel::ResizeEdge;
    let (across, down) = match edge {
        ResizeEdge::Top => (None, Some(End::Top)),
        ResizeEdge::Bottom => (None, Some(End::Bottom)),
        ResizeEdge::Left => (Some(Side::Left), None),
        ResizeEdge::TopLeft => (Some(Side::Left), Some(End::Top)),
        ResizeEdge::BottomLeft => (Some(Side::Left), Some(End::Bottom)),
        ResizeEdge::Right => (Some(Side::Right), None),
        ResizeEdge::TopRight => (Some(Side::Right), Some(End::Top)),
        ResizeEdge::BottomRight => (Some(Side::Right), Some(End::Bottom)),
        ResizeEdge::None => return None,
    };
    Some(Edges { across, down })
}

/// A window resized by the pointer: from which edges, where the pointer
/// was when it started, the window's rectangle then, and the size last
/// asked of its client.
#[derive(Debug, Clone, PartialEq)]
struct Resizing {
    window: ObjectId,
    edges: Edges,
    pointer: (f64, f64),
    start: Rectangle<Logical>,
    asked: Size<Logical>,
}

/// Where the pointer's image shows: on the cursor planes of the heads
/// whose views have their corners at `on_planes`, drawn into every other's
/// frames; whether it moved, or its image changed, since the session last
/// put it there; and whether its image changed since a screen last read
/// it. A new desktop's pointer is to be put, its image read, into the
/// frames until a screen takes it on its planes.
#[derive(Debug)]
pub(super) struct Placing {
    pub(super) on_planes: Vec<Point<Logical>>,
    pub(super) changed: bool,
    pub(super) image_changed: bool,
}

impl Default for Placing {
    fn default() -> Self {
        Self {
            on_planes: Vec::new(),
            changed: true,
            image_changed: true,
        }
    }
}

/// The pointer's state.
#[derive(Debug)]
pub(super) struct Pointer {
    x: f64,
    y: f64,
    /// The buttons held, in the order they were pressed.
    pub(super) buttons: Vec<u32>,
    /// The buttons whose press reached no client, nor will their release.
    pub(super) swallowed: Vec<u32>,
    /// The surface a button was first pressed on, while one is held.
    pub(super) implicit: Option<WlSurface>,
    /// The surface with the focus, and where on it the pointer is.
    pub(super) focus: Option<(WlSurface, f64, f64)>,
    /// How far a drag's icon was moved from the pointer's point by its
    /// client, since the drag began.
    pub(super) drag_icon_offset: Point<Logical>,
    moving: Option<Moving>,
    resizing: Option<Resizing>,
    shown: Shown,
    /// The theme's cursor at every size it has, where it was had and its
    /// images could be uploaded.
    theme: Option<cursor::Theme>,
    /// Its images on the GPU, each size's, once uploaded.
    textures: Vec<Texture>,
    /// Whether a pointer was used yet: until one moves, the image is not
    /// shown, as Mutter shows none on a seat with no pointer device.
    used: bool,
    /// Whether what is under the pointer may have changed without it
    /// moving: a window mapped, moved, raised or gone.
    pub(super) stale: bool,
}

impl Pointer {
    /// A pointer at `x`, `y`, showing `theme`'s cursor where it has one.
    pub(super) const fn new(x: f64, y: f64, theme: Option<cursor::Theme>) -> Self {
        Self {
            x,
            y,
            buttons: Vec::new(),
            swallowed: Vec::new(),
            implicit: None,
            focus: None,
            drag_icon_offset: Point::new(0, 0),
            moving: None,
            resizing: None,
            shown: Shown::Theme,
            theme,
            textures: Vec::new(),
            used: false,
            stale: true,
        }
    }

    /// Whether the window whose surface is `window` is being moved or
    /// resized by the pointer now.
    pub(super) fn is_placing(&self, window: &ObjectId) -> bool {
        self.moving
            .as_ref()
            .is_some_and(|moving| moving.window == *window)
            || self
                .resizing
                .as_ref()
                .is_some_and(|resizing| resizing.window == *window)
    }

    /// The surface the pointer shows, where a client set one.
    pub(super) fn cursor_surface(&self) -> Option<WlSurface> {
        match &self.shown {
            Shown::Surface { surface, .. } => Some(surface.clone()),
            _ => None,
        }
    }

    /// Uploads the theme's images, once, for the first frame; where the
    /// renderer refuses one, a line to say goes to `said`, and the pointer
    /// shows only what clients set from then on.
    pub(super) fn upload_image(&mut self, renderer: &mut Renderer, said: &mut Vec<Said>) {
        if !self.textures.is_empty() {
            return;
        }
        let Some(theme) = &self.theme else {
            return;
        };
        let uploaded: Result<Vec<Texture>, _> = theme
            .images()
            .iter()
            .map(|image| {
                let size = atomos_graphics::Size {
                    width: image.width,
                    height: image.height,
                };
                let stride = usize::try_from(image.width)
                    .unwrap_or(usize::MAX)
                    .saturating_mul(4);
                renderer.upload(Format::Argb8888, size, stride, &image.pixels)
            })
            .collect();
        match uploaded {
            Ok(textures) => self.textures = textures,
            Err(error) => {
                self.theme = None;
                said.push(crate::journal::image_not_drawn(format!(
                    "the pointer's image could not be uploaded: {}",
                    atomos_error::said(&error)
                )));
            }
        }
    }

    /// What the pointer shows on an output of `scale`, where it shows
    /// anything: `drawn` giving a client's surface's texture and logical
    /// size, the theme's alone where it is the compositor's `own`; none
    /// until a pointer was used.
    pub(super) fn drawn<'a>(
        &'a self,
        own: bool,
        drawn: impl Fn(&WlSurface) -> Option<(&'a Texture, Size<Logical>)>,
        scale: Scale,
    ) -> Option<Cursor<'a>> {
        if !self.used {
            return None;
        }
        self.shows(own, drawn, scale)
    }

    /// What the pointer shows on an output of `scale`, or will once a
    /// pointer is used -- what a cursor plane draws ahead of the first
    /// move --, `drawn` giving a client's surface's texture and logical
    /// size; the theme's whatever a client set where the pointer is the
    /// compositor's `own` (`Desktop::guards_pointer`); none where it is
    /// hidden or has no texture yet.
    pub(super) fn shows<'a>(
        &'a self,
        own: bool,
        drawn: impl Fn(&WlSurface) -> Option<(&'a Texture, Size<Logical>)>,
        scale: Scale,
    ) -> Option<Cursor<'a>> {
        let shown = if own { &Shown::Theme } else { &self.shown };
        match shown {
            Shown::Hidden => None,
            Shown::Theme => {
                let theme = self.theme.as_ref()?;
                let index = theme.nearest(scale);
                let texture = self.textures.get(index)?;
                let image = theme.images().get(index)?;
                Some(Cursor::Theme {
                    texture,
                    at: (self.x, self.y),
                    hotspot: image.hotspot,
                    nominal: image.nominal,
                })
            }
            Shown::Surface { surface, hotspot } => {
                let (texture, size) = drawn(surface)?;
                Some(Cursor::Surface {
                    texture,
                    corner: (self.x - f64::from(hotspot.x), self.y - f64::from(hotspot.y)),
                    size,
                })
            }
        }
    }
}

/// What the pointer shows on an output.
#[derive(Debug, Clone, Copy)]
pub enum Cursor<'a> {
    /// The theme's image nearest the output's scale, drawn at the size
    /// the scale asks.
    Theme {
        /// Its pixels.
        texture: &'a Texture,
        /// Where the pointer is in the logical space.
        at: (f64, f64),
        /// Where the pointer's point is in the image, in its pixels.
        hotspot: (u32, u32),
        /// The size the image is drawn for, in its pixels: the theme's
        /// nominal size, which the painter brings to the output's own
        /// ([`crate::cursor::size_at`]).
        nominal: u32,
    },
    /// A surface its client set, drawn at the output's scale.
    Surface {
        /// Its pixels.
        texture: &'a Texture,
        /// Where its top left corner is in the logical space: the pointer
        /// less the hotspot.
        corner: (f64, f64),
        /// Its size in logical pixels.
        size: Size<Logical>,
    },
}

/// A coordinate's whole pixel, towards minus infinity.
pub(super) fn whole(coordinate: f64) -> i32 {
    // Held to the outputs by the callers, so well within `i32`.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a coordinate on the output, floored, is a whole pixel within i32"
    )]
    let pixel = coordinate.floor() as i32;
    pixel
}

impl Desktop {
    /// Where the pointer is in the logical space the outputs span.
    #[must_use]
    pub const fn pointer_position(&self) -> (f64, f64) {
        (self.pointer.x, self.pointer.y)
    }

    /// The pointer held to the outputs as they are now: moved, where it is
    /// on none, to the nearest pixel of the nearest, and picked anew.
    pub(super) fn hold_pointer(&mut self) {
        let (x, y) = self.held_to_outputs((self.pointer.x, self.pointer.y));
        (self.pointer.x, self.pointer.y) = (x, y);
        self.pointer.stale = true;
    }

    /// The pointer moved by a device's `motion` at `time`, in
    /// milliseconds: as far as [`Desktop::place_pointer`] lets it, and the
    /// motion, as the device made it, told to the client under the pointer
    /// in the frame of the pointer's motion (`zwp_relative_pointer_v1`) --
    /// in one of its own where a lock keeps the pointer still.
    pub fn move_pointer(&mut self, time: u32, motion: RelativeMotion) {
        self.seat.relative_motion(motion);
        self.place_pointer(time, self.pointer.x + motion.dx, self.pointer.y + motion.dy);
        self.seat.relative_motion_end();
    }

    /// The pointer placed at `x`, `y` of the logical space at `time`, held
    /// to the outputs, and to what holds it: while a lock of the surface
    /// under it holds, it stays; while a confinement does, it goes as far
    /// towards `x`, `y` held to the outputs as the confinement's region
    /// lets it (`atomos_wayland::seat::Hold`).
    ///
    /// The confined walk takes a step for each pixel it crosses
    /// (`atomos_wayland::seat::SeatState::confined_motion`), and nothing
    /// before this bounds a motion: a device's delta is any `f64`, merged
    /// motions add up, and a client's surface and region may be far larger
    /// than every output. So the walk's end is held to the outputs before
    /// it starts -- the pointer can reach nothing past them -- and a walk
    /// crosses at most the outputs' width and height, whatever the delta.
    pub fn place_pointer(&mut self, time: u32, x: f64, y: f64) {
        let (x, y) = match self.seat.pointer_hold() {
            Hold::Free => (x, y),
            Hold::Locked => {
                self.use_pointer();
                return;
            }
            Hold::Confined => {
                let (x, y) = self.held_to_outputs((x, y));
                let (dx, dy) = self
                    .seat
                    .confined_motion(x - self.pointer.x, y - self.pointer.y);
                (self.pointer.x + dx, self.pointer.y + dy)
            }
        };
        if self.cursor_to(x, y) {
            self.pointer_follows(time);
        }
    }

    /// The pointer's cursor put at `x`, `y` of the logical space, held to
    /// the outputs: whether it moved. Who hears it is
    /// [`Self::pointer_follows`]'s.
    pub(super) fn cursor_to(&mut self, x: f64, y: f64) -> bool {
        let (x, y) = self.held_to_outputs((x, y));
        self.use_pointer();
        if (x, y) == (self.pointer.x, self.pointer.y) {
            return false;
        }
        (self.pointer.x, self.pointer.y) = (x, y);
        // Moved, the pointer highlights in the overview again what it is on.
        self.management.overview.release_highlight();
        if self.pointer.shown != Shown::Hidden {
            self.cursor_moved();
        }
        // A drag's icon follows the pointer in the frames, on a plane or
        // not: it is a surface placed in the scene.
        if self.seat.is_dragging() {
            self.changed = Changed::Places;
        }
        true
    }

    /// What the pointer moved does at `time`: the window a grab holds
    /// moved or resized, or else the surface under it picked anew.
    pub(super) fn pointer_follows(&mut self, time: u32) {
        let (x, y) = (self.pointer.x, self.pointer.y);
        // A grab ends with its window: one held names a window shown.
        if let Some(moving) = self.pointer.moving.clone()
            && let Some(index) = self.index_of(&moving.window)
        {
            self.drag(index, moving, x, y);
            return;
        }
        if let Some(resizing) = self.pointer.resizing.clone()
            && let Some(index) = self.index_of(&resizing.window)
        {
            self.resize_to(index, &resizing, x, y);
            return;
        }
        // A window gripped in the overview follows once dragged.
        self.move_grip(x, y);
        self.repick(time);
    }

    /// Whether a window follows the pointer: a move its client asked for
    /// with a held press's serial, granted, until the last button is let
    /// go.
    #[must_use]
    pub fn is_window_moving(&self) -> bool {
        self.pointer.moving.is_some()
    }

    /// The pointer put where the client of `surface`, whose lock let go
    /// of it, said its cursor is: `at` of the surface, held to the
    /// outputs; picked anew once the clients' requests are read. Where the
    /// surface is no longer shown, the pointer stays where it is.
    pub(super) fn pointer_to_hint(&mut self, surface: &WlSurface, at: (f64, f64)) {
        let hinted = self.origin_of(surface).map(|origin| {
            self.held_to_outputs((f64::from(origin.x) + at.0, f64::from(origin.y) + at.1))
        });
        (self.pointer.x, self.pointer.y) = hinted.unwrap_or((self.pointer.x, self.pointer.y));
        self.pointer.stale = true;
        if self.pointer.shown != Shown::Hidden {
            self.cursor_moved();
        }
    }

    /// The window being moved, by its surface.
    pub(super) fn moving_window(&self) -> Option<ObjectId> {
        self.pointer
            .moving
            .as_ref()
            .map(|moving| moving.window.clone())
    }

    /// The pointer at `x`, `y` drags the window at `index`, which it
    /// moves as `moving` says: a maximised or tiled window shaken loose
    /// floats again under the pointer, keeping the pointer at the same
    /// share of its width; the window follows; and where it would go if
    /// let go at an edge is shown.
    fn drag(&mut self, index: usize, moving: Moving, x: f64, y: f64) {
        let (dx, dy) = (x - moving.pointer.0, y - moving.pointer.1);
        let window = &self.windows[index];
        let shaken = match window.mode {
            Mode::Maximised => dy.abs() >= SHAKE_THRESHOLD,
            Mode::Tiled(_) => dx.abs().max(dy.abs()) >= SHAKE_THRESHOLD,
            Mode::Floating => false,
        };
        if window.fullscreen {
            return;
        }
        if shaken {
            let width = f64::from(
                self.geometry(window.toplevel.wl_surface())
                    .size
                    .width
                    .max(1),
            );
            let share = (moving.pointer.0 - f64::from(moving.location.x)) / width;
            let floating = window
                .floating
                .map_or(width, |floating| f64::from(floating.size.width));
            let _laid_out = self.arrange(&moving.window, Mode::Floating);
            // The floating window, under the pointer at the same share of
            // its width, its top where it was.
            let left = whole(x - floating * share);
            let location = Point::new(left, moving.location.y);
            // Laying a window out never moves it in the stack.
            self.put(index, location);
            self.pointer.moving = Some(Moving {
                window: moving.window,
                pointer: (x, y),
                location,
            });
            self.changed = Changed::Places;
            return;
        }
        if window.mode != Mode::Floating {
            // Held in its layout until it is shaken loose.
            return;
        }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a distance on the output, rounded, is a whole pixel within i32"
        )]
        let (dx, dy) = (dx.round() as i32, dy.round() as i32);
        let location = Point::new(
            moving.location.x.saturating_add(dx),
            moving.location.y.saturating_add(dy),
        );
        self.put(index, location);
        let snap = self.snap_at(index, x, y);
        if self.management.snap != snap {
            self.management.snap = snap;
        }
        self.changed = Changed::Places;
    }

    /// The window at `index` moved into the middle of the work area of
    /// `output`, where its middle is on another output: a window let go
    /// with the pointer at an edge of `output` is laid out on `output`, as
    /// Mutter tiles on the monitor under the pointer, and floats there
    /// again later.
    pub(super) fn bring_onto(&mut self, index: usize, output: Rectangle<Logical>) {
        if self.output_of(index) == output {
            return;
        }
        let size = self
            .geometry(self.windows[index].toplevel.wl_surface())
            .size;
        self.put(index, centred(self.work_area_in(output), size));
    }

    /// The window at `index` put at `location`: a window shaken loose
    /// takes the place it is dragged to, not the one it was given, once its
    /// client answers.
    fn put(&mut self, index: usize, location: Point<Logical>) {
        let window = &mut self.windows[index];
        window.location = Some(location);
        if let Some((_, at)) = &mut window.pending {
            *at = location;
        }
        self.follow_parents();
    }

    /// Where the window at `index` would go if let go with the pointer at
    /// `x`, `y`: tiled to a side within the shake threshold of the left or
    /// right edge of the work area of the output the pointer is on,
    /// maximised above its top (`update_move_maybe_tile`) -- the output it
    /// is laid out on once let go ([`Desktop::bring_onto`]).
    fn snap_at(&self, index: usize, x: f64, y: f64) -> Option<Snap> {
        let output = self.area_at((x, y));
        let work = self.work_area_in(output);
        let left = f64::from(work.location.x);
        let right = f64::from(work.location.x.saturating_add(work.size.width));
        if self.can_tile(index) && x < left + SHAKE_THRESHOLD {
            Some(Snap::Tile(Side::Left))
        } else if self.can_tile(index) && x >= right - SHAKE_THRESHOLD {
            Some(Snap::Tile(Side::Right))
        } else if self.can_maximise(index)
            && y >= f64::from(output.location.y)
            && y <= f64::from(work.location.y)
        {
            Some(Snap::Maximise)
        } else {
            None
        }
    }

    /// The client of the window of `toplevel` asks for it to be resized
    /// from `edges`, for its press of `serial`: granted as a move is, for a
    /// floating window.
    pub(super) fn start_resize(
        &mut self,
        toplevel: &WlSurface,
        serial: Serial,
        edges: xdg_toplevel::ResizeEdge,
    ) {
        if !self.grants(toplevel, serial) {
            return;
        }
        let Some(edges) = edges_of(edges) else {
            return;
        };
        // A client's press is on a window shown; the window may have been
        // hidden since.
        let Some((window, at)) = self
            .index_of(&toplevel.id())
            .map(|index| &self.windows[index])
            .and_then(|window| Some((window, window.location?)))
        else {
            return;
        };
        if window.mode != Mode::Floating || window.fullscreen || window.part.is_some() {
            return;
        }
        let size = self.geometry(toplevel).size;
        self.pointer.resizing = Some(Resizing {
            window: toplevel.id(),
            edges,
            pointer: (self.pointer.x, self.pointer.y),
            start: Rectangle::new(at, size),
            asked: size,
        });
        self.placed_by_the_person(&toplevel.id());
        self.pointer.implicit = None;
        self.pointer.focus = None;
        self.seat.set_pointer_focus(None, 0);
    }

    /// The pointer at `x`, `y` resizes the window at `index`, as
    /// `resizing` says: the size its edges reach, held to its smallest and
    /// largest, asked of its client, told it is being resized -- and asked
    /// whether it answers, as the person waits for it to draw that size.
    fn resize_to(&mut self, index: usize, resizing: &Resizing, x: f64, y: f64) {
        // A modal dialog attached to its parent grows on both sides, as it
        // stays centred on it: Mutter doubles the pointer's motion for it
        // (`meta-window-drag.c`, [`super::dialog`]).
        let sides = if self.windows[index].attached_to.is_some() {
            2
        } else {
            1
        };
        let (dx, dy) = (
            whole(x - resizing.pointer.0).saturating_mul(sides),
            whole(y - resizing.pointer.1).saturating_mul(sides),
        );
        let start = resizing.start.size;
        let width = match resizing.edges.across {
            Some(Side::Left) => start.width.saturating_sub(dx),
            Some(Side::Right) => start.width.saturating_add(dx),
            None => start.width,
        };
        let height = match resizing.edges.down {
            Some(End::Top) => start.height.saturating_sub(dy),
            Some(End::Bottom) => start.height.saturating_add(dy),
            None => start.height,
        };
        let (smallest, largest) = with_state(self.windows[index].toplevel.wl_surface(), |state| {
            (state.min_size, state.max_size)
        })
        .unwrap_or_default();
        let hold = |value: i32, smallest: i32, largest: i32| {
            let value = value.max(smallest.max(1));
            if largest > 0 {
                value.min(largest)
            } else {
                value
            }
        };
        let size = Size::new(
            hold(width, smallest.width, largest.width),
            hold(height, smallest.height, largest.height),
        );
        if size == resizing.asked {
            return;
        }
        self.pointer.resizing = Some(Resizing {
            asked: size,
            ..resizing.clone()
        });
        let toplevel = self.windows[index].toplevel.clone();
        toplevel.with_pending(|pending| {
            pending.size = Some(size);
            if !pending.states.contains(&xdg_toplevel::State::Resizing) {
                pending.states.push(xdg_toplevel::State::Resizing);
            }
        });
        let _serial = toplevel.send_configure();
        self.want_configured_answer(index);
    }

    /// The window at `index` committed while it may be resized: the edges
    /// opposite those dragged stand still.
    pub(super) fn resized(&mut self, index: usize) {
        let Some(resizing) = &self.pointer.resizing else {
            return;
        };
        let window = &self.windows[index];
        if window.toplevel.wl_surface().id() != resizing.window {
            return;
        }
        let at = resizing.anchored(self.geometry(window.toplevel.wl_surface()).size);
        if window.location != Some(at) {
            self.windows[index].location = Some(at);
            self.changed = Changed::Places;
        }
    }

    /// A move or resize of the window of `window`, which stopped being
    /// shown, ends; the window is told nothing more.
    pub(super) fn end_grabs_of(&mut self, window: &ObjectId) {
        if self
            .pointer
            .moving
            .as_ref()
            .is_some_and(|moving| &moving.window == window)
        {
            self.pointer.moving = None;
            self.management.snap = None;
        }
        if self
            .pointer
            .resizing
            .as_ref()
            .is_some_and(|resizing| &resizing.window == window)
        {
            self.pointer.resizing = None;
        }
    }

    /// A resize ends: its window is told it is no longer being resized.
    /// The size last asked of it may come after: it takes the place that
    /// keeps the edges opposite those dragged standing, once its client
    /// answers. The window's index, where a resize ended.
    fn end_resize(&mut self) -> Option<usize> {
        let (index, resizing) = self
            .pointer
            .resizing
            .take()
            .and_then(|resizing| Some((self.index_of(&resizing.window)?, resizing)))?;
        let toplevel = self.windows[index].toplevel.clone();
        let mut sent = None;
        toplevel.with_pending(|pending| {
            pending
                .states
                .retain(|state| *state != xdg_toplevel::State::Resizing);
            sent = Some(pending.clone());
        });
        let _serial = toplevel.send_configure();
        self.windows[index].pending =
            sent.map(|configure| (configure, resizing.anchored(resizing.asked)));
        Some(index)
    }

    /// Gives the pointer's focus to the surface under it, as it is now:
    /// what a motion does, and a frame where windows changed under a
    /// pointer that stood still.
    pub fn repick(&mut self, time: u32) {
        self.pointer.stale = false;
        if self.pointer.moving.is_some() || self.pointer.resizing.is_some() {
            return;
        }
        if self.seat.is_dragging() {
            self.drag_follows(time);
            return;
        }
        let target = self.target();
        // In the overview, the window under it is highlighted where nothing
        // of the shell's is -- once a pointer was used: one never moved
        // points at nothing a person chose.
        if self.pointer.used && !self.is_prompting() {
            self.hover_overview(target.is_some(), self.pointer.x, self.pointer.y);
        }
        // While a client hears a tool through tablet-v2, the pointer is
        // nobody's: its cursor moves with the tool alone.
        let target = target.filter(|_| !self.tablets.heard_by_a_client());
        let unchanged = match (&self.pointer.focus, &target) {
            (Some((old, ..)), Some((new, ..))) => old == new,
            (None, None) => true,
            _ => false,
        };
        if unchanged {
            if let Some((surface, x, y)) = target
                && self.pointer.focus != Some((surface.clone(), x, y))
            {
                self.seat.pointer_motion(time, x, y);
                self.pointer.focus = Some((surface, x, y));
            }
            return;
        }
        self.seat.set_pointer_focus(
            target.as_ref().map(|(surface, x, y)| (surface, *x, *y)),
            time,
        );
        self.pointer.focus = target;
        // A new surface sets its own image; until it does, the theme's.
        self.show(Shown::Theme);
    }

    /// Repicks where what is under the pointer may have changed: called
    /// once the clients' requests are read.
    pub fn repick_if_stale(&mut self, time: u32) {
        if self.pointer.stale {
            self.repick(time);
        }
    }

    /// The button `button` pressed or released at `time`, Super held or
    /// not (`logo`): told to what is under the pointer as it is now -- the
    /// surface found again where what is under it changed since it was
    /// last looked for, as the overview opening under a pointer that rests
    /// --, and held for the overview's component from the opening until a
    /// frame read its picture (`ready`), where it went to no one as it was
    /// made; a release held only where its press is.
    pub fn press(&mut self, time: u32, button: u32, pressed: bool, logo: bool) {
        self.use_pointer();
        self.repick_if_stale(time);
        if self.hold_typed(Typed::Button {
            time,
            button,
            pressed,
            at: (self.pointer.x, self.pointer.y),
        }) {
            if pressed {
                self.pointer.buttons.push(button);
                self.pointer.swallowed.push(button);
            } else {
                self.pointer.buttons.retain(|held| *held != button);
                self.pointer.swallowed.retain(|held| *held != button);
                self.released_all(time);
            }
            return;
        }
        if !pressed && self.pointer.buttons.iter().all(|held| *held == button) {
            // The last button let go drops the drag going on, if one does,
            // where it is: the pointer's focus then the surface under it.
            if let Some(ended) = self.seat.drop_drag() {
                self.pointer.buttons.clear();
                self.drag_let_go(ended);
                self.changed = Changed::Places;
                self.released_all(time);
                return;
            }
        }
        if self.seat.is_dragging() {
            self.held_while_dragging(button, pressed);
            return;
        }
        if pressed {
            self.pointer.buttons.push(button);
            if self.pointer.buttons.len() == 1 && self.first_press(time, button, logo) {
                self.pointer.swallowed.push(button);
                return;
            }
            if !self.pointer.swallowed.is_empty() {
                // A button pressed while another's press reached no one
                // reaches no one either.
                self.pointer.swallowed.push(button);
                return;
            }
        } else {
            self.pointer.buttons.retain(|held| *held != button);
            if self.pointer.swallowed.contains(&button) {
                self.pointer.swallowed.retain(|held| *held != button);
                self.released_all(time);
                return;
            }
        }
        self.button_to_focus(time, button, pressed);
        if !pressed {
            self.released_all(time);
        }
    }

    /// The button `button` pressed or released at `time`, told to the
    /// surface with the pointer's focus; a press is the last its client
    /// was told of, which it may move or resize its window by, or ask an
    /// activation token for.
    pub(super) fn button_to_focus(&mut self, time: u32, button: u32, pressed: bool) {
        if let Some(serial) = self.seat.pointer_button(time, button, pressed)
            && pressed
            && let Some(client) = self
                .pointer
                .focus
                .as_ref()
                .and_then(|(surface, ..)| surface.client())
        {
            self.want_answer(client.id(), Awaited::Press);
            self.pressed = Some(Press {
                serial,
                released: None,
                client: client.id(),
                button: true,
            });
        }
    }

    /// The press of `button` at `time`, made at `at` while an opening of
    /// the overview awaited its component and held for it, handed on now
    /// that it shows (`ready`): to the component's surface under `at`,
    /// which holds the pointer's focus and its implicit grab until the
    /// button is let go, and whose release, where it is still to come,
    /// reaches it then. On the dock's place the surface is the one where
    /// the dock comes to rest, though the dock is still on its way in, as a
    /// press given now is judged ([`Desktop::dock_press`]). Whether one was
    /// there: a press where none of its surfaces is reaches no one, nor
    /// does its release.
    pub(super) fn press_on_overview_component(
        &mut self,
        time: u32,
        button: u32,
        (x, y): (f64, f64),
    ) -> bool {
        let Some(component) = self.overview_surface() else {
            return false;
        };
        // A button held since before the opening keeps its grab where it
        // was pressed, and its release goes there: a press handed on now
        // would take the grab from under it.
        if self
            .pointer
            .implicit
            .as_ref()
            .is_some_and(|grabbed| root_of(grabbed) != component)
        {
            return false;
        }
        let picked = self.pick(x, y).or_else(|| match self.dock_press(x, y) {
            Some(DockPress::Arriving(arriving)) => Some(arriving),
            Some(DockPress::Leaving) | None => None,
        });
        let Some((surface, at_x, at_y)) =
            picked.filter(|(surface, ..)| root_of(surface) == component)
        else {
            return false;
        };
        self.seat
            .set_pointer_focus(Some((&surface, at_x, at_y)), time);
        self.pointer.focus = Some((surface.clone(), at_x, at_y));
        self.pointer.implicit = Some(surface);
        self.pointer.swallowed.retain(|held| *held != button);
        self.button_to_focus(time, button, true);
        // Its surface's image, until it sets its own: the theme's.
        self.show(Shown::Theme);
        true
    }

    /// The button `button` pressed, or let go while another is held, as a
    /// drag goes on: no client hears of it.
    fn held_while_dragging(&mut self, button: u32, pressed: bool) {
        if pressed {
            self.pointer.buttons.push(button);
        } else {
            self.pointer.buttons.retain(|held| *held != button);
        }
    }

    /// A frame of scrolling at `time`, told to the surface under the
    /// pointer; its client, told, is asked whether it answers
    /// ([`Awaited::Scroll`]), at most once a refresh of the pointer's output
    /// (`want_paced_answer`).
    pub fn scroll(&mut self, time: u32, axes: &AxisFrame) {
        // Over the overview, where no surface of the shell's is, a wheel
        // shows another workspace (`grip`), and two fingers hold the
        // workspaces under them until their scroll stops (`slide`), which
        // goes on wherever the pointer is from then.
        let time_us = i64::from(time) * 1000;
        let over_overview = self.management.overview.shown
            && !self.is_prompting()
            && self.pick(self.pointer.x, self.pointer.y).is_none();
        if axes.source == Some(AxisSource::Finger) && (over_overview || self.scroll_holds()) {
            self.scroll_across(time_us, axes);
            return;
        }
        if over_overview && self.scroll_overview(time_us, axes) {
            return;
        }
        if self.pointer.moving.is_none()
            && self.pointer.resizing.is_none()
            && let Some(client) = self.seat.pointer_axis(time, axes)
        {
            self.want_paced_answer(client, Awaited::Scroll, self.pointer_position());
        }
    }

    /// A touchpad's gesture of the kind `gesture`, with `fingers`, began at
    /// `time`: told to the surface with the pointer's focus, which none has
    /// while a window is moved or resized or a drag goes on. Which gestures
    /// are the desktop's own and reach no client is decided before
    /// ([`crate::input::is_desktop_gesture`]).
    pub fn gesture_begin(&self, time: u32, gesture: Gesture, fingers: u32) {
        self.seat.gesture_begin(gesture, time, fingers);
    }

    /// A step of the gesture under way at `time`, told where its begin
    /// was.
    pub fn gesture_update(&self, time: u32, update: GestureUpdate) {
        self.seat.gesture_update(time, update);
    }

    /// The gesture under way ended at `time`, `cancelled` or not, told
    /// where its begin was.
    pub fn gesture_end(&self, time: u32, cancelled: bool) {
        self.seat.gesture_end(time, cancelled);
    }

    /// The client of the window of `toplevel` asks for it to follow the
    /// pointer, for its press of `serial`: granted while that press is the
    /// last button's press its client was told of, and a button is still
    /// held.
    pub(super) fn start_move(&mut self, toplevel: &WlSurface, serial: Serial) {
        if self.grants(toplevel, serial) {
            self.follow(&toplevel.id());
        }
    }

    /// Whether the client of `toplevel` may move or resize it for its press
    /// of `serial`: the last button's press its client was told of, a
    /// button still held, and no move or resize going on.
    pub(super) fn grants(&self, toplevel: &WlSurface, serial: Serial) -> bool {
        self.pressed.as_ref().is_some_and(|press| {
            press.button
                && press.serial == serial
                && toplevel
                    .client()
                    .is_some_and(|its| its.id() == press.client)
        }) && !self.pointer.buttons.is_empty()
            && self.pointer.moving.is_none()
            && self.pointer.resizing.is_none()
    }

    /// The window of the surface `window` follows the pointer from now
    /// until the last button is let go; the surface under the pointer is
    /// told the pointer left. A modal dialog attached to its parent is not
    /// moved on its own: the window it is attached to follows, and it with
    /// that ([`super::dialog`]).
    fn follow(&mut self, window: &ObjectId) {
        let Some((window, location)) = self
            .index_of(window)
            .map(|index| self.attached_root(index))
            .filter(|index| self.windows[*index].part.is_none())
            .and_then(|index| {
                let held = &self.windows[index];
                Some((held.toplevel.wl_surface().id(), held.location?))
            })
        else {
            return;
        };
        let window = &window;
        self.pointer.moving = Some(Moving {
            window: window.clone(),
            pointer: (self.pointer.x, self.pointer.y),
            location,
        });
        self.placed_by_the_person(window);
        self.pointer.implicit = None;
        self.pointer.focus = None;
        self.seat.set_pointer_focus(None, 0);
    }

    /// What the first of the buttons pressed at `time` does before its
    /// client hears of it; whether the press is the compositor's alone.
    fn first_press(&mut self, time: u32, button: u32, logo: bool) -> bool {
        let unseen = self.awaits_overview_component()
            || (self.management.overview.shown && self.overview_unread() == Some(true));
        if unseen && !self.is_prompting() && !self.lock.is_engaged() {
            // The overview asked for and its component's picture not yet
            // seen -- awaited, or come and read by no frame yet --, and
            // what is given no longer held for it -- dropped as more was
            // given than is held (`ready`): the press is the compositor's,
            // and nothing beneath hears of it, nor does the overview's own
            // press leave it.
            return true;
        }
        let picked = self.pick(self.pointer.x, self.pointer.y);
        if picked.is_none() && self.is_prompting() {
            // Outside the protected dialog: the compositor's, and nothing
            // beneath it hears of it.
            return true;
        }
        let grabbing = self.grab_client();
        if let Some(client) = grabbing
            && picked
                .as_ref()
                .and_then(|(surface, ..)| surface.client())
                .is_none_or(|its| its.id() != client)
        {
            // Outside the client holding the grab: its popups go, and the
            // press is the person's answer to them -- it spends every serial
            // before it, so that no grab is taken again by an older key's or
            // button's serial, and the next grab needs a press of its own.
            self.pressed = None;
            self.dismiss_popups();
            return true;
        }
        if picked.is_none() {
            // The overview's dock moving under it (`dock`): on its way in,
            // the press is the component's where the dock comes to rest,
            // told it entered there with the press; on its way out, no one's.
            match self.dock_press(self.pointer.x, self.pointer.y) {
                Some(DockPress::Arriving(target)) => {
                    self.seat
                        .set_pointer_focus(Some((&target.0, target.1, target.2)), time);
                    self.pointer.focus = Some(target);
                    self.show(Shown::Theme);
                }
                Some(DockPress::Leaving) => return true,
                None if self.management.overview.shown => {
                    // Nothing of the shell's under it: the overview's own
                    // once its passage shows it; before, no one's, as a
                    // press held for its component where it has nothing
                    // (`ready`), so that an overview not yet seen is not
                    // left by it.
                    if !self.is_overview_before_its_passage() {
                        self.overview_press(button, self.pointer.x, self.pointer.y);
                    }
                    return true;
                }
                None => {}
            }
        }
        let window = picked
            .as_ref()
            .map(|(surface, ..)| root_of(surface))
            .filter(|root| role(root) == Some(Role::XdgToplevel))
            .map(|root| root.id())
            .filter(|id| {
                self.index_of(id)
                    .is_some_and(|index| self.windows[index].part.is_none())
            });
        if let Some(window) = &window {
            self.focus(window, super::Ground::Input);
            if logo && button == BUTTON_LEFT {
                self.follow(window);
                return true;
            }
        }
        self.pointer.implicit = self
            .pointer
            .focus
            .as_ref()
            .map(|(surface, ..)| surface.clone());
        false
    }

    /// Once no button is held: the implicit grab and a move end, and the
    /// pointer's focus is what is under it.
    pub(super) fn released_all(&mut self, time: u32) {
        if self.pointer.buttons.is_empty() {
            self.pointer.implicit = None;
            // A window gripped in the overview: clicked, or dropped.
            self.let_go_grip(self.pointer.x, self.pointer.y);
            // A grab ends with its window: one held names a window shown.
            if let Some(moving) = self.pointer.moving.take()
                && let Some(snap) = self.management.snap.take()
                && let Some(index) = self.index_of(&moving.window)
            {
                self.changed = Changed::Places;
                self.bring_onto(index, self.home());
                let _laid_out = self.arrange(
                    &moving.window,
                    match snap {
                        Snap::Maximise => Mode::Maximised,
                        Snap::Tile(side) => Mode::Tiled(side),
                    },
                );
            }
            // The person let the resize go: the last size is asked as each
            // before it was.
            if let Some(index) = self.end_resize() {
                self.want_configured_answer(index);
            }
            self.repick(time);
        }
    }

    /// The buttons held, the implicit grab, a move, a drag, a window
    /// gripped in the overview and the desktop's swipe end, though no
    /// release came: the devices were taken from the session.
    pub(super) fn let_go_of_buttons(&mut self) {
        if self.seat.is_dragging() {
            self.seat.cancel_drag();
            self.changed = Changed::Places;
        }
        self.pointer.buttons.clear();
        self.pointer.swallowed.clear();
        self.pointer.implicit = None;
        self.pointer.moving = None;
        self.drop_grip();
        // A swipe of the desktop's, its end never to come, ends where it
        // began.
        self.swipe_end(self.management.frame_us, true);
        // Ended by the session, not the person: its client is asked nothing.
        let _ended = self.end_resize();
        if self.management.snap.take().is_some() {
            self.changed = Changed::Places;
        }
    }

    /// The implicit grab, a move, a resize and a snap end as
    /// [`Self::let_go_of_buttons`] ends them, and the surface with the
    /// pointer is told it left, though buttons may still be held: the
    /// session locked, and nothing behind the lock may hear of the pointer
    /// any more. The buttons still held stay held and reach no one, their
    /// releases neither, as a press the compositor took; the next motion or
    /// frame gives the focus to what is under the pointer, and until a
    /// surface there sets its own, the pointer shows the theme's cursor --
    /// never the image a client behind the lock set.
    pub(super) fn end_pointer_grabs(&mut self) {
        let held = std::mem::take(&mut self.pointer.buttons);
        self.let_go_of_buttons();
        self.pointer.swallowed.clone_from(&held);
        self.pointer.buttons = held;
        self.pointer.focus = None;
        self.pointer.stale = true;
        self.seat.set_pointer_focus(None, 0);
        self.show(Shown::Theme);
    }

    /// What the pointer's focus should be: the surface under it, held by
    /// the implicit grab, and only of the client holding a popup's grab;
    /// none while the session is away from the front.
    pub(super) fn target(&self) -> Option<(WlSurface, f64, f64)> {
        if self.away {
            return None;
        }
        let (x, y) = (self.pointer.x, self.pointer.y);
        let picked = self.pick(x, y);
        let target = match &self.pointer.implicit {
            Some(grabbed)
                if picked
                    .as_ref()
                    .is_none_or(|(surface, ..)| root_of(surface) != root_of(grabbed)) =>
            {
                let origin = self.origin_of(grabbed)?;
                Some((
                    grabbed.clone(),
                    x - f64::from(origin.x),
                    y - f64::from(origin.y),
                ))
            }
            _ => picked,
        };
        match self.grab_client() {
            Some(client) => target
                .filter(|(surface, ..)| surface.client().is_some_and(|its| its.id() == client)),
            None => target,
        }
        .filter(|(surface, ..)| takes_pointer(self.is_prompting(), surface))
    }

    /// Whether `client` has the pointer's focus (`pointer`) -- or a tool's,
    /// which it hears in its place --, or the keyboard's.
    pub(super) fn has_focus(&self, client: &ClientId, pointer: bool) -> bool {
        let focus = if pointer {
            self.pointer
                .focus
                .as_ref()
                .map(|(surface, ..)| surface.clone())
        } else {
            self.seat.keyboard_focus()
        };
        focus
            .and_then(|surface| surface.client())
            .is_some_and(|its| its.id() == *client)
            || (pointer && self.tablets.heard_by(client))
    }

    /// The topmost surface shown whose input region holds `x`, `y`, and
    /// where on it the point is; a popup takes it only inside the geometry
    /// it was configured with. While a question of the protected dialog is
    /// shown, only its surfaces are picked (`prompt::takes_pointer`); the
    /// overview's dock moving, or the overview left, none of its component
    /// (`Desktop::is_out_of_reach`); the overview asked for, none of the
    /// windows beneath it, though the desktop still places them until its
    /// passage moves (`Desktop::is_beneath_the_overview`). None
    /// where the overview's highlighted title holds it above every surface
    /// there: the title is its window's, and a banner, the switcher or a
    /// popup above it takes the point first.
    pub(super) fn pick(&self, x: f64, y: f64) -> Option<(WlSurface, f64, f64)> {
        let title = self.overview_title_under(x, y);
        let prompting = self.is_prompting();
        self.placed()
            .into_iter()
            .rev()
            .find_map(|placed| match placed {
                Placed::Surface {
                    root,
                    into: Some(_),
                    ..
                } if title.as_ref() == Some(&root) && takes_pointer(prompting, &root) => Some(None),
                Placed::Surface {
                    root,
                    at,
                    clip,
                    into: None,
                    ..
                } if takes_pointer(prompting, &root)
                    && !self.is_out_of_reach(&root, at)
                    && !self.is_beneath_the_overview(&root) =>
                {
                    self.pick_in(&root, at, clip, x, y).map(Some)
                }
                Placed::Surface { .. }
                | Placed::Fill { .. }
                | Placed::Shade { .. }
                | Placed::Close { .. } => None,
            })
            .flatten()
    }

    /// The surface of the tree of `root`, placed with its window geometry's
    /// corner at `at` and taking input only within `clip` where it has
    /// one, whose input region holds `x`, `y`, topmost first, and where on
    /// it the point is.
    pub(super) fn pick_in(
        &self,
        root: &WlSurface,
        at: Point<Logical>,
        clip: Option<Rectangle<Logical>>,
        x: f64,
        y: f64,
    ) -> Option<(WlSurface, f64, f64)> {
        let held = clip.is_none_or(|clip| {
            (f64::from(clip.location.x)..f64::from(clip.location.x.saturating_add(clip.size.width)))
                .contains(&x)
                && (f64::from(clip.location.y)
                    ..f64::from(clip.location.y.saturating_add(clip.size.height)))
                    .contains(&y)
        });
        if !held {
            return None;
        }
        let origin = self.surface_origin(root, at);
        surface_tree(root)
            .into_iter()
            .rev()
            .find_map(|(surface, offset)| {
                let (_, size) = self.drawn(&surface)?;
                let local_x = x - f64::from(origin.x.saturating_add(offset.x));
                let local_y = y - f64::from(origin.y.saturating_add(offset.y));
                let inside = (0.0..f64::from(size.width)).contains(&local_x)
                    && (0.0..f64::from(size.height)).contains(&local_y);
                let point = Point::new(whole(local_x), whole(local_y));
                let takes = with_state(&surface, |state| {
                    state
                        .input_region
                        .as_ref()
                        .is_none_or(|region| region.contains(point))
                })
                .unwrap_or(false);
                (inside && takes).then_some((surface, local_x, local_y))
            })
    }

    /// Where `surface`, shown, has its top left corner on the output.
    pub(super) fn origin_of(&self, surface: &WlSurface) -> Option<Point<Logical>> {
        self.placed().into_iter().find_map(|placed| {
            let Placed::Surface {
                root,
                at,
                into: None,
                ..
            } = placed
            else {
                return None;
            };
            let origin = self.surface_origin(&root, at);
            surface_tree(&root)
                .into_iter()
                .find(|(member, _)| member == surface)
                .map(|(_, offset)| origin.offset(offset))
        })
    }

    /// Where the root surface `root`, whose window geometry's corner is at
    /// `at`, has its own corner.
    pub(super) fn surface_origin(&self, root: &WlSurface, at: Point<Logical>) -> Point<Logical> {
        let corner = self.geometry(root).location;
        Point::new(at.x.saturating_sub(corner.x), at.y.saturating_sub(corner.y))
    }

    /// A pointer was used: its image shows from now on.
    fn use_pointer(&mut self) {
        if !self.pointer.used {
            self.pointer.used = true;
            self.cursor_moved();
        }
    }

    /// What the pointer shows from now on.
    fn show(&mut self, shown: Shown) {
        if self.pointer.shown != shown {
            self.pointer.shown = shown;
            self.cursor_image_changed();
        }
    }

    /// The client with the pointer's focus asked for `image`.
    pub(super) fn set_cursor(&mut self, image: CursorImage) {
        self.show(match image {
            CursorImage::Hidden => Shown::Hidden,
            CursorImage::Surface { surface, hotspot } => Shown::Surface { surface, hotspot },
        });
    }

    /// The cursor surface `surface` committed, moving its buffer by `delta`:
    /// its hotspot moves the other way, as `wl_surface.attach` says.
    pub(super) fn cursor_committed(&mut self, surface: &WlSurface, delta: Option<Point<Logical>>) {
        if let Shown::Surface {
            surface: shown,
            hotspot,
        } = &mut self.pointer.shown
            && shown == surface
        {
            if let Some(delta) = delta {
                *hotspot = Point::new(
                    hotspot.x.saturating_sub(delta.x),
                    hotspot.y.saturating_sub(delta.y),
                );
            }
            self.cursor_image_changed();
        }
    }

    /// The surface `surface` went: where the pointer showed it, it shows
    /// the theme's cursor; where it had the pointer's focus or grab, it no
    /// longer does, and a gesture told to its client ends.
    pub(super) fn pointer_lost(&mut self, surface: &WlSurface) {
        if self.pointer.cursor_surface().as_ref() == Some(surface) {
            self.show(Shown::Theme);
        }
        if self.pointer.implicit.as_ref() == Some(surface) {
            self.pointer.implicit = None;
        }
        if self
            .pointer
            .focus
            .as_ref()
            .is_some_and(|(focused, ..)| focused == surface)
        {
            self.pointer.focus = None;
            // A gesture under way ends for its client, cancelled, at once,
            // even where no surface is under the pointer for the next pick
            // to give the focus to.
            self.seat.gesture_focus_gone(0);
        }
        self.pointer.stale = true;
    }
}

#[cfg(test)]
mod tests {
    use atomos_display_scale::Scale;
    use atomos_graphics::{Display, Renderer};
    use atomos_journal::Priority;
    use atomos_journal::message::compositor::COMPOSITOR_IMAGE_NOT_DRAWN;
    use atomos_wayland_protocols::xdg_shell::server::xdg_toplevel::ResizeEdge;

    use super::{Edges, End, Pointer, edges_of};
    use crate::cursor;
    use crate::desktop::Side;

    #[test]
    fn each_resize_edge_names_its_sides_and_none_names_nothing() {
        let edges = |across, down| Some(Edges { across, down });
        assert_eq!(edges_of(ResizeEdge::None), None);
        assert_eq!(edges_of(ResizeEdge::Top), edges(None, Some(End::Top)));
        assert_eq!(edges_of(ResizeEdge::Bottom), edges(None, Some(End::Bottom)));
        assert_eq!(edges_of(ResizeEdge::Left), edges(Some(Side::Left), None));
        assert_eq!(
            edges_of(ResizeEdge::TopLeft),
            edges(Some(Side::Left), Some(End::Top))
        );
        assert_eq!(
            edges_of(ResizeEdge::BottomLeft),
            edges(Some(Side::Left), Some(End::Bottom))
        );
        assert_eq!(edges_of(ResizeEdge::Right), edges(Some(Side::Right), None));
        assert_eq!(
            edges_of(ResizeEdge::TopRight),
            edges(Some(Side::Right), Some(End::Top))
        );
        assert_eq!(
            edges_of(ResizeEdge::BottomRight),
            edges(Some(Side::Right), Some(End::Bottom))
        );
    }

    #[test]
    fn an_image_the_renderer_refuses_is_said_once_and_never_drawn() {
        let display = Display::surfaceless().expect("a surfaceless display");
        let mut renderer = Renderer::new(&display).expect("a renderer");
        // A theme whose second image has three bytes for four pixels.
        let image = |nominal: u32, length: usize| cursor::Image {
            nominal,
            width: 2,
            height: 2,
            hotspot: (0, 0),
            pixels: vec![0; length],
        };
        let theme = cursor::Theme {
            images: vec![image(24, 16), image(48, 3)],
        };
        let mut pointer = Pointer::new(0.0, 0.0, Some(theme));
        let mut said = Vec::new();
        pointer.upload_image(&mut renderer, &mut said);
        assert_eq!(said.len(), 1, "{said:?}");
        assert_eq!(
            (said[0].0, said[0].1.id),
            (Priority::Warning, COMPOSITOR_IMAGE_NOT_DRAWN.id)
        );
        // The picture it names.
        assert!(said[0].2.contains("pointer's image"), "{said:?}");
        pointer.upload_image(&mut renderer, &mut said);
        assert_eq!(said.len(), 1, "tried once");
        pointer.used = true;
        assert!(pointer.drawn(false, |_| None, Scale::ONE).is_none());
        assert!(pointer.drawn(true, |_| None, Scale::ONE).is_none());
    }
}

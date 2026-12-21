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
//! `mouse-button-modifier`).

use atomos_graphics::{Format, Renderer, Texture};
use atomos_journal::Priority;
use atomos_wayland::compositor::{Role, parent, role, surface_tree, with_state};
use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
use atomos_wayland::seat::{AxisFrame, CursorImage};
use atomos_wayland::serial::Serial;
use wayland_server::Resource;
use wayland_server::backend::{ClientId, ObjectId};
use wayland_server::protocol::wl_surface::WlSurface;

use super::{Desktop, Press};
use crate::cursor;

/// The kernel's number of the left button (`BTN_LEFT`).
pub(super) const BUTTON_LEFT: u32 = 0x110;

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

/// The pointer's state.
#[derive(Debug)]
pub(super) struct Pointer {
    x: f64,
    y: f64,
    /// The buttons held, in the order they were pressed.
    buttons: Vec<u32>,
    /// The buttons whose press reached no client, nor will their release.
    swallowed: Vec<u32>,
    /// The surface a button was first pressed on, while one is held.
    implicit: Option<WlSurface>,
    /// The surface with the focus, and where on it the pointer is.
    focus: Option<(WlSurface, f64, f64)>,
    moving: Option<Moving>,
    shown: Shown,
    image: Option<cursor::Image>,
    texture: Option<Texture>,
    /// Whether a pointer was used yet: until one moves, the image is not
    /// shown, as Mutter shows none on a seat with no pointer device.
    used: bool,
    /// Whether what is under the pointer may have changed without it
    /// moving: a window mapped, moved, raised or gone.
    pub(super) stale: bool,
}

impl Pointer {
    /// A pointer at `x`, `y`, showing `image` of the theme where it has one.
    pub(super) const fn new(x: f64, y: f64, image: Option<cursor::Image>) -> Self {
        Self {
            x,
            y,
            buttons: Vec::new(),
            swallowed: Vec::new(),
            implicit: None,
            focus: None,
            moving: None,
            shown: Shown::Theme,
            image,
            texture: None,
            used: false,
            stale: true,
        }
    }

    /// The surface the pointer shows, where a client set one.
    pub(super) fn cursor_surface(&self) -> Option<WlSurface> {
        match &self.shown {
            Shown::Surface { surface, .. } => Some(surface.clone()),
            _ => None,
        }
    }

    /// Uploads the theme's image, once, for the first frame; where the
    /// renderer refuses it, a line to say goes to `said`, and the pointer
    /// shows only what clients set from then on.
    pub(super) fn upload_image(
        &mut self,
        renderer: &mut Renderer,
        said: &mut Vec<(Priority, String)>,
    ) {
        if self.texture.is_some() {
            return;
        }
        let Some(image) = &self.image else {
            return;
        };
        let size = atomos_graphics::Size {
            width: image.width,
            height: image.height,
        };
        let stride = usize::try_from(image.width)
            .unwrap_or(usize::MAX)
            .saturating_mul(4);
        match renderer.upload(Format::Argb8888, size, stride, &image.pixels) {
            Ok(texture) => self.texture = Some(texture),
            Err(error) => {
                self.image = None;
                said.push((
                    Priority::Warning,
                    format!(
                        "the pointer's image could not be uploaded: {}",
                        atomos_journal::said(&error)
                    ),
                ));
            }
        }
    }

    /// The pointer's texture and where it goes, `drawn` giving a client's
    /// surface's.
    pub(super) fn drawn<'a>(
        &'a self,
        drawn: impl Fn(&WlSurface) -> Option<(&'a Texture, Size<Logical>)>,
    ) -> Option<(&'a Texture, Rectangle<Logical>)> {
        if !self.used {
            return None;
        }
        let (texture, size, hotspot) = match &self.shown {
            Shown::Hidden => return None,
            Shown::Theme => {
                let image = self.image.as_ref()?;
                let texture = self.texture.as_ref()?;
                let size = Size::new(
                    i32::try_from(image.width).unwrap_or(i32::MAX),
                    i32::try_from(image.height).unwrap_or(i32::MAX),
                );
                let hotspot = Point::new(
                    i32::try_from(image.hotspot.0).unwrap_or(0),
                    i32::try_from(image.hotspot.1).unwrap_or(0),
                );
                (texture, size, hotspot)
            }
            Shown::Surface { surface, hotspot } => {
                let (texture, size) = drawn(surface)?;
                (texture, size, *hotspot)
            }
        };
        let corner = Point::new(
            whole(self.x).saturating_sub(hotspot.x),
            whole(self.y).saturating_sub(hotspot.y),
        );
        Some((texture, Rectangle::new(corner, size)))
    }
}

/// A coordinate's whole pixel, towards minus infinity.
fn whole(coordinate: f64) -> i32 {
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

    /// The pointer moved by `dx`, `dy` at `time`, in milliseconds.
    pub fn move_pointer(&mut self, time: u32, dx: f64, dy: f64) {
        self.place_pointer(time, self.pointer.x + dx, self.pointer.y + dy);
    }

    /// The pointer placed at `x`, `y` of the logical space at `time`, held
    /// to the outputs.
    pub fn place_pointer(&mut self, time: u32, x: f64, y: f64) {
        let (x, y) = self.held_to_outputs((x, y));
        self.use_pointer();
        if (x, y) == (self.pointer.x, self.pointer.y) {
            return;
        }
        (self.pointer.x, self.pointer.y) = (x, y);
        if self.pointer.shown != Shown::Hidden {
            self.damaged = true;
        }
        if let Some(moving) = self.pointer.moving.clone() {
            if let Some(index) = self.index_of(&moving.window) {
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "a distance on the output, rounded, is a whole pixel within i32"
                )]
                let (dx, dy) = (
                    (x - moving.pointer.0).round() as i32,
                    (y - moving.pointer.1).round() as i32,
                );
                self.windows[index].location = Some(Point::new(
                    moving.location.x.saturating_add(dx),
                    moving.location.y.saturating_add(dy),
                ));
                self.damaged = true;
            }
            return;
        }
        self.repick(time);
    }

    /// Gives the pointer's focus to the surface under it, as it is now:
    /// what a motion does, and a frame where windows changed under a
    /// pointer that stood still.
    pub fn repick(&mut self, time: u32) {
        self.pointer.stale = false;
        if self.pointer.moving.is_some() {
            return;
        }
        let target = self.target();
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
    /// not (`logo`).
    pub fn press(&mut self, time: u32, button: u32, pressed: bool, logo: bool) {
        self.use_pointer();
        if pressed {
            self.pointer.buttons.push(button);
            if self.pointer.buttons.len() == 1 && self.first_press(button, logo) {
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
        if let Some(serial) = self.seat.pointer_button(time, button, pressed)
            && pressed
            && let Some(client) = self
                .pointer
                .focus
                .as_ref()
                .and_then(|(surface, ..)| surface.client())
        {
            self.pressed = Some(Press {
                serial,
                client: client.id(),
                button: true,
            });
        }
        if !pressed {
            self.released_all(time);
        }
    }

    /// A frame of scrolling at `time`, told to the surface under the
    /// pointer.
    pub fn scroll(&self, time: u32, axes: &AxisFrame) {
        if self.pointer.moving.is_none() {
            self.seat.pointer_axis(time, axes);
        }
    }

    /// The client of the window of `toplevel` asks for it to follow the
    /// pointer, for its press of `serial`: granted while that press is the
    /// last button's press its client was told of, and a button is still
    /// held.
    pub(super) fn start_move(&mut self, toplevel: &WlSurface, serial: Serial) {
        let granted = self.pressed.as_ref().is_some_and(|press| {
            press.button
                && press.serial == serial
                && toplevel
                    .client()
                    .is_some_and(|its| its.id() == press.client)
        }) && !self.pointer.buttons.is_empty();
        if granted {
            self.follow(&toplevel.id());
        }
    }

    /// The window of the surface `window` follows the pointer from now
    /// until the last button is let go; the surface under the pointer is
    /// told the pointer left.
    fn follow(&mut self, window: &ObjectId) {
        let Some(location) = self
            .index_of(window)
            .and_then(|index| self.windows[index].location)
        else {
            return;
        };
        self.pointer.moving = Some(Moving {
            window: window.clone(),
            pointer: (self.pointer.x, self.pointer.y),
            location,
        });
        self.pointer.implicit = None;
        self.pointer.focus = None;
        self.seat.set_pointer_focus(None, 0);
    }

    /// What the first of the buttons pressed does before its client hears
    /// of it; whether the press is the compositor's alone.
    fn first_press(&mut self, button: u32, logo: bool) -> bool {
        let picked = self.pick(self.pointer.x, self.pointer.y);
        let grabbing = self.grab_client();
        if let Some(client) = grabbing
            && picked
                .as_ref()
                .and_then(|(surface, ..)| surface.client())
                .is_none_or(|its| its.id() != client)
        {
            // Outside the client holding the grab: its popups go.
            self.dismiss_popups();
            return true;
        }
        let window = picked
            .as_ref()
            .map(|(surface, ..)| root_of(surface))
            .filter(|root| role(root) == Some(Role::XdgToplevel))
            .map(|root| root.id());
        if let Some(window) = &window {
            self.activate(window);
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
    fn released_all(&mut self, time: u32) {
        if self.pointer.buttons.is_empty() {
            self.pointer.implicit = None;
            self.pointer.moving = None;
            self.repick(time);
        }
    }

    /// The buttons held, the implicit grab and a move end, though no
    /// release came: the devices were taken from the session.
    pub(super) fn let_go_of_buttons(&mut self) {
        self.pointer.buttons.clear();
        self.pointer.swallowed.clear();
        self.pointer.implicit = None;
        self.pointer.moving = None;
    }

    /// What the pointer's focus should be: the surface under it, held by
    /// the implicit grab, and only of the client holding a popup's grab;
    /// none while the session is away from the front.
    fn target(&self) -> Option<(WlSurface, f64, f64)> {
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
    }

    /// Whether `client` has the pointer's focus (`pointer`), or the
    /// keyboard's.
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
    }

    /// The topmost surface shown whose input region holds `x`, `y`, and
    /// where on it the point is; a popup takes it only inside the geometry
    /// it was configured with.
    fn pick(&self, x: f64, y: f64) -> Option<(WlSurface, f64, f64)> {
        self.placed()
            .into_iter()
            .rev()
            .find_map(|(root, at, clip)| {
                let held = clip.is_none_or(|clip| {
                    (f64::from(clip.location.x)
                        ..f64::from(clip.location.x.saturating_add(clip.size.width)))
                        .contains(&x)
                        && (f64::from(clip.location.y)
                            ..f64::from(clip.location.y.saturating_add(clip.size.height)))
                            .contains(&y)
                });
                if !held {
                    return None;
                }
                let origin = self.surface_origin(&root, at);
                surface_tree(&root)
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
            })
    }

    /// Where `surface`, shown, has its top left corner on the output.
    fn origin_of(&self, surface: &WlSurface) -> Option<Point<Logical>> {
        self.placed().into_iter().find_map(|(root, at, _)| {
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
            self.damaged = true;
        }
    }

    /// What the pointer shows from now on.
    fn show(&mut self, shown: Shown) {
        if self.pointer.shown != shown {
            self.pointer.shown = shown;
            self.damaged = true;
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
            self.damaged = true;
        }
    }

    /// The surface `surface` went: where the pointer showed it, it shows
    /// the theme's cursor; where it had the pointer's focus or grab, it no
    /// longer does.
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
        }
        self.pointer.stale = true;
    }
}

/// The surface at the root of `surface`'s tree of subsurfaces.
pub(super) fn root_of(surface: &WlSurface) -> WlSurface {
    let mut current = surface.clone();
    while let Some(above) = parent(&current) {
        current = above;
    }
    current
}

#[cfg(test)]
mod tests {
    use atomos_graphics::{Display, Renderer};
    use atomos_journal::Priority;

    use super::Pointer;
    use crate::cursor::Image;

    #[test]
    fn an_image_the_renderer_refuses_is_said_once_and_never_drawn() {
        let display = Display::surfaceless().expect("a surfaceless display");
        let mut renderer = Renderer::new(&display).expect("a renderer");
        // Three bytes for four pixels.
        let image = Image {
            width: 2,
            height: 2,
            hotspot: (0, 0),
            pixels: vec![0; 3],
        };
        let mut pointer = Pointer::new(0.0, 0.0, Some(image));
        let mut said = Vec::new();
        pointer.upload_image(&mut renderer, &mut said);
        assert_eq!(said.len(), 1, "{said:?}");
        assert_eq!(said[0].0, Priority::Warning);
        assert!(
            said[0]
                .1
                .starts_with("the pointer's image could not be uploaded: "),
            "{said:?}"
        );
        pointer.upload_image(&mut renderer, &mut said);
        assert_eq!(said.len(), 1, "tried once");
        pointer.used = true;
        assert!(pointer.drawn(|_| None).is_none());
    }
}

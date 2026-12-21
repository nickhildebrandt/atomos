// SPDX-License-Identifier: GPL-3.0-or-later

//! What the compositor shows: the windows, bottom to top, where each is,
//! and each surface's pixels on the GPU -- the state Mutter's
//! `MetaDisplay`, `MetaWindow` and `MetaWaylandSurface` hold, cut to what a
//! first window needs.
//!
//! The protocol is `atomos-wayland`'s; this module is its handlers. A
//! commit only records what changed -- the newest buffer, its damage, the
//! frame callbacks -- and the frame reads and uploads it ([`Desktop::upload`]),
//! so that a client committing faster than the screen refreshes costs one
//! read per frame, not one per commit.
//!
//! Window management follows Mutter's: a new window is told the output's
//! size as its bounds, is placed when it maps -- over its parent, or
//! centred and cascaded (`place`) -- on the workspace shown, stacked above
//! the others, given the focus and told it is activated; one that covers
//! most of the work area is maximised. A window is maximised, tiled to a
//! half, made full screen, minimised and moved between GNOME's dynamic
//! workspaces (`window`, `workspace`) by its client, by GNOME's keys and by
//! a drag to an edge; the activities overview lays the windows out side by
//! side (`overview`, `expose`), and the shell's components are told the
//! windows, the focus and the workspaces (`shell`). The window clicked is
//! focused and raised, and a window that goes hands the focus to its parent
//! or to the window used before it on its workspace (`focus`). The pointer's focus is the surface under it, held by the
//! surface a button was pressed on until the last button is let go, and a
//! window moves with the pointer while its client asks or Super is held
//! (`pointer`). While the session is away from the front of its seat, no
//! client has the keyboard or the pointer (`focus`). Popups are placed
//! against their parent and kept on the output, stacked directly above
//! their window, drawn with a bounded margin around the geometry they were
//! configured with -- the shadow and the rounded corners a client draws
//! there, as Mutter draws a popup -- but picked only inside it, and
//! dismissed with a parent no longer shown; a popup that grabs is dismissed
//! by a click outside its client (`popup`). A window is resized from its
//! edges when its client asks (`pointer`).

mod expose;
mod focus;
mod input_method;
mod overview;
pub mod place;
mod pointer;
mod popup;
mod shell;
mod window;
mod workspace;

use std::collections::HashMap;
use std::mem;
use std::sync::Arc;

use atomos_graphics::{Colour, Format, Rect, Renderer, Texture};
use atomos_journal::Priority;
use atomos_wayland::compositor::{
    Attached, BufferAssignment, CompositorHandler, CompositorState, Damage, Role, layers, role,
    surface_tree, with_state,
};
use atomos_wayland::data_device::{DataDeviceHandler, DataDeviceState};
use atomos_wayland::geometry::{Buffer, Logical, Point, Rectangle, Size};
use atomos_wayland::input_method::InputMethodState;
use atomos_wayland::output::Output;
use atomos_wayland::seat::{CursorImage, KeymapFile, Modifiers, Repeat, SeatHandler, SeatState};
use atomos_wayland::serial::{Serial, SerialCounter};
use atomos_wayland::shm::{self, ShmState};
use atomos_wayland::text_input::TextInputState;
use atomos_wayland::virtual_keyboard::VirtualKeyboardManagerState;
use atomos_wayland::xdg::{
    PopupSurface, ToplevelSurface, WindowRequest, XdgShellHandler, XdgShellState,
};
use atomos_wayland::{
    delegate_compositor, delegate_data_device, delegate_input_method, delegate_output,
    delegate_seat, delegate_shm, delegate_text_input, delegate_virtual_keyboard,
    delegate_xdg_shell,
};
use atomos_wayland_protocols::text_input::server::zwp_text_input_v3::ZwpTextInputV3;
use atomos_wayland_protocols::wayland::server::wl_buffer::WlBuffer;
use atomos_wayland_protocols::wayland::server::wl_callback::WlCallback;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_protocols::xdg_shell::server::xdg_toplevel;
use wayland_server::backend::{ClientData, ClientId, ObjectId};
use wayland_server::{Client, DisplayHandle, Resource};

use crate::cursor;
use crate::time::callback_time;
use overview::{between, miniature, scaled};
use pointer::Pointer;

pub use overview::{ACCENT, ANIMATION_US, BACKDROP};
pub use popup::Popup;
pub use shell::{Classify, OutOfRange, ShellChange, ShellSurface, WindowNumber};
pub use window::{Mode, Side, Snap, Window};
pub use workspace::{MINIMUM as MINIMUM_WORKSPACES, Workspaces};

/// How a held key repeats: GNOME's defaults, a delay of 500 ms and an
/// interval of 30 ms (`org.gnome.desktop.peripherals.keyboard`), told to
/// clients as Mutter tells them, 1000 / 30 repeats a second.
pub const REPEAT: Repeat = Repeat {
    rate: 33,
    delay: 500,
};

/// The seat's name, as logind names the one with a screen.
pub const SEAT: &str = "seat0";

/// The most frame callbacks held for one client for the next frame.
/// Beyond it the client's callback is answered at once, with the time it
/// is answered: a client that asks for more than this many within one
/// refresh learns nothing from waiting, and no other client's are cut
/// short by it.
pub const HELD_CALLBACKS: usize = 4096;

/// The most bytes of textures one client's surfaces hold: a client past it
/// has a new buffer size refused, and keeps the pixels shown. Sixteen
/// windows of 3840x2160, four bytes a pixel.
pub const TEXTURE_BYTES: u64 = 16 * 3840 * 2160 * 4;

/// The most bytes a row of a buffer may hold beyond its pixels: alignment
/// padding of up to a page. A buffer whose stride is longer is refused
/// before it is read, so that a tall, narrow buffer cannot make a frame
/// read a whole pool for a few pixels.
pub const STRIDE_PADDING: usize = 4096;

/// How far around its configured geometry a popup is drawn, in logical
/// pixels: room for the shadow and the outside of the rounded corners a
/// client draws there, which takes no input. Adwaita's popover shadow
/// reaches 19 (its widest `box-shadow`, 2 down, blurred 14 and spread 3);
/// the rest is room for a theme's, and the bound is what a menu may cover
/// of another window beyond what it was configured with (D-8, D-18).
pub const SHADOW: i32 = 32;

/// The most bytes the buffer of rows read for an upload keeps between
/// frames: a 1920x1080 frame of four bytes a pixel. A larger read is given
/// back once it is uploaded.
const KEPT_ROWS: usize = 1920 * 1080 * 4;

/// The role a client was served in, where the compositor connected it for
/// a program it started in one: what it may bind beyond the public globals
/// (desktop-quality SE-17, the rulebook's R22.34).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientRole {
    /// A component of the shell ([`crate::shell::COMPONENTS`]): it is to see the
    /// shell's own global, `atomos_shell_v1`.
    ShellComponent,
    /// The input method: it sees the input method's and the virtual
    /// keyboard's globals.
    InputMethod,
}

/// What the compositor knows of a client: the role it was served in, where
/// it was started for one.
#[derive(Debug, Default)]
pub struct ClientState {
    /// Its role.
    pub role: Option<ClientRole>,
}

impl ClientData for ClientState {}

/// Whether `client` was served in the role `role`.
fn is_in_role(client: &Client, role: ClientRole) -> bool {
    client
        .get_data::<ClientState>()
        .is_some_and(|state| state.role == Some(role))
}

/// A surface's pixels: the buffer committed last and not read yet, the
/// damage since the last read, and the texture the frame draws.
#[derive(Debug, Default)]
struct Content {
    /// The buffer its last commit attached, not yet read, with the
    /// commit's release callbacks.
    pending: Option<Attached>,
    damage: Option<Rectangle<Buffer>>,
    texture: Option<Texture>,
    size: Size<Buffer>,
    scale: i32,
    /// Why its last buffer was refused, as said: the same refusal again is
    /// not said again, until a buffer is shown. Until then, the texture
    /// holds an older buffer than the damage was counted from, and the
    /// next buffer is read whole.
    refused: Option<String>,
    /// The client the surface is of.
    client: Option<ClientId>,
    /// How its tree was laid out at its last commit: what a frame shows
    /// besides its pixels.
    layout: Layout,
}

/// How a surface's level of the tree is laid out: its window geometry, its
/// scale, and its own subsurfaces with their places, in their order. A
/// commit that changes it changes the screen, though no buffer came; a
/// subsurface's place and order change only with its parent's commit.
#[derive(Debug, PartialEq, Eq, Default)]
struct Layout {
    geometry: Option<Rectangle<Logical>>,
    scale: i32,
    tree: Vec<(ObjectId, Point<Logical>)>,
}

impl Layout {
    /// `surface`'s layout, as its state and tree are now.
    fn of(surface: &WlSurface, scale: i32) -> Self {
        Self {
            geometry: with_state(surface, |state| state.window_geometry).flatten(),
            scale,
            tree: layers(surface)
                .into_iter()
                .map(|(surface, place)| (surface.id(), place))
                .collect(),
        }
    }
}

impl Content {
    /// The surface's size in logical pixels: its last committed buffer's,
    /// divided by its scale.
    fn logical_size(&self) -> Size<Logical> {
        let scale = self.scale.max(1);
        Size::new(self.size.width / scale, self.size.height / scale)
    }
}

/// A press of a key or a button a client was told of, which a popup's
/// grab or a window's move may be asked for with: once, while its client
/// still has the focus of what was pressed, as Mutter's
/// `meta_wayland_seat_get_grab_info` checks the serial against the device
/// whose focus the client holds.
#[derive(Debug)]
struct Press {
    /// Its serial.
    serial: Serial,
    /// The client told of it.
    client: ClientId,
    /// Whether a button's, rather than a key's.
    button: bool,
}

/// The compositor's Wayland state: the globals, the windows and the pixels
/// of every surface, the seat and its foci.
#[derive(Debug)]
pub struct Desktop {
    xdg: XdgShellState,
    seat: SeatState,
    output: Output,
    windows: Vec<Window>,
    popups: Vec<Popup>,
    contents: HashMap<ObjectId, Content>,
    callbacks: Vec<WlCallback>,
    held: HashMap<Option<ClientId>, usize>,
    damaged: bool,
    rows: Vec<u8>,
    said: Vec<(Priority, String)>,
    /// The windows by their surfaces, most recently focused first: Mutter's
    /// MRU list.
    recent: Vec<ObjectId>,
    /// The window with the focus, which is told it is activated.
    active: Option<ObjectId>,
    /// Whether the compositor holds the keyboard itself: while the
    /// switcher chooses, no client has its focus.
    holding: bool,
    /// The window shown above all others while the switcher chooses it.
    preview: Option<ObjectId>,
    /// Whether the session is away from the front of its seat: no client
    /// has the keyboard or the pointer.
    away: bool,
    /// The last press of a key or a button a client was told of: what a
    /// popup's grab and a window's move are asked for, once.
    pressed: Option<Press>,
    pointer: Pointer,
    /// What the window manager holds beyond the windows: the workspaces,
    /// the overview, and what the shell is told.
    management: window::Management,
    /// A capture's flash over the scene, its area and its colour in the
    /// frame to draw ([`crate::capture::Flash`]).
    flash: Option<(Rect, Colour)>,
    text_input: TextInputState,
    input_method: InputMethodState,
    /// The text input the input method is active for.
    serving: Option<ZwpTextInputV3>,
    /// The keys whose presses went to the input method: their releases go
    /// there too.
    input_method_keys: Vec<u32>,
    /// The modifiers the keyboard holds, as XKB read them last.
    modifiers: Modifiers,
    /// When the clients' requests now read were read, in microseconds of
    /// `CLOCK_MONOTONIC`: the time a frame callback answered at once says.
    pub(crate) dispatched_us: i64,
}

/// Something a frame shows, bottom to top: a surface's tree, or a colour.
#[derive(Debug)]
pub(crate) enum Placed {
    /// A root surface: where its window geometry's corner is, the geometry
    /// a popup was configured with, outside which nothing of it shows or
    /// takes input, and, for a window laid out in the overview, the
    /// rectangle its window geometry is drawn scaled into, where it takes
    /// no input.
    Surface {
        root: WlSurface,
        at: Point<Logical>,
        clip: Option<Rectangle<Logical>>,
        into: Option<Rectangle<Logical>>,
    },
    /// A rectangle of colour, blended over what is beneath.
    Fill {
        rect: Rectangle<Logical>,
        colour: Colour,
    },
}

/// Something to draw, bottom to top.
#[derive(Debug)]
pub enum Drawn<'a> {
    /// A texture: where it goes on the output, and the part of the output
    /// it may show on.
    Texture {
        /// The pixels.
        texture: &'a Texture,
        /// The part of the texture drawn, in its own pixels.
        source: Rect,
        /// Where they go, scaled to it.
        place: Rectangle<Logical>,
        /// The part of the output they may show on.
        shown: Rectangle<Logical>,
    },
    /// A rectangle of colour, blended over what is beneath.
    Fill {
        /// Where.
        rect: Rectangle<Logical>,
        /// The colour, its channels premultiplied by its alpha.
        colour: Colour,
    },
}

impl Desktop {
    /// The globals made on `display`, `output` shown to clients, and a seat
    /// whose keyboard has `keymap`. The pointer shows `cursor`, the theme's
    /// cursor as [`cursor::load`] read it: the caller reads it, once for
    /// as many desktops as it makes; where it could not be had, that is
    /// said, and the pointer shows only what clients set.
    #[must_use]
    pub fn new(
        display: &DisplayHandle,
        output: Output,
        keymap: KeymapFile,
        cursor: Result<cursor::Image, cursor::Error>,
    ) -> Self {
        let serials = Arc::new(SerialCounter::new());
        let _output = output.create_global::<Self>(display);
        let _compositor = CompositorState::new::<Self>(display).compositor_global();
        let _shm = ShmState::new::<Self>(display).global();
        // GTK 4 asks for a data device manager before it shows a window; a
        // selection is offered once the clipboard is served (D-10).
        let _data_device = DataDeviceState::new::<Self>(display).global();
        let mut said = Vec::new();
        let image = cursor
            .map_err(|error| {
                said.push((
                    Priority::Warning,
                    format!(
                        "the pointer has no image of its own: {}",
                        atomos_error::said(&error)
                    ),
                ));
            })
            .ok();
        let size = output.state().mode.size;
        let seat = SeatState::new::<Self>(display, SEAT, keymap, REPEAT, Arc::clone(&serials));
        // The input method's globals are seen by the client served as the
        // input method alone (desktop-quality SE-16, SE-17).
        let input_method = InputMethodState::new::<Self>(
            display,
            seat.keymap(),
            seat.repeat(),
            Arc::clone(&serials),
            Box::new(|client| is_in_role(client, ClientRole::InputMethod)),
        );
        let _virtual_keyboard = VirtualKeyboardManagerState::new::<Self>(
            display,
            seat.keymap(),
            Box::new(|client| is_in_role(client, ClientRole::InputMethod)),
        );
        Self {
            xdg: XdgShellState::new::<Self>(display, Arc::clone(&serials)),
            seat,
            text_input: TextInputState::new::<Self>(display),
            input_method,
            serving: None,
            input_method_keys: Vec::new(),
            modifiers: Modifiers::default(),
            output,
            windows: Vec::new(),
            popups: Vec::new(),
            contents: HashMap::new(),
            callbacks: Vec::new(),
            held: HashMap::new(),
            damaged: true,
            rows: Vec::new(),
            said,
            recent: Vec::new(),
            active: None,
            holding: false,
            preview: None,
            away: false,
            pressed: None,
            pointer: Pointer::new(
                f64::from(size.width) / 2.0,
                f64::from(size.height) / 2.0,
                image,
            ),
            management: window::Management::default(),
            flash: None,
            dispatched_us: 0,
        }
    }

    /// The windows, bottom to top.
    #[must_use]
    pub fn windows(&self) -> &[Window] {
        &self.windows
    }

    /// Whether something on the screen changed since the last frame.
    #[must_use]
    pub const fn is_damaged(&self) -> bool {
        self.damaged
    }

    /// Draws the whole screen anew at the next frame: what it showed is
    /// gone, as when the session comes to the front again.
    pub fn redraw(&mut self) {
        self.damaged = true;
    }

    /// A capture's flash over the scene, its area and its colour: what the
    /// frame draws over the windows and under the pointer.
    #[must_use]
    pub const fn flash(&self) -> Option<(Rect, Colour)> {
        self.flash
    }

    /// Sets the capture's flash the next frame draws, or none: the screen
    /// is drawn anew where it changed.
    pub fn set_flash(&mut self, flash: Option<(Rect, Colour)>) {
        if self.flash != flash {
            self.flash = flash;
            self.damaged = true;
        }
    }

    /// Whether a frame is wanted: something changed, or a client waits for
    /// a frame callback.
    #[must_use]
    pub fn wants_frame(&self) -> bool {
        self.damaged || !self.callbacks.is_empty()
    }

    /// The frame callbacks held for the next frame, taken: the frame
    /// answers them when it is presented.
    pub fn take_callbacks(&mut self) -> Vec<WlCallback> {
        self.held.clear();
        mem::take(&mut self.callbacks)
    }

    /// The lines said since the last call, taken.
    pub fn take_said(&mut self) -> Vec<(Priority, String)> {
        mem::take(&mut self.said)
    }

    /// Reads every buffer committed since the last frame and uploads its
    /// damaged rows; releases each buffer, whose pixels the texture now
    /// holds. A buffer that cannot be read leaves the surface's old
    /// pixels, and is said.
    pub fn upload(&mut self, renderer: &mut Renderer) {
        let mut rows = mem::take(&mut self.rows);
        // Only what a frame shows is read: a surface of no window, or of a
        // window not placed, keeps its buffer until it is.
        let shown: Vec<ObjectId> = self
            .placed()
            .into_iter()
            .filter_map(|placed| match placed {
                Placed::Surface { root, .. } => Some(root),
                Placed::Fill { .. } => None,
            })
            .chain(self.pointer.cursor_surface())
            .flat_map(|surface| surface_tree(&surface))
            .map(|(surface, _)| surface.id())
            .collect();
        self.pointer.upload_image(renderer, &mut self.said);
        let mut held: HashMap<Option<ClientId>, u64> = HashMap::new();
        for content in self.contents.values() {
            if let Some(texture) = &content.texture {
                *held.entry(content.client.clone()).or_default() += texture_bytes(texture);
            }
        }
        for id in shown {
            let Some(content) = self.contents.get_mut(&id) else {
                continue;
            };
            let Some(buffer) = content.pending.take() else {
                continue;
            };
            let damage = content.damage.take();
            let holding = held.entry(content.client.clone()).or_default();
            // The pointer picks by what is drawn: a surface's new size is
            // under it from this frame on.
            self.pointer.stale = true;
            match refresh(
                renderer,
                content,
                buffer.buffer(),
                damage,
                &mut rows,
                holding,
            ) {
                Ok(()) => content.refused = None,
                Err(why) => {
                    let line = format!("a surface's buffer was not shown: {why}");
                    if content.refused.as_ref() != Some(&line) {
                        self.said.push((Priority::Warning, line.clone()));
                    }
                    content.refused = Some(line);
                }
            }
            buffer.release();
        }
        rows.clear();
        rows.shrink_to(KEPT_ROWS);
        self.rows = rows;
        // While the overview opens or leaves, every frame is a new one.
        self.damaged = self.overview_moving();
    }

    /// Everything a frame shows, bottom to top.
    pub(crate) fn placed(&self) -> Vec<Placed> {
        self.placed_windows()
    }

    /// The windows shown, bottom to top: the applications' windows of the
    /// workspace shown as they are stacked, the one the switcher chooses
    /// above them, or, while the overview shows, laid out in it; then the
    /// shell's own. Each window is directly followed by its popups, a child
    /// above its parent -- as Mutter stacks a popup in its window's layer,
    /// so that a window above covers its menus too.
    pub(crate) fn placed_windows(&self) -> Vec<Placed> {
        let mut placed = Vec::new();
        let progress = self.overview_progress();
        if progress > 0.0 {
            self.place_overview(progress, &mut placed);
        } else {
            self.place_desktop(&mut placed);
        }
        let fullscreen = self
            .active
            .as_ref()
            .and_then(|id| self.index_of(id))
            .is_some_and(|index| self.windows[index].fullscreen);
        for part in [
            ShellSurface::Overview,
            ShellSurface::Panel,
            ShellSurface::Notifications,
            ShellSurface::Switcher,
        ] {
            let hidden = match part {
                ShellSurface::Overview => !self.management.overview.shown,
                ShellSurface::Panel => fullscreen && progress == 0.0,
                ShellSurface::Notifications | ShellSurface::Switcher => false,
            };
            if hidden {
                continue;
            }
            for window in self
                .windows
                .iter()
                .filter(|window| window.part == Some(part))
            {
                self.place_with_popups(window, &mut placed);
            }
        }
        placed
    }

    /// The applications' windows of the workspace shown, as stacked, the
    /// one the switcher previews above them, and the place a dragged window
    /// would go beneath it.
    fn place_desktop(&self, placed: &mut Vec<Placed>) {
        let active = self.management.workspaces.active();
        // A switcher of the shell's shows the choice itself.
        let switcher_shown = self
            .windows
            .iter()
            .any(|window| window.part == Some(ShellSurface::Switcher) && window.location.is_some());
        let preview = self.preview.as_ref().filter(|_| !switcher_shown);
        let previewed = |window: &&Window| preview == Some(&window.toplevel.wl_surface().id());
        let moving = self.moving_window();
        let windows = self
            .windows
            .iter()
            .filter(|window| window.is_shown_on(active) && !previewed(window))
            .chain(self.windows.iter().filter(previewed));
        for window in windows {
            if moving.as_ref() == Some(&window.toplevel.wl_surface().id()) {
                self.place_snap(placed);
            }
            self.place_with_popups(window, placed);
        }
    }

    /// `window` and its popups.
    fn place_with_popups(&self, window: &Window, placed: &mut Vec<Placed>) {
        let Some(at) = window.location else {
            return;
        };
        let root = window.toplevel.wl_surface();
        placed.push(Placed::Surface {
            root: root.clone(),
            at,
            clip: None,
            into: None,
        });
        placed.extend(self.popups.iter().filter_map(|popup| {
            let at = popup.location?;
            (self.window_under(&popup.popup).as_ref() == Some(root)).then(|| Placed::Surface {
                root: popup.popup.wl_surface().clone(),
                at,
                clip: Some(Rectangle::new(at, popup.size)),
                into: None,
            })
        }));
    }

    /// Where a window dragged to an edge would go: the accent colour, half
    /// seen through, with a border of it (`.tile-preview`).
    fn place_snap(&self, placed: &mut Vec<Placed>) {
        let Some(snap) = self.management.snap else {
            return;
        };
        let work = self.work_area();
        let half = work.size.width / 2;
        let rect = match snap {
            Snap::Maximise => work,
            Snap::Tile(Side::Left) => {
                Rectangle::new(work.location, Size::new(half, work.size.height))
            }
            Snap::Tile(Side::Right) => Rectangle::new(
                Point::new(work.location.x.saturating_add(half), work.location.y),
                Size::new(work.size.width - half, work.size.height),
            ),
        };
        placed.push(Placed::Fill {
            rect,
            colour: translucent(ACCENT, 0.5),
        });
        placed.extend(border(rect, 1, ACCENT));
    }

    /// The overview at `progress`: its colour, the workspace shown with its
    /// windows moving to their slots, and the strip of workspaces.
    fn place_overview(&self, progress: f64, placed: &mut Vec<Placed>) {
        let output = self.output_rect();
        placed.push(Placed::Fill {
            rect: output,
            colour: translucent(BACKDROP, progress),
        });
        let card = between(output, self.overview_card(), progress);
        placed.push(Placed::Fill {
            rect: card,
            colour: crate::paint::BACKGROUND,
        });
        let active = self.management.workspaces.active();
        let windows = self
            .windows
            .iter()
            .filter(|window| window.part.is_none() && window.workspace == active)
            .filter_map(|window| Some((window, window.location?)));
        for (window, at) in windows {
            let root = window.toplevel.wl_surface();
            let real = Rectangle::new(at, self.geometry(root).size);
            let slot = self.slot_of(&root.id()).unwrap_or(real);
            // A minimised window has no place of its own to move from.
            let from = if window.minimised { slot } else { real };
            placed.push(Placed::Surface {
                root: root.clone(),
                at,
                clip: None,
                into: Some(between(from, slot, progress)),
            });
        }
        if progress < 1.0 {
            return;
        }
        for (index, thumbnail) in self.thumbnails().into_iter().enumerate() {
            // A workspace shows the background, as the desktop does.
            placed.push(Placed::Fill {
                rect: thumbnail,
                colour: crate::paint::BACKGROUND,
            });
            let shown = self
                .windows
                .iter()
                .filter(|window| window.is_shown_on(index))
                .filter_map(|window| Some((window, window.location?)));
            for (window, at) in shown {
                let root = window.toplevel.wl_surface();
                let real = Rectangle::new(at, self.geometry(root).size);
                placed.push(Placed::Surface {
                    root: root.clone(),
                    at,
                    clip: Some(thumbnail),
                    into: Some(miniature(real, output, thumbnail)),
                });
            }
            if index == active {
                placed.extend(border(thumbnail, overview::INDICATOR_WIDTH, ACCENT));
            }
        }
    }

    /// Every surface and colour to draw, bottom to top: a surface with its
    /// texture, where it goes on the output in logical pixels, scaled to
    /// it, and the part of the output it may show on: the output, what of
    /// an overview's slot or thumbnail is on it, or, for a popup, what of
    /// its configured geometry grown by [`SHADOW`] is on it. What a client
    /// draws around a popup's geometry -- its shadow, and the outside of its
    /// rounded corners -- is drawn with it, as Mutter draws it: cut to the
    /// geometry, a popover's shadow stopped at a hard edge, and each corner
    /// showed a square of it (the live demo, 2026-12-21). Bounded, so that
    /// no client's menu covers another window further than its shadow
    /// reaches (D-8).
    pub fn visible(&self) -> impl Iterator<Item = Drawn<'_>> {
        let output = self.output_rect();
        self.placed()
            .into_iter()
            .flat_map(move |placed| -> Vec<Drawn<'_>> {
                match placed {
                    Placed::Fill { rect, colour } => vec![Drawn::Fill { rect, colour }],
                    Placed::Surface {
                        root,
                        at,
                        clip,
                        into,
                    } => {
                        let shown = match into {
                            None => clip.map(|clip| grown(clip, SHADOW)),
                            Some(into) => clip.or(Some(into)),
                        };
                        self.drawn_tree(&root, at, shown, into, output)
                    }
                }
            })
    }

    /// The textures of `root`'s tree, its window geometry's corner at `at`,
    /// shown inside `clip` on `output`, scaled so that the window geometry
    /// fills `into` where there is one.
    fn drawn_tree(
        &self,
        root: &WlSurface,
        at: Point<Logical>,
        clip: Option<Rectangle<Logical>>,
        into: Option<Rectangle<Logical>>,
        output: Rectangle<Logical>,
    ) -> Vec<Drawn<'_>> {
        // A clip off the output shows nothing: drawn into no room.
        let shown = clip
            .map_or(Some(output), |clip| clip.intersection(output))
            .unwrap_or_default();
        let geometry = self.geometry(root);
        let origin = Point::<Logical>::new(
            at.x.saturating_sub(geometry.location.x),
            at.y.saturating_sub(geometry.location.y),
        );
        let window = Rectangle::new(at, geometry.size);
        surface_tree(root)
            .into_iter()
            .filter_map(|(surface, offset)| {
                let (texture, size) = self.drawn(&surface)?;
                let natural = Rectangle::new(origin.offset(offset), size);
                let place = into.map_or(natural, |into| scaled(natural, window, into));
                Some(Drawn::Texture {
                    texture,
                    source: Rect::of(texture.size()),
                    place,
                    shown,
                })
            })
            .collect()
    }

    /// The pointer's image and where it goes, where it shows one: the
    /// surface its client set, or the theme's cursor.
    #[must_use]
    pub fn cursor(&self) -> Option<(&Texture, Rectangle<Logical>)> {
        self.pointer.drawn(|surface| self.drawn(surface))
    }

    /// The texture `surface` shows and its size in logical pixels: the
    /// texture's own size, since a buffer refused since leaves the pixels
    /// shown at the size they have.
    fn drawn(&self, surface: &WlSurface) -> Option<(&Texture, Size<Logical>)> {
        let content = self.contents.get(&surface.id())?;
        let texture = content.texture.as_ref()?;
        let size = texture.size();
        let scale = content.scale.max(1);
        Some((
            texture,
            Size::new(
                i32::try_from(size.width).unwrap_or(i32::MAX) / scale,
                i32::try_from(size.height).unwrap_or(i32::MAX) / scale,
            ),
        ))
    }

    /// The window geometry of `surface`: what the client set, held to its
    /// surfaces, or the whole surface where it set none.
    fn geometry(&self, surface: &WlSurface) -> Rectangle<Logical> {
        let size_of = |member: &WlSurface| {
            self.contents
                .get(&member.id())
                .map_or_else(Size::default, Content::logical_size)
        };
        let Some(set) = with_state(surface, |state| state.window_geometry).flatten() else {
            return Rectangle::from_size(size_of(surface));
        };
        // What the client set, held to its surfaces, as xdg-shell has it:
        // "clamped to the bounding rectangle of the combined geometry of
        // the surface of the xdg_surface and the associated subsurfaces".
        let mut extent = Rectangle::from_size(size_of(surface));
        for (member, offset) in surface_tree(surface) {
            extent = extent.union(Rectangle::new(offset, size_of(&member)));
        }
        set.intersection(extent).unwrap_or(extent)
    }

    fn window_of(&self, surface: &WlSurface) -> Option<usize> {
        self.windows
            .iter()
            .position(|window| window.toplevel.wl_surface() == surface)
    }
}

/// `colour` at `alpha`, its channels premultiplied, as the renderer blends.
#[must_use]
pub fn translucent(colour: Colour, alpha: f64) -> Colour {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "an alpha between 0 and 1, a channel's precision is enough"
    )]
    let alpha = alpha.clamp(0.0, 1.0) as f32;
    Colour {
        red: colour.red * alpha,
        green: colour.green * alpha,
        blue: colour.blue * alpha,
        alpha: colour.alpha * alpha,
    }
}

/// A border `width` wide inside `rect`, of `colour`: four rectangles.
fn border(rect: Rectangle<Logical>, width: i32, colour: Colour) -> [Placed; 4] {
    let (x, y) = (rect.location.x, rect.location.y);
    let (w, h) = (rect.size.width, rect.size.height);
    let fill = |x, y, width, height| Placed::Fill {
        rect: Rectangle::new(Point::new(x, y), Size::new(width, height)),
        colour,
    };
    [
        fill(x, y, w, width),
        fill(x, y + h - width, w, width),
        fill(x, y + width, width, h - 2 * width),
        fill(x + w - width, y + width, width, h - 2 * width),
    ]
}

/// `rectangle` grown by `margin` on every side.
fn grown(rectangle: Rectangle<Logical>, margin: i32) -> Rectangle<Logical> {
    let twice = margin.saturating_mul(2);
    Rectangle::new(
        Point::new(
            rectangle.location.x.saturating_sub(margin),
            rectangle.location.y.saturating_sub(margin),
        ),
        Size::new(
            rectangle.size.width.saturating_add(twice),
            rectangle.size.height.saturating_add(twice),
        ),
    )
}

/// The bytes `texture` holds.
fn texture_bytes(texture: &Texture) -> u64 {
    let size = texture.size();
    u64::from(size.width) * u64::from(size.height) * 4
}

/// Reads `buffer` into `content`'s texture: the damaged rows where the
/// texture has the buffer's size and format and holds the buffer before
/// it, the whole buffer otherwise. `holding` is what its client's textures
/// hold, kept up to date.
fn refresh(
    renderer: &mut Renderer,
    content: &mut Content,
    buffer: &WlBuffer,
    damage: Option<Rectangle<Buffer>>,
    rows: &mut Vec<u8>,
    holding: &mut u64,
) -> Result<(), Refused> {
    let layout = buffer
        .data::<shm::BufferData>()
        .ok_or(Refused::Foreign)?
        .layout();
    let format = Format::from_wl_shm(layout.format.into()).ok_or(Refused::Format)?;
    let size = atomos_graphics::Size {
        width: u32::try_from(layout.size.width).unwrap_or_default(),
        height: u32::try_from(layout.size.height).unwrap_or_default(),
    };
    let stride = usize::try_from(layout.stride).unwrap_or(usize::MAX);
    let largest = renderer.maximum_texture();
    if size.width > largest || size.height > largest {
        // Refused before a byte of it is read.
        return Err(Refused::Large { size, largest });
    }
    let row = usize::try_from(size.width)
        .unwrap_or(usize::MAX)
        .saturating_mul(format.bytes_per_pixel());
    if stride > row.saturating_add(STRIDE_PADDING) {
        return Err(Refused::Padded { stride, row });
    }
    let reusable = content
        .texture
        .as_ref()
        .filter(|texture| texture.size() == size && texture.format() == format)
        .filter(|_| content.refused.is_none());
    match (reusable, damage) {
        (Some(texture), Some(damage)) => {
            let (_, band) = shm::read_rows(buffer, Some(damage), rows)?;
            let region = Rect {
                x: damage.location.x,
                y: band.location.y,
                width: u32::try_from(damage.size.width).unwrap_or_default(),
                height: u32::try_from(damage.size.height).unwrap_or_default(),
            };
            renderer.update(texture, region, stride, rows)?;
        }
        (Some(_), None) => {}
        (None, _) => {
            let old = content.texture.as_ref().map_or(0, texture_bytes);
            let new = u64::from(size.width) * u64::from(size.height) * 4;
            if holding.saturating_sub(old).saturating_add(new) > TEXTURE_BYTES {
                return Err(Refused::Budget { held: *holding });
            }
            shm::read_rows(buffer, None, rows)?;
            content.texture = Some(renderer.upload(format, size, stride, rows)?);
            *holding = holding.saturating_sub(old).saturating_add(new);
        }
    }
    Ok(())
}

/// Why a buffer was not shown.
#[derive(Debug, thiserror::Error)]
enum Refused {
    /// It is no shared-memory buffer: dmabuf is not served yet.
    #[error("it is not a shared-memory buffer")]
    Foreign,
    /// It is larger than a texture GL takes.
    #[error("its size, {}x{}, is larger than the largest texture, {largest}", size.width, size.height)]
    Large {
        /// Its size.
        size: atomos_graphics::Size,
        /// The largest side of a texture.
        largest: u32,
    },
    /// Its rows hold more padding than a page.
    #[error("its stride, {stride} bytes, is longer than its row of {row} bytes and a page")]
    Padded {
        /// Its stride.
        stride: usize,
        /// The bytes of its pixels in a row.
        row: usize,
    },
    /// Its client's textures would hold more than a client may.
    #[error(
        "its client's textures hold {held} bytes, and a new one would pass the most a client may"
    )]
    Budget {
        /// What they hold.
        held: u64,
    },
    /// Its format is one the renderer does not draw.
    #[error("its format is not one the renderer draws")]
    Format,
    /// Its pixels could not be read.
    #[error(transparent)]
    Unreadable(#[from] shm::Unreadable),
    /// The renderer refused them.
    #[error(transparent)]
    Renderer(#[from] atomos_graphics::Error),
}

/// The damage of a commit in the buffer's pixels, as one rectangle that
/// holds all of it, inside the buffer.
fn buffer_damage(damage: &[Damage], size: Size<Buffer>, scale: i32) -> Option<Rectangle<Buffer>> {
    let whole = Rectangle::<Buffer>::from_size(size);
    damage
        .iter()
        .map(|damage| match damage {
            Damage::Buffer(rect) => *rect,
            Damage::Surface(rect) => Rectangle::new(
                Point::new(
                    rect.location.x.saturating_mul(scale),
                    rect.location.y.saturating_mul(scale),
                ),
                Size::new(
                    rect.size.width.saturating_mul(scale),
                    rect.size.height.saturating_mul(scale),
                ),
            ),
            Damage::Whole => whole,
        })
        .filter_map(|rect| rect.intersection(whole))
        .reduce(Rectangle::union)
}

impl CompositorHandler for Desktop {
    fn commit(&mut self, surface: &WlSurface) {
        // A surface is always the compositor's own here: the module calls
        // this for its own surfaces alone.
        let (buffer, releases, damage, scale, mut callbacks) = with_state(surface, |state| {
            (
                state.buffer.take(),
                mem::take(&mut state.release_callbacks),
                mem::take(&mut state.damage),
                state.buffer_scale,
                mem::take(&mut state.frame_callbacks),
            )
        })
        .unwrap_or_default();
        // A committing surface's client is alive; the key holds it as the
        // module hands it.
        let client = surface.client().map(|client| client.id());
        let held = self.held.entry(client.clone()).or_default();
        let room = HELD_CALLBACKS.saturating_sub(*held);
        let now = callback_time(self.dispatched_us);
        for callback in callbacks.drain(room.min(callbacks.len())..) {
            callback.done(now);
        }
        *held += callbacks.len();
        self.callbacks.append(&mut callbacks);
        // This commit unmaps a window that showed a buffer: Mutter answers
        // the commit after it, not this one.
        let unmapping = matches!(buffer, Some(BufferAssignment::Removed))
            && self
                .window_of(surface)
                .is_some_and(|index| self.windows[index].location.is_some());
        let content = self.contents.entry(surface.id()).or_default();
        content.scale = scale;
        content.client = client;
        let layout = Layout::of(surface, scale);
        if layout != content.layout {
            // A subsurface moved, restacked or went, or the geometry or
            // scale changed: the screen changes without a buffer.
            content.layout = layout;
            self.damaged = true;
        }
        match buffer {
            Some(BufferAssignment::New(buffer)) => {
                let size = buffer
                    .data::<shm::BufferData>()
                    .map_or_else(Size::default, |data| data.layout().size);
                let fresh = buffer_damage(&damage, size, scale.max(1));
                content.damage = if size == content.size {
                    match (content.damage, fresh) {
                        (Some(old), Some(new)) => Some(old.union(new)),
                        (old, new) => old.or(new),
                    }
                } else {
                    // A buffer of another size than the last is new
                    // throughout, whatever its client said was damaged.
                    Some(Rectangle::from_size(size))
                };
                content.size = size;
                // Never read for its commit: done with, and released where
                // this commit attached another buffer.
                if let Some(replaced) = content.pending.take() {
                    replaced.superseded_by(Some(&buffer));
                }
                content.pending = Some(Attached::new(buffer, releases));
                self.damaged = true;
            }
            Some(BufferAssignment::Removed) => {
                if let Some(replaced) = content.pending.take() {
                    replaced.release();
                }
                content.texture = None;
                content.damage = None;
                content.size = Size::default();
                self.damaged = true;
            }
            None => {}
        }
        if role(surface) == Some(Role::XdgToplevel)
            && let Some(index) = self.window_of(surface)
        {
            let toplevel = &self.windows[index].toplevel;
            let mapped = toplevel.is_mapped();
            if !toplevel.is_configure_sent() && !unmapping {
                // A new window, or one that unmapped and starts again with
                // the commit after the one that took its buffer away.
                self.configure_first(index);
            }
            let placed = self.windows[index].location.is_some();
            if mapped && !placed {
                self.window_mapped(index, &surface.id());
            } else if !mapped && placed {
                self.damaged = true;
                let parent = self.windows[index].toplevel.parent();
                let gone = focus::Gone::of(&mut self.windows[index]);
                self.window_gone(&gone, parent.as_ref());
            } else if mapped {
                self.window_committed(index);
            }
        }
        match role(surface) {
            Some(Role::XdgPopup) => self.popup_committed(surface),
            Some(Role::Cursor) => {
                let delta = with_state(surface, |state| state.buffer_delta.take()).flatten();
                self.cursor_committed(surface, delta);
            }
            _ => {}
        }
        if self.damaged {
            // What is under the pointer may have moved with what was drawn.
            self.pointer.stale = true;
        }
    }

    fn subsurface_destroyed(&mut self, surface: &WlSurface) {
        // It left its parent's tree: what was drawn of it goes.
        self.damaged |= self.contents.contains_key(&surface.id());
    }

    fn destroyed(&mut self, surface: &WlSurface) {
        self.pointer_lost(surface);
        if let Some(content) = self.contents.remove(&surface.id()) {
            if let Some(unread) = content.pending {
                // Its client may keep the buffer, and reuse it.
                unread.release();
            }
            // Its pixels go, and its subsurfaces' with it from the tree.
            self.damaged |= content.texture.is_some() || content.layout.tree.len() > 1;
        }
    }
}

impl DataDeviceHandler for Desktop {}

impl XdgShellHandler for Desktop {
    fn xdg_shell_state(&mut self) -> &mut XdgShellState {
        &mut self.xdg
    }

    fn new_toplevel(&mut self, toplevel: ToplevelSurface) {
        let part = self.part_of(&toplevel);
        self.windows.push(Window::new(toplevel, part));
    }

    fn new_popup(&mut self, popup: PopupSurface) {
        self.popup_made(popup);
    }

    fn popup_destroyed(&mut self, popup: PopupSurface) {
        self.popup_gone(&popup);
    }

    fn popup_repositioned(&mut self, popup: PopupSurface) {
        self.configure_popup(&popup);
    }

    fn popup_grab(&mut self, popup: PopupSurface, serial: Serial) {
        self.grant_grab(&popup, serial);
    }

    fn window_request(&mut self, toplevel: ToplevelSurface, request: WindowRequest) {
        let id = toplevel.wl_surface().id();
        let mode = self.index_of(&id).map(|index| self.windows[index].mode);
        let laid_out = match Answer::to(&request) {
            Answer::Move(serial) => {
                self.start_move(toplevel.wl_surface(), serial);
                return;
            }
            Answer::Resize(serial, edges) => {
                self.start_resize(toplevel.wl_surface(), serial, edges);
                return;
            }
            Answer::Minimise => {
                self.minimise(&id);
                return;
            }
            Answer::Ignored => return,
            Answer::Maximise => self.set_mode(&id, Mode::Maximised),
            Answer::Unmaximise => {
                mode == Some(Mode::Maximised) && self.set_mode(&id, Mode::Floating)
            }
            Answer::Fullscreen(full) => self.set_fullscreen(&id, full),
        };
        // A request xdg-shell answers with a configure that changes nothing
        // is answered with the window's state as it is; before its first
        // configure, the first configure answers it.
        if !laid_out && toplevel.is_configure_sent() {
            let _serial = toplevel.send_configure();
        }
    }

    fn acts_on(&self, request: &WindowRequest) -> bool {
        Answer::to(request) != Answer::Ignored
    }

    fn toplevel_destroyed(&mut self, toplevel: ToplevelSurface) {
        let mut gone = Vec::new();
        self.windows.retain_mut(|window| {
            let kept = window.toplevel != toplevel;
            if !kept {
                gone.push((window.location.is_some(), focus::Gone::of(window)));
            }
            kept
        });
        for (shown, gone) in gone {
            self.damaged |= shown;
            self.window_gone(&gone, toplevel.parent().as_ref());
        }
    }
}

/// What the desktop does with a window's request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// The window follows the pointer, for the press of the serial.
    Move(Serial),
    /// The window is resized by the pointer from the edges.
    Resize(Serial, xdg_toplevel::ResizeEdge),
    /// The window is hidden until asked for.
    Minimise,
    /// The window fills the work area.
    Maximise,
    /// A maximised window floats again.
    Unmaximise,
    /// The window enters full screen, or leaves it.
    Fullscreen(bool),
    /// Nothing.
    Ignored,
}

impl Answer {
    /// The answer to `request`: the one place that decides what the
    /// desktop does when a window asks, and so what a window is told it
    /// may ask ([`XdgShellHandler::acts_on`]).
    fn to(request: &WindowRequest) -> Self {
        match *request {
            WindowRequest::Move(serial) => Self::Move(serial),
            WindowRequest::Resize(serial, edges) => Self::Resize(serial, edges),
            WindowRequest::Minimise => Self::Minimise,
            WindowRequest::Maximise => Self::Maximise,
            WindowRequest::Unmaximise => Self::Unmaximise,
            WindowRequest::Fullscreen => Self::Fullscreen(true),
            WindowRequest::Unfullscreen => Self::Fullscreen(false),
            // The window menu comes with the shell's own menu.
            WindowRequest::WindowMenu(..) => Self::Ignored,
        }
    }
}

impl SeatHandler for Desktop {
    fn cursor_image(&mut self, image: CursorImage) {
        self.set_cursor(image);
    }
}

delegate_compositor!(Desktop);
delegate_shm!(Desktop);
delegate_output!(Desktop);
delegate_xdg_shell!(Desktop);
delegate_data_device!(Desktop);
delegate_seat!(Desktop);
delegate_text_input!(Desktop);
delegate_input_method!(Desktop);
delegate_virtual_keyboard!(Desktop);

#[cfg(test)]
mod tests {
    use atomos_wayland::compositor::Damage;
    use atomos_wayland::geometry::{Point, Rectangle, Size};

    use super::{buffer_damage, grown};

    #[test]
    fn a_rectangle_grows_by_its_margin_on_every_side_and_saturates() {
        let menu = Rectangle::new(Point::new(10, 20), Size::new(40, 30));
        assert_eq!(
            grown(menu, 5),
            Rectangle::new(Point::new(5, 15), Size::new(50, 40))
        );
        let far = Rectangle::new(Point::new(i32::MIN, 0), Size::new(i32::MAX, 1));
        let huge = grown(far, 32);
        assert_eq!(huge.location.x, i32::MIN);
        assert_eq!(huge.size.width, i32::MAX);
    }

    #[test]
    fn damage_is_bounded_and_kept_inside_the_buffer() {
        let size = Size::new(100, 50);
        assert_eq!(buffer_damage(&[], size, 1), None);
        let surface = Damage::Surface(Rectangle::new(Point::new(10, 10), Size::new(5, 5)));
        assert_eq!(
            buffer_damage(&[surface], size, 2),
            Some(Rectangle::new(Point::new(20, 20), Size::new(10, 10)))
        );
        let buffer = Damage::Buffer(Rectangle::new(Point::new(90, 40), Size::new(50, 50)));
        assert_eq!(
            buffer_damage(&[buffer], size, 1),
            Some(Rectangle::new(Point::new(90, 40), Size::new(10, 10)))
        );
        assert_eq!(
            buffer_damage(&[buffer, Damage::Whole], size, 1),
            Some(Rectangle::from_size(size))
        );
        let outside = Damage::Buffer(Rectangle::new(Point::new(200, 200), Size::new(5, 5)));
        assert_eq!(buffer_damage(&[outside], size, 1), None);
    }
}

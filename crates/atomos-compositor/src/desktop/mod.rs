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
//! size as its bounds, is centred on the output when it maps (Mutter's
//! `center-new-windows`), stacked above the others, given the focus and
//! told it is activated; the window clicked is focused and raised, and a window
//! that goes hands the focus to its parent or to the window used before it
//! (`focus`). The pointer's focus is the surface under it, held by the
//! surface a button was pressed on until the last button is let go, and a
//! window moves with the pointer while its client asks or Super is held
//! (`pointer`). While the session is away from the front of its seat, no
//! client has the keyboard or the pointer (`focus`). Popups are placed
//! against their parent and kept on the output, stacked directly above
//! their window, drawn with a bounded margin around the geometry they were
//! configured with -- the shadow and the rounded corners a client draws
//! there, as Mutter draws a popup -- but picked only inside it, and
//! dismissed with a parent no longer shown; a popup that grabs is dismissed
//! by a click outside its client (`popup`). Resizing and maximising come
//! with the shell (`docs/desktop/ports/compositor.md`).

mod focus;
mod pointer;
mod popup;

use std::collections::HashMap;
use std::mem;
use std::sync::Arc;

use atomos_graphics::{Colour, Format, Rect, Renderer, Texture};
use atomos_journal::Priority;
use atomos_wayland::compositor::{
    BufferAssignment, CompositorHandler, CompositorState, Damage, Role, layers, role, surface_tree,
    with_state,
};
use atomos_wayland::data_device::{DataDeviceHandler, DataDeviceState};
use atomos_wayland::geometry::{Buffer, Logical, Point, Rectangle, Size};
use atomos_wayland::output::Output;
use atomos_wayland::seat::{CursorImage, KeymapFile, Repeat, SeatHandler, SeatState};
use atomos_wayland::serial::{Serial, SerialCounter};
use atomos_wayland::shm::{self, ShmState};
use atomos_wayland::xdg::{
    PopupSurface, ToplevelSurface, WindowRequest, XdgShellHandler, XdgShellState,
};
use atomos_wayland::{
    delegate_compositor, delegate_data_device, delegate_output, delegate_seat, delegate_shm,
    delegate_xdg_shell,
};
use wayland_server::backend::{ClientId, ObjectId};
use wayland_server::protocol::wl_buffer::WlBuffer;
use wayland_server::protocol::wl_callback::WlCallback;
use wayland_server::protocol::wl_surface::WlSurface;
use wayland_server::{DisplayHandle, Resource};

use crate::cursor;
use crate::time::callback_time;
use pointer::Pointer;

pub use popup::Popup;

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

/// One window: its toplevel, and where its window geometry's corner is on
/// the output, once it is mapped.
#[derive(Debug)]
pub struct Window {
    /// The toplevel.
    pub toplevel: ToplevelSurface,
    /// Its place, once mapped.
    pub location: Option<Point<Logical>>,
}

/// A surface's pixels: the buffer committed last and not read yet, the
/// damage since the last read, and the texture the frame draws.
#[derive(Debug, Default)]
struct Content {
    pending: Option<WlBuffer>,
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
    /// A capture's flash over the scene, its area and its colour in the
    /// frame to draw ([`crate::capture::Flash`]).
    flash: Option<(Rect, Colour)>,
    /// When the clients' requests now read were read, in microseconds of
    /// `CLOCK_MONOTONIC`: the time a frame callback answered at once says.
    pub(crate) dispatched_us: i64,
}

impl Desktop {
    /// The globals made on `display`, `output` shown to clients, and a seat
    /// whose keyboard has `keymap`. The pointer shows the theme's cursor
    /// ([`cursor::load`]); where it cannot be had, that is said, and the
    /// pointer shows only what clients set.
    #[must_use]
    pub fn new(display: &DisplayHandle, output: Output, keymap: KeymapFile) -> Self {
        let serials = Arc::new(SerialCounter::new());
        let _output = output.create_global::<Self>(display);
        let _compositor = CompositorState::new::<Self>(display).compositor_global();
        let _shm = ShmState::new::<Self>(display).global();
        // GTK 4 asks for a data device manager before it shows a window; a
        // selection is offered once the clipboard is served (D-10).
        let _data_device = DataDeviceState::new::<Self>(display).global();
        let mut said = Vec::new();
        let image = cursor::load()
            .map_err(|error| {
                said.push((
                    Priority::Warning,
                    format!(
                        "the pointer has no image of its own: {}",
                        atomos_journal::said(&error)
                    ),
                ));
            })
            .ok();
        let size = output.state().mode.size;
        Self {
            xdg: XdgShellState::new::<Self>(display, Arc::clone(&serials)),
            seat: SeatState::new::<Self>(display, SEAT, keymap, REPEAT, serials),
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
            .map(|(surface, ..)| surface)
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
            match refresh(renderer, content, &buffer, damage, &mut rows, holding) {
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
        self.damaged = false;
    }

    /// Every root surface shown, bottom to top, with where its window
    /// geometry's corner is and, for a popup, the geometry it was configured
    /// with, outside which it takes no input: the windows
    /// as they are stacked, the one the switcher chooses above them, each
    /// directly followed by its popups, a child above its parent -- as
    /// Mutter stacks a popup in its window's layer, so that a window above
    /// covers its menus too.
    fn placed(&self) -> Vec<(WlSurface, Point<Logical>, Option<Rectangle<Logical>>)> {
        let previewed =
            |window: &&Window| self.preview.as_ref() == Some(&window.toplevel.wl_surface().id());
        let mut placed = Vec::new();
        let windows = self
            .windows
            .iter()
            .filter(|window| !previewed(window))
            .chain(self.windows.iter().filter(previewed));
        for window in windows {
            let Some(at) = window.location else {
                continue;
            };
            let root = window.toplevel.wl_surface();
            placed.push((root.clone(), at, None));
            placed.extend(self.popups.iter().filter_map(|popup| {
                let at = popup.location?;
                (self.window_under(&popup.popup).as_ref() == Some(root)).then(|| {
                    (
                        popup.popup.wl_surface().clone(),
                        at,
                        Some(Rectangle::new(at, popup.size)),
                    )
                })
            }));
        }
        placed
    }

    /// Every surface to draw, bottom to top, with its texture, where it
    /// goes on the output in logical pixels, and the part of the output it
    /// may show on: the output, or, for a popup, what of its configured
    /// geometry grown by [`SHADOW`] is on it. What a client draws around a
    /// popup's geometry -- its shadow, and the outside of its rounded
    /// corners -- is drawn with it, as Mutter draws it: cut to the geometry,
    /// a popover's shadow stopped at a hard edge, and each corner showed a
    /// square of it (the live demo, 2026-12-21). Bounded, so that no
    /// client's menu covers another window further than its shadow reaches
    /// (D-8).
    pub fn visible(
        &self,
    ) -> impl Iterator<Item = (&Texture, Rectangle<Logical>, Rectangle<Logical>)> {
        let mode = self.output.state().mode.size;
        let output = Rectangle::from_size(Size::new(mode.width, mode.height));
        self.placed()
            .into_iter()
            .filter_map(move |(root, at, clip)| {
                let shown = clip.map_or(Some(output), |clip| {
                    grown(clip, SHADOW).intersection(output)
                })?;
                Some((root, at, shown))
            })
            .flat_map(move |(root, at, shown)| {
                let corner = self.geometry(&root).location;
                let origin = Point::<Logical>::new(
                    at.x.saturating_sub(corner.x),
                    at.y.saturating_sub(corner.y),
                );
                surface_tree(&root)
                    .into_iter()
                    .filter_map(move |(surface, offset)| {
                        let (texture, size) = self.drawn(&surface)?;
                        Some((texture, Rectangle::new(origin.offset(offset), size), shown))
                    })
            })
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

    /// The window geometry of `surface`: what the client set, or the
    /// whole surface where it set none.
    fn geometry(&self, surface: &WlSurface) -> Rectangle<Logical> {
        with_state(surface, |state| state.window_geometry)
            .flatten()
            .unwrap_or_else(|| {
                let size = self
                    .contents
                    .get(&surface.id())
                    .map_or_else(Size::default, Content::logical_size);
                Rectangle::from_size(size)
            })
    }

    fn window_of(&self, surface: &WlSurface) -> Option<usize> {
        self.windows
            .iter()
            .position(|window| window.toplevel.wl_surface() == surface)
    }

    /// The first configure of a window: the output's size as its bounds.
    /// It is told it is activated once it is shown and focused, as Mutter
    /// tells a window that has the focus, not one that will.
    fn configure_first(toplevel: &ToplevelSurface, bounds: Size<Logical>) {
        toplevel.with_pending(|pending| {
            pending.bounds = Some(bounds);
        });
        let _serial = toplevel.send_configure();
    }

    /// Centres the window at `index`, whose surface is `surface`, on the
    /// output.
    fn place(&mut self, index: usize, surface: &WlSurface) {
        let mode = self.output.state().mode.size;
        let geometry = self.geometry(surface);
        self.windows[index].location = Some(Point::new(
            (mode.width - geometry.size.width) / 2,
            (mode.height - geometry.size.height) / 2,
        ));
    }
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
        let (buffer, damage, scale, mut callbacks) = with_state(surface, |state| {
            (
                state.buffer.take(),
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
                if let Some(replaced) = content.pending.replace(buffer.clone())
                    && replaced != buffer
                {
                    // Never read: its client may reuse it.
                    replaced.release();
                }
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
                let mode = self.output.state().mode.size;
                Self::configure_first(toplevel, Size::new(mode.width, mode.height));
            }
            let placed = self.windows[index].location.is_some();
            if mapped && !placed {
                self.place(index, surface);
                self.damaged = true;
                // Mutter's `smart` focus gives a new window the focus.
                self.activate(&surface.id());
            } else if !mapped && placed {
                self.windows[index].location = None;
                self.damaged = true;
                let parent = self.windows[index].toplevel.parent();
                self.window_gone(&surface.id(), parent.as_ref());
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
        self.windows.push(Window {
            toplevel,
            location: None,
        });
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
        // A request xdg-shell answers with a configure is answered with
        // the window's state as it is: maximising, full screen and their
        // undoing come with the shell. Minimising needs no answer, and
        // resizing and the window menu come with the shell too.
        // Before its first configure, the first configure answers it.
        if let WindowRequest::Move(serial) = request {
            self.start_move(toplevel.wl_surface(), serial);
        } else if toplevel.is_configure_sent()
            && matches!(
                request,
                WindowRequest::Maximise
                    | WindowRequest::Unmaximise
                    | WindowRequest::Fullscreen
                    | WindowRequest::Unfullscreen
            )
        {
            let _serial = toplevel.send_configure();
        }
    }

    fn toplevel_destroyed(&mut self, toplevel: ToplevelSurface) {
        let before = self.windows.len();
        self.windows.retain(|window| window.toplevel != toplevel);
        self.damaged |= self.windows.len() != before;
        self.window_gone(&toplevel.wl_surface().id(), toplevel.parent().as_ref());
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

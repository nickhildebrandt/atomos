// SPDX-License-Identifier: Apache-2.0

//! wlr-layer-shell (`zwlr_layer_shell_v1`, version 5): surfaces on the
//! output's layers -- background, bottom, top and overlay -- anchored to
//! its edges, with margins, an exclusive zone that keeps windows clear of
//! them, and a say in the keyboard's focus. What a bar, a dock, a wallpaper
//! or a notification is drawn as, in shells built on it.
//!
//! The global is privileged ([`crate::access`]): only the roles
//! [`crate::access::ROLES`] gives [`Privilege::LayerShell`] see it, and a
//! public or sandboxed client that binds it by name is ended by the
//! backend.
//!
//! The handshake is xdg-shell's: the client makes the layer surface of a
//! surface with no buffer, sets its state, commits without a buffer, and
//! waits; the compositor arranges it ([`arrange()`]) and sends a configure
//! with its size ([`LayerSurface::send_configure`]); the client
//! acknowledges it and commits a buffer. A buffer before an acknowledged
//! configure is the protocol error `invalid_surface_state`, and a surface
//! that removes its buffer is unmapped and starts again. The layer
//! surface's state is double-buffered: each request changes the pending
//! state, which a commit checks -- a size of nought needs both anchors of
//! its axis, an exclusive edge must be an anchor -- and applies.
//!
//! An `xdg_popup` made with no parent is given a layer surface as its
//! parent by `get_popup` before its first commit: the bar's menus.
//!
//! Written for atomos from the protocol's text, with wlroots'
//! `types/wlr_layer_shell_v1.c` and sway's arrangement as the reference of
//! what clients rely on; Smithay's module was not taken.

mod arrange;
mod shell;
mod surface;

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use atomos_wayland_protocols::wayland::server::wl_output::WlOutput;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_protocols::wlr_layer_shell::server::{
    zwlr_layer_shell_v1, zwlr_layer_surface_v1,
};
use wayland_server::backend::GlobalId;
use wayland_server::{DisplayHandle, GlobalDispatch, Resource, WEnum};
use zwlr_layer_shell_v1::ZwlrLayerShellV1;
use zwlr_layer_surface_v1::ZwlrLayerSurfaceV1;

use crate::access::Privilege;
use crate::compositor::{BufferAssignment, with_inner};
use crate::geometry::{Logical, Size};
use crate::locking::locked;
use crate::quota;
use crate::serial::{Serial, SerialCounter};
use crate::xdg::PopupSurface;

pub use arrange::{Arranged, Arrangement, arrange, exclusive_edge};
pub use surface::LayerSurfaceData;
// The protocol's anchor edges, for the crate's own readers alone: the
// protocol's types are not re-exported (decision 0112).
pub(crate) use zwlr_layer_surface_v1::Anchor;

/// The version of `zwlr_layer_shell_v1` served: 5, with the exclusive edge.
pub const LAYER_SHELL_VERSION: u32 = 5;

/// One of the output's layers, bottom-most first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Layer {
    /// Beneath everything: a wallpaper.
    Background,
    /// Above the background, beneath the windows.
    Bottom,
    /// Above the windows: a bar, a notification.
    #[default]
    Top,
    /// Above everything, full-screen windows among it.
    Overlay,
}

impl Layer {
    /// The layer the protocol's value names, known to the bindings or not.
    fn from_wire(layer: WEnum<zwlr_layer_shell_v1::Layer>) -> Option<Self> {
        match u32::from(layer) {
            0 => Some(Self::Background),
            1 => Some(Self::Bottom),
            2 => Some(Self::Top),
            3 => Some(Self::Overlay),
            _ => None,
        }
    }
}

/// How a layer surface takes the keyboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum KeyboardInteractivity {
    /// Never: the default.
    #[default]
    None,
    /// Always, while it is the top-most such surface of the top or overlay
    /// layer: a lock screen, a prompt.
    Exclusive,
    /// As a window takes it, by the person's choice (version 4).
    OnDemand,
}

/// A layer surface's distance from each edge it is anchored to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Margins {
    /// From the top edge.
    pub top: i32,
    /// From the right edge.
    pub right: i32,
    /// From the bottom edge.
    pub bottom: i32,
    /// From the left edge.
    pub left: i32,
}

/// A layer surface's double-buffered state, as its client set it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayerState {
    /// The layer it is on.
    pub layer: Layer,
    /// The edges it is anchored to.
    pub anchor: Anchor,
    /// The size it asks for; nought on an axis the compositor chooses.
    pub size: Size<Logical>,
    /// Its exclusive zone: positive takes room from windows, nought moves
    /// for other zones, negative is placed over them.
    pub exclusive_zone: i32,
    /// The edge its zone applies to, where it set one (version 5).
    pub exclusive_edge: Option<Anchor>,
    /// Its margins.
    pub margins: Margins,
    /// How it takes the keyboard.
    pub keyboard_interactivity: KeyboardInteractivity,
}

impl LayerState {
    /// The state a new layer surface on `layer` starts with.
    const fn on(layer: Layer) -> Self {
        Self {
            layer,
            anchor: Anchor::empty(),
            size: Size::new(0, 0),
            exclusive_zone: 0,
            exclusive_edge: None,
            margins: Margins {
                top: 0,
                right: 0,
                bottom: 0,
                left: 0,
            },
            keyboard_interactivity: KeyboardInteractivity::None,
        }
    }

    /// What [`arrange()`] reads of it.
    #[must_use]
    pub const fn arrangement(&self) -> Arrangement {
        Arrangement {
            layer: self.layer,
            anchor: self.anchor,
            size: self.size,
            margins: self.margins,
            exclusive_zone: self.exclusive_zone,
            exclusive_edge: self.exclusive_edge,
        }
    }
}

/// The `zwlr_layer_shell_v1` global, and the layer surfaces alive.
#[derive(Debug)]
pub struct LayerShellState {
    global: GlobalId,
    serials: Arc<SerialCounter>,
    surfaces: Vec<LayerSurface>,
}

impl LayerShellState {
    /// The global, made on `display` and seen only by the roles given
    /// [`Privilege::LayerShell`]; its configures take their serials from
    /// `serials`, the compositor's one counter.
    pub fn new<D>(display: &DisplayHandle, serials: Arc<SerialCounter>) -> Self
    where
        D: GlobalDispatch<ZwlrLayerShellV1, ()> + 'static,
    {
        Self {
            global: display.create_global::<D, ZwlrLayerShellV1, ()>(LAYER_SHELL_VERSION, ()),
            serials,
            surfaces: Vec::new(),
        }
    }

    /// The global.
    #[must_use]
    pub fn global(&self) -> GlobalId {
        self.global.clone()
    }

    /// The layer surfaces alive, oldest first.
    #[must_use]
    pub fn surfaces(&self) -> &[LayerSurface] {
        &self.surfaces
    }
}

/// The privilege the global is seen by.
pub(crate) const PRIVILEGE: Privilege = Privilege::LayerShell;

/// What the compositor is told by layer-shell.
pub trait LayerShellHandler {
    /// The module's state.
    fn layer_shell_state(&mut self) -> &mut LayerShellState;

    /// A layer surface was made; it is configured once its first commit
    /// came ([`LayerSurface::is_configure_sent`]), and mapped once it then
    /// commits a buffer.
    fn new_layer_surface(&mut self, surface: LayerSurface);

    /// A layer surface's role object was destroyed: it is no longer shown.
    fn layer_surface_destroyed(&mut self, surface: LayerSurface) {
        let _ = surface;
    }

    /// A popup was given `parent` as its parent (`get_popup`): it is placed
    /// against the layer surface once it commits.
    fn layer_popup(&mut self, parent: LayerSurface, popup: PopupSurface) {
        let _ = (parent, popup);
    }
}

/// A layer surface's role state, held by its surface.
#[derive(Debug)]
pub(crate) struct LayerRole {
    /// The role object.
    pub(crate) resource: ZwlrLayerSurfaceV1,
    /// Its state, shared with the role object's data.
    pub(crate) inner: Arc<Mutex<LayerInner>>,
}

/// How far a layer surface's handshake came, each stage after the one
/// before: a removed buffer takes it back to the first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Stage {
    /// No configure sent.
    Unconfigured,
    /// A configure sent, none acknowledged.
    ConfigureSent,
    /// A configure acknowledged: a buffer may come.
    Configured,
    /// A buffer shown.
    Mapped,
}

/// What [`LayerRole`] guards.
#[derive(Debug)]
pub(crate) struct LayerInner {
    /// Whether the role object lives.
    pub(crate) alive: bool,
    pub(crate) namespace: String,
    pub(crate) output: Option<WlOutput>,
    /// What the requests set since the last commit.
    pub(crate) pending: LayerState,
    /// What the last commit applied.
    pub(crate) current: LayerState,
    /// Configures sent and not yet acknowledged, oldest first.
    pub(crate) sent: VecDeque<(Serial, Size<Logical>)>,
    /// The configure last acknowledged.
    pub(crate) acknowledged: Option<Size<Logical>>,
    /// How far the handshake came since the surface was last unmapped.
    pub(crate) stage: Stage,
    /// Whether the client was told the surface is closed.
    pub(crate) closed: bool,
}

/// The layer-shell state of `surface`, where it has one.
pub(crate) fn role_state(surface: &WlSurface) -> Option<Arc<LayerRole>> {
    with_inner(surface, |inner| inner.layer.clone()).flatten()
}

/// What layer-shell checks before a surface's commit, and the pending state
/// it then applies: a size of nought only with both anchors of its axis, an
/// exclusive edge only among the anchors, a buffer only after a configure
/// was acknowledged; a removed buffer unmaps the surface, and it starts
/// again. Returns whether the commit goes ahead; where it does not, the
/// client was told why.
pub(crate) fn pre_commit(surface: &WlSurface) -> bool {
    let Some(role) = role_state(surface) else {
        return true;
    };
    let assignment = with_inner(surface, |inner| inner.pending.buffer.clone()).flatten();
    let mut inner = locked(&role.inner);
    let pending = inner.pending;
    let fail = |error: zwlr_layer_surface_v1::Error, why: &str| {
        role.resource.post_error(error, why.to_owned());
        false
    };
    let sides = Anchor::LEFT | Anchor::RIGHT;
    let ends = Anchor::TOP | Anchor::BOTTOM;
    if (pending.size.width == 0 && !pending.anchor.contains(sides))
        || (pending.size.height == 0 && !pending.anchor.contains(ends))
    {
        return fail(
            zwlr_layer_surface_v1::Error::InvalidSize,
            "a width or height of nought needs the anchors of both its edges",
        );
    }
    if let Some(edge) = pending.exclusive_edge
        && !pending.anchor.contains(edge)
    {
        return fail(
            zwlr_layer_surface_v1::Error::InvalidExclusiveEdge,
            "the exclusive edge is not one the surface is anchored to",
        );
    }
    match assignment {
        Some(BufferAssignment::New(_)) if inner.stage < Stage::Configured => {
            return fail(
                zwlr_layer_surface_v1::Error::InvalidSurfaceState,
                "a buffer was committed before the first configure was acknowledged",
            );
        }
        Some(BufferAssignment::New(_)) => inner.stage = Stage::Mapped,
        Some(BufferAssignment::Removed) => inner.stage = Stage::Unconfigured,
        None => {}
    }
    inner.current = pending;
    true
}

/// A layer surface, as the compositor holds it: a handle; a clone is the
/// same surface.
#[derive(Debug, Clone)]
pub struct LayerSurface {
    surface: WlSurface,
    role: Arc<LayerRole>,
    serials: Arc<SerialCounter>,
}

impl PartialEq for LayerSurface {
    fn eq(&self, other: &Self) -> bool {
        self.surface == other.surface
    }
}

impl LayerSurface {
    /// Its surface.
    #[must_use]
    pub fn wl_surface(&self) -> &WlSurface {
        &self.surface
    }

    /// What its client said it is for, cut to
    /// [`quota::LAYER_NAMESPACE_BYTES`].
    #[must_use]
    pub fn namespace(&self) -> String {
        locked(&self.role.inner).namespace.clone()
    }

    /// The output its client asked for; the compositor's choice where
    /// `None`.
    #[must_use]
    pub fn output(&self) -> Option<WlOutput> {
        locked(&self.role.inner).output.clone()
    }

    /// Its state as the last commit applied it.
    #[must_use]
    pub fn current(&self) -> LayerState {
        locked(&self.role.inner).current
    }

    /// Whether its first configure was sent: it is to be configured after
    /// its first commit, and again after it unmaps itself.
    #[must_use]
    pub fn is_configure_sent(&self) -> bool {
        locked(&self.role.inner).stage > Stage::Unconfigured
    }

    /// Whether it shows a buffer.
    #[must_use]
    pub fn is_mapped(&self) -> bool {
        locked(&self.role.inner).stage == Stage::Mapped
    }

    /// The size of the configure its client last acknowledged.
    #[must_use]
    pub fn acknowledged(&self) -> Option<Size<Logical>> {
        locked(&self.role.inner).acknowledged
    }

    /// Sends `size` as a configure, and returns its serial; the oldest
    /// unanswered configure is forgotten past [`quota::PENDING_CONFIGURES`].
    /// `None` once the role object is gone or the surface was closed.
    #[must_use]
    pub fn send_configure(&self, size: Size<Logical>) -> Option<Serial> {
        let mut inner = locked(&self.role.inner);
        if inner.closed || !inner.alive {
            return None;
        }
        let resource = &self.role.resource;
        let serial = self.serials.next_serial();
        let dimension = |value: i32| u32::try_from(value).unwrap_or(0);
        resource.configure(serial.into(), dimension(size.width), dimension(size.height));
        inner.sent.push_back((serial, size));
        if inner.sent.len() > quota::PENDING_CONFIGURES {
            inner.sent.pop_front();
        }
        inner.stage = inner.stage.max(Stage::ConfigureSent);
        Some(serial)
    }

    /// Tells the client the surface will no longer be shown: its output is
    /// gone, or the person closed it. What it commits after is ignored.
    pub fn send_closed(&self) {
        let mut inner = locked(&self.role.inner);
        if inner.alive && !inner.closed {
            inner.closed = true;
            inner.stage = inner.stage.min(Stage::Configured);
            self.role.resource.closed();
        }
    }

    /// Whether it was closed.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        locked(&self.role.inner).closed
    }

    /// Whether its surface and role object still live.
    #[must_use]
    pub fn is_alive(&self) -> bool {
        crate::compositor::is_alive(&self.surface) && locked(&self.role.inner).alive
    }

    /// The layer surface `surface` is, where it is one.
    fn of(surface: &WlSurface, serials: Arc<SerialCounter>) -> Option<Self> {
        let role = role_state(surface)?;
        Some(Self {
            surface: surface.clone(),
            role,
            serials,
        })
    }
}

impl LayerShellState {
    /// The handle of the layer surface `surface` is, with this state's
    /// counter of serials, where it is one alive.
    #[must_use]
    pub fn layer_surface(&self, surface: &WlSurface) -> Option<LayerSurface> {
        LayerSurface::of(surface, self.serials.clone()).filter(LayerSurface::is_alive)
    }
}

/// Whether `resource`'s client may see the layer-shell global.
pub(crate) fn may_view(client: &wayland_server::Client) -> bool {
    crate::access::permits(client, PRIVILEGE)
}

/// Delegates layer-shell's interfaces to [`LayerShellState`] for the
/// compositor's state type `$state`.
#[macro_export]
macro_rules! delegate_layer_shell {
    ($state:ty) => {
        wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::wlr_layer_shell::server::zwlr_layer_shell_v1::ZwlrLayerShellV1: ()] => $crate::layer_shell::LayerShellState);
        wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::wlr_layer_shell::server::zwlr_layer_shell_v1::ZwlrLayerShellV1: ()] => $crate::layer_shell::LayerShellState);
        wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::wlr_layer_shell::server::zwlr_layer_surface_v1::ZwlrLayerSurfaceV1: $crate::layer_shell::LayerSurfaceData] => $crate::layer_shell::LayerShellState);
    };
}

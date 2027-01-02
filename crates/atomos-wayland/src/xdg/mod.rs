// SPDX-License-Identifier: Apache-2.0

//! Follows `smithay`: `src/wayland/shell/xdg/handlers.rs`,
//! `src/wayland/shell/xdg/mod.rs`; restructured for atomos.
//!
//! xdg-shell: windows ([`ToplevelSurface`]) and popups ([`PopupSurface`]).
//!
//! The handshake every window goes through: the client makes an
//! `xdg_surface` and its role object, commits once without a buffer, and
//! waits; the compositor answers with a configure (a size, the window's
//! states, and a serial); the client acknowledges that serial and only then
//! commits a buffer. A buffer committed before any configure was
//! acknowledged is the protocol's `unconfigured_buffer` error, and a surface
//! that removes its buffer starts the handshake again.
//!
//! The compositor drives it: it is told of a new window or popup, decides
//! when to configure it -- [`ToplevelSurface::send_configure`],
//! [`PopupSurface::send_configure`] -- and reads what the client asked for.
//!
//! The role's state is one typed record held by the surface
//! (`RoleState`). Configures awaiting an answer are bounded
//! ([`quota::PENDING_CONFIGURES`]), titles and application ids too
//! ([`quota::TITLE_BYTES`], [`quota::APP_ID_BYTES`]), so that no client
//! makes the compositor hold them without end. A popup's grab is the
//! compositor's to grant or refuse ([`XdgShellHandler::popup_grab`]):
//! xdg-shell leaves the grab's grant to the compositor, which knows the
//! input it is asked for. Decorations, dialogs and foreign toplevels are
//! not served here.

mod popup;
mod positioner;
mod surface;
mod toplevel;
mod wm_base;

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_protocols::xdg_shell::server::xdg_popup::{self, XdgPopup};
use atomos_wayland_protocols::xdg_shell::server::xdg_surface::{self, XdgSurface};
use atomos_wayland_protocols::xdg_shell::server::xdg_toplevel::{self, XdgToplevel};
use atomos_wayland_protocols::xdg_shell::server::xdg_wm_base::{self, XdgWmBase};
use atomos_wayland_server::{Client, DisplayHandle, GlobalDispatch, Resource};
use atomos_wayland_server::{ClientId, GlobalId};

use crate::compositor::{BufferAssignment, with_inner};
use crate::geometry::{Logical, Rectangle, Size};
use crate::locking::locked;
use crate::quota;
use crate::retained::Kept;
use crate::serial::{Serial, SerialCounter};

pub use popup::PopupData;
pub use positioner::{Positioner, PositionerData};
pub use surface::XdgSurfaceData;
pub use toplevel::ToplevelData;
pub use wm_base::WmBaseData;

/// The version of `xdg_wm_base` served: 7, with window bounds, the window
/// manager's capabilities, the suspended state and the constrained edges.
pub const XDG_WM_BASE_VERSION: u32 = 7;

/// The `xdg_wm_base` global, the `xdg_wm_base`s bound, and the popups
/// alive: a popup may not go before those above it.
#[derive(Debug)]
pub struct XdgShellState {
    global: GlobalId,
    serials: Arc<SerialCounter>,
    wm_bases: Vec<XdgWmBase>,
    popups: Vec<PopupSurface>,
}

impl XdgShellState {
    /// The global, made on `display`; its configures take their serials from
    /// `serials`, the compositor's one counter.
    pub fn new<D>(display: &DisplayHandle, serials: Arc<SerialCounter>) -> Self
    where
        D: GlobalDispatch<XdgWmBase, ()> + 'static,
    {
        Self {
            global: display.create_global::<D, XdgWmBase, ()>(XDG_WM_BASE_VERSION, ()),
            serials,
            wm_bases: Vec::new(),
            popups: Vec::new(),
        }
    }

    /// `wm_base` was bound: held while it is alive, so that its client can
    /// be pinged whether or not it shows a surface.
    pub(crate) fn bound(&mut self, wm_base: XdgWmBase) {
        self.wm_bases.retain(Resource::is_alive);
        self.wm_bases.push(wm_base);
    }

    /// Pings `client` on the `xdg_wm_base` it bound first of those alive,
    /// whether or not it shows a surface: a client hidden until it is told
    /// to show is asked as one shown is. The serial sent, where it bound
    /// one; a client that bound none cannot be asked.
    pub fn ping_client(&mut self, client: &ClientId) -> Option<Serial> {
        self.wm_bases.retain(Resource::is_alive);
        let wm_base = self.wm_base_of(client)?;
        let serial = self.serials.next_serial();
        Self::ping(wm_base, serial);
        Some(serial)
    }

    /// The `xdg_wm_base` alive `client` bound first, where it bound one.
    #[must_use]
    pub fn wm_base_of(&self, client: &ClientId) -> Option<&XdgWmBase> {
        self.wm_bases
            .iter()
            .find(|wm_base| wm_base.client().is_some_and(|its| its.id() == *client))
    }

    /// The clients connected that bound an `xdg_wm_base`, each once per
    /// `xdg_wm_base`, in the order they bound it.
    pub fn bound_clients(&self) -> impl Iterator<Item = Client> + '_ {
        self.wm_bases.iter().filter_map(Resource::client)
    }

    /// The global.
    #[must_use]
    pub fn global(&self) -> GlobalId {
        self.global.clone()
    }
}

/// What the compositor is told by xdg-shell.
pub trait XdgShellHandler {
    /// The module's state.
    fn xdg_shell_state(&mut self) -> &mut XdgShellState;

    /// A window was made; it is mapped once it is configured and commits a
    /// buffer.
    fn new_toplevel(&mut self, toplevel: ToplevelSurface);

    /// A popup was made, placed as its positioner says.
    fn new_popup(&mut self, popup: PopupSurface);

    /// A window's role object was destroyed.
    fn toplevel_destroyed(&mut self, toplevel: ToplevelSurface) {
        let _ = toplevel;
    }

    /// A popup's role object was destroyed.
    fn popup_destroyed(&mut self, popup: PopupSurface) {
        let _ = popup;
    }

    /// A popup asked to be placed again, by the positioner it now holds,
    /// which its pending configure already says: the compositor may move
    /// it to keep it on screen, and sends the configure. By default it is
    /// sent as the positioner says.
    fn popup_repositioned(&mut self, popup: PopupSurface) {
        let _serial = popup.send_configure();
    }

    /// A popup not yet shown asked for the seat's grab, for the press or key
    /// of `serial`: once granted, a click outside its client's surfaces
    /// dismisses it, and it has the keyboard. Refused, it is dismissed,
    /// as the protocol lets a compositor that refuses one do; that is the
    /// default.
    fn popup_grab(&mut self, popup: PopupSurface, serial: Serial) {
        let _ = serial;
        popup.send_popup_done();
    }

    /// A window asked for something the compositor decides: to be
    /// maximised, made full screen, minimised, moved or resized by the
    /// pointer, or to show its window menu.
    fn window_request(&mut self, toplevel: ToplevelSurface, request: WindowRequest) {
        let _ = (toplevel, request);
    }

    /// `client` answered the ping its `xdg_wm_base` was last sent
    /// ([`XdgShellState::ping_client`], [`ToplevelSurface::ping`]): it reads
    /// and answers its events, and so is responding. Told once a ping, when
    /// the answer with its serial arrives; never for a ping a later one
    /// replaced. By default an answer is waited for by no one.
    fn answered(&mut self, client: &Client) {
        let _ = client;
    }

    /// Whether the compositor acts on `request` when a window asks it: the
    /// one answer both what it does and what a window is told it may ask
    /// are read from. `xdg_toplevel.wm_capabilities` names a capability
    /// where the compositor acts on each of its requests; a request it does
    /// not act on it ignores, as xdg-shell has it.
    fn acts_on(&self, request: &WindowRequest) -> bool;

    /// A window was given another parent, or none
    /// ([`ToplevelSurface::parent`]): told as the request arrives, as no
    /// commit carries it. By default nothing follows.
    fn parent_changed(&mut self, toplevel: ToplevelSurface) {
        let _ = toplevel;
    }

    /// A window became modal, or is no longer ([`ToplevelSurface::is_modal`],
    /// [`crate::dialog`]): told as the request arrives, as no commit
    /// carries it. By default nothing follows.
    fn modal_changed(&mut self, toplevel: ToplevelSurface) {
        let _ = toplevel;
    }
}

/// What a window may ask the compositor for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WindowRequest {
    /// To fill its output's work area.
    Maximise,
    /// To be its own size again.
    Unmaximise,
    /// To fill an output, the one named or the compositor's choice.
    Fullscreen,
    /// To leave full screen.
    Unfullscreen,
    /// To be hidden until asked for.
    Minimise,
    /// To follow the pointer, for the press of `serial`.
    Move(Serial),
    /// To be resized by the pointer from its edges `edges`.
    Resize(Serial, xdg_toplevel::ResizeEdge),
    /// To show its window menu at a point of its window geometry.
    WindowMenu(Serial, i32, i32),
}

impl WindowRequest {
    /// The requests xdg-shell's `capability` names, a serial and a point of
    /// none in particular where the request carries one.
    fn of(capability: xdg_toplevel::WmCapabilities) -> Vec<Self> {
        match capability {
            xdg_toplevel::WmCapabilities::WindowMenu => {
                vec![Self::WindowMenu(Serial::from(0), 0, 0)]
            }
            xdg_toplevel::WmCapabilities::Maximize => vec![Self::Maximise, Self::Unmaximise],
            xdg_toplevel::WmCapabilities::Fullscreen => vec![Self::Fullscreen, Self::Unfullscreen],
            xdg_toplevel::WmCapabilities::Minimize => vec![Self::Minimise],
        }
    }
}

/// What `wm_capabilities` may tell a window it may ask: each capability
/// where `handler` acts on every one of its requests.
pub(crate) fn offered<D: XdgShellHandler>(handler: &D) -> Vec<xdg_toplevel::WmCapabilities> {
    xdg_toplevel::WmCapabilities::ALL
        .into_iter()
        .filter(|capability| {
            WindowRequest::of(*capability)
                .iter()
                .all(|request| handler.acts_on(request))
        })
        .collect()
}

/// What `wm_capabilities` tells the window of `state`, as the wire carries
/// it -- 32-bit numbers in native byte order: what is offered but what the
/// compositor withholds from the window alone.
fn told_capabilities(state: &ToplevelState) -> Vec<u8> {
    state
        .capabilities
        .iter()
        .filter(|capability| !state.withheld.contains(capability))
        .flat_map(|capability| u32::from(*capability).to_ne_bytes())
        .collect()
}

/// A window's state as a configure tells it: its size and its states.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ToplevelConfigure {
    /// The size the window should take; `None` lets the client choose.
    pub size: Option<Size<Logical>>,
    /// Its states: activated, maximised, full screen, resizing, suspended.
    pub states: Vec<xdg_toplevel::State>,
    /// The largest size it should make itself, where the compositor knows
    /// one (version 4).
    pub bounds: Option<Size<Logical>>,
}

/// What a popup is told: where it goes, against its parent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PopupConfigure {
    /// Its place and size relative to the parent's window geometry.
    pub geometry: Rectangle<Logical>,
    /// The token of the reposition this configure answers (version 3).
    pub token: Option<u32>,
}

/// The role a surface's xdg-shell state is for.
#[derive(Debug)]
pub(crate) enum Kind {
    /// No role object yet.
    Undecided,
    /// A window, boxed as a popup is: each role's state is hundreds of
    /// bytes, a surface without a role none.
    Toplevel(Box<ToplevelState>),
    /// A popup.
    Popup(Box<PopupState>),
}

/// A window's role state.
#[derive(Debug)]
pub(crate) struct ToplevelState {
    pub(crate) resource: Option<XdgToplevel>,
    /// Its title, counted against its client's [`quota::RETAINED_BYTES`]
    /// as each value its client sizes is ([`crate::retained`]).
    pub(crate) title: Option<Kept<WireString>>,
    /// Its application id, counted as its title is.
    pub(crate) app_id: Option<Kept<WireString>>,
    /// The tag its client gave it ([`crate::toplevel_tag`]), counted as its
    /// title is.
    pub(crate) tag: Option<Kept<String>>,
    /// What its client hints of it as a dialog, while the
    /// `xdg_dialog_v1` it made for it lives ([`crate::dialog`]).
    pub(crate) dialog: Option<crate::dialog::Hint>,
    /// Its name in a session of its client's
    /// ([`crate::session_management`]), whose session's id and name are
    /// counted as its title is.
    pub(crate) named: Option<crate::session_management::Named>,
    pub(crate) parent: Option<WlSurface>,
    /// What the next configure will say.
    pub(crate) pending: ToplevelConfigure,
    /// Configures sent and not yet acknowledged, oldest first.
    pub(crate) sent: VecDeque<(Serial, ToplevelConfigure)>,
    /// The configure last acknowledged.
    pub(crate) acknowledged: Option<ToplevelConfigure>,
    /// Its serial.
    pub(crate) acknowledged_serial: Option<Serial>,
    /// What `wm_capabilities` may tell the window it may ask ([`offered`]),
    /// as the compositor answered when the window was made.
    pub(crate) capabilities: Vec<xdg_toplevel::WmCapabilities>,
    /// Of those, what the compositor withholds from this window alone
    /// ([`ToplevelSurface::withhold_capabilities`]).
    pub(crate) withheld: Vec<xdg_toplevel::WmCapabilities>,
    /// Whether what it is told changed since it was told, once its first
    /// configure was sent: told again with the next.
    pub(crate) capabilities_changed: bool,
}

/// A popup's role state.
#[derive(Debug)]
pub(crate) struct PopupState {
    pub(crate) resource: Option<XdgPopup>,
    pub(crate) parent: WlSurface,
    pub(crate) positioner: Positioner,
    pub(crate) pending: PopupConfigure,
    pub(crate) sent: VecDeque<(Serial, PopupConfigure)>,
    pub(crate) acknowledged: Option<PopupConfigure>,
    /// Whether the popup asked for an explicit grab: what a nested popup
    /// that grabs needs of its parent.
    pub(crate) grabbed: bool,
}

/// A surface's xdg-shell state, held by the surface itself.
#[derive(Debug)]
pub(crate) struct RoleState {
    pub(crate) inner: Mutex<RoleInner>,
}

/// What [`RoleState`] guards.
#[derive(Debug)]
pub(crate) struct RoleInner {
    pub(crate) xdg_surface: XdgSurface,
    pub(crate) wm_base: XdgWmBase,
    pub(crate) kind: Kind,
    /// Whether the first configure was sent since the surface was last
    /// unmapped.
    pub(crate) configure_sent: bool,
    /// Whether a configure was acknowledged since then.
    pub(crate) configured: bool,
    /// Whether the surface shows a buffer.
    pub(crate) mapped: bool,
}

/// The xdg-shell state of `surface`, where it has one.
pub(crate) fn role_state(surface: &WlSurface) -> Option<Arc<RoleState>> {
    with_inner(surface, |inner| inner.xdg.clone()).flatten()
}

/// What xdg-shell checks before a surface's commit: a buffer only after a
/// configure was acknowledged; a removed buffer starts the handshake again.
/// Returns whether the commit goes ahead; where it does not, the client was
/// told why.
pub(crate) fn pre_commit(surface: &WlSurface) -> bool {
    let Some(role) = role_state(surface) else {
        return true;
    };
    // Whether the commit attaches a buffer (`Some(true)`), takes it away
    // (`Some(false)`), or leaves it.
    let (attaching, min_size, max_size) = with_inner(surface, |inner| {
        (
            inner
                .pending
                .buffer
                .as_ref()
                .map(|assignment| matches!(assignment, BufferAssignment::New(_))),
            inner.pending.min_size,
            inner.pending.max_size,
        )
    })
    .unwrap_or((None, Size::default(), Size::default()));
    let mut inner = locked(&role.inner);
    if let Kind::Toplevel(window) = &inner.kind
        && let Some(toplevel) = &window.resource
        && min_size.width > 0
        && min_size.height > 0
        && max_size.width > 0
        && max_size.height > 0
        && (min_size.width > max_size.width || min_size.height > max_size.height)
    {
        toplevel.post_error(
            xdg_toplevel::Error::InvalidSize,
            "a window's smallest size is larger than its largest",
        );
        return false;
    }
    match attaching {
        Some(true) if !inner.configured => {
            inner.xdg_surface.post_error(
                xdg_surface::Error::UnconfiguredBuffer,
                "a buffer was committed before the first configure was acknowledged",
            );
            false
        }
        Some(true) => {
            inner.mapped = true;
            true
        }
        Some(false) => {
            inner.mapped = false;
            inner.configured = false;
            inner.configure_sent = false;
            true
        }
        None => true,
    }
}

/// A window, as the compositor holds it: a handle; a clone is the same
/// window.
#[derive(Debug, Clone)]
pub struct ToplevelSurface {
    surface: WlSurface,
    role: Arc<RoleState>,
    serials: Arc<SerialCounter>,
}

impl PartialEq for ToplevelSurface {
    fn eq(&self, other: &Self) -> bool {
        self.surface == other.surface
    }
}

impl ToplevelSurface {
    /// Its surface.
    #[must_use]
    pub fn wl_surface(&self) -> &WlSurface {
        &self.surface
    }

    /// Its title, cut to [`quota::TITLE_BYTES`].
    #[must_use]
    pub fn title(&self) -> Option<WireString> {
        self.with_state(|state| state.title.as_deref().cloned())
            .flatten()
    }

    /// Its application id.
    #[must_use]
    pub fn app_id(&self) -> Option<WireString> {
        self.with_state(|state| state.app_id.as_deref().cloned())
            .flatten()
    }

    /// Its tag, which of its application's windows it is
    /// ([`crate::toplevel_tag`]).
    #[must_use]
    pub fn tag(&self) -> Option<String> {
        self.with_state(|state| state.tag.as_deref().cloned())
            .flatten()
    }

    /// The session it is named in, by the session's id, and its name in it
    /// ([`crate::session_management`]).
    #[must_use]
    pub fn session_name(&self) -> Option<SessionName> {
        self.with_state(|state| {
            state.named.as_ref().map(|named| SessionName {
                session: named.name.session.clone(),
                name: named.name.name.clone(),
                restoring: named.restoring,
            })
        })
        .flatten()
    }

    /// `read` given what the window is known by, borrowed, not copied: its
    /// application id, its tag, and the session and name its client named
    /// it by. For one who asks often whether these changed.
    pub fn read_names<T>(&self, read: impl FnOnce(Names<'_>) -> T) -> Option<T> {
        self.with_state(|state| {
            read(Names {
                app_id: state.app_id.as_deref().map(WireString::as_str),
                tag: state.tag.as_deref().map(String::as_str),
                session: state
                    .named
                    .as_ref()
                    .map(|named| (named.name.session.as_str(), named.name.name.as_str())),
            })
        })
    }

    /// Tells the window's client, once, that the window is given back the
    /// layout kept under its name: `xdg_toplevel_session_v1.restored`,
    /// before the configure that gives it, where the window was named by
    /// `restore_toplevel` and its object lives.
    pub fn tell_restored(&self) {
        self.with_state(|state| {
            if let Some(named) = &mut state.named
                && named.restoring
                && !named.told
                && let Some(object) = &named.object
            {
                object.restored();
                named.told = true;
            }
        });
    }

    /// The window it belongs to, a dialog's parent.
    #[must_use]
    pub fn parent(&self) -> Option<WlSurface> {
        self.with_state(|state| state.parent.clone()).flatten()
    }

    /// Whether its client hints it is a modal dialog, one the person
    /// answers before the window it belongs to ([`crate::dialog`]).
    #[must_use]
    pub fn is_modal(&self) -> bool {
        self.with_state(|state| state.dialog.is_some_and(|hint| hint.modal)) == Some(true)
    }

    /// Withholds `withheld` from what `wm_capabilities` tells it, the
    /// capabilities the compositor refuses this window alone; the others
    /// offered are told. A change from what it was told is told again with
    /// its next configure, as xdg-shell asks ("When the capabilities change,
    /// compositors must send this event again and then send an
    /// `xdg_surface.configure` event"). Whether what it is told changed.
    #[must_use]
    pub fn withhold_capabilities(&self, withheld: &[xdg_toplevel::WmCapabilities]) -> bool {
        let configure_sent = self.is_configure_sent();
        self.with_state(|state| {
            let before = told_capabilities(state);
            state.withheld = withheld.to_vec();
            let changed = told_capabilities(state) != before;
            state.capabilities_changed |= changed && configure_sent;
            changed
        }) == Some(true)
    }

    /// Whether its first configure was sent.
    #[must_use]
    pub fn is_configure_sent(&self) -> bool {
        locked(&self.role.inner).configure_sent
    }

    /// Whether its client bound a version of the protocol that knows
    /// `state`: one it does not is never told it.
    #[must_use]
    pub fn knows(&self, state: xdg_toplevel::State) -> bool {
        self.with_state(|toplevel| {
            toplevel
                .resource
                .as_ref()
                .is_some_and(|resource| resource.version() >= state.since())
        }) == Some(true)
    }

    /// Whether it shows a buffer.
    #[must_use]
    pub fn is_mapped(&self) -> bool {
        locked(&self.role.inner).mapped
    }

    /// The configure the client last acknowledged.
    #[must_use]
    pub fn acknowledged(&self) -> Option<ToplevelConfigure> {
        self.with_state(|state| state.acknowledged.clone())
            .flatten()
    }

    /// The serial of the configure the client last acknowledged.
    #[must_use]
    pub fn acknowledged_serial(&self) -> Option<Serial> {
        self.with_state(|state| state.acknowledged_serial).flatten()
    }

    /// Whether a configure sent waits for the client to acknowledge it.
    #[must_use]
    pub fn awaits_acknowledgement(&self) -> bool {
        self.with_state(|state| !state.sent.is_empty()) == Some(true)
    }

    /// `change` made to what the next configure will say.
    pub fn with_pending(&self, change: impl FnOnce(&mut ToplevelConfigure)) {
        self.with_state(|state| change(&mut state.pending));
    }

    /// Sends the pending state as a configure, and returns its serial; the
    /// oldest unanswered configure is forgotten past
    /// [`quota::PENDING_CONFIGURES`]. `None` once the role object is gone.
    #[must_use]
    pub fn send_configure(&self) -> Option<Serial> {
        let serial = self.serials.next_serial();
        let mut inner = locked(&self.role.inner);
        let RoleInner {
            kind: Kind::Toplevel(state),
            xdg_surface,
            configure_sent,
            ..
        } = &mut *inner
        else {
            return None;
        };
        let resource = state.resource.as_ref()?;
        let configure = state.pending.clone();
        if resource.version() >= xdg_toplevel::EVENT_CONFIGURE_BOUNDS_SINCE
            && let Some(bounds) = configure.bounds
        {
            resource.configure_bounds(bounds.width, bounds.height);
        }
        if resource.version() >= xdg_toplevel::EVENT_WM_CAPABILITIES_SINCE
            && (!*configure_sent || state.capabilities_changed)
        {
            resource.wm_capabilities(told_capabilities(state));
        }
        state.capabilities_changed = false;
        let size = configure.size.unwrap_or_default();
        let states = configure
            .states
            .iter()
            .filter(|state| resource.version() >= state.since())
            .flat_map(|state| (*state as u32).to_ne_bytes())
            .collect();
        resource.configure(size.width, size.height, states);
        xdg_surface.configure(serial.into());
        state.sent.push_back((serial, configure));
        if state.sent.len() > quota::PENDING_CONFIGURES {
            state.sent.pop_front();
        }
        *configure_sent = true;
        Some(serial)
    }

    /// Asks the client to close the window.
    pub fn send_close(&self) {
        if let Some(resource) = self.with_state(|state| state.resource.clone()).flatten() {
            resource.close();
        }
    }

    /// Whether its surface and role object still live.
    #[must_use]
    pub fn is_alive(&self) -> bool {
        crate::compositor::is_alive(&self.surface)
            && self
                .with_state(|state| state.resource.is_some())
                .unwrap_or(false)
    }

    /// Pings the window's client on the `xdg_wm_base` its surface was made
    /// by, and returns the ping's serial: a client whose ping stays pending
    /// ([`Self::is_ping_pending`]) is not responding. A ping sent while
    /// another is pending replaces it.
    #[must_use]
    pub fn ping(&self) -> Serial {
        let serial = self.serials.next_serial();
        XdgShellState::ping(&self.wm_base(), serial);
        serial
    }

    /// Whether the window's client has a ping to answer.
    #[must_use]
    pub fn is_ping_pending(&self) -> bool {
        self.wm_base()
            .data::<WmBaseData>()
            .is_some_and(WmBaseData::is_ping_pending)
    }

    fn wm_base(&self) -> XdgWmBase {
        locked(&self.role.inner).wm_base.clone()
    }

    fn with_state<T>(&self, action: impl FnOnce(&mut ToplevelState) -> T) -> Option<T> {
        match &mut locked(&self.role.inner).kind {
            Kind::Toplevel(state) => Some(action(state)),
            _ => None,
        }
    }
}

/// What a window is known by, as [`ToplevelSurface::read_names`] lends it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Names<'a> {
    /// Its application id.
    pub app_id: Option<&'a str>,
    /// Its tag.
    pub tag: Option<&'a str>,
    /// The session its client named it in, by the session's id, and its
    /// name in it.
    pub session: Option<(&'a str, &'a str)>,
}

/// A window's name in a session of its client's, as the compositor reads it
/// ([`ToplevelSurface::session_name`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionName {
    /// The session's id.
    pub session: String,
    /// The window's name in it.
    pub name: String,
    /// Whether its client asked for its layout back (`restore_toplevel`),
    /// rather than only to keep it (`add_toplevel`).
    pub restoring: bool,
}

/// A popup, as the compositor holds it: a handle; a clone is the same popup.
#[derive(Debug, Clone)]
pub struct PopupSurface {
    surface: WlSurface,
    role: Arc<RoleState>,
    serials: Arc<SerialCounter>,
}

impl PartialEq for PopupSurface {
    fn eq(&self, other: &Self) -> bool {
        self.surface == other.surface
    }
}

impl PopupSurface {
    /// Its surface.
    #[must_use]
    pub fn wl_surface(&self) -> &WlSurface {
        &self.surface
    }

    /// The surface it is placed against.
    #[must_use]
    pub fn parent(&self) -> Option<WlSurface> {
        self.with_state(|state| state.parent.clone())
    }

    /// Its positioner, as it was when the popup was made or last placed.
    #[must_use]
    pub fn positioner(&self) -> Option<Positioner> {
        self.with_state(|state| state.positioner)
    }

    /// Whether its first configure was sent: a popup is configured once
    /// its surface's first commit came.
    #[must_use]
    pub fn is_configure_sent(&self) -> bool {
        locked(&self.role.inner).configure_sent
    }

    /// Whether it shows a buffer.
    #[must_use]
    pub fn is_mapped(&self) -> bool {
        locked(&self.role.inner).mapped
    }

    /// The configure the client last acknowledged.
    #[must_use]
    pub fn acknowledged(&self) -> Option<PopupConfigure> {
        self.with_state(|state| state.acknowledged).flatten()
    }

    /// `change` made to what the next configure will say.
    pub fn with_pending(&self, change: impl FnOnce(&mut PopupConfigure)) {
        self.with_state(|state| change(&mut state.pending));
    }

    /// Sends the pending placement as a configure, and returns its serial.
    /// `None` once the role object is gone.
    #[must_use]
    pub fn send_configure(&self) -> Option<Serial> {
        let serial = self.serials.next_serial();
        let mut inner = locked(&self.role.inner);
        let RoleInner {
            kind: Kind::Popup(state),
            xdg_surface,
            configure_sent,
            ..
        } = &mut *inner
        else {
            return None;
        };
        let resource = state.resource.as_ref()?;
        let configure = state.pending;
        if let Some(token) = configure.token
            && resource.version() >= xdg_popup::EVENT_REPOSITIONED_SINCE
        {
            resource.repositioned(token);
        }
        let geometry = configure.geometry;
        resource.configure(
            geometry.location.x,
            geometry.location.y,
            geometry.size.width,
            geometry.size.height,
        );
        xdg_surface.configure(serial.into());
        state.pending.token = None;
        state.sent.push_back((serial, configure));
        if state.sent.len() > quota::PENDING_CONFIGURES {
            state.sent.pop_front();
        }
        *configure_sent = true;
        Some(serial)
    }

    /// Tells the client the popup is dismissed.
    pub fn send_popup_done(&self) {
        if let Some(resource) = self.with_state(|state| state.resource.clone()).flatten() {
            resource.popup_done();
        }
    }

    /// Whether its surface and role object still live.
    #[must_use]
    pub fn is_alive(&self) -> bool {
        crate::compositor::is_alive(&self.surface)
            && self
                .with_state(|state| state.resource.is_some())
                .unwrap_or(false)
    }

    fn with_state<T>(&self, action: impl FnOnce(&mut PopupState) -> T) -> Option<T> {
        match &mut locked(&self.role.inner).kind {
            Kind::Popup(state) => Some(action(state)),
            _ => None,
        }
    }
}

/// The error `xdg_wm_base` names for a protocol fault of the shell itself.
pub(crate) fn shell_error(wm_base: &XdgWmBase, error: xdg_wm_base::Error, why: &str) {
    wm_base.post_error(error, why.to_owned());
}

/// Delegates xdg-shell's interfaces to [`XdgShellState`] for the
/// compositor's state type `$state`.
#[macro_export]
macro_rules! delegate_xdg_shell {
    ($state:ty) => {
        atomos_wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::xdg_shell::server::xdg_wm_base::XdgWmBase: ()] => $crate::xdg::XdgShellState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::xdg_shell::server::xdg_wm_base::XdgWmBase: $crate::xdg::WmBaseData] => $crate::xdg::XdgShellState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::xdg_shell::server::xdg_wm_base::XdgWmBase: $crate::xdg::WmBaseData] => $crate::xdg::XdgShellState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::xdg_shell::server::xdg_positioner::XdgPositioner: $crate::xdg::PositionerData] => $crate::xdg::XdgShellState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::xdg_shell::server::xdg_surface::XdgSurface: $crate::xdg::XdgSurfaceData] => $crate::xdg::XdgShellState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::xdg_shell::server::xdg_surface::XdgSurface: $crate::xdg::XdgSurfaceData] => $crate::xdg::XdgShellState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::xdg_shell::server::xdg_toplevel::XdgToplevel: $crate::xdg::ToplevelData] => $crate::xdg::XdgShellState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::xdg_shell::server::xdg_popup::XdgPopup: $crate::xdg::PopupData] => $crate::xdg::XdgShellState);
    };
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
    use atomos_wayland_protocols::xdg_shell::server::xdg_surface::XdgSurface;
    use atomos_wayland_protocols::xdg_shell::server::xdg_toplevel;
    use atomos_wayland_protocols::xdg_shell::server::xdg_wm_base::XdgWmBase;
    use atomos_wayland_server::ObjectId;
    use atomos_wayland_server::{Display, DisplayHandle, Resource};

    use crate::serial::SerialCounter;
    use crate::xdg::{Kind, PopupSurface, RoleInner, RoleState, ToplevelSurface};

    /// A role state of no role yet, over objects no client holds: what a
    /// handle of the wrong kind would find.
    pub(in crate::xdg) fn undecided(handle: &DisplayHandle) -> Arc<RoleState> {
        Arc::new(RoleState {
            inner: Mutex::new(RoleInner {
                xdg_surface: XdgSurface::from_id(handle, ObjectId::null())
                    .expect("an inert object"),
                wm_base: XdgWmBase::from_id(handle, ObjectId::null()).expect("an inert object"),
                kind: Kind::Undecided,
                configure_sent: false,
                configured: false,
                mapped: false,
            }),
        })
    }

    #[test]
    fn a_handle_whose_role_state_is_of_another_role_answers_nothing() {
        let display = Display::<()>::new(crate::quota::IDS).expect("a display");
        let handle = display.handle();
        let surface = WlSurface::from_id(&handle, ObjectId::null()).expect("an inert object");
        let serials = Arc::new(SerialCounter::new());
        let toplevel = ToplevelSurface {
            surface: surface.clone(),
            role: undecided(&handle),
            serials: serials.clone(),
        };
        assert_eq!(toplevel.send_configure(), None);
        assert_eq!(toplevel.title(), None);
        assert!(!toplevel.knows(xdg_toplevel::State::Activated));
        assert!(!toplevel.is_alive());
        // A shell object of no client's is pinged to no one, and holds no
        // ping to answer.
        let _serial = toplevel.ping();
        assert!(!toplevel.is_ping_pending());
        let popup = PopupSurface {
            surface,
            role: undecided(&handle),
            serials,
        };
        assert_eq!(popup.send_configure(), None);
        assert_eq!(popup.positioner(), None);
        assert!(!popup.is_alive());
    }

    #[test]
    fn each_window_state_is_told_from_the_version_it_came_with() {
        // Oracle: xdg-shell.xml's `since` of each state, in its order; the
        // filter of `configure` reads the generated `since` alone.
        let since: Vec<u32> = xdg_toplevel::State::ALL
            .into_iter()
            .map(xdg_toplevel::State::since)
            .collect();
        assert_eq!(since, [1, 1, 1, 1, 2, 2, 2, 2, 6, 7, 7, 7, 7]);
    }
}

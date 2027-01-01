// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! xdg-session-management: a client's session of windows, whose layouts the
//! compositor keeps across the client's starts and its own
//! (`xdg_session_manager_v1`, wayland-protocols' staging, decision 0361).
//!
//! A client asks for a session -- a new one, or one it was told the id of
//! before -- and names each of its windows in it, by `add_toplevel` for a
//! window whose layout is to be kept from now on, or by `restore_toplevel`,
//! before the window's first commit, for one that is to be given back the
//! layout kept under its name. The compositor keeps the layouts; this
//! module keeps the protocol's state -- which session each window is named
//! in, under which name, whether it is to be given back its layout -- and
//! asks the compositor what only it knows ([`SessionManagementHandler`]):
//! whether it keeps a session, a new session's id, and what to forget.
//!
//! **A session's id** is made by the compositor, told by `created`, and
//! names the session from then on. An id the compositor keeps nothing of
//! and no client uses -- empty, or longer than any it makes, among them --
//! is a new session, as the protocol says: the client is told a new id;
//! `invalid_session_id` is left to the wire, which refuses a string that
//! is not UTF-8. A session is used by one object at a time: asked for
//! again by the client that uses it, it is the protocol's `in_use`; asked
//! for by another client, the object that used it is told `replaced` and
//! goes inert, and the new one is told `restored`, as is a session the
//! compositor keeps.
//!
//! **A window's name** is unique in its session among the windows alive,
//! and a window is named in one session at most (`name_in_use`,
//! `already_added`); a name empty or longer than
//! [`quota::SESSION_NAME_BYTES`] is the protocol's `invalid_name`. A window named by `restore_toplevel`
//! after its first commit is `already_mapped`. The window's
//! `xdg_toplevel_session_v1` is told `restored` once, with its first
//! configure, where the compositor gives it a layout back
//! ([`crate::xdg::ToplevelSurface::tell_restored`]).
//!
//! **What ends a session's use:** `destroy` keeps what the compositor kept
//! and stops keeping more -- every window named in it is named in no
//! session from then on, and its objects go inert --; `remove` does the same
//! and has the compositor forget the session; `remove_toplevel` forgets one
//! window's name and what was kept under it; a window's
//! `xdg_toplevel_session_v1` destroyed leaves the window named.
//!
//! **What is counted.** A window's name and its session's id are counted
//! against its client's [`quota::RETAINED_BYTES`] while the window is named
//! ([`crate::retained`]), as a window's title is, and so is each session
//! object's id: a client may make as many windows and session objects as it
//! holds objects, and the compositor keeps no more of what they name than
//! that bound; past it, the client is ended with `wl_display.no_memory`. A
//! window's name goes with its `xdg_toplevel`, its title's way, though the
//! named object is not destroyed yet; a session object's id stays until the
//! object and every window named in it are gone.

use std::sync::{Arc, Mutex};

use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::xdg_session_management::server::xdg_session_manager_v1::{
    self, XdgSessionManagerV1,
};
use atomos_wayland_protocols::xdg_session_management::server::xdg_session_v1::{
    self, XdgSessionV1,
};
use atomos_wayland_protocols::xdg_session_management::server::xdg_toplevel_session_v1::{
    self, XdgToplevelSessionV1,
};
use atomos_wayland_protocols::xdg_shell::server::xdg_toplevel::XdgToplevel;
use atomos_wayland_server::protocol::WEnum;
use atomos_wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, Make, New, Resource, Taken,
};
use atomos_wayland_server::{ClientId, GlobalId};

use crate::locking::locked;
use crate::quota;
use crate::retained::{Footprint, Kept, RetainedHandler};
use crate::xdg::{ToplevelData, ToplevelState};

/// The version of `xdg_session_manager_v1` served: 1, the only one.
pub const SESSION_MANAGEMENT_VERSION: u32 = 1;

/// The sessions in use; the `xdg_session_manager_v1` global is made apart
/// ([`SessionManagementState::global`]), so that a compositor announces it
/// where it chooses among its globals.
#[derive(Debug, Default)]
pub struct SessionManagementState {
    /// Each session in use: the object that uses it, and what that object
    /// carries, its id among it.
    in_use: Vec<(XdgSessionV1, SessionData)>,
}

impl SessionManagementState {
    /// The global, made on `display`: public, as every application keeps
    /// its own windows' session.
    #[must_use]
    pub fn global<D>(display: &DisplayHandle) -> GlobalId
    where
        D: GlobalDispatch<XdgSessionManagerV1, ()> + 'static,
    {
        display.create_global::<D, XdgSessionManagerV1, ()>(SESSION_MANAGEMENT_VERSION, ())
    }

    /// The sessions in use now, by their ids.
    #[must_use]
    pub fn in_use(&self) -> Vec<String> {
        self.in_use
            .iter()
            .filter_map(|(_, data)| data.id())
            .map(str::to_owned)
            .collect()
    }
}

/// What the compositor is asked and told by xdg-session-management.
pub trait SessionManagementHandler {
    /// The module's state.
    fn session_management_state(&mut self) -> &mut SessionManagementState;

    /// Whether the compositor keeps a layout of any window of the session
    /// `session`.
    fn knows_session(&self, session: &str) -> bool;

    /// A new session's id, never one in use or kept; none where none could
    /// be made, and the session is then inert.
    fn new_session_id(&mut self) -> Option<String>;

    /// The client removed the session `session`: forget it whole.
    fn session_removed(&mut self, session: &str);

    /// The client removed the window `name` of the session `session`:
    /// forget what is kept under that name.
    fn window_removed(&mut self, session: &str, name: &str);

    /// The window `from` of the session `session` is `to` from now on:
    /// what was kept under the one name is kept under the other.
    fn window_renamed(&mut self, session: &str, from: &str, to: &str);
}

/// What a window is named by: its session's id and its name in it.
#[derive(Debug)]
pub(crate) struct Name {
    /// The session's id.
    pub(crate) session: String,
    /// The window's name in it.
    pub(crate) name: String,
}

impl Footprint for Name {
    fn footprint(&self) -> usize {
        self.session.footprint() + self.name.footprint()
    }
}

/// A window's name in a session, held by the window.
#[derive(Debug)]
pub(crate) struct Named {
    /// What it is named by, counted against its client's
    /// [`quota::RETAINED_BYTES`].
    pub(crate) name: Kept<Name>,
    /// Whether it is to be given back the layout kept under its name.
    pub(crate) restoring: bool,
    /// Its `xdg_toplevel_session_v1`, while that lives.
    pub(crate) object: Option<XdgToplevelSessionV1>,
    /// Whether that object was told `restored`.
    pub(crate) told: bool,
}

/// What an `xdg_session_v1` carries; a clone is the same session object's.
#[derive(Debug, Clone)]
pub struct SessionData {
    /// The session's id, counted against its client's
    /// [`quota::RETAINED_BYTES`]; none for a session that could be given
    /// none.
    id: Option<Arc<Kept<String>>>,
    inner: Arc<Mutex<SessionInner>>,
}

/// What [`SessionData`] guards.
#[derive(Debug, Default)]
struct SessionInner {
    /// Whether the object is inert: destroyed, removed or replaced.
    inert: bool,
    /// The windows named in the session through this object.
    windows: Vec<XdgToplevel>,
}

/// What an `xdg_toplevel_session_v1` carries: its window, and the session
/// object that named it with what that carries.
#[derive(Debug)]
pub struct ToplevelSessionData {
    toplevel: XdgToplevel,
    session: XdgSessionV1,
    shared: SessionData,
}

/// `action` done on the state of the window `toplevel`: every
/// `xdg_toplevel` carries one, which this crate made with it.
fn with_window<T>(
    toplevel: &XdgToplevel,
    action: impl FnOnce(&mut ToplevelState) -> T,
) -> Option<T> {
    toplevel
        .data::<ToplevelData>()
        .and_then(|data| data.with_state(action))
}

/// The name `toplevel` is named by in the session `session`, while it is.
fn name_in(toplevel: &XdgToplevel, session: &str) -> Option<String> {
    with_window(toplevel, |state| {
        state
            .named
            .as_ref()
            .filter(|named| named.name.session == session)
            .map(|named| named.name.name.clone())
    })
    .flatten()
}

/// Whether `name` is a name a window may be given: not empty, and no
/// longer than [`quota::SESSION_NAME_BYTES`].
fn is_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= quota::SESSION_NAME_BYTES
}

/// The protocol's `invalid_name`, posted on `session`.
fn refuse_name(session: &XdgSessionV1) {
    session.post_error(
        xdg_session_v1::Error::InvalidName,
        format!(
            "a window's name is 1 to {} bytes",
            quota::SESSION_NAME_BYTES
        ),
    );
}

/// The protocol's `name_in_use`, posted on `session`.
fn refuse_name_in_use(session: &XdgSessionV1) {
    session.post_error(
        xdg_session_v1::Error::NameInUse,
        "another window of the session has that name",
    );
}

impl SessionData {
    /// Whether a window alive other than `except` is named `name` in this
    /// session, whose id is `id`.
    fn holds(&self, id: &str, name: &str, except: Option<&XdgToplevel>) -> bool {
        locked(&self.inner).windows.iter().any(|window| {
            window.is_alive()
                && Some(window) != except
                && name_in(window, id).as_deref() == Some(name)
        })
    }

    /// The object goes inert: every window it named is named in no
    /// session from then on.
    fn end(&self) {
        let mut inner = locked(&self.inner);
        inner.inert = true;
        // Each window it holds is named in it: a window removed from it
        // leaves its list ([`xdg_session_v1::Request::RemoveToplevel`]),
        // and one named in it is named in no other.
        for window in inner.windows.drain(..) {
            with_window(&window, |state| state.named = None);
        }
    }

    /// The session's id, where it has one.
    fn id(&self) -> Option<&str> {
        self.id.as_deref().map(|id| id.as_str())
    }

    /// The session's id, where the object is in use: none where it is
    /// inert, or had no id to begin with.
    fn live_id(&self) -> Option<&str> {
        self.id().filter(|_| !locked(&self.inner).inert)
    }
}

impl<D> GlobalDispatch<XdgSessionManagerV1, (), D> for SessionManagementState
where
    D: GlobalDispatch<XdgSessionManagerV1, ()>
        + Dispatch<XdgSessionManagerV1, ()>
        + Make<XdgSessionManagerV1, ()>
        + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<XdgSessionManagerV1>,
        _global_data: &(),
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        data_init.init(resource, ()).1
    }
}

impl<D> Dispatch<XdgSessionManagerV1, (), D> for SessionManagementState
where
    D: Dispatch<XdgSessionManagerV1, ()> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _manager: &XdgSessionManagerV1,
        request: xdg_session_manager_v1::Request,
        _data: &(),
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            // Destroy: the sessions it made live on.
            xdg_session_manager_v1::Request::Destroy => {}
        }
    }
}

impl<D> Make<XdgSessionManagerV1, (), D> for SessionManagementState
where
    D: Dispatch<XdgSessionV1, SessionData>
        + Make<XdgSessionV1, SessionData>
        + SessionManagementHandler
        + RetainedHandler
        + 'static,
{
    fn make(
        state: &mut D,
        client: &Client,
        manager: &XdgSessionManagerV1,
        making: xdg_session_manager_v1::Making,
        _data: &(),
        handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let xdg_session_manager_v1::Making::GetSession {
            id,
            reason,
            session_id,
        } = making;
        let session_id = session_id.map(String::from);
        // Every reason is answered alike: a window is given back all of
        // its layout, whatever brought its program back.
        if !matches!(reason, WEnum::Value(_)) {
            return data_init.refuse_on(
                id,
                &manager.id(),
                xdg_session_manager_v1::Error::InvalidReason,
                "the reason is none of launch, recover and session_restore",
            );
        }
        let used = session_id.as_ref().and_then(|asked| {
            state
                .session_management_state()
                .in_use
                .iter()
                .find(|(_, data)| data.id() == Some(asked.as_str()))
                .map(|(object, data)| (object.clone(), data.clone()))
        });
        if let Some((object, data)) = &used {
            if object
                .client()
                .is_some_and(|holder| holder.id() == client.id())
            {
                return data_init.refuse_on(
                    id,
                    &manager.id(),
                    xdg_session_manager_v1::Error::InUse,
                    "the session is in use by this client already",
                );
            }
            object.replaced();
            data.end();
            state
                .session_management_state()
                .in_use
                .retain(|(held, _)| held != object);
        }
        let known = session_id.filter(|asked| used.is_some() || state.knows_session(asked));
        let restored = known.is_some();
        // A new session's id is one no session in use holds: a compositor
        // that answers with one in use -- against the handler's contract --
        // gives this session none, so that no id is ever held twice. The id
        // is kept while the object lives: counted, as one of as many objects
        // as its client may make. Past the bound, its client is ended, and
        // the session is inert as one given no id.
        let kept = known
            .or_else(|| {
                state.new_session_id().filter(|made| {
                    !state
                        .session_management_state()
                        .in_use
                        .iter()
                        .any(|(_, data)| data.id() == Some(made.as_str()))
                })
            })
            .and_then(|made| state.retained().keep(client, handle, made));
        let data = SessionData {
            id: kept.map(Arc::new),
            inner: Arc::new(Mutex::new(SessionInner::default())),
        };
        let (session, taken) = data_init.init(id, data.clone());
        // An id the wire cannot carry -- one with a NUL, which neither the
        // compositor's ids nor a client's, read from the wire, hold -- is
        // none.
        let Some(told) = data.id().and_then(|made| WireString::new(made).ok()) else {
            // No id could be made: the session is inert, and nothing is
            // told it.
            return taken;
        };
        if restored {
            session.restored();
        } else {
            session.created(told);
        }
        state
            .session_management_state()
            .in_use
            .push((session, data));
        taken
    }
}

impl<D> Dispatch<XdgSessionV1, SessionData, D> for SessionManagementState
where
    D: Dispatch<XdgSessionV1, SessionData> + SessionManagementHandler + 'static,
{
    fn request(
        state: &mut D,
        _client: &Client,
        _session: &XdgSessionV1,
        request: xdg_session_v1::Request,
        data: &SessionData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            xdg_session_v1::Request::Destroy => {}
            xdg_session_v1::Request::Remove => {
                if let Some(session) = data.live_id() {
                    state.session_removed(session);
                }
                data.end();
            }
            xdg_session_v1::Request::RemoveToplevel { name } => {
                let name = String::from(name);
                if let Some(session) = data.live_id() {
                    locked(&data.inner).windows.retain(|window| {
                        let named = name_in(window, session).as_deref() == Some(name.as_str());
                        if named {
                            with_window(window, |state| state.named = None);
                        }
                        !named
                    });
                    state.window_removed(session, &name);
                }
            }
        }
    }

    fn destroyed(state: &mut D, _client: ClientId, session: &XdgSessionV1, data: &SessionData) {
        // Its use ends with it, whatever ended it: destroyed, removed, or
        // its client gone.
        data.end();
        state
            .session_management_state()
            .in_use
            .retain(|(held, _)| held != session);
    }
}

impl<D> Make<XdgSessionV1, SessionData, D> for SessionManagementState
where
    D: Dispatch<XdgToplevelSessionV1, ToplevelSessionData> + RetainedHandler + 'static,
{
    fn make(
        state: &mut D,
        client: &Client,
        session: &XdgSessionV1,
        making: xdg_session_v1::Making,
        data: &SessionData,
        handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let (id, toplevel, name, restoring) = match making {
            xdg_session_v1::Making::AddToplevel { id, toplevel, name } => {
                (id, toplevel, String::from(name), false)
            }
            xdg_session_v1::Making::RestoreToplevel { id, toplevel, name } => {
                (id, toplevel, String::from(name), true)
            }
        };
        let (object, taken) = data_init.init(
            id,
            ToplevelSessionData {
                toplevel: toplevel.clone(),
                session: session.clone(),
                shared: data.clone(),
            },
        );
        let Some(session_id) = data.live_id() else {
            return taken;
        };
        if !is_name(&name) {
            refuse_name(session);
            return taken;
        }
        if with_window(&toplevel, |state| state.named.is_some()) == Some(true) {
            session.post_error(
                xdg_session_v1::Error::AlreadyAdded,
                "the window is named in a session already",
            );
            return taken;
        }
        if data.holds(session_id, &name, None) {
            refuse_name_in_use(session);
            return taken;
        }
        let mapped = toplevel
            .data::<ToplevelData>()
            .is_some_and(|window| locked(&window.role.inner).configure_sent);
        if restoring && mapped {
            session.post_error(
                xdg_session_v1::Error::AlreadyMapped,
                "a window is restored before its first commit",
            );
            return taken;
        }
        let name = Name {
            session: session_id.to_owned(),
            name,
        };
        let Some(name) = state.retained().keep(client, handle, name) else {
            return taken;
        };
        let named = Named {
            name,
            restoring,
            object: Some(object),
            told: false,
        };
        with_window(&toplevel, |state| state.named = Some(named));
        // The windows gone since are let go with it: the list holds the
        // windows alive, and this one.
        let mut inner = locked(&data.inner);
        inner.windows.retain(Resource::is_alive);
        inner.windows.push(toplevel);
        taken
    }
}

impl<D> Dispatch<XdgToplevelSessionV1, ToplevelSessionData, D> for SessionManagementState
where
    D: Dispatch<XdgToplevelSessionV1, ToplevelSessionData>
        + SessionManagementHandler
        + RetainedHandler
        + 'static,
{
    fn request(
        state: &mut D,
        client: &Client,
        _object: &XdgToplevelSessionV1,
        request: xdg_toplevel_session_v1::Request,
        data: &ToplevelSessionData,
        handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        let xdg_toplevel_session_v1::Request::Rename { name } = request else {
            // Destroy: the window stays named.
            return;
        };
        let name = String::from(name);
        // A window no longer named in the session -- removed from it, or
        // the session's object gone inert -- is renamed nothing.
        let Some((session_id, from)) = data
            .shared
            .live_id()
            .and_then(|id| Some((id.to_owned(), name_in(&data.toplevel, id)?)))
        else {
            return;
        };
        if !is_name(&name) {
            refuse_name(&data.session);
            return;
        }
        if data.shared.holds(&session_id, &name, Some(&data.toplevel)) {
            refuse_name_in_use(&data.session);
            return;
        }
        // The name is counted in its new length with the role's lock let
        // go, as ending a client takes others.
        let Some(mut named) = with_window(&data.toplevel, |state| state.named.take()).flatten()
        else {
            return;
        };
        let renamed = named.name.replace(
            client,
            handle,
            Name {
                session: session_id.clone(),
                name: name.clone(),
            },
        );
        with_window(&data.toplevel, |state| state.named = Some(named));
        if renamed {
            state.window_renamed(&session_id, &from, &name);
        }
    }

    fn destroyed(
        _state: &mut D,
        _client: ClientId,
        object: &XdgToplevelSessionV1,
        data: &ToplevelSessionData,
    ) {
        with_window(&data.toplevel, |state| {
            if let Some(named) = &mut state.named
                && named.object.as_ref() == Some(object)
            {
                named.object = None;
            }
        });
    }
}

/// Delegates xdg-session-management's interfaces to
/// [`SessionManagementState`] for the compositor's state type `$state`.
#[macro_export]
macro_rules! delegate_session_management {
    ($state:ty) => {
        atomos_wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::xdg_session_management::server::xdg_session_manager_v1::XdgSessionManagerV1: ()] => $crate::session_management::SessionManagementState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::xdg_session_management::server::xdg_session_manager_v1::XdgSessionManagerV1: ()] => $crate::session_management::SessionManagementState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::xdg_session_management::server::xdg_session_manager_v1::XdgSessionManagerV1: ()] => $crate::session_management::SessionManagementState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::xdg_session_management::server::xdg_session_v1::XdgSessionV1: $crate::session_management::SessionData] => $crate::session_management::SessionManagementState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::xdg_session_management::server::xdg_session_v1::XdgSessionV1: $crate::session_management::SessionData] => $crate::session_management::SessionManagementState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::xdg_session_management::server::xdg_toplevel_session_v1::XdgToplevelSessionV1: $crate::session_management::ToplevelSessionData] => $crate::session_management::SessionManagementState);
    };
}

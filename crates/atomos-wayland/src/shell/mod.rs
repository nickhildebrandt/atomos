// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! `atomos_desktop_shell_v1`: atomos's private protocol between the compositor and
//! the components of its shell, `atomos-wayland-protocols`'
//! `protocols/atomos-desktop-shell-v1.xml`, whose code is generated and checked in
//! with every protocol's (roadmap M22.74).
//!
//! The protocol's one global is a privileged one,
//! [`Privilege::Shell`]: it is shown to the
//! connections of the roles the access table gives it -- the top bar, the
//! overview, the switcher and the close dialog -- and to no other, and a
//! client not shown it
//! can neither see nor bind it (the rulebook's R22.34: no privileged global
//! on the public socket).
//!
//! The state is the compositor's: it says what changed -- a window shown,
//! changed or gone, the workspaces, the focus, the overview, the switcher,
//! the window the close dialog is shown over, the windows whose captions
//! the overview shows -- and each bound component is told the newest state
//! of what changed as its connection takes it ([`ShellState::tell`],
//! `outbox`): in pieces of at most [`PIECE_BYTES`], one at a time while
//! its connection has room, each window and value once a group, each group
//! closed by `done`. A component bound is told the whole state so,
//! closed by one `done`, which its handler brings up to date first
//! ([`ShellHandler::bound`]). Nothing is sent a component faster than it
//! reads: the whole state of [`TOLD_WINDOWS`] windows with the longest
//! titles is some 5 MB, far more than a connection holds -- the socket's
//! send buffer, and the backend's queue of `quota::OUTGOING_BYTES` before
//! it, past which the backend ends the client -- so told at once it ended
//! the component it was for, again at each restart. One client's windows are told up to
//! [`TOLD_WINDOWS_PER_CLIENT`], so that one application's flood hides its
//! own windows and no other's.
//!
//! What a component asks -- the overview opened or left, a window or an
//! application's window brought to the front, a window closed or moved, a
//! workspace shown, the overview's free areas, a click on the switcher's
//! list, the person's choice in the close dialog, a window's caption --
//! goes to the compositor's [`ShellHandler`], its values checked first: a
//! value outside a request's range ends the component with
//! `invalid_value`, a choice in the close dialog asked by another
//! component than the close dialog's ends it with `unpermitted`, and a
//! caption's surface that has another role with `role`, as the protocol
//! says; a caption's surfaces are given their role here
//! ([`Role::Caption`]), before the handler is asked. A window or a
//! workspace a component names may have gone since it was told
//! of it, so a number of none is no error: the handler ignores it.

mod outbox;

use std::collections::{BTreeMap, HashMap};

use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::desktop_shell::server::atomos_desktop_shell_v1::{
    self, AtomosDesktopShellV1,
};
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, New, Resource, Taken,
};
use atomos_wayland_server::{ClientId, GlobalId};

use crate::access::{Privilege, permits, role_of};
use crate::compositor::{Role, RoleTaken, give_role};
use outbox::{Changed, Outbox, State};

/// The version of `atomos_desktop_shell_v1` served.
pub const SHELL_VERSION: u32 = 1;

/// The most windows the state tells of: a window past it is not told to
/// the components, and the compositor says so. A session with more open
/// windows than this has no use for a dock's dots.
pub const TOLD_WINDOWS: usize = 4096;

/// The most windows of one client the state tells of: a window of a client
/// that has as many told is not told, so that one application mapping
/// windows without end uses up its own share, and the others' windows are
/// still told. An eighth of [`TOLD_WINDOWS`]: more windows than one
/// program -- a terminal's server of every terminal window -- shows a
/// person, and eight clients at the least to use up the whole.
pub const TOLD_WINDOWS_PER_CLIENT: usize = TOLD_WINDOWS / 8;

/// The most bytes of events one piece holds, its `done` aside: what a
/// component is told at a time while its connection has room, and less
/// where the room is less ([`crate::clients::Clients::room`]: a quarter of
/// the socket's send buffer, of the 212,992 bytes Linux gives a socket by
/// default some 52 KiB). Four times the backend's own buffer, so that a
/// window of the longest title is one event of twelve.
pub const PIECE_BYTES: usize = 16 * 1024;

/// The most windows the `captions` event names: a message of the wire
/// holds at most 4096 bytes, of which the header takes 8 and the array's
/// length 4, and each window 8, its number and its slot's width. Past it,
/// the first in the overview's order are named -- more captions than a
/// person reads in an overview.
pub const CAPTION_ENTRIES: usize = (4096 - 8 - 4) / 8;

/// The most bytes of an application's identifier told: a longer one is
/// cut at a character's boundary. The desktop entry specification asks for
/// at most 255 characters.
pub const APP_ID_BYTES: usize = 255;

/// The most bytes of a window's title told: a longer one is cut at a
/// character's boundary. A caption under a window shows far less.
pub const TITLE_BYTES: usize = 1024;

/// The most entries the switcher's event tells: one message of the wire
/// holds at most 4096 bytes, of which the header takes 8, the array's
/// length 4 and the chosen index 4, and each entry 4. Past it, the entries
/// are cut and the choice kept among those told -- a switcher of a
/// thousand apps shows the most recent thousand.
pub const SWITCHER_ENTRIES: usize = (4096 - 8 - 4 - 4) / 4;

/// What the compositor does when a component asks. Each value is checked
/// before it is handed on -- `set_overview`'s 0 or 1, an area's size --;
/// a window or a workspace is the handler's to find, and one it has not is
/// ignored, as it may have gone since the component was told of it.
pub trait ShellHandler {
    /// The protocol's state.
    fn shell_state(&mut self) -> &mut ShellState;

    /// A component binds the global, and is told the whole state next: the
    /// handler brings the state up to date, where it does not keep it so
    /// while no component is bound.
    fn bound(&mut self);

    /// A component's binding is gone; [`ShellState::is_bound`] says whether
    /// another is left.
    fn unbound(&mut self);

    /// Opens the overview where `shown`, or leaves it.
    fn set_overview(&mut self, shown: bool);

    /// Raises and focuses the most recently used window of `app_id`, and
    /// leaves the overview.
    fn activate_application(&mut self, app_id: &str);

    /// Switches to the workspace of `window`, raises and focuses it, and
    /// leaves the overview; a number of no window is ignored.
    fn activate_window(&mut self, window: u32);

    /// Asks the client of `window` to close it; a number of no window is
    /// ignored.
    fn close_window(&mut self, window: u32);

    /// Makes the workspace `index` the active one; an index past the last
    /// is ignored.
    fn switch_workspace(&mut self, index: u32);

    /// Moves `window` to the workspace `index`; a number of no window, or
    /// an index past the last workspace, is ignored.
    fn move_window_to_workspace(&mut self, window: u32, index: u32);

    /// The overview's free areas, the windows' and the workspace strip's,
    /// and its component's dock, which the compositor moves; `None` where
    /// it has none.
    fn set_overview_areas(
        &mut self,
        windows: Option<Area>,
        strip: Option<Area>,
        dock: Option<Area>,
    );

    /// A click on the window switcher's entry told by `window`: the
    /// compositor's switcher decides what it does; a number of no window,
    /// or a click while no list shows, is ignored.
    fn click_switcher_application(&mut self, window: u32);

    /// A click on `window` among the windows the switcher shows of the
    /// application chosen: the compositor's switcher decides what it does;
    /// one it does not show is ignored.
    fn click_switcher_window(&mut self, window: u32);

    /// The person chose, in the close dialog, to wait for `window`: asked
    /// by the close dialog's component alone. A number other than the one
    /// the dialog was told ([`ShellState::close_dialog`]) is ignored.
    fn wait_for_window(&mut self, window: u32);

    /// The person chose, in the close dialog, to end the program of
    /// `window`: asked by the close dialog's component alone. A number
    /// other than the one the dialog was told is ignored.
    fn force_quit_window(&mut self, window: u32);

    /// `window`'s caption from now on: `icon`, its application's icon, and
    /// `title`, its title, each a surface of the [`Role::Caption`] the
    /// request gave it; a number of no window is ignored.
    fn set_caption(&mut self, window: u32, icon: WlSurface, title: WlSurface);
}

/// The global's data: none, as who may see it is the access table's.
#[derive(Debug, Clone, Copy)]
pub struct ShellGlobal;

/// A rectangle of the output, in its logical coordinates, of a width and a
/// height above nought.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Area {
    /// From the left.
    pub x: i32,
    /// From the top.
    pub y: i32,
    /// Its width.
    pub width: i32,
    /// Its height.
    pub height: i32,
}

impl Area {
    /// The area of `x`, `y`, `width` and `height`: `None` where it has no
    /// width or no height, an error where either is negative.
    fn read(x: i32, y: i32, width: i32, height: i32) -> Result<Option<Self>, Refused> {
        if width < 0 || height < 0 {
            return Err(Refused::NegativeArea { width, height });
        }
        Ok((width > 0 && height > 0).then_some(Self {
            x,
            y,
            width,
            height,
        }))
    }
}

/// A window as the components are told of it: its texts as the wire
/// carries them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Window {
    /// Its application's identifier, as the compositor knows it -- by the
    /// unit its client's process ran in, never by the ID the window set --,
    /// empty for a window of no app.
    pub app_id: WireString,
    /// Its title, empty where it set none.
    pub title: WireString,
    /// Its workspace's index.
    pub workspace: u32,
    /// Whether it wants the person's attention: shown, or asked to be
    /// raised, on no ground of the focus's, and not focused since.
    pub attention: bool,
    /// The program a window of no app is of: a number the compositor gives
    /// the process that connected its client, never another's; 0 for a
    /// window of an app, and for one that stands alone.
    pub program: u32,
}

/// The switcher's entries and the index of the one chosen.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Switching {
    /// The entries' window numbers, in the order shown.
    pub windows: Vec<u32>,
    /// The index of the chosen entry.
    pub chosen: u32,
}

atomos_error::error! {
    /// Why a window is not told: the state holds as many as it tells of.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Untold {
        /// The state tells of [`TOLD_WINDOWS`] already.
        #[error("the desktop shell is told of {TOLD_WINDOWS} windows already")]
        Desktop,
        /// The state tells of [`TOLD_WINDOWS_PER_CLIENT`] of its client's
        /// windows already.
        #[error("the desktop shell is told of {TOLD_WINDOWS_PER_CLIENT} windows of its client already")]
        Client,
    }
}

/// The desktop's state as the components are told it, and the components
/// bound.
#[derive(Debug)]
pub struct ShellState {
    global: GlobalId,
    components: Vec<Component>,
    state: State,
    /// The client of each window told.
    clients: BTreeMap<u32, ClientId>,
    /// How many windows of each client are told.
    counts: HashMap<ClientId, usize>,
    /// The windows refused for a bound, each with its client, as shown
    /// last: told, the first that fits, once a window told closes. As many
    /// as the compositor shows past the bounds, each of which it holds
    /// itself.
    refused: BTreeMap<u32, (ClientId, Window)>,
}

/// A component bound: its instance, its client, and what it has still to
/// be told.
#[derive(Debug)]
struct Component {
    instance: AtomosDesktopShellV1,
    client: ClientId,
    outbox: Outbox,
}

impl ShellState {
    /// The protocol's global on `display`, seen only by the clients whose
    /// role holds [`Privilege::Shell`]. It starts with one workspace, the
    /// active one.
    #[must_use]
    pub fn new<D>(display: &DisplayHandle) -> Self
    where
        D: GlobalDispatch<AtomosDesktopShellV1, ShellGlobal> + 'static,
    {
        let global = display
            .create_global::<D, AtomosDesktopShellV1, ShellGlobal>(SHELL_VERSION, ShellGlobal);
        Self {
            global,
            components: Vec::new(),
            state: State::new(),
            clients: BTreeMap::new(),
            counts: HashMap::new(),
            refused: BTreeMap::new(),
        }
    }

    /// The global's identity.
    #[must_use]
    pub fn global(&self) -> GlobalId {
        self.global.clone()
    }

    /// Whether a component is bound: one that is is told every change.
    #[must_use]
    pub fn is_bound(&self) -> bool {
        !self.components.is_empty()
    }

    /// Forgets what was told: the state as [`Self::new`] made it, the
    /// global kept. Nothing is sent, and none need be while no component
    /// is bound -- the handler's way to start afresh in
    /// [`ShellHandler::bound`], before the state is told whole.
    pub fn forget_told(&mut self) {
        self.state = State::new();
        self.clients.clear();
        self.counts.clear();
        self.refused.clear();
    }

    /// The window numbered `window`, of `client`, is shown as `shown`, its
    /// identifier and title cut to [`APP_ID_BYTES`] and [`TITLE_BYTES`]:
    /// told where it is new or changed.
    ///
    /// # Errors
    ///
    /// [`Untold`], where a window not told yet is past [`TOLD_WINDOWS`], or
    /// past [`TOLD_WINDOWS_PER_CLIENT`] of `client`'s: it is not told now,
    /// and is told as shown last once a window told closes and it fits.
    pub fn window(&mut self, window: u32, client: &ClientId, shown: &Window) -> Result<(), Untold> {
        let shown = Window {
            app_id: shown.app_id.clone().truncated(APP_ID_BYTES),
            title: shown.title.clone().truncated(TITLE_BYTES),
            workspace: shown.workspace,
            attention: shown.attention,
            program: shown.program,
        };
        match self.state.windows.get(&window) {
            Some(known) if *known == shown => {}
            Some(_) => {
                self.state.windows.insert(window, shown);
                self.changed(Changed::Window(window));
            }
            None => {
                if let Err(untold) = self.room_for(client) {
                    self.refused.insert(window, (client.clone(), shown));
                    return Err(untold);
                }
                self.admit(window, client.clone(), shown);
            }
        }
        Ok(())
    }

    /// Whether `client` holds a window the state tells of, or one it
    /// refused for a bound and tells once it fits.
    #[must_use]
    pub fn holds(&self, client: &ClientId) -> bool {
        self.counts.contains_key(client)
            || self.refused.values().any(|(holder, _)| holder == client)
    }

    /// Whether a window of `client` not told yet is told: within
    /// [`TOLD_WINDOWS`] and [`TOLD_WINDOWS_PER_CLIENT`].
    fn room_for(&self, client: &ClientId) -> Result<(), Untold> {
        if self.state.windows.len() >= TOLD_WINDOWS {
            return Err(Untold::Desktop);
        }
        if self
            .counts
            .get(client)
            .is_some_and(|count| *count >= TOLD_WINDOWS_PER_CLIENT)
        {
            return Err(Untold::Client);
        }
        Ok(())
    }

    /// The window `window` of `client`, not told yet, told as `shown`.
    fn admit(&mut self, window: u32, client: ClientId, shown: Window) {
        *self.counts.entry(client.clone()).or_default() += 1;
        self.clients.insert(window, client);
        self.state.windows.insert(window, shown);
        self.changed(Changed::Window(window));
    }

    /// The window numbered `window` is gone: told where it was told.
    pub fn window_closed(&mut self, window: u32) {
        self.refused.remove(&window);
        if self.state.windows.remove(&window).is_some() {
            // Every window told has its client, counted: the client whose
            // last window told this was is forgotten.
            let emptied = self.clients.remove(&window).filter(|client| {
                let count = self.counts.entry(client.clone()).or_default();
                *count = count.saturating_sub(1);
                *count == 0
            });
            if let Some(client) = emptied {
                self.counts.remove(&client);
            }
            for component in &mut self.components {
                component.outbox.closed(window);
            }
            // A place is free: the first window refused that fits it now is
            // told.
            let fits = self
                .refused
                .iter()
                .find(|(_, (client, _))| self.room_for(client).is_ok())
                .map(|(window, _)| *window);
            if let Some((window, (client, shown))) =
                fits.and_then(|window| self.refused.remove_entry(&window))
            {
                self.admit(window, client, shown);
            }
        }
    }

    /// `count` workspaces, the one of index `active` active: told where it
    /// changed.
    pub fn workspaces(&mut self, count: u32, active: u32) {
        if self.state.workspaces != (count, active) {
            self.state.workspaces = (count, active);
            self.changed(Changed::Workspaces);
        }
    }

    /// The desktop shown at `position` along the workspaces, in 256ths of
    /// a workspace -- the wire's fixed-point number exactly: told, with the
    /// workspaces, where it changed.
    pub fn workspace_position(&mut self, position: i32) {
        if self.state.position != position {
            self.state.position = position;
            self.changed(Changed::Workspaces);
        }
    }

    /// The window numbered `window` has the focus, 0 none: told where it
    /// changed.
    pub fn focus(&mut self, window: u32) {
        if self.state.focus != window {
            self.state.focus = window;
            self.changed(Changed::Focus);
        }
    }

    /// Whether the overview is shown: told where it changed.
    pub fn overview(&mut self, shown: bool) {
        if self.state.overview != shown {
            self.state.overview = shown;
            self.changed(Changed::Overview);
        }
    }

    /// How far the overview is open, in 256ths of the way -- the wire's
    /// fixed-point number exactly: 0 the desktop, 256 the overview wholly
    /// open. Told with the overview, where it changed.
    pub fn overview_progress(&mut self, progress: i32) {
        if self.state.progress != progress {
            self.state.progress = progress;
            self.changed(Changed::Overview);
        }
    }

    /// Whether a window is dragged in the overview: told with the
    /// overview, where it changed while the overview shows.
    pub fn window_dragged(&mut self, dragged: bool) {
        if self.state.dragging != dragged {
            self.state.dragging = dragged;
            self.changed(Changed::Overview);
        }
    }

    /// The switcher's entries and choice, empty where it is not shown:
    /// told where it changed.
    pub fn switcher(&mut self, switching: Switching) {
        if self.state.switching != switching {
            self.state.switching = switching;
            self.changed(Changed::Switcher);
        }
    }

    /// The windows whose captions the overview shows, each with its
    /// slot's full width, none while it is closed: told where they
    /// changed.
    pub fn captions(&mut self, captions: Vec<(u32, u32)>) {
        if self.state.captions != captions {
            self.state.captions = captions;
            self.changed(Changed::Captions);
        }
    }

    /// Tells each component that has something still to be told, and whose
    /// client `room` says takes some bytes now, its next piece: what is
    /// stale, as the state is now, up to [`PIECE_BYTES`] or the room, the
    /// lesser.
    pub fn tell(&mut self, mut room: impl FnMut(&ClientId) -> usize) {
        for component in &mut self.components {
            if !component.outbox.is_waiting() {
                continue;
            }
            let budget = room(&component.client).min(PIECE_BYTES);
            if budget > 0 {
                for event in component.outbox.piece(&self.state, budget) {
                    say(&component.instance, event);
                }
            }
        }
    }

    /// The clients of the components that have something still to be
    /// told: the connections whose room [`Self::tell`] waits for.
    #[must_use]
    pub fn waiting(&self) -> Vec<ClientId> {
        let mut waiting: Vec<ClientId> = Vec::new();
        for component in &self.components {
            if component.outbox.is_waiting() && !waiting.contains(&component.client) {
                waiting.push(component.client.clone());
            }
        }
        waiting
    }

    /// The window numbered `window` is shown with the close dialog, 0
    /// none: told where it changed.
    pub fn close_dialog(&mut self, window: u32) {
        if self.state.close_dialog != window {
            self.state.close_dialog = window;
            self.changed(Changed::CloseDialog);
        }
    }

    /// The window the close dialog was last shown over, 0 none: the one a
    /// choice in it may name.
    #[must_use]
    pub const fn told_close_dialog(&self) -> u32 {
        self.state.close_dialog
    }

    /// `changed` is stale for every component bound.
    fn changed(&mut self, changed: Changed) {
        for component in &mut self.components {
            component.outbox.stale(changed);
        }
    }
}

/// Sends `event` to `instance`: every event goes this one way. An
/// instance whose client is gone takes none; it is forgotten when its
/// destruction is dispatched.
fn say(instance: &AtomosDesktopShellV1, event: atomos_desktop_shell_v1::Event) {
    let _gone = instance.send_event(event);
}

/// The `window` event of the window numbered `window`.
fn window_event(window: u32, shown: &Window) -> atomos_desktop_shell_v1::Event {
    atomos_desktop_shell_v1::Event::Window {
        window,
        app_id: shown.app_id.clone(),
        title: shown.title.clone(),
        workspace: shown.workspace,
        attention: u32::from(shown.attention),
        program: shown.program,
    }
}

/// The `switcher` event of `switching`.
fn switcher_event(switching: &Switching) -> atomos_desktop_shell_v1::Event {
    // The first that fit an event, or all where fewer.
    let told = switching
        .windows
        .get(..SWITCHER_ENTRIES)
        .unwrap_or(&switching.windows);
    let last = u32::try_from(told.len().saturating_sub(1)).unwrap_or(u32::MAX);
    atomos_desktop_shell_v1::Event::Switcher {
        windows: entries(told),
        chosen: switching.chosen.min(last),
    }
}

/// The `captions` event of `captions`: each window's number and its
/// slot's width, the first [`CAPTION_ENTRIES`] of them.
fn captions_event(captions: &[(u32, u32)]) -> atomos_desktop_shell_v1::Event {
    atomos_desktop_shell_v1::Event::Captions {
        windows: captions
            .iter()
            .take(CAPTION_ENTRIES)
            .flat_map(|(window, width)| window.to_ne_bytes().into_iter().chain(width.to_ne_bytes()))
            .collect(),
    }
}

/// The switcher's entries as the protocol's array holds them: each number
/// in the host's byte order.
fn entries(windows: &[u32]) -> Vec<u8> {
    windows
        .iter()
        .flat_map(|window| window.to_ne_bytes())
        .collect()
}

impl<D> GlobalDispatch<AtomosDesktopShellV1, ShellGlobal, D> for ShellState
where
    D: GlobalDispatch<AtomosDesktopShellV1, ShellGlobal>
        + Dispatch<AtomosDesktopShellV1, ()>
        + ShellHandler
        + 'static,
{
    fn bind(
        state: &mut D,
        _handle: &DisplayHandle,
        client: &Client,
        resource: New<AtomosDesktopShellV1>,
        _global: &ShellGlobal,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let (instance, taken) = data_init.init(resource, ());
        state.bound();
        let shell = state.shell_state();
        let outbox = Outbox::whole(&shell.state);
        shell.components.push(Component {
            instance,
            client: client.id(),
            outbox,
        });
        taken
    }

    fn can_view(client: Client, _global: &ShellGlobal) -> bool {
        permits(&client, Privilege::Shell)
    }
}

impl<D> Dispatch<AtomosDesktopShellV1, (), D> for ShellState
where
    D: Dispatch<AtomosDesktopShellV1, ()> + ShellHandler + 'static,
{
    fn request(
        state: &mut D,
        client: &Client,
        instance: &AtomosDesktopShellV1,
        request: atomos_desktop_shell_v1::Request,
        _data: &(),
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        if let Err(refused) = handle(state, role_of(client), request) {
            instance.post_error(refused.error(), refused.to_string());
        }
    }

    fn destroyed(
        state: &mut D,
        _client: atomos_wayland_server::ClientId,
        instance: &AtomosDesktopShellV1,
        _data: &(),
    ) {
        state
            .shell_state()
            .components
            .retain(|other| other.instance.id() != instance.id());
        state.unbound();
    }
}

atomos_error::error! {
    /// Why a request was refused: a value out of its range, the protocol's
    /// `invalid_value`, a request of another role's, `unpermitted`, or a
    /// caption's surface of another role, its `role`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Refused {
        /// A caption's surface has another role than a caption's.
        #[error("a caption's surface has the role {0:?} already")]
        Role(Role),
        /// One surface given as a caption's icon and as its title.
        #[error("a caption's icon and title are one surface")]
        OneSurface,
        /// `set_overview`'s value is neither 0 nor 1.
        #[error("set_overview takes 0 or 1, not {0}")]
        Shown(u32),
        /// An area of a negative size.
        #[error("an area of {width}x{height}: no size is negative")]
        NegativeArea {
            /// Its width.
            width: i32,
            /// Its height.
            height: i32,
        },
        /// A choice in the close dialog, asked by another component than the
        /// close dialog's.
        #[error("{request} is the close dialog's to ask, not the {role}'s")]
        Unpermitted {
            /// The request.
            request: &'static str,
            /// The word of the role that asked, `public` for none.
            role: &'static str,
        },
    }
}

impl Refused {
    /// The protocol's error for the refusal.
    const fn error(&self) -> atomos_desktop_shell_v1::Error {
        match self {
            Self::Role(_) | Self::OneSurface => atomos_desktop_shell_v1::Error::Role,
            Self::Shown(_) | Self::NegativeArea { .. } => {
                atomos_desktop_shell_v1::Error::InvalidValue
            }
            Self::Unpermitted { .. } => atomos_desktop_shell_v1::Error::Unpermitted,
        }
    }
}

/// Gives `icon` and `title` the role of a caption, where neither has
/// another and they are two surfaces.
fn captioned(icon: &WlSurface, title: &WlSurface) -> Result<(), Refused> {
    if icon == title {
        return Err(Refused::OneSurface);
    }
    for surface in [icon, title] {
        give_role(surface, Role::Caption).map_err(|RoleTaken(held)| Refused::Role(held))?;
    }
    Ok(())
}

/// Hands `request` of a component in `role` to `state`'s handler, its
/// values checked and a choice in the close dialog taken from the close
/// dialog's component alone; why it was refused, where it was.
fn handle<D: ShellHandler>(
    state: &mut D,
    role: Option<ShellRole>,
    request: atomos_desktop_shell_v1::Request,
) -> Result<(), Refused> {
    match request {
        atomos_desktop_shell_v1::Request::SetOverview { shown } => match shown {
            0 | 1 => state.set_overview(shown == 1),
            _ => return Err(Refused::Shown(shown)),
        },
        atomos_desktop_shell_v1::Request::ActivateApplication { app_id } => {
            state.activate_application(app_id.as_str());
        }
        atomos_desktop_shell_v1::Request::ActivateWindow { window } => {
            state.activate_window(window);
        }
        atomos_desktop_shell_v1::Request::CloseWindow { window } => state.close_window(window),
        atomos_desktop_shell_v1::Request::SwitchWorkspace { index } => {
            state.switch_workspace(index);
        }
        atomos_desktop_shell_v1::Request::MoveWindowToWorkspace { window, index } => {
            state.move_window_to_workspace(window, index);
        }
        atomos_desktop_shell_v1::Request::SetOverviewAreas {
            windows_x,
            windows_y,
            windows_width,
            windows_height,
            strip_x,
            strip_y,
            strip_width,
            strip_height,
            dock_x,
            dock_y,
            dock_width,
            dock_height,
        } => {
            let windows = Area::read(windows_x, windows_y, windows_width, windows_height)?;
            let strip = Area::read(strip_x, strip_y, strip_width, strip_height)?;
            let dock = Area::read(dock_x, dock_y, dock_width, dock_height)?;
            state.set_overview_areas(windows, strip, dock);
        }
        atomos_desktop_shell_v1::Request::ClickSwitcherApplication { window } => {
            state.click_switcher_application(window);
        }
        atomos_desktop_shell_v1::Request::ClickSwitcherWindow { window } => {
            state.click_switcher_window(window);
        }
        atomos_desktop_shell_v1::Request::WaitForWindow { window } => {
            closing_dialog(role, "wait_for_window")?;
            state.wait_for_window(window);
        }
        atomos_desktop_shell_v1::Request::ForceQuitWindow { window } => {
            closing_dialog(role, "force_quit_window")?;
            state.force_quit_window(window);
        }
        atomos_desktop_shell_v1::Request::SetCaption {
            window,
            icon,
            title,
        } => {
            captioned(&icon, &title)?;
            state.set_caption(window, icon, title);
        }
        // The destructor: forgotten when it is destroyed.
        atomos_desktop_shell_v1::Request::Destroy => {}
    }
    Ok(())
}

/// Whether `role`, the role of the component that asked `request`, is the
/// close dialog's, whose alone a choice in it is.
fn closing_dialog(role: Option<ShellRole>, request: &'static str) -> Result<(), Refused> {
    match role {
        Some(ShellRole::CloseDialog) => Ok(()),
        other => Err(Refused::Unpermitted {
            request,
            role: other.map_or("public", ShellRole::word),
        }),
    }
}

/// Delegates `atomos_desktop_shell_v1`'s dispatch on `$ty` to [`ShellState`].
#[macro_export]
macro_rules! delegate_shell {
    ($ty: ty) => {
        ::atomos_wayland_server::delegate_global_dispatch!($ty: [
            ::atomos_wayland_protocols::desktop_shell::server::atomos_desktop_shell_v1::AtomosDesktopShellV1: $crate::shell::ShellGlobal
        ] => $crate::shell::ShellState);
        ::atomos_wayland_server::delegate_dispatch!($ty: [
            ::atomos_wayland_protocols::desktop_shell::server::atomos_desktop_shell_v1::AtomosDesktopShellV1: ()
        ] => $crate::shell::ShellState);
    };
}

#[cfg(test)]
mod tests {
    use atomos_wayland_protocols::role::ShellRole;

    use super::{Area, Refused, closing_dialog, entries};

    #[test]
    fn a_choice_in_the_close_dialog_is_the_close_dialog_s_alone() {
        // Partition over every role, and a client of no role.
        for role in ShellRole::ALL {
            let asked = closing_dialog(Some(role), "wait_for_window");
            if role == ShellRole::CloseDialog {
                assert_eq!(asked, Ok(()));
            } else {
                assert_eq!(
                    asked,
                    Err(Refused::Unpermitted {
                        request: "wait_for_window",
                        role: role.word()
                    })
                );
            }
        }
        assert_eq!(
            closing_dialog(None, "force_quit_window").map_err(|refused| refused.to_string()),
            Err("force_quit_window is the close dialog's to ask, not the public's".to_owned())
        );
    }

    #[test]
    fn the_switcher_s_entries_are_numbers_in_the_host_s_byte_order() {
        assert_eq!(
            entries(&[1, 0x0102_0304]),
            [1u32.to_ne_bytes(), 0x0102_0304u32.to_ne_bytes()].concat()
        );
        assert_eq!(entries(&[]), Vec::<u8>::new());
    }

    #[test]
    fn an_area_without_size_is_none_and_a_negative_size_is_refused() {
        let area = Area {
            x: -4,
            y: 30,
            width: 800,
            height: 600,
        };
        assert_eq!(Area::read(-4, 30, 800, 600), Ok(Some(area)));
        assert_eq!(Area::read(10, 10, 0, 600), Ok(None));
        assert_eq!(Area::read(10, 10, 800, 0), Ok(None));
        assert_eq!(
            Area::read(0, 0, -1, 5).map_err(|refused| refused.to_string()),
            Err("an area of -1x5: no size is negative".to_owned())
        );
        assert!(Area::read(0, 0, 5, -1).is_err());
    }
}

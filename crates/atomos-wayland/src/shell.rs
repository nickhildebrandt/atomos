// SPDX-License-Identifier: Apache-2.0

//! `atomos_shell_v1`: atomos's private protocol between the compositor and
//! the components of its shell, `atomos-wayland-protocols`'
//! `protocols/atomos-shell-v1.xml`, whose code is generated and checked in
//! with every protocol's (roadmap M22.74).
//!
//! The protocol's one global is a privileged one,
//! [`Privilege::Shell`]: it is shown to the
//! connections of the roles the access table gives it -- the top bar, the
//! overview, the switcher and the close dialog -- and to no other, and a
//! client not shown it
//! can neither see nor bind it (the rulebook's R22.34: no privileged global
//! on the public socket). A component that binds is told the whole state,
//! which its handler brings up to date first ([`ShellHandler::bound`]).
//!
//! The state is the compositor's: it says what changed -- a window shown,
//! changed or gone, the workspaces, the focus, the overview and its slots,
//! the switcher, the window the close dialog is shown over -- and every
//! bound component is told at once, each change closed by `done`; what did
//! not change is not told again. A component bound late is told the whole
//! state, closed by one `done`. What a component asks -- the overview
//! opened or left, a window or an application's window brought to the
//! front, a window closed or moved, a workspace shown, the overview's free
//! areas, and the person's choice in the close dialog -- goes to the
//! compositor's [`ShellHandler`], its values checked first: a value outside
//! a request's range ends the component with `invalid_value`, and a choice
//! in the close dialog asked by another component than the close dialog's
//! ends it with `unpermitted`, as the protocol says. A
//! window or a workspace a component names may have gone since it was told
//! of it, so a number of none is no error: the handler ignores it.

use std::collections::BTreeMap;

use atomos_wayland_protocols::atomos_shell::server::atomos_shell_v1::{self, AtomosShellV1};
use atomos_wayland_protocols::role::ShellRole;
use wayland_server::backend::GlobalId;
use wayland_server::{Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, New, Resource};

use crate::access::{Privilege, permits, role_of};

/// The version of `atomos_shell_v1` served.
pub const SHELL_VERSION: u32 = 1;

/// The most windows the state tells of: a window past it is not told to
/// the components, and the compositor says so. A session with more open
/// windows than this has no use for a dock's dots.
pub const TOLD_WINDOWS: usize = 4096;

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

    /// The overview's free areas: the windows' and the workspace strip's,
    /// `None` where it has none.
    fn set_overview_areas(&mut self, windows: Option<Area>, strip: Option<Area>);

    /// The person chose, in the close dialog, to wait for `window`: asked
    /// by the close dialog's component alone. A number other than the one
    /// the dialog was told ([`ShellState::close_dialog`]) is ignored.
    fn wait_for_window(&mut self, window: u32);

    /// The person chose, in the close dialog, to end the program of
    /// `window`: asked by the close dialog's component alone. A number
    /// other than the one the dialog was told is ignored.
    fn force_quit_window(&mut self, window: u32);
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

/// A window as the components are told of it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Window {
    /// Its application's identifier, empty where it set none.
    pub app_id: String,
    /// Its title, empty where it set none.
    pub title: String,
    /// Its workspace's index.
    pub workspace: u32,
}

/// The switcher's entries and the index of the one chosen.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Switching {
    /// The entries' window numbers, in the order shown.
    pub windows: Vec<u32>,
    /// The index of the chosen entry.
    pub chosen: u32,
}

/// The desktop's state as the components are told it, and the components
/// bound.
#[derive(Debug)]
pub struct ShellState {
    global: GlobalId,
    instances: Vec<AtomosShellV1>,
    windows: BTreeMap<u32, Window>,
    slots: BTreeMap<u32, Area>,
    workspaces: (u32, u32),
    focus: u32,
    overview: bool,
    switching: Switching,
    close_dialog: u32,
}

impl ShellState {
    /// The protocol's global on `display`, seen only by the clients whose
    /// role holds [`Privilege::Shell`]. It starts with one workspace, the
    /// active one.
    #[must_use]
    pub fn new<D>(display: &DisplayHandle) -> Self
    where
        D: GlobalDispatch<AtomosShellV1, ShellGlobal> + 'static,
    {
        let global =
            display.create_global::<D, AtomosShellV1, ShellGlobal>(SHELL_VERSION, ShellGlobal);
        Self {
            global,
            instances: Vec::new(),
            windows: BTreeMap::new(),
            slots: BTreeMap::new(),
            workspaces: (1, 0),
            focus: 0,
            overview: false,
            switching: Switching::default(),
            close_dialog: 0,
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
        !self.instances.is_empty()
    }

    /// Forgets what was told: the state as [`Self::new`] made it, the
    /// global kept. Nothing is sent, and none need be while no component
    /// is bound -- the handler's way to start afresh in
    /// [`ShellHandler::bound`], before the state is told whole.
    pub fn forget_told(&mut self) {
        self.windows.clear();
        self.slots.clear();
        self.workspaces = (1, 0);
        self.focus = 0;
        self.overview = false;
        self.switching = Switching::default();
        self.close_dialog = 0;
    }

    /// Where the overview shows each window, as told: the layout
    /// [`Self::slots`] changes.
    #[must_use]
    pub const fn told_slots(&self) -> &BTreeMap<u32, Area> {
        &self.slots
    }

    /// The window numbered `window` is shown as `shown`, its identifier and
    /// title cut to [`APP_ID_BYTES`] and [`TITLE_BYTES`]: told where it is
    /// new or changed. `false` where it is not told, past [`TOLD_WINDOWS`].
    pub fn window(&mut self, window: u32, shown: &Window) -> bool {
        let shown = Window {
            app_id: cut(&shown.app_id, APP_ID_BYTES).to_owned(),
            title: cut(&shown.title, TITLE_BYTES).to_owned(),
            workspace: shown.workspace,
        };
        match self.windows.get(&window) {
            Some(known) if *known == shown => return true,
            None if self.windows.len() >= TOLD_WINDOWS => return false,
            _ => {}
        }
        self.tell(|| window_event(window, &shown));
        self.windows.insert(window, shown);
        true
    }

    /// The window numbered `window` is gone, and its slot with it: told
    /// where it was told.
    pub fn window_closed(&mut self, window: u32) {
        self.slots.remove(&window);
        if self.windows.remove(&window).is_some() {
            self.tell(|| atomos_shell_v1::Event::WindowClosed { window });
        }
    }

    /// `count` workspaces, the one of index `active` active: told where it
    /// changed.
    pub fn workspaces(&mut self, count: u32, active: u32) {
        if self.workspaces != (count, active) {
            self.workspaces = (count, active);
            self.tell(|| atomos_shell_v1::Event::Workspaces { count, active });
        }
    }

    /// The window numbered `window` has the focus, 0 none: told where it
    /// changed.
    pub fn focus(&mut self, window: u32) {
        if self.focus != window {
            self.focus = window;
            self.tell(|| atomos_shell_v1::Event::Focus { window });
        }
    }

    /// Whether the overview is shown: told where it changed.
    pub fn overview(&mut self, shown: bool) {
        if self.overview != shown {
            self.overview = shown;
            self.tell(|| atomos_shell_v1::Event::Overview {
                shown: u32::from(shown),
            });
        }
    }

    /// Where the overview shows each window from now on, `slots` the whole
    /// layout: each slot new or moved told, and each window that lost its
    /// slot told it has none, all in one change. A slot of a window not
    /// told is left out.
    pub fn slots(&mut self, slots: &BTreeMap<u32, Area>) {
        let mut changes: Vec<(u32, Area)> = slots
            .iter()
            .filter(|(window, area)| {
                self.windows.contains_key(window) && self.slots.get(window) != Some(area)
            })
            .map(|(window, area)| (*window, *area))
            .collect();
        changes.extend(
            self.slots
                .keys()
                .filter(|window| !slots.contains_key(window))
                .map(|window| (*window, Area::default())),
        );
        if changes.is_empty() {
            return;
        }
        for instance in &self.instances {
            for (window, area) in &changes {
                say(instance, slot_event(*window, *area));
            }
            say(instance, atomos_shell_v1::Event::Done);
        }
        for (window, area) in changes {
            if area == Area::default() {
                self.slots.remove(&window);
            } else {
                self.slots.insert(window, area);
            }
        }
    }

    /// The switcher's entries and choice, empty where it is not shown:
    /// told where it changed.
    pub fn switcher(&mut self, switching: Switching) {
        if self.switching != switching {
            self.switching = switching;
            let switching = &self.switching;
            for instance in &self.instances {
                say(instance, switcher_event(switching));
                say(instance, atomos_shell_v1::Event::Done);
            }
        }
    }

    /// The window numbered `window` is shown with the close dialog, 0
    /// none: told where it changed.
    pub fn close_dialog(&mut self, window: u32) {
        if self.close_dialog != window {
            self.close_dialog = window;
            self.tell(|| atomos_shell_v1::Event::CloseDialog { window });
        }
    }

    /// The window the close dialog was last told, 0 none: the one a
    /// choice in it may name.
    #[must_use]
    pub const fn told_close_dialog(&self) -> u32 {
        self.close_dialog
    }

    /// Tells every component one event, then `done`.
    fn tell(&self, event: impl Fn() -> atomos_shell_v1::Event) {
        for instance in &self.instances {
            say(instance, event());
            say(instance, atomos_shell_v1::Event::Done);
        }
    }

    /// Tells `instance` everything, closed by one `done`.
    fn tell_all(&self, instance: &AtomosShellV1) {
        for (window, shown) in &self.windows {
            say(instance, window_event(*window, shown));
        }
        for (window, area) in &self.slots {
            say(instance, slot_event(*window, *area));
        }
        let (count, active) = self.workspaces;
        say(
            instance,
            atomos_shell_v1::Event::Workspaces { count, active },
        );
        say(
            instance,
            atomos_shell_v1::Event::Focus { window: self.focus },
        );
        say(
            instance,
            atomos_shell_v1::Event::Overview {
                shown: u32::from(self.overview),
            },
        );
        say(instance, switcher_event(&self.switching));
        say(
            instance,
            atomos_shell_v1::Event::CloseDialog {
                window: self.close_dialog,
            },
        );
        say(instance, atomos_shell_v1::Event::Done);
    }
}

/// Sends `event` to `instance`: every event goes this one way. An
/// instance whose client is gone takes none; it is forgotten when its
/// destruction is dispatched.
fn say(instance: &AtomosShellV1, event: atomos_shell_v1::Event) {
    let _gone = instance.send_event(event);
}

/// The `window` event of the window numbered `window`.
fn window_event(window: u32, shown: &Window) -> atomos_shell_v1::Event {
    atomos_shell_v1::Event::Window {
        window,
        app_id: shown.app_id.clone(),
        title: shown.title.clone(),
        workspace: shown.workspace,
    }
}

/// The `slot` event of the window numbered `window`.
const fn slot_event(window: u32, area: Area) -> atomos_shell_v1::Event {
    atomos_shell_v1::Event::Slot {
        window,
        x: area.x,
        y: area.y,
        width: area.width,
        height: area.height,
    }
}

/// The `switcher` event of `switching`.
fn switcher_event(switching: &Switching) -> atomos_shell_v1::Event {
    let told = &switching.windows[..switching.windows.len().min(SWITCHER_ENTRIES)];
    let last = u32::try_from(told.len().saturating_sub(1)).unwrap_or(u32::MAX);
    atomos_shell_v1::Event::Switcher {
        windows: entries(told),
        chosen: switching.chosen.min(last),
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

/// `text` cut to at most `bytes`, at a character's boundary.
fn cut(text: &str, bytes: usize) -> &str {
    let mut end = text.len().min(bytes);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

impl<D> GlobalDispatch<AtomosShellV1, ShellGlobal, D> for ShellState
where
    D: GlobalDispatch<AtomosShellV1, ShellGlobal>
        + Dispatch<AtomosShellV1, ()>
        + ShellHandler
        + 'static,
{
    fn bind(
        state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<AtomosShellV1>,
        _global: &ShellGlobal,
        data_init: &mut DataInit<'_, D>,
    ) {
        let instance = data_init.init(resource, ());
        state.bound();
        let shell = state.shell_state();
        shell.tell_all(&instance);
        shell.instances.push(instance);
    }

    fn can_view(client: Client, _global: &ShellGlobal) -> bool {
        permits(&client, Privilege::Shell)
    }
}

impl<D> Dispatch<AtomosShellV1, (), D> for ShellState
where
    D: Dispatch<AtomosShellV1, ()> + ShellHandler + 'static,
{
    fn request(
        state: &mut D,
        client: &Client,
        instance: &AtomosShellV1,
        request: atomos_shell_v1::Request,
        _data: &(),
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        if let Err(refused) = handle(state, role_of(client), request) {
            let code = match refused {
                Refused::Shown(_) | Refused::NegativeArea { .. } => {
                    atomos_shell_v1::Error::InvalidValue
                }
                Refused::Unpermitted { .. } => atomos_shell_v1::Error::Unpermitted,
            };
            instance.post_error(code, refused.to_string());
        }
    }

    fn destroyed(
        state: &mut D,
        _client: wayland_server::backend::ClientId,
        instance: &AtomosShellV1,
        _data: &(),
    ) {
        state
            .shell_state()
            .instances
            .retain(|other| other.id() != instance.id());
        state.unbound();
    }
}

/// Why a request was refused: a value out of its range, the protocol's
/// `invalid_value`, or a request of another role's, `unpermitted`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
enum Refused {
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

/// Hands `request` of a component in `role` to `state`'s handler, its
/// values checked and a choice in the close dialog taken from the close
/// dialog's component alone; why it was refused, where it was.
fn handle<D: ShellHandler>(
    state: &mut D,
    role: Option<ShellRole>,
    request: atomos_shell_v1::Request,
) -> Result<(), Refused> {
    match request {
        atomos_shell_v1::Request::SetOverview { shown } => match shown {
            0 | 1 => state.set_overview(shown == 1),
            _ => return Err(Refused::Shown(shown)),
        },
        atomos_shell_v1::Request::ActivateApplication { app_id } => {
            state.activate_application(&app_id);
        }
        atomos_shell_v1::Request::ActivateWindow { window } => state.activate_window(window),
        atomos_shell_v1::Request::CloseWindow { window } => state.close_window(window),
        atomos_shell_v1::Request::SwitchWorkspace { index } => state.switch_workspace(index),
        atomos_shell_v1::Request::MoveWindowToWorkspace { window, index } => {
            state.move_window_to_workspace(window, index);
        }
        atomos_shell_v1::Request::SetOverviewAreas {
            windows_x,
            windows_y,
            windows_width,
            windows_height,
            strip_x,
            strip_y,
            strip_width,
            strip_height,
        } => {
            let windows = Area::read(windows_x, windows_y, windows_width, windows_height)?;
            let strip = Area::read(strip_x, strip_y, strip_width, strip_height)?;
            state.set_overview_areas(windows, strip);
        }
        atomos_shell_v1::Request::WaitForWindow { window } => {
            closing_dialog(role, "wait_for_window")?;
            state.wait_for_window(window);
        }
        atomos_shell_v1::Request::ForceQuitWindow { window } => {
            closing_dialog(role, "force_quit_window")?;
            state.force_quit_window(window);
        }
        // The destructor: forgotten when it is destroyed.
        atomos_shell_v1::Request::Destroy => {}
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

/// Delegates `atomos_shell_v1`'s dispatch on `$ty` to [`ShellState`].
#[macro_export]
macro_rules! delegate_shell {
    ($ty: ty) => {
        ::wayland_server::delegate_global_dispatch!($ty: [
            ::atomos_wayland_protocols::atomos_shell::server::atomos_shell_v1::AtomosShellV1: $crate::shell::ShellGlobal
        ] => $crate::shell::ShellState);
        ::wayland_server::delegate_dispatch!($ty: [
            ::atomos_wayland_protocols::atomos_shell::server::atomos_shell_v1::AtomosShellV1: ()
        ] => $crate::shell::ShellState);
    };
}

#[cfg(test)]
mod tests {
    use atomos_wayland_protocols::role::ShellRole;

    use super::{APP_ID_BYTES, Area, Refused, closing_dialog, cut, entries};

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
    fn text_is_cut_at_a_character_s_boundary() {
        assert_eq!(
            cut("de.ts13.atomos.Clocks", APP_ID_BYTES),
            "de.ts13.atomos.Clocks"
        );
        let long = "a".repeat(APP_ID_BYTES + 10);
        assert_eq!(cut(&long, APP_ID_BYTES).len(), APP_ID_BYTES);
        // A two-byte character across the bound is left out whole.
        let across = format!("{}\u{e9}", "a".repeat(APP_ID_BYTES - 1));
        assert_eq!(cut(&across, APP_ID_BYTES).len(), APP_ID_BYTES - 1);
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

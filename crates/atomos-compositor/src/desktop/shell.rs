// SPDX-License-Identifier: GPL-3.0-or-later

//! What the shell's components are told of the desktop, and what they may
//! ask of it: the windows by their numbers, the focus, the workspaces, the
//! overview, and the switcher's entries -- the state `atomos_desktop_shell_v1`
//! carries -- and each window's caption, which the overview's component
//! draws and the compositor places; and the glue that speaks it: the desktop is
//! the protocol's handler ([`ShellHandler`]), each request mapped onto the
//! window manager's own act.
//!
//! While a component is bound ([`Desktop::record_shell_changes`]) every
//! change is recorded as it happens, replacing an untaken one of the same
//! thing, so that a client changing its title every frame holds one change,
//! not one a frame; the glue takes them after each dispatch, input and
//! frame ([`Desktop::tell_shell`]) into the protocol's state, and the
//! protocol tells each component what changed as its connection takes it,
//! in pieces (`atomos_wayland::shell`). A component that binds while none
//! is bound is told the whole state ([`Desktop::whole_shell_state`]); from
//! then on the changes are recorded, until the last is gone. Behind the
//! lock the components are told nothing -- no window, no title, no focus
//! --, and at the unlock the state as it stands then, once. A window is
//! numbered when it is shown, from 1, and no number is held by two windows
//! at once.
//!
//! The shell's own windows are the toplevels of its components'
//! connections, each placed by the part its connection's role plays
//! ([`ShellSurface::of`]) -- the role it was inserted with, never one it
//! names -- and never managed as an application's window
//! (`docs/desktop/ports/compositor.md`).

use atomos_journal::Priority;
use atomos_journal::message::compositor::COMPOSITOR_WINDOW_NOT_TOLD;
use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
use atomos_wayland::shell::{self as protocol, ShellHandler, ShellState, Switching, Untold};
use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::ClientId;
use atomos_wayland_server::Resource as _;

use super::overview::{ANIMATION_US, REARRANGE_US};
use super::{Changed, Desktop};

/// A window's number, as the shell knows it: from 1, never held by two
/// windows at once (`next_number`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WindowNumber(pub u32);

/// A part of the shell a component's window plays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellSurface {
    /// The top bar: along the top of the output, its whole width, always
    /// shown; the work area begins below it.
    Panel,
    /// The activities overview: the whole output, shown only while the
    /// overview is, above the windows laid out in it, with the keyboard.
    Overview,
    /// The window switcher's popup: its own size, centred, shown only
    /// while the switcher chooses, never focused.
    Switcher,
    /// The close dialog: its own size, centred over the window with the
    /// focus whose client does not answer, stacked directly above it, and
    /// shown only then, with the keyboard that window would have had
    /// (`liveness`).
    CloseDialog,
    /// A notification's banner: centred below the top bar, never focused.
    Notifications,
    /// The protected dialog's question (roadmap M22.227): centred on the
    /// primary output above everything, the lock screen included, while
    /// every output is dimmed, with the keyboard; a window of the prompt's
    /// role that names no parent.
    Prompt,
    /// The protected dialog's badge: across the top bar's region, above
    /// the dimming, where no other client's pixel shows (R18.6); the
    /// prompt's window whose parent is its question.
    Badge,
}

impl ShellSurface {
    /// The part the windows of a connection of `role` play: the shell's
    /// top bar, overview, switcher, close dialog and banners each their
    /// own, and the protected dialog's its question -- the one of its
    /// windows whose parent is the question is its badge
    /// ([`Self::of_window`]); none for a role whose windows are placed as
    /// any program's -- the greeter's one window, and whatever window the
    /// lock screen, the launcher or the clipboard history shows (the
    /// history's list gets its place with the history's window, roadmap
    /// M22.161). One match over every role, so that a role added is given
    /// its place here or none, by decision.
    #[must_use]
    pub const fn of(role: ShellRole) -> Option<Self> {
        match role {
            ShellRole::Panel => Some(Self::Panel),
            ShellRole::Overview => Some(Self::Overview),
            ShellRole::Switcher => Some(Self::Switcher),
            ShellRole::CloseDialog => Some(Self::CloseDialog),
            ShellRole::Notifications => Some(Self::Notifications),
            ShellRole::Prompt => Some(Self::Prompt),
            ShellRole::ClipboardHistory
            | ShellRole::Lock
            | ShellRole::Greeter
            | ShellRole::Launcher => None,
        }
    }

    /// The part a window of `role` plays, as it first commits, by whether
    /// it named a parent (`xdg_toplevel.set_parent`, which names a window of
    /// its own client alone): the prompt's window under its question is
    /// the badge, every other its role's part ([`Self::of`]).
    #[must_use]
    pub const fn of_window(role: ShellRole, has_parent: bool) -> Option<Self> {
        match (Self::of(role), has_parent) {
            (Some(Self::Prompt), true) => Some(Self::Badge),
            (part, _) => part,
        }
    }

    /// Whether this is one of the protected dialog's windows: placed above
    /// everything, never told to the shell.
    #[must_use]
    pub const fn is_prompt(self) -> bool {
        matches!(self, Self::Prompt | Self::Badge)
    }
}

/// One change the shell's components are told of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShellChange {
    /// A window is shown, or its application, title or workspace changed.
    Window {
        /// Its number.
        window: WindowNumber,
        /// Its client, whose windows are told up to the protocol's bound
        /// of one client's (`atomos_wayland::shell::TOLD_WINDOWS_PER_CLIENT`);
        /// not itself told.
        client: ClientId,
        /// Its app ([`super::Window::app`]): the app whose unit its
        /// client's process ran in as it connected, never the ID its
        /// toplevel set; none for a client of no app's unit.
        app_id: Option<WireString>,
        /// Its program, where it is of no app ([`super::Window::program`]);
        /// 0 for none.
        program: u32,
        /// The title it set.
        title: Option<WireString>,
        /// The number of its workspace, from 0.
        workspace: u32,
        /// Whether it wants the person's attention ([`super::Ground`]).
        attention: bool,
    },
    /// A window is no longer shown; its number is not given again.
    WindowClosed(WindowNumber),
    /// The window with the focus, or none.
    Focus(Option<WindowNumber>),
    /// The workspaces: how many, and which is shown.
    Workspaces {
        /// How many there are.
        count: u32,
        /// The number of the one shown.
        active: u32,
    },
    /// Where the desktop is along the workspaces, in 256ths of a
    /// workspace: the active one's number at rest, between two while it
    /// moves (`super::slide`).
    Position(i32),
    /// Whether the overview is shown.
    Overview(bool),
    /// How far the overview is open, in 256ths of the way: 0 the
    /// desktop, 256 the overview wholly open, between while its passage
    /// moves, under the fingers or on its own.
    Progress(i32),
    /// Whether a window is dragged in the overview (`super::grip`).
    Dragging(bool),
    /// The switcher's entries and the index of the one chosen; no entries
    /// while it does not choose.
    Switcher {
        /// The windows, in the order shown.
        windows: Vec<WindowNumber>,
        /// The index of the chosen.
        chosen: u32,
    },
    /// The window the close dialog is shown over, or none.
    CloseDialog(Option<WindowNumber>),
    /// The windows whose captions the overview shows, each with its
    /// slot's full width in logical pixels, in the overview's order: from
    /// its opening until its leaving has ended; none while it is closed.
    Captions(Vec<(WindowNumber, u32)>),
}

atomos_error::error! {
    /// A request a component made with a value outside its range.
    #[error("{value} is past the last workspace, {last}")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct OutOfRange {
        /// The value asked for.
        pub value: u32,
        /// The largest it may be.
        pub last: u32,
    }
}

impl ShellChange {
    /// Whether this change makes `earlier`, not yet taken, needless: a
    /// later state of the same thing.
    fn replaces(&self, earlier: &Self) -> bool {
        match (self, earlier) {
            (
                Self::Window { window, .. } | Self::WindowClosed(window),
                Self::Window { window: old, .. } | Self::WindowClosed(old),
            ) => window == old,
            (Self::Focus(_), Self::Focus(_))
            | (Self::Workspaces { .. }, Self::Workspaces { .. })
            | (Self::Position(_), Self::Position(_))
            | (Self::Overview(_), Self::Overview(_))
            | (Self::Progress(_), Self::Progress(_))
            | (Self::Dragging(_), Self::Dragging(_))
            | (Self::Switcher { .. }, Self::Switcher { .. })
            | (Self::CloseDialog(_), Self::CloseDialog(_))
            | (Self::Captions(_), Self::Captions(_)) => true,
            _ => false,
        }
    }
}

/// The number of a window shown next, the last given being `last`: the
/// one after it, from 1 again after `u32::MAX`, past every number `taken`
/// by a window still numbered. A number is given again only after four
/// thousand million others, and never while a window holds it, so a request
/// by number never reaches another window. Never 0, which no shown window
/// holds; there are always fewer windows than numbers.
pub(super) fn next_number(last: u32, taken: impl Fn(WindowNumber) -> bool) -> WindowNumber {
    let mut next = last;
    loop {
        next = next.checked_add(1).unwrap_or(1);
        if !taken(WindowNumber(next)) {
            return WindowNumber(next);
        }
    }
}

/// What the shell is told of `window`: nothing where its client is gone
/// already, as the window goes with it.
fn told_window(window: &super::Window) -> Option<ShellChange> {
    let client = window.toplevel.wl_surface().client()?;
    Some(ShellChange::Window {
        window: window.number,
        client: client.id(),
        // An app's ID holds no NUL.
        app_id: window
            .app
            .as_ref()
            .and_then(|app| WireString::new(app.as_str()).ok()),
        program: window.program,
        title: window.toplevel.title(),
        workspace: told(window.workspace),
        attention: window.attention,
    })
}

/// A count or an index the shell is told, held to `u32`.
pub(super) fn told(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

impl Desktop {
    /// Whether the changes are recorded for the shell: from when its
    /// first component binds until its last is gone. Either way the
    /// changes held so far are dropped; a component that binds is told the
    /// whole state (`whole_shell_state`).
    pub fn record_shell_changes(&mut self, recording: bool) {
        self.management.recording = recording;
        self.management.changes.clear();
    }

    /// The changes since the last call, taken: one group for the shell's
    /// components, to be applied whole. A change replaces one of the same
    /// thing not yet taken, in its place, so that what is held stays
    /// bounded by what there is, however often a client changes it.
    pub fn take_shell_changes(&mut self) -> Vec<ShellChange> {
        std::mem::take(&mut self.management.changes)
    }

    /// Records `change` for the shell, where it is recorded at all: in the
    /// place of the changes it makes needless, or last.
    pub(super) fn record(&mut self, change: ShellChange) {
        if !self.management.recording {
            return;
        }
        let changes = &mut self.management.changes;
        let first = changes.iter().position(|earlier| change.replaces(earlier));
        changes.retain(|earlier| !change.replaces(earlier));
        match first {
            Some(at) => changes.insert(at, change),
            None => changes.push(change),
        }
    }

    /// The whole state, as a component that binds now is told it.
    #[must_use]
    pub fn whole_shell_state(&self) -> Vec<ShellChange> {
        let mut state: Vec<ShellChange> = self
            .windows
            .iter()
            .filter(|window| window.location.is_some() && window.part.is_none())
            .filter_map(told_window)
            .collect();
        state.push(self.told_workspaces());
        state.push(ShellChange::Position(super::slide::told(
            self.workspace_position(),
        )));
        state.push(ShellChange::Focus(self.active_number()));
        state.push(ShellChange::Overview(self.management.overview.shown));
        state.push(ShellChange::Progress(super::slide::told(
            self.overview_progress(),
        )));
        state.push(ShellChange::Dragging(self.is_window_dragged()));
        state.push(self.told_switcher());
        state.push(ShellChange::CloseDialog(self.close_dialog_window()));
        state.push(ShellChange::Captions(
            self.management.overview.captions.clone(),
        ));
        state
    }

    /// Opens the overview, or leaves it.
    pub fn set_overview(&mut self, shown: bool) {
        self.show_overview(shown);
    }

    /// Raises and focuses the most recently used window of the application
    /// `app_id`, on its workspace, and leaves the overview; nothing where
    /// it has none. A window is the app's whose client's process ran in the
    /// app's unit as it connected ([`super::Window::app`]): a window whose
    /// toplevel set the app's ID, of a program in another unit or in none,
    /// is never raised by it -- it would gain the focus, and what the
    /// person types, for the person's choice of the app. An empty
    /// identifier names no application: the shell is told one for every
    /// window of no app, and none of them is an application's to raise by
    /// it.
    pub fn activate_application(&mut self, app_id: &str) {
        if app_id.is_empty() {
            return;
        }
        let window = self.recent.iter().find(|id| {
            self.index_of(id).is_some_and(|index| {
                self.windows[index].location.is_some()
                    && self.windows[index]
                        .app
                        .as_ref()
                        .is_some_and(|app| app.as_str() == app_id)
            })
        });
        if let Some(window) = window.cloned() {
            self.focus(&window, super::Ground::Shell);
            self.show_overview(false);
        }
    }

    /// Raises and focuses the window numbered `window`, showing its
    /// workspace, and leaves the overview; nothing where no such window is
    /// shown.
    pub fn activate_window(&mut self, window: WindowNumber) {
        if let Some(id) = self.id_of(window) {
            self.focus(&id, super::Ground::Shell);
            self.show_overview(false);
        }
    }

    /// Asks the client of the window numbered `window` to close it, as
    /// [`Desktop::close`] asks.
    pub fn close_window(&mut self, window: WindowNumber) {
        if let Some(id) = self.id_of(window) {
            self.close(&id);
        }
    }

    /// Shows the workspace numbered `index`.
    ///
    /// # Errors
    ///
    /// Where there is no such workspace.
    pub fn switch_workspace(&mut self, index: u32) -> Result<(), OutOfRange> {
        let target = self.workspace_index(index)?;
        self.show_workspace(target);
        Ok(())
    }

    /// Moves the window numbered `window` to the workspace numbered `index`.
    ///
    /// # Errors
    ///
    /// Where there is no such workspace.
    pub fn move_window_to_workspace(
        &mut self,
        window: WindowNumber,
        index: u32,
    ) -> Result<(), OutOfRange> {
        let target = self.workspace_index(index)?;
        if let Some(id) = self.id_of(window) {
            self.move_to_workspace(&id, target, false);
        }
        Ok(())
    }

    /// Where in the overview the windows are laid out, where the
    /// workspaces' strip goes, and where the component's dock is; a
    /// rectangle of no size for none. What a component asks is held to the
    /// output: the part of any off it is none, so no reckoning with it can
    /// leave `i32`.
    pub fn set_overview_areas(
        &mut self,
        windows: Rectangle<Logical>,
        strip: Rectangle<Logical>,
        dock: Rectangle<Logical>,
    ) {
        let output = self.output_rect();
        let held = |area: Rectangle<Logical>| area.intersection(output).unwrap_or_default();
        let (windows, strip, dock) = (held(windows), held(strip), held(dock));
        // No area for the windows, once there was one: the component shows
        // its search's results there. The windows fade out where they are
        // laid out, take no pointer and no keyboard, and fade in again
        // when it gives them an area back; the dock goes out below and
        // comes back, on the passage's clock (`dock`). The component keeps
        // its search past a leave, until it opens again: what it asks while
        // the overview closes hides nothing, and the windows come back with
        // the passage (`show_overview`), their area as it was.
        let overview = &self.management.overview;
        let searching = windows.size.is_empty() && !overview.windows_area.size.is_empty();
        let hidden = searching && overview.shown;
        if hidden != self.management.overview.windows_hidden {
            let (shown_us, fade_us) = (self.management.frame_us, self.animated(REARRANGE_US));
            let move_us = self.animated(ANIMATION_US);
            let overview = &mut self.management.overview;
            overview.windows_hidden = hidden;
            overview
                .windows_shown
                .go(if hidden { 0.0 } else { 1.0 }, shown_us, fade_us);
            overview
                .dock
                .searched(hidden, overview.shown, shown_us, move_us);
            if hidden {
                self.set_highlight(None);
                self.management.overview.pointed = None;
            }
            self.changed = Changed::Places;
        }
        if self.management.overview.dock.set_area(dock) {
            self.changed = Changed::Places;
        }
        let overview = &mut self.management.overview;
        let windows = if searching {
            overview.windows_area
        } else {
            windows
        };
        if overview.windows_area != windows || overview.strip_area != strip {
            overview.windows_area = windows;
            overview.strip_area = strip;
            self.lay_out_overview();
        }
    }

    /// The workspace numbered `index`, where there is one.
    fn workspace_index(&self, index: u32) -> Result<usize, OutOfRange> {
        let workspaces = self.management.workspaces;
        usize::try_from(index)
            .ok()
            .filter(|index| *index < workspaces.count())
            .ok_or(OutOfRange {
                value: index,
                last: told(workspaces.last()),
            })
    }

    /// The window numbered `number`, by its surface, where it is shown.
    pub(super) fn id_of(&self, number: WindowNumber) -> Option<atomos_wayland_server::ObjectId> {
        self.windows
            .iter()
            .find(|window| window.number == number && window.location.is_some())
            .map(|window| window.toplevel.wl_surface().id())
    }

    /// The number of the window with the focus.
    fn active_number(&self) -> Option<WindowNumber> {
        let index = self.index_of(self.active.as_ref()?)?;
        Some(self.windows[index].number)
    }

    /// What the shell is told of the workspaces.
    pub(super) fn told_workspaces(&self) -> ShellChange {
        let workspaces = self.management.workspaces;
        ShellChange::Workspaces {
            count: told(workspaces.count()),
            active: told(workspaces.active()),
        }
    }

    /// What the shell is told of the switcher.
    pub(super) fn told_switcher(&self) -> ShellChange {
        let (windows, chosen) = self.switcher_entries();
        // The entries whose windows are still shown, and the choice among
        // them: as many as come before the entry chosen.
        let shown: Vec<(usize, WindowNumber)> = windows
            .iter()
            .enumerate()
            .filter_map(|(at, id)| {
                let window = &self.windows[self.index_of(id)?];
                window.location.map(|_| (at, window.number))
            })
            .collect();
        let chosen = shown
            .iter()
            .filter(|(at, _)| *at < chosen)
            .count()
            .min(shown.len().saturating_sub(1));
        ShellChange::Switcher {
            windows: shown.into_iter().map(|(_, number)| number).collect(),
            chosen: told(chosen),
        }
    }

    /// Records the window the close dialog is shown over for the shell,
    /// where it changed; the dialog's component, shown, is asked whether
    /// it answers.
    pub(super) fn tell_close_dialog(&mut self) {
        let shown = self.close_dialog_window();
        if self.management.told_close_dialog != shown {
            self.management.told_close_dialog = shown;
            if shown.is_some() {
                self.want_part_answer(ShellSurface::CloseDialog);
            }
            self.record(ShellChange::CloseDialog(shown));
        }
    }

    /// Records the focus for the shell, where it changed.
    pub(super) fn tell_focus(&mut self) {
        let focus = ShellChange::Focus(self.active_number());
        if self.management.told_focus.as_ref() != Some(&focus) {
            self.management.told_focus = Some(focus.clone());
            self.record(focus);
        }
    }

    /// The window at `index`, an application's shown, was shown or
    /// changed: the shell is told where what it was told differs.
    pub(super) fn tell_window(&mut self, index: usize) {
        if let Some(change) = told_window(&self.windows[index])
            && self.windows[index].told.as_ref() != Some(&change)
        {
            self.windows[index].told = Some(change.clone());
            self.record(change);
        }
    }
}

impl Desktop {
    /// Takes the changes since the last call into the protocol's state, and
    /// tells each bound component its next piece of what it has still to be
    /// told, as much as its client takes now by `room`'s bytes
    /// (`ShellState::tell`); nothing while none is bound, so that the
    /// changes recorded for another reader stay its own. Behind the lock
    /// nothing is told (`shell_withheld`): the changes are taken all the
    /// same, the newest state of each alone, and told once the session
    /// unlocks.
    pub fn tell_shell(&mut self, room: impl FnMut(&ClientId) -> usize) {
        self.tell_close_dialog();
        if !self.shell.is_bound() {
            return;
        }
        let changes = self.take_shell_changes();
        self.tell_changes(changes);
        if !self.shell_withheld() {
            self.shell.tell(room);
        }
    }

    /// Whether the shell's components are told nothing now: while the session
    /// is locked, as nothing of the desktop shows (D-20261231-2118-6, roadmap
    /// M22.819). No window, title or focus, nor anything else of the
    /// protocol, reaches them -- the top bar, the overview, the switcher and
    /// the close dialog, the only roles shown it, none of which is drawn
    /// behind the lock. The lock screen, whose role holds the session lock's
    /// global alone (`atomos_wayland::access`), reads `ext_session_lock_v1`,
    /// the seat and the core globals, none of them withheld. What changes
    /// meanwhile waits in the protocol's state, as for a component that reads
    /// slowly, its newest state alone: no more than the state's windows and
    /// those a component knew; at the unlock each component is told it once,
    /// as it stands then.
    fn shell_withheld(&self) -> bool {
        self.is_locked()
    }

    /// The clients of the components that have something still to be
    /// told: the connections whose room the session awaits; none while
    /// they are told nothing (`shell_withheld`), so that the loop is not
    /// woken by the room of a connection it tells nothing.
    #[must_use]
    pub fn shell_waiting(&self) -> Vec<ClientId> {
        if self.shell_withheld() {
            return Vec::new();
        }
        self.shell.waiting()
    }

    /// Takes `changes` into the protocol's state, and says each window not
    /// told: once a client and bound
    /// while the client holds a window told or refused, so that what was
    /// said of a client is forgotten with its last window, and is as much
    /// as the clients that hold windows past a bound.
    fn tell_changes(&mut self, changes: Vec<ShellChange>) {
        for change in changes {
            if let Some((window, client, untold)) = tell(&mut self.shell, change)
                && !self
                    .management
                    .untold_said
                    .contains(&(client.clone(), untold))
            {
                self.said.push((
                    Priority::Warning,
                    &COMPOSITOR_WINDOW_NOT_TOLD,
                    format!("window {window} is not told to the desktop shell: {untold}"),
                ));
                self.management.untold_said.push((client, untold));
            }
        }
        let shell = &self.shell;
        self.management
            .untold_said
            .retain(|(client, _)| shell.holds(client));
    }
}

/// Takes one change of the desktop's into `shell`. A window not told, past
/// the protocol's bounds, is the answer: its number, its client and why.
fn tell(shell: &mut ShellState, change: ShellChange) -> Option<(u32, ClientId, Untold)> {
    match change {
        ShellChange::Window {
            window,
            client,
            app_id,
            program,
            title,
            workspace,
            attention,
        } => {
            let shown = protocol::Window {
                app_id: app_id.unwrap_or_default(),
                title: title.unwrap_or_default(),
                workspace,
                attention,
                program,
            };
            if let Err(untold) = shell.window(window.0, &client, &shown) {
                return Some((window.0, client, untold));
            }
        }
        ShellChange::WindowClosed(window) => shell.window_closed(window.0),
        ShellChange::Focus(window) => shell.focus(window.map_or(0, |window| window.0)),
        ShellChange::Workspaces { count, active } => shell.workspaces(count, active),
        ShellChange::Position(position) => shell.workspace_position(position),
        ShellChange::Overview(shown) => shell.overview(shown),
        ShellChange::Progress(progress) => shell.overview_progress(progress),
        ShellChange::Dragging(dragged) => shell.window_dragged(dragged),
        ShellChange::CloseDialog(window) => {
            shell.close_dialog(window.map_or(0, |window| window.0));
        }
        ShellChange::Switcher { windows, chosen } => shell.switcher(Switching {
            windows: windows.into_iter().map(|window| window.0).collect(),
            chosen,
        }),
        ShellChange::Captions(captions) => shell.captions(
            captions
                .into_iter()
                .map(|(window, width)| (window.0, width))
                .collect(),
        ),
    }
    None
}

/// An area a component asked for, as the desktop holds one: none, a
/// rectangle of no size.
fn rectangle(area: Option<protocol::Area>) -> Rectangle<Logical> {
    area.map_or_else(Rectangle::default, |area| {
        Rectangle::new(
            Point::new(area.x, area.y),
            Size::new(area.width, area.height),
        )
    })
}

/// The desktop serves `atomos_desktop_shell_v1`: each request the window manager's
/// own act, its values checked by `atomos_wayland::shell` before it comes
/// here.
impl ShellHandler for Desktop {
    fn shell_state(&mut self) -> &mut ShellState {
        &mut self.shell
    }

    fn bound(&mut self) {
        // The first component bound: what the state held is stale, as
        // nothing was recorded while none was bound. It is told the whole
        // state anew, and the changes are recorded from here on.
        if !self.shell.is_bound() {
            self.shell.forget_told();
            self.management.untold_said.clear();
            let whole = self.whole_shell_state();
            self.tell_changes(whole);
            self.record_shell_changes(true);
        }
    }

    fn unbound(&mut self) {
        if !self.shell.is_bound() {
            self.record_shell_changes(false);
        }
    }

    fn set_overview(&mut self, shown: bool) {
        Self::set_overview(self, shown);
    }

    fn activate_application(&mut self, app_id: &str) {
        Self::activate_application(self, app_id);
    }

    fn activate_window(&mut self, window: u32) {
        Self::activate_window(self, WindowNumber(window));
    }

    fn close_window(&mut self, window: u32) {
        Self::close_window(self, WindowNumber(window));
    }

    fn switch_workspace(&mut self, index: u32) {
        // An index past the last names a workspace that went after the
        // component was told of it (a workspace left empty is removed): the
        // protocol has it ignored, as a window's number that is gone.
        let _gone = Self::switch_workspace(self, index);
    }

    fn move_window_to_workspace(&mut self, window: u32, index: u32) {
        // As `switch_workspace`: an index past the last is ignored.
        let _gone = Self::move_window_to_workspace(self, WindowNumber(window), index);
    }

    fn set_overview_areas(
        &mut self,
        windows: Option<protocol::Area>,
        strip: Option<protocol::Area>,
        dock: Option<protocol::Area>,
    ) {
        Self::set_overview_areas(self, rectangle(windows), rectangle(strip), rectangle(dock));
    }

    fn click_switcher_application(&mut self, window: u32) {
        // A number of no window shown names one gone while the click
        // travelled: ignored, as the protocol has it.
        if let Some(id) = self.id_of(WindowNumber(window)) {
            Self::click_switcher_application(self, &id);
        }
    }

    fn click_switcher_window(&mut self, window: u32) {
        if let Some(id) = self.id_of(WindowNumber(window)) {
            Self::click_switcher_window(self, &id);
        }
    }

    fn wait_for_window(&mut self, window: u32) {
        self.wait_for(WindowNumber(window), self.dispatched_us);
    }

    fn force_quit_window(&mut self, window: u32) {
        self.force_quit(WindowNumber(window));
    }

    fn set_caption(&mut self, window: u32, icon: WlSurface, title: WlSurface) {
        self.set_window_caption(WindowNumber(window), icon, title);
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;

    use atomos_journal::Priority;
    use atomos_journal::message::compositor::COMPOSITOR_WINDOW_NOT_TOLD;
    use atomos_wayland::shell::{
        ShellState, TOLD_WINDOWS, TOLD_WINDOWS_PER_CLIENT, Untold, Window,
    };
    use atomos_wayland_server::ClientId;
    use atomos_wayland_server::Display;

    use super::{Desktop, ShellChange, WindowNumber, WireString, next_number, tell};

    /// A client of `display`, served on one end of a socket pair whose
    /// other end is returned with it, to be held for as long as it is to
    /// stay connected.
    fn client<D: 'static>(display: &Display<D>) -> (ClientId, UnixStream) {
        let (ours, theirs) = UnixStream::pair().expect("a socket pair");
        let client = display
            .handle()
            .insert_client(ours, Arc::new(()))
            .expect("a client");
        (client.id(), theirs)
    }

    /// Windows numbered `numbers`, of the clients `clients` in turn, told
    /// to `shell`, each within the bounds.
    fn told(shell: &mut ShellState, numbers: std::ops::RangeInclusive<u32>, clients: &[ClientId]) {
        for (number, client) in numbers.zip(clients.iter().cycle()) {
            assert_eq!(shell.window(number, client, &Window::default()), Ok(()));
        }
    }

    #[test]
    fn a_desktop_says_a_window_past_a_bound_once_a_client_and_bound_while_the_client_holds_one() {
        // State transitions of the desktop's record: past a client's bound,
        // its first window not told is said, the next change of one is not,
        // and another client's flood is said again; once every window of the
        // first is closed, what was said of it is forgotten -- the record
        // holds the second alone -- and its next flood is said anew.
        use atomos_wayland::geometry::{Point, Size, Transform};
        use atomos_wayland::output::{Identity, Mode, Output, State};
        use atomos_wayland::seat::KeymapFile;

        use crate::cursor;

        let display = Display::<Desktop>::new(atomos_wayland::quota::IDS).expect("a display");
        let output = Output::new(
            Identity {
                name: WireString::new("TEST-1").expect("no NUL"),
                description: WireString::new("the test's screen").expect("no NUL"),
                make: WireString::new("atomos").expect("no NUL"),
                model: WireString::new("test").expect("no NUL"),
                size_millimetres: Size::default(),
            },
            State {
                mode: Mode {
                    size: Size::new(640, 480),
                    refresh: 60_000,
                },
                transform: Transform::Normal,
                scale: atomos_display_scale::Scale::ONE,
                location: Point::default(),
            },
        );
        let keymap = KeymapFile::new("xkb_keymap { the test's };").expect("a keymap");
        let mut desktop = Desktop::new(
            &display.handle(),
            vec![output],
            keymap,
            crate::input::keyboard::Keyboard::new(&crate::input::layout::Layout::default())
                .expect("us")
                .typing(),
            Err(cursor::Error::absent()),
        );
        let _no_cursor = desktop.take_said();
        let (flooding, _flooding_end) = client(&display);
        let (second, _second_end) = client(&display);
        let per_client = u32::try_from(TOLD_WINDOWS_PER_CLIENT).expect("a number");
        told(
            &mut desktop.shell,
            1..=per_client,
            std::slice::from_ref(&flooding),
        );
        told(
            &mut desktop.shell,
            per_client + 1..=2 * per_client,
            std::slice::from_ref(&second),
        );
        let change = |window: u32, client: &ClientId, title: &str| ShellChange::Window {
            window: WindowNumber(window),
            client: client.clone(),
            app_id: None,
            program: 0,
            title: Some(WireString::new(title).expect("no NUL")),
            workspace: 0,
            attention: false,
        };
        let past = 2 * per_client + 1;
        // What was said, by message, with the window and the bound it names.
        let said = |desktop: &mut Desktop, window: u32| -> Vec<(Priority, &str, bool)> {
            desktop
                .take_said()
                .into_iter()
                .map(|(priority, message, text)| {
                    let named = text.starts_with(&format!("window {window} "))
                        && text.contains(&format!(" {TOLD_WINDOWS_PER_CLIENT} windows"));
                    (priority, message.name, named)
                })
                .collect()
        };
        let untold = [(Priority::Warning, COMPOSITOR_WINDOW_NOT_TOLD.name, true)];
        desktop.tell_changes(vec![change(past, &flooding, "One")]);
        assert_eq!(said(&mut desktop, past), untold);
        desktop.tell_changes(vec![
            change(past, &flooding, "Two"),
            change(past + 1, &flooding, "One"),
        ]);
        assert_eq!(desktop.take_said(), []);
        desktop.tell_changes(vec![change(past + 2, &second, "One")]);
        assert_eq!(said(&mut desktop, past + 2), untold);
        // The first client's windows closed, the refused ones first, so that
        // none is told in a place a told one frees.
        let closed: Vec<ShellChange> = [past, past + 1]
            .into_iter()
            .chain(1..=per_client)
            .map(|window| ShellChange::WindowClosed(WindowNumber(window)))
            .collect();
        desktop.tell_changes(closed);
        assert_eq!(desktop.take_said(), []);
        assert_eq!(desktop.management.untold_said, [(second, Untold::Client)]);
        let again = 3 * per_client;
        desktop.tell_changes(
            (again..=again + per_client)
                .map(|window| change(window, &flooding, "Again"))
                .collect(),
        );
        assert_eq!(said(&mut desktop, again + per_client), untold);
    }

    #[test]
    fn the_shell_s_five_parts_are_their_roles_and_every_other_role_plays_none() {
        // Partition of every role: the five whose windows are parts of the
        // shell, each its own part, and the rest, placed as any program's.
        use atomos_wayland_protocols::role::ShellRole;

        use super::ShellSurface;

        for role in ShellRole::ALL {
            let expected = match role {
                ShellRole::Panel => Some(ShellSurface::Panel),
                ShellRole::Overview => Some(ShellSurface::Overview),
                ShellRole::Switcher => Some(ShellSurface::Switcher),
                ShellRole::CloseDialog => Some(ShellSurface::CloseDialog),
                ShellRole::Notifications => Some(ShellSurface::Notifications),
                ShellRole::Prompt => Some(ShellSurface::Prompt),
                ShellRole::ClipboardHistory
                | ShellRole::Lock
                | ShellRole::Greeter
                | ShellRole::Launcher => None,
            };
            assert_eq!(ShellSurface::of(role), expected, "{role:?}");
        }
    }

    /// Verifies: R18.6. Technique: decision-table. Oracle: specification.
    ///
    /// Decision table over every role and whether its window names a
    /// parent: a parent makes the prompt's window its badge, and changes no
    /// other role's part.
    #[test]
    fn the_prompt_s_window_under_its_question_is_its_badge_and_no_other_role_s_is() {
        use atomos_wayland_protocols::role::ShellRole;

        use super::ShellSurface;

        for role in ShellRole::ALL {
            assert_eq!(ShellSurface::of_window(role, false), ShellSurface::of(role));
            let expected = match role {
                ShellRole::Prompt => Some(ShellSurface::Badge),
                _ => ShellSurface::of(role),
            };
            assert_eq!(ShellSurface::of_window(role, true), expected, "{role:?}");
        }
        assert!(ShellSurface::Prompt.is_prompt() && ShellSurface::Badge.is_prompt());
        for part in [
            ShellSurface::Panel,
            ShellSurface::Overview,
            ShellSurface::Switcher,
            ShellSurface::Notifications,
        ] {
            assert!(!part.is_prompt(), "{part:?}");
        }
    }

    #[test]
    fn a_window_past_the_most_told_is_answered_and_told_once_a_place_frees() {
        // Boundary: the protocol tells at most TOLD_WINDOWS windows, of
        // clients each within their own bound; the one after is answered
        // with its number, client and bound, and told once a window told
        // closes -- the desktop's bound full again after.
        let display = Display::<Desktop>::new(atomos_wayland::quota::IDS).expect("a display");
        let mut shell = ShellState::new::<Desktop>(&display.handle());
        let connected: Vec<(ClientId, UnixStream)> = (0..TOLD_WINDOWS / TOLD_WINDOWS_PER_CLIENT)
            .map(|_| client(&display))
            .collect();
        let clients: Vec<ClientId> = connected.iter().map(|(id, _)| id.clone()).collect();
        told(
            &mut shell,
            1..=u32::try_from(TOLD_WINDOWS).expect("a count"),
            &clients,
        );
        let (other, _other_end) = client(&display);
        let past = u32::try_from(TOLD_WINDOWS + 1).expect("a number");
        let window = |number: u32, client: &ClientId, title: &str| ShellChange::Window {
            window: WindowNumber(number),
            client: client.clone(),
            app_id: Some(WireString::new("org.example.Past").expect("no NUL")),
            program: 0,
            title: Some(WireString::new(title).expect("no NUL")),
            workspace: 0,
            attention: false,
        };
        assert_eq!(
            tell(&mut shell, window(past, &other, "One")),
            Some((past, other.clone(), Untold::Desktop))
        );
        // A window told already is told again, its change below the bound.
        assert_eq!(tell(&mut shell, window(1, &clients[0], "Changed")), None);
        // A place frees: the window refused is told, and the next is not.
        assert_eq!(
            tell(&mut shell, ShellChange::WindowClosed(WindowNumber(1))),
            None
        );
        assert_eq!(tell(&mut shell, window(past, &other, "Two")), None);
        assert_eq!(
            tell(&mut shell, window(past + 1, &other, "One")),
            Some((past + 1, other, Untold::Desktop))
        );
    }

    #[test]
    fn numbers_count_up_wrap_past_the_last_to_1_and_skip_those_held() {
        assert_eq!(next_number(0, |_| false), WindowNumber(1));
        assert_eq!(next_number(41, |_| false), WindowNumber(42));
        // Past u32::MAX: 1 again, never 0.
        assert_eq!(next_number(u32::MAX, |_| false), WindowNumber(1));
        // Numbers still held by windows are passed over.
        let held = [WindowNumber(1), WindowNumber(2), WindowNumber(4)];
        assert_eq!(
            next_number(u32::MAX, |number| held.contains(&number)),
            WindowNumber(3)
        );
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later

//! What the shell's components are told of the desktop, and what they may
//! ask of it: the windows by their numbers, the focus, the workspaces, the
//! overview and its slots, and the switcher's entries -- the state
//! `atomos_shell_v1` carries, which the shell's glue reads here and speaks
//! on the wire.
//!
//! While a component is bound ([`Desktop::record_shell_changes`]) every
//! change is recorded as it happens, replacing an untaken one of the same
//! thing, so that a client changing its title every frame holds one change,
//! not one a frame; the glue takes them after each dispatch
//! ([`Desktop::take_shell_changes`]) and sends them as one group, closed by
//! `done`. A component that binds is told the whole state at once
//! ([`Desktop::shell_state`]). A window is numbered when it is shown, from
//! 1, and no number is held by two windows at once.
//!
//! The shell's own windows are the toplevels of its components' connections:
//! the compositor is told which client is which component by the function
//! [`Desktop::classify_with`] is given, and places them by their part, never
//! as an application's window (`docs/desktop/ports/compositor.md`).

use atomos_wayland::geometry::{Logical, Rectangle};
use wayland_server::Client;

use super::Desktop;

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
    /// A notification's banner: centred below the top bar, never focused.
    Notifications,
}

/// How a client is told apart: the shell's component it is, if any.
pub type Classify = fn(&Client) -> Option<ShellSurface>;

/// One change the shell's components are told of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShellChange {
    /// A window is shown, or its application, title or workspace changed.
    Window {
        /// Its number.
        window: WindowNumber,
        /// The application id its toplevel set.
        app_id: Option<String>,
        /// The title it set.
        title: Option<String>,
        /// The number of its workspace, from 0.
        workspace: u32,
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
    /// Whether the overview is shown.
    Overview(bool),
    /// The switcher's entries and the index of the one chosen; no entries
    /// while it does not choose.
    Switcher {
        /// The windows, in the order shown.
        windows: Vec<WindowNumber>,
        /// The index of the chosen.
        chosen: u32,
    },
    /// Where the overview draws a window; a rectangle of no size where it
    /// draws it nowhere.
    Slot {
        /// The window.
        window: WindowNumber,
        /// Its slot on the output.
        rect: Rectangle<Logical>,
    },
}

/// A request a component made with a value outside its range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{value} is past the last workspace, {last}")]
pub struct OutOfRange {
    /// The value asked for.
    pub value: u32,
    /// The largest it may be.
    pub last: u32,
}

impl ShellChange {
    /// Whether this change makes `earlier`, not yet taken, needless: a
    /// later state of the same thing. A window that closed has no slot.
    fn replaces(&self, earlier: &Self) -> bool {
        match (self, earlier) {
            (
                Self::Window { window, .. } | Self::WindowClosed(window),
                Self::Window { window: old, .. } | Self::WindowClosed(old),
            )
            | (
                Self::WindowClosed(window) | Self::Slot { window, .. },
                Self::Slot { window: old, .. },
            ) => window == old,
            (Self::Focus(_), Self::Focus(_))
            | (Self::Workspaces { .. }, Self::Workspaces { .. })
            | (Self::Overview(_), Self::Overview(_))
            | (Self::Switcher { .. }, Self::Switcher { .. }) => true,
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

/// What the shell is told of `window`.
fn told_window(window: &super::Window) -> ShellChange {
    ShellChange::Window {
        window: window.number,
        app_id: window.toplevel.app_id(),
        title: window.toplevel.title(),
        workspace: told(window.workspace),
    }
}

/// A count or an index the shell is told, held to `u32`.
pub(super) fn told(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

impl Desktop {
    /// Tells the desktop how to know the shell's components' clients.
    pub fn classify_with(&mut self, classify: Classify) {
        self.management.classify = Some(classify);
    }

    /// Whether the changes are recorded for the shell: from when its
    /// first component binds until its last is gone. Either way the
    /// changes held so far are dropped; a component that binds is told the
    /// whole state (`shell_state`).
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
    pub fn shell_state(&self) -> Vec<ShellChange> {
        let mut state: Vec<ShellChange> = self
            .windows
            .iter()
            .filter(|window| window.location.is_some() && window.part.is_none())
            .map(told_window)
            .collect();
        state.push(self.told_workspaces());
        state.push(ShellChange::Focus(self.active_number()));
        state.push(ShellChange::Overview(self.management.overview.shown));
        state.push(self.told_switcher());
        // The slots while the overview is open alone: left, it keeps those
        // its windows move back from, which the shell has no use for.
        if self.management.overview.shown {
            state.extend(
                self.management
                    .overview
                    .slots
                    .iter()
                    .filter_map(|(id, rect)| {
                        let index = self.index_of(id)?;
                        Some(ShellChange::Slot {
                            window: self.windows[index].number,
                            rect: *rect,
                        })
                    }),
            );
        }
        state
    }

    /// Opens the overview, or leaves it.
    pub fn set_overview(&mut self, shown: bool) {
        self.show_overview(shown);
    }

    /// Raises and focuses the most recently used window of the application
    /// `app_id`, and leaves the overview; nothing where it has none.
    pub fn activate_application(&mut self, app_id: &str) {
        let window = self.recent.iter().find(|id| {
            self.index_of(id).is_some_and(|index| {
                self.windows[index].location.is_some()
                    && self.windows[index].toplevel.app_id().as_deref() == Some(app_id)
            })
        });
        if let Some(window) = window.cloned() {
            self.activate(&window);
            self.show_overview(false);
        }
    }

    /// Raises and focuses the window numbered `window`, showing its
    /// workspace, and leaves the overview; nothing where no such window is
    /// shown.
    pub fn activate_window(&mut self, window: WindowNumber) {
        if let Some(id) = self.id_of(window) {
            self.activate(&id);
            self.show_overview(false);
        }
    }

    /// Asks the client of the window numbered `window` to close it.
    pub fn close_window(&self, window: WindowNumber) {
        if let Some(index) = self.id_of(window).and_then(|id| self.index_of(&id)) {
            self.windows[index].toplevel.send_close();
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

    /// Where in the overview the windows are laid out, and where the
    /// workspaces' strip goes; a rectangle of no size for none. What a
    /// component asks is held to the output: the part of either off it is
    /// none, so no reckoning with it can leave `i32`.
    pub fn set_overview_areas(&mut self, windows: Rectangle<Logical>, strip: Rectangle<Logical>) {
        let output = self.output_rect();
        let held = |area: Rectangle<Logical>| area.intersection(output).unwrap_or_default();
        let (windows, strip) = (held(windows), held(strip));
        let overview = &mut self.management.overview;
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
    pub(super) fn id_of(&self, number: WindowNumber) -> Option<wayland_server::backend::ObjectId> {
        self.windows
            .iter()
            .find(|window| window.number == number && window.location.is_some())
            .map(|window| {
                use wayland_server::Resource as _;
                window.toplevel.wl_surface().id()
            })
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
        let (windows, chosen) = self.management.switcher.as_ref().map_or_else(
            || (Vec::new(), 0),
            |(windows, chosen)| (windows.clone(), *chosen),
        );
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
        let change = told_window(&self.windows[index]);
        if self.windows[index].told.as_ref() != Some(&change) {
            self.windows[index].told = Some(change.clone());
            self.record(change);
        }
    }

    /// The switcher's entries changed: `entries` and the index chosen, or
    /// none once it no longer chooses.
    pub fn set_switcher(
        &mut self,
        entries: Option<(Vec<wayland_server::backend::ObjectId>, usize)>,
    ) {
        self.management.switcher = entries;
        let change = self.told_switcher();
        self.record(change);
        // While a switcher of the shell's shows the choice, no window is
        // previewed above the others.
        self.damaged = true;
        self.pointer.stale = true;
    }
}

#[cfg(test)]
mod tests {
    use super::{WindowNumber, next_number};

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

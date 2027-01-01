// SPDX-License-Identifier: GPL-3.0-or-later

//! Modal dialogs attached to the window they belong to, as gnome-shell has
//! Mutter attach them by default (`attach-modal-dialogs`, which its
//! `00_org.gnome.shell.gschema.override` sets; Mutter 51 and gnome-shell 51
//! read, no line translated). GNOME's interface offers no setting of it,
//! and neither does the desktop.
//!
//! A window its client marks modal (`xdg_dialog_v1.set_modal`,
//! [`atomos_wayland::dialog`]) whose parent is an application's window
//! shown is attached to it (`meta_window_should_attach_to_parent`), while
//! it is shown, neither laid out nor full screen:
//!
//! - **Placed** centred on its parent across and down, held to the work
//!   area ([`place::attached`], `constrain_modal_dialog`), again whenever
//!   its parent moves or changes size and its own size changes.
//! - **Moved with its parent, never on its own:** a move asked of it -- its
//!   client's, or the person's with Super -- moves the window its chain of
//!   attachments ends at (`get_first_freefloating_window`), and a resize
//!   grows or shrinks it on both sides, as it stays centred (Mutter doubles
//!   the pointer's motion for it).
//! - **Raised, minimised and shown on a workspace with its parent:** raised
//!   with it, stacked above it (the stack's transient constraints); hidden
//!   while its parent is minimised (`ancestor_is_minimized`) and on its
//!   parent's workspace (`meta_window_change_workspace` carries the
//!   transients and ancestors). It is neither maximised, tiled, made full
//!   screen nor minimised itself: Mutter gives a window that is no normal
//!   one none of these (`meta_window_recalc_features`), and
//!   `wm_capabilities` tells it so from its first configure, its parent
//!   and hint arriving before it, as GTK sends them ([`WITHHELD`]).
//! - **Its parent marked as blocked:** darkened by a brightness of -0.3,
//!   gnome-shell's `WindowDimmer` (`DIM_BRIGHTNESS`) -- the shade the
//!   desktop darkens a window that does not answer with ([`super::DIMMED`])
//!   --, told it is activated while its dialog has the focus
//!   (`should_propagate_focus_appearance`), and handing the focus to its
//!   dialog when it is focused itself (`get_modal_transient`).
//!
//! A dialog unset modal is a window of its own again where it stands, as
//! Mutter leaves it; where its parent is minimised it is shown at once, as
//! the desktop hides a window with its parent only while it is attached --
//! Mutter hides every transient of a minimised ancestor, modal or not
//! (`ancestor_is_minimized`), a departure D-27 records. Given another
//! parent that is shown, it is attached to that one; one whose parent went
//! or was hidden is placed anew as a new window is placed, on its output,
//! and shown, as Mutter maps it again (`detach_foreach_func`). A window
//! full screen, maximised or tiled is attached to none.

use std::collections::BTreeMap;
use std::iter::successors;

use atomos_wayland::geometry::{Logical, Rectangle};
use atomos_wayland_protocols::xdg_shell::server::xdg_toplevel::{self, WmCapabilities};
use atomos_wayland_server::{ObjectId, Resource};

use super::window::Mode;
use super::{Changed, Desktop, Placed, Window, dimming, place};

/// What `wm_capabilities` does not tell a window that is, or is to be, an
/// attached modal dialog: what the desktop refuses it, as Mutter gives a
/// modal dialog no maximise, full screen or minimise
/// (`meta_window_recalc_features`).
const WITHHELD: [WmCapabilities; 3] = [
    WmCapabilities::Maximize,
    WmCapabilities::Fullscreen,
    WmCapabilities::Minimize,
];

/// The chain of attachments from the window at `index` up, as `parents`
/// holds each window's ([`Desktop::attached_parents`]): itself, the window
/// it is attached to, and on. A chain never loops (xdg-shell refuses a
/// parent that would), and is never walked past the windows' count.
pub(super) fn chain(parents: &[Option<usize>], index: usize) -> impl Iterator<Item = usize> + '_ {
    successors(Some(index), |at| parents.get(*at).copied().flatten()).take(parents.len())
}

/// Whether `window` may be attached as its client asks: an application's,
/// marked modal by its client, neither laid out nor full screen.
fn attachable(window: &Window) -> bool {
    window.part.is_none()
        && !window.fullscreen
        && window.mode == Mode::Floating
        && window.toplevel.is_modal()
}

impl Desktop {
    /// How many windows the desktop has looked at since it started, in
    /// what is counted: each search of the stack for a window by its
    /// surface (`index_of`, `window_of`) counts the windows it passed, and
    /// each pass that finds the windows' parents (`parents_held`, which the
    /// dialogs' passes make) every window, once more where it makes its
    /// map. The other passes over the stack are not counted. What the tests read
    /// to hold the dialogs' passes linear in the windows -- a search called
    /// once per window in them shows as a count quadratic in the windows --
    /// so that no client's count of windows buys it time of the
    /// compositor's beyond that (R22.33), counted, not timed.
    #[must_use]
    pub fn windows_looked_at(&self) -> u64 {
        self.looked_at.get()
    }

    /// `windows` more windows looked at ([`Self::windows_looked_at`]).
    pub(super) fn looked(&self, windows: usize) {
        let windows = u64::try_from(windows).unwrap_or(u64::MAX);
        self.looked_at
            .set(self.looked_at.get().saturating_add(windows));
    }

    /// For each window, the index of the window it belongs to, where it may
    /// be attached to it ([`attachable`]) and that window is an
    /// application's window shown -- where `shown` asks it, only for a
    /// window shown itself. One pass, linear in the windows: the windows'
    /// surfaces are looked up by one map, made only where a window may be
    /// attached at all, so that a desktop without modal dialogs pays for
    /// none.
    fn parents_held(&self, shown: bool) -> Vec<Option<usize>> {
        let mut held = vec![None; self.windows.len()];
        let wanted: Vec<(usize, ObjectId)> = self
            .windows
            .iter()
            .enumerate()
            .filter(|(_, window)| (!shown || window.location.is_some()) && attachable(window))
            .filter_map(|(index, window)| Some((index, window.toplevel.parent()?.id())))
            .collect();
        self.looked(self.windows.len());
        if wanted.is_empty() {
            return held;
        }
        self.looked(self.windows.len());
        let indices: BTreeMap<ObjectId, usize> = self
            .windows
            .iter()
            .enumerate()
            .map(|(index, window)| (window.toplevel.wl_surface().id(), index))
            .collect();
        for (index, parent) in wanted {
            held[index] = indices.get(&parent).copied().filter(|parent| {
                let window = &self.windows[*parent];
                window.part.is_none() && window.location.is_some()
            });
        }
        held
    }

    /// For each window, the index of the window it is attached to, a modal
    /// dialog of it: an application's window shown, marked modal by its
    /// client, neither laid out nor full screen, whose parent is an
    /// application's window shown.
    pub(super) fn attached_parents(&self) -> Vec<Option<usize>> {
        self.parents_held(true)
    }

    /// The index of the window the chain of attachments from the window at
    /// `index` ends at: itself, where it is attached to none.
    pub(super) fn attached_root(&self, index: usize) -> usize {
        chain(&self.attached_parents(), index)
            .last()
            .unwrap_or(index)
    }

    /// The index of the window the focus goes to for the window at
    /// `index`: the modal dialog attached to it -- the topmost, where
    /// several are -- and to that one its own, as Mutter hands the focus to
    /// a window's modal transient; itself, where none is attached.
    pub(super) fn modal_of(&self, index: usize) -> usize {
        let mut topmost = vec![None; self.windows.len()];
        for (at, parent) in self.attached_parents().into_iter().enumerate() {
            if let Some(parent) = parent {
                // The stack is bottom first: the last found is the topmost.
                topmost[parent] = Some(at);
            }
        }
        chain(&topmost, index).last().unwrap_or(index)
    }

    /// Every modal dialog attached to its parent as the windows stand now,
    /// and stacked above it ([`Self::follow_parents`],
    /// [`Self::stack_dialogs`]): called wherever the windows' stacking, or a
    /// window's parent, modal hint or being shown, may have changed --
    /// each window's commit, its going, its raising -- and changing
    /// nothing where all is as it was.
    pub(super) fn attach_dialogs(&mut self) {
        self.follow_parents();
        if self.stack_dialogs() {
            self.changed = Changed::Places;
            self.pointer.stale = true;
        }
    }

    /// Every modal dialog attached to its parent as the windows stand now,
    /// the stacking left as it is, so that every window keeps its index:
    /// called wherever a window's place, size, workspace or minimising may
    /// have changed, and changing nothing where all is as it was. A dialog
    /// no longer attached is left or placed anew ([`Self::detached`]); each
    /// attached one, its parent's before its own, is placed on its parent,
    /// minimised and on a workspace with it; each window is told what it
    /// may ask ([`WITHHELD`]) and marked blocked where a dialog is attached
    /// to it. One pass, linear in the windows.
    pub(super) fn follow_parents(&mut self) {
        let len = self.windows.len();
        let held = self.parents_held(false);
        let parents: Vec<Option<usize>> = held
            .iter()
            .zip(&self.windows)
            .map(|(parent, window)| parent.filter(|_| window.location.is_some()))
            .collect();
        let mut changed = false;
        let mut blocked = vec![false; len];
        for index in 0..len {
            let parent = parents[index].map(|parent| {
                blocked[parent] = true;
                self.windows[parent].toplevel.wl_surface().id()
            });
            let was = std::mem::replace(&mut self.windows[index].attached_to, parent.clone());
            changed |= was != parent;
            if parent.is_none()
                && let Some(was) = was
            {
                changed |= self.detached(index, &was);
            }
            let withheld = held[index].is_some();
            let window = &mut self.windows[index];
            if window.withheld != withheld {
                window.withheld = withheld;
                let told: &[WmCapabilities] = if withheld { &WITHHELD } else { &[] };
                if window.toplevel.withhold_capabilities(told)
                    && window.toplevel.is_configure_sent()
                {
                    let _serial = window.toplevel.send_configure();
                }
            }
        }
        for (window, blocked) in self.windows.iter_mut().zip(blocked) {
            window.blocked = blocked;
        }
        // Parents before their dialogs: from the windows attached to none,
        // down each chain.
        let mut dialogs: Vec<Vec<usize>> = vec![Vec::new(); len];
        for (index, parent) in parents.iter().enumerate() {
            if let Some(parent) = parent {
                dialogs[*parent].push(index);
            }
        }
        let mut order: Vec<usize> = (0..len).filter(|index| parents[*index].is_none()).collect();
        let mut next = 0;
        while let Some(&at) = order.get(next) {
            order.extend(dialogs[at].iter().copied());
            next += 1;
        }
        for index in order {
            if let Some(parent) = parents[index] {
                changed |= self.follow_parent(index, parent);
                self.tell_window(index);
            }
        }
        if changed {
            self.changed = Changed::Places;
            self.pointer.stale = true;
        }
    }

    /// The dialog at `index` put on its parent at `parent`: centred on it,
    /// minimised and on a workspace with it. Whether anything changed.
    fn follow_parent(&mut self, index: usize, parent: usize) -> bool {
        let held = &self.windows[parent];
        let (workspace, put_on, minimised) = (held.workspace, held.put_on, held.minimised);
        let on = held
            .location
            .map(|at| Rectangle::new(at, self.geometry(held.toplevel.wl_surface()).size));
        let size = self
            .geometry(self.windows[index].toplevel.wl_surface())
            .size;
        let at = on.map(|on| place::attached(size, on, self.work_area_in(self.output_under(on))));
        let window = &mut self.windows[index];
        let before = (window.location, window.workspace, window.minimised);
        window.location = at.or(window.location);
        window.workspace = workspace;
        window.put_on = put_on;
        window.minimised = minimised;
        before != (window.location, window.workspace, window.minimised)
    }

    /// Each attached dialog stacked beneath its parent moved to directly
    /// above it, with the dialogs moved to above it in turn, in the order
    /// they stood, so that dialogs raised with their parent keep their
    /// order among themselves; a dialog above its parent stays where it
    /// is, so that a window shown beneath the focused dialog stays beneath
    /// it. One pass, linear in the windows. Whether one moved.
    fn stack_dialogs(&mut self) -> bool {
        let parents = self.attached_parents();
        if parents.iter().all(Option::is_none) {
            return false;
        }
        let len = self.windows.len();
        let mut placed = vec![false; len];
        let mut waiting: Vec<Vec<usize>> = vec![Vec::new(); len];
        let mut order = Vec::with_capacity(len);
        for (at, parent) in parents.iter().enumerate() {
            match *parent {
                Some(parent) if !placed[parent] => waiting[parent].push(at),
                _ => {
                    // The window, then each dialog waiting for it, and each
                    // waiting for that one, depth first.
                    let mut next = vec![at];
                    while let Some(at) = next.pop() {
                        order.push(at);
                        placed[at] = true;
                        next.extend(std::mem::take(&mut waiting[at]).into_iter().rev());
                    }
                }
            }
        }
        // A window waiting for a chain that loops -- none does -- keeps its
        // place among those left.
        order.extend((0..len).filter(|at| !placed[*at]));
        if order.iter().copied().eq(0..len) {
            return false;
        }
        let mut windows: Vec<Option<Window>> = std::mem::take(&mut self.windows)
            .into_iter()
            .map(Some)
            .collect();
        self.windows = order
            .into_iter()
            .filter_map(|at| windows.get_mut(at).and_then(Option::take))
            .collect();
        true
    }

    /// The window at `index` no longer attached to the window of `parent`.
    /// Where that window went or was hidden, and the dialog still shows, it
    /// is placed anew as a new window is placed on its output, and shown,
    /// where it was hidden with its parent. Else it stays where it stands,
    /// shown where its parent is minimised: minimised only with its parent,
    /// never on its own, it is a window of its own now, which the desktop
    /// no longer hides with its parent (Mutter would keep it hidden while
    /// its ancestor is minimised; the module's documentation). Whether it
    /// was placed anew or shown.
    fn detached(&mut self, index: usize, parent: &ObjectId) -> bool {
        if self.windows[index].location.is_none() {
            return false;
        }
        let parent_shown = self
            .index_of(parent)
            .is_some_and(|parent| self.windows[parent].location.is_some());
        if parent_shown {
            return std::mem::replace(&mut self.windows[index].minimised, false);
        }
        let size = self
            .geometry(self.windows[index].toplevel.wl_surface())
            .size;
        let work = self.work_area_in(self.output_of(index));
        let others = self.others_shown(index, self.windows[index].workspace);
        let window = &mut self.windows[index];
        window.location = Some(place::place(size, work, None, &others));
        window.minimised = false;
        true
    }

    /// The window geometries of the windows shown on `workspace` but the
    /// one at `index`: what a window placed there is cascaded past.
    pub(super) fn others_shown(&self, index: usize, workspace: usize) -> Vec<Rectangle<Logical>> {
        self.windows
            .iter()
            .enumerate()
            .filter(|(other, window)| *other != index && window.is_shown_on(workspace))
            .filter_map(|(_, window)| {
                Some(Rectangle::new(
                    window.location?,
                    self.geometry(window.toplevel.wl_surface()).size,
                ))
            })
            .collect()
    }

    /// What is drawn over `window` where a modal dialog is attached to it:
    /// the shade gnome-shell dims it with.
    pub(super) fn place_blocked(&self, window: &Window, placed: &mut Vec<Placed>) {
        let surface = window.toplevel.wl_surface();
        let size = self.geometry(surface).size;
        placed.extend(
            window
                .location
                .filter(|_| window.blocked)
                .map(|at| Placed::Shade {
                    of: surface.clone(),
                    rect: Rectangle::new(at, size),
                    colour: dimming(),
                }),
        );
    }

    /// Each window told whether it is activated, where that changed: the
    /// window with the focus, and each window a modal dialog that has the
    /// focus is attached to, the chain up, are; no other is.
    pub(super) fn tell_activation(&self) {
        let mut appearing = vec![false; self.windows.len()];
        if let Some(active) = self
            .active
            .as_ref()
            .and_then(|active| self.index_of(active))
        {
            for at in chain(&self.attached_parents(), active) {
                appearing[at] = true;
            }
        }
        for (index, activated) in appearing.into_iter().enumerate() {
            let mut told = false;
            self.windows[index].toplevel.with_pending(|pending| {
                told = pending.states.contains(&xdg_toplevel::State::Activated);
            });
            if told != activated {
                self.tell_activated_at(index, activated);
            }
        }
    }
}

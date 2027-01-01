// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The desktop's side of [`crate::restoration`]: each application's window
//! claims a slot of what it is known by at its first configure, and is told
//! the layout that slot keeps in that configure -- its size, maximised,
//! tiled or full screen, its bounds those of its display -- so that its
//! first frame is drawn as it was; as it first shows it takes its place
//! and its workspace. From then on each window's layout is kept in its
//! slot whenever it settles: at every change but while the person drags it
//! or its edge, so that a drag is kept once, where it ends. A window given
//! back on the home display in place of its own, which is not shown, is
//! kept as it was, on its own display, until the person moves, resizes or
//! lays it out anew. A window that closes puts its slot first of those
//! closed, behind those of its identity still open
//! ([`Record::closed`]).
//!
//! What the person sees -- the workspace shown, the window focused, the
//! windows open -- is kept with the layouts as it changes, but not from a
//! window's closing until the person's next act -- a key or a button
//! pressed, or a gesture begun ([`Desktop::person_acted`]): so that
//! windows closed by the session's end, or by its programs' end with the
//! compositor's crash, leave it as the person last saw it. As the
//! compositor starts from it, the windows open at the end are awaited:
//! each comes back on its workspace without the focus, so that no window
//! coming back switches the workspace and none takes the keys by its
//! showing -- a window that only names an awaited application id and tag
//! looks like the one the person left (decision 0361's item 7 as amended
//! 2026-12-29, R22.88). Once the last has come back the window focused at
//! the end is focused again ([`Ground::Restored`]), which shows its
//! workspace, or, where none was, the workspace shown at the end is shown.
//! A window that never comes back -- its program closed it, or was not
//! started again -- ends the wait at the person's first act, which gives
//! back nothing: the person has begun.
//!
//! A window is known by its application id and the tag its client gave it
//! (xdg-toplevel-tag-v1), or, where its client named it in a session of
//! xdg-session-management-v1, by that session and name: such a window is
//! given back its layout only where its client asked for it
//! (`restore_toplevel`, told `restored` before its first configure), and
//! its layout is kept under its name from the moment it is named, also
//! when that is after it first showed (`add_toplevel`). A window whose
//! session ends -- destroyed, removed, taken over by another client -- is
//! kept by its application id and tag from then on, as any other. Each session's id is 128 bits of the kernel's randomness,
//! in hexadecimal: no secret, as a client that guessed another's would
//! only take over where its windows go.

use atomos_wayland::compositor::with_state;
use atomos_wayland::geometry::{Logical, Rectangle, Size};
use atomos_wayland::session_management::{SessionManagementHandler, SessionManagementState};
use atomos_wayland::xdg::ToplevelSurface;
use atomos_wayland_server::ObjectId;
use atomos_wayland_server::Resource;

use super::window::{Mode, Side, Window, pend_layout};
use super::{Changed, Desktop, Ground, place};
use crate::restoration::{
    self, Arrangement, Claimed, Display, Fitted, Held, Identity, Layout, Record, Scene, Shown,
};

/// What a window is given back as it first shows: its place and size
/// floating, on its display now, the number of its workspace, and whether
/// that display is the home display in place of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Restoring {
    floating: Rectangle<Logical>,
    workspace: usize,
    displaced: bool,
}

/// What the person saw at the end of the last start, and the windows open
/// then that have not come back yet.
#[derive(Debug)]
pub(super) struct Awaiting {
    scene: Scene,
    left: Vec<Held>,
}

/// Whether what the person sees is kept as it changes.
#[derive(Debug, Default)]
pub(super) enum Seeing {
    /// It is, at every change.
    #[default]
    Followed,
    /// A window closed since the person's last press: it is kept as it
    /// was until the next.
    Held,
    /// The windows open at the end of the last start are awaited, and what
    /// the person saw then is given back once they are all back.
    Awaiting(Awaiting),
}

/// What a window's layout was kept from, the last time it was: where it
/// is the same, its layout is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settled {
    output: Rectangle<Logical>,
    floating: Rectangle<Logical>,
    mode: Mode,
    fullscreen: bool,
    workspace: usize,
}

/// A display shown, as the record names it, with its area and work area.
struct Present {
    display: Display,
    area: Rectangle<Logical>,
    work: Rectangle<Logical>,
}

impl Desktop {
    /// Takes `record` as the layouts kept: read as the compositor starts.
    /// The windows open at the end of the last start are awaited.
    pub fn restore_from(&mut self, record: Record) {
        let scene = record.scene().clone();
        self.management.seeing = if scene.open.is_empty() {
            Seeing::Followed
        } else {
            Seeing::Awaiting(Awaiting {
                left: scene.open.clone(),
                scene,
            })
        };
        self.management.record = record;
        self.management.record_changed = false;
    }

    /// The person began -- pressed a key or a button, or began a gesture
    /// ([`Desktop::person_acted`]): what the person sees is kept from now
    /// on, and the windows of the last start are awaited no longer.
    pub(super) fn person_began(&mut self) {
        self.management.seeing = Seeing::Followed;
    }

    /// The window of the surface `window` was put where the person moves
    /// or resizes it: its layout is kept from then on, also where it was
    /// given back on a display not its own.
    pub(super) fn placed_by_the_person(&mut self, window: &ObjectId) {
        self.windows
            .iter_mut()
            .filter(|held| held.toplevel.wl_surface().id() == *window)
            .for_each(|held| held.displaced = false);
    }

    /// The layouts kept, as a record: each window's kept first, where it
    /// settled.
    #[must_use]
    pub fn kept_layouts(&mut self) -> &Record {
        self.follow_layouts();
        &self.management.record
    }

    /// Keeps each window's layout where it settled: at every flush, so
    /// that the layouts are kept for the session whether or not they are
    /// written.
    pub fn keep_layouts(&mut self) {
        self.follow_layouts();
    }

    /// The record written, where it changed since the last call.
    pub fn take_record(&mut self) -> Option<Vec<u8>> {
        std::mem::take(&mut self.management.record_changed).then(|| self.management.record.write())
    }

    /// What the window at `index` is known by: its session and its name in
    /// it, where its client named it in one; else its application id and
    /// tag. None for the shell's own, a kiosk's, a dialog -- any window with
    /// a parent -- and a window whose client gave it no application id.
    fn identity_of(&self, index: usize) -> Option<Identity> {
        if !self.may_be_kept(index) {
            return None;
        }
        self.windows[index]
            .toplevel
            .read_names(|names| Identity::of(&names))
            .flatten()
    }

    /// Whether the window at `index` may be known by anything: not the
    /// shell's own, a kiosk's or a dialog.
    fn may_be_kept(&self, index: usize) -> bool {
        let window = &self.windows[index];
        !self.is_kiosk() && window.part.is_none() && window.toplevel.parent().is_none()
    }

    /// Whether the window at `index` holds a slot of what it is known by
    /// now, or none where it is known by nothing: asked at every flush,
    /// without a copy of a name where it holds one.
    fn holds_its_identity(&self, index: usize) -> bool {
        let window = &self.windows[index];
        match &window.slot {
            Some((held, _)) => {
                self.may_be_kept(index)
                    && window
                        .toplevel
                        .read_names(|names| held.names(&names))
                        .unwrap_or(false)
            }
            None => self.identity_of(index).is_none(),
        }
    }

    /// The first slot of `identity` that no window but the one at `index`
    /// holds, and the layout it keeps: none where every slot is held.
    fn claim_for(&self, index: usize, identity: &Identity) -> Option<Claimed> {
        let held: Vec<usize> = self
            .windows
            .iter()
            .enumerate()
            .filter(|(other, _)| *other != index)
            .filter_map(|(_, window)| {
                window
                    .slot
                    .as_ref()
                    .filter(|(kept, _)| kept == identity)
                    .map(|(_, slot)| *slot)
            })
            .collect();
        self.management.record.claim(identity, &held)
    }

    /// The displays shown, as the record names them.
    fn present(&self) -> Vec<Present> {
        self.outputs
            .iter()
            .map(|shown| {
                let area = super::outputs::area_of(&shown.output);
                Present {
                    display: Display {
                        connector: String::from(shown.identity.name.clone()),
                        make: String::from(shown.identity.make.clone()),
                        model: String::from(shown.identity.model.clone()),
                    },
                    area,
                    work: self.work_area_in(area),
                }
            })
            .collect()
    }

    /// The window at `index`, at its first configure, claims a slot of
    /// what it is known by; where that slot keeps a layout, it is laid out
    /// as it was, and its first configure says so: the size of its layout,
    /// its states, and the size of its display as its bounds. A layout the
    /// window cannot take now -- maximised or tiled with sizes of its own
    /// that do not allow it -- is floating. A window its client asked to
    /// be maximised or full screen before it first showed is so: the
    /// client's own word, as a player started full screen, comes before
    /// what was kept, and its place and size floating are given back.
    pub(super) fn pend_restored(&mut self, index: usize) {
        let Some(identity) = self.identity_of(index) else {
            return;
        };
        let Some(Claimed { slot, layout }) = self.claim_for(index, &identity) else {
            return;
        };
        self.management.record_changed |= self.management.record.used(&identity);
        self.windows[index].slot = Some((identity, slot));
        self.windows[index].settled = None;
        // A window its client named to keep, not to restore, starts anew.
        let asked = self.windows[index]
            .toplevel
            .session_name()
            .is_none_or(|named| named.restoring);
        // Where no display is shown, nothing is given back.
        let Some((layout, fit, bounds)) = layout.filter(|_| asked).and_then(|layout| {
            self.fit_kept(index, &layout)
                .map(|(fit, bounds)| (layout, fit, bounds))
        }) else {
            return;
        };
        let window = &mut self.windows[index];
        window.floating = Some(fit.floating);
        if !window.fullscreen && window.mode == Mode::Floating {
            window.fullscreen = layout.fullscreen;
            let mode = match layout.arrangement {
                Arrangement::Floating => Mode::Floating,
                Arrangement::Maximised if self.can_maximise(index) => Mode::Maximised,
                Arrangement::TiledLeft if self.can_tile(index) => Mode::Tiled(Side::Left),
                Arrangement::TiledRight if self.can_tile(index) => Mode::Tiled(Side::Right),
                Arrangement::Maximised | Arrangement::TiledLeft | Arrangement::TiledRight => {
                    Mode::Floating
                }
            };
            self.windows[index].mode = mode;
        }
        self.windows[index].restoring = Some(Restoring {
            floating: fit.floating,
            workspace: usize::try_from(layout.workspace).unwrap_or(usize::MAX),
            displaced: !fit.own,
        });
        let size = self
            .laid_out_rect(index)
            .map_or(fit.floating.size, |rect| rect.size);
        let window = &self.windows[index];
        pend_layout(window, Some(size));
        window
            .toplevel
            .with_pending(|pending| pending.bounds = Some(bounds));
        // Told before the configure that gives it back, where its client
        // named it to be restored.
        window.toplevel.tell_restored();
    }

    /// Where `layout` is given back to the window at `index` on the
    /// displays shown now ([`restoration::fitted`]), and the size of that
    /// display: none where none is shown.
    fn fit_kept(&self, index: usize, layout: &Layout) -> Option<(Fitted, Size<Logical>)> {
        let (smallest, largest) = with_state(self.windows[index].toplevel.wl_surface(), |state| {
            (state.min_size, state.max_size)
        })
        .unwrap_or_default();
        let present = self.present();
        let shown: Vec<Shown<'_>> = present
            .iter()
            .map(|present| Shown {
                display: &present.display,
                area: present.area,
                work: present.work,
            })
            .collect();
        let home = self.home();
        let home = present
            .iter()
            .position(|present| present.area == home)
            .unwrap_or(0);
        let fit = restoration::fitted(layout, &shown, home, smallest, largest)?;
        present
            .get(fit.display)
            .map(|present| (fit, present.area.size))
    }

    /// The window at `index`, whose surface is `id`, first shown `size`
    /// large, given back `restoring`: on its workspace -- the last where
    /// fewer are left -- at its place floating, held wholly on its work
    /// area at the size its client took, or laid out as it was. One of the
    /// windows of the last start awaited comes back without the focus, the
    /// least recent of the windows, until the window focused at the end is
    /// given it back ([`Desktop::returned`]); every other is focused on a
    /// ground alone ([`Desktop::focus_shown`]).
    pub(super) fn map_restored(
        &mut self,
        index: usize,
        id: &ObjectId,
        restoring: Restoring,
        size: Size<Logical>,
    ) {
        let workspace = restoring.workspace.min(self.management.workspaces.last());
        self.windows[index].workspace = workspace;
        self.windows[index].put_on = restoring.workspace;
        self.windows[index].displaced = restoring.displaced;
        let work = self.work_area_in(self.output_under(restoring.floating));
        let laid_out = self.laid_out_rect(index);
        if laid_out.is_none() {
            // A window that sized itself otherwise than it was asked is
            // held whole on its work area at its own size.
            let at = place::hold(Rectangle::new(restoring.floating.location, size), work);
            self.windows[index].floating = Some(Rectangle::new(at, size));
        }
        let floating = self.windows[index].floating.unwrap_or(restoring.floating);
        self.windows[index].location =
            Some(laid_out.map_or(floating.location, |rect| rect.location));
        // Given back on another display than the primary, it shows the
        // workspace shown, whichever it was kept on (`super::slide`).
        self.hold_on_active(index);
        self.changed = Changed::Places;
        self.tell_window(index);
        if self.is_awaited(index) {
            // One of the windows of the last start: it comes back without
            // the focus, the least recent of the windows, and wants no
            // attention, being awaited (decision 0361, item 7, as amended
            // 2026-12-29).
            self.recent.push(id.clone());
        } else {
            // Given back its place, it is focused on a ground alone, as
            // every window shown (R22.88).
            self.focus_shown(index, id, None);
        }
        self.settle_workspaces();
        self.lay_out_overview();
    }

    /// Whether the window at `index` is one of the windows of the last
    /// start, awaited: its identity and slot are among those not yet back.
    fn is_awaited(&self, index: usize) -> bool {
        let Seeing::Awaiting(awaiting) = &self.management.seeing else {
            return false;
        };
        self.windows[index]
            .slot
            .as_ref()
            .is_some_and(|(identity, slot)| {
                awaiting
                    .left
                    .iter()
                    .any(|held| held.identity == *identity && held.slot == *slot)
            })
    }

    /// The window of the surface `id` was first shown: where the windows
    /// of the last start are awaited and it is one of them, it came back;
    /// once the last has, what the person saw is given back.
    pub(super) fn returned(&mut self, id: &ObjectId) {
        let Seeing::Awaiting(awaiting) = &mut self.management.seeing else {
            return;
        };
        let back = self
            .windows
            .iter()
            .find(|window| window.toplevel.wl_surface().id() == *id)
            .and_then(|window| window.slot.as_ref());
        awaiting.left.retain(|held| {
            back.is_none_or(|(identity, slot)| held.identity != *identity || held.slot != *slot)
        });
        if !awaiting.left.is_empty() {
            return;
        }
        let scene = std::mem::take(&mut awaiting.scene);
        self.management.seeing = Seeing::Followed;
        let focused = scene.focused.as_ref().and_then(|focused| {
            self.windows
                .iter()
                .find(|window| window.location.is_some() && holds(window, focused))
                .map(|window| window.toplevel.wl_surface().id())
        });
        match focused {
            Some(focused) => self.focus(&focused, Ground::Restored),
            None => self.show_workspace(usize::try_from(scene.workspace).unwrap_or(usize::MAX)),
        }
    }

    /// The window of `toplevel` closes: its layout kept as it is now, its
    /// slot is put first of those its identity's windows closed, behind
    /// those still open, theirs following ([`Record::closed`]); what the
    /// person sees is kept as it was until the next press.
    pub(super) fn closing(&mut self, toplevel: &ToplevelSurface) {
        self.follow_layouts();
        let Some((index, (identity, slot))) = self
            .windows
            .iter()
            .enumerate()
            .find(|(_, window)| window.toplevel == *toplevel)
            .and_then(|(index, window)| Some((index, window.slot.clone()?)))
        else {
            return;
        };
        if self.windows[index].location.is_some()
            && matches!(self.management.seeing, Seeing::Followed)
        {
            self.management.seeing = Seeing::Held;
        }
        let open: Vec<usize> = self
            .windows
            .iter()
            .enumerate()
            .filter(|(other, _)| *other != index)
            .filter_map(|(_, window)| {
                window
                    .slot
                    .as_ref()
                    .filter(|(kept, _)| *kept == identity)
                    .map(|(_, held)| *held)
            })
            .collect();
        let Some(moved) = self.management.record.closed(&identity, slot, &open) else {
            return;
        };
        self.management.record_changed = true;
        let new = |old: usize| moved.get(old).copied().unwrap_or(old);
        for window in &mut self.windows {
            if let Some((kept, held)) = &mut window.slot
                && *kept == identity
            {
                *held = new(*held);
            }
        }
        if let Seeing::Awaiting(awaiting) = &mut self.management.seeing {
            restoration::move_held(&mut awaiting.left, &identity, &moved);
        }
    }

    /// Keeps what the person sees -- the workspace shown, the window
    /// focused, the windows open -- where it changed: but while the
    /// windows of the last start are awaited, and from a window's closing
    /// until the next press. Nothing copied where nothing changed.
    fn follow_scene(&mut self) {
        if !matches!(self.management.seeing, Seeing::Followed) {
            return;
        }
        let workspace = u32::try_from(self.management.workspaces.active()).unwrap_or(u32::MAX);
        let shown = |window: &&Window| window.location.is_some() && window.slot.is_some();
        let focused = self.active_window().filter(|window| shown(window));
        let scene = self.management.record.scene();
        let same = scene.workspace == workspace
            && match (&scene.focused, focused) {
                (Some(held), Some(window)) => holds(window, held),
                (None, None) => true,
                _ => false,
            }
            && scene.open.len() == self.windows.iter().filter(shown).count()
            && self
                .windows
                .iter()
                .filter(shown)
                .zip(&scene.open)
                .all(|(window, held)| holds(window, held));
        if same {
            return;
        }
        let held = |window: &Window| {
            window.slot.as_ref().map(|(identity, slot)| Held {
                identity: identity.clone(),
                slot: *slot,
            })
        };
        let scene = Scene {
            workspace,
            focused: focused.and_then(held),
            open: self.windows.iter().filter(shown).filter_map(held).collect(),
        };
        self.management.record_changed |= self.management.record.see(scene);
    }

    /// The window at `index` holds a slot of what it is known by now: a
    /// window its client named in a session, or tagged, or gave an
    /// application id, since its first configure is kept under that from
    /// then on, in the first slot no other window of it holds; one whose
    /// session ended is kept as its application's from then on, and one
    /// that became a dialog is kept no more.
    fn follow_identity(&mut self, index: usize) {
        if self.holds_its_identity(index) {
            return;
        }
        let slot = match self.identity_of(index) {
            Some(now @ Identity::Session { .. }) => Some((now, 0)),
            Some(now) => self
                .claim_for(index, &now)
                .map(|claimed| (now, claimed.slot)),
            None => None,
        };
        let window = &mut self.windows[index];
        window.slot = slot;
        window.settled = None;
    }

    /// Keeps the layout of every window that holds a slot where it differs
    /// from its slot's, and the window settled: shown, and neither dragged
    /// nor resized by the pointer now; each window kept under what it is
    /// known by now (`follow_identity`).
    fn follow_layouts(&mut self) {
        let mut displays = None;
        for index in 0..self.windows.len() {
            if self.windows[index].location.is_some() {
                self.follow_identity(index);
            }
            let window = &self.windows[index];
            let (Some((identity, slot)), Some(location)) = (&window.slot, window.location) else {
                continue;
            };
            let surface = window.toplevel.wl_surface();
            if window.displaced || self.pointer.is_placing(&surface.id()) {
                continue;
            }
            let size = self.geometry(surface).size;
            let floating = match window.floating {
                Some(floating) if window.mode != Mode::Floating || window.fullscreen => floating,
                _ => Rectangle::new(location, size),
            };
            let output = self.output_of(index);
            let settled = Settled {
                output,
                floating,
                mode: window.mode,
                fullscreen: window.fullscreen,
                workspace: window.put_on,
            };
            // Nothing copied, nor any display named, for a window that did
            // not change since it was last kept; nothing kept of one on no
            // display shown -- none is, its lid closed --: it is kept as it
            // was.
            let changed = window.settled != Some(settled);
            let Some(layout) = changed
                .then(|| {
                    displays
                        .get_or_insert_with(|| self.present())
                        .iter()
                        .find(|present| present.area == output)
                        .map(|on| Layout {
                            display: on.display.clone(),
                            x: floating.location.x.saturating_sub(on.area.location.x),
                            y: floating.location.y.saturating_sub(on.area.location.y),
                            width: floating.size.width,
                            height: floating.size.height,
                            arrangement: match window.mode {
                                Mode::Floating => Arrangement::Floating,
                                Mode::Maximised => Arrangement::Maximised,
                                Mode::Tiled(Side::Left) => Arrangement::TiledLeft,
                                Mode::Tiled(Side::Right) => Arrangement::TiledRight,
                            },
                            fullscreen: window.fullscreen,
                            workspace: u32::try_from(window.put_on).unwrap_or(u32::MAX),
                        })
                })
                .flatten()
            else {
                continue;
            };
            let (identity, slot) = (identity.clone(), *slot);
            self.management.record_changed |= self.management.record.keep(&identity, slot, layout);
            self.windows[index].settled = Some(settled);
        }
        self.follow_scene();
    }
}

/// Whether `window` holds the slot `held` names.
fn holds(window: &Window, held: &Held) -> bool {
    window
        .slot
        .as_ref()
        .is_some_and(|(identity, slot)| *identity == held.identity && *slot == held.slot)
}

impl SessionManagementHandler for Desktop {
    fn session_management_state(&mut self) -> &mut SessionManagementState {
        &mut self.sessions
    }

    fn knows_session(&self, session: &str) -> bool {
        self.management.record.has_session(session)
    }

    fn new_session_id(&mut self) -> Option<String> {
        let mut bytes = [0_u8; 16];
        atomos_syscall_process::random::fill(&mut bytes).ok()?;
        Some(atomos_hexadecimal::encode(bytes))
    }

    fn session_removed(&mut self, session: &str) {
        self.management.record_changed |= self.management.record.forget_session(session);
    }

    fn window_removed(&mut self, session: &str, name: &str) {
        // Every name the protocol lets a client give is one a window is
        // known by.
        let forgot = Identity::session(session, name)
            .is_some_and(|identity| self.management.record.forget(&identity));
        self.management.record_changed |= forgot;
    }

    fn window_renamed(&mut self, session: &str, from: &str, to: &str) {
        self.management.record_changed |= self.management.record.rename(session, from, to);
    }
}

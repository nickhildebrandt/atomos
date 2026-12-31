// SPDX-License-Identifier: GPL-3.0-or-later

//! What a person sees of the clients' surfaces, and what follows from it:
//! the frame callbacks, answered only to a surface seen (rules R22.29), and
//! an application's window suspended once nobody has seen it for a while
//! (xdg-shell's `suspended`, version 6).
//!
//! **Seen.** At each frame of the primary output -- the one that paces the
//! clients -- every output's elements are reckoned as the scene reckons
//! them ([`crate::scene::Exposure`]): a surface is seen where any of it is
//! on an output and not hidden by what is opaque above it, its opaque
//! region included. A window minimised or on a workspace not shown is not
//! drawn, and so not seen; one shown in the overview, in its slot or in a
//! workspace's thumbnail, is, as Mutter counts a window actor's mapped
//! clones. The pointer's image a client set is seen where it is on an
//! output: it is drawn above everything. A screen that is off or another
//! session's draws no frame, and so answers no callback until it shows
//! again; and while it is dark -- every monitor blanked, or the session
//! away from the front -- nothing is seen ([`Desktop::darken`]). Lit
//! again, what was seen before is seen at once, before the first frame
//! after the wake ([`Desktop::light`]), and that frame finds the rest.
//!
//! **Frame callbacks.** A surface's callbacks are answered at the first
//! frame after its commit that shows any of it, as `wl_surface.frame` asks
//! of a compositor ("avoid signaling the frame callbacks if the surface is
//! not visible in any way ... completely obscured by other opaque
//! surfaces"): a client that draws its next frame when told waits, and
//! draws nothing nobody sees. Here atomos is stricter than Mutter, whose
//! stage answers an obscured surface's callbacks whenever it updates for
//! anything else (`emit_frame_callbacks_for_stage_view`), so that a covered
//! window draws at the pointer's pace. Whatever makes a surface seen again
//! -- a window moved, raised, shown or uncovered -- changes the screen, and
//! the frame that follows answers what waited. A surface gone has its
//! callbacks answered at the next frame of the primary output, whatever
//! asks for it: nothing of it is left to show. The overview's component,
//! hidden while the overview is left, is held ready: its callbacks are
//! answered at each frame -- none runs while the outputs are dark -- so that it is drawn
//! before it is shown (`ready`). And a window told it is
//! suspended has its callbacks answered at the next frame, seen or not: a
//! toolkit applies a configure at its next frame -- GTK in its frame
//! clock's layout -- so a window whose frame waits would never learn it is
//! suspended. It draws that one frame, for nobody, as under Mutter, whose
//! stage answers the callbacks anyway.
//!
//! **Suspended.** Mutter's rule (`window.c`, `update_suspend_state`): a
//! window no surface of which is seen is hidden, and told it is suspended
//! once it has been hidden for [`SUSPEND_AFTER_US`]; seen again, it is told
//! it is not, at once. A window whose client took its buffer away starts
//! anew, as Mutter's does once it is unmanaged. Neither are a window whose
//! client bound a version of xdg-shell before the state, which could not be
//! told, nor the shell's own parts: in GNOME they are the shell itself,
//! which runs in the compositor, and is never told so.
//!
//! **Cast.** What a screen cast shows is seen as what the screen shows is
//! ([`super::cast`]): its callbacks answered, its window not suspended --
//! also while dark, when the casts' frames answer them.
//!
//! **Dark.** A dark screen hides every window, which is suspended after
//! [`SUSPEND_AFTER_US`] like any hidden one, and its callbacks that wait
//! answered at once, there being no frame, for its toolkit to apply the
//! state. Here atomos departs from Mutter, whose suspension follows only
//! whether a window's actor is mapped and not obscured on its stage
//! (`window.c`), which blanking the monitors leaves as it is: with nobody
//! at the seat an app in view kept reading and drawing for nobody, a drain
//! measured on the laptop (laptopheat). Suspended is a hint and no more:
//! the state is sent and frame callbacks are held, and a client's sound,
//! its downloads and a player's playback go on.
//!
//! **Drawn anew.** Seen again, Mutter shows a window as it was: its last
//! buffer, at once. So does atomos for an application's window -- but not
//! for a window of a trusted role's -- the greeter's, the lock's, the
//! protected dialog's ([`ShellRole::is_trusted`]). Their last picture is
//! one nobody may be shown on a return: the clock stopped where they were
//! hidden, a password half typed, a list of people gone stale; and once
//! told it is suspended, the greeter wipes what was typed. Such a window
//! told it is suspended is withheld ([`ShownAgain::Withheld`]): left out
//! of every frame -- its place shows what lies beneath it, the background
//! where it is the session's one window -- until it commits a buffer after
//! it is told it is not, however long that takes; no time lets its old
//! picture back. While withheld it is reckoned as drawn: seen where it
//! would be, so that its return is found as any window's is and its frame
//! callbacks are answered for it to draw, and hiding what it would cover.
//! A window never told -- hidden for less than [`SUSPEND_AFTER_US`], or
//! bound before xdg-shell 6 -- returns as it was, for its client, never
//! told it went, has no cause to draw anew and would leave its place empty.
//! The lock's own surfaces (`ext_session_lock_v1`) are no windows, and
//! that protocol has no suspended state to tell them: they are shown as
//! they were when lit again.

use std::collections::BTreeSet;
use std::mem;

use atomos_graphics::Rect;
use atomos_wayland::compositor::surface_tree;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::wayland::server::wl_callback::WlCallback;
use atomos_wayland_protocols::xdg_shell::server::xdg_toplevel;
use atomos_wayland_server::ObjectId;
use atomos_wayland_server::Resource as _;

use super::{Changed, Desktop, Drawn, Held, every_surface};
use crate::paint::{self, View};
use crate::scene::Exposure;
use crate::scene::region::intersection;
use crate::time::callback_time;

/// How long an application's window is hidden before it is told it is
/// suspended: Mutter's `SUSPEND_HIDDEN_TIMEOUT_S`, three seconds -- long
/// enough that a window passed over in a switch, or covered for a moment,
/// is not suspended and woken again.
pub const SUSPEND_AFTER_US: i64 = 3_000_000;

/// How a window is shown when it is seen again after it was told it is
/// suspended (the module's "Drawn anew").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShownAgain {
    /// As it was, its last buffer at once: an application's window, a
    /// part of the shell's.
    AsItWas,
    /// Only as it draws after it is told it is not suspended: a window of
    /// a client of a trusted role ([`ShellRole::is_trusted`]), not withheld
    /// now.
    DrawnAnew,
    /// A window [`ShownAgain::DrawnAnew`] told it is suspended: left out of
    /// every frame until it commits a buffer after it is told it is not.
    Withheld,
}

impl ShownAgain {
    /// How a window of a client of `role` is shown again: drawn anew where
    /// its role is trusted ([`ShellRole::is_trusted`]) -- the greeter's and
    /// the lock's, whose old picture is no picture to show on a return (the
    /// module's "Drawn anew"), and the protected dialog's, which as a part
    /// is never suspended, and whose old picture would be no question to
    /// show either; the shell's parts, the launcher's and the input
    /// method's, and a public or a sandboxed client's, of no role, as it
    /// was.
    #[must_use]
    pub const fn of(role: Option<ShellRole>) -> Self {
        match role {
            Some(role) if role.is_trusted() => Self::DrawnAnew,
            Some(_) | None => Self::AsItWas,
        }
    }
}

/// What the last frame of the primary output found a person sees, with the
/// buffers it was reckoned in.
#[derive(Debug, Default)]
pub(super) struct Occlusion {
    exposure: Exposure,
    exposed: BTreeSet<ObjectId>,
    /// Whether every output is dark: blanked, or the session away.
    dark: bool,
    /// What was seen as the outputs went dark, seen again once lit.
    lit: BTreeSet<ObjectId>,
    /// The callbacks answered at the next frame whether seen or not: those
    /// of windows told they are suspended, and those past
    /// [`super::HELD_CALLBACKS`].
    pub(super) released: Vec<Held>,
}

/// Where an application's window stands as to its suspension, as Mutter's
/// `MetaWindowSuspendState` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Suspension {
    /// Seen, or not shown at all.
    #[default]
    Active,
    /// Seen by nobody since this time, in microseconds of
    /// `CLOCK_MONOTONIC`, and not yet told so.
    Hidden {
        /// When it was last seen.
        since_us: i64,
    },
    /// Told it is suspended.
    Suspended,
}

impl Desktop {
    /// Finds what a person sees of the surfaces at `now_us`, after a frame
    /// of the primary output drew or found nothing to draw: what the
    /// clients' frame callbacks are answered by ([`Desktop::take_callbacks`]),
    /// and what each application's window's suspension follows. A window
    /// withheld is reckoned as drawn: seen where it would be.
    pub fn update_occlusion(&mut self, now_us: i64) {
        let mut exposure = mem::take(&mut self.occlusion.exposure);
        let mut exposed = mem::take(&mut self.occlusion.exposed);
        exposed.clear();
        // Each output as it is drawn, in its own pixels at its scale.
        let views: Vec<View> = self
            .outputs
            .iter()
            .map(|shown| View::of(&shown.output.state()))
            .collect();
        for view in &views {
            let drawn: Vec<Drawn<'_>> = self
                .drawn_of(self.placed_withheld_too(), view.area(), every_surface)
                .collect();
            let elements: Vec<_> = drawn
                .iter()
                .map(|drawn| paint::element(drawn, view))
                .collect();
            for (drawn, seen) in drawn.iter().zip(exposure.of(&elements, view.size)) {
                if let (
                    true,
                    Drawn::Texture {
                        surface: Some(surface),
                        ..
                    },
                ) = (*seen, drawn)
                {
                    exposed.insert(surface.clone());
                }
            }
        }
        // The pointer's own surface, seen where its image lies on an output.
        let pointer = self.pointer_position();
        if let Some(surface) = self.pointer.cursor_surface()
            && views.iter().any(|view| {
                self.cursor(view.scale).is_some_and(|shown| {
                    let on = paint::cursor_on(shown, pointer, view);
                    intersection(on.destination, Rect::of(view.size)).is_some()
                })
            })
        {
            exposed.insert(surface.id());
        }
        self.occlusion.exposure = exposure;
        self.occlusion.exposed = exposed;
        self.follow_suspension(now_us);
    }

    /// Every output dark at `now_us` -- blanked, or the session away from
    /// the front: nothing is seen from now, and every application's window
    /// is hidden. What was seen is kept for [`Desktop::light`].
    pub fn darken(&mut self, now_us: i64) {
        if self.occlusion.dark {
            return;
        }
        self.occlusion.dark = true;
        self.occlusion.lit = mem::take(&mut self.occlusion.exposed);
        self.follow_suspension(now_us);
    }

    /// The outputs lit again at `now_us`: what was seen as they went dark
    /// is seen again at once, its windows told they are not suspended
    /// before the first frame, which finds what is seen now.
    pub fn light(&mut self, now_us: i64) {
        if !self.occlusion.dark {
            return;
        }
        self.occlusion.dark = false;
        self.occlusion.exposed = mem::take(&mut self.occlusion.lit);
        self.follow_suspension(now_us);
    }

    /// Whether every output is dark: blanked, or the session away from the
    /// front ([`Desktop::darken`]).
    #[must_use]
    pub const fn is_dark(&self) -> bool {
        self.occlusion.dark
    }

    /// Whether the last frame of the primary output found any of
    /// `surface` seen -- of a window withheld, seen were it drawn.
    #[must_use]
    pub fn is_exposed(&self, surface: &ObjectId) -> bool {
        self.occlusion.exposed.contains(surface)
    }

    /// The frame callbacks the frame of the primary output answers, taken:
    /// those of the surfaces seen at it, and of surfaces gone, as
    /// [`Desktop::update_occlusion`] found them, those of windows told
    /// they are suspended since, and those of the overview's component held
    /// ready while it is hidden (`ready`). Those of a surface nobody sees
    /// wait for a frame that shows it.
    pub fn take_callbacks(&mut self) -> Vec<WlCallback> {
        // Asked only where a callback waits: most frames answer none.
        let ready = if self.unexposed.is_empty() && self.callbacks.is_empty() {
            Vec::new()
        } else {
            self.held_ready()
        };
        let exposed = &self.occlusion.exposed;
        let mut answered: Vec<WlCallback> = self
            .occlusion
            .released
            .drain(..)
            .map(|held| held.callback)
            .collect();
        let mut waiting = Vec::new();
        let cast = &self.casts.shown;
        for held in self.unexposed.drain(..).chain(self.callbacks.drain(..)) {
            let id = held.surface.id();
            if !held.surface.is_alive()
                || exposed.contains(&id)
                || ready.contains(&id)
                || cast.contains(&id)
            {
                answered.push(held.callback);
            } else {
                waiting.push(held);
            }
        }
        self.unexposed = waiting;
        self.count_held();
        answered
    }

    /// The frame callbacks held counted again, client by client: those
    /// waiting for their surface to be seen and those waiting for a frame.
    pub(super) fn count_held(&mut self) {
        self.held.clear();
        for held in self.unexposed.iter().chain(&self.callbacks) {
            *self.held.entry(held.client.clone()).or_default() += 1;
        }
    }

    /// How many frame callbacks wait for their surface to be seen.
    #[must_use]
    pub fn unexposed_callbacks(&self) -> usize {
        self.unexposed.len()
    }

    /// Each application's window's suspension, as what is seen at `now_us`
    /// stands: hidden from now where nothing of it is seen, told it is not
    /// suspended where it was and is seen again. A window not shown was
    /// set anew as it went ([`super::focus::Gone`]).
    pub(super) fn follow_suspension(&mut self, now_us: i64) {
        self.find_cast();
        for index in 0..self.windows.len() {
            let window = &self.windows[index];
            if window.part.is_some()
                || window.location.is_none()
                || !window.toplevel.knows(xdg_toplevel::State::Suspended)
            {
                continue;
            }
            let seen = surface_tree(window.toplevel.wl_surface())
                .iter()
                .any(|(surface, _)| {
                    let id = surface.id();
                    self.occlusion.exposed.contains(&id) || self.casts.shown.contains(&id)
                });
            match (seen, window.suspension) {
                (false, Suspension::Hidden { .. } | Suspension::Suspended) => {}
                (true, Suspension::Suspended) => {
                    self.windows[index].suspension = Suspension::Active;
                    self.tell_suspension(index, false, now_us);
                }
                (true, Suspension::Active | Suspension::Hidden { .. }) => {
                    self.windows[index].suspension = Suspension::Active;
                }
                (false, Suspension::Active) => {
                    self.windows[index].suspension = Suspension::Hidden { since_us: now_us };
                }
            }
        }
    }

    /// Tells each window hidden for [`SUSPEND_AFTER_US`] by `now_us` that
    /// it is suspended; while dark, a window mapped since is hidden too,
    /// no frame finding it.
    pub(super) fn advance_suspension(&mut self, now_us: i64) {
        if self.occlusion.dark {
            self.follow_suspension(now_us);
        }
        for index in 0..self.windows.len() {
            if let Suspension::Hidden { since_us } = self.windows[index].suspension
                && since_us.saturating_add(SUSPEND_AFTER_US) <= now_us
            {
                self.windows[index].suspension = Suspension::Suspended;
                self.tell_suspension(index, true, now_us);
            }
        }
    }

    /// When the next hidden window is to be told it is suspended, in
    /// microseconds of `CLOCK_MONOTONIC`.
    pub(super) fn suspension_deadline(&self) -> Option<i64> {
        self.windows
            .iter()
            .filter_map(|window| match window.suspension {
                Suspension::Hidden { since_us } => Some(since_us.saturating_add(SUSPEND_AFTER_US)),
                Suspension::Active | Suspension::Suspended => None,
            })
            .min()
    }

    /// Tells the window at `index` it is `suspended`, or not, at `now_us`,
    /// by a configure that changes nothing else; told it is, its callbacks
    /// that wait are answered at the next frame, for it to apply the
    /// configure -- at once while dark, there being no frame -- and a
    /// window [`ShownAgain::DrawnAnew`] is withheld from then on, until it
    /// commits a buffer after it is told it is not.
    fn tell_suspension(&mut self, index: usize, suspended: bool, now_us: i64) {
        if suspended && self.windows[index].shown_again == ShownAgain::DrawnAnew {
            self.windows[index].shown_again = ShownAgain::Withheld;
            self.changed = self.changed.max(Changed::Pixels);
        }
        let toplevel = &self.windows[index].toplevel;
        if suspended {
            let tree: BTreeSet<ObjectId> = surface_tree(toplevel.wl_surface())
                .iter()
                .map(|(surface, _)| surface.id())
                .collect();
            // Those that wait, and those asked for since the last frame,
            // which it would set waiting.
            for held in [&mut self.unexposed, &mut self.callbacks] {
                let (released, kept): (Vec<Held>, Vec<Held>) = mem::take(held)
                    .into_iter()
                    .partition(|held| tree.contains(&held.surface.id()));
                *held = kept;
                if self.occlusion.dark {
                    let time = callback_time(now_us);
                    for held in released {
                        held.callback.done(time);
                    }
                } else {
                    self.occlusion.released.extend(released);
                }
            }
        }
        toplevel.with_pending(|pending| {
            pending
                .states
                .retain(|state| *state != xdg_toplevel::State::Suspended);
            if suspended {
                pending.states.push(xdg_toplevel::State::Suspended);
            }
        });
        // A window held hidden is shown, so configured: its suspension
        // was set anew when it last went ([`super::focus::Gone`]).
        let _serial = toplevel.send_configure();
    }

    /// The window at `index` committed a buffer: where it is
    /// withheld and was told since that it is not suspended, it is shown
    /// again, as it drew on its return.
    pub(super) fn committed_drawn(&mut self, index: usize) {
        let window = &mut self.windows[index];
        if window.shown_again == ShownAgain::Withheld && window.suspension != Suspension::Suspended
        {
            window.shown_again = ShownAgain::DrawnAnew;
            self.changed = self.changed.max(Changed::Pixels);
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_wayland_protocols::role::ShellRole;

    use super::ShownAgain;

    /// Verifies: R22.29. Technique: partition. Oracle: specification.
    #[test]
    fn only_the_greeter_s_the_lock_s_and_the_prompt_s_windows_are_drawn_anew() {
        // Partition of every role: the three whose old picture is no
        // picture to show on a return, and the rest, shown as they were.
        for role in ShellRole::ALL {
            let expected = matches!(
                role,
                ShellRole::Greeter | ShellRole::Lock | ShellRole::Prompt
            );
            let shown = if expected {
                ShownAgain::DrawnAnew
            } else {
                ShownAgain::AsItWas
            };
            assert_eq!(ShownAgain::of(Some(role)), shown, "{role:?}");
        }
        // A public or a sandboxed client's window, of no role.
        assert_eq!(ShownAgain::of(None), ShownAgain::AsItWas);
    }
}

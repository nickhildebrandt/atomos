// SPDX-License-Identifier: GPL-3.0-or-later

//! Which window has the focus, and the order windows are stacked and were
//! used in: Mutter's `meta_window_activate`, `meta_window_raise`, its MRU
//! list and `focus_ancestor_or_mru_window`.
//!
//! A window gains the focus by one rule alone, written here once
//! ([`Ground`], the rulebook's R22.88): by the person's act on it or on the
//! shell, by an activation token made for such an act and used before the
//! person's next, as a dialog of the focused window's own client, by a
//! component of the shell, as the next window after the focused one went,
//! as the window the person last had focused, given back, or as the
//! kiosk's program -- never by mapping, nor by going full screen; behind
//! the lock only the next window and the one given back. A window that
//! shows on none of these grounds is shown without the focus, stacked
//! beneath the focused window and the least recent of the windows, and
//! marked as wanting the person's attention, which the shell shows on its
//! app; the person's act raises and focuses it. No window is focused for
//! having been mapped at all -- not for a recent start, nor for a guess at
//! what the person meant -- so that a program in the background takes
//! neither the keys the person types nor the selections, which follow the
//! keyboard's focus alone (R22.37): a window that showed while the person
//! typed elsewhere would otherwise take the rest of what was typed, a
//! password among it.
//!
//! A window focused is told it is activated, and the one before it that it
//! no longer is; a window of another client than the one whose popup holds a
//! grab ends the grab. A window a modal dialog is attached to hands the
//! focus to the dialog, and is told it is activated while the dialog has it
//! (`dialog`). A window focused on another workspace shows that workspace,
//! and a minimised one is shown again. A window that goes, is minimised or
//! is moved to another workspace hands the focus to its parent where that is
//! shown, and to the window used most recently before it on the workspace
//! shown otherwise; a workspace shown focuses the window used most recently
//! on it. The shell's own windows are never focused this way and are in no
//! list of the recent. The keyboard follows, by one order said once
//! ([`keyboard_target`]): nowhere while the session is away from the front
//! of its seat; to a question of the protected dialog; nowhere while the
//! compositor holds the keyboard; to the lock screen; while the overview
//! shows, to a menu of the overview's component or of the top bar -- no
//! other part's -- or the overview's component, never an application's
//! popup: every letter typed after Super is the search's, and an
//! application's menus are dismissed as the overview opens (`popup`); else
//! to the topmost popup holding a grab, or the active window.

use atomos_app_id::AppId;
use atomos_wayland::access;
use atomos_wayland::activation::TOKEN_LIFETIME_US;
use atomos_wayland::seat::{Modifiers, ResolvedKey};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_protocols::xdg_shell::server::xdg_toplevel;
use atomos_wayland_server::ObjectId;
use atomos_wayland_server::Resource;

use super::ready::Typed;
use super::responsiveness::Awaited;
use super::{
    Changed, Desktop, Popup, Press, ShellSurface, Suspension, Window, WindowNumber, activation,
};
use crate::input::composition::Composed;
use crate::input::keyboard::Resolution;
use crate::input::milliseconds;

/// The ground a window gains the keyboard's focus on: the one rule every
/// way to the focus is judged by (the rulebook's R22.88). There is no
/// other, and mapping is none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ground {
    /// The person's act on it or on the shell: a click on it, the
    /// switcher, the overview, a key binding.
    Input,
    /// An activation token made for the person's act, used before a press
    /// of theirs came after it (`xdg_activation_v1`): handed back before
    /// its window shows, as it shows, or after.
    Token,
    /// A dialog of the window with the focus, of that window's own client,
    /// as it first shows.
    Dialog,
    /// A component of the shell: its request to raise a window, or its own
    /// window as it shows -- the login screen's.
    Shell,
    /// The next window after the one with the focus closed, was minimised
    /// or moved off the workspace shown, or as the person shows another
    /// workspace: its parent where that shows, or the window used most
    /// recently.
    Succession,
    /// The window the person last had focused, given back once the
    /// windows of the last start are back (decision 0361, item 7, as
    /// amended 2026-12-29); a window coming back before is shown without
    /// the focus.
    Restored,
    /// The kiosk's program's: the one client a kiosk serves, beside which
    /// no other's window is.
    Kiosk,
}

/// What a token handed back for a window not yet shown leaves it, judged as
/// the window shows: when the token was made, and how many of the person's
/// presses had come by then. Made by the desktop alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Granted {
    /// When the token was made, in microseconds of `CLOCK_MONOTONIC`.
    pub(super) made_us: i64,
    /// The person's presses and gestures by then ([`Desktop::person_acted`]).
    pub(super) inputs: u64,
}

/// What is kept of a window no longer shown, to say it went: its surface,
/// its number, and whether the shell was told of it.
#[derive(Debug)]
pub(super) struct Gone {
    window: ObjectId,
    number: WindowNumber,
    told: bool,
    /// Whether it was a question of the protected dialog, shown.
    prompt: bool,
}

impl Gone {
    /// `window` going: the shell is told it closed, and again of it if it
    /// is shown again, under the same number; it no longer takes a place
    /// it was given; and it starts anew as to its suspension and its next
    /// first configure without the state. A window withheld stays so: its
    /// first buffer shows it, as it shows any window withheld and not
    /// suspended ([`Desktop::committed_drawn`]).
    pub(super) fn of(window: &mut Window) -> Self {
        let gone = Self {
            window: window.toplevel.wl_surface().id(),
            number: window.number,
            told: window.told.take().is_some(),
            prompt: window.part == Some(ShellSurface::Prompt) && window.location.is_some(),
        };
        window.pending = None;
        window.attention = false;
        window.granted = None;
        window.location = None;
        window.suspension = Suspension::Active;
        window.toplevel.with_pending(|pending| {
            pending
                .states
                .retain(|state| *state != xdg_toplevel::State::Suspended);
        });
        gone
    }
}

/// The facts of the session the keyboard's target is decided by
/// ([`keyboard_target`]), each so or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "the facts the keyboard's target is decided by, each one so or not; the decision is \
              the one function that reads them"
)]
struct Stack {
    /// The session is away from the front of its seat.
    away: bool,
    /// A question of the protected dialog is shown.
    prompting: bool,
    /// The compositor holds the keyboard: the switcher chooses.
    holding: bool,
    /// The session is locked.
    locked: bool,
    /// The overview shows.
    overview: bool,
    /// A popup shown holds a grab, whoever's.
    grab: bool,
    /// A popup shown over the overview's component's window or the top
    /// bar's holds a grab: the two parts that show over the overview and
    /// open menus there; no other part's menu.
    shell_grab: bool,
}

/// Where the keyboard goes ([`keyboard_target`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Keyboard {
    /// The question of the protected dialog shown last, once a frame
    /// showing it was presented.
    Question,
    /// Nowhere.
    Nobody,
    /// The lock screen's surface.
    LockScreen,
    /// The topmost popup holding a grab, whoever's.
    Popup,
    /// The topmost popup holding a grab over the overview's component's
    /// window or the top bar's: the overview's own menu, or the top bar's.
    ShellPopup,
    /// The overview's component.
    Component,
    /// The active window, or the close dialog over it.
    Window,
}

/// Where the keyboard goes in `stack`, the whole order said once: a
/// question of the protected dialog, unless the session is away; nowhere
/// while the session is away or the compositor holds the keyboard; the lock
/// screen while the session is locked; while the overview shows, the
/// topmost popup holding a grab over the overview's component's window or
/// the top bar's -- its own menu, the top bar's opened over it --, else the
/// overview's component, and never an application's popup, so that every
/// letter typed after Super is the search's (the rulebook's paragraph of
/// the overview's search; an application's menus are dismissed as the
/// overview opens, `popup`); else the topmost popup holding a grab, and
/// the active window last.
const fn keyboard_target(stack: Stack) -> Keyboard {
    if stack.prompting && !stack.away {
        Keyboard::Question
    } else if stack.holding || stack.away {
        Keyboard::Nobody
    } else if stack.locked {
        Keyboard::LockScreen
    } else if stack.overview {
        if stack.shell_grab {
            Keyboard::ShellPopup
        } else {
            Keyboard::Component
        }
    } else if stack.grab {
        Keyboard::Popup
    } else {
        Keyboard::Window
    }
}

/// What the switcher groups a window by: never the ID its toplevel set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Group {
    /// The app whose unit its client's process ran in ([`super::Window::app`]).
    App(AppId),
    /// The program of a window of no app ([`super::Window::program`]):
    /// the windows of one process.
    Program(u32),
}

/// `resolution` as the composer made it `composed`: what the client is
/// told of a key.
fn resolved(resolution: &Resolution, composed: Composed) -> ResolvedKey {
    ResolvedKey {
        keysym: resolution.keysym.raw(),
        latin_keysym: resolution.latin_keysym.raw(),
        modifiers: resolution.modifiers,
        consumed: resolution.consumed,
        handling: composed.handling,
        text: composed.text,
        composing: composed.composing,
    }
}

impl Desktop {
    /// The window with the focus, by its surface.
    #[must_use]
    pub const fn active(&self) -> Option<&ObjectId> {
        self.active.as_ref()
    }

    /// The windows shown, most recently focused first, each with its group
    /// ([`Group`]): what the switcher switches between, a window of no
    /// group an application of its own.
    #[must_use]
    pub fn recent_windows(&self) -> Vec<(ObjectId, Option<Group>)> {
        self.recent
            .iter()
            .filter_map(|id| {
                let window = &self.windows[self.index_of(id)?];
                window.location?;
                let group = match (&window.app, window.program) {
                    (Some(app), _) => Some(Group::App(app.clone())),
                    (None, 0) => None,
                    (None, program) => Some(Group::Program(program)),
                };
                Some((id.clone(), group))
            })
            .collect()
    }

    /// The ground the window with the focus was last given it on; none
    /// while no window has it.
    #[must_use]
    pub const fn focus_ground(&self) -> Option<Ground> {
        self.focused_by
    }

    /// Focuses the window of the surface `window` on `ground` and raises
    /// it, as Mutter's `meta_window_activate` does; a window not shown is
    /// left. Every way to the focus comes here, naming its ground. Behind
    /// the lock only two grounds hold, both of a window the person had
    /// focused or worked in before: the next after the focused one went
    /// ([`Ground::Succession`]) and the window last focused, given back at
    /// a start's end ([`Ground::Restored`]); a window on any other ground
    /// wants the person's attention instead. A window a modal dialog is
    /// attached to hands the focus to its dialog (the desktop's `dialog`
    /// module).
    pub fn focus(&mut self, window: &ObjectId, ground: Ground) {
        let Some(index) = self.index_of(window).map(|index| self.modal_of(index)) else {
            return;
        };
        let modal = self.windows[index].toplevel.wl_surface().id();
        let window = &modal;
        if self.lock.is_engaged() && !matches!(ground, Ground::Succession | Ground::Restored) {
            self.want_attention(window);
            return;
        }
        if self.windows[index].location.is_none() || self.windows[index].part.is_some() {
            return;
        }
        self.focused_by = Some(ground);
        if std::mem::take(&mut self.windows[index].attention) {
            self.tell_window(index);
        }
        // A dialog is shown with the window it is attached to.
        let root = self.attached_root(index);
        if self.windows[root].minimised {
            self.windows[root].minimised = false;
            self.changed = Changed::Places;
            self.pointer.stale = true;
        }
        // A window on another display than the primary shows the
        // workspace shown, and switches none (`super::slide`).
        self.hold_on_active(index);
        let workspace = self.windows[index].workspace;
        if workspace != self.management.workspaces.active() {
            self.management.workspaces.show(workspace);
            self.slide_to(workspace);
            self.changed = Changed::Places;
            self.pointer.stale = true;
            // Settling renumbers workspaces, never moves a window in the
            // stack: `index` is still the window's.
            self.settle_workspaces();
            self.lay_out_overview();
        }
        // Another client's window focused ends a grab, as Mutter's focus
        // moving away from the grabbing client does.
        let client = self.windows[index]
            .toplevel
            .wl_surface()
            .client()
            .map(|client| client.id());
        if self
            .grab_client()
            .is_some_and(|holder| Some(&holder) != client.as_ref())
        {
            self.dismiss_popups();
        }
        // The focus gone to another client, the last press is no longer
        // one a client with the focus was told of.
        if self
            .pressed
            .as_ref()
            .is_some_and(|press| Some(&press.client) != client.as_ref())
        {
            self.pressed = None;
        }
        self.raise(index);
        self.recent.retain(|id| id != window);
        self.recent.insert(0, window.clone());
        if self.active.as_ref() != Some(window) {
            self.active = Some(window.clone());
            self.tell_activation();
        }
        self.focus_keyboard();
        self.tell_focus();
    }

    /// No window has the focus any more: the one that had it is told it is
    /// no longer activated.
    pub(super) fn unfocus(&mut self) {
        self.focused_by = None;
        if self.active.take().is_some() {
            self.tell_activation();
        }
        self.focus_keyboard();
        self.tell_focus();
    }

    /// The window of `window`, which had the focus, no longer shows on the
    /// workspace shown: the window used most recently before it there has
    /// the focus, or none.
    pub(super) fn focus_next_on_workspace(&mut self, window: &ObjectId) {
        let active = self.management.workspaces.active();
        let next = self
            .recent
            .iter()
            .filter(|id| *id != window)
            .find(|id| {
                self.index_of(id)
                    .is_some_and(|index| self.windows[index].is_shown_on(active))
            })
            .cloned();
        match next {
            Some(next) => self.focus(&next, Ground::Succession),
            None => self.unfocus(),
        }
    }

    /// The window at `index`, whose surface is `id`, an application's,
    /// shown: focused where a ground holds for it as it shows -- a
    /// component of the shell's, the kiosk's program, a token, a dialog of
    /// the focused window's client, or `otherwise`, the ground its caller
    /// knows of -- and else shown without the focus
    /// ([`Desktop::shown_unfocused`]). A token it was handed is used up
    /// either way. Nothing is focused behind the lock screen.
    pub(super) fn focus_shown(&mut self, index: usize, id: &ObjectId, otherwise: Option<Ground>) {
        let granted = self.windows[index].granted.take();
        let ground = if self.lock.is_engaged() {
            None
        } else if self.windows[index]
            .toplevel
            .wl_surface()
            .client()
            .is_some_and(|client| activation::activates(&access::access_of(&client)))
        {
            Some(Ground::Shell)
        } else if self.is_kiosk() {
            Some(Ground::Kiosk)
        } else if granted.is_some_and(|granted| self.holds(granted)) {
            Some(Ground::Token)
        } else if self.is_dialog_of_focused(index) {
            Some(Ground::Dialog)
        } else {
            otherwise
        };
        match ground {
            Some(ground) => self.focus(id, ground),
            None => self.shown_unfocused(index, id),
        }
    }

    /// The person pressed a key or a button, or began a gesture, whatever
    /// it reaches -- the one mark of the person's act: the activation
    /// tokens made before are void, and a window they are handed for wants
    /// the person's attention instead; what the person sees is kept from
    /// now on, and the windows of the last start are awaited no longer.
    pub fn person_acted(&mut self) {
        self.inputs = self.inputs.wrapping_add(1);
        self.person_began();
    }

    /// Whether a token handed back with `granted` holds now: not older than
    /// a token lives, and no press of the person's since it was made -- so
    /// that a token held back takes no window the person turned to in the
    /// meantime.
    pub(super) fn holds(&self, granted: Granted) -> bool {
        granted.inputs == self.inputs
            && self.dispatched_us.saturating_sub(granted.made_us) <= TOKEN_LIFETIME_US
    }

    /// Whether the window at `index` is a dialog of the window with the
    /// focus, of the same client: its parent is that window, or one that
    /// window is attached to as its modal dialog and is shown focused with
    /// it ([`super::dialog`]); a parent names a toplevel of its own client
    /// alone (`xdg_toplevel.set_parent`).
    fn is_dialog_of_focused(&self, index: usize) -> bool {
        let toplevel = &self.windows[index].toplevel;
        let focused: Vec<ObjectId> = self
            .active
            .as_ref()
            .and_then(|active| self.index_of(active))
            .map_or_else(Vec::new, |active| {
                super::dialog::chain(&self.attached_parents(), active)
                    .map(|at| self.windows[at].toplevel.wl_surface().id())
                    .collect()
            });
        toplevel.parent().is_some_and(|parent| {
            focused.contains(&parent.id())
                && parent.client().map(|client| client.id())
                    == toplevel.wl_surface().client().map(|client| client.id())
        })
    }

    /// The window at `index`, whose surface is `id`, shown without the
    /// focus: stacked just beneath the window with the focus, so that it
    /// covers nothing the person works in, the least recent of the windows,
    /// and wanting the person's attention.
    fn shown_unfocused(&mut self, index: usize, id: &ObjectId) {
        if let Some(active) = self
            .active
            .as_ref()
            .and_then(|active| self.index_of(active))
            && active < index
        {
            let window = self.windows.remove(index);
            self.windows.insert(active, window);
            self.changed = Changed::Places;
            self.pointer.stale = true;
        }
        self.recent.retain(|held| held != id);
        self.recent.push(id.clone());
        self.want_attention(id);
    }

    /// The window of the surface `id`, shown, wants the person's attention,
    /// where it has not the focus: the shell is told.
    pub(super) fn want_attention(&mut self, id: &ObjectId) {
        if self.active.as_ref() == Some(id) {
            return;
        }
        if let Some(index) = self.index_of(id)
            && !std::mem::replace(&mut self.windows[index].attention, true)
        {
            self.tell_window(index);
        }
    }

    /// Whether the compositor holds the keyboard: while it does, the client
    /// that had the focus is told it left, and its last press grants no
    /// grab or move any more; let go, the focus comes back.
    pub fn hold_keyboard(&mut self, holding: bool) {
        self.holding = holding;
        if holding {
            self.pressed = None;
        }
        self.focus_keyboard();
    }

    /// The session left the front of its seat (`in_front` false) at `time`,
    /// or came back to it. Away, the clients with the keyboard and the
    /// pointer are told they left, and the buttons held, the implicit grab
    /// and a move end, as Mutter's seat lets go of a device it no longer
    /// reads; the last press grants nothing any more; a switch fading out
    /// is over, with no frame to come. Back, the keyboard and the pointer
    /// go where they belong.
    pub fn set_in_front(&mut self, in_front: bool, time: u32) {
        self.away = !in_front;
        if !in_front {
            self.pressed = None;
            self.let_go_of_buttons();
            self.touch_cancel();
            self.tools_leave();
            self.finish_switcher_fade();
        }
        self.focus_keyboard();
        self.repick(time);
    }

    /// The key `code` pressed or released at `time_us`, meaning
    /// `resolution`, composed by the seat's composer and told to the client
    /// with the keyboard's focus. Counted where it was handed on
    /// ([`Desktop::keys_handed`]): a key of the seat's keyboards, and one
    /// held for the overview's component only once it is handed on. Returns
    /// whether it went to the keyboards of the focused client's: a press
    /// that did is one the compositor repeats while it is held
    /// ([`crate::input::repeat`]); a key held while an opening of the
    /// overview awaits its component is handed on later and not repeated.
    pub fn key(&mut self, time_us: i64, code: u32, pressed: bool, resolution: &Resolution) -> bool {
        // A key typed while an opening of the overview awaits its
        // component is held with what it means (`ready`): copied only
        // once a hold is under way, and wiped where it is held, as every
        // copy of a key's meaning is wiped as it ends (`Resolution`).
        if self.holds_typed()
            && self.hold_typed(Typed::Key {
                time_us,
                code,
                pressed,
                resolution: resolution.clone(),
            })
        {
            return false;
        }
        let handed = self.type_to_client(milliseconds(time_us), code, pressed, resolution);
        self.count_handed(handed);
        handed
    }

    /// Counts a key of the seat's keyboards as handed on, where `handed`
    /// ([`Desktop::keys_handed`]).
    pub(super) fn count_handed(&mut self, handed: bool) {
        if handed {
            self.keys_handed = self.keys_handed.saturating_add(1);
        }
    }

    /// The key `code` pressed or released at `time`, meaning `resolution`,
    /// composed by the seat's composer and told to the client with the
    /// focus; whether one was told.
    pub(super) fn type_to_client(
        &mut self,
        time: u32,
        code: u32,
        pressed: bool,
        resolution: &Resolution,
    ) -> bool {
        let composed = self.text_composer.key(code, pressed, resolution);
        self.key_to_client(time, code, pressed, &resolved(resolution, composed))
    }

    /// The key `code`, held, repeated at `time` for the client with the
    /// keyboard's focus; whether it is still held there, so that it
    /// repeats on.
    pub fn key_repeated(&mut self, time: u32, code: u32) -> bool {
        self.seat.key_repeated(time, code).is_some()
    }

    /// The key `code` pressed or released at `time`, meaning `resolved`,
    /// told to the client with the keyboard's focus; whether one was told.
    fn key_to_client(
        &mut self,
        time: u32,
        code: u32,
        pressed: bool,
        resolved: &ResolvedKey,
    ) -> bool {
        let client = self
            .seat
            .keyboard_focus()
            .and_then(|surface| surface.client())
            .map(|client| client.id());
        let Some((serial, client)) = self.seat.key(time, code, pressed, resolved).zip(client)
        else {
            return false;
        };
        if pressed {
            self.want_answer(client.clone(), Awaited::Press);
            self.pressed = Some(Press {
                serial,
                released: None,
                client,
                button: false,
            });
        } else if let Some(press) = self.pressed.as_mut().filter(|press| press.client == client) {
            press.released = Some(serial);
        }
        true
    }

    /// The presses and releases of the seat's keyboards' keys handed to
    /// the client with the keyboard's focus since the desktop began: what a
    /// test counts of the keys it typed (`session::keys_counted`, roadmap
    /// M0.622).
    #[must_use]
    pub const fn keys_handed(&self) -> u64 {
        self.keys_handed
    }

    /// The modifiers as they are now, told to the client with the focus
    /// where they changed.
    pub fn set_modifiers(&mut self, modifiers: Modifiers) {
        if self.hold_typed(Typed::Modifiers(modifiers)) {
            return;
        }
        self.modifiers_changed(modifiers);
    }

    /// Takes the modifiers the keyboard holds now, told to the client with
    /// the focus. A composition pending ends with the layout it was begun
    /// in.
    pub(super) fn modifiers_changed(&mut self, modifiers: Modifiers) {
        let layout_changed = modifiers.group != self.modifiers.group;
        self.modifiers = modifiers;
        if layout_changed && self.text_composer.reset() {
            self.seat.set_composing("");
        }
        self.seat.set_modifiers(modifiers);
    }

    /// Forgets the keys held, whose releases will not come: the session's
    /// keyboards were taken away.
    pub fn forget_keys(&mut self) {
        self.seat.forget_keys();
        self.text_composer.forget_keys();
    }

    /// The window of the surface `window` stopped being shown, or went: it
    /// leaves the list of the recent, and where it had the focus, the
    /// focus goes to `parent`, where that is a window shown, or the window
    /// used before it.
    pub(super) fn window_gone(&mut self, gone: &Gone, parent: Option<&WlSurface>) {
        let window = &gone.window;
        self.prompt_window_gone(gone.prompt);
        self.dismiss_orphans();
        self.recent.retain(|id| id != window);
        self.bar_forgets(window);
        self.pointer.stale = true;
        self.end_grabs_of(window);
        if gone.told {
            self.record(super::ShellChange::WindowClosed(gone.number));
        }
        self.follow_work_area();
        self.settle_workspaces();
        self.lay_out_overview();
        // The switcher goes on without it.
        self.keep_switchable();
        if self.active.as_ref() != Some(window) {
            self.focus_keyboard();
            return;
        }
        // Unmapped, it is told it is no longer activated by the configure
        // of its next initial commit; gone, it is told nothing.
        self.tell_activated(window, false);
        self.active = None;
        self.focused_by = None;
        let workspace = self.management.workspaces.active();
        let shown = |id: &ObjectId| {
            self.index_of(id)
                .is_some_and(|index| self.windows[index].is_shown_on(workspace))
        };
        let next = parent
            .map(Resource::id)
            .filter(|id| shown(id))
            .or_else(|| self.recent.iter().find(|id| shown(id)).cloned());
        if let Some(next) = next {
            self.focus(&next, Ground::Succession);
        } else {
            self.focus_keyboard();
            self.tell_focus();
        }
    }

    /// Moves the keyboard's focus to where [`keyboard_target`] says it
    /// belongs now: a question of the protected dialog shown, once a frame
    /// showing it was presented, and nowhere before -- given afresh, so that
    /// no key held before reaches it ([`prompt`](super::prompt)); the lock
    /// screen's surface; the topmost popup holding a grab, while the
    /// overview shows only one over the overview's or the top bar's window;
    /// the overview's component; the active window, or the close dialog
    /// over it
    /// (`liveness`). What was typed for the overview's component while an
    /// opening awaited it follows, by the one rule asked here
    /// ([`ready`](super::ready)): handed on to the component as it takes
    /// the keyboard, dropped where the keyboard is another's, and the
    /// keyboard given afresh while the wait lasts.
    pub(super) fn focus_keyboard(&mut self) {
        let component = self.overview_surface();
        let grabbing = |popup: &&Popup| popup.grab.is_some() && popup.location.is_some();
        let topmost = self.popups.iter().rev().find(grabbing);
        let shell_menu = self.popups.iter().rev().filter(grabbing).find(|popup| {
            self.window_under(&popup.popup)
                .and_then(|root| self.index_of(&root.id()))
                .is_some_and(|index| {
                    matches!(
                        self.windows[index].part,
                        Some(ShellSurface::Overview | ShellSurface::Panel)
                    )
                })
        });
        let target = keyboard_target(Stack {
            away: self.away,
            prompting: self.is_prompting(),
            holding: self.holding,
            locked: self.lock.is_engaged(),
            overview: self.management.overview.shown,
            grab: topmost.is_some(),
            shell_grab: shell_menu.is_some(),
        });
        let popup_surface =
            |popup: Option<&Popup>| popup.map(|popup| popup.popup.wl_surface().clone());
        let prompting = target == Keyboard::Question;
        let overview = target == Keyboard::Component;
        let target = match target {
            Keyboard::Question => self.prompt_keyboard(),
            Keyboard::Nobody => None,
            Keyboard::LockScreen => self.lock_keyboard(),
            Keyboard::Popup => popup_surface(topmost),
            Keyboard::ShellPopup => popup_surface(shell_menu),
            Keyboard::Component => component,
            Keyboard::Window => self.active.as_ref().and_then(|active| {
                let index = self.index_of(active)?;
                // The close dialog over the window takes the keys the
                // window would have had (`liveness`).
                Some(
                    self.close_dialog_surface()
                        .unwrap_or_else(|| self.windows[index].toplevel.wl_surface().clone()),
                )
            }),
        };
        let (afresh, handed) = self.typed_follows_the_keyboard(overview, target.as_ref());
        self.give_keyboard_from_prompt(target.as_ref(), prompting, afresh);
        self.text_input_focus_moved();
        if let Some(held) = handed {
            self.hand_on_typed(&held);
        }
    }

    /// The text inputs' focus moved with the keyboard's: each field of the
    /// surface the focus left is told it left, each of the surface it went
    /// to that it entered (decision 0303, item 7, reads the one enabled
    /// there).
    fn text_input_focus_moved(&self) {
        self.text_input
            .set_focus(self.seat.keyboard_focus().as_ref());
    }

    /// The index in the stack of the window of the surface `window`.
    pub(super) fn index_of(&self, window: &ObjectId) -> Option<usize> {
        let found = self
            .windows
            .iter()
            .position(|held| held.toplevel.wl_surface().id() == *window);
        self.looked(found.map_or(self.windows.len(), |at| at + 1));
        found
    }

    /// Puts the window at `index` above every other, as Mutter raises a
    /// window: the window its chain of modal dialogs is attached to, with
    /// the dialogs above it ([`super::dialog`]).
    fn raise(&mut self, index: usize) {
        let root = self.attached_root(index);
        if root + 1 < self.windows.len() {
            let window = self.windows.remove(root);
            self.windows.push(window);
            self.changed = Changed::Places;
            self.pointer.stale = true;
        }
        self.attach_dialogs();
    }

    /// Tells the window of the surface `window` whether it is activated:
    /// asked only where that changed. A window not yet configured is told
    /// by its first configure.
    pub(super) fn tell_activated(&self, window: &ObjectId, activated: bool) {
        if let Some(index) = self.index_of(window) {
            self.tell_activated_at(index, activated);
        }
    }

    /// Tells the window at `index` whether it is activated, as
    /// [`Self::tell_activated`] does.
    pub(super) fn tell_activated_at(&self, index: usize, activated: bool) {
        let toplevel = &self.windows[index].toplevel;
        toplevel.with_pending(|pending| {
            pending
                .states
                .retain(|state| *state != xdg_toplevel::State::Activated);
            if activated {
                pending.states.push(xdg_toplevel::State::Activated);
            }
        });
        if toplevel.is_configure_sent() {
            let _serial = toplevel.send_configure();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Keyboard, Stack, keyboard_target};

    /// Every stack there is: each of its seven facts so or not.
    fn every_stack() -> impl Iterator<Item = Stack> {
        (0u8..128).map(|bits| {
            let fact = |bit: u8| bits & (1 << bit) != 0;
            Stack {
                away: fact(0),
                prompting: fact(1),
                holding: fact(2),
                locked: fact(3),
                overview: fact(4),
                grab: fact(5),
                shell_grab: fact(6),
            }
        })
    }

    /// Verifies: R21.7, M22.738. Technique: exhaustive. Oracle:
    /// specification (the rulebook: every letter typed after Super is the
    /// search's alone).
    ///
    /// In every stack in which the overview shows, the keyboard is a
    /// question's, nobody's, the lock screen's, the overview's component's
    /// or a menu of its own or the top bar's -- never an application's popup,
    /// nor a window, whatever popup of an application's holds a grab.
    #[test]
    fn while_the_overview_shows_the_keyboard_is_never_an_application_s() {
        for stack in every_stack().filter(|stack| stack.overview) {
            let target = keyboard_target(stack);
            assert!(
                matches!(
                    target,
                    Keyboard::Question
                        | Keyboard::Nobody
                        | Keyboard::LockScreen
                        | Keyboard::Component
                        | Keyboard::ShellPopup
                ),
                "{stack:?} gave the keyboard to {target:?}"
            );
            // An application's popup holding a grab changes nothing of it.
            assert_eq!(
                keyboard_target(Stack {
                    grab: !stack.grab,
                    ..stack
                }),
                target,
                "{stack:?}"
            );
        }
    }

    /// Verifies: R18.6, R21.7, M22.738. Technique: decision-table. Oracle:
    /// specification (the rulebook's order of the keyboard's targets).
    ///
    /// One rule a rank, each with every fact above it unset and every fact
    /// below it set, so that each rank is shown to outrank all beneath it:
    /// the question while the session is in front, nobody while away or
    /// held, the lock screen, the overview's or the top bar's menu, the
    /// component, a popup holding a grab outside the overview, and the
    /// active window.
    #[test]
    fn each_rank_outranks_every_rank_beneath_it() {
        let all = Stack {
            away: false,
            prompting: true,
            holding: true,
            locked: true,
            overview: true,
            grab: true,
            shell_grab: true,
        };
        let rules = [
            (all, Keyboard::Question),
            (Stack { away: true, ..all }, Keyboard::Nobody),
            (
                Stack {
                    prompting: false,
                    ..all
                },
                Keyboard::Nobody,
            ),
            (
                Stack {
                    prompting: false,
                    holding: false,
                    ..all
                },
                Keyboard::LockScreen,
            ),
            (
                Stack {
                    prompting: false,
                    holding: false,
                    locked: false,
                    ..all
                },
                Keyboard::ShellPopup,
            ),
            (
                Stack {
                    prompting: false,
                    holding: false,
                    locked: false,
                    shell_grab: false,
                    ..all
                },
                Keyboard::Component,
            ),
            (
                Stack {
                    prompting: false,
                    holding: false,
                    locked: false,
                    overview: false,
                    ..all
                },
                Keyboard::Popup,
            ),
            (
                Stack {
                    prompting: false,
                    holding: false,
                    locked: false,
                    overview: false,
                    grab: false,
                    shell_grab: false,
                    ..all
                },
                Keyboard::Window,
            ),
        ];
        for (stack, expected) in rules {
            assert_eq!(keyboard_target(stack), expected, "{stack:?}");
        }
    }
}

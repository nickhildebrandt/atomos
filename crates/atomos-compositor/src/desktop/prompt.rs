// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/lightbox.js`; its fade factor alone, the protected layer above
//! everything atomos's own.
//!
//! The protected dialog on the screen (roadmap M22.227; the
//! rulebook's R18.6): one layer the compositor keeps above everything for
//! the windows of the Prompt role alone, and the input given to it alone.
//!
//! - **Above everything.** While a question is shown, every frame ends with
//!   the prompt's layer ([`Desktop::placed_prompt`]): every output dimmed,
//!   the top bar's region drawn whole above any window -- a full-screen one
//!   included -- with the prompt's badge in it, and the question centred
//!   on the primary output. It comes after the windows, the shell's parts,
//!   the notifications, the input method's popups and the lock screen, and
//!   only a window of the Prompt role is ever placed in it, where the
//!   compositor puts it (`ShellSurface::Prompt`, `ShellSurface::Badge`):
//!   no client draws over it but the pointer, and the pointer is then the
//!   compositor's own.
//! - **The pointer is the compositor's own** while a question is shown or
//!   the session is locked ([`Desktop::guards_pointer`]): every client is
//!   told the pointer left as the question shows, a drag ends, and from
//!   then on no client's cursor surface and no drag's icon is drawn; the
//!   theme's cursor is drawn above the question. The pointer reaches the
//!   question's surfaces alone, and a press anywhere else is the
//!   compositor's.
//! - **The keyboard is the question's alone**, from the first frame that
//!   shows it on: until a frame drawn since it showed was presented, no
//!   client has the keyboard, and a key held as it takes the keyboard is
//!   heard by nobody, its release neither
//!   (`SeatState::set_keyboard_focus_afresh`): what was typed before the
//!   question could be seen never answers it (the study's lab, a key left
//!   over answering a later question). The input method is never active
//!   for a field of the Prompt role, so neither it nor a virtual keyboard
//!   types into one (decision 0222's withholding, extended to the role),
//!   and the compositor's own keys are suspended but for the switch to a
//!   virtual terminal, which ends the question (`input`).
//! - **Ended at a lock and a switch.** The session asks the login daemon's
//!   connection to end every question when the session locks
//!   ([`Desktop::cancel_prompts`], from the lock) or leaves the front of
//!   its seat; a question's windows are withdrawn at once, before its
//!   connection's end reaches them, so that no frame shows them on the lock
//!   screen or in a background session.

use atomos_graphics::Colour;
use atomos_wayland::access;
use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::Resource as _;
use atomos_wayland_server::{ClientId, ObjectId};

use super::{Changed, Desktop, Placed, ShellSurface, Window, translucent};
use crate::questions::Cancel;

/// How far every output is dimmed while a question is shown: black at 0.4,
/// gnome-shell's lightbox's own fade (`js/ui/lightbox.js`,
/// `DEFAULT_FADE_FACTOR`), which its modal dialogs dim the screen with.
const DIM: f64 = 0.4;

/// The top bar's region's height, in logical pixels, whatever a top bar
/// commits: GNOME's top bar at its default text size (`#panel`, 2.2 em of
/// 11 pt). The compositor's own, never a client's: the top bar is the
/// person's program, and a region sized by it could shrink the badge to
/// nothing or leave the question no room.
const TOP_BAR_HEIGHT: i32 = 32;

/// The colour of the top bar's region beneath the badge: GNOME's top bar's
/// (`$panel_bg_color`, black), opaque, so that nothing beneath shows in it.
const TOP_BAR: Colour = Colour {
    red: 0.0,
    green: 0.0,
    blue: 0.0,
    alpha: 1.0,
};

/// What the desktop holds of the protected dialog beyond its windows.
#[derive(Debug, Default)]
pub(super) struct Prompting {
    /// Where a question shown waits for a frame drawn since to be
    /// presented before it takes the keyboard, the number of the showing it
    /// waits since: a frame drawn before a later question showed is not
    /// one that question was seen in.
    awaiting: Option<u64>,
    /// How many times a question was shown, the number of each showing.
    shown: u64,
    /// The questions' windows a frame was presented with: they take the
    /// keyboard.
    presented: Vec<ObjectId>,
    /// The clients of the Prompt role whose connections the session ends:
    /// their windows show no more, from now on.
    withdrawn: Vec<ClientId>,
    /// The ending asked of the session, until it takes it.
    cancel: Option<Cancel>,
    /// Whether the keyboard was given while a question showed: the next
    /// focus given afresh, so that no key held in a question is told to
    /// whom the keyboard goes after it.
    keyboard: bool,
}

/// Whether `surface` is of a client of the Prompt role.
fn of_prompt(surface: &WlSurface) -> bool {
    surface
        .client()
        .is_some_and(|client| access::role_of(&client) == Some(ShellRole::Prompt))
}

/// Whether `surface` may take the pointer, `prompting` saying whether a
/// question is shown ([`Desktop::is_prompting`], asked once by the caller):
/// any while none is, the protected dialog's alone while one is.
pub(super) fn takes_pointer(prompting: bool, surface: &WlSurface) -> bool {
    !prompting || of_prompt(surface)
}

impl Desktop {
    /// Whether `window` is one of the protected dialog's, shown and not
    /// withdrawn.
    fn is_prompt_shown(&self, window: &Window) -> bool {
        window.part.is_some_and(ShellSurface::is_prompt)
            && window.location.is_some()
            && window
                .toplevel
                .wl_surface()
                .client()
                .is_some_and(|client| !self.prompting.withdrawn.contains(&client.id()))
    }

    /// Whether a question of the protected dialog is shown: from its
    /// window's first showing until it goes or is withdrawn.
    #[must_use]
    pub fn is_prompting(&self) -> bool {
        self.windows
            .iter()
            .any(|window| window.part == Some(ShellSurface::Prompt) && self.is_prompt_shown(window))
    }

    /// Whether the pointer is the compositor's own: while a question is
    /// shown or the session is locked, no client's cursor surface or drag
    /// icon is drawn, and the theme's cursor shows.
    #[must_use]
    pub fn guards_pointer(&self) -> bool {
        self.is_prompting() || self.lock.is_engaged()
    }

    /// The top bar's region of the primary output: [`TOP_BAR_HEIGHT`]
    /// along its top, at most the output's height.
    pub(super) fn top_bar_region(&self) -> Rectangle<Logical> {
        let output = self.output_rect();
        let height = TOP_BAR_HEIGHT.min(output.size.height);
        Rectangle::new(output.location, Size::new(output.size.width, height))
    }

    /// The room of the question and its popups: the primary output below
    /// the top bar's region, so that nothing of the dialog's own but its
    /// badge is ever drawn there.
    fn question_room(&self) -> Rectangle<Logical> {
        let output = self.output_rect();
        let region = self.top_bar_region();
        Rectangle::new(
            Point::new(
                output.location.x,
                output.location.y.saturating_add(region.size.height),
            ),
            Size::new(output.size.width, output.size.height - region.size.height),
        )
    }

    /// Where a window of the protected dialog `size` large goes: the
    /// question centred in its room below the top bar's region, the badge
    /// at the region's corner.
    pub(super) fn prompt_place(&self, part: ShellSurface, size: Size<Logical>) -> Point<Logical> {
        if part == ShellSurface::Badge {
            return self.top_bar_region().location;
        }
        let room = self.question_room();
        Point::new(
            room.location
                .x
                .saturating_add((room.size.width - size.width) / 2),
            room.location
                .y
                .saturating_add(((room.size.height - size.height) / 2).max(0)),
        )
    }

    /// The prompt's layer, bottom to top, where a question is shown: every
    /// output dimmed, the top bar's region with the badge in it, and the
    /// question with its popups, each held to the room the compositor gives
    /// it -- the badge to the region, the question and its popups to the
    /// primary output below it.
    pub(super) fn placed_prompt(&self) -> Vec<Placed> {
        if !self.is_prompting() {
            return Vec::new();
        }
        let shade = translucent(TOP_BAR, DIM);
        let mut placed: Vec<Placed> = self
            .areas()
            .into_iter()
            .map(|rect| Placed::Fill {
                rect,
                colour: shade,
            })
            .collect();
        let region = self.top_bar_region();
        placed.push(Placed::Fill {
            rect: region,
            colour: TOP_BAR,
        });
        for (part, room) in [
            (ShellSurface::Badge, region),
            (ShellSurface::Prompt, self.question_room()),
        ] {
            for (window, at) in self
                .windows
                .iter()
                .filter(|window| window.part == Some(part) && self.is_prompt_shown(window))
                .filter_map(|window| Some((window, window.location?)))
            {
                let root = window.toplevel.wl_surface();
                placed.push(Placed::Surface {
                    root: root.clone(),
                    at,
                    clip: Some(room),
                    shadow: false,
                    into: None,
                    opacity: 1.0,
                });
                if part == ShellSurface::Prompt {
                    // Its popups, each held to its own geometry within the
                    // room: one wholly outside it is not drawn.
                    placed.extend(self.popups.iter().filter_map(|popup| {
                        let at = popup.location?;
                        let clip = Rectangle::new(at, popup.size).intersection(room)?;
                        (self.window_under(&popup.popup).as_ref() == Some(root)).then(|| {
                            Placed::Surface {
                                root: popup.popup.wl_surface().clone(),
                                at,
                                clip: Some(clip),
                                shadow: false,
                                into: None,
                                opacity: 1.0,
                            }
                        })
                    }));
                }
            }
        }
        placed
    }

    /// Gives the keyboard to `target`: afresh where a question shows, and
    /// once more as it goes -- to the window, the lock screen or nobody the
    /// keyboard goes back to -- so that a key held in the question, a
    /// password's included, is told to no other client, its release
    /// neither (`SeatState::set_keyboard_focus_afresh`); afresh too where
    /// `afresh` asks it, while an opening of the overview awaits its
    /// component (`ready`). The composer starts anew for the client the
    /// focus goes to; the one it leaves drops what it showed.
    pub(super) fn give_keyboard_from_prompt(
        &mut self,
        target: Option<&WlSurface>,
        prompting: bool,
        afresh: bool,
    ) {
        if self.seat.keyboard_focus().as_ref() != target {
            let _pending = self.text_composer.reset();
        }
        if std::mem::replace(&mut self.prompting.keyboard, prompting) || prompting || afresh {
            self.seat.set_keyboard_focus_afresh(target);
        } else {
            self.seat.set_keyboard_focus(target);
        }
    }

    /// The question that has the keyboard: the one shown last, once a frame
    /// that shows it was presented.
    pub(super) fn prompt_keyboard(&self) -> Option<WlSurface> {
        self.windows
            .iter()
            .rev()
            .filter(|window| {
                window.part == Some(ShellSurface::Prompt) && self.is_prompt_shown(window)
            })
            .map(|window| window.toplevel.wl_surface())
            .find(|surface| self.prompting.presented.contains(&surface.id()))
            .cloned()
    }

    /// Where a question shown waits for a frame to be presented before it
    /// takes the keyboard, the number of the showing it waits since: what
    /// the frame about to be drawn is for, handed back as it is presented.
    #[must_use]
    pub const fn awaits_prompt_frame(&self) -> Option<u64> {
        self.prompting.awaiting
    }

    /// A frame drawn while the questions' showing `showing` waited for one
    /// was presented: where no question showed since, every question shown
    /// takes the keyboard from now on, the last shown having it.
    pub fn prompt_frame_presented(&mut self, showing: u64) {
        if self.prompting.awaiting != Some(showing) {
            return;
        }
        self.prompting.awaiting = None;
        let shown: Vec<ObjectId> = self
            .windows
            .iter()
            .filter(|window| {
                window.part == Some(ShellSurface::Prompt) && self.is_prompt_shown(window)
            })
            .map(|window| window.toplevel.wl_surface().id())
            .collect();
        for id in shown {
            if !self.prompting.presented.contains(&id) {
                self.prompting.presented.push(id);
            }
        }
        self.focus_keyboard();
    }

    /// A window of the protected dialog was first shown: a question waits
    /// for its first frame; as the first question shows, every client is
    /// told the pointer left, a drag, a grab, a popup and the last press end
    /// as at a lock, and the pointer shows the theme's cursor.
    pub(super) fn prompt_shown(&mut self, part: ShellSurface, was_prompting: bool) {
        self.changed = Changed::Places;
        if part != ShellSurface::Prompt {
            return;
        }
        self.prompting.shown = self.prompting.shown.wrapping_add(1);
        self.prompting.awaiting = Some(self.prompting.shown);
        if !was_prompting {
            self.dismiss_popups();
            self.end_pointer_grabs();
            self.pressed = None;
            self.cursor_image_changed();
        }
        self.focus_keyboard();
    }

    /// A window went: where it was the protected dialog's, what is held of
    /// it goes, and where no question is shown any more, the pointer and
    /// the keyboard go back where they belong.
    pub(super) fn prompt_window_gone(&mut self, was_prompting: bool) {
        let windows = &self.windows;
        self.prompting.presented.retain(|id| {
            windows
                .iter()
                .any(|window| window.toplevel.wl_surface().id() == *id && window.location.is_some())
        });
        self.prompting.withdrawn.retain(|client| {
            windows.iter().any(|window| {
                window
                    .toplevel
                    .wl_surface()
                    .client()
                    .is_some_and(|its| its.id() == *client)
            })
        });
        if was_prompting && !self.is_prompting() {
            self.prompting.awaiting = None;
            self.cursor_image_changed();
            self.pointer.stale = true;
        }
    }

    /// Every question is to be ended for `cancel`: their windows are
    /// withdrawn now, and the session ends their connections and tells the
    /// login daemon why once it takes the ending
    /// ([`Desktop::take_prompt_cancel`]).
    pub fn cancel_prompts(&mut self, cancel: Cancel) {
        let clients: Vec<ClientId> = self
            .windows
            .iter()
            .filter(|window| window.part.is_some_and(ShellSurface::is_prompt))
            .filter_map(|window| window.toplevel.wl_surface().client())
            .map(|client| client.id())
            .collect();
        for client in clients {
            self.withdraw_prompt_client(client);
        }
        self.prompting.cancel = Some(cancel);
    }

    /// The ending of every question asked since the last call, taken.
    pub fn take_prompt_cancel(&mut self) -> Option<Cancel> {
        self.prompting.cancel.take()
    }

    /// The connection of `client`, of the Prompt role, is ended by the
    /// session: its windows show no more, and the keyboard and the pointer
    /// go back where they belong at once, the keyboard afresh.
    pub fn withdraw_prompt_client(&mut self, client: ClientId) {
        if self.prompting.withdrawn.contains(&client) {
            return;
        }
        let was_prompting = self.is_prompting();
        self.prompting.withdrawn.push(client);
        self.changed = Changed::Places;
        self.prompt_window_gone(was_prompting);
        self.focus_keyboard();
    }

    /// The client of the application window with the focus, where one has
    /// it: what the askers' presence function is told of
    /// (`crate::questions::Presence`).
    #[must_use]
    pub fn focused_client(&self) -> Option<ClientId> {
        let index = self.index_of(self.active.as_ref()?)?;
        Some(self.windows[index].toplevel.wl_surface().client()?.id())
    }
}

#[cfg(test)]
mod tests {
    use atomos_display_scale::Scale;
    use atomos_wayland::geometry::{Point, Size, Transform};
    use atomos_wayland::output::{Identity, Mode, Output, State};
    use atomos_wayland::seat::KeymapFile;
    use atomos_wayland_protocols::WireString;
    use atomos_wayland_server::Display;

    use super::Desktop;

    /// Verifies: R18.6. Technique: state-transition. Oracle: specification.
    ///
    /// Roadmap M22.227 (input from before a question's first frame thrown
    /// away). Events refused in the state "no question waits": a frame
    /// presented for a showing that is not the one awaited -- none awaited,
    /// or one before the last -- hands the keyboard to nobody.
    #[test]
    fn a_frame_presented_for_another_showing_hands_no_question_the_keyboard() {
        let display = Display::<Desktop>::new().expect("a display");
        let output = Output::new(
            Identity {
                name: WireString::new("HEADLESS-1").expect("no NUL"),
                description: WireString::new("a screen of no device").expect("no NUL"),
                make: WireString::new("atomos").expect("no NUL"),
                model: WireString::new("headless").expect("no NUL"),
                size_millimetres: Size::default(),
            },
            State {
                mode: Mode {
                    size: Size::new(64, 48),
                    refresh: 60_000,
                },
                transform: Transform::Normal,
                scale: Scale::ONE,
                location: Point::default(),
            },
        );
        let keymap = KeymapFile::new("xkb_keymap {};").expect("a keymap");
        let cursor = Err(crate::cursor::Error::Missing);
        let mut desktop = Desktop::new(
            &display.handle(),
            vec![output],
            keymap,
            crate::input::keyboard::Keyboard::new(&crate::input::layout::Layout::default())
                .expect("us")
                .typing(),
            cursor,
        );
        assert_eq!(desktop.awaits_prompt_frame(), None);
        desktop.prompt_frame_presented(0);
        assert_eq!(desktop.awaits_prompt_frame(), None);
        desktop.prompting.shown = 2;
        desktop.prompting.awaiting = Some(2);
        desktop.prompt_frame_presented(1);
        assert_eq!(desktop.awaits_prompt_frame(), Some(2), "a stale frame");
        assert_eq!(desktop.prompting.presented, Vec::new());
        desktop.prompt_frame_presented(2);
        assert_eq!(desktop.awaits_prompt_frame(), None);
    }
}

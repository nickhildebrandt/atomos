// SPDX-License-Identifier: GPL-3.0-or-later

//! Text input and the input method (decision 0222): which field takes text
//! from the input method, what the input method is told of it, where keys
//! go while it does, and what it types back.
//!
//! GNOME has gnome-shell drive its input method over D-Bus, and Mutter offer
//! `zwp_text_input_v3` to its clients; here the input method is a client of
//! its own, the one the compositor served in the input method's role
//! (`atomos_wayland_protocols::role::ShellRole::InputMethod`), speaking
//! `zwp_input_method_v2`, so that
//! the compositor holds no input method's code and no bus. What reaches it
//! follows Mutter's `MetaWaylandTextInput` and wlroots' input-method relay:
//!
//! - **The field that takes text** is the enabled text input of the
//!   surface with the keyboard's focus
//!   ([`atomos_wayland::text_input::TextInputState::active`]). The
//!   input method is activated for it and told what it says of itself at
//!   each commit, deactivated when it is disabled, destroyed or loses the
//!   focus, and reactivated for another.
//! - **A sensitive field is withheld** (desktop-quality SE-31): a password
//!   or a PIN, hidden text, sensitive data, or a purpose the protocol's
//!   version does not name
//!   ([`atomos_wayland::text_input::TextState::is_sensitive`]). The input
//!   method is deactivated, told nothing of it, and its keyboard grab passed
//!   over: every key goes straight to the field's client, as on a plain
//!   keyboard. fcitx5 switches to a plain keyboard for a password field of
//!   its own accord; here the compositor decides, so no input method can do
//!   otherwise. Every field of the protected dialog's role is withheld
//!   so, whatever it says of itself (roadmap M22.227).
//! - **Keys go to the input method** only while it is active and holds the
//!   keyboard; the compositor's own bindings come first, as they do before
//!   any client. A key's release goes where its press went -- to the
//!   field's client where the input method let the keyboard go before it
//!   came, and the client holds the key it typed back; a client never hears
//!   a key go up that the seat does not hold for it. The input method types
//!   the keys it does not take back through its virtual keyboard, which
//!   reach the client with the focus as typed keys do, and says the
//!   modifiers the client is to see; when it lets go, the client is told
//!   the modifiers held again. When the session's keyboards are taken away,
//!   it is told every key it took went up.
//! - **A watchdog** (the known failure of `IBus`: a stalled engine freezes
//!   typing): a press handed to the input method that it answers within
//!   [`INPUT_METHOD_ANSWER_BOUND_US`] of the hand-off by no commit and no
//!   key typed back goes to the field's client without it -- with the
//!   keys handed after it, which an input method answers in order --,
//!   composed by the seat's composer, with the modifiers held when it was
//!   pressed, and the input method is told the key went up, so that it
//!   repeats nothing; the release of a key it typed back, kept as long,
//!   goes up for the client, which repeats nothing either. Only those keys
//!   are passed over: the next goes to the input method again. A late
//!   answer types nothing twice: the input method is sent a `done`, and a
//!   commit made on what it knew before is dropped by its serial
//!   ([`atomos_wayland::input_method::InputMethodState::supersede`]); a key it
//!   types back with the time of a key the field had without it -- as
//!   fcitx5 types back every key, with the time it was handed --, and that
//!   key's release, are dropped. An input method that misses
//!   [`INPUT_METHOD_MISSES_PASSED_OVER`] keys in a row is passed over: every
//!   key goes to the field, at once, until it answers again, is activated
//!   for a field anew or takes the keyboard anew; a release of a key it
//!   typed back goes to the field at once then. Said once a run of misses
//!   and once when passed over, with the input method's role, never the
//!   key. A modifier's press, which an input method may take without a word
//!   (fcitx5's Shift switches its mode), is not watched; nor does the bound
//!   run for a press that may be its own hotkey
//!   ([`crate::input::keyboard::Resolution::is_input_method_hotkey`]),
//!   which it takes without a word too (fcitx5's trigger key, Ctrl+Space:
//!   measurement 0442) -- it goes to the field only with the next key the
//!   input method misses, and is the input method's where that key is
//!   answered or where it is older than the bound when the next key comes.
//!   A press still awaited where the field or the input method goes is the
//!   input method's, and is forgotten with it; the release of a key it
//!   typed back goes up for the field then, so that no key stays down. A
//!   composition the keys sent to the field began ends where keys go to
//!   the input method again.
//! - **One composer at a time** (`atomos_keys_v1`): a key that goes to the
//!   field's client, a sensitive field's always, is composed by the seat's
//!   composer ([`crate::input::composition`]) and told resolved; a key the
//!   input method takes reaches it uncomposed, and the keys it types back
//!   pass the composer untouched, resolved with the modifiers it says. A
//!   composition pending ends, told to the client, where the input method
//!   takes the keyboard or the layout changes.
//! - **The input method's popups are told where the field's cursor is**
//!   ([`atomos_wayland::input_method::in_popup`]): the rectangle the
//!   field's client said in its surface's coordinates, unchanged, in the
//!   coordinates of a popup at the origin it is to be placed at -- below
//!   the cursor until roadmap M22.89 places and draws popups, which none
//!   is yet -- at each activation and each change, at text-input version 2
//!   when the field's surface commits, so that it changes in the frame the
//!   text does; never of a sensitive field, which the input method is not
//!   activated for.
//! - **Text-input version 2 stays in the compositor** where the input
//!   method's protocol cannot carry it (decision 0222, amended): the
//!   actions a field offers are checked and not kept, the input panel's show
//!   and hide passed over, as there is no panel, and no language, preedit
//!   hint or action is sent, as `zwp_input_method_v2` delivers none
//!   ([`atomos_wayland::text_input`] says each).

use atomos_journal::Priority;
use atomos_journal::message::compositor::{
    COMPOSITOR_INPUT_METHOD_BACK, COMPOSITOR_INPUT_METHOD_LATE,
    COMPOSITOR_INPUT_METHOD_PASSED_OVER, COMPOSITOR_VIRTUAL_KEYMAP_REFUSED,
};
use atomos_wayland::access;
use atomos_wayland::input_method::InputMethodHandler;
use atomos_wayland::seat::{Modifiers, ResolvedKey};
use atomos_wayland::text_input::{Sent, TextInputData, TextInputHandler};
use atomos_wayland::virtual_keyboard::VirtualKeyboardHandler;
use atomos_wayland_protocols::atomos_keys::server::atomos_keyboard_v1::Handling;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::text_input::server::zwp_text_input_v3::ZwpTextInputV3;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::Resource;

use super::Desktop;
use crate::input::composition::Composed;
use crate::input::keyboard::Resolution;
use crate::input::milliseconds;
use crate::time::callback_time;

/// How long a press handed to the input method waits for its answer --
/// any request of the input method's -- before it goes to the field
/// without it: about fifty times fcitx5's slowest answer, which came
/// within one 10 ms turn for every press, a dead key's and the compose
/// key's too ([measurement 0442]), and below the second after which typing
/// is felt to hang.
///
/// [measurement 0442]: ../../../../docs/measurements/0442-fcitx5-s-answer-to-a-key-press.md
pub const INPUT_METHOD_ANSWER_BOUND_US: i64 = 500_000;

/// How many keys in a row an input method may leave unanswered past
/// [`INPUT_METHOD_ANSWER_BOUND_US`] before it is passed over until it
/// answers: one is a key it took without a word -- a trigger key, which
/// switches it on or off, may be one --, three are an engine that hangs.
pub const INPUT_METHOD_MISSES_PASSED_OVER: usize = 3;

/// How many keys the field had without the input method are kept, to know
/// the input method's late answers to them by their time: more than
/// anybody types within the bound, so that none is forgotten before its
/// answer comes.
const REPLAYED_KEPT: usize = 64;

/// A key handed to the input method that it has not answered yet: a
/// press, or the release of a key whose press it typed back, which the
/// field's client holds until it types the release back too. Its `Debug`
/// names neither the key nor what it types; its meaning's text is wiped as
/// it goes ([`Resolution`]'s drop).
#[derive(Clone)]
struct Awaited {
    code: u32,
    pressed: bool,
    /// Its time, in milliseconds, as the input method was told it.
    time: u32,
    /// When it was handed over, on the session's clock: the bound counts
    /// from here, so that a session busy before it judges nothing of the
    /// input method.
    handed_us: i64,
    /// The modifiers the keyboard held at it.
    modifiers: Modifiers,
    resolution: Resolution,
    /// Whether the bound runs for it: not for a press that may be the
    /// input method's own hotkey, which it takes without a word -- that
    /// waits, unwatched, for the next key's answer or bound.
    watched: bool,
}

impl std::fmt::Debug for Awaited {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Awaited")
            .field("pressed", &self.pressed)
            .field("handed_us", &self.handed_us)
            .field("watched", &self.watched)
            .finish_non_exhaustive()
    }
}

/// Where the input method stands with the watchdog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Standing {
    /// It answers: keys go to it.
    #[default]
    Answering,
    /// It missed [`INPUT_METHOD_MISSES_PASSED_OVER`] keys in a row: keys go
    /// to the field without it until it answers again.
    PassedOver,
}

/// The presses the field had without the input method, by their key and
/// time, whose late answers -- typed back with that time -- are dropped;
/// the newest [`REPLAYED_KEPT`] of them.
#[derive(Debug, Default)]
struct Replayed {
    /// The key and its time in milliseconds, oldest first.
    presses: Vec<(u32, u32)>,
    /// The keys whose late press was dropped, so that their late release
    /// is too.
    late_held: Vec<u32>,
}

impl Replayed {
    /// The press of `code` at `time` went to the field without the input
    /// method.
    fn push(&mut self, code: u32, time: u32) {
        self.presses.push((code, time));
        let excess = self.presses.len().saturating_sub(REPLAYED_KEPT);
        self.presses.drain(..excess);
    }

    /// Whether the press of `code` at `time` the input method typed back
    /// answers a press the field had already: then forgotten, and the
    /// key's next release is late too.
    fn answered_late(&mut self, code: u32, time: u32) -> bool {
        let Some(index) = self.presses.iter().position(|&press| press == (code, time)) else {
            return false;
        };
        self.presses.remove(index);
        self.late_held.push(code);
        true
    }

    /// Whether the release of `code` the input method typed back is that
    /// of a press it answered late: then forgotten.
    fn released_late(&mut self, code: u32) -> bool {
        let Some(index) = self.late_held.iter().position(|&held| held == code) else {
            return false;
        };
        self.late_held.remove(index);
        true
    }
}

/// The watchdog over the input method's answers.
#[derive(Debug, Default)]
pub(super) struct Watch {
    /// The keys it was handed since its last answer, oldest first.
    awaited: Vec<Awaited>,
    standing: Standing,
    /// The keys it missed since its last answer.
    missed: usize,
    /// The keys it was passed over for that are still down: their presses
    /// reached the field without it, so their releases are the keyboard's,
    /// never its own late ones.
    passed: Vec<u32>,
    /// The presses the field had without it.
    replayed: Replayed,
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
    /// The text inputs' focus moved with the keyboard's: the input method
    /// follows.
    pub(super) fn text_focus_moved(&mut self) {
        self.text_input
            .set_focus(self.seat.keyboard_focus().as_ref());
        self.relay_field();
    }

    /// Tells the input method of the field that takes text now, or that
    /// none does: activated for a new one, told what the one it serves said
    /// of itself, deactivated where none takes text or the one that does is
    /// sensitive.
    fn relay_field(&mut self) {
        let field = self.text_input.active().and_then(|input| {
            let text = input.data::<TextInputData>()?.current();
            let withheld = text.is_sensitive() || is_prompt_field(&input);
            (!withheld).then_some((input, text))
        });
        match field {
            Some((input, text)) if self.serving.as_ref() == Some(&input) => {
                self.input_method.update(&text);
            }
            Some((input, text)) => {
                self.input_method.deactivate();
                self.input_method.activate(&text);
                self.serving = Some(input);
                // A press it was handed for the field before was the
                // field's; one passed over has its chance anew.
                self.forget_awaited();
                self.input_method_watch.missed = 0;
                self.take_input_method_back();
                self.end_composition_for_input_method();
                self.tell_modifiers();
            }
            None => {
                let served = self.serving.take().is_some();
                self.input_method.deactivate();
                self.forget_awaited();
                if served {
                    self.tell_modifiers();
                }
            }
        }
    }

    /// The focused `surface` committed: a cursor rectangle a field of
    /// text-input version 2 held aside applies now, and the input method's
    /// popups are told where the field it serves moved.
    pub(super) fn text_surface_committed(&mut self, surface: &WlSurface) {
        if !self.text_input.surface_committed(surface) {
            return;
        }
        if let Some(text) = self
            .serving
            .as_ref()
            .and_then(|input| input.data::<TextInputData>())
            .map(TextInputData::current)
        {
            self.input_method.cursor_moved(&text);
        }
    }

    /// Whether keys go to the input method now: it is active for a field,
    /// holds the keyboard, and is not passed over.
    fn keys_to_input_method(&self) -> bool {
        self.serving.is_some()
            && self.input_method.is_active()
            && self.input_method.is_grabbing()
            && self.input_method_watch.standing != Standing::PassedOver
    }

    /// Hands the key `code`, pressed or released at `time_us`, meaning
    /// `resolution`, to the input method where it takes keys now -- or
    /// where it took the key's press; whether it was handed there. A
    /// release whose press the input method took goes to it while it
    /// holds the keyboard; once it let go, the release is the client's
    /// where the key is held there -- typed back through the virtual
    /// keyboard, whose own release will not come now. A press but a
    /// modifier's waits for the input method's answer.
    pub(super) fn key_to_input_method(
        &mut self,
        time_us: i64,
        code: u32,
        pressed: bool,
        resolution: &Resolution,
    ) -> bool {
        let time = milliseconds(time_us);
        if pressed {
            if !self.keys_to_input_method() {
                return false;
            }
            let _told = self.input_method.key(time, code, true);
            self.input_method_keys.push(code);
            // A hotkey it answered nothing for within the bound was taken:
            // it answers every other key sooner (measurement 0442).
            let handed_us = self.input_us;
            self.input_method_watch.awaited.retain(|key| {
                key.watched
                    || key.handed_us.saturating_add(INPUT_METHOD_ANSWER_BOUND_US) > handed_us
            });
            if !resolution.keysym.is_modifier_key() {
                self.input_method_watch.awaited.push(Awaited {
                    code,
                    pressed: true,
                    time,
                    handed_us,
                    modifiers: self.modifiers,
                    resolution: resolution.clone(),
                    watched: !resolution.is_input_method_hotkey(),
                });
            }
            return true;
        }
        self.input_method_watch
            .passed
            .retain(|passed| *passed != code);
        if !self.input_method_keys.contains(&code) {
            return false;
        }
        self.input_method_keys.retain(|held| *held != code);
        if self.input_method.key(time, code, false).is_none()
            || self.input_method_watch.standing == Standing::PassedOver
        {
            // It let the keyboard go, or it was passed over: the client
            // holds the key it typed back no longer.
            self.release_to_client(time, code);
        } else if self.seat.is_held(code) {
            // It typed the press back: the client holds the key until it
            // types the release back too.
            self.input_method_watch.awaited.push(Awaited {
                code,
                pressed: false,
                time,
                handed_us: self.input_us,
                modifiers: self.modifiers,
                resolution: resolution.clone(),
                watched: true,
            });
        }
        true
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

    /// The key `code` the input method typed back, pressed or released at
    /// `time`, told to the client with the focus: resolved with the
    /// modifiers the input method says, never composed; whether one was
    /// told.
    fn typed_back_to_client(&mut self, time: u32, code: u32, pressed: bool) -> bool {
        let resolution = self.typed_back.resolve(code);
        let text = if pressed {
            resolution.text.clone()
        } else {
            String::new()
        };
        let composed = Composed {
            handling: Handling::Client,
            text,
            composing: None,
        };
        self.key_to_client(time, code, pressed, &resolved(&resolution, composed))
    }

    /// Releases the key `code` at `time` for the client with the focus,
    /// where the seat holds it -- a client never hears a key go up that it
    /// did not hear go down -- and the input method was not passed over for
    /// it, whose release is the keyboard's.
    fn release_to_client(&mut self, time: u32, code: u32) {
        if !self.input_method_watch.passed.contains(&code) {
            self.release_typed_back(time, code);
        }
    }

    /// Releases the key `code` the input method typed back at `time` for
    /// the client with the focus, where the seat holds it.
    fn release_typed_back(&mut self, time: u32, code: u32) {
        if self.seat.is_held(code) {
            let _told = self.typed_back_to_client(time, code, false);
        }
    }

    /// Forgets the keys handed to the input method that it has not
    /// answered: they were its own -- but the release of a key it typed
    /// back, which goes up for the client, so that no key the client holds
    /// stays down.
    fn forget_awaited(&mut self) {
        let time = callback_time(self.dispatched_us);
        for waiting in std::mem::take(&mut self.input_method_watch.awaited) {
            if !waiting.pressed {
                self.release_typed_back(time, waiting.code);
            }
        }
    }

    /// The watchdog starts anew with the input method that came, or with
    /// the one that went or let the keyboard go: what it held unanswered is
    /// forgotten, and it answers. The keys it was passed over for that are
    /// still down stay the keyboard's, and its late answers stay known.
    fn input_method_starts_anew(&mut self) {
        self.forget_awaited();
        self.input_method_watch.standing = Standing::Answering;
        self.input_method_watch.missed = 0;
    }

    /// The composition pending ended, told to the client with the focus:
    /// one composer at a time, and the input method's is the one where it
    /// takes the keys.
    fn end_composition_for_input_method(&mut self) {
        if self.keys_to_input_method() && self.text_composer.reset() {
            self.seat.set_composing("");
        }
    }

    /// Tells the input method that every key it took went up: the
    /// session's keyboards were taken away, and the releases will not
    /// come. It repeats a key it holds itself, and would repeat it on.
    pub(super) fn input_method_keys_lost(&mut self) {
        let time = callback_time(self.dispatched_us);
        self.input_method_watch.awaited.clear();
        self.input_method_watch.passed.clear();
        for code in std::mem::take(&mut self.input_method_keys) {
            let _told = self.input_method.key(time, code, false);
        }
    }

    /// The input method answered a key the field has not had: no key
    /// handed to it waits any more -- it answers in order --, it missed
    /// none in a row, the keys the field had without it are behind it, and
    /// one passed over takes keys again.
    fn input_method_answered(&mut self) {
        self.forget_awaited();
        self.input_method_watch.missed = 0;
        self.input_method_answers_again();
    }

    /// The input method answers -- a key the field has not had, or late,
    /// one it had --: one passed over takes keys again.
    fn input_method_answers_again(&mut self) {
        if self.take_input_method_back() {
            self.end_composition_for_input_method();
            self.tell_modifiers();
        }
    }

    /// The input method passed over takes keys again: said by its role;
    /// whether it was passed over.
    fn take_input_method_back(&mut self) -> bool {
        if self.input_method_watch.standing != Standing::PassedOver {
            return false;
        }
        self.input_method_watch.standing = Standing::Answering;
        self.input_method_watch.missed = 0;
        self.said.push((
            Priority::Info,
            &COMPOSITOR_INPUT_METHOD_BACK,
            format!(
                "the input method in the role {} takes keys again",
                ShellRole::InputMethod.word()
            ),
        ));
        true
    }

    /// When the oldest key the input method has not answered, of those the
    /// bound runs for, reaches the bound, where one waits.
    #[must_use]
    pub fn input_method_deadline(&self) -> Option<i64> {
        self.input_method_watch
            .awaited
            .iter()
            .find(|awaited| awaited.watched)
            .map(|awaited| {
                awaited
                    .handed_us
                    .saturating_add(INPUT_METHOD_ANSWER_BOUND_US)
            })
    }

    /// At `now_us`, where the oldest key the input method has not answered,
    /// of those the bound runs for, reached the bound: it missed it, and
    /// the keys handed after it, which it answers in order -- and a hotkey
    /// before it, which it may have taken, but answered nothing after. Each press goes to the field's client without
    /// it, composed, in order, with the modifiers held when it was pressed
    /// -- and its release where that came meanwhile --; a key it typed back
    /// and kept the release of goes up for the client; the input method is
    /// told each key it still held went up, then sent a `done`, so that
    /// what it answers them with comes late and is dropped. Keys go to it
    /// again, but where it has missed
    /// [`INPUT_METHOD_MISSES_PASSED_OVER`] in a row: then it is passed over
    /// until it answers again, is activated anew or takes the keyboard
    /// anew. Said once a run of misses, and once when passed over, by its
    /// role.
    pub fn expire_input_method(&mut self, now_us: i64) {
        if self
            .input_method_deadline()
            .is_none_or(|deadline| deadline > now_us)
        {
            return;
        }
        let awaited = std::mem::take(&mut self.input_method_watch.awaited);
        let first_of_run = self.input_method_watch.missed == 0;
        self.input_method_watch.missed += awaited.iter().filter(|key| key.watched).count();
        let time = milliseconds(now_us);
        // Still down where this is the last press of the key it was
        // handed: a key typed twice within the bound went up between.
        let held: Vec<bool> = awaited
            .iter()
            .enumerate()
            .map(|(index, waiting)| {
                waiting.pressed
                    && !awaited[index + 1..]
                        .iter()
                        .any(|later| later.code == waiting.code)
                    && self.input_method_keys.contains(&waiting.code)
            })
            .collect();
        for waiting in awaited.iter().zip(&held).filter(|(_, held)| **held) {
            let code = waiting.0.code;
            self.input_method_keys.retain(|other| *other != code);
            self.input_method_watch.passed.push(code);
            let _told = self.input_method.key(time, code, false);
        }
        self.input_method.supersede();
        for (waiting, held) in awaited.iter().zip(held) {
            if !waiting.pressed {
                // A key it typed back, whose release it kept: the field
                // hears the key go up -- before a press of it again, which
                // is passed over.
                self.release_typed_back(time, waiting.code);
                continue;
            }
            self.seat.set_modifiers(waiting.modifiers);
            let _told = self.type_to_client(time, waiting.code, true, &waiting.resolution);
            self.input_method_watch
                .replayed
                .push(waiting.code, waiting.time);
            if !held {
                // Let go meanwhile, its release went to the input method:
                // the field hears the key go up too.
                let _told = self.type_to_client(time, waiting.code, false, &waiting.resolution);
            }
        }
        // The client hears the modifiers held now.
        self.seat.set_modifiers(self.modifiers);
        let role = ShellRole::InputMethod.word();
        let bound_ms = INPUT_METHOD_ANSWER_BOUND_US / 1000;
        if self.input_method_watch.missed >= INPUT_METHOD_MISSES_PASSED_OVER {
            self.input_method_watch.standing = Standing::PassedOver;
            self.said.push((
                Priority::Warning,
                &COMPOSITOR_INPUT_METHOD_PASSED_OVER,
                format!(
                    "the input method in the role {role} answered {INPUT_METHOD_MISSES_PASSED_OVER} keys in a row within no {bound_ms} ms: keys go to the field without it until it answers or a field is activated anew"
                ),
            ));
        } else if first_of_run {
            self.said.push((
                Priority::Warning,
                &COMPOSITOR_INPUT_METHOD_LATE,
                format!(
                    "the input method in the role {role} answered a key within no {bound_ms} ms: the keys it was handed since its last answer go to the field without it"
                ),
            ));
        }
        // Keys go to it again: a composition the keys sent on began is
        // ended, one composer at a time.
        self.end_composition_for_input_method();
    }

    /// The modifiers as the keyboard holds them, told where keys go now:
    /// to the input method, or to the client with the focus.
    fn tell_modifiers(&self) {
        if self.keys_to_input_method() {
            self.input_method.modifiers(self.modifiers);
        } else {
            self.seat.set_modifiers(self.modifiers);
        }
    }

    /// Takes the modifiers the keyboard holds now: told to whom keys go. A
    /// composition pending ends with the layout it was begun in.
    pub(super) fn modifiers_changed(&mut self, modifiers: Modifiers) {
        let layout_changed = modifiers.group != self.modifiers.group;
        self.modifiers = modifiers;
        if layout_changed && self.text_composer.reset() {
            self.seat.set_composing("");
        }
        self.tell_modifiers();
    }
}

/// Whether `input` is a field of the protected dialog's: withheld from the
/// input method whatever it says of itself, so that neither the input
/// method nor a virtual keyboard ever reads or types into the Prompt role
/// (decision 0222's withholding of sensitive fields, extended to the whole
/// role by roadmap M22.227).
fn is_prompt_field(input: &ZwpTextInputV3) -> bool {
    input
        .client()
        .is_some_and(|client| access::role_of(&client) == Some(ShellRole::Prompt))
}

impl TextInputHandler for Desktop {
    fn text_input_committed(&mut self, _text_input: &ZwpTextInputV3) {
        self.relay_field();
    }

    fn text_input_destroyed(&mut self, _text_input: &ZwpTextInputV3) {
        // The field served, where it was this one, is no longer active: the
        // relay deactivates the input method and tells the modifiers.
        self.relay_field();
    }
}

impl InputMethodHandler for Desktop {
    fn input_method_committed(&mut self, sent: Sent) {
        // An input method's commit applies while it is active, which it is
        // for the field served alone; one made on what it knew before a
        // key went to the field without it came late, and is not here.
        self.input_method_answered();
        self.text_input.send(self.serving.as_ref(), &sent);
    }

    fn input_method_answered_late(&mut self) {
        self.input_method_answers_again();
    }

    fn input_method_arrived(&mut self) {
        // The field that takes text, where one does, is the new input
        // method's to be activated for; the watchdog starts anew with it,
        // and it types back by the keyboard's modifiers until it says its
        // own.
        self.serving = None;
        self.input_method_starts_anew();
        self.typed_back.set_modifiers(self.modifiers);
        self.relay_field();
    }

    fn keyboard_grabbed(&mut self) {
        // Taking the keyboard anew -- a second grab, the first kept --, one
        // passed over has its chance again; what it held unanswered goes
        // with the grab before.
        self.forget_awaited();
        self.input_method_watch.missed = 0;
        let _taken_back = self.take_input_method_back();
        self.end_composition_for_input_method();
        self.tell_modifiers();
    }

    fn input_method_left(&mut self) {
        self.input_method_starts_anew();
        self.tell_modifiers();
    }
}

/// The virtual keyboard types into the field the input method serves, and
/// nowhere else (decision 0222, "The threat model"): a press or modifiers
/// it sends reach the client with the focus only while keys go to the input
/// method -- it is active for a field that is not sensitive, and holds the
/// keyboard -- which is when it types back what it does not take. Never
/// into a password field, never into a client with no field enabled, never
/// while it let the keyboard go. A release goes through, where the client
/// holds the key: it never heard a key go down that does not come up; but
/// never while a question of the protected dialog shows, which hears no
/// key of a virtual keyboard's, a release neither (roadmap M22.227).
impl VirtualKeyboardHandler for Desktop {
    fn virtual_key(&mut self, time: u32, key: u32, pressed: bool) {
        // A key typed back with the time of one the field had without it,
        // and its release, answer that key late: dropped.
        let late = if pressed {
            self.input_method_watch.replayed.answered_late(key, time)
        } else {
            self.input_method_watch.replayed.released_late(key)
        };
        if late {
            self.input_method_answers_again();
            return;
        }
        self.input_method_answered();
        if !pressed {
            if !self.is_prompting() {
                self.release_to_client(time, key);
            }
        } else if self.keys_to_input_method() {
            let _told = self.typed_back_to_client(time, key, true);
        }
    }

    fn virtual_modifiers(&mut self, modifiers: Modifiers) {
        // The keys it types back are read by what it says, always; the
        // client hears it where keys go to it. Modifiers alone answer no
        // key: an input method says them before a key it types back.
        self.typed_back.set_modifiers(modifiers);
        if self.keys_to_input_method() {
            self.seat.set_modifiers(modifiers);
        }
    }

    fn keymap_refused(&mut self) {
        self.said.push((
            Priority::Warning,
            &COMPOSITOR_VIRTUAL_KEYMAP_REFUSED,
            "a virtual keyboard named a keymap that is not the seat's, and types nothing"
                .to_owned(),
        ));
    }

    fn virtual_keys_let_go(&mut self, held: Vec<u32>) {
        let time = callback_time(self.dispatched_us);
        for key in held {
            self.release_to_client(time, key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{REPLAYED_KEPT, Replayed};

    #[test]
    fn a_late_press_is_known_by_its_key_and_time_and_its_release_follows_it() {
        let mut replayed = Replayed::default();
        replayed.push(30, 100);
        replayed.push(30, 140);
        // Another time, or another key, is no late answer.
        assert!(!replayed.answered_late(30, 120));
        assert!(!replayed.answered_late(48, 100));
        assert!(!replayed.released_late(30));
        // Each press is answered late once; its release then too, once.
        assert!(replayed.answered_late(30, 140));
        assert!(!replayed.answered_late(30, 140));
        assert!(replayed.released_late(30));
        assert!(!replayed.released_late(30));
        assert!(replayed.answered_late(30, 100));
    }

    #[test]
    fn the_newest_presses_are_kept() {
        let mut replayed = Replayed::default();
        let count = u32::try_from(REPLAYED_KEPT).expect("a small number") + 1;
        for time in 0..count {
            replayed.push(30, time);
        }
        assert_eq!(replayed.presses.len(), REPLAYED_KEPT);
        assert!(!replayed.answered_late(30, 0));
        assert!(replayed.answered_late(30, 1));
        assert!(replayed.answered_late(30, count - 1));
    }
}

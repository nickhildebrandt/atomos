// SPDX-License-Identifier: GPL-3.0-or-later

//! Text input and the input method on a session (decision 0222): the field
//! that takes text activates the input method; keys go to it while it holds
//! the keyboard, and come back through its virtual keyboard; its text
//! reaches the field; a sensitive field, another window's focus or a field
//! gone deactivates it; a key's release goes where its press went; a
//! virtual keyboard of another keymap types nothing; and a field of
//! text-input version 2 is served as one of version 1, its popup told
//! where its cursor is, a sensitive one telling the input method nothing.

mod common;

use std::io::Write as _;
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;
use std::thread;
use std::time::{Duration, Instant};

use atomos_journal::Priority;
use atomos_testkit::timeout::Timeout;
use atomos_wayland_protocols::input_method::client::zwp_input_method_keyboard_grab_v2::ZwpInputMethodKeyboardGrabV2;
use atomos_wayland_protocols::input_method::client::zwp_input_method_manager_v2::ZwpInputMethodManagerV2;
use atomos_wayland_protocols::input_method::client::zwp_input_method_v2::ZwpInputMethodV2;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::text_input::client::zwp_text_input_manager_v3::ZwpTextInputManagerV3;
use atomos_wayland_protocols::text_input::client::zwp_text_input_v3::{
    ContentHint, ContentPurpose, ZwpTextInputV3,
};
use atomos_wayland_protocols::virtual_keyboard::client::zwp_virtual_keyboard_manager_v1::ZwpVirtualKeyboardManagerV1;
use atomos_wayland_protocols::virtual_keyboard::client::zwp_virtual_keyboard_v1::ZwpVirtualKeyboardV1;
use wayland_client::protocol::wl_keyboard::{KeyState, KeymapFormat};
use wayland_client::protocol::wl_surface::WlSurface;

use common::devices::FakeDevices;
use common::input_method::{Deactivated, J, JAPANESE, Running, Told, started};
use common::logind::{Keeping, LogindStandIn, Say, said_by_logind, seat_with, system_bus};
use common::world::{Guest, World, id};

/// The longest a test waits for the input method's thread.
const PATIENCE: Duration = Timeout::Answer.duration();

/// A world with a window shown and focused, its keyboard bound, and a text
/// input of its client's; and the tests' input method, running.
struct Typing {
    world: World,
    /// The window's surface, the field's.
    surface: WlSurface,
    input: ZwpTextInputV3,
    method: Running,
    told: Vec<Told>,
    window: u32,
}

impl Typing {
    /// The world, its input method started first where `method_first`; it
    /// keeps its grab when no field takes text.
    fn new(method_first: bool) -> Self {
        Self::on(World::new(60_000), method_first, Deactivated::KeepsGrab)
    }

    /// The world, its input method started first, its field's text input
    /// of text-input `version`.
    fn of_version(version: u32) -> Self {
        Self::made(World::new(60_000), true, Deactivated::KeepsGrab, version)
    }

    /// `world`, its input method started first where `method_first`, and
    /// doing with its grab what `deactivated` says when no field takes
    /// text; its field speaks text-input version 1, as GTK 4 does.
    fn on(world: World, method_first: bool, deactivated: Deactivated) -> Self {
        Self::made(world, method_first, deactivated, 1)
    }

    /// `world`, as [`Typing::on`] says, its field's text input of
    /// text-input `version`.
    fn made(mut world: World, method_first: bool, deactivated: Deactivated, version: u32) -> Self {
        let method = method_first.then(|| method_of(&mut world, deactivated));
        let (seat, _keyboard, _pointer) = world.seat();
        let window = world.shown(40, 30, 0xff00_ff00);
        let manager: ZwpTextInputManagerV3 = world.bind("zwp_text_input_manager_v3", version);
        let input = manager.get_text_input(&seat, &world.handle(), ());
        world.until(
            |told| {
                told.heard
                    .iter()
                    .any(|line| line.starts_with("text enter "))
            },
            "the text input entered",
        );
        let method = method.unwrap_or_else(|| method_of(&mut world, deactivated));
        Self {
            world,
            surface: window.surface.clone(),
            input,
            method,
            told: Vec::new(),
            window: id(&window.surface),
        }
    }

    /// Pumps until the input method was told what `done` holds of.
    fn until_told(&mut self, done: impl Fn(&[Told]) -> bool, what: &str) {
        let start = Instant::now();
        while !done(&self.told) && start.elapsed() < PATIENCE {
            self.world.pump();
            self.told.extend(self.method.heard());
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): the input method's word, the world pumped every millisecond; the event it should wait on instead: the world's display socket or the method's channel readable, polled with the remaining bound"
            )]
            thread::sleep(Duration::from_millis(1));
        }
        assert!(
            done(&self.told),
            "{what}: the input method was told {:?}",
            self.told
        );
    }

    /// Pumps a few rounds, the input method's answers among them: what a
    /// test that waits for nothing to come gives the session.
    fn settle(&mut self) {
        for _ in 0..20 {
            self.world.pump();
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): twenty pumps a millisecond apart, the time the session is given for answers nothing waits on; the event it should wait on instead: the client's round trip, wl_display.sync's done, after which every answer to what came before is in"
            )]
            thread::sleep(Duration::from_millis(1));
        }
        self.told.extend(self.method.heard());
    }

    /// The field enabled, as `purpose` with `hint`, and committed.
    fn enable(&mut self, hint: ContentHint, purpose: ContentPurpose) {
        self.input.enable();
        self.input.set_content_type(hint, purpose);
        self.input.set_surrounding_text(common::wire("Stra"), 4, 4);
        self.input.commit();
        self.world.pump();
    }

    /// The field enabled as a normal one, and the input method activated
    /// for it, holding the keyboard.
    fn activated(&mut self) {
        self.enable(ContentHint::NONE, ContentPurpose::Normal);
        self.until_told(|told| told.contains(&Told::Activated), "an activation");
        self.settle();
    }

    /// The lines the field's client heard since the last call, taken.
    fn heard(&mut self) -> Vec<String> {
        self.world.told.take_heard()
    }
}

/// The tests' input method, served on `world`'s session in its role, doing
/// with its grab what `deactivated` says when no field takes text.
fn method_of(world: &mut World, deactivated: Deactivated) -> Running {
    let (near, far) = UnixStream::pair().expect("a socket pair");
    world
        .session
        .insert_shell_client(near, ShellRole::InputMethod, None)
        .expect("the input method served");
    started(far, deactivated)
}

#[test]
fn keys_go_to_an_active_input_method_and_its_text_and_keys_come_back() {
    let mut typing = Typing::new(true);
    typing.activated();
    assert!(
        typing.told.contains(&Told::Surrounding("Stra".to_owned())),
        "{:?}",
        typing.told
    );
    assert!(typing.told.contains(&Told::ContentType {
        hint: 0,
        purpose: 0
    }));
    let _ = typing.heard();
    // A, which the input method does not take, comes back through its
    // virtual keyboard; J becomes its text.
    typing.world.tap(30);
    typing.until_told(|told| told.contains(&Told::Key(30, false)), "A");
    typing.world.until(
        |told| told.heard.iter().any(|line| line == "key 30 released"),
        "A typed back",
    );
    typing.world.tap(J);
    typing.until_told(|told| told.contains(&Told::Key(J, true)), "J");
    typing.world.until(
        |told| told.heard.iter().any(|line| line.starts_with("text done ")),
        "the input method's text",
    );
    let heard = typing.heard();
    assert!(
        heard.contains(&format!("commit {JAPANESE}")),
        "the field heard {heard:?}"
    );
    assert!(heard.contains(&"key 30 pressed".to_owned()), "{heard:?}");
    // J itself never reached the field as a key.
    assert!(
        !heard.iter().any(|line| line.starts_with("key 36")),
        "{heard:?}"
    );
    // Shift is the input method's to tell the field of, through its
    // virtual keyboard.
    typing.world.key(42, true);
    typing.until_told(|told| told.contains(&Told::Key(42, true)), "Shift");
    typing.world.until(
        |told| {
            told.heard
                .iter()
                .any(|line| line.starts_with("modifiers 1 "))
        },
        "Shift told back",
    );
    typing.world.key(42, false);
    typing.until_told(|told| told.contains(&Told::Key(42, false)), "Shift let go");
    // The field says what it holds now: the input method is told, and not
    // activated anew.
    typing
        .input
        .set_surrounding_text(common::wire("Stras"), 5, 5);
    typing.input.commit();
    typing.until_told(
        |told| told.contains(&Told::Surrounding("Stras".to_owned())),
        "the field's new text",
    );
    let activations = typing
        .told
        .iter()
        .filter(|told| **told == Told::Activated)
        .count();
    assert_eq!(activations, 1, "{:?}", typing.told);
}

#[test]
fn a_password_field_deactivates_the_input_method_and_its_keys_go_to_the_field() {
    let mut typing = Typing::new(true);
    typing.activated();
    typing.enable(ContentHint::NONE, ContentPurpose::Password);
    typing.until_told(|told| told.contains(&Told::Deactivated), "a deactivation");
    let deactivated = typing.told.len();
    let _ = typing.heard();
    typing.world.tap(J);
    typing.world.tap(30);
    typing.settle();
    let heard = typing.heard();
    assert!(heard.contains(&"key 36 pressed".to_owned()), "{heard:?}");
    assert!(heard.contains(&"key 30 released".to_owned()), "{heard:?}");
    assert!(
        !heard.iter().any(|line| line.starts_with("commit ")),
        "{heard:?}"
    );
    assert_eq!(
        typing.told[deactivated..],
        [],
        "the input method was told of the password field"
    );
    // Hidden text and sensitive data are withheld alike: the input method
    // holds the keyboard for a normal field, and is passed over once the
    // field says it is sensitive.
    for hint in [ContentHint::HIDDEN_TEXT, ContentHint::SENSITIVE_DATA] {
        let mut typing = Typing::new(true);
        typing.activated();
        typing.told.clear();
        typing.enable(hint, ContentPurpose::Normal);
        typing.until_told(|told| told.contains(&Told::Deactivated), "a deactivation");
        let _ = typing.heard();
        typing.world.tap(30);
        typing.settle();
        assert_eq!(typing.told, [Told::Deactivated], "{hint:?}");
        assert!(typing.heard().contains(&"key 30 pressed".to_owned()));
    }
}

#[test]
fn a_key_typed_back_goes_up_for_the_field_once_the_input_method_lets_the_keyboard_go() {
    let mut typing = Typing::on(World::new(60_000), true, Deactivated::LetsGrabGo);
    typing.activated();
    let _ = typing.heard();
    // A goes down to the input method, which types it back.
    typing.world.key(30, true);
    typing.world.until(
        |told| told.heard.iter().any(|line| line == "key 30 pressed"),
        "A typed back",
    );
    // The field is disabled while A is held, and the input method lets the
    // keyboard go: A's release is the field's, which holds A.
    typing.input.disable();
    typing.input.commit();
    typing.until_told(|told| told.contains(&Told::Deactivated), "a deactivation");
    typing.settle();
    typing.world.key(30, false);
    typing.world.until(
        |told| told.heard.iter().any(|line| line == "key 30 released"),
        "A let go for the field",
    );
    typing.settle();
    assert!(
        !typing.told.contains(&Told::Key(30, false)),
        "{:?}",
        typing.told
    );
}

#[test]
fn keys_the_input_method_took_go_up_for_it_when_the_session_leaves_the_front() {
    let bus = system_bus();
    let stand_in = LogindStandIn::start(&bus, Keeping::default());
    let world = World::on_seat(seat_with(&bus, FakeDevices::none()));
    let mut typing = Typing::on(world, true, Deactivated::KeepsGrab);
    typing.activated();
    typing.world.key(30, true);
    typing.until_told(|told| told.contains(&Told::Key(30, true)), "A down");
    // The session leaves the front with A held, and its release never
    // comes: the input method, which repeats a key itself, is told it
    // went up.
    stand_in.say(Say::Active(false, true));
    let _said = said_by_logind(&mut typing.world.session);
    typing.until_told(
        |told| told.contains(&Told::Key(30, false)),
        "A up for the input method",
    );
    // It types the release back; the seat forgot A, and the field hears no
    // key go up that it does not hold.
    typing.settle();
    let heard = typing.heard();
    assert!(
        !heard.iter().any(|line| line == "key 30 released"),
        "{heard:?}"
    );
}

#[test]
fn a_release_goes_where_its_press_went() {
    let mut typing = Typing::new(true);
    typing.activated();
    let _ = typing.heard();
    // J goes down to the input method; the field is disabled before it
    // comes up, and its release is the input method's still.
    typing.world.key(J, true);
    typing.until_told(|told| told.contains(&Told::Key(J, true)), "J down");
    typing.input.disable();
    typing.input.commit();
    typing.until_told(|told| told.contains(&Told::Deactivated), "a deactivation");
    typing.world.key(J, false);
    typing.until_told(|told| told.contains(&Told::Key(J, false)), "J up");
    typing.settle();
    let heard = typing.heard();
    assert!(
        !heard.iter().any(|line| line.starts_with("key 36")),
        "{heard:?}"
    );
    // A key pressed now is the field's, and so is its release.
    typing.world.tap(30);
    typing.settle();
    let heard = typing.heard();
    assert!(
        heard.contains(&"key 30 pressed".to_owned())
            && heard.contains(&"key 30 released".to_owned()),
        "{heard:?}"
    );
    assert!(
        !typing.told.contains(&Told::Key(30, true)),
        "{:?}",
        typing.told
    );
}

#[test]
fn an_input_method_that_comes_late_is_activated_for_the_field() {
    let mut typing = Typing::new(false);
    typing.until_told(<[Told]>::is_empty, "nothing yet");
    typing.activated();
    // Its J becomes text in the field.
    typing.world.tap(J);
    typing.world.until(
        |told| {
            told.heard
                .iter()
                .any(|line| *line == format!("commit {JAPANESE}"))
        },
        "the late input method's text",
    );
}

#[test]
fn a_field_of_version_2_takes_text_and_the_input_method_s_popup_is_told_where_its_cursor_is() {
    let mut typing = Typing::of_version(2);
    typing.input.enable();
    typing
        .input
        .set_available_actions(1_u32.to_ne_bytes().to_vec());
    typing.input.set_content_type(
        ContentHint::NO_EMOJI | ContentHint::PREEDIT_SHOWN,
        ContentPurpose::Normal,
    );
    typing
        .input
        .set_surrounding_text(common::wire("Stra"), 4, 4);
    typing.input.set_cursor_rectangle(12, 6, 1, 18);
    typing.input.show_input_panel();
    typing.input.commit();
    typing.world.pump();
    typing.until_told(|told| told.contains(&Told::Activated), "an activation");
    // The grab is taken, and the cursor waits for the surface's commit.
    typing.settle();
    assert_eq!(
        typing.told,
        [
            Told::Activated,
            Told::Surrounding("Stra".to_owned()),
            // Version 2's hints reach the input method with the rest.
            Told::ContentType {
                hint: (ContentHint::NO_EMOJI | ContentHint::PREEDIT_SHOWN).bits(),
                purpose: 0
            }
        ]
    );
    // With it, the popup below the cursor is told the text lies just
    // above it: in the frame the text moves.
    typing.surface.commit();
    typing.until_told(
        |told| told.contains(&Told::Area(0, -18, 1, 18)),
        "the popup told where the cursor is",
    );
    assert_eq!(typing.told[3..], [Told::Area(0, -18, 1, 18)]);
    let _ = typing.heard();
    typing.world.tap(J);
    typing.world.until(
        |told| told.heard.iter().any(|line| line.starts_with("text done ")),
        "the input method's text",
    );
    assert_eq!(
        typing.heard(),
        [format!("commit {JAPANESE}"), "text done 1".to_owned()]
    );
    // A cursor taller now is told anew, with the surface's commit.
    typing.input.hide_input_panel();
    typing.input.set_cursor_rectangle(13, 6, 1, 22);
    typing.input.commit();
    typing.surface.commit();
    typing.until_told(
        |told| told.contains(&Told::Area(0, -22, 1, 22)),
        "the popup told where the taller cursor is",
    );
}

#[test]
fn a_sensitive_field_of_version_2_tells_the_input_method_nothing_of_itself() {
    for (hint, purpose) in [
        (ContentHint::NONE, ContentPurpose::Password),
        (ContentHint::NONE, ContentPurpose::Pin),
        (ContentHint::HIDDEN_TEXT, ContentPurpose::Normal),
        (ContentHint::SENSITIVE_DATA, ContentPurpose::Normal),
    ] {
        // The input method serves a normal field first, holding the
        // keyboard: it is there, and would be told.
        let mut typing = Typing::of_version(2);
        typing.activated();
        typing.told.clear();
        typing.input.enable();
        typing.input.set_content_type(hint, purpose);
        typing
            .input
            .set_surrounding_text(common::wire("geheim"), 6, 6);
        typing.input.set_cursor_rectangle(12, 6, 1, 18);
        typing
            .input
            .set_available_actions(1_u32.to_ne_bytes().to_vec());
        typing.input.show_input_panel();
        typing.input.commit();
        typing.surface.commit();
        typing.until_told(|told| told.contains(&Told::Deactivated), "a deactivation");
        let _ = typing.heard();
        typing.world.tap(J);
        typing.settle();
        // Neither its text, nor its cursor, nor its keys: the input method
        // was told it serves no field, and J reached the field as a key.
        assert_eq!(typing.told, [Told::Deactivated], "{hint:?} {purpose:?}");
        assert_eq!(
            typing.heard(),
            ["key 36 pressed".to_owned(), "key 36 released".to_owned()],
            "{hint:?} {purpose:?}"
        );
    }
}

#[test]
fn another_window_s_focus_or_a_field_gone_deactivates_the_input_method() {
    let mut typing = Typing::new(true);
    typing.activated();
    // Another window of the same client takes the focus: the field left.
    let other = typing.world.shown(20, 20, 0xff00_00ff);
    typing.until_told(|told| told.contains(&Told::Deactivated), "a deactivation");
    let heard = typing.heard();
    assert!(
        heard.contains(&format!("text leave {}", typing.window)),
        "{heard:?}"
    );
    assert!(
        heard.contains(&format!("text enter {}", id(&other.surface))),
        "{heard:?}"
    );
    // Its field, enabled there, activates the input method again, and the
    // field destroyed deactivates it.
    typing.told.clear();
    typing.activated();
    typing.told.clear();
    typing.input.destroy();
    typing.world.pump();
    typing.until_told(|told| told.contains(&Told::Deactivated), "a deactivation");
}

/// A world with a window shown and focused, its keyboard bound, and a text
/// input of its client's; and an input method of the test's own hand: a
/// guest served in the input-method role, with a virtual keyboard handed
/// the seat's keymap, which does only what the test makes it do.
struct Hand {
    world: World,
    input: ZwpTextInputV3,
    guest: Guest,
    method: ZwpInputMethodV2,
    keyboard: ZwpVirtualKeyboardV1,
}

impl Hand {
    fn new() -> Self {
        let mut world = World::new(60_000);
        let (seat, _keyboard, _pointer) = world.seat();
        let _window = world.shown(40, 30, 0xff00_ff00);
        let manager: ZwpTextInputManagerV3 = world.bind("zwp_text_input_manager_v3", 1);
        let input = manager.get_text_input(&seat, &world.handle(), ());
        world.until(
            |told| {
                told.heard
                    .iter()
                    .any(|line| line.starts_with("text enter "))
            },
            "the text input entered",
        );
        let keymap = world.told.keymap.clone().expect("the seat's keymap");
        let mut guest = world.shell(ShellRole::InputMethod);
        let (method, keyboard) = world.as_guest(&mut guest, |world| {
            let seat = world.bind("wl_seat", 1);
            let methods: ZwpInputMethodManagerV2 = world.bind("zwp_input_method_manager_v2", 1);
            let keyboards: ZwpVirtualKeyboardManagerV1 =
                world.bind("zwp_virtual_keyboard_manager_v1", 1);
            let method = methods.get_input_method(&seat, &world.handle(), ());
            let keyboard = keyboards.create_virtual_keyboard(&seat, &world.handle(), ());
            (method, keyboard)
        });
        let mut hand = Self {
            world,
            input,
            guest,
            method,
            keyboard,
        };
        hand.handed(&hand.keyboard.clone(), keymap.as_bytes());
        let _ = hand.world.told.take_heard();
        hand
    }

    /// The guest's requests read by the session, and what the session
    /// sent each client read by it.
    fn exchange(&mut self) {
        self.world.as_guest(&mut self.guest, World::pump);
        self.world.pump();
        self.world.as_guest(&mut self.guest, World::pump);
    }

    /// `keyboard` handed the keymap `text`.
    fn handed(&mut self, keyboard: &ZwpVirtualKeyboardV1, text: &[u8]) {
        let mut file = std::fs::File::from(
            atomos_syscall::fs::memfd_create(
                "atomos-keymap-test",
                atomos_syscall::fs::MemfdFlags::CLOEXEC,
            )
            .expect("a memfd"),
        );
        file.write_all(text).expect("the keymap written");
        let size = u32::try_from(text.len()).expect("a size");
        keyboard.keymap(KeymapFormat::XkbV1.into(), file.as_fd(), size);
        self.exchange();
    }

    /// The field enabled as `purpose`, and committed.
    fn field(&mut self, purpose: ContentPurpose) {
        self.input.enable();
        self.input.set_content_type(ContentHint::NONE, purpose);
        self.input.commit();
        self.exchange();
    }

    /// The input method takes the keyboard.
    fn grab(&mut self) -> ZwpInputMethodKeyboardGrabV2 {
        let grab = self.world.as_guest(&mut self.guest, |world| {
            self.method.grab_keyboard(&world.handle(), ())
        });
        self.exchange();
        grab
    }

    /// The virtual keyboard sends the key `code`, pressed or released, and
    /// Shift as its modifiers where `pressed`.
    fn typed(&mut self, code: u32, pressed: bool) {
        let state = if pressed {
            KeyState::Pressed
        } else {
            KeyState::Released
        };
        self.keyboard.key(1, code, state.into());
        self.keyboard.modifiers(u32::from(pressed), 0, 0, 0);
        self.exchange();
    }

    /// What the window's client heard up to S tapped on the session's own
    /// keyboard, which reaches it after everything the virtual keyboard
    /// sent before; taken.
    fn heard_through_s(&mut self) -> Vec<String> {
        self.world.tap(31);
        self.world.until(
            |told| told.heard.iter().any(|line| line == "key 31 released"),
            "S, tapped on the session's keyboard",
        );
        self.world.told.take_heard()
    }

    /// Asserts the virtual keyboard's A and Shift reach the window's
    /// client not; S, typed on the session's keyboard, does.
    fn assert_refused(&mut self) {
        self.typed(30, true);
        let heard = self.heard_through_s();
        assert!(heard.contains(&"key 31 pressed".to_owned()), "{heard:?}");
        assert!(
            !heard.iter().any(|line| line.starts_with("key 30")),
            "the virtual keyboard's A reached the field: {heard:?}"
        );
        assert!(
            !heard.iter().any(|line| line.starts_with("modifiers 1 ")),
            "the virtual keyboard's Shift reached the field: {heard:?}"
        );
    }
}

#[test]
fn a_virtual_keyboard_types_into_the_field_the_input_method_serves_and_lets_go_after() {
    let mut hand = Hand::new();
    hand.field(ContentPurpose::Normal);
    let _grab = hand.grab();
    hand.typed(30, true);
    hand.world.until(
        |told| told.heard.iter().any(|line| line == "key 30 pressed"),
        "A, typed back",
    );
    hand.world.until(
        |told| told.heard.iter().any(|line| line == "modifiers 1 0 0 0"),
        "Shift, typed back",
    );
    // The field disabled, the input method types nothing more, but A, which
    // the field holds, still goes up.
    hand.input.disable();
    hand.input.commit();
    hand.exchange();
    hand.typed(30, false);
    hand.world.until(
        |told| told.heard.iter().any(|line| line == "key 30 released"),
        "A let go",
    );
    let _ = hand.world.told.take_heard();
    hand.assert_refused();
}

#[test]
fn a_virtual_keyboard_types_nothing_where_no_field_takes_text() {
    // A terminal's window, say: focused, and no field enabled.
    let mut hand = Hand::new();
    let _grab = hand.grab();
    hand.assert_refused();
}

#[test]
fn a_virtual_keyboard_types_nothing_into_a_password_field() {
    let mut hand = Hand::new();
    hand.field(ContentPurpose::Password);
    let _grab = hand.grab();
    hand.assert_refused();
}

#[test]
fn a_virtual_keyboard_types_nothing_while_the_input_method_does_not_hold_the_keyboard() {
    let mut hand = Hand::new();
    hand.field(ContentPurpose::Normal);
    hand.world.as_guest(&mut hand.guest, |world| {
        world.until(
            |told| told.heard.iter().any(|line| line == "method activate"),
            "the input method activated",
        );
    });
    hand.assert_refused();
}

#[test]
fn a_virtual_keyboard_of_another_keymap_types_nothing_and_one_that_goes_lets_its_keys_go() {
    let mut hand = Hand::new();
    hand.field(ContentPurpose::Normal);
    let _grab = hand.grab();
    let other = hand.world.as_guest(&mut hand.guest, |world| {
        let seat = world.bind("wl_seat", 1);
        let keyboards: ZwpVirtualKeyboardManagerV1 =
            world.bind("zwp_virtual_keyboard_manager_v1", 1);
        keyboards.create_virtual_keyboard(&seat, &world.handle(), ())
    });
    hand.handed(&other, b"xkb_keymap { another };\0");
    other.key(1, 30, KeyState::Pressed.into());
    hand.typed(31, true);
    let said = hand.world.session.take_said();
    assert!(
        said.contains(&(
            Priority::Warning,
            "a virtual keyboard named a keymap that is not the seat's, and types nothing"
                .to_owned()
        )),
        "{said:?}"
    );
    // It goes holding S, which the window's client is told is let go.
    hand.keyboard.destroy();
    hand.exchange();
    hand.world.until(
        |told| told.heard.iter().any(|line| line == "key 31 released"),
        "S let go",
    );
    let heard = hand.world.told.take_heard();
    assert!(heard.contains(&"key 31 pressed".to_owned()), "{heard:?}");
    assert!(
        !heard.iter().any(|line| line.starts_with("key 30")),
        "{heard:?}"
    );
}

#[test]
fn the_input_method_s_globals_are_shown_to_the_input_method_s_connection_alone() {
    let mut world = World::new(60_000);
    let private = [
        "zwp_input_method_manager_v2",
        "zwp_virtual_keyboard_manager_v1",
    ];
    let seen = |told: &common::world::Told| -> Vec<String> {
        told.globals
            .iter()
            .map(|(_, interface, _)| interface.clone())
            .filter(|interface| private.contains(&interface.as_str()))
            .collect()
    };
    assert_eq!(
        seen(&world.told),
        Vec::<String>::new(),
        "an ordinary client"
    );
    for role in [
        ShellRole::Panel,
        ShellRole::Overview,
        ShellRole::Switcher,
        ShellRole::CloseDialog,
    ] {
        let shell = world.shell(role);
        assert_eq!(seen(&shell.told), Vec::<String>::new(), "{role:?}");
    }
    let method = world.shell(ShellRole::InputMethod);
    assert_eq!(seen(&method.told), private, "the input method");
}

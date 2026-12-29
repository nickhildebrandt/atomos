// SPDX-License-Identifier: GPL-3.0-or-later

//! Text input and the input method on a session (decision 0222): the field
//! that takes text activates the input method; keys go to it while it holds
//! the keyboard, and come back through its virtual keyboard; its text
//! reaches the field; a sensitive field, another window's focus or a field
//! gone deactivates it; a key's release goes where its press went; and a
//! virtual keyboard of another keymap types nothing. One composer at a
//! time (`atomos_keys_v1`): a password field is composed by the
//! compositor and none of its keys reaches the input method; the keys the
//! input method takes reach it uncomposed, and those it types back pass the
//! composer untouched; an input method that answers no key within its
//! bound is passed over until it answers again, its late answer dropped,
//! while a press it holds where its field goes is typed nowhere; and a
//! field of text-input version 2 is served as one of version 1, its popup
//! told where its cursor is, a sensitive one telling the input method
//! nothing.

mod common;

use std::io::Write as _;
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;
use std::thread;
use std::time::{Duration, Instant};

use atomos_compositor::input::Event;
use atomos_compositor::shell::HandedRole;
use atomos_journal::Priority;
use atomos_journal::message::compositor::COMPOSITOR_VIRTUAL_KEYMAP_REFUSED;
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
use wayland_client::protocol::wl_keyboard::{KeyState, KeymapFormat, WlKeyboard};
use wayland_client::protocol::wl_surface::WlSurface;

use common::devices::FakeDevices;
use common::input_method::{
    Answering, CATCH_UP, Deactivated, J, JAPANESE, Running, Told, started_answering,
};
use common::logind::{Keeping, LogindStandIn, Say, said_by_logind, seat_with, system_bus};
use common::world::{Guest, World, id};

/// The longest a test waits for the input method's thread.
const PATIENCE: Duration = Timeout::Answer.duration();

/// A world with a window shown and focused, its keyboard bound, and a text
/// input of its client's; and the tests' input method, running.
struct Typing {
    world: World,
    keyboard: WlKeyboard,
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
        Self::made(
            World::new(60_000),
            true,
            Deactivated::KeepsGrab,
            Answering::Answers,
            version,
        )
    }

    /// `world`, its input method started first where `method_first`, and
    /// doing with its grab what `deactivated` says when no field takes
    /// text; its field speaks text-input version 1, as GTK 4 does.
    fn on(world: World, method_first: bool, deactivated: Deactivated) -> Self {
        Self::answering(world, method_first, deactivated, Answering::Answers)
    }

    /// [`Typing::on`], its input method answering the keys it takes as
    /// `answering` says.
    fn answering(
        world: World,
        method_first: bool,
        deactivated: Deactivated,
        answering: Answering,
    ) -> Self {
        Self::made(world, method_first, deactivated, answering, 1)
    }

    /// `world`, as [`Typing::answering`] says, its field's text input of
    /// text-input `version`.
    fn made(
        mut world: World,
        method_first: bool,
        deactivated: Deactivated,
        answering: Answering,
        version: u32,
    ) -> Self {
        let method = method_first.then(|| method_of(&mut world, deactivated, answering));
        let (seat, keyboard, _pointer) = world.seat();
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
        let method = method.unwrap_or_else(|| method_of(&mut world, deactivated, answering));
        Self {
            world,
            keyboard,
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

    /// When the input method's watchdog is due, where a key awaits its
    /// answer.
    fn session_deadline_of_input_method(&self) -> Option<i64> {
        self.world.session.input_method_deadline()
    }
}

/// The tests' input method, served on `world`'s session in its role, doing
/// with its grab what `deactivated` says when no field takes text.
fn method_of(world: &mut World, deactivated: Deactivated, answering: Answering) -> Running {
    let (near, far) = UnixStream::pair().expect("a socket pair");
    world
        .session
        .insert_shell_client(near, HandedRole::InputMethod, None)
        .expect("the input method served");
    started_answering(far, deactivated, answering)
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
                atomos_syscall::fs::MemfdFlags::empty(),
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

/// Verifies: roadmap M0.622 (a desktop test's red says how far its keys
/// came). Technique: a key typed back by the input method's virtual
/// keyboard, and one of the seat's keyboards taken by the input method's
/// grab, with the keys counted. Oracle: the count of keys handed on holds
/// the seat's key the input method took, and never the virtual keyboard's,
/// which no keyboard of the seat's typed.
#[test]
fn the_keys_handed_on_count_the_input_method_s_and_never_a_virtual_keyboard_s() {
    let mut hand = Hand::new();
    hand.world.session.count_keys();
    hand.field(ContentPurpose::Normal);
    let _grab = hand.grab();
    let handed = |hand: &Hand| hand.world.session.keys_counted().map(|keys| keys.handed);
    hand.typed(30, true);
    hand.world.until(
        |told| told.heard.iter().any(|line| line == "key 30 pressed"),
        "A, typed back",
    );
    hand.typed(30, false);
    hand.world.until(
        |told| told.heard.iter().any(|line| line == "key 30 released"),
        "A, let go",
    );
    assert_eq!(handed(&hand), Some(0));
    // S, tapped on the session's keyboard, is the input method's.
    hand.world.tap(31);
    hand.exchange();
    assert_eq!(handed(&hand), Some(2));
    let heard = hand.world.told.take_heard();
    assert!(
        !heard.iter().any(|line| line.starts_with("key 31")),
        "S reached the field past the input method's grab: {heard:?}"
    );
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
    let said = common::named(hand.world.session.take_said());
    assert!(
        said.contains(&(
            Priority::Warning,
            COMPOSITOR_VIRTUAL_KEYMAP_REFUSED.name,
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

/// The kernel's number of the Menu key, the tests' keyboards' compose key,
/// and of E.
const KEY_COMPOSE: u32 = 127;
const KEY_E: u32 = 18;

/// The lines of resolved keys and compositions among `heard`.
fn resolved(heard: &[String]) -> Vec<&String> {
    heard
        .iter()
        .filter(|line| line.starts_with("resolved ") || line.starts_with("composing "))
        .collect()
}

#[test]
fn a_password_field_is_composed_by_the_compositor_and_no_key_of_it_reaches_the_input_method() {
    let mut typing = Typing::new(true);
    let _resolving = typing.world.resolving(&typing.keyboard);
    typing.activated();
    typing.enable(ContentHint::NONE, ContentPurpose::Password);
    typing.until_told(|told| told.contains(&Told::Deactivated), "a deactivation");
    let deactivated = typing.told.len();
    let _ = typing.heard();
    for key in [KEY_COMPOSE, 30, KEY_E] {
        typing.world.tap(key);
    }
    typing.settle();
    let heard = typing.heard();
    assert_eq!(
        typing.told[deactivated..],
        [],
        "the input method was told of the password field"
    );
    let lines = resolved(&heard);
    assert_eq!(
        lines.last().map(|line| line.as_str()),
        Some("resolved 18 0x65 0x65 0x0 0x0 composer \"\""),
        "{heard:?}"
    );
    assert!(
        lines.contains(&&String::from(
            "resolved 18 0x65 0x65 0x0 0x0 composer \"\u{e6}\""
        )),
        "{heard:?}"
    );
}

#[test]
fn keys_the_input_method_takes_reach_it_uncomposed_and_those_it_types_back_pass_the_composer() {
    let mut typing = Typing::new(true);
    let _resolving = typing.world.resolving(&typing.keyboard);
    typing.activated();
    let _ = typing.heard();
    typing.told.clear();
    for key in [KEY_COMPOSE, 30, KEY_E] {
        typing.world.tap(key);
    }
    typing.until_told(
        |told| told.contains(&Told::Key(KEY_E, false)),
        "the keys taken",
    );
    typing.world.until(
        |told| told.heard.iter().any(|line| line == "key 18 released"),
        "the keys typed back",
    );
    typing.settle();
    let heard = typing.heard();
    // Each key reached the input method as it was.
    for key in [KEY_COMPOSE, 30, KEY_E] {
        assert!(
            typing.told.contains(&Told::Key(key, true)),
            "{:?}",
            typing.told
        );
    }
    // Typed back, the compose key composes nothing: each key is the
    // field's, as the input method gave it back.
    let lines = resolved(&heard);
    assert!(
        !lines.iter().any(|line| line.starts_with("composing ")),
        "{heard:?}"
    );
    assert!(
        lines.contains(&&String::from(
            "resolved 127 0xff20 0xff20 0x0 0x0 client \"\""
        )),
        "{heard:?}"
    );
    assert!(
        lines.contains(&&String::from("resolved 30 0x61 0x61 0x0 0x0 client \"a\"")),
        "{heard:?}"
    );
}

#[test]
fn a_composition_pending_ends_when_the_input_method_takes_the_keyboard() {
    let mut typing = Typing::new(true);
    let _resolving = typing.world.resolving(&typing.keyboard);
    let _ = typing.heard();
    // No field takes text: the compose key is the compositor's to compose.
    typing.world.tap(KEY_COMPOSE);
    let heard = typing.heard();
    assert!(
        heard.contains(&String::from("composing \"\u{b7}\"")),
        "{heard:?}"
    );
    typing.activated();
    let heard = typing.heard();
    assert!(heard.contains(&String::from("composing \"\"")), "{heard:?}");
}

/// The kernel's numbers of the left Shift, Backspace, B, C, the left
/// Control and Space.
const KEY_LEFTSHIFT: u32 = 42;
const KEY_BACKSPACE: u32 = 14;
const KEY_B: u32 = 48;
const KEY_C: u32 = 46;
const KEY_LEFTCTRL: u32 = 29;
const KEY_SPACE: u32 = 57;

/// What the watchdog says at the first key of a run the input method
/// misses, and when it passes the input method over.
const MISSED: &str = "the input method in the role input-method answered a key within no 500 ms: the keys it was handed since its last answer go to the field without it";
const PASSED_OVER: &str = "the input method in the role input-method answered 3 keys in a row within no 500 ms: keys go to the field without it until it answers or a field is activated anew";

/// The warnings among what the session said since the last call.
fn watchdog_warnings(typing: &mut Typing) -> Vec<String> {
    typing
        .world
        .session
        .take_said()
        .into_iter()
        .filter(|(priority, _, _)| *priority == Priority::Warning)
        .map(|(_, _, line)| line)
        .collect()
}

/// The lines among `heard` of the key `code` and of the modifiers.
fn of_key(heard: &[String], code: u32) -> Vec<String> {
    let key = format!("key {code} ");
    heard
        .iter()
        .filter(|line| line.starts_with(&key) || line.starts_with("modifiers "))
        .cloned()
        .collect()
}

/// The input method's watchdog moved on to its bound, where a key awaits
/// its answer.
fn expired(typing: &mut Typing) {
    let deadline = typing
        .session_deadline_of_input_method()
        .expect("a key awaits its answer");
    typing.world.reach(deadline);
    typing.world.pump();
}

#[test]
fn a_key_the_input_method_misses_goes_to_the_field_and_the_next_is_its_own_again() {
    let mut typing = Typing::answering(
        World::new(60_000),
        true,
        Deactivated::KeepsGrab,
        Answering::Stalls,
    );
    let _resolving = typing.world.resolving(&typing.keyboard);
    typing.activated();
    let _ = typing.heard();
    let _ = typing.world.session.take_said();
    typing.world.tap(30);
    typing.until_told(|told| told.contains(&Told::Key(30, false)), "the key taken");
    typing.settle();
    // Unanswered, the key waits for the input method, and the field
    // hears nothing of it.
    assert!(
        !typing
            .heard()
            .iter()
            .any(|line| line.starts_with("key 30 ")),
        "a key the input method holds"
    );
    let deadline = typing
        .world
        .session
        .input_method_deadline()
        .expect("a key awaits its answer");
    assert_eq!(
        deadline - typing.world.now_us(),
        atomos_compositor::desktop::INPUT_METHOD_ANSWER_BOUND_US
    );
    typing.world.reach(deadline);
    typing.world.pump();
    let heard = typing.heard();
    assert!(heard.contains(&String::from("key 30 pressed")), "{heard:?}");
    assert!(
        heard.contains(&String::from("key 30 released")),
        "{heard:?}"
    );
    assert!(
        heard.contains(&String::from("resolved 30 0x61 0x61 0x0 0x0 client \"a\"")),
        "{heard:?}"
    );
    assert_eq!(watchdog_warnings(&mut typing), [MISSED]);
    // That key alone was passed over: the next is the input method's
    // again, and waits for its answer.
    typing.told.clear();
    typing.world.tap(KEY_E);
    typing.until_told(|told| told.contains(&Told::Key(KEY_E, true)), "E taken");
    typing.settle();
    assert!(
        !typing
            .heard()
            .iter()
            .any(|line| line.starts_with("key 18 ")),
        "a key the input method holds"
    );
    assert!(typing.session_deadline_of_input_method().is_some());
}

#[test]
fn the_bound_on_the_input_method_s_answer_counts_from_the_hand_off() {
    let mut typing = Typing::answering(
        World::new(60_000),
        true,
        Deactivated::KeepsGrab,
        Answering::Stalls,
    );
    typing.activated();
    // A key whose time lies 600 ms back: the session was busy before it
    // read it, which is nothing of the input method's.
    let now = typing.world.now_us();
    typing.world.input(Event::Key {
        time_us: now - 600_000,
        code: 30,
        pressed: true,
    });
    typing.until_told(|told| told.contains(&Told::Key(30, true)), "A taken");
    assert_eq!(
        typing.session_deadline_of_input_method(),
        Some(now + atomos_compositor::desktop::INPUT_METHOD_ANSWER_BOUND_US)
    );
    typing.world.session.advance(now).expect("a turn");
    typing.settle();
    assert!(
        !typing
            .heard()
            .iter()
            .any(|line| line.starts_with("key 30 ")),
        "a key the input method holds"
    );
}

#[test]
fn a_key_the_input_method_misses_reaches_the_field_with_the_modifiers_held_at_its_press() {
    let mut typing = Typing::answering(
        World::new(60_000),
        true,
        Deactivated::KeepsGrab,
        Answering::Stalls,
    );
    let _resolving = typing.world.resolving(&typing.keyboard);
    typing.activated();
    let _ = typing.heard();
    // Shift and A, Shift let go before the bound: Shift went to the input
    // method, which typed nothing back.
    typing.world.key(KEY_LEFTSHIFT, true);
    typing.world.tap(30);
    typing.world.key(KEY_LEFTSHIFT, false);
    typing.until_told(
        |told| told.contains(&Told::Key(KEY_LEFTSHIFT, false)),
        "Shift let go",
    );
    typing.settle();
    let _ = typing.heard();
    expired(&mut typing);
    let heard = typing.heard();
    // The field hears Shift held for A, then the modifiers held now.
    assert_eq!(
        of_key(&heard, 30),
        [
            "modifiers 1 0 0 0",
            "key 30 pressed",
            "key 30 released",
            "modifiers 0 0 0 0"
        ],
        "{heard:?}"
    );
    assert!(
        heard
            .iter()
            .any(|line| line.starts_with("resolved 30 0x41 ") && line.ends_with(" \"A\"")),
        "{heard:?}"
    );
}

#[test]
fn an_input_method_that_misses_three_keys_in_a_row_is_passed_over_until_a_field_is_activated_anew()
{
    let mut typing = Typing::answering(
        World::new(60_000),
        true,
        Deactivated::KeepsGrab,
        Answering::Stalls,
    );
    typing.activated();
    let _ = typing.heard();
    let _ = typing.world.session.take_said();
    for key in [30, KEY_B, KEY_C] {
        typing.world.tap(key);
        typing.until_told(|told| told.contains(&Told::Key(key, false)), "a key taken");
        expired(&mut typing);
    }
    // Said at the run's first, and when it is passed over.
    assert_eq!(watchdog_warnings(&mut typing), [MISSED, PASSED_OVER]);
    // Passed over: the next key goes to the field at once, never to it.
    typing.told.clear();
    typing.world.tap(KEY_E);
    typing.settle();
    assert!(typing.heard().contains(&String::from("key 18 pressed")));
    assert_eq!(typing.session_deadline_of_input_method(), None);
    assert!(
        !typing.told.contains(&Told::Key(KEY_E, true)),
        "{:?}",
        typing.told
    );
    // The field activated anew: it has its chance again.
    typing.input.disable();
    typing.input.commit();
    typing.until_told(|told| told.contains(&Told::Deactivated), "a deactivation");
    typing.told.clear();
    typing.activated();
    let said = typing.world.session.take_said();
    assert!(
        said.iter()
            .any(|(priority, _, line)| *priority == Priority::Info
                && line == "the input method in the role input-method takes keys again"),
        "{said:?}"
    );
    typing.world.tap(KEY_E);
    typing.until_told(|told| told.contains(&Told::Key(KEY_E, true)), "E taken");
}

#[test]
fn a_key_typed_back_goes_up_for_the_field_at_once_while_the_input_method_is_passed_over() {
    let mut typing = Typing::answering(
        World::new(60_000),
        true,
        Deactivated::KeepsGrab,
        Answering::First,
    );
    typing.activated();
    let _ = typing.heard();
    // Backspace typed back: the field holds it, and repeats it.
    typing.world.key(KEY_BACKSPACE, true);
    typing.world.until(
        |told| told.heard.iter().any(|line| line == "key 14 pressed"),
        "Backspace typed back",
    );
    assert_eq!(typing.session_deadline_of_input_method(), None);
    // The input method hangs: three keys missed pass it over.
    let _ = typing.world.session.take_said();
    for key in [30, KEY_B, KEY_C] {
        typing.world.tap(key);
    }
    typing.until_told(|told| told.contains(&Told::Key(KEY_C, false)), "C taken");
    expired(&mut typing);
    assert_eq!(watchdog_warnings(&mut typing), [PASSED_OVER]);
    let _ = typing.heard();
    // Backspace let go: the field hears it go up at once, and nothing
    // waits for the input method.
    typing.world.key(KEY_BACKSPACE, false);
    typing.settle();
    assert_eq!(of_key(&typing.heard(), KEY_BACKSPACE), ["key 14 released"]);
    assert_eq!(typing.session_deadline_of_input_method(), None);
    assert_eq!(watchdog_warnings(&mut typing), Vec::<String>::new());
}

/// Ctrl+Space, fcitx5's trigger key, typed.
fn trigger_key(typing: &mut Typing) {
    typing.world.key(KEY_LEFTCTRL, true);
    typing.world.tap(KEY_SPACE);
    typing.world.key(KEY_LEFTCTRL, false);
    typing.until_told(
        |told| told.contains(&Told::Key(KEY_LEFTCTRL, false)),
        "the trigger key taken",
    );
}

#[test]
fn an_input_method_s_trigger_key_is_its_own_and_no_bound_runs_for_it() {
    let mut typing = Typing::new(true);
    typing.activated();
    let _ = typing.heard();
    let _ = typing.world.session.take_said();
    // The input method takes Ctrl+Space without a word, as fcitx5 does:
    // Control typed back, Space then taken, and no bound runs for it.
    typing.world.key(KEY_LEFTCTRL, true);
    typing.world.until(
        |told| told.heard.iter().any(|line| line == "key 29 pressed"),
        "Control typed back",
    );
    typing.world.tap(KEY_SPACE);
    typing.until_told(
        |told| told.contains(&Told::Key(KEY_SPACE, false)),
        "Space taken",
    );
    typing.settle();
    assert_eq!(typing.session_deadline_of_input_method(), None);
    typing.world.key(KEY_LEFTCTRL, false);
    // A, answered: the trigger key was the input method's, and never
    // reaches the field.
    typing.world.tap(30);
    typing.world.until(
        |told| told.heard.iter().any(|line| line == "key 30 released"),
        "A typed back",
    );
    typing.settle();
    let heard = typing.heard();
    assert!(
        !heard.iter().any(|line| line.starts_with("key 57 ")),
        "{heard:?}"
    );
    assert_eq!(typing.session_deadline_of_input_method(), None);
    assert_eq!(watchdog_warnings(&mut typing), Vec::<String>::new());
}

#[test]
fn a_hotkey_before_a_key_the_input_method_misses_reaches_the_field_with_it_in_order() {
    let mut typing = Typing::answering(
        World::new(60_000),
        true,
        Deactivated::KeepsGrab,
        Answering::Stalls,
    );
    typing.activated();
    let _ = typing.heard();
    let _ = typing.world.session.take_said();
    trigger_key(&mut typing);
    assert_eq!(typing.session_deadline_of_input_method(), None);
    // A after it, unanswered too: the input method hangs, and both reach
    // the field, Ctrl+Space with Control held.
    typing.world.tap(30);
    typing.until_told(|told| told.contains(&Told::Key(30, false)), "A taken");
    let _ = typing.heard();
    expired(&mut typing);
    let heard = typing.heard();
    let keys: Vec<&String> = heard
        .iter()
        .filter(|line| line.starts_with("key ") || line.starts_with("modifiers "))
        .collect();
    assert_eq!(
        keys,
        [
            "modifiers 4 0 0 0",
            "key 57 pressed",
            "key 57 released",
            "modifiers 0 0 0 0",
            "key 30 pressed",
            "key 30 released"
        ],
        "{heard:?}"
    );
    // A alone was missed.
    assert_eq!(watchdog_warnings(&mut typing), [MISSED]);
}

#[test]
fn an_input_method_s_late_answer_types_nothing_twice_and_one_in_time_ends_its_run_of_misses() {
    let mut typing = Typing::answering(
        World::new(60_000),
        true,
        Deactivated::KeepsGrab,
        Answering::Late,
    );
    let _resolving = typing.world.resolving(&typing.keyboard);
    typing.activated();
    let _ = typing.heard();
    let _ = typing.world.session.take_said();
    // A held: the input method answers it only once it hears it go up.
    typing.world.key(30, true);
    typing.until_told(|told| told.contains(&Told::Key(30, true)), "A taken");
    expired(&mut typing);
    // Missed: the field hears A go down, the input method hears it go up --
    // and catches up, typing A back with the time it was handed, which
    // answers what the field had already: dropped, its release too.
    typing.until_told(|told| told.contains(&Told::Key(30, false)), "A's release");
    typing.world.key(30, false);
    // E, tapped: the input method answers it in time, and its answer
    // applies -- after the late one, which it sends first.
    typing.told.clear();
    typing.world.tap(KEY_E);
    typing.until_told(|told| told.contains(&Told::Key(KEY_E, false)), "E taken");
    typing.world.until(
        |told| told.heard.iter().any(|line| line == "key 18 released"),
        "E typed back",
    );
    let heard = typing.heard();
    let keys = |heard: &[String], code: u32| -> Vec<String> {
        of_key(heard, code)
            .into_iter()
            .filter(|line| line.starts_with("key "))
            .collect()
    };
    assert_eq!(
        keys(&heard, 30),
        ["key 30 pressed", "key 30 released"],
        "{heard:?}"
    );
    assert_eq!(
        keys(&heard, KEY_E),
        ["key 18 pressed", "key 18 released"],
        "{heard:?}"
    );
    assert_eq!(typing.session_deadline_of_input_method(), None);
    // J held past the bound reaches the field as its key; the text the
    // input method commits for it once it hears J go up was made before
    // the `done` that followed, and is dropped by its serial.
    typing.told.clear();
    typing.world.key(J, true);
    typing.until_told(|told| told.contains(&Told::Key(J, true)), "J taken");
    expired(&mut typing);
    typing.until_told(|told| told.contains(&Told::Key(J, false)), "J's release");
    typing.world.key(J, false);
    // E again, whose answer comes after the late commit.
    typing.world.tap(KEY_E);
    typing.world.until(
        |told| told.heard.iter().any(|line| line == "key 18 released"),
        "E typed back",
    );
    let heard = typing.heard();
    assert_eq!(
        keys(&heard, J),
        [format!("key {J} pressed"), format!("key {J} released")],
        "{heard:?}"
    );
    assert!(
        !heard.iter().any(|line| line.contains(JAPANESE)),
        "{heard:?}"
    );
    // E answered in time between the two: two runs of one miss, each said
    // once, and it was never passed over.
    assert_eq!(watchdog_warnings(&mut typing), [MISSED, MISSED]);
}

/// The lines among `heard` of the key `code`: its presses and releases.
fn presses_of(heard: &[String], code: u32) -> Vec<String> {
    let key = format!("key {code} ");
    heard
        .iter()
        .filter(|line| line.starts_with(&key))
        .cloned()
        .collect()
}

#[test]
fn a_late_key_is_known_by_its_time_after_an_answer_in_time_before_it() {
    let mut typing = Typing::answering(
        World::new(60_000),
        true,
        Deactivated::KeepsGrab,
        Answering::CatchesUp,
    );
    typing.activated();
    let _ = typing.heard();
    // Shift and A, unanswered: A reaches the field at the bound.
    typing.world.key(KEY_LEFTSHIFT, true);
    typing.world.tap(30);
    typing.world.key(KEY_LEFTSHIFT, false);
    typing.until_told(
        |told| told.contains(&Told::Key(KEY_LEFTSHIFT, false)),
        "Shift let go",
    );
    expired(&mut typing);
    // It catches up: Shift typed back -- an answer to no key the field had
    // -- then A with the time it was handed, which the field had: dropped,
    // its release too.
    typing.world.tap(CATCH_UP);
    typing.world.until(
        |told| told.heard.iter().any(|line| line == "key 88 released"),
        "F12 typed back",
    );
    let heard = typing.heard();
    assert_eq!(
        presses_of(&heard, 30),
        ["key 30 pressed", "key 30 released"],
        "{heard:?}"
    );
    assert_eq!(
        presses_of(&heard, KEY_LEFTSHIFT),
        ["key 42 pressed", "key 42 released"],
        "{heard:?}"
    );
}

#[test]
fn a_kept_release_reaches_the_field_before_the_key_pressed_again_at_the_bound() {
    let mut typing = Typing::answering(
        World::new(60_000),
        true,
        Deactivated::KeepsGrab,
        Answering::First,
    );
    typing.activated();
    let _ = typing.heard();
    // A typed back, then let go and pressed again, the input method hanging
    // on both.
    typing.world.key(30, true);
    typing.world.until(
        |told| told.heard.iter().any(|line| line == "key 30 pressed"),
        "A typed back",
    );
    typing.world.key(30, false);
    typing.world.key(30, true);
    typing.until_told(
        |told| {
            told.iter()
                .filter(|told| **told == Told::Key(30, true))
                .count()
                == 2
        },
        "A pressed again",
    );
    expired(&mut typing);
    typing.world.key(30, false);
    typing.settle();
    assert_eq!(
        presses_of(&typing.heard(), 30),
        [
            "key 30 pressed",
            "key 30 released",
            "key 30 pressed",
            "key 30 released"
        ]
    );
}

#[test]
fn a_kept_release_reaches_the_field_where_its_field_is_activated_anew() {
    let mut typing = Typing::answering(
        World::new(60_000),
        true,
        Deactivated::KeepsGrab,
        Answering::Presses,
    );
    typing.activated();
    let _ = typing.heard();
    // A typed back, let go, and the input method hangs on its release.
    typing.world.key(30, true);
    typing.world.until(
        |told| told.heard.iter().any(|line| line == "key 30 pressed"),
        "A typed back",
    );
    typing.world.key(30, false);
    typing.until_told(|told| told.contains(&Told::Key(30, false)), "A let go");
    typing.settle();
    assert!(typing.session_deadline_of_input_method().is_some());
    // The field disabled within the bound: the key goes up for it at once.
    typing.input.disable();
    typing.input.commit();
    typing.until_told(|told| told.contains(&Told::Deactivated), "a deactivation");
    typing.settle();
    assert_eq!(
        presses_of(&typing.heard(), 30),
        ["key 30 pressed", "key 30 released"]
    );
    assert_eq!(typing.session_deadline_of_input_method(), None);
}

#[test]
fn a_composition_a_missed_key_began_ends_where_the_next_key_goes_to_the_input_method() {
    let mut typing = Typing::answering(
        World::new(60_000),
        true,
        Deactivated::KeepsGrab,
        Answering::Stalls,
    );
    let _resolving = typing.world.resolving(&typing.keyboard);
    typing.activated();
    let _ = typing.heard();
    typing.world.tap(KEY_COMPOSE);
    typing.until_told(
        |told| told.contains(&Told::Key(KEY_COMPOSE, false)),
        "the compose key taken",
    );
    expired(&mut typing);
    let heard = typing.heard();
    let composing: Vec<&String> = heard
        .iter()
        .filter(|line| line.starts_with("composing "))
        .collect();
    assert_eq!(
        composing,
        ["composing \"\u{b7}\"", "composing \"\""],
        "{heard:?}"
    );
}

#[test]
fn an_input_method_passed_over_takes_keys_again_where_it_answers_late() {
    let mut typing = Typing::answering(
        World::new(60_000),
        true,
        Deactivated::KeepsGrab,
        Answering::Late,
    );
    typing.activated();
    let _ = typing.heard();
    let _ = typing.world.session.take_said();
    // A, B and C held past the bound: passed over, and told each went up,
    // it answers each late.
    for key in [30, KEY_B, KEY_C] {
        typing.world.key(key, true);
    }
    typing.until_told(|told| told.contains(&Told::Key(KEY_C, true)), "C taken");
    expired(&mut typing);
    assert_eq!(watchdog_warnings(&mut typing), [PASSED_OVER]);
    typing.until_told(|told| told.contains(&Told::Key(KEY_C, false)), "C let go");
    let start = Instant::now();
    let mut said = Vec::new();
    while !said
        .iter()
        .any(|(priority, _, _)| *priority == Priority::Info)
        && start.elapsed() < PATIENCE
    {
        typing.settle();
        said.extend(typing.world.session.take_said());
    }
    assert!(
        said.iter()
            .any(|(priority, _, line)| *priority == Priority::Info
                && line == "the input method in the role input-method takes keys again"),
        "{said:?}"
    );
    // Its late answers typed nothing twice, and the next key is its own.
    let heard = typing.heard();
    assert_eq!(presses_of(&heard, 30), ["key 30 pressed"], "{heard:?}");
    typing.told.clear();
    typing.world.tap(KEY_E);
    typing.until_told(|told| told.contains(&Told::Key(KEY_E, true)), "E taken");
}

#[test]
fn an_input_method_passed_over_takes_keys_again_where_it_takes_the_keyboard_anew() {
    let mut typing = Typing::answering(
        World::new(60_000),
        true,
        Deactivated::KeepsGrab,
        Answering::Regrabs,
    );
    typing.activated();
    let _ = typing.heard();
    let _ = typing.world.session.take_said();
    for key in [30, KEY_B, KEY_C] {
        typing.world.tap(key);
    }
    typing.until_told(|told| told.contains(&Told::Key(KEY_C, false)), "C taken");
    expired(&mut typing);
    // Passed over, and at the `done` that followed it takes the keyboard
    // anew: it has its chance again.
    let start = Instant::now();
    let mut said = Vec::new();
    while !said
        .iter()
        .any(|(priority, _, _)| *priority == Priority::Info)
        && start.elapsed() < PATIENCE
    {
        typing.settle();
        said.extend(typing.world.session.take_said());
    }
    assert!(
        said.iter()
            .any(|(priority, _, line)| *priority == Priority::Warning && line == PASSED_OVER),
        "{said:?}"
    );
    assert!(
        said.iter()
            .any(|(priority, _, line)| *priority == Priority::Info
                && line == "the input method in the role input-method takes keys again"),
        "{said:?}"
    );
    typing.told.clear();
    typing.world.tap(KEY_E);
    typing.until_told(|told| told.contains(&Told::Key(KEY_E, true)), "E taken");
}

#[test]
fn a_hotkey_unanswered_past_the_bound_was_the_input_method_s_and_never_reaches_the_field() {
    let mut typing = Typing::answering(
        World::new(60_000),
        true,
        Deactivated::KeepsGrab,
        Answering::Stalls,
    );
    typing.activated();
    let _ = typing.heard();
    trigger_key(&mut typing);
    // Long after it, A, which the input method misses: Ctrl+Space was
    // taken, and A alone reaches the field.
    let later = typing.world.now_us() + atomos_compositor::desktop::INPUT_METHOD_ANSWER_BOUND_US;
    typing.world.reach(later);
    typing.world.tap(30);
    typing.until_told(|told| told.contains(&Told::Key(30, false)), "A taken");
    expired(&mut typing);
    let heard = typing.heard();
    assert_eq!(presses_of(&heard, KEY_SPACE), Vec::<String>::new());
    assert_eq!(
        presses_of(&heard, 30),
        ["key 30 pressed", "key 30 released"],
        "{heard:?}"
    );
}

#[test]
fn a_key_passed_over_goes_up_for_the_field_when_the_person_lets_it_go_never_when_the_input_method_says()
 {
    let mut typing = Typing::answering(
        World::new(60_000),
        true,
        Deactivated::KeepsGrab,
        Answering::LateOwnTime,
    );
    typing.activated();
    let _ = typing.heard();
    // A held past the bound: the field holds it, and the input method,
    // told it went up, types it back with a time of its own -- no late
    // answer the watchdog can know -- and its release.
    typing.world.key(30, true);
    typing.until_told(|told| told.contains(&Told::Key(30, true)), "A taken");
    expired(&mut typing);
    typing.until_told(|told| told.contains(&Told::Key(30, false)), "A let go");
    // Its answers in: an answer to the next key comes after them.
    typing.world.tap(KEY_E);
    typing.world.until(
        |told| told.heard.iter().any(|line| line == "key 18 released"),
        "E typed back",
    );
    // A is still held: the input method's release of it is not the field's.
    assert!(
        !typing.heard().iter().any(|line| line == "key 30 released"),
        "A went up while the person holds it"
    );
    typing.world.key(30, false);
    typing.settle();
    assert_eq!(presses_of(&typing.heard(), 30), ["key 30 released"]);
}

#[test]
fn a_press_the_input_method_holds_where_its_field_goes_is_typed_nowhere() {
    let mut typing = Typing::answering(
        World::new(60_000),
        true,
        Deactivated::KeepsGrab,
        Answering::Stalls,
    );
    typing.activated();
    let _ = typing.heard();
    let _ = typing.world.session.take_said();
    typing.world.tap(30);
    typing.until_told(|told| told.contains(&Told::Key(30, false)), "A taken");
    assert!(typing.session_deadline_of_input_method().is_some());
    // The field disabled before the bound: the press was the input
    // method's, and goes with the field.
    typing.input.disable();
    typing.input.commit();
    typing.until_told(|told| told.contains(&Told::Deactivated), "a deactivation");
    assert_eq!(typing.session_deadline_of_input_method(), None);
    typing.settle();
    let heard = typing.heard();
    assert!(
        !heard.iter().any(|line| line.starts_with("key 30 ")),
        "{heard:?}"
    );
    assert!(
        !typing
            .world
            .session
            .take_said()
            .iter()
            .any(|(priority, _, _)| *priority == Priority::Warning)
    );
}

#[test]
fn a_key_the_input_method_typed_back_and_hangs_on_goes_up_for_the_field_at_its_bound() {
    let mut typing = Typing::answering(
        World::new(60_000),
        true,
        Deactivated::KeepsGrab,
        Answering::Presses,
    );
    typing.activated();
    let _ = typing.heard();
    let _ = typing.world.session.take_said();
    // A typed back: the field holds it, and would repeat it.
    typing.world.key(30, true);
    typing.world.until(
        |told| told.heard.iter().any(|line| line == "key 30 pressed"),
        "A typed back",
    );
    assert_eq!(typing.session_deadline_of_input_method(), None);
    // Let go, and the input method hangs on its release: the field hears
    // A go up at the bound, never later.
    typing.world.key(30, false);
    typing.until_told(|told| told.contains(&Told::Key(30, false)), "A's release");
    typing.settle();
    assert!(
        !typing.heard().contains(&String::from("key 30 released")),
        "a release the input method holds"
    );
    let deadline = typing
        .session_deadline_of_input_method()
        .expect("A's release awaits its answer");
    typing.world.reach(deadline);
    typing.world.pump();
    let heard = typing.heard();
    assert!(
        heard.contains(&String::from("key 30 released")),
        "{heard:?}"
    );
    assert!(
        typing
            .world
            .session
            .take_said()
            .iter()
            .any(|(priority, _, _)| *priority == Priority::Warning)
    );
}

#[test]
fn a_key_typed_twice_before_the_bound_reaches_the_field_twice_in_its_order() {
    let mut typing = Typing::answering(
        World::new(60_000),
        true,
        Deactivated::KeepsGrab,
        Answering::Stalls,
    );
    typing.activated();
    let _ = typing.heard();
    // A, A again and held: both presses wait for the input method.
    typing.world.tap(30);
    typing.world.key(30, true);
    typing.until_told(
        |told| {
            told.iter()
                .filter(|told| **told == Told::Key(30, true))
                .count()
                == 2
        },
        "both presses taken",
    );
    let deadline = typing
        .session_deadline_of_input_method()
        .expect("the presses await their answer");
    typing.world.reach(deadline);
    typing.world.pump();
    // The first went up between; the second is down still.
    let keys = |heard: Vec<String>| -> Vec<String> {
        heard
            .into_iter()
            .filter(|line| line.starts_with("key 30 "))
            .collect()
    };
    assert_eq!(
        keys(typing.heard()),
        ["key 30 pressed", "key 30 released", "key 30 pressed"]
    );
    typing.world.key(30, false);
    typing.settle();
    assert_eq!(keys(typing.heard()), ["key 30 released"]);
}

/// Linux's code of the Q key.
const KEY_Q: u32 = 16;

/// Whether `shown` holds `text` as a value: quoted, as `Debug` and a line
/// that names a value write it.
fn holds_text(shown: &str, text: &str) -> bool {
    shown.contains(&format!("{text:?}")) || shown.contains(&format!("'{text}'"))
}

/// Verifies: the coordinator's ruling of 2026-12-30 on the reading of
/// text input beside the overview's held keys (its finding 2). Technique:
/// example. Oracle: specification (no text of a key stands in the
/// desktop's `Debug` or in a line the session says).
///
/// A key handed to the input method, which holds it unanswered -- the
/// watchdog keeps it with what it means --, and a composition typed into a
/// password field, which the compositor composes: the text of neither
/// stands in the whole desktop's `Debug`, nor in any line the session
/// said, at any priority.
#[test]
fn no_key_s_text_stands_in_the_desktop_s_debug_or_in_what_the_session_says() {
    let mut typing = Typing::answering(
        World::new(60_000),
        true,
        Deactivated::KeepsGrab,
        Answering::Stalls,
    );
    let _resolving = typing.world.resolving(&typing.keyboard);
    typing.activated();
    let _ = typing.world.session.take_said();
    typing.world.key(KEY_Q, true);
    typing.until_told(|told| told.contains(&Told::Key(KEY_Q, true)), "Q taken");
    assert!(
        typing.session_deadline_of_input_method().is_some(),
        "Q awaits the input method's answer"
    );
    let shown = format!("{:?}", typing.world.session.desktop());
    assert!(
        !holds_text(&shown, "q"),
        "the awaited key's text in the desktop's Debug"
    );
    expired(&mut typing);
    typing.world.key(KEY_Q, false);
    typing.settle();
    // A password field: the input method is told nothing of it, and the
    // compositor composes Compose, A, E into one letter.
    typing.enable(ContentHint::NONE, ContentPurpose::Password);
    typing.until_told(|told| told.contains(&Told::Deactivated), "a deactivation");
    for key in [KEY_COMPOSE, 30] {
        typing.world.tap(key);
    }
    typing.settle();
    let pending = format!("{:?}", typing.world.session.desktop());
    assert!(
        !holds_text(&pending, "a"),
        "a composition's pending text in the desktop's Debug"
    );
    typing.world.tap(KEY_E);
    typing.settle();
    let heard = typing.heard();
    assert!(
        heard
            .iter()
            .any(|line| line.ends_with("composer \"\u{e6}\"")),
        "the field was told the letter composed: {heard:?}"
    );
    let shown = format!("{:?}", typing.world.session.desktop());
    for text in ["q", "a", "e", "\u{e6}"] {
        assert!(!holds_text(&shown, text), "{text:?} in the desktop's Debug");
    }
    for (priority, _, line) in typing.world.session.take_said() {
        for text in ["q", "a", "e", "\u{e6}"] {
            assert!(
                !holds_text(&line, text),
                "{text:?} said at {priority:?}: {line}"
            );
        }
    }
}

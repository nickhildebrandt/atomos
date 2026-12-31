// SPDX-License-Identifier: Apache-2.0

//! Text input, the input method and the virtual keyboard, over a real
//! socket (decision 0222): who sees the input method's globals, the text
//! inputs' focus and state at either version served and what version 2
//! adds, what an input method is told and what it sends, its keyboard grab
//! and popups and where they are told the field's cursor is, and the
//! virtual keyboard's keymap; and fcitx5, the desktop's input method, over
//! all of them, as an oracle.

mod common;

use std::io::Write as _;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use atomos_testkit::timeout::Timeout;
use atomos_wayland::compositor::{Role, role};
use atomos_wayland::seat::Modifiers;
use atomos_wayland::text_input::{Preedit, Sent, TextInputData, TextState};
use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::input_method::client::zwp_input_method_keyboard_grab_v2;
use atomos_wayland_protocols::input_method::client::zwp_input_method_v2;
use atomos_wayland_protocols::input_method::client::zwp_input_popup_surface_v2;
use atomos_wayland_protocols::text_input::client::zwp_text_input_v3::{
    self, ChangeCause, ContentHint, ContentPurpose,
};
use atomos_wayland_server::Resource;
use wayland_client::protocol::wl_keyboard::{KeyState, KeymapFormat};
use wayland_client::{Proxy, WEnum};

use common::client::Event;
use common::typist::{Field, Typist};
use common::{World, memory};

/// The interfaces of the input method's two globals.
const PRIVILEGED: [&str; 2] = [
    "zwp_input_method_manager_v2",
    "zwp_virtual_keyboard_manager_v1",
];

/// The text input's events among `events`.
fn text_events(events: Vec<Event>) -> Vec<zwp_text_input_v3::Event> {
    events
        .into_iter()
        .filter_map(|event| match event {
            Event::TextInput(_, event) => Some(event),
            _ => None,
        })
        .collect()
}

/// The input method's events among `events`.
fn method_events(events: Vec<Event>) -> Vec<zwp_input_method_v2::Event> {
    events
        .into_iter()
        .filter_map(|event| match event {
            Event::InputMethod(_, event) => Some(event),
            _ => None,
        })
        .collect()
}

/// A memfd holding `bytes`, as a client hands a keymap.
fn keymap_file(bytes: &[u8]) -> std::fs::File {
    let mut file = memory(0);
    file.write_all(bytes).expect("the keymap written");
    file
}

/// The tests' seat's keymap as a client holds it: its text and the NUL.
fn seat_keymap() -> Vec<u8> {
    let mut bytes = common::server::KEYMAP.as_bytes().to_vec();
    bytes.push(0);
    bytes
}

#[test]
fn the_input_method_s_globals_are_seen_by_the_input_method_alone() {
    let mut world = World::<Typist>::served();
    let seen = world.interfaces_seen();
    assert!(seen.iter().any(|name| name == "zwp_text_input_manager_v3"));
    for privileged in PRIVILEGED {
        assert!(!seen.iter().any(|name| name == privileged), "{seen:?}");
    }
    let method = world.as_input_method();
    let seen = world.interfaces_seen();
    for privileged in PRIVILEGED {
        assert!(seen.iter().any(|name| name == privileged), "{seen:?}");
    }
    // A field's client, served as anything else, still sees none.
    let mut field = world.field(false);
    let seen = field.interfaces_seen();
    assert!(seen.iter().any(|name| name == "zwp_text_input_manager_v3"));
    assert!(!seen.iter().any(|name| PRIVILEGED.contains(&name.as_str())));
    world.assert_neighbour_served(&mut field.neighbour);
    // Three globals of their own; and the managers, gone, hold nothing.
    let [text_input, input_method, virtual_keyboard] = [
        world.server.text_input.global(),
        world.server.input_method.global(),
        world.server.virtual_keyboard.global(),
    ];
    assert!(
        text_input != input_method
            && input_method != virtual_keyboard
            && virtual_keyboard != text_input
    );
    field.manager.destroy();
    world.assert_neighbour_served(&mut field.neighbour);
    method.manager.destroy();
    world.assert_served();
}

#[test]
fn a_client_that_names_the_input_method_s_global_unseen_is_refused() {
    let mut world = World::<Typist>::served();
    let name = world
        .heard
        .globals
        .iter()
        .map(|global| global.name)
        .max()
        .expect("globals");
    // The input method's manager is made after every global the client
    // sees but the virtual keyboard's: its name is the next but one.
    let registry = world.registry.clone();
    let _guessed = registry.bind::<
        atomos_wayland_protocols::input_method::client::zwp_input_method_manager_v2::ZwpInputMethodManagerV2,
        (),
        common::client::Heard,
    >(name + 1, 1, &world.queue(), ());
    let error = world.refused();
    assert_eq!(
        (error.object_interface.as_str(), error.code),
        ("wl_registry", 0),
        "{}",
        error.message
    );
    // A global the client may not see is no global.
    assert!(
        error
            .message
            .ends_with(&format!(".bind: there is no global {}", name + 1)),
        "{}",
        error.message
    );
}

#[test]
fn a_text_input_enters_and_leaves_with_the_keyboard_s_focus() {
    let mut world = World::<Typist>::served();
    let mut field = world.field(false);
    assert!(text_events(field.heard(&mut world)).is_empty());
    let surface = field.surface_on_server.clone();
    world.focus(Some(&surface));
    let entered = text_events(field.heard(&mut world));
    assert!(
        matches!(&entered[..], [zwp_text_input_v3::Event::Enter { surface }] if *surface == field.surface),
        "{entered:?}"
    );
    // The same focus again says nothing.
    world.focus(Some(&surface));
    assert!(text_events(field.heard(&mut world)).is_empty());
    world.focus(None);
    let left = text_events(field.heard(&mut world));
    assert!(
        matches!(&left[..], [zwp_text_input_v3::Event::Leave { surface }] if *surface == field.surface),
        "{left:?}"
    );
}

#[test]
fn a_text_input_made_while_its_client_has_the_focus_is_told_it_entered() {
    let mut world = World::<Typist>::served();
    let mut field = world.field(true);
    // The field's own text input was made after the focus came.
    let second = field
        .manager
        .get_text_input(&field.seat, &field.queue(), ());
    let heard = field.heard(&mut world);
    assert!(
        heard.iter().any(|event| matches!(
            event,
            Event::TextInput(id, zwp_text_input_v3::Event::Enter { .. }) if *id == second.id()
        )),
        "{heard:?}"
    );
    // A client without the focus is told nothing.
    let mut other = world.field(false);
    assert!(text_events(other.heard(&mut world)).is_empty());
}

/// Verifies: REQ-COMPOSITOR-26. Technique: state-transition. Oracle:
/// specification.
///
/// The field on a surface (`TextInputState::field_on`), which grants a
/// protected surface's mark: the state its client committed last, where
/// the surface has the focus and the text input is enabled on it; none on
/// a surface without the focus, nor once the field is disabled. States:
/// enabled as a password's field, on the focused surface and on another;
/// disabled.
#[test]
fn the_field_on_a_surface_is_its_enabled_text_input_s_where_it_has_the_focus() {
    let mut world = World::<Typist>::served();
    let mut field = world.field(true);
    let mut other = world.field(false);
    let input = field.input.clone();
    input.enable();
    input.set_content_type(ContentHint::NONE, ContentPurpose::Password);
    input.commit();
    let _ = field.heard(&mut world);
    let state = world
        .server
        .text_input
        .field_on(&field.surface_on_server)
        .expect("the field on the focused surface");
    assert!(state.enabled && state.is_secret());
    assert_eq!(
        world.server.text_input.field_on(&other.surface_on_server),
        None
    );
    input.disable();
    input.commit();
    let _ = field.heard(&mut world);
    assert_eq!(
        world.server.text_input.field_on(&field.surface_on_server),
        None
    );
    let _ = other.heard(&mut world);
}

#[test]
fn a_committed_state_is_what_the_compositor_reads_and_enable_begins_it_anew() {
    let mut world = World::<Typist>::served();
    let mut field = world.field(true);
    let input = field.input.clone();
    input.enable();
    input.set_surrounding_text(common::wire("Gr\u{fc}\u{df}e"), 4, 2);
    input.set_text_change_cause(ChangeCause::Other);
    input.set_content_type(
        ContentHint::SPELLCHECK | ContentHint::MULTILINE,
        ContentPurpose::Email,
    );
    input.set_cursor_rectangle(10, 20, 2, 16);
    // Nothing applies before the commit.
    let _ = field.heard(&mut world);
    let held = world.server.text_input.active();
    assert!(held.is_none());
    input.commit();
    let _ = field.heard(&mut world);
    let committed = world.server.committed.last().expect("a commit").clone();
    let state = committed
        .data::<TextInputData>()
        .expect("its data")
        .current();
    assert!(state.enabled);
    let surrounding = state.surrounding.clone().expect("surrounding text");
    assert_eq!(
        (
            surrounding.text(),
            surrounding.cursor(),
            surrounding.anchor()
        ),
        ("Gr\u{fc}\u{df}e", 4, 2)
    );
    assert_eq!(
        state.change_cause,
        atomos_wayland_protocols::text_input::server::zwp_text_input_v3::ChangeCause::Other
    );
    assert_eq!(
        state.hint.bits(),
        (ContentHint::SPELLCHECK | ContentHint::MULTILINE).bits()
    );
    assert_eq!(u32::from(state.purpose), ContentPurpose::Email as u32);
    let rectangle = state.cursor_rectangle.expect("a cursor");
    assert_eq!(
        (
            rectangle.location.x,
            rectangle.location.y,
            rectangle.size.width,
            rectangle.size.height
        ),
        (10, 20, 2, 16)
    );
    assert!(!state.is_sensitive());
    assert_eq!(world.server.text_input.active(), Some(committed.clone()));
    // Enabled again, the field's state begins anew; a cause the version
    // does not know is another's doing; a text the protocol refuses is not
    // kept.
    input.enable();
    field
        .connection()
        .backend()
        .send_request(
            wayland_client::backend::protocol::Message {
                sender_id: input.id(),
                opcode: 4,
                args: [wayland_client::backend::protocol::Argument::Uint(7)]
                    .into_iter()
                    .collect(),
            },
            None,
            None,
        )
        .expect("a cause no version names");
    input.set_surrounding_text(common::wire("a\u{e4}"), 2, 0);
    input.commit();
    let _ = field.heard(&mut world);
    let state = committed.data::<TextInputData>().expect("data").current();
    assert_eq!(
        state,
        TextState {
            enabled: true,
            change_cause:
                atomos_wayland_protocols::text_input::server::zwp_text_input_v3::ChangeCause::Other,
            ..TextState::default()
        }
    );
    input.disable();
    input.commit();
    let _ = field.heard(&mut world);
    assert_eq!(world.server.text_input.active(), None);
    // The cause held for its one commit: this one is the input method's.
    assert_eq!(
        committed
            .data::<TextInputData>()
            .expect("data")
            .current()
            .change_cause,
        atomos_wayland_protocols::text_input::server::zwp_text_input_v3::ChangeCause::InputMethod
    );
    input.destroy();
    let _ = field.heard(&mut world);
    assert_eq!(world.server.inputs_destroyed, 1);
}

#[test]
fn text_sent_to_a_field_arrives_in_the_protocol_s_order_with_its_commit_count() {
    let mut world = World::<Typist>::served();
    let mut field = world.field(true);
    field.input.enable();
    field.input.commit();
    field.input.commit();
    let _ = field.heard(&mut world);
    let input = world.server.text_input.active().expect("an active field");
    world.server.text_input.send(
        Some(&input),
        &Sent {
            preedit: Some(Preedit::checked(common::wire("ni"), 2, 2)),
            commit: Some(common::wire("\u{4f60}")),
            delete: Some((1, 0)),
        },
    );
    world.server.text_input.send(Some(&input), &Sent::default());
    let heard = text_events(field.heard(&mut world));
    assert!(
        matches!(
            &heard[..],
            [
                zwp_text_input_v3::Event::PreeditString { text: Some(preedit), cursor_begin: 2, cursor_end: 2 },
                zwp_text_input_v3::Event::DeleteSurroundingText { before_length: 1, after_length: 0 },
                zwp_text_input_v3::Event::CommitString { text: Some(commit) },
                zwp_text_input_v3::Event::Done { serial: 2 },
                zwp_text_input_v3::Event::Done { serial: 2 },
            ] if preedit == "ni" && commit == "\u{4f60}"
        ),
        "{heard:?}"
    );
    // A text input destroyed, or none, is sent nothing.
    field.input.destroy();
    let _ = field.heard(&mut world);
    world.server.text_input.send(Some(&input), &Sent::default());
    world.server.text_input.send(None, &Sent::default());
    let heard = text_events(field.heard(&mut world));
    assert!(heard.is_empty(), "{heard:?}");
}

#[test]
fn a_second_text_input_enabled_while_one_is_stays_disabled_until_the_first_is_not() {
    let mut world = World::<Typist>::served();
    let mut field = world.field(true);
    let second = field
        .manager
        .get_text_input(&field.seat, &field.queue(), ());
    field.input.enable();
    field.input.commit();
    second.enable();
    second.set_surrounding_text(common::wire("ab"), 1, 1);
    second.commit();
    let _ = field.heard(&mut world);
    // The second's enable is passed over, the rest of what it committed
    // kept; the first takes text.
    let active = world.server.text_input.active().expect("an active field");
    assert_eq!(active.id().protocol_id(), field.input.id().protocol_id());
    let held = world.server.committed.last().expect("the second committed");
    assert_eq!(held.id().protocol_id(), second.id().protocol_id());
    let state = held.data::<TextInputData>().expect("its data").current();
    assert!(!state.enabled);
    assert!(state.surrounding.is_some());
    // The first disabled, the second may be enabled.
    field.input.disable();
    field.input.commit();
    second.enable();
    second.commit();
    let _ = field.heard(&mut world);
    let active = world.server.text_input.active().expect("an active field");
    assert_eq!(active.id().protocol_id(), second.id().protocol_id());
    // Without the focus, no field takes text.
    world.focus(None);
    assert_eq!(world.server.text_input.active(), None);
}

#[test]
fn a_client_making_more_text_inputs_than_it_may_is_ended() {
    let mut world = World::<Typist>::served();
    let mut field = world.field(false);
    for _ in 1..atomos_wayland::quota::TEXT_INPUTS {
        let _input = field
            .manager
            .get_text_input(&field.seat, &field.queue(), ());
    }
    world.assert_neighbour_served(&mut field.neighbour);
    let _one_more = field
        .manager
        .get_text_input(&field.seat, &field.queue(), ());
    let _ = field.heard(&mut world);
    let error = field
        .connection()
        .protocol_error()
        .expect("the field's client was ended");
    assert_eq!(
        (error.object_interface.as_str(), error.code),
        ("wl_display", 2)
    );
    assert_eq!(error.message, "a client may make 16 text inputs");
}

#[test]
fn one_input_method_a_seat_and_a_second_is_told_it_is_unavailable() {
    let mut world = World::<Typist>::served();
    let method = world.as_input_method();
    let first = method
        .manager
        .get_input_method(&world.seat.clone(), &world.queue(), ());
    let second = method
        .manager
        .get_input_method(&world.seat.clone(), &world.queue(), ());
    let heard = world.heard();
    assert!(
        matches!(
            &heard[..],
            [Event::InputMethod(id, zwp_input_method_v2::Event::Unavailable)] if *id == second.id()
        ),
        "{heard:?}"
    );
    assert_eq!(world.server.arrived, 1);
    // The second is inert: what it asks for is passed over, and made inert.
    second.commit_string(common::wire("lost"));
    second.commit(0);
    let surface = world.surface();
    let _popup = second.get_input_popup_surface(&surface, &world.queue(), ());
    let _grab = second.grab_keyboard(&world.queue(), ());
    world.assert_served();
    let surface_on_server = world
        .on_server::<atomos_wayland_protocols::wayland::server::wl_surface::WlSurface>(&surface);
    assert_eq!(role(&surface_on_server), None);
    assert!(!world.server.input_method.is_grabbing());
    assert_eq!(world.server.sent, []);
    second.destroy();
    world.assert_served();
    assert_eq!(world.server.left, 0);
    // The first gone, another may come.
    first.destroy();
    world.pump();
    assert_eq!(world.server.left, 1);
    let _third = method
        .manager
        .get_input_method(&world.seat.clone(), &world.queue(), ());
    world.pump();
    assert_eq!(world.server.arrived, 2);
    method.manager.destroy();
    world.assert_served();
}

#[test]
fn an_activated_input_method_is_told_what_the_field_says_and_its_commits_arrive() {
    let mut world = World::<Typist>::served();
    let method = world.as_input_method();
    let input_method = method
        .manager
        .get_input_method(&world.seat.clone(), &world.queue(), ());
    world.pump();
    let text = TextState {
        enabled: true,
        surrounding: atomos_wayland::text_input::Surrounding::checked(common::wire("abc"), 1, 1),
        hint: atomos_wayland_protocols::text_input::server::zwp_text_input_v3::ContentHint::LATIN,
        ..TextState::default()
    };
    // Updated while not active, it is told nothing.
    world.server.input_method.update(&text);
    world.server.input_method.deactivate();
    assert!(method_events(world.heard()).is_empty());
    world.server.input_method.activate(&text);
    assert!(world.server.input_method.is_active());
    let heard = method_events(world.heard());
    assert!(
        matches!(
            &heard[..],
            [
                zwp_input_method_v2::Event::Activate,
                zwp_input_method_v2::Event::SurroundingText { text, cursor: 1, anchor: 1 },
                zwp_input_method_v2::Event::TextChangeCause { cause: WEnum::Value(ChangeCause::InputMethod) },
                zwp_input_method_v2::Event::ContentType {
                    hint: WEnum::Value(ContentHint::LATIN),
                    purpose: WEnum::Value(ContentPurpose::Normal),
                },
                zwp_input_method_v2::Event::Done,
            ] if text == "abc"
        ),
        "{heard:?}"
    );
    input_method.set_preedit_string(common::wire("ka"), 0, 2);
    input_method.delete_surrounding_text(1, 2);
    input_method.commit_string(common::wire("\u{304b}"));
    // Its commit of the activation's serial applies.
    input_method.commit(1);
    world.pump();
    let first = Sent {
        preedit: Some(Preedit::checked(common::wire("ka"), 0, 2)),
        commit: Some(common::wire("\u{304b}")),
        delete: Some((1, 2)),
    };
    assert_eq!(world.server.sent, std::slice::from_ref(&first));
    // What a commit applied is gone from the next; and one of a serial
    // before the activation's, made for the field before, applies nothing.
    input_method.commit(1);
    input_method.commit_string(common::wire("stale"));
    input_method.commit(0);
    world.pump();
    assert_eq!(world.server.sent, [first, Sent::default()]);
}

#[test]
fn an_input_method_is_told_each_update_and_its_commits_reach_no_field_once_deactivated() {
    let mut world = World::<Typist>::served();
    let method = world.as_input_method();
    let input_method = method
        .manager
        .get_input_method(&world.seat.clone(), &world.queue(), ());
    world.pump();
    world.server.input_method.activate(&TextState::default());
    let _ = world.heard();
    // Told again, without an activation.
    world.server.input_method.update(&TextState::default());
    let heard = method_events(world.heard());
    assert!(
        matches!(
            &heard[..],
            [
                zwp_input_method_v2::Event::TextChangeCause { .. },
                zwp_input_method_v2::Event::ContentType { .. },
                zwp_input_method_v2::Event::Done,
            ]
        ),
        "{heard:?}"
    );
    // A field of a purpose the version does not name is not described.
    world.server.input_method.update(&TextState {
        purpose: WEnum::Unknown(99),
        ..TextState::default()
    });
    let heard = method_events(world.heard());
    assert!(
        matches!(
            &heard[..],
            [
                zwp_input_method_v2::Event::TextChangeCause { .. },
                zwp_input_method_v2::Event::Done,
            ]
        ),
        "{heard:?}"
    );
    world.server.input_method.deactivate();
    assert!(!world.server.input_method.is_active());
    let heard = method_events(world.heard());
    assert!(
        matches!(
            &heard[..],
            [
                zwp_input_method_v2::Event::Deactivate,
                zwp_input_method_v2::Event::Done
            ]
        ),
        "{heard:?}"
    );
    // Deactivated, its commits reach no field.
    input_method.commit_string(common::wire("late"));
    input_method.commit(5);
    world.pump();
    assert_eq!(world.server.sent, []);
    // An activation begins its state anew: what it set before is dropped.
    // A commit answering the activation applies, though the field was
    // described anew since; one of a serial no `done` named does not.
    world.server.input_method.activate(&TextState::default());
    world.server.input_method.update(&TextState::default());
    input_method.commit(5);
    input_method.commit_string(common::wire("ahead"));
    input_method.commit(7);
    world.pump();
    assert_eq!(world.server.sent, [Sent::default()]);
}

#[test]
fn a_commit_made_before_a_supersede_answers_late_and_applies_nothing() {
    let mut world = World::<Typist>::served();
    let method = world.as_input_method();
    let input_method = method
        .manager
        .get_input_method(&world.seat.clone(), &world.queue(), ());
    world.pump();
    // Not active, it is told nothing.
    world.server.input_method.supersede();
    assert!(method_events(world.heard()).is_empty());
    world.server.input_method.activate(&TextState::default());
    // Described anew, it is told so again with the `done` that ends a
    // stall, since a `done` sets what it does not repeat back to nothing.
    let text = TextState {
        enabled: true,
        surrounding: atomos_wayland::text_input::Surrounding::checked(common::wire("abc"), 1, 1),
        ..TextState::default()
    };
    world.server.input_method.update(&text);
    let _ = world.heard();
    world.server.input_method.supersede();
    let heard = method_events(world.heard());
    assert!(
        matches!(
            &heard[..],
            [
                zwp_input_method_v2::Event::SurroundingText { text, cursor: 1, anchor: 1 },
                zwp_input_method_v2::Event::TextChangeCause { .. },
                zwp_input_method_v2::Event::ContentType { .. },
                zwp_input_method_v2::Event::Done,
            ] if text == "abc"
        ),
        "{heard:?}"
    );
    // A commit made on what it knew before the supersede -- the field's
    // description since its activation -- answers keys the field had
    // already: late, and nothing of it applies.
    input_method.commit_string(common::wire("late"));
    input_method.commit(2);
    world.pump();
    assert_eq!(world.server.sent, []);
    assert_eq!(world.server.late, 1);
    // One made on the supersede's applies, without what the late one set.
    input_method.commit_string(common::wire("now"));
    input_method.commit(3);
    world.pump();
    assert_eq!(
        world.server.sent,
        [Sent {
            commit: Some(common::wire("now")),
            ..Sent::default()
        }]
    );
    assert_eq!(world.server.late, 1);
    // An activation is the line again: a commit on the supersede's state,
    // after a new activation, was made for the field before.
    world.server.input_method.activate(&TextState::default());
    input_method.commit_string(common::wire("before"));
    input_method.commit(3);
    world.pump();
    assert_eq!(world.server.sent.len(), 1);
    assert_eq!(world.server.late, 1);
}

#[test]
fn an_activation_without_an_input_method_says_nothing() {
    let mut world = World::<Typist>::served();
    world.server.input_method.activate(&TextState::default());
    assert!(!world.server.input_method.is_active());
    assert!(world.server.input_method.key(0, 30, true).is_none());
    world.server.input_method.modifiers(Modifiers::default());
    world.assert_served();
}

#[test]
fn a_keyboard_grab_is_handed_the_seat_s_keymap_and_its_keys_and_modifiers() {
    let mut world = World::<Typist>::served();
    let method = world.as_input_method();
    let input_method = method
        .manager
        .get_input_method(&world.seat.clone(), &world.queue(), ());
    let grab = input_method.grab_keyboard(&world.queue(), ());
    let heard = world.heard();
    assert_eq!(world.server.grabbed, 1);
    assert!(world.server.input_method.is_grabbing());
    let mut keymap = None;
    let mut repeat = None;
    for event in heard {
        match event {
            Event::Grab(
                _,
                zwp_input_method_keyboard_grab_v2::Event::Keymap { format, fd, size },
            ) => keymap = Some((format, fd, size)),
            Event::Grab(
                _,
                zwp_input_method_keyboard_grab_v2::Event::RepeatInfo { rate, delay },
            ) => {
                repeat = Some((rate, delay));
            }
            _ => {}
        }
    }
    let (format, fd, size) = keymap.expect("a keymap");
    assert_eq!(format, WEnum::Value(KeymapFormat::XkbV1));
    assert_eq!(size as usize, seat_keymap().len());
    let mut read = vec![0; size as usize];
    std::os::unix::fs::FileExt::read_exact_at(&std::fs::File::from(fd), &mut read, 0)
        .expect("the keymap read");
    assert_eq!(read, seat_keymap());
    assert_eq!(repeat, Some((33, 500)));
    let serial = world.server.input_method.key(1234, 30, true).expect("told");
    let _ = world.server.input_method.key(1240, 30, false);
    world.server.input_method.modifiers(Modifiers {
        depressed: 1,
        latched: 0,
        locked: 2,
        group: 0,
    });
    let heard = world.heard();
    let keys: Vec<_> = heard
        .iter()
        .filter_map(|event| match event {
            Event::Grab(
                _,
                zwp_input_method_keyboard_grab_v2::Event::Key {
                    serial,
                    time,
                    key,
                    state,
                },
            ) => Some((*serial, *time, *key, *state)),
            _ => None,
        })
        .collect();
    assert_eq!(
        keys,
        [
            (u32::from(serial), 1234, 30, WEnum::Value(KeyState::Pressed)),
            (
                u32::from(serial) + 1,
                1240,
                30,
                WEnum::Value(KeyState::Released)
            ),
        ]
    );
    assert!(heard.iter().any(|event| matches!(
        event,
        Event::Grab(
            _,
            zwp_input_method_keyboard_grab_v2::Event::Modifiers {
                mods_depressed: 1,
                mods_locked: 2,
                ..
            }
        )
    )));
    grab.release();
    world.pump();
    assert!(!world.server.input_method.is_grabbing());
    assert_eq!(world.server.left, 1);
    // The keyboard let go, no key is the input method's.
    assert!(world.server.input_method.key(1300, 30, true).is_none());
    // A grab let go after its input method went says nothing more: the
    // input method's leaving was said once.
    let again = input_method.grab_keyboard(&world.queue(), ());
    world.pump();
    input_method.destroy();
    world.pump();
    assert_eq!(world.server.left, 2);
    again.release();
    world.assert_served();
    assert_eq!(world.server.left, 2);
}

#[test]
fn an_input_method_s_popup_takes_the_popup_role_and_a_surface_with_another_role_is_refused() {
    let mut world = World::<Typist>::served();
    let method = world.as_input_method();
    let input_method = method
        .manager
        .get_input_method(&world.seat.clone(), &world.queue(), ());
    let surface = world.surface();
    let popup = input_method.get_input_popup_surface(&surface, &world.queue(), ());
    world.assert_served();
    let held = world
        .on_server::<atomos_wayland_protocols::wayland::server::wl_surface::WlSurface>(&surface);
    assert_eq!(role(&held), Some(Role::InputPopup));
    popup.destroy();
    world.assert_served();
    // A window's surface is no popup's.
    let window = world.window();
    let _refused = input_method.get_input_popup_surface(&window.surface, &world.queue(), ());
    let message = world.assert_refused("zwp_input_method_v2", 0);
    assert_eq!(
        message,
        "an input method's popup cannot be made of a surface: the surface already has the role XdgToplevel"
    );
}

#[test]
fn an_input_method_making_more_popups_than_it_may_is_ended() {
    let mut world = World::<Typist>::served();
    let method = world.as_input_method();
    let input_method = method
        .manager
        .get_input_method(&world.seat.clone(), &world.queue(), ());
    for _ in 0..atomos_wayland::quota::INPUT_POPUPS {
        let surface = world.surface();
        let _popup = input_method.get_input_popup_surface(&surface, &world.queue(), ());
    }
    world.assert_served();
    let surface = world.surface();
    let _one_more = input_method.get_input_popup_surface(&surface, &world.queue(), ());
    let message = world.assert_refused("wl_display", 2);
    assert_eq!(message, "an input method may make 8 popups");
}

#[test]
fn an_input_method_s_popups_go_with_it() {
    let mut world = World::<Typist>::served();
    let method = world.as_input_method();
    let popups = |world: &mut World<Typist>,
                  input_method: &zwp_input_method_v2::ZwpInputMethodV2| {
        for _ in 0..atomos_wayland::quota::INPUT_POPUPS {
            let surface = world.surface();
            let _popup = input_method.get_input_popup_surface(&surface, &world.queue(), ());
        }
        world.assert_served();
    };
    let first = method
        .manager
        .get_input_method(&world.seat.clone(), &world.queue(), ());
    popups(&mut world, &first);
    // Gone, its popups count against the next input method no more.
    first.destroy();
    world.pump();
    let second = method
        .manager
        .get_input_method(&world.seat.clone(), &world.queue(), ());
    popups(&mut world, &second);
}

#[test]
fn a_virtual_keyboard_types_with_the_seat_s_keymap_alone_and_releases_only_what_it_holds() {
    let mut world = World::<Typist>::served();
    let method = world.as_input_method();
    let keyboard =
        method
            .keyboards
            .create_virtual_keyboard(&world.seat.clone(), &world.queue(), ());
    // Another keymap, a keymap of another size, one in no memory and one in
    // another format: each types nothing, said once.
    let other = keymap_file(b"xkb_keymap { another };\0");
    keyboard.keymap(KeymapFormat::XkbV1.into(), other.as_fd(), 24);
    keyboard.key(1, 30, KeyState::Pressed.into());
    let (reader, writer) = std::io::pipe().expect("a pipe");
    drop(reader);
    let size = u32::try_from(seat_keymap().len()).expect("a size");
    keyboard.keymap(KeymapFormat::XkbV1.into(), writer.as_fd(), size);
    let seat = keymap_file(&seat_keymap());
    keyboard.keymap(KeymapFormat::NoKeymap.into(), seat.as_fd(), size);
    keyboard.keymap(KeymapFormat::XkbV1.into(), seat.as_fd(), size - 1);
    keyboard.modifiers(1, 0, 0, 0);
    world.assert_served();
    assert_eq!(world.server.refused, 1);
    assert_eq!(world.server.keys, []);
    assert_eq!(world.server.modifiers, []);
    // The seat's keymap, in a file of the input method's own.
    keyboard.keymap(KeymapFormat::XkbV1.into(), seat.as_fd(), size);
    keyboard.key(10, 30, KeyState::Pressed.into());
    keyboard.key(11, 30, KeyState::Pressed.into());
    keyboard.key(12, 31, KeyState::Pressed.into());
    keyboard.key(13, 30, KeyState::Released.into());
    // Releases of keys it does not hold -- one it never pressed, as fcitx5
    // types back for a dead key it composed with, and 30 again -- reach no
    // field.
    keyboard.key(14, 41, KeyState::Released.into());
    keyboard.key(15, 30, KeyState::Released.into());
    // A code above the kernel's last is no key.
    keyboard.key(
        16,
        atomos_wayland::virtual_keyboard::KEY_MAX + 1,
        KeyState::Pressed.into(),
    );
    keyboard.modifiers(1, 2, 3, 0);
    world.assert_served();
    assert_eq!(
        world.server.keys,
        [
            (10, 30, true),
            (11, 30, true),
            (12, 31, true),
            (13, 30, false)
        ]
    );
    assert_eq!(
        world.server.modifiers,
        [Modifiers {
            depressed: 1,
            latched: 2,
            locked: 3,
            group: 0,
        }]
    );
    // It goes holding 31, which is let go.
    keyboard.destroy();
    world.pump();
    assert_eq!(world.server.released, [vec![31]]);
}

/// Verifies: decision 0222 (a field is never left a key held). Technique:
/// state transition -- seat's keymap, a key held, another keymap, the
/// seat's again. Oracle: every press a field saw is followed by its
/// release.
#[test]
fn a_virtual_keyboard_that_names_another_keymap_lets_go_of_what_it_held() {
    let mut world = World::<Typist>::served();
    let method = world.as_input_method();
    let keyboard =
        method
            .keyboards
            .create_virtual_keyboard(&world.seat.clone(), &world.queue(), ());
    let seat = keymap_file(&seat_keymap());
    let size = u32::try_from(seat_keymap().len()).expect("a size");
    keyboard.keymap(KeymapFormat::XkbV1.into(), seat.as_fd(), size);
    keyboard.key(10, 30, KeyState::Pressed.into());
    keyboard.key(11, 31, KeyState::Pressed.into());
    // The seat's keymap named again holds what it held.
    keyboard.keymap(KeymapFormat::XkbV1.into(), seat.as_fd(), size);
    world.assert_served();
    assert_eq!(world.server.released, Vec::<Vec<u32>>::new());
    // Another keymap: no release of 30 or 31 could be typed by it, so both
    // are let go as it is named.
    let other = keymap_file(b"xkb_keymap { another };\0");
    keyboard.keymap(KeymapFormat::XkbV1.into(), other.as_fd(), 24);
    keyboard.key(12, 30, KeyState::Released.into());
    world.assert_served();
    assert_eq!(world.server.released, [vec![30, 31]]);
    assert_eq!(world.server.refused, 1);
    // Back on the seat's keymap it holds nothing: a release of 30 reaches
    // no field, a new press does, and it goes holding that alone.
    keyboard.keymap(KeymapFormat::XkbV1.into(), seat.as_fd(), size);
    keyboard.key(13, 30, KeyState::Released.into());
    keyboard.key(14, 32, KeyState::Pressed.into());
    keyboard.destroy();
    world.pump();
    assert_eq!(
        world.server.keys,
        [(10, 30, true), (11, 31, true), (14, 32, true)]
    );
    assert_eq!(world.server.released, [vec![30, 31], vec![32]]);
}

#[test]
fn a_key_before_a_keymap_is_the_protocol_s_error() {
    let mut world = World::<Typist>::served();
    let method = world.as_input_method();
    let keyboard =
        method
            .keyboards
            .create_virtual_keyboard(&world.seat.clone(), &world.queue(), ());
    keyboard.key(1, 30, KeyState::Pressed.into());
    let message = world.assert_refused("zwp_virtual_keyboard_v1", 0);
    assert_eq!(
        message,
        "a virtual keyboard typed a key before it named a keymap"
    );
    let mut world = World::<Typist>::served();
    let method = world.as_input_method();
    let keyboard =
        method
            .keyboards
            .create_virtual_keyboard(&world.seat.clone(), &world.queue(), ());
    keyboard.modifiers(0, 0, 0, 0);
    let message = world.assert_refused("zwp_virtual_keyboard_v1", 0);
    assert_eq!(
        message,
        "a virtual keyboard set modifiers before it named a keymap"
    );
}

#[test]
fn a_client_making_more_virtual_keyboards_than_it_may_is_ended() {
    let mut world = World::<Typist>::served();
    let method = world.as_input_method();
    for _ in 0..atomos_wayland::quota::VIRTUAL_KEYBOARDS {
        let _keyboard =
            method
                .keyboards
                .create_virtual_keyboard(&world.seat.clone(), &world.queue(), ());
    }
    world.assert_served();
    let _one_more =
        method
            .keyboards
            .create_virtual_keyboard(&world.seat.clone(), &world.queue(), ());
    let message = world.assert_refused("wl_display", 2);
    assert_eq!(message, "a client may make 4 virtual keyboards");
}

#[test]
fn a_field_whose_surface_went_is_told_nothing_as_the_focus_moves_on() {
    let mut world = World::<Typist>::served();
    let mut field = world.field(true);
    let _ = field.heard(&mut world);
    field.surface.destroy();
    let _ = field.heard(&mut world);
    world.focus(None);
    let heard = text_events(field.heard(&mut world));
    assert!(heard.is_empty(), "{heard:?}");
    world.assert_neighbour_served(&mut field.neighbour);
}

#[test]
fn a_text_input_that_left_takes_no_text_until_enabled_again_and_counts_every_commit() {
    let mut world = World::<Typist>::served();
    let mut field = world.field(true);
    let surface = field.surface_on_server.clone();
    field.input.enable();
    field.input.commit();
    let _ = field.heard(&mut world);
    let input = world.server.text_input.active().expect("an active field");
    // Left, the field is disabled, and a commit off any surface applies
    // nothing and tells the compositor nothing.
    world.focus(None);
    assert_eq!(world.server.text_input.active(), None);
    assert!(
        !input
            .data::<TextInputData>()
            .expect("data")
            .current()
            .enabled
    );
    let committed = world.server.committed.len();
    field.input.enable();
    field.input.commit();
    let _ = field.heard(&mut world);
    assert_eq!(world.server.committed.len(), committed);
    assert!(
        !input
            .data::<TextInputData>()
            .expect("data")
            .current()
            .enabled
    );
    // Entered again, the enable it sent off the surface was passed over:
    // the field is the active one once it enables itself anew, and `done`
    // names all four commits.
    world.focus(Some(&surface));
    field.input.commit();
    let _ = field.heard(&mut world);
    assert_eq!(world.server.text_input.active(), None);
    field.input.enable();
    field.input.commit();
    let _ = field.heard(&mut world);
    assert_eq!(world.server.text_input.active(), Some(input.clone()));
    world.server.text_input.send(Some(&input), &Sent::default());
    let heard = text_events(field.heard(&mut world));
    assert!(
        matches!(&heard[..], [zwp_text_input_v3::Event::Done { serial: 4 }]),
        "{heard:?}"
    );
}

/// `numbers` as an array on the wire: each in this machine's order.
fn actions_array(numbers: &[u32]) -> Vec<u8> {
    numbers
        .iter()
        .flat_map(|number| number.to_ne_bytes())
        .collect()
}

/// The state the field's text input committed last, as the server holds
/// it.
fn committed_state(world: &World<Typist>) -> TextState {
    world
        .server
        .committed
        .last()
        .expect("a commit")
        .data::<TextInputData>()
        .expect("its data")
        .current()
}

/// A cursor rectangle as the server holds it: x, y, width and height.
fn cursor_of(state: &TextState) -> Option<(i32, i32, i32, i32)> {
    state.cursor_rectangle.map(|rectangle| {
        (
            rectangle.location.x,
            rectangle.location.y,
            rectangle.size.width,
            rectangle.size.height,
        )
    })
}

#[test]
fn the_text_input_s_global_is_served_at_version_2() {
    let mut world = World::<Typist>::served();
    let field = world.field(false);
    let served = field.version_offered("zwp_text_input_manager_v3");
    assert_eq!(served, 2);
    assert_eq!(served, atomos_wayland::text_input::TEXT_INPUT_VERSION);
}

#[test]
fn a_field_of_either_version_takes_text_and_one_of_version_2_says_what_version_2_adds() {
    for version in [1, 2] {
        let mut world = World::<Typist>::served();
        let mut field = world.field_of_version(true, version);
        let input = field.input.clone();
        assert_eq!(input.version(), version);
        input.enable();
        input.set_content_type(ContentHint::SPELLCHECK, ContentPurpose::Normal);
        input.set_cursor_rectangle(4, 8, 1, 14);
        if version == 2 {
            input.set_available_actions(actions_array(&[1]));
            input.set_content_type(
                ContentHint::NO_EMOJI
                    | ContentHint::PREEDIT_SHOWN
                    | ContentHint::ON_SCREEN_INPUT_PROVIDED,
                ContentPurpose::Normal,
            );
            // Hints of a panel there is none of: taken and passed over.
            input.show_input_panel();
            input.hide_input_panel();
            input.show_input_panel();
        }
        input.commit();
        let _ = field.heard(&mut world);
        world.assert_neighbour_served(&mut field.neighbour);
        let state = committed_state(&world);
        let hint = if version == 2 {
            0x1c00
        } else {
            ContentHint::SPELLCHECK.bits()
        };
        assert_eq!(state.hint.bits(), hint, "version {version}");
        assert!(state.enabled && !state.is_sensitive(), "version {version}");
        // Its cursor applies at the commit at version 1, and with its
        // surface's commit at version 2.
        let at_commit = if version == 2 {
            None
        } else {
            Some((4, 8, 1, 14))
        };
        assert_eq!(cursor_of(&state), at_commit, "version {version}");
        field.surface.commit();
        let _ = field.heard(&mut world);
        assert_eq!(
            cursor_of(&committed_state(&world)),
            Some((4, 8, 1, 14)),
            "version {version}"
        );
        // Its text arrives the same at either version: no event version 2
        // adds is sent, as the input method says none.
        let server_input = world.server.text_input.active().expect("an active field");
        world.server.text_input.send(
            Some(&server_input),
            &Sent {
                preedit: Some(Preedit::checked(common::wire("ka"), 2, 2)),
                commit: Some(common::wire("\u{304b}")),
                delete: None,
            },
        );
        let heard = text_events(field.heard(&mut world));
        assert!(
            matches!(
                &heard[..],
                [
                    zwp_text_input_v3::Event::PreeditString { text: Some(preedit), cursor_begin: 2, cursor_end: 2 },
                    zwp_text_input_v3::Event::CommitString { text: Some(commit) },
                    zwp_text_input_v3::Event::Done { serial: 1 },
                ] if preedit == "ka" && commit == "\u{304b}"
            ),
            "version {version}: {heard:?}"
        );
    }
}

/// The cursor applied, and how often a surface's commit moved one.
fn cursor_applied(
    world: &mut World<Typist>,
    field: &mut Field,
) -> (Option<(i32, i32, i32, i32)>, usize) {
    let _ = field.heard(world);
    (
        cursor_of(&committed_state(world)),
        world.server.cursors_moved,
    )
}

#[test]
fn a_cursor_of_version_2_applies_with_its_surface_s_commit_and_goes_with_a_toggle_or_the_focus() {
    let mut world = World::<Typist>::served();
    let mut field = world.field_of_version(true, 2);
    let input = field.input.clone();
    let surface = field.surface_on_server.clone();
    input.enable();
    input.set_cursor_rectangle(1, 2, 3, 4);
    input.commit();
    assert_eq!(cursor_applied(&mut world, &mut field), (None, 0));
    // Another client's surface, without the focus, applies nothing: the
    // cursor waits for the field's own.
    let elsewhere = world.surface();
    elsewhere.commit();
    world.pump();
    assert_eq!(cursor_applied(&mut world, &mut field), (None, 0));
    // The focused surface's commit applies its own text input's cursor and
    // passes over a text input of another client, which entered nothing:
    // that one hears nothing of it.
    let mut aside = world.field_of_version(false, 2);
    field.surface.commit();
    assert_eq!(
        cursor_applied(&mut world, &mut field),
        (Some((1, 2, 3, 4)), 1)
    );
    let heard = text_events(aside.heard(&mut world));
    assert!(heard.is_empty(), "{heard:?}");
    // Applied once: a commit of the surface alone moves nothing.
    field.surface.commit();
    assert_eq!(
        cursor_applied(&mut world, &mut field),
        (Some((1, 2, 3, 4)), 1)
    );
    // A new one waits for the surface; the one applied holds meanwhile.
    input.set_cursor_rectangle(5, 6, 3, 4);
    input.commit();
    assert_eq!(
        cursor_applied(&mut world, &mut field),
        (Some((1, 2, 3, 4)), 1)
    );
    field.surface.commit();
    assert_eq!(
        cursor_applied(&mut world, &mut field),
        (Some((5, 6, 3, 4)), 2)
    );
    // A committed enable drops the one applied; a rectangle said after it
    // waits for the surface.
    input.enable();
    input.set_cursor_rectangle(7, 8, 1, 1);
    input.commit();
    assert_eq!(cursor_applied(&mut world, &mut field), (None, 2));
    field.surface.commit();
    assert_eq!(
        cursor_applied(&mut world, &mut field),
        (Some((7, 8, 1, 1)), 3)
    );
    // A committed disable drops the one applied and the one held.
    input.set_cursor_rectangle(9, 9, 1, 1);
    input.disable();
    input.commit();
    field.surface.commit();
    assert_eq!(cursor_applied(&mut world, &mut field), (None, 3));
    // The focus gone and back, the one held is gone.
    input.enable();
    input.set_cursor_rectangle(2, 2, 2, 2);
    input.commit();
    assert_eq!(cursor_applied(&mut world, &mut field), (None, 3));
    world.focus(None);
    world.focus(Some(&surface));
    field.surface.commit();
    input.enable();
    input.commit();
    assert_eq!(cursor_applied(&mut world, &mut field), (None, 3));
}

#[test]
fn version_2_s_requests_are_refused_at_version_1() {
    // Each by its opcode: set_available_actions, show_input_panel and
    // hide_input_panel.
    for opcode in [8, 9, 10] {
        let mut world = World::<Typist>::served();
        let mut field = world.field(true);
        match opcode {
            8 => field.input.set_available_actions(actions_array(&[1])),
            9 => field.input.show_input_panel(),
            _ => field.input.hide_input_panel(),
        }
        let _ = field.heard(&mut world);
        let error = field
            .connection()
            .protocol_error()
            .expect("the field's client was ended");
        assert_eq!(
            (error.object_interface.as_str(), error.code),
            ("wl_display", 1),
            "{opcode}"
        );
        assert_eq!(
            error.message,
            format!(
                "zwp_text_input_v3#{}.{}: the request is of version 2, the object of version 1",
                field.input.id().protocol_id(),
                match opcode {
                    8 => "set_available_actions",
                    9 => "show_input_panel",
                    _ => "hide_input_panel",
                }
            ),
            "{opcode}"
        );
    }
}

#[test]
fn a_list_of_actions_the_protocol_refuses_ends_its_client() {
    for (array, said) in [
        (actions_array(&[0]), "the action none is offered"),
        (actions_array(&[1, 1]), "the action 1 is offered twice"),
        (actions_array(&[3]), "3 is no action of version 2"),
        (
            vec![1, 0, 0],
            "an array of 3 bytes holds no whole number of actions",
        ),
    ] {
        let mut world = World::<Typist>::served();
        let mut field = world.field_of_version(true, 2);
        field.input.set_available_actions(array);
        let _ = field.heard(&mut world);
        let error = field
            .connection()
            .protocol_error()
            .expect("the field's client was ended");
        assert_eq!(
            (
                error.object_interface.as_str(),
                error.code,
                error.message.as_str()
            ),
            ("zwp_text_input_v3", 0, said)
        );
    }
}

#[test]
fn a_text_input_off_any_surface_passes_over_every_request_its_actions_too() {
    let mut world = World::<Typist>::served();
    let mut field = world.field_of_version(false, 2);
    // Off any surface, a request is passed over as the protocol says: a
    // list it would refuse too.
    field.input.set_available_actions(actions_array(&[0]));
    field.input.commit();
    world.assert_neighbour_served(&mut field.neighbour);
    let surface = field.surface_on_server.clone();
    world.focus(Some(&surface));
    field.input.commit();
    let _ = field.heard(&mut world);
    assert_eq!(committed_state(&world), TextState::default());
}

#[test]
fn an_input_method_s_popups_are_told_where_the_field_s_cursor_is_in_their_coordinates() {
    let mut world = World::<Typist>::served();
    let method = world.as_input_method();
    let input_method = method
        .manager
        .get_input_method(&world.seat.clone(), &world.queue(), ());
    let surface = world.surface();
    let early = input_method.get_input_popup_surface(&surface, &world.queue(), ());
    world.pump();
    // Activated for a field with its cursor at (120, 48), 2 by 17: the
    // popup below it is told the text lies just above it.
    world
        .server
        .input_method
        .activate(&with_cursor(120, 48, 2, 17));
    assert_eq!(areas_told(&mut world), [(early.id(), (0, -17, 2, 17))]);
    // The same cursor again tells nothing, nor one moved at its size: the
    // popup moves with it. A taller one is told, through either way in.
    world
        .server
        .input_method
        .update(&with_cursor(120, 48, 2, 17));
    world
        .server
        .input_method
        .cursor_moved(&with_cursor(300, 90, 2, 17));
    assert_eq!(areas_told(&mut world), []);
    world
        .server
        .input_method
        .update(&with_cursor(160, 48, 2, 20));
    assert_eq!(areas_told(&mut world), [(early.id(), (0, -20, 2, 20))]);
    world
        .server
        .input_method
        .cursor_moved(&with_cursor(160, 48, 2, 24));
    assert_eq!(areas_told(&mut world), [(early.id(), (0, -24, 2, 24))]);
    // A popup made while the field takes text is told at once.
    let other = world.surface();
    let late = input_method.get_input_popup_surface(&other, &world.queue(), ());
    assert_eq!(areas_told(&mut world), [(late.id(), (0, -24, 2, 24))]);
    // A field that says no cursor any more tells nothing; its cursor said
    // again is told anew, to every popup.
    world.server.input_method.update(&TextState {
        enabled: true,
        ..TextState::default()
    });
    assert_eq!(areas_told(&mut world), []);
    world
        .server
        .input_method
        .update(&with_cursor(160, 48, 2, 24));
    let mut told: Vec<_> = areas_told(&mut world);
    told.sort_by_key(|(id, _)| id.protocol_id());
    assert_eq!(
        told,
        [(early.id(), (0, -24, 2, 24)), (late.id(), (0, -24, 2, 24))]
    );
    // No field takes text: the next field's cursor is told though it is
    // where the last one was; a field without a cursor tells nothing.
    world.server.input_method.deactivate();
    world
        .server
        .input_method
        .cursor_moved(&with_cursor(160, 48, 2, 24));
    world
        .server
        .input_method
        .activate(&with_cursor(0, 0, -1, 4));
    assert_eq!(areas_told(&mut world), []);
    world
        .server
        .input_method
        .update(&with_cursor(160, 48, 2, 24));
    let mut told: Vec<_> = areas_told(&mut world);
    told.sort_by_key(|(id, _)| id.protocol_id());
    assert_eq!(
        told,
        [(early.id(), (0, -24, 2, 24)), (late.id(), (0, -24, 2, 24))]
    );
    // A new input method begins with no area told: its popup, made before
    // it is activated, is told at the activation, where the last one's
    // field was.
    input_method.destroy();
    world.pump();
    let second = method
        .manager
        .get_input_method(&world.seat.clone(), &world.queue(), ());
    let surface = world.surface();
    let fresh = second.get_input_popup_surface(&surface, &world.queue(), ());
    world.pump();
    assert_eq!(areas_told(&mut world), []);
    world
        .server
        .input_method
        .activate(&with_cursor(160, 48, 2, 24));
    assert_eq!(areas_told(&mut world), [(fresh.id(), (0, -24, 2, 24))]);
}

/// An enabled field's state, its cursor at `x`, `y`, `width` by `height`.
fn with_cursor(x: i32, y: i32, width: i32, height: i32) -> TextState {
    TextState {
        enabled: true,
        cursor_rectangle: atomos_wayland::text_input::cursor_rectangle(x, y, width, height),
        ..TextState::default()
    }
}

/// What the input method's popups were told of where the field's text is,
/// by popup: x, y, width and height.
fn areas_told(
    world: &mut World<Typist>,
) -> Vec<(wayland_client::backend::ObjectId, (i32, i32, i32, i32))> {
    world
        .heard()
        .into_iter()
        .filter_map(|event| match event {
            Event::InputPopup(
                id,
                zwp_input_popup_surface_v2::Event::TextInputRectangle {
                    x,
                    y,
                    width,
                    height,
                },
            ) => Some((id, (x, y, width, height))),
            _ => None,
        })
        .collect()
}

/// One request of a field's client, or its surface's commit, or a move of
/// the focus, as the property test below makes them.
#[derive(Debug, Clone)]
enum Said {
    Enable,
    Disable,
    Surrounding(usize, i32, i32),
    Cause(bool),
    Content(u32, u32),
    Cursor(i32, i32, i32, i32),
    Actions(bool),
    Panel(bool),
    Commit,
    SurfaceCommit,
    Leave,
    Enter,
}

/// The texts a field says around its cursor in the property test.
const AROUND: [&str; 3] = ["", "abc", "Gr\u{fc}\u{df}e"];

/// A request of the property test, drawn.
fn a_request() -> impl proptest::strategy::Strategy<Value = Said> {
    use proptest::prelude::*;
    prop_oneof![
        Just(Said::Enable),
        Just(Said::Disable),
        (0..AROUND.len(), -1i32..9, -1i32..9)
            .prop_map(|(text, cursor, anchor)| Said::Surrounding(text, cursor, anchor)),
        any::<bool>().prop_map(Said::Cause),
        (0u32..0x2000, 0u32..16).prop_map(|(hint, purpose)| Said::Content(hint, purpose)),
        (-4i32..4, -4i32..4, -1i32..3, -1i32..3)
            .prop_map(|(x, y, width, height)| Said::Cursor(x, y, width, height)),
        any::<bool>().prop_map(Said::Actions),
        any::<bool>().prop_map(Said::Panel),
        Just(Said::Commit),
        Just(Said::Commit),
        Just(Said::SurfaceCommit),
        Just(Said::Leave),
        Just(Said::Enter),
    ]
}

/// A text input's state as the protocol's text says it, written apart
/// from the module: whether it is enabled, the text around the cursor with
/// its offsets, whether its change is another's, its hint and purpose as
/// numbers, and its cursor.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Seen {
    enabled: bool,
    surrounding: Option<(String, u32, u32)>,
    others: bool,
    hint: u32,
    purpose: u32,
    cursor: Option<(i32, i32, i32, i32)>,
}

impl Seen {
    /// `state` as the protocol's text says it.
    fn of(state: &TextState) -> Self {
        use atomos_wayland_protocols::text_input::server::zwp_text_input_v3 as server;
        Self {
            enabled: state.enabled,
            surrounding: state.surrounding.as_ref().map(|surrounding| {
                (
                    surrounding.text().to_owned(),
                    surrounding.cursor(),
                    surrounding.anchor(),
                )
            }),
            others: state.change_cause == server::ChangeCause::Other,
            hint: state.hint.bits(),
            purpose: u32::from(state.purpose),
            cursor: cursor_of(state),
        }
    }
}

/// What a text input of version 2 holds aside of its cursor for its
/// surface's commit, in the model: nothing, or a rectangle or none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Held {
    Nothing,
    Cursor(Option<(i32, i32, i32, i32)>),
}

/// The protocol's own account of a text input of `version`, kept beside
/// the server's: what is pending, what was committed, the cursor held for
/// the surface's commit at version 2, whether an enable or a disable came
/// since the last commit, how many commits, and whether it entered the
/// surface with the focus.
#[derive(Debug)]
struct Model {
    version: u32,
    pending: Seen,
    current: Seen,
    held: Held,
    toggled: bool,
    commits: u32,
    entered: bool,
}

impl Model {
    /// The model told `said`, as the protocol's text has it.
    fn told(&mut self, said: &Said) {
        match said {
            Said::Leave => {
                if self.entered {
                    self.entered = false;
                    self.pending = Seen::default();
                    self.current = Seen::default();
                    self.held = Held::Nothing;
                    self.toggled = false;
                }
            }
            Said::Enter => self.entered = true,
            Said::SurfaceCommit => {
                if self.entered
                    && let Held::Cursor(cursor) = std::mem::replace(&mut self.held, Held::Nothing)
                {
                    self.current.cursor = cursor;
                }
            }
            Said::Commit => {
                self.commits += 1;
                if self.entered {
                    let mut committed = self.pending.clone();
                    if self.version >= 2 {
                        self.held = if committed.enabled {
                            Held::Cursor(committed.cursor)
                        } else {
                            Held::Nothing
                        };
                        committed.cursor = if self.toggled {
                            None
                        } else {
                            self.current.cursor
                        };
                    }
                    self.toggled = false;
                    self.current = committed;
                    self.pending.others = false;
                }
            }
            // After a leave, and before the first enter, every request is
            // passed over.
            _ if !self.entered => {}
            Said::Enable => {
                self.pending = Seen {
                    enabled: true,
                    ..Seen::default()
                };
                self.toggled = true;
            }
            Said::Disable => {
                self.pending.enabled = false;
                self.toggled = true;
            }
            Said::Surrounding(text, cursor, anchor) => {
                // Kept where the text is at most 4000 bytes and both
                // offsets lie at characters' boundaries in it.
                let text = AROUND[*text];
                let at = |offset: i32| {
                    u32::try_from(offset).ok().filter(|_| {
                        usize::try_from(offset).is_ok_and(|offset| text.is_char_boundary(offset))
                    })
                };
                self.pending.surrounding = match (at(*cursor), at(*anchor)) {
                    (Some(cursor), Some(anchor)) if text.len() <= 4000 => {
                        Some((text.to_owned(), cursor, anchor))
                    }
                    _ => None,
                };
            }
            Said::Cause(other) => self.pending.others = *other,
            Said::Content(hint, purpose) => {
                self.pending.hint = *hint;
                self.pending.purpose = *purpose;
            }
            Said::Cursor(x, y, width, height) => {
                // A rectangle has no negative size.
                self.pending.cursor =
                    (*width >= 0 && *height >= 0).then_some((*x, *y, *width, *height));
            }
            // Checked, not kept; the panel's hints passed over.
            Said::Actions(_) | Said::Panel(_) => {}
        }
    }
}

mod properties {
    //! Whatever a field's client says, in whatever order, at either
    //! version, the state the compositor reads is the one the protocol's
    //! double buffering gives -- the cursor in its two steps at version 2
    //! -- the field takes text exactly while it is enabled on the surface
    //! with the focus, and `done` names every commit.

    use atomos_wayland::text_input::{Sent, TextInputData};
    use atomos_wayland_protocols::text_input::client::zwp_text_input_v3;
    use atomos_wayland_server::Resource;
    use proptest::prelude::*;

    use super::{AROUND, Held, Model, Said, Seen, World, a_request, actions_array, text_events};
    use crate::common::typist::Typist;

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn the_committed_state_is_the_protocol_s_for_any_sequence(
            version in 1u32..=2,
            sequence in proptest::collection::vec(a_request(), 0..24),
        ) {
            let mut world = World::<Typist>::served();
            let mut field = world.field_of_version(true, version);
            let surface = field.surface_on_server.clone();
            // One commit first, so that the server's text input is known.
            field.input.commit();
            let _ = field.heard(&mut world);
            let held = world.server.committed.last().expect("a commit").clone();
            let mut model = Model {
                version,
                pending: Seen::default(),
                current: Seen::default(),
                held: Held::Nothing,
                toggled: false,
                commits: 1,
                entered: true,
            };
            for said in &sequence {
                let input = &field.input;
                match said {
                    Said::Enable => input.enable(),
                    Said::Disable => input.disable(),
                    Said::Surrounding(text, cursor, anchor) => {
                        input.set_surrounding_text(crate::common::wire(AROUND[*text]), *cursor, *anchor);
                    }
                    Said::Cause(other) => input.set_text_change_cause(if *other {
                        zwp_text_input_v3::ChangeCause::Other
                    } else {
                        zwp_text_input_v3::ChangeCause::InputMethod
                    }),
                    Said::Content(hint, purpose) => {
                        // Sent as numbers, those no version names among them.
                        field
                            .connection()
                            .backend()
                            .send_request(
                                wayland_client::backend::protocol::Message {
                                    sender_id: wayland_client::Proxy::id(input),
                                    opcode: 5,
                                    args: [
                                        wayland_client::backend::protocol::Argument::Uint(*hint),
                                        wayland_client::backend::protocol::Argument::Uint(*purpose),
                                    ]
                                    .into_iter()
                                    .collect(),
                                },
                                None,
                                None,
                            )
                            .expect("a content type");
                    }
                    Said::Cursor(x, y, width, height) => input.set_cursor_rectangle(*x, *y, *width, *height),
                    // What version 2 adds, said at version 2 alone.
                    Said::Actions(submit) if version >= 2 => {
                        let numbers: &[u32] = if *submit { &[1] } else { &[] };
                        input.set_available_actions(actions_array(numbers));
                    }
                    Said::Panel(true) if version >= 2 => input.show_input_panel(),
                    Said::Panel(false) if version >= 2 => input.hide_input_panel(),
                    Said::Actions(_) | Said::Panel(_) => {}
                    Said::Commit => input.commit(),
                    Said::SurfaceCommit => field.surface.commit(),
                    Said::Leave => world.focus(None),
                    Said::Enter => world.focus(Some(&surface)),
                }
                model.told(said);
                let _ = field.heard(&mut world);
                let current = Seen::of(&held.data::<TextInputData>().expect("its data").current());
                prop_assert_eq!(&current, &model.current, "after {:?}", said);
                let takes_text = world.server.text_input.active().is_some_and(|active| active.id() == held.id());
                prop_assert_eq!(takes_text, model.current.enabled && model.entered, "after {:?}", said);
            }
            world.assert_neighbour_served(&mut field.neighbour);
            // `done` names every commit, those off any surface too.
            world.server.text_input.send(Some(&held), &Sent::default());
            let heard = text_events(field.heard(&mut world));
            prop_assert!(
                matches!(&heard[..], [zwp_text_input_v3::Event::Done { serial }] if *serial == model.commits),
                "{:?} after {} commits",
                heard,
                model.commits
            );
        }
    }
}

/// The seat's keymap of [`fcitx5_composes_dead_keys_and_a_compose_sequence_over_the_input_method`]:
/// German, with the desktop's compose key, compiled by libxkbcommon from
/// the machine's XKB data as the compositor compiles it.
fn german_keymap() -> String {
    let context = xkbcommon::xkb::Context::new(xkbcommon::xkb::CONTEXT_NO_FLAGS);
    let keymap = xkbcommon::xkb::Keymap::new_from_names(
        &context,
        "evdev",
        "pc105",
        "de",
        "",
        Some("compose:menu".to_owned()),
        xkbcommon::xkb::KEYMAP_COMPILE_NO_FLAGS,
    )
    .expect("the machine's XKB data compiles a German keymap");
    keymap.get_as_string(xkbcommon::xkb::KEYMAP_FORMAT_TEXT_V1)
}

/// The keys typed into fcitx5, by the kernel's codes on a German keyboard:
/// a, the a with an umlaut (a key of its own), the dead circumflex and e,
/// the dead acute and a, and the compose key, a and e.
const TYPED: [u32; 9] = [30, 40, 41, 18, 13, 30, 127, 30, 18];

/// fcitx5's profile: one group, its keyboard German.
const PROFILE: &str = "[Groups/0]\nName=Default\nDefault Layout=de\nDefaultIM=keyboard-de\n\n\
                       [Groups/0/Items/0]\nName=keyboard-de\nLayout=\n\n[GroupOrder]\n0=Default\n";

/// fcitx5's profile of two keyboards, German and US, the US one in use:
/// its trigger key, Ctrl+Space, switches between them, as it switches a
/// CJK engine on and off.
const PROFILE_SWITCHED: &str = "[Groups/0]\nName=Default\nDefault Layout=de\nDefaultIM=keyboard-us\n\n\
                                [Groups/0/Items/0]\nName=keyboard-de\nLayout=\n\n\
                                [Groups/0/Items/1]\nName=keyboard-us\nLayout=\n\n[GroupOrder]\n0=Default\n";

/// fcitx5 started over `socket`, its standard input, with `home` its home,
/// `profile` its profile and its log `home/fcitx5.log`, for `lives` at the
/// most: Debian's, laid over the machine's in namespaces of the test's own
/// (decision 0077), its Wayland front end and its keyboard engine and
/// nothing else.
fn fcitx5_started(
    socket: UnixStream,
    home: &Path,
    profile: &str,
    lives: Timeout,
) -> std::process::Child {
    let environment = std::env::var_os(atomos_testkit::oracle::ENVIRONMENT)
        .map_or_else(PathBuf::new, PathBuf::from);
    assert!(
        environment.join("usr/bin/fcitx5").is_file(),
        "fcitx5 is not in the pinned environment {}: name its package in \
         ci/oracles/packages, and run `cargo xtask oracles pin`",
        environment.display()
    );
    std::fs::create_dir_all(home.join("config/fcitx5")).expect("its configuration");
    std::fs::write(home.join("config/fcitx5/profile"), profile).expect("its profile");
    let script = format!(
        "{}; exec fcitx5 --disable=all --enable=wayland,waylandim,keyboard",
        atomos_testkit::oracle::laid_over()
    );
    // It runs within its category's bound, the namespaces' first process
    // ended with it.
    let bound = lives.duration().as_secs().to_string();
    atomos_testkit::run::command("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--mount",
            "--net",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "timeout",
            &bound,
            "sh",
            "-c",
            &script,
        ])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C.UTF-8")
        .env("WAYLAND_SOCKET", "0")
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_DATA_HOME", home.join("data"))
        .env("XDG_RUNTIME_DIR", home)
        .stdin(Stdio::from(OwnedFd::from(socket)))
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(home.join("fcitx5.log")).expect("fcitx5's log"))
        .spawn()
        .expect("unshare runs: util-linux's, which every Debian machine has")
}

/// The world turned until `until` holds of its compositor, or fcitx5's
/// bound has passed and the test fails with what fcitx5 said.
fn turned_until_answered(world: &mut World<Typist>, home: &Path, until: &dyn Fn(&Typist) -> bool) {
    assert!(
        turned_until(world, Timeout::Start.duration(), until).is_some(),
        "fcitx5 did not answer; it said:\n{}",
        std::fs::read_to_string(home.join("fcitx5.log")).unwrap_or_default()
    );
}

/// The world turned until `until` holds of its compositor, or `bound` has
/// passed: how long it took, to the turn, where it came to hold.
fn turned_until(
    world: &mut World<Typist>,
    bound: std::time::Duration,
    until: &dyn Fn(&Typist) -> bool,
) -> Option<std::time::Duration> {
    let started = std::time::Instant::now();
    while !until(&world.server) {
        if started.elapsed() >= bound {
            return None;
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): fcitx5's answer, the world turned every 10 ms; the event it should wait on instead: the world's display socket readable, polled with the remaining bound"
        )]
        std::thread::sleep(std::time::Duration::from_millis(10));
        world.pump();
    }
    Some(started.elapsed())
}

/// What fcitx5 has sent the compositor in all: its commits, and the keys
/// and modifiers it typed back.
fn answers(server: &Typist) -> usize {
    server.sent.len() + server.keys.len() + server.modifiers.len()
}

/// fcitx5 started over a world of a German keyboard, its home `home` and
/// its profile `profile`, living for `lives` at the most, active for a
/// field and holding the keyboard.
fn fcitx5_holding_the_keyboard(
    home: &Path,
    profile: &str,
    lives: Timeout,
) -> (World<Typist>, std::process::Child) {
    let mut world = World::<Typist>::served_by(|handle| Typist::keyed(handle, &german_keymap()));
    let socket = world.input_method_socket();
    let fcitx5 = fcitx5_started(socket, home, profile, lives);
    // It comes, and takes the keyboard once its field is active.
    turned_until_answered(&mut world, home, &|server| server.arrived == 1);
    world.server.input_method.activate(&TextState {
        enabled: true,
        ..TextState::default()
    });
    turned_until_answered(&mut world, home, &|server| server.grabbed == 1);
    (world, fcitx5)
}

#[test]
#[ignore = "a measurement: run it with --ignored when the compositor's bound on an input method's answer is asked again, ATOMOS_ORACLES naming the pinned environment (measurement 0442)"]
fn fcitx5_answers_each_press_it_is_handed_and_how_soon() {
    const ROUNDS: usize = 50;
    let home = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("fcitx5's home");
    let (mut world, mut fcitx5) = fcitx5_holding_the_keyboard(home.path(), PROFILE, Timeout::Start);
    // Each key of TYPED pressed alone, the world turned until fcitx5
    // answers -- any request -- or an answer's bound has passed; its
    // release then, and where fcitx5 typed the press back, the world
    // turned until the release is typed back too, so that no answer is
    // counted twice.
    let mut times: Vec<(u32, Option<std::time::Duration>)> = Vec::new();
    let mut time = 0;
    for _ in 0..ROUNDS {
        for key in TYPED {
            let before = answers(&world.server);
            time += 10;
            let _ = world.server.input_method.key(time, key, true);
            world.pump();
            let took = turned_until(&mut world, Timeout::Answer.duration(), &|server| {
                answers(server) > before
            });
            times.push((key, took));
            let typed_back = world.server.keys.last().map(|&(_, last, _)| last) == Some(key);
            time += 10;
            let _ = world.server.input_method.key(time, key, false);
            world.pump();
            if typed_back {
                turned_until_answered(&mut world, home.path(), &|server| {
                    server
                        .keys
                        .last()
                        .map(|&(_, last, pressed)| (last, pressed))
                        == Some((key, false))
                });
            }
        }
    }
    let _ = fcitx5.kill();
    let _ = fcitx5.wait();
    let keys: std::collections::BTreeSet<u32> = TYPED.into_iter().collect();
    for key in keys {
        let pressed = times.iter().filter(|(of, _)| *of == key).count();
        let mut answered: Vec<_> = times
            .iter()
            .filter(|(of, _)| *of == key)
            .filter_map(|(_, took)| *took)
            .collect();
        answered.sort_unstable();
        println!(
            "key {key}: {} of {pressed} presses answered; median {:?}, slowest {:?}",
            answered.len(),
            answered.get(answered.len() / 2),
            answered.last()
        );
    }
    assert_eq!(times.len(), ROUNDS * TYPED.len());
}

#[test]
#[ignore = "a measurement: run it with --ignored when the compositor's watchdog over the input method is asked again, ATOMOS_ORACLES naming the pinned environment (measurement 0442)"]
fn fcitx5_s_answer_to_its_trigger_key_and_the_time_it_types_a_key_back_with() {
    const ROUNDS: usize = 10;
    /// Control's modifier in the German keymap.
    const CONTROL: u32 = 4;
    let home = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("fcitx5's home");
    let (mut world, mut fcitx5) =
        fcitx5_holding_the_keyboard(home.path(), PROFILE_SWITCHED, Timeout::Scenario);
    let mut time = 0;
    // Each round: Control pressed, its modifiers told; Space pressed with
    // Control held -- fcitx5's trigger key --, and an answer to it waited
    // for: a commit, or Space typed back (what fcitx5 answers Control with,
    // Control typed back or its modifiers, is no answer to Space); both
    // let go; then A pressed and released, each typed back, and the time
    // of each typed-back key compared with the time it was handed with.
    let mut triggers: Vec<Option<std::time::Duration>> = Vec::new();
    let mut by: Vec<(usize, usize, usize)> = Vec::new();
    let mut handed_times = 0;
    let mut typed_back = 0;
    let spaces = |server: &Typist| server.keys.iter().filter(|&&(_, key, _)| key == 57).count();
    for _ in 0..ROUNDS {
        time += 10;
        let _ = world.server.input_method.key(time, 29, true);
        world.server.input_method.modifiers(Modifiers {
            depressed: CONTROL,
            ..Modifiers::default()
        });
        world.pump();
        let (sent, typed, modifiers) = (
            world.server.sent.len(),
            spaces(&world.server),
            world.server.modifiers.len(),
        );
        time += 10;
        let _ = world.server.input_method.key(time, 57, true);
        world.pump();
        triggers.push(turned_until(
            &mut world,
            Timeout::Answer.duration(),
            &|server| server.sent.len() > sent || spaces(server) > typed,
        ));
        by.push((
            world.server.sent.len() - sent,
            spaces(&world.server) - typed,
            world.server.modifiers.len() - modifiers,
        ));
        for code in [57, 29] {
            time += 10;
            let _ = world.server.input_method.key(time, code, false);
        }
        world.server.input_method.modifiers(Modifiers::default());
        world.pump();
        for pressed in [true, false] {
            let before = world.server.keys.len();
            time += 10;
            let _ = world.server.input_method.key(time, 30, pressed);
            world.pump();
            turned_until_answered(&mut world, home.path(), &|server| {
                server
                    .keys
                    .iter()
                    .skip(before)
                    .any(|&(_, key, state)| (key, state) == (30, pressed))
            });
            typed_back += 1;
            handed_times += usize::from(
                world
                    .server
                    .keys
                    .iter()
                    .skip(before)
                    .any(|&(at, key, state)| (at, key, state) == (time, 30, pressed)),
            );
        }
    }
    let _ = fcitx5.kill();
    let _ = fcitx5.wait();
    let mut answered: Vec<_> = triggers.iter().filter_map(|took| *took).collect();
    answered.sort_unstable();
    println!(
        "trigger key Ctrl+Space: {} of {} presses answered within {:?}; median {:?}, slowest {:?}",
        answered.len(),
        triggers.len(),
        Timeout::Answer.duration(),
        answered.get(answered.len() / 2),
        answered.last()
    );
    println!(
        "trigger key Ctrl+Space: answered by (commits, Space typed back, modifiers said meanwhile) {by:?}"
    );
    println!("A typed back: {handed_times} of {typed_back} keys with the time they were handed");
    assert_eq!(triggers.len(), ROUNDS);
}

#[test]
#[ignore = "an oracle: needs the pinned fcitx5, and unshare, and the mechanism stage runs it"]
fn fcitx5_composes_dead_keys_and_a_compose_sequence_over_the_input_method() {
    let home = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("fcitx5's home");
    let (mut world, mut fcitx5) = fcitx5_holding_the_keyboard(home.path(), PROFILE, Timeout::Start);
    // Each key pressed and released well within the keyboard's repeat
    // delay: fcitx5 repeats a key it holds itself.
    let mut time = 0;
    for key in TYPED {
        for pressed in [true, false] {
            time += 10;
            let _ = world.server.input_method.key(time, key, pressed);
            world.pump();
        }
    }
    let commits = |server: &Typist| {
        server
            .sent
            .iter()
            .filter(|sent| sent.commit.is_some())
            .count()
    };
    turned_until_answered(&mut world, home.path(), &|server| {
        commits(server) == 3 && server.keys.len() >= 4
    });
    let _ = fcitx5.kill();
    let _ = fcitx5.wait();
    // What composes nothing comes back through its virtual keyboard, of the
    // seat's keymap; a key it composed with -- its release too -- does not.
    assert_eq!(world.server.refused, 0);
    let keys: Vec<_> = world
        .server
        .keys
        .iter()
        .map(|&(_, key, pressed)| (key, pressed))
        .collect();
    assert_eq!(keys, [(30, true), (30, false), (40, true), (40, false)]);
    // And what it composed is committed, a dead key's preedit first.
    let committed: Vec<_> = world
        .server
        .sent
        .iter()
        .filter_map(|sent| sent.commit.as_ref().map(WireString::as_str))
        .collect();
    // An e with a circumflex, an a with an acute, and the ligature ae.
    assert_eq!(committed, ["\u{ea}", "\u{e1}", "\u{e6}"]);
    assert!(world.server.sent.iter().any(|sent| {
        sent.preedit
            .as_ref()
            .is_some_and(|preedit| preedit.text() == "^")
    }));
}

// SPDX-License-Identifier: Apache-2.0

//! Text input over a real socket (decision 0222 as amended, decision 0303):
//! the text inputs' focus, the state the compositor reads -- whether a
//! field is enabled, and what it takes -- at either version served and
//! what version 2 adds, the bound of a client's text inputs, and that no
//! global of an input method or a virtual keyboard is offered.

mod common;

use atomos_wayland::text_input::{TextInputData, TextState};
use atomos_wayland_protocols::text_input::client::zwp_text_input_v3::{
    self, ChangeCause, ContentHint, ContentPurpose, ZwpTextInputV3,
};
use atomos_wayland_protocols::text_input::server::zwp_text_input_v3::ZwpTextInputV3 as ServerTextInput;
use atomos_wayland_server::Resource;
use wayland_client::Proxy;

use common::World;
use common::client::Event;
use common::typist::{Field, Typist};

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

/// What the compositor read of `input` at its last commit.
fn committed_state(world: &World<Typist>, field: &Field, input: &ZwpTextInputV3) -> TextState {
    server_side(world, field, input)
        .data::<TextInputData>()
        .expect("its data")
        .current()
}

/// `input`, as the server holds it.
fn server_side(world: &World<Typist>, field: &Field, input: &ZwpTextInputV3) -> ServerTextInput {
    field
        .neighbour
        .client
        .object_from_protocol_id(&world.handle(), input.id().protocol_id())
        .expect("the server holds the text input")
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

/// Verifies: decision 0303, item 7 (what a field says of itself is read
/// at its commit). Technique: state transition -- set, committed, enabled
/// anew, disabled. Oracle: specification (`zwp_text_input_v3`'s
/// double-buffered state).
#[test]
fn a_committed_state_is_what_the_compositor_reads_and_enable_begins_it_anew() {
    let mut world = World::<Typist>::served();
    let mut field = world.field(true);
    let input = field.input.clone();
    input.enable();
    // What only an input method reads is taken, and kept nowhere.
    input.set_surrounding_text(common::wire("Gr\u{fc}\u{df}e"), 4, 2);
    input.set_text_change_cause(ChangeCause::Other);
    input.set_content_type(ContentHint::HIDDEN_TEXT, ContentPurpose::Password);
    input.set_cursor_rectangle(10, 20, 2, 16);
    // Nothing applies before the commit.
    let _ = field.heard(&mut world);
    assert!(world.server.text_input.active().is_none());
    assert_eq!(
        committed_state(&world, &field, &input),
        TextState::default()
    );
    input.commit();
    let _ = field.heard(&mut world);
    let state = committed_state(&world, &field, &input);
    assert!(state.enabled);
    assert_eq!(state.hint.bits(), ContentHint::HIDDEN_TEXT.bits());
    assert_eq!(u32::from(state.purpose), ContentPurpose::Password as u32);
    assert!(state.is_sensitive());
    assert_eq!(
        world.server.text_input.active(),
        Some(server_side(&world, &field, &input))
    );
    // The manager destroyed, the text input it made goes on.
    field.manager.destroy();
    // Enabled again, the field's state begins anew: a normal field.
    input.enable();
    input.commit();
    let _ = field.heard(&mut world);
    assert_eq!(
        committed_state(&world, &field, &input),
        TextState {
            enabled: true,
            ..TextState::default()
        }
    );
    input.disable();
    input.commit();
    let _ = field.heard(&mut world);
    assert_eq!(world.server.text_input.active(), None);
    // The client is sent no text, and no `done`: there is no input method.
    input.destroy();
    let heard = text_events(field.heard(&mut world));
    assert!(heard.is_empty(), "{heard:?}");
    world.assert_neighbour_served(&mut field.neighbour);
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
    second.set_content_type(ContentHint::SENSITIVE_DATA, ContentPurpose::Normal);
    second.commit();
    let _ = field.heard(&mut world);
    // The second's enable is passed over, the rest of what it committed
    // kept; the first takes text.
    let active = world.server.text_input.active().expect("an active field");
    assert_eq!(active.id().protocol_id(), field.input.id().protocol_id());
    let state = committed_state(&world, &field, &second);
    assert!(!state.enabled);
    assert!(state.is_sensitive());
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
fn a_text_input_that_left_takes_no_text_until_enabled_again() {
    let mut world = World::<Typist>::served();
    let mut field = world.field(true);
    let surface = field.surface_on_server.clone();
    field.input.enable();
    field.input.commit();
    let _ = field.heard(&mut world);
    let input = world.server.text_input.active().expect("an active field");
    // Left, the field is disabled, and a commit off any surface applies
    // nothing.
    world.focus(None);
    assert_eq!(world.server.text_input.active(), None);
    assert!(!committed_state(&world, &field, &field.input).enabled);
    field.input.enable();
    field.input.commit();
    let _ = field.heard(&mut world);
    assert!(!committed_state(&world, &field, &field.input).enabled);
    // Entered again, the enable it sent off the surface was passed over:
    // the field is the active one once it enables itself anew.
    world.focus(Some(&surface));
    field.input.commit();
    let _ = field.heard(&mut world);
    assert_eq!(world.server.text_input.active(), None);
    field.input.enable();
    field.input.commit();
    let _ = field.heard(&mut world);
    assert_eq!(world.server.text_input.active(), Some(input));
}

/// `numbers` as an array on the wire: each in this machine's order.
fn actions_array(numbers: &[u32]) -> Vec<u8> {
    numbers
        .iter()
        .flat_map(|number| number.to_ne_bytes())
        .collect()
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
        field.surface.commit();
        let heard = text_events(field.heard(&mut world));
        world.assert_neighbour_served(&mut field.neighbour);
        let state = committed_state(&world, &field, &input);
        let hint = if version == 2 {
            0x1c00
        } else {
            ContentHint::SPELLCHECK.bits()
        };
        assert_eq!(state.hint.bits(), hint, "version {version}");
        assert!(state.enabled && !state.is_sensitive(), "version {version}");
        // No text is sent at either version, and no event version 2 adds:
        // there is no input method, and no panel.
        assert!(heard.is_empty(), "version {version}: {heard:?}");
    }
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
                "invalid method {opcode} (since 1 < 2), object zwp_text_input_v3#{}",
                field.input.id().protocol_id()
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
    assert_eq!(
        committed_state(&world, &field, &field.input),
        TextState::default()
    );
}

/// Verifies: D-20261227-2016 and D-20261227-2253-8 (no input method and
/// no screen keyboard in 1.0). Technique: equivalence partitioning -- a
/// field's client of either version. Oracle: the registry's globals: none
/// of `zwp_input_method_manager_v2` or `zwp_virtual_keyboard_manager_v1`,
/// whose protocols are not served, and the client served on.
#[test]
fn no_global_of_an_input_method_or_a_virtual_keyboard_is_offered() {
    for version in [1, 2] {
        let mut world = World::<Typist>::served();
        let mut field = world.field_of_version(true, version);
        let seen = field.interfaces_seen();
        assert!(
            seen.iter()
                .any(|interface| interface == "zwp_text_input_manager_v3")
        );
        for removed in [
            "zwp_input_method_manager_v2",
            "zwp_virtual_keyboard_manager_v1",
        ] {
            assert!(
                !seen.iter().any(|interface| interface == removed),
                "{removed}"
            );
        }
        world.assert_neighbour_served(&mut field.neighbour);
    }
}

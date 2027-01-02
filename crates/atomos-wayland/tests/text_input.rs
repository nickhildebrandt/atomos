// SPDX-License-Identifier: Apache-2.0

//! Text input over a real socket (decision 0222 as amended, decision 0303):
//! the text inputs' focus, the state the compositor reads -- whether a
//! field is enabled, and what it takes -- and the bound of a client's text
//! inputs.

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
    assert_eq!(error.message, "at most 16 text inputs of one client");
}

/// Verifies: R22.33. Technique: state-transition. Oracle: specification
/// (`quota::TEXT_INPUTS`, each text input counted while it lives).
///
/// A text input destroyed gives its place under the bound back: at the
/// bound, one destroyed and one made again, the client is served.
#[test]
fn a_destroyed_text_input_gives_its_place_under_the_bound_back() {
    let mut world = World::<Typist>::served();
    let mut field = world.field(false);
    let inputs: Vec<_> = (1..atomos_wayland::quota::TEXT_INPUTS)
        .map(|_| {
            field
                .manager
                .get_text_input(&field.seat, &field.queue(), ())
        })
        .collect();
    world.assert_neighbour_served(&mut field.neighbour);
    inputs[0].destroy();
    let _again = field
        .manager
        .get_text_input(&field.seat, &field.queue(), ());
    let _ = field.heard(&mut world);
    world.assert_neighbour_served(&mut field.neighbour);
    assert!(field.connection().protocol_error().is_none());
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

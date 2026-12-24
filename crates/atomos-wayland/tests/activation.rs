// SPDX-License-Identifier: Apache-2.0

//! `xdg_activation_v1` over a socket pair: a token asked for, answered and
//! handed back; what the compositor is told of each; a token refused, used
//! twice, too old, or forgotten past its bounds; and the protocol's one
//! error.

mod common;

use atomos_wayland::access::Access;
use atomos_wayland::activation::{TOKEN_LIFETIME_US, Token, TokenData};
use atomos_wayland::quota;
use atomos_wayland::serial::Serial;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface as ServerSurface;
use atomos_wayland_protocols::xdg_activation::client::xdg_activation_token_v1::XdgActivationTokenV1;
use atomos_wayland_protocols::xdg_activation::client::xdg_activation_v1::XdgActivationV1;

use common::World;
use common::client::Event;

/// The token each `done` the client heard carried, in order.
fn tokens(events: Vec<Event>) -> Vec<String> {
    events
        .into_iter()
        .filter_map(|event| match event {
            Event::ActivationToken(_, token) => Some(token),
            _ => None,
        })
        .collect()
}

/// A token asked for with nothing said of it, and the token answered.
fn asked(world: &mut World, activation: &XdgActivationV1) -> String {
    let request = activation.get_activation_token(&world.queue(), ());
    request.commit();
    let mut answered = tokens(world.heard());
    assert_eq!(answered.len(), 1);
    answered.remove(0)
}

#[test]
fn a_token_is_answered_with_what_it_was_asked_for_and_handed_back_once() {
    let mut world = World::new();
    let activation: XdgActivationV1 = world.bind(1);
    let surface = world.surface();
    let request = activation.get_activation_token(&world.queue(), ());
    request.set_serial(7, &world.seat);
    request.set_app_id(common::wire("de.ts13.atomos.TextEditor"));
    request.set_surface(&surface);
    request.commit();
    let answered = tokens(world.heard());
    assert_eq!(answered.len(), 1);
    let token = &answered[0];
    assert_eq!(token.len(), 32);
    assert!(Token::read(token).is_some(), "{token} is no token");
    let asked = world
        .server
        .token_requests
        .last()
        .expect("the request told");
    assert_eq!(
        asked.serial.as_ref().map(|(serial, _)| *serial),
        Some(Serial::from(7))
    );
    assert_eq!(asked.app_id.as_deref(), Some("de.ts13.atomos.TextEditor"));
    let on_server: ServerSurface = world.on_server(&surface);
    assert_eq!(asked.surface.as_ref(), Some(&on_server));
    assert_eq!(asked.access, Access::Public);
    assert_eq!(asked.client, Some(world.client.id()));
    assert_eq!(asked.created_us, world.server.now_us);
    assert_eq!(world.server.activation.held(world.server.now_us), 1);
    // A token handed out outlives its request object.
    request.destroy();
    let shown = world.surface();
    activation.activate(common::wire(token), &shown);
    world.assert_served();
    let (data, activated) = world.server.activations.last().expect("an activation");
    assert_eq!(data.app_id.as_deref(), Some("de.ts13.atomos.TextEditor"));
    assert_eq!(activated, &world.on_server::<ServerSurface>(&shown));
    // Used once, it is gone.
    activation.activate(common::wire(token), &shown);
    world.assert_served();
    assert_eq!(world.server.activations.len(), 1);
    assert_eq!(world.server.activation.held(world.server.now_us), 0);
}

#[test]
fn a_token_refused_looks_like_one_and_activates_nothing() {
    let mut world = World::new();
    let activation: XdgActivationV1 = world.bind(1);
    world.server.grant_tokens = false;
    let token = asked(&mut world, &activation);
    assert!(Token::read(&token).is_some(), "a refusal must not show");
    assert_eq!(world.server.activation.held(world.server.now_us), 0);
    let surface = world.surface();
    activation.activate(common::wire(&token), &surface);
    world.assert_served();
    assert!(world.server.activations.is_empty());
}

#[test]
fn an_unknown_or_malformed_token_is_ignored() {
    let mut world = World::new();
    let activation: XdgActivationV1 = world.bind(1);
    let surface = world.surface();
    for token in ["", "not a token", "00000000000000000000000000000000"] {
        activation.activate(common::wire(token), &surface);
    }
    world.assert_served();
    assert!(world.server.activations.is_empty());
}

#[test]
fn a_token_lives_its_lifetime_and_not_a_microsecond_more() {
    let mut world = World::new();
    let activation: XdgActivationV1 = world.bind(1);
    let surface = world.surface();
    let kept = asked(&mut world, &activation);
    let late = asked(&mut world, &activation);
    world.server.now_us += TOKEN_LIFETIME_US;
    activation.activate(common::wire(&kept), &surface);
    world.assert_served();
    assert_eq!(world.server.activations.len(), 1, "at its last microsecond");
    world.server.now_us += 1;
    assert_eq!(world.server.activation.held(world.server.now_us), 0);
    activation.activate(common::wire(&late), &surface);
    world.assert_served();
    assert_eq!(world.server.activations.len(), 1, "a token too old");
}

#[test]
fn a_request_changed_or_committed_after_its_commit_is_already_used() {
    for change in 0..4 {
        let mut world = World::new();
        let activation: XdgActivationV1 = world.bind(1);
        let surface = world.surface();
        let request: XdgActivationTokenV1 = activation.get_activation_token(&world.queue(), ());
        request.commit();
        match change {
            0 => request.set_serial(1, &world.seat),
            1 => request.set_app_id(common::wire("de.ts13.atomos.Calculator")),
            2 => request.set_surface(&surface),
            _ => request.commit(),
        }
        world.assert_refused("xdg_activation_token_v1", 0);
    }
}

#[test]
fn an_application_id_too_long_to_name_an_app_is_not_kept() {
    let mut world = World::new();
    let activation: XdgActivationV1 = world.bind(1);
    let request = activation.get_activation_token(&world.queue(), ());
    request.set_app_id(common::wire(&"a".repeat(quota::APP_ID_BYTES + 1)));
    request.commit();
    world.assert_served();
    assert_eq!(world.server.token_requests[0].app_id, None);
    let request = activation.get_activation_token(&world.queue(), ());
    request.set_app_id(common::wire(&"a".repeat(quota::APP_ID_BYTES)));
    request.commit();
    world.assert_served();
    assert_eq!(
        world.server.token_requests[1]
            .app_id
            .as_ref()
            .map(String::len),
        Some(quota::APP_ID_BYTES)
    );
}

#[test]
fn a_client_past_its_bound_ends_its_own_oldest_token() {
    let mut world = World::new();
    let activation: XdgActivationV1 = world.bind(1);
    let surface = world.surface();
    let made: Vec<String> = (0..=quota::ACTIVATION_TOKENS_PER_CLIENT)
        .map(|_| asked(&mut world, &activation))
        .collect();
    assert_eq!(
        world.server.activation.held(world.server.now_us),
        quota::ACTIVATION_TOKENS_PER_CLIENT
    );
    // The compositor's own tokens are no client's, and end none of the
    // client's.
    let own = world
        .server
        .activation
        .mint(TokenData {
            serial: None,
            app_id: Some("de.ts13.atomos.Clocks".to_owned()),
            surface: None,
            access: Access::Public,
            client: None,
            created_us: world.server.now_us,
        })
        .expect("a token of the compositor's own");
    activation.activate(common::wire(&made[0]), &surface);
    activation.activate(common::wire(&made[1]), &surface);
    activation.activate(common::wire(&own), &surface);
    world.assert_served();
    let activated: Vec<Option<String>> = world
        .server
        .activations
        .iter()
        .map(|(data, _)| data.app_id.clone())
        .collect();
    assert_eq!(activated, [None, Some("de.ts13.atomos.Clocks".to_owned())]);
    // The client's second token was the one handed back.
    assert_eq!(
        world.server.activations[0].0.client,
        Some(world.client.id())
    );
}

#[test]
fn the_compositor_holds_at_most_its_bound_and_forgets_the_oldest() {
    let mut world = World::new();
    let now_us = world.server.now_us;
    let own = |app: usize| TokenData {
        serial: None,
        app_id: Some(format!("de.ts13.atomos.App{app}")),
        surface: None,
        access: Access::Public,
        client: None,
        created_us: now_us,
    };
    let made: Vec<String> = (0..=quota::ACTIVATION_TOKENS)
        .map(|app| world.server.activation.mint(own(app)).expect("a token"))
        .collect();
    assert_eq!(
        world.server.activation.held(now_us),
        quota::ACTIVATION_TOKENS
    );
    assert!(world.server.activation.take(&made[0], now_us).is_none());
    let second = world
        .server
        .activation
        .take(&made[1], now_us)
        .expect("the second token held");
    assert_eq!(second.app_id.as_deref(), Some("de.ts13.atomos.App1"));
    // Tokens too old are forgotten as a new one is made.
    let later = now_us + TOKEN_LIFETIME_US + 1;
    let _fresh = world.server.activation.mint(TokenData {
        created_us: later,
        ..own(0)
    });
    assert_eq!(world.server.activation.held(later), 1);
}

#[test]
fn the_global_and_its_destruction_leave_the_tokens_asked_for() {
    let mut world = World::new();
    let activation: XdgActivationV1 = world.bind(1);
    let token = asked(&mut world, &activation);
    activation.destroy();
    world.assert_served();
    let again: XdgActivationV1 = world.bind(1);
    let surface = world.surface();
    again.activate(common::wire(&token), &surface);
    world.assert_served();
    assert_eq!(world.server.activations.len(), 1);
    assert!(
        world
            .heard
            .globals
            .iter()
            .any(|announced| announced.interface == "xdg_activation_v1" && announced.version == 1)
    );
    assert_ne!(
        world.server.activation.global(),
        world.server.compositor.compositor_global()
    );
}

// SPDX-License-Identifier: Apache-2.0

//! `xdg_activation_v1` over a socket pair: a token asked for, answered and
//! handed back; what the compositor is told of each; a token refused, used
//! twice, too old, or forgotten past its bounds; and the protocol's one
//! error.

mod common;

use atomos_wayland::access::{Access, SandboxIdentity};
use atomos_wayland::activation::{TOKEN_LIFETIME_US, Token, TokenData};
use atomos_wayland::clients::connections::Holder;
use atomos_wayland::quota;
use atomos_wayland::serial::Serial;
use atomos_wayland_protocols::role::ShellRole;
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
    world.server.inputs = 41;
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
    // Stamped with the person's presses so far, which the compositor
    // reads again as the token is used.
    assert_eq!(asked.inputs, 41);
    assert_eq!(world.server.activation.held(world.server.now_us), 1);
    // A token handed out outlives its request object.
    request.destroy();
    let shown = world.surface();
    activation.activate(common::wire(token), &shown);
    world.assert_served();
    let (data, activated) = world.server.activations.last().expect("an activation");
    assert_eq!(data.app_id.as_deref(), Some("de.ts13.atomos.TextEditor"));
    assert_eq!(data.inputs, 41);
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
    world.server.tokens = atomos_wayland_harness::Grants::Nothing;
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

/// A token of `holder`'s, of the app `app`, made at `now_us`; `None` for the
/// compositor's own.
fn of(holder: Option<Holder>, app: usize, now_us: i64) -> TokenData {
    TokenData {
        serial: None,
        app_id: Some(format!("de.ts13.atomos.App{app}")),
        surface: None,
        access: Access::Public,
        client: None,
        holder,
        created_us: now_us,
        inputs: 0,
    }
}

/// The sandboxed app's instance `instance`: a holder of its own.
fn instance(instance: usize) -> Holder {
    Holder::Sandbox(SandboxIdentity {
        engine: Some("flatpak".to_owned()),
        app_id: Some("org.example.App".to_owned()),
        instance_id: Some(format!("{instance}")),
    })
}

/// Verifies: R22.33. Technique: state transition. Oracle: the protocol --
/// a token outlives its client -- and the bound per process.
#[test]
fn a_process_past_its_bound_ends_its_own_oldest_token_however_many_connections_it_asks_through() {
    let mut world = World::new();
    let activation: XdgActivationV1 = world.bind(1);
    let surface = world.surface();
    // The launcher's token, asked for before the app floods.
    let launcher = Some(Holder::Role(ShellRole::Overview));
    let shells = world
        .server
        .activation
        .mint(of(launcher, 0, world.server.now_us))
        .expect("the launcher's token");
    // One process asks through nine connections, its bound through each:
    // nine times the bound, more than the compositor holds in all.
    let mut made: Vec<String> = (0..quota::ACTIVATION_TOKENS_PER_PROCESS)
        .map(|_| asked(&mut world, &activation))
        .collect();
    let mut last = None;
    for _ in 1..9 {
        let mut seated = world.seated_neighbour();
        last = Some(seated.neighbour.client.id());
        let theirs: XdgActivationV1 = world.neighbour_bind(&mut seated, 1);
        for _ in 0..quota::ACTIVATION_TOKENS_PER_PROCESS {
            theirs
                .get_activation_token(&seated.neighbour.queue(), ())
                .commit();
        }
        made.extend(tokens(world.neighbour_heard(&mut seated.neighbour)));
    }
    assert_eq!(made.len(), 9 * quota::ACTIVATION_TOKENS_PER_PROCESS);
    let asked = world.server.token_requests.last().expect("a request told");
    assert_eq!(asked.holder, Some(Holder::Process(None)));
    // Its own bound held, and the launcher's beside it.
    assert_eq!(
        world.server.activation.held(world.server.now_us),
        quota::ACTIVATION_TOKENS_PER_PROCESS + 1
    );
    activation.activate(common::wire(&made[0]), &surface);
    activation.activate(common::wire(&shells), &surface);
    let newest = &made[made.len() - 1];
    activation.activate(common::wire(newest), &surface);
    world.assert_served();
    let activated: Vec<Option<String>> = world
        .server
        .activations
        .iter()
        .map(|(data, _)| data.app_id.clone())
        .collect();
    // Its first token forgotten, the launcher's and its newest used: the
    // newest asked through the last connection.
    assert_eq!(activated, [Some("de.ts13.atomos.App0".to_owned()), None]);
    assert_eq!(world.server.activations[1].0.client, last);
}

/// Verifies: R22.33. Technique: boundary. Oracle: the shares -- the apps
/// together short of the shell's reserve, every asker's tokens its own.
#[test]
fn the_apps_stop_short_of_the_shell_s_reserve_and_an_app_holding_none_is_refused() {
    let mut world = World::new();
    let now_us = world.server.now_us;
    let apps = quota::ACTIVATION_TOKENS - quota::ROLE_ACTIVATION_TOKENS;
    let instances = apps / quota::ACTIVATION_TOKENS_PER_PROCESS;
    let mut made = Vec::new();
    for at in 0..instances {
        for app in 0..quota::ACTIVATION_TOKENS_PER_PROCESS {
            made.push(
                world
                    .server
                    .activation
                    .mint(of(Some(instance(at)), app, now_us))
                    .expect("a token within the apps' share"),
            );
        }
    }
    assert_eq!(world.server.activation.held(now_us), apps);
    // The apps' share is full: another instance, holding none, is answered
    // with a token written as any, and never held.
    let refused = world
        .server
        .activation
        .mint(of(Some(instance(instances)), 0, now_us))
        .expect("an answer");
    assert!(Token::read(&refused).is_some(), "{refused}");
    assert_eq!(world.server.activation.held(now_us), apps);
    assert!(world.server.activation.take(&refused, now_us).is_none());
    // An instance at the share forgets its own oldest, no other's.
    let again = world
        .server
        .activation
        .mint(of(Some(instance(0)), 99, now_us))
        .expect("a token");
    assert_eq!(world.server.activation.held(now_us), apps);
    assert!(world.server.activation.take(&made[0], now_us).is_none());
    assert!(
        world
            .server
            .activation
            .take(&made[quota::ACTIVATION_TOKENS_PER_PROCESS], now_us)
            .is_some(),
        "another instance's first token kept"
    );
    assert!(world.server.activation.take(&again, now_us).is_some());
    // The shell's role takes the reserve whole, and the compositor's own
    // then forgets none of the apps'.
    let launcher = Holder::Role(ShellRole::Overview);
    let shell: Vec<String> = (0..quota::ROLE_ACTIVATION_TOKENS)
        .map(|app| {
            world
                .server
                .activation
                .mint(of(Some(launcher.clone()), app, now_us))
                .expect("the shell's token")
        })
        .collect();
    assert_eq!(
        world.server.activation.held(now_us),
        quota::ACTIVATION_TOKENS - 2
    );
    let own = world
        .server
        .activation
        .mint(of(None, 0, now_us))
        .expect("the compositor's own");
    assert!(world.server.activation.take(&shell[0], now_us).is_some());
    assert!(world.server.activation.take(&own, now_us).is_some());
}

/// Verifies: R22.33. Technique: boundary. Oracle: specification
/// (`quota::ACTIVATION_TOKENS`: the tokens of every client and the
/// compositor's own together).
///
/// The shell's roles, each at its own bound, fill the whole: an app holding
/// none is refused then as well as another role, though the apps' share is
/// empty.
#[test]
fn the_shell_s_roles_fill_the_whole_and_an_app_is_refused_past_it() {
    let mut world = World::new();
    let now_us = world.server.now_us;
    let roles = quota::ACTIVATION_TOKENS / quota::ACTIVATION_TOKENS_PER_PROCESS;
    for role in &ShellRole::ALL[..roles] {
        for app in 0..quota::ACTIVATION_TOKENS_PER_PROCESS {
            let _held = world
                .server
                .activation
                .mint(of(Some(Holder::Role(*role)), app, now_us));
        }
    }
    assert_eq!(
        world.server.activation.held(now_us),
        quota::ACTIVATION_TOKENS
    );
    for asker in [instance(0), Holder::Role(ShellRole::ALL[roles])] {
        let refused = world
            .server
            .activation
            .mint(of(Some(asker), 0, now_us))
            .expect("an answer");
        assert!(world.server.activation.take(&refused, now_us).is_none());
        assert_eq!(
            world.server.activation.held(now_us),
            quota::ACTIVATION_TOKENS
        );
    }
}

/// Verifies: R22.33. Technique: state-transition. Oracle: specification
/// (`quota::RETAINED_BYTES`: a value a client sizes counted while it is
/// kept).
///
/// The application id a token is asked for is counted as its client's while
/// the request holds it -- its text and the string that holds it, in place
/// of the one set before -- and given back at the commit, which hands it on
/// to the token.
#[test]
fn a_request_s_application_id_is_counted_until_its_commit() {
    let mut world = World::new();
    let activation: XdgActivationV1 = world.bind(1);
    let client = world.client.id();
    let before = world.server.retained.held(&client);
    let string = size_of::<String>();
    let request = activation.get_activation_token(&world.queue(), ());
    request.set_app_id(common::wire("de.ts13.atomos.TextEditor"));
    world.assert_served();
    assert_eq!(
        world.server.retained.held(&client),
        before + string + "de.ts13.atomos.TextEditor".len()
    );
    request.set_app_id(common::wire("de.ts13.atomos.Files"));
    world.assert_served();
    assert_eq!(
        world.server.retained.held(&client),
        before + string + "de.ts13.atomos.Files".len()
    );
    request.commit();
    world.assert_served();
    assert_eq!(world.server.retained.held(&client), before);
    assert_eq!(
        world.server.token_requests[0].app_id.as_deref(),
        Some("de.ts13.atomos.Files")
    );
}

/// Verifies: R22.33. Technique: boundary. Oracle: the bound of one
/// process, which the compositor's own tokens are held to as well.
#[test]
fn the_compositor_holds_its_own_tokens_to_one_process_s_bound_and_forgets_its_oldest() {
    let mut world = World::new();
    let now_us = world.server.now_us;
    let made: Vec<String> = (0..=quota::ACTIVATION_TOKENS_PER_PROCESS)
        .map(|app| {
            world
                .server
                .activation
                .mint(of(None, app, now_us))
                .expect("a token")
        })
        .collect();
    assert_eq!(
        world.server.activation.held(now_us),
        quota::ACTIVATION_TOKENS_PER_PROCESS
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
    let _fresh = world.server.activation.mint(of(None, 0, later));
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

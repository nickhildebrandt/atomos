// SPDX-License-Identifier: Apache-2.0

//! What a session policy of atomos's own does in place of WirePlumber's,
//! against PipeWire's own daemon (`atomos_testkit_oracles::pipewire::daemon`, of
//! the configuration [`POLICY`]): a device a plugin of the daemon's
//! hosts, made through `spa-device-factory` and gone with its proxy or its
//! global; a node's ports laid out, its volumes set and read back, and it
//! suspended; a stream linked to the default sink through `link-factory`,
//! the default said in the `default` metadata the daemon holds, and the
//! stream moved to another sink when its sink goes. No session manager
//! runs beside the daemon: what happens is the test's client's doing
//! alone, and each step's control is the state before it.

mod common;

use std::time::Instant;

use atomos_pipewire::connection::{Connection, Error, Proxy};
use atomos_pipewire::param::{
    Channel, DspFormat, NodeCommand, ParamId, PortConfigMode, Profile, Props, Route, port_config,
};
use atomos_pipewire::pod::{Text, Value};
use atomos_pipewire::properties::Properties;
use atomos_pipewire::protocol::{Direction, Event, Interface, LinkState, NodeState};
use atomos_pipewire::registry::Global;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;
use atomos_testkit_oracles::pipewire::daemon::{Daemon, MANAGER, text};

use common::policy::{Logged, POLICY, Session};

/// The type of the `default` metadata's values: JSON, as `pipewire-pulse`
/// and WirePlumber write them.
const JSON: &str = "Spa:String:JSON";

/// The key the default sink is said by.
const DEFAULT_SINK: &str = "default.audio.sink";

/// `items` as properties.
fn properties(items: &[(&str, &str)]) -> Properties {
    items
        .iter()
        .fold(Properties::new(), |properties, (key, value)| {
            properties.with(text(key), text(value))
        })
}

/// `connection`'s events read until `wanted` finds what it waits for in
/// them or in the registry -- each read waits for the daemon's next
/// event, an answer's timeout at most -- and the daemon's log said where
/// it does not come.
fn until<T>(
    daemon: &dyn Logged,
    connection: &mut Connection,
    what: &str,
    mut wanted: impl FnMut(&Connection, Option<&Event>) -> Option<T>,
) -> T {
    if let Some(found) = wanted(connection, None) {
        return found;
    }
    let deadline = Instant::now() + Timeout::Answer.duration();
    loop {
        let event = connection
            .receive(Timeout::Answer.duration())
            .unwrap_or_else(|error| {
                panic!(
                    "{what}: {}; the daemon said: {}",
                    atomos_error::said(&error),
                    daemon.said()
                )
            });
        if let Some(found) = wanted(connection, event.as_ref()) {
            return found;
        }
        assert!(
            event.is_some() && Instant::now() < deadline,
            "{what} did not come in time; the daemon said: {}",
            daemon.said()
        );
    }
}

/// A call's `error`, said with what `daemon` logged, ending the test.
fn failed(daemon: &dyn Logged, error: &Error) -> ! {
    panic!(
        "{}; the daemon said: {}",
        atomos_error::said(error),
        daemon.said()
    )
}

/// The globals of `interface` whose property `key` is `value`.
fn globals_where<'a>(
    connection: &'a Connection,
    interface: Interface,
    key: &'a str,
    value: &'a str,
) -> impl Iterator<Item = &'a Global> {
    connection
        .registry()
        .of(interface)
        .filter(move |global| global.properties.get(key) == Some(&text(value)))
}

/// A sink of SPA's null sink in SPA's converter, named `name`, made by
/// `policy` through the `adapter` factory: its ports laid out by the
/// policy where `ported` -- an input and a monitor output for each of its
/// two channels --, as a policy lays out a card's.
fn sink(policy: &mut Connection, name: &str, ported: bool) -> Proxy {
    let made = policy
        .create_object(
            &text("adapter"),
            Interface::Node,
            &properties(&[
                ("factory.name", "support.null-audio-sink"),
                ("node.name", name),
                ("media.class", "Audio/Sink"),
                ("audio.position", "[ FL FR ]"),
            ]),
            Timeout::Answer.duration(),
        )
        .unwrap_or_else(|error| panic!("the sink {name}: {}", atomos_error::said(&error)));
    if ported {
        policy
            .set_param(
                &made,
                ParamId::PortConfig.number(),
                &stereo(),
                Timeout::Answer.duration(),
            )
            .unwrap_or_else(|error| panic!("the sink {name}: {}", atomos_error::said(&error)));
    }
    made
}

/// The port configuration of a stereo sink: a port of planar floats for
/// each channel, with its monitor.
fn stereo() -> atomos_pipewire::pod::Value {
    port_config(
        Direction::Input,
        PortConfigMode::Dsp,
        true,
        Some(&DspFormat {
            rate: 48_000,
            positions: vec![Channel::FrontLeft, Channel::FrontRight],
        }),
    )
}

/// The ports of the node `node` of `direction` -- its monitors' alone
/// where `monitor`, else none of them -- each with its channel.
fn ports(
    connection: &Connection,
    node: u32,
    direction: Direction,
    monitor: bool,
) -> Vec<(u32, Option<Text>)> {
    let word = match direction {
        Direction::Input => "in",
        Direction::Output => "out",
    };
    connection
        .registry()
        .of(Interface::Port)
        .filter(|port| {
            port.properties.get("node.id") == Some(&text(&node.to_string()))
                && port.properties.get("port.direction") == Some(&text(word))
                && (port.properties.get("port.monitor") == Some(&text("true"))) == monitor
        })
        .map(|port| (port.id, port.properties.get("audio.channel").cloned()))
        .collect()
}

/// `node`'s ports of `direction` (monitors where `monitor`), waited for
/// until there are `count`.
fn ported(
    daemon: &dyn Logged,
    policy: &mut Connection,
    node: u32,
    direction: Direction,
    monitor: bool,
    count: usize,
) -> Vec<(u32, Option<Text>)> {
    until(daemon, policy, "a node's ports", |connection, _| {
        let found = ports(connection, node, direction, monitor);
        (found.len() == count).then_some(found)
    })
}

/// The stream's ports `outputs` linked to `input`'s ports `inputs` of
/// the same channel, each by `policy` through `link-factory`, as
/// WirePlumber links a stream to its target -- each link waited for until
/// it carries media or waits for its driver (`Paused`), its format agreed.
fn linked(
    daemon: &dyn Logged,
    policy: &mut Connection,
    (output, outputs): (u32, &[(u32, Option<Text>)]),
    (input, inputs): (u32, &[(u32, Option<Text>)]),
) -> Vec<Proxy> {
    let mut links = Vec::new();
    for (port, channel) in outputs {
        let (to, _) = inputs
            .iter()
            .find(|(_, other)| other == channel)
            .unwrap_or_else(|| panic!("no input of the channel {channel:?} in {inputs:?}"));
        let link = policy
            .create_object(
                &text("link-factory"),
                Interface::Link,
                &properties(&[
                    ("link.output.node", &output.to_string()),
                    ("link.output.port", &port.to_string()),
                    ("link.input.node", &input.to_string()),
                    ("link.input.port", &to.to_string()),
                ]),
                Timeout::Answer.duration(),
            )
            .unwrap_or_else(|error| failed(daemon, &error));
        let global = link.global();
        until(daemon, policy, "the link's state", |_, event| match event {
            Some(Event::LinkInfo(info)) if info.id == global => match &info.state {
                Some(LinkState::Error(said)) => panic!("the link failed: {said:?}"),
                Some(LinkState::Paused | LinkState::Active) => Some(()),
                _ => None,
            },
            _ => None,
        });
        let made = policy.registry().get(global).cloned().expect("its global");
        assert_eq!(
            (
                made.properties.get("link.output.port"),
                made.properties.get("link.input.port")
            ),
            (Some(&text(&port.to_string())), Some(&text(&to.to_string())))
        );
        links.push(link);
    }
    links
}

/// The `default` metadata's value of `key` for the core, as `watcher` was
/// last told it.
fn told_default(events: &[Event], key: &str) -> Option<Text> {
    events.iter().rev().find_map(|event| match event {
        Event::MetadataProperty(property)
            if property.subject == 0 && property.key == Some(text(key)) =>
        {
            Some(property.value.clone())
        }
        _ => None,
    })?
}

/// The values of the parameter `Props` of the node of `node`, as `policy`
/// enumerates them.
fn volumes(policy: &mut Connection, node: &Proxy) -> Vec<Props> {
    policy
        .enum_params(node, ParamId::Props.number(), Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .iter()
        .map(|param| Props::of(&param.param))
        .collect::<Result<Vec<_>, _>>()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The `default` metadata the daemon holds itself -- its configuration
/// makes it ([`POLICY`]) --, bound by `policy`. The `metadata` factory
/// makes one the client that asks implements in its own process, as
/// WirePlumber does today (`module-metadata.c`): a client can write no
/// key of one it made itself through its proxy.
fn default_metadata(daemon: &dyn Logged, policy: &mut Connection) -> Proxy {
    let global = until(daemon, policy, "the default metadata", |connection, _| {
        globals_where(connection, Interface::Metadata, "metadata.name", "default")
            .map(|global| global.id)
            .next()
    });
    policy
        .bind_object(global, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("the metadata: {}", atomos_error::said(&error)))
}

/// The sink `name` made the default in `metadata` by `policy`.
fn set_default(policy: &mut Connection, metadata: &Proxy, name: &str) {
    policy
        .set_metadata(
            metadata,
            0,
            &text(DEFAULT_SINK),
            Some((&text(JSON), &named(name))),
            Timeout::Answer.duration(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// Whether `event` says the node `node` came to `state`.
fn node_state(event: Option<&Event>, node: u32, state: &NodeState) -> Option<()> {
    match event {
        Some(Event::NodeInfo(info)) if info.id == node => {
            (info.state.as_ref() == Some(state)).then_some(())
        }
        _ => None,
    }
}

/// A sink's name as the `default` metadata says it.
fn named(name: &str) -> Text {
    text(&format!("{{\"name\":\"{name}\"}}"))
}

/// Verifies: REQ-PIPEWIRE-10. Technique: scenario. Oracle: observation.
#[test]
fn a_device_the_daemon_hosts_is_made_by_its_factory_and_destroyed_with_its_proxy_or_its_global() {
    let daemon = Daemon::started_with(POLICY);
    let mut policy = daemon.client(MANAGER, "atomos-test-policy");
    let factory = globals_where(
        &policy,
        Interface::Factory,
        "factory.name",
        "spa-device-factory",
    )
    .map(|global| global.id)
    .next()
    .unwrap_or_else(|| {
        panic!(
            "the daemon's spa-device-factory; it said: {}",
            daemon.said()
        )
    });
    // Control: no device yet.
    assert_eq!(policy.registry().of(Interface::Device).count(), 0);
    let enumerator = properties(&[("factory.name", "api.alsa.enum.udev")]);
    let device = policy
        .create_object(
            &text("spa-device-factory"),
            Interface::Device,
            &enumerator,
            Timeout::Answer.duration(),
        )
        .unwrap_or_else(|error| {
            panic!(
                "{}; the daemon said: {}",
                atomos_error::said(&error),
                daemon.said()
            )
        });
    let global = device.global();
    let seen = until(
        &daemon,
        &mut policy,
        "the device's global",
        |connection, _| connection.registry().get(global).cloned(),
    );
    assert_eq!(seen.interface(), Some(Interface::Device));
    assert_eq!(
        seen.properties.get("factory.id"),
        Some(&text(&factory.to_string())),
        "made by the daemon's own factory: {seen:?}"
    );
    assert_eq!(
        seen.properties.get("client.id"),
        policy
            .client()
            .map(|client| text(&client.to_string()))
            .as_ref(),
        "the policy's client's: {seen:?}"
    );
    policy
        .release(device, Timeout::Answer.duration())
        .unwrap_or_else(|error| failed(&daemon, &error));
    until(
        &daemon,
        &mut policy,
        "the device gone with its proxy",
        |connection, _| connection.registry().get(global).is_none().then_some(()),
    );
    // A second, asked to linger: `spa-device-factory` keeps no device
    // past its maker's proxy (`module-spa-device-factory.c`, unlike
    // `adapter` and `link-factory`), so a policy holds what it hosts for as
    // long as it runs; this one goes with its global.
    let second = policy
        .create_object(
            &text("spa-device-factory"),
            Interface::Device,
            &enumerator.clone().with(text("object.linger"), text("true")),
            Timeout::Answer.duration(),
        )
        .unwrap_or_else(|error| failed(&daemon, &error));
    let global = second.global();
    policy
        .destroy_global(global, Timeout::Answer.duration())
        .unwrap_or_else(|error| failed(&daemon, &error));
    until(
        &daemon,
        &mut policy,
        "the device gone with its global",
        |connection, _| connection.registry().get(global).is_none().then_some(()),
    );
    let again = policy.destroy_global(global, Timeout::Answer.duration());
    assert!(
        matches!(&again, Err(Error::Refused { refusal }) if refusal.result < 0),
        "{again:?}"
    );
    let unknown = policy.create_object(
        &text("atomos-no-such-factory"),
        Interface::Device,
        &enumerator,
        Timeout::Answer.duration(),
    );
    assert!(
        matches!(&unknown, Err(Error::Refused { refusal }) if refusal.result == -2),
        "{unknown:?}"
    );
}

/// Verifies: REQ-PIPEWIRE-11, REQ-PIPEWIRE-13. Technique: scenario. Oracle: observation.
#[test]
fn a_node_s_ports_are_laid_out_and_read_back_and_its_volumes_read() {
    let daemon = Daemon::started_with(POLICY);
    let mut policy = daemon.client(MANAGER, "atomos-test-policy");
    let node = sink(&mut policy, "atomos-test-unported", false);
    let global = node.global();
    policy
        .roundtrip(Timeout::Answer.duration())
        .unwrap_or_else(|error| failed(&daemon, &error));
    // Control: a node an adapter wraps has no ports until it is told.
    assert_eq!(ports(&policy, global, Direction::Input, false), Vec::new());
    policy
        .set_param(
            &node,
            ParamId::PortConfig.number(),
            &stereo(),
            Timeout::Answer.duration(),
        )
        .unwrap_or_else(|error| failed(&daemon, &error));
    let laid = ported(&daemon, &mut policy, global, Direction::Input, false, 2);
    assert_eq!(
        laid.iter()
            .map(|(_, channel)| channel.clone())
            .collect::<Vec<_>>(),
        [Some(text("FL")), Some(text("FR"))]
    );
    // What it was told is what it holds: the configuration read back.
    let configured = policy
        .enum_params(
            &node,
            ParamId::PortConfig.number(),
            Timeout::Answer.duration(),
        )
        .unwrap_or_else(|error| failed(&daemon, &error));
    assert!(
        configured.iter().any(|param| matches!(
            &param.param,
            Value::Object(object) if object.properties.iter().any(|property| {
                property.key == 2 && property.value == Value::Id(3)
            })
        )),
        "{configured:?}"
    );
    // Its volumes read by their keys: a node not muted.
    let before = volumes(&mut policy, &node);
    assert!(
        before.iter().any(|props| props.mute == Some(false)),
        "{before:?}"
    );
}

/// The links whose output is `node`'s.
fn links_from(connection: &Connection, node: u32) -> usize {
    globals_where(
        connection,
        Interface::Link,
        "link.output.node",
        &node.to_string(),
    )
    .count()
}

/// The `default` metadata at `global` bound by `watcher`, once seen.
fn watched(daemon: &dyn Logged, watcher: &mut Connection, global: u32) -> Proxy {
    until(daemon, watcher, "the metadata's global", |connection, _| {
        connection.registry().get(global).map(drop)
    });
    let bound = watcher
        .bind_object(global, Timeout::Answer.duration())
        .unwrap_or_else(|error| failed(daemon, &error));
    assert_eq!(bound.interface(), Interface::Metadata);
    bound
}

/// Waits until what `watcher` has `heard` tells `sink` the default.
fn heard_default(
    daemon: &dyn Logged,
    watcher: &mut Connection,
    heard: &mut Vec<Event>,
    sink: &str,
) {
    until(daemon, watcher, "the default told", |_, event| {
        heard.extend(event.cloned());
        (told_default(heard, DEFAULT_SINK) == Some(named(sink))).then_some(())
    });
}

/// Verifies: REQ-PIPEWIRE-10, REQ-PIPEWIRE-12. Technique: scenario. Oracle: observation.
#[test]
fn a_stream_is_linked_to_the_default_sink_and_moved_to_another_when_its_sink_goes() {
    let daemon = Daemon::started_with(POLICY);
    let mut policy = daemon.client(MANAGER, "atomos-test-policy");
    let mut watcher = daemon.client(MANAGER, "atomos-test-watcher");
    // The stream: a null sink's monitor, two channels of what is played
    // into it. (SPA's own test tone in an adapter is no stand-in: linked
    // to a null sink, PipeWire 1.4.2's daemon aborts on a corrupted heap,
    // "malloc(): unaligned tcache chunk detected", the spike's finding.)
    let player = sink(&mut policy, "atomos-test-player", true);
    let first = sink(&mut policy, "atomos-test-first", true);
    let second = sink(&mut policy, "atomos-test-second", true);
    let (stream, first_sink, second_sink) = (player.global(), first.global(), second.global());
    let outputs = ported(&daemon, &mut policy, stream, Direction::Output, true, 2);
    let first_inputs = ported(&daemon, &mut policy, first_sink, Direction::Input, false, 2);
    let second_inputs = ported(
        &daemon,
        &mut policy,
        second_sink,
        Direction::Input,
        false,
        2,
    );
    policy
        .roundtrip(Timeout::Answer.duration())
        .unwrap_or_else(|error| failed(&daemon, &error));
    // Control: with no session manager, nothing links the stream.
    assert_eq!(links_from(&policy, stream), 0);
    // The default, in the `default` metadata the daemon holds.
    let metadata = default_metadata(&daemon, &mut policy);
    set_default(&mut policy, &metadata, "atomos-test-first");
    let _bound_metadata = watched(&daemon, &mut watcher, metadata.global());
    let mut heard = Vec::new();
    heard_default(&daemon, &mut watcher, &mut heard, "atomos-test-first");
    let links = linked(
        &daemon,
        &mut policy,
        (stream, &outputs),
        (first_sink, &first_inputs),
    );
    assert_eq!(links.len(), 2);
    // The sink goes: its links with it, and the stream is unlinked.
    policy
        .release(first, Timeout::Answer.duration())
        .unwrap_or_else(|error| failed(&daemon, &error));
    until(
        &daemon,
        &mut policy,
        "the links gone with their sink",
        |connection, _| {
            (connection.registry().get(first_sink).is_none()
                && links
                    .iter()
                    .all(|link| connection.registry().get(link.global()).is_none()))
            .then_some(())
        },
    );
    assert_eq!(links_from(&policy, stream), 0);
    // What the policy does then: the other sink the default, the stream
    // linked to it.
    set_default(&mut policy, &metadata, "atomos-test-second");
    linked(
        &daemon,
        &mut policy,
        (stream, &outputs),
        (second_sink, &second_inputs),
    );
    heard_default(&daemon, &mut watcher, &mut heard, "atomos-test-second");
    policy
        .set_metadata(
            &metadata,
            0,
            &text(DEFAULT_SINK),
            None,
            Timeout::Answer.duration(),
        )
        .unwrap_or_else(|error| failed(&daemon, &error));
    until(
        &daemon,
        &mut watcher,
        "the default taken away",
        |_, event| match event {
            Some(Event::MetadataProperty(property))
                if property.key == Some(text(DEFAULT_SINK)) && property.value.is_none() =>
            {
                Some(())
            }
            _ => None,
        },
    );
}

/// Verifies: REQ-PIPEWIRE-12. Technique: differential. Oracle: reference.
#[test]
#[ignore = "an oracle: needs pipewire and pw-metadata, and the mechanism stage runs it"]
fn the_default_the_policy_sets_is_what_pw_metadata_reads() {
    let daemon = Daemon::started_with(POLICY);
    let mut policy = daemon.client(MANAGER, "atomos-test-policy");
    let metadata = default_metadata(&daemon, &mut policy);
    set_default(&mut policy, &metadata, "atomos-test-sink");
    let output = Run::new("pw-metadata")
        .args(["-n", "default"])
        .env("XDG_RUNTIME_DIR", daemon.runtime())
        .env("PIPEWIRE_RUNTIME_DIR", daemon.runtime())
        .env("PIPEWIRE_REMOTE", MANAGER)
        .timeout(Timeout::Answer)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(output.status.success(), "pw-metadata: {output:?}");
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(
        said.contains(
            "update: id:0 key:'default.audio.sink' value:'{\"name\":\"atomos-test-sink\"}' type:'Spa:String:JSON'"
        ),
        "{said}"
    );
}

/// A player -- a null sink's monitor, as the stream stands in -- linked
/// to a sink by `policy`, both made by it, waited for until it runs: the
/// player's proxy, the player bound for its information, and the sink.
fn running(daemon: &dyn Logged, policy: &mut Connection) -> (Proxy, Proxy, Proxy) {
    let player = sink(policy, "atomos-test-player", true);
    let target = sink(policy, "atomos-test-sink", true);
    let outputs = ported(daemon, policy, player.global(), Direction::Output, true, 2);
    let inputs = ported(daemon, policy, target.global(), Direction::Input, false, 2);
    linked(
        daemon,
        policy,
        (player.global(), &outputs),
        (target.global(), &inputs),
    );
    let player_global = player.global();
    let bound = policy
        .bind_object(player_global, Timeout::Answer.duration())
        .unwrap_or_else(|error| failed(daemon, &error));
    until(daemon, policy, "the player running", |_, event| {
        node_state(event, player_global, &NodeState::Running)
    });
    (player, bound, target)
}

/// Verifies: REQ-PIPEWIRE-11. Technique: state-transition. Oracle: observation.
#[test]
fn a_stream_that_runs_is_suspended_by_the_command_a_policy_sends() {
    let daemon = Daemon::started_with(POLICY);
    let mut policy = daemon.client(MANAGER, "atomos-test-policy");
    // An idle stream suspended, as WirePlumber's suspend-node does: the
    // player runs while linked (the control), and the command suspends it.
    let (player, _bound, _target) = running(&daemon, &mut policy);
    let player_global = player.global();
    policy
        .send_command(
            &player,
            &NodeCommand::Suspend.value(),
            Timeout::Answer.duration(),
        )
        .unwrap_or_else(|error| failed(&daemon, &error));
    until(&daemon, &mut policy, "the player suspended", |_, event| {
        node_state(event, player_global, &NodeState::Suspended)
    });
}

/// Verifies: REQ-PIPEWIRE-11, REQ-PIPEWIRE-13. Technique: state-transition. Oracle: observation.
#[test]
fn a_running_node_s_volumes_set_are_told_to_its_subscriber_and_read_back() {
    let daemon = Daemon::started_with(POLICY);
    let mut policy = daemon.client(MANAGER, "atomos-test-policy");
    let (player, _bound, _target) = running(&daemon, &mut policy);
    let player_global = player.global();
    // Control: not muted before.
    let before = volumes(&mut policy, &player);
    assert!(
        before.iter().all(|props| props.mute != Some(true)),
        "{before:?}"
    );
    policy
        .subscribe_params(
            &player,
            &[ParamId::Props.number()],
            Timeout::Answer.duration(),
        )
        .unwrap_or_else(|error| failed(&daemon, &error));
    let set = Props {
        mute: Some(true),
        channel_volumes: Some(vec![0.25, 0.5]),
        ..Props::default()
    };
    policy
        .set_param(
            &player,
            ParamId::Props.number(),
            &set.value(),
            Timeout::Answer.duration(),
        )
        .unwrap_or_else(|error| failed(&daemon, &error));
    let told = until(
        &daemon,
        &mut policy,
        "the volumes told",
        |_, event| match event {
            Some(Event::Param(param))
                if param.object == player_global && param.id == ParamId::Props.number() =>
            {
                Props::of(&param.param)
                    .ok()
                    .filter(|props| props.mute == Some(true))
            }
            _ => None,
        },
    );
    assert!(held(&told, &set), "told {told:?}, set {set:?}");
    let after = volumes(&mut policy, &player);
    assert!(after.iter().any(|props| held(props, &set)), "{after:?}");
}

/// Whether `props` holds the mute and the channels' volumes of `set`, a
/// volume within a thousandth.
fn held(props: &Props, set: &Props) -> bool {
    props.mute == set.mute
        && match (&props.channel_volumes, &set.channel_volumes) {
            (Some(held), Some(set)) => {
                held.len() == set.len()
                    && held
                        .iter()
                        .zip(set)
                        .all(|(held, set)| (held - set).abs() < 1e-3)
            }
            _ => false,
        }
}

/// The ALSA path of the card a QEMU test hands this program with, run in
/// the person's session of a machine with WirePlumber stopped (atomos-cli's
/// `hosted_sound`): where it is not handed, no card is here to be hosted.
const CARD: &str = "ATOMOS_PIPEWIRE_CARD";

/// Whether this machine has a sound card: each card's control device,
/// `controlC<n>`, under `/dev/snd`. A kernel with ALSA's core and no card's
/// driver has that directory too, holding the sequencer's and the timer's
/// devices alone, which no card makes.
fn a_card_is_here() -> bool {
    match std::fs::read_dir("/dev/snd") {
        Ok(entries) => entries
            .map(|entry| {
                entry.unwrap_or_else(|error| {
                    panic!("an entry of /dev/snd: {}", atomos_error::said(&error))
                })
            })
            .any(|entry| entry.file_name().to_string_lossy().starts_with("controlC")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => panic!("/dev/snd could not be read: {}", atomos_error::said(&error)),
    }
}

/// The nodes of `media_class` the daemon made of the device `device`.
fn nodes_of<'a>(
    connection: &'a Connection,
    device: &'a str,
    media_class: &'a str,
) -> impl Iterator<Item = u32> + 'a {
    globals_where(connection, Interface::Node, "device.id", device)
        .filter(move |node| node.properties.get("media.class") == Some(&text(media_class)))
        .map(|node| node.id)
}

/// The values of the parameter `id` of `device`, each read by `read`.
fn device_params<T, E: std::error::Error + 'static>(
    policy: &mut Connection,
    device: &Proxy,
    id: ParamId,
    read: impl Fn(&Value) -> Result<T, E>,
) -> Vec<T> {
    policy
        .enum_params(device, id.number(), Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .iter()
        .map(|param| read(&param.param))
        .collect::<Result<Vec<_>, _>>()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The card's profile `index` chosen by `policy`, and its sink waited for
/// where the profile has one, else gone: the sink's global.
fn profiled(session: &Session, policy: &mut Connection, device: &Proxy, index: i32) -> Option<u32> {
    policy
        .set_param(
            device,
            ParamId::Profile.number(),
            &Profile::chosen(index, false),
            Timeout::Answer.duration(),
        )
        .unwrap_or_else(|error| failed(session, &error));
    let id = device.global().to_string();
    if index == 0 {
        until(session, policy, "the card's nodes gone", |connection, _| {
            (nodes_of(connection, &id, "Audio/Sink").count() == 0).then_some(())
        });
        None
    } else {
        Some(until(
            session,
            policy,
            "the card's sink",
            |connection, _| nodes_of(connection, &id, "Audio/Sink").next(),
        ))
    }
}

/// The card's first output route muted and its volumes set by `policy`,
/// and read back as set: what was read.
fn routed(session: &Session, policy: &mut Connection, device: &Proxy) -> Props {
    let routes = device_params(policy, device, ParamId::Route, Route::of);
    let output = routes
        .iter()
        .find(|route| route.direction == Direction::Output)
        .unwrap_or_else(|| panic!("an output route: {routes:?}"));
    let set = Props {
        mute: Some(true),
        channel_volumes: Some(vec![0.25, 0.25]),
        ..Props::default()
    };
    let routed_device = output.device.expect("the route's device");
    policy
        .set_param(
            device,
            ParamId::Route.number(),
            &Route::chosen(output.index, routed_device, &set, false),
            Timeout::Answer.duration(),
        )
        .unwrap_or_else(|error| failed(session, &error));
    let routes = device_params(policy, device, ParamId::Route, Route::of);
    let read = routes
        .iter()
        .find(|route| route.index == output.index && route.direction == Direction::Output)
        .and_then(|route| route.props.clone())
        .unwrap_or_else(|| panic!("the route read back: {routes:?}"));
    assert!(held(&read, &set), "read {read:?}, set {set:?}");
    read
}

/// The sink `sink` made the default by `policy` -- said by its id, as
/// ACP names no node --, heard by a second client, and the key taken away.
fn defaulted(session: &Session, policy: &mut Connection, sink: u32) {
    let mut watcher = session.client("atomos-test-watcher");
    let metadata = default_metadata(session, policy);
    let _watched = watched(session, &mut watcher, metadata.global());
    set_default(policy, &metadata, &sink.to_string());
    heard_default(session, &mut watcher, &mut Vec::new(), &sink.to_string());
    policy
        .set_metadata(
            &metadata,
            0,
            &text(DEFAULT_SINK),
            None,
            Timeout::Answer.duration(),
        )
        .unwrap_or_else(|error| failed(session, &error));
}

/// Verifies: REQ-PIPEWIRE-10, REQ-PIPEWIRE-11, REQ-PIPEWIRE-12, REQ-PIPEWIRE-13. Technique: scenario. Oracle: observation.
///
/// The client against a real card and the session's own daemon, in a
/// QEMU machine that hands the card's ALSA path in [`CARD`]: the card
/// hosted by the daemon through `spa-device-factory` (ACP's own choice of
/// profile and port on, its nodes in the adapter), its profiles read and
/// one chosen -- off, then back --, a route's mute and volumes set and read
/// back, its sink's ports laid out, the sink made the default, and the
/// card let go of. Where no card is handed, this machine has none either
/// ([`a_card_is_here`]), or the test fails saying how to hand it.
#[test]
fn a_session_s_card_hosted_by_the_client_takes_its_profile_route_ports_and_default() {
    let Some(card) = std::env::var_os(CARD) else {
        assert!(
            !a_card_is_here(),
            "this machine has a sound card: hand its ALSA path in {CARD} (hw:0), with no \
             session manager running"
        );
        return;
    };
    let card = card.to_string_lossy().into_owned();
    let session = Session::reached();
    let mut policy = session.client("atomos-test-policy");
    policy
        .roundtrip(Timeout::Answer.duration())
        .unwrap_or_else(|error| failed(&session, &error));
    // Control: no card's device hosted yet.
    assert_eq!(
        globals_where(&policy, Interface::Device, "device.api", "alsa:acp").count(),
        0
    );
    let device = policy
        .create_object(
            &text("spa-device-factory"),
            Interface::Device,
            &properties(&[
                ("factory.name", "api.alsa.acp.device"),
                ("api.alsa.path", &card),
                ("api.acp.auto-profile", "true"),
                ("api.acp.auto-port", "true"),
                ("device.object.properties", "{ node.adapter = audio.adapt }"),
            ]),
            Timeout::Answer.duration(),
        )
        .unwrap_or_else(|error| failed(&session, &error));
    let id = device.global().to_string();
    until(&session, &mut policy, "the card's sink", |connection, _| {
        nodes_of(connection, &id, "Audio/Sink").next()
    });
    // ACP's own choice: a profile, not `off`, among those it offers.
    let profiles = device_params(&mut policy, &device, ParamId::EnumProfile, Profile::of);
    let chosen = device_params(&mut policy, &device, ParamId::Profile, Profile::of);
    let [current] = chosen.as_slice() else {
        panic!("one profile chosen: {chosen:?}")
    };
    assert!(
        current.index != 0
            && profiles
                .iter()
                .any(|profile| profile.index == current.index),
        "{current:?} of {profiles:?}"
    );
    println!(
        "MEASURED policy the profile ACP chose: {} {:?}, of {}",
        current.index,
        current.name.as_ref().and_then(Text::to_str),
        profiles.len()
    );
    profiled(&session, &mut policy, &device, 0);
    let sink = profiled(&session, &mut policy, &device, current.index).expect("its sink");
    let read = routed(&session, &mut policy, &device);
    println!("MEASURED policy the route read back: {read:?}");
    // The sink's ports laid out by the client: none before (the control).
    assert_eq!(ports(&policy, sink, Direction::Input, false).len(), 0);
    let bound_sink = policy
        .bind_object(sink, Timeout::Answer.duration())
        .unwrap_or_else(|error| failed(&session, &error));
    policy
        .set_param(
            &bound_sink,
            ParamId::PortConfig.number(),
            &stereo(),
            Timeout::Answer.duration(),
        )
        .unwrap_or_else(|error| failed(&session, &error));
    let laid = ported(&session, &mut policy, sink, Direction::Input, false, 2);
    println!(
        "MEASURED policy the sink's ports: {:?}",
        laid.iter()
            .map(|(port, channel)| (port, channel.as_ref().map(ToString::to_string)))
            .collect::<Vec<_>>()
    );
    defaulted(&session, &mut policy, sink);
    // Let go of: the card's nodes go with it.
    policy
        .release(device, Timeout::Answer.duration())
        .unwrap_or_else(|error| failed(&session, &error));
    until(
        &session,
        &mut policy,
        "the card's nodes gone",
        |connection, _| (nodes_of(connection, &id, "Audio/Sink").count() == 0).then_some(()),
    );
}

// SPDX-License-Identifier: Apache-2.0

//! The person's sound held by atomos's own session policy,
//! `atomos-media-policy`, in WirePlumber's place ([decision 0332's
//! amendment of 2026-12-29](../../../../docs/decisions/0332-atomos-pipewire-the-one-native-protocol-client.md),
//! D-20261229-1411), on a booted desktop session with an Intel HD Audio
//! card, as the image lays it -- a unit of the system's manager in the
//! person's session slice -- and as a person meets it:
//!
//! - the card hosted by the policy -- its device exported by the policy's
//!   client through `client-device` -- and its nodes named as WirePlumber
//!   names them, from the place udev gives the card (`ID_PATH`);
//! - the card's sink and source written as the session's defaults, and a
//!   stream played with no target linked to the sink and running, the
//!   kernel's playback stream with it;
//! - the card's output at its first volume on a fresh home, 40 per cent on
//!   the cubic scale, the card's own mixer moved away from it first;
//! - the policy's memory held to its budget, and set beside WirePlumber's
//!   on the same desktop;
//! - the policy ended by a fault while the stream plays and a listener
//!   records the card's sink, started again by its unit: the card's nodes
//!   lingered in the daemon, the same nodes linked as before, and the
//!   listener heard no gap;
//! - the stream ended, and the card's sink suspended after the policy's
//!   seconds of silence, the kernel's stream closed: the time measured;
//! - the card hosted anew by the policy started again once its device is
//!   closed, its sink made anew by the same name, and a stream played on it;
//! - a USB headset plugged in over QMP, hosted the same way, a stream
//!   played to it by name; pulled out, and the stream moved to the card;
//! - the card's volume set as the Settings set it -- the route's volume on
//!   the device, saved -- kept over a reboot;
//! - on a machine with a sound card and no desktop, the card hosted for a
//!   person's console session at the seat, and a stream played there;
//! - and a client on the programs' socket, `pipewire-0`, held for no
//!   manager's grant: its permissions whole at once, as the image's access
//!   configuration (Debian's `module-access` in its legacy mode) gives them.
//!
//! The daemon's graph is read as it changes, one `pw-dump --monitor` over
//! one login (`hosted_sound`'s [`Graph`]), so every wait ends at the event
//! that meets it or at an answer's timeout. Every finding is printed on a
//! line of its own that starts with [`MEASURED`].

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::cell::Cell;
use std::time::{Duration, Instant};

use atomos_config::media::{DEFAULT_QUANTUM, GRAPH_RATE, SUSPENDED_AFTER};
use atomos_config::schema::Target;
use atomos_json::Value;
use atomos_testkit::qemu::workspace;
use atomos_testkit::timeout::Timeout;

use super::alarms::{Desktop, With, a_machine_saying};
use super::desktop::its_hardware;
use super::hosted_sound::{
    Graph, HEADSET_PLAYBACK, PLAYER, PwCli, TONE_FILE, a_desktop_with_a_usb_port, number, set,
    text, the_headset_plugged_in, the_headset_pulled_out,
};
use super::media::{
    PLAYBACK, RECORDED, TONE, counted_by_pipewire, heard, samples, the_card_is_hers_by_her_seat,
    the_sound_services_journal, tone,
};
use super::versions::a_desktop_whose_home_is_a_dataset;

/// What starts every line of a finding.
const MEASURED: &str = "MEASURED media-policy";

/// The policy's client, as the daemon names it (`application.name`).
const THE_POLICY: &str = atomos_programs::MEDIA_POLICY.name;

/// What WirePlumber held on the same desktop at rest, the comparison the
/// policy's memory is set beside: its proportional set size, 8.9 MiB, in
/// measurement 0389's run 2 (9.0 MiB in measurement 0186).
const WIREPLUMBER_HELD: &str =
    "WirePlumber held 8.9 MiB Pss at rest (measurement 0389, run 2; 9.0 MiB in measurement 0186)";

/// The most the policy may hold, its proportional set size in KiB, with a
/// card hosted, at rest or playing: 10 MiB. Its runs of 2026-12-29 held
/// 4,741 to 4,761 KiB (this claim's runs 5 and 7 of the step that wrote the
/// policy, at rest and playing); the budget is the largest run plus a
/// tenth, rounded up to the next 5 MiB, the margin every regression budget
/// of the desktop's memory has (`fixtures/desktop/memory-budgets.tsv`). A
/// regression budget of today's state, as those are, not a goal; the
/// person's processes' row there counts the policy in WirePlumber's place.
const POLICY_BUDGET: u64 = 10 * 1024;

/// The first volume of a card's output on a fresh home, on the cubic scale
/// a person's volume is said in: 40 per cent, `0.4³ = 0.064` on the linear
/// scale of a route's `channelVolumes` (REQ-MEDIAPOLICY-17), as
/// WirePlumber 0.5's default gave it -- a value of atomos's own, which the
/// laptop round confirms.
const FIRST_VOLUME: f64 = 0.4;

/// How near the first volume a route's channel reads on the cubic scale:
/// two hundredths, a step of the card's mixer at most (HD Audio's codecs
/// step by 0.75 to 1.5 dB, a hundredth of the cubic scale about there).
const FIRST_VOLUME_NEAR: f64 = 0.02;

/// The unit of `ada`'s that records the card's sink's monitor while the
/// policy is ended and started again: `pw-record`, stopped by her manager,
/// so that it ends its file as it ends.
const LISTENER_UNIT: &str = "policy-restart-listener";

/// What the listener writes, in `ada`'s home.
const LISTENED: &str = "listened.wav";

/// The unit of `ada`'s that records the card's source while the policy is
/// ended and started again, beside the stream that plays: a call, its
/// microphone and its playback at once (speed-r10-3). `pw-record`, stopped
/// by her manager, so that it ends its file as it ends.
const RECORDER_UNIT: &str = "policy-restart-recorder";

/// What the recorder writes, in `ada`'s home.
const RECORDED_FROM_THE_SOURCE: &str = "recorded-from-the-source.wav";

/// The shortest run of silence the listener's recording is held free of:
/// 48 samples, one millisecond at the graph's rate -- one period of the
/// tone ([`TONE`]), which at half the full scale stays within a hundredth
/// of it for less than a sample at each crossing of zero, so that any run
/// as long is a dropout and nothing of the tone.
const SILENT_RUN: usize = 48;

/// A sample of the listener's recording that counts as silence: within a
/// hundredth of the full scale.
const SILENT: f64 = 0.01;

/// The policy's file of the person's choices, in her home's state
/// (`XDG_STATE_HOME`), which its unit binds in: as `ada`'s shell names it.
const CHOICES: &str = "${XDG_STATE_HOME:-$HOME/.local/state}/atomos-media-policy/choices.tsv";

/// A file of `ada`'s own beside the policy's, written before the reboot and
/// read after it: the control that her home's state outlives a reboot --
/// which a home on the image's overlay does not, a start's alone as the
/// rest of the overlay's upper layer (decided.md, the traps of a volatile
/// home), and a dataset's does.
const HER_OWN: &str = "${XDG_STATE_HOME:-$HOME/.local/state}/atomos-test-kept";

/// A card as the policy hosts it: its device, its sink and its source, by
/// their globals, and their names.
struct Hosted {
    /// The device's global.
    device: u64,
    /// The sink's global.
    sink: u64,
    /// The sink's `node.name`.
    sink_name: String,
    /// The source's global, where the card records.
    source: Option<u64>,
    /// The source's `node.name`, where the card records.
    source_name: Option<String>,
}

/// The sink named `name` as the graph lists it now: a card's sink a policy
/// before left lingering, made anew by the policy started again once its
/// device is closed (REQ-MEDIAPOLICY-18), is the same sink by its name
/// under another global.
fn the_sink_named(graph: &Graph<'_>, name: &str) -> Option<u64> {
    graph.node_with("Audio/Sink", "node.name", name)
}

/// Where the kernel's sound card `card` is, as udev names the place
/// (`ID_PATH`, which WirePlumber names the card by), each byte that is no
/// letter, digit, `_`, `-` or `.` made `_` as WirePlumber makes it:
/// `pci-0000_00_1b.0`.
fn place_of(desktop: &Desktop, card: u32) -> String {
    let said = desktop.as_ada(&format!(
        "udevadm info --query=property --property=ID_PATH --value /sys/class/sound/card{card}"
    ));
    let place = said.trim();
    assert!(!place.is_empty(), "udev names no place of card {card}");
    place
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.') {
                character
            } else {
                '_'
            }
        })
        .collect()
}

/// The card at `place` hosted by the policy: its device, named
/// `alsa_card.<place>`, exported by the policy's client through
/// `client-device`, and its sink -- and its source, where `stereo` --
/// each the device's and named as WirePlumber names a card's nodes,
/// `alsa_output.<place>.<profile>` and `alsa_input.<place>.<profile>`, the
/// profile the node says (`device.profile.name`): `analog-stereo` for a
/// card whose profile is `stereo`, as the HD Audio card's is, else
/// whatever ACP chose (QEMU's USB headset's channels have no positions,
/// and ACP gives it its pro-audio profile, `pro-output-0`). Waited for, and
/// said.
fn hosted_by_the_policy(graph: &mut Graph<'_>, place: &str, stereo: bool) -> Hosted {
    let card = format!("alsa_card.{place}");
    let device = graph.until(&format!("{card} hosted"), |graph| {
        graph.of("Device").find_map(|(id, device)| {
            (text(device, "device.name").as_deref() == Some(card.as_str())).then_some(id)
        })
    });
    let object = graph.get(device).cloned().unwrap_or_default();
    let (client, factory) = graph.made_by(&object);
    println!(
        "{MEASURED} {card}: device {device} of the client of {client:?}, made by the factory \
         {factory:?}; its properties: {}",
        object.pointer("/info/props").cloned().unwrap_or_default()
    );
    assert_eq!(
        (client.as_deref(), factory.as_deref()),
        (Some(THE_POLICY), Some("client-device")),
        "{card} is not the policy's export"
    );
    // A node of the device's, of `class`, named as WirePlumber names it.
    let named = |graph: &Graph<'_>, class: &str, prefix: &str| {
        graph.nodes_of(class, device).into_iter().find_map(|node| {
            let object = graph.get(node)?;
            let profile = if stereo {
                "analog-stereo".to_owned()
            } else {
                text(object, "device.profile.name")?
            };
            let name = format!("{prefix}.{place}.{profile}");
            (text(object, "node.name").as_deref() == Some(name.as_str())).then_some((node, name))
        })
    };
    let ((sink, sink_name), source) = graph.until(
        &format!("{card}'s nodes, named as WirePlumber names them"),
        |graph| {
            let sink = named(graph, "Audio/Sink", "alsa_output")?;
            let source = if stereo {
                Some(named(graph, "Audio/Source", "alsa_input")?)
            } else {
                None
            };
            Some((sink, source))
        },
    );
    for node in std::iter::once(sink).chain(source.as_ref().map(|(node, _)| *node)) {
        let props = graph
            .get(node)
            .and_then(|node| node.pointer("/info/props"))
            .cloned()
            .unwrap_or_default();
        println!("{MEASURED} node {node}: {props}");
    }
    Hosted {
        device,
        sink,
        sink_name,
        source: source.as_ref().map(|(node, _)| *node),
        source_name: source.map(|(_, name)| name),
    }
}

/// The `default` metadata's value of `key` among `objects` -- a node's
/// name, as `{"name": "<node.name>"}` holds it -- as `pw-dump` lists them.
fn named_default<'a>(objects: impl IntoIterator<Item = &'a Value>, key: &str) -> Option<String> {
    objects
        .into_iter()
        .filter(|object| text(object, "metadata.name").as_deref() == Some("default"))
        .find_map(|metadata| {
            metadata
                .get("metadata")?
                .as_array()?
                .iter()
                .find(|entry| entry.get("key").and_then(Value::as_str) == Some(key))?
                .pointer("/value/name")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
}

/// The `default` metadata's value of `key`, as the graph lists it.
pub(crate) fn the_default(graph: &Graph<'_>, key: &str) -> Option<String> {
    named_default(graph.of("Metadata").map(|(_, metadata)| metadata), key)
}

/// The daemon's graph as `ada`'s `pw-dump` lists it once: every object.
fn the_graph_once(desktop: &Desktop) -> Vec<Value> {
    let said = desktop.as_ada("pw-dump --no-colors");
    atomos_json::from_str(&said).unwrap_or_else(|error| {
        panic!(
            "pw-dump's listing unread ({}): {said}",
            atomos_error::said(&error)
        )
    })
}

/// The node the `default` metadata names as `key` (`default.audio.sink`,
/// `default.audio.source`), as `pw-dump` lists the graph once: its
/// global, its properties and its device's global; none where no node of
/// that name is there.
pub(crate) fn the_default_node(desktop: &Desktop, key: &str) -> Option<(u64, Value, Option<u64>)> {
    let objects = the_graph_once(desktop);
    let name = named_default(&objects, key)?;
    objects.iter().find_map(|node| {
        let named = node
            .get("type")
            .and_then(Value::as_str)
            .is_some_and(|kind| kind.ends_with(":Node"))
            && text(node, "node.name").as_deref() == Some(name.as_str());
        named.then(|| {
            (
                node.get("id").and_then(Value::as_u64).unwrap_or_default(),
                node.pointer("/info/props").cloned().unwrap_or_default(),
                number(node, "device.id"),
            )
        })
    })
}

/// The output route of the default sink's card, as `pw-dump` lists the
/// graph once: the card's device, the route's index and device, and each
/// channel's volume; none where the default sink is no card's.
pub(crate) fn the_default_sink_s_route(desktop: &Desktop) -> Option<(u64, u64, u64, Vec<f64>)> {
    let (_, _, device) = the_default_node(desktop, "default.audio.sink")?;
    let device = device?;
    let objects = the_graph_once(desktop);
    let card = objects
        .iter()
        .find(|object| object.get("id").and_then(Value::as_u64) == Some(device))?;
    let route = card
        .pointer("/info/params/Route")?
        .as_array()?
        .iter()
        .find(|route| route.get("direction").and_then(Value::as_str) == Some("Output"))?;
    let (index, on, volumes) = route_of(route)?;
    Some((device, index, on, volumes))
}

/// The default sink's card's output route set to `volume` on every channel,
/// unmuted, as the Settings set it -- the device's `Route` parameter, and
/// `save` where it is the person's choice --, by `pw-cli`: what was set.
pub(crate) fn the_default_sink_s_volume_set(desktop: &Desktop, volume: f64, save: bool) -> String {
    let (device, index, on, volumes) = the_default_sink_s_route(desktop).unwrap_or_else(|| {
        let card = the_default_node(desktop, "default.audio.sink")
            .and_then(|(_, _, device)| device)
            .and_then(|device| {
                the_graph_once(desktop)
                    .into_iter()
                    .find(|object| object.get("id").and_then(Value::as_u64) == Some(device))
            });
        panic!(
            "the default sink has no card's output route; its card, as pw-dump lists it: {}",
            card.map_or_else(|| "none".to_owned(), |card| card.to_string())
        )
    });
    let channels = vec![volume.to_string(); volumes.len().max(1)].join(", ");
    let route = format!(
        "{{ \"index\": {index}, \"device\": {on}, \"props\": {{ \"mute\": false, \
         \"channelVolumes\": [ {channels} ] }}, \"save\": {save} }}"
    );
    set(desktop, device, "Route", &route);
    route
}

/// A route of a device's `Route` parameter: its index, its device, and
/// each channel's volume.
fn route_of(route: &Value) -> Option<(u64, u64, Vec<f64>)> {
    let index = route.get("index").and_then(Value::as_u64)?;
    let on = route.get("device").and_then(Value::as_u64)?;
    let volumes = route
        .pointer("/props/channelVolumes")
        .and_then(Value::as_array)?
        .iter()
        .filter_map(Value::as_f64)
        .collect();
    Some((index, on, volumes))
}

/// The card's sink and source the session's defaults: the policy wrote
/// `default.audio.sink` and `default.audio.source` as their names.
fn the_defaults_written(graph: &mut Graph<'_>, card: &Hosted) {
    let written = graph.until(
        "the card's sink and source written as the defaults",
        |graph| {
            let sink = the_default(graph, "default.audio.sink")?;
            let source = the_default(graph, "default.audio.source");
            (sink == card.sink_name && source == card.source_name).then_some((sink, source))
        },
    );
    println!("{MEASURED} the defaults written: {written:?}");
}

/// The stream of a player started now in `ada`'s session -- [`PLAYER`],
/// its tone played again and again, to `target` where it names a node, else
/// to the default --, waited for in the graph: the player, and its
/// stream's global.
fn a_player(desktop: &Desktop, graph: &mut Graph<'_>, target: Option<&str>) -> (PwCli, u64) {
    let wave = tone(10);
    desktop.write_as_ada(TONE_FILE, wave.get(44..).expect("a WAVE header"));
    let script = match target {
        Some(target) => PLAYER.replace("pw-play ", &format!("pw-play --target {target} ")),
        None => PLAYER.to_owned(),
    };
    let player = PwCli::of(desktop.started("ada", &script));
    graph.hear("pw-play", &player);
    let stream = graph.until("pw-play's stream", |graph| {
        graph.node_with("Stream/Output/Audio", "application.name", "pw-play")
    });
    (player, stream)
}

/// Whether the stream `stream` is linked to the sink `sink` alone, each of
/// its ports once, every link active, and both running: the links.
fn linked_and_running(graph: &Graph<'_>, stream: u64, sink: u64) -> Option<Vec<(u64, String)>> {
    let outputs = graph.ports(stream, "output");
    let links = graph.links(stream, Some(sink));
    (!outputs.is_empty()
        && links.len() == outputs.len()
        && graph.links(stream, None).len() == links.len()
        && links.iter().all(|(_, state)| state == "active")
        && graph.state(sink).as_deref() == Some("running")
        && graph.state(stream).as_deref() == Some("running"))
    .then_some(links)
}

/// The kernel's playback stream at `status` running, read `when`: what
/// the kernel said of it.
fn the_kernel_plays(desktop: &Desktop, status: &str, when: &str) -> String {
    let said = desktop.as_ada(&format!("cat {status}"));
    println!("{MEASURED} the kernel's playback stream {when}:\n{said}");
    assert!(
        said.contains("state: RUNNING"),
        "the kernel's stream does not run {when}: {said}"
    );
    said
}

/// A stream played with no target -- `pw-play`, which asks to be
/// connected -- linked by the policy to the card's sink, the default, and
/// running, the kernel's stream with it: the player, its stream, and how
/// long the stream took from its node to sound.
fn a_stream_plays_on_the_default_sink(
    desktop: &Desktop,
    graph: &mut Graph<'_>,
    card: &Hosted,
) -> (PwCli, u64) {
    // The control: nothing plays on the card before.
    let idle = desktop.as_ada(&format!("cat {PLAYBACK}"));
    assert!(
        !idle.contains("state: RUNNING"),
        "the card plays before any stream: {idle}"
    );
    let started = Instant::now();
    let (player, stream) = a_player(desktop, graph, None);
    let made = started.elapsed();
    let links = graph.until(
        "the stream linked to the default sink and running",
        |graph| linked_and_running(graph, stream, card.sink),
    );
    println!(
        "{MEASURED} the stream {stream} with no target, made {made:?} after the player started, \
         linked to {} and running {:?} after: {links:?}",
        card.sink_name,
        started.elapsed()
    );
    the_kernel_plays(desktop, PLAYBACK, "with the stream linked");
    (player, stream)
}

/// The policy's unit as the system's manager holds it: its main process,
/// its restarts and its state.
fn the_unit(desktop: &Desktop) -> (String, u32, String) {
    let unit = super::ada_s_policy();
    let said = desktop.as_root(&format!(
        "systemctl show -p MainPID -p NRestarts -p ActiveState {unit}"
    ));
    let field = |name: &str| {
        said.lines()
            .find_map(|line| line.strip_prefix(&format!("{name}=")))
            .unwrap_or_else(|| panic!("{name} not said of {unit}: {said}"))
            .to_owned()
    };
    (
        field("MainPID"),
        field("NRestarts").parse().expect("a count of restarts"),
        field("ActiveState"),
    )
}

/// The policy's memory, as its process's `smaps_rollup` says it, read by
/// root `when`, said beside PipeWire's daemon's and WirePlumber's recorded
/// number, and held to its budget ([`POLICY_BUDGET`]).
fn the_policy_s_memory(desktop: &Desktop, when: &str) {
    let rollup = "awk '/^Pss:/ {p=$2} /^Rss:/ {r=$2} END {print p, r}'";
    let unit = super::ada_s_policy();
    let said = desktop.as_root(&format!(
        "pid=$(systemctl show -p MainPID --value {unit}); \
         echo policy $({rollup} /proc/$pid/smaps_rollup); \
         pid=$(systemctl show -p MainPID --value pipewire@$(id -u ada).service); \
         echo pipewire $({rollup} /proc/$pid/smaps_rollup)"
    ));
    let read = |process: &str| -> (u64, u64) {
        let words: Vec<&str> = said
            .lines()
            .find(|line| line.split(' ').next() == Some(process))
            .unwrap_or_else(|| panic!("{process}'s memory not read: {said}"))
            .split_whitespace()
            .collect();
        match words.as_slice() {
            [_, pss, rss] => (
                pss.parse().expect("a Pss in kibibytes"),
                rss.parse().expect("an Rss in kibibytes"),
            ),
            _ => panic!("{process}'s memory not read: {said}"),
        }
    };
    let policy = read("policy");
    let daemon = read("pipewire");
    println!(
        "{MEASURED} memory {when}: the policy {} KiB Pss, {} KiB Rss; PipeWire's daemon {} KiB \
         Pss, {} KiB Rss; {WIREPLUMBER_HELD}; the policy's budget {POLICY_BUDGET} KiB Pss",
        policy.0, policy.1, daemon.0, daemon.1
    );
    assert!(
        policy.0 <= POLICY_BUDGET,
        "the policy holds {} KiB Pss {when}, past its budget of {POLICY_BUDGET} KiB",
        policy.0
    );
}

/// The guest's clock and the size of the recording `file`, read at one
/// moment by `ada`: seconds, and bytes.
fn the_reading(desktop: &Desktop, file: &str) -> (f64, u64) {
    let said = desktop.as_ada(&format!("cut -d' ' -f1 /proc/uptime; stat -c %s {file}"));
    let mut words = said.split_whitespace();
    let uptime = words
        .next()
        .and_then(|seconds| seconds.parse().ok())
        .unwrap_or_else(|| panic!("the guest's clock is no number of seconds: {said}"));
    let size = words
        .next()
        .and_then(|bytes| bytes.parse().ok())
        .unwrap_or_else(|| panic!("the recording {file} has no size: {said}"));
    (uptime, size)
}

/// How far the listener's file fell short of what the graph's clock gave it
/// between the readings `from` and `to` ([`the_reading`]), in
/// seconds: one channel of 16-bit samples at the graph's rate
/// ([`RECORDED`]), so that a graph that stood still, or a recording that
/// was cut and started again, falls short by as long.
fn shortfall((was, had): (f64, u64), (is, has): (f64, u64)) -> f64 {
    let bytes_a_second = f64::from(GRAPH_RATE) * 2.0;
    #[expect(
        clippy::cast_precision_loss,
        reason = "a file's size in bytes, below 2^53 by far"
    )]
    let recorded = has.saturating_sub(had) as f64 / bytes_a_second;
    (is - was) - recorded
}

/// The longest run of silent samples ([`the_longest_silence`]) of the
/// listener's `recorded` samples between the readings `from` and `to`
/// ([`the_reading`]) -- where its file stood, in samples, give or take its
/// header's few --, and where it begins in the whole: the claim is the
/// restart's, and a guest a busy host ran late before it is none of the
/// policy's (run 4 of 2026-12-30, eight guests at once).
fn the_longest_silence_across(
    recorded: &[f64],
    (_, from): (f64, u64),
    (_, to): (f64, u64),
) -> (usize, usize) {
    let at = |bytes: u64| {
        usize::try_from(bytes / 2)
            .unwrap_or(usize::MAX)
            .min(recorded.len())
    };
    let window = at(from)..at(to);
    assert!(
        !window.is_empty(),
        "the listener's file did not grow across the restart: samples {window:?} of {}",
        recorded.len()
    );
    let (silence, start) = the_longest_silence(recorded.get(window.clone()).unwrap_or_default());
    (silence, window.start + start)
}

/// The longest run of silent samples ([`SILENT`]) in `samples` between the
/// first loud one and the last, and where it begins: the listener's
/// recording from the moment it hears the tone to its end.
fn the_longest_silence(samples: &[f64]) -> (usize, usize) {
    let loud = |sample: &f64| sample.abs() > SILENT * 5.0;
    let (Some(first), Some(last)) = (
        samples.iter().position(loud),
        samples.iter().rposition(loud),
    ) else {
        return (samples.len(), 0);
    };
    let mut longest = (0, first);
    let mut run = 0;
    for (at, sample) in samples.iter().enumerate().take(last + 1).skip(first) {
        if sample.abs() < SILENT {
            run += 1;
            if run > longest.0 {
                longest = (run, at + 1 - run);
            }
        } else {
            run = 0;
        }
    }
    longest
}

/// The kernel's start of the playback stream at `status`, its
/// `trigger_time`, as `ada` reads it: a stream started anew -- after an
/// underrun, or closed and opened again -- says another.
fn the_kernel_s_start(desktop: &Desktop, status: &str, when: &str) -> String {
    let said = the_kernel_plays(desktop, status, when);
    said.lines()
        .find_map(|line| line.strip_prefix("trigger_time:"))
        .map_or_else(
            || panic!("the kernel's stream says no start {when}: {said}"),
            |seconds| seconds.trim().to_owned(),
        )
}

/// The daemon's serial of the object `id` (`object.serial`), which it
/// never gives another object, as it gives a global again.
fn serial_of(graph: &Graph<'_>, id: u64) -> Option<u64> {
    graph
        .get(id)
        .and_then(|object| number(object, "object.serial"))
}

/// Whether a node of the serial `serial` is in the graph: none, where the
/// serial was never read, is not.
fn there(graph: &Graph<'_>, serial: Option<u64>) -> bool {
    serial.is_some_and(|serial| {
        graph
            .of("Node")
            .any(|(_, node)| number(node, "object.serial") == Some(serial))
    })
}

/// The policy's main process ended by `SIGABRT`, asked by root: the
/// guest's clock as it was asked, in seconds.
fn the_policy_aborted(desktop: &Desktop) -> f64 {
    let unit = super::ada_s_policy();
    let asked = desktop.as_root(&format!(
        "cut -d' ' -f1 /proc/uptime; systemctl kill --kill-whom=main --signal=ABRT {unit}"
    ));
    asked
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("the guest's clock is no number of seconds: {asked}"))
}

/// A listener of `ada`'s recording the card's sink's monitor
/// ([`LISTENER_UNIT`], to [`LISTENED`]), waited for until the policy linked
/// it from the sink and it runs.
fn a_listener_records(desktop: &Desktop, graph: &mut Graph<'_>, card: &Hosted) {
    desktop.as_ada(&format!(
        "rm -f {LISTENED}; systemd-run --user --unit={LISTENER_UNIT} --collect -q pw-record \
         --target {} -P '{{ stream.capture.sink = true }}' {RECORDED} {LISTENED}",
        card.sink_name
    ));
    let listener = graph.until("the listener's stream", |graph| {
        graph.node_with("Stream/Input/Audio", "application.name", "pw-record")
    });
    graph.until("the listener linked from the sink and running", |graph| {
        let links = graph.links(card.sink, Some(listener));
        (!links.is_empty()
            && links.iter().all(|(_, state)| state == "active")
            && graph.state(listener).as_deref() == Some("running"))
        .then_some(())
    });
}

/// A recorder of the card's source beside the stream (speed-r10-3): its
/// stream, the links the policy gave it from the source, and how far its
/// file falls short of the graph's clock over two readings with nothing
/// between them, its control.
struct Recorder {
    /// The recorder's stream.
    stream: u64,
    /// Its links from the card's source.
    links: Vec<(u64, String)>,
    /// Its file's shortfall with no restart.
    control: f64,
}

/// A recorder of `ada`'s recording the card's source ([`RECORDER_UNIT`],
/// to [`RECORDED_FROM_THE_SOURCE`]), waited for until the policy linked it
/// from the source and it runs, and its control measured.
fn a_recorder_records(desktop: &Desktop, graph: &mut Graph<'_>, card: &Hosted) -> Recorder {
    let (Some(source), Some(name)) = (card.source, card.source_name.as_deref()) else {
        panic!(
            "the card's device {} has no source to record from",
            card.device
        );
    };
    desktop.as_ada(&format!(
        "rm -f {RECORDED_FROM_THE_SOURCE}; systemd-run --user --unit={RECORDER_UNIT} --collect \
         -q pw-record --target {name} -P '{{ node.name = {RECORDER_UNIT} }}' {RECORDED} \
         {RECORDED_FROM_THE_SOURCE}"
    ));
    let recorder = graph.until("the recorder's stream", |graph| {
        graph.node_with("Stream/Input/Audio", "node.name", RECORDER_UNIT)
    });
    let links = graph.until("the recorder linked from the source and running", |graph| {
        let links = graph.links(source, Some(recorder));
        (!links.is_empty()
            && links.iter().all(|(_, state)| state == "active")
            && graph.state(recorder).as_deref() == Some("running"))
        .then_some(links)
    });
    let first = the_reading(desktop, RECORDED_FROM_THE_SOURCE);
    let second = the_reading(desktop, RECORDED_FROM_THE_SOURCE);
    Recorder {
        stream: recorder,
        links,
        control: shortfall(first, second),
    }
}

/// The recorder once the policy is back: on the card's source by the same
/// links, running, its file short of the graph's clock across the restart
/// (`from` to `to`) by no more than its control and two quanta, as the
/// listener's; then stopped, and the graph followed until it is gone.
fn the_recorder_kept(
    desktop: &Desktop,
    graph: &mut Graph<'_>,
    (recorder, source): (&Recorder, u64),
    lingering: &Lingering,
    (from, to): ((f64, u64), (f64, u64)),
    xruns: u64,
) {
    let relinked = graph.until("the recorder on the same source, running", |graph| {
        lingering.look(graph);
        let links = graph.links(source, Some(recorder.stream));
        (!links.is_empty() && graph.state(recorder.stream).as_deref() == Some("running"))
            .then_some(links)
    });
    // Where the listener's file stands as the recorder leaves, in samples
    // of its one channel of 16 bits, to be held beside where its longest
    // silence is.
    let stopped_at = the_reading(desktop, LISTENED).1 / 2;
    desktop.as_ada(&format!("systemctl --user stop {RECORDER_UNIT}"));
    graph.until("the recorder gone", |graph| {
        lingering.look(graph);
        graph
            .node_with("Stream/Input/Audio", "node.name", RECORDER_UNIT)
            .is_none()
            .then_some(())
    });
    let gone_at = the_reading(desktop, LISTENED).1 / 2;
    let gap = shortfall(from, to);
    let quantum = f64::from(DEFAULT_QUANTUM) / f64::from(GRAPH_RATE);
    let bound = recorder.control.abs() + 2.0 * quantum;
    println!(
        "{MEASURED} beside the stream, a recorder of the card's source {source} by {:?}, by \
         {relinked:?} once the policy was back: its file fell short of the graph's clock by \
         {gap:.4} s across the restart, by {:.4} s across its control, the bound {bound:.4} s; \
         the listener's file at about sample {stopped_at} as it was stopped, {gone_at} once it \
         was gone",
        recorder.links, recorder.control
    );
    assert_eq!(
        recorder.links, relinked,
        "the recorder is not on the card's source by the same links once the policy is back"
    );
    assert!(
        xruns > 0 || gap <= bound,
        "the recording of the card's source fell short by {gap:.4} s across the restart, past \
         {bound:.4} s, with no xrun"
    );
}

/// PipeWire's own count of the xruns of the card's sink and source -- the
/// kernel's, which it recovers from by starting the card's stream anew, and
/// its graph's cycles that did not finish in time -- as a `pw-top` reading
/// now says it ([`counted_by_pipewire`]): each node's count since it was
/// made, and the nodes linger across the restart, so the difference of two
/// readings is every xrun between them.
fn the_xruns(desktop: &Desktop, card: &Hosted) -> u64 {
    let said = desktop.as_ada("echo '== PipeWire'; timeout 3 pw-top -b || true");
    [Some(card.sink_name.as_str()), card.source_name.as_deref()]
        .into_iter()
        .flatten()
        .map(|node| {
            counted_by_pipewire(&said, node).map_or_else(
                || panic!("pw-top read no count of the card's node {node}:\n{said}"),
                |(_, last)| last,
            )
        })
        .sum()
}

/// What claim A holds of the restart that is a speed bound -- the card's
/// kernel stream not started anew, no silence across the restart, the
/// listener's file short by no more than its `bound` -- held where PipeWire
/// counted no xrun of the card's nodes across the restart, and said, not
/// held, where it counted `xruns`: whether a stream plays without a gap is
/// a speed bound no QEMU guest can hold, as it cannot know whether its
/// processors were run, and an xrun is said, not held (the coordinator,
/// 2026-12-25, as [`super::media`]'s claims hold it; the bound under load
/// is the test laptop's). Beside eight guests at once on one host, three
/// runs of three met one (2026-12-30: two quanta of silence; the kernel's
/// stream started anew before the fault; the source's recording 0.16 s
/// short); beside two, none did.
fn the_restart_unheard(
    xruns: u64,
    (started, after_start): (&str, &str),
    (silence, at): (usize, usize),
    (gap, bound): (f64, f64),
) {
    let judged = if xruns > 0 { "said, not held" } else { "held" };
    println!(
        "{MEASURED} PipeWire counted {xruns} xruns of the card's nodes across the restart: the \
         kernel's stream's start, the silence and the shortfalls above are {judged}"
    );
    if xruns > 0 {
        return;
    }
    assert_eq!(
        started, after_start,
        "the card's kernel stream was started anew across the policy's restart, with no xrun"
    );
    assert!(
        silence < SILENT_RUN,
        "the listener heard {silence} samples of silence at sample {at}, a gap with no xrun"
    );
    assert!(
        gap <= bound,
        "the listener's recording fell short by {gap:.4} s across the restart, past {bound:.4} s, \
         with no xrun"
    );
}

/// The card's nodes as the policy before left them lingering, by their
/// serials, which the daemon never gives again, as it gives a global again
/// (run 1 of 2026-12-29: the new policy's client and device took the old
/// ones' globals); and whether any of them was gone from the graph at any
/// moment it was looked at.
struct Lingering {
    /// The sink's serial.
    sink: Option<u64>,
    /// The source's serial, where the card records.
    source: Option<u64>,
    /// Whether the sink or the source was gone at a look.
    gone: Cell<bool>,
}

impl Lingering {
    /// The card's nodes as the graph lists them now.
    fn of(graph: &Graph<'_>, card: &Hosted) -> Self {
        Self {
            sink: serial_of(graph, card.sink),
            source: card.source.and_then(|source| serial_of(graph, source)),
            gone: Cell::new(false),
        }
    }

    /// The graph looked at: the sink or the source gone from it kept.
    fn look(&self, graph: &Graph<'_>) {
        if !there(graph, self.sink)
            || self
                .source
                .is_some_and(|source| !there(graph, Some(source)))
        {
            self.gone.set(true);
        }
    }
}

/// The serials of the policy's clients in the graph now.
fn the_policy_s_clients(graph: &Graph<'_>) -> Vec<u64> {
    graph
        .of("Client")
        .filter(|(_, client)| text(client, "application.name").as_deref() == Some(THE_POLICY))
        .filter_map(|(_, client)| number(client, "object.serial"))
        .collect()
}

/// The policy started again after its end, waited for: a client of the
/// policy's in the graph that is none of `before`, the nodes looked at
/// meanwhile by `lingering`; then its unit ready, as the service manager
/// waits for it -- `systemctl start` of a unit that is starting ends as it
/// is started, the policy's unit of `Type=notify` once the policy says it
/// is ready, a card whose lingering nodes hold its device open left
/// unhosted and every other node a policy before left taken away
/// (REQ-MEDIAPOLICY-13, REQ-MEDIAPOLICY-18). The new client's serial.
fn the_policy_back(
    desktop: &Desktop,
    graph: &mut Graph<'_>,
    before: &[u64],
    lingering: &Lingering,
) -> u64 {
    let client = graph.until("a client of the policy started again", |graph| {
        lingering.look(graph);
        the_policy_s_clients(graph)
            .into_iter()
            .find(|client| !before.contains(client))
    });
    let bound = Timeout::Answer.duration().as_secs();
    desktop.as_root(&format!(
        "timeout {bound} systemctl start {}",
        super::ada_s_policy()
    ));
    client
}

/// The policy ended by a fault while the stream `stream` plays the tone on
/// the card's sink and a listener records the sink's monitor -- `SIGABRT`,
/// as a panic that aborts ends it; a `SIGSEGV` sent from outside does not,
/// as Rust's own handler of it, there for a stack's overflow, takes it back
/// to its default and returns, the program running on (run 2, 2026-12-29)
/// -- and started again by its unit, a new process (REQ-MEDIAPOLICY-18, the
/// coordinator's decision 3 of 2026-12-29):
///
/// - the card's sink and source linger in the daemon, never taken away --
///   the same nodes, by their serials, the policy started again leaving
///   the card unhosted while they hold its device open --, the stream
///   linked to the sink by the same links, running;
/// - the card's kernel stream is never started anew: its start
///   (`trigger_time`) is the one read last before the fault;
/// - the listener hears no gap: no run of silence of a millisecond
///   ([`SILENT_RUN`]) in its recording across the restart, between the
///   readings before the fault and once the policy is back, and its file
///   grows by what the graph's clock gives it across the restart, short by
///   no more than it
///   falls short over the same readings with no restart (the control,
///   measured first) and two quanta of the graph's -- what one reading of
///   the file may lag the graph by at each end, the file written a quantum
///   at a time;
/// - a recorder of the card's source beside the stream -- a call, its
///   microphone and its playback at once (speed-r10-3) -- keeps the source
///   by the same links, and its file falls short of the graph's clock by no
///   more than the listener's bound, counted alike against its own
///   control.
///
/// The kernel's stream's start, the silence and the two files' shortfalls
/// are speed bounds: held where PipeWire counted no xrun of the card's sink
/// and source across the restart, and said, not held, where it counted one
/// ([`the_restart_unheard`]).
///
/// The sink's serial, the lingering sink's, is returned.
fn a_listener_hears_on_through_a_restart_of_the_policy(
    desktop: &Desktop,
    graph: &mut Graph<'_>,
    (card, stream): (&Hosted, u64),
    place: &str,
) -> Option<u64> {
    a_listener_records(desktop, graph, card);
    let beside = a_recorder_records(desktop, graph, card);
    let links = graph.links(stream, Some(card.sink));
    // The control: the same readings, with no restart between them.
    let first = the_reading(desktop, LISTENED);
    let second = the_reading(desktop, LISTENED);
    let control = shortfall(first, second);
    let lingering = Lingering::of(graph, card);
    let clients = the_policy_s_clients(graph);
    let (before, restarts, _) = the_unit(desktop);
    // The kernel's stream read at the last moment before the fault: a host
    // too busy to run the guest on time may have the daemon start it anew
    // while the controls are read, before the policy is touched (run 6 of
    // 2026-12-30, eight guests at once: started anew 6 s before the fault).
    let started = the_kernel_s_start(desktop, PLAYBACK, "before the policy's end");
    let xruns_before = the_xruns(desktop, card);
    let from = the_reading(desktop, LISTENED);
    let recorder_from = the_reading(desktop, RECORDED_FROM_THE_SOURCE);
    let killed = the_policy_aborted(desktop);
    let client = the_policy_back(desktop, graph, &clients, &lingering);
    let (after, restarted, state) = the_unit(desktop);
    let to = the_reading(desktop, LISTENED);
    let recorder_to = the_reading(desktop, RECORDED_FROM_THE_SOURCE);
    let after_start = the_kernel_s_start(desktop, PLAYBACK, "once the policy is back");
    let xruns = the_xruns(desktop, card).saturating_sub(xruns_before);
    the_recorder_kept(
        desktop,
        graph,
        (&beside, card.source.unwrap_or_default()),
        &lingering,
        (recorder_from, recorder_to),
        xruns,
    );
    desktop.as_ada(&format!("systemctl --user stop {LISTENER_UNIT}"));
    // The graph followed until the listener is gone, every change before
    // its end looked at.
    graph.until("the listener gone", |graph| {
        lingering.look(graph);
        graph
            .node_with("Stream/Input/Audio", "application.name", "pw-record")
            .is_none()
            .then_some(())
    });
    let relinked = graph.until("the stream on the same sink, running", |graph| {
        lingering.look(graph);
        linked_and_running(graph, stream, card.sink)
    });
    let device = graph.node_with("Device", "device.name", &format!("alsa_card.{place}"));
    let recorded = samples(&desktop.read_as_ada(LISTENED));
    let (frequency, level) = heard(&recorded);
    let (silence, at) = the_longest_silence_across(&recorded, from, to);
    let gap = shortfall(from, to);
    let quantum = f64::from(DEFAULT_QUANTUM) / f64::from(GRAPH_RATE);
    let bound = control.abs() + 2.0 * quantum;
    let gone = lingering.gone.get();
    println!(
        "{MEASURED} the policy ended by SIGABRT at {killed:.3} s of the guest's clock and \
         started again by its unit: process {before} became {after}, restarts {restarts} became \
         {restarted}, {state}; the policy's clients {clients:?}, the new one {client}; the \
         card's device {} gone, a device of its name now {device:?}; its sink {} (serial {:?}) \
         and source {:?} (serial {:?}) lingered (gone at any moment: {gone}), the stream on the \
         sink by {links:?}, now {relinked:?}; the kernel's stream started at {started} s and at \
         {after_start} s once the policy was back; the listener heard {frequency:.2} Hz at an \
         RMS of {level:.4} over {} samples, its longest silence {silence} samples at sample \
         {at}; its file fell short of the graph's clock by {gap:.4} s across the restart, by \
         {control:.4} s across the control, the bound {bound:.4} s; the file at about sample \
         {} before the policy's end and {} once it was back",
        card.device,
        card.sink,
        lingering.sink,
        card.source,
        lingering.source,
        recorded.len(),
        from.1 / 2,
        to.1 / 2
    );
    assert!(
        after != before && after != "0" && restarted == restarts + 1 && state == "active",
        "the policy was not started again by its unit: {before} then {after}, restarts \
         {restarts} then {restarted}, {state}"
    );
    assert!(
        !gone,
        "the card's sink or source was taken away while the policy was ended and started again"
    );
    assert_eq!(
        links, relinked,
        "the stream is not on the sink by the same links once the policy is back"
    );
    assert!(
        (frequency - TONE).abs() < TONE / 100.0 && level > 0.05,
        "the listener did not hear the tone: {frequency} Hz at {level}"
    );
    the_restart_unheard(xruns, (&started, &after_start), (silence, at), (gap, bound));
    lingering.sink
}

/// The card hosted anew by the policy started again once the sink a policy
/// before left lingering -- of the serial `lingered` -- is suspended and its
/// device closed (REQ-MEDIAPOLICY-18): a sink of the card's name `name`,
/// of another serial, the node of a device of the card's that the policy
/// exported, waited for an answer's timeout from the sink's suspension;
/// and a stream played to it by name linked to it and running, the
/// kernel's stream with it. How long it took is measured; the card as
/// hosted anew is returned.
fn the_card_hosted_anew(
    desktop: &Desktop,
    graph: &mut Graph<'_>,
    (name, lingered): (&str, Option<u64>),
    place: &str,
) -> Hosted {
    let suspended = Instant::now();
    let card = format!("alsa_card.{place}");
    let sink = graph.until("the card's sink made anew of its device", |graph| {
        let sink = the_sink_named(graph, name)?;
        let device = number(graph.get(sink)?, "device.id")?;
        (serial_of(graph, sink) != lingered
            && text(graph.get(device)?, "device.name").as_deref() == Some(card.as_str()))
        .then_some(sink)
    });
    let made = suspended.elapsed();
    let hosted = hosted_by_the_policy(graph, place, true);
    println!(
        "{MEASURED} the card hosted anew {made:?} after its lingering sink was suspended: the \
         sink {sink} (serial {:?}, the lingering one's {lingered:?}) of the device {}",
        serial_of(graph, sink),
        hosted.device
    );
    assert_eq!(
        hosted.sink, sink,
        "the sink made anew is not the policy's export's"
    );
    let (player, stream) = a_player(desktop, graph, Some(name));
    let links = graph.until(
        "a stream linked to the sink made anew and running",
        |graph| linked_and_running(graph, stream, sink),
    );
    println!("{MEASURED} the stream {stream} on the sink made anew: {links:?}");
    the_kernel_plays(desktop, PLAYBACK, "on the sink made anew");
    drop(player);
    graph.until("the stream gone with its player", |graph| {
        graph.get(stream).is_none().then_some(())
    });
    hosted
}

/// The stream `stream` ended -- its player gone -- and the card's sink,
/// idle then -- found by its name, the sink the policy before left
/// lingering or, once it is suspended, the one the policy started again
/// makes anew in its place (REQ-MEDIAPOLICY-18) --, suspended by the
/// policy after its seconds of silence
/// ([`SUSPENDED_AFTER`]), not before -- how long after is a speed, said
/// and not held on a shared host (§5d rule 45), the wait for it an
/// answer's bound --: the time from the stream's end to the suspension
/// measured, and the kernel's stream closed.
fn the_idle_sink_is_suspended(
    desktop: &Desktop,
    graph: &mut Graph<'_>,
    (card, stream): (&Hosted, u64),
    player: PwCli,
) {
    drop(player);
    graph.until("the stream gone with its player", |graph| {
        graph.get(stream).is_none().then_some(())
    });
    let ended = Instant::now();
    let idle = graph.within(|graph| {
        let sink = the_sink_named(graph, &card.sink_name)?;
        (graph.state(sink).as_deref() != Some("running")).then(|| (sink, graph.state(sink)))
    });
    let idle_after = ended.elapsed();
    graph.until("the card's sink suspended", |graph| {
        let sink = the_sink_named(graph, &card.sink_name)?;
        (graph.state(sink).as_deref() == Some("suspended")).then_some(())
    });
    let suspended = ended.elapsed();
    let closed = desktop.as_ada(&format!("cat {PLAYBACK}"));
    println!(
        "{MEASURED} idle suspend: the stream gone, the sink {:?} {idle_after:?} after it, and \
         suspended {suspended:?} after it (the policy's seconds of silence: {SUSPENDED_AFTER}); \
         the kernel's playback stream: {}",
        idle,
        closed.trim()
    );
    let silence = Duration::from_secs(SUSPENDED_AFTER.into());
    // Both moments are the graph's word as `pw-dump` passes it on, read
    // over one login: what the login adds to one it adds to the other but
    // for its jitter, half a second at the most on a loaded host.
    let jitter = Duration::from_millis(500);
    assert!(
        suspended + jitter >= silence,
        "the sink was suspended {suspended:?} after the stream ended, before its {silence:?} of \
         silence"
    );
    assert!(
        closed.trim() == "closed",
        "the kernel's playback stream is not closed once the sink is suspended: {closed}"
    );
}

/// A USB headset plugged in over QMP: hosted by the policy as the card is,
/// a stream played to its sink by name (`target.object`), linked to it and
/// running, the headset's kernel stream with it; pulled out, the policy
/// lets go of it, and the stream is moved to the card's sink, the default
/// again, and plays there. How long the move took from QEMU's word that the
/// headset is gone is measured.
fn a_pulled_headset_s_stream_moves_to_the_card(
    desktop: &Desktop,
    graph: &mut Graph<'_>,
    card: &Hosted,
) {
    let mut qmp = the_headset_plugged_in(desktop);
    let place = place_of(desktop, 1);
    let headset = hosted_by_the_policy(graph, &place, false);
    let default = graph.within(|graph| the_default(graph, "default.audio.sink"));
    println!(
        "{MEASURED} the headset hosted as {}; the default sink then: {default:?}",
        headset.sink_name
    );
    let (player, stream) = a_player(desktop, graph, Some(&headset.sink_name));
    let links = graph.until("the stream linked to the headset and running", |graph| {
        linked_and_running(graph, stream, headset.sink)
    });
    println!("{MEASURED} the stream {stream} on the headset: {links:?}");
    the_kernel_plays(desktop, HEADSET_PLAYBACK, "on the headset");

    let pulled = Instant::now();
    the_headset_pulled_out(desktop, &mut qmp);
    let gone = pulled.elapsed();
    graph.until("the headset's device and sink gone", |graph| {
        (graph.get(headset.device).is_none() && graph.get(headset.sink).is_none()).then_some(())
    });
    let let_go = pulled.elapsed();
    let links = graph.until("the stream moved to the card's sink and running", |graph| {
        linked_and_running(graph, stream, the_sink_named(graph, &card.sink_name)?)
    });
    let moved = pulled.elapsed();
    let default = graph.until("the card's sink the default again", |graph| {
        the_default(graph, "default.audio.sink").filter(|name| *name == card.sink_name)
    });
    println!(
        "{MEASURED} the headset pulled out: QEMU said it gone {gone:?} after the ask, the policy \
         let go of it {let_go:?} after, and the stream was moved to {} and ran {moved:?} after: \
         {links:?}; the default sink {default}",
        card.sink_name
    );
    the_kernel_plays(desktop, PLAYBACK, "once the headset is gone");
    drop(player);
}

/// The policy's journal, said: its messages of this boot, the cards taken
/// and let go of among them; and nothing in the sound services' journal
/// from the line `from` on says the confinement refused anything.
fn the_policy_s_journal(desktop: &Desktop, from: usize) {
    let unit = super::ada_s_policy();
    println!(
        "{MEASURED} the policy's journal:\n{}",
        desktop.as_root(&format!(
            "journalctl -b -q --no-pager -o short-monotonic _SYSTEMD_UNIT={unit} \
             + SYSLOG_IDENTIFIER={THE_POLICY}"
        ))
    );
    let journal = the_sound_services_journal(desktop);
    let refused: Vec<&str> = journal
        .lines()
        .skip(from)
        .filter(|line| {
            [
                "Read-only file system",
                "Permission denied",
                "Operation not permitted",
                "Address family not supported",
            ]
            .iter()
            .any(|refused| line.contains(refused))
        })
        .collect();
    assert!(
        refused.is_empty(),
        "the confinement refused a sound service something:\n{}",
        refused.join("\n")
    );
}

/// Verifies: REQ-MEDIAPOLICY-2, REQ-MEDIAPOLICY-3, REQ-MEDIAPOLICY-4, REQ-MEDIAPOLICY-5, REQ-MEDIAPOLICY-6, REQ-MEDIAPOLICY-7, REQ-MEDIAPOLICY-11, REQ-MEDIAPOLICY-13, REQ-MEDIAPOLICY-18, REQ-MEDIAPOLICY-22.
/// Technique: scenario, with faults injected (the policy killed by
/// `SIGABRT` while a listener records, a USB headset pulled out). Oracle:
/// observation, the daemon's graph, the kernel's streams and what the
/// listener recorded, held to WirePlumber's names; the policy's memory held
/// to its budget, WirePlumber's recorded memory the comparison.
#[test]
fn a_desktop_s_sound_is_held_by_its_own_policy_in_wireplumber_s_place() {
    // D-20261229-1411: on a desktop with an Intel HD Audio card and a USB
    // port, ada's card hosted by atomos-media-policy, named as WirePlumber
    // names it, its sink and source the defaults; a stream with no target
    // linked to the sink and played; the policy's memory within its budget
    // and beside WirePlumber's; the policy crashed while the stream plays
    // and a listener records the sink, and back, the card's nodes lingering,
    // the same nodes, the listener hearing no gap (the coordinator's
    // decision 3 of 2026-12-29); the stream ended and the idle sink
    // suspended after its seconds of silence, then the card hosted anew,
    // its sink made anew by its name and played to; a USB headset plugged
    // in, played to, and pulled out, its stream moved to the card.
    let at = workspace();
    let desktop = a_desktop_with_a_usb_port(&at);
    the_card_is_hers_by_her_seat(&desktop);
    let from = the_sound_services_journal(&desktop).lines().count();
    let place = place_of(&desktop, 0);
    let mut graph = Graph::followed(&desktop);
    let card = hosted_by_the_policy(&mut graph, &place, true);
    the_defaults_written(&mut graph, &card);
    the_policy_s_memory(&desktop, "with the card hosted, nothing playing");
    let (player, stream) = a_stream_plays_on_the_default_sink(&desktop, &mut graph, &card);
    the_policy_s_memory(&desktop, "with the stream playing");
    let lingered = a_listener_hears_on_through_a_restart_of_the_policy(
        &desktop,
        &mut graph,
        (&card, stream),
        &place,
    );
    the_idle_sink_is_suspended(&desktop, &mut graph, (&card, stream), player);
    let card = the_card_hosted_anew(&desktop, &mut graph, (&card.sink_name, lingered), &place);
    a_pulled_headset_s_stream_moves_to_the_card(&desktop, &mut graph, &card);
    drop(graph);
    the_policy_s_journal(&desktop, from);
}

/// The output route of the card's device `device`, as the graph lists its
/// `Route` parameter: its index, its device, and each channel's volume.
fn the_output_route(graph: &Graph<'_>, device: u64) -> Option<(u64, u64, Vec<f64>)> {
    graph
        .params(device, "Route")
        .iter()
        .find(|route| route.get("direction").and_then(Value::as_str) == Some("Output"))
        .and_then(route_of)
}

/// Whether every one of `volumes` is `volume`, within what the card's
/// mixer rounds it to.
fn all_at(volumes: &[f64], volume: f64) -> bool {
    !volumes.is_empty() && volumes.iter().all(|read| (read - volume).abs() < 0.02)
}

/// A desktop with its sound card whose home is a dataset of its pool, so
/// that what is kept in it outlives a reboot, `ada` logged in.
fn a_desktop_whose_home_outlives_a_reboot(at: &std::path::Path) -> Desktop {
    let (machine, port, key, root) = a_desktop_whose_home_is_a_dataset(at, "hardware: [audio]\n");
    Desktop::held(machine, port, (key, root), &[]).0
}

/// Verifies: REQ-MEDIAPOLICY-8, REQ-MEDIAPOLICY-9. Technique: scenario, a
/// reboot from within. Oracle: observation, the card's route as the daemon
/// lists it after the reboot, and the policy's own file of the person's
/// choices.
#[test]
fn a_volume_set_as_the_settings_set_it_is_the_card_s_again_after_a_reboot() {
    // D-20261229-1411: ada sets her card's output volume as the Settings
    // set it -- the device's Route parameter, its volumes and `save`, which
    // ACP marks the person's choice -- the policy keeps it in her home's
    // state, her home a dataset of the machine's pool, and the machine is
    // started again from within: the card, hosted again by the new boot's
    // policy, has the volume she set, where it had another before (the
    // control); a file of her own beside the policy's is there again (the
    // control that her home outlived the reboot).
    let at = workspace();
    let mut desktop = a_desktop_whose_home_outlives_a_reboot(&at);
    the_card_is_hers_by_her_seat(&desktop);
    let place = place_of(&desktop, 0);
    let (volume, index) = {
        let mut graph = Graph::followed(&desktop);
        let card = hosted_by_the_policy(&mut graph, &place, true);
        let (index, on, volumes) = graph.until("the card's output route", |graph| {
            the_output_route(graph, card.device)
        });
        // A volume the route does not have yet: the control.
        let volume = if all_at(&volumes, 0.3) { 0.6 } else { 0.3 };
        println!(
            "{MEASURED} the output route {index} on device {on} before: {volumes:?}; set to \
             {volume}"
        );
        let channels = vec![volume.to_string(); volumes.len()].join(", ");
        set(
            &desktop,
            card.device,
            "Route",
            &format!(
                "{{ \"index\": {index}, \"device\": {on}, \"props\": {{ \"mute\": false, \
                 \"channelVolumes\": [ {channels} ] }}, \"save\": true }}"
            ),
        );
        let read = graph.until("the route at the volume set", |graph| {
            the_output_route(graph, card.device)
                .filter(|(at, _, volumes)| *at == index && all_at(volumes, volume))
        });
        println!("{MEASURED} the route read back: {read:?}");
        (volume, index)
    };
    let kept = desktop.as_ada(&format!(
        "cat {CHOICES} 2>&1 || echo 'not there'; echo kept > {HER_OWN}; \
         findmnt -n -o TARGET,FSTYPE,SOURCE -T \"$HOME\""
    ));
    println!("{MEASURED} the person's choices kept before the reboot:\n{kept}");
    let (before, after) = desktop.rebooted();
    println!("{MEASURED} started again: boot {before} became {after}");
    let hers = desktop.as_ada(&format!("cat {HER_OWN} 2>&1"));
    assert!(
        hers.trim() == "kept",
        "her home did not outlive the reboot, her own file gone with it: {hers}"
    );
    let mut graph = Graph::followed(&desktop);
    let card = hosted_by_the_policy(&mut graph, &place, true);
    let read = graph.within(|graph| {
        the_output_route(graph, card.device)
            .filter(|(at, _, volumes)| *at == index && all_at(volumes, volume))
    });
    let route = the_output_route(&graph, card.device);
    let choices = desktop.as_ada(&format!(
        "cat {CHOICES} 2>&1 || echo 'not there'; echo \"her own file: $(cat {HER_OWN} 2>&1)\"; \
         ls -la \"${{XDG_STATE_HOME:-$HOME/.local/state}}\" \
         \"${{XDG_STATE_HOME:-$HOME/.local/state}}/atomos-media-policy\" 2>&1; \
         findmnt -n -o TARGET,FSTYPE,SOURCE -T \"$HOME\""
    ));
    println!("{MEASURED} the route after the reboot: {route:?}; the choices:\n{choices}");
    if let Err(why) = read {
        panic!(
            "the card's output route {index} is not at {volume} after the reboot ({why}): {route:?}, \
             its routes {}; the choices:\n{choices}\nthe sound services' journal:\n{}",
            Value::Array(graph.params(card.device, "Route")),
            the_sound_services_journal(&desktop)
        );
    }
}

/// A machine with a sound card and no desktop session -- the bounded
/// fixture's file saying `hardware: [audio]` and nothing of a desktop --,
/// on the desktop machine's hardware, which has the card and a screen for
/// the consoles: booted with every claim it makes held, `ada` logged in
/// over SSH, a login no seat has.
fn a_machine_with_a_sound_card_and_no_desktop(at: &std::path::Path) -> Desktop {
    a_machine_saying(
        at,
        ("", "hardware: [audio]\n", With::NoDesktop),
        |network| its_hardware(at, network),
        &[],
        Target::Vm,
    )
    .0
}

/// The card is not `ada`'s while no session of hers is at the seat -- her
/// logins over SSH have no seat --, and the policy hosts nothing: the
/// control of [`a_console_session_at_the_seat`].
fn the_card_is_not_hers_without_a_session_at_the_seat(machine: &Desktop) {
    let said = machine.as_ada(
        "test -r /dev/snd/controlC0 && test -w /dev/snd/controlC0 && echo opens || echo refused",
    );
    let hosted: Vec<String> = the_graph_once(machine)
        .iter()
        .filter_map(|object| text(object, "device.name"))
        .filter(|name| name.starts_with("alsa_card."))
        .collect();
    println!(
        "{MEASURED} before a session at the seat: the card's control device {}; cards hosted: \
         {hosted:?}; logind:\n{}",
        said.trim(),
        machine.as_root("loginctl list-sessions --no-legend; loginctl show-user ada -p Display")
    );
    assert_eq!(
        said.trim(),
        "refused",
        "the card is ada's with no session of hers at the seat"
    );
    assert!(
        hosted.is_empty(),
        "a card is hosted with nobody at the seat"
    );
}

/// Every playback control of the card at its full volume, unmuted, set by
/// root through ALSA's mixer before the policy hosts the card: so that the
/// first volume the card's output is found at once hosted is the policy's
/// and not what the mixer held. What the mixer says then.
fn the_mixer_at_its_full_volume(machine: &Desktop) -> String {
    let said = machine.as_root(
        "amixer -c 0 scontrols | sed -n \"s/^Simple mixer control '\\(.*\\)',[0-9]*$/\\1/p\" | \
         while read -r control; do amixer -c 0 -q sset \"$control\" 100% unmute 2>/dev/null; \
         done; amixer -c 0",
    );
    println!("{MEASURED} the card's mixer before the policy hosts it:\n{said}");
    assert!(
        said.contains("[100%]"),
        "no control of the card's mixer is at its full volume:\n{said}"
    );
    said
}

/// A session of `ada`'s on the second console, opened as `login` opens one
/// -- PAM's `login` service, the console its terminal, `pam_systemd`
/// registering it with logind on the seat -- and brought to the seat's
/// screen by logind (`loginctl activate`, which switches to its console):
/// a person at a machine with no desktop. What logind says of it and of
/// her: which of her sessions it elects her `Display`, and whether the
/// console's is active.
fn a_console_session_at_the_seat(machine: &Desktop) -> String {
    let said = machine.as_root(
        "systemd-run -q --unit=ada-console -p Type=exec -p PAMName=login -p TTYPath=/dev/tty2 \
         -p TTYReset=yes -p TTYVHangup=yes -p StandardInput=tty-force -p StandardOutput=tty \
         -p User=ada sleep infinity; \
         for session in $(loginctl list-sessions --no-legend | awk '{print $1}'); do \
         [ \"$(loginctl show-session \"$session\" -p TTY --value)\" = tty2 ] && id=$session; \
         done; \
         echo \"console session: $id\"; loginctl activate \"$id\"; \
         loginctl show-session \"$id\" -p Id -p Seat -p VTNr -p TTY -p Type -p Class -p Active \
         -p State; \
         display=$(loginctl show-user ada -p Display --value); echo \"display: $display\"; \
         loginctl show-session \"$display\" -p Id -p Seat -p Type -p Class -p Remote -p Active; \
         loginctl show-user ada -p Sessions",
    );
    println!("{MEASURED} ada's console session at the seat:\n{said}");
    assert!(
        said.lines()
            .any(|line| line.starts_with("console session: ") && line.len() > 17),
        "no session of ada's on the second console:\n{said}"
    );
    said
}

/// The card's output route on a fresh home at its first volume
/// ([`FIRST_VOLUME`], REQ-MEDIAPOLICY-17), every channel, though the card's
/// mixer was at its full volume before the policy hosted it (`mixer`, the
/// control); and kept as no choice of the person's: the policy's file of
/// her choices holds no volume of the route.
fn the_first_volume_on_a_fresh_home(
    machine: &Desktop,
    graph: &mut Graph<'_>,
    card: &Hosted,
    mixer: &str,
) {
    let cubic = |volume: f64| volume.cbrt();
    let (index, on, volumes) =
        graph.until("the card's output route at its first volume", |graph| {
            the_output_route(graph, card.device).filter(|(_, _, volumes)| {
                !volumes.is_empty()
                    && volumes
                        .iter()
                        .all(|volume| (cubic(*volume) - FIRST_VOLUME).abs() < FIRST_VOLUME_NEAR)
            })
        });
    let routes = Value::Array(graph.params(card.device, "Route"));
    let said = machine.as_ada(&format!(
        "cat {CHOICES} 2>&1 || echo 'no choices kept'; amixer -c 0 2>&1 || true"
    ));
    println!(
        "{MEASURED} a fresh home's first volume: the output route {index} on device {on} at \
         {volumes:?} (on the cubic scale {:?}), the card's mixer at its full volume before \
         ({} lines of it said); the routes: {routes}; the choices and the mixer now:\n{said}",
        volumes
            .iter()
            .map(|volume| cubic(*volume))
            .collect::<Vec<_>>(),
        mixer.lines().count()
    );
    assert!(
        !said
            .lines()
            .any(|line| line.starts_with("volume\t") || line.starts_with("volume ")),
        "the first volume was kept as the person's choice:\n{said}"
    );
}

/// Verifies: REQ-MEDIAPOLICY-1, REQ-MEDIAPOLICY-17, REQ-MEDIAPOLICY-20.
/// Technique: scenario, with a control: the card not the person's before
/// her console session is at the seat, and the card's mixer at its full
/// volume before the policy hosts it. Oracle: observation, logind's word of
/// the sessions, the daemon's graph and the kernel's stream; the first
/// volume the requirement says.
#[test]
fn a_person_s_console_session_at_the_seat_of_a_machine_with_no_desktop_plays_through_the_card() {
    // The coordinator's ruling 2 of 2026-12-29: a machine with a sound card
    // and no desktop, ada at its console, her sound held by her policy as a
    // desktop's person's is -- nothing that played goes silent; and her
    // home fresh, the card's output at its first volume (ruling 4).
    let at = workspace();
    let machine = a_machine_with_a_sound_card_and_no_desktop(&at);
    let from = the_sound_services_journal(&machine).lines().count();
    the_card_is_not_hers_without_a_session_at_the_seat(&machine);
    let mixer = the_mixer_at_its_full_volume(&machine);
    a_console_session_at_the_seat(&machine);
    the_card_is_hers_by_her_seat(&machine);
    let place = place_of(&machine, 0);
    let mut graph = Graph::followed(&machine);
    let card = hosted_by_the_policy(&mut graph, &place, true);
    the_defaults_written(&mut graph, &card);
    the_first_volume_on_a_fresh_home(&machine, &mut graph, &card, &mixer);
    let (player, _) = a_stream_plays_on_the_default_sink(&machine, &mut graph, &card);
    drop(player);
    drop(graph);
    the_policy_s_journal(&machine, from);
}

/// Verifies: REQ-MEDIAPOLICY-21. Technique: partition, the image's own
/// access configuration read as the daemon merges it, and a client of the
/// programs' socket asked of. Oracle: observation, the
/// client's access as the daemon's `module-access` decided it
/// (`pipewire.access`), and its stream made at once -- what a client held
/// for a manager's grant, `default` in the socket mode, could not make.
#[test]
fn a_client_on_the_programs_socket_plays_with_no_manager_granting_it() {
    // The review's finding 5 (2026-12-29): the image works because
    // Debian's pipewire.conf leaves module-access in its legacy mode, and
    // the policy grants nothing; held here, so that the day the access is
    // put in its socket mode with `pipewire-0 = "default"` and no manager
    // granting, this fails.
    let at = workspace();
    let machine = a_machine_with_a_sound_card_and_no_desktop(&at);
    let said = machine.as_ada("pw-config --name pipewire.conf list context.modules");
    // Each file's section as it is written, its comments with it: what the
    // daemon reads is the rest of each line.
    let modules: String = said
        .lines()
        .map(|line| line.split_once('#').map_or(line, |(read, _)| read))
        .collect::<Vec<_>>()
        .join("\n");
    let access = modules
        .find("libpipewire-module-access")
        .and_then(|from| modules.get(from..))
        .and_then(|rest| rest.split("name =").next())
        .unwrap_or_default();
    println!("{MEASURED} module-access as the daemon reads its configuration: {access}");
    assert!(
        !access.is_empty() && !modules.contains("access.socket"),
        "the daemon's module-access is not in its legacy mode:\n{said}"
    );
    let mut graph = Graph::followed(&machine);
    let wave = tone(10);
    machine.write_as_ada(TONE_FILE, wave.get(44..).expect("a WAVE header"));
    let player = PwCli::of(machine.started("ada", PLAYER));
    graph.hear("pw-play", &player);
    let (stream, client) = graph.until("pw-play's stream, made at once", |graph| {
        let stream = graph.node_with("Stream/Output/Audio", "application.name", "pw-play")?;
        let client = number(graph.get(stream)?, "client.id")?;
        Some((stream, graph.get(client)?.clone()))
    });
    let props = client.pointer("/info/props").cloned().unwrap_or_default();
    println!("{MEASURED} pw-play's stream {stream}, its client: {props}");
    assert_eq!(
        text(&client, "pipewire.access").as_deref(),
        Some("unrestricted"),
        "pw-play's client is not whole at once: {props}"
    );
    if let Some(socket) = text(&client, "pipewire.sec.socket") {
        assert_eq!(
            socket, "pipewire-0",
            "pw-play's client came by another socket"
        );
    }
    drop(player);
}

/// What root reads of `ada`'s processes, and of hers alone -- every
/// process in her user's slice, which holds her service manager's units,
/// PipeWire's daemon among them, and her session slice, the policy's --: a
/// line `<pid> <name> <device file>` for each descriptor of a capture PCM
/// one holds open (`/dev/snd/pcmC<card>D<device>c`), read through the
/// slice's control groups and each process's descriptors, never a scan of
/// the machine's.
const CAPTURE_HELD: &str = "uid=$(id -u ada); \
    find /sys/fs/cgroup/user.slice/user-$uid.slice -name cgroup.procs -exec cat {} + \
    | sort -un | while read -r pid; do \
    for fd in /proc/$pid/fd/*; do target=$(readlink \"$fd\" 2>/dev/null) || continue; \
    case \"$target\" in /dev/snd/pcmC*c) echo \"$pid $(cat /proc/$pid/comm) $target\";; esac; \
    done; done; echo end";

/// What root runs to wait until logind says `ada`'s session is active, or
/// not, as `{wanted}` says, an answer's timeout `{bound}` at most: logind
/// hears the console switched after the kernel did it, once `SwitchTo` has
/// answered, and says it then.
const ACTIVE_SAID: &str = "session=$(loginctl show-user ada -p Display --value); \
    timeout {bound} sh -c 'until [ \"$(loginctl show-session '$session' -p Active --value)\" \
    = {wanted} ]; do sleep 0.1; done'; \
    echo \"Active=$(loginctl show-session $session -p Active --value)\"";

/// The capture PCMs `ada`'s processes hold open ([`CAPTURE_HELD`]), read
/// `when`, said.
fn capture_held(desktop: &Desktop, when: &str) -> Vec<String> {
    let said = desktop.as_root(CAPTURE_HELD);
    assert!(
        said.lines().any(|line| line == "end"),
        "ada's processes not read {when}: {said}"
    );
    let held: Vec<String> = said
        .lines()
        .filter(|line| *line != "end")
        .map(str::to_owned)
        .collect();
    println!("{MEASURED} capture PCMs ada's processes hold {when}: {held:?}");
    held
}

/// The seat switched by root to the console `terminal` -- logind's
/// `SwitchTo`, as a person's switch to another session's console asks it:
/// the second, where the desktop image has no session and no login
/// (D-20261226-1715), so that `ada`'s session leaves the screen to none --,
/// waited for until logind says her session is active on the first and on
/// no other ([`ACTIVE_SAID`]).
fn the_seat_switched_to(desktop: &Desktop, terminal: u32) {
    let wanted = if terminal == 1 { "yes" } else { "no" };
    let until_said = ACTIVE_SAID
        .replace("{bound}", &Timeout::Answer.duration().as_secs().to_string())
        .replace("{wanted}", wanted);
    let said = desktop.as_root(&format!(
        "busctl call org.freedesktop.login1 /org/freedesktop/login1/seat/seat0 \
         org.freedesktop.login1.Seat SwitchTo u {terminal}; {until_said}"
    ));
    println!("{MEASURED} the seat switched to console {terminal}: {said}");
    assert!(
        said.lines().any(|line| line == format!("Active={wanted}")),
        "ada's session not Active={wanted} on console {terminal}: {said}"
    );
}

/// The kernel's loopback card -- `snd-aloop`, a microphone of no
/// hardware's, whose capture a test can feed -- loaded by root as card 1,
/// and hosted by the policy for `ada`: a source of its device's, by its
/// global and its name, waited for.
fn a_virtual_microphone(desktop: &Desktop, graph: &mut Graph<'_>) -> (u64, String) {
    let said =
        desktop.as_root("modprobe snd-aloop index=1 && udevadm settle && cat /proc/asound/cards");
    println!("{MEASURED} the loopback card loaded:\n{said}");
    let card = format!("alsa_card.{}", place_of(desktop, 1));
    graph.until(&format!("{card}'s source"), |graph| {
        let device = graph.of("Device").find_map(|(id, device)| {
            (text(device, "device.name").as_deref() == Some(card.as_str())).then_some(id)
        })?;
        graph
            .nodes_of("Audio/Source", device)
            .into_iter()
            .find_map(|node| Some((node, text(graph.get(node)?, "node.name")?)))
    })
}

/// Whether `recorder` is linked from `source`, each link active, and runs.
fn recording_from(graph: &Graph<'_>, source: u64, recorder: u64) -> Option<()> {
    let links = graph.links(source, Some(recorder));
    (!links.is_empty()
        && links.iter().all(|(_, state)| state == "active")
        && graph.state(recorder).as_deref() == Some("running"))
    .then_some(())
}

/// A recorder of `ada`'s -- `pw-record`, a unit of her service manager's --
/// recording the source named `name`, waited for until the policy linked
/// it from `source` and it runs: its stream's global.
fn a_recorder(desktop: &Desktop, graph: &mut Graph<'_>, (source, name): (u64, &str)) -> u64 {
    desktop.as_ada(&format!(
        "systemd-run --user --unit=away-recorder --collect -q pw-record --target {name} \
         {RECORDED} away.wav"
    ));
    let recorder = graph.until("the recorder's stream", |graph| {
        graph.node_with("Stream/Input/Audio", "application.name", "pw-record")
    });
    graph.until(
        "the recorder linked from the microphone and running",
        |graph| recording_from(graph, source, recorder),
    );
    recorder
}

/// Verifies: REQ-MEDIAPOLICY-23. Technique: state transition, with its
/// breaker (the policy stopped before the session leaves the screen).
/// Oracle: observation, the capture PCMs `ada`'s processes hold open, read
/// through her slice's control groups and their descriptors, the daemon's
/// graph and the kernel's playback stream.
#[test]
fn a_session_away_from_the_screen_records_nothing_and_plays_on() {
    // attack-r7's finding 7, the coordinator's ruling of 2026-12-29 17:44:
    // on a desktop with an HD Audio card, ada records from a microphone --
    // the kernel's loopback card, which the policy hosts for her -- while
    // a tone plays on the card; her session leaves the seat's screen to the
    // second console, where no session is, and no process of hers holds a
    // capture PCM open, the recorder is linked from nothing, and the tone
    // plays on; back at the screen, the microphone is made anew and the
    // recorder linked to it. The breaker: the policy stopped -- its nodes
    // lingering in the daemon as they do (REQ-MEDIAPOLICY-18) -- and her
    // session away again: the microphone stays open in her daemon, and the
    // oracle says so.
    let at = workspace();
    let desktop = a_desktop_with_a_usb_port(&at);
    the_card_is_hers_by_her_seat(&desktop);
    let mut graph = Graph::followed(&desktop);
    let card = hosted_by_the_policy(&mut graph, &place_of(&desktop, 0), true);
    let (source, name) = a_virtual_microphone(&desktop, &mut graph);
    let recorder = a_recorder(&desktop, &mut graph, (source, &name));
    let (player, stream) = a_player(&desktop, &mut graph, Some(&card.sink_name));
    graph.until("the tone linked to the card and running", |graph| {
        linked_and_running(graph, stream, card.sink)
    });
    let held = capture_held(&desktop, "at the screen, recording");
    assert!(
        held.iter().any(|line| line.contains("/dev/snd/pcmC1D")),
        "the control: the microphone is not open while ada records: {held:?}"
    );

    the_seat_switched_to(&desktop, 2);
    graph.until("the microphone closed and the recorder cut", |graph| {
        (graph.get(source).is_none() && graph.links(source, Some(recorder)).is_empty())
            .then_some(())
    });
    let held = capture_held(&desktop, "away from the screen");
    assert!(
        held.is_empty(),
        "ada's processes record away from the screen: {held:?}"
    );
    graph.until("the tone playing on", |graph| {
        linked_and_running(graph, stream, card.sink)
    });
    the_kernel_plays(&desktop, PLAYBACK, "away from the screen");

    the_seat_switched_to(&desktop, 1);
    graph.until(
        "the microphone made anew and the recorder linked to it",
        |graph| {
            let again = graph.node_with("Audio/Source", "node.name", &name)?;
            recording_from(graph, again, recorder)
        },
    );
    assert!(
        !capture_held(&desktop, "back at the screen").is_empty(),
        "the microphone not open again back at the screen"
    );

    // The breaker: the policy stopped, its nodes lingering, the session
    // away again -- nobody closes the microphone, and the oracle finds it.
    desktop.as_root(&format!("systemctl stop {}", super::ada_s_policy()));
    the_seat_switched_to(&desktop, 2);
    let held = capture_held(&desktop, "away, the policy stopped (the breaker)");
    assert!(
        held.iter().any(|line| line.contains("/dev/snd/pcmC1D")),
        "the breaker: the oracle finds no microphone open with the policy stopped: {held:?}"
    );
    drop(player);
}

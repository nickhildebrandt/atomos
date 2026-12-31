// SPDX-License-Identifier: Apache-2.0

//! Sound that goes on (the owner's "the sound stack rock solid",
//! D-20261224-0540; roadmap M22.400), on a booted desktop session whose
//! sound atomos's own policy, `atomos-media-policy`, holds in WirePlumber's
//! place ([decision 0332's amendment of 2026-12-29](../../../../docs/decisions/0332-atomos-pipewire-the-one-native-protocol-client.md),
//! D-20261229-1411): a tone that plays without end, a stream with no target
//! of its own,
//!
//! - follows a USB sound card plugged in over QMP while it plays, which
//!   the policy ranks above the machine's own card, where nobody chose;
//!   goes back to the machine's card when the person chooses it, her
//!   choice above every rank; follows the USB card when she chooses it,
//!   falls back to the machine's card when it is pulled out, and follows
//!   it again by itself when it is plugged into the same port again, her
//!   choice kept;
//! - and plays on after each of a hundred wakes, the machine put to sleep
//!   as logind puts it and woken over QMP as a key press wakes it.
//!
//! The policy's own restart under a playing stream, the third of lane
//! soundcontinuity's claims as it stands in the policy's world, is
//! `media_policy`'s.
//!
//! Each step is read back from the machine itself: the daemon's graph as it
//! changes (`hosted_sound`'s [`Graph`], one `pw-dump --monitor` over one
//! login), so that every wait ends at the event that meets it or at an
//! answer's timeout; the kernel's own state of the card's stream, its
//! pointer read twice; and what the sink writes to its card, its monitor,
//! recorded and found to carry the tone at its frequency. Every finding is
//! printed on a line of its own that starts with [`MEASURED`].

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::time::{Duration, Instant};

use atomos_json::Value;
use atomos_testkit::qemu::workspace;
use atomos_testkit::timeout::Timeout;

use super::alarms::Desktop;
use super::hosted_sound::{
    Graph, HEADSET_PLAYBACK, PLAYER, TONE_FILE, a_desktop_with_a_usb_port, text,
    the_headset_plugged_in, the_headset_pulled_out,
};
use super::media::{
    CAPTURE, PLAYBACK, RECORDED, TONE, a_desktop_with_a_sound_card, heard, samples,
    the_card_is_hers_by_her_seat, tone,
};
use super::media_policy::the_default;

/// What starts every line of a finding.
const MEASURED: &str = "MEASURED sound-continuity";

/// Wakes the machine is put through, each with the tone playing.
const WAKES: u32 = 100;

/// The unit of `ada`'s that plays the tone: [`PLAYER`] in her service
/// manager, so that it plays on whatever becomes of a login over a sleep.
const PLAYER_UNIT: &str = "continuity-tone";

/// A sink as the graph lists it: its global and its `node.name`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Sink {
    /// Its global.
    id: u64,
    /// Its `node.name`.
    name: String,
}

/// The default sink in effect, as the policy wrote it
/// (`default.audio.sink`), where a sink of that name is in the graph.
fn the_default_sink(graph: &Graph<'_>) -> Option<Sink> {
    let name = the_default(graph, "default.audio.sink")?;
    let id = graph.node_with("Audio/Sink", "node.name", &name)?;
    Some(Sink { id, name })
}

/// The USB card's sink: the sink named for a place on USB (`-usb-`), as the
/// policy names a USB card's nodes from the place udev gives the card.
fn the_usb_sink(graph: &Graph<'_>) -> Option<Sink> {
    graph.of("Node").find_map(|(id, node)| {
        let name = text(node, "node.name")?;
        (text(node, "media.class").as_deref() == Some("Audio/Sink") && name.contains("-usb-"))
            .then_some(Sink { id, name })
    })
}

/// Whether the stream `stream` plays on the sink `sink` alone: linked to
/// it, every link active, linked nowhere else, and both running.
fn plays_on(graph: &Graph<'_>, stream: u64, sink: u64) -> bool {
    let links = graph.links(stream, Some(sink));
    !links.is_empty()
        && graph.links(stream, None).len() == links.len()
        && links.iter().all(|(_, state)| state == "active")
        && graph.state(sink).as_deref() == Some("running")
        && graph.state(stream).as_deref() == Some("running")
}

/// The stream `stream` on the default sink, which is `sink`, and playing
/// there, waited for as the graph changes: how long it took from `since`.
fn on_the_default(
    graph: &mut Graph<'_>,
    (stream, sink): (u64, &Sink),
    what: &str,
    since: Instant,
) -> Duration {
    graph.until(what, |graph| {
        (the_default_sink(graph).as_ref() == Some(sink) && plays_on(graph, stream, sink.id))
            .then_some(())
    });
    let took = since.elapsed();
    println!(
        "{MEASURED} {what}: the stream {stream} on {} {took:?} after",
        sink.name
    );
    took
}

/// The tone played without end by [`PLAYER`], a unit of `ada`'s, a stream
/// with no target of its own, waited for until the policy linked it to the
/// default sink -- the card's -- and it runs there, the kernel's stream
/// with it: its stream's global, and the sink.
fn the_tone_plays(desktop: &Desktop, graph: &mut Graph<'_>) -> (u64, Sink) {
    let wave = tone(10);
    desktop.write_as_ada(TONE_FILE, wave.get(44..).expect("a WAVE header"));
    let card = graph.until("the card's sink the default", the_default_sink);
    let started = Instant::now();
    desktop.as_ada(&format!(
        "systemd-run --user --unit={PLAYER_UNIT} --collect -q sh -c '{PLAYER}'"
    ));
    let stream = graph.until("pw-play's stream", |graph| {
        graph.node_with("Stream/Output/Audio", "application.name", "pw-play")
    });
    on_the_default(
        graph,
        (stream, &card),
        "the tone started on the card's sink",
        started,
    );
    the_kernel_runs(desktop, PLAYBACK, "the tone started");
    (stream, card)
}

/// The kernel's stream at `status` running, its pointer moving: read twice,
/// a twentieth of a second apart, `when`. Where the kernel started the
/// stream anew between the two readings -- its trigger time moved, as after
/// an underrun the sound server recovers from -- the pointers of two runs
/// are not compared: the restart is said, and not failed, as an underrun on
/// a shared host is a speed's matter (§5d rule 45; measurement 0157's
/// readings say theirs the same way).
fn the_kernel_runs(desktop: &Desktop, status: &str, when: &str) {
    let said = desktop.as_ada(&format!("cat {status}; sleep 0.05; cat {status}"));
    let field = |name: &str| -> Vec<String> {
        said.lines()
            .filter_map(|line| line.trim().strip_prefix(name))
            .map(|rest| rest.trim_start_matches([' ', '\t', ':']).trim().to_owned())
            .collect()
    };
    let pointers: Vec<u64> = field("hw_ptr")
        .iter()
        .filter_map(|pointer| pointer.parse().ok())
        .collect();
    let triggers = field("trigger_time");
    let restarted = matches!(triggers.as_slice(), [first, then] if first != then);
    let running = said.matches("state: RUNNING").count();
    println!(
        "{MEASURED} {status} {when}: {running} running of 2, its pointer at {pointers:?}, \
         started at {triggers:?}{}",
        if restarted {
            ", started anew between the readings"
        } else {
            ""
        }
    );
    assert!(
        running == 2 && (restarted || matches!(pointers.as_slice(), [first, then] if then > first)),
        "the kernel's stream {status} does not run with its pointer moving {when}:\n{said}"
    );
}

/// What the sink `sink` writes to its card, its monitor, recorded for a
/// second (`stream.capture.sink`): the tone at its frequency, `when` said
/// with the measurement.
fn the_sink_carries_the_tone(desktop: &Desktop, sink: &Sink, when: &str) {
    let bound = Timeout::Answer.duration().as_secs();
    let said = desktop.as_ada(&format!(
        "rm -f continuity.wav\n\
         timeout {bound} pw-record --target {} -P '{{ stream.capture.sink = true }}' {RECORDED} \
         continuity.wav & recording=$!\n\
         sleep 1; kill -INT $recording; wait $recording || true",
        sink.name
    ));
    let (frequency, level) = heard(&samples(&desktop.read_as_ada("continuity.wav")));
    println!(
        "{MEASURED} {when}: {}'s monitor carries {frequency:.2} Hz at an RMS of {level:.4}{said}",
        sink.name
    );
    assert!(
        (frequency - TONE).abs() < TONE / 100.0 && level > 0.05,
        "{when}, {} does not carry the tone: {frequency} Hz at {level}",
        sink.name
    );
}

/// Whether the sink `sink` plays what it is given at a volume a person
/// hears, as its `Props` say -- not muted, and every channel's volume above
/// none: its volumes said, or why not. A monitor carries what is written
/// before the sink's volume, so the tone on it is not enough.
fn audible(graph: &Graph<'_>, sink: u64) -> Result<String, String> {
    let props = graph
        .get(sink)
        .and_then(|node| node.pointer("/info/params/Props"))
        .and_then(Value::as_array)
        .and_then(|props| {
            props
                .iter()
                .find(|props| props.get("channelVolumes").is_some())
        });
    let volumes: Vec<f64> = props
        .and_then(|props| props.get("channelVolumes"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_f64)
        .collect();
    let muted = props
        .and_then(|props| props.get("mute"))
        .and_then(Value::as_bool);
    let said = format!("channel volumes {volumes:?}, muted {muted:?}");
    if muted == Some(false) && !volumes.is_empty() && volumes.iter().all(|volume| *volume > 0.0) {
        Ok(said)
    } else {
        Err(said)
    }
}

/// The person's choice of her default sink, `name`, written as the Settings
/// and PipeWire's `PulseAudio` server write it:
/// `default.configured.audio.sink` in the `default` metadata.
fn chosen_as_the_default_sink(desktop: &Desktop, name: &str) {
    let said = desktop.as_ada(&format!(
        "pw-metadata 0 default.configured.audio.sink '{{\"name\":\"{name}\"}}' Spa:String:JSON"
    ));
    println!(
        "{MEASURED} {name} chosen as the default sink: {}",
        said.trim()
    );
}

/// The machine's own card left without a stream once the tone moved: its
/// sink suspended by the policy after its seconds of silence, and the
/// kernel's playback stream closed.
fn the_card_left_is_closed(desktop: &Desktop, graph: &mut Graph<'_>, card: &Sink) {
    let left = Instant::now();
    graph.until("the machine's card's sink suspended", |graph| {
        (graph.state(card.id).as_deref() == Some("suspended")).then_some(())
    });
    let closed = desktop.as_ada(&format!("cat {PLAYBACK}"));
    println!(
        "{MEASURED} the machine's card left: suspended {:?} after the stream was on the USB \
         card; the kernel's stream {}",
        left.elapsed(),
        closed.trim()
    );
    assert!(
        closed.trim() == "closed",
        "the machine's card's stream is not closed once its sink is suspended: {closed}"
    );
}

/// Verifies: REQ-MEDIAPOLICY-4, REQ-MEDIAPOLICY-6, M22.400.
/// Technique: scenario, with faults injected (a USB sound card pulled out
/// under a playing stream). Oracle: observation, the policy's defaults and
/// the daemon's links as the graph lists them, the kernel's streams and the
/// sinks' monitors.
#[test]
fn a_playing_stream_follows_the_usb_card_the_person_chooses_and_falls_back_when_it_is_pulled_out() {
    // D-20261224-0540: ada's tone plays without end on the machine's
    // card; a USB sound card is plugged in over QMP with nobody's choice,
    // ranked above the machine's card, and takes the tone; she chooses the
    // machine's card, and the tone moves back to it; she chooses the USB
    // card, and the tone moves to it, the machine's card closed;
    // pulled out, the tone is back on the machine's card; plugged into the
    // same port again, her choice kept, the tone moves to it by itself; and
    // pulled out at the end, the machine's card carries the tone.
    let at = workspace();
    let desktop = a_desktop_with_a_usb_port(&at);
    the_card_is_hers_by_her_seat(&desktop);
    let mut graph = Graph::followed(&desktop);
    let (stream, card) = the_tone_plays(&desktop, &mut graph);

    // Plugged in, nobody's choice: the sink of the highest rank, the USB
    // card's as the policy ranks it (a USB card's nodes above one inside),
    // becomes the default, and the tone moves to it.
    let plugged = Instant::now();
    let mut qmp = the_headset_plugged_in(&desktop);
    let usb = graph.until("the USB card's sink", the_usb_sink);
    let priority = |graph: &Graph<'_>, sink: u64| {
        graph
            .get(sink)
            .and_then(|node| text(node, "priority.session"))
            .and_then(|priority| priority.parse::<i64>().ok())
    };
    let ranks = (priority(&graph, usb.id), priority(&graph, card.id));
    println!(
        "{MEASURED} plugged in with nobody's choice: {} (priority {:?}) beside {} (priority \
         {:?})",
        usb.name, ranks.0, card.name, ranks.1
    );
    assert!(
        matches!(ranks, (Some(plugged), Some(inside)) if plugged > inside),
        "the USB card's sink does not rank above the machine's card's: {ranks:?}"
    );
    on_the_default(
        &mut graph,
        (stream, &usb),
        "plugged in with nobody's choice",
        plugged,
    );

    // She chooses the machine's card: her choice above every rank, the
    // tone moves back to it with the USB card plugged in.
    let asked = Instant::now();
    chosen_as_the_default_sink(&desktop, &card.name);
    on_the_default(
        &mut graph,
        (stream, &card),
        "the machine's card chosen over the USB card's rank",
        asked,
    );
    the_kernel_runs(&desktop, PLAYBACK, "on the machine's card chosen");

    // She chooses the USB card: the tone moves to it.
    let asked = Instant::now();
    chosen_as_the_default_sink(&desktop, &usb.name);
    on_the_default(&mut graph, (stream, &usb), "the USB card chosen", asked);
    the_kernel_runs(&desktop, HEADSET_PLAYBACK, "on the USB card chosen");
    the_sink_carries_the_tone(&desktop, &usb, "the USB card chosen");
    the_card_left_is_closed(&desktop, &mut graph, &card);

    // Pulled out: back on the machine's card, her choice still hers.
    let pulled = Instant::now();
    the_headset_pulled_out(&desktop, &mut qmp);
    graph.until("the USB card's sink gone", |graph| {
        graph.get(usb.id).is_none().then_some(())
    });
    on_the_default(
        &mut graph,
        (stream, &card),
        "the USB card chosen, pulled out",
        pulled,
    );
    the_kernel_runs(&desktop, PLAYBACK, "once the USB card is gone");
    let configured = desktop.as_ada("pw-metadata 0 default.configured.audio.sink");
    assert!(
        configured.contains(&usb.name),
        "her choice is not kept once the USB card is gone: {configured}"
    );
    drop(qmp);

    // Plugged in again: her choice kept, the tone on it by itself.
    let plugged = Instant::now();
    let mut qmp = the_headset_plugged_in(&desktop);
    let again = graph.until("the USB card's sink again", the_usb_sink);
    assert_eq!(
        again.name, usb.name,
        "the USB card plugged into the same port again is named otherwise"
    );
    on_the_default(
        &mut graph,
        (stream, &again),
        "the USB card chosen, plugged in again",
        plugged,
    );
    the_kernel_runs(
        &desktop,
        HEADSET_PLAYBACK,
        "on the USB card plugged in again",
    );
    the_sink_carries_the_tone(&desktop, &again, "the USB card chosen, plugged in again");

    // Pulled out at the end: the machine's card carries the tone.
    let pulled = Instant::now();
    the_headset_pulled_out(&desktop, &mut qmp);
    on_the_default(&mut graph, (stream, &card), "pulled out at the end", pulled);
    the_kernel_runs(&desktop, PLAYBACK, "after the USB card went at the end");
    the_sink_carries_the_tone(&desktop, &card, "after the USB card went at the end");
}

/// The unit of `ada`'s that records from the default source after a wake:
/// `pw-record` in her service manager, stopped by it.
const RECORDER_UNIT: &str = "continuity-capture";

/// A recording started now in `ada`'s session, `pw-record` with no target,
/// waited for until the policy linked it from the default source -- the
/// card's -- and both run, the kernel's capture stream with it; then ended,
/// and waited for gone.
fn the_source_runs_as_it_is_recorded_from(desktop: &Desktop, graph: &mut Graph<'_>, when: &str) {
    desktop.as_ada(&format!(
        "systemd-run --user --unit={RECORDER_UNIT} --collect -q pw-record {RECORDED} \
         continuity-capture.wav"
    ));
    let recording = graph.until("pw-record's stream", |graph| {
        graph.node_with("Stream/Input/Audio", "application.name", "pw-record")
    });
    graph.until(
        "the recording linked from the default source and running",
        |graph| {
            let name = the_default(graph, "default.audio.source")?;
            let source = graph.node_with("Audio/Source", "node.name", &name)?;
            let links = graph.links(source, Some(recording));
            (!links.is_empty()
                && links.iter().all(|(_, state)| state == "active")
                && graph.state(source).as_deref() == Some("running")
                && graph.state(recording).as_deref() == Some("running"))
            .then_some(())
        },
    );
    the_kernel_runs(desktop, CAPTURE, when);
    desktop.as_ada(&format!("systemctl --user stop {RECORDER_UNIT}"));
    graph.until("the recording gone", |graph| {
        graph.get(recording).is_none().then_some(())
    });
}

/// Verifies: M22.400, REQ-MEDIAPOLICY-6. Technique: scenario, a hundred
/// sleeps and wakes while a stream plays. Oracle: observation, the daemon's
/// links and states as the graph lists them, the kernel's streams and the
/// sink's monitor.
#[test]
fn a_playing_stream_plays_on_after_each_of_a_hundred_wakes() {
    // D-20261224-0540: ada's tone plays without end; a hundred times the
    // machine sleeps, as logind puts it to sleep, and is woken over QMP:
    // each time the tone is on the card's sink again, which runs at a
    // volume a person hears, the card's stream runs with its pointer
    // moving -- never left suspended --, the sink's monitor carries the
    // tone, and the card's source runs again as it is recorded from.
    let at = workspace();
    let desktop = a_desktop_with_a_sound_card(&at);
    the_card_is_hers_by_her_seat(&desktop);
    let (stream, card) = the_tone_plays(&desktop, &mut Graph::followed(&desktop));
    let bound = Timeout::Answer.duration();
    let mut after = Vec::new();
    for wake in 1..=WAKES {
        // QMP listened to first: an event nobody listened for is gone.
        let mut qmp = desktop
            .machine
            .monitor()
            .unwrap_or_else(|why| panic!("wake {wake}: {}", atomos_error::said(&why)));
        desktop.as_root("systemd-run -q --no-block --on-active=1 systemctl suspend");
        let slept = qmp
            .awaited("SUSPEND", bound)
            .unwrap_or_else(|why| panic!("wake {wake}: {}", atomos_error::said(&why)));
        let woke = qmp
            .wake(bound)
            .unwrap_or_else(|why| panic!("wake {wake}: {}", atomos_error::said(&why)));
        let woken = Instant::now();
        drop(qmp);
        desktop.reachable(bound);
        let mut graph = Graph::followed(&desktop);
        let when = format!("after wake {wake}");
        let running = on_the_default(&mut graph, (stream, &card), &when, woken);
        let volume = audible(&graph, card.id).unwrap_or_else(|why| {
            panic!("{when}, the card's sink plays nothing a person hears: {why}")
        });
        the_kernel_runs(&desktop, PLAYBACK, &when);
        the_sink_carries_the_tone(&desktop, &card, &when);
        the_source_runs_as_it_is_recorded_from(&desktop, &mut graph, &when);
        println!("{MEASURED} wake {wake}: QMP {slept} then {woke}; the sink's {volume}");
        after.push(running);
    }
    // Said as every measure is (decision 0343): the sample's least, median
    // and most, in microseconds.
    let micros: Vec<i64> = after
        .iter()
        .map(|took| i64::try_from(took.as_micros()).unwrap_or(i64::MAX))
        .collect();
    let sample = atomos_statistics::Sample::of_integers(&micros)
        .unwrap_or_else(|why| panic!("the wakes' times: {}", atomos_error::said(&why)));
    println!(
        "{MEASURED} {WAKES} wakes: the tone on the card's sink again after QEMU's wake, in \
         microseconds: least {}, median {}, most {}",
        sample.least_rounded(),
        sample.median_rounded(),
        sample.most_rounded()
    );
}

// SPDX-License-Identifier: Apache-2.0

//! Sound that goes on (the owner's "the sound stack rock solid",
//! D-20261224-0540; roadmap M22.400, measurement 0363): on a booted desktop
//! session, a tone that plays without end goes on while a USB sound card is
//! plugged in and pulled out, while the machine sleeps and wakes a hundred
//! times, and while the sound services are restarted under the programs
//! that play.
//!
//! Each step is read back from the machine itself: the kernel's own state
//! of each card's playback stream, sampled every [`SAMPLED_EVERY`] seconds
//! on the guest's boot clock across the moment something is done to the
//! machine from outside -- a card plugged in over QMP, say -- so that the
//! time from that moment to sound on a card is the kernel's; the graph as
//! PipeWire holds it (`pw-dump`, read whole: [`Graph`]), which sink the
//! tone is linked to and which is the default; and what the default sink
//! writes to its card, its monitor, recorded and found to carry the tone
//! at its frequency. Every measurement is printed on a line of its own that
//! starts with [`MEASURED`].
//!
//! The tone is one second of the harness's 1000 Hz played again and again into
//! `pw-cat` by a unit of `ada`'s ([`PLAYER`]), a stream with no target of
//! its own: where it plays is WirePlumber's choice, the default sink.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::collections::BTreeMap;
use std::path::Path;

use atomos_hardware_harness::claims::tone::{self, Heard, LEVEL_LEAST, Stream, Volume};
use atomos_qemu::machine;
use atomos_testkit::timeout::Timeout;

use super::alarms::{CALL, Desktop, a_desktop_with};
use super::desktop::its_hardware;
use super::media::{
    CAPTURE, PLAYBACK, RATE, RECORDED, Reading, heard, samples, the_card_is_the_default,
    the_sound_services_journal, tone_samples, wave_of,
};

/// What starts every line of a measurement.
pub(crate) const MEASURED: &str = "MEASURED 0363";

/// The unit of `ada`'s that plays the tone, and the name of its stream's
/// node.
const PLAYER: &str = "tone";

/// The second of the tone the player plays again and again, raw.
const TONE_RAW: &str = "tone.raw";

/// How often, in seconds, the cards' streams are read while something is
/// done to the machine: the interval of measurement 0157's readings.
const SAMPLED_EVERY: &str = "0.05";

/// Readings of [`SAMPLED_EVERY`] in a row that find a card's stream
/// running, a second's worth, for it to have taken the tone.
const RUNS_FOR: usize = 20;

/// The words a sink's name starts with that is a card on the machine's
/// PCI bus -- its own Intel HD Audio -- and one on USB, as ALSA's card
/// profile names its node.
const ON_PCI: &str = "alsa_output.pci-";
const ON_USB: &str = "alsa_output.usb-";

/// Wakes the machine is put through, each with the tone playing.
pub(crate) const WAKES: u32 = 100;

/// A desktop session for `ada` on the desktop machine's own hardware, with
/// a USB port a sound card is plugged into while it runs.
pub(crate) fn a_desktop_with_a_usb_port(at: &Path) -> Desktop {
    a_desktop_with(at, |network| machine::Machine {
        sound: machine::Sound::HdaAndUsbPort,
        ..its_hardware(at, network)
    })
}

/// The tone played without end by [`PLAYER`], a unit of `ada`'s, from the
/// card's sink as the default: waited for until the card's stream runs and
/// the graph links the tone to the default sink, which is the card's.
pub(crate) fn the_tone_plays_on(desktop: &Desktop) {
    the_card_is_the_default(desktop);
    desktop.write_as_ada(TONE_RAW, &tone_samples(1));
    let bound = Timeout::Answer.duration().as_secs();
    let said = desktop.as_ada(&format!(
        "systemd-run --user --unit={PLAYER} --collect -q sh -c 'while :; do cat \
         \"$HOME/{TONE_RAW}\"; done | exec pw-cat --playback --raw --format s16 --rate {RATE} \
         --channels 1 -P \"{{ node.name = {PLAYER} }}\" -'\n\
         for _ in $(seq {}); do grep -q 'state: RUNNING' {PLAYBACK} && break; sleep 0.1; done\n\
         cat {PLAYBACK}",
        bound * 10
    ));
    let graph = the_graph(desktop);
    println!(
        "{MEASURED} the tone started\n{said}{}",
        graph.streams_said()
    );
    let playing = if said.contains("state: RUNNING") {
        Ok(())
    } else {
        Err("the card's stream does not run".to_owned())
    };
    playing
        .and_then(|()| the_tone_plays_on_the_default(&graph, ON_PCI))
        .unwrap_or_else(|why| {
            panic!(
                "the tone does not play on the card's sink: {why}\n{said}{}\n{}",
                graph.streams_said(),
                the_sound_services_journal(desktop)
            )
        });
}

/// The graph as PipeWire holds it, `pw-dump` read by `ada`.
pub(crate) fn the_graph(desktop: &Desktop) -> Graph {
    let dumped = desktop.as_ada("pw-dump");
    Graph::of(&dumped).unwrap_or_else(|why| panic!("pw-dump: {why}"))
}

/// The tone and a USB sound card plugged in and pulled out while it plays,
/// as the media module's policy has WirePlumber order it
/// (`atomos_modules::media::plugged_in`; desktopcompat G4 (b), B01): a
/// sound device plugged in takes the default and the running streams;
/// pulled out, the sound goes back to what was used before; a choice the
/// person makes by hand, as the Settings' Sound page does, is kept for that
/// device and wins from then on, also when it is plugged in again. One case
/// for each:
///
/// - plugged in with nobody's choice, the USB card takes the tone: it ranks
///   above the machine's card (the priorities are said and judged), its
///   stream runs, its pointer moving, the graph links the tone to it alone
///   as the default, and what its sink writes carries the tone; the
///   machine's own card, left without a stream, is closed;
/// - pulled out, the tone comes back to the machine's card within
///   [`PULLED_OUT_SILENCE`] of the reading before the pull
///   ([`a_card_pulled_out_is_followed`]);
/// - plugged in again, it takes the tone again; then the person chooses the
///   machine's card by hand, and the tone moves there; pulled out and
///   plugged in again, the machine's card plays through both, the person's
///   choice winning over the device plugged in;
/// - the person chooses the USB card by hand: the tone moves to it; pulled
///   out, it comes back to the machine's card; plugged in again, the choice
///   kept for the device, the tone moves to it by itself.
///
/// A display's sound, which the policy leaves where it is, QEMU has no
/// card for: the policy's own test holds it.
pub(crate) fn a_playing_stream_follows_a_usb_card_plugged_in_and_pulled_out(desktop: &Desktop) {
    the_tone_plays_on(desktop);
    let plug = |plugged: bool| {
        move || {
            desktop
                .machine
                .monitor()
                .and_then(|mut qmp| qmp.usb_sound_card(plugged))
                .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
        }
    };
    let pci = the_graph(desktop)
        .sink_on(ON_PCI)
        .expect("the machine's card's sink")
        .clone();

    // Plugged in, nobody's choice: it takes the tone.
    let taken = sampled_while(desktop, ON_THE_USB_CARD, RUNS_FOR, plug(true));
    let graph = the_tone_is_on(
        desktop,
        &taken,
        1,
        ON_USB,
        "plugged in with nobody's choice",
    );
    let usb = graph
        .sink_on(ON_USB)
        .expect("the USB card's sink, the default")
        .clone();
    println!(
        "{MEASURED} priorities: the machine's card {:?}, the USB card {:?}",
        pci.priority, usb.priority
    );
    assert!(
        usb.priority > pci.priority,
        "the USB card does not rank above the machine's card:\n{}",
        graph.streams_said()
    );
    the_default_sink_carries_the_tone(desktop, "the USB card plugged in");
    the_machine_s_card_is_closed(desktop);

    // Pulled out: back to what was used before.
    let pulled = sampled_while(desktop, BACK, RUNS_FOR, plug(false));
    the_tone_came_back(desktop, &pulled, &pci.name, "pulled out");

    // Plugged in again, it takes the tone again; then the person's own
    // choice of the machine's card moves it there, and holds through a
    // pull and a plug.
    let again = sampled_while(desktop, ON_THE_USB_CARD, RUNS_FOR, plug(true));
    the_tone_is_on(
        desktop,
        &again,
        1,
        ON_USB,
        "plugged in again with nobody's choice",
    );
    let chosen = sampled_while(desktop, ON_THE_MACHINE_S_CARD, RUNS_FOR, || {
        desktop.as_ada(&format!("wpctl set-default {}", pci.id));
    });
    the_tone_is_on(desktop, &chosen, 0, ON_PCI, "the machine's card chosen");
    the_tone_stays(
        desktop,
        "the machine's card chosen, the USB card pulled out",
        plug(false),
        false,
    );
    the_tone_stays(
        desktop,
        "the machine's card chosen, the USB card plugged in",
        plug(true),
        true,
    );

    // The person chooses the USB card: the tone moves to it, comes back
    // when it is pulled out, and goes to it by itself when it is plugged in
    // again.
    let usb_id = the_graph(desktop)
        .sink_on(ON_USB)
        .expect("the USB card's sink")
        .id;
    let chosen = sampled_while(desktop, ON_THE_USB_CARD, RUNS_FOR, || {
        desktop.as_ada(&format!("wpctl set-default {usb_id}"));
    });
    the_tone_is_on(desktop, &chosen, 1, ON_USB, "the USB card chosen");
    the_machine_s_card_is_closed(desktop);
    let pulled = sampled_while(desktop, BACK, RUNS_FOR, plug(false));
    the_tone_came_back(
        desktop,
        &pulled,
        &pci.name,
        "the USB card chosen, pulled out",
    );
    let kept = sampled_while(desktop, ON_THE_USB_CARD, RUNS_FOR, plug(true));
    the_tone_is_on(
        desktop,
        &kept,
        1,
        ON_USB,
        "the USB card chosen, plugged in again",
    );
    the_default_sink_carries_the_tone(desktop, "the USB card chosen, plugged in again");
    the_machine_s_card_is_closed(desktop);
    let pulled = sampled_while(desktop, BACK, RUNS_FOR, plug(false));
    the_tone_came_back(desktop, &pulled, &pci.name, "pulled out at the end");
    the_default_sink_carries_the_tone(desktop, "after the USB card went at the end");
}

/// A script's condition that holds where the tone plays on the USB card:
/// its stream running.
const ON_THE_USB_CARD: &str =
    "grep -q 'state: RUNNING' /proc/asound/card1/pcm0p/sub0/status 2>/dev/null";

/// A script's condition that holds where the tone plays on the machine's
/// own card: its stream running.
const ON_THE_MACHINE_S_CARD: &str =
    "grep -q 'state: RUNNING' /proc/asound/card0/pcm0p/sub0/status 2>/dev/null";

/// The tone stays on the machine's own card, the person's choice, while
/// the USB card is plugged in or pulled out by `act` -- `plugged` says
/// which: the machine's card plays through every reading until the USB
/// card has been there, or gone, for [`SETTLED`] readings, and the graph
/// links the tone to it alone as the default.
fn the_tone_stays(desktop: &Desktop, what: &str, act: impl FnOnce(), plugged: bool) {
    let condition = if plugged {
        "test -e /proc/asound/card1"
    } else {
        "! test -e /proc/asound/card1"
    };
    let readings = sampled_while(desktop, condition, SETTLED, act);
    let graph = the_graph(desktop);
    let played = Uptake::of(&readings, 0);
    println!("{MEASURED} {what}: {played}\n{}", graph.streams_said());
    a_card_played_through(&played)
        .and_then(|()| the_tone_plays_on_the_default(&graph, ON_PCI))
        .unwrap_or_else(|why| panic!("{what}: {why}\n{readings}\n{}", graph.streams_said()));
}

/// Whether the graph links the tone to the default sink alone, and that
/// sink's name starts with `sink`; or why not -- a stream left on a sink
/// that is not the default, or on one that went (brief (a)'s breaker).
fn the_tone_plays_on_the_default(graph: &Graph, sink: &str) -> Result<(), String> {
    let default = graph.default_sink().unwrap_or_default();
    if !default.starts_with(sink) {
        return Err(format!(
            "the default sink is {default:?}, not one of {sink}"
        ));
    }
    let linked = graph.sinks_of(PLAYER);
    if linked != [default] {
        return Err(format!(
            "the tone plays on {linked:?}, not on the default sink {default} alone"
        ));
    }
    Ok(())
}

/// Readings of [`SAMPLED_EVERY`] in a row that find a card plugged in
/// there, three seconds' worth, for WirePlumber to have made of it what it
/// makes: its sink, and any move.
const SETTLED: usize = 60;

/// A script's condition that holds where the tone is back on the
/// machine's own card: the USB card gone and the card's stream running.
const BACK: &str = "! test -e /proc/asound/card1 && grep -q 'state: RUNNING' \
                    /proc/asound/card0/pcm0p/sub0/status";

/// The cards' streams read every [`SAMPLED_EVERY`] seconds ([`CARDS`])
/// while `act` is done to the machine, from just before it until
/// `condition` -- a script's -- has held at `readings` readings, or
/// [`Timeout::Answer`] is over: what the readings said, and the cards the
/// machine has at their end.
fn sampled_while(
    desktop: &Desktop,
    condition: &str,
    readings: usize,
    act: impl FnOnce(),
) -> String {
    let most = Timeout::Answer.duration().as_secs() * 20;
    desktop.as_ada_meanwhile(
        &format!(
            "{CARDS}echo ready\n\
             held=0\n\
             for _ in $(seq {most}); do cards; if {condition}; then held=$((held + 1)); \
             else held=0; fi; \
             [ $held -ge {readings} ] && break; sleep {SAMPLED_EVERY}; done\n\
             cat /proc/asound/cards"
        ),
        "ready",
        act,
    )
}

/// The tone on the card `card` after `what` -- its stream running for
/// [`RUNS_FOR`] readings of `readings`, its pointer moving at each and no
/// reading after the first that found it running finding it not -- and
/// linked to the sink whose name starts with `sink` alone, as the default:
/// the time from the reading before it said. The graph read after it.
fn the_tone_is_on(desktop: &Desktop, readings: &str, card: u32, sink: &str, what: &str) -> Graph {
    let graph = the_graph(desktop);
    let taken = Uptake::of(readings, card);
    println!("{MEASURED} {what}: {taken}\n{}", graph.streams_said());
    let taken_up = if taken.runs >= RUNS_FOR && taken.stuck == 0 && taken.breaks == 0 {
        Ok(())
    } else {
        Err(format!("card {card} did not take the tone: {taken}"))
    };
    taken_up
        .and_then(|()| the_tone_plays_on_the_default(&graph, sink))
        .unwrap_or_else(|why| {
            panic!(
                "{what}: {why}\n{readings}\n{}{}",
                graph.streams_said(),
                the_sound_services_journal(desktop)
            )
        });
    graph
}

/// The tone back on the machine's own card, `sink`, after the USB card was
/// pulled out ([`a_card_pulled_out_is_followed`]), as the default.
fn the_tone_came_back(desktop: &Desktop, readings: &str, sink: &str, what: &str) {
    let graph = the_graph(desktop);
    let back = Uptake::of(readings, 0);
    println!("{MEASURED} {what}: {back}\n{}", graph.streams_said());
    a_card_pulled_out_is_followed(&back)
        .and_then(|()| the_tone_plays_on_the_default(&graph, sink))
        .unwrap_or_else(|why| {
            panic!(
                "{what}: {why}\n{readings}\n{}{}",
                graph.streams_said(),
                the_sound_services_journal(desktop)
            )
        });
}

/// The machine's own card, left without a stream once the tone moved,
/// closed -- as WirePlumber suspends a sink idle for five seconds -- so
/// that nothing plays silence there, and a stream that comes back to it
/// opens it anew: the time it took said.
fn the_machine_s_card_is_closed(desktop: &Desktop) {
    let most = Timeout::Answer.duration().as_secs() * 20;
    let idle = desktop.as_ada(&format!(
        "started=$(cut -d ' ' -f 1 /proc/uptime)\n\
         for _ in $(seq {most}); do grep -q closed {PLAYBACK} && break; sleep {SAMPLED_EVERY}; \
         done\n\
         echo \"closed $(cut -d ' ' -f 1 /proc/uptime) since $started: $(cat {PLAYBACK})\""
    ));
    println!("{MEASURED} the machine's card closed: {}", idle.trim());
    assert!(
        idle.contains(": closed"),
        "the machine's own card was not closed after the tone left it: {idle}"
    );
}

/// The shell function the plug's readings are taken with: `cards`, a line
/// for each of the cards 0 and 1 -- `sample card=<n> uptime=<boot clock>`
/// and the kernel's status of its first playback stream as `key=value`
/// words, or `absent` where the card is not there -- read in one pass by
/// `sed`, as measurement 0157's readings are.
const CARDS: &str = "cards() { read -r up _ < /proc/uptime; for card in 0 1; do \
                     status=/proc/asound/card$card/pcm0p/sub0/status; \
                     printf 'sample card=%s uptime=%s ' \"$card\" \"$up\"; \
                     if [ -r \"$status\" ]; then sed -e 's/ *: */=/' -e 'H;$!d;x;s/\\n/ /g' \
                     \"$status\"; else echo absent; fi; done; }\n";

/// How a card took the tone after something was done to the machine, from
/// the readings [`CARDS`] took from the moment it was done.
#[derive(Debug, PartialEq)]
pub(crate) struct Uptake {
    /// The card's number.
    card: u32,
    /// The guest's boot clock at the first reading, taken before the
    /// moment something was done: the moment, within one reading's
    /// interval and the way of an SSH line or a QMP command.
    from: Option<f64>,
    /// Seconds from it to the first reading that found the card's stream
    /// running.
    running_after: Option<f64>,
    /// Readings that found it running.
    runs: usize,
    /// Readings that found it running with its pointer where the reading
    /// before found it, in the same run: a stream the kernel calls running
    /// that plays nothing (measurement 0157's test).
    stuck: usize,
    /// Readings after the first that found it running that found it not:
    /// a break a person hears.
    breaks: usize,
    /// Readings that found the other card absent.
    other_absent: usize,
}

impl Uptake {
    /// What the readings in `said` say of card `card`.
    fn of(said: &str, card: u32) -> Self {
        let prefix = format!("sample card={card} ");
        let other = format!("sample card={} ", 1 - card);
        let mut taken = Self {
            card,
            from: None,
            running_after: None,
            runs: 0,
            stuck: 0,
            breaks: 0,
            other_absent: 0,
        };
        // The run and pointer the reading before found.
        let mut before: Option<(Option<String>, Option<u64>)> = None;
        for line in said.lines() {
            if let Some(rest) = line.strip_prefix(&other) {
                if rest.split_whitespace().any(|word| word == "absent") {
                    taken.other_absent += 1;
                }
                continue;
            }
            let Some(rest) = line.strip_prefix(&prefix) else {
                continue;
            };
            let line = format!("sample {rest}");
            let Some(reading) = Reading::of(&line) else {
                continue;
            };
            let stamp = reading.stamp;
            if taken.from.is_none() {
                taken.from = stamp;
            }
            if reading.state == "RUNNING" {
                taken.runs += 1;
                if taken.running_after.is_none() {
                    taken.running_after = stamp.zip(taken.from).map(|(at, from)| at - from);
                }
                let run = reading.trigger.map(str::to_owned);
                if let Some((trigger, Some(pointer))) = &before
                    && *trigger == run
                    && reading.pointer.is_some_and(|now| now <= *pointer)
                {
                    taken.stuck += 1;
                }
                before = Some((run, reading.pointer));
            } else {
                if taken.runs > 0 {
                    taken.breaks += 1;
                }
                before = None;
            }
        }
        taken
    }
}

impl std::fmt::Display for Uptake {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "card {} ", self.card)?;
        match self.running_after {
            Some(seconds) => write!(out, "running {seconds:.3} s after the first reading")?,
            None => write!(out, "never running")?,
        }
        write!(
            out,
            ", running at {} reading(s), its pointer still at {}, not running after it at {}; \
             the other card absent at {}",
            self.runs, self.stuck, self.breaks, self.other_absent
        )
    }
}

/// The most seconds from the reading before a USB card that played the
/// tone is pulled out to the machine's own card playing it: a liveness
/// bound, the readings' own window, as a speed bound judged in QEMU is
/// none of a person's machine's (measurement 0363 says the silences
/// measured, 0.05 to 0.08 s; the bound a person hears is a laptop's
/// claim).
const PULLED_OUT_SILENCE: f64 = 30.0;

/// The tone back on the machine's own card after the USB card was pulled
/// out: its stream ran, its pointer moving and with no break, for a
/// second's readings and began within [`PULLED_OUT_SILENCE`] of the first
/// reading, with the USB card gone; or why not.
fn a_card_pulled_out_is_followed(back: &Uptake) -> Result<(), String> {
    if back.other_absent == 0 {
        return Err(format!("the USB card never went: {back}"));
    }
    match back.running_after {
        Some(seconds)
            if back.runs >= RUNS_FOR
                && back.stuck == 0
                && back.breaks == 0
                && seconds <= PULLED_OUT_SILENCE =>
        {
            Ok(())
        }
        _ => Err(format!(
            "the machine's own card did not take the tone back within {PULLED_OUT_SILENCE} s \
             for {RUNS_FOR} readings with its pointer moving and no break: {back}"
        )),
    }
}

/// The machine's own card played on through what was done -- a USB card
/// plugged in that nobody chose: its stream running from the first
/// reading to the last, its pointer moving at each; or why not.
fn a_card_played_through(card: &Uptake) -> Result<(), String> {
    if card.running_after == Some(0.0) && card.stuck == 0 && card.breaks == 0 {
        Ok(())
    } else {
        Err(format!(
            "the machine's own card did not play on through it: {card}"
        ))
    }
}

/// What the default sink writes to its card, its monitor, recorded for a
/// second: the tone at its frequency, `when` said with the measurement.
fn the_default_sink_carries_the_tone(desktop: &Desktop, when: &str) {
    let carried = the_default_sink_recorded(desktop, when);
    assert!(
        carried.is_the_tone(),
        "{when}, the default sink does not carry the tone: {} Hz at {} per mille",
        carried.hertz(),
        carried.level
    );
}

/// What the default sink writes to its card, its monitor, recorded for a
/// second -- the sink's name and volume said, `when`, with the measurement
/// -- and heard: its frequency and level. A monitor carries what is
/// written before the sink's volume, so the volume is asked as well: a
/// sink muted or at none plays nothing a person hears ([`audible`]).
fn the_default_sink_recorded(desktop: &Desktop, when: &str) -> Heard {
    let bound = Timeout::Answer.duration().as_secs();
    let said = desktop.as_ada(&format!(
        "sink=$(wpctl inspect @DEFAULT_AUDIO_SINK@ | sed -n 's/.*node.name = \"\\(.*\\)\"/\\1/p')\n\
         rm -f continuity.wav\n\
         timeout {bound} pw-record --target \"$sink\" -P '{{ stream.capture.sink = true }}' \
         {RECORDED} continuity.wav & recording=$!\n\
         sleep 1; kill -INT $recording; wait $recording || true\n\
         echo \"$sink\"; wpctl get-volume @DEFAULT_AUDIO_SINK@"
    ));
    let carried = heard(&samples(&desktop.read_as_ada("continuity.wav")));
    let said = said.trim().replace('\n', ", ");
    println!(
        "{MEASURED} {when}: the default sink {said} carries {} Hz at {} per mille",
        carried.hertz(),
        carried.level
    );
    assert!(
        audible(&said),
        "{when}, the default sink plays nothing a person hears: {said}"
    );
    carried
}

/// Whether `wpctl get-volume` said, among `said`, a volume above none and
/// not muted: the harness's judgement of a volume ([`Volume::audible`]),
/// the laptop's too.
fn audible(said: &str) -> bool {
    Volume::of(said).is_some_and(Volume::audible)
}

/// The tone plays on through [`WAKES`] sleeps: each time the machine is put
/// to sleep as a person's machine is -- logind asked by `systemctl suspend`
/// -- and woken over QMP as a key press wakes it, the card's stream runs
/// again (PipeWire #871, #1522, #3885; WirePlumber 0.5.18's #1024 and
/// 0.5.19's #1046), the card's sink is running, what it writes carries
/// the tone, and the card's source, recorded from, runs again -- not left
/// `SUSPENDED` ([`a_wake_played_on`]). The time from the first look after
/// the wake -- once the machine answers on SSH -- to the stream running is
/// said for each, and their spread at the end. The laptop's own words for
/// the tone are run first ([`the_laptop_s_words_play_and_are_heard`]), so
/// that none reaches the laptop untried.
pub(crate) fn the_tone_plays_on_after_every_wake(desktop: &Desktop) {
    the_laptop_s_words_play_and_are_heard(desktop);
    the_tone_plays_on(desktop);
    let bound = Timeout::Answer.duration();
    let mut after = Vec::new();
    for wake in 1..=WAKES {
        let mut qmp = desktop.machine.monitor().expect("QMP");
        desktop.as_root("systemd-run -q --no-block --on-active=1 systemctl suspend");
        let slept = qmp
            .awaited("SUSPEND", bound)
            .unwrap_or_else(|why| panic!("wake {wake}: {}", atomos_error::said(&why)));
        let woke = qmp
            .wake(bound)
            .unwrap_or_else(|why| panic!("wake {wake}: {}", atomos_error::said(&why)));
        drop(qmp);
        desktop.reachable(bound);
        let said = desktop.as_ada(&format!(
            "woke=$(cut -d ' ' -f 1 /proc/uptime)\n\
             for _ in $(seq {}); do grep -q 'state: RUNNING' {PLAYBACK} && break; \
             sleep {SAMPLED_EVERY}; done\n\
             echo \"running $(cut -d ' ' -f 1 /proc/uptime) woke $woke\"\n\
             echo \"status $(sed -e 's/ *: */=/' -e 'H;$!d;x;s/\\n/ /g' {PLAYBACK})\"\n\
             sleep {SAMPLED_EVERY}\n\
             echo \"again $(sed -e 's/ *: */=/' -e 'H;$!d;x;s/\\n/ /g' {PLAYBACK})\"\n\
             sink=$(wpctl inspect @DEFAULT_AUDIO_SINK@ | sed -n \
             's/.*node.name = \"\\(.*\\)\"/\\1/p')\n\
             id=$(wpctl inspect @DEFAULT_AUDIO_SINK@ | sed -n '1s/^id \\([0-9]*\\),.*/\\1/p')\n\
             echo \"node $(pw-cli info \"$id\" | sed -n 's/.*state: \"\\(.*\\)\".*/\\1/p')\"\n\
             echo \"volume $(wpctl get-volume @DEFAULT_AUDIO_SINK@)\"\n\
             rm -f wake.wav capture.wav\n\
             timeout {} pw-record --target \"$sink\" -P '{{ stream.capture.sink = true }}' \
             {RECORDED} wake.wav & recording=$!\n\
             sleep 0.6; kill -INT $recording; wait $recording || true\n\
             source=$(wpctl inspect @DEFAULT_AUDIO_SOURCE@ | sed -n '1s/^id \\([0-9]*\\),.*/\\1/p')\n\
             timeout {} pw-record {RECORDED} capture.wav & recording=$!\n\
             for _ in $(seq {}); do grep -q 'state: RUNNING' {CAPTURE} && break; \
             sleep {SAMPLED_EVERY}; done\n\
             echo \"capture $(sed -e 's/ *: */=/' -e 'H;$!d;x;s/\\n/ /g' {CAPTURE})\"\n\
             echo \"source $(pw-cli info \"$source\" | sed -n 's/.*state: \"\\(.*\\)\".*/\\1/p')\"\n\
             kill -INT $recording; wait $recording || true",
            bound.as_secs() * 20,
            bound.as_secs(),
            bound.as_secs(),
            bound.as_secs() * 20,
        ));
        let recorded = heard(&samples(&desktop.read_as_ada("wake.wav")));
        let played = Wake::of(&said, recorded);
        println!("{MEASURED} wake {wake}: {played}; QMP {slept} then {woke}");
        a_wake_played_on(&played).unwrap_or_else(|why| {
            panic!(
                "wake {wake}: {why}\n{said}\n{}",
                the_sound_services_journal(desktop)
            )
        });
        if let Some(seconds) = played.running_after {
            after.push(seconds);
        }
    }
    after.sort_by(f64::total_cmp);
    println!(
        "{MEASURED} {WAKES} wakes: the card's stream running after the first look after the \
         wake, least {:.3} s, median {:.3} s, most {:.3} s",
        after.first().copied().unwrap_or_default(),
        after.get(after.len() / 2).copied().unwrap_or_default(),
        after.last().copied().unwrap_or_default()
    );
}

/// The words `cargo xtask hardware` runs on the laptop for the tone
/// (roadmap M22.400's laptop part, decision 0263), exactly as the
/// harness's `data/tone` holds them ([`tone::words`]), run by root over SSH
/// as the controller runs them: the player started as `ada`'s transient
/// unit of the system's service manager, the card's stream waited for, the
/// default sink inspected, a second of its monitor recorded onto the
/// connection, its volume asked -- each as `ada` through `systemd-run
/// --pipe` -- and the player stopped and forgotten. What was recorded is
/// judged as the harness judges a wake on the laptop ([`tone::judged`]),
/// against the kernel's state of every card's playback stream: the tone
/// played, or the test fails with each fault.
fn the_laptop_s_words_play_and_are_heard(desktop: &Desktop) {
    the_card_is_the_default(desktop);
    let uid = desktop.as_root("id -u ada").trim().to_owned();
    let line = |step: &str, filled: &[(&str, &str)]| {
        let words = tone::words(step, filled)
            .unwrap_or_else(|| panic!("{step} is no step of the harness's data/tone"));
        words
            .iter()
            .map(|word| format!("'{}'", word.replace('\'', "'\\''")))
            .collect::<Vec<_>>()
            .join(" ")
    };
    let person = line("person", &[("uid", &uid)]);
    let seconds = (Timeout::Answer.duration().as_secs() * 10).to_string();
    let bound = Timeout::Answer.duration().as_secs();
    let started = desktop.as_root(&format!(
        "{}\n\
         for _ in $(seq {}); do grep -q 'state: RUNNING' {PLAYBACK} && break; sleep 0.1; done\n\
         {}\n\
         cat {PLAYBACK}",
        line("player", &[("uid", &uid), ("seconds", &seconds)]),
        bound * 10,
        line("playing", &[]),
    ));
    let inspected = desktop.as_root(&format!("{person} {}", line("inspect", &[])));
    let sink = inspected
        .lines()
        .find_map(|said| {
            let (_, name) = said.split_once("node.name = \"")?;
            name.strip_suffix('"')
        })
        .unwrap_or_else(|| panic!("wpctl names no default sink:\n{inspected}"))
        .to_owned();
    let recorded =
        desktop.bytes_as_root(&format!("{person} {}", line("record", &[("sink", &sink)])));
    let volume = desktop.as_root(&format!("{person} {}", line("volume", &[])));
    let statuses = desktop.as_root(
        "for status in /proc/asound/card*/pcm*p/sub*/status; do echo \"== $status\"; \
         cat \"$status\"; done",
    );
    desktop.as_root(&format!(
        "{} && {{ {} || true; }}",
        line("silenced", &[]),
        line("forgotten", &[])
    ));
    let streams: Vec<Stream> = statuses
        .split("== ")
        .filter_map(|said| {
            let (path, status) = said.split_once('\n')?;
            Some(Stream {
                path: path.to_owned(),
                state: tone::state(status).unwrap_or("unread").to_owned(),
            })
        })
        .collect();
    let judged = tone::judged(
        &tone::Listened {
            sink,
            volume: volume.trim().to_owned(),
            samples: tone::little_endian(&recorded),
        },
        &streams,
    );
    println!("{MEASURED} the laptop's words: {}\n{started}", judged.said);
    assert!(
        judged.faults.is_empty(),
        "the laptop's words for the tone did not play it: {}\n{}\n{started}\n{}",
        judged.faults.join("; "),
        judged.said,
        the_sound_services_journal(desktop)
    );
}

/// What one wake left: the kernel's state of the card's playback stream
/// and the sink's node's, the seconds from the first look to the stream
/// running, the frequency and level of what the sink wrote, and the
/// kernel's state of the card's capture stream and the source's node's
/// while it was recorded from.
#[derive(Debug, PartialEq)]
pub(crate) struct Wake {
    /// The kernel's state of the card's playback stream.
    kernel: String,
    /// PipeWire's state of the default sink's node.
    node: String,
    /// Seconds from the first reading after the wake to the stream running.
    running_after: Option<f64>,
    /// Whether its pointer moved from that reading to one a reading's
    /// interval later, in the same run.
    moved: bool,
    /// What the sink's monitor carried.
    heard: Heard,
    /// The kernel's state of the card's capture stream, recorded from.
    capture: String,
    /// PipeWire's state of the default source's node then.
    source: String,
    /// What `wpctl get-volume` said of the default sink: its monitor
    /// carries the signal before the sink's volume, so a sink left muted or
    /// at none plays nothing a person hears with the tone on its monitor.
    volume: String,
}

impl Wake {
    /// What the check after a wake said, `said`, and its recording heard.
    fn of(said: &str, heard: Heard) -> Self {
        let word = |prefix: &str| {
            said.lines()
                .find_map(|line| line.strip_prefix(prefix))
                .map(str::trim)
        };
        let state = |prefix: &str| {
            word(prefix)
                .and_then(|status| {
                    status.split_whitespace().find_map(|word| match word {
                        "closed" => Some("closed"),
                        _ => word.strip_prefix("state="),
                    })
                })
                .unwrap_or("unread")
                .to_owned()
        };
        let kernel = state("status ");
        let pointer = |prefix: &str| {
            word(prefix)
                .map(|status| format!("sample {status}"))
                .and_then(|line| {
                    Reading::of(&line)
                        .map(|reading| (reading.trigger.map(str::to_owned), reading.pointer))
                })
        };
        let moved = match (pointer("status "), pointer("again ")) {
            (Some((run, Some(first))), Some((again, Some(then)))) => run == again && then > first,
            _ => false,
        };
        let capture = state("capture ");
        let node = word("node ").unwrap_or("unread").to_owned();
        let source = word("source ").unwrap_or("unread").to_owned();
        let volume = word("volume ").unwrap_or("unread").to_owned();
        let running_after = word("running ").and_then(|times| {
            let numbers: Vec<f64> = times
                .split_whitespace()
                .filter_map(|word| word.parse().ok())
                .collect();
            match numbers.as_slice() {
                [running, woke] => Some(running - woke),
                _ => None,
            }
        });
        Self {
            kernel,
            node,
            running_after,
            moved,
            heard,
            capture,
            source,
            volume,
        }
    }
}

impl std::fmt::Display for Wake {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            out,
            "the card's stream {} ({}, its pointer {}), its sink's node {}, {} Hz at {} per \
             mille ({}); its capture stream {}, its source's node {}",
            self.kernel,
            self.running_after.map_or_else(
                || "not read".to_owned(),
                |s| format!("{s:.3} s after the first look")
            ),
            if self.moved { "moving" } else { "standing" },
            self.node,
            self.heard.hertz(),
            self.heard.level,
            self.volume,
            self.capture,
            self.source
        )
    }
}

/// The tone played on after a wake: the card's stream running -- not left
/// `SUSPENDED`, as the kernel leaves a stream nobody resumed, and its
/// pointer moving, as one that runs and plays nothing does not -- its sink's
/// node running, what the sink wrote the tone at its frequency, its
/// volume above none and not muted -- the harness's judgement of a wake
/// ([`tone::faults`]), the laptop's too -- and the card's source runs as it
/// is recorded from, its capture stream and its node alike; or why not.
fn a_wake_played_on(wake: &Wake) -> Result<(), String> {
    let card = [Stream {
        path: "the card's stream".to_owned(),
        state: wake.kernel.clone(),
    }];
    if let Some(fault) = tone::faults(wake.heard, "the card's sink", &wake.volume, &card).first() {
        return Err(format!("{fault} after the wake: {wake}"));
    }
    if !wake.moved {
        return Err(format!(
            "the card's stream's pointer stands still after the wake: {wake}"
        ));
    }
    if wake.node != "running" {
        return Err(format!(
            "the card's sink is {} after the wake: {wake}",
            wake.node
        ));
    }
    if wake.capture != "RUNNING" || wake.source != "running" {
        return Err(format!(
            "the card's source does not run as it is recorded from after the wake: {wake}"
        ));
    }
    Ok(())
}

/// What a program is to the graph, for [`Graph::presence`]: a stream it
/// plays into a sink, or a client it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Presence {
    /// A stream of its, running and linked to a sink that runs.
    Playing,
    /// A capture stream of its, running and linked from a source that
    /// runs.
    Recording,
    /// A client of its, connected.
    Connected,
}

/// The programs watched while a sound service is restarted, each by its
/// process's name as PipeWire hands it on (`application.process.binary`),
/// or its application's ID, and what it is to hold to the graph.
pub(crate) const WATCHED: [(&str, Presence); 5] = [
    ("pw-cat", Presence::Playing),
    ("chromium", Presence::Playing),
    (BELL, Presence::Playing),
    (RECORDER, Presence::Recording),
    (SETTINGS_ID, Presence::Connected),
];

/// The Sound Recorder's program, which captures through PipeWire's
/// `PulseAudio` server -- here its preferences' level meter, which captures
/// the microphone while they are shown, through the same source a
/// recording does (`devices.rs`): no test drives its window's record
/// button.
const RECORDER: &str = "atomos-sound-recorder";

/// The Sound Recorder's unit in the person's session.
const RECORDER_UNIT: &str = "app-de.ts13.atomos.SoundRecorder.service";

/// The Settings' application ID, which they name their client of
/// PipeWire's `PulseAudio` server by (`application.id`).
const SETTINGS_ID: &str = "de.ts13.atomos.SystemSettings";

/// The programs watched that may say they lost their sound in place of
/// coming back, each with the words it says it in: Chromium tells the page
/// whose `<audio>` it was -- its `error` event, which the page says on the
/// console as `tone error` -- as its media pipeline ends in
/// `AUDIO_RENDERER_ERROR` (measurement 0363).
const REPORTED_LOSS: [(&str, &str); 1] = [("chromium", "\"tone error ")];

/// PipeWire's `PulseAudio` server's unit.
const PULSE: &str = "pipewire-pulse.service";

/// The program that rings the Clocks' bell: the alarm service.
const BELL: &str = "atomos-clocks-alarms";

/// The alarm whose bell rings while the sound services are restarted: set
/// to ring at the minute two minutes ahead, for five minutes.
const ALARM: &str = "b1b2b3b4b5b6b7b8b9babbbcbdbebfc0";

/// The page Chromium plays the tone on: an `<audio>` element that loops a
/// WAVE file of it, saying each of its events on the console, which
/// Chromium writes to its standard error, the journal of its unit.
const PAGE: &str = "<!doctype html><title>tone</title>\
                    <audio id=tone src=tone.wav loop autoplay></audio><script>\
                    const tone = document.getElementById('tone');\
                    for (const event of ['playing', 'pause', 'waiting', 'stalled', 'error', 'ended'])\
                    tone.addEventListener(event, () => console.log('tone ' + event + ' ' +\
                    (tone.error ? tone.error.code + ' ' + tone.error.message : '')));\
                    </script>";

/// Chromium's unit of `ada`'s, which plays [`PAGE`].
const BROWSER: &str = "page";

/// The Settings' unit in the person's session.
const SETTINGS: &str = "app-de.ts13.atomos.SystemSettings.service";

/// The shell functions a script waits for a program's sound by: `plays
/// <binary>` holds where `pw-dump` says a running output stream of the
/// program's own, `records <binary>` a running capture stream -- a stream
/// of PipeWire's `PulseAudio` server says its program itself -- each object
/// of the dump read whole by `awk`, so that the program's client alone does
/// not count.
const PLAYS: &str = r#"streams() { pw-dump | awk -v who="$1" -v class="$2" '
/^  [{]/ { stream = 0; running = 0; of = 0 }
index($0, "\"media.class\": \"" class "\"") { stream = 1 }
/"state": "running"/ { running = 1 }
index($0, "\"application.process.binary\": \"" who "\"") { of = 1 }
/^  [}]/ { if (stream && running && of) found = 1 }
END { exit !found }'; }
plays() { streams "$1" Stream/Output/Audio; }
records() { streams "$1" Stream/Input/Audio; }
"#;

/// The sound services restarted while programs play -- `pipewire-pulse`,
/// then WirePlumber, each by `ada`'s service manager, as her session runs
/// them. Before each, Chromium's page is opened anew in a browser of its
/// own, so that each restart finds every program watched ([`WATCHED`])
/// playing, capturing or connected; after it, each holds to the graph
/// again within [`RESTART_BOUND`] -- the tone `pw-cat` plays, an alarm's
/// bell, the Sound Recorder's capture and the Settings' Sound page -- or,
/// for Chromium at the `PulseAudio` server's restart, says it lost its
/// sound ([`REPORTED_LOSS`]); the restart is checked by the service's
/// process, and what the default sink writes is recorded and is no
/// silence. The programs' journal is said beside it, which says why where
/// one does not. Whether a page opened anew in the same Chromium after the
/// `PulseAudio` server's restart plays is measured and said, not judged
/// ([`the_page_reopened`]).
pub(crate) fn the_sound_services_restarted_under_playing_programs_come_back(desktop: &Desktop) {
    the_tone_plays_on(desktop);
    desktop.write_as_ada("tone.wav", &wave_of(&tone_samples(10)));
    desktop.write_as_ada("page.html", PAGE.as_bytes());
    let set = desktop.as_ada(&format!(
        "at=$(date -d '+2 min' '+%-H %-M'); hour=${{at% *}}; minute=${{at#* }}\n\
         {CALL} SetAlarm 'a{{sv}}' 9 id s {ALARM} name s Tea hour x \"$hour\" minute x \
         \"$minute\" days ax 7 1 2 3 4 5 6 7 state s ready snooze-minutes x 5 ring-minutes x 5 \
         sound s beep-beep\n\
         systemctl --user start {SETTINGS}\n\
         atomos-system-settings sound\n\
         systemctl --user start {RECORDER_UNIT}\n\
         busctl --user call de.ts13.atomos.SoundRecorder /de/ts13/atomos/SoundRecorder \
         org.gtk.Actions Activate 'sava{{sv}}' preferences 0 0"
    ));
    println!(
        "{MEASURED} the alarm set, the Settings' Sound page open, the Sound Recorder's \
         preferences shown\n{set}"
    );
    for unit in [PULSE, "wireplumber.service"] {
        let started = the_page_plays_with_the_bell(desktop);
        let before = the_graph(desktop);
        println!(
            "{MEASURED} before {unit} restarted\n{started}{}",
            before.streams_said()
        );
        for (program, presence) in WATCHED {
            assert!(
                before.presence(program, presence),
                "{program} does not hold to the graph before {unit} restarted:\n{}\n{}",
                before.streams_said(),
                the_programs_journal(desktop)
            );
        }
        let said = desktop.as_ada(&format!(
            "echo \"restarted $(date +%s.%N) $(systemctl --user show -p MainPID \
             --value {unit})\"\n\
             systemctl --user restart {unit}\n\
             for _ in $(seq {RESTART_DUMPS}); do \
             echo \"== dump $(date +%s.%N)\"; pw-dump; sleep 0.25; done\n\
             echo \"== now $(systemctl --user show -p MainPID --value {unit})\""
        ));
        let journal = the_programs_journal(desktop);
        let came = Restart::of(&said).unwrap_or_else(|why| panic!("{unit}: {why}"));
        // Only the `PulseAudio` server's restart ends Chromium's stream:
        // WirePlumber's leaves its connection, and Chromium is to play on.
        let came = if unit == PULSE {
            came.heard(&journal)
        } else {
            came
        };
        println!("{MEASURED} {unit} restarted: {came}");
        println!("{MEASURED} {unit} restarted: the programs' journal\n{journal}");
        came.judged().unwrap_or_else(|why| {
            panic!(
                "{unit}: {why}\n{}\n{journal}\n{}",
                came.last.streams_said(),
                the_sound_services_journal(desktop)
            )
        });
        let heard = the_default_sink_recorded(desktop, &format!("after {unit} restarted"));
        assert!(
            heard.level > LEVEL_LEAST,
            "after {unit} restarted, the default sink writes silence: an RMS of {} per mille",
            heard.level
        );
        if unit == PULSE {
            the_page_reopened(desktop);
        }
    }
}

/// Chromium's page opened anew -- its browser before, if any, stopped, and
/// one started in [`BROWSER`] -- and waited for until it and the alarm's
/// bell play: what the wait said.
fn the_page_plays_with_the_bell(desktop: &Desktop) -> String {
    let bound = Timeout::Answer.duration().as_secs();
    desktop.as_ada(&format!(
        "{PLAYS}systemctl --user stop {BROWSER} 2>/dev/null\n\
         systemd-run --user --unit={BROWSER} --collect -q chromium --enable-logging=stderr \
         --autoplay-policy=no-user-gesture-required --no-first-run \
         --user-data-dir=\"$HOME/page-profile\" \"file://$HOME/page.html\"\n\
         for _ in $(seq {}); do plays chromium && plays {BELL} && records {RECORDER} && break; \
         sleep 0.25; done\n\
         echo \"page and bell waited for until $(cut -d ' ' -f 1 /proc/uptime)\"",
        bound * 4 * 6
    ))
}

/// The page opened anew in the same Chromium after the `PulseAudio`
/// server's restart, as a person reloads it -- `chromium` run in `ada`'s
/// manager, as the browser is, so that it hands the page to the browser
/// that runs; bounded, its exit said --
/// and the graph read [`REOPENED_DUMPS`] times after it: at how many
/// readings Chromium played, said, and not judged -- the `<audio>` that
/// ended in `AUDIO_RENDERER_ERROR` does not play again by itself, and a
/// page opened anew in the same browser does (measurement 0363).
fn the_page_reopened(desktop: &Desktop) {
    let bound = Timeout::Answer.duration().as_secs();
    let said = desktop.as_ada(&format!(
        "timeout {bound} systemd-run --user --wait --collect -q chromium \
         --user-data-dir=\"$HOME/page-profile\" \"file://$HOME/page.html\"; \
         echo \"reopened $?\"\n\
         for _ in $(seq {REOPENED_DUMPS}); do \
         echo \"== dump $(cut -d ' ' -f 1 /proc/uptime)\"; pw-dump; sleep 0.25; done"
    ));
    let exit = said
        .lines()
        .find_map(|line| line.strip_prefix("reopened "))
        .unwrap_or("unsaid");
    let (played, read) = said
        .split("== dump ")
        .skip(1)
        .filter_map(|dump| Graph::of(dump.split_once('\n').map_or("", |(_, json)| json)).ok())
        .fold((0, 0), |(played, read), graph| {
            (
                played + usize::from(graph.presence("chromium", Presence::Playing)),
                read + 1,
            )
        });
    println!(
        "{MEASURED} the page opened anew in the same Chromium after the PulseAudio server's \
         restart: exit {exit}; Chromium played at {played} of {read} readings"
    );
}

/// How many times the graph is read after the page is opened anew.
const REOPENED_DUMPS: u32 = 20;

/// What the programs watched wrote to the journal since the boot, as
/// `journalctl -o short-unix` writes it -- the last 120 lines of
/// `ada`'s processes named Chromium, the alarm service, the Settings or the
/// Sound Recorder -- read by root, as her own journal is not hers to read.
fn the_programs_journal(desktop: &Desktop) -> String {
    desktop.as_root(
        "uid=$(id -u ada); journalctl -b -q --no-pager -o short-unix _UID=$uid \
         | grep -a -E \
         ' (chromium|atomos-clocks-a[a-z]*|atomos-system-s[a-z]*|atomos-sound-r[a-z]*)\\[' \
         | tail -n 120",
    )
}

/// How many times the graph is read after a restart, a quarter of a
/// second's pause and a dump's time apart: about 0.35 s (measurement 0363).
const RESTART_DUMPS: u32 = 60;

/// The most seconds, after a sound service was restarted, a program takes
/// to hold to the graph again, or to say it lost its sound: a liveness
/// bound -- a speed bound judged in QEMU is none of a person's machine's --
/// within the readings' window of about 21 s, and past the 2.3 s the
/// slowest measured took (measurement 0363).
const RESTART_BOUND: f64 = 15.0;

/// What a restart of a sound service left, read from the graph after it:
/// when the restart was asked, on the guest's wall clock -- the clock the
/// journal's stamps are read on too, which a sleep does not part from the
/// readings' (the boot clock runs on through a sleep, the monotonic one
/// does not) -- and the
/// service's main process before and after; for each program watched,
/// when a reading first found it holding to the graph, and which reading
/// did last; and what the programs of [`REPORTED_LOSS`] said.
#[derive(Debug)]
pub(crate) struct Restart {
    /// The wall clock when the restart was asked, in seconds since the
    /// epoch.
    asked: f64,
    /// The service's main process before the restart, and after it.
    processes: (u64, u64),
    /// How many times the graph was read after it.
    readings: usize,
    /// Each program's holding to the graph after the restart, where a
    /// reading found it: the seconds from the restart to the first reading
    /// of its last stretch -- the readings that found it, with fewer than
    /// [`KEPT_WITHIN`] in a row between that did not -- and the place of
    /// the last reading that found it.
    held: BTreeMap<&'static str, (f64, usize)>,
    /// Each program's readings that did not find it.
    missing: BTreeMap<&'static str, usize>,
    /// Each program of [`REPORTED_LOSS`] that said it lost its sound, in
    /// seconds from the restart, as the journal stamps it on the boot
    /// clock.
    said: BTreeMap<&'static str, f64>,
    /// The graph read last.
    last: Graph,
}

/// The readings at the end of a restart's, one of which finds a program
/// that came back, and the fewest in a row that do not find it that end a
/// stretch of its holding: about a second's worth, as a bell between two
/// plays of its sound is for a moment no stream at all.
const KEPT_WITHIN: usize = 4;

/// Of the readings that found a program (its seconds after the restart)
/// or did not (none): the seconds of the first reading of its last
/// stretch -- fewer than [`KEPT_WITHIN`] in a row missing within it -- and
/// the place of the last reading that found it; none where none did.
fn last_stretch(readings: &[Option<f64>]) -> Option<(f64, usize)> {
    let last = readings.iter().rposition(Option::is_some)?;
    let mut start = last;
    let mut gap = 0;
    for (index, reading) in readings.iter().enumerate().take(last).rev() {
        if reading.is_some() {
            start = index;
            gap = 0;
        } else {
            gap += 1;
            if gap >= KEPT_WITHIN {
                break;
            }
        }
    }
    readings[start].map(|seconds| (seconds, last))
}

impl Restart {
    /// The readings in `said`, as the restart's script writes them; or why
    /// they are none -- a service whose main process is the same after the
    /// restart, or none, was not restarted.
    fn of(said: &str) -> Result<Self, String> {
        let restarted = said
            .lines()
            .find_map(|line| line.strip_prefix("restarted "))
            .ok_or("the restart's time was not read")?;
        let mut words = restarted.split_whitespace();
        let asked = words
            .next()
            .and_then(|stamp| stamp.parse::<f64>().ok())
            .ok_or("the restart's time was not read")?;
        let before = words.next().and_then(|pid| pid.parse::<u64>().ok());
        let after = said
            .lines()
            .find_map(|line| line.strip_prefix("== now "))
            .and_then(|pid| pid.trim().parse::<u64>().ok());
        let processes = match (before, after) {
            (Some(before), Some(after)) if before != 0 && after != 0 && before != after => {
                (before, after)
            }
            _ => {
                return Err(format!(
                    "the service was not restarted: its main process {before:?} before, \
                     {after:?} after"
                ));
            }
        };
        let mut found: BTreeMap<&'static str, Vec<Option<f64>>> = BTreeMap::new();
        let mut missing = BTreeMap::new();
        let mut last = None;
        let mut readings = 0;
        for (index, dump) in said.split("== dump ").skip(1).enumerate() {
            let (stamp, rest) = dump.split_once('\n').unwrap_or((dump, ""));
            let stamp: f64 = stamp
                .trim()
                .parse()
                .map_err(|_| format!("a reading's time {stamp:?}"))?;
            let json = rest.split("\n== now ").next().unwrap_or(rest);
            let graph = Graph::of(json)?;
            for (program, presence) in WATCHED {
                let holds = graph.presence(program, presence);
                found
                    .entry(program)
                    .or_default()
                    .push(holds.then_some(stamp - asked));
                if !holds {
                    *missing.entry(program).or_insert(0) += 1;
                }
            }
            readings = index + 1;
            last = Some(graph);
        }
        let held = found
            .into_iter()
            .filter_map(|(program, readings)| {
                last_stretch(&readings).map(|stretch| (program, stretch))
            })
            .collect();
        Ok(Self {
            asked,
            processes,
            readings,
            held,
            missing,
            said: BTreeMap::new(),
            last: last.ok_or("the graph was never read after the restart")?,
        })
    }

    /// The restart with what the programs' `journal` says after it, read as
    /// `journalctl -o short-unix` writes it -- each line's time on the wall
    /// clock, in seconds since the epoch, first: the first time each
    /// program of [`REPORTED_LOSS`] said its words after the restart.
    fn heard(mut self, journal: &str) -> Self {
        for (program, words) in REPORTED_LOSS {
            let first = journal
                .lines()
                .filter(|line| line.contains(words))
                .filter_map(|line| line.split_whitespace().next()?.parse::<f64>().ok())
                .find(|stamp| *stamp >= self.asked);
            if let Some(stamp) = first {
                self.said.insert(program, stamp - self.asked);
            }
        }
        self
    }

    /// Every program watched held to the graph again, for its last stretch,
    /// within [`RESTART_BOUND`] and still at one of the last [`KEPT_WITHIN`]
    /// readings -- or, for one of [`REPORTED_LOSS`], said within the bound
    /// that it lost its sound; or the first that did neither.
    fn judged(&self) -> Result<(), String> {
        for (program, _) in WATCHED {
            let said = self.said.get(program).copied();
            let kept_from = self.readings.saturating_sub(KEPT_WITHIN);
            match self.held.get(program).copied() {
                Some((first, last)) if first <= RESTART_BOUND && last >= kept_from => {}
                _ if said.is_some_and(|seconds| seconds <= RESTART_BOUND) => {}
                Some((first, _)) if first > RESTART_BOUND => {
                    return Err(format!(
                        "{program} held to the graph again only {first:.3} s after the \
                         restart, past {RESTART_BOUND} s"
                    ));
                }
                Some(_) => {
                    return Err(format!(
                        "{program} held to the graph after the restart, and no longer at the \
                         last {KEPT_WITHIN} readings"
                    ));
                }
                None => {
                    return Err(format!(
                        "{program} did not hold to the graph again after the restart"
                    ));
                }
            }
        }
        Ok(())
    }
}

impl std::fmt::Display for Restart {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            out,
            "asked at {:.3}, its process {} then {}, read {} times",
            self.asked, self.processes.0, self.processes.1, self.readings
        )?;
        for (program, _) in WATCHED {
            let missing = self.missing.get(program).copied().unwrap_or_default();
            match self.held.get(program) {
                Some((first, last)) => write!(
                    out,
                    "; {program} held from {first:.3} s after, last at reading {}, missing at \
                     {missing}",
                    last + 1
                )?,
                None => write!(out, "; {program} never held, missing at {missing}")?,
            }
            if let Some(seconds) = self.said.get(program) {
                write!(out, ", said it lost its sound {seconds:.3} s after")?;
            }
        }
        Ok(())
    }
}

/// One node of the graph, as `pw-dump` says it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Node {
    /// PipeWire's ID of it.
    id: u64,
    /// `node.name`.
    name: String,
    /// `media.class`.
    class: String,
    /// `application.process.binary`, where its own properties say it: a
    /// stream PipeWire's `PulseAudio` server made for a client.
    binary: Option<String>,
    /// `client.id`: the client it is of.
    client: Option<u64>,
    /// `priority.session`, which WirePlumber chooses a default by.
    priority: Option<i64>,
    /// Its state: `running`, `idle`, `suspended`, ...
    state: String,
}

/// One client of the graph: whose program it is.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Client {
    /// PipeWire's ID of it.
    id: u64,
    /// `application.process.binary`, where the program said it.
    binary: Option<String>,
    /// `application.id`, where the program said it -- the Settings do, and
    /// not their process's name.
    application: Option<String>,
}

impl Client {
    /// Whether it is the program `who` -- its process's name or its
    /// application's ID.
    fn is(&self, who: &str) -> bool {
        self.binary.as_deref() == Some(who) || self.application.as_deref() == Some(who)
    }
}

/// The graph as `pw-dump` says it: its nodes, its links from node to node,
/// its clients, and the default sink.
#[derive(Debug, Clone, PartialEq, Default)]
pub(crate) struct Graph {
    /// Its nodes.
    nodes: Vec<Node>,
    /// Its links, each from an output node's ID to an input node's.
    links: Vec<(u64, u64)>,
    /// Its clients.
    clients: Vec<Client>,
    /// The default sink's name, as the default metadata says it.
    default: Option<String>,
}

impl Graph {
    /// The graph `pw-dump` wrote as `dumped`; or why it is none.
    fn of(dumped: &str) -> Result<Self, String> {
        let objects: Vec<serde_json::Value> =
            serde_json::from_str(dumped).map_err(|why| format!("{why} in {dumped:.200}"))?;
        let mut graph = Self::default();
        for object in &objects {
            let info = &object["info"];
            let props = &info["props"];
            let text = |value: &serde_json::Value| value.as_str().map(str::to_owned);
            let id = object["id"].as_u64().unwrap_or_default();
            match object["type"].as_str() {
                Some("PipeWire:Interface:Node") => graph.nodes.push(Node {
                    id,
                    name: text(&props["node.name"]).unwrap_or_default(),
                    class: text(&props["media.class"]).unwrap_or_default(),
                    binary: text(&props["application.process.binary"]),
                    client: props["client.id"].as_u64(),
                    priority: props["priority.session"].as_i64(),
                    state: text(&info["state"]).unwrap_or_default(),
                }),
                Some("PipeWire:Interface:Link") => {
                    if let (Some(from), Some(to)) = (
                        info["output-node-id"].as_u64(),
                        info["input-node-id"].as_u64(),
                    ) {
                        graph.links.push((from, to));
                    }
                }
                Some("PipeWire:Interface:Client") => graph.clients.push(Client {
                    id,
                    binary: text(&props["application.process.binary"]),
                    application: text(&props["application.id"]),
                }),
                Some("PipeWire:Interface:Metadata")
                    if object["props"]["metadata.name"].as_str() == Some("default") =>
                {
                    graph.default = object["metadata"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .find(|entry| entry["key"].as_str() == Some("default.audio.sink"))
                        .and_then(|entry| text(&entry["value"]["name"]));
                }
                _ => {}
            }
        }
        Ok(graph)
    }

    /// The default sink's name.
    fn default_sink(&self) -> Option<&str> {
        self.default.as_deref()
    }

    /// The sink whose name starts with `prefix`.
    fn sink_on(&self, prefix: &str) -> Option<&Node> {
        self.nodes
            .iter()
            .find(|node| node.class == "Audio/Sink" && node.name.starts_with(prefix))
    }

    /// The names of the nodes the node `name` is linked to, each once.
    fn sinks_of(&self, name: &str) -> Vec<&str> {
        let mut sinks: Vec<&str> = self
            .nodes
            .iter()
            .filter(|node| node.name == name)
            .flat_map(|node| {
                self.links
                    .iter()
                    .filter(move |(from, _)| *from == node.id)
                    .filter_map(|(_, to)| self.nodes.iter().find(|sink| sink.id == *to))
                    .map(|sink| sink.name.as_str())
            })
            .collect();
        sinks.sort_unstable();
        sinks.dedup();
        sinks
    }

    /// Whether the node `node` is the program `who`'s: by its own word, or
    /// its client's.
    fn of_program(&self, node: &Node, who: &str) -> bool {
        node.binary.as_deref() == Some(who)
            || node
                .client
                .is_some_and(|client| self.clients.iter().any(|of| of.id == client && of.is(who)))
    }

    /// Whether the program `who` holds to the graph as `presence` says: an
    /// output stream of its running and linked to a sink that runs -- a
    /// stream left unlinked runs into nothing -- or a client of its
    /// connected.
    fn presence(&self, who: &str, presence: Presence) -> bool {
        match presence {
            Presence::Playing => self.nodes.iter().any(|node| {
                node.class == "Stream/Output/Audio"
                    && node.state == "running"
                    && self.of_program(node, who)
                    && self.linked_to_a_running_sink(node.id)
            }),
            Presence::Recording => self.nodes.iter().any(|node| {
                node.class == "Stream/Input/Audio"
                    && node.state == "running"
                    && self.of_program(node, who)
                    && self.linked_from_a_running_source(node.id)
            }),
            Presence::Connected => self.clients.iter().any(|client| client.is(who)),
        }
    }

    /// Whether the node `id` is linked from a source that runs.
    fn linked_from_a_running_source(&self, id: u64) -> bool {
        self.links.iter().any(|(from, to)| {
            *to == id
                && self.nodes.iter().any(|source| {
                    source.id == *from
                        && source.class == "Audio/Source"
                        && source.state == "running"
                })
        })
    }

    /// Whether the node `id` is linked to a sink that runs.
    fn linked_to_a_running_sink(&self, id: u64) -> bool {
        self.links.iter().any(|(from, to)| {
            *from == id
                && self.nodes.iter().any(|sink| {
                    sink.id == *to && sink.class == "Audio/Sink" && sink.state == "running"
                })
        })
    }

    /// Its default sink, its audio nodes with their states, programs and
    /// links, and its clients, a line each.
    fn streams_said(&self) -> String {
        let nodes = self
            .nodes
            .iter()
            .filter(|node| node.class.contains("Audio"))
            .map(|node| {
                format!(
                    "node {} {} {} {} priority {:?} of {:?} by client {:?} -> {:?}",
                    node.id,
                    node.class,
                    node.name,
                    node.state,
                    node.priority,
                    node.binary,
                    node.client,
                    self.sinks_of(&node.name)
                )
            });
        let clients = self.clients.iter().map(|client| {
            format!(
                "client {} {:?} {:?}",
                client.id, client.binary, client.application
            )
        });
        std::iter::once(format!("default sink {:?}", self.default))
            .chain(nodes)
            .chain(clients)
            .map(|line| line + "\n")
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::{
        Graph, Heard, Presence, Restart, Uptake, Wake, a_card_played_through,
        a_card_pulled_out_is_followed, a_wake_played_on, audible, the_tone_plays_on_the_default,
    };

    /// The tone as a wake's monitor carries it: 1000 Hz at 350 per mille.
    const TONED: Heard = Heard {
        millihertz: 1_000_000,
        level: 350,
    };

    /// A `pw-dump` of a graph whose `pw-cat` stream, node 60, is linked to
    /// the sink `sink`, node 52 or 70 by its bus, which runs, the other
    /// suspended, the default sink being `default`; with the Settings'
    /// client, the bell's stream running, and Chromium's stream in
    /// `chromium`'s state, where one is given, both linked to the same sink
    /// -- each field as PipeWire 1.4 writes it.
    fn dumped(sink: &str, default: &str, chromium: Option<&str>) -> String {
        dumped_into(sink, "running", default, chromium)
    }

    /// [`dumped`], the sink the streams are linked to in `state`.
    fn dumped_into(sink: &str, state: &str, default: &str, chromium: Option<&str>) -> String {
        let (sink_id, pci, usb) = if sink.starts_with("alsa_output.usb-") {
            (70, "suspended", state)
        } else {
            (52, state, "suspended")
        };
        let chromium = chromium.map_or_else(String::new, |state| {
            format!(
                r#"{{"id": 80, "type": "PipeWire:Interface:Node", "info": {{"state": "{state}",
                "props": {{"node.name": "Chromium", "media.class": "Stream/Output/Audio",
                "application.process.binary": "chromium"}}}}}},"#
            )
        });
        format!(
            r#"[{{"id": 30, "type": "PipeWire:Interface:Client", "info": {{"props":
                {{"application.process.binary": "pipewire", "application.name": "Settings",
                "application.id": "de.ts13.atomos.SystemSettings"}}}}}},
               {{"id": 31, "type": "PipeWire:Interface:Client", "info": {{"props":
                {{"application.process.binary": "pw-cat", "application.name": "pw-cat"}}}}}},
               {chromium}
               {{"id": 85, "type": "PipeWire:Interface:Node", "info": {{"state": "running",
                "props": {{"node.name": "atomos-clocks-alarms", "media.class":
                "Stream/Output/Audio", "application.process.binary": "atomos-clocks-alarms"}}}}}},
               {{"id": 54, "type": "PipeWire:Interface:Node", "info": {{"state": "running",
                "props": {{"node.name": "alsa_input.pci-0000_00_1b.0.analog-stereo",
                "media.class": "Audio/Source", "priority.session": 2009}}}}}},
               {{"id": 86, "type": "PipeWire:Interface:Node", "info": {{"state": "running",
                "props": {{"node.name": "atomos-sound-recorder", "media.class":
                "Stream/Input/Audio", "application.process.binary": "atomos-sound-recorder"}}}}}},
               {{"id": 94, "type": "PipeWire:Interface:Link", "info": {{"output-node-id": 54,
                "input-node-id": 86, "state": "active"}}}},
               {{"id": 52, "type": "PipeWire:Interface:Node", "info": {{"state": "{pci}",
                "props": {{"node.name": "alsa_output.pci-0000_00_1b.0.analog-stereo",
                "media.class": "Audio/Sink", "priority.session": 1009}}}}}},
               {{"id": 70, "type": "PipeWire:Interface:Node", "info": {{"state": "{usb}",
                "props": {{"node.name": "alsa_output.usb-QEMU_QEMU_USB_Speaker-00.analog-stereo",
                "media.class": "Audio/Sink", "priority.session": 1009}}}}}},
               {{"id": 60, "type": "PipeWire:Interface:Node", "info": {{"state": "running",
                "props": {{"node.name": "tone", "media.class": "Stream/Output/Audio",
                "client.id": 31}}}}}},
               {{"id": 90, "type": "PipeWire:Interface:Link", "info": {{"output-node-id": 60,
                "input-node-id": {sink_id}, "state": "active"}}}},
               {{"id": 91, "type": "PipeWire:Interface:Link", "info": {{"output-node-id": 60,
                "input-node-id": {sink_id}, "state": "active"}}}},
               {{"id": 92, "type": "PipeWire:Interface:Link", "info": {{"output-node-id": 80,
                "input-node-id": {sink_id}, "state": "active"}}}},
               {{"id": 93, "type": "PipeWire:Interface:Link", "info": {{"output-node-id": 85,
                "input-node-id": {sink_id}, "state": "active"}}}},
               {{"id": 40, "type": "PipeWire:Interface:Metadata", "props": {{"metadata.name":
                "default"}}, "metadata": [{{"subject": 0, "key": "default.configured.audio.sink",
                "type": "Spa:String:JSON", "value": {{"name": "elsewhere"}}}}, {{"subject": 0,
                "key": "default.audio.sink", "type": "Spa:String:JSON",
                "value": {{"name": "{default}"}}}}]}}]"#
        )
    }

    const PCI: &str = "alsa_output.pci-0000_00_1b.0.analog-stereo";
    const USB: &str = "alsa_output.usb-QEMU_QEMU_USB_Speaker-00.analog-stereo";

    #[test]
    fn the_graph_says_where_a_stream_plays_and_which_sink_is_the_default() {
        let graph = Graph::of(&dumped(USB, USB, Some("running"))).expect("read");
        assert_eq!(graph.default_sink(), Some(USB));
        // Two links of its two channels to one sink: that sink, once.
        assert_eq!(graph.sinks_of("tone"), [USB]);
        let usb = graph.sink_on("alsa_output.usb-").expect("there");
        // Both cards ranked alike, as WirePlumber 0.5.8 ranks them.
        assert_eq!((usb.id, usb.priority), (70, Some(1009)));
        assert_eq!(
            graph.sink_on("alsa_output.pci-").map(|sink| sink.priority),
            Some(Some(1009))
        );
        assert_eq!(graph.sink_on("alsa_output.hdmi-"), None);
        // A native stream is its client's program's; one of PipeWire's
        // PulseAudio server says its program itself; the Settings are known
        // by their application's ID.
        assert!(graph.presence("pw-cat", Presence::Playing));
        assert!(graph.presence("chromium", Presence::Playing));
        assert!(graph.presence("atomos-clocks-alarms", Presence::Playing));
        assert!(graph.presence(super::SETTINGS_ID, Presence::Connected));
        // The Sound Recorder captures: its input stream runs, linked from a
        // source that runs; a player's stream is no capture, nor a capture
        // whose source is suspended or that no source feeds.
        assert!(graph.presence(super::RECORDER, Presence::Recording));
        assert!(!graph.presence("pw-cat", Presence::Recording));
        assert!(!graph.presence(super::RECORDER, Presence::Playing));
        let unfed = Graph::of(
            &dumped(USB, USB, Some("running"))
                .replace(r#""output-node-id": 54,"#, r#""output-node-id": 55,"#),
        )
        .expect("read");
        assert!(!unfed.presence(super::RECORDER, Presence::Recording));
        let suspended_source = Graph::of(&dumped(USB, USB, Some("running")).replace(
            "\"id\": 54, \"type\": \"PipeWire:Interface:Node\", \"info\": {\"state\": \"running\"",
            "\"id\": 54, \"type\": \"PipeWire:Interface:Node\", \"info\": {\"state\": \"suspended\"",
        ))
        .expect("read");
        assert!(!suspended_source.presence(super::RECORDER, Presence::Recording));
        // A client alone plays nothing, and a program is not another's.
        assert!(!graph.presence(super::SETTINGS_ID, Presence::Playing));
        assert!(!graph.presence("pipewire", Presence::Playing));
        assert!(graph.streams_said().contains(
            "node 60 Stream/Output/Audio tone running priority None of None by client Some(31)"
        ));

        assert_eq!(
            the_tone_plays_on_the_default(&graph, "alsa_output.usb-"),
            Ok(())
        );
        // Left on the machine's card while the default is the USB card's:
        // where it plays is not the default -- the breaker of a stream left
        // on a sink a card took over, or one that went.
        let left = Graph::of(&dumped(PCI, USB, None)).expect("read");
        assert_eq!(left.sinks_of("tone"), [PCI]);
        assert_eq!(
            the_tone_plays_on_the_default(&left, "alsa_output.usb-"),
            Err(format!(
                "the tone plays on [{PCI:?}], not on the default sink {USB} alone"
            ))
        );
        // The default another card's than the one asked for.
        assert_eq!(
            the_tone_plays_on_the_default(&left, "alsa_output.pci-"),
            Err(format!(
                "the default sink is {USB:?}, not one of alsa_output.pci-"
            ))
        );
        // Played on two sinks at once, or on none.
        let twice = Graph::of(&dumped(USB, USB, None).replace(
            "\"id\": 91, \"type\": \"PipeWire:Interface:Link\", \"info\": {\"output-node-id\": 60,\n                \"input-node-id\": 70",
            "\"id\": 91, \"type\": \"PipeWire:Interface:Link\", \"info\": {\"output-node-id\": 60,\n                \"input-node-id\": 52",
        ))
        .expect("read");
        assert_eq!(twice.sinks_of("tone"), [PCI, USB]);
        assert!(the_tone_plays_on_the_default(&twice, "alsa_output.usb-").is_err());
        let nowhere = Graph::of(
            &dumped(USB, USB, None).replace("\"output-node-id\": 60,", "\"output-node-id\": 61,"),
        )
        .expect("read");
        assert!(the_tone_plays_on_the_default(&nowhere, "alsa_output.usb-").is_err());
        // Chromium's stream gone, or not running, does not hold.
        assert!(!left.presence("chromium", Presence::Playing));
        let paused = Graph::of(&dumped(PCI, PCI, Some("idle"))).expect("read");
        assert!(!paused.presence("chromium", Presence::Playing));
        // A running stream linked to no sink, or into a sink that does not
        // run, plays nothing.
        let unlinked = Graph::of(
            &dumped(PCI, PCI, Some("running"))
                .replace(r#""output-node-id": 80,"#, r#""output-node-id": 81,"#),
        )
        .expect("read");
        assert!(!unlinked.presence("chromium", Presence::Playing));
        assert!(unlinked.presence("atomos-clocks-alarms", Presence::Playing));
        let suspended =
            Graph::of(&dumped_into(PCI, "suspended", PCI, Some("running"))).expect("read");
        assert!(!suspended.presence("chromium", Presence::Playing));
        assert!(!suspended.presence("pw-cat", Presence::Playing));
        // What is no dump is said.
        assert!(Graph::of("Error: failed to connect").is_err());
    }

    #[test]
    fn a_card_that_took_the_tone_is_read_from_the_moment_of_the_plug() {
        let readings = "ready\n\
            sample card=0 uptime=100.00  state=RUNNING trigger_time=90.0 hw_ptr=9000\n\
            sample card=1 uptime=100.00 absent\n\
            sample card=0 uptime=100.05  state=RUNNING trigger_time=90.0 hw_ptr=9100\n\
            sample card=1 uptime=100.05  closed\n\
            sample card=0 uptime=100.10  state=RUNNING trigger_time=90.0 hw_ptr=9200\n\
            sample card=1 uptime=100.10  state=PREPARED\n\
            sample card=0 uptime=100.15  state=RUNNING trigger_time=90.0 hw_ptr=9300\n\
            sample card=1 uptime=100.15  state=RUNNING trigger_time=100.12 hw_ptr=100\n\
            sample card=1 uptime=100.20  state=RUNNING trigger_time=100.12 hw_ptr=2500\n";
        let plugged = Uptake::of(readings, 1);
        assert_eq!(plugged.from, Some(100.0));
        let after = plugged.running_after.expect("running");
        assert!((after - 0.15).abs() < 1e-9, "{after}");
        assert_eq!((plugged.runs, plugged.stuck), (2, 0));
        assert_eq!(plugged.other_absent, 0);
        assert_eq!(
            plugged.to_string(),
            "card 1 running 0.150 s after the first reading, running at 2 reading(s), its \
             pointer still at 0, not running after it at 0; the other card absent at 0"
        );
        // Read for card 0, card 1's absence before the plug counts; card 0
        // played through the plug, and card 1 did not.
        assert_eq!(Uptake::of(readings, 0).other_absent, 1);
        assert_eq!(a_card_played_through(&Uptake::of(readings, 0)), Ok(()));
        assert!(a_card_played_through(&plugged).is_err());
        // A pointer that stands in one run is counted; one that starts
        // anew in the next run is not.
        let stood = Uptake::of(
            "sample card=0 uptime=1.00  state=RUNNING trigger_time=0.5 hw_ptr=10\n\
             sample card=0 uptime=1.05  state=RUNNING trigger_time=0.5 hw_ptr=10\n\
             sample card=0 uptime=1.10  state=RUNNING trigger_time=1.07 hw_ptr=3\n\
             sample card=0 uptime=1.15  closed\n\
             sample card=0 uptime=1.20  state=RUNNING trigger_time=1.07 hw_ptr=3\n",
            0,
        );
        assert_eq!((stood.runs, stood.stuck, stood.breaks), (4, 1, 1));
        assert!(a_card_played_through(&stood).is_err());
    }

    #[test]
    fn a_sink_is_heard_where_its_volume_is_above_none_and_not_muted() {
        assert!(audible(
            "alsa_output.pci-0000_00_1b.0.analog-stereo, Volume: 0.40"
        ));
        assert!(!audible(
            "alsa_output.pci-0000_00_1b.0.analog-stereo, Volume: 0.40 [MUTED]"
        ));
        assert!(!audible(
            "alsa_output.pci-0000_00_1b.0.analog-stereo, Volume: 0.00"
        ));
        assert!(!audible("alsa_output.pci-0000_00_1b.0.analog-stereo"));
    }

    /// Readings of a pull: the USB card, 1, there at the first and absent
    /// from the next on; the machine's card, 0, closed until `opens`
    /// readings in, then running for `runs`.
    fn pulled(opens: usize, runs: usize) -> String {
        let mut said = String::from("ready\n");
        for reading in 0..opens + runs {
            let at = 200.0 + 0.05 * f64::from(u32::try_from(reading).expect("few"));
            let card0 = if reading < opens {
                format!("sample card=0 uptime={at:.2}  closed")
            } else {
                format!(
                    "sample card=0 uptime={at:.2}  state=RUNNING trigger_time=201 hw_ptr={reading}"
                )
            };
            let card1 = if reading == 0 {
                format!("sample card=1 uptime={at:.2}  state=RUNNING trigger_time=150 hw_ptr=1")
            } else {
                format!("sample card=1 uptime={at:.2} absent")
            };
            writeln!(said, "{card0}\n{card1}").expect("written");
        }
        said
    }

    #[test]
    fn a_card_pulled_out_is_followed_where_the_machine_s_card_runs_again_within_the_bound() {
        let back = Uptake::of(&pulled(4, 20), 0);
        assert!((back.running_after.expect("running") - 0.2).abs() < 1e-9);
        assert_eq!(a_card_pulled_out_is_followed(&back), Ok(()));
        // The breakers: a tone that never comes back, one that runs too
        // short, and a USB card that never went.
        let never = Uptake::of(&pulled(30, 0), 0);
        assert!(
            a_card_pulled_out_is_followed(&never)
                .expect_err("never back")
                .contains("did not take the tone back")
        );
        let short = Uptake::of(&pulled(4, 5), 0);
        assert!(a_card_pulled_out_is_followed(&short).is_err());
        let stayed = Uptake::of(
            "sample card=0 uptime=1.00  state=RUNNING trigger_time=0.5 hw_ptr=1\n\
             sample card=1 uptime=1.00  state=RUNNING trigger_time=0.5 hw_ptr=1\n",
            0,
        );
        assert!(
            a_card_pulled_out_is_followed(&stayed)
                .expect_err("not gone")
                .starts_with("the USB card never went")
        );
        // Running, its pointer standing still once, or not running once
        // after it ran: silence.
        let stood = Uptake { stuck: 1, ..back };
        assert!(a_card_pulled_out_is_followed(&stood).is_err());
        let broken = Uptake { breaks: 1, ..back };
        assert!(a_card_pulled_out_is_followed(&broken).is_err());
        // Too late, by a second past the bound.
        let late = Uptake {
            running_after: Some(super::PULLED_OUT_SILENCE + 1.0),
            ..back
        };
        assert!(a_card_pulled_out_is_followed(&late).is_err());
    }

    /// What the check after a wake says, the stream in `state` and the
    /// sink's node in `node`, the source running.
    fn checked(state: &str, node: &str) -> String {
        format!(
            "running 512.250 woke 512.050\n\
             status  state={state} owner_pid=2566 trigger_time=512.2 hw_ptr=4096\n\
             again  state={state} owner_pid=2566 trigger_time=512.2 hw_ptr=6496\n\
             node {node}\n\
             volume Volume: 0.40\n\
             capture  state=RUNNING owner_pid=2566 trigger_time=513.1 hw_ptr=960\n\
             source running\n"
        )
    }

    #[test]
    fn a_wake_played_on_where_the_stream_runs_and_the_sink_carries_the_tone() {
        let wake = Wake::of(
            &checked("RUNNING", "running"),
            Heard {
                millihertz: 1_000_200,
                level: 350,
            },
        );
        assert_eq!(wake.kernel, "RUNNING");
        assert_eq!(wake.node, "running");
        assert!((wake.running_after.expect("read") - 0.2).abs() < 1e-9);
        assert_eq!(a_wake_played_on(&wake), Ok(()));
        assert_eq!(
            wake.to_string(),
            "the card's stream RUNNING (0.200 s after the first look, its pointer moving), its \
             sink's node running, 1000.200 Hz at 350 per mille (Volume: 0.40); its capture \
             stream RUNNING, its source's node running"
        );
        // A sink left muted, or at none, with the tone on its monitor:
        // nothing a person hears.
        for (volume, why) in [
            (
                "Volume: 0.40 [MUTED]",
                "the card's sink is muted after the wake",
            ),
            (
                "Volume: 0.00",
                "the card's sink is at volume 0 after the wake",
            ),
        ] {
            let unheard = Wake::of(
                &checked("RUNNING", "running").replace("Volume: 0.40", volume),
                TONED,
            );
            assert_eq!(
                a_wake_played_on(&unheard).expect_err("unheard"),
                format!("{why}: {unheard}")
            );
        }
        // The breakers: a stream the kernel left suspended, a closed one, a
        // sink suspended, and silence.
        let suspended = Wake::of(&checked("SUSPENDED", "running"), TONED);
        assert_eq!(
            a_wake_played_on(&suspended).expect_err("suspended"),
            format!("the card's stream is left SUSPENDED after the wake: {suspended}")
        );
        let closed = Wake::of(
            "running 1 woke 0\nstatus  closed\nnode suspended\n",
            Heard::NOTHING,
        );
        assert_eq!(closed.kernel, "closed");
        assert!(a_wake_played_on(&closed).is_err());
        let idle = Wake::of(&checked("RUNNING", "suspended"), TONED);
        assert!(
            a_wake_played_on(&idle)
                .expect_err("idle")
                .contains("sink is suspended")
        );
        let silent = Wake::of(&checked("RUNNING", "running"), Heard::NOTHING);
        assert!(
            a_wake_played_on(&silent)
                .expect_err("silent")
                .starts_with("the card's sink's monitor does not carry the tone: 0.000 Hz")
        );
        // A stream that runs and plays nothing: its pointer stands, or a
        // new run began between the two readings.
        for (left, from) in [
            ("hw_ptr=6496", "hw_ptr=4096"),
            ("512.2 hw_ptr=6496", "512.3 hw_ptr=6496"),
        ] {
            let standing = Wake::of(&checked("RUNNING", "running").replace(left, from), TONED);
            assert!(!standing.moved);
            assert!(
                a_wake_played_on(&standing)
                    .expect_err("standing")
                    .contains("pointer stands still")
            );
        }
        // A source left suspended by the kernel, or by PipeWire, as it is
        // recorded from.
        for (left, from) in [
            ("capture  state=RUNNING", "capture  state=SUSPENDED"),
            ("source running", "source suspended"),
        ] {
            let unheard = Wake::of(&checked("RUNNING", "running").replace(left, from), TONED);
            assert!(
                a_wake_played_on(&unheard)
                    .expect_err("source suspended")
                    .contains("source does not run")
            );
        }
        // Nothing read is no wake that played on.
        let unread = Wake::of("", TONED);
        assert_eq!(
            (unread.kernel.as_str(), unread.running_after),
            ("unread", None)
        );
        assert!(a_wake_played_on(&unread).is_err());
    }

    /// A restart's readings, a quarter of a second apart from 300.3 on,
    /// each a graph `dumped` with Chromium's stream in that state.
    fn readings(chromium: &[Option<&str>]) -> String {
        let mut said = String::from("restarted 300.000 1234\n");
        for (index, state) in chromium.iter().enumerate() {
            let at = 300.3 + 0.25 * f64::from(u32::try_from(index).expect("few"));
            writeln!(said, "== dump {at:.3}\n{}", dumped(PCI, PCI, *state)).expect("written");
        }
        said.push_str("== now 1300\n");
        said
    }

    #[test]
    fn a_restart_is_judged_by_when_each_program_held_to_the_graph_again() {
        // Chromium gone for two readings, then back for good; the
        // service's process another.
        let restart = Restart::of(&readings(&[
            None,
            Some("idle"),
            Some("running"),
            Some("running"),
        ]))
        .expect("read");
        assert_eq!(restart.judged(), Ok(()));
        let (first, last) = restart.held["chromium"];
        assert!((first - 0.8).abs() < 1e-9, "{first}");
        assert_eq!((last, restart.missing["chromium"]), (3, 2));
        assert!(
            restart
                .to_string()
                .contains("chromium held from 0.800 s after, last at reading 4, missing at 2")
        );
        assert!(
            restart
                .to_string()
                .starts_with("asked at 300.000, its process 1234 then 1300")
        );
        // A bell between two plays of its sound at one reading of the last
        // four: still back.
        let between = Restart::of(&readings(&[
            Some("running"),
            Some("running"),
            Some("running"),
            None,
            Some("running"),
            None,
        ]))
        .expect("read");
        assert_eq!(between.judged(), Ok(()));
        // Back, then gone for the last four readings: not back.
        let gone = Restart::of(&readings(&[
            Some("running"),
            Some("running"),
            None,
            None,
            None,
            None,
        ]))
        .expect("read");
        assert_eq!(
            gone.judged(),
            Err(
                "chromium held to the graph after the restart, and no longer at the last 4 \
                 readings"
                    .to_owned()
            )
        );
        // Never back.
        let never = Restart::of(&readings(&[None, None])).expect("read");
        assert_eq!(
            never.judged(),
            Err("chromium did not hold to the graph again after the restart".to_owned())
        );
        assert!(
            never
                .to_string()
                .contains("chromium never held, missing at 2")
        );
        // Back at once, gone for longer than a bell's pause, and back too
        // late: judged by the stretch it held last.
        let dropped = Restart::of(&format!(
            "restarted 300.000 1\n== dump 300.300\n{running}\n== dump 301.000\n{gone}\n\
             == dump 302.000\n{gone}\n== dump 303.000\n{gone}\n== dump 304.000\n{gone}\n\
             == dump 320.000\n{running}\n== now 2\n",
            running = dumped(PCI, PCI, Some("running")),
            gone = dumped(PCI, PCI, None),
        ))
        .expect("read");
        assert!(
            dropped
                .judged()
                .expect_err("late")
                .contains("only 20.000 s after"),
            "{dropped}"
        );
        // A bell's pause within the stretch does not end it.
        assert_eq!(
            super::last_stretch(&[None, Some(0.5), None, None, None, Some(1.5)]),
            Some((0.5, 5))
        );
        assert_eq!(
            super::last_stretch(&[Some(0.5), None, None, None, None, Some(1.5)]),
            Some((1.5, 5))
        );
        assert_eq!(super::last_stretch(&[None, None]), None);
        // Back too late.
        let late = format!(
            "restarted 300.000 1\n== dump 300.300\n{}\n== dump 320.000\n{}\n== now 2\n",
            dumped(PCI, PCI, None),
            dumped(PCI, PCI, Some("running")),
        );
        assert!(
            Restart::of(&late)
                .expect("read")
                .judged()
                .expect_err("late")
                .contains("past 15 s")
        );
    }

    #[test]
    fn a_program_that_may_say_it_lost_its_sound_is_judged_by_when_it_said_it() {
        // Never back, but said within the bound: Chromium's page told.
        let told = Restart::of(&format!(
            "restarted 300.000 1\n== dump 300.300\n{}\n== now 2\n",
            dumped(PCI, PCI, None),
        ))
        .expect("read")
        .heard(
            "290.000000 bounded chromium[2433]: \"tone error 3 before\", source: x\n\
             301.250000 bounded chromium[2433]: [2433:2433:1224/223701.493285:INFO:CONSOLE:1] \
             \"tone error 3 PipelineStatus::AUDIO_RENDERER_ERROR: audio render error\", source: x\n",
        );
        assert_eq!(told.judged(), Ok(()));
        assert!(
            told.to_string().contains(
                "chromium never held, missing at 1, said it lost its sound 1.250 s after"
            )
        );
        // Said only before the restart, or past the bound: neither.
        let untold = Restart::of(&format!(
            "restarted 300.000 1\n== dump 300.300\n{}\n== now 2\n",
            dumped(PCI, PCI, None),
        ))
        .expect("read")
        .heard("290.000000 x: \"tone error 3\"\n330.000000 x: \"tone error 3\"\n");
        assert!(untold.judged().is_err());
        // A program that may not say so must come back: the bell's stream
        // gone.
        let bell = Restart::of(&format!(
            "restarted 300.000 1\n== dump 300.300\n{}\n== now 2\n",
            dumped(PCI, PCI, Some("running")).replace(
                r#""application.process.binary": "atomos-clocks-alarms""#,
                r#""x": 0"#
            ),
        ))
        .expect("read");
        assert_eq!(
            bell.judged(),
            Err(
                "atomos-clocks-alarms did not hold to the graph again after the restart".to_owned()
            )
        );
        // A restart never read, and a graph never read, are said.
        assert!(Restart::of("== dump 1.0\n[]\n").is_err());
        assert!(Restart::of("restarted 1.0 7\n== now 8\n").is_err());
        // A service whose process is the one before, none, or unsaid was
        // not restarted.
        let dump = dumped(PCI, PCI, Some("running"));
        for (before, after) in [("7", "7"), ("0", "8"), ("7", "0"), ("7", "")] {
            let why = Restart::of(&format!(
                "restarted 1.0 {before}\n== dump 1.3\n{dump}\n== now {after}\n"
            ))
            .expect_err("not restarted");
            assert!(why.starts_with("the service was not restarted"), "{why}");
        }
    }
}

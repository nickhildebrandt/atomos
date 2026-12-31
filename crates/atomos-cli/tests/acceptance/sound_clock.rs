// SPDX-License-Identifier: Apache-2.0

//! The sound graph's clock on a booted desktop session (roadmap M22.86,
//! measurement 0447): the rate, the quantum and the suspension the media
//! module sets, as the running sound stack holds them.
//!
//! - **The clock as set**: PipeWire reads the media module's drop-in
//!   ([`CLOCK_DROP_IN`]), and its settings say the graph's rate, the one
//!   rate a card is opened at, and the quantum where no client asks; the
//!   card's node carries no other seconds of silence than the session's
//!   policy's own rule.
//! - **The quantum a player asks for**: a player that asks for 256 frames is
//!   given at most 256 while it plays -- or the graph's least quantum, which
//!   PipeWire raises to 1024 on a virtual machine -- one that asks for 1024 is given at most 1024,
//!   and one that asks for nothing lower than the default -- `pw-play`'s own
//!   100 ms -- is given at least the default, at most some 47 of the graph's
//!   cycles a second; each stream runs on the card. Each window also counts
//!   the wakeups of PipeWire's threads, said beside its quantum, and holds
//!   its data loop to one wakeup a cycle: some 47 a second where no client
//!   asks for less. PipeWire's main thread, which answers the clients,
//!   wakes about as often again, and is said, not held.
//! - **One rate on the card**: a 44.1 kHz stream and a 48 kHz one played back
//!   to back reach the card at the graph's rate, both, the second in the
//!   first's run of its stream; the first resampled. A run PipeWire began
//!   anew after an xrun is said, as every xrun is.
//! - **Silence costs nothing**: once the last stream ended, the card's node
//!   is suspended -- its stream closed -- no sooner than its seconds of
//!   silence, and then no thread of PipeWire, the session's policy
//!   (`atomos-media-policy`) or the PulseAudio server is woken at all.
//!
//! What is held here is order and liveness: whether a stream at 256 frames
//! plays ten minutes under load without an xrun is a speed bound, which a
//! QEMU guest cannot hold (its xruns are said, never held), and is the test
//! laptop's. Every measurement is printed on a line of its own that starts
//! with [`MEASURED`].

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::collections::{BTreeMap, BTreeSet};

use atomos_config::media::{
    ALLOWED_RATES, CLOCK_DROP_IN, DEFAULT_QUANTUM, GRAPH_RATE, SUSPENDED_AFTER,
};
use atomos_testkit::timeout::Timeout;

use super::alarms::Desktop;
use super::media::{
    PLAYBACK, READERS, SECONDS, a_stream_ran, ada_s_sound_units, bounded, counted_by_pipewire,
    pw_top_ended, pw_top_reading, sampled, the_sound_stack_s_account, tone_samples_at,
    until_running, wave_at,
};
use super::media_policy::the_default_node;

/// What starts every line of a measurement.
pub(crate) const MEASURED: &str = "MEASURED 0447";

/// The rate of the stream played before the graph's own: a CD's.
const CD_RATE: u32 = 44_100;

/// The card's first playback stream's parameters, as the kernel says them:
/// its rate while it is open.
const PARAMETERS: &str = "/proc/asound/card0/pcm0p/sub0/hw_params";

/// The seconds over which the sound services' threads are counted once the
/// card's node is suspended: twice its seconds of silence.
const QUIET_FOR: u32 = 2 * SUSPENDED_AFTER;

/// The seconds of the tone played before the silence: it plays no faster
/// than in real time, so the card's node goes idle no sooner than these
/// after its player was started, less what was queued ahead ([`BUFFERED`]).
const SHORT_TONE: u32 = 1;

/// The seconds of the tone queued ahead of the card when its player ends, at
/// the most, with room: the player's stream and the card's buffer hold some
/// 85 ms at the graph's largest quantum, the card's period and headroom 64
/// ms (measurement 0447).
const BUFFERED: f64 = 0.25;

/// The seconds over which PipeWire's threads are counted while a tone plays.
const COUNTED_FOR: u32 = 2;

/// The wakeups of PipeWire's data loop over a counted window beyond its
/// cycles: the readings' own start and end, and the stream's. Measurement
/// 0447 counted at most two (97 over 2.03 s at 46.9 cycles a second).
const BEYOND_ITS_CYCLES: u32 = 4;

/// The shell function that says the threads of the process `$2`, named
/// `$1`, under `== woken $1`, each on a line: its ID, its name and the times
/// it gave up its processor of its own accord -- each a sleep it was woken
/// from -- and was taken from it, as the kernel counts them per thread;
/// beside the guest's boot clock.
const WOKEN: &str = "woken() { read -r up _ < /proc/uptime; echo \"== woken $1 uptime=$up\"; \
                     for t in /proc/$2/task/*; do read -r name < \"$t/comm\"; \
                     v=$(sed -n 's/^voluntary_ctxt_switches:[[:space:]]*//p' \"$t/status\"); \
                     n=$(sed -n 's/^nonvoluntary_ctxt_switches:[[:space:]]*//p' \"$t/status\"); \
                     echo \"thread ${t##*/} ${name// /_} $v $n\"; done; }\n";

/// The shell line that says each of `units`' main process ID as `<unit>
/// <pid>` words on one line, `$services`: the person's instances of the
/// sound services, asked of the system's manager, which runs them.
fn sound_service_processes(units: &[String]) -> String {
    format!(
        "services=$(for unit in {}; do printf '%s %s ' \"$unit\" \
         \"$(systemctl show -P MainPID \"$unit\")\"; done)\n",
        units.join(" ")
    )
}

/// The clock as the running sound stack holds it: PipeWire reads the media
/// module's drop-in among its configuration's files; its settings say the
/// graph's rate, the one rate a card is opened at, and the quantum where no
/// client asks, each the media module's; and the card's sink carries no
/// seconds of silence of its own (`session.suspend-timeout-seconds`), which
/// would take the place of the policy's rule, [`SUSPENDED_AFTER`] -- held
/// by [`silence_wakes_nothing_of_the_sound_stack`]'s timing. The versions
/// of PipeWire and of the policy are said.
pub(crate) fn the_graph_s_clock_is_the_media_module_s(desktop: &Desktop) {
    let said = desktop.as_ada(&format!(
        "pipewire --version; {} --version; \
         echo '== paths'; pw-config --name pipewire.conf paths; \
         echo '== settings'; pw-metadata -n settings 0",
        atomos_programs::MEDIA_POLICY.path
    ));
    println!("{MEASURED} clock\n{said}");
    assert!(
        said.contains(&format!("\"{CLOCK_DROP_IN}\"")),
        "PipeWire's configuration does not hold {CLOCK_DROP_IN}:\n{said}"
    );
    let settings = graph_settings(&said);
    assert_eq!(
        settings.get("clock.rate").copied(),
        Some(GRAPH_RATE.to_string().as_str()),
        "the graph's rate:\n{said}"
    );
    assert_eq!(
        settings.get("clock.quantum").copied(),
        Some(DEFAULT_QUANTUM.to_string().as_str()),
        "the graph's default quantum:\n{said}"
    );
    assert_eq!(
        settings.get("clock.allowed-rates").copied().map(rates_of),
        Some(ALLOWED_RATES.to_vec()),
        "the rates a card is opened at:\n{said}"
    );
    let (_, sink, _) = the_default_node(desktop, "default.audio.sink")
        .unwrap_or_else(|| panic!("no default sink:\n{said}"));
    println!("{MEASURED} the default sink: {sink}");
    assert!(
        sink.get("node.name")
            .and_then(atomos_json::Value::as_str)
            .is_some_and(|name| name.starts_with("alsa_output."))
            && sink.get("session.suspend-timeout-seconds").is_none(),
        "the default sink is not the card's, or carries seconds of silence of its own in place \
         of the policy's {SUSPENDED_AFTER}: {sink}"
    );
}

/// The settings `pw-metadata -n settings 0` said in `said`, by key: each
/// `update: id:0 key:'<key>' value:'<value>' type:'...'` line.
fn graph_settings(said: &str) -> BTreeMap<&str, &str> {
    said.lines()
        .filter_map(|line| {
            let (_, rest) = line.split_once("key:'")?;
            let (key, rest) = rest.split_once("' value:'")?;
            let (value, _) = rest.split_once("' type:")?;
            Some((key, value))
        })
        .collect()
}

/// The rates of a SPA-JSON array such as `[ 44100 48000 ]` or
/// `[ 44100, 48000 ]`; none where a word is no rate.
fn rates_of(array: &str) -> Vec<u32> {
    array
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|word| !word.is_empty())
        .map(|word| word.parse().unwrap_or(0))
        .collect()
}

/// What a player asks of the graph's quantum, and what it is given.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Asked {
    /// A latency of these frames, `pw-play --latency`: given at most these,
    /// or the graph's floor where that is higher.
    Frames(u32),
    /// `pw-play`'s own, 100 ms -- 4800 frames, more than the default: given
    /// at least the default quantum.
    Its,
}

impl Asked {
    /// `pw-play`'s words for it.
    fn words(self) -> String {
        match self {
            Self::Frames(frames) => format!("--latency {frames}"),
            Self::Its => String::new(),
        }
    }

    /// Why `quantum` is not what the player is given on a graph whose
    /// least quantum is `floor`, where it is not: PipeWire gives no client
    /// less than `clock.min-quantum`, which its own configuration raises from
    /// 32 to 1024 on a virtual machine (`pipewire.conf`'s
    /// `context.properties.rules` on `cpu.vm.name`; measurement 0447).
    fn given(self, quantum: u32, floor: u32) -> Result<(), String> {
        match self {
            Self::Frames(frames) if quantum > frames.max(floor) => Err(format!(
                "a player that asked for {frames} frames, on a graph whose least quantum is \
                 {floor}, was given {quantum}"
            )),
            Self::Its if quantum < DEFAULT_QUANTUM => Err(format!(
                "a player that asked for nothing below the default was given {quantum}, \
                 below the default {DEFAULT_QUANTUM}"
            )),
            _ => Ok(()),
        }
    }
}

/// The players [`tones_play_at_the_quantum_their_player_asks`] plays, in
/// their order: the low-latency one first, so that the default's is given
/// again after it.
const PLAYERS: [Asked; 3] = [Asked::Frames(256), Asked::Frames(1024), Asked::Its];

/// The tone played by each of [`PLAYERS`] in turn: each stream runs on the
/// card ([`a_stream_ran`]) at the graph's rate and the quantum its player
/// asks for, above the graph's least quantum as its settings say it
/// ([`Asked::given`]), as `pw-top` reads the card's node, the
/// graph's driver, while it plays; the wakeups of PipeWire's threads over
/// [`COUNTED_FOR`] seconds of it, and the card's xruns, are said beside its
/// quantum.
pub(crate) fn tones_play_at_the_quantum_their_player_asks(desktop: &Desktop) {
    let pipewire = ada_s_sound_units(desktop).remove(0);
    let tone = "clock.wav";
    desktop.write_as_ada(
        tone,
        &wave_at(&tone_samples_at(SECONDS, GRAPH_RATE), GRAPH_RATE),
    );
    let tenths = Timeout::Answer.duration().as_millis() / 100;
    let floor_said = desktop.as_ada("pw-metadata -n settings 0 clock.min-quantum");
    let floor: u32 = graph_settings(&floor_said)
        .get("clock.min-quantum")
        .and_then(|floor| floor.parse().ok())
        .unwrap_or_else(|| panic!("the graph's least quantum was not said:\n{floor_said}"));
    println!("{MEASURED} the graph's least quantum: {floor}");
    for asked in PLAYERS {
        let said = desktop.as_ada(&format!(
            "{READERS}{WOKEN}\
             pipewire=$(systemctl show -P MainPID {pipewire})\n\
             {}\n\
             reading before\n\
             {}\n\
             timeout {} pw-play {} {tone} & playing=$!\n\
             {}\n\
             {}\n\
             woken pipewire $pipewire > threads\n\
             sleep {COUNTED_FOR}\n\
             woken pipewire $pipewire >> threads\n\
             wait $playing; wait $sampling\n\
             reading after\n\
             {}\n\
             cat threads clock.samples; echo '== PipeWire'; cat clock.top",
            until_rested(PLAYBACK, tenths + u128::from(SUSPENDED_AFTER) * 10),
            pw_top_reading("clock.top"),
            bounded(),
            asked.words(),
            sampled(PLAYBACK, "playing", "clock.samples"),
            until_running(PLAYBACK, tenths),
            pw_top_ended(),
        ));
        println!("{MEASURED} asked {asked:?}\n{said}");
        assert!(
            said.contains(&format!("{RESTED} yes")),
            "the card was not at rest before a player asking {asked:?} started, its last \
             player's stream still open:\n{said}"
        );
        a_stream_ran(
            &format!("the card's playback stream, its player asking {asked:?}"),
            "alsa_output.",
            &said,
            || the_sound_stack_s_account(desktop, "/dev/null"),
        );
        let driven = card_driver(&said).unwrap_or_else(|| {
            panic!("no reading of pw-top found the card's node driving the graph:\n{said}")
        });
        let woken = Woken::over(&said, "pipewire");
        println!(
            "{MEASURED} asked {asked:?}: quantum {} at {} Hz, {:.1} cycles a second, \
             PipeWire's count of the card's xruns {}; PipeWire's threads woken {woken}",
            driven.quantum,
            driven.rate,
            f64::from(driven.rate) / f64::from(driven.quantum.max(1)),
            driven.errors
        );
        assert_eq!(driven.rate, GRAPH_RATE, "the graph's rate:\n{said}");
        assert!(
            !players(&said).is_empty(),
            "pw-top found no player following the card's node:\n{said}"
        );
        if let Err(why) = asked.given(driven.quantum, floor) {
            panic!("{why}:\n{said}");
        }
        if let Err(why) = woken.within_cycles(driven.rate, driven.quantum) {
            panic!("{why}:\n{said}");
        }
    }
}

/// What [`until_rested`] says before whether the card rested.
const RESTED: &str = "rested before the player:";

/// A script's lines that wait, up to `tenths` tenths of a second, for the
/// kernel's stream whose status is at `status` to be closed -- the card at
/// rest after its last player's silence -- and say whether it was, how
/// long it took and the stream's status then ([`RESTED`]). Each player's
/// window then opens as the card starts for that player alone: a card
/// still running from the player before is `RUNNING` at once, and the
/// window counted the new player joining the running graph -- its node,
/// ports and links set up in the data loop -- 114 wakes where its 95
/// cycles were (2026-12-28, the card's `trigger_time` the same in both
/// players' samples). A player joining a card that still plays is not
/// held here: one reading (19 wakes) is no bound.
fn until_rested(status: &str, tenths: u128) -> String {
    format!(
        "started=$(date +%s%N); rested=no\n\
         for _ in $(seq {tenths}); do grep -qx closed {status} && {{ rested=yes; break; }}; \
         sleep 0.1; done\n\
         echo \"{RESTED} $rested after $(( ($(date +%s%N) - started) / 1000000 )) ms, the \
         stream then: $(head -n 1 {status})\""
    )
}

/// The card's node as `pw-top` read it last while it drove the graph:
/// its quantum, its rate and its count of xruns.
#[derive(Debug, PartialEq)]
struct CardDriver {
    /// The graph's quantum, in frames.
    quantum: u32,
    /// The graph's rate, in hertz.
    rate: u32,
    /// PipeWire's count of the node's xruns.
    errors: u64,
}

/// The last of `pw-top`'s rows under `== PipeWire` in `said` that found the
/// card's playback node (`alsa_output.`) running, the driver of its graph:
/// `S ID QUANT RATE WAIT BUSY W/Q B/Q ERR FORMAT NAME`. None where no row
/// did, or one that did said no quantum.
fn card_driver(said: &str) -> Option<CardDriver> {
    said.lines()
        .skip_while(|line| *line != "== PipeWire")
        .filter_map(|line| {
            let columns: Vec<&str> = line.split_whitespace().collect();
            match columns.as_slice() {
                ["R", _, quantum, rate, _, _, _, _, errors, .., name]
                    if name.starts_with("alsa_output.") =>
                {
                    Some(CardDriver {
                        quantum: quantum.parse().ok()?,
                        rate: rate.parse().ok()?,
                        errors: errors.parse().ok()?,
                    })
                }
                _ => None,
            }
        })
        .filter(|driven| driven.quantum > 0)
        .last()
}

/// The players `pw-top`'s rows under `== PipeWire` in `said` found running
/// as followers of a driver -- `R <id> <quantum> <rate> ... + pw-play` --
/// each its own stream through the card, told apart by its ID and its own
/// rate: PipeWire gives an ID freed by a player that ended to the next. A
/// row at rate 0 is a player read as it joined, before it was given its
/// rate: the same player as its next row, so not counted.
fn players(said: &str) -> BTreeSet<(u64, u64)> {
    said.lines()
        .skip_while(|line| *line != "== PipeWire")
        .filter(|line| line.trim_end().ends_with("+ pw-play"))
        .filter_map(
            |line| match line.split_whitespace().collect::<Vec<_>>().as_slice() {
                ["R", id, _, rate, ..] => Some((id.parse().ok()?, rate.parse().ok()?)),
                _ => None,
            },
        )
        .filter(|&(_, rate): &(u64, u64)| rate > 0)
        .collect()
}

/// Each thread of a process by its ID: its name and two counts.
type Threads = BTreeMap<u64, (String, u64, u64)>;

/// The wakeups of one process's threads between two of [`WOKEN`]'s
/// readings of it: each thread's voluntary switches -- the times it slept
/// and was woken -- and the involuntary ones, over the seconds between.
#[derive(Debug, PartialEq, Default)]
struct Woken {
    /// The seconds between the two readings, on the guest's boot clock.
    seconds: f64,
    /// Each thread's name and its two counts' growth, by its ID; a thread
    /// that began or ended between the readings counted as woken once.
    threads: Threads,
}

impl Woken {
    /// The wakeups of the threads of the process the readings under
    /// `== woken <name>` in `said` read, between the first such reading and
    /// the second; none counted where there are not two.
    fn over(said: &str, name: &str) -> Self {
        let header = format!("== woken {name} uptime=");
        let mut readings: Vec<(f64, Threads)> = Vec::new();
        let mut within = false;
        for line in said.lines() {
            if let Some(up) = line.strip_prefix(&header) {
                within = match up.parse() {
                    Ok(up) => {
                        readings.push((up, BTreeMap::new()));
                        true
                    }
                    Err(_) => false,
                };
                continue;
            }
            let thread =
                line.strip_prefix("thread ")
                    .filter(|_| within)
                    .and_then(|rest| {
                        match rest.split_whitespace().collect::<Vec<_>>().as_slice() {
                            [id, name, voluntary, involuntary] => Some((
                                id.parse().ok()?,
                                (
                                    (*name).to_owned(),
                                    voluntary.parse().ok()?,
                                    involuntary.parse().ok()?,
                                ),
                            )),
                            _ => None,
                        }
                    });
            match (thread, readings.last_mut()) {
                (Some((id, counts)), Some((_, threads))) => {
                    threads.insert(id, counts);
                }
                _ => within = false,
            }
        }
        let [(began, before), (ended, after), ..] = readings.as_slice() else {
            return Self::default();
        };
        let mut threads = BTreeMap::new();
        for (id, (name, voluntary, involuntary)) in after {
            let grown = before.get(id).map_or((1, 0), |(_, then_v, then_i)| {
                (
                    voluntary.saturating_sub(*then_v),
                    involuntary.saturating_sub(*then_i),
                )
            });
            threads.insert(*id, (name.clone(), grown.0, grown.1));
        }
        for (id, (name, _, _)) in before {
            threads.entry(*id).or_insert_with(|| (name.clone(), 1, 0));
        }
        Self {
            seconds: ended - began,
            threads,
        }
    }

    /// Every wakeup of every thread counted, voluntary or not.
    fn total(&self) -> u64 {
        self.threads
            .values()
            .map(|(_, voluntary, involuntary)| voluntary + involuntary)
            .sum()
    }

    /// Whether two readings were found.
    fn read(&self) -> bool {
        !self.threads.is_empty()
    }

    /// Why PipeWire's data loop -- its threads named `data-loop.<n>`, which
    /// run the graph's cycles -- woke of its own accord more often than once
    /// a cycle, where it did: at most the cycles of the graph at `rate` over
    /// the readings' seconds, at the quantum it was given or the default's
    /// where that is smaller -- some 47 a second where no client asks for
    /// less -- and [`BEYOND_ITS_CYCLES`]. A cycle late under load is a
    /// wakeup less, never one more; the main thread, which answers the
    /// graph's clients, is not held by it.
    fn within_cycles(&self, rate: u32, quantum: u32) -> Result<(), String> {
        let looped: Vec<u64> = self
            .threads
            .values()
            .filter(|(name, _, _)| name.starts_with("data-loop"))
            .map(|(_, voluntary, _)| *voluntary)
            .collect();
        if looped.is_empty() {
            return Err(format!("no data loop of PipeWire's was counted: {self}"));
        }
        let woke: u64 = looped.iter().sum();
        let quantum = quantum.clamp(1, DEFAULT_QUANTUM);
        let cycles = (self.seconds * f64::from(rate) / f64::from(quantum)).ceil();
        let counted = f64::from(u32::try_from(woke).unwrap_or(u32::MAX));
        if counted > cycles + f64::from(BEYOND_ITS_CYCLES) {
            return Err(format!(
                "PipeWire's data loop woke {woke} times over {:.2} s, more than its {cycles:.0} \
                 cycles at {rate} Hz and {quantum} frames and {BEYOND_ITS_CYCLES}: {self}",
                self.seconds
            ));
        }
        Ok(())
    }
}

impl std::fmt::Display for Woken {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if !self.read() {
            return write!(out, "not read");
        }
        write!(out, "{} times over {:.2} s:", self.total(), self.seconds)?;
        for (id, (name, voluntary, involuntary)) in &self.threads {
            write!(out, " {name}[{id}] {voluntary}+{involuntary}")?;
        }
        Ok(())
    }
}

/// A 44.1 kHz stream and a 48 kHz one played back to back: each reaches the
/// card -- its stream read running before the second starts and after --
/// and the card is opened at the graph's rate alone throughout, the first
/// resampled, and the second starts in the first's run: the kernel never
/// set the card up again between the two. A further run is one PipeWire
/// began as it recovered from an xrun (`alsa_recover`), each counted in
/// its own count of the card's xruns over the window: said, not held, as a
/// QEMU guest's xruns are (module docs); a run beyond that count is the card
/// set up again unasked, and fails.
pub(crate) fn a_cd_s_rate_and_the_graph_s_reach_the_card_at_the_graph_s(desktop: &Desktop) {
    let switch = played_back_to_back(desktop);
    println!("{MEASURED} back to back as shipped: {switch}");
    assert!(
        switch.began_closed
            && switch.players_ended_well
            && switch.ran == [true, true]
            && switch.players == 2,
        "both streams did not reach the card from a suspended one: {switch}"
    );
    assert_eq!(
        (switch.rates.as_slice(), switch.across),
        ([GRAPH_RATE].as_slice(), true),
        "the card was opened at another rate than the graph's, or set up again between the \
         streams: {switch}"
    );
    assert!(
        switch.recovered().is_ok(),
        "the card was set up again past PipeWire's recoveries from its xruns: {switch}"
    );
}

/// What [`played_back_to_back`] read of the card.
#[derive(Debug, PartialEq, Default)]
struct Switch {
    /// Whether a reading before the second stream started found the card's
    /// stream running, and whether one after it did: the first stream's and
    /// the second's.
    ran: [bool; 2],
    /// How many players `pw-top` found running as followers of the card's
    /// node: each its own stream played through the card.
    players: usize,
    /// Each rate the card's stream was read open at, in their order, each
    /// once where read again in a row.
    rates: Vec<u32>,
    /// The card's runs: each start of its stream the kernel made, told
    /// apart by when it made it (`trigger_time`), counted where a reading
    /// found it running. More than one is the card stopped and set up again
    /// between the readings -- for a new rate, at the least.
    runs: usize,
    /// Whether the first reading, before either stream, found the card's
    /// stream closed, and whether each player ended well.
    began_closed: bool,
    players_ended_well: bool,
    /// How many times the card's stream was read closed after it had run,
    /// before it ran again: each a close and an open of the card between
    /// the two streams.
    closed: usize,
    /// Whether the first reading after the second stream started found
    /// the card in the run the last one before it did: the switch made in
    /// one run.
    across: bool,
    /// PipeWire's own count of the card's xruns over the window
    /// ([`counted_by_pipewire`]): each a run it may begin anew. None where
    /// `pw-top` never read the card's node.
    xruns: Option<u64>,
}

impl std::fmt::Display for Switch {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            out,
            "began closed {}, both players ended well {}; the first ran {}, the second {}; the \
             card at {:?} Hz in {} run(s), {} player(s) followed it; {} reading(s) closed \
             between; the second started in the first's run {}; PipeWire's count of the card's \
             xruns over the window {}",
            self.began_closed,
            self.players_ended_well,
            self.ran[0],
            self.ran[1],
            self.rates,
            self.runs,
            self.players,
            self.closed,
            self.across,
            self.xruns
                .map_or_else(|| "not read".to_owned(), |xruns| xruns.to_string()),
        )
    }
}

impl Switch {
    /// Whether every run after the first is one PipeWire began as it
    /// recovered from an xrun, its count over the window
    /// ([`Self::xruns`]) at least as great; the runs beyond it where not.
    fn recovered(&self) -> Result<(), usize> {
        let further = self.runs.saturating_sub(1);
        let counted = self
            .xruns
            .map_or(0, |xruns| usize::try_from(xruns).unwrap_or(usize::MAX));
        match further.checked_sub(counted) {
            None | Some(0) => Ok(()),
            Some(beyond) => Err(beyond),
        }
    }

    /// What the readings in `said` say: `rated rate=<hz> state=<state>
    /// trigger=<s>` lines, `closed` for each where the stream was closed, the
    /// line `second` where the second stream started, and each player's
    /// `<first|second> exited <status>`.
    fn of(said: &str) -> Self {
        let mut switch = Self::default();
        let mut second = false;
        let mut started: Option<&str> = None;
        let mut ran = false;
        let mut exits = Vec::new();
        let mut first_reading = true;
        let mut before: Option<&str> = None;
        let mut after: Option<Option<&str>> = None;
        for line in said.lines() {
            if let Some(status) = line
                .strip_prefix("first exited ")
                .or_else(|| line.strip_prefix("second exited "))
            {
                exits.push(status == "0");
                continue;
            }
            if line == "second" {
                second = true;
                continue;
            }
            let Some(rest) = line.strip_prefix("rated ") else {
                continue;
            };
            let mut rate = None;
            let mut state = "closed";
            let mut trigger = None;
            for word in rest.split_whitespace() {
                match word.split_once('=') {
                    Some(("rate", value)) => rate = value.parse::<u32>().ok(),
                    Some(("state", value)) => state = value,
                    Some(("trigger", value)) => trigger = Some(value),
                    _ => {}
                }
            }
            if first_reading {
                switch.began_closed = state == "closed";
                first_reading = false;
            }
            if let Some(rate) = rate
                && switch.rates.last() != Some(&rate)
            {
                switch.rates.push(rate);
            }
            if state == "RUNNING" {
                if second {
                    switch.ran[1] = true;
                    after.get_or_insert(trigger);
                } else {
                    switch.ran[0] = true;
                    before = trigger;
                }
                if trigger != started {
                    switch.runs += 1;
                    started = trigger;
                }
                ran = true;
            } else if state == "closed" && ran {
                switch.closed += 1;
                ran = false;
            }
        }
        switch.players_ended_well = exits.len() == 2 && exits.iter().all(|well| *well);
        switch.across = before.is_some() && after == Some(before);
        switch.xruns = counted_by_pipewire(said, "alsa_output.")
            .map(|(first, last)| last.saturating_sub(first));
        switch
    }
}

/// A 44.1 kHz tone and then a 48 kHz one, [`SECONDS`] each, played back to
/// back by `pw-play` from a suspended card -- its stream closed, waited for,
/// so that nothing before them holds it open -- the card's stream's state
/// and rate read every 50 ms on the guest's boot clock throughout, and each
/// player's exit status said.
fn played_back_to_back(desktop: &Desktop) -> Switch {
    for rate in [CD_RATE, GRAPH_RATE] {
        desktop.write_as_ada(
            &format!("tone-{rate}.wav"),
            &wave_at(&tone_samples_at(SECONDS, rate), rate),
        );
    }
    let bound = bounded();
    let within = Timeout::Answer.duration().as_millis() / 100 + u128::from(SUSPENDED_AFTER) * 10;
    let said = desktop.as_ada(&format!(
        "rated() {{ read -r up _ < /proc/uptime; \
         r=$(sed -n 's/^rate: \\([0-9]*\\).*/\\1/p' {PARAMETERS}); \
         s=$(sed -n 's/^state: //p' {PLAYBACK}); \
         t=$(sed -n 's/^trigger_time: *//p' {PLAYBACK}); \
         echo \"rated uptime=$up rate=${{r:-closed}} state=${{s:-closed}} trigger=${{t:-none}}\"; }}\n\
         for _ in $(seq {within}); do grep -qx closed {PLAYBACK} && break; sleep 0.1; done\n\
         rm -f switch.readings\n\
         rated >> switch.readings\n\
         {}\n\
         ( timeout {bound} pw-play tone-{CD_RATE}.wav; echo \"first exited $?\" >> switch.readings; \
           echo second >> switch.readings; timeout {bound} pw-play tone-{GRAPH_RATE}.wav; \
           echo \"second exited $?\" >> switch.readings ) & playing=$!\n\
         ( while kill -0 $playing 2>/dev/null; do rated; sleep 0.05; done; rated ) \
           >> switch.readings & sampling=$!\n\
         wait $playing; wait $sampling\n\
         {}\n\
         cat switch.readings; echo '== PipeWire'; cat switch.top",
        pw_top_reading("switch.top"),
        pw_top_ended(),
    ));
    println!("{MEASURED} back to back\n{said}");
    Switch {
        players: players(&said).len(),
        ..Switch::of(&said)
    }
}

/// The card's node, once the last stream ended, is suspended -- its stream
/// closed -- no sooner than its [`SUSPENDED_AFTER`] seconds of silence and
/// within the liveness bound after them; and over the [`QUIET_FOR`] seconds
/// after, no thread of PipeWire, the session's policy or the PulseAudio
/// server is woken. Read from `/proc` alone, which no sound service answers: nothing
/// of the reading wakes one. Then a tone played from the suspended graph
/// runs on the card, the time it took said: the card's resume.
pub(crate) fn silence_wakes_nothing_of_the_sound_stack(desktop: &Desktop) {
    let units = ada_s_sound_units(desktop);
    let tone = "short.wav";
    desktop.write_as_ada(
        tone,
        &wave_at(&tone_samples_at(SHORT_TONE, GRAPH_RATE), GRAPH_RATE),
    );
    let within = Timeout::Answer.duration().as_millis() / 100 + u128::from(SUSPENDED_AFTER) * 10;
    let tenths = Timeout::Answer.duration().as_millis() / 100;
    let said = desktop.as_ada(&format!(
        "{WOKEN}{}\
         read -r started _ < /proc/uptime\n\
         timeout {} pw-play {tone}\n\
         read -r ended _ < /proc/uptime\n\
         for _ in $(seq {within}); do grep -qx closed {PLAYBACK} && break; sleep 0.1; done\n\
         read -r closed _ < /proc/uptime\n\
         echo \"started=$started ended=$ended closed=$closed status=$(cat {PLAYBACK})\"\n\
         each() {{ set -- $services; while [ $# -gt 1 ]; do woken \"${{1%.service}}\" \"$2\"; \
         shift 2; done; }}\n\
         each > quiet.before\n\
         sleep {QUIET_FOR}\n\
         each > quiet.after\n\
         status=$(cat {PLAYBACK})\n\
         timeout {} pw-play {tone} & playing=$!\n\
         {}\n\
         resumed=$(cat {PLAYBACK})\n\
         wait $playing\n\
         echo \"after the window: $status\"\n\
         echo \"resumed: $resumed\" | head -2\n\
         cat quiet.before quiet.after",
        sound_service_processes(&units),
        bounded(),
        bounded(),
        until_running(PLAYBACK, tenths),
    ));
    println!("{MEASURED} silence\n{said}");
    let (started, ended, closed) = suspended(&said)
        .unwrap_or_else(|| panic!("the card's stream was never read closed:\n{said}"));
    println!(
        "{MEASURED} the card's node suspended {:.2} s after the last stream ended, {:.2} s after \
         its player was started",
        closed - ended,
        closed - started
    );
    // A lower bound load only lengthens: read before the player was started,
    // whose second of tone and seconds of silence both come after.
    assert!(
        closed - started >= f64::from(SUSPENDED_AFTER + SHORT_TONE) - BUFFERED,
        "the card's node was suspended {:.2} s after its last player was started, before its \
         {SUSPENDED_AFTER} s of silence after its {SHORT_TONE} s of tone:\n{said}",
        closed - started
    );
    assert!(
        said.contains("resumed: state: RUNNING"),
        "a tone played from the suspended graph did not run on the card:\n{said}"
    );
    assert!(
        said.contains("after the window: closed"),
        "the card's stream did not stay closed over the window:\n{said}"
    );
    for unit in &units {
        let name = unit.trim_end_matches(".service");
        let woken = Woken::over(&said, name);
        println!("{MEASURED} silence: {name} woken {woken}");
        assert!(woken.read(), "{name}'s threads were not read:\n{said}");
        assert_eq!(
            woken.total(),
            0,
            "{name} was woken in {QUIET_FOR} s of silence: {woken}\n{said}"
        );
    }
}

/// When the last stream was started, when it ended and when its card's
/// stream was read closed, on the guest's boot clock, as the line
/// `started=<s> ended=<s> closed=<s> status=closed` in `said` says them;
/// none where it was not read closed.
fn suspended(said: &str) -> Option<(f64, f64, f64)> {
    let line = said.lines().find(|line| line.starts_with("started="))?;
    let mut started = None;
    let mut ended = None;
    let mut closed = None;
    let mut status = None;
    for word in line.split_whitespace() {
        match word.split_once('=') {
            Some(("started", value)) => started = value.parse().ok(),
            Some(("ended", value)) => ended = value.parse().ok(),
            Some(("closed", value)) => closed = value.parse().ok(),
            Some(("status", value)) => status = Some(value),
            _ => {}
        }
    }
    (status == Some("closed")).then_some((started?, ended?, closed?))
}

/// Measurement 0447's comparison of `default.clock.allowed-rates`: the
/// back-to-back streams played with the card let follow each stream's rate
/// -- the graph's settings asked at run time to allow 44.1 kHz beside the
/// graph's rate -- and then as shipped, each said. Held: the card follows
/// where allowed, and is opened at the graph's rate alone as shipped, the
/// second stream in the first's run, as
/// [`a_cd_s_rate_and_the_graph_s_reach_the_card_at_the_graph_s`] holds it.
pub(crate) fn the_card_following_each_stream_s_rate_measured(desktop: &Desktop) {
    let widened = desktop.as_ada(&format!(
        "pw-metadata -n settings 0 clock.allowed-rates '[ {CD_RATE} {GRAPH_RATE} ]'"
    ));
    println!("{MEASURED} widened\n{widened}");
    let following = played_back_to_back(desktop);
    println!("{MEASURED} back to back, the card following: {following}");
    desktop.as_ada(&format!(
        "pw-metadata -n settings 0 clock.allowed-rates '[ {GRAPH_RATE} ]'"
    ));
    let shipped = played_back_to_back(desktop);
    println!("{MEASURED} back to back as shipped: {shipped}");
    assert!(
        following.players == 2 && following.rates.contains(&CD_RATE) && following.runs > 1,
        "the card did not follow the CD's rate where allowed, set up again for it: {following}"
    );
    assert_eq!(
        (
            shipped.rates.as_slice(),
            shipped.across,
            shipped.recovered(),
            shipped.players
        ),
        ([GRAPH_RATE].as_slice(), true, Ok(()), 2),
        "as shipped: {shipped}"
    );
}

#[cfg(test)]
mod tests {
    use super::{
        Asked, CardDriver, Switch, Woken, card_driver, graph_settings, rates_of, suspended,
    };

    /// Verifies: REQ-SOUND-1. Technique: partition. Oracle: specification.
    #[test]
    fn the_settings_are_read_by_their_keys() {
        let said = "Found \"settings\" metadata 32\n\
                    update: id:0 key:'clock.rate' value:'48000' type:''\n\
                    update: id:0 key:'clock.allowed-rates' value:'[ 48000 ]' type:''\n\
                    noise\n";
        let read = graph_settings(said);
        assert_eq!(read.get("clock.rate"), Some(&"48000"));
        assert_eq!(read.get("clock.allowed-rates"), Some(&"[ 48000 ]"));
        assert_eq!(read.len(), 2);
    }

    /// Verifies: REQ-SOUND-1. Technique: partition. Oracle: specification.
    #[test]
    fn rates_are_read_with_and_without_commas_and_a_word_that_is_none_reads_nought() {
        assert_eq!(rates_of("[ 48000 ]"), vec![48_000]);
        assert_eq!(rates_of("[ 44100, 48000 ]"), vec![44_100, 48_000]);
        assert_eq!(rates_of("[ 44100 48000 ]"), vec![44_100, 48_000]);
        assert_eq!(rates_of("[ x ]"), vec![0]);
    }

    /// Verifies: REQ-SOUND-2. Technique: boundary. Oracle: specification.
    #[test]
    fn a_player_is_given_at_most_what_it_asked_or_at_least_the_default() {
        assert_eq!(Asked::Frames(256).given(256, 32), Ok(()));
        assert_eq!(Asked::Frames(256).given(128, 32), Ok(()));
        // On a virtual machine PipeWire's floor is 1024.
        assert_eq!(Asked::Frames(256).given(1024, 1024), Ok(()));
        assert!(
            Asked::Frames(256)
                .given(512, 32)
                .is_err_and(|why| why.contains(
                    "asked for 256 frames, on a graph whose least \
                                                quantum is 32, was given 512"
                ))
        );
        assert_eq!(Asked::Its.given(2048, 32), Ok(()));
        assert!(
            Asked::Its
                .given(512, 32)
                .is_err_and(|why| why.contains("below the default 1024"))
        );
        assert_eq!(Asked::Frames(256).words(), "--latency 256");
        assert_eq!(Asked::Its.words(), "");
    }

    /// Verifies: REQ-SOUND-2. Technique: partition. Oracle: specification.
    #[test]
    fn the_card_s_node_is_read_from_pw_top_s_last_row_that_found_it_driving() {
        let said = "R 52 1024 48000 1 2 0.1 0.1 0 S16LE 2 48000 alsa_output.pci-0000_00_1b.0.analog-stereo\n\
                    == PipeWire\n\
                    S ID QUANT RATE WAIT BUSY W/Q B/Q ERR FORMAT NAME\n\
                    R 52 0 0 0 0 0 0 0 S16LE 2 48000 alsa_output.pci-0000_00_1b.0.analog-stereo\n\
                    R 52 256 48000 10us 20us 0.01 0.02 3 S16LE 2 48000 alsa_output.pci-0000_00_1b.0.analog-stereo\n\
                    R 70 256 48000 1us 2us 0.0 0.0 0 S16LE 1 48000  + pw-play\n\
                    S 52 0 0 0 0 0 0 4 S16LE 2 48000 alsa_output.pci-0000_00_1b.0.analog-stereo\n";
        assert_eq!(
            card_driver(said),
            Some(CardDriver {
                quantum: 256,
                rate: 48_000,
                errors: 3
            })
        );
        assert_eq!(card_driver("== PipeWire\nS ID QUANT\n"), None);
        assert_eq!(
            super::players(said).into_iter().collect::<Vec<_>>(),
            vec![(70, 48_000)]
        );
        assert!(super::players("R 70 0 0 + pw-play\n").is_empty());
        // A player read as it joined, at rate 0, and then at its rate: one.
        assert_eq!(
            super::players(
                "== PipeWire\nR 59 0 0 0us 0us 0.0 0.0 0 S16LE 1 44100  + pw-play\n\
                 R 59 4410 44100 1us 2us 0.0 0.0 0 S16LE 1 44100  + pw-play\n"
            )
            .into_iter()
            .collect::<Vec<_>>(),
            vec![(59, 44_100)]
        );
        // An ID given again to the next player, at its own rate.
        assert_eq!(
            super::players(
                "== PipeWire\nR 59 4410 44100 1us 2us 0.0 0.0 0 S16LE 1 44100  + pw-play\n\
                 R 59 4800 48000 1us 2us 0.0 0.0 0 S16LE 1 48000  + pw-play\n"
            )
            .len(),
            2
        );
    }

    /// Verifies: REQ-SOUND-3, REQ-SOUND-4. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn wakeups_are_each_thread_s_growth_between_two_readings() {
        let said = "noise\n\
                    == woken pipewire uptime=10.00\n\
                    thread 100 pipewire 50 3\n\
                    thread 101 data-loop.0 900 1\n\
                    thread 102 gone 1 1\n\
                    == woken atomos-media-policy uptime=10.01\n\
                    thread 200 atomos-media-po 7 0\n\
                    == woken pipewire uptime=20.00\n\
                    thread 100 pipewire 50 3\n\
                    thread 101 data-loop.0 947 2\n\
                    thread 103 new 4 0\n";
        let woken = Woken::over(said, "pipewire");
        assert!(woken.read());
        // 47 + 1 of the data loop's, one for a thread begun and one for a
        // thread ended between the readings.
        assert_eq!(woken.total(), 50);
        let shown = woken.to_string();
        assert!(shown.starts_with("50 times over 10.00 s:"), "{shown}");
        assert!(shown.contains("data-loop.0[101] 47+1"), "{shown}");
        // 47 over 10 s is within one cycle a second at 48 kHz and 1024
        // frames (469); at 2048 frames the default's cycles hold it.
        assert_eq!(woken.within_cycles(48_000, 1024), Ok(()));
        assert_eq!(woken.within_cycles(48_000, 2048), Ok(()));
        // At 1 Hz and 1 frame a cycle: 10 cycles and 4 beyond, fewer than 47.
        assert!(
            woken
                .within_cycles(1, 1)
                .is_err_and(|why| why.contains("woke 47 times over 10.00 s, more than its 10"))
        );
        let alone = Woken::over(said, "atomos-media-policy");
        assert!(!alone.read());
        assert!(
            alone
                .within_cycles(48_000, 1024)
                .is_err_and(|why| why.contains("no data loop"))
        );
        assert_eq!(alone.total(), 0);
        assert_eq!(alone.to_string(), "not read");
    }

    /// Verifies: REQ-SOUND-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_switch_is_read_with_its_rates_its_runs_and_its_closes() {
        let said = "rated uptime=1.00 rate=closed state=closed trigger=none\n\
                    first exited 0\n\
                    rated uptime=1.05 rate=44100 state=RUNNING trigger=1.01\n\
                    rated uptime=1.10 rate=44100 state=RUNNING trigger=1.01\n\
                    second\n\
                    rated uptime=1.15 rate=closed state=closed trigger=none\n\
                    rated uptime=1.20 rate=48000 state=PREPARED trigger=1.01\n\
                    rated uptime=1.30 rate=48000 state=RUNNING trigger=1.25\n\
                    rated uptime=1.35 rate=48000 state=RUNNING trigger=1.25\n\
                    second exited 0\n";
        let switch = Switch::of(said);
        assert!(switch.began_closed && switch.players_ended_well);
        assert_eq!(switch.ran, [true, true]);
        assert_eq!(switch.rates, vec![44_100, 48_000]);
        assert_eq!(switch.closed, 1);
        assert_eq!(switch.runs, 2);
        // Set up again for the second, and no count of xruns read: the
        // switch not made in one run, and its second run no recovery.
        assert!(!switch.across);
        assert_eq!(switch.xruns, None);
        assert_eq!(switch.recovered(), Err(1));
        assert!(switch.to_string().contains(
            "at [44100, 48000] Hz in 2 run(s), 0 player(s) followed it; 1 reading(s) closed \
             between; the second started in the first's run false; PipeWire's count of the \
             card's xruns over the window not read"
        ));
        let none = Switch::of(
            "rated uptime=1.00 rate=48000 state=PREPARED\nfirst exited 1\nsecond exited 0\n",
        );
        assert_eq!(none.ran, [false, false]);
        assert!(!none.began_closed && !none.players_ended_well);
        assert_eq!(none.runs, 0);
    }

    /// The readings of a switch made in one run whose card the kernel
    /// started again late in the second stream, and `pw-top`'s count of the
    /// card's xruns over the window, from `first` to `last` (as read on
    /// atomos-build19, 2026-12-28: one run more, the count from 3 to 5).
    fn started_again(first: u64, last: u64) -> String {
        let top = |errors: u64| {
            format!(
                "S   ID  QUANT   RATE    WAIT    BUSY   W/Q   B/Q  ERR FORMAT           NAME \n\
                 R   52   2048  48000  11.3us 255.9us  0.00  0.01  {errors:>3}    S16LE 2 48000 \
                 alsa_output.pci-0000_00_1d.0.analog-stereo\n"
            )
        };
        format!(
            "rated uptime=90.52 rate=closed state=closed trigger=none\n\
             rated uptime=90.60 rate=48000 state=RUNNING trigger=90.586487890\n\
             first exited 0\n\
             second\n\
             rated uptime=93.65 rate=48000 state=RUNNING trigger=90.586487890\n\
             rated uptime=96.66 rate=48000 state=RUNNING trigger=96.713901257\n\
             second exited 0\n\
             == PipeWire\n{}{}",
            top(first),
            top(last)
        )
    }

    /// Verifies: REQ-SOUND-1. Technique: partition, a further run with
    /// and without xruns counted beside it over the window. Oracle:
    /// specification, PipeWire's `alsa_recover` (a run begun anew counted as
    /// an xrun of the node).
    #[test]
    fn a_run_begun_again_is_a_recovery_only_where_pipewire_counted_an_xrun() {
        let recovered = Switch::of(&started_again(3, 5));
        assert!(recovered.across);
        assert_eq!((recovered.runs, recovered.xruns), (2, Some(2)));
        assert_eq!(recovered.recovered(), Ok(()));
        // The same restart with no xrun counted beside it: the card set up
        // again unasked, red.
        let unasked = Switch::of(&started_again(3, 3));
        assert!(unasked.across);
        assert_eq!((unasked.runs, unasked.xruns), (2, Some(0)));
        assert_eq!(unasked.recovered(), Err(1));
    }

    /// Verifies: REQ-SOUND-3. Technique: partition. Oracle: specification.
    #[test]
    fn the_suspension_is_read_only_where_the_stream_was_read_closed() {
        assert_eq!(
            suspended("x\nstarted=9.25 ended=10.5 closed=15.75 status=closed\n"),
            Some((9.25, 10.5, 15.75))
        );
        assert_eq!(
            suspended("started=9.25 ended=10.5 closed=40.0 status=state: RUNNING\n"),
            None
        );
        assert_eq!(suspended("nothing\n"), None);
    }
}

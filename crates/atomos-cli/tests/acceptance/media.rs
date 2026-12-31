// SPDX-License-Identifier: Apache-2.0

//! The media stack on a booted desktop session (decision 0220,
//! measurement 0157): a person logged in on a machine with an Intel HD
//! Audio card plays a tone through PipeWire and records through it, under
//! the confinement systemd applied.
//!
//! What each step proves is read back from the machine itself: the
//! kernel's own state of the card's playback and capture streams, read
//! over the window each plays or records for; the sound at the sink's
//! monitor, the tone at its frequency; what the kernel holds each sound
//! service to, its score as systemd measures the running unit, and the
//! services' journal. That a stream ran is counted across each time
//! PipeWire set it up again; where it was interrupted -- an xrun, after
//! which PipeWire sets it up again -- it came back and went on. Each
//! interruption is said with the pointers before it and the host's steal
//! around it, and the window with the guest's pressure and PipeWire's own
//! count; that the stream plays without a gap is the test laptop's claim
//! under load, a speed bound no QEMU guest can hold.
//! Every measurement is printed on a line of its own that starts with
//! [`MEASURED`].
//!
//! `ada` is in no group that reaches a sound card: the card is hers by the
//! access list logind lays on its devices for the person whose session is
//! in front on the seat -- the desktop's session, which logs her in on the
//! first console -- as it is on every desktop.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::time::{Duration, Instant};

use atomos_config::expectations::REALTIME_UNIT;
use atomos_config::media::{DEFAULT_QUANTUM, GRAPH_RATE, sound_units};
use atomos_config::schema::Target;
use atomos_modules::media::NEVER_PLAYED_BY;
use atomos_statistics::Sample;
use atomos_testkit::timeout::Timeout;

use super::alarms::{Desktop, a_desktop_with};
use super::desktop::its_hardware;
use super::hosted_sound::Graph;
use super::media_policy::{the_default, the_default_node, the_default_sink_s_volume_set};

/// What starts every line of a measurement.
pub(crate) const MEASURED: &str = "MEASURED 0157";

/// The rate everything is played and recorded at.
const RATE: u32 = GRAPH_RATE;

/// The tone's frequency, in hertz.
pub(crate) const TONE: f64 = 1_000.0;

/// How long the tone lasts, in seconds, and how long the card records: the
/// window over which the kernel's stream is read, long enough for the
/// sink's monitor to hear the tone within it.
pub(crate) const SECONDS: u32 = 3;

/// PipeWire's default period at [`RATE`], in frames: the least a recording
/// that reached the file holds.
const QUANTUM: usize = DEFAULT_QUANTUM as usize;

/// Where `ada` keeps the tone and the recordings: in her home, as each of
/// her logins has a `/tmp` of its own.
const TONE_FILE: &str = "tone.wav";

/// The card's first playback and capture streams, as the kernel says them.
pub(crate) const PLAYBACK: &str = "/proc/asound/card0/pcm0p/sub0/status";
pub(crate) const CAPTURE: &str = "/proc/asound/card0/pcm0c/sub0/status";

/// How often, in seconds, the kernel's status of a stream is read while it
/// plays or records: some sixty readings over the window, each two
/// processes of the guest's, `sed` and `sleep` -- forty a second on its two
/// processors, at the ordinary priority of the session's own programs.
/// One `sed` reads the whole status in one pass: the shell's own `read`
/// seeks back over what it read past a line, and a seek in a file of
/// `/proc` makes the kernel write it anew, so that one reading's lines came
/// from different moments and tore (`hw_ptr` read as `--- tr=87515`,
/// 2026-12-23). An interruption ends the stream's run -- an xrun, at which
/// the kernel stops it and PipeWire sets it up and starts it again, or
/// PipeWire setting it up again unasked -- which every later reading sees,
/// however long the interval was; so whether a window held one does not
/// depend on it, only how many that fall into one interval count as.
const SAMPLED_EVERY: &str = "0.05";

/// The seconds of frames a stream advances by over its window, at the
/// least, to have run: two of the [`SECONDS`] it plays or records for. The
/// frames are the stream's own pointer's, which load does not shorten: the
/// tone plays out however long it takes, and the recording's window is a
/// sleep, which load only lengthens. Each run is counted from its first
/// reading to its last, so it loses up to a reading's interval at either
/// end, and a stream set up again loses the gap between its runs: a third
/// of the window, a second, may go so. A stream that ran throughout
/// advanced by 2.91 to 3.06 seconds' worth (measurement 0157, thirty
/// windows of 2026-12-23).
const RAN_FOR: u64 = 2;

/// The shell functions the windows' scripts read with: `sample`, one line
/// -- `sample`, the guest's boot clock as `uptime=`, the steal time of all
/// its processors as `steal=` (hundredths of a second, the eighth time of
/// the first line of `/proc/stat`), and the kernel's status of the stream at
/// `$1` as `key=value` words; and `reading`, under `== $1`, the guest's
/// pressure stall information of memory and of its processors, its
/// processors' times -- steal among them -- and the count of processes
/// killed for memory. The shell's `read` takes the first line of a file of
/// `/proc` alone, from one writing of it.
pub(crate) const READERS: &str = "sample() { read -r up _ < /proc/uptime; read -r _ _ _ _ _ _ _ _ st _ < /proc/stat; \
                       printf 'sample uptime=%s steal=%s' \"$up\" \"$st\"; \
                       sed -e 's/ *: */=/' -e 'H;$!d;x;s/\\n/ /g' \"$1\"; }\n\
                       reading() { echo \"== $1\"; sed 's/^/memory /' /proc/pressure/memory; \
                       sed 's/^/cpu /' /proc/pressure/cpu; sed -n 's/^cpu  */stat /p' /proc/stat; \
                       grep '^oom_kill ' /proc/vmstat; }\n";

/// How long one quantum of PipeWire's lasts, in microseconds: [`QUANTUM`]
/// frames at [`RATE`] (21,333 us), the shortest period either stream ran at
/// (`pw-top` read 1024 for the capture stream and 2048 for the playback
/// stream). A stall of the host's shorter than one period cannot by itself
/// have cost the card a period; so an interruption whose interval the host
/// took less of is said unexplained ([`Interruption`]).
const QUANTUM_LASTS: u64 = QUANTUM as u64 * 1_000_000 / RATE as u64;

/// What `pw-record` is told to write: one channel of 16-bit samples.
pub(crate) const RECORDED: &str = "--format s16 --rate 48000 --channels 1";

/// A desktop session for `ada` on the test machine's own hardware: a
/// screen, so that her session runs on the seat, and its sound card, named
/// in its configuration as every machine with one names it (`hardware:
/// [audio]`).
pub(crate) fn a_desktop_with_a_sound_card(at: &std::path::Path) -> Desktop {
    a_desktop_with(
        at,
        "",
        "hardware: [audio]\n",
        |network| its_hardware(at, network),
        &[],
        Target::Vm,
    )
    .0
}

/// The card is `ada`'s by her session on the seat, not by a group: she may
/// open its playback device, in no group that could give it to her, while
/// her session is in front -- waited for, as the session starts at boot.
pub(crate) fn the_card_is_hers_by_her_seat(desktop: &Desktop) {
    let until = Instant::now() + Timeout::Boot.duration();
    loop {
        let said = desktop.as_ada(
            "id -nG; test -r /dev/snd/pcmC0D0p && test -w /dev/snd/pcmC0D0p \
             && echo opens || echo refused",
        );
        if said.contains("opens") {
            println!(
                "{MEASURED} seat\n{said}{}",
                desktop.as_root(
                    "loginctl list-sessions --no-legend; \
                     loginctl show-user ada -p Display -p State -p Sessions"
                )
            );
            assert!(
                !said.split_whitespace().any(|group| group == "audio"),
                "ada reaches the card by a group: {said}"
            );
            return;
        }
        assert!(
            Instant::now() < until,
            "the card never became ada's by her seat:\n{said}\n{}",
            desktop.as_root("loginctl list-sessions --no-legend; ls -l /dev/snd")
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the card's device made ada's by her seat, the permissions asked over ssh every second; the event it should wait on instead: the device's change uevent as udev's ACL for the seat is applied, `udevadm monitor` over one ssh session"
        )]
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// The sound server's sink on the card: waited for, as the graph changes,
/// until the session's policy has hosted the card and written its sink as
/// the default (`default.audio.sink`) -- a boot's bound at most, as the
/// session starts with the boot --, and its properties.
pub(crate) fn the_card_is_the_default(desktop: &Desktop) -> String {
    let mut graph = Graph::followed(desktop);
    let sink = graph.until_within(
        "the card's sink the default",
        Timeout::Boot.duration(),
        |graph| {
            let name = the_default(graph, "default.audio.sink")?;
            let sink = graph.node_with("Audio/Sink", "node.name", &name)?;
            let props = graph.get(sink)?.pointer("/info/props")?;
            (props.get("device.api").and_then(atomos_json::Value::as_str) == Some("alsa"))
                .then(|| props.to_string())
        },
    );
    drop(graph);
    println!("{MEASURED} sink\n{sink}");
    println!(
        "{MEASURED} cards\n{}",
        desktop.as_ada("cat /proc/asound/cards; pw-metadata -n default 0")
    );
    sink
}

/// The tone played to the default sink from an idle graph -- the card's
/// stream closed first, so that nothing but the tone opens it -- while the
/// kernel's playback stream is read every [`SAMPLED_EVERY`] seconds for as
/// long as the tone plays: it runs -- waited for, as PipeWire prepares the
/// card's stream and starts it once the suspended sink resumes, which took
/// from a tenth of a second to over half a second (measurement 0157), within
/// what an answer of the machine takes -- and, over that window, it ran
/// ([`a_stream_ran`]). Then, while the tone still plays, the sink's monitor,
/// what the sink writes to the card, is recorded: it carries the tone at its
/// frequency. Its level there, the recording's RMS, is returned.
pub(crate) fn a_tone_plays_through_the_card(desktop: &Desktop) -> f64 {
    desktop.write_as_ada(TONE_FILE, &tone(SECONDS));
    // The card's output at its full volume, as the Settings set it, not
    // kept as the person's choice: the tone's level at the monitor its own.
    let route = the_default_sink_s_volume_set(desktop, 1.0, false);
    let (_, sink, _) = the_default_node(desktop, "default.audio.sink")
        .unwrap_or_else(|| panic!("no default sink, its route set to {route}"));
    let sink = sink
        .get("node.name")
        .and_then(atomos_json::Value::as_str)
        .unwrap_or_else(|| panic!("the default sink has no name: {sink}"))
        .to_owned();
    the_idle_graph_suspends(desktop);
    let tenths = Timeout::Answer.duration().as_millis() / 100;
    let said = desktop.as_ada(&playback_window(tenths, &sink));
    println!("{MEASURED} played\n{said}");
    a_stream_ran("the card's playback stream", "alsa_output.", &said, || {
        the_sound_stack_s_account(desktop, "monitor.log")
    });
    let (frequency, level) = heard(&samples(&desktop.read_as_ada("monitor.wav")));
    println!("{MEASURED} at the sink's monitor: {frequency:.2} Hz at an RMS of {level:.4}");
    assert!(
        (frequency - TONE).abs() < TONE / 100.0 && level > 0.05,
        "the monitor did not carry the tone: {frequency} Hz at {level}\n{}",
        the_sound_stack_s_account(desktop, "monitor.log")
    );
    level
}

/// The script of the playback window [`a_tone_plays_through_the_card`]
/// runs, waiting up to `tenths` tenths of a second for the stream to run:
/// the pressure read and `pw-top` started before the player opens the
/// stream, the stream sampled while the tone plays, the monitor of the sink
/// named `sink` recorded once it runs, and `pw-top` ended one of its
/// intervals after the last reading.
fn playback_window(tenths: u128, sink: &str) -> String {
    format!(
        "{READERS}\
         sink={sink}\n\
         reading before\n\
         {}\n\
         timeout {} pw-play {TONE_FILE} & playing=$!\n\
         {}\n\
         {}\n\
         pw-record -v --target \"$sink\" -P '{{ stream.capture.sink = true }}' {RECORDED} \
         monitor.wav > monitor.log 2>&1 & recording=$!\n\
         wait $playing; wait $sampling\n\
         reading after\n\
         sleep 0.3; kill -INT $recording; wait $recording || true\n\
         {}\n\
         cat playback.samples; echo '== PipeWire'; cat playback.top",
        pw_top_reading("playback.top"),
        bounded(),
        sampled(PLAYBACK, "playing", "playback.samples"),
        until_running(PLAYBACK, tenths),
        pw_top_ended(),
    )
}

/// The script of the capture window [`the_card_records`] runs, waiting up
/// to `tenths` tenths of a second for the stream to run: the pressure read
/// and `pw-top` started before the recorder opens the stream, the stream
/// sampled for the [`SECONDS`] recorded, and `pw-top` ended one of its
/// intervals after the last reading.
fn capture_window(tenths: u128) -> String {
    format!(
        "{READERS}\
         reading before\n\
         {}\n\
         pw-record -v {RECORDED} heard.wav > recorder.log 2>&1 & recording=$!\n\
         {}\n\
         {}\n\
         sleep {SECONDS}; kill -INT $recording; wait $recording || true; wait $sampling\n\
         reading after\n\
         {}\n\
         cat capture.samples; echo '== PipeWire'; cat capture.top",
        pw_top_reading("capture.top"),
        sampled(CAPTURE, "recording", "capture.samples"),
        until_running(CAPTURE, tenths),
        pw_top_ended(),
    )
}

/// The idle graph suspended: some seconds after the last stream ended,
/// the session's policy suspends the card's sink -- PipeWire says so of the
/// node, waited for as the graph changes -- and the card's playback stream
/// is closed, so nothing wakes for silence.
pub(crate) fn the_idle_graph_suspends(desktop: &Desktop) {
    let mut graph = Graph::followed(desktop);
    let sink = graph.until("the card's sink suspended", |graph| {
        let name = the_default(graph, "default.audio.sink")?;
        let sink = graph.node_with("Audio/Sink", "node.name", &name)?;
        (graph.state(sink).as_deref() == Some("suspended")).then_some(name)
    });
    drop(graph);
    let said = desktop.as_ada(&format!("cat {PLAYBACK}"));
    println!(
        "{MEASURED} idle: {sink} suspended, the card's stream {}",
        said.trim()
    );
    assert!(
        said.trim() == "closed",
        "the card's stream is not closed once its sink is suspended: {said}"
    );
}

/// A recording from the default source, the card's capture, while the
/// kernel's capture stream is read every [`SAMPLED_EVERY`] seconds: the
/// stream runs -- waited for, as PipeWire prepares the card's stream before
/// it starts it, about a tenth of a second after the recorder starts
/// (measurement 0157), within what an answer of the machine takes -- and,
/// over the [`SECONDS`] recorded from then, it ran ([`a_stream_ran`]); the
/// file holds the card's frames, at least one period of PipeWire's. Where it
/// does not run, the recorder's own account, the graph and the services'
/// journal say why.
pub(crate) fn the_card_records(desktop: &Desktop) {
    let source = the_default_node(desktop, "default.audio.source");
    assert!(
        source.as_ref().is_some_and(|(_, props, _)| {
            props.get("device.api").and_then(atomos_json::Value::as_str) == Some("alsa")
        }),
        "the default source is not the card's: {source:?}"
    );
    let tenths = Timeout::Answer.duration().as_millis() / 100;
    let said = desktop.as_ada(&capture_window(tenths));
    println!("{MEASURED} recorded\n{said}");
    a_stream_ran("the card's capture stream", "alsa_input.", &said, || {
        the_sound_stack_s_account(desktop, "recorder.log")
    });
    // The card's frames reach the file through PipeWire: at least one of
    // its periods. How much of the time recorded the file holds is said, not
    // held to: on a loaded host the recorder, at an ordinary priority (the
    // grant is the sound server's alone, decision 0253), loses periods -- that no client misses one is M22.86's.
    let recorded = samples(&desktop.read_as_ada("heard.wav"));
    let seconds = f64::from(u32::try_from(recorded.len()).unwrap_or(u32::MAX)) / f64::from(RATE);
    println!("{MEASURED} recorded {seconds:.3} s from the card, of about {SECONDS}");
    assert!(
        recorded.len() >= QUANTUM,
        "the recording holds {} frames, not one period of {QUANTUM}",
        recorded.len()
    );
}

/// The kernel's stream `stream` ran over the window `said` sampled (the
/// lines [`sampled`] wrote), as its account says ([`Account`]): across every
/// run of it -- a stream PipeWire set up again starts its hardware pointer
/// anew, so each run is counted by itself -- it advanced by at least
/// [`RAN_FOR`] seconds of frames at [`RATE`], and where it was interrupted
/// -- by an xrun, or set up again ([`Account::interruptions`]) -- it came
/// back and went on ([`judged`]). Its account, the pressure the machine was
/// under ([`Pressure`], read before and after it by [`READERS`]) and
/// PipeWire's own count of the xruns of the card's node over the window --
/// the node whose name starts with `node`, as `pw-top` read it
/// ([`counted_by_pipewire`]) -- are said on a line of their own; where the
/// stream did not run, did not come back, or its readings cannot be read,
/// the failure names
/// the stream, the reason, the readings and `account_of` -- the sound
/// stack's own.
pub(crate) fn a_stream_ran(
    stream: &str,
    node: &str,
    said: &str,
    account_of: impl FnOnce() -> String,
) {
    let (account, pressure) = match Account::of(said)
        .and_then(|account| Pressure::over(said).map(|pressure| (account, pressure)))
    {
        Ok(read) => read,
        Err(why) => panic!("{stream}: {why}\n{said}\n{}", account_of()),
    };
    let counted = counted_by_pipewire(said, node).map_or_else(
        || "not read".to_owned(),
        |(first, last)| format!("{} ({first} to {last})", last.saturating_sub(first)),
    );
    println!(
        "{MEASURED} {stream}: {account}; {pressure}; PipeWire's count of its node's xruns over \
         the window: {counted}"
    );
    if let Err(why) = judged(&account, &pressure) {
        panic!("{stream} {why}\n{said}\n{}", account_of());
    }
}

/// PipeWire's own count of the xruns of the node whose name starts with
/// `node` over a window, as the first and the last of `pw-top`'s readings
/// in `said` that found the node's driver -- running, or idle once the
/// stream ended, its count kept -- say it (its `ERR`, a count since
/// PipeWire made the node). `pw-top` reads from before the stream opens to
/// one of its intervals past the window's end ([`pw_top_reading`],
/// [`pw_top_ended`]), so their difference is every xrun of the window: the
/// kernel's, which PipeWire
/// recovers from (`alsa_recover`), and its graph's cycles that did not finish
/// in time. Said beside the window's account, not held to it. None where no
/// reading found the node running or idle.
pub(crate) fn counted_by_pipewire(said: &str, node: &str) -> Option<(u64, u64)> {
    let mut counts = said
        .lines()
        .skip_while(|line| *line != "== PipeWire")
        .filter_map(|line| {
            let columns: Vec<&str> = line.split_whitespace().collect();
            match columns.as_slice() {
                ["R" | "I", _, _, _, _, _, _, _, errors, .., name] if name.starts_with(node) => {
                    errors.parse().ok()
                }
                _ => None,
            }
        });
    let first = counts.next()?;
    Some((first, counts.last().unwrap_or(first)))
}

/// How [`a_stream_ran`] judges a stream's account over its window: the
/// reason it did not run, where it did not. It ran where it advanced by
/// [`RAN_FOR`] seconds of frames, and where it was interrupted, it came back
/// and went on ([`Account::came_back`]). An interruption -- an xrun, a
/// period the card played or captured without PipeWire, at which the kernel
/// stops the stream and PipeWire sets it up again -- is a gap in what the
/// person hears or records, and is said, each with the host's steal over
/// its interval ([`Interruption`]), not held: whether a stream plays without
/// a gap is a speed bound, which a QEMU guest cannot hold, as it cannot know
/// whether its processors were run. That bound is the test laptop's claim
/// under load (the coordinator, 2026-12-25, revising its ruling of
/// 2026-12-23). PipeWire's data loops have their quantum -- 1024 to 2048
/// frames as `pw-top` read it, 21 to 43 ms -- to deliver each period, and
/// keep some two quanta queued before the card. Beside a QEMU tier of twenty
/// tests at once, one window in thirty to one in five met interruptions,
/// eight windows in all (measurement 0157, 2026-12-23 and 2026-12-25). The
/// seven read on 2026-12-25 were xruns of the card, by PipeWire's own log.
/// In four the host took the guest's processors for 1 to 3.9 s of the
/// window (its steal), and 4.6 s in the eighth. Three are unexplained: the
/// host counted no steal; in the one of them traced, a processor on which
/// the trace had recorded some hundred events in the 100 ms before took
/// neither its tick nor the wakeup of PipeWire's realtime data loop for
/// 89 ms, and the trace did not record what held it. None had a memory
/// stall of the guest's. No setting of the guest's sound stack delivers
/// frames while its processors are not run; a larger headroom would only
/// bridge a longer stall, a wider bound in latency.
fn judged(account: &Account, pressure: &Pressure) -> Result<(), String> {
    let frames = account.frames();
    if frames < RAN_FOR * u64::from(RATE) {
        return Err(format!(
            "did not run: {account}, not {RAN_FOR} s of frames at {RATE} Hz; {pressure}"
        ));
    }
    if !account.came_back() {
        return Err(format!(
            "was interrupted and did not come back and go on: {account}; {pressure}"
        ));
    }
    Ok(())
}

/// One reading of the kernel's status of a stream, a line [`READERS`]'
/// `sample` wrote: when it was read, the host's steal of the guest's
/// processors until then, its state and, while it runs, when the kernel
/// last started it and its two pointers, the card's and PipeWire's.
#[derive(Debug, PartialEq)]
struct Reading<'a> {
    /// The kernel's state of the stream as it says it (`RUNNING`, `XRUN`,
    /// `PREPARED`, `SETUP`, ...), `closed` where it is not open, and
    /// `unread` where the line said none.
    state: &'a str,
    /// The kernel's time it last started or stopped the stream at, as it
    /// says it: what tells one run of the stream from the next.
    trigger: Option<&'a str>,
    /// Frames the card has played or captured since the stream was
    /// prepared: its hardware pointer.
    pointer: Option<u64>,
    /// Frames PipeWire has written or read since the stream was prepared:
    /// its application pointer.
    application: Option<u64>,
    /// The guest's boot clock when the status was read, in seconds: the
    /// kernel's own time stamp of the pointer is not kept for every stream
    /// (the capture stream's read 0 throughout, 2026-12-23).
    stamp: Option<f64>,
    /// The steal time of all the guest's processors when the status was
    /// read, in hundredths of a second: how long the host had not run them
    /// while they had work.
    stolen: Option<u64>,
}

impl<'a> Reading<'a> {
    /// The reading on `line`, where it is one.
    fn of(line: &'a str) -> Option<Self> {
        let rest = line.strip_prefix("sample ")?;
        let mut reading = Reading {
            state: "unread",
            trigger: None,
            pointer: None,
            application: None,
            stamp: None,
            stolen: None,
        };
        for word in rest.split_whitespace() {
            match word.split_once('=') {
                Some(("state", state)) => reading.state = state,
                Some(("trigger_time", trigger)) => reading.trigger = Some(trigger),
                Some(("hw_ptr", pointer)) => reading.pointer = pointer.parse().ok(),
                Some(("appl_ptr", application)) => {
                    reading.application = application.parse().ok();
                }
                Some(("uptime", stamp)) => reading.stamp = stamp.parse().ok(),
                Some(("steal", stolen)) => reading.stolen = stolen.parse().ok(),
                None if word == "closed" => reading.state = word,
                _ => {}
            }
        }
        Some(reading)
    }

    /// How far PipeWire's pointer was ahead of the card's, in frames: for
    /// playback, what the card held to play -- below nought where the card
    /// had played past it and the kernel had not yet stopped the stream
    /// (its own delay reads 0 there); for capture, below nought, what the
    /// card had captured that PipeWire had not read.
    fn ahead(&self) -> Option<i128> {
        Some(i128::from(self.application?) - i128::from(self.pointer?))
    }
}

/// One run of a stream: from one start of the kernel's to the next, its
/// hardware pointer and when it was read, at the first reading that found
/// it running and at the last.
#[derive(Debug, PartialEq)]
struct Run {
    /// The pointer and when it was read, first.
    first: (u64, f64),
    /// The pointer and when it was read, last.
    last: (u64, f64),
}

/// An interruption of a stream, as the readings found it: between the last
/// reading that found it running and the one that found it stopped (`XRUN`)
/// or running anew. Either is a gap in what the person hears or records:
/// the frames the card still held are dropped and silence is laid before
/// the stream starts anew. Said unexplained where the host took less than
/// one quantum ([`QUANTUM_LASTS`]) of the guest's processors over its
/// interval: no stall the guest can see accounts for it.
#[derive(Debug, PartialEq)]
struct Interruption {
    /// Whether the reading that found it found the stream stopped by the
    /// kernel at an xrun (`XRUN`), rather than running anew.
    read_as_xrun: bool,
    /// When the last reading that found the stream running before it was
    /// taken, on the guest's boot clock; none where no reading had.
    after: Option<f64>,
    /// When the reading that found it was taken.
    at: Option<f64>,
    /// How far PipeWire's pointer was ahead of the card's at that last
    /// running reading, in frames ([`Reading::ahead`]).
    ahead: Option<i128>,
    /// The steal time of the guest's processors between that reading and
    /// the one that found it, in hundredths of a second.
    stolen: Option<u64>,
    /// Which of the stream's runs, counted from nought, is the one after
    /// it, whether or not the readings found one.
    run_after: usize,
}

impl std::fmt::Display for Interruption {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let seconds =
            |stamp: Option<f64>| stamp.map_or_else(|| "?".to_owned(), |s| format!("{s:.2}"));
        write!(
            out,
            "{} between {} s and {} s",
            if self.read_as_xrun {
                "read in XRUN"
            } else {
                "running anew"
            },
            seconds(self.after),
            seconds(self.at)
        )?;
        match self.ahead {
            Some(ahead) => write!(
                out,
                ", PipeWire {ahead} frames ({} ms) ahead of the card before",
                ahead * 1000 / i128::from(RATE)
            )?,
            None => write!(out, ", no pointers read before")?,
        }
        match self.stolen {
            Some(stolen) if stolen * 10_000 < QUANTUM_LASTS => write!(
                out,
                ", the host took {} ms of its processors between, less than a quantum: \
                 unexplained",
                stolen * 10
            ),
            Some(stolen) => write!(
                out,
                ", the host took {} ms of its processors between",
                stolen * 10
            ),
            None => write!(out, ", no steal read between"),
        }
    }
}

/// What the readings of a stream over a window say of it.
#[derive(Debug, PartialEq, Default)]
struct Account {
    /// How many times its status was read.
    readings: usize,
    /// How many of those found it running.
    running: usize,
    /// Its runs, in their order: more than one where PipeWire set it up
    /// again within the window.
    runs: Vec<Run>,
    /// The interruptions it met, in their order: each stop of the kernel's
    /// a reading found it in (`XRUN`, told apart by when it stopped), and
    /// each time it ran again, started anew, with no reading between that
    /// found it stopped. PipeWire recovers from an xrun by setting the stream
    /// up and starting it again (`alsa_recover`), most often before any
    /// reading finds it in `XRUN`: it looks every quantum, the readings every
    /// 50 to 100 ms. Two within one reading's interval count as one: the
    /// count is the least the readings prove, and it is nought only where no
    /// run of the stream ended within the window. The readings start before
    /// the stream opens and end with one after the player or recorder ended
    /// ([`sampled`]), so only an interruption whose stream started again
    /// within the interval of its first start, or after that last reading,
    /// would pass unseen; PipeWire's own count of xruns over the window, said
    /// beside it ([`counted_by_pipewire`]), sees such an xrun.
    interruptions: Vec<Interruption>,
}

impl Account {
    /// The account of the readings in `said`, or why a reading among them
    /// cannot be counted.
    fn of(said: &str) -> Result<Self, String> {
        let mut account = Self::default();
        // When the run read last was started, and when the stop read last
        // happened, as the kernel says them; and the last reading that found
        // the stream running, from which an interruption is said.
        let mut started = None;
        let mut stopped = None;
        let mut before: Option<Reading<'_>> = None;
        for line in said.lines() {
            let Some(reading) = Reading::of(line) else {
                continue;
            };
            account.readings += 1;
            // An interruption found by this reading, between it and the last
            // that found the stream running; the run after it is the next one
            // read.
            let run_after = account.runs.len();
            let interrupted = |read_as_xrun| Interruption {
                read_as_xrun,
                after: before.as_ref().and_then(|before| before.stamp),
                at: reading.stamp,
                ahead: before.as_ref().and_then(Reading::ahead),
                stolen: before
                    .as_ref()
                    .and_then(|before| before.stolen)
                    .zip(reading.stolen)
                    .map(|(then, now)| now.saturating_sub(then)),
                run_after,
            };
            match reading.state {
                "XRUN" => {
                    let Some(trigger) = reading.trigger else {
                        return Err(format!(
                            "a stopped stream read without when it stopped: {line}"
                        ));
                    };
                    if stopped != Some(trigger) {
                        account.interruptions.push(interrupted(true));
                    }
                    stopped = Some(trigger);
                }
                "RUNNING" => {
                    let (Some(trigger), Some(pointer), Some(stamp)) =
                        (reading.trigger, reading.pointer, reading.stamp)
                    else {
                        return Err(format!("a running stream read without its pointer: {line}"));
                    };
                    account.running += 1;
                    match account.runs.last_mut() {
                        Some(run) if started == Some(trigger) => run.last = (pointer, stamp),
                        _ => {
                            if started.is_some() && stopped.is_none() {
                                account.interruptions.push(interrupted(false));
                            }
                            account.runs.push(Run {
                                first: (pointer, stamp),
                                last: (pointer, stamp),
                            });
                            started = Some(trigger);
                        }
                    }
                    stopped = None;
                }
                _ => {}
            }
            if reading.state == "RUNNING" {
                before = Some(reading);
            }
        }
        Ok(account)
    }

    /// The frames the stream advanced by, each run counted by itself.
    fn frames(&self) -> u64 {
        self.runs
            .iter()
            .map(|run| run.last.0.saturating_sub(run.first.0))
            .sum()
    }

    /// The seconds the stream's runs spanned, from the first reading of
    /// each to its last.
    fn seconds(&self) -> f64 {
        self.runs.iter().map(|run| run.last.1 - run.first.1).sum()
    }

    /// How many of its interruptions a reading found in `XRUN`: the xruns
    /// the readings saw themselves.
    fn stops(&self) -> usize {
        self.interruptions
            .iter()
            .filter(|interruption| interruption.read_as_xrun)
            .count()
    }

    /// Whether the stream came back from its last interruption and went
    /// on: the run after it was read and advanced. So where it met none.
    fn came_back(&self) -> bool {
        self.interruptions.last().is_none_or(|interruption| {
            self.runs
                .get(interruption.run_after)
                .is_some_and(|run| run.last.0 > run.first.0)
        })
    }
}

impl std::fmt::Display for Account {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let frames = self.frames();
        let seconds = self.seconds();
        let rate = if seconds > 0.0 {
            // Exact far beyond any count of frames a window holds.
            #[expect(clippy::cast_precision_loss, reason = "frames of seconds")]
            let frames = frames as f64;
            frames / seconds
        } else {
            0.0
        };
        write!(
            out,
            "read {} times, running at {}, in {} run(s): {frames} frames over {seconds:.3} s \
             of readings ({rate:.0} Hz), {} interruption(s) ({} read as an xrun)",
            self.readings,
            self.running,
            self.runs.len(),
            self.interruptions.len(),
            self.stops()
        )?;
        for (index, interruption) in self.interruptions.iter().enumerate() {
            write!(out, "{} {interruption}", if index == 0 { ":" } else { ";" })?;
        }
        Ok(())
    }
}

/// The pressure the machine was under over a window: how far its counters
/// rose from the reading under `== before` to the one under `== after`
/// ([`READERS`]' `reading`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Pressure {
    /// Microseconds in which some task of the guest stalled on memory --
    /// reclaim, a refault, a swap-in (PSI's `some` of memory).
    memory: u64,
    /// Microseconds in which every task of the guest that could run stalled
    /// on memory (PSI's `full`).
    memory_full: u64,
    /// Microseconds in which some task of the guest waited for one of its
    /// processors (PSI's `some` of the processors).
    processors: u64,
    /// Hundredths of a second in which the host ran something else on the
    /// guest's processors -- their steal time, the host's pressure.
    stolen: u64,
    /// Processes the kernel killed for memory.
    killed: u64,
}

impl Pressure {
    /// The pressure over the window `said` read: its counters after less
    /// its counters before; or which counter was not read.
    fn over(said: &str) -> Result<Self, String> {
        let before = Self::read(said, "before")?;
        let after = Self::read(said, "after")?;
        Ok(Self {
            memory: after.memory.saturating_sub(before.memory),
            memory_full: after.memory_full.saturating_sub(before.memory_full),
            processors: after.processors.saturating_sub(before.processors),
            stolen: after.stolen.saturating_sub(before.stolen),
            killed: after.killed.saturating_sub(before.killed),
        })
    }

    /// The counters under `== when` in `said`, as they stood; or the first
    /// that was not read, in the order the reading writes them.
    fn read(said: &str, when: &str) -> Result<Self, String> {
        let header = format!("== {when}");
        let lines: Vec<&str> = said
            .lines()
            .skip_while(|line| *line != header)
            .skip(1)
            .take_while(|line| !line.starts_with("== "))
            .collect();
        let total = |prefix: &str| {
            lines
                .iter()
                .find_map(|line| line.strip_prefix(prefix))
                .and_then(|rest| {
                    rest.split_whitespace()
                        .find_map(|w| w.strip_prefix("total="))
                })
                .and_then(|total| total.parse().ok())
                .ok_or_else(|| format!("no {prefix}total {when} the window"))
        };
        let memory = total("memory some ")?;
        let memory_full = total("memory full ")?;
        let processors = total("cpu some ")?;
        let stolen = lines
            .iter()
            .find_map(|line| line.strip_prefix("stat "))
            .and_then(|times| times.split_whitespace().nth(7))
            .and_then(|stolen| stolen.parse().ok())
            .ok_or_else(|| format!("no steal time {when} the window"))?;
        let killed = lines
            .iter()
            .find_map(|line| line.strip_prefix("oom_kill "))
            .and_then(|killed| killed.trim().parse().ok())
            .ok_or_else(|| format!("no count of kills {when} the window"))?;
        Ok(Self {
            memory,
            memory_full,
            processors,
            stolen,
            killed,
        })
    }
}

impl std::fmt::Display for Pressure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            out,
            "over the window the guest's memory stalled some of its tasks {} and all of them \
             {}, {} killed for memory; some of its tasks waited {} for a processor; the host \
             took {} ms of its processors",
            Milliseconds(self.memory),
            Milliseconds(self.memory_full),
            self.killed,
            Milliseconds(self.processors),
            self.stolen * 10
        )
    }
}

/// Microseconds, said as milliseconds to the last one.
struct Milliseconds(u64);

impl std::fmt::Display for Milliseconds {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "{}.{:03} ms", self.0 / 1000, self.0 % 1000)
    }
}

/// The person `ada`'s units of the sound stack, as the media module writes
/// them for her user ID: `pipewire@<uid>.service` and its two clients, the
/// session's policy and the PulseAudio server. Her
/// user ID asked of her own login: a login of root's, root's only session,
/// ends with root's manager stopped and its records removed by logind some
/// ten seconds after it -- within a window that counts the policy's wakes,
/// which logind's every change of them wakes.
pub(crate) fn ada_s_sound_units(desktop: &Desktop) -> Vec<String> {
    let uid: u32 = desktop
        .as_ada("id -u")
        .trim()
        .parse()
        .expect("ada's user ID");
    sound_units(uid)
}

/// The margin the session's one start of an app's sound rests on
/// (measurement 0232, amended 2026-12-27; review of 01-sessionunits, round
/// 2, finding 3): no socket unit holds the PulseAudio server's socket
/// before the server runs any more, so an app's device provider, refused
/// within 16 ms once where it finds no socket, finds it only if the
/// server bound it before. Read on the booted session, before anything
/// restarts a sound unit: the server's start (`ExecMainStartTimestamp`),
/// when its socket `pulse/native` was bound (the socket's modification
/// time, set as `bind` makes it), the compositor's start -- the session's
/// unit's main process, which the server's start orders -- and the start
/// of the compositor's first clients: the first of the shell's parts,
/// units of the system's in her session slice, and the first of her apps,
/// in her own manager's `app.slice`, where one started by then
/// (measurement 0398: the session's apps start during her login; on this
/// tree none does). Each on the monotonic clock: a
/// unit's start as systemd keeps both clocks of it, the socket's by the
/// server's pair, a process's by its start in clock ticks since the boot.
/// The socket is bound before the first of them starts.
pub(crate) fn her_pulse_server_listens_before_her_session_s_first_client(desktop: &Desktop) {
    let units = ada_s_sound_units(desktop);
    let session = format!("{}.service", atomos_modules::desktop::SESSION);
    let read = desktop.as_root(&format!(
        "uid=$(id -u ada)\n\
         stamps() {{ path=$(busctl call org.freedesktop.systemd1 /org/freedesktop/systemd1 \
         org.freedesktop.systemd1.Manager GetUnit s \"$1\" | cut -d'\"' -f2); echo \"unit $1\" \
         $(for property in ExecMainStartTimestamp ExecMainStartTimestampMonotonic MainPID; do \
         busctl get-property org.freedesktop.systemd1 \"$path\" org.freedesktop.systemd1.Service \
         \"$property\" | cut -d' ' -f2; done); }}\n\
         stamps {pulse}; stamps {session}\n\
         echo \"bound $(find /run/user/$uid/pulse/native -printf '%T@')\"\n\
         echo \"ticks $(getconf CLK_TCK)\"\n\
         journalctl -b -o short-monotonic _PID=1 | grep 'Time has been changed' \
         | sed 's/^/stepped /'\n\
         systemctl show {listed} -p Id -p NRestarts\n\
         for process in /proc/[0-9]*; do test \"$(stat -c %u \"$process\" 2>/dev/null)\" = \"$uid\" \
         || continue; stat=$(cat \"$process/stat\" 2>/dev/null) || continue; \
         echo \"process $stat cgroup $(cut -d: -f3 \"$process/cgroup\" 2>/dev/null)\"; done",
        pulse = units[2],
        listed = units.join(" "),
    ));
    println!("{MEASURED} the PulseAudio server's socket and the session's first client\n{read}");
    let stamp = |unit: &str| -> (i64, i64, u32) {
        read.lines()
            .find_map(|line| line.strip_prefix(&format!("unit {unit} ")))
            .and_then(|rest| {
                let mut words = rest.split_whitespace();
                Some((
                    words.next()?.parse().ok()?,
                    words.next()?.parse().ok()?,
                    words.next()?.parse().ok()?,
                ))
            })
            .unwrap_or_else(|| panic!("{unit}'s start was not read:\n{read}"))
    };
    let (pulse_real, pulse_started, _) = stamp(&units[2]);
    let (_, compositor_started, _) = stamp(&session);
    let bound_real = read
        .lines()
        .find_map(|line| line.strip_prefix("bound "))
        .and_then(microseconds)
        .unwrap_or_else(|| panic!("the socket's time was not read:\n{read}"));
    // The server's start on both clocks names the one between them, where
    // the wall clock was not stepped between its start and the bind.
    let bound = bound_real - (pulse_real - pulse_started);
    let stepped: Vec<i64> = read
        .lines()
        .filter_map(|line| line.strip_prefix("stepped ["))
        .filter_map(|line| microseconds(line.split_once(']')?.0))
        .collect();
    assert!(
        !stepped
            .iter()
            .any(|at| (pulse_started..=bound).contains(at)),
        "the wall clock was stepped between the server's start and its socket's bind:\n{read}"
    );
    let ticks: i64 = read
        .lines()
        .find_map(|line| line.strip_prefix("ticks "))
        .and_then(|ticks| ticks.trim().parse().ok())
        .unwrap_or_else(|| panic!("the clock's ticks were not read:\n{read}"));
    let uid: u32 = desktop
        .as_root("id -u ada")
        .trim()
        .parse()
        .expect("ada's user ID");
    let (shell, app) = the_compositor_s_clients(&read, uid, ticks);
    let first = |clients: &[Started], of: &str| {
        clients
            .iter()
            .min()
            .cloned()
            .unwrap_or_else(|| panic!("no {of} of her session was read:\n{read}"))
    };
    let (first_part, which_part) = first(&shell, "part of the shell");
    // Her apps where one started by then: an app started later finds the
    // socket bound all the more.
    let first_app = app.iter().min().cloned();
    println!(
        "{MEASURED} 0232: the server's start to its socket {}; its socket to the compositor's \
         start {}; to the first of the shell's parts {} ({which_part}, of {}); to the first \
         app {}; a process's start to 1/{ticks} s",
        span_in_ms(pulse_started, bound),
        span_in_ms(bound, compositor_started),
        span_in_ms(bound, first_part),
        shell.len(),
        first_app.as_ref().map_or_else(
            || "none started yet".to_owned(),
            |(at, which)| format!("{} ({which}, of {})", span_in_ms(bound, *at), app.len())
        ),
    );
    let first = first_app.map_or(first_part, |(at, _)| first_part.min(at));
    assert!(
        pulse_started <= bound && bound < first,
        "the PulseAudio server's socket was not bound before her session's first client \
         started:\n{read}"
    );
}

/// A process's start on the monotonic clock, in microseconds, and what the
/// process is.
type Started = (i64, String);

/// The compositor's clients among the processes `read` lists of user `uid`,
/// each by its start on the monotonic clock, in microseconds, and what it
/// is: the shell's parts, each a unit of the system's in her session
/// slice, and her apps, in her own manager's `app.slice`. A process's start
/// is the 22nd field of its `stat`, in `ticks` a second since the boot.
fn the_compositor_s_clients(read: &str, uid: u32, ticks: i64) -> (Vec<Started>, Vec<Started>) {
    let apps = format!("/user@{uid}.service/app.slice/");
    let parts: Vec<String> = atomos_programs::SHELL_PARTS
        .iter()
        .map(|part| {
            format!(
                "/{}",
                atomos_peer::unit::session_part(atomos_programs::SHELL.name, part)
            )
        })
        .collect();
    let (mut shell, mut app) = (Vec::new(), Vec::new());
    for line in read
        .lines()
        .filter_map(|line| line.strip_prefix("process "))
    {
        let Some((stat, group)) = line.rsplit_once(" cgroup ") else {
            continue;
        };
        let Some((head, rest)) = stat.rsplit_once(") ") else {
            continue;
        };
        // Fields from the state on: the start is the stat's 22nd.
        let Some(started) = rest
            .split_whitespace()
            .nth(19)
            .and_then(|ticked| ticked.parse::<i64>().ok())
        else {
            continue;
        };
        let client = (started * 1_000_000 / ticks, format!("{head}) in {group}"));
        if parts.iter().any(|part| group.ends_with(part.as_str())) {
            shell.push(client);
        } else if group.contains(&apps) {
            app.push(client);
        }
    }
    (shell, app)
}

/// `time`, seconds with a fraction as `12.345678`, in microseconds.
fn microseconds(time: &str) -> Option<i64> {
    let (seconds, fraction) = time.trim().split_once('.')?;
    let micros: String = fraction
        .chars()
        .chain(std::iter::repeat('0'))
        .take(6)
        .collect();
    Some(seconds.parse::<i64>().ok()? * 1_000_000 + micros.parse::<i64>().ok()?)
}

/// The time from `from` to `to`, both in microseconds, said in
/// milliseconds to the microsecond.
fn span_in_ms(from: i64, to: i64) -> String {
    let micros = to - from;
    let sign = if micros < 0 { "-" } else { "" };
    format!(
        "{sign}{}.{:03} ms",
        micros.abs() / 1000,
        micros.abs() % 1000
    )
}

/// Each sound service a unit of the system's manager run as the person in
/// her session slice (D-20261223-0822), under the baseline: as the manager
/// applied it, scored live under its ceiling, and as the kernel holds the
/// process to it -- no new privileges, a system call filter with the calls
/// that need a capability refused, no capability bounding or ambient, every
/// process it may not inspect hidden from its `/proc`, System V's IPC of
/// its own, the machine's user namespace (none of its own, which would hide
/// every client from PipeWire: docs/modules/media.md), the person's user, a
/// read-only root with the person's runtime directory bound in writable,
/// and, but for the session's policy, which hears the kernel's
/// announcements of its cards, a network of its own; for PipeWire's two a
/// realtime limit of 0, soft and hard, in place of `RestrictRealtime=` (the
/// coordinator's ruling of 2026-12-30), the policy, which loads no
/// `module-rt`, keeping the baseline's filter; and no thread at a realtime
/// policy but what the grant gives (none takes one;
/// `atomos-realtime` grants PipeWire's and its PulseAudio server's data
/// loops `SCHED_RR`, decision 0253, held here as given, and the policy
/// nothing). Its group is
/// root's, in the person's session slice, and a process of the person's
/// that writes itself into it is refused (`EACCES`): no process of hers can
/// pass as the sound server. PipeWire's socket of the session is the
/// system unit's -- for a session of class `user`, whose person's own
/// manager runs none of the sound stack -- and its locks are PipeWire's
/// own. Nothing in their journal, read by root, says the confinement
/// refused them anything. Each one's `AppArmor` label is read and said, not
/// held here: the policy's enforced profile is the hardening's claims' to
/// hold (D-20261230-0038-3), PipeWire's two have none yet.
pub(crate) fn the_sound_services_run_confined(desktop: &Desktop) {
    let units = ada_s_sound_units(desktop);
    let listed = units.join(" ");
    let shown = desktop.as_root(&format!(
        "systemctl show {listed} -p Id -p ActiveState -p MainPID -p User -p Slice \
         -p ProtectSystem -p ProtectHome -p RestrictRealtime -p LimitRTPRIO -p LimitRTPRIOSoft \
         -p PrivateNetwork -p ControlGroup -p NoNewPrivileges -p CapabilityBoundingSet \
         -p AmbientCapabilities -p ProtectProc -p PrivateIPC -p PrivateUsers -p SystemCallFilter \
         -p AppArmorProfile"
    ));
    println!("{MEASURED} applied\n{shown}");
    let person = desktop.as_root("id -u ada");
    let person = person.trim();
    let session_slice = format!("Slice=user-{person}-session.slice");
    for (property, units) in [
        ("ActiveState=active", 3),
        ("User=ada", 3),
        (session_slice.as_str(), 3),
        ("ProtectSystem=strict", 3),
        ("ProtectHome=yes", 3),
        ("RestrictRealtime=no", 2),
        ("RestrictRealtime=yes", 1),
        ("LimitRTPRIO=0", 3),
        ("LimitRTPRIOSoft=0", 3),
        ("PrivateNetwork=yes", 2),
        ("NoNewPrivileges=yes", 3),
        ("CapabilityBoundingSet=", 3),
        ("AmbientCapabilities=", 3),
        ("ProtectProc=invisible", 3),
        ("PrivateIPC=yes", 3),
        ("PrivateUsers=no", 3),
    ] {
        assert_eq!(
            shown.lines().filter(|line| *line == property).count(),
            units,
            "{property} on {units} of the sound services:\n{shown}"
        );
    }
    for unit in &units {
        assert!(
            shown.lines().any(|line| line
                == format!(
                    "ControlGroup=/user.slice/user-{person}.slice/user-{person}-session.slice/{unit}"
                )),
            "{unit}'s group:\n{shown}"
        );
    }
    // The system call filter as the manager holds it: the baseline's list
    // allowed, the calls that need a capability taken out of it
    // (`SystemCallFilter=~@privileged`, systemd.exec(5)'s `@privileged`):
    // `setuid` and `capset` of `@system-service`'s gone, `read` kept.
    let filters: Vec<&str> = shown
        .lines()
        .filter_map(|line| line.strip_prefix("SystemCallFilter="))
        .collect();
    assert_eq!(filters.len(), 3, "{shown}");
    for filter in filters {
        let calls: Vec<&str> = filter.split(' ').collect();
        assert!(
            calls.contains(&"read") && !calls.contains(&"setuid") && !calls.contains(&"capset"),
            "a filter that lets a privileged call through: {filter}"
        );
    }
    // Each under the ceiling its unit says (`X-AtomosExposure=`, in tenths
    // for `--threshold=`): exits with a failure, which fails the step, where
    // one is over.
    let scored = desktop.as_root(&format!(
        "for unit in {listed}; do\n\
         \x20 ceiling=$(systemctl cat $unit | sed -n 's/^X-AtomosExposure=//p' | tail -n 1 | sed 's/\\.//; s/^0*\\(.\\)/\\1/')\n\
         \x20 systemd-analyze security --no-pager --threshold=$ceiling $unit || exit 1\n\
         done"
    ));
    println!("{MEASURED} scored live\n{scored}");

    let held = desktop.as_root(&format!(
        "for unit in {listed}; do\n\
         \x20 pid=$(systemctl show -p MainPID --value $unit)\n\
         \x20 status=/proc/$pid/status\n\
         \x20 echo \"$unit\" \\\n\
         \x20   \"nnp=$(awk '/^NoNewPrivs:/ {{print $2}}' $status)\" \\\n\
         \x20   \"seccomp=$(awk '/^Seccomp:/ {{print $2}}' $status)\" \\\n\
         \x20   \"bounding=$(awk '/^CapBnd:/ {{print $2}}' $status)\" \\\n\
         \x20   \"ambient=$(awk '/^CapAmb:/ {{print $2}}' $status)\" \\\n\
         \x20   \"effective=$(awk '/^CapEff:/ {{print $2}}' $status)\" \\\n\
         \x20   \"uid=$(awk '/^Uid:/ {{print $2}}' $status)\" \\\n\
         \x20   \"root=$(awk '$5 == \"/\" {{print $6}}' /proc/$pid/mountinfo | tail -n 1)\" \\\n\
         \x20   \"runtime=$(awk -v at=\"/run/$(echo ${{unit%.service}} | tr @ -)/runtime\" '$5 == at {{print $6}}' /proc/$pid/mountinfo | tail -n 1 | cut -d , -f 1)\" \\\n\
         \x20   \"net=$(test \"$(readlink /proc/$pid/ns/net)\" = \"$(readlink /proc/1/ns/net)\" && echo host || echo own)\" \\\n\
         \x20   \"ipc=$(test \"$(readlink /proc/$pid/ns/ipc)\" = \"$(readlink /proc/1/ns/ipc)\" && echo host || echo own)\" \\\n\
         \x20   \"users=$(test \"$(readlink /proc/$pid/ns/user)\" = \"$(readlink /proc/1/ns/user)\" && echo host || echo own)\" \\\n\
         \x20   \"hidepid=$(awk '$5 == \"/proc\" {{print $NF}}' /proc/$pid/mountinfo | tail -n 1 | tr , '\\n' | sed -n 's/^hidepid=//p')\" \\\n\
         \x20   \"apparmor=$(tr ' ' _ < /proc/$pid/attr/apparmor/current)\" \\\n\
         \x20   \"rtprio=$(awk '/^Max realtime priority/ {{print $4 \"-\" $5}}' /proc/$pid/limits)\" \\\n\
         \x20   \"policies=$(for task in /proc/$pid/task/*; do sed 's/.*) //' $task/stat | cut -d ' ' -f 39; done | sort -u | paste -sd ,)\"\n\
         done"
    ));
    println!("{MEASURED} held by the kernel\n{held}");
    // What the grant said of the sound services' threads, beside their
    // policies above.
    let grant = desktop.as_root("journalctl -b -q --no-pager -o cat -u atomos-realtime.service");
    println!("{MEASURED} the grant's word\n{grant}");
    for unit in &units {
        let line = held
            .lines()
            .find(|line| line.split(' ').next() == Some(unit.as_str()))
            .unwrap_or_else(|| panic!("{unit} not read:\n{held}"));
        let policy = unit.starts_with("atomos-media-policy@");
        let network = if policy { "net=host" } else { "net=own" };
        let uid = format!("uid={person}");
        for said in [
            "nnp=1",
            "seccomp=2",
            "bounding=0000000000000000",
            "ambient=0000000000000000",
            "effective=0000000000000000",
            "ipc=own",
            "users=host",
            "hidepid=invisible",
            network,
            "runtime=rw",
            uid.as_str(),
            "rtprio=0-0",
        ] {
            assert!(
                line.split(' ').any(|word| word == said),
                "{said} for {unit}: {line}"
            );
        }
        assert!(
            line.split(' ')
                .any(|word| word.starts_with("root=ro,") || word == "root=ro"),
            "{unit}'s root is writable: {line}"
        );
        // Ordinary threads beside the grant's `SCHED_RR` (2) for PipeWire
        // and its PulseAudio server, whose data loops ada at her seat's
        // screen is granted however long after their asks her session's
        // record said so; ordinary threads alone for the session's policy:
        // never `SCHED_FIFO` or a policy taken by the service itself.
        let policies = if policy { "policies=0" } else { "policies=0,2" };
        assert!(
            line.split(' ').any(|word| word == policies),
            "{unit}'s scheduling policies, {policies}: {line}"
        );
        // Its group root's: a process of the person's that writes itself
        // into it is refused with EACCES -- the shell says the error's text,
        // strerror's "Permission denied", where EPERM would be "Operation
        // not permitted" -- and stays where it was.
        let joined = desktop.as_ada(&format!(
            "if said=$( (echo $$ > /sys/fs/cgroup/user.slice/user-{person}.slice/\
             user-{person}-session.slice/{unit}/cgroup.procs) 2>&1 ); then echo joined; \
             else echo \"refused: $said\"; fi\n\
             echo \"group: $(cat /proc/$$/cgroup)\""
        ));
        println!("{MEASURED} {unit} joined by the person\n{joined}");
        let group = joined
            .lines()
            .find_map(|line| line.strip_prefix("group: "))
            .unwrap_or_else(|| panic!("the person's group was not read: {joined}"));
        assert!(
            joined
                .lines()
                .any(|line| line.starts_with("refused: ") && line.ends_with("Permission denied"))
                && !group.ends_with(&format!("/{unit}")),
            "a process of the person's joined {unit}: {joined}"
        );
    }

    // The session's socket is the system unit's PipeWire's, whose locks
    // beside it are its own: no unit of the person's own manager took it
    // first (systemd263-report.md:446-449, under a session of class
    // `user`). PipeWire listens in a network of its own, so its listening
    // socket is read there; that the file it bound in its runtime directory
    // is the session's is said by both names of the one file, the device
    // and inode its own mount namespace and the machine's give.
    let pipewire = &units[0];
    let main = desktop.as_root(&format!("systemctl show -p MainPID --value {pipewire}"));
    let main = main.trim();
    // Its own runtime directory, named without the instance's `@`.
    let instance = pipewire.trim_end_matches(".service").replacen('@', "-", 1);
    let listening = desktop.as_root(&format!(
        "nsenter -t {main} -n ss -xlpn\n\
         echo \"bound: $(stat -L -c '%d:%i' /proc/{main}/root/run/{instance}/runtime/pipewire-0)\"\n\
         echo \"session's: $(stat -c '%d:%i' /run/user/{person}/pipewire-0)\"\n\
         cd /run/user/{person} && stat -c '%n %F %U' pipewire-0 pipewire-0.lock"
    ));
    println!("{MEASURED} the session's socket\n{listening}");
    let named = |prefix: &str| {
        listening
            .lines()
            .find_map(|line| line.strip_prefix(prefix))
            .map(str::to_owned)
    };
    assert!(
        listening.lines().any(|line| line
            .contains(&format!("/run/{instance}/runtime/pipewire-0 "))
            && line.contains(&format!("pid={main},")))
            && named("bound: ").is_some_and(|bound| bound.contains(':'))
            && named("bound: ") == named("session's: ")
            && listening.contains("pipewire-0 socket ada")
            && listening.contains("pipewire-0.lock regular empty file ada"),
        "the session's socket is not {pipewire}'s:\n{listening}"
    );

    let journal = the_sound_services_journal(desktop);
    println!("{MEASURED} journal\n{journal}");
    // Read at all: the system's manager says it started each.
    for unit in &units {
        assert!(
            journal.contains(&format!("Started {unit}")),
            "the journal of {unit} was not read:\n{journal}"
        );
    }
    let refused: Vec<&str> = journal
        .lines()
        .filter(|line| {
            [
                "Read-only file system",
                "Permission denied",
                "Operation not permitted",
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

/// PipeWire and the session's policy, each killed by `SIGKILL` while a player of
/// the person's plays the tone through the card: the player goes on --
/// it plays the tone to its end, unasked -- or ends and says why; it
/// neither hangs to its bound nor ends silent. The killed service is
/// started again by its unit's `Restart=always`, a new process, the
/// clients bound to PipeWire started again with it, all three serving,
/// and the tone plays through the card again (the coordinator, 2026-12-27:
/// the crash case proven on a machine). The kill is the person's own: the
/// service runs as her, as a crash of its own would end it. That it came
/// back is read from the journal: the kernel writes into the serial line's
/// lines. Escape: ESC-90.
pub(crate) fn a_killed_sound_server_comes_back(desktop: &Desktop) {
    let units = ada_s_sound_units(desktop);
    let tenths = Timeout::Answer.duration().as_millis() / 100;
    for unit in [&units[0], &units[1]] {
        let process = format!("systemctl show -p MainPID --value {unit}");
        let before = desktop.as_root(&process);
        the_idle_graph_suspends(desktop);
        let from = desktop.synced_cursor();
        let played = desktop.as_ada(&format!(
            "started=$(date +%s%N)\n\
             timeout {} pw-play {TONE_FILE} > player.log 2>&1 & playing=$!\n\
             {}\n\
             grep -q 'state: RUNNING' {PLAYBACK} && echo 'was playing'\n\
             main=$({process})\n\
             test \"$main\" -gt 0 && kill -KILL \"$main\" && echo \"killed $main\"\n\
             wait $playing; echo \"player exited $? after $(( ($(date +%s%N) - started) / 1000000 )) ms\"\n\
             cat player.log",
            bounded(),
            until_running(PLAYBACK, tenths),
        ));
        println!("{MEASURED} {unit} killed under a player\n{played}");
        let (exited, after) = played
            .lines()
            .find_map(|line| line.strip_prefix("player exited "))
            .and_then(|rest| rest.split_once(" after "))
            .unwrap_or_else(|| panic!("the player's end was not read:\n{played}"));
        let lasted: u64 = after
            .trim_end_matches(" ms")
            .parse()
            .unwrap_or_else(|_| panic!("the player's time was not read:\n{played}"));
        let said = played
            .lines()
            .skip_while(|line| !line.starts_with("player exited "))
            .skip(1)
            .any(|line| !line.trim().is_empty());
        // Went on: the whole tone played; said so: it ended before the
        // bound and said why.
        let went_on = exited == "0" && lasted >= u64::from(SECONDS) * 1000;
        let said_so = exited != "124" && said;
        assert!(
            played.lines().any(|line| line == "was playing")
                && played.lines().any(|line| line.starts_with("killed "))
                && (went_on || said_so),
            "the player neither went on nor said why it ended, when {unit} was killed:\n{played}"
        );
        // The system's manager's word of the unit started again -- its
        // `Restart=always` -- asked of the journal, which keeps it whole:
        // on the serial line the kernel's own lines are written into the
        // middle of it (an audit record cut it in two, 2027-01-01).
        let started = format!("Started {unit}");
        let _ = desktop.line_of(
            &format!("--after-cursor='{from}' _PID=1 UNIT={unit}"),
            |line| line.contains(&started),
            Timeout::Start.duration(),
        );
        the_card_is_the_default(desktop);
        let after = desktop.as_root(&process);
        let shown = desktop.as_root(&format!(
            "systemctl show {} -p Id -p NRestarts -p ActiveState -p MainPID",
            units.join(" ")
        ));
        println!(
            "{MEASURED} {unit} after the kill: {} became {}\n{shown}",
            before.trim(),
            after.trim(),
        );
        assert!(
            after.trim() != before.trim() && after.trim() != "0",
            "{unit} was not started again: {before} then {after}"
        );
        assert_eq!(
            shown
                .lines()
                .filter(|line| *line == "ActiveState=active")
                .count(),
            units.len(),
            "not every sound unit serves after {unit} was killed:\n{shown}"
        );
        a_tone_plays_through_the_card(desktop);
    }
}

/// PipeWire ended by the person herself with `SIGTERM` -- `pkill
/// pipewire`, the usual first remedy for broken sound -- which PipeWire
/// answers by exiting cleanly: its unit starts it again all the same, a
/// new process, its clients bound to it stopped and started with it, all
/// three serving, and the tone plays through the card again. A clean exit
/// is no failure, and nothing else would start it: no socket unit is left
/// to start it at the next client, and the person may not restart a unit
/// of the system's (`Restart=always`; review of 01-sessionunits, round 2,
/// finding 1). The manager's own lines of the unit since the signal are
/// said beside the verdict: that it ended successfully, and that it was
/// scheduled to start again.
pub(crate) fn a_sound_server_its_person_ended_comes_back(desktop: &Desktop) {
    let units = ada_s_sound_units(desktop);
    let server = &units[0];
    let tenths = Timeout::Answer.duration().as_millis() / 100;
    let process = format!("systemctl show -p MainPID --value {server}");
    let before = desktop.as_root(&process);
    let since = desktop.as_root("date +%s");
    let ended = desktop.as_ada(&format!(
        "main=$({process})\n\
         test \"$main\" -gt 0 && kill -TERM \"$main\" && echo \"ended $main\""
    ));
    let back = desktop.as_root(&format!(
        "for _ in $(seq {tenths}); do now=$({process}); \
         test \"$now\" -gt 0 && test \"$now\" != {main} \
         && test \"$(systemctl is-active {listed} | grep -cx active)\" = {count} \
         && echo \"started again as $now\" && break; sleep 0.1; done\n\
         systemctl show {listed} -p Id -p ActiveState -p NRestarts -p MainPID\n\
         echo journal; journalctl -b -o cat -u {server} --since @{since}",
        main = before.trim(),
        listed = units.join(" "),
        count = units.len(),
        since = since.trim(),
    ));
    println!("{MEASURED} {server} ended by its person with SIGTERM\n{ended}\n{back}");
    assert_eq!(
        back.lines()
            .filter(|line| *line == "ActiveState=active")
            .count(),
        units.len(),
        "not every sound unit serves after its person ended {server}:\n{back}"
    );
    assert!(
        ended.lines().any(|line| line.starts_with("ended "))
            && back
                .lines()
                .any(|line| line.starts_with("started again as ")),
        "{server} was not ended by its person and started again:\n{ended}\n{back}"
    );
    let journal: Vec<&str> = back.lines().skip_while(|line| *line != "journal").collect();
    assert!(
        journal
            .iter()
            .any(|line| line.contains("Deactivated successfully"))
            && journal
                .iter()
                .any(|line| line.contains("Scheduled restart job")),
        "{server}'s clean exit and its restart are not in its journal:\n{back}"
    );
    the_card_is_the_default(desktop);
    a_tone_plays_through_the_card(desktop);
}

/// Her shared memory outlives a crash of her sound server while the sound
/// services are her only units of the session: her session's unit and its
/// session manager stopped, her login held open beside them. A file of hers
/// is made in the machine's own `/dev/shm` -- in the service manager's mount
/// namespace, as a program of hers would make it: her logins over SSH see
/// `sshd`'s own, which the baseline gives every service
/// (`TemporaryFileSystem=`). PipeWire is then killed by SIGKILL and started
/// again as a new process, its clients stopped and started with it, each
/// through `service_enter_dead`. The file is still there afterwards: every
/// unit with `RemoveIPC=yes` -- each of hers has it -- marks her user, and
/// systemd removes the user's IPC once no unit refers to it any more
/// (`manager_unref_uid`), which her own manager, `user@<uid>.service`, a
/// unit run as her for as long as she is logged in, never lets happen
/// (review of 01-sessionunits, finding 2, measured not to hold). systemd's
/// and logind's own lines of what they removed are said beside the
/// verdict, read at the debug level.
pub(crate) fn her_shared_memory_outlives_a_crashed_sound_server(desktop: &Desktop) {
    let units = ada_s_sound_units(desktop);
    let server = &units[0];
    let tenths = Timeout::Answer.duration().as_millis() / 100;
    let kept = "/dev/shm/atomos-ipc-kept";
    let stopped = desktop.as_root(&format!(
        "systemd-analyze log-level debug; systemctl service-log-level systemd-logind debug\n\
         systemctl stop {session}.service {manager}.service\n\
         systemctl show {} -p Id -p ActiveState",
        units.join(" "),
        session = atomos_modules::desktop::SESSION,
        manager = atomos_modules::desktop::SESSION_MANAGER,
    ));
    assert_eq!(
        stopped
            .lines()
            .filter(|line| *line == "ActiveState=active")
            .count(),
        units.len(),
        "the sound units did not outlive her session's unit while her login held:\n{stopped}"
    );
    let crashed = desktop.as_root(&format!(
        "started=$(date +%s)\n\
         nsenter -t 1 -m -S \"$(id -u ada)\" -G \"$(id -g ada)\" touch {kept}\n\
         nsenter -t 1 -m stat -c 'made: %U %n' {kept}\n\
         main=$(systemctl show -p MainPID --value {server})\n\
         test \"$main\" -gt 0 && kill -KILL \"$main\" && echo \"killed $main\"\n\
         for _ in $(seq {tenths}); do now=$(systemctl show -p MainPID --value {server}); \
         test \"$now\" -gt 0 && test \"$now\" != \"$main\" \
         && test \"$(systemctl show -p ActiveState --value {server})\" = active \
         && echo \"started again as $now\" && break; sleep 0.1; done\n\
         nsenter -t 1 -m test -e {kept} && echo kept || echo gone\n\
         systemctl show {} -p Id -p ActiveState -p NRestarts\n\
         systemd-analyze log-level info; systemctl service-log-level systemd-logind info\n\
         echo journal; journalctl -b -o short-monotonic --since \"@$started\" _PID=1 + \
         _COMM=systemd-logind | grep -i -e ipc -e referenced | tail -n 30\n\
         echo sessions; loginctl list-sessions --no-legend\n\
         echo marked; for unit in $(systemctl list-units --type=service --all --plain \
         --no-legend | cut -d' ' -f1); do echo \"$unit $(systemctl show -p User -p RemoveIPC \
         \"$unit\" | tr '\\n' ' ')\"; done | grep 'User=ada' || true",
        units.join(" "),
    ));
    println!("{MEASURED} her shared memory through {server}'s crash\n{crashed}");
    assert!(
        crashed.lines().any(|line| line.starts_with("made: ada "))
            && crashed.lines().any(|line| line.starts_with("killed "))
            && crashed
                .lines()
                .any(|line| line.starts_with("started again as ")),
        "her file was not made, or {server} was not killed and started again:\n{crashed}"
    );
    assert!(
        crashed.lines().any(|line| line == "kept"),
        "her shared memory was removed when {server} crashed:\n{crashed}"
    );
}

/// The session's unit stopped, and the login that held ada's session
/// open beside it ended, its program hung up with its terminal: her
/// runtime directory's unit stopped within a minute -- what a program's
/// stop takes, past logind's ten seconds before it stops a person's own
/// manager once her last session has ended (`UserStopDelaySec=`,
/// logind's default) --, and then no process of hers is left, the sound
/// stack's units among them, whose `BindsTo=` on that unit ends them (the
/// coordinator, 2026-12-27: the ending proven on a machine). The last step
/// of the session's test: the desktop is gone after it.
pub(crate) fn the_person_s_processes_end_with_her_session(desktop: &mut Desktop) {
    let units = ada_s_sound_units(desktop);
    let person = desktop.as_root("id -u ada");
    let person = person.trim().to_owned();
    let tenths = Timeout::Start.duration().as_millis() / 100;
    let runtime = format!("user-runtime-dir@{person}.service");
    // Asked every tenth of a second, as the card's stream is
    // ([`until_running`]).
    let script = format!(
        "started=$(date +%s%N)\n\
         systemctl stop {session}.service\n\
         echo sessions; loginctl list-sessions --no-legend\n\
         for _ in $(seq {tenths}); do \
         test \"$(systemctl show -p ActiveState --value {runtime})\" = inactive \
         && echo 'runtime stopped' && break; sleep 0.1; done\n\
         echo \"ended after $(( ($(date +%s%N) - started) / 1000000 )) ms\"\n\
         echo left; ps -o pid=,user=,comm= -u {person} || true\n\
         systemctl show {} -p Id -p ActiveState",
        units.join(" "),
        session = atomos_modules::desktop::SESSION,
    );
    desktop.ended_her_held_login();
    let ended = desktop.as_root(&script);
    println!("{MEASURED} the session's unit stopped\n{ended}");
    let left: Vec<&str> = ended
        .lines()
        .skip_while(|line| *line != "left")
        .skip(1)
        .take_while(|line| !line.starts_with("Id="))
        .filter(|line| !line.trim().is_empty())
        .collect();
    assert!(
        ended.lines().any(|line| line == "runtime stopped") && left.is_empty(),
        "processes of ada's outlived her session:\n{ended}"
    );
    assert_eq!(
        ended
            .lines()
            .filter(|line| *line == "ActiveState=inactive")
            .count(),
        units.len(),
        "a sound unit outlived her session:\n{ended}"
    );
}

/// Where no grant answers RealtimeKit's interface -- `atomos-realtime`
/// masked and stopped, as on a machine that has none -- PipeWire and its
/// PulseAudio server, started again, ask it and are answered by nobody:
/// they say so, run every thread at an ordinary priority, and the tone
/// plays through the card all the same. Nothing is tried by itself, so
/// nothing is refused: the serial line's judge says so as the machine
/// stops. The grant unmasked after, for what follows. Started again by
/// root, as each is a unit of the system's: her server, whose clients
/// bound to it are stopped and started with it, and her PulseAudio server
/// once more, as one of them.
///
/// Masked in `/run/systemd/system.control`, the one directory of the
/// runtime's that ranks above `/etc/systemd/system`, where the image lays
/// its units: `systemctl mask --runtime` links in `/run/systemd/system`,
/// below it, and leaves the unit as it was -- the bus started it again at
/// PipeWire's first question.
pub(crate) fn without_a_grant_the_sound_plays_at_an_ordinary_priority(desktop: &Desktop) {
    let units = ada_s_sound_units(desktop);
    let asking = [&units[0], &units[2]];
    desktop.as_root(&format!(
        "mkdir -p {MASKS} && ln -s /dev/null {MASKS}/{REALTIME_UNIT} && \
         systemctl daemon-reload && systemctl stop {REALTIME_UNIT} && \
         systemctl show -p LoadState --value {REALTIME_UNIT} | grep -qx masked"
    ));
    let since = desktop.as_root("date +%s.%N");
    for unit in asking {
        desktop.as_root(&format!("systemctl restart {unit}"));
    }
    the_card_is_the_default(desktop);
    a_tone_plays_through_the_card(desktop);
    for unit in asking {
        let pid = desktop.as_root(&format!("systemctl show -p MainPID --value {unit}"));
        let readout = desktop.as_root(&format!(
            "pid={}; for t in /proc/$pid/task/*; do \
             printf '%s %s %s\\n' \"${{t##*/}}\" \"$(tr ' ' _ < $t/comm)\" \
             \"$(sed 's/^.*) //' $t/stat | cut -d' ' -f38,39)\"; done",
            pid.trim()
        ));
        println!(
            "{MEASURED} without a grant, the threads of {unit}: tid name rt_priority policy\n{readout}"
        );
        let threads = super::realtime::threads(&readout);
        assert!(
            !threads.is_empty() && threads.iter().all(|thread| thread.policy == 0),
            "{unit} runs a thread at realtime with no grant:\n{readout}"
        );
    }
    let said = desktop.as_root(&format!(
        "journalctl -q --no-pager --since=@{} _SYSTEMD_UNIT={} + _SYSTEMD_UNIT={} || true",
        since.trim(),
        asking[0],
        asking[1],
    ));
    println!("{MEASURED} without a grant, the sound server said\n{said}");
    desktop.as_root(&format!(
        "rm {MASKS}/{REALTIME_UNIT} && systemctl daemon-reload"
    ));
}

/// The runtime's directory of units that ranks above the image's own in
/// `/etc/systemd/system` (`systemd.unit(5)`'s search path).
const MASKS: &str = "/run/systemd/system.control";

/// The decoders R22.18 never lets play ranked NONE in the environment
/// every app of her session is started with -- the session's one list, as
/// each app's unit says it to its manager -- so that no player of hers
/// autoplugs one: as the manager holds it, not only as the image's file
/// says.
pub(crate) fn no_player_autoplugs_the_refused_decoders(desktop: &Desktop) {
    let app = atomos_programs::desktop()
        .into_iter()
        .find(|program| program.role == atomos_programs::Role::App)
        .and_then(|program| program.identifier)
        .expect("an app of the kit");
    let said = desktop.as_ada(&format!(
        "systemctl --user show -p Environment {}",
        atomos_app_id::app_unit(app.word())
    ));
    let ranks = said
        .split([' ', '\n'])
        .find_map(|word| word.strip_prefix("GST_PLUGIN_FEATURE_RANK="))
        .unwrap_or_else(|| panic!("no rank in the app's environment:\n{said}"));
    println!("{MEASURED} the session's GStreamer ranks: {ranks}");
    for element in NEVER_PLAYED_BY {
        assert!(
            ranks
                .split(',')
                .any(|rank| rank == format!("{element}:NONE")),
            "{element} is not ranked out: {ranks}"
        );
    }
}

/// How long, in seconds, a program a window's script starts may run, at
/// most: the [`SECONDS`] of the window past what an answer of the machine
/// takes -- a liveness bound, which ends a wait that would otherwise hang
/// (`timeout`).
pub(crate) fn bounded() -> u64 {
    Timeout::Answer.duration().as_secs() + u64::from(SECONDS)
}

/// A script's line that reads the kernel's status of the stream at
/// `status` every [`SAMPLED_EVERY`] seconds into `file`, a line each
/// ([`READERS`]' `sample`), for as long as the process whose ID is in the
/// script's variable `process` lives, and once more after it ended -- so
/// that a run started anew within the last interval, after the reading
/// before the process ended, is read too: in the background, its own ID in
/// `$sampling`.
pub(crate) fn sampled(status: &str, process: &str, file: &str) -> String {
    format!(
        "( while kill -0 ${process} 2>/dev/null; do sample {status}; sleep {SAMPLED_EVERY}; \
         done; sample {status} ) > {file} & sampling=$!"
    )
}

/// How often `pw-top` reads PipeWire's graph in its batch mode, in seconds:
/// its own interval, which it takes no option to change (PipeWire 1.4.2's
/// `pw-top.c`). It reads at once besides when a node joins a driver.
const COUNTED_EVERY: u64 = 1;

/// A script's line that starts `pw-top` reading PipeWire's graph into
/// `file`, before the stream opens, in the background, its own ID in
/// `$counting`; bounded by the window's liveness bound and the second it
/// is let run past it ([`pw_top_ended`]).
pub(crate) fn pw_top_reading(file: &str) -> String {
    format!(
        "timeout {} pw-top -b > {file} 2>&1 & counting=$!",
        bounded() + COUNTED_EVERY + 1
    )
}

/// A script's line that ends `pw-top` one of its intervals after the
/// window's last reading, so that its last reading of PipeWire's graph
/// follows the window: its count then holds every xrun of the window. A
/// count read only at the window's start says nothing of the window: `pw-top
/// -b -n 3` read its three times within the first tenth of a second, as
/// nodes joined the driver, and ended before the window's interruptions
/// (measurement 0157, amendment of 2026-12-25).
pub(crate) fn pw_top_ended() -> String {
    format!("sleep {COUNTED_EVERY}; kill -INT $counting; wait $counting || true")
}

/// A script's lines that wait, up to `tenths` tenths of a second, for the
/// kernel's stream whose status is at `status` to run, and say how long it
/// took.
pub(crate) fn until_running(status: &str, tenths: u128) -> String {
    format!(
        "started=$(date +%s%N)\n\
         for _ in $(seq {tenths}); do grep -q 'state: RUNNING' {status} && break; sleep 0.1; done\n\
         echo \"running after $(( ($(date +%s%N) - started) / 1000000 )) ms\""
    )
}

/// The sound stack's own account of a stream: what the recorder said of
/// its stream, in `log`; the graph, as PipeWire holds it, and the defaults
/// the session's policy wrote;
/// and the sound services' journal.
pub(crate) fn the_sound_stack_s_account(desktop: &Desktop, log: &str) -> String {
    format!(
        "the recorder said:\n{}\nthe graph:\n{}\nthe journal:\n{}",
        desktop.as_ada(&format!("cat {log}")),
        desktop.as_ada(
            "pw-metadata -n default 0 2>&1; \
             pw-cli ls Node 2>&1 | grep -E 'id |node.name|media.class' || true"
        ),
        the_sound_services_journal(desktop)
    )
}

/// What the sound services and the system's manager about them wrote to
/// the journal since the boot, and the session's sound policy by its own
/// name too, which its last line before an end keeps (§12d), read by root.
pub(crate) fn the_sound_services_journal(desktop: &Desktop) -> String {
    desktop.as_root(&format!(
        "journalctl -b -q --no-pager {} + SYSLOG_IDENTIFIER={}",
        ada_s_sound_units(desktop)
            .iter()
            .flat_map(|unit| [format!("_SYSTEMD_UNIT={unit}"), format!("UNIT={unit}")])
            .collect::<Vec<_>>()
            .join(" + "),
        atomos_programs::MEDIA_POLICY.name,
    ))
}

/// `seconds` of the tone, one channel of 16-bit samples at [`RATE`], at
/// half the full scale, as a WAVE file.
pub(crate) fn tone(seconds: u32) -> Vec<u8> {
    wave_at(&tone_samples_at(seconds, RATE), RATE)
}

/// `seconds` of the tone at `rate`, one channel of 16-bit samples at half
/// the full scale, little-endian: a whole number of its periods in every
/// second, so that the samples played again and again are one tone
/// without a seam.
pub(crate) fn tone_samples_at(seconds: u32, rate: u32) -> Vec<u8> {
    let frames = rate * seconds;
    let mut data = Vec::with_capacity(usize::try_from(frames * 2).unwrap_or_default());
    for frame in 0..frames {
        let phase = std::f64::consts::TAU * TONE * f64::from(frame) / f64::from(rate);
        // Within i16 by construction: half the full scale.
        #[expect(clippy::cast_possible_truncation, reason = "half of i16's range")]
        let sample = (phase.sin() * f64::from(i16::MAX) / 2.0).round() as i16;
        data.extend_from_slice(&sample.to_le_bytes());
    }
    data
}

/// `data`, one channel of 16-bit samples at `rate`, as a WAVE file.
pub(crate) fn wave_at(data: &[u8], rate: u32) -> Vec<u8> {
    let length = u32::try_from(data.len()).unwrap_or(u32::MAX);
    let mut wave = Vec::with_capacity(data.len() + 44);
    wave.extend_from_slice(b"RIFF");
    wave.extend_from_slice(&(36 + length).to_le_bytes());
    wave.extend_from_slice(b"WAVEfmt ");
    wave.extend_from_slice(&16_u32.to_le_bytes());
    wave.extend_from_slice(&1_u16.to_le_bytes());
    wave.extend_from_slice(&1_u16.to_le_bytes());
    wave.extend_from_slice(&rate.to_le_bytes());
    wave.extend_from_slice(&(rate * 2).to_le_bytes());
    wave.extend_from_slice(&2_u16.to_le_bytes());
    wave.extend_from_slice(&16_u16.to_le_bytes());
    wave.extend_from_slice(b"data");
    wave.extend_from_slice(&length.to_le_bytes());
    wave.extend_from_slice(data);
    wave
}

/// The samples of a WAVE file of one channel of 16-bit samples, each as a
/// share of the full scale: the `data` chunk's, to its end where the
/// recorder left its length unsaid.
pub(crate) fn samples(wave: &[u8]) -> Vec<f64> {
    assert!(
        wave.len() > 12 && &wave[..4] == b"RIFF" && &wave[8..12] == b"WAVE",
        "no WAVE file: {} bytes",
        wave.len()
    );
    let mut at = 12;
    while at + 8 <= wave.len() {
        let id = &wave[at..at + 4];
        let size = u32::from_le_bytes([wave[at + 4], wave[at + 5], wave[at + 6], wave[at + 7]]);
        let start = at + 8;
        if id == b"fmt " {
            let format = &wave[start..start + 16];
            assert_eq!(
                (
                    u16::from_le_bytes([format[2], format[3]]),
                    u16::from_le_bytes([format[14], format[15]])
                ),
                (1, 16),
                "one channel of 16-bit samples"
            );
        }
        if id == b"data" {
            let end = usize::try_from(size)
                .ok()
                .and_then(|size| start.checked_add(size))
                .filter(|end| *end <= wave.len() && size != 0)
                .unwrap_or(wave.len());
            return wave[start..end]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| f64::from(i16::from_le_bytes(*pair)) / f64::from(i16::MAX))
                .collect();
        }
        at = start
            + usize::try_from(size).unwrap_or(usize::MAX - start)
            + usize::from(size % 2 == 1);
    }
    panic!("no data in the WAVE file")
}

/// The frequency of what `samples` carry where they are not silent -- by
/// the median time between two rising crossings of zero, so that a gap an
/// underrun leaves, silence or a cut, bends one interval and not the
/// frequency -- and its level, the root mean square between the first
/// crossing and the last.
pub(crate) fn heard(samples: &[f64]) -> (f64, f64) {
    let loud: Vec<usize> = (1..samples.len())
        .filter(|&at| samples[at - 1] < 0.0 && samples[at] >= 0.0)
        .filter(|&at| {
            samples[at.saturating_sub(24)..at]
                .iter()
                .any(|s| s.abs() > 0.01)
        })
        .collect();
    let (Some(&first), Some(&last)) = (loud.first(), loud.last()) else {
        return (0.0, 0.0);
    };
    if last == first {
        return (0.0, 0.0);
    }
    let intervals: Vec<i64> = loud
        .windows(2)
        .map(|pair| i64::try_from(pair[1] - pair[0]).unwrap_or(i64::MAX))
        .collect();
    let median = Sample::of_integers(&intervals)
        .expect("an interval between the first crossing and the last")
        .median();
    let between = &samples[first..last];
    let level = (between.iter().map(|s| s * s).sum::<f64>()
        / f64::from(u32::try_from(between.len()).unwrap_or(u32::MAX)))
    .sqrt();
    (f64::from(RATE) / median, level)
}

#[cfg(test)]
mod tests {
    use super::{
        Account, Interruption, Pressure, RATE, Reading, Run, SECONDS, TONE, counted_by_pipewire,
        heard, judged, samples, tone,
    };

    /// The account of the readings in `said`, each of which can be counted.
    fn counted(said: &str) -> Account {
        Account::of(said).expect("every reading counted")
    }

    /// The pressure over the window `said`, every counter read.
    fn pressed(said: &str) -> Pressure {
        Pressure::over(said).expect("every counter read")
    }

    /// A reading of a stream running since `trigger`, at `pointer` frames
    /// read at `stamp` on the boot clock, as `sample` writes it.
    fn running(trigger: &str, pointer: u64, stamp: f64) -> String {
        format!(
            "sample uptime={stamp} state=RUNNING owner_pid=2566 trigger_time={trigger} \
             tstamp={stamp:.9} delay=2416 avail=30352 avail_max=30352 ----- \
             hw_ptr={pointer} appl_ptr={}\n",
            pointer + 2048
        )
    }

    /// `seconds` of readings every twentieth of a second of a stream
    /// started at `trigger`, from `from` seconds, playing at [`RATE`].
    fn ran(trigger: &str, from: f64, seconds: u32) -> String {
        (0..seconds * 20)
            .map(|reading| {
                let since = f64::from(reading) / 20.0;
                running(
                    trigger,
                    u64::from(reading) * u64::from(RATE) / 20 + 700,
                    from + since,
                )
            })
            .collect()
    }

    /// The counters [`READERS`]' `reading` writes under `== when`.
    fn counters(when: &str, memory: u64, processors: u64, stolen: u64, killed: u64) -> String {
        format!(
            "== {when}\n\
             memory some avg10=0.00 avg60=0.00 avg300=0.00 total={memory}\n\
             memory full avg10=0.00 avg60=0.00 avg300=0.00 total={}\n\
             cpu some avg10=1.20 avg60=0.80 avg300=0.30 total={processors}\n\
             cpu full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n\
             stat 4810 12 2304 81230 120 0 37 {stolen} 0 0\n\
             oom_kill {killed}\n",
            memory / 2
        )
    }

    #[test]
    fn the_tone_reads_back_at_its_frequency_and_level() {
        let (frequency, level) = heard(&samples(&tone(SECONDS)));
        assert!((frequency - TONE).abs() < 0.5, "{frequency}");
        // Half the full scale: an RMS of a half over the square root of two.
        assert!((level - 0.5 / 2_f64.sqrt()).abs() < 0.001, "{level}");
        // Silence is no tone.
        assert_eq!(heard(&vec![0.0; RATE as usize]), (0.0, 0.0));
        // A tenth of a second of silence an underrun left in the middle --
        // which read 967 Hz counted over the whole span -- is still the tone.
        let mut gapped = samples(&tone(SECONDS));
        let middle = gapped.len() / 2;
        gapped.splice(middle..middle, vec![0.0; RATE as usize / 10]);
        let (frequency, _) = heard(&gapped);
        assert!((frequency - TONE).abs() < 0.5, "{frequency}");
    }

    #[test]
    fn a_reading_is_the_kernel_s_status_of_the_stream_on_one_line() {
        // As QA's line C read it, 2026-12-22: the stream stopped by an xrun.
        assert_eq!(
            Reading::of(
                "sample uptime=41.0 state=XRUN owner_pid=755 trigger_time=40.987878778 \
                 tstamp=40.995311586 delay=0 avail=33161 avail_max=0 ----- hw_ptr=6537 \
                 appl_ptr=6144"
            ),
            Some(Reading {
                state: "XRUN",
                trigger: Some("40.987878778"),
                pointer: Some(6537),
                application: Some(6144),
                stamp: Some(41.0),
                stolen: None,
            })
        );
        // As `sample` writes it since 2026-12-25: the steal of the guest's
        // processors beside the boot clock (a run of measurement 0157's
        // amendment of that day, the playback stream a reading before it
        // ran dry).
        assert_eq!(
            Reading::of(
                "sample uptime=109.80 steal=288 state=RUNNING owner_pid=3247 \
                 trigger_time=109.633214251 tstamp=109.809279016 delay=0 avail=33858 \
                 avail_max=33858 ----- hw_ptr=9282 appl_ptr=8192"
            ),
            Some(Reading {
                state: "RUNNING",
                trigger: Some("109.633214251"),
                pointer: Some(9282),
                application: Some(8192),
                stamp: Some(109.8),
                stolen: Some(288),
            })
        );
        assert_eq!(
            Reading::of("sample uptime=12.5 steal=7 closed"),
            Some(Reading {
                state: "closed",
                trigger: None,
                pointer: None,
                application: None,
                stamp: Some(12.5),
                stolen: Some(7),
            })
        );
        assert_eq!(Reading::of("running after 115 ms"), None);
    }

    #[test]
    fn a_stream_that_ran_throughout_is_one_run_at_its_rate_without_an_interruption() {
        let said = format!(
            "sample uptime=93.0 closed\nsample uptime=93.1 state=PREPARED\n{}\
             sample uptime=96.4 state=SETUP\nsample uptime=96.5 closed\n",
            ran("93.204059253", 93.27, 3)
        );
        let account = counted(&said);
        assert_eq!(
            (
                account.readings,
                account.running,
                account.runs.len(),
                account.interruptions.len()
            ),
            (64, 60, 1, 0)
        );
        // 59 intervals of a twentieth of a second at 48 kHz.
        assert_eq!(account.frames(), 59 * 2400);
        assert!(
            (account.seconds() - 2.95).abs() < 1e-9,
            "{}",
            account.seconds()
        );
        assert_eq!(
            account.to_string(),
            "read 64 times, running at 60, in 1 run(s): 141600 frames over 2.950 s of \
             readings (48000 Hz), 0 interruption(s) (0 read as an xrun)"
        );
        assert_eq!(judged(&account, &Pressure::default()), Ok(()));
    }

    #[test]
    fn a_stream_set_up_again_is_counted_across_its_runs_and_its_interruption_with_it() {
        // Set up again between two readings, as QA's qa-5 effect read it on
        // 2026-12-22 (its pointer at 3728, then anew at 2738): two runs,
        // and an interruption between that no reading saw stopped.
        let said = format!(
            "{}{}",
            ran("93.204059253", 92.7, 1),
            ran("93.733858234", 93.78, 2)
        );
        let account = counted(&said);
        assert_eq!(
            (
                account.runs.len(),
                account.interruptions.len(),
                account.stops()
            ),
            (2, 1, 0)
        );
        assert_eq!(account.frames(), 19 * 2400 + 39 * 2400);
        assert_eq!(
            account.runs[1],
            Run {
                first: (700, 93.78),
                last: (39 * 2400 + 700, 93.78 + 1.95),
            }
        );
        // Read in XRUN, then running anew, as QA's line C read it the same
        // day: one xrun, not two -- and read in XRUN twice, still one.
        let said = format!(
            "{}sample uptime=41.0 state=XRUN trigger_time=40.987878778 hw_ptr=6537\n\
             sample uptime=41.1 state=XRUN trigger_time=40.987878778 hw_ptr=6537\n{}",
            ran("40.0", 39.9, 1),
            ran("41.348295142", 41.5, 2)
        );
        let account = counted(&said);
        assert_eq!(
            (
                account.runs.len(),
                account.interruptions.len(),
                account.stops()
            ),
            (2, 1, 1)
        );
        // Two stops, told apart by when each happened, with no run read
        // between: two.
        let said = format!(
            "{}sample uptime=41.0 state=XRUN trigger_time=40.98 hw_ptr=6537\n\
             sample uptime=41.1 state=XRUN trigger_time=41.07 hw_ptr=2011\n{}",
            ran("40.0", 39.9, 1),
            ran("41.348295142", 41.5, 2)
        );
        let account = counted(&said);
        assert_eq!((account.interruptions.len(), account.stops()), (2, 2));
        // Set up again while a reading looked: stopped, prepared, running
        // anew -- one, said from the last reading that found it running.
        let said = format!(
            "{}sample uptime=41.0 state=SETUP\nsample uptime=41.1 state=PREPARED\n{}",
            ran("40.0", 39.9, 1),
            ran("41.2", 41.2, 2)
        );
        let account = counted(&said);
        assert_eq!((account.interruptions.len(), account.stops()), (1, 0));
        assert_eq!(
            account.interruptions[0].to_string(),
            "running anew between 40.85 s and 41.20 s, PipeWire 2048 frames (42 ms) ahead of \
             the card before, no steal read between"
        );
        // The first reading already in XRUN: one, before its one run.
        let said = format!(
            "sample uptime=39.0 closed\nsample uptime=39.1 state=XRUN trigger_time=39.08 \
             hw_ptr=700\n{}",
            ran("39.2", 39.2, 2)
        );
        let account = counted(&said);
        assert_eq!(
            (
                account.runs.len(),
                account.interruptions.len(),
                account.stops()
            ),
            (1, 1, 1)
        );
        // An xrun the window ended in is one, with no run after it.
        let said = format!(
            "{}sample uptime=42.0 state=XRUN trigger_time=41.9\n",
            ran("40.0", 39.9, 1)
        );
        let account = counted(&said);
        assert_eq!((account.interruptions.len(), account.stops()), (1, 1));
    }

    #[test]
    fn a_reading_that_cannot_be_counted_is_said_and_not_counted() {
        assert_eq!(
            Account::of("sample uptime=1.0 state=XRUN hw_ptr=6537\n"),
            Err("a stopped stream read without when it stopped: \
                 sample uptime=1.0 state=XRUN hw_ptr=6537"
                .to_owned())
        );
        assert_eq!(
            Account::of("sample uptime=1.0 state=RUNNING trigger_time=0.9\n"),
            Err("a running stream read without its pointer: \
                 sample uptime=1.0 state=RUNNING trigger_time=0.9"
                .to_owned())
        );
    }

    #[test]
    #[should_panic(
        expected = "the card's capture stream: a running stream read without its \
                               pointer: sample uptime=1.0 state=RUNNING trigger_time=0.9"
    )]
    fn a_window_that_cannot_be_counted_fails_naming_its_stream() {
        super::a_stream_ran(
            "the card's capture stream",
            "alsa_input.",
            "sample uptime=1.0 state=RUNNING trigger_time=0.9\n",
            String::new,
        );
    }

    #[test]
    #[should_panic(expected = "the card's playback stream: no memory some total after the window")]
    fn a_window_whose_pressure_cannot_be_read_fails_naming_its_stream() {
        super::a_stream_ran(
            "the card's playback stream",
            "alsa_output.",
            &format!(
                "{}{}== after\n",
                counters("before", 1, 1, 1, 0),
                ran("1.0", 1.0, 3)
            ),
            String::new,
        );
    }

    #[test]
    fn the_last_reading_follows_the_player_s_end() {
        // Read once more after the player ended, so that a run started anew
        // in the last interval is counted.
        assert_eq!(
            super::sampled(
                "/proc/asound/card0/pcm0p/sub0/status",
                "playing",
                "playback.samples"
            ),
            "( while kill -0 $playing 2>/dev/null; do sample /proc/asound/card0/pcm0p/sub0/status; \
             sleep 0.05; done; sample /proc/asound/card0/pcm0p/sub0/status ) > playback.samples \
             & sampling=$!"
        );
        // That reading, a run started anew after the last one before: an interruption.
        let said = format!(
            "{}sample uptime=4.0 state=RUNNING trigger_time=3.97 hw_ptr=1100\n",
            ran("1.0", 1.0, 3)
        );
        assert_eq!(counted(&said).interruptions.len(), 1);
    }

    #[test]
    fn a_stream_ran_where_it_advanced_two_seconds_and_came_back_from_each_interruption() {
        let window = |memory_after, killed_after| {
            format!(
                "{}running after 115 ms\n{}",
                counters("before", 1_000, 50_000, 7, 0),
                counters("after", memory_after, 400_000, 19, killed_after)
            )
        };
        let unpressured = pressed(&window(1_000, 0));
        assert_eq!(
            unpressured,
            Pressure {
                memory: 0,
                memory_full: 0,
                processors: 350_000,
                stolen: 12,
                killed: 0,
            }
        );
        assert_eq!(
            unpressured.to_string(),
            "over the window the guest's memory stalled some of its tasks 0.000 ms and all of \
             them 0.000 ms, 0 killed for memory; some of its tasks waited 350.000 ms for a \
             processor; the host took 120 ms of its processors"
        );
        let killed = pressed(&window(1_000, 1));

        // Set up again once and run on after it: an interruption said, not
        // held, on a guest that stalled on nothing as on one that killed.
        let account = counted(&format!("{}{}", ran("1.0", 1.0, 1), ran("2.0", 2.0, 2)));
        assert_eq!(account.interruptions.len(), 1);
        assert!(account.came_back());
        assert_eq!(judged(&account, &unpressured), Ok(()));
        assert_eq!(judged(&account, &killed), Ok(()));

        // Stopped by an xrun the window ended in: it did not come back.
        let stuck = counted(&format!(
            "{}sample uptime=4.0 state=XRUN trigger_time=3.98 hw_ptr=144700\n",
            ran("1.0", 1.0, 3)
        ));
        assert!(!stuck.came_back());
        let why = judged(&stuck, &unpressured).expect_err("did not come back");
        assert!(
            why.starts_with("was interrupted and did not come back and go on: read 61 times")
                && why.contains("read in XRUN between 3.95 s and 4.00 s")
                && why.contains("the host took 120 ms"),
            "{why}"
        );
        // Started anew and read once: it came back, but did not go on.
        let once = counted(&format!(
            "{}sample uptime=4.0 state=RUNNING trigger_time=3.98 hw_ptr=700\n",
            ran("1.0", 1.0, 3)
        ));
        assert_eq!(once.interruptions.len(), 1);
        assert!(!once.came_back());
        assert!(judged(&once, &unpressured).is_err());
        // Stopped, then running anew and advancing: it came back and went on.
        let resumed = counted(&format!(
            "{}sample uptime=4.0 state=XRUN trigger_time=3.98 hw_ptr=144700\n{}",
            ran("1.0", 1.0, 3),
            ran("4.1", 4.1, 1)
        ));
        assert_eq!((resumed.interruptions.len(), resumed.stops()), (1, 1));
        assert!(resumed.came_back());
        assert_eq!(judged(&resumed, &unpressured), Ok(()));

        // Less than two seconds of frames is a stream that did not run, its
        // pressure said.
        let short = counted(&ran("1.0", 1.0, 2));
        assert_eq!(short.frames(), 39 * 2400);
        let why = judged(&short, &killed).expect_err("too short");
        assert!(
            why.starts_with("did not run: read 40 times")
                && why.contains("not 2 s of frames at 48000 Hz")
                && why.contains("1 killed for memory"),
            "{why}"
        );
        assert!(judged(&Account::default(), &unpressured).is_err());
    }

    #[test]
    fn pipewire_s_count_over_the_window_is_its_first_and_last_reading_of_the_node_running_or_idle()
    {
        // As pw-top printed it over a window, 2026-12-25: suspended before
        // the stream opened, running, and idle once the player ended; the
        // line before PipeWire's heading is another program's.
        let said = "R   53   1024  48000   7.0us   1.6us  0.00  0.00    7    S16LE 2 48000 alsa_input.pci-0000_00_1d.0.analog-stereo\n\
                    == PipeWire\n\
                    S   ID  QUANT   RATE    WAIT    BUSY   W/Q   B/Q  ERR FORMAT           NAME \n\
                    S   30      0      0    ---     ---   ---   ---     0                  Dummy-Driver\n\
                    S   46      0      0    ---     ---   ---   ---     0                  alsa_output.pci-0000_00_1d.0.analog-stereo\n\
                    R   46   2048  48000  30.4us 133.6us  0.00  0.00    2    S16LE 2 48000 alsa_output.pci-0000_00_1d.0.analog-stereo\n\
                    R   56   4800  48000   0.0us   0.0us  0.00  0.00    0    S16LE 1 48000  + pw-play\n\
                    S   47      0      0    ---     ---   ---   ---     0                  alsa_input.pci-0000_00_1d.0.analog-stereo\n\
                    R   46   2048  48000  58.8us  16.6us  0.00  0.00    3    S16LE 2 48000 alsa_output.pci-0000_00_1d.0.analog-stereo\n\
                    I   46   1024  48000   4.6us  26.7us  0.00  0.00    5    S16LE 2 48000 alsa_output.pci-0000_00_1d.0.analog-stereo\n";
        // Its first and its last reading that found the node's driver
        // running or idle: three xruns over the window.
        assert_eq!(counted_by_pipewire(said, "alsa_output."), Some((2, 5)));
        // Suspended throughout PipeWire's readings: never read running.
        assert_eq!(counted_by_pipewire(said, "alsa_input."), None);
        // Read running once: its count over nothing.
        assert_eq!(
            counted_by_pipewire(
                "== PipeWire\nR   46   2048  48000  30.4us 133.6us  0.00  0.00    4    S16LE 2 48000 alsa_output.x\n",
                "alsa_output."
            ),
            Some((4, 4))
        );
    }

    #[test]
    fn pw_top_reads_from_before_the_stream_to_one_of_its_intervals_past_the_window() {
        // Started before the player or recorder, under the window's
        // liveness bound and the second it is let run past it.
        assert_eq!(
            super::pw_top_reading("playback.top"),
            format!(
                "timeout {} pw-top -b > playback.top 2>&1 & counting=$!",
                super::bounded() + 2
            )
        );
        // Ended one of its intervals after the window's last reading, so
        // that its last reading follows the window.
        assert_eq!(
            super::pw_top_ended(),
            "sleep 1; kill -INT $counting; wait $counting || true"
        );
        // In each window's script, `pw-top` starts after the pressure's first
        // reading and before the program that opens the stream, and ends
        // after the pressure's last reading, past the stream's sampling.
        let in_order = |script: &str, lines: &[&str]| {
            let at: Vec<usize> = lines
                .iter()
                .map(|line| {
                    script
                        .find(line)
                        .unwrap_or_else(|| panic!("{line} is not in\n{script}"))
                })
                .collect();
            assert!(at.is_sorted(), "{lines:?} out of order in\n{script}");
        };
        in_order(
            &super::playback_window(30, "alsa_output.pci-0000_00_1b.0.analog-stereo"),
            &[
                "reading before",
                &super::pw_top_reading("playback.top"),
                "pw-play",
                "sample /proc/asound/card0/pcm0p/sub0/status",
                "wait $playing; wait $sampling",
                "reading after",
                &super::pw_top_ended(),
                "cat playback.samples; echo '== PipeWire'; cat playback.top",
            ],
        );
        in_order(
            &super::capture_window(30),
            &[
                "reading before",
                &super::pw_top_reading("capture.top"),
                "pw-record -v --format",
                "sample /proc/asound/card0/pcm0c/sub0/status",
                "wait $sampling",
                "reading after",
                &super::pw_top_ended(),
                "cat capture.samples; echo '== PipeWire'; cat capture.top",
            ],
        );
        // Every reading takes the steal of the guest's processors with it.
        assert!(
            super::READERS.contains(
                "read -r _ _ _ _ _ _ _ _ st _ < /proc/stat; \
                 printf 'sample uptime=%s steal=%s' \"$up\" \"$st\""
            ),
            "{}",
            super::READERS
        );
    }

    #[test]
    fn an_interruption_is_said_with_its_steal_and_unexplained_below_a_quantum() {
        // As a run of measurement 0157's amendment of 2026-12-25 read the
        // playback stream: the card 1090 frames past PipeWire's pointer, the
        // host taking none of the guest's processors, then the stream
        // started anew -- unexplained, the host having taken less than a
        // quantum; and two xruns after it, each said from the last reading
        // that found the stream running: the host took 30 ms and 70 ms
        // since.
        let said = "sample uptime=109.69 steal=288 state=RUNNING trigger_time=109.633214251 hw_ptr=3897 appl_ptr=8192\n\
                    sample uptime=109.75 steal=288 state=RUNNING trigger_time=109.633214251 hw_ptr=6733 appl_ptr=8192\n\
                    sample uptime=109.80 steal=288 state=RUNNING trigger_time=109.633214251 hw_ptr=9282 appl_ptr=8192\n\
                    sample uptime=109.86 steal=288 state=RUNNING trigger_time=109.882194382 hw_ptr=2572 appl_ptr=10240\n\
                    sample uptime=109.97 steal=291 state=XRUN trigger_time=109.96 hw_ptr=8033\n\
                    sample uptime=110.01 steal=295 state=XRUN trigger_time=109.99 hw_ptr=8033\n\
                    sample uptime=110.03 steal=295 state=RUNNING trigger_time=110.0 hw_ptr=700 appl_ptr=4796\n";
        let account = counted(said);
        assert_eq!(
            account.interruptions,
            vec![
                Interruption {
                    read_as_xrun: false,
                    after: Some(109.8),
                    at: Some(109.86),
                    ahead: Some(-1090),
                    stolen: Some(0),
                    run_after: 1,
                },
                Interruption {
                    read_as_xrun: true,
                    after: Some(109.86),
                    at: Some(109.97),
                    ahead: Some(7668),
                    stolen: Some(3),
                    run_after: 2,
                },
                Interruption {
                    read_as_xrun: true,
                    after: Some(109.86),
                    at: Some(110.01),
                    ahead: Some(7668),
                    stolen: Some(7),
                    run_after: 2,
                },
            ]
        );
        assert_eq!(account.stops(), 2);
        // One quantum: 1024 frames at 48 kHz.
        assert_eq!(super::QUANTUM_LASTS, 21_333);
        assert_eq!(
            account.to_string(),
            "read 7 times, running at 5, in 3 run(s): 5385 frames over 0.110 s of readings \
             (48955 Hz), 3 interruption(s) (2 read as an xrun): running anew between 109.80 s \
             and 109.86 s, PipeWire -1090 frames (-22 ms) ahead of the card before, the host \
             took 0 ms of its processors between, less than a quantum: unexplained; read in \
             XRUN between 109.86 s and 109.97 s, \
             PipeWire 7668 frames (159 ms) ahead of the card before, the host took 30 ms of its \
             processors between; read in XRUN between 109.86 s and 110.01 s, PipeWire 7668 \
             frames (159 ms) ahead of the card before, the host took 70 ms of its processors \
             between"
        );
        // The first reading already in XRUN, with no steal read: said so.
        let account = counted("sample uptime=39.1 state=XRUN trigger_time=39.08 hw_ptr=700\n");
        assert_eq!(
            account.interruptions[0].to_string(),
            "read in XRUN between ? s and 39.10 s, no pointers read before, no steal read between"
        );
    }

    #[test]
    fn a_window_whose_pressure_was_not_read_says_the_first_counter_missing() {
        assert_eq!(
            Pressure::over(&format!(
                "{}== after\nrunning after 3 ms\n",
                counters("before", 1, 1, 1, 0)
            )),
            Err("no memory some total after the window".to_owned())
        );
        assert_eq!(
            Pressure::over("running after 3 ms\n"),
            Err("no memory some total before the window".to_owned())
        );
        let without_steal = counters("after", 1, 1, 1, 0).replace("stat ", "cpu0 ");
        assert_eq!(
            Pressure::over(&format!(
                "{}{without_steal}",
                counters("before", 1, 1, 1, 0)
            )),
            Err("no steal time after the window".to_owned())
        );
        let without_kills = counters("after", 1, 1, 1, 0).replace("oom_kill ", "pgfault ");
        assert_eq!(
            Pressure::over(&format!(
                "{}{without_kills}",
                counters("before", 1, 1, 1, 0)
            )),
            Err("no count of kills after the window".to_owned())
        );
    }
}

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
//! PipeWire set it up again, and its interruptions -- xruns, and re-setups
//! -- are held to none unless the
//! guest's memory stalled for a quantum of PipeWire's or the kernel killed
//! for memory, read beside them with the host's pressure.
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

use atomos_config::media::{SOUND_EXPOSURE, SOUND_UNITS};
use atomos_modules::media::NEVER_PLAYED_BY;
use atomos_testkit::timeout::Timeout;

use super::alarms::{Desktop, a_desktop_with};
use super::desktop::its_hardware;

/// What starts every line of a measurement.
pub(crate) const MEASURED: &str = "MEASURED 0157";

/// The rate everything is played and recorded at.
pub(crate) const RATE: u32 = 48_000;

/// The tone's frequency, in hertz.
pub(crate) const TONE: f64 = 1_000.0;

/// How long the tone lasts, in seconds, and how long the card records: the
/// window over which the kernel's stream is read, long enough for the
/// sink's monitor to hear the tone within it.
const SECONDS: u32 = 3;

/// PipeWire's default period at [`RATE`], in frames: the least a recording
/// that reached the file holds.
const QUANTUM: usize = 1024;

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
/// -- `sample`, the guest's boot clock as `uptime=`, and the kernel's status
/// of the stream at `$1` as `key=value` words; and `reading`, under
/// `== $1`, the guest's pressure stall
/// information of memory and of its processors, its processors' times --
/// steal among them -- and the count of processes killed for memory.
const READERS: &str = "sample() { read -r up _ < /proc/uptime; printf 'sample uptime=%s' \"$up\"; \
                       sed -e 's/ *: */=/' -e 'H;$!d;x;s/\\n/ /g' \"$1\"; }\n\
                       reading() { echo \"== $1\"; sed 's/^/memory /' /proc/pressure/memory; \
                       sed 's/^/cpu /' /proc/pressure/cpu; sed -n 's/^cpu  */stat /p' /proc/stat; \
                       grep '^oom_kill ' /proc/vmstat; }\n";

/// The guest's memory stall over a window, in microseconds, that excuses
/// an interruption of a stream in it: one quantum of PipeWire's, [`QUANTUM`] frames at [`RATE`]
/// (21,333 us), the shortest period either stream ran at (`pw-top` read
/// 1024 for the capture stream and 2048 for the playback stream). A stall
/// shorter than one period cannot by itself have cost the card a period;
/// so below it an interruption is held to none, and a kill for memory excuses it
/// whatever the stall.
const STALL_EXCUSES: u64 = QUANTUM as u64 * 1_000_000 / RATE as u64;

/// What `pw-record` is told to write: one channel of 16-bit samples.
pub(crate) const RECORDED: &str = "--format s16 --rate 48000 --channels 1";

/// A desktop session for `ada` on the test machine's own hardware: a
/// screen, so that her session runs on the seat, and its sound card, named
/// in its configuration as every machine with one names it (`hardware:
/// [audio]`).
pub(crate) fn a_desktop_with_a_sound_card(at: &std::path::Path) -> Desktop {
    a_desktop_with(at, "hardware: [audio]\n", |network| {
        its_hardware(at, network)
    })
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

/// The sound server's sink on the card: waited for until WirePlumber has
/// made the card's sink the default, and its description.
pub(crate) fn the_card_is_the_default(desktop: &Desktop) -> String {
    let until = Instant::now() + Timeout::Boot.duration();
    loop {
        let sink = desktop.as_ada("wpctl inspect @DEFAULT_AUDIO_SINK@ 2>&1 || true");
        if sink.contains("device.api = \"alsa\"") {
            println!("{MEASURED} sink\n{sink}");
            println!(
                "{MEASURED} cards\n{}",
                desktop.as_ada("cat /proc/asound/cards; wpctl status")
            );
            return sink;
        }
        assert!(
            Instant::now() < until,
            "the card's sink never became the default:\n{sink}\n{}\n{}\n{}",
            desktop.as_ada("wpctl status 2>&1 || true"),
            desktop.as_ada(&format!(
                "systemctl --user status --no-pager -l pipewire.socket {} 2>&1 || true",
                SOUND_UNITS.join(" ")
            )),
            the_sound_services_journal(desktop)
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the card's sink the default, asked of WirePlumber every second; the event it should wait on instead: PipeWire's own word of the change, `pw-mon` over one ssh session, each event read as it comes"
        )]
        std::thread::sleep(Duration::from_secs(1));
    }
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
    desktop.write_as_ada(TONE_FILE, &tone());
    the_idle_graph_suspends(desktop);
    let tenths = Timeout::Answer.duration().as_millis() / 100;
    let bound = bounded();
    let said = desktop.as_ada(&format!(
        "{READERS}\
         wpctl set-volume @DEFAULT_AUDIO_SINK@ 1.0\n\
         sink=$(wpctl inspect @DEFAULT_AUDIO_SINK@ | sed -n 's/.*node.name = \"\\(.*\\)\"/\\1/p')\n\
         reading before\n\
         timeout {bound} pw-play {TONE_FILE} & playing=$!\n\
         {}\n\
         {}\n\
         timeout {bound} pw-top -b -n {SECONDS} > playback.top 2>&1 & counting=$!\n\
         pw-record -v --target \"$sink\" -P '{{ stream.capture.sink = true }}' {RECORDED} \
         monitor.wav > monitor.log 2>&1 & recording=$!\n\
         wait $playing; wait $sampling\n\
         reading after\n\
         sleep 0.3; kill -INT $recording; wait $recording || true\n\
         wait $counting || true\n\
         cat playback.samples; echo '== PipeWire'; cat playback.top",
        sampled(PLAYBACK, "playing", "playback.samples"),
        until_running(PLAYBACK, tenths)
    ));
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

/// The idle graph suspended: some seconds after the last stream ended,
/// WirePlumber suspends the card's sink -- PipeWire says so of the node --
/// and the card's playback stream is closed, so nothing wakes for silence.
pub(crate) fn the_idle_graph_suspends(desktop: &Desktop) {
    let until = Instant::now() + Timeout::Answer.duration();
    loop {
        let said = desktop.as_ada(&format!(
            "id=$(wpctl inspect @DEFAULT_AUDIO_SINK@ | sed -n '1s/^id \\([0-9]*\\),.*/\\1/p')\n\
             pw-cli info \"$id\" | grep -i 'state'; cat {PLAYBACK}"
        ));
        if said.contains("\"suspended\"") && said.contains("closed") {
            println!("{MEASURED} idle\n{said}");
            return;
        }
        assert!(
            Instant::now() < until,
            "the idle graph was not suspended:\n{said}"
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the idle graph suspended and the playback stream closed, asked every second; the event it should wait on instead: PipeWire's own word of the change, `pw-mon` over one ssh session, each event read as it comes"
        )]
        std::thread::sleep(Duration::from_secs(1));
    }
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
    let source = desktop.as_ada("wpctl inspect @DEFAULT_AUDIO_SOURCE@");
    assert!(
        source.contains("device.api = \"alsa\""),
        "the default source is not the card's:\n{source}"
    );
    let within = Timeout::Answer.duration();
    let tenths = within.as_millis() / 100;
    let bound = bounded();
    let said = desktop.as_ada(&format!(
        "{READERS}\
         reading before\n\
         pw-record -v {RECORDED} heard.wav > recorder.log 2>&1 & recording=$!\n\
         {}\n\
         {}\n\
         timeout {bound} pw-top -b -n {SECONDS} > capture.top 2>&1 & counting=$!\n\
         sleep {SECONDS}; kill -INT $recording; wait $recording || true; wait $sampling\n\
         reading after\n\
         wait $counting || true\n\
         cat capture.samples; echo '== PipeWire'; cat capture.top",
        sampled(CAPTURE, "recording", "capture.samples"),
        until_running(CAPTURE, tenths)
    ));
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
/// [`RAN_FOR`] seconds of frames at [`RATE`], and it was not interrupted --
/// by an xrun, or set up again ([`Account::interruptions`]) -- unless the
/// guest's memory stalled for [`STALL_EXCUSES`] over the window or the
/// kernel killed for memory in it ([`Pressure`], read before and after it by
/// [`READERS`]). Its account, the pressure and PipeWire's own count of the
/// xruns of the card's node -- the one whose name starts with `node`, as
/// `pw-top` last read it ([`counted_by_pipewire`]) -- are said on a line of
/// their own; where the stream did not run, was interrupted where it is held
/// not to be, or
/// its readings cannot be read, the failure names the stream, the reason,
/// the readings and `account_of` -- the sound stack's own.
fn a_stream_ran(stream: &str, node: &str, said: &str, account_of: impl FnOnce() -> String) {
    let (account, pressure) = match Account::of(said)
        .and_then(|account| Pressure::over(said).map(|pressure| (account, pressure)))
    {
        Ok(read) => read,
        Err(why) => panic!("{stream}: {why}\n{said}\n{}", account_of()),
    };
    let counted = counted_by_pipewire(said, node)
        .map_or_else(|| "not read".to_owned(), |count| count.to_string());
    println!(
        "{MEASURED} {stream}: {account}; {pressure}; PipeWire's count of its node's xruns: \
         {counted}"
    );
    if let Err(why) = judged(&account, &pressure) {
        panic!("{stream} {why}\n{said}\n{}", account_of());
    }
}

/// PipeWire's own count of the xruns of the node whose name starts with
/// `node`, as the last of `pw-top`'s readings in `said` that found it
/// running says it (its `ERR`): every xrun of the node's since PipeWire made
/// it -- the kernel's, which PipeWire recovers from, and its graph's cycles
/// that did not finish in time -- so it is said beside the window's account,
/// not held to it. None where no reading found the node running.
fn counted_by_pipewire(said: &str, node: &str) -> Option<u64> {
    said.lines()
        .skip_while(|line| *line != "== PipeWire")
        .filter_map(|line| {
            let columns: Vec<&str> = line.split_whitespace().collect();
            match columns.as_slice() {
                ["R", _, _, _, _, _, _, _, errors, .., name] if name.starts_with(node) => {
                    errors.parse().ok()
                }
                _ => None,
            }
        })
        .last()
}

/// How [`a_stream_ran`] judges a stream's account over its window, under
/// the pressure the machine was under: the reason it did not run, where it
/// did not. It ran where it advanced by [`RAN_FOR`] seconds of frames; and
/// it was not interrupted unless the guest's memory stalled for at least
/// [`STALL_EXCUSES`] over the window or the kernel killed for memory in it.
/// An interruption -- an xrun, a period the card played or captured without
/// PipeWire, or the stream set up again -- is a gap in what the person
/// hears or records. PipeWire's data loops have their quantum -- 1024 to
/// 2048 frames as `pw-top` read it, 21 to 43 ms -- to deliver each period.
/// Ten runs on 2026-12-23 beside a QEMU tier of twenty tests at once, at an
/// ordinary priority, met none in thirty windows; ten more with the grant's
/// realtime priority (decision 0253) met two in one window -- the stream
/// set up again twice, with no stop read and no xrun of PipeWire's count,
/// where the host took 4.6 s of the window's 6 s of processor time -- and
/// none in the other twenty-nine (measurement 0157). None of them had a
/// memory stall. One is a defect of the sound stack to be found, never a
/// tolerance to widen. Where the memory stalled the sound stack for a
/// period or more -- the kernel reclaiming, refaulting, swapping in -- or
/// something was killed for memory, as in QA's qa-5 run of 2026-12-22 (four
/// kills in `user.slice`), the interruptions are said with it and not held:
/// keeping that pressure away is the memory rule's, held by its own tests
/// (measurement 0193).
fn judged(account: &Account, pressure: &Pressure) -> Result<(), String> {
    let frames = account.frames();
    if frames < RAN_FOR * u64::from(RATE) {
        return Err(format!(
            "did not run: {account}, not {RAN_FOR} s of frames at {RATE} Hz; {pressure}"
        ));
    }
    if account.interruptions > 0 && pressure.memory < STALL_EXCUSES && pressure.killed == 0 {
        return Err(format!(
            "was interrupted {} time(s) -- by an xrun, or set up again by PipeWire -- on a \
             guest whose memory stalled less than one quantum \
             ({STALL_EXCUSES} us) and killed nothing, a defect of the sound stack: {account}; \
             {pressure}",
            account.interruptions
        ));
    }
    Ok(())
}

/// One reading of the kernel's status of a stream, a line [`READERS`]'
/// `sample` wrote: when it was read, its state and, while it runs, when the
/// kernel last started it and its hardware pointer.
#[derive(Debug, PartialEq)]
pub(crate) struct Reading<'a> {
    /// The kernel's state of the stream as it says it (`RUNNING`, `XRUN`,
    /// `PREPARED`, `SETUP`, ...), `closed` where it is not open, and
    /// `unread` where the line said none.
    pub(crate) state: &'a str,
    /// The kernel's time it last started or stopped the stream at, as it
    /// says it: what tells one run of the stream from the next.
    pub(crate) trigger: Option<&'a str>,
    /// Frames the card has played or captured since the stream was
    /// prepared.
    pub(crate) pointer: Option<u64>,
    /// The guest's boot clock when the status was read, in seconds: the
    /// kernel's own time stamp of the pointer is not kept for every stream
    /// (the capture stream's read 0 throughout, 2026-12-23).
    pub(crate) stamp: Option<f64>,
}

impl<'a> Reading<'a> {
    /// The reading on `line`, where it is one.
    pub(crate) fn of(line: &'a str) -> Option<Self> {
        let rest = line.strip_prefix("sample ")?;
        let mut reading = Reading {
            state: "unread",
            trigger: None,
            pointer: None,
            stamp: None,
        };
        for word in rest.split_whitespace() {
            match word.split_once('=') {
                Some(("state", state)) => reading.state = state,
                Some(("trigger_time", trigger)) => reading.trigger = Some(trigger),
                Some(("hw_ptr", pointer)) => reading.pointer = pointer.parse().ok(),
                Some(("uptime", stamp)) => reading.stamp = stamp.parse().ok(),
                None if word == "closed" => reading.state = word,
                _ => {}
            }
        }
        Some(reading)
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
    /// The stops of the kernel's a reading found it in (`XRUN`, told apart
    /// by when it stopped): the xruns the readings saw themselves.
    stops: usize,
    /// The interruptions it met: each stop of [`Self::stops`], and each time
    /// it ran again, started anew, with no reading between that found it
    /// stopped. PipeWire recovers from an xrun by setting the stream up and
    /// starting it again (`alsa_recover`), often before any reading finds it
    /// in `XRUN`; and it set a playing stream up again with no stop read,
    /// no xrun of its own count and nothing in its journal, where the host
    /// took 4.6 s of a window's 6 s of processor time (measurement 0157).
    /// Either is a gap in what the person hears: the frames the card still
    /// held are dropped and silence is laid before the stream starts anew.
    /// Two within one reading's interval count as one: the count is the
    /// least the readings prove, and it is nought only where no run of the
    /// stream ended within the window. The readings start before the stream
    /// opens and end with one after the player or recorder ended
    /// ([`sampled`]), so only an interruption whose stream started again
    /// within the interval of its first start, or after that last reading,
    /// would pass unseen; PipeWire's own count of xruns, said beside it
    /// ([`counted_by_pipewire`]), sees such an xrun.
    interruptions: usize,
}

impl Account {
    /// The account of the readings in `said`, or why a reading among them
    /// cannot be counted.
    fn of(said: &str) -> Result<Self, String> {
        let mut account = Self::default();
        // When the run read last was started, and when the stop read last
        // happened, as the kernel says them.
        let mut started = None;
        let mut stopped = None;
        for line in said.lines() {
            let Some(reading) = Reading::of(line) else {
                continue;
            };
            account.readings += 1;
            match reading.state {
                "XRUN" => {
                    let Some(trigger) = reading.trigger else {
                        return Err(format!(
                            "a stopped stream read without when it stopped: {line}"
                        ));
                    };
                    let stop = usize::from(stopped != Some(trigger));
                    account.stops += stop;
                    account.interruptions += stop;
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
                            account.interruptions +=
                                usize::from(started.is_some() && stopped.is_none());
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
             of readings ({rate:.0} Hz), {} interruption(s), {} of them read as an xrun",
            self.readings,
            self.running,
            self.runs.len(),
            self.interruptions,
            self.stops
        )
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

/// Each sound service under the confinement its drop-in says: as the
/// person's service manager applied it, scored live under its ceiling, and
/// as the kernel holds the process to it -- no new privileges, a system
/// call filter, no capability, a user namespace that maps nobody but the
/// person, a read-only root and runtime directory but for the PulseAudio
/// server's own, the person's service manager's socket hidden, System V's
/// IPC of its own and, but for WirePlumber, a network of its own, and no
/// thread at a realtime policy but what the grant gives (none takes one;
/// `atomos-realtime` grants PipeWire's and its PulseAudio server's data
/// loops `SCHED_RR`, decision 0253, and WirePlumber nothing); PipeWire's
/// locks made by its socket unit, as it cannot make them. Nothing in their journal, read by root, says the confinement
/// refused them anything.
pub(crate) fn the_sound_services_run_confined(desktop: &Desktop) {
    let units = SOUND_UNITS.join(" ");
    let shown = desktop.as_ada(&format!(
        "systemctl --user show {units} -p Id -p ActiveState -p MainPID -p PrivateUsers \
         -p ProtectSystem -p ProtectHome -p RestrictRealtime -p PrivateIPC -p PrivateNetwork"
    ));
    println!("{MEASURED} applied\n{shown}");
    for (property, units) in [
        ("ActiveState=active", 3),
        ("PrivateUsers=yes", 3),
        ("ProtectSystem=strict", 3),
        ("ProtectHome=read-only", 3),
        ("RestrictRealtime=yes", 3),
        ("PrivateIPC=yes", 3),
        ("PrivateNetwork=yes", 2),
    ] {
        assert_eq!(
            shown.lines().filter(|line| *line == property).count(),
            units,
            "{property} on {units} of the sound services:\n{shown}"
        );
    }
    // Exits with a failure, which fails the step, where one is over.
    let scored = desktop.as_ada(&format!(
        "systemd-analyze --user security --no-pager --threshold={SOUND_EXPOSURE} {units}"
    ));
    println!("{MEASURED} scored live\n{scored}");

    let person = desktop.as_root("id -u ada");
    let person = person.trim();
    let held = desktop.as_root(&format!(
        "for unit in {units}; do\n\
         \x20 pid=$(systemctl --user -M ada@ show -p MainPID --value $unit)\n\
         \x20 status=/proc/$pid/status\n\
         \x20 echo \"$unit\" \\\n\
         \x20   \"nnp=$(awk '/^NoNewPrivs:/ {{print $2}}' $status)\" \\\n\
         \x20   \"seccomp=$(awk '/^Seccomp:/ {{print $2}}' $status)\" \\\n\
         \x20   \"bounding=$(awk '/^CapBnd:/ {{print $2}}' $status)\" \\\n\
         \x20   \"effective=$(awk '/^CapEff:/ {{print $2}}' $status)\" \\\n\
         \x20   \"users=$(awk '{{print $1 \"-\" $2 \"-\" $3}}' /proc/$pid/uid_map | paste -sd ,)\" \\\n\
         \x20   \"root=$(awk '$5 == \"/\" {{print $6}}' /proc/$pid/mountinfo | tail -n 1)\" \\\n\
         \x20   \"runtime=$(awk '$5 == \"/run/user/{person}\" {{print $6}}' /proc/$pid/mountinfo | tail -n 1 | cut -d , -f 1)\" \\\n\
         \x20   \"pulse=$(awk '$5 == \"/run/user/{person}/pulse\" {{print $6}}' /proc/$pid/mountinfo | tail -n 1 | cut -d , -f 1)\" \\\n\
         \x20   \"manager=$(awk '$5 == \"/run/user/{person}/systemd\"' /proc/$pid/mountinfo | grep -q . && echo hidden || echo open)\" \\\n\
         \x20   \"ipc=$(test \"$(readlink /proc/$pid/ns/ipc)\" = \"$(readlink /proc/1/ns/ipc)\" && echo host || echo own)\" \\\n\
         \x20   \"net=$(test \"$(readlink /proc/$pid/ns/net)\" = \"$(readlink /proc/1/ns/net)\" && echo host || echo own)\" \\\n\
         \x20   \"policies=$(for task in /proc/$pid/task/*; do sed 's/.*) //' $task/stat | cut -d ' ' -f 39; done | sort -u | paste -sd ,)\"\n\
         done"
    ));
    println!("{MEASURED} held by the kernel\n{held}");
    for unit in SOUND_UNITS {
        let line = held
            .lines()
            .find(|line| line.split(' ').next() == Some(unit))
            .unwrap_or_else(|| panic!("{unit} not read:\n{held}"));
        let network = if unit == "wireplumber.service" {
            "net=host"
        } else {
            "net=own"
        };
        // Of the person's runtime directory, the PulseAudio server's own
        // directory alone writable, and to it alone; the person's service
        // manager's socket hidden from all three.
        let pulse = if unit == "pipewire-pulse.service" {
            "pulse=rw"
        } else {
            "pulse="
        };
        for said in [
            "nnp=1",
            "seccomp=2",
            "bounding=0000000000000000",
            "effective=0000000000000000",
            "ipc=own",
            network,
            "runtime=ro",
            pulse,
            "manager=hidden",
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
        // Ordinary threads alone, or beside them the grant's `SCHED_RR`
        // (2) where the grant gives it: never `SCHED_FIFO` or a policy
        // taken by the service itself. That PipeWire's data loops are
        // granted is the grant's own claim (`acceptance::realtime`).
        let policies: &[&str] = if unit == "wireplumber.service" {
            &["policies=0"]
        } else {
            &["policies=0", "policies=0,2"]
        };
        assert!(
            line.split(' ').any(|word| policies.contains(&word)),
            "{unit}'s scheduling policies, of {policies:?}: {line}"
        );
        // The person's user mapped to itself, and nobody else: not root,
        // not the host's whole range.
        assert!(
            line.split(' ')
                .any(|word| word == format!("users={person}-{person}-1")),
            "{unit} maps more than {person}: {line}"
        );
    }

    // PipeWire's locks, made by its socket unit before it started: it runs
    // above under a read-only runtime directory, locking them there.
    let locks = desktop.as_ada(
        "cd \"$XDG_RUNTIME_DIR\" && stat -c '%n %F' pipewire-0.lock pipewire-0-manager.lock",
    );
    println!("{MEASURED} locks\n{locks}");
    for lock in ["pipewire-0.lock", "pipewire-0-manager.lock"] {
        assert!(
            locks
                .lines()
                .any(|line| line == format!("{lock} regular empty file")),
            "{lock}: {locks}"
        );
    }

    let journal = the_sound_services_journal(desktop);
    println!("{MEASURED} journal\n{journal}");
    // Read at all: the person's manager says it started each.
    for unit in SOUND_UNITS {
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

/// PipeWire killed by `SIGKILL` under the person's session: started again
/// -- by its unit's `Restart=on-failure`, or by its socket at the next
/// client -- a new process, with its session manager, and the tone plays
/// through the card again.
pub(crate) fn a_killed_sound_server_comes_back(desktop: &Desktop) {
    let process = "systemctl --user show -p MainPID --value pipewire.service";
    let before = desktop.as_ada(process);
    desktop.as_ada("systemctl --user kill -s KILL pipewire.service");
    #[expect(
        clippy::disallowed_methods,
        reason = "debt (ci/pauses.tsv): PipeWire killed and two seconds let pass before the card is asked for again; the event it should wait on instead: the unit's restart as ada's service manager says it, the JobRemoved signal on her session bus"
    )]
    std::thread::sleep(Duration::from_secs(2));
    the_card_is_the_default(desktop);
    let after = desktop.as_ada(process);
    println!(
        "{MEASURED} after the kill: {} became {}\n{}",
        before.trim(),
        after.trim(),
        desktop.as_ada(
            "systemctl --user show pipewire.service wireplumber.service \
             -p Id -p NRestarts -p ActiveState"
        )
    );
    assert!(
        after.trim() != before.trim() && after.trim() != "0",
        "PipeWire was not started again: {before} then {after}"
    );
    a_tone_plays_through_the_card(desktop);
}

/// The decoders R22.18 never lets play ranked NONE in the environment the
/// person's service manager hands every app of her session, so that no
/// player of hers autoplugs one: as the manager holds it, not only as the
/// image's file says.
pub(crate) fn no_player_autoplugs_the_refused_decoders(desktop: &Desktop) {
    let said = desktop.as_ada("systemctl --user show-environment");
    let ranks = said
        .lines()
        .find_map(|line| line.strip_prefix("GST_PLUGIN_FEATURE_RANK="))
        .unwrap_or_else(|| panic!("no rank in the manager's environment:\n{said}"));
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
fn bounded() -> u64 {
    Timeout::Answer.duration().as_secs() + u64::from(SECONDS)
}

/// A script's line that reads the kernel's status of the stream at
/// `status` every [`SAMPLED_EVERY`] seconds into `file`, a line each
/// ([`READERS`]' `sample`), for as long as the process whose ID is in the
/// script's variable `process` lives, and once more after it ended -- so
/// that a run started anew within the last interval, after the reading
/// before the process ended, is read too: in the background, its own ID in
/// `$sampling`.
fn sampled(status: &str, process: &str, file: &str) -> String {
    format!(
        "( while kill -0 ${process} 2>/dev/null; do sample {status}; sleep {SAMPLED_EVERY}; \
         done; sample {status} ) > {file} & sampling=$!"
    )
}

/// A script's lines that wait, up to `tenths` tenths of a second, for the
/// kernel's stream whose status is at `status` to run, and say how long it
/// took.
fn until_running(status: &str, tenths: u128) -> String {
    format!(
        "started=$(date +%s%N)\n\
         for _ in $(seq {tenths}); do grep -q 'state: RUNNING' {status} && break; sleep 0.1; done\n\
         echo \"running after $(( ($(date +%s%N) - started) / 1000000 )) ms\""
    )
}

/// The sound stack's own account of a stream: what the recorder said of
/// its stream, in `log`; the graph, as WirePlumber and PipeWire hold it;
/// and the sound services' journal.
fn the_sound_stack_s_account(desktop: &Desktop, log: &str) -> String {
    format!(
        "the recorder said:\n{}\nthe graph:\n{}\nthe journal:\n{}",
        desktop.as_ada(&format!("cat {log}")),
        desktop.as_ada(
            "wpctl status 2>&1; pw-cli ls Node 2>&1 | grep -E 'id |node.name|media.class' || true"
        ),
        the_sound_services_journal(desktop)
    )
}

/// What the sound services and the person's manager about them wrote to
/// the journal since the boot, read by root.
pub(crate) fn the_sound_services_journal(desktop: &Desktop) -> String {
    desktop.as_root(&format!(
        "uid=$(id -u ada); journalctl -b -q --no-pager {}",
        SOUND_UNITS
            .iter()
            .flat_map(|unit| {
                [
                    format!("_UID=$uid _SYSTEMD_USER_UNIT={unit}"),
                    format!("_UID=$uid USER_UNIT={unit}"),
                ]
            })
            .collect::<Vec<_>>()
            .join(" + ")
    ))
}

/// [`SECONDS`] of the tone, as a WAVE file of [`tone_samples`].
fn tone() -> Vec<u8> {
    wave_of(&tone_samples(SECONDS))
}

/// `seconds` of the tone, one channel of 16-bit samples at [`RATE`], at
/// half the full scale, little-endian: a whole number of its periods in
/// every second, so that the samples played again and again are one tone
/// without a seam.
pub(crate) fn tone_samples(seconds: u32) -> Vec<u8> {
    let frames = RATE * seconds;
    let mut data = Vec::with_capacity(usize::try_from(frames * 2).unwrap_or_default());
    for frame in 0..frames {
        let phase = std::f64::consts::TAU * TONE * f64::from(frame) / f64::from(RATE);
        // Within i16 by construction: half the full scale.
        #[expect(clippy::cast_possible_truncation, reason = "half of i16's range")]
        let sample = (phase.sin() * f64::from(i16::MAX) / 2.0).round() as i16;
        data.extend_from_slice(&sample.to_le_bytes());
    }
    data
}

/// `data`, one channel of 16-bit samples at [`RATE`], as a WAVE file.
pub(crate) fn wave_of(data: &[u8]) -> Vec<u8> {
    let length = u32::try_from(data.len()).unwrap_or(u32::MAX);
    let mut wave = Vec::with_capacity(data.len() + 44);
    wave.extend_from_slice(b"RIFF");
    wave.extend_from_slice(&(36 + length).to_le_bytes());
    wave.extend_from_slice(b"WAVEfmt ");
    wave.extend_from_slice(&16_u32.to_le_bytes());
    wave.extend_from_slice(&1_u16.to_le_bytes());
    wave.extend_from_slice(&1_u16.to_le_bytes());
    wave.extend_from_slice(&RATE.to_le_bytes());
    wave.extend_from_slice(&(RATE * 2).to_le_bytes());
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
    let mut intervals: Vec<usize> = loud.windows(2).map(|pair| pair[1] - pair[0]).collect();
    intervals.sort_unstable();
    let median = f64::from(u32::try_from(intervals[intervals.len() / 2]).unwrap_or(u32::MAX));
    let between = &samples[first..last];
    let level = (between.iter().map(|s| s * s).sum::<f64>()
        / f64::from(u32::try_from(between.len()).unwrap_or(u32::MAX)))
    .sqrt();
    (f64::from(RATE) / median, level)
}

#[cfg(test)]
mod tests {
    use super::{
        Account, Pressure, RATE, Reading, Run, TONE, counted_by_pipewire, heard, judged, samples,
        tone,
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
        let (frequency, level) = heard(&samples(&tone()));
        assert!((frequency - TONE).abs() < 0.5, "{frequency}");
        // Half the full scale: an RMS of a half over the square root of two.
        assert!((level - 0.5 / 2_f64.sqrt()).abs() < 0.001, "{level}");
        // Silence is no tone.
        assert_eq!(heard(&vec![0.0; RATE as usize]), (0.0, 0.0));
        // A tenth of a second of silence an underrun left in the middle --
        // which read 967 Hz counted over the whole span -- is still the tone.
        let mut gapped = samples(&tone());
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
                stamp: Some(41.0),
            })
        );
        assert_eq!(
            Reading::of("sample uptime=12.5 closed"),
            Some(Reading {
                state: "closed",
                trigger: None,
                pointer: None,
                stamp: Some(12.5),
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
                account.interruptions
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
             readings (48000 Hz), 0 interruption(s), 0 of them read as an xrun"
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
            (account.runs.len(), account.interruptions, account.stops),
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
            (account.runs.len(), account.interruptions, account.stops),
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
        assert_eq!((account.interruptions, account.stops), (2, 2));
        // Set up again while a reading looked: stopped, prepared, running
        // anew -- one.
        let said = format!(
            "{}sample uptime=41.0 state=SETUP\nsample uptime=41.1 state=PREPARED\n{}",
            ran("40.0", 39.9, 1),
            ran("41.2", 41.2, 2)
        );
        let account = counted(&said);
        assert_eq!((account.interruptions, account.stops), (1, 0));
        // The first reading already in XRUN: one, before its one run.
        let said = format!(
            "sample uptime=39.0 closed\nsample uptime=39.1 state=XRUN trigger_time=39.08 \
             hw_ptr=700\n{}",
            ran("39.2", 39.2, 2)
        );
        let account = counted(&said);
        assert_eq!(
            (account.runs.len(), account.interruptions, account.stops),
            (1, 1, 1)
        );
        // An xrun the window ended in is one, with no run after it.
        let said = format!(
            "{}sample uptime=42.0 state=XRUN trigger_time=41.9\n",
            ran("40.0", 39.9, 1)
        );
        let account = counted(&said);
        assert_eq!((account.interruptions, account.stops), (1, 1));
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
        assert_eq!(counted(&said).interruptions, 1);
    }

    #[test]
    fn a_stream_ran_where_it_advanced_two_seconds_and_met_no_unexcused_interruption() {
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
        // One quantum: 1024 frames at 48 kHz.
        assert_eq!(super::STALL_EXCUSES, 21_333);
        let short_stall = pressed(&window(1_000 + 21_332, 0));
        assert_eq!(
            (short_stall.memory, short_stall.memory_full),
            (21_332, 10_666)
        );
        let quantum_stall = pressed(&window(1_000 + 21_333, 0));
        let killed = pressed(&window(1_000, 1));

        // Set up again once, the interruption between: a defect on a guest whose
        // memory stalled less than a quantum and killed nothing, whatever
        // the host's load; said, and no failure, where it stalled a quantum
        // or killed.
        let account = counted(&format!("{}{}", ran("1.0", 1.0, 1), ran("2.0", 2.0, 2)));
        assert_eq!(account.interruptions, 1);
        for held in [&unpressured, &short_stall] {
            let why = judged(&account, held).expect_err("a defect");
            assert!(
                why.starts_with(
                    "was interrupted 1 time(s) -- by an xrun, or set up again by PipeWire -- on \
                     a guest whose memory stalled less than one quantum (21333 us) and killed \
                     nothing"
                ) && why.contains("the host took 120 ms"),
                "{why}"
            );
        }
        assert_eq!(judged(&account, &quantum_stall), Ok(()));
        assert_eq!(judged(&account, &killed), Ok(()));

        // Less than two seconds of frames is a stream that did not run, its
        // pressure said, under pressure or not.
        let short = counted(&ran("1.0", 1.0, 2));
        assert_eq!(short.frames(), 39 * 2400);
        let why = judged(&short, &quantum_stall).expect_err("too short");
        assert!(
            why.starts_with("did not run: read 40 times")
                && why.contains("not 2 s of frames at 48000 Hz")
                && why.contains("stalled some of its tasks 21.333 ms"),
            "{why}"
        );
        assert!(judged(&Account::default(), &unpressured).is_err());
    }

    #[test]
    fn pipewire_s_count_is_the_last_pw_top_reading_of_the_running_node() {
        // As pw-top printed it in the first run of this test, 2026-12-23;
        // the line before PipeWire's heading is another program's.
        let said = "R   53   1024  48000   7.0us   1.6us  0.00  0.00    7    S16LE 2 48000 alsa_input.pci-0000_00_1d.0.analog-stereo\n\
                    == PipeWire\n\
                    S   ID  QUANT   RATE    WAIT    BUSY   W/Q   B/Q  ERR FORMAT           NAME \n\
                    S   30      0      0    ---     ---   ---   ---     0                  Dummy-Driver\n\
                    R   52   2048  48000  30.4us 133.6us  0.00  0.00    0    S16LE 2 48000 alsa_output.pci-0000_00_1d.0.analog-stereo\n\
                    R   60   4800  48000   0.0us   0.0us  0.00  0.00    0    S16LE 1 48000  + pw-play\n\
                    S   53      0      0    ---     ---   ---   ---     0                  alsa_input.pci-0000_00_1d.0.analog-stereo\n\
                    R   52   2048  48000  58.8us  16.6us  0.00  0.00    3    S16LE 2 48000 alsa_output.pci-0000_00_1d.0.analog-stereo\n";
        // The last reading that found the node running.
        assert_eq!(counted_by_pipewire(said, "alsa_output."), Some(3));
        // Suspended throughout PipeWire's readings: never read running.
        assert_eq!(counted_by_pipewire(said, "alsa_input."), None);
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

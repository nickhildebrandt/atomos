// SPDX-License-Identifier: Apache-2.0

//! The media stack on a booted desktop session (decision 0220,
//! measurement 0157): a person logged in on a machine with an Intel HD
//! Audio card plays a tone through PipeWire and records through it, under
//! the confinement systemd applied.
//!
//! What each step proves is read back from the machine itself: the
//! kernel's own state of the card's playback and capture streams, the
//! sound at the sink's monitor -- the tone at its frequency -- what the
//! kernel holds each sound service to, its score as systemd measures the
//! running unit, and the services' journal. Every
//! measurement is printed on a line of its own that starts with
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
const RATE: u32 = 48_000;

/// The tone's frequency, in hertz.
const TONE: f64 = 1_000.0;

/// How long the tone lasts, in seconds: long enough for the kernel's
/// stream to be read twice and the sink's monitor to hear it after.
const SECONDS: u32 = 3;

/// PipeWire's default period at [`RATE`], in frames: the least a recording
/// that reached the file holds.
const QUANTUM: usize = 1024;

/// Where `ada` keeps the tone and the recordings: in her home, as each of
/// her logins has a `/tmp` of its own.
const TONE_FILE: &str = "tone.wav";

/// The card's first playback and capture streams, as the kernel says them.
const PLAYBACK: &str = "/proc/asound/card0/pcm0p/sub0/status";
const CAPTURE: &str = "/proc/asound/card0/pcm0c/sub0/status";

/// What `pw-record` is told to write: one channel of 16-bit samples.
const RECORDED: &str = "--format s16 --rate 48000 --channels 1";

/// A desktop session for `ada` on the desktop machine's own hardware -- a
/// screen, so that her session runs on the seat, and its sound card.
pub(crate) fn a_desktop_with_a_sound_card(at: &std::path::Path) -> Desktop {
    a_desktop_with(at, |network| its_hardware(at, network))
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
/// kernel's playback stream is read twice: the stream runs -- waited for, as
/// PipeWire prepares the card's stream and starts it once the suspended
/// sink resumes, which took from a tenth of a second to over half a second
/// (measurement 0157), within what an answer of the machine takes -- and
/// its pointer advances. Then, while the tone still plays, the sink's
/// monitor, what the sink writes to the card, is recorded: it carries the
/// tone at its frequency.
pub(crate) fn a_tone_plays_through_the_card(desktop: &Desktop) {
    desktop.write_as_ada(TONE_FILE, &tone());
    the_idle_graph_suspends(desktop);
    let tenths = Timeout::Answer.duration().as_millis() / 100;
    let said = desktop.as_ada(&format!(
        "wpctl set-volume @DEFAULT_AUDIO_SINK@ 1.0\n\
         sink=$(wpctl inspect @DEFAULT_AUDIO_SINK@ | sed -n 's/.*node.name = \"\\(.*\\)\"/\\1/p')\n\
         pw-play {TONE_FILE} & playing=$!\n\
         {}\n\
         echo first; cat {PLAYBACK}\n\
         sleep 0.5; echo second; cat {PLAYBACK}\n\
         pw-record -v --target \"$sink\" -P '{{ stream.capture.sink = true }}' {RECORDED} \
         monitor.wav > monitor.log 2>&1 & recording=$!\n\
         wait $playing\n\
         sleep 0.3; kill -INT $recording; wait $recording || true",
        until_running(PLAYBACK, tenths)
    ));
    println!("{MEASURED} played\n{said}");
    let pointers = hardware_pointers(&said);
    let (running, throughout) = running_at_each_read(&said);
    assert!(
        running && pointers.len() == 2,
        "the card's playback stream did not run:\n{said}"
    );
    assert!(
        pointers[1] > pointers[0],
        "the card's playback stream did not advance: {pointers:?}"
    );
    if !throughout {
        println!("{MEASURED} the card's playback stream was set up again between the reads");
    }
    let (frequency, level) = heard(&samples(&desktop.read_as_ada("monitor.wav")));
    println!("{MEASURED} at the sink's monitor: {frequency:.2} Hz at an RMS of {level:.4}");
    assert!(
        (frequency - TONE).abs() < TONE / 100.0 && level > 0.05,
        "the monitor did not carry the tone: {frequency} Hz at {level}\n{}",
        why_not_recorded(desktop, "monitor.log")
    );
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
/// kernel's capture stream is read: the stream runs -- waited for, as
/// PipeWire prepares the card's stream before it starts it, about a tenth
/// of a second after the recorder starts (measurement 0157), within what an
/// answer of the machine takes -- and advances, and the file holds the
/// card's frames, at least one period of PipeWire's. Where it does not run, the recorder's own account,
/// the graph and the services' journal say why.
pub(crate) fn the_card_records(desktop: &Desktop) {
    let source = desktop.as_ada("wpctl inspect @DEFAULT_AUDIO_SOURCE@");
    assert!(
        source.contains("device.api = \"alsa\""),
        "the default source is not the card's:\n{source}"
    );
    let within = Timeout::Answer.duration();
    let tenths = within.as_millis() / 100;
    let said = desktop.as_ada(&format!(
        "pw-record -v {RECORDED} heard.wav > recorder.log 2>&1 & recording=$!\n\
         {}\n\
         echo first; cat {CAPTURE}\n\
         sleep 0.5; echo second; cat {CAPTURE}\n\
         sleep 2.5; kill -INT $recording; wait $recording || true",
        until_running(CAPTURE, tenths)
    ));
    println!("{MEASURED} recorded\n{said}");
    let pointers = hardware_pointers(&said);
    let (running, throughout) = running_at_each_read(&said);
    assert!(
        running && pointers.len() == 2,
        "the card's capture stream did not run within {within:?}:\n{said}\n{}",
        why_not_recorded(desktop, "recorder.log")
    );
    assert!(
        pointers[1] > pointers[0],
        "the card's capture stream did not advance: {pointers:?}"
    );
    if !throughout {
        println!("{MEASURED} the card's capture stream was set up again between the reads");
    }
    // The card's frames reach the file through PipeWire: at least one of
    // its periods. How much of the time recorded the file holds is said, not
    // held to: on a loaded host the recorder, at an ordinary priority (the
    // grant is the sound server's alone, decision 0253), loses periods -- that no client misses one is M22.86's.
    let recorded = samples(&desktop.read_as_ada("heard.wav"));
    let seconds = f64::from(u32::try_from(recorded.len()).unwrap_or(u32::MAX)) / f64::from(RATE);
    println!("{MEASURED} recorded {seconds:.3} s from the card, of about 3");
    assert!(
        recorded.len() >= QUANTUM,
        "the recording holds {} frames, not one period of {QUANTUM}",
        recorded.len()
    );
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
    let from = desktop.machine.said().len();
    desktop.as_ada("systemctl --user kill -s KILL pipewire.service");
    // Her service manager's word of the unit started again -- its
    // `Restart=on-failure` -- which the journal carries to the console:
    // waited for as QEMU writes the serial line.
    let started = "Started pipewire.service";
    let _ = desktop.machine.waiting_for(
        &format!("{started:?} after the kill: ada's service manager started PipeWire again"),
        Timeout::Start.duration(),
        |said| {
            said.get(said.floor_char_boundary(from)..)
                .is_some_and(|since| since.contains(started))
        },
    );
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

/// Why a recording holds nothing: what the recorder said of its stream, in
/// `log`; the graph, as WirePlumber and PipeWire hold it; and the sound
/// services' journal.
fn why_not_recorded(desktop: &Desktop, log: &str) -> String {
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
fn the_sound_services_journal(desktop: &Desktop) -> String {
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

/// Whether the kernel's stream ran at the first of the two reads in `said`,
/// and whether still at the second. A stream PipeWire set up again between
/// them -- an underrun, which a client's thread at an ordinary priority
/// meets where the host is loaded, measured in QEMU -- ran, but not
/// throughout: said, and no failure, as long as its pointer advanced.
fn running_at_each_read(said: &str) -> (bool, bool) {
    let (first, second) = said.split_at(said.find("\nsecond\n").unwrap_or(said.len()));
    (
        first.contains("state: RUNNING"),
        second.contains("state: RUNNING"),
    )
}

/// The kernel's hardware pointer of each status read in `said`.
fn hardware_pointers(said: &str) -> Vec<u64> {
    said.lines()
        .filter_map(|line| line.trim().strip_prefix("hw_ptr"))
        .filter_map(|rest| rest.trim_start_matches([' ', ':']).trim().parse().ok())
        .collect()
}

/// [`SECONDS`] of the tone, one channel of 16-bit samples at [`RATE`], at
/// half the full scale, as a WAVE file.
fn tone() -> Vec<u8> {
    let frames = RATE * SECONDS;
    let mut data = Vec::with_capacity(usize::try_from(frames * 2).unwrap_or_default());
    for frame in 0..frames {
        let phase = std::f64::consts::TAU * TONE * f64::from(frame) / f64::from(RATE);
        // Within i16 by construction: half the full scale.
        #[expect(clippy::cast_possible_truncation, reason = "half of i16's range")]
        let sample = (phase.sin() * f64::from(i16::MAX) / 2.0).round() as i16;
        data.extend_from_slice(&sample.to_le_bytes());
    }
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
    wave.extend_from_slice(&data);
    wave
}

/// The samples of a WAVE file of one channel of 16-bit samples, each as a
/// share of the full scale: the `data` chunk's, to its end where the
/// recorder left its length unsaid.
fn samples(wave: &[u8]) -> Vec<f64> {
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
fn heard(samples: &[f64]) -> (f64, f64) {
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
    use super::{RATE, TONE, hardware_pointers, heard, running_at_each_read, samples, tone};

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
    fn the_kernel_s_pointers_are_read_from_its_status() {
        assert_eq!(
            hardware_pointers("first\nstate: RUNNING\nhw_ptr      : 4800\nappl_ptr    : 9000\n"),
            [4800]
        );
    }

    #[test]
    fn a_stream_set_up_again_between_the_reads_ran_but_not_throughout() {
        let running = "first\nstate: RUNNING\nhw_ptr : 1\n";
        assert_eq!(
            running_at_each_read(&format!("{running}second\nstate: RUNNING\n")),
            (true, true)
        );
        assert_eq!(
            running_at_each_read(&format!("{running}second\nstate: SETUP\n")),
            (true, false)
        );
        assert_eq!(
            running_at_each_read("first\nstate: PREPARED\nsecond\nstate: RUNNING\n"),
            (false, true)
        );
        assert_eq!(running_at_each_read("first\nclosed\n"), (false, false));
    }
}

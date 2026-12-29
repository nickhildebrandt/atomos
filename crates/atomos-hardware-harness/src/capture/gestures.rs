// SPDX-License-Identifier: Apache-2.0

//! `capture gestures`: the touchpad's and the keyboard's events while a
//! person at the machine follows a script -- the decemberplan's #9, tier
//! 3, made in the owner's presence: what replays the real touchpad through
//! `/dev/uhid` and the keyboard through uinput in a QEMU guest with the
//! machine's quirks (roadmap M22.102's cloned devices).
//!
//! The person follows [`SCRIPT`], in its order, at their own pace, for
//! `--seconds` ([`SECONDS`] where none are given): `atomos-hardware-harness
//! script` says it ([`script`]), and `cargo xtask hardware capture
//! gestures` shows it before the recording, then when the recording starts
//! and when it ends; the recording's start and end are said to the
//! machine's journal as they happen. Recorded, from the moment the nodes
//! are open:
//!
//! - the events of every node udev calls a touchpad's, a keyboard's or one
//!   with keys ([`kept`]): a frame -- the events up to an `EV_SYN` -- whose
//!   keys are all buttons (`BTN_*`, a touchpad's touches and clicks among
//!   them) or keys of [`KEYS`], the script's, none of which writes, is kept
//!   whole, its scan codes with it; a frame with any other key, or with a
//!   scan code and no key, is left out whole, its timing with it, and
//!   only counted. A letter, a digit, a modifier that writes or any key
//!   that writes is never kept: **no free typing**, whatever the person
//!   types, on whatever device;
//! - each touchpad's HID reports, read from its `hidraw` node -- only of a
//!   HID device every input device of which udev's database says, and
//!   says is no keyboard and has no keys: one whose database does not
//!   read is no such device.
//!
//! Each device is kept as `libinput record` keeps it
//! ([`super::recording`]): `capture/gestures/<event node>.yml`, its
//! description -- what makes the device again, its HID report descriptor
//! among it -- and its frames and HID reports in the order they came, each
//! time since the recording began. The topic is unmet where no touchpad's
//! events could be recorded: it exists for the touchpad.
//!
//! The nodes are opened to read, never grabbed: the session goes on
//! receiving everything as before.

use std::fmt::Write as _;
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant, SystemTime};

use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::fs::{Mode, OFlags};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

use super::archive::Archive;
use super::input::{self, Reader};
use super::recording::{Description, Entry};
use super::{Captured, identifiers};
use crate::command::Settings;
use crate::journal;
use crate::machine::Machine;

/// The seconds recorded where none are given: the script at an easy pace.
pub const SECONDS: u32 = 180;

/// The script the person follows, a step a line.
pub const SCRIPT: [&str; 8] = [
    "one finger: move across the touchpad left to right, then top to bottom, slowly, then fast",
    "one finger: tap twice; press the touchpad down and let it go; press its lower left and lower right",
    "two fingers: scroll down, up, left and right; then tap with two fingers",
    "two fingers: pinch in, then spread out",
    "three fingers: swipe up, down, left and right",
    "four fingers: swipe up and down",
    "a palm resting on the touchpad's edge while one finger moves",
    "the keys: Super; Alt held with Tab twice; Escape; volume down, up and mute; brightness down and up; the microphone's mute; the airplane key; the arrows",
];

/// The keys whose events are kept, `KEY_*` of `linux/input-event-codes.h`:
/// the script's, none that writes.
pub const KEYS: [u16; 16] = [
    1,   // KEY_ESC
    15,  // KEY_TAB
    56,  // KEY_LEFTALT
    103, // KEY_UP
    105, // KEY_LEFT
    106, // KEY_RIGHT
    108, // KEY_DOWN
    113, // KEY_MUTE
    114, // KEY_VOLUMEDOWN
    115, // KEY_VOLUMEUP
    125, // KEY_LEFTMETA
    224, // KEY_BRIGHTNESSDOWN
    225, // KEY_BRIGHTNESSUP
    238, // KEY_WLAN
    247, // KEY_RFKILL
    248, // KEY_MICMUTE
];

/// The buttons, `BTN_MISC` to the last of `BTN_DIGI` and `BTN_WHEEL`'s
/// group: a touchpad's touches, its tools and its clicks.
pub const BUTTONS: std::ops::Range<u16> = 0x100..0x160;

/// `MSC_SCAN`: the scan code of the key a frame holds.
const SCAN: u16 = 4;

/// `EV_MSC`.
const MISCELLANEOUS: u16 = 4;

/// `struct input_event`'s size on a 64-bit machine.
pub const EVENT: usize = 24;

/// `EV_SYN`.
const SYNCHRONISATION: u16 = 0;

/// `EV_KEY`.
const KEY: u16 = 1;

/// An event a device sent: its time in microseconds since the epoch, its
/// type, code and value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Event {
    /// When, in microseconds since the epoch, as the kernel stamped it.
    pub microseconds: i64,
    /// `EV_*`.
    pub kind: u16,
    /// Its code within the type.
    pub code: u16,
    /// Its value.
    pub value: i32,
}

/// The events of `bytes`, a read of an event node: each `struct
/// input_event` whole; bytes that make no whole one are left.
#[must_use]
pub fn events(bytes: &[u8]) -> Vec<Event> {
    bytes
        .as_chunks::<EVENT>()
        .0
        .iter()
        .map(|event| {
            let word = |at: usize| {
                let mut eight = [0; 8];
                eight.copy_from_slice(&event[at..at + 8]);
                i64::from_ne_bytes(eight)
            };
            Event {
                microseconds: word(0).saturating_mul(1_000_000).saturating_add(word(8)),
                kind: u16::from_ne_bytes([event[16], event[17]]),
                code: u16::from_ne_bytes([event[18], event[19]]),
                value: i32::from_ne_bytes([event[20], event[21], event[22], event[23]]),
            }
        })
        .collect()
}

/// The events of `events` a recording keeps, and how many frames it left
/// out: each frame -- the events up to an `EV_SYN` -- whose keys are all
/// [`BUTTONS`] or [`KEYS`], and that holds a key where it holds a scan
/// code, whole, its end among them; nothing of any other, nor of a frame
/// the recording ended inside.
#[must_use]
pub fn kept(events: &[Event]) -> (Vec<Event>, usize) {
    let (mut kept, mut dropped) = (Vec::new(), 0);
    let mut frame: Vec<Event> = Vec::new();
    for event in events {
        frame.push(*event);
        if event.kind != SYNCHRONISATION {
            continue;
        }
        let keys: Vec<u16> = frame
            .iter()
            .filter(|each| each.kind == KEY)
            .map(|each| each.code)
            .collect();
        let scanned = frame
            .iter()
            .any(|each| each.kind == MISCELLANEOUS && each.code == SCAN);
        if keys
            .iter()
            .all(|code| BUTTONS.contains(code) || KEYS.contains(code))
            && (!scanned || !keys.is_empty())
        {
            kept.append(&mut frame);
        } else {
            frame.clear();
            dropped += 1;
        }
    }
    dropped += usize::from(!frame.is_empty());
    (kept, dropped)
}

/// What a node is recorded as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// A touchpad's HID reports.
    Reports,
    /// A device's events, as [`kept`] keeps them.
    Events,
}

/// A device to record: its input device in sysfs, its event node, whether
/// it is a touchpad, and the `hidraw` nodes of its HID device recorded
/// beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// Its input device, `/sys/class/input/input5`.
    pub at: String,
    /// Its event node's name, `event5`.
    pub node: String,
    /// Whether udev calls it a touchpad.
    pub touchpad: bool,
    /// Its HID device's `hidraw` nodes, where their reports are recorded.
    pub hidraw: Vec<String>,
}

/// A node recorded: its name, what it is recorded as, the device it is
/// of, and what was read of it, each read with when it was read.
#[derive(Debug)]
pub struct Stream {
    /// The node's name, `event3`, `hidraw0`.
    pub name: String,
    /// What it is recorded as.
    pub role: Role,
    /// The device it is of, by its place among the devices recorded.
    pub device: usize,
    /// Each read and when, in microseconds since the epoch.
    pub reads: Vec<(i64, Vec<u8>)>,
    /// Why it ended before the recording did, where it did: its device
    /// gone, or a read refused.
    pub ended: Option<String>,
}

/// The devices to record on `machine`: every touchpad and every device
/// with keys, each touchpad with its `hidraw` nodes where its HID device is
/// none of a keyboard. And what was found, a sentence.
#[must_use]
pub fn nodes(machine: &Machine) -> (Vec<Device>, String) {
    let mut devices = Vec::new();
    let (mut touchpads, mut keyed, mut withheld) = (0, 0, 0);
    for device in machine.names("/sys/class/input") {
        let at = format!("/sys/class/input/{device}");
        for (node, properties) in event_nodes(machine, &at) {
            let properties = properties.unwrap_or_default();
            if has(&properties, "ID_INPUT_TOUCHPAD") {
                touchpads += 1;
                let hid = format!("{at}/device");
                let hidraw = if keyless(machine, &hid) {
                    machine.names(&format!("{hid}/hidraw"))
                } else {
                    withheld += 1;
                    Vec::new()
                };
                devices.push(Device {
                    at: at.clone(),
                    node,
                    touchpad: true,
                    hidraw,
                });
            } else if has(&properties, "ID_INPUT_KEYBOARD") || has(&properties, "ID_INPUT_KEY") {
                keyed += 1;
                devices.push(Device {
                    at: at.clone(),
                    node,
                    touchpad: false,
                    hidraw: Vec::new(),
                });
            }
        }
    }
    (
        devices,
        format!(
            "{touchpads} touchpads, {keyed} devices with keys; {withheld} touchpads' HID reports not recorded, their HID device not known to be without keys"
        ),
    )
}

/// Whether the HID device at `hid` is known to have no keys: every input
/// device of it has an event node whose properties udev's database says,
/// none a keyboard's or one with keys.
fn keyless(machine: &Machine, hid: &str) -> bool {
    let inputs = machine.names(&format!("{hid}/input"));
    !inputs.is_empty()
        && inputs.iter().all(|input| {
            let nodes = event_nodes(machine, &format!("{hid}/input/{input}"));
            !nodes.is_empty()
                && nodes.iter().all(|(_, properties)| {
                    properties.as_ref().is_some_and(|properties| {
                        !has(properties, "ID_INPUT_KEYBOARD") && !has(properties, "ID_INPUT_KEY")
                    })
                })
        })
}

/// An event node's properties in udev's database, each key and value.
type Properties = Vec<(String, String)>;

/// The event nodes of the input device at `at`, each with its properties
/// in udev's database; none where they do not read.
fn event_nodes(machine: &Machine, at: &str) -> Vec<(String, Option<Properties>)> {
    machine
        .names(at)
        .into_iter()
        .filter(|node| node.starts_with("event"))
        .map(|node| {
            let properties = machine
                .text(&format!("{at}/{node}/dev"))
                .and_then(|numbers| machine.text(&format!("/run/udev/data/c{}", numbers.trim())))
                .ok()
                .map(|text| {
                    identifiers::properties(&text)
                        .into_iter()
                        .map(|(key, value)| (key.to_owned(), value.to_owned()))
                        .collect()
                });
            (node, properties)
        })
        .collect()
}

/// Whether `properties` set `key` to 1.
fn has(properties: &[(String, String)], key: &str) -> bool {
    properties
        .iter()
        .any(|(each, value)| each == key && value == "1")
}

/// The node `path` of `machine` opened to read without waiting.
fn open(machine: &Machine, path: &str) -> Result<OwnedFd, Errno> {
    atomos_syscall::fs::open(
        machine.path(path),
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

/// The nodes of `devices` opened to read: each device's event node in
/// `/dev/input`, and, where it opened, its `hidraw` nodes in `/dev`; those
/// that do not open, said.
fn opened(machine: &Machine, devices: &[Device]) -> (Vec<(Stream, OwnedFd)>, Vec<String>) {
    let (mut streams, mut unopened) = (Vec::new(), Vec::new());
    for (index, device) in devices.iter().enumerate() {
        let nodes = std::iter::once((format!("/dev/input/{}", device.node), Role::Events)).chain(
            device
                .hidraw
                .iter()
                .map(|hidraw| (format!("/dev/{hidraw}"), Role::Reports)),
        );
        for (path, role) in nodes {
            match open(machine, &path) {
                Ok(descriptor) => streams.push((
                    Stream {
                        name: path.rsplit('/').next().unwrap_or_default().to_owned(),
                        role,
                        device: index,
                        reads: Vec::new(),
                        ended: None,
                    },
                    descriptor,
                )),
                Err(error) => {
                    unopened.push(format!(
                        "{path} was not opened: {}",
                        atomos_error::said(&error)
                    ));
                    // A device whose events are not recorded: neither are
                    // its reports.
                    if role == Role::Events {
                        break;
                    }
                }
            }
        }
    }
    (streams, unopened)
}

/// `streams` read until `within` has passed since `began`, or every one
/// has ended: each read with the wall clock's microseconds since the
/// epoch when it was read, the clock the kernel stamps an event with.
pub fn recorded(streams: &mut [(Stream, OwnedFd)], began: Instant, within: Duration) {
    let mut buffer = vec![0_u8; 4_096];
    loop {
        let left = within.saturating_sub(began.elapsed());
        let open: Vec<usize> = (0..streams.len())
            .filter(|index| streams[*index].0.ended.is_none())
            .collect();
        if left.is_zero() || open.is_empty() {
            return;
        }
        let timeout = Timespec {
            tv_sec: i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(left.subsec_nanos()),
        };
        let mut waited: Vec<PollFd<'_>> = open
            .iter()
            .map(|index| PollFd::new(&streams[*index].1, PollFlags::IN))
            .collect();
        // A wait a signal ends early leaves every descriptor's answer
        // empty, and the loop waits again for what is left of the time.
        let _ = atomos_syscall::event::poll(&mut waited, Some(&timeout));
        let answered: Vec<PollFlags> = waited.iter().map(PollFd::revents).collect();
        for (index, revents) in open.into_iter().zip(answered) {
            if revents.is_empty() {
                continue;
            }
            let (stream, descriptor) = &mut streams[index];
            let at = wall_microseconds();
            match outcome(atomos_syscall::io::read(&*descriptor, &mut buffer)) {
                Ok(read) => stream
                    .reads
                    .extend(read.map(|length| (at, buffer[..length].to_vec()))),
                Err(ended) => stream.ended = Some(atomos_error::said(&ended)),
            }
        }
    }
}

/// The wall clock now, in microseconds since the epoch.
fn wall_microseconds() -> i64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_micros()).unwrap_or(i64::MAX)
        })
}

/// Why a node's stream ended before the recording did.
#[derive(Debug, thiserror::Error)]
pub enum Ended {
    /// A read found the node at its end.
    #[error("the node is at its end")]
    AtItsEnd,
    /// A read was refused: the device gone, or the node no device's.
    #[error("a read was refused")]
    Refused(#[source] Errno),
}

/// What a read of a node that returned `read` makes of its stream: the
/// bytes it read; nothing, where none waited or a signal came first.
///
/// # Errors
///
/// [`Ended`], where the stream ended.
fn outcome(read: Result<usize, Errno>) -> Result<Option<usize>, Ended> {
    match read {
        Ok(0) => Err(Ended::AtItsEnd),
        Ok(length) => Ok(Some(length)),
        Err(Errno::AGAIN | Errno::INTR) => Ok(None),
        Err(error) => Err(Ended::Refused(error)),
    }
}

/// `microseconds` since the epoch, as time since `epoch`, when the
/// recording began: no earlier than its beginning, before which no node
/// was open.
fn since(microseconds: i64, epoch: i64) -> i64 {
    microseconds.saturating_sub(epoch).max(0)
}

/// The frames of `kept`, events [`kept`] kept, each to the
/// synchronisation that ends it, each event's time since `epoch`.
#[must_use]
pub fn frames(kept: Vec<Event>, epoch: i64) -> Vec<Entry> {
    let mut frames = Vec::new();
    let mut frame = Vec::new();
    for mut event in kept {
        event.microseconds = since(event.microseconds, epoch);
        let ends = event.kind == SYNCHRONISATION;
        frame.push(event);
        if ends {
            frames.push(Entry::Frame(std::mem::take(&mut frame)));
        }
    }
    frames
}

/// What the device `device` of `streams` recorded, in the order it came,
/// each time since `epoch`: its event node's frames that [`kept`] keeps,
/// and its HID reports. How many frames were left out.
fn entries(streams: &[(Stream, OwnedFd)], device: usize, epoch: i64) -> (Vec<Entry>, usize) {
    let mut entries = Vec::new();
    let mut dropped = 0;
    for (stream, _) in streams.iter().filter(|(stream, _)| stream.device == device) {
        if stream.role == Role::Reports {
            entries.extend(stream.reads.iter().map(|(at, bytes)| Entry::Report {
                microseconds: since(*at, epoch),
                node: stream.name.clone(),
                bytes: bytes.clone(),
            }));
        } else {
            let read: Vec<u8> = stream
                .reads
                .iter()
                .flat_map(|(_, bytes)| bytes.clone())
                .collect();
            let (kept, left) = kept(&events(&read));
            dropped += left;
            entries.extend(frames(kept, epoch));
        }
    }
    entries.sort_by_key(Entry::microseconds);
    (entries, dropped)
}

/// The script as the person reads it: how long the recording takes, what
/// is kept, and each step numbered.
#[must_use]
pub fn script(seconds: u32) -> String {
    let mut script = format!(
        "For {seconds} seconds from the moment the recording starts, follow these steps in \
         their order, at your own pace. Type nothing else: of the keys, only those the last \
         step names are kept.\n"
    );
    for (index, step) in SCRIPT.iter().enumerate() {
        let _ = writeln!(script, "{}. {step}", index + 1);
    }
    script
}

/// The script's gestures captured on the machine.
#[must_use]
pub fn captured(machine: &Machine, settings: &Settings) -> Captured {
    captured_through(machine, settings, &input::absolute_axis)
}

/// The script's gestures captured on `machine`, each absolute axis of a
/// device read by `read`: the event device's own on a machine, a test's in
/// a test.
#[must_use]
pub fn captured_through(machine: &Machine, settings: &Settings, read: &Reader) -> Captured {
    let (devices, found) = nodes(machine);
    let mut evidence = vec![found];
    let epoch = wall_microseconds();
    let (mut streams, unopened) = opened(machine, &devices);
    evidence.extend(unopened);
    if !streams
        .iter()
        .any(|(stream, _)| stream.role == Role::Events && devices[stream.device].touchpad)
    {
        return Captured {
            archive: Archive::default(),
            evidence,
            unmet: Some("no touchpad's events could be recorded on the machine".to_owned()),
        };
    }
    let seconds = settings.seconds.unwrap_or(SECONDS);
    let socket = machine.path(atomos_journal::SOCKET);
    let mut say = |step: &str| {
        if let Err(error) = journal::note(&socket, step) {
            evidence.push(format!(
                "\"{step}\" was not said to the journal: {}",
                atomos_error::said(&error)
            ));
        }
    };
    say(&format!(
        "the gestures' recording started, for {seconds} seconds"
    ));
    recorded(
        &mut streams,
        Instant::now(),
        Duration::from_secs(seconds.into()),
    );
    say("the gestures' recording ended");
    let mut archive = Archive::default();
    archive.put("capture/gestures/script.txt", script(seconds).into_bytes());
    let kernel = machine.text("/proc/sys/kernel/osrelease").ok();
    let mut dropped = 0;
    for (index, device) in devices.iter().enumerate() {
        if !streams
            .iter()
            .any(|(stream, _)| stream.device == index && stream.role == Role::Events)
        {
            continue;
        }
        let (entries, left) = entries(&streams, index, epoch);
        dropped += left;
        match Description::of(machine, &device.at, &device.node, read) {
            Ok(description) => archive.put(
                format!("capture/gestures/{}.yml", device.node),
                super::recording::written(kernel.as_deref(), &description, &entries).into_bytes(),
            ),
            Err(error) => evidence.push(format!(
                "{} was not described, so its recording is not kept: {}",
                device.node,
                atomos_error::said(&error)
            )),
        }
    }
    for (stream, _) in &streams {
        evidence.push(format!(
            "{}: {} reads{}",
            stream.name,
            stream.reads.len(),
            stream
                .ended
                .as_ref()
                .map_or_else(String::new, |why| format!(", ended early: {why}"))
        ));
    }
    evidence.push(format!(
        "{dropped} frames of keys outside the script, or of scan codes without a key, left out whole"
    ));
    Captured {
        archive,
        evidence,
        unmet: None,
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixDatagram;
    use std::path::Path;
    use std::time::{Duration, Instant};

    use atomos_syscall::evdev::AbsoluteAxis;
    use atomos_syscall_process::Errno;

    use super::{
        Device, Event, KEYS, Role, Stream, captured, captured_through, events, frames, kept,
        recorded, script,
    };
    use crate::capture::recording::Entry;
    use crate::capture::recording::tests::replayed;
    use crate::command::Settings;
    use crate::machine::Machine;

    /// `event` as the kernel writes it.
    fn written(event: Event) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend((event.microseconds / 1_000_000).to_ne_bytes());
        bytes.extend((event.microseconds % 1_000_000).to_ne_bytes());
        bytes.extend(event.kind.to_ne_bytes());
        bytes.extend(event.code.to_ne_bytes());
        bytes.extend(event.value.to_ne_bytes());
        bytes
    }

    fn event(microseconds: i64, kind: u16, code: u16, value: i32) -> Event {
        Event {
            microseconds,
            kind,
            code,
            value,
        }
    }

    #[test]
    fn an_event_reads_back_as_it_was_written_and_a_part_of_one_is_left() {
        let one = event(1_700_000_000_123_456, 3, 53, -7);
        let mut bytes = written(one);
        bytes.extend([1, 2, 3]);
        assert_eq!(events(&bytes), [one]);
    }

    #[test]
    fn only_frames_of_buttons_and_the_script_s_keys_are_kept_and_typing_never() {
        let report = |at| event(at, 0, 0, 0);
        let all = [
            // Super pressed, with its scan code: kept whole.
            event(1, 4, 4, 0xdb),
            event(1, 1, 125, 1),
            report(1),
            // A letter, with Shift: the frame left out whole.
            event(2, 1, 42, 1),
            event(2, 1, 30, 1),
            report(2),
            // A scan code of a key with no code: left out.
            event(3, 4, 4, 0x1e),
            report(3),
            // A touch: its position, its button and its timestamp, kept.
            event(4, 3, 53, 900),
            event(4, 1, 0x14a, 1),
            event(4, 4, 5, 1_200),
            report(4),
            // Volume up released.
            event(5, 1, 115, 0),
            report(5),
            // A letter the recording ended inside.
            event(6, 1, 31, 1),
        ];
        let (kept, dropped) = kept(&all);
        assert_eq!(
            kept,
            [
                event(1, 4, 4, 0xdb),
                event(1, 1, 125, 1),
                report(1),
                event(4, 3, 53, 900),
                event(4, 1, 0x14a, 1),
                event(4, 4, 5, 1_200),
                report(4),
                event(5, 1, 115, 0),
                report(5)
            ]
        );
        assert_eq!(dropped, 3);
        // No key that writes is among the script's: the letters, the
        // digits, the space, the return, the shifts and AltGr.
        for writes in [2_u16, 11, 16, 28, 30, 42, 54, 57, 100] {
            assert!(!KEYS.contains(&writes), "{writes}");
        }
    }

    #[test]
    fn kept_events_are_frames_each_timed_since_the_recording_began() {
        let kept = vec![
            event(1_000_500, 3, 53, 900),
            event(1_000_500, 0, 0, 0),
            // Stamped before the recording began: at its beginning.
            event(999_000, 1, 330, 1),
            event(999_000, 0, 0, 0),
        ];
        assert_eq!(
            frames(kept, 1_000_000),
            [
                Entry::Frame(vec![event(500, 3, 53, 900), event(500, 0, 0, 0)]),
                Entry::Frame(vec![event(0, 1, 330, 1), event(0, 0, 0, 0)]),
            ]
        );
    }

    #[test]
    fn the_script_says_its_time_that_only_its_keys_are_kept_and_each_step() {
        let script = script(180);
        assert!(script.starts_with("For 180 seconds from the moment the recording starts"));
        assert!(script.contains("Type nothing else"));
        assert!(script.contains("\n1. one finger: move across"));
        assert!(script.ends_with(&format!("8. {}\n", super::SCRIPT[7])));
    }

    /// The input device `input` of `machine` described in sysfs: a
    /// touchpad's axes and buttons, or a keyboard's keys.
    fn described(machine: &Machine, input: &str, touchpad: bool) {
        let at = format!("/sys/class/input/{input}");
        let (name, ev, key, abs) = if touchpad {
            ("a touchpad", "b", "e520 10000 0 0 0 0", "2e0800000000003")
        } else {
            (
                "a keyboard",
                "120013",
                "1000000000007 ff9f207ac14057ff febeffdfffefffff fffffffffffffffe",
                "0",
            )
        };
        for (file, text) in [
            ("name", name),
            ("id/bustype", "0018"),
            ("id/vendor", "04f3"),
            ("id/product", "3244"),
            ("id/version", "0100"),
            ("capabilities/ev", ev),
            ("capabilities/key", key),
            ("capabilities/abs", abs),
            ("capabilities/msc", "10"),
            ("capabilities/led", "7"),
            ("properties", "5"),
        ] {
            let path = format!("{at}/{file}");
            std::fs::create_dir_all(machine.path(&path).parent().expect("a parent"))
                .expect("laid out");
            machine.write(&path, &format!("{text}\n")).expect("written");
        }
    }

    /// A machine with a touchpad on a HID device, a keyboard, and a
    /// touchpad on a HID device that is a keyboard too.
    fn laid_out(directory: &Path) -> Machine {
        let machine = Machine::under(directory);
        for (path, text) in [
            (
                "/sys/class/input/input5/device/hidraw/hidraw0/dev",
                "240:0\n",
            ),
            (
                "/sys/class/input/input5/device/input/input5/event5/dev",
                "13:69\n",
            ),
            ("/sys/class/input/input5/event5/dev", "13:69\n"),
            (
                "/run/udev/data/c13:69",
                "E:ID_INPUT=1\nE:ID_INPUT_TOUCHPAD=1\n",
            ),
            ("/sys/class/input/input3/event3/dev", "13:67\n"),
            (
                "/run/udev/data/c13:67",
                "E:ID_INPUT_KEY=1\nE:ID_INPUT_KEYBOARD=1\n",
            ),
            (
                "/sys/class/input/input7/device/hidraw/hidraw1/dev",
                "240:1\n",
            ),
            (
                "/sys/class/input/input7/device/input/input8/event8/dev",
                "13:72\n",
            ),
            ("/sys/class/input/input7/event7/dev", "13:71\n"),
            ("/run/udev/data/c13:71", "E:ID_INPUT_TOUCHPAD=1\n"),
            ("/run/udev/data/c13:72", "E:ID_INPUT_KEYBOARD=1\n"),
            ("/sys/class/input/input9/event9/dev", "13:73\n"),
            ("/sys/class/input/mice/dev", "13:63\n"),
            // The radio key's device: keys, and no keyboard.
            ("/sys/class/input/input11/event11/dev", "13:75\n"),
            ("/run/udev/data/c13:75", "E:ID_INPUT_KEY=1\n"),
            // A touchpad whose HID device's other input does not read, and
            // one whose HID device lists no input.
            ("/sys/class/input/input12/event12/dev", "13:76\n"),
            ("/run/udev/data/c13:76", "E:ID_INPUT_TOUCHPAD=1\n"),
            (
                "/sys/class/input/input12/device/hidraw/hidraw2/dev",
                "240:2\n",
            ),
            (
                "/sys/class/input/input12/device/input/input13/event13/dev",
                "13:77\n",
            ),
            ("/sys/class/input/input14/event14/dev", "13:78\n"),
            ("/run/udev/data/c13:78", "E:ID_INPUT_TOUCHPAD=1\n"),
            (
                "/sys/class/input/input14/device/hidraw/hidraw3/dev",
                "240:3\n",
            ),
        ] {
            std::fs::create_dir_all(machine.path(path).parent().expect("a parent"))
                .expect("laid out");
            machine.write(path, text).expect("written");
        }
        machine
    }

    fn device(input: &str, node: &str, touchpad: bool, hidraw: &[&str]) -> Device {
        Device {
            at: format!("/sys/class/input/{input}"),
            node: node.to_owned(),
            touchpad,
            hidraw: hidraw.iter().map(|each| (*each).to_owned()).collect(),
        }
    }

    #[test]
    fn touchpads_and_keyboards_are_found_and_a_keyboard_s_hid_reports_never() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        let (devices, found) = super::nodes(&machine);
        assert_eq!(
            devices,
            [
                device("input11", "event11", false, &[]),
                device("input12", "event12", true, &[]),
                device("input14", "event14", true, &[]),
                device("input3", "event3", false, &[]),
                device("input5", "event5", true, &["hidraw0"]),
                device("input7", "event7", true, &[]),
            ]
        );
        assert_eq!(
            found,
            "4 touchpads, 2 devices with keys; 3 touchpads' HID reports not recorded, their HID device not known to be without keys"
        );
    }

    /// The axes of a test's touchpad.
    fn axes() -> impl Fn(&Path, u16) -> Result<AbsoluteAxis, Errno> {
        |_, axis| {
            Ok(AbsoluteAxis {
                maximum: i32::from(axis) * 100,
                ..AbsoluteAxis::default()
            })
        }
    }

    fn seconds(seconds: u32) -> Settings {
        Settings {
            cycles: None,
            seconds: Some(seconds),
            samples: None,
        }
    }

    #[test]
    fn each_device_is_kept_as_libinput_record_keeps_it_and_replays() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        described(&machine, "input3", false);
        described(&machine, "input5", true);
        std::fs::write(
            machine.path("/sys/class/input/input5/device/report_descriptor"),
            [0x05, 0x0d],
        )
        .expect("written");
        std::fs::create_dir_all(machine.path("/proc/sys/kernel")).expect("laid out");
        machine
            .write("/proc/sys/kernel/osrelease", "6.12.57+deb13-amd64\n")
            .expect("written");
        let mut keyboard = written(event(1_000_000, 1, 30, 1));
        keyboard.extend(written(event(1_000_000, 0, 0, 0)));
        keyboard.extend(written(event(2_000_000, 1, 125, 1)));
        keyboard.extend(written(event(2_000_000, 0, 0, 0)));
        for (path, bytes) in [
            ("/dev/input/event3", keyboard),
            ("/dev/input/event5", {
                let mut touch = written(event(3_000_000, 3, 53, 900));
                touch.extend(written(event(3_000_000, 0, 0, 0)));
                touch
            }),
            ("/dev/hidraw0", vec![0x04, 0x01, 0xff]),
            // A device with keys that has no description in sysfs.
            ("/dev/input/event11", Vec::new()),
        ] {
            std::fs::create_dir_all(machine.path(path).parent().expect("a parent"))
                .expect("laid out");
            std::fs::write(machine.path(path), bytes).expect("written");
        }
        let captured = captured_through(&machine, &seconds(5), &axes());
        assert_eq!(captured.unmet, None);
        let member = |name: &str| {
            captured
                .archive
                .members()
                .find(|(each, _)| *each == name)
                .map(|(_, bytes)| String::from_utf8_lossy(bytes).into_owned())
        };
        let keyboard = member("capture/gestures/event3.yml").expect("the keyboard");
        let replayed_keyboard = replayed(&keyboard).expect("replayed");
        assert_eq!(replayed_keyboard.len(), 1, "{keyboard}");
        let (device, frames) = &replayed_keyboard[0];
        assert_eq!(device.evdev.name, "a keyboard");
        assert!(device.evdev.codes.contains_key("20"), "{keyboard}");
        // Super's frame alone: the letter's is left out whole.
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0][0].code, 125);
        assert!(!keyboard.contains(", 1, 30, 1]"), "{keyboard}");
        let touchpad = member("capture/gestures/event5.yml").expect("the touchpad");
        let replayed_touchpad = replayed(&touchpad).expect("replayed");
        let (device, frames) = &replayed_touchpad[0];
        assert_eq!(device.hid, Some(vec![0x05, 0x0d]));
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0][0].value, 900);
        // The HID report, beside the frames: the node's bytes.
        assert!(touchpad.contains("hidraw0: [4, 1, 255]"), "{touchpad}");
        assert!(
            touchpad.contains("  kernel: \"6.12.57+deb13-amd64\"\n"),
            "{touchpad}"
        );
        assert_eq!(member("capture/gestures/script.txt"), Some(script(5)));
        let evidence = &captured.evidence;
        for said in [
            "event3: 1 reads, ended early: the node is at its end",
            "hidraw0: 1 reads, ended early: the node is at its end",
            "1 frames of keys outside the script, or of scan codes without a key, left out whole",
        ] {
            assert!(evidence.contains(&said.to_owned()), "{said}: {evidence:?}");
        }
        for beginning in [
            "/dev/input/event7 was not opened: ",
            "event11 was not described, so its recording is not kept: ",
            // The test's machine has no journal.
            "\"the gestures' recording started, for 5 seconds\" was not said to the journal: ",
            "\"the gestures' recording ended\" was not said to the journal: ",
        ] {
            assert!(
                evidence.iter().any(|said| said.starts_with(beginning)),
                "{beginning}: {evidence:?}"
            );
        }
    }

    #[test]
    fn the_recording_s_start_and_end_are_said_to_the_journal_as_they_happen() {
        // The journal's socket is under the machine's root: a shallow one
        // (§5d rule 31).
        let directory = atomos_testkit::shallow::directory("gestures").expect("a directory");
        let machine = laid_out(directory.path());
        described(&machine, "input5", true);
        std::fs::create_dir_all(machine.path("/dev/input")).expect("laid out");
        std::fs::write(machine.path("/dev/input/event5"), b"").expect("written");
        std::fs::create_dir_all(machine.path("/run/systemd/journal")).expect("laid out");
        let journal = UnixDatagram::bind(machine.path(atomos_journal::SOCKET)).expect("bound");
        let captured = captured_through(&machine, &seconds(1), &axes());
        assert_eq!(captured.unmet, None);
        let mut received = vec![0; 4096];
        // Each step as the journal module makes it, but for the line that
        // said it, which is the capture's own, not this test's.
        let placeless = |entry: &[u8]| -> Vec<Vec<u8>> {
            entry
                .split(|byte| *byte == b'\n')
                .filter(|field| !field.starts_with(b"CODE_LINE="))
                .map(<[u8]>::to_vec)
                .collect()
        };
        for step in [
            "the gestures' recording started, for 1 seconds",
            "the gestures' recording ended",
        ] {
            let length = journal.recv(&mut received).expect("received");
            assert_eq!(
                placeless(&received[..length]),
                placeless(&crate::journal::step_entry(step))
            );
        }
        assert!(
            !captured
                .evidence
                .iter()
                .any(|said| said.contains("journal")),
            "{:?}",
            captured.evidence
        );
    }

    #[test]
    fn a_machine_whose_touchpad_is_not_recorded_is_unmet() {
        let directory = tempfile::tempdir().expect("a directory");
        let nothing = captured(&Machine::under(directory.path()), &Settings::default());
        // A keyboard alone: the topic is the touchpad's.
        let machine = laid_out(directory.path());
        std::fs::create_dir_all(machine.path("/dev/input")).expect("laid out");
        std::fs::write(machine.path("/dev/input/event3"), b"").expect("written");
        let keyboard = captured(&machine, &Settings::default());
        for captured in [nothing, keyboard] {
            assert_eq!(
                captured.unmet.as_deref(),
                Some("no touchpad's events could be recorded on the machine")
            );
            assert_eq!(captured.archive.members().count(), 0);
        }
    }

    #[test]
    fn a_read_s_outcome_is_its_bytes_nothing_or_the_stream_s_end() {
        assert!(matches!(super::outcome(Ok(24)), Ok(Some(24))));
        assert!(matches!(super::outcome(Err(Errno::AGAIN)), Ok(None)));
        assert!(matches!(super::outcome(Err(Errno::INTR)), Ok(None)));
        assert!(matches!(super::outcome(Ok(0)), Err(super::Ended::AtItsEnd)));
        assert!(matches!(
            super::outcome(Err(Errno::NODEV)),
            Err(super::Ended::Refused(Errno::NODEV))
        ));
        assert_eq!(
            atomos_error::said(&super::Ended::Refused(Errno::NODEV)),
            format!("a read was refused: {}", atomos_error::said(&Errno::NODEV))
        );
    }

    #[test]
    fn a_recording_ends_at_its_time_and_a_refused_read_ends_its_stream() {
        // A pipe whose writer stays: nothing to read until the time is up.
        let (reader, writer) = std::io::pipe().expect("a pipe");
        let mut streams = vec![(
            Stream {
                name: "event1".to_owned(),
                role: Role::Events,
                device: 0,
                reads: Vec::new(),
                ended: None,
            },
            std::os::fd::OwnedFd::from(reader),
        )];
        let began = Instant::now();
        recorded(&mut streams, began, Duration::from_millis(50));
        assert!(began.elapsed() >= Duration::from_millis(50));
        assert_eq!(streams[0].0.ended, None);
        drop(writer);
        // A directory read: refused, and its stream ended.
        let directory = tempfile::tempdir().expect("a directory");
        let mut streams = vec![(
            Stream {
                name: "event2".to_owned(),
                role: Role::Events,
                device: 0,
                reads: Vec::new(),
                ended: None,
            },
            std::os::fd::OwnedFd::from(std::fs::File::open(directory.path()).expect("opened")),
        )];
        recorded(
            &mut streams,
            Instant::now(),
            atomos_testkit::timeout::Timeout::Answer.duration(),
        );
        assert!(streams[0].0.ended.is_some(), "{:?}", streams[0].0);
    }
}

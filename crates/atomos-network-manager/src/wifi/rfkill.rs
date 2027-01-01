// SPDX-License-Identifier: Apache-2.0

//! The kernel's radio switches (`/dev/rfkill`, `include/uapi/linux/rfkill.h`):
//! their events read ([`read`], the reader the fuzz target
//! `read_rfkill_event` feeds), what they say together ([`Radios`]), and the
//! one write the Network Manager makes -- every radio of a kind blocked or
//! let go ([`switch_all`]): airplane mode, and Wi-Fi off and on. The
//! reconciler is the one writer of rfkill (research atomos-network-manager,
//! section 4.5), and `wpa_supplicant` only follows it: a blocked card is an
//! interface it disables.
//!
//! An event is the kernel's `struct rfkill_event`, eight bytes in the
//! machine's byte order -- the switch's index, its kind, the operation,
//! its soft and hard block -- and since Linux 5.11 a ninth, the reasons of a
//! hard block, which atomos does not decide by. A read hands one event; a
//! write of `RFKILL_OP_CHANGE_ALL` switches every radio of a kind.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use atomos_syscall::fs::OFlags;

/// The kernel's switches' device.
pub const DEVICE: &str = "/dev/rfkill";

/// The first version's length of an event, and the length a write takes.
pub const EVENT: usize = 8;

/// The longest event the kernel writes (Linux 5.11's, with the reasons of a
/// hard block).
pub const LONGEST_EVENT: usize = 9;

atomos_error::error! {
    /// Why an event was refused.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// An event of another length than the kernel writes.
        #[error("an rfkill event is 8 or 9 bytes, and this one is {0}")]
        Length(usize),
        /// An operation the kernel does not name.
        #[error("rfkill names no operation {0}")]
        Operation(u8),
        /// A block that is neither 0 nor 1.
        #[error("an rfkill block is 0 or 1, and this one is {0}")]
        Block(u8),
    }
}

/// A kind of radio.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// Every kind: what a switch of all says.
    All,
    /// Wi-Fi.
    Wlan,
    /// Bluetooth.
    Bluetooth,
    /// Mobile broadband.
    Wwan,
    /// Another kind (ultra-wideband, `WiMAX`, GPS, FM, NFC), by its number.
    Other(u8),
}

impl Kind {
    /// The kind of `number`.
    const fn of(number: u8) -> Self {
        match number {
            0 => Self::All,
            1 => Self::Wlan,
            2 => Self::Bluetooth,
            5 => Self::Wwan,
            other => Self::Other(other),
        }
    }

    /// Its number.
    const fn number(self) -> u8 {
        match self {
            Self::All => 0,
            Self::Wlan => 1,
            Self::Bluetooth => 2,
            Self::Wwan => 5,
            Self::Other(number) => number,
        }
    }

    /// The word the kernel names it by (`/sys/class/rfkill/*/type`;
    /// `all` as rfkill(8) says the switch of every kind), its number where
    /// the kernel names it by none.
    #[must_use]
    pub fn word(self) -> String {
        match self.number() {
            0 => "all".to_owned(),
            1 => "wlan".to_owned(),
            2 => "bluetooth".to_owned(),
            3 => "ultrawideband".to_owned(),
            4 => "wimax".to_owned(),
            5 => "wwan".to_owned(),
            6 => "gps".to_owned(),
            7 => "fm".to_owned(),
            8 => "nfc".to_owned(),
            other => other.to_string(),
        }
    }
}

impl std::fmt::Display for Kind {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::All => formatter.write_str("kind of"),
            Self::Wlan => formatter.write_str("Wi-Fi"),
            Self::Bluetooth => formatter.write_str("Bluetooth"),
            Self::Wwan => formatter.write_str("mobile broadband"),
            Self::Other(number) => write!(formatter, "kind-{number}"),
        }
    }
}

/// What an event does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Operation {
    /// A switch came.
    Add,
    /// A switch went.
    Delete,
    /// A switch changed.
    Change,
    /// Every switch of a kind changed.
    ChangeAll,
}

/// One event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Event {
    /// The switch's index.
    pub index: u32,
    /// Its kind.
    pub kind: Kind,
    /// What happened.
    pub operation: Operation,
    /// Whether software blocks it.
    pub soft: bool,
    /// Whether the hardware blocks it: a switch on the case, or the
    /// firmware.
    pub hard: bool,
}

/// The event `input` is.
///
/// # Errors
///
/// [`Error`] where it is not of the kernel's length, names no operation, or
/// a block is neither 0 nor 1.
pub fn read(input: &[u8]) -> Result<Event, Error> {
    let [i0, i1, i2, i3, kind, operation, soft, hard] = match input {
        [head @ .., _reasons] if input.len() == LONGEST_EVENT => {
            <[u8; EVENT]>::try_from(head).map_err(|_| Error::Length(input.len()))?
        }
        _ => <[u8; EVENT]>::try_from(input).map_err(|_| Error::Length(input.len()))?,
    };
    let block = |byte: u8| match byte {
        0 => Ok(false),
        1 => Ok(true),
        other => Err(Error::Block(other)),
    };
    Ok(Event {
        index: u32::from_ne_bytes([i0, i1, i2, i3]),
        kind: Kind::of(kind),
        operation: match operation {
            0 => Operation::Add,
            1 => Operation::Delete,
            2 => Operation::Change,
            3 => Operation::ChangeAll,
            other => return Err(Error::Operation(other)),
        },
        soft: block(soft)?,
        hard: block(hard)?,
    })
}

/// The event that blocks every radio of `kind` by software, or lets every
/// one go.
#[must_use]
pub fn switch_all(kind: Kind, blocked: bool) -> [u8; EVENT] {
    let [i0, i1, i2, i3] = 0_u32.to_ne_bytes();
    [i0, i1, i2, i3, kind.number(), 3, u8::from(blocked), 0]
}

/// What the switches say together, as their events told it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Radios {
    switches: BTreeMap<u32, (Kind, bool, bool)>,
}

impl Radios {
    /// `event` taken in.
    pub fn heard(&mut self, event: &Event) {
        match event.operation {
            Operation::Add | Operation::Change => {
                self.switches
                    .insert(event.index, (event.kind, event.soft, event.hard));
            }
            Operation::Delete => {
                self.switches.remove(&event.index);
            }
            Operation::ChangeAll => {
                for (kind, soft, _) in self.switches.values_mut() {
                    if event.kind == Kind::All || *kind == event.kind {
                        *soft = event.soft;
                    }
                }
            }
        }
    }

    /// The kinds of the radios the machine has.
    #[must_use]
    pub fn kinds(&self) -> BTreeSet<Kind> {
        self.switches.values().map(|(kind, ..)| *kind).collect()
    }

    /// Whether every radio of `kind` is blocked, by software or hardware:
    /// `None` where the machine has none.
    #[must_use]
    pub fn blocked(&self, kind: Kind) -> Option<bool> {
        let mut radios = self
            .switches
            .values()
            .filter(|(of, ..)| *of == kind)
            .peekable();
        radios.peek()?;
        Some(radios.all(|(_, soft, hard)| *soft || *hard))
    }

    /// Whether the soft block of every radio of `kind` -- of every kind
    /// but those `apart`, for [`Kind::All`] -- is `blocked`: none where
    /// the machine has no radio of it.
    #[must_use]
    pub fn softly(&self, kind: Kind, blocked: bool, apart: &[Kind]) -> Option<bool> {
        let mut radios = self
            .switches
            .values()
            .filter(|(of, ..)| (kind == Kind::All && !apart.contains(of)) || *of == kind)
            .peekable();
        radios.peek()?;
        Some(radios.all(|(_, soft, _)| *soft == blocked))
    }

    /// Whether a radio of `kind` is blocked by the hardware: no software
    /// can let it go.
    #[must_use]
    pub fn hard_blocked(&self, kind: Kind) -> bool {
        self.switches
            .values()
            .any(|(of, _, hard)| *of == kind && *hard)
    }
}

/// The kernel's switches, open.
#[derive(Debug)]
pub struct Switches {
    device: File,
}

impl Switches {
    /// The switches' device at `path`, open to read and write, its reads
    /// never waiting: the kernel hands every switch there is as an event
    /// first.
    ///
    /// # Errors
    ///
    /// What opening it failed with.
    pub fn open(path: &Path) -> Result<Self, io::Error> {
        let device = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags((OFlags::NONBLOCK).bits().cast_signed())
            .open(path)?;
        Ok(Self { device })
    }

    /// Every event that came since last asked: those that cannot be read
    /// apart, each with why.
    ///
    /// # Errors
    ///
    /// What reading failed with, but that nothing more came.
    pub fn events(&mut self) -> Result<Vec<Result<Event, Error>>, io::Error> {
        let mut events = Vec::new();
        let mut buffer = [0_u8; LONGEST_EVENT];
        // A read that does not wait is never interrupted (signal(7)).
        loop {
            let length = match self.device.read(&mut buffer) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(events),
                read => read?,
            };
            if length == 0 {
                return Ok(events);
            }
            events.push(read(&buffer[..length]));
        }
    }

    /// `event` written: every radio of a kind blocked by software, or let
    /// go, as [`switch_all`] writes it.
    ///
    /// # Errors
    ///
    /// What writing failed with.
    pub fn write(&mut self, event: &[u8; EVENT]) -> Result<(), io::Error> {
        self.device.write_all(event)
    }
}

impl std::os::fd::AsFd for Switches {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.device.as_fd()
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::fd::AsFd as _;

    use super::{EVENT, Error, Event, Kind, Operation, Radios, Switches, read, switch_all};

    fn event(index: u32, kind: u8, operation: u8, soft: u8, hard: u8) -> Vec<u8> {
        let mut bytes = index.to_ne_bytes().to_vec();
        bytes.extend([kind, operation, soft, hard]);
        bytes
    }

    #[test]
    fn both_lengths_the_kernel_writes_are_read() {
        assert_eq!(
            read(&event(7, 1, 0, 1, 0)),
            Ok(Event {
                index: 7,
                kind: Kind::Wlan,
                operation: Operation::Add,
                soft: true,
                hard: false
            })
        );
        let mut extended = event(2, 2, 2, 0, 1);
        extended.push(0x01);
        assert_eq!(
            read(&extended),
            Ok(Event {
                index: 2,
                kind: Kind::Bluetooth,
                operation: Operation::Change,
                soft: false,
                hard: true
            })
        );
        let kinds: Vec<Kind> = [0, 1, 2, 3, 5, 8]
            .into_iter()
            .map(|kind| read(&event(0, kind, 1, 0, 0)).unwrap().kind)
            .collect();
        assert_eq!(
            kinds,
            [
                Kind::All,
                Kind::Wlan,
                Kind::Bluetooth,
                Kind::Other(3),
                Kind::Wwan,
                Kind::Other(8)
            ]
        );
        assert_eq!(
            read(&event(0, 0, 3, 0, 0)).unwrap().operation,
            Operation::ChangeAll
        );
        assert_eq!(
            read(&event(0, 0, 1, 0, 0)).unwrap().operation,
            Operation::Delete
        );
    }

    #[test]
    fn what_the_kernel_never_writes_is_refused() {
        assert_eq!(read(&[0; 7]), Err(Error::Length(7)));
        assert_eq!(read(&[0; 10]), Err(Error::Length(10)));
        assert_eq!(read(&[]), Err(Error::Length(0)));
        assert_eq!(read(&event(0, 1, 4, 0, 0)), Err(Error::Operation(4)));
        assert_eq!(read(&event(0, 1, 0, 2, 0)), Err(Error::Block(2)));
        assert_eq!(read(&event(0, 1, 0, 0, 9)), Err(Error::Block(9)));
        assert_eq!(
            Error::Length(3).to_string(),
            "an rfkill event is 8 or 9 bytes, and this one is 3"
        );
    }

    #[test]
    fn a_switch_of_all_is_written_as_the_kernel_reads_it() {
        assert_eq!(switch_all(Kind::Wlan, true), [0, 0, 0, 0, 1, 3, 1, 0]);
        assert_eq!(switch_all(Kind::All, false), [0, 0, 0, 0, 0, 3, 0, 0]);
        assert_eq!(switch_all(Kind::Other(8), true)[4], 8);
        assert_eq!(switch_all(Kind::Wwan, true)[4], 5);
        assert_eq!(switch_all(Kind::Bluetooth, true)[4], 2);
        assert_eq!(
            read(&switch_all(Kind::Wlan, true)).unwrap().operation,
            Operation::ChangeAll
        );
    }

    #[test]
    fn the_radios_say_what_their_events_told() {
        let mut radios = Radios::default();
        assert_eq!(radios.blocked(Kind::Wlan), None);
        radios.heard(&read(&event(0, 1, 0, 0, 0)).unwrap());
        radios.heard(&read(&event(1, 1, 0, 1, 0)).unwrap());
        radios.heard(&read(&event(2, 2, 0, 0, 0)).unwrap());
        assert_eq!(radios.blocked(Kind::Wlan), Some(false));
        radios.heard(&read(&event(0, 0, 3, 1, 0)).unwrap());
        assert_eq!(radios.blocked(Kind::Wlan), Some(true));
        assert_eq!(radios.blocked(Kind::Bluetooth), Some(true));
        radios.heard(&read(&event(0, 2, 3, 0, 0)).unwrap());
        assert_eq!(radios.blocked(Kind::Bluetooth), Some(false));
        assert_eq!(radios.blocked(Kind::Wlan), Some(true));
        radios.heard(&read(&event(1, 1, 2, 0, 1)).unwrap());
        assert!(radios.hard_blocked(Kind::Wlan));
        radios.heard(&read(&event(1, 1, 1, 0, 0)).unwrap());
        assert!(!radios.hard_blocked(Kind::Wlan));
        radios.heard(&read(&event(0, 1, 3, 0, 0)).unwrap());
        assert_eq!(radios.blocked(Kind::Wlan), Some(false));
    }

    #[test]
    fn the_device_s_events_are_read_until_none_is_left_and_a_switch_written() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("rfkill");
        let mut file = std::fs::File::create(&path).unwrap();
        file.write_all(&event(4, 1, 0, 0, 0)).unwrap();
        drop(file);
        let mut switches = Switches::open(&path).unwrap();
        let _ = switches.as_fd();
        // A file hands everything in one read: the device hands an event a
        // read, which the length shows.
        let events = switches.events().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].as_ref().unwrap().index, 4);
        assert_eq!(switches.events().unwrap(), Vec::new());
        switches.write(&switch_all(Kind::Wlan, true)).unwrap();
        let written = std::fs::read(&path).unwrap();
        assert_eq!(&written[EVENT..], &switch_all(Kind::Wlan, true));
        assert!(Switches::open(&directory.path().join("none")).is_err());
    }

    #[test]
    fn a_device_with_nothing_more_to_say_is_left_without_waiting() {
        // A pipe, as the device, answers a read that does not wait with
        // EAGAIN once it is empty -- never an end of file.
        let (reader, mut writer) = std::io::pipe().unwrap();
        let path = format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&reader));
        let mut switches = Switches::open(std::path::Path::new(&path)).unwrap();
        writer.write_all(&event(9, 1, 2, 1, 0)).unwrap();
        let events = switches.events().unwrap();
        assert_eq!(events, [Ok(read(&event(9, 1, 2, 1, 0)).unwrap())]);
        assert_eq!(switches.events().unwrap(), Vec::new());
    }
}

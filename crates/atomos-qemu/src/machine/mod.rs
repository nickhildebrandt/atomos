// SPDX-License-Identifier: Apache-2.0

//! The virtual PC a machine runs on outside its hardware, described once
//! ([`Machine`]) and told to QEMU by one function ([`Machine::arguments`]):
//! for `atomos test` and for the acceptance tests' harness alike, which
//! each start QEMU themselves and neither says a word of its command line
//! of its own. Nothing else in the project does: the `contract` stage
//! refuses QEMU's options anywhere but in this module (CONTRIBUTING §5).
//! The record and its values are here; where each device goes is
//! `slots.rs`'s, what QEMU is told of it `arguments.rs`'s.
//!
//! ## One PC, its differences fields
//!
//! Every machine is decision 0063's one machine type: Q35 with the system
//! management mode, OVMF built for Secure Boot
//! ([`crate::SECURE_FIRMWARE`]) on a variable store of the machine's own, a
//! TPM 2.0 on the CRB interface ([`crate::tpm`]), a serial line and QMP.
//! What tells one machine from another is a field of the record -- its
//! processor and memory, its disks and the bus each is on, its cards and
//! the network each is plugged into, what its firmware hands it, where its
//! clock starts, whether it is taken for hardware -- and never a second way of saying the same
//! device.
//!
//! ## Slots
//!
//! Every PCI device is put in a slot of the first bus by [`Machine::slots`]
//! and told to QEMU with it; none is left for QEMU to place. QEMU places a
//! device in the first slot free when it reaches it, which may be the one a
//! card later on its command line is bound to; with every slot said, no
//! order of arguments can move a device, and the layout is the record's to
//! read:
//!
//! - `00:00.0` is the host bridge and `00:1f` the ICH9 chipset -- its LPC
//!   bridge, its AHCI controller and its `SMBus` -- both the board's own.
//! - `00:01.0` is the display's, where a PC's graphics port is.
//! - A device bound to a slot is in that slot, and nothing displaces it: a
//!   card the machine's configuration binds a network to by its slot
//!   (Q-119), and any disk or card a machine that keeps its hardware binds
//!   where [`Slots`] once put it.
//! - From [`FIRST_SLOT`] up, each in the first slot free: its disks, in
//!   their order -- the one it starts from first -- each on virtio or
//!   `NVMe` a device of its own; then its cards. A card added to a machine
//!   moves none of its disks, and a disk added after the others moves none
//!   of them.
//! - From [`LAST_SLOT`] down: the controller of its virtio-serial ports,
//!   then the watchdog of a bench, then its sound card, then the share a
//!   measured machine keeps its programs' counters in ([`Measurement`]).
//!   None of them moves a disk or a card, so that a machine given a port,
//!   put on a bench or given a sound card keeps every other device where it
//!   was, and a machine measured keeps every device. Then the xHCI
//!   controller of a machine with a USB stick or a USB port for a sound
//!   card ([`Sound::HdaAndUsbPort`]), which moves none of them.
//!
//! A SATA disk is on a port of the chipset's AHCI controller, as a PC's
//! are, in the order of its disks: it takes no slot. A USB stick is on a
//! port of the xHCI controller, in the order of its disks, and takes none
//! either.
//!
//! ## Said as QEMU reads it
//!
//! QEMU splits an option's value at each comma and takes one written twice
//! as a comma of the value, so every path and value is told with its commas
//! doubled: a directory with a comma in its name is one path, never a path
//! and an option. Every path is the value of a key named before it, never
//! in the place of an option's first key, which QEMU takes for a key's name
//! where an `=` follows in it: QMP is a socket character device of its own
//! (`-chardev socket,id=monitor,path=…`), not `-qmp unix:<path>`.
//!
//! No path goes through a parser of QEMU's legacy file names either, which
//! takes what comes before a `:` ahead of the first `/` for a protocol, and
//! a directory's path from after the last `:` of `fat:rw:<path>`: a disk's
//! file is said as the block layer's structured options, `file.driver=file`
//! and `file.filename`, a directory `file.driver=vvfat` and `file.dir`. That
//! is the structure `-blockdev` says as well; it is said on `-drive`
//! because `-drive` alone has `snapshot=on`, the temporary overlay a disk
//! whose writes are thrown away is written to, and its dotted options reach
//! the block layer with no file name to parse.
//!
//! A path that is no UTF-8 is refused ([`Error::NotUnicode`]), never told
//! with its bytes replaced, as another path -- but for a monitors' bus's
//! socket, told as a D-Bus address writes any byte, escaped.
//!
//! ## Under QEMU's own system call filter
//!
//! Every machine is told [`SANDBOX`]: QEMU filters its own system calls
//! before the guest runs, and a QEMU a guest took over starts no program,
//! becomes no other user and sets no scheduling of the host's. The option
//! is a word of every golden command line, so no machine starts without it.
//!
//! ## Its sockets, by their names in its directory
//!
//! A socket's address holds 107 bytes, which the path of a run's directory
//! under a deep cache, and a long machine name in it, exceed together
//! ([`crate::directory`]). So QEMU is started in [`Machine::directory`] and
//! told every socket by its name there -- its serial line's, QMP's, its
//! TPM's, its cards' and its ports' -- never by its path: a socket that is
//! not below the directory is refused ([`Error::Socket`]), as is a name
//! longer than an address holds. Every other file -- a disk, a log, the
//! variables -- is told by its path as the record holds it, which no address
//! need hold: an absolute one, as each side's is, or else one QEMU reads
//! from the directory it is started in.
//!
//! It starts nothing and writes nothing: the side that starts QEMU writes
//! the variable store, the bench's firmware table ([`bench_table`]) and the
//! TPM's state where the record says they are, first.

mod arguments;
mod slots;

use std::num::{NonZeroU32, NonZeroU64};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use crate::directory::Unaddressed;
use crate::tpm::Tpm;

pub use slots::{Device, Place, Slots};

/// QEMU, where Debian's [`QEMU_PACKAGE`] installs it.
pub const QEMU: &str = "/usr/bin/qemu-system-x86_64";

/// The Debian package that installs [`QEMU`].
pub const QEMU_PACKAGE: &str = "qemu-system-x86";

/// QEMU's own system call filter, as every machine is told it (roadmap
/// M9.53; the owner, 2026-12-17: every QEMU that runs a guest runs
/// unprivileged and under `-sandbox`). A guest is code nobody here vouches
/// for, and QEMU parses what it says through hundreds of device models; a
/// flaw in one runs as QEMU. QEMU installs the filter (seccomp, mode 2)
/// itself, before the guest's first instruction, and every group the option
/// names is denied:
///
/// - `obsolete`: calls no current program makes, each an old way into the
///   kernel.
/// - `elevateprivileges`: the `set*id` calls -- a QEMU taken over cannot
///   become another user, which a hypervisor started by a person never
///   needs to.
/// - `spawn`: `fork`, `vfork` and `execve` -- nothing a machine is told
///   starts a program (no `-netdev tap` script, no SMB server for a user
///   network), so a QEMU taken over starts none either.
/// - `resourcecontrol`: the calls that set a process's scheduling, its
///   priority and the processors it runs on, which nothing here asks of
///   QEMU and which a QEMU taken over could turn against the host.
///
/// Verifies: STD-SEC-46 (the hypervisor's half; follow-ups 2026-12-17, the
/// W-1 discussion) -- class P, by the golden command lines
/// (`tests/golden/machine/`) and by the running QEMU's own seccomp mode,
/// read back by `atomos-testkit`'s QEMU tests.
pub const SANDBOX: &str = "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny";

/// The first slot of the first bus a device of the machine's is put in, or
/// bound to: the host bridge has the one before it and the display the
/// next.
pub const FIRST_SLOT: u8 = 0x02;

/// The last: the slot after it, the 32nd, is the ICH9 chipset's.
pub const LAST_SLOT: u8 = 0x1e;

/// The slot of the display, where a PC's graphics port is.
pub const DISPLAY_SLOT: u8 = 0x01;

/// The ports of the chipset's AHCI controller a SATA disk is on.
pub const SATA_PORTS: usize = 6;

/// The USB 2 ports of QEMU's xHCI controller a USB stick is on: its first
/// four, as `qemu-xhci` makes them (`p2`).
pub const USB_PORTS: usize = 4;

/// The USB 2 port a USB sound card is plugged into ([`Sound::HdaAndUsbPort`]):
/// the last, the same each time, as a person plugs a headset back into the
/// socket it was in -- QEMU would otherwise take the next free port, which
/// the machine names as another device.
pub const USB_SOUND_PORT: usize = USB_PORTS;

/// The longest serial number a disk answers with: the twenty bytes virtio,
/// ATA and `NVMe` each have for one, beyond which QEMU cuts it.
pub const SERIAL_NUMBER_LENGTH: usize = 20;

/// The name of the port of a machine under test its daemon is asked on
/// (docs/boot/testd.md, "Asked on its line").
pub const TESTD_PORT: &str = atomos_namespace::reverse_domain!("testd");

/// The name of the port of a prober beside a machine on the virtual clock
/// that it reads the world's time on (docs/boot/testd.md, "The world's
/// clock"): the time of the machine's own clock, which the harness reads
/// from the machine's hypervisor.
pub const CLOCK_PORT: &str = atomos_namespace::reverse_domain!("clock");

/// Where every file a machine's firmware is handed is found, before its
/// name.
const HANDED_UNDER: &str = concat!("opt/", atomos_namespace::reverse_domain!(), "/");

/// The longest name of a file QEMU's firmware configuration takes, its
/// directories with it: 56 bytes with the zero that ends it.
const HANDED_PATH_LENGTH: usize = 55;

/// Where systemd looks for its credentials in QEMU's firmware
/// configuration (systemd's `import-creds.c`, `QEMU_FWCFG_PATH`), before a
/// credential's name.
const CREDENTIALS_UNDER: &str = "opt/io.systemd.credentials/";

/// `count` mebibytes of memory, as a machine is given them: for a constant,
/// which a count of none fails to compile.
///
/// # Panics
///
/// Where `count` is zero -- at compile time, where it is a constant.
#[must_use]
pub const fn mebibytes(count: u64) -> NonZeroU64 {
    match NonZeroU64::new(count) {
        Some(memory) => memory,
        None => panic!("a machine has memory"),
    }
}

/// Why a machine cannot be told to QEMU, or a value of its record not be
/// made.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A device is bound to a slot that is not one of the first bus's for
    /// devices.
    #[error(
        "{device} is bound to slot {slot:#04x}, and a device can be bound to slots \
         {FIRST_SLOT:#04x} to {LAST_SLOT:#04x} of the first bus"
    )]
    Outside {
        /// The device.
        device: Device,
        /// The slot.
        slot: u8,
    },
    /// Two devices are bound to one slot.
    #[error("{first} and {second} are both bound to slot {slot:#04x}")]
    Shared {
        /// The device bound first.
        first: Device,
        /// The device bound to it again.
        second: Device,
        /// The slot.
        slot: u8,
    },
    /// A SATA disk or a USB stick bound to a slot, which is on a port of
    /// its controller's.
    #[error(
        "disk {disk} is bound to slot {slot:#04x}, and a SATA disk or a USB stick is on a port \
         of its controller, in no slot"
    )]
    Unslotted {
        /// The disk, by its place among the machine's.
        disk: usize,
        /// The slot.
        slot: u8,
    },
    /// No slot is left for a device.
    #[error("every slot of the first bus is taken, and {device} needs one")]
    Full {
        /// The device.
        device: Device,
    },
    /// More SATA disks than the chipset has ports.
    #[error("the machine has {disks} SATA disks, and its chipset has {SATA_PORTS} ports")]
    Ports {
        /// How many it has.
        disks: usize,
    },
    /// More USB sticks than the xHCI controller has USB 2 ports.
    #[error("the machine has {disks} USB sticks, and its xHCI controller has {USB_PORTS} ports")]
    UsbPorts {
        /// How many it has.
        disks: usize,
    },
    /// A USB port for a sound card on a machine whose USB sticks take every
    /// port, its own among them.
    #[error(
        "the machine's USB sound card is plugged into port {USB_SOUND_PORT}, which its \
         {disks} USB sticks take"
    )]
    SoundPort {
        /// How many sticks it has.
        disks: usize,
    },
    /// An `NVMe` disk without a serial, which QEMU refuses.
    #[error("disk {disk} is an NVMe disk without a serial, and every NVMe disk has one")]
    Unnumbered {
        /// The disk, by its place among the machine's.
        disk: usize,
    },
    /// A logical block QEMU takes for no disk: not a power of two from 512
    /// bytes to 32 KiB.
    #[error(
        "disk {disk} answers in blocks of {block} bytes, and QEMU takes a power of two from 512 \
         to 32768"
    )]
    Block {
        /// The disk, by its place among the machine's.
        disk: usize,
        /// The block it was said to answer in.
        block: u32,
    },
    /// A SATA disk of larger blocks, which QEMU's SATA disks never answer
    /// in.
    #[error(
        "disk {disk} is a SATA disk of {block}-byte sectors, and QEMU's SATA disks answer in \
         512: put it on virtio or NVMe"
    )]
    LargeSectors {
        /// The disk, by its place among the machine's.
        disk: usize,
        /// The block it was said to answer in.
        block: u32,
    },
    /// A directory of larger blocks: QEMU serves one as a FAT of 512-byte
    /// sectors, which a disk of others would not read.
    #[error(
        "disk {disk} is a directory of {block}-byte sectors, and QEMU serves a directory as a \
         FAT of 512-byte sectors"
    )]
    DirectorySectors {
        /// The disk, by its place among the machine's.
        disk: usize,
        /// The block it was said to answer in.
        block: u32,
    },
    /// Monitors told a screen other than a virtio GPU's: QEMU tells the
    /// size of a monitor to a virtio GPU alone.
    #[error(
        "the machine's screen is {display:?}, and monitors are told a virtio GPU alone: \
         its screen is Display::VirtioVga"
    )]
    MonitorsNeedVirtioGpu {
        /// The screen it has.
        display: Display,
    },
    /// A virtio GPU given no monitor, or more than it has heads.
    #[error("the machine's virtio GPU is given {count} monitors, and it has 1 to {HEADS} heads")]
    HeadCount {
        /// How many it was given.
        count: usize,
    },
    /// A socket that cannot be told by its name in the machine's directory.
    #[error(transparent)]
    Socket(#[from] Unaddressed),
    /// A path that is no UTF-8.
    #[error(
        "{} is no UTF-8, and QEMU is told every path as text: a path told with its bytes \
         replaced would be another",
        .path.display()
    )]
    NotUnicode {
        /// The path.
        path: PathBuf,
    },
    /// A hardware address that is not six lowercase hexadecimal pairs.
    #[error(
        "{address:?} is no hardware address: six pairs of lowercase hexadecimal digits, \
         separated by colons"
    )]
    HardwareAddress {
        /// What was given.
        address: String,
    },
    /// A serial number a disk could not answer with whole.
    #[error(
        "{serial:?} is no disk's serial number: 1 to {SERIAL_NUMBER_LENGTH} printable ASCII \
         characters, none of them a space"
    )]
    SerialNumber {
        /// What was given.
        serial: String,
    },
    /// A moment a real-time clock cannot be set to.
    #[error(
        "{moment:?} is no moment a machine's clock starts at: a date from 1970 on and a time \
         of it in UTC, to the second, as `2026-12-18T09:00:00`"
    )]
    Moment {
        /// What was given.
        moment: String,
    },
    /// The name of a file handed to the firmware, too long or no name.
    #[error(
        "{name:?} is no name a file is handed to the firmware under: 1 to {} bytes, no `/`",
        HANDED_PATH_LENGTH - HANDED_UNDER.len()
    )]
    HandedName {
        /// The name.
        name: String,
    },
    /// The name of a credential handed through the firmware configuration,
    /// too long for it or no name.
    #[error(
        "{name:?} is no name a credential is handed through the firmware configuration under: \
         1 to {} bytes, no `/`",
        HANDED_PATH_LENGTH - CREDENTIALS_UNDER.len()
    )]
    CredentialName {
        /// The name.
        name: String,
    },
}

/// A machine: every field a property of the PC, told to QEMU by
/// [`Machine::arguments`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    /// How its processors are given it, and so how it keeps time.
    pub accelerator: Accelerator,
    /// The processor it has: the newest the accelerator gives, or the
    /// oldest atomos supports.
    pub processor: Processor,
    /// The extensions of the processor's instruction set it is given
    /// without, which the processor it is given would have: how a test
    /// starts the machine of a processor that lacks them on a host that has
    /// them. None for every machine `atomos test` starts.
    pub withheld: Vec<Extension>,
    /// Its logical processors.
    pub processors: NonZeroU32,
    /// Its memory, in mebibytes.
    pub memory: NonZeroU64,
    /// Whether it is taken for a virtual machine or for hardware.
    pub identity: Identity,
    /// What a reboot it asks for does.
    pub reboot: Reboot,
    /// Whether its processors run once QEMU has made it.
    pub start: Start,
    /// Where its real-time clock starts: none for the host's moment, in
    /// UTC, as a PC whose clock was set right; a moment for a machine whose
    /// clock was set forward or back, which one with no time source keeps.
    pub clock: Option<Moment>,
    /// The directory QEMU is started in: every socket of the machine's lies
    /// below it, and QEMU is told each by its name there (the module says
    /// why) -- so the side that starts QEMU starts it here.
    pub directory: PathBuf,
    /// Its firmware's variable store, the second flash: written by the
    /// firmware, so a file of the machine's own.
    pub variables: PathBuf,
    /// Its TPM: every atomos machine has one (decision 0063). None only for
    /// a machine started to show what one does where its TPM is gone --
    /// that it keeps no secret sealed to one, and says so.
    pub tpm: Option<Tpm>,
    /// Its serial line.
    pub serial: Serial,
    /// The socket QMP is spoken on, which its buttons and cables are worked
    /// over (`crate::monitor`).
    pub monitor: PathBuf,
    /// Its disks, the one it starts from first.
    pub disks: Vec<Disk>,
    /// Its network cards. QEMU calls each `card<n>` by its place here,
    /// which is how a cable is pulled.
    pub cards: Vec<Card>,
    /// Files its firmware hands it, each under `opt/de.ts13.atomos/`.
    pub handed: Vec<Handed>,
    /// systemd's credentials its firmware hands it (SMBIOS type 11).
    pub credentials: Vec<Credential>,
    /// Its virtio-serial ports: lines to a program inside it.
    pub ports: Vec<Port>,
    /// Its screen.
    pub display: Display,
    /// The monitors on its virtio GPU's heads, told it over the bus QEMU's
    /// D-Bus display joins ([`Monitors`]); none where the GPU makes its one
    /// monitor up itself -- 1280 by 800 pixels at 100 an inch, QEMU's EDID
    /// where no display tells it a size -- and QEMU joins no bus.
    pub monitors: Option<Monitors>,
    /// Its sound card.
    pub sound: Sound,
    /// Where its programs keep their coverage counters, where it is
    /// measured.
    pub measurement: Option<Measurement>,
}

/// Where a measured machine's programs keep their coverage counters
/// (roadmap M0.101): a file of this host's, given the machine as persistent
/// memory -- a virtio-pmem device over the file mapped shared -- which the
/// machine mounts with direct access (DAX). A program built for measuring
/// maps its counters from a file there as it starts (LLVM's continuous
/// mode), so each count it makes is in this host's file the moment it is
/// made: a machine ended by `SIGKILL`, reset, or cut off from its power
/// loses none. The file holds an ext4 file system without a journal, made
/// on this host, whose metadata the machine writes synchronously, so that a
/// file it made is in the file system read here afterwards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Measurement {
    /// The file.
    pub file: PathBuf,
    /// Its size, in mebibytes: as much of the machine's memory map as the
    /// file takes, all of it.
    pub size: NonZeroU64,
}

/// How a machine's processors are given it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Accelerator {
    /// By KVM, as the processors of the machine running it.
    Kvm,
    /// Emulated on QEMU's virtual clock (`icount`), which leaps to the
    /// next timer whenever the machine idles (measurement 0061), on one
    /// host thread, which `icount` needs.
    Emulated,
}

/// The processor a machine has. Everything atomos compiles assumes its
/// baseline, x86-64-v3 (decision 0301), which QEMU's default processor,
/// `qemu64`, does not have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Processor {
    /// The newest the accelerator gives: KVM's `host`, the processor of the
    /// machine running it, or the emulator's `max`, every feature QEMU
    /// emulates -- how most machines atomos runs on are newer than its
    /// baseline, and how a path chosen for a newer processor is taken.
    Newest,
    /// One of QEMU's named models, as `atomos_hardware::level::Level::oldest_model`
    /// names the oldest processor of a level -- how a machine of the oldest
    /// processor atomos supports is made. Emulated, an instruction the
    /// model lacks faults as on the hardware. Under KVM the VEX-encoded
    /// vector instructions (AVX, AVX2, FMA, F16C) fault, their state never
    /// enabled for the guest, while BMI1, BMI2, LZCNT and MOVBE run, as KVM
    /// cannot take an instruction away. LZCNT and TZCNT fault nowhere: a
    /// processor without them runs BSR and BSF in their place.
    Model(&'static str),
}

/// An extension of x86-64's instruction set a machine can be given without
/// ([`Machine::withheld`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Extension {
    /// Intel's SHA extensions, SHA-1 and SHA-256 in instructions of their
    /// own (SHA-NI), which AMD's processors have since Zen.
    Sha,
}

impl Extension {
    /// Its name among QEMU's processor features.
    #[must_use]
    pub fn feature(self) -> &'static str {
        match self {
            Self::Sha => "sha-ni",
        }
    }
}

/// Whether a machine is taken for a virtual machine or for hardware.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Identity {
    /// As QEMU makes it: its processor and firmware say a hypervisor runs
    /// it.
    Virtual,
    /// A bench of atomos's: a machine systemd takes for hardware -- the
    /// processor's flag that says a hypervisor runs it off, the firmware's
    /// BIOS table, [`bench_table`], given whole from `table`, since QEMU's
    /// and OVMF's own both set the bit that says "virtual machine", and its
    /// system table naming the bench -- with a hardware watchdog, as a
    /// chipset has: Intel's 6300ESB, which resets the machine when nobody
    /// pings it. How what runs on hardware alone (`smartd`) is tested.
    Bench {
        /// Where [`bench_table`] is written.
        table: PathBuf,
    },
}

/// What a reboot a machine asks for does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reboot {
    /// It starts again, as a PC does.
    Restarts,
    /// QEMU ends -- unless asked over QMP to start it again in place
    /// (`crate::monitor::reboots_in_place`): a machine under `atomos test`,
    /// which ends with a test.
    Ends,
}

/// Whether a machine's processors run once QEMU has made it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    /// From its firmware's first instruction on, as a PC switched on.
    Running,
    /// Held before its first instruction, every device made, until QMP's
    /// `cont`: what proves QEMU takes a description with nothing to boot,
    /// and what a device is attached to before anything runs.
    Held,
}

/// A moment of the calendar in UTC, to the second, as a machine's
/// real-time clock is set to it and QEMU's `-rtc base=` takes it:
/// `2026-12-18T09:00:00`. A day its month has, a time its day has -- no
/// leap second, which the clock cannot hold -- in a year from 1970 on,
/// since QEMU counts the clock from the Unix epoch.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Moment(String);

impl Moment {
    /// The moment as QEMU is told it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for Moment {
    type Err = Error;

    fn from_str(moment: &str) -> Result<Self, Error> {
        let refused = || Error::Moment {
            moment: moment.to_owned(),
        };
        let bytes = moment.as_bytes();
        if bytes.len() != 19
            || [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':')]
                .iter()
                .any(|&(at, separator)| bytes[at] != separator)
        {
            return Err(refused());
        }
        let number = |at: usize, digits: usize| {
            bytes[at..at + digits]
                .iter()
                .try_fold(0_u32, |number, byte| {
                    byte.is_ascii_digit()
                        .then(|| number * 10 + u32::from(byte - b'0'))
                })
                .ok_or_else(refused)
        };
        let (year, month, day) = (number(0, 4)?, number(5, 2)?, number(8, 2)?);
        let (hour, minute, second) = (number(11, 2)?, number(14, 2)?, number(17, 2)?);
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let days = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => return Err(refused()),
        };
        if year < 1970 || !(1..=days).contains(&day) || hour > 23 || minute > 59 || second > 59 {
            return Err(refused());
        }
        Ok(Self(moment.to_owned()))
    }
}

impl std::fmt::Display for Moment {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A machine's serial line: what it says is kept in `log`, a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Serial {
    /// Only kept.
    Logged {
        /// The file.
        log: PathBuf,
    },
    /// Kept, and on a Unix socket as well: what the machine says goes to
    /// whoever is on its other end too, and what they write is typed at
    /// it.
    Socket {
        /// The socket.
        socket: PathBuf,
        /// The file.
        log: PathBuf,
        /// Whether QEMU makes the socket and listens on it -- for a test
        /// that types at the machine -- or connects to one somebody else
        /// listens on, and again each second its other end is gone or not
        /// there yet -- the line a supervisor holds that a machine
        /// outlives.
        listens: bool,
    },
}

/// A disk of a machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disk {
    /// The file it is, or the directory.
    pub file: PathBuf,
    /// What the file holds.
    pub format: Format,
    /// The bus it is on.
    pub bus: Bus,
    /// The slot it is bound to, on virtio or `NVMe`: where a machine that
    /// keeps its hardware had it. None puts it in the first slot free.
    pub slot: Option<u8>,
    /// The serial number it answers with, by which a machine's settings
    /// name a disk; QEMU's none where there is none.
    pub serial: Option<SerialNumber>,
    /// Whether what the machine writes to it is kept.
    pub written: Written,
    /// Its place in the firmware's order of what to start from: `0` is
    /// first. None leaves the order to the firmware's variables.
    pub boot_order: Option<u16>,
    /// The logical block it answers in, in bytes, as QEMU's
    /// `logical_block_size` takes it -- its physical block the same: the
    /// sector the kernel reads and writes it in and a partition table on it
    /// is laid out in. [`BLOCK`], or 4096 for a disk of native 4 KiB sectors
    /// (Advanced Format 4Kn).
    pub block: u32,
}

/// The logical block a disk answers in when nobody says another: 512
/// bytes, as most disks answer -- QEMU's own, and the only one its SATA
/// disks and the FAT it serves a directory as have.
pub const BLOCK: u32 = 512;

/// What a disk's file holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// A qcow2 image -- an overlay's image beneath it is QEMU's backing
    /// file, opened read-only.
    Qcow2,
    /// Raw bytes.
    Raw,
    /// A directory, which QEMU serves as a disk with one FAT file system --
    /// written back to it where what the machine writes is kept: an EFI
    /// System Partition with nothing on the host to make the file system.
    Directory,
}

/// The bus a disk is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bus {
    /// virtio, a PCI device of its own.
    Virtio,
    /// A port of the chipset's AHCI controller, which answers SMART as an
    /// ATA disk does.
    Sata,
    /// An `NVMe` controller of its own with the file as its namespace,
    /// which answers for its health as `NVMe` does.
    Nvme,
    /// A USB stick: QEMU's mass-storage device on a port of the machine's
    /// xHCI controller, whose disk the kernel counts only once its USB and
    /// SCSI drivers have found it, as a real stick's.
    Usb,
}

/// Whether what a machine writes to a disk is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Written {
    /// Written to the file, as a machine's disk is.
    Kept,
    /// Written to a file of QEMU's that it throws away: the file is never
    /// written.
    Discarded,
}

/// The serial number a disk answers with: 1 to [`SERIAL_NUMBER_LENGTH`]
/// printable ASCII characters and no space -- what virtio, ATA and `NVMe`
/// each carry whole, and what none of them pads or a name made of it
/// changes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SerialNumber(String);

impl SerialNumber {
    /// The number as the disk answers with it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for SerialNumber {
    type Err = Error;

    fn from_str(serial: &str) -> Result<Self, Error> {
        if (1..=SERIAL_NUMBER_LENGTH).contains(&serial.len())
            && serial.bytes().all(|byte| byte.is_ascii_graphic())
        {
            Ok(Self(serial.to_owned()))
        } else {
            Err(Error::SerialNumber {
                serial: serial.to_owned(),
            })
        }
    }
}

/// A network card of a machine, with a speed and a duplex, as a real card
/// has: a bond in LACP aggregates no link that cannot say either.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Card {
    /// Its hardware address.
    pub address: HardwareAddress,
    /// The slot it is bound to, where the machine's configuration binds a
    /// network to it by its slot (Q-119): `0x10` is `pci-0000:00:10.0`.
    pub slot: Option<u8>,
    /// What it is plugged into.
    pub network: Network,
    /// Where every frame through it is kept, where one is looked at.
    pub capture: Option<Capture>,
}

/// An Ethernet card's hardware address, written as the settings write one:
/// six pairs of lowercase hexadecimal digits, separated by colons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HardwareAddress(pub [u8; 6]);

impl FromStr for HardwareAddress {
    type Err = Error;

    fn from_str(address: &str) -> Result<Self, Error> {
        let refused = || Error::HardwareAddress {
            address: address.to_owned(),
        };
        let digit = |byte: u8| match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            _ => None,
        };
        let mut octets = [0; 6];
        let mut pairs = address.split(':');
        for octet in &mut octets {
            let pair = pairs.next().ok_or_else(refused)?;
            let &[high, low] = pair.as_bytes() else {
                return Err(refused());
            };
            *octet = digit(high)
                .zip(digit(low))
                .map(|(high, low)| high << 4 | low)
                .ok_or_else(refused)?;
        }
        if pairs.next().is_some() {
            return Err(refused());
        }
        Ok(Self(octets))
    }
}

impl std::fmt::Display for HardwareAddress {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let pairs: Vec<String> = self.0.iter().map(|octet| hex::encode([*octet])).collect();
        formatter.write_str(&pairs.join(":"))
    }
}

/// What a card is plugged into.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Network {
    /// One end of a wire between two machines: a Unix stream socket, which
    /// the end that `listens` makes and the other connects to.
    Stream {
        /// The socket.
        socket: PathBuf,
        /// Whether this end makes it.
        listens: bool,
    },
    /// A port of a switch or a provider: frames are datagrams sent from the
    /// card's own Unix socket, `local`, which QEMU binds, to `remote`.
    Datagram {
        /// The card's end, which QEMU binds.
        local: PathBuf,
        /// Where it sends.
        remote: PathBuf,
    },
    /// QEMU's user-mode network, IPv4 alone, a way out through this host's
    /// sockets, with ports of this host's loopback forwarded to the
    /// machine's.
    User {
        /// The ports forwarded.
        forwards: Vec<Forward>,
        /// Where the machine stands on it with an address of its own: a
        /// machine that provides a network of its own range on the card,
        /// and takes no address from QEMU's DHCP. QEMU stands for that
        /// address's network then, and the ports go to that address. None:
        /// QEMU's own 10.0.2.0/24, and the address its DHCP hands out.
        address: Option<StaticAddress>,
    },
}

/// A machine's own address on QEMU's user-mode network, in its network of
/// `prefix` bits, which QEMU stands for in place of its own
/// ([`Network::User`]).
///
/// Only one QEMU can stand for beside it. QEMU places itself in the network
/// as its historic 10.0.2.0/24 had it -- its gateway at the host part
/// 0.0.2.2, its resolver at 0.0.2.3, its DHCP from 0.0.2.15, each masked to
/// the network's host bits (QEMU's `net/slirp.c`): the network's second,
/// third and sixteenth address from 23 bits on. So a network of 8 to 27
/// bits, where the sixteenth is no broadcast; and the address of a host of
/// it that is neither of QEMU's own, nor the network's first or last.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticAddress {
    /// The machine's address.
    address: std::net::Ipv4Addr,
    /// How long its network's prefix is.
    prefix: u8,
}

impl StaticAddress {
    /// `address`, in its network of `prefix` bits; none where QEMU cannot
    /// stand for that network beside it (above).
    #[must_use]
    pub fn new(address: std::net::Ipv4Addr, prefix: u8) -> Option<Self> {
        if !(8..=27).contains(&prefix) {
            return None;
        }
        let hosts = u32::MAX >> prefix;
        let host = u32::from(address) & hosts;
        let taken = [0, hosts, 0x0202 & hosts, 0x0203 & hosts];
        (!taken.contains(&host)).then_some(Self { address, prefix })
    }

    /// The machine's address.
    #[must_use]
    pub fn address(self) -> std::net::Ipv4Addr {
        self.address
    }

    /// Its network, as QEMU is told it: `<first address>/<prefix>`.
    #[must_use]
    pub fn network(self) -> String {
        let mask = u32::MAX << (32 - u32::from(self.prefix));
        format!(
            "{}/{}",
            std::net::Ipv4Addr::from(u32::from(self.address) & mask),
            self.prefix
        )
    }
}

/// A TCP port of this host's loopback, `127.0.0.1`, forwarded to one of the
/// machine's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Forward {
    /// The host's port.
    pub host: u16,
    /// The machine's.
    pub guest: u16,
}

/// Every frame through a card kept, in pcap's format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capture {
    /// The file.
    pub file: PathBuf,
    /// How many of each frame's first bytes are kept.
    pub length: usize,
}

/// A file a machine's firmware hands it through QEMU's firmware
/// configuration device: `/sys/firmware/qemu_fw_cfg/by_name/opt/de.ts13.atomos/<name>/raw`
/// inside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handed {
    /// The name it is found under.
    pub name: String,
    /// The file.
    pub file: PathBuf,
}

/// A credential of systemd's, which it imports at boot from SMBIOS type 11
/// -- or from QEMU's firmware configuration, where its sysfs is there by
/// then -- and keeps under `/run/credentials/@system`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credential {
    /// From a file whose content is `io.systemd.credential:<name>=<value>`:
    /// how a secret is handed, never on QEMU's command line, which every
    /// user of the machine running it can read.
    File(PathBuf),
    /// Its value on the command line.
    Value {
        /// Its name.
        name: String,
        /// Its value.
        value: String,
    },
    /// Its value on the command line, handed through QEMU's firmware
    /// configuration device under `opt/io.systemd.credentials/<name>`: a
    /// hypervisor's other road to systemd, beside SMBIOS (decision 0337).
    Configured {
        /// Its name.
        name: String,
        /// Its value.
        value: String,
    },
}

impl Credential {
    /// A secret handed as a credential is ([`Credential::File`]):
    /// `io.systemd.credential:<name>=<value>` written into `file`, made new
    /// and read by this user alone, and only its path on QEMU's command
    /// line.
    ///
    /// # Errors
    ///
    /// The file cannot be made -- it is there already -- or written.
    pub fn kept(file: &Path, name: &str, value: &str) -> Result<Self, std::io::Error> {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(file)?
            .write_all(format!("io.systemd.credential:{name}={value}").as_bytes())?;
        Ok(Self::File(file.to_owned()))
    }
}

/// A virtio-serial port of a machine: `/dev/virtio-ports/<name>` inside it,
/// a socket QEMU listens on outside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Port {
    /// Its name.
    pub name: String,
    /// The socket.
    pub socket: PathBuf,
}

/// A machine's screen. Nothing of it is shown on this host: what a person
/// would see is asked over QMP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Display {
    /// None.
    None,
    /// QEMU's standard VGA card, which the kernel drives by `bochs-drm`.
    Vga,
    /// A virtio GPU with a VGA card's interface for the firmware
    /// (`virtio-vga`), which the kernel drives by `virtio_gpu`: a mode set
    /// scans out a buffer of the guest's own, and clears none.
    VirtioVga,
}

impl Display {
    /// The device QEMU is told to plug in for it, where there is one.
    #[must_use]
    pub fn device(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Vga => Some("VGA"),
            Self::VirtioVga => Some("virtio-vga"),
        }
    }
}

impl Display {
    /// The adapter of a machine something shows on the screen of, where
    /// `shows` says something does -- a kiosk's page, a desktop's sessions
    /// -- and none for one nothing shows on: chosen here once, for `atomos
    /// test` and the acceptance tests alike, so that a machine's screen is
    /// asked of the same card wherever it is tested.
    #[must_use]
    pub const fn for_screen(shows: bool) -> Self {
        if shows { Self::Vga } else { Self::None }
    }
}

/// The most heads a virtio GPU has, `VIRTIO_GPU_MAX_SCANOUTS` of the
/// virtio specification (1.3, 5.7.4): as many monitors as a machine can be
/// given.
pub const HEADS: usize = 16;

/// A monitor on a head of a machine's virtio GPU: what a person's monitor
/// tells its computer, said to QEMU, which makes the monitor's EDID of it
/// -- its mode the EDID's preferred timing, its size the EDID's -- and
/// tells the GPU's driver the head's size, as it does for a window of a
/// display of its own on a person's desktop (`virtio_gpu_ui_info`,
/// QEMU 10.0). What a compositor chooses for the monitor -- its mode, its
/// scale from the density -- it chooses from these, as from a real
/// monitor's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Monitor {
    /// The pixels across and down of its mode.
    pub pixels: (u32, u32),
    /// The size of its picture, in millimetres across and down: the
    /// kernel reads it from the EDID to the centimetre (`width_cm`), so a
    /// size in whole centimetres is told it whole.
    pub millimetres: (u16, u16),
}

/// The monitors on a machine's virtio GPU, and the bus they are told it
/// over. QEMU has no option for a monitor's size: its D-Bus display joins
/// the bus at [`Monitors::bus`] (`-display dbus,addr=`), and each monitor
/// is told it there, `org.qemu.Display1.Console.SetUIInfo` of the console
/// of its head, by the side that starts QEMU -- before the machine runs,
/// so that its firmware and its kernel find each monitor as it is: a
/// machine with monitors is held before its first instruction whatever
/// its [`Start`] says ([`Machine::arguments`]), and the side that starts
/// it lets it run once they are told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Monitors {
    /// The bus's socket, below the machine's directory, as every socket of
    /// the machine's is: served by the side that starts QEMU.
    pub bus: PathBuf,
    /// One monitor a head, in the heads' order: the GPU is made with as
    /// many heads (`max_outputs`), from one to [`HEADS`].
    pub plugged: Vec<Monitor>,
}

/// A machine's sound card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sound {
    /// None.
    None,
    /// An Intel HD Audio controller of the ICH9's, as a PC's chipset has,
    /// with a codec of a line out and a line in on it (`hda-duplex`).
    /// Played into QEMU's audio backend `none`, which takes what is
    /// played and records silence, each at the pace of the host's clock
    /// -- the timing of a card, and nothing of the host's own sound.
    Hda,
    /// [`Self::Hda`], and a port of an xHCI controller that a USB sound card
    /// is plugged into and pulled out of while the machine runs
    /// ([`crate::monitor::Qmp::usb_sound_card`]), played into the same backend: a
    /// headset or a monitor's speakers, as a person plugs them in.
    HdaAndUsbPort,
}

impl Machine {
    /// Its virtio-serial port called `name`, where it has one.
    #[must_use]
    pub fn port(&self, name: &str) -> Option<&Port> {
        self.ports.iter().find(|port| port.name == name)
    }
}

/// The BIOS table of a bench, SMBIOS's type 0 as 2.4 lays it out: its three
/// strings -- atomos, bench, a date -- the segment it starts at, no
/// characteristics but "not supported", and of the extension's bits UEFI's
/// alone, and so not the one that says "virtual machine".
#[must_use]
pub fn bench_table() -> Vec<u8> {
    let mut table = vec![0, 0x18, 0, 0, 1, 2, 0x00, 0xe8, 3, 0];
    table.extend(0x08_u64.to_le_bytes());
    table.extend([0x00, 0x08, 0xff, 0xff, 0xff, 0xff]);
    table.extend(b"atomos\x00bench\x0001/01/2026\x00\x00");
    table
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::num::{NonZeroU32, NonZeroU64};
    use std::path::{Path, PathBuf};

    use proptest::prelude::*;

    use super::arguments::quoted;
    use super::{
        Accelerator, BLOCK, Bus, Capture, Card, Credential, DISPLAY_SLOT, Device, Disk, Display,
        Error, Extension, FIRST_SLOT, Format, Forward, HEADS, Handed, HardwareAddress, Identity,
        LAST_SLOT, Machine, Moment, Monitor, Monitors, Network, Place, Port, Processor, Reboot,
        SATA_PORTS, SERIAL_NUMBER_LENGTH, Serial, SerialNumber, Sound, Start, StaticAddress,
        TESTD_PORT, USB_PORTS, Written, bench_table,
    };
    use crate::tpm::Tpm;

    #[test]
    fn a_secret_is_kept_in_a_file_of_this_user_s_alone_and_only_its_path_handed() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("setup.credential");
        let kept = Credential::kept(&file, "atomos.test.setup", "a secret").expect("kept");
        assert_eq!(kept, Credential::File(file.clone()));
        assert_eq!(
            std::fs::read_to_string(&file).expect("read"),
            "io.systemd.credential:atomos.test.setup=a secret"
        );
        assert_eq!(
            std::fs::metadata(&file)
                .expect("its mode")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        // Made new: one there already is no file it writes over.
        assert!(Credential::kept(&file, "atomos.test.setup", "another").is_err());
        assert_eq!(
            std::fs::read_to_string(&file).expect("read"),
            "io.systemd.credential:atomos.test.setup=a secret"
        );
    }

    /// A machine with nothing but what every machine has, its files in
    /// `/run/m`.
    fn bare() -> Machine {
        Machine {
            accelerator: Accelerator::Kvm,
            processor: Processor::Newest,
            withheld: Vec::new(),
            processors: NonZeroU32::MIN,
            memory: NonZeroU64::new(1024).expect("not zero"),
            identity: Identity::Virtual,
            reboot: Reboot::Restarts,
            start: Start::Running,
            clock: None,
            directory: PathBuf::from("/run/m"),
            variables: PathBuf::from("/run/m/vars.fd"),
            tpm: Some(Tpm::named(Path::new("/run/m"), "tpm").expect("a name")),
            serial: Serial::Logged {
                log: PathBuf::from("/run/m/serial.log"),
            },
            monitor: PathBuf::from("/run/m/qmp.sock"),
            disks: Vec::new(),
            cards: Vec::new(),
            handed: Vec::new(),
            credentials: Vec::new(),
            ports: Vec::new(),
            display: Display::None,
            monitors: None,
            sound: Sound::None,
            measurement: None,
        }
    }

    fn disk(file: &str, bus: Bus) -> Disk {
        Disk {
            file: PathBuf::from(file),
            format: Format::Raw,
            bus,
            slot: None,
            serial: None,
            written: Written::Kept,
            boot_order: None,
            block: BLOCK,
        }
    }

    fn serial(number: &str) -> SerialNumber {
        number.parse().expect("a serial number")
    }

    fn moment(written: &str) -> Moment {
        written.parse().expect("a moment")
    }

    fn address(written: &str) -> HardwareAddress {
        written.parse().expect("a hardware address")
    }

    fn card(written: &str, slot: Option<u8>) -> Card {
        Card {
            address: address(written),
            slot,
            network: Network::User {
                forwards: Vec::new(),
                address: None,
            },
            capture: None,
        }
    }

    /// What `arguments` says, one string.
    fn told(machine: &Machine) -> String {
        machine.arguments().expect("told").join(" ")
    }

    #[test]
    fn a_bare_machine_is_a_secure_boot_pc_with_its_tpm_and_nothing_of_qemu_s_own() {
        let machine = bare();
        let told = told(&machine);
        assert_eq!(
            told,
            "-accel kvm -cpu host -smp 1 -m 1024 -machine q35,smm=on -global \
             driver=cfi.pflash01,property=secure,value=on -global ICH9-LPC.disable_s3=0 -drive \
             if=pflash,format=raw,unit=0,readonly=on,file.driver=file,\
             file.filename=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd -drive \
             if=pflash,format=raw,unit=1,file.driver=file,file.filename=/run/m/vars.fd \
             -sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny \
             -nodefaults -no-user-config -display none -chardev \
             file,id=serial,path=/run/m/serial.log -serial chardev:serial -chardev \
             socket,id=monitor,path=qmp.sock,server=on,wait=off -mon \
             chardev=monitor,mode=control -chardev socket,id=tpm,path=tpm.sock -tpmdev \
             emulator,id=tpm0,chardev=tpm -device tpm-crb,tpmdev=tpm0"
        );
        // The firmware built for Secure Boot, and no other (decision 0063).
        assert!(crate::SECURE_FIRMWARE.ends_with(".secboot.fd"));
        // A reboot starts it again, as a PC's does; its processors run.
        assert!(
            !told.contains("-no-reboot") && !told.contains(" -S "),
            "{told}"
        );
        assert_eq!(
            machine.slots().expect("placed"),
            super::Slots {
                disks: Vec::new(),
                cards: Vec::new(),
                ports: None,
                watchdog: None,
                display: None,
                sound: None,
                measurement: None,
                usb: None,
            }
        );
    }

    /// Verifies: STD-SEC-46. The one QEMU atomos starts outside this
    /// description (ci/qemu-command-lines.tsv) is told the same filter,
    /// word for word. Oracle: the script's own line.
    #[test]
    fn the_cloud_rehearsal_s_qemu_is_under_the_same_system_call_filter() {
        let script = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ci/cloud-machine.sh"),
        )
        .expect("the cloud machine's script");
        assert!(
            script.contains(&format!(
                "qemu-system-x86_64 \\\n            -sandbox {} \\\n",
                super::SANDBOX
            )),
            "{script}"
        );
    }

    #[test]
    fn a_measured_machine_is_given_its_share_as_persistent_memory_where_no_device_moves() {
        let measured = |machine: Machine| Machine {
            measurement: Some(super::Measurement {
                file: PathBuf::from("/run/m,1/measurement.ext4"),
                size: NonZeroU64::new(128).expect("not zero"),
            }),
            ..machine
        };
        // The memory the machine is given, and room beyond it for the share
        // alone; the share mapped from the file shared, in the highest slot
        // free.
        let told = told(&measured(bare()));
        assert!(
            told.contains(" -m size=1024M,slots=1,maxmem=1152M "),
            "{told}"
        );
        assert!(
            told.ends_with(&format!(
                "-object memory-backend-file,id=measurement,share=on,\
                 mem-path=/run/m,,1/measurement.ext4,size=128M -device \
                 virtio-pmem-pci,memdev=measurement,id=measurement,addr={LAST_SLOT:#04x}"
            )),
            "{told}"
        );
        // Below the ports' controller, a bench's watchdog and a sound card,
        // which keep their slots, as the disks and the cards keep theirs.
        let bench = Machine {
            identity: Identity::Bench {
                table: PathBuf::from("/run/m/bios.smbios"),
            },
            ports: vec![Port {
                name: TESTD_PORT.to_owned(),
                socket: PathBuf::from("/run/m/testd.sock"),
            }],
            disks: vec![disk("/run/m/disk.raw", Bus::Virtio)],
            cards: vec![card("52:54:00:00:00:01", None)],
            sound: Sound::Hda,
            ..bare()
        };
        let unmeasured = bench.slots().expect("placed");
        let placed = measured(bench).slots().expect("placed");
        assert_eq!(placed.sound, Some(LAST_SLOT - 2));
        assert_eq!(placed.measurement, Some(LAST_SLOT - 3));
        assert_eq!(
            super::Slots {
                measurement: None,
                ..placed
            },
            unmeasured
        );
        // And with no slot left, said by its name.
        let full = measured(Machine {
            cards: (0..=LAST_SLOT - FIRST_SLOT)
                .map(|index| card(&format!("52:54:00:00:00:{index:02x}"), None))
                .collect(),
            ..bare()
        });
        assert_eq!(
            full.arguments(),
            Err(Error::Full {
                device: Device::Measurement
            })
        );
        assert_eq!(Device::Measurement.to_string(), "its measurement's share");
    }

    #[test]
    fn a_machine_without_a_tpm_is_told_of_none() {
        // What a machine does where its TPM is gone: QEMU is told of no
        // emulator and no TPM device, and of everything else as it was.
        let with = told(&bare());
        let without = told(&Machine {
            tpm: None,
            ..bare()
        });
        assert_eq!(
            format!(
                "{without} -chardev socket,id=tpm,path=tpm.sock -tpmdev \
                 emulator,id=tpm0,chardev=tpm -device tpm-crb,tpmdev=tpm0"
            ),
            with
        );
        assert!(!without.contains("tpm"), "{without}");
    }

    #[test]
    fn an_emulated_bench_held_and_ending_at_its_reboot_says_each_once() {
        let machine = Machine {
            accelerator: Accelerator::Emulated,
            processors: NonZeroU32::new(4).expect("not zero"),
            identity: Identity::Bench {
                table: PathBuf::from("/run/m,1/bios.smbios"),
            },
            reboot: Reboot::Ends,
            start: Start::Held,
            clock: Some(moment("2026-12-18T09:00:00")),
            ..bare()
        };
        let emulated = told(&machine);
        assert!(
            emulated.starts_with(
                "-accel tcg,thread=single -icount shift=auto,sleep=off -cpu max,hypervisor=off \
                 -smp 4 "
            ),
            "{emulated}"
        );
        // One processor said, never a second that overrides the first.
        assert_eq!(emulated.matches("-cpu ").count(), 1, "{emulated}");
        assert!(
            emulated.contains(
                "-display none -S -no-reboot -rtc base=2026-12-18T09:00:00 -smbios \
                 file=/run/m,,1/bios.smbios -smbios \
                 type=1,manufacturer=atomos,product=bench,version=1 "
            ),
            "{emulated}"
        );
        // Its watchdog where no disk or card goes.
        assert!(
            emulated.ends_with(&format!("-device i6300esb,addr={LAST_SLOT:#04x}")),
            "{emulated}"
        );
        let kvm = Machine {
            accelerator: Accelerator::Kvm,
            ..machine.clone()
        };
        assert!(told(&kvm).starts_with("-accel kvm -cpu host,hypervisor=off "));
        // A named model, as the oldest processor atomos supports is made,
        // emulated and under KVM: the model, the one processor said.
        for (accelerator, told_as) in [
            (
                Accelerator::Emulated,
                "-accel tcg,thread=single -icount shift=auto,sleep=off -cpu Haswell-v2,hypervisor=off ",
            ),
            (
                Accelerator::Kvm,
                "-accel kvm -cpu Haswell-v2,hypervisor=off ",
            ),
        ] {
            let oldest = told(&Machine {
                accelerator,
                processor: Processor::Model("Haswell-v2"),
                ..machine.clone()
            });
            assert!(oldest.starts_with(told_as), "{oldest}");
            assert_eq!(oldest.matches("-cpu ").count(), 1, "{oldest}");
        }
    }

    #[test]
    fn a_processor_given_without_its_sha_extensions_is_told_so_after_its_model() {
        // QEMU's own name for the feature: a model given with it off is
        // the processor without SHA-NI, whatever the host has.
        let without = Machine {
            withheld: vec![Extension::Sha],
            ..bare()
        };
        assert!(
            told(&without).starts_with("-accel kvm -cpu host,sha-ni=off -smp 1 "),
            "{}",
            told(&without)
        );
        let emulated_bench = Machine {
            accelerator: Accelerator::Emulated,
            identity: Identity::Bench {
                table: PathBuf::from("/run/m/bios.smbios"),
            },
            ..without
        };
        assert!(
            told(&emulated_bench).contains(" -cpu max,hypervisor=off,sha-ni=off -smp 1 "),
            "{}",
            told(&emulated_bench)
        );
    }

    #[test]
    fn a_serial_line_on_a_socket_is_listened_on_or_connected_to_again_with_its_log() {
        let line = |listens| Machine {
            serial: Serial::Socket {
                socket: PathBuf::from("/run/m/m,1/serial.sock"),
                log: PathBuf::from("/run/m,1/serial.log"),
                listens,
            },
            ..bare()
        };
        // The socket by its name in the machine's directory, the log by its
        // path.
        assert!(told(&line(true)).contains(
            "-chardev socket,id=serial,path=m,,1/serial.sock,server=on,wait=off,\
             logfile=/run/m,,1/serial.log -serial chardev:serial"
        ));
        assert!(told(&line(false)).contains(
            "-chardev socket,id=serial,path=m,,1/serial.sock,server=off,\
             reconnect-ms=1000,logfile=/run/m,,1/serial.log -serial chardev:serial"
        ));
    }

    #[test]
    fn every_kind_of_disk_is_told_on_its_bus_in_its_place_by_structured_options() {
        let machine = Machine {
            disks: vec![
                Disk {
                    format: Format::Qcow2,
                    written: Written::Discarded,
                    boot_order: Some(0),
                    ..disk("/run/m,1/disk.qcow2", Bus::Virtio)
                },
                Disk {
                    format: Format::Directory,
                    ..disk("/run/m:2/esp", Bus::Sata)
                },
                Disk {
                    serial: Some(serial("ATOMOS-SATA-2")),
                    ..disk("/run/m/sata.raw", Bus::Sata)
                },
                Disk {
                    serial: Some(serial("ATOMOS,NVME")),
                    block: 4096,
                    ..disk("/run/m/nvme.raw", Bus::Nvme)
                },
                Disk {
                    block: 4096,
                    ..disk("/run/m/member.raw", Bus::Virtio)
                },
            ],
            ..bare()
        };
        let discarded = Machine {
            disks: vec![Disk {
                format: Format::Directory,
                written: Written::Discarded,
                ..disk("/run/m/esp", Bus::Sata)
            }],
            ..bare()
        };
        // Read-only beneath what QEMU throws away, which refuses `rw`.
        assert!(told(&discarded).contains(
            "-drive if=none,id=disk0,format=raw,snapshot=on,file.driver=vvfat,\
             file.dir=/run/m/esp -device ide-hd,drive=disk0,bus=ide.0"
        ));
        assert_eq!(
            machine.slots().expect("placed").disks,
            [
                Place::Virtio(FIRST_SLOT),
                Place::Sata(0),
                Place::Sata(1),
                Place::Nvme(FIRST_SLOT + 1),
                Place::Virtio(FIRST_SLOT + 2),
            ]
        );
        let told = told(&machine);
        for expected in [
            // Never written: what the machine writes QEMU throws away. And
            // first in the firmware's order of what to start from.
            "-drive if=none,id=disk0,format=qcow2,snapshot=on,file.driver=file,\
             file.filename=/run/m,,1/disk.qcow2 -device \
             virtio-blk-pci,drive=disk0,addr=0x02,bootindex=0",
            // The directory whole, a `:` in it and all: no `fat:` parsed.
            "-drive if=none,id=disk1,format=raw,file.driver=vvfat,file.dir=/run/m:2/esp,\
             file.rw=on -device ide-hd,drive=disk1,bus=ide.0",
            "-drive if=none,id=disk2,format=raw,file.driver=file,file.filename=/run/m/sata.raw \
             -device ide-hd,drive=disk2,bus=ide.1,serial=ATOMOS-SATA-2",
            // Of 4096-byte sectors, physical and logical: a 4Kn disk.
            "-drive if=none,id=disk3,format=raw,file.driver=file,file.filename=/run/m/nvme.raw \
             -device nvme,drive=disk3,addr=0x03,serial=ATOMOS,,NVME,logical_block_size=4096,\
             physical_block_size=4096 ",
            "-drive if=none,id=disk4,format=raw,file.driver=file,\
             file.filename=/run/m/member.raw -device virtio-blk-pci,drive=disk4,addr=0x04,\
             logical_block_size=4096,physical_block_size=4096",
        ] {
            assert!(told.contains(expected), "{expected}\nin {told}");
        }
        assert_eq!(
            machine
                .slots()
                .expect("placed")
                .disks
                .into_iter()
                .map(Place::slot)
                .collect::<Vec<_>>(),
            [Some(0x02), None, None, Some(0x03), Some(0x04)]
        );
    }

    #[test]
    fn the_disks_go_first_in_their_order_and_the_cards_after_them() {
        let machine = Machine {
            disks: vec![
                disk("/run/m/disk", Bus::Virtio),
                disk("/run/m/member", Bus::Virtio),
            ],
            cards: vec![
                card("52:54:00:00:00:01", None),
                card("52:54:00:00:00:02", Some(FIRST_SLOT)),
                card("52:54:00:00:00:03", None),
            ],
            ..bare()
        };
        let slots = machine.slots().expect("placed");
        // The bound card keeps its slot; the disks take the first free, the
        // other cards the next.
        assert_eq!(slots.disks, [Place::Virtio(0x03), Place::Virtio(0x04)]);
        assert_eq!(slots.cards, [0x05, FIRST_SLOT, 0x06]);
        // A card more moves no disk.
        let mut more = machine.clone();
        more.cards.push(card("52:54:00:00:00:04", None));
        assert_eq!(more.slots().expect("placed").disks, slots.disks);
        // A machine started from a SATA disk puts its cards first.
        let sata = Machine {
            disks: vec![disk("/run/m/esp", Bus::Sata)],
            cards: vec![card("52:54:00:00:00:01", None)],
            ..bare()
        };
        let slots = sata.slots().expect("placed");
        assert_eq!(
            (slots.disks, slots.cards),
            (vec![Place::Sata(0)], vec![FIRST_SLOT])
        );
    }

    #[test]
    fn a_disk_bound_to_a_slot_is_in_it_and_a_sata_disk_bound_to_one_is_refused() {
        let machine = Machine {
            disks: vec![
                disk("/run/m/disk", Bus::Virtio),
                Disk {
                    slot: Some(0x08),
                    serial: Some(serial("ATOMOS-NVME-1")),
                    ..disk("/run/m/nvme", Bus::Nvme)
                },
                Disk {
                    slot: Some(FIRST_SLOT),
                    ..disk("/run/m/member", Bus::Virtio)
                },
            ],
            cards: vec![card("52:54:00:00:00:01", None)],
            ..bare()
        };
        let slots = machine.slots().expect("placed");
        assert_eq!(
            slots.disks,
            [
                Place::Virtio(0x03),
                Place::Nvme(0x08),
                Place::Virtio(FIRST_SLOT)
            ]
        );
        assert_eq!(slots.cards, [0x04]);
        let sata = Machine {
            disks: vec![Disk {
                slot: Some(0x08),
                ..disk("/run/m/sata", Bus::Sata)
            }],
            ..bare()
        };
        let refused = sata.slots().expect_err("a port, not a slot");
        assert_eq!(
            refused,
            Error::Unslotted {
                disk: 0,
                slot: 0x08
            }
        );
        assert_eq!(
            refused.to_string(),
            "disk 0 is bound to slot 0x08, and a SATA disk or a USB stick is on a port of its \
             controller, in no slot"
        );
        let stick = Machine {
            disks: vec![Disk {
                slot: Some(0x09),
                ..disk("/run/m/stick", Bus::Usb)
            }],
            ..bare()
        };
        assert_eq!(
            stick.slots(),
            Err(Error::Unslotted {
                disk: 0,
                slot: 0x09
            })
        );
        // A disk and a card bound to one slot: the one bound first named
        // first, disks before cards.
        let shared = Machine {
            cards: vec![card("52:54:00:00:00:01", Some(0x08))],
            ..machine
        };
        assert_eq!(
            shared.slots(),
            Err(Error::Shared {
                first: Device::Disk(1),
                second: Device::Card(0),
                slot: 0x08
            })
        );
    }

    #[test]
    fn every_network_a_card_is_plugged_into_is_told_with_its_paths_quoted() {
        let network = |network: Network| network.told(Path::new("/run/m")).expect("told");
        assert_eq!(
            network(Network::Stream {
                socket: PathBuf::from("/run/m/m,1/wire0.sock"),
                listens: true,
            }),
            "stream,server=on,addr.type=unix,addr.path=m,,1/wire0.sock"
        );
        assert_eq!(
            network(Network::Stream {
                socket: PathBuf::from("/run/m/wire0.sock"),
                listens: false,
            }),
            "stream,server=off,addr.type=unix,addr.path=wire0.sock"
        );
        assert_eq!(
            network(Network::Datagram {
                local: PathBuf::from("/run/m/m,1/lan-0.card.sock"),
                remote: PathBuf::from("/run/m/m,1/lan-0.switch.sock"),
            }),
            "dgram,local.type=unix,local.path=m,,1/lan-0.card.sock,remote.type=unix,\
             remote.path=m,,1/lan-0.switch.sock"
        );
        assert_eq!(
            network(Network::User {
                forwards: Vec::new(),
                address: None,
            }),
            "user,ipv6=off"
        );
        let forwards = vec![
            Forward {
                host: 40022,
                guest: 22,
            },
            Forward {
                host: 40443,
                guest: 7443,
            },
        ];
        assert_eq!(
            network(Network::User {
                forwards: forwards.clone(),
                address: None,
            }),
            "user,ipv6=off,hostfwd=tcp:127.0.0.1:40022-:22,hostfwd=tcp:127.0.0.1:40443-:7443"
        );
        // A machine of an address of its own: QEMU stands for its network,
        // and forwards to it.
        assert_eq!(
            network(Network::User {
                forwards,
                address: StaticAddress::new(Ipv4Addr::new(192, 168, 10, 1), 24),
            }),
            "user,ipv6=off,net=192.168.10.0/24,\
             hostfwd=tcp:127.0.0.1:40022-192.168.10.1:22,\
             hostfwd=tcp:127.0.0.1:40443-192.168.10.1:7443"
        );
    }

    /// Verifies: REQ-TEST-1. Technique: boundary. Oracle: reference.
    ///
    /// QEMU's own addresses in a network it is told, as `net/slirp.c`
    /// computes them: its gateway at the host part 0.0.2.2, its resolver at
    /// 0.0.2.3, each masked to the network's host bits; the prefixes at
    /// either end of what it can stand for, and the host parts at either
    /// end of a network.
    #[test]
    fn a_static_address_is_one_qemu_can_stand_for_its_network_beside() {
        let at = |address: [u8; 4], prefix: u8| StaticAddress::new(address.into(), prefix);
        for prefix in [8, 24, 27] {
            assert_eq!(
                at([10, 1, 2, 1], prefix).map(StaticAddress::address),
                Some(Ipv4Addr::new(10, 1, 2, 1)),
                "/{prefix}"
            );
        }
        assert_eq!(
            at([10, 1, 2, 1], 8).map(StaticAddress::network).as_deref(),
            Some("10.0.0.0/8")
        );
        assert_eq!(
            at([10, 1, 2, 1], 24).map(StaticAddress::network).as_deref(),
            Some("10.1.2.0/24")
        );
        assert_eq!(
            at([10, 1, 2, 33], 27)
                .map(StaticAddress::network)
                .as_deref(),
            Some("10.1.2.32/27")
        );
        // A prefix QEMU's network cannot have beside its DHCP.
        for prefix in [0, 7, 28, 32] {
            assert_eq!(at([10, 1, 2, 1], prefix), None, "/{prefix}");
        }
        // The network's own, QEMU's gateway and resolver, and the last.
        for last in [0, 2, 3, 255] {
            assert_eq!(at([10, 1, 2, last], 24), None, ".{last}");
        }
        assert_eq!(at([10, 1, 2, 63], 27), None, "the last of 10.1.2.32/27");
        assert_eq!(
            at([10, 1, 2, 34], 27),
            None,
            "QEMU's gateway in 10.1.2.32/27"
        );
        assert_eq!(
            at([10, 1, 2, 35], 27),
            None,
            "QEMU's resolver in 10.1.2.32/27"
        );
        // Below 23 bits QEMU is not at the network's second address: in
        // 10.0.0.0/8 it is 10.0.2.2, and 10.0.0.2 is the machine's to take.
        assert_eq!(at([10, 0, 2, 2], 8), None);
        assert_eq!(at([10, 0, 2, 3], 8), None);
        assert!(at([10, 0, 0, 2], 8).is_some());
        assert!(at([10, 1, 2, 4], 24).is_some() && at([10, 1, 2, 254], 24).is_some());
    }

    #[test]
    fn a_card_is_told_by_its_place_with_its_speed_its_slot_and_its_capture() {
        let machine = Machine {
            cards: vec![
                card("52:54:00:00:00:01", Some(0x10)),
                Card {
                    capture: Some(Capture {
                        file: PathBuf::from("/run/m,1/card1.pcap"),
                        length: 128,
                    }),
                    ..card("52:54:00:00:00:02", None)
                },
            ],
            ..bare()
        };
        let told = told(&machine);
        assert!(
            told.contains(
                "-netdev user,ipv6=off,id=card0 -device virtio-net-pci,netdev=card0,romfile=,\
                 mac=52:54:00:00:00:01,speed=1000,duplex=full,addr=0x10 -netdev \
                 user,ipv6=off,id=card1 -device virtio-net-pci,netdev=card1,romfile=,\
                 mac=52:54:00:00:00:02,speed=1000,duplex=full,addr=0x02 -object \
                 filter-dump,id=capture1,netdev=card1,maxlen=128,file=/run/m,,1/card1.pcap"
            ),
            "{told}"
        );
        assert!(!told.contains("capture0"), "{told}");
    }

    #[test]
    fn a_hardware_address_is_six_lowercase_pairs_and_said_as_it_was_written() {
        let written = "52:54:00:0a:ff:01";
        let parsed = address(written);
        assert_eq!(parsed, HardwareAddress([0x52, 0x54, 0, 0x0a, 0xff, 0x01]));
        assert_eq!(parsed.to_string(), written);
        for refused in [
            "",
            "52:54:00:0a:ff",
            "52:54:00:0a:ff:01:02",
            "52:54:00:0A:ff:01",
            "52:54:00:0a:ff:1",
            "52:54:00:0a:ff:001",
            "52-54-00-0a-ff-01",
            "52:54:00:0a:ff:0g",
            "52:54:00:0a:ff:+1",
            "52:54:00:0a:ff:01,id=x",
        ] {
            let why = refused
                .parse::<HardwareAddress>()
                .expect_err("no hardware address");
            assert_eq!(
                why,
                Error::HardwareAddress {
                    address: refused.to_owned()
                }
            );
        }
        assert_eq!(
            Error::HardwareAddress {
                address: "x".to_owned()
            }
            .to_string(),
            "\"x\" is no hardware address: six pairs of lowercase hexadecimal digits, separated \
             by colons"
        );
    }

    #[test]
    fn a_serial_number_is_one_a_disk_answers_with_whole_or_refused() {
        let longest = "A".repeat(SERIAL_NUMBER_LENGTH);
        for number in ["1", "ATOMOS-SATA-2", "a,b=c:d", longest.as_str()] {
            assert_eq!(
                number.parse::<SerialNumber>().expect("a number").as_str(),
                number
            );
        }
        let longer = "A".repeat(SERIAL_NUMBER_LENGTH + 1);
        for refused in ["", "ATOMOS SATA", "ATOMOS\u{e9}", "A\n", longer.as_str()] {
            assert_eq!(
                refused.parse::<SerialNumber>(),
                Err(Error::SerialNumber {
                    serial: refused.to_owned()
                })
            );
        }
        assert_eq!(
            Error::SerialNumber {
                serial: String::new()
            }
            .to_string(),
            "\"\" is no disk's serial number: 1 to 20 printable ASCII characters, none of them \
             a space"
        );
    }

    #[test]
    fn a_moment_is_a_day_its_month_has_and_a_time_its_day_has_or_refused() {
        for written in [
            "1970-01-01T00:00:00",
            "2026-12-18T09:00:00",
            "2024-02-29T23:59:59",
            "2000-02-29T12:30:45",
        ] {
            assert_eq!(moment(written).as_str(), written);
            assert_eq!(moment(written).to_string(), written);
        }
        for refused in [
            "",
            "2026-12-18",
            "2026-12-18 09:00:00",
            "2026-12-18T09:00:00Z",
            "2026/12/18T09:00:00",
            "2026-12-18T09-00:00",
            "2026-12-18T09:00-00",
            "2026-1a-18T09:00:00",
            "+026-12-18T09:00:00",
            "1969-12-31T23:59:59",
            "2026-00-18T09:00:00",
            "2026-13-18T09:00:00",
            "2026-12-00T09:00:00",
            "2026-12-32T09:00:00",
            "2026-04-31T09:00:00",
            "2026-02-29T09:00:00",
            "1900-02-29T09:00:00",
            "2026-12-18T24:00:00",
            "2026-12-18T09:60:00",
            "2026-12-18T09:00:60",
            "2026-12-18T09:00:0\u{e9}",
        ] {
            assert_eq!(
                refused.parse::<Moment>(),
                Err(Error::Moment {
                    moment: refused.to_owned()
                }),
                "{refused:?}"
            );
        }
        assert_eq!(
            Error::Moment {
                moment: "x".to_owned()
            }
            .to_string(),
            "\"x\" is no moment a machine's clock starts at: a date from 1970 on and a time of it \
             in UTC, to the second, as `2026-12-18T09:00:00`"
        );
    }

    #[test]
    fn what_its_firmware_hands_it_is_told_quoted_and_a_secret_only_by_its_file() {
        let machine = Machine {
            handed: vec![Handed {
                name: "claims".to_owned(),
                file: PathBuf::from("/run/m,1/claims"),
            }],
            credentials: vec![
                Credential::File(PathBuf::from("/run/m,1/vault.credential")),
                Credential::Value {
                    name: "atomos.failing".to_owned(),
                    value: "dns:validates, networks:aggregated/".to_owned(),
                },
            ],
            ..bare()
        };
        assert!(told(&machine).ends_with(
            "-fw_cfg name=opt/de.ts13.atomos/claims,file=/run/m,,1/claims -smbios \
             type=11,path=/run/m,,1/vault.credential -smbios \
             type=11,value=io.systemd.credential:atomos.failing=dns:validates,, \
             networks:aggregated/"
        ));
    }

    /// Requirement: decision 0337 -- a test hands a machine systemd's
    /// credentials by each road a hypervisor has. Technique: example.
    /// Oracle: the arguments QEMU is told, the firmware configuration's
    /// name systemd reads (`import-creds.c`) and its value with each comma
    /// written twice.
    #[test]
    fn a_credential_handed_through_the_firmware_configuration_is_told_under_systemd_s_name() {
        let machine = Machine {
            credentials: vec![Credential::Configured {
                name: "sysusers.extra".to_owned(),
                value: "u mark - \"a, mark\" /\n".to_owned(),
            }],
            ..bare()
        };
        assert!(told(&machine).contains(
            "-fw_cfg name=opt/io.systemd.credentials/sysusers.extra,string=u mark - \"a,, \
             mark\" /\n"
        ));
    }

    /// Requirement: QEMU takes a firmware configuration's name of 55 bytes
    /// at most, so a longer one is refused before it starts. Technique:
    /// boundary values -- the longest name, one byte more, none, and one
    /// with a `/`. Oracle: the error, and its words.
    #[test]
    fn a_credential_under_a_name_the_firmware_configuration_cannot_keep_is_refused() {
        let configured = |name: &str| Machine {
            credentials: vec![Credential::Configured {
                name: name.to_owned(),
                value: "v".to_owned(),
            }],
            ..bare()
        };
        // 27 bytes of `opt/io.systemd.credentials/`, and 28 of the name: 55.
        let longest = "n".repeat(28);
        assert!(
            told(&configured(&longest))
                .contains(&format!("name=opt/io.systemd.credentials/{longest},"))
        );
        for name in ["", "a/b", &"n".repeat(29)] {
            assert_eq!(
                configured(name).arguments(),
                Err(Error::CredentialName {
                    name: name.to_owned()
                })
            );
        }
        assert_eq!(
            Error::CredentialName {
                name: "a/b".to_owned()
            }
            .to_string(),
            "\"a/b\" is no name a credential is handed through the firmware configuration \
             under: 1 to 28 bytes, no `/`"
        );
    }

    #[test]
    fn a_file_handed_under_a_name_the_firmware_cannot_keep_is_refused() {
        let handed = |name: &str| Machine {
            handed: vec![Handed {
                name: name.to_owned(),
                file: PathBuf::from("/run/m/file"),
            }],
            ..bare()
        };
        // 19 bytes of `opt/de.ts13.atomos/`, and 36 of the name: 55.
        let longest = "n".repeat(36);
        assert!(told(&handed(&longest)).contains(&format!("name=opt/de.ts13.atomos/{longest},")));
        for name in ["", "a/b", &"n".repeat(37)] {
            assert_eq!(
                handed(name).arguments(),
                Err(Error::HandedName {
                    name: name.to_owned()
                })
            );
        }
        assert_eq!(
            Error::HandedName {
                name: "a/b".to_owned()
            }
            .to_string(),
            "\"a/b\" is no name a file is handed to the firmware under: 1 to 36 bytes, no `/`"
        );
    }

    #[test]
    fn a_machine_something_shows_on_the_screen_of_gets_a_vga_card_and_another_none() {
        // Technique: equivalence classes -- something shown, nothing.
        // Oracle: the kiosk's and the desktop's acceptance tests, which ask
        // their screens of a VGA card: `atomos test` starts them with the
        // same, through this one choice.
        assert_eq!(Display::for_screen(true), Display::Vga);
        assert_eq!(Display::for_screen(false), Display::None);
    }

    #[test]
    fn its_ports_are_on_one_controller_in_the_last_slot_and_its_screen_in_the_first() {
        let machine = Machine {
            ports: vec![
                Port {
                    name: TESTD_PORT.to_owned(),
                    socket: PathBuf::from("/run/m/m,1/asked.sock"),
                },
                Port {
                    name: "de.ts13.atomos.other".to_owned(),
                    socket: PathBuf::from("/run/m/other.sock"),
                },
            ],
            identity: Identity::Bench {
                table: PathBuf::from("/run/m/bios.smbios"),
            },
            display: Display::Vga,
            ..bare()
        };
        let slots = machine.slots().expect("placed");
        assert_eq!(
            (slots.ports, slots.watchdog, slots.display),
            (Some(LAST_SLOT), Some(LAST_SLOT - 1), Some(DISPLAY_SLOT))
        );
        assert!(told(&machine).ends_with(
            "-device virtio-serial-pci,addr=0x1e -chardev \
             socket,id=port0,path=m,,1/asked.sock,server=on,wait=off -device \
             virtserialport,chardev=port0,name=de.ts13.atomos.testd -chardev \
             socket,id=port1,path=other.sock,server=on,wait=off -device \
             virtserialport,chardev=port1,name=de.ts13.atomos.other -device i6300esb,addr=0x1d \
             -device VGA,addr=0x01"
        ));
        // A virtio GPU in the same slot, by its own device.
        let virtio = Machine {
            display: Display::VirtioVga,
            ..machine.clone()
        };
        assert_eq!(virtio.slots().expect("placed").display, Some(DISPLAY_SLOT));
        assert!(told(&virtio).ends_with("-device virtio-vga,addr=0x01"));
        assert!(told(&virtio).contains(" -display none "));
        // A port found by its name, and none by another.
        assert_eq!(
            machine.port(TESTD_PORT).map(|port| port.socket.clone()),
            Some(PathBuf::from("/run/m/m,1/asked.sock"))
        );
        assert_eq!(machine.port("de.ts13.atomos.none"), None);
    }

    /// A machine with `count` monitors on its virtio GPU, their bus's
    /// socket `bus` in its directory, its processors to run as `start`
    /// says.
    fn with_monitors(count: usize, bus: &str, start: Start) -> Machine {
        let monitor = Monitor {
            pixels: (1920, 1200),
            millimetres: (300, 190),
        };
        Machine {
            display: Display::VirtioVga,
            monitors: Some(Monitors {
                bus: PathBuf::from(bus),
                plugged: vec![monitor; count],
            }),
            start,
            ..bare()
        }
    }

    /// The value QEMU is told after `-display`.
    fn display_told(machine: &Machine) -> String {
        let told = machine.arguments().expect("told");
        let at = told
            .iter()
            .position(|word| word == "-display")
            .expect("-display");
        told[at + 1].clone()
    }

    #[test]
    fn a_machine_s_monitors_are_told_its_virtio_gpu_over_the_bus_before_it_runs() {
        // Requirement: QEMU has no option for a monitor's size; a machine
        // with monitors has its D-Bus display join their bus, by the
        // socket's name in its directory, a head for each monitor, and is
        // held before its first instruction -- whatever its start says --
        // so that they are told before its firmware looks. Technique:
        // partition (one head, two, held and running). Oracle: QEMU 10.0's
        // `-display dbus,addr=`, `max_outputs` and `-S`.
        let one = told(&with_monitors(1, "/run/m/display.bus", Start::Running));
        assert!(
            one.contains(
                " -nodefaults -no-user-config -display dbus,addr=unix:path=display.bus -S "
            ),
            "{one}"
        );
        assert!(
            one.ends_with("-device virtio-vga,max_outputs=1,addr=0x01"),
            "{one}"
        );
        assert_eq!(one.matches(" -S ").count(), 1, "{one}");
        let two = told(&with_monitors(2, "/run/m/display.bus", Start::Held));
        assert!(
            two.ends_with("-device virtio-vga,max_outputs=2,addr=0x01"),
            "{two}"
        );
        assert_eq!(two.matches(" -S ").count(), 1, "{two}");
        // As many as a virtio GPU has heads.
        let most = with_monitors(HEADS, "/run/m/display.bus", Start::Running);
        assert!(display_told(&most).starts_with("dbus,"));
    }

    #[test]
    fn monitors_are_refused_where_no_virtio_gpu_has_heads_for_them() {
        // Requirement: a monitor's size is told a virtio GPU alone, which
        // has one to sixteen heads. Technique: partition and boundary (0,
        // 1, 16, 17 monitors; each other screen). Oracle: the virtio
        // specification's VIRTIO_GPU_MAX_SCANOUTS and QEMU's ui_info,
        // which a virtio GPU alone takes.
        for display in [Display::None, Display::Vga] {
            let machine = Machine {
                display,
                ..with_monitors(1, "/run/m/display.bus", Start::Running)
            };
            assert_eq!(
                machine.arguments(),
                Err(Error::MonitorsNeedVirtioGpu { display }),
                "{display:?}"
            );
        }
        for count in [0, HEADS + 1] {
            assert_eq!(
                with_monitors(count, "/run/m/display.bus", Start::Running).arguments(),
                Err(Error::HeadCount { count })
            );
        }
        // Their bus's socket below the directory, as every socket is.
        assert!(matches!(
            with_monitors(1, "/run/other/display.bus", Start::Running).arguments(),
            Err(Error::Socket(_))
        ));
    }

    #[test]
    fn a_bus_s_socket_that_is_no_utf_8_is_told_by_its_bytes_escaped() {
        // Requirement: a monitors' bus's socket is told whatever bytes its
        // name holds, none replaced. Technique: error guessing (a byte no
        // UTF-8 holds). Oracle: the D-Bus Specification's escaping, `%`
        // and the byte's two hexadecimal digits.
        use std::os::unix::ffi::OsStrExt as _;

        let mut machine = with_monitors(1, "/run/m/display.bus", Start::Running);
        machine.monitors.as_mut().expect("monitors").bus =
            PathBuf::from(std::ffi::OsStr::from_bytes(b"/run/m/\xffdisplay.bus"));
        assert_eq!(display_told(&machine), "dbus,addr=unix:path=%ffdisplay.bus");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_bus_s_socket_is_told_as_a_d_bus_address_says_it_and_qemu_takes_it_whole(
            name in "[ -~]{1,40}"
                .prop_filter("a name in the directory", |name| {
                    !name.starts_with('/')
                        && name.split('/').all(|part| !part.is_empty() && part != "." && part != "..")
                }),
        ) {
            // Requirement: the bus's socket is told by its name in the
            // directory, whatever that name holds, as a D-Bus address's
            // value, in an option QEMU splits at no comma of it.
            // Technique: property over every printable name. Oracle: the
            // D-Bus Specification's grammar, reading the address back;
            // QEMU's option syntax, where a lone comma ends a value.
            let machine = with_monitors(1, &format!("/run/m/{name}"), Start::Running);
            let display = display_told(&machine);
            let address = display.strip_prefix("dbus,addr=").expect("the address");
            prop_assert!(!address.contains(','), "{}", address);
            let read = atomos_dbus::address::read(address).expect("an address");
            prop_assert_eq!(read.len(), 1);
            prop_assert_eq!(read[0].place(), Ok(atomos_dbus::address::Place::Path(PathBuf::from(name))));
        }
    }

    #[test]
    fn a_sound_card_goes_below_the_ports_and_the_watchdog_and_plays_into_nothing_of_the_host_s() {
        let bench = Machine {
            ports: vec![Port {
                name: TESTD_PORT.to_owned(),
                socket: PathBuf::from("/run/m/asked.sock"),
            }],
            identity: Identity::Bench {
                table: PathBuf::from("/run/m/bios.smbios"),
            },
            sound: Sound::Hda,
            ..bare()
        };
        let slots = bench.slots().expect("placed");
        assert_eq!(
            (slots.ports, slots.watchdog, slots.sound),
            (Some(LAST_SLOT), Some(LAST_SLOT - 1), Some(LAST_SLOT - 2))
        );
        assert!(
            told(&bench).ends_with(
                "-device i6300esb,addr=0x1d -audiodev none,id=sound -device \
                 ich9-intel-hda,addr=0x1c -device hda-duplex,audiodev=sound"
            ),
            "{}",
            told(&bench)
        );
        // Alone, it takes the last slot; without one, nothing of sound is
        // said.
        let alone = Machine {
            sound: Sound::Hda,
            ..bare()
        };
        assert_eq!(alone.slots().expect("placed").sound, Some(LAST_SLOT));
        assert!(!told(&bare()).contains("audiodev"), "{}", told(&bare()));
        assert_eq!(alone.slots().expect("placed").usb, None);
    }

    #[test]
    fn a_usb_port_for_a_sound_card_is_an_xhci_controller_below_the_card_on_its_backend() {
        // The card where it was, and the controller below it, which moves
        // nothing: the USB sound card QMP plugs in names its bus and the
        // backend.
        let plugged = Machine {
            sound: Sound::HdaAndUsbPort,
            ..bare()
        };
        let slots = plugged.slots().expect("placed");
        assert_eq!(
            (slots.sound, slots.usb),
            (Some(LAST_SLOT), Some(LAST_SLOT - 1))
        );
        let said = told(&plugged);
        assert!(
            said.contains("-device qemu-xhci,id=usb,addr=0x1d ")
                && said.ends_with(
                    "-audiodev none,id=sound -device ich9-intel-hda,addr=0x1e -device \
                     hda-duplex,audiodev=sound"
                ),
            "{said}"
        );
        // With a USB stick too, one controller for both.
        let both = Machine {
            disks: vec![disk("/run/m/stick.raw", Bus::Usb)],
            ..plugged
        };
        let slots = both.slots().expect("placed");
        assert_eq!(
            (slots.sound, slots.usb),
            (Some(LAST_SLOT), Some(LAST_SLOT - 1))
        );
        assert_eq!(told(&both).matches("qemu-xhci").count(), 1);
        // Its sticks on every port, the sound card's among them: refused.
        let full = Machine {
            disks: (0..USB_PORTS)
                .map(|index| disk(&format!("/run/m/stick{index}.raw"), Bus::Usb))
                .collect(),
            ..both
        };
        assert_eq!(full.slots(), Err(Error::SoundPort { disks: USB_PORTS }));
        assert_eq!(
            Error::SoundPort { disks: USB_PORTS }.to_string(),
            "the machine's USB sound card is plugged into port 4, which its 4 USB sticks take"
        );
    }

    #[test]
    fn a_device_bound_outside_the_first_bus_s_slots_or_to_another_s_is_refused() {
        for slot in [0x00, DISPLAY_SLOT, 0x1f, 0xff] {
            let machine = Machine {
                cards: vec![card("52:54:00:00:00:01", Some(slot))],
                ..bare()
            };
            assert_eq!(
                machine.slots(),
                Err(Error::Outside {
                    device: Device::Card(0),
                    slot
                })
            );
            let machine = Machine {
                disks: vec![Disk {
                    slot: Some(slot),
                    ..disk("/run/m/disk", Bus::Virtio)
                }],
                ..bare()
            };
            assert_eq!(
                machine.slots(),
                Err(Error::Outside {
                    device: Device::Disk(0),
                    slot
                })
            );
        }
        let machine = Machine {
            cards: vec![
                card("52:54:00:00:00:01", Some(0x10)),
                card("52:54:00:00:00:02", None),
                card("52:54:00:00:00:03", Some(0x10)),
            ],
            ..bare()
        };
        let refused = machine.arguments().expect_err("one slot, two cards");
        assert_eq!(
            refused,
            Error::Shared {
                first: Device::Card(0),
                second: Device::Card(2),
                slot: 0x10
            }
        );
        assert_eq!(
            refused.to_string(),
            "card 0 and card 2 are both bound to slot 0x10"
        );
        assert_eq!(
            Error::Outside {
                device: Device::Card(1),
                slot: 0x1f
            }
            .to_string(),
            "card 1 is bound to slot 0x1f, and a device can be bound to slots 0x02 to 0x1e of \
             the first bus"
        );
    }

    #[test]
    fn a_device_with_no_slot_left_is_refused_naming_it() {
        let every = usize::from(LAST_SLOT - FIRST_SLOT + 1);
        let cards = |count: usize| -> Vec<Card> {
            (0..count)
                .map(|index| card(&format!("52:54:00:00:00:{index:02x}"), None))
                .collect()
        };
        let full = |machine: Machine, device: Device| {
            assert_eq!(machine.slots(), Err(Error::Full { device }));
        };
        full(
            Machine {
                cards: cards(every + 1),
                ..bare()
            },
            Device::Card(every),
        );
        full(
            Machine {
                cards: cards(every),
                disks: vec![disk("/run/m/disk", Bus::Virtio)],
                ..bare()
            },
            Device::Card(every - 1),
        );
        full(
            Machine {
                disks: (0..=every)
                    .map(|_| Disk {
                        serial: Some(serial("ATOMOS-1")),
                        ..disk("/run/m/other", Bus::Nvme)
                    })
                    .collect(),
                ..bare()
            },
            Device::Disk(every),
        );
        full(
            Machine {
                cards: cards(every),
                ports: vec![Port {
                    name: TESTD_PORT.to_owned(),
                    socket: PathBuf::from("/run/m/asked.sock"),
                }],
                ..bare()
            },
            Device::Ports,
        );
        full(
            Machine {
                cards: cards(every),
                identity: Identity::Bench {
                    table: PathBuf::from("/run/m/bios.smbios"),
                },
                ..bare()
            },
            Device::Watchdog,
        );
        full(
            Machine {
                cards: cards(every),
                sound: Sound::Hda,
                ..bare()
            },
            Device::Sound,
        );
        for (device, said) in [
            (Device::Disk(1), "disk 1"),
            (Device::Card(2), "card 2"),
            (Device::Ports, "the controller of its ports"),
            (Device::Sound, "its sound card"),
            (Device::Watchdog, "its watchdog"),
        ] {
            assert_eq!(
                Error::Full { device }.to_string(),
                format!("every slot of the first bus is taken, and {said} needs one")
            );
        }
    }

    #[test]
    fn a_usb_stick_is_on_a_port_of_the_xhci_controller_told_before_it_in_the_last_slot_free() {
        let machine = Machine {
            disks: vec![
                Disk {
                    boot_order: Some(0),
                    serial: Some(serial("ATOMOS-USB-1")),
                    ..disk("/run/m/stick.qcow2", Bus::Usb)
                },
                disk("/run/m/disk.raw", Bus::Virtio),
                disk("/run/m/second", Bus::Usb),
            ],
            ports: vec![Port {
                name: TESTD_PORT.to_owned(),
                socket: PathBuf::from("/run/m/port.sock"),
            }],
            ..bare()
        };
        let slots = machine.slots().expect("placed");
        assert_eq!(
            slots.disks,
            [Place::Usb(1), Place::Virtio(FIRST_SLOT), Place::Usb(2)]
        );
        // After the ports' controller, which keeps the slot it had.
        assert_eq!(
            (slots.ports, slots.usb),
            (Some(LAST_SLOT), Some(LAST_SLOT - 1))
        );
        assert_eq!(Place::Usb(1).slot(), None);
        let told = told(&machine);
        let controller = told.find("-device qemu-xhci,id=usb,addr=0x1d ");
        let first = told.find(
            "-drive if=none,id=disk0,format=raw,file.driver=file,\
             file.filename=/run/m/stick.qcow2 -device usb-storage,drive=disk0,bus=usb.0,\
             port=1,serial=ATOMOS-USB-1,bootindex=0 ",
        );
        // Both told, the controller first: `None` is less than any place.
        assert!(
            controller.is_some() && controller < first,
            "a stick before its controller, or either untold: {told}"
        );
        assert!(
            told.contains("-device usb-storage,drive=disk2,bus=usb.0,port=2 "),
            "{told}"
        );
        assert_eq!(
            Machine {
                disks: (0..=USB_PORTS)
                    .map(|_| disk("/run/m/stick", Bus::Usb))
                    .collect(),
                ..bare()
            }
            .slots(),
            Err(Error::UsbPorts { disks: 5 })
        );
        assert_eq!(
            Error::UsbPorts { disks: 5 }.to_string(),
            "the machine has 5 USB sticks, and its xHCI controller has 4 ports"
        );
        assert_eq!(Device::Usb.to_string(), "its USB controller");
    }

    #[test]
    fn more_sata_disks_than_ports_an_nvme_disk_without_a_serial_and_large_sata_sectors_are_refused()
    {
        let machine = Machine {
            disks: (0..=SATA_PORTS)
                .map(|_| disk("/run/m/sata", Bus::Sata))
                .collect(),
            ..bare()
        };
        let refused = machine.arguments().expect_err("seven disks, six ports");
        assert_eq!(refused, Error::Ports { disks: 7 });
        assert_eq!(
            refused.to_string(),
            "the machine has 7 SATA disks, and its chipset has 6 ports"
        );
        let machine = Machine {
            disks: vec![disk("/run/m/nvme", Bus::Nvme)],
            ..bare()
        };
        let refused = machine.arguments().expect_err("no serial");
        assert_eq!(refused, Error::Unnumbered { disk: 0 });
        assert_eq!(
            refused.to_string(),
            "disk 0 is an NVMe disk without a serial, and every NVMe disk has one"
        );
        let machine = Machine {
            disks: vec![
                disk("/run/m/sata", Bus::Sata),
                Disk {
                    block: 4096,
                    ..disk("/run/m/sata", Bus::Sata)
                },
            ],
            ..bare()
        };
        let refused = machine.arguments().expect_err("IDE answers in 512");
        assert_eq!(
            refused,
            Error::LargeSectors {
                disk: 1,
                block: 4096
            }
        );
        let directory = Machine {
            disks: vec![Disk {
                format: Format::Directory,
                block: 4096,
                ..disk("/run/m/esp", Bus::Virtio)
            }],
            ..bare()
        };
        let served = directory.arguments().expect_err("vvfat's FAT is of 512");
        assert_eq!(
            served,
            Error::DirectorySectors {
                disk: 0,
                block: 4096
            }
        );
        assert_eq!(
            served.to_string(),
            "disk 0 is a directory of 4096-byte sectors, and QEMU serves a directory as a FAT of \
             512-byte sectors"
        );
        assert_eq!(
            refused.to_string(),
            "disk 1 is a SATA disk of 4096-byte sectors, and QEMU's SATA disks answer in 512: put \
             it on virtio or NVMe"
        );
        // A block QEMU takes for no disk: told nothing, rather than a machine
        // QEMU refuses to start or one answering in what nobody asked for.
        for block in [0, 1000, 256, 64 << 10] {
            let odd = Machine {
                disks: vec![Disk {
                    block,
                    ..disk("/run/m/odd.raw", Bus::Virtio)
                }],
                ..bare()
            };
            let refused = odd.arguments().expect_err("no block QEMU takes");
            assert_eq!(refused, Error::Block { disk: 0, block });
            assert_eq!(
                refused.to_string(),
                format!(
                    "disk 0 answers in blocks of {block} bytes, and QEMU takes a power of two \
                     from 512 to 32768"
                )
            );
        }
        // Every block it takes is told as it is: 32 KiB the largest.
        let largest = Machine {
            disks: vec![Disk {
                block: 32 << 10,
                ..disk("/run/m/large.raw", Bus::Virtio)
            }],
            ..bare()
        };
        assert!(
            largest
                .arguments()
                .expect("taken")
                .join(" ")
                .contains("logical_block_size=32768,physical_block_size=32768")
        );
    }

    /// A machine of each kind of path, `odd` that path.
    fn with_the_path(odd: &Path) -> Vec<Machine> {
        let odd = odd.to_owned();
        vec![
            Machine {
                variables: odd.clone(),
                ..bare()
            },
            Machine {
                monitor: odd.clone(),
                ..bare()
            },
            Machine {
                tpm: Some(Tpm::named(&odd, "tpm").expect("a name")),
                ..bare()
            },
            Machine {
                identity: Identity::Bench { table: odd.clone() },
                ..bare()
            },
            Machine {
                serial: Serial::Logged { log: odd.clone() },
                ..bare()
            },
            Machine {
                serial: Serial::Socket {
                    socket: odd.clone(),
                    log: PathBuf::from("/run/m/serial.log"),
                    listens: true,
                },
                ..bare()
            },
            Machine {
                serial: Serial::Socket {
                    socket: PathBuf::from("/run/m/serial.sock"),
                    log: odd.clone(),
                    listens: true,
                },
                ..bare()
            },
            Machine {
                disks: vec![
                    disk("/run/m/disk", Bus::Virtio),
                    Disk {
                        file: odd.clone(),
                        ..disk("", Bus::Virtio)
                    },
                ],
                ..bare()
            },
            Machine {
                disks: vec![Disk {
                    file: odd.clone(),
                    format: Format::Directory,
                    ..disk("", Bus::Sata)
                }],
                ..bare()
            },
        ]
    }

    /// A machine with a device of each kind of path, `odd` that path.
    fn with_a_device_on_the_path(odd: &Path) -> Vec<Machine> {
        let odd = odd.to_owned();
        vec![
            Machine {
                cards: vec![Card {
                    network: Network::Stream {
                        socket: odd.clone(),
                        listens: true,
                    },
                    ..card("52:54:00:00:00:01", None)
                }],
                ..bare()
            },
            Machine {
                cards: vec![Card {
                    network: Network::Datagram {
                        local: odd.clone(),
                        remote: PathBuf::from("/run/m/switch.sock"),
                    },
                    ..card("52:54:00:00:00:01", None)
                }],
                ..bare()
            },
            Machine {
                cards: vec![Card {
                    network: Network::Datagram {
                        local: PathBuf::from("/run/m/card.sock"),
                        remote: odd.clone(),
                    },
                    ..card("52:54:00:00:00:01", None)
                }],
                ..bare()
            },
            Machine {
                cards: vec![Card {
                    capture: Some(Capture {
                        file: odd.clone(),
                        length: 128,
                    }),
                    ..card("52:54:00:00:00:01", None)
                }],
                ..bare()
            },
            Machine {
                handed: vec![Handed {
                    name: "claims".to_owned(),
                    file: odd.clone(),
                }],
                ..bare()
            },
            Machine {
                credentials: vec![Credential::File(odd.clone())],
                ..bare()
            },
            Machine {
                ports: vec![Port {
                    name: TESTD_PORT.to_owned(),
                    socket: odd.clone(),
                }],
                ..bare()
            },
        ]
    }

    #[test]
    fn a_path_that_is_no_utf_8_is_refused_wherever_it_is() {
        use std::os::unix::ffi::OsStrExt as _;
        let odd = PathBuf::from(std::ffi::OsStr::from_bytes(b"/run/m/\xff"));
        let refused = Error::NotUnicode { path: odd.clone() };
        let mut machines = with_the_path(&odd);
        machines.extend(with_a_device_on_the_path(&odd));
        // The path refused, or the TPM's socket in it.
        for machine in machines {
            assert!(
                matches!(
                    machine.arguments(),
                    Err(Error::NotUnicode { ref path }) if path.starts_with(&odd)
                ),
                "{machine:?}"
            );
        }
        assert_eq!(
            refused.to_string(),
            "/run/m/\u{fffd} is no UTF-8, and QEMU is told every path as text: a path told with \
             its bytes replaced would be another"
        );
    }

    #[test]
    fn a_socket_outside_its_machine_s_directory_or_named_too_long_is_refused_wherever_it_is() {
        use crate::directory::Unaddressed;
        // Every socket a machine has, outside its directory, `/run/m`: the
        // serial line's, QMP's, the TPM's, a stream's and a datagram's two
        // ends, a port's.
        let elsewhere = PathBuf::from("/run/other/s.sock");
        let on = |network: Network| Machine {
            cards: vec![Card {
                network,
                ..card("52:54:00:00:00:01", None)
            }],
            ..bare()
        };
        let machines = [
            Machine {
                serial: Serial::Socket {
                    socket: elsewhere.clone(),
                    log: PathBuf::from("/run/m/serial.log"),
                    listens: true,
                },
                ..bare()
            },
            Machine {
                monitor: elsewhere.clone(),
                ..bare()
            },
            on(Network::Stream {
                socket: elsewhere.clone(),
                listens: false,
            }),
            on(Network::Datagram {
                local: elsewhere.clone(),
                remote: PathBuf::from("/run/m/switch.sock"),
            }),
            on(Network::Datagram {
                local: PathBuf::from("/run/m/card.sock"),
                remote: elsewhere.clone(),
            }),
            Machine {
                ports: vec![Port {
                    name: TESTD_PORT.to_owned(),
                    socket: elsewhere.clone(),
                }],
                ..bare()
            },
        ];
        let outside = |socket: PathBuf| {
            Err(Error::Socket(Unaddressed::Outside {
                socket,
                directory: PathBuf::from("/run/m"),
            }))
        };
        for machine in &machines {
            assert_eq!(
                machine.arguments(),
                outside(elsewhere.clone()),
                "{machine:?}"
            );
        }
        let tpm_elsewhere = Machine {
            tpm: Some(Tpm::named(Path::new("/run/other"), "tpm").expect("a name")),
            ..bare()
        };
        assert_eq!(
            tpm_elsewhere.arguments(),
            outside(PathBuf::from("/run/other/tpm.sock"))
        );
        // A name longer than an address holds, below the directory.
        let long = PathBuf::from("/run/m").join("n".repeat(108));
        let refused = Machine {
            monitor: long.clone(),
            ..bare()
        }
        .arguments()
        .expect_err("too long a name");
        assert_eq!(
            refused,
            Error::Socket(Unaddressed::Long {
                socket: long,
                address: PathBuf::from("n".repeat(108)),
                length: 108,
            })
        );
        assert!(
            refused
                .to_string()
                .ends_with("108 bytes, and a socket's address holds 107"),
            "{}",
            atomos_error::said(&refused)
        );
        // Every other path where it lies: no socket.
        let anywhere = Machine {
            variables: PathBuf::from("/elsewhere/vars.fd"),
            serial: Serial::Logged {
                log: PathBuf::from("/elsewhere/serial.log"),
            },
            ..bare()
        };
        assert!(anywhere.arguments().is_ok());
    }

    #[test]
    fn memory_is_counted_in_mebibytes() {
        assert_eq!(super::mebibytes(2048).get(), 2048);
    }

    #[test]
    #[should_panic(expected = "a machine has memory")]
    fn a_machine_of_no_memory_is_none_at_all() {
        let _ = super::mebibytes(0);
    }

    #[test]
    fn a_bench_s_bios_table_says_atomos_and_not_virtual_machine() {
        let table = bench_table();
        // Its header: type 0, as long as 2.4's, handle 0.
        assert_eq!(&table[..4], [0, 0x18, 0, 0]);
        assert_eq!(table.len(), 0x18 + 25);
        // The second extension byte: UEFI's bit alone, not bit 4, "virtual
        // machine".
        assert_eq!(table[0x13], 0x08);
        assert!(table.ends_with(b"atomos\x00bench\x0001/01/2026\x00\x00"));
    }

    #[test]
    fn a_path_has_each_comma_written_twice() {
        assert_eq!(
            quoted(Path::new("/run/a,b,,c")).expect("UTF-8"),
            "/run/a,,b,,,,c"
        );
        assert_eq!(
            quoted(Path::new("/run/plain")).expect("UTF-8"),
            "/run/plain"
        );
    }

    /// An option's value as QEMU reads it: split at each comma not written
    /// twice, each part with its doubled commas made one, and each part a
    /// key and a value at its first `=` -- or, the first part of an option
    /// with no `=` in it, the value of the key the option implies (its
    /// type, its driver), and any later part with none a flag.
    fn read(value: &str) -> Vec<(Option<String>, String)> {
        let mut parts = vec![String::new()];
        let mut characters = value.chars().peekable();
        while let Some(character) = characters.next() {
            if character == ',' {
                if characters.next_if_eq(&',').is_some() {
                    parts.last_mut().expect("one").push(',');
                } else {
                    parts.push(String::new());
                }
            } else {
                parts.last_mut().expect("one").push(character);
            }
        }
        parts
            .into_iter()
            .map(|part| match part.split_once('=') {
                Some((key, value)) => (Some(key.to_owned()), value.to_owned()),
                None => (None, part),
            })
            .collect()
    }

    /// A machine of every kind of device, as `choices` picks.
    fn chosen(
        directory: &str,
        (bound, unbound): (Vec<u8>, usize),
        buses: &[u8],
        (ports, bench, screen): (usize, bool, bool),
    ) -> Machine {
        let at = PathBuf::from(directory);
        // The sockets of the machine's own in a directory below its own,
        // whose name QEMU reads as a path would be read.
        let named = at.join("by,name =:");
        let mut cards: Vec<Card> = bound
            .iter()
            .map(|slot| Card {
                network: Network::Datagram {
                    local: named.join("card.sock"),
                    remote: named.join("switch.sock"),
                },
                capture: Some(Capture {
                    file: at.join("card.pcap"),
                    length: 128,
                }),
                ..card("52:54:00:00:00:01", Some(*slot))
            })
            .collect();
        cards.extend((0..unbound).map(|_| Card {
            network: Network::Stream {
                socket: named.join("wire.sock"),
                listens: false,
            },
            ..card("52:54:00:00:00:02", None)
        }));
        Machine {
            directory: at.clone(),
            identity: if bench {
                Identity::Bench {
                    table: at.join("bios.smbios"),
                }
            } else {
                Identity::Virtual
            },
            variables: at.join("vars.fd"),
            tpm: Some(Tpm::named(&at, "tpm").expect("a name")),
            serial: Serial::Socket {
                socket: named.join("serial.sock"),
                log: at.join("serial.log"),
                listens: bench,
            },
            monitor: named.join("qmp.sock"),
            disks: buses
                .iter()
                .map(|bus| Disk {
                    file: at.join("disk"),
                    format: if bus % 4 == 3 {
                        Format::Directory
                    } else {
                        Format::Raw
                    },
                    serial: Some(serial("ATOMOS-1")),
                    ..disk(
                        "",
                        match bus % 5 {
                            0 => Bus::Virtio,
                            1 => Bus::Sata,
                            2 => Bus::Usb,
                            _ => Bus::Nvme,
                        },
                    )
                })
                .collect(),
            cards,
            handed: vec![Handed {
                name: "claims".to_owned(),
                file: at.join("claims"),
            }],
            credentials: vec![Credential::File(at.join("credential"))],
            ports: (0..ports)
                .map(|_| Port {
                    name: TESTD_PORT.to_owned(),
                    socket: named.join("port.sock"),
                })
                .collect(),
            display: Display::for_screen(screen),
            ..bare()
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn slots_never_collide_and_a_bound_device_is_never_displaced(
            bound in proptest::collection::btree_set(FIRST_SLOT..=LAST_SLOT, 0..8),
            unbound in 0_usize..24,
            buses in proptest::collection::vec(any::<u8>(), 0..8),
            extras in (0_usize..3, any::<bool>(), any::<bool>()),
        ) {
            let bound: Vec<u8> = bound.into_iter().collect();
            let machine = chosen("/run/m", (bound.clone(), unbound), &buses, extras);
            let Ok(slots) = machine.slots() else {
                // Refused only where the devices outnumber the slots, or the
                // SATA disks or USB sticks their ports.
                let on = |bus| machine.disks.iter().filter(|disk| disk.bus == bus).count();
                let (sata, usb) = (on(Bus::Sata), on(Bus::Usb));
                let devices = machine.cards.len()
                    + machine.disks.len() - sata - usb
                    + usize::from(usb > 0)
                    + usize::from(!machine.ports.is_empty())
                    + usize::from(matches!(machine.identity, Identity::Bench { .. }));
                prop_assert!(
                    sata > SATA_PORTS
                        || usb > USB_PORTS
                        || devices > usize::from(LAST_SLOT - FIRST_SLOT + 1),
                    "{devices} devices, {sata} SATA disks, {usb} USB sticks"
                );
                return Ok(());
            };
            let mut used: Vec<u8> = slots.cards.clone();
            used.extend(slots.disks.iter().filter_map(|place| place.slot()));
            used.extend(slots.ports);
            used.extend(slots.watchdog);
            used.extend(slots.usb);
            for slot in &used {
                prop_assert!((FIRST_SLOT..=LAST_SLOT).contains(slot), "{slot:#04x}");
            }
            let count = used.len();
            used.sort_unstable();
            used.dedup();
            prop_assert_eq!(used.len(), count, "a slot used twice");
            for (index, slot) in bound.iter().enumerate() {
                prop_assert_eq!(slots.cards[index], *slot);
            }
            // Each disk on the device of its bus.
            for (disk, place) in machine.disks.iter().zip(&slots.disks) {
                prop_assert!(matches!(
                    (disk.bus, place),
                    (Bus::Virtio, Place::Virtio(_)) | (Bus::Nvme, Place::Nvme(_))
                        | (Bus::Sata, Place::Sata(_)) | (Bus::Usb, Place::Usb(_))
                ));
            }
            let sticks: Vec<u8> = slots.disks.iter().filter_map(|place| match place {
                Place::Usb(port) => Some(*port),
                Place::Virtio(_) | Place::Nvme(_) | Place::Sata(_) => None,
            }).collect();
            let counted: Vec<u8> = (1..).take(sticks.len()).collect();
            prop_assert_eq!(&sticks, &counted);
            prop_assert_eq!(slots.usb.is_some(), !sticks.is_empty());
            let mut ports: Vec<u8> = slots.disks.iter().filter_map(|place| match place {
                Place::Sata(port) => Some(*port),
                Place::Virtio(_) | Place::Nvme(_) | Place::Usb(_) => None,
            }).collect();
            let sata = ports.len();
            ports.dedup();
            prop_assert_eq!(ports.len(), sata, "a port used twice");
            prop_assert!(ports.iter().all(|port| usize::from(*port) < SATA_PORTS));
            prop_assert_eq!(slots.display.is_some(), machine.display != Display::None);
            // A card more moves no disk, and a disk bound where it was put
            // stays there with every other device: the hardware a machine
            // keeps is placed again as it was.
            let mut more = machine.clone();
            more.cards.push(card("52:54:00:00:00:03", None));
            if let Ok(again) = more.slots() {
                prop_assert_eq!(&again.disks, &slots.disks);
            }
            let mut kept = machine.clone();
            for (disk, place) in kept.disks.iter_mut().zip(&slots.disks) {
                disk.slot = place.slot();
            }
            for (card, slot) in kept.cards.iter_mut().zip(&slots.cards) {
                card.slot = Some(*slot);
            }
            prop_assert_eq!(kept.slots(), Ok(slots));
        }

        #[test]
        fn every_path_is_the_whole_value_of_a_key_of_its_own(
            directory in "/[a-z,]{1,12}(/[a-z ,=:]{1,8}){0,2}",
            buses in proptest::collection::vec(any::<u8>(), 1..4),
            extras in (0_usize..2, any::<bool>(), any::<bool>()),
        ) {
            let machine = chosen(&directory, (vec![0x10], 1), &buses, extras);
            let told = machine.arguments().expect("told");
            // Every option's parts, as QEMU reads them.
            let parts: Vec<(Option<String>, String)> =
                told.iter().flat_map(|argument| read(argument)).collect();
            let directory = Path::new(&directory);
            let name = |socket: &Path| {
                crate::directory::name_in(directory, socket)
                    .expect("below the directory")
                    .to_owned()
            };
            for path in [
                machine.variables.clone(),
                name(&machine.monitor),
                name(&machine.tpm.as_ref().expect("a TPM").socket()),
                machine.disks[0].file.clone(),
                machine.handed[0].file.clone(),
            ] {
                let path = path.display().to_string();
                prop_assert!(
                    parts.iter().any(|(key, value)| key.is_some() && *value == path),
                    "{} is no value of a key of its own in {:?}",
                    path,
                    told
                );
            }
            // Every part of an option is a key and its value, but for its
            // first, which may be its type: never a part a comma of a path
            // made, nor a key an `=` of one did, nor a path where a key or a
            // type is read.
            for argument in told.iter().filter(|argument| argument.contains('/')) {
                for (position, (key, value)) in read(argument).iter().enumerate() {
                    match key {
                        Some(key) => prop_assert!(
                            !key.contains(['/', ' ', ':']),
                            "{} is no key QEMU knows, in {}", key, argument
                        ),
                        None => prop_assert!(
                            position == 0 && !value.contains('/'),
                            "{} is no key's, in {}", value, argument
                        ),
                    }
                }
            }
        }
    }
}

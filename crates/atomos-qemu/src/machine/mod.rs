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
//! TPM 2.0 on the CRB interface ([`crate::tpm`]), a serial line and QMP,
//! and where a test asks for them two serial lines more, joined to each
//! other ([`Machine::serial_loop`]).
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
//!   `NVMe` a device of its own, or behind a `PCIe` root port of its own in
//!   the slot ([`Bus::Bridged`]); then its cards. A card added to a machine
//!   moves none of its disks, and a disk added after the others moves none
//!   of them.
//! - From [`LAST_SLOT`] down: the controller of its virtio-serial ports,
//!   then the watchdog of a bench, then its sound card, then the share a
//!   measured machine keeps its programs' counters in ([`Measurement`]).
//!   None of them moves a disk or a card, so that a machine given a port,
//!   put on a bench or given a sound card keeps every other device where it
//!   was, and a machine measured keeps every device. Then the xHCI
//!   controller of a machine with a USB stick, which moves none of them.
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
//! told every socket by its name there -- its serial lines', QMP's, its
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
mod display;
mod slots;

use std::num::{NonZeroU32, NonZeroU64};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use jiff::civil::Date;

use crate::directory::Unaddressed;
use crate::tpm::Tpm;

pub use display::{Display, HEADS, MODE, Monitor, Monitors};
pub use slots::{Device, Place, Slots};

/// QEMU, where Debian's [`QEMU_PACKAGE`] installs it.
pub const QEMU: &str = "/usr/bin/qemu-system-x86_64";

/// The Debian package that installs [`QEMU`].
pub const QEMU_PACKAGE: &str = "qemu-system-x86";

/// QEMU's module of the display a machine's 3D screen is drawn through,
/// `egl-headless` ([`Display::VirtioVgaGl`]), where Debian's
/// [`QEMU_OPENGL_PACKAGE`] installs it: without it QEMU refuses the
/// display and starts no machine with a screen.
pub const QEMU_EGL_HEADLESS: &str = "/usr/lib/x86_64-linux-gnu/qemu/ui-egl-headless.so";

/// The Debian package that installs [`QEMU_EGL_HEADLESS`], at
/// [`QEMU_PACKAGE`]'s version.
pub const QEMU_OPENGL_PACKAGE: &str = "qemu-system-modules-opengl";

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

/// The longest serial number a disk answers with: the twenty bytes virtio,
/// ATA and `NVMe` each have for one, beyond which QEMU cuts it.
pub const SERIAL_NUMBER_LENGTH: usize = 20;

/// The name of the port of a machine under test its daemon is asked on
/// (docs/boot/testd.md, "Asked on its line").
pub const TESTD_PORT: &str = atomos_namespace::reverse_domain!("testd");

/// The name of the port of a machine under test its journal leaves it by,
/// as it is written (docs/boot/testd.md, "Its journal, as it is written"):
/// a file the harness keeps where the test fails, every start's entries in
/// it, written by QEMU however the test or the machine ends.
pub const JOURNAL_PORT: &str = atomos_namespace::reverse_domain!("journal");

/// The name of the port a machine under test's daemon writes its transcript
/// on (docs/boot/testd.md, "Its transcript"): every line it says for its
/// judge, a numbered record each, which no other writer shares -- a file
/// outside it, as [`JOURNAL_PORT`]'s is, that the harness reads the
/// daemon's lines from, never the serial console the kernel prints into.
pub const TRANSCRIPT_PORT: &str = atomos_namespace::reverse_domain!("transcript");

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
    /// A physical block QEMU takes for no disk: not a power of two, or
    /// above 32 KiB. One not above the logical block is that block.
    #[error(
        "disk {disk} says it writes blocks of {physical} bytes whole, and QEMU takes a power of \
         two to 32768"
    )]
    Physical {
        /// The disk, by its place among the machine's.
        disk: usize,
        /// The physical block it was said to have.
        physical: u32,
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
    /// A recorded disk on SATA or `NVMe`, whose devices in QEMU take a
    /// write the guest sent with Force Unit Access and hand it to the block
    /// layer as a plain write, with no flush after it (measured on QEMU
    /// 10.0.13, roadmap M0.136): a record beneath them would lose the
    /// moment that write was made durable. virtio and USB disks offer the
    /// guest no FUA, so that it flushes after the write, and SCSI's device
    /// flushes after it itself: each records what the guest made durable.
    #[error(
        "disk {disk} is recorded on {bus:?}, whose device in QEMU drops a write's Force Unit \
         Access before its record: record it on virtio, USB or SCSI"
    )]
    RecordedUnfaithfully {
        /// The disk, by its place among the machine's.
        disk: usize,
        /// The bus it is on.
        bus: Bus,
    },
    /// Monitors told a screen other than a virtio GPU without 3D: QEMU
    /// tells the size of a monitor to a virtio GPU alone, over its D-Bus
    /// display, which keeps a 3D card's GL context to itself
    /// ([`Monitors`]).
    #[error(
        "the machine's screen is {display:?}, and monitors are told a virtio GPU without 3D \
         alone, over QEMU's D-Bus display, which keeps a 3D card's GL context to itself and \
         serves the screen to no VNC client: its screen is Display::VirtioVga"
    )]
    MonitorsNeedVirtioGpu {
        /// The screen it has.
        display: Display,
    },
    /// A screen that draws in 3D, and no render node of this host's to draw
    /// on ([`Machine::render_node`]).
    #[error(
        "the machine's screen draws in 3D and is given no render node of this host's to draw \
         on: the side that starts it chooses one (atomos_qemu::render)"
    )]
    NoRenderNode,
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
        "{serial:?} is no disk's serial number: 1 to {SERIAL_NUMBER_LENGTH} bytes, none of them \
         a NUL"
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
    /// Its first serial line, `ttyS0`: the machine's own, where its
    /// firmware speaks and a person at it types.
    pub serial: Serial,
    /// Its second serial line, `ttyS1`, where a test's harness reads it: the
    /// console of a test image made from one that names no serial console
    /// (`atomos_image_names::HARNESS_CONSOLE`). None for a machine read on
    /// its first line alone, a virtual machine's, whose console that is.
    pub harness_line: Option<Serial>,
    /// Its next two serial lines, after the harness's where it has one --
    /// `ttyS1` and `ttyS2` to Linux where it has none -- joined as a
    /// null-modem cable joins two PCs' ports: what the machine writes to
    /// one it reads from the other, carried by the Unix socket this names
    /// below its directory, which the one line's end listens on and the
    /// other's connects to. Their speed is the machine's to set, and QEMU's
    /// UART does not hold what it sends to it: 96 bytes written at once at
    /// 9600 baud crossed in 13.5 ms, where the line takes 100 ms (measured
    /// 2026-12-30; the serial peer's recording in atomos-terminal-input says
    /// it again each time it is made). A program that is to see a line's
    /// pace keeps it itself, as the terminal peers' relay does. None for a
    /// machine without them.
    pub serial_loop: Option<PathBuf>,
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
    /// The mode its screen's card offers first, as its one monitor's
    /// preferred mode, in pixels wide and high: [`MODE`] but where a test
    /// asks the screen at another size. Told to a card of no monitors
    /// alone; one with monitors is told theirs ([`Monitors`]).
    pub mode: (u32, u32),
    /// The monitors on its virtio GPU's heads, told it over the bus QEMU's
    /// D-Bus display joins ([`Monitors`]); none where the GPU makes its one
    /// monitor up itself -- of [`Self::mode`] at 100 pixels an inch, QEMU's
    /// EDID of the size it is told -- and QEMU joins no bus.
    pub monitors: Option<Monitors>,
    /// What QEMU keeps of the machine's events, and where ([`Traced`]):
    /// none where nothing reads them.
    pub traced: Option<Traced>,
    /// Its IOMMU, which translates what its devices read and write where
    /// its kernel uses it.
    pub iommu: Iommu,
    /// The socket QEMU's VNC server serves its screen on, where it has one
    /// (RFC 6143): in its directory, as every socket of the machine's is,
    /// which only the user who started it can open -- no password, and no
    /// other address.
    pub screen: PathBuf,
    /// The render node of this host's a screen that draws in 3D draws on
    /// ([`Display::draws_in_3d`]), chosen by the side that starts QEMU
    /// ([`crate::render`]) and told QEMU by its path, never left for QEMU
    /// to take: none for a machine whose screen draws nothing in 3D.
    pub render_node: Option<PathBuf>,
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

impl Accelerator {
    /// How many times as long anything a machine does is waited for: once
    /// on KVM; emulated, on the virtual clock, twenty times, as a boot
    /// took eight times as long idle (measurement 0061) and a busy machine
    /// emulated takes longer still. Said once for `atomos test` and the
    /// acceptance tests that start a machine emulated.
    #[must_use]
    pub const fn slower(self) -> u32 {
        match self {
            Self::Kvm => 1,
            Self::Emulated => 20,
        }
    }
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
        // A day the one calendar has (decision 0107): jiff's, not a month
        // table of this file's.
        let calendar = i16::try_from(year)
            .ok()
            .zip(i8::try_from(month).ok())
            .zip(i8::try_from(day).ok())
            .is_some_and(|((year, month), day)| Date::new(year, month, day).is_ok());
        if year < 1970 || !calendar || hour > 23 || minute > 59 || second > 59 {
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
    /// `logical_block_size` takes it: the sector the kernel reads and
    /// writes it in and a partition table on it is laid out in. [`BLOCK`],
    /// or 4096 for a disk of native 4 KiB sectors (Advanced Format 4Kn).
    pub block: u32,
    /// The physical block it says it has, in bytes, as QEMU's
    /// `physical_block_size` takes it: what it writes whole, reading and
    /// writing it again for any part of it written -- [`Disk::block`] where
    /// this is not larger, or a larger power of two, as a disk of 512-byte
    /// sectors over 4 KiB or an SSD's 8 KiB pages says it.
    pub physical: u32,
}

/// A node of the block layer's graph a disk is made of, named for the
/// disk it belongs to: what QEMU is told of the disk ([`Disk::told`]) and
/// what is done to it later over QMP
/// ([`crate::monitor::writes_failing`]) name each the same way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Node {
    /// What the machine's device reads and writes through: the disk's
    /// format.
    Format,
    /// What the format is read from: the file, or the directory QEMU
    /// serves as one.
    File,
    /// The failing disk put between the two (QEMU's `blkdebug`).
    Failing,
}

impl Node {
    /// Its name in the `disk`th disk -- in the order the machine's disks
    /// are given --, as QMP names a node: `disk<disk>-<part>`.
    pub(crate) fn of(self, disk: usize) -> String {
        let part = match self {
            Self::Format => "format",
            Self::File => "file",
            Self::Failing => "failing",
        };
        format!("disk{disk}-{part}")
    }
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
    /// virtio behind a `PCIe` root port of its own, as a device on a port a
    /// cable plugs in -- a Thunderbolt tunnel, a hot-plug slot -- is behind
    /// a bridge: the device a kernel's EFI stub keeps from memory until the
    /// kernel lets it again (`efi=disable_early_pci_dma`), by the port's
    /// bus master bit.
    Bridged,
    /// A SCSI disk -- QEMU's `scsi-hd` -- on a virtio-scsi controller of
    /// its own, which answers pages 0x80 and 0x83 of vital product data as
    /// a SAS disk does: its serial, its world-wide name `wwn` as an NAA
    /// designator where one is given, and a vendor's own designator.
    Scsi {
        /// Its world-wide name, page 0x83's NAA designator.
        wwn: Option<u64>,
    },
}

/// Whether what a machine writes to a disk is kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Written {
    /// Written to the file, as a machine's disk is.
    Kept,
    /// Written to a file of QEMU's that it throws away: the file is never
    /// written.
    Discarded,
    /// Written to the file, and every write, flush and discard the disk's
    /// device hands QEMU's block layer recorded in `log`, in that order,
    /// by QEMU's block driver `blklogwrites` beneath the device -- in the
    /// kernel's dm-log-writes format, which [`crate::write_log`] reads:
    /// from outside the machine, so that the disk stays the device it is
    /// for the machine (roadmap M0.136, D-20261230-0810). The log is laid
    /// in sectors of the disk's logical block ([`Disk::block`]) and its
    /// superblock written after every entry, so that it counts each one it
    /// holds. QEMU's file driver opens a file that is there: the harness
    /// makes it empty before the machine starts.
    Recorded {
        /// The file the log is written to.
        log: PathBuf,
    },
}

/// The serial number a disk answers with: 1 to [`SERIAL_NUMBER_LENGTH`]
/// bytes, none of them a NUL, which ends a string in C -- what virtio,
/// ATA, `NVMe` and a USB stick each carry whole, ATA and `NVMe` padded with
/// spaces after it. White space and characters beyond ASCII among them, as
/// a disk may answer, are written by udev into a disk's links by its rules
/// (roadmap M19.67), which a test of those rules gives a disk.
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
        if (1..=SERIAL_NUMBER_LENGTH).contains(&serial.len()) && !serial.contains('\0') {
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
        let pairs: Vec<String> = self
            .0
            .iter()
            .map(|octet| atomos_hexadecimal::encode([*octet]))
            .collect();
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
    /// From a file whose content is `io.systemd.credential:<name>=<value>`,
    /// or `io.systemd.credential.binary:<name>=<base64>` for bytes: how a
    /// secret is handed, never on QEMU's command line, which every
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
        Self::written(file, &format!("io.systemd.credential:{name}={value}"))
    }

    /// Bytes handed as a credential, as [`Credential::kept`] hands text:
    /// `io.systemd.credential.binary:<name>=<base64>`, `base64` the bytes
    /// already encoded (systemd decodes them before the service reads
    /// them).
    ///
    /// # Errors
    ///
    /// As [`Credential::kept`].
    pub fn kept_binary(file: &Path, name: &str, base64: &str) -> Result<Self, std::io::Error> {
        Self::written(
            file,
            &format!("io.systemd.credential.binary:{name}={base64}"),
        )
    }

    /// `line` written into `file`, made new and read by this user alone.
    fn written(file: &Path, line: &str) -> Result<Self, std::io::Error> {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(file)?
            .write_all(line.as_bytes())?;
        Ok(Self::File(file.to_owned()))
    }
}

/// A virtio-serial port of a machine: `/dev/virtio-ports/<name>` inside it,
/// and outside its other end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Port {
    /// Its name.
    pub name: String,
    /// Its end outside the machine.
    pub end: End,
}

/// The end of a port outside the machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End {
    /// A socket QEMU listens on, which a program here connects to: a line
    /// both ways, which the machine waits on while nobody is connected.
    Socket(PathBuf),
    /// A file QEMU appends what the machine writes on the port to, from its
    /// every start, made where it is not: a line out of the machine alone,
    /// which never waits for a reader, and whose file holds what was
    /// written up to the moment the machine or QEMU ended, however that was.
    File(PathBuf),
}

impl Port {
    /// Its socket, where its end is one.
    #[must_use]
    pub fn socket(&self) -> Option<&Path> {
        match &self.end {
            End::Socket(socket) => Some(socket),
            End::File(_) => None,
        }
    }
}

/// What QEMU keeps of a machine's events: each of `events`, as its trace
/// event says it, into `file`, the file of QEMU's own messages, each
/// stamped by the host's clock: `<pid>@<seconds>.<microseconds>:<event>
/// <what it says>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Traced {
    /// The events.
    pub events: Vec<Event>,
    /// The file.
    pub file: PathBuf,
}

/// An event of QEMU's a machine's [`Traced`] keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// A write to its standard VGA card's VBE registers (`vga_vbe_write`:
    /// `index 0x4, val 0x41`). The card's mode sets -- an enable without
    /// `VBE_DISPI_NOCLEARMEM`, which clears its first screen of video
    /// memory -- and its scanout's moves -- a flip -- are among them, so the
    /// black of a mode set is timed by QEMU's own events.
    VbeWrite,
    /// A write to a PCI device's configuration space (`pci_cfg_write`:
    /// `pcie-root-port 00:10.0 @0x4 <- 0x7`), by whoever makes it -- the
    /// firmware, the kernel's EFI stub, the kernel -- in the order they
    /// make them: how a bridge's command register is left as the kernel
    /// starts is read there.
    ConfigWrite,
}

impl Event {
    /// QEMU's name of the event.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::VbeWrite => "vga_vbe_write",
            Self::ConfigWrite => "pci_cfg_write",
        }
    }
}

/// A machine's IOMMU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Iommu {
    /// None: QEMU's default, where a device reaches all of the machine's
    /// memory.
    None,
    /// Intel's VT-d as QEMU emulates it (`intel-iommu`), with interrupt
    /// remapping, as the hardware's has -- which takes the interrupt
    /// controller split between KVM and QEMU (`kernel-irqchip=split`).
    /// Every device of the first bus is behind it, so that a kernel that
    /// uses it groups them as a PC's.
    Intel,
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
mod tests;

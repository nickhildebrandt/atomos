// SPDX-License-Identifier: Apache-2.0

//! One machine, booted, and everything it said on its serial lines: its
//! console's, which the harness reads, and its own, where its firmware
//! speaks and a person at it types -- one line where its image names that
//! one its console, as a virtual machine's does.
//!
//! The acceptance tests are the only place this project finds out whether an
//! image is a system rather than a plausible pile of bytes, so the thing that
//! boots them lives here rather than in one test file that another would have
//! to copy ([§11c](../../../../CONTRIBUTING.md)).
//!
//! **Nothing here asserts but two things.** What a boot proves is the
//! caller's business; what this does is start a machine, wait for it to say
//! something, and stop it again — including when the caller panics halfway,
//! because a guest left running holds a gigabyte of somebody's memory until
//! they notice. The two things are what no test is to forget. Every boot of
//! a machine says it runs under the Secure Boot its firmware's store gives,
//! and one whose kernel found it otherwise, or went on without saying, is
//! refused at the first reading of its serial line that shows it
//! ([`Machine::said`], decisions 0063 and 0102). And every boot proves,
//! whatever its caller asks, that no enforcer refused the machine anything
//! (the owner, 2026-12-06: any refusal in a VM test fails the test; roadmap
//! M4.97): a machine whose serial line shows a refusal fails its test as it
//! is stopped ([`refused_nothing`]) -- or, where a test names it, whose
//! journal does ([`Machine::judged_by_its_journal`]) -- so that no test
//! boots a machine unjudged.

mod refusals;
mod workspaces;

mod heard;
mod unheard;

mod claims;

mod monitors;

mod appended;

mod power_cut;

mod failing;

// What a test's machines are given, declared before the first starts
// (REQ-CI-641).
mod declared;

mod said;

pub mod probe_data;

use std::num::{NonZeroU32, NonZeroU64};
use std::ops::ControlFlow;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use atomos_qemu::directory::Directory;
use atomos_qemu::launch::{self, Commands, Launched, Life, Look, Unsaid, Wall, whole_lines};
use atomos_qemu::machine::{
    self, Accelerator, BLOCK, Bus, Card, Credential, Disk, Display, End, Format, HardwareAddress,
    Identity, JOURNAL_PORT, Monitor, Network, Port, Processor, Reboot, Serial, SerialNumber, Sound,
    Start, TESTD_PORT, TRANSCRIPT_PORT, Written,
};
use atomos_qemu::serial::{Ending, Log};
use atomos_qemu::tpm::{SWTPM, Tpm};
use atomos_qemu::verdict::{self, Verdict};
use atomos_qemu::{SECURE_FIRMWARE, VARIABLES, monitor};

use crate::timeout::Timeout;
use monitors::MonitorBus;
use workspaces::{WORKSPACES, workspace_in};

pub use claims::{ClaimsTold, PoweredOn, Watched};
pub use declared::{Declared, Machines, declared};
pub use power_cut::{Mark, Moment, Reached, Step};
pub use refusals::{
    FITTING, Records, Refused, judged, judged_provoking, refused_nothing,
    refused_nothing_in_the_journal,
};
pub use said::{DAEMON, Said, TRANSCRIPT, Transcript};
pub use unheard::{Cut, Unheard};
pub use workspaces::{TAKEN_AWAY_BY, Workspace, workspace_holding};

/// Why a machine could not be stopped as it was asked: by its power button
/// ([`Machine::power_off`]), or by QEMU's `quit` ([`Machine::quit`]).
#[derive(Debug, thiserror::Error)]
pub enum Unstopped {
    /// QEMU could not be asked.
    #[error(transparent)]
    Unasked(#[from] monitor::Error),
    /// The machine still ran when its time was up.
    #[error("the machine did not stop within {patience:?} of its power button")]
    Running {
        /// How long it had.
        patience: Duration,
    },
    /// QEMU, told to quit, still ran when its time was up.
    #[error("QEMU did not end within {patience:?} of its quit")]
    Unended {
        /// How long it had.
        patience: Duration,
    },
    /// QEMU, told to quit, ended otherwise than with its status 0: it
    /// failed, killed or aborted, as it read the command or after it, and
    /// what it was to write to its disks may never have been written.
    #[error("QEMU, told to quit, ended with {status}")]
    Failed {
        /// How it ended.
        status: std::process::ExitStatus,
    },
    /// QEMU's end could not be waited for.
    #[error("QEMU's end could not be waited for")]
    Unfollowed(#[from] atomos_syscall_process::Errno),
}

/// The firmware a machine starts in: Debian's OVMF built for Secure Boot,
/// its variables enrolling a db certificate -- the only firmware a machine
/// here starts in (decision 0063): there is no plain OVMF, and no store
/// that enrols nothing. Made by [`Self::enrolled`], and changed from that by
/// [`Self::changed`] alone: a test of what a machine meets where its owner
/// switched Secure Boot off (decision 0102) starts in the same firmware,
/// enrolling the same keys.
#[derive(Debug, Clone)]
pub struct Firmware {
    /// Its variables, which it writes — so each machine gets a copy.
    variables: PathBuf,
    /// What the kernel of a machine started on it says of Secure Boot, as
    /// its variables have it ([`atomos_qemu::variables::Store::secure_boot`]):
    /// read from the store it was made with, never told by a test.
    verdict: Verdict,
}

impl Firmware {
    /// Debian's OVMF built for Secure Boot, starting from a store that
    /// enrols `certificate`, an X.509 certificate in DER, in PK, KEK and db
    /// -- written by atomos's own writer into `workspace`, as `atomos test`
    /// starts a machine whose project holds a db key (roadmap M0.47) -- so that
    /// it enforces Secure Boot and trusts what that certificate's key signs.
    ///
    /// The `effect` stage checks for Debian's files and skips with a name
    /// when they are missing, so a test that gets here and finds nothing
    /// says which stage should have stopped it.
    ///
    /// # Panics
    ///
    /// If the firmware or Debian's empty store is absent, naming it and the
    /// stage that should have caught it; or where the store cannot be
    /// enrolled or written.
    #[must_use]
    pub fn enrolled(certificate: &[u8], workspace: &Path) -> Self {
        Self::enrolled_beside(certificate, &[], workspace)
    }

    /// [`Self::enrolled`], each of `beside` -- X.509 certificates in DER --
    /// in db beside `certificate`: a PC whose db trusts a vendor's
    /// certificate too, as every PC sold trusts Microsoft's UEFI CA, which
    /// signs the shim another distribution's image starts from (Ubuntu's,
    /// for atomos on Ubuntu: roadmap M15.117).
    ///
    /// # Panics
    ///
    /// As [`Self::enrolled`].
    #[must_use]
    pub fn enrolled_beside(certificate: &[u8], beside: &[&[u8]], workspace: &Path) -> Self {
        let blank = std::fs::read(VARIABLES).unwrap_or_else(|why| {
            panic!("{VARIABLES}: {why}; the effect stage checks for it and should have skipped")
        });
        let variables = workspace.join("enrolled.vars.fd");
        let enrolled = atomos_qemu::variables::enrolled(&blank, certificate, beside)
            .expect("Debian's empty store has room for the certificates");
        let verdict = Verdict::of(
            atomos_qemu::variables::read(&enrolled)
                .expect("the store atomos_qemu enrolled reads back as one")
                .secure_boot(),
        );
        std::fs::write(&variables, enrolled).expect("a writable workspace");
        assert!(
            Path::new(SECURE_FIRMWARE).exists(),
            "{SECURE_FIRMWARE} is missing; the effect stage checks for it and should have skipped"
        );
        Self { variables, verdict }
    }

    /// This firmware with its store changed as `changed` changes it -- a
    /// boot entry of the test's own, Secure Boot no longer enforced, as a
    /// machine's owner may leave it (decision 0102) -- written into
    /// `workspace` as `name`: the store a machine of the test starts from,
    /// this one left as it was.
    ///
    /// # Panics
    ///
    /// Where the store cannot be read, has no room for the change, or cannot
    /// be written.
    #[must_use]
    pub fn changed(
        &self,
        workspace: &Path,
        name: &str,
        changed: impl FnOnce(&mut atomos_qemu::variables::Store),
    ) -> Self {
        let held = std::fs::read(&self.variables).expect("the firmware's variables are readable");
        let mut store = atomos_qemu::variables::read(&held)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        changed(&mut store);
        let variables = workspace.join(name);
        std::fs::write(&variables, store.bytes()).expect("a writable workspace");
        Self {
            variables,
            verdict: Verdict::of(store.secure_boot()),
        }
    }
}

/// How much memory a machine gets when nobody says, in mebibytes.
///
/// Enough for a kiosk's browser beside its overlay in memory, and more than
/// a machine at its console needs: its system is read from its slot
/// (decision 0061), not unpacked into memory. A test booting something
/// smaller can say so and get its memory back.
pub const MEMORY: NonZeroU64 = machine::mebibytes(4096);

/// The file in a machine's workspace the line the harness reads it on is
/// kept in, its console's: what every reading of what it said reads.
const HARNESS_LOG: &str = "serial.log";

/// The file in a machine's workspace its own serial line is kept in where
/// it has a harness's line beside it ([`described_with_a_harness_line`]):
/// what its firmware said, and what was asked there.
const OWN_LINE_LOG: &str = "own-line.serial.log";

/// The socket in a machine's workspace a test types on its own serial line
/// at, named after the line as the file it is kept in is, and as `atomos
/// test` names it.
const OWN_LINE_SOCKET: &str = "own-line.sock";

/// The hardware address of a machine's one card, where a test gives it one:
/// QEMU's first, said rather than left to its default, because a settings
/// file binds a network to it.
pub const NETWORK_CARD: &str = "52:54:00:12:34:56";

/// The socket QEMU's VNC server serves a machine's screen on, in its
/// workspace ([`machine::Machine::screen`]).
const SCREEN: &str = "screen.sock";

/// A machine of `workspace`, as the harness starts one unless a test says
/// otherwise: a PC on KVM with [`MEMORY`], one processor, rebooting as a PC
/// does, its variables, its TPM, a machine's screen
/// ([`Display::OF_A_MACHINE`]), its serial line, `ttyS0` -- a socket a test
/// types at as a person at the machine would, and a file, which every
/// reading of what the machine said reads ([`Machine::said`]): the console
/// of a virtual machine's image, and of every image a test writes the line
/// of -- and QMP in the workspace, and nothing else. A test
/// adds the disk it starts from and whatever else it needs, as the
/// description's fields, and starts it with [`Machine::start`]:
///
/// ```
/// use std::path::Path;
///
/// use atomos_qemu::machine::Machine;
/// use atomos_testkit::qemu::{MEMORY, booted_from, described};
///
/// let workspace = Path::new("/var/tmp/machine");
/// let machine = Machine {
///     disks: vec![booted_from(&workspace.join("disk.qcow2"))],
///     ..described(workspace)
/// };
/// assert_eq!(machine.memory, MEMORY);
/// assert_eq!(machine.disks[0].file, workspace.join("disk.qcow2"));
/// ```
///
/// # Panics
///
/// Never: `tpm` is a name a TPM may have.
#[must_use]
pub fn described(workspace: &Path) -> machine::Machine {
    machine::Machine {
        accelerator: Accelerator::Kvm,
        processor: Processor::Newest,
        withheld: Vec::new(),
        processors: NonZeroU32::MIN,
        memory: MEMORY,
        identity: Identity::Virtual,
        reboot: Reboot::Restarts,
        start: Start::Running,
        clock: None,
        directory: workspace.to_owned(),
        variables: workspace.join("vars.fd"),
        tpm: Some(Tpm::named(workspace, "tpm").expect("a name of the TPM's own")),
        serial: Serial::Socket {
            socket: workspace.join(OWN_LINE_SOCKET),
            log: workspace.join(HARNESS_LOG),
            listens: true,
        },
        harness_line: None,
        monitor: workspace.join("qmp.sock"),
        disks: Vec::new(),
        cards: Vec::new(),
        handed: Vec::new(),
        credentials: Vec::new(),
        ports: Vec::new(),
        display: Display::OF_A_MACHINE,
        mode: machine::MODE,
        monitors: None,
        serial_loop: None,
        traced: None,
        iommu: machine::Iommu::None,
        screen: workspace.join(SCREEN),
        // Chosen as it starts ([`Machine::start`]): vgem's.
        render_node: None,
        sound: Sound::None,
        measurement: None,
    }
}

/// [`described`], for a machine whose image names no serial console, the
/// one a machine whose console is its screen ships with: its own serial
/// line, `ttyS0`, kept apart (`own-line.serial.log`), where its firmware speaks
/// and the keyring's agent asks, and the harness's line after it, `ttyS1`,
/// which its test image names a console, the machine's screen last, and
/// has the journal forwarded to by name
/// (`atomos_image_names::HARNESS_CONSOLE`), and every reading of what it
/// said reads (`serial.log`). A virtual machine's image names `ttyS0`
/// its console and is read there ([`described`]): Linux binds a serial
/// console to one port, the first named
/// (`atomos_test_image::fitting::read_on_its_serial_console`).
///
/// # Panics
///
/// Never, as [`described`].
#[must_use]
pub fn described_with_a_harness_line(workspace: &Path) -> machine::Machine {
    machine::Machine {
        serial: Serial::Socket {
            socket: workspace.join(OWN_LINE_SOCKET),
            log: workspace.join(OWN_LINE_LOG),
            listens: true,
        },
        harness_line: Some(Serial::Logged {
            log: workspace.join(HARNESS_LOG),
        }),
        ..described(workspace)
    }
}

/// The disk a machine starts from: for an image tested as the image made
/// from it for a test (Q-184), an overlay of its own that holds its ESP
/// again around the test image's UKI (`atomos_image::overlay`), as `atomos
/// test` starts one. The `vm` target's own shape (§14a): one qcow2 file on
/// a virtio disk, the firmware finding the EFI System Partition on it by
/// its partition table. Written to, as a machine's disk is -- an overlay's
/// image beneath it never -- so that what it keeps, its ID on its ESP and
/// its pools, is there when it starts again.
#[must_use]
pub fn booted_from(image: &Path) -> Disk {
    Disk {
        file: image.to_owned(),
        format: Format::Qcow2,
        bus: Bus::Virtio,
        slot: None,
        serial: None,
        written: Written::Kept,
        boot_order: None,
        block: BLOCK,
        physical: BLOCK,
    }
}

/// An EFI System Partition that is a directory, which QEMU serves as a FAT
/// disk on the chipset's first SATA port: a machine started from it is a
/// guest of the firmware and of what it starts from the ESP alone, with
/// nothing on the host to make a file system.
#[must_use]
pub fn esp(directory: &Path) -> Disk {
    Disk {
        format: Format::Directory,
        bus: Bus::Sata,
        ..booted_from(directory)
    }
}

/// The `n`th disk beside a machine's own, a raw file on `bus`: on virtio a
/// plain disk -- a pool's member, or one an installer writes; on SATA, an ATA
/// disk that answers SMART, on `NVMe` one that answers for its health as
/// `NVMe` does, on USB a stick, and on SCSI a disk that answers its pages
/// of vital product data, each with the serial `ATOMOS-SATA-<n>`,
/// `ATOMOS-NVME-<n>`, `ATOMOS-USB-<n>` or `ATOMOS-SCSI-<n>`.
#[must_use]
pub fn beside(file: &Path, bus: Bus, n: usize) -> Disk {
    Disk {
        format: Format::Raw,
        bus,
        serial: match bus {
            Bus::Virtio | Bus::Bridged => None,
            Bus::Sata => Some(serial_number(&format!("ATOMOS-SATA-{n}"))),
            Bus::Nvme => Some(serial_number(&format!("ATOMOS-NVME-{n}"))),
            Bus::Usb => Some(serial_number(&format!("ATOMOS-USB-{n}"))),
            Bus::Scsi { .. } => Some(serial_number(&format!("ATOMOS-SCSI-{n}"))),
        },
        ..booted_from(file)
    }
}

/// A card with the hardware address `address` a settings file binds a
/// network to -- or the slot `slot`, where it binds it by that (Q-119):
/// `0x10` is `pci-0000:00:10.0` -- plugged into `network`: QEMU's own,
/// [`Network::User`], for a way out through this host, or a wire between
/// two machines, [`Network::Stream`].
///
/// # Panics
///
/// Where `address` is no hardware address: a test's own constant.
#[must_use]
pub fn card(address: &str, slot: Option<u8>, network: Network) -> Card {
    Card {
        address: address
            .parse::<HardwareAddress>()
            .unwrap_or_else(|why| panic!("a test's card: {why}")),
        slot,
        network,
        capture: None,
    }
}

/// The serial number `number`, as a disk answers with it.
///
/// # Panics
///
/// Where it is none a disk could answer with: a test's own constant.
#[must_use]
pub fn serial_number(number: &str) -> SerialNumber {
    number
        .parse()
        .unwrap_or_else(|why| panic!("a test's disk: {why}"))
}

/// QEMU's own network, IPv4 alone, with nothing forwarded to the machine.
#[must_use]
pub fn user_network() -> Network {
    Network::User {
        forwards: Vec::new(),
        address: None,
    }
}

/// A directory below `under`, made, whose path alone is longer than a
/// socket's address holds wherever `under` lies: where a test proves a
/// socket is reached by its name in its directory however deep that lies,
/// as a run's directory under a deep cache (CONTRIBUTING §5d rule 40).
///
/// # Panics
///
/// Where it cannot be made.
#[must_use]
pub fn deeper_than_an_address(under: &Path) -> PathBuf {
    let deep = under.join("a-directory-that-lies-deeper-than-a-socket-s-address-holds".repeat(2));
    std::fs::create_dir_all(&deep).expect("a directory deeper than an address");
    deep
}

/// The deepest directory `directories` are all below: the directory a
/// machine on a wire of another's is started in, as every socket it is
/// told is below the directory it is started in -- its own, in its
/// directory, and the wire, in the other's (`atomos_qemu::directory`). For
/// two machines of one test, each in a [`Workspace::directory`], the
/// test's workspace.
///
/// # Panics
///
/// Where `directories` is empty or holds a relative path: a test's own
/// list.
#[must_use]
pub fn enclosing(directories: &[&Path]) -> PathBuf {
    assert!(
        directories.iter().all(|directory| directory.is_absolute()),
        "the machines' directories are absolute: {directories:?}"
    );
    let (first, rest) = directories
        .split_first()
        .expect("a directory of one machine at least");
    first
        .ancestors()
        .find(|ancestor| rest.iter().all(|directory| directory.starts_with(ancestor)))
        .expect("the last ancestor, the root, is every absolute path's")
        .to_owned()
}

/// The line to the daemon of the machine of `workspace`, which
/// [`Machine::told`] asks on (docs/boot/testd.md, "Asked on its
/// line").
#[must_use]
pub fn asked(workspace: &Path) -> Port {
    Port {
        name: TESTD_PORT.to_owned(),
        end: End::Socket(workspace.join(ASKED)),
    }
}

/// The file a machine's journal is written into as it is written, in its
/// directory (docs/boot/testd.md, "Its journal, as it is written"): every
/// start's entries, appended, which the test's record keeps where the test
/// fails ([`crate::evidence`]).
pub const JOURNAL: &str = "journal.export";

/// `described` as the harness starts every machine: with the port its
/// journal leaves it by ([`JOURNAL_PORT`]), into [`JOURNAL`], and the port
/// its daemon's transcript is written on ([`TRANSCRIPT_PORT`]), into
/// [`TRANSCRIPT`], each in its own workspace, `workspace`, where it is
/// described without it -- a test that names its ports names the line to
/// its daemon, and every machine's journal is kept for its failure and its
/// daemon's lines judged from its transcript all the same. In its
/// workspace, not in the directory QEMU starts in: machines that stand on
/// one another's wires share that directory, and two journals appended to
/// one file would be one journal of neither.
#[must_use]
pub fn journalled(described: &machine::Machine, workspace: &Path) -> machine::Machine {
    let mut journalled = described.clone();
    for (name, file) in appended::APPENDED {
        if journalled.port(name).is_none() {
            journalled.ports.push(Port {
                name: name.to_owned(),
                end: End::File(workspace.join(file)),
            });
        }
    }
    journalled
}

/// The claims a test knows fail where it boots the machine, each an id or
/// the beginning of ids ending in `/` or `:`: the system credential
/// `atomos.failing`, by which the daemon asks and says them, and does not
/// wait for them while the machine settles (docs/boot/testd.md). None where
/// none does.
#[must_use]
pub fn failing(claims: &[&str]) -> Option<Credential> {
    (!claims.is_empty()).then(|| credential("atomos.failing", &claims.join(" ")))
}

/// The attack round asked of the machine (decision 0152): the system
/// credential `atomos.attacks`, by which its daemon makes its attacks --
/// each claim that freezes, kills or starves the workload to prove itself
/// -- after every other claim of its start: what `atomos test` hands the
/// machine it tests, and an effect test the one machine of its kind it asks
/// them of. Without it, each attack is said to be that round's, and
/// none is made.
#[must_use]
pub fn attacked() -> Credential {
    credential("atomos.attacks", "asked")
}

/// The start's round deferred until its line asks it (docs/boot/testd.md,
/// "Asked on its line"): the system credential `atomos.deferred`, by which
/// its daemon opens its line ([`asked`]), says `TESTD deferred until asked`
/// and makes the round -- `TESTD round 1` to its summary, which
/// [`Machine::ask_again`] reads -- once told `ask`: for a machine some of
/// whose claims another machine answers for, which the test starts once
/// the daemon waits.
#[must_use]
pub fn deferred() -> Credential {
    credential("atomos.deferred", "asked")
}

/// The credential `name` of systemd's, `value` on QEMU's command line: for
/// what a test hands a machine, never a secret of anybody's.
#[must_use]
pub fn credential(name: &str, value: &str) -> Credential {
    Credential::Value {
        name: name.to_owned(),
        value: value.to_owned(),
    }
}

/// On a bench ([`Identity::Bench`]), its BIOS table in `workspace`: a
/// machine systemd takes for hardware rather than a virtual machine, which
/// is how what runs on real hardware alone -- `smartd`, for the disks
/// beside it that answer SMART -- is tested.
#[must_use]
pub fn bench(workspace: &Path) -> Identity {
    Identity::Bench {
        table: workspace.join("bios.smbios"),
    }
}

/// The socket of the line to the daemon, in the machine's workspace.
const ASKED: &str = "asked.sock";

/// The file QEMU says what it says in, in the machine's workspace: never
/// the test's own output, so that a refusal is found beside the machine it
/// refused.
const QEMU_LOG: &str = "qemu.log";

/// Why a machine's screen cannot be drawn on this host.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Undrawn {
    /// It draws in 3D, and this host has no render node of vgem's.
    #[error(
        "the machine's screen draws in 3D, and this host has no render node of vgem's to draw it \
         on (its render nodes: {nodes}): load it, `modprobe vgem`, and put the user in the group \
         render (ci/host-setup.sh, the setting render-node)"
    )]
    NoVgem {
        /// The render nodes it has, said; `none` where there is none.
        nodes: String,
    },
}

/// `described`, a screen of it that draws in 3D drawn on vgem's render node
/// among `nodes` where it names none (`atomos_qemu::render::of_vgem`): a
/// test's pictures are llvmpipe's on this host's processor, the drawer its
/// references were blessed under, never a GPU's the host may have.
///
/// # Errors
///
/// [`Undrawn::NoVgem`]: a screen that draws in 3D on a host without
/// vgem's node.
fn drawn_on(
    described: machine::Machine,
    nodes: &[atomos_qemu::render::RenderNode],
) -> Result<machine::Machine, Undrawn> {
    if !described.display.draws_in_3d() || described.render_node.is_some() {
        return Ok(described);
    }
    let vgem = atomos_qemu::render::of_vgem(nodes).ok_or_else(|| Undrawn::NoVgem {
        nodes: if nodes.is_empty() {
            "none".to_owned()
        } else {
            nodes
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        },
    })?;
    Ok(machine::Machine {
        render_node: Some(vgem.path.clone()),
        ..described
    })
}

/// A running machine: a PC under Secure Boot, on [`Firmware`] that enrols a
/// db certificate, with a TPM, `swtpm`, its state in its workspace (decision
/// 0063) -- its kernel held to that at every reading of what it says
/// ([`Self::said`]). Launched by the one launch of a machine
/// ([`launch::launch`]) and waited on by its one watch
/// ([`Launched::watch`]). Stopping it is [`Drop`]'s business.
#[derive(Debug)]
pub struct Machine {
    /// The bus its D-Bus display is on, where it has monitors, and the
    /// test's connection there: stopped with it, before its directory,
    /// which the bus's socket is in.
    monitors: Option<MonitorBus>,
    /// QEMU and its TPM, the directory QEMU was started in held open --
    /// its sockets are reached through it, and their addresses are its
    /// while it is held -- and its lines: its own serial line, what a test
    /// types goes down, and the line to its daemon, where it is asked
    /// again, each connected the first time it is used.
    launched: Launched,
    /// Its journal, as it is handed out ([`JOURNAL_PORT`]): what its
    /// stops are judged by.
    journal: appended::Appended,
    /// Its daemon's transcript ([`TRANSCRIPT_PORT`]): what the daemon's
    /// lines are read from.
    transcript: appended::Appended,
    /// What its kernel is to say of Secure Boot, and the store that says
    /// so: its firmware's.
    secure_boot: (Verdict, PathBuf),
    /// Its screen, read over QEMU's VNC server: connected once QEMU has
    /// answered QMP's capabilities ([`seen_once_served`]), from its
    /// firmware's first picture on, and held for its life; none where it
    /// has no screen.
    screen: Option<std::sync::Mutex<crate::rfb::Screen>>,
    /// Its workspace, where a picture of its screen is kept.
    workspace: PathBuf,
    /// What it holds while it runs: the directory its monitors' bus was
    /// addressed through, held open, and its memory, reserved at its run's
    /// broker where the run names one (`atomos_qemu::reservation`), given
    /// back once the machine has been stopped, as a field is dropped after
    /// [`Drop::drop`] has run.
    _held: (Directory, atomos_qemu::reservation::Reservation),
    /// Where its end reads the kernel's records from: its serial line, but
    /// where a test names its journal ([`Self::judged_by_its_journal`]).
    records: Records,
    /// The profile whose refusals the test provokes, where it does
    /// ([`Self::provoking`]): each excused at its end, and wanted.
    provoked: Option<&'static str>,
    /// The refusals the test provokes, each its program's
    /// ([`Self::excusing`]): each excused, and wanted.
    excused: Vec<atomos_test_world::refusal::Borne>,
}

impl Machine {
    /// The machine `described` started on `firmware`, its files in
    /// `workspace`: its firmware's variables a copy of `firmware`'s, then
    /// launched as `atomos test` launches its machines
    /// ([`launch::launch`]) -- a bench's BIOS table written, its TPM living
    /// as long as the disk it starts from, manufactured within an answer's
    /// patience of its own time and started, keeping the commands it is
    /// given ([`Tpm::commands`]), and QEMU told what
    /// [`machine::Machine::arguments`] says, by its absolute path, never
    /// along `PATH`, started in the description's directory, which its
    /// sockets are named in and reached through, with an environment
    /// written whole (`cleared_environment`): nothing of the
    /// test's own -- `ATOMOS_BLESS` among it -- reaches the machine or what
    /// it draws; what QEMU says goes to `qemu.log` in `workspace`. A
    /// machine described as held
    /// ([`Start::Held`]) has every device made and nothing run. A recorded
    /// disk's log ([`Written::Recorded`]) is made empty. A machine
    /// with monitors ([`machine::Monitors`]) has their bus served first,
    /// and each monitor told its virtio GPU once QEMU has joined it, before
    /// the machine runs. In a
    /// measured run ([`crate::measured`]), a machine described without a
    /// share is given one of its own.
    ///
    /// # Panics
    ///
    /// If the firmware variables cannot be copied, or it cannot be
    /// launched ([`launch::Error`]): its description cannot be told, its
    /// directory not opened, QEMU is not installed, or `swtpm` -- every
    /// machine's TPM (decision 0063) -- does not start, all of which the
    /// `effect` stage checks for before it runs anything; or if its run's
    /// broker refuses its memory -- its test declared no machines
    /// ([`declared`]), or this one takes them past the declaration -- or
    /// cannot be asked.
    #[must_use]
    pub fn start(firmware: &Firmware, workspace: &Path, described: &machine::Machine) -> Self {
        std::fs::copy(&firmware.variables, &described.variables)
            .expect("the firmware variables are readable");
        // Each recorded disk's log made empty: QEMU's file driver opens a
        // file that is there, and this start's record is the log's whole.
        for disk in &described.disks {
            if let Written::Recorded { log } = &disk.written {
                std::fs::File::create(log).expect("a writable workspace");
            }
        }
        let started = journalled(&crate::measured::shared(described), workspace);
        let started = drawn_on(started, &atomos_qemu::render::host())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // Each read from where its file ends now: an earlier machine of the
        // workspace's are not this one's.
        let journal = appended::Appended::port(&started, JOURNAL_PORT);
        let transcript = appended::Appended::port(&started, TRANSCRIPT_PORT);
        let prepared = prepared(&started);
        // Its monitors' bus, served before QEMU joins it -- and before its
        // TPM starts, which only the machine made of them stops.
        let monitors = prepared.bus.as_deref().map(MonitorBus::serving);
        let launched = launch::launch(
            &started,
            cleared_environment(),
            &workspace.join(QEMU_LOG),
            Commands::Recorded,
            &crate::timeout::Timeout::Answer,
        )
        .unwrap_or_else(|error| {
            panic!(
                "the machine in {} was not launched: {}",
                started.directory.display(),
                atomos_error::said(&error)
            )
        });

        // Its screen, once QEMU has made its displays; none where QEMU
        // ended first -- its port taken, its own error said -- which the
        // machine then says as it ended.
        let screen = served(&launched).map(std::sync::Mutex::new);
        let mut started = Self {
            monitors,
            launched,
            journal,
            transcript,
            secure_boot: (firmware.verdict, firmware.variables.clone()),
            screen,
            workspace: workspace.to_owned(),
            _held: (prepared.directory, prepared.reservation),
            records: Records::Console,
            provoked: None,
            excused: Vec::new(),
        };
        // Held until its monitors are told (`Machine::arguments`).
        started.given_its_monitors(described);
        started
    }

    /// `monitor` plugged into the head `head` of its virtio GPU, in place
    /// of the one there: QEMU makes the head's EDID anew and tells the
    /// GPU's driver its display changed, as a monitor plugged in does.
    /// QEMU has taken the change once this returns and makes it on its
    /// main loop's next pass; the guest hears of it as it does.
    ///
    /// # Panics
    ///
    /// Where the machine was started without monitors, or QEMU refuses or
    /// does not answer.
    pub fn plug(&mut self, head: usize, monitor: &Monitor) {
        self.monitors
            .as_mut()
            .expect("a machine started with monitors: its description has some")
            .told(head, monitor);
    }

    /// Every claim answered again, in a round of its own (docs/boot/testd.md,
    /// "Asked on its line"): what the machine said from the round's line to its
    /// summary's, which the round's answers are in.
    ///
    /// # Panics
    ///
    /// Where it was not started to be asked again ([`asked`]), or no
    /// round ended within `patience`.
    pub fn ask_again(&mut self, patience: Duration) -> Transcript {
        self.told("ask", |said| round_in(said).map(str::to_owned), patience)
    }

    /// Each place it writes to filled until a write is refused, held full
    /// and emptied, by its daemon -- a pool's room watch started while it
    /// is full and again once it is emptied (docs/boot/testd.md, "Asked on
    /// its line"; Q-265, Q-296): what it said of each place, `TESTD full
    /// <place> <bytes>` or why after a tab, a pool's steps before it,
    /// `TESTD full watched <pool>`, `emptied` and `again`, to its `TESTD
    /// full done`.
    ///
    /// # Panics
    ///
    /// Where it was not started to be asked again ([`asked`]), or the
    /// daemon did not say it was done within `patience`.
    pub fn filled(&mut self, patience: Duration) -> Transcript {
        self.told("full", |said| filled_in(said).map(str::to_owned), patience)
    }

    /// The claim `id` broken by its daemon, as its breaking run breaks it
    /// (docs/boot/testd.md, "Asked on its line"): the daemon's line that
    /// says so, `TESTD broke <id> <outcome>` -- the outcome its breaker
    /// plans (2c3f263df1b) -- or `TESTD broke <id>` with why after a tab
    /// where it was not broken.
    ///
    /// # Panics
    ///
    /// Where it was not started to be asked again ([`asked`]), or the
    /// daemon said nothing of it within `patience`; and at once where it
    /// said the claim broken with no outcome, or one that is none of the
    /// daemon's words (`broken_as_said`).
    pub fn broke(&mut self, id: &str, patience: Duration) -> Transcript {
        let said = self.told(
            &format!("break {id}"),
            |said| of_the_claim(said, Some("broke"), id).map(str::to_owned),
            patience,
        );
        if let Err(why) = broken_as_said(said.as_str(), id) {
            panic!("{}", atomos_error::said(&why));
        }
        said
    }

    /// The claim `id` mended by its daemon, once [`Self::broke`] broke it:
    /// the daemon's line that says so, `TESTD mended <id>`, with why after
    /// a tab where it was not.
    ///
    /// # Panics
    ///
    /// As [`Self::broke`].
    pub fn mended(&mut self, id: &str, patience: Duration) -> Transcript {
        self.told(
            &format!("mend {id}"),
            |said| of_the_claim(said, Some("mended"), id).map(str::to_owned),
            patience,
        )
    }

    /// The claim `id` asked once by its daemon, as a round asks it: its
    /// answer, `TESTD <verdict> <id> [<origin>]` and what follows it on its
    /// line.
    ///
    /// # Panics
    ///
    /// As [`Self::broke`].
    pub fn asked_once(&mut self, id: &str, patience: Duration) -> Transcript {
        self.told(
            &format!("ask {id}"),
            |said| of_the_claim(said, None, id).map(str::to_owned),
            patience,
        )
    }

    /// What `unit`'s processes were woken for over `span` of the machine's
    /// own time, by its daemon (docs/boot/testd.md, "Asked on its line"):
    /// its line, `TESTD woken <unit> <span> <voluntary> <involuntary>
    /// <processor> <processes>`, or `TESTD woken failed` and why after a
    /// tab.
    ///
    /// # Panics
    ///
    /// Where it was not started to be asked again ([`asked`]), or the
    /// daemon did not answer within `span` and `patience` after it.
    pub fn woken(&mut self, unit: &str, span: Duration, patience: Duration) -> Transcript {
        self.told(
            &format!("woken {unit} {}", span.as_secs()),
            |said| woken_in(said).map(str::to_owned),
            span + patience,
        )
    }

    /// `line` told the daemon on its line (docs/boot/testd.md, "Asked on its
    /// line"), and what the machine said from then that `answered` finds the
    /// whole answer in -- once it does, within `patience`: what each part of
    /// the machine held, `memory` told it ([`memory`]), among them.
    ///
    /// # Panics
    ///
    /// Where it was not started to be asked again ([`asked`]), or no
    /// answer ended within `patience`.
    pub fn told(
        &mut self,
        line: &str,
        answered: impl Fn(&str) -> Option<String>,
        patience: Duration,
    ) -> Transcript {
        let _told = crate::evidence::told(self.launched.serial(), line);
        let from = self.transcript().as_str().len();
        self.launched.tell(line).unwrap_or_else(|error| {
            panic!(
                "the line to the daemon, of a machine started to be asked again -- its ports \
                 hold qemu::asked: {}",
                atomos_error::said(&error)
            )
        });
        // Looked at as the transcript is written, the one watch of the
        // machine woken by it -- what QEMU writes there, followed beside
        // the serial line -- and by QEMU's end.
        let watched = self.watch_said(&mut self.followed(), patience, |_, _| {
            self.transcript()
                .as_str()
                .get(from..)
                .and_then(&answered)
                .map_or(ControlFlow::Continue(None), ControlFlow::Break)
        });
        let Ok(answer) = watched else {
            let said = self.transcript();
            panic!(
                "{}",
                crate::timed::unanswered(
                    line,
                    patience,
                    said.as_str().get(from..).unwrap_or_default()
                )
            )
        };
        Transcript::of(answer)
    }

    /// Pull the cable of its card `index` -- in the order its cards were
    /// given -- or plug it back in.
    ///
    /// # Errors
    ///
    /// When QEMU cannot be asked, or the machine has no such card.
    pub fn cable(&self, index: usize, plugged: bool) -> Result<(), monitor::Error> {
        monitor::cable(self.launched.monitor(), &format!("card{index}"), plugged)
    }

    /// A connection of the test's own to the machine's QMP, for the events
    /// it waits for (`monitor::Qmp::awaited`): made before what the event
    /// follows, as an event QEMU sends while nobody listens is gone.
    ///
    /// # Errors
    ///
    /// When QEMU cannot be asked.
    pub fn monitor(&self) -> Result<monitor::Qmp, monitor::Error> {
        monitor::Qmp::connect(self.launched.monitor())
    }

    /// Press its reset button: started again at once, nothing shut down.
    ///
    /// # Errors
    ///
    /// When QEMU cannot be asked.
    pub fn reset(&self) -> Result<(), monitor::Error> {
        monitor::reset(self.launched.monitor())?;
        crate::evidence::reset(self.launched.serial());
        Ok(())
    }

    /// What its screen shows now: the frame as of a request for the whole
    /// of it answered by QEMU's VNC server, which answers at its display's
    /// next refresh, after every change the guest made before it
    /// ([`crate::rfb::Screen::shown`]).
    ///
    /// # Errors
    ///
    /// The machine has no screen, or its VNC server did not answer within
    /// [`Timeout::Answer`] or broke its protocol.
    pub fn screen(&self) -> Result<crate::screen::Picture, crate::screen::Error> {
        let mut screen = self.screen_held()?;
        Ok(screen.shown(Timeout::Answer.duration())?.clone())
    }

    /// The next change of its screen, as its VNC server sends it -- what
    /// changed of the frame, applied to the frame [`Self::shown`] answers --
    /// or none where nothing changed by `until`: what a test waits on in
    /// place of looking at the screen again and again
    /// ([`crate::rfb::Screen::changed`]).
    ///
    /// # Errors
    ///
    /// The machine has no screen, or its VNC server broke its protocol or
    /// the connection.
    pub fn screen_changed(
        &self,
        until: Instant,
    ) -> Result<Option<crate::rfb::Changed>, crate::screen::Error> {
        let mut screen = self.screen_held()?;
        Ok(screen.changed(until)?)
    }

    /// The frame as the last change of its screen left it, read before
    /// ([`Self::screen`], [`Self::screen_changed`]), with nothing asked of
    /// QEMU.
    ///
    /// # Errors
    ///
    /// The machine has no screen.
    pub fn shown(&self) -> Result<crate::screen::Picture, crate::screen::Error> {
        Ok(self.screen_held()?.picture().clone())
    }

    /// The pointer's image as its VNC server's Cursor pseudo-encoding last
    /// sent it; none where none was sent, or the last held no pixel.
    ///
    /// # Errors
    ///
    /// The machine has no screen.
    pub fn pointer(&self) -> Result<Option<crate::rfb::Cursor>, crate::screen::Error> {
        Ok(self.screen_held()?.cursor().cloned())
    }

    /// Its screen's connection, held by this caller until the guard is
    /// dropped.
    fn screen_held(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, crate::rfb::Screen>, crate::screen::Error> {
        let screen = self.screen.as_ref().ok_or(crate::screen::Error::NoScreen)?;
        // A test that panicked while it held the connection left it as its
        // last whole update left it: each is applied whole.
        Ok(screen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner))
    }

    /// `picture` kept among its files as `name`, beside its serial line,
    /// which a failed run's files keep: the file it is in.
    ///
    /// # Errors
    ///
    /// When the file cannot be written.
    pub fn keep(
        &self,
        picture: &crate::screen::Picture,
        name: &str,
    ) -> Result<PathBuf, std::io::Error> {
        let file = self.workspace.join(name);
        std::fs::write(&file, picture.ppm())?;
        Ok(file)
    }

    /// Press each key once, in order, by where it is on the keyboard: QEMU's
    /// names for keys are a US keyboard's, and the machine's layout decides
    /// what each one types.
    ///
    /// # Errors
    ///
    /// When QEMU cannot be asked, or does not know a key.
    pub fn press(&self, keys: &[&str]) -> Result<(), crate::screen::Error> {
        crate::screen::press(self.launched.monitor(), keys)
    }

    /// Press the keys together and let them go, by where they are on the
    /// keyboard, as [`Machine::press`] names them.
    ///
    /// # Errors
    ///
    /// When QEMU cannot be asked, or does not know a key.
    pub fn press_together(&self, keys: &[&str]) -> Result<(), crate::screen::Error> {
        crate::screen::press_together(self.launched.monitor(), keys)
    }

    /// Shut the machine down as its power button does, and wait until it has
    /// stopped: what a test that looks at its disk afterwards needs, the
    /// guest's filesystems committed and unmounted rather than cut off.
    ///
    /// # Errors
    ///
    /// When QEMU cannot be asked, or the machine has not stopped in time.
    pub fn power_off(&mut self, patience: Duration) -> Result<Said, Unstopped> {
        let _shutting_down = crate::evidence::shutting_down(self.launched.serial());
        monitor::power_button(self.launched.monitor())?;
        let said = self.ended_within(patience);
        match self.launched.ended() {
            Ok(Some(_)) => Ok(said),
            _ => Err(Unstopped::Running { patience }),
        }
    }

    /// Tell QEMU to quit ([`monitor::Qmp::quit`]), and wait until it has
    /// ended with its status 0: what a test that reads its disks afterwards
    /// needs, QEMU's writes to them flushed rather than cut off -- a guest
    /// that is not to shut down first, which [`Self::power_off`] asks.
    ///
    /// An end of QEMU's monitor is its answer to `quit` as much as the
    /// answer itself (measurement 0417), so the end alone does not tell a
    /// QEMU that took its leave from one that failed as it read the
    /// command: its status does.
    ///
    /// The end waited for is QEMU's own, its process's: a machine that has
    /// halted says nothing more and its QEMU runs on, so that
    /// [`Self::finished`], which a halt ends, would look at a QEMU that is
    /// still taking its leave.
    ///
    /// # Errors
    ///
    /// When QEMU cannot be told, has not ended within `patience`, or ended
    /// otherwise than with its status 0; or when its end cannot be waited
    /// for.
    pub fn quit(&mut self, patience: Duration) -> Result<Said, Unstopped> {
        // Taken while it is not reaped yet, so that it is QEMU whatever
        // becomes of its ID.
        let qemu = crate::processes::Followed::of(self.launched.pid())?;
        let _waiting = crate::evidence::waiting(self.launched.serial());
        monitor::Qmp::connect(self.launched.monitor())?.quit()?;
        qemu.ended_within(patience)?;
        crate::evidence::heard(self.launched.serial());
        let said = self.said();
        match self.launched.ended() {
            Ok(Some(status)) if status.success() => Ok(said),
            Ok(Some(status)) => Err(Unstopped::Failed { status }),
            _ => Err(Unstopped::Unended { patience }),
        }
    }

    /// Types `line` on the machine's own serial line, `ttyS0`, and ends it,
    /// as a person at it would. Withheld from the test's record from now on,
    /// as what a test types into a program is (`crate::evidence`): a vault's
    /// passphrase is typed so.
    ///
    /// # Panics
    ///
    /// If the serial line cannot be reached: the machine is not running, or
    /// QEMU ended before it opened it.
    pub fn type_line(&self, line: &str) {
        crate::evidence::typed(line.as_bytes());
        self.launched
            .type_at(&format!("{line}\r"))
            .unwrap_or_else(|error| {
                panic!(
                    "the line is typed on the serial line QEMU opened: {}",
                    atomos_error::said(&error)
                )
            });
    }

    /// QEMU's process: whose sockets the ports it forwards to the guest
    /// are, which `listening::started` proves its own.
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.launched.pid()
    }

    /// Everything the machine has said so far -- every reading of its
    /// serial line is this one -- where its kernel found Secure Boot as its
    /// firmware's store says: the verdict Linux says once a boot, `Secure
    /// boot enabled` on a store that enforces it, `Secure boot disabled` on
    /// one a test switched off ([`Firmware::changed`]) -- said in every boot
    /// before the boot shows it started ([`atomos_qemu::verdict::breach`]).
    ///
    /// Beside it, what its test daemon said, as its transcript holds it
    /// ([`Said::transcript`]): every whole record while QEMU runs, and
    /// every record once it has ended.
    ///
    /// # Panics
    ///
    /// Where its kernel said it found Secure Boot otherwise, or a boot went
    /// on without its kernel saying it: naming the line, the store, and the
    /// decisions it breaks. Where its daemon's transcript is torn, or cut
    /// by QEMU's end ([`atomos_test_world::transcript::Torn`]).
    #[must_use]
    pub fn said(&self) -> Said {
        // Asked before either is read: what QEMU wrote before it ended is
        // all in the files.
        let ended = self.ended();
        let console = self.launched.said();
        let (expected, variables) = &self.secure_boot;
        if let Some(breach) = verdict::breach(*expected, &console) {
            panic!("{}", verdict::refusal(*expected, breach, variables));
        }
        Said::new(console, said::read(&self.transcript, ended))
    }

    /// What its test daemon has said so far, as its transcript holds it
    /// ([`Self::said`]).
    ///
    /// # Panics
    ///
    /// As [`Self::said`].
    #[must_use]
    pub fn transcript(&self) -> Transcript {
        said::read(&self.transcript, self.ended())
    }

    /// Whether QEMU has ended -- reaped the first time it is seen ended,
    /// its TPM stopped then -- or cannot be asked, which is an end too.
    fn ended(&self) -> bool {
        !matches!(self.launched.ended(), Ok(None))
    }

    /// Everything the machine has said on its own serial line, `ttyS0`, so
    /// far: what its firmware and its boot loader said, what was asked
    /// there -- and, where its image names that line a console, what its
    /// kernel said.
    #[must_use]
    pub fn said_on_its_own_line(&self) -> String {
        String::from_utf8_lossy(&std::fs::read(self.launched.own_line()).unwrap_or_default())
            .into_owned()
    }

    /// The journal it handed out up to now, in journald's export format,
    /// every start's entries in the order written (docs/boot/testd.md,
    /// "Its journal, as it is written"): what [`crate::stops`] judges its
    /// stops by. Empty where its port's end is no file or nothing was
    /// written yet.
    #[must_use]
    pub fn journal(&self) -> Vec<u8> {
        self.journal.whole()
    }

    /// Its own part of [`Machine::journal`]: what it handed out itself, from
    /// where the workspace's file ended as it started, every start's
    /// entries since -- what its own console is held against
    /// ([`crate::stops::every_stop_handed_over`],
    /// [`crate::stops::last_start`]).
    #[must_use]
    pub fn own_journal(&self) -> Vec<u8> {
        self.journal.own()
    }

    /// Wait until the machine has stopped itself, and return what it said.
    ///
    /// For a guest that powers off when it is done. One that does not — a
    /// machine sitting at a login prompt — never will,
    /// and [`Self::until`] is the question to ask about those.
    ///
    /// Returns what was said either way, because a machine that did not stop
    /// is something the caller has to be able to show.
    #[must_use]
    pub fn finished(&mut self, patience: Duration) -> Said {
        let _waiting = crate::evidence::waiting(self.launched.serial());
        self.ended_within(patience)
    }

    /// [`Self::finished`], heard by the test's record as each of its lines
    /// ends, so that a phase it says it reached -- a restart, the test
    /// daemon's first line -- is dated near when it said so, not at the
    /// wait's end: the one watch, until QEMU's end, the machine's halt, or
    /// the patience. Its TPM is stopped as QEMU ends ([`Launched::ended`]),
    /// so that the next machine of the same workspace finds the TPM's state
    /// unlocked.
    fn ended_within(&mut self, patience: Duration) -> Said {
        let _ended = self.watch_said(&mut self.followed(), patience, |_, woken| {
            if woken != Some(Ending::Grew) {
                crate::evidence::heard(self.launched.serial());
            }
            ControlFlow::<(), Option<Instant>>::Continue(None)
        });
        self.said()
    }

    /// Wait until the machine has said any one of these, and return what it
    /// said. A marker is looked for in its words, escape sequences gone
    /// ([`plain`]); what is returned is as it was said.
    ///
    /// For a boot that is meant to fail: which line comes last depends on how
    /// it failed, so waiting for all of them would be waiting for lines that
    /// were never going to come.
    ///
    /// # Panics
    ///
    /// Where it said none of them by the end of the wait ([`Unheard`]).
    #[must_use]
    #[track_caller]
    pub fn until_any(&self, markers: &[&str], patience: Duration) -> Said {
        self.waiting_for(&format!("any of {markers:?}"), patience, |said| {
            said.holds_any(markers)
        })
    }

    /// Wait until the machine stops at `prompt` -- what it said ends with
    /// it, on a line it leaves open because it waits for an answer, which no
    /// wait for whole lines ever sees, the blanks a screen's line is padded
    /// with after it left out (a boot loader's menu, drawn and waiting) --
    /// or has said any one of `or_any`; and return all it said.
    ///
    /// # Panics
    ///
    /// Where the wait ends neither asked nor having said any of `or_any`
    /// ([`Unheard`]): its patience spent, QEMU ended, or the machine
    /// halted.
    #[must_use]
    #[track_caller]
    pub fn until_asked(&self, prompt: &str, or_any: &[&str], patience: Duration) -> Said {
        let _waiting = crate::evidence::waiting(self.launched.serial());
        let mut log = self.followed();
        let watched = self.watch_said(&mut log, patience, |log, _| {
            crate::evidence::heard(self.launched.serial());
            self.held_to_its_verdict(log);
            let said = self.all_said(log);
            let asked = plain(said.console())
                .trim_end()
                .ends_with(prompt.trim_end());
            if asked || whole(&said).holds_any(or_any) {
                ControlFlow::Break(said)
            } else {
                ControlFlow::Continue(None)
            }
        });
        match watched {
            Ok(said) => said,
            Err(unsaid) => {
                let awaited = format!("the prompt {prompt:?}, or any of {or_any:?}");
                panic!("{}", self.unheard(&log, &unsaid, patience).told(&awaited))
            }
        }
    }

    /// [`Self::until_asked`] on the machine's own serial line
    /// ([`Self::said_on_its_own_line`]), read while the wait of the line it
    /// is read by goes on ([`Self::try_waiting_for`]): what its firmware or
    /// a password agent asks there where the harness reads it on another.
    ///
    /// # Panics
    ///
    /// As [`Self::until_asked`].
    #[must_use]
    #[track_caller]
    pub fn until_asked_on_its_own_line(
        &self,
        prompt: &str,
        or_any: &[&str],
        patience: Duration,
    ) -> String {
        let awaited = format!("the prompt {prompt:?}, or any of {or_any:?}");
        self.own_line_until(&awaited, patience, |own| asked_in(own, prompt, or_any))
    }

    /// Wait until the machine has said all of these, and return what it said.
    /// A marker is looked for in its words, escape sequences gone
    /// ([`plain`]); what is returned is as it was said.
    ///
    /// **All of them, not the first.** A boot says several things and which
    /// one comes last depends on how it went; returning on the first is a test
    /// that reads half a message and asserts something about the half it did
    /// not read.
    ///
    /// # Panics
    ///
    /// Where the wait ends without all of them ([`Unheard`]), naming those
    /// not said: a test that went on would assert on a run cut off before
    /// its end, and could pass on it.
    #[must_use]
    #[track_caller]
    pub fn until(&self, markers: &[&str], patience: Duration) -> Said {
        // The panic in the body, not in a closure, which would say the
        // kit's line rather than the caller's.
        match self.try_waiting_for(patience, |said| said.holds_all(markers)) {
            Ok(said) => said,
            Err(unheard) => {
                let heard = whole(&unheard.said);
                let unsaid: Vec<&str> = markers
                    .iter()
                    .copied()
                    .filter(|marker| !heard.holds_all(&[marker]))
                    .collect();
                panic!("{}", unheard.told(&format!("{unsaid:?} (of {markers:?})")))
            }
        }
    }

    /// Read the serial line until something is true of its whole lines, as
    /// they were said ([`Self::try_waiting_for`]), `awaited` saying what,
    /// and return them: for what no list of markers
    /// says, such as a line said again by a machine started more than once.
    ///
    /// # Panics
    ///
    /// Where the wait ends without it ([`Unheard`]); a caller to whom
    /// either end is an answer asks [`Self::try_waiting_for`].
    #[must_use]
    #[track_caller]
    pub fn waiting_for(
        &self,
        awaited: &str,
        patience: Duration,
        enough: impl Fn(&Said) -> bool,
    ) -> Said {
        match self.try_waiting_for(patience, enough) {
            Ok(said) => said,
            Err(unheard) => panic!("{}", unheard.told(awaited)),
        }
    }

    /// Read the serial line until something is true of its whole lines, as
    /// they were said -- escape sequences and all, so that a byte offset
    /// taken from [`Self::said`] points into them -- or the wait ends
    /// without it: the patience spent, QEMU ended -- what it
    /// said before is all in the file, and nothing more is coming -- or the
    /// machine halted, `reboot: System halted`. For a caller to whom either
    /// end is an answer, such as a line that must not come: the others ask
    /// a wait that fails where it ends without its line.
    ///
    /// It is the one watch of a machine ([`Launched::watch`]): looked at
    /// once at its start, and again as a line of the serial line it is read
    /// by ends, another of its files is written to -- its daemon's
    /// transcript, its own line, where that is another -- or QEMU ends.
    ///
    /// # Errors
    ///
    /// [`Unheard`], how the wait ended and all that was said by then, the
    /// line it is in the middle of included, which is where a machine that
    /// hangs stopped.
    pub fn try_waiting_for(
        &self,
        patience: Duration,
        enough: impl Fn(&Said) -> bool,
    ) -> Result<Said, Unheard> {
        self.try_watching(patience, |said| {
            if enough(&said) {
                ControlFlow::Break(said)
            } else {
                ControlFlow::Continue(None)
            }
        })
    }

    /// Read the serial line as [`Self::try_waiting_for`] does, `look`
    /// handed its whole lines at the first look and at each wake, and
    /// saying when it is to look again by at the latest, where it is to
    /// ([`Look`]): for a wait that ends on a silence -- nothing more said
    /// for a while after the last line it found -- which only the watch's
    /// own moment tells, never a pause.
    ///
    /// # Errors
    ///
    /// [`Unheard`] where the wait ends before `look` ends it, as
    /// [`Self::try_waiting_for`]'s does.
    pub fn try_watching<B>(
        &self,
        patience: Duration,
        mut look: impl FnMut(Said) -> Look<B>,
    ) -> Result<B, Unheard> {
        let _waiting = crate::evidence::waiting(self.launched.serial());
        let mut log = self.followed();
        let watched = self.watch_said(&mut log, patience, |log, _| {
            crate::evidence::heard(self.launched.serial());
            self.held_to_its_verdict(log);
            look(self.whole_said(log))
        });
        watched.map_err(|unsaid| self.unheard(&log, &unsaid, patience))
    }

    /// The line it is read by, followed from now: what a wait reads, made
    /// before its first look.
    ///
    /// # Panics
    ///
    /// Where it cannot be followed: its launch made it, empty.
    fn followed(&self) -> Log {
        Log::followed(self.launched.serial()).unwrap_or_else(|error| {
            panic!(
                "{}, the serial line it is read by, followed: {}",
                self.launched.serial().display(),
                atomos_error::said(&error)
            )
        })
    }

    /// [`Launched::watch`] of what it says, read by `log`, `look` looking
    /// at each wake within `patience` by the clock: woken as well by what
    /// QEMU writes to its daemon's transcript and to its own line, where
    /// that is not the line it is read by.
    ///
    /// # Panics
    ///
    /// Where its other files cannot be watched, or the watch cannot go on:
    /// QEMU's end not asked, or a log not read.
    fn watch_said<B>(
        &self,
        log: &mut Log,
        patience: Duration,
        mut look: impl FnMut(&Log, Option<Ending>) -> Look<B>,
    ) -> Result<B, Unsaid> {
        let mut others = self.others();
        let mut beside: Vec<&mut Log> = others.iter_mut().collect();
        self.launched
            .watch((log, &mut beside), &Wall(patience), &[], |log, woken| {
                Ok::<_, launch::Error>(look(log, woken))
            })
            .unwrap_or_else(|error| {
                panic!(
                    "the machine's serial line watched: {}",
                    atomos_error::said(&error)
                )
            })
    }

    /// Each file of the machine's but the line it is read by -- its
    /// daemon's transcript, and its own line where that is another --
    /// followed from now beside it: each made where QEMU has not made it
    /// yet, as QEMU writes on in what is there.
    ///
    /// # Panics
    ///
    /// Where one cannot be made or followed.
    fn others(&self) -> Vec<Log> {
        let own = self.launched.own_line();
        [
            self.transcript.file.as_deref(),
            (own != self.launched.serial()).then_some(own),
        ]
        .into_iter()
        .flatten()
        .map(|file| {
            std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .open(file)
                .and_then(|_| Log::followed(file))
                .unwrap_or_else(|error| {
                    panic!(
                        "{} followed: {}",
                        file.display(),
                        atomos_error::said(&error)
                    )
                })
        })
        .collect()
    }

    /// What `log` holds up to the end of its last whole line, and its
    /// daemon's transcript ([`whole`]): what a wait looks at.
    ///
    /// # Panics
    ///
    /// As [`Self::transcript`].
    fn whole_said(&self, log: &Log) -> Said {
        Said::new(log.lines().into_owned(), self.transcript())
    }

    /// All `log` holds, the line it is in the middle of included, and its
    /// daemon's transcript.
    ///
    /// # Panics
    ///
    /// As [`Self::transcript`].
    fn all_said(&self, log: &Log) -> Said {
        Said::new(log.text().into_owned(), self.transcript())
    }

    /// How a wait that read the machine by `log`, of `patience`, ended
    /// without what it waited for -- `unsaid` -- and all it said.
    fn unheard(&self, log: &Log, unsaid: &Unsaid, patience: Duration) -> Unheard {
        let cut = match unsaid {
            Unsaid::Ended { .. } => Cut::Ended,
            Unsaid::Halted { .. } => Cut::Halted,
            Unsaid::Spent { .. } => Cut::Patience(patience),
        };
        Unheard {
            cut,
            said: Said::new(log.text().into_owned(), self.transcript()),
        }
    }

    /// Holds what the machine said so far, as `log` read it, to the Secure
    /// Boot its firmware's store gives, as [`Self::said`] does at every
    /// reading of it: a wait that reads the serial line itself asks it at
    /// every look.
    ///
    /// # Panics
    ///
    /// As [`Self::said`].
    fn held_to_its_verdict(&self, log: &Log) {
        let (expected, variables) = &self.secure_boot;
        if let Some(breach) = verdict::breach(*expected, &log.text()) {
            panic!("{}", verdict::refusal(*expected, breach, variables));
        }
    }

    /// Wait until the machine has said all of `markers` on its own serial
    /// line ([`Self::said_on_its_own_line`]), as [`Self::until`] waits on
    /// the line it is read by, and return what it said there: what its
    /// firmware says, or the password agent that asks there.
    ///
    /// # Panics
    ///
    /// As [`Self::until`].
    #[must_use]
    #[track_caller]
    pub fn until_on_its_own_line(&self, markers: &[&str], patience: Duration) -> String {
        let said = self.own_line_until(&format!("all of {markers:?}"), patience, |own| {
            said_all(markers, whole_lines(own))
        });
        whole_lines(&said).to_owned()
    }

    /// What the machine said on its own serial line once `enough` is true
    /// of it, read each time the wait of the line it is read by reads that
    /// one ([`Self::try_waiting_for`]), which ends it as it ends.
    #[track_caller]
    fn own_line_until(
        &self,
        awaited: &str,
        patience: Duration,
        enough: impl Fn(&str) -> bool,
    ) -> String {
        match self.try_waiting_for(patience, |_| enough(&self.said_on_its_own_line())) {
            Ok(_) => self.said_on_its_own_line(),
            Err(Unheard { cut, said }) => panic!(
                "{}",
                Unheard {
                    cut,
                    said: Said::new(self.said_on_its_own_line(), said.transcript().clone()),
                }
                .told(awaited)
            ),
        }
    }
}

/// Whether `said` stops at `prompt` -- it ends with it, on a line left open
/// because it waits for an answer, the blanks a screen's line is padded
/// with left out -- or holds any of `or_any` in its whole lines, by their
/// words ([`plain`]).
fn asked_in(said: &str, prompt: &str, or_any: &[&str]) -> bool {
    plain(said).trim_end().ends_with(prompt.trim_end())
        || or_any
            .iter()
            .any(|marker| plain(whole_lines(said)).contains(marker))
}

/// Whether the machine said every one of `markers` in `said`, by its words,
/// escape sequences gone ([`plain`]), as what a test asserts on is: systemd
/// writes `Reached target \e[0;1;39mmulti-user.target\e[0m`, which a
/// marker of the words never matched as it was said.
fn said_all(markers: &[&str], said: &str) -> bool {
    let words = plain(said);
    markers.iter().all(|marker| words.contains(marker))
}

/// `said` up to the end of its console's last whole line ([`whole_lines`]),
/// and its transcript, which holds whole records alone.
fn whole(said: &Said) -> Said {
    Said::new(
        whole_lines(said.console()).to_owned(),
        said.transcript().clone(),
    )
}

impl Machine {
    /// The machine judged at its end by its journal, not its serial line
    /// ([`Records::Journal`]), for the reason `why`: a machine that prints
    /// the kernel's records faster than its console keeps each on a line of
    /// its own. The same rules: a refusal, a record unread, a gap, a word
    /// of loss fail the test.
    pub fn judged_by_its_journal(&mut self, why: &'static str) {
        self.records = Records::Journal { why };
    }

    /// The machine's refusals by the profile `profile` provoked by the
    /// test -- a profile made to refuse its own service: each excused at
    /// its end, and none at all failing the test, as what it provokes did
    /// not happen. Every other profile's refusal fails it as ever.
    pub fn provoking(&mut self, profile: &'static str) {
        self.provoked = Some(profile);
    }

    /// The refusal `provoked` declares, which the test provokes on purpose
    /// -- one program's, by one enforcer's wall, of one call or object
    /// ([`atomos_test_world::refusal::Borne`]): every record of it excused
    /// at the machine's end, the same call of any other program failing the
    /// test as ever, and the test failing where no record of it came, as it
    /// did not provoke what it says (D-20261227-1526-6, roadmap M4.283).
    pub fn excusing(&mut self, provoked: atomos_test_world::refusal::Borne) {
        self.excused.push(provoked);
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        // Including through a panic in an assertion: a guest left running
        // holds a gigabyte of somebody's memory until they notice.
        self.launched.stopped();
        // Judged once it said all it will -- its whole lines: one cut where
        // the machine was stopped is no record -- and only where the test
        // has not failed already: a second panic while one unwinds aborts
        // the run. Read as heard, not through `said`, whose Secure Boot
        // verdict a test that provokes a breach has already read and caught;
        // beside it the daemon's transcript, which says the records it
        // passed over: its whole records, as a running machine's are read
        // -- a record the stop cut short is no line of the daemon's.
        if !std::thread::panicking()
            && let Err(error) = judged_provoking(
                self.records,
                (
                    whole_lines(&self.launched.said()),
                    said::read(&self.transcript, false).as_str(),
                ),
                self.journal.file.as_deref(),
                (self.provoked, &self.excused),
            )
        {
            panic!("{}", atomos_error::said(&error));
        }
    }
}

/// The environment the kit starts every program with, written whole
/// ([`crate::run::cleared`], read from the command it makes for `swtpm`,
/// never started): what a machine's launch starts QEMU with, so that
/// nothing of the test's own -- `ATOMOS_BLESS` among it -- reaches the
/// machine or what it draws.
fn cleared_environment() -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    crate::run::cleared(SWTPM)
        .get_envs()
        .filter_map(|(name, value)| Some((name.to_owned(), value?.to_owned())))
        .collect()
}

/// A machine's launch given a category of the waited program's own time
/// ([`launch::Patience`]): `swtpm_setup` manufacturing a TPM bounded by its
/// [`crate::run::Bound`], as every program the kit waits for is.
impl launch::Patience for crate::timeout::Timeout {
    fn begun(&self, process: u32) -> Box<dyn launch::Waiting> {
        Box::new(Bounded(crate::run::Bound::new(process, *self)))
    }
}

/// A [`crate::run::Bound`] as a machine's launch asks it: the rest of its
/// wait, or how the program overran it.
struct Bounded(crate::run::Bound);

impl launch::Waiting for Bounded {
    fn rest(&mut self) -> Result<Duration, launch::Spent> {
        self.0
            .rest()
            .map_err(|overrun| launch::Spent(Box::new(Overran(overrun))))
    }

    fn within(&self) -> Duration {
        atomos_syscall_process::supervision::Clock::within(&self.0)
    }
}

/// How a program overran its bound ([`crate::run::Overrun`]), as a
/// launch's patience is spent.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct Overran(crate::run::Overrun);

/// The TPM of the machine of `workspace`, manufactured as a PC's is
/// ([`atomos_qemu::tpm`]) the first time and kept there, as the machine's
/// disk is, for its next start: by the one launch's manufacture
/// ([`launch::manufactured`]), as `atomos test` manufactures its machines',
/// by the workspace's own manufacturer, within an answer's patience of its
/// own time. What its manufacture says goes to its log, and the time it
/// took after it ([`launch::MANUFACTURING_TOOK`]).
///
/// # Panics
///
/// Where the workspace is not writable, or `swtpm_setup` does not start, or
/// does not manufacture it within an answer's patience.
#[must_use]
pub fn manufactured(workspace: &Path) -> Tpm {
    let tpm = Tpm::named(workspace, "tpm").expect("a name of the TPM's own");
    launch::manufactured(&tpm, Life::Kept, &crate::timeout::Timeout::Answer)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    tpm
}

/// Every time `swtpm_setup` took on a TPM, in the order its runs wrote them
/// to `log`, the TPM's log ([`Tpm::log`]): the first one's manufacture, the
/// later ones a run that found the state there.
#[must_use]
pub fn manufacturing_took(log: &str) -> Vec<Duration> {
    log.lines()
        .filter_map(|line| {
            let seconds = line.strip_prefix(launch::MANUFACTURING_TOOK)?.trim();
            let seconds = seconds.strip_suffix(" s")?.parse::<f64>().ok()?;
            Duration::try_from_secs_f64(seconds).ok()
        })
        .collect()
}

/// The log of `tpm`, open to be added to.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's log or fixture appended: no state of a machine (§5d rule 52)"
)]
fn logged(tpm: &Tpm) -> std::fs::File {
    std::fs::File::options()
        .create(true)
        .append(true)
        .open(tpm.log())
        .expect("a writable workspace")
}

/// A TPM served to tools rather than to a machine ([`Tpm::served`]):
/// `tpm2-tools` ask it through [`Served::tool`]. Stopped when dropped.
#[derive(Debug)]
pub struct Served {
    process: Child,
    tpm: Tpm,
}

impl Served {
    /// `tpm` served -- its state manufactured or not -- on both its
    /// sockets, listened on before `swtpm` starts.
    ///
    /// # Panics
    ///
    /// Where its sockets cannot be bound in its directory, or `swtpm` does
    /// not start.
    #[must_use]
    pub fn of(tpm: &Tpm) -> Self {
        // Listened on before it starts and handed to it: a tool can ask at
        // once, with no wait for `swtpm` to open them.
        let [commands, control] = tpm
            .served_listening()
            .expect("a TPM's sockets bound in its directory");
        let process = crate::run::cleared(SWTPM)
            .args(tpm.served())
            .current_dir(tpm.directory())
            .stdin(Stdio::from(OwnedFd::from(commands)))
            .stdout(Stdio::from(OwnedFd::from(control)))
            .stderr(logged(tpm))
            .spawn()
            .expect("swtpm starts: ci/host-setup.sh installs it");
        Self {
            process,
            tpm: tpm.clone(),
        }
    }

    /// `program` of `tpm2-tools`, to ask it, started in its directory.
    #[must_use]
    pub fn tool(&self, program: &str) -> Command {
        self.told(crate::run::command(program))
    }

    /// `tool`, a program of `tpm2-tools` -- the machine's, or the pinned
    /// environment's an oracle asks ([`crate::run::pinned`]) -- told to
    /// ask it, started in its directory.
    #[must_use]
    pub fn told(&self, mut tool: Command) -> Command {
        tool.current_dir(self.tpm.directory())
            .env("TPM2TOOLS_TCTI", self.tpm.served_by());
        tool
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// What a machine said, without the terminal's own half of it.
///
/// A boot is coloured: systemd writes `Welcome to \e[1m<name>\e[0m!`, and a
/// test asserting on the sentence it *reads* would be asserting on a string
/// with escape sequences in the middle of it. What is left here is the words —
/// escape sequences gone, read by the one reader of a console's sequences
/// ([`atomos_test_world::console::without_escapes`]), and carriage returns
/// gone, so a line is a line.
#[must_use]
pub fn plain(said: &str) -> String {
    atomos_test_world::console::without_escapes(said).replace('\r', "")
}

/// The directory of the test that calls it, emptied first.
///
/// Under `/var/tmp` rather than beside the repository: an image is hundreds
/// of megabytes and a pool a test fills is gigabytes, and both belong where
/// the operating system clears them. Not under `/tmp`, which is memory on
/// many systems -- Debian's since 13 -- where a filled pool took the room
/// the machines under test boot in, and the release tier's variants filled it.
/// The system's temporary directory where there is no `/var/tmp`.
///
/// Named by the test itself, never by its author, and held by it alone. Two
/// tests that named their directories alike (2026-12-22, "built-sealed"
/// twice) built side by side in one, and one build found the other's
/// machines beside its project; two checkouts of one machine, each emptying
/// one test's directory as it started, took it from under each other (round
/// 16). So the name is made of what tells tests apart (`named_for`): the
/// checkout, and the source file that asks, the test program and the test's
/// own name within it -- the test harness's, which names the thread it runs
/// each test on so. And the workspace is locked (`flock(2)`, exclusive) for
/// as long as the test holds it, by the file beside it, `<directory>.lock`
/// -- never the directory, which `atomos` locks for each write it makes in
/// it: a second claim of it while it is held -- the same test run twice at
/// once, or a test that takes its workspace twice -- is refused, never
/// shared. A test with several machines gives
/// each a [`Workspace::directory`] of it. Called directly, never through a
/// function value: the file that asks is the caller's line's.
///
/// Its name is digits; the file beside it, `<directory>.test`, says whose
/// it is -- the file that asked and the test -- and is taken away with it,
/// as its lock is, when the test passes, so that the files left are those of the failed
/// tests' workspaces, each found by its test's name.
///
/// # Panics
///
/// If it is called on a thread that is no test's own, if another holds the
/// directory or another user owns it, or if it cannot be made, locked or
/// emptied.
#[must_use]
#[track_caller]
pub fn workspace() -> Workspace {
    let under = Path::new(WORKSPACES);
    let workspace = if under.is_dir() {
        workspace_in(under)
    } else {
        #[expect(
            clippy::disallowed_methods,
            reason = "an acceptance test's workspace is large and kept where it fails, so it \
                      lies under /var/tmp, and where there is none under the system's \
                      temporary directory, never in Cargo's target directory (§10)"
        )]
        workspace_in(&atomos_syscall_process::temporary::TemporaryDirectory::system_place())
    };
    // Recorded from now on, its record kept whether it passes or fails
    // ([`crate::evidence`]); a test that cannot keep one fails here, before
    // it has spent anything.
    let test = std::thread::current();
    let said = |unkept| panic!("{}", atomos_error::said(&unkept));
    crate::evidence::begin(test.name().unwrap_or_default(), &workspace).unwrap_or_else(said);
    workspace
}

/// What a machine is prepared with before it is launched: the bus of its
/// monitors, where it has some, addressed through the description's
/// directory, held open, an earlier machine's socket there taken away.
/// Found before anything is started, so that a description QEMU cannot be
/// told, or a socket with no address, fails the test with no QEMU or swtpm
/// left running. Its memory is reserved last, where its run admits
/// machines by what they are given: the machine waits here until the run
/// has room for it.
#[derive(Debug)]
struct Prepared {
    /// The address of its monitors' bus's socket, where it has monitors.
    bus: Option<PathBuf>,
    directory: Directory,
    /// Its start, a phase of the test's record ([`crate::evidence`]) for
    /// as long as the harness's own work of starting it lasts: what is
    /// left of this when the rest is taken into the machine.
    _starting: crate::evidence::Marked,
    reservation: atomos_qemu::reservation::Reservation,
}

/// [`Prepared`], of `described`, its run's broker named by the process's
/// environment.
///
/// # Panics
///
/// As [`prepared_in`].
fn prepared(described: &machine::Machine) -> Prepared {
    prepared_in(described, |variable| std::env::var_os(variable))
}

/// [`Prepared`], of `described`, its run's broker named by `environment`
/// (`atomos_qemu::reservation::Reservation::named_by`).
///
/// # Panics
///
/// Where it cannot be told to QEMU, its directory cannot be opened, its
/// monitors' bus has no address, or its run's broker refuses its memory or
/// cannot be asked.
fn prepared_in(
    described: &machine::Machine,
    environment: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Prepared {
    if let Err(error) = described.arguments() {
        panic!(
            "the machine cannot be told to QEMU: {}",
            atomos_error::said(&error)
        )
    }
    let directory = Directory::open(&described.directory).unwrap_or_else(|error| {
        panic!(
            "{}, the machine's directory: {}",
            described.directory.display(),
            atomos_error::said(&error)
        )
    });
    let bus = described.monitors.as_ref().map(|monitors| {
        let _ = std::fs::remove_file(&monitors.bus);
        directory
            .address(&monitors.bus)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    });
    // Read by the harness's line where it has one -- which a test image of
    // a machine whose console is its screen names a console -- and by its
    // own otherwise.
    let serial = match (&described.harness_line, &described.serial) {
        (Some(Serial::Socket { log, .. } | Serial::Logged { log }), _)
        | (None, Serial::Socket { log, .. } | Serial::Logged { log }) => log,
    };
    let starting = crate::evidence::started(serial, &described.directory);
    let needed = atomos_qemu::reservation::needed(described.memory, described.display);
    let reservation = atomos_qemu::reservation::Reservation::named_by(
        (needed, atomos_qemu::reservation::Beside::Held),
        environment,
    )
    .unwrap_or_else(|why| {
        panic!(
            "the machine in {} ({} MiB given, {needed} MiB reserved with its QEMU's own): {}",
            described.directory.display(),
            described.memory,
            atomos_error::said(&why)
        )
    });
    Prepared {
        bus,
        directory,
        _starting: starting,
        reservation,
    }
}

/// The screen QEMU's VNC server serves at `screen`, connected once QEMU
/// has answered QMP's `qmp_capabilities` at `qmp`: QEMU runs a QMP command
/// on its main loop, which runs once QEMU has made its displays -- its VNC
/// server listening among them -- whereas the greeting alone can come from
/// the monitor's own thread before (QEMU 10.0, `monitor/qmp.c`), and the
/// socket QMP is on is made before the displays are. So the screen's
/// socket listens when it is reached, and is reached once.
///
/// # Errors
///
/// QMP or the screen cannot be reached, or the screen's server breaks its
/// protocol.
fn seen_once_served(qmp: &Path, screen: &Path) -> Result<crate::rfb::Screen, crate::screen::Error> {
    drop(monitor::Qmp::connect(qmp)?);
    Ok(crate::rfb::Screen::connect(
        screen,
        Timeout::Answer.duration(),
    )?)
}

/// [`seen_once_served`] at `launched`'s QMP and screen while its QEMU
/// runs: none where it has no screen, or QEMU ended before its screen was
/// served -- the machine says how -- and where QEMU still runs and the
/// screen cannot be reached, that said.
///
/// # Panics
///
/// QEMU runs, and its screen cannot be reached.
fn served(launched: &Launched) -> Option<crate::rfb::Screen> {
    let screen = launched.screen()?;
    let ended = || matches!(launched.ended(), Ok(Some(_)));
    if ended() {
        return None;
    }
    match seen_once_served(launched.monitor(), screen) {
        Ok(served) => Some(served),
        Err(_) if ended() => None,
        Err(error) => panic!("its screen: {}", atomos_error::said(&error)),
    }
}

/// What the daemon said of the places it filled in `said`: from its first
/// `TESTD full ` line to its `TESTD full done` line, once that has ended.
fn filled_in(said: &str) -> Option<&str> {
    between(said, "TESTD full ", "TESTD full done")
}

/// The first whole line of `said` on which the daemon speaks of the claim
/// `id`, from its `TESTD ` to the line's end: `TESTD <word> <id>`, alone or
/// with why after a tab, where `word` is given -- a claim broken or mended;
/// where it is not, any word, the claim's id and its origin in brackets --
/// an answer to the claim (docs/boot/testd.md, "What it says"). The line
/// stands anywhere on a line of a console, after what the kernel or the
/// journal put before it.
fn of_the_claim<'a>(said: &'a str, word: Option<&str>, id: &str) -> Option<&'a str> {
    said.split_inclusive('\n')
        .filter(|line| line.ends_with('\n'))
        .find_map(|line| {
            let spoken = &line[line.find("TESTD ")?..];
            let (said_word, rest) = spoken["TESTD ".len()..].split_once(' ')?;
            let after = rest.strip_prefix(id)?.trim_end_matches(['\r', '\n']);
            let of_it = match word {
                // A claim broken says its outcome after a space: the line
                // is the claim's wherever its id ends, and
                // [`broken_as_said`] judges the rest.
                Some("broke") => {
                    said_word == "broke" && (after.is_empty() || after.starts_with(['\t', ' ']))
                }
                Some(word) => said_word == word && (after.is_empty() || after.starts_with('\t')),
                None => after.starts_with(" ["),
            };
            of_it.then_some(spoken)
        })
}

/// Whether `line`, the daemon's line of the claim `id` broken, says it as
/// the daemon says it (docs/boot/testd.md, "Asked on its line"): broken
/// with the outcome its breaker plans, one of [`Outcome`]'s words, or not
/// broken and why, after a tab -- read as `atomos test` reads it, by the
/// one reader of the line ([`atomos_test_world::answer::broken`]).
///
/// # Errors
///
/// [`Unplanned`]: where it says the claim broken with no outcome, or with a
/// word that is no outcome.
///
/// [`Outcome`]: atomos_test_world::answer::Outcome
fn broken_as_said(line: &str, id: &str) -> Result<(), Unplanned> {
    use atomos_test_world::answer::Broken;
    match atomos_test_world::answer::broken(line, id) {
        Some(Broken::To { .. } | Broken::Not(_)) => Ok(()),
        Some(Broken::Unsaid(_)) | None => Err(Unplanned {
            line: line.trim_end().to_owned(),
            id: id.to_owned(),
        }),
    }
}

/// A claim the daemon said broken without the outcome its breaker plans
/// ([`broken_as_said`]).
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "the daemon said {line:?}: a claim broken is said with the outcome its breaker plans, \
     `TESTD broke {id} <outcome>`, the outcome one of {words}",
    words = atomos_test_world::answer::Outcome::ALL
        .map(atomos_test_world::answer::Outcome::word)
        .join(", ")
)]
struct Unplanned {
    /// The daemon's line, as it said it.
    line: String,
    /// The claim broken.
    id: String,
}

/// The daemon's answer to `woken` in `said`, its line whole.
fn woken_in(said: &str) -> Option<&str> {
    let from = said.find("TESTD woken ")?;
    let to = from + said[from..].find('\n')? + 1;
    Some(&said[from..to])
}

/// The first round of answers in `said` that has ended: from the line that
/// starts it to the end of its summary's, wherever on a line of a console
/// either stands.
fn round_in(said: &str) -> Option<&str> {
    between(said, "TESTD round ", "TESTD summary ")
}

/// What each part of the machine held, `memory` told the daemon, once it
/// has ended: from its first line to the end of `TESTD memory done`,
/// wherever on a line of a console either stands.
#[must_use]
pub fn memory(said: &str) -> Option<&str> {
    between(said, "TESTD memory ", "TESTD memory done")
}

/// `said` from the first `first` to the end of the line of the first `last`
/// after it.
fn between<'a>(said: &'a str, first: &str, last: &str) -> Option<&'a str> {
    let from = said.find(first)?;
    let ended = from + said[from..].find(last)?;
    let to = ended + said[ended..].find('\n')? + 1;
    Some(&said[from..to])
}

#[cfg(test)]
mod tests;

// SPDX-License-Identifier: Apache-2.0

//! One machine, booted, and everything it said on its serial line.
//!
//! The acceptance tests are the only place this project finds out whether an
//! image is a system rather than a plausible pile of bytes, so the thing that
//! boots them lives here rather than in one test file that another would have
//! to copy ([§11c](../../../CONTRIBUTING.md)).
//!
//! **Nothing here asserts.** What a boot proves is the caller's business; what
//! this does is start a machine, wait for it to say something, and stop it
//! again — including when the caller panics halfway, because a guest left
//! running holds a gigabyte of somebody's memory until they notice.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use atomos_qemu::tpm::{MANUFACTURING_ENVIRONMENT, SWTPM, SWTPM_SETUP, Tpm};
use atomos_qemu::{QEMU, SECURE_FIRMWARE, VARIABLES, monitor};

/// Why a machine could not be stopped by its power button.
#[derive(Debug, thiserror::Error)]
pub enum Unstopped {
    /// QEMU could not be asked to press it.
    #[error(transparent)]
    Unasked(#[from] monitor::Error),
    /// The machine still ran when its time was up.
    #[error("the machine did not stop within {patience:?} of its power button")]
    Running {
        /// How long it had.
        patience: Duration,
    },
}

/// The firmware a machine starts in: Debian's OVMF built for Secure Boot,
/// its variables enrolling a db certificate -- the only firmware a machine
/// here starts in (decision 0063): there is no plain OVMF, and no store
/// that enrols nothing. Made by [`Self::enrolled`] alone.
#[derive(Debug, Clone)]
pub struct Firmware {
    /// Its variables, which it writes — so each machine gets a copy.
    variables: PathBuf,
}

/// How every test machine is started.
///
/// `-cpu host` because everything atomos compiles assumes x86-64-v3 (AVX2), and
/// QEMU's default processor, `qemu64`, has none of it: without this the image's
/// own init stops at its first AVX2 instruction and the kernel panics before a
/// test has anything to read. With KVM the guest gets the build machine's
/// processor, which is the one the binaries were built on.
const MACHINE: [&str; 5] = ["-enable-kvm", "-cpu", "host", "-nographic", "-nodefaults"];

impl Firmware {
    /// Debian's OVMF built for Secure Boot, starting from a store that
    /// enrols `certificate`, an X.509 certificate in DER, in PK, KEK and db
    /// -- written by atomos's own writer into `workspace`, as `atomos test`
    /// starts a machine whose keys hold a db key (roadmap M0.47) -- so that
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
        let blank = std::fs::read(VARIABLES).unwrap_or_else(|why| {
            panic!("{VARIABLES}: {why}; the effect stage checks for it and should have skipped")
        });
        let variables = workspace.join("enrolled.vars.fd");
        std::fs::write(
            &variables,
            atomos_qemu::variables::enrolled(&blank, certificate, &[])
                .expect("Debian's empty store has room for a certificate"),
        )
        .expect("a writable workspace");
        assert!(
            Path::new(SECURE_FIRMWARE).exists(),
            "{SECURE_FIRMWARE} is missing; the effect stage checks for it and should have skipped"
        );
        Self { variables }
    }
}

/// How much memory a machine gets when nobody says, in megabytes.
///
/// Enough for a kiosk's browser beside its overlay in memory, and more than
/// a machine at its console needs: its system is read from its slot
/// (decision 0061), not unpacked into memory. A test booting something
/// smaller can say so and get its memory back.
pub const MEMORY: u32 = 4096;

/// A network card of a machine, and the QEMU network it is on.
#[derive(Debug, Clone, Copy)]
pub struct Card<'a> {
    /// Its hardware address.
    pub mac: &'a str,
    /// The QEMU network, as `-netdev` takes it without its id.
    pub netdev: &'a str,
    /// The PCI slot it is in on the machine's first bus, when a configuration
    /// names it by that (Q-119): `0x10` is `pci-0000:00:10.0`. Left to QEMU
    /// otherwise.
    pub slot: Option<u8>,
}

/// The hardware address of a machine's one card, where a test gives it one:
/// QEMU's first, said rather than left to its default, because a settings
/// file binds a network to it.
pub const NETWORK_CARD: &str = "52:54:00:12:34:56";

/// A machine's disk, the one it starts from -- for an image tested as the
/// image made from it for a test (Q-184), an overlay of its own that holds
/// its ESP again around the test image's UKI (`atomos_image::overlay`), as
/// `atomos test` starts one. Written to, as a machine's disk is -- an
/// overlay's image beneath it never -- so that what it keeps, its ID on its
/// ESP and its pools, is there when it starts again.
#[derive(Debug, Clone, Copy)]
pub struct Disk<'a> {
    /// The disk.
    pub image: &'a Path,
    /// Where the machine's workspace is, when the daemon in it is to be
    /// asked again: a line to it, on a port of QEMU's virtio console.
    pub asked: Option<&'a Path>,
    /// The claims the test knows fail where it boots the machine, each an id
    /// or the beginning of ids ending in `/` or `:`: the daemon asks and says
    /// them, and does not
    /// wait for them while the machine settles (docs/boot/testd.md).
    pub failing: &'a [&'a str],
    /// Where its real-time clock starts, as QEMU's `-rtc base=` takes it --
    /// `2026-12-18T09:00:00` -- for a machine whose clock is set elsewhere
    /// than the host's; none for the host's, in UTC.
    pub clock: Option<&'a str>,
}

impl<'a> Disk<'a> {
    /// The image's disk, which it starts from.
    #[must_use]
    pub fn of(image: &'a Path) -> Self {
        Self {
            image,
            asked: None,
            failing: &[],
            clock: None,
        }
    }

    /// The same disk, booted with a line to the daemon in it, which
    /// [`Machine::ask_again`] asks on (docs/boot/testd.md, "Asked on its line"):
    /// `workspace` is the machine's.
    #[must_use]
    pub fn asked(self, workspace: &'a Path) -> Self {
        Self {
            asked: Some(workspace),
            ..self
        }
    }

    /// The same disk, its daemon told these claims fail where it boots --
    /// a world the test does not stand for -- and not to wait for them while
    /// it settles: the system credential `atomos.failing`.
    #[must_use]
    pub fn failing(self, claims: &'a [&'a str]) -> Self {
        Self {
            failing: claims,
            ..self
        }
    }

    /// The same disk, its machine's real-time clock starting at `base`, as
    /// QEMU's `-rtc base=` takes it: a clock set forward or back, which a
    /// machine with no time source keeps.
    #[must_use]
    pub fn clocked(self, base: &'a str) -> Self {
        Self {
            clock: Some(base),
            ..self
        }
    }

    /// The image's disk, as QEMU is told of it: before every other device,
    /// in the slot the hypervisor puts the first disk in.
    fn own(self) -> Vec<String> {
        vec![
            "-drive".to_owned(),
            format!("file={},format=qcow2,if=virtio", self.image.display()),
        ]
    }

    /// What the machine is told beside its disk: the claims that fail
    /// where it boots, where its clock starts, and the line to the daemon,
    /// where it is asked again, in [`ASKED_SLOT`].
    fn told(self) -> Vec<String> {
        let mut told = Vec::new();
        if let Some(base) = self.clock {
            told.extend(["-rtc".to_owned(), format!("base={base}")]);
        }
        if !self.failing.is_empty() {
            told.extend(credential("atomos.failing", &self.failing.join(" ")));
        }
        if let Some(workspace) = self.asked {
            told.extend([
                "-chardev".to_owned(),
                format!(
                    "socket,id=asked,path={},server=on,wait=off",
                    workspace.join(ASKED).display()
                ),
                "-device".to_owned(),
                format!("virtio-serial-pci,addr={ASKED_SLOT:#04x}"),
                "-device".to_owned(),
                format!("virtserialport,chardev=asked,name={ASKED_PORT}"),
            ]);
        }
        told
    }
}

/// A disk beside a machine's own, a raw file, and how the hypervisor attaches
/// it.
#[derive(Debug, Clone, Copy)]
pub enum Beside<'a> {
    /// A virtio disk: a filesystem somebody else made, found by what it is.
    Virtio(&'a Path),
    /// A SATA disk on an AHCI controller of its own, in `AHCI_SLOT`, which
    /// answers SMART as an ATA disk does: `sda`, the first.
    Sata(&'a Path),
    /// An `NVMe` controller with the file as its namespace, which answers for
    /// its health as `NVMe` does: in `NVME_SLOT`, so that no other device
    /// moves for it.
    Nvme(&'a Path),
}

impl Beside<'_> {
    /// What QEMU is told of the `n`th disk beside the machine's own.
    fn attached(self, n: usize) -> Vec<String> {
        let (file, device) = match self {
            Self::Virtio(file) => {
                return vec![
                    "-drive".to_owned(),
                    format!("file={},format=raw,if=virtio", file.display()),
                ];
            }
            Self::Sata(file) => {
                return vec![
                    "-device".to_owned(),
                    format!("ahci,id=ahci{n},addr={AHCI_SLOT:#04x}"),
                    "-drive".to_owned(),
                    format!("file={},format=raw,if=none,id=beside{n}", file.display()),
                    "-device".to_owned(),
                    format!("ide-hd,drive=beside{n},bus=ahci{n}.0,serial=ATOMOS-SATA-{n}"),
                ];
            }
            Self::Nvme(file) => (
                file,
                format!("nvme,drive=beside{n},serial=ATOMOS-NVME-{n},addr={NVME_SLOT:#04x}"),
            ),
        };
        vec![
            "-drive".to_owned(),
            format!("file={},format=raw,if=none,id=beside{n}", file.display()),
            "-device".to_owned(),
            device,
        ]
    }
}

/// The slot of an `NVMe` controller beside a machine's disk: one no machine
/// here has a device in, as [`ASKED_SLOT`] is.
const NVME_SLOT: u8 = 0x1c;

/// The slot of the AHCI controller a SATA disk beside it is on: the same.
const AHCI_SLOT: u8 = 0x1b;

/// The slot of a bench's watchdog: the same.
const WATCHDOG_SLOT: u8 = 0x1a;

/// What makes a machine one systemd takes for hardware, in `workspace`: the
/// processor's flag that says it runs under a hypervisor off, and the
/// firmware's tables naming a bench of atomos's rather than QEMU -- the BIOS
/// table given whole, since QEMU's and OVMF's own both set the bit that says
/// "virtual machine", which systemd reads too. And a hardware watchdog, as a
/// machine's chipset has: Intel's 6300ESB, in `WATCHDOG_SLOT`, which resets
/// the machine when nobody pings it.
fn on_a_bench(workspace: &Path) -> Vec<String> {
    // SMBIOS's type 0, the BIOS, as 2.4 lays it out: its three strings, the
    // segment it starts at, no characteristics but "not supported", and of
    // the extension's bits UEFI's alone.
    let mut bios = vec![0, 0x18, 0, 0, 1, 2, 0x00, 0xe8, 3, 0];
    bios.extend(0x08_u64.to_le_bytes());
    bios.extend([0x00, 0x08, 0xff, 0xff, 0xff, 0xff]);
    bios.extend(b"atomos\x00bench\x0001/01/2026\x00\x00");
    let table = workspace.join("bios.smbios");
    std::fs::write(&table, bios).expect("a writable workspace");
    [
        "-device",
        &format!("i6300esb,addr={WATCHDOG_SLOT:#04x}"),
        "-cpu",
        "host,hypervisor=off",
        "-smbios",
        &format!("file={}", table.display()),
        "-smbios",
        "type=1,manufacturer=atomos,product=bench,version=1",
    ]
    .map(str::to_owned)
    .to_vec()
}

/// The slot of the console a machine's daemon is asked again on: one no
/// machine here has a device in, so that no other device moves for it.
const ASKED_SLOT: u8 = 0x1d;

/// The socket of the line to the daemon, in the machine's workspace.
const ASKED: &str = "asked.sock";

/// The port's name, which the daemon looks for (docs/boot/testd.md).
const ASKED_PORT: &str = "org.atomos.testd";

/// A running machine: a PC under Secure Boot, on [`Firmware`] that enrols a
/// db certificate, with a TPM, `swtpm`, its state in its workspace (decision
/// 0063). Stopping it is [`Drop`]'s business.
#[derive(Debug)]
pub struct Machine {
    guest: Child,
    serial: PathBuf,
    /// Its serial line, connected for its life: what a test types goes down
    /// it. None where QEMU ended before it opened it -- a port it was told
    /// to forward taken, say -- which [`Self::pid`] then shows ended.
    line: Option<std::os::unix::net::UnixStream>,
    /// Its QMP socket, which what is on its screen is asked through, and
    /// what is done to its hardware.
    qmp: PathBuf,
    /// The line to its daemon, where it is asked again.
    asked: Option<std::os::unix::net::UnixStream>,
    /// Where a picture of its screen is written.
    picture: PathBuf,
    /// The emulator its TPM is: stopped with it.
    tpm: Child,
}

impl Machine {
    /// Start a machine whose EFI System Partition is a directory, with
    /// `megabytes` of memory and no system of its own: a guest of the
    /// firmware and of what it starts from the ESP alone.
    ///
    /// A directory rather than a filesystem image: QEMU serves one as FAT
    /// itself, so nothing here needs `mkfs` or a loop device on the host.
    ///
    /// # Panics
    ///
    /// If the firmware variables cannot be copied, QEMU is not installed, or
    /// `swtpm` -- every machine's TPM (decision 0063) -- does not open its
    /// socket within ten seconds: all of which the `effect` stage checks for
    /// before it runs anything.
    #[must_use]
    pub fn with_memory(firmware: &Firmware, esp: &Path, workspace: &Path, megabytes: u32) -> Self {
        Self::start(
            firmware,
            workspace,
            megabytes,
            &[
                "-drive".to_owned(),
                format!("file=fat:rw:{},format=raw,media=disk", esp.display()),
            ],
        )
    }

    /// Start a machine from a disk image, the way a hypervisor runs a VM.
    ///
    /// The `vm` target's own shape (§14a): one qcow2 file on a `virtio` disk,
    /// and the firmware finds the EFI System Partition on it by reading the
    /// partition table -- nothing on the host serves anything.
    ///
    /// # Panics
    ///
    /// As [`Self::with_memory`].
    #[must_use]
    pub fn boot_disk(
        firmware: &Firmware,
        disk: Disk<'_>,
        workspace: &Path,
        megabytes: u32,
    ) -> Self {
        Self::start(
            firmware,
            workspace,
            megabytes,
            &[disk.own(), disk.told()].concat(),
        )
    }

    /// Start a machine from a disk image with network cards in it, as
    /// [`Self::boot_disk_wired`] does, and credentials its hypervisor hands
    /// it: what systemd imports at boot from SMBIOS type 11 (Q-120), each a
    /// name and its value -- `atomos.vault`, and the vault's passphrase.
    ///
    /// # Panics
    ///
    /// As [`Self::with_memory`].
    #[must_use]
    pub fn boot_disk_credited(
        firmware: &Firmware,
        disk: Disk<'_>,
        workspace: &Path,
        megabytes: u32,
        cards: &[Card<'_>],
        credentials: &[(&str, &str)],
    ) -> Self {
        let mut medium = wired(disk, cards);
        for (name, value) in credentials {
            medium.extend(credential(name, value));
        }
        medium.extend(disk.told());
        Self::start(firmware, workspace, megabytes, &medium)
    }

    /// Start a machine from a disk image with more disks beside it, each a raw
    /// file the hypervisor attaches after the first: filesystems somebody else
    /// made, which the machine finds by what they are, and disks that answer
    /// for their health as a real one does.
    ///
    /// # Panics
    ///
    /// As [`Self::with_memory`].
    #[must_use]
    pub fn boot_disk_beside(
        firmware: &Firmware,
        disk: Disk<'_>,
        beside: &[Beside<'_>],
        workspace: &Path,
        megabytes: u32,
    ) -> Self {
        let mut drives = disk.own();
        for (n, other) in beside.iter().enumerate() {
            drives.extend(other.attached(n));
        }
        drives.extend(disk.told());
        Self::start(firmware, workspace, megabytes, &drives)
    }

    /// Start a machine as [`Self::boot_disk_beside`] does, on a bench: one
    /// systemd takes for hardware rather than a virtual machine, which is how
    /// what runs on real hardware alone -- `smartd`, for the disks beside it
    /// that answer SMART -- is tested.
    ///
    /// # Panics
    ///
    /// As [`Self::with_memory`].
    #[must_use]
    pub fn boot_disk_on_a_bench(
        firmware: &Firmware,
        disk: Disk<'_>,
        beside: &[Beside<'_>],
        workspace: &Path,
        megabytes: u32,
    ) -> Self {
        let mut drives = on_a_bench(workspace);
        drives.extend(disk.own());
        for (n, other) in beside.iter().enumerate() {
            drives.extend(other.attached(n));
        }
        drives.extend(disk.told());
        Self::start(firmware, workspace, megabytes, &drives)
    }

    /// Start a machine from a disk image with network cards in it, each with a
    /// hardware address a settings file binds a network to, and each on the
    /// QEMU network its `netdev` says: `user` for a way out through the host,
    /// `stream,server=on,…` and `stream,server=off,…` on a Unix socket for a
    /// wire between two machines.
    ///
    /// # Panics
    ///
    /// As [`Self::with_memory`].
    #[must_use]
    pub fn boot_disk_wired(
        firmware: &Firmware,
        disk: Disk<'_>,
        workspace: &Path,
        megabytes: u32,
        cards: &[Card<'_>],
    ) -> Self {
        let mut medium = wired(disk, cards);
        medium.extend(disk.told());
        Self::start(firmware, workspace, megabytes, &medium)
    }

    /// Start a machine as [`Self::boot_disk_wired`] does, and hand it files
    /// through QEMU's firmware configuration device: each `(name, file)` is
    /// `/sys/firmware/qemu_fw_cfg/by_name/opt/org.atomos/<name>/raw` inside
    /// it. How the prober is given the claims, the networks and the wires of
    /// the machine it asks about (Q-144), without a disk or a network of
    /// their own.
    ///
    /// # Panics
    ///
    /// As [`Self::with_memory`].
    #[must_use]
    pub fn boot_disk_handed(
        firmware: &Firmware,
        disk: Disk<'_>,
        workspace: &Path,
        megabytes: u32,
        cards: &[Card<'_>],
        handed: &[(&str, &Path)],
    ) -> Self {
        let mut medium = wired(disk, cards);
        for (name, file) in handed {
            medium.push("-fw_cfg".to_owned());
            // A comma ends an option to QEMU unless it is doubled.
            medium.push(format!(
                "name=opt/org.atomos/{name},file={}",
                file.display().to_string().replace(',', ",,")
            ));
        }
        medium.extend(disk.told());
        Self::start(firmware, workspace, megabytes, &medium)
    }

    /// Start a machine from a disk image as [`Self::boot_disk_wired`] does,
    /// with a screen, as a kiosk has: a VGA card, whose picture
    /// [`Self::screen`] takes.
    ///
    /// # Panics
    ///
    /// As [`Self::with_memory`].
    #[must_use]
    pub fn boot_disk_with_a_screen(
        firmware: &Firmware,
        disk: Disk<'_>,
        workspace: &Path,
        megabytes: u32,
        cards: &[Card<'_>],
    ) -> Self {
        Self::start(firmware, workspace, megabytes, &with_a_screen(disk, cards))
    }

    /// Start a machine on the firmware, with what it boots from.
    fn start(firmware: &Firmware, workspace: &Path, megabytes: u32, medium: &[String]) -> Self {
        let variables = workspace.join("vars.fd");
        std::fs::copy(&firmware.variables, &variables)
            .expect("the firmware variables are readable");
        let serial = workspace.join("serial.log");
        let typed = workspace.join("serial.sock");
        let qmp = workspace.join("qmp.sock");
        let asked = workspace.join(ASKED);
        let _ = std::fs::remove_file(&qmp);
        let _ = std::fs::remove_file(&typed);
        let _ = std::fs::remove_file(&asked);

        // What a machine says goes to a file rather than to a pipe: it is read
        // while the machine still runs, and a pipe would have to be drained by
        // somebody. The line itself is a socket a test can type on; with
        // nobody connected, QEMU takes what the machine says as written, and
        // the file has it all either way.
        // Every machine on firmware that enforces Secure Boot, and with a
        // TPM (decision 0063).
        let (tpm, attached) = tpm(workspace);
        // By its absolute path, as `atomos test` starts it: never along PATH.
        let mut guest = Command::new(QEMU)
            .args(MACHINE)
            .args(atomos_qemu::firmware())
            .args(["-m", &megabytes.to_string()])
            .arg("-chardev")
            .arg(format!(
                "socket,id=serial,path={},server=on,wait=off,logfile={}",
                typed.display(),
                serial.display()
            ))
            .args(["-serial", "chardev:serial"])
            .arg("-drive")
            .arg(format!(
                "if=pflash,format=raw,unit=1,file={}",
                variables.display()
            ))
            .args(&attached)
            .args(medium)
            .arg("-qmp")
            .arg(format!("unix:{},server=on,wait=off", qmp.display()))
            .spawn()
            .expect("QEMU starts; the effect stage checks that it is installed");

        // Connected once, for the machine's life, and read for it: a client
        // that came and went to type a line left the line refusing what the
        // machine said after it, file and all. Read and let go, so that the
        // machine never waits for room on it; the file is what is read.
        let line = connected(&typed, &mut guest);
        if let Some(line) = &line {
            let mut reading = line
                .try_clone()
                .expect("the serial line can be read and written at once");
            std::thread::spawn(move || {
                let _ = std::io::copy(&mut reading, &mut std::io::sink());
            });
        }

        // Connected for its life as well, where it is asked again: the daemon
        // reads nothing from a port with nobody on the other end.
        let asked = medium
            .iter()
            .any(|argument| argument.ends_with(&format!("name={ASKED_PORT}")))
            .then(|| connected(&asked, &mut guest))
            .flatten();

        Self {
            guest,
            serial,
            line,
            qmp,
            asked,
            picture: workspace.join("screen.ppm"),
            tpm,
        }
    }

    /// Every claim answered again, in a round of its own (docs/boot/testd.md,
    /// "Asked on its line"): what the machine said from the round's line to its
    /// summary's, which the round's answers are in.
    ///
    /// # Panics
    ///
    /// Where it was not started to be asked again ([`Disk::asked`]), or no
    /// round ended within `patience`.
    pub fn ask_again(&mut self, patience: Duration) -> String {
        let from = self.said().len();
        std::io::Write::write_all(
            self.asked
                .as_mut()
                .expect("a machine started to be asked again: Disk::asked"),
            b"ask\n",
        )
        .expect("the line to the daemon");
        let deadline = Instant::now() + patience;
        loop {
            let said = self.said();
            if let Some(round) = said.get(from..).and_then(round_in) {
                return round.to_owned();
            }
            assert!(
                Instant::now() < deadline,
                "no round within {patience:?} of asking:\n{}",
                said.get(from..).unwrap_or_default()
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// Pull the cable of its card `index` -- in the order its cards were
    /// given -- or plug it back in.
    ///
    /// # Errors
    ///
    /// When QEMU cannot be asked, or the machine has no such card.
    pub fn cable(&self, index: usize, plugged: bool) -> Result<(), monitor::Error> {
        monitor::cable(&self.qmp, &format!("card{index}"), plugged)
    }

    /// Press its reset button: started again at once, nothing shut down.
    ///
    /// # Errors
    ///
    /// When QEMU cannot be asked.
    pub fn reset(&self) -> Result<(), monitor::Error> {
        monitor::reset(&self.qmp)
    }

    /// What its screen shows now.
    ///
    /// # Errors
    ///
    /// When QEMU cannot be asked, or the machine has no screen.
    pub fn screen(&self) -> Result<crate::screen::Picture, crate::screen::Error> {
        crate::screen::shown(&self.qmp, &self.picture)
    }

    /// Press each key once, in order, by where it is on the keyboard: QEMU's
    /// names for keys are a US keyboard's, and the machine's layout decides
    /// what each one types.
    ///
    /// # Errors
    ///
    /// When QEMU cannot be asked, or does not know a key.
    pub fn press(&self, keys: &[&str]) -> Result<(), crate::screen::Error> {
        crate::screen::press(&self.qmp, keys)
    }

    /// Press the keys together and let them go, by where they are on the
    /// keyboard, as [`Machine::press`] names them.
    ///
    /// # Errors
    ///
    /// When QEMU cannot be asked, or does not know a key.
    pub fn press_together(&self, keys: &[&str]) -> Result<(), crate::screen::Error> {
        crate::screen::press_together(&self.qmp, keys)
    }

    /// Shut the machine down as its power button does, and wait until it has
    /// stopped: what a test that looks at its disk afterwards needs, the
    /// guest's filesystems committed and unmounted rather than cut off.
    ///
    /// # Errors
    ///
    /// When QEMU cannot be asked, or the machine has not stopped in time.
    pub fn power_off(&mut self, patience: Duration) -> Result<String, Unstopped> {
        monitor::power_button(&self.qmp)?;
        let said = self.finished(patience);
        match self.guest.try_wait() {
            Ok(Some(_)) => Ok(said),
            _ => Err(Unstopped::Running { patience }),
        }
    }

    /// Types `line` on the machine's serial line and ends it, as a person at
    /// its console would.
    ///
    /// # Panics
    ///
    /// If the serial line cannot be reached: the machine is not running, or
    /// QEMU ended before it opened it.
    pub fn type_line(&self, line: &str) {
        use std::io::Write as _;
        self.line
            .as_ref()
            .expect("QEMU opened the serial line before it ended")
            .write_all(format!("{line}\r").as_bytes())
            .expect("the line is typed");
    }

    /// QEMU's process: whose sockets the ports it forwards to the guest
    /// are, which `listening::started` proves its own.
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.guest.id()
    }

    /// Everything the machine has said so far.
    #[must_use]
    pub fn said(&self) -> String {
        heard(&self.serial)
    }

    /// Wait until the machine has stopped itself, and return what it said.
    ///
    /// For a guest that powers off when it is done. One that does not — a
    /// machine sitting at a login prompt, or at a rescue shell — never will,
    /// and [`Self::until`] is the question to ask about those.
    ///
    /// Returns what was said either way, because a machine that did not stop
    /// is something the caller has to be able to show.
    #[must_use]
    pub fn finished(&mut self, patience: Duration) -> String {
        let deadline = Instant::now() + patience;
        loop {
            let ended = matches!(self.guest.try_wait(), Ok(Some(_)) | Err(_));
            if ended {
                // Its TPM with it, so that the next machine of the same
                // workspace finds the TPM's state unlocked.
                stopped(&mut self.tpm);
            }
            if ended || Instant::now() > deadline {
                return self.said();
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// Wait until the machine has said any one of these, and return what it
    /// said.
    ///
    /// For a boot that is meant to fail: which line comes last depends on how
    /// it failed, so waiting for all of them would be waiting for lines that
    /// were never going to come.
    #[must_use]
    pub fn until_any(&self, markers: &[&str], patience: Duration) -> String {
        self.waiting_for(patience, |said| {
            markers.iter().any(|marker| said.contains(marker))
        })
    }

    /// Wait until the machine stops at `prompt` -- what it said ends with
    /// it, on a line it leaves open because it waits for an answer, which no
    /// wait for whole lines ever sees -- or has said any one of `or_any`;
    /// and return all it said.
    #[must_use]
    pub fn until_asked(&self, prompt: &str, or_any: &[&str], patience: Duration) -> String {
        let deadline = Instant::now() + patience;
        loop {
            let said = self.said();
            let asked = plain(&said).ends_with(prompt);
            if asked
                || or_any
                    .iter()
                    .any(|marker| whole_lines(&said).contains(marker))
                || Instant::now() > deadline
            {
                return said;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// Wait until the machine has said all of these, and return what it said.
    ///
    /// **All of them, not the first.** A boot says several things and which
    /// one comes last depends on how it went; returning on the first is a test
    /// that reads half a message and asserts something about the half it did
    /// not read.
    ///
    /// Returns what was said either way: a caller that waited for something
    /// that never came has to be able to show that.
    #[must_use]
    pub fn until(&self, markers: &[&str], patience: Duration) -> String {
        self.waiting_for(patience, |said| {
            markers.iter().all(|marker| said.contains(marker))
        })
    }

    /// Read the serial line until something is true of its whole lines, or
    /// the patience runs out -- and then all of it, the line it is in the
    /// middle of included, which is where a machine that hangs stopped: for
    /// what no list of markers says, such as a line said again by a machine
    /// started more than once. A machine whose QEMU has ended says no more,
    /// and is not waited for; nor is one that halted, `reboot: System halted`.
    #[must_use]
    pub fn waiting_for(&self, patience: Duration, enough: impl Fn(&str) -> bool) -> String {
        let deadline = Instant::now() + patience;
        loop {
            // Asked before it is read: what QEMU said before it ended is all
            // in the file, and nothing more is coming.
            let ended = crate::listening::ended(self.pid());
            let said = self.said();
            let whole = whole_lines(&said);
            if enough(whole) {
                return whole.to_owned();
            }
            // A halted machine says nothing more, and QEMU goes on running
            // it: its kernel's last line is an end as QEMU's own is, and a
            // test that waited for something else fails at once, showing it.
            if ended || whole.contains(HALTED) || Instant::now() > deadline {
                return said;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

/// What Linux says last when the machine halts rather than powers off --
/// `systemctl halt`, or a unit's `FailureAction=halt` -- after which nothing
/// more is said.
const HALTED: &str = "reboot: System halted";

impl Drop for Machine {
    fn drop(&mut self) {
        // Including through a panic in an assertion: a guest left running
        // holds a gigabyte of somebody's memory until they notice.
        stopped(&mut self.guest);
        stopped(&mut self.tpm);
    }
}

/// `child` killed, and waited for: gone, whatever it was doing.
fn stopped(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// What QEMU is told of a machine with a screen ([`Machine::boot_disk_with_a_screen`]):
/// its disk and cards, a VGA card, and the disk it starts from.
fn with_a_screen(disk: Disk<'_>, cards: &[Card<'_>]) -> Vec<String> {
    let mut medium = wired(disk, cards);
    medium.extend(["-device".to_owned(), "VGA".to_owned()]);
    medium.extend(disk.told());
    medium
}

/// Wait for `program` to open its socket at `socket`, for at most
/// `patience`: a test that cannot reach the program fails saying which.
fn socket_opened(program: &str, socket: &Path, patience: Duration) {
    let until = Instant::now() + patience;
    while !socket.exists() {
        // Asked again after a moment, and given up on only where it is still
        // not there once the patience is spent.
        std::thread::sleep(Duration::from_millis(20));
        assert!(
            socket.exists() || Instant::now() < until,
            "{program} did not open {} within {patience:?}",
            socket.display()
        );
    }
}

/// The TPM of the machine of `workspace`, manufactured as a PC's is
/// ([`atomos_qemu::tpm`]) the first time and kept there, as the machine's
/// disk is, for its next start: told as `atomos test` tells its machines'
/// ([`Tpm`]), by the workspace's own manufacturer. What its manufacture
/// says goes to its log.
///
/// # Panics
///
/// Where the workspace is not writable, or `swtpm_setup` does not start, or
/// does not manufacture it within an answer's patience.
#[must_use]
pub fn manufactured(workspace: &Path) -> Tpm {
    let tpm = Tpm::named(workspace, "tpm").expect("a name of the TPM's own");
    tpm.readied().expect("a writable workspace");
    let setup = Command::new(SWTPM_SETUP)
        .args(tpm.manufacture())
        .current_dir(tpm.directory())
        .env_clear()
        .envs(MANUFACTURING_ENVIRONMENT)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(logged(&tpm))
        .spawn()
        .expect(
            "swtpm_setup, which manufactures every machine's TPM, starts: ci/host-setup.sh \
             installs swtpm-tools",
        );
    let status = waited(setup, crate::timeout::Timeout::Answer.duration());
    assert!(
        status.is_some_and(|status| status.success()),
        "swtpm_setup did not manufacture {} ({status:?}, none where it did not end in time):\n{}",
        tpm.state().display(),
        std::fs::read_to_string(tpm.log()).unwrap_or_default()
    );
    tpm
}

/// How `program` ended, waited for at most `patience`: nothing where it did
/// not end by then, and it is stopped.
fn waited(mut program: Child, patience: Duration) -> Option<std::process::ExitStatus> {
    let until = Instant::now() + patience;
    loop {
        if let Some(status) = program.try_wait().expect("asked whether it ended") {
            return Some(status);
        }
        if Instant::now() > until {
            stopped(&mut program);
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The log of `tpm`, open to be added to.
fn logged(tpm: &Tpm) -> std::fs::File {
    std::fs::File::options()
        .create(true)
        .append(true)
        .open(tpm.log())
        .expect("a writable workspace")
}

/// A TPM 2.0 of a machine's own: `swtpm` on the state [`manufactured`] in
/// `workspace`, on the socket bound for it, and what QEMU is told of it.
/// What it says goes to its log, not to the test's output. It ends with the
/// connection, and is killed with the machine where it did not.
fn tpm(workspace: &Path) -> (Child, Vec<String>) {
    let tpm = manufactured(workspace);
    let listening = tpm.listening().expect("a writable workspace");
    let emulator = Command::new(SWTPM)
        .args(tpm.emulator())
        .current_dir(tpm.directory())
        .stdin(Stdio::from(std::os::fd::OwnedFd::from(listening)))
        .stdout(Stdio::null())
        .stderr(logged(&tpm))
        .spawn()
        .expect(
            "swtpm, every machine's TPM (decision 0063), starts: ci/host-setup.sh installs it, \
             and the mechanism, coverage and effect stages run what starts it",
        );
    (emulator, tpm.attached().to_vec())
}

/// A TPM served to tools rather than to a machine ([`Tpm::served`]):
/// `tpm2-tools` ask it through [`Served::tool`]. Stopped when dropped.
#[derive(Debug)]
pub struct Served {
    process: Child,
    tpm: Tpm,
}

impl Served {
    /// `tpm` served -- its state manufactured or not -- once both its
    /// sockets are there.
    ///
    /// # Panics
    ///
    /// Where `swtpm` does not start, or does not open its sockets within
    /// an answer's patience.
    #[must_use]
    pub fn of(tpm: &Tpm) -> Self {
        for socket in tpm.served_sockets() {
            let _ = std::fs::remove_file(socket);
        }
        let process = Command::new(SWTPM)
            .args(tpm.served())
            .current_dir(tpm.directory())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(logged(tpm))
            .spawn()
            .expect("swtpm starts: ci/host-setup.sh installs it");
        for socket in tpm.served_sockets() {
            socket_opened(SWTPM, &socket, crate::timeout::Timeout::Answer.duration());
        }
        Self {
            process,
            tpm: tpm.clone(),
        }
    }

    /// `program` of `tpm2-tools`, to ask it, started in its directory.
    #[must_use]
    pub fn tool(&self, program: &str) -> Command {
        let mut tool = Command::new(program);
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

/// What the serial line has carried so far, as text.
///
/// Lossy rather than strict: a boot writes whatever a driver or a program
/// sends to the console, and one byte that is not UTF-8 would otherwise turn
/// the whole log into nothing -- a wait that times out holding an empty log.
fn heard(serial: &Path) -> String {
    String::from_utf8_lossy(&std::fs::read(serial).unwrap_or_default()).into_owned()
}

/// What was said up to the end of its last whole line. A line reaches the
/// serial log in more than one write, and a marker found in the first is a
/// line read before its end: the summary of 72 claims answered was once read
/// as `TESTD summary 72`, and as no claim answered at all.
fn whole_lines(said: &str) -> &str {
    &said[..said.rfind('\n').map_or(0, |end| end + 1)]
}

/// What a machine said, without the terminal's own half of it.
///
/// A boot is coloured: systemd writes `Welcome to \e[1m<name>\e[0m!`, and a
/// test asserting on the sentence it *reads* would be asserting on a string
/// with escape sequences in the middle of it. What is left here is the words —
/// escape sequences gone, carriage returns gone, so a line is a line.
///
/// Two shapes are recognised, because those are the two a Linux console
/// writes: a control sequence, which ends at the first character between `@`
/// and `~`, and an operating-system command, which ends at a bell or at the
/// string terminator `ESC \` -- the one systemd writes after a hyperlink.
#[must_use]
pub fn plain(said: &str) -> String {
    const ESCAPE: char = '\u{1b}';
    const BELL: char = '\u{7}';

    let mut out = String::with_capacity(said.len());
    let mut characters = said.chars().peekable();
    // An escape read inside a command that it ended, whose own sequence is
    // still to come. A loop rather than a call, because a log is not trusted
    // to be short.
    let mut escaped = false;
    loop {
        let character = if escaped {
            escaped = false;
            ESCAPE
        } else {
            match characters.next() {
                Some(character) => character,
                None => break,
            }
        };
        if character != ESCAPE {
            if character != '\r' {
                out.push(character);
            }
            continue;
        }
        match characters.next() {
            Some('[') => {
                for inside in characters.by_ref() {
                    if ('@'..='~').contains(&inside) {
                        break;
                    }
                }
            }
            Some(']') => {
                while let Some(inside) = characters.next() {
                    if inside == BELL {
                        break;
                    }
                    if inside == ESCAPE {
                        // `ESC \` ends the command; any other escape ends it
                        // too, and starts a sequence of its own.
                        escaped = characters.next_if_eq(&'\\').is_none();
                        break;
                    }
                }
            }
            // A two-character sequence, or a stray escape at the end: both are
            // one character and it has already been taken.
            _ => {}
        }
    }
    out
}

/// A directory of this test's own, emptied first.
///
/// Under `/var/tmp` rather than beside the repository: an image is hundreds
/// of megabytes and a pool a test fills is gigabytes, and both belong where
/// the operating system clears them. Not under `/tmp`, which is memory on
/// many systems -- Debian's since 13 -- where a filled pool took the room
/// the machines under test boot in, and the release tier's variants filled it.
/// The system's temporary directory where there is no `/var/tmp`.
///
/// Named for the checkout too (round 16): two checkouts of one machine --
/// the gate's and one where a single test is run -- each empty a test's
/// directory as it starts, and one name for both took a running test's
/// directory from under it.
///
/// # Panics
///
/// If it cannot be emptied or created.
#[must_use]
pub fn workspace(name: &str) -> Workspace {
    let under = Path::new(WORKSPACES);
    let under = if under.is_dir() {
        under.to_path_buf()
    } else {
        #[expect(
            clippy::disallowed_methods,
            reason = "an acceptance test's workspace is large and kept where it fails, so it \
                      lies under /var/tmp, and where there is none under the system's \
                      temporary directory, never in Cargo's target directory (§10)"
        )]
        std::env::temp_dir()
    };
    let path = under.join(named_for(CHECKOUT, name));
    emptied(&path);
    std::fs::create_dir_all(path.join("esp/EFI/BOOT")).expect("a writable temporary directory");
    Workspace(path)
}

/// `path` taken away whole, whatever an earlier run left in it: the build's
/// sandbox leaves directories nobody may enter -- an overlay's `work` --
/// which stop a removal at the first of them, and a removal that stopped
/// silently left the earlier run's files for this one to trip over, as a
/// vault that "is already a vault" (QA, 2026-12-09). Each directory is made
/// its owner's to enter and write, and the removal tried again.
///
/// # Panics
///
/// If anything is still there, naming it.
fn emptied(path: &Path) {
    let removed = match std::fs::remove_dir_all(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            opened(path);
            std::fs::remove_dir_all(path)
        }
        _ => Ok(()),
    };
    if let Err(error) = removed {
        panic!(
            "{} could not be emptied for the test: {}",
            path.display(),
            atomos_journal::said(&error)
        );
    }
}

/// Every directory under `path`, `path` too, made its owner's to enter,
/// read and write -- never through a link, which leads out of the tree.
fn opened(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return;
    };
    if !metadata.is_dir() {
        return;
    }
    let mode = metadata.permissions().mode() | 0o700;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    for entry in std::fs::read_dir(path).into_iter().flatten().flatten() {
        opened(&entry.path());
    }
}

/// Where tests' directories are, on a disk: kept short, as QEMU's sockets
/// under it are held to 108 bytes.
const WORKSPACES: &str = "/var/tmp";

/// The checkout this crate was built in: what tells two checkouts' tests
/// apart.
const CHECKOUT: &str = env!("CARGO_MANIFEST_DIR");

/// A test's directory's name: `atomos-qemu-`, six hexadecimal digits of the
/// checkout's path -- short, as the sockets under it are held to 108 bytes
/// -- and the test's own name.
fn named_for(checkout: &str, name: &str) -> String {
    // FNV-1a, enough to tell a handful of checkouts apart.
    let hash = checkout
        .bytes()
        .fold(0xcbf2_9ce4_8422_2325_u64, |carried, byte| {
            (carried ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
        });
    format!("atomos-qemu-{:06x}-{name}", hash & 0xff_ffff)
}

/// A test's directory, taken away when the test passes and kept when it
/// fails -- which is when somebody looks at what is in it. A gigabyte a test
/// left behind on every passing run filled a temporary directory that is
/// memory.
#[derive(Debug)]
pub struct Workspace(PathBuf);

impl std::ops::Deref for Workspace {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

/// The serial line's socket, once QEMU listens on it: a moment after it
/// starts. None where QEMU ended first.
fn connected(socket: &Path, guest: &mut Child) -> Option<std::os::unix::net::UnixStream> {
    let until = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        match std::os::unix::net::UnixStream::connect(socket) {
            Ok(line) => return Some(line),
            Err(_) if matches!(guest.try_wait(), Ok(Some(_))) => return None,
            Err(error) if std::time::Instant::now() > until => {
                panic!(
                    "QEMU did not open the serial line {}: {}",
                    socket.display(),
                    atomos_journal::said(&error)
                )
            }
            Err(_) => std::thread::sleep(std::time::Duration::from_millis(20)),
        }
    }
}

/// The image's own disk, and network cards beside it -- the disk it starts
/// from, if any, the caller's to put after whatever else it adds.
fn wired(disk: Disk<'_>, cards: &[Card<'_>]) -> Vec<String> {
    let mut medium = disk.own();
    for (index, card) in cards.iter().enumerate() {
        medium.extend([
            "-netdev".to_owned(),
            format!("{},id=card{index}", card.netdev),
            "-device".to_owned(),
            // With a speed and a duplex, as a real card has: a bond in LACP
            // aggregates no link that cannot say either.
            format!(
                "virtio-net-pci,netdev=card{index},romfile=,mac={},speed=1000,duplex=full{}",
                card.mac,
                card.slot
                    .map_or_default(|slot| format!(",addr={slot:#04x}"))
            ),
        ]);
    }
    medium
}

/// The first round of answers in `said` that has ended: from the line that
/// starts it to the end of its summary's, wherever on a line of a console
/// either stands.
fn round_in(said: &str) -> Option<&str> {
    let from = said.find("TESTD round ")?;
    let summary = from + said[from..].find("TESTD summary ")?;
    let to = summary + said[summary..].find('\n')? + 1;
    Some(&said[from..to])
}

/// The hypervisor's way of handing a machine a credential: an SMBIOS type 11
/// string systemd reads at boot. A comma ends an option for QEMU, so one in
/// the value is written twice.
fn credential(name: &str, value: &str) -> [String; 2] {
    [
        "-smbios".to_owned(),
        format!(
            "type=11,value=io.systemd.credential:{name}={}",
            value.replace(',', ",,")
        ),
    ]
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Duration;

    use atomos_qemu::tpm::Tpm;

    use super::{
        Card, Disk, Firmware, Machine, Served, connected, heard, manufactured, named_for, plain,
        socket_opened, stopped, tpm, waited, whole_lines, with_a_screen,
    };

    #[test]
    fn a_program_waited_for_ends_or_is_stopped_once_its_patience_is_spent() {
        let started = |program: &str, arguments: &[&str]| {
            std::process::Command::new(program)
                .args(arguments)
                .spawn()
                .expect("it runs")
        };
        let ended = waited(
            started("true", &[]),
            crate::timeout::Timeout::Answer.duration(),
        );
        assert!(ended.is_some_and(|status| status.success()), "{ended:?}");
        let sleeping = started("sleep", &["60"]);
        let pid = sleeping.id();
        assert_eq!(waited(sleeping, Duration::ZERO), None);
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "stopped and waited for"
        );
    }

    /// A process of the test's own that ends at once -- this test binary,
    /// asked for its list of tests -- standing for a QEMU that ended before
    /// it opened anything: ended, and not yet reaped.
    fn ended_at_once() -> std::process::Child {
        let child = std::process::Command::new(std::env::current_exe().expect("this binary"))
            .arg("--list")
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("this binary runs");
        let until = std::time::Instant::now() + crate::timeout::Timeout::Answer.duration();
        while !crate::listening::ended(child.id()) {
            assert!(std::time::Instant::now() < until, "it never ended");
            std::thread::sleep(Duration::from_millis(10));
        }
        child
    }

    /// A machine whose QEMU ended before it opened its serial line, as
    /// [`Machine::start`] returns one, that said `said` first.
    fn ended_before_its_line(workspace: &std::path::Path, said: &str) -> Machine {
        let serial = workspace.join("serial.log");
        std::fs::write(&serial, said).expect("what it said");
        Machine {
            guest: ended_at_once(),
            serial,
            line: None,
            qmp: workspace.join("qmp.sock"),
            asked: None,
            picture: workspace.join("screen.ppm"),
            tpm: ended_at_once(),
        }
    }

    #[test]
    fn a_serial_line_is_connected_once_it_listens_and_is_none_once_qemu_has_ended() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let socket = temporary.path().join("serial.sock");
        let mut running = ended_at_once();
        assert!(
            connected(&socket, &mut running).is_none(),
            "nobody opens it now"
        );
        let _listening = std::os::unix::net::UnixListener::bind(&socket).expect("a socket");
        assert!(connected(&socket, &mut running).is_some());
        stopped(&mut running);
    }

    #[test]
    fn a_machine_whose_qemu_has_ended_is_not_waited_for() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let machine = ended_before_its_line(
            temporary.path(),
            "could not set up host forwarding rule\nhalf a line",
        );
        assert!(crate::listening::ended(machine.pid()));
        let started = std::time::Instant::now();
        assert_eq!(
            machine.until(&["TESTD summary"], crate::timeout::Timeout::Boot.duration()),
            "could not set up host forwarding rule\nhalf a line"
        );
        assert!(started.elapsed() < crate::timeout::Timeout::Answer.duration());
        assert_eq!(
            machine.until(
                &["host forwarding"],
                crate::timeout::Timeout::Boot.duration()
            ),
            "could not set up host forwarding rule\n"
        );
    }

    #[test]
    #[should_panic(expected = "QEMU opened the serial line before it ended")]
    fn a_line_typed_on_a_machine_whose_qemu_ended_first_fails_the_test() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        ended_before_its_line(temporary.path(), "").type_line("root");
    }

    #[test]
    fn a_socket_already_there_is_waited_for_no_longer() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let socket = temporary.path().join("tpm.sock");
        std::fs::write(&socket, "").expect("a stand-in for the socket");
        socket_opened("swtpm", &socket, Duration::ZERO);
    }

    #[test]
    #[should_panic(expected = "swtpm did not open")]
    fn a_socket_that_never_opens_fails_the_test_once_its_patience_is_spent() {
        // No patience at all: asked once more after a moment, and refused.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        socket_opened("swtpm", &temporary.path().join("tpm.sock"), Duration::ZERO);
    }

    #[test]
    fn a_machine_s_tpm_is_swtpm_on_a_socket_of_its_own_and_qemu_is_told_of_it() {
        // Decision 0063: every PC atomos runs on has a TPM, a virtual one's
        // swtpm -- which ci/host-setup.sh installs, and the mechanism and
        // coverage stages, which run this, and the effect stage require.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-tpm-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        // A socket left by a machine before is taken away first.
        std::fs::write(at.join("tpm.sock"), b"left behind").expect("written");
        let (mut emulator, attached) = tpm(at);
        let socket = at.join("tpm.sock");
        assert!(
            std::os::unix::net::UnixStream::connect(&socket).is_ok(),
            "swtpm listens on {}",
            socket.display()
        );
        assert!(at.join("tpm").is_dir(), "its state in the workspace");
        // Manufactured as a PC's TPM is, what it said in its log.
        let said = std::fs::read_to_string(at.join("tpm.log")).expect("its log");
        assert!(said.contains("Successfully authored TPM state."), "{said}");
        let seeds = std::fs::read(at.join("tpm/tpm2-00.permall")).expect("manufactured");
        assert_eq!(
            attached,
            [
                "-chardev".to_owned(),
                format!("socket,id=tpm,path={}", socket.display()),
                "-tpmdev".to_owned(),
                "emulator,id=tpm0,chardev=tpm".to_owned(),
                "-device".to_owned(),
                "tpm-crb,tpmdev=tpm0".to_owned(),
            ]
        );
        stopped(&mut emulator);
        assert!(
            emulator.try_wait().expect("asked").is_some(),
            "gone once stopped"
        );
        // Started again, as the machine is: the TPM it had, not made again.
        let (mut again, _) = tpm(at);
        assert_eq!(
            std::fs::read(at.join("tpm/tpm2-00.permall")).expect("kept"),
            seeds
        );
        stopped(&mut again);
        // Served to a tool instead: both its sockets there, and the tool
        // started in its directory, told where to ask it.
        let served = Served::of(&manufactured(at));
        let [commands, control] = Tpm::named(at, "tpm").expect("a name").served_sockets();
        assert!(commands.exists() && control.exists());
        let asked = served
            .tool("sh")
            .args(["-c", "printf '%s %s' \"$TPM2TOOLS_TCTI\" \"$(pwd)\""])
            .output()
            .expect("sh runs");
        assert_eq!(
            String::from_utf8_lossy(&asked.stdout),
            format!("swtpm:path=tpm.served {}", at.display())
        );
        let pid = served.process.id();
        drop(served);
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "stopped with it"
        );

        // A machine with a screen: its disk, its card, a VGA card.
        let image = at.join("disk.qcow2");
        let medium = with_a_screen(
            Disk::of(&image),
            &[Card {
                mac: "52:54:00:12:34:56",
                netdev: "user",
                slot: None,
            }],
        );
        let joined = medium.join(" ");
        assert!(
            joined.starts_with(&format!(
                "-drive file={},format=qcow2,if=virtio",
                image.display()
            )),
            "{joined}"
        );
        for part in ["-netdev user,id=card0", "mac=52:54:00:12:34:56"] {
            assert!(joined.contains(part), "{part}: {joined}");
        }
        assert!(joined.ends_with("-device VGA"), "{joined}");
    }

    #[test]
    fn enrolled_firmware_starts_from_a_store_holding_the_certificate_given() {
        use atomos_qemu::variables::{IMAGE_SECURITY_DATABASE, read};
        let temporary = tempfile::Builder::new()
            .prefix("atomos-enrolled-")
            .tempdir()
            .expect("a directory of the test's own");
        let firmware = Firmware::enrolled(b"a certificate, in DER", temporary.path());
        assert_eq!(
            firmware.variables,
            temporary.path().join("enrolled.vars.fd")
        );
        let store = read(&std::fs::read(&firmware.variables).expect("written")).expect("a store");
        let db = store.find("db", IMAGE_SECURITY_DATABASE).expect("a db");
        assert!(db.data.ends_with(b"a certificate, in DER"));
    }

    #[test]
    fn a_workspace_an_earlier_run_left_closed_is_emptied_all_the_same() {
        use std::os::unix::fs::PermissionsExt as _;
        let temporary = tempfile::Builder::new()
            .prefix("atomos-emptied-")
            .tempdir()
            .expect("a directory of the test's own");
        let base = temporary.path();
        let closed = base.join("cache/sandbox/1/root/overlay/work");
        std::fs::create_dir_all(closed.join("inside")).unwrap();
        std::fs::write(closed.join("held"), b"a file the closed directory keeps").unwrap();
        std::fs::write(base.join("atomos.project.vault"), b"an earlier run's").unwrap();
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
        // A link out of the tree is removed, never followed.
        let temporary_outside = tempfile::Builder::new()
            .prefix("atomos-outside-")
            .tempdir()
            .expect("a directory outside");
        let outside = temporary_outside.path();
        std::fs::set_permissions(outside, std::fs::Permissions::from_mode(0o500)).unwrap();
        std::os::unix::fs::symlink(outside, base.join("out")).unwrap();

        super::emptied(base);

        assert!(!base.exists());
        let kept = std::fs::metadata(outside).unwrap().permissions().mode() & 0o777;
        assert_eq!(kept, 0o500, "what a link led to is untouched");
        std::fs::set_permissions(outside, std::fs::Permissions::from_mode(0o700)).unwrap();
        // And nothing there is nothing to empty.
        super::emptied(base);
    }

    #[test]
    fn a_workspace_that_cannot_be_emptied_says_which() {
        use std::os::unix::fs::PermissionsExt as _;
        // Under a directory nobody may write, the workspace itself cannot
        // be taken away: said, naming it, rather than tested on.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-unwritable-")
            .tempdir()
            .expect("a directory of the test's own");
        let parent = temporary.path();
        let path = parent.join("workspace");
        std::fs::create_dir_all(&path).unwrap();
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o500)).unwrap();
        let said = std::panic::catch_unwind(|| super::emptied(&path));
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir_all(parent).unwrap();
        let said = said.expect_err("refused");
        let said = said.downcast_ref::<String>().map_or_default(String::clone);
        assert!(said.contains("could not be emptied for the test"), "{said}");
        assert!(said.contains("workspace"), "{said}");
        // A path that is not there opens nothing.
        super::opened(parent);
    }

    #[test]
    fn a_test_s_directory_is_named_for_its_checkout_and_its_test() {
        let gate = named_for(
            "/home/someone/atomos-gate/crates/atomos-testkit",
            "built-image",
        );
        let block = named_for("/home/someone/atomos/crates/atomos-testkit", "built-image");
        assert_ne!(gate, block, "two checkouts, two directories");
        assert_eq!(
            gate,
            named_for(
                "/home/someone/atomos-gate/crates/atomos-testkit",
                "built-image"
            ),
            "one checkout, one name, run after run"
        );
        for named in [&gate, &block] {
            let digits = named
                .strip_prefix("atomos-qemu-")
                .and_then(|rest| rest.strip_suffix("-built-image"))
                .unwrap_or_else(|| panic!("{named}"));
            assert!(
                digits.len() == 6 && digits.bytes().all(|byte| byte.is_ascii_hexdigit()),
                "{named}"
            );
        }
    }

    #[test]
    fn a_line_still_being_written_is_not_read() {
        assert_eq!(
            whole_lines("TESTD ok a\nTESTD summary 72"),
            "TESTD ok a\n",
            "the summary is read once its line has ended"
        );
        assert_eq!(
            whole_lines("TESTD summary 72 answered, 1 failed\n"),
            "TESTD summary 72 answered, 1 failed\n"
        );
        assert_eq!(whole_lines("nothing ended yet"), "");
        assert_eq!(whole_lines(""), "");
    }

    #[test]
    fn a_command_ends_at_the_string_terminator_as_well_as_at_a_bell() {
        // systemd 257 writes hyperlinks and its context markers as
        // `ESC ] ... ESC \`; read as ending only at a bell, everything after
        // the first one was taken for part of it.
        assert_eq!(
            plain("start\n\u{1b}]3008;start=x\u{1b}\\login: \u{1b}]8;;file:///\u{1b}\\PROBE done"),
            "start\nlogin: PROBE done"
        );
        // An escape that is not the terminator ends the command and is a
        // sequence of its own.
        assert_eq!(plain("a\u{1b}]0;title\u{1b}[1mb"), "ab");
        assert_eq!(plain("a\u{1b}]0;never ended\u{1b}"), "a");
    }

    #[test]
    fn a_byte_that_is_not_text_does_not_take_the_rest_with_it() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-heard-")
            .tempdir()
            .expect("a directory of the test's own");
        let path = temporary.path().join("heard");
        std::fs::write(&path, b"before \xff after\nPROBE done\n").expect("a writable directory");
        let said = heard(&path);
        assert!(said.contains("PROBE done"), "{said:?}");
        assert!(said.starts_with("before "), "{said:?}");
    }

    #[test]
    fn what_is_left_is_the_words() {
        assert_eq!(
            plain("\u{1b}[0;1;39mWelcome to \u{1b}[0m\u{1b}[1mgw\u{1b}[0m!\r\n"),
            "Welcome to gw!\n"
        );
    }

    #[test]
    fn a_sequence_that_is_not_a_colour_goes_too() {
        // What a console writes when it asks the terminal where the cursor is,
        // and what it writes to name a window.
        assert_eq!(plain("a\u{1b}[6nb"), "ab");
        assert_eq!(plain("a\u{1b}]0;title\u{7}b"), "ab");
        assert_eq!(plain("a\u{1b}=b"), "ab", "a two-character sequence");
    }

    #[test]
    fn an_escape_at_the_very_end_is_not_a_panic() {
        // The log is read while the machine is still writing it, so the last
        // line is whatever arrived.
        assert_eq!(plain("done\u{1b}"), "done");
        assert_eq!(plain("done\u{1b}["), "done");
    }

    #[test]
    fn text_with_nothing_in_it_to_remove_is_unchanged() {
        assert_eq!(
            plain("[    0.000000] Linux version 6.12\n"),
            "[    0.000000] Linux version 6.12\n"
        );
    }

    mod credentials {
        use crate::qemu::credential;

        #[test]
        fn a_credential_is_an_smbios_string_with_its_commas_doubled() {
            assert_eq!(
                credential("atomos.vault", "one, two"),
                [
                    "-smbios".to_owned(),
                    "type=11,value=io.systemd.credential:atomos.vault=one,, two".to_owned()
                ]
            );
        }

        #[test]
        fn the_claims_a_disk_is_told_fail_are_one_credential_and_none_is_none() {
            let image = std::path::Path::new("/nowhere/image.qcow2");
            let told = crate::qemu::Disk::of(image)
                .failing(&["dns:validates", "networks:aggregated/"])
                .told();
            assert_eq!(
                told,
                credential("atomos.failing", "dns:validates networks:aggregated/")
            );
            assert_eq!(crate::qemu::Disk::of(image).told(), Vec::<String>::new());
        }

        #[test]
        fn a_disk_clocked_starts_its_machine_s_real_time_clock_there() {
            let image = std::path::Path::new("/nowhere/image.qcow2");
            assert_eq!(
                crate::qemu::Disk::of(image)
                    .clocked("2026-12-18T09:00:00")
                    .told(),
                ["-rtc", "base=2026-12-18T09:00:00"]
            );
        }
    }

    mod rounds {
        use crate::qemu::round_in;

        #[test]
        fn a_round_is_read_from_its_line_to_its_summary_s_once_that_has_ended() {
            let said = "[ 40.1] boot\n[ 41.0] TESTD round 2\nTESTD ok a:b [c:1]\n\
                    [ 41.2] atomos-testd[612]: TESTD round 2\nTESTD summary 1 answered";
            assert_eq!(round_in(said), None, "its summary has not ended");
            let ended = format!("{said}, 0 failed\nTESTD summary 1 answered, 0 failed\n");
            assert_eq!(
                round_in(&ended),
                Some(
                    "TESTD round 2\nTESTD ok a:b [c:1]\n[ 41.2] atomos-testd[612]: TESTD round \
                 2\nTESTD summary 1 answered, 0 failed\n"
                )
            );
            assert_eq!(round_in("TESTD summary 1 answered\n"), None, "no round");
        }
    }
}

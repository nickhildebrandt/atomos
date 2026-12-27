// SPDX-License-Identifier: Apache-2.0

//! The last step: the Unified Kernel Image a machine starts, and the system
//! it reads from its slot.
//!
//! The root filesystem is packed as a squashfs for a slot of its own, held
//! by dm-verity (decision 0061); an initramfs holds the init and the drivers
//! that find the slot and read it, and goes into a Unified Kernel Image beside
//! the kernel, whose command line names the system by its root hash. What
//! comes out is one `.efi` of some tens of megabytes, signed, and the system
//! it starts beside it, which is written to a slot to be started. Every
//! machine boots so: there is no other kind, and no UKI carries its system
//! (decision 0063).
//!
//! ## Everything but one file comes out of the image
//!
//! The kernel, its modules and the EFI stub are read **out of the image being
//! built**, where the `kernel` module installed them. Nothing is taken
//! from the machine running the build, so an image does not depend on which
//! distribution the operator happens to run and the kernel, the modules beside
//! it and the stub are one set that was installed together.
//!
//! The exception is `atomos-init`, which is this project's own program and
//! cannot come from a Debian archive. The caller hands it in -- and what it
//! needs to start comes out of the image too: it is linked dynamically
//! against Debian's C library (decision 0039), so the initramfs carries the
//! loader and the libraries it names, as the image holds them ([`needs`]).
//!
//! ## The archive is not compressed, and that is the measured answer
//!
//! The initramfs holds `atomos-init` with what it needs to start, the
//! kernel's modules that find the slot and read it -- compressed already, as
//! the kernel's package ships them -- and the processor
//! microcode, which the kernel's early loader reads only out of an
//! uncompressed archive. The system itself is in its slot, not here.
//! Compressing the archive with zstd makes the UKI **3.3 MB smaller, costs
//! 1.3 to 2.6 seconds of every build, and gains no boot time** that could be
//! measured in booted machines
//! ([measurement 0196](../../../docs/measurements/0196-the-system-read-from-its-slot.md),
//! which measured again what
//! [measurement 0007](../../../docs/measurements/0007-the-initramfs-compressor.md)
//! had measured of an archive that still held the system). So the archive is
//! written as it is ([`bootable`]).
//!
//! ## A test image is made from the image that ships
//!
//! No build makes a test image (Q-184, Q-185). What a test boots is made from
//! the UKI a build wrote, by `atomos-test-image`, through the one function
//! that lays out every UKI ([`laid_out`]): its sections as they are, but for
//! the command line, and an archive after the image's own, which
//! `atomos-init` lays over the root ([`TEST_LAYER`]). The root a test boots
//! is the one that ships, byte for byte, in its slot.
//!
//! ## What is checked before anything is assembled
//!
//! A kernel that cannot mount the root filesystem produces a machine that
//! stops with a message somebody has to interpret at four in the morning. The
//! kernel says what it can do — its configuration is in the image, beside it —
//! so it is asked, and a build that would produce such a machine fails here
//! instead, naming the setting.

use std::collections::BTreeMap;

use atomos_config::expectations::{
    CLUSTER_COMMAND_LINE, CRASH_STORE, DESKTOP_COMMAND_LINE, MEMORY_COMMAND_LINE, PtraceScope,
    kernel_command_line,
};
use atomos_config::layers::PID_MAX;
use atomos_config::schema::KEYGEN;
use atomos_image::initramfs::{self, Content, Initramfs};
use atomos_image::uki::{self, Payload, Profile, Section};
use atomos_kernel_modules::Name;
use atomos_kernel_modules::dependencies::Module;
use atomos_kernel_modules::tree::Tree;
use atomos_modulekit::rootfs::{LastComponent, Resolved, Rootfs, Unresolvable};

/// Where the kernel and its configuration live in the image.
const BOOT: &str = "boot/";

/// What a kernel image is called, before its version.
const KERNEL: &str = "vmlinuz-";

/// What the kernel's own configuration is called, before its version.
const CONFIGURATION: &str = "config-";

/// The program the firmware starts, which the UKI is built around.
const STUB: &str = "/usr/lib/systemd/boot/efi/linuxx64.efi.stub";

/// The boot loader the firmware starts on a disk whose system is in a slot,
/// which starts the newest version's UKI and counts the boots of an updated
/// one (decision 0061): from the same package as the stub.
const LOADER: &str = "/usr/lib/systemd/boot/efi/systemd-bootx64.efi";

/// Where a kernel keeps the modules that go with it.
const MODULES: &str = "usr/lib/modules/";

/// What the image says it is, which the boot menu reads out of the UKI.
const OS_RELEASE: &str = "/usr/lib/os-release";

/// The field of `os-release` the version is in: what systemd-boot ranks an
/// entry by and names it with, and what the running system and the updater
/// read the version from (decision 0078, amended 2026-12-23).
pub const IMAGE_VERSION: &str = "IMAGE_VERSION";

/// The field of `os-release` the digest of the image's declaration is in:
/// `atomos_brake::declaration::FIELD`, which the writer holds an update's
/// declaration to -- taken away from every image that states none, so that
/// no image carries a digest of another build's.
pub const DECLARATION: &str = "ATOMOS_DECLARATION_SHA256";

/// The image's `os-release` as the `identity` module wrote it, with its
/// `version` stated as `IMAGE_VERSION=` and, for a machine that takes
/// updates, its `declaration` line -- the digest of what it declares of
/// whom its machine trusts and how it brakes, written by
/// `atomos_brake::declaration::Declaration::release_line` -- after every
/// other line, each replacing every line of its key -- a declaration
/// inherited taken away where none is stated. The build states them
/// once its inputs' moment is known, before anything reads the file: the
/// UKI's `.osrel` is made from it ([`ingredients`]), so the version and the
/// declaration are in the bytes Secure Boot's signature covers, and in the
/// root dm-verity verifies.
///
/// # Errors
///
/// What the root refused.
pub fn stated(
    rootfs: &mut Rootfs,
    version: &str,
    declaration: Option<&str>,
) -> Result<(), atomos_modulekit::rootfs::Error> {
    let stating: Vec<String> = std::iter::once(format!("{IMAGE_VERSION}={version}"))
        .chain(declaration.map(str::to_owned))
        .collect();
    let keys = [IMAGE_VERSION, DECLARATION];
    let inherited = rootfs.read(OS_RELEASE).map_or_else(String::new, |bytes| {
        String::from_utf8_lossy(bytes).into_owned()
    });
    let mut text = String::with_capacity(inherited.len() + 128);
    for line in inherited.lines() {
        let key = line.split_once('=').map(|(key, _)| key.trim());
        if key.is_some_and(|key| keys.contains(&key)) {
            continue;
        }
        text.push_str(line);
        text.push('\n');
    }
    for line in &stating {
        text.push_str(line);
        text.push('\n');
    }
    rootfs.write(OS_RELEASE, text.as_bytes(), 0o644)
}

/// What an SSH login is greeted with, as the `identity` module wrote it.
const GREETING: &str = "/etc/motd";

/// The greeting of a login, `/etc/motd`, with its last line: the system
/// and the image's `version`, as [`stated`] wrote it into `os-release`
/// (roadmap M18.55; [`atomos_config::os_release::system_line`]), below the
/// lines the `identity` module wrote of the machine. Written here, by the
/// step that knows the version, so that the version has one writer and the
/// greeting cannot say another than `os-release`. Where the project greets
/// with a text of its own (`its_own`, [`atomos_config::expectations::greets_with_its_own`])
/// or no module greeted, nothing is added.
///
/// # Errors
///
/// What the root refused.
pub fn greeted(
    rootfs: &mut Rootfs,
    version: &str,
    its_own: bool,
) -> Result<(), atomos_modulekit::rootfs::Error> {
    if its_own {
        return Ok(());
    }
    let Some(written) = rootfs.read(GREETING) else {
        return Ok(());
    };
    let mut greeting = String::from_utf8_lossy(written).into_owned();
    let line = atomos_config::os_release::system_line(&greeting, version);
    greeting.push_str(&line);
    rootfs.write(GREETING, greeting.as_bytes(), 0o644)
}

/// The certificate of the key the build signs the UKI with, `certificates`
/// in PEM, laid into the image's `/usr` ([`atomos_image::admission::SIGNERS`]):
/// what the running system believes a UKI's signature by before atomos Setup
/// or the updater writes one (roadmap M8.51) -- in the root dm-verity
/// verifies against the root hash of the signed command line, so that the
/// certificate believed is the one Secure Boot and dm-verity proved, never
/// one beside an image on a medium or on the wire.
///
/// # Errors
///
/// What the root refused.
pub fn signers(
    rootfs: &mut Rootfs,
    certificates: &str,
) -> Result<(), atomos_modulekit::rootfs::Error> {
    rootfs.write(
        atomos_image::admission::SIGNERS,
        certificates.as_bytes(),
        0o644,
    )
}

/// Where a test's parts are, in the archive written after the image's own:
/// the paths below it are the root's, and `atomos-init` lays them over the
/// root before it enters it (Q-184): [`atomos_image_names::TEST_LAYER`], as
/// the archive names it.
pub const TEST_LAYER: &str = atomos_image_names::TEST_LAYER.split_at(1).1;

/// Where the initramfs carries the image's own command line, the bytes of
/// its `.cmdline` again: inside the UKI's `.initrd`, which nothing that
/// starts the image replaces, where a boot entry's load options replace
/// `.cmdline` on a machine whose Secure Boot is off. `atomos-init` reads the
/// root and its options from here and holds the kernel's line to it
/// (decision 0102): [`atomos_image_names::COMMAND_LINE`], as the archive
/// names it.
pub const COMMAND_LINE: &str = atomos_image_names::COMMAND_LINE.split_at(1).1;

/// Where the initramfs carries `atomos-init`, the program the kernel starts
/// as PID 1: `/init`, where the kernel looks first in an initramfs.
pub const INIT: &str = "init";

/// What the first profile of every image's UKI says of itself: the system,
/// which systemd-boot starts by default and the one profile the image's PCR
/// policy is signed for (`atomos_image::pcr::SYSTEM_PROFILE`, decision
/// 0065).
const SYSTEM_METADATA: &[u8] = b"ID=system\n";

/// What the second says: atomos Setup, the installer every image carries
/// (storage design §9.1, roadmap M8.24), an entry of its own in systemd-boot's
/// menu (`atomos_<version>.efi@setup`, by its `ID=`).
const SETUP_METADATA: &[u8] = b"ID=setup\nTITLE=atomos Setup\n";

/// atomos Setup's command line: the image's own, `line`, and the target
/// Setup starts into after it
/// ([`atomos_config::schema::SETUP_TARGET`]), named to systemd --
/// the one parameter `atomos-init` lets the kernel's line end in beyond the
/// image's (`boot::SETUP_PARAMETER`, decision 0102).
///
/// Bytes, as a UKI carries its line: the image's is never read back as
/// text to make Setup's.
#[must_use]
pub fn setup_line(line: &[u8]) -> Vec<u8> {
    [
        line,
        b" systemd.unit=",
        atomos_config::schema::SETUP_TARGET.as_bytes(),
    ]
    .concat()
}

/// The one sort key of every atomos image's system in systemd-boot's menu:
/// the system's ID, `atomos` ([`atomos_config::os_release::NAME`]), the
/// same for every machine and every version, so that the version alone
/// decides which system starts first -- the newest, and the one before it
/// next.
///
/// Never the machine's name, the image's `IMAGE_ID`, which systemd-boot
/// would take first (`bootspec_pick_name_version_sort_key`) and compares
/// before the version (`boot_entry_compare`): a machine renamed to a name
/// later in the alphabet would start its old version before its new one
/// for ever, as the test laptop's did (the escape ledger's ESC-21).
pub const SORT_KEY: &str = atomos_config::os_release::NAME;

/// The system's `os-release` in its UKI, the `.osrel` of its profile: the
/// image's own, `release`, as systemd-boot reads it, without every line it
/// takes a sort key from ([`atomos_image::boot_entries::unkeyed`]), and
/// `ID=` [`SORT_KEY`] after it -- the one sort key, whatever the image's
/// says. The image's own file keeps its `IMAGE_ID`, the machine's name, for
/// whoever on the running system asks which machine it is; its `ID` is
/// [`SORT_KEY`] already, the `identity` module's. Its name, the menu's
/// title, is the image's `PRETTY_NAME=`, `atomos <release>`.
fn system_release(release: &[u8]) -> Vec<u8> {
    let mut said = atomos_image::boot_entries::unkeyed(release);
    said.extend_from_slice(format!("ID={SORT_KEY}\n").as_bytes());
    said
}

/// atomos Setup's `os-release`, the `.osrel` of its profile: the image's
/// own, `release`, without the fields systemd-boot takes an entry's sort
/// key from -- `IMAGE_ID=`, else `ID=` -- as it reads them
/// ([`atomos_image::boot_entries::unkeyed`]). Its name, the menu's title,
/// is the image's `PRETTY_NAME=` and `NAME=`, which the `identity` module
/// writes into every image (M24.56): nothing is added.
///
/// systemd-boot starts the first entry of its menu where nothing names
/// another, and sorts an entry without a sort key after every entry with
/// one (`boot_entry_compare`), whatever else it compares. So every
/// version's system comes before every Setup, and the first entry is a
/// system's. Without this, Setup's came first whenever a version's file
/// counted its boots -- every version on trial: systemd-boot 257 takes the
/// counts out of a counted file's entry IDs, and with them Setup's
/// `@setup`, and then compares the system's ID, without the counts, with
/// the file's name Setup's entry keeps, with them -- the later of the two.
fn setup_release(release: &[u8]) -> Vec<u8> {
    atomos_image::boot_entries::unkeyed(release)
}

/// atomos Setup's sections, in place of the base's: its `os-release`, made
/// from the image's, `release`, where the image carries one
/// ([`setup_release`]), and its command line, `line` ([`setup_line`]).
fn setup_sections<'a>(release: Option<&'a [u8]>, line: &'a [u8]) -> Vec<Payload<'a>> {
    release
        .map(|data| Payload {
            section: Section::OsRelease,
            data,
        })
        .into_iter()
        .chain([Payload {
            section: Section::Cmdline,
            data: line,
        }])
        .collect()
}

/// The two profiles of every image's UKI: the system's, carrying
/// `system`'s sections in place of the base's -- the signed policy, where
/// there is one, so that Setup is handed no signature -- and atomos Setup's,
/// carrying `setup`'s, its `os-release` and its command line
/// ([`setup_sections`]).
fn profiles<'a>(system: &'a [Payload<'a>], setup: &'a [Payload<'a>]) -> [Profile<'a>; 2] {
    [
        Profile {
            metadata: SYSTEM_METADATA,
            sections: system,
        },
        Profile {
            metadata: SETUP_METADATA,
            sections: setup,
        },
    ]
}

/// The boot storage: the kernel's modules every disk a machine boots from is
/// found with, by where they sit below the kernel's module directory -- every
/// storage controller -- SATA, `NVMe`, SCSI disks, USB storage and its host
/// controllers, virtio, SD and eMMC. A definition of its own, written once
/// (decision 0264): with what `atomos-init` declares it loads itself
/// ([`DECLARED`]), the roots of the initramfs's modules, every module each
/// needs derived from them ([`initramfs_modules`]).
const FOR_THE_DISKS: &[&str] = &[
    "kernel/drivers/ata/",
    "kernel/drivers/nvme/host/",
    "kernel/drivers/scsi/sd_mod.",
    "kernel/drivers/scsi/virtio_scsi.",
    "kernel/drivers/usb/storage/",
    "kernel/drivers/usb/host/",
    "kernel/drivers/block/virtio_blk.",
    "kernel/drivers/virtio/",
    "kernel/drivers/mmc/",
];

/// The modules `atomos-init` loads by name, as it declares them: squashfs
/// and the overlay, which the system is and the writable layer lies over it
/// with; dm-verity and what reads the slot's top block; the EFI variables,
/// which say the entry systemd-boot started. Each the kernel has neither as
/// a module nor built in refuses the build, naming it.
const DECLARED: [&[&str]; 3] = [
    atomos_init::boot::MODULES,
    atomos_init::verity::MODULES,
    &[atomos_init::esp::EFIVARS_MODULE],
];

/// Where the kernel keeps the drivers of network cards, below its module
/// directory: none of them is the initramfs's.
const NETWORK_CARDS: &str = "kernel/drivers/net/";

/// The processor microcode, as the kernel's early loader looks for it.
///
/// **On every real machine** ([`atomos_config::proprietary`]): almost every
/// microcode update is a published processor vulnerability with a number.
/// Both vendors -- the wrong one is inert, and an image does not know which
/// processor it will run on. None on a virtual machine, where the kernel
/// loads none.
///
/// *Early*, which is what makes this more than a file in the root filesystem:
/// the kernel applies an update before it does anything else, from an
/// **uncompressed** archive at the **start** of the initrd, and only if the
/// file has exactly this name. Our initramfs is uncompressed and these entries
/// go in first, so the one archive is both. What goes into each file is every
/// update the vendor's release ships -- Intel's own, AMD's in linux-firmware,
/// as the `kernel` module laid them (roadmap M24.15) -- concatenated in name
/// order, as the kernel's documentation of the early loader describes, and
/// the kernel picks the one that matches the processor it finds.
const MICROCODE: &[(&str, &str, &str)] = &[
    (
        "kernel/x86/microcode/GenuineIntel.bin",
        "usr/lib/firmware/intel-ucode/",
        "",
    ),
    (
        "kernel/x86/microcode/AuthenticAMD.bin",
        "usr/lib/firmware/amd-ucode/",
        "microcode_amd",
    ),
];

/// The share of memory the writable layer may take, first on the kernel
/// command line every image carries.
///
/// Written out although it is also the default: a value somebody can read in
/// the image they are holding is worth more than one they have to look up in
/// a document about a program. Half of the memory: the writable layer filled
/// with what does not compress leaves a machine of 1 GiB a hundred megabytes
/// and every service running, where 80 % left it none and the kernel killed
/// NetworkManager and the clock (Q-229, measurement 0052).
///
/// What follows it hardens the kernel ([`kernel_command_line`]): the three
/// that decide which modules may load (§12) -- module loading stays open,
/// because hot-plug has to work, and only a **signed** module loads, Debian
/// signing every module it builds, and of those none the blocklist names
/// (`module_blacklist=`) -- and what the Kernel Self-Protection Project
/// recommends that an atomos machine can afford (measurement 0063), the
/// word the machine's ptrace scope decides last (Q-577). The list is the
/// claims', which ask the running kernel rather than read this line.
const UPPER_SIZE: &str = "atomos.upper_size=50%";

/// Where a kernel that panics writes the end of its log, named as the one
/// store `pstore` takes ([`CRASH_STORE`], decision 0250): the firmware's
/// variable store, on every machine -- each boots by UEFI -- so that no
/// other store the platform offers, ACPI's ERST on a server, registers
/// before `efi_pstore` loads, and every machine keeps its crash records the
/// one way its virtual machines are tested in.
const CRASH_STORE_PARAMETER: &str = "pstore.backend=";

/// The most process IDs the kernel gives out ([`PID_MAX`]), set by the
/// kernel itself before it starts the first program -- a `sysctl.` word of
/// its command line, which it applies then (`do_sysctl_args`, since Linux
/// 5.8) -- rather than first by `systemd-sysctl`, after systemd made its
/// first groups: systemd works a share of tasks out -- every unit's
/// `DefaultTasksMax=15%`, a person's slice's 33 % -- against the lesser of
/// `kernel.threads-max` and `kernel.pid_max` less one as it makes each
/// group, so that on 16 GiB a unit started before `systemd-sysctl` held
/// 4,915 tasks against 19,078 of one started after it; with it here, the
/// later figure from the first unit on (the breakwaits review, 2026-12-26;
/// 6 GiB alike, 1.25 GiB unchanged). Thirty bytes of the line.
const PID_MAX_PARAMETER: &str = " sysctl.kernel.pid_max=";

/// What a system in a slot is booted with beside its verity: systemd's
/// generator of mounts from the partitions of the root's disk left off. The
/// root's disk is the slot's (`/run/systemd/volatile-root`, which
/// `atomos-init` writes), and a disk atomos shares with another system
/// (`atomos install --beside`) holds that system's swap and home partitions,
/// which this machine must never take for its own; its ESP `atomos-init`
/// mounts itself, at `/efi` (decision 0061).
const NO_AUTOMATIC_MOUNTS: &str = " systemd.gpt_auto=0";

/// Where a virtual machine's console is: the screen, if the hypervisor gives
/// it one, and the serial line, which is where a pipeline reads it (§14a). The
/// last one named is the one the kernel calls `/dev/console`, so what systemd
/// says goes to the serial line. The end of a virtual machine's command
/// line, which a test image's keeps, the harness reading it on that serial
/// line (`atomos_test_image::fitting::read_on_its_serial_console`).
const VM_CONSOLE: &str = " console=tty0 console=ttyS0";

/// The programs of atomos's own handed for an image, by name: the ones its
/// modules run ([`atomos_modulekit::registry::Registry::runs`]), each the
/// bytes of the program the release built -- linked against the image's
/// own libraries, as every program atomos ships is (decision 0039).
pub type Programs = std::collections::BTreeMap<String, Vec<u8>>;

/// The command line an image boots with, on hardware that is real or
/// virtual, naming its system in its slot by its verity (decision 0061):
/// `verity`, the root hash and how the system is read
/// ([`atomos_image::verity::Verity::cmdline`]) -- signed with the UKI, so
/// that Secure Boot covers every byte of the system.
///
/// Every image's memory takes transparent huge pages only where a program
/// asked for them, words right after the hardening's
/// ([`MEMORY_COMMAND_LINE`], decision 0443). A machine with a desktop
/// session keeps the firmware's logo on its screen until the compositor
/// takes it, and its control group hierarchy favours the changes every
/// start of an app makes ([`DESKTOP_COMMAND_LINE`],
/// decision 0269, rule R22.51). A member of a site's cluster turns off the
/// kubelet's one controller that systemd does not manage
/// ([`CLUSTER_COMMAND_LINE`], decision 0148).
///
/// A measured image's ([`crate::measured`]) names the record its
/// `atomos-init` counts into on the share
/// ([`atomos_init::measurement::VARIABLE`]): before the parameters a test's
/// line adds, so that its test image carries it too.
fn cmdline(booted: Booted<'_>, measured: bool) -> String {
    let mut line = UPPER_SIZE.to_owned();
    let desktop = DESKTOP_COMMAND_LINE.iter().filter(|_| booted.desktop);
    let cluster = CLUSTER_COMMAND_LINE.iter().filter(|_| booted.cluster);
    let hardening = kernel_command_line(booted.ptrace);
    let every = hardening.iter().chain(MEMORY_COMMAND_LINE);
    for word in every.chain(desktop).chain(cluster) {
        line.push(' ');
        line.push_str(word);
    }
    line.push(' ');
    line.push_str(CRASH_STORE_PARAMETER);
    line.push_str(CRASH_STORE);
    line.push_str(PID_MAX_PARAMETER);
    line.push_str(&PID_MAX.to_string());
    line.push(' ');
    line.push_str(booted.verity);
    if measured {
        line.push(' ');
        line.push_str(atomos_init::measurement::VARIABLE);
    }
    line.push_str(NO_AUTOMATIC_MOUNTS);
    if booted.virtual_machine {
        line.push_str(VM_CONSOLE);
    }
    line
}

/// What a machine's command line says of the machine beyond the words
/// every image's has.
#[derive(Debug, Clone, Copy)]
pub struct Booted<'a> {
    /// Whether it is a virtual machine, whose console is the screen and
    /// the serial line (`VM_CONSOLE`).
    pub virtual_machine: bool,
    /// Whether its configuration sets up a desktop session
    /// ([`DESKTOP_COMMAND_LINE`]).
    pub desktop: bool,
    /// Its ptrace scope ([`PtraceScope::of`]), whose word of the hardening
    /// says who may force a write through `/proc/<pid>/mem`
    /// ([`PtraceScope::forced_writes`]).
    pub ptrace: PtraceScope,
    /// Whether it is a member of a site's cluster, whose kubelet requires
    /// the controllers its kernel has ([`CLUSTER_COMMAND_LINE`]).
    pub cluster: bool,
    /// Its system in its slot, by its verity
    /// ([`atomos_image::verity::Verity::cmdline`]).
    pub verity: &'a str,
}

/// Settings that must be built in, because no module carries them and
/// nothing works without them: asked of the kernel's own configuration,
/// where every module `atomos-init` loads -- dm-verity among them -- is
/// asked of the kernel's module tree, which says whether it is a module or
/// built in ([`DECLARED`]).
///
/// - The build's own: `CONFIG_SQUASHFS_ZSTD`. The system is compressed with
///   zstd, and a squashfs driver that cannot read zstd produces a machine
///   that stops before it can say why. The initramfs is **not** compressed,
///   so nothing is required for that
///   ([measurement 0196](../../../docs/measurements/0196-the-system-read-from-its-slot.md)).
/// - What the table `atomos-init` loads dm-verity with needs, as it
///   declares it beside the table (`atomos_init::verity::SETTINGS`): the
///   parity's forward error correction, a part of dm-verity rather than a
///   module of its own (decision 0061).
const BUILT_IN: [&[(&str, &str)]; 2] = [
    &[("CONFIG_SQUASHFS_ZSTD", "read this image's compression")],
    atomos_init::verity::SETTINGS,
];

/// The first release of systemd whose stub takes an initrd a boot loader
/// registered before it, unverified and ahead of the UKI's own archive --
/// `acquire_previous_initrd` (src/boot/stub.c:511@v261, :515-528@v263):
/// "systemd-stub will now incorporate any initrd already configured via
/// the `LINUX_INITRD_MEDIA_GUID` UEFI device into the set of initrds it
/// passes to the kernel (previously it would fail if one was already set)"
/// (NEWS, 261's section). Before it, the stub refuses to start where one is
/// registered (`initrd_register`, src/boot/initrd.c:84-91@v257.13).
pub const TAKES_A_REGISTERED_INITRD: u32 = 261;

/// `stub` held to the release its own `.sdmagic` names
/// ([`atomos_image::pcr::stub_release`]): an image is built only on a stub
/// earlier than [`TAKES_A_REGISTERED_INITRD`] (REQ-BOOT-256). A later stub
/// takes a registered archive ahead of the image's own, and nothing of the
/// image can hold the start to its own archive then: `atomos-init`'s
/// dynamic loader reads the earlier archive's `/etc/ld.so.preload` and the
/// libraries of its `glibc-hwcaps` folders before `atomos-init` runs (the
/// QEMU study of 2026-12-29, initrdguard), and a directory that archive
/// lays at `/init`, which the kernel cannot replace by the image's file,
/// turns the kernel to the earlier archive's own init. A stub that names no
/// release is held the same, for nothing says it is earlier.
///
/// # Errors
///
/// [`Error::TakesARegisteredInitrd`] for such a stub, and [`Error::Uki`] for
/// a stub that is no PE image.
pub fn stub_held(stub: &[u8]) -> Result<(), Error> {
    match atomos_image::pcr::stub_release(stub)? {
        Some(release) if release < TAKES_A_REGISTERED_INITRD => Ok(()),
        release => Err(Error::TakesARegisteredInitrd {
            stub: release.map_or_else(
                || "a stub whose .sdmagic names no release of systemd-stub".to_owned(),
                |release| format!("systemd-stub {release}"),
            ),
        }),
    }
}

/// What can go wrong turning an image into something bootable.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The image holds no kernel.
    #[error(
        "the image holds no kernel under /boot, and a Unified Kernel Image needs one: the \
         `kernel` module installs it, so an image without one is a build that did not run that \
         step"
    )]
    NoKernel,

    /// The image holds more than one kernel.
    #[error(
        "the image holds {} kernels under /boot -- {} -- and a Unified Kernel Image holds \
         exactly one. The `kernel` module installs Debian's; another came with a package the \
         configuration names (a linux-image-* or something that depends on one), and that \
         package is the one to take out",
        found.len(),
        found.join(", ")
    )]
    Kernels {
        /// The kernels, by their paths.
        found: Vec<String>,
    },

    /// Something the image was expected to carry is not in it.
    #[error("the image has no {what} at {path}: {remedy}")]
    Missing {
        /// What was being looked for, in words.
        what: &'static str,
        /// Where it was looked for.
        path: String,
        /// What to do about it.
        remedy: &'static str,
    },

    /// The kernel cannot do something this system needs.
    #[error(
        "this kernel cannot {need}: its own configuration says {setting} is {found}, and \
         {version} is the kernel the image installed"
    )]
    Kernelless {
        /// What it cannot do, in words.
        need: &'static str,
        /// The setting that says so.
        setting: String,
        /// What the setting is, as the kernel's configuration writes it.
        found: String,
        /// Which kernel.
        version: String,
    },

    /// A file `depmod` wrote for the kernel's modules is not of its form.
    #[error("{path} is not as depmod writes it: {why}")]
    Unformed {
        /// The file, in the image.
        path: String,
        /// What is wrong with it, said whole.
        why: String,
    },

    /// A module `atomos-init` loads is one the kernel does not have.
    #[error(
        "the kernel {version} has {module} neither as a module nor built in, and atomos-init \
         loads it from the initramfs: a machine with this kernel stops before its system is \
         mounted"
    )]
    Undriven {
        /// The module, as `atomos-init` names it.
        module: String,
        /// Which kernel.
        version: String,
    },

    /// A network card's driver among what the initramfs carries.
    #[error(
        "the initramfs of kernel {version} would carry {module}, a network card's driver, as what \
         a module of the boot storage or atomos-init needs. The initramfs has no network: the \
         system is read from its slot on a disk (decision 0061), and a network up before the \
         system's firewall is loaded has nothing in front of it, as the firewall and the network \
         manager that waits for it run in the system alone. A module of the boot storage that \
         needs a card's driver is none the initramfs carries"
    )]
    CardInTheInitramfs {
        /// The module, by its path below the kernel's module directory.
        module: String,
        /// Which kernel.
        version: String,
    },

    /// A program atomos puts into the image is not one this machine runs.
    #[error("{program} is not usable: {why}")]
    Unusable {
        /// Which program.
        program: &'static str,
        /// What is wrong with it.
        why: atomos_elf::Error,
    },

    /// A program atomos puts into the image cannot be started out of it:
    /// the loader would not find what it needs there, or only the machine
    /// decides what it loads.
    #[error("{program} cannot be started out of the image")]
    Unloadable {
        /// Which program.
        program: &'static str,
        /// Why, as the loader's search says it.
        #[source]
        why: atomos_elf::Unmet,
    },

    /// A path a program atomos puts into the image is started or linked by
    /// goes round the image's symbolic links: a fault of whatever laid
    /// them, said rather than answered for another file.
    #[error("the loader or a library {program} needs")]
    Unresolvable {
        /// Which program.
        program: &'static str,
        /// Why, naming the path and the links.
        #[source]
        why: Unresolvable,
    },

    /// The archive could not be built.
    #[error("the initramfs")]
    Initramfs(#[from] initramfs::Error),

    /// The image could not be assembled.
    #[error("the unified kernel image")]
    Uki(#[from] uki::Error),

    /// A section every image this atomos builds carries is not in the image.
    #[error(
        "the image carries no {0} section, which every image this atomos builds carries: it is \
         no image this atomos built, and one of an atomos before is not read (decision 0082) -- \
         build it again with this atomos"
    )]
    Unbuilt(&'static str),

    /// The image's PCR policy could not be signed (decision 0065).
    #[error("the signed PCR policy")]
    Policy(#[from] crate::pcr_policy::Error),

    /// The image's stub takes an initrd a boot loader registered before
    /// it, or names no release ([`stub_held`]).
    #[error(
        "the image's stub is {stub}: an image is built on a stub earlier than systemd \
         {TAKES_A_REGISTERED_INITRD}, for from it on the stub hands the kernel an archive a boot \
         loader registered, unverified, ahead of the image's own, whose files the dynamic loader \
         of atomos-init reads before atomos-init runs; a stub of a later release is built on once \
         it refuses such an archive under Secure Boot"
    )]
    TakesARegisteredInitrd {
        /// What the stub's `.sdmagic` says of it.
        stub: String,
    },
}

/// The links a Debian kernel package leaves at the top of the filesystem.
///
/// They point into `/boot`, which is where the kernel was until it moved into
/// the UKI. Taken out with it rather than left dangling.
const POINTED_AT_THE_KERNEL: &[&str] =
    &["/vmlinuz", "/vmlinuz.old", "/initrd.img", "/initrd.img.old"];

/// The kernel, taken out of the image it was installed into.
#[derive(Debug)]
pub struct Kernel {
    /// Its version, as `uname -r` prints it.
    pub version: String,
    /// The image the firmware is handed.
    pub image: Vec<u8>,
}

/// Take the kernel out of the image and hand it over.
///
/// **Out**, not a copy: on a machine that boots a UKI the kernel is in the
/// `.linux` section, and the copy under `/boot` is twelve megabytes nothing
/// reads, in every slot the system is written to (decision 0061): it is
/// taken out because nothing reads it. What stays is the kernel's own
/// configuration beside it, which is small and which tools do read.
///
/// # Errors
///
/// [`Error::NoKernel`] when the image holds no kernel, [`Error::Kernels`] when
/// it holds more than one.
pub fn take_the_kernel(rootfs: &mut Rootfs) -> Result<Kernel, Error> {
    let kernels: Vec<String> = rootfs
        .entries()
        .keys()
        .filter(|path| path.starts_with(BOOT) && path[BOOT.len()..].starts_with(KERNEL))
        .cloned()
        .collect();
    let kernel = match &kernels[..] {
        [] => return Err(Error::NoKernel),
        [kernel] => kernel,
        _ => {
            return Err(Error::Kernels {
                found: kernels.iter().map(|path| format!("/{path}")).collect(),
            });
        }
    };

    let version = kernel[BOOT.len() + KERNEL.len()..].to_owned();
    let image = read(
        rootfs,
        &format!("/{kernel}"),
        "kernel file",
        "it is there as a link or as a second name for another file, and the image is built from \
         the kernel's own bytes",
    )?
    .to_vec();
    // A tree that refuses this is not a tree that holds a kernel, which the
    // `[kernel]` above has already established.
    let _ = rootfs.remove(&format!("/{kernel}"));

    // And the links the package made to it. `/vmlinuz` and `/vmlinuz.old` are
    // what a Debian machine's bootloader was pointed at; with the kernel in the
    // UKI's own section they point at nothing, and a root filesystem whose top
    // level has two dangling links in it is one that invites somebody to look
    // for the file.
    for link in POINTED_AT_THE_KERNEL {
        if rootfs.exists(link) {
            let _ = rootfs.remove(link);
        }
    }

    Ok(Kernel { version, image })
}

/// Everything else the UKI is made of, taken out of the image.
///
/// **Copies**, a few megabytes of them: once the image is packed, the tree it
/// was packed from — the whole root filesystem, uncompressed — is let go
/// before the UKI is assembled, and these are what is still needed of it.
#[derive(Debug)]
pub struct Ingredients {
    /// The stub the firmware starts.
    stub: Vec<u8>,
    /// systemd-boot, unsigned, as the image holds it.
    loader: Vec<u8>,
    /// The kernel's modules `atomos-init` loads, by their paths below its
    /// `boot::MODULE_DIRECTORY`, with the `modules.dep`,
    /// `modules.softdep` and `modules.alias` of them.
    modules: Vec<(String, Vec<u8>)>,
    /// What the image says it is, its version and declaration among it as
    /// the build stamped them ([`stated`]): the verified root's
    /// `/usr/lib/os-release`, of which the UKI's `.osrel` is made
    /// (`system_release`), which the boot menu names and ranks an entry by
    /// -- its `IMAGE_VERSION`, the first field systemd-boot takes a version
    /// from (decision 0078, amended 2026-12-23), after the one sort key
    /// every image's system has ([`SORT_KEY`]).
    os_release: Vec<u8>,
    /// Each vendor's microcode, as the early loader names it.
    microcode: Vec<(&'static str, Vec<u8>)>,
    /// What `atomos-init` needs to start, as the image holds it.
    init_needs: Vec<(String, Content)>,
    /// For a measured image -- one whose `atomos-init` keeps LLVM's
    /// coverage counters ([`crate::measured`]), and whose initramfs carries
    /// the drivers of the measurement's share among its modules -- what it
    /// carries beyond the image it was built as; nothing for any other.
    measurement: Option<Measurement>,
}

/// What a measured image carries beyond the image it was built as
/// ([`crate::measured`]), taken out of the image before it is packed.
#[derive(Debug)]
struct Measurement {
    /// What it lays over its root for systemd, the image's units read as
    /// built ([`measurement_laid_over`]).
    laid_over: Vec<(String, u32, Content)>,
}

impl Ingredients {
    /// systemd-boot, as the image holds it, unsigned: what a disk whose
    /// system is in a slot starts at the fallback path (decision 0061).
    #[must_use]
    pub fn loader(&self) -> &[u8] {
        &self.loader
    }
}

/// Take what else the UKI is made of out of the image, and ask the kernel
/// whether it can boot it.
///
/// Before the image is packed, which is most of a build's last seconds: a
/// kernel that cannot mount the result fails the build before that work rather
/// than after it.
///
/// # Errors
///
/// [`Error`], naming what the image was missing or what the kernel cannot do.
pub fn ingredients(
    rootfs: &Rootfs,
    kernel: &Kernel,
    init: &[u8],
    microcode: bool,
) -> Result<Ingredients, Error> {
    let version = &kernel.version;
    let settings = read(
        rootfs,
        &format!("/{BOOT}{CONFIGURATION}{version}"),
        "kernel configuration",
        "it is installed beside the kernel; an image with one and not the other is an image \
         something took files out of",
    )?;
    let settings = configuration(settings);

    for (setting, need) in BUILT_IN.iter().flat_map(|settings| settings.iter()) {
        if settings.get(*setting).map(String::as_str) != Some("y") {
            return Err(Error::Kernelless {
                need,
                setting: (*setting).to_owned(),
                found: settings
                    .get(*setting)
                    .cloned()
                    .unwrap_or_else(|| "not set".to_owned()),
                version: version.clone(),
            });
        }
    }

    let tree = kernel_modules(rootfs, version)?;
    let measured = atomos_elf::measured(init).map_err(|why| Error::Unusable {
        program: "atomos-init",
        why,
    })?;
    Ok(Ingredients {
        stub: read(
            rootfs,
            STUB,
            "EFI stub",
            "the `kernel` module installs systemd-boot-efi for it",
        )?
        .to_vec(),
        loader: read(
            rootfs,
            LOADER,
            "boot loader",
            "the `kernel` module installs systemd-boot-efi for it",
        )?
        .to_vec(),
        os_release: read(
            rootfs,
            OS_RELEASE,
            "os-release",
            "the `identity` module writes it, and the boot menu reads it out of the image",
        )?
        .to_vec(),
        modules: initramfs_modules(rootfs, &tree, version, measured)?,
        microcode: if microcode {
            early_microcode(rootfs)?
        } else {
            Vec::new()
        },
        init_needs: needs(rootfs, &format!("/{INIT}"), init, "atomos-init")?,
        measurement: measured.then(|| Measurement {
            laid_over: measurement_laid_over(rootfs),
        }),
    })
}

/// What `program`, which lies at `path`, needs to be started, out of
/// `rootfs`: its loader and every library the loader loads for it, each at
/// the path the image holds it at -- with the links on the way there, so
/// that the loader's own path and the directories it searches resolve in
/// the initramfs as they do in the image. The loader's search is the one
/// reader's ([`atomos_elf::closure`]) over glibc's trusted
/// directories: the initramfs has no cache of the loader's.
///
/// # Errors
///
/// [`Error::Unloadable`]: what the loader would not find in the image, or
/// what only the machine decides; [`Error::Unresolvable`] for a path the
/// loader looks at that goes round the image's links.
pub fn needs(
    rootfs: &Rootfs,
    path: &str,
    program: &[u8],
    name: &'static str,
) -> Result<Vec<(String, Content)>, Error> {
    needed(rootfs, path, program).map_err(|unmet| match unmet {
        Unmet::Loader(why) => Error::Unloadable { program: name, why },
        Unmet::Unresolvable(why) => Error::Unresolvable { program: name, why },
    })
}

/// Why a program cannot be started out of a tree: what [`needed`] answers,
/// for its caller to say of the tree it asked about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Unmet {
    /// What the loader would not find in the tree, or what only the
    /// machine decides, as the loader's search says it.
    Loader(atomos_elf::Unmet),
    /// A path the loader looks at goes round the tree's links.
    Unresolvable(Unresolvable),
}

/// [`needs`], saying of a program that cannot be started only why.
pub(crate) fn needed(
    rootfs: &Rootfs,
    path: &str,
    program: &[u8],
) -> Result<Vec<(String, Content)>, Unmet> {
    let entries = rootfs.entries();
    // Every path the loader looks at walked as the kernel walks it, by the
    // one walk ([`file`]): a walk that goes round the image's links finds
    // no file, and the first such is what the program cannot start for.
    let looped: std::cell::RefCell<Option<Unresolvable>> = std::cell::RefCell::new(None);
    let found = |candidate: &str| match file(rootfs, candidate) {
        Ok(found) => found,
        Err(why) => {
            looped.borrow_mut().get_or_insert(why);
            None
        }
    };
    // Each file the loader opens known by where it really is, the program
    // too where the image holds it: its `$ORIGIN` is the kernel's.
    let (path, at) = match found(path) {
        Some((resolved, _)) => (format!("/{}", resolved.key), resolved.key),
        None => (path.to_owned(), String::new()),
    };
    // Each file the walk found, by the path the loader looked at: what the
    // closure is made of is taken from here, never walked a second time.
    let walked: std::cell::RefCell<BTreeMap<String, (Resolved, &[u8])>> =
        std::cell::RefCell::new(BTreeMap::new());
    let closure = atomos_elf::closure(
        &path,
        at,
        program,
        &atomos_elf::Loader::trusted(),
        |candidate| {
            let (resolved, bytes) = found(candidate)?;
            let key = resolved.key.clone();
            walked
                .borrow_mut()
                .insert(candidate.to_owned(), (resolved, bytes));
            Some((key, bytes))
        },
    );
    if let Some(why) = looped.borrow_mut().take() {
        return Err(Unmet::Unresolvable(why));
    }
    let closure = closure.map_err(Unmet::Loader)?;
    let mut walked = walked.into_inner();
    let mut out: BTreeMap<String, Content> = BTreeMap::new();
    // The program itself is laid by its caller: what it needs is the rest,
    // each object at a path the loader found it at.
    let needed = closure
        .objects
        .iter()
        .skip(1)
        .filter_map(|object| walked.remove(&object.path));
    for (Resolved { key: at, links, .. }, bytes) in needed {
        for (link, target) in links {
            out.insert(link, Content::Symlink(target));
        }
        out.insert(at, Content::File(bytes.to_vec()));
    }
    // The loader looks in /lib's directories as well as /usr/lib's; where the
    // image has /lib as a link, so does the archive.
    if let Some(entry) = entries.get("lib")
        && let atomos_modulekit::rootfs::Content::Symlink(target) = &entry.content
    {
        out.insert("lib".to_owned(), Content::Symlink(target.clone()));
    }
    Ok(out.into_iter().collect())
}

/// Whether the image has what `program`, laid at `path`, needs to start:
/// the same question [`needs`] answers, for a program that runs in the
/// image itself.
///
/// # Errors
///
/// As [`needs`].
pub fn loadable(
    rootfs: &Rootfs,
    path: &str,
    program: &[u8],
    name: &'static str,
) -> Result<(), Error> {
    needs(rootfs, path, program, name).map(|_| ())
}

/// The file at `path` in the image, every link on the way followed, its
/// last component too ([`Rootfs::resolve`]), with its bytes -- a hard
/// link's those of the file it names: `None` where the path names nothing
/// in the image, or something other than a file.
///
/// # Errors
///
/// [`Unresolvable`] where the walk goes round the image's links.
pub(crate) fn file<'a>(
    rootfs: &'a Rootfs,
    path: &str,
) -> Result<Option<(Resolved, &'a [u8])>, Unresolvable> {
    use atomos_modulekit::rootfs::Content as Is;
    let resolved = match rootfs.resolve(path, LastComponent::Follow) {
        Ok(resolved) => resolved,
        Err(error) if error.names_nothing() => return Ok(None),
        Err(error) => return Err(error),
    };
    let holder = format!("/{}", resolved.holder());
    let bytes = match rootfs.entry(&holder).map(|entry| &entry.content) {
        Some(Is::File(bytes)) => bytes.as_slice(),
        _ => return Ok(None),
    };
    Ok(Some((resolved, bytes)))
}

/// The directory at `path` in the image, every link on the way followed,
/// its last component too ([`Rootfs::resolve`]): where it is, as the image
/// keys it -- the tree's root the empty key. `None` where the path names
/// nothing in the image, or something other than a directory.
///
/// # Errors
///
/// [`Unresolvable`] where the walk goes round the image's links.
pub(crate) fn directory(rootfs: &Rootfs, path: &str) -> Result<Option<String>, Unresolvable> {
    let resolved = match rootfs.resolve(path, LastComponent::Follow) {
        Ok(resolved) => resolved,
        Err(error) if error.names_nothing() => return Ok(None),
        Err(error) => return Err(error),
    };
    let directory = resolved.key.is_empty()
        || matches!(
            rootfs
                .entry(&format!("/{}", resolved.key))
                .map(|entry| &entry.content),
            Some(atomos_modulekit::rootfs::Content::Directory)
        );
    Ok(directory.then_some(resolved.key))
}

/// What an image says of itself to whoever tests it: the claims its
/// configuration makes, its networks and the world it expects, in the
/// formats the test daemon's specification gives -- carried in sections of
/// their own, so that `atomos test` reads them without booting the image.
#[derive(Debug, Clone, Copy)]
pub struct Testable<'a> {
    /// The claims.
    pub claims: &'a str,
    /// The networks, and their sockets.
    pub networks: &'a str,
    /// The world beyond the way out.
    pub world: &'a str,
    /// How each claim is shown able to fail where its kind does not say
    /// (Q-230).
    pub breakers: &'a str,
}

/// The file a machine is started from, not yet signed for Secure Boot: the
/// kernel, an initramfs with the init and the drivers it needs, the command
/// line naming the system in its slot by `verity` (decision 0061), and its
/// PCR policy signed with `policy` -- the public half in `.pcrpkey`, PCR 11
/// as the stub will measure this image signed for each moment of the boot a
/// secret sealed to the key opens at, in `.pcrsig` (decision 0065).
///
/// # Errors
///
/// [`Error`] if the archive or the image cannot be assembled, or the policy
/// signed.
pub fn bootable(
    parts: Ingredients,
    kernel: &Kernel,
    init: &[u8],
    booted: Booted<'_>,
    testable: Testable<'_>,
    policy: &crate::pcr_policy::PolicyKey,
) -> Result<Vec<u8>, Error> {
    stub_held(&parts.stub)?;
    let cmdline = cmdline(booted, parts.measurement.is_some());

    let mut archive = Initramfs::new();
    // First, because the early loader reads the start of the initrd.
    for (name, bytes) in parts.microcode {
        archive.add(name, 0o644, Content::File(bytes))?;
    }
    archive.add(INIT, 0o755, Content::File(init.to_vec()))?;
    // The command line again, where no boot entry reaches it (decision 0102).
    archive.add(
        COMMAND_LINE,
        0o644,
        Content::File(cmdline.as_bytes().to_vec()),
    )?;
    // What it needs to start, at the paths the image holds it at.
    for (path, content) in parts.init_needs {
        let mode = match content {
            Content::File(_) => 0o755,
            _ => 0o777,
        };
        archive.add(&path, mode, content)?;
    }
    for (path, bytes) in parts.modules {
        archive.add(
            &format!(
                "{}/{path}",
                atomos_init::boot::MODULE_DIRECTORY.trim_start_matches('/')
            ),
            0o644,
            Content::File(bytes),
        )?;
    }
    if let Some(measurement) = parts.measurement {
        let layer = atomos_init::measurement::LAID_OVER.trim_start_matches('/');
        for (path, mode, content) in measurement.laid_over {
            archive.add(&format!("{layer}{path}"), mode, content)?;
        }
    }

    let mut initrd = Vec::new();
    archive.write(&mut initrd)?;
    laid_out(
        &parts.stub,
        &[
            Payload {
                section: Section::OsRelease,
                data: &parts.os_release,
            },
            Payload {
                section: Section::Cmdline,
                data: cmdline.as_bytes(),
            },
            Payload {
                section: Section::Uname,
                data: kernel.version.as_bytes(),
            },
            Payload {
                section: Section::Claims,
                data: testable.claims.as_bytes(),
            },
            Payload {
                section: Section::Networks,
                data: testable.networks.as_bytes(),
            },
            Payload {
                section: Section::World,
                data: testable.world.as_bytes(),
            },
            Payload {
                section: Section::Breakers,
                data: testable.breakers.as_bytes(),
            },
        ],
        ((&kernel.image, &initrd), &setup_line(cmdline.as_bytes())),
        Some(policy),
    )
}

/// A UKI laid out from `stub`: the sections `measured`, in order -- their
/// `os-release` the system's, with the one sort key (`system_release`) --
/// the public half of `policy` in `.pcrpkey` where there is one, the kernel
/// and initramfs of `booted`, and every image's two profiles (decision
/// 0260): the system's, with PCR 11 as the stub will measure the image
/// started in it signed with `policy`, in `.pcrsig`, and atomos Setup's,
/// its command line `setup` ([`setup_line`]) and its `os-release` made from
/// the one `measured` carries (without its sort key). The same `os-release`
/// laid out again gives the same bytes: a UKI given a policy
/// ([`with_policy`]) ranks as it did without. With a policy, laid out
/// twice, the second time with the signature: `.pcrsig` is the one section
/// the stub does not measure, so what was signed is what the image with it
/// measures (decision 0065). Without one, neither section: what a test
/// boots before a run gives it a policy of its own ([`with_policy`]).
///
/// The one way every UKI is laid out: the image a build makes, the test
/// image (`atomos_test_image::tested`) and the same given a run's own
/// policy, and the UKIs the QEMU tests start.
///
/// # Errors
///
/// [`Error::Uki`] where the stub has no room for the sections, and the
/// [`Error::Policy`] where the policy key cannot give its public half or
/// sign.
pub fn laid_out(
    stub: &[u8],
    measured: &[Payload<'_>],
    (booted, setup): ((&[u8], &[u8]), &[u8]),
    policy: Option<&crate::pcr_policy::PolicyKey>,
) -> Result<Vec<u8>, Error> {
    let (linux, initrd) = booted;
    let public = policy
        .map(crate::pcr_policy::PolicyKey::public_pem)
        .transpose()?;
    let release = measured
        .iter()
        .find(|payload| payload.section == Section::OsRelease)
        .map(|payload| payload.data);
    let system = release.map(system_release);
    let setup_release = release.map(setup_release);
    let setup = setup_sections(setup_release.as_deref(), setup);
    let laid = |signature: Option<&[u8]>| -> Result<Vec<u8>, Error> {
        let mut payloads: Vec<Payload<'_>> = measured
            .iter()
            .map(|payload| Payload {
                section: payload.section,
                data: match (payload.section, &system) {
                    (Section::OsRelease, Some(system)) => system.as_slice(),
                    _ => payload.data,
                },
            })
            .collect();
        payloads.extend(public.as_deref().map(|data| Payload {
            section: Section::PcrPublicKey,
            data,
        }));
        payloads.push(Payload {
            section: Section::Linux,
            data: linux,
        });
        let signed: Vec<Payload<'_>> = signature
            .map(|data| Payload {
                section: Section::PcrSignature,
                data,
            })
            .into_iter()
            .collect();
        let profiles = profiles(&signed, &setup);
        let (mut image, uki) = uki::open(stub, &payloads, Section::Initrd, &profiles)?;
        image.extend_from_slice(initrd);
        Ok(uki.close(image)?)
    };
    let unsigned = laid(None)?;
    match policy {
        Some(policy) => laid(Some(&policy.signed(&unsigned)?)),
        None => Ok(unsigned),
    }
}

/// What a measured image lays over its root for systemd, `image`'s units
/// read as built, each by its path in the root, its mode and its content:
/// the share's mount unit and its place among the local file systems, the
/// drop-in of every atomos unit, system and user, that names its record --
/// after the share is mounted -- and the drop-in that opens the share to
/// each system unit of atomos's in a mount namespace of its own, by its
/// name ([`crate::measured::in_a_mount_namespace`]). Each where the image's own units are,
/// under `/usr/lib/systemd`, not the administrator's `/etc`: a measured
/// image is the image built to count, and a judgment that trusts the
/// image's tree alone -- the compositor's of the portal's unit, its
/// fragment and every drop-in under `/usr` (decision 0219 point 3) --
/// judges its units as it judges a shipped image's.
#[must_use]
pub fn measurement_laid_over(image: &Rootfs) -> Vec<(String, u32, Content)> {
    let (in_the_system, mount_unit) = (crate::measured::IN_THE_SYSTEM, crate::measured::MOUNT_UNIT);
    let mount = format!(
        "# A measured machine's share (atomos, roadmap M0.101).\n\
         [Unit]\n\
         Description=The share this measured machine's programs keep their counters in\n\
         DefaultDependencies=no\n\
         ConditionPathExists=/dev/pmem0\n\
         Before=local-fs.target\n\
         \n\
         [Mount]\n\
         What=/dev/pmem0\n\
         Where={in_the_system}\n\
         Type=ext4\n\
         Options=dax=always,sync\n"
    );
    // `%` written twice: a unit's value expands specifiers, and the record's
    // name is the runtime's to expand.
    let record = atomos_init::measurement::RECORD.replace('%', "%%");
    let told = format!(
        "# Where a measured machine's programs keep their counters (atomos, roadmap \
         M0.101).\n\
         [Unit]\n\
         After={mount_unit}\n\
         \n\
         [Service]\n\
         Environment=LLVM_PROFILE_FILE={in_the_system}/{record}\n"
    );
    let opened = format!(
        "# The machine's share bound into this unit's own mount namespace (atomos, roadmap \
         M0.307).\n\
         [Service]\n\
         BindPaths=-{in_the_system}\n"
    );
    let unit = format!("{MEASURED_SYSTEM_UNITS}/{mount_unit}");
    let mut laid = vec![
        (unit.clone(), 0o644, Content::File(mount.into_bytes())),
        (
            format!("{MEASURED_SYSTEM_UNITS}/local-fs.target.wants/{mount_unit}"),
            0o777,
            Content::Symlink(unit),
        ),
    ];
    for units in [MEASURED_SYSTEM_UNITS, MEASURED_USER_UNITS] {
        laid.push((
            format!("{units}/{MEASURED_PREFIX}.service.d/{MEASURED_TOLD}"),
            0o644,
            Content::File(told.clone().into_bytes()),
        ));
    }
    // A unit not of atomos's name that runs one of atomos's programs is
    // told it as atomos's own are: the host key's maker, which hands the
    // key to the keyring.
    laid.push((
        format!("{MEASURED_SYSTEM_UNITS}/{KEYGEN}.d/{MEASURED_TOLD}"),
        0o644,
        Content::File(told.clone().into_bytes()),
    ));
    for name in crate::measured::in_a_mount_namespace(image) {
        if name.starts_with(MEASURED_PREFIX) || name == KEYGEN {
            laid.push((
                format!("{MEASURED_SYSTEM_UNITS}/{name}.d/{MEASURED_OPENED}"),
                0o644,
                Content::File(opened.clone().into_bytes()),
            ));
        }
    }
    laid
}

/// The start of the name of every unit of atomos's, which the drop-ins of
/// [`measurement_laid_over`] reach by it.
const MEASURED_PREFIX: &str = "atomos-";

/// The drop-in that names a unit's record.
const MEASURED_TOLD: &str = "atomos-measurement.conf";

/// The drop-in that opens the share to a unit's own mount namespace.
const MEASURED_OPENED: &str = "atomos-measurement-share.conf";

/// Where a measured image's system units are: the image's own.
const MEASURED_SYSTEM_UNITS: &str = "/usr/lib/systemd/system";

/// Where a measured image's units of every person's service manager are:
/// the image's own, where every unit of a person's it lays is.
const MEASURED_USER_UNITS: &str = atomos_config::expectations::PERSON_UNITS;

/// The sections every image's UKI carries before its policy and its kernel,
/// in the order a build lays them out in ([`bootable`]): what an image is
/// laid out with again, given a policy ([`with_policy`]) or made a test
/// image (`atomos_test_image::tested`).
pub const SECTIONS: [Section; 7] = [
    Section::OsRelease,
    Section::Cmdline,
    Section::Uname,
    Section::Claims,
    Section::Networks,
    Section::World,
    Section::Breakers,
];

/// What `image` carries in `section`. Every section is one each image this
/// atomos builds carries: one without it is no image of this atomos.
///
/// # Errors
///
/// [`Error::Unbuilt`] for a section the image does not carry, and
/// [`Error::Uki`] for a file that is not a UKI.
pub fn section_of(image: &[u8], section: Section) -> Result<&[u8], Error> {
    uki::carried(image, section).map_err(|error| match error {
        uki::Error::Missing(word) => Error::Unbuilt(word),
        other => Error::Uki(other),
    })
}

/// A test image (decision 0065) -- what `atomos_test_image::tested` made,
/// which carries no signed PCR policy -- laid out again with one: the public half of
/// `policy`, a key of the run's own, in `.pcrpkey`, and PCR 11 as the stub
/// will measure the image with it signed, in `.pcrsig`. So the machine a
/// test boots seals to the TPM, and opens again, what a machine seals and
/// opens -- its SSH host key where no vault keeps it -- while nothing a
/// test makes opens what a machine sealed to its own key. Every other
/// section of the base is the image's, byte for byte, in the order a build
/// lays them out in, and the profiles are every image's
/// ([`laid_out`]): atomos Setup's line made from the image's own, as the
/// build makes it, so an image a test laid out without profiles gains
/// them; the same image and key, the same bytes (§13).
///
/// # Errors
///
/// [`Error::Uki`] for a file that is not a UKI this project made,
/// [`Error::Unbuilt`] for one without a section every such image carries,
/// and [`Error::Policy`] where the policy cannot be signed.
pub fn with_policy(image: &[u8], policy: &crate::pcr_policy::PolicyKey) -> Result<Vec<u8>, Error> {
    let measured = SECTIONS
        .into_iter()
        .map(|section| {
            Ok(Payload {
                section,
                data: section_of(image, section)?,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    laid_out(
        &uki::stub_of(image)?,
        &measured,
        (
            (
                section_of(image, Section::Linux)?,
                section_of(image, Section::Initrd)?,
            ),
            &setup_line(section_of(image, Section::Cmdline)?),
        ),
        Some(policy),
    )
}

/// Every vendor's microcode, concatenated the way the early loader wants it:
/// for an image whose machine takes it.
///
/// A missing one is an error rather than an image without it: the `kernel`
/// module installs both where the machine takes them, so an image that has
/// neither is an image in which that step did not run, and shipping it
/// would be shipping known processor bugs.
fn early_microcode(rootfs: &Rootfs) -> Result<Vec<(&'static str, Vec<u8>)>, Error> {
    let mut out = Vec::with_capacity(MICROCODE.len());
    for (name, directory, prefix) in MICROCODE {
        let mut joined = Vec::new();
        // The tree's own order, which is by name: deterministic.
        for (path, entry) in rootfs.entries() {
            let Some(file) = path.strip_prefix(directory) else {
                continue;
            };
            if file.contains('/') || !file.starts_with(prefix) {
                continue;
            }
            if let atomos_modulekit::rootfs::Content::File(bytes) = &entry.content {
                joined.extend_from_slice(bytes);
            }
        }
        if joined.is_empty() {
            return Err(Error::Missing {
                what: "processor microcode",
                path: format!("/{directory}"),
                remedy: "the `kernel` module lays Intel's microcode from Intel's release and \
                         AMD's from linux-firmware's on a real machine, so such an image without \
                         them is one in which that step did not run",
            });
        }
        out.push((*name, joined));
    }
    Ok(out)
}

/// The kernel's module tree in the image, as `depmod` described it there:
/// its `modules.dep`, soft and weak dependencies, aliases and the modules
/// built in, read by the one reader `atomos-init` reads the initramfs's by
/// ([`atomos_kernel_modules`]).
///
/// # Errors
///
/// [`Error::Missing`] for a file `depmod` and the kernel's package write
/// that the image does not hold, and [`Error::Unformed`] for one that is not
/// of its form.
fn kernel_modules(rootfs: &Rootfs, version: &str) -> Result<Tree, Error> {
    use atomos_kernel_modules::{aliases, builtin, dependencies, soft};

    let under = format!("/{MODULES}{version}/");
    let text = |name: &'static str| -> Result<(String, String), Error> {
        let path = format!("{under}{name}");
        let bytes = read(
            rootfs,
            &path,
            "list of the kernel's modules",
            "the kernel's package runs depmod for its modules as it is installed, and an image \
             without its files is one something took them out of",
        )?;
        Ok((path, String::from_utf8_lossy(bytes).into_owned()))
    };
    let unformed = |path: String, error: &dyn std::error::Error| Error::Unformed {
        path,
        why: atomos_error::said(error),
    };
    let (path, listed) = text(dependencies::FILE)?;
    let dependencies = dependencies::read(&listed).map_err(|error| unformed(path, &error))?;
    let (path, listed) = text(soft::SOFTDEP_FILE)?;
    let softdeps = soft::read(&listed).map_err(|error| unformed(path, &error))?;
    let (path, listed) = text(soft::WEAKDEP_FILE)?;
    let weakdeps = soft::read(&listed).map_err(|error| unformed(path, &error))?;
    let soft = softdeps.joined(weakdeps);
    let (path, listed) = text(aliases::FILE)?;
    let aliases = aliases::read(&listed).map_err(|error| unformed(path, &error))?;
    let (path, listed) = text(builtin::FILE)?;
    let builtin = builtin::read(&listed).map_err(|error| unformed(path, &error))?;
    Ok(Tree::new(dependencies, soft, aliases, builtin))
}

/// The kernel's modules the initramfs carries, each by its path below the
/// kernel's module directory, and the `modules.dep`, `modules.softdep` and
/// `modules.alias` of just them: the closure of the initramfs's roots --
/// every module of the boot storage ([`FOR_THE_DISKS`]), every module
/// `atomos-init` declares it loads ([`DECLARED`]) and every implementation
/// of dm-verity's hash the kernel's modules declare (roadmap M15.87), and
/// for a `measured` image the drivers of its share ([`crate::measured`]) --
/// each with what it needs and what its soft dependency loads around it,
/// as `modprobe` would load it (decision 0061, roadmap M15.71).
///
/// # Errors
///
/// [`Error::Undriven`] for a module `atomos-init` declares that the kernel
/// has neither as a module nor built in, and [`Error::Missing`] for a
/// module `modules.dep` names that the image does not hold, or a driver of
/// the share the kernel lacks.
fn initramfs_modules(
    rootfs: &Rootfs,
    tree: &Tree,
    version: &str,
    measured: bool,
) -> Result<Vec<(String, Vec<u8>)>, Error> {
    use atomos_kernel_modules::{aliases, builtin, dependencies, soft};

    let mut root_modules: Vec<Name> = tree
        .dependencies()
        .under(FOR_THE_DISKS)
        .map(Module::name)
        .collect();
    for declared in DECLARED.iter().flat_map(|list| list.iter()) {
        let name = Name::new(declared);
        if !tree.knows(&name) {
            return Err(Error::Undriven {
                module: (*declared).to_owned(),
                version: version.to_owned(),
            });
        }
        root_modules.push(name);
    }
    // The implementations of dm-verity's hash, by the names the kernel's
    // crypto API asks a module by (`atomos_init::verity::implementations`):
    // on x86-64 `sha256_ssse3`, SHA-NI, AVX2, AVX and SSSE3, and VIA's
    // `padlock_sha` -- chosen by the kernel's own declarations, the aliases
    // its modules give, rather than by a list of their names, and resolved
    // as `atomos-init` resolves them. The kernel's generic SHA-256 is built
    // in, so dm-verity, which keeps the driver it finds when its table is
    // loaded, would otherwise hash every block the machine reads with it
    // (roadmap M15.87). None is a root the build refuses without: a kernel
    // may have none, and a machine may lack the instructions of each.
    for asked in atomos_init::verity::implementations(atomos_init::verity::HASH) {
        root_modules.extend(tree.resolve(&asked).into_iter().map(Module::name));
    }
    if measured {
        root_modules.extend(
            crate::measured::ordered(tree)?
                .into_iter()
                .map(Module::name),
        );
    }
    let carried = tree.restricted(&tree.carried(root_modules));
    if let Some(card) = carried
        .dependencies()
        .modules()
        .find(|module| module.path.starts_with(NETWORK_CARDS))
    {
        return Err(Error::CardInTheInitramfs {
            module: card.path.clone(),
            version: version.to_owned(),
        });
    }
    let under = format!("/{MODULES}{version}/");
    let mut out = Vec::new();
    for module in carried.dependencies().modules() {
        let bytes = read(
            rootfs,
            &format!("{under}{}", module.path),
            "driver file",
            "modules.dep names it, and the image does not hold it: depmod ran for other files",
        )?;
        out.push((module.path.clone(), bytes.to_vec()));
    }
    out.push((
        dependencies::FILE.to_owned(),
        carried.dependencies().written().into_bytes(),
    ));
    out.push((
        soft::SOFTDEP_FILE.to_owned(),
        carried.soft().softdeps_written().into_bytes(),
    ));
    out.push((
        aliases::FILE.to_owned(),
        carried.aliases().written().into_bytes(),
    ));
    // The tables of the modules built into the kernel, of just those the
    // initramfs carries: none, as the kernel carries a module built in and
    // the archive does not. Laid all the same, empty, for `atomos-init`
    // reads them (`atomos_init::peripherals::drivers::Families`): every
    // file it reads is the image's own archive's, never one that an archive
    // handed the kernel before it left where the image's lays nothing
    // (REQ-BOOT-255).
    for table in [builtin::FILE, aliases::BUILTIN_FILE] {
        out.push((table.to_owned(), Vec::new()));
    }
    Ok(out)
}

/// A file out of the image, or a message saying which one was missing.
fn read<'a>(
    rootfs: &'a Rootfs,
    path: &str,
    what: &'static str,
    remedy: &'static str,
) -> Result<&'a [u8], Error> {
    rootfs.read(path).ok_or_else(|| Error::Missing {
        what,
        path: path.to_owned(),
        remedy,
    })
}

/// The kernel's own configuration, as the settings it sets.
///
/// `# CONFIG_X is not set` is left out rather than recorded as a value: a
/// setting that is not there and one that is written as absent mean the same
/// thing, and having one shape for it means the caller has one case.
fn configuration(bytes: &[u8]) -> BTreeMap<String, String> {
    String::from_utf8_lossy(bytes)
        .lines()
        .filter_map(|line| {
            let (key, value) = line.split_once('=')?;
            (!key.starts_with('#')).then(|| (key.trim().to_owned(), value.trim().to_owned()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::rootfs::{Content, Entry, Owner, Rootfs, Unresolvable};

    use super::{
        Booted, CLUSTER_COMMAND_LINE, DESKTOP_COMMAND_LINE, MEMORY_COMMAND_LINE, PtraceScope,
        SORT_KEY, Unmet, cmdline, directory, file, kernel_command_line, needed, setup_release,
        system_release,
    };

    /// Verifies: REQ-IMAGE-4. Technique: partition. Oracle: specification.
    /// A program reached by a link searches its `$ORIGIN` where it really is,
    /// as the kernel names it to the loader (`/proc/self/exe`), and a program
    /// the image does not hold where it is laid. Held to: glibc's
    /// `_dl_get_origin`.
    #[test]
    fn a_program_s_origin_is_where_it_really_is() {
        use atomos_testkit::elf::Builder;

        let mut program = Builder::new();
        program
            .interpreter("/lib64/ld-linux-x86-64.so.2")
            .named(1, "libapp.so")
            .named(29, "$ORIGIN/../lib");
        let program = program.bytes();
        let mut library = Builder::new();
        library.named(14, "libapp.so");
        let mut rootfs = Rootfs::new();
        for (path, bytes) in [
            ("/lib64/ld-linux-x86-64.so.2", Builder::new().bytes()),
            ("/opt/app/bin/app", program.clone()),
            ("/opt/app/lib/libapp.so", library.bytes()),
        ] {
            rootfs.write(path, &bytes, 0o755).expect("written");
        }
        rootfs
            .link("/usr/bin/app", "../../opt/app/bin/app")
            .expect("linked");
        let laid = |path: &str| {
            needed(&rootfs, path, &program)
                .map(|files| files.into_iter().map(|(path, _)| path).collect::<Vec<_>>())
        };
        assert_eq!(
            laid("/usr/bin/app"),
            Ok(vec![
                "lib64/ld-linux-x86-64.so.2".to_owned(),
                "opt/app/lib/libapp.so".to_owned()
            ])
        );
        // Laid where the image holds nothing, its origin is where it is laid.
        assert!(matches!(
            laid("/init"),
            Err(Unmet::Loader(atomos_elf::Unmet::Library { library, .. })) if library == "libapp.so"
        ));
    }

    #[test]
    fn a_desktop_machine_s_line_adds_its_words_after_the_hardening_and_nothing_else() {
        // Decision 0269: a desktop's line maps no virtual console to a
        // framebuffer, so that the firmware's logo stays on the screen until
        // the compositor takes it. Rule R22.51, measurement 0216: it has the
        // kernel mount the cgroup2 hierarchy favouring dynamic
        // modifications. A machine without a desktop session keeps its
        // consoles and the kernel's default: its line is the desktop's
        // without exactly these two words, which come right after every
        // image's own -- the hardening's and its memory's -- and name none
        // of the hardening's parameters, so that neither takes a word of
        // the hardening back.
        let words = |desktop: bool, ptrace| -> Vec<String> {
            let booted = Booted {
                virtual_machine: false,
                desktop,
                ptrace,
                cluster: false,
                verity: "roothash=0",
            };
            cmdline(booted, false)
                .split(' ')
                .map(str::to_owned)
                .collect()
        };
        // Both of the same ptrace scope: the scope's word is the
        // hardening's (Q-577), which the next test holds.
        let (desktop, other) = (
            words(true, PtraceScope::Descendants),
            words(false, PtraceScope::Descendants),
        );
        assert_eq!(
            DESKTOP_COMMAND_LINE,
            ["fbcon=map:9", "cgroup_favordynmods=true"]
        );
        let last = MEMORY_COMMAND_LINE.last().expect("a word");
        let at = other
            .iter()
            .position(|said| said == last)
            .expect("the image's words");
        let mut expected = other[..=at].to_vec();
        expected.extend(DESKTOP_COMMAND_LINE.iter().map(|word| (*word).to_owned()));
        expected.extend(other[at + 1..].iter().cloned());
        assert_eq!(desktop, expected);
        let name = |word: &str| {
            word.split_once('=')
                .map_or(word, |(name, _)| name)
                .to_owned()
        };
        let hardening: Vec<String> = kernel_command_line(PtraceScope::Descendants)
            .iter()
            .map(|word| name(word))
            .collect();
        let named: Vec<String> = DESKTOP_COMMAND_LINE.iter().map(|word| name(word)).collect();
        assert_eq!(named, ["fbcon", "cgroup_favordynmods"]);
        assert_eq!(
            named.iter().filter(|word| hardening.contains(word)).count(),
            0,
            "{hardening:?}"
        );
    }

    /// Verifies: REQ-SEC-131, REQ-SEC-227. Technique: partition. Oracle:
    /// specification (Q-577; measurement 0063's amendment of 2026-12-30).
    #[test]
    fn the_ptrace_scope_s_word_ends_the_hardening_and_is_the_only_word_it_changes() {
        // The line of scope 1 is the line of scope 2 with the one word
        // `proc_mem.force_override` the other way, at the end of the
        // hardening, and nothing else of it different; the word is on each
        // line once.
        let words = |ptrace| -> Vec<String> {
            let booted = Booted {
                virtual_machine: false,
                desktop: false,
                ptrace,
                cluster: false,
                verity: "roothash=0",
            };
            cmdline(booted, false)
                .split(' ')
                .map(str::to_owned)
                .collect()
        };
        let (descendants, administrators) = (
            words(PtraceScope::Descendants),
            words(PtraceScope::Administrators),
        );
        assert_eq!(descendants.len(), administrators.len());
        let differing: Vec<(&String, &String)> = descendants
            .iter()
            .zip(&administrators)
            .filter(|(one, other)| one != other)
            .collect();
        assert_eq!(
            differing,
            [(
                &"proc_mem.force_override=ptrace".to_owned(),
                &"proc_mem.force_override=never".to_owned()
            )]
        );
        for (line, ptrace) in [
            (&descendants, PtraceScope::Descendants),
            (&administrators, PtraceScope::Administrators),
        ] {
            let hardening = kernel_command_line(ptrace);
            let at = line
                .iter()
                .position(|said| said == hardening[0])
                .expect("the hardening's first word");
            assert_eq!(line[at..at + hardening.len()], hardening[..]);
            assert_eq!(
                line.iter()
                    .filter(|said| said.starts_with("proc_mem.force_override="))
                    .count(),
                1
            );
        }
    }

    #[test]
    fn a_member_of_a_cluster_turns_off_the_controller_systemd_does_not_manage() {
        // Decision 0148: a member's line turns off hugetlb, so that its
        // kubelet requires only the controllers k3s's unit is delegated;
        // a machine of no cluster keeps every controller its kernel has.
        // The word comes right after every image's own, and nothing else of
        // the line differs.
        let words = |cluster: bool| -> Vec<String> {
            let booted = Booted {
                virtual_machine: false,
                desktop: false,
                ptrace: PtraceScope::Administrators,
                cluster,
                verity: "roothash=0",
            };
            cmdline(booted, false)
                .split(' ')
                .map(str::to_owned)
                .collect()
        };
        let (member, other) = (words(true), words(false));
        let last = MEMORY_COMMAND_LINE.last().expect("a word");
        let at = member
            .iter()
            .position(|said| said == last)
            .expect("the image's words");
        assert_eq!(
            member[at + 1..=at + CLUSTER_COMMAND_LINE.len()],
            *CLUSTER_COMMAND_LINE
        );
        let rest: Vec<String> = member
            .into_iter()
            .filter(|said| !CLUSTER_COMMAND_LINE.contains(&said.as_str()))
            .collect();
        assert_eq!(rest, other);
    }

    /// Verifies: REQ-MODULE-257. Technique: exhaustive -- every
    /// combination of the five ways a line differs. Oracle: specification,
    /// decision 0443 (1), and the kernel's reading of a parameter's name,
    /// `-` and `_` alike (`parameqn`, `kernel/params.c`).
    #[test]
    fn every_image_s_line_asks_huge_pages_for_advised_memory_right_after_its_hardening() {
        // Decision 0443: every machine, real or virtual, with a desktop
        // session or a member of a cluster or neither, measured or not, of
        // either ptrace scope, boots with transparent huge pages only for memory its program
        // asked them for -- the words right after the hardening's, once
        // each, as the kernel reads the last of a name.
        assert_eq!(MEMORY_COMMAND_LINE, ["transparent_hugepage=madvise"]);
        let name = |word: &str| {
            word.split_once('=')
                .map_or(word, |(name, _)| name)
                .replace('-', "_")
        };
        // Each of the five ways a line differs, on or off, in every
        // combination: a bit of `case` each.
        for case in 0_u8..32 {
            let ptrace = if case & 16 == 0 {
                PtraceScope::Descendants
            } else {
                PtraceScope::Administrators
            };
            let hardening = kernel_command_line(ptrace);
            let last = hardening.last().expect("a word");
            let booted = Booted {
                virtual_machine: case & 1 != 0,
                desktop: case & 2 != 0,
                ptrace,
                cluster: case & 4 != 0,
                verity: "roothash=0",
            };
            let line = cmdline(booted, case & 8 != 0);
            let words: Vec<&str> = line.split(' ').collect();
            let at = words
                .iter()
                .position(|said| said == last)
                .expect("the hardening's words");
            assert_eq!(
                words[at + 1..=at + MEMORY_COMMAND_LINE.len()],
                *MEMORY_COMMAND_LINE,
                "{line}"
            );
            for word in MEMORY_COMMAND_LINE {
                let named = words.iter().filter(|said| name(said) == name(word)).count();
                assert_eq!(named, 1, "{line}");
            }
        }
    }

    /// Verifies: REQ-BOOT-209. Technique: boundary. Oracle: specification,
    /// the kernel's `COMMAND_LINE_SIZE` of x86, 2,048 bytes with its end.
    ///
    /// Moves every word the build may add to the line at once: a virtual
    /// machine's with a desktop session, of a cluster, measured, its system's verity
    /// at its widest and atomos Setup's word after it -- the longest line a
    /// UKI carries -- and holds it below the kernel's bound, past which the
    /// kernel cuts the line and `sysctl.kernel.pid_max=`, among the last, is
    /// lost.
    #[test]
    fn the_longest_line_the_build_writes_fits_the_kernel_s() {
        let widest = atomos_image::verity::Verity {
            root: [0xff; 32],
            salt: [0xff; 32],
            data_blocks: u64::MAX / 4096,
            hash_blocks: u64::MAX / 4096 - 2,
            parity_blocks: u64::MAX / 4096,
        }
        .cmdline();
        let booted = Booted {
            virtual_machine: true,
            desktop: true,
            ptrace: PtraceScope::Descendants,
            cluster: true,
            verity: &widest,
        };
        let line = super::setup_line(cmdline(booted, true).as_bytes());
        assert!(line.len() < 2048, "{} bytes", line.len());
        assert!(
            String::from_utf8_lossy(&line).contains(&format!(
                " sysctl.kernel.pid_max={} ",
                atomos_config::layers::PID_MAX
            )),
            "{}",
            String::from_utf8_lossy(&line)
        );
    }

    #[test]
    fn the_version_and_the_declaration_are_stated_after_what_identity_wrote() {
        // Decision 0078, amended 2026-12-23: one line of each, after every
        // line the identity module wrote, replacing one of its key; and no
        // declaration where the machine takes no updates.
        let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
        rootfs
            .write(
                super::OS_RELEASE,
                b"NAME=\"atomos\"\nIMAGE_ID=gw\nIMAGE_VERSION=20261101t0000z\n",
                0o644,
            )
            .expect("written");
        let declaration = format!("ATOMOS_DECLARATION_SHA256={}", "ab".repeat(32));
        super::stated(&mut rootfs, "20261223t0640z", Some(&declaration)).expect("stated");
        let said = |rootfs: &atomos_modulekit::rootfs::Rootfs| {
            String::from_utf8_lossy(rootfs.read(super::OS_RELEASE).expect("there")).into_owned()
        };
        assert_eq!(
            said(&rootfs),
            format!("NAME=\"atomos\"\nIMAGE_ID=gw\nIMAGE_VERSION=20261223t0640z\n{declaration}\n")
        );
        // Stated again, as a build from a later state does: the version its
        // own, and no declaration of another build's where it states none.
        super::stated(&mut rootfs, "20261224t0000z", None).expect("stated");
        assert_eq!(
            said(&rootfs),
            "NAME=\"atomos\"\nIMAGE_ID=gw\nIMAGE_VERSION=20261224t0000z\n"
        );
        // The field the writer reads the digest from, one name.
        assert_eq!(super::DECLARATION, atomos_brake::declaration::FIELD);
    }

    #[test]
    fn a_login_s_greeting_ends_with_the_version_os_release_states() {
        // Roadmap M18.55 and the coordinator's ruling of 2026-12-29 19:08
        // (item 6): the greeting's last line names the image's version, the
        // one `stated` writes, below the machine's lines the identity module
        // wrote and aligned with them; a project's own greeting, or none,
        // is left as it is. Oracle: the text by hand.
        let identity = atomos_config::os_release::greeting("gw01", Some("Berlin's gateway"));
        let greeting = |its_own: bool, written: Option<&str>| {
            let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
            if let Some(written) = written {
                rootfs
                    .write(super::GREETING, written.as_bytes(), 0o644)
                    .expect("written");
            }
            super::greeted(&mut rootfs, "20261230t1200z", its_own).expect("greeted");
            rootfs
                .read(super::GREETING)
                .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
        };
        assert_eq!(
            greeting(false, Some(&identity)).as_deref(),
            Some(
                "    Machine: gw01\nDescription: Berlin's gateway\n     System: atomos \
                 20261230t1200z\n"
            )
        );
        assert_eq!(
            greeting(true, Some("Ask the keeper.\n")).as_deref(),
            Some("Ask the keeper.\n")
        );
        assert_eq!(greeting(false, None), None);
    }

    #[test]
    fn the_db_certificate_is_laid_where_the_running_system_reads_it() {
        // Roadmap M8.51, item 1: the certificate the build signs with, in
        // the image's /usr, at the one path the admission reads -- readable
        // by every unit, written by none. Technique: state transition, and a
        // breaker: a directory at the path refuses the file. Oracle: the
        // admission's own constant.
        let pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
        let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
        super::signers(&mut rootfs, pem).expect("laid");
        assert_eq!(
            rootfs.read(atomos_image::admission::SIGNERS),
            Some(pem.as_bytes())
        );
        let mut held = atomos_modulekit::rootfs::Rootfs::new();
        held.directory(atomos_image::admission::SIGNERS, 0o755, Owner::ROOT)
            .expect("a directory there");
        assert!(super::signers(&mut held, pem).is_err());
    }

    /// Verifies: REQ-ENGINE-4, REQ-ENGINE-5. Technique: partition. Oracle:
    /// specification.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn a_file_is_found_through_links_dots_and_a_second_name_and_a_loop_is_refused() {
        let mut image = Rootfs::new();
        image
            .directory("/usr/lib64", 0o755, Owner::ROOT)
            .expect("made");
        image.link("/lib64", "usr/lib64").expect("linked");
        image
            .write("/usr/lib64/ld.so", b"the loader", 0o755)
            .expect("written");
        let second = |file: &str| Entry {
            content: Content::HardLink(file.to_owned()),
            ..Entry::file(Vec::new(), 0o755)
        };
        image
            .put("/usr/lib64/ld-again.so", second("usr/lib64/ld.so"))
            .expect("put");
        // As a layer could leave it: another name for what is no file.
        image
            .restore("/usr/lib64/to-a-directory", second("usr"))
            .expect("restored");
        image.link("/loop", "loop").expect("linked");
        let found = |path: &str| {
            file(&image, path).map(|found| {
                found.map(|(resolved, bytes)| (resolved.key, bytes.to_vec(), resolved.links))
            })
        };
        let loader = (
            "usr/lib64/ld.so".to_owned(),
            b"the loader".to_vec(),
            vec![("lib64".to_owned(), "usr/lib64".to_owned())],
        );
        assert_eq!(found("/lib64/ld.so"), Ok(Some(loader.clone())));
        assert_eq!(found("/lib64/./../lib64/ld.so"), Ok(Some(loader)));
        // By its second name, at that name, its bytes the first one's.
        assert_eq!(
            found("/usr/lib64/ld-again.so"),
            Ok(Some((
                "usr/lib64/ld-again.so".to_owned(),
                b"the loader".to_vec(),
                Vec::new()
            )))
        );
        // A second name for what is no file; a name below a file; a
        // directory, by name or by dots; the root; nothing at all.
        for nothing in [
            "/usr/lib64/to-a-directory",
            "/usr/lib64/ld.so/more",
            "/usr/lib64",
            "/",
            "/usr/..",
            "/usr/lib64/.",
            "/usr/lib64/none.so",
        ] {
            assert_eq!(found(nothing), Ok(None), "{nothing}");
        }
        // A directory, through a link and dots, is where its path ends.
        for (path, at) in [
            ("/usr/lib64/.", "usr/lib64"),
            ("/lib64/..", "usr"),
            ("/lib64", "usr/lib64"),
            ("/", ""),
        ] {
            assert_eq!(directory(&image, path), Ok(Some(at.to_owned())), "{path}");
        }
        for nothing in ["/usr/lib64/ld.so", "/usr/lib64/none", "/none/deeper"] {
            assert_eq!(directory(&image, nothing), Ok(None), "{nothing}");
        }
        // A link to itself, which the kernel gives up on after forty: said,
        // with the link, never taken for a file that is not there.
        let Err(Unresolvable::Loop { path, links }) = found("/loop") else {
            panic!("{:?}", found("/loop"));
        };
        assert_eq!(path, "/loop");
        assert_eq!(links.len(), 41);
        assert!(
            links
                .iter()
                .all(|(key, target)| key == "loop" && target == "loop")
        );
        assert!(matches!(
            directory(&image, "/loop/x"),
            Err(Unresolvable::Loop { .. })
        ));
    }

    /// The sort key systemd-boot ranks the entry of a UKI by whose `.osrel`
    /// says `release`, `NAME=atomos` after it so that it names the system:
    /// read by the one model of its menu.
    fn ranked_by(release: &[u8]) -> Option<String> {
        let release = [release, b"NAME=atomos\n"].concat();
        let uki =
            atomos_testkit::uki::with_release(std::str::from_utf8(&release).expect("text"), "");
        atomos_image::boot_entries::of_uki("atomos_1.efi", &uki)
            .into_iter()
            .next()
            .and_then(|entry| entry.sort_key)
    }

    /// Verifies: REQ-BOOT-18. Technique: partition. Oracle: specification.
    #[test]
    fn setup_s_release_has_no_sort_key_and_adds_nothing_to_the_image_s() {
        // systemd-boot sorts an entry without a sort key -- IMAGE_ID=,
        // else ID= -- after every entry with one, so Setup's never comes
        // before a system's; the rest of the image's release stays, as
        // systemd-boot reads it, its name the menu shows Setup's entry by.
        let release = b"# Written by atomos\nPRETTY_NAME=\"the version after\"\n\
                        NAME=\"atomos\"\nID=atomos\nVERSION_ID=0.1.0\n\
                        \n IMAGE_ID = flipped\nIMAGE_VERSION=1\n";
        assert_eq!(
            String::from_utf8(setup_release(release)).expect("text"),
            "# Written by atomos\nPRETTY_NAME=\"the version after\"\n\
             NAME=\"atomos\"\nVERSION_ID=0.1.0\nIMAGE_VERSION=1\n"
        );
        // Nothing is added to what the image says: its name is the
        // identity module's, in every image (M24.56), and a release that
        // named nothing would say nothing of its own here either.
        for (release, said) in [
            (&b"ID=atomos\n"[..], ""),
            (b"IMAGE_ID=flipped\nVERSION_ID=13", "VERSION_ID=13\n"),
            (b"", ""),
            (b"NAME=x\nID=y\n", "NAME=x\n"),
        ] {
            assert_eq!(
                String::from_utf8(setup_release(release)).expect("text"),
                said
            );
            assert_eq!(ranked_by(&setup_release(release)), None);
        }
    }

    /// Verifies: REQ-BOOT-257. Technique: partition. Oracle: specification.
    #[test]
    fn the_system_s_release_is_sorted_by_atomos_whatever_the_image_s_says() {
        // The image's release as systemd-boot reads it, every line it takes
        // a sort key from left out -- the machine's name among them, an
        // `IMAGE_ID` after a carriage return too -- and `ID=atomos` after
        // it: the one sort key. `IMAGE_ID =x`, no sort key to systemd-boot
        // but one to `bootctl`, goes too; a comment stays.
        let release = b"# Written by atomos\nNAME=\"atomos\"\nID=atomos\nPRETTY_NAME=\
                        \"atomos 0.1.0\"\nIMAGE_ID=qa-hp650g10\r IMAGE_ID =x\n#IMAGE_ID=y\n\
                        IMAGE_VERSION=20261229t2352z\n";
        let system = system_release(release);
        assert_eq!(
            String::from_utf8(system.clone()).expect("text"),
            "# Written by atomos\nNAME=\"atomos\"\nPRETTY_NAME=\"atomos 0.1.0\"\n\
             #IMAGE_ID=y\nIMAGE_VERSION=20261229t2352z\nID=atomos\n"
        );
        assert_eq!(SORT_KEY, atomos_config::os_release::NAME);
        for release in [
            &release[..],
            b"",
            b"IMAGE_ID=laptop\n",
            b"ID=debian\nIMAGE_ID=\n",
            b"IMAGE_ID=a\0IMAGE_ID=b\n",
        ] {
            let system = system_release(release);
            assert_eq!(ranked_by(&system).as_deref(), Some(SORT_KEY), "{release:?}");
            // Laid out again, as a UKI given a policy is: the same bytes.
            assert_eq!(system_release(&system), system);
        }
    }

    /// An image's units: `(path, contents)`, each a file of root's, laid as
    /// a package lays its units.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn image(units: &[(&str, &str)]) -> Rootfs {
        let mut image = Rootfs::new();
        image
            .undergo(
                &[],
                units
                    .iter()
                    .map(|(path, contents)| {
                        (
                            path.trim_start_matches('/').to_owned(),
                            Entry::file(*contents, 0o644),
                        )
                    })
                    .collect(),
            )
            .expect("a unit's path");
        image
    }

    /// Verifies: REQ-CI-620. Technique: partition. Oracle: specification.
    #[test]
    fn the_share_is_opened_to_atomos_s_units_with_a_mount_namespace_and_to_no_other() {
        // One of each class: an atomos unit with a sandbox of its own, one
        // with none -- the test daemon's case -- a template given one by a
        // drop-in of the machine's, one whose own drop-in takes its sandbox
        // back, and a unit of somebody else's with one.
        let image = image(&[
            (
                "/usr/lib/systemd/system/atomos-guarded.service",
                "[Service]\nExecStart=/usr/bin/true\nProtectSystem=strict\n",
            ),
            (
                "/usr/lib/systemd/system/atomos-testd.service",
                "[Service]\nExecStart=/usr/bin/true\nSlice=test.slice\n",
            ),
            (
                "/usr/lib/systemd/system/atomos-each@.service",
                "[Service]\nExecStart=/usr/bin/true\n",
            ),
            (
                "/etc/systemd/system/atomos-each@.service.d/10-sandbox.conf",
                "[Service]\nPrivateTmp=yes\n",
            ),
            (
                "/usr/lib/systemd/system/atomos-opened.service",
                "[Service]\nExecStart=/usr/bin/true\nReadOnlyPaths=/srv\n",
            ),
            (
                "/usr/lib/systemd/system/atomos-opened.service.d/10-wide.conf",
                "[Service]\nReadOnlyPaths=\n",
            ),
            (
                "/usr/lib/systemd/system/systemd-guarded.service",
                "[Service]\nExecStart=/usr/bin/true\nPrivateDevices=yes\n",
            ),
            (
                "/usr/lib/systemd/system/sshd-keygen.service",
                "[Service]\nExecStart=/usr/bin/true\nProtectSystem=strict\n",
            ),
        ]);
        assert_eq!(
            crate::measured::in_a_mount_namespace(&image),
            std::collections::BTreeSet::from([
                "atomos-each@.service".to_owned(),
                "atomos-guarded.service".to_owned(),
                "sshd-keygen.service".to_owned(),
                "systemd-guarded.service".to_owned(),
            ])
        );
        let laid = super::measurement_laid_over(&image);
        let paths: Vec<&str> = laid.iter().map(|(path, _, _)| path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "/usr/lib/systemd/system/run-atomos\\x2dmeasurement.mount",
                "/usr/lib/systemd/system/local-fs.target.wants/run-atomos\\x2dmeasurement.mount",
                "/usr/lib/systemd/system/atomos-.service.d/atomos-measurement.conf",
                "/usr/lib/systemd/user/atomos-.service.d/atomos-measurement.conf",
                "/usr/lib/systemd/system/sshd-keygen.service.d/atomos-measurement.conf",
                "/usr/lib/systemd/system/atomos-each@.service.d/atomos-measurement-share.conf",
                "/usr/lib/systemd/system/atomos-guarded.service.d/atomos-measurement-share.conf",
                "/usr/lib/systemd/system/sshd-keygen.service.d/atomos-measurement-share.conf",
            ]
        );
        let text = |path: &str| match laid.iter().find(|(at, _, _)| at == path) {
            Some((_, 0o644, atomos_image::initramfs::Content::File(bytes))) => {
                String::from_utf8_lossy(bytes).into_owned()
            }
            other => panic!("{path} laid as a file: {other:?}"),
        };
        assert_eq!(
            text("/usr/lib/systemd/system/atomos-guarded.service.d/atomos-measurement-share.conf"),
            "# The machine's share bound into this unit's own mount namespace (atomos, roadmap \
             M0.307).\n[Service]\nBindPaths=-/run/atomos-measurement\n"
        );
    }

    /// Verifies: REQ-CI-620. Technique: partition. Oracle: specification.
    #[test]
    fn every_atomos_unit_is_told_its_record_on_the_share_mounted_before_the_local_file_systems() {
        // What every unit is told, system and user alike, is its record and
        // the order after the share, and nothing of its sandbox.
        let laid = super::measurement_laid_over(&Rootfs::new());
        let text = |path: &str| match laid.iter().find(|(at, _, _)| at == path) {
            Some((_, 0o644, atomos_image::initramfs::Content::File(bytes))) => {
                String::from_utf8_lossy(bytes).into_owned()
            }
            other => panic!("{path} laid as a file: {other:?}"),
        };
        let mount = text("/usr/lib/systemd/system/run-atomos\\x2dmeasurement.mount");
        assert!(mount.contains("Where=/run/atomos-measurement\n"), "{mount}");
        assert!(
            mount.contains("ConditionPathExists=/dev/pmem0\n"),
            "{mount}"
        );
        assert!(mount.contains("Before=local-fs.target\n"), "{mount}");
        assert!(laid.iter().any(|(path, mode, content)| {
            path == "/usr/lib/systemd/system/local-fs.target.wants/run-atomos\\x2dmeasurement.mount"
                && *mode == 0o777
                && matches!(content, atomos_image::initramfs::Content::Symlink(to)
                    if to == "/usr/lib/systemd/system/run-atomos\\x2dmeasurement.mount")
        }));
        let told = "# Where a measured machine's programs keep their counters (atomos, roadmap \
                    M0.101).\n[Unit]\nAfter=run-atomos\\x2dmeasurement.mount\n\n[Service]\n\
                    Environment=LLVM_PROFILE_FILE=/run/atomos-measurement/%%p-%%m%%c.profraw\n";
        for units in ["system", "user"] {
            assert_eq!(
                text(&format!(
                    "/usr/lib/systemd/{units}/atomos-.service.d/atomos-measurement.conf"
                )),
                told,
                "{units}"
            );
        }
        // And the host key's maker, which runs one of atomos's programs
        // under a name not of atomos's.
        assert_eq!(
            text(&format!(
                "/usr/lib/systemd/system/{}.d/atomos-measurement.conf",
                atomos_config::schema::KEYGEN
            )),
            told
        );
        assert_eq!(laid.len(), 5);
    }
}

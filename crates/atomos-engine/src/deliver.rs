// SPDX-License-Identifier: Apache-2.0

//! The last step: one file a machine can be started from.
//!
//! The root filesystem is packed as a squashfs for a slot of its own, held
//! by dm-verity (decision 0061); an initramfs holds the init and the drivers
//! that find the slot and read it, and goes into a Unified Kernel Image beside
//! the kernel, whose command line names the system by its root hash. What
//! comes out is one `.efi` of a hundred megabytes or so, signed, and the
//! system it starts beside it. Every machine boots so: there is no other
//! kind, and no UKI carries its system (decision 0063).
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
//! Most of an initramfs here is already compressed -- the kernel's modules,
//! and where it carries one the squashfs, at zstd level 15. Compressing it
//! again at level 19 took **twenty-eight seconds and saved 0.67 %**
//! ([measurement 0007](../../../docs/measurements/0007-the-initramfs-compressor.md)),
//! on every build, warm cache and all, and costs the machine the same work
//! again at every boot. So the archive is written as it is ([`bootable`]).
//!
//! ## A test image is made from the image that ships
//!
//! No build makes a test image (Q-184, Q-185). What a test boots is made from
//! the UKI a build wrote, whichever machine wrote it ([`tested`]): its
//! sections as they are, but for a command line with a console on the serial
//! line, and an archive after the image's own with the daemon that answers
//! its claims, which `atomos-init` lays over the root. The root a test boots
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

use atomos_config::accounts::MACHINE_PIDS;
use atomos_config::expectations::{CRASH_STORE, KERNEL_COMMAND_LINE, SCREEN_COMMAND_LINE};
use atomos_config::schema::KEYGEN;
use atomos_image::initramfs::{self, Content, Initramfs};
use atomos_image::uki::{self, Payload, Profile, Section};
use atomos_kernel_modules::Name;
use atomos_kernel_modules::dependencies::Module;
use atomos_kernel_modules::tree::Tree;
use atomos_modulekit::rootfs::Rootfs;
use atomos_test_world::TEST_SLICE;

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

/// Where a test's parts are, in the archive written after the image's own:
/// the paths below it are the root's, and `atomos-init` lays them over the
/// root before it enters it -- its `boot::TEST_LAYER` (Q-184).
pub const TEST_LAYER: &str = "atomos/test";

/// Where the initramfs carries the image's own command line, the bytes of
/// its `.cmdline` again: inside the UKI's `.initrd`, which nothing that
/// starts the image replaces, where a boot entry's load options replace
/// `.cmdline` on a machine whose Secure Boot is off. `atomos-init` reads the
/// root and its options from here and holds the kernel's line to it -- its
/// `boot::COMMAND_LINE` (decision 0102).
pub const COMMAND_LINE: &str = "atomos/cmdline";

/// Where the initramfs carries `atomos-init`, the program the kernel starts
/// as PID 1: `/init`, the one place the kernel looks in an initramfs.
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

/// The key of an `os-release` line, `release`'s: what goes before its `=`,
/// without the blanks around it.
fn key_of(line: &[u8]) -> &[u8] {
    line.split(|byte| *byte == b'=')
        .next()
        .unwrap_or_default()
        .trim_ascii()
}

/// atomos Setup's `os-release`, the `.osrel` of its profile: the image's
/// own, `release`, without the fields systemd-boot takes an entry's sort
/// key from -- `IMAGE_ID=`, else `ID=`. Its name, the menu's title, is the
/// image's `PRETTY_NAME=` and `NAME=`, which the `identity` module writes
/// into every image (M24.56): nothing is added.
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
    let mut said = Vec::with_capacity(release.len());
    for line in release
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.trim_ascii().is_empty())
    {
        if !matches!(key_of(line), b"IMAGE_ID" | b"ID") {
            said.extend_from_slice(line);
            said.push(b'\n');
        }
    }
    said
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

/// Where the rescue shell is in the archive: where `atomos-init` looks.
const RESCUE_SHELL: &str = "bin/busybox";

/// The processor microcode, as the kernel's early loader looks for it.
///
/// **On a real machine of a project that consents** to what is proprietary
/// (Q-521, [`atomos_config::proprietary`]): almost every microcode update is
/// a published processor vulnerability with a number. Both vendors -- the
/// wrong one is inert, and an image does not know which processor it will
/// run on. None on a virtual machine, where the kernel loads none.
///
/// *Early*, which is what makes this more than a file in the root filesystem:
/// the kernel applies an update before it does anything else, from an
/// **uncompressed** archive at the **start** of the initrd, and only if the
/// file has exactly this name. Our initramfs is uncompressed and these entries
/// go in first, so the one archive is both. What goes into each file is every
/// update the Debian package ships, concatenated in name order — the same thing
/// Debian's own initramfs hook does, and the kernel picks the one that matches
/// the processor it finds.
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
/// What follows it hardens the kernel ([`KERNEL_COMMAND_LINE`]): the three
/// that decide which modules may load (§12) -- module loading stays open,
/// because hot-plug has to work, and only a **signed** module loads, Debian
/// signing every module it builds, and of those none the blocklist names
/// (`module_blacklist=`) -- and what the Kernel Self-Protection Project
/// recommends that an atomos machine can afford (measurement 0063). The list
/// is the claims', which ask the running kernel rather than read this line.
const UPPER_SIZE: &str = "atomos.upper_size=50%";

/// Where a kernel that panics writes the end of its log, named as the one
/// store `pstore` takes ([`CRASH_STORE`], decision 0250): the firmware's
/// variable store, on every machine -- each boots by UEFI -- so that no
/// other store the platform offers, ACPI's ERST on a server, registers
/// before `efi_pstore` loads, and every machine keeps its crash records the
/// one way its virtual machines are tested in.
const CRASH_STORE_PARAMETER: &str = "pstore.backend=";

/// What a system in a slot is booted with beside its verity: systemd's
/// generator of mounts from the partitions of the root's disk left off. The
/// root's disk is the slot's (`/run/systemd/volatile-root`, which
/// `atomos-init` writes), and a disk atomos shares with another system
/// (`atomos install --beside`) holds that system's swap and home partitions,
/// which this machine must never take for its own; its ESP `atomos-init`
/// mounts itself, at `/efi` (decision 0061).
const NO_AUTOMATIC_MOUNTS: &str = " systemd.gpt_auto=0";

/// What a test harness needs and a shipped image does not.
///
/// A serial console, and the journal on it. The kernel writes to the screen by
/// default, which is right for a screen somebody reads and
/// useless to a test that has only a pipe — and a service that failed says why
/// in the journal, which a harness cannot log in to read.
///
/// And the rescue shell, which every initramfs carries (Q-094): a test boot
/// that fails before the root is up is one somebody looks into.
const TEST_FITTING: &str = " console=ttyS0 systemd.journald.forward_to_console=1 atomos.rescue";

/// What tells the daemon to break what it asked, once it has (Q-230): before
/// the test fitting, which a test image's command line ends with.
const BREAKING: &str = " atomos.break";

/// What makes the periods of a machine under test short, for the long run on
/// the virtual clock (Q-266): systemd gives every unit `ATOMOS_PERIODS=short`,
/// which the keyring times by -- the keyring's own word, which its tests hold
/// this to.
pub const SHORT_PERIODS: &str = " systemd.setenv=ATOMOS_PERIODS=short";

/// Whether an image's command line is a test image's: what `atomos test` asks
/// of an image it is handed, to know whether a daemon in it will answer.
#[must_use]
pub fn fitted_for_a_test(cmdline: &str) -> bool {
    cmdline.ends_with(TEST_FITTING)
}

/// Where a virtual machine's console is: the screen, if the hypervisor gives
/// it one, and the serial line, which is where a pipeline reads it (§14a). The
/// last one named is the one the kernel calls `/dev/console`, so what systemd
/// says goes to the serial line.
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
/// A machine with a screen a session draws on keeps the firmware's logo on
/// it until the compositor takes it ([`SCREEN_COMMAND_LINE`], decision
/// 0269).
///
/// A measured image's ([`crate::measured`]) starts its first program before
/// `atomos-init` ([`crate::measured::PARAMETER`]): before the parameters a
/// test's line takes away ([`VM_CONSOLE`]) and adds, so that its test image
/// carries it too.
fn cmdline(booted: Booted<'_>, measured: bool) -> String {
    let mut line = UPPER_SIZE.to_owned();
    let screen = SCREEN_COMMAND_LINE.iter().filter(|_| booted.screen);
    for word in KERNEL_COMMAND_LINE.iter().chain(screen) {
        line.push(' ');
        line.push_str(word);
    }
    line.push(' ');
    line.push_str(CRASH_STORE_PARAMETER);
    line.push_str(CRASH_STORE);
    line.push(' ');
    line.push_str(booted.verity);
    if measured {
        line.push_str(crate::measured::PARAMETER);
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
    /// Whether a session draws on its screen: a desktop's
    /// ([`SCREEN_COMMAND_LINE`]).
    pub screen: bool,
    /// Its system in its slot, by its verity
    /// ([`atomos_image::verity::Verity::cmdline`]).
    pub verity: &'a str,
}

/// Settings that must be built in, because there is no module for them and
/// nothing works without them.
///
/// One, so far: the image is compressed with zstd and a squashfs driver that
/// cannot read zstd produces a machine that stops before it can say why. The
/// initramfs around it is **not** compressed, so nothing is required for that
/// — see [`uki`].
const BUILT_IN: &[(&str, &str)] = &[("CONFIG_SQUASHFS_ZSTD", "read this image's compression")];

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

    /// A program atomos puts into the image is not one this machine runs.
    #[error("{program} is not usable: {why}")]
    Unusable {
        /// Which program.
        program: &'static str,
        /// What is wrong with it.
        why: atomos_image::elf::Error,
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
        why: atomos_image::elf::Unmet,
    },

    /// The archive could not be built.
    #[error("the initramfs")]
    Initramfs(#[from] initramfs::Error),

    /// A file a test lays over the root at a place that is none.
    #[error("{path:?} is no place of the root's to lay a test's file at: {why}")]
    Unplaced {
        /// The place asked for.
        path: String,
        /// Why it is none.
        why: &'static str,
    },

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

    /// The authority a test image trusts the world's clock by could not be
    /// made.
    #[error("a test's parts")]
    World(#[from] crate::world::Error),

    /// The test's own device on a network of the machine's could not be
    /// made (Q-251).
    #[error("the test's own WireGuard device")]
    Device(#[from] crate::material::Error),

    /// The image's PCR policy could not be signed (decision 0065).
    #[error("the signed PCR policy")]
    Policy(#[from] crate::pcr_policy::Error),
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
/// reads — and twelve megabytes of memory for the life of the machine, since
/// the whole root filesystem is unpacked into RAM
/// ([Q-041](../../../docs/QUESTIONS.md)). What stays is the kernel's own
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
    /// the build stamped them ([`stated`]): the UKI's `.osrel`, the same
    /// bytes as the verified root's `/usr/lib/os-release`, which the boot
    /// menu names and ranks an entry by -- its `IMAGE_VERSION`, the first
    /// field systemd-boot takes a version from (decision 0078, amended
    /// 2026-12-23).
    os_release: Vec<u8>,
    /// Each vendor's microcode, as the early loader names it.
    microcode: Vec<(&'static str, Vec<u8>)>,
    /// What `atomos-init` needs to start, as the image holds it.
    init_needs: Vec<(String, Content)>,
    /// For a measured image -- one whose `atomos-init` keeps LLVM's
    /// coverage counters ([`crate::measured`]) -- what it carries beyond
    /// the image it was built as; nothing for any other.
    measurement: Option<Measurement>,
}

/// What a measured image carries beyond the image it was built as
/// ([`crate::measured`]), taken out of the image before it is packed.
#[derive(Debug)]
struct Measurement {
    /// The drivers of its share, by their files' names, in the order they
    /// load in.
    drivers: Vec<(String, Vec<u8>)>,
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

    for (setting, need) in BUILT_IN {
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
        modules: initramfs_modules(rootfs, &tree, version)?,
        microcode: if microcode {
            early_microcode(rootfs)?
        } else {
            Vec::new()
        },
        init_needs: needs(rootfs, &format!("/{INIT}"), init, "atomos-init")?,
        measurement: if atomos_image::elf::measured(init).map_err(|why| Error::Unusable {
            program: "atomos-init",
            why,
        })? {
            Some(Measurement {
                drivers: measurement_drivers(rootfs, &tree, version)?,
                laid_over: measurement_laid_over(rootfs),
            })
        } else {
            None
        },
    })
}

/// The drivers of a measured image's share ([`crate::measured::DRIVERS`]),
/// by their files' names, in the order they load in, taken out of the image
/// as its kernel's tree says: of an image whose `init` keeps LLVM's
/// coverage counters ([`atomos_image::elf::measured`]), as no
/// `atomos-init` that ships does.
///
/// # Errors
///
/// [`Error::Missing`] for a driver the kernel does not have as a module,
/// and one `modules.dep` names that the image does not hold.
fn measurement_drivers(
    rootfs: &Rootfs,
    tree: &Tree,
    version: &str,
) -> Result<Vec<(String, Vec<u8>)>, Error> {
    let under = format!("/{MODULES}{version}/");
    crate::measured::ordered(tree)?
        .into_iter()
        .map(|module| {
            let bytes = read(
                rootfs,
                &format!("{under}{}", module.path),
                "driver file",
                "modules.dep names it, and the image does not hold it: depmod ran for other files",
            )?;
            let name = module
                .path
                .rsplit('/')
                .next()
                .unwrap_or(&module.path)
                .to_owned();
            Ok((name, bytes.to_vec()))
        })
        .collect()
}

/// What `program`, which lies at `path`, needs to be started, out of
/// `rootfs`: its loader and every library the loader loads for it, each at
/// the path the image holds it at -- with the links on the way there, so
/// that the loader's own path and the directories it searches resolve in
/// the initramfs as they do in the image. The loader's search is the one
/// reader's ([`atomos_image::elf::closure`]) over glibc's trusted
/// directories: the initramfs has no cache of the loader's.
///
/// # Errors
///
/// [`Error::Unloadable`]: what the loader would not find in the image, or
/// what only the machine decides.
pub fn needs(
    rootfs: &Rootfs,
    path: &str,
    program: &[u8],
    name: &'static str,
) -> Result<Vec<(String, Content)>, Error> {
    needed(rootfs, path, program).map_err(|why| Error::Unloadable { program: name, why })
}

/// [`needs`], saying of a program that cannot be started only why.
pub(crate) fn needed(
    rootfs: &Rootfs,
    path: &str,
    program: &[u8],
) -> Result<Vec<(String, Content)>, atomos_image::elf::Unmet> {
    let entries = rootfs.entries();
    // Each file the loader opens known by where it really is, the program
    // too where the image holds it: its `$ORIGIN` is the kernel's.
    let (path, at) = match followed(entries, path) {
        Some((at, ..)) => (format!("/{at}"), at),
        None => (path.to_owned(), String::new()),
    };
    let closure = atomos_image::elf::closure(
        &path,
        at,
        program,
        &atomos_image::elf::Loader::trusted(),
        |candidate| followed(entries, candidate).map(|(at, bytes, _)| (at, bytes)),
    )?;
    let mut out: BTreeMap<String, Content> = BTreeMap::new();
    // The program itself is laid by its caller: what it needs is the rest.
    let objects = closure.objects.iter().skip(1);
    for (at, bytes, links) in objects.filter_map(|object| followed(entries, &object.path)) {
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

/// A file found by its path: where it really is, its bytes, and each link on
/// the way, by the path it is at and what it says.
pub(crate) type Found<'a> = (String, &'a [u8], Vec<(String, String)>);

/// The file at `path` in the image, followed through every link on the way.
pub(crate) fn followed<'a>(
    entries: &'a BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    path: &str,
) -> Option<Found<'a>> {
    use atomos_modulekit::rootfs::Content as Is;
    let (here, content, links) = walked(entries, path)?;
    match content {
        Is::File(bytes) => Some((here, bytes, links)),
        Is::HardLink(target) => match &entries.get(target)?.content {
            Is::File(bytes) => Some((here, bytes, links)),
            _ => None,
        },
        _ => None,
    }
}

/// The directory at `path` in the image, followed through every link on
/// the way: where it really is.
pub(crate) fn directory(
    entries: &BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    path: &str,
) -> Option<String> {
    use atomos_modulekit::rootfs::Content as Is;
    match walked(entries, path)? {
        (here, Is::Directory, _) => Some(here),
        _ => None,
    }
}

/// What is at a path in the image: where it really is, what it is, and each
/// link on the way.
type Walked<'a> = (
    String,
    &'a atomos_modulekit::rootfs::Content,
    Vec<(String, String)>,
);

/// What the image's root is, which the tree holds no entry for.
static ROOT: atomos_modulekit::rootfs::Content = atomos_modulekit::rootfs::Content::Directory;

/// What is at `path` in the image, followed through every link on the way
/// as the kernel follows it: where it really is, what it is, and each link
/// on the way, by the path it is at and what it says. A path that ends in
/// `.` or `..`, or names the root, is the directory it ends at.
fn walked<'a>(
    entries: &'a BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    path: &str,
) -> Option<Walked<'a>> {
    use atomos_modulekit::rootfs::Content as Is;
    let mut links = Vec::new();
    let mut left: Vec<String> = path
        .split('/')
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .rev()
        .collect();
    let mut at: Vec<String> = Vec::new();
    // As the kernel bounds it: a chain of links longer than this is a loop.
    let mut hops = 40;
    while let Some(part) = left.pop() {
        match part.as_str() {
            "." => continue,
            ".." => {
                at.pop();
                continue;
            }
            _ => {}
        }
        at.push(part);
        let here = at.join("/");
        match &entries.get(&here)?.content {
            Is::Symlink(target) => {
                if hops == 0 {
                    return None;
                }
                hops -= 1;
                links.push((here, target.clone()));
                at.pop();
                if target.starts_with('/') {
                    at.clear();
                }
                left.extend(
                    target
                        .split('/')
                        .filter(|part| !part.is_empty())
                        .map(str::to_owned)
                        .rev(),
                );
            }
            content if left.is_empty() => return Some((here, content, links)),
            Is::Directory => {}
            _ => return None,
        }
    }
    let here = at.join("/");
    let content = if here.is_empty() {
        &ROOT
    } else {
        &entries.get(&here)?.content
    };
    Some((here, content, links))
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

/// What a test image is made with beyond the daemon and what the image
/// carries.
#[derive(Debug, Clone, Copy, Default)]
pub struct TestParts<'a> {
    /// For an image whose vault opens at boot, the vault the test opens
    /// instead (Q-170): the operator's under a passphrase of the run's own,
    /// laid over the one the image carries.
    pub shadow: Option<&'a str>,
    /// Whether the daemon, once it has asked every claim, breaks each it can
    /// and asks again (Q-230): `atomos.break` on the command line.
    pub breaking: bool,
    /// Whether what the machine times by is made short, for the long run on
    /// the virtual clock (Q-266): the keyring's periods, by the word on the
    /// command line that has systemd give its units `ATOMOS_PERIODS=short`.
    pub short: bool,
    /// The WLANs the image joins, whose access points the test stands for.
    pub aired: &'a [Aired<'a>],
    /// Whether the test stands in for atomos Setup (M8.24), for an image
    /// whose TPM opens its vault (decision 0258): at the machine's first
    /// start, the passphrase of the test's copy of the vault, handed as the
    /// credential [`SETUP_CREDENTIAL`], sealed to the TPM as Setup stages it
    /// -- the image's signed policy for PCR 11 and PCR 7 by its value -- on
    /// the ESP, and the machine started again, so that `atomos-init` reads
    /// it there and hands it on as it hands on what Setup staged.
    pub setup: bool,
}

/// A file a test lays over the root at boot ([`tested_laying`]): its
/// place, an absolute path of the root's, and what lies there -- a file of
/// a mode, or a link, as a module's units are enabled by one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Laid {
    /// Where it is laid, absolute.
    path: String,
    /// Its mode: a link's is every permission, as a link's always is.
    mode: u32,
    /// What lies there.
    content: Content,
}

impl Laid {
    /// The file `bytes` of `mode`, laid at `path`.
    ///
    /// # Errors
    ///
    /// [`Error::Unplaced`] where `path` is not absolute, or holds a component
    /// that is empty, `.` or `..`.
    pub fn file(path: &str, mode: u32, bytes: Vec<u8>) -> Result<Self, Error> {
        Self::placed(path, mode, Content::File(bytes))
    }

    /// A link at `path` to `target`.
    ///
    /// # Errors
    ///
    /// As [`Laid::file`].
    pub fn link(path: &str, target: &str) -> Result<Self, Error> {
        Self::placed(path, 0o777, Content::Symlink(target.to_owned()))
    }

    /// `content` of `mode` at `path`, a place of the root's.
    fn placed(path: &str, mode: u32, content: Content) -> Result<Self, Error> {
        let unplaced = |why| {
            Err(Error::Unplaced {
                path: path.to_owned(),
                why,
            })
        };
        let Some(relative) = path.strip_prefix('/') else {
            return unplaced("it is not absolute");
        };
        if relative
            .split('/')
            .any(|component| matches!(component, "" | "." | ".."))
        {
            return unplaced("a component of it is empty, `.` or `..`");
        }
        Ok(Self {
            path: path.to_owned(),
            mode,
            content,
        })
    }
}

/// The credential the test hands a machine whose TPM opens its vault, which
/// it stands in for atomos Setup with ([`TestParts::setup`]): the passphrase
/// of the test's copy of the vault.
pub const SETUP_CREDENTIAL: &str = "atomos.test.setup";

/// Whether a test stands in for atomos Setup ([`TestParts::setup`]) for an
/// image whose vault opens `unlock` at boot -- `None` where it opens at none:
/// where its TPM opens it, which Setup seals it to (decision 0258). Decided
/// here once, for `atomos test` and the acceptance tests alike.
#[must_use]
pub fn stands_in_for_setup(unlock: Option<atomos_config::schema::vault::Unlock>) -> bool {
    unlock == Some(atomos_config::schema::vault::Unlock::Tpm)
}

/// What the stand-in for atomos Setup says once the seal is on the ESP, as
/// the machine starts again: the line after which a test lets a reboot it
/// asks for end it again.
pub const SETUP_STAGED: &str = "atomos-test: the vault is staged for its first start, as atomos \
                                Setup stages it, and the machine starts again";

/// Where the test's stand-in for atomos Setup goes, in the test's layer.
const SETUP_UNIT: &str = "/etc/systemd/system/atomos-test-setup.service";

/// The stand-in for atomos Setup ([`setup_stand_in`]) and the link that
/// starts it with `sysinit.target`: what a test's layer adds for it.
fn setup_parts() -> Vec<(String, u32, Content)> {
    vec![
        (
            SETUP_UNIT.to_owned(),
            0o644,
            Content::File(setup_stand_in().into_bytes()),
        ),
        (
            "/etc/systemd/system/sysinit.target.wants/atomos-test-setup.service".to_owned(),
            0o777,
            Content::Symlink(SETUP_UNIT.to_owned()),
        ),
    ]
}

/// The stand-in for atomos Setup ([`TestParts::setup`]): where the ESP keeps
/// no sealed passphrase -- the first start -- it seals the passphrase it is
/// handed exactly as Setup stages it, puts it where Setup puts it, and starts
/// the machine again, as Setup's installation ends: everything after it is
/// the machine's own, as it is after Setup -- `atomos-init` reading the
/// staged seal off the ESP, holding it to its headers and handing it on.
fn setup_stand_in() -> String {
    use atomos_config::schema::vault::{CREDENTIAL, OPEN_UNIT, SEALED, SEALED_DIRECTORY, SEALING};
    format!(
        "[Unit]\n\
         Description=Stand in for atomos Setup: stage the vault's passphrase sealed to the TPM\n\
         DefaultDependencies=no\n\
         After=tpm2.target systemd-tpm2-setup-early.service systemd-tpm2-setup.service \
         systemd-pcrmachine.service systemd-pcrfs-root.service\n\
         Before={OPEN_UNIT} sysinit.target\n\
         ConditionPathExists=!{SEALED}\n\
         # Started again as Setup's installation ends: atomos-init hands the\n\
         # staged seal on at the start after.\n\
         SuccessAction=reboot\n\
         \n\
         [Service]\n\
         # Not left active, so that its success is the end that starts the\n\
         # machine again.\n\
         Type=oneshot\n\
         # The test's own, as every unit of the test's is: a shipped image\n\
         # never carries it.\n\
         Slice={TEST_SLICE}\n\
         ImportCredential={SETUP_CREDENTIAL}\n\
         # Root's, in a PID namespace of its own, as every unit of root's is.\n\
         PrivatePIDs=yes\n\
         StandardOutput=journal+console\n\
         StandardError=journal+console\n\
         ExecStart=/usr/bin/mkdir -p {SEALED_DIRECTORY}\n\
         ExecStart=/usr/bin/systemd-creds encrypt --name={CREDENTIAL} \
         --with-key=tpm2-with-public-key --tpm2-public-key=/run/systemd/tpm2-pcr-public-key.pem \
         --tpm2-public-key-pcrs=11 --tpm2-pcrs=7 ${{CREDENTIALS_DIRECTORY}}/{SETUP_CREDENTIAL} \
         {SEALING}\n\
         ExecStart=/usr/bin/sync -f {SEALING}\n\
         ExecStart=/usr/bin/mv -T {SEALING} {SEALED}\n\
         ExecStart=/usr/bin/sync -f {SEALED}\n\
         ExecStart=/bin/echo '{SETUP_STAGED}'\n\
         \n\
         [Install]\n\
         WantedBy=sysinit.target\n"
    )
}

/// The test daemon a test image is made with, and the files its operator's
/// tests place (roadmap M3.151): laid in the test's layer, below the
/// daemon's own directory, for the daemon to copy into place just before it
/// asks each test.
#[derive(Debug, Clone, Default)]
pub struct Daemon<'a> {
    /// The daemon's program.
    pub program: &'a [u8],
    /// The files its tests place.
    pub fixtures: Vec<Fixture<'a>>,
}

impl<'a> Daemon<'a> {
    /// The daemon `program`, of an image whose tests place no file.
    #[must_use]
    pub fn alone(program: &'a [u8]) -> Self {
        Self {
            program,
            fixtures: Vec::new(),
        }
    }
}

/// A file an operator's test places (roadmap M3.151), as the test's layer
/// carries it: at its path on the machine below
/// [`atomos_test_world::FIXTURES`], with the mode it is placed with. Never in
/// what ships: the build reads no such file, and only a test's layer holds
/// one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fixture<'a> {
    /// The absolute path on the machine it is placed at.
    pub to: &'a str,
    /// The mode it is placed with: the test's, or Git's.
    pub mode: u32,
    /// What it holds.
    pub content: &'a [u8],
}

/// Where each slot's writer of a machine an administrator pushes versions
/// to is told to say what it does on the console as well, which the
/// harness reads: a serial line it cannot log in on.
fn update_said() -> Vec<String> {
    atomos_config::schema::update::SLOTS
        .into_iter()
        .map(|slot| {
            format!(
                "/etc/systemd/system/{}.d/95-atomos-test.conf",
                atomos_config::schema::update::writer(slot)
            )
        })
        .collect()
}

/// A WLAN the image joins, as the test stands for its access point: a
/// simulated radio of the test's own, in a network namespace of its own,
/// beside the radio the machine is given -- both the kernel's
/// `mac80211_hwsim`, which shares one air between them -- bridged to a wire
/// the prober stands on the network at.
#[derive(Clone, Copy)]
pub struct Aired<'a> {
    /// The network, by its name: what the machine's radio is called.
    pub network: &'a str,
    /// The radio the image binds the network to, by its hardware address,
    /// which the machine's simulated one is given; none where it is bound
    /// by its slot or by nothing, and is only named.
    pub port: Option<&'a str>,
    /// The name the access point broadcasts.
    pub ssid: &'a str,
    /// What it lets in with: the passphrase the test's copy of the vault
    /// holds for the network.
    pub passphrase: &'a str,
    /// The hardware address of the card the test gives the machine for the
    /// access point's wire, which the access point takes for its own.
    pub wire: &'a str,
}

impl std::fmt::Debug for Aired<'_> {
    /// Without the passphrase, which is a secret wherever it is printed.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Aired")
            .field("network", &self.network)
            .field("port", &self.port)
            .field("ssid", &self.ssid)
            .field("wire", &self.wire)
            .finish_non_exhaustive()
    }
}

/// Where the test's layer lists the access points the daemon stands for, a
/// line each: the network, the name it broadcasts, the passphrase and the
/// card of its wire, apart by tabs and escaped as the world's fields are.
/// Root's alone: it holds the passphrases.
const TEST_RADIOS: &str = "/usr/lib/atomos/test-radios";

/// The unit that stands the access points up before NetworkManager looks
/// for them.
const RADIOS_UNIT: &str = "/etc/systemd/system/atomos-test-radios.service";

/// The hardware address `mac80211_hwsim` gives its `index`th radio, which
/// is how the test tells its radios apart: the machine's first, the
/// access points' after them.
#[must_use]
pub fn simulated_radio(index: usize) -> String {
    format!(
        "02:00:00:{:02x}:{:02x}:00",
        (index >> 8) & 0xff,
        index & 0xff
    )
}

/// What the test's layer holds for the access points it stands for, by
/// path: the kernel told to load `mac80211_hwsim` with two radios a
/// network, the machine's named for its networks -- and given the hardware
/// address each is bound to -- the list the daemon reads, and the unit that
/// has it stand them up. Nothing where the image joins no WLAN.
fn radios(aired: &[Aired<'_>]) -> Vec<(String, u32, Content)> {
    use std::fmt::Write as _;

    use atomos_test_world::escape;

    if aired.is_empty() {
        return Vec::new();
    }
    let file =
        |path: &str, mode, text: String| (path.to_owned(), mode, Content::File(text.into_bytes()));
    let mut out = vec![
        file(
            "/etc/modules-load.d/atomos-test-radios.conf",
            0o644,
            "# Written by atomos for a test: the simulated radios the test stands for\n\
             # the image's WLANs on.\nmac80211_hwsim\n"
                .to_owned(),
        ),
        file(
            "/etc/modprobe.d/atomos-test-radios.conf",
            0o644,
            format!(
                "# Written by atomos for a test: a radio for each WLAN the machine joins,\n\
                 # and one for its access point.\noptions mac80211_hwsim radios={}\n",
                aired.len() * 2
            ),
        ),
    ];
    let mut listed = String::new();
    for (index, network) in aired.iter().enumerate() {
        let given = network
            .port
            .map_or_default(|port| format!("MACAddressPolicy=none\nMACAddress={port}\n"));
        out.push(file(
            &format!("/etc/systemd/network/05-atomos-test-radio-{index}.link"),
            0o644,
            format!(
                "# Written by atomos for a test: the simulated radio that is the WLAN\n\
                 # {name}'s, ahead of the image's own file for the card it stands for.\n\
                 [Match]\nMACAddress={radio}\n\n[Link]\nName={name}\n{given}",
                name = network.network,
                radio = simulated_radio(index),
            ),
        ));
        let _ = writeln!(
            listed,
            "{}\t{}\t{}\t{}",
            escape(network.network),
            escape(network.ssid),
            escape(network.passphrase),
            escape(network.wire)
        );
    }
    out.push(file(TEST_RADIOS, 0o600, listed));
    out.push(file(
        RADIOS_UNIT,
        0o644,
        format!(
            "[Unit]\n\
             Description=Stand for the access points of the WLANs this image joins\n\
             Documentation=file:///usr/share/doc/atomos/testd.md\n\
             After=systemd-modules-load.service systemd-udevd.service\n\
             Before=NetworkManager.service wpa_supplicant.service\n\
             \n\
             [Service]\n\
             Type=oneshot\n\
             RemainAfterExit=yes\n\
             Slice={TEST_SLICE}\n\
             StandardOutput=journal+console\n\
             StandardError=journal+console\n\
             ExecStart={DAEMON} air {TEST_RADIOS}\n\
             {MACHINE_PIDS}=its access points outlive it and are stopped by their PID\n\
             \n\
             [Install]\n\
             WantedBy=multi-user.target\n"
        ),
    ));
    out.push((
        "/etc/systemd/system/multi-user.target.wants/atomos-test-radios.service".to_owned(),
        0o777,
        Content::Symlink(RADIOS_UNIT.to_owned()),
    ));
    out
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
    rescue: Option<&[u8]>,
    booted: Booted<'_>,
    testable: Testable<'_>,
    policy: &crate::pcr_policy::PolicyKey,
) -> Result<Vec<u8>, Error> {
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
    // Where the init looks for a shell when `atomos.rescue` asks for one.
    if let Some(shell) = rescue {
        archive.add(RESCUE_SHELL, 0o755, Content::File(shell.to_vec()))?;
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
    if let Some(measured) = parts.measurement {
        measurement(&mut archive, measured, rescue.is_some())?;
    }

    let mut initrd = Vec::new();
    archive.write(&mut initrd)?;
    signed_for(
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
        policy,
    )
}

/// A UKI laid out from `stub`: the sections `measured`, in order, the public
/// half of `policy` in `.pcrpkey`, the kernel and initramfs of `booted`, and
/// every image's two profiles (decision 0260): the system's, with PCR 11 as the stub
/// will measure the image started in it signed, in `.pcrsig`, and atomos
/// Setup's, its command line `setup` ([`setup_line`]) and its
/// `os-release` made from the one `measured` carries
/// (without its sort key). Laid out twice,
/// the second time with the signature: `.pcrsig` is the one section the stub
/// does not measure, so what was signed is what the image with it measures
/// (decision 0065). One way for the image a build makes, the test image
/// given a run's own policy ([`with_policy`]), and the UKIs the QEMU tests
/// start.
///
/// # Errors
///
/// [`Error::Uki`] where the stub has no room for the sections, and the
/// [`Error::Policy`] where the policy key cannot give its public half or
/// sign.
pub fn signed_for(
    stub: &[u8],
    measured: &[Payload<'_>],
    (booted, setup): ((&[u8], &[u8]), &[u8]),
    policy: &crate::pcr_policy::PolicyKey,
) -> Result<Vec<u8>, Error> {
    let (linux, initrd) = booted;
    let public = policy.public_pem()?;
    let release = measured
        .iter()
        .find(|payload| payload.section == Section::OsRelease)
        .map(|payload| setup_release(payload.data));
    let setup = setup_sections(release.as_deref(), setup);
    let laid = |signature: Option<&[u8]>| -> Result<Vec<u8>, Error> {
        let mut payloads: Vec<Payload<'_>> = measured
            .iter()
            .map(|payload| Payload {
                section: payload.section,
                data: payload.data,
            })
            .collect();
        payloads.push(Payload {
            section: Section::PcrPublicKey,
            data: &public,
        });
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
    let signature = policy.signed(&laid(None)?)?;
    laid(Some(&signature))
}

/// What a measured image's initramfs carries beyond an unmeasured one's
/// ([`crate::measured`]): the drivers of its share, the first program that
/// mounts it -- a script of the rescue shell's `busybox`, which `rescued`
/// says the initramfs carries -- and what is laid over the root for
/// systemd's units, each of `measurement`.
///
/// # Errors
///
/// [`Error::Missing`] where the initramfs carries no `busybox`, and
/// [`Error::Initramfs`], which the fixed paths here never meet.
fn measurement(
    archive: &mut Initramfs,
    Measurement { drivers, laid_over }: Measurement,
    rescued: bool,
) -> Result<(), Error> {
    if !rescued {
        return Err(Error::Missing {
            what: "rescue shell",
            path: format!("/{RESCUE_SHELL}"),
            remedy: "a measured image's first program is a script of its busybox, and the build \
                     could not have one",
        });
    }
    let names: Vec<&str> = drivers.iter().map(|(name, _)| name.as_str()).collect();
    let first = crate::measured::first_program(&format!("/{RESCUE_SHELL}"), &names);
    archive.add(
        crate::measured::INIT,
        0o755,
        Content::File(first.into_bytes()),
    )?;
    for (name, bytes) in drivers {
        archive.add(
            &format!("{}/{name}", crate::measured::DRIVERS_IN_THE_ARCHIVE),
            0o644,
            Content::File(bytes),
        )?;
    }
    for (path, mode, content) in laid_over {
        archive.add(&format!("{TEST_LAYER}{path}"), mode, content)?;
    }
    Ok(())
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
    let record = crate::measured::RECORD.replace('%', "%%");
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

/// Where the assertion daemon goes in a test image: where a claim's script
/// runs it.
const DAEMON: &str = atomos_config::expectations::reading::TESTD;

/// And the claims it answers: the daemon's own `CLAIMS`.
const CLAIMS: &str = "/usr/lib/atomos/expectations";

/// And the networks the configuration declares, which the prober on the other
/// end of the wires reads (Q-144).
const NETWORKS: &str = "/usr/lib/atomos/networks";

/// And what it expects of the world beyond its way out, which the
/// prober stands for there -- and the files its operator's tests place,
/// which the daemon reads there.
const WORLD: &str = atomos_test_world::WORLD;

/// And how each claim is broken where its kind does not say (Q-230).
const BREAKERS: &str = "/usr/lib/atomos/breakers";

/// The name of the daemon's unit, the one place it is written: every path
/// of the unit -- [`testd_unit`], [`testd_trusts`], its place among what
/// `multi-user.target` wants and its measured drop-in -- is made of it.
const TESTD: &str = "atomos-testd.service";

/// Where a test image lays its own units and their drop-ins: the
/// administrator's directory, as a test's are no part of the image.
const TEST_UNITS: &str = "/etc/systemd/system";

/// The daemon's unit.
fn testd_unit() -> String {
    format!("{TEST_UNITS}/{TESTD}")
}

/// The authority the world's servers are certified by, as a test image
/// keeps it for a program that asks one of them over HTTPS: in a directory
/// of its own, which `SSL_CERT_DIR` names beside the machine's.
const CERTIFICATES_AUTHORITY: &str = "/usr/lib/atomos/test-world/authority.pem";

/// Where the time service's synchronising process is told the authority
/// the world's clock is certified by (decision 0207): a drop-in of the
/// test's over its unit, as for every other program of atomos's that asks
/// the world over TLS -- not the `trust` of its file, so that what the
/// image ships is the same file whether it is tested or not (Q-184).
/// Written wherever the world serves a clock: every machine keeps its clock
/// with the time service, one that serves time to its networks too.
const TIME_TRUSTS: &str = "/etc/systemd/system/atomos-time.service.d/95-atomos-test-world.conf";

/// Where `atomos-dyndns`, asking the world's provider of its domain over
/// TLS -- dyndns2's update and `address_from` over HTTPS, an RFC 2136
/// update over DNS over TLS -- is told the authority that provider is
/// certified by: a drop-in of the test's over its unit (Q-135, Q-169).
const DYNDNS_TRUSTS: &str = "/etc/systemd/system/atomos-dyndns.service.d/95-atomos-test-world.conf";

/// Where the daemon, whose claims ask the pages the project's tests name
/// over HTTPS, is told the authority the world that serves them in a test
/// is certified by (M1.7): a drop-in of the test's over its unit.
fn testd_trusts() -> String {
    format!("{TEST_UNITS}/{TESTD}.d/95-atomos-test-world.conf")
}

/// Where `atomos-feeds`, fetching the DNS threat feeds over HTTPS from
/// the world that serves them in a test, is told the authority that world
/// is certified by (decision 0089): a drop-in of the test's over its unit.
const THREATS_TRUSTS: &str = "/etc/systemd/system/atomos-feeds.service.d/95-atomos-test-world.conf";

/// Where `atomos-node`, shipping the journal to the receiver a test stands
/// at the address the project names (roadmap M7.5), is told the authority
/// the world certifies servers by, as its store would hold any other: a
/// drop-in of the test's over its unit, so that a receiver the world
/// certified is one the shipper's store would take -- and which it refuses,
/// taking the receiver by the project's root alone (decision 0122, item 7).
const TELEMETRY_TRUSTS: &str =
    "/etc/systemd/system/atomos-node-journal.service.d/95-atomos-test-world.conf";

/// Where a test stands the receiver a machine ships its journal to: on the
/// host, which a guest on QEMU's user network reaches at this address.
const RECEIVER_AT: &str = "10.0.2.2";

/// The names the shipper resolves in a test, which its drop-in lays over
/// `/etc/hosts` for its unit alone: the receiver's name, under the
/// project's domain as the project's CA certifies it (Q-365), at
/// [`RECEIVER_AT`] -- the world's resolver of a guest on QEMU's user
/// network is the host's, which knows no name of the project's.
const TELEMETRY_HOSTS: &str = "/usr/lib/atomos/test-world/hosts";

/// Where the resolver a machine that serves a network runs reads a fragment
/// of the test's own, after what atomos wrote: Unbound's.
const RESOLVER: &str = "/etc/unbound/atomos.d/90-atomos-test-world.conf";

/// Where that resolver, asking the world's resolvers over TLS (RFC 7858),
/// is told the authority the world certifies them by: a drop-in of the
/// test's over its unit.
const RESOLVER_TRUSTS: &str = "/etc/systemd/system/unbound.service.d/95-atomos-test-world.conf";

/// What a test image is told of the world, by each program that asks the
/// world for something it signs or certifies: the resolver the machine runs
/// where it serves a network, the key the world's names are signed with
/// (Q-151, Q-169); the time service, for the world's clock (Q-150),
/// beside every authority the machine trusts; `atomos-dyndns`, which asks
/// its domain's provider over TLS alone, for the provider the world stands
/// for (Q-135);
/// `atomos-feeds`, for the DNS threat feeds the world serves (decision
/// 0089); `atomos-node`, as its store would hold another authority than the
/// project's, which it must not take the receiver it ships the journal to
/// by (roadmap M7.5), and the receiver's name, at the host the test stands
/// it on; the daemon, where a claim asks a page the
/// project's tests name, which the world serves (M1.7), or a resolver over
/// TLS; and the resolver, where it asks the world's resolvers over TLS
/// (RFC 7858). OpenSSL, which
/// the program's HTTPS is (Q-237), the page's client, `dig`'s TLS and
/// Unbound's, looks a certificate up there by the hash of its subject, and
/// so finds the authority under that name too.
///
/// Unbound checks a resolver against the one bundle `tls-cert-bundle`
/// names, which `SSL_CERT_DIR` does not reach: told `tls-system-cert`
/// besides, it also asks OpenSSL's default places, where the variable puts
/// the world's authority -- beside the bundle the image's own configuration
/// names, which it still reads, as every other program here trusts the
/// authority beside the machine's.
///
/// Each file a path and what it holds, as the test's layer lays it over
/// the image -- public for the oracles that stand a machine's resolver in
/// the world as a test image does.
///
/// # Errors
///
/// [`Error::World`] where OpenSSL could not make the world's authority.
pub fn trusting_the_world(world: &str) -> Result<Vec<(String, String)>, Error> {
    let authority = crate::world::authority()?;
    let read = atomos_config::expectations::wire::world_read(world).unwrap_or_default();
    let over_tls = read
        .resolvers
        .iter()
        .any(|resolver| resolver.proven.is_some());
    let mut resolver = format!(
        "# Written by atomos for a test: the key of the world the prober serves.\n{}",
        crate::world::ANCHOR
    );
    if over_tls {
        resolver.push_str(
            "    # And the authority the world's resolvers are certified by, which the\n\
             \x20   # unit's SSL_CERT_DIR names beside the machine's own.\n\
             \x20   tls-system-cert: yes\n",
        );
    }
    let mut out = vec![(RESOLVER.to_owned(), resolver)];
    let keeps = read.keeper.is_some();
    let directory = CERTIFICATES_AUTHORITY.trim_end_matches("/authority.pem");
    let trusting = |what: &str| {
        format!(
            "# Written by atomos for a test: the authority {what} is certified by.\n\
             [Service]\nEnvironment=SSL_CERT_DIR=/etc/ssl/certs:{directory}\n"
        )
    };
    if keeps {
        out.push((
            DYNDNS_TRUSTS.to_owned(),
            trusting("the world's provider of the domain"),
        ));
    }
    let asked: Vec<&str> = [
        (!read.pages.is_empty()).then_some("the world that serves the pages the claims ask"),
        over_tls.then_some("each resolver of the world's a claim asks over TLS"),
    ]
    .into_iter()
    .flatten()
    .collect();
    if !asked.is_empty() {
        out.push((testd_trusts(), trusting(&asked.join(", and "))));
    }
    if !read.feeds.is_empty() {
        out.push((
            THREATS_TRUSTS.to_owned(),
            trusting("the world that serves the DNS threat feeds"),
        ));
    }
    let clocked = !read.clocks.is_empty();
    if clocked {
        out.push((TIME_TRUSTS.to_owned(), trusting("the world's clock")));
    }
    if over_tls {
        out.push((
            RESOLVER_TRUSTS.to_owned(),
            trusting("each resolver of the world's it asks over TLS"),
        ));
    }
    let ships = read.telemetry.is_some();
    if let Some(to) = &read.telemetry {
        out.push((
            TELEMETRY_TRUSTS.to_owned(),
            format!(
                "{}BindReadOnlyPaths={TELEMETRY_HOSTS}:/etc/hosts\n",
                trusting("a receiver the shipper refuses")
            ),
        ));
        out.push((
            TELEMETRY_HOSTS.to_owned(),
            format!(
                "# Written by atomos for a test: the receiver of the journal, which the test \
                 stands on the host.\n127.0.0.1\tlocalhost\n{RECEIVER_AT}\t{}\n",
                atomos_config::schema::telemetry::host_of(to)
            ),
        ));
    }
    if keeps || ships || clocked || !asked.is_empty() || !read.feeds.is_empty() {
        out.push((
            format!("{directory}/{}", crate::world::authority_looked_up_as()?),
            authority.clone(),
        ));
        out.push((CERTIFICATES_AUTHORITY.to_owned(), authority));
    }
    Ok(out)
}

/// The profiles of the machine's tunnels a test image lays over the image's,
/// each with the test's own device let in (Q-251): on each network of the
/// machine's own `WireGuard` makes that has room for one and whose profile
/// the build bound, the profile as the image holds it, byte for byte, and
/// the device's group after it -- its key made from the network's name, the
/// same at every run, its address the one the build set aside. What the
/// prober stands on such a network as where it was handed no file of a
/// device whose pair the build made. NetworkManager sets a tunnel's peers
/// from its profile at every start of it, so every start keeps the device,
/// as it keeps every peer the configuration names. Nothing where the
/// machine has no such network.
///
/// # Errors
///
/// [`Error::Device`] where OpenSSL could not make a device's key.
fn the_tests_profiles(world: &str) -> Result<Vec<atomos_settings::File>, Error> {
    let tunnels =
        atomos_config::expectations::wire::world_read(world).map_or_default(|world| world.tunnels);
    let mut out = Vec::new();
    for tunnel in tunnels {
        let (Some(aside), Some(profile)) = (tunnel.aside, tunnel.profile) else {
            continue;
        };
        let pair = crate::material::WireGuardPair::the_tests(&tunnel.network)?;
        out.push(atomos_settings::with_peer(
            &tunnel.network,
            &profile,
            &atomos_settings::Peer::device(pair.public(), &aside),
        ));
    }
    Ok(out)
}

/// A test's parts: the assertion daemon, the claims it answers and its unit
/// -- an archive of their own, which the kernel unpacks beside the image's
/// and `atomos-init` lays over the root before it enters it (Q-184).
///
/// Not a module, and deliberately: this is not part of the system the
/// configuration describes. §5 says a shipped image contains neither this
/// binary nor anything that talks to it, and neither does the root a test
/// boots: it is the one that ships, byte for byte, and what is tested is what
/// ships.
///
/// The unit is written here rather than through the unit module for the same
/// reason, and because the hardening baseline is the wrong thing for it: a
/// checker confined to what the hardening lets it see would be answering a
/// different question from the one it was asked.
///
/// And the test world's trust anchor, for the resolver the machine runs where
/// it serves a network: what it validates in a test is the world the prober
/// serves, signed by the test world's key, which only a test image trusts
/// (Q-151, Q-169). Beside the root's own anchors, which the world the prober
/// stands for does not sign with; a machine that runs no resolver reads no
/// such file, and carries it unread. And the authority the world's clock is certified by, for
/// the time service, beside every authority the machine trusts (Q-150); and
/// the profiles of the machine's tunnels, each letting the test's own device
/// in beside the peers it names (Q-251).
///
/// # Errors
///
/// [`Error::Initramfs`], which the fixed paths here never meet, and
/// [`Error::World`] where OpenSSL could not make the world's authority.
fn test_layer(
    testd: &[u8],
    testable: Testable<'_>,
    (shadow, fixtures, setup): (Option<&str>, &[Fixture<'_>], bool),
    (aired, update, laid): (&[Aired<'_>], bool, &[Laid]),
) -> Result<Initramfs, Error> {
    let unit = format!(
        "[Unit]\n\
         Description=Answer the claims this image was built from\n\
         Documentation=file:///usr/share/doc/atomos/testd.md\n\
         After=multi-user.target\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         RemainAfterExit=yes\n\
         # Apart from every unit of the machine's, as the test's own: what a\n\
         # claim about the machine's processes passes over.\n\
         Slice={TEST_SLICE}\n\
         # On the console as well as in the journal: the harness reads a\n\
         # serial line and cannot log in to ask.\n\
         StandardOutput=journal+console\n\
         StandardError=journal+console\n\
         ExecStart={DAEMON} {CLAIMS}\n\
         {MACHINE_PIDS}=it answers claims about every process of the machine and runs breakers \
         against them\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    );
    let testd_unit = testd_unit();
    let wanted = format!("{TEST_UNITS}/multi-user.target.wants/{TESTD}");
    let mut layer = Initramfs::new();
    for (path, mode, content) in [
        (DAEMON, 0o755, Content::File(testd.to_vec())),
        (
            CLAIMS,
            0o644,
            Content::File(testable.claims.as_bytes().to_vec()),
        ),
        (
            NETWORKS,
            0o644,
            Content::File(testable.networks.as_bytes().to_vec()),
        ),
        (
            WORLD,
            0o644,
            Content::File(testable.world.as_bytes().to_vec()),
        ),
        (
            BREAKERS,
            0o644,
            Content::File(testable.breakers.as_bytes().to_vec()),
        ),
        (testd_unit.as_str(), 0o644, Content::File(unit.into_bytes())),
        (wanted.as_str(), 0o777, Content::Symlink(testd_unit.clone())),
    ] {
        layer.add(&format!("{TEST_LAYER}{path}"), mode, content)?;
    }
    for profile in the_tests_profiles(testable.world)? {
        layer.add(
            &format!("{TEST_LAYER}/{}", profile.path),
            profile.mode,
            Content::File(profile.contents.into_bytes()),
        )?;
    }
    let drop_ins = tests_drop_ins(update, testable.claims);
    for (path, content) in trusting_the_world(testable.world)?
        .into_iter()
        .chain(drop_ins)
    {
        layer.add(
            &format!("{TEST_LAYER}{path}"),
            0o644,
            Content::File(content.into_bytes()),
        )?;
    }
    // Where the image carries its vault: the test's copy of it, under the
    // run's own passphrase, root's alone as the image's own is.
    if let Some(shadow) = shadow {
        layer.add(
            &format!("{TEST_LAYER}{}", atomos_config::schema::vault::CARRIED),
            0o600,
            Content::File(shadow.as_bytes().to_vec()),
        )?;
    }
    let stood_in = if setup { setup_parts() } else { Vec::new() };
    for (path, mode, content) in radios(aired).into_iter().chain(stood_in) {
        layer.add(&format!("{TEST_LAYER}{path}"), mode, content)?;
    }
    // Each once: a file laid twice, or where another part lies, is refused
    // by the archive, never the last one taken.
    for file in laid {
        layer.add(
            &format!("{TEST_LAYER}{}", file.path),
            file.mode,
            file.content.clone(),
        )?;
    }
    fixtures_laid(&mut layer, fixtures)?;
    Ok(layer)
}

/// The test's drop-ins over the image's units, each a path and its text:
/// what the updater says, on the console too, where the test updates
/// (`update`), and the vault opened late where a claim of `claims` asks
/// ([`vault_opened_late`]).
fn tests_drop_ins(update: bool, claims: &str) -> impl Iterator<Item = (String, String)> {
    update_said()
        .into_iter()
        .filter(move |_| update)
        .map(|path| {
            (
                path,
                "# Written by atomos for a test: what the updater says, on the console too.\n\
                 [Service]\nStandardError=journal+console\n"
                    .to_owned(),
            )
        })
        .chain(vault_opened_late(claims))
}

/// Where a test holds the keyring back ([`vault_opened_late`]): a drop-in of
/// the test's over its unit.
const KEYRING_HELD_BACK: &str =
    "/etc/systemd/system/atomos-keyring.service.d/95-atomos-test-world.conf";

/// How long the keyring is held back, in seconds: more than NetworkManager
/// takes from its start to a `PPPoE` session dialled -- a second and a
/// half, the session refused twenty times in it (the QEMU run of
/// 2026-12-25).
const HELD_BACK: u32 = 5;

/// The vault opened late, where a claim of `claims` -- the claims file, a
/// claim's id first on each line -- asks that a `PPPoE` session waits for
/// its password ([`DIALS_WITH_ITS_PASSWORD`]): the keyring's start held
/// back [`HELD_BACK`] seconds by a drop-in of the test's, as a person types
/// the passphrase late, or a hypervisor hands it over late -- so that a
/// session dialled before its password is there is dialled while the
/// vault is shut, and the claim sees the provider refuse it. The image that
/// ships opens its vault as soon as it can.
fn vault_opened_late(claims: &str) -> Option<(String, String)> {
    use atomos_config::expectations::DIALS_WITH_ITS_PASSWORD;
    claims
        .lines()
        .any(|claim| claim.starts_with(DIALS_WITH_ITS_PASSWORD))
        .then(|| {
            (
                KEYRING_HELD_BACK.to_owned(),
                format!(
                    "# Written by atomos for a test: the vault opened late, so that a PPPoE\n\
                     # session dialled before its password is there is seen\n\
                     # ({DIALS_WITH_ITS_PASSWORD}).\n\
                     [Service]\nExecStartPre=/usr/bin/sleep {HELD_BACK}\n"
                ),
            )
        })
}

/// The files the operator's tests place, laid in the test's layer `layer`
/// below the daemon's own directory: copied into place by it just before
/// each test is asked, never laid over the root at boot, where a pool's
/// dataset mounted on the place would hide them. Root's alone, `0700`: no
/// other account reads one before or after its test, or runs one whose mode
/// says it may, from here.
fn fixtures_laid(layer: &mut Initramfs, fixtures: &[Fixture<'_>]) -> Result<(), Error> {
    layer.add(
        &format!("{TEST_LAYER}{}", atomos_test_world::FIXTURES),
        0o700,
        Content::Directory,
    )?;
    for fixture in fixtures {
        layer.add(
            &format!("{TEST_LAYER}{}{}", atomos_test_world::FIXTURES, fixture.to),
            fixture.mode,
            Content::File(fixture.content.to_vec()),
        )?;
    }
    Ok(())
}

/// What `image` carries in `section`. Every section is one each image this
/// atomos builds carries: one without it is no image of this atomos.
fn section_of(image: &[u8], section: Section) -> Result<&[u8], Error> {
    uki::carried(image, section).map_err(|error| match error {
        uki::Error::Missing(word) => Error::Unbuilt(word),
        other => Error::Uki(other),
    })
}

/// The image a test boots, made from the image that ships (Q-184): its stub,
/// its kernel, its root filesystem and everything else it carries, as they
/// are -- but for the command line, the test fitting's, and the test's parts
/// in an archive after the image's own, the test's line among them where
/// the image's archive has its own ([`COMMAND_LINE`]). What the test asks it is what the
/// image carries; the daemon is `testd`, which needs the C library, the GCC
/// runtime the C library itself depends on, and OpenSSL's libraries, which
/// systemd depends on -- and so starts in every image (its `tests/linked.rs`).
///
/// Unsigned: a test image is no machine's, and the signature of the one it
/// was made from covers bytes it no longer has.
///
/// With `parts`, what a test stands in for: a copy of the vault, the access
/// points of the WLANs the image joins, and whether the daemon breaks what it
/// asked.
///
/// # Errors
///
/// [`Error::Uki`] for a file that is not a UKI this project made, and
/// [`Error::Initramfs`], which the fixed paths of a test's parts never meet.
pub fn tested(shipped: &[u8], testd: &Daemon<'_>, parts: TestParts<'_>) -> Result<Vec<u8>, Error> {
    fitted(shipped, testd, parts, false, &[])
}

/// The image a test boots, as [`tested`] makes it, with `laid` laid over
/// the root at boot as every part of the test's is: the files a test
/// stands in with for a part the image does not carry yet -- a module no
/// configuration asks for before its first caller, rendered by that
/// module's own function. `atomos test` lays none: no option and no key of
/// a configuration reaches it.
///
/// # Errors
///
/// As [`tested`]; [`Error::Initramfs`] where a file is laid twice, or where
/// another part of the test's lies.
pub fn tested_laying(
    shipped: &[u8],
    testd: &Daemon<'_>,
    parts: TestParts<'_>,
    laid: &[Laid],
) -> Result<Vec<u8>, Error> {
    fitted(shipped, testd, parts, false, laid)
}

/// The image a test boots, as [`tested`] makes it, of a machine an
/// administrator pushes versions to (decision 0098): each slot's writer
/// saying what it does on the console too, where the harness reads it.
///
/// # Errors
///
/// As [`tested`].
pub fn tested_pushed_to(
    shipped: &[u8],
    testd: &Daemon<'_>,
    parts: TestParts<'_>,
) -> Result<Vec<u8>, Error> {
    fitted(shipped, testd, parts, true, &[])
}

/// [`tested`], taking its updates in a test where `update` says so, with
/// `laid` laid over the root.
fn fitted(
    shipped: &[u8],
    testd: &Daemon<'_>,
    parts: TestParts<'_>,
    update: bool,
    laid: &[Laid],
) -> Result<Vec<u8>, Error> {
    let stub = uki::stub_of(shipped)?;
    let carried = |section: Section| section_of(shipped, section);
    let text = |section: Section| {
        carried(section).and_then(|bytes| {
            std::str::from_utf8(bytes).map_err(|_| {
                Error::Uki(uki::Error::Unreadable(format!(
                    "its {} section is not text",
                    section.word()
                )))
            })
        })
    };
    let cmdline = text(Section::Cmdline)?;
    let cmdline = format!(
        "{}{}{}{TEST_FITTING}",
        cmdline.strip_suffix(VM_CONSOLE).unwrap_or(cmdline),
        if parts.breaking { BREAKING } else { "" },
        if parts.short { SHORT_PERIODS } else { "" }
    );
    let breakers = text(Section::Breakers)?;
    let mut layer = test_layer(
        testd.program,
        Testable {
            claims: text(Section::Claims)?,
            networks: text(Section::Networks)?,
            world: text(Section::World)?,
            breakers,
        },
        (parts.shadow, &testd.fixtures, parts.setup),
        (parts.aired, update, laid),
    )?;
    // The test's line over the image's own, where `atomos-init` reads it:
    // the test image's kernel is given the test's line, and held to it.
    layer.add(
        COMMAND_LINE,
        0o644,
        Content::File(cmdline.as_bytes().to_vec()),
    )?;
    // In the order a build lays them out in: the test image differs from the
    // one it was made from in the command line and the archive after the
    // image's, and nowhere else.
    let mut payloads = Vec::new();
    for section in [
        Section::OsRelease,
        Section::Cmdline,
        Section::Uname,
        Section::Claims,
        Section::Networks,
        Section::World,
        Section::Breakers,
        Section::Linux,
    ] {
        payloads.push(Payload {
            section,
            data: if section == Section::Cmdline {
                cmdline.as_bytes()
            } else {
                carried(section)?
            },
        });
    }
    let (release, line) = (
        setup_release(carried(Section::OsRelease)?),
        setup_line(cmdline.as_bytes()),
    );
    let setup = setup_sections(Some(&release), &line);
    let profiles = profiles(&[], &setup);
    let (mut image, open) = uki::open(&stub, &payloads, Section::Initrd, &profiles)?;
    image.extend_from_slice(carried(Section::Initrd)?);
    layer.write(&mut image)?;
    Ok(open.close(image)?)
}

/// A test image (decision 0065) -- what [`tested`] made, which carries no
/// signed PCR policy -- laid out again with one: the public half of
/// `policy`, a key of the run's own, in `.pcrpkey`, and PCR 11 as the stub
/// will measure the image with it signed, in `.pcrsig`. So the machine a
/// test boots seals to the TPM, and opens again, what a machine seals and
/// opens -- its SSH host key where no vault keeps it -- while nothing a
/// test makes opens what a machine sealed to its own key. Every other
/// section of the base is the image's, byte for byte, in the order a build
/// lays them out in, and the profiles are every image's
/// ([`signed_for`]): atomos Setup's line made from the image's own, as the
/// build makes it, so an image a test laid out without profiles gains
/// them; the same image and key, the same bytes (§13).
///
/// # Errors
///
/// [`Error::Uki`] for a file that is not a UKI this project made,
/// [`Error::Unbuilt`] for one without a section every such image carries,
/// and [`Error::Policy`] where the policy cannot be signed.
pub fn with_policy(image: &[u8], policy: &crate::pcr_policy::PolicyKey) -> Result<Vec<u8>, Error> {
    let measured = [
        Section::OsRelease,
        Section::Cmdline,
        Section::Uname,
        Section::Claims,
        Section::Networks,
        Section::World,
        Section::Breakers,
    ]
    .into_iter()
    .map(|section| {
        Ok(Payload {
            section,
            data: section_of(image, section)?,
        })
    })
    .collect::<Result<Vec<_>, Error>>()?;
    signed_for(
        &uki::stub_of(image)?,
        &measured,
        (
            (
                section_of(image, Section::Linux)?,
                section_of(image, Section::Initrd)?,
            ),
            &setup_line(section_of(image, Section::Cmdline)?),
        ),
        policy,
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
        // The tree's own order, which is by name: deterministic, and the
        // order Debian's hook concatenates in.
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
                remedy: "the `kernel` module installs intel-microcode and amd64-microcode on a \
                         real machine of a project that consents to what is proprietary, so such \
                         an image without them is one in which that step did not run",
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
/// of dm-verity's hash the kernel's modules declare (roadmap M15.87) --
/// each with what it needs and what its soft dependency loads around it,
/// as `modprobe` would load it (decision 0061, roadmap M15.71).
///
/// # Errors
///
/// [`Error::Undriven`] for a module `atomos-init` declares that the kernel
/// has neither as a module nor built in, and [`Error::Missing`] for a
/// module `modules.dep` names that the image does not hold.
fn initramfs_modules(
    rootfs: &Rootfs,
    tree: &Tree,
    version: &str,
) -> Result<Vec<(String, Vec<u8>)>, Error> {
    use atomos_kernel_modules::{aliases, dependencies, soft};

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
    let carried = tree.restricted(&tree.carried(root_modules));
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
    use std::collections::BTreeMap;

    use atomos_modulekit::rootfs::{Content, Entry};

    use super::{
        Aired, Booted, KEYRING_HELD_BACK, Rootfs, SCREEN_COMMAND_LINE, cmdline, directory,
        followed, needed, setup_release, stands_in_for_setup, tests_drop_ins, update_said,
    };

    /// Verifies: REQ-IMAGE-4. Technique: partition. Oracle: specification.
    /// A program reached by a link searches its `$ORIGIN` where it really is,
    /// as the kernel names it to the loader (`/proc/self/exe`), and a program
    /// the image does not hold where it is laid. Held to: glibc's
    /// `_dl_get_origin`.
    #[test]
    fn a_program_s_origin_is_where_it_really_is() {
        use atomos_modulekit::rootfs::Rootfs;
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
            Err(atomos_image::elf::Unmet::Library { library, .. }) if library == "libapp.so"
        ));
    }

    #[test]
    fn a_machine_with_a_screen_keeps_the_firmware_s_logo_by_its_command_line() {
        // Decision 0269: a desktop's line maps no virtual console to a
        // framebuffer, so that the firmware's logo stays on the screen until
        // the compositor takes it; a machine with no session on a screen
        // keeps its consoles, as a rack's or a router's must for its
        // operator. Nothing else of the line differs.
        let words = |screen: bool| -> Vec<String> {
            let booted = Booted {
                virtual_machine: false,
                screen,
                verity: "roothash=0",
            };
            cmdline(booted, false)
                .split(' ')
                .map(str::to_owned)
                .collect()
        };
        let (seen, unseen) = (words(true), words(false));
        for word in SCREEN_COMMAND_LINE {
            assert!(seen.iter().any(|said| said == word), "{word}: {seen:?}");
        }
        let rest: Vec<String> = seen
            .into_iter()
            .filter(|said| !SCREEN_COMMAND_LINE.contains(&said.as_str()))
            .collect();
        assert_eq!(rest, unseen);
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
                b"NAME=\"atomos\"\nIMAGE_ID=gw\nIMAGE_VERSION=20261101T0000Z\n",
                0o644,
            )
            .expect("written");
        let declaration = format!("ATOMOS_DECLARATION_SHA256={}", "ab".repeat(32));
        super::stated(&mut rootfs, "20261223T0640Z", Some(&declaration)).expect("stated");
        let said = |rootfs: &atomos_modulekit::rootfs::Rootfs| {
            String::from_utf8_lossy(rootfs.read(super::OS_RELEASE).expect("there")).into_owned()
        };
        assert_eq!(
            said(&rootfs),
            format!("NAME=\"atomos\"\nIMAGE_ID=gw\nIMAGE_VERSION=20261223T0640Z\n{declaration}\n")
        );
        // Stated again, as a build from a later state does: the version its
        // own, and no declaration of another build's where it states none.
        super::stated(&mut rootfs, "20261224T0000Z", None).expect("stated");
        assert_eq!(
            said(&rootfs),
            "NAME=\"atomos\"\nIMAGE_ID=gw\nIMAGE_VERSION=20261224T0000Z\n"
        );
        // The field the writer reads the digest from, one name.
        assert_eq!(super::DECLARATION, atomos_brake::declaration::FIELD);
    }

    #[test]
    fn what_is_shown_for_debugging_says_no_secret() {
        let aired = Aired {
            network: "office",
            port: Some("02:00:00:00:00:01"),
            ssid: "atomos",
            passphrase: "the network's passphrase",
            wire: "02:00:00:00:00:02",
        };
        let shown = format!("{aired:?}");
        assert_eq!(
            shown,
            "Aired { network: \"office\", port: Some(\"02:00:00:00:00:01\"), ssid: \"atomos\", \
             wire: \"02:00:00:00:00:02\", .. }"
        );
    }

    fn link(target: &str) -> Entry {
        Entry {
            content: Content::Symlink(target.to_owned()),
            ..Entry::file(Vec::new(), 0o777)
        }
    }

    /// An image's entries as a layer could leave them, unchecked.
    fn entries(listed: &[(&str, Entry)]) -> BTreeMap<String, Entry> {
        listed
            .iter()
            .map(|(path, entry)| ((*path).to_owned(), entry.clone()))
            .collect()
    }

    #[test]
    fn a_file_is_followed_through_links_dots_and_a_second_name_and_no_further() {
        let image = entries(&[
            ("lib64", link("usr/lib64")),
            ("usr", Entry::directory(0o755)),
            ("usr/lib64", Entry::directory(0o755)),
            (
                "usr/lib64/ld.so",
                Entry::file(b"the loader".to_vec(), 0o755),
            ),
            (
                "usr/lib64/ld-again.so",
                Entry {
                    content: Content::HardLink("usr/lib64/ld.so".to_owned()),
                    ..Entry::file(Vec::new(), 0o755)
                },
            ),
            (
                "usr/lib64/to-a-directory",
                Entry {
                    content: Content::HardLink("usr".to_owned()),
                    ..Entry::file(Vec::new(), 0o755)
                },
            ),
            ("loop", link("loop")),
        ]);
        let found = |path: &str| {
            followed(&image, path).map(|(at, bytes, links)| (at, bytes.to_vec(), links))
        };
        let loader = (
            "usr/lib64/ld.so".to_owned(),
            b"the loader".to_vec(),
            vec![("lib64".to_owned(), "usr/lib64".to_owned())],
        );
        assert_eq!(found("/lib64/ld.so"), Some(loader.clone()));
        assert_eq!(found("/lib64/./../lib64/ld.so"), Some(loader));
        // By its second name, at that name, its bytes the first one's.
        assert_eq!(
            found("/usr/lib64/ld-again.so"),
            Some((
                "usr/lib64/ld-again.so".to_owned(),
                b"the loader".to_vec(),
                Vec::new()
            ))
        );
        // A second name for what is no file; a name below a file; a
        // directory, by name or by dots; the root; a link to itself, which
        // the kernel gives up on.
        for nothing in [
            "/usr/lib64/to-a-directory",
            "/usr/lib64/ld.so/more",
            "/usr/lib64",
            "/",
            "/usr/..",
            "/usr/lib64/.",
            "/loop",
        ] {
            assert_eq!(found(nothing), None, "{nothing}");
        }
        // A directory, through a link and dots, is where its path ends.
        for (path, at) in [
            ("/usr/lib64/.", "usr/lib64"),
            ("/lib64/..", "usr"),
            ("/lib64", "usr/lib64"),
            ("/", ""),
        ] {
            assert_eq!(directory(&image, path).as_deref(), Some(at), "{path}");
        }
        assert_eq!(directory(&image, "/usr/lib64/ld.so"), None);
    }

    #[test]
    fn the_daemon_s_unit_and_its_drop_ins_are_made_of_its_one_name() {
        assert_eq!(
            super::testd_unit(),
            "/etc/systemd/system/atomos-testd.service"
        );
        assert_eq!(
            super::testd_trusts(),
            "/etc/systemd/system/atomos-testd.service.d/95-atomos-test-world.conf"
        );
    }

    #[test]
    fn setup_s_release_has_no_sort_key_and_adds_nothing_to_the_image_s() {
        // systemd-boot sorts an entry without a sort key -- IMAGE_ID=,
        // else ID= -- after every entry with one, so Setup's never comes
        // before a system's; the rest of the image's release stays, its
        // name the menu shows Setup's entry by.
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
        }
    }

    #[test]
    fn a_test_stands_in_for_setup_where_the_tpm_opens_the_vault_alone() {
        use atomos_config::schema::vault::Unlock;
        assert!(stands_in_for_setup(Some(Unlock::Tpm)));
        for unlock in [Some(Unlock::Hypervisor), Some(Unlock::Passphrase), None] {
            assert!(!stands_in_for_setup(unlock), "{unlock:?}");
        }
    }

    #[test]
    fn a_test_image_holds_its_keyring_back_only_where_a_session_waits_for_its_password() {
        // The claim that a PPPoE session dials with its password holds the
        // keyring back five seconds by a drop-in, so that the vault opens
        // late; a test without that claim keeps the keyring's start as the
        // image has it, and the updater's drop-ins come only where the test
        // updates.
        let dials = format!(
            "time:set\t2\n{}external\t3\n",
            atomos_config::expectations::DIALS_WITH_ITS_PASSWORD
        );
        let held: Vec<(String, String)> = tests_drop_ins(false, &dials).collect();
        assert_eq!(held.len(), 1, "{held:?}");
        assert_eq!(held[0].0, KEYRING_HELD_BACK);
        assert!(
            held[0]
                .1
                .ends_with("[Service]\nExecStartPre=/usr/bin/sleep 5\n"),
            "{}",
            held[0].1
        );
        assert!(
            tests_drop_ins(false, "networks:pppoe_user/external\t3\n")
                .next()
                .is_none()
        );
        let updated: Vec<String> = tests_drop_ins(true, "").map(|(path, _)| path).collect();
        assert_eq!(updated, update_said());
    }

    /// An image's units: `(path, contents)`, each a file of root's.
    fn image(units: &[(&str, &str)]) -> Rootfs {
        let mut image = Rootfs::new();
        for (path, contents) in units {
            image
                .put(path, Entry::file(*contents, 0o644))
                .expect("a unit's path");
        }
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

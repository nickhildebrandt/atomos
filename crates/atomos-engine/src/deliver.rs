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

use atomos_config::expectations::{CRASH_STORE, KERNEL_COMMAND_LINE};
use atomos_image::initramfs::{self, Content, Initramfs};
use atomos_image::uki::{self, Payload, Profile, Section};
use atomos_modulekit::rootfs::Rootfs;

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

/// atomos Setup's `os-release`, the `.osrel` of its profile: the image's
/// own, `release`, without the fields systemd-boot takes an entry's sort
/// key from -- `IMAGE_ID=`, else `ID=` -- and named `atomos` where it names
/// nothing by `PRETTY_NAME=` or `NAME=`, as an entry needs a name.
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
    let key = |line: &[u8]| -> Vec<u8> {
        line.split(|byte| *byte == b'=')
            .next()
            .unwrap_or_default()
            .trim_ascii()
            .to_vec()
    };
    let lines: Vec<&[u8]> = release
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.trim_ascii().is_empty())
        .collect();
    let mut said = Vec::new();
    for line in &lines {
        if !matches!(key(line).as_slice(), b"IMAGE_ID" | b"ID") {
            said.extend_from_slice(line);
            said.push(b'\n');
        }
    }
    if !lines
        .iter()
        .any(|line| matches!(key(line).as_slice(), b"PRETTY_NAME" | b"NAME"))
    {
        said.extend_from_slice(b"NAME=atomos\n");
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

/// Where `atomos-init` looks for drivers.
const DRIVERS_IN_THE_ARCHIVE: &str = "modules";

/// Where `atomos-init` finds the drivers for the disks the system's slot may
/// be on, and for dm-verity, with their `modules.dep` and `modules.alias`:
/// its `boot::DISK_DRIVERS` (decision 0061).
pub const DISK_DRIVERS: &str = "modules/disks";

/// The kernel's modules a disk is found and the verified root read with,
/// by where they sit below the kernel's module directory: every storage
/// controller a machine boots from -- SATA, `NVMe`, SCSI disks, USB storage
/// and its host controllers, virtio, SD and eMMC -- dm-verity, the kernel's
/// hash for programs, which `atomos-init` tells the slot holding the system
/// by its verity partition's top block with, and the EFI variables, which
/// say the entry systemd-boot started and so the version. What each needs
/// comes with it, as `modules.dep` says.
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
    "kernel/drivers/md/dm-verity.",
    "kernel/crypto/af_alg.",
    "kernel/crypto/algif_hash.",
    "kernel/fs/efivarfs/",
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
/// What follows it hardens the kernel ([`KERNEL_COMMAND_LINE`]): the two that
/// decide which modules may load (§12) -- module loading stays open, because
/// hot-plug has to work, and only a **signed** module loads; Debian signs
/// every module it builds -- and what the Kernel Self-Protection Project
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

/// Where a virtual machine's console is: the screen, if the hypervisor gives
/// it one, and the serial line, which is where a pipeline reads it (§14a). The
/// last one named is the one the kernel calls `/dev/console`, so what systemd
/// says goes to the serial line. The end of a virtual machine's command
/// line, which a test image's leaves off for the console it names itself
/// (`atomos_test_image::fitting::Fitting::Console`).
pub const VM_CONSOLE: &str = " console=tty0 console=ttyS0";

/// The vault an image carries, and the program that opens it at boot and
/// holds it (Q-115): both from outside the configuration -- the vault is the
/// file beside it, the keyring a program this project ships.
#[derive(Clone, Copy)]
pub struct Vaulted<'a> {
    /// The keyring: linked against the image's own libraries, as every
    /// program atomos ships is (decision 0039).
    pub keyring: &'a [u8],
    /// `atomos-dyndns`, for a configuration that keeps its domain (Q-135),
    /// which comes with the vault because the keyring gives it its secret.
    pub dyndns: Option<&'a [u8]>,
    /// `atomos-node`, for a configuration that ships its journal (roadmap
    /// M7.5), which comes with the vault because the keyring gives it the
    /// machine's certificate.
    pub node: Option<&'a [u8]>,
    /// The vault as it was written: every entry sealed, and only the names in
    /// the clear (decision 0012).
    pub vault: &'a str,
}

impl std::fmt::Debug for Vaulted<'_> {
    /// By size: the keyring's bytes say nothing to a person, and the vault's
    /// names are its own business.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Vaulted")
            .field("keyring", &format_args!("{} bytes", self.keyring.len()))
            .field(
                "dyndns",
                &format_args!("{} bytes", self.dyndns.map_or(0, <[u8]>::len)),
            )
            .field(
                "node",
                &format_args!("{} bytes", self.node.map_or(0, <[u8]>::len)),
            )
            .field("vault", &format_args!("{} bytes", self.vault.len()))
            .finish()
    }
}

/// The command line an image boots with, on hardware that is real or
/// virtual, naming its system in its slot by its verity (decision 0061):
/// `verity`, the root hash and how the system is read
/// ([`atomos_image::verity::Verity::cmdline`]) -- signed with the UKI, so
/// that Secure Boot covers every byte of the system.
///
/// A measured image's ([`crate::measured`]) starts its first program before
/// `atomos-init` ([`crate::measured::PARAMETER`]): before the parameters a
/// test's line takes away ([`VM_CONSOLE`]) and adds, so that its test image
/// carries it too.
fn cmdline(virtual_machine: bool, verity: &str, measured: bool) -> String {
    let mut line = UPPER_SIZE.to_owned();
    for word in KERNEL_COMMAND_LINE {
        line.push(' ');
        line.push_str(word);
    }
    line.push(' ');
    line.push_str(CRASH_STORE_PARAMETER);
    line.push_str(CRASH_STORE);
    line.push(' ');
    line.push_str(verity);
    if measured {
        line.push_str(crate::measured::PARAMETER);
    }
    line.push_str(NO_AUTOMATIC_MOUNTS);
    if virtual_machine {
        line.push_str(VM_CONSOLE);
    }
    line
}

/// The drivers this system cannot start without, and what the kernel calls
/// each of them in its own configuration: squashfs and the overlay.
///
/// A driver may be built into the kernel rather than beside it, and then there
/// is no file and nothing to carry. What must never happen is the third case —
/// neither built in nor available — and that is what asking the configuration
/// is for.
const REQUIRED: &[(&str, &str)] = &[
    ("squashfs", "CONFIG_SQUASHFS"),
    ("overlay", "CONFIG_OVERLAY_FS"),
];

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

    /// A program atomos puts into the image is not one this machine runs.
    #[error("{program} is not usable: {why}")]
    Unusable {
        /// Which program.
        program: &'static str,
        /// What is wrong with it.
        why: atomos_image::elf::Error,
    },

    /// A program atomos puts into the image needs a library the image does
    /// not have.
    #[error(
        "{program} needs {library}, and the image has none: the package it comes in is \
         installed by the module that puts {program} into the image, and Debian's root has \
         the C library's -- an image without it is one something took files out of"
    )]
    Library {
        /// Which program.
        program: &'static str,
        /// The library, or the loader, by the name the program gives it.
        library: String,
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
    /// The driver modules, as they will be named in the archive.
    drivers: Vec<(String, Vec<u8>)>,
    /// The drivers for the disks and for dm-verity, by their paths below
    /// [`DISK_DRIVERS`], with the `modules.dep` and `modules.alias` of them.
    disks: Vec<(String, Vec<u8>)>,
    /// What the image says it is.
    os_release: Vec<u8>,
    /// Each vendor's microcode, as the early loader names it.
    microcode: Vec<(&'static str, Vec<u8>)>,
    /// What `atomos-init` needs to start, as the image holds it.
    init_needs: Vec<(String, Content)>,
    /// For a measured image -- one whose `atomos-init` keeps LLVM's
    /// coverage counters ([`crate::measured`]) -- the drivers of its share,
    /// by their files' names, in the order they load in; none for any
    /// other.
    measurement: Vec<(String, Vec<u8>)>,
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

    let mut drivers = Vec::new();
    for (driver, setting) in REQUIRED {
        match settings.get(*setting).map(String::as_str) {
            // Built into the kernel: there is no file, and nothing to carry.
            Some("y") => {}
            Some("m") => drivers.push(module(rootfs, version, driver)?),
            other => {
                return Err(Error::Kernelless {
                    need: "mount its own root filesystem",
                    setting: (*setting).to_owned(),
                    found: other.unwrap_or("not set").to_owned(),
                    version: version.clone(),
                });
            }
        }
    }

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
        drivers,
        disks: disk_drivers(rootfs, version)?,
        microcode: if microcode {
            early_microcode(rootfs)?
        } else {
            Vec::new()
        },
        init_needs: needs(rootfs, init, "atomos-init")?,
        measurement: measurement_drivers(
            rootfs,
            version,
            atomos_image::elf::measured(init).map_err(|why| Error::Unusable {
                program: "atomos-init",
                why,
            })?,
        )?,
    })
}

/// The drivers of a measured image's share ([`crate::measured::DRIVERS`]),
/// by their files' names, in the order they load in, taken out of the image
/// as `modules.dep` names them: where the `init` is `measured` -- keeps
/// LLVM's coverage counters ([`atomos_image::elf::measured`]) --, and none
/// where it is not, as no `atomos-init` that ships is.
///
/// # Errors
///
/// [`Error::Missing`] for a kernel without `modules.dep` or a driver.
fn measurement_drivers(
    rootfs: &Rootfs,
    version: &str,
    measured: bool,
) -> Result<Vec<(String, Vec<u8>)>, Error> {
    if !measured {
        return Ok(Vec::new());
    }
    let under = format!("/{MODULES}{version}/");
    let dependencies = read(
        rootfs,
        &format!("{under}modules.dep"),
        "list of the kernel's modules",
        "a measured image loads the drivers of its share in the order it names them, and depmod \
         did not run for this kernel",
    )?;
    crate::measured::ordered(&String::from_utf8_lossy(dependencies))?
        .into_iter()
        .map(|path| {
            let bytes = read(
                rootfs,
                &format!("{under}{path}"),
                "driver file",
                "modules.dep names it, and the image does not hold it: depmod ran for other files",
            )?;
            let name = path.rsplit('/').next().unwrap_or(&path).to_owned();
            Ok((name, bytes.to_vec()))
        })
        .collect()
}

/// Where Debian's loader looks for a library a program names, with no cache
/// of its own to ask -- which the initramfs has none of -- in the order it
/// looks: the multiarch directories first (Debian's glibc).
const LIBRARIES: &[&str] = &[
    "usr/lib/x86_64-linux-gnu",
    "lib/x86_64-linux-gnu",
    "usr/lib",
    "lib",
];

/// What `program` needs to be started, out of `rootfs`: its loader and every
/// library it names, and every library those name, each at the path the image
/// holds it at -- with the links on the way there, so that the loader's own
/// path and the directories it searches resolve in the initramfs as they do in
/// the image.
///
/// # Errors
///
/// [`Error::Unusable`] for a file that is not a program this machine runs,
/// and [`Error::Library`] for a library the image does not have.
pub fn needs(
    rootfs: &Rootfs,
    program: &[u8],
    name: &'static str,
) -> Result<Vec<(String, Content)>, Error> {
    needed(rootfs, program).map_err(|unmet| match unmet {
        Unmet::Unusable(why) => Error::Unusable { program: name, why },
        Unmet::Library(library) => Error::Library {
            program: name,
            library,
        },
    })
}

/// Why a program cannot be started out of a tree: what [`needed`] answers,
/// for its caller to say of the tree it asked about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Unmet {
    /// It is not a program this machine runs.
    Unusable(atomos_image::elf::Error),
    /// A library it needs, by the name it gives it, is not in the tree.
    Library(String),
}

/// [`needs`], saying of a program that cannot be started only why.
pub(crate) fn needed(rootfs: &Rootfs, program: &[u8]) -> Result<Vec<(String, Content)>, Unmet> {
    let entries = rootfs.entries();
    let read = atomos_image::elf::read(program).map_err(Unmet::Unusable)?;
    let mut out: BTreeMap<String, Content> = BTreeMap::new();
    // In the order the loader meets them: itself first, then what the program
    // names, then what those name.
    let mut wanted: std::collections::VecDeque<String> = read.interpreter.into_iter().collect();
    wanted.extend(read.needed);
    let mut seen = std::collections::BTreeSet::new();
    while let Some(library) = wanted.pop_front() {
        if !seen.insert(library.clone()) {
            continue;
        }
        let found = if library.starts_with('/') {
            followed(entries, &library)
        } else {
            LIBRARIES
                .iter()
                .find_map(|directory| followed(entries, &format!("/{directory}/{library}")))
        };
        let Some((path, bytes, links)) = found else {
            return Err(Unmet::Library(library));
        };
        for (link, target) in links {
            out.insert(link, Content::Symlink(target));
        }
        // A library names what it needs as a program does; the loader itself
        // names nothing.
        if let Ok(more) = atomos_image::elf::read(bytes) {
            wanted.extend(more.needed);
        }
        out.insert(path, Content::File(bytes.to_vec()));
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

/// Whether the image has what `program` needs to start: the same question
/// [`needs`] answers, for a program that runs in the image itself.
///
/// # Errors
///
/// As [`needs`].
pub fn loadable(rootfs: &Rootfs, program: &[u8], name: &'static str) -> Result<(), Error> {
    needs(rootfs, program, name).map(|_| ())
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
                hops -= 1;
                if hops == 0 {
                    return None;
                }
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
            Is::Directory => {}
            Is::File(bytes) if left.is_empty() => return Some((here, bytes, links)),
            Is::HardLink(target) if left.is_empty() => match &entries.get(target)?.content {
                Is::File(bytes) => return Some((here, bytes, links)),
                _ => return None,
            },
            _ => return None,
        }
    }
    None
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
    rescue: Option<&[u8]>,
    (virtual_machine, verity): (bool, &str),
    testable: Testable<'_>,
    policy: &crate::pcr_policy::PolicyKey,
) -> Result<Vec<u8>, Error> {
    let measured = !parts.measurement.is_empty();
    let cmdline = cmdline(virtual_machine, verity, measured);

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
    for (name, bytes) in parts.drivers {
        archive.add(
            &format!("{DRIVERS_IN_THE_ARCHIVE}/{name}"),
            0o644,
            Content::File(bytes),
        )?;
    }
    for (path, bytes) in parts.disks {
        archive.add(
            &format!("{DISK_DRIVERS}/{path}"),
            0o644,
            Content::File(bytes),
        )?;
    }
    if measured {
        measurement(&mut archive, parts.measurement, rescue.is_some())?;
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

/// A UKI laid out from `stub`: the sections `measured`, in order, the public
/// half of `policy` in `.pcrpkey` where there is one, the kernel and
/// initramfs of `booted`, and every image's two profiles (decision 0260):
/// the system's, with PCR 11 as the stub will measure the image started in
/// it signed with `policy`, in `.pcrsig`, and atomos Setup's, its command
/// line `setup` ([`setup_line`]) and its `os-release` made from the one
/// `measured` carries (without its sort key). With a policy, laid out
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

/// What a measured image's initramfs carries beyond an unmeasured one's
/// ([`crate::measured`]): the drivers of its share, `drivers`, the first
/// program that mounts it -- a script of the rescue shell's `busybox`,
/// which `rescued` says the initramfs carries -- and what is laid over the
/// root for systemd's units.
///
/// # Errors
///
/// [`Error::Missing`] where the initramfs carries no `busybox`, and
/// [`Error::Initramfs`], which the fixed paths here never meet.
fn measurement(
    archive: &mut Initramfs,
    drivers: Vec<(String, Vec<u8>)>,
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
    for (path, mode, content) in measurement_laid_over() {
        archive.add(&format!("{TEST_LAYER}{path}"), mode, content)?;
    }
    Ok(())
}

/// What a measured image lays over its root for systemd (roadmap M0.101,
/// [`crate::measured`]), each by its path
/// in the root, its mode and its content: the share's mount unit and its
/// place among the local file systems, and the drop-in of every atomos
/// unit, system and user. Each where the image's own units are, under
/// `/usr/lib/systemd`, not the administrator's `/etc`: a measured image is
/// the image built to count, and a judgment that trusts the image's tree
/// alone -- the compositor's of the portal's unit, its fragment and every
/// drop-in under `/usr` (decision 0219 point 3) -- judges its units as it
/// judges a shipped image's.
fn measurement_laid_over() -> Vec<(String, u32, Content)> {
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
    let told = |sandboxed: &str| {
        format!(
            "# Where a measured machine's programs keep their counters (atomos, roadmap \
             M0.101).\n\
             [Unit]\n\
             After={mount_unit}\n\
             \n\
             [Service]\n\
             Environment=LLVM_PROFILE_FILE={in_the_system}/{record}\n\
             {sandboxed}"
        )
    };
    let unit = format!("{MEASURED_SYSTEM_UNITS}/{mount_unit}");
    vec![
        (unit.clone(), 0o644, Content::File(mount.into_bytes())),
        (
            format!("{MEASURED_SYSTEM_UNITS}/local-fs.target.wants/{mount_unit}"),
            0o777,
            Content::Symlink(unit),
        ),
        (
            format!("{MEASURED_SYSTEM_UNITS}/atomos-.service.d/atomos-measurement.conf"),
            0o644,
            Content::File(told(&format!("ReadWritePaths=-{in_the_system}\n")).into_bytes()),
        ),
        // A user unit is told the record alone: opening the share to a
        // sandbox of its own would ask for a user namespace a user unit
        // that has none may not get, and the share is open to every user
        // (mode 1777).
        (
            format!("{MEASURED_USER_UNITS}/atomos-.service.d/atomos-measurement.conf"),
            0o644,
            Content::File(told("").into_bytes()),
        ),
    ]
}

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

/// The drivers for the disks and for dm-verity ([`FOR_THE_DISKS`]) and what
/// they need, by their paths below the kernel's module directory, and the
/// lines of `modules.dep` and `modules.alias` that name them -- what
/// `atomos-init` finds the system's slot and reads it with (decision 0061).
/// None of a kernel `depmod` never ran for, which says nothing of what its
/// modules need.
fn disk_drivers(rootfs: &Rootfs, version: &str) -> Result<Vec<(String, Vec<u8>)>, Error> {
    let under = format!("/{MODULES}{version}/");
    let Some(dependencies) = rootfs.read(&format!("{under}modules.dep")) else {
        return Ok(Vec::new());
    };
    let dependencies = String::from_utf8_lossy(dependencies);
    let mut chosen = std::collections::BTreeSet::new();
    let mut lines = String::new();
    for line in dependencies.lines() {
        let Some((path, needs)) = line.split_once(':') else {
            continue;
        };
        if FOR_THE_DISKS.iter().any(|prefix| path.starts_with(prefix)) {
            chosen.insert(path.trim().to_owned());
            chosen.extend(needs.split_whitespace().map(str::to_owned));
        }
    }
    for line in dependencies.lines() {
        if line
            .split_once(':')
            .is_some_and(|(path, _)| chosen.contains(path.trim()))
        {
            lines.push_str(line);
            lines.push('\n');
        }
    }
    // A module's name, as `modules.alias` writes it: its file's, without
    // the ending, a hyphen an underscore.
    let module_of = |path: &str| {
        let file = path.rsplit('/').next().unwrap_or(path);
        file.split('.').next().unwrap_or(file).replace('-', "_")
    };
    let modules: std::collections::BTreeSet<String> =
        chosen.iter().map(|path| module_of(path)).collect();
    let mut aliases = String::new();
    let known = rootfs
        .read(&format!("{under}modules.alias"))
        .map_or_else(Default::default, String::from_utf8_lossy);
    for line in known.lines().filter(|line| {
        line.split_whitespace()
            .nth(2)
            .is_some_and(|module| modules.contains(&module.replace('-', "_")))
    }) {
        aliases.push_str(line);
        aliases.push('\n');
    }
    let mut out = Vec::with_capacity(chosen.len() + 2);
    for path in chosen {
        let bytes = read(
            rootfs,
            &format!("{under}{path}"),
            "driver file",
            "modules.dep names it, and the image does not hold it: depmod ran for other files",
        )?
        .to_vec();
        out.push((path, bytes));
    }
    out.push(("modules.dep".to_owned(), lines.into_bytes()));
    out.push(("modules.alias".to_owned(), aliases.into_bytes()));
    Ok(out)
}

/// One driver module, by name, wherever in the kernel's tree it lives.
///
/// Searched rather than looked up at a fixed path: which directory a driver
/// sits in is the kernel's business and has changed between versions, and the
/// name is what both this and `atomos-init` know it by.
fn module(rootfs: &Rootfs, version: &str, driver: &str) -> Result<(String, Vec<u8>), Error> {
    let under = format!("{MODULES}{version}/");
    let wanted = format!("{driver}.ko");

    let found = rootfs.entries().keys().find(|path| {
        path.starts_with(&under)
            && path
                .rsplit('/')
                .next()
                .is_some_and(|name| name == wanted || name.starts_with(&format!("{wanted}.")))
    });

    let Some(path) = found else {
        return Err(Error::Missing {
            what: "driver",
            path: format!("{under}**/{wanted}*"),
            remedy: "the kernel says this driver is a module, and the module is not in the image",
        });
    };
    let name = path.rsplit('/').next().unwrap_or(path).to_owned();
    let bytes = read(
        rootfs,
        &format!("/{path}"),
        "driver file",
        "it is there as a link or as a second name for another file, and the initramfs carries \
         the module's own bytes",
    )?
    .to_vec();
    Ok((name, bytes))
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

    use super::{Vaulted, followed, setup_release};

    #[test]
    fn what_is_shown_for_debugging_says_no_secret() {
        let vaulted = Vaulted {
            keyring: &[0; 3],
            dyndns: None,
            node: Some(&[0; 5]),
            vault: "web-password: sealed",
        };
        assert_eq!(
            format!("{vaulted:?}"),
            "Vaulted { keyring: 3 bytes, dyndns: 0 bytes, node: 5 bytes, vault: 20 bytes }"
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
        // directory; a link to itself, which the kernel gives up on.
        for nothing in [
            "/usr/lib64/to-a-directory",
            "/usr/lib64/ld.so/more",
            "/usr/lib64",
            "/loop",
        ] {
            assert_eq!(found(nothing), None, "{nothing}");
        }
    }

    #[test]
    fn every_atomos_unit_is_told_its_record_on_the_share_mounted_before_the_local_file_systems() {
        let laid = super::measurement_laid_over();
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
        let system = text("/usr/lib/systemd/system/atomos-.service.d/atomos-measurement.conf");
        assert!(
            system.contains(
                "Environment=LLVM_PROFILE_FILE=/run/atomos-measurement/%%p-%%m%%c.profraw\n"
            ),
            "{system}"
        );
        assert!(
            system.contains("ReadWritePaths=-/run/atomos-measurement\n"),
            "{system}"
        );
        assert!(
            system.contains("After=run-atomos\\x2dmeasurement.mount\n"),
            "{system}"
        );
        let user = text("/usr/lib/systemd/user/atomos-.service.d/atomos-measurement.conf");
        assert!(user.contains("Environment=LLVM_PROFILE_FILE="), "{user}");
        assert!(!user.contains("ReadWritePaths"), "{user}");
    }

    #[test]
    fn setup_s_release_has_no_sort_key_and_keeps_the_image_s_name() {
        // systemd-boot sorts an entry without a sort key -- IMAGE_ID=,
        // else ID= -- after every entry with one, so Setup's never comes
        // before a system's; the rest of the image's release stays, its
        // name the menu shows Setup's entry by.
        let release = b"# Written by atomos\nPRETTY_NAME=\"the version after\"\n\
                        NAME=\"Debian GNU/Linux\"\nID=debian\nVERSION_ID=\"13\"\n\
                        \n IMAGE_ID = flipped\nIMAGE_VERSION=1\n";
        assert_eq!(
            String::from_utf8(setup_release(release)).expect("text"),
            "# Written by atomos\nPRETTY_NAME=\"the version after\"\n\
             NAME=\"Debian GNU/Linux\"\nVERSION_ID=\"13\"\nIMAGE_VERSION=1\n"
        );
        // Named where the image's names nothing but by its sort key, as an
        // entry without a name is no entry.
        for (release, said) in [
            (&b"ID=atomos\n"[..], "NAME=atomos\n"),
            (
                b"IMAGE_ID=flipped\nVERSION_ID=13",
                "VERSION_ID=13\nNAME=atomos\n",
            ),
            (b"", "NAME=atomos\n"),
            (b"NAME=x\nID=y\n", "NAME=x\n"),
        ] {
            assert_eq!(
                String::from_utf8(setup_release(release)).expect("text"),
                said
            );
        }
    }
}

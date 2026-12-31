// SPDX-License-Identifier: Apache-2.0

//! The acceptance test: an image built by our own encoders, booted.
//!
//! Everything else about the three encoders is proven by reading the bytes
//! back — with a reader written from the format description, and with the
//! reference implementation. [Measurement 0003] is what that turned out to be
//! worth on its own: both readers agreed, and the image could not be mounted
//! by the kernel it was built for, because both of them allocate freely and
//! the one that matters does not.
//!
//! So this is the test that asks the only question that finally counts. Real
//! UEFI firmware reads the disk we laid out and starts the boot loader on its
//! ESP; the loader starts the PE we assembled; the stub finds our sections;
//! the kernel unpacks our cpio, mounts our squashfs from its slot -- through
//! dm-verity, where `atomos-init` reads it -- and stacks an overlay on it: the
//! arrangement the running system actually uses.
//!
//! ## What it takes from Debian, and what from the host
//!
//! The kernel and the modules the guests load, a static `busybox`,
//! systemd's EFI stub and boot loader, and `fsck.fat` are Debian's own, of the release every image is built
//! from (`atomos_config::debian::RELEASE`), fetched the way a build fetches:
//! the archive's signed release files verified against Debian's keyring, the
//! indexes they name, and each package held to the hash those name. Never the
//! host's: a test does not depend on the layout of the machine it runs on, and
//! an atomos machine, whose kernel is inside its UKI, has no `/boot/vmlinuz`.
//! They are kept under the target directory by their package's hash and the
//! list of files taken out of it, so a later run needs no network; one that cannot reach the archive boots what it
//! last heard of and says so.
//!
//! The host gives OVMF built for Secure Boot and swtpm, which the `effect`
//! stage checks for and skips without: every guest here starts under Secure
//! Boot, its UKI and its boot loader signed with a key of the run's own that
//! its firmware enrols, and with a TPM (decision 0063). It gives the loader
//! and libraries of the `atomos-init` built here, which are the ones it was
//! linked against. None of it is a *build* dependency — §3 is about what an
//! operator's build reaches for, and this reaches for nothing on that path.
//!
//! ## Its own small image, in a slot
//!
//! These guests read what they start from a slot of their disk, as every
//! machine does (decisions 0061 and 0063): a squashfs of a few files in slot
//! A, held by its verity partition, the disk laid out by the build's own
//! writer. The drivers that find the slot and read it through dm-verity go
//! into the initramfs as an image's do, with the `modules.dep`,
//! `modules.softdep` and `modules.alias` of just them -- written, as
//! `depmod` writes them, out of each module's own `.modinfo`, read by
//! `atomos-kernel-modules`, so that nothing here is a second truth about
//! Debian's kernel ([`initramfs_modules`]).
//!
//! [Measurement 0003]: ../../../docs/measurements/0003-unprivileged-boot-harness.md

// Behind features rather than #[ignore]: an ignored test is one the mechanism
// stage still compiles and the oracle step would then run, and this one needs a
// machine that can boot another machine, and the archive the parts it boots
// come from (§5d rule 33). The `effect` stage turns both on.
#![cfg(all(feature = "qemu", feature = "network"))]

// The guests' kernel modules, the disks' and a measured run's share's, a
// seam of their own.
#[path = "qemu/drivers.rs"]
mod drivers;

// atomos Setup, the UKI's second profile, started beside the system it
// carries (decision 0260): a seam of its own.
#[path = "qemu/setup.rs"]
mod setup;

// atomos Setup's entry of its own beside a counted version's system entry
// (roadmap M8.32): a seam of its own.
#[path = "qemu/setup_entry.rs"]
mod setup_entry;

// The version before's atomos Setup from the boot menu, where this version
// cannot start (D-20261224-1352): a seam of its own.
#[path = "qemu/version_before.rs"]
mod version_before;

// `atomos install` as root onto two block devices, one of them in use: a
// seam of its own.
#[path = "qemu/admission.rs"]
mod admission;

// QEMU under its own system call filter, read from the kernel: a seam of its own.
#[path = "qemu/sandboxed.rs"]
mod sandboxed;

// A blocked module refused by the kernel, by its name, however it is
// loaded, and loaded where the line leaves the blocklist out: a seam of
// its own.
#[path = "qemu/blocked.rs"]
mod blocked;

// DMA kept from memory by the image's line: every device translated by the
// IOMMU, strictly, and a bridged device kept from memory by the EFI stub
// until the kernel lets it (REQ-PERIPHERAL-101): a seam of its own.
#[path = "qemu/dma.rs"]
mod dma;

// The security module Debian's kernel starts in a busybox guest, `SELinux`
// by the word a test image asks it with and AppArmor by an image's own
// words: a seam of its own.
#[path = "qemu/security_modules.rs"]
mod security_modules;

// The control group hierarchy favouring dynamic modifications where the
// desktop's line asks it, and not where the line leaves the word out
// (rule R22.51): a seam of its own.
#[path = "qemu/favoured.rs"]
mod favoured;

// A module only a soft dependency asks for, refused by the kernel, and the
// same module as a driver's need (roadmap M15.71): a seam of its own.
#[path = "qemu/soft_dependencies.rs"]
mod soft_dependencies;
// The kernel's PPP driven through atomos-syscall, as root in a guest whose
// kernel has it (roadmap M21.7): a seam of its own.
#[path = "qemu/ppp.rs"]
mod ppp;
// A PPPoE line hosted as the Network Manager hosts it, its engines the
// shipped program's, against the provider's simulated concentrator, in a
// guest whose kernel has PPP (roadmap M21.9): a seam of its own.
#[path = "qemu/pppoe_line.rs"]
mod pppoe_line;
// The machine's ID kept on the ESP it started from, or refused there and
// the ESP let go (Q-130): a seam of its own.
#[path = "qemu/machine_id.rs"]
mod machine_id;

// A described machine's devices, and QEMU's word for where they are: the
// slot property's helpers, a seam of their own.
#[path = "qemu/devices.rs"]
mod devices;
// The installer as root onto block devices of its guest's own: `atomos
// installer write` and `atomos install --beside` (decision 0133).
#[path = "qemu/installer.rs"]
mod installer;

// PID 1's wait for a USB stick's disk (B4-12): a seam of its own.
#[path = "qemu/stick.rs"]
mod stick;

// A disk carrying the GUID of the machine's ESP beside it at power-on:
// never its ESP, named by PID 1, never written (attack-r42-1; decision
// 0067, amended 2026-12-31).
#[path = "qemu/carried_twice.rs"]
mod carried_twice;

// PCR 7 across Secure Boot's certificate update of 2023, each start's event
// log replayed and the second start's PCR 7 predicted (archreview-r28,
// R28-3): a seam of its own.
#[path = "qemu/pcr7.rs"]
mod pcr7;

// The kernel's simulated radios read over nl80211 as the Network Manager
// reads them, held to the pinned `iw` (decision 0360): a seam of its own.
#[path = "qemu/radios.rs"]
mod radios;
// The regulatory domain and the radios' soft blocks the Network Manager's
// reconciler writes, held to `iw` and sysfs (REQ-NET-666): a seam of its
// own.
#[path = "qemu/reconciled.rs"]
mod reconciled;
// A run's room held to what its control group lets the build take, as
// root in a guest that sets one (Q-308): a seam of its own.
#[path = "qemu/room.rs"]
mod room;
// A disk's serial as udev writes it into its links on each way into them,
// and every disk it names by one found by the serial the hardware record
// writes (roadmap M19.67): a seam of its own.
#[path = "qemu/serial_paths.rs"]
mod serial_paths;
// No Bluetooth (decision 0406): its modules refused by the kernel by
// their names, its family unsupported, no controller driven -- and all
// three turned round without the blocklist's word: a seam of its own.
#[path = "qemu/bluetooth.rs"]
mod bluetooth;

use std::collections::BTreeMap;
use std::io::Cursor;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};

use atomos_boot_disk::uki::{self, Payload, Section};
use atomos_cryptography::tls::revocation::Checked;
use atomos_debian::relation::{self, Relation};
use atomos_engine::index::{Catalogue, Entry as Indexed};
use atomos_engine::store::Cache;
use atomos_engine::upstream::{Asked, Unfetched};
use atomos_hardware::level::BASELINE;
use atomos_image::initramfs::{Content as Entry, Initramfs};
use atomos_image::squashfs::{
    Attribute, Content, Node, Tree, Zstd as SquashfsZstd, write as write_squashfs,
};
use atomos_oci::digest::{Digest, verified};
use atomos_oci::fetch::Fetcher;
use atomos_qemu::machine::{self};
use atomos_syscall_process::random::Seeded;
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_testkit::evidence::{Phase, phase};
use atomos_testkit::qemu::{
    Firmware, Machine, Machines, booted_from, declared, described, esp, plain, workspace,
};
use atomos_testkit::timeout::Timeout;

use devices::{cards_in, disks_in, handed_in, in_qemu_s_words, in_slots, placed};
use drivers::{FOR_THE_INITRAMFS, initramfs_modules, measured_line, measured_script};

/// What a machine here boots: Debian's kernel, the modules the guests load, a
/// static `busybox`, systemd's EFI stub and systemd-boot, and `fsck.fat`, each out of the
/// package the archive's verified indexes name -- and the host's UEFI
/// firmware.
struct Parts {
    kernel: Vec<u8>,
    release: String,
    modules: BTreeMap<String, Vec<u8>>,
    busybox: Vec<u8>,
    stub: Vec<u8>,
    loader: Vec<u8>,
    fsck_fat: Vec<u8>,
    bless_boot: Vec<u8>,
    shared: Vec<u8>,
    cryptsetup: Vec<u8>,
    mkfs_btrfs: Vec<u8>,
}

/// The package whose dependency is the kernel an image of the release gets.
const KERNEL: &str = "linux-image-amd64";

/// What a guest here is given, in mebibytes, unless it is given
/// [`SMALL_GUEST_MEMORY`]: what a test that starts one declares it at
/// ([`declared`]).
const GUEST_MEMORY: NonZeroU64 = machine::mebibytes(2048);

/// What a guest here is given that a gibibyte holds, in mebibytes.
const SMALL_GUEST_MEMORY: NonZeroU64 = machine::mebibytes(1024);

/// What a test that starts one guest of [`GUEST_MEMORY`] declares
/// ([`declared`]).
fn one_guest() -> Machines {
    Machines::of(1, GUEST_MEMORY, machine::Display::OF_A_MACHINE)
}

/// The most a test reads of a file on an ESP it made itself: FAT's
/// largest, as the test knows every file there.
const WHOLE: u32 = u32::MAX;

/// The package systemd's EFI stub is in, and where in it.
const STUB: (&str, &str) = (
    "systemd-boot-efi",
    "usr/lib/systemd/boot/efi/linuxx64.efi.stub",
);

/// Where systemd-boot is in the stub's package: what the firmware starts on
/// a disk whose system is in a slot, and which starts the UKI.
const LOADER: &str = "usr/lib/systemd/boot/efi/systemd-bootx64.efi";

/// The package `systemd-bless-boot` is in, and where in it: what marks a
/// counted boot good on an image, run by a probe as the image runs it.
const BLESS_BOOT: (&str, &str) = ("systemd-boot", "usr/lib/systemd/systemd-bless-boot");

/// The package systemd's private library is in, and where in it: the one
/// `systemd-bless-boot` is linked against, of the same build, which a
/// program of systemd's needs exactly -- Debian 13's systemd, 257.
const SHARED: (&str, &str) = (
    "libsystemd-shared",
    "usr/lib/x86_64-linux-gnu/systemd/libsystemd-shared-257.so",
);

/// The package `fsck.fat` is in, and where in it.
const FSCK_FAT: (&str, &str) = ("dosfstools", "usr/sbin/fsck.fat");

/// The packages `cryptsetup` and `mkfs.btrfs` are in, and where in each:
/// the guest that lays a btrfs over LUKS on a disk of its own, as a root
/// is laid, and asks `atomos install` what it says of that disk
/// ([`admission`]).
const CRYPTSETUP: (&str, &str) = ("cryptsetup-bin", "usr/sbin/cryptsetup");

/// See [`CRYPTSETUP`].
const MKFS_BTRFS: (&str, &str) = ("btrfs-progs", "usr/sbin/mkfs.btrfs");

/// The package of the static `busybox` the guests' scripts run on, and its
/// path in it: a guest's tool, never a part of an image atomos builds,
/// whose initramfs carries no shell (D-20261224-1352).
const BUSYBOX: (&str, &str) = ("busybox-static", "usr/bin/busybox");

/// The modules the guests load, below the kernel's `kernel/` directory: the
/// only ones taken out of its package -- the disk's driver, dm-verity's
/// with what it needs and the kernel's hash for programs, which find the
/// slot and read it, and the system's own two; FAT and the character sets
/// Debian's kernel mounts it with by default, for the guest that writes an
/// ESP through a mount of its own; efivarfs, through which that guest
/// writes and reads the firmware's variables; minix, a module every image
/// blocks and none ships, which the guest that asks the kernel to load it
/// is refused ([`blocked`]); PPP's, for the guest that drives it
/// ([`ppp::FOR_PPP`]), and a virtio network card's, for the guest that
/// dials a line over one ([`pppoe_line::FOR_CARD`]); a USB stick's drivers, from its xHCI controller's
/// to SCSI disks', as an image's are; the simulated radios' with what
/// they need, for the guest that reads them ([`radios::FOR_RADIOS`]);
/// `NVMe`'s, the chipset's AHCI's and virtio's SCSI controller's, for the
/// guest whose udev names its disks ([`serial_paths`]); dm-crypt's, the
/// kernel's ciphers for programs and btrfs with what it needs, for the
/// guest that lays a btrfs over LUKS ([`CRYPTSETUP`]); and Bluetooth's
/// stack and the kernel's virtual controller with what they need, blocked
/// on every image and none shipped, for the guest the kernel refuses them
/// in ([`bluetooth::BLUETOOTH`], [`bluetooth::NEEDED`]).
const MODULES: [&str; 62] = [
    "drivers/block/virtio_blk.ko.xz",
    "drivers/md/dm-bufio.ko.xz",
    "drivers/md/dm-mod.ko.xz",
    "drivers/md/dm-verity.ko.xz",
    "crypto/af_alg.ko.xz",
    "crypto/algif_hash.ko.xz",
    "fs/overlayfs/overlay.ko.xz",
    "fs/squashfs/squashfs.ko.xz",
    "lib/reed_solomon/reed_solomon.ko.xz",
    "fs/fat/fat.ko.xz",
    "fs/fat/vfat.ko.xz",
    "fs/nls/nls_cp437.ko.xz",
    "fs/nls/nls_ascii.ko.xz",
    "fs/nls/nls_utf8.ko.xz",
    "fs/efivarfs/efivarfs.ko.xz",
    "crypto/crc32c_generic.ko.xz",
    "drivers/nvdimm/libnvdimm.ko.xz",
    "drivers/nvdimm/nd_virtio.ko.xz",
    "drivers/nvdimm/virtio_pmem.ko.xz",
    "drivers/nvdimm/nd_btt.ko.xz",
    "drivers/nvdimm/nd_pmem.ko.xz",
    "fs/jbd2/jbd2.ko.xz",
    "fs/mbcache.ko.xz",
    "lib/crc16.ko.xz",
    "fs/ext4/ext4.ko.xz",
    "fs/minix/minix.ko.xz",
    "drivers/net/slip/slhc.ko.xz",
    "drivers/net/ppp/ppp_generic.ko.xz",
    "drivers/net/ppp/pppox.ko.xz",
    "drivers/net/ppp/pppoe.ko.xz",
    "net/core/failover.ko.xz",
    "drivers/net/net_failover.ko.xz",
    "drivers/net/virtio_net.ko.xz",
    "drivers/usb/common/usb-common.ko.xz",
    "drivers/usb/core/usbcore.ko.xz",
    "drivers/usb/host/xhci-hcd.ko.xz",
    "drivers/usb/host/xhci-pci.ko.xz",
    "drivers/scsi/scsi_common.ko.xz",
    "drivers/scsi/scsi_mod.ko.xz",
    "drivers/usb/storage/usb-storage.ko.xz",
    "drivers/scsi/sd_mod.ko.xz",
    "net/rfkill/rfkill.ko.xz",
    "net/wireless/cfg80211.ko.xz",
    "lib/crypto/libarc4.ko.xz",
    "net/mac80211/mac80211.ko.xz",
    "drivers/net/wireless/virtual/mac80211_hwsim.ko.xz",
    "drivers/nvme/common/nvme-auth.ko.xz",
    "drivers/nvme/host/nvme-core.ko.xz",
    "drivers/nvme/host/nvme.ko.xz",
    "drivers/ata/libata.ko.xz",
    "drivers/ata/libahci.ko.xz",
    "drivers/ata/ahci.ko.xz",
    "drivers/scsi/virtio_scsi.ko.xz",
    "crypto/ecdh_generic.ko.xz",
    "net/bluetooth/bluetooth.ko.xz",
    "drivers/bluetooth/hci_vhci.ko.xz",
    "drivers/md/dm-crypt.ko.xz",
    "crypto/algif_skcipher.ko.xz",
    "crypto/xor.ko.xz",
    "lib/raid6/raid6_pq.ko.xz",
    "lib/libcrc32c.ko.xz",
    "fs/btrfs/btrfs.ko.xz",
];

/// The most a release file or an index is fetched at: the main suite's index
/// is ten megabytes in its xz form.
const FETCHED: u64 = 64 << 20;

/// Where the parts are kept across runs: under the target directory, beside
/// the downloads the other acceptance tests share.
fn kept_in() -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join("debian-parts")
}

impl Parts {
    /// Debian's parts, kept or fetched.
    #[expect(
        clippy::print_stdout,
        reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
    )]
    fn fetched() -> Self {
        // A phase of the test's record where it took its workspace first
        // (atomos-testkit's evidence): the index asked, the packages
        // fetched and unpacked, or the wait on another test doing so.
        let _fetching = phase(Phase::Build, "the parts fetched");
        let root = kept_in();
        std::fs::create_dir_all(&root).expect("a place for the parts");
        // One test at a time asks, fetches and unpacks; the others wait for
        // it, and then find what it kept.
        let lock = std::fs::File::create(root.join("lock")).expect("the parts' lock");
        let _alone = atomos_syscall_process::locked::Locked::exclusive(lock)
            .expect("the parts, to themselves");

        let archive = Debian::asked(&root);
        let newest = archive.newest(KERNEL).relationships();
        let depends = &newest.expect("the kernel's relationships read").depends;
        let image = kernel_named(depends)
            .unwrap_or_else(|| panic!("{KERNEL} depends on no kernel"))
            .to_owned();
        // Said, as the parts booted are the archive's of today, not a pin.
        println!("the kernel booted: {image}, the newest {KERNEL} depends on");
        // Debian names a kernel's package for its release, and its files
        // after it.
        let release = image
            .strip_prefix("linux-image-")
            .unwrap_or_default()
            .to_owned();
        let mut wanted = vec![("vmlinuz".to_owned(), format!("boot/vmlinuz-{release}"))];
        wanted.extend(MODULES.map(|relative| {
            (
                relative.to_owned(),
                format!("usr/lib/modules/{release}/kernel/{relative}"),
            )
        }));
        let mut modules = archive.files(&root, KERNEL, &image, &wanted);
        let kernel = modules.remove("vmlinuz").unwrap_or_default();
        let mut boot = archive.files(
            &root,
            STUB.0,
            STUB.0,
            &[
                ("stub".to_owned(), STUB.1.to_owned()),
                ("loader".to_owned(), LOADER.to_owned()),
            ],
        );
        let fsck_fat = archive
            .files(
                &root,
                FSCK_FAT.0,
                FSCK_FAT.0,
                &[("fsck.fat".to_owned(), FSCK_FAT.1.to_owned())],
            )
            .remove("fsck.fat")
            .unwrap_or_default();
        let busybox = archive
            .files(
                &root,
                BUSYBOX.0,
                BUSYBOX.0,
                &[("busybox".to_owned(), BUSYBOX.1.to_owned())],
            )
            .remove("busybox")
            .unwrap_or_default();
        let one = |(package, path): (&str, &str)| {
            archive
                .files(
                    &root,
                    package,
                    package,
                    &[(package.to_owned(), path.to_owned())],
                )
                .remove(package)
                .unwrap_or_default()
        };
        let bless_boot = one(BLESS_BOOT);
        let shared = one(SHARED);
        let cryptsetup = one(CRYPTSETUP);
        let mkfs_btrfs = one(MKFS_BTRFS);

        Self {
            kernel,
            release,
            modules,
            busybox,
            stub: boot.remove("stub").unwrap_or_default(),
            loader: boot.remove("loader").unwrap_or_default(),
            fsck_fat,
            bless_boot,
            shared,
            cryptsetup,
            mkfs_btrfs,
        }
    }

    fn module(&self, relative: &str) -> Vec<u8> {
        self.modules
            .get(relative)
            .unwrap_or_else(|| {
                panic!("{relative} is not among the MODULES taken out of the kernel")
            })
            .clone()
    }
}

/// The kernel's package the `Depends` of `linux-image-amd64` names, as the
/// index reads it: `linux-image-6.12.121+deb13-amd64 (= 6.12.121-1)` names
/// `linux-image-6.12.121+deb13-amd64`. The version it is held to is the one
/// that package has: the newest of the metapackage pins its own kernel,
/// which is the newest of that name.
fn kernel_named(depends: &[Relation]) -> Option<&str> {
    depends
        .iter()
        .flat_map(|relation| &relation.alternatives)
        .map(|alternative| alternative.name.as_str())
        .find(|name| name.starts_with("linux-image-"))
}

/// Debian's archive, asked as a build asks it: the apt module says what to
/// ask -- the release atomos builds, under the keyring it carries -- the
/// engine verifies the signed release files and reads the indexes they name.
struct Debian {
    client: Fetcher,
    catalogue: Catalogue,
}

impl Debian {
    /// The archive as it is now, or -- where it cannot be asked -- as it was
    /// when it last answered here, which is said.
    #[expect(
        clippy::print_stdout,
        reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
    )]
    fn asked(root: &Path) -> Self {
        // The machine's revocation source, made once in this test process
        // as a program makes it in its `main`: Debian's hosts are judged as
        // every client of atomos judges them.
        let source = atomos_revocation::machine::Machine::open()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let client = Fetcher::alone(Checked::By(source));
        let store = Cache::at(root.join("store")).expect("a store for what the archive said");
        let fetch = |url: &str| client.bytes(url, FETCHED).map_err(Unfetched::from);
        let heard = atomos_engine::upstream::ask(
            (
                &atomos_modules::registry().expect("the modules register"),
                &store,
            ),
            true,
            (&atomos_engine::mirror::Mirrors::network(), &[]),
            &fetch,
            std::time::SystemTime::now(),
        );
        match &heard.asked {
            Asked::Remembered { why, .. } => println!(
                "Debian's archive could not be asked ({why}): the parts booted are those of its \
                 last answer here"
            ),
            Asked::Unknown { why, .. } => panic!(
                "Debian's archive could not be asked ({why}), and has never answered here: there \
                 are no parts to boot"
            ),
            Asked::Nothing | Asked::Answered { .. } | Asked::Recorded { .. } => {}
        }
        let (catalogue, _) = atomos_engine::index::read(&heard.indexes, &store, &|path| {
            fetch(&atomos_engine::mirror::address(path))
        })
        .expect("the indexes the release files name");
        Self { client, catalogue }
    }

    /// The newest package of this name the indexes name for the machine,
    /// or for every machine (`Architecture: all`, the regulatory database's).
    fn newest(&self, name: &str) -> &Indexed {
        self.catalogue
            .newest(name, "amd64")
            .or_else(|| self.catalogue.newest(name, "all"))
            .unwrap_or_else(|| panic!("the indexes name no {name} for amd64 or all"))
            .1
    }

    /// Of the newest package `name`, the files `wanted` names -- each a name
    /// to keep it as and its path in the package: kept under `role` ([`kept`]),
    /// or fetched, held to that hash and taken out.
    fn files(
        &self,
        root: &Path,
        role: &str,
        name: &str,
        wanted: &[(String, String)],
    ) -> BTreeMap<String, Vec<u8>> {
        let package = self.newest(name);
        kept(&root.join(role), &package.sha256, wanted, || {
            let address = atomos_engine::mirror::address(&package.path);
            let deb = self
                .client
                .bytes(&address, package.size)
                .unwrap_or_else(|error| panic!("{address}: {}", atomos_error::said(&error)));
            assert_eq!(
                deb.len() as u64,
                package.size,
                "{address} is not the size the index names"
            );
            let digest = Digest::read(&format!("sha256:{}", package.sha256))
                .expect("the index names a digest");
            let deb = verified(&digest, deb)
                .unwrap_or_else(|error| panic!("{address}: {}", atomos_error::said(&error)));
            taken(&deb, wanted)
        })
    }
}

/// The files `wanted` names, out of the package whose hash is `package`, as
/// they were kept in `directory` -- or, where they were not, as `fetched`
/// takes them out of it, kept in place of what was kept before.
///
/// What is kept is named by the package's hash and by a digest of the list
/// of files taken out of it: a list that changed -- a module more for the
/// guests to load, the same kernel -- is another part, fetched and kept
/// anew, never a directory of the package's taken for one that holds what
/// it never took out.
fn kept(
    directory: &Path,
    package: &str,
    wanted: &[(String, String)],
    fetched: impl FnOnce() -> BTreeMap<String, Vec<u8>>,
) -> BTreeMap<String, Vec<u8>> {
    let listed: String = wanted
        .iter()
        .flat_map(|(kept, path)| [kept.as_str(), "\t", path, "\n"])
        .collect();
    // The digest's first eight bytes, as one number: sixteen digits.
    let list = atomos_cryptography::digest::content(listed.as_bytes())[..8]
        .iter()
        .fold(0u64, |number, byte| number << 8 | u64::from(*byte));
    let place = directory.join(format!("{package}-{list:016x}"));
    if !wanted.iter().all(|(kept, _)| place.join(kept).is_file()) {
        let mut taken = fetched();
        // Written beside where it goes and moved there whole, so a run
        // that stopped halfway leaves nothing that reads as kept.
        let partial = directory.join(".partial");
        let _ = std::fs::remove_dir_all(&partial);
        for (kept, _) in wanted {
            let path = partial.join(kept);
            let bytes = taken
                .remove(kept)
                .unwrap_or_else(|| panic!("{package} holds no {kept}"));
            std::fs::create_dir_all(path.parent().unwrap_or(&partial)).expect("a place for it");
            std::fs::write(&path, bytes).expect("kept");
        }
        for earlier in std::fs::read_dir(directory).expect("what was kept") {
            let earlier = earlier.expect("an entry").path();
            if earlier != partial {
                std::fs::remove_dir_all(&earlier).expect("an earlier part, gone");
            }
        }
        moved(Name::path(&partial), Name::path(&place), Existing::Refused)
            .expect("kept by its hash");
    }
    wanted
        .iter()
        .map(|(kept, _)| {
            let bytes = std::fs::read(place.join(kept)).expect("what was kept, readable");
            (kept.clone(), bytes)
        })
        .collect()
}

/// The files `wanted` names, out of a package, by the names they are kept as.
fn taken(deb: &[u8], wanted: &[(String, String)]) -> BTreeMap<String, Vec<u8>> {
    let mut contents = atomos_engine::deb::contents(deb).expect("a package that reads");
    let mut taken = BTreeMap::new();
    while let Some(member) = contents.next_member().expect("contents that read") {
        // `dpkg-deb` writes every name under `./`.
        let name = member.name.strip_prefix(b"./").unwrap_or(&member.name);
        if member.kind != atomos_archive::tar::Kind::Regular {
            continue;
        }
        if let Some((kept, _)) = wanted.iter().find(|(_, path)| path.as_bytes() == name) {
            let bytes = contents.contents(member.size).expect("a file that reads");
            taken.insert(kept.clone(), bytes);
        }
    }
    taken
}

#[test]
fn a_part_kept_for_one_list_of_files_is_not_kept_for_another() {
    // Stage 3 at 2b87bef4: a kernel kept with four modules taken out of it
    // was taken as kept when the guests came to load nine, of the same
    // package, and the five more were never there. A part is the package
    // and the list: a longer list of the same package is fetched again.
    let directory = tempfile::Builder::new()
        .prefix("atomos-parts-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let listed = |names: &[&str]| -> Vec<(String, String)> {
        names
            .iter()
            .map(|name| ((*name).to_owned(), format!("usr/lib/{name}")))
            .collect()
    };
    let package = |names: &[(String, String)]| -> BTreeMap<String, Vec<u8>> {
        names
            .iter()
            .map(|(kept, _)| (kept.clone(), kept.as_bytes().to_vec()))
            .collect()
    };
    let (fewer, more) = (
        listed(&["vmlinuz", "fat.ko"]),
        listed(&["vmlinuz", "fat.ko", "vfat.ko"]),
    );
    let first = kept(directory.path(), "abc", &fewer, || package(&fewer));
    assert_eq!(first, package(&fewer));
    let mut fetched = false;
    let second = kept(directory.path(), "abc", &more, || {
        fetched = true;
        package(&more)
    });
    assert!(fetched, "the longer list was taken for kept");
    assert_eq!(
        second,
        package(&more),
        "every file of the longer list, read"
    );
    // Kept now: asked again, it is read and not fetched; and one part only.
    let again = kept(directory.path(), "abc", &more, || panic!("fetched again"));
    assert_eq!(again, package(&more));
    assert_eq!(
        std::fs::read_dir(directory.path()).expect("kept").count(),
        1
    );
}

#[test]
fn the_parts_a_machine_here_boots_are_debians_and_kept_by_their_packages_hash() {
    let _at = workspace();
    let parts = Parts::fetched();

    // A kernel the stub can start: a PE image with the boot protocol's
    // header, for the release its package is named for.
    assert!(parts.kernel.starts_with(b"MZ"), "the kernel is no PE image");
    assert_eq!(
        parts.kernel.get(0x202..0x206),
        Some(&b"HdrS"[..]),
        "the kernel has no setup header"
    );
    assert!(
        parts.release.ends_with("-amd64"),
        "a release of no amd64 kernel: {}",
        parts.release
    );
    // Each module compressed as Debian ships it, which the guests' busybox
    // insmod reads.
    for relative in MODULES {
        assert!(
            parts.module(relative).starts_with(b"\xfd7zXZ\0"),
            "{relative} is not xz"
        );
    }
    assert!(parts.stub.starts_with(b"MZ"), "the stub is no PE image");
    assert!(
        parts.loader.starts_with(b"MZ"),
        "systemd-boot is no PE image"
    );
    assert!(
        parts.busybox.starts_with(b"\x7fELF"),
        "busybox is no program"
    );
    for (program, bytes) in [
        ("cryptsetup", &parts.cryptsetup),
        ("mkfs.btrfs", &parts.mkfs_btrfs),
    ] {
        assert!(bytes.starts_with(b"\x7fELF"), "{program} is no program");
    }

    // Kept by the hash of the package each came out of, one version each,
    // and the same bytes when asked again.
    let root = kept_in();
    for role in [KERNEL, STUB.0] {
        let kept: Vec<String> = std::fs::read_dir(root.join(role))
            .expect("what is kept")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        // The package's hash, and the digest of the list taken out of it.
        let hashed = kept.first().and_then(|name| name.split_once('-'));
        assert!(
            kept.len() == 1
                && hashed.is_some_and(|(package, list)| {
                    package.len() == 64
                        && list.len() == 16
                        && (package.bytes().chain(list.bytes()))
                            .all(|byte| byte.is_ascii_hexdigit())
                }),
            "{role}: {kept:?}"
        );
    }
    let again = Parts::fetched();
    assert!(again.kernel == parts.kernel && again.modules == parts.modules);
    assert!(again.stub == parts.stub && again.busybox == parts.busybox);
    assert!(again.loader == parts.loader);
    assert!(again.cryptsetup == parts.cryptsetup && again.mkfs_btrfs == parts.mkfs_btrfs);
    // And what an initramfs carries for its disks, read out of the modules
    // themselves: dm-verity after what it needs, and the disk's driver by
    // the devices it is for.
    let drivers = initramfs_modules(&parts);
    let listed = |name: &str| {
        drivers.iter().find(|(path, _)| path == name).map_or_else(
            || panic!("no {name}"),
            |(_, bytes)| String::from_utf8_lossy(bytes).into_owned(),
        )
    };
    let dependencies = listed("modules.dep");
    let verity = dependencies
        .lines()
        .find(|line| line.starts_with("kernel/drivers/md/dm-verity.ko.xz:"))
        .unwrap_or_else(|| panic!("dm-verity is not in modules.dep:\n{dependencies}"));
    for needed in ["dm-bufio", "dm-mod", "reed_solomon"] {
        assert!(verity.contains(&format!("/{needed}.ko.xz")), "{verity}");
    }
    assert!(
        listed("modules.alias").lines().any(
            |line| line.starts_with("alias virtio:d00000002v") && line.ends_with(" virtio_blk")
        ),
        "virtio_blk is not the driver of a virtio disk"
    );
}

#[test]
fn the_guests_carry_every_driver_atomos_init_loads() {
    // Stage 3 at 0ee0371e: the guests' initramfs lacked the kernel's hash
    // for programs, which `atomos-init` tells the slot with, and the guest
    // stopped where no image does. What it loads is its own lists, the
    // roots the build carries (roadmap M15.71).
    let carried: Vec<atomos_kernel_modules::Name> = FOR_THE_INITRAMFS
        .iter()
        .map(|relative| atomos_kernel_modules::Name::of_path(relative))
        .collect();
    for module in atomos_boot_disk::boot::MODULES
        .iter()
        .chain(atomos_boot_disk::verity::MODULES)
        .chain([&atomos_boot_disk::esp::EFIVARS_MODULE])
    {
        assert!(
            carried.contains(&atomos_kernel_modules::Name::new(module)),
            "{module} is loaded by atomos-init and not carried by the guests: {carried:?}"
        );
    }
}

#[test]
fn the_kernel_booted_is_the_one_the_metapackage_names_without_its_version() {
    let depends = |field: &str| relation::read(field).expect("relationships that read");
    assert_eq!(
        kernel_named(&depends("linux-image-6.12.121+deb13-amd64 (= 6.12.121-1)")),
        Some("linux-image-6.12.121+deb13-amd64")
    );
    assert_eq!(
        kernel_named(&depends(
            "initramfs-tools | linux-initramfs-tool, linux-image-6.12.9-amd64"
        )),
        Some("linux-image-6.12.9-amd64")
    );
    assert_eq!(kernel_named(&depends("firmware-linux-free (>= 1)")), None);
}

/// Noise that does not compress, drawn from the workspace's seeded stream,
/// so the block handling is exercised on its own terms rather than on how
/// well a repeated byte squeezes.
fn noise(len: usize) -> Vec<u8> {
    let mut stream = Seeded::new(0);
    let mut bytes = Vec::with_capacity(len + 8);
    while bytes.len() < len {
        bytes.extend_from_slice(&stream.draw().to_le_bytes());
    }
    bytes.truncate(len);
    bytes
}

/// A root filesystem with one of everything the writer can produce.
fn root_filesystem(big: &[u8]) -> Vec<u8> {
    let plain = |mode, data| Node {
        mode,
        uid: 0,
        gid: 0,
        mtime: 0,
        xattrs: Vec::new(),
        content: Content::File(data),
    };

    let mut tree = Tree::new();
    tree.add("etc/hostname", plain(0o644, b"atomos-probe\n"))
        .unwrap();
    tree.add("usr/share/big", plain(0o644, big)).unwrap();
    tree.add("srv/data", Node::directory(0o750)).unwrap();
    tree.add(
        "etc/link",
        Node {
            content: Content::HardLink("etc/hostname".to_owned()),
            ..plain(0o644, b"")
        },
    )
    .unwrap();
    tree.add(
        "etc/symlink",
        Node {
            mode: 0o777,
            content: Content::Symlink(b"hostname".to_vec()),
            ..plain(0o777, b"")
        },
    )
    .unwrap();
    tree.add(
        "etc/marked",
        Node {
            mode: 0o600,
            uid: 1000,
            gid: 1000,
            xattrs: vec![Attribute {
                name: b"user.origin".to_vec(),
                value: b"atomos".to_vec(),
            }],
            ..plain(0o600, b"marked")
        },
    )
    .unwrap();

    let mut buffer = Cursor::new(Vec::new());
    write_squashfs(&tree, &mut buffer, &SquashfsZstd::default()).expect("a writable tree");
    buffer.into_inner()
}

/// What PID 1 does in the guest.
///
/// Deliberately a shell script over `busybox` rather than `atomos-init`: this
/// test is about the three encoders, and using our own init would mean a
/// failure could be either. `atomos-init` has its own test below. The
/// squashfs is read from slot A of the disk the machine started from, the
/// second partition, as its system is.
///
/// The disk's partitions are there once `insmod` of its driver returns,
/// with nothing to wait for: the kernel loads a module, runs its init --
/// which binds the driver to the disk, probed there and then, as
/// `virtio_blk` asks for no asynchronous probe -- and only then returns;
/// the probe adds the disk, which scans its partitions as it is added
/// (`device_add_disk`), and each device's node is made by devtmpfs while
/// the device is added, before that returns (`devtmpfs_create_node` waits
/// for it).
const GUEST: &str = r#"#!/bin/busybox sh
B=/bin/busybox
$B mount -t proc proc /proc
$B mount -t devtmpfs dev /dev
$B insmod /modules/virtio_blk.ko.xz
$B insmod /modules/squashfs.ko.xz
$B insmod /modules/overlay.ko.xz
$B mkdir -p /mnt/lower /mnt/upper /mnt/merged
$B mount -t squashfs -o ro /dev/vda2 /mnt/lower && echo 'PROBE mounted'
echo "PROBE hostname $($B cat /mnt/lower/etc/hostname)"
echo "PROBE symlink $($B readlink /mnt/lower/etc/symlink)"
echo "PROBE links $($B stat -c %h /mnt/lower/etc/hostname)"
echo "PROBE inodes $($B stat -c %i /mnt/lower/etc/hostname) $($B stat -c %i /mnt/lower/etc/link)"
echo "PROBE owner $($B stat -c %u:%g /mnt/lower/etc/marked)"
echo "PROBE mode $($B stat -c %a /mnt/lower/srv/data)"
echo "PROBE size $($B stat -c %s /mnt/lower/usr/share/big)"
$B cmp /mnt/lower/usr/share/big /reference/big && echo "PROBE bytes identical"
$B mount -t tmpfs -o size=80% tmpfs /mnt/upper
$B mkdir -p /mnt/upper/upper /mnt/upper/work
$B mount -t overlay overlay -o lowerdir=/mnt/lower,upperdir=/mnt/upper/upper,workdir=/mnt/upper/work /mnt/merged
echo written > /mnt/merged/etc/newfile && echo "PROBE overlay $($B cat /mnt/lower/etc/hostname)"
$B cmp /mnt/merged/usr/share/big /reference/big && echo "PROBE merged identical"
echo PROBE done
$B poweroff -f
"#;

/// The key every UKI and boot loader here is signed with, and its
/// certificate in PEM: a key of the run's own, made as `atomos init` makes a
/// project's, which only the firmware of [`firmware`] trusts -- every
/// machine starts under Secure Boot (decision 0063) -- and which the guest
/// that installs beside another system holds its firmware's `db` to, as the
/// project's.
fn signing() -> &'static (atomos_build_signer::secure_boot::DbKey, String) {
    static SIGNING: std::sync::OnceLock<(atomos_build_signer::secure_boot::DbKey, String)> =
        std::sync::OnceLock::new();
    SIGNING.get_or_init(|| {
        let (key, certificate) = atomos_build_signer::secure_boot::made_for_a_project("acceptance")
            .expect("a key of the run's own");
        let signer =
            atomos_build_signer::secure_boot::DbKey::new(key.expose_secret(), &certificate)
                .expect("the key and its certificate");
        (signer, certificate)
    })
}

/// [`signing`]'s key.
fn signer() -> &'static atomos_build_signer::secure_boot::DbKey {
    &signing().0
}

/// `image`, signed with [`signer`]'s key.
fn signed(image: Vec<u8>) -> Vec<u8> {
    signer().sign(image).expect("a PE image a signature covers")
}

/// The firmware a machine here starts in, its store in `workspace`: Debian's
/// OVMF built for Secure Boot, enrolling [`signer`]'s certificate.
fn firmware(workspace: &Path) -> Firmware {
    Firmware::enrolled(signer().certificate(), workspace)
}

/// A UKI made the way a build makes one: the archive uncompressed and
/// written whole as its last section, and the image finished around it --
/// so that what these tests boot is the encoding that ships, not a variant
/// of it -- and signed, as a build signs it, with [`signer`]'s key.
fn uki_of(parts: &Parts, archive: &Initramfs, os_release: &[u8], cmdline: &[u8]) -> Vec<u8> {
    let (mut image, open) = uki::open(
        &parts.stub,
        &[
            Payload {
                section: Section::OsRelease,
                data: os_release,
            },
            Payload {
                section: Section::Cmdline,
                data: cmdline,
            },
            Payload {
                section: Section::Uname,
                data: parts.release.as_bytes(),
            },
            Payload {
                section: Section::Linux,
                data: &parts.kernel,
            },
        ],
        Section::Initrd,
        &[],
    )
    .expect("a usable stub");
    archive.write(&mut image).expect("a writable archive");
    signed(open.close(image).expect("an image that ends"))
}

/// The version the system in a disk's slot A is named for (Q-325).
const VERSION: &str = "20261213t0000z";

/// `system` padded to whole verity blocks and held by its verity partition,
/// as a build holds the system it packs (decision 0061): what goes into a
/// disk's slot A.
fn held(system: &[u8]) -> (Vec<u8>, atomos_image::verity::Written) {
    let mut image = system.to_vec();
    image.resize(image.len().next_multiple_of(atomos_image::verity::BLOCK), 0);
    let written = atomos_image::verity::write(&image, [0x5a; 32]).expect("whole blocks");
    (image, written)
}

/// The disk a machine is installed on, in the workspace `at`, laid out by
/// the build's own writer: systemd-boot on its ESP, `uki` beside it as the
/// version's, and `system` with its verity partition in slot A.
fn slot_disk(
    parts: &Parts,
    at: &Path,
    uki: &[u8],
    (system, written): (&[u8], &atomos_image::verity::Written),
    beside: &[atomos_fat::write::File<'_>],
) -> PathBuf {
    let disk = at.join("installed.qcow2");
    let mut file = std::fs::File::create(&disk).expect("a writable disk file");
    atomos_image::disk::write(
        &atomos_image::disk::Layout {
            sector: atomos_boot_disk::sector::Size::Bytes512,
            guid: guid(0),
            boot: Some(atomos_image::disk::Boot {
                esp: guid(1),
                uki,
                beside,
                system: Some(atomos_image::disk::System {
                    image: system,
                    verity: &written.partition,
                    held: written.verity,
                    version: VERSION,
                    loader: &signed(parts.loader.clone()),
                }),
            }),
            data: Vec::new(),
            whole: None,
        },
        &mut file,
    )
    .expect("a disk");
    disk
}

/// Build the UKI, and the disk it starts from with the squashfs in its slot.
fn build_image(parts: &Parts, at: &Path, squashfs: &[u8], reference: &[u8]) -> PathBuf {
    let mut fs = Initramfs::new();
    fs.add("init", 0o755, Entry::File(GUEST.as_bytes().to_vec()))
        .unwrap();
    fs.add("bin/busybox", 0o755, Entry::File(parts.busybox.clone()))
        .unwrap();
    // The same bytes a second time, so the guest can compare what the kernel
    // reads out of the squashfs against what went in -- without either side
    // having to implement a hash to answer "are these the same bytes".
    fs.add("reference/big", 0o444, Entry::File(reference.to_vec()))
        .unwrap();
    for (name, relative) in [
        ("virtio_blk.ko.xz", "drivers/block/virtio_blk.ko.xz"),
        ("squashfs.ko.xz", "fs/squashfs/squashfs.ko.xz"),
        ("overlay.ko.xz", "fs/overlayfs/overlay.ko.xz"),
    ] {
        fs.add(
            &format!("modules/{name}"),
            0o644,
            Entry::File(parts.module(relative)),
        )
        .unwrap();
    }
    for directory in ["proc", "dev", "mnt", "tmp"] {
        fs.add(directory, 0o755, Entry::Directory).unwrap();
    }
    let image = uki_of(
        parts,
        &fs,
        b"ID=atomos\nPRETTY_NAME=\"atomos acceptance probe\"\n",
        format!("console=ttyS0 panic=1 {}", atomos_testkit::qemu::FITTING).as_bytes(),
    );
    let (system, written) = held(squashfs);
    slot_disk(parts, at, &image, (&system, &written), &[])
}

/// Boot the disk and return everything the guest said on the serial line.
fn boot(at: &Path, disk: &Path) -> String {
    let mut machine = Machine::start(
        &firmware(at),
        at,
        &machine::Machine {
            memory: GUEST_MEMORY,
            disks: vec![booted_from(disk)],
            ..described(at)
        },
    );
    // This guest powers itself off when its script is done, so what is waited
    // for is the machine stopping rather than a line in the log.
    let said = plain(&machine.finished(Timeout::Boot.duration()));
    assert!(
        said.contains("PROBE done"),
        "the guest did not reach the end of its script:\n{said}"
    );
    said
}

/// What the guest reported, keyed by the word after `PROBE`.
fn reported(said: &str) -> std::collections::BTreeMap<&str, &str> {
    said.lines()
        .filter_map(|line| line.trim().strip_prefix("PROBE "))
        .map(|rest| rest.split_once(' ').unwrap_or((rest, "")))
        .collect()
}

#[test]
fn an_image_built_here_boots_on_real_firmware_and_a_real_kernel() {
    let _machines = declared(Machines::of(
        1,
        GUEST_MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let parts = Parts::fetched();
    let big = noise(900_000);
    let disk = build_image(&parts, &at, &root_filesystem(&big), &big);

    let said = boot(&at, &disk);
    let probe = reported(&said);

    assert!(
        probe.contains_key("mounted"),
        "the squashfs did not mount:\n{said}"
    );
    assert_eq!(probe["hostname"], "atomos-probe", "{said}");
    assert_eq!(probe["symlink"], "hostname", "{said}");
    assert_eq!(probe["mode"], "750", "a declared directory mode was lost");
    assert_eq!(probe["owner"], "1000:1000", "an owner was lost");
    assert_eq!(probe["size"], "900000");

    // The whole of a file spanning six blocks and a fragment tail, as the
    // kernel reads it rather than as our own reader does.
    assert_eq!(
        probe.get("bytes").copied(),
        Some("identical"),
        "the kernel read different bytes out of the squashfs:\n{said}"
    );

    // A hard link is one inode under two names, which is the only thing that
    // makes it a hard link rather than a copy.
    assert_eq!(probe["links"], "2");
    let (one, other) = probe["inodes"].split_once(' ').expect("two inode numbers");
    assert_eq!(one, other, "the two names are two inodes");

    // The arrangement the running system uses: a tmpfs overlay over the
    // read-only image, writable, with the image underneath unchanged.
    assert_eq!(
        probe["overlay"], "atomos-probe",
        "writing through the overlay changed the layer below it"
    );
    assert_eq!(
        probe.get("merged").copied(),
        Some("identical"),
        "reading through the overlay differed from reading under it:\n{said}"
    );
}

// --- atomos-init ---------------------------------------------------------

/// What the *real* root filesystem runs once `atomos-init` has handed over.
///
/// A shell script rather than systemd: this test is about whether PID 1 got
/// the machine into the right shape, and systemd would answer a much larger
/// question much more slowly.
const REAL_INIT: &str = r#"#!/bin/busybox sh
B=/bin/busybox
echo "PROBE handover $$"
echo "PROBE hostname $($B cat /etc/hostname)"
$B mount | $B grep -q 'on / type overlay' && echo "PROBE root overlay"
$B grep -q '^overlay / overlay rw,relatime,' /proc/mounts && echo "PROBE root_flags open"
$B grep -q '^overlay /home overlay rw,nosuid,nodev,relatime,' /proc/mounts && echo "PROBE home_flags confined"
echo written > /etc/from-the-overlay && echo "PROBE writable"
$B test -e /proc/self && echo "PROBE proc carried"
$B test -c /dev/null && echo "PROBE dev carried"
$B unshare -U $B true && echo "PROBE namespaces allowed"
$B grep ' /proc proc ' /proc/mounts | $B grep -q 'nosuid,nodev,noexec' && echo "PROBE proc_flags inert"
$B grep ' /sys sysfs ' /proc/mounts | $B grep -q 'nosuid,nodev,noexec' && echo "PROBE sys_flags inert"
$B grep ' /dev devtmpfs ' /proc/mounts | $B grep -q 'nosuid' && echo "PROBE dev_flags nosuid"
$B grep -q ' /efi vfat ' /proc/mounts && echo "PROBE efi mounted" || echo "PROBE efi unmounted"
echo "PROBE efi_source $($B awk '$2 == "/efi" {print $1}' /proc/mounts)"
echo "PROBE machine_id $($B cat /etc/machine-id)"
$B grep ' /run/systemd/overlay-sysroot tmpfs ' /proc/mounts | $B grep -q ' ro,nosuid,nodev,noexec' && echo "PROBE layer_flags inert"
echo "PROBE layer_mode $($B stat -c %a /run/systemd/overlay-sysroot)"
$B test -e /run/systemd/overlay-sysroot || echo "PROBE layer unshown"
$B test -f /run/systemd/overlay-sysroot/upper/etc/from-the-overlay && echo "PROBE layer_holds written"
echo "PROBE laid $($B cat /etc/a-test-s-part)"
echo "PROBE upper $($B df -k / | $B tail -n 1 | $B awk '{print $2}') $($B awk '/^MemTotal:/ {print $2}' /proc/meminfo)"
echo "PROBE cmdline $($B cat /proc/cmdline)"
echo PROBE done
# A second for the serial port to send what is still queued: the kernel's
# own last lines, written straight to the port as it powers off, broke the
# command line's long line in two -- a measured run's, longer by its
# parameter (2026-12-21).
$B sleep 1
$B poweroff -f
"#;

/// The init the way it ships, as the archive's `/init`, with what it needs
/// to start.
fn add_the_init(fs: &mut Initramfs) {
    let init = std::fs::read(atomos_testkit::measured::program("atomos-init"))
        .expect("the init is readable");
    add_with_its_libraries(fs, "init", init);
}

/// A program at `path` in the archive, with what it needs to start: its
/// loader and every library the loader loads for it, the build host's --
/// the base's, as an image's are -- found where the loader finds them
/// (`atomos_elf::closure`, the one search the build lays an
/// initramfs by), as an image's initramfs carries them.
fn add_with_its_libraries(fs: &mut Initramfs, path: &str, binary: Vec<u8>) {
    add_with_their_libraries(fs, vec![(path, binary)]);
}

/// [`add_with_its_libraries`] of each of `programs`, a library they share
/// added once ([`atomos_testkit::elf::with_their_libraries`]): the loader at
/// the path the programs name it by, every library under the name a
/// program needs it by in the directory where it really is, below
/// `/usr/lib`, which `/lib` links to as on the base.
fn add_with_their_libraries(fs: &mut Initramfs, programs: Vec<(&str, Vec<u8>)>) {
    for (path, bytes) in atomos_testkit::elf::with_their_libraries(Path::new("/"), programs) {
        fs.add(&path, 0o755, Entry::File(bytes)).unwrap();
    }
    fs.add("lib", 0o777, Entry::Symlink("usr/lib".to_owned()))
        .unwrap();
}

/// What the probe's system calls itself, and so reports: the laptop's.
const PROBE: &[u8] = b"atomos-init-probe\n";

/// A root filesystem with a shell and something to run, calling itself
/// `hostname`: the laptop's [`PROBE`], or another machine's, told from the
/// laptop's by what it reports.
fn root_named(shell: &[u8], hostname: &[u8]) -> Vec<u8> {
    root_of(shell, hostname, &[])
}

/// [`root_named`], carrying `modules` too, each at its path: the kernel's
/// modules an image's root carries for `atomos-init`, which loads the disks'
/// and the ESP's drivers from there to keep the machine's ID.
fn root_of(shell: &[u8], hostname: &[u8], modules: &[(String, Vec<u8>)]) -> Vec<u8> {
    fn node(mode: u16, data: &[u8]) -> Node<'_> {
        Node {
            mode,
            uid: 0,
            gid: 0,
            mtime: 0,
            xattrs: Vec::new(),
            content: Content::File(data),
        }
    }
    let mut tree = Tree::new();
    tree.add("etc/hostname", node(0o644, hostname)).unwrap();
    tree.add("sbin/init", node(0o755, REAL_INIT.as_bytes()))
        .unwrap();
    tree.add("bin/busybox", node(0o755, shell)).unwrap();
    for (path, bytes) in modules {
        tree.add(path, node(0o644, bytes)).unwrap();
    }
    for directory in ["proc", "sys", "dev", "run", "tmp"] {
        tree.add(directory, Node::directory(0o755)).unwrap();
    }

    let mut buffer = Cursor::new(Vec::new());
    write_squashfs(&tree, &mut buffer, &SquashfsZstd::default()).expect("a writable tree");
    buffer.into_inner()
}

/// A disk whose slot A holds a root filesystem with a shell for an init,
/// and the UKI that starts it ([`the_shipped_init_starting`]), fitted for a
/// test: a test's part in its initramfs, which the init lays over the root,
/// and for which it shows the writable layer (STD-STRUCT-27).
fn image_with_the_shipped_init(parts: &Parts, at: &Path) -> PathBuf {
    let (mut fs, line, system, written) = the_shipped_init_lined(
        &root_named(&parts.busybox, PROBE),
        initramfs_modules(parts),
        true,
    );
    fs.add(
        &format!("{}/etc/a-test-s-part", atomos_image_names::TEST_LAYER),
        0o644,
        Entry::File(b"laid\n".to_vec()),
    )
    .unwrap();
    let image = uki_of(parts, &fs, b"ID=atomos\n", line.as_bytes());
    slot_disk(parts, at, &image, (&system, &written), &[])
}

/// A root filesystem with a shell for an init, padded and held by its
/// verity partition, and the UKI that starts it: its initramfs the init the
/// way it ships, the drivers it loads, and those that find the slot and
/// read it through dm-verity -- the signed command line naming the root
/// hash, as a build writes it (decision 0061).
fn the_shipped_init_s_system(parts: &Parts) -> (Vec<u8>, Vec<u8>, atomos_image::verity::Written) {
    the_shipped_init_s_system_named(parts, PROBE)
}

/// [`the_shipped_init_s_system`], its system calling itself `hostname`.
fn the_shipped_init_s_system_named(
    parts: &Parts,
    hostname: &'static [u8],
) -> (Vec<u8>, Vec<u8>, atomos_image::verity::Written) {
    let (fs, line, system, written) =
        the_shipped_init_starting(parts, &root_named(&parts.busybox, hostname));
    let image = uki_of(parts, &fs, b"ID=atomos\n", line.as_bytes());
    (image, system, written)
}

/// The shipped init's archive, starting the system `root` from its slot,
/// and the line its UKI carries: the init the way it ships, the drivers it
/// loads, and those that find the slot and read it through dm-verity, the
/// line naming the root hash, as a build writes it (decision 0061) -- with
/// `root` padded and held by its verity partition.
fn the_shipped_init_starting(
    parts: &Parts,
    root: &[u8],
) -> (Initramfs, String, Vec<u8>, atomos_image::verity::Written) {
    the_shipped_init_starting_with(root, initramfs_modules(parts))
}

/// [`the_shipped_init_starting`], its initramfs carrying the tree of
/// modules `modules` -- each file by its place below the module directory.
fn the_shipped_init_starting_with(
    root: &[u8],
    modules: Vec<(String, Vec<u8>)>,
) -> (Initramfs, String, Vec<u8>, atomos_image::verity::Written) {
    the_shipped_init_lined(root, modules, false)
}

/// [`the_shipped_init_starting_with`], its line, where `fitted`, a test
/// image's: ending in the words every test image's line ends in
/// ([`atomos_image_names::TEST_LINE_END`]), under which alone `atomos-init`
/// lays a test's parts over the root (REQ-BOOT-254).
fn the_shipped_init_lined(
    root: &[u8],
    modules: Vec<(String, Vec<u8>)>,
    fitted: bool,
) -> (Initramfs, String, Vec<u8>, atomos_image::verity::Written) {
    let mut fs = Initramfs::new();
    add_the_init(&mut fs);
    add_these_modules(modules, &mut fs);
    let (system, written) = held(root);
    let mut line = measured_line(&the_image_s_line(&written));
    if fitted {
        for word in atomos_image_names::TEST_LINE_END {
            line.push(' ');
            line.push_str(word);
        }
    }
    add_the_line(&mut fs, &line);
    (fs, line, system, written)
}

/// The command line the UKI of the system `written` holds, as a build
/// writes one: the writable layer's share, every word that hardens the
/// kernel of a machine without a desktop session ([`hardening`]) and every
/// image's words of its memory (decision 0443), and the root hash with how
/// the system is read (decision 0061) -- and the serial console a test
/// reads, and `panic=1`, which ends a run that panics at once.
fn the_image_s_line(written: &atomos_image::verity::Written) -> String {
    format!(
        "console=ttyS0 panic=1 {} atomos.upper_size=50% {} {} {}",
        atomos_testkit::qemu::FITTING,
        hardening().join(" "),
        atomos_config::expectations::MEMORY_COMMAND_LINE.join(" "),
        written.verity.cmdline()
    )
}

/// The words that harden the kernel of a machine without a desktop
/// session, as a build writes them: its ptrace scope 2, under which nobody
/// forces a write through `/proc/<pid>/mem` (Q-577).
fn hardening() -> Vec<&'static str> {
    atomos_config::expectations::kernel_command_line(
        atomos_config::expectations::PtraceScope::Administrators,
    )
}

/// `line`, the UKI's command line, carried again in the archive where
/// `atomos-init` reads the image's own, [`atomos_image_names::COMMAND_LINE`],
/// as the build's `deliver` writes it (decision 0102).
fn add_the_line(fs: &mut Initramfs, line: &str) {
    fs.add(
        atomos_image_names::COMMAND_LINE,
        0o644,
        Entry::File(line.as_bytes().to_vec()),
    )
    .unwrap();
}

#[test]
fn atomos_init_brings_up_the_overlay_and_hands_over() {
    let _machines = declared(Machines::of(
        1,
        GUEST_MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let parts = Parts::fetched();

    let disk = image_with_the_shipped_init(&parts, &at);

    let said = boot(&at, &disk);
    let probe = reported(&said);

    // Read from its slot through dm-verity, as the signed command line named
    // it (decision 0061).
    assert!(
        said.contains("through dm-verity, root hash"),
        "the system was not read from its slot through dm-verity:\n{said}"
    );

    assert_eq!(
        probe.get("handover").copied(),
        Some("1"),
        "the real init is not PID 1; the handover replaced the wrong process:\n{said}"
    );
    assert_eq!(
        probe["hostname"], "atomos-init-probe",
        "the root that was entered is not the one in the image:\n{said}"
    );
    assert!(
        probe.contains_key("root"),
        "the root is not an overlay, so nothing written to it would survive the image:\n{said}"
    );
    assert!(
        probe.contains_key("writable"),
        "the overlay refused a write:\n{said}"
    );
    assert!(
        probe.contains_key("proc"),
        "/proc did not come across:\n{said}"
    );
    assert!(
        probe.contains_key("dev"),
        "/dev did not come across:\n{said}"
    );
    // The writable layer shown to whoever judges what a start wrote
    // (STD-STRUCT-27): read-only, root's alone, holding what was written.
    assert_eq!(
        probe.get("layer_mode").copied(),
        Some("700"),
        "the writable layer is not root's alone:\n{said}"
    );
    assert_eq!(
        probe.get("layer_holds").copied(),
        Some("written"),
        "the writable layer does not show what the root wrote:\n{said}"
    );
    assert_eq!(
        probe.get("laid").copied(),
        Some("laid"),
        "the test's part was not laid over the root:\n{said}"
    );
    for (flags, what) in [
        (
            "layer_flags",
            "the writable layer without ro, nosuid, nodev and noexec",
        ),
        ("proc_flags", "/proc without nosuid, nodev and noexec"),
        ("sys_flags", "/sys without nosuid, nodev and noexec"),
        ("dev_flags", "/dev without nosuid"),
    ] {
        assert!(
            probe.contains_key(flags),
            "{what}: systemd keeps what it finds mounted:\n{said}"
        );
    }
    // /home is a mount of its own: nothing a person makes there may raise
    // a privilege or open a device (decision 0325, amended 2026-12-30).
    // The root keeps both, as the coordinator ruled on 2026-12-30.
    assert_eq!(
        probe.get("home_flags").copied(),
        Some("confined"),
        "/home not a mount of its own with nosuid and nodev:\n{said}"
    );
    assert_eq!(
        probe.get("root_flags").copied(),
        Some("open"),
        "the root overlay not as the kernel lays it:\n{said}"
    );
    // atomos.upper_size=50% on the command line: the writable layer may grow
    // to half the memory. An overlay reports its upper layer's size, so `df /`
    // is the tmpfs, in kilobytes, beside the memory the kernel counts.
    let (upper, memory) = probe
        .get("upper")
        .and_then(|sizes| sizes.split_once(' '))
        .and_then(|(upper, memory)| Some((upper.parse::<u64>().ok()?, memory.parse::<u64>().ok()?)))
        .unwrap_or_else(|| panic!("the writable layer's size was not reported:\n{said}"));
    assert!(
        (upper * 2).abs_diff(memory) <= memory / 100,
        "atomos.upper_size=50% gave a writable layer of {upper} kB of {memory} kB:\n{said}"
    );
    assert!(
        probe.contains_key("namespaces"),
        "a user namespace was refused: the root was entered as a chroot rather than moved \
         onto /, and the kernel refuses user namespaces to a chrooted process -- every \
         rootless sandbox and PrivateUsers= with them:\n{said}"
    );
}

/// Verifies: D-20261224-1352 (a boot that fails before the root says one
/// sentence with its cause and its next step, and stops where no version
/// starts by itself), class P.
#[test]
fn a_boot_that_cannot_continue_says_why_and_what_comes_next_and_stops() {
    // The failure path, which is the one nobody exercises until they need it.
    // The command line names no verified root, so PID 1 gets as far as
    // looking for the system and finds nothing to start. The firmware counts
    // no try of it: no version starts by itself any more, and the next step
    // is atomos Setup from the boot menu. Technique: state transition, a
    // failed boot to a stopped machine; oracle: the owner's words
    // (D-20261224-1352) and `atomos_init::boot::cannot_start`.
    let _machines = declared(Machines::of(
        1,
        SMALL_GUEST_MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let parts = Parts::fetched();
    build_initless_image(
        &parts,
        &at,
        &format!("console=ttyS0 panic=1 {}", atomos_testkit::qemu::FITTING),
    );

    // Waited for the machine to stop, not for the line: what it says is to
    // stand there, the last thing on the screen.
    let said = boot_expecting_failure(&at, &["reboot: System halted"]);
    let sentence = said
        .lines()
        .find(|line| line.starts_with("atomos cannot start: "))
        .unwrap_or_else(|| panic!("no sentence a person could act on:\n{said}"));
    assert_eq!(
        said.matches("cannot start: ").count(),
        1,
        "the sentence said twice -- the console is the init's standard error as well:\n{said}"
    );
    // Every machine reads its system from its slot (decision 0063), and the
    // command line names none: what was attempted, why, and what comes next.
    assert!(
        sentence.starts_with("atomos cannot start: finding the system failed (")
            && sentence.contains("names no verified root"),
        "{sentence}"
    );
    assert!(
        sentence.ends_with(
            "choose the version before or its atomos Setup in the boot menu, which holding \
             the space bar shows as the machine starts; if neither starts, start the machine \
             from an atomos installation medium."
        ),
        "{sentence}"
    );
    // Kept on the screen: nothing after it but the kernel's halt.
    let after = &said[said.find(sentence).unwrap_or_default() + sentence.len()..];
    assert!(
        after
            .lines()
            .filter(|line| !line.trim().is_empty())
            .all(|line| line.contains("reboot: System halted")),
        "something followed the sentence:\n{after}"
    );
    // Stopped at once, as every stop on purpose is: nothing holds a halt up
    // (measurement 0358).
    atomos_testkit::timed::stopped_within(&said, "atomos cannot start: ")
        .unwrap_or_else(|held| panic!("{}", atomos_error::said(&*held)));
}

// --- the command line a boot entry hands over (decision 0102) ------------

/// The optional data an HP firmware's own entry for a disk hands what it
/// starts (QA, 2026-12-17, the test laptop): the GUID EDK2's boot manager
/// puts first in each entry it makes itself
/// ([`atomos_image::load_option::MADE_BY_THE_FIRMWARE`]), and
/// eight bytes after it, of which the last four were `ISPH`. Its first unit is
/// 0xAC4E, above the 0x1F below which systemd's stub takes load options for
/// no command line.
const VENDOR_DATA: [u8; 24] = [
    0x4e, 0xac, 0x08, 0x81, 0x11, 0x9f, 0x59, 0x4d, 0x85, 0x0e, 0xe2, 0x1a, 0x52, 0x2c, 0x59, 0xb2,
    0x50, 0x48, 0x49, 0x53, 0x49, 0x53, 0x50, 0x48,
];

/// The firmware of a test of the boot entries, its store in `at`: the same
/// keys enrolled, Secure Boot `enforced` or switched off as a machine's
/// owner may switch it off, and an entry of the test's own first in its
/// boot order -- `\EFI\BOOT\BOOTX64.EFI` or the UKI itself, `file`, on the
/// ESP of a disk [`slot_disk`] laid out, handing what it starts `optional`.
fn firmware_with_an_entry(at: &Path, enforced: bool, file: &str, optional: &[u8]) -> Firmware {
    use atomos_image::load_option::{ACTIVE, HardDrive, LoadOption, Node};
    use atomos_qemu::variables::{BOOT, GLOBAL_VARIABLE, SECURE_BOOT_ENABLE_DISABLE, SETTING};
    let (first, sectors) =
        atomos_image::disk::place(true, &[], atomos_boot_disk::sector::Size::Bytes512)
            .region
            .expect("a disk of the boot set")
            .esp;
    let entry = LoadOption {
        attributes: ACTIVE,
        description: "the test's own".to_owned(),
        path: vec![
            Node::HardDrive(HardDrive::of_a_gpt(1, guid(1), first, sectors)),
            Node::File(file.to_owned()),
        ],
        beyond: Vec::new(),
        optional: optional.to_vec(),
    }
    .bytes()
    .expect("a small entry");
    firmware(at).changed(at, "entry.vars.fd", |store| {
        store
            .set(
                "SecureBootEnable",
                SECURE_BOOT_ENABLE_DISABLE,
                SETTING,
                &[u8::from(enforced)],
            )
            .expect("room");
        store
            .set("Boot0000", GLOBAL_VARIABLE, BOOT, &entry)
            .expect("room");
        store
            .set("BootOrder", GLOBAL_VARIABLE, BOOT, &[0, 0])
            .expect("room");
    })
}

/// `text` as UTF-16, as a boot entry's optional data carries a command line.
fn utf_16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// The UKI of the disk [`slot_disk`] lays out, as a device path names it.
fn the_uki_s_path() -> String {
    format!(
        "\\{}",
        atomos_boot_disk::disk::boot_image(VERSION).replace('/', "\\")
    )
}

/// The disk of the shipped init in `at` and the image's own line.
fn the_shipped_init_s_disk(parts: &Parts, at: &Path) -> (PathBuf, String) {
    let (image, system, written) = the_shipped_init_s_system(parts);
    (
        slot_disk(parts, at, &image, (&system, &written), &[]),
        measured_line(&the_image_s_line(&written)),
    )
}

/// That the machine that said `said` handed over with the kernel's command
/// line the image's own, `line`: every word that hardens it in effect --
/// and, an image fitted for no test, with the root's writable layer shown
/// nowhere, so that no process reads through it what another wrote past
/// its sandbox (STD-STRUCT-27).
fn handed_over_with(said: &str, line: &str) {
    let probe = reported(said);
    assert_eq!(
        probe.get("handover").copied(),
        Some("1"),
        "the real init is not PID 1:\n{said}"
    );
    assert_eq!(
        probe.get("layer").copied(),
        Some("unshown"),
        "an image fitted for no test shows the writable layer:\n{said}"
    );
    let given = probe
        .get("cmdline")
        .unwrap_or_else(|| panic!("the kernel's command line was not reported:\n{said}"));
    assert_eq!(given.trim(), line, "{said}");
    let words: Vec<&str> = given.split_whitespace().collect();
    for word in hardening() {
        assert!(words.contains(&word), "{word} is not in effect:\n{said}");
    }
}

#[test]
fn a_firmware_s_load_options_end_at_systemd_boot_and_the_image_s_line_holds() {
    // The laptop's case, on the layout every disk of atomos's has: the
    // firmware's own entry for the disk starts the fallback path,
    // systemd-boot, handing it the vendor's data -- Secure Boot off, so
    // that nothing but systemd-boot stands between them and the stub.
    // systemd-boot hands the UKI it starts no options of its own
    // (`image_start`, systemd 257), so the kernel gets the image's line.
    let _machines = declared(Machines::of(
        1,
        GUEST_MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let parts = Parts::fetched();
    let (disk, line) = the_shipped_init_s_disk(&parts, &at);
    let firmware = firmware_with_an_entry(&at, false, r"\EFI\BOOT\BOOTX64.EFI", &VENDOR_DATA);
    let mut machine = Machine::start(
        &firmware,
        &at,
        &machine::Machine {
            memory: GUEST_MEMORY,
            disks: vec![booted_from(&disk)],
            ..described(&at)
        },
    );
    let said = plain(&machine.finished(Timeout::Boot.duration()));
    handed_over_with(&said, &line);
}

/// Verifies: STD-SEC-37 (a kernel started with another line never starts
/// the system; decision 0102), class P.
#[test]
fn a_uki_started_with_a_firmware_s_load_options_stops_and_says_why() {
    // The UKI started by the entry itself, Secure Boot off: systemd's stub
    // takes the vendor's data for the kernel's command line, and the kernel
    // starts without a word of the image's. atomos-init holds that line to
    // the image's own, which the initramfs carries, and stops -- never a
    // system without its hardening.
    //
    // The vendor's data and, after it, the serial console as UTF-16: the
    // stub takes the two for one line, and the kernel puts its console --
    // and atomos-init's last words -- where the test can read them, which a
    // line of the data alone leaves on a screen this machine does not have.
    let _machines = declared(Machines::of(
        1,
        GUEST_MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let parts = Parts::fetched();
    let (disk, _) = the_shipped_init_s_disk(&parts, &at);
    let handed = [&VENDOR_DATA[..], &utf_16(" console=ttyS0")].concat();
    let firmware = firmware_with_an_entry(&at, false, &the_uki_s_path(), &handed);
    let machine = Machine::start(
        &firmware,
        &at,
        &machine::Machine {
            memory: GUEST_MEMORY,
            disks: vec![booted_from(&disk)],
            ..described(&at)
        },
    );
    let said = plain(&machine.until_any(
        &["reboot: System halted", "PROBE done", "Kernel panic"],
        Timeout::Boot.duration(),
    ));
    for needle in [
        "atomos cannot start: holding the kernel's command line to the image's own failed (",
        "where the image's says console=ttyS0, it says \\u{ac4e}\\u{8108}",
        "start it by the boot entry its installer wrote, which hands it no line of its own, \
         and turn Secure Boot on.",
        "reboot: System halted",
    ] {
        assert!(said.contains(needle), "{needle:?} was not said:\n{said}");
    }
    assert!(
        !said.contains("PROBE handover"),
        "the system was started:\n{said}"
    );
    // Stopped at once, as every stop on purpose is: nothing holds a halt up
    // (measurement 0358).
    atomos_testkit::timed::stopped_within(&said, atomos_init::boot::ATOMOS_CANNOT_START)
        .unwrap_or_else(|held| panic!("{}", atomos_error::said(&*held)));
}

/// Verifies: STD-SEC-37 (the running line is the image's, every hardening word in effect),
/// class P.
#[test]
fn under_secure_boot_the_image_s_line_holds_whatever_an_entry_hands_the_uki() {
    // Secure Boot on, the UKI started by the entry itself with a command
    // line of the entry's -- a shell for an init, the lockdown lifted: the
    // stub drops it for the line the signature covers.
    let _machines = declared(Machines::of(
        1,
        GUEST_MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let parts = Parts::fetched();
    let (disk, line) = the_shipped_init_s_disk(&parts, &at);
    let handed = utf_16("init=/bin/sh lockdown=none");
    let firmware = firmware_with_an_entry(&at, true, &the_uki_s_path(), &handed);
    let mut machine = Machine::start(
        &firmware,
        &at,
        &machine::Machine {
            memory: GUEST_MEMORY,
            disks: vec![booted_from(&disk)],
            ..described(&at)
        },
    );
    let said = plain(&machine.finished(Timeout::Boot.duration()));
    handed_over_with(&said, &line);
}

/// The kernel's modules an initramfs carries, at the place `atomos-init`
/// reads them from, as a build lays them ([`initramfs_modules`]).
fn add_the_modules(parts: &Parts, fs: &mut Initramfs) {
    add_these_modules(initramfs_modules(parts), fs);
}

/// The tree of modules `modules`, at the place `atomos-init` reads it from.
fn add_these_modules(modules: Vec<(String, Vec<u8>)>, fs: &mut Initramfs) {
    for (path, bytes) in modules {
        fs.add(
            &format!(
                "{}/{path}",
                atomos_boot_disk::boot::MODULE_DIRECTORY.trim_start_matches('/')
            ),
            0o644,
            Entry::File(bytes),
        )
        .unwrap();
    }
}

/// An initramfs with our init and its modules, as a build lays one -- no
/// shell in it (D-20261224-1352) -- and a command line that names no system
/// for it to find, on the ESP of a workspace: nothing to start.
fn build_initless_image(parts: &Parts, at: &Path, cmdline: &str) {
    let mut fs = Initramfs::new();
    add_the_init(&mut fs);
    add_the_modules(parts, &mut fs);
    let cmdline = measured_line(cmdline);
    add_the_line(&mut fs, &cmdline);
    let image = uki_of(parts, &fs, b"ID=atomos\n", cmdline.as_bytes());
    let boot = at.join("esp/EFI/BOOT");
    std::fs::create_dir_all(&boot).expect("a writable workspace");
    std::fs::write(boot.join("BOOTX64.EFI"), image).expect("a writable ESP");
}

/// Boot something that is meant to fail, and return what it said.
///
/// Unlike [`boot`], this does not wait for the guest to power itself off — a
/// machine that has stopped never will.
///
/// What it waits for is the caller's business, because "the boot failed" is
/// several lines and which one is last depends on how it failed. Returning on
/// the first of them is a test that reads half a message and asserts something
/// about the half it did not read.
fn boot_expecting_failure(at: &Path, until: &[&str]) -> String {
    let machine = Machine::start(
        &firmware(at),
        at,
        &machine::Machine {
            memory: SMALL_GUEST_MEMORY,
            disks: vec![esp(&at.join("esp"))],
            ..described(at)
        },
    );
    // Long enough for firmware, kernel and a failing init; short enough that a
    // hang is a failed test rather than a stopped pipeline.
    plain(&machine.until_any(until, Timeout::Boot.duration()))
}

// --- the vm target -------------------------------------------------------

/// What PID 1 does in the guest that booted from a disk.
///
/// It reports what the kernel sees of the disk it was started from: the
/// partitions on it, by number, which is the claim the disk makes. The disk's
/// driver is loaded here like any hardware's; nothing needed it to boot, since
/// this guest is its initrd alone. The disk and its partitions are in sysfs
/// once `insmod` returns, as [`GUEST`] says.
const DISK_GUEST: &str = r#"#!/bin/busybox sh
B=/bin/busybox
$B mount -t proc proc /proc
$B mount -t sysfs sys /sys
$B mount -t devtmpfs dev /dev
$B insmod /modules/virtio_blk.ko.xz
echo "PROBE started from the disk"
echo "PROBE partitions $($B ls /sys/block/vda | $B grep -c '^vda[0-9]')"
echo "PROBE esp $($B cat /sys/block/vda/vda1/size)"
echo PROBE done
$B poweroff -f
"#;

#[test]
fn a_vm_disk_boots_through_its_own_partition_table() {
    // The whole chain the vm target produces (Q-070): our GPT, our FAT on the
    // ESP it names, our qcow2 around both -- read by OVMF and QEMU, which are
    // what a hypervisor would run it with. And a data partition behind the ESP,
    // which the kernel has to find where the table put it.
    let _machines = declared(Machines::of(
        1,
        SMALL_GUEST_MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let parts = Parts::fetched();

    let mut fs = disk_guest(&parts, DISK_GUEST);
    fs.add("bin/busybox", 0o755, Entry::File(parts.busybox.clone()))
        .unwrap();
    let line = format!("console=ttyS0 panic=1 {}", atomos_testkit::qemu::FITTING);
    let uki = uki_of(&parts, &fs, b"ID=atomos\n", line.as_bytes());
    let disk = vm_disk(
        &at,
        &uki,
        vec![atomos_image::disk::Data {
            name: "data".to_owned(),
            bytes: 256 * 1024 * 1024,
            guid: guid(2),
        }],
    );

    let mut machine = Machine::start(
        &firmware(&at),
        &at,
        &machine::Machine {
            memory: SMALL_GUEST_MEMORY,
            disks: vec![booted_from(&disk)],
            ..described(&at)
        },
    );
    let said = plain(&machine.finished(Timeout::Boot.duration()));
    let probe = reported(&said);

    assert!(
        probe.contains_key("started"),
        "the firmware did not start the UKI off the disk's ESP:\n{said}"
    );
    assert_eq!(
        probe["partitions"], "6",
        "the ESP, the two slots with their verity partitions, and the data partition:\n{said}"
    );
    // The ESP is exactly the size the table gave it, in sectors: one
    // gibibyte, on every disk (Q-403).
    assert_eq!(
        probe["esp"],
        (atomos_boot_disk::disk::ESP / 512).to_string(),
        "{said}"
    );
}

/// The archive of a guest that runs `script` as its `/init` off a disk: the
/// disk's driver beside it, which nothing needed to start, since the guest is
/// its initrd alone.
fn disk_guest(parts: &Parts, script: &str) -> Initramfs {
    let mut fs = Initramfs::new();
    fs.add("init", 0o755, Entry::File(script.as_bytes().to_vec()))
        .unwrap();
    fs.add(
        "modules/virtio_blk.ko.xz",
        0o644,
        Entry::File(parts.module("drivers/block/virtio_blk.ko.xz")),
    )
    .unwrap();
    for directory in ["proc", "sys", "dev"] {
        fs.add(directory, 0o755, Entry::Directory).unwrap();
    }
    fs
}

/// What a guest of `script`, run by the static `busybox` with `files` beside
/// it, said on its serial console, booted with `words` after the serial
/// console's, the kernel's notices told too -- the level its audit records
/// are printed at, so that the serial line judges the boot (roadmap M4.97),
/// and what the guest reads back of the kernel's log -- in a workspace of
/// its own, `at`. The guest's lines are read as whole lines; it ends with
/// `PROBE done`.
#[expect(
    clippy::print_stderr,
    clippy::disallowed_macros,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b); test code writes its own standard error, granted by place (ci/owners.tsv)"
)]
fn busybox_guest_said(
    parts: &Parts,
    at: &Path,
    script: &str,
    files: Vec<(String, Vec<u8>)>,
    words: &[&str],
) -> String {
    let mut fs = disk_guest(parts, script);
    fs.add("bin/busybox", 0o755, Entry::File(parts.busybox.clone()))
        .unwrap();
    for (path, bytes) in files {
        fs.add(&path, 0o644, Entry::File(bytes)).unwrap();
    }
    let line = format!(
        "console=ttyS0 panic=1 {} loglevel=6 {}",
        atomos_testkit::qemu::FITTING,
        words.join(" ")
    );
    let uki = uki_of(parts, &fs, b"ID=atomos\n", line.as_bytes());
    std::fs::create_dir_all(at).expect("a directory for the boot");
    let disk = vm_disk(at, &uki, Vec::new());
    let mut machine = Machine::start(
        &firmware(at),
        at,
        &machine::Machine {
            memory: SMALL_GUEST_MEMORY,
            disks: vec![booted_from(&disk)],
            ..described(at)
        },
    );
    let said = plain(&machine.finished(Timeout::Boot.duration()));
    // The whole console, kept in the run's log as its evidence.
    eprintln!("the guest booted with {line}:\n{said}");
    assert!(
        said.contains("PROBE done"),
        "the guest did not reach the end of its script:\n{said}"
    );
    said
}

/// A partition's or a disk's identifier, the same on every run.
fn guid(last: u8) -> atomos_boot_disk::gpt::Guid {
    let mut bytes = [0x33; 16];
    bytes[15] = last;
    atomos_boot_disk::gpt::Guid::from_bytes(bytes)
}

/// The disk the `vm` target writes around `uki`, with `data` behind its ESP,
/// in the workspace `at`.
fn vm_disk(at: &Path, uki: &[u8], data: Vec<atomos_image::disk::Data>) -> PathBuf {
    let disk = at.join("vm.qcow2");
    let mut file = std::fs::File::create(&disk).expect("a writable disk file");
    atomos_image::disk::write(
        &atomos_image::disk::Layout {
            sector: atomos_boot_disk::sector::Size::Bytes512,
            guid: guid(0),
            boot: Some(atomos_image::disk::Boot {
                esp: guid(1),
                uki,
                beside: &[],
                system: None,
            }),
            data,
            whole: None,
        },
        &mut file,
    )
    .expect("a disk");
    disk
}

// --- atomos installer write's disks, shared with qemu/installer.rs ---------

/// What a disk holds before the medium is written onto it, where the medium
/// leaves a hole: not zeroes, so that a hole left unwritten shows.
const BEFORE: u8 = 0xee;

/// Where on each disk [`BEFORE`] is, and how long: a mebibyte in the free
/// space of the medium's ESP, which is a hole of the medium, and the last
/// mebibyte but its last 64 KiB -- where the table's backup goes -- where
/// what was there before says what it was (md's 0.90 superblock, 64 KiB to
/// 128 KiB before the end; a ZFS label). Each is zeroes once the medium is
/// written.
const STALE: [(u64, usize); 2] = [
    (512 << 20, 1 << 20),
    (
        atomos_boot_disk::disk::BOOT_DISK - (1 << 20),
        (1 << 20) - (64 << 10),
    ),
];

/// The vendor of systemd-boot's variables (the Boot Loader Interface),
/// as the hypervisor's firmware store names it.
const LOADER_VARIABLES: atomos_uuid::Uuid = atomos_qemu::variables::LOADER;

// --- atomos install --beside's disk and builds, shared with qemu/installer.rs

/// The other system's ESP on the disk: a gibibyte, a mebibyte in.
const THEIR_ESP: (u64, u64) = (2048, (1 << 30) / 512);

/// The other system's own filesystem, after its ESP: four mebibytes.
const THEIRS: (u64, u64) = (THEIR_ESP.0 + THEIR_ESP.1, 8192);

/// A disk at `at` of 24 GiB holding another system, as the laptop's did: its
/// ESP -- its boot loader, and a file the guest deletes through a mount of
/// its own -- and its filesystem after it, whose bytes are returned.
fn another_system_s_disk(at: &Path) -> Vec<u8> {
    let sectors = (24u64 << 30) / 512;
    let file = std::fs::File::create(at).expect("a disk");
    file.set_len(sectors * 512).expect("its size");
    let table = atomos_boot_disk::gpt::write(&atomos_boot_disk::gpt::Table {
        sector: atomos_boot_disk::sector::Size::Bytes512,
        guid: guid(10),
        sectors,
        partitions: vec![
            atomos_boot_disk::gpt::Partition {
                kind: atomos_boot_disk::gpt::Kind::EfiSystem,
                guid: guid(11),
                first: THEIR_ESP.0,
                sectors: THEIR_ESP.1,
                name: "EFI system partition".to_owned(),
            },
            atomos_boot_disk::gpt::Partition {
                kind: atomos_boot_disk::gpt::Kind::LinuxData,
                guid: guid(12),
                first: THEIRS.0,
                sectors: THEIRS.1,
                name: "their root".to_owned(),
            },
        ],
    })
    .expect("a table");
    let write = |bytes: &[u8], at: u64| {
        std::os::unix::fs::FileExt::write_all_at(&file, bytes, at).expect("written");
    };
    write(&table.front, 0);
    write(&table.back, (sectors - 33) * 512);
    let volume = atomos_fat::write::write(
        &[
            atomos_fat::write::File {
                path: "EFI/BOOT/BOOTX64.EFI",
                contents: b"MZ, the other system's boot loader",
            },
            atomos_fat::write::File {
                path: "EFI/OTHER/OLD.TXT",
                contents: b"deleted through a mount\n",
            },
        ],
        atomos_fat::write::Layout {
            hidden: u32::try_from(THEIR_ESP.0).expect("small"),
            sectors: u32::try_from(THEIR_ESP.1).expect("small"),
            sector: atomos_fat::boot::Sector::Bytes512,
        },
        // Unlabelled, as mkfs.fat leaves a volume it names nothing: the
        // other system's ESP, whose label the installation leaves alone.
        &atomos_fat::write::Format {
            label: *b"NO NAME    ",
            ..atomos_fat::write::Format::ESP
        },
    )
    .expect("their ESP");
    for piece in &volume.pieces {
        write(&piece.bytes, THEIR_ESP.0 * 512 + piece.at);
    }
    let theirs: Vec<u8> = (0..THEIRS.1 * 512)
        .map(|n| u8::try_from((n % 251) ^ ((n >> 12) % 7)).expect("a byte"))
        .collect();
    write(&theirs, THEIRS.0 * 512);
    theirs
}

/// The project of [`a_finished_build`]: one site, and the machine `laptop`
/// -- a file of `data/`, which the configuration check reads.
const PROJECT: &str = include_str!("../data/laptop/atomos.project.yaml");

/// The machine `laptop`'s file in [`PROJECT`], every choice of its written,
/// and its boot set the standard's: two disks, mirrored (Q-508).
const CHOICES: &str = include_str!("../data/laptop/laptop.atomos.yaml");

/// The machine `laptop` as the tests install it: [`CHOICES`] on its one
/// disk, a boot set of one, the finding of a machine of one disk
/// acknowledged -- by the digest of its facts, as the refusal of it says to
/// copy.
const LAPTOP: &str = concat!(
    include_str!("../data/laptop/laptop.atomos.yaml"),
    "boot:\n  disks: 1\nacknowledge:\n  - warning: single-disk-machine\n    digest: \
     1d8f3ba292b00b96d5385b0b709983289bf6f77f929bfbdb124bb2ec0499e50e\n    because: a test's \
     machine, whose one disk is thrown away with it\n"
);

/// The machine `name` of the project `project`, read as `atomos build`
/// reads it, the text of each of its machines' file `machine_text` --
/// [`LAPTOP`], or one of a test's own.
fn the_machine(project: &str, name: &str, machine_text: &str) -> atomos_config::schema::Config {
    let project =
        atomos_config::project::read(atomos_config::project::FILE, project).expect("parses");
    let every = project
        .machines
        .iter()
        .map(|entry| {
            let file = format!("{}.atomos.yaml", entry.name.value);
            let machine = atomos_config::project::image(&file, machine_text).expect("parses");
            (entry, file, machine)
        })
        .collect();
    let (_, _, config) =
        atomos_config::project::assemble_every(&project, atomos_config::project::FILE, every)
            .expect("assembled")
            .into_iter()
            .find(|(_, _, config)| config.name.value == name)
            .expect("the machine");
    config
}

/// The project `project` under `project/`, and a finished build of each of
/// `machines` -- its name, and what its system calls itself -- as
/// [`a_finished_build`] makes the laptop's, the text of each machine's
/// file `machine_text` -- [`LAPTOP`], or one of a test's own -- and the
/// project's keys holding its one db certificate. Each UKI carries atomos
/// Setup's profile beside the system's, as every image's does.
fn finished_builds(
    parts: &Parts,
    (project, machine_text): (&str, &str),
    machines: &[(&str, &'static [u8])],
) -> Vec<(String, Vec<u8>)> {
    let mut files = vec![
        (
            format!("project/{}", atomos_config::project::FILE),
            project.as_bytes().to_vec(),
        ),
        (
            "project/settings.yaml".to_owned(),
            b"hostname: laptop\n".to_vec(),
        ),
    ];
    // Every UKI laid out as a build lays one out, atomos Setup's profile
    // beside the system's (decision 0260), which a medium's entry starts.
    let policy = setup::policy_of_the_run();
    for (name, hostname) in machines {
        let (archive, line, image, held) =
            the_shipped_init_starting(parts, &root_named(&parts.busybox, hostname));
        let uki = setup::every_image_s_uki(parts, &archive, &line, &policy);
        let loader = signed(parts.loader.clone());
        let outputs = [
            ("uki", &uki),
            ("root", &image),
            ("root-verity", &held.partition),
            ("loader", &loader),
        ]
        .map(|(format, bytes)| atomos_engine::manifest::Output {
            format,
            bytes: bytes.len() as u64,
            sha256: atomos_engine::manifest::digest_of(&mut bytes.as_slice())
                .expect("hashed in memory"),
        });
        let record = atomos_engine::manifest::Manifest::of(
            &the_machine(project, name, machine_text),
            (
                atomos_engine::moment::of_version(VERSION).expect("a version"),
                VERSION,
            ),
            (&uki, &held.verity),
            outputs.into(),
        );
        files.extend([
            (
                format!("project/{name}.atomos.yaml"),
                machine_text.as_bytes().to_vec(),
            ),
            (format!("build/{name}.efi"), uki),
            (format!("build/{name}.root.raw"), image),
            (format!("build/{name}.root-verity.raw"), held.partition),
            (format!("build/{name}.loader.efi"), loader),
            (
                format!("build/{name}.manifest.json"),
                record.json().into_bytes(),
            ),
        ]);
    }
    // The project's one db certificate, in its keys above its machines'
    // own (Q-405), which every machine's build is held to.
    files.push((
        "project/atomos.project.keys/secure-boot-db.crt".to_owned(),
        signing().1.clone().into_bytes(),
    ));
    files
}

/// `files` in the guest's `fs`, with the directories they are in: the
/// project, its keys, and the builds.
fn with_finished_builds(fs: &mut Initramfs, files: Vec<(String, Vec<u8>)>) {
    for directory in ["project", "project/atomos.project.keys", "build"] {
        fs.add(directory, 0o755, Entry::Directory).unwrap();
    }
    for (path, contents) in files {
        fs.add(&path, 0o644, Entry::File(contents)).unwrap();
    }
}

#[test]
fn a_port_qemu_forwards_is_proven_its_own_by_its_own_listening_socket() {
    // What every machine reached over ssh rests on, asked of QEMU with
    // nothing to boot: a machine held before its first instruction, on QEMU's
    // user network, has the forwarded port's socket made in QEMU's own
    // process, listening at the address it is told -- which
    // `listening::started` proves, as `kept::with_ssh_forwarded` has it --
    // and a client then reaches QEMU there.
    let _machines = declared(Machines::of(
        1,
        atomos_testkit::qemu::MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let firmware = firmware(&at);
    let (machine, port) = atomos_testkit::listening::started(
        atomos_testkit::listening::Transport::Tcp,
        |port| {
            Ok(Machine::start(
                &firmware,
                &at,
                &machine::Machine {
                    start: machine::Start::Held,
                    cards: vec![atomos_testkit::qemu::card(
                        atomos_testkit::qemu::NETWORK_CARD,
                        None,
                        machine::Network::User {
                            forwards: vec![machine::Forward {
                                host: port,
                                guest: 22,
                            }],
                            address: None,
                        },
                    )],
                    ..described(&at)
                },
            ))
        },
        Machine::pid,
    )
    .expect("QEMU forwards a port of its own");
    let reached = std::net::TcpStream::connect(("127.0.0.1", port));
    drop(machine);
    assert!(reached.is_ok(), "{reached:?}");
}

/// What a machine described for QEMU to take is given, in mebibytes: it is
/// held before its first instruction.
const HELD_MEMORY: NonZeroU64 = machine::mebibytes(256);

proptest::proptest! {
    // Each case starts QEMU and swtpm: a few dozen are what a run of the
    // acceptance stage affords, against proptest's 256.
    #![proptest_config(atomos_testkit::properties::with_cases(24))]

    #[test]
    fn every_machine_described_is_one_qemu_takes_with_each_device_in_its_slot(
        (accelerator, processor, processors, bench, reboot) in (
            proptest::prop_oneof![
                proptest::strategy::Just(machine::Accelerator::Kvm),
                proptest::strategy::Just(machine::Accelerator::Emulated),
            ],
            proptest::prop_oneof![
                proptest::strategy::Just(machine::Processor::Newest),
                proptest::strategy::Just(machine::Processor::Model(BASELINE.oldest_model())),
            ],
            1_u32..4,
            proptest::prelude::any::<bool>(),
            proptest::prop_oneof![
                proptest::strategy::Just(machine::Reboot::Restarts),
                proptest::strategy::Just(machine::Reboot::Ends),
            ],
        ),
        disks in proptest::collection::vec(
            (
                0_u8..6,
                proptest::prelude::any::<bool>(),
                proptest::prelude::any::<bool>(),
                proptest::prelude::any::<bool>(),
            ),
            1..6,
        ),
        bound in proptest::collection::btree_set(0x10_u8..0x18, 0..3),
        unbound in proptest::collection::vec(0_u8..3, 0..3),
        // Where its clock starts: a day every month has, and a minute far
        // enough from the hour's end that the clock, running from it while
        // the machine is held, is still in it when asked.
        clock in proptest::option::of((1970_u32..2100, 1_u32..13, 1_u32..29, 0_u32..24, 0_u32..50)),
        (listens, ports, display, sound) in (
            proptest::prelude::any::<bool>(),
            0_usize..3,
            proptest::prop_oneof![
                proptest::strategy::Just(machine::Display::None),
                proptest::strategy::Just(machine::Display::Vga),
                proptest::strategy::Just(machine::Display::VirtioVga),
            ],
            proptest::sample::select(vec![machine::Sound::None, machine::Sound::Hda]),
        ),
    ) {
        // Declared once for all its cases, at the most one of them is given
        // -- one machine at a time, each case's stopped before the next
        // starts, on a display or not -- and held to the test's end: the run
        // holds a test to its one declaration, and one given back would leave
        // the machines of the cases after it undeclared.
        static DECLARED: std::sync::OnceLock<atomos_testkit::qemu::Declared> =
            std::sync::OnceLock::new();
        DECLARED.get_or_init(|| {
            declared(Machines::of(1, HELD_MEMORY, machine::Display::VirtioVga))
        });
        // The description's own refusals are its unit tests'; here every
        // machine is one it tells, and QEMU is asked whether it takes it --
        // every file of it in a directory whose name holds what QEMU reads
        // a key, a value or a protocol by, which QEMU itself then judges;
        // a directory whose path alone is longer than a socket's address
        // holds, as a run's under a deep cache, and its sockets named as a
        // machine of the longest name a machine has, a label's 63 bytes,
        // names its own.
        let workspace = workspace();
        let at = atomos_testkit::qemu::deeper_than_an_address(&workspace).join("a,b=c d:e");
        std::fs::create_dir_all(&at).expect("a directory");
        let longest = "m".repeat(63);
        let (handed, credentials) = handed_in(&at);
        let described = machine::Machine {
            accelerator,
            processor,
            processors: std::num::NonZeroU32::new(processors).expect("one at least"),
            memory: HELD_MEMORY,
            identity: if bench {
                atomos_testkit::qemu::bench(&at)
            } else {
                machine::Identity::Virtual
            },
            reboot,
            start: machine::Start::Held,
            clock: clock.map(|(year, month, day, hour, minute)| {
                format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:00")
                    .parse()
                    .expect("a moment")
            }),
            // A line QEMU listens on, or one it connects to, again and
            // again, where nothing listens yet: QEMU says so, and runs.
            serial: machine::Serial::Socket {
                socket: at.join(format!("{longest}.serial.sock")),
                log: at.join("serial.log"),
                listens,
            },
            tpm: Some(
                atomos_qemu::tpm::Tpm::named(&at, &format!("{longest}.tpm")).expect("a name"),
            ),
            monitor: at.join(format!("{longest}.qmp.sock")),
            disks: disks_in(&at, &disks),
            cards: cards_in(&at, &bound, &unbound),
            handed,
            credentials,
            ports: (0..ports)
                .map(|index| machine::Port {
                    name: format!("de.ts13.atomos.port{index}"),
                    end: machine::End::Socket(at.join(format!("port{index}.sock"))),
                })
                .collect(),
            display,
            sound,
            ..described(&at)
        };
        // The ends of its switch ports that are not QEMU's own, and its QMP:
        // reached through the directory's descriptor, as `atomos test`
        // reaches them.
        let directory = atomos_qemu::directory::Directory::open(&at).expect("its directory");
        let address = |socket: &Path| directory.address(socket).expect("an address");
        let _switches: Vec<std::os::unix::net::UnixDatagram> = described
            .cards
            .iter()
            .filter_map(|card| match &card.network {
                machine::Network::Datagram { remote, .. } => Some(
                    std::os::unix::net::UnixDatagram::bind(address(remote))
                        .expect("the switch's end"),
                ),
                _ => None,
            })
            .collect();
        let mut machine = Machine::start(&firmware(&workspace), &at, &described);
        let mut asked = atomos_qemu::monitor::Qmp::connect(&address(&described.monitor))
            .unwrap_or_else(|why| panic!("QEMU took no question: {}", atomos_error::said(&why)));
        let status = asked.asked(r#"{"execute":"query-status"}"#);
        proptest::prop_assert!(
            status.as_ref().is_ok_and(|status| status.contains("\"prelaunch\"")),
            "QEMU did not take {:?}: {:?}",
            described.arguments(),
            status
        );
        // Each device where the description put it, and nothing else on the
        // first bus: QEMU's own word for the slots. The description as the
        // harness starts it, which gives every machine the port its journal
        // leaves it by.
        let pci = asked
            .asked(r#"{"execute":"query-pci"}"#)
            .unwrap_or_else(|why| panic!("QEMU listed no devices: {}", atomos_error::said(&why)));
        proptest::prop_assert_eq!(
            in_slots(&pci),
            placed(&atomos_testkit::qemu::journalled(&described, &at))
        );
        // Its real-time clock where the description starts it: the PC's
        // own word for it, the time its CMOS holds.
        if let Some((year, month, day, hour, minute)) = clock {
            let time = asked
                .asked(r#"{"execute":"qom-get","arguments":{"path":"/machine","property":"rtc-time"}}"#)
                .unwrap_or_else(|why| panic!("QEMU said no time: {}", atomos_error::said(&why)));
            let time: atomos_json::Value = atomos_json::from_str(&time).expect("QMP answers JSON");
            let field = |name: &str| time["return"][name].as_u64().expect("a field of the time");
            proptest::prop_assert_eq!(
                (field("tm_year") + 1900, field("tm_mon") + 1, field("tm_mday"), field("tm_hour")),
                (u64::from(year), u64::from(month), u64::from(day), u64::from(hour)),
                "{}",
                time
            );
            proptest::prop_assert!(
                (u64::from(minute)..u64::from(minute) + 10).contains(&field("tm_min")),
                "{}",
                time
            );
        }
        // Its processor the one described, as its first processor's own
        // properties say: either has every instruction set of the baseline's
        // level and AES-NI; the oldest of the baseline has none of what lies
        // above it -- AVX-512, the SHA extensions, VAES -- so that a path a
        // library chooses at start for those takes its fallback there.
        let cpus = asked
            .asked(r#"{"execute":"query-cpus-fast"}"#)
            .unwrap_or_else(|why| panic!("QEMU listed no processor: {}", atomos_error::said(&why)));
        let cpus: atomos_json::Value = atomos_json::from_str(&cpus).expect("QMP answers JSON");
        let path = cpus["return"][0]["qom-path"].as_str().expect("a processor's path");
        let mut has = |feature: &str| {
            let answer = asked
                .asked(&format!(
                    r#"{{"execute":"qom-get","arguments":{{"path":"{path}","property":"{feature}"}}}}"#
                ))
                .unwrap_or_else(|why| panic!("no {feature}: {}", atomos_error::said(&why)));
            let answer: atomos_json::Value = atomos_json::from_str(&answer).expect("QMP answers JSON");
            answer["return"].as_bool().expect("a feature is on or off")
        };
        for feature in in_qemu_s_words(BASELINE).iter().chain(&["aes", "pclmulqdq"]) {
            proptest::prop_assert!(has(feature), "{} on {:?}", feature, processor);
        }
        if processor != machine::Processor::Newest {
            for feature in ["avx512f", "sha-ni", "vaes"] {
                proptest::prop_assert!(!has(feature), "{} on {:?}", feature, processor);
            }
        }
        // Its monitor serves one connection at a time: this one let go
        // before the machine is told to quit on its own.
        drop(asked);
        machine
            .quit(Timeout::Start.duration())
            .unwrap_or_else(|why| panic!("QEMU did not quit: {}", atomos_error::said(&why)));
        drop(machine);
    }
}

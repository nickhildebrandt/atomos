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

// atomos Setup started while a version is on trial, its boot-counting try
// given back (roadmap M8.32): a seam of its own.
#[path = "qemu/setup_try.rs"]
mod setup_try;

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

// A module only a soft dependency asks for, refused by the kernel, and the
// same module as a driver's need (roadmap M15.71): a seam of its own.
#[path = "qemu/soft_dependencies.rs"]
mod soft_dependencies;
// The machine's ID kept on the ESP it started from, or refused there and
// the ESP let go (Q-130): a seam of its own.
#[path = "qemu/machine_id.rs"]
mod machine_id;

// PID 1's wait for a USB stick's disk (B4-12): a seam of its own.
#[path = "qemu/stick.rs"]
mod stick;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;
use std::path::{Path, PathBuf};

use atomos_debian::relation::{self, Relation};
use atomos_engine::index::{Catalogue, Entry as Indexed};
use atomos_engine::store::Cache;
use atomos_engine::upstream::{Asked, Unfetched};
use atomos_hardware::level::{BASELINE, Level};
use atomos_image::initramfs::{Content as Entry, Initramfs};
use atomos_image::squashfs::{
    Attribute, Content, Node, Tree, Zstd as SquashfsZstd, write as write_squashfs,
};
use atomos_image::uki::{self, Payload, Section};
use atomos_oci::digest::{Digest, verified};
use atomos_oci::fetch::Fetcher;
use atomos_qemu::machine::{self, Bus};
use atomos_testkit::qemu::{
    Firmware, Machine, beside, booted_from, described, esp, plain, workspace,
};
use atomos_testkit::timeout::Timeout;

use drivers::{FOR_THE_INITRAMFS, initramfs_modules, measured, measured_line};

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
}

/// The package whose dependency is the kernel an image of the release gets.
const KERNEL: &str = "linux-image-amd64";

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

/// The package `fsck.fat` is in, and where in it.
const FSCK_FAT: (&str, &str) = ("dosfstools", "usr/sbin/fsck.fat");

/// The modules the guests load, below the kernel's `kernel/` directory: the
/// only ones taken out of its package -- the disk's driver, dm-verity's
/// with what it needs and the kernel's hash for programs, which find the
/// slot and read it, and the system's own two; FAT and the character sets
/// Debian's kernel mounts it with by default, for the guest that writes an
/// ESP through a mount of its own; efivarfs, through which that guest
/// writes and reads the firmware's variables; minix, a module every
/// image blocks and none ships, which the guest that asks the kernel to
/// load it is refused ([`blocked`]); and a USB stick's drivers, from its
/// xHCI controller's to SCSI disks', as an image's are.
const MODULES: [&str; 34] = [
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
    "drivers/usb/common/usb-common.ko.xz",
    "drivers/usb/core/usbcore.ko.xz",
    "drivers/usb/host/xhci-hcd.ko.xz",
    "drivers/usb/host/xhci-pci.ko.xz",
    "drivers/scsi/scsi_common.ko.xz",
    "drivers/scsi/scsi_mod.ko.xz",
    "drivers/usb/storage/usb-storage.ko.xz",
    "drivers/scsi/sd_mod.ko.xz",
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
    fn fetched() -> Self {
        let root = kept_in();
        std::fs::create_dir_all(&root).expect("a place for the parts");
        // One test at a time asks, fetches and unpacks; the others wait for
        // it, and then find what it kept.
        let lock = std::fs::File::create(root.join("lock")).expect("the parts' lock");
        let _alone = atomos_syscall_process::locked::Locked::exclusive(lock)
            .expect("the parts, to themselves");

        let archive = Debian::asked(&root);
        let image = kernel_named(&archive.newest(KERNEL).depends)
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

        Self {
            kernel,
            release,
            modules,
            busybox: archive.busybox(),
            stub: boot.remove("stub").unwrap_or_default(),
            loader: boot.remove("loader").unwrap_or_default(),
            fsck_fat,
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
    store: Cache,
    catalogue: Catalogue,
}

impl Debian {
    /// The archive as it is now, or -- where it cannot be asked -- as it was
    /// when it last answered here, which is said.
    fn asked(root: &Path) -> Self {
        let client = Fetcher::default();
        let store = Cache::at(root.join("store")).expect("a store for what the archive said");
        let fetch = |url: &str| client.bytes(url, FETCHED).map_err(Unfetched::from);
        let heard = atomos_engine::upstream::ask(
            &atomos_modules::registry().expect("the modules register"),
            &store,
            true,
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
        let (catalogue, _) = atomos_engine::index::read(&heard.indexes, &store, &fetch)
            .expect("the indexes the release files name");
        Self {
            client,
            store,
            catalogue,
        }
    }

    /// The newest package of this name the indexes name for the machine.
    fn newest(&self, name: &str) -> &Indexed {
        self.catalogue
            .newest(name, "amd64")
            .unwrap_or_else(|| panic!("the indexes name no {name} for amd64"))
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
            let deb = self
                .client
                .bytes(&package.url, package.size)
                .unwrap_or_else(|error| panic!("{}: {}", package.url, atomos_error::said(&error)));
            assert_eq!(
                deb.len() as u64,
                package.size,
                "{} is not the size the index names",
                package.url
            );
            let digest = Digest::read(&format!("sha256:{}", package.sha256))
                .expect("the index names a digest");
            let deb = verified(&digest, deb)
                .unwrap_or_else(|error| panic!("{}: {}", package.url, atomos_error::said(&error)));
            taken(&deb, wanted)
        })
    }

    /// A static `busybox`: the newest `busybox-static`, kept in the store
    /// by its hash, as a build takes its rescue shell.
    fn busybox(&self) -> Vec<u8> {
        let fetch = |url: &str| self.client.bytes(url, FETCHED).map_err(Unfetched::from);
        atomos_engine::rescue::shell(&self.catalogue, &self.store, &fetch)
            .expect("a static busybox")
            .0
            .program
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
    let list = atomos_cryptography::digest::sha256(listed.as_bytes())[..8]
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
        std::fs::rename(&partial, &place).expect("kept by its hash");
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
    for module in atomos_init::boot::MODULES
        .iter()
        .chain(atomos_init::verity::MODULES)
        .chain([&atomos_init::esp::EFIVARS_MODULE])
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

/// Noise that does not compress, so the block handling is exercised on its own
/// terms rather than on how well a repeated byte squeezes.
fn noise(len: usize) -> Vec<u8> {
    (0..len)
        .map(|index| {
            let scrambled = (index as u64).wrapping_mul(2_654_435_761) >> 11;
            u8::try_from(scrambled & 0xFF).unwrap()
        })
        .collect()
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
const GUEST: &str = r#"#!/bin/busybox sh
B=/bin/busybox
$B mount -t proc proc /proc
$B mount -t devtmpfs dev /dev
$B insmod /modules/virtio_blk.ko.xz
$B insmod /modules/squashfs.ko.xz
$B insmod /modules/overlay.ko.xz
n=0
while [ ! -b /dev/vda2 ] && [ $n -lt 100 ]; do $B usleep 100000; n=$((n + 1)); done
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
fn signing() -> &'static (atomos_engine::secure_boot::Signer, String) {
    static SIGNING: std::sync::OnceLock<(atomos_engine::secure_boot::Signer, String)> =
        std::sync::OnceLock::new();
    SIGNING.get_or_init(|| {
        let (key, certificate) = atomos_engine::secure_boot::made_for_a_project("acceptance")
            .expect("a key of the run's own");
        let signer = atomos_engine::secure_boot::Signer::new(key.expose_secret(), &certificate)
            .expect("the key and its certificate");
        (signer, certificate)
    })
}

/// [`signing`]'s key.
fn signer() -> &'static atomos_engine::secure_boot::Signer {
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
const VERSION: &str = "20261213T0000Z";

/// `system` padded to whole verity blocks and held by its verity partition,
/// as a build holds the system it packs (decision 0061): what goes into a
/// disk's slot A.
fn held(system: &[u8]) -> (Vec<u8>, atomos_image::verity::Written) {
    let mut image = system.to_vec();
    image.resize(image.len().next_multiple_of(atomos_image::verity::BLOCK), 0);
    let written =
        atomos_image::verity::write(&image, [0x5a; 32], [0xa5; 16]).expect("whole blocks");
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
    beside: &[atomos_image::fat::File<'_>],
) -> PathBuf {
    let disk = at.join("installed.qcow2");
    let mut file = std::fs::File::create(&disk).expect("a writable disk file");
    atomos_image::disk::write(
        &atomos_image::disk::Layout {
            sector: atomos_image::sector::Size::Bytes512,
            guid: guid(0),
            esp: guid(1),
            uki,
            beside,
            system: Some(atomos_image::disk::System {
                image: system,
                verity: &written.partition,
                held: written.verity,
                version: VERSION,
                loader: &signed(parts.loader.clone()),
                proof: None,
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
        b"console=ttyS0 panic=1",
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
            memory: machine::mebibytes(2048),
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
    let parts = Parts::fetched();
    let at = workspace();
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
echo written > /etc/from-the-overlay && echo "PROBE writable"
$B test -e /proc/self && echo "PROBE proc carried"
$B test -c /dev/null && echo "PROBE dev carried"
$B unshare -U $B true && echo "PROBE namespaces allowed"
$B grep ' /proc proc ' /proc/mounts | $B grep -q 'nosuid,nodev,noexec' && echo "PROBE proc_flags inert"
$B grep ' /sys sysfs ' /proc/mounts | $B grep -q 'nosuid,nodev,noexec' && echo "PROBE sys_flags inert"
$B grep ' /dev devtmpfs ' /proc/mounts | $B grep -q 'nosuid' && echo "PROBE dev_flags nosuid"
$B grep -q ' /efi vfat ' /proc/mounts && echo "PROBE efi mounted" || echo "PROBE efi unmounted"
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

/// Where a program of ours is, built the way it ships: a release build,
/// linked dynamically against Debian's C library (decision 0039) -- the
/// binary `binary`, of the package `package`; in a measured run, built so
/// for measuring ([`atomos_testkit::measured::programs`]).
///
/// Built by the `effect` stage before the tests run, not from inside one. A
/// `cargo build` nested inside a `cargo test` waits on the outer run's lock on
/// the target directory, which turned this into a test that passed most of the
/// time — and a test that fails sometimes is worse than none (§7).
fn built(binary: &str, package: &str) -> PathBuf {
    let path = atomos_testkit::measured::programs().join(binary);
    assert!(
        path.exists(),
        "{} is not there. The effect stage builds it; running this test by hand needs\n  \
         cargo build -p {package} --release",
        path.display()
    );
    path
}

/// The init the way it ships, as the archive's `/init`, with what it needs
/// to start.
fn add_the_init(fs: &mut Initramfs) {
    let init = std::fs::read(built("atomos-init", "atomos-init")).expect("the init is readable");
    add_with_its_libraries(fs, "init", init);
}

/// A program at `path` in the archive, with what it needs to start: its
/// loader, the libraries it names and the ones those name in turn, the build
/// machine's -- Debian 13's, as an image's are -- where the loader looks for
/// them, as an image's initramfs carries them.
fn add_with_its_libraries(fs: &mut Initramfs, path: &str, binary: Vec<u8>) {
    add_with_their_libraries(fs, vec![(path, binary)]);
}

/// [`add_with_its_libraries`] of each of `programs`, a library they share
/// added once.
fn add_with_their_libraries(fs: &mut Initramfs, programs: Vec<(&str, Vec<u8>)>) {
    for (path, bytes) in with_their_libraries(programs) {
        fs.add(&path, 0o755, Entry::File(bytes)).unwrap();
    }
    fs.add("lib", 0o777, Entry::Symlink("usr/lib".to_owned()))
        .unwrap();
}

/// Each of `programs` at its path, with what they need to start: their
/// loader and the libraries they name and those name in turn, each once,
/// the build machine's -- Debian 13's, as an image's are -- where the
/// loader looks for them, paths relative to the root.
fn with_their_libraries(programs: Vec<(&str, Vec<u8>)>) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut wanted = Vec::new();
    let mut interpreters = std::collections::BTreeSet::new();
    for (path, binary) in programs {
        let program = atomos_image::elf::read(&binary).expect("a program");
        out.push((path.to_owned(), binary));
        interpreters.insert(
            program
                .interpreter
                .expect("a dynamic program names its loader"),
        );
        wanted.extend(program.needed);
    }
    for interpreter in interpreters {
        out.push((
            interpreter.trim_start_matches('/').to_owned(),
            std::fs::read(&interpreter).expect("the loader is readable"),
        ));
    }
    let mut added = std::collections::BTreeSet::new();
    while let Some(library) = wanted.pop() {
        if !added.insert(library.clone()) {
            continue;
        }
        let bytes = std::fs::read(format!("/usr/lib/x86_64-linux-gnu/{library}"))
            .expect("the library is on the build machine");
        wanted.extend(atomos_image::elf::read(&bytes).expect("a library").needed);
        out.push((format!("usr/lib/x86_64-linux-gnu/{library}"), bytes));
    }
    out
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
/// and the UKI that starts it ([`the_shipped_init_s_system`]).
fn image_with_the_shipped_init(parts: &Parts, at: &Path) -> PathBuf {
    let (image, system, written) = the_shipped_init_s_system(parts);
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
    the_shipped_init_starting_with(parts, root, initramfs_modules(parts))
}

/// [`the_shipped_init_starting`], its initramfs carrying the tree of
/// modules `modules` -- each file by its place below the module directory.
fn the_shipped_init_starting_with(
    parts: &Parts,
    root: &[u8],
    modules: Vec<(String, Vec<u8>)>,
) -> (Initramfs, String, Vec<u8>, atomos_image::verity::Written) {
    let mut fs = Initramfs::new();
    add_the_init(&mut fs);
    add_these_modules(modules, &mut fs);
    let (system, written) = held(root);
    let line = measured(parts, &mut fs, &the_image_s_line(&written));
    add_the_line(&mut fs, &line);
    (fs, line, system, written)
}

/// The command line the UKI of the system `written` holds, as a build
/// writes one: the writable layer's share, every word that hardens the
/// kernel, and the root hash with how the system is read (decision 0061) --
/// and the serial console a test reads, and `panic=1`, which ends a run that
/// panics at once.
fn the_image_s_line(written: &atomos_image::verity::Written) -> String {
    format!(
        "console=ttyS0 panic=1 atomos.upper_size=50% {} {}",
        atomos_config::expectations::KERNEL_COMMAND_LINE.join(" "),
        written.verity.cmdline()
    )
}

/// `line`, the UKI's command line, carried again in the archive where
/// `atomos-init` reads the image's own: its `boot::COMMAND_LINE`, as the
/// build's `deliver` writes it (decision 0102).
fn add_the_line(fs: &mut Initramfs, line: &str) {
    fs.add(
        atomos_init::boot::COMMAND_LINE,
        0o644,
        Entry::File(line.as_bytes().to_vec()),
    )
    .unwrap();
}

#[test]
fn atomos_init_brings_up_the_overlay_and_hands_over() {
    let parts = Parts::fetched();
    let at = workspace();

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
    for (flags, what) in [
        ("proc_flags", "/proc without nosuid, nodev and noexec"),
        ("sys_flags", "/sys without nosuid, nodev and noexec"),
        ("dev_flags", "/dev without nosuid"),
    ] {
        assert!(
            probe.contains_key(flags),
            "{what}: systemd keeps what it finds mounted:\n{said}"
        );
    }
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

/// Verifies: STD-SEC-47 (CONTRIBUTING §15.3), first half -- no rescue shell unasked -- class P.
#[test]
fn a_boot_that_cannot_continue_says_so_and_stops() {
    // The failure path, which is the one nobody exercises until they need it.
    // The command line names no verified root, so PID 1 gets as far as
    // looking for the system and finds nothing to start.
    let parts = Parts::fetched();
    let at = workspace();
    build_initless_image(&parts, &at, "console=ttyS0 panic=1");

    // Waited for the machine to stop, not for the last line of the message: a
    // shell would come after that line, and a read that ended there would
    // make the negative assertion below true for the wrong reason.
    let said = boot_expecting_failure(&at, &["reboot: System halted"]);
    assert_eq!(
        said.matches("cannot start this system").count(),
        1,
        "no message a person could act on, or the same one twice -- the console is the \
         init's standard error as well:\n{said}"
    );
    // Every machine reads its system from its slot (decision 0063), and the
    // command line names none.
    assert!(
        said.contains("while: finding the system"),
        "the message does not say what was being attempted:\n{said}"
    );
    assert!(
        said.contains("names no verified root"),
        "the message does not say why:\n{said}"
    );
    assert!(
        said.contains("The machine will stop"),
        "it did not say that it is stopping:\n{said}"
    );
    assert!(
        !said.contains("rescue shell at"),
        "a shell appeared without anybody asking for one:\n{said}"
    );
}

/// Verifies: STD-SEC-47 (CONTRIBUTING §15.3), its second half, class P.
#[test]
fn the_rescue_shell_appears_only_when_it_was_asked_for() {
    // Same broken boot, with atomos.rescue on the command line. The difference
    // has to be visible, because "there is no shell on purpose" is only true
    // if the parameter that opens one does something.
    let parts = Parts::fetched();
    let at = workspace();
    build_initless_image(&parts, &at, "console=ttyS0 panic=1 atomos.rescue");

    // Waited for the shell itself, not for init saying it is starting one:
    // init says so before it hands over, and the line was there for years
    // while busybox, started under its own name, printed its help and ended
    // -- which, as PID 1, is a kernel panic. Its prompt ends no line, so it
    // is waited for at the end of what the machine said.
    let machine = Machine::start(
        &firmware(&at),
        &at,
        &machine::Machine {
            memory: machine::mebibytes(1024),
            disks: vec![esp(&at.join("esp"))],
            ..described(&at)
        },
    );
    let said = plain(&machine.until_asked(
        SHELL_PROMPT,
        &["no shell to start", "Kernel panic"],
        Timeout::Boot.duration(),
    ));
    assert!(
        said.contains("A rescue shell was asked for"),
        "the message still says the machine will stop:\n{said}"
    );
    let announced = said
        .find("starting the rescue shell at /bin/busybox")
        .unwrap_or_else(|| panic!("the shell that was asked for was not started:\n{said}"));
    assert!(
        said[announced..].contains(SHELL_PROMPT),
        "the shell was started and did not ask for anything:\n{said}"
    );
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
    let (first, sectors) = atomos_image::disk::place(&[], atomos_image::sector::Size::Bytes512).esp;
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
        atomos_image::disk::boot_image(VERSION).replace('/', "\\")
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
/// line the image's own, `line`: every word that hardens it in effect.
fn handed_over_with(said: &str, line: &str) {
    let probe = reported(said);
    assert_eq!(
        probe.get("handover").copied(),
        Some("1"),
        "the real init is not PID 1:\n{said}"
    );
    let given = probe
        .get("cmdline")
        .unwrap_or_else(|| panic!("the kernel's command line was not reported:\n{said}"));
    assert_eq!(given.trim(), line, "{said}");
    let words: Vec<&str> = given.split_whitespace().collect();
    for word in atomos_config::expectations::KERNEL_COMMAND_LINE {
        assert!(words.contains(word), "{word} is not in effect:\n{said}");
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
    let parts = Parts::fetched();
    let at = workspace();
    let (disk, line) = the_shipped_init_s_disk(&parts, &at);
    let firmware = firmware_with_an_entry(&at, false, r"\EFI\BOOT\BOOTX64.EFI", &VENDOR_DATA);
    let mut machine = Machine::start(
        &firmware,
        &at,
        &machine::Machine {
            memory: machine::mebibytes(2048),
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
    let parts = Parts::fetched();
    let at = workspace();
    let (disk, _) = the_shipped_init_s_disk(&parts, &at);
    let handed = [&VENDOR_DATA[..], &utf_16(" console=ttyS0")].concat();
    let firmware = firmware_with_an_entry(&at, false, &the_uki_s_path(), &handed);
    let machine = Machine::start(
        &firmware,
        &at,
        &machine::Machine {
            memory: machine::mebibytes(2048),
            disks: vec![booted_from(&disk)],
            ..described(&at)
        },
    );
    let said = plain(&machine.until_any(
        &["reboot: System halted", "PROBE done", "Kernel panic"],
        Timeout::Boot.duration(),
    ));
    for needle in [
        "while: holding the kernel's command line to the image's own",
        "where the image's says console=ttyS0, it says \\u{ac4e}\\u{8108}",
        "The machine will stop",
        "reboot: System halted",
    ] {
        assert!(said.contains(needle), "{needle:?} was not said:\n{said}");
    }
    assert!(
        !said.contains("PROBE handover"),
        "the system was started:\n{said}"
    );
}

/// Verifies: STD-SEC-37 (the running line is the image's, every hardening word in effect)
/// and STD-SEC-47 (`atomos.rescue` reaches the machine only in the signed UKI's line), class P.
#[test]
fn under_secure_boot_the_image_s_line_holds_whatever_an_entry_hands_the_uki() {
    // Secure Boot on, the UKI started by the entry itself with a command
    // line of the entry's -- a shell for an init, the lockdown lifted, the
    // rescue shell: the stub drops it for the line the signature covers.
    let parts = Parts::fetched();
    let at = workspace();
    let (disk, line) = the_shipped_init_s_disk(&parts, &at);
    let handed = utf_16("init=/bin/sh lockdown=none atomos.rescue");
    let firmware = firmware_with_an_entry(&at, true, &the_uki_s_path(), &handed);
    let mut machine = Machine::start(
        &firmware,
        &at,
        &machine::Machine {
            memory: machine::mebibytes(2048),
            disks: vec![booted_from(&disk)],
            ..described(&at)
        },
    );
    let said = plain(&machine.finished(Timeout::Boot.duration()));
    handed_over_with(&said, &line);
}

/// What busybox's shell says when it is ready for a command: as root, in its
/// home -- `/`, which is what the kernel gives PID 1 as `HOME`.
const SHELL_PROMPT: &str = "~ # ";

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
                atomos_init::boot::MODULE_DIRECTORY.trim_start_matches('/')
            ),
            0o644,
            Entry::File(bytes),
        )
        .unwrap();
    }
}

/// An initramfs with our init, its modules and a shell, and a command line
/// that names no system for it to find, on the ESP of a workspace: nothing
/// to start.
fn build_initless_image(parts: &Parts, at: &Path, cmdline: &str) {
    let mut fs = Initramfs::new();
    add_the_init(&mut fs);
    add_the_modules(parts, &mut fs);
    fs.add("bin/busybox", 0o755, Entry::File(parts.busybox.clone()))
        .unwrap();
    let cmdline = measured(parts, &mut fs, cmdline);
    add_the_line(&mut fs, &cmdline);
    let image = uki_of(parts, &fs, b"ID=atomos\n", cmdline.as_bytes());
    let boot = at.join("esp/EFI/BOOT");
    std::fs::create_dir_all(&boot).expect("a writable workspace");
    std::fs::write(boot.join("BOOTX64.EFI"), image).expect("a writable ESP");
}

/// Boot something that is meant to fail, and return what it said.
///
/// Unlike [`boot`], this does not wait for the guest to power itself off — a
/// machine that has stopped, or is sitting at a rescue prompt, never will.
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
            memory: machine::mebibytes(1024),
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
/// this guest is its initrd alone.
const DISK_GUEST: &str = r#"#!/bin/busybox sh
B=/bin/busybox
$B mount -t proc proc /proc
$B mount -t sysfs sys /sys
$B mount -t devtmpfs dev /dev
$B insmod /modules/virtio_blk.ko.xz
$B sleep 1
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
    let parts = Parts::fetched();
    let at = workspace();

    let mut fs = disk_guest(&parts, DISK_GUEST);
    fs.add("bin/busybox", 0o755, Entry::File(parts.busybox.clone()))
        .unwrap();
    let uki = uki_of(&parts, &fs, b"ID=atomos\n", b"console=ttyS0 panic=1");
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
            memory: machine::mebibytes(1024),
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
        (atomos_image::disk::ESP / 512).to_string(),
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

/// A partition's or a disk's identifier, the same on every run.
fn guid(last: u8) -> atomos_image::gpt::Guid {
    let mut bytes = [0x33; 16];
    bytes[15] = last;
    atomos_image::gpt::Guid::from_bytes(bytes)
}

/// The disk the `vm` target writes around `uki`, with `data` behind its ESP,
/// in the workspace `at`.
fn vm_disk(at: &Path, uki: &[u8], data: Vec<atomos_image::disk::Data>) -> PathBuf {
    let disk = at.join("vm.qcow2");
    let mut file = std::fs::File::create(&disk).expect("a writable disk file");
    atomos_image::disk::write(
        &atomos_image::disk::Layout {
            sector: atomos_image::sector::Size::Bytes512,
            guid: guid(0),
            esp: guid(1),
            uki,
            beside: &[],
            system: None,
            data,
            whole: None,
        },
        &mut file,
    )
    .expect("a disk");
    disk
}

// --- atomos installer write, as root, onto block devices -----------------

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
        atomos_image::disk::BOOT_DISK - (1 << 20),
        (1 << 20) - (64 << 10),
    ),
];

/// The project the medium is written of: the laptop's, and a second
/// machine, the desk, each with its system -- told apart by what it calls
/// itself -- and its entry in the medium's menu.
fn two_machines() -> String {
    format!("{PROJECT}  - name: desk\n    instances: one\n")
}

/// What the desk's system calls itself.
const DESK: &[u8] = b"atomos-desk-probe\n";

/// A disk at `at` as large as a boot disk is held to be, sparse, holding
/// [`BEFORE`] at each of [`STALE`] and nothing anywhere else.
fn a_disk_with_something_stale(at: &Path) {
    use std::os::unix::fs::FileExt as _;
    let file = std::fs::File::create(at).expect("a writable workspace");
    file.set_len(atomos_image::disk::BOOT_DISK)
        .expect("a sparse disk");
    for (offset, length) in STALE {
        file.write_all_at(&vec![BEFORE; length], offset)
            .expect("something stale on it");
    }
}

/// What PID 1 does in the guest that writes the installer medium: the
/// shipped `atomos` as root, the finished builds of the project's two
/// machines, onto two whole disks of its own -- `/dev/vdb`, of 512-byte
/// sectors, and `/dev/vdc`, of 4096 -- each in the sectors the kernel says
/// of it, confirmed by its name under `--yes`, and the sectors it says of
/// each reported, so that a guest whose disks are not of those sizes fails
/// the test rather than passing it for the wrong reason. Under `--yes` with
/// another disk's name first: refused, nothing written. The device links
/// udev would make under `/dev/block` made by hand, as nothing else here
/// would.
fn medium_guest() -> String {
    r#"#!/bin/busybox sh
B=/bin/busybox
$B mount -t proc proc /proc
$B mount -t sysfs sys /sys
$B mount -t devtmpfs dev /dev
$B insmod /modules/virtio_blk.ko.xz
n=0
while { [ ! -b /dev/vdb ] || [ ! -b /dev/vdc ]; } && [ $n -lt 100 ]; do $B usleep 100000; n=$((n + 1)); done
$B mkdir -p /dev/block /cache
for device in /sys/class/block/*; do
    $B ln -s ../$($B basename $device) /dev/block/$($B cat $device/dev)
done
$B mount -t tmpfs tmpfs /cache
/usr/bin/atomos --yes=vdc installer write /dev/vdb /project/atomos.project.yaml \
    --images /build --cache /cache > /other.txt 2>&1
echo "PROBE other-name $?"
$B cat /other.txt
for disk in vdb vdc; do
    echo "PROBE $disk-sectors $($B cat /sys/block/$disk/queue/logical_block_size)"
    /usr/bin/atomos --yes=$disk installer write /dev/$disk /project/atomos.project.yaml \
        --images /build --cache /cache > /$disk.txt 2>&1
    echo "PROBE $disk-written $?"
    $B cat /$disk.txt
done
$B sync
echo PROBE done
$B poweroff -f
"#
    .to_owned()
}

/// The UKI of the guest that writes the installer medium: its script,
/// busybox, the shipped `atomos` and the finished builds of
/// [`two_machines`].
fn medium_guest_image(parts: &Parts) -> Vec<u8> {
    let mut fs = disk_guest(parts, &medium_guest());
    fs.add("bin/busybox", 0o755, Entry::File(parts.busybox.clone()))
        .unwrap();
    add_with_its_libraries(
        &mut fs,
        "usr/bin/atomos",
        std::fs::read(built("atomos", "atomos-cli")).expect("atomos is readable"),
    );
    let builds = finished_builds(
        parts,
        (&two_machines(), LAPTOP),
        &[("laptop", PROBE), ("desk", DESK)],
    );
    with_finished_builds(&mut fs, builds, &["laptop", "desk"]);
    // Measured in a measured run: the guest runs `atomos`.
    let line = measured(parts, &mut fs, "console=ttyS0 panic=1");
    uki_of(parts, &fs, b"ID=atomos\n", line.as_bytes())
}

/// That the medium on the disk `medium`, of `sector` sectors, is laid out
/// in them -- its table's header in the second, its ESP's FAT counting in
/// them, as atomos's own reader and the shared ESP editor of the init each
/// find it -- carries both machines' UKIs and entries, and that each stale
/// range is zeroes now, as `said` tells.
fn laid_out_in(medium: &Path, sector: atomos_image::sector::Size, said: &str) {
    use std::os::unix::fs::FileExt as _;
    assert_eq!(
        atomos_image::read::sector(medium).expect("a table"),
        sector,
        "{} is laid out in other sectors:\n{said}",
        medium.display()
    );
    let esp = atomos_image::read::esp(medium).expect("an ESP");
    assert_eq!(
        esp.sector, sector,
        "the ESP's FAT counts otherwise:\n{said}"
    );
    let file = std::fs::File::open(medium).expect("the medium");
    let shared = atomos_init::esp::shared::Shared::open(&file, esp.at, esp.size)
        .expect("FAT32 in the disk's sectors");
    for machine in ["laptop", "desk"] {
        for path in [
            atomos_image::installer::boot_image(machine, VERSION),
            atomos_image::installer::entry(machine),
        ] {
            assert!(
                shared.file(&path, WHOLE).expect("read").is_some(),
                "{path} is not on the medium's ESP:\n{said}"
            );
        }
    }
    for (offset, length) in STALE {
        let mut stale = vec![0; length];
        file.read_exact_at(&mut stale, offset).expect("read");
        assert!(
            stale.iter().all(|byte| *byte == 0),
            "what was at {offset} on {} before is still there:\n{said}",
            medium.display()
        );
    }
}

/// The vendor of systemd-boot's variables, as the firmware's store keeps
/// a GUID.
const LOADER_VARIABLES: atomos_qemu::variables::Guid = atomos_qemu::variables::Guid::new(
    0x4a67_b082,
    0x0a4c,
    0x41cf,
    [0xb6, 0xc7, 0x44, 0x0b, 0x29, 0xbb, 0x8c, 0x4f],
);

/// The machine started from the medium on `medium`, presented in `sector`
/// sectors: the firmware starts systemd-boot from its ESP, which starts the
/// entry `chosen` -- as `systemctl reboot --boot-loader-entry` chooses one,
/// in its `LoaderEntryOneShot` variable -- or, where none is, the project's
/// first machine when its menu's time is up; that machine's UKI the init
/// that ships, and the init its system, which reports itself as `expected`.
fn started_from_the_medium(
    at: &Path,
    medium: &Path,
    sector: atomos_image::sector::Size,
    (chosen, expected): (Option<&str>, &str),
) {
    std::fs::create_dir_all(at).expect("a directory for the start");
    let firmware = match chosen {
        Some(entry) => firmware(at).changed(at, "chosen.vars.fd", |store| {
            store
                .set(
                    "LoaderEntryOneShot",
                    LOADER_VARIABLES,
                    atomos_qemu::variables::BOOT,
                    &utf_16(&format!("{entry}\0")),
                )
                .expect("room");
        }),
        None => firmware(at),
    };
    let mut machine = Machine::start(
        &firmware,
        at,
        &machine::Machine {
            memory: machine::mebibytes(1024),
            disks: vec![machine::Disk {
                format: machine::Format::Raw,
                written: machine::Written::Discarded,
                block: sector.block(),
                ..booted_from(medium)
            }],
            ..described(at)
        },
    );
    let said = plain(&machine.finished(Timeout::Boot.duration()));
    drop(machine);
    let atomos = reported(&said);
    assert_eq!(
        atomos.get("hostname").copied(),
        Some(expected),
        "{expected} did not start from the medium on {}:\n{said}",
        medium.display()
    );
    assert!(
        atomos.contains_key("handover") && atomos.contains_key("done"),
        "{said}"
    );
}

#[test]
fn atomos_installer_write_lays_a_medium_out_in_each_disk_s_sectors_and_it_starts() {
    // Decision 0133 and Q-324, the whole way onto block devices, as root,
    // with the binary that ships: what no host test may do, since only root
    // makes a device to write onto. The guest is root and has two disks of
    // its own, files here: one of 512-byte sectors and one of 4096 -- an
    // Advanced Format 4Kn disk, which virtio answers in as a 4Kn NVMe drive
    // does. Onto each the installer writes the project's medium -- the
    // laptop and the desk, each its system beside the ESP and its entry in
    // the menu -- laid out in the sectors the kernel says of it (BLKSSZGET),
    // every hole zeroed past the page cache, confirmed by the disk's name.
    // Each medium then starts a machine, presented in its own sectors: the
    // 512 one the laptop, the first, which starts when nobody chooses; the
    // 4096 one the desk, chosen.
    let parts = Parts::fetched();
    let at = workspace();
    let uki = medium_guest_image(&parts);
    let disk = vm_disk(&at, &uki, Vec::new());
    let (small, large) = (at.join("small.raw"), at.join("large.raw"));
    a_disk_with_something_stale(&small);
    a_disk_with_something_stale(&large);

    let mut machine = Machine::start(
        &firmware(&at),
        &at,
        &machine::Machine {
            memory: machine::mebibytes(2048),
            disks: vec![
                booted_from(&disk),
                beside(&small, Bus::Virtio, 0),
                machine::Disk {
                    block: atomos_image::sector::Size::Bytes4096.block(),
                    ..beside(&large, Bus::Virtio, 1)
                },
            ],
            ..described(&at)
        },
    );
    let said = plain(&machine.finished(Timeout::Scenario.duration()));
    // Stopped before the disks are read: the bytes are the ones a machine
    // that is no longer there left.
    drop(machine);
    let probe = reported(&said);
    assert!(
        said.contains("PROBE done"),
        "the guest did not reach the end of its script:\n{said}"
    );
    assert_eq!(
        (probe.get("vdb-sectors"), probe.get("vdc-sectors")),
        (Some(&"512"), Some(&"4096")),
        "the guest's disks are not of the sectors the test is about:\n{said}"
    );
    assert_ne!(
        probe.get("other-name").copied(),
        Some("0"),
        "--yes with another disk's name wrote:\n{said}"
    );
    assert!(
        said.contains("--yes=vdc names another disk than /dev/vdb, which is vdb"),
        "the refusal does not say the disk's own name:\n{said}"
    );
    for disk in ["vdb", "vdc"] {
        assert_eq!(
            probe.get(format!("{disk}-written").as_str()).copied(),
            Some("0"),
            "atomos installer write onto /dev/{disk} did not succeed:\n{said}"
        );
    }
    assert!(
        said.contains("Laid out in") && said.contains("4096-byte sectors"),
        "the summary does not say the sectors it laid the medium out in:\n{said}"
    );
    assert!(
        said.contains("laptop 20") && said.contains("desk 20"),
        "the summary does not name both machines:\n{said}"
    );
    laid_out_in(&small, atomos_image::sector::Size::Bytes512, &said);
    laid_out_in(&large, atomos_image::sector::Size::Bytes4096, &said);
    started_from_the_medium(
        &at.join("small"),
        &small,
        atomos_image::sector::Size::Bytes512,
        (None, "atomos-init-probe"),
    );
    started_from_the_medium(
        &at.join("large"),
        &large,
        atomos_image::sector::Size::Bytes4096,
        (Some("desk.conf"), "atomos-desk-probe"),
    );
}

// --- atomos install --beside, as root, onto a block device ---------------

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
    let table = atomos_image::gpt::write(&atomos_image::gpt::Table {
        sector: atomos_image::sector::Size::Bytes512,
        guid: guid(10),
        sectors,
        partitions: vec![
            atomos_image::gpt::Partition {
                kind: atomos_image::gpt::Kind::EfiSystem,
                guid: guid(11),
                first: THEIR_ESP.0,
                sectors: THEIR_ESP.1,
                name: "EFI system partition".to_owned(),
            },
            atomos_image::gpt::Partition {
                kind: atomos_image::gpt::Kind::LinuxData,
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
    let volume = atomos_image::fat::write(
        &[
            atomos_image::fat::File {
                path: "EFI/BOOT/BOOTX64.EFI",
                contents: b"MZ, the other system's boot loader",
            },
            atomos_image::fat::File {
                path: "EFI/OTHER/OLD.TXT",
                contents: b"deleted through a mount\n",
            },
        ],
        (
            u32::try_from(THEIR_ESP.0).expect("small"),
            u32::try_from(THEIR_ESP.1).expect("small"),
        ),
        atomos_image::sector::Size::Bytes512,
    )
    .expect("their ESP");
    for piece in &volume.pieces {
        write(&piece.bytes, THEIR_ESP.0 * 512 + piece.at);
    }
    // Labelled as mkfs.fat labels a volume it names nothing: atomos's FAT
    // writer names one in its boot sector alone, which fsck.fat takes for a
    // fault that is not the installation's.
    write(b"NO NAME    ", THEIR_ESP.0 * 512 + 71);
    let theirs: Vec<u8> = (0..THEIRS.1 * 512)
        .map(|n| u8::try_from((n % 251) ^ ((n >> 12) % 7)).expect("a byte"))
        .collect();
    write(&theirs, THEIRS.0 * 512);
    theirs
}

/// The project of [`a_finished_build`]: one site, and the machine `laptop`
/// -- a file of `data/`, which the configuration check reads.
const PROJECT: &str = include_str!("../data/laptop/atomos.project.yaml");

/// The machine `laptop`'s file in [`PROJECT`], every choice of its written.
const LAPTOP: &str = include_str!("../data/laptop/laptop.atomos.yaml");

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
            let machine = atomos_config::project::machine(&file, machine_text).expect("parses");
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

/// A finished build of the machine `laptop`, as `atomos build --settings`
/// leaves one, each file under `build/` by its name: the UKI that starts
/// the shipped init, whose command line names the system by its root hash,
/// the system -- a shell for an init -- its verity partition, systemd-boot,
/// each signed by [`signer`], and the record naming each by its SHA-256 and
/// what the image needs of a machine's hardware, begun as the build begins
/// it ([`atomos_engine::manifest::Manifest::of`]) -- and the project it is
/// of under `project/`, its db certificate where the project keeps the
/// machine's keys.
fn a_finished_build(parts: &Parts) -> Vec<(String, Vec<u8>)> {
    finished_builds(parts, (PROJECT, LAPTOP), &[("laptop", PROBE)])
}

/// The project `project` under `project/`, and a finished build of each of
/// `machines` -- its name, and what its system calls itself -- as
/// [`a_finished_build`] makes the laptop's, the text of each machine's
/// file `machine_text` -- [`LAPTOP`], or one of a test's own -- and its
/// keys holding the one db certificate of the project.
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
    for (name, hostname) in machines {
        let (uki, image, held) = the_shipped_init_s_system_named(parts, hostname);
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
            (
                format!("project/atomos.project.keys/{name}/secure-boot-db.crt"),
                signing().1.clone().into_bytes(),
            ),
        ]);
    }
    files
}

/// The other system's boot entry, as its installer writes one into the
/// firmware: Windows Boot Manager's name, its loader on its ESP of
/// [`another_system_s_disk`].
fn their_entry() -> atomos_image::load_option::LoadOption {
    use atomos_image::load_option::{HardDrive, LoadOption, Node};
    LoadOption {
        description: "Windows Boot Manager".to_owned(),
        path: vec![
            Node::HardDrive(HardDrive::of_a_gpt(1, guid(11), THEIR_ESP.0, THEIR_ESP.1)),
            Node::File(r"\EFI\BOOT\BOOTX64.EFI".to_owned()),
        ],
        ..atomos_s_entry()
    }
}

/// The bytes atomos's entry for that disk ends with, whatever path names
/// the disk before them: the ESP's partition, atomos's loader, the path's
/// end, and no optional data.
fn atomos_s_tail() -> Vec<u8> {
    let entry = atomos_s_entry();
    let bytes = entry.bytes().expect("small");
    let header = 6 + (entry.description.encode_utf16().count() + 1) * 2;
    bytes[header..].to_vec()
}

/// The boot entry `atomos install --beside` writes for that disk, in the
/// short form, the partition first.
fn atomos_s_entry() -> atomos_image::load_option::LoadOption {
    atomos_image::load_option::LoadOption::atomos(
        &[],
        atomos_image::load_option::HardDrive::of_a_gpt(1, guid(11), THEIR_ESP.0, THEIR_ESP.1),
        atomos_image::load_option::LOADER,
    )
}

/// What PID 1 does in the guest that installs beside another system: as
/// root, with the disk a block device, `/dev/vdb`, and its partitions the
/// kernel's -- what no host test may have. The device links udev would make
/// under `/dev/block` made by hand, as nothing else here would; the
/// firmware's variables mounted through the kernel's own efivarfs, as
/// systemd mounts them, and the other system's boot entry written there as
/// its installer would, naming its ESP: this machine starts from the disk.
///
/// Through a mount of the ESP's own partition, a file written and another
/// deleted: what the whole disk's page cache would hold stale, had the
/// installation read through it. Mounted, the installation is refused, the
/// table's hash the same after; unmounted, it installs, the machine held to
/// what the build's record says the image needs, as a disk fixed in it is
/// this machine's (decision 0099). `fsck.fat -n` finds the ESP clean -- its
/// information sector among it -- and a mount of it finds the file written
/// there, the one deleted still gone, and the UKI.
/// Then atomos's boot entry is read back through efivarfs -- found by the
/// bytes it ends with, the ESP's partition and atomos's loader, as the disk's
/// path before them is the guest's to name -- every entry said by its bytes,
/// and the boot order's first, and the guest starts again: the firmware
/// starts what that entry names. Where it is started again into this
/// script instead -- the entry there, and it not started -- it says so
/// and stops, as it stops where the installation failed.
fn beside_guest() -> String {
    let vendor = atomos_image::boot_order::VENDOR;
    let tail = atomos_s_tail().len();
    format!(
        r#"#!/bin/busybox sh
B=/bin/busybox
$B mount -t proc proc /proc
$B mount -t sysfs sys /sys
$B mount -t devtmpfs dev /dev
for module in virtio_blk fat vfat nls_cp437 nls_ascii nls_utf8 efivarfs; do
    $B insmod /modules/$module.ko.xz
done
n=0
while [ ! -b /dev/vdb2 ] && [ $n -lt 100 ]; do $B usleep 100000; n=$((n + 1)); done
$B mkdir -p /dev/block /esp /cache
for device in /sys/class/block/*; do
    $B ln -s ../$($B basename $device) /dev/block/$($B cat $device/dev)
done
$B mount -t tmpfs tmpfs /cache
V=/sys/firmware/efi/efivars
$B mount -t efivarfs efivarfs $V
atomos_s() {{ $B dd if=$1 bs=1 skip=4 status=none | $B tail -c {tail} | $B cmp -s /atomos-tail -; }}
for variable in $V/Boot[0-9A-F][0-9A-F][0-9A-F][0-9A-F]-{vendor}; do
    atomos_s $variable && echo "PROBE started the installer again" && $B poweroff -f
done
$B cat /their-entry > $V/Boot00A0-{vendor} && echo "PROBE theirs written"
table() {{ $B dd if=/dev/vdb bs=512 count=34 status=none | $B sha256sum | $B cut -d ' ' -f 1; }}
install() {{
    /usr/bin/atomos --yes install /project/laptop.atomos.yaml         --settings /project/settings.yaml --image /build/laptop.efi         --beside $1 --cache /cache
}}
$B mount -t vfat /dev/vdb1 /esp
echo written > /esp/EFI/OTHER/NEW.TXT
$B rm /esp/EFI/OTHER/OLD.TXT
$B sync
before=$(table)
install /dev/vdb > /mounted.txt 2>&1
echo "PROBE mounted $?"
$B cat /mounted.txt
$B grep -q 'the ESP of /dev/vdb is mounted at /esp' /mounted.txt && echo "PROBE refusal said"
[ "$(table)" = "$before" ] && echo "PROBE table unchanged"
$B umount /esp
install /dev/vdb > /installed.txt 2>&1
installed=$?
echo "PROBE installed $installed"
$B cat /installed.txt
$B grep -q "db holds the project's db certificate" /installed.txt && echo "PROBE secure_boot said"
[ $installed = 0 ] && ! $B grep -q "hardware is not checked here" /installed.txt \
    && echo "PROBE hardware held"
/usr/sbin/fsck.fat -n -v /dev/vdb1 > /fsck.txt 2>&1
echo "PROBE fsck $?"
$B cat /fsck.txt
$B grep -q 'Free cluster summary' /fsck.txt || echo "PROBE fsinfo clean"
$B mount -t vfat -o ro /dev/vdb1 /esp
echo "PROBE new $($B cat /esp/EFI/OTHER/NEW.TXT)"
[ -e /esp/EFI/OTHER/OLD.TXT ] || echo "PROBE old gone"
[ -e /esp/EFI/Linux/atomos_{VERSION}.efi ] && echo "PROBE uki there"
$B umount /esp
for variable in $V/Boot[0-9A-F][0-9A-F][0-9A-F][0-9A-F]-{vendor}; do
    atomos_s $variable && echo "PROBE entry $($B basename $variable -{vendor})"
    echo "PROBE variable_$($B basename $variable -{vendor}) $($B od -An -tu1 -v $variable | $B tr -s ' \n' '  ')"
done
echo "PROBE order $($B od -An -tu2 -v $V/BootOrder-{vendor} | $B tr -s ' \n' ',')"
$B umount $V
$B sync
echo "PROBE rebooting"
[ $installed = 0 ] && $B reboot -f
$B poweroff -f
"#
    )
}

/// The laptop's project and its finished build ([`a_finished_build`]) in
/// the guest's `fs`: the project under `/project`, the build under
/// `/build`.
fn with_the_finished_build(parts: &Parts, fs: &mut Initramfs) {
    with_finished_builds(fs, a_finished_build(parts), &["laptop"]);
}

/// `files` in the guest's `fs`, with the directories they are in: the
/// project, the keys of each of `machines`, and the builds.
fn with_finished_builds(fs: &mut Initramfs, files: Vec<(String, Vec<u8>)>, machines: &[&str]) {
    for directory in ["project", "project/atomos.project.keys", "build"] {
        fs.add(directory, 0o755, Entry::Directory).unwrap();
    }
    for machine in machines {
        fs.add(
            &format!("project/atomos.project.keys/{machine}"),
            0o755,
            Entry::Directory,
        )
        .unwrap();
    }
    for (path, contents) in files {
        fs.add(&path, 0o644, Entry::File(contents)).unwrap();
    }
}

/// The UKI of the guest that installs beside another system: its script,
/// busybox, the modules of FAT and of efivarfs, `atomos` and `fsck.fat`,
/// the finished build, the other system's boot entry as efivarfs takes a
/// variable -- its attributes, then its value -- and atomos's as the
/// installation is to write it.
fn beside_guest_image(parts: &Parts) -> Vec<u8> {
    let mut fs = disk_guest(parts, &beside_guest());
    fs.add("bin/busybox", 0o755, Entry::File(parts.busybox.clone()))
        .unwrap();
    for module in [
        "fs/fat/fat.ko.xz",
        "fs/fat/vfat.ko.xz",
        "fs/nls/nls_cp437.ko.xz",
        "fs/nls/nls_ascii.ko.xz",
        "fs/nls/nls_utf8.ko.xz",
        "fs/efivarfs/efivarfs.ko.xz",
    ] {
        let name = module.rsplit('/').next().unwrap_or(module);
        fs.add(
            &format!("modules/{name}"),
            0o644,
            Entry::File(parts.module(module)),
        )
        .unwrap();
    }
    add_with_their_libraries(
        &mut fs,
        vec![
            (
                "usr/bin/atomos",
                std::fs::read(built("atomos", "atomos-cli")).expect("atomos is readable"),
            ),
            ("usr/sbin/fsck.fat", parts.fsck_fat.clone()),
        ],
    );
    with_the_finished_build(parts, &mut fs);
    let mut theirs = atomos_image::load_option::ATTRIBUTES.to_le_bytes().to_vec();
    theirs.extend(their_entry().bytes().expect("small"));
    fs.add("their-entry", 0o644, Entry::File(theirs)).unwrap();
    fs.add("atomos-tail", 0o644, Entry::File(atomos_s_tail()))
        .unwrap();
    // Measured in a measured run: the guest runs `atomos`.
    let line = measured(parts, &mut fs, "console=ttyS0 panic=1");
    uki_of(parts, &fs, b"ID=atomos\n", line.as_bytes())
}

/// The guest that installed beside another system, which said `probe`
/// before it started again and `started` after -- all of it `said`: atomos's
/// entry read back through efivarfs by its bytes and first in the boot
/// order, and atomos started by it.
fn started_by_its_entry(probe: &BTreeMap<&str, &str>, started: &str, said: &str) {
    // atomos's entry, by its bytes, through efivarfs, and first in the boot
    // order: as unsigned sixteen-bit numbers, the attributes' two, then its.
    let number = probe
        .get("entry")
        .and_then(|name| atomos_image::boot_order::number(name))
        .unwrap_or_else(|| panic!("no entry holds atomos's bytes:\n{said}"));
    let order = probe.get("order").copied().unwrap_or_default();
    // Two numbers of the attributes, then the entries, first to last.
    let first = order
        .split(',')
        .filter(|number| !number.is_empty())
        .nth(2)
        .and_then(|number| number.parse::<u16>().ok());
    assert_eq!(
        first,
        Some(number),
        "atomos's entry is not first in the boot order {order}:\n{said}"
    );
    named_as_the_firmware_names_the_disk(probe, number, said);
    // Started again, the firmware started atomos by it: systemd-boot from
    // the shared ESP, the UKI, the init the way it ships, and the system
    // from the slot the installation wrote.
    let atomos = reported(started);
    assert_eq!(
        atomos.get("hostname").copied(),
        Some("atomos-init-probe"),
        "atomos did not start from the disk:\n{started}"
    );
    assert!(
        atomos.contains_key("handover") && atomos.contains_key("done"),
        "{started}"
    );
}

/// That atomos's entry, `Boot<number>` of the entries the guest said in
/// `probe`, names the disk by the path the firmware names it by itself
/// (decision 0102): no optional data, the disk's path before the ESP's
/// partition -- a PCI root bridge first -- and that path the whole of an
/// entry the firmware made for a device of its own.
fn named_as_the_firmware_names_the_disk(probe: &BTreeMap<&str, &str>, number: u16, said: &str) {
    use atomos_image::load_option::{self, Node};
    let entries: BTreeMap<&str, load_option::LoadOption> = probe
        .iter()
        .filter_map(|(key, value)| {
            let name = key.strip_prefix("variable_")?;
            let bytes: Vec<u8> = value
                .split_whitespace()
                .map(|byte| {
                    byte.parse()
                        .unwrap_or_else(|_| panic!("{name} was not said byte by byte:\n{said}"))
                })
                .collect();
            let entry = load_option::read(&bytes[4..]).unwrap_or_else(|error| {
                panic!(
                    "{name} is no load option ({}):\n{said}",
                    atomos_error::said(&error)
                )
            });
            Some((name, entry))
        })
        .collect();
    // Said, for whoever reads the run: every entry as the guest read it back.
    for (name, entry) in &entries {
        eprintln!("{name}: {entry}, optional data {:02x?}", entry.optional);
    }
    let name = atomos_image::boot_order::entry(number);
    let ours = entries
        .get(name.as_str())
        .unwrap_or_else(|| panic!("{name} was not said:\n{said}"));
    assert!(
        ours.optional.is_empty(),
        "{ours} hands load options:\n{said}"
    );
    let disk = &ours.path[..ours.path.len().saturating_sub(2)];
    assert_eq!(
        &ours.path[disk.len()..],
        atomos_s_entry().path.as_slice(),
        "{said}"
    );
    assert!(
        matches!(disk.first(), Some(node) if *node == Node::pci_root(0)),
        "{ours} names its disk by no path from the PCI root bridge:\n{said}"
    );
    let firmware_s: Vec<String> = entries
        .values()
        .filter(|entry| entry.made_by_the_firmware())
        .map(ToString::to_string)
        .collect();
    assert!(
        entries
            .values()
            .any(|entry| entry.made_by_the_firmware() && entry.path == disk),
        "{ours} names its disk otherwise than the firmware's own entries do: {firmware_s:?}\n{said}"
    );
}

#[test]
fn atomos_install_beside_as_root_sees_what_a_mount_of_the_esp_wrote_and_leaves_it_clean() {
    // Finding 8 of stage 3, on a real block device: the ESP written through
    // a mount of its own partition, then installed beside through the whole
    // disk -- whose page cache, read through it, held the FAT from before
    // the mount. As root, in a guest: a mounted ESP refused before a byte is
    // written, and an unmounted one installed onto with what the mount wrote
    // kept, fsck.fat finding nothing to say. And the boot entry written
    // through the kernel's own efivarfs on OVMF under Secure Boot -- what
    // the kernel's `validate_load_option` lets through, as real firmware
    // keeps it -- read back there, first in the boot order, naming the disk
    // by the path OVMF's own entry for it names it by (decision 0102), and
    // starting atomos from the disk when the guest starts again.
    let parts = Parts::fetched();
    let at = workspace();
    let uki = beside_guest_image(&parts);
    let booted = vm_disk(&at, &uki, Vec::new());
    let disk = at.join("disk.raw");
    let theirs = another_system_s_disk(&disk);

    let mut machine = Machine::start(
        &firmware(&at),
        &at,
        &machine::Machine {
            memory: machine::mebibytes(2048),
            disks: vec![booted_from(&booted), beside(&disk, Bus::Virtio, 0)],
            ..described(&at)
        },
    );
    // Two starts: the guest that installs, and atomos after it, which
    // powers the machine off when its init is done.
    let said = plain(&machine.finished(Timeout::Scenario.duration()));
    drop(machine);
    let (installing, started) = said
        .split_once("PROBE rebooting")
        .unwrap_or_else(|| panic!("the guest did not reach the end of its script:\n{said}"));
    let probe = reported(installing);

    assert!(
        probe.contains_key("theirs"),
        "the other system's entry was not written through efivarfs:\n{said}"
    );
    assert_ne!(
        probe.get("mounted").copied(),
        Some("0"),
        "installed beside a mounted ESP:\n{said}"
    );
    for (key, what) in [
        // The ESP's refusal, not the disk's: a disk another system's
        // partition on it is mounted from is admitted beside it
        // (SharedDiskBeside), and only the partition written beneath a
        // filesystem is refused.
        ("refusal", "the refusal does not name the ESP's mount"),
        ("table", "the table changed before the refusal"),
    ] {
        assert!(probe.contains_key(key), "{what}:\n{said}");
    }
    assert_eq!(
        probe.get("installed").copied(),
        Some("0"),
        "the installation failed:\n{said}"
    );
    assert!(
        probe.contains_key("secure_boot"),
        "the summary does not say Secure Boot:\n{said}"
    );
    assert!(
        probe.contains_key("hardware"),
        "the machine was not held to what the image needs:\n{said}"
    );
    started_by_its_entry(&probe, started, &said);
    assert_eq!(
        probe.get("fsck").copied(),
        Some("0"),
        "fsck.fat found the ESP wanting:\n{said}"
    );
    for (key, what) in [
        (
            "fsinfo",
            "the information sector's free count is not the table's",
        ),
        ("old", "the file deleted through the mount is back"),
        ("uki", "the version's UKI is not on the ESP"),
    ] {
        assert!(probe.contains_key(key), "{what}:\n{said}");
    }
    assert_eq!(
        probe.get("new").copied(),
        Some("written"),
        "the file written through the mount is gone:\n{said}"
    );
    // Read back here too: the ESP as the guest left it, and the other
    // system's filesystem as it was.
    let file = std::fs::File::open(&disk).expect("the disk");
    let esp = atomos_init::esp::shared::Shared::open(&file, THEIR_ESP.0 * 512, THEIR_ESP.1 * 512)
        .expect("FAT32");
    let read = |path: &str| esp.file(path, WHOLE).expect("read");
    assert_eq!(read("EFI/OTHER/NEW.TXT"), Some(b"written\n".to_vec()));
    assert_eq!(read("EFI/OTHER/OLD.TXT"), None);
    assert_eq!(
        read("EFI/BOOT/BOOTX64.EFI"),
        Some(b"MZ, the other system's boot loader".to_vec()),
        "not atomos's to write"
    );
    let mut now = vec![0; theirs.len()];
    std::os::unix::fs::FileExt::read_exact_at(&file, &mut now, THEIRS.0 * 512).expect("read");
    assert!(now == theirs, "their filesystem changed");
}

#[test]
fn a_port_qemu_forwards_is_proven_its_own_by_its_own_listening_socket() {
    // What every machine reached over ssh rests on, asked of QEMU with
    // nothing to boot: a machine held before its first instruction, on QEMU's
    // user network, has the forwarded port's socket made in QEMU's own
    // process, listening at the address it is told -- which
    // `listening::started` proves, as `kept::with_ssh_forwarded` has it --
    // and a client then reaches QEMU there.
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

/// The disks of `kinds` in `at`, each file made: each its kind -- a
/// qcow2 on virtio, a directory, a raw file on SATA, on `NVMe` or on
/// virtio -- whether what the machine writes is thrown away, whether it is
/// first in the firmware's order, and whether it is bound to a slot of its
/// own, from 0x18 up, where its bus has slots; every other one of virtio
/// and `NVMe` of 4096-byte sectors.
fn disks_in(at: &Path, kinds: &[(u8, bool, bool, bool)]) -> Vec<machine::Disk> {
    use machine::{Disk, Format, Written};
    // A file of each disk's own: QEMU locks an image against a second
    // writer, as it does a second machine's.
    let raw = |index: usize| {
        let path = at.join(format!("{index}.raw"));
        std::fs::File::create(&path)
            .and_then(|file| file.set_len(64 << 20))
            .expect("a file of the test's own");
        path
    };
    let qcow2 = |index: usize| {
        let path = at.join(format!("{index}.qcow2"));
        let created = atomos_testkit::run::command("qemu-img")
            .args(["create", "-q", "-f", "qcow2"])
            .arg(&path)
            .arg("64M")
            .status()
            .expect("qemu-img runs; the effect stage checks that it is installed");
        assert!(created.success(), "qemu-img created no disk: {created}");
        path
    };
    let directory = |index: usize| {
        let path = at.join(format!("esp{index}"));
        std::fs::create_dir_all(&path).expect("a directory");
        path
    };
    kinds
        .iter()
        .enumerate()
        .map(|(index, (kind, discarded, first, bound))| {
            let (file, format, bus) = match kind % 6 {
                0 => (qcow2(index), Format::Qcow2, Bus::Virtio),
                1 => (directory(index), Format::Directory, Bus::Sata),
                2 => (raw(index), Format::Raw, Bus::Sata),
                3 => (raw(index), Format::Raw, Bus::Nvme),
                4 if index < machine::USB_PORTS => (raw(index), Format::Raw, Bus::Usb),
                _ => (raw(index), Format::Raw, Bus::Virtio),
            };
            Disk {
                file,
                format,
                bus,
                slot: (*bound && !matches!(bus, Bus::Sata | Bus::Usb))
                    .then(|| 0x18 + u8::try_from(index).expect("few")),
                serial: (bus == Bus::Nvme || index % 2 == 0)
                    .then(|| atomos_testkit::qemu::serial_number(&format!("ATOMOS-{index}"))),
                written: if *discarded {
                    Written::Discarded
                } else {
                    Written::Kept
                },
                // QEMU takes a boot index once.
                boot_order: (*first && index == 0).then_some(0),
                block: if bus != Bus::Sata && index % 2 == 1 {
                    4096
                } else {
                    machine::BLOCK
                },
            }
        })
        .collect()
}

/// Cards bound to the slots `bound` and on networks of `unbound`'s kinds
/// in `at`: QEMU's own, a wire it listens on, a switch's port -- each other
/// one's frames kept.
fn cards_in(at: &Path, bound: &BTreeSet<u8>, unbound: &[u8]) -> Vec<machine::Card> {
    use machine::{Capture, Card, Network};
    bound
        .iter()
        .map(|slot| (0, Some(*slot)))
        .chain(unbound.iter().map(|kind| (*kind, None)))
        .enumerate()
        .map(|(index, (kind, slot))| Card {
            address: machine::HardwareAddress([
                0x52,
                0x54,
                0,
                0,
                0,
                u8::try_from(index).expect("few"),
            ]),
            slot,
            network: match kind % 3 {
                0 => Network::User {
                    forwards: Vec::new(),
                },
                1 => Network::Stream {
                    socket: at.join(format!("wire{index}.sock")),
                    listens: true,
                },
                _ => Network::Datagram {
                    local: at.join(format!("card{index}.sock")),
                    remote: at.join(format!("switch{index}.sock")),
                },
            },
            capture: (index % 2 == 1).then(|| Capture {
                file: at.join(format!("card{index}.pcap")),
                length: 128,
            }),
        })
        .collect()
}

/// What a machine's firmware hands it in `at`: a file, and a credential
/// from a file and one by its value, with a comma.
fn handed_in(at: &Path) -> (Vec<machine::Handed>, Vec<machine::Credential>) {
    let claims = at.join("claims");
    std::fs::write(&claims, "claims").expect("a file");
    let credential = at.join("credential");
    std::fs::write(&credential, "io.systemd.credential:atomos.test=1").expect("a credential");
    (
        vec![machine::Handed {
            name: "claims".to_owned(),
            file: claims,
        }],
        vec![
            machine::Credential::File(credential),
            atomos_testkit::qemu::credential("atomos.failing", "a:b, c:d"),
        ],
    )
}

/// What QEMU says is in each slot of the first bus, by `query-pci`'s
/// `answer`: the vendor and the device of each device's first function.
fn in_slots(answer: &str) -> BTreeMap<u8, (u16, u16)> {
    let answer: serde_json::Value = serde_json::from_str(answer).expect("QMP answers JSON");
    answer["return"][0]["devices"]
        .as_array()
        .expect("the first bus's devices")
        .iter()
        .filter(|device| device["function"] == 0)
        .map(|device| {
            let number = |value: &serde_json::Value| value.as_u64().expect("a number");
            (
                u8::try_from(number(&device["slot"])).expect("a slot"),
                (
                    u16::try_from(number(&device["id"]["vendor"])).expect("a vendor"),
                    u16::try_from(number(&device["id"]["device"])).expect("a device"),
                ),
            )
        })
        .collect()
}

/// What each slot holds as [`machine::Machine::slots`] places `described`'s
/// devices, by vendor and device -- the board's own beside them: the host
/// bridge, and the chipset's LPC bridge in its last.
fn placed(described: &machine::Machine) -> BTreeMap<u8, (u16, u16)> {
    const VIRTIO: u16 = 0x1af4;
    let slots = described.slots().expect("placed");
    let mut placed = BTreeMap::from([(0x00, (0x8086, 0x29c0)), (0x1f, (0x8086, 0x2918))]);
    for place in &slots.disks {
        match place {
            machine::Place::Virtio(slot) => placed.insert(*slot, (VIRTIO, 0x1001)),
            machine::Place::Nvme(slot) => placed.insert(*slot, (0x1b36, 0x0010)),
            machine::Place::Sata(_) | machine::Place::Usb(_) => None,
        };
    }
    // QEMU's xHCI controller, `qemu-xhci`.
    placed.extend(slots.usb.map(|slot| (slot, (0x1b36, 0x000d))));
    placed.extend(slots.cards.iter().map(|slot| (*slot, (VIRTIO, 0x1000))));
    placed.extend(slots.ports.map(|slot| (slot, (VIRTIO, 0x1003))));
    placed.extend(slots.watchdog.map(|slot| (slot, (0x8086, 0x25ab))));
    placed.extend(slots.display.map(|slot| (slot, (0x1234, 0x1111))));
    // The sound card: ICH9's HD Audio controller, its codec on its own bus.
    placed.extend(slots.sound.map(|slot| (slot, (0x8086, 0x293e))));
    placed
}

proptest::proptest! {
    // Each case starts QEMU and swtpm: a few dozen are what a run of the
    // acceptance stage affords, against proptest's 256.
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(24))]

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
            memory: machine::mebibytes(256),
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
                    socket: at.join(format!("port{index}.sock")),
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
        let machine = Machine::start(&firmware(&workspace), &at, &described);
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
        // first bus: QEMU's own word for the slots.
        let pci = asked
            .asked(r#"{"execute":"query-pci"}"#)
            .unwrap_or_else(|why| panic!("QEMU listed no devices: {}", atomos_error::said(&why)));
        proptest::prop_assert_eq!(in_slots(&pci), placed(&described));
        // Its real-time clock where the description starts it: the PC's
        // own word for it, the time its CMOS holds.
        if let Some((year, month, day, hour, minute)) = clock {
            let time = asked
                .asked(r#"{"execute":"qom-get","arguments":{"path":"/machine","property":"rtc-time"}}"#)
                .unwrap_or_else(|why| panic!("QEMU said no time: {}", atomos_error::said(&why)));
            let time: serde_json::Value = serde_json::from_str(&time).expect("QMP answers JSON");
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
        let cpus: serde_json::Value = serde_json::from_str(&cpus).expect("QMP answers JSON");
        let path = cpus["return"][0]["qom-path"].as_str().expect("a processor's path");
        let mut has = |feature: &str| {
            let answer = asked
                .asked(&format!(
                    r#"{{"execute":"qom-get","arguments":{{"path":"{path}","property":"{feature}"}}}}"#
                ))
                .unwrap_or_else(|why| panic!("no {feature}: {}", atomos_error::said(&why)));
            let answer: serde_json::Value = serde_json::from_str(&answer).expect("QMP answers JSON");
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
        let _ = asked.execute(r#"{"execute":"quit"}"#);
        drop(machine);
    }
}

/// The instruction sets of `level` and of the levels below it, as QEMU
/// names a processor's properties.
fn in_qemu_s_words(level: Level) -> &'static [&'static str] {
    match level {
        Level::V3 => &[
            "cx16", "lahf-lm", "popcnt", "pni", "ssse3", "sse4.1", "sse4.2", "avx", "avx2", "bmi1",
            "bmi2", "f16c", "fma", "abm", "movbe", "xsave",
        ],
    }
}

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
//! UEFI firmware loads the PE we assembled; the stub finds our sections; the
//! kernel unpacks our cpio, mounts our squashfs through a loop device and
//! stacks an overlay on it — the arrangement the running system actually uses.
//!
//! ## What it takes from Debian, and what from the host
//!
//! The kernel and the modules the guests load, a static `busybox`,
//! systemd's EFI stub and `fsck.fat` are Debian's own, of the release every image is built
//! from (`atomos_config::debian::RELEASE`), fetched the way a build fetches:
//! the archive's signed release files verified against Debian's keyring, the
//! indexes they name, and each package held to the hash those name. Never the
//! host's: a test does not depend on the layout of the machine it runs on, and
//! an atomos machine, whose kernel is inside its UKI, has no `/boot/vmlinuz`.
//! They are kept under the target directory by their package's hash, so a
//! later run needs no network; one that cannot reach the archive boots what it
//! last heard of and says so.
//!
//! The host gives OVMF, which the `effect` stage checks for and skips without,
//! and the loader and libraries of the `atomos-init` built here, which are the
//! ones it was linked against. None of it is a *build* dependency — §3 is about
//! what an operator's build reaches for, and this reaches for nothing on that
//! path.
//!
//! ## Its own small image, in the initrd
//!
//! These guests carry what they start in their initrd -- a squashfs of a few
//! files, mounted through a loop device -- and boot no slot, where every
//! image a build makes reads its system from one (decision 0061). Decided on
//! purpose: the encoders and `atomos-init`'s handover are what is tested
//! here, of parts taken whole from Debian's packages, and a slot's drivers
//! need the `modules.dep` that only `depmod` in a built image writes -- a
//! table written here by hand would be a second truth about Debian's kernel.
//! The initrd's path is still a machine's, one booted over the network
//! (Q-404); the slot's is booted by every acceptance test of a built image,
//! in `atomos-cli`, the production way.
//!
//! [Measurement 0003]: ../../../docs/measurements/0003-unprivileged-boot-harness.md

// Behind features rather than #[ignore]: an ignored test is one the mechanism
// stage still compiles and the oracle step would then run, and this one needs a
// machine that can boot another machine, and the archive the parts it boots
// come from (§5d rule 33). The `effect` stage turns both on.
#![cfg(all(feature = "qemu", feature = "network"))]

use std::collections::BTreeMap;
use std::io::Cursor;
use std::path::{Path, PathBuf};

use atomos_engine::index::{Catalogue, Entry as Indexed};
use atomos_engine::store::Cache;
use atomos_engine::upstream::{Asked, Unfetched};
use atomos_image::initramfs::{Content as Entry, Initramfs};
use atomos_image::squashfs::{
    Attribute, Content, Node, Tree, Zstd as SquashfsZstd, write as write_squashfs,
};
use atomos_image::uki::{self, Payload, Section};
use atomos_oci::archive::Archive;
use atomos_oci::digest::{Digest, verified};
use atomos_testkit::qemu::{Beside, Disk, Firmware, Machine, plain, workspace};
use atomos_testkit::timeout::Timeout;

/// What a machine here boots: Debian's kernel, the modules the guests load, a
/// static `busybox`, systemd's EFI stub and `fsck.fat`, each out of the
/// package the archive's verified indexes name -- and the host's UEFI
/// firmware.
struct Parts {
    kernel: Vec<u8>,
    release: String,
    modules: BTreeMap<String, Vec<u8>>,
    busybox: Vec<u8>,
    stub: Vec<u8>,
    fsck_fat: Vec<u8>,
    firmware: PathBuf,
    variables: PathBuf,
}

/// The package whose dependency is the kernel an image of the release gets.
const KERNEL: &str = "linux-image-amd64";

/// The package systemd's EFI stub is in, and where in it.
const STUB: (&str, &str) = (
    "systemd-boot-efi",
    "usr/lib/systemd/boot/efi/linuxx64.efi.stub",
);

/// The package `fsck.fat` is in, and where in it.
const FSCK_FAT: (&str, &str) = ("dosfstools", "usr/sbin/fsck.fat");

/// The modules the guests load, below the kernel's `kernel/` directory: the
/// only ones taken out of its package. FAT and the character sets Debian's
/// kernel mounts it with by default, for the guest that writes an ESP
/// through a mount of its own.
const MODULES: [&str; 9] = [
    "drivers/block/loop.ko.xz",
    "drivers/block/virtio_blk.ko.xz",
    "fs/overlayfs/overlay.ko.xz",
    "fs/squashfs/squashfs.ko.xz",
    "fs/fat/fat.ko.xz",
    "fs/fat/vfat.ko.xz",
    "fs/nls/nls_cp437.ko.xz",
    "fs/nls/nls_ascii.ko.xz",
    "fs/nls/nls_utf8.ko.xz",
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
    /// Debian's parts, kept or fetched, and the host's firmware -- or say
    /// what is missing and which stage checks for it.
    fn fetched() -> Self {
        let firmware = PathBuf::from(atomos_qemu::FIRMWARE);
        let variables = PathBuf::from(atomos_qemu::VARIABLES);
        for path in [&firmware, &variables] {
            assert!(
                path.exists(),
                "{} is missing; the effect stage checks for it and should have skipped",
                path.display()
            );
        }

        let root = kept_in();
        std::fs::create_dir_all(&root).expect("a place for the parts");
        // One test at a time asks, fetches and unpacks; the others wait for
        // it, and then find what it kept.
        let lock = std::fs::File::create(root.join("lock")).expect("the parts' lock");
        lock.lock().expect("the parts, to themselves");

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
        let stub = archive
            .files(
                &root,
                STUB.0,
                STUB.0,
                &[("stub".to_owned(), STUB.1.to_owned())],
            )
            .remove("stub")
            .unwrap_or_default();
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
            stub,
            fsck_fat,
            firmware,
            variables,
        }
    }

    /// The firmware, as the driver wants it.
    fn firmware(&self) -> Firmware {
        Firmware {
            code: self.firmware.clone(),
            variables: self.variables.clone(),
            secure: false,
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

/// The kernel's package a `Depends` field of `linux-image-amd64` names, as
/// the index writes it: `linux-image-6.12.121+deb13-amd64 (= 6.12.121-1)`
/// names `linux-image-6.12.121+deb13-amd64`. The version it is held to is
/// the one that package has: the newest of the metapackage pins its own
/// kernel, which is the newest of that name.
fn kernel_named(depends: &str) -> Option<&str> {
    depends
        .split([',', '|'])
        .filter_map(|relation| relation.split_whitespace().next())
        .find(|name| name.starts_with("linux-image-"))
}

/// Debian's archive, asked as a build asks it: the apt module says what to
/// ask -- the release atomos builds, under the keyring it carries -- the
/// engine verifies the signed release files and reads the indexes they name.
struct Debian {
    client: Archive,
    store: Cache,
    catalogue: Catalogue,
}

impl Debian {
    /// The archive as it is now, or -- where it cannot be asked -- as it was
    /// when it last answered here, which is said.
    fn asked(root: &Path) -> Self {
        let client = Archive::default();
        let store = Cache::at(root.join("store")).expect("a store for what the archive said");
        let fetch = |url: &str| client.fetch(url, FETCHED).map_err(Unfetched::from);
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
    /// to keep it as and its path in the package: kept under `role` by the
    /// package's hash, or fetched, held to that hash, taken out and kept in
    /// place of what was kept for an earlier version.
    fn files(
        &self,
        root: &Path,
        role: &str,
        name: &str,
        wanted: &[(String, String)],
    ) -> BTreeMap<String, Vec<u8>> {
        let package = self.newest(name);
        let place = root.join(role).join(&package.sha256);
        if !place.is_dir() {
            let deb = self
                .client
                .fetch_package(&package.url, package.size)
                .unwrap_or_else(|error| panic!("{}: {error}", package.url));
            assert_eq!(
                deb.len() as u64,
                package.size,
                "{} is not the size the index names",
                package.url
            );
            let digest = Digest::read(&format!("sha256:{}", package.sha256))
                .expect("the index names a digest");
            let deb =
                verified(&digest, deb).unwrap_or_else(|error| panic!("{}: {error}", package.url));
            let mut taken = taken(&deb, wanted);
            // Written beside where it goes and moved there whole, so a run
            // that stopped halfway leaves nothing that reads as kept.
            let partial = root.join(role).join(".partial");
            let _ = std::fs::remove_dir_all(&partial);
            for (kept, _) in wanted {
                let path = partial.join(kept);
                let bytes = taken
                    .remove(kept)
                    .unwrap_or_else(|| panic!("{} holds no {kept}", package.url));
                std::fs::create_dir_all(path.parent().unwrap_or(&partial)).expect("a place for it");
                std::fs::write(&path, bytes).expect("kept");
            }
            for earlier in std::fs::read_dir(root.join(role)).expect("what was kept") {
                let earlier = earlier.expect("an entry").path();
                if earlier != partial {
                    std::fs::remove_dir_all(&earlier).expect("an earlier version, gone");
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

    /// A static `busybox`: the newest `busybox-static`, kept in the store
    /// by its hash, as a build takes its rescue shell.
    fn busybox(&self) -> Vec<u8> {
        let fetch = |url: &str| self.client.fetch(url, FETCHED).map_err(Unfetched::from);
        atomos_engine::rescue::shell(&self.catalogue, &self.store, &fetch)
            .expect("a static busybox")
            .0
            .program
    }
}

/// The files `wanted` names, out of a package, by the names they are kept as.
fn taken(deb: &[u8], wanted: &[(String, String)]) -> BTreeMap<String, Vec<u8>> {
    let mut contents = atomos_engine::deb::contents(deb).expect("a package that reads");
    let mut taken = BTreeMap::new();
    while let Some(member) = contents.next_member().expect("contents that read") {
        // `dpkg-deb` writes every name under `./`.
        let name = member.name.strip_prefix(b"./").unwrap_or(&member.name);
        if member.kind != atomos_oci::tar::Kind::Regular {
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
        assert!(
            kept.len() == 1
                && kept[0].len() == 64
                && kept[0].bytes().all(|byte| byte.is_ascii_hexdigit()),
            "{role}: {kept:?}"
        );
    }
    let again = Parts::fetched();
    assert!(again.kernel == parts.kernel && again.modules == parts.modules);
    assert!(again.stub == parts.stub && again.busybox == parts.busybox);
}

#[test]
fn the_kernel_booted_is_the_one_the_metapackage_names_without_its_version() {
    assert_eq!(
        kernel_named("linux-image-6.12.121+deb13-amd64 (= 6.12.121-1)"),
        Some("linux-image-6.12.121+deb13-amd64")
    );
    assert_eq!(
        kernel_named("initramfs-tools | linux-initramfs-tool, linux-image-6.12.9-amd64"),
        Some("linux-image-6.12.9-amd64")
    );
    assert_eq!(kernel_named("firmware-linux-free (>= 1)"), None);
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
/// failure could be either. When `atomos-init` exists it gets its own test.
const GUEST: &str = r#"#!/bin/busybox sh
B=/bin/busybox
$B mount -t proc proc /proc
$B mount -t devtmpfs dev /dev
$B insmod /modules/loop.ko.xz
$B insmod /modules/squashfs.ko.xz
$B insmod /modules/overlay.ko.xz
$B mkdir -p /mnt/lower /mnt/upper /mnt/merged
L=$($B losetup -f)
$B losetup $L /rootfs.squashfs
$B mount -t squashfs -o ro $L /mnt/lower && echo 'PROBE mounted'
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

/// A UKI made the way a build makes one: the archive uncompressed, its last
/// file written in place inside the image, and the image finished around it --
/// so that what these tests boot is the encoding that ships, not a variant of
/// it.
fn uki_of(
    parts: &Parts,
    archive: &Initramfs,
    last: (&str, u32, &[u8]),
    os_release: &[u8],
    cmdline: &[u8],
) -> Vec<u8> {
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
    )
    .expect("a usable stub");
    let (path, mode, contents) = last;
    let inside = archive
        .open(&mut image, path, mode)
        .expect("a writable archive");
    image.extend_from_slice(contents);
    inside.close(&mut image).expect("an archive that ends");
    open.close(image).expect("an image that ends")
}

/// Build the UKI and put it where the firmware will find it.
fn build_image(parts: &Parts, at: &Path, squashfs: &[u8], reference: &[u8]) {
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
        ("loop.ko.xz", "drivers/block/loop.ko.xz"),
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
        ("rootfs.squashfs", 0o444, squashfs),
        b"ID=atomos\nPRETTY_NAME=\"atomos acceptance probe\"\n",
        b"console=ttyS0 panic=1",
    );

    std::fs::write(at.join("esp/EFI/BOOT/BOOTX64.EFI"), image).expect("a writable ESP");
}

/// Boot it and return everything the guest said on the serial line.
fn boot(parts: &Parts, at: &Path) -> String {
    let mut machine = Machine::with_memory(&parts.firmware(), &at.join("esp"), at, 2048);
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
    let at = workspace("boot");
    let big = noise(900_000);
    build_image(&parts, &at, &root_filesystem(&big), &big);

    let said = boot(&parts, &at);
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
echo "PROBE upper $($B df -k / | $B tail -n 1 | $B awk '{print $2}') $($B awk '/^MemTotal:/ {print $2}' /proc/meminfo)"
echo PROBE done
$B poweroff -f
"#;

/// Where a program of ours is, built the way it ships: a release build,
/// linked dynamically against Debian's C library (decision 0039) -- the
/// binary `binary`, of the package `package`.
///
/// Built by the `effect` stage before the tests run, not from inside one. A
/// `cargo build` nested inside a `cargo test` waits on the outer run's lock on
/// the target directory, which turned this into a test that passed most of the
/// time — and a test that fails sometimes is worse than none (§7).
fn built(binary: &str, package: &str) -> PathBuf {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/release")
        .join(binary);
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
    let mut wanted = Vec::new();
    let mut interpreters = std::collections::BTreeSet::new();
    for (path, binary) in programs {
        let program = atomos_image::elf::read(&binary).expect("a program");
        fs.add(path, 0o755, Entry::File(binary)).unwrap();
        interpreters.insert(
            program
                .interpreter
                .expect("a dynamic program names its loader"),
        );
        wanted.extend(program.needed);
    }
    for interpreter in interpreters {
        fs.add(
            interpreter.trim_start_matches('/'),
            0o755,
            Entry::File(std::fs::read(&interpreter).expect("the loader is readable")),
        )
        .unwrap();
    }
    let mut added = std::collections::BTreeSet::new();
    while let Some(library) = wanted.pop() {
        if !added.insert(library.clone()) {
            continue;
        }
        let bytes = std::fs::read(format!("/usr/lib/x86_64-linux-gnu/{library}"))
            .expect("the library is on the build machine");
        wanted.extend(atomos_image::elf::read(&bytes).expect("a library").needed);
        fs.add(
            &format!("usr/lib/x86_64-linux-gnu/{library}"),
            0o755,
            Entry::File(bytes),
        )
        .unwrap();
    }
    fs.add("lib", 0o777, Entry::Symlink("usr/lib".to_owned()))
        .unwrap();
}

/// A root filesystem with a shell and something to run.
fn root_with_an_init(shell: &[u8]) -> Vec<u8> {
    let mut tree = Tree::new();
    let node = |mode, data: &'static [u8]| Node {
        mode,
        uid: 0,
        gid: 0,
        mtime: 0,
        xattrs: Vec::new(),
        content: Content::File(data),
    };
    tree.add(
        "etc/hostname",
        node(
            0o644,
            b"atomos-init-probe
",
        ),
    )
    .unwrap();
    tree.add("sbin/init", node(0o755, REAL_INIT.as_bytes()))
        .unwrap();
    tree.add(
        "bin/busybox",
        Node {
            mode: 0o755,
            uid: 0,
            gid: 0,
            mtime: 0,
            xattrs: Vec::new(),
            content: Content::File(shell),
        },
    )
    .unwrap();
    for directory in ["proc", "sys", "dev", "run", "tmp"] {
        tree.add(directory, Node::directory(0o755)).unwrap();
    }

    let mut buffer = Cursor::new(Vec::new());
    write_squashfs(&tree, &mut buffer, &SquashfsZstd::default()).expect("a writable tree");
    buffer.into_inner()
}

/// An image whose initramfs holds the init the way it ships and a root
/// filesystem with a shell for an init, on the ESP of a workspace.
fn image_with_the_shipped_init(parts: &Parts, at: &Path) {
    let mut fs = Initramfs::new();
    add_the_init(&mut fs);
    for (name, relative) in [
        ("loop.ko.xz", "drivers/block/loop.ko.xz"),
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
    let image = uki_of(
        parts,
        &fs,
        ("rootfs.squashfs", 0o444, &root_with_an_init(&parts.busybox)),
        b"ID=atomos
",
        b"console=ttyS0 panic=1 atomos.upper_size=50%",
    );
    std::fs::write(at.join("esp/EFI/BOOT/BOOTX64.EFI"), image).expect("a writable ESP");
}

#[test]
fn atomos_init_brings_up_the_overlay_and_hands_over() {
    let parts = Parts::fetched();
    let at = workspace("init");

    image_with_the_shipped_init(&parts, &at);

    let said = boot(&parts, &at);
    let probe = reported(&said);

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

#[test]
fn a_boot_that_cannot_continue_says_so_and_stops() {
    // The failure path, which is the one nobody exercises until they need it.
    // The image is left out of the initramfs entirely, so PID 1 gets as far as
    // looking for a root filesystem and finds nothing.
    let parts = Parts::fetched();
    let at = workspace("failure");
    build_initless_image(&parts, &at, "console=ttyS0 panic=1");

    // Waited for the machine to stop, not for the last line of the message: a
    // shell would come after that line, and a read that ended there would
    // make the negative assertion below true for the wrong reason.
    let said = boot_expecting_failure(&parts, &at, &["reboot: System halted"]);
    assert_eq!(
        said.matches("cannot start this system").count(),
        1,
        "no message a person could act on, or the same one twice -- the console is the \
         init's standard error as well:\n{said}"
    );
    // Without an image in the initramfs, the init looks for the system in
    // its slot (decision 0061), and the command line names none.
    assert!(
        said.contains("while: finding the system"),
        "the message does not say what was being attempted:\n{said}"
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

#[test]
fn the_rescue_shell_appears_only_when_it_was_asked_for() {
    // Same broken boot, with atomos.rescue on the command line. The difference
    // has to be visible, because "there is no shell on purpose" is only true
    // if the parameter that opens one does something.
    let parts = Parts::fetched();
    let at = workspace("rescue");
    build_initless_image(&parts, &at, "console=ttyS0 panic=1 atomos.rescue");

    // Waited for the shell itself, not for init saying it is starting one:
    // init says so before it hands over, and the line was there for years
    // while busybox, started under its own name, printed its help and ended
    // -- which, as PID 1, is a kernel panic. Its prompt ends no line, so it
    // is waited for at the end of what the machine said.
    let machine = Machine::with_memory(&parts.firmware(), &at.join("esp"), &at, 1024);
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

/// What busybox's shell says when it is ready for a command: as root, in its
/// home -- `/`, which is what the kernel gives PID 1 as `HOME`.
const SHELL_PROMPT: &str = "~ # ";

/// An initramfs with our init and a shell, but no root filesystem for it to
/// find.
fn build_initless_image(parts: &Parts, at: &Path, cmdline: &str) {
    let mut fs = Initramfs::new();
    add_the_init(&mut fs);
    let image = uki_of(
        parts,
        &fs,
        ("bin/busybox", 0o755, &parts.busybox),
        b"ID=atomos\n",
        cmdline.as_bytes(),
    );
    std::fs::write(at.join("esp/EFI/BOOT/BOOTX64.EFI"), image).expect("a writable ESP");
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
fn boot_expecting_failure(parts: &Parts, at: &Path, until: &[&str]) -> String {
    let machine = Machine::with_memory(&parts.firmware(), &at.join("esp"), at, 1024);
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
    let at = workspace("vm-disk");

    let uki = uki_of(
        &parts,
        &disk_guest(&parts, DISK_GUEST),
        ("bin/busybox", 0o755, &parts.busybox),
        b"ID=atomos\n",
        b"console=ttyS0 panic=1",
    );
    let disk = vm_disk(
        &at,
        &uki,
        vec![atomos_image::disk::Data {
            name: "data".to_owned(),
            bytes: 256 * 1024 * 1024,
            guid: guid(2),
        }],
    );

    let mut machine = Machine::boot_disk(&parts.firmware(), Disk::of(&disk), &at, 1024);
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

// --- atomos write-image --------------------------------------------------

/// How large the image `write-image` writes is, in MiB.
const IMAGE_MIB: usize = 8;

/// The MiB of the image the word `later` starts, after a hole.
const LATER_MIB: usize = 5;

/// How large the device it is written onto is, in MiB: larger than the
/// image, so that a write past its end would show.
const DEVICE_MIB: usize = 16;

/// What the device holds before the image is written onto it: not zeroes, so
/// that a hole left unwritten shows.
const BEFORE: u8 = 0xee;

/// The image: a GUID partition table where one starts -- the protective
/// MBR's signature and the header's -- the word `later` at [`LATER_MIB`], and
/// nothing between, which is the hole.
fn written_image() -> Vec<u8> {
    let mut image = vec![0u8; IMAGE_MIB << 20];
    image[510..512].copy_from_slice(&[0x55, 0xaa]);
    image[512..520].copy_from_slice(b"EFI PART");
    image[LATER_MIB << 20..(LATER_MIB << 20) + 5].copy_from_slice(b"later");
    image
}

/// What PID 1 does in the guest that writes the image: the shipped `atomos`
/// as root, onto a whole disk of its own, `/dev/vdb`.
///
/// The archive stores every byte of `/gw.img`, zeroes too, and the kernel
/// unpacks them as data; so the image `write-image` reads is copied into one
/// whose zeroes are holes -- the first MiB and the one with `later` written,
/// the rest never -- which is how a build leaves an image, and what has the
/// command zero a range rather than copy one. How much of it is stored is
/// reported, so that a guest whose image has no holes fails the test rather
/// than passing it for the wrong reason.
fn write_guest() -> String {
    format!(
        r#"#!/bin/busybox sh
B=/bin/busybox
$B mount -t proc proc /proc
$B mount -t sysfs sys /sys
$B mount -t devtmpfs dev /dev
$B insmod /modules/virtio_blk.ko.xz
n=0
while [ ! -b /dev/vdb ] && [ $n -lt 100 ]; do $B usleep 100000; n=$((n + 1)); done
$B mv /gw.img /stored.img
$B truncate -s {IMAGE_MIB}M /gw.img
$B dd if=/stored.img of=/gw.img bs=1M count=1 conv=notrunc status=none
$B dd if=/stored.img of=/gw.img bs=1M skip={LATER_MIB} seek={LATER_MIB} count=1 conv=notrunc status=none
$B rm /stored.img
echo "PROBE stored $($B du -k /gw.img | $B cut -f 1)"
/usr/bin/atomos write-image /gw.img /dev/vdb --yes
echo "PROBE written $?"
echo PROBE done
$B poweroff -f
"#
    )
}

#[test]
fn atomos_write_image_puts_every_byte_onto_a_device_holes_as_zeroes_and_nothing_past_it() {
    // The whole way onto a block device, as root, with the binary that ships:
    // what no host test may do, since only root makes a device to write onto.
    // The guest is root and has a disk of its own, a file here.
    let parts = Parts::fetched();
    let at = workspace("write-image");
    let image = written_image();

    let mut fs = disk_guest(&parts, &write_guest());
    fs.add("bin/busybox", 0o755, Entry::File(parts.busybox.clone()))
        .unwrap();
    add_with_its_libraries(
        &mut fs,
        "usr/bin/atomos",
        std::fs::read(built("atomos", "atomos-cli")).expect("atomos is readable"),
    );
    let uki = uki_of(
        &parts,
        &fs,
        ("gw.img", 0o644, &image),
        b"ID=atomos\n",
        b"console=ttyS0 panic=1",
    );
    let disk = vm_disk(&at, &uki, Vec::new());
    let device = at.join("device.raw");
    std::fs::write(&device, vec![BEFORE; DEVICE_MIB << 20]).expect("a writable workspace");

    let mut machine = Machine::boot_disk_beside(
        &parts.firmware(),
        Disk::of(&disk),
        &[Beside::Virtio(&device)],
        &at,
        1024,
    );
    let said = plain(&machine.finished(Timeout::Boot.duration()));
    // Stopped before the device is read: the bytes are the ones a machine
    // that is no longer there left.
    drop(machine);
    let probe = reported(&said);

    assert!(
        said.contains("PROBE done"),
        "the guest did not reach the end of its script:\n{said}"
    );
    let stored = probe
        .get("stored")
        .and_then(|kilobytes| kilobytes.parse::<usize>().ok())
        .unwrap_or_else(|| {
            panic!("the guest did not say how much of its image is stored:\n{said}")
        });
    assert!(
        stored < IMAGE_MIB << 10,
        "the image the guest wrote stores {stored} KiB of {} -- it has no holes, and the test \
         would say nothing about them:\n{said}",
        IMAGE_MIB << 10
    );
    assert_eq!(
        probe.get("written").copied(),
        Some("0"),
        "atomos write-image did not succeed:\n{said}"
    );

    let on_the_device = std::fs::read(&device).expect("the device's file is readable");
    assert_eq!(
        on_the_device.len(),
        DEVICE_MIB << 20,
        "the device changed size"
    );
    if let Some(at) = on_the_device[..image.len()]
        .iter()
        .zip(&image)
        .position(|(there, meant)| there != meant)
    {
        panic!(
            "byte {at} of the device is {:#04x} where the image has {:#04x}: not every byte of \
             the image arrived, holes as zeroes\n{said}",
            on_the_device[at], image[at]
        );
    }
    if let Some(past) = on_the_device[image.len()..]
        .iter()
        .position(|byte| *byte != BEFORE)
    {
        panic!(
            "byte {} of the device, past the image's {} bytes, is {:#04x} and was {BEFORE:#04x}: \
             the write went past the image\n{said}",
            image.len() + past,
            image.len(),
            on_the_device[image.len() + past]
        );
    }
}

// --- atomos install --beside, as root, onto a block device ---------------

/// The version of the finished build the guest installs, as its record and
/// the name of its UKI on the ESP carry it.
const VERSION: &str = "20261209T0130Z";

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
        u32::try_from(THEIR_ESP.1).expect("small"),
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

/// A finished build of the machine `laptop`, as `atomos build --settings`
/// leaves one, each file under `build/` by its name: the UKI, whose command
/// line names the system by its root hash, the system, its verity
/// partition, the boot loader and the record naming each by its SHA-256 --
/// and the project it is of under `project/`.
fn a_finished_build(parts: &Parts) -> Vec<(String, Vec<u8>)> {
    let image = vec![7; 3 * atomos_image::verity::BLOCK];
    let held = atomos_image::verity::write(&image, [1; 32], [2; 16]).expect("held");
    let (mut uki, open) = uki::open(&parts.stub, &[], Section::Cmdline).expect("a usable stub");
    uki.extend_from_slice(held.verity.cmdline().as_bytes());
    let uki = open.close(uki).expect("a UKI");
    let loader = b"MZ, systemd-boot".to_vec();
    let sha256 = |bytes: &[u8]| {
        atomos_engine::manifest::digest_of(&mut &bytes[..]).expect("hashed in memory")
    };
    let record = format!(
        "{{\"configuration\": \"laptop\", \"version\": \"{VERSION}\", \"outputs\": [\
         {{\"format\": \"uki\", \"bytes\": {}, \"sha256\": \"{}\"}}, \
         {{\"format\": \"root\", \"bytes\": {}, \"sha256\": \"{}\"}}, \
         {{\"format\": \"root-verity\", \"bytes\": {}, \"sha256\": \"{}\"}}, \
         {{\"format\": \"loader\", \"bytes\": {}, \"sha256\": \"{}\"}}]}}",
        uki.len(),
        sha256(&uki),
        image.len(),
        sha256(&image),
        held.partition.len(),
        sha256(&held.partition),
        loader.len(),
        sha256(&loader),
    );
    vec![
        (
            "project/atomos.project.yaml".to_owned(),
            b"name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n  \
              - name: laptop\n    instances: one\n"
                .to_vec(),
        ),
        (
            "project/laptop.atomos.yaml".to_owned(),
            b"users:\n  - name: nick\n".to_vec(),
        ),
        (
            "project/settings.yaml".to_owned(),
            b"hostname: laptop\n".to_vec(),
        ),
        ("build/laptop.efi".to_owned(), uki),
        ("build/laptop.root.raw".to_owned(), image),
        ("build/laptop.root-verity.raw".to_owned(), held.partition),
        ("build/laptop.loader.efi".to_owned(), loader),
        ("build/laptop.manifest.json".to_owned(), record.into_bytes()),
    ]
}

/// What PID 1 does in the guest that installs beside another system: as
/// root, with the disk a block device, `/dev/vdb`, and its partitions the
/// kernel's -- what no host test may have. The device links udev would make
/// under `/dev/block` made by hand, as nothing else here would.
///
/// Through a mount of the ESP's own partition, a file written and another
/// deleted: what the whole disk's page cache would hold stale, had the
/// installation read through it. Mounted, the installation is refused, the
/// table's hash the same after; unmounted, it installs, `fsck.fat -n` finds
/// the ESP clean -- its information sector among it -- and a mount of it
/// finds the file written there, the one deleted still gone, and the UKI.
fn beside_guest() -> String {
    format!(
        r#"#!/bin/busybox sh
B=/bin/busybox
$B mount -t proc proc /proc
$B mount -t sysfs sys /sys
$B mount -t devtmpfs dev /dev
for module in virtio_blk fat vfat nls_cp437 nls_ascii nls_utf8; do
    $B insmod /modules/$module.ko.xz
done
n=0
while [ ! -b /dev/vdb2 ] && [ $n -lt 100 ]; do $B usleep 100000; n=$((n + 1)); done
$B mkdir -p /dev/block /esp /cache
for device in /sys/class/block/*; do
    $B ln -s ../$($B basename $device) /dev/block/$($B cat $device/dev)
done
$B mount -t tmpfs tmpfs /cache
table() {{ $B dd if=/dev/vdb bs=512 count=34 status=none | $B sha256sum | $B cut -d ' ' -f 1; }}
install() {{
    /usr/bin/atomos --yes install /project/laptop.atomos.yaml         --settings /project/settings.yaml --image /build/laptop.efi         --beside /dev/vdb --cache /cache
}}
$B mount -t vfat /dev/vdb1 /esp
echo written > /esp/EFI/OTHER/NEW.TXT
$B rm /esp/EFI/OTHER/OLD.TXT
$B sync
before=$(table)
install > /mounted.txt 2>&1
echo "PROBE mounted $?"
$B cat /mounted.txt
$B grep -q 'is mounted' /mounted.txt && echo "PROBE refusal said"
[ "$(table)" = "$before" ] && echo "PROBE table unchanged"
$B umount /esp
install > /installed.txt 2>&1
echo "PROBE installed $?"
$B cat /installed.txt
/usr/sbin/fsck.fat -n -v /dev/vdb1 > /fsck.txt 2>&1
echo "PROBE fsck $?"
$B cat /fsck.txt
$B grep -q 'Free cluster summary' /fsck.txt || echo "PROBE fsinfo clean"
$B mount -t vfat -o ro /dev/vdb1 /esp
echo "PROBE new $($B cat /esp/EFI/OTHER/NEW.TXT)"
[ -e /esp/EFI/OTHER/OLD.TXT ] || echo "PROBE old gone"
[ -e /esp/EFI/Linux/atomos_{VERSION}.efi ] && echo "PROBE uki there"
$B umount /esp
echo PROBE done
$B poweroff -f
"#
    )
}

/// The UKI of the guest that installs beside another system: its script,
/// busybox, FAT's modules, `atomos` and `fsck.fat`, and the finished build.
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
    let build = a_finished_build(parts);
    for directory in ["project", "build"] {
        fs.add(directory, 0o755, Entry::Directory).unwrap();
    }
    let (last, rest) = build.split_last().expect("files");
    for (path, contents) in rest {
        fs.add(path, 0o644, Entry::File(contents.clone())).unwrap();
    }
    uki_of(
        parts,
        &fs,
        (&last.0, 0o644, &last.1),
        b"ID=atomos\n",
        b"console=ttyS0 panic=1",
    )
}

#[test]
fn atomos_install_beside_as_root_sees_what_a_mount_of_the_esp_wrote_and_leaves_it_clean() {
    // Finding 8 of stage 3, on a real block device: the ESP written through
    // a mount of its own partition, then installed beside through the whole
    // disk -- whose page cache, read through it, held the FAT from before
    // the mount. As root, in a guest: a mounted ESP refused before a byte is
    // written, and an unmounted one installed onto with what the mount wrote
    // kept, fsck.fat finding nothing to say.
    let parts = Parts::fetched();
    let at = workspace("install-beside-as-root");
    let uki = beside_guest_image(&parts);
    let booted = vm_disk(&at, &uki, Vec::new());
    let disk = at.join("disk.raw");
    let theirs = another_system_s_disk(&disk);

    let mut machine = Machine::boot_disk_beside(
        &parts.firmware(),
        Disk::of(&booted),
        &[Beside::Virtio(&disk)],
        &at,
        2048,
    );
    let said = plain(&machine.finished(Timeout::Boot.duration()));
    drop(machine);
    let probe = reported(&said);

    assert!(
        said.contains("PROBE done"),
        "the guest did not reach the end of its script:\n{said}"
    );
    assert_ne!(
        probe.get("mounted").copied(),
        Some("0"),
        "installed beside a mounted ESP:\n{said}"
    );
    for (key, what) in [
        ("refusal", "the refusal does not name the mount"),
        ("table", "the table changed before the refusal"),
    ] {
        assert!(probe.contains_key(key), "{what}:\n{said}");
    }
    assert_eq!(
        probe.get("installed").copied(),
        Some("0"),
        "the installation failed:\n{said}"
    );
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
    let esp = atomos_image::esp::Shared::open(&file, THEIR_ESP.0 * 512, THEIR_ESP.1 * 512)
        .expect("FAT32");
    let read = |path: &str| esp.file(path).expect("read");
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

// --- the memory a large UKI boots in -------------------------------------

/// What PID 1 says once the kernel has started: where the initrd lay when
/// the kernel took it, and the memory it was given -- and then it powers
/// off. The kernel's console says the rest: the EFI stub's line when it
/// could not place the initrd.
const MEMORY_GUEST: &str = r"#!/bin/busybox sh
B=/bin/busybox
$B mount -t proc proc /proc
$B dmesg | $B grep -o 'RAMDISK: \[mem [^]]*\]' | $B sed 's/^/PROBE /'
$B grep 'System RAM' /proc/iomem | $B sed 's/^/PROBE ram /'
echo PROBE done
$B poweroff -f
";

/// What is measured, unless the environment says otherwise: the UKIs, in
/// bytes -- about the laptop's of 834 MB that failed on its second boot, the
/// largest the firmware still loads, and one of 1.2 GB; QEMU's two PC
/// machines, `atomos test`'s and the one with PCI Express; the memory each is
/// given, in MiB, from 3 to 8 GiB; and how often each is booted, each time a
/// QEMU of its own with fresh firmware variables (measurement 0089).
/// `ATOMOS_MEASURED_UKIS`, `_MACHINES`, `_TOTALS` and `_BOOTS` name others,
/// the lists separated by commas.
struct Measured {
    ukis: Vec<usize>,
    machines: Vec<String>,
    totals: Vec<u32>,
    boots: usize,
}

impl Measured {
    fn asked() -> Self {
        let listed = |name: &str, otherwise: &str| {
            std::env::var(format!("ATOMOS_MEASURED_{name}"))
                .unwrap_or_else(|_| otherwise.to_owned())
                .split(',')
                .map(|one| one.trim().to_owned())
                .collect::<Vec<String>>()
        };
        let numbers = |name: &str, otherwise: &str| {
            listed(name, otherwise)
                .iter()
                .map(|one| {
                    one.parse::<usize>()
                        .unwrap_or_else(|_| panic!("ATOMOS_MEASURED_{name}: {one:?} is no number"))
                })
                .collect::<Vec<usize>>()
        };
        Self {
            ukis: numbers("UKIS", "850000000,1000000000,1200000000"),
            machines: listed("MACHINES", "pc,q35"),
            totals: numbers("TOTALS", "3072,3584,4096,6144,8192")
                .into_iter()
                .map(|total| u32::try_from(total).expect("a total in MiB"))
                .collect(),
            boots: numbers("BOOTS", "5")[0],
        }
    }
}

/// Where 4 GiB is.
const FOUR_GIB: u64 = 1 << 32;

#[test]
#[ignore = "a measurement: run it with --ignored when the memory a large UKI boots in is in question"]
fn a_large_uki_boots_where_its_initrd_finds_room_and_says_where() {
    // Every UKI on every machine and every total, booted as `atomos test`
    // starts a machine -- QEMU's own arguments, the disk the `vm` target
    // writes, a snapshot over it -- one machine at a time.
    let measured = Measured::asked();
    let parts = Parts::fetched();
    let at = workspace("large-uki");
    println!("uki\tmachine\tMiB\tboot\toutcome\tinitrd\tbelow 4 GiB");
    for size in &measured.ukis {
        let uki = large_uki(&parts, *size);
        let disk = vm_disk(&at, &uki, Vec::new());
        for machine in &measured.machines {
            for total in &measured.totals {
                for boot in 1..=measured.boots {
                    let said = booted_once(&parts, &at, &disk, machine, *total);
                    println!(
                        "{}\t{machine}\t{total}\t{boot}\t{}",
                        uki.len(),
                        outcome(&said)
                    );
                }
            }
        }
        std::fs::remove_file(&disk).expect("the disk, gone");
    }
}

/// A UKI of about `size` bytes: [`MEMORY_GUEST`] and busybox, and zeros
/// after them in the initrd -- which the kernel copies and unpacks as it
/// would a root filesystem.
fn large_uki(parts: &Parts, size: usize) -> Vec<u8> {
    let mut fs = Initramfs::new();
    fs.add("init", 0o755, Entry::File(MEMORY_GUEST.as_bytes().to_vec()))
        .unwrap();
    fs.add("bin/busybox", 0o755, Entry::File(parts.busybox.clone()))
        .unwrap();
    fs.add("proc", 0o755, Entry::Directory).unwrap();
    let made = |padding: &[u8]| {
        uki_of(
            parts,
            &fs,
            ("padding", 0o444, padding),
            b"ID=atomos\n",
            b"console=ttyS0 panic=1",
        )
    };
    let around = made(&[]).len();
    made(&vec![0; size.saturating_sub(around)])
}

/// One boot of `disk` on the QEMU machine `machine` with `total` MiB,
/// started as `atomos test` starts one, and everything it said once it
/// said it was done, its initrd was refused, or its time was up.
fn booted_once(parts: &Parts, at: &Path, disk: &Path, machine: &str, total: u32) -> String {
    let variables = at.join("vars.fd");
    std::fs::copy(&parts.variables, &variables).expect("the firmware's variables, copied");
    let serial = at.join("serial.log");
    let _ = std::fs::remove_file(&serial);
    let mut guest = std::process::Command::new(atomos_qemu::QEMU)
        .args(["-enable-kvm", "-cpu", "host", "-machine", machine])
        .args(["-display", "none", "-nodefaults", "-no-user-config"])
        .args(["-no-reboot", "-m", &total.to_string()])
        .arg("-drive")
        .arg(format!(
            "if=pflash,format=raw,unit=0,readonly=on,file={}",
            parts.firmware.display()
        ))
        .arg("-drive")
        .arg(format!(
            "if=pflash,format=raw,unit=1,file={}",
            variables.display()
        ))
        .arg("-chardev")
        .arg(format!("file,id=serial,path={}", serial.display()))
        .args(["-serial", "chardev:serial", "-drive"])
        .arg(format!(
            "if=none,id=disk,format=qcow2,snapshot=on,file={}",
            disk.display()
        ))
        .args(["-device", "virtio-blk-pci,drive=disk,addr=0x02"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("QEMU starts");
    let deadline = std::time::Instant::now() + Timeout::Boot.duration();
    let said = loop {
        let said = plain(&String::from_utf8_lossy(
            &std::fs::read(&serial).unwrap_or_default(),
        ));
        let over = [
            "PROBE done",
            "Failed to load initrd",
            "Error starting kernel",
            "Shell>",
        ]
        .iter()
        .any(|marker| said.contains(marker));
        if over || std::time::Instant::now() > deadline || guest.try_wait().ok().flatten().is_some()
        {
            break said;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    };
    let _ = guest.kill();
    let _ = guest.wait();
    said
}

/// What one boot came to, its initrd's place and the memory below 4 GiB
/// the kernel was given, tab-separated: `boots`; `refused`, the EFI stub's
/// status where it could not place the initrd; `unloaded`, the firmware's
/// where it could not load the UKI; or `silent`.
fn outcome(said: &str) -> String {
    if said.contains("PROBE done") {
        let initrd = said
            .lines()
            .find_map(|line| line.trim().strip_prefix("PROBE RAMDISK: [mem "))
            .and_then(|range| range.strip_suffix(']'))
            .unwrap_or("?");
        let below: u64 = said
            .lines()
            .filter_map(|line| line.trim().strip_prefix("PROBE ram "))
            .filter_map(|line| line.split_once(' ')?.0.split_once('-'))
            .filter_map(|(start, end)| {
                Some((
                    u64::from_str_radix(start, 16).ok()?,
                    u64::from_str_radix(end, 16).ok()? + 1,
                ))
            })
            .filter(|(start, _)| *start < FOUR_GIB)
            .map(|(start, end)| end.min(FOUR_GIB) - start)
            .sum();
        format!("boots\t{initrd}\t{} MiB", below >> 20)
    } else if let Some(status) = said
        .lines()
        .find_map(|line| line.split("Failed to load initrd: ").nth(1))
    {
        format!("refused\t{}\t", status.trim())
    } else if let Some(status) = said
        .lines()
        .find_map(|line| line.split("BdsDxe: failed to load ").nth(1))
        .and_then(|line| line.rsplit(": ").next())
    {
        format!("unloaded\t{}\t", status.trim())
    } else {
        "silent\t\t".to_owned()
    }
}

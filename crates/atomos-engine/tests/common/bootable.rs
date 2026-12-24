// SPDX-License-Identifier: Apache-2.0

//! A bootable image and the UKI delivery makes of it, as the delivery's
//! tests build them: a kernel, its configuration, the stub, the boot loader,
//! the modules every initramfs carries with the files `depmod` writes for
//! them, and the microcode in an image; the UKI of both halves of delivery;
//! and the newc archive of its initrd, read back entry by entry.

use std::fmt::Write as _;

use atomos_engine::deliver::{self, Kernel};
use atomos_modulekit::rootfs::Rootfs;

/// A kernel configuration with everything this system needs in it.
pub(crate) const CAPABLE: &str = "CONFIG_SQUASHFS_ZSTD=y\n\
                       CONFIG_DM_VERITY=m\n\
                       CONFIG_DM_VERITY_FEC=y\n\
                       # CONFIG_SOMETHING_ELSE is not set\n";

/// The kernel's modules every image's initramfs carries, by their places
/// below the module directory, each with the modules it needs as Linux
/// 7.3's `depmod` lists them: what `atomos-init` declares it loads --
/// squashfs, the overlay, dm-verity with what it needs, the kernel's hash
/// for programs and the EFI variables.
pub(crate) const DECLARED: &[(&str, &[&str])] = &[
    ("kernel/fs/squashfs/squashfs.ko.xz", &[]),
    ("kernel/fs/overlayfs/overlay.ko.xz", &[]),
    ("kernel/drivers/md/dm-mod.ko.xz", &[]),
    (
        "kernel/drivers/md/dm-bufio.ko.xz",
        &["kernel/drivers/md/dm-mod.ko.xz"],
    ),
    ("kernel/lib/reed_solomon/reed_solomon.ko.xz", &[]),
    (
        "kernel/drivers/md/dm-verity.ko.xz",
        &[
            "kernel/drivers/md/dm-bufio.ko.xz",
            "kernel/lib/reed_solomon/reed_solomon.ko.xz",
            "kernel/drivers/md/dm-mod.ko.xz",
        ],
    ),
    ("kernel/crypto/af_alg.ko.xz", &[]),
    (
        "kernel/crypto/algif_hash.ko.xz",
        &["kernel/crypto/af_alg.ko.xz"],
    ),
    ("kernel/fs/efivarfs/efivarfs.ko.xz", &[]),
];

/// `image`'s kernel given the module tree of [`DECLARED`] and `more`: each
/// module's file, holding its place, and the files `depmod` writes for them
/// -- `modules.dep`, `modules.softdep` and `modules.weakdep`, `softdep` the
/// soft dependencies' lines, `modules.alias` of `aliases`' lines, and
/// `modules.builtin` of `builtin`'s places.
pub(crate) fn with_modules(
    image: &mut Rootfs,
    more: &[(&str, &[&str])],
    (softdep, aliases, builtin): (&str, &str, &str),
) {
    let under = format!("/usr/lib/modules/{VERSION}");
    let mut dependencies = String::new();
    for (path, needs) in DECLARED.iter().chain(more) {
        image
            .write(&format!("{under}/{path}"), path.as_bytes(), 0o644)
            .expect("a module");
        writeln!(dependencies, "{path}: {}", needs.join(" ")).expect("a string takes it");
    }
    for (file, text) in [
        ("modules.dep", dependencies.as_str()),
        ("modules.softdep", softdep),
        (
            "modules.weakdep",
            "# Weak dependencies extracted from modules themselves.\n",
        ),
        ("modules.alias", aliases),
        ("modules.builtin", builtin),
    ] {
        image
            .write(&format!("{under}/{file}"), text.as_bytes(), 0o644)
            .expect("a file of depmod's");
    }
}

/// `image`'s `modules.dep` of [`DECLARED`] without the module at `gone`:
/// neither its own line nor a need of another's, as `depmod` writes it for
/// a kernel that has it built in or not at all.
pub(crate) fn without(image: &mut Rootfs, gone: &str) {
    let mut listed = String::new();
    for (path, needs) in DECLARED.iter().filter(|(path, _)| *path != gone) {
        let needs: Vec<&str> = needs.iter().copied().filter(|need| *need != gone).collect();
        writeln!(listed, "{path}: {}", needs.join(" ")).expect("a string takes it");
    }
    image
        .write(
            &format!("/usr/lib/modules/{VERSION}/modules.dep"),
            listed.as_bytes(),
            0o644,
        )
        .expect("modules.dep");
}

pub(crate) const VERSION: &str = "6.12.0-atomos-amd64";

/// The kernel, as the delivery step takes it out of an image.
pub(crate) fn kernel() -> Kernel {
    Kernel {
        version: VERSION.to_owned(),
        image: b"a kernel".to_vec(),
    }
}

/// Both halves of delivery, one after the other, as a build does them: the
/// UKI of a machine whose system `squashfs` is in its slot.
pub(crate) fn uki(
    image: &Rootfs,
    squashfs: &[u8],
    virtual_machine: bool,
) -> Result<Vec<u8>, deliver::Error> {
    uki_of(image, squashfs, virtual_machine, "the world\n")
}

/// The same, for a machine that expects `world` of the world beyond it.
pub(crate) fn uki_of(
    image: &Rootfs,
    squashfs: &[u8],
    virtual_machine: bool,
    world: &str,
) -> Result<Vec<u8>, deliver::Error> {
    let named = held(squashfs).verity.cmdline();
    let ingredients = deliver::ingredients(image, &kernel(), &super::init(), true)?;
    deliver::bootable(
        ingredients,
        &kernel(),
        &super::init(),
        booted(virtual_machine, named.as_str()),
        deliver::Testable {
            claims: "the claims\n",
            networks: "the networks\n",
            world,
            breakers: "the breakers\n",
        },
        super::policy_key(),
    )
}

/// How a machine with no desktop session is booted: a virtual machine
/// where `virtual_machine`, its system by `verity`, its kernel hardened as
/// an image without a desktop session's is.
pub(crate) fn booted(virtual_machine: bool, verity: &str) -> deliver::Booted<'_> {
    deliver::Booted {
        virtual_machine,
        desktop: false,
        cluster: false,
        verity,
        hardening: &HARDENING,
    }
}

/// The words that harden the kernel of an image without a desktop session
/// ([`super::hardening`]), made once for every machine a test boots.
static HARDENING: std::sync::LazyLock<Vec<&'static str>> =
    std::sync::LazyLock::new(super::hardening);

/// The verity partition of `system`, padded to whole blocks, as a build
/// holds the system image to one.
pub(crate) fn held(system: &[u8]) -> atomos_image::verity::Written {
    let mut image = system.to_vec();
    image.resize(image.len().next_multiple_of(atomos_image::verity::BLOCK), 0);
    atomos_image::verity::write(&image, [9; 32]).expect("whole blocks")
}

/// An image with a kernel in it, its configuration beside it, the stub, the
/// modules every initramfs carries ([`DECLARED`]) and an os-release.
pub(crate) fn bootable(settings: &str) -> Rootfs {
    let mut image = Rootfs::new();
    image
        .write(&format!("/boot/vmlinuz-{VERSION}"), b"a kernel", 0o644)
        .expect("a kernel");
    image
        .write(
            &format!("/boot/config-{VERSION}"),
            settings.as_bytes(),
            0o644,
        )
        .expect("its configuration");
    image
        .write(
            "/usr/lib/systemd/boot/efi/linuxx64.efi.stub",
            &super::stub(),
            0o644,
        )
        .expect("the stub");
    image
        .write(
            "/usr/lib/systemd/boot/efi/systemd-bootx64.efi",
            b"MZ, systemd-boot",
            0o644,
        )
        .expect("the boot loader");
    image
        .write("/usr/lib/os-release", b"IMAGE_ID=gw\n", 0o644)
        .expect("what it says it is");

    with_modules(&mut image, &[], ("", "", "kernel/fs/fat/fat.ko\n"));

    // The microcode both packages ship, in the shape Debian ships it: one file
    // per processor signature for Intel, one container per family for AMD, and
    // a README beside them that is not microcode.
    for (path, contents) in [
        ("/usr/lib/firmware/intel-ucode/06-8e-0a", "intel-a|"),
        ("/usr/lib/firmware/intel-ucode/06-9e-0d", "intel-b|"),
        (
            "/usr/lib/firmware/amd-ucode/microcode_amd_fam17h.bin",
            "amd-17|",
        ),
        (
            "/usr/lib/firmware/amd-ucode/microcode_amd_fam19h.bin",
            "amd-19|",
        ),
        ("/usr/lib/firmware/amd-ucode/README", "not microcode"),
    ] {
        image
            .write(path, contents.as_bytes(), 0o644)
            .expect("microcode");
    }
    image
}

/// Where a named file's bytes are in an uncompressed newc archive, and its name
/// position among the entries.
pub(crate) fn entries_of(archive: &[u8]) -> Vec<(String, Vec<u8>)> {
    moded_entries_of(archive)
        .into_iter()
        .map(|(name, _, bytes)| (name, bytes))
        .collect()
}

/// Every entry of an uncompressed newc archive, read as the format's
/// specification lays one out (`cpio(5)`, "New ASCII Format"): its name, its
/// mode -- the type's bits and the permissions -- and its bytes.
pub(crate) fn moded_entries_of(archive: &[u8]) -> Vec<(String, u32, Vec<u8>)> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + 110 <= archive.len() && &archive[at..at + 6] == b"070701" {
        let field = |index: usize| {
            let start = at + 6 + index * 8;
            usize::from_str_radix(
                std::str::from_utf8(&archive[start..start + 8]).expect("hex"),
                16,
            )
            .expect("a number")
        };
        let (mode, size, name_size) = (field(1), field(6), field(11));
        let name_at = at + 110;
        let name = String::from_utf8_lossy(&archive[name_at..name_at + name_size - 1]).into_owned();
        let data_at = (name_at + name_size).div_ceil(4) * 4;
        if name == "TRAILER!!!" {
            break;
        }
        out.push((
            name,
            u32::try_from(mode).expect("a mode"),
            archive[data_at..data_at + size].to_vec(),
        ));
        at = (data_at + size).div_ceil(4) * 4;
    }
    out
}

/// The initrd section's bytes, out of an assembled image: the archive starts
/// with the newc magic, and it is the only thing in the file that does.
pub(crate) fn initrd_of(uki: &[u8]) -> &[u8] {
    let start = uki
        .windows(6)
        .position(|window| window == b"070701")
        .expect("an archive in the image");
    &uki[start..]
}

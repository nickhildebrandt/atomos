// SPDX-License-Identifier: Apache-2.0

//! What the tests of a test image share: an image that ships, laid out as
//! a build lays it out -- the engine's delivery, around an image tree of the
//! least a kernel needs, with an init, a stub and a policy key of the test
//! binary's own -- and an archive of the initrd read back as `cpio(5)`
//! says one is written.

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

/// The kernel's version.
pub(crate) const VERSION: &str = "6.12.0-atomos-amd64";

/// The world of a machine that asks the world for everything a test image
/// is told to trust it for: its domain kept over HTTPS (Q-135), a page
/// (M1.7), a threat feed (decision 0089), its journal shipped (M7.5), a
/// resolver over TLS (RFC 7858), a network of its own `WireGuard` makes
/// with room for the test's device and the profile the build bound it
/// with (Q-251), and a clock (Q-150, decision 0207).
pub(crate) const EVERY_WORLD: &str = "dyndns\tdyndns2\thttps://dyndns.example.net/nic/update\t\
                                      office.example.com\toffice\tdyndns\t-\n\
                                      page\tstatus.example.net\t443\t/health\t200\tall well\n\
                                      feed\tfeodo\t-\t-\n\
                                      telemetry\thttps://telemetry.office.example.com:4318/otlp\t-\n\
                                      resolver\t9.9.9.9\tdns.quad9.net\n\
                                      tunnel\tvpn\t10.99.0.1/24\t51820\t10.99.0.254\t\
                                      [connection]\\nid=vpn\\ntype=wireguard\\n\n\
                                      clock\tptbtime1.ptb.de\n";

/// Two WLANs a machine joins, as a test stands for their access points.
pub(crate) const AIRED: [atomos_test_image::fitting::Aired<'static>; 2] = [
    atomos_test_image::fitting::Aired {
        network: "shop",
        port: Some("3c:22:fb:5a:10:01"),
        ssid: "Shop\tFloor",
        passphrase: "the floor's own",
        wire: "52:54:00:a2:00:00",
    },
    atomos_test_image::fitting::Aired {
        network: "store",
        port: None,
        ssid: "Store",
        passphrase: "twelve chars",
        wire: "52:54:00:a2:00:01",
    },
];

/// A PCR policy key of the test binary's own (decision 0065), made once:
/// RSA-2048 takes a moment, and every image a test makes signs its policy.
pub(crate) fn policy_key() -> &'static atomos_engine::pcr_policy::PolicyKey {
    static KEY: std::sync::OnceLock<atomos_engine::pcr_policy::PolicyKey> =
        std::sync::OnceLock::new();
    KEY.get_or_init(|| {
        atomos_engine::pcr_policy::PolicyKey::generate().expect("a key of the run's own")
    })
}

/// An init that needs nothing: a 64-bit ELF program for x86-64 with no
/// program headers -- static, as far as anything asks.
pub(crate) fn init() -> Vec<u8> {
    let mut out = vec![0u8; 0x40];
    out[..4].copy_from_slice(b"\x7fELF");
    out[4] = 2;
    out[5] = 1;
    out[0x10..0x12].copy_from_slice(&3u16.to_le_bytes());
    out[0x12..0x14].copy_from_slice(&62u16.to_le_bytes());
    out[0x20..0x28].copy_from_slice(&0x40u64.to_le_bytes());
    out[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
    out
}

/// A PE32+ file with room for section headers and one section, the stub's
/// `.sdmagic` naming systemd 257's as Debian's does: enough of one for the
/// assembler, which is tested on its own in `atomos-image`.
pub(crate) fn stub() -> Vec<u8> {
    const MAGIC: &[u8] = b"#### LoaderInfo: systemd-stub 257.13-1~deb13u1 ####";
    // Its headers end where Debian 13's stub's do, at 0x600: room for the
    // section headers of every image's UKI, its profiles' among them.
    let mut pe = vec![0u8; 0x800];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    // Machine x86-64, one section, optional header size, characteristics.
    pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    pe[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
    pe[0x96..0x98].copy_from_slice(&0x0002u16.to_le_bytes());
    // Optional header: PE32+ magic, then the alignments and sizes the
    // assembler reads.
    pe[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
    pe[0x98 + 8..0x98 + 12].copy_from_slice(&0x200u32.to_le_bytes()); // initialised data
    pe[0x98 + 32..0x98 + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // section alignment
    pe[0x98 + 36..0x98 + 40].copy_from_slice(&0x200u32.to_le_bytes()); // file alignment
    pe[0x98 + 56..0x98 + 60].copy_from_slice(&0x2000u32.to_le_bytes()); // size of image
    pe[0x98 + 60..0x98 + 64].copy_from_slice(&0x600u32.to_le_bytes()); // size of headers
    // Every data directory, the certificate table among them.
    pe[0x98 + 108..0x98 + 112].copy_from_slice(&16u32.to_le_bytes());
    // The one section: its name, its size loaded, where it is loaded, what
    // the file holds of it and where.
    let entry = 0x98 + 240;
    pe[entry..entry + 8].copy_from_slice(b".sdmagic");
    let loaded = u32::try_from(MAGIC.len()).expect("short");
    pe[entry + 8..entry + 12].copy_from_slice(&loaded.to_le_bytes());
    pe[entry + 12..entry + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[entry + 16..entry + 20].copy_from_slice(&0x200u32.to_le_bytes());
    pe[entry + 20..entry + 24].copy_from_slice(&0x600u32.to_le_bytes());
    pe[0x600..0x600 + MAGIC.len()].copy_from_slice(MAGIC);
    pe
}

/// The kernel, as the delivery step takes it out of an image.
pub(crate) fn kernel() -> Kernel {
    Kernel {
        version: VERSION.to_owned(),
        image: b"a kernel".to_vec(),
    }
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
            &stub(),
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

/// The verity partition of `system`, padded to whole blocks, as a build
/// holds the system image to one.
pub(crate) fn held(system: &[u8]) -> atomos_image::verity::Written {
    let mut image = system.to_vec();
    image.resize(image.len().next_multiple_of(atomos_image::verity::BLOCK), 0);
    atomos_image::verity::write(&image, [9; 32]).expect("whole blocks")
}

/// The UKI a build makes of `image` for a machine whose system `squashfs`
/// is in its slot, real or `virtual_machine`, and that says the world beyond
/// it is "the world": both halves of delivery, one after the other.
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
    let ingredients = deliver::ingredients(image, &kernel(), &init(), true)?;
    deliver::bootable(
        ingredients,
        &kernel(),
        &init(),
        booted(virtual_machine, named.as_str()),
        deliver::Testable {
            claims: "the claims\n",
            networks: "the networks\n",
            world,
            breakers: "the breakers\n",
        },
        policy_key(),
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
/// ([`hardening`]), made once for every machine a test boots.
static HARDENING: std::sync::LazyLock<Vec<&'static str>> = std::sync::LazyLock::new(hardening);

/// The words that harden the kernel which a build hands the command line of
/// an image of `gw` declaring nothing (`deliver::bootable` takes them): no
/// desktop session, so nobody forces a write through `/proc/<pid>/mem`.
pub(crate) fn hardening() -> Vec<&'static str> {
    atomos_config::expectations::kernel_command_line(
        &atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("the fixture reads"),
    )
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

/// The entries of an archive, without their modes.
pub(crate) fn entries_of(archive: &[u8]) -> Vec<(String, Vec<u8>)> {
    moded_entries_of(archive)
        .into_iter()
        .map(|(name, _, bytes)| (name, bytes))
        .collect()
}

/// The archive a test image `tested` holds after the initrd of the image it
/// was made from, `shipped`: the test's layer.
pub(crate) fn layer_of(shipped: &[u8], tested: &[u8]) -> Vec<u8> {
    use atomos_image::uki::{Section, carried};
    let alone = carried(shipped, Section::Initrd).expect("an initrd").len();
    carried(tested, Section::Initrd).expect("an initrd")[alone..].to_vec()
}

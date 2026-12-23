// SPDX-License-Identifier: Apache-2.0

//! The drivers delivery carries in the initrd (decisions 0061 and 0063;
//! roadmap M15.87): the disks' and dm-verity's with what they need, every one
//! `atomos-init` loads for the slot, the processor's implementations of the
//! hash by the kernel's aliases -- and an image whose kernel lacks one, or
//! lacks its file, refused, where one built in needs none.

mod common;

use atomos_engine::deliver;

use common::bootable::{CAPABLE, VERSION, bootable, entries_of, initrd_of, kernel, uki};

#[test]
fn the_drivers_for_the_disks_and_dm_verity_go_into_the_initrd_with_what_they_need() {
    // Decision 0061: atomos-init finds the system's slot on whatever disk it
    // is and reads it through dm-verity, with drivers the initramfs carries
    // -- those and what they need, as modules.dep says, and nothing else.
    let mut image = bootable(CAPABLE);
    let under = format!("/usr/lib/modules/{VERSION}");
    for (path, bytes) in [
        ("kernel/drivers/md/dm-verity.ko.xz", "verity"),
        ("kernel/drivers/md/dm-mod.ko.xz", "device-mapper"),
        ("kernel/drivers/nvme/host/nvme.ko.xz", "nvme"),
        ("kernel/crypto/algif_hash.ko.xz", "hash"),
        ("kernel/crypto/af_alg.ko.xz", "algorithms"),
        ("kernel/fs/efivarfs/efivarfs.ko.xz", "variables"),
        ("kernel/sound/core/snd.ko.xz", "sound"),
    ] {
        image
            .write(&format!("{under}/{path}"), bytes.as_bytes(), 0o644)
            .expect("a module");
    }
    image
        .write(
            &format!("{under}/modules.dep"),
            b"kernel/drivers/md/dm-verity.ko.xz: kernel/drivers/md/dm-mod.ko.xz\n\
              kernel/drivers/md/dm-mod.ko.xz:\n\
              kernel/drivers/nvme/host/nvme.ko.xz:\n\
              kernel/crypto/algif_hash.ko.xz: kernel/crypto/af_alg.ko.xz\n\
              kernel/crypto/af_alg.ko.xz:\n\
              kernel/fs/efivarfs/efivarfs.ko.xz:\n\
              kernel/sound/core/snd.ko.xz:\n\
              a line that names no module\n",
            0o644,
        )
        .expect("modules.dep");
    image
        .write(
            &format!("{under}/modules.alias"),
            b"alias pci:v*d*sv*sd*bc01sc08i02* nvme\nalias snd-card-* snd\nalias dm-verity dm_verity\n",
            0o644,
        )
        .expect("modules.alias");
    let made = uki(&image, b"x", false).expect("an image");
    let entries = entries_of(initrd_of(&made));
    let carried = |name: &str| {
        entries
            .iter()
            .find(|(path, _)| path == &format!("modules/disks/{name}"))
            .map(|(_, bytes)| String::from_utf8_lossy(bytes).into_owned())
    };
    assert_eq!(
        carried("kernel/drivers/md/dm-verity.ko.xz").as_deref(),
        Some("verity")
    );
    assert_eq!(
        carried("kernel/drivers/md/dm-mod.ko.xz").as_deref(),
        Some("device-mapper"),
        "what it needs"
    );
    assert_eq!(
        carried("kernel/drivers/nvme/host/nvme.ko.xz").as_deref(),
        Some("nvme")
    );
    // The kernel's hash, which the slot is told by, and the EFI variables,
    // which say the version.
    for (module, bytes) in [
        ("kernel/crypto/algif_hash.ko.xz", "hash"),
        ("kernel/crypto/af_alg.ko.xz", "algorithms"),
        ("kernel/fs/efivarfs/efivarfs.ko.xz", "variables"),
    ] {
        assert_eq!(carried(module).as_deref(), Some(bytes), "{module}");
    }
    assert_eq!(
        carried("kernel/sound/core/snd.ko.xz"),
        None,
        "and nothing else"
    );
    let dependencies = carried("modules.dep").expect("modules.dep");
    assert!(dependencies.contains("dm-verity.ko.xz: kernel/drivers/md/dm-mod.ko.xz"));
    assert!(!dependencies.contains("snd"), "{dependencies}");
    // A line that is no module's is passed over, not carried.
    assert!(!dependencies.contains("names no module"), "{dependencies}");
    let aliases = carried("modules.alias").expect("modules.alias");
    assert!(
        aliases.contains(" nvme\n") && aliases.contains(" dm_verity\n"),
        "{aliases}"
    );
    assert!(!aliases.contains("snd"), "{aliases}");

    // A kernel depmod never ran for carries none, and says nothing it
    // cannot know.
    let bare = uki(&bootable(CAPABLE), b"x", false).expect("an image");
    assert!(
        !entries_of(initrd_of(&bare))
            .iter()
            .any(|(path, _)| path.starts_with("modules/disks/"))
    );
}

#[test]
fn every_driver_atomos_init_loads_for_the_slot_goes_into_the_initrd() {
    // atomos-init loads `verity::MODULES` from the initramfs, and passes
    // over one `modules.dep` does not name: a driver missing from it is a
    // slot it cannot hash or read, found only at a boot. Each, where
    // Debian's kernel builds it, with what modules.dep says it needs: the
    // list a build carries holds every one, the one list `atomos-init`
    // loads from.
    const BUILT_AS: [(&str, &str); 6] = [
        ("dm-mod", "kernel/drivers/md/dm-mod.ko.xz"),
        ("dm-bufio", "kernel/drivers/md/dm-bufio.ko.xz"),
        ("reed_solomon", "kernel/lib/reed_solomon/reed_solomon.ko.xz"),
        ("dm-verity", "kernel/drivers/md/dm-verity.ko.xz"),
        ("af_alg", "kernel/crypto/af_alg.ko.xz"),
        ("algif_hash", "kernel/crypto/algif_hash.ko.xz"),
    ];
    let mut image = bootable(CAPABLE);
    let under = format!("/usr/lib/modules/{VERSION}");
    for (_, path) in BUILT_AS {
        image
            .write(&format!("{under}/{path}"), path.as_bytes(), 0o644)
            .expect("a module");
    }
    // As Debian's depmod writes it for the 6.12 kernel.
    image
        .write(
            &format!("{under}/modules.dep"),
            b"kernel/drivers/md/dm-mod.ko.xz:\n\
              kernel/drivers/md/dm-bufio.ko.xz:\n\
              kernel/lib/reed_solomon/reed_solomon.ko.xz:\n\
              kernel/drivers/md/dm-verity.ko.xz: kernel/drivers/md/dm-bufio.ko.xz \
              kernel/lib/reed_solomon/reed_solomon.ko.xz kernel/drivers/md/dm-mod.ko.xz\n\
              kernel/crypto/af_alg.ko.xz:\n\
              kernel/crypto/algif_hash.ko.xz: kernel/crypto/af_alg.ko.xz\n",
            0o644,
        )
        .expect("modules.dep");
    let made = uki(&image, b"x", false).expect("an image");
    let entries = entries_of(initrd_of(&made));
    for module in atomos_init::verity::MODULES {
        let (_, path) = BUILT_AS
            .iter()
            .find(|(name, _)| name == module)
            .unwrap_or_else(|| {
                panic!("atomos-init loads {module}: name the file Debian's kernel builds it as")
            });
        assert!(
            entries.iter().any(
                |(carried, bytes)| carried == &format!("modules/disks/{path}")
                    && bytes == path.as_bytes()
            ),
            "atomos-init loads {module}, and the initrd does not carry {path}"
        );
    }
}

#[test]
fn the_processor_s_implementations_of_the_hash_go_into_the_initrd_by_the_kernel_s_aliases() {
    // dm-verity keeps the driver of its hash it finds when atomos-init loads
    // its table, and the kernel's generic SHA-256 is built in: the drivers
    // of the processor's own instructions go with the disks', chosen as
    // the kernel declares them -- every module `modules.alias` names for a
    // name the crypto API asks one by, the names `atomos-init` resolves --
    // and those of other hashes stay out. As Debian's depmod writes them
    // for the 6.12 kernel, in part.
    let mut image = bootable(CAPABLE);
    let under = format!("/usr/lib/modules/{VERSION}");
    let modules = [
        "kernel/arch/x86/crypto/sha256-ssse3.ko.xz",
        "kernel/drivers/crypto/padlock-sha.ko.xz",
        "kernel/arch/x86/crypto/sha512-ssse3.ko.xz",
        "kernel/arch/x86/crypto/crc32c-intel.ko.xz",
    ];
    for path in modules {
        image
            .write(&format!("{under}/{path}"), path.as_bytes(), 0o644)
            .expect("a module");
    }
    let dependencies = modules.join(":\n") + ":\n";
    image
        .write(
            &format!("{under}/modules.dep"),
            dependencies.as_bytes(),
            0o644,
        )
        .expect("modules.dep");
    image
        .write(
            &format!("{under}/modules.alias"),
            b"# Aliases extracted from modules themselves.\n\
              alias crypto-sha256-ni sha256_ssse3\n\
              alias crypto-sha256 sha256_ssse3\n\
              alias sha256 sha256_ssse3\n\
              alias cpu:type:x86,ven*fam*mod*:feature:*013D* sha256_ssse3\n\
              alias crypto-sha256-padlock padlock_sha\n\
              alias crypto-sha256-all padlock_sha\n\
              alias cpu:type:x86,ven*fam*mod*:feature:*00AA* padlock_sha\n\
              alias crypto-sha512 sha512_ssse3\n\
              alias crypto-sha512-all sha512_ssse3\n\
              alias crypto-crc32c crc32c_intel\n",
            0o644,
        )
        .expect("modules.alias");
    let made = uki(&image, b"x", false).expect("an image");
    let entries = entries_of(initrd_of(&made));
    let carried = |path: &str| {
        entries
            .iter()
            .find(|(carried, _)| carried == &format!("modules/disks/{path}"))
            .map(|(_, bytes)| String::from_utf8_lossy(bytes).into_owned())
    };
    let aliases = carried("modules.alias").expect("modules.alias");
    // What atomos-init asks for, resolved against what the initrd carries:
    // each module named is carried, with every alias it declares.
    let mut named = Vec::new();
    for name in atomos_init::verity::implementations(atomos_init::verity::HASH) {
        named.extend(aliases.lines().filter_map(|line| {
            line.strip_prefix(&format!("alias {name} "))
                .map(str::to_owned)
        }));
    }
    assert_eq!(named, ["sha256_ssse3", "padlock_sha"], "{aliases}");
    for path in &modules[..2] {
        assert_eq!(carried(path).as_deref(), Some(*path), "{path}");
    }
    for line in [
        "alias cpu:type:x86,ven*fam*mod*:feature:*013D* sha256_ssse3",
        "alias crypto-sha256-padlock padlock_sha",
    ] {
        assert!(aliases.lines().any(|carried| carried == line), "{aliases}");
    }
    // Exactly those: another hash's implementations, and another
    // algorithm's, are not what dm-verity hashes with.
    assert_eq!(
        carried("modules.dep").as_deref(),
        Some(
            "kernel/arch/x86/crypto/sha256-ssse3.ko.xz:\n\
             kernel/drivers/crypto/padlock-sha.ko.xz:\n"
        )
    );
}

#[test]
fn a_kernel_without_the_drivers_at_all_is_refused() {
    let image = bootable(&CAPABLE.replace("CONFIG_OVERLAY_FS=m", ""));
    let Err(error) = deliver::ingredients(&image, &kernel(), &common::init(), true) else {
        panic!("a kernel that cannot stack an overlay cannot boot this");
    };
    let said = error.to_string();
    assert!(said.contains("CONFIG_OVERLAY_FS"), "{said}");
    assert!(said.contains("mount its own root filesystem"), "{said}");
}

#[test]
fn a_driver_the_kernel_says_is_a_module_has_to_be_in_the_image() {
    let mut image = bootable(CAPABLE);
    image
        .remove(&format!(
            "/usr/lib/modules/{VERSION}/kernel/fs/squashfs/squashfs.ko.xz"
        ))
        .expect("taking it out");

    let Err(error) = deliver::ingredients(&image, &kernel(), &common::init(), true) else {
        panic!("a driver that is neither built in nor present is not a boot");
    };
    assert!(
        error.to_string().contains("squashfs.ko"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_driver_built_into_the_kernel_needs_no_file() {
    // "Not there" and "not needed" are different answers, and the kernel's own
    // configuration is what tells them apart.
    let mut image = bootable(&CAPABLE.replace("CONFIG_SQUASHFS=m", "CONFIG_SQUASHFS=y"));
    image
        .remove(&format!(
            "/usr/lib/modules/{VERSION}/kernel/fs/squashfs/squashfs.ko.xz"
        ))
        .expect("taking it out");

    uki(&image, b"x", false).expect("nothing to carry, and fine");
}

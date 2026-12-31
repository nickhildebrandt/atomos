// SPDX-License-Identifier: Apache-2.0

//! The kernel's modules delivery carries in the initrd (decisions 0061 and
//! 0063; roadmap M15.71 and M15.87): the closure of its roots -- the disks'
//! drivers, what `atomos-init` declares it loads and the processor's
//! implementations of the hash by the kernel's aliases -- by the one reader
//! of the kernel's module files; a module the kernel lacks, or the file of
//! one `modules.dep` names, refused by name; and Linux 7.3's own tree
//! carrying the set the build's walk before it carried.

mod common;

use atomos_engine::deliver;
use atomos_testkit::kernel_module::LINUX_7_3;

use common::bootable::{
    CAPABLE, DECLARED, VERSION, bootable, entries_of, initrd_of, kernel, uki, with_modules, without,
};

#[test]
fn the_initramfs_carries_its_roots_modules_with_what_each_needs_and_nothing_else() {
    // Requirement: decision 0061 and roadmap M15.71 -- the initramfs's
    // modules are the closure of its roots: every module of the boot
    // storage, and every module atomos-init declares it loads, each with
    // what modules.dep says it needs and what its soft dependency loads
    // before it. Technique: example-based; oracle: the closure worked out by
    // hand from the lines below.
    let mut image = bootable(CAPABLE);
    with_modules(
        &mut image,
        &[
            ("kernel/drivers/nvme/host/nvme-core.ko.xz", &[]),
            (
                "kernel/drivers/nvme/host/nvme.ko.xz",
                &["kernel/drivers/nvme/host/nvme-core.ko.xz"],
            ),
            ("kernel/drivers/usb/host/ehci-hcd.ko.xz", &[]),
            ("kernel/drivers/usb/host/uhci-hcd.ko.xz", &[]),
            (
                "kernel/drivers/pci/ehci-pci.ko.xz",
                &["kernel/drivers/usb/host/ehci-hcd.ko.xz"],
            ),
            ("kernel/sound/core/snd.ko.xz", &[]),
        ],
        (
            "softdep uhci_hcd pre: ehci_pci\nsoftdep snd pre: soundcore\n",
            "alias pci:v*d*sv*sd*bc01sc08i02* nvme\nalias snd-card-* snd\nalias dm-verity dm_verity\n",
            "",
        ),
    );
    let made = uki(&image, b"x", false).expect("an image");
    let entries = entries_of(initrd_of(&made));
    let carried = |name: &str| {
        entries
            .iter()
            .find(|(path, _)| path == &format!("modules/{name}"))
            .map(|(_, bytes)| String::from_utf8_lossy(bytes).into_owned())
    };
    let modules: Vec<&str> = entries
        .iter()
        .filter_map(|(path, _)| path.strip_prefix("modules/kernel/"))
        // The files, not the directories the archive lays them in.
        .filter(|path| path.contains(".ko"))
        .collect();
    let mut expected: Vec<String> = DECLARED
        .iter()
        .map(|(path, _)| path.trim_start_matches("kernel/").to_owned())
        .chain(
            [
                "drivers/nvme/host/nvme-core.ko.xz",
                "drivers/nvme/host/nvme.ko.xz",
                "drivers/usb/host/ehci-hcd.ko.xz",
                "drivers/usb/host/uhci-hcd.ko.xz",
                // Outside the boot storage's places, and carried: what a
                // module of it loads before itself.
                "drivers/pci/ehci-pci.ko.xz",
            ]
            .map(str::to_owned),
        )
        .collect();
    expected.sort();
    let mut modules: Vec<String> = modules.iter().map(|path| (*path).to_owned()).collect();
    modules.sort();
    assert_eq!(modules, expected, "and nothing else");
    // Each the image's own bytes.
    assert_eq!(
        carried("kernel/drivers/md/dm-verity.ko.xz").as_deref(),
        Some("kernel/drivers/md/dm-verity.ko.xz")
    );
    let dependencies = carried("modules.dep").expect("modules.dep");
    assert!(dependencies.contains(
        "kernel/drivers/nvme/host/nvme.ko.xz: kernel/drivers/nvme/host/nvme-core.ko.xz\n"
    ));
    assert!(!dependencies.contains("snd"), "{dependencies}");
    assert_eq!(
        carried("modules.softdep").as_deref(),
        Some(
            "# Soft dependencies extracted from modules themselves.\nsoftdep uhci_hcd pre: ehci_pci\n"
        )
    );
    let aliases = carried("modules.alias").expect("modules.alias");
    assert!(
        aliases.contains(" nvme\n") && aliases.contains(" dm_verity\n"),
        "{aliases}"
    );
    assert!(!aliases.contains("snd"), "{aliases}");
    // What atomos-init reads it by is the one reader the build laid it by.
    let tree = atomos_kernel_modules::tree::Tree::new(
        atomos_kernel_modules::dependencies::read(&dependencies).expect("read back"),
        atomos_kernel_modules::soft::read(&carried("modules.softdep").unwrap_or_default())
            .expect("read back"),
        atomos_kernel_modules::aliases::read(&aliases).expect("read back"),
        atomos_kernel_modules::builtin::Builtin::default(),
    );
    let order: Vec<String> = tree
        .load_order(&atomos_kernel_modules::Name::new("uhci_hcd"))
        .iter()
        .map(|module| module.name().to_string())
        .collect();
    assert_eq!(order, ["ehci_hcd", "ehci_pci", "uhci_hcd"]);
}

#[test]
fn the_initramfs_of_linux_7_3_carries_the_set_the_walks_before_it_carried() {
    // Requirement: M15.71's differential -- the set derived from the roots
    // equals the one the build's walk before it carried on every example,
    // each difference explained; and pinned, so that a change to what the
    // roots carry, or to how an alias resolves, cannot grow the real
    // initramfs unseen. Technique: differential against the old rule's
    // result on a real kernel's tree; oracle: the old rule (the
    // modules.dep closure of every module below the disks' places and of
    // dm-verity, af_alg, algif_hash and efivarfs, into modules/disks, and
    // of squashfs and overlay, into modules/), worked out over the same
    // files, 2026-12-23. There is no difference: the only soft
    // dependencies among the roots place ehci_pci, which the disks' places
    // carried anyway. Nor do the hash's implementations (M15.87) add one:
    // Linux 7.3's modules.alias names no module for `crypto-sha256` or
    // `crypto-sha256-all`, its SHA-256 and the processor's instructions for
    // it being built in (`kernel/crypto/sha256.ko` and
    // `kernel/lib/crypto/libsha256.ko` in modules.builtin).
    let mut image = bootable(CAPABLE);
    let under = format!("/usr/lib/modules/{VERSION}");
    for (file, text) in LINUX_7_3 {
        image
            .write(&format!("{under}/{file}"), text.as_bytes(), 0o644)
            .expect("a file of depmod's");
        if file == "modules.dep" {
            for line in text.lines() {
                let module = line.split(':').next().unwrap_or_default();
                image
                    .write(&format!("{under}/{module}"), module.as_bytes(), 0o644)
                    .expect("a module, holding its place");
            }
        }
    }
    let made = uki(&image, b"x", false).expect("an image");
    let mut carried: Vec<String> = entries_of(initrd_of(&made))
        .into_iter()
        .filter_map(|(path, _)| path.strip_prefix("modules/").map(str::to_owned))
        .filter(|path| path.contains(".ko"))
        .collect();
    carried.sort();
    let walked = [
        // Atomos-init's own declarations now (verity::MODULES); below the
        // old rule's places of their own before.
        "kernel/crypto/af_alg.ko.zst",
        "kernel/crypto/algif_hash.ko.zst",
        // The disks' places, both rules.
        "kernel/drivers/ata/ahci.ko.zst",
        "kernel/drivers/ata/ata_piix.ko.zst",
        "kernel/drivers/ata/libahci.ko.zst",
        "kernel/drivers/ata/libata.ko.zst",
        "kernel/drivers/ata/pata_amd.ko.zst",
        "kernel/drivers/ata/pata_oldpiix.ko.zst",
        "kernel/drivers/ata/pata_sch.ko.zst",
        "kernel/drivers/block/virtio_blk.ko.zst",
        // What dm-verity's line of modules.dep names, both rules.
        "kernel/drivers/dax/dax.ko.zst",
        // Declared now; named by dm-verity's line before.
        "kernel/drivers/md/dm-bufio.ko.zst",
        "kernel/drivers/md/dm-mod.ko.zst",
        // Declared now; a place of its own before.
        "kernel/drivers/md/dm-verity.ko.zst",
        "kernel/drivers/mmc/core/mmc_block.ko.zst",
        "kernel/drivers/mmc/core/mmc_core.ko.zst",
        "kernel/drivers/mmc/host/cqhci.ko.zst",
        "kernel/drivers/mmc/host/sdhci-pci.ko.zst",
        "kernel/drivers/mmc/host/sdhci-uhs2.ko.zst",
        "kernel/drivers/mmc/host/sdhci.ko.zst",
        "kernel/drivers/nvme/host/nvme-core.ko.zst",
        "kernel/drivers/nvme/host/nvme.ko.zst",
        "kernel/drivers/scsi/sd_mod.ko.zst",
        "kernel/drivers/scsi/virtio_scsi.ko.zst",
        "kernel/drivers/usb/host/ehci-hcd.ko.zst",
        // uhci_hcd's and ohci_pci's soft dependency now; a module of the
        // disks' places before.
        "kernel/drivers/usb/host/ehci-pci.ko.zst",
        "kernel/drivers/usb/host/ohci-hcd.ko.zst",
        "kernel/drivers/usb/host/ohci-pci.ko.zst",
        "kernel/drivers/usb/host/uhci-hcd.ko.zst",
        "kernel/drivers/usb/host/xhci-hcd.ko.zst",
        "kernel/drivers/usb/host/xhci-pci.ko.zst",
        "kernel/drivers/usb/storage/uas.ko.zst",
        "kernel/drivers/usb/storage/usb-storage.ko.zst",
        // Declared now (esp::EFIVARS_MODULE); a place of its own before.
        "kernel/fs/efivarfs/efivarfs.ko.zst",
        // Declared now (boot::MODULES); the build's REQUIRED before.
        "kernel/fs/overlayfs/overlay.ko.zst",
        "kernel/fs/squashfs/squashfs.ko.zst",
        // Declared now; named by dm-verity's line before.
        "kernel/lib/reed_solomon/reed_solomon.ko.zst",
    ];
    assert_eq!(
        carried, walked,
        "the set the walks before carried, and no more"
    );
    assert_eq!(walked.len(), 37);
}

#[test]
fn every_module_atomos_init_declares_goes_into_the_initrd() {
    // Requirement: decision 0061 -- a module atomos-init loads that the
    // initramfs lacks is a slot it cannot hash or read, found only at a
    // boot. Technique: example-based; oracle: atomos-init's own lists.
    let made = uki(&bootable(CAPABLE), b"x", false).expect("an image");
    let entries = entries_of(initrd_of(&made));
    for module in atomos_boot_disk::boot::MODULES
        .iter()
        .chain(atomos_boot_disk::verity::MODULES)
        .chain([&atomos_boot_disk::esp::EFIVARS_MODULE])
    {
        let wanted = atomos_kernel_modules::Name::new(module);
        assert!(
            entries.iter().any(|(path, _)| {
                path.strip_prefix("modules/kernel/")
                    .is_some_and(|path| atomos_kernel_modules::Name::of_path(path) == wanted)
            }),
            "atomos-init loads {module}, and the initrd does not carry it"
        );
    }
}

#[test]
fn a_module_atomos_init_declares_that_the_kernel_lacks_refuses_the_build_by_name() {
    // Requirement: M15.71 and decision 0061 -- every module atomos-init
    // loads, dm-verity and what reads the slot with it among them, is a
    // module the initrd carries or built into the kernel; one the kernel
    // has neither way is refused, naming it and the kernel. Technique:
    // decision table over each declared module x (a module carried, built
    // in, neither). Oracle: depmod's own files -- `modules.dep` lists a
    // module's file, `modules.builtin` one built in, and neither lists a
    // module the kernel does not have.
    let every_one_a_module = uki(&bootable(CAPABLE), b"x", false).expect("modules");
    for (path, _) in DECLARED {
        let file = path.rsplit('/').next().expect("a file name");
        let carries = |made: &[u8]| {
            entries_of(initrd_of(made))
                .iter()
                .any(|(entry, _)| entry.ends_with(&format!("/{file}")))
        };

        // A module carried: in the initrd.
        assert!(
            carries(&every_one_a_module),
            "{path}, a module, is not carried"
        );

        // Built in: nothing to carry, and fine.
        let mut image = bootable(CAPABLE);
        let built_in = format!("{}\n", path.trim_end_matches(".xz"));
        with_modules(&mut image, &[], ("", "", &built_in));
        without(&mut image, path);
        let made = uki(&image, b"x", false)
            .unwrap_or_else(|error| panic!("{path} built in: {}", atomos_error::said(&error)));
        assert!(!carries(&made), "{path} is built in, and was carried");

        // Neither: refused, naming it and the kernel.
        with_modules(&mut image, &[], ("", "", ""));
        without(&mut image, path);
        let Err(error) = deliver::ingredients(&image, &kernel(), &common::init(), true) else {
            panic!("a kernel without {path} cannot boot this");
        };
        let said = atomos_error::said(&error);
        let module = file.trim_end_matches(".ko.xz");
        assert!(said.contains(module) && said.contains(VERSION), "{said}");
        assert!(said.contains("neither as a module nor built in"), "{said}");
    }
}

#[test]
fn a_kernel_whose_module_files_are_missing_or_not_depmod_s_is_refused_naming_the_file() {
    // Requirement: M15.71 -- one strict reader. Technique: partition over
    // the files depmod writes (missing, not of its form).
    for file in [
        "modules.dep",
        "modules.softdep",
        "modules.weakdep",
        "modules.alias",
        "modules.builtin",
    ] {
        let mut image = bootable(CAPABLE);
        image
            .remove(&format!("/usr/lib/modules/{VERSION}/{file}"))
            .expect("taking it out");
        let Err(error) = deliver::ingredients(&image, &kernel(), &common::init(), true) else {
            panic!("a kernel without {file}");
        };
        let said = atomos_error::said(&error);
        assert!(
            said.contains(&format!("/usr/lib/modules/{VERSION}/{file}")),
            "{said}"
        );
    }
    for (file, text) in [
        ("modules.dep", "a line that names no module\n"),
        ("modules.softdep", "options squashfs x=1\n"),
        ("modules.alias", "alias\n"),
        ("modules.builtin", "/kernel/x.ko\n"),
    ] {
        let mut image = bootable(CAPABLE);
        image
            .write(
                &format!("/usr/lib/modules/{VERSION}/{file}"),
                text.as_bytes(),
                0o644,
            )
            .expect("a file");
        let Err(error) = deliver::ingredients(&image, &kernel(), &common::init(), true) else {
            panic!("{file} of {text:?}");
        };
        let said = atomos_error::said(&error);
        assert!(said.contains(file) && said.contains("line 1"), "{said}");
    }
}

#[test]
fn the_processor_s_implementations_of_the_hash_go_into_the_initrd_by_the_kernel_s_aliases() {
    // Requirement: roadmap M15.87 -- dm-verity keeps the driver of its hash
    // it finds when atomos-init loads its table, and the kernel's generic
    // SHA-256 is built in: the drivers of the processor's own instructions
    // are roots of the initramfs beside the disks', chosen as the kernel
    // declares them -- every module `modules.alias` names for a name the
    // crypto API asks one by, the names `atomos-init` resolves -- and those
    // of other hashes stay out. Technique: example-based, as Debian's depmod
    // writes them for the 6.12 kernel, in part; oracle: the aliases below,
    // resolved by hand.
    let mut image = bootable(CAPABLE);
    let implementations = [
        "kernel/arch/x86/crypto/sha256-ssse3.ko.xz",
        "kernel/drivers/crypto/padlock-sha.ko.xz",
    ];
    with_modules(
        &mut image,
        &[
            (implementations[0], &[]),
            (implementations[1], &[]),
            ("kernel/arch/x86/crypto/sha512-ssse3.ko.xz", &[]),
            ("kernel/arch/x86/crypto/crc32c-intel.ko.xz", &[]),
        ],
        (
            "",
            "# Aliases extracted from modules themselves.\n\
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
            "",
        ),
    );
    let made = uki(&image, b"x", false).expect("an image");
    let entries = entries_of(initrd_of(&made));
    let carried = |path: &str| {
        entries
            .iter()
            .find(|(carried, _)| carried == &format!("modules/{path}"))
            .map(|(_, bytes)| String::from_utf8_lossy(bytes).into_owned())
    };
    let aliases = carried("modules.alias").expect("modules.alias");
    // What atomos-init asks for, resolved against what the initrd carries:
    // each module named is carried, with every alias it declares.
    let mut named = Vec::new();
    for name in atomos_boot_disk::verity::implementations(atomos_boot_disk::verity::HASH) {
        named.extend(aliases.lines().filter_map(|line| {
            line.strip_prefix(&format!("alias {name} "))
                .map(str::to_owned)
        }));
    }
    assert_eq!(named, ["sha256_ssse3", "padlock_sha"], "{aliases}");
    for path in implementations {
        assert_eq!(carried(path).as_deref(), Some(path), "{path}");
    }
    for line in [
        "alias cpu:type:x86,ven*fam*mod*:feature:*013D* sha256_ssse3",
        "alias crypto-sha256-padlock padlock_sha",
    ] {
        assert!(aliases.lines().any(|carried| carried == line), "{aliases}");
    }
    // Exactly those: another hash's implementations, and another
    // algorithm's, are not what dm-verity hashes with.
    let mut modules: Vec<&str> = entries
        .iter()
        .filter_map(|(path, _)| path.strip_prefix("modules/"))
        .filter(|path| path.contains(".ko"))
        .collect();
    modules.sort_unstable();
    let mut expected: Vec<&str> = DECLARED
        .iter()
        .map(|(path, _)| *path)
        .chain(implementations)
        .collect();
    expected.sort_unstable();
    assert_eq!(modules, expected);
}

#[test]
fn a_driver_modules_dep_names_has_to_be_in_the_image() {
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

/// Verifies: REQ-BOOT-255. Technique: exhaustive -- every file
/// `atomos-init` reads from the initramfs, as its own code names them
/// (`atomos_init::boot::read_in_the_initramfs`), in the UKI of hardware and
/// of a virtual machine. Oracle: the archive the build writes, read back
/// entry by entry: each a regular file of the image's own archive, which
/// the kernel unpacks after any archive a boot loader handed it before,
/// replacing a file of that one's at the same path; and no test's parts in
/// an image as it ships. (A directory there the kernel cannot replace, and
/// the dynamic loader's own reads, no archive covers: REQ-BOOT-256 refuses
/// the stub that would hand such an archive on.)
#[test]
fn every_file_atomos_init_reads_from_the_initramfs_is_laid_by_the_image_s_own_archive() {
    let reads = atomos_init::boot::read_in_the_initramfs();
    assert!(
        reads.contains(&atomos_image_names::COMMAND_LINE.to_owned())
            && reads.contains(&format!(
                "{}/modules.builtin.alias",
                atomos_boot_disk::boot::MODULE_DIRECTORY
            )),
        "{reads:?}"
    );
    for virtual_machine in [false, true] {
        let made = uki(&bootable(CAPABLE), b"x", virtual_machine).expect("an image");
        let entries = common::bootable::moded_entries_of(initrd_of(&made));
        for path in &reads {
            let laid = entries
                .iter()
                .find(|(entry, _, _)| path.strip_prefix('/') == Some(entry));
            assert!(
                laid.is_some_and(|(_, mode, _)| mode & 0o170_000 == 0o100_000),
                "{path} is no file of the image's own archive"
            );
        }
        let test_layer = deliver::TEST_LAYER;
        assert!(
            !entries
                .iter()
                .any(|(entry, _, _)| entry.starts_with(test_layer)),
            "an image as it ships carries a test's parts"
        );
    }
}

/// Verifies: REQ-FIREWALL-216. The initramfs drives no network card: it
/// reads the system from a disk, and a
/// network up before the system's firewall is loaded has nothing in front
/// of it. Technique: a breaker -- a driver of the boot storage that needs
/// a card's driver -- beside a card's driver the boot storage does not
/// need. Oracle: the closure the build carries, worked out by hand.
#[test]
fn a_network_card_s_driver_the_boot_storage_needs_refuses_the_initramfs_by_name() {
    let card = "kernel/drivers/net/ethernet/intel/e1000e/e1000e.ko.xz";
    let mut image = bootable(CAPABLE);
    // Beside the boot storage, and needed by none of it: not carried.
    with_modules(
        &mut image,
        &[(card, &[]), ("kernel/drivers/nvme/host/nvme.ko.xz", &[])],
        ("", "", ""),
    );
    let made = uki(&image, b"x", false).expect("an image");
    assert!(
        !entries_of(initrd_of(&made))
            .iter()
            .any(|(path, _)| path.contains("drivers/net/")),
        "a card's driver nothing in the initramfs needs"
    );
    // Needed by a driver of the boot storage: refused, naming it.
    with_modules(
        &mut image,
        &[
            (card, &[]),
            ("kernel/drivers/nvme/host/nvme.ko.xz", &[card]),
        ],
        ("", "", ""),
    );
    let Err(error) = deliver::ingredients(&image, &kernel(), &common::init(), true) else {
        panic!("an initramfs with a network card's driver");
    };
    assert!(
        matches!(&error, deliver::Error::CardInTheInitramfs { module, version }
            if module == card && version == VERSION),
        "{}",
        atomos_error::said(&error)
    );
    let said = atomos_error::said(&error);
    assert!(said.contains("has no network"), "{said}");
}

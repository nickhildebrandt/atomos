// SPDX-License-Identifier: Apache-2.0

//! Turning an image into something a machine can be started from.
//!
//! Everything here is about what happens **before** the bytes are assembled.
//! A UKI that is wrong boots into a message somebody has to interpret at four
//! in the morning, with no shell and no journal — so what this file is mostly
//! about is the questions asked while there is still somebody at a terminal.
//! The drivers the initrd carries are `initrd.rs`'s; the image both build
//! from, `common::bootable`.

mod common;

use atomos_engine::deliver;
use atomos_image::pcr::Phase;
use atomos_image::uki::{Section, carried};
use atomos_modulekit::rootfs::{Rootfs, Unresolvable};

use common::bootable::{
    CAPABLE, VERSION, bootable, booted, entries_of, held, initrd_of, kernel, uki, with_modules,
    without,
};

#[test]
fn the_root_hash_on_the_command_line_is_the_system_image_s_own() {
    // Decision 0061: the signed command line names the system by the root
    // hash of its image, and the two partitions it is read from by the
    // UUIDs that hash derives (the one a test boots alike:
    // atomos-test-image's tests). Another image would be another root.
    let image = bootable(CAPABLE);
    let system = b"the system image";
    let shipped = uki(&image, system, false).expect("an image");
    let expected = held(system).verity;
    let cmdline = String::from_utf8(
        carried(&shipped, Section::Cmdline)
            .expect("a command line")
            .to_vec(),
    )
    .expect("text");
    let root = atomos_image_names::parameter(&cmdline, atomos_image_names::ROOT_HASH)
        .expect("a root hash");
    assert_eq!(root, expected.root_hash(), "{cmdline}");
    assert!(cmdline.contains(&expected.cmdline()), "{cmdline}");
    // A disk it may share with another system: none of that system's
    // partitions mounted for this one's (decision 0061).
    assert!(cmdline.contains("systemd.gpt_auto=0"), "{cmdline}");
    // The most process IDs, set by the kernel before its first program, so
    // that systemd works every share of tasks out against one figure.
    assert!(
        cmdline
            .split(' ')
            .any(|word| word == format!("sysctl.kernel.pid_max={}", atomos_config::layers::PID_MAX)),
        "{cmdline}"
    );
    assert_ne!(root, held(b"another system").verity.root_hash());
}

#[test]
fn an_image_with_everything_in_it_becomes_one_file() {
    let image = bootable(CAPABLE);
    let efi = uki(&image, b"a squashfs", false)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));

    assert_eq!(&efi[..2], b"MZ", "what came out is a PE image");
    assert!(
        efi.len() > 0x400,
        "with the payloads after the stub: {} bytes",
        efi.len()
    );
    // The init and the drivers travel inside it; the system is in its slot
    // and does not (decision 0061).
    let haystack = String::from_utf8_lossy(&efi);
    for carried in ["squashfs.ko.xz", "overlay.ko.xz"] {
        assert!(haystack.contains(carried), "{carried} did not travel");
    }
    for left in ["a squashfs", "rootfs.squashfs", "loop.ko.xz"] {
        assert!(!haystack.contains(left), "{left} travelled with the UKI");
    }
    assert!(
        efi.windows(common::init().len())
            .any(|window| window == common::init()),
        "the init did not travel"
    );
    // And what it says of itself to whoever tests it, each in a section of
    // its own, which `atomos test` reads without booting it.
    for (section, carried) in [
        (".claims", "the claims\n"),
        (".nets", "the networks\n"),
        (".world", "the world\n"),
    ] {
        assert!(haystack.contains(section), "no {section} section");
        assert!(haystack.contains(carried), "{carried:?} did not travel");
    }
}

#[test]
fn the_initrd_carries_the_command_line_where_no_boot_entry_replaces_it() {
    // Decision 0102: the line again, inside the initrd, where atomos-init
    // reads it -- the bytes of `.cmdline` (a test image's archive lays the
    // test's line over the image's: atomos-test-image's tests).
    assert_eq!(
        format!("/{}", deliver::COMMAND_LINE),
        atomos_image_names::COMMAND_LINE
    );
    let image = bootable(CAPABLE);
    for virtual_machine in [false, true] {
        let shipped = uki(&image, b"the root", virtual_machine).expect("an image");
        let alone = carried(&shipped, Section::Initrd).expect("an initrd");
        let line = |entries: &[(String, Vec<u8>)]| {
            entries
                .iter()
                .find(|(name, _)| name == deliver::COMMAND_LINE)
                .map_or_else(
                    || panic!("no {} in the archive", deliver::COMMAND_LINE),
                    |(_, line)| line.clone(),
                )
        };
        assert_eq!(
            line(&entries_of(alone)),
            carried(&shipped, Section::Cmdline).expect("a command line"),
            "a virtual machine: {virtual_machine}"
        );
    }
}

/// Whether `bytes` are a program a person could start: a script, by its
/// first line, or an ELF executable -- one of a fixed address, one that
/// names a loader, or a shared object with an entry, as a static PIE such
/// as a shell built so is (and as the C library's loader is). A library
/// without an entry, a kernel module and data are not.
fn starts_as_a_program(bytes: &[u8]) -> bool {
    if bytes.starts_with(b"#!") {
        return true;
    }
    let kind = bytes.get(16..18);
    let executable = kind == Some(&2u16.to_le_bytes()[..]);
    let entered = kind == Some(&3u16.to_le_bytes()[..])
        && bytes
            .get(24..32)
            .is_some_and(|entry| entry.iter().any(|&byte| byte != 0));
    bytes.starts_with(b"\x7fELF")
        && (executable
            || entered
            || atomos_elf::read(bytes).is_ok_and(|program| program.interpreter.is_some()))
}

#[test]
fn a_program_is_told_from_a_library_a_module_and_data() {
    // The breakers of the check above: what a shell would be -- a static
    // executable such as busybox, or a script -- is a program; a library and
    // data are not. Technique: partition by kind of file; oracle: the ELF
    // specification's `e_type`, `e_entry` and `PT_INTERP`.
    let program = std::fs::read(std::env::current_exe().expect("this test")).expect("readable");
    assert!(starts_as_a_program(&program), "a program naming its loader");
    let mut fixed = vec![0u8; 64];
    fixed[..4].copy_from_slice(b"\x7fELF");
    fixed[16..18].copy_from_slice(&2u16.to_le_bytes());
    assert!(starts_as_a_program(&fixed), "a static executable");
    let mut position_independent = common::init();
    position_independent[24..32].copy_from_slice(&0x1040u64.to_le_bytes());
    assert!(
        starts_as_a_program(&position_independent),
        "a static PIE: a shared object with an entry and no loader"
    );
    assert!(starts_as_a_program(b"#!/bin/sh\n"), "a script");
    assert!(
        !starts_as_a_program(&common::init()),
        "a shared object without an entry, naming no loader"
    );
    assert!(!starts_as_a_program(b"libc.so.6"), "data");
    assert!(
        !starts_as_a_program(b"\xfd7zXZ\x00"),
        "a compressed kernel module"
    );
}

#[test]
fn the_kernel_is_taken_out_rather_than_copied() {
    // Requirement: decision 0061 -- the kernel boots from the UKI's own
    // section, so a copy under /boot is twelve megabytes nothing reads in
    // every slot the system is written to. Technique: state transition (the
    // tree before and after the kernel is taken out); oracle: the kernel's
    // bytes in the tree before.
    let mut image = bootable(CAPABLE);
    let taken = deliver::take_the_kernel(&mut image).expect("a kernel");

    assert_eq!(taken.version, VERSION);
    assert_eq!(taken.image, b"a kernel");
    assert!(
        !image.exists(&format!("/boot/vmlinuz-{VERSION}")),
        "it is gone from the tree that gets packed"
    );
    assert!(
        image.exists(&format!("/boot/config-{VERSION}")),
        "and its configuration stays, because it is small and tools read it"
    );
}

#[test]
fn an_image_with_no_kernel_says_so_rather_than_producing_something_unbootable() {
    let mut image = bootable(CAPABLE);
    image
        .remove(&format!("/boot/vmlinuz-{VERSION}"))
        .expect("taking it out");

    let Err(error) = deliver::take_the_kernel(&mut image) else {
        panic!("an image with no kernel is not something to assemble");
    };
    assert!(
        matches!(error, deliver::Error::NoKernel),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        error.to_string().contains("`kernel` module"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_kernel_or_a_driver_that_is_not_a_file_of_its_own_is_named_rather_than_left_empty() {
    // A link where the kernel is, or a module that is another name for a
    // file, read as nothing: an empty kernel section, or an empty module, in an
    // image that would only find out at boot.
    let kernel_at = format!("/boot/vmlinuz-{VERSION}");
    let mut image = bootable(CAPABLE);
    image.remove(&kernel_at).expect("taking it out");
    image.link(&kernel_at, "/somewhere").expect("a link");
    let Err(error) = deliver::take_the_kernel(&mut image) else {
        panic!("a link is not a kernel");
    };
    assert!(
        error.to_string().contains("kernel file"),
        "{}",
        atomos_error::said(&error)
    );

    let driver_at = format!("/usr/lib/modules/{VERSION}/kernel/fs/squashfs/squashfs.ko.xz");
    let mut image = bootable(CAPABLE);
    image.remove(&driver_at).expect("taking it out");
    image.link(&driver_at, "/somewhere").expect("a link");
    let Err(error) = deliver::ingredients(&image, &kernel(), &common::init(), true) else {
        panic!("a link is not a driver");
    };
    assert!(
        error.to_string().contains("driver file"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn an_image_with_two_kernels_says_so_rather_than_picking_one() {
    let mut image = bootable(CAPABLE);
    image
        .write("/boot/vmlinuz-6.12.0-other-amd64", b"another", 0o644)
        .expect("a second kernel");

    let Err(error) = deliver::take_the_kernel(&mut image) else {
        panic!("picking one of two kernels is a decision nobody made");
    };
    let said = error.to_string();
    assert!(said.contains("2 kernels"), "{said}");
    assert!(
        said.contains("/boot/vmlinuz-6.12.0-other-amd64"),
        "it names them: {said}"
    );
    assert!(said.contains("take out"), "and says what to do: {said}");
}

#[test]
fn a_kernel_without_a_setting_its_system_is_read_by_is_refused_before_anything_is_built() {
    // Requirement: decision 0061 -- the system is a zstd squashfs, read
    // from its slot through dm-verity with its parity (FEC). Neither
    // squashfs's zstd nor dm-verity's FEC is a module of its own, so the
    // kernel's configuration answers for them, and a kernel without one
    // builds an image that stops at boot: the build is refused, naming the
    // setting, what it is for, what the configuration says of it and the
    // kernel. Technique: partition over each setting's value -- y, written
    // as not set, absent, any other value -- by dm-verity's form, a module
    // the initrd carries or built in, which FEC is a part of either way: the
    // settings are asked before the module tree is read, so the form decides
    // what the initrd carries where they are set, and no refusal. Oracle:
    // Kconfig's grammar, in which y alone builds a setting in.
    let dm_verity = "kernel/drivers/md/dm-verity.ko.xz";
    let image_of = |settings: &str, built_in: bool| {
        let settings = if built_in {
            settings.replace("CONFIG_DM_VERITY=m\n", "CONFIG_DM_VERITY=y\n")
        } else {
            settings.to_owned()
        };
        let mut image = bootable(&settings);
        if built_in {
            with_modules(
                &mut image,
                &[],
                ("", "", "kernel/drivers/md/dm-verity.ko\n"),
            );
            without(&mut image, dm_verity);
        }
        image
    };
    // The settings: the build's own, and what atomos-init's table needs, as
    // it declares them beside the table -- dm-verity's FEC among them.
    let parity = atomos_init::verity::SETTINGS
        .iter()
        .find(|(setting, _)| *setting == "CONFIG_DM_VERITY_FEC")
        .expect("atomos-init declares the parity's setting");
    assert!(parity.1.contains("parity"), "{}", parity.1);
    for &(setting, need) in [("CONFIG_SQUASHFS_ZSTD", "read this image's compression")]
        .iter()
        .chain(atomos_init::verity::SETTINGS)
    {
        let set = format!("{setting}=y\n");
        assert!(CAPABLE.contains(&set), "the capable kernel sets {setting}");
        for built_in in [false, true] {
            let form = if built_in { "built in" } else { "a module" };
            let made = uki(&image_of(CAPABLE, built_in), b"x", false).unwrap_or_else(|error| {
                panic!(
                    "{setting}=y, dm-verity {form}: {}",
                    atomos_error::said(&error)
                )
            });
            let carried = entries_of(initrd_of(&made))
                .iter()
                .any(|(path, _)| path.ends_with("/dm-verity.ko.xz"));
            assert_eq!(carried, !built_in, "dm-verity {form}");

            for (written, found) in [
                (format!("# {setting} is not set\n"), "not set"),
                (String::new(), "not set"),
                (format!("{setting}=m\n"), "m"),
                (format!("{setting}=n\n"), "n"),
            ] {
                let image = image_of(&CAPABLE.replace(&set, &written), built_in);
                let Err(error) = deliver::ingredients(&image, &kernel(), &common::init(), true)
                else {
                    panic!("{setting} {found:?}, dm-verity {form}: a kernel that cannot boot this");
                };
                let said = error.to_string();
                assert!(
                    matches!(error, deliver::Error::Kernelless { .. }),
                    "{setting} {found:?}: {said}"
                );
                for named in [setting, need, &format!(" is {found}, "), VERSION] {
                    assert!(said.contains(named), "{named:?} in: {said}");
                }
            }
        }
    }
}

#[test]
fn an_image_missing_the_stub_says_which_file_and_what_installs_it() {
    let mut image = bootable(CAPABLE);
    image
        .remove("/usr/lib/systemd/boot/efi/linuxx64.efi.stub")
        .expect("taking it out");

    let Err(error) = deliver::ingredients(&image, &kernel(), &common::init(), true) else {
        panic!("there is nothing to append the payloads to");
    };
    let said = error.to_string();
    assert!(said.contains("linuxx64.efi.stub"), "{said}");
    assert!(said.contains("systemd-boot-efi"), "{said}");
}

#[test]
fn an_image_missing_the_boot_loader_says_which_file_and_what_installs_it() {
    let mut image = bootable(CAPABLE);
    image
        .remove("/usr/lib/systemd/boot/efi/systemd-bootx64.efi")
        .expect("taking it out");

    let Err(error) = deliver::ingredients(&image, &kernel(), &common::init(), true) else {
        panic!("a disk whose system is in a slot starts its UKI through it");
    };
    let said = error.to_string();
    assert!(said.contains("systemd-bootx64.efi"), "{said}");
    assert!(said.contains("systemd-boot-efi"), "{said}");
}

#[test]
fn an_image_that_does_not_say_what_it_is_says_which_module_writes_that() {
    let mut image = bootable(CAPABLE);
    image.remove("/usr/lib/os-release").expect("taking it out");

    let Err(error) = deliver::ingredients(&image, &kernel(), &common::init(), true) else {
        panic!("the boot menu reads it out of the image");
    };
    assert!(
        error.to_string().contains("identity"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_kernel_configuration_that_is_not_there_is_named_rather_than_assumed() {
    let mut image = bootable(CAPABLE);
    image
        .remove(&format!("/boot/config-{VERSION}"))
        .expect("taking it out");

    let Err(error) = deliver::ingredients(&image, &kernel(), &common::init(), true) else {
        panic!("without it nothing here can be checked");
    };
    assert!(
        error.to_string().contains("kernel configuration"),
        "{}",
        atomos_error::said(&error)
    );
}

// --- the microcode --------------------------------------------------------

#[test]
fn the_microcode_is_the_first_thing_in_the_initrd_under_the_names_the_kernel_wants() {
    // The early loader reads the start of the initrd, from an uncompressed
    // archive, and only finds a file with exactly this name (Q-521).
    let uki = uki(&bootable(CAPABLE), b"x", false).expect("an image");
    let entries = entries_of(initrd_of(&uki));
    let files: Vec<&(String, Vec<u8>)> = entries
        .iter()
        .filter(|(_, bytes)| !bytes.is_empty())
        .collect();

    assert_eq!(files[0].0, "kernel/x86/microcode/GenuineIntel.bin");
    assert_eq!(files[1].0, "kernel/x86/microcode/AuthenticAMD.bin");

    // Every update, concatenated in name order, which is what Debian's own
    // hook does -- and nothing that is not microcode.
    assert_eq!(files[0].1, b"intel-a|intel-b|");
    assert_eq!(files[1].1, b"amd-17|amd-19|");
}

#[test]
fn a_link_among_the_microcode_updates_adds_no_second_copy_of_the_one_it_names() {
    // Q-521: each update once, in name order. Technique: equivalence
    // partition of the directory's entries (file, link): a link that sorts
    // between the files, as a second name for one of them. Oracle: the same
    // image without the link, whose concatenation the test above holds to
    // Debian's hook.
    let mut image = bootable(CAPABLE);
    image
        .link("/usr/lib/firmware/intel-ucode/06-8e-0b", "06-8e-0a")
        .expect("a link");
    let uki = uki(&image, b"x", false).expect("an image");
    let entries = entries_of(initrd_of(&uki));
    let intel = entries
        .iter()
        .find(|(path, _)| path == "kernel/x86/microcode/GenuineIntel.bin")
        .expect("Intel's microcode");
    assert_eq!(intel.1, b"intel-a|intel-b|");
}

#[test]
fn the_links_the_kernel_package_left_at_the_top_go_with_the_kernel() {
    // Partition: an image whose kernel package left its four links at the
    // top of the filesystem, pointing into /boot. Oracle: take_the_kernel's
    // contract -- with the kernel in the UKI's own section they point at
    // nothing, so they go with it: the top level is what it was before the
    // package made them.
    let top = |image: &Rootfs| -> Vec<String> {
        image
            .entries()
            .keys()
            .filter(|path| !path.contains('/'))
            .cloned()
            .collect()
    };
    let mut image = bootable(CAPABLE);
    let before = top(&image);
    for link in ["/vmlinuz", "/vmlinuz.old", "/initrd.img", "/initrd.img.old"] {
        image
            .link(link, &format!("boot/vmlinuz-{VERSION}"))
            .expect("a link");
    }
    deliver::take_the_kernel(&mut image).expect("a kernel");
    assert_eq!(top(&image), before);
}

#[test]
fn a_machine_that_takes_no_microcode_has_none_in_its_initrd_and_needs_none() {
    // A virtual machine: its image has no microcode to carry, and what the
    // early loader would read first is init.
    let mut image = bootable(CAPABLE);
    for path in [
        "/usr/lib/firmware/intel-ucode/06-8e-0a",
        "/usr/lib/firmware/intel-ucode/06-9e-0d",
        "/usr/lib/firmware/amd-ucode/microcode_amd_fam17h.bin",
        "/usr/lib/firmware/amd-ucode/microcode_amd_fam19h.bin",
    ] {
        image.remove(path).expect("there to remove");
    }
    let named = held(b"x").verity.cmdline();
    let ingredients =
        deliver::ingredients(&image, &kernel(), &common::init(), false).expect("nothing missing");
    let uki = deliver::bootable(
        ingredients,
        &kernel(),
        &common::init(),
        booted(true, named.as_str()),
        deliver::Testable {
            claims: "",
            networks: "",
            world: "",
            breakers: "",
        },
        common::signing(),
    )
    .expect("an image");
    let entries = entries_of(initrd_of(&uki));
    assert_eq!(entries[0].0, "init");
    assert!(
        entries
            .iter()
            .all(|(name, _)| !name.starts_with("kernel/x86/microcode")),
        "{:?}",
        entries.iter().map(|(name, _)| name).collect::<Vec<_>>()
    );
}

#[test]
fn an_image_without_microcode_is_refused_rather_than_shipped() {
    // The kernel module installs it on every real machine, so such an image
    // without it is one in which that step did not run -- and shipping it
    // would be shipping known processor bugs.
    let mut image = bootable(CAPABLE);
    for path in [
        "/usr/lib/firmware/intel-ucode/06-8e-0a",
        "/usr/lib/firmware/intel-ucode/06-9e-0d",
    ] {
        image.remove(path).expect("there to remove");
    }
    let error = deliver::ingredients(&image, &kernel(), &common::init(), true)
        .expect_err("no Intel microcode");
    let said = error.to_string();
    assert!(said.contains("microcode"), "{said}");
    assert!(said.contains("intel-ucode"), "{said}");
}

#[test]
fn a_virtual_machine_keeps_its_console_on_the_serial_line() {
    // Where a pipeline reads it (§14a): the last console named is the one the
    // kernel calls /dev/console, so what systemd says goes to the serial line.
    let image = bootable(CAPABLE);
    let vm = String::from_utf8_lossy(&uki(&image, b"x", true).expect("an image")).into_owned();
    assert!(vm.contains("console=tty0 console=ttyS0"), "{vm:.300}");

    // And an installation target gets none it never asked for.
    let real = String::from_utf8_lossy(&uki(&image, b"x", false).expect("an image")).into_owned();
    assert!(!real.contains("console=ttyS0"));
}

/// That the initramfs of `uki`, whose init names the libraries `needed`,
/// holds no program but the init, its loader and those libraries.
fn holds_no_program_but_the_init_and_what_it_names(uki: &[u8], needed: &[String]) {
    // The boot image holds no shell: no program but atomos-init and the
    // loader and libraries it names, nothing else a person could start
    // (class S, STD-SEC-47 as worded since D-20261224-1352, CONTRIBUTING
    // §15.3; reason: a shell in the initramfs is root at the console
    // without a credential, on every machine whatever its configuration --
    // a version that does not start gives way to the version before and
    // its atomos Setup instead). Every member of what `deliver::bootable`,
    // the one place an initramfs is made, lays out; the real loader and C
    // library are held on a built image (`atomos-cli`'s acceptance
    // `building.rs`); oracle: the owner's words, "the old shell goes and
    // nothing is added".
    let loader = "usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2";
    let members = entries_of(initrd_of(uki));
    let programs: Vec<&str> = members
        .iter()
        .filter(|(_, bytes)| starts_as_a_program(bytes))
        .map(|(name, _)| name.as_str())
        .collect();
    let beside: Vec<&str> = programs
        .iter()
        .copied()
        .filter(|name| {
            *name != "init"
                && *name != loader
                && !needed
                    .iter()
                    .any(|library| *name == format!("usr/lib/x86_64-linux-gnu/{library}"))
        })
        .collect();
    assert!(
        beside.is_empty() && programs.contains(&"init"),
        "{programs:?} of {:?}",
        members.iter().map(|(name, _)| name).collect::<Vec<_>>()
    );
}

/// Verifies: REQ-BOOT-208; STD-SEC-47 (CONTRIBUTING §15.3, as worded since
/// D-20261224-1352: the boot image carries no shell), class S.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_dynamic_init_takes_its_loader_and_its_libraries_out_of_the_image_and_no_other_program() {
    // Decision 0039: the init is linked against the base's C library, so
    // the initramfs carries what the loader loads for it, at the paths the
    // image holds it at -- the links on the way to the loader included; each
    // library here an ELF object that needs nothing more. This test's own program
    // stands for it: a dynamic one, built by Rust, as the init is -- and,
    // where the test is built for measuring, measured as such an init is,
    // so the image holds what a measured one takes besides (M0.101).
    let program = std::fs::read(std::env::current_exe().expect("this test")).expect("readable");
    let named = atomos_elf::read(&program).expect("a program");
    let mut image = with_the_share_s_drivers();
    // `/lib` a link, as base-files lays it.
    image
        .undergo(
            &[],
            vec![(
                "lib".to_owned(),
                atomos_modulekit::rootfs::Entry::symlink("usr/lib"),
            )],
        )
        .and_then(|()| image.link("/lib64", "usr/lib64"))
        .and_then(|()| {
            image.link(
                "/usr/lib64/ld-linux-x86-64.so.2",
                "../lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
            )
        })
        .and_then(|()| {
            image.write(
                "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
                &common::init(),
                0o755,
            )
        })
        .expect("a loader");
    for library in &named.needed {
        image
            .write(
                &format!("/usr/lib/x86_64-linux-gnu/{library}"),
                &common::init(),
                0o644,
            )
            .expect("a library");
    }
    let ingredients =
        deliver::ingredients(&image, &kernel(), &program, true).expect("everything there");
    let verity = held(b"a root").verity.cmdline();
    let uki = deliver::bootable(
        ingredients,
        &kernel(),
        &program,
        booted(false, verity.as_str()),
        deliver::Testable {
            claims: "",
            networks: "",
            world: "",
            breakers: "",
        },
        common::signing(),
    )
    .expect("an image");
    let archive = String::from_utf8_lossy(&uki).into_owned();
    for path in [
        "lib64",
        "usr/lib64/ld-linux-x86-64.so.2",
        "usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
        "lib",
    ] {
        assert!(archive.contains(path), "{path} is not in the initramfs");
    }
    for library in &named.needed {
        assert!(
            archive.contains(&format!("usr/lib/x86_64-linux-gnu/{library}")),
            "{library} is not in the initramfs"
        );
    }
    holds_no_program_but_the_init_and_what_it_names(&uki, &named.needed);
    // A measured init's share is among the initramfs's modules, and its
    // line names the record there (M0.101): where, and only where, the init
    // is measured.
    let line = std::str::from_utf8(carried(&uki, Section::Cmdline).expect("a line"))
        .expect("text")
        .to_owned();
    assert_eq!(
        line.contains(atomos_init::measurement::VARIABLE),
        cfg!(coverage),
        "the measurement's record named where, and only where, the init is measured: {line}"
    );

    // And without one of them, the build stops, naming it -- the share's
    // drivers there, as a measured init needs them.
    let mut missing = with_the_share_s_drivers();
    missing
        .link("/lib64", "usr/lib64")
        .expect("a link to nothing");
    let Err(deliver::Error::Unloadable {
        program,
        why: atomos_elf::Unmet::Interpreter { interpreter, .. },
    }) = deliver::ingredients(
        &missing,
        &kernel(),
        &std::fs::read(std::env::current_exe().expect("this test")).expect("readable"),
        true,
    )
    else {
        panic!("an init without its loader went in");
    };
    assert_eq!(program, "atomos-init");
    assert_eq!(Some(interpreter), named.interpreter);
}

/// Verifies: REQ-ENGINE-5. Technique: partition. Oracle: specification.
#[test]
fn an_init_whose_loader_lies_round_the_image_s_links_is_refused_naming_them() {
    // The build stops naming the links, never taking the loader for one
    // that is not there -- the share's drivers there, as a measured init
    // needs them.
    let mut looped = with_the_share_s_drivers();
    looped.link("/lib64", "/lib64").expect("a link to itself");
    let Err(deliver::Error::Unresolvable { program, why }) = deliver::ingredients(
        &looped,
        &kernel(),
        &std::fs::read(std::env::current_exe().expect("this test")).expect("readable"),
        true,
    ) else {
        panic!("an init whose loader goes round the links went in");
    };
    assert_eq!(program, "atomos-init");
    assert!(
        matches!(&why, Unresolvable::Loop { links, .. } if links.len() == 41),
        "{why:?}"
    );
    let said = atomos_error::said(&why);
    assert!(said.contains("/lib64 -> /lib64"), "{said}");
}

/// Verifies: REQ-BOOT-117, REQ-BOOT-262. Technique: partition. Oracle: specification.
#[test]
fn an_image_carries_its_pcr_policy_signed_for_what_the_stub_will_measure_of_it() {
    // Decision 0065: `.pcrpkey` is the machine's first key's public half,
    // the `ready` phase's key's ends the initramfs, and `.pcrsig` signs PCR
    // 11 as the stub measures this very image -- with `.pcrsig` in it, which
    // the stub does not measure -- once by each key, for its own phase
    // alone: the first key for PCR 11 as the stub leaves it, the moment the
    // vault's seal opens, and the `ready` phase's key for PCR 11 once
    // `sysinit` and `ready` are measured (oracle: the decision's phase
    // table; systemd-measure's own `sign` holds the bytes in the oracle
    // below). Each signature is its key's, over its policy, as the TPM
    // checks it, and neither key's verifies the other's. The keys are the
    // build's signer's, which answers their public halves alone.
    let signing = common::signing();
    let shipped = uki(&bootable(CAPABLE), b"the root", false).expect("an image");
    let (moment, ready) = (
        signing.policy().expect("the first key's public half"),
        signing
            .ready_policy()
            .expect("the `ready` phase's key's public half"),
    );
    assert_eq!(
        carried(&shipped, Section::PcrPublicKey).expect("a public half"),
        moment.pem()
    );
    assert!(
        carried(&shipped, Section::Initrd)
            .expect("the initramfs")
            .ends_with(&signing.laid().expect("laid")),
        "the `ready` phase's key at the end of the initramfs"
    );
    let signed: atomos_json::Value =
        atomos_json::from_slice(carried(&shipped, Section::PcrSignature).expect("a signature"))
            .expect("JSON");
    assert_eq!(signed.as_object().expect("an object").len(), 1, "{signed}");
    let entries = signed["sha256"].as_array().expect("the SHA-256 bank alone");
    assert_eq!(entries.len(), 2, "one phase by each key: {signed}");
    let public = |key: &atomos_engine::signing::PolicyPublic| {
        atomos_cryptography::key::PublicKey::read_pem(key.pem()).expect("a key")
    };
    // What systemd names a key by, worked out here from its public half.
    let print = |key: &atomos_engine::signing::PolicyPublic| {
        let (modulus, exponent) = public(key).rsa_components().expect("RSA");
        atomos_cryptography::public_key::rsa_fingerprint(&modulus, &exponent)
    };
    for ((entry, phase), (key, other)) in entries
        .iter()
        .zip([Phase::Moment, Phase::Ready])
        .zip([(moment, ready), (ready, moment)])
    {
        let policy = atomos_image::pcr::policy_of(&shipped, phase).expect("measured");
        assert_eq!(entry["pcrs"], atomos_json::json!([11]), "{entry}");
        assert_eq!(
            entry["pkfp"],
            atomos_hexadecimal::encode(print(key)),
            "{entry}"
        );
        assert_eq!(entry["pol"], atomos_hexadecimal::encode(policy), "{entry}");
        let signature = atomos_cryptography::base64::decode(entry["sig"].as_str().expect("base64"))
            .expect("base64");
        // RSA PKCS #1 v1.5 over SHA-256, the scheme of the key's kind.
        assert!(public(key).verify(&policy, &signature), "{entry}");
        assert!(!public(other).verify(&policy, &signature), "{entry}");
    }
    // The two phases are two policies: PCR 11 as the stub leaves it, and
    // the same with `sysinit` and `ready` measured after it.
    let measured =
        atomos_image::pcr::measured(&shipped, atomos_image::pcr::SYSTEM_PROFILE).expect("measured");
    assert_eq!(
        atomos_image::pcr::policy_of(&shipped, Phase::Moment).expect("measured"),
        atomos_image::pcr::policy(&measured)
    );
    assert_eq!(
        atomos_image::pcr::policy_of(&shipped, Phase::Ready).expect("measured"),
        atomos_image::pcr::policy(&atomos_image::pcr::after(&measured, &["sysinit", "ready"]))
    );
    // Another image is another policy.
    let other = uki(&bootable(CAPABLE), b"another root", false).expect("an image");
    assert_ne!(
        atomos_image::pcr::policy_of(&other, Phase::Moment).expect("measured"),
        atomos_image::pcr::policy_of(&shipped, Phase::Moment).expect("measured")
    );
}

#[test]
fn every_image_carries_atomos_setup_as_a_profile_of_its_own_line_and_no_signature() {
    // Roadmap M8.24: the UKI's first profile the system's, holding the
    // signed policy; its second atomos Setup's, its command line the
    // image's and the target after it, handed no signature -- and its
    // PCR 11 not the one the policy signs.
    let shipped = uki(&bootable(CAPABLE), b"the root", false).expect("an image");
    let setup = atomos_image::pcr::SETUP_PROFILE;
    assert_eq!(atomos_image::uki::profiles(&shipped).expect("read"), 2);
    let line = String::from_utf8(
        carried(&shipped, Section::Cmdline)
            .expect("a line")
            .to_vec(),
    )
    .expect("text");
    let setup_line = |image: &[u8]| {
        String::from_utf8(
            atomos_image::uki::carried_in(image, Section::Cmdline, setup)
                .expect("Setup's line")
                .to_vec(),
        )
        .expect("text")
    };
    assert_eq!(
        setup_line(&shipped),
        format!(
            "{line} systemd.unit={}",
            atomos_config::schema::SETUP_TARGET
        )
    );
    assert_eq!(
        carried(&shipped, Section::Profile).expect("the system's"),
        b"ID=system\n"
    );
    assert_eq!(
        atomos_image::uki::carried_in(&shipped, Section::Profile, setup).expect("Setup's"),
        b"ID=setup\nTITLE=atomos Setup\n"
    );
    assert!(matches!(
        atomos_image::uki::carried_in(&shipped, Section::PcrSignature, setup),
        Err(atomos_image::uki::Error::Missing(".pcrsig"))
    ));
    // Setup's release the image's own, taken from the base: Setup's entry
    // says its title and sort key (roadmap M8.32), nothing of its profile.
    assert_eq!(
        atomos_image::uki::carried_in(&shipped, Section::OsRelease, setup).expect("Setup's"),
        carried(&shipped, Section::OsRelease).expect("the image's")
    );
    assert_ne!(
        atomos_image::pcr::policy_of(&shipped, Phase::Moment).expect("measured"),
        atomos_image::pcr::policy(&atomos_image::pcr::measured(&shipped, setup).expect("measured"))
    );
    // Laid out without a policy, as a test image is (decision 0065): the
    // same profiles, Setup's line the same, and no signature until a
    // policy is given, which signs the system's profile alone.
    let unsigned = unsigned(&shipped);
    assert!(matches!(
        carried(&unsigned, Section::PcrPublicKey),
        Err(atomos_image::uki::Error::Missing(".pcrpkey"))
    ));
    assert_eq!(atomos_image::uki::profiles(&unsigned).expect("read"), 2);
    assert_eq!(setup_line(&unsigned), setup_line(&shipped));
    let signed = deliver::with_policy(&unsigned, common::signing()).expect("signed");
    assert_eq!(
        signed, shipped,
        "the same image and key, the same bytes (§13)"
    );
    assert!(atomos_image::uki::carried_in(&unsigned, Section::PcrSignature, 0).is_err());
    // An image a test laid out without profiles gains every image's two:
    // Setup's line made from its own, as the build makes it.
    let unprofiled = unprofiled(&shipped);
    assert!(matches!(
        atomos_image::uki::carried_in(&unprofiled, Section::Cmdline, setup),
        Err(atomos_image::uki::Error::NoProfile { .. })
    ));
    let profiled = deliver::with_policy(&unprofiled, common::signing()).expect("signed");
    assert_eq!(atomos_image::uki::profiles(&profiled).expect("read"), 2);
    assert_eq!(
        setup_line(&profiled),
        format!(
            "{line} systemd.unit={}",
            atomos_config::schema::SETUP_TARGET
        )
    );
    assert_eq!(
        deliver::setup_line(line.as_bytes()),
        setup_line(&profiled).as_bytes()
    );
    assert!(atomos_image::uki::carried_in(&profiled, Section::PcrSignature, 0).is_ok());
    assert_eq!(
        atomos_image::uki::carried_in(&profiled, Section::OsRelease, setup).expect("Setup's"),
        carried(&profiled, Section::OsRelease).expect("the image's")
    );
}

#[test]
fn a_policy_is_given_only_to_an_image_this_atomos_built() {
    // What is no UKI is refused a policy; and so is a UKI without a section
    // every image of this atomos carries, which no build made.
    assert!(matches!(
        deliver::with_policy(b"#!/bin/sh", common::signing()),
        Err(deliver::Error::Uki(_))
    ));
    let shipped = uki(&bootable(CAPABLE), b"the root", false).expect("an image");
    let kept: Vec<atomos_image::uki::Payload<'_>> = [Section::OsRelease, Section::Linux]
        .into_iter()
        .map(|section| atomos_image::uki::Payload {
            section,
            data: carried(&shipped, section).expect("carried"),
        })
        .collect();
    let (mut partial, open) = atomos_image::uki::open(
        &atomos_image::uki::stub_of(&shipped).expect("its stub"),
        &kept,
        Section::Initrd,
        &[],
    )
    .expect("laid out");
    partial.extend_from_slice(carried(&shipped, Section::Initrd).expect("carried"));
    let partial = open.close(partial).expect("closed");
    assert!(matches!(
        deliver::with_policy(&partial, common::signing()),
        Err(deliver::Error::Unbuilt(_))
    ));
}

/// `image` laid out again without its profiles: what no build of this
/// atomos makes.
fn unprofiled(image: &[u8]) -> Vec<u8> {
    let stub = atomos_image::uki::stub_of(image).expect("its stub");
    let payloads: Vec<atomos_image::uki::Payload<'_>> = [
        Section::OsRelease,
        Section::Cmdline,
        Section::Uname,
        Section::Claims,
        Section::Networks,
        Section::World,
        Section::Breakers,
        Section::Linux,
    ]
    .into_iter()
    .map(|section| atomos_image::uki::Payload {
        section,
        data: carried(image, section).expect("carried"),
    })
    .collect();
    let (mut laid, open) =
        atomos_image::uki::open(&stub, &payloads, Section::Initrd, &[]).expect("opened");
    laid.extend_from_slice(carried(image, Section::Initrd).expect("carried"));
    open.close(laid).expect("closed")
}

/// `image` laid out again by the one layout of every UKI with no policy:
/// what a test image is laid out as (decision 0065).
fn unsigned(image: &[u8]) -> Vec<u8> {
    let measured: Vec<atomos_image::uki::Payload<'_>> = deliver::SECTIONS
        .into_iter()
        .map(|section| atomos_image::uki::Payload {
            section,
            data: carried(image, section).expect("carried"),
        })
        .collect();
    deliver::laid_out(
        &atomos_image::uki::stub_of(image).expect("its stub"),
        &measured,
        (
            (
                carried(image, Section::Linux).expect("carried"),
                carried(image, Section::Initrd).expect("carried"),
            ),
            &deliver::setup_line(carried(image, Section::Cmdline).expect("carried")),
        ),
        None,
    )
    .expect("laid out")
}

/// Verifies: REQ-BOOT-262, REQ-BOOT-265. Technique: partition. Oracle: specification.
#[test]
fn a_policy_is_signed_only_over_an_image_that_names_both_keys() {
    // An image whose `.pcrpkey` is another key's, or that carries none --
    // what a test boots -- is signed by nothing, and so is one whose
    // initramfs ends with another `ready` key's archive: a policy for a key
    // the image does not name is one no machine checks, or seals to. Each
    // signer here holds keys of the test's own, the first key read again
    // into each, as the signer beside a build opens the ones kept.
    use atomos_build_signer::pcr_policy::{PolicyKey, PolicyKeys};
    use atomos_engine::signing::Error;
    let keys = PolicyKeys::generate().expect("two keys");
    let again = |phase: Phase| {
        PolicyKey::new(keys.key(phase).private_pem().expect("kept").expose_secret()).expect("read")
    };
    let holding = |policy: PolicyKeys| {
        common::signing_by(atomos_build_signer::Keys::new(
            Err("no db key: the test signs no image for Secure Boot".to_owned()),
            Ok(policy),
        ))
    };
    let first = holding(PolicyKeys::new(again(Phase::Moment), again(Phase::Ready)).expect("two"));
    let shipped = deliver::with_policy(
        &uki(&bootable(CAPABLE), b"the root", false).expect("an image"),
        &first,
    )
    .expect("signed");
    let another = common::signing_by(
        atomos_build_signer::Keys::of_a_test_run().expect("keys of another run's"),
    );
    assert!(matches!(
        another.pcr_signature(&shipped),
        Err(Error::Mismatched)
    ));
    let other_ready = holding(
        PolicyKeys::new(again(Phase::Moment), PolicyKey::generate().expect("a key"))
            .expect("two keys"),
    );
    assert!(matches!(
        other_ready.pcr_signature(&shipped),
        Err(Error::Unlaid)
    ));
    // The same two keys again sign it into the bytes it carries.
    let same = holding(PolicyKeys::new(again(Phase::Moment), again(Phase::Ready)).expect("two"));
    assert_eq!(
        same.pcr_signature(&shipped).expect("signed"),
        carried(&shipped, Section::PcrSignature).expect("signed")
    );
    assert!(matches!(
        first.pcr_signature(&unsigned(&shipped)),
        Err(Error::Mismatched)
    ));
    // And what is no image is said as one.
    let said = common::signing()
        .pcr_signature(b"#!/bin/sh")
        .expect_err("no image")
        .to_string();
    assert!(said.contains("not an image that can be read"), "{said}");
}

/// Verifies: REQ-BUILD-785. Technique: partition, fault injection. Oracle:
/// specification (the interface's errors, each naming what was asked).
/// An image's PCR policy, its signer answering each way it can -- signed,
/// refused, gone, an answer the protocol does not read as one, a public
/// half no TPM loads, a signature for each of two
/// banks where one was asked, a signature of another key's: only what the
/// policy key made over the policy is laid, and every fault ends the
/// image's making, naming the request.
#[test]
fn a_policy_s_signature_is_laid_only_as_its_key_made_it() {
    use atomos_engine::signing::Error as Asked;
    use atomos_signer::protocol::{Answer, Operation};

    let unsigned = unsigned(&uki(&bootable(CAPABLE), b"the root", false).expect("an image"));
    let keys = || atomos_build_signer::Keys::of_a_test_run().expect("keys of the run's own");
    let asked = |signing: &atomos_engine::signing::Signing| match deliver::with_policy(
        &unsigned, signing,
    ) {
        Err(deliver::Error::Policy(asked)) => asked,
        other => panic!("{other:?}"),
    };
    assert!(deliver::with_policy(&unsigned, common::signing()).is_ok());
    let refused = common::answering_falsely(
        keys(),
        (
            Operation::SignPolicy,
            Answer::Refused("not this one".to_owned()),
        ),
    );
    assert!(matches!(
        asked(&refused),
        Asked::Refused { asked: Operation::SignPolicy, why } if why == "not this one"
    ));
    assert!(matches!(
        asked(&common::gone()),
        Asked::Unasked {
            asked: Operation::PolicyPublic,
            ..
        }
    ));
    let public = common::answering_falsely(
        keys(),
        (Operation::PolicyPublic, Answer::Signatures(Vec::new())),
    );
    assert!(matches!(
        asked(&public),
        Asked::Unasked {
            asked: Operation::PolicyPublic,
            ..
        }
    ));
    let other = common::answering_falsely(
        keys(),
        (Operation::SignPolicy, Answer::Signed(vec![1; 256])),
    );
    assert!(matches!(
        asked(&other),
        Asked::Unasked {
            asked: Operation::SignPolicy,
            ..
        }
    ));
    // A signature for each of two banks, where one was asked.
    let two = common::answering_falsely(
        keys(),
        (
            Operation::SignPolicy,
            Answer::Signatures(vec![vec![1; 256], vec![2; 256]]),
        ),
    );
    assert!(matches!(
        asked(&two),
        Asked::Unanswered {
            asked: Operation::SignPolicy
        }
    ));
    let forged = common::answering_falsely(
        keys(),
        (
            Operation::SignPolicy,
            Answer::Signatures(vec![vec![1; 256]]),
        ),
    );
    assert!(matches!(asked(&forged), Asked::Unbelieved));
    let unloadable = common::answering_falsely(
        keys(),
        (Operation::PolicyPublic, Answer::Public(b"no key".to_vec())),
    );
    assert!(matches!(asked(&unloadable), Asked::Unusable { .. }));
}

/// Where Debian's `systemd-boot-efi` installs the stub, which a build takes
/// from the image it makes: the oracles below make the image on the pinned
/// one (decision 0077), whose own `.sbat` the stub measures too.
const DEBIAN_STUB: &str = "/usr/lib/systemd/boot/efi/linuxx64.efi.stub";

/// The image a build ships, made on Debian's own stub.
fn shipped_on_debian_s_stub() -> Vec<u8> {
    let mut image = bootable(CAPABLE);
    image
        .write(
            "/usr/lib/systemd/boot/efi/linuxx64.efi.stub",
            &std::fs::read(atomos_testkit::oracle::path(DEBIAN_STUB)).expect("the stub"),
            0o644,
        )
        .expect("the stub");
    uki(&image, b"the root", false).expect("an image")
}

/// Every section systemd-measure 257 has an option for, by the option, in
/// the stub's order -- systemd's `UnifiedSection`, `.pcrsig` aside. The one
/// list the oracles take an image's sections by: what the image carries of
/// them is read off its own section table, so that a section the build adds
/// that the stub measures is one systemd-measure is told of too, whatever
/// the build's own model of the stub says.
const SYSTEMD_MEASURE: [(&str, &str); 13] = [
    ("linux", ".linux"),
    ("osrel", ".osrel"),
    ("cmdline", ".cmdline"),
    ("initrd", ".initrd"),
    ("ucode", ".ucode"),
    ("splash", ".splash"),
    ("dtb", ".dtb"),
    ("uname", ".uname"),
    ("sbat", ".sbat"),
    ("pcrpkey", ".pcrpkey"),
    ("profile", ".profile"),
    ("dtbauto", ".dtbauto"),
    ("hwids", ".hwids"),
];

/// Each section of `image` systemd-measure has an option for, in the stub's
/// order, read off the image's section table as systemd 257's stub reads
/// it started in its profile `profile` (`pe_locate_profile_sections`): the
/// base every section before the first `.profile`, the profile the
/// `profile`th `.profile` and the sections after it to the next; of each
/// name the profile's own where it has one, else the base's, the first of a
/// name in either, its bytes as loaded, none that is empty loaded. The
/// option, the name and the bytes. Read here, not through the build's own
/// reader, so that the oracle holds that reader too.
fn measurable(image: &[u8], profile: usize) -> Vec<(&'static str, &'static str, Vec<u8>)> {
    let get16 = |at: usize| usize::from(u16::from_le_bytes([image[at], image[at + 1]]));
    let get32 = |at: usize| {
        usize::try_from(u32::from_le_bytes(
            image[at..at + 4].try_into().expect("four bytes"),
        ))
        .expect("small")
    };
    let pe = get32(0x3c);
    let table = pe + 24 + get16(pe + 20);
    let entries: Vec<usize> = (0..get16(pe + 6)).map(|index| table + index * 40).collect();
    let named = |entry: usize, word: &str| {
        let mut name = [0u8; 8];
        name[..word.len()].copy_from_slice(word.as_bytes());
        image[entry..entry + 8] == name
    };
    let starts: Vec<usize> = (0..entries.len())
        .filter(|index| named(entries[*index], ".profile"))
        .collect();
    let base = &entries[..starts.first().copied().unwrap_or(entries.len())];
    let own = starts.get(profile).map_or(&entries[..0], |start| {
        &entries[*start..starts.get(profile + 1).copied().unwrap_or(entries.len())]
    });
    assert!(
        profile < starts.len().max(1),
        "the image carries no profile {profile}"
    );
    SYSTEMD_MEASURE
        .iter()
        .filter_map(|(option, word)| {
            let entry = own.iter().chain(base).find(|entry| named(**entry, word))?;
            let loaded = get32(entry + 8).min(get32(entry + 16));
            let at = get32(entry + 20);
            (get32(entry + 8) != 0).then(|| (*option, *word, image[at..at + loaded].to_vec()))
        })
        .collect()
}

/// The phase path of [`Phase`] as `systemd-measure`'s `--phase=` takes it:
/// its words joined by `:`, the empty path a lone `:`.
fn phase_path(phase: Phase) -> String {
    match phase.path() {
        [] => ":".to_owned(),
        words => words.join(":"),
    }
}

/// `systemd-measure <verb>` told of every section of `image` it knows, as
/// its profile `profile` carries them, each as a file in `directory`, of
/// the phase `phase` alone, and of `arguments`: what it wrote.
fn systemd_measure(
    verb: &str,
    (image, profile): (&[u8], usize),
    (directory, phase): (&std::path::Path, Phase),
    arguments: &[String],
) -> String {
    let mut sections = Vec::new();
    for (option, _, bytes) in measurable(image, profile) {
        let path = directory.join(option);
        std::fs::write(&path, bytes).expect("written");
        sections.push(format!("--{option}={}", path.display()));
    }
    let out = atomos_testkit::run::pinned("/usr/lib/systemd/systemd-measure")
        .arg(verb)
        .args(sections)
        .args(["--bank=sha256", "--json=short"])
        .arg(format!("--phase={}", phase_path(phase)))
        .args(arguments)
        .output()
        .expect("systemd-measure runs");
    assert!(out.status.success(), "{out:?}");
    String::from_utf8(out.stdout)
        .expect("text")
        .trim_end()
        .to_owned()
}

/// Verifies: REQ-BOOT-117, REQ-BOOT-262, REQ-SIGN-87. Technique: differential. Oracle: reference.
#[test]
#[ignore = "an oracle: needs the pinned systemd-measure and systemd-boot-efi, and the mechanism stage runs it"]
fn systemd_measure_signs_an_image_s_policy_into_the_bytes_the_build_does() {
    // RSA PKCS #1 v1.5 is deterministic: told of every section of the image
    // it knows, given the same key and the phase it signs, systemd-measure
    // writes each key's policy byte for byte as the build does -- the
    // stub's order, the names with their nought, the stub's own `.sbat`,
    // `.pcrpkey` measured and `.pcrsig` not, the phase's words after them,
    // the policy, the fingerprint and the JSON. The first key signs the
    // moment the stub leaves PCR 11 at (`--phase=:`), the `ready` phase's
    // key `--phase=sysinit:ready`, and `.pcrsig` is the two lists joined
    // into one, the first key's first, as `ukify` joins them.
    let directory = common::directory("systemd-measure");
    // Keys of the test's own, which systemd-measure is handed too: the
    // build's signer hands no key out. The image is signed by a signer that
    // holds them, as a build's is.
    let policy = atomos_build_signer::pcr_policy::PolicyKeys::generate().expect("two keys");
    let kept = |phase: Phase| {
        let key = policy.key(phase);
        let (private, public) = (
            directory.path().join(format!("{phase:?}.key.pem")),
            directory.path().join(format!("{phase:?}.public.pem")),
        );
        std::fs::write(
            &private,
            key.private_pem()
                .expect("written")
                .expose_secret()
                .as_bytes(),
        )
        .expect("written");
        std::fs::write(&public, key.public_pem().expect("public")).expect("written");
        (private, public)
    };
    let keys = [kept(Phase::Moment), kept(Phase::Ready)];
    let signing = common::signing_by(atomos_build_signer::Keys::new(
        Err("no db key: the test signs no image for Secure Boot".to_owned()),
        Ok(policy),
    ));
    let shipped =
        deliver::with_policy(&shipped_on_debian_s_stub(), &signing).expect("signed by the keys");
    let signed_by = |phase: Phase| {
        let (private, public) = &keys[usize::from(phase == Phase::Ready)];
        let said = systemd_measure(
            "sign",
            (&shipped, 0),
            (directory.path(), phase),
            &[
                format!("--private-key={}", private.display()),
                format!("--public-key={}", public.display()),
            ],
        );
        said.strip_prefix("{\"sha256\":[")
            .and_then(|said| said.strip_suffix("]}"))
            .unwrap_or_else(|| panic!("one bank's list: {said}"))
            .to_owned()
    };
    assert_eq!(
        format!(
            "{{\"sha256\":[{},{}]}}",
            signed_by(Phase::Moment),
            signed_by(Phase::Ready)
        ),
        String::from_utf8_lossy(carried(&shipped, Section::PcrSignature).expect("signed")),
    );
    // And the `ready` phase's PCR 11 is the value systemd-measure works out
    // for the path, as the build's model of the phase words gives it.
    let calculated: atomos_json::Value = atomos_json::from_str(&systemd_measure(
        "calculate",
        (&shipped, 0),
        (directory.path(), Phase::Ready),
        &[],
    ))
    .expect("JSON");
    assert_eq!(
        calculated["sha256"][0]["hash"]
            .as_str()
            .expect("a value")
            .to_ascii_lowercase(),
        atomos_hexadecimal::encode(atomos_image::pcr::after(
            &atomos_image::pcr::measured(&shipped, atomos_image::pcr::SYSTEM_PROFILE)
                .expect("measured"),
            Phase::Ready.path()
        )),
        "{calculated}"
    );
}

/// A software TPM of a test's own, on a socket in `directory`: stopped when
/// it is dropped.
struct SoftwareTpm {
    emulator: std::process::Child,
    /// How systemd and tpm2-tools are told to reach it.
    device: String,
}

impl SoftwareTpm {
    /// The TPM of a machine `image` started on in its profile `profile`, as
    /// the stub leaves it: the firmware's Secure Boot state measured into
    /// PCR 7, and every section of the image the stub measures into PCR 11
    /// -- held to the value systemd-measure works out of them, so that what
    /// is extended here is systemd's measurement and not this test's idea
    /// of it.
    fn started_as_the_stub_leaves(
        (image, profile): (&[u8], usize),
        directory: &std::path::Path,
    ) -> Self {
        let tpm = Self::started(directory);
        tpm.extend(7, b"secure boot, with the project's db");
        for (_, word, bytes) in measurable(image, profile) {
            tpm.extend(11, format!("{word}\0").as_bytes());
            tpm.extend(11, &bytes);
        }
        let calculated: atomos_json::Value = atomos_json::from_str(&systemd_measure(
            "calculate",
            (image, profile),
            (directory, Phase::Moment),
            &[],
        ))
        .expect("JSON");
        assert_eq!(
            atomos_hexadecimal::encode(tpm.read(11)),
            calculated["sha256"][0]["hash"]
                .as_str()
                .expect("a value")
                .to_ascii_lowercase(),
            "{calculated}"
        );
        tpm
    }

    fn started(directory: &std::path::Path) -> Self {
        let state = directory.join("state");
        std::fs::create_dir_all(&state).expect("a directory");
        let socket = directory.join("tpm");
        let emulator = atomos_testkit::run::orphanless("/usr/bin/swtpm")
            .args(["socket", "--tpm2", "--flags", "not-need-init,startup-clear"])
            .arg(format!("--tpmstate=dir={}", state.display()))
            .arg(format!("--server=type=unixio,path={}", socket.display()))
            .arg(format!("--ctrl=type=unixio,path={}.ctrl", socket.display()))
            .spawn()
            .expect("swtpm starts");
        let until = std::time::Instant::now() + atomos_testkit::timeout::Timeout::Start.duration();
        while !atomos_testkit::accepting::accepts(&socket) {
            assert!(std::time::Instant::now() < until, "swtpm did not listen");
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): swtpm's command and control sockets, asked of \
                          the kernel every 20 ms until they accept; the event it should wait on \
                          instead: sockets the test binds and listens on itself and hands swtpm by \
                          descriptor (`--server` and `--ctrl` with `fd=`), which then need no wait"
            )]
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        Self {
            emulator,
            device: format!("swtpm:path={}", socket.display()),
        }
    }

    /// `pcr` extended with the SHA-256 of `event`, as a measurement is.
    fn extend(&self, pcr: u8, event: &[u8]) {
        let out = atomos_testkit::run::pinned("tpm2_pcrextend")
            .env("TPM2TOOLS_TCTI", &self.device)
            .arg(format!(
                "{pcr}:sha256={}",
                atomos_hexadecimal::encode(atomos_cryptography::digest::standard(
                    atomos_cryptography::digest::Standard::TcgPcClientEvent,
                    event
                ))
            ))
            .output()
            .expect("tpm2_pcrextend runs");
        assert!(out.status.success(), "{out:?}");
    }

    /// What `pcr` holds in the SHA-256 bank.
    fn read(&self, pcr: u8) -> Vec<u8> {
        let directory = tempfile::Builder::new()
            .prefix("atomos-pcr-read-")
            .tempdir()
            .expect("a directory");
        let file = directory.path().join("value");
        let out = atomos_testkit::run::pinned("tpm2_pcrread")
            .env("TPM2TOOLS_TCTI", &self.device)
            .arg(format!("sha256:{pcr}"))
            .arg("-o")
            .arg(&file)
            .output()
            .expect("tpm2_pcrread runs");
        assert!(out.status.success(), "{out:?}");
        std::fs::read(&file).expect("read")
    }

    /// `systemd-creds` against this TPM, as root in a namespace of the
    /// test's own, beneath the pinned environment's -- which it is to be to
    /// work alone rather than ask the system's service.
    fn creds(&self, arguments: &[&str]) -> std::process::Output {
        atomos_testkit::run::pinned("unshare")
            .args(["-r", "systemd-creds"])
            .args(arguments)
            .arg(format!("--tpm2-device={}", self.device))
            .output()
            .expect("systemd-creds runs")
    }

    /// `plain` sealed as decision 0065 seals: to the image's `.pcrpkey` for
    /// PCR 11, and to PCR 7 and PCR 12 by their values -- written to
    /// `sealed`.
    fn sealed(&self, public: &std::path::Path, plain: &std::path::Path, sealed: &std::path::Path) {
        let out = self.creds(&[
            "encrypt",
            "--with-key=tpm2-with-public-key",
            &format!("--tpm2-public-key={}", public.display()),
            "--tpm2-public-key-pcrs=11",
            "--tpm2-pcrs=7+12",
            "--name=atomos-early-key",
            &plain.display().to_string(),
            &sealed.display().to_string(),
        ]);
        assert!(out.status.success(), "{out:?}");
    }

    /// `sealed` opened with the image's `.pcrsig` at `signature`, as the
    /// service manager opens it: what it holds, or nothing where the TPM
    /// refuses.
    fn opened(&self, signature: &std::path::Path, sealed: &std::path::Path) -> Option<Vec<u8>> {
        let out = self.creds(&[
            "decrypt",
            &format!("--tpm2-signature={}", signature.display()),
            "--name=atomos-early-key",
            &sealed.display().to_string(),
            "-",
        ]);
        out.status.success().then_some(out.stdout)
    }
}

impl Drop for SoftwareTpm {
    fn drop(&mut self) {
        let _ = self.emulator.kill();
        let _ = self.emulator.wait();
    }
}

/// Verifies: REQ-BOOT-262. Technique: state-transition. Oracle: reference.
#[test]
#[ignore = "an oracle: needs swtpm, and the pinned systemd-creds, systemd-measure, tpm2_pcrextend, tpm2_pcrread, unshare and systemd-boot-efi, and the mechanism stage runs it"]
fn a_tpm_opens_what_is_sealed_to_the_policy_key_as_the_stub_leaves_it_and_never_after() {
    // Decision 0065, held to a software TPM: a secret sealed by
    // `systemd-creds` to the image's `.pcrpkey` for PCR 11 and to PCR 7 and
    // PCR 12 by their values opens with the image's `.pcrsig` while PCR 11
    // is what the stub leaves it at -- and no longer once systemd extends
    // `sysinit`, before anything with default dependencies starts; nor
    // where something configured the kernel from outside the image, an
    // add-on's command line measured into PCR 12; nor under another PCR 7.
    // The kit's directory, not CARGO_TARGET_TMPDIR (§5d rule 31), whose
    // path is short wherever it lies: swtpm binds its socket by its path,
    // which deep in a checkout is longer than a socket's address holds.
    let directory = atomos_testkit::shallow::directory("pcr").expect("a directory");
    let shipped = shipped_on_debian_s_stub();
    let path = |name: &str| directory.path().join(name);
    std::fs::write(
        path("public.pem"),
        carried(&shipped, Section::PcrPublicKey).expect("a key"),
    )
    .expect("written");
    std::fs::write(
        path("signature.json"),
        carried(&shipped, Section::PcrSignature).expect("signed"),
    )
    .expect("written");
    std::fs::write(path("plain"), b"the early key").expect("written");
    // Each refusal on a TPM of its own, started -- in the profile given --
    // and sealed as a machine is.
    let started_in = |name: &str, profile: usize| {
        let at = path(name);
        std::fs::create_dir_all(&at).expect("a directory");
        let tpm = SoftwareTpm::started_as_the_stub_leaves((&shipped, profile), &at);
        tpm.sealed(&path("public.pem"), &path("plain"), &at.join("sealed"));
        (tpm, at.join("sealed"))
    };
    let machine = |name: &str| started_in(name, 0);

    let (tpm, sealed) = machine("started");
    assert_eq!(
        tpm.opened(&path("signature.json"), &sealed).as_deref(),
        Some(b"the early key".as_slice()),
        "as the stub leaves it"
    );
    tpm.extend(11, b"sysinit");
    assert_eq!(
        tpm.opened(&path("signature.json"), &sealed),
        None,
        "opened once systemd extended sysinit"
    );
    tpm.extend(11, b"ready");
    assert_eq!(
        tpm.opened(&path("signature.json"), &sealed),
        None,
        "opened in the `ready` phase, which the `ready` phase's key alone signs"
    );

    let (tpm, sealed) = machine("configured");
    tpm.extend(12, "rdinit=/bin/sh".as_bytes());
    assert_eq!(
        tpm.opened(&path("signature.json"), &sealed),
        None,
        "opened under a command line from outside the image"
    );

    let (tpm, sealed) = machine("another-db");
    tpm.extend(7, b"a db with another key in it");
    assert_eq!(
        tpm.opened(&path("signature.json"), &sealed),
        None,
        "opened under another PCR 7"
    );

    // atomos Setup, the image's own second profile (roadmap M8.24): PCR 7
    // as at the system's start, PCR 11 its own, which the policy does not
    // sign -- and PCR 12 as the firmware leaves it there, measured on OVMF
    // (the testkit's QEMU test of Setup): systemd-boot's load options for
    // the UKI, `@1`, and the stub's profile, `1`, each UTF-16 with its
    // nought. Sealed there as the system seals, opened there by nothing;
    // and by nothing either where PCR 12 were left at noughts, as PCR 11
    // alone refuses it.
    let utf_16 = |text: &str| -> Vec<u8> {
        format!("{text}\0")
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect()
    };
    let (tpm, sealed) = started_in("setup", 1);
    tpm.extend(12, &utf_16("@1"));
    tpm.extend(12, &utf_16("1"));
    assert_eq!(
        tpm.opened(&path("signature.json"), &sealed),
        None,
        "opened in atomos Setup"
    );
    let (tpm, sealed) = started_in("setup-by-pcr-11-alone", 1);
    assert_eq!(tpm.read(12), vec![0u8; 32], "PCR 12 untouched");
    assert_eq!(
        tpm.opened(&path("signature.json"), &sealed),
        None,
        "opened in atomos Setup by PCR 11"
    );
}

/// Verifies: REQ-BOOT-262. Technique: state-transition. Oracle: reference.
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
#[test]
#[ignore = "an oracle: needs swtpm, and the pinned systemd-creds, systemd-measure, tpm2_pcrextend, tpm2_pcrread, unshare and systemd-boot-efi, and the mechanism stage runs it"]
fn a_tpm_opens_what_is_sealed_to_the_ready_key_in_the_ready_phase_alone() {
    // Decision 0065's second key, held to a software TPM over the phases'
    // PCR 11 extends: a secret sealed by `systemd-creds` to the `ready`
    // phase's key -- the public half the image's initramfs ends with -- for
    // PCR 11, and to PCR 7 and PCR 12 by their values, stays closed with the
    // image's `.pcrsig` while PCR 11 is what the stub leaves it at and once
    // `sysinit` is measured, opens once `ready` is, and closes again at the
    // next phase word. A shallow directory, as the oracle above says why.
    use atomos_build_signer::pcr_policy::{PolicyKey, PolicyKeys};
    let directory = atomos_testkit::shallow::directory("ready").expect("a directory");
    // Keys of the test's own: the breaker below signs with the first key,
    // which the build's signer hands nobody. The image is signed by a
    // signer that holds them, read again, as a build's is.
    let keys = PolicyKeys::generate().expect("two keys");
    let again = |phase: Phase| {
        PolicyKey::new(keys.key(phase).private_pem().expect("kept").expose_secret()).expect("read")
    };
    let signing = common::signing_by(atomos_build_signer::Keys::new(
        Err("no db key: the test signs no image for Secure Boot".to_owned()),
        Ok(PolicyKeys::new(again(Phase::Moment), again(Phase::Ready)).expect("two keys")),
    ));
    let shipped =
        deliver::with_policy(&shipped_on_debian_s_stub(), &signing).expect("signed by the keys");
    let path = |name: &str| directory.path().join(name);
    let ready = keys.key(Phase::Ready).public_pem().expect("public");
    assert!(
        carried(&shipped, Section::Initrd)
            .expect("the initramfs")
            .ends_with(&signing.laid().expect("laid")),
        "the key sealed to is the one the image carries"
    );
    std::fs::write(path("ready.pem"), &ready).expect("written");
    std::fs::write(
        path("first.pem"),
        carried(&shipped, Section::PcrPublicKey).expect("a key"),
    )
    .expect("written");
    std::fs::write(
        path("signature.json"),
        carried(&shipped, Section::PcrSignature).expect("signed"),
    )
    .expect("written");
    std::fs::write(path("plain"), b"a person's wrap").expect("written");
    let started = |name: &str, key: &str| {
        let at = path(name);
        std::fs::create_dir_all(&at).expect("a directory");
        let tpm = SoftwareTpm::started_as_the_stub_leaves((&shipped, 0), &at);
        tpm.sealed(&path(key), &path("plain"), &at.join("sealed"));
        (tpm, at.join("sealed"))
    };

    let (tpm, sealed) = started("phases", "ready.pem");
    let opened = |signature: &str| tpm.opened(&path(signature), &sealed);
    assert_eq!(
        opened("signature.json"),
        None,
        "opened as the stub leaves it"
    );
    tpm.extend(11, b"sysinit");
    assert_eq!(opened("signature.json"), None, "opened at sysinit");
    tpm.extend(11, b"ready");
    assert_eq!(
        opened("signature.json").as_deref(),
        Some(b"a person's wrap".as_slice()),
        "at ready"
    );
    tpm.extend(11, b"shutdown");
    assert_eq!(opened("signature.json"), None, "opened past ready");
    // `ready` measured without `sysinit` before it: another PCR 11.
    let (tpm, sealed) = started("ready-alone", "ready.pem");
    tpm.extend(11, b"ready");
    assert_eq!(
        tpm.opened(&path("signature.json"), &sealed),
        None,
        "opened at ready without sysinit"
    );

    // Breaker: one key used for both phases. A `.pcrsig` whose `ready`
    // policy the first key signed -- what a pair of one key twice would
    // carry, which `PolicyKeys::new` refuses -- opens what is sealed to the
    // first key, the vault's, at `ready`: the property the two keys hold
    // turns red with one.
    let (tpm, sealed) = started("one-key", "first.pem");
    let policy = atomos_image::pcr::policy_of(&shipped, Phase::Ready).expect("measured");
    let first = keys.key(Phase::Moment);
    let signature = atomos_cryptography::key::PrivateKey::read_pem(
        first
            .private_pem()
            .expect("kept")
            .expose_secret()
            .as_bytes(),
    )
    .expect("a key")
    .sign(&policy)
    .expect("signed");
    std::fs::write(
        path("one-key.json"),
        atomos_image::pcr::written(&[atomos_image::pcr::Signed {
            fingerprint: first.fingerprint().expect("a print"),
            policy,
            signature,
        }])
        .expect("a .pcrsig"),
    )
    .expect("written");
    tpm.extend(11, b"sysinit");
    tpm.extend(11, b"ready");
    assert_eq!(
        tpm.opened(&path("signature.json"), &sealed),
        None,
        "the vault's key opened at ready by the image's own `.pcrsig`"
    );
    assert_eq!(
        tpm.opened(&path("one-key.json"), &sealed).as_deref(),
        Some(b"a person's wrap".as_slice()),
        "one key for both phases opens the first key's seal at ready"
    );
}

#[test]
#[ignore = "an oracle: needs the pinned systemd-measure and systemd-boot-efi, and the mechanism stage runs it"]
fn systemd_measure_works_out_each_profile_s_pcr_11_as_the_build_does() {
    // The system's profile and atomos Setup's, each told to systemd-measure
    // as the stub reads it started in that profile -- `.profile` among the
    // sections -- give the value the build's own model gives, and two
    // values: the policy signed for the one is not the other's.
    let directory = common::directory("systemd-measure-profiles");
    let shipped = shipped_on_debian_s_stub();
    let calculated = |profile: usize| {
        let said: atomos_json::Value = atomos_json::from_str(&systemd_measure(
            "calculate",
            (&shipped, profile),
            (directory.path(), Phase::Moment),
            &[],
        ))
        .expect("JSON");
        said["sha256"][0]["hash"]
            .as_str()
            .expect("a value")
            .to_ascii_lowercase()
    };
    let system = calculated(0);
    let setup = calculated(1);
    assert_eq!(
        system,
        atomos_hexadecimal::encode(
            atomos_image::pcr::measured(&shipped, atomos_image::pcr::SYSTEM_PROFILE)
                .expect("measured")
        )
    );
    assert_eq!(
        setup,
        atomos_hexadecimal::encode(
            atomos_image::pcr::measured(&shipped, atomos_image::pcr::SETUP_PROFILE)
                .expect("measured")
        )
    );
    assert_ne!(system, setup);
}

/// [`common::init`] built for measuring: a section of LLVM's counters, as
/// `-C instrument-coverage` links a program.
fn measured_init() -> Vec<u8> {
    atomos_testkit::elf::Builder::new()
        .statically_linked()
        .section(
            atomos_elf::COUNTERS,
            atomos_testkit::elf::SHT_PROGBITS,
            &[0; 8],
        )
        .bytes()
}

/// [`bootable`] with the kernel's modules a measured image's share needs, as
/// Debian 13's depmod writes them: ext4 asking for its checksum by an alias,
/// which its soft dependency names.
fn with_the_share_s_drivers() -> Rootfs {
    let mut image = bootable(CAPABLE);
    with_modules(
        &mut image,
        &[
            ("kernel/fs/mbcache.ko.xz", &[]),
            (
                "kernel/fs/ext4/ext4.ko.xz",
                &[
                    "kernel/lib/crc16.ko.xz",
                    "kernel/fs/mbcache.ko.xz",
                    "kernel/fs/jbd2/jbd2.ko.xz",
                ],
            ),
            ("kernel/fs/jbd2/jbd2.ko.xz", &[]),
            ("kernel/lib/crc16.ko.xz", &[]),
            ("kernel/crypto/crc32c_generic.ko.xz", &[]),
            ("kernel/drivers/nvdimm/libnvdimm.ko.xz", &[]),
            (
                "kernel/drivers/nvdimm/nd_pmem.ko.xz",
                &[
                    "kernel/drivers/nvdimm/nd_btt.ko.xz",
                    "kernel/drivers/nvdimm/libnvdimm.ko.xz",
                ],
            ),
            (
                "kernel/drivers/nvdimm/nd_btt.ko.xz",
                &["kernel/drivers/nvdimm/libnvdimm.ko.xz"],
            ),
            (
                "kernel/drivers/nvdimm/virtio_pmem.ko.xz",
                &[
                    "kernel/drivers/nvdimm/nd_virtio.ko.xz",
                    "kernel/drivers/nvdimm/libnvdimm.ko.xz",
                ],
            ),
            ("kernel/drivers/nvdimm/nd_virtio.ko.xz", &[]),
        ],
        (
            "softdep ext4 pre: crypto-crc32c\n",
            "alias crypto-crc32c crc32c_generic\n",
            "",
        ),
    );
    image
}

/// The UKI of `image` around `init`, as [`uki`] makes one.
fn uki_around(image: &Rootfs, init: &[u8]) -> Result<Vec<u8>, deliver::Error> {
    let named = held(b"x").verity.cmdline();
    let ingredients = deliver::ingredients(image, &kernel(), init, true)?;
    deliver::bootable(
        ingredients,
        &kernel(),
        init,
        booted(true, named.as_str()),
        deliver::Testable {
            claims: "the claims\n",
            networks: "the networks\n",
            world: "the world\n",
            breakers: "the breakers\n",
        },
        common::signing(),
    )
}

/// [`with_the_share_s_drivers`] with two units of atomos's: one whose own
/// settings give it a mount namespace, `atomos-guarded`, and one whose do
/// not, `atomos-bare`.
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn with_a_guarded_and_a_bare_unit() -> Rootfs {
    let mut image = with_the_share_s_drivers();
    for (name, sandbox) in [
        ("atomos-guarded", "ProtectSystem=strict\n"),
        ("atomos-bare", ""),
    ] {
        // Laid as a package lays its units.
        image
            .undergo(
                &[],
                vec![(
                    format!("usr/lib/systemd/system/{name}.service"),
                    atomos_modulekit::rootfs::Entry::file(
                        format!("[Service]\nExecStart=/usr/bin/true\n{sandbox}"),
                        0o644,
                    ),
                )],
            )
            .expect("a unit");
    }
    image
}

/// Verifies: REQ-CI-620. Technique: scenario. Oracle: specification.
#[test]
fn an_init_built_for_measuring_makes_an_image_that_keeps_its_programs_counters() {
    // Roadmap M0.101: the share's drivers among the initramfs's modules,
    // each with what it needs, for the measured atomos-init to load; the
    // record named on the line, which the kernel hands it; and what systemd
    // is laid over the root -- the share opened to the unit with a sandbox
    // of its own, and to none other (M0.307), as the image's units say. No
    // first program and no shell: the measured init mounts its share itself
    // (D-20261224-1352).
    let made =
        uki_around(&with_a_guarded_and_a_bare_unit(), &measured_init()).expect("a measured image");
    let entries = entries_of(initrd_of(&made));
    let modules: std::collections::BTreeSet<&str> = entries
        .iter()
        .filter_map(|(path, _)| path.strip_prefix("modules/kernel/"))
        .collect();
    for driver in [
        "drivers/nvdimm/libnvdimm.ko.xz",
        "drivers/nvdimm/nd_virtio.ko.xz",
        "drivers/nvdimm/virtio_pmem.ko.xz",
        "drivers/nvdimm/nd_btt.ko.xz",
        "drivers/nvdimm/nd_pmem.ko.xz",
        "fs/jbd2/jbd2.ko.xz",
        "fs/mbcache.ko.xz",
        "lib/crc16.ko.xz",
        // ext4's soft dependency.
        "crypto/crc32c_generic.ko.xz",
        "fs/ext4/ext4.ko.xz",
    ] {
        assert!(modules.contains(driver), "{driver}: {modules:?}");
    }
    let file = |path: &str| {
        entries.iter().find(|(at, _)| at == path).map_or_else(
            || panic!("{path} carried"),
            |(_, bytes)| String::from_utf8_lossy(bytes).into_owned(),
        )
    };
    // The driver's bytes are the image's own.
    assert_eq!(
        file("modules/kernel/fs/ext4/ext4.ko.xz"),
        "kernel/fs/ext4/ext4.ko.xz"
    );
    assert!(file("modules/modules.dep").contains("kernel/fs/ext4/ext4.ko.xz:"));
    assert!(
        !entries
            .iter()
            .any(|(path, bytes)| path != "init" && starts_as_a_program(bytes)),
        "a program besides the init"
    );
    assert!(
        file("atomos/measured/usr/lib/systemd/system/run-atomos\\x2dmeasurement.mount")
            .contains("Where=/run/atomos-measurement\n")
    );
    // Each atomos unit told its record, system and user, and the host key's
    // maker, which runs an atomos program, by a drop-in of the image's own
    // tree, as the compositor's judgment of the portal's unit reads it
    // (decision 0219 point 3); the share opened by a drop-in of its own to
    // the one unit whose own settings give it a mount namespace.
    for units in ["system", "user"] {
        assert!(
            file(&format!(
                "atomos/measured/usr/lib/systemd/{units}/atomos-.service.d/atomos-measurement.conf"
            ))
            .contains("Environment=LLVM_PROFILE_FILE="),
            "{units}"
        );
    }
    let drop_ins: Vec<&str> = entries
        .iter()
        .map(|(path, _)| path.as_str())
        .filter(|path| path.contains(".service.d/"))
        .collect();
    assert_eq!(
        drop_ins,
        [
            "atomos/measured/usr/lib/systemd/system/atomos-.service.d/atomos-measurement.conf",
            "atomos/measured/usr/lib/systemd/user/atomos-.service.d/atomos-measurement.conf",
            "atomos/measured/usr/lib/systemd/system/sshd-keygen.service.d/atomos-measurement.conf",
            "atomos/measured/usr/lib/systemd/system/atomos-guarded.service.d/\
             atomos-measurement-share.conf",
        ]
    );
    assert!(
        file(
            "atomos/measured/usr/lib/systemd/system/atomos-guarded.service.d/\
             atomos-measurement-share.conf"
        )
        .contains("\nBindPaths=-/run/atomos-measurement\n")
    );
    // The command line names the record on the share, on the image's line
    // and on the one its initramfs carries (a test image keeps the image's
    // line before its fitting's words: atomos-test-image's tests).
    let line = std::str::from_utf8(carried(&made, Section::Cmdline).expect("a line"))
        .expect("text")
        .to_owned();
    assert!(
        line.contains(&format!(
            " {} systemd.gpt_auto=0",
            atomos_init::measurement::VARIABLE
        )),
        "{line}"
    );
    assert_eq!(file("atomos/cmdline"), line);
}

/// Verifies: REQ-CI-621. Technique: boundary. Oracle: specification.
#[test]
fn an_init_built_for_measuring_on_a_kernel_with_the_share_s_drivers_built_in_is_measured() {
    // The boundary of no driver to load: the kernel has every driver of the
    // share built in, and the image is measured all the same -- its init
    // loading nothing for the share, and systemd's units laid over.
    let mut image = bootable(CAPABLE);
    with_modules(
        &mut image,
        &[],
        (
            "",
            "",
            "kernel/drivers/nvdimm/virtio_pmem.ko\nkernel/drivers/nvdimm/nd_pmem.ko\n\
             kernel/fs/ext4/ext4.ko\n",
        ),
    );
    let made = uki_around(&image, &measured_init()).expect("a measured image");
    let entries = entries_of(initrd_of(&made));
    assert!(
        !entries.iter().any(|(path, bytes)| {
            path.starts_with("modules/kernel/drivers/nvdimm/")
                || (path != "init" && starts_as_a_program(bytes))
        }),
        "a driver of the share or a program besides the init"
    );
    assert!(entries.iter().any(|(path, _)| {
        path == "atomos/measured/usr/lib/systemd/system/atomos-.service.d/atomos-measurement.conf"
    }));
    let line = std::str::from_utf8(carried(&made, Section::Cmdline).expect("a line"))
        .expect("text")
        .to_owned();
    assert!(line.contains(atomos_init::measurement::VARIABLE), "{line}");
}

#[test]
fn an_init_built_to_ship_makes_an_image_with_nothing_of_a_measurement() {
    // The same image around the init as it ships: its initramfs's modules
    // are the boot's alone, nothing is laid over its root, and its line is
    // the image's -- every image that ships.
    let made = uki_around(&with_the_share_s_drivers(), &common::init()).expect("an image");
    let entries = entries_of(initrd_of(&made));
    assert!(
        entries
            .iter()
            .all(|(path, _)| !path.starts_with("atomos/test/")
                && !path.starts_with("atomos/measured/")
                && !path.starts_with("modules/kernel/drivers/nvdimm/")),
        "{:?}",
        entries.iter().map(|(path, _)| path).collect::<Vec<_>>()
    );
    let line = std::str::from_utf8(carried(&made, Section::Cmdline).expect("a line"))
        .expect("text")
        .to_owned();
    let measured = |line: &str| line.contains(atomos_init::measurement::VARIABLE);
    assert!(!measured(&line), "{line}");
}

#[test]
fn a_measured_image_whose_kernel_lacks_a_driver_of_its_share_is_refused_by_name() {
    let refusal = |result: Result<Vec<u8>, deliver::Error>| match result {
        Err(error) => atomos_error::said(&error),
        Ok(_) => panic!("refused"),
    };
    // A kernel without the share's drivers.
    let said = refusal(uki_around(&bootable(CAPABLE), &measured_init()));
    assert!(said.contains("modules.dep: virtio_pmem"), "{said}");
    // An init that is no program at all is said as one.
    let said = refusal(uki_around(&with_the_share_s_drivers(), b"#!/bin/sh\n"));
    assert!(said.contains("atomos-init"), "{said}");
    // A program whose section headers lie past it: whether it was built for
    // measuring cannot be told, and the build says so of atomos-init rather
    // than taking it for one built to ship.
    let mut cut = measured_init();
    cut[0x28..0x30].copy_from_slice(&u64::MAX.to_le_bytes());
    let said = refusal(uki_around(&with_the_share_s_drivers(), &cut));
    assert!(
        said.contains("atomos-init") && said.contains("section headers"),
        "{said}"
    );
}

/// Verifies: REQ-BOOT-256. Technique: boundary values -- a stub of systemd
/// 257 (develop's), of 260 (the last that refuses a registered initrd), of
/// 261 (the first that takes one) and of 263, and one whose `.sdmagic` names
/// no release. Oracle: systemd's NEWS (261's section) and source
/// (`acquire_previous_initrd`, src/boot/stub.c:511@v261, :515-528@v263;
/// `initrd_register`, src/boot/initrd.c:84-91@v257.13 and @v260): only a
/// stub that refuses a registered initrd is built on, and the refusal names
/// the stub.
#[test]
fn an_image_is_built_only_on_a_stub_that_refuses_an_initrd_a_boot_loader_registered() {
    for (magic, named) in [
        (
            b"#### LoaderInfo: systemd-stub 257.13-1~deb13u1 ####".as_slice(),
            None,
        ),
        (b"#### LoaderInfo: systemd-stub 260.1 ####", None),
        (
            b"#### LoaderInfo: systemd-stub 261 ####",
            Some("systemd-stub 261"),
        ),
        (
            b"#### LoaderInfo: systemd-stub 263 ####",
            Some("systemd-stub 263"),
        ),
        (
            b"#### LoaderInfo: systemd-boot 263 ####",
            Some("a stub whose .sdmagic names no release of systemd-stub"),
        ),
    ] {
        let stub = common::stub_naming(magic);
        match (deliver::stub_held(&stub), named) {
            (Ok(()), None) => {}
            (Err(error @ deliver::Error::TakesARegisteredInitrd { .. }), Some(named)) => {
                let said = error.to_string();
                assert!(
                    said.starts_with(&format!("the image's stub is {named}: "))
                        && said.contains("earlier than systemd 261"),
                    "{said}"
                );
            }
            (held, named) => panic!("{named:?}: {held:?}"),
        }
    }
    assert!(matches!(
        deliver::stub_held(b"no stub"),
        Err(deliver::Error::Uki(_))
    ));
}

/// Verifies: REQ-BOOT-256. Technique: exhaustive -- every profile of the
/// UKI of hardware and of a virtual machine. Oracle: the keys of the UKI
/// specification's `.profile` that atomos writes, `ID=` and `TITLE=`, read
/// back from the finished file: the system's says its ID, atomos Setup's its
/// ID and its title, and neither says anything else -- no `TOFU=` token, for
/// which systemd 263's stub trusts an unsigned add-on on first use
/// (src/boot/tofu.c:79, src/boot/stub.c:1608@v263).
#[test]
fn every_profile_of_an_image_s_uki_says_its_id_and_title_and_nothing_more() {
    for virtual_machine in [false, true] {
        let made = uki(&bootable(CAPABLE), b"x", virtual_machine).expect("an image");
        let said: Vec<&[u8]> = (0..atomos_image::uki::profiles(&made).expect("its profiles"))
            .map(|profile| {
                atomos_image::uki::carried_in(&made, Section::Profile, profile)
                    .expect("its .profile")
            })
            .collect();
        assert_eq!(
            said,
            [
                b"ID=system\n".as_slice(),
                b"ID=setup\nTITLE=atomos Setup\n".as_slice()
            ],
            "{virtual_machine}"
        );
    }
}

/// What the `identity` module says of an image of the machine `name`, as it
/// writes `/usr/lib/os-release` (decision 0300, point 11): atomos's name
/// and ID, the release that built it, and the machine's name as
/// `IMAGE_ID`.
fn identity_of(name: &str) -> String {
    let release = atomos_config::os_release::VERSION;
    format!(
        "NAME=\"{0}\"\nID={0}\nVERSION_ID={release}\nPRETTY_NAME=\"{1}\"\nIMAGE_ID={name}\n",
        atomos_config::os_release::NAME,
        atomos_config::os_release::pretty_name(release)
    )
}

/// The UKI a build makes of the machine `name` at `version`: the image's
/// `os-release` the identity module's ([`identity_of`]), its version
/// stamped as the build stamps it ([`deliver::stated`]), laid out as
/// every image's UKI is -- unsigned, as signing changes no section.
fn machine_s(name: &str, version: &str) -> Vec<u8> {
    let mut image = bootable(CAPABLE);
    image
        .write("/usr/lib/os-release", identity_of(name).as_bytes(), 0o644)
        .expect("what it says it is");
    deliver::stated(&mut image, version, None).expect("its version stated");
    uki(&image, b"the root", false).expect("an image")
}

/// The menu systemd-boot makes of an ESP atomos owns that an update left --
/// `running`, the version that runs, its system entry counting no boots,
/// and `newer` put in place beside it, its system entry on trial with three
/// tries to count, as the writer names it -- each UKI under `EFI/ATOMOS/`
/// and its two entries (`atomos_image::entries::installed`), each entry by
/// its version and sort key, in the menu's order
/// (`atomos_image::read::menu_of`, the one model of the menu).
fn menu_of_an_update(running: (&[u8], &str), newer: (&[u8], &str)) -> Vec<(String, String)> {
    use atomos_image::entries::{self, Kind, Version};
    let mut files: Vec<(String, Vec<u8>)> = vec![(
        entries::LOADER_CONF.to_owned(),
        entries::loader_conf().into_bytes(),
    )];
    for ((uki, version), count) in [(running, ""), (newer, "+3-0")] {
        let named = Version::new(version).expect("a moment");
        files.push((atomos_image::disk::boot_image(version), uki.to_vec()));
        files.push((
            format!("{}/atomos_{version}{count}.conf", entries::ENTRIES),
            entries::installed(named, Kind::System).into_bytes(),
        ));
        files.push((
            entries::path(named, Kind::Setup),
            entries::installed(named, Kind::Setup).into_bytes(),
        ));
    }
    let listed: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
        .collect();
    let menu = atomos_image::read::menu_of(&listed);
    let started = atomos_image::boot_entries::started(&menu, Some(entries::DEFAULT), |_, _| false);
    assert!(
        matches!(&started, Ok(Some(entry)) if menu.first().is_some_and(|first| first == *entry)),
        "the first entry started, the directory's order deciding nothing"
    );
    menu.into_iter()
        .map(|entry| {
            (
                entry.version.unwrap_or_default(),
                entry.sort_key.unwrap_or_default(),
            )
        })
        .collect()
}

/// A machine's name as an operator writes one (S-NAME-1): a letter, then
/// letters, digits and hyphens, not ending in a hyphen.
const NAMED: &str = "[a-z]([a-z0-9-]{0,14}[a-z0-9])?";

proptest::proptest! {
    // Fewer than the tier's count: each case lays out six UKIs, a pair
    // for each of three orders of the names, and the names' classes --
    // before, after and the same -- are few.
    #![proptest_config(atomos_testkit::properties::with_cases(24))]

    /// Verifies: REQ-BOOT-257, REQ-BOOT-18. Technique: property. Oracle: invariant. Escape: ESC-21.
    #[test]
    fn a_machine_s_newer_version_starts_first_and_the_one_before_next_whatever_it_is_named(
        one in NAMED,
        other in NAMED,
        before in 0u64..4_000_000_000,
        later in 1u64..100_000_000,
    ) {
        // Two versions of a machine, the newer put in place
        // by an update, of any two names -- each as the version before and
        // as the newer, so that a rename to a name later in the alphabet
        // and one to an earlier are both reached, and one name kept.
        // Oracle: the newer system first, the one before next, and every
        // version's atomos Setup after both, whatever the names.
        let moment = |seconds: u64| {
            atomos_engine::moment::versioned(
                std::time::UNIX_EPOCH + std::time::Duration::from_secs(seconds),
            )
        };
        let (running, newer) = (moment(before), moment(before + later * 60));
        let (system, setup) = (
            atomos_image::entries::SYSTEM_SORT_KEY.to_owned(),
            atomos_image::entries::SETUP_SORT_KEY.to_owned(),
        );
        for (was, is) in [(&one, &other), (&other, &one), (&one, &one)] {
            let menu = menu_of_an_update(
                (&machine_s(was, &running), &running),
                (&machine_s(is, &newer), &newer),
            );
            proptest::prop_assert_eq!(
                &menu[..2],
                &[(newer.clone(), system.clone()), (running.clone(), system.clone())][..],
                "{} renamed {}: {:?}", was, is, menu
            );
            proptest::prop_assert!(
                menu[2..].iter().all(|(_, key)| *key == setup),
                "{:?}", menu
            );
            proptest::prop_assert_eq!(menu.len(), 4);
        }
    }
}

/// Verifies: REQ-BOOT-257. Technique: partition. Oracle: specification. Escape: ESC-21.
#[test]
fn a_sort_key_of_the_machine_s_name_would_start_a_machine_renamed_later_on_its_old_version() {
    // The breaker of the property above: the UKIs laid where systemd-boot
    // makes entries of them itself, under `EFI/Linux/`, each ranked by its
    // `.osrel` -- the image's own `os-release`, the machine's name its
    // `IMAGE_ID` and so the sort key, as every image's was -- the test
    // laptop's, renamed from `laptop` to `qa-hp650g10`: its old version
    // first, before the newer, which would never start by itself.
    let (running, newer) = ("20261228t2118z", "20261229t2352z");
    let (old, new) = (
        machine_s("laptop", running),
        machine_s("qa-hp650g10", newer),
    );
    let named = [
        format!("EFI/Linux/atomos_{running}.efi"),
        format!("EFI/Linux/atomos_{newer}+3-0.efi"),
    ];
    let unified = [(named[0].as_str(), &old[..]), (named[1].as_str(), &new[..])];
    let menu = atomos_image::read::menu_of(&unified);
    assert_eq!(
        menu.first().and_then(|entry| entry.version.as_deref()),
        Some(running),
        "{menu:?}"
    );
    // The same images laid as atomos lays them, each started by entries of
    // its own sorted by `atomos`: the newer first.
    let menu = menu_of_an_update((&old, running), (&new, newer));
    assert_eq!(
        menu[0],
        (
            newer.to_owned(),
            atomos_image::entries::SYSTEM_SORT_KEY.to_owned()
        ),
        "{menu:?}"
    );
    // And the image's `os-release`, in the UKI as in the image, keeps the
    // machine's name, for whoever on the running system asks which
    // machine it is: no entry is ranked by it.
    let said = String::from_utf8(
        carried(&new, Section::OsRelease)
            .expect("the system's")
            .to_vec(),
    )
    .expect("text");
    assert!(said.contains("IMAGE_ID=qa-hp650g10\n"), "{said}");
    assert!(said.contains(&format!("IMAGE_VERSION={newer}\n")), "{said}");
}

/// Verifies: REQ-INSTALL-91, REQ-BOOT-257. Technique: partition. Oracle: specification.
#[test]
fn an_installer_medium_s_menu_ranks_its_machines_in_the_project_s_order_whatever_their_names() {
    // The medium's entries are its `.conf` files, each sorted by its place
    // in the project (`sort-key atomos-001` onwards), and the machines'
    // UKIs lie under `EFI/atomos/<machine>/`, which systemd-boot makes no
    // entry of: the one sort key of every image's system changes nothing
    // of its menu. Machines named against the alphabet, the first the
    // latest name.
    let version = "20261229t2352z";
    let machines = ["zz-last", "mm", "aa-first"];
    let ukis: Vec<Vec<u8>> = machines
        .iter()
        .map(|machine| machine_s(machine, version))
        .collect();
    let carried: Vec<atomos_image::installer::Carried<'_>> = machines
        .iter()
        .zip(&ukis)
        .map(|(machine, uki)| atomos_image::installer::Carried {
            machine,
            uki,
            version,
            loader: b"MZ, systemd-boot",
            settings: b"",
            image: 0,
            verity: 0,
        })
        .collect();
    let menu = atomos_image::installer::Menu::of(&carried).expect("a menu of moments");
    let paths: Vec<(String, String)> = machines
        .iter()
        .map(|machine| {
            (
                atomos_image::installer::boot_image(machine, version),
                atomos_image::installer::entry(machine),
            )
        })
        .collect();
    let mut files: Vec<(&str, &[u8])> = Vec::new();
    for (((uki_path, entry_path), uki), entry) in paths.iter().zip(&ukis).zip(&menu.entries) {
        files.push((uki_path, uki));
        files.push((entry_path, entry.as_bytes()));
    }
    let ranked: Vec<String> = atomos_image::read::menu_of(&files)
        .into_iter()
        .map(|entry| entry.file)
        .collect();
    assert_eq!(ranked, ["zz-last.conf", "mm.conf", "aa-first.conf"]);
}

/// Verifies: REQ-BUILD-810. Technique: differential -- one machine's image
/// laid out with its PCR policy at once, and laid out without it, as a
/// build keeps its assembly, and given the policy after. Oracle: the image
/// laid out with its policy at once ([`deliver::bootable`]), byte for byte:
/// a kept assembly is the same image.
#[test]
fn an_assembly_kept_without_its_policy_is_given_it_into_the_same_image() {
    let image = bootable(CAPABLE);
    let system = b"the system image";
    let named = held(system).verity.cmdline();
    let (kernel, init) = (kernel(), common::init());
    let testable = deliver::Testable {
        claims: "the claims\n",
        networks: "the networks\n",
        world: "the world\n",
        breakers: "the breakers\n",
    };
    let ingredients = deliver::ingredients(&image, &kernel, &init, true).expect("ingredients");
    let assembly = deliver::assembly(ingredients, &kernel, &init, booted(false, &named), testable)
        .expect("assembled");
    let kept = assembly.laid_out(None).expect("laid out");
    assert!(
        carried(&kept, Section::PcrSignature).is_err(),
        "what a build keeps carries no signature"
    );
    let given = deliver::with_policy(&kept, common::signing()).expect("given its policy");
    assert!(
        given == uki(&image, system, false).expect("an image"),
        "the kept assembly given its policy is another image"
    );
    // And what it is keyed by names its ingredients: another system's root
    // hash on its command line is another key.
    let other = held(b"another system").verity.cmdline();
    let ingredients = deliver::ingredients(&image, &kernel, &init, true).expect("ingredients");
    let again = deliver::assembly(ingredients, &kernel, &init, booted(false, &other), testable)
        .expect("assembled");
    assert_ne!(
        atomos_composition::key::assembly(&again.keyed()),
        atomos_composition::key::assembly(&assembly.keyed())
    );
    // And another kernel is another key, and another image laid out.
    let another = deliver::Kernel {
        version: kernel.version.clone(),
        image: b"another kernel".to_vec(),
    };
    let ingredients = deliver::ingredients(&image, &another, &init, true).expect("ingredients");
    let other_kernel = deliver::assembly(
        ingredients,
        &another,
        &init,
        booted(false, &named),
        testable,
    )
    .expect("assembled");
    assert_ne!(
        atomos_composition::key::assembly(&other_kernel.keyed()),
        atomos_composition::key::assembly(&assembly.keyed())
    );
    assert_ne!(other_kernel.laid_out(None).expect("laid out"), kept);
}

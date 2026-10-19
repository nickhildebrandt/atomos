// SPDX-License-Identifier: Apache-2.0

//! Turning an image into something a machine can be started from.
//!
//! Everything here is about what happens **before** the bytes are assembled.
//! A UKI that is wrong boots into a message somebody has to interpret at four
//! in the morning, with no shell and no journal — so what this file is mostly
//! about is the questions asked while there is still somebody at a terminal.

use atomos_engine::deliver::{self, Fitting, Kernel};
use atomos_modulekit::Rootfs;

/// A kernel configuration with everything this system needs in it.
const CAPABLE: &str = "CONFIG_BLK_DEV_LOOP=m\n\
                       CONFIG_SQUASHFS=m\n\
                       CONFIG_OVERLAY_FS=m\n\
                       CONFIG_SQUASHFS_ZSTD=y\n\
                       # CONFIG_SOMETHING_ELSE is not set\n";

const VERSION: &str = "6.12.0-atomos-amd64";

/// The kernel, as the delivery step takes it out of an image.
fn kernel() -> Kernel {
    Kernel {
        version: VERSION.to_owned(),
        image: b"a kernel".to_vec(),
    }
}

/// An init that needs nothing: a 64-bit ELF program for x86-64 with no
/// program headers -- static, as far as anything asks.
fn init() -> Vec<u8> {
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

/// Both halves of delivery, one after the other, as a build does them.
fn uki(
    image: &Rootfs,
    squashfs: &[u8],
    fitting: Fitting<'_>,
    virtual_machine: bool,
) -> Result<Vec<u8>, deliver::Error> {
    let ingredients = deliver::ingredients(image, &kernel(), &init())?;
    let mut unfinished = deliver::start(
        ingredients,
        &kernel(),
        &init(),
        Some(b"a rescue shell"),
        fitting,
        virtual_machine,
        deliver::Testable {
            claims: "the claims\n",
            networks: "the networks\n",
            world: "the world\n",
        },
    )?;
    unfinished.root().extend_from_slice(squashfs);
    unfinished.finish(None)
}

/// An image with a kernel in it, its configuration beside it, the stub, the
/// three drivers and an os-release.
fn bootable(settings: &str) -> Rootfs {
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
        .write("/usr/lib/os-release", b"IMAGE_ID=gw\n", 0o644)
        .expect("what it says it is");

    for (driver, where_it_lives) in [
        ("loop", "kernel/drivers/block"),
        ("squashfs", "kernel/fs/squashfs"),
        ("overlay", "kernel/fs/overlayfs"),
    ] {
        image
            .write(
                &format!("/usr/lib/modules/{VERSION}/{where_it_lives}/{driver}.ko.xz"),
                driver.as_bytes(),
                0o644,
            )
            .expect("a driver");
    }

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

/// A PE32+ file with room for section headers: enough of one for the
/// assembler, which is tested on its own in `atomos-image`.
fn stub() -> Vec<u8> {
    // The assembler is exercised in full by atomos-image's own tests; what
    // this needs is a file it accepts, so the smallest real one is built by
    // borrowing the shape from there.
    let mut pe = vec![0u8; 0x400];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    // Machine x86-64, no sections yet, optional header size, characteristics.
    pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    pe[0x86..0x88].copy_from_slice(&0u16.to_le_bytes());
    pe[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
    pe[0x96..0x98].copy_from_slice(&0x0002u16.to_le_bytes());
    // Optional header: PE32+ magic, then the alignments and sizes the
    // assembler reads.
    pe[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
    pe[0x98 + 32..0x98 + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // section alignment
    pe[0x98 + 36..0x98 + 40].copy_from_slice(&0x200u32.to_le_bytes()); // file alignment
    pe[0x98 + 56..0x98 + 60].copy_from_slice(&0x1000u32.to_le_bytes()); // size of image
    pe[0x98 + 60..0x98 + 64].copy_from_slice(&0x400u32.to_le_bytes()); // size of headers
    pe
}

#[test]
fn an_image_with_everything_in_it_becomes_one_file() {
    let image = bootable(CAPABLE);
    let efi = uki(&image, b"a squashfs", Fitting::Shipped, false)
        .unwrap_or_else(|error| panic!("{error}"));

    assert_eq!(&efi[..2], b"MZ", "what came out is a PE image");
    assert!(
        efi.len() > 0x400,
        "with the payloads after the stub: {} bytes",
        efi.len()
    );
    // The squashfs, the init and the drivers all travel inside it.
    let haystack = String::from_utf8_lossy(&efi);
    for carried in ["a squashfs", "rootfs.squashfs", "loop.ko.xz"] {
        assert!(haystack.contains(carried), "{carried} did not travel");
    }
    assert!(
        efi.windows(init().len()).any(|window| window == init()),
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
fn the_test_fitting_is_the_shipped_image_with_a_serial_line() {
    let image = bootable(CAPABLE);
    let shipped = uki(&image, b"x", Fitting::Shipped, false).expect("an image");
    let tested = uki(&image, b"x", Fitting::Test { testd: b"a daemon" }, false).expect("an image");

    let (shipped, tested) = (
        String::from_utf8_lossy(&shipped).into_owned(),
        String::from_utf8_lossy(&tested).into_owned(),
    );
    assert!(shipped.contains("atomos.upper_size=80%"));
    assert!(!shipped.contains("console="), "not on a machine in a rack");
    assert!(tested.contains(" console=ttyS0"));

    // Both images refuse unsigned modules, which is what replaced locking
    // module loading after boot (§12, Q-064). A test image that did not would
    // be a test of a different machine.
    for image in [&shipped, &tested] {
        assert!(image.contains("lockdown=integrity"), "{image:.200}");
        assert!(image.contains("module.sig_enforce=1"), "{image:.200}");
    }
    assert!(
        tested.contains("forward_to_console"),
        "a service that failed says why in the journal, which a harness cannot log in to read"
    );
    // And a test boot that fails before the root is up opens the rescue shell
    // (Q-094); a shipped one only when somebody signs that into it.
    assert!(tested.contains(" atomos.rescue"), "{tested:.300}");
    assert!(!shipped.contains("atomos.rescue"), "{shipped:.300}");
}

#[test]
fn a_test_s_parts_follow_the_image_s_own_archive_and_change_nothing_in_it() {
    // What is tested is what ships (Q-184): the archive with the root
    // filesystem in it is the same bytes with a test's parts after it as
    // without -- they are an archive of their own, which the kernel unpacks
    // beside it.
    let image = bootable(CAPABLE);
    let initrd = |after: Option<&atomos_image::initramfs::Initramfs>| {
        let ingredients = deliver::ingredients(&image, &kernel(), &init()).expect("ingredients");
        let mut unfinished = deliver::start(
            ingredients,
            &kernel(),
            &init(),
            None,
            Fitting::Test { testd: b"a daemon" },
            false,
            deliver::Testable {
                claims: "",
                networks: "",
                world: "",
            },
        )
        .expect("started");
        unfinished.root().extend_from_slice(b"the root filesystem");
        let uki = unfinished.finish(after).expect("an image");
        atomos_image::uki::carried(&uki, atomos_image::uki::Section::Initrd)
            .expect("an initrd")
            .to_vec()
    };
    let mut layer = atomos_image::initramfs::Initramfs::new();
    layer
        .add(
            &format!("{}/usr/lib/atomos/atomos-testd", deliver::TEST_LAYER),
            0o755,
            atomos_image::initramfs::Content::File(b"a daemon".to_vec()),
        )
        .expect("added");
    let (alone, laid) = (initrd(None), initrd(Some(&layer)));
    assert!(laid.len() > alone.len());
    assert_eq!(
        laid[..alone.len()],
        alone[..],
        "the image's own archive, unchanged"
    );
    let after = String::from_utf8_lossy(&laid[alone.len()..]).into_owned();
    assert!(
        after.starts_with("070701"),
        "an archive of its own: {after:.40}"
    );
    assert!(after.contains("atomos/test/usr/lib/atomos/atomos-testd"));
    assert!(after.contains("TRAILER!!!"));
}

#[test]
fn a_test_image_made_from_the_one_that_ships_is_the_one_a_test_fitting_makes() {
    // Q-184: the image a test boots is derived from the image that ships --
    // its stub, its kernel, its root, as they are -- and is, byte for byte,
    // what assembling it for a test makes, on a machine and on a virtual one.
    let image = bootable(CAPABLE);
    let testd = b"a daemon";
    let testable = deliver::Testable {
        claims: "the claims\n",
        networks: "the networks\n",
        world: "the world\n",
    };
    for virtual_machine in [false, true] {
        let shipped = uki(&image, b"the root", Fitting::Shipped, virtual_machine).expect("shipped");
        let ingredients = deliver::ingredients(&image, &kernel(), &init()).expect("ingredients");
        let mut unfinished = deliver::start(
            ingredients,
            &kernel(),
            &init(),
            Some(b"a rescue shell"),
            Fitting::Test { testd },
            virtual_machine,
            testable,
        )
        .expect("started");
        unfinished.root().extend_from_slice(b"the root");
        let layer = deliver::test_layer(testd, testable).expect("a layer");
        let fitted = unfinished.finish(Some(&layer)).expect("fitted");
        let derived = deliver::tested(&shipped, testd).expect("derived");
        assert!(
            derived == fitted,
            "a virtual machine: {virtual_machine}: {} bytes and {} bytes",
            derived.len(),
            fitted.len()
        );
        let cmdline = atomos_image::uki::carried(&derived, atomos_image::uki::Section::Cmdline)
            .expect("a command line");
        assert!(deliver::fitted_for_a_test(
            std::str::from_utf8(cmdline).expect("text")
        ));
    }
    // What is no UKI is refused, not fitted.
    assert!(deliver::tested(b"#!/bin/sh", testd).is_err());
}

#[test]
fn a_test_image_is_told_apart_by_the_command_line_it_carries() {
    // What `atomos test` asks of an image it is handed, to know whether a
    // daemon in it will answer: nothing but what the UKI carries.
    let image = bootable(CAPABLE);
    for (fitting, virtual_machine, tested) in [
        (Fitting::Shipped, false, false),
        (Fitting::Shipped, true, false),
        (Fitting::Test { testd: b"a daemon" }, false, true),
        (Fitting::Test { testd: b"a daemon" }, true, true),
    ] {
        let made = uki(&image, b"x", fitting, virtual_machine).expect("an image");
        let cmdline = atomos_image::uki::carried(&made, atomos_image::uki::Section::Cmdline)
            .expect("a command line");
        assert_eq!(
            deliver::fitted_for_a_test(std::str::from_utf8(cmdline).expect("text")),
            tested,
            "{fitting:?}, a virtual machine: {virtual_machine}"
        );
    }
}

#[test]
fn the_rescue_shell_is_where_the_init_looks_for_one() {
    let image = uki(&bootable(CAPABLE), b"x", Fitting::Shipped, false).expect("an image");
    let entries = entries_of(initrd_of(&image));
    let shell = entries
        .iter()
        .find(|(name, _)| name == "bin/busybox")
        .unwrap_or_else(|| {
            panic!(
                "no shell: {:?}",
                entries.iter().map(|(name, _)| name).collect::<Vec<_>>()
            )
        });
    assert_eq!(shell.1, b"a rescue shell");
}

#[test]
fn the_kernel_is_taken_out_rather_than_copied() {
    // On a machine that boots a UKI the kernel is in its own section, and the
    // copy under /boot is twelve megabytes of memory for the life of the
    // machine -- the whole root filesystem is unpacked into RAM.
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
    assert!(matches!(error, deliver::Error::NoKernel), "{error}");
    assert!(error.to_string().contains("`kernel` module"), "{error}");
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
    assert!(error.to_string().contains("kernel file"), "{error}");

    let driver_at = format!("/usr/lib/modules/{VERSION}/kernel/fs/squashfs/squashfs.ko.xz");
    let mut image = bootable(CAPABLE);
    image.remove(&driver_at).expect("taking it out");
    image.link(&driver_at, "/somewhere").expect("a link");
    let Err(error) = deliver::ingredients(&image, &kernel(), &init()) else {
        panic!("a link is not a driver");
    };
    assert!(error.to_string().contains("driver file"), "{error}");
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
fn a_kernel_that_cannot_read_this_image_is_refused_before_anything_is_built() {
    // The image is zstd-compressed. A squashfs driver that cannot read zstd
    // produces a machine that stops before it can say why.
    let image = bootable(&CAPABLE.replace("CONFIG_SQUASHFS_ZSTD=y", ""));
    let Err(error) = deliver::ingredients(&image, &kernel(), &init()) else {
        panic!("a kernel that cannot read the image is not one to ship with it");
    };
    let said = error.to_string();
    assert!(said.contains("CONFIG_SQUASHFS_ZSTD"), "{said}");
    assert!(said.contains("read this image's compression"), "{said}");
    assert!(said.contains(VERSION), "and which kernel it is: {said}");
}

#[test]
fn a_kernel_without_the_drivers_at_all_is_refused() {
    let image = bootable(&CAPABLE.replace("CONFIG_OVERLAY_FS=m", ""));
    let Err(error) = deliver::ingredients(&image, &kernel(), &init()) else {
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

    let Err(error) = deliver::ingredients(&image, &kernel(), &init()) else {
        panic!("a driver that is neither built in nor present is not a boot");
    };
    assert!(error.to_string().contains("squashfs.ko"), "{error}");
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

    uki(&image, b"x", Fitting::Shipped, false).expect("nothing to carry, and fine");
}

#[test]
fn an_image_missing_the_stub_says_which_file_and_what_installs_it() {
    let mut image = bootable(CAPABLE);
    image
        .remove("/usr/lib/systemd/boot/efi/linuxx64.efi.stub")
        .expect("taking it out");

    let Err(error) = deliver::ingredients(&image, &kernel(), &init()) else {
        panic!("there is nothing to append the payloads to");
    };
    let said = error.to_string();
    assert!(said.contains("linuxx64.efi.stub"), "{said}");
    assert!(said.contains("systemd-boot-efi"), "{said}");
}

#[test]
fn an_image_that_does_not_say_what_it_is_says_which_module_writes_that() {
    let mut image = bootable(CAPABLE);
    image.remove("/usr/lib/os-release").expect("taking it out");

    let Err(error) = deliver::ingredients(&image, &kernel(), &init()) else {
        panic!("the boot menu reads it out of the image");
    };
    assert!(error.to_string().contains("identity"), "{error}");
}

#[test]
fn a_kernel_configuration_that_is_not_there_is_named_rather_than_assumed() {
    let mut image = bootable(CAPABLE);
    image
        .remove(&format!("/boot/config-{VERSION}"))
        .expect("taking it out");

    let Err(error) = deliver::ingredients(&image, &kernel(), &init()) else {
        panic!("without it nothing here can be checked");
    };
    assert!(
        error.to_string().contains("kernel configuration"),
        "{error}"
    );
}

// --- the microcode --------------------------------------------------------

/// Where a named file's bytes are in an uncompressed newc archive, and its name
/// position among the entries.
fn entries_of(archive: &[u8]) -> Vec<(String, Vec<u8>)> {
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
        let (size, name_size) = (field(6), field(11));
        let name_at = at + 110;
        let name = String::from_utf8_lossy(&archive[name_at..name_at + name_size - 1]).into_owned();
        let data_at = (name_at + name_size).div_ceil(4) * 4;
        if name == "TRAILER!!!" {
            break;
        }
        out.push((name, archive[data_at..data_at + size].to_vec()));
        at = (data_at + size).div_ceil(4) * 4;
    }
    out
}

/// The initrd section's bytes, out of an assembled image: the archive starts
/// with the newc magic, and it is the only thing in the file that does.
fn initrd_of(uki: &[u8]) -> &[u8] {
    let start = uki
        .windows(6)
        .position(|window| window == b"070701")
        .expect("an archive in the image");
    &uki[start..]
}

#[test]
fn the_microcode_is_the_first_thing_in_the_initrd_under_the_names_the_kernel_wants() {
    // The early loader reads the start of the initrd, from an uncompressed
    // archive, and only finds a file with exactly this name (Q-068).
    let uki = uki(&bootable(CAPABLE), b"x", Fitting::Shipped, false).expect("an image");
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
fn an_image_without_microcode_is_refused_rather_than_shipped() {
    // The kernel module installs it on every image, so an image without it is
    // one in which that step did not run -- and shipping it would be shipping
    // known processor bugs.
    let mut image = bootable(CAPABLE);
    for path in [
        "/usr/lib/firmware/intel-ucode/06-8e-0a",
        "/usr/lib/firmware/intel-ucode/06-9e-0d",
    ] {
        image.remove(path).expect("there to remove");
    }
    let error = deliver::ingredients(&image, &kernel(), &init()).expect_err("no Intel microcode");
    let said = error.to_string();
    assert!(said.contains("microcode"), "{said}");
    assert!(said.contains("intel-ucode"), "{said}");
}

#[test]
fn a_virtual_machine_keeps_its_console_on_the_serial_line() {
    // Where a pipeline reads it (§14a): the last console named is the one the
    // kernel calls /dev/console, so what systemd says goes to the serial line.
    let image = bootable(CAPABLE);
    let vm = String::from_utf8_lossy(&uki(&image, b"x", Fitting::Shipped, true).expect("an image"))
        .into_owned();
    assert!(vm.contains("console=tty0 console=ttyS0"), "{vm:.300}");

    // And a machine in a rack does not get one it never asked for.
    let real =
        String::from_utf8_lossy(&uki(&image, b"x", Fitting::Shipped, false).expect("an image"))
            .into_owned();
    assert!(!real.contains("console=ttyS0"));
}

#[test]
fn a_dynamic_init_takes_its_loader_and_its_libraries_out_of_the_image() {
    // Decision 0039: the init is linked against Debian's C library, so the
    // initramfs carries what it names, at the paths the image holds it at --
    // the links on the way to the loader included. This test's own program
    // stands for it: a dynamic one, built by Rust, as the init is.
    let program = std::fs::read(std::env::current_exe().expect("this test")).expect("readable");
    let named = atomos_image::elf::read(&program).expect("a program");
    let mut image = bootable(CAPABLE);
    image
        .link("/lib64", "usr/lib64")
        .and_then(|()| image.link("/lib", "usr/lib"))
        .and_then(|()| {
            image.link(
                "/usr/lib64/ld-linux-x86-64.so.2",
                "../lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
            )
        })
        .and_then(|()| {
            image.write(
                "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
                b"the loader",
                0o755,
            )
        })
        .expect("a loader");
    for library in &named.needed {
        image
            .write(
                &format!("/usr/lib/x86_64-linux-gnu/{library}"),
                library.as_bytes(),
                0o644,
            )
            .expect("a library");
    }
    let ingredients = deliver::ingredients(&image, &kernel(), &program).expect("everything there");
    let mut unfinished = deliver::start(
        ingredients,
        &kernel(),
        &program,
        None,
        Fitting::Shipped,
        false,
        deliver::Testable {
            claims: "",
            networks: "",
            world: "",
        },
    )
    .expect("started");
    unfinished.root().extend_from_slice(b"a root");
    let uki = unfinished.finish(None).expect("an image");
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

    // And without one of them, the build stops, naming it.
    let mut missing = bootable(CAPABLE);
    missing
        .link("/lib64", "usr/lib64")
        .expect("a link to nothing");
    let Err(deliver::Error::Library { program, library }) = deliver::ingredients(
        &missing,
        &kernel(),
        &std::fs::read(std::env::current_exe().expect("this test")).expect("readable"),
    ) else {
        panic!("an init without its loader went in");
    };
    assert_eq!(program, "atomos-init");
    assert_eq!(Some(library), named.interpreter);
}

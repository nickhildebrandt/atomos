// SPDX-License-Identifier: Apache-2.0

//! Turning an image into something a machine can be started from.
//!
//! Everything here is about what happens **before** the bytes are assembled.
//! A UKI that is wrong boots into a message somebody has to interpret at four
//! in the morning, with no shell and no journal — so what this file is mostly
//! about is the questions asked while there is still somebody at a terminal.

mod common;

use atomos_engine::deliver::{self, Kernel};
use atomos_image::uki::{Section, carried};
use atomos_modulekit::rootfs::Rootfs;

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

/// Both halves of delivery, one after the other, as a build does them: the
/// UKI of a machine whose system `squashfs` is in its slot.
fn uki(image: &Rootfs, squashfs: &[u8], virtual_machine: bool) -> Result<Vec<u8>, deliver::Error> {
    uki_of(image, squashfs, virtual_machine, "the world\n")
}

/// The same, for a machine that expects `world` of the world beyond it.
fn uki_of(
    image: &Rootfs,
    squashfs: &[u8],
    virtual_machine: bool,
    world: &str,
) -> Result<Vec<u8>, deliver::Error> {
    let named = held(squashfs).verity.cmdline();
    booted(image, deliver::Root::Slot(&named), virtual_machine, world)
}

/// The UKI of a machine whose system is `root`.
fn booted(
    image: &Rootfs,
    root: deliver::Root<'_>,
    virtual_machine: bool,
    world: &str,
) -> Result<Vec<u8>, deliver::Error> {
    let ingredients = deliver::ingredients(image, &kernel(), &common::init())?;
    deliver::bootable(
        ingredients,
        &kernel(),
        &common::init(),
        Some(b"a rescue shell"),
        (virtual_machine, root),
        deliver::Testable {
            claims: "the claims\n",
            networks: "the networks\n",
            world,
            breakers: "the breakers\n",
        },
    )
}

/// The verity partition of `system`, padded to whole blocks, as a build
/// holds the system image to one.
fn held(system: &[u8]) -> atomos_image::verity::Written {
    let mut image = system.to_vec();
    image.resize(image.len().next_multiple_of(atomos_image::verity::BLOCK), 0);
    atomos_image::verity::write(&image, [9; 32], [0; 16]).expect("whole blocks")
}

#[test]
fn the_root_hash_on_the_command_line_is_the_system_image_s_own() {
    // Decision 0061: the signed command line names the system by the root
    // hash of its image, and the two partitions it is read from by the
    // UUIDs that hash derives -- in the shipped image and the one a test
    // boots alike. Another image would be another root.
    let image = bootable(CAPABLE);
    let system = b"the system image";
    let shipped = uki(&image, system, false).expect("an image");
    let tested = deliver::tested(&shipped, b"a daemon", deliver::TestParts::default())
        .expect("a test image");
    let expected = held(system).verity;
    for uki in [&shipped, &tested] {
        let cmdline = String::from_utf8(
            carried(uki, Section::Cmdline)
                .expect("a command line")
                .to_vec(),
        )
        .expect("text");
        let root = cmdline
            .split(' ')
            .find_map(|word| word.strip_prefix("roothash="))
            .expect("a root hash");
        assert_eq!(root, expected.root_hash(), "{cmdline}");
        assert!(cmdline.contains(&expected.cmdline()), "{cmdline}");
        // A disk it may share with another system: none of that system's
        // partitions mounted for this one's (decision 0061).
        assert!(cmdline.contains("systemd.gpt_auto=0"), "{cmdline}");
        assert_ne!(root, held(b"another system").verity.root_hash());
    }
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
            &common::stub(),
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

#[test]
fn an_image_with_everything_in_it_becomes_one_file() {
    let image = bootable(CAPABLE);
    let efi = uki(&image, b"a squashfs", false).unwrap_or_else(|error| panic!("{error}"));

    assert_eq!(&efi[..2], b"MZ", "what came out is a PE image");
    assert!(
        efi.len() > 0x400,
        "with the payloads after the stub: {} bytes",
        efi.len()
    );
    // The init and the drivers travel inside it; the system is in its slot
    // and does not (decision 0061).
    let haystack = String::from_utf8_lossy(&efi);
    for carried in ["loop.ko.xz", "squashfs.ko.xz"] {
        assert!(haystack.contains(carried), "{carried} did not travel");
    }
    for left in ["a squashfs", "rootfs.squashfs"] {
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
fn a_machine_booted_over_the_network_carries_its_system_and_names_no_slot() {
    // Q-404: a machine booted over the network has no disk, and so no slot.
    // Its UKI carries the system at the end of its initramfs, where the init
    // looks for it, and its command line names no verified root -- there is
    // no partition for one to name.
    let image = bootable(CAPABLE);
    let efi = booted(
        &image,
        deliver::Root::Carried(b"a squashfs"),
        false,
        "the world\n",
    )
    .expect("an image");
    let haystack = String::from_utf8_lossy(&efi);
    for carried in ["a squashfs", "rootfs.squashfs", "loop.ko.xz"] {
        assert!(haystack.contains(carried), "{carried} did not travel");
    }
    let entries = entries_of(initrd_of(&efi));
    assert!(
        entries
            .iter()
            .any(|(name, bytes)| name == "rootfs.squashfs" && bytes == b"a squashfs"),
        "the system is not where the init looks for it: {:?}",
        entries.iter().map(|(name, _)| name).collect::<Vec<_>>()
    );
    let cmdline = String::from_utf8(
        carried(&efi, Section::Cmdline)
            .expect("a command line")
            .to_vec(),
    )
    .expect("text");
    assert!(!cmdline.contains("roothash="), "{cmdline}");
    assert!(!cmdline.contains("systemd.verity_root"), "{cmdline}");
    assert!(!cmdline.contains("systemd.gpt_auto=0"), "{cmdline}");
    assert!(cmdline.contains("atomos.upper_size=50%"), "{cmdline}");
}

#[test]
fn a_test_image_is_the_shipped_image_with_a_serial_line() {
    let image = bootable(CAPABLE);
    let shipped = uki(&image, b"x", false).expect("an image");
    let tested = deliver::tested(&shipped, b"a daemon", deliver::TestParts::default())
        .expect("a test image");
    let cmdline = |uki: &[u8]| {
        String::from_utf8(
            carried(uki, Section::Cmdline)
                .expect("a command line")
                .to_vec(),
        )
        .expect("text")
    };
    let (shipped, tested) = (cmdline(&shipped), cmdline(&tested));
    assert!(shipped.contains("atomos.upper_size=50%"));
    assert!(!shipped.contains("console="), "not on a machine in a rack");
    assert!(tested.contains(" console=ttyS0"));

    // Both images refuse unsigned modules, which is what replaced locking
    // module loading after boot (§12, Q-064), and carry every other word that
    // hardens the kernel. A test image that did not would be a test of a
    // different machine.
    for image in [&shipped, &tested] {
        let words: Vec<&str> = image.split(' ').collect();
        assert!(words.contains(&"lockdown=integrity"), "{image}");
        assert!(words.contains(&"module.sig_enforce=1"), "{image}");
        for word in atomos_config::expectations::KERNEL_COMMAND_LINE {
            assert!(words.contains(word), "{word} is missing: {image}");
        }
    }
    assert!(
        tested.contains("forward_to_console"),
        "a service that failed says why in the journal, which a harness cannot log in to read"
    );
    // And a test boot that fails before the root is up opens the rescue shell
    // (Q-094); a shipped one only when somebody signs that into it.
    assert!(tested.contains(" atomos.rescue"), "{tested}");
    assert!(!shipped.contains("atomos.rescue"), "{shipped}");

    // A virtual machine's image has its console on the screen and the serial
    // line; its test image has the one a test reads, as every test image has.
    let virtual_machine = uki(&image, b"x", true).expect("an image");
    assert!(cmdline(&virtual_machine).contains("console=tty0"));
    assert_eq!(
        cmdline(
            &deliver::tested(&virtual_machine, b"a daemon", deliver::TestParts::default())
                .expect("a test image")
        ),
        tested
    );
}

#[test]
fn a_test_image_carries_what_the_shipped_one_does_and_its_root_unchanged() {
    // What is tested is what ships (Q-184): every section of the image a test
    // boots is the shipped image's, byte for byte, but the command line and
    // the initrd -- and the initrd is the shipped one, with a test's parts
    // after it in an archive of their own, which the kernel unpacks beside it.
    let image = bootable(CAPABLE);
    for virtual_machine in [false, true] {
        let shipped = uki(&image, b"the root filesystem", virtual_machine).expect("an image");
        let tested = deliver::tested(&shipped, b"a daemon", deliver::TestParts::default())
            .expect("a test image");
        for section in Section::ALL {
            if matches!(section, Section::Cmdline | Section::Initrd) {
                continue;
            }
            assert_eq!(
                carried(&tested, section).expect("carried"),
                carried(&shipped, section).expect("carried"),
                "{}, a virtual machine: {virtual_machine}",
                section.word()
            );
        }
        let (alone, laid) = (
            carried(&shipped, Section::Initrd).expect("an initrd"),
            carried(&tested, Section::Initrd).expect("an initrd"),
        );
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
        assert!(after.contains(&format!(
            "{}/usr/lib/atomos/atomos-testd",
            deliver::TEST_LAYER
        )));
        // With what the shipped image says of itself, for the daemon to ask.
        assert!(after.contains("the claims\n"), "{after}");
        assert!(after.contains("TRAILER!!!"));
        // Made again, the same bytes (§13): a test image is kept in the cache
        // by the digest of the one it was made from.
        assert_eq!(
            atomos_engine::keys::digest(
                &deliver::tested(&shipped, b"a daemon", deliver::TestParts::default())
                    .expect("again")
            ),
            atomos_engine::keys::digest(&tested)
        );
    }
    // What is no UKI is refused, not fitted.
    assert!(deliver::tested(b"#!/bin/sh", b"a daemon", deliver::TestParts::default()).is_err());
}

#[test]
fn a_domain_kept_over_https_is_told_the_world_s_provider_in_a_test_alone() {
    // Q-135, Q-169: where the machine asks its domain's provider over HTTPS
    // -- dyndns2's update, or the address from `address_from` -- the program
    // is told the authority that certifies the provider the world stands
    // for, in the test's layer; a DNS UPDATE is believed by its signature,
    // and is told nothing.
    let image = bootable(CAPABLE);
    let layer = |world: &str| {
        let shipped = uki_of(&image, b"the root", true, world).expect("an image");
        let tested = deliver::tested(&shipped, b"a daemon", deliver::TestParts::default())
            .expect("a test image");
        let alone = carried(&shipped, Section::Initrd).expect("an initrd").len();
        String::from_utf8_lossy(&carried(&tested, Section::Initrd).expect("an initrd")[alone..])
            .into_owned()
    };
    let told = [
        "etc/systemd/system/atomos-dyndns.service.d/95-atomos-test-world.conf",
        "Environment=SSL_CERT_DIR=/etc/ssl/certs:/usr/lib/atomos/test-world\n",
        "usr/lib/atomos/test-world/authority.pem",
    ];
    for world in [
        "dyndns\tdyndns2\thttps://dyndns.example.net/nic/update\toffice.example.com\toffice\t\
         dyndns\t-\n",
        "dyndns\trfc2136\tns1.example.net\toffice.example.com\tkey\ttsig\t\
         https://checkip.example.net\n",
    ] {
        let asking = layer(world);
        for said in told {
            assert!(asking.contains(said), "{said} for {world:?}");
        }
    }
    let signed = layer("dyndns\trfc2136\tns1.example.net\toffice.example.com\tkey\ttsig\t-\n");
    assert!(!signed.contains("atomos-dyndns.service.d"), "{signed}");
    assert!(!signed.contains("test-world/authority.pem"), "{signed}");
}

#[test]
fn a_page_the_project_asks_is_trusted_from_the_world_in_a_test_alone() {
    // M1.7: where a claim asks a page the project's tests name, which the
    // world serves in a test, the daemon is told the authority the world is
    // certified by, beside the machine's own; with no page, nothing.
    let image = bootable(CAPABLE);
    let layer = |world: &str| {
        let shipped = uki_of(&image, b"the root", true, world).expect("an image");
        let tested = deliver::tested(&shipped, b"a daemon", deliver::TestParts::default())
            .expect("a test image");
        let alone = carried(&shipped, Section::Initrd).expect("an initrd").len();
        String::from_utf8_lossy(&carried(&tested, Section::Initrd).expect("an initrd")[alone..])
            .into_owned()
    };
    let asking = layer("page\tstatus.example.net\t443\t/health\t200\tall well\n");
    for said in [
        "etc/systemd/system/atomos-testd.service.d/95-atomos-test-world.conf",
        "the world that serves the pages the claims ask",
        "Environment=SSL_CERT_DIR=/etc/ssl/certs:/usr/lib/atomos/test-world\n",
        "usr/lib/atomos/test-world/authority.pem",
    ] {
        assert!(asking.contains(said), "{said}");
    }
    assert!(
        !asking.contains("atomos-dyndns.service.d"),
        "nothing of the domain's"
    );
    let unasked = layer("clock\tptbtime1.ptb.de\n");
    assert!(!unasked.contains("atomos-testd.service.d"), "{unasked}");
    assert!(!unasked.contains("test-world/authority.pem"), "{unasked}");
}

#[test]
fn a_network_of_its_own_gets_the_test_s_own_device_in_a_test_alone() {
    // Q-251: where the build set an address aside on a network of the
    // machine's own WireGuard makes, the test's layer lists the test's own
    // device there -- its public half, the same at every run -- for the
    // daemon to keep in the tunnel; a network with no room for one, nothing.
    let image = bootable(CAPABLE);
    let layer = |world: &str| {
        let shipped = uki_of(&image, b"the root", true, world).expect("an image");
        let tested = deliver::tested(&shipped, b"a daemon", deliver::TestParts::default())
            .expect("a test image");
        let alone = carried(&shipped, Section::Initrd).expect("an initrd").len();
        String::from_utf8_lossy(&carried(&tested, Section::Initrd).expect("an initrd")[alone..])
            .into_owned()
    };
    let public = atomos_engine::material::WireGuardPair::the_tests("vpn")
        .expect("a pair")
        .public()
        .to_owned();
    let listed = layer("tunnel\tvpn\t10.99.0.1/24\t51820\t10.99.0.254\n");
    assert!(listed.contains("usr/lib/atomos/test-devices"), "where");
    assert!(
        listed.contains(&format!("vpn\t{public}\t10.99.0.254\n")),
        "what"
    );
    let full = layer("tunnel\tvpn\t10.99.0.1/30\t51820\t-\n");
    assert!(!full.contains("test-devices"), "no room, no device");
}

/// Two WLANs a machine joins, as a test stands for their access points.
const AIRED: [deliver::Aired<'static>; 2] = [
    deliver::Aired {
        network: "shop",
        port: Some("3c:22:fb:5a:10:01"),
        ssid: "Shop\tFloor",
        passphrase: "the floor's own",
        wire: "52:54:00:a2:00:00",
    },
    deliver::Aired {
        network: "store",
        port: None,
        ssid: "Store",
        passphrase: "twelve chars",
        wire: "52:54:00:a2:00:01",
    },
];

/// The test's archive of an image that joins the WLANs `aired` names.
fn aired_layer(aired: &[deliver::Aired<'_>]) -> Vec<u8> {
    let shipped = uki(&bootable(CAPABLE), b"the root", true).expect("an image");
    let tested = deliver::tested(
        &shipped,
        b"a daemon",
        deliver::TestParts {
            shadow: None,
            breaking: false,
            short: false,
            aired,
        },
    )
    .expect("a test image");
    let alone = carried(&shipped, Section::Initrd).expect("an initrd").len();
    carried(&tested, Section::Initrd).expect("an initrd")[alone..].to_vec()
}

/// The file at `path` of the test's archive whose entries are `entries`.
fn laid_at(entries: &[(String, Vec<u8>)], path: &str) -> String {
    let name = format!("{}{path}", deliver::TEST_LAYER);
    entries
        .iter()
        .find(|(entry, _)| *entry == name)
        .map_or_else(
            || panic!("no {path} in the test's layer"),
            |(_, content)| String::from_utf8_lossy(content).into_owned(),
        )
}

#[test]
fn an_update_is_taken_from_a_medium_in_a_test_alone_where_it_hands_one() {
    // Decision 0061: no image that ships takes an update from a medium, as
    // nothing checks a version's signature yet (Q-406); a test image the
    // test hands one mounts it where an administrator would put the files,
    // and applies them once it is there.
    let shipped = uki(&bootable(CAPABLE), b"the root", true).expect("an image");
    let layer = |update| {
        let parts = deliver::TestParts::default();
        let tested = if update {
            deliver::tested_handed_an_update(&shipped, b"a daemon", parts)
        } else {
            deliver::tested(&shipped, b"a daemon", parts)
        }
        .expect("a test image");
        let alone = carried(&shipped, Section::Initrd).expect("an initrd").len();
        entries_of(&carried(&tested, Section::Initrd).expect("an initrd")[alone..])
    };
    let handed = layer(true);
    let mount = laid_at(&handed, "/etc/systemd/system/var-lib-atomos-update.mount");
    assert!(
        mount.contains(&format!("\nWhere={}\n", deliver::UPDATE_FROM)),
        "{mount}"
    );
    assert!(
        mount.contains(&format!(
            "\nWhat=/dev/disk/by-partlabel/{}\n",
            deliver::UPDATE_MEDIUM
        )),
        "{mount}"
    );
    assert!(
        laid_at(
            &handed,
            "/etc/systemd/system/atomos-update.service.d/atomos-test.conf"
        )
        .contains("After=var-lib-atomos-update.mount")
    );
    let named = |entries: &[(String, Vec<u8>)]| {
        entries
            .iter()
            .filter(|(name, _)| name.contains("atomos-update"))
            .count()
    };
    // The mount, the links to it and from it, and the order: with the
    // directories they are in.
    assert_eq!(named(&handed), 6);
    assert_eq!(named(&layer(false)), 0, "no medium where none is handed");
}

#[test]
fn a_wlan_gets_simulated_radios_in_a_test_alone_the_machine_s_bound_as_it_ships() {
    // Two of the kernel's simulated radios a network, sharing one air: the
    // machine's named for its network and given the address it is bound to,
    // ahead of the image's own file for the card it stands for.
    let entries = entries_of(&aired_layer(&AIRED));
    assert!(
        laid_at(&entries, "/etc/modules-load.d/atomos-test-radios.conf")
            .ends_with("\nmac80211_hwsim\n")
    );
    assert!(
        laid_at(&entries, "/etc/modprobe.d/atomos-test-radios.conf")
            .ends_with("\noptions mac80211_hwsim radios=4\n")
    );
    let bound = laid_at(&entries, "/etc/systemd/network/05-atomos-test-radio-0.link");
    for line in [
        "[Match]\nMACAddress=02:00:00:00:00:00\n",
        "[Link]\nName=shop\n",
        "MACAddressPolicy=none\nMACAddress=3c:22:fb:5a:10:01\n",
    ] {
        assert!(bound.contains(line), "{line:?} in:\n{bound}");
    }
    let named = laid_at(&entries, "/etc/systemd/network/05-atomos-test-radio-1.link");
    assert!(named.contains("MACAddress=02:00:00:00:01:00\n"), "{named}");
    assert!(named.contains("Name=store\n"), "{named}");
    assert_eq!(
        named.matches("MACAddress=").count(),
        1,
        "only named: {named}"
    );

    // An image that joins no WLAN is given no radio.
    let none = String::from_utf8_lossy(&aired_layer(&[])).into_owned();
    assert!(!none.contains("radio"), "{none}");
}

#[test]
fn the_access_points_are_listed_for_root_alone_and_stood_up_before_networkmanager() {
    // The list the daemon stands the access points up from -- each bridged
    // to the card of its wire -- escaped as the world is, and root's alone,
    // because it holds the passphrases; and the unit that has it do so
    // before NetworkManager looks for them.
    let laid = aired_layer(&AIRED);
    let entries = entries_of(&laid);
    assert_eq!(
        laid_at(&entries, "/usr/lib/atomos/test-radios"),
        "shop\tShop\\tFloor\tthe floor's own\t52:54:00:a2:00:00\n\
         store\tStore\ttwelve chars\t52:54:00:a2:00:01\n"
    );
    let path = format!("{}/usr/lib/atomos/test-radios\0", deliver::TEST_LAYER);
    let at = laid
        .windows(path.len())
        .position(|window| window == path.as_bytes())
        .expect("the list");
    let mode = u32::from_str_radix(
        std::str::from_utf8(&laid[at - 110 + 14..at - 110 + 22]).expect("hex"),
        16,
    )
    .expect("a mode");
    assert_eq!(mode, 0o100_600, "root's alone");
    // And the passphrases in that file and nowhere else.
    for (name, content) in &entries {
        if name.ends_with("/usr/lib/atomos/test-radios") {
            continue;
        }
        for secret in ["the floor's own", "twelve chars"] {
            assert!(
                !String::from_utf8_lossy(content).contains(secret),
                "{secret:?} in {name}"
            );
        }
    }
    let unit = laid_at(&entries, "/etc/systemd/system/atomos-test-radios.service");
    assert!(
        unit.contains(" air /usr/lib/atomos/test-radios\n"),
        "{unit}"
    );
    assert!(unit.contains("Before=NetworkManager.service"), "{unit}");
    assert!(
        entries.iter().any(|(name, _)| name
            .ends_with("/etc/systemd/system/multi-user.target.wants/atomos-test-radios.service")),
        "the unit is started"
    );
}

#[test]
fn the_test_s_radios_are_told_apart_as_the_kernel_numbers_them() {
    assert_eq!(deliver::simulated_radio(0), "02:00:00:00:00:00");
    assert_eq!(deliver::simulated_radio(1), "02:00:00:00:01:00");
    assert_eq!(deliver::simulated_radio(300), "02:00:00:01:2c:00");
}

#[test]
fn a_shadow_vault_is_laid_over_the_one_the_image_carries_and_is_root_s_alone() {
    // Q-170: the test opens the operator's vault under a passphrase of its
    // own, laid where the image carries the vault, as the image's is: 0600.
    let image = bootable(CAPABLE);
    let shipped = uki(&image, b"the root", true).expect("an image");
    let path = format!(
        "{}{}",
        deliver::TEST_LAYER,
        atomos_config::schema::vault::CARRIED
    );
    let after = |shadow: Option<&str>| {
        let tested = deliver::tested(
            &shipped,
            b"a daemon",
            deliver::TestParts {
                shadow,
                breaking: false,
                short: false,
                aired: &[],
            },
        )
        .expect("a test image");
        let alone = carried(&shipped, Section::Initrd).expect("an initrd").len();
        carried(&tested, Section::Initrd).expect("an initrd")[alone..].to_vec()
    };
    let laid = after(Some("atomos vault\nthe shadow\n"));
    let named = laid
        .windows(path.len() + 1)
        .position(|window| window == format!("{path}\0").as_bytes())
        .expect("the shadow, where the image carries its vault");
    let header = &laid[named - 110..named];
    assert_eq!(&header[..6], b"070701");
    let mode = u32::from_str_radix(std::str::from_utf8(&header[14..22]).expect("hex"), 16)
        .expect("a mode");
    assert_eq!(mode, 0o100_600, "root's alone");
    assert!(
        laid.windows(b"the shadow".len())
            .any(|window| window == b"the shadow")
    );
    assert!(
        !after(None)
            .windows(path.len())
            .any(|window| window == path.as_bytes()),
        "no vault laid over where there is no shadow"
    );
}

#[test]
fn a_test_image_that_breaks_what_it_asked_says_so_and_carries_how() {
    // Q-230: `atomos.break` before the test fitting, which a test image's
    // command line still ends with; and the breakers the image carries, where
    // the daemon reads them.
    let image = bootable(CAPABLE);
    let shipped = uki(&image, b"x", false).expect("an image");
    let breaking = deliver::tested(
        &shipped,
        b"a daemon",
        deliver::TestParts {
            shadow: None,
            breaking: true,
            short: false,
            aired: &[],
        },
    )
    .expect("a test image");
    let cmdline =
        std::str::from_utf8(carried(&breaking, Section::Cmdline).expect("a command line"))
            .expect("text")
            .to_owned();
    assert!(cmdline.contains(" atomos.break console=ttyS0"), "{cmdline}");
    assert!(deliver::fitted_for_a_test(&cmdline));
    let alone = carried(&shipped, Section::Initrd).expect("an initrd").len();
    let after =
        String::from_utf8_lossy(&carried(&breaking, Section::Initrd).expect("an initrd")[alone..])
            .into_owned();
    assert!(
        after.contains("atomos/test/usr/lib/atomos/breakers"),
        "{after:.300}"
    );
    assert!(after.contains("the breakers\n"));
    // Without it asked for: no breaking.
    let asking = deliver::tested(&shipped, b"a daemon", deliver::TestParts::default())
        .expect("a test image");
    assert!(
        !String::from_utf8_lossy(carried(&asking, Section::Cmdline).expect("a command line"))
            .contains("atomos.break")
    );
    // The long run's short periods (Q-266): the word only where asked for.
    let short = deliver::tested(
        &shipped,
        b"a daemon",
        deliver::TestParts {
            short: true,
            ..deliver::TestParts::default()
        },
    )
    .expect("a test image");
    let said = |image: &[u8]| {
        String::from_utf8_lossy(carried(image, Section::Cmdline).expect("a command line"))
            .into_owned()
    };
    assert!(
        said(&short).contains(deliver::SHORT_PERIODS),
        "{}",
        said(&short)
    );
    assert!(!said(&asking).contains("ATOMOS_PERIODS"));
}

#[test]
fn an_image_built_before_claims_carried_breakers_is_tested_all_the_same() {
    // One without `.breaks`, as images were made before: a test image is made
    // from it, with none either -- the same sections, laid out alike.
    let (mut image, open) = atomos_image::uki::open(
        &common::stub(),
        &[
            atomos_image::uki::Payload {
                section: Section::OsRelease,
                data: b"ID=atomos\n",
            },
            atomos_image::uki::Payload {
                section: Section::Cmdline,
                data: b"atomos.upper_size=50%",
            },
            atomos_image::uki::Payload {
                section: Section::Uname,
                data: VERSION.as_bytes(),
            },
            atomos_image::uki::Payload {
                section: Section::Claims,
                data: b"the claims\n",
            },
            atomos_image::uki::Payload {
                section: Section::Networks,
                data: b"",
            },
            atomos_image::uki::Payload {
                section: Section::World,
                data: b"",
            },
            atomos_image::uki::Payload {
                section: Section::Linux,
                data: b"a kernel",
            },
        ],
        Section::Initrd,
    )
    .expect("opened");
    image.extend_from_slice(b"an initrd");
    let older = open.close(image).expect("an image");
    assert!(
        carried(&older, Section::Breakers).is_err(),
        "none, as it was made"
    );
    let tested = deliver::tested(&older, b"a daemon", deliver::TestParts::default())
        .expect("a test image all the same");
    assert!(carried(&tested, Section::Breakers).is_err());
    assert_eq!(
        carried(&tested, Section::Claims).expect("its claims"),
        b"the claims\n"
    );
}

#[test]
fn a_test_image_is_told_apart_by_the_command_line_it_carries() {
    // What `atomos test` asks of an image it is handed, to know whether a
    // daemon in it will answer: nothing but what the UKI carries.
    let image = bootable(CAPABLE);
    let fitted = |uki: &[u8]| {
        deliver::fitted_for_a_test(
            std::str::from_utf8(carried(uki, Section::Cmdline).expect("a command line"))
                .expect("text"),
        )
    };
    for virtual_machine in [false, true] {
        let shipped = uki(&image, b"x", virtual_machine).expect("an image");
        assert!(!fitted(&shipped), "a virtual machine: {virtual_machine}");
        let tested = deliver::tested(&shipped, b"a daemon", deliver::TestParts::default())
            .expect("a test image");
        assert!(fitted(&tested), "a virtual machine: {virtual_machine}");
    }
}

#[test]
fn the_rescue_shell_is_where_the_init_looks_for_one() {
    let image = uki(&bootable(CAPABLE), b"x", false).expect("an image");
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
    let Err(error) = deliver::ingredients(&image, &kernel(), &common::init()) else {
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
    let Err(error) = deliver::ingredients(&image, &kernel(), &common::init()) else {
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
    let Err(error) = deliver::ingredients(&image, &kernel(), &common::init()) else {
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

    let Err(error) = deliver::ingredients(&image, &kernel(), &common::init()) else {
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

    uki(&image, b"x", false).expect("nothing to carry, and fine");
}

#[test]
fn an_image_missing_the_stub_says_which_file_and_what_installs_it() {
    let mut image = bootable(CAPABLE);
    image
        .remove("/usr/lib/systemd/boot/efi/linuxx64.efi.stub")
        .expect("taking it out");

    let Err(error) = deliver::ingredients(&image, &kernel(), &common::init()) else {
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

    let Err(error) = deliver::ingredients(&image, &kernel(), &common::init()) else {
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

    let Err(error) = deliver::ingredients(&image, &kernel(), &common::init()) else {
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

    let Err(error) = deliver::ingredients(&image, &kernel(), &common::init()) else {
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
    let error =
        deliver::ingredients(&image, &kernel(), &common::init()).expect_err("no Intel microcode");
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

    // And a machine in a rack does not get one it never asked for.
    let real = String::from_utf8_lossy(&uki(&image, b"x", false).expect("an image")).into_owned();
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
    let verity = held(b"a root").verity.cmdline();
    let uki = deliver::bootable(
        ingredients,
        &kernel(),
        &program,
        None,
        (false, deliver::Root::Slot(&verity)),
        deliver::Testable {
            claims: "",
            networks: "",
            world: "",
            breakers: "",
        },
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

#[test]
fn the_long_run_s_short_periods_are_the_keyring_s_word() {
    // Q-266: the word the test fitting writes on the command line is the one
    // the keyring reads its short periods by.
    assert_eq!(
        deliver::SHORT_PERIODS.trim_start(),
        atomos_keyring::periods::SHORT_WORD
    );
}

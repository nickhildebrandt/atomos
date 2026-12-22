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
const CAPABLE: &str = "CONFIG_SQUASHFS=m\n\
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
    uki_seen(image, squashfs, (virtual_machine, false), world)
}

/// The same, for a machine with a screen a session draws on where `screen`
/// says so.
fn uki_seen(
    image: &Rootfs,
    squashfs: &[u8],
    (virtual_machine, screen): (bool, bool),
    world: &str,
) -> Result<Vec<u8>, deliver::Error> {
    let named = held(squashfs).verity.cmdline();
    let ingredients = deliver::ingredients(image, &kernel(), &common::init(), true)?;
    deliver::bootable(
        ingredients,
        &kernel(),
        &common::init(),
        Some(b"a rescue shell"),
        deliver::Booted {
            virtual_machine,
            screen,
            verity: named.as_str(),
        },
        deliver::Testable {
            claims: "the claims\n",
            networks: "the networks\n",
            world,
            breakers: "the breakers\n",
        },
        common::policy_key(),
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
    let tested = deliver::tested(
        &shipped,
        &deliver::Daemon::alone(b"a daemon"),
        deliver::TestParts::default(),
    )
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
/// two drivers and an os-release.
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
fn a_test_image_is_the_shipped_image_with_a_serial_line() {
    let image = bootable(CAPABLE);
    let shipped = uki(&image, b"x", false).expect("an image");
    let tested = deliver::tested(
        &shipped,
        &deliver::Daemon::alone(b"a daemon"),
        deliver::TestParts::default(),
    )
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
        // A kernel that panics writes its record to the firmware's store,
        // the one backend pstore takes (decision 0250): the shipped image
        // and the one tested alike.
        assert!(
            words.contains(&"pstore.backend=efi_pstore"),
            "the crash store is missing: {image}"
        );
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
            &deliver::tested(
                &virtual_machine,
                &deliver::Daemon::alone(b"a daemon"),
                deliver::TestParts::default()
            )
            .expect("a test image")
        ),
        tested
    );
}

#[test]
fn a_machine_with_a_screen_keeps_the_firmware_s_logo_by_its_command_line() {
    // Decision 0269: a desktop's line maps no virtual console to a
    // framebuffer, so that the firmware's logo stays on the screen until the
    // compositor takes it; a machine with no session on a screen keeps its
    // consoles, as a rack's or a router's must for its operator.
    let image = bootable(CAPABLE);
    let words = |screen: bool| {
        let uki = uki_seen(&image, b"x", (false, screen), "the world\n").expect("an image");
        let line = String::from_utf8(
            carried(&uki, Section::Cmdline)
                .expect("a command line")
                .to_vec(),
        )
        .expect("text");
        line.split(' ').map(str::to_owned).collect::<Vec<_>>()
    };
    let (seen, unseen) = (words(true), words(false));
    for word in atomos_config::expectations::SCREEN_COMMAND_LINE {
        assert!(seen.iter().any(|said| said == word), "{word}: {seen:?}");
        assert!(
            !unseen.iter().any(|said| said == word),
            "{word}: {unseen:?}"
        );
    }
    assert_eq!(
        seen.len(),
        unseen.len() + atomos_config::expectations::SCREEN_COMMAND_LINE.len(),
        "nothing else differs"
    );
}

#[test]
fn a_test_image_is_given_a_policy_of_a_key_of_the_run_s_own() {
    // Decision 0065: a test image carries no policy of the machine's key, and
    // one that boots the TPM path is given one of a key of the run's own --
    // every section but the policy's the test image's, byte for byte, the
    // key's public half in `.pcrpkey` and PCR 11 as the stub will measure the
    // image, signed with it, in `.pcrsig`.
    let image = bootable(CAPABLE);
    let shipped = uki(&image, b"the root filesystem", true).expect("an image");
    let tested = deliver::tested(
        &shipped,
        &deliver::Daemon::alone(b"a daemon"),
        deliver::TestParts::default(),
    )
    .expect("a test image");
    let run = atomos_engine::pcr_policy::PolicyKey::generate().expect("a key of the run's own");
    let given = deliver::with_policy(&tested, &run).expect("given a policy");
    for section in Section::ALL {
        match section {
            Section::PcrPublicKey => assert_eq!(
                carried(&given, section).expect("carried"),
                run.public_pem().expect("its public half").as_slice()
            ),
            Section::PcrSignature => assert_eq!(
                carried(&given, section).expect("carried"),
                run.signed(&given).expect("signed").as_slice(),
                "the signature of the image as it is laid out with it"
            ),
            _ => assert_eq!(
                carried(&given, section).expect("carried"),
                carried(&tested, section).expect("carried"),
                "{}",
                section.word()
            ),
        }
    }
    // Not the machine's key: what the build signed opens nothing a test
    // seals, and the other way round.
    assert_ne!(
        carried(&given, Section::PcrPublicKey).expect("carried"),
        carried(&shipped, Section::PcrPublicKey).expect("carried")
    );
    // Given again, the same bytes (§13); and given to an image that has one
    // already, the same image.
    assert_eq!(deliver::with_policy(&tested, &run).expect("again"), given);
    assert_eq!(deliver::with_policy(&given, &run).expect("again"), given);
    // What is no UKI is refused; and so is one without a section every image
    // of this atomos carries.
    assert!(matches!(
        deliver::with_policy(b"#!/bin/sh", &run),
        Err(deliver::Error::Uki(_))
    ));
    // An image without its claims: a UKI, but none a test made.
    let stub = atomos_image::uki::stub_of(&tested).expect("its stub");
    let kept: Vec<atomos_image::uki::Payload<'_>> = [Section::OsRelease, Section::Linux]
        .into_iter()
        .map(|section| atomos_image::uki::Payload {
            section,
            data: carried(&tested, section).expect("carried"),
        })
        .collect();
    let (mut partial, open) =
        atomos_image::uki::open(&stub, &kept, Section::Initrd, &[]).expect("laid out");
    partial.extend_from_slice(carried(&tested, Section::Initrd).expect("carried"));
    let partial = open.close(partial).expect("closed");
    assert!(matches!(
        deliver::with_policy(&partial, &run),
        Err(deliver::Error::Unbuilt(_))
    ));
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
        let tested = deliver::tested(
            &shipped,
            &deliver::Daemon::alone(b"a daemon"),
            deliver::TestParts::default(),
        )
        .expect("a test image");
        for section in Section::ALL {
            if matches!(section, Section::Cmdline | Section::Initrd) {
                continue;
            }
            // But for its signed PCR policy, which a test image never carries:
            // what a test makes is signed with no key of the machine's
            // (decision 0065), as it is signed with no db key of its.
            if matches!(section, Section::PcrPublicKey | Section::PcrSignature) {
                assert!(carried(&shipped, section).is_ok(), "{}", section.word());
                assert!(
                    matches!(
                        carried(&tested, section),
                        Err(atomos_image::uki::Error::Missing(_))
                    ),
                    "{}",
                    section.word()
                );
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
                &deliver::tested(
                    &shipped,
                    &deliver::Daemon::alone(b"a daemon"),
                    deliver::TestParts::default()
                )
                .expect("again")
            ),
            atomos_engine::keys::digest(&tested)
        );
    }
    // What is no UKI is refused, not fitted.
    assert!(
        deliver::tested(
            b"#!/bin/sh",
            &deliver::Daemon::alone(b"a daemon"),
            deliver::TestParts::default()
        )
        .is_err()
    );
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
        let tested = deliver::tested(
            &shipped,
            &deliver::Daemon::alone(b"a daemon"),
            deliver::TestParts::default(),
        )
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
        let tested = deliver::tested(
            &shipped,
            &deliver::Daemon::alone(b"a daemon"),
            deliver::TestParts::default(),
        )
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
fn the_threat_feeds_are_trusted_from_the_world_in_a_test_alone() {
    // Decision 0089: the world serves the DNS threat feeds in a test, and
    // the fetcher is told the authority it is certified by; a machine that
    // fetches none is told nothing.
    let image = bootable(CAPABLE);
    let layer = |world: &str| {
        let shipped = uki_of(&image, b"the root", true, world).expect("an image");
        let tested = deliver::tested(
            &shipped,
            &deliver::Daemon::alone(b"a daemon"),
            deliver::TestParts::default(),
        )
        .expect("a test image");
        let alone = carried(&shipped, Section::Initrd).expect("an initrd").len();
        String::from_utf8_lossy(&carried(&tested, Section::Initrd).expect("an initrd")[alone..])
            .into_owned()
    };
    let fetching = layer("feed\tfeodo\t-\n");
    for said in [
        "etc/systemd/system/atomos-feeds.service.d/95-atomos-test-world.conf",
        "the world that serves the DNS threat feeds",
        "Environment=SSL_CERT_DIR=/etc/ssl/certs:/usr/lib/atomos/test-world\n",
        "usr/lib/atomos/test-world/authority.pem",
    ] {
        assert!(fetching.contains(said), "{said}");
    }
    assert!(!fetching.contains("atomos-testd.service.d"), "no page");
    let unfetched = layer("clock\tptbtime1.ptb.de\n");
    assert!(!unfetched.contains("atomos-feeds.service.d"), "{unfetched}");
}

#[test]
fn the_receiver_of_the_journal_is_trusted_from_the_world_in_a_test_alone() {
    // Roadmap M7.5: a test stands the receiver the machine ships its journal
    // to, certified by the world's authority, which the shipper is told; a
    // machine that ships nothing is told nothing.
    let image = bootable(CAPABLE);
    let layer = |world: &str| {
        let shipped = uki_of(&image, b"the root", true, world).expect("an image");
        let tested = deliver::tested(
            &shipped,
            &deliver::Daemon::alone(b"a daemon"),
            deliver::TestParts::default(),
        )
        .expect("a test image");
        let alone = carried(&shipped, Section::Initrd).expect("an initrd").len();
        String::from_utf8_lossy(&carried(&tested, Section::Initrd).expect("an initrd")[alone..])
            .into_owned()
    };
    let shipping = layer("telemetry\thttps://10.0.2.2:4318\n");
    for said in [
        "etc/systemd/system/atomos-node-journal.service.d/95-atomos-test-world.conf",
        "the receiver the journal is shipped to",
        "Environment=SSL_CERT_DIR=/etc/ssl/certs:/usr/lib/atomos/test-world\n",
        "usr/lib/atomos/test-world/authority.pem",
    ] {
        assert!(shipping.contains(said), "{said}");
    }
    assert!(!shipping.contains("atomos-testd.service.d"), "no page");
    let unshipped = layer("clock\tptbtime1.ptb.de\n");
    assert!(
        !unshipped.contains("atomos-node-journal.service.d"),
        "{unshipped}"
    );
}

#[test]
fn a_resolver_asked_over_tls_is_trusted_from_the_world_in_a_test_alone() {
    // RFC 7858: where the machine asks the world's resolvers over TLS, its
    // Unbound is told the authority they are certified by, beside the
    // bundle the image names, and so is the daemon, whose claim asks one
    // with dig; in the clear, the world's key alone.
    let image = bootable(CAPABLE);
    let layer = |world: &str| {
        let shipped = uki_of(&image, b"the root", true, world).expect("an image");
        let tested = deliver::tested(
            &shipped,
            &deliver::Daemon::alone(b"a daemon"),
            deliver::TestParts::default(),
        )
        .expect("a test image");
        let alone = carried(&shipped, Section::Initrd).expect("an initrd").len();
        String::from_utf8_lossy(&carried(&tested, Section::Initrd).expect("an initrd")[alone..])
            .into_owned()
    };
    let over_tls = layer("resolver\t9.9.9.9\tdns.quad9.net\n");
    for said in [
        "etc/unbound/atomos.d/90-atomos-test-world.conf",
        "trust-anchor: \". DS 24709 15 2 ",
        "    tls-system-cert: yes\n",
        "etc/systemd/system/unbound.service.d/95-atomos-test-world.conf",
        "the authority each resolver of the world's it asks over TLS is certified by",
        "etc/systemd/system/atomos-testd.service.d/95-atomos-test-world.conf",
        "the authority each resolver of the world's a claim asks over TLS is certified by",
        "Environment=SSL_CERT_DIR=/etc/ssl/certs:/usr/lib/atomos/test-world\n",
        "usr/lib/atomos/test-world/authority.pem",
    ] {
        assert!(over_tls.contains(said), "{said}");
    }
    // The image that ships carries none of it, whatever its world.
    let shipped = uki_of(
        &image,
        b"the root",
        true,
        "resolver\t9.9.9.9\tdns.quad9.net\n",
    )
    .expect("an image");
    let own = String::from_utf8_lossy(carried(&shipped, Section::Initrd).expect("an initrd"))
        .into_owned();
    for unsaid in ["tls-system-cert", "unbound.service.d/95-atomos-test-world"] {
        assert!(!own.contains(unsaid), "shipped: {unsaid}");
    }
    let clear = layer("resolver\t192.0.2.53\t-\n");
    assert!(
        clear.contains("trust-anchor: "),
        "the world's key all the same"
    );
    for unsaid in [
        "tls-system-cert",
        "unbound.service.d",
        "atomos-testd.service.d",
        "test-world/authority.pem",
    ] {
        assert!(!clear.contains(unsaid), "{unsaid}");
    }
    // And the files themselves, a path and what it holds, as the layer
    // lays them.
    let files = deliver::trusting_the_world("resolver\t9.9.9.9\tdns.quad9.net\n")
        .expect("the world's authority");
    let resolver = files
        .iter()
        .find(|(path, _)| path == "/etc/unbound/atomos.d/90-atomos-test-world.conf")
        .map(|(_, content)| content.as_str())
        .expect("the resolver's fragment");
    assert!(
        resolver.starts_with("# Written by atomos for a test: the key of the world")
            && resolver.contains("server:\n    trust-anchor: ")
            && resolver.ends_with("    tls-system-cert: yes\n"),
        "{resolver}"
    );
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
        let tested = deliver::tested(
            &shipped,
            &deliver::Daemon::alone(b"a daemon"),
            deliver::TestParts::default(),
        )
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
        &deliver::Daemon::alone(b"a daemon"),
        deliver::TestParts {
            shadow: None,
            breaking: false,
            short: false,
            aired,
            setup: false,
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
fn a_machine_pushed_to_has_its_writers_say_what_they_do_on_the_console_in_a_test_alone() {
    // Decision 0098: in a test, each slot's writer says what it does on the
    // console too, which the harness reads -- and nothing else of the
    // updater's is laid; nothing at all where the test says nothing of
    // updates.
    let shipped = uki(&bootable(CAPABLE), b"the root", true).expect("an image");
    let layer = |update| {
        let parts = deliver::TestParts::default();
        let tested = if update {
            deliver::tested_pushed_to(&shipped, &deliver::Daemon::alone(b"a daemon"), parts)
        } else {
            deliver::tested(&shipped, &deliver::Daemon::alone(b"a daemon"), parts)
        }
        .expect("a test image");
        let alone = carried(&shipped, Section::Initrd).expect("an initrd").len();
        entries_of(&carried(&tested, Section::Initrd).expect("an initrd")[alone..])
    };
    let pushed = layer(true);
    for unit in [
        "atomos-update-push-a@.service",
        "atomos-update-push-b@.service",
    ] {
        assert!(
            laid_at(
                &pushed,
                &format!("/etc/systemd/system/{unit}.d/95-atomos-test.conf")
            )
            .ends_with("[Service]\nStandardError=journal+console\n"),
            "{unit}"
        );
    }
    let named = |entries: &[(String, Vec<u8>)]| {
        entries
            .iter()
            .filter(|(name, _)| {
                let name = std::path::Path::new(name);
                name.to_string_lossy().contains("atomos-update")
                    && name.extension().is_some_and(|ending| ending == "conf")
            })
            .count()
    };
    assert_eq!(named(&pushed), 2);
    assert_eq!(
        named(&layer(false)),
        0,
        "nothing where the test takes no update"
    );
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
fn every_service_of_root_s_the_test_lays_runs_in_a_pid_namespace_of_its_own_or_says_why_not() {
    // The claim `hardening:root_in_its_own_pids` walks /etc/systemd/system
    // on the running machine, where the test's layer is laid too: every
    // unit there that runs as root is the first of a PID namespace of its
    // own (§12b), or says why it needs the machine's -- as the claim reads
    // it, here, before a machine is booted to find out.
    let laid = aired_layer(&AIRED);
    let units = format!("{}/etc/systemd/system/", deliver::TEST_LAYER);
    let mut held = Vec::new();
    for (name, content) in entries_of(&laid) {
        let Some(unit) = name.strip_prefix(&units) else {
            continue;
        };
        // A unit of its own, not a link that starts one or a drop-in.
        if unit.contains('/') || !unit.ends_with(".service") {
            continue;
        }
        let text = String::from_utf8_lossy(&content).into_owned();
        let said = |directive: &str| {
            text.lines()
                .filter_map(|line| line.strip_prefix(directive)?.strip_prefix('='))
                .next_back()
                .map(str::trim)
        };
        if said("DynamicUser") == Some("yes")
            || !matches!(said("User"), None | Some("" | "root" | "0"))
        {
            continue;
        }
        assert!(
            said("PrivatePIDs") == Some("yes")
                || said(atomos_config::accounts::MACHINE_PIDS).is_some_and(|why| !why.is_empty()),
            "{unit} runs as root in the machine's PID namespace and says not why:\n{text}"
        );
        held.push(unit.to_owned());
    }
    held.sort();
    assert_eq!(held, ["atomos-test-radios.service", "atomos-testd.service"]);
}

#[test]
fn every_service_the_test_lays_runs_in_the_test_s_own_slice() {
    // The claims about the machine's own processes (`bpf-unheld`) pass over
    // the test's by where they run, never by a unit's name: every service
    // the test's layer brings is placed in the slice the daemon reads.
    let laid = aired_layer(&AIRED);
    let units = format!("{}/etc/systemd/system/", deliver::TEST_LAYER);
    let mut placed = Vec::new();
    for (name, content) in entries_of(&laid) {
        let Some(unit) = name.strip_prefix(&units) else {
            continue;
        };
        if unit.contains('/') || !unit.ends_with(".service") {
            continue;
        }
        let text = String::from_utf8_lossy(&content).into_owned();
        let slices: Vec<&str> = text
            .lines()
            .filter_map(|line| line.strip_prefix("Slice="))
            .collect();
        assert_eq!(slices, [atomos_test_world::TEST_SLICE], "{unit}:\n{text}");
        placed.push(unit.to_owned());
    }
    placed.sort();
    assert_eq!(
        placed,
        ["atomos-test-radios.service", "atomos-testd.service"]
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
            &deliver::Daemon::alone(b"a daemon"),
            deliver::TestParts {
                shadow,
                breaking: false,
                short: false,
                aired: &[],
                setup: false,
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
fn a_test_stands_in_for_setup_where_the_tpm_opens_the_vault_and_nowhere_else() {
    // Decision 0258: the stand-in seals the credential the test hands it as
    // atomos Setup stages it -- the image's signed policy for PCR 11, PCR 7
    // by its value -- where Setup puts it, and hands it on as atomos-init
    // hands a staged one on, before the unit that opens it, at the first
    // start alone; wanted where sysinit.target is.
    use atomos_config::schema::vault::{CREDENTIAL, HANDED, OPEN_UNIT, SEALED, SEALING, STAGED};
    let shipped = uki(&bootable(CAPABLE), b"the root", true).expect("an image");
    let layer = |setup| {
        let tested = deliver::tested(
            &shipped,
            &deliver::Daemon::alone(b"a daemon"),
            deliver::TestParts {
                setup,
                ..deliver::TestParts::default()
            },
        )
        .expect("a test image");
        let alone = carried(&shipped, Section::Initrd).expect("an initrd").len();
        entries_of(&carried(&tested, Section::Initrd).expect("an initrd")[alone..])
    };
    let standing = layer(true);
    let unit = laid_at(&standing, "/etc/systemd/system/atomos-test-setup.service");
    for line in [
        "DefaultDependencies=no".to_owned(),
        format!("Before={OPEN_UNIT} sysinit.target"),
        format!("ConditionPathExists=!{SEALED}"),
        // Started again once it staged the seal, as Setup's installation
        // ends, so that atomos-init hands it on (decision 0258).
        "SuccessAction=reboot".to_owned(),
        format!("ImportCredential={}", deliver::SETUP_CREDENTIAL),
        format!(
            "ExecStart=/usr/bin/systemd-creds encrypt --name={CREDENTIAL} \
             --with-key=tpm2-with-public-key --tpm2-public-key=/run/systemd/tpm2-pcr-public-key.pem \
             --tpm2-public-key-pcrs=11 --tpm2-pcrs=7 ${{CREDENTIALS_DIRECTORY}}/{} {SEALING}",
            deliver::SETUP_CREDENTIAL
        ),
        // Written under a name of its own, synced, and renamed, as Setup
        // writes it (decision 0258).
        format!("ExecStart=/usr/bin/sync -f {SEALING}"),
        format!("ExecStart=/usr/bin/mv -T {SEALING} {SEALED}"),
        format!("ExecStart=/usr/bin/sync -f {SEALED}"),
        format!("ExecStart=/bin/echo '{}'", deliver::SETUP_STAGED),
        // Root's, in a PID namespace of its own (hardening:root_in_its_own_pids).
        "PrivatePIDs=yes".to_owned(),
        "WantedBy=sysinit.target".to_owned(),
    ] {
        assert!(unit.contains(&format!("{line}\n")), "{line}\n{unit}");
    }
    // It hands nothing on itself and says nothing staged: atomos-init does,
    // as it does for what Setup staged; nor is it left active, which would
    // keep its success from starting the machine again.
    for unhanded in [HANDED, STAGED, "RemainAfterExit"] {
        assert!(!unit.contains(unhanded), "{unhanded}\n{unit}");
    }
    assert_eq!(
        laid_at(
            &standing,
            "/etc/systemd/system/sysinit.target.wants/atomos-test-setup.service"
        ),
        "/etc/systemd/system/atomos-test-setup.service"
    );
    assert!(
        layer(false)
            .iter()
            .all(|(entry, _)| !entry.contains("atomos-test-setup")),
        "no stand-in where the test says none"
    );
}

#[test]
fn the_stand_in_for_setup_leaves_a_test_s_files_root_s_alone_with_their_modes() {
    // Decision 0258 beside roadmap M3.151's security fix -- requirement: a
    // test image that stands in for atomos Setup still lays the files its
    // tests place below the daemon's directory, root's alone (0700), each
    // with the mode it declares, and lays nothing of its own there.
    // Technique: equivalence partitions of the stand-in (with, without) on
    // one daemon whose test places one file. Oracle: the test layer itself,
    // read as `cpio(5)` with each entry's mode.
    let shipped = uki(&bootable(CAPABLE), b"the root filesystem", true).expect("an image");
    let daemon = deliver::Daemon {
        program: b"a daemon",
        fixtures: vec![deliver::Fixture {
            to: "/srv/import/token",
            mode: 0o600,
            content: b"a secret",
        }],
    };
    let directory = format!("{}{}", deliver::TEST_LAYER, atomos_test_world::FIXTURES);
    for setup in [true, false] {
        let tested = deliver::tested(
            &shipped,
            &daemon,
            deliver::TestParts {
                setup,
                ..deliver::TestParts::default()
            },
        )
        .expect("a test image");
        let alone = carried(&shipped, Section::Initrd).expect("an initrd").len();
        let laid =
            moded_entries_of(&carried(&tested, Section::Initrd).expect("an initrd")[alone..]);
        assert!(
            laid.contains(&(directory.clone(), 0o040_700, Vec::new())),
            "{setup}: {directory} is no directory of root's alone"
        );
        let below: Vec<(&str, u32)> = laid
            .iter()
            .filter(|(name, _, _)| name.starts_with(&format!("{directory}/")))
            .map(|(name, mode, _)| (name.as_str(), *mode))
            .collect();
        let token = format!("{directory}/srv/import/token");
        assert!(
            below.contains(&(token.as_str(), 0o100_600)),
            "{setup}: {below:?}"
        );
        // The file and the directories down to it, and nothing of the
        // stand-in's.
        assert!(
            below
                .iter()
                .all(|(name, _)| token.starts_with(name) && !name.contains("setup")),
            "{setup}: {below:?}"
        );
    }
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
        &deliver::Daemon::alone(b"a daemon"),
        deliver::TestParts {
            shadow: None,
            breaking: true,
            short: false,
            aired: &[],
            setup: false,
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
    let asking = deliver::tested(
        &shipped,
        &deliver::Daemon::alone(b"a daemon"),
        deliver::TestParts::default(),
    )
    .expect("a test image");
    assert!(
        !String::from_utf8_lossy(carried(&asking, Section::Cmdline).expect("a command line"))
            .contains("atomos.break")
    );
    // The long run's short periods (Q-266): the word only where asked for.
    let short = deliver::tested(
        &shipped,
        &deliver::Daemon::alone(b"a daemon"),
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

/// An image as a build lays one out, of the sections `claims` and
/// `breakers` -- none where it is `None` -- and the others' least.
fn laid_out(claims: &[u8], breakers: Option<&[u8]>) -> Vec<u8> {
    let mut payloads = vec![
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
            data: claims,
        },
        atomos_image::uki::Payload {
            section: Section::Networks,
            data: b"",
        },
        atomos_image::uki::Payload {
            section: Section::World,
            data: b"",
        },
    ];
    if let Some(breakers) = breakers {
        payloads.push(atomos_image::uki::Payload {
            section: Section::Breakers,
            data: breakers,
        });
    }
    payloads.push(atomos_image::uki::Payload {
        section: Section::Linux,
        data: b"a kernel",
    });
    let (mut image, open) =
        atomos_image::uki::open(&common::stub(), &payloads, Section::Initrd, &[]).expect("opened");
    image.extend_from_slice(b"an initrd");
    open.close(image).expect("an image")
}

#[test]
fn an_image_without_its_breakers_is_made_no_test_image() {
    // Every image atomos builds carries `.breaks`; one without it is none
    // this atomos built, and nothing before 1.0 is read (decision 0082).
    let without = laid_out(b"the claims\n", None);
    assert!(
        carried(&without, Section::Breakers).is_err(),
        "none, as it was made"
    );
    let refused = deliver::tested(
        &without,
        &deliver::Daemon::alone(b"a daemon"),
        deliver::TestParts::default(),
    );
    let Err(refused) = refused else {
        panic!("a test image made of an image without `.breaks`");
    };
    assert!(
        matches!(refused, deliver::Error::Unbuilt(".breaks")),
        "{refused:?}"
    );
    let said = atomos_error::said(&refused);
    assert!(
        said.contains("no image this atomos built")
            && said.contains("decision 0082")
            && said.contains("build it again"),
        "{said}"
    );
}

#[test]
fn an_image_whose_sections_do_not_read_is_made_no_test_image_and_said_so() {
    // Neither is an image of another form: a section that is not text, and
    // an image cut short after its stub, are said for what they are.
    let parts = deliver::TestParts::default;
    let laid = laid_out(&[0xff, 0xfe], Some(b""));
    let refused = deliver::tested(&laid, &deliver::Daemon::alone(b"a daemon"), parts());
    assert!(
        matches!(&refused, Err(deliver::Error::Uki(atomos_image::uki::Error::Unreadable(why)))
            if why == "its .claims section is not text"),
        "{refused:?}"
    );
    let whole = laid_out(b"the claims\n", Some(b""));
    let stub = atomos_image::uki::stub_of(&whole).expect("its stub");
    let cut = whole.get(..=stub.len()).expect("longer than its stub");
    let refused = deliver::tested(cut, &deliver::Daemon::alone(b"a daemon"), parts());
    assert!(
        matches!(&refused, Err(deliver::Error::Uki(atomos_image::uki::Error::Unreadable(why)))
            if why.contains("past the end of the file")),
        "{refused:?}"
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
        let tested = deliver::tested(
            &shipped,
            &deliver::Daemon::alone(b"a daemon"),
            deliver::TestParts::default(),
        )
        .expect("a test image");
        assert!(fitted(&tested), "a virtual machine: {virtual_machine}");
    }
}

#[test]
fn the_initrd_carries_the_command_line_where_no_boot_entry_replaces_it() {
    // Decision 0102: the line again, inside the initrd, where atomos-init
    // reads it -- the bytes of `.cmdline`, of the shipped image and of the
    // test image alike, whose archive lays the test's line over the image's.
    assert_eq!(
        format!("/{}", deliver::COMMAND_LINE),
        atomos_init::boot::COMMAND_LINE
    );
    let image = bootable(CAPABLE);
    for virtual_machine in [false, true] {
        let shipped = uki(&image, b"the root", virtual_machine).expect("an image");
        let tested = deliver::tested(
            &shipped,
            &deliver::Daemon::alone(b"a daemon"),
            deliver::TestParts::default(),
        )
        .expect("a test image");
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
        let laid = carried(&tested, Section::Initrd).expect("an initrd");
        assert_eq!(
            line(&entries_of(&laid[alone.len()..])),
            carried(&tested, Section::Cmdline).expect("a command line"),
            "a virtual machine: {virtual_machine}"
        );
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
fn a_kernel_that_cannot_read_this_image_is_refused_before_anything_is_built() {
    // The image is zstd-compressed. A squashfs driver that cannot read zstd
    // produces a machine that stops before it can say why.
    let image = bootable(&CAPABLE.replace("CONFIG_SQUASHFS_ZSTD=y", ""));
    let Err(error) = deliver::ingredients(&image, &kernel(), &common::init(), true) else {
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

/// Where a named file's bytes are in an uncompressed newc archive, and its name
/// position among the entries.
fn entries_of(archive: &[u8]) -> Vec<(String, Vec<u8>)> {
    moded_entries_of(archive)
        .into_iter()
        .map(|(name, _, bytes)| (name, bytes))
        .collect()
}

/// Every entry of an uncompressed newc archive, read as the format's
/// specification lays one out (`cpio(5)`, "New ASCII Format"): its name, its
/// mode -- the type's bits and the permissions -- and its bytes.
fn moded_entries_of(archive: &[u8]) -> Vec<(String, u32, Vec<u8>)> {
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

#[test]
fn a_test_s_file_is_laid_below_the_daemon_s_directory_with_its_mode() {
    // Roadmap M3.151 by one example, beside the property below: a file one
    // test places, in the test's layer at its place below the daemon's own
    // directory -- root's alone -- with its mode and its bytes.
    let shipped = uki(&bootable(CAPABLE), b"the root filesystem", true).expect("an image");
    let daemon = deliver::Daemon {
        program: b"a daemon",
        fixtures: vec![deliver::Fixture {
            to: "/srv/import/readings.csv",
            mode: 0o640,
            content: b"sensor,celsius\n",
        }],
    };
    let tested =
        deliver::tested(&shipped, &daemon, deliver::TestParts::default()).expect("a test image");
    let alone = carried(&shipped, Section::Initrd).expect("an initrd").len();
    let laid = moded_entries_of(&carried(&tested, Section::Initrd).expect("an initrd")[alone..]);
    let directory = format!("{}{}", deliver::TEST_LAYER, atomos_test_world::FIXTURES);
    assert!(
        laid.contains(&(directory.clone(), 0o040_700, Vec::new())),
        "{directory} is no directory of root's alone"
    );
    assert!(laid.contains(&(
        format!("{directory}/srv/import/readings.csv"),
        0o100_640,
        b"sensor,celsius\n".to_vec()
    )));
}

proptest::proptest! {
    // Fewer than the tier's count: each case builds a test image whole and
    // reads both archives back, and the sets of files it draws differ in
    // count, depth and mode within the first few dozen.
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(32))]

    /// Roadmap M3.151, decision 0277 §4 and Q-146: the files an operator's
    /// tests place are in the test's layer, each below the daemon's own
    /// directory at the path it is placed at, with its mode and its bytes --
    /// exactly those, no more -- and in no byte of the image that ships.
    /// Technique: property-based, over generated sets of files; the oracle
    /// is the two artefacts themselves, the test image's archive and the
    /// shipped image, each read as `cpio(5)` and as bytes.
    #[test]
    fn a_test_s_files_are_in_its_layer_alone_each_with_its_mode(
        files in proptest::collection::btree_map(
            "/srv/[a-z]{1,8}(/[a-z]{1,8}){0,2}",
            (proptest::collection::vec(proptest::prelude::any::<u8>(), 24..256), 0u32..0o10000),
            0..5,
        ),
    ) {
        let image = bootable(CAPABLE);
        let shipped = uki(&image, b"the root filesystem", true).expect("an image");
        // Contents no image could hold by chance: a marker, then the
        // generated bytes.
        let contents: Vec<(String, u32, Vec<u8>)> = files
            .into_iter()
            .map(|(to, (bytes, mode))| {
                let mut content = b"atomos-m3.151-fixture:".to_vec();
                content.extend(bytes);
                (to, mode, content)
            })
            .collect();
        let fixtures: Vec<deliver::Fixture<'_>> = contents
            .iter()
            .map(|(to, mode, content)| deliver::Fixture {
                to,
                mode: *mode,
                content,
            })
            .collect();
        // A path may be the directory of another: such a set is no test's.
        let nested = contents.iter().any(|(to, _, _)| {
            contents
                .iter()
                .any(|(other, _, _)| other.starts_with(&format!("{to}/")))
        });
        proptest::prop_assume!(!nested);
        let daemon = deliver::Daemon {
            program: b"a daemon",
            fixtures,
        };
        let tested = deliver::tested(&shipped, &daemon, deliver::TestParts::default())
        .expect("a test image");
        let alone = carried(&shipped, Section::Initrd).expect("an initrd").len();
        let laid = carried(&tested, Section::Initrd).expect("an initrd");
        proptest::prop_assert_eq!(&laid[..alone], carried(&shipped, Section::Initrd).expect("an initrd"));
        let below = format!(
            "{}{}/",
            deliver::TEST_LAYER,
            atomos_test_world::FIXTURES
        );
        let entries = moded_entries_of(&laid[alone..]);
        // Their directory root's alone: a directory, 0700.
        let directory = &below[..below.len() - 1];
        let shut = entries
            .iter()
            .any(|(name, mode, _)| name == directory && *mode == 0o040_700);
        proptest::prop_assert!(shut, "{} is no directory of root's alone", directory);
        let found: Vec<(String, u32, Vec<u8>)> = entries
            .into_iter()
            .filter(|(name, mode, _)| name.starts_with(&below) && mode & 0o170_000 == 0o100_000)
            .map(|(name, mode, bytes)| {
                (format!("/{}", &name[below.len()..]), mode & 0o7777, bytes)
            })
            .collect();
        let mut expected = contents.clone();
        expected.sort();
        let mut found = found;
        found.sort();
        proptest::prop_assert_eq!(found, expected);
        for (to, _, content) in &contents {
            proptest::prop_assert!(
                !shipped.windows(content.len()).any(|window| window == content.as_slice()),
                "{} is in the image that ships", to
            );
        }
    }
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
fn a_machine_that_takes_no_microcode_has_none_in_its_initrd_and_needs_none() {
    // A virtual machine, or a real one of a project that takes nothing
    // proprietary (Q-521): its image has no microcode to carry, and what
    // the early loader would read first is init.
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
        None,
        deliver::Booted {
            virtual_machine: true,
            screen: false,
            verity: named.as_str(),
        },
        deliver::Testable {
            claims: "",
            networks: "",
            world: "",
            breakers: "",
        },
        common::policy_key(),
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
    // The kernel module installs it on a real machine of a project that
    // consents, so such an image without it is one in which that step did
    // not run -- and shipping it would be shipping known processor bugs.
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

    // And a machine in a rack does not get one it never asked for.
    let real = String::from_utf8_lossy(&uki(&image, b"x", false).expect("an image")).into_owned();
    assert!(!real.contains("console=ttyS0"));
}

#[test]
fn a_dynamic_init_takes_its_loader_and_its_libraries_out_of_the_image() {
    // Decision 0039: the init is linked against Debian's C library, so the
    // initramfs carries what it names, at the paths the image holds it at --
    // the links on the way to the loader included. This test's own program
    // stands for it: a dynamic one, built by Rust, as the init is -- and,
    // where the test is built for measuring, measured as such an init is,
    // so the image holds what a measured one takes besides (M0.101).
    let program = std::fs::read(std::env::current_exe().expect("this test")).expect("readable");
    let named = atomos_image::elf::read(&program).expect("a program");
    let mut image = with_the_share_s_drivers();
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
    let ingredients =
        deliver::ingredients(&image, &kernel(), &program, true).expect("everything there");
    let verity = held(b"a root").verity.cmdline();
    let uki = deliver::bootable(
        ingredients,
        &kernel(),
        &program,
        Some(b"a rescue shell".as_slice()),
        deliver::Booted {
            virtual_machine: false,
            screen: false,
            verity: verity.as_str(),
        },
        deliver::Testable {
            claims: "",
            networks: "",
            world: "",
            breakers: "",
        },
        common::policy_key(),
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
    assert_eq!(
        entries_of(initrd_of(&uki))
            .iter()
            .any(|(path, _)| path == atomos_engine::measured::INIT),
        cfg!(coverage),
        "a measurement's first program where, and only where, the init is measured"
    );

    // And without one of them, the build stops, naming it.
    let mut missing = bootable(CAPABLE);
    missing
        .link("/lib64", "usr/lib64")
        .expect("a link to nothing");
    let Err(deliver::Error::Library { program, library }) = deliver::ingredients(
        &missing,
        &kernel(),
        &std::fs::read(std::env::current_exe().expect("this test")).expect("readable"),
        true,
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

#[test]
fn an_image_carries_its_pcr_policy_signed_for_what_the_stub_will_measure_of_it() {
    // Decision 0065: `.pcrpkey` is the machine's key's public half, and
    // `.pcrsig` signs PCR 11 as the stub measures this very image -- with
    // `.pcrsig` in it, which the stub does not measure -- and leaves it: the
    // one moment a secret sealed to the key opens. The signature is the
    // key's, over the policy, as the TPM checks it.
    let key = common::policy_key();
    let shipped = uki(&bootable(CAPABLE), b"the root", false).expect("an image");
    assert_eq!(
        carried(&shipped, Section::PcrPublicKey).expect("a public half"),
        key.public_pem().expect("public").as_slice()
    );
    let signed: serde_json::Value =
        serde_json::from_slice(carried(&shipped, Section::PcrSignature).expect("a signature"))
            .expect("JSON");
    assert_eq!(signed.as_object().expect("an object").len(), 1, "{signed}");
    let entries = signed["sha256"].as_array().expect("the SHA-256 bank alone");
    assert_eq!(entries.len(), 1, "one moment: {signed}");
    let entry = &entries[0];
    let policy = atomos_image::pcr::policy_of(&shipped).expect("measured");
    assert_eq!(entry["pcrs"], serde_json::json!([11]), "{entry}");
    assert_eq!(
        entry["pkfp"],
        hex::encode(key.fingerprint().expect("a print")),
        "{entry}"
    );
    assert_eq!(entry["pol"], hex::encode(policy), "{entry}");
    let signature = atomos_cryptography::base64::decode(entry["sig"].as_str().expect("base64"))
        .expect("base64");
    let public = openssl::pkey::PKey::public_key_from_pem(&key.public_pem().expect("public"))
        .expect("a key");
    let mut verifier =
        openssl::sign::Verifier::new(openssl::hash::MessageDigest::sha256(), &public)
            .expect("a verifier");
    verifier.update(&policy).expect("fed");
    assert!(verifier.verify(&signature).expect("checked"), "{entry}");
    // Another image is another policy.
    let other = uki(&bootable(CAPABLE), b"another root", false).expect("an image");
    assert_ne!(
        atomos_image::pcr::policy_of(&other).expect("measured"),
        policy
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
    // Setup's release the image's without its sort key, so that
    // systemd-boot lists every version's system before every Setup and
    // starts a system by default, a version on trial too.
    assert!(sort_keyed(
        carried(&shipped, Section::OsRelease).expect("the image's")
    ));
    assert!(!sort_keyed(
        atomos_image::uki::carried_in(&shipped, Section::OsRelease, setup).expect("Setup's")
    ));
    assert_ne!(
        atomos_image::pcr::policy_of(&shipped).expect("measured"),
        atomos_image::pcr::policy(&atomos_image::pcr::measured(&shipped, setup).expect("measured"))
    );
    // A test image's Setup has the test's line, and keeps it once the
    // run's own policy is signed into it.
    let tested = deliver::tested(
        &shipped,
        &deliver::Daemon::alone(b"a daemon"),
        deliver::TestParts::default(),
    )
    .expect("a test image");
    let tested_line =
        String::from_utf8(carried(&tested, Section::Cmdline).expect("a line").to_vec())
            .expect("text");
    assert_ne!(tested_line, line);
    assert_eq!(
        setup_line(&tested),
        format!(
            "{tested_line} systemd.unit={}",
            atomos_config::schema::SETUP_TARGET
        )
    );
    let signed = deliver::with_policy(&tested, common::policy_key()).expect("signed");
    assert_eq!(setup_line(&signed), setup_line(&tested));
    assert!(atomos_image::uki::carried_in(&signed, Section::PcrSignature, 0).is_ok());
    assert!(atomos_image::uki::carried_in(&signed, Section::PcrSignature, setup).is_err());
    for image in [&tested, &signed] {
        assert!(!sort_keyed(
            atomos_image::uki::carried_in(image, Section::OsRelease, setup).expect("Setup's")
        ));
    }
    // An image a test laid out without profiles gains every image's two:
    // Setup's line made from its own, as the build makes it.
    let unprofiled = unprofiled(&shipped);
    assert!(matches!(
        atomos_image::uki::carried_in(&unprofiled, Section::Cmdline, setup),
        Err(atomos_image::uki::Error::NoProfile { .. })
    ));
    let profiled = deliver::with_policy(&unprofiled, common::policy_key()).expect("signed");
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
    assert!(!sort_keyed(
        atomos_image::uki::carried_in(&profiled, Section::OsRelease, setup).expect("Setup's")
    ));
}

/// Whether `release` names what systemd-boot sorts its entries by:
/// `IMAGE_ID=` or `ID=`.
fn sort_keyed(release: &[u8]) -> bool {
    release
        .split(|byte| *byte == b'\n')
        .any(|line| line.starts_with(b"ID=") || line.starts_with(b"IMAGE_ID="))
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

#[test]
fn a_policy_is_signed_only_over_an_image_that_names_the_key() {
    // An image whose `.pcrpkey` is another key's, or that carries none --
    // what a test boots -- is signed by nothing: a policy for a key the
    // image does not name is one no machine checks.
    let shipped = uki(&bootable(CAPABLE), b"the root", false).expect("an image");
    let another = atomos_engine::pcr_policy::PolicyKey::generate().expect("a key");
    assert!(matches!(
        another.signed(&shipped),
        Err(atomos_engine::pcr_policy::Error::Mismatched)
    ));
    let tested = deliver::tested(
        &shipped,
        &deliver::Daemon::alone(b"a daemon"),
        deliver::TestParts::default(),
    )
    .expect("a test image");
    assert!(matches!(
        common::policy_key().signed(&tested),
        Err(atomos_engine::pcr_policy::Error::Mismatched)
    ));
    // And what is no image is said as one.
    let said = common::policy_key()
        .signed(b"#!/bin/sh")
        .expect_err("no image")
        .to_string();
    assert!(said.contains("not an image that can be read"), "{said}");
}

/// Where Debian's `systemd-boot-efi` installs the stub, which a build takes
/// from the image it makes: the oracles below make the image on the real
/// one, whose own `.sbat` the stub measures too.
const DEBIAN_STUB: &str = "/usr/lib/systemd/boot/efi/linuxx64.efi.stub";

/// The image a build ships, made on Debian's own stub.
fn shipped_on_debian_s_stub() -> Vec<u8> {
    let mut image = bootable(CAPABLE);
    image
        .write(
            "/usr/lib/systemd/boot/efi/linuxx64.efi.stub",
            &std::fs::read(DEBIAN_STUB).expect("systemd-boot-efi's stub"),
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

/// `systemd-measure <verb>` told of every section of `image` it knows, as
/// its profile `profile` carries them, each as a file in `directory`, and
/// of `arguments`: what it wrote.
fn systemd_measure(
    verb: &str,
    (image, profile): (&[u8], usize),
    directory: &std::path::Path,
    arguments: &[String],
) -> String {
    let mut sections = Vec::new();
    for (option, _, bytes) in measurable(image, profile) {
        let path = directory.join(option);
        std::fs::write(&path, bytes).expect("written");
        sections.push(format!("--{option}={}", path.display()));
    }
    let out = atomos_testkit::run::command("/usr/lib/systemd/systemd-measure")
        .arg(verb)
        .args(sections)
        .args(["--bank=sha256", "--json=short", "--phase=:"])
        .args(arguments)
        .output()
        .expect("systemd-measure runs");
    assert!(out.status.success(), "{out:?}");
    String::from_utf8(out.stdout)
        .expect("text")
        .trim_end()
        .to_owned()
}

#[test]
#[ignore = "an oracle: needs systemd-measure and systemd-boot-efi, and the mechanism stage runs it"]
fn systemd_measure_signs_an_image_s_policy_into_the_bytes_the_build_does() {
    // RSA PKCS #1 v1.5 is deterministic: told of every section of the image
    // it knows, given the same key and the moment the stub leaves PCR 11 at,
    // systemd-measure writes `.pcrsig` byte for byte as the build does -- the
    // stub's order, the names with their nought, the stub's own `.sbat`,
    // `.pcrpkey` measured and `.pcrsig` not, the policy, the fingerprint and
    // the JSON.
    let directory = common::directory("systemd-measure");
    let shipped = shipped_on_debian_s_stub();
    let key = directory.path().join("key.pem");
    std::fs::write(
        &key,
        common::policy_key()
            .private_pem()
            .expect("written")
            .expose_secret()
            .as_bytes(),
    )
    .expect("written");
    let public = directory.path().join("public.pem");
    std::fs::write(&public, common::policy_key().public_pem().expect("public")).expect("written");
    assert_eq!(
        systemd_measure(
            "sign",
            (&shipped, 0),
            directory.path(),
            &[
                format!("--private-key={}", key.display()),
                format!("--public-key={}", public.display()),
            ],
        ),
        String::from_utf8_lossy(carried(&shipped, Section::PcrSignature).expect("signed")),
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
        let calculated: serde_json::Value = serde_json::from_str(&systemd_measure(
            "calculate",
            (image, profile),
            directory,
            &[],
        ))
        .expect("JSON");
        assert_eq!(
            hex::encode(tpm.read(11)),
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
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        Self {
            emulator,
            device: format!("swtpm:path={}", socket.display()),
        }
    }

    /// `pcr` extended with the SHA-256 of `event`, as a measurement is.
    fn extend(&self, pcr: u8, event: &[u8]) {
        let out = atomos_testkit::run::command("tpm2_pcrextend")
            .env("TPM2TOOLS_TCTI", &self.device)
            .arg(format!(
                "{pcr}:sha256={}",
                hex::encode(atomos_cryptography::digest::sha256(event))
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
        let out = atomos_testkit::run::command("tpm2_pcrread")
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
    /// test's own -- which it is to be to work alone rather than ask the
    /// system's service.
    fn creds(&self, arguments: &[&str]) -> std::process::Output {
        atomos_testkit::run::command("unshare")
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

#[test]
#[ignore = "an oracle: needs swtpm, systemd-creds, systemd-measure, tpm2_pcrextend, tpm2_pcrread, unshare and systemd-boot-efi, and the mechanism stage runs it"]
fn a_tpm_opens_what_is_sealed_to_the_policy_key_as_the_stub_leaves_it_and_never_after() {
    // Decision 0065, held to a software TPM: a secret sealed by
    // `systemd-creds` to the image's `.pcrpkey` for PCR 11 and to PCR 7 and
    // PCR 12 by their values opens with the image's `.pcrsig` while PCR 11
    // is what the stub leaves it at -- and no longer once systemd extends
    // `sysinit`, before anything with default dependencies starts; nor
    // where something configured the kernel from outside the image, an
    // add-on's command line measured into PCR 12; nor under another PCR 7.
    // A shallow directory, not CARGO_TARGET_TMPDIR (§5d rule
    // 31): swtpm binds its socket by its path, which deep in a checkout is
    // longer than a socket's address holds.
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

#[test]
#[ignore = "an oracle: needs systemd-measure and systemd-boot-efi, and the mechanism stage runs it"]
fn systemd_measure_works_out_each_profile_s_pcr_11_as_the_build_does() {
    // The system's profile and atomos Setup's, each told to systemd-measure
    // as the stub reads it started in that profile -- `.profile` among the
    // sections -- give the value the build's own model gives, and two
    // values: the policy signed for the one is not the other's.
    let directory = common::directory("systemd-measure-profiles");
    let shipped = shipped_on_debian_s_stub();
    let calculated = |profile: usize| {
        let said: serde_json::Value = serde_json::from_str(&systemd_measure(
            "calculate",
            (&shipped, profile),
            directory.path(),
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
        hex::encode(
            atomos_image::pcr::measured(&shipped, atomos_image::pcr::SYSTEM_PROFILE)
                .expect("measured")
        )
    );
    assert_eq!(
        setup,
        hex::encode(
            atomos_image::pcr::measured(&shipped, atomos_image::pcr::SETUP_PROFILE)
                .expect("measured")
        )
    );
    assert_ne!(system, setup);
}

/// [`common::init`] built for measuring: section headers whose names
/// include LLVM's counters', as `-C instrument-coverage` links a program.
fn measured_init() -> Vec<u8> {
    let mut init = common::init();
    let names = format!("\0.shstrtab\0{}\0", atomos_image::elf::COUNTERS);
    let table_at = init.len() as u64;
    init.extend_from_slice(names.as_bytes());
    let headers_at = init.len() as u64;
    for (name, table) in [(0u32, false), (1, true), (11, false)] {
        let mut header = [0u8; 64];
        header[..4].copy_from_slice(&name.to_le_bytes());
        if table {
            header[24..32].copy_from_slice(&table_at.to_le_bytes());
            header[32..40].copy_from_slice(&(names.len() as u64).to_le_bytes());
        }
        init.extend_from_slice(&header);
    }
    init[0x28..0x30].copy_from_slice(&headers_at.to_le_bytes());
    init[0x3a..0x3c].copy_from_slice(&64u16.to_le_bytes());
    init[0x3c..0x3e].copy_from_slice(&3u16.to_le_bytes());
    init[0x3e..0x40].copy_from_slice(&1u16.to_le_bytes());
    init
}

/// [`bootable`] with the kernel's modules a measured image's share needs, and
/// `modules.dep` as Debian's depmod writes it for them.
fn with_the_share_s_drivers() -> Rootfs {
    let mut image = bootable(CAPABLE);
    let under = format!("/usr/lib/modules/{VERSION}");
    let modules = [
        "kernel/crypto/crc32c_generic.ko.xz",
        "kernel/drivers/nvdimm/libnvdimm.ko.xz",
        "kernel/drivers/nvdimm/nd_virtio.ko.xz",
        "kernel/drivers/nvdimm/virtio_pmem.ko.xz",
        "kernel/drivers/nvdimm/nd_btt.ko.xz",
        "kernel/drivers/nvdimm/nd_pmem.ko.xz",
        "kernel/fs/jbd2/jbd2.ko.xz",
        "kernel/fs/mbcache.ko.xz",
        "kernel/lib/crc16.ko.xz",
        "kernel/fs/ext4/ext4.ko.xz",
    ];
    for path in modules {
        image
            .write(&format!("{under}/{path}"), path.as_bytes(), 0o644)
            .expect("a module");
    }
    image
        .write(
            &format!("{under}/modules.dep"),
            b"kernel/fs/mbcache.ko.xz:\n\
              kernel/fs/ext4/ext4.ko.xz: kernel/lib/crc16.ko.xz kernel/fs/mbcache.ko.xz \
              kernel/fs/jbd2/jbd2.ko.xz\n\
              kernel/fs/jbd2/jbd2.ko.xz:\n\
              kernel/lib/crc16.ko.xz:\n\
              kernel/crypto/crc32c_generic.ko.xz:\n\
              kernel/drivers/nvdimm/libnvdimm.ko.xz:\n\
              kernel/drivers/nvdimm/nd_pmem.ko.xz: kernel/drivers/nvdimm/nd_btt.ko.xz \
              kernel/drivers/nvdimm/libnvdimm.ko.xz\n\
              kernel/drivers/nvdimm/nd_btt.ko.xz: kernel/drivers/nvdimm/libnvdimm.ko.xz\n\
              kernel/drivers/nvdimm/virtio_pmem.ko.xz: kernel/drivers/nvdimm/nd_virtio.ko.xz \
              kernel/drivers/nvdimm/libnvdimm.ko.xz\n\
              kernel/drivers/nvdimm/nd_virtio.ko.xz:\n",
            0o644,
        )
        .expect("modules.dep");
    image
}

/// The UKI of `image` around `init`, as [`uki`] makes one, with the rescue
/// shell where `rescued`.
fn uki_around(image: &Rootfs, init: &[u8], rescued: bool) -> Result<Vec<u8>, deliver::Error> {
    let named = held(b"x").verity.cmdline();
    let ingredients = deliver::ingredients(image, &kernel(), init, true)?;
    deliver::bootable(
        ingredients,
        &kernel(),
        init,
        rescued.then_some(b"a rescue shell".as_slice()),
        deliver::Booted {
            virtual_machine: true,
            screen: false,
            verity: named.as_str(),
        },
        deliver::Testable {
            claims: "the claims\n",
            networks: "the networks\n",
            world: "the world\n",
            breakers: "the breakers\n",
        },
        common::policy_key(),
    )
}

#[test]
fn an_init_built_for_measuring_makes_an_image_that_keeps_its_programs_counters() {
    // Roadmap M0.101: the share's drivers, each after what it needs, the
    // first program that mounts the share and becomes atomos-init, the
    // kernel told to start it, and what systemd is laid over the root.
    let made =
        uki_around(&with_the_share_s_drivers(), &measured_init(), true).expect("a measured image");
    let entries = entries_of(initrd_of(&made));
    let drivers: Vec<&str> = entries
        .iter()
        .filter_map(|(path, _)| path.strip_prefix("atomos/measurement/modules/"))
        .collect();
    assert_eq!(
        drivers,
        [
            "crc32c_generic.ko.xz",
            "libnvdimm.ko.xz",
            "nd_virtio.ko.xz",
            "virtio_pmem.ko.xz",
            "nd_btt.ko.xz",
            "nd_pmem.ko.xz",
            "jbd2.ko.xz",
            "mbcache.ko.xz",
            "crc16.ko.xz",
            "ext4.ko.xz",
        ]
    );
    let file = |path: &str| {
        entries.iter().find(|(at, _)| at == path).map_or_else(
            || panic!("{path} carried"),
            |(_, bytes)| String::from_utf8_lossy(bytes).into_owned(),
        )
    };
    let first = file("atomos/measurement/init");
    assert!(
        first.contains(&format!("for module in {}; do", drivers.join(" "))),
        "{first}"
    );
    // The driver's bytes are the image's own.
    assert_eq!(
        file("atomos/measurement/modules/ext4.ko.xz"),
        "kernel/fs/ext4/ext4.ko.xz"
    );
    assert!(
        file("atomos/test/etc/systemd/system/run-atomos\\x2dmeasurement.mount")
            .contains("Where=/run/atomos-measurement\n")
    );
    assert!(
        file("atomos/test/etc/systemd/system/atomos-.service.d/atomos-measurement.conf")
            .contains("Environment=LLVM_PROFILE_FILE=")
    );
    // The command line starts the first program, on the image's line and on
    // the one its initramfs carries; and a test image made of it keeps it.
    let line = std::str::from_utf8(carried(&made, Section::Cmdline).expect("a line"))
        .expect("text")
        .to_owned();
    assert!(
        line.contains(" rdinit=/atomos/measurement/init systemd.gpt_auto=0"),
        "{line}"
    );
    assert_eq!(file("atomos/cmdline"), line);
    let tested = deliver::tested(
        &made,
        &deliver::Daemon::alone(b"a daemon"),
        deliver::TestParts::default(),
    )
    .expect("a test image");
    let tested_line = std::str::from_utf8(carried(&tested, Section::Cmdline).expect("a line"))
        .expect("text")
        .to_owned();
    assert!(
        tested_line.contains(" rdinit=/atomos/measurement/init "),
        "{tested_line}"
    );
    assert!(deliver::fitted_for_a_test(&tested_line), "{tested_line}");
}

#[test]
fn an_init_built_to_ship_makes_an_image_with_nothing_of_a_measurement() {
    // The same image around the init as it ships: no first program, no
    // driver of a share, no line that starts one -- every image that ships.
    let made = uki_around(&with_the_share_s_drivers(), &common::init(), true).expect("an image");
    assert!(!entries_of(initrd_of(&made)).iter().any(|(path, _)| {
        path.starts_with("atomos/measurement/") || path.starts_with("atomos/test/")
    }));
    let line = std::str::from_utf8(carried(&made, Section::Cmdline).expect("a line"))
        .expect("text")
        .to_owned();
    assert!(!line.contains("rdinit="), "{line}");
}

#[test]
fn a_measured_image_without_a_driver_list_or_a_shell_to_start_its_share_is_refused_by_name() {
    let refusal = |result: Result<Vec<u8>, deliver::Error>| match result {
        Err(error) => atomos_error::said(&error),
        Ok(_) => panic!("refused"),
    };
    // A kernel depmod never ran for: which modules the share needs, and what
    // each needs, is nowhere said.
    let said = refusal(uki_around(&bootable(CAPABLE), &measured_init(), true));
    assert!(
        said.contains(&format!("/usr/lib/modules/{VERSION}/modules.dep")),
        "{said}"
    );
    // The share's first program is a script of the initramfs's busybox.
    let said = refusal(uki_around(
        &with_the_share_s_drivers(),
        &measured_init(),
        false,
    ));
    assert!(said.contains("/bin/busybox"), "{said}");
    // An init that is no program at all is said as one.
    let said = refusal(uki_around(
        &with_the_share_s_drivers(),
        b"#!/bin/sh\n",
        true,
    ));
    assert!(said.contains("atomos-init"), "{said}");
    // A program whose section headers lie past it: whether it was built for
    // measuring cannot be told, and the build says so of atomos-init rather
    // than taking it for one built to ship.
    let mut cut = measured_init();
    cut[0x28..0x30].copy_from_slice(&u64::MAX.to_le_bytes());
    let said = refusal(uki_around(&with_the_share_s_drivers(), &cut, true));
    assert!(
        said.contains("atomos-init") && said.contains("section headers"),
        "{said}"
    );
}

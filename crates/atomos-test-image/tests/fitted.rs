// SPDX-License-Identifier: Apache-2.0

//! The image a test boots, made from the image that ships (Q-184): the
//! shipped image and exactly the fittings declared ([`Fitting`]), every one
//! of them asked of a UKI the engine's delivery lays out as a build does.

mod common;

// The command line an image and its test image boot with, held to the
// most the kernel takes of one: a seam of its own.
#[path = "fitted/command_line.rs"]
mod command_line;

// The test's own device let in by a tunnel's profile in a test image
// (Q-251): a seam of its own.
#[path = "fitted/tunnels.rs"]
mod tunnels;

// The units a test's fittings lay at rest, which the daemon starts on its
// line (decision 0414): a seam of their own.
#[path = "fitted/units.rs"]
mod units;

use std::collections::BTreeSet;
use std::fmt::Write as _;

use atomos_config::schema::vault::Unlock;
use atomos_engine::deliver;
use atomos_image::pcr::unlaid;
use atomos_image::uki::{Section, carried, carried_in};
use atomos_initramfs::Content;
use atomos_keyring::configuration::{self, Configuration};
use atomos_keyring::periods::Periods;
use atomos_modulekit::rootfs::Rootfs;
use atomos_test_image::Error;
use atomos_test_image::fitting::{
    ALWAYS, Aired, ExclusiveModule, Fitting, Fixture, JournalSizes, Laid, Observer,
    SETUP_CREDENTIAL, SETUP_PROGRAM, TestFitting, simulated_radio,
};
use atomos_test_image::layer::Entry;
use atomos_test_world::fitted::TakenOver;

use common::{
    AIRED, CAPABLE, EVERY_WORLD, VERSION, bootable, booted, entries_of, held, kernel, layer_of,
    moded_entries_of, uki, uki_of, with_modules,
};

/// Where the digests of the test images of
/// [`every_test_image_keeps_its_approved_bytes`] are kept.
const DIGESTS: &str = "tests/golden/fitted/digests.tsv";

/// The test images [`every_test_image_keeps_its_approved_bytes`] holds to their digests,
/// by name: a hardware image's and a virtual machine's with the fitting every test
/// image has, a hardware image's that breaks what it asks, and one with
/// every fitting there is.
fn made() -> Vec<(&'static str, Vec<u8>)> {
    let image = bootable(CAPABLE);
    let alone = TestFitting::alone(b"a daemon");
    let hardware = uki_of(&image, b"the root", false, "the world\n").expect("an image");
    let virtual_machine = uki_of(&image, b"the root", true, "the world\n").expect("an image");
    let every = uki_of(&image, b"the root", true, EVERY_WORLD).expect("an image");
    vec![
        (
            "hardware",
            atomos_test_image::tested(&hardware, &alone).expect("made"),
        ),
        (
            "virtual-machine",
            atomos_test_image::tested(&virtual_machine, &alone).expect("made"),
        ),
        (
            "hardware-breaking",
            atomos_test_image::tested(
                &hardware,
                &TestFitting {
                    breaking: true,
                    ..alone.clone()
                },
            )
            .expect("made"),
        ),
        (
            "every-fitting",
            atomos_test_image::tested(&every, &every_fitting()).expect("made"),
        ),
    ]
}

/// The certificates [`every_fitting`] has a version admitted by: the
/// project's and the run's own key's, as `atomos test` hands them.
const SIGNERS: &str = "-----BEGIN CERTIFICATE-----\nthe project's\n-----END CERTIFICATE-----\n\
                       -----BEGIN CERTIFICATE-----\nthe run's\n-----END CERTIFICATE-----\n";

/// A fitting that asks for every fitting there is.
fn every_fitting() -> TestFitting<'static> {
    TestFitting {
        daemon: b"a daemon",
        fixtures: vec![Fixture {
            to: "/srv/import/readings.csv",
            mode: 0o640,
            content: b"sensor,celsius\n",
        }],
        sources: Some("directory\t/srv/import\t\t-\t-\n"),
        breaking: true,
        exclusive_module: ExclusiveModule::Selinux,
        short_certificate_periods: true,
        vault: Some("atomos vault\nthe shadow\n"),
        signers: Some(SIGNERS),
        aired: &AIRED,
        setup: Some((b"the stand-in", Unlock::Tpm)),
        provisioning: None,
        road: Observer::Agent,
        updates_said: true,
        journal_sizes: Some(JournalSizes {
            shipped: "[Journal]\nStorage=persistent\nSplitMode=uid\nSystemMaxFileSize=16M\n",
            mebibytes: &[8, 1],
            lines: 600,
            rounds: 2,
        }),
        taken_over: Some(TakenOver::Release),
        session_loads: &[atomos_test_image::fitting::SessionLoad::Ballast],
        // The files a test stands in with change nothing else a test image
        // holds: a test of their own lays them
        // (`a_test_lays_the_files_it_stands_in_with_each_once_...`).
        laid: &[],
        measured: vec!["greeter"],
    }
}

/// Verifies: REQ-TESTIMAGE-3. Technique: partition. Oracle: approved.
///
/// The four partitions [`made`] names, each held to the digest
/// [`DIGESTS`] keeps -- first approved as the bytes the engine's own
/// `deliver::tested` made of the same inputs before the test fitting left
/// the engine, so that the move changed no byte; a test image of an image
/// is one image (§13), kept in the cache by the digest of the one it is
/// made from. `ATOMOS_BLESS=1` writes them again, for a change that is
/// meant. Paired with [`a_test_image_is_the_shipped_image_and_exactly_its_declared_fittings`],
/// whose oracle is atomos-image's reader and `cpio(5)`.
#[test]
fn every_test_image_keeps_its_approved_bytes() {
    let mut said = String::new();
    for (name, image) in made() {
        let _ = writeln!(
            said,
            "{name}\t{}",
            atomos_hexadecimal::encode(atomos_cryptography::digest::content(&image))
        );
    }
    atomos_testkit::golden::held(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(DIGESTS),
        said,
    );
}

/// What a test image laid out of `shipped` says of itself, as the shipped
/// image carries it.
fn said_by(shipped: &[u8]) -> deliver::Testable<'_> {
    let text =
        |section| std::str::from_utf8(carried(shipped, section).expect("carried")).expect("text");
    deliver::Testable {
        claims: text(Section::Claims),
        networks: text(Section::Networks),
        world: text(Section::World),
        breakers: text(Section::Breakers),
    }
}

/// An entry as `cpio(5)` reads it back: its path, its type's bits and
/// permissions, and its bytes.
fn as_read(entry: &Entry) -> (String, u32, Vec<u8>) {
    let (kind, bytes) = match &entry.content {
        Content::Directory => (0o040_000, Vec::new()),
        Content::File(bytes) => (0o100_000, bytes.clone()),
        Content::Symlink(target) => (0o120_000, target.as_bytes().to_vec()),
    };
    (entry.path.clone(), kind | entry.mode, bytes)
}

/// The command line a test image made of `shipped` with the fittings
/// `asked` carries, worked out from the declaration alone: the shipped line
/// whole, and the parameter of every fitting of [`ALWAYS`] or `asked`, in
/// their declared order -- the harness's console, then the console the
/// machine shows named again, last, for `/dev/console`: the last the
/// shipped line names, or the first virtual terminal where it names none,
/// which the kernel then takes (`Documentation/admin-guide/serial-console.rst`).
fn line_of(shipped: &[u8], asked: &[Fitting]) -> String {
    let own =
        std::str::from_utf8(carried(shipped, Section::Cmdline).expect("a line")).expect("text");
    let mut line = own.to_owned();
    for fitting in Fitting::ALL
        .into_iter()
        .filter(|fitting| ALWAYS.contains(fitting) || asked.contains(fitting))
    {
        let words = || own.split(' ');
        if fitting == Fitting::Console && words().any(|word| word == "console=ttyS0") {
            continue;
        }
        if let Some(parameter) = fitting.parameter() {
            line.push(' ');
            line.push_str(parameter);
        }
        if fitting == Fitting::Console {
            let shown = words()
                .rfind(|word| word.starts_with("console="))
                .unwrap_or("console=tty0");
            line.push(' ');
            line.push_str(shown);
        }
    }
    line
}

/// Holds `tested` to `shipped` profile by profile: every section the
/// shipped image's but the command line, which is `line` (Setup's the same
/// before its target), the sections the declaration leaves out
/// ([`Fitting::left_out`]: the policy, decision 0065), and the initrd, which
/// [`holds_the_layer`] reads -- and the stub they are laid out on, the
/// shipped image's byte for byte.
fn holds_the_sections(shipped: &[u8], tested: &[u8], line: &str, case: &str) {
    assert_eq!(
        atomos_image::uki::stub_of(tested).expect("its stub"),
        atomos_image::uki::stub_of(shipped).expect("its stub"),
        "{case}"
    );
    let left_out: Vec<Section> = ALWAYS
        .into_iter()
        .flat_map(|fitting| fitting.left_out().iter().copied())
        .collect();
    assert!(
        !left_out.is_empty(),
        "the declaration leaves the policy out"
    );
    assert_eq!(atomos_image::uki::profiles(tested).expect("read"), 2);
    for profile in 0..2 {
        for section in Section::ALL {
            let (theirs, ours) = (
                carried_in(shipped, section, profile),
                carried_in(tested, section, profile),
            );
            match section {
                Section::Cmdline => assert_eq!(
                    ours.expect("a line"),
                    if profile == 0 {
                        line.as_bytes().to_vec()
                    } else {
                        deliver::setup_line(line.as_bytes())
                    },
                    "{case}, profile {profile}"
                ),
                Section::Initrd => {}
                _ if left_out.contains(&section) => assert!(
                    matches!(ours, Err(atomos_image::uki::Error::Missing(_))),
                    "{case}, profile {profile}: {}",
                    section.word()
                ),
                _ => assert_eq!(
                    ours.ok(),
                    theirs.ok(),
                    "{case}, profile {profile}: {}",
                    section.word()
                ),
            }
        }
    }
}

/// Holds `tested`'s initrd to `shipped`'s and to `specified`, the layer
/// written down from the decisions: the shipped one unchanged, then an
/// archive with each specified entry at its path with its mode -- and the
/// directories above them, and nothing else -- each laid by the fitting the
/// specification names, with the bytes the declaration lays, by
/// [`ALWAYS`]'s fittings and `asked`'s, no more.
fn holds_the_layer(
    (shipped, tested): (&[u8], &[u8]),
    fitting: &TestFitting<'_>,
    (line, asked): (&str, &[Fitting]),
    (case, specified): (&str, &[(&str, u32, Fitting)]),
) {
    let (alone, laid) = (
        unlaid(carried(shipped, Section::Initrd).expect("an initrd")),
        carried(tested, Section::Initrd).expect("an initrd"),
    );
    assert_eq!(laid[..alone.len()], alone[..], "{case}");
    let read = moded_entries_of(&laid[alone.len()..]);
    for (path, mode, _) in specified {
        assert!(
            read.iter()
                .any(|(at, moded, _)| at == path && moded == mode),
            "{case}: {path} is not laid with {mode:o}"
        );
    }
    for (path, mode, bytes) in &read {
        if specified.iter().any(|(at, _, _)| at == path) {
            continue;
        }
        assert!(
            *mode & 0o170_000 == 0o040_000
                && bytes.is_empty()
                && specified
                    .iter()
                    .any(|(at, _, _)| at.starts_with(&format!("{path}/"))),
            "{case}: {path} is laid by no fitting"
        );
    }
    let declared =
        atomos_test_image::layer::entries(fitting, said_by(shipped), line).expect("laid");
    let attributed: Vec<(String, u32, Fitting)> = declared
        .iter()
        .map(|entry| {
            let (path, mode, _) = as_read(entry);
            (path, mode, entry.fitting)
        })
        .collect();
    let written: Vec<(String, u32, Fitting)> = specified
        .iter()
        .map(|(path, mode, fitting)| ((*path).to_owned(), *mode, *fitting))
        .collect();
    assert_eq!(attributed, written, "{case}");
    for entry in declared.iter().map(as_read) {
        assert!(
            read.contains(&entry),
            "{case}: {} is not laid as declared",
            entry.0
        );
    }
    let laid_by: BTreeSet<Fitting> = specified.iter().map(|(_, _, fitting)| *fitting).collect();
    let expected: BTreeSet<Fitting> = ALWAYS
        .into_iter()
        .chain(asked.iter().copied())
        .filter(|fitting| fitting.parameter().is_none() && fitting.left_out().is_empty())
        .collect();
    assert_eq!(laid_by, expected, "{case}");
}

/// The journal on the console, every test image's first part (Q-184): a
/// drop-in of journald's, which the daemon takes away for the attack round,
/// not the kernel's parameter, which no file overrides (measurement 0491).
const THE_CONSOLE_S: (&str, u32, Fitting) = (
    "atomos/test/etc/systemd/journald.conf.d/50-atomos-test-console.conf",
    0o100_644,
    Fitting::JournalOnTheConsole,
);

/// The journal on the harness's line by name, the second serial line, in
/// the layer of an image whose console is its screen (archreview-r9 §8).
const THE_HARNESS_LINE_S: (&str, u32, Fitting) = (
    "atomos/test/etc/systemd/journald.conf.d/95-atomos-test.conf",
    0o100_644,
    Fitting::Daemon,
);

/// The hand-over of the journal to the harness every test image has, in
/// the layer: journald's drop-in, the socket, the unit that copies onto the
/// port, the rule that starts the socket and the test's slices.
const THE_HAND_OVER_S: [&str; 6] = [
    "atomos/test/etc/systemd/journald.conf.d/50-atomos-test-journal.conf",
    "atomos/test/etc/systemd/system/atomos-test-journal.socket",
    "atomos/test/etc/systemd/system/atomos-test-journal@.service",
    "atomos/test/etc/udev/rules.d/90-atomos-test-journal.rules",
    "atomos/test/etc/systemd/system/atomos.slice",
    "atomos/test/etc/systemd/system/atomos-test.slice",
];

/// The daemon's part of every test image's layer (Q-184): the program,
/// the claims, the networks, the world and the breakers it reads, the
/// drop-in it holds a stopped unit with and the one it ends a service's
/// runs with, and its unit and the link that starts it, and the hand-over
/// of the journal to the harness on its port -- journald's drop-in, the
/// socket, the unit that copies onto the port, the rule that starts the
/// socket and the test's slices -- in the order the archive holds them.
const THE_DAEMON_S: [(&str, u32, Fitting); 15] = [
    (
        "atomos/test/usr/lib/atomos/atomos-testd",
        0o100_755,
        Fitting::Daemon,
    ),
    (
        "atomos/test/usr/lib/atomos/expectations",
        0o100_644,
        Fitting::Daemon,
    ),
    (
        "atomos/test/usr/lib/atomos/networks",
        0o100_644,
        Fitting::Daemon,
    ),
    (
        "atomos/test/usr/lib/atomos/world",
        0o100_644,
        Fitting::Daemon,
    ),
    (
        "atomos/test/usr/lib/atomos/breakers",
        0o100_644,
        Fitting::Daemon,
    ),
    (
        "atomos/test/usr/lib/atomos/held-stopped.conf",
        0o100_644,
        Fitting::Daemon,
    ),
    (
        "atomos/test/usr/lib/atomos/ended-after.conf",
        0o100_644,
        Fitting::Daemon,
    ),
    (
        "atomos/test/etc/systemd/system/atomos-testd.service",
        0o100_644,
        Fitting::Daemon,
    ),
    (
        "atomos/test/etc/systemd/system/multi-user.target.wants/atomos-testd.service",
        0o120_777,
        Fitting::Daemon,
    ),
    (
        "atomos/test/etc/systemd/journald.conf.d/50-atomos-test-journal.conf",
        0o100_644,
        Fitting::Daemon,
    ),
    (
        "atomos/test/etc/systemd/system/atomos-test-journal.socket",
        0o100_644,
        Fitting::Daemon,
    ),
    (
        "atomos/test/etc/systemd/system/atomos-test-journal@.service",
        0o100_644,
        Fitting::Daemon,
    ),
    (
        "atomos/test/etc/udev/rules.d/90-atomos-test-journal.rules",
        0o100_644,
        Fitting::Daemon,
    ),
    (
        "atomos/test/etc/systemd/system/atomos.slice",
        0o100_644,
        Fitting::Daemon,
    ),
    (
        "atomos/test/etc/systemd/system/atomos-test.slice",
        0o100_644,
        Fitting::Daemon,
    ),
];

/// The world's trust every machine is told (Q-151): its key, for the
/// resolver. The authority its clock is certified by is told where the
/// world serves a clock (Q-150, decision 0207).
const THE_WORLD_S_KEY: (&str, u32, Fitting) = (
    "atomos/test/etc/unbound/atomos.d/90-atomos-test-world.conf",
    0o100_644,
    Fitting::WorldTrust,
);

/// The index of every part the test lays over the root, which the claim on
/// what the start wrote reads (STD-STRUCT-27): the daemon's, laid after
/// every other part.
const TEST_PARTS_SAID: (&str, u32, Fitting) = (
    "atomos/test/usr/lib/atomos/test-parts",
    0o100_644,
    Fitting::Daemon,
);

/// The daemon's parts of the layer of an image a virtual machine's if
/// `virtual_machine`, else one whose console is its screen: [`THE_DAEMON_S`],
/// and for the latter journald told the harness's line by name, the second
/// serial line, where `/dev/console` is the screen (archreview-r9 §8).
fn the_daemon_s_of(virtual_machine: bool) -> Vec<(&'static str, u32, Fitting)> {
    THE_DAEMON_S
        .into_iter()
        .chain((!virtual_machine).then_some(THE_HARNESS_LINE_S))
        .collect()
}

/// The layer of the fitting every test image has, of an image whose world
/// asks nothing over TLS, a virtual machine's if `virtual_machine`: written
/// down from the decisions.
fn specified_alone(virtual_machine: bool) -> Vec<(&'static str, u32, Fitting)> {
    std::iter::once(THE_CONSOLE_S)
        .chain(the_daemon_s_of(virtual_machine))
        .chain([
            THE_WORLD_S_KEY,
            // Root's alone (roadmap M3.151).
            (
                "atomos/test/usr/lib/atomos/fixtures",
                0o040_700,
                Fitting::Fixtures,
            ),
            // Every part, said for the claim on what the start wrote
            // (STD-STRUCT-27).
            TEST_PARTS_SAID,
            // Last, where atomos-init reads it (decision 0102).
            ("atomos/cmdline", 0o100_644, Fitting::CommandLine),
        ])
        .collect()
}

/// The layer of [`every_fitting`] on an image of [`EVERY_WORLD`] and
/// [`AIRED`]: written down from the decisions, each entry with the fitting
/// that makes it, a virtual machine's if `virtual_machine`.
fn specified_every(virtual_machine: bool) -> Vec<(&'static str, u32, Fitting)> {
    let drop_in = |unit: &'static str| (unit, 0o100_644, Fitting::WorldTrust);
    std::iter::once(THE_CONSOLE_S)
        .chain(the_daemon_s_of(virtual_machine))
        .chain([
            // The test's own device on the tunnel with room for it, let in
            // by the tunnel's profile laid over the image's (Q-251).
            (
                "atomos/test/etc/NetworkManager/system-connections/vpn.nmconnection",
                0o100_600,
                Fitting::Devices,
            ),
        ])
        .chain([
            THE_WORLD_S_KEY,
            // Each program that asks the world over TLS or HTTPS told its
            // authority (Q-135, Q-169, decision 0089, M1.7, Q-150 and
            // decision 0207, M7.5), the receiver of the journal by its name
            // at the host the test stands it on, and the authority where
            // OpenSSL looks it up by its subject's hash.
            drop_in("atomos/test/etc/systemd/system/atomos-dyndns.service.d/95-atomos-test-world.conf"),
            drop_in("atomos/test/etc/systemd/system/atomos-testd.service.d/95-atomos-test-world.conf"),
            drop_in("atomos/test/etc/systemd/system/atomos-feeds.service.d/95-atomos-test-world.conf"),
            drop_in("atomos/test/etc/systemd/system/atomos-time.service.d/95-atomos-test-world.conf"),
            drop_in("atomos/test/etc/systemd/system/unbound.service.d/95-atomos-test-world.conf"),
            drop_in(
                "atomos/test/etc/systemd/system/atomos-node-journal.service.d/95-atomos-test-world.conf",
            ),
            drop_in("atomos/test/usr/lib/atomos/test-world/hosts"),
            drop_in("atomos/test/usr/lib/atomos/test-world/2e4a99b4.0"),
            drop_in("atomos/test/usr/lib/atomos/test-world/authority.pem"),
            // The long run's short periods, the keyring's configuration in
            // the keyring's own place (Q-266).
            (
                "atomos/test/etc/atomos/keyring.yaml",
                0o100_644,
                Fitting::ShortCertificatePeriods,
            ),
            // Each slot's writer says what it does on the console (0098).
            (
                "atomos/test/etc/systemd/system/atomos-update-push-a@.service.d/95-atomos-test.conf",
                0o100_644,
                Fitting::UpdatesSaid,
            ),
            (
                "atomos/test/etc/systemd/system/atomos-update-push-b@.service.d/95-atomos-test.conf",
                0o100_644,
                Fitting::UpdatesSaid,
            ),
            // The test's copy of the vault, root's alone (Q-170).
            ("atomos/test/usr/lib/atomos/vault", 0o100_600, Fitting::Vault),
            // The certificates a version is admitted by, the run's own key's
            // among them, over the image's list, readable by all (M8.51).
            ("atomos/test/usr/lib/atomos/secure-boot-db.pem", 0o100_644, Fitting::Signers),
            // The simulated radios and the access points, whose list holds
            // the passphrases and is root's alone (decision 0243).
            ("atomos/test/etc/modules-load.d/atomos-test-radios.conf", 0o100_644, Fitting::Radios),
            ("atomos/test/etc/modprobe.d/atomos-test-radios.conf", 0o100_644, Fitting::Radios),
            ("atomos/test/etc/systemd/network/05-atomos-test-radio-0.link", 0o100_644, Fitting::Radios),
            ("atomos/test/etc/systemd/network/05-atomos-test-radio-1.link", 0o100_644, Fitting::Radios),
            ("atomos/test/usr/lib/atomos/test-radios", 0o100_600, Fitting::Radios),
            ("atomos/test/etc/systemd/system/atomos-test-radios.service", 0o100_644, Fitting::Radios),
            (
                "atomos/test/etc/systemd/system/multi-user.target.wants/atomos-test-radios.service",
                0o120_777,
                Fitting::Radios,
            ),
            // The stand-in for atomos Setup, its program and its unit, before
            // sysinit (decision 0258 as amended 2026-12-23).
            ("atomos/test/usr/lib/atomos/atomos-test-setup", 0o100_755, Fitting::SetupStandIn),
            ("atomos/test/etc/systemd/system/atomos-test-setup.service", 0o100_644, Fitting::SetupStandIn),
            (
                "atomos/test/etc/systemd/system/sysinit.target.wants/atomos-test-setup.service",
                0o120_777,
                Fitting::SetupStandIn,
            ),
            // The journal at the file sizes a reader is measured by, a
            // namespace of journald's own each, and the units that flood
            // and read them, at rest (decision 0414, point 2).
            ("atomos/test/etc/systemd/journald@atomos-test-8mib.conf", 0o100_644, Fitting::JournalSizes),
            ("atomos/test/etc/systemd/journald@atomos-test-1mib.conf", 0o100_644, Fitting::JournalSizes),
            ("atomos/test/etc/systemd/system/atomos-test-flood@.service", 0o100_644, Fitting::JournalSizes),
            (
                "atomos/test/etc/systemd/system/atomos-test-journals-measured.service",
                0o100_644,
                Fitting::JournalSizes,
            ),
            // The daemon's stand-in in the compositor's place (decision 0293).
            (
                "atomos/test/etc/systemd/system/atomos-desktop.service.d/96-atomos-test-taken-over.conf",
                0o100_644,
                Fitting::CompositorTakenOver,
            ),
            // The socket the person's own manager hears the daemon ask for
            // the ballast on, from each of its starts, and the ballast, a
            // unit of her own manager's.
            ("atomos/test/etc/systemd/user/atomos-test-ballast.socket", 0o100_644, Fitting::SessionLoads),
            (
                "atomos/test/etc/systemd/user/sockets.target.wants/atomos-test-ballast.socket",
                0o120_777,
                Fitting::SessionLoads,
            ),
            ("atomos/test/etc/systemd/user/atomos-test-ballast@.service", 0o100_644, Fitting::SessionLoads),
            // The session road's marker, naming the daemon's unit
            // (D-20261227-1526-4, roadmap M22.709).
            ("atomos/test/usr/lib/atomos/test-road", 0o100_644, Fitting::Road),
            // Root's alone, and each file with its own mode (M3.151).
            ("atomos/test/usr/lib/atomos/fixtures", 0o040_700, Fitting::Fixtures),
            (
                "atomos/test/usr/lib/atomos/fixtures/srv/import/readings.csv",
                0o100_640,
                Fitting::Fixtures,
            ),
            // What the copies were copied from, root's alone (M3.227).
            ("atomos/test/usr/lib/atomos/sources", 0o100_600, Fitting::Sources),
            // In a coverage run, the service measured told where its
            // runtime writes what of its code ran (decision 0277 §9).
            (
                "atomos/test/etc/systemd/system/greeter.service.d/96-atomos-coverage.conf",
                0o100_644,
                Fitting::Measured,
            ),
            TEST_PARTS_SAID,
            ("atomos/cmdline", 0o100_644, Fitting::CommandLine),
        ])
        .collect()
}

/// Requirement: STD-STRUCT-27 -- a test image says every part it lays over
/// the root, so that what its start wrote is told from the test's own.
/// Technique: the fitting every test image has, read back from its
/// archive. Oracle: the archive itself (`cpio(5)`): every file and link
/// below `atomos/test`, and the one directory laid for itself, the
/// fixtures', each as the root's path.
#[test]
fn a_test_image_says_every_part_it_lays_over_the_root() {
    let shipped = uki_of(&bootable(CAPABLE), b"the root", false, "the world\n").expect("an image");
    let tested = atomos_test_image::tested(&shipped, &TestFitting::alone(b"a daemon"))
        .expect("a test image");
    let entries = moded_entries_of(&layer_of(&shipped, &tested));
    let bytes_at = |path: &str| {
        entries.iter().find(|(at, _, _)| at == path).map_or_else(
            || panic!("{path} is not laid"),
            |(_, _, bytes)| bytes.as_slice(),
        )
    };
    // Every file and link laid over the root, and the one directory laid
    // for itself, the fixtures', each as the root's path, in order.
    let mut parts: Vec<&str> = entries
        .iter()
        .filter(|(path, mode, _)| {
            *mode & 0o170_000 != 0o040_000 || path == "atomos/test/usr/lib/atomos/fixtures"
        })
        .filter_map(|(path, _, _)| path.strip_prefix("atomos/test"))
        .collect();
    parts.sort_unstable();
    assert_eq!(
        String::from_utf8_lossy(bytes_at("atomos/test/usr/lib/atomos/test-parts")),
        parts
            .iter()
            .flat_map(|part| [*part, "\n"])
            .collect::<String>()
    );
}

/// Verifies: REQ-TESTIMAGE-3. Technique: partition. Oracle: specification.
///
/// The run's own certificate is the test layer's alone (roadmap M8.51):
/// a test image handed the certificates a version is admitted by carries
/// them once, at the image's list below `atomos/test`, which `atomos-init`
/// lays over the root -- and the image that ships, which the test image is
/// made from and leaves as it is, carries no byte of the run's certificate,
/// nor does a test image handed none.
#[test]
fn the_run_s_certificate_is_in_the_test_layer_alone_and_never_in_the_image_that_ships() {
    let held_in = |bytes: &[u8], what: &[u8]| {
        bytes
            .windows(what.len())
            .filter(|window| *window == what)
            .count()
    };
    let run_s = b"-----BEGIN CERTIFICATE-----\nthe run's\n-----END CERTIFICATE-----\n";
    assert_eq!(held_in(SIGNERS.as_bytes(), run_s), 1);
    for virtual_machine in [false, true] {
        let shipped = uki_of(
            &bootable(CAPABLE),
            b"the root",
            virtual_machine,
            "the world\n",
        )
        .expect("an image");
        assert_eq!(held_in(&shipped, run_s), 0);
        let fitting = TestFitting {
            signers: Some(SIGNERS),
            ..TestFitting::alone(b"a daemon")
        };
        let tested = atomos_test_image::tested(&shipped, &fitting).expect("a test image");
        assert_eq!(held_in(&tested, run_s), 1, "{virtual_machine}");
        let laid: Vec<(String, Vec<u8>)> = moded_entries_of(&layer_of(&shipped, &tested))
            .into_iter()
            .filter(|(_, _, bytes)| held_in(bytes, run_s) > 0)
            .map(|(path, _, bytes)| (path, bytes))
            .collect();
        assert_eq!(
            laid,
            [(
                format!("atomos/test{}", atomos_image::admission::SIGNERS),
                SIGNERS.as_bytes().to_vec()
            )]
        );
        let unhanded = atomos_test_image::tested(&shipped, &TestFitting::alone(b"a daemon"))
            .expect("a test image");
        assert_eq!(held_in(&unhanded, run_s), 0);
        assert!(
            !moded_entries_of(&layer_of(&shipped, &unhanded))
                .iter()
                .any(|(path, _, _)| path.ends_with(atomos_image::admission::SIGNERS))
        );
    }
}

/// Verifies: REQ-TESTIMAGE-1, REQ-TESTIMAGE-12, REQ-TESTIMAGE-3, REQ-TESTIMAGE-10. Technique: partition. Oracle: specification.
///
/// Q-184's "what is tested is what ships", and archreview-r9 A-4/A-5: the
/// fitting every test image has and every fitting there is, on a hardware
/// image and a virtual machine's. The shipped image's stub and sections are
/// read back profile by profile with atomos-image's reader, but for the
/// sections the declaration leaves out ([`holds_the_sections`]); the layer
/// is read as `cpio(5)` and held, path by path, mode by mode and fitting by
/// fitting, to the layer written down from the decisions
/// ([`specified_alone`], [`specified_every`]; [`holds_the_layer`]).
#[test]
fn a_test_image_is_the_shipped_image_and_exactly_its_declared_fittings() {
    let image = bootable(CAPABLE);
    for virtual_machine in [false, true] {
        for (fitting, world, asked, specified) in [
            (
                TestFitting::alone(b"a daemon"),
                "the world\n",
                Vec::new(),
                specified_alone(virtual_machine),
            ),
            (
                every_fitting(),
                EVERY_WORLD,
                vec![
                    Fitting::Breaking,
                    Fitting::SelinuxFirst,
                    Fitting::Devices,
                    Fitting::ShortCertificatePeriods,
                    Fitting::UpdatesSaid,
                    Fitting::Vault,
                    Fitting::Signers,
                    Fitting::Radios,
                    Fitting::SetupStandIn,
                    Fitting::JournalSizes,
                    Fitting::CompositorTakenOver,
                    Fitting::SessionLoads,
                    Fitting::Road,
                    Fitting::Sources,
                    Fitting::Measured,
                ],
                specified_every(virtual_machine),
            ),
        ] {
            let case = format!("a virtual machine: {virtual_machine}, asked: {asked:?}");
            let shipped = uki_of(&image, b"the root", virtual_machine, world).expect("an image");
            let tested = atomos_test_image::tested(&shipped, &fitting).expect("a test image");
            let line = line_of(&shipped, &asked);
            holds_the_sections(&shipped, &tested, &line, &case);
            holds_the_layer(
                (&shipped, &tested),
                &fitting,
                (&line, &asked),
                (case.as_str(), specified.as_slice()),
            );
            // Made again, the same bytes (§13): a test image is kept in the
            // cache by the digest of the one it was made from.
            assert_eq!(
                atomos_test_image::tested(&shipped, &fitting).expect("again"),
                tested,
                "{case}"
            );
        }
    }
    // What is no UKI is refused, not fitted.
    assert!(matches!(
        atomos_test_image::tested(b"#!/bin/sh", &TestFitting::alone(b"a daemon")),
        Err(Error::Image(deliver::Error::Uki(_)))
    ));
}

/// Verifies: REQ-TESTIMAGE-1, REQ-TESTIMAGE-3, REQ-ARG-17. Technique: partition. Oracle: specification.
///
/// The fitting every test image has, on a hardware image, with the paths
/// written down from the decisions, never from the declaration: the
/// journal on the console by a drop-in of journald's (Q-184, M4.222), the
/// daemon, what it reads and its unit (Q-184), the world's key (Q-151),
/// the directory the operator's files are placed from,
/// root's alone (M3.151), below `atomos/test`, which `atomos-init` lays
/// over the root, and the test's line at `atomos/cmdline`, where it reads
/// it (decision 0102) -- a newc archive (`cpio(5)`) after the image's own.
#[test]
fn the_fitting_every_test_image_has_lays_the_files_its_decisions_name() {
    let shipped = uki_of(&bootable(CAPABLE), b"the root", false, "the world\n").expect("an image");
    let tested = atomos_test_image::tested(&shipped, &TestFitting::alone(b"a daemon"))
        .expect("a test image");
    let layer = layer_of(&shipped, &tested);
    assert!(layer.starts_with(b"070701"), "a newc archive");
    let entries = moded_entries_of(&layer);
    let line = carried(&tested, Section::Cmdline).expect("a line");
    let unit = "/etc/systemd/system/atomos-testd.service";
    let leaves: BTreeSet<(&str, u32)> = entries
        .iter()
        .filter(|(_, mode, _)| *mode & 0o170_000 != 0o040_000)
        .map(|(path, mode, _)| (path.as_str(), *mode))
        .collect();
    assert_eq!(
        leaves,
        BTreeSet::from([
            (THE_CONSOLE_S.0, 0o100_644),
            ("atomos/test/usr/lib/atomos/atomos-testd", 0o100_755),
            ("atomos/test/usr/lib/atomos/expectations", 0o100_644),
            ("atomos/test/usr/lib/atomos/networks", 0o100_644),
            ("atomos/test/usr/lib/atomos/world", 0o100_644),
            ("atomos/test/usr/lib/atomos/breakers", 0o100_644),
            ("atomos/test/usr/lib/atomos/held-stopped.conf", 0o100_644),
            ("atomos/test/usr/lib/atomos/ended-after.conf", 0o100_644),
            (
                "atomos/test/etc/systemd/system/atomos-testd.service",
                0o100_644
            ),
            (
                "atomos/test/etc/systemd/system/multi-user.target.wants/atomos-testd.service",
                0o120_777
            ),
            // The journal on the harness's line by name (archreview-r9 §8).
            (THE_HARNESS_LINE_S.0, 0o100_644),
            (
                "atomos/test/etc/unbound/atomos.d/90-atomos-test-world.conf",
                0o100_644
            ),
            ("atomos/test/usr/lib/atomos/test-parts", 0o100_644),
            ("atomos/cmdline", 0o100_644),
        ])
        .into_iter()
        .chain(THE_HAND_OVER_S.map(|path| (path, 0o100_644)))
        .collect::<BTreeSet<(&str, u32)>>()
    );
    let bytes_at = |path: &str| {
        entries.iter().find(|(at, _, _)| at == path).map_or_else(
            || panic!("{path} is not laid"),
            |(_, _, bytes)| bytes.as_slice(),
        )
    };
    for (path, bytes) in [
        ("atomos/test/usr/lib/atomos/atomos-testd", &b"a daemon"[..]),
        ("atomos/test/usr/lib/atomos/expectations", b"the claims\n"),
        ("atomos/test/usr/lib/atomos/networks", b"the networks\n"),
        ("atomos/test/usr/lib/atomos/world", b"the world\n"),
        ("atomos/test/usr/lib/atomos/breakers", b"the breakers\n"),
        (
            "atomos/test/etc/systemd/system/multi-user.target.wants/atomos-testd.service",
            b"../atomos-testd.service",
        ),
        ("atomos/cmdline", line),
    ] {
        assert_eq!(bytes_at(path), bytes, "{path}");
    }
    // The journal on the console by a drop-in of journald's (Q-184), which
    // the daemon takes away for the attack round: journald.conf(5)'s
    // section and key, no kernel parameter (measurement 0491).
    assert!(
        String::from_utf8_lossy(bytes_at(THE_CONSOLE_S.0))
            .ends_with("\n[Journal]\nForwardToConsole=yes\n"),
        "the journal on the console"
    );
    the_daemon_s_unit_starts_it_on_its_claims(&String::from_utf8_lossy(bytes_at(&format!(
        "atomos/test{unit}"
    ))));
    assert!(
        entries.contains(&(
            "atomos/test/usr/lib/atomos/fixtures".to_owned(),
            0o040_700,
            Vec::new()
        )),
        "the fixtures' directory is root's alone"
    );
    assert!(
        layer
            .windows(b"TRAILER!!!".len())
            .any(|window| window == b"TRAILER!!!"),
        "the archive is closed"
    );
}

/// Verifies: REQ-TESTIMAGE-15. Technique: decision-table -- the image as it
/// ships, its test image as every test image is, and one that asks for
/// `SELinux` first, of a hardware image and a virtual machine's. Oracle:
/// specification -- the word `lsm=` only on the line of the test image
/// that asks, after the image's own words and before the harness's, in
/// `.cmdline`, in atomos Setup's and where `atomos-init` reads it alike
/// ([`holds_the_sections`], [`holds_the_layer`]); the image that ships
/// names no order of its own -- an absence that is the requirement
/// itself, held on the built artefact (CONTRIBUTING rule 17).
#[test]
fn selinux_starts_first_only_on_a_test_image_that_asks_for_it() {
    let image = bootable(CAPABLE);
    let ordered = |line: &str| -> Vec<String> {
        line.split(' ')
            .filter(|word| word.starts_with("lsm="))
            .map(str::to_owned)
            .collect()
    };
    for virtual_machine in [false, true] {
        let shipped =
            uki_of(&image, b"the root", virtual_machine, "the world\n").expect("an image");
        let own = std::str::from_utf8(carried(&shipped, Section::Cmdline).expect("a line"))
            .expect("text");
        assert_eq!(ordered(own), Vec::<String>::new(), "{own}");
        for (exclusive_module, asked, said) in [
            (ExclusiveModule::AsShipped, Vec::new(), Vec::new()),
            (
                ExclusiveModule::Selinux,
                vec![Fitting::SelinuxFirst],
                vec![atomos_image_names::SELINUX_FIRST.to_owned()],
            ),
        ] {
            let case = format!("a virtual machine: {virtual_machine}, {exclusive_module:?}");
            let fitting = TestFitting {
                exclusive_module,
                ..TestFitting::alone(b"a daemon")
            };
            let tested = atomos_test_image::tested(&shipped, &fitting).expect("a test image");
            let line = line_of(&shipped, &asked);
            assert_eq!(ordered(&line), said, "{case}");
            holds_the_sections(&shipped, &tested, &line, &case);
            holds_the_layer(
                (&shipped, &tested),
                &fitting,
                (&line, &asked),
                (case.as_str(), specified_alone(virtual_machine).as_slice()),
            );
        }
    }
}

/// Verifies: REQ-TESTIMAGE-1. Technique: partition. Oracle: specification.
///
/// Decision 0061: the signed command line names the system by the root
/// hash of its image, in the shipped image and the one a test boots alike;
/// one root and a second, held to the verity the image was laid out with.
#[test]
fn the_root_hash_on_a_test_image_s_line_is_the_system_image_s_own() {
    let system = b"the system image";
    let shipped = uki(&bootable(CAPABLE), system, false).expect("an image");
    let tested = atomos_test_image::tested(&shipped, &TestFitting::alone(b"a daemon"))
        .expect("a test image");
    let expected = held(system).verity;
    let line = String::from_utf8(carried(&tested, Section::Cmdline).expect("a line").to_vec())
        .expect("text");
    let root =
        atomos_image_names::parameter(&line, atomos_image_names::ROOT_HASH).expect("a root hash");
    assert_eq!(root, expected.root_hash(), "{line}");
    assert!(line.contains(&expected.cmdline()), "{line}");
    assert!(line.contains("systemd.gpt_auto=0"), "{line}");
    assert_ne!(root, held(b"another system").verity.root_hash());
}

/// Verifies: REQ-TESTIMAGE-12. Technique: partition. Oracle: relation.
///
/// Decision 0102, on both kinds of machine: the test's line over the
/// image's in the initrd, where `atomos-init` reads it, is the bytes of the
/// test image's own `.cmdline`.
#[test]
fn the_test_s_layer_carries_the_test_s_command_line_where_atomos_init_reads_it() {
    let image = bootable(CAPABLE);
    for virtual_machine in [false, true] {
        let shipped = uki(&image, b"the root", virtual_machine).expect("an image");
        let tested = atomos_test_image::tested(&shipped, &TestFitting::alone(b"a daemon"))
            .expect("a test image");
        let entries = entries_of(&layer_of(&shipped, &tested));
        let line = entries
            .iter()
            .find(|(name, _)| name == deliver::COMMAND_LINE)
            .map_or_else(
                || panic!("no {} in the layer", deliver::COMMAND_LINE),
                |(_, line)| line.clone(),
            );
        assert_eq!(
            line,
            carried(&tested, Section::Cmdline).expect("a command line"),
            "a virtual machine: {virtual_machine}"
        );
    }
}

/// Verifies: REQ-TESTIMAGE-1, REQ-TESTIMAGE-12. Technique: state-transition. Oracle: reference.
///
/// Roadmap M8.24 with decision 0065, before and after the run's own policy
/// is signed in: a test image's Setup has the test's line and keeps it; the
/// policy is the system's alone, as the policy's own reader holds it.
#[test]
fn a_test_image_s_setup_has_the_test_s_line_and_keeps_it_under_a_policy() {
    let shipped = uki(&bootable(CAPABLE), b"the root", false).expect("an image");
    let setup = atomos_image::pcr::SETUP_PROFILE;
    let setup_line = |image: &[u8]| {
        String::from_utf8(
            carried_in(image, Section::Cmdline, setup)
                .expect("Setup's line")
                .to_vec(),
        )
        .expect("text")
    };
    let tested = atomos_test_image::tested(&shipped, &TestFitting::alone(b"a daemon"))
        .expect("a test image");
    let tested_line =
        String::from_utf8(carried(&tested, Section::Cmdline).expect("a line").to_vec())
            .expect("text");
    assert_ne!(
        tested_line.as_bytes(),
        carried(&shipped, Section::Cmdline).expect("a line")
    );
    assert_eq!(
        setup_line(&tested),
        format!(
            "{tested_line} systemd.unit={}",
            atomos_config::schema::SETUP_TARGET
        )
    );
    let signed = deliver::with_policy(&tested, common::signing()).expect("signed");
    assert_eq!(setup_line(&signed), setup_line(&tested));
    assert!(carried_in(&signed, Section::PcrSignature, 0).is_ok());
    assert!(carried_in(&signed, Section::PcrSignature, setup).is_err());
    for image in [&tested, &signed] {
        assert_eq!(
            carried_in(image, Section::OsRelease, setup).expect("Setup's"),
            carried(image, Section::OsRelease).expect("the image's"),
            "Setup's release is the image's own"
        );
    }
    // A test image names no key, and so no key signs a policy over it.
    assert!(matches!(
        common::signing().pcr_signature(&tested),
        Err(atomos_engine::signing::Error::Mismatched)
    ));
}

/// Verifies: REQ-TESTIMAGE-12. Technique: partition. Oracle: specification.
#[test]
fn a_test_image_is_the_shipped_image_with_a_serial_line() {
    let image = bootable(CAPABLE);
    let shipped = uki(&image, b"x", false).expect("an image");
    let tested = atomos_test_image::tested(&shipped, &TestFitting::alone(b"a daemon"))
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
    assert!(!shipped.contains("console="), "not on a shipped image");
    // The harness's second serial line named, and the console the kernel
    // takes where none is named, the screen's, named last after it, so that
    // it stays `/dev/console`: the first serial line stays the machine's
    // own (archreview-r9 item 3 and §8).
    assert!(tested.contains(" console=ttyS1 console=tty0 "), "{tested}");
    assert!(!tested.contains("console=ttyS0"), "{tested}");

    // Both images refuse unsigned modules, which is what replaced locking
    // module loading after boot (§12, Q-064), and carry every other word that
    // hardens the kernel. A test image that did not would be a test of a
    // different machine.
    for image in [&shipped, &tested] {
        let words: Vec<&str> = image.split(' ').collect();
        assert!(words.contains(&"lockdown=integrity"), "{image}");
        assert!(words.contains(&"module.sig_enforce=1"), "{image}");
        // Booted as a machine without a desktop session is (`booted`):
        // the hardening of its ptrace scope, 2.
        for word in atomos_config::expectations::kernel_command_line(
            atomos_config::expectations::PtraceScope::Administrators,
        ) {
            assert!(words.contains(&word), "{word} is missing: {image}");
        }
        // And every image's words of its memory (decision 0443): a test
        // machine's memory takes huge pages as a shipped one's does.
        for word in atomos_config::expectations::MEMORY_COMMAND_LINE {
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
    // A service that failed says why in the journal, which a harness cannot
    // log in to read -- forwarded by a drop-in of the layer's, never by the
    // kernel's parameter, which would override the attack round's taking
    // it away (measurement 0491).
    assert!(!tested.contains("forward_to_console"), "{tested}");
    // Every record of the kernel's audit reaches its log under test: no
    // rate limit drops one uncounted (roadmap M4.97); the shipped image
    // keeps the kernel's limit.
    assert!(
        tested
            .split_whitespace()
            .any(|word| word == "sysctl.kernel.printk_ratelimit=0"),
        "{tested}"
    );
    assert!(!shipped.contains("printk_ratelimit"), "{shipped}");
    // debugfs is the test's alone: the line's kernel gives it only where
    // the command line asks (roadmap M24.106).
    assert!(
        tested.split_whitespace().any(|word| word == "debugfs=on"),
        "{tested}"
    );
    assert!(!shipped.contains("debugfs"), "{shipped}");

    // A virtual machine's image has its console on the screen and the first
    // serial line; its test image keeps both, and the serial one is the
    // harness's: the kernel binds one serial port, the first named, so it
    // names no second.
    let virtual_machine = uki(&image, b"x", true).expect("an image");
    let own = cmdline(&virtual_machine);
    assert!(own.ends_with(" console=tty0 console=ttyS0"), "{own}");
    let tested_vm = cmdline(
        &atomos_test_image::tested(&virtual_machine, &TestFitting::alone(b"a daemon"))
            .expect("a test image"),
    );
    assert_eq!(
        tested_vm.strip_prefix(own.as_str()),
        tested
            .strip_prefix(shipped.as_str())
            .and_then(|fitted| fitted.strip_prefix(" console=ttyS1 console=tty0")),
        "{tested_vm}"
    );
    assert!(!tested_vm.contains("console=ttyS1"), "{tested_vm}");
}

/// Verifies: REQ-TESTIMAGE-1. Technique: partition. Oracle: reference.
#[test]
fn a_test_image_is_given_a_policy_of_keys_of_the_run_s_own() {
    // Decision 0065: a test image carries no policy of the machine's keys,
    // and one that boots the TPM path is given one of keys of the run's own
    // -- every section but the policy's the test image's, byte for byte, the
    // first key's public half in `.pcrpkey`, the `ready` phase's at the end
    // of the initramfs after the test image's, and PCR 11 as the stub will
    // measure the image, signed with each for its phase, in `.pcrsig`.
    let image = bootable(CAPABLE);
    let shipped = uki(&image, b"the root filesystem", true).expect("an image");
    let tested = atomos_test_image::tested(&shipped, &TestFitting::alone(b"a daemon"))
        .expect("a test image");
    let run = atomos_engine::signing::Signing::new(
        atomos_build_signer::Keys::of_a_test_run()
            .expect("keys of the run's own")
            .on_a_thread()
            .expect("a thread of its own"),
    );
    let given = deliver::with_policy(&tested, &run).expect("given a policy");
    for section in Section::ALL {
        match section {
            Section::PcrPublicKey => assert_eq!(
                carried(&given, section).expect("carried"),
                run.policy().expect("its public half").pem()
            ),
            Section::Initrd => assert_eq!(
                carried(&given, section).expect("carried"),
                [
                    carried(&tested, section).expect("carried"),
                    &run.laid().expect("laid")
                ]
                .concat(),
                "the test image's, then the `ready` phase's key"
            ),
            Section::PcrSignature => assert_eq!(
                carried(&given, section).expect("carried"),
                run.pcr_signature(&given).expect("signed").as_slice(),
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
}

/// Verifies: REQ-TESTIMAGE-4. Technique: partition. Oracle: specification.
#[test]
fn a_domain_kept_is_told_the_world_s_provider_in_a_test_alone() {
    // Q-135, Q-169: the machine asks its domain's provider over TLS alone
    // -- dyndns2's update and `address_from` over HTTPS, a DNS UPDATE over
    // DNS over TLS (RFC 7858) -- so the program is told the authority that
    // certifies the provider the world stands for, in the test's layer,
    // whichever way it keeps the domain.
    let image = bootable(CAPABLE);
    let layer = |world: &str| {
        let shipped = uki_of(&image, b"the root", true, world).expect("an image");
        let tested = atomos_test_image::tested(&shipped, &TestFitting::alone(b"a daemon"))
            .expect("a test image");
        let alone = unlaid(carried(&shipped, Section::Initrd).expect("an initrd")).len();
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
        "dyndns\trfc2136\tns1.example.net\toffice.example.com\tkey\ttsig\t-\n",
    ] {
        let asking = layer(world);
        for said in told {
            assert!(asking.contains(said), "{said} for {world:?}");
        }
    }
}

/// Verifies: REQ-TESTIMAGE-4. Technique: partition. Oracle: specification.
#[test]
fn a_page_the_project_asks_is_trusted_from_the_world_in_a_test_alone() {
    // M1.7: where a claim asks a page the project's tests name, which the
    // world serves in a test, the daemon is told the authority the world is
    // certified by, beside the machine's own; with no page, nothing.
    let image = bootable(CAPABLE);
    let layer = |world: &str| {
        let shipped = uki_of(&image, b"the root", true, world).expect("an image");
        let tested = atomos_test_image::tested(&shipped, &TestFitting::alone(b"a daemon"))
            .expect("a test image");
        let alone = unlaid(carried(&shipped, Section::Initrd).expect("an initrd")).len();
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
    // A world that serves a clock alone: the time service is told the
    // authority (decision 0207), the daemon nothing.
    let unasked = layer("clock\tptbtime1.ptb.de\n");
    assert!(!unasked.contains("atomos-testd.service.d"), "{unasked}");
    let unclocked = layer("resolver\t192.0.2.53\t-\n");
    assert!(
        !unclocked.contains("test-world/authority.pem"),
        "{unclocked}"
    );
}

/// Verifies: REQ-TESTIMAGE-4. Technique: partition. Oracle: specification.
#[test]
fn the_threat_feeds_are_trusted_from_the_world_in_a_test_alone() {
    // Decision 0089: the world serves the DNS threat feeds in a test, and
    // the fetcher is told the authority it is certified by; a machine that
    // fetches none is told nothing.
    let image = bootable(CAPABLE);
    let layer = |world: &str| {
        let shipped = uki_of(&image, b"the root", true, world).expect("an image");
        let tested = atomos_test_image::tested(&shipped, &TestFitting::alone(b"a daemon"))
            .expect("a test image");
        let alone = unlaid(carried(&shipped, Section::Initrd).expect("an initrd")).len();
        String::from_utf8_lossy(&carried(&tested, Section::Initrd).expect("an initrd")[alone..])
            .into_owned()
    };
    let fetching = layer("feed\tfeodo\t-\t-\n");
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

/// Verifies: REQ-TESTIMAGE-4. Technique: partition. Oracle: specification.
#[test]
fn the_receiver_of_the_journal_is_trusted_from_the_world_in_a_test_alone() {
    // Roadmap M7.5: a test stands the receiver the machine ships its journal
    // to, certified by the world's authority, which the shipper is told, by
    // the receiver's name on the host, which the shipper's unit alone
    // resolves; a machine that ships nothing is told nothing.
    let image = bootable(CAPABLE);
    let layer = |world: &str| {
        let shipped = uki_of(&image, b"the root", true, world).expect("an image");
        let tested = atomos_test_image::tested(&shipped, &TestFitting::alone(b"a daemon"))
            .expect("a test image");
        let alone = unlaid(carried(&shipped, Section::Initrd).expect("an initrd")).len();
        String::from_utf8_lossy(&carried(&tested, Section::Initrd).expect("an initrd")[alone..])
            .into_owned()
    };
    let shipping = layer("telemetry\thttps://telemetry.office.example.com:4318/otlp\t-\n");
    for said in [
        "etc/systemd/system/atomos-node-journal.service.d/95-atomos-test-world.conf",
        "a receiver the shipper refuses",
        "Environment=SSL_CERT_DIR=/etc/ssl/certs:/usr/lib/atomos/test-world\n",
        "BindReadOnlyPaths=/usr/lib/atomos/test-world/hosts:/etc/hosts\n",
        "usr/lib/atomos/test-world/authority.pem",
        "usr/lib/atomos/test-world/hosts",
        "127.0.0.1\tlocalhost\n10.0.2.2\ttelemetry.office.example.com\n",
    ] {
        assert!(shipping.contains(said), "{said}");
    }
    assert!(!shipping.contains("atomos-testd.service.d"), "no page");
    assert!(
        !shipping.contains("atomos-node-security.service.d"),
        "{shipping}"
    );
    // A security receiver beside it (roadmap M7.55): its shipper's unit is
    // told the same, and its name resolves to the host too.
    let secured = layer(
        "telemetry\thttps://telemetry.office.example.com:4318/otlp\t-\n\
         siem\thttps://siem.office.example.com:6514\n",
    );
    for said in [
        "etc/systemd/system/atomos-node-journal.service.d/95-atomos-test-world.conf",
        "etc/systemd/system/atomos-node-security.service.d/95-atomos-test-world.conf",
        "127.0.0.1\tlocalhost\n10.0.2.2\ttelemetry.office.example.com\n10.0.2.2\t\
         siem.office.example.com\n",
    ] {
        assert!(secured.contains(said), "{said}");
    }
    // The metrics' shipper is given the same view where the machine ships
    // its metrics too (roadmap M7.2), and none where it does not.
    assert!(
        !shipping.contains("atomos-node-metrics.service.d"),
        "{shipping}"
    );
    let metered = layer("telemetry\thttps://telemetry.office.example.com:4318/otlp\tmetrics\n");
    assert!(
        metered
            .contains("etc/systemd/system/atomos-node-metrics.service.d/95-atomos-test-world.conf"),
        "{metered}"
    );
    let unshipped = layer("clock\tptbtime1.ptb.de\n");
    assert!(
        !unshipped.contains("atomos-node-journal.service.d")
            && !unshipped.contains("test-world/hosts"),
        "{unshipped}"
    );
}

/// Verifies: REQ-TESTIMAGE-4. Technique: partition. Oracle: specification.
#[test]
fn the_world_s_clock_is_trusted_by_the_time_service_in_a_test_alone() {
    // Q-150, decision 0207: where the world serves a clock, the time
    // service -- every machine's keeper of its clock, one that serves time
    // as well -- is told its authority by a drop-in over its unit, beside
    // the machine's own, the file the image ships the same, tested or not;
    // a world with no clock tells the time service nothing.
    let image = bootable(CAPABLE);
    let layer = |world: &str| {
        let shipped = uki_of(&image, b"the root", true, world).expect("an image");
        let tested = atomos_test_image::tested(&shipped, &TestFitting::alone(b"a daemon"))
            .expect("a test image");
        let alone = unlaid(carried(&shipped, Section::Initrd).expect("an initrd")).len();
        String::from_utf8_lossy(&carried(&tested, Section::Initrd).expect("an initrd")[alone..])
            .into_owned()
    };
    let clocked = layer("clock\tptbtime1.ptb.de\n");
    for said in [
        "etc/systemd/system/atomos-time.service.d/95-atomos-test-world.conf",
        "the authority the world's clock is certified by",
        "Environment=SSL_CERT_DIR=/etc/ssl/certs:/usr/lib/atomos/test-world\n",
        "usr/lib/atomos/test-world/authority.pem",
    ] {
        assert!(clocked.contains(said), "{said}");
    }
    let unclocked = layer("resolver\t192.0.2.53\t-\n");
    assert!(!unclocked.contains("atomos-time.service.d"), "{unclocked}");
    // The image that ships carries none of it.
    let shipped = uki_of(&image, b"the root", true, "clock\tptbtime1.ptb.de\n").expect("an image");
    let own = String::from_utf8_lossy(carried(&shipped, Section::Initrd).expect("an initrd"))
        .into_owned();
    assert!(
        !own.contains("atomos-time.service.d/95-atomos-test-world"),
        "shipped"
    );
}

/// Verifies: REQ-TESTIMAGE-4. Technique: partition. Oracle: specification.
#[test]
fn a_resolver_asked_over_tls_is_trusted_from_the_world_in_a_test_alone() {
    // RFC 7858: where the machine asks the world's resolvers over TLS, its
    // Unbound is told the authority they are certified by, beside the
    // bundle the image names, and so is the daemon, whose claim asks one
    // with dig; in the clear, the world's key alone.
    let image = bootable(CAPABLE);
    let layer = |world: &str| {
        let shipped = uki_of(&image, b"the root", true, world).expect("an image");
        let tested = atomos_test_image::tested(&shipped, &TestFitting::alone(b"a daemon"))
            .expect("a test image");
        let alone = unlaid(carried(&shipped, Section::Initrd).expect("an initrd")).len();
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
    let files = atomos_test_image::layer::trusting_the_world("resolver\t9.9.9.9\tdns.quad9.net\n")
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

/// The test's archive of an image that joins the WLANs `aired` names.
fn aired_layer(aired: &'static [Aired<'static>]) -> Vec<u8> {
    let shipped = uki(&bootable(CAPABLE), b"the root", true).expect("an image");
    let tested = atomos_test_image::tested(
        &shipped,
        &TestFitting {
            aired,
            ..TestFitting::alone(b"a daemon")
        },
    )
    .expect("a test image");
    let alone = unlaid(carried(&shipped, Section::Initrd).expect("an initrd")).len();
    carried(&tested, Section::Initrd).expect("an initrd")[alone..].to_vec()
}

/// What the test daemon's unit, `said`, a test image lays, starts it as:
/// `verify` on its claims, its words held for the daemon's tree; and a
/// service that serves, whose ordered stop is no failure.
fn the_daemon_s_unit_starts_it_on_its_claims(said: &str) {
    let started = daemon_started(said);
    assert_eq!(
        started,
        [["verify", "/usr/lib/atomos/expectations"]],
        "the daemon's unit starts it on its claims"
    );
    held_by_testd("verify", &started);
    // The daemon serves: its start ends once its program runs, so that no
    // start job of the machine's stays under way for its life, keeping
    // systemd's timer of the jobs in progress waking PID 1 (roadmap
    // M0.466). An ordered stop -- a reboot a test asks for -- ends it by
    // SIGTERM, which systemd counts as a clean end of every type but a
    // oneshot (systemd.service(5), SuccessExitStatus=), so it is never
    // taken for the daemon's death; and its unit ends with it, so that
    // systemd says its end on the console whatever ended it.
    assert!(
        said.contains("\nType=exec\n")
            && !said.contains("SuccessExitStatus=")
            && !said.contains("RemainAfterExit="),
        "the daemon's unit serves, and an ordered stop of it is no failure: {said}"
    );
}

/// The test daemon's own words of each of `unit`'s `ExecStart=` lines, the
/// words systemd hands the daemon (D-20261223-0659-4). A test's: it fails
/// where a line starts another program.
fn daemon_started(unit: &str) -> Vec<Vec<String>> {
    atomos_testkit::command_line::unit_commands(unit, "ExecStart")
        .unwrap_or_else(|why| panic!("{why}"))
        .into_iter()
        .map(|(_, words)| {
            assert_eq!(
                words.first().map(String::as_str),
                Some("/usr/lib/atomos/atomos-testd"),
                "{unit}"
            );
            words[1..].to_vec()
        })
        .collect()
}

/// `starts`, the test daemon's own words of each, held to this crate's
/// golden of `place` for the daemon's own tests to read by its tree
/// (REQ-ARG-17, `atomos_testkit::command_line::held_starts`): this crate
/// links no program's library (C-DEPS-3).
fn held_by_testd(place: &str, starts: &[Vec<String>]) {
    atomos_testkit::command_line::held_starts(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
        "atomos-testd",
        place,
        starts,
    );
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

/// Verifies: REQ-TPM-14. Technique: partition. Oracle: specification.
///
/// No file, two files, a file twice, a file where another part lies, and
/// places that are none: the test layer's parts, each once.
#[test]
fn a_test_lays_the_files_it_stands_in_with_each_once_and_nothing_where_it_names_none() {
    let shipped = uki(&bootable(CAPABLE), b"the root", true).expect("an image");
    let made = |laid: &[Laid]| {
        atomos_test_image::tested(
            &shipped,
            &TestFitting {
                laid,
                ..TestFitting::alone(b"a daemon")
            },
        )
    };
    // None laid: the test image as it was, byte for byte.
    assert_eq!(
        made(&[]).expect("a test image"),
        atomos_test_image::tested(&shipped, &TestFitting::alone(b"a daemon"))
            .expect("a test image")
    );
    let file = |path: &str, bytes: &[u8]| {
        Laid::file(path, 0o644, bytes.to_vec()).expect("a place of the root's")
    };
    let two = [
        file(
            "/etc/systemd/system/atomos-test-caller.service",
            b"[Unit]\n",
        ),
        Laid::link(
            "/etc/systemd/system/sysinit.target.wants/atomos-test-caller.service",
            "/etc/systemd/system/atomos-test-caller.service",
        )
        .expect("a place of the root's"),
    ];
    let tested = made(&two).expect("a test image");
    let alone = unlaid(carried(&shipped, Section::Initrd).expect("an initrd")).len();
    let entries = entries_of(&carried(&tested, Section::Initrd).expect("an initrd")[alone..]);
    assert_eq!(
        laid_at(&entries, "/etc/systemd/system/atomos-test-caller.service"),
        "[Unit]\n"
    );
    assert_eq!(
        laid_at(
            &entries,
            "/etc/systemd/system/sysinit.target.wants/atomos-test-caller.service"
        ),
        "/etc/systemd/system/atomos-test-caller.service"
    );
    for nowhere in ["etc/passwd", "/etc/../passwd"] {
        assert!(
            matches!(
                Laid::file(nowhere, 0o644, Vec::new()),
                Err(Error::Unplaced { .. })
            ),
            "{nowhere}"
        );
    }
    // Each once: the same place twice, or one another part lays, refused.
    for twice in [
        vec![two[0].clone(), two[0].clone()],
        vec![file(
            "/etc/systemd/system/atomos-testd.service",
            b"another\n",
        )],
    ] {
        assert!(
            matches!(
                made(&twice),
                Err(Error::Initramfs(atomos_initramfs::Error::Duplicate(_)))
            ),
            "{twice:?}"
        );
    }
    // A place that is none of the root's.
    for nowhere in [
        "etc/passwd",
        "/etc/../passwd",
        "/etc//passwd",
        "/./etc",
        "/",
    ] {
        assert!(
            matches!(
                Laid::link(nowhere, "/elsewhere"),
                Err(Error::Unplaced { .. })
            ),
            "{nowhere}"
        );
    }
}

/// Verifies: REQ-TESTIMAGE-9. Technique: partition. Oracle: specification.
#[test]
fn a_machine_pushed_to_has_its_writers_say_what_they_do_on_the_console_in_a_test_alone() {
    // Decision 0098: in a test, each slot's writer says what it does on the
    // console too, which the harness reads -- and nothing else of the
    // updater's is laid; nothing at all where the test says nothing of
    // updates.
    let shipped = uki(&bootable(CAPABLE), b"the root", true).expect("an image");
    let layer = |update| {
        let tested = atomos_test_image::tested(
            &shipped,
            &TestFitting {
                updates_said: update,
                ..TestFitting::alone(b"a daemon")
            },
        )
        .expect("a test image");
        let alone = unlaid(carried(&shipped, Section::Initrd).expect("an initrd")).len();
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

/// Verifies: REQ-TESTIMAGE-9. Technique: partition. Oracle: specification.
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

/// Verifies: REQ-TESTIMAGE-6, REQ-TESTIMAGE-9, REQ-ARG-17. Technique: scenario. Oracle: specification.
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
    let started = daemon_started(&unit);
    assert_eq!(started, [["air", "/usr/lib/atomos/test-radios"]], "{unit}");
    held_by_testd("air", &started);
    assert!(unit.contains("Before=NetworkManager.service"), "{unit}");
    assert!(
        entries.iter().any(|(name, _)| name
            .ends_with("/etc/systemd/system/multi-user.target.wants/atomos-test-radios.service")),
        "the unit is started"
    );
}

/// Verifies: REQ-TESTIMAGE-7. Technique: exhaustive. Oracle: invariant.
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
    assert_eq!(
        held,
        [
            "atomos-test-journal@.service",
            "atomos-test-radios.service",
            "atomos-testd.service"
        ]
    );
}

/// Verifies: REQ-TESTIMAGE-7. Technique: exhaustive. Oracle: invariant.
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
        [
            "atomos-test-journal@.service",
            "atomos-test-radios.service",
            "atomos-testd.service"
        ]
    );
}

/// Verifies: REQ-TESTIMAGE-3. Technique: partition. Oracle: specification.
#[test]
fn a_test_machine_hands_its_journal_to_its_harness_on_the_port_it_is_given() {
    // Technique: the layer read as the machine reads it -- journald's
    // drop-in, the rule udev applies to the port's device, the socket it
    // starts and the unit an instance of which copies journald's connection
    // onto the port. Oracle: docs/boot/testd.md, "Its journal, as it is
    // written": journald forwards every entry, in its export format, to a
    // socket that listens only where the port is, started by the port's
    // appearance alone; neither the socket, the copier nor the test's
    // slices are stopped by a stop of the machine.
    let laid = aired_layer(&AIRED);
    let file = |path: &str| {
        let name = format!("{}{path}", deliver::TEST_LAYER);
        entries_of(&laid)
            .into_iter()
            .find(|(laid, _)| *laid == name)
            .map_or_else(
                || panic!("{name} is laid"),
                |(_, content)| String::from_utf8(content).expect("text"),
            )
    };
    let has = |text: &str, lines: &[&str]| {
        for line in lines {
            assert!(text.lines().any(|said| said == *line), "{line}:\n{text}");
        }
    };
    has(
        &file("/etc/systemd/journald.conf.d/50-atomos-test-journal.conf"),
        &[
            "[Journal]",
            "ForwardToSocket=/run/atomos-test-journal.socket",
        ],
    );
    let rule = file("/etc/udev/rules.d/90-atomos-test-journal.rules");
    has(
        &rule,
        &[
            "SUBSYSTEM==\"virtio-ports\", ATTR{name}==\"de.ts13.atomos.journal\", \
           TAG+=\"systemd\", ENV{SYSTEMD_WANTS}+=\"atomos-test-journal.socket\"",
        ],
    );
    assert_eq!(
        atomos_test_world::JOURNAL_HANDED,
        "atomos-test-journal.socket"
    );
    assert_eq!(
        atomos_test_image::layer::JOURNAL_DEVICE,
        "/dev/virtio-ports/de.ts13.atomos.journal"
    );
    has(
        &file("/etc/systemd/system/atomos-test-journal.socket"),
        &[
            "DefaultDependencies=no",
            "BindsTo=dev-virtio\\x2dports-de.ts13.atomos.journal.device",
            "After=dev-virtio\\x2dports-de.ts13.atomos.journal.device",
            "ListenStream=/run/atomos-test-journal.socket",
            "SocketMode=0600",
            "Accept=yes",
            "MaxConnections=1",
        ],
    );
    has(
        &file("/etc/systemd/system/atomos-test-journal@.service"),
        &[
            "DefaultDependencies=no",
            "Slice=atomos-test.slice",
            "PrivatePIDs=yes",
            "KillSignal=SIGKILL",
            "PrivateTmp=disconnected",
            "DeviceAllow=/dev/virtio-ports/de.ts13.atomos.journal w",
            "DevicePolicy=closed",
            "OOMScoreAdjust=-1000",
            "RuntimeDirectory=atomos-test-journal",
            "RuntimeDirectoryMode=0700",
            "RuntimeDirectoryPreserve=yes",
            "StandardInput=socket",
            "StandardOutput=file:/dev/virtio-ports/de.ts13.atomos.journal",
            "ExecStart=@/usr/lib/atomos/atomos-testd @atomos-test-journal hand-journal",
        ],
    );
    for slice in ["atomos.slice", "atomos-test.slice"] {
        has(
            &file(&format!("/etc/systemd/system/{slice}")),
            &["[Unit]", "DefaultDependencies=no"],
        );
    }
    // No target's link wants the socket: the rule starts it as the port
    // appears, and Setup's stand-in, which asks for it by its own
    // `Wants=`, waits for it to listen.
    assert!(
        entries_of(&laid)
            .iter()
            .all(|(name, _)| !name.contains(".wants/atomos-test-journal")),
        "no target's link wants it"
    );
}

/// Verifies: REQ-TESTIMAGE-9. Technique: boundary. Oracle: specification.
#[test]
fn the_test_s_radios_are_told_apart_as_the_kernel_numbers_them() {
    assert_eq!(simulated_radio(0), "02:00:00:00:00:00");
    assert_eq!(simulated_radio(1), "02:00:00:00:01:00");
    assert_eq!(simulated_radio(300), "02:00:00:01:2c:00");
}

/// Verifies: REQ-TESTIMAGE-6. Technique: partition. Oracle: specification.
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
        let tested = atomos_test_image::tested(
            &shipped,
            &TestFitting {
                vault: shadow,
                ..TestFitting::alone(b"a daemon")
            },
        )
        .expect("a test image");
        let alone = unlaid(carried(&shipped, Section::Initrd).expect("an initrd")).len();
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

/// Verifies: REQ-TESTIMAGE-8, REQ-VAULT-346. Technique: partition.
/// Oracle: specification.
#[test]
fn a_test_stands_in_for_setup_wherever_the_vault_opens_at_boot_and_nowhere_else() {
    // Decision 0258 as amended 2026-12-23 and D-20261224-0120: the stand-in
    // is a program of the test's layer that installs the device's vault
    // with the credential the test hands it once, through atomos-tpm's one
    // way, where Setup puts it -- sealing the device's key under the moment
    // of the next start where the TPM opens the vault, wrapping it under the
    // image's key where a passphrase does -- at the first start alone,
    // before the keyring's units, after systemd's that measure into a PCR;
    // wanted where sysinit.target is, and the machine started again after
    // it. Technique: equivalence partitions (each way, without a program).
    // Oracle: the test layer itself, read as cpio(5) with each entry's mode.
    use atomos_config::schema::vault::{EARLY_UNIT, KEYRING_UNIT, SEALED, WRAPPED};
    let shipped = uki(&bootable(CAPABLE), b"the root", true).expect("an image");
    let layer = |setup| {
        let tested = atomos_test_image::tested(
            &shipped,
            &TestFitting {
                setup,
                ..TestFitting::alone(b"a daemon")
            },
        )
        .expect("a test image");
        let alone = unlaid(carried(&shipped, Section::Initrd).expect("an initrd")).len();
        moded_entries_of(&carried(&tested, Section::Initrd).expect("an initrd")[alone..])
    };
    let laid = |path: &str| format!("{}{path}", deliver::TEST_LAYER);
    let (carried_vault, recovery) = (
        atomos_config::schema::vault::CARRIED,
        atomos_config::schema::update::RECOVERY,
    );
    for (way, ended, words) in [
        (
            Unlock::Tpm,
            SEALED,
            format!(
                "tpm %d/{SETUP_CREDENTIAL} {carried_vault} {recovery} \
                 /run/systemd/tpm2-pcr-public-key.pem {SEALED}"
            ),
        ),
        (
            Unlock::Passphrase,
            WRAPPED,
            format!(
                "passphrase %d/{SETUP_CREDENTIAL} {carried_vault} \
                 {recovery} {SEALED}"
            ),
        ),
        (
            Unlock::Hypervisor,
            WRAPPED,
            format!(
                "passphrase %d/{SETUP_CREDENTIAL} {carried_vault} \
                 {recovery} {SEALED}"
            ),
        ),
    ] {
        let standing = layer(Some((&b"the stand-in"[..], way)));
        assert!(
            standing.contains(&(laid(SETUP_PROGRAM), 0o100_755, b"the stand-in".to_vec())),
            "the program, as handed, executable: {:?}",
            standing
                .iter()
                .map(|(name, mode, _)| (name, mode))
                .collect::<Vec<_>>()
        );
        let unit = standing
            .iter()
            .find(|(name, _, _)| *name == laid("/etc/systemd/system/atomos-test-setup.service"))
            .map(|(_, _, content)| String::from_utf8_lossy(content).into_owned())
            .expect("the stand-in's unit");
        for line in [
            "DefaultDependencies=no".to_owned(),
            format!("Before={KEYRING_UNIT} {EARLY_UNIT} sysinit.target"),
            // Where the installation's last act is not there yet: the
            // first start.
            format!("ConditionPathExists=!{ended}"),
            // In the test's slice, which the claims pass over: a unit of
            // the test's own, never the machine's.
            format!("Slice={}", atomos_test_world::TEST_SLICE),
            format!("ImportCredential={SETUP_CREDENTIAL}"),
            // The way, the image's key, the vault the image carries, the
            // recovery key it carries, where the TPM opens it its PCR
            // public key, and the seal's place (D-20261224-0120).
            format!("ExecStart={SETUP_PROGRAM} {words}"),
            // Root's, in a PID namespace of its own
            // (hardening:root_in_its_own_pids).
            "PrivatePIDs=yes".to_owned(),
            // And so stopped by SIGKILL, the one signal that reaches it
            // there (the audit's rule of a stop,
            // every_stop_reaches_its_service).
            "KillSignal=SIGKILL".to_owned(),
            "WantedBy=sysinit.target".to_owned(),
        ] {
            assert!(
                unit.contains(&format!("{line}\n")),
                "{way:?}: {line}\n{unit}"
            );
        }
        // Started again once it sealed, as Setup's installation ends, where
        // the seal opens in the next start's moment alone; a key wrap binds
        // to no start, and the start goes on.
        assert_eq!(
            unit.contains("\nSuccessAction=reboot\n"),
            way == Unlock::Tpm,
            "{way:?}: {unit}"
        );
        // One program, one ExecStart: nothing of a shell, and not left
        // active, which would keep its success from starting the machine
        // again.
        assert_eq!(unit.matches("ExecStart=").count(), 1, "{unit}");
        assert!(!unit.contains("RemainAfterExit"), "{unit}");
        assert!(
            standing.contains(&(
                laid("/etc/systemd/system/sysinit.target.wants/atomos-test-setup.service"),
                0o120_777,
                b"../atomos-test-setup.service".to_vec()
            )),
            "linked where sysinit.target wants it"
        );
    }
    assert!(
        layer(None)
            .iter()
            .all(|(entry, _, _)| !entry.contains("atomos-test-setup")),
        "no stand-in where the test says none"
    );
}

/// Verifies: REQ-TPM-22. Technique: partition. Oracle: the test layer
/// itself, read as cpio(5) with each entry's mode.
#[test]
fn a_test_stands_in_for_setup_s_nv_indices_where_the_machine_takes_updates() {
    // Decision 0094 as amended 2026-12-26: nothing at run time defines an
    // NV index of atomos's, so a test machine that takes updates has them
    // defined by the stand-in, as Setup defines them, before the minimum is
    // read and the brake's anchor kept -- the program laid once beside the
    // seal's stand-in where both are asked for.
    use atomos_config::schema::update::{BRAKE_CLOCK, FLOOR};
    let shipped = uki(&bootable(CAPABLE), b"the root", true).expect("an image");
    let layer = |setup, provisioning| {
        let tested = atomos_test_image::tested(
            &shipped,
            &TestFitting {
                setup,
                provisioning,
                ..TestFitting::alone(b"a daemon")
            },
        )
        .expect("a test image");
        let alone = unlaid(carried(&shipped, Section::Initrd).expect("an initrd")).len();
        moded_entries_of(&carried(&tested, Section::Initrd).expect("an initrd")[alone..])
    };
    let laid = |path: &str| format!("{}{path}", deliver::TEST_LAYER);
    let unit_path = laid("/etc/systemd/system/atomos-test-setup-nv.service");
    let program = b"the stand-in";
    let provisioned = layer(None, Some((&program[..], 360)));
    assert!(provisioned.contains(&(laid(SETUP_PROGRAM), 0o100_755, program.to_vec())));
    let unit = provisioned
        .iter()
        .find(|(name, _, _)| *name == unit_path)
        .map(|(_, _, content)| String::from_utf8_lossy(content).into_owned())
        .expect("the stand-in's unit");
    for line in [
        "DefaultDependencies=no".to_owned(),
        format!("Before={FLOOR} {BRAKE_CLOCK} atomos-test-setup.service sysinit.target"),
        "Type=oneshot".to_owned(),
        format!("Slice={}", atomos_test_world::TEST_SLICE),
        format!(
            "ExecStart={SETUP_PROGRAM} {} 360",
            atomos_test_world::SETUP_NV
        ),
        "PrivatePIDs=yes".to_owned(),
        "WantedBy=sysinit.target".to_owned(),
    ] {
        assert!(unit.contains(&format!("{line}\n")), "{line}\n{unit}");
    }
    assert_eq!(unit.matches("ExecStart=").count(), 1, "{unit}");
    assert!(!unit.contains("SuccessAction"), "{unit}");
    assert!(
        provisioned.contains(&(
            laid("/etc/systemd/system/sysinit.target.wants/atomos-test-setup-nv.service"),
            0o120_777,
            b"../atomos-test-setup-nv.service".to_vec()
        )),
        "linked where sysinit.target wants it"
    );
    assert!(
        !provisioned
            .iter()
            .any(|(entry, _, _)| entry.ends_with("atomos-test-setup.service")),
        "no seal where none is asked for"
    );
    // Both: one program, each unit.
    let both = layer(Some((&program[..], Unlock::Tpm)), Some((&program[..], 360)));
    assert_eq!(
        both.iter()
            .filter(|(entry, _, _)| *entry == laid(SETUP_PROGRAM))
            .count(),
        1
    );
    assert!(both.iter().any(|(entry, _, _)| *entry == unit_path));
    assert!(
        layer(None, None)
            .iter()
            .all(|(entry, _, _)| !entry.contains("atomos-test-setup")),
        "no stand-in where the test says none"
    );
}

/// Verifies: REQ-TESTIMAGE-6. Technique: scenario. Oracle: specification.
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
    let daemon = TestFitting {
        fixtures: vec![Fixture {
            to: "/srv/import/token",
            mode: 0o600,
            content: b"a secret",
        }],
        ..TestFitting::alone(b"a daemon")
    };
    let directory = format!("{}{}", deliver::TEST_LAYER, atomos_test_world::FIXTURES);
    for setup in [Some((&b"the stand-in"[..], Unlock::Tpm)), None] {
        let tested = atomos_test_image::tested(
            &shipped,
            &TestFitting {
                setup,
                ..daemon.clone()
            },
        )
        .expect("a test image");
        let alone = unlaid(carried(&shipped, Section::Initrd).expect("an initrd")).len();
        let laid =
            moded_entries_of(&carried(&tested, Section::Initrd).expect("an initrd")[alone..]);
        assert!(
            laid.contains(&(directory.clone(), 0o040_700, Vec::new())),
            "{setup:?}: {directory} is no directory of root's alone"
        );
        let below: Vec<(&str, u32)> = laid
            .iter()
            .filter(|(name, _, _)| name.starts_with(&format!("{directory}/")))
            .map(|(name, mode, _)| (name.as_str(), *mode))
            .collect();
        let token = format!("{directory}/srv/import/token");
        assert!(
            below.contains(&(token.as_str(), 0o100_600)),
            "{setup:?}: {below:?}"
        );
        // The file and the directories down to it, and nothing of the
        // stand-in's.
        assert!(
            below
                .iter()
                .all(|(name, _)| token.starts_with(name) && !name.contains("setup")),
            "{setup:?}: {below:?}"
        );
    }
}

/// Verifies: REQ-TESTIMAGE-12. Technique: partition. Oracle: specification.
#[test]
fn a_test_image_that_breaks_what_it_asked_says_so_and_carries_how() {
    // Q-230: `atomos.break` before the test fitting, which a test image's
    // command line still ends with; and the breakers the image carries, where
    // the daemon reads them.
    let image = bootable(CAPABLE);
    let shipped = uki(&image, b"x", false).expect("an image");
    let breaking = atomos_test_image::tested(
        &shipped,
        &TestFitting {
            breaking: true,
            ..TestFitting::alone(b"a daemon")
        },
    )
    .expect("a test image");
    let cmdline =
        std::str::from_utf8(carried(&breaking, Section::Cmdline).expect("a command line"))
            .expect("text")
            .to_owned();
    assert!(
        cmdline.contains(" atomos.break console=ttyS1 console=tty0"),
        "{cmdline}"
    );
    assert!(atomos_image_names::fitted_for_a_test(&cmdline));
    let alone = unlaid(carried(&shipped, Section::Initrd).expect("an initrd")).len();
    let after =
        String::from_utf8_lossy(&carried(&breaking, Section::Initrd).expect("an initrd")[alone..])
            .into_owned();
    assert!(
        after.contains("atomos/test/usr/lib/atomos/breakers"),
        "{after:.300}"
    );
    assert!(after.contains("the breakers\n"));
    // And the drop-in the daemon holds a stopped unit with.
    assert!(after.contains("atomos/test/usr/lib/atomos/held-stopped.conf"));
    assert!(
        after
            .contains(&atomos_test_image::layer::held_stopped_drop_in().expect("the held drop-in"))
    );
    // And the one it ends a service's runs with.
    assert!(after.contains("atomos/test/usr/lib/atomos/ended-after.conf"));
    assert!(after.contains(
        &atomos_test_image::layer::ended_after_drop_in().expect("the ended-after drop-in")
    ));
    // Without it asked for: no breaking.
    let asking = atomos_test_image::tested(&shipped, &TestFitting::alone(b"a daemon"))
        .expect("a test image");
    assert!(
        !String::from_utf8_lossy(carried(&asking, Section::Cmdline).expect("a command line"))
            .contains("atomos.break")
    );
}

/// An image as a build lays one out, of the sections `claims` and
/// `breakers` -- none where it is `None` -- and the others' least.
fn partial_uki(claims: &[u8], breakers: Option<&[u8]>) -> Vec<u8> {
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

/// Verifies: REQ-TESTIMAGE-10. Technique: fault-injection. Oracle: specification.
///
/// Each section a test image carries as the image it is made from carries
/// it, taken away in turn -- the ones a test image reads as text, and the
/// ones it only carries on: none is made, and the section is named.
#[test]
fn an_image_without_a_section_it_carries_is_made_no_test_image() {
    let whole = partial_uki(b"the claims\n", Some(b""));
    for missing in deliver::SECTIONS.into_iter().chain([Section::Linux]) {
        let kept: Vec<atomos_image::uki::Payload<'_>> = deliver::SECTIONS
            .into_iter()
            .chain([Section::Linux])
            .filter(|section| *section != missing)
            .map(|section| atomos_image::uki::Payload {
                section,
                data: carried(&whole, section).expect("carried"),
            })
            .collect();
        let (mut image, open) =
            atomos_image::uki::open(&common::stub(), &kept, Section::Initrd, &[]).expect("opened");
        image.extend_from_slice(b"an initrd");
        let without = open.close(image).expect("an image");
        let refused = atomos_test_image::tested(&without, &TestFitting::alone(b"a daemon"));
        assert!(
            matches!(&refused, Err(Error::Image(deliver::Error::Unbuilt(word))) if *word == missing.word()),
            "{}: {refused:?}",
            missing.word()
        );
    }
}

/// Verifies: REQ-TESTIMAGE-10. Technique: fault-injection. Oracle: specification.
#[test]
fn an_image_without_its_breakers_is_made_no_test_image() {
    // Every image atomos builds carries `.breaks`; one without it is none
    // this atomos built, and nothing before 1.0 is read (decision 0082).
    let without = partial_uki(b"the claims\n", None);
    assert!(
        carried(&without, Section::Breakers).is_err(),
        "none, as it was made"
    );
    let refused = atomos_test_image::tested(&without, &TestFitting::alone(b"a daemon"));
    let Err(refused) = refused else {
        panic!("a test image made of an image without `.breaks`");
    };
    assert!(
        matches!(refused, Error::Image(deliver::Error::Unbuilt(".breaks"))),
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

/// Verifies: REQ-TESTIMAGE-10. Technique: fault-injection. Oracle: specification.
#[test]
fn an_image_whose_sections_do_not_read_is_made_no_test_image_and_said_so() {
    // Neither is an image of another form: a section that is not text, and
    // an image cut short after its stub, are said for what they are.
    let fitting = TestFitting::alone(b"a daemon");
    let laid = partial_uki(&[0xff, 0xfe], Some(b""));
    let refused = atomos_test_image::tested(&laid, &fitting);
    assert!(
        matches!(&refused, Err(Error::Image(deliver::Error::Uki(atomos_image::uki::Error::Unreadable(why))))
            if why == "its .claims section is not text"),
        "{refused:?}"
    );
    let whole = partial_uki(b"the claims\n", Some(b""));
    let stub = atomos_image::uki::stub_of(&whole).expect("its stub");
    let cut = whole.get(..=stub.len()).expect("longer than its stub");
    let refused = atomos_test_image::tested(cut, &fitting);
    assert!(
        matches!(&refused, Err(Error::Image(deliver::Error::Uki(atomos_image::uki::Error::Unreadable(why))))
            if why.contains("past the end of the file")),
        "{refused:?}"
    );
}

/// Verifies: REQ-TESTIMAGE-12. Technique: partition. Oracle: specification.
#[test]
fn a_test_image_is_told_apart_by_the_command_line_it_carries() {
    // What `atomos test` asks of an image it is handed, to know whether a
    // daemon in it will answer: nothing but what the UKI carries.
    let image = bootable(CAPABLE);
    let fitted = |uki: &[u8]| {
        atomos_image_names::fitted_for_a_test(
            std::str::from_utf8(carried(uki, Section::Cmdline).expect("a command line"))
                .expect("text"),
        )
    };
    for virtual_machine in [false, true] {
        let shipped = uki(&image, b"x", virtual_machine).expect("an image");
        assert!(!fitted(&shipped), "a virtual machine: {virtual_machine}");
        let tested = atomos_test_image::tested(&shipped, &TestFitting::alone(b"a daemon"))
            .expect("a test image");
        assert!(fitted(&tested), "a virtual machine: {virtual_machine}");
    }
}

/// Verifies: REQ-TESTIMAGE-6. Technique: partition. Oracle: specification.
#[test]
fn a_test_s_file_is_laid_below_the_daemon_s_directory_with_its_mode() {
    // Roadmap M3.151 by one example, beside the property below: a file one
    // test places, in the test's layer at its place below the daemon's own
    // directory -- root's alone -- with its mode and its bytes.
    let shipped = uki(&bootable(CAPABLE), b"the root filesystem", true).expect("an image");
    let daemon = TestFitting {
        fixtures: vec![Fixture {
            to: "/srv/import/readings.csv",
            mode: 0o640,
            content: b"sensor,celsius\n",
        }],
        ..TestFitting::alone(b"a daemon")
    };
    let tested = atomos_test_image::tested(&shipped, &daemon).expect("a test image");
    let alone = unlaid(carried(&shipped, Section::Initrd).expect("an initrd")).len();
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
    #![proptest_config(atomos_testkit::properties::with_cases(32))]

    /// Verifies: REQ-TESTIMAGE-6. Technique: property. Oracle: invariant.
    ///
    /// Roadmap M3.151, decision 0277 §4 and Q-146, over generated sets of
    /// files: the files an operator's tests place are in the test's layer,
    /// each below the daemon's own directory at the path it is placed at,
    /// with its mode and its bytes -- exactly those, no more -- and in no
    /// byte of the image that ships, both read as `cpio(5)` and as bytes.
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
        let fixtures: Vec<Fixture<'_>> = contents
            .iter()
            .map(|(to, mode, content)| Fixture {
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
        let daemon = TestFitting {
            fixtures,
            ..TestFitting::alone(b"a daemon")
        };
        let tested = atomos_test_image::tested(&shipped, &daemon)
        .expect("a test image");
        let own = unlaid(carried(&shipped, Section::Initrd).expect("an initrd"));
        let alone = own.len();
        let laid = carried(&tested, Section::Initrd).expect("an initrd");
        proptest::prop_assert_eq!(&laid[..alone], own);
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

/// Verifies: REQ-VAULT-147. Technique: partition. Oracle: the keyring's
/// own reader.
#[test]
fn the_long_run_s_short_periods_are_the_keyring_s_configuration_in_the_test_image_alone() {
    // Q-266 and decision 0318: the keyring keeps the long run's short
    // periods where its configuration says so, which the test fitting
    // writes for a machine living the long run, and the
    // shipped periods otherwise. Technique: the partition of the switch
    // (asked, not asked). Oracle: the keyring's own entry point,
    // `Configuration::at`, reading the place the keyring reads as the test
    // layer lays it over the root.
    let shipped = uki_of(&bootable(CAPABLE), b"the root", true, "the world\n").expect("an image");
    let place = format!("{}{}", deliver::TEST_LAYER, configuration::FILE);
    let kept = |short_certificate_periods| {
        let tested = atomos_test_image::tested(
            &shipped,
            &TestFitting {
                short_certificate_periods,
                ..TestFitting::alone(b"a daemon")
            },
        )
        .expect("a test image");
        let root = tempfile::tempdir().expect("a directory");
        let file = root.path().join("keyring.yaml");
        for (name, _, content) in moded_entries_of(&layer_of(&shipped, &tested)) {
            if name == place {
                std::fs::write(&file, content).expect("laid");
            }
        }
        Configuration::at(&file).expect("the keyring's").periods
    };
    assert_eq!(kept(true), Periods::Short);
    assert_eq!(kept(false), Periods::Shipped);
}

/// Verifies: REQ-TESTIMAGE-12. Technique: partition. Oracle: specification.
///
/// Roadmap M0.101 with decision 0102: an image built to count its
/// programs' runs names the record on its share on its line, LLVM's
/// variable the kernel hands `atomos-init`; a test image made of it keeps
/// that on the test's line and is told apart as a test image -- the image
/// built for measuring is tested as it is built.
#[test]
fn a_test_image_of_an_image_built_to_count_keeps_the_record_its_line_names() {
    let made = uki_around(&with_the_share_s_drivers(), &measured_init()).expect("a measured image");
    let line_of = |image: &[u8]| {
        std::str::from_utf8(carried(image, Section::Cmdline).expect("a line"))
            .expect("text")
            .to_owned()
    };
    let line = line_of(&made);
    let added = measured_words();
    let [variable] = added.as_slice() else {
        panic!("measuring adds one word to the line: {added:?}");
    };
    assert!(variable.starts_with("LLVM_PROFILE_FILE="), "{variable}");
    assert!(
        line.contains(&format!(" {variable} systemd.gpt_auto=0")),
        "{line}"
    );
    let tested =
        atomos_test_image::tested(&made, &TestFitting::alone(b"a daemon")).expect("a test image");
    let tested_line = line_of(&tested);
    assert!(tested_line.contains(variable.as_str()), "{tested_line}");
    assert!(
        atomos_image_names::fitted_for_a_test(&tested_line),
        "{tested_line}"
    );
    assert!(!atomos_image_names::fitted_for_a_test(&line), "{line}");
}

/// Verifies: REQ-CI-620. Technique: partition. Oracle: specification.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays a layer's units in a tree of their own to read them as systemd does, systemd's directories open to it (ci/owners.tsv)"
)]
fn of_a_test_s_layer_s_units_only_setup_s_stand_in_and_the_journal_s_have_a_mount_namespace() {
    // A measured image's share is opened by the build, which never sees the
    // units a test's layer adds after it: the daemon's and its access
    // points' are in the machine's namespace, where the share is open to
    // them, and atomos Setup's stand-in, in a PID namespace of its own,
    // runs none of atomos's programs (atomos_engine::measured), nor does
    // the unit that copies the journal onto the harness's port, `cat` in a
    // PID namespace of its own. Every unit
    // of a layer with every part -- the stand-in, a WLAN's access points,
    // the writers told to speak -- read as systemd reads it.
    let shipped = uki(&bootable(CAPABLE), b"the root", true).expect("an image");
    let tested = atomos_test_image::tested(
        &shipped,
        &TestFitting {
            aired: &AIRED,
            setup: Some((b"the stand-in", Unlock::Passphrase)),
            updates_said: true,
            ..TestFitting::alone(b"a daemon")
        },
    )
    .expect("a test image");
    let layer = entries_of(&layer_of(&shipped, &tested));
    let mut units = Rootfs::payload();
    let mut laid = Vec::new();
    for (path, content) in &layer {
        if let Some(at) = path.strip_prefix(deliver::TEST_LAYER)
            && at.contains("/systemd/")
            && std::path::Path::new(at)
                .extension()
                .is_some_and(|extension| extension == "service" || extension == "conf")
        {
            units.write(at, content, 0o644).expect("a unit's path");
            laid.push(at);
        }
    }
    // The layer's every unit is read: the daemon's, the access points' and
    // Setup's stand-in's.
    for unit in [
        "/etc/systemd/system/atomos-testd.service",
        "/etc/systemd/system/atomos-test-radios.service",
        "/etc/systemd/system/atomos-test-setup.service",
    ] {
        assert!(laid.contains(&unit), "{unit} in {laid:?}");
    }
    assert_eq!(
        atomos_engine::measured::in_a_mount_namespace(&units),
        BTreeSet::from([
            "atomos-test-journal@.service".to_owned(),
            "atomos-test-setup.service".to_owned()
        ])
    );
}

/// What a measured image's line carries beyond its own: the words of the
/// line of [`with_the_share_s_drivers`] built around [`measured_init`] that
/// the same image built around [`common::init`] does not carry -- as the
/// build writes it, whatever it names.
fn measured_words() -> Vec<String> {
    let line = |init: &[u8]| {
        let made = uki_around(&with_the_share_s_drivers(), init).expect("an image");
        std::str::from_utf8(carried(&made, Section::Cmdline).expect("a line"))
            .expect("text")
            .to_owned()
    };
    let plain = line(&common::init());
    let plain: BTreeSet<&str> = plain.split(' ').collect();
    line(&measured_init())
        .split(' ')
        .filter(|word| !plain.contains(word))
        .map(str::to_owned)
        .collect()
}

/// [`common::init`] built for measuring: section headers whose names
/// include LLVM's counters', as `-C instrument-coverage` links a program.
fn measured_init() -> Vec<u8> {
    let mut init = common::init();
    let names = format!("\0.shstrtab\0{}\0", atomos_elf::COUNTERS);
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

/// Verifies: REQ-TESTIMAGE-3. Technique: partition. Oracle: specification.
///
/// Decision 0277 §9, roadmap M3.155: a coverage run's test image tells
/// each service it measures, by a drop-in of the test's in its layer, the
/// state directory and the variable Node.js writes V8's coverage by; a run
/// that measures nothing lays no such drop-in; and the daemon's own unit
/// lets no line of its answers be dropped by the journal's rate.
/// Equivalence partitions (two services, none); the oracle is the test
/// layer read as `cpio(5)`, and systemd.exec(5)'s `StateDirectory=` below
/// `/var/lib`.
#[test]
fn a_coverage_run_tells_each_measured_service_where_its_runtime_writes_and_no_other_run_does() {
    let shipped = uki(&bootable(CAPABLE), b"the root filesystem", true).expect("an image");
    let layer = |measured: Vec<&'static str>| {
        let tested = atomos_test_image::tested(
            &shipped,
            &TestFitting {
                measured,
                ..TestFitting::alone(b"a daemon")
            },
        )
        .expect("a test image");
        let alone = unlaid(carried(&shipped, Section::Initrd).expect("an initrd")).len();
        moded_entries_of(&carried(&tested, Section::Initrd).expect("an initrd")[alone..])
    };
    let drop_in = |service: &str| {
        format!(
            "{}/etc/systemd/system/{service}.service.d/96-atomos-coverage.conf",
            deliver::TEST_LAYER
        )
    };
    let measured = layer(vec!["greeter", "stubborn"]);
    for service in ["greeter", "stubborn"] {
        let (_, mode, text) = measured
            .iter()
            .find(|(name, _, _)| *name == drop_in(service))
            .unwrap_or_else(|| panic!("no drop-in over {service}.service"));
        assert_eq!(*mode, 0o100_644);
        assert!(
            String::from_utf8_lossy(text).ends_with(&format!(
                "[Service]\nStateDirectory=atomos-coverage/{service}\n\
                 Environment=NODE_V8_COVERAGE=/var/lib/atomos-coverage/{service}\n"
            )),
            "{}",
            String::from_utf8_lossy(text)
        );
    }
    let unit = measured
        .iter()
        .find(|(name, mode, _)| name.ends_with("/atomos-testd.service") && *mode == 0o100_644)
        .map(|(_, _, text)| String::from_utf8_lossy(text).into_owned())
        .expect("the daemon's unit");
    assert!(unit.contains("\nLogRateLimitIntervalSec=0\n"), "{unit}");
    let unmeasured = layer(Vec::new());
    assert!(
        unmeasured
            .iter()
            .all(|(name, _, _)| !name.ends_with("/96-atomos-coverage.conf")),
        "{unmeasured:?}"
    );
}

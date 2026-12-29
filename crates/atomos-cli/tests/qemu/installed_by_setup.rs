// SPDX-License-Identifier: Apache-2.0

//! atomos Setup's install program (roadmap M8.29), on OVMF under Secure
//! Boot, started from the project's installer medium (decision 0133 as
//! amended 2026-12-26): the medium `atomos installer write` wrote of the
//! machine's finished build and its settings starts the machine's entry,
//! which starts its UKI in Setup's profile; Setup installs the image it
//! started onto the blank disk the settings name, by its serial, writes a
//! boot entry for it first in the firmware's boot order and starts the
//! machine again; the disk it wrote then starts alone, the medium taken
//! out, every claim holding -- its network up on the socket the settings
//! name (Q-121). And its breaker: settings that name the very disk Setup
//! started from are refused before anything is written.
//!
//! The machine is built with the settings, which bind its network in the
//! image (`atomos build --settings`), and the medium carries the same
//! settings for Setup: the start renders no network from the ESP's
//! settings until roadmap M8.2. Setup is started from the medium as `atomos
//! test` starts a disk -- beneath an overlay that holds the medium's ESP
//! again around the test image made from the machine's UKI, whose Setup
//! profile's line hands the journal to the serial console -- by the
//! medium's entry of the machine: highlighted as `systemctl reboot
//! --boot-loader-entry` sets it, and chosen as a person chooses it, by
//! Enter, since the medium's menu waits for a choice (`timeout menu-force`)
//! and starts nothing by itself. A medium nobody chooses from writes no
//! disk.

use std::path::{Path, PathBuf};

use atomos_qemu::machine::{self, Bus, Disk, Reboot};
use atomos_testkit::qemu::{
    self, Machine, Machines, booted_from, card, described, plain, serial_number, user_network,
    workspace,
};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::{
    a_boot_of_atomos_test, atomos_test_told, shared_with_every_test,
};
use crate::acceptance::building::{
    Starting, around, enrolled_firmware, every_machine_keyed, machine_keys, shipped, signed_with,
};
use crate::acceptance::projects::INSTALLED;
use crate::acceptance::vaulted::atomos_installed;

/// The serial the installed fixture's settings put its pool on.
const SERIAL: &str = "TEST-DISK-1";

/// systemd-boot's vendor GUID, its variables' (the Boot Loader Interface).
const LOADER_VARIABLES: atomos_qemu::variables::Guid = atomos_qemu::variables::Guid::new(
    0x4a67_b082,
    0x0a4c,
    0x41cf,
    [0xb6, 0xc7, 0x44, 0x0b, 0x29, 0xbb, 0x8c, 0x4f],
);

/// How long Setup may take from the firmware's start to its reboot: a
/// boot, and the system and the UKI written onto a disk and read back --
/// a [`Timeout::Boot`] and a [`Timeout::Build`], as an installation is.
fn setup_patience() -> std::time::Duration {
    Timeout::Boot.duration() + Timeout::Build.duration()
}

/// The installed fixture's project, keyed, in `at`, and its medium: the
/// machine built with its settings, as an operator builds it for a medium,
/// and the medium `atomos installer write` writes of that build into a
/// file, carrying the same settings for Setup. The project, the medium, and
/// the version built.
fn medium(at: &Path) -> (PathBuf, PathBuf, String) {
    let project = at.join("box");
    std::fs::create_dir_all(&project).expect("a directory for the project");
    for file in ["atomos.project.yaml", "box.atomos.yaml", "settings.yaml"] {
        std::fs::copy(Path::new(INSTALLED).join(file), project.join(file)).expect("the fixture");
    }
    every_machine_keyed(&project);
    shared_with_every_test(&at.join("cache"));
    let (machine, settings, cache, built) = (
        project.join("box.atomos.yaml"),
        project.join("settings.yaml"),
        at.join("cache"),
        at.join("built"),
    );
    std::fs::create_dir_all(&built).expect("a directory for the build");
    let output = built.join("box");
    let programs = crate::common::released::programs();
    let mut arguments: Vec<&std::ffi::OsStr> = vec![
        "build".as_ref(),
        machine.as_os_str(),
        "--settings".as_ref(),
        settings.as_os_str(),
        "--cache".as_ref(),
        cache.as_os_str(),
        "--output".as_ref(),
        output.as_os_str(),
    ];
    arguments.extend(programs.iter().map(std::ffi::OsString::as_os_str));
    atomos_installed(&arguments);
    let record = std::fs::read_to_string(built.join("box.manifest.json")).expect("its record");
    let version = atomos_engine::manifest::version(&record)
        .unwrap_or_else(|| panic!("a record that names its version: {record}"));
    let medium = at.join("medium.raw");
    let named = format!("box={}", settings.display());
    let said = atomos_installed(&[
        "installer".as_ref(),
        "write".as_ref(),
        medium.as_os_str(),
        project.join("atomos.project.yaml").as_os_str(),
        "--images".as_ref(),
        built.as_os_str(),
        "--settings".as_ref(),
        named.as_ref(),
        "--cache".as_ref(),
        cache.as_os_str(),
    ]);
    assert!(said.contains("Installer medium written"), "{said}");
    (project, medium, version.clone())
}

/// The disk Setup is started from in `at`: an overlay of `medium` that
/// holds its ESP again around the test image made from the machine's UKI
/// on it -- the one its menu begins on -- signed with the
/// machine's keys in `keys`; the medium's entry of the machine, which
/// starts Setup's profile; and that test image, the UKI Setup starts and so
/// installs.
fn started_into_setup(at: &Path, medium: &Path, keys: &Path) -> (PathBuf, String, Vec<u8>) {
    let read = atomos_image::read::image(medium).expect("the medium, read");
    assert!(
        read.started.is_some(),
        "the medium starts no machine's UKI by systemd-boot"
    );
    let fitted = signed_with(
        keys,
        &atomos_test_image::tested(
            &read.uki,
            &atomos_test_image::fitting::TestFitting::alone(
                &std::fs::read(shipped("atomos-testd")).expect("the daemon"),
            ),
        )
        .unwrap_or_else(|why| panic!("the image made from it for a test: {why}")),
    );
    let overlay = at.join("medium.qcow2");
    around(
        &overlay,
        &fitted,
        &read.members.unwrap_or_default(),
        Starting::Disk(medium),
    );
    (overlay, atomos_image::installer::entry_id("box"), fitted)
}

/// `text` as UTF-16, its nought after it: as systemd-boot reads an entry's
/// name from a variable.
fn utf_16(text: &str) -> Vec<u8> {
    format!("{text}\0")
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// The machine started from `disks` in `at` into Setup's entry `entry` --
/// highlighted by `LoaderEntryOneShot`, which under `menu-force` starts
/// nothing by itself, and chosen by Enter once the menu shows it -- under
/// the machine's keys in `keys`, its firmware's variables kept in the
/// workspace: QEMU ends where the machine starts again. Its one card is in
/// the slot the settings bind `lan` to, `pci-0000:00:10.0`: the wired port
/// the image needs at the minimum, which Setup holds the machine to before
/// it writes (decision 0099).
fn booted_into_setup(at: &Path, keys: &Path, entry: &str, disks: Vec<Disk>) -> Machine {
    let firmware = enrolled_firmware(keys, at).changed(at, "setup.vars.fd", |store| {
        store
            .set(
                "LoaderEntryOneShot",
                LOADER_VARIABLES,
                atomos_qemu::variables::BOOT,
                &utf_16(entry),
            )
            .expect("room");
    });
    let machine = Machine::start(
        &firmware,
        at,
        &machine::Machine {
            disks,
            cards: vec![card("52:54:00:00:03:01", Some(0x10), user_network())],
            reboot: Reboot::Ends,
            ..described(at)
        },
    );
    // The medium's menu waits for a choice: Enter on the entry the one-shot
    // variable highlights, as a person chooses the machine.
    menu_shown(
        &machine,
        &format!("atomos Setup: {}", entry.trim_end_matches(".conf")),
    );
    machine.press(&["ret"]).expect("Enter pressed");
    machine
}

/// The machine's medium menu drawn, waiting for a choice, and showing
/// `title`: what it said by then. systemd-boot draws its menu on a line it
/// never ends, whose last entry on OVMF is the firmware's own.
fn menu_shown(machine: &Machine, title: &str) -> String {
    let said = plain(&machine.until_asked(
        "Reboot Into Firmware Interface",
        &[],
        Timeout::Boot.duration(),
    ));
    assert!(said.contains(title), "the menu shows no {title:?}:\n{said}");
    said
}

/// A disk on SATA answering with the serial [`SERIAL`]: what the settings
/// name.
fn named_by_its_serial(file: &Path, format: machine::Format) -> Disk {
    Disk {
        bus: Bus::Sata,
        format,
        serial: Some(serial_number(SERIAL)),
        ..booted_from(file)
    }
}

/// Every target `said` reports systemd reached, in order, by its
/// description: as systemd's journal says it on the console
/// (`systemd[1]: Reached target <unit> - <description>.`), which the test
/// image forwards there, never the status line beside it, which the
/// console's width cuts short.
fn reached(said: &str) -> Vec<&str> {
    said.lines()
        .filter_map(|line| line.split_once("systemd[1]: Reached target "))
        .filter_map(|(_, target)| target.split_once(" - "))
        .map(|(_, description)| {
            // A kernel line the console printed into the journal's.
            let own = description
                .split_once(".[")
                .map_or(description, |(own, _)| own);
            own.trim_end_matches('.').trim()
        })
        .collect()
}

/// Setup's target reached in what the console `said`, and nothing the
/// system's start reaches past its initialisation: every target reached
/// before it is one `sysinit.target` pulls in -- no sockets, no timers, no
/// login -- and after it only those of the restart Setup asks for once it
/// installed.
fn setup_s_targets_alone(said: &str) {
    let targets = reached(said);
    let Some(setup) = targets.iter().position(|target| *target == "atomos Setup") else {
        panic!("Setup's target was not reached: {targets:?}");
    };
    let (started, restarted) = (&targets[..setup], &targets[setup + 1..]);
    for target in started {
        assert!(
            SYSINIT.contains(target),
            "{target} was reached in Setup: {targets:?}"
        );
    }
    for target in restarted {
        assert!(
            RESTART.contains(target),
            "{target} was reached after Setup: {targets:?}"
        );
    }
    assert_eq!(restarted.last(), Some(&"System Reboot"), "{targets:?}");
}

/// The machines of Setup's install onto the disk its settings name:
/// Setup's, given the harness's memory, and `atomos test`'s boot of the
/// disk it wrote beside it.
fn setup_and_its_test() -> Machines {
    Machines::of(1, qemu::MEMORY, machine::Display::None).and(a_boot_of_atomos_test())
}

#[test]
fn atomos_setup_installs_the_image_it_started_onto_the_disk_its_settings_name() {
    // The machine Setup ran on, ended but held until the test ends, beside
    // the disk it wrote booted by `atomos test`.
    let _machines = qemu::declared(setup_and_its_test());
    // Roadmap M8.29, decisions 0260 and 0133 as amended 2026-12-26: the
    // project's medium starts Setup by the machine's entry, and Setup's own
    // program, non-interactive, installs the image the machine started --
    // its UKI and the system atomos-init verified -- onto the blank disk
    // the settings the medium carries for it name, by the installer's one
    // library, and starts the machine again. Technique: scenario, end to
    // end. Oracle: the disk read back by the image crate's reader -- the
    // UKI the medium's, the version the build's, the settings the
    // operator's beside it -- the firmware's variables as the store keeps
    // them, and the disk started alone by `atomos test`, every claim
    // holding -- its network's (Q-121), the version it says it runs
    // (`updates:slot`) and the machine it is (`identity:image_id`) among
    // them.
    let at = workspace();
    let (project, medium, version) = medium(&at);
    let keys = machine_keys(&project, "box");
    let (overlay, entry, fitted) = started_into_setup(&at, &medium, &keys);
    let target = at.join("target.raw");
    std::fs::File::create(&target)
        .and_then(|file| file.set_len(24 << 30))
        .expect("a blank disk of twenty-four gibibytes");
    let run = at.join("setup");
    std::fs::create_dir_all(&run).expect("a directory for the start");
    let mut machine = booted_into_setup(
        &run,
        &keys,
        &entry,
        vec![
            booted_from(&overlay),
            named_by_its_serial(&target, machine::Format::Raw),
        ],
    );
    let said = plain(&machine.finished(setup_patience()));
    eprintln!("{said}");
    setup_s_targets_alone(&said);
    // Its program's steps, the disk read back, and the summary.
    for step in ["Read every disk back", "Installed", SERIAL, "Boot entries"] {
        assert!(said.contains(step), "{step:?} not said:\n{said}");
    }
    // The disk holds what the machine started: the UKI Setup ran from,
    // the settings and the members' list on its ESP, the machine's ID
    // beside them.
    let installed = atomos_image::read::image(&target).expect("the disk Setup wrote");
    assert!(installed.uki == fitted, "the disk starts another UKI");
    // The version built, which the machine is told it runs (`IMAGE_VERSION`,
    // Q-325) by the name of the UKI it starts, its count aside.
    let started = installed
        .started
        .as_ref()
        .map(|started| started.name.as_str());
    let named = started.and_then(|name| atomos_init::esp::boot_count::read(name).ok());
    assert_eq!(
        named
            .as_ref()
            .and_then(|named| atomos_image::disk::version_of(named.stem())),
        Some(version.as_str()),
        "the disk starts another version: {started:?}"
    );
    let esp = atomos_image::read::esp(&target).expect("its ESP");
    let file = |path: &str| {
        esp.files
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(path))
            .map_or_else(
                || panic!("no {path} on the ESP"),
                |(_, contents)| contents.clone(),
            )
    };
    assert_eq!(
        file("EFI/ATOMOS/SETTINGS.YML"),
        std::fs::read(project.join("settings.yaml")).expect("the settings")
    );
    let id = String::from_utf8(file("EFI/ATOMOS/MACHINE.ID")).expect("an ID");
    assert_eq!(id.trim_end().len(), 32, "{id:?}");
    assert!(
        installed.members.is_some_and(|listed| !listed.is_empty()),
        "no members listed"
    );
    // A boot entry for the disk, first in the firmware's boot order.
    let store = atomos_qemu::variables::read(&std::fs::read(run.join("vars.fd")).expect("kept"))
        .expect("a variable store");
    let order = store
        .find("BootOrder", atomos_qemu::variables::GLOBAL_VARIABLE)
        .map(|order| atomos_image::boot_order::read(&order.data).expect("a boot order"))
        .expect("a boot order");
    let first = store
        .find(
            &atomos_image::boot_order::entry(order[0]),
            atomos_qemu::variables::GLOBAL_VARIABLE,
        )
        .map(|entry| atomos_image::load_option::read(&entry.data).expect("a load option"))
        .expect("the first entry");
    assert!(
        format!("{first:?}").contains("BOOTX64.EFI"),
        "the first entry starts {first:?}"
    );
    // And the disk starts: every claim holds on what Setup installed.
    let keys = keys.display().to_string();
    let (said, passed) = atomos_test_told(
        &target,
        &at.join("installed"),
        &[
            "--keys",
            &keys,
            "--yes",
            "--leave-out",
            "breaking",
            "--leave-out",
            "disturbing",
        ],
        &[],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    // Among them, asked of the disk's own start: the version it says it
    // runs, `IMAGE_VERSION` in its os-release, the name of the UKI it
    // started -- the version built, read off the disk above -- and the
    // machine it is, `IMAGE_ID=box`.
    for claim in ["updates:slot", "identity:image_id"] {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim} was not asked of the installed disk, or did not hold:\n{said}"
        );
    }
}

#[test]
fn atomos_setup_refuses_the_disk_it_started_from_before_anything_is_written() {
    let _machines = qemu::declared(Machines::of(1, qemu::MEMORY, machine::Display::None));
    // Roadmap M8.29's breaker: settings that name the disk Setup runs from
    // -- its ESP mounted, its slot held by the kernel's verity -- are
    // refused as in use before a byte is written. Technique: breaker, the
    // medium given the serial the settings name. Oracle: what Setup says,
    // and the medium's partition table read back as it was.
    let at = workspace();
    let (project, medium, _) = medium(&at);
    let keys = machine_keys(&project, "box");
    let (overlay, entry, _) = started_into_setup(&at, &medium, &keys);
    let table = |disk: &Path| {
        let read = atomos_testkit::run::command("qemu-img")
            .args(["dd", "-O", "raw", "bs=512", "count=34"])
            .arg(format!("if={}", disk.display()))
            .arg(format!("of={}", at.join("table.raw").display()))
            .output()
            .expect("qemu-img runs");
        assert!(read.status.success(), "{read:?}");
        std::fs::read(at.join("table.raw")).expect("the table")
    };
    let before = table(&overlay);
    let run = at.join("setup");
    std::fs::create_dir_all(&run).expect("a directory for the start");
    let machine = booted_into_setup(
        &run,
        &keys,
        &entry,
        vec![named_by_its_serial(&overlay, machine::Format::Qcow2)],
    );
    let said = plain(&machine.until(&["nothing has been written"], setup_patience()));
    eprintln!("{said}");
    assert!(
        said.contains("is in use") && said.contains("nothing has been written"),
        "Setup did not refuse the disk it runs from:\n{said}"
    );
    // Ended, not shut down: Setup starts no logind, which alone answers the
    // power button, and the program has stopped -- what is on the disk now
    // is all it ever wrote there.
    drop(machine);
    assert!(table(&overlay) == before, "the medium's table changed");
}

#[test]
fn a_medium_left_in_a_machine_starts_nothing_until_a_machine_is_chosen() {
    let _machines = qemu::declared(Machines::of(1, qemu::MEMORY, machine::Display::None));
    // Decision 0133 as amended 2026-12-26 (the coordinator's ruling on the
    // review of mediumsetup, (a)): a medium never begins an installation by
    // itself -- its menu waits for a choice, which is the consent to write
    // over the disks. Technique: scenario, the stick left in at power on,
    // nothing chosen, beside the blank disk the settings name. Oracle: the
    // menu's own state as systemd-boot draws it -- every machine's entry
    // and no countdown, which a timeout draws with the menu ("Boot in 10
    // s." before 2026-12-27) -- and the disk the settings name read back
    // blank.
    let at = workspace();
    let (project, medium, _) = medium(&at);
    let keys = machine_keys(&project, "box");
    let target = at.join("target.raw");
    std::fs::File::create(&target)
        .and_then(|file| file.set_len(24 << 30))
        .expect("a blank disk of twenty-four gibibytes");
    let run = at.join("left-in");
    std::fs::create_dir_all(&run).expect("a directory for the start");
    let machine = Machine::start(
        &enrolled_firmware(&keys, &run),
        &run,
        &machine::Machine {
            disks: vec![
                Disk {
                    format: machine::Format::Raw,
                    written: machine::Written::Discarded,
                    ..booted_from(&medium)
                },
                named_by_its_serial(&target, machine::Format::Raw),
            ],
            reboot: Reboot::Ends,
            ..described(&run)
        },
    );
    let said = menu_shown(&machine, "atomos Setup: box");
    drop(machine);
    eprintln!("{said}");
    assert!(
        !said.contains("Boot in"),
        "the menu counts down to an entry nobody chose:\n{said}"
    );
    let blank = std::fs::File::open(&target).expect("the disk");
    let mut front = vec![0xff; 1 << 20];
    std::os::unix::fs::FileExt::read_exact_at(&blank, &mut front, 0).expect("its first mebibyte");
    assert!(
        front.iter().all(|&byte| byte == 0),
        "the disk the settings name was written"
    );
}

/// The targets `sysinit.target` reaches as Debian 13's systemd starts a
/// machine, before Setup's: what Setup is allowed to reach and nothing
/// past it (decision 0260). Among them the preparation for the network,
/// which the firewall's `nftables.service`, wanted by `sysinit.target`,
/// pulls in and loads its ruleset before -- the ruleset up before any
/// interface, in Setup as everywhere; no network itself.
const SYSINIT: &[&str] = &[
    "Preparation for Network",
    "Preparation for Local File Systems",
    "Local File Systems",
    "Swaps",
    "Local Encrypted Volumes",
    "Local Integrity Protected Volumes",
    "Local Verity Protected Volumes",
    "Trusted Platform Module",
    "First Boot Complete",
    "System Initialization",
];

/// The targets systemd reaches as it starts the machine again
/// (`SuccessAction=reboot`): what Setup's restart reaches after Setup's
/// target, and nothing else.
const RESTART: &[&str] = &[
    "Unmount All Filesystems",
    "System Shutdown",
    "Late Shutdown Services",
    "System Reboot",
];

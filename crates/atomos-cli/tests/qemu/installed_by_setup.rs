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
//! name (Q-121). Before it writes, Setup names each disk and what it
//! holds and erases a disk that holds anything only once its word is typed
//! out at the console: on an installed machine the update that keeps its
//! data offered first, Enter alone keeping its data, the name installing it
//! anew; another machine's installation and another system's table asked
//! the same (roadmap M8.50 as amended 2026-12-29 and 2026-12-30), each
//! question saying how long it waits and until when. And its breakers:
//! the name typed where Enter kept the data turns the keep test's oracles
//! red; settings that name the very disk Setup started from are refused
//! before anything is written, and so is a UKI the image Setup runs does
//! not admit -- another project's, or older than its own (roadmap M8.51).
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

use atomos_config::expectations::reading::LATE;
use atomos_image::uki::{Payload, Section};
use atomos_qemu::machine::{self, Bus, Disk, Reboot};
use atomos_testkit::qemu::{
    self, Firmware, Machine, Machines, asked, booted_from, card, credential,
    described_with_a_harness_line, plain, serial_number, user_network, workspace,
};
use atomos_testkit::secure_boot::ANOTHER;
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::{
    a_boot_of_atomos_test, atomos_test_told, image_at_most, shared_with_every_test,
};
use crate::acceptance::building::{
    Starting, around, db_certificate, enrolled_firmware, every_machine_keyed, given_its_policy,
    machine_keys, project_keys, shipped, signed_with,
};
use crate::acceptance::ctrl_alt_del::{BURST, ctrl_alt_del_pressed, refused_at_the_console};
use crate::acceptance::pooled::{ORDINARY, as_root, started_on_its_pool};
use crate::acceptance::projects::INSTALLED;
use crate::acceptance::vaulted::atomos_installed;
use crate::common::value_of;

/// The serial the installed fixture's settings put its pool on.
const SERIAL: &str = "TEST-DISK-1";

/// systemd-boot's vendor GUID, its variables' (the Boot Loader Interface).
pub(super) const LOADER_VARIABLES: atomos_qemu::variables::Guid = atomos_qemu::variables::Guid::new(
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
    medium_with(at, None)
}

/// [`medium`], where `more` gives the words its machine's configuration and
/// its project's say after their own: a desktop's ([`DESKTOP`]), the
/// operator's tests of its home ([`HOME_TESTS`]). The atomos Manual and the
/// atomos Desktop are read beside the programs a release lays them with
/// (`--programs`, `released::programs`).
fn medium_with(at: &Path, more: Option<(&str, &str)>) -> (PathBuf, PathBuf, String) {
    let project = at.join("box");
    std::fs::create_dir_all(&project).expect("a directory for the project");
    for file in ["atomos.project.yaml", "box.atomos.yaml", "settings.yaml"] {
        std::fs::copy(Path::new(INSTALLED).join(file), project.join(file)).expect("the fixture");
    }
    let more = more.unwrap_or_default();
    for (file, more) in [("box.atomos.yaml", more.0), ("atomos.project.yaml", more.1)] {
        let configuration = project.join(file);
        let own = std::fs::read_to_string(&configuration).expect("the fixture's file");
        std::fs::write(&configuration, format!("{own}{more}")).expect("written");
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
/// on it -- the one its menu begins on -- as `signed` signs it: with the
/// project's db key and the machine's PCR policy key ([`signed_with`]), or
/// as a case makes it; the medium's
/// entry of the machine, which starts Setup's profile; and that test
/// image, the UKI Setup starts and so installs.
fn started_into_setup(
    at: &Path,
    medium: &Path,
    signed: impl FnOnce(&[u8]) -> Vec<u8>,
) -> (PathBuf, String, Vec<u8>) {
    let read = atomos_image::read::image(medium).expect("the medium, read");
    assert!(
        read.started.is_some(),
        "the medium starts no machine's UKI by systemd-boot"
    );
    let fitted = signed(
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

/// The title of the medium's entry that installs `machine` of `version`,
/// as the menu shows it (`atomos_image::entries::title`).
fn installing(machine: &str, version: &str) -> String {
    atomos_image::entries::title(
        atomos_image::entries::Act::Install { machine },
        atomos_image::entries::Version::new(version).expect("a version"),
    )
}

/// `text` as UTF-16, its nought after it: as systemd-boot reads an entry's
/// name from a variable.
pub(super) fn utf_16(text: &str) -> Vec<u8> {
    format!("{text}\0")
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// The machine started from `disks` in `at` into Setup's entry `entry` of
/// the medium's `version` -- the menu showing its title -- highlighted by `LoaderEntryOneShot`, which under `menu-force` starts
/// nothing by itself, and chosen by Enter once the menu shows it -- under
/// its project's db certificate in `keys` -- its firmware's db trusting `beside`'s
/// certificates too, in DER -- its firmware's variables kept in the
/// workspace: QEMU ends where the machine starts again. Its one card is in
/// the slot the settings bind `lan` to, `pci-0000:00:10.0`: the wired port
/// the image needs at the minimum, which Setup holds the machine to before
/// it writes (decision 0099).
fn booted_into_setup(
    at: &Path,
    (keys, beside): (&Path, &[&[u8]]),
    (entry, version): (&str, &str),
    disks: Vec<Disk>,
) -> Machine {
    booted_into_setup_showing(
        at,
        (keys, beside),
        (entry, version),
        (disks, machine::Display::OF_A_MACHINE),
    )
}

/// [`booted_into_setup`], its screen on `display`.
fn booted_into_setup_showing(
    at: &Path,
    (keys, beside): (&Path, &[&[u8]]),
    (entry, version): (&str, &str),
    (disks, display): (Vec<Disk>, machine::Display),
) -> Machine {
    let firmware = Firmware::enrolled_beside(&db_certificate(keys), beside, at).changed(
        at,
        "setup.vars.fd",
        |store| {
            store
                .set(
                    "LoaderEntryOneShot",
                    LOADER_VARIABLES,
                    atomos_qemu::variables::BOOT,
                    &utf_16(entry),
                )
                .expect("room");
        },
    );
    let machine = Machine::start(
        &firmware,
        at,
        &machine::Machine {
            disks,
            cards: vec![card("52:54:00:00:03:01", Some(0x10), user_network())],
            reboot: Reboot::Ends,
            display,
            // An installation's, whose console is its screen.
            ..described_with_a_harness_line(at)
        },
    );
    // The medium's menu waits for a choice: Enter on the entry the one-shot
    // variable highlights, as a person chooses the machine.
    menu_shown(
        &machine,
        &installing(entry.trim_end_matches(".conf"), version),
    );
    machine.press(&["ret"]).expect("Enter pressed");
    machine
}

/// The machine's medium menu drawn, waiting for a choice, and showing
/// `title`: what it said by then on its own serial line, where its
/// firmware's console is. systemd-boot draws its menu on a line it never
/// ends, whose last entry on OVMF is the firmware's own.
fn menu_shown(machine: &Machine, title: &str) -> String {
    let said = plain(&machine.until_asked_on_its_own_line(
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
    let (targets, restarted) = setup_s_target_reached(said);
    for target in &restarted {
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
    Machines::of(1, qemu::MEMORY, machine::Display::OF_A_MACHINE).and(a_boot_of_atomos_test())
}

/// Setup's target reached in what the console `said`, every target reached
/// before it one `sysinit.target` pulls in: every target reached, and those
/// reached after Setup's.
pub(super) fn setup_s_target_reached(said: &str) -> (Vec<&str>, Vec<&str>) {
    let targets = reached(said);
    let Some(setup) = targets.iter().position(|target| *target == "atomos Setup") else {
        panic!("Setup's target was not reached: {targets:?}");
    };
    let (started, after) = targets.split_at(setup);
    for target in started {
        assert!(
            SYSINIT.contains(target),
            "{target} was reached in Setup: {targets:?}"
        );
    }
    let after = after.iter().skip(1).copied().collect();
    (targets, after)
}

#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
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
    let db = project_keys(&project.join(atomos_config::project::FILE));
    let (overlay, entry, fitted) =
        started_into_setup(&at, &medium, |tested| signed_with((&db, &keys), tested));
    let target = at.join("target.raw");
    std::fs::File::create(&target)
        .and_then(|file| file.set_len(24 << 30))
        .expect("a blank disk of twenty-four gibibytes");
    let run = at.join("setup");
    std::fs::create_dir_all(&run).expect("a directory for the start");
    let mut machine = booted_into_setup(
        &run,
        (&db, &[]),
        (&entry, &version),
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
    // Q-325) by the name of the system entry that starts it, its count
    // aside (roadmap M8.32).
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
    the_disk_s_entry_is_first(&run);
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

/// That the firmware's variables a start in `run` kept hold a boot entry
/// for the disk Setup wrote first in their boot order.
fn the_disk_s_entry_is_first(run: &Path) {
    let store = atomos_qemu::variables::read(&std::fs::read(run.join("vars.fd")).expect("kept"))
        .expect("a variable store");
    let order = store
        .find("BootOrder", atomos_qemu::variables::GLOBAL_VARIABLE)
        .map(|order| atomos_image::boot_order::read(&order.data).expect("a boot order"))
        .expect("a boot order");
    let first = store
        .find(
            atomos_uefi_variables::Name::boot_entry(order[0]).as_str(),
            atomos_qemu::variables::GLOBAL_VARIABLE,
        )
        .map(|entry| atomos_image::load_option::read(&entry.data).expect("a load option"))
        .expect("the first entry");
    assert!(
        format!("{first:?}").contains("BOOTX64.EFI"),
        "the first entry starts {first:?}"
    );
}

#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn atomos_setup_refuses_the_disk_it_started_from_before_anything_is_written() {
    let _machines = qemu::declared(Machines::of(
        1,
        qemu::MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    // Roadmap M8.29's breaker: settings that name the disk Setup runs from
    // -- its ESP mounted, its slot held by the kernel's verity -- are
    // refused as in use before a byte is written. Technique: breaker, the
    // medium given the serial the settings name. Oracle: what Setup says,
    // and the medium's partition table read back as it was.
    let at = workspace();
    let (project, medium, version) = medium(&at);
    let keys = machine_keys(&project, "box");
    let db = project_keys(&project.join(atomos_config::project::FILE));
    let (overlay, entry, _) =
        started_into_setup(&at, &medium, |tested| signed_with((&db, &keys), tested));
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
        (&db, &[]),
        (&entry, &version),
        vec![named_by_its_serial(&overlay, machine::Format::Qcow2)],
    );
    let said = plain(&machine.until(&["nothing has been written"], setup_patience()));
    eprintln!("{said}");
    assert!(
        said.contains("is in use") && said.contains("nothing has been written"),
        "Setup did not refuse the disk it runs from:\n{said}"
    );
    the_way_out_last(&machine);
    // Ended, not shut down: Setup starts no logind, which alone answers the
    // power button, and the program has stopped -- what is on the disk now
    // is all it ever wrote there.
    drop(machine);
    assert!(table(&overlay) == before, "the medium's table changed");
}

/// What Setup tells a person at the machine once it stopped short, its
/// last line (atomos-setup's `WAY_OUT`).
const WAY_OUT: &str =
    "Nothing more happens here: hold the power button until the machine turns off.";

/// What `machine` said once systemd took Setup's end, a failure -- as its
/// journal, which the test image forwards to the console, says it -- held
/// to the way out being the last line on the console of Setup's and of
/// systemd's about Setup (roadmap M8.50; the setupconsent review, finding
/// 2): after the way out Setup says nothing, and no status line of
/// systemd's names its unit -- no `[FAILED]`, which a unit whose start
/// lasts as long as its program said as it ended. Another unit of Setup's
/// target still starting may say its own line after it.
fn the_way_out_last(machine: &Machine) -> String {
    let said = plain(&machine.until(
        &["atomos-setup.service: Failed with result"],
        setup_patience(),
    ));
    let lines: Vec<&str> = said.lines().collect();
    let Some(out) = lines
        .iter()
        .position(|line| line.contains("atomos-setup[") && line.ends_with(WAY_OUT))
    else {
        panic!("Setup did not say the way out:\n{said}");
    };
    for line in lines.iter().skip(out + 1) {
        let (ours, status) = (
            line.contains("atomos-setup["),
            !timed(line) && line.contains("atomos-setup"),
        );
        assert!(!ours && !status, "{line:?} said after the way out:\n{said}");
    }
    said
}

/// Whether `line` is one the kernel or the journal's forwarding times:
/// `[`, spaces, the seconds since the start with their fraction, `] `, as
/// no status line of systemd's begins.
fn timed(line: &str) -> bool {
    line.strip_prefix('[')
        .and_then(|rest| rest.split_once("] "))
        .and_then(|(stamp, _)| stamp.trim_start().split_once('.'))
        .is_some_and(|(whole, fraction)| {
            [whole, fraction]
                .iter()
                .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
        })
}

/// Where a disk laid out by [`installed_for`] has its ESP: from the first
/// mebibyte, 272 MiB, FAT32 -- past FAT32's least of 65,525 clusters
/// beside the machine record's two rooms of 4 MiB (`Format::ESP`'s
/// `Room::MachineRecord`), as the installer's own test ESP is
/// (d52abfd55f7).
const LAID_ESP: (u64, u64) = (1 << 20, 272 << 20);

/// A disk of twenty-four gibibytes at `file`, sparse, holding the atomos
/// installation of `machine` as an installation leaves it for Setup to
/// read: a GUID partition table whose own GUID atomos draws for `machine`
/// and the disk's serial, as the installer writes it
/// (`atomos_installer::layout::disk_guid`), an ESP holding a machine's ID,
/// settings that name `machine` and the UKI `uki` where one is given --
/// where the build names a version's -- and a pool's member beside it.
fn installed_for(file: &Path, machine: &str, uki: Option<&[u8]>) {
    use std::os::unix::fs::FileExt as _;

    use atomos_image::gpt::{Guid, Kind, Partition, Table};
    let bytes: u64 = 24 << 30;
    let disk = std::fs::File::create(file).expect("a disk");
    disk.set_len(bytes).expect("sparse");
    let sector = atomos_image::sector::Size::Bytes512;
    let per = sector.bytes();
    let table = atomos_image::gpt::write(&Table {
        guid: atomos_installer::layout::disk_guid(machine, SERIAL),
        sector,
        sectors: bytes / per,
        partitions: vec![
            Partition {
                kind: Kind::EfiSystem,
                guid: Guid::from_bytes([1; 16]),
                first: LAID_ESP.0 / per,
                sectors: LAID_ESP.1 / per,
                name: "EFI System".to_owned(),
            },
            Partition {
                kind: Kind::PoolMember,
                guid: Guid::from_bytes([2; 16]),
                first: (LAID_ESP.0 + LAID_ESP.1) / per,
                sectors: (1 << 30) / per,
                name: atomos_image::disk::member("data", 1),
            },
        ],
    })
    .expect("a table");
    disk.write_all_at(&table.front, 0).expect("written");
    disk.write_all_at(&table.back, bytes - table.back.len() as u64)
        .expect("written");
    let settings = format!("hostname: {machine}\npools:\n  - pool: data\n    disks: [{SERIAL}]\n");
    let mut files = vec![
        atomos_fat::write::File {
            path: "EFI/ATOMOS/MACHINE.ID",
            contents: b"0123456789abcdef0123456789abcdef\n",
        },
        atomos_fat::write::File {
            path: "EFI/ATOMOS/SETTINGS.YML",
            contents: settings.as_bytes(),
        },
    ];
    // Where the build lays a version's UKI, as the one module that names
    // it says (`atomos_image::disk::boot_image`): its name says nothing of
    // whose it is -- the signature does -- but where it lies is where Setup
    // reads a version, and a UKI laid elsewhere is none.
    let boot_image = atomos_image::disk::boot_image("20261229t1000z");
    if let Some(uki) = uki {
        files.push(atomos_fat::write::File {
            path: &boot_image,
            contents: uki,
        });
    }
    let volume = atomos_fat::write::write(
        &files,
        atomos_fat::write::Layout {
            hidden: u32::try_from(LAID_ESP.0 / per).expect("small"),
            sectors: u32::try_from(LAID_ESP.1 / per).expect("small"),
            sector: sector.fat(),
        },
        &atomos_fat::write::Format::ESP,
    )
    .expect("a volume");
    for piece in &volume.pieces {
        disk.write_all_at(&piece.bytes, LAID_ESP.0 + piece.at)
            .expect("written");
    }
}

/// What the disk at `file` holds where Setup would write first: its
/// partition table's front, and the machine's ID and settings on the ESP
/// its table names -- read by the one reader of a FAT volume on a disk, as
/// Setup reads them, which asks no boot file of the volume as the image
/// reader does.
fn as_it_is(file: &Path) -> (Vec<u8>, Vec<(String, Vec<u8>)>) {
    use std::os::unix::fs::FileExt as _;
    let sector = atomos_image::sector::Size::Bytes512;
    let disk = std::fs::File::open(file).expect("the disk");
    let mut front = vec![0; 1 << 20];
    disk.read_exact_at(&mut front, 0).expect("its front");
    let table = atomos_image::gpt::read(&front[..atomos_image::gpt::front_bytes(sector)], sector)
        .expect("its table");
    let esp = table
        .held()
        .into_iter()
        .find(|partition| partition.kind == atomos_image::gpt::Kind::EfiSystem.guid())
        .expect("an ESP");
    let volume = atomos_fat::edit::Editor::open(
        &disk,
        esp.extent.first() * sector.bytes(),
        esp.extent.sectors() * sector.bytes(),
    )
    .expect("its volume");
    let files = ["EFI/ATOMOS/MACHINE.ID", "EFI/ATOMOS/SETTINGS.YML"]
        .into_iter()
        .filter_map(|path| {
            volume
                .file(path, 1 << 20)
                .expect("read")
                .map(|contents| (path.to_owned(), contents))
        })
        .collect();
    (front, files)
}

/// A disk of twenty-four gibibytes at `file`, sparse, holding a DOS
/// partition table of one Linux partition from the first mebibyte: another
/// system's, which atomos never writes.
fn partitioned_by_dos(file: &Path) {
    use std::os::unix::fs::FileExt as _;
    let disk = std::fs::File::create(file).expect("a disk");
    disk.set_len(24 << 30).expect("sparse");
    let mut front = [0_u8; 512];
    // The first entry: not active, a Linux partition (0x83), from sector
    // 2048 for a gibibyte, its CHS fields the "beyond" value tools write.
    front[446..462].copy_from_slice(&[
        0x00, 0xfe, 0xff, 0xff, 0x83, 0xfe, 0xff, 0xff, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x20,
        0x00,
    ]);
    front[510..].copy_from_slice(&[0x55, 0xaa]);
    disk.write_all_at(&front, 0).expect("written");
}

/// The SHA-256 of the whole disk at `file`, its holes read as the zeroes
/// they are: what a start that wrote nothing on it leaves as it was.
fn whole(file: &Path) -> [u8; 32] {
    let mut hashing = atomos_cryptography::digest::Hashing::content();
    hashing
        .update_from(&mut std::fs::File::open(file).expect("the disk"))
        .expect("read whole");
    hashing.finish()
}

/// What Setup said once it asked, on the console, for `machine`'s name
/// typed out to erase what the disks hold: its prompt's line
/// (`atomos_tui::confirm_beside_a_log`), which the console's own echo of
/// the keys typed then follows on the screen.
fn asked_for_the_name(machine: &Machine, name: &str) -> String {
    plain(&machine.until(&[&format!("Type {name} to go on:")], setup_patience()))
}

/// The keys a person presses to type `name` and end the line, one after
/// another: letters and digits, as QEMU names its keys.
fn keys_of(name: &str) -> Vec<String> {
    name.chars()
        .map(|key| key.to_string())
        .chain(["ret".to_owned()])
        .collect()
}

#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn atomos_setup_asks_before_it_erases_another_s_disk_and_writes_nothing_unconfirmed() {
    // Each disk's machine let go of before the next starts.
    let _machines = qemu::declared(Machines::of(
        1,
        qemu::MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    // Roadmap M8.50 as amended 2026-12-29 (realuse-r4-1, ruling 3, and the
    // coordinator's ruling of the evening): the medium chosen for `box`
    // beside a disk that holds anything else atomos recognises -- the
    // atomos installation of `other`, whose table was written for another
    // machine, and another system's DOS table -- names the disk by the one
    // description and what it holds and asks for the name found on it,
    // `other`, or its serial where it names none, typed out to erase it;
    // `box` typed by habit, or Enter alone, writes nothing, and Setup ends
    // saying so and the way out. And Ctrl-Alt-Del pressed in a burst while
    // it asks ends no run (D-20261229-2358-3).
    // Technique: scenario, each disk laid out as its writer leaves it.
    // Oracle: what Setup says on the console, the kernel's own words for
    // the disk among it, and the whole disk's digest before and after.
    let at = workspace();
    let (project, medium, version) = medium(&at);
    let keys = machine_keys(&project, "box");
    let db = project_keys(&project.join(atomos_config::project::FILE));
    let (overlay, entry, _) =
        started_into_setup(&at, &medium, |tested| signed_with((&db, &keys), tested));
    let disk = "/dev/sda (sda: QEMU HARDDISK, 25.7\u{a0}GB, serial TEST-DISK-1), the disk \
                TEST-DISK-1 of the pool data, which";
    // Each disk, what it holds, the word that alone erases it -- the name
    // found on it, or its serial where it names none -- and what the person
    // answers: `box`, the machine installed, which a habit types, and
    // Enter.
    for (name, laid, holds, (word, whose), answer) in [
        (
            "other",
            (|file: &Path| installed_for(file, "other", None)) as fn(&Path),
            "holds the atomos installation of other",
            ("other", "other's name, the machine it holds"),
            "box",
        ),
        (
            "dos",
            partitioned_by_dos as fn(&Path),
            "holds partitions",
            (SERIAL, "its serial, TEST-DISK-1"),
            "",
        ),
    ] {
        let target = at.join(format!("{name}.raw"));
        laid(&target);
        let before = whole(&target);
        let run = at.join(name);
        std::fs::create_dir_all(&run).expect("a directory for the start");
        let machine = booted_into_setup(
            &run,
            (&db, &[]),
            (&entry, &version),
            vec![
                booted_from(&overlay),
                named_by_its_serial(&target, machine::Format::Raw),
            ],
        );
        let asked = asked_for_the_name(&machine, word);
        if name == "other" {
            // D-20261229-2358-3 at Setup's terminal (REQ-POWER-25):
            // Ctrl-Alt-Del pressed once, then a burst, while Setup asks --
            // each press refused by the target's mask, a burst's action
            // `none` -- and Setup still asks: a restart would end QEMU,
            // whose machine starts nothing again here, before the answer
            // below.
            let from = machine.said().len();
            ctrl_alt_del_pressed(&machine, 1);
            let once = refused_at_the_console(&machine, from, 1);
            assert!(!once.contains("reboot: "), "{once}");
            let from = machine.said().len();
            ctrl_alt_del_pressed(&machine, BURST);
            let refusals = refused_at_the_console(&machine, from, BURST);
            assert!(!refusals.contains("reboot: "), "{refusals}");
        }
        let typed = keys_of(answer);
        machine
            .press(&typed.iter().map(String::as_str).collect::<Vec<_>>())
            .expect("answered");
        let said = the_way_out_last(&machine);
        eprintln!("{said}");
        for words in [
            "Installing box erases everything on these disks, which hold data:",
            &format!("{disk} {holds}"),
            &format!(
                "Installing box anew erases everything on /dev/sda; anything but {whose}, or Enter \
                 alone, writes nothing. atomos Setup waits 30 minutes for it, until "
            ),
            &format!(
                " UTC by this machine's clock; unanswered, nothing is written. Type {word} to go on:"
            ),
        ] {
            assert!(
                asked.contains(words),
                "{name}: {words:?} not said:\n{asked}"
            );
        }
        for words in [
            &format!(
                "nothing has been written: installing box anew erases everything on /dev/sda, \
                 which only {word} typed out confirms, and it was not typed \
                 (`erasure-unconfirmed`)"
            ),
            WAY_OUT,
        ] {
            assert!(said.contains(words), "{name}: {words:?} not said:\n{said}");
        }
        // No disk is said to be written over, nor the update offered to a
        // machine that is not the disk's.
        for words in ["atomos Setup writes over", "The update that keeps"] {
            assert!(!said.contains(words), "{name}: {words:?} said:\n{said}");
        }
        drop(machine);
        assert!(whole(&target) == before, "{name}: the disk was written");
    }
}

/// Verifies: M8.64. Technique: breaker. Oracle: observation.
#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn atomos_setup_refuses_a_serial_no_disk_has_naming_its_line_and_the_disk_attached() {
    // realuse-r4-3 (setupserials): the medium chosen for `box`, whose
    // settings name the disk TEST-DISK-1, beside a blank disk whose serial
    // is TEST-DISK-2 -- a serial mistyped -- refuses once its wait has
    // passed, saying where the settings name the serial and the disk that
    // is attached by the one description of a disk, its serial and size
    // among it, writes nothing and says the way out. Technique: breaker.
    // Oracle: Setup's sentence as its journal says it on the console --
    // the settings' place counted in the fixture (its line 13, the serial
    // at column 13), on the medium's ESP where Setup reads them -- and the
    // disk read back blank. Whether a person sees it on the screen is
    // 01-consolepolicy's claim.
    let _machines = qemu::declared(Machines::of(
        1,
        qemu::MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let (project, medium, version) = medium(&at);
    let keys = machine_keys(&project, "box");
    let db = project_keys(&project.join(atomos_config::project::FILE));
    let (overlay, entry, _) =
        started_into_setup(&at, &medium, |tested| signed_with((&db, &keys), tested));
    let target = at.join("target.raw");
    std::fs::File::create(&target)
        .and_then(|file| file.set_len(24 << 30))
        .expect("a blank disk of twenty-four gibibytes");
    let run = at.join("setup");
    std::fs::create_dir_all(&run).expect("a directory for the start");
    let machine = booted_into_setup(
        &run,
        (&db, &[]),
        (&entry, &version),
        vec![
            booted_from(&overlay),
            Disk {
                serial: Some(serial_number("TEST-DISK-2")),
                ..named_by_its_serial(&target, machine::Format::Raw)
            },
        ],
    );
    let said = the_way_out_last(&machine);
    eprintln!("{said}");
    for words in [
        "no disk attached has the serial TEST-DISK-1 (at /efi/EFI/atomos/box/settings.yml:13:13), \
         as udev's links name a disk by its serial (/dev/disk/by-id), and none was attached \
         within 60 s: nothing has been written -- the one disk attached that udev names by a \
         serial and that is free to be written over is /dev/sda (sda: QEMU HARDDISK, 25.7\u{a0}GB, \
         serial TEST-DISK-2): if it is the disk meant, correct the serial in the settings to its \
         own",
        WAY_OUT,
    ] {
        assert!(said.contains(words), "{words:?} not said:\n{said}");
    }
    drop(machine);
    assert!(blank(&target), "the disk was written");
}

#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn atomos_setup_erases_the_chosen_machine_s_own_disk_once_its_name_is_typed_out() {
    let _machines = qemu::declared(Machines::of(
        1,
        qemu::MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    // Roadmap M8.50 as amended 2026-12-29 (realuse-r4-1): a disk that holds
    // `box`'s own atomos installation, started from the medium by `box`'s
    // entry, is said as `box` installed -- the update that keeps its data
    // offered first, which Setup does not make yet -- and installed anew
    // once `box` is typed out at the console, saying what it erased. Its
    // installation is whole as Setup reads it -- its table, its record, a
    // UKI the project signed, its pool's member (the independent review,
    // finding 1). Technique: scenario, the name typed by the keyboard as a
    // person types it. Oracle: what Setup says, and the disk's ESP read
    // back -- a machine's ID drawn anew, the operator's settings. Escape:
    // ESC-85, ESC-95.
    let at = workspace();
    let (project, medium, version) = medium(&at);
    let keys = machine_keys(&project, "box");
    let db = project_keys(&project.join(atomos_config::project::FILE));
    let (overlay, entry, fitted) =
        started_into_setup(&at, &medium, |tested| signed_with((&db, &keys), tested));
    let target = at.join("target.raw");
    installed_for(&target, "box", Some(&fitted));
    let (_, laid) = as_it_is(&target);
    let run = at.join("setup");
    std::fs::create_dir_all(&run).expect("a directory for the start");
    let mut machine = booted_into_setup(
        &run,
        (&db, &[]),
        (&entry, &version),
        vec![
            booted_from(&overlay),
            named_by_its_serial(&target, machine::Format::Raw),
        ],
    );
    let asked = asked_for_the_name(&machine, "box");
    let typed = keys_of("box");
    machine
        .press(&typed.iter().map(String::as_str).collect::<Vec<_>>())
        .expect("box typed");
    let said = plain(&machine.finished(setup_patience()));
    eprintln!("{said}");
    setup_s_targets_alone(&said);
    for words in [
        "atomos Setup found box installed: /dev/sda (sda: QEMU HARDDISK, 25.7\u{a0}GB, serial \
         TEST-DISK-1), the disk TEST-DISK-1 of the pool data, which holds the atomos installation \
         of box",
        "The update that keeps box's data and brings it version",
        "Installing box anew instead erases everything on these disks:",
    ] {
        assert!(asked.contains(words), "{words:?} not said:\n{asked}");
    }
    for words in [
        "box is installed anew: everything on /dev/sda is erased",
        "Installed",
    ] {
        assert!(said.contains(words), "{words:?} not said:\n{said}");
    }
    let installed = atomos_image::read::image(&target).expect("the disk Setup wrote");
    assert!(installed.uki == fitted, "the disk starts another UKI");
    let (_, files) = as_it_is(&target);
    let file = |files: &[(String, Vec<u8>)], path: &str| {
        files
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(path))
            .map_or_else(
                || panic!("no {path} on the ESP"),
                |(_, contents)| contents.clone(),
            )
    };
    assert_ne!(
        file(&files, "EFI/ATOMOS/MACHINE.ID"),
        file(&laid, "EFI/ATOMOS/MACHINE.ID"),
        "no machine's ID drawn anew"
    );
    assert_eq!(
        file(&files, "EFI/ATOMOS/SETTINGS.YML"),
        std::fs::read(project.join("settings.yaml")).expect("the settings")
    );
}

/// The operator's tests the machine of [`atomos_setup_keeps_an_installed_machine_s_data_on_enter`]
/// carries, after its configuration's own words: a file written into its
/// home dataset, its pool's, and the file read back -- each asked once, by
/// its id, of the machine started from its disk.
const HOME_TESTS: (&str, &str) = (
    "\ntests:\n  - name: home-written\n    command: [/usr/bin/cp, /etc/machine-id, \
     /srv/home/kept]\n    timeout: 30s\n  - name: home-kept\n    command: [/usr/bin/cat, \
     /srv/home/kept]\n    timeout: 30s\n",
    "",
);

/// The machine Setup installed onto `disk` in `run`, started from that
/// disk alone, as it starts once the medium is taken out, in the same
/// workspace: its TPM the one it was installed with, and its daemon asking
/// nothing at its start (`atomos.unasked`), only what the test asks on its
/// line -- once it has said its start's summary: what reaches the line
/// before the daemon opened its port is thrown away.
fn started_from_its_disk(run: &Path, keys: &Path, disk: &Path) -> Machine {
    let machine = Machine::start(
        &enrolled_firmware(keys, run),
        run,
        &machine::Machine {
            disks: vec![named_by_its_serial(disk, machine::Format::Raw)],
            cards: vec![card("52:54:00:00:03:01", Some(0x10), user_network())],
            credentials: vec![credential("atomos.unasked", "")],
            ports: vec![asked(run)],
            reboot: Reboot::Ends,
            ..described_with_a_harness_line(run)
        },
    );
    let _ = machine.until(&["TESTD summary "], Timeout::Boot.duration());
    machine
}

/// The digest of what the operator's test `tests:home-kept` printed, the
/// file in the home dataset -- `raw-digest=` of its answer
/// (docs/boot/testd.md) -- asked once of `machine`, which must hold.
fn home_kept(machine: &mut Machine) -> String {
    let answer = machine.asked_once("tests:home-kept", Timeout::Boot.duration());
    assert!(answer.starts_with("TESTD ok "), "{answer}");
    answer
        .split('\t')
        .find_map(|field| field.strip_prefix("raw-digest="))
        .unwrap_or_else(|| panic!("no digest of what it printed: {answer}"))
        .to_owned()
}

/// What the keep scenario stands on: `box` installed by Setup onto a blank
/// disk and started from it once, keeping a file in its home dataset.
struct KeptAFile {
    /// The project's keys, whose db certificate `box`'s firmware enrols.
    keys: PathBuf,
    /// The medium's entry of `box`.
    entry: String,
    /// The disk Setup is started from.
    overlay: PathBuf,
    /// The disk Setup installed `box` onto.
    target: PathBuf,
    /// Where it was installed: the workspace its TPM is kept in.
    installs: PathBuf,
    /// The version Setup installed.
    version: String,
    /// The digest of the file it keeps, as it reads it.
    kept: String,
}

/// [`KeptAFile`], laid in `at`: Setup installs `box` onto a blank disk;
/// started from it, `box` writes a file into its home dataset and reads it
/// back.
fn box_keeping_a_file(at: &Path) -> KeptAFile {
    let (project, medium, version) = medium_with(at, Some(HOME_TESTS));
    let keys = machine_keys(&project, "box");
    let db = project_keys(&project.join(atomos_config::project::FILE));
    let (overlay, entry, _) =
        started_into_setup(at, &medium, |tested| signed_with((&db, &keys), tested));
    let target = at.join("target.raw");
    std::fs::File::create(&target)
        .and_then(|file| file.set_len(24 << 30))
        .expect("a blank disk of twenty-four gibibytes");
    let installs = at.join("setup");
    std::fs::create_dir_all(&installs).expect("a directory for the start");
    let mut machine = booted_into_setup(
        &installs,
        (&db, &[]),
        (&entry, &version),
        vec![
            booted_from(&overlay),
            named_by_its_serial(&target, machine::Format::Raw),
        ],
    );
    let said = plain(&machine.finished(setup_patience()));
    assert!(said.contains("Installed"), "Setup did not install:\n{said}");
    drop(machine);
    let mut started = started_from_its_disk(&installs, &db, &target);
    let written = started.asked_once("tests:home-written", Timeout::Boot.duration());
    assert!(written.starts_with("TESTD ok "), "{written}");
    let kept = home_kept(&mut started);
    started
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    drop(started);
    KeptAFile {
        keys: db,
        entry,
        overlay,
        target,
        installs,
        version,
        kept,
    }
}

/// The medium started again in `run` by `box`'s entry, beside the disk of
/// `scenario`, and what Setup said as it asked for `box`'s name.
fn started_into_setup_again(run: &Path, scenario: &KeptAFile) -> (Machine, String) {
    std::fs::create_dir_all(run).expect("a directory for the start");
    let machine = booted_into_setup(
        run,
        (&scenario.keys, &[]),
        (&scenario.entry, &scenario.version),
        vec![
            booted_from(&scenario.overlay),
            named_by_its_serial(&scenario.target, machine::Format::Raw),
        ],
    );
    let asked = asked_for_the_name(&machine, "box");
    (machine, asked)
}

#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn atomos_setup_keeps_an_installed_machine_s_data_on_enter() {
    // Each machine let go of before the next starts.
    let _machines = qemu::declared(Machines::of(
        1,
        qemu::MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    // Realuse-r4-1, roadmap M8.50 as amended 2026-12-29: Setup installs
    // `box`; started from its disk, `box` keeps a file in its home
    // dataset; the medium is started again by `box`'s entry and Enter
    // pressed at its question. Setup says `box` installed and its version,
    // offers the update that keeps its data first -- not made yet, so
    // nothing written -- asks for the name to install anew, saying how
    // long it waits and until when, and on Enter alone writes nothing;
    // `box` started from its disk again finds its file. Technique:
    // scenario, end to end, the person's Enter pressed on the keyboard.
    // Oracle: what Setup says on the console; the whole disk's digest
    // before Setup's second start and after it; the file's digest as the
    // machine reads it, before and after. Its breaker:
    // `the_keep_scenario_s_oracles_turn_red_once_the_name_is_typed`.
    let at = workspace();
    let scenario = box_keeping_a_file(&at);
    let before = whole(&scenario.target);
    let (machine, asked) = started_into_setup_again(&at.join("again"), &scenario);
    machine.press(&["ret"]).expect("Enter pressed");
    let said = the_way_out_last(&machine);
    eprintln!("{said}");
    for words in [
        "atomos Setup found box installed: /dev/sda (sda: QEMU HARDDISK, 25.7\u{a0}GB, serial \
         TEST-DISK-1), the disk TEST-DISK-1 of the pool data, which holds the atomos installation \
         of box (version ",
        &format!(
            "The update that keeps box's data and brings it version {} comes first, and \
             atomos Setup does not make it yet, so nothing has been written",
            scenario.version
        ),
        "Installing box anew instead erases everything on these disks:",
        "Installing box anew erases everything on /dev/sda; anything but its name, or Enter \
         alone, writes nothing. atomos Setup waits 30 minutes for it, until ",
        " UTC by this machine's clock; unanswered, nothing is written. Type box to go on:",
    ] {
        assert!(asked.contains(words), "{words:?} not said:\n{asked}");
    }
    assert!(
        said.contains("it was not typed (`erasure-unconfirmed`)"),
        "Setup did not end unconfirmed:\n{said}"
    );
    assert!(!said.contains("atomos Setup writes over"), "{said}");
    drop(machine);
    assert!(whole(&scenario.target) == before, "the disk was written");

    // And the machine started from its disk again finds its file.
    let mut again = started_from_its_disk(&scenario.installs, &scenario.keys, &scenario.target);
    assert_eq!(
        home_kept(&mut again),
        scenario.kept,
        "the file in the home dataset changed"
    );
}

#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn the_keep_scenario_s_oracles_turn_red_once_the_name_is_typed() {
    // Each machine let go of before the next starts.
    let _machines = qemu::declared(Machines::of(
        1,
        qemu::MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    // The breaker of `atomos_setup_keeps_an_installed_machine_s_data_on_enter`
    // (the independent review of realuse-r4-1, finding 6): the same
    // scenario down the path a disk read as blank would take -- written
    // over, here by `box` typed at the question -- turns both of its
    // oracles red: the whole disk's digest changes, and `box` started from
    // its disk no longer finds its file. Technique: scenario, the name
    // typed by the keyboard. Oracle: the keep test's own two oracles,
    // each required to fail.
    let at = workspace();
    let scenario = box_keeping_a_file(&at);
    let before = whole(&scenario.target);
    let run = at.join("again");
    let (mut machine, _) = started_into_setup_again(&run, &scenario);
    let typed = keys_of("box");
    machine
        .press(&typed.iter().map(String::as_str).collect::<Vec<_>>())
        .expect("box typed");
    let said = plain(&machine.finished(setup_patience()));
    eprintln!("{said}");
    assert!(
        said.contains("box is installed anew: everything on /dev/sda is erased"),
        "Setup did not erase the disk:\n{said}"
    );
    drop(machine);
    assert!(
        whole(&scenario.target) != before,
        "the whole disk's digest did not change: it cannot tell an erasure"
    );
    // Installed anew in `run`, whose TPM it was installed with.
    let mut again = started_from_its_disk(&run, &scenario.keys, &scenario.target);
    let answer = again.asked_once("tests:home-kept", Timeout::Boot.duration());
    let digest = answer
        .split('\t')
        .find_map(|field| field.strip_prefix("raw-digest="));
    assert!(
        !answer.starts_with("TESTD ok ") || digest != Some(scenario.kept.as_str()),
        "the file outlived the erasure, so the keep test cannot tell one: {answer}"
    );
}

/// What makes `box` a machine whose session draws on its screen: a person
/// and the desktop's session for that person -- its kernel's line keeps the
/// consoles off the screen (`fbcon=map:9`, decision 0269) -- and the choice
/// a project with a desktop writes, whom it asks where it is: beaconDB, the
/// recommended one, as this test is not about where it is (decision 0201;
/// no project chooses nobody, D-20261222-2231).
const DESKTOP: (&str, &str) = (
    "\nusers:\n  - name: ada\n    shell: /bin/bash\n    service: false\n\ndesktop:\n  users: [ada]\n",
    "\nlocation:\n  lookup: beacondb\n",
);

#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_desktop_machine_started_into_setup_draws_setup_s_lines_on_its_screen() {
    let _machines = qemu::declared(Machines::of(1, qemu::MEMORY, machine::Display::Vga));
    // Decision 0269 point 3 as amended 2026-12-28 (C27-b): a machine whose
    // session draws on its screen starts Setup with the consoles off the
    // screen, as its image's line says; Setup puts them on it before its
    // first line. The medium itself, as a person starts it -- unfitted, its
    // kernel's console the screen alone (an installed machine's line names
    // no serial console) -- on QEMU's standard VGA, 4 GiB, where Setup
    // stops short of writing (the layout staged in memory, roadmap M8.44;
    // the case that installs waits for 05-setupstream). Technique:
    // scenario, the screen read as QEMU shows it. Oracle: the lines of text
    // drawn -- the EFI stub's three alone stood there from 4.2 s to 900 s
    // before (clarity round 27, strand S, its run 4), and the consoles'
    // whole scrollback once mapped -- and the blank disk read back blank.
    let at = workspace();
    let (project, medium, version) = medium_with(&at, Some(DESKTOP));
    let db = project_keys(&project.join(atomos_config::project::FILE));
    let target = at.join("target.raw");
    std::fs::File::create(&target)
        .and_then(|file| file.set_len(24 << 30))
        .expect("a blank disk of twenty-four gibibytes");
    let run = at.join("setup");
    std::fs::create_dir_all(&run).expect("a directory for the start");
    let machine = booted_into_setup_showing(
        &run,
        (&db, &[]),
        (&atomos_image::installer::entry_id("box"), &version),
        (
            vec![
                Disk {
                    format: machine::Format::Raw,
                    written: machine::Written::Discarded,
                    ..booted_from(&medium)
                },
                named_by_its_serial(&target, machine::Format::Raw),
            ],
            machine::Display::Vga,
        ),
    );
    // The reference, a frame taken as the entry is chosen, before Setup's
    // service starts: the loader's few lines, the consoles off the screen
    // -- what a screen whose consoles stay off shows to the end (round 27,
    // strand S: the stub's three lines from 4.2 s to 900 s).
    let before = machine.screen().expect("the screen as the entry is chosen");
    assert!(
        before.console_lines() < 12,
        "{} line(s) lit before Setup started, kept at {:?}",
        before.console_lines(),
        machine.keep(&before, "before.ppm")
    );
    // The consoles' lines drawn: nothing else on this medium puts the
    // consoles on the screen -- rescue and emergency are the only other
    // units their drop-in is laid over, and a Setup that stops enters
    // neither (the machine stays in Setup, its reason said). The breaker,
    // Setup taken out of the units the drop-in is laid over, leaves the
    // screen as the reference shows it.
    let drawn = crate::acceptance::desktop::first_screen_that(
        &machine,
        "Setup's lines drawn on the screen",
        |picture| picture.console_lines() >= 12,
    );
    eprintln!(
        "{} line(s) lit, kept at {:?}",
        drawn.console_lines(),
        machine.keep(&drawn, "drawn.ppm")
    );
    drop(machine);
    let blank = std::fs::File::open(&target).expect("the disk");
    let mut front = vec![0xff; 1 << 20];
    std::os::unix::fs::FileExt::read_exact_at(&blank, &mut front, 0).expect("its first mebibyte");
    assert!(front.iter().all(|&byte| byte == 0), "the disk was written");
}

#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn atomos_setup_refuses_a_uki_of_another_project_or_older_than_its_own_before_anything_is_written()
{
    // Each case's machine let go of before the next starts.
    let _machines = qemu::declared(Machines::of(
        1,
        qemu::MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    // Roadmap M8.51, decision 0078 as amended 2026-12-27: before its first
    // byte, Setup admits the UKI it would install by the db certificates
    // the image it runs names in its verified root and by the version the
    // UKI's signed `.osrel` says, never older than the one that runs. Two
    // starts from the same medium. Technique: breaker, each a case of the
    // partition -- the UKI signed by another project's key, which the
    // firmware's db trusts beside the project's, so the machine starts it
    // as a PC trusting more than one vendor does; and the UKI signed by the
    // project's key, its `.osrel` saying a version older than the root's.
    // The good case is the installation's own test above.
    // Oracle: what Setup says, on the console the journal is handed to, and
    // the disk the settings name read back blank.
    let at = workspace();
    let (project, medium, version) = medium(&at);
    let keys = machine_keys(&project, "box");
    let db = project_keys(&project.join(atomos_config::project::FILE));
    let another = ANOTHER.certificate.der().expect("DER");
    let older = format!("version {OLDER}, older than {version}");
    // Each case: its name, whether its UKI is another project's -- else
    // older -- the certificates the firmware's db trusts beside the
    // project's, and what Setup says it found.
    let cases: [(&str, bool, &[&[u8]], &str); 2] = [
        (
            "foreign",
            true,
            &[another.as_slice()],
            "signed by another project's key",
        ),
        ("older", false, &[], &older),
    ];
    for (case, foreign, beside, found) in cases {
        let at = at.join(case);
        std::fs::create_dir_all(&at).expect("a directory for the case");
        let (overlay, entry, _) = started_into_setup(&at, &medium, |tested| {
            if foreign {
                signed_by_another(&keys, tested)
            } else {
                signed_with((&db, &keys), &saying(tested, OLDER))
            }
        });
        let target = at.join("target.raw");
        std::fs::File::create(&target)
            .and_then(|file| file.set_len(24 << 30))
            .expect("a blank disk of twenty-four gibibytes");
        let run = at.join("setup");
        std::fs::create_dir_all(&run).expect("a directory for the start");
        let machine = booted_into_setup(
            &run,
            (&db, beside),
            (&entry, &version),
            vec![
                booted_from(&overlay),
                named_by_its_serial(&target, machine::Format::Raw),
            ],
        );
        let said = plain(&machine.until(&["nothing has been written"], setup_patience()));
        drop(machine);
        eprintln!("{case}:\n{said}");
        assert!(
            said.contains(found) && said.contains("nothing has been written"),
            "{case}: Setup did not say {found:?}:\n{said}"
        );
        assert!(
            blank(&target),
            "{case}: the disk the settings name was written"
        );
    }
}

/// A version older than any build's: what the `.osrel` of the UKI in the
/// older case says.
const OLDER: &str = "20200101t0000z";

/// `tested`, a test image, signed as [`signed_with`] signs it under the
/// machine's keys in `keys` -- its PCR policy theirs -- but with another
/// project's db key ([`ANOTHER`]).
fn signed_by_another(keys: &Path, tested: &[u8]) -> Vec<u8> {
    let fitted = given_its_policy(keys, tested);
    atomos_image::signed_data::Signatory::of(&ANOTHER.certificate)
        .and_then(|signatory| signatory.signed(fitted, &ANOTHER.key))
        .unwrap_or_else(|why| panic!("the test image, signed by another project: {why}"))
}

/// `tested`, a test image, laid out again with its `.osrel` saying
/// `IMAGE_VERSION=version` -- every other section its own, byte for byte,
/// Setup's profile made again from its command line as a build makes it.
fn saying(tested: &[u8], version: &str) -> Vec<u8> {
    let carried = |section: Section| {
        atomos_engine::deliver::section_of(tested, section)
            .unwrap_or_else(|why| panic!("the test image's {}: {why}", section.word()))
    };
    let release = std::str::from_utf8(carried(Section::OsRelease)).expect("an os-release of text");
    let release: String = release
        .lines()
        .map(|line| {
            if line.starts_with("IMAGE_VERSION=") {
                format!("IMAGE_VERSION={version}\n")
            } else {
                format!("{line}\n")
            }
        })
        .collect();
    assert!(
        release.contains(&format!("IMAGE_VERSION={version}\n")),
        "the image's os-release says no version:\n{release}"
    );
    let measured: Vec<Payload<'_>> = atomos_engine::deliver::SECTIONS
        .into_iter()
        .map(|section| Payload {
            section,
            data: if section == Section::OsRelease {
                release.as_bytes()
            } else {
                carried(section)
            },
        })
        .collect();
    atomos_engine::deliver::laid_out(
        &atomos_image::uki::stub_of(tested).expect("the test image's stub"),
        &measured,
        (
            (carried(Section::Linux), carried(Section::Initrd)),
            &atomos_engine::deliver::setup_line(carried(Section::Cmdline)),
        ),
        None,
    )
    .unwrap_or_else(|why| panic!("the test image laid out again: {why}"))
}

/// Whether the first mebibyte of the disk in `file` is noughts: nothing
/// written to it.
fn blank(file: &Path) -> bool {
    let disk = std::fs::File::open(file).expect("the disk");
    let mut front = vec![0xff; 1 << 20];
    std::os::unix::fs::FileExt::read_exact_at(&disk, &mut front, 0).expect("its first mebibyte");
    front.iter().all(|&byte| byte == 0)
}

#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_medium_left_in_a_machine_starts_nothing_until_a_machine_is_chosen() {
    let _machines = qemu::declared(Machines::of(
        1,
        qemu::MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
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
    let (project, medium, version) = medium(&at);
    let db = project_keys(&project.join(atomos_config::project::FILE));
    let target = at.join("target.raw");
    std::fs::File::create(&target)
        .and_then(|file| file.set_len(24 << 30))
        .expect("a blank disk of twenty-four gibibytes");
    let run = at.join("left-in");
    std::fs::create_dir_all(&run).expect("a directory for the start");
    let machine = Machine::start(
        &enrolled_firmware(&db, &run),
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
            ..described_with_a_harness_line(&run)
        },
    );
    let said = menu_shown(&machine, &installing("box", &version));
    drop(machine);
    eprintln!("{said}");
    assert!(
        !said.contains("Boot in"),
        "the menu counts down to an entry nobody chose:\n{said}"
    );
    assert!(blank(&target), "the disk the settings name was written");
}

/// The targets `sysinit.target` reaches as Debian 13's systemd starts a
/// machine, before Setup's: what Setup is allowed to reach and nothing
/// past it (decision 0260). Among them the preparation for the network,
/// which the firewall's `nftables.service`, wanted by `sysinit.target`,
/// pulls in and loads its ruleset before -- the ruleset up before any
/// interface, in Setup as everywhere; no network itself.
pub(super) const SYSINIT: &[&str] = &[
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
/// target, and nothing else -- the first the target the program's mark
/// reaches, which starts the restart (`atomos-setup-installed.target`; the
/// earlydone study, row S2).
const RESTART: &[&str] = &[
    "atomos Setup installed this machine",
    "Unmount All Filesystems",
    "System Shutdown",
    "Late Shutdown Services",
    "System Reboot",
];

#[test]
fn atomos_setup_s_restart_is_started_by_the_program_s_mark_through_its_path_unit_alone() {
    // The earlydone study, row S2: systemd 257 may count the install
    // program's service done while the program still runs, so the restart
    // is started by the program's last act, its mark, through Setup's path
    // unit -- never by systemd's account that the service ended. Technique:
    // fault injection on a machine of an image, which carries Setup's units
    // as every image does, by root over SSH: the mark without the path
    // unit -- inactive, as on every start but Setup's -- starts nothing, and
    // with it starts the restart. Oracle: systemd's own account of the
    // target and the restart ([`restarted_by_its_mark_alone`]). That the
    // restart in Setup's own start comes through the mark's target is told
    // by `atomos_setup_installs_the_image_it_started_onto_the_disk_its_settings_name`
    // ([`RESTART`]).
    let _machines = qemu::declared(Machines::of(
        1,
        ORDINARY.memory.max(image_at_most()),
        machine::Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let (machine, port, root, _) = started_on_its_pool(&at, None);
    restarted_by_its_mark_alone(
        &|script: &str| as_root(port, &root, script),
        (
            "atomos-setup-installed.target",
            "atomos-setup-restart.service",
            atomos_installer::installation::INSTALLED,
        ),
    );
    drop(machine);
}

/// That a restart started by a program's mark (the earlydone study, rows
/// S2 and S3) is started by that mark, through the path unit of `target`,
/// and by nothing else -- `run` runs a script as root on a machine of the
/// image and says what it printed. The breaker first: the path unit
/// stopped -- as it is on every start but the one its own target pulls it
/// into --, `mark` written as the program writes it starts nothing within
/// [`LATE`] seconds: `target` not reached, `restart` neither started nor its
/// condition checked. Then, `restart`'s `SuccessAction=` taken away by a
/// drop-in of `/run` so that the machine runs on -- with a command that
/// does nothing, as systemd loads no service that has neither a command
/// nor a `SuccessAction=` --, the path unit started: `target` reached and
/// `restart` run, ending well. Everything laid is taken away after, and
/// the path unit left as it was found. What it does not tell apart is the
/// former start by systemd's account that the program ended, which never
/// ran on a mark alone either: that the restart no longer comes by it is
/// told by the start the program ran in -- for Setup the targets reached
/// after its own, the mark's first ([`RESTART`]); for the order the
/// restart's condition never checked in a start that marks nothing.
pub(super) fn restarted_by_its_mark_alone(
    run: &dyn Fn(&str) -> String,
    (target, restart, mark): (&str, &str, &str),
) {
    let path = format!("{}.path", target.trim_end_matches(".target"));
    let stays = format!("/run/systemd/system/{restart}.d/stays.conf");
    let shown = format!(
        "echo \"target=$(systemctl is-active {target})\"; echo \"run=$(systemctl show -P \
         InvocationID {restart})\"; echo \"result=$(systemctl show -P Result {restart})\"; echo \
         \"checked=$(systemctl show -P ConditionTimestampMonotonic {restart})\""
    );
    let said = run(&format!(
        "was=$(systemctl is-active {path}); echo \"was=$was\"; systemctl stop {path} && \
         mkdir -p $(dirname {mark}) && : > {mark} && sleep {LATE} && {shown}"
    ));
    let was = value_of(&said, "was");
    assert!(
        value_of(&said, "target") != "active"
            && value_of(&said, "run").is_empty()
            && value_of(&said, "checked") == "0",
        "{mark} started the restart without the path unit {path}: the restart comes by another \
         way than the mark:\n{said}"
    );
    let said = run(&format!(
        "mkdir -p $(dirname {stays}) && printf '%s\\n' '[Unit]' SuccessAction=none \
         '[Service]' ExecStart=/usr/bin/true > {stays} && systemctl daemon-reload && test \
         \"$(systemctl show -P SuccessAction {restart})\" = none && systemctl start {path} && \
         timeout {LATE} sh -c 'until test -n \"$(systemctl show -P InvocationID {restart})\" \
         && test \"$(systemctl show -P ActiveState {restart})\" != activating; do sleep 0.2; \
         done'; {shown}"
    ));
    let (run_of_its_own, result) = (value_of(&said, "run"), value_of(&said, "result"));
    run(&format!(
        "rm -f {mark} {stays} && systemctl daemon-reload && systemctl stop {target} && \
         if [ {was} = active ]; then systemctl start {path}; else systemctl stop {path}; fi"
    ));
    assert!(
        value_of(&said, "target") == "active" && !run_of_its_own.is_empty() && result == "success",
        "{mark} did not start the restart through the path unit {path}: the breaker broke \
         nothing:\n{said}"
    );
}

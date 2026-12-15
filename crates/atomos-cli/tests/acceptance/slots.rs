// SPDX-License-Identifier: Apache-2.0

//! The two slots of a machine on a disk, stage 3 (decisions 0061 and 0067):
//! a system in its slot with bits of it flipped; an update the machine
//! fetches from its project's update address and writes into the other
//! slot, the version it brings started and marked good -- or, where it never
//! starts, the version before started again, and where it was changed after
//! it was signed, nothing written at all -- and a machine installed beside
//! another system, whose partitions stay as they were.
//!
//! What a test boots is built here: two builds of one machine of a project
//! that takes its updates from an address, its administrator the acceptance
//! tests' own. The first is on a disk with its system in slot A; the second
//! is released (`atomos release`) into a directory the test serves over
//! HTTPS, under a certificate of the test world's, at an address QEMU's
//! network forwards to it. The test images alone trust the world's
//! authority, and ask at once (`atomos_engine::deliver::tested_taking_updates`).

use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};

use atomos_image::gpt::{self, Guid, Kind, Partition, Table};
use atomos_testkit::qemu::{Card, Disk, MEMORY, Machine, plain};
use atomos_testkit::timeout::Timeout;

use super::atomos_test::shared_with_every_test;
use super::booted::{reported, tail};
use super::building::{
    Starting, around, built_as, enrolled_firmware, every_machine_keyed, machine_keys, output,
    shipped, signed_as_built, the_keys_of,
};
use super::kiosk::Secure;
use super::vaulted::{ADMINISTRATOR_KEY, PASSPHRASE, atomos_typed};
use super::vm::changed_in_its_project;

/// A virtual machine of nothing else, written as a disk and as its UKI,
/// whose system a test puts into a slot as it chooses.
const SLOTTED: &str = "data/machines/flipped/flipped.atomos.yaml";

/// A machine with no pool, installed beside another system.
const BESIDE: &str = "data/machines/beside/beside.atomos.yaml";

/// What the second build adds, so that its system is another, with another
/// root hash and other partitions.
const AFTER: &str = "description: the version after\n";

/// Where a machine that takes updates in a test finds its project's update
/// address: an address of QEMU's own network, which it forwards to the
/// test's server.
const UPDATE_ADDRESS: &str = "10.0.2.100";

/// What carries one connection the machine opens to [`UPDATE_ADDRESS`] to
/// the test's server: socat, which QEMU starts for each connection with the
/// connection on its standard input and output -- a program the effect
/// stage holds the host to.
const RELAY: &str = "/usr/bin/socat";

/// What a machine that takes updates is wired with: a card on QEMU's
/// network, in the slot its network names -- the network its project
/// declares, somebody else's, which the internet is not on, and the
/// machine's attachment to it.
const WIRED: (&str, &str) = (
    "networks:\n  - name: lan\n    internet: none\n",
    "networks:\n  - network: lan\n    socket: pci-0000:00:10.0\n    tagged: false\n",
);

/// A sector, as the medium's table counts them.
const SECTOR: u64 = 512;

/// Where a medium's partition and the other system's start: a mebibyte in.
const FIRST: u64 = 2048;

/// A machine on a disk, and an update for it served at its project's
/// update address.
pub(crate) struct Updated {
    /// The disk, its system in slot A.
    pub(crate) disk: PathBuf,
    /// The update address, served for as long as this is kept.
    pub(crate) served: Secure,
    /// The version on the disk.
    pub(crate) before: String,
    /// The version the update brings.
    pub(crate) after: String,
}

impl Updated {
    /// The machine's one card's network: QEMU's, each connection to the
    /// update address carried to the test's server by a relay of its own.
    /// Not a character device (`-tcp:`), which QEMU connects once and which
    /// carries one connection: the writer asks its fetcher for the manifest
    /// and then for each file, a connection each, and from the second on
    /// the machine reached nothing (stage 3 at 0ee0371e, run here).
    fn netdev(&self) -> String {
        format!(
            "user,ipv6=off,guestfwd=tcp:{UPDATE_ADDRESS}:443-cmd:{RELAY} STDIO TCP:127.0.0.1:{}",
            self.served.port()
        )
    }

    /// The machine started from its disk in `at`, its one card on
    /// [`Updated::netdev`], in the slot [`WIRED`] names, by firmware that
    /// enrols the project's db key.
    pub(crate) fn started(&self, at: &Path) -> Machine {
        let netdev = self.netdev();
        let card = Card {
            mac: "52:54:00:00:06:01",
            netdev: &netdev,
            slot: Some(0x10),
        };
        Machine::boot_disk_wired(
            &enrolled_firmware(&at.join("first/keys"), at),
            Disk::of(&self.disk),
            at,
            MEMORY,
            &[card],
        )
    }

    /// How many times the machine fetched its update's system whole: once
    /// for each time it wrote it.
    pub(crate) fn systems_fetched(&self) -> usize {
        self.served
            .fetched(&format!("flipped/{}.root.raw", self.after))
    }

    /// What `machine` said once its boot was reported, where it said
    /// `refusal` of the update and never restarted for it: the version
    /// before started once, and no other.
    pub(crate) fn refused(&self, machine: &Machine, refusal: &str) -> String {
        let refused = plain(&machine.until(&["was signed"], Timeout::Scenario.duration()));
        assert!(refused.contains(refusal), "{}", tail(&refused));
        let said = plain(&machine.waiting_for(Timeout::Boot.duration(), |said| {
            plain(said).contains("TESTD summary")
        }));
        let started = format!("atomos-init: the version is {}", self.before);
        assert_eq!(said.matches(&started).count(), 1, "{}", tail(&said));
        assert_eq!(said.matches("atomos-init: the version is").count(), 1);
        said
    }
}

/// The update a test serves.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Update {
    /// As `atomos release` released it.
    AsReleased,
    /// Its system spoiled past its parity, and the manifest signed over it
    /// again: what an administrator released and never starts.
    SignedSpoiled,
    /// Its system changed after it was released, the manifest as it was.
    Tampered,
}

/// The project in `at` taking its updates from [`UPDATE_ADDRESS`], the
/// acceptance tests' administrator admitted to it.
fn taking_updates(at: &Path) {
    atomos_typed(
        &[
            "admin".as_ref(),
            "init".as_ref(),
            at.as_os_str(),
            "tester".as_ref(),
        ],
        &[PASSPHRASE, PASSPHRASE],
    );
    let file = at.join(atomos_config::project::FILE);
    let project = format!(
        "{}update:\n  from: https://{UPDATE_ADDRESS}/\n",
        std::fs::read_to_string(&file).expect("the project")
    );
    std::fs::write(&file, project).expect("the project, taking updates");
}

/// The test image of [`SLOTTED`] with `added` after it, built into `at`
/// -- [`WIRED`], of a project that takes its updates from an address, where
/// `update` says so -- signed with the build's db key, and the version its
/// record names.
fn version_built(at: &Path, added: &str, (update, version): (bool, &str)) -> (Vec<u8>, String) {
    let project = changed_in_its_project(at, SLOTTED, |fixture| {
        let wired = if update { WIRED.1 } else { "" };
        format!("{fixture}{wired}{added}")
    });
    if update {
        let file = at.join(atomos_config::project::FILE);
        let declared = std::fs::read_to_string(&file).expect("the project");
        std::fs::write(&file, format!("{declared}{}", WIRED.0)).expect("the project, wired");
        taking_updates(at);
    }
    built_as(at, &project.display().to_string(), version);
    let fitting = if update {
        atomos_engine::deliver::tested_taking_updates
    } else {
        atomos_engine::deliver::tested
    };
    let fitted = signed_as_built(
        at,
        fitting(
            &std::fs::read(output(at, "efi")).expect("the UKI"),
            &std::fs::read(shipped("atomos-testd")).expect("the daemon"),
            atomos_engine::deliver::TestParts::default(),
        )
        .unwrap_or_else(|why| panic!("the image made from it for a test: {why}")),
    );
    let record = std::fs::read_to_string(output(at, "manifest.json")).expect("the record");
    let version = atomos_engine::manifest::version(&record)
        .unwrap_or_else(|| panic!("a record that names its version: {record}"));
    (fitted, version)
}

/// Two versions, the earlier first, each asked of its build rather than
/// taken from the build's minute: two builds that land in one minute are
/// one version otherwise, and an update of it is no update. The minutes
/// before this one, so that neither is later than the clock the machine
/// keeps.
fn versions() -> [String; 2] {
    let minutes_ago = |back: u64| {
        atomos_engine::moment::versioned(
            std::time::SystemTime::now() - std::time::Duration::from_secs(60 * back),
        )
    };
    [minutes_ago(2), minutes_ago(1)]
}

/// The test image of [`SLOTTED`], built into `at`, and a disk around it
/// whose slot A holds the system with `spoiled` done to it: the UKI's
/// command line, signed as it shipped, names the system as built.
pub(crate) fn with_its_system_spoiled(at: &Path, spoiled: impl Fn(&mut [u8])) -> PathBuf {
    let (fitted, _) = version_built(at, "", (false, &versions()[0]));
    let beside = at.join("spoiled");
    std::fs::create_dir_all(&beside).expect("a directory for the spoiled system");
    let uki = beside.join("image.efi");
    std::fs::copy(output(at, "efi"), &uki).expect("the UKI");
    for ending in ["root-verity.raw", "loader.efi", "manifest.json"] {
        std::fs::copy(output(at, ending), uki.with_extension(ending))
            .unwrap_or_else(|why| panic!("the {ending}: {why}"));
    }
    let mut system = std::fs::read(output(at, "root.raw")).expect("the system");
    spoiled(&mut system);
    std::fs::write(uki.with_extension("root.raw"), &system).expect("the spoiled system");
    let disk = at.join("spoiled.qcow2");
    around(&disk, &fitted, b"", Starting::Built(&uki));
    disk
}

/// Two builds of one machine in `at`, by one project's keys -- the first's,
/// in `first/keys`, whose db key the firmware enrols: the first on a disk,
/// its system in slot A; the second released into the directory the test
/// serves at the project's update address, and served as `served` says.
pub(crate) fn updated(at: &Path, served: Update) -> Updated {
    let (first, second) = (at.join("first"), at.join("second"));
    let [earlier, later] = versions();
    let (fitted, before) = version_built(&first, "", (true, &earlier));
    the_keys_of(&first, &second);
    let (_, after) = version_built(&second, AFTER, (true, &later));
    assert_eq!(
        (&before, &after),
        (&earlier, &later),
        "the versions asked for"
    );
    let disk = at.join("disk.qcow2");
    around(&disk, &fitted, b"", Starting::Built(&output(&first, "efi")));

    let published = at.join("published");
    let machine = second.join("flipped.atomos.yaml");
    let (image, keys) = (output(&second, "efi"), second.join("keys"));
    let said = atomos_typed(
        &[
            "release".as_ref(),
            machine.as_os_str(),
            "--image".as_ref(),
            image.as_os_str(),
            "--to".as_ref(),
            published.as_os_str(),
            "--keys".as_ref(),
            keys.as_os_str(),
        ],
        &[PASSPHRASE],
    );
    assert!(said.contains("Released flipped"), "{said}");
    let system_at = published.join(format!("flipped/{after}.root.raw"));
    if served != Update::AsReleased {
        let mut system = std::fs::read(&system_at).expect("the released system");
        for byte in &mut system {
            *byte ^= 0xff;
        }
        std::fs::write(&system_at, &system).expect("the system spoiled");
    }
    if served == Update::SignedSpoiled {
        let manifest_at = published.join("flipped/manifest");
        let signed = atomos_update::manifest::read(&std::fs::read(&manifest_at).expect("it"))
            .expect("the released manifest");
        let mut manifest = signed.manifest;
        let system = std::fs::read(&system_at).expect("the spoiled system");
        manifest.system.sha256 = atomos_cryptography::digest::sha256(&system);
        let key = atomos_vault::administrator::PrivateKey::read(
            &std::fs::read_to_string(ADMINISTRATOR_KEY).expect("the administrator's key"),
            &secrecy::SecretBox::new(Box::from(PASSPHRASE)),
        )
        .expect("opened");
        std::fs::write(&manifest_at, manifest.signed(&key).expect("signed again"))
            .expect("the manifest signed over the spoiled system");
    }
    let world =
        atomos_engine::world::signed(std::time::SystemTime::now(), &[UPDATE_ADDRESS.to_owned()])
            .expect("the world's certificate for the update address");
    Updated {
        disk,
        served: Secure::with_identity(&published, at, &world.clock),
        before,
        after,
    }
}

/// The updater's claims held, as what the machine `said` reports -- its
/// fetcher's and its writer's confinement, and that the writer reaches no
/// manager -- and each of `claims` besides.
pub(crate) fn held_with_the_updater(said: &str, claims: &[&str]) {
    held(
        said,
        &[
            "updates:fetcher",
            "updates:writer",
            "updates:writer_unreached",
            "updates:writer_alone",
            "updates:writer_dev_read_only",
            "updates:units",
        ],
    );
    held(said, claims);
}

/// Each of `claims` held, as what the machine `said` reports.
fn held(said: &str, claims: &[&str]) {
    for claim in claims {
        assert!(
            reported(said)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} did not hold:\n{}",
            tail(said)
        );
    }
}

/// What a machine said after the last time it said `marker`: what one boot
/// said, of a machine started more than once.
pub(crate) fn after_the_last<'a>(said: &'a str, marker: &str) -> &'a str {
    said.rfind(marker).map_or("", |at| &said[at..])
}

/// A disk at `at` of `bytes` holding another system: an ESP of 1 GiB with
/// that system's boot loader on it, and its own filesystem after it, the
/// bytes of which are returned with where they start -- what an
/// installation beside it must leave as they were.
fn another_system(at: &Path, bytes: u64) -> (Vec<u8>, u64) {
    let sectors = bytes / SECTOR;
    let esp = (1u64 << 30) / SECTOR;
    let theirs_at = FIRST + esp;
    let theirs: Vec<u8> = (0..(64u64 << 20))
        .map(|n| u8::try_from((n % 251) ^ (n >> 20)).expect("a byte"))
        .collect();
    let file = std::fs::File::create(at).expect("a disk");
    file.set_len(bytes).expect("its size");
    let table = gpt::write(&Table {
        guid: Guid::from_bytes(*b"another system's"),
        sectors,
        partitions: vec![
            Partition {
                kind: Kind::EfiSystem,
                guid: Guid::from_bytes(*b"their EFI System"),
                first: FIRST,
                sectors: esp,
                name: "EFI system partition".to_owned(),
            },
            Partition {
                kind: Kind::LinuxData,
                guid: Guid::from_bytes(*b"their filesystem"),
                first: theirs_at,
                sectors: theirs.len() as u64 / SECTOR,
                name: "their root".to_owned(),
            },
        ],
    })
    .expect("a table");
    file.write_all_at(&table.front, 0).expect("written");
    file.write_all_at(&table.back, (sectors - 33) * SECTOR)
        .expect("written");
    let loader = atomos_image::fat::File {
        path: "EFI/BOOT/BOOTX64.EFI",
        contents: b"MZ, the other system's boot loader",
    };
    let volume =
        atomos_image::fat::write(&[loader], u32::try_from(esp).expect("small")).expect("their ESP");
    for piece in &volume.pieces {
        file.write_all_at(&piece.bytes, FIRST * SECTOR + piece.at)
            .expect("written");
    }
    file.write_all_at(&theirs, theirs_at * SECTOR)
        .expect("written");
    (theirs, theirs_at * SECTOR)
}

/// `atomos install --beside` of [`BESIDE`] in `at`, onto a disk of 24 GiB
/// holding [`another_system`]: the disk, the keys the install signed it
/// with, and that system's partition's bytes with where they start.
pub(crate) fn installed_beside_another_system(at: &Path) -> (PathBuf, PathBuf, Vec<u8>, u64) {
    let project = changed_in_its_project(&at.join("beside"), BESIDE, |fixture| fixture);
    every_machine_keyed(&at.join("beside"));
    let settings = at.join("settings.yaml");
    std::fs::write(&settings, "hostname: beside\n").expect("the settings");
    shared_with_every_test(&at.join("cache"));
    let disk = at.join("disk.raw");
    let (theirs, theirs_at) = another_system(&disk, 24 << 30);
    let mut arguments: Vec<&std::ffi::OsStr> = vec![
        "--yes".as_ref(),
        "install".as_ref(),
        project.as_os_str(),
        "--settings".as_ref(),
        settings.as_os_str(),
        "--beside".as_ref(),
        disk.as_os_str(),
    ];
    let cache = at.join("cache");
    arguments.extend(["--cache".as_ref(), cache.as_os_str()]);
    let programs: Vec<(String, PathBuf)> = ["init", "keyring", "dyndns"]
        .iter()
        .map(|program| {
            (
                format!("--{program}"),
                shipped(&format!("atomos-{program}")),
            )
        })
        .collect();
    for (flag, program) in &programs {
        arguments.extend([flag.as_ref(), program.as_os_str()]);
    }
    let said = atomos_typed(&arguments, &[]);
    assert!(said.contains("Installed"), "{said}");
    let machine = project
        .file_name()
        .and_then(|file| file.to_str())
        .and_then(|file| file.strip_suffix(".atomos.yaml"))
        .expect("a machine's file");
    let keys = machine_keys(&at.join("beside"), machine);
    (disk, keys, theirs, theirs_at)
}

/// The bytes of `disk` at `at`, as many as `like` holds.
pub(crate) fn read_at(disk: &Path, at: u64, like: &[u8]) -> Vec<u8> {
    let mut read = vec![0; like.len()];
    std::fs::File::open(disk)
        .and_then(|file| file.read_exact_at(&mut read, at))
        .expect("read");
    read
}

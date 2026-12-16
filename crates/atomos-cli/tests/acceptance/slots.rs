// SPDX-License-Identifier: Apache-2.0

//! The two slots of a machine on a disk, stage 3 (decisions 0061 and 0067):
//! a system in its slot with bits of it flipped; an update the machine
//! fetches from its project's update address and writes into the other
//! slot, the version it brings started and marked good -- or, where it never
//! starts, the version before started again, and where it was changed after
//! it was signed, nothing written at all -- and a machine installed beside
//! another system, whose partitions stay as they were; a release of a day
//! before the minimum version the machine's TPM holds, refused though it is
//! newer than the version that runs; and an older UKI renamed on the ESP to
//! a newer version's name with its own manifest, refused for the version
//! its manifest is signed for, and with its manifest deleted, refused once
//! a proven version anchored the minimum, and started uncounted under a
//! name systemd-boot does not count beside the newer version's own UKI and
//! manifest, named no version (decision 0078).
//!
//! What a test boots is built here: two builds of one machine of a project
//! that takes its updates from an address, its administrator the acceptance
//! tests' own, each build writing the manifest that proves its version
//! beside its UKI. The first is on a disk with its system in slot A and that
//! manifest beside its UKI -- signed again for the UKI the test's daemon was
//! fitted into; the second
//! is released (`atomos release`) into a directory the test serves over
//! HTTPS, under a certificate of the test world's, at an address QEMU's
//! network forwards to it. The test images alone trust the world's
//! authority, and ask at once (`atomos_engine::deliver::tested_taking_updates`).

use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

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
        self.started_failing(at, &[])
    }

    /// [`Updated::started`], its daemon told that `failing` fail where it
    /// boots -- claims a TPM the test gave a state of its own breaks.
    pub(crate) fn started_failing(&self, at: &Path, failing: &[&str]) -> Machine {
        let netdev = self.netdev();
        let card = Card {
            mac: "52:54:00:00:06:01",
            netdev: &netdev,
            slot: Some(0x10),
        };
        Machine::boot_disk_wired(
            &enrolled_firmware(&at.join("first/keys"), at),
            Disk::of(&self.disk).failing(failing),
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

    /// What `machine` -- of [`below_the_minimum`] -- said once its boot was
    /// reported: the release of yesterday refused for the TPM's minimum,
    /// nothing fetched, nothing restarted, and the version that runs, built
    /// two days before the minimum, said to be below it, a unit failed.
    pub(crate) fn refused_below_the_minimum(&self, machine: &Machine) -> String {
        let refused = plain(&machine.until(
            &["the day of the minimum version"],
            Timeout::Scenario.duration(),
        ));
        assert!(
            refused.contains(&format!("the manifest brings {}, built before", self.after)),
            "{}",
            tail(&refused)
        );
        // A scenario's time: the claim of the minimum waits five and a half
        // minutes for a count this machine's version never reaches.
        let said = plain(&machine.waiting_for(Timeout::Scenario.duration(), |said| {
            plain(said).contains("TESTD summary")
        }));
        assert!(
            said.contains(&format!(
                "{} runs, and this machine's TPM holds a minimum version of",
                self.before
            )),
            "{}",
            tail(&said)
        );
        assert_eq!(said.matches("atomos-init: the version is").count(), 1);
        assert_eq!(self.systems_fetched(), 0, "fetched below the minimum");
        said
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
    if update {
        built_proven(at, &version);
    }
    (fitted, version)
}

/// That the build in `at`, of `version`, wrote beside its UKI the manifest
/// that proves it, signed by the acceptance tests' administrator: what an
/// installation copies onto every disk (decision 0078).
fn built_proven(at: &Path, version: &str) {
    let proof = std::fs::read(output(at, "update-manifest")).expect("the build's manifest");
    let uki = std::fs::read(output(at, "efi")).expect("the UKI");
    let tester = atomos_vault::administrator::Administrator {
        name: "tester".to_owned(),
        key: administrator_key().public().expect("public"),
        created: atomos_vault::administrator::Day::at(0),
        expires: atomos_vault::administrator::Day::of(std::time::SystemTime::now()).days_later(365),
    };
    let signer = atomos_update::proof::proves(
        &proof,
        (version, &output(at, "update-manifest")),
        (&output(at, "efi"), &uki),
        &atomos_update::verifier::Ed25519 {
            administrators: &[tester],
        },
        SIGNED_FOR,
    )
    .unwrap_or_else(|why| panic!("{}", atomos_journal::said(&why)));
    assert_eq!(signer, "tester");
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
    updated_from(at, served, &versions()[0])
}

/// [`updated`], the version on the disk `earlier`: a build of that moment,
/// its proof signed today.
fn updated_from(at: &Path, served: Update, earlier: &str) -> Updated {
    let (first, second) = (at.join("first"), at.join("second"));
    let [_, later] = versions();
    let (fitted, before) = version_built(&first, "", (true, earlier));
    the_keys_of(&first, &second);
    let (tested, after) = version_built(&second, AFTER, (true, &later));
    assert_eq!(
        (before.as_str(), after.as_str()),
        (earlier, later.as_str()),
        "the versions asked for"
    );
    let disk = laid(at, &first, (&fitted, &before));
    let published = released(at, &second, &after);
    served_tested(&published, &after, &tested);
    let system_at = published.join(format!("flipped/{after}.root.raw"));
    if served != Update::AsReleased {
        let mut system = std::fs::read(&system_at).expect("the released system");
        for byte in &mut system {
            *byte ^= 0xff;
        }
        std::fs::write(&system_at, &system).expect("the system spoiled");
    }
    if served == Update::SignedSpoiled {
        let system = std::fs::read(&system_at).expect("the spoiled system");
        signed_again(&published, |manifest| {
            manifest.system.sha256 = atomos_cryptography::digest::sha256(&system);
        });
    }
    Updated {
        disk,
        served: served_from(&published, at),
        before,
        after,
    }
}

/// The build of `second`, its version `after`, released into `at`'s
/// `published` by the administrator: the directory the test serves.
fn released(at: &Path, second: &Path, after: &str) -> PathBuf {
    let published = at.join("published");
    let machine = second.join("flipped.atomos.yaml");
    let (image, keys) = (output(second, "efi"), second.join("keys"));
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
    assert!(
        published.join(format!("flipped/{after}.root.raw")).exists(),
        "{said}"
    );
    published
}

/// The release in `published` of `version` made to serve the UKI a test
/// boots, `tested` -- the build's own with the claims' daemon in it
/// (`atomos_engine::deliver::tested_taking_updates`), as the first version's
/// on the disk is -- and its manifest signed again over it by the
/// administrator: the version the update brings answers its claims once it
/// starts, as the one before did. `atomos release` releases the build's
/// own, which carries no daemon.
fn served_tested(published: &Path, version: &str, tested: &[u8]) {
    std::fs::write(published.join(format!("flipped/{version}.efi")), tested)
        .expect("the tested UKI released");
    signed_again(published, |manifest| {
        manifest.uki.bytes = tested.len() as u64;
        manifest.uki.sha256 = atomos_cryptography::digest::sha256(tested);
    });
}

/// The manifest released in `published`, `changed`, and signed again with
/// the acceptance tests' administrator's key.
fn signed_again(published: &Path, changed: impl FnOnce(&mut atomos_update::manifest::Manifest)) {
    let manifest_at = published.join("flipped/manifest");
    let signed = atomos_update::manifest::read(&std::fs::read(&manifest_at).expect("it"))
        .expect("the released manifest");
    let mut manifest = signed.manifest;
    changed(&mut manifest);
    std::fs::write(
        &manifest_at,
        manifest.signed(&administrator_key()).expect("signed again"),
    )
    .expect("the manifest signed again");
}

/// The acceptance tests' administrator's key, opened.
fn administrator_key() -> atomos_vault::administrator::PrivateKey {
    atomos_vault::administrator::PrivateKey::read(
        &std::fs::read_to_string(ADMINISTRATOR_KEY).expect("the administrator's key"),
        &secrecy::SecretBox::new(Box::from(PASSPHRASE)),
    )
    .expect("opened")
}

/// The project [`SLOTTED`] is the machine of, and the machine, as the
/// fixture's project names them: what a manifest is signed for.
const SIGNED_FOR: (&str, &str) = ("flipped", "flipped");

/// The manifest the acceptance tests' administrator signs for `version` of
/// the build in `at`, whose UKI as the machine starts it is `fitted` -- as
/// the build signs one for the UKI it built, which a test's daemon was
/// fitted into since: what proves the version a UKI is, beside it on the
/// ESP (decision 0078).
fn signed_for(at: &Path, version: &str, fitted: &[u8]) -> String {
    use atomos_update::manifest::Held;
    let held_of = |ending: &str| {
        let mut file = std::fs::File::open(output(at, ending)).expect("the part");
        let mut hasher = atomos_cryptography::digest::Sha256::new();
        let bytes = std::io::copy(&mut file, &mut hasher).expect("read");
        Held {
            bytes,
            sha256: hasher.finish(),
        }
    };
    let record: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(output(at, "manifest.json")).expect("the record"),
    )
    .expect("a record");
    let root_hash = record["image"]["root_hash"]
        .as_str()
        .and_then(|hash| hex::decode(hash).ok()?.try_into().ok())
        .expect("the record names the root hash");
    let manifest = atomos_update::proof::of_a_build(
        SIGNED_FOR,
        version,
        root_hash,
        [
            held_of("root.raw"),
            held_of("root-verity.raw"),
            Held {
                bytes: fitted.len() as u64,
                sha256: atomos_cryptography::digest::sha256(fitted),
            },
        ],
        atomos_vault::administrator::Day::of(std::time::SystemTime::now()),
    );
    manifest.signed(&administrator_key()).expect("signed")
}

/// `published` served at the update address, under the world's certificate
/// for it, from `at`.
fn served_from(published: &Path, at: &Path) -> Secure {
    let world =
        atomos_engine::world::signed(std::time::SystemTime::now(), &[UPDATE_ADDRESS.to_owned()])
            .expect("the world's certificate for the update address");
    Secure::with_identity(published, at, &world.clock)
}

/// The version of noon on the day `days` before the one `version` was
/// built on.
fn days_before(version: &str, days: i64) -> String {
    let day = atomos_update::floor::day_of(version)
        .unwrap_or_else(|| panic!("{version} is of a day"))
        .days_later(-days);
    format!("{}T1200Z", day.to_string().replace('-', ""))
}

/// What `machine` -- of [`updated`], its update [`Update::SignedSpoiled`] --
/// said once it fell back: each of three starts of the update failed, and
/// PID 1 started the machine again itself after a minute, the rescue shell
/// a test image asks for not started on trial; then the version before,
/// kept and marked good, the update never written again.
pub(crate) fn fell_back_after_three_tries(update: &Updated, machine: &Machine) {
    let stopped = "This version is on trial: the machine starts again in a minute";
    for tries in 1..=3 {
        let said = plain(&machine.waiting_for(Timeout::Scenario.duration(), |said| {
            let said = plain(said);
            said.matches(stopped).count() >= tries
                && after_the_last(&said, stopped).contains("reboot: Restarting system")
        }));
        let shelled = said.contains("starting the rescue shell");
        assert!(said.contains("is corrupted") && !shelled, "{}", tail(&said));
    }
    let said = machine.waiting_for(Timeout::Boot.duration(), |said| {
        after_the_last(&plain(said), stopped).contains("TESTD summary")
    });
    let booted = after_the_last(&plain(&said), stopped).to_owned();
    assert!(
        booted.contains(&format!("atomos-init: the version is {}", update.before)),
        "the version before did not start again:\n{}",
        tail(&booted)
    );
    held(&booted, &["updates:blessed"]);
    assert_eq!(update.systems_fetched(), 1, "written again after its tries");
}

/// QA's gap, as decision 0078 closes it (M9.19): a machine of `at` whose
/// TPM's minimum, in `at`'s `tpm`, was raised to today before it starts --
/// as a version marked good today raised it -- and which runs a version two
/// days older, its manifest beside it, as an older UKI put back on the ESP
/// is; and
/// served, a release of yesterday, an administrator's own: newer than the
/// version that runs, and older than the minimum.
pub(crate) fn below_the_minimum(at: &Path) -> Updated {
    let second = at.join("second");
    let [_, today] = versions();
    let (yesterday, lowered) = (days_before(&today, 1), days_before(&today, 2));
    let disk = on_a_disk_as(at, &lowered);
    let (_, after) = version_built(&second, AFTER, (true, &yesterday));
    assert_eq!(after, yesterday, "the version asked for");
    minimum_kept(at, &today);
    let published = released(at, &second, &after);
    Updated {
        disk,
        served: served_from(&published, at),
        before: lowered,
        after,
    }
}

/// A machine of `at` built as the version `version` -- an older release --
/// on a disk ([`laid`]); the second build's keys the first's. The disk.
fn on_a_disk_as(at: &Path, version: &str) -> PathBuf {
    let (first, second) = (at.join("first"), at.join("second"));
    let (fitted, built) = version_built(&first, "", (true, version));
    assert_eq!(built, version, "the version asked for");
    the_keys_of(&first, &second);
    laid(at, &first, (&fitted, version))
}

/// The disk of `at` the build in `first` is started from, its UKI `fitted`
/// -- the build's, the test's daemon fitted in -- of `version`, its system
/// in slot A, and beside the UKI on the ESP the manifest that proves its
/// version, signed for that UKI, as every disk a build lays carries one
/// (decision 0078). The disk.
fn laid(at: &Path, first: &Path, (fitted, version): (&[u8], &str)) -> PathBuf {
    let disk = at.join("disk.qcow2");
    around(&disk, fitted, b"", Starting::Built(&output(first, "efi")));
    let kept = at.join("kept.manifest");
    std::fs::write(&kept, signed_for(first, version, fitted)).expect("the manifest");
    on_the_esp(
        &disk,
        &[(
            "/usr/bin/mcopy",
            vec![
                kept.display().to_string(),
                format!("::/{}", atomos_image::disk::boot_manifest(version)),
            ],
        )],
    );
    std::fs::remove_file(&kept).expect("the copy removed");
    disk
}

/// A machine of `at` on trial below its TPM's minimum (decision 0078): built
/// as a version of two days before, its TPM's minimum today's, its UKI on
/// the ESP with three tries -- as an older image put in place to be started
/// on trial is -- started, on QEMU's network alone, its daemon told the
/// claims the trial breaks. The machine, and the version it is.
pub(crate) fn on_trial_below_the_minimum(at: &Path) -> (Machine, String) {
    let [_, today] = versions();
    let lowered = days_before(&today, 2);
    let machine = started_on_trial(at, &lowered, &[(&lowered, "+3")], Beside::RenamedWithIt);
    (machine, lowered)
}

/// [`on_trial_below_the_minimum`], and the version before it on the ESP
/// as the writer leaves it, ranked below with its one fallback boot to
/// count, `+1` -- named for a version of three days before, the same UKI's
/// copy with no manifest beside it: the one below the minimum, the other
/// proven by nothing on trial, so that the check fails on each. The
/// machine, the version on trial and the name of the version before.
fn on_trial_below_the_minimum_and_the_version_before(at: &Path) -> (Machine, [String; 2]) {
    let [_, today] = versions();
    let (lowered, before) = (days_before(&today, 2), days_before(&today, 3));
    let machine = started_on_trial(
        at,
        &lowered,
        &[(&lowered, "+3"), (&before, "+1")],
        Beside::RenamedWithIt,
    );
    (machine, [lowered, before])
}

/// What the TPM of a machine of [`below_the_last_proven`] holds beside its
/// counter, ahead of the clock (decision 0094).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Recorded {
    /// Today's version, the last proven and marked good, as the unit that
    /// raises the minimum records it on a start of atomos's: under the
    /// Secure Boot state that start measured ([`recorded_by_a_start`]).
    Today,
    /// Nothing: the record taken away beside the counted counter, by a
    /// system that holds the owner's empty authorization.
    TakenAway,
    /// Nothing, and no counter of atomos's: both taken away and another
    /// counter pumped ahead, by a system that holds the owner's empty
    /// authorization -- so that the start defines the counter again, ahead
    /// of the clock, as the first start of a machine does on a TPM whose
    /// counters ran ahead: where that start once made the record as none,
    /// and none let any version pass (decision 0094).
    TakenAwayWithTheCounter,
    /// An index of the record's attributes, written under another Secure
    /// Boot state than the machine's: by the host, which measured none --
    /// as another system the firmware starts writes one.
    ElsewhereWritten,
}

/// How the version below the record is started: on trial, as the writer
/// puts a version in place, or chosen from the boot menu, uncounted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Chosen {
    /// Its UKI named with three tries.
    OnTrial,
    /// Its UKI named as built, counting nothing: what a start chosen by
    /// hand from the boot menu is.
    FromTheMenu,
}

/// The rollback the record exists for (decision 0094): a machine of `at`
/// built as a version of two days before -- a release as old, its
/// signatures valid -- started as `chosen` says, whose TPM's counter ran
/// thirty-one days ahead of the clock, as the residual risk of decision
/// 0078 leaves it, so that the minimum is not enforced; beside it the record
/// as `recorded` says. Started on QEMU's network alone, its daemon told the
/// claims the start breaks. The machine, and the version it is.
pub(crate) fn below_the_last_proven(
    at: &Path,
    (recorded, chosen): (Recorded, Chosen),
) -> (Machine, String) {
    let [_, today] = versions();
    let lowered = days_before(&today, 2);
    let ahead = days_before(&today, -31);
    let named: &[(&str, &str)] = match chosen {
        Chosen::OnTrial => &[(&lowered, "+3")],
        Chosen::FromTheMenu => &[(&lowered, "")],
    };
    let machine =
        started_on_trial_held(
            at,
            (&lowered, named, Beside::RenamedWithIt),
            || match recorded {
                Recorded::Today => {
                    recorded_by_a_start(at, &today);
                    minimum_kept(at, &ahead);
                }
                Recorded::TakenAway => {
                    minimum_kept(at, &ahead);
                    record_written_elsewhere(at, &lowered);
                    record_taken_away(at);
                }
                Recorded::TakenAwayWithTheCounter => counter_ran_ahead(at, &ahead),
                Recorded::ElsewhereWritten => {
                    minimum_kept(at, &ahead);
                    record_written_elsewhere(at, &lowered);
                }
            },
        );
    (machine, lowered)
}

/// What `machine` -- [`below_the_last_proven`] on trial, of the version
/// `lowered` -- said on trial and on the start after it: the minimum ahead
/// of the clock not enforced, and the version held in its place to the
/// record -- below today's version recorded, or closed where the record was
/// taken away or written under another Secure Boot state -- never marked
/// good, and started again at once.
pub(crate) fn fell_back_below_the_last_proven(
    machine: &Machine,
    (lowered, recorded): (&str, Recorded),
) -> String {
    let started = format!("atomos-init: the version is {lowered}");
    let two_boots = Timeout::Boot.duration() * 2;
    let said =
        plain(&machine.waiting_for(two_boots, |said| plain(said).matches(&started).count() >= 2));
    let first = &said[..said.rfind(&started).unwrap_or(said.len())];
    assert!(
        first.contains(held_below(recorded)) && first.contains("One on trial falls back"),
        "{}",
        tail(first)
    );
    assert!(
        first.contains("reboot: Restarting system")
            && !reported(first)
                .iter()
                .any(|line| line.starts_with("TESTD ok updates:blessed ")),
        "marked good below the last version proven:\n{}",
        tail(first)
    );
    said
}

/// What the check of the boot's assessment says of a version below what
/// `recorded` leaves: below the record of today's version -- the record
/// held first, whatever the minimum -- or, ahead of the clock, with no
/// record to hold it to, for the cause the TPM gave.
fn held_below(recorded: Recorded) -> &'static str {
    match recorded {
        Recorded::Today => {
            "as the day of the last version a manifest proved and this machine marked good"
        }
        Recorded::TakenAway | Recorded::TakenAwayWithTheCounter => {
            "the TPM holds none at its index: no version was marked good on this TPM yet"
        }
        Recorded::ElsewhereWritten => {
            "the index there was written under another Secure Boot state than this start's"
        }
    }
}

/// What `machine` -- [`below_the_last_proven`] chosen from the boot menu,
/// of the version `lowered`, today's version recorded -- said once its
/// boot was reported, and what its TPM holds once it is shut down: the
/// start below the record said at the critical priority and not started
/// again -- nothing falls back from a start chosen by hand (decision 0078)
/// -- no minimum raised and nothing recorded, and the record still today's
/// version's day.
pub(crate) fn said_below_the_last_proven(mut machine: Machine, at: &Path, lowered: &str) -> String {
    let [_, today] = versions();
    let started = format!("atomos-init: the version is {lowered}");
    let said = plain(&machine.waiting_for(Timeout::Scenario.duration(), |said| {
        after_the_last(&plain(said), &started).contains("TESTD summary")
    }));
    let booted = after_the_last(&said, &started);
    assert!(
        booted.contains(held_below(Recorded::Today))
            && booted.contains("started by hand from the boot menu is said so"),
        "{}",
        tail(booted)
    );
    assert_eq!(
        said.matches(&started).count(),
        1,
        "started again:\n{}",
        tail(&said)
    );
    let raise = atomos_config::schema::update::RAISE;
    assert!(
        booted.contains(&format!("Dependency failed for {raise}"))
            && !booted.contains(&format!("Finished {raise}"))
            && !booted.contains("is recorded as the last version proven"),
        "raised from a start below the record:\n{}",
        tail(booted)
    );
    machine
        .power_off(Timeout::Boot.duration())
        .expect("the machine shut down");
    let day = atomos_update::floor::day_of(&today).expect("a day");
    assert_eq!(
        record_in(at),
        Some(
            atomos_image::floor::proven::written(atomos_image::floor::count(day.number())).to_vec()
        ),
        "the record moved"
    );
    said
}

/// The breaker of the name nothing signs (decision 0078): a machine of `at`
/// on trial, built as a version of two days before -- an older release, its
/// signatures valid -- whose UKI was renamed on the ESP to today's version,
/// newer than the TPM's minimum, with three tries, and the manifest signed
/// for it renamed with it, as an older image put in place under a newer
/// name to be started on trial is; started as [`on_trial_below_the_minimum`]
/// is. The machine, the version its manifest is signed for and the name it
/// was given.
pub(crate) fn on_trial_renamed_newer(at: &Path) -> (Machine, [String; 2]) {
    let [_, today] = versions();
    let lowered = days_before(&today, 2);
    let machine = started_on_trial(at, &lowered, &[(&today, "+3")], Beside::RenamedWithIt);
    (machine, [lowered, today])
}

/// The breaker of the manifest taken away (decision 0078): a machine of
/// `at` on trial, built as a version of two days before, whose UKI was
/// renamed on the ESP to today's version, newer than the TPM's minimum,
/// with three tries -- and the manifest signed for it deleted rather than
/// renamed with it, so that no manifest names the UKI another version than
/// its name; started as [`on_trial_below_the_minimum`] is, its TPM's
/// minimum anchored by a proven version's day. The machine and the name the
/// UKI was given.
pub(crate) fn on_trial_renamed_newer_without_its_manifest(at: &Path) -> (Machine, String) {
    let [_, today] = versions();
    let lowered = days_before(&today, 2);
    let machine = started_on_trial(at, &lowered, &[(&today, "+3")], Beside::TakenAway);
    (machine, today)
}

/// Review 3's breaker of the name a check reads past (decision 0078): a
/// machine of `at`, built as a version of two days before, its TPM's
/// minimum today's -- anchored -- whose ESP holds today's version as a
/// newer release lays it, `atomos_<today>.efi` beside the manifest signed
/// for it, naming its own system; and the older UKI written as
/// `atomos_<today>+x.efi`, a suffix systemd-boot does not count, made
/// `loader.conf`'s `default`: started uncounted, its entry named for
/// today's version. The genuine UKI here is a copy of the older one, its
/// manifest signed for another root hash, as a newer build's names its
/// own. Started on QEMU's network alone. The machine, and the name
/// today's version is given.
pub(crate) fn uncounted_under_an_irregular_name(at: &Path) -> (Machine, String) {
    let [_, today] = versions();
    let lowered = days_before(&today, 2);
    let first = at.join("first");
    let disk = on_a_disk_as(at, &lowered);
    let read = |file: &str| std::fs::read(output(&first, file)).expect("the build's output");
    let genuine = read("efi");
    let signed = atomos_update::manifest::read(signed_for(&first, &today, &genuine).as_bytes())
        .expect("the manifest");
    let mut manifest = signed.manifest;
    manifest.root_hash[0] ^= 0xff;
    let kept = at.join("today.manifest");
    std::fs::write(
        &kept,
        manifest.signed(&administrator_key()).expect("signed"),
    )
    .expect("the manifest");
    let conf = at.join("loader.conf");
    std::fs::write(&conf, "default atomos_*+x.efi\n").expect("loader.conf");
    let linux = |name: &str| format!("::/{}/{name}", atomos_image::disk::BOOT_IMAGES);
    on_the_esp(
        &disk,
        &[
            (
                "/usr/bin/mren",
                vec![
                    format!("::/{}", atomos_image::disk::boot_image(&lowered)),
                    linux(&format!("atomos_{today}+x.efi")),
                ],
            ),
            (
                "/usr/bin/mcopy",
                vec![
                    linux(&format!("atomos_{today}+x.efi")),
                    format!("::/{}", atomos_image::disk::boot_image(&today)),
                ],
            ),
            (
                "/usr/bin/mcopy",
                vec![
                    kept.display().to_string(),
                    format!("::/{}", atomos_image::disk::boot_manifest(&today)),
                ],
            ),
            ("/usr/bin/mmd", vec!["::/loader".to_owned()]),
            (
                "/usr/bin/mcopy",
                vec![
                    conf.display().to_string(),
                    "::/loader/loader.conf".to_owned(),
                ],
            ),
        ],
    );
    for copied in [&kept, &conf] {
        std::fs::remove_file(copied).expect("the copy removed");
    }
    minimum_kept(at, &today);
    let card = Card {
        mac: "52:54:00:00:06:01",
        netdev: "user,ipv6=off",
        slot: Some(0x10),
    };
    let failing = [
        "updates:floor",
        "updates:recorded",
        "updates:blessed",
        "updates:slot",
    ];
    let machine = Machine::boot_disk_wired(
        &enrolled_firmware(&first.join("keys"), at),
        Disk::of(&disk).failing(&failing),
        at,
        MEMORY,
        &[card],
    );
    (machine, today)
}

/// What `machine` -- [`uncounted_under_an_irregular_name`], its entry named
/// for `named` -- said once its boot was reported: `atomos-init` taking no
/// version from the entry systemd-boot started, the check of the boot's
/// assessment failing for a version it cannot name, nothing raised, and
/// the machine started once.
pub(crate) fn refused_under_an_irregular_name(machine: &Machine, named: &str) -> String {
    let said = plain(&machine.waiting_for(Timeout::Scenario.duration(), |said| {
        plain(said).contains("TESTD summary")
    }));
    // In whichever case systemd-boot gives the entry's name.
    let lower = said.to_ascii_lowercase();
    for told in [
        format!(
            "systemd-boot started the entry \"atomos_{}+x.efi\", which begins as a version's \
             uki's name and is not one",
            named.to_ascii_lowercase()
        ),
        "/etc/os-release says no image_version".to_owned(),
    ] {
        assert!(lower.contains(&told), "{told}:\n{}", tail(&said));
    }
    assert!(
        !said.contains("atomos-init: the version is"),
        "a version taken from the entry:\n{}",
        tail(&said)
    );
    assert!(
        !said.contains("is marked good: the minimum version this machine's TPM holds is raised"),
        "raised:\n{}",
        tail(&said)
    );
    assert!(
        !reported(&said)
            .iter()
            .any(|line| line.starts_with("TESTD ok updates:floor ")),
        "the minimum's check held:\n{}",
        tail(&said)
    );
    assert!(
        !said.contains("reboot: Restarting system"),
        "{}",
        tail(&said)
    );
    said
}

/// What becomes of the manifest beside a UKI renamed to another version's
/// name on the ESP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Beside {
    /// Renamed with it, as an older UKI put back under a newer name keeps
    /// its own.
    RenamedWithIt,
    /// Deleted, so that nothing beside the UKI names another version.
    TakenAway,
}

/// A machine of `at` built as the version `built`, its UKI then named on
/// the ESP as `named` says, its manifest as `beside` says ([`counted`]),
/// its TPM's minimum today's, started on QEMU's network alone, its daemon
/// told the claims a trial below the minimum breaks.
fn started_on_trial(at: &Path, built: &str, named: &[(&str, &str)], beside: Beside) -> Machine {
    let [_, today] = versions();
    started_on_trial_held(at, (built, named, beside), || minimum_kept(at, &today))
}

/// [`started_on_trial`], its TPM given what `held` gives it in place of
/// today's minimum.
fn started_on_trial_held(
    at: &Path,
    (built, named, beside): (&str, &[(&str, &str)], Beside),
    held: impl FnOnce(),
) -> Machine {
    let disk = on_a_disk_as(at, built);
    counted(&disk, built, named, beside);
    held();
    let card = Card {
        mac: "52:54:00:00:06:01",
        netdev: "user,ipv6=off",
        slot: Some(0x10),
    };
    let failing = [
        "updates:floor",
        "updates:recorded",
        "updates:blessed",
        "updates:slot",
    ];
    Machine::boot_disk_wired(
        &enrolled_firmware(&at.join("first/keys"), at),
        Disk::of(&disk).failing(&failing),
        at,
        MEMORY,
        &[card],
    )
}

/// The UKI of `version` on `disk`'s ESP -- the test's, with its parts --
/// named as one systemd-boot counts the starts of, each of `named` a
/// version and its count, `+3` or `+1`, as `atomos-update` names a version
/// it wrote and the one it ranked below -- or none, as built, the start
/// counted by nothing: the first by renaming it, where its name changes --
/// and,
/// where it is another version's name, the manifest beside it renamed with
/// it or deleted, as `beside` says -- each after by a copy of it, with no
/// manifest. Renamed in place, as the
/// writer renames the running UKI: atomos's FAT writer dates every entry,
/// as the firmware's driver asks of one systemd-boot renames to count a
/// try. A slot keeps the version's own name: a partition's carries no
/// count.
fn counted(disk: &Path, version: &str, named: &[(&str, &str)], beside: Beside) {
    let image = |(version, count): (&str, &str)| {
        format!(
            "::/{}/atomos_{version}{count}.efi",
            atomos_image::disk::BOOT_IMAGES
        )
    };
    let (first, copies) = named.split_first().expect("a name at least");
    let mut steps = Vec::new();
    if *first != (version, "") {
        steps.push((
            "/usr/bin/mren",
            vec![
                format!("::/{}", atomos_image::disk::boot_image(version)),
                image(*first),
            ],
        ));
    }
    let manifest = format!("::/{}", atomos_image::disk::boot_manifest(version));
    match beside {
        Beside::RenamedWithIt if first.0 != version => steps.push((
            "/usr/bin/mren",
            vec![
                manifest,
                format!("::/{}", atomos_image::disk::boot_manifest(first.0)),
            ],
        )),
        Beside::RenamedWithIt => {}
        Beside::TakenAway => steps.push(("/usr/bin/mdel", vec![manifest])),
    }
    for copy in copies {
        steps.push(("/usr/bin/mcopy", vec![image(*first), image(*copy)]));
    }
    on_the_esp(disk, &steps);
}

/// Each of `steps` -- an mtools program and its arguments -- done inside
/// `disk`'s ESP, where the partition table says it lies; the qcow2 disk
/// read out raw for them with `qemu-img` and written back.
fn on_the_esp(disk: &Path, steps: &[(&str, Vec<String>)]) {
    use std::io::Read as _;
    let raw = disk.with_extension("raw");
    let converted = |from: &Path, (format, to): (&str, &Path)| {
        let out = std::process::Command::new("/usr/bin/qemu-img")
            .args(["convert", "-O", format])
            .args([from, to])
            .output()
            .expect("qemu-img runs");
        assert!(
            out.status.success(),
            "{} as {format}: {out:?}",
            from.display()
        );
    };
    converted(disk, ("raw", &raw));
    let mut front = vec![0; 34 * 512];
    std::fs::File::open(&raw)
        .and_then(|mut file| file.read_exact(&mut front))
        .expect("the disk's table");
    let esp = gpt::read(&front)
        .expect("a partition table")
        .held()
        .into_iter()
        .find(|partition| partition.kind == Kind::EfiSystem.guid())
        .expect("an ESP");
    let esp = format!("{}@@{}", raw.display(), esp.first * 512);
    for (tool, arguments) in steps {
        let out = std::process::Command::new(tool)
            .arg("-i")
            .arg(&esp)
            .args(arguments)
            .output()
            .expect("mtools run");
        assert!(out.status.success(), "{tool} {arguments:?}: {out:?}");
    }
    converted(&raw, ("qcow2", disk));
    std::fs::remove_file(&raw).expect("the copy removed");
}

/// What `machine` -- [`on_trial_below_the_minimum`], named `lowered` --
/// said on trial, and on the start after it: the check of the boot's
/// assessment failed for the minimum, the version never marked good, and
/// the machine started again at once, a try counted off -- two boots
/// within less than the trial window, which a boot that hangs alone waits
/// out (decision 0078).
pub(crate) fn fell_back_below_the_minimum(machine: &Machine, lowered: &str) -> String {
    let started = format!("atomos-init: the version is {lowered}");
    // The trial window, a quarter of an hour as a scenario is.
    assert_eq!(atomos_config::schema::update::TRIAL_WINDOW, "15min");
    let two_boots = Timeout::Boot.duration() * 2;
    assert!(two_boots < Timeout::Scenario.duration(), "{two_boots:?}");
    let said =
        plain(&machine.waiting_for(two_boots, |said| plain(said).matches(&started).count() >= 2));
    assert!(
        said.matches(&started).count() >= 2,
        "not started again within {two_boots:?}, less than the trial window:\n{}",
        tail(&said)
    );
    let first = &said[..said.rfind(&started).unwrap_or(said.len())];
    assert!(
        first.contains(&format!(
            "{lowered} runs, and this machine's TPM holds a minimum version of"
        )),
        "{}",
        tail(first)
    );
    assert!(
        first.contains("reboot: Restarting system"),
        "{}",
        tail(first)
    );
    assert!(
        !reported(first)
            .iter()
            .any(|line| line.starts_with("TESTD ok updates:blessed ")),
        "marked good below the minimum:\n{}",
        tail(first)
    );
    said
}

/// What `machine` -- [`on_trial_renamed_newer`], signed as `signed` and
/// named `named` -- said on trial, and on the start after it: `atomos-init`
/// telling the name it was started under, the check of the boot's
/// assessment refusing it for the manifest renamed with it, signed for
/// another version, the version never marked good, and the machine started
/// again at once, a try counted off.
pub(crate) fn fell_back_misnamed(machine: &Machine, [signed, named]: [&str; 2]) -> String {
    let started = format!("atomos-init: the version is {named}");
    let two_boots = Timeout::Boot.duration() * 2;
    let said =
        plain(&machine.waiting_for(two_boots, |said| plain(said).matches(&started).count() >= 2));
    assert!(
        said.matches(&started).count() >= 2,
        "not started again within {two_boots:?}:\n{}",
        tail(&said)
    );
    let first = &said[..said.rfind(&started).unwrap_or(said.len())];
    for told in [
        format!(
            "systemd-boot started the UKI named for {named}, and the manifest beside it is \
             signed for {signed}"
        ),
        "reboot: Restarting system".to_owned(),
    ] {
        assert!(first.contains(&told), "{told}:\n{}", tail(first));
    }
    assert!(
        !reported(first)
            .iter()
            .any(|line| line.starts_with("TESTD ok updates:blessed ")),
        "marked good under a name it was not signed as:\n{}",
        tail(first)
    );
    said
}

/// What `machine` -- [`on_trial_renamed_newer_without_its_manifest`],
/// named `named` -- said on trial, and on the start after it: the check of
/// the boot's assessment refusing it for the manifest that is not there
/// once the minimum is anchored, the version never marked good, and the
/// machine started again at once, a try counted off (decision 0078).
pub(crate) fn fell_back_unproven(machine: &Machine, named: &str) -> String {
    let started = format!("atomos-init: the version is {named}");
    let two_boots = Timeout::Boot.duration() * 2;
    let said =
        plain(&machine.waiting_for(two_boots, |said| plain(said).matches(&started).count() >= 2));
    assert!(
        said.matches(&started).count() >= 2,
        "not started again within {two_boots:?}:\n{}",
        tail(&said)
    );
    let first = &said[..said.rfind(&started).unwrap_or(said.len())];
    for told in [
        format!("no manifest an administrator signed for {named} lies beside its UKI"),
        "was raised by a version a manifest proved".to_owned(),
        "reboot: Restarting system".to_owned(),
    ] {
        assert!(first.contains(&told), "{told}:\n{}", tail(first));
    }
    assert!(
        !reported(first)
            .iter()
            .any(|line| line.starts_with("TESTD ok updates:blessed ")),
        "marked good with its manifest taken away:\n{}",
        tail(first)
    );
    said
}

/// Decision 0067, stage 3: a machine of `at` on trial, the check of the
/// boot's assessment failing on the version on trial and on the version
/// before -- the one below the TPM's minimum, the other proven by no
/// manifest on trial, as a fault of the machine's own fails both
/// ([`on_trial_below_the_minimum_and_the_version_before`]) --
/// and what it said: the version on trial
/// started three times, each start ended by the check, then the version
/// before once, its one try; and there, no version keeping a try, the
/// machine stays -- said by `atomos-init` and by the unit that would start
/// it again, at the highest priority -- and starts no more within a
/// minute after: a stable state a person is told of, never a loop of
/// restarts (decision 0067).
pub(crate) fn stayed_once_both_versions_failed(at: &Path) {
    let (machine, [lowered, before]) = on_trial_below_the_minimum_and_the_version_before(at);
    let (lowered, before) = (lowered.as_str(), before.as_str());
    // Every start says the name it was started under: the version on trial
    // three times, then the copy, named for the version before, once.
    let started = format!("atomos-init: the version is {lowered}");
    let as_before = format!("atomos-init: the version is {before}");
    let stays = "no version on the ESP has a try left";
    let said = plain(&machine.waiting_for(Timeout::Scenario.duration(), |said| {
        let said = plain(said);
        after_the_last(&said, &as_before).matches(stays).count() >= 2
    }));
    assert_eq!(said.matches(&started).count(), 3, "{}", tail(&said));
    assert_eq!(said.matches(&as_before).count(), 1, "{}", tail(&said));
    assert!(
        said[..said.find(&as_before).unwrap_or(0)].contains(&format!(
            "{lowered} runs, and this machine's TPM holds a minimum version of"
        )),
        "{}",
        tail(&said)
    );
    let last = after_the_last(&said, &as_before);
    assert!(
        last.contains(&format!(
            "no manifest an administrator signed for {before} lies beside its UKI"
        )),
        "{}",
        tail(last)
    );
    for who in [
        "atomos-init: the version is counted",
        "atomos-update: the version that runs",
    ] {
        assert!(
            last.contains(who) && last.contains(stays),
            "{who}:\n{}",
            tail(last)
        );
    }
    // Started no more: neither version again.
    let starts = |said: &str| said.matches(&started).count() + said.matches(&as_before).count();
    let after =
        plain(&machine.waiting_for(Timeout::Start.duration(), |said| starts(&plain(said)) > 4));
    let restarted = after_the_last(&after, stays);
    assert!(
        starts(&after) == 4 && !restarted.contains("reboot: Restarting system"),
        "started again with no try left:\n{}",
        tail(&after)
    );
}

/// A machine of `at` taking an update, as [`updated`] makes it, whose TPM
/// holds no counter of atomos's and an owner authorization another system
/// set: its first start cannot define the counter.
pub(crate) fn with_the_tpm_s_owner_elsewhere(at: &Path) -> Updated {
    let update = updated(at, Update::AsReleased);
    seeded(at, &[("tpm2_changeauth", &["-c", "o", "another-system-s"])]);
    update
}

/// What `machine` -- [`with_the_tpm_s_owner_elsewhere`] -- said once its
/// boot was reported: the cause named, by the unit that reads the minimum
/// and by the writer, and nothing fetched or written.
pub(crate) fn said_the_owner_is_elsewhere(update: &Updated, machine: &Machine) -> String {
    let cause = "its owner hierarchy has an authorization value";
    let said = plain(&machine.waiting_for(Timeout::Scenario.duration(), |said| {
        plain(said).matches(cause).count() >= 2
    }));
    // The counter's definition refused: the record beside it is never
    // made by that unit (decision 0094).
    assert!(
        said.contains(
            "the TPM refused to define the minimum version's counter 0x01a70001: its owner \
             hierarchy has an authorization value"
        ),
        "{}",
        tail(&said)
    );
    assert_eq!(update.systems_fetched(), 0, "written without the minimum");
    assert_eq!(said.matches("atomos-init: the version is").count(), 1);
    said
}

/// A machine of `at` taking an update, as [`updated`] makes it, whose TPM
/// had a counter of another program's counted thirty days past tomorrow and
/// taken away: its first start defines atomos's above it, ahead of the
/// clock (decision 0078, "The residual risk").
pub(crate) fn with_a_counter_ahead(at: &Path) -> Updated {
    let update = updated(at, Update::AsReleased);
    counter_ran_ahead(at, &days_before(&update.before, -31));
    update
}

/// The TPM of the machine started in `at` ([`seeded`]) given a counter of
/// another program's, counted to the day of `version` and taken away: the
/// counter atomos defines after it starts above it (decision 0078, "The
/// residual risk").
fn counter_ran_ahead(at: &Path, version: &str) {
    let ahead = atomos_update::floor::day_of(version).expect("a day");
    let other = "0x1800200";
    let attributes = format!("{:#x}", atomos_image::floor::ATTRIBUTES);
    let define = [other, "-C", "o", "-s", "8", "-a", attributes.as_str()];
    let (increment, undefine) = (["-C", other, other], [other, "-C", "o"]);
    let mut seed: Vec<(&str, &[&str])> = vec![("tpm2_nvdefine", &define)];
    for _ in 0..atomos_image::floor::count(ahead.number()) {
        seed.push(("tpm2_nvincrement", &increment));
    }
    seed.push(("tpm2_nvundefine", &undefine));
    seeded(at, &seed);
}

/// What `machine` -- [`with_a_counter_ahead`] -- said once the version its
/// update brings started: the version on the disk, with no record beside
/// the counter, admitted by the proof of its build on the day it was built
/// -- as a machine installed that day starts (decision 0094) -- and
/// recorded as the last version proven once its first start was clean, the
/// minimum said ahead of
/// the clock, the update written all the same, started and marked good --
/// of the same day as the version before it, so the record held, and
/// nothing to record again.
pub(crate) fn taken_with_the_minimum_ahead(update: &Updated, machine: &Machine) -> String {
    let started = format!("atomos-init: the version is {}", update.after);
    let said = plain(&machine.waiting_for(Timeout::Scenario.duration(), |said| {
        after_the_last(&plain(said), &started).contains("TESTD summary")
    }));
    assert!(said.contains("after tomorrow"), "{}", tail(&said));
    assert!(
        said.contains("The minimum is not enforced"),
        "{}",
        tail(&said)
    );
    // Admitted by its build's proof, with no record yet, and recorded in
    // the TPM beside the counter as the last version proven, which a
    // version is held to in the minimum's place (decision 0094).
    assert!(
        said.contains(
            "It passes as the proof of its build, which an administrator signed on the day it \
             was built, for this machine"
        ),
        "{}",
        tail(&said)
    );
    assert!(
        said.contains(&format!(
            "{} is recorded as the last version proven and marked good in this machine's TPM",
            update.before
        )),
        "{}",
        tail(&said)
    );
    assert!(
        said.contains(&format!(
            "{}, signed by tester, is written into",
            update.after
        )),
        "{}",
        tail(&said)
    );
    let booted = after_the_last(&said, &started).to_owned();
    held(
        &booted,
        &["updates:blessed", "updates:slot", "updates:recorded"],
    );
    assert_eq!(update.systems_fetched(), 1);
    booted
}

/// The TPM of the machine started in `at` -- swtpm, its state in `at`'s
/// `tpm`, as the test kit keeps it -- given `seed` before the machine first
/// starts: each a tool of `tpm2-tools` and its arguments, each to succeed.
fn seeded(at: &Path, seed: &[(&str, &[&str])]) {
    let state = at.join("tpm");
    std::fs::create_dir_all(&state).expect("the TPM's state");
    let socket = at.join("seeding.sock");
    let mut tpm = std::process::Command::new("/usr/bin/swtpm")
        .args(["socket", "--tpm2", "--flags", "not-need-init,startup-clear"])
        .arg(format!("--tpmstate=dir={}", state.display()))
        .arg(format!("--server=type=unixio,path={}", socket.display()))
        .arg(format!("--ctrl=type=unixio,path={}.ctrl", socket.display()))
        .spawn()
        .expect("swtpm starts");
    let until = std::time::Instant::now() + Timeout::Start.duration();
    while !socket.exists() {
        assert!(std::time::Instant::now() < until, "swtpm did not listen");
        std::thread::sleep(Duration::from_millis(20));
    }
    for (tool, arguments) in seed {
        let out = std::process::Command::new(tool)
            .args(*arguments)
            .env("TPM2TOOLS_TCTI", format!("swtpm:path={}", socket.display()))
            .output()
            .expect("the tool runs");
        assert!(out.status.success(), "{tool}: {out:?}");
    }
    let _ = tpm.kill();
    let _ = tpm.wait();
}

/// The TPM of the machine started in `at` ([`seeded`]), its minimum version
/// raised to the day of `version` by the commands the units run
/// (`atomos_image::floor`), before the machine first starts.
fn minimum_kept(at: &Path, version: &str) {
    use atomos_image::floor;
    let left = at.join("seeded");
    std::fs::create_dir_all(&left).expect("a directory");
    let day = atomos_update::floor::day_of(version).expect("a day");
    let at_left = left.display().to_string();
    let target = format!("echo {}", floor::count(day.number()));
    let read = floor::read_commands(&at_left, 0);
    let raise = floor::raise_commands(&at_left, &target, 0);
    seeded(at, &[("sh", &["-c", &read]), ("sh", &["-c", &raise])]);
    let public = std::fs::read_to_string(left.join(floor::PUBLIC)).expect("read");
    let count = std::fs::read(left.join(floor::COUNT)).expect("read");
    assert_eq!(
        floor::read(&public, &count).map(atomos_update::floor::day),
        Ok(day)
    );
}

/// The TPM of the machine started in `at` given the record of the last
/// version proven and marked good as only a start of atomos writes it --
/// under the Secure Boot state that start measured, which the host's
/// emulator, measuring none, never has (decision 0094): a build of
/// `version`, by the first build's keys, on a disk of its own in `at`'s
/// `recording`, started by the same firmware -- uncounted, as a machine's
/// first start is -- on QEMU's network alone, marked good, its minimum
/// raised and recorded, and shut down. The record read back on the host is
/// `version`'s day.
fn recorded_by_a_start(at: &Path, version: &str) {
    use atomos_image::floor::{count, proven};
    let recording = at.join("recording");
    let build = recording.join("first");
    the_keys_of(&at.join("first"), &build);
    let (fitted, made) = version_built(&build, "", (true, version));
    assert_eq!(made, version, "the version asked for");
    let disk = laid(&recording, &build, (&fitted, version));
    let card = Card {
        mac: "52:54:00:00:06:01",
        netdev: "user,ipv6=off",
        slot: Some(0x10),
    };
    let mut machine = Machine::boot_disk_wired(
        &enrolled_firmware(&at.join("first/keys"), at),
        Disk::of(&disk),
        at,
        MEMORY,
        &[card],
    );
    let recorded = format!(
        "{version} is recorded as the last version proven and marked good in this machine's TPM"
    );
    let said = plain(&machine.waiting_for(Timeout::Scenario.duration(), |said| {
        plain(said).contains(&recorded)
    }));
    assert!(said.contains(&recorded), "{}", tail(&said));
    machine
        .power_off(Timeout::Boot.duration())
        .expect("the recording machine shut down");
    std::fs::remove_file(&disk).expect("the recording disk removed");
    let day = atomos_update::floor::day_of(version).expect("a day");
    assert_eq!(
        record_in(at),
        Some(proven::written(count(day.number())).to_vec()),
        "the record the start wrote"
    );
}

/// The record of the last version proven of the TPM of the machine in `at`
/// ([`seeded`]) taken away, as a system that holds the owner's empty
/// authorization takes it.
fn record_taken_away(at: &Path) {
    let index = format!("{:#x}", atomos_image::floor::proven::INDEX);
    seeded(at, &[("tpm2_nvundefine", &[index.as_str(), "-C", "o"])]);
    assert_eq!(record_in(at), None, "the record taken away");
}

/// The TPM of the machine started in `at` ([`seeded`]) given a record of
/// the last version proven of the day of `version`, written by the
/// commands of the raise on the host -- whose emulator measured nothing,
/// so under another Secure Boot state than the machine's, as another
/// system the firmware starts writes one (decision 0094).
fn record_written_elsewhere(at: &Path, version: &str) {
    use atomos_image::floor::{count, proven};
    let left = at.join("seeded");
    std::fs::create_dir_all(&left).expect("a directory");
    let day = atomos_update::floor::day_of(version).expect("a day");
    let written = proven::written(count(day.number()));
    std::fs::write(left.join(proven::NEXT), written).expect("left to be written");
    let record = proven::record_commands(&left.display().to_string(), 0);
    seeded(at, &[("sh", &["-c", &record])]);
    assert_eq!(record_in(at), Some(written.to_vec()), "written elsewhere");
}

/// What the record of the last version proven of the TPM of the machine in
/// `at` ([`seeded`]) holds, read on the host by its own empty
/// authorization: none where the TPM holds no index there.
fn record_in(at: &Path) -> Option<Vec<u8>> {
    use atomos_image::floor::proven;
    let read = at.join("record-read");
    let _ = std::fs::remove_file(&read);
    let index = format!("{:#x}", proven::INDEX);
    let command = format!(
        "/usr/bin/tpm2_nvread -C {index} -s {} -o {} {index} 2>/dev/null || :",
        atomos_image::floor::SIZE,
        read.display()
    );
    seeded(at, &[("sh", &["-c", &command])]);
    let held = std::fs::read(&read).ok();
    let _ = std::fs::remove_file(&read);
    held
}

/// The F2 breaker of the review of 2026-12-16 (decision 0094): a machine of
/// `at` taking an update, as [`updated_from`] makes it from a version of
/// two days before on its disk, whose TPM's counter is counted thirty-one
/// days past it -- ahead of the clock -- with the record beside it taken
/// away. The version on the disk, proven by the proof of a build of an
/// earlier day than today -- no installation of today's -- is held closed;
/// the update, which an administrator signed for this machine and which
/// is still taken, is not locked out.
pub(crate) fn with_the_record_taken_away(at: &Path) -> Updated {
    let update = updated_from(at, Update::AsReleased, &days_before(&versions()[0], 2));
    minimum_kept(at, &days_before(&update.before, -31));
    record_written_elsewhere(at, &update.before);
    record_taken_away(at);
    update
}

/// What `machine` -- [`with_the_record_taken_away`] -- said once the
/// version its update brings started, and what its TPM holds once it is
/// shut down: the version on the disk held closed for the record taken
/// away, the update written all the same, started on trial, passed as an
/// update signed for this machine and still taken, marked good, and
/// recorded again -- under this machine's Secure Boot state, the record
/// read on the host the update's day.
pub(crate) fn recorded_again_by_an_update(
    update: &Updated,
    mut machine: Machine,
    at: &Path,
) -> String {
    use atomos_image::floor::{count, proven};
    let started = format!("atomos-init: the version is {}", update.after);
    let said = plain(&machine.waiting_for(Timeout::Scenario.duration(), |said| {
        after_the_last(&plain(said), &started).contains("TESTD summary")
    }));
    let first = &said[..said.find(&started).unwrap_or(said.len())];
    assert!(
        first.contains(held_below(Recorded::TakenAway))
            && first.contains(&format!(
                "{}, signed by tester, is written into",
                update.after
            )),
        "{}",
        tail(first)
    );
    let booted = after_the_last(&said, &started).to_owned();
    assert!(
        booted.contains("It passes as an update an administrator signed for this machine"),
        "{}",
        tail(&booted)
    );
    // The record's claim is told failing, as the version on the disk
    // fails it: what the update recorded is read on the host below.
    held(&booted, &["updates:blessed", "updates:slot"]);
    assert!(
        booted.contains(&format!(
            "{} is recorded as the last version proven and marked good in this machine's TPM",
            update.after
        )),
        "{}",
        tail(&booted)
    );
    machine
        .power_off(Timeout::Boot.duration())
        .expect("the machine shut down");
    let day = atomos_update::floor::day_of(&update.after).expect("a day");
    assert_eq!(
        record_in(at),
        Some(proven::written(count(day.number())).to_vec()),
        "recorded again"
    );
    booted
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

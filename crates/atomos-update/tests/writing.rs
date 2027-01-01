// SPDX-License-Identifier: Apache-2.0

//! The writer on a machine in the test's directory (decision 0067): a newer
//! version an administrator signed, written into the free slot in its order
//! -- the UKI that would start the free slot taken away first, the parts
//! held to the manifest, the verity partition last and the UKI put in place
//! last of all -- the disk's table never written, and every refusal
//! leaving the slot as it was or cleared, the ESP's every file hashed
//! before and after.

mod common;

use std::path::PathBuf;

use atomos_fat::medium::{Medium, Source};
use atomos_image::disk;
use atomos_image::entries;
use atomos_revocation::standing;
use atomos_revocation::standing::PATH as TABLE;
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_update::judged::Refusal;
use atomos_update::machine::SlotName;
use atomos_update::manifest::{Held, Part};
use atomos_update::prefix::{Begun, Prefix};
use atomos_update::written::{self, CLEARED, Error, Newest, TakenUp};
use atomos_update::{braked, esp};
use atomos_vault::administrator::PrivateKey;

use common::{BEFORE, Handing, Machine, NEWER, RUNNING, Update};

/// What a refusal leaves of slot B and the ESP.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Left {
    /// Refused before a byte was written: slot B and the ESP as they were.
    AsItWas,
    /// Refused before a byte of the version was written, its UKI not what
    /// the manifest is signed for: slot B and the ESP's UKIs as they were,
    /// and the version noted as not to be tried again.
    Noted,
    /// Refused once writing began: slot B cleared, the ESP holding the
    /// running version's UKI alone -- and the version noted as not to be
    /// tried again, where `noted`.
    Cleared {
        /// Whether the version is noted.
        noted: bool,
    },
    /// Cut while the system was written: its first `bytes` kept in slot B
    /// as the update's and noted on the ESP for the next push to take up,
    /// the verity partition cleared, the ESP holding the running version's
    /// UKI alone, and the version not noted.
    Begun {
        /// How many of the system's bytes.
        bytes: u64,
    },
}

/// The UKIs and the entries on the ESP, each as its directory and its
/// name, in order.
fn on_the_esp(machine: &Machine) -> Vec<String> {
    let mut names = Vec::new();
    for directory in [disk::BOOT_IMAGES, entries::ENTRIES] {
        let listed = match std::fs::read_dir(machine.path(&format!("efi/{directory}"))) {
            Ok(listed) => listed,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => panic!("{directory}: {}", atomos_error::said(&error)),
        };
        // Of atomos's directory the versions' UKIs and what an update
        // stages beside them alone: the brake's files and the machine's
        // own lie there too.
        names.extend(
            listed
                .map(|entry| {
                    entry
                        .expect("an entry")
                        .file_name()
                        .into_string()
                        .expect("text")
                })
                .filter(|name| {
                    directory == entries::ENTRIES
                        || name.starts_with("atomos_")
                        || std::path::Path::new(name)
                            .extension()
                            .is_some_and(|ending| ending.eq_ignore_ascii_case("new"))
                })
                .map(|name| format!("{directory}/{name}")),
        );
    }
    names.sort();
    names
}

/// What systemd-boot starts next of the ESP of `machine`: the UKI its
/// system entry names, its path from the ESP's root -- the one model of its
/// menu asked ([`atomos_image::read::started_in`]) over the ESP's UKIs, its
/// entries and its `loader.conf`.
fn started_next(machine: &Machine) -> String {
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    for directory in [disk::BOOT_IMAGES, entries::ENTRIES] {
        let listed = std::fs::read_dir(machine.path(&format!("efi/{directory}"))).expect("listed");
        for name in listed {
            let name = name.expect("an entry").file_name();
            let path = format!("{directory}/{}", name.into_string().expect("text"));
            // A directory beside the UKIs -- the machine's own files' -- is
            // nothing systemd-boot starts.
            if machine.path(&format!("efi/{path}")).is_dir() {
                continue;
            }
            let contents = std::fs::read(machine.path(&format!("efi/{path}"))).expect("read");
            files.push((path, contents));
        }
    }
    let conf =
        std::fs::read(machine.path(&format!("efi/{}", entries::LOADER_CONF))).expect("loader.conf");
    files.push((entries::LOADER_CONF.to_owned(), conf));
    let files: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(path, contents)| (path.as_str(), contents.as_slice()))
        .collect();
    atomos_image::read::started_in(&files).expect("one UKI started")
}

/// What [`on_the_esp`] lists of `versions` put in place, each its system
/// entry counted as its count says (`+3-0`, or nothing): its UKI and its
/// two entries.
fn put_in_place(versions: &[(&str, &str)]) -> Vec<String> {
    let mut names = Vec::new();
    for (version, count) in versions {
        names.push(disk::boot_image(version));
        names.push(format!("{}/atomos_{version}{count}.conf", entries::ENTRIES));
        names.push(format!("{}/atomos_{version}-setup.conf", entries::ENTRIES));
    }
    names.sort();
    names
}

/// Where `name` is in the ESP's directory of entries on `machine`.
fn entry(machine: &Machine, name: &str) -> PathBuf {
    machine.path(&format!("efi/{}/{name}", entries::ENTRIES))
}

/// Where `name` is in the ESP's directory of UKIs on `machine`.
fn image(machine: &Machine, name: &str) -> PathBuf {
    machine.path(&format!("efi/{}/{name}", disk::BOOT_IMAGES))
}

/// `served` written onto a machine whose ESP holds the UKI of the version
/// before: the refusal, with slot B and the ESP as `left` says, and slot A
/// and the disk's table as they were.
fn refused(left: Left, served: impl Fn(&Machine) -> Handing<'static>) -> Error {
    let machine = Machine::new(Some(BEFORE));
    let (esp, slot_a, slot_b) = (machine.esp_hashed(), machine.slot_a(), machine.slot_b());
    let disk = std::fs::read(machine.path("dev/vda")).expect("the disk");
    let handing = served(&machine);
    let error = written::written(&machine.updater(), &handing, common::pass(), SlotName::B)
        .expect_err("refused");
    match left {
        Left::AsItWas => {
            assert!(
                machine.slot_b() == slot_b,
                "slot B changed: {}",
                atomos_error::said(&error)
            );
            assert_eq!(
                machine.esp_hashed(),
                esp,
                "the ESP changed: {}",
                atomos_error::said(&error)
            );
        }
        Left::Noted => {
            assert!(
                machine.slot_b() == slot_b,
                "slot B changed: {}",
                atomos_error::said(&error)
            );
            assert_eq!(
                on_the_esp(&machine),
                put_in_place(&[(BEFORE, ""), (RUNNING, "")]),
                "{}",
                atomos_error::said(&error)
            );
            let failed = written::newest(
                &machine.updater(),
                &Handing::of(Update::of(NEWER, &machine.key).served(&machine)),
                common::pass(),
            )
            .expect("asked");
            assert!(
                matches!(failed, Newest::Failed { .. }),
                "{}: {failed:?}",
                atomos_error::said(&error)
            );
        }
        Left::Cleared { noted } => {
            let (system, verity) = machine.slot_b();
            assert!(
                system.iter().chain(&verity).all(|byte| *byte == 0),
                "slot B not cleared: {}",
                atomos_error::said(&error)
            );
            assert_eq!(on_the_esp(&machine), put_in_place(&[(RUNNING, "")]));
            let failed = written::newest(
                &machine.updater(),
                &Handing::of(Update::of(NEWER, &machine.key).served(&machine)),
                common::pass(),
            )
            .expect("asked");
            assert_eq!(
                matches!(failed, Newest::Failed { .. }),
                noted,
                "{}: {failed:?}",
                atomos_error::said(&error)
            );
        }
        Left::Begun { bytes } => {
            let update = Update::of(NEWER, &machine.key);
            let (system, verity) = machine.slot_b();
            let kept = usize::try_from(bytes).expect("small");
            assert_eq!(system[..kept], update.system[..kept]);
            assert!(verity.iter().all(|byte| *byte == 0), "verity B not cleared");
            assert_eq!(on_the_esp(&machine), put_in_place(&[(RUNNING, "")]));
            let noted = esp::Esp::at(&machine.path("efi"))
                .prefix()
                .expect("read")
                .expect("noted")
                .expect("a note that reads");
            assert_eq!(
                noted,
                Prefix {
                    slot: SlotName::B,
                    system: update.manifest.system,
                    written: Held {
                        bytes,
                        sha256: atomos_cryptography::digest::content(&update.system[..kept]),
                    },
                }
            );
        }
    }
    assert!(machine.slot_a() == slot_a, "slot A changed");
    assert!(
        std::fs::read(machine.path("dev/vda")).expect("the disk") == disk,
        "the table changed"
    );
    error
}

/// Verifies: REQ-BOOT-258. Technique: partition. Oracle: specification. Escape: ESC-21.
#[test]
fn a_version_systemd_boot_would_not_start_first_is_refused_before_anything_is_written() {
    // A newer version whose system entry would rank behind an entry of the
    // running version would be put in place behind it, and the machine
    // would start the version that runs for ever: refused before anything
    // is written, both keys named. A running entry sorted by a key before
    // `atomos` -- as the UKIs of images built before every entry was sorted
    // by `atomos` were, by the machine's name -- is one; one sorted by
    // `atomos`, as every entry is written, or by a key after it -- the test
    // laptop's, `laptop` -- takes the newer, which is started next.
    let running_as = |key: &str| {
        let machine = Machine::new(Some(BEFORE));
        let running = entries::Version::new(RUNNING).expect("a moment");
        machine.write(
            &format!("efi/{}", entries::path(running, entries::Kind::System)),
            entries::installed(running, entries::Kind::System).replace(
                &format!("sort-key {}\n", entries::SYSTEM_SORT_KEY),
                &format!("sort-key {key}\n"),
            ),
        );
        machine
    };
    let served = |machine: &Machine| Handing::of(Update::of(NEWER, &machine.key).served(machine));
    let machine = running_as("aardvark");
    let esp = machine.esp_hashed();
    let error = written::written(
        &machine.updater(),
        &served(&machine),
        common::pass(),
        SlotName::B,
    )
    .expect_err("refused");
    assert!(
        matches!(&error, Error::RankedBehind { version, before, key, before_key }
            if version == NEWER
                && *before == format!("atomos_{RUNNING}.conf")
                && key == "atomos"
                && before_key == "aardvark"),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(
        error.to_string(),
        format!(
            "systemd-boot would start atomos_{RUNNING}.conf before the system entry of {NEWER}, \
             which is sorted by the key atomos and atomos_{RUNNING}.conf by aardvark: the boot \
             loader would never start the version by itself, and nothing is written"
        )
    );
    assert_eq!(machine.esp_hashed(), esp, "the ESP changed");
    for machine in [Machine::new(Some(BEFORE)), running_as("laptop")] {
        written::written(
            &machine.updater(),
            &served(&machine),
            common::pass(),
            SlotName::B,
        )
        .expect("written");
        assert_eq!(started_next(&machine), disk::boot_image(NEWER));
    }
}

#[test]
fn a_writer_started_for_the_slot_that_runs_writes_nothing() {
    let machine = Machine::new(Some(BEFORE));
    let (esp, slot_a, slot_b) = (machine.esp_hashed(), machine.slot_a(), machine.slot_b());
    let handing = Handing::of(Update::of(NEWER, &machine.key).served(&machine));
    let error = written::written(&machine.updater(), &handing, common::pass(), SlotName::A)
        .expect_err("the running slot");
    assert_eq!(
        error.to_string(),
        "slot a is the one the machine runs from: an update is written only into the free one, \
         b, and nothing is written"
    );
    assert!(
        matches!(error, Error::Running { .. }),
        "{}",
        atomos_error::said(&error)
    );
    // Nothing asked of the administrator's command, and nothing changed.
    assert!(handing.names().is_empty(), "{:?}", handing.names());
    assert_eq!(machine.esp_hashed(), esp);
    assert!(machine.slot_a() == slot_a, "slot A changed");
    assert!(machine.slot_b() == slot_b, "slot B changed");
}

#[test]
fn a_signed_newer_version_is_written_into_the_free_slot_on_either_sector_size() {
    // A disk of 4096-byte sectors is updated as one of 512: the parts go
    // into the slots' partitions, which udev links whatever the disk's
    // sectors, and the table read in the disk's own (decision 0133).
    for sector in atomos_image::sector::Size::ALL {
        let machine = Machine::on(Some(BEFORE), sector);
        let update = Update::of(NEWER, &machine.key);
        let slot_a = machine.slot_a();
        let disk = std::fs::read(machine.path("dev/vda")).expect("the disk");
        let handing = Handing::of(update.served(&machine));
        let written = written::written(&machine.updater(), &handing, common::pass(), SlotName::B)
            .expect("written");
        assert_eq!(written.version, NEWER);
        assert_eq!(written.signer, "nick");
        assert!(written.untidy.is_empty(), "{:?}", written.untidy);
        assert!(written.system.ends_with("dev/disk/atomos/b"));
        assert_eq!(written.uki, image(&machine, &format!("atomos_{NEWER}.efi")));
        // The parts, each at the start of its partition.
        let (system, verity) = machine.slot_b();
        assert_eq!(system[..update.system.len()], update.system[..]);
        assert_eq!(verity[..update.verity.len()], update.verity[..]);
        // The UKI in place, its system entry with three tries, the version
        // before's taken away, the running one's left under its name, its
        // system entry counting no boots -- systemd-boot ranks it below the
        // new one by the version each entry says -- nothing staged.
        assert_eq!(std::fs::read(&written.uki).expect("the UKI"), update.uki);
        assert_eq!(
            on_the_esp(&machine),
            put_in_place(&[(RUNNING, ""), (NEWER, "+3-0")])
        );
        // And what systemd-boot starts next is the new one.
        assert_eq!(started_next(&machine), disk::boot_image(NEWER));
        assert!(machine.slot_a() == slot_a, "slot A changed");
        // The disk's table, not a byte of it written.
        assert!(
            std::fs::read(machine.path("dev/vda")).expect("the disk") == disk,
            "the table changed"
        );
    }
}

#[test]
fn the_free_slot_s_uki_goes_first_the_verity_partition_after_the_system_and_the_uki_last() {
    let machine = Machine::new(Some(BEFORE));
    let update = Update::of(NEWER, &machine.key);
    // Whether the UKI of the version slot B held is there, whether the new
    // one is, and whether slot B's verity partition's first mebibyte -- its
    // top block -- is cleared.
    let seen = || {
        let before = image(&machine, &format!("atomos_{BEFORE}.efi")).exists();
        let newer = entry(&machine, &format!("atomos_{NEWER}+3-0.conf")).exists();
        let (_, verity) = machine.slot_b();
        let cleared = verity
            .iter()
            .take(usize::try_from(CLEARED).expect("small"))
            .all(|byte| *byte == 0);
        format!("{before} {newer} {cleared}")
    };
    let handing = Handing::seeing(update.served(&machine), seen);
    written::written(&machine.updater(), &handing, common::pass(), SlotName::B).expect("written");
    let asked = handing.asked.lock().expect("the log").clone();
    assert_eq!(
        asked,
        [
            ("manifest".to_owned(), "true false false".to_owned()),
            // The UKI asked first and admitted before anything is written
            // (roadmap M8.51): nothing taken away or cleared yet.
            (format!("{NEWER}.efi"), "true false false".to_owned()),
            (format!("{NEWER}.root.raw"), "false false true".to_owned()),
            (
                format!("{NEWER}.root-verity.raw"),
                "false false true".to_owned()
            ),
        ]
    );
}

#[test]
fn nothing_is_written_while_the_version_that_runs_is_on_trial() {
    let machine = Machine::new(Some(BEFORE));
    let running = entry(&machine, &format!("atomos_{RUNNING}.conf"));
    let counted = entry(&machine, &format!("atomos_{RUNNING}+2-1.conf"));
    moved(
        Name::path(&running),
        Name::path(&counted),
        Existing::Refused,
    )
    .expect("counted");
    let (esp, slot_b) = (machine.esp_hashed(), machine.slot_b());
    let handing = Handing::of(Update::of(NEWER, &machine.key).served(&machine));
    let error = written::written(&machine.updater(), &handing, common::pass(), SlotName::B)
        .expect_err("on trial");
    assert!(
        matches!(error, Error::OnTrial { .. }),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        error.to_string().contains("is on trial"),
        "{}",
        atomos_error::said(&error)
    );
    // Nothing asked, nothing changed.
    assert!(handing.names().is_empty(), "{:?}", handing.names());
    assert_eq!(machine.esp_hashed(), esp);
    assert!(machine.slot_b() == slot_b, "slot B changed");
    // Marked good, it is written.
    moved(
        Name::path(&counted),
        Name::path(&running),
        Existing::Refused,
    )
    .expect("blessed");
    written::written(&machine.updater(), &handing, common::pass(), SlotName::B).expect("written");
}

#[test]
fn nothing_is_written_where_no_uki_is_under_the_name_of_the_version_its_image_says() {
    // The UKI that started laid under another version's name -- an older
    // one's, as a record that disagreed with its image would name it: the
    // version that runs is its image's, and tidying the ESP around it would
    // take the UKI that runs away.
    let machine = Machine::new(Some(BEFORE));
    let running = image(&machine, &format!("atomos_{RUNNING}.efi"));
    let misnamed = image(&machine, "atomos_20261101t0000z.efi");
    moved(
        Name::path(&running),
        Name::path(&misnamed),
        Existing::Refused,
    )
    .expect("misnamed");
    let (esp, slot_b) = (machine.esp_hashed(), machine.slot_b());
    let handing = Handing::of(Update::of(NEWER, &machine.key).served(&machine));
    let error = written::written(&machine.updater(), &handing, common::pass(), SlotName::B)
        .expect_err("unplaced");
    assert!(
        matches!(&error, Error::Unplaced { version } if version == RUNNING),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        error.to_string().contains(&format!(
            "{RUNNING} runs, as its image says, and no UKI on the ESP is under its name with a \
             system entry that starts it"
        )),
        "{}",
        atomos_error::said(&error)
    );
    // Nothing asked, nothing changed.
    assert!(handing.names().is_empty(), "{:?}", handing.names());
    assert_eq!(machine.esp_hashed(), esp);
    assert!(machine.slot_b() == slot_b, "slot B changed");
    // Under its own name again, it is written.
    moved(
        Name::path(&misnamed),
        Name::path(&running),
        Existing::Refused,
    )
    .expect("named");
    written::written(&machine.updater(), &handing, common::pass(), SlotName::B).expect("written");
}

#[test]
fn the_newest_version_is_said_and_one_that_did_not_start_is_not_tried_again() {
    let machine = Machine::new(None);
    let update = Update::of(NEWER, &machine.key);
    let handing = Handing::of(update.served(&machine));
    let newest = written::newest(&machine.updater(), &handing, common::pass()).expect("asked");
    assert!(
        matches!(&newest, Newest::Newer { manifest, signer, .. } if manifest.version == NEWER && signer == "nick"),
        "{newest:?}"
    );
    // Another system under the version that runs: refused, nothing
    // written -- two images of one moment are told apart by nothing a
    // machine orders by.
    let twin = Handing::of(Update::of(RUNNING, &machine.key).served(&machine));
    let (esp, slot_b) = (machine.esp_hashed(), machine.slot_b());
    let refused = written::written(&machine.updater(), &twin, common::pass(), SlotName::B)
        .expect_err("a twin");
    assert!(
        matches!(&refused, Error::Refused(Refusal::Twin { version }) if version == RUNNING),
        "{}",
        atomos_error::said(&refused)
    );
    assert_eq!(machine.esp_hashed(), esp, "the ESP changed");
    assert!(machine.slot_b() == slot_b, "slot B changed");
    // The system that runs, under its version, is nothing to write.
    let mut runs = Update::of(RUNNING, &machine.key);
    runs.manifest.root_hash = common::RUNNING_ROOT;
    let same = Handing::of(runs.served(&machine));
    assert_eq!(
        written::newest(&machine.updater(), &same, common::pass()).expect("asked"),
        Newest::Running {
            version: RUNNING.to_owned()
        }
    );
    let nothing = written::written(&machine.updater(), &same, common::pass(), SlotName::B)
        .expect_err("nothing");
    assert_eq!(
        nothing.to_string(),
        format!("there is no newer version to write: {RUNNING} runs already")
    );
    // Nor is a newer version of the system that runs: its root hash the
    // running one's.
    let mut again = Update::of(NEWER, &machine.key);
    again.manifest.root_hash = common::RUNNING_ROOT;
    let again = Handing::of(again.served(&machine));
    assert_eq!(
        written::newest(&machine.updater(), &again, common::pass()).expect("asked"),
        Newest::Running {
            version: RUNNING.to_owned()
        }
    );
    // A newer version whose three tries ran out.
    machine.write(
        &format!("efi/{}/atomos_{NEWER}+0-3.conf", entries::ENTRIES),
        b"title atomos\n",
    );
    assert_eq!(
        written::newest(&machine.updater(), &handing, common::pass()).expect("asked"),
        Newest::Failed {
            version: NEWER.to_owned()
        }
    );
    let failed = written::written(&machine.updater(), &handing, common::pass(), SlotName::B)
        .expect_err("failed");
    assert!(
        failed.to_string().contains("did not start here"),
        "{}",
        atomos_error::said(&failed)
    );
}

#[test]
fn a_machine_started_with_no_root_hash_writes_nothing() {
    // No root hash shown -- a verified root made without the identifier
    // atomos-init gives it, which the kernel shows as an empty line --
    // whatever the UKI on the ESP names: what it was verified against is
    // not known, and nothing is written.
    let machine = Machine::new(None);
    machine.write(common::IDENTIFIED, "\n");
    let handing = Handing::of(Update::of(NEWER, &machine.key).served(&machine));
    let error =
        written::newest(&machine.updater(), &handing, common::pass()).expect_err("unrooted");
    assert!(
        atomos_error::said(&error).contains(common::IDENTIFIED),
        "{}",
        atomos_error::said(&error)
    );
    assert!(handing.names().is_empty(), "{:?}", handing.names());
}

#[test]
fn an_unsigned_manifest_is_refused_and_nothing_is_written() {
    let error = refused(Left::AsItWas, |machine| {
        let mut served = Update::of(NEWER, &machine.key)
            .served_by(machine, &PrivateKey::generate().expect("a key"));
        served.insert(
            "manifest".to_owned(),
            Update::of(NEWER, &machine.key)
                .manifest
                .statement()
                .expect("a statement")
                .bytes(),
        );
        Handing::of(served)
    });
    assert!(
        matches!(error, Error::Manifest(_)),
        "{}",
        atomos_error::said(&error)
    );
    assert!(atomos_error::said(&error).contains("carries no signature"));
}

/// The machine's table of standing: one device that stands, a person's key
/// `[0x70; 32]` locked by its digest, and the administrator's key `locked`,
/// where one is given, locked by the act `[0xac; 32]`.
fn table_locking(locked: Option<&PrivateKey>) -> Vec<u8> {
    let digest = |key: &PrivateKey| {
        atomos_cryptography::digest::standard(
            atomos_cryptography::digest::Standard::OpenSshFingerprint,
            &key.public().expect("public").blob(),
        )
    };
    let mut keys = vec![standing::Locked {
        digest: [0x70; 32],
        act: [1; 32],
    }];
    keys.extend(locked.map(|key| standing::Locked {
        digest: digest(key),
        act: [0xac; 32],
    }));
    let row = standing::Row {
        subject: [3; 32],
        kind: standing::Kind::Device,
        role: standing::Role::Endpoint,
        public: standing::Public::Unnamed,
    };
    standing::Table::new(
        atomos_cryptography::tls::revocation::Moment(1),
        &[row],
        &keys,
    )
    .expect("a table")
    .write()
}

/// Verifies: REQ-UPDATE-282. Technique: state-transition. Oracle:
/// specification (0379 item 9 as amended on 2026-12-31: no act of a key
/// the register holds suspended, removed or locked counts, read from the
/// machine's one table of standing; brakeadmins' rule 4: a suspended key
/// signs nothing).
///
/// A version whose manifest the administrator signed is refused by the
/// brake before a byte is written once the machine's table locks that key,
/// naming the act that locked it; a table that does not read refuses it
/// too, as whether the signer stands is not known; and a table that locks
/// only other keys lets it be written. A brake that read no table would
/// write it.
#[test]
fn a_version_signed_by_a_locked_key_is_refused_and_nothing_is_written() {
    let error = refused(Left::AsItWas, |machine| {
        machine.write(TABLE, table_locking(Some(&machine.key)));
        Handing::of(Update::of(NEWER, &machine.key).served(machine))
    });
    assert!(
        matches!(&error, Error::Braked(braked::Error::SignerLocked { act, .. }) if act == &"ac".repeat(32)),
        "{}",
        atomos_error::said(&error)
    );
    let error = refused(Left::AsItWas, |machine| {
        let mut broken = table_locking(Some(&machine.key));
        broken.pop();
        machine.write(TABLE, broken);
        Handing::of(Update::of(NEWER, &machine.key).served(machine))
    });
    assert!(
        matches!(error, Error::Braked(braked::Error::Standing(_))),
        "{}",
        atomos_error::said(&error)
    );
    let machine = Machine::new(Some(BEFORE));
    machine.write(TABLE, table_locking(None));
    let handing = Handing::of(Update::of(NEWER, &machine.key).served(&machine));
    let written = written::written(&machine.updater(), &handing, common::pass(), SlotName::B)
        .expect("written");
    assert_eq!(written.version, NEWER);
}

#[test]
fn a_manifest_signed_by_another_than_an_administrator_is_refused() {
    let error = refused(Left::AsItWas, |machine| {
        Handing::of(
            Update::of(NEWER, &machine.key)
                .served_by(machine, &PrivateKey::generate().expect("a key")),
        )
    });
    assert!(
        atomos_error::said(&error).contains("not signed by an administrator"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_machine_whose_list_refuses_a_line_takes_no_update_and_names_the_line() {
    // The contract of the administrators' list (decisions 0057, 0097): a
    // list with one line its reader refuses is refused whole -- the update
    // its listed administrator signed refused before a byte is written,
    // the line and the field said -- never read without that line. A
    // refused line of each class after the good one: nick's name twice,
    // nick's key under another name, no name of the project's, an expiry
    // before the day the key was made. Each line's key nick's where
    // `nicks`, another's otherwise.
    for (name, days, nicks, field) in [
        ("nick", "2026-12-02 2027-12-02", false, "name"),
        ("anna", "2026-12-01 2027-12-01", true, "key"),
        ("Anna", "2026-12-01 2027-12-01", false, "name"),
        ("anna", "2026-12-01 2026-11-01", false, "expires"),
    ] {
        let written = format!("{name} {days}");
        let error = refused(Left::AsItWas, |machine| {
            let nick = &common::administrators(&machine.key)[0];
            let key = if nicks {
                nick.key.clone()
            } else {
                PrivateKey::generate()
                    .and_then(|key| key.public())
                    .expect("a key")
            };
            machine.write(
                atomos_update::administrators::FILE,
                format!("# Written by atomos.\n{nick}\n{written} {key}\n"),
            );
            Handing::of(Update::of(NEWER, &machine.key).served(machine))
        });
        let said = atomos_error::said(&error);
        assert!(
            matches!(
                error,
                Error::Machine(atomos_update::machine::Error::Administrators(
                    atomos_update::administrators::Error::Line { line: 3, .. }
                ))
            ),
            "{written}: {said}"
        );
        assert!(
            said.contains(&format!(
                "the administrators the image carries: line 3 is refused at its `{field}`: "
            )),
            "{written}: {said}"
        );
    }
}

#[test]
fn a_manifest_changed_after_it_was_signed_or_past_its_day_is_refused() {
    let error = refused(Left::AsItWas, |machine| {
        let mut served = Update::of(NEWER, &machine.key).served(machine);
        let manifest = String::from_utf8(served["manifest"].clone()).expect("text");
        let tampered = manifest.replacen("system 60000", "system 59999", 1);
        assert_ne!(tampered, manifest);
        served.insert("manifest".to_owned(), tampered.into_bytes());
        Handing::of(served)
    });
    assert!(
        atomos_error::said(&error).contains("signature does not hold"),
        "{}",
        atomos_error::said(&error)
    );
    let error = refused(Left::AsItWas, |machine| {
        let mut update = Update::of(NEWER, &machine.key);
        update.manifest.expires = "2026-12-12".parse().expect("a day");
        Handing::of(update.served(machine))
    });
    assert!(
        matches!(
            error,
            Error::Refused(atomos_update::judged::Refusal::Expired { .. })
        ),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_part_changed_after_it_was_signed_is_refused_the_slot_cleared_and_the_version_noted() {
    let error = refused(Left::Cleared { noted: true }, |machine| {
        let mut served = Update::of(NEWER, &machine.key).served(machine);
        let system = served
            .get_mut(&format!("{NEWER}.root.raw"))
            .expect("the system");
        system[1000] ^= 0x01;
        Handing::of(served)
    });
    assert!(
        matches!(error, Error::Unheld(_)),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        error.to_string().contains("changed after it was signed"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_verity_partition_or_a_uki_not_the_manifest_s_is_refused_too() {
    let error = refused(Left::Cleared { noted: true }, |machine| {
        let mut served = Update::of(NEWER, &machine.key).served(machine);
        served
            .get_mut(&format!("{NEWER}.root-verity.raw"))
            .expect("the verity partition")
            .push(0);
        Handing::of(served)
    });
    assert!(
        matches!(error, Error::Unheld(_)),
        "{}",
        atomos_error::said(&error)
    );
    let error = refused(Left::Noted, |machine| {
        let mut served = Update::of(NEWER, &machine.key).served(machine);
        let uki = served.get_mut(&format!("{NEWER}.efi")).expect("the UKI");
        *uki.last_mut().expect("a byte") ^= 1;
        Handing::of(served)
    });
    assert!(
        atomos_error::said(&error).contains("UKI"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        atomos_error::said(&error).contains("changed after it was signed"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_version_older_than_the_one_that_runs_is_refused() {
    // Of the minimum's day, and older by the hour: the version that runs
    // tells them apart.
    let error = refused(Left::AsItWas, |machine| {
        Handing::of(Update::of("20261201t0700z", &machine.key).served(machine))
    });
    assert!(
        error
            .to_string()
            .contains("never taken back to an older version"),
        "{}",
        atomos_error::said(&error)
    );
    // Of an earlier day: the TPM's minimum refuses it first.
    let error = refused(Left::AsItWas, |machine| {
        Handing::of(Update::of("20261001t0800z", &machine.key).served(machine))
    });
    assert!(
        matches!(error, Error::Refused(Refusal::Floor { .. })),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_version_older_than_the_minimum_takes_no_version_below_it() {
    // QA's gap (M9.19): a version a month older than the one marked good
    // runs -- an older UKI put back on the ESP, whose image says its version.
    // A release between it and the version marked good is newer than the
    // version that runs; the TPM's minimum, the day of the version marked
    // good, refuses it, and nothing is written.
    let machine = Machine::new(Some(BEFORE));
    let lowered = "20261102t0000z";
    moved(
        Name::path(&machine.path(&format!("efi/{}", disk::boot_image(RUNNING)))),
        Name::path(&machine.path(&format!("efi/{}", disk::boot_image(lowered)))),
        Existing::Refused,
    )
    .expect("renamed");
    machine.entries_of(lowered, "");
    machine.says(&format!("NAME=\"atomos\"\nIMAGE_VERSION={lowered}\n"));
    let handing = Handing::of(Update::of("20261130t2359z", &machine.key).served(&machine));
    let below = written::newest(&machine.updater(), &handing, common::pass()).expect_err("below");
    assert!(
        matches!(below, Error::Refused(Refusal::Floor { .. })),
        "{}",
        atomos_error::said(&below)
    );
    // Nothing written for it either.
    let (esp, slot_b) = (machine.esp_hashed(), machine.slot_b());
    let error = written::written(&machine.updater(), &handing, common::pass(), SlotName::B)
        .expect_err("refused");
    assert!(
        matches!(error, Error::Refused(Refusal::Floor { .. })),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        error.to_string().contains("built before 2026-12-01"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(machine.slot_b() == slot_b, "slot B changed");
    assert_eq!(machine.esp_hashed(), esp, "the ESP changed");
    // A version of the minimum's day or later is still taken.
    let newer = written::newest(
        &machine.updater(),
        &Handing::of(Update::of(NEWER, &machine.key).served(&machine)),
        common::pass(),
    )
    .expect("asked");
    assert!(matches!(newer, Newest::Newer { .. }), "{newer:?}");
}

#[test]
fn nothing_is_written_where_the_tpm_s_minimum_was_not_read() {
    // The floor's unit left nothing -- no TPM, or the unit failed -- or left
    // an index that is not atomos's counter: refused, and nothing written.
    let machine = Machine::new(Some(BEFORE));
    let directory = atomos_image::floor::DIRECTORY.trim_start_matches('/');
    let count = machine.path(&format!("{directory}/{}", atomos_image::floor::COUNT));
    std::fs::remove_file(&count).expect("removed");
    let (esp, slot_b) = (machine.esp_hashed(), machine.slot_b());
    let handing = || Handing::of(Update::of(NEWER, &machine.key).served(&machine));
    let error = written::written(&machine.updater(), &handing(), common::pass(), SlotName::B)
        .expect_err("refused");
    assert!(
        atomos_error::said(&error).contains("atomos-update-floor.service left nothing"),
        "{}",
        atomos_error::said(&error)
    );
    // Or left what cannot be read: the system's words with it.
    std::fs::create_dir(&count).expect("made");
    let error = written::written(&machine.updater(), &handing(), common::pass(), SlotName::B)
        .expect_err("refused");
    assert!(
        atomos_error::said(&error).contains("Is a directory"),
        "{}",
        atomos_error::said(&error)
    );
    std::fs::remove_dir(&count).expect("removed");
    // Or left what is no count.
    machine.write(
        &format!("{directory}/{}", atomos_image::floor::COUNT),
        [0u8; 7],
    );
    let error = written::written(&machine.updater(), &handing(), common::pass(), SlotName::B)
        .expect_err("refused");
    assert!(
        atomos_error::said(&error).contains("7 bytes left of it"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(machine.slot_b() == slot_b, "slot B changed");
    assert_eq!(machine.esp_hashed(), esp, "the ESP changed");
}

#[test]
fn a_tpm_that_refused_its_unit_is_named_and_nothing_is_written() {
    // `floor check` found another program's index at the counter's handle,
    // or the TPM refused it: what it said is what the writer says, writing
    // nothing.
    let machine = Machine::new(Some(BEFORE));
    let directory = atomos_image::floor::DIRECTORY.trim_start_matches('/');
    let (esp, slot_b) = (machine.esp_hashed(), machine.slot_b());
    let handing = Handing::of(Update::of(NEWER, &machine.key).served(&machine));
    for said in [
        "the NV index at the handle of the minimum version's counter, 0x01a70001, is named \
         000c00, which no index atomos defines there is: another program defined it",
        "TPM2_NV_Read: 0x921, the TPM is in lockout",
    ] {
        machine.write(
            &format!("{directory}/{}", atomos_image::floor::FAILED),
            said,
        );
        let error = written::written(&machine.updater(), &handing, common::pass(), SlotName::B)
            .expect_err("refused");
        assert!(
            atomos_error::said(&error).contains(said),
            "{}",
            atomos_error::said(&error)
        );
    }
    assert!(machine.slot_b() == slot_b, "slot B changed");
    assert_eq!(machine.esp_hashed(), esp, "the ESP changed");
}

#[test]
fn a_minimum_ahead_of_the_clock_holds_a_version_to_the_one_that_runs_alone() {
    // Decision 0078, "The residual risk": the counter counted ahead, past
    // tomorrow. Of a day before it, an update newer than the version that
    // runs is taken -- never every update refused until its day comes; one
    // older than the version that runs is refused, as before the minimum.
    let machine = Machine::new(Some(BEFORE));
    let ahead = |day: &str| {
        atomos_image::floor::count(
            day.parse::<atomos_vault::administrator::Day>()
                .expect("a day")
                .number(),
        )
    };
    machine.floor(ahead("2027-06-01"));
    let newer = written::newest(
        &machine.updater(),
        &Handing::of(Update::of(NEWER, &machine.key).served(&machine)),
        common::pass(),
    )
    .expect("asked");
    assert!(matches!(newer, Newest::Newer { .. }), "{newer:?}");
    let older = written::newest(
        &machine.updater(),
        &Handing::of(Update::of("20261130t0000z", &machine.key).served(&machine)),
        common::pass(),
    )
    .expect_err("older");
    assert!(
        matches!(error_kind(&older), Some(Refusal::Older { .. })),
        "{}",
        atomos_error::said(&older)
    );
    // Tomorrow's is in force, and refuses today's release.
    machine.floor(ahead("2026-12-14"));
    let refused = written::newest(
        &machine.updater(),
        &Handing::of(Update::of(NEWER, &machine.key).served(&machine)),
        common::pass(),
    )
    .expect_err("below");
    assert!(
        matches!(error_kind(&refused), Some(Refusal::Floor { .. })),
        "{}",
        atomos_error::said(&refused)
    );
}

/// The refusal `error` is, where it is one.
fn error_kind(error: &Error) -> Option<&Refusal> {
    match error {
        Error::Refused(refusal) => Some(refusal),
        _ => None,
    }
}

#[test]
fn a_uki_that_starts_another_system_than_the_manifest_names_is_refused() {
    let error = refused(Left::Noted, |machine| {
        let mut update = Update::of(NEWER, &machine.key);
        update.uki = common::image_uki(&[0x77; 32], NEWER, &update.manifest.declared);
        update.manifest.uki.bytes = update.uki.len() as u64;
        update.manifest.uki.sha256 = atomos_cryptography::digest::content(&update.uki);
        Handing::of(update.served(machine))
    });
    assert!(
        matches!(error, Error::RootHash { .. }),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        error.to_string().contains(&"77".repeat(32)),
        "{}",
        atomos_error::said(&error)
    );
    let none = refused(Left::Noted, |machine| {
        let mut update = Update::of(NEWER, &machine.key);
        update.uki = common::uki_of(&[(
            ".osrel",
            common::os_release(NEWER, &update.manifest.declared).as_bytes(),
        )]);
        update.manifest.uki.bytes = update.uki.len() as u64;
        update.manifest.uki.sha256 = atomos_cryptography::digest::content(&update.uki);
        Handing::of(update.served(machine))
    });
    assert!(
        none.to_string().contains("names the root hash none"),
        "{none}"
    );
}

/// Verifies: REQ-UPDATE-250. Technique: partition, fault-injection. Oracle: specification.
///
/// Requirement: roadmap M8.51 -- the writer writes no UKI the running
/// image does not admit, however an administrator signed its manifest:
/// none another project's key signed, none unsigned, none damaged after it
/// was signed -- refused before a byte is written, the slot and the ESP as
/// they were, nothing noted, and said back to whoever pushed it -- and it
/// admits one signed by the project's next key where the running image
/// names both. Technique: partition over the signer and the damage, each
/// with its breaker (the running image naming the other key writes what it
/// refused). Oracle: the certificates the running root carries, and
/// Authenticode as the build signs.
#[test]
fn a_uki_the_running_image_does_not_admit_is_refused_before_anything_is_written() {
    use atomos_testkit::secure_boot::{ANOTHER, NEXT, PROJECT};
    // The update's UKI made anew of its own sections: signed by `key`, by
    // none, or changed after it was signed.
    let made = |key: Option<&'static atomos_testkit::secure_boot::DbKey>, changed: bool| {
        move |machine: &Machine| {
            let mut update = Update::of(NEWER, &machine.key);
            let release = common::os_release(NEWER, &update.manifest.declared);
            let line = format!(
                "roothash={} systemd.verity_root_options=superblock=false",
                atomos_hexadecimal::encode(update.manifest.root_hash)
            );
            let unsigned = common::unsigned_uki_of(&[
                (".osrel", release.as_bytes()),
                (".cmdline", line.as_bytes()),
            ]);
            update.uki = key.map_or(unsigned.clone(), |key| common::signed_with(unsigned, key));
            if changed {
                let at = update
                    .uki
                    .windows(8)
                    .position(|window| window == b"roothash")
                    .expect("its line");
                update.uki[at] = b'R';
            }
            update.manifest.uki.bytes = update.uki.len() as u64;
            update.manifest.uki.sha256 = atomos_cryptography::digest::content(&update.uki);
            Handing::of(update.served(machine))
        }
    };
    for (served, says) in [
        (
            made(Some(&ANOTHER), false),
            "the image is signed by another project's key, not by this project's",
        ),
        (made(None, false), "the image is not signed"),
        (
            made(Some(&PROJECT), true),
            "the image is damaged -- its signature names the certificate",
        ),
        (
            made(Some(&NEXT), false),
            "the image is signed by another project's key",
        ),
    ] {
        let error = refused(Left::AsItWas, served);
        let said = atomos_error::said(&error);
        assert!(
            matches!(&error, Error::Unadmitted { version, .. } if version == NEWER)
                && said.starts_with(&format!("the UKI pushed for {NEWER}: {says}")),
            "{said}"
        );
    }
    // Breakers: the running image naming another project's key, or the
    // project's next beside its own, writes what it refused.
    for (named, key) in [
        (ANOTHER.pem(), &*ANOTHER),
        (format!("{}{}", PROJECT.pem(), NEXT.pem()), &*NEXT),
    ] {
        let machine = Machine::new(Some(BEFORE));
        machine.write(
            atomos_image::admission::SIGNERS.trim_start_matches('/'),
            &named,
        );
        let handing = made(Some(key), false)(&machine);
        let written = written::written(&machine.updater(), &handing, common::pass(), SlotName::B)
            .expect("written");
        assert_eq!(written.version, NEWER);
    }
    // No certificate named at all: refused, saying where it looked.
    let machine = Machine::new(Some(BEFORE));
    std::fs::remove_file(machine.path(atomos_image::admission::SIGNERS.trim_start_matches('/')))
        .expect("gone");
    let handing = made(Some(&PROJECT), false)(&machine);
    let error = written::written(&machine.updater(), &handing, common::pass(), SlotName::B)
        .expect_err("refused");
    assert!(
        atomos_error::said(&error).contains("secure-boot-db.pem"),
        "{}",
        atomos_error::said(&error)
    );
}

/// An administrator of a key of its own, named `name`, whom no manifest of
/// the tests declares.
fn stranger(name: &str) -> atomos_vault::administrator::Administrator {
    atomos_vault::administrator::Administrator {
        name: name.to_owned(),
        key: PrivateKey::generate()
            .expect("a key")
            .public()
            .expect("public"),
        created: "2026-12-01".parse().expect("a day"),
        expires: "2027-12-01".parse().expect("a day"),
    }
}

/// A UKI of `osrel` -- none where it has no `.osrel` -- whose command line
/// names `root_hash`, its command line first: the order of its sections is
/// none of what it says.
fn uki_saying(osrel: Option<&str>, cmdline: &str) -> Vec<u8> {
    match osrel {
        Some(osrel) => common::uki_of(&[
            (".cmdline", cmdline.as_bytes()),
            (".osrel", osrel.as_bytes()),
        ]),
        None => common::uki(cmdline),
    }
}

/// The command line that names `root_hash`.
fn rooted(root_hash: &[u8; 32]) -> String {
    format!("roothash={}", atomos_hexadecimal::encode(root_hash))
}

/// Requirement: decision 0078 -- an update's UKI starts the system its
/// manifest names: the root hash of its signed command line is the
/// manifest's; another, or none, refuses it. Technique: a breaker each way,
/// and the image as the build makes it. Oracle: decision 0078.
#[test]
fn a_uki_is_held_to_its_manifest_by_its_root_hash() {
    let key = PrivateKey::generate().expect("a key");
    let update = Update::of(NEWER, &key);
    let manifest = &update.manifest;
    let release = common::os_release(NEWER, &manifest.declared);
    // Its root hash, its version and its declaration the manifest's: the
    // image it is signed for, in whichever order its sections are.
    written::starts_its_system(&update.uki, manifest).expect("its image");
    written::starts_its_system(
        &uki_saying(Some(&release), &rooted(&manifest.root_hash)),
        manifest,
    )
    .expect("its image, its command line first");
    // Said twice, the root hash is the one PID 1 verifies by, the last
    // (`atomos_image_names::parameter`).
    let twice = format!("{} {}", rooted(&[0x77; 32]), rooted(&manifest.root_hash));
    written::starts_its_system(&uki_saying(Some(&release), &twice), manifest)
        .expect("its image, its root hash said last");
    // Another root hash, said last or alone, or none: refused before its
    // `.osrel` is read.
    let other_last = format!("{} {}", rooted(&manifest.root_hash), rooted(&[0x77; 32]));
    for cmdline in [rooted(&[0x77; 32]), other_last, "quiet".to_owned()] {
        let error = written::starts_its_system(&uki_saying(Some(&release), &cmdline), manifest)
            .expect_err("another system");
        assert!(
            matches!(&error, Error::RootHash { named, .. } if *named == atomos_hexadecimal::encode(manifest.root_hash)),
            "{cmdline}: {}",
            atomos_error::said(&error)
        );
    }
}

/// Requirement: decision 0078, amended 2026-12-23 -- an update's UKI is
/// the version its manifest is signed for, as its signed `.osrel` says it;
/// another version, one not written as a version is, or none refuses it.
/// Technique: a breaker each way, and the version agreeing. Oracle:
/// decision 0078 and `atomos_update::release`.
#[test]
fn a_uki_is_held_to_its_manifest_by_the_version_its_image_says() {
    let key = PrivateKey::generate().expect("a key");
    let update = Update::of(NEWER, &key);
    let manifest = &update.manifest;
    let declared = &manifest.declared;
    let release = common::os_release(NEWER, declared);
    let line = rooted(&manifest.root_hash);
    written::starts_its_system(&uki_saying(Some(&release), &line), manifest).expect("its version");
    // Another version, one not written as a version is, or none -- no
    // `.osrel` at all, or one without `IMAGE_VERSION`.
    for (osrel, said) in [
        (Some(common::os_release(RUNNING, declared)), RUNNING),
        (Some(release.replace(NEWER, "latest")), "none"),
        (
            Some(release.replace(&format!("IMAGE_VERSION={NEWER}\n"), "")),
            "none",
        ),
        (None, "none"),
    ] {
        let error = written::starts_its_system(&uki_saying(osrel.as_deref(), &line), manifest)
            .expect_err("another version");
        assert!(
            matches!(&error, Error::OtherVersion { said: version, named } if version == said && named == NEWER),
            "{osrel:?}: {}",
            atomos_error::said(&error)
        );
    }
    let error = written::starts_its_system(
        &uki_saying(Some(&common::os_release(RUNNING, declared)), &line),
        manifest,
    )
    .expect_err("another version");
    assert_eq!(
        error.to_string(),
        format!(
            "the UKI's signed os-release says the version {RUNNING}, and the manifest is signed \
             for {NEWER}: an image is the version it says, an image that says none is no \
             version, and nothing is written (decision 0078)"
        )
    );
}

/// Requirement: decision 0097, amended 2026-12-23 -- an update's UKI
/// carries in its signed `.osrel` the digest of what its image declares of
/// whom its machine trusts and how it brakes, and its manifest declares the
/// same, which the velocity brake counted: an image that declares more or
/// other -- an administrator the manifest understates, another recovery
/// key, other limits -- or carries no declaration refuses it. Technique: a
/// breaker for each part of a declaration, and none. Oracle: decision 0097
/// and `atomos_brake::declaration`.
#[test]
fn a_uki_is_held_to_its_manifest_by_what_its_image_declares() {
    let key = PrivateKey::generate().expect("a key");
    let update = Update::of(NEWER, &key);
    let manifest = &update.manifest;
    let declared = &manifest.declared;
    let line = rooted(&manifest.root_hash);
    let named = atomos_hexadecimal::encode(declared.declaration().digest());
    written::starts_its_system(
        &uki_saying(Some(&common::os_release(NEWER, declared)), &line),
        manifest,
    )
    .expect("its declaration");
    let mut more = declared.clone();
    more.administrators.push(stranger("mallory"));
    let recovered = atomos_update::manifest::Declared {
        recovery: Some(
            PrivateKey::generate()
                .expect("a key")
                .public()
                .expect("public"),
        ),
        ..declared.clone()
    };
    let limited = atomos_update::manifest::Declared {
        limits: atomos_brake::limits::Limits::default().with(
            atomos_brake::class::Class::Deletions,
            atomos_brake::limits::Scope::Actor,
            atomos_brake::limits::Limit { hour: 1, day: 1 },
        ),
        ..declared.clone()
    };
    for carried in [&more, &recovered, &limited] {
        let digest = atomos_hexadecimal::encode(carried.declaration().digest());
        let error = written::starts_its_system(
            &uki_saying(Some(&common::os_release(NEWER, carried)), &line),
            manifest,
        )
        .expect_err("understated");
        assert!(
            matches!(&error, Error::Understated { said, named: by } if *said == digest && *by == named),
            "{}",
            atomos_error::said(&error)
        );
    }
    // No declaration at all.
    let undeclared = common::os_release(NEWER, declared)
        .lines()
        .filter(|line| !line.starts_with(atomos_brake::declaration::FIELD))
        .fold(String::new(), |text, line| text + line + "\n");
    let error = written::starts_its_system(&uki_saying(Some(&undeclared), &line), manifest)
        .expect_err("no declaration");
    assert!(
        matches!(&error, Error::Understated { said, .. } if said == "none"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        error.to_string().starts_with(
            "the UKI's signed os-release carries the declaration none, and the manifest declares "
        ),
        "{}",
        atomos_error::said(&error)
    );
}

/// Requirement: decision 0097, amended 2026-12-23 -- a manifest that
/// understates the image it brings, whose UKI carries an administrator the
/// manifest does not declare and the velocity brake did not count, is
/// refused before a byte of it is written (roadmap M8.51): nothing starts
/// it, the slot is as it was, and the version is noted refused, never
/// tried again. And so a
/// UKI that says another version than its manifest. Technique: a breaker
/// end to end through the writer. Oracle: decision 0097.
#[test]
fn a_manifest_that_understates_its_image_is_refused_and_never_tried_again() {
    let understated = refused(Left::Noted, |machine| {
        let update = Update::of(NEWER, &machine.key);
        let mut carried = update.manifest.declared.clone();
        carried.administrators.push(stranger("mallory"));
        let manifest = update.manifest.clone();
        let mut understating = update.declaring(carried);
        understating.manifest.declared = manifest.declared;
        Handing::of(understating.served(machine))
    });
    assert!(
        matches!(understated, Error::Understated { .. }),
        "{}",
        atomos_error::said(&understated)
    );
    assert!(
        atomos_error::said(&understated).contains("which the brake counted it by"),
        "{}",
        atomos_error::said(&understated)
    );
    let other = refused(Left::Noted, |machine| {
        let mut update = Update::of(NEWER, &machine.key);
        update.uki = common::image_uki(
            &update.manifest.root_hash,
            "20261212t0000z",
            &update.manifest.declared,
        );
        update.manifest.uki.bytes = update.uki.len() as u64;
        update.manifest.uki.sha256 = atomos_cryptography::digest::content(&update.uki);
        Handing::of(update.served(machine))
    });
    assert!(
        matches!(&other, Error::OtherVersion { said, named } if said == "20261212t0000z" && named == NEWER),
        "{}",
        atomos_error::said(&other)
    );
}

#[test]
fn a_part_larger_than_its_partition_is_refused() {
    let error = refused(Left::AsItWas, |machine| {
        let mut update = Update::of(NEWER, &machine.key);
        update.system = vec![1; usize::try_from(common::SYSTEM_SECTORS * 512 + 1).expect("small")];
        update.manifest.system.bytes = update.system.len() as u64;
        update.manifest.system.sha256 = atomos_cryptography::digest::content(&update.system);
        Handing::of(update.served(machine))
    });
    assert!(
        error.to_string().contains("free slot's partition"),
        "{}",
        atomos_error::said(&error)
    );
}

/// The ESP's note of a system's beginning on `machine`.
fn note_of(machine: &Machine) -> PathBuf {
    machine.path(&format!("efi/{}", esp::PREFIX))
}

/// `machine`'s update to [`NEWER`] cut after 1000 bytes of its system, and
/// the pass after it: what it wrote, and what it asked, in order.
fn taken_up_after_a_cut(
    machine: &Machine,
    between: impl FnOnce(&Machine),
) -> (written::Written, Vec<String>) {
    let update = Update::of(NEWER, &machine.key);
    let cut = Handing::cutting(update.served(machine), &format!("{NEWER}.root.raw"), 1000);
    let error =
        written::written(&machine.updater(), &cut, common::pass(), SlotName::B).expect_err("cut");
    assert!(
        matches!(error, Error::Cut { .. }),
        "{}",
        atomos_error::said(&error)
    );
    between(machine);
    let handing = Handing::of(update.served(machine));
    let written = written::written(&machine.updater(), &handing, common::pass(), SlotName::B)
        .expect("written");
    let (system, _) = machine.slot_b();
    assert_eq!(&system[..update.system.len()], update.system.as_slice());
    assert!(!note_of(machine).exists());
    (written, handing.names())
}

/// Verifies: REQ-UPDATE-220. Technique: fault-injection, decision-table. Oracle: specification.
///
/// The pass after a cut takes the system up where the cut left it, and asks for
/// the rest alone; one whose note or whose disk does not hold, or whose note is
/// another slot's or another system's, writes the system from its start, and
/// says why where it was to take one up. The fault: the note rewritten, the
/// disk's kept bytes changed, between the two passes. Judged by: the lines the
/// writer asked, [`written::TakenUp`], and the slot's bytes.
#[test]
fn the_pass_after_a_cut_takes_the_system_up_where_the_disk_holds_it_as_noted() {
    // After the manifest and the UKI, admitted before anything is written
    // (roadmap M8.51).
    let asked = |names: &[String]| names[2..].to_vec();
    let machine = Machine::new(None);
    let (written, names) = taken_up_after_a_cut(&machine, |_| {});
    assert_eq!(written.taken_up, TakenUp::At(1000));
    assert_eq!(names[1], format!("{NEWER}.efi"));
    assert_eq!(
        asked(&names),
        [
            format!("{NEWER}.root.raw 1000"),
            format!("{NEWER}.root-verity.raw"),
        ]
    );
    // A note that does not read.
    let machine = Machine::new(None);
    let (written, names) = taken_up_after_a_cut(&machine, |machine| {
        std::fs::write(note_of(machine), b"atomos-update-prefix 1\n").expect("written");
    });
    assert!(
        matches!(&written.taken_up, TakenUp::Unheld(why)
            if why == "line 1 of the note of a system's beginning is not atomos-update-prefix: \
                       the system is written from its start"),
        "{:?}",
        written.taken_up
    );
    assert_eq!(asked(&names)[0], format!("{NEWER}.root.raw"));
    // The disk holding other bytes than the cut left there.
    let machine = Machine::new(None);
    let (written, names) = taken_up_after_a_cut(&machine, |machine| {
        let mut system = std::fs::read(machine.path("dev/vda4")).expect("system B");
        system[10] ^= 1;
        std::fs::write(machine.path("dev/vda4"), system).expect("written");
    });
    assert!(
        matches!(&written.taken_up, TakenUp::Unheld(why)
            if why.starts_with("the first 1000 bytes of the system on ")
                && why.ends_with("do not read back as they were written: the system is \
                                  written from its start")),
        "{:?}",
        written.taken_up
    );
    assert_eq!(asked(&names)[0], format!("{NEWER}.root.raw"));
    // A note of the other slot's, and of another system.
    let others: [fn(&mut Prefix); 2] = [
        |prefix| prefix.slot = SlotName::A,
        |prefix| prefix.system.sha256[0] ^= 1,
    ];
    for other in others {
        let machine = Machine::new(None);
        let (written, names) = taken_up_after_a_cut(&machine, |machine| {
            let mut prefix = esp::Esp::at(&machine.path("efi"))
                .prefix()
                .expect("read")
                .expect("noted")
                .expect("a note that reads");
            other(&mut prefix);
            std::fs::write(note_of(machine), prefix.text()).expect("written");
        });
        assert_eq!(written.taken_up, TakenUp::Start);
        assert_eq!(asked(&names)[0], format!("{NEWER}.root.raw"));
    }
}

/// Verifies: REQ-UPDATE-218. Technique: fault-injection. Oracle: specification.
///
/// A beginning that cannot be noted is not kept: the slot is cleared, as for
/// any other failure, so that no partition holds bytes nothing names. The
/// fault: a directory where the note goes, made as the system is asked for.
/// Judged by: slot B's bytes and the ESP.
#[test]
fn a_cut_whose_beginning_cannot_be_noted_clears_the_slot() {
    let error = refused(Left::Cleared { noted: false }, |machine| {
        // The third question is the system's -- after the manifest's and
        // the UKI's, admitted first -- once the pass read that nothing is
        // noted.
        let note = note_of(machine);
        let questions = std::cell::Cell::new(0);
        let mut handing =
            Handing::seeing(Update::of(NEWER, &machine.key).served(machine), move || {
                questions.set(questions.get() + 1);
                if questions.get() == 3 {
                    std::fs::create_dir_all(note.join("kept")).expect("made");
                }
                String::new()
            });
        handing.cut = Some((format!("{NEWER}.root.raw"), 1000));
        handing
    });
    assert!(
        matches!(error, Error::Cut { .. }),
        "{}",
        atomos_error::said(&error)
    );
}

/// Verifies: REQ-UPDATE-218, REQ-UPDATE-221. Technique: fault-injection, decision-table. Oracle: specification.
///
/// A pass that takes a system up and is cut again: where more of it came,
/// what came is noted on from the beginning taken up; where not a byte
/// more came, it is refused, never noted again to be taken up as it was,
/// and the slot cleared, the version not noted.
#[test]
fn a_pass_that_takes_a_system_up_and_is_cut_again_notes_on_only_where_more_came() {
    let cut_after_1000 = |machine: &Machine| {
        let cut = Handing::cutting(
            Update::of(NEWER, &machine.key).served(machine),
            &format!("{NEWER}.root.raw"),
            1000,
        );
        let error = written::written(&machine.updater(), &cut, common::pass(), SlotName::B)
            .expect_err("cut");
        assert!(
            matches!(error, Error::Cut { .. }),
            "{}",
            atomos_error::said(&error)
        );
    };
    let error = refused(Left::Begun { bytes: 3000 }, |machine| {
        cut_after_1000(machine);
        Handing::cutting(
            Update::of(NEWER, &machine.key).served(machine),
            &format!("{NEWER}.root.raw"),
            2000,
        )
    });
    assert!(
        error
            .to_string()
            .contains("cut after 3000 of its 60000 bytes"),
        "{}",
        atomos_error::said(&error)
    );
    let error = refused(Left::Cleared { noted: false }, |machine| {
        cut_after_1000(machine);
        Handing::cutting(
            Update::of(NEWER, &machine.key).served(machine),
            &format!("{NEWER}.root.raw"),
            0,
        )
    });
    assert!(
        matches!(error, Error::Resumed { from: 1000, .. }),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        error.to_string().starts_with(
            "the system taken up at byte 1000, past what a push cut short left, does not \
             complete it as the manifest says"
        ),
        "{}",
        atomos_error::said(&error)
    );
}

/// Verifies: REQ-UPDATE-218. Technique: boundary, fault-injection. Oracle: specification.
///
/// A connection cut after the system's last byte, before its end was said:
/// all of it came, and there is no beginning to take up -- the slot
/// cleared, as for any other cut, and the version not noted.
#[test]
fn a_system_that_all_came_cut_before_its_end_is_no_beginning() {
    let error = refused(Left::Cleared { noted: false }, |machine| {
        Handing::cutting(
            Update::of(NEWER, &machine.key).served(machine),
            &format!("{NEWER}.root.raw"),
            60_000,
        )
    });
    assert!(
        matches!(error, Error::Asked { .. }),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_part_cut_short_is_tried_again() {
    // A connection that stops answering is no fault of the version's: it is
    // taken again when it is pushed again. A part whose connection is cut,
    // one the administrator's copy of is not all there, handed over whole,
    // and one the command does not have -- it hands nothing.
    // Cut in the system: what was written of it kept (roadmap M9.82).
    let error = refused(Left::Begun { bytes: 1000 }, |machine| {
        Handing::cutting(
            Update::of(NEWER, &machine.key).served(machine),
            &format!("{NEWER}.root.raw"),
            1000,
        )
    });
    assert!(
        matches!(error, Error::Cut { .. }),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(
        error.to_string(),
        format!(
            "asking for the {NEWER}.root.raw, cut after 1000 of its 60000 bytes: those are kept \
             in the free slot for the next push to take up, and nothing starts the slot"
        )
    );
    let error = refused(Left::Begun { bytes: 1000 }, |machine| {
        let mut served = Update::of(NEWER, &machine.key).served(machine);
        served
            .get_mut(&format!("{NEWER}.root.raw"))
            .expect("served")
            .truncate(1000);
        Handing::of(served)
    });
    assert!(
        matches!(error, Error::Cut { .. }),
        "{}",
        atomos_error::said(&error)
    );
    // Cut before a byte of the system came: nothing to keep.
    let error = refused(Left::Cleared { noted: false }, |machine| {
        Handing::cutting(
            Update::of(NEWER, &machine.key).served(machine),
            &format!("{NEWER}.root.raw"),
            0,
        )
    });
    assert!(
        matches!(error, Error::Asked { .. }),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        error
            .to_string()
            .starts_with(&format!("asking for the {NEWER}.root.raw")),
        "{}",
        atomos_error::said(&error)
    );
    // The UKI, asked first: nothing written.
    let error = refused(Left::AsItWas, |machine| {
        Handing::cutting(
            Update::of(NEWER, &machine.key).served(machine),
            &format!("{NEWER}.efi"),
            2,
        )
    });
    assert!(
        matches!(error, Error::Asked { .. }),
        "{}",
        atomos_error::said(&error)
    );
    let error = refused(Left::Cleared { noted: false }, |machine| {
        let mut served = Update::of(NEWER, &machine.key).served(machine);
        served.remove(&format!("{NEWER}.root-verity.raw"));
        Handing::of(served)
    });
    assert!(
        error
            .to_string()
            .starts_with(&format!("asking for the {NEWER}.root-verity.raw")),
        "{}",
        atomos_error::said(&error)
    );
    let error = refused(Left::AsItWas, |machine| {
        let mut served = Update::of(NEWER, &machine.key).served(machine);
        served.remove(&format!("{NEWER}.efi"));
        Handing::of(served)
    });
    assert!(
        matches!(error, Error::Asked { .. }),
        "{}",
        atomos_error::said(&error)
    );
    // The connection gone once the manifest came: the UKI not even
    // asked, and nothing written.
    let error = refused(Left::AsItWas, |machine| {
        let mut handing = Handing::of(Update::of(NEWER, &machine.key).served(machine));
        handing.gone_after = Some(1);
        handing
    });
    assert!(
        matches!(error, Error::Asked { .. }),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_manifest_that_does_not_come_whole_is_tried_again() {
    // A command that hands nothing at all: the manifest asked for, and
    // nothing handed over.
    let error = refused(Left::AsItWas, |_| {
        Handing::of(std::collections::BTreeMap::new())
    });
    assert!(
        matches!(error, Error::Asked { .. }),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        error.to_string().contains("the manifest"),
        "{}",
        atomos_error::said(&error)
    );
    let error = refused(Left::AsItWas, |machine| {
        Handing::cutting(
            Update::of(NEWER, &machine.key).served(machine),
            "manifest",
            20,
        )
    });
    assert!(
        matches!(error, Error::Asked { .. }),
        "{}",
        atomos_error::said(&error)
    );
}

/// Verifies: REQ-UPDATE-37. Technique: state-transition. Oracle: specification.
#[test]
fn a_version_in_place_never_started_beside_one_counting_none_is_started_into_nothing_written() {
    // The write done, and the machine not started again since -- or a
    // person who started the running version once at the boot loader's
    // menu: the new UKI in place with all its tries, the running one
    // counting no boots, never renamed. Nothing is written, and the machine
    // is started again into it, as after the write (decision 0067).
    let machine = Machine::new(Some(BEFORE));
    let update = Update::of(NEWER, &machine.key);
    let handing = Handing::of(update.served(&machine));
    let first = written::written(&machine.updater(), &handing, common::pass(), SlotName::B)
        .expect("written");
    let (esp, slot_b) = (machine.esp_hashed(), machine.slot_b());
    // Signed following a publication the machine did not take last: no
    // more started into than written (REQ-UPDATE-280).
    let stale = Handing::of(update.following(Some([9; 32]), &machine.key));
    let error = written::written(&machine.updater(), &stale, common::pass(), SlotName::B)
        .expect_err("superseded");
    assert!(
        matches!(error, Error::Superseded { .. }),
        "{}",
        atomos_error::said(&error)
    );
    let handing = Handing::of(update.served(&machine));
    assert!(matches!(
        written::newest(&machine.updater(), &handing, common::pass()),
        Ok(Newest::Unstarted { ref version, ref running, .. })
            if version == NEWER && running == RUNNING
    ));
    let again = written::written(&machine.updater(), &handing, common::pass(), SlotName::B)
        .expect("started into");
    assert_eq!(again.version, NEWER);
    assert_eq!((&again.system, &again.uki), (&first.system, &first.uki));
    assert_eq!(again.signer, first.signer);
    assert_eq!(again.untidy, Vec::<String>::new());
    // Only the manifests asked, twice: nothing written again.
    assert!(
        handing.names().iter().all(|name| name == "manifest"),
        "{:?}",
        handing.names()
    );
    assert_eq!(machine.esp_hashed(), esp);
    assert!(machine.slot_b() == slot_b, "slot B written again");
    assert_eq!(started_next(&machine), disk::boot_image(NEWER));
}

/// Verifies: REQ-UPDATE-38. Technique: state-transition. Oracle: specification.
#[test]
fn a_version_in_place_never_started_beside_one_counted_is_written_already() {
    // The running version's UKI under a count with no boot counted on it:
    // no start of the version before is assured after the new one's, and
    // the writer leaves the new one to the machine's next start, nothing
    // asked again.
    let machine = Machine::new(Some(BEFORE));
    let update = Update::of(NEWER, &machine.key);
    let handing = Handing::of(update.served(&machine));
    written::written(&machine.updater(), &handing, common::pass(), SlotName::B).expect("written");
    let listed = |name: &str| entry(&machine, name);
    moved(
        Name::path(&listed(&format!("atomos_{RUNNING}.conf"))),
        Name::path(&listed(&format!("atomos_{RUNNING}+1.conf"))),
        Existing::Refused,
    )
    .expect("renamed");
    let (esp, slot_b) = (machine.esp_hashed(), machine.slot_b());
    let handing = Handing::of(update.served(&machine));
    assert!(matches!(
        written::newest(&machine.updater(), &handing, common::pass()),
        Ok(Newest::Passed { ref version, ref running, tried: false })
            if version == NEWER && running == RUNNING
    ));
    let error = written::written(&machine.updater(), &handing, common::pass(), SlotName::B)
        .expect_err("written already");
    assert!(
        error.to_string().contains("was never started"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        handing.names().iter().all(|name| name == "manifest"),
        "{:?}",
        handing.names()
    );
    assert_eq!(machine.esp_hashed(), esp);
    assert!(machine.slot_b() == slot_b, "slot B written again");
}

#[test]
fn a_uki_that_cannot_be_put_in_place_leaves_the_slot_cleared() {
    // Where the UKI goes, something the ESP will not write over.
    let machine = Machine::new(None);
    let blocking = format!("efi/{}/kept", disk::boot_image(NEWER));
    machine.write(&blocking, b"not to be written over");
    let handing = Handing::of(Update::of(NEWER, &machine.key).served(&machine));
    let error = written::written(&machine.updater(), &handing, common::pass(), SlotName::B)
        .expect_err("refused");
    assert!(
        error.to_string().contains("putting the UKI in place"),
        "{}",
        atomos_error::said(&error)
    );
    let (system, verity) = machine.slot_b();
    assert!(system.iter().chain(&verity).all(|byte| *byte == 0));
    assert!(machine.path(&blocking).exists());
    assert!(!image(&machine, &format!("{NEWER}.new")).exists());
    assert!(!entry(&machine, &format!("atomos_{NEWER}+3-0.conf")).exists());
}

#[test]
fn a_version_a_cut_rename_left_under_two_names_is_never_staged_and_renamed_aside() {
    // The UKI of a version under its staged name and the one it was put in
    // place under, as a power cut while it was renamed leaves them: staging
    // it again, or taking either away, would give back the chain both may
    // share. It is in place, its entries beside it, so not written again:
    // the machine is started again into it, whose start makes the two names
    // one. The UKI the version is signed for, as a write leaves it: taken
    // again only as that image (roadmap M5.244).
    let machine = Machine::new(None);
    let update = Update::of(NEWER, &machine.key);
    let placed = format!("efi/{}", disk::boot_image(NEWER));
    let staged = format!("efi/{}/{NEWER}.new", disk::BOOT_IMAGES);
    machine.write(&placed, &update.uki);
    machine.write(&staged, &update.uki);
    machine.entries_of(NEWER, "+3-0");
    let (esp, slot_b) = (machine.esp_hashed(), machine.slot_b());
    let handing = Handing::of(update.served(&machine));
    let started = written::written(&machine.updater(), &handing, common::pass(), SlotName::B)
        .expect("started into");
    assert_eq!(started.uki, machine.path(&placed));
    assert_eq!(machine.esp_hashed(), esp);
    assert!(machine.slot_b() == slot_b, "slot B changed");
    // A later version written over its slot: its entries taken away and
    // its UKI renamed aside, so that it starts nothing, both of the UKI's
    // names kept, and said.
    let later = "20261213t1300z";
    let handing = Handing::of(Update::of(later, &machine.key).served(&machine));
    let written = written::written(&machine.updater(), &handing, common::pass(), SlotName::B)
        .expect("written");
    assert!(!machine.path(&placed).exists());
    assert!(machine.path(&staged).exists());
    assert!(!entry(&machine, &format!("atomos_{NEWER}+3-0.conf")).exists());
    assert!(!entry(&machine, &format!("atomos_{NEWER}-setup.conf")).exists());
    assert_eq!(
        std::fs::read(image(&machine, &format!("{NEWER}{}", esp::DOUBLED))).expect("aside"),
        Update::of(NEWER, &machine.key).uki
    );
    assert!(
        written
            .untidy
            .iter()
            .any(|said| said.starts_with(&format!("the UKI of {NEWER} is on the ESP"))),
        "{:?}",
        written.untidy
    );
    // Asked for again -- the newer one withdrawn: not staged over the chain
    // the name aside may share, nothing taken away, until the next start
    // makes the two one.
    let (esp, slot_a) = (machine.esp_hashed(), machine.slot_b());
    let handing = Handing::of(Update::of(NEWER, &machine.key).served(&machine));
    let error = written::written(&machine.updater(), &handing, common::pass(), SlotName::B)
        .expect_err("doubled");
    assert!(
        error.to_string().contains("under its staged one"),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(machine.esp_hashed(), esp);
    assert!(machine.slot_b() == slot_a, "slot B changed");
    // Made one at a start, the staged name kept: the name aside goes with
    // the next write's tidying, a name of its own -- and the staged one.
    std::fs::remove_file(image(&machine, &format!("{NEWER}{}", esp::DOUBLED)))
        .expect("forgotten at a start");
    written::written(&machine.updater(), &handing, common::pass(), SlotName::B).expect("written");
    assert!(!machine.path(&staged).exists());
}

#[test]
fn a_boot_loader_told_to_start_another_entry_keeps_a_version_from_being_written() {
    // `bootctl set-default` of the version that runs, from long ago: a
    // version written would never be started, or never kept -- so nothing
    // is written, and the cause is said.
    let machine = Machine::new(None);
    let pinned = atomos_uefi_variables::Value::text_of(
        atomos_uefi_variables::Attributes::PERSISTENT_RUNTIME,
        &format!("atomos_{RUNNING}.conf"),
    );
    machine.write(
        &format!(
            "{}/{}",
            atomos_uefi_variables::EFIVARS.trim_start_matches('/'),
            atomos_uefi_identifiers::Variable::LOADER_ENTRY_DEFAULT.file_name()
        ),
        pinned.bytes(),
    );
    let (esp, slot_b) = (machine.esp_hashed(), machine.slot_b());
    let handing = Handing::of(Update::of(NEWER, &machine.key).served(&machine));
    let error = written::newest(&machine.updater(), &handing, common::pass()).expect_err("pinned");
    assert!(
        error.to_string().contains(&format!(
            "LoaderEntryDefault tells the boot loader to start atomos_{RUNNING}.conf"
        )),
        "{}",
        atomos_error::said(&error)
    );
    let error = written::written(&machine.updater(), &handing, common::pass(), SlotName::B)
        .expect_err("pinned");
    assert!(
        error.to_string().contains("is not written"),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(machine.esp_hashed(), esp);
    assert!(machine.slot_b() == slot_b, "slot B changed");
}

#[test]
fn a_staged_uki_under_an_alias_keeps_anything_from_being_taken_away_or_written() {
    // A staged UKI whose long name's pieces a power cut left deleted, so
    // that it is listed under its alias: whose chain it shares the kernel's
    // driver does not say, so nothing is tidied away or written.
    let machine = Machine::new(None);
    let alias = format!("efi/{}/20261~1.NEW", disk::BOOT_IMAGES);
    machine.write(&alias, b"a staged UKI");
    machine.write(&format!("efi/{}", disk::boot_image(BEFORE)), b"the slot's");
    let (esp, slot_b) = (machine.esp_hashed(), machine.slot_b());
    let handing = Handing::of(Update::of(NEWER, &machine.key).served(&machine));
    let error = written::written(&machine.updater(), &handing, common::pass(), SlotName::B)
        .expect_err("aliased");
    assert!(
        error.to_string().contains("under the alias"),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(machine.esp_hashed(), esp);
    assert!(machine.slot_b() == slot_b, "slot B changed");
    // In small letters, as the driver may show it, too.
    moved(
        Name::path(&machine.path(&alias)),
        Name::path(&image(&machine, "20261~1.new")),
        Existing::Refused,
    )
    .expect("renamed");
    assert!(
        written::written(&machine.updater(), &handing, common::pass(), SlotName::B)
            .expect_err("aliased")
            .to_string()
            .contains("under the alias")
    );
}

#[test]
fn a_version_written_and_never_started_is_taken_again_and_one_passed_over_is_not() {
    // Requirement: roadmap M5.244 -- a restart not admitted leaves the
    // version laid, beside the running one counting no boots, and the next
    // push of it takes it: nothing written again, the machine started into
    // it -- only as the very image signed for now. Technique: state
    // transitions over the ESP: written and never started, then marked good
    // and passed over; and another image of the same version.
    // Oracle: what the writer asks and changes.
    let machine = Machine::new(None);
    let handing = Handing::of(Update::of(NEWER, &machine.key).served(&machine));
    let first = written::written(&machine.updater(), &handing, common::pass(), SlotName::B)
        .expect("written");
    let (esp, slot_b) = (machine.esp_hashed(), machine.slot_b());
    // Never started: under the name it was put in place under.
    assert!(matches!(
        written::newest(&machine.updater(), &handing, common::pass()).expect("asked"),
        Newest::Unstarted { ref version, ref running, .. }
            if version == NEWER && running == RUNNING
    ));
    let laid =
        written::written(&machine.updater(), &handing, common::pass(), SlotName::B).expect("laid");
    assert_eq!((laid.version, laid.uki), (first.version, first.uki));
    assert_eq!(machine.esp_hashed(), esp);
    assert!(machine.slot_b() == slot_b, "slot B changed");
    // Another image of the same version, built anew -- another system, its
    // UKI naming another root hash -- is not the one laid: refused, as
    // written already and never started.
    let mut rebuilt = Update::of(NEWER, &machine.key);
    rebuilt.manifest.root_hash = [0x6b; 32];
    let declared = rebuilt.manifest.declared.clone();
    let rebuilt = Handing::of(rebuilt.declaring(declared).served(&machine));
    assert!(matches!(
        written::newest(&machine.updater(), &rebuilt, common::pass()).expect("asked"),
        Newest::Passed { tried: false, .. }
    ));
    // Written and passed over -- the machine started the version before
    // again, chosen over it, as a person at the menu does once it was
    // tried: the next pass writes nothing, rather than write it and start
    // the machine again for ever.
    // Marked good, and passed over since: the same.
    let placed = entry(&machine, &format!("atomos_{NEWER}+3-0.conf"));
    let blessed = entry(&machine, &format!("atomos_{NEWER}.conf"));
    moved(Name::path(&placed), Name::path(&blessed), Existing::Refused).expect("blessed");
    assert!(matches!(
        written::newest(&machine.updater(), &handing, common::pass()).expect("asked"),
        Newest::Passed { tried: true, .. }
    ));
    let error = written::written(&machine.updater(), &handing, common::pass(), SlotName::B)
        .expect_err("passed");
    assert!(
        error.to_string().contains("was started after it"),
        "{}",
        atomos_error::said(&error)
    );
    // Out of tries: failed, as before.
    moved(
        Name::path(&blessed),
        Name::path(&entry(&machine, &format!("ATOMOS_{NEWER}+0-3.CONF"))),
        Existing::Refused,
    )
    .expect("used up");
    assert!(matches!(
        written::newest(&machine.updater(), &handing, common::pass()).expect("asked"),
        Newest::Failed { .. }
    ));
}

#[test]
fn a_partition_that_cannot_be_opened_or_a_slot_unlinked_writes_nothing() {
    let machine = Machine::new(None);
    std::fs::remove_file(machine.path("dev/vda5")).expect("removed");
    std::fs::create_dir(machine.path("dev/vda5")).expect("a directory");
    let handing = Handing::of(Update::of(NEWER, &machine.key).served(&machine));
    let error = written::written(&machine.updater(), &handing, common::pass(), SlotName::B)
        .expect_err("refused");
    assert!(
        error.to_string().starts_with("opening"),
        "{}",
        atomos_error::said(&error)
    );
    // A partition that opens and has no end to measure: a pipe.
    std::fs::remove_dir(machine.path("dev/vda5")).expect("removed");
    atomos_syscall::fs::mknodat(
        atomos_syscall::fs::CWD,
        machine.path("dev/vda5"),
        atomos_syscall::fs::FileType::Fifo,
        atomos_syscall::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .expect("a pipe");
    let error = written::written(&machine.updater(), &handing, common::pass(), SlotName::B)
        .expect_err("refused");
    assert!(
        error.to_string().starts_with("asking the size of"),
        "{}",
        atomos_error::said(&error)
    );
    // No link udev made for the slot: no slot to tell free.
    std::fs::remove_file(machine.path("dev/disk/atomos/b-verity")).expect("removed");
    let error = written::written(&machine.updater(), &handing, common::pass(), SlotName::B)
        .expect_err("refused");
    assert!(
        atomos_error::said(&error).contains("dev/disk/atomos/b-verity"),
        "{}",
        atomos_error::said(&error)
    );
}

/// What a device a test stands in fails at.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Failing {
    Nothing,
    Settling,
    Loading,
}

/// A device that writes, and reads back what `spoiled` makes of it -- or
/// fails where `failing` says.
struct Spoiling {
    file: std::fs::File,
    spoiled: fn(&mut [u8]),
    failing: Failing,
}

impl Source for Spoiling {
    fn load(&self, bytes: &mut [u8], at: u64) -> std::io::Result<()> {
        if self.failing == Failing::Loading {
            return Err(std::io::Error::other("the disk went away"));
        }
        self.file.load(bytes, at)?;
        (self.spoiled)(bytes);
        Ok(())
    }
}

impl Medium for Spoiling {
    fn store(&self, bytes: &[u8], at: u64) -> std::io::Result<()> {
        self.file.store(bytes, at)
    }

    fn settled(&self) -> std::io::Result<()> {
        if self.failing == Failing::Settling {
            return Err(std::io::Error::other("the disk went away"));
        }
        self.file.settled()
    }
}

#[test]
fn a_disk_that_reads_back_other_bytes_than_were_written_is_said() {
    let machine = Machine::new(None);
    let update = Update::of(NEWER, &machine.key);
    let handing = Handing::of(update.served(&machine));
    let partition = |spoiled: fn(&mut [u8]), failing| Spoiling {
        file: std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(machine.path("dev/vda4"))
            .expect("system B"),
        spoiled,
        failing,
    };
    let at = machine.path("dev/vda4");
    let spoiled = partition(|bytes| bytes[0] ^= 1, Failing::Nothing);
    let error = written::part_written(
        (&spoiled, &at),
        &update.manifest,
        Part::System,
        &handing,
        Begun::default(),
    )
    .expect_err("spoiled");
    assert!(
        matches!(error, Error::ReadBack { .. }),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        error.to_string().contains("disk is failing"),
        "{}",
        atomos_error::said(&error)
    );
    let unsettled = partition(|_| {}, Failing::Settling);
    let error = written::part_written(
        (&unsettled, &at),
        &update.manifest,
        Part::System,
        &handing,
        Begun::default(),
    )
    .expect_err("gone");
    assert!(
        error.to_string().starts_with("settling"),
        "{}",
        atomos_error::said(&error)
    );
    let unread = partition(|_| {}, Failing::Loading);
    let error = written::part_written(
        (&unread, &at),
        &update.manifest,
        Part::System,
        &handing,
        Begun::default(),
    )
    .expect_err("gone");
    assert!(
        error.to_string().starts_with("reading back"),
        "{}",
        atomos_error::said(&error)
    );
    // One that cannot be read back at all, being shorter than it was said.
    let short = Spoiling {
        file: std::fs::File::open(machine.path(&format!("efi/{}", disk::boot_image(RUNNING))))
            .expect("a short file"),
        spoiled: |_| {},
        failing: Failing::Nothing,
    };
    let error = written::part_written(
        (&short, &at),
        &update.manifest,
        Part::System,
        &handing,
        Begun::default(),
    )
    .expect_err("short");
    assert!(
        error.to_string().starts_with("writing"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_slot_is_cleared_at_both_ends_and_no_further() {
    let machine = Machine::new(None);
    let length = 3 * CLEARED;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(machine.path("dev/large"))
        .expect("a device");
    file.set_len(length).expect("its size");
    file.store(&vec![0xee; usize::try_from(length).expect("small")], 0)
        .expect("written");
    written::cleared(&file, length).expect("cleared");
    let bytes = std::fs::read(machine.path("dev/large")).expect("read");
    let cleared = usize::try_from(CLEARED).expect("small");
    assert!(bytes[..cleared].iter().all(|byte| *byte == 0));
    assert!(bytes[cleared..2 * cleared].iter().all(|byte| *byte == 0xee));
    assert!(bytes[2 * cleared..].iter().all(|byte| *byte == 0));
    let device = Spoiling {
        file: std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(machine.path("dev/large"))
            .expect("a device"),
        spoiled: |_| {},
        failing: Failing::Settling,
    };
    assert!(written::cleared(&device, length).is_err());
}

#[test]
fn a_machine_whose_minimum_is_unread_is_offered_nothing_whatever_its_report_says() {
    // The report says what the machine runs whatever its TPM (`minimum
    // unread`); the writer believes no version without the minimum, and
    // asks for nothing: a TPM whose owner another system set, whose unit
    // recorded the refusal, and one whose unit has not run.
    let directory = atomos_image::floor::DIRECTORY.trim_start_matches('/');
    let failed = format!("{directory}/{}", atomos_image::floor::FAILED);
    let machine = Machine::new(None);
    machine.write(&failed, "TPM2_NV_Read: 0x9a2, an authorization failure\n");
    let handing = Handing::of(Update::of(NEWER, &machine.key).served(&machine));
    let refused =
        written::newest(&machine.updater(), &handing, common::pass()).expect_err("no minimum");
    assert!(matches!(refused, Error::Machine(_)), "{refused:?}");
    assert!(handing.names().is_empty(), "{:?}", handing.names());
    std::fs::remove_dir_all(machine.path(directory)).expect("removed");
    let refused =
        written::newest(&machine.updater(), &handing, common::pass()).expect_err("no minimum");
    assert!(
        atomos_error::said(&refused).contains(atomos_image::floor::DIRECTORY),
        "{}",
        atomos_error::said(&refused)
    );
    assert!(handing.names().is_empty(), "{:?}", handing.names());
}

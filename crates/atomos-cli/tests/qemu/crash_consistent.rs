// SPDX-License-Identifier: Apache-2.0

//! Crash consistency at the block layer, stage 3 (roadmap M0.136, decision
//! 0259 §6, D-20261230-0810): a machine's disk recorded beneath its device
//! by QEMU's `blklogwrites` while atomos writes what it must never leave
//! half-written, and rebuilt from the record at every flush -- each point
//! a power cut may leave the disk at, as `CrashMonkey` and xfstests'
//! generic/482 rebuild it -- each point held to the writer's invariant.
//!
//! **The vault's installation** (decision 0258 as amended; D-20261224-0120):
//! atomos Setup's stand-in, at a machine's first start, makes the device's
//! key, puts the vault's master key wrapped under it on the ESP -- and its
//! escrow, where the image carries a recovery key -- and seals the key
//! last. At every point each of the files the installation ended with is
//! absent or the very bytes it ended with -- never a part of them, never
//! another's -- and a seal is never there without the others: a start
//! finds the vault as it was last sealed, or no seal and installs again,
//! never a seal it cannot open.
//!
//! **An update** (decisions 0061, 0067 and 0098): the installed machine
//! started again, its second version pushed by `atomos publish`, started
//! on trial and marked good. At every point the UKI systemd-boot would
//! start is the old version's or the new one's, byte for byte, never
//! neither, and the slot it starts from holds that version's system and
//! verity whole -- the old slot as the update found it, the new as the
//! update left it; and the machine started from the last point of the old
//! version and from the first of the new comes up on each, every claim of
//! its asked.
//!
//! **A pool's change** (decision 0054; openzfs/zfs#20273): a pool made,
//! changed act by act, trimmed and exported on a recorded disk beside the
//! pooled machine, and the record replayed in the machine on its next
//! start to every flush, each point imported without force and scrubbed:
//! it holds the acts of the point before or more, whole, never neither,
//! its discards replayed as zeros.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::collections::BTreeMap;
use std::path::Path;

use atomos_boot_disk::sector::Size;
use atomos_config::schema::vault::SEALED;
use atomos_fat::edit::Editor;
use atomos_qemu::machine;
use atomos_qemu::write_log::{Log, Point};
use atomos_testkit::qemu::{self, Firmware, Machines, booted_from, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::image_at_most;
use crate::acceptance::booted::tail;
use crate::acceptance::crash_points::{
    Parts, Recording, Refused, STARTED_FROM, State, chain_cut, copied_as, esp_changed, esp_files,
    flipped, merged, on, restored_span, same_within, slots_of, touched,
};
use crate::acceptance::pooled::{ORDINARY, changes_its_pool_whole_at_any_flush};
use crate::acceptance::sealed::{Sealed, sealed_by_its_tpm, sealed_started_on, the_firmware};
use crate::acceptance::slots::{Started, starting};

/// The installation's files on the ESP, as the ESP's own paths: the seal,
/// and beside it the master wrap and the escrow (`atomos_tpm::device`'s
/// `MASTER` and `ESCROW`), named here again as the test's own reading of
/// the layout, in the order the installation puts them, the seal last.
fn installation_s_files() -> [String; 3] {
    let seal = Path::new(SEALED);
    ["escrow", "master", "vault.tpm"].map(|name| {
        seal.with_file_name(name)
            .strip_prefix("/efi")
            .expect("on the ESP")
            .display()
            .to_string()
    })
}

/// A breaker's change of an ESP, through the one FAT implementation's
/// editor.
type Breaking<'a> = &'a dyn Fn(&mut Editor<'_>) -> Result<(), atomos_fat::edit::Error>;

/// Which of the installation's `files` the ESP of the raw disk at `disk`,
/// its partition `esp` a start and a length in bytes, holds, each the
/// bytes of `installed`'s, in their order, the seal last -- each read as a
/// start reads it, through its directory alone.
///
/// # Errors
///
/// Why the disk breaks the installation's invariant: its directories do
/// not read, a file is there and not the installation's -- another's
/// bytes, or a chain that does not hold it -- or the seal is there without
/// the others.
fn installation_held(
    disk: &Path,
    esp: (u64, u64),
    files: &[String],
    installed: &[Vec<u8>],
) -> Result<Vec<bool>, String> {
    let mut directories: Vec<&str> = files
        .iter()
        .filter_map(|file| file.rsplit_once('/').map(|(directory, _)| directory))
        .collect();
    directories.dedup();
    let found = esp_files(disk, esp, &directories)?;
    let mut held = vec![false; files.len()];
    for ((file, whole), kept) in files.iter().zip(installed).zip(&mut held) {
        if let Some(one) = found.iter().find(|one| one.path.eq_ignore_ascii_case(file)) {
            if !one.whole || one.contents != *whole {
                return Err(format!(
                    "{file} is neither absent nor the installation's ({} bytes of {}{})",
                    one.contents.len(),
                    whole.len(),
                    if one.whole { "" } else { ", its chain broken" }
                ));
            }
            *kept = true;
        }
    }
    if let Some((true, beside)) = held.split_last()
        && beside.contains(&false)
    {
        return Err(format!("a seal without the files beside it ({held:?})"));
    }
    Ok(held)
}

/// The installation's rules, as [`installation_held`] says each broken.
const INSTALLATION_S_RULES: [&str; 2] = [
    "is neither absent nor the installation's",
    "a seal without the files beside it",
];

/// Verifies: REQ-VAULT-57, REQ-UPDATE-180, REQ-TEST-90. Technique: state
/// transition over every crash point (each flush and the end of each
/// record) and every state between two (bootheal's §10.6: each part of a
/// window's writes on the medium or not, a write torn), metamorphic (a
/// record replayed to its end is the disk the machine left). Oracle: the
/// installation's invariant (`atomos_tpm::device`, D-20261224-0120): each
/// file absent or the bytes the installation ended with, a seal only
/// beside the others; the update's (decision 0067): the old version or the
/// new, its slot whole, and a machine that comes up on it. Breakers: the
/// writers' own records with a flush skipped -- the installation's between
/// its files and its seal, the update's between its slot and its switch --
/// each refused at the point it was skipped before.
#[test]
fn a_vault_installed_and_a_version_pushed_leave_at_any_flush_their_old_state_or_their_new() {
    // The sealed machine, one start at a time: each is gone before the next.
    let _machines = qemu::declared(Machines::of(
        1,
        qemu::MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let sealed = sealed_by_its_tpm(&at);
    let firmware = the_firmware(&at, false);
    let recorded = Recording::of(&sealed.disk, &at, "installed");

    // Setup's start, recorded: the stand-in installs the vault and the
    // machine starts again, which ends it here.
    let Started { mut machine, .. } = sealed_started_on(
        &recorded.given(on_512(&sealed.disk)),
        &at,
        &firmware,
        machine::Reboot::Ends,
    );
    let setup = plain(&machine.finished(Timeout::Boot.duration() * 2));
    drop(machine);
    assert!(
        setup.contains(&atomos_test_image::fitting::setup_installed()),
        "{}",
        tail(&setup)
    );

    // The files the installation ended with: the seal, and of the others
    // those it wrote -- an escrow only where the image carries a recovery
    // key, which this one does not say it does.
    let ended = atomos_image::read::esp(&recorded.disk).expect("the ESP the machine left");
    let esp = (ended.at, ended.size);
    let (files, installed): (Vec<String>, Vec<Vec<u8>>) = installation_s_files()
        .into_iter()
        .filter_map(|file| on(&ended, &file).map(|bytes| (file, bytes)))
        .unzip();
    assert!(
        files.len() >= 2 && files.last().is_some_and(|file| file.ends_with("vault.tpm")),
        "the seal and a master wrap on the ESP left: {files:?}"
    );
    let installation = SealedInstallation {
        recorded: &recorded,
        esp,
        files: &files,
        installed: &installed,
    };
    let states = installation.judged_at_every_point(&at);
    installation.varied_between_the_points(&at);
    installation.broken_is_refused(&at, &states);
    let sealed_at = states
        .iter()
        .find(|(_, held)| held.iter().all(|held| *held))
        .map(|(point, _)| *point)
        .expect("a point sealed");
    first_sealed_opens(&at, &recorded, &firmware, sealed_at);

    pushed_at_any_flush(&at, &sealed, &recorded.disk);
}

/// The vault's installation recorded: the record, the ESP's partition, and
/// the files the installation ended with, the seal last, and their bytes.
struct SealedInstallation<'a> {
    /// The record of the disk installed.
    recorded: &'a Recording,
    /// The ESP's partition, a start and a length in bytes.
    esp: (u64, u64),
    /// The installation's files, the seal last.
    files: &'a [String],
    /// Their bytes as the installation ended.
    installed: &'a [Vec<u8>],
}

impl SealedInstallation<'_> {
    /// Which of the installation's files the raw disk at `disk` holds.
    ///
    /// # Errors
    ///
    /// As [`installation_held`].
    fn held(&self, disk: &Path) -> Result<Vec<bool>, String> {
        installation_held(disk, self.esp, self.files, self.installed)
    }

    /// Every point, in `at`: each file absent or whole, and no seal alone;
    /// the points before the installation, between its files and its seal,
    /// and after it each seen. Each point and which files it holds.
    fn judged_at_every_point(&self, at: &Path) -> Vec<(Point, Vec<bool>)> {
        let every = vec![true; self.files.len()];
        let nothing = vec![false; self.files.len()];
        let mut unsealed = every.clone();
        if let Some(seal) = unsealed.last_mut() {
            *seal = false;
        }
        let mut states: Vec<(Point, Vec<bool>)> = Vec::new();
        self.recorded.through(at, 0, |point, disk, _| {
            let held = self
                .held(disk)
                .unwrap_or_else(|why| panic!("{point:?}: {why}"));
            states.push((point, held));
        });
        let mut counted: BTreeMap<&[bool], usize> = BTreeMap::new();
        for (_, held) in &states {
            *counted.entry(held).or_default() += 1;
        }
        println!(
            "{} points of {} judged; states by {:?}: {counted:?}",
            states.len(),
            self.recorded.read().entries.len(),
            self.files
        );
        // The installation was cut at points before it and after it, and
        // its seal flushed after the others, in a write of its own.
        let seen = |held: &[bool]| states.iter().any(|(_, was)| was == held);
        assert!(
            seen(&nothing) && seen(&unsealed) && seen(&every),
            "no point before the installation, between its files and its seal, or after it: \
             {counted:?}"
        );
        states
    }

    /// Between two points, in `at`, every state a power cut may leave of a
    /// window -- each write of the ESP on the medium or not, one torn after
    /// a sector, and the rest of the disk's writes all or none -- held to
    /// the same invariant.
    fn varied_between_the_points(&self, at: &Path) {
        let parts = Parts {
            each: (self.esp.0, self.esp.0 + self.esp.1),
            units: &[],
        };
        let varied = self
            .recorded
            .varied(at, &self.recorded.read(), &parts, |_, disk, _| {
                self.held(disk).map(|_| ())
            })
            .unwrap_or_else(|refused| panic!("a state between the points: {refused:?}"));
        println!("{varied} states of the installation between the points judged");
    }

    /// The breakers, in `at`, each rule of the installation's broken once:
    /// on the end the record left, a file beside the seal half written, and
    /// the seal without one of them; and the record with the flushes
    /// between the last point before the installation and its first point
    /// sealed (of `states`) skipped -- a writer that put its files and its
    /// seal without waiting for either -- whose states between the two
    /// points the judge refuses at the point sealed. The judge refuses each,
    /// by its rule.
    fn broken_is_refused(&self, at: &Path, states: &[(Point, Vec<bool>)]) {
        let (first, _) = self.files.split_first().expect("a file beside the seal");
        let fat_name = first.to_ascii_uppercase();
        let half = &self.installed[0][..self.installed[0].len() / 2];
        let breakers: [(&str, Breaking<'_>, &str); 2] = [
            (
                "half-written",
                &|editor| editor.put(&fat_name, half),
                INSTALLATION_S_RULES[0],
            ),
            (
                "sealed-alone",
                &|editor| editor.removed(&fat_name).map(|_| ()),
                INSTALLATION_S_RULES[1],
            ),
        ];
        for (name, broken, refusal) in breakers {
            let copy = copied_as(&self.recorded.disk, at, name);
            esp_changed(&copy, broken);
            let refused = self.held(&copy);
            assert!(
                refused.as_ref().is_err_and(|why| why.contains(refusal)),
                "{name}: not refused as {refusal:?}: {refused:?}"
            );
            std::fs::remove_file(&copy).expect("the breaker's disk removed");
        }

        let sealed_at = states
            .iter()
            .find(|(_, held)| held.last() == Some(&true))
            .map(|(point, _)| *point)
            .expect("a point sealed");
        let before = states
            .iter()
            .rev()
            .find(|(point, held)| {
                point.entries < sealed_at.entries && held.iter().all(|held| !*held)
            })
            .map_or(0, |(point, _)| point.entries);
        let skipped = merged(&self.recorded.read(), (before, sealed_at.entries));
        let parts = Parts {
            each: (self.esp.0, self.esp.0 + self.esp.1),
            units: &[],
        };
        let refused = self.recorded.varied(at, &skipped, &parts, |_, disk, _| {
            self.held(disk).map(|_| ())
        });
        refused_at("flushes-skipped", refused, sealed_at, &INSTALLATION_S_RULES);
    }
}

/// That `refused`, the varied states of a breaker's record `name`, was
/// refused at `point` by one of `rules`.
///
/// # Panics
///
/// Where it was not.
fn refused_at(name: &str, refused: Result<usize, Refused>, point: Point, rules: &[&str]) {
    match refused {
        Ok(judged) => panic!("{name}: none of {judged} states refused"),
        Err(refused) => {
            println!(
                "{name}: refused at {:?}, {}: {}",
                refused.point, refused.what, refused.why
            );
            assert!(
                refused.point.entries == point.entries
                    && rules.iter().any(|rule| refused.why.contains(rule)),
                "{name}: not refused at {point:?} by one of {rules:?}: {refused:?}"
            );
        }
    }
}

/// The point `sealed_at` of the record `recorded`, the first that holds
/// the seal, started in `at` under `firmware`: the vault opens to its
/// seal, and Setup installs nothing again.
fn first_sealed_opens(at: &Path, recorded: &Recording, firmware: &Firmware, sealed_at: Point) {
    // The first point sealed, started: the vault opens to its seal, and
    // Setup installs nothing again.
    let point = recorded.at_point(sealed_at, at, "first-sealed");
    let Started { machine, .. } = sealed_started_on(
        // Its writes kept, in this copy alone: a machine whose disk is
        // thrown away starts on a TPM made anew, which opens no seal.
        &machine::Disk {
            format: machine::Format::Raw,
            ..on_512(&point)
        },
        at,
        firmware,
        machine::Reboot::Restarts,
    );
    let said = machine
        .until(&["TESTD summary"], Timeout::Boot.duration())
        .plain();
    assert!(
        said.contains(&format!(
            "the vault's unlock key is opened by the TPM from {SEALED}"
        )) && !said.contains(&atomos_test_image::fitting::setup_installed()),
        "the first point sealed: {}",
        tail(&said)
    );
    drop(machine);
    std::fs::remove_file(&point).expect("the point's disk removed");
}

/// Verifies: REQ-ZFS-10, REQ-TEST-90. Technique: state transition over
/// every crash point of the record (each flush and its end), metamorphic
/// (the record replayed to its end is the disk the machine left). Oracle:
/// OpenZFS's (openzfs/zfs#20273): each point imported without force,
/// scrubbed clean and healthy, holding the acts of the point before or
/// more, a generation set only beside its dataset.
#[test]
fn a_pool_changed_on_a_recorded_disk_imports_at_any_flush_with_its_acts_whole() {
    // The pooled machine, recording, then replaying: one at a time.
    let _machines = qemu::declared(Machines::of(
        1,
        ORDINARY.memory.max(image_at_most()),
        machine::Display::OF_A_MACHINE,
    ));
    changes_its_pool_whole_at_any_flush(&workspace());
}

/// Which version a point's ESP starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Starts {
    /// The version the update found.
    Old,
    /// The version it pushed.
    New,
}

/// An extent of a slot, a start and an end in bytes, as a start and a
/// length.
const fn spanned((start, end): (u64, u64)) -> (u64, u64) {
    (start, end - start)
}

/// An update recorded: the record, each version's UKI, and the slots --
/// the one the update wrote the new version's.
struct Pushed {
    /// The record of the disk the update was pushed to.
    recorded: Recording,
    /// The UKI the disk started before the update.
    old: Vec<u8>,
    /// The UKI it started after it.
    new: Vec<u8>,
    /// Both slots, A then B, each a start and an end in bytes.
    slots: [(u64, u64); 2],
    /// The old version's slot.
    old_slot: (u64, u64),
    /// The slot the update wrote.
    new_slot: (u64, u64),
    /// The ESP's partition, a start and a length in bytes.
    esp: (u64, u64),
}

impl Pushed {
    /// The machine of `sealed`, installed on `installed`, started under
    /// `firmware` again on a disk recorded from there in `at`, its second
    /// version pushed and started on trial, and shut down: the update.
    fn recorded_by_a_push(
        at: &Path,
        sealed: &Sealed,
        installed: &Path,
        firmware: &Firmware,
    ) -> Self {
        let recorded = Recording::of(installed, at, "pushed");
        let Started { mut machine, port } = sealed_started_on(
            &recorded.given(on_512(installed)),
            at,
            firmware,
            machine::Reboot::Restarts,
        );
        let first = machine
            .until(&["TESTD summary"], Timeout::Boot.duration())
            .plain();
        assert!(
            first.contains(&starting(&sealed.first)),
            "the installed version started: {}",
            tail(&first)
        );
        let from = machine.transcript().len();
        let publishing = Sealed::publishing(&sealed.second, port);
        let second = starting(&sealed.second.version);
        // Waited for until the new version starts, or the push says it
        // failed: a push that failed starts nothing to wait for.
        let failed = "[update-not-written]";
        let trial = machine
            .waiting_for(
                &format!("{second:?}, and TESTD summary after it, or {failed:?}"),
                Timeout::Scenario.duration(),
                |said| {
                    let plain = plain(said);
                    plain.contains(failed)
                        || (plain.contains(&second)
                            && said.transcript()[from..].contains("TESTD summary"))
                },
            )
            .plain();
        assert!(
            !trial.contains(failed),
            "the push was not written: {}",
            tail(&trial)
        );
        println!("the pushed version started: {}", tail(&trial));
        let (published, publication) = publishing.ended(Timeout::Scenario);
        assert!(published, "{publication}");
        machine
            .power_off(Timeout::Boot.duration())
            .expect("the machine shut down");
        drop(machine);

        let uki = |disk: &Path| {
            let esp = atomos_image::read::esp(disk).expect("its ESP");
            let path = esp.started().expect("a UKI it starts");
            on(&esp, &path).expect("the UKI it starts")
        };
        let (old, new) = (uki(&recorded.before), uki(&recorded.disk));
        assert!(old != new, "the push changed the UKI started");
        let slots = slots_of(&recorded.before);
        let written: Vec<bool> = slots
            .iter()
            .map(|slot| !same_within(&recorded.before, &recorded.disk, spanned(*slot)))
            .collect();
        assert_eq!(
            written.iter().filter(|written| **written).count(),
            1,
            "one slot written"
        );
        let new_slot = usize::from(written[1]);
        let esp = atomos_image::read::esp(&recorded.before).expect("its ESP");
        Self {
            esp: (esp.at, esp.size),
            old_slot: slots[1 - new_slot],
            new_slot: slots[new_slot],
            recorded,
            old,
            new,
            slots,
        }
    }

    /// Which version the raw disk at `disk` starts: its slots as they were,
    /// and the slot of the version it starts whole -- as `old_whole` says
    /// of the old one's and `new_whole` of the new one's, asked only of the
    /// version started.
    ///
    /// The ESP read as the firmware reads it ([`esp_files`]): a file that
    /// does not read whole is none a start loads, and is left out -- but a
    /// UKI whose leading sections read is one systemd-boot's menu lists,
    /// by them, and where it ranks first, it is the one started, and fails
    /// to load: neither version starts.
    ///
    /// # Errors
    ///
    /// Why the disk breaks the update's invariant: its slots moved, the
    /// directories the firmware starts from do not read or start nothing,
    /// it starts a UKI that does not read whole or neither version's, or
    /// the slot of the version it starts is not whole.
    fn started(
        &self,
        disk: &Path,
        old_whole: &mut dyn FnMut() -> bool,
        new_whole: &mut dyn FnMut() -> bool,
    ) -> Result<Starts, String> {
        if slots_of(disk) != self.slots {
            return Err("the slots are not as they were".to_owned());
        }
        let files = esp_files(disk, self.esp, &STARTED_FROM)?;
        let unified = |path: &str| {
            path.rsplit_once('/').is_some_and(|(directory, _)| {
                directory.eq_ignore_ascii_case(atomos_boot_disk::esp::BOOT_IMAGES)
            })
        };
        let listed: Vec<(&str, &[u8])> = files
            .iter()
            .filter(|found| found.whole || unified(&found.path))
            .map(|found| (found.path.as_str(), found.contents.as_slice()))
            .collect();
        let path = atomos_image::read::started_in(&listed)
            .map_err(|why| format!("no version starts: {}", atomos_error::said(&why)))?;
        let started = files
            .iter()
            .find(|found| {
                found.path.eq_ignore_ascii_case(&path) && (found.whole || unified(&found.path))
            })
            .ok_or_else(|| format!("{path} is not on the ESP"))?;
        if !started.whole {
            return Err(format!(
                "{path} ranks first and does not read whole: neither version starts"
            ));
        }
        if started.contents == self.old {
            if !old_whole() {
                return Err("the old version's slot is not as it was".to_owned());
            }
            Ok(Starts::Old)
        } else if started.contents == self.new {
            if !new_whole() {
                return Err(format!("{path} is started and its slot is not whole"));
            }
            Ok(Starts::New)
        } else {
            Err(format!("{path} is neither version's UKI"))
        }
    }

    /// Whether the old version's slot on the raw disk at `disk` is as the
    /// update found it.
    fn old_whole(&self, disk: &Path) -> bool {
        same_within(disk, &self.recorded.before, spanned(self.old_slot))
    }

    /// Whether the new version's slot on the raw disk at `disk` is as the
    /// update left it.
    fn new_whole(&self, disk: &Path) -> bool {
        same_within(disk, &self.recorded.disk, spanned(self.new_slot))
    }

    /// Every point, in `at`: the old version or the new, its slot whole,
    /// each slot's verdict kept until a write touches it; and the new
    /// version started at the end. The first point of the new version, the
    /// last of the old before it, and each point's slots' verdicts -- the
    /// old slot's and the new one's, by the entries it applies, the record's
    /// beginning among them.
    fn judged_at_every_point(&self, at: &Path) -> (Point, Point, Verdicts) {
        let mut old_whole = true;
        let mut new_whole = self.new_whole(&self.recorded.before);
        let mut verdicts: Verdicts = BTreeMap::from([(0, (old_whole, new_whole))]);
        let mut starts: Vec<(Point, Starts)> = Vec::new();
        self.recorded.through(at, 0, |point, disk, applied| {
            if touched(applied, self.old_slot) {
                old_whole = self.old_whole(disk);
            }
            if touched(applied, self.new_slot) {
                new_whole = self.new_whole(disk);
            }
            verdicts.insert(point.entries, (old_whole, new_whole));
            let version = self
                .started(disk, &mut || old_whole, &mut || new_whole)
                .unwrap_or_else(|why| panic!("{point:?}: {why}"));
            starts.push((point, version));
        });
        let first_new = starts
            .iter()
            .find(|(_, version)| *version == Starts::New)
            .map(|(point, _)| *point)
            .expect("a point of the new version");
        let last_old = starts
            .iter()
            .rev()
            .find(|(point, version)| *version == Starts::Old && point.entries < first_new.entries)
            .map(|(point, _)| *point)
            .expect("a point of the old version before the new");
        // The old version may start again for a while after the new one
        // did -- the record of 2026-12-30 started it at one point between
        // the trial's and the end's -- and is still a version whole, which
        // the invariant admits; each change said.
        let changes: Vec<(Point, Starts)> = starts
            .windows(2)
            .filter(|pair| pair[0].1 != pair[1].1)
            .map(|pair| pair[1])
            .collect();
        println!(
            "{} points judged; the old version started to {last_old:?}, the new from \
             {first_new:?}; the version started changed at {changes:?}",
            starts.len()
        );
        assert_eq!(
            starts.last().map(|(_, version)| *version),
            Some(Starts::New),
            "the update's end starts the new version"
        );
        (last_old, first_new, verdicts)
    }

    /// The breakers, in `at`, each rule of the update's broken once: the
    /// new version started from a slot the update had not written yet, the
    /// old one started from a slot changed, a UKI started that is neither,
    /// and the new UKI ranked first with a link of its chain lost -- as an
    /// update that switched before its slot was on the medium, wrote over
    /// the slot it started from, left a byte of its UKI another's, or
    /// switched before its UKI's table was on the medium would leave them
    /// (a UKI half written is none systemd-boot lists, and the old one
    /// starts in its place, as a run of 2026-12-30 showed). The judge
    /// refuses each, by its rule.
    fn each_rule_broken_is_refused(&self, at: &Path) {
        let esp = atomos_image::read::esp(&self.recorded.disk).expect("its ESP");
        let path = esp.started().expect("a UKI it starts");
        let mut other = self.new.clone();
        let middle = other.len() / 2;
        other[middle] = !other[middle];
        for (name, from, refusal) in [
            (
                "switched-first",
                &self.recorded.disk,
                "is started and its slot is not whole",
            ),
            (
                "old-slot-written",
                &self.recorded.before,
                "the old version's slot is not as it was",
            ),
            (
                "another-uki",
                &self.recorded.disk,
                "is neither version's UKI",
            ),
            (
                "chain-cut",
                &self.recorded.disk,
                "ranks first and does not read whole",
            ),
        ] {
            let copy = copied_as(from, at, name);
            match name {
                "switched-first" => {
                    restored_span(&copy, &self.recorded.before, spanned(self.new_slot));
                }
                "old-slot-written" => flipped(&copy, self.old_slot.0 + 1024),
                "another-uki" => esp_changed(&copy, |editor| editor.put(&path, &other)),
                _ => println!(
                    "chain-cut: the link of cluster {} of {path} cut",
                    chain_cut(&copy, self.esp, &path)
                ),
            }
            let refused = self.started(&copy, &mut || self.old_whole(&copy), &mut || {
                self.new_whole(&copy)
            });
            assert!(
                refused.as_ref().is_err_and(|why| why.contains(refusal)),
                "{name}: not refused as {refusal:?}: {refused:?}"
            );
            std::fs::remove_file(&copy).expect("the breaker's disk removed");
        }
    }

    /// The parts a window's writes vary by: each write of the ESP alone,
    /// each slot's together, as its verdicts are kept.
    fn parts<'a>(&self, units: &'a [(&'a str, (u64, u64)); 2]) -> Parts<'a> {
        Parts {
            each: (self.esp.0, self.esp.0 + self.esp.1),
            units,
        }
    }

    /// The units of the two slots, by name.
    fn slot_units(&self) -> [(&'static str, (u64, u64)); 2] {
        [(OLD_SLOT, self.old_slot), (NEW_SLOT, self.new_slot)]
    }

    /// The state `state` of a window of `log` that ends at `point`, the raw
    /// disk at `disk`, held to the update's invariant: each slot as at the
    /// window's end where its writes reached the medium, and as at its
    /// beginning where they did not -- `verdicts`, the points' -- as each
    /// slot's writes vary together.
    ///
    /// # Errors
    ///
    /// As [`Self::started`], and where a point's verdicts are not known.
    fn state_started(
        &self,
        verdicts: &Verdicts,
        (point, disk, state): (Point, &Path, &State),
    ) -> Result<Starts, String> {
        let as_at = |unit: &str| match state.reached(unit) {
            Some(false) => state.from,
            Some(true) | None => point.entries,
        };
        let verdict = |unit: &str| {
            verdicts
                .get(&as_at(unit))
                .copied()
                .ok_or_else(|| format!("no verdict of the slots at {} entries", as_at(unit)))
        };
        let (old_whole, _) = verdict(OLD_SLOT)?;
        let (_, new_whole) = verdict(NEW_SLOT)?;
        self.started(disk, &mut || old_whole, &mut || new_whole)
            .map_err(|why| format!("{}: {why}", state.what))
    }

    /// Between two points of `log`, in `at`, every state a power cut may
    /// leave of a window -- each write of the ESP on the medium or not, one
    /// torn after a sector, each slot's writes all or none and the rest of
    /// the disk's alike -- held to the same invariant (bootheal's §10.6) by
    /// `verdicts`. How many states were judged, by the version each starts,
    /// or the first refused.
    fn varied_between_the_points(
        &self,
        at: &Path,
        log: &Log,
        verdicts: &Verdicts,
    ) -> Result<BTreeMap<&'static str, usize>, Refused> {
        let units = self.slot_units();
        let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
        self.recorded
            .varied(at, log, &self.parts(&units), |point, disk, state| {
                let version = self.state_started(verdicts, (point, disk, state))?;
                *seen
                    .entry(match version {
                        Starts::Old => "old",
                        Starts::New => "new",
                    })
                    .or_default() += 1;
                Ok(())
            })?;
        Ok(seen)
    }

    /// The record with the flushes between the new slot's last write before
    /// `first_new` and the switch skipped -- an update that switched without
    /// waiting for its slot -- in `at`: rebuilt at `first_new` without the
    /// slot's writes the skipped flushes did not wait for, it is refused as
    /// a version started from a slot not whole; and its states between the
    /// two points, varied, are refused at `first_new`.
    fn skipped_flush_is_refused(&self, at: &Path, verdicts: &Verdicts, first_new: Point) {
        let log = self.recorded.read();
        let last = log.entries[..first_new.entries]
            .iter()
            .rposition(|entry| touched(std::slice::from_ref(entry), self.new_slot))
            .expect("the new slot written before the new version starts");
        let after = log
            .points()
            .into_iter()
            .rev()
            .find(|point| point.entries <= last)
            .map_or(0, |point| point.entries);
        let without: Vec<_> = log.entries[..first_new.entries]
            .iter()
            .enumerate()
            .filter(|(index, entry)| {
                *index < after || !touched(std::slice::from_ref(*entry), self.new_slot)
            })
            .map(|(_, entry)| entry.clone())
            .collect();
        let rebuilt = self.recorded.rebuilt_by(without, at, "slot-unflushed");
        let refused = self.started(&rebuilt, &mut || self.old_whole(&rebuilt), &mut || {
            self.new_whole(&rebuilt)
        });
        assert!(
            refused
                .as_ref()
                .is_err_and(|why| why.contains("is started and its slot is not whole")),
            "slot-unflushed: not refused: {refused:?}"
        );
        std::fs::remove_file(&rebuilt).expect("the breaker's disk removed");

        let skipped = merged(&log, (after, first_new.entries));
        refused_at(
            "slot-flush-skipped",
            self.varied_between_the_points(at, &skipped, verdicts)
                .map(|seen| seen.values().sum()),
            first_new,
            &UPDATE_S_RULES,
        );
    }
}

/// The update's rules, as [`Pushed::started`] says each broken.
const UPDATE_S_RULES: [&str; 4] = [
    "is started and its slot is not whole",
    "the old version's slot is not as it was",
    "is neither version's UKI",
    "ranks first and does not read whole",
];

/// The unit of the old version's slot's writes.
const OLD_SLOT: &str = "the old slot";

/// The unit of the new version's slot's writes.
const NEW_SLOT: &str = "the new slot";

/// Each point's verdicts on the update's slots, by the entries it applies:
/// whether the old slot is as the update found it, and whether the new one
/// is as the update left it.
type Verdicts = BTreeMap<usize, (bool, bool)>;

/// The disk at `file` as the machine is given it, in sectors of 512 bytes.
fn on_512(file: &Path) -> machine::Disk {
    machine::Disk {
        block: Size::Bytes512.block(),
        ..booted_from(file)
    }
}

/// The second half of the test: the machine of `sealed`, installed on
/// `installed`, started again on a disk recorded from there, its second
/// version pushed and started; every point held to the update's
/// invariant, with its breaker and the states between the points, and the
/// machine started at the last point of the old version and the first of
/// the new.
fn pushed_at_any_flush(at: &Path, sealed: &Sealed, installed: &Path) {
    let firmware = the_firmware(at, false);
    let update = Pushed::recorded_by_a_push(at, sealed, installed, &firmware);
    let (last_old, first_new, verdicts) = update.judged_at_every_point(at);
    update.each_rule_broken_is_refused(at);
    let seen = update
        .varied_between_the_points(at, &update.recorded.read(), &verdicts)
        .unwrap_or_else(|refused| panic!("a state between the points: {refused:?}"));
    println!("states between the points judged, by the version started: {seen:?}");
    update.skipped_flush_is_refused(at, &verdicts, first_new);

    // Each side of the switch, started: it comes up on its version.
    for (point, name, version) in [
        (last_old, "last-old", &sealed.first),
        (first_new, "first-new", &sealed.second.version),
    ] {
        let rebuilt = update.recorded.at_point(point, at, name);
        let Started { machine, .. } = sealed_started_on(
            // Its writes kept, as the first point sealed: the installed
            // machine's TPM, which its seal opens by.
            &machine::Disk {
                format: machine::Format::Raw,
                ..on_512(&rebuilt)
            },
            at,
            &firmware,
            machine::Reboot::Restarts,
        );
        let said = machine
            .until(&["TESTD summary"], Timeout::Boot.duration())
            .plain();
        assert!(said.contains(&starting(version)), "{name}: {}", tail(&said));
        drop(machine);
        std::fs::remove_file(&rebuilt).expect("the point's disk removed");
    }
}

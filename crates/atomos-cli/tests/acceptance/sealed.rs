// SPDX-License-Identifier: Apache-2.0

//! A machine of the slots' tests whose vault its TPM opens (decision 0258
//! as amended 2026-12-23): its disk, the versions published to it, its
//! start with atomos Setup's stand-in, the seal and the TPM's NV indices
//! read with the machine off, and the firmware it starts in.

use std::path::{Path, PathBuf};

use atomos_image::sector::Size;
use atomos_qemu::machine;
use atomos_testkit::qemu::{self, Machine, booted_from, card, described};
use atomos_testkit::timeout::Timeout;

use super::building::{db_certificate, enrolled_firmware, signing_keys};
use super::slots::{
    AFTER, AFTER_THAT, Publishing, Started, its_own, laid, on_the_esp, one_project, publishable,
    spoiled_past_its_parity, version_built, versions, with_the_receiver_forwarded,
};
use super::slotted::{FLIPPED, Fitted};
use crate::common::copied;

/// A machine whose vault its TPM opens (decision 0258), on a disk with its
/// first version in slot A, and two later versions to publish: the second
/// as built, the third spoiled past its parity. Every version is built by
/// one project's keys -- one PCR policy key, which every version's signed
/// policy is signed with, so that what the first start sealed opens in each
/// -- and its test image stands in for atomos Setup at the first start
/// ([`atomos_test_image::fitting::SETUP_CREDENTIAL`]).
pub(crate) struct Sealed {
    /// The disk.
    pub(crate) disk: PathBuf,
    /// The version on the disk.
    pub(crate) first: String,
    /// The second version: its build, the image published, its version.
    pub(crate) second: Published,
    /// The third, spoiled.
    pub(crate) third: Published,
}

/// A version to publish: the build it is published from, the finished
/// build `atomos publish` is handed, and its version.
pub(crate) struct Published {
    /// The build: its project, its machine's file and its keys.
    pub(crate) build: PathBuf,
    /// The finished build, its UKI the test's.
    pub(crate) image: PathBuf,
    /// Its version.
    pub(crate) version: String,
}

/// [`Sealed`], built in `at`.
pub(crate) fn sealed_by_its_tpm(at: &Path) -> Sealed {
    let (first, second, third) = (at.join("first"), at.join("second"), at.join("third"));
    let [earliest, earlier, later] = versions();
    let sealed = Fitted {
        pushed: true,
        breaking: false,
        laid_over: &[],
    };
    let (fitted, before) = version_built(&first, "", sealed, &earliest);
    one_project(&first, &second);
    one_project(&first, &third);
    let (pushed, after) = version_built(&second, AFTER, sealed, &earlier);
    let (spoiled, last) = version_built(&third, AFTER_THAT, sealed, &later);
    assert_eq!(
        [&before, &after, &last],
        [&earliest, &earlier, &later],
        "the versions asked for"
    );
    let disk = laid(at, &first, &fitted, Size::Bytes512);
    let image = publishable(&second, &pushed, false);
    let broken = publishable(&third, &spoiled, false);
    spoiled_past_its_parity(&broken);
    Sealed {
        disk,
        first: before,
        second: Published {
            build: second,
            image,
            version: after,
        },
        third: Published {
            build: third,
            image: broken,
            version: last,
        },
    }
}

impl Sealed {
    /// The machine started from its disk in `at` in `firmware`, its one card
    /// on QEMU's network with a port of the loopback forwarded to its
    /// receiver, handed its vault's unlock key as atomos Setup's stand-in
    /// takes it -- and nothing else: no credential the keyring opens the
    /// vault by, and nothing typed.
    pub(crate) fn started(&self, at: &Path, firmware: &qemu::Firmware) -> Started {
        self.started_as(at, firmware, machine::Reboot::Restarts)
    }

    /// atomos Setup's start of the machine, as [`Self::started`] starts it,
    /// up to where it starts again, which ends it here: what it said, so
    /// that what the stand-in for Setup left is read before the first start
    /// of the system it installed.
    pub(crate) fn sealing_start(&self, at: &Path, firmware: &qemu::Firmware) -> qemu::Said {
        sealing_start_of(&self.disk, at, firmware)
    }

    /// [`Self::started`], its machine starting again as `reboot` says.
    fn started_as(&self, at: &Path, firmware: &qemu::Firmware, reboot: machine::Reboot) -> Started {
        sealed_started_from(&self.disk, at, firmware, reboot)
    }

    /// The bytes of the vault's seal on its disk's ESP, read by mtools
    /// with the machine off.
    pub(crate) fn seal(&self, at: &Path) -> Vec<u8> {
        let read = at.join("seal.read");
        let sealed = atomos_config::schema::vault::SEALED
            .strip_prefix("/efi")
            .expect("the seal is on the ESP");
        on_the_esp(
            &self.disk,
            &[(
                "/usr/bin/mcopy",
                vec![
                    "-o".to_owned(),
                    format!("::{sealed}"),
                    read.display().to_string(),
                ],
            )],
        );
        let bytes = std::fs::read(&read).expect("the seal, read");
        std::fs::remove_file(&read).expect("the copy removed");
        bytes
    }

    /// The NV indices the machine's TPM keeps, as `tpm2_getcap
    /// handles-nv-index` lists them: asked of a copy of its state, with
    /// the machine off, so that nothing the asking does reaches the
    /// machine's own TPM.
    pub(crate) fn nv_indices(at: &Path) -> std::collections::BTreeSet<u32> {
        let state = atomos_qemu::tpm::Tpm::named(at, "tpm")
            .expect("the TPM's name")
            .state();
        let copy = at.join("nv-read");
        std::fs::create_dir_all(&copy).expect("a directory");
        for entry in std::fs::read_dir(&state).expect("the TPM's state") {
            let entry = entry.expect("an entry");
            std::fs::copy(entry.path(), copy.join(entry.file_name())).expect("copied");
        }
        let emulator = atomos_testkit::tpm::Emulator::on(copy.clone());
        let listed = emulator.asked("tpm2_getcap", &["handles-nv-index"]);
        drop(emulator);
        std::fs::remove_dir_all(&copy).expect("the copy removed");
        String::from_utf8(listed.stdout)
            .expect("text")
            .lines()
            .map(|line| {
                let index = line
                    .strip_prefix("- 0x")
                    .expect("an index, as YAML lists it");
                u32::from_str_radix(index, 16).expect("hexadecimal")
            })
            .collect()
    }

    /// The record of what was published to the machine, as the project
    /// that published the second version keeps it, taken over by the
    /// third's copy of the project before that publishes: an administrator
    /// takes the records the repository shares, and `atomos publish` goes on
    /// only where its project's record holds the publication the machine
    /// took last (decision 0097 as amended 2026-12-31). The record is the
    /// directory beside the project's file, ending in `brake`.
    pub(crate) fn record_taken_over(&self) {
        let records = |build: &Path| {
            build
                .join(atomos_config::project::FILE)
                .with_extension("brake")
        };
        copied(&records(&self.second.build), &records(&self.third.build));
    }

    /// `atomos publish` of `version` to the machine behind `port`.
    pub(crate) fn publishing(version: &Published, port: u16) -> Publishing {
        Publishing::of(
            &version.build.join(FLIPPED.file_name()),
            &version.image,
            port,
        )
    }
}

/// The firmware the machine of `at` starts in -- the project's db
/// certificate in PK, KEK and db ([`enrolled_firmware`]) -- or, where
/// `another` says so, with a db certificate of another key beside it in
/// db: Secure Boot still starts the project's images, and PCR 7, which
/// measures db, holds another value.
pub(crate) fn the_firmware(at: &Path, another: bool) -> qemu::Firmware {
    let keys = at.join("first/keys");
    if another {
        another_db(at, &keys)
    } else {
        enrolled_firmware(&keys, at)
    }
}

/// The firmware a machine of `at` built with the keys in `keys` starts in,
/// a db certificate of another key beside the project's in db, as
/// [`the_firmware`] makes it where `another` says so: another PCR 7.
pub(crate) fn another_db(at: &Path, keys: &Path) -> qemu::Firmware {
    let other = at.join("other-keys");
    signing_keys(&other);
    let (own, beside) = (db_certificate(keys), db_certificate(&other));
    enrolled_firmware(keys, at).changed(at, "another-db.vars.fd", |store| {
        store
            .enrol(&own, &[&beside])
            .expect("the store has room for a second certificate in db");
    })
}

/// atomos Setup's start of the machine of [`FLIPPED`] on `disk` in `at`, in
/// `firmware` ([`sealed_started_from`]), up to where it starts again, which
/// ends it here: what it said. The stand-in for Setup has sealed the vault's
/// unlock key to the TPM kept in `at`, and every start after opens the seal
/// as the installed system's own -- what a test that names the version on
/// the disk on trial, or counts its starts, makes before it.
pub(crate) fn sealing_start_of(disk: &Path, at: &Path, firmware: &qemu::Firmware) -> qemu::Said {
    let Started { mut machine, .. } =
        sealed_started_from(disk, at, firmware, machine::Reboot::Ends);
    machine.finished(Timeout::Boot.duration() * 2)
}

/// The machine of [`FLIPPED`] whose vault its TPM opens, started from
/// `disk` in `at` in `firmware` as [`Sealed::started`] starts it, starting
/// again as `reboot` says: for a test that builds its one version itself.
pub(crate) fn sealed_started_from(
    disk: &Path,
    at: &Path,
    firmware: &qemu::Firmware,
    reboot: machine::Reboot,
) -> Started {
    sealed_started_on(
        &machine::Disk {
            block: Size::Bytes512.block(),
            ..booted_from(disk)
        },
        at,
        firmware,
        reboot,
    )
}

/// [`sealed_started_from`], its disk `disk` as described: a disk recorded
/// (roadmap M0.136).
pub(crate) fn sealed_started_on(
    disk: &machine::Disk,
    at: &Path,
    firmware: &qemu::Firmware,
    reboot: machine::Reboot,
) -> Started {
    let (vault, own) = its_own(at, &FLIPPED);
    let staged = super::building::staged_unlock_key(&at.join("setup.credential"), &vault, &own);
    let (machine, port) = with_the_receiver_forwarded(|network| {
        Machine::start(
            firmware,
            at,
            &machine::Machine {
                disks: vec![disk.clone()],
                cards: vec![card("52:54:00:00:06:01", Some(0x10), network)],
                credentials: vec![staged.clone()],
                reboot,
                ..described(at)
            },
        )
    });
    Started { machine, port }
}

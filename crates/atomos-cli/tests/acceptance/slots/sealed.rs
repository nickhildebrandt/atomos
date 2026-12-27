// SPDX-License-Identifier: Apache-2.0

//! A machine whose vault its TPM opens (decision 0258), on a disk with its
//! first version in slot A and two later versions to publish, and the
//! firmware it starts in: the slots' builds and starts of
//! [`super`], sealed by the machine's TPM.

use std::path::{Path, PathBuf};

use atomos_image::sector::Size;
use atomos_qemu::machine;
use atomos_testkit::qemu::{self, Machine, booted_from, card, credential, described};

use super::super::building::{db_certificate, enrolled_firmware, signing_keys};
use super::super::slotted::{FLIPPED, Fitted};
use super::{
    AFTER, AFTER_THAT, Publishing, Started, its_vault_s_passphrase, laid, one_project, publishable,
    spoiled_past_its_parity, version_built, versions, with_the_receiver_forwarded,
};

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
        sealed: true,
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
    /// receiver, handed its vault's passphrase as atomos Setup's stand-in
    /// takes it -- and nothing else: no credential the keyring opens the
    /// vault by, and nothing typed.
    pub(crate) fn started(&self, at: &Path, firmware: &qemu::Firmware) -> Started {
        let own = its_vault_s_passphrase(at, &FLIPPED);
        let (machine, port) = with_the_receiver_forwarded(|network| {
            Machine::start(
                firmware,
                at,
                &machine::Machine {
                    disks: vec![machine::Disk {
                        block: Size::Bytes512.block(),
                        ..booted_from(&self.disk)
                    }],
                    cards: vec![card("52:54:00:00:06:01", Some(0x10), network)],
                    credentials: vec![credential(
                        atomos_test_image::fitting::SETUP_CREDENTIAL,
                        &own,
                    )],
                    ..described(at)
                },
            )
        });
        Started { machine, port }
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
    let firmware = enrolled_firmware(&keys, at);
    if !another {
        return firmware;
    }
    let other = at.join("other-keys");
    signing_keys(&other);
    let (own, beside) = (db_certificate(&keys), db_certificate(&other));
    firmware.changed(at, "another-db.vars.fd", |store| {
        store
            .enrol(&own, &[&beside])
            .expect("the store has room for a second certificate in db");
    })
}

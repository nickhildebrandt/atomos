// SPDX-License-Identifier: Apache-2.0

//! An encrypted first pool on a machine its TPM opens (Q-399, decision 0258
//! as amended 2026-12-23), stage 3: the early key is HKDF-SHA256 of the
//! vault's unlock key K, which the TPM keeps, derived at every start and
//! kept nowhere. atomos Setup -- stood in for by the test image's program,
//! at the first start alone -- seals K once, and the machine starts again.
//! From then on the early unit and the keyring each open the seal
//! themselves, in their own units, before `sysinit.target`: the installed
//! system's first start creates the pool and makes the journal's and the
//! device vault's datasets with the key it derived; the start after
//! derives the same key from the same seal, and opens them, making nothing.
//!
//! Where the hypervisor hands the vault's passphrase, the device's key is
//! its own too (decision 0258 as amended 2026-12-27): the stand-in wraps it
//! under the image's key, and two installations of one image open no pool
//! of the other.

use std::path::{Path, PathBuf};

use atomos_qemu::machine;
use atomos_testkit::qemu::{
    Answered, Machine, booted_from, card, credential, described, plain, user_network, workspace,
};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{
    claim_held, it_handed_over, nothing_failed_to_start, reported, reported_at, tail,
};
use crate::acceptance::building::{
    Starting, around, built_answering, enrolled_firmware, fitted_for_a_test, its_raw_disk,
    listed_on, output, signing_keys, staged_unlock_key, started_from,
};
use crate::acceptance::kept::{kept_in_its_project, vault_secret};
use crate::acceptance::slots::{after_the_last, on_the_esp};
use crate::acceptance::vaulted::PASSPHRASE;
use crate::common::administrator::acknowledging;
use crate::common::fixtures::{SEALED_ACKNOWLEDGES, kept_encrypted, kept_unlocked_by};

/// What the stand-in for atomos Setup says once the seal is on the ESP.
const SEALED_BY_THE_STAND_IN: &str = atomos_test_image::fitting::SETUP_INSTALLED;

/// The claims of the early key and of the vault its hypervisor's
/// passphrase opens with the device's own key, each held at both starts.
const HELD_HANDED: [&str; 6] = [
    "storage:early_encrypted/data",
    "storage:early_key_prompted/data",
    "storage:early_order/data",
    "storage:encrypted/data",
    "vault:opened_by/hypervisor",
    "vault:held_open/hypervisor",
];

/// What the kernel says where the machine halts.
const HALTED: &str = "reboot: System halted";

/// The claims of the early key and of the vault the TPM opens, each held at
/// both starts.
const HELD: [&str; 6] = [
    "storage:early_encrypted/data",
    "storage:early_key_prompted/data",
    "storage:early_order/data",
    "storage:encrypted/data",
    "vault:opened_by/tpm",
    "vault:held_open/tpm",
];

#[test]
fn an_encrypted_pool_its_tpm_opens_derives_one_early_key_at_every_start() {
    // State transition over two starts of one disk and one TPM after
    // Setup's: created, then opened. The oracle: the claims the machine
    // answers of itself -- each early dataset its own encryption root,
    // `aes-256-gcm`, its key raw, available and given at the prompt -- and
    // what the stand-in, the early unit, the keyring and systemd say.
    let at = workspace();
    sealing_kept_machine(&at);
    // What the stand-in for atomos Setup seals at the first start: the
    // unlock key, derived on this side once. Handed at both starts, as a
    // machine is handed what it is; sealed once.
    let staged = staged_unlock_key(
        &at.join("setup.credential"),
        &at.join("keys"),
        &vault_secret(&at, "machines/kept/passphrase"),
    );
    let start = || {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), &at),
            &at,
            &machine::Machine {
                memory: atomos_qemu::machine::mebibytes(2048),
                disks: vec![booted_from(&started_from(&at))],
                // The kept fixture's `lan` is on the card in slot 0x10:
                // without it the hardware is read short of what the version
                // needs, and its recorder fails.
                cards: vec![card("52:54:00:00:06:01", Some(0x10), user_network())],
                credentials: vec![staged.clone()],
                ..described(&at)
            },
        )
    };
    // Each start's claims as its daemon answered them on its own line, and
    // what it said on its console.
    let held = |said: &str, answered: &Answered, which: &str| {
        let reported = reported(answered);
        for claim in HELD {
            assert!(
                reported
                    .iter()
                    .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
                "{claim} was not answered at the {which} start:\n{}",
                tail(answered)
            );
        }
        // The early unit and the keyring each open the seal themselves:
        // nothing is handed on between them.
        let opened = super::vault_sealed::opened_by_the_tpm();
        assert_eq!(
            said.matches(&opened).count(),
            2,
            "the seal was not opened by both units at the {which} start:\n{}",
            tail(said)
        );
        // A unit of `Type=notify`: started once it said it was ready, the
        // early key derived; one that failed is `nothing_failed_to_start`'s.
        assert!(
            said.contains("Started atomos-early-unlock.service"),
            "the early unit did not start at the {which} start:\n{}",
            tail(said)
        );
        nothing_failed_to_start(said);
    };

    // Setup's start, which never begins the daemon (its stand-in starts the
    // machine again before `sysinit.target`), then the installed system's
    // first: its daemon's first start, within the two starts' scenario.
    let mut machine = start();
    let answered = reported_at(&machine, 0, Timeout::Scenario);
    let started = plain(&machine.said());
    assert!(
        started.contains(SEALED_BY_THE_STAND_IN),
        "the stand-in for atomos Setup sealed nothing:\n{}",
        tail(&started)
    );
    let first = after_the_last(&started, SEALED_BY_THE_STAND_IN);
    it_handed_over(first);
    assert!(
        started.contains("creating the pool data"),
        "the pool was not created:\n{}",
        tail(&started)
    );
    held(first, &answered, "first");
    machine
        .power_off(Timeout::Boot)
        .unwrap_or_else(|why| panic!("{why}"));
    drop(machine);

    // The start after: the same seal opened by the same TPM, nothing sealed
    // or made again -- the datasets the first start made open with the key
    // this one derives.
    let mut machine = start();
    let answered = reported_at(&machine, 0, Timeout::Boot);
    let again = plain(&machine.said());
    for made in [SEALED_BY_THE_STAND_IN, "creating the pool"] {
        assert!(!again.contains(made), "{made}:\n{}", tail(&again));
    }
    held(&again, &answered, "second");
    machine
        .power_off(Timeout::Boot)
        .unwrap_or_else(|why| panic!("{why}"));
}

/// The claims that hold only where the pool opened with its own key: the
/// journal's early dataset mounted, and a declared dataset of the pool,
/// under a key of the pool's own.
const OPENED_ONLY_WITH_ITS_KEY: [&str; 2] = ["journal:dataset", "storage:owned/srv/home"];

/// What the keyring says before the fingerprint of the device's own key it
/// opened the vault with (`atomos_keyring::sealed::DEVICE_KEY`).
const OPENED_ON_THE_DEVICE: &str =
    "the vault is opened with this device's own key, its fingerprint ";

/// The fingerprint said after `prefix` in `said`, at its every saying,
/// each the 32 hexadecimal digits it is written as.
fn fingerprints(said: &str, prefix: &str) -> Vec<String> {
    said.match_indices(prefix)
        .map(|(at, _)| {
            let after = &said[at + prefix.len()..];
            let fingerprint: String = after.chars().take_while(char::is_ascii_hexdigit).collect();
            assert_eq!(fingerprint.len(), 32, "a fingerprint: {after:.40}");
            fingerprint
        })
        .collect()
}

/// One installation of the image: its directory -- its TPM's state, its
/// firmware's variables, its console -- and its disk.
struct Installation {
    directory: PathBuf,
    disk: PathBuf,
}

impl Installation {
    /// An installation of `image` in `at/<name>`, on a disk of its own.
    fn of(at: &Path, name: &str, image: &[u8]) -> Self {
        let directory = at.join(name);
        std::fs::create_dir_all(&directory).expect("a directory of its own");
        let disk = directory.join("disk.qcow2");
        installed_on(at, &disk, image);
        Self { directory, disk }
    }

    /// Started in `firmware` on its own TPM, `handed` what the stand-in for
    /// atomos Setup takes and what opens its vault, until its daemon's
    /// first start sums up within `patience`: what it said on its console,
    /// and what its daemon answered on its own line.
    fn started(
        &self,
        firmware: &atomos_testkit::qemu::Firmware,
        handed: &[machine::Credential],
        patience: Timeout,
    ) -> (String, Answered) {
        let mut machine = self.machine(firmware, handed);
        let answered = reported_at(&machine, 0, patience);
        let said = plain(&machine.said());
        machine
            .power_off(Timeout::Boot)
            .unwrap_or_else(|why| panic!("{why}"));
        (said, answered)
    }

    /// Started as [`Self::started`] starts it, until it halts: what it
    /// said on its console, and what its daemon answered on its own line.
    /// The machine halted is ended as it is dropped.
    fn halted(
        &self,
        firmware: &atomos_testkit::qemu::Firmware,
        handed: &[machine::Credential],
        patience: Timeout,
    ) -> (String, Answered) {
        let machine = self.machine(firmware, handed);
        let said = plain(&machine.until(&[HALTED], patience));
        (said, machine.answered())
    }

    /// The machine of [`Self::started`], started.
    fn machine(
        &self,
        firmware: &atomos_testkit::qemu::Firmware,
        handed: &[machine::Credential],
    ) -> Machine {
        Machine::start(
            firmware,
            &self.directory,
            &machine::Machine {
                memory: atomos_qemu::machine::mebibytes(2048),
                disks: vec![booted_from(&self.disk)],
                cards: vec![card("52:54:00:00:06:01", Some(0x10), user_network())],
                credentials: handed.to_vec(),
                ..described(&self.directory)
            },
        )
    }

    /// Installed and started twice -- atomos Setup's start, which makes
    /// the device's key and seals or wraps it, then the start after it: the
    /// fingerprint the stand-in said it made, which the keyring opened the
    /// vault with at each of both starts, every claim of `held` held.
    fn installed(
        &self,
        firmware: &atomos_testkit::qemu::Firmware,
        handed: &[machine::Credential],
        held: &[&str],
    ) -> String {
        // Setup's start and the installed system's first, within the two
        // starts' scenario; the start after, within a boot.
        let (first, first_answered) = self.started(firmware, handed, Timeout::Scenario);
        let made = fingerprints(&first, atomos_test_world::DEVICE_KEY_MADE);
        assert_eq!(made.len(), 1, "one key made:\n{}", tail(&first));
        let (again, again_answered) = self.started(firmware, handed, Timeout::Boot);
        for (said, answered, which) in [
            (
                after_the_last(&first, SEALED_BY_THE_STAND_IN),
                &first_answered,
                "first",
            ),
            (again.as_str(), &again_answered, "second"),
        ] {
            let opened = fingerprints(said, OPENED_ON_THE_DEVICE);
            assert!(
                !opened.is_empty(),
                "the {which} start opened no vault on the device:\n{}",
                tail(said)
            );
            assert!(
                opened.iter().all(|one| *one == made[0]),
                "the {which} start: {opened:?} against {made:?}"
            );
            for claim in held.iter().chain(&OPENED_ONLY_WITH_ITS_KEY) {
                assert!(
                    claim_held(answered, claim),
                    "{claim} at the {which} start:\n{}",
                    tail(answered)
                );
            }
        }
        made[0].clone()
    }

    /// The bytes of the file at `place` on its disk's ESP.
    fn read_on_the_esp(&self, place: &str) -> Vec<u8> {
        let read = self.directory.join("esp.read");
        on_the_esp(
            &self.disk,
            &[(
                "/usr/bin/mcopy",
                vec![
                    "-o".to_owned(),
                    format!("::{place}"),
                    read.display().to_string(),
                ],
            )],
        );
        let bytes = std::fs::read(&read).expect("read from the ESP");
        std::fs::remove_file(&read).expect("the copy removed");
        bytes
    }

    /// `bytes` written at `place` on its disk's ESP, over what is there.
    fn written_on_the_esp(&self, place: &str, bytes: &[u8]) {
        let written = self.directory.join("esp.written");
        std::fs::write(&written, bytes).expect("written");
        on_the_esp(
            &self.disk,
            &[(
                "/usr/bin/mcopy",
                vec![
                    "-o".to_owned(),
                    written.display().to_string(),
                    format!("::{place}"),
                ],
            )],
        );
        std::fs::remove_file(&written).expect("the copy removed");
    }
}

/// The seal and the master wrap on an ESP, as the ESP's own paths: the wrap
/// is `master` beside the seal (`atomos_tpm::device::beside`), named here
/// again as the test's own reading of the layout.
fn sealed_places() -> [String; 2] {
    beside_the_seal(["vault.tpm", "master"])
}

/// The key wrap and the master wrap on an ESP, as the ESP's own paths:
/// `unlock` and `master` beside the seal (`atomos_tpm::device`), named here
/// again as the test's own reading of the layout.
fn wrapped_places() -> [String; 2] {
    beside_the_seal(["unlock", "master"])
}

/// The files `names` beside the seal on an ESP, as the ESP's own paths.
fn beside_the_seal(names: [&str; 2]) -> [String; 2] {
    let seal = Path::new(atomos_config::schema::vault::SEALED);
    names.map(|name| {
        seal.with_file_name(name)
            .strip_prefix("/efi")
            .expect("on the ESP")
            .display()
            .to_string()
    })
}

#[test]
fn two_installations_of_one_image_each_make_a_key_of_their_own_and_open_no_pool_of_the_other() {
    // Pairwise, two installations of one image (D-20261224-0120, decision
    // 0258 as amended 2026-12-24, REQ-VAULT-282, REQ-VAULT-283): each on a
    // disk and a TPM of its own, atomos Setup's stand-in makes each a key
    // -- its fingerprint said, never the key -- and the keyring opens the
    // vault with it at every start, the encrypted pool's early datasets
    // made and opened under it. The oracle: the two fingerprints differ,
    // and the one machine's seal and master wrap, laid on the other's disk
    // and opened by its own TPM, open the seal and not the other's pool.
    // The breaker is that crossed start: it gives the second's disk the
    // first's key, as a Setup that gave both one key would, and the
    // second's pool, opened at its own starts, refuses it.
    let at = workspace();
    let image = sealing_kept_image(&at);
    let staged = staged_unlock_key(
        &at.join("setup.credential"),
        &at.join("keys"),
        &vault_secret(&at, "machines/kept/passphrase"),
    );
    let firmware = enrolled_firmware(&at.join("keys"), &at);
    let one = Installation::of(&at, "one", &image);
    let two = Installation::of(&at, "two", &image);
    let handed = std::slice::from_ref(&staged);
    let first = one.installed(&firmware, handed, &HELD);
    let second = two.installed(&firmware, handed, &HELD);
    assert_ne!(first, second, "two installations of one image share a key");

    // The breaker: the first's seal and master wrap on the second's disk,
    // opened by the first's TPM -- the second's disk given the first's
    // key: the first's seal opens, and the early key derived from it is
    // given, and the second's pool -- its early datasets made under the
    // second's key -- refuses it. An early key given and not loaded halts
    // the machine (decision 0152 §7), so the crossed start ends there,
    // never summed up.
    let crossed = Installation {
        directory: one.directory.clone(),
        disk: two.disk.clone(),
    };
    for place in sealed_places() {
        crossed.written_on_the_esp(&place, &one.read_on_the_esp(&place));
    }
    let (said, answered) = crossed.halted(&firmware, handed, Timeout::Boot);
    for line in [
        format!(
            "the vault's unlock key is opened by the TPM from {}",
            atomos_config::schema::vault::SEALED
        ),
        "atomos-early-key.service was given the early key".to_owned(),
        // ZFS's answer to a wrong key, EACCES.
        "loading the key of data/atomos-journal: Permission denied".to_owned(),
        "Failed to start atomos-early-key.service".to_owned(),
    ] {
        assert!(said.contains(&line), "{line}:\n{}", tail(&said));
    }
    assert!(
        !answered.contains("TESTD summary"),
        "{}\nits daemon answered:\n{}",
        tail(&said),
        tail(&answered)
    );
}

#[test]
fn two_installations_its_hypervisor_opens_each_make_a_key_and_open_no_pool_of_the_other() {
    // Pairwise, two installations of one image whose hypervisor hands the
    // vault's passphrase (D-20261224-0120, decision 0258 as amended
    // 2026-12-27, REQ-VAULT-283, REQ-VAULT-346): each on a disk of its own,
    // atomos Setup's stand-in makes each a key -- its fingerprint said,
    // never the key -- and wraps it under the image's key; the one
    // passphrase opens each installation's vault with that installation's
    // key at every start, the encrypted pool's early datasets made and
    // opened under it. The oracle: the two fingerprints differ, and the
    // first's key wrap and master wrap, laid on the second's disk and
    // opened by the same passphrase, open and do not open the second's
    // pool. The breaker is that crossed start: it gives the second's disk
    // the first's key, as a Setup that gave both one key would, and the
    // second's pool, made under its own key, refuses it.
    let at = workspace();
    let image = handed_kept_image(&at);
    let own = vault_secret(&at, "machines/kept/passphrase");
    let handed = [
        credential("atomos.vault", &own),
        staged_unlock_key(&at.join("setup.credential"), &at.join("keys"), &own),
    ];
    let firmware = enrolled_firmware(&at.join("keys"), &at);
    let one = Installation::of(&at, "one", &image);
    let two = Installation::of(&at, "two", &image);
    let first = one.installed(&firmware, &handed, &HELD_HANDED);
    let second = two.installed(&firmware, &handed, &HELD_HANDED);
    assert_ne!(first, second, "two installations of one image share a key");

    // The breaker: the first's key wrap and master wrap on the second's
    // disk -- the second's disk given the first's key: the passphrase
    // opens the first's key wrap, the early key derived from the first's
    // key is given, and the second's pool -- its early datasets made under
    // the second's key -- refuses it. The stand-in installs nothing where a
    // key wrap is. An early key given and not loaded halts the machine
    // (decision 0152 §7), so the crossed start ends there, never summed up.
    let crossed = Installation {
        directory: two.directory.clone(),
        disk: two.disk.clone(),
    };
    for place in wrapped_places() {
        crossed.written_on_the_esp(&place, &one.read_on_the_esp(&place));
    }
    let (said, answered) = crossed.halted(&firmware, &handed, Timeout::Boot);
    for line in [
        "atomos-early-key.service was given the early key",
        // ZFS's answer to a wrong key, EACCES.
        "loading the key of data/atomos-journal: Permission denied",
        "Failed to start atomos-early-key.service",
    ] {
        assert!(said.contains(line), "{line}:\n{}", tail(&said));
    }
    assert!(
        !said.contains(SEALED_BY_THE_STAND_IN),
        "{SEALED_BY_THE_STAND_IN}:\n{}",
        tail(&said)
    );
    assert!(
        !answered.contains("TESTD summary"),
        "{}\nits daemon answered:\n{}",
        tail(&said),
        tail(&answered)
    );
}

/// The kept machine's test image, its pool encrypted and its vault opened
/// by the passphrase its hypervisor hands over, built in `at`, the stand-in
/// for atomos Setup in it, which wraps the device's key under the image's.
fn handed_kept_image(at: &Path) -> Vec<u8> {
    let configuration = kept_in_its_project(at, |fixture| kept_encrypted(&fixture));
    signing_keys(&at.join("keys"));
    built_answering(
        at,
        &configuration.display().to_string(),
        (false, None),
        &[PASSPHRASE],
    );
    // As every test image of the tests ([`fitted_for_a_test`]): the stand-in
    // on the way its file opens the vault, and atomos's NV indices where it
    // takes updates.
    fitted_for_a_test(
        at,
        &configuration,
        &std::fs::read(output(at, "efi")).expect("the UKI"),
        (&[], atomos_test_image::fitting::Usb::AsShipped),
    )
}

/// The kept machine, its pool encrypted and its vault opened by its TPM,
/// built in `at` and installed on its disk, started from an overlay of it
/// ([`started_from`]) with the stand-in for atomos Setup in its test image.
fn sealing_kept_machine(at: &Path) {
    let image = sealing_kept_image(at);
    installed_on(at, &started_from(at), &image);
}

/// An installation of the image `image` the build in `at` made: an overlay
/// of its disk of its own at `place`, as each machine installed from one
/// image has a disk of its own.
fn installed_on(at: &Path, place: &Path, image: &[u8]) {
    let disk = its_raw_disk(at);
    around(place, image, &listed_on(&disk), Starting::Disk(&disk));
}

/// The kept machine's test image, built in `at` as [`sealing_kept_machine`]
/// builds it, the stand-in for atomos Setup in it.
fn sealing_kept_image(at: &Path) -> Vec<u8> {
    let configuration = kept_in_its_project(at, |fixture| {
        kept_unlocked_by(&kept_encrypted(&fixture), "tpm")
    });
    // The stand-in for atomos Setup is the test's, as `atomos test`'s: the
    // staging Setup alone builds acknowledged, by the digest of its facts.
    acknowledging(at, "kept.atomos.yaml", SEALED_ACKNOWLEDGES);
    // Its pool is OpenZFS's, whose module loads under `module.sig_enforce=1`
    // signed alone: built with a db key, and started on firmware that
    // enrols it.
    signing_keys(&at.join("keys"));
    built_answering(
        at,
        &configuration.display().to_string(),
        (false, None),
        &[PASSPHRASE],
    );
    // atomos Setup, stood in for at the first start by the program a release
    // lays beside the daemon, as for every test machine: its seal, the TPM
    // opening the vault (decision 0258 as amended 2026-12-23), and atomos's
    // NV indices, the machine taking updates (decision 0094 as amended
    // 2026-12-26).
    fitted_for_a_test(
        at,
        &configuration,
        &std::fs::read(output(at, "efi")).expect("the UKI"),
        (&[], atomos_test_image::fitting::Usb::AsShipped),
    )
}

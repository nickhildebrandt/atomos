// SPDX-License-Identifier: Apache-2.0

//! An encrypted first pool on a machine its TPM opens (Q-399, decision 0258
//! as amended 2026-12-23), stage 3: the early key is HKDF-SHA256 of the
//! vault's unlock key K, which the TPM keeps, derived at every start and
//! kept nowhere. atomos Setup -- stood in for by the test image's program,
//! at the first start alone -- seals K once, and the machine starts again.
//! From then on the early unit and the keyring each open the seal
//! themselves, in their own units, before `sysinit.target`: the installed
//! system's first start creates the pool and makes the journal's and the
//! runtime vault's datasets with the key it derived; the start after
//! derives the same key from the same seal, and opens them, making nothing.

use std::path::Path;

use atomos_qemu::machine;
use atomos_testkit::qemu::{Machine, booted_from, card, described, plain, user_network, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{it_handed_over, nothing_failed_to_start, reported, tail};
use crate::acceptance::building::{
    Starting, around, built_answering, enrolled_firmware, its_raw_disk, listed_on, output, shipped,
    signed_as_built, signing_keys, staged_unlock_key, started_from,
};
use crate::acceptance::kept::{kept_in_its_project, vault_secret};
use crate::acceptance::slots::after_the_last;
use crate::acceptance::vaulted::PASSPHRASE;
use crate::common::administrator::acknowledging;
use crate::common::fixtures::{SEALED_ACKNOWLEDGES, kept_encrypted, kept_unlocked_by};

/// What the stand-in for atomos Setup says once the seal is on the ESP.
const SEALED_BY_THE_STAND_IN: &str = atomos_test_image::fitting::SETUP_SEALED;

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
        &vault_secret(&at, "passphrase_kept"),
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
    let held = |said: &str, which: &str| {
        let answered = reported(said);
        for claim in HELD {
            assert!(
                answered
                    .iter()
                    .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
                "{claim} was not answered at the {which} start:\n{}",
                tail(said)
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

    let mut machine = start();
    let started = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration() * 2));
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
    held(first, "first");
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    drop(machine);

    // The start after: the same seal opened by the same TPM, nothing sealed
    // or made again -- the datasets the first start made open with the key
    // this one derives.
    let mut machine = start();
    let again = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
    for made in [SEALED_BY_THE_STAND_IN, "creating the pool"] {
        assert!(!again.contains(made), "{made}:\n{}", tail(&again));
    }
    held(&again, "second");
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}

/// The kept machine, its pool encrypted and its vault opened by its TPM,
/// built in `at` and installed on its disk, started from an overlay of it
/// ([`started_from`]) with the stand-in for atomos Setup in its test image.
fn sealing_kept_machine(at: &Path) {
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
    // atomos Setup's seal, stood in for at the first start by the program a
    // release lays beside the daemon (decision 0258 as amended 2026-12-23).
    let setup = std::fs::read(shipped("atomos-test-setup")).expect("the stand-in");
    let image = signed_as_built(
        at,
        &atomos_test_image::tested(
            &std::fs::read(output(at, "efi")).expect("the UKI"),
            &atomos_test_image::fitting::TestFitting {
                setup: Some(&setup),
                ..atomos_test_image::fitting::TestFitting::alone(
                    &std::fs::read(shipped("atomos-testd")).expect("the daemon"),
                )
            },
        )
        .unwrap_or_else(|why| panic!("the image made from it for a test: {why}")),
    );
    let disk = its_raw_disk(at);
    around(
        &started_from(at),
        &image,
        &listed_on(&disk),
        Starting::Disk(&disk),
    );
}

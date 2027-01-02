// SPDX-License-Identifier: Apache-2.0

//! The test laptop's planned change of 2027-01-01 as the oracle: HP's
//! firmware (V75 01.13.02) with HP's and Microsoft's keys and Secure Boot
//! off, then the day's PK, KEK, db and dbx imported at the firmware's menu,
//! then Secure Boot switched on there. Its log of the start before
//! (2027-01-01 17:25, boot 85ffc13f) and the PCRs its kernel read were
//! recorded by the Secure Boot day (~/tcc/offload-logs/securebootday-files,
//! room-20270101/20270101T172555-before-1730); PCR 7 after the switch,
//! `2a218a75...`, was read at the next start but one (2027-01-02 00:34,
//! boot 0cdd81a4), after the import's own start, as the day's tool
//! `tools/pcr7.py` had computed it (`expected-pcr7.day`, `after-secure-boot`;
//! `after-import`, `897b64b3...`, the value for the keys with Secure Boot
//! still off, computed alone).
//!
//! `data/laptop/secure-boot-off.log` is that start's log cut to the events
//! of PCRs 2, 4 and 7 -- the ones the prediction reads -- as recorded, each
//! event's bytes unchanged: those of the other PCRs name the laptop's boot
//! entries and its firmware's settings. `secure-boot-off.pcrs` holds the
//! three PCRs its kernel read. The four lists are the day's
//! (`day-20270101/*.esl`, their digests in its `SHA256SUMS.day`), and
//! `loader.p7s` and `uki.p7s` the `SignedData` of the loader and the UKI
//! that start started, cut from their certificate tables: systemd-boot
//! 257.13 as the project signed it with the laptop's db key (the day's
//! `breakers/signedx64.efi`), and `atomos_20261230t0048z.efi`, whose
//! Authenticode digests are the log's events of them.
//!
//! Technique: scenario, a known answer -- the PCR 7 the laptop's TPM read
//! after the change; and the tool's value for the keys alone.

mod common;

use atomos_attestation::event_log::prediction::{Change, Components, Database, SecureBoot};
use atomos_attestation::event_log::{Kind, Log, read};
use atomos_image::signed_data::Presented;

/// The start's log, with Secure Boot off.
const LOG: &[u8] = include_bytes!("../data/laptop/secure-boot-off.log");

/// The PCRs 2, 4 and 7 its kernel read.
const VALUES: &str = include_str!("../data/laptop/secure-boot-off.pcrs");

/// The `SignedData` of the loader it started.
const LOADER_SIGNATURE: &[u8] = include_bytes!("../data/laptop/loader.p7s");

/// The `SignedData` of the UKI it started.
const UKI_SIGNATURE: &[u8] = include_bytes!("../data/laptop/uki.p7s");

/// PCR 7 as the laptop's TPM read it after the day's keys were imported
/// and Secure Boot switched on.
const SWITCHED_ON: &str = "2a218a75ed4b1025064a175450e6f46355fffdc2a7365d99db236a8b25df4f24";

/// PCR 7 the day's tool computed for the day's keys, Secure Boot still off.
const KEYS_ALONE: &str = "897b64b3632159c58325c61b88c121804032b1285081d1c051516bb3cbd508ae";

/// The day's PK, KEK, db and dbx, each a change of its variable.
fn the_day_s_lists() -> Vec<Change> {
    [
        (
            Database::PlatformKey,
            &include_bytes!("../data/laptop/PK.esl")[..],
        ),
        (
            Database::KeyExchangeKeys,
            &include_bytes!("../data/laptop/KEK.esl")[..],
        ),
        (
            Database::Allowed,
            &include_bytes!("../data/laptop/db.esl")[..],
        ),
        (
            Database::Forbidden,
            &include_bytes!("../data/laptop/dbx.esl")[..],
        ),
    ]
    .into_iter()
    .map(|(database, content)| Change {
        database,
        content: content.to_vec(),
    })
    .collect()
}

/// The loader and the UKI of `log`'s start from a disk, as the firmware
/// holds them: each its Authenticode digest as the log measured it, and
/// its signature.
fn from_the_disk(log: &Log) -> Vec<Presented> {
    let digests: Vec<Vec<u8>> = log
        .events()
        .iter()
        .filter(|event| event.pcr == 4 && event.kind == Kind::BootServicesApplication)
        .map(|event| event.digest(common::SHA256_BANK).expect("SHA-256").to_vec())
        .collect();
    // The five of HP's firmware volume, the loader, the UKI, the kernel.
    assert_eq!(digests.len(), 8, "the applications the start started");
    [(5, LOADER_SIGNATURE), (6, UKI_SIGNATURE)]
        .into_iter()
        .map(|(at, signature)| Presented {
            authenticode: digests[at][..].try_into().expect("32 bytes"),
            signature: Some(signature.to_vec()),
        })
        .collect()
}

/// Verifies: REQ-TPM-42. Technique: scenario, a known answer. Oracle: the
/// test laptop's TPM, PCR 7 read after the switch (boot 0cdd81a4).
#[test]
fn the_laptop_s_pcr_7_after_its_keys_and_secure_boot_on_is_what_its_log_before_predicts() {
    let log = read(LOG).expect("HP's log, cut to PCRs 2, 4 and 7");
    let verified = log
        .verify(&common::pcrs(VALUES))
        .expect("the log holds to the PCRs its kernel read");
    let loaded = from_the_disk(&log);
    assert_eq!(
        verified
            .predicted(
                &the_day_s_lists(),
                Components::Unknown,
                SecureBoot::SwitchedOn { loaded: &loaded }
            )
            .map(atomos_hexadecimal::encode),
        Ok(SWITCHED_ON.to_owned())
    );
}

/// Verifies: REQ-TPM-42. Technique: scenario, a known answer. Oracle: the
/// day's `tools/pcr7.py lists day-20270101 --secure-boot 0`.
#[test]
fn the_laptop_s_keys_alone_with_secure_boot_off_predict_the_day_s_computed_value() {
    let log = read(LOG).expect("HP's log, cut to PCRs 2, 4 and 7");
    let verified = log
        .verify(&common::pcrs(VALUES))
        .expect("the log holds to the PCRs its kernel read");
    assert_eq!(
        verified
            .predicted(&the_day_s_lists(), Components::Unknown, SecureBoot::Kept)
            .map(atomos_hexadecimal::encode),
        Ok(KEYS_ALONE.to_owned())
    );
}

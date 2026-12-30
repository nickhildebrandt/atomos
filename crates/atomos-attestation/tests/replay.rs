// SPDX-License-Identifier: Apache-2.0

//! A log replayed and held to a TPM's values. Oracle: the TPM's extend,
//! `PCRnew = SHA-256(PCRold || digest)` (TPM 2.0 Library Part 1, version 185, clause
//! 14.2), folded here apart from the crate, over PCRs reset as clause 14.1
//! and PFP section 10.4.5.3 say. Techniques: properties over random event
//! sequences, and a metamorphic relation -- an event appended and the log
//! replayed is the replayed value extended by it; partitions of what a
//! replay refuses (no bank, a PCR the PFP allots no firmware, an event
//! without the bank's digest, a Startup Locality out of its place); and,
//! for [`Log::verify`], the first event whose digest is not its data's and
//! the PCR read that parts first.

mod common;

use atomos_attestation::event_log::replay::{self, Disagreement, PCRS, Pcrs, STARTUP_LOCALITY};
use atomos_attestation::event_log::variable::Variable;
use atomos_attestation::event_log::{Algorithm, Event, Kind, Log, Specification};
use atomos_cryptography::digest::{Hashing, Standard, standard};
use atomos_image::signature_list::IMAGE_SECURITY_DATABASE;
use proptest::prelude::*;

use common::{SHA384_BANK, entry, event, log, measuring, no_action, specification};

/// The TPM's extend, written apart from the crate's.
fn extended(pcr: [u8; 32], digest: &[u8]) -> [u8; 32] {
    let mut hasher = Hashing::standard(Standard::TpmExtend);
    hasher.update(&pcr);
    hasher.update(digest);
    hasher.finish()
}

/// The PCRs `events` yield, folded apart from the crate: each PCR from
/// noughts, every event but an `EV_NO_ACTION` extended into its own.
fn folded(events: &[Event]) -> [[u8; 32]; PCRS] {
    let mut pcrs = [[0; 32]; PCRS];
    for event in events.iter().filter(|event| event.kind != Kind::NoAction) {
        let pcr = usize::try_from(event.pcr).unwrap();
        pcrs[pcr] = extended(
            pcrs[pcr],
            &standard(Standard::TcgPcClientEvent, &event.data),
        );
    }
    pcrs
}

/// The PCRs the PFP allots the firmware (its table 1).
const ALLOTTED: [u32; 18] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 23];

/// An event of any type into a PCR the PFP allots, its digest of its data.
fn any_event_into_an_allotted_pcr() -> impl Strategy<Value = Event> {
    (
        prop::sample::select(ALLOTTED.to_vec()),
        any::<u32>(),
        prop::collection::vec(any::<u8>(), 0..32),
    )
        .prop_map(|(pcr, kind, data)| event(pcr, Kind::of(kind), &data))
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    #[test]
    fn a_replay_is_the_fold_of_every_event_s_digest_into_its_pcr(
        events in prop::collection::vec(any_event_into_an_allotted_pcr(), 0..24),
    ) {
        let pcrs = log(events.clone()).replay().expect("a log of the SHA-256 bank");
        let expected = folded(&events);
        for pcr in ALLOTTED {
            prop_assert_eq!(pcrs.value(pcr), Some(expected[usize::try_from(pcr).unwrap()]));
            let last = events
                .iter()
                .rposition(|event| event.pcr == pcr && event.kind != Kind::NoAction);
            prop_assert_eq!(pcrs.last(pcr), last);
        }
    }

    #[test]
    fn an_event_appended_extends_its_pcr_s_replayed_value_by_its_digest(
        events in prop::collection::vec(any_event_into_an_allotted_pcr(), 0..16),
        appended in any_event_into_an_allotted_pcr().prop_filter("one that extends", |event| event.kind != Kind::NoAction),
    ) {
        let before = log(events.clone()).replay().expect("a log of the SHA-256 bank");
        let mut longer = events.clone();
        longer.push(appended.clone());
        let after = log(longer).replay().expect("a log of the SHA-256 bank");
        for pcr in ALLOTTED {
            let expected = if pcr == appended.pcr {
                extended(before.value(pcr).unwrap(), &standard(Standard::TcgPcClientEvent,&appended.data))
            } else {
                before.value(pcr).unwrap()
            };
            prop_assert_eq!(after.value(pcr), Some(expected));
        }
        prop_assert_eq!(after.last(appended.pcr), Some(events.len()));
    }

    #[test]
    fn a_log_holds_to_the_values_it_yields_and_to_no_other(
        events in prop::collection::vec(any_event_into_an_allotted_pcr(), 1..16),
        changed in prop::sample::select(ALLOTTED.to_vec()),
    ) {
        let built = log(events);
        let pcrs = built.replay().expect("a log of the SHA-256 bank");
        let mut read: Vec<(u32, [u8; 32])> =
            ALLOTTED.iter().map(|pcr| (*pcr, pcrs.value(*pcr).unwrap())).collect();
        prop_assert_eq!(built.verify(&read).map(|verified| verified.pcrs().clone()), Ok(pcrs.clone()));
        let at = ALLOTTED.iter().position(|pcr| *pcr == changed).unwrap();
        read[at].1[0] ^= 1;
        prop_assert_eq!(
            built.verify(&read),
            Err(Disagreement::Value {
                pcr: changed,
                read: atomos_hexadecimal::encode(read[at].1),
                replayed: atomos_hexadecimal::encode(pcrs.value(changed).unwrap()),
                last: pcrs.last(changed),
            })
        );
    }
}

#[test]
fn a_startup_locality_is_pcr_0_s_reset_value_its_last_byte_the_locality() {
    let mut locality = STARTUP_LOCALITY.to_vec();
    locality.push(3);
    let pcrs = log(vec![
        no_action(&locality),
        event(0, Kind::PostCode, b"code"),
    ])
    .replay()
    .expect("a log");
    let mut reset = [0; 32];
    reset[31] = 3;
    assert_eq!(
        pcrs.value(0),
        Some(extended(
            reset,
            &standard(Standard::TcgPcClientEvent, b"code")
        ))
    );
    // An H-CRTM's start, locality 4, and locality 0 said.
    for said in [0, 4] {
        let mut locality = STARTUP_LOCALITY.to_vec();
        locality.push(said);
        let mut reset = [0; 32];
        reset[31] = said;
        assert_eq!(
            log(vec![no_action(&locality)]).replay().unwrap().value(0),
            Some(reset)
        );
    }
}

#[test]
fn a_startup_locality_out_of_its_place_or_of_no_defined_locality_is_refused() {
    let locality = |said: u8| {
        let mut data = STARTUP_LOCALITY.to_vec();
        data.push(said);
        no_action(&data)
    };
    for (name, events, at) in [
        (
            "after PCR 0 was extended",
            vec![event(0, Kind::PostCode, b"code"), locality(3)],
            1,
        ),
        ("said twice", vec![locality(3), locality(3)], 1),
        ("locality 2", vec![locality(2)], 0),
    ] {
        assert_eq!(
            log(events).replay(),
            Err(replay::Error::Locality { event: at }),
            "{name}"
        );
    }
    // Another event of no action is no locality, wherever it is.
    let pcrs = log(vec![
        event(0, Kind::PostCode, b"code"),
        no_action(b"StartupLocalit"),
        no_action(b"SP800-155 Event3\0"),
    ])
    .replay()
    .expect("a log");
    assert_eq!(
        pcrs.value(0),
        Some(extended(
            [0; 32],
            &standard(Standard::TcgPcClientEvent, b"code")
        ))
    );
}

#[test]
fn a_log_without_a_sha_256_bank_of_32_byte_digests_yields_none() {
    let without = |algorithms: Vec<Algorithm>| {
        Log::new(Specification {
            algorithms,
            ..specification()
        })
        .expect("a specification")
        .replay()
    };
    assert_eq!(
        without(vec![Algorithm {
            id: SHA384_BANK,
            size: 48
        }]),
        Err(replay::Error::NoBank)
    );
    assert_eq!(
        without(vec![Algorithm {
            id: 0x000B,
            size: 31
        }]),
        Err(replay::Error::NoBank)
    );
}

#[test]
fn an_event_into_a_pcr_the_pfp_allots_no_firmware_is_refused() {
    for pcr in [17, 22, 24, u32::MAX] {
        assert_eq!(
            log(vec![
                event(4, Kind::Separator, &[0; 4]),
                event(pcr, Kind::EventTag, b"")
            ])
            .replay(),
            Err(replay::Error::Unallotted { event: 1, pcr }),
            "PCR {pcr}"
        );
    }
}

#[test]
fn an_event_that_extends_without_a_sha_256_digest_is_refused() {
    let without = Event {
        digests: Vec::new(),
        ..event(5, Kind::EfiAction, b"Exit Boot Services Invocation")
    };
    assert_eq!(
        log(vec![without]).replay(),
        Err(replay::Error::Unmeasured { event: 0, pcr: 5 })
    );
}

#[test]
fn a_pcr_the_pfp_allots_no_firmware_has_no_value_and_no_last_event() {
    let pcrs = log(Vec::new()).replay().expect("a log");
    assert_eq!(pcrs.value(16), Some([0; 32]));
    assert_eq!(pcrs.last(16), None);
    for pcr in [17, 22, 24] {
        assert_eq!(pcrs.value(pcr), None);
        assert_eq!(pcrs.last(pcr), None);
    }
}

/// `log` held to the values it yields itself, of every PCR the PFP allots:
/// what is left to part is an event's digest from its data.
fn held(log: &Log) -> Result<Pcrs, Disagreement> {
    let pcrs = log.replay()?;
    let read: Vec<(u32, [u8; 32])> = (0..=16)
        .chain([23])
        .map(|pcr| (pcr, pcrs.value(pcr).expect("an allotted PCR")))
        .collect();
    log.verify(&read).map(|verified| verified.pcrs().clone())
}

#[test]
fn the_first_event_whose_digest_is_not_its_data_s_is_where_the_log_parts() {
    let variable = Variable::new(IMAGE_SECURITY_DATABASE, "db", vec![1, 2, 3]).bytes();
    let forged = measuring(7, Kind::VariableDriverConfiguration, &variable, [0; 32]);
    let action = measuring(
        5,
        Kind::EfiAction,
        b"Exit Boot Services Invocation",
        [0; 32],
    );
    let events = vec![
        event(7, Kind::VariableDriverConfiguration, &variable),
        forged,
        action,
    ];
    let built = log(events);
    assert_eq!(
        held(&built),
        Err(Disagreement::Digest {
            event: 1,
            kind: "EV_EFI_VARIABLE_DRIVER_CONFIG"
        })
    );
    let action_alone = log(vec![measuring(
        5,
        Kind::EfiAction,
        b"Exit Boot Services Invocation",
        [0; 32],
    )]);
    assert_eq!(
        held(&action_alone),
        Err(Disagreement::Digest {
            event: 0,
            kind: "EV_EFI_ACTION"
        })
    );
    // Only the PCRs read are held: an event of another PCR is the TPM's
    // word against nothing.
    let pcr_7 = action_alone
        .replay()
        .expect("one bank")
        .value(7)
        .expect("allotted");
    assert_eq!(
        action_alone
            .verify(&[(7, pcr_7)])
            .map(|verified| verified.pcrs().value(7)),
        Ok(Some(pcr_7))
    );
}

#[test]
fn a_separator_s_digest_is_its_data_s_and_its_error_form_is_the_firmware_s() {
    // PFP table 27: a separator of 00000000h or FFFFFFFFh records its data's
    // digest; its error form the digest of the value 1, its data the
    // firmware's to choose.
    for data in [[0; 4], [0xff; 4]] {
        assert_eq!(
            held(&log(vec![measuring(4, Kind::Separator, &data, [0; 32])])),
            Err(Disagreement::Digest {
                event: 0,
                kind: "EV_SEPARATOR"
            })
        );
    }
    let error_form = log(vec![measuring(
        4,
        Kind::Separator,
        b"the firmware's own word",
        standard(Standard::TcgPcClientEvent, &1u32.to_le_bytes()),
    )]);
    assert!(held(&error_form).is_ok());
}

#[test]
fn an_authority_s_digest_is_of_the_event_or_in_pfp_1_05_s_form_of_the_entry_alone() {
    let measured = Variable::new(IMAGE_SECURITY_DATABASE, "db", entry(b"key")).bytes();
    let of_the_event = measuring(
        7,
        Kind::VariableAuthority,
        &measured,
        standard(Standard::TcgPcClientEvent, &measured),
    );
    let of_the_entry = measuring(
        7,
        Kind::VariableAuthority,
        &measured,
        standard(Standard::TcgPcClientEvent, &entry(b"key")),
    );
    let of_neither = measuring(
        7,
        Kind::VariableAuthority,
        &measured,
        standard(Standard::TcgPcClientEvent, b"key"),
    );
    assert!(held(&log(vec![of_the_event, of_the_entry])).is_ok());
    assert_eq!(
        held(&log(vec![of_neither])),
        Err(Disagreement::Digest {
            event: 0,
            kind: "EV_EFI_VARIABLE_AUTHORITY"
        })
    );
    let not_a_variable = measuring(7, Kind::VariableAuthority, b"no variable", [0; 32]);
    assert!(held(&log(vec![not_a_variable])).is_err());
}

#[test]
fn an_event_whose_digest_describes_what_it_measured_is_not_held_to_its_data() {
    // PFP table 27: an application's digest is of its image, its data
    // where it was loaded.
    let loader = measuring(
        4,
        Kind::BootServicesApplication,
        b"a device path",
        [0x4c; 32],
    );
    assert!(held(&log(vec![loader])).is_ok());
}

#[test]
fn of_several_pcrs_that_part_the_one_whose_last_event_comes_first_is_named() {
    let built = log(vec![
        event(
            4,
            Kind::EfiAction,
            b"Calling EFI Application from Boot Option",
        ),
        event(7, Kind::Separator, &[0; 4]),
        event(4, Kind::Separator, &[0; 4]),
    ]);
    let pcrs = built.replay().expect("a log");
    let wrong = [1; 32];
    // PCR 4's last event is 2, PCR 7's is 1, PCR 9 has none: 9 parts first.
    assert_eq!(
        built.verify(&[(4, wrong), (7, wrong)]),
        Err(Disagreement::Value {
            pcr: 7,
            read: atomos_hexadecimal::encode(wrong),
            replayed: atomos_hexadecimal::encode(pcrs.value(7).unwrap()),
            last: Some(1),
        })
    );
    assert_eq!(
        built.verify(&[(4, wrong), (9, wrong), (7, wrong)]),
        Err(Disagreement::Value {
            pcr: 9,
            read: atomos_hexadecimal::encode(wrong),
            replayed: atomos_hexadecimal::encode([0; 32]),
            last: None,
        })
    );
}

#[test]
fn of_several_pcrs_of_no_event_that_part_the_first_read_is_named() {
    let wrong = [1; 32];
    assert_eq!(
        log(Vec::new()).verify(&[(9, wrong), (8, wrong)]),
        Err(Disagreement::Value {
            pcr: 9,
            read: atomos_hexadecimal::encode(wrong),
            replayed: atomos_hexadecimal::encode([0; 32]),
            last: None,
        })
    );
}

#[test]
fn a_value_read_of_a_pcr_no_firmware_log_speaks_for_is_refused() {
    assert_eq!(
        log(Vec::new()).verify(&[(17, [0xff; 32])]),
        Err(Disagreement::Unallotted { pcr: 17 })
    );
}

#[test]
fn a_log_that_yields_no_values_holds_to_none() {
    let without = Event {
        digests: Vec::new(),
        ..event(5, Kind::EfiAction, b"x")
    };
    assert_eq!(
        log(vec![without]).verify(&[]),
        Err(Disagreement::Unreplayable(replay::Error::Unmeasured {
            event: 0,
            pcr: 5
        }))
    );
}

#[test]
fn a_disagreement_says_the_pcr_both_values_and_the_last_event() {
    let said = Disagreement::Value {
        pcr: 7,
        read: "aa".to_owned(),
        replayed: "bb".to_owned(),
        last: Some(12),
    }
    .to_string();
    assert_eq!(
        said,
        "PCR 7 reads aa and the log yields bb, after its last event, 12"
    );
    let said = Disagreement::Value {
        pcr: 9,
        read: "aa".to_owned(),
        replayed: "bb".to_owned(),
        last: None,
    }
    .to_string();
    assert_eq!(
        said,
        "PCR 9 reads aa and the log yields bb, after no event of it"
    );
}

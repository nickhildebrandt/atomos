// SPDX-License-Identifier: Apache-2.0

//! PCR 7 predicted after a change of PK, KEK, db or dbx. Oracle: the next
//! start's own log, built as the firmware measures it (PFP section
//! 3.3.4.8) with the new contents, and replayed -- a metamorphic relation:
//! changing a variable and predicting commutes with measuring the changed
//! variable and replaying. The firmware's own measurement is the oracle of
//! the recorded update in `recorded.rs`. Then every refusal, by its
//! partition: a change the log cannot place, a change of mode, an authority
//! that leaves db, one a new certificate may precede, and a component dbx
//! revokes -- and where the same change is no refusal (Secure Boot off, an
//! authority of another vendor's). Last, forged logs, whose digests replay
//! to the TPM's values and whose types lie: an event of PCR 7 relabelled,
//! Secure Boot unproven, a component relabelled. Then PCR 7's extra events:
//! the actions a firmware measures of its settings, what is of the policy
//! and what only says so, and the comparison with a machine's record.

mod common;

use atomos_attestation::event_log::prediction::{
    Change, Components, Database, Error, ExtraEvent, Identity, Loaded, unrecorded,
};
use atomos_attestation::event_log::replay;
use atomos_attestation::event_log::variable::{self, Variable};
use atomos_attestation::event_log::{
    DEBUG_MODE, DEVICE_DATABASE, DEVICE_SECURITY_DATABASE, Event, Kind, Log, MEASUREMENT_ERROR,
};
use atomos_boot_disk::gpt::Guid;
use atomos_cryptography::digest::{Sha2, Standard, standard};
use atomos_image::signature_list::{
    self, GLOBAL_VARIABLE, IMAGE_SECURITY_DATABASE, List, SHA256, Signature, X509,
};
use proptest::prelude::*;

use common::{
    EMBEDDED, HeldToItself, LOADER, OPTION_ROM, Start, certificate, configuration, database, entry,
    event, log, measured_as, measuring, no_action, pcr_7, relabelled, verified,
};

/// The project's key every start below trusts.
fn project() -> Vec<u8> {
    certificate("project")
}

/// `database` changed to `content`.
fn change(database: Database, content: Vec<u8>) -> Change {
    Change { database, content }
}

#[test]
fn no_change_predicts_the_pcr_7_this_start_yields() {
    let start = Start::of(&project()).log();
    assert_eq!(start.predicted(&[], Components::Unknown), Ok(pcr_7(&start)));
}

#[test]
fn a_new_kek_predicts_the_pcr_7_of_the_start_that_measures_it() {
    let before = Start::of(&project());
    let kek = database(&[(X509, &project()), (X509, &certificate("KEK 2K CA 2023"))]);
    let after = Start {
        key_exchange_keys: kek.clone(),
        ..Start::of(&project())
    };
    assert_eq!(
        before.log().predicted(
            &[change(Database::KeyExchangeKeys, kek)],
            Components::Vouched
        ),
        Ok(pcr_7(&after.log()))
    );
}

#[test]
fn db_and_kek_appended_as_the_2023_update_appends_predict_the_next_start_s_pcr_7() {
    let before = Start::of(&project());
    let kek = database(&[(X509, &project()), (X509, &certificate("KEK 2K CA 2023"))]);
    let db = database(&[
        (X509, &project()),
        (X509, &certificate("Windows UEFI CA 2023")),
        (X509, &certificate("UEFI CA 2023")),
        (SHA256, &[0x11; 32]),
    ]);
    let after = Start {
        key_exchange_keys: kek.clone(),
        allowed: db.clone(),
        ..Start::of(&project())
    };
    assert_eq!(
        before.log().predicted(
            &[
                change(Database::Allowed, db),
                change(Database::KeyExchangeKeys, kek)
            ],
            Components::Vouched
        ),
        Ok(pcr_7(&after.log()))
    );
}

#[test]
fn a_dbx_entry_appended_that_revokes_nothing_started_predicts_the_next_start_s_pcr_7() {
    let before = Start::of(&project());
    let dbx = database(&[(SHA256, &[0xdd; 32]), (SHA256, &[0xde; 32])]);
    let after = Start {
        forbidden: dbx.clone(),
        ..Start::of(&project())
    };
    assert_eq!(
        before
            .log()
            .predicted(&[change(Database::Forbidden, dbx)], Components::Vouched),
        Ok(pcr_7(&after.log()))
    );
}

#[test]
fn a_new_pk_where_one_was_predicts_the_pcr_7_of_the_start_that_measures_it() {
    let before = Start::of(&project());
    let pk = database(&[(X509, &certificate("another platform key"))]);
    let after = Start {
        platform_key: pk.clone(),
        ..Start::of(&project())
    };
    assert_eq!(
        before
            .log()
            .predicted(&[change(Database::PlatformKey, pk)], Components::Vouched),
        Ok(pcr_7(&after.log()))
    );
}

#[test]
fn dbx_emptied_is_measured_as_a_variable_of_no_bytes() {
    let before = Start::of(&project());
    let after = Start {
        forbidden: Vec::new(),
        ..Start::of(&project())
    };
    assert_eq!(
        before.log().predicted(
            &[change(Database::Forbidden, Vec::new())],
            Components::Vouched
        ),
        Ok(pcr_7(&after.log()))
    );
}

/// Certificates, of which a db is made: each list one entry.
fn any_certificates() -> impl Strategy<Value = Vec<Vec<u8>>> {
    prop::collection::vec(prop::collection::vec(any::<u8>(), 1..24), 0..4)
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    #[test]
    fn certificates_appended_to_db_and_kek_predict_what_the_next_start_measures(
        kek in any_certificates(),
        db in any_certificates(),
    ) {
        let entries = |added: &[Vec<u8>]| {
            let project = project();
            let mut entries: Vec<(Guid, &[u8])> = vec![(X509, &project[..])];
            entries.extend(added.iter().map(|certificate| (X509, &certificate[..])));
            database(&entries)
        };
        let after = Start {
            key_exchange_keys: entries(&kek),
            allowed: entries(&db),
            ..Start::of(&project())
        };
        prop_assert_eq!(
            Start::of(&project()).log().predicted(&[
                change(Database::KeyExchangeKeys, entries(&kek)),
                change(Database::Allowed, entries(&db)),
            ], Components::Vouched),
            Ok(pcr_7(&after.log()))
        );
    }
}

#[test]
fn a_variable_named_twice_in_one_change_is_refused() {
    let start = Start::of(&project()).log();
    assert_eq!(
        start.predicted(
            &[
                change(Database::Allowed, Vec::new()),
                change(Database::Allowed, Vec::new())
            ],
            Components::Vouched
        ),
        Err(Error::Repeated {
            database: Database::Allowed
        })
    );
}

#[test]
fn a_change_of_a_variable_the_log_never_measured_in_pcr_7_is_refused() {
    let without_dbx = log(vec![
        configuration(GLOBAL_VARIABLE, "SecureBoot", &[1]),
        // dbx measured into PCR 1 is no policy's measurement.
        event(
            1,
            Kind::VariableDriverConfiguration,
            &Variable::new(IMAGE_SECURITY_DATABASE, "dbx", Vec::new()).bytes(),
        ),
        configuration(GLOBAL_VARIABLE, "Boot0000", b"an entry"),
    ]);
    assert_eq!(
        without_dbx.predicted(
            &[change(Database::Forbidden, Vec::new())],
            Components::Vouched
        ),
        Err(Error::Unmeasured {
            database: Database::Forbidden
        })
    );
}

#[test]
fn a_variable_measured_twice_in_pcr_7_is_refused() {
    let twice = log(vec![
        configuration(IMAGE_SECURITY_DATABASE, "db", &[]),
        configuration(IMAGE_SECURITY_DATABASE, "db", &[]),
    ]);
    assert_eq!(
        twice.predicted(&[], Components::Unknown),
        Err(Error::Remeasured {
            database: Database::Allowed,
            event: 1
        })
    );
}

#[test]
fn a_measurement_of_pcr_7_that_cannot_be_measured_anew_is_refused() {
    // One whose digest is not of its data is no verified log's.
    let variable = Variable::new(GLOBAL_VARIABLE, "KEK", Vec::new()).bytes();
    let forged = log(vec![measuring(
        7,
        Kind::VariableDriverConfiguration,
        &variable,
        [0; 32],
    )]);
    let pcr_7 = forged
        .replay()
        .expect("one bank")
        .value(7)
        .expect("allotted");
    assert_eq!(
        forged.verify(&[(7, pcr_7)]),
        Err(replay::Disagreement::Digest {
            event: 0,
            kind: "EV_EFI_VARIABLE_DRIVER_CONFIG",
            bank: Sha2::Sha256
        })
    );
    assert_eq!(
        log(vec![event(
            7,
            Kind::VariableDriverConfiguration,
            b"no variable"
        )])
        .predicted(&[], Components::Unknown),
        Err(Error::Unrecomputable { event: 0 })
    );
    let mut start = Start::of(&project()).log().events().to_vec();
    start.push(event(7, Kind::VariableAuthority, b"no variable"));
    assert_eq!(
        log(start.clone()).predicted(
            &[change(Database::Allowed, database(&[(X509, &project())]))],
            Components::Vouched
        ),
        Err(Error::Unrecomputable {
            event: start.len() - 1
        })
    );
}

#[test]
fn a_change_whose_content_is_no_signature_lists_is_refused() {
    assert_eq!(
        Start::of(&project()).log().predicted(
            &[change(Database::KeyExchangeKeys, vec![1, 2, 3])],
            Components::Vouched
        ),
        Err(Error::Unreadable {
            database: Database::KeyExchangeKeys,
            measured: false
        })
    );
}

#[test]
fn a_db_or_dbx_the_log_measured_as_no_signature_lists_is_refused_where_db_changes() {
    let broken_db = Start {
        allowed: vec![1, 2, 3],
        ..Start::of(&project())
    };
    assert_eq!(
        broken_db.log().predicted(
            &[change(Database::Allowed, database(&[(X509, &project())]))],
            Components::Vouched
        ),
        Err(Error::Unreadable {
            database: Database::Allowed,
            measured: true
        })
    );
    let broken_dbx = Start {
        forbidden: vec![1, 2, 3],
        ..Start::of(&project())
    };
    assert_eq!(
        broken_dbx.log().predicted(
            &[change(Database::Allowed, database(&[(X509, &project())]))],
            Components::Vouched
        ),
        Err(Error::Unreadable {
            database: Database::Forbidden,
            measured: true
        })
    );
}

#[test]
fn a_pk_set_where_none_was_or_taken_away_changes_the_mode_and_is_refused() {
    let in_setup_mode = Start {
        platform_key: Vec::new(),
        secure_boot: 0,
        authorities: Vec::new(),
        ..Start::of(&project())
    };
    assert_eq!(
        in_setup_mode.log().predicted(
            &[change(
                Database::PlatformKey,
                database(&[(X509, &project())])
            )],
            Components::Vouched
        ),
        Err(Error::ModeChange { set: true })
    );
    assert_eq!(
        Start::of(&project()).log().predicted(
            &[change(Database::PlatformKey, Vec::new())],
            Components::Vouched
        ),
        Err(Error::ModeChange { set: false })
    );
}

#[test]
fn an_authority_db_does_not_hold_as_the_log_measured_it_is_refused() {
    let start = Start {
        authorities: vec![certificate("nobody's")],
        ..Start::of(&project())
    };
    assert_eq!(
        start.log().predicted(
            &[change(Database::Forbidden, Vec::new())],
            Components::Vouched
        ),
        Err(Error::AuthorityUnknown { event: 15 })
    );
}

#[test]
fn db_without_the_entry_that_verified_the_loader_is_refused() {
    let db = database(&[(X509, &certificate("another"))]);
    assert_eq!(
        Start::of(&project())
            .log()
            .predicted(&[change(Database::Allowed, db)], Components::Vouched),
        Err(Error::AuthorityLeaves { event: 15 })
    );
}

#[test]
fn a_certificate_put_before_the_one_that_verified_may_verify_instead_and_is_refused() {
    let db = database(&[(X509, &certificate("in front")), (X509, &project())]);
    assert_eq!(
        Start::of(&project())
            .log()
            .predicted(&[change(Database::Allowed, db)], Components::Vouched),
        Err(Error::AuthorityPreceded { event: 15 })
    );
    // One that was in front before, and verified nothing, may stay there.
    let before = Start {
        allowed: database(&[(X509, &certificate("in front")), (X509, &project())]),
        ..Start::of(&project())
    };
    let db = database(&[
        (X509, &certificate("in front")),
        (X509, &project()),
        (X509, &certificate("behind")),
    ]);
    let after = Start {
        allowed: db.clone(),
        ..Start::of(&project())
    };
    assert_eq!(
        before
            .log()
            .predicted(&[change(Database::Allowed, db)], Components::Vouched),
        Ok(pcr_7(&after.log()))
    );
}

#[test]
fn where_a_digest_of_db_verified_any_certificate_added_may_verify_first() {
    let hash = [0x4c; 32];
    let by_hash = Start {
        allowed: database(&[(SHA256, &hash)]),
        authorities: vec![hash.to_vec()],
        ..Start::of(&project())
    };
    let behind = database(&[(SHA256, &hash), (X509, &certificate("behind"))]);
    assert_eq!(
        by_hash
            .log()
            .predicted(&[change(Database::Allowed, behind)], Components::Vouched),
        Err(Error::AuthorityPreceded { event: 15 })
    );
    // The same digest put in front under another owner is found first.
    let in_front = signature_list::bytes(&[List {
        kind: SHA256,
        header: Vec::new(),
        size: 48,
        signatures: vec![Signature {
            owner: Guid::stored([0x0b; 16]),
            data: hash.to_vec(),
        }],
    }]);
    let mut duplicated = in_front;
    duplicated.extend(database(&[(SHA256, &hash)]));
    assert_eq!(
        by_hash.log().predicted(
            &[change(Database::Allowed, duplicated)],
            Components::Vouched
        ),
        Err(Error::AuthorityPreceded { event: 15 })
    );
    let hashes = database(&[(SHA256, &hash), (SHA256, &[0x12; 32])]);
    let after = Start {
        allowed: hashes.clone(),
        authorities: vec![hash.to_vec()],
        ..Start::of(&project())
    };
    assert_eq!(
        by_hash
            .log()
            .predicted(&[change(Database::Allowed, hashes)], Components::Vouched),
        Ok(pcr_7(&after.log()))
    );
}

#[test]
fn another_digest_put_before_a_digest_that_verified_changes_nothing() {
    // edk2's IsSignatureFoundInDatabase stops only at an entry of the
    // digest sought: another digest in front of it is passed over.
    let hash = [0x4c; 32];
    let by_hash = Start {
        allowed: database(&[(SHA256, &hash)]),
        authorities: vec![hash.to_vec()],
        ..Start::of(&project())
    };
    let in_front = database(&[(SHA256, &[0x12; 32]), (SHA256, &hash)]);
    let after = Start {
        allowed: in_front.clone(),
        ..by_hash
    };
    assert_eq!(
        Start {
            allowed: database(&[(SHA256, &hash)]),
            authorities: vec![hash.to_vec()],
            ..Start::of(&project())
        }
        .log()
        .predicted(&[change(Database::Allowed, in_front)], Components::Vouched),
        Ok(pcr_7(&after.log()))
    );
}

#[test]
fn dbx_that_revokes_the_authority_or_a_component_started_is_refused() {
    let start = Start::of(&project()).log();
    for (name, dbx, at) in [
        (
            "the project's certificate",
            database(&[(X509, &project())]),
            15,
        ),
        ("the loader's digest", database(&[(SHA256, &LOADER)]), 16),
        (
            "the option ROM's digest",
            database(&[(SHA256, &OPTION_ROM)]),
            6,
        ),
    ] {
        assert_eq!(
            start.predicted(&[change(Database::Forbidden, dbx)], Components::Vouched),
            Err(Error::Revoked { event: at }),
            "{name}"
        );
    }
    // The firmware's own driver is verified by no db: dbx cannot revoke it.
    let embedded = database(&[(SHA256, &EMBEDDED)]);
    let after = Start {
        forbidden: embedded.clone(),
        ..Start::of(&project())
    };
    assert_eq!(
        start.predicted(
            &[change(Database::Forbidden, embedded)],
            Components::Vouched
        ),
        Ok(pcr_7(&after.log()))
    );
}

#[test]
fn without_secure_boot_dbx_revokes_nothing_the_firmware_starts() {
    let off = || Start {
        secure_boot: 0,
        authorities: Vec::new(),
        ..Start::of(&project())
    };
    let dbx = database(&[(SHA256, &LOADER)]);
    let after = Start {
        forbidden: dbx.clone(),
        ..off()
    };
    assert_eq!(
        off()
            .log()
            .predicted(&[change(Database::Forbidden, dbx)], Components::Vouched),
        Ok(pcr_7(&after.log()))
    );
}

#[test]
fn an_authority_of_another_verifier_or_one_measured_twice_is_refused_where_db_changes() {
    // shim measures the certificate it verified by under its own vendor
    // and name, and searches in an order of its own; edk2 measures each
    // entry of db once.
    let shim = event(
        7,
        Kind::VariableAuthority,
        &Variable::new(
            Guid::stored([0x50; 16]),
            "Shim",
            b"vendor certificate".to_vec(),
        )
        .bytes(),
    );
    let db = database(&[(X509, &project()), (X509, &certificate("behind"))]);
    let mut events = Start::of(&project()).log().events().to_vec();
    events.push(shim);
    let with_shim = log(events.clone());
    assert_eq!(
        with_shim.predicted(
            &[change(Database::Allowed, db.clone())],
            Components::Vouched
        ),
        Err(Error::Foreign { event: 17 })
    );
    // A change of KEK alone reaches no authority: kept as measured.
    let kek = database(&[(X509, &project()), (X509, &certificate("2023"))]);
    let mut next = Start {
        key_exchange_keys: kek.clone(),
        ..Start::of(&project())
    }
    .log()
    .events()
    .to_vec();
    next.push(events[17].clone());
    assert_eq!(
        with_shim.predicted(
            &[change(Database::KeyExchangeKeys, kek)],
            Components::Unknown
        ),
        Ok(pcr_7(&log(next)))
    );
    let twice = Start {
        authorities: vec![project(), project()],
        ..Start::of(&project())
    };
    assert_eq!(
        twice
            .log()
            .predicted(&[change(Database::Allowed, db)], Components::Vouched),
        Err(Error::AuthorityRepeated { event: 16 })
    );
}

#[test]
fn an_authority_in_pfp_1_05_s_form_is_judged_by_the_entry_it_names() {
    // PFP table 27: the digest is of the event's data, or in PFP 1.05's
    // form of the entry alone; one of neither names an entry the TPM was
    // not told of, and is no verified log's.
    let mut events = Start::of(&project()).log().events().to_vec();
    let data = events[15].data.clone();
    events[15] = measuring(7, Kind::VariableAuthority, &data, [0x15; 32]);
    let forged = log(events.clone());
    let read_7 = forged
        .replay()
        .expect("one bank")
        .value(7)
        .expect("allotted");
    assert_eq!(
        forged.verify(&[(7, read_7)]),
        Err(replay::Disagreement::Digest {
            event: 15,
            kind: "EV_EFI_VARIABLE_AUTHORITY",
            bank: Sha2::Sha256
        })
    );
    let db = database(&[(X509, &project()), (X509, &certificate("behind"))]);
    let variable = atomos_attestation::event_log::variable::read(&data).expect("a variable");
    events[15] = measured_as(7, Kind::VariableAuthority, &data, &variable.data);
    let mut next = Start {
        allowed: db.clone(),
        ..Start::of(&project())
    }
    .log()
    .events()
    .to_vec();
    next[15] = events[15].clone();
    assert_eq!(
        log(events).predicted(&[change(Database::Allowed, db)], Components::Vouched),
        Ok(pcr_7(&log(next)))
    );
}

#[test]
fn where_a_digest_verified_a_certificate_taken_out_of_db_may_have_ended_the_search_and_is_refused()
{
    // edk2's IsAllowedByDb ends at the first certificate that verifies,
    // and measures nothing where dbx revokes it by its to-be-signed part:
    // the digest after it verified. Without it, a later one may verify.
    let hash = [0x4c; 32];
    let by_hash = Start {
        allowed: database(&[
            (X509, &certificate("revoked")),
            (X509, &project()),
            (SHA256, &hash),
        ]),
        authorities: vec![hash.to_vec()],
        ..Start::of(&project())
    };
    for db in [
        database(&[(X509, &project()), (SHA256, &hash)]),
        database(&[
            (X509, &project()),
            (X509, &certificate("revoked")),
            (SHA256, &hash),
        ]),
    ] {
        assert_eq!(
            by_hash
                .log()
                .predicted(&[change(Database::Allowed, db)], Components::Vouched),
            Err(Error::AuthorityPreceded { event: 15 })
        );
    }
    // Where a certificate verified, nothing before it did: one taken out
    // from before it changes nothing.
    let behind = Start {
        allowed: database(&[(X509, &certificate("in front")), (X509, &project())]),
        ..Start::of(&project())
    };
    let db = database(&[(X509, &project())]);
    let after = Start {
        allowed: db.clone(),
        ..Start::of(&project())
    };
    assert_eq!(
        behind
            .log()
            .predicted(&[change(Database::Allowed, db)], Components::Unknown),
        Ok(pcr_7(&after.log()))
    );
}

#[test]
fn the_digest_of_a_component_loaded_put_into_db_may_be_measured_as_well_and_is_refused() {
    // An unsigned image is measured by every entry of db of its digest,
    // whatever the algorithm: a SHA-256 entry added beside the authority
    // that verified it is one more authority.
    let by_384 = Start {
        allowed: database(&[(X509, &project()), (Guid::stored([0x38; 16]), &[0x4c; 48])]),
        ..Start::of(&project())
    };
    let db = database(&[
        (X509, &project()),
        (Guid::stored([0x38; 16]), &[0x4c; 48]),
        (SHA256, &LOADER),
    ]);
    assert_eq!(
        by_384
            .log()
            .predicted(&[change(Database::Allowed, db)], Components::Vouched),
        Err(Error::AuthorityAdded { event: 16 })
    );
    assert_eq!(
        Error::AuthorityAdded { event: 16 }.to_string(),
        "the change puts into db the digest of the component of event 16: the firmware may \
         measure it as an authority as well"
    );
}

#[test]
fn a_digest_of_another_algorithm_put_into_db_or_any_but_an_image_s_sha_256_out_of_dbx_is_refused() {
    // edk2 holds an unsigned image to db under SHA-512, SHA-384, SHA-256
    // and SHA-1 alike, and measures each that matches.
    let sha384 = Guid::stored([0x38; 16]);
    let start = Start::of(&project()).log();
    let db = database(&[(X509, &project()), (sha384, &[0x4c; 48])]);
    assert_eq!(
        start.predicted(&[change(Database::Allowed, db)], Components::Vouched),
        Err(Error::Unjudged {
            database: Database::Allowed
        })
    );
    let before = Start {
        forbidden: database(&[(SHA256, &[0xdd; 32]), (X509, &certificate("intermediate"))]),
        ..Start::of(&project())
    };
    assert_eq!(
        before.log().predicted(
            &[change(
                Database::Forbidden,
                database(&[(SHA256, &[0xdd; 32])])
            )],
            Components::Vouched
        ),
        Err(Error::Unjudged {
            database: Database::Forbidden
        })
    );
}

#[test]
fn a_log_not_held_to_the_tpm_s_pcrs_2_4_and_7_predicts_nothing() {
    // A log whose firmware extended a PCR without recording it, or one
    // forged, is known only once the TPM's values are held to it: a
    // prediction needs PCR 7, whose events it folds, and PCRs 2 and 4,
    // whose components dbx may revoke.
    let start = Start::of(&project()).log();
    let pcrs = start.replay().expect("one bank");
    let read = |held: &[u32]| -> Vec<(u32, [u8; 32])> {
        held.iter()
            .map(|pcr| (*pcr, pcrs.value(*pcr).expect("allotted")))
            .collect()
    };
    for (held, missing) in [(&[4, 7][..], 2), (&[2, 7][..], 4), (&[2, 4][..], 7)] {
        let verified = start.verify(&read(held)).expect("held");
        assert_eq!(
            verified.predicted(&[], Components::Unknown),
            Err(Error::Unverified { pcr: missing })
        );
        assert!(verified.held(held[0]) && !verified.held(missing));
    }
    assert_eq!(
        start.verify(&read(&[7])).expect("held").loaded(),
        Err(Error::Unverified { pcr: 2 })
    );
    let verified = start.verify(&read(&[2, 4, 7])).expect("held");
    assert_eq!(
        verified.predicted(&[], Components::Unknown),
        Ok(pcr_7(&start))
    );
    assert_eq!(verified.pcrs(), &pcrs);
    assert_eq!(verified.log(), &start);
    assert_eq!(
        Error::Unverified { pcr: 7 }.to_string(),
        "PCR 7 was not held to the TPM's value: the log's events of it are its word alone"
    );
    // And a log that yields no values is not verified at all.
    let without = atomos_attestation::event_log::Event {
        digests: Vec::new(),
        ..event(7, Kind::Separator, &[0; 4])
    };
    assert_eq!(
        log(vec![without]).verify(&[]),
        Err(replay::Disagreement::Unreplayable(
            replay::Error::Unmeasured { event: 0, pcr: 7 }
        ))
    );
}

#[test]
fn what_the_firmware_loaded_from_outside_itself_is_listed_with_its_authenticode_digest() {
    let start = Start::of(&project()).log();
    assert_eq!(
        start.loaded(),
        Ok(vec![
            Loaded {
                event: 6,
                pcr: 2,
                kind: Kind::BootServicesDriver,
                authenticode: OPTION_ROM,
            },
            Loaded {
                event: 16,
                pcr: 4,
                kind: Kind::BootServicesApplication,
                authenticode: LOADER,
            },
        ])
    );
    let runtime = log(vec![measuring(
        2,
        Kind::RuntimeServicesDriver,
        b"runtime",
        [0x22; 32],
    )]);
    assert_eq!(
        runtime.loaded(),
        Ok(vec![Loaded {
            event: 0,
            pcr: 2,
            kind: Kind::RuntimeServicesDriver,
            authenticode: [0x22; 32],
        }])
    );
}

#[test]
fn the_databases_are_the_uefi_variables_by_their_names_and_vendors() {
    // Oracle: UEFI 2.11, section 3.3 (PK, KEK) and 32.7.1 (db, dbx).
    for (database, word, vendor) in [
        (Database::PlatformKey, "PK", GLOBAL_VARIABLE),
        (Database::KeyExchangeKeys, "KEK", GLOBAL_VARIABLE),
        (Database::Allowed, "db", IMAGE_SECURITY_DATABASE),
        (Database::Forbidden, "dbx", IMAGE_SECURITY_DATABASE),
    ] {
        assert_eq!(database.word(), word);
        assert_eq!(database.vendor(), vendor);
    }
}

#[test]
fn a_refusal_says_what_and_where() {
    assert_eq!(
        Error::Unreadable {
            database: Database::Allowed,
            measured: true
        }
        .to_string(),
        "db is no run of EFI_SIGNATURE_LISTs: as the log measured it"
    );
    assert_eq!(
        Error::Unreadable {
            database: Database::KeyExchangeKeys,
            measured: false
        }
        .to_string(),
        "KEK is no run of EFI_SIGNATURE_LISTs: as the change gives it"
    );
    assert!(
        Error::ModeChange { set: true }
            .to_string()
            .starts_with("the change sets a PK")
    );
    assert!(
        Error::ModeChange { set: false }
            .to_string()
            .starts_with("the change takes away the PK")
    );
}

#[test]
fn a_db_that_allows_more_is_refused_unless_the_components_are_vouched_for() {
    // A component the firmware refused at this start is in no log of it:
    // what more db allows, or less dbx forbids, may start at the next.
    let before = Start::of(&project());
    let gained = database(&[(X509, &project()), (X509, &certificate("behind"))]);
    assert_eq!(
        before.log().predicted(
            &[change(Database::Allowed, gained.clone())],
            Components::Unknown
        ),
        Err(Error::Widened {
            database: Database::Allowed
        })
    );
    let after = Start {
        allowed: gained.clone(),
        ..Start::of(&project())
    };
    assert_eq!(
        before.log().predicted(
            &[change(Database::Allowed, gained.clone())],
            Components::Vouched
        ),
        Ok(pcr_7(&after.log()))
    );
    assert_eq!(
        before.log().predicted(
            &[change(Database::Forbidden, Vec::new())],
            Components::Unknown
        ),
        Err(Error::Widened {
            database: Database::Forbidden
        })
    );
    // What db gives up and dbx takes on allows less: nothing to vouch for.
    let revoked = database(&[(SHA256, &[0xdd; 32]), (SHA256, &[0xde; 32])]);
    let after = Start {
        forbidden: revoked.clone(),
        ..Start::of(&project())
    };
    assert_eq!(
        before
            .log()
            .predicted(&[change(Database::Forbidden, revoked)], Components::Unknown),
        Ok(pcr_7(&after.log()))
    );
    // Without Secure Boot the firmware starts what it is given, whatever
    // db and dbx hold.
    let off = Start {
        secure_boot: 0,
        authorities: Vec::new(),
        ..Start::of(&project())
    };
    let after = Start {
        allowed: gained.clone(),
        ..off
    };
    assert_eq!(
        Start {
            secure_boot: 0,
            authorities: Vec::new(),
            ..Start::of(&project())
        }
        .log()
        .predicted(&[change(Database::Allowed, gained)], Components::Unknown),
        Ok(pcr_7(&after.log()))
    );
}

#[test]
fn a_certificate_put_into_dbx_may_revoke_a_chain_the_log_does_not_hold_and_is_refused() {
    // edk2's IsForbiddenByDbx holds every certificate of the chain that
    // signed against dbx's certificates and their digests; the log
    // measures the entry of db at the chain's end alone.
    let start = Start::of(&project()).log();
    for kind in [X509, Guid::stored([0x3b; 16])] {
        let dbx = database(&[(SHA256, &[0xdd; 32]), (kind, &certificate("intermediate"))]);
        assert_eq!(
            start.predicted(&[change(Database::Forbidden, dbx)], Components::Vouched),
            Err(Error::Unjudged {
                database: Database::Forbidden
            })
        );
    }
    // One dbx held already is no change of what it revokes.
    let held = database(&[(X509, &certificate("intermediate"))]);
    let before = Start {
        forbidden: held.clone(),
        ..Start::of(&project())
    };
    let mut more = held.clone();
    more.extend(database(&[(SHA256, &[0xde; 32])]));
    let after = Start {
        forbidden: more.clone(),
        ..Start::of(&project())
    };
    assert_eq!(
        before
            .log()
            .predicted(&[change(Database::Forbidden, more)], Components::Unknown),
        Ok(pcr_7(&after.log()))
    );
}

#[test]
fn a_component_verified_without_an_authority_of_db_is_no_pfp_firmware_s_log_and_is_refused() {
    let without = Start {
        authorities: Vec::new(),
        ..Start::of(&project())
    };
    assert_eq!(
        without.log().predicted(
            &[change(Database::Forbidden, Vec::new())],
            Components::Vouched
        ),
        Err(Error::Unauthorized { event: 6 })
    );
    // A change of PK or KEK leaves the authorities alone.
    let kek = database(&[(X509, &project()), (X509, &certificate("2023"))]);
    let after = Start {
        key_exchange_keys: kek.clone(),
        authorities: Vec::new(),
        ..Start::of(&project())
    };
    assert_eq!(
        without.log().predicted(
            &[change(Database::KeyExchangeKeys, kek)],
            Components::Unknown
        ),
        Ok(pcr_7(&after.log()))
    );
}

#[test]
fn an_event_of_pcr_7_relabelled_where_its_digest_still_holds_predicts_nothing() {
    // Forged logs, by the partitions of the type a forger gives
    // SecureBoot's event (event 1): one whose digest is of something else,
    // where its data become the forger's too; an action or an SPDM event,
    // whose digest binds its data, which stay a variable's; an authority,
    // of its data as they were or wrapped as the entry, the PFP's two
    // forms.
    let events = Start::of(&project()).log().events().to_vec();
    let start = log(events.clone());
    for kind in [Kind::PlatformFirmwareBlob, Kind::Other(0x8000_00ff)] {
        let forged = relabelled(&events, 1, kind, Some(b"anything"));
        assert_eq!(pcr_7(&forged), pcr_7(&start), "{kind:?}: the replay holds");
        assert_eq!(
            forged.predicted(&[], Components::Unknown),
            Err(Error::Unbelieved { event: 1 }),
            "{kind:?}"
        );
    }
    // Relabelled the separator's error form, whose digest is the value 1's
    // whatever its data, it is refused before any prediction: its digest is
    // no longer what the PFP says.
    let separator = relabelled(&events, 1, Kind::Separator, Some(b"anything"));
    assert_eq!(pcr_7(&separator), pcr_7(&start));
    assert_eq!(
        separator.verify(&[(7, pcr_7(&start))]),
        Err(replay::Disagreement::Digest {
            event: 1,
            kind: "EV_SEPARATOR",
            bank: Sha2::Sha256
        })
    );
    // An SPDM device's policy or authority keeps SecureBoot's data, which
    // name no variable of devdb; given other data, its digest no longer
    // holds.
    for kind in [Kind::SpdmDevicePolicy, Kind::SpdmDeviceAuthority] {
        let forged = relabelled(&events, 1, kind, None);
        assert_eq!(pcr_7(&forged), pcr_7(&start), "{kind:?}: the replay holds");
        assert_eq!(
            forged.predicted(&[], Components::Unknown),
            Err(Error::Unbelieved { event: 1 }),
            "{kind:?}"
        );
        assert_eq!(
            relabelled(&events, 1, kind, Some(b"anything")).verify(&[(7, pcr_7(&start))]),
            Err(replay::Disagreement::Digest {
                event: 1,
                kind: kind.word(),
                bank: Sha2::Sha256
            }),
            "{kind:?}"
        );
    }
    let action = relabelled(&events, 1, Kind::EfiAction, None);
    assert_eq!(
        action.predicted(&[], Components::Unknown),
        Err(Error::Unbelieved { event: 1 })
    );
    // An action's text in their place is no longer its digest's.
    let text = relabelled(&events, 1, Kind::EfiAction, Some(b"UEFI Debug Mode"));
    assert_eq!(
        text.verify(&[(7, pcr_7(&start))]),
        Err(replay::Disagreement::Digest {
            event: 1,
            kind: "EV_EFI_ACTION",
            bank: Sha2::Sha256
        })
    );
    let wrapped = Variable::new(IMAGE_SECURITY_DATABASE, "db", events[1].data.clone()).bytes();
    for data in [None, Some(&wrapped[..])] {
        let forged = relabelled(&events, 1, Kind::VariableAuthority, data);
        assert_eq!(pcr_7(&forged), pcr_7(&start));
        assert_eq!(
            forged.predicted(&[], Components::Unknown),
            Err(Error::SecureBootUnmeasured),
            "{data:?}"
        );
    }
    // A separator of 0 or all ones and an action of text are what they
    // say: their digests are of their data.
    let mut kept = events;
    kept.insert(14, event(7, Kind::EfiAction, b"DMA Protection Disabled"));
    kept.insert(14, event(7, Kind::Separator, &[0xff; 4]));
    let kept = log(kept);
    assert_eq!(kept.predicted(&[], Components::Unknown), Ok(pcr_7(&kept)));
}

/// Verifies: REQ-TPM-34. Technique: partition by the variable an SPDM
/// event's data name. Oracle: specification (PFP section 3.3.4.8, items 4
/// and 5, and table 27; UEFI 2.11, section 32.7.2).
#[test]
fn a_firmware_s_spdm_events_of_devdb_are_believed_and_kept_in_the_prediction() {
    // A firmware that validates SPDM devices measures devdb into PCR 7 as
    // an EV_EFI_SPDM_DEVICE_POLICY, and the entry that validated a device
    // as an EV_EFI_SPDM_DEVICE_AUTHORITY, each a variable of devdb.
    let mut events = Start::of(&project()).log().events().to_vec();
    let device = |kind, data| {
        event(
            7,
            kind,
            &Variable::new(DEVICE_SECURITY_DATABASE, DEVICE_DATABASE, data).bytes(),
        )
    };
    events.insert(
        14,
        device(
            Kind::SpdmDevicePolicy,
            database(&[(X509, &b"device root"[..])]),
        ),
    );
    events.push(device(Kind::SpdmDeviceAuthority, entry(b"device root")));
    let spdm = log(events.clone());
    assert_eq!(verified(&spdm).believed(), Ok(()));
    assert_eq!(spdm.predicted(&[], Components::Unknown), Ok(pcr_7(&spdm)));
    // Of another variable than devdb -- db's own name under devdb's
    // vendor, devdb's name under db's -- they are not what they say.
    for (vendor, name) in [
        (DEVICE_SECURITY_DATABASE, "db"),
        (IMAGE_SECURITY_DATABASE, DEVICE_DATABASE),
    ] {
        for kind in [Kind::SpdmDevicePolicy, Kind::SpdmDeviceAuthority] {
            let mut other = events.clone();
            other[14] = event(7, kind, &Variable::new(vendor, name, vec![1]).bytes());
            assert_eq!(
                verified(&log(other)).believed(),
                Err(Error::Unbelieved { event: 14 }),
                "{kind:?} of {name}"
            );
        }
    }
    // Data that are no variable at all are not believed either.
    let mut no_variable = events;
    no_variable[14] = event(7, Kind::SpdmDevicePolicy, b"no variable");
    assert_eq!(
        verified(&log(no_variable)).believed(),
        Err(Error::Unbelieved { event: 14 })
    );
}

/// Verifies: REQ-TPM-34. Technique: decision-table. Oracle: specification
/// (PFP section 3.3.2.2).
#[test]
fn the_separator_s_error_form_in_pcr_7_is_the_firmware_s_measurement_error() {
    // PFP section 3.3.2.2: a firmware that could not measure caps the PCRs
    // 0 to 7 with the value 1 and logs a separator of its own word; the
    // log holds, and PCR 7 records no policy to predict from.
    let events = Start::of(&project()).log().events().to_vec();
    let separator = 14;
    assert_eq!(
        (events[separator].pcr, events[separator].kind),
        (7, Kind::Separator)
    );
    let error_form = |pcr| {
        measured_as(
            pcr,
            Kind::Separator,
            b"the firmware could not measure its drivers",
            &MEASUREMENT_ERROR,
        )
    };
    let mut capped = events.clone();
    capped[separator] = error_form(7);
    let capped = log(capped);
    assert_eq!(
        capped.predicted(&[], Components::Unknown),
        Err(Error::MeasurementError { event: separator })
    );
    assert_eq!(
        verified(&capped).believed(),
        Err(Error::MeasurementError { event: separator })
    );
    // Before any event of PCR 7 the gate would not believe, it is named
    // first; after one, that one is.
    let mut relabelled_first = events.clone();
    relabelled_first[separator] = error_form(7);
    relabelled_first[1].kind = Kind::SpdmDevicePolicy;
    assert_eq!(
        verified(&log(relabelled_first)).believed(),
        Err(Error::Unbelieved { event: 1 })
    );
    // The gate is PCR 7's: the error form in PCR 0 alone leaves it whole.
    let mut elsewhere = events;
    elsewhere[7] = error_form(0);
    let elsewhere = log(elsewhere);
    assert_eq!(verified(&elsewhere).believed(), Ok(()));
    assert_eq!(
        elsewhere.predicted(&[], Components::Unknown),
        Ok(pcr_7(&elsewhere))
    );
}

/// Verifies: REQ-TPM-34. Technique: partition. Oracle: specification (PFP
/// section 3.3.4.8 and table 30; D-20261223-0423-2).
#[test]
fn the_firmware_s_debug_mode_is_read_where_pcr_7_measured_it_and_refuses_nothing() {
    // PFP section 3.3.4.8: the action "UEFI Debug Mode" in PCR 7 before
    // the debugger may be used; its text, without quotes or a nought, is
    // what its digest is of.
    let events = Start::of(&project()).log().events().to_vec();
    let mut debugged = events.clone();
    debugged.insert(14, event(7, Kind::EfiAction, DEBUG_MODE));
    let debugged = log(debugged);
    assert_eq!(verified(&debugged).debug_mode(), Ok(Some(14)));
    assert_eq!(verified(&debugged).believed(), Ok(()));
    assert_eq!(
        debugged.predicted(&[], Components::Unknown),
        Ok(pcr_7(&debugged))
    );
    assert_eq!(DEBUG_MODE, b"UEFI Debug Mode");
    for (pcr, text) in [
        (7, &b"UEFI Debug Mode\0"[..]),
        (7, &b"DMA Protection Disabled"[..]),
        (5, DEBUG_MODE),
    ] {
        let mut other = events.clone();
        other.insert(14, event(pcr, Kind::EfiAction, text));
        assert_eq!(
            verified(&log(other)).debug_mode(),
            Ok(None),
            "{pcr} {text:?}"
        );
    }
    assert_eq!(verified(&log(events)).debug_mode(), Ok(None));
    // Read of a log held to the TPM's PCR 7 alone.
    let pcrs = debugged.replay().expect("one bank");
    let without_pcr_7 = debugged
        .verify(&[(4, pcrs.value(4).expect("allotted"))])
        .expect("held");
    assert_eq!(
        without_pcr_7.debug_mode(),
        Err(Error::Unverified { pcr: 7 })
    );
    assert_eq!(without_pcr_7.believed(), Err(Error::Unverified { pcr: 7 }));
}

#[test]
fn secure_boot_unproven_is_never_taken_as_on_and_predicts_nothing() {
    let events = Start::of(&project()).log().events().to_vec();
    let mut without = events.clone();
    without.remove(1);
    assert_eq!(
        log(without).predicted(&[], Components::Unknown),
        Err(Error::SecureBootUnmeasured)
    );
    let mut twice = events.clone();
    twice.insert(2, configuration(GLOBAL_VARIABLE, "SecureBoot", &[1]));
    assert_eq!(
        log(twice).predicted(&[], Components::Unknown),
        Err(Error::SecureBootUnproven { event: 2 })
    );
    for value in [&[2][..], &[1, 0], &[0, 1]] {
        let mut other = events.clone();
        other[1] = configuration(GLOBAL_VARIABLE, "SecureBoot", value);
        assert_eq!(
            log(other).predicted(&[], Components::Unknown),
            Err(Error::SecureBootUnproven { event: 1 }),
            "{value:?}"
        );
    }
    // An action relabelled an authority holds its digest as an authority
    // of its data; where SecureBoot is 0, it made Secure Boot seem on.
    let off = Start {
        secure_boot: 0,
        authorities: Vec::new(),
        ..Start::of(&project())
    };
    let mut forged = off.log().events().to_vec();
    forged.push(event(
        7,
        Kind::VariableAuthority,
        b"Exit Boot Services Invocation",
    ));
    assert_eq!(
        log(forged.clone()).predicted(
            &[change(Database::Forbidden, database(&[(SHA256, &LOADER)]))],
            Components::Vouched
        ),
        Err(Error::SecureBootUnproven {
            event: forged.len() - 1
        })
    );
    // A SecureBoot the firmware did not find, measured as no bytes, is 0.
    let mut missing = off.log().events().to_vec();
    missing[1] = configuration(GLOBAL_VARIABLE, "SecureBoot", &[]);
    let missing = log(missing);
    assert_eq!(
        missing.predicted(&[], Components::Unknown),
        Ok(pcr_7(&missing))
    );
    for (error, said) in [
        (
            Error::Unbelieved { event: 1 },
            "event 1 of PCR 7 is of a type its digest does not bind to its data, or its data are \
             not what its type says: it may be a variable of the policy or an authority, \
             relabelled",
        ),
        (
            Error::MeasurementError { event: 14 },
            "event 14 of PCR 7 is the firmware's measurement error, the separator's error form \
             (PFP section 3.3.2.2): the firmware could not measure, and PCR 7 records no policy",
        ),
        (
            Error::SecureBootUnmeasured,
            "the log measures no SecureBoot in PCR 7: whether the firmware verified what it \
             started is not proven",
        ),
        (
            Error::SecureBootUnproven { event: 2 },
            "event 2 leaves SecureBoot unproven: a second measurement of it, a value other than 0 \
             or 1, or an authority where it was 0",
        ),
    ] {
        assert_eq!(error.to_string(), said);
    }
}

#[test]
fn a_component_relabelled_is_still_held_to_dbx() {
    // The digests of PCRs 2 and 4 are of images and blobs, never of an
    // event's data: the option ROM's driver as a firmware blob and the
    // loader as a type the PFP does not define, each of the forger's data,
    // replay as they did.
    let events = Start::of(&project()).log().events().to_vec();
    let mut forged = events.clone();
    forged[6].kind = Kind::PlatformFirmwareBlob;
    forged[6].data = vec![0; 16];
    forged[16].kind = Kind::Other(0x8000_00ff);
    // As the separator's error form, the loader's digest is no longer the
    // PFP's, the value 1's: the log is refused before anything is listed.
    let mut separator = forged.clone();
    separator[16].kind = Kind::Separator;
    let separator = log(separator);
    let pcr_4 = separator.replay().expect("one bank").value(4);
    assert_eq!(
        separator.verify(&[(4, pcr_4.expect("allotted"))]),
        Err(replay::Disagreement::Digest {
            event: 16,
            kind: "EV_SEPARATOR",
            bank: Sha2::Sha256
        })
    );
    let forged = log(forged);
    assert_eq!(
        forged.loaded(),
        Ok(vec![
            Loaded {
                event: 6,
                pcr: 2,
                kind: Kind::PlatformFirmwareBlob,
                authenticode: OPTION_ROM,
            },
            Loaded {
                event: 16,
                pcr: 4,
                kind: Kind::Other(0x8000_00ff),
                authenticode: LOADER,
            },
        ])
    );
    for (dbx, at) in [(OPTION_ROM, 6), (LOADER, 16)] {
        assert_eq!(
            forged.predicted(
                &[change(Database::Forbidden, database(&[(SHA256, &dbx)]))],
                Components::Vouched
            ),
            Err(Error::Revoked { event: at })
        );
    }
    // An action of text is none: its digest is of its text.
    let mut acted = events;
    acted.push(event(
        4,
        Kind::EfiAction,
        b"Calling EFI Application from Boot Option",
    ));
    assert_eq!(log(acted).loaded().map(|loaded| loaded.len()), Ok(2));
}

#[test]
fn the_further_refusals_say_why() {
    assert_eq!(
        Error::Widened {
            database: Database::Forbidden
        }
        .to_string(),
        "the change lets dbx allow more than it did: what the next start loads beyond what this \
         one loaded is not known"
    );
    assert_eq!(
        Error::Unauthorized { event: 6 }.to_string(),
        "event 6 measured a component the firmware verified, and the log measures no entry of db \
         that verified one"
    );
    assert!(
        Error::Unjudged {
            database: Database::Allowed
        }
        .to_string()
        .starts_with("the change alters db by an entry other than")
    );
    assert_eq!(
        Error::Foreign { event: 17 }.to_string(),
        "event 17 measures an authority of another verifier than the firmware's db, whose search a \
         change of db or dbx may alter"
    );
    assert_eq!(
        Error::AuthorityRepeated { event: 16 }.to_string(),
        "event 16 measures an entry of db a second time as an authority"
    );
    assert_eq!(
        Error::Repeated {
            database: Database::PlatformKey
        }
        .to_string(),
        "the change replaces PK twice"
    );
}

/// `EFI_CERT_SHA384_GUID`'s stand-in: a list of SHA-384 digests.
const SHA384: Guid = Guid::stored([0x38; 16]);

/// The loader's Authenticode SHA-384 digest in the model below.
const LOADER_384: [u8; 48] = [0x4c; 48];

/// The entries a db of the model below is made of: certificates the
/// loader's signature may chain to, and digests, the loader's among them,
/// of SHA-256 and of SHA-384.
fn any_entry() -> impl Strategy<Value = (Guid, Vec<u8>)> {
    prop_oneof![
        (0..4u8).prop_map(|name| (X509, certificate(&format!("{name}")))),
        Just((SHA256, LOADER.to_vec())),
        Just((SHA256, vec![0x12; 32])),
        Just((SHA384, LOADER_384.to_vec())),
    ]
}

/// The entries edk2 measures as the loader's authorities from `db`, as its
/// `DxeImageVerificationLib` reads db, written apart from the crate's own
/// reading of it: for a loader of one signature, which the certificates
/// of `verifying` verify, the first certificate of db that verifies, else
/// db's first entry of the loader's SHA-256 digest (`IsAllowedByDb`); for
/// one without, db's first entry of each algorithm's digest of it, SHA-384
/// before SHA-256 (`DxeImageVerificationHandler`). None where db allows
/// nothing.
fn authorities_of(db: &[(Guid, Vec<u8>)], signed: bool, verifying: &[u8]) -> Vec<Vec<u8>> {
    let first = |kind: Guid, digest: &[u8]| {
        db.iter()
            .find(|held| held.0 == kind && held.1 == digest)
            .map(|held| held.1.clone())
    };
    if !signed {
        return [first(SHA384, &LOADER_384), first(SHA256, &LOADER)]
            .into_iter()
            .flatten()
            .collect();
    }
    db.iter()
        .find(|(kind, data)| {
            *kind == X509
                && verifying
                    .iter()
                    .any(|name| *data == certificate(&format!("{name}")))
        })
        .map(|held| held.1.clone())
        .or_else(|| first(SHA256, &LOADER))
        .into_iter()
        .collect()
}

/// A start under Secure Boot of `db`, which verified the loader by
/// `authorities`, and loaded nothing else.
fn start_of(db: &[(Guid, Vec<u8>)], authorities: &[Vec<u8>]) -> atomos_attestation::event_log::Log {
    let project = project();
    let held: Vec<(Guid, &[u8])> = db.iter().map(|(kind, data)| (*kind, &data[..])).collect();
    let mut events = vec![
        configuration(GLOBAL_VARIABLE, "SecureBoot", &[1]),
        configuration(GLOBAL_VARIABLE, "PK", &database(&[(X509, &project)])),
        configuration(GLOBAL_VARIABLE, "KEK", &database(&[(X509, &project)])),
        configuration(IMAGE_SECURITY_DATABASE, "db", &database(&held)),
        configuration(IMAGE_SECURITY_DATABASE, "dbx", &[]),
    ];
    events.extend((0..8).map(|pcr| event(pcr, Kind::Separator, &[0; 4])));
    events.extend(authorities.iter().map(|data| common::authority(data)));
    events.push(measuring(
        4,
        Kind::BootServicesApplication,
        b"loader",
        LOADER,
    ));
    log(events)
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    #[test]
    fn where_db_changes_a_prediction_given_is_the_pcr_7_edk2_s_choice_of_authority_yields(
        before in prop::collection::vec(any_entry(), 1..6),
        changed in prop::collection::vec(any_entry(), 0..6),
        appended in any::<bool>(),
        signed in any::<bool>(),
        verifying in prop::collection::vec(0..4u8, 0..3),
    ) {
        // Oracle: the model above picks the next start's authorities on
        // its own; where the crate predicts, it predicts that start's
        // PCR 7, whichever certificates a chain the log never shows runs
        // through. Half the changes append, as an update of db does; half
        // replace db.
        let was = authorities_of(&before, signed, &verifying);
        if was.is_empty() {
            return Ok(());
        }
        let after: Vec<(Guid, Vec<u8>)> = if appended {
            before.iter().chain(&changed).cloned().collect()
        } else {
            changed.clone()
        };
        let held: Vec<(Guid, &[u8])> =
            after.iter().map(|(kind, data)| (*kind, &data[..])).collect();
        let predicted = start_of(&before, &was).predicted(
            &[change(Database::Allowed, database(&held))],
            Components::Vouched,
        );
        if let Ok(predicted) = predicted {
            let is = authorities_of(&after, signed, &verifying);
            prop_assert!(!is.is_empty(), "predicted a start that verifies nothing");
            prop_assert_eq!(predicted, pcr_7(&start_of(&after, &is)));
        }
        // And it is no refusal of everything: certificates and SHA-256
        // digests of nothing loaded, appended behind a certificate that
        // verified, each once and not that certificate again, are
        // predicted.
        let behind_a_certificate = signed
            && before.iter().any(|held| held.0 == X509 && held.1 == was[0])
            && changed.iter().all(|held| {
                held.0 != SHA384 && held.1[..] != LOADER && !before.contains(held)
            })
            && changed
                .iter()
                .enumerate()
                .all(|(at, held)| !changed[..at].contains(held));
        if appended && behind_a_certificate {
            prop_assert!(predicted.is_ok(), "{:?}", predicted);
        }
    }
}

/// `events` with `added` put in at `at`, as a log.
fn with_event_at(events: &[Event], at: usize, added: Event) -> Log {
    let mut events = events.to_vec();
    events.insert(at, added);
    log(events)
}

/// PCR 7's extra events of `log` held to itself, each its index, its
/// identity and its text.
fn extra_of(log: &Log) -> Vec<(usize, Identity, Option<Vec<u8>>)> {
    verified(log)
        .extra_events()
        .expect("PCR 7 held")
        .into_iter()
        .map(|extra| (extra.event, extra.identity, extra.text.map(<[u8]>::to_vec)))
        .collect()
}

/// Verifies: REQ-TPM-41. Technique: decision-table. Oracle: specification
/// (PFP section 3.3.4.8 and table 27; Microsoft's Kernel DMA Protection
/// requirements for OEMs).
#[test]
fn an_action_of_pcr_7_is_an_extra_event_wherever_it_stands_its_text_as_bytes() {
    // Start's PCR 7: SecureBoot, PK, KEK, db, dbx (events 1 to 5), its
    // separator (14), the authority (15).
    let events = Start::of(&project()).log().events().to_vec();
    assert_eq!(extra_of(&log(events.clone())), Vec::new());
    let dma = &b"DMA Protection Disabled"[..];
    let cases: [(usize, &[u8], &[u8]); 8] = [
        // The PFP's debug mode, first in PCR 7.
        (1, DEBUG_MODE, DEBUG_MODE),
        // Microsoft's text, before and after PCR 7's separator, plain and
        // ended in a nought as Dell's firmware measures it.
        (14, dma, dma),
        (15, dma, dma),
        (14, b"DMA Protection Disabled\0", dma),
        (16, b"DMA Protection Disabled\0", dma),
        // A platform's own words, and some noughts more.
        (
            14,
            b"Thunderbolt Security Level: None\0\0\0",
            b"Thunderbolt Security Level: None",
        ),
        // Bytes no terminal should be handed raw, returned as they are.
        (
            14,
            b"\x1b[2J\x07UEFI Debug Mode",
            b"\x1b[2J\x07UEFI Debug Mode",
        ),
        // Noughts alone: an extra event of no text.
        (14, b"\0\0\0\0", b""),
    ];
    for (at, data, text) in cases {
        assert_eq!(
            extra_of(&with_event_at(&events, at, event(7, Kind::EfiAction, data))),
            vec![(at, Identity::action(data), Some(text.to_vec()))],
            "{data:?} at {at}"
        );
    }
    // fwupd issue 7533's digest of Dell's event is of the text and its
    // nought: 5b2b1f0c...96c3; of the text alone it is 019537ee...656c.
    for (data, first, last) in [
        (&b"DMA Protection Disabled\0"[..], "5b2b1f0c", "96c3"),
        (dma, "019537ee", "656c"),
    ] {
        let said = atomos_hexadecimal::encode(Identity::action(data).digest);
        assert!(said.starts_with(first) && said.ends_with(last), "{said}");
    }
    // An action of another PCR is none of PCR 7's.
    assert_eq!(
        extra_of(&with_event_at(&events, 14, event(5, Kind::EfiAction, dma))),
        Vec::new()
    );
}

/// Verifies: REQ-TPM-41. Technique: decision-table. Oracle: specification
/// (PFP section 3.3.4.8, items 4 and 5, section 3.3.2.2, section 10.4.5
/// and table 27; UEFI 2.11, sections 3.3 and 32.6.1).
#[test]
fn what_is_of_the_policy_is_no_extra_event_and_what_only_says_so_is_one() {
    let events = Start::of(&project()).log().events().to_vec();
    // The policy's other variables, where a firmware measures them, and an
    // SPDM device's policy and authority of devdb.
    let device = |kind, data| {
        event(
            7,
            kind,
            &Variable::new(DEVICE_SECURITY_DATABASE, DEVICE_DATABASE, data).bytes(),
        )
    };
    let mut policy = events.clone();
    for (at, added) in [
        (6, configuration(IMAGE_SECURITY_DATABASE, "dbt", &[])),
        (7, configuration(IMAGE_SECURITY_DATABASE, "dbr", &[])),
        (8, configuration(GLOBAL_VARIABLE, "AuditMode", &[0])),
        (9, configuration(GLOBAL_VARIABLE, "DeployedMode", &[1])),
        (10, device(Kind::SpdmDevicePolicy, Vec::new())),
        (11, device(Kind::SpdmDeviceAuthority, entry(b"device root"))),
        (12, event(7, Kind::Separator, &[0xff; 4])),
        // Recorded, never extended.
        (
            13,
            Event {
                pcr: 7,
                ..no_action(b"a firmware's note")
            },
        ),
    ] {
        policy.insert(at, added);
    }
    let policy = log(policy);
    assert_eq!(extra_of(&policy), Vec::new());
    assert_eq!(verified(&policy).believed(), Ok(()));
    // What is extra, and what it is known by: a variable of no policy's
    // name, one of a policy's name under another vendor, an SPDM event of
    // another variable, the separator's error form, and an action
    // relabelled an authority, whose digest, of its data, still holds.
    let error_form = measured_as(7, Kind::Separator, b"no measurement", &MEASUREMENT_ERROR);
    let dma = b"DMA Protection Disabled";
    for (added, kind, measured) in [
        (
            configuration(GLOBAL_VARIABLE, "BootOrder", &[0, 0]),
            Kind::VariableDriverConfiguration,
            Variable::new(GLOBAL_VARIABLE, "BootOrder", vec![0, 0]).bytes(),
        ),
        (
            configuration(IMAGE_SECURITY_DATABASE, "SecureBoot", &[1]),
            Kind::VariableDriverConfiguration,
            Variable::new(IMAGE_SECURITY_DATABASE, "SecureBoot", vec![1]).bytes(),
        ),
        (
            event(
                7,
                Kind::SpdmDeviceAuthority,
                &Variable::new(IMAGE_SECURITY_DATABASE, "db", vec![1]).bytes(),
            ),
            Kind::SpdmDeviceAuthority,
            Variable::new(IMAGE_SECURITY_DATABASE, "db", vec![1]).bytes(),
        ),
        (error_form, Kind::Separator, MEASUREMENT_ERROR.to_vec()),
        (
            event(7, Kind::VariableAuthority, dma),
            Kind::VariableAuthority,
            dma.to_vec(),
        ),
    ] {
        let extra = extra_of(&with_event_at(&events, 14, added));
        assert_eq!(
            extra,
            vec![(
                14,
                Identity {
                    kind,
                    digest: standard(Standard::TcgPcClientEvent, &measured),
                },
                None
            )],
            "{kind:?}"
        );
    }
    // A variable of the policy whose data are no variable at all.
    let unreadable = event(7, Kind::VariableDriverConfiguration, b"no variable");
    assert_eq!(
        extra_of(&with_event_at(&events, 14, unreadable)),
        vec![(
            14,
            Identity {
                kind: Kind::VariableDriverConfiguration,
                digest: standard(Standard::TcgPcClientEvent, b"no variable"),
            },
            None
        )]
    );
}

/// Verifies: REQ-TPM-41. Technique: decision-table. Oracle: specification
/// (PFP table 27 and its note: an authority's digest is of its data, or in
/// PFP 1.05's form of the entry alone).
#[test]
fn an_authority_is_of_the_policy_where_it_names_an_entry_db_holds_in_either_form() {
    let events = Start::of(&project()).log().events().to_vec();
    let dma = b"DMA Protection Disabled";
    // The start's authority, its digest of its data (PFP 1.06's form), is
    // of the policy; in PFP 1.05's form, its digest of the entry alone,
    // too: db, as the log measured it, holds that entry.
    assert_eq!(extra_of(&log(events.clone())), Vec::new());
    let authority = events[15].data.clone();
    let entry_of = |data: &[u8]| Variable::new(IMAGE_SECURITY_DATABASE, "db", data.to_vec());
    let mut older = events.clone();
    older[15] = measured_as(
        7,
        Kind::VariableAuthority,
        &authority,
        &variable::read(&authority).expect("a variable").data,
    );
    assert_eq!(extra_of(&log(older)), Vec::new());
    // An action, or the separator's error form, wrapped as such an entry
    // keeps its digest and hides in no authority: db holds no such entry.
    // Nor does an entry of another variable than db.
    let shim = Variable::new(GLOBAL_VARIABLE, "MokListRT", authority.clone());
    for (wrapped, measured) in [
        (entry_of(dma).bytes(), dma.to_vec()),
        (
            entry_of(&MEASUREMENT_ERROR).bytes(),
            MEASUREMENT_ERROR.to_vec(),
        ),
        (shim.bytes(), shim.data.clone()),
    ] {
        let hidden = measured_as(7, Kind::VariableAuthority, &wrapped, &measured);
        assert_eq!(
            verified(&with_event_at(&events, 14, hidden.clone())).believed(),
            Ok(())
        );
        assert_eq!(
            extra_of(&with_event_at(&events, 14, hidden)),
            vec![(
                14,
                Identity {
                    kind: Kind::VariableAuthority,
                    digest: standard(Standard::TcgPcClientEvent, &measured),
                },
                None
            )],
            "{measured:?}"
        );
    }
    // In PFP 1.06's form, whose digest of its data holds as a variable's
    // does: a variable of no policy's name, or of a policy's name under
    // another vendor, relabelled an authority with its data and digest
    // kept; shim's list; and an entry of db that db does not hold. Each
    // names no entry db holds, and stays extra.
    let mut foreign = variable::read(&authority).expect("a variable");
    foreign.data.push(0xff);
    for data in [
        Variable::new(GLOBAL_VARIABLE, "BootOrder", vec![0, 0]).bytes(),
        Variable::new(IMAGE_SECURITY_DATABASE, "SecureBoot", vec![1]).bytes(),
        shim.bytes(),
        foreign.bytes(),
    ] {
        let extra = extra_of(&with_event_at(
            &events,
            14,
            event(7, Kind::VariableAuthority, &data),
        ));
        assert_eq!(
            extra,
            vec![(
                14,
                Identity {
                    kind: Kind::VariableAuthority,
                    digest: standard(Standard::TcgPcClientEvent, &data),
                },
                None
            )],
            "{data:?}"
        );
    }
}

/// Verifies: REQ-TPM-41. Technique: decision-table. Oracle: the set
/// relation the callers hold a log to (attack-r21 D2; attack-r50-1).
#[test]
fn a_log_s_extra_events_pass_where_the_record_holds_each_and_its_surplus_refuses_nothing() {
    let events = Start::of(&project()).log().events().to_vec();
    let dma = Identity::action(b"DMA Protection Disabled\0");
    let debug = Identity::action(DEBUG_MODE);
    let both = log({
        let mut both = events.clone();
        both.insert(14, event(7, Kind::EfiAction, b"DMA Protection Disabled\0"));
        both.insert(1, event(7, Kind::EfiAction, DEBUG_MODE));
        both
    });
    let held = verified(&both);
    let extra = held.extra_events().expect("PCR 7 held");
    assert_eq!(unrecorded(&extra, &[debug, dma]), Vec::new());
    // The record's surplus -- a protection switched on again -- passes.
    let other = Identity::action(b"Thunderbolt Security Level: None");
    assert_eq!(unrecorded(&extra, &[other, dma, debug]), Vec::new());
    let clean = log(events);
    let clean = verified(&clean);
    assert_eq!(
        unrecorded(&clean.extra_events().expect("PCR 7 held"), &[debug, dma]),
        Vec::new()
    );
    // One event outside the record is named, with its text.
    assert_eq!(
        unrecorded(&extra, &[debug]),
        vec![ExtraEvent {
            event: 15,
            identity: dma,
            text: Some(&b"DMA Protection Disabled"[..]),
        }]
    );
    // An identity is its type and digest both: the same digest under
    // another type is another event.
    let relabelled = Identity {
        kind: Kind::VariableAuthority,
        ..debug
    };
    assert_eq!(
        unrecorded(&extra, &[relabelled, dma]).len(),
        1,
        "debug mode is no authority"
    );
    assert_eq!(unrecorded(&extra, &[]).len(), 2);
}

/// Verifies: REQ-TPM-41. Technique: partition. Oracle: specification (TPM
/// 2.0 Part 1, clause 14.2: a PCR is its extends).
#[test]
fn a_log_not_held_to_the_tpm_s_pcr_7_gives_no_extra_events() {
    let events = Start::of(&project()).log().events().to_vec();
    let lowered = with_event_at(&events, 14, event(7, Kind::EfiAction, DEBUG_MODE));
    // The TPM's PCR 7 of the start without the action: the log does not
    // replay to it, and no reader gets so far.
    let clean = pcr_7(&log(events));
    assert!(matches!(
        lowered.verify(&[(7, clean)]),
        Err(replay::Disagreement::Value { pcr: 7, .. })
    ));
    // Held to PCR 4 alone, PCR 7's events are the log's word alone.
    let pcrs = lowered.replay().expect("one bank");
    let without_pcr_7 = lowered
        .verify(&[(4, pcrs.value(4).expect("allotted"))])
        .expect("held");
    assert_eq!(
        without_pcr_7.extra_events(),
        Err(Error::Unverified { pcr: 7 })
    );
}

/// Verifies: REQ-TPM-34, REQ-TPM-41. Technique: partition. Oracle:
/// specification (PFP table 27: an action's data are its text, its digest
/// of them).
#[test]
fn an_action_ended_in_noughts_is_text_and_noughts_alone_are_not() {
    let events = Start::of(&project()).log().events().to_vec();
    // Dell's form is believed, and the prediction folds it as it folds the
    // plain form; noughts alone are refused as before.
    let cases: [(&[u8], Result<(), Error>); 6] = [
        (b"DMA Protection Disabled\0", Ok(())),
        (b"DMA Protection Disabled\0\0", Ok(())),
        (b"", Ok(())),
        (b"\0", Err(Error::Unbelieved { event: 14 })),
        (b"\0\0\0\0", Err(Error::Unbelieved { event: 14 })),
        (b"DMA\0Protection\0", Err(Error::Unbelieved { event: 14 })),
    ];
    for (data, believed) in cases {
        let lowered = with_event_at(&events, 14, event(7, Kind::EfiAction, data));
        assert_eq!(verified(&lowered).believed(), believed, "{data:?}");
        assert_eq!(
            lowered.predicted(&[], Components::Unknown),
            believed.map(|()| pcr_7(&lowered)),
            "{data:?}"
        );
    }
    // In PCRs 2 and 4 an action ended in noughts is no component; noughts
    // alone, no text, are held to be one.
    for pcr in [2, 4] {
        let ended = with_event_at(
            &events,
            7,
            event(
                pcr,
                Kind::EfiAction,
                b"Calling EFI Application from Boot Option\0",
            ),
        );
        assert_eq!(
            ended.loaded().map(|loaded| loaded.len()),
            Ok(2),
            "PCR {pcr}"
        );
        let noughts = with_event_at(&events, 7, event(pcr, Kind::EfiAction, b"\0\0"));
        let listed = noughts.loaded().expect("PCRs 2 and 4 held");
        assert_eq!(listed.len(), 3, "PCR {pcr}");
        assert!(
            listed
                .iter()
                .any(|loaded| loaded.event == 7 && loaded.kind == Kind::EfiAction),
            "PCR {pcr}"
        );
    }
}

/// Verifies: REQ-TPM-34, REQ-TPM-41. Technique: partition. Oracle:
/// specification (PFP section 3.3.4.8 and table 30).
#[test]
fn debug_mode_is_the_pfp_s_text_to_its_last_byte_among_the_extra_events() {
    let events = Start::of(&project()).log().events().to_vec();
    // A nought after the PFP's text is another event: an extra event,
    // never the debug mode.
    let ended = with_event_at(&events, 14, event(7, Kind::EfiAction, b"UEFI Debug Mode\0"));
    assert_eq!(verified(&ended).debug_mode(), Ok(None));
    assert_eq!(
        extra_of(&ended),
        vec![(
            14,
            Identity::action(b"UEFI Debug Mode\0"),
            Some(DEBUG_MODE.to_vec())
        )]
    );
    // The first of two is named.
    let mut twice = events.clone();
    twice.insert(14, event(7, Kind::EfiAction, DEBUG_MODE));
    twice.insert(1, event(7, Kind::EfiAction, DEBUG_MODE));
    assert_eq!(verified(&log(twice)).debug_mode(), Ok(Some(1)));
    // Relabelled an authority, of its text or of an entry of db wrapping
    // it, its digest still holds and is still the debug mode's.
    let wrapped = Variable::new(IMAGE_SECURITY_DATABASE, "db", DEBUG_MODE.to_vec()).bytes();
    for relabelled in [
        event(7, Kind::VariableAuthority, DEBUG_MODE),
        measured_as(7, Kind::VariableAuthority, &wrapped, DEBUG_MODE),
    ] {
        let hidden = with_event_at(&events, 14, relabelled);
        assert_eq!(verified(&hidden).believed(), Ok(()));
        assert_eq!(verified(&hidden).debug_mode(), Ok(Some(14)));
    }
}

/// Verifies: REQ-TPM-41. Technique: partition. Oracle: specification (PFP
/// section 3.3.4.8).
///
/// attack-r50's probe (its report, finding attack-r50-1): a start whose
/// firmware says in PCR 7 that it is in debug mode and that its DMA
/// protection is off. The prediction still folds both -- it judges the
/// policy, not the firmware's settings --, and the reader names both.
#[test]
fn a_firmware_lowered_in_its_setup_is_predicted_and_its_settings_named() {
    let clean = Start::of(&project()).log();
    let mut events = clean.events().to_vec();
    events.insert(1, event(7, Kind::EfiAction, DEBUG_MODE));
    events.insert(15, event(7, Kind::EfiAction, b"DMA Protection Disabled"));
    assert_eq!((events[16].pcr, events[16].kind), (7, Kind::Separator));
    let lowered = log(events);
    assert_ne!(pcr_7(&lowered), pcr_7(&clean));
    assert_eq!(
        lowered.predicted(&[], Components::Unknown),
        Ok(pcr_7(&lowered))
    );
    let held = verified(&lowered);
    let named: Vec<(usize, Option<&[u8]>)> =
        unrecorded(&held.extra_events().expect("PCR 7 held"), &[])
            .into_iter()
            .map(|extra| (extra.event, extra.text))
            .collect();
    assert_eq!(
        named,
        vec![
            (1, Some(DEBUG_MODE)),
            (15, Some(&b"DMA Protection Disabled"[..]))
        ]
    );
}

/// Printable text, ended in up to three noughts: an action as a firmware
/// writes it.
fn any_action() -> impl Strategy<Value = (Vec<u8>, usize)> {
    (prop::collection::vec(0x20..=0x7eu8, 0..48), 0..4usize)
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-TPM-41. Technique: property. Oracle: the action put
    /// in.
    #[test]
    fn any_action_put_into_pcr_7_of_a_clean_log_is_its_one_extra_event(
        (text, noughts) in any_action(),
        place in any::<prop::sample::Index>(),
    ) {
        let events = Start::of(&project()).log().events().to_vec();
        let at = place.index(events.len() + 1);
        let mut data = text.clone();
        data.extend(std::iter::repeat_n(0, noughts));
        let lowered = with_event_at(&events, at, event(7, Kind::EfiAction, &data));
        prop_assert_eq!(
            extra_of(&lowered),
            vec![(at, Identity::action(&data), Some(text))]
        );
    }
}

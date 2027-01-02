// SPDX-License-Identifier: Apache-2.0

//! PCR 7 predicted across Secure Boot switched on, at the firmware's menu or
//! with a PK put into a firmware in setup mode. Oracle: the next start's
//! own log, built as edk2 measures it (PFP section 3.3.4.8) -- `SecureBoot`
//! 1, the policy's variables as the change leaves them, and before each
//! component it verifies the entry of db that verified it, each entry once
//! -- and replayed: a metamorphic relation, switching on and predicting
//! commutes with measuring the switched start and replaying. Then every
//! refusal by its partition, and the images the firmware starts unverified.
//! The entry an image's signature names is found by
//! `atomos_image::signed_data::verdict`, whose own tests are atomos-image's;
//! here each image is verified by its digest in db, which edk2 measures as
//! it measures a certificate, but for copies of one image signed by two
//! keys. The test laptop's known answer is `laptop.rs`'s.

mod common;

use atomos_attestation::event_log::prediction::{Change, Components, Database, Error};
use atomos_attestation::event_log::variable::Variable;
use atomos_attestation::event_log::{Event, Kind, Log};
use atomos_image::gpt::Guid;
use atomos_image::signature_list::{
    self, GLOBAL_VARIABLE, IMAGE_SECURITY_DATABASE, List, SHA256, Signature, X509,
};
use atomos_image::signed_data::{Presented, Rejection, Signatory, Untold};
use atomos_testkit::secure_boot::{ANOTHER, DbKey, PROJECT};
use proptest::prelude::*;

use common::{
    HeldToItself, LOADER, OPTION_ROM, OWNER, Start, certificate, configuration, database, entry,
    event, log, measuring, pcr_7,
};

/// The Authenticode digest of the UKI every start below loads after its
/// loader.
const UKI: [u8; 32] = [0x55; 32];

/// `nodes`, each its type, its sub-type and its data, as a device path:
/// each laid out with its length, then the node that ends the path.
fn device_path(nodes: &[(u8, u8, &[u8])]) -> Vec<u8> {
    let mut path = Vec::new();
    for (kind, subtype, data) in nodes {
        path.extend([*kind, *subtype]);
        path.extend(u16::try_from(4 + data.len()).expect("short").to_le_bytes());
        path.extend(*data);
    }
    path.extend([0x7f, 0xff, 4, 0]);
    path
}

/// The file `\EFI\BOOT\BOOTX64.EFI`, as a path's media node names it.
fn disk_path() -> Vec<u8> {
    let file: Vec<u8> = "\\EFI\\BOOT\\BOOTX64.EFI"
        .encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect();
    device_path(&[(0x04, 0x04, &file)])
}

/// A file of a firmware volume, as HP's firmware names the applications
/// it starts from its own (the test laptop's log, events 13 to 17).
fn volume_path() -> Vec<u8> {
    device_path(&[(0x04, 0x07, &[0x67; 16]), (0x04, 0x06, &[0xbd; 16])])
}

/// The kernel systemd's stub starts from its own image: the vendor node of
/// `STUB_PAYLOAD_GUID`, as stored.
fn payload_path() -> Vec<u8> {
    device_path(&[(
        0x04,
        0x03,
        &[
            0xf8, 0xd1, 0xc5, 0x55, 0xcd, 0x04, 0xb5, 0x46, 0x8a, 0x20, 0xe5, 0x6c, 0xbb, 0x30,
            0x52, 0xd0,
        ],
    )])
}

/// The `UEFI_IMAGE_LOAD_EVENT` of an image loaded from `path`: where it lay
/// in memory, its length and its link time address, noughts here, the
/// path's length, then the path.
fn image_load(path: &[u8]) -> Vec<u8> {
    let mut data = vec![0; 24];
    data.extend(u64::try_from(path.len()).expect("short").to_le_bytes());
    data.extend(path);
    data
}

/// The driver of an option ROM, the loader and the UKI, each loaded from a
/// disk: the components of every start below but where a test says others.
fn from_a_disk() -> Vec<Event> {
    vec![
        measuring(
            2,
            Kind::BootServicesDriver,
            &image_load(&disk_path()),
            OPTION_ROM,
        ),
        measuring(
            4,
            Kind::BootServicesApplication,
            &image_load(&disk_path()),
            LOADER,
        ),
        measuring(
            4,
            Kind::BootServicesApplication,
            &image_load(&disk_path()),
            UKI,
        ),
    ]
}

/// What a start measures, as edk2 measures it: `SecureBoot` holding
/// `secure_boot`; PK, KEK, db and dbx holding `lists`; PCR 7's separator;
/// then each of `components`, the entry of `authorities` at its place --
/// its owner and data, or none -- measured before it as its authority.
fn switching_start(
    secure_boot: &[u8],
    lists: &[Vec<u8>; 4],
    components: &[Event],
    authorities: &[Option<Vec<u8>>],
) -> Log {
    let [platform_key, key_exchange_keys, allowed, forbidden] = lists;
    let mut events = vec![
        configuration(GLOBAL_VARIABLE, "SecureBoot", secure_boot),
        configuration(GLOBAL_VARIABLE, "PK", platform_key),
        configuration(GLOBAL_VARIABLE, "KEK", key_exchange_keys),
        configuration(IMAGE_SECURITY_DATABASE, "db", allowed),
        configuration(IMAGE_SECURITY_DATABASE, "dbx", forbidden),
        event(7, Kind::Separator, &[0; 4]),
    ];
    for (at, component) in components.iter().enumerate() {
        if let Some(Some(authority)) = authorities.get(at) {
            events.push(event(
                7,
                Kind::VariableAuthority,
                &Variable::new(IMAGE_SECURITY_DATABASE, "db", authority.clone()).bytes(),
            ));
        }
        events.push(component.clone());
    }
    log(events)
}

/// Each of `digests`, as an image that carries no signature.
fn unsigned(digests: &[[u8; 32]]) -> Vec<Presented> {
    digests
        .iter()
        .map(|digest| Presented {
            authenticode: *digest,
            signature: None,
        })
        .collect()
}

/// The lists of a machine whose PK and KEK are the project's and whose db
/// holds the digests of the option ROM, the loader and the UKI.
fn of_digests() -> [Vec<u8>; 4] {
    let project = certificate("project");
    [
        database(&[(X509, &project)]),
        database(&[(X509, &project)]),
        database(&[(SHA256, &OPTION_ROM), (SHA256, &LOADER), (SHA256, &UKI)]),
        database(&[(SHA256, &[0xdd; 32])]),
    ]
}

/// Verifies: REQ-TPM-42. Technique: metamorphic. Oracle: the switched
/// start's log, built as edk2 measures it, replayed.
#[test]
fn secure_boot_switched_on_measures_the_entry_that_verifies_each_component_where_it_was() {
    let lists = of_digests();
    let components = from_a_disk();
    let before = switching_start(&[0], &lists, &components, &[]);
    let authorities = [
        Some(entry(&OPTION_ROM)),
        Some(entry(&LOADER)),
        Some(entry(&UKI)),
    ];
    let after = switching_start(&[1], &lists, &components, &authorities);
    let predicted = before.switched_on(&[], &unsigned(&[UKI, OPTION_ROM, LOADER]));
    assert_eq!(predicted, Ok(pcr_7(&after)));
    // Breaker: the loader's authority swapped for another entry of db --
    // the UKI's -- is another PCR 7.
    let swapped = switching_start(
        &[1],
        &lists,
        &components,
        &[
            Some(entry(&OPTION_ROM)),
            Some(entry(&UKI)),
            Some(entry(&LOADER)),
        ],
    );
    assert_ne!(predicted, Ok(pcr_7(&swapped)));
    // `SecureBoot` missing, measured as no bytes, is switched on as the
    // same variable of 1.
    let missing = switching_start(&[], &lists, &components, &[]);
    assert_eq!(
        missing.switched_on(&[], &unsigned(&[UKI, OPTION_ROM, LOADER])),
        Ok(pcr_7(&after))
    );
}

/// Verifies: REQ-TPM-42. Technique: partition. Oracle: specification (PFP
/// section 3.3.4.8: an entry is measured once, however many images it
/// verifies; edk2's `IsSignatureFoundInDatabase` ends at the first entry
/// of the digest).
#[test]
fn an_entry_is_measured_once_at_its_first_component_and_the_first_entry_of_db_verifies() {
    let mut lists = of_digests();
    let twice = [from_a_disk(), vec![from_a_disk()[1].clone()]].concat();
    let before = switching_start(&[0], &lists, &twice, &[]);
    let after = switching_start(
        &[1],
        &lists,
        &twice,
        &[
            Some(entry(&OPTION_ROM)),
            Some(entry(&LOADER)),
            Some(entry(&UKI)),
            None,
        ],
    );
    let images = unsigned(&[OPTION_ROM, LOADER, UKI]);
    assert_eq!(before.switched_on(&[], &images), Ok(pcr_7(&after)));
    // The loader's digest twice in db, owned by two: the first is measured.
    let other = Guid::stored([0x0b; 16]);
    let listed = |owner: Guid, digest: [u8; 32]| List {
        kind: SHA256,
        header: Vec::new(),
        size: 48,
        signatures: vec![Signature {
            owner,
            data: digest.to_vec(),
        }],
    };
    lists[2] = signature_list::bytes(&[
        listed(OWNER, OPTION_ROM),
        listed(other, LOADER),
        listed(OWNER, LOADER),
        listed(OWNER, UKI),
    ]);
    let before = switching_start(&[0], &lists, &from_a_disk(), &[]);
    let mut first = other.bytes().to_vec();
    first.extend(LOADER);
    let after = switching_start(
        &[1],
        &lists,
        &from_a_disk(),
        &[Some(entry(&OPTION_ROM)), Some(first), Some(entry(&UKI))],
    );
    assert_eq!(before.switched_on(&[], &images), Ok(pcr_7(&after)));
}

/// Verifies: REQ-TPM-42. Technique: metamorphic. Oracle: the start after
/// the keys are put in, built as edk2 measures it, replayed.
#[test]
fn pk_kek_and_db_put_into_a_firmware_in_setup_mode_with_secure_boot_on_are_predicted() {
    let lists = of_digests();
    let in_setup_mode = [Vec::new(), Vec::new(), Vec::new(), lists[3].clone()];
    let before = switching_start(&[0], &in_setup_mode, &from_a_disk(), &[]);
    let after = switching_start(
        &[1],
        &lists,
        &from_a_disk(),
        &[
            Some(entry(&OPTION_ROM)),
            Some(entry(&LOADER)),
            Some(entry(&UKI)),
        ],
    );
    let changes = [
        Change {
            database: Database::PlatformKey,
            content: lists[0].clone(),
        },
        Change {
            database: Database::KeyExchangeKeys,
            content: lists[1].clone(),
        },
        Change {
            database: Database::Allowed,
            content: lists[2].clone(),
        },
    ];
    assert_eq!(
        before.switched_on(&changes, &unsigned(&[OPTION_ROM, LOADER, UKI])),
        Ok(pcr_7(&after))
    );
    // Without the switch, a PK set where none was is refused as before:
    // whether the firmware then enforces Secure Boot is its setting's.
    assert_eq!(
        before.predicted(&changes, Components::Vouched),
        Err(Error::ModeChange { set: true })
    );
    // And PK taken away is refused with it too: setup mode again.
    let keyed = switching_start(&[0], &lists, &from_a_disk(), &[]);
    assert_eq!(
        keyed.switched_on(
            &[Change {
                database: Database::PlatformKey,
                content: Vec::new(),
            }],
            &unsigned(&[OPTION_ROM, LOADER, UKI])
        ),
        Err(Error::ModeChange { set: false })
    );
    // Switched on with no PK put in: a firmware in setup mode enforces
    // nothing, whatever else is put in.
    let images = unsigned(&[OPTION_ROM, LOADER, UKI]);
    assert_eq!(
        before.switched_on(&changes[1..], &images),
        Err(Error::Keyless)
    );
    assert_eq!(before.switched_on(&[], &images), Err(Error::Keyless));
    // A PK, db or dbx the log never measured in PCR 7: what the next start
    // measures and verifies by is not known.
    for (left_out, database) in [
        ("PK", Database::PlatformKey),
        ("db", Database::Allowed),
        ("dbx", Database::Forbidden),
    ] {
        let without: Vec<Event> = keyed
            .events()
            .iter()
            .filter(|event| {
                !atomos_attestation::event_log::variable::read(&event.data)
                    .is_ok_and(|held| held.is(held.vendor, left_out))
            })
            .cloned()
            .collect();
        assert_eq!(
            log(without).switched_on(&[], &images),
            Err(Error::Unmeasured { database }),
            "{left_out}"
        );
    }
}

/// Verifies: REQ-TPM-42. Technique: partition by the path an image was
/// loaded from. Oracle: specification (edk2's `DxeImageVerificationLib`
/// starts an image of a firmware volume unverified; systemd's stub loads
/// its own kernel past the firmware's verifier) and the test laptop, whose
/// PCR 7 measured one authority for its loader and UKI alone.
#[test]
fn images_of_the_firmware_s_own_volumes_and_the_stub_s_kernel_have_no_authority() {
    let lists = of_digests();
    let unverified = [
        measuring(
            4,
            Kind::BootServicesApplication,
            &image_load(&volume_path()),
            [0x01; 32],
        ),
        measuring(
            4,
            Kind::BootServicesApplication,
            &image_load(&device_path(&[
                (0x01, 0x03, &[0; 20]),
                (0x04, 0x06, &[0xbd; 16]),
            ])),
            [0x02; 32],
        ),
        measuring(
            4,
            Kind::BootServicesApplication,
            &image_load(&payload_path()),
            [0x03; 32],
        ),
    ];
    let components = [from_a_disk(), unverified.to_vec()].concat();
    let before = switching_start(&[0], &lists, &components, &[]);
    let after = switching_start(
        &[1],
        &lists,
        &components,
        &[
            Some(entry(&OPTION_ROM)),
            Some(entry(&LOADER)),
            Some(entry(&UKI)),
        ],
    );
    let images = unsigned(&[OPTION_ROM, LOADER, UKI]);
    assert_eq!(before.switched_on(&[], &images), Ok(pcr_7(&after)));
    // Bytes after the path, as a firmware may pad its event: the path is
    // as long as the event says, and what follows it is not read.
    let padded = |components: &[Event]| -> Vec<Event> {
        let mut padded = components.to_vec();
        for event in padded.iter_mut().skip(components.len() - unverified.len()) {
            event.data.extend([0; 7]);
        }
        padded
    };
    assert_eq!(
        switching_start(&[0], &lists, &padded(&components), &[]).switched_on(&[], &images),
        Ok(pcr_7(&switching_start(
            &[1],
            &lists,
            &padded(&components),
            &[
                Some(entry(&OPTION_ROM)),
                Some(entry(&LOADER)),
                Some(entry(&UKI)),
            ],
        )))
    );
    // A path of a volume's file that is not its last node, a vendor node of
    // another vendor, a volume without a file, a file without its volume, a
    // path cut short, a path longer than the event and no load event at
    // all: each an image the firmware verifies, and none named.
    let first = components.len() - unverified.len();
    for (at, data) in [
        device_path(&[(0x04, 0x06, &[0xbd; 16]), (0x04, 0x04, &[0x41, 0, 0, 0])]),
        device_path(&[(0x04, 0x03, &[0x77; 16])]),
        device_path(&[(0x04, 0x07, &[0x67; 16])]),
        device_path(&[(0x04, 0x06, &[0xbd; 16])]),
        volume_path()[..8].to_vec(),
    ]
    .iter()
    .map(|path| image_load(path))
    .chain([
        image_load(&volume_path())[..40].to_vec(),
        b"no load event".to_vec(),
    ])
    .enumerate()
    {
        let mut verified = components.clone();
        verified[first + at % 3].data = data;
        let before = switching_start(&[0], &lists, &verified, &[]);
        assert_eq!(
            before.switched_on(&[], &images),
            Err(Error::Unpresented {
                event: 6 + first + at % 3
            }),
            "{at}"
        );
    }
}

/// A test UKI on systemd's stub, signed with `key` as the build signs, as
/// the firmware is handed it.
fn signed_by(key: &DbKey) -> Presented {
    let image =
        atomos_testkit::uki::on_systemd_stub("20270102t0000z", b"no key", "one image, two signers");
    let signed = Signatory::of(&key.certificate)
        .expect("a db certificate")
        .signed(image, &key.key)
        .expect("signed");
    Presented::of(&signed).expect("a signed image")
}

/// Verifies: REQ-TPM-42. Technique: partition over the copies of one
/// image named for the next start: signed alike, by two keys db both
/// holds, one signed and one not. Oracle: specification (the Authenticode
/// digest, all the log records of an image, leaves its signature out, so
/// the log does not say which copy the firmware verifies).
#[test]
fn copies_of_one_digest_the_firmware_judges_apart_are_refused_naming_the_event() {
    let project = PROJECT.certificate.der().expect("DER");
    let another = ANOTHER.certificate.der().expect("DER");
    let signed = signed_by(&PROJECT);
    let otherwise = signed_by(&ANOTHER);
    assert_eq!(signed.authenticode, otherwise.authenticode);
    assert_ne!(signed.signature, otherwise.signature);
    let mut components = from_a_disk();
    components[2] = measuring(
        4,
        Kind::BootServicesApplication,
        &image_load(&disk_path()),
        signed.authenticode,
    );
    let lists = [
        database(&[(X509, &project)]),
        database(&[(X509, &project)]),
        database(&[
            (SHA256, &OPTION_ROM),
            (SHA256, &LOADER),
            (X509, &project),
            (X509, &another),
        ]),
        Vec::new(),
    ];
    let before = switching_start(&[0], &lists, &components, &[]);
    let the_rest = unsigned(&[OPTION_ROM, LOADER]);
    let named = |copies: &[&Presented]| -> Vec<Presented> {
        the_rest
            .iter()
            .chain(copies.iter().copied())
            .cloned()
            .collect()
    };
    // Signed alike, on two ESPs: the one entry that verifies both.
    let after = switching_start(
        &[1],
        &lists,
        &components,
        &[
            Some(entry(&OPTION_ROM)),
            Some(entry(&LOADER)),
            Some(entry(&project)),
        ],
    );
    assert_eq!(
        before.switched_on(&[], &named(&[&signed, &signed])),
        Ok(pcr_7(&after))
    );
    assert_eq!(
        before.switched_on(&[], &named(&[&signed])),
        Ok(pcr_7(&after))
    );
    // Re-signed by another key db holds on one ESP, not on its mirror;
    // and one copy signed, one not, whose digest db does not hold.
    let bare = Presented {
        signature: None,
        ..signed.clone()
    };
    for copies in [
        [&signed, &otherwise],
        [&otherwise, &signed],
        [&signed, &bare],
        [&bare, &signed],
    ] {
        assert_eq!(
            before.switched_on(&[], &named(&copies)),
            Err(Error::Ambiguous { event: 8 })
        );
    }
    assert!(
        atomos_error::said(&Error::Ambiguous { event: 8 })
            .contains("event 8 measured a component the images named for the next start hold")
    );
}

/// Verifies: REQ-TPM-42. Technique: partition. Oracle: specification.
#[test]
fn a_switch_the_log_or_the_images_cannot_answer_is_refused_naming_the_event() {
    let lists = of_digests();
    let before = switching_start(&[0], &lists, &from_a_disk(), &[]);
    // Secure Boot measured on already.
    assert_eq!(
        Start::of(&certificate("project"))
            .log()
            .switched_on(&[], &unsigned(&[LOADER])),
        Err(Error::OnAlready { event: 1 })
    );
    // The option ROM's driver, known by its digest alone.
    assert_eq!(
        before.switched_on(&[], &unsigned(&[LOADER, UKI])),
        Err(Error::Unpresented { event: 6 })
    );
    // db without the UKI's digest: the firmware refuses it.
    let without = Change {
        database: Database::Allowed,
        content: database(&[(SHA256, &OPTION_ROM), (SHA256, &LOADER)]),
    };
    let images = unsigned(&[OPTION_ROM, LOADER, UKI]);
    assert_eq!(
        before.switched_on(&[without], &images),
        Err(Error::Refused {
            event: 8,
            why: Rejection::Unallowed
        })
    );
    // dbx revoking the loader.
    let revoking = Change {
        database: Database::Forbidden,
        content: database(&[(SHA256, &LOADER)]),
    };
    assert_eq!(
        before.switched_on(&[revoking], &images),
        Err(Error::Refused {
            event: 7,
            why: Rejection::Revoked
        })
    );
    // A loader signed otherwise than atomos signs.
    let mut foreign = images.clone();
    foreign[1].signature = Some(b"no SignedData".to_vec());
    assert_eq!(
        before.switched_on(&[], &foreign),
        Err(Error::Untold {
            event: 7,
            why: Untold::Foreign
        })
    );
    // A db or dbx the change gives that is no signature lists.
    assert_eq!(
        before.switched_on(
            &[Change {
                database: Database::Allowed,
                content: vec![1, 2, 3],
            }],
            &images
        ),
        Err(Error::Unreadable {
            database: Database::Allowed,
            measured: false
        })
    );
    let broken = switching_start(
        &[0],
        &[
            lists[0].clone(),
            lists[1].clone(),
            lists[2].clone(),
            vec![1, 2, 3],
        ],
        &from_a_disk(),
        &[],
    );
    assert_eq!(
        broken.switched_on(&[], &images),
        Err(Error::Unreadable {
            database: Database::Forbidden,
            measured: true
        })
    );
}

/// Verifies: REQ-TPM-42. Technique: partition over the refusals of a
/// switch. Oracle: specification (each says what it refuses, and where).
#[test]
fn each_refusal_of_a_switch_says_what_and_where() {
    for (error, said) in [
        (
            Error::OnAlready { event: 1 },
            "event 1 measured it on already",
        ),
        (
            Error::Unpresented { event: 6 },
            "event 6 measured a component the firmware verifies",
        ),
        (
            Error::Refused {
                event: 8,
                why: Rejection::Unallowed,
            },
            "no entry of db verifies it",
        ),
        (
            Error::Refused {
                event: 7,
                why: Rejection::Revoked,
            },
            "dbx revokes it",
        ),
        (
            Error::Untold {
                event: 7,
                why: Untold::Foreign,
            },
            "its signature is not one atomos makes",
        ),
    ] {
        assert!(atomos_error::said(&error).contains(said), "{said}");
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-TPM-42. Technique: property, metamorphic. Oracle: the
    /// switched start's log, built as edk2 measures it, replayed: any run
    /// of components verified by db's digests, in any order and repeated,
    /// each entry measured once at its first component.
    #[test]
    fn any_run_of_components_predicts_the_switched_start_s_pcr_7(
        run in prop::collection::vec(0..4_u8, 0..8),
    ) {
        let digests: Vec<[u8; 32]> = (0..4_u8).map(|at| [0x60 + at; 32]).collect();
        let held: Vec<(Guid, &[u8])> =
            digests.iter().map(|digest| (SHA256, &digest[..])).collect();
        let project = certificate("project");
        let lists = [
            database(&[(X509, &project)]),
            database(&[(X509, &project)]),
            database(&held),
            Vec::new(),
        ];
        let components: Vec<Event> = run
            .iter()
            .map(|at| {
                measuring(
                    4,
                    Kind::BootServicesApplication,
                    &image_load(&disk_path()),
                    digests[usize::from(*at)],
                )
            })
            .collect();
        let mut seen = Vec::new();
        let authorities: Vec<Option<Vec<u8>>> = run
            .iter()
            .map(|at| {
                (!seen.contains(at)).then(|| {
                    seen.push(*at);
                    entry(&digests[usize::from(*at)])
                })
            })
            .collect();
        let before = switching_start(&[0], &lists, &components, &[]);
        let after = switching_start(&[1], &lists, &components, &authorities);
        prop_assert_eq!(
            before.switched_on(&[], &unsigned(&digests)),
            Ok(pcr_7(&after))
        );
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The event log's reader and writer, held to the PFP's layout (TCG PC
//! Client Platform Firmware Profile 1.06, sections 10.2.1, 10.2.2 and
//! 10.4.5.1): partitions of the bytes a reader meets -- a log of every
//! layout rule, and one that breaks each -- with the layout written out by
//! hand as the oracle; the boundaries the brief names (an empty log, a log
//! cut inside an event, a size beyond the buffer, a digest count of
//! nought); and, as properties, that what reads is written again as the
//! very bytes, and that no bytes panic the reader.

mod common;

use atomos_attestation::event_log::{
    Algorithm, Digest, Error, Event, Fault, Kind, Log, SPECIFICATION_ID, read,
};
use proptest::prelude::*;

use common::{SHA256_BANK, SHA384_BANK, event, log, no_action, specification};

/// The Specification ID event of [`specification`], written out by hand as
/// PFP tables 10 and 33 lay it out: PCR 0, `EV_NO_ACTION`, twenty bytes of
/// noughts, the size, then the signature, the class, the versions, the
/// size of a `UINTN`, two algorithms each with its size, and no vendor's
/// bytes.
fn specification_event() -> Vec<u8> {
    let mut data = SPECIFICATION_ID.to_vec();
    data.extend(0u32.to_le_bytes());
    data.extend([0, 2, 106, 2]);
    data.extend(2u32.to_le_bytes());
    data.extend(0x000Bu16.to_le_bytes());
    data.extend(32u16.to_le_bytes());
    data.extend(0x000Cu16.to_le_bytes());
    data.extend(48u16.to_le_bytes());
    data.push(0);
    let mut out = 0u32.to_le_bytes().to_vec();
    out.extend(3u32.to_le_bytes());
    out.extend([0; 20]);
    out.extend(u32::try_from(data.len()).unwrap().to_le_bytes());
    out.extend(data);
    out
}

/// An `EV_SEPARATOR` of PCR 4 written out by hand as PFP table 12 lays a
/// `TCG_PCR_EVENT2` out: PCR, type, two digests each its algorithm and its
/// bytes, the size and the data.
fn separator_event() -> Vec<u8> {
    let mut out = 4u32.to_le_bytes().to_vec();
    out.extend(4u32.to_le_bytes());
    out.extend(2u32.to_le_bytes());
    out.extend(0x000Bu16.to_le_bytes());
    out.extend(atomos_cryptography::digest::standard(
        atomos_cryptography::digest::Standard::TcgPcClientEvent,
        &[0; 4],
    ));
    out.extend(0x000Cu16.to_le_bytes());
    out.extend(atomos_cryptography::digest::tcg_event(
        atomos_cryptography::digest::Sha2::Sha384,
        &[0; 4],
    ));
    out.extend(4u32.to_le_bytes());
    out.extend([0; 4]);
    out
}

#[test]
fn a_log_is_read_as_the_pfp_lays_it_out_and_written_again_as_its_bytes() {
    let mut bytes = specification_event();
    bytes.extend(separator_event());
    let read = read(&bytes).expect("a log of the PFP's layout");
    assert_eq!(read, log(vec![event(4, Kind::Separator, &[0; 4])]));
    assert_eq!(read.specification(), &specification());
    assert_eq!(read.bytes(), bytes);
}

#[test]
fn a_log_of_no_event_but_the_specification_is_a_log() {
    let bytes = specification_event();
    let read = read(&bytes).expect("a log");
    assert_eq!(read.events(), &[]);
    assert_eq!(read.bytes(), bytes);
}

#[test]
fn no_bytes_are_no_log() {
    assert_eq!(
        read(&[]),
        Err(Error {
            at: 0,
            fault: Fault::CutShort
        })
    );
}

#[test]
fn a_log_cut_inside_an_event_says_where_the_event_begins_to_be_short() {
    let mut bytes = specification_event();
    let start = bytes.len();
    bytes.extend(separator_event());
    // Cut in the fixed fields and in a digest.
    for (cut, at) in [(start + 6, start + 4), (start + 20, start + 14)] {
        assert_eq!(
            read(&bytes[..cut]),
            Err(Error {
                at,
                fault: Fault::CutShort
            }),
            "cut at {cut}"
        );
    }
    // Cut in the data: its size then says more than the log holds.
    assert_eq!(
        read(&bytes[..bytes.len() - 1]),
        Err(Error {
            at: bytes.len() - 8,
            fault: Fault::Oversized { size: 4, held: 3 }
        })
    );
    // Cut inside the size of the data, which is fixed fields too.
    let size = bytes.len() - 6;
    assert_eq!(
        read(&bytes[..size]),
        Err(Error {
            at: bytes.len() - 8,
            fault: Fault::CutShort
        })
    );
}

#[test]
fn an_event_whose_size_exceeds_the_buffer_is_refused_at_its_size() {
    let mut bytes = specification_event();
    bytes.extend(separator_event());
    let size_at = bytes.len() - 8;
    bytes[size_at..size_at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        read(&bytes),
        Err(Error {
            at: size_at,
            fault: Fault::Oversized {
                size: u64::from(u32::MAX),
                held: 4
            }
        })
    );
    // The Specification ID event's own size, one more than the log holds.
    let mut specification = specification_event();
    let size = u32::try_from(specification.len() - 31).unwrap();
    specification[28..32].copy_from_slice(&size.to_le_bytes());
    assert!(matches!(
        read(&specification),
        Err(Error {
            at: 28,
            fault: Fault::Oversized { .. }
        })
    ));
}

#[test]
fn an_event_with_a_digest_count_of_nought_is_read_and_carries_no_digest() {
    let mut bytes = specification_event();
    let mut nought = 4u32.to_le_bytes().to_vec();
    nought.extend(4u32.to_le_bytes());
    nought.extend(0u32.to_le_bytes());
    nought.extend(4u32.to_le_bytes());
    nought.extend([0; 4]);
    bytes.extend(&nought);
    let read = read(&bytes).expect("a log");
    assert_eq!(read.events()[0].digests, Vec::new());
    assert_eq!(read.events()[0].digest(SHA256_BANK), None);
    assert_eq!(read.bytes(), bytes);
}

#[test]
fn a_digest_of_a_bank_the_log_does_not_declare_is_refused_where_its_algorithm_is() {
    let mut bytes = specification_event();
    let start = bytes.len();
    let mut separator = separator_event();
    separator[12..14].copy_from_slice(&0x0004u16.to_le_bytes());
    bytes.extend(separator);
    assert_eq!(
        read(&bytes),
        Err(Error {
            at: start + 12,
            fault: Fault::Undeclared { algorithm: 4 }
        })
    );
}

#[test]
fn an_event_with_two_digests_of_one_bank_is_refused_at_the_event() {
    let mut bytes = specification_event();
    let start = bytes.len();
    let mut separator = separator_event();
    // The second digest's algorithm made SHA-256's; its 48 bytes then hold
    // a SHA-256 digest of 32 and sixteen bytes of what follows.
    separator[46..48].copy_from_slice(&0x000Bu16.to_le_bytes());
    separator.truncate(separator.len() - 24);
    separator.extend(0u32.to_le_bytes());
    bytes.extend(separator);
    assert_eq!(
        read(&bytes),
        Err(Error {
            at: start,
            fault: Fault::Repeated {
                algorithm: SHA256_BANK
            }
        })
    );
}

#[test]
fn a_first_event_that_is_not_the_specification_id_event_is_no_crypto_agile_log() {
    let good = specification_event();
    let mut other_pcr = good.clone();
    other_pcr[0] = 1;
    let mut other_kind = good.clone();
    other_kind[4] = 4;
    let mut digest = good.clone();
    digest[8] = 1;
    let mut signature = good.clone();
    signature[32 + 14] = b'2';
    for (name, bytes) in [
        ("another PCR", other_pcr),
        ("another type", other_kind),
        ("a digest", digest),
        (
            "another signature, a SHA-1 log's `Spec ID Event02`",
            signature,
        ),
    ] {
        assert_eq!(
            read(&bytes).map_err(|error| error.fault),
            Err(Fault::NoSpecification),
            "{name}"
        );
    }
}

#[test]
fn a_specification_id_event_of_another_size_than_its_fields_is_refused() {
    let good = specification_event();
    let data = 32;
    // Cut inside the algorithms: the event's size one algorithm smaller.
    let mut cut = good[..good.len() - 5].to_vec();
    cut.push(0);
    let size = u32::try_from(cut.len() - data).unwrap();
    cut[28..32].copy_from_slice(&size.to_le_bytes());
    // A count of algorithms more than the data hold.
    let mut counted = good.clone();
    counted[data + 24..data + 28].copy_from_slice(&3u32.to_le_bytes());
    // Bytes after the vendor's.
    let mut trailing = good.clone();
    trailing.push(0);
    let size = u32::try_from(trailing.len() - data).unwrap();
    trailing[28..32].copy_from_slice(&size.to_le_bytes());
    // A vendor's size beyond the data.
    let mut vendor = good.clone();
    let last = vendor.len() - 1;
    vendor[last] = 1;
    // Cut inside the fixed fields.
    let mut short = good[..data + 20].to_vec();
    short[28..32].copy_from_slice(&20u32.to_le_bytes());
    // Where: the vendor's one byte would be at byte 37 of the data, which
    // begin at byte 32 of the log.
    assert_eq!(
        read(&vendor),
        Err(Error {
            at: 32 + 37,
            fault: Fault::Specification
        })
    );
    for (name, bytes) in [
        ("cut in the algorithms", cut),
        ("counted beyond", counted),
        ("trailing", trailing),
        ("a vendor beyond", vendor),
        ("short", short),
    ] {
        assert_eq!(
            read(&bytes).map_err(|error| error.fault),
            Err(Fault::Specification),
            "{name}"
        );
    }
}

#[test]
fn a_specification_s_banks_are_declared_once_each_with_digests_of_some_bytes() {
    let with = |algorithms: Vec<Algorithm>| {
        Log::new(atomos_attestation::event_log::Specification {
            algorithms,
            ..specification()
        })
    };
    assert_eq!(with(Vec::new()), Err(Fault::NoAlgorithm));
    let sha256 = Algorithm {
        id: SHA256_BANK,
        size: 32,
    };
    assert_eq!(
        with(vec![sha256, sha256]),
        Err(Fault::Repeated {
            algorithm: SHA256_BANK
        })
    );
    assert_eq!(
        with(vec![Algorithm {
            id: SHA384_BANK,
            size: 0
        }]),
        Err(Fault::Empty {
            algorithm: SHA384_BANK
        })
    );
    // The same rule holds a log read: a declared bank of no bytes.
    let mut bytes = specification_event();
    bytes[32 + 34..32 + 36].copy_from_slice(&0u16.to_le_bytes());
    assert_eq!(
        read(&bytes),
        Err(Error {
            at: 32,
            fault: Fault::Empty {
                algorithm: SHA384_BANK
            }
        })
    );
}

#[test]
fn a_vendor_s_bytes_are_at_most_what_one_byte_of_size_says() {
    let vendor = |size: usize| {
        Log::new(atomos_attestation::event_log::Specification {
            vendor: vec![7; size],
            ..specification()
        })
        .map(|log| log.bytes())
    };
    let written = vendor(255).expect("255 bytes");
    let read = read(&written).expect("a log");
    assert_eq!(read.specification().vendor, vec![7; 255]);
    assert_eq!(vendor(256), Err(Fault::Unsizable { size: 256 }));
}

#[test]
fn an_event_built_is_held_to_the_log_s_banks_and_left_out_where_it_breaks_one() {
    let mut log = log(Vec::new());
    let undeclared = Event {
        digests: vec![Digest {
            algorithm: 0x0004,
            value: vec![0; 20],
        }],
        ..event(0, Kind::Separator, &[0; 4])
    };
    assert_eq!(
        log.push(undeclared),
        Err(Fault::Undeclared { algorithm: 4 })
    );
    let sized = Event {
        digests: vec![Digest {
            algorithm: SHA256_BANK,
            value: vec![0; 31],
        }],
        ..event(0, Kind::Separator, &[0; 4])
    };
    assert_eq!(
        log.push(sized),
        Err(Fault::Sized {
            algorithm: SHA256_BANK,
            size: 31,
            declared: 32
        })
    );
    let repeated = event(0, Kind::Separator, &[0; 4]);
    let repeated = Event {
        digests: vec![repeated.digests[0].clone(), repeated.digests[0].clone()],
        ..repeated
    };
    assert_eq!(
        log.push(repeated),
        Err(Fault::Repeated {
            algorithm: SHA256_BANK
        })
    );
    assert_eq!(log.events(), &[]);
}

#[test]
fn a_type_the_pfp_defines_is_kept_as_that_type_however_the_event_was_made() {
    let mut built = log(Vec::new());
    built
        .push(Event {
            kind: Kind::Other(4),
            ..event(0, Kind::Separator, &[0; 4])
        })
        .expect("an event of the log's banks");
    assert_eq!(built.events()[0].kind, Kind::Separator);
    assert_eq!(read(&built.bytes()), Ok(built));
}

#[test]
fn every_type_of_table_27_is_read_as_itself_and_any_other_number_kept() {
    // Oracle: PFP table 27, the numbers and labels as printed.
    for (value, label) in [
        (0x0000_0000, "EV_PREBOOT_CERT"),
        (0x0000_0003, "EV_NO_ACTION"),
        (0x0000_0004, "EV_SEPARATOR"),
        (0x0000_0013, "EV_POST_CODE2"),
        (0x8000_0001, "EV_EFI_VARIABLE_DRIVER_CONFIG"),
        (0x8000_0003, "EV_EFI_BOOT_SERVICES_APPLICATION"),
        (0x8000_0004, "EV_EFI_BOOT_SERVICES_DRIVER"),
        (0x8000_0007, "EV_EFI_ACTION"),
        (0x8000_0010, "EV_EFI_HCRTM_EVENT"),
        (0x8000_00E0, "EV_EFI_VARIABLE_AUTHORITY"),
        (0x8000_00E4, "EV_EFI_SPDM_DEVICE_AUTHORITY"),
    ] {
        assert_eq!(Kind::of(value).word(), label);
        assert_eq!(Kind::of(value).value(), value);
    }
    // Every number of table 27, and nothing else, is a type the PFP
    // defines.
    let defined: Vec<u32> = (0..=0x13)
        .chain(0x8000_0001..=0x8000_000D)
        .chain([0x8000_0010])
        .chain(0x8000_00E0..=0x8000_00E4)
        .collect();
    for value in (0..0x20).chain(0x8000_0000..0x8000_0100) {
        let kind = Kind::of(value);
        assert_eq!(kind.value(), value);
        assert_eq!(
            matches!(kind, Kind::Other(_)),
            !defined.contains(&value),
            "{value:#x}"
        );
        assert_eq!(kind.word() == "EV_UNKNOWN", !defined.contains(&value));
    }
}

#[test]
fn an_event_s_digest_is_found_by_its_bank() {
    let separator = event(4, Kind::Separator, &[0; 4]);
    assert_eq!(
        separator.digest(SHA256_BANK),
        Some(
            &atomos_cryptography::digest::standard(
                atomos_cryptography::digest::Standard::TcgPcClientEvent,
                &[0; 4]
            )[..]
        )
    );
    assert_eq!(
        separator.digest(SHA384_BANK),
        Some(
            &atomos_cryptography::digest::tcg_event(
                atomos_cryptography::digest::Sha2::Sha384,
                &[0; 4]
            )[..]
        )
    );
    assert_eq!(separator.digest(0x0004), None);
}

#[test]
fn an_error_says_the_byte_and_the_rule() {
    let error = read(&[0; 3]).expect_err("three bytes");
    assert_eq!(
        error.to_string(),
        "not a firmware's event log: at byte 0, the log ends inside an event"
    );
}

/// Any event of the log's two banks.
fn any_event_of_the_two_banks() -> impl Strategy<Value = Event> {
    (
        0u32..24,
        any::<u32>(),
        prop::collection::vec(any::<u8>(), 0..64),
        any::<bool>(),
    )
        .prop_map(|(pcr, kind, data, measured)| {
            if measured {
                event(pcr, Kind::of(kind), &data)
            } else {
                no_action(&data)
            }
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    #[test]
    fn what_reads_is_written_again_as_the_very_bytes(
        events in prop::collection::vec(any_event_of_the_two_banks(), 0..12),
    ) {
        let built = log(events);
        let bytes = built.bytes();
        prop_assert_eq!(read(&bytes), Ok(built.clone()));
        prop_assert_eq!(read(&bytes).map(|read| read.bytes()), Ok(bytes));
    }

    #[test]
    fn any_bytes_are_read_or_refused_and_what_reads_is_its_bytes(
        bytes in prop::collection::vec(any::<u8>(), 0..512),
    ) {
        if let Ok(read) = read(&bytes) {
            prop_assert_eq!(read.bytes(), bytes);
        }
    }

    #[test]
    fn any_bytes_after_a_specification_are_read_or_refused_within_them(
        tail in prop::collection::vec(any::<u8>(), 0..512),
    ) {
        let mut bytes = specification_event();
        bytes.extend(&tail);
        match read(&bytes) {
            Ok(read) => prop_assert_eq!(read.bytes(), bytes),
            Err(error) => prop_assert!(error.at <= bytes.len()),
        }
    }
}

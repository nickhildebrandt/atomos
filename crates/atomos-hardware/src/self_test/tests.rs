// SPDX-License-Identifier: Apache-2.0

//! The tests of [`super`]: each command's bytes held to the standard that
//! fixes them, and each answer's reader held to answers as the standards
//! lay them out and to any bytes at all.

use proptest::prelude::*;

use super::ata::{self, Power, Registers};
use super::nvme;
use super::{Kind, Outcome, Tests};

/// SMART's data with the self-test execution status `execution` and the
/// off-line data collection capability `capability`, revision 16, its
/// checksum made to hold.
fn smart_data(execution: u8, capability: u8) -> Vec<u8> {
    let mut data = vec![0u8; ata::SMART_DATA];
    data[0] = 0x10;
    data[363] = execution;
    data[367] = capability;
    let sum = data[..511]
        .iter()
        .fold(0u8, |sum, byte| sum.wrapping_add(*byte));
    data[511] = 0u8.wrapping_sub(sum);
    data
}

/// A Device Self-test log whose current operation is `current` and whose
/// newest result's byte 0 is `newest`.
fn self_test_log(current: u8, newest: u8) -> Vec<u8> {
    let mut log = vec![0u8; nvme::SELF_TEST_LOG];
    log[0] = current;
    log[4] = newest;
    log
}

// Requirement: a command is the one its standard defines (SAT-4 12.2.2,
// ACS-4 7.48). Technique: exhaustive over the three commands and both
// kinds. Oracle: SAT-4 table 152 (operation code 85h, PROTOCOL in byte 1
// bits 4:1, CK_COND, T_DIR, BYTE_BLOCK and T_LENGTH in byte 2) filled with
// ACS-4's registers for each command, written out byte by byte.
#[test]
fn each_ata_command_is_sat_s_pass_through_of_it() {
    assert_eq!(
        ata::check_power_mode(),
        [0x85, 0x06, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xe5, 0]
    );
    assert_eq!(
        ata::smart_read_data(),
        [
            0x85, 0x08, 0x0e, 0, 0xd0, 0, 1, 0, 0, 0, 0x4f, 0, 0xc2, 0, 0xb0, 0
        ]
    );
    assert_eq!(
        ata::smart_execute(Kind::Short),
        [
            0x85, 0x06, 0x00, 0, 0xd4, 0, 0, 0, 1, 0, 0x4f, 0, 0xc2, 0, 0xb0, 0
        ]
    );
    assert_eq!(ata::smart_execute(Kind::Extended)[8], 2);
}

// Requirement: a sleeping disk is not woken -- standby is told from any
// other power mode. Technique: exhaustive over every count. Oracle: ACS-4
// table 101 (00h and 01h standby; 40h, 41h, 80h-83h and FFh not).
#[test]
fn only_a_disk_in_standby_says_it_sleeps() {
    for count in 0..=u8::MAX {
        let expected = if count <= 1 {
            Power::Standby
        } else {
            Power::Awake
        };
        assert_eq!(ata::power(count), expected, "{count:#04x}");
    }
}

// Requirement: the registers a command returns are read from either form
// of sense a translator writes. Technique: partition -- descriptor sense
// with the ATA Status Return descriptor first, after another and
// missing, fixed sense with ATA PASS-THROUGH INFORMATION AVAILABLE, fixed
// sense of another code, and sense of no known form. Oracle: SAT-4 12.2.5 and
// table 181.
#[test]
fn the_registers_are_read_from_either_form_of_sense() {
    let status_return = [0x09, 0x0c, 0, 0x04, 0, 0xff, 0, 0, 0, 0, 0, 0, 0x40, 0x51];
    let mut first = vec![0x72, 0x01, 0x00, 0x1d, 0, 0, 0, 14];
    first.extend_from_slice(&status_return);
    let expected = Registers {
        error: 0x04,
        count: 0xff,
        status: 0x51,
    };
    assert_eq!(ata::returned(&first), Some(expected));
    let mut second = vec![0x72, 0x01, 0x00, 0x1d, 0, 0, 0, 18, 0x02, 0x02, 0, 0];
    second.extend_from_slice(&status_return);
    assert_eq!(ata::returned(&second), Some(expected));
    // Descriptor sense whose descriptors hold no ATA Status Return.
    assert_eq!(
        ata::returned(&[0x72, 0x01, 0x00, 0x1d, 0, 0, 0, 4, 0x02, 0x02, 0, 0]),
        None
    );
    let mut fixed = vec![0u8; 18];
    (fixed[0], fixed[3], fixed[4], fixed[6], fixed[12], fixed[13]) =
        (0x70, 0x04, 0x51, 0xff, 0x00, 0x1d);
    assert_eq!(ata::returned(&fixed), Some(expected));
    fixed[13] = 0x00;
    assert_eq!(ata::returned(&fixed), None);
    assert_eq!(ata::returned(&[0x7f, 0, 0, 0]), None);
    assert_eq!(ata::returned(&[]), None);
    assert!(expected.failed());
    assert!(
        !Registers {
            status: 0x50,
            ..expected
        }
        .failed()
    );
}

// Requirement: a test that runs is never cut short, and a failed test is
// told from one the host cut short. Technique: exhaustive over the
// execution status's high nibble. Oracle: ACS-4 table 133's self-test
// execution status values.
#[test]
fn smart_s_data_says_how_the_last_self_test_went() {
    for nibble in 0u8..16 {
        let read = ata::smart_data(&smart_data(nibble << 4 | 0x9, 0x10)).expect("SMART's data");
        let expected = match nibble {
            0xf => Tests::Running,
            0x0 => Tests::Idle(Some(Outcome::Passed)),
            0x1 | 0x2 => Tests::Idle(Some(Outcome::Interrupted)),
            0x3..=0x8 => Tests::Idle(Some(Outcome::Failed)),
            _ => Tests::Idle(None),
        };
        assert_eq!(read.tests, expected, "{nibble:#x}");
        assert!(read.self_tests);
    }
    assert!(
        !ata::smart_data(&smart_data(0, 0x0f))
            .expect("SMART's data")
            .self_tests
    );
}

// Requirement: data that is not SMART's is not read as SMART's. Technique:
// boundary -- a sector one byte short, a checksum one off, a revision of
// nought. Oracle: ACS-4 table 132's checksum and revision.
#[test]
fn data_that_is_not_smart_s_is_refused() {
    let data = smart_data(0, 0x10);
    assert!(ata::smart_data(&data[..511]).is_none());
    let mut wrong = data.clone();
    wrong[511] = wrong[511].wrapping_add(1);
    assert!(ata::smart_data(&wrong).is_none());
    let mut unrevised = smart_data(0, 0x10);
    unrevised[0] = 0;
    unrevised[511] = unrevised[511].wrapping_add(0x10);
    assert!(ata::smart_data(&unrevised).is_none());
}

// Requirement: each `NVMe` command is the one its standard defines.
// Technique: exhaustive over the three commands and both kinds. Oracle:
// `NVMe` Base 2.3 figures 201 (Get Log Page), 323 (Identify) and 175
// (Device Self-test), and nvme-cli's `device-self-test -s 1|2 -n <nsid>`.
#[test]
fn each_nvme_command_is_its_standard_s() {
    assert_eq!(
        nvme::identify_controller(),
        nvme::Command {
            opcode: 0x06,
            namespace: 0,
            dwords: [1, 0, 0, 0, 0, 0]
        }
    );
    assert_eq!(
        nvme::self_test_log(),
        nvme::Command {
            opcode: 0x02,
            namespace: nvme::EVERY_NAMESPACE,
            dwords: [(140 << 16) | 0x06, 0, 0, 0, 0, 0]
        }
    );
    assert_eq!(
        nvme::self_test(Kind::Extended, 3),
        nvme::Command {
            opcode: 0x14,
            namespace: 3,
            dwords: [2, 0, 0, 0, 0, 0]
        }
    );
    assert_eq!(nvme::self_test(Kind::Short, 1).dwords[0], 1);
}

// Requirement: a controller that cannot test itself is not asked to.
// Technique: partition -- the bit set, clear, and data of another length.
// Oracle: `NVMe` Base 2.3 figure 328, OACS bit 4.
#[test]
fn only_a_controller_that_says_so_runs_a_self_test() {
    let mut identify = vec![0u8; nvme::IDENTIFY];
    assert_eq!(nvme::self_tests(&identify), Some(false));
    identify[256] = 0x10;
    assert_eq!(nvme::self_tests(&identify), Some(true));
    assert_eq!(nvme::self_tests(&identify[..4095]), None);
}

// Requirement: a test that runs is never cut short, and a failed test is
// told from one cut short. Technique: exhaustive over the current
// operation and the newest result. Oracle: `NVMe` Base 2.3 figures 215
// and 216.
#[test]
fn the_device_self_test_log_says_how_the_last_test_went() {
    for current in [1u8, 2, 0xe] {
        assert_eq!(
            nvme::tests(&self_test_log(current, 0)),
            Some(Tests::Running)
        );
    }
    for result in 0u8..16 {
        let expected = match result {
            0x0 => Some(Outcome::Passed),
            0x1..=0x4 | 0x8 | 0x9 => Some(Outcome::Interrupted),
            0x5..=0x7 => Some(Outcome::Failed),
            _ => None,
        };
        assert_eq!(
            nvme::tests(&self_test_log(0, 0x20 | result)),
            Some(Tests::Idle(expected)),
            "{result:#x}"
        );
    }
    assert_eq!(nvme::tests(&[0u8; 563]), None);
}

// Requirement: the last self-test is the newest result of a short or an
// extended one, whatever else the log records since (the norms-r51
// addendum): a clean Host-Initiated Refresh or vendor's operation, which
// another host or tool may run, never stands over a failed self-test.
// Technique: example per code the log shares, and its bounds -- no
// self-test among the used entries, an empty entry before an older
// self-test, the whole log of refreshes. Oracle: `NVMe` Base 2.3 figure 216
// (Self-test Code 1h short, 2h extended, 3h refresh, Eh vendor; an unused
// entry's result Fh) and §5.2.12.1.7 (the newest result first).
#[test]
fn the_last_self_test_is_read_past_a_refresh_and_a_vendor_s_operation() {
    let with = |results: &[u8]| {
        let mut log = vec![0u8; nvme::SELF_TEST_LOG];
        for (index, result) in results.iter().enumerate() {
            log[4 + index * 28] = *result;
        }
        for index in results.len()..20 {
            log[4 + index * 28] = 0x0f;
        }
        nvme::tests(&log)
    };
    // A clean refresh above a failed extended self-test reads as failed.
    assert_eq!(
        with(&[0x30, 0x27]),
        Some(Tests::Idle(Some(Outcome::Failed)))
    );
    // A clean vendor's operation and a refresh above a failed short one.
    assert_eq!(
        with(&[0xe0, 0x30, 0x15]),
        Some(Tests::Idle(Some(Outcome::Failed)))
    );
    // The newest self-test's outcome, not an older one's.
    assert_eq!(
        with(&[0x30, 0x10, 0x27]),
        Some(Tests::Idle(Some(Outcome::Passed)))
    );
    // No self-test among the used entries, and none past an empty one.
    assert_eq!(with(&[0x30, 0xe0]), Some(Tests::Idle(None)));
    let mut emptied = vec![0u8; nvme::SELF_TEST_LOG];
    emptied[4] = 0x30;
    emptied[4 + 28] = 0x0f;
    emptied[4 + 56] = 0x27;
    assert_eq!(nvme::tests(&emptied), Some(Tests::Idle(None)));
    assert_eq!(with(&[0x30; 20]), Some(Tests::Idle(None)));
}

// Requirement: a controller's refusal of a test because one runs is told
// from any other. Technique: partition -- the status with and without its
// More and Do Not Retry bits, and its neighbours. Oracle: `NVMe` Base 2.3
// figure 178, Device Self-test in Progress (SCT 1h, SC 1Dh), as Linux
// returns the status field shifted (`nvme_req(req)->status`).
#[test]
fn a_test_in_progress_is_told_by_its_status() {
    assert!(nvme::in_progress(0x11d));
    assert!(nvme::in_progress(0x11d | 0x2000 | 0x4000));
    assert!(!nvme::in_progress(0x01d));
    assert!(!nvme::in_progress(0x11c));
    assert!(!nvme::in_progress(0));
}

// Requirement: a kind is named by one word, which reads back as itself.
// Technique: exhaustive. Oracle: round trip.
#[test]
fn each_kind_reads_back_from_its_word() {
    for kind in Kind::ALL {
        assert_eq!(Kind::from_word(kind.word()), Some(kind));
    }
    assert_eq!(Kind::from_word("long"), None);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    // Requirement: whatever a disk or a translator writes, reading it ends
    // and never panics. Technique: property over arbitrary bytes. Oracle:
    // the readers return, and a reading of SMART's data holds the
    // checksum it was read under.
    #[test]
    fn any_answer_is_read_without_a_fault(bytes in proptest::collection::vec(any::<u8>(), 0..700)) {
        let _ = ata::returned(&bytes);
        if ata::smart_data(&bytes).is_some() {
            prop_assert_eq!(bytes.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte)), 0);
        }
        let _ = nvme::tests(&bytes);
        let _ = nvme::self_tests(&bytes);
    }
}

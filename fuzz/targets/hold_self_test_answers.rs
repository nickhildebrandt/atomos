// SPDX-License-Identifier: Apache-2.0

//! What a disk answers the program that tests the disks atomos holds whole
//! (roadmap M7.92, §7: every parser boundary), the first byte choosing the
//! reader: the sense an ATA command passed through by SAT returned, in
//! descriptor or fixed form; SMART's data; an `NVMe` controller's Identify
//! Controller data and its Device Self-test log. Whatever a disk answers,
//! each reader refuses it or reads what it says, the same each time --
//! never a crash, never a read beyond what was answered.
//!
//! Checksums: SMART data's last byte, which makes the sum of its 512 bytes
//! nought, recomputed by `summed`.

use atomos_hardware::self_test::{Tests, ata, nvme};

/// SMART's data of the bytes `rest`, cut or filled to its 512, its last
/// byte the checksum the rest makes (ACS-4 table 132).
fn summed(rest: &[u8]) -> Vec<u8> {
    let mut smart = vec![0u8; ata::SMART_DATA];
    let length = rest.len().min(ata::SMART_DATA - 1);
    smart[..length].copy_from_slice(&rest[..length]);
    let sum = smart[..ata::SMART_DATA - 1]
        .iter()
        .fold(0u8, |sum, byte| sum.wrapping_add(*byte));
    smart[ata::SMART_DATA - 1] = 0u8.wrapping_sub(sum);
    smart
}

/// One run: read the bytes with the reader the first byte chooses.
fn exercise(data: &[u8]) {
    let Some((choice, rest)) = data.split_first() else {
        return;
    };
    match choice % 3 {
        0 => {
            let returned = ata::returned(rest);
            assert_eq!(ata::returned(rest), returned);
            if let Some(registers) = returned {
                // Read from one of the two forms SAT-4 gives, and no other.
                assert!(matches!(rest[0] & 0x7f, 0x70..=0x73));
                assert_eq!(registers.failed(), registers.status & 0x21 != 0);
            }
        }
        1 => {
            let smart = summed(rest);
            match ata::smart_data(&smart) {
                Some(read) => {
                    assert!(smart[..2] != [0, 0]);
                    assert_eq!(read.self_tests, smart[367] & 0x10 != 0);
                    assert_eq!(read.tests == Tests::Running, smart[363] >> 4 == 0xf);
                }
                None => assert_eq!(smart[..2], [0, 0]),
            }
            // The bytes as they came: their checksum mostly wrong.
            let _ = ata::smart_data(rest);
        }
        _ => {
            let read = nvme::self_tests(rest);
            assert_eq!(read.is_some(), rest.len() == nvme::IDENTIFY);
            let tests = nvme::tests(rest);
            assert_eq!(tests.is_some(), rest.len() == nvme::SELF_TEST_LOG);
            let mut log = vec![0u8; nvme::SELF_TEST_LOG];
            let length = rest.len().min(nvme::SELF_TEST_LOG);
            log[..length].copy_from_slice(&rest[..length]);
            let Some(tests) = nvme::tests(&log) else {
                panic!("a log of its length always reads");
            };
            assert_eq!(tests == Tests::Running, log[0] & 0x0f != 0);
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

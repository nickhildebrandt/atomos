// SPDX-License-Identifier: Apache-2.0

//! The parts of a machine as its kernel and firmware name them (Q-594,
//! roadmap M17.3, §7: every parser boundary): the record of them a machine
//! keeps, an SMBIOS Memory Device as `/sys/firmware/dmi/entries/17-*/raw`
//! hands it over and the same bytes as the firmware's whole table split
//! into its structures, a Secure Boot signature database's lists, and each kernel
//! file the parts list reads that no other target reads -- a PCI function's
//! and a USB device's identifiers, a microcode revision, an ESRT entry's
//! GUID, a SCSI disk's page 0x80. The input's first byte chooses the
//! reader, the rest is its input. Whatever it is, each reader refuses it
//! or reads what it says, the same each time -- never a crash -- and a
//! record read is written again line for line.
//!
//! Checksums: none.

use atomos_hardware::{parts, signatures, smbios, sysfs};

/// One run: read the input with the reader the first byte chooses, and hold
/// what is read to what it says.
fn exercise(data: &[u8]) {
    let Some((choice, rest)) = data.split_first() else {
        return;
    };
    match choice % 4 {
        0 => {
            let text = String::from_utf8_lossy(rest);
            if let Ok(read) = parts::read(&text) {
                // Its one way of being written: the text it was read from;
                // and the changes from itself, none.
                assert_eq!(read.lines(), text);
                assert_eq!(parts::read(&read.lines()), Ok(read.clone()));
                assert!(parts::changes(&read, &read).is_empty());
                let fields: usize = read.iter().map(|part| part.fields.len()).sum();
                assert_eq!(fields, text.lines().count());
            }
        }
        1 => {
            if let Ok(device) = smbios::read(rest) {
                // Every string it names is in the bytes it was read from.
                for text in [
                    &device.locator,
                    &device.bank,
                    &device.manufacturer,
                    &device.serial,
                    &device.part,
                ] {
                    assert!(!text.contains(&0));
                    assert!(
                        text.is_empty()
                            || rest
                                .windows(text.len())
                                .any(|window| window == text.as_slice())
                    );
                }
                assert_eq!(smbios::read(rest), Ok(device));
            }
            // The same bytes as a whole table: its structures lie one after
            // the other within it, each string a non-empty run without a
            // nought, and an End-of-Table ends them.
            if let Ok(structures) = smbios::structures(rest) {
                let mut held = 0;
                for (number, structure) in structures.iter().enumerate() {
                    assert_eq!(structure.formatted.first(), Some(&structure.kind));
                    assert!(structure.formatted.len() >= 4);
                    assert!(
                        structure
                            .strings
                            .iter()
                            .all(|text| !text.is_empty() && !text.contains(&0))
                    );
                    assert!(
                        structure.kind != smbios::END_OF_TABLE || number + 1 == structures.len()
                    );
                    let strings: usize = structure.strings.iter().map(|text| text.len() + 1).sum();
                    held += structure.formatted.len() + strings.max(1) + 1;
                }
                assert!(held <= rest.len());
                assert_eq!(smbios::structures(rest), Ok(structures));
            }
        }
        2 => {
            if let Ok(read) = signatures::read(rest) {
                // Each signature's owner and data are within the variable,
                // and the digests are SHA-256's length.
                let held: usize = read.iter().map(|signature| 16 + signature.data.len()).sum();
                assert!(held <= rest.len());
                for signature in &read {
                    if signature.kind == signatures::Kind::Digest {
                        assert_eq!(signature.data.len(), 32);
                    }
                }
            }
        }
        _ => {
            let text = String::from_utf8_lossy(rest);
            if let Some(word) = sysfs::pci_word(&text) {
                assert_eq!(format!("{word:#06x}\n"), text);
            }
            if let Some(byte) = sysfs::pci_byte(&text) {
                assert_eq!(format!("{byte:#04x}\n"), text);
            }
            if let Some(word) = sysfs::usb_word(&text) {
                assert_eq!(format!("{word:04x}\n"), text);
            }
            if let Some(revision) = sysfs::microcode(&text) {
                assert_eq!(format!("{revision:#x}\n"), text);
            }
            if let Some(guid) = sysfs::guid(&text) {
                assert_eq!(format!("{guid}\n"), text);
                assert_eq!(guid.len(), 36);
            }
            if let Some(serial) = sysfs::unit_serial(rest) {
                assert_eq!(serial.len() + 4, rest.len());
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

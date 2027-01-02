// SPDX-License-Identifier: Apache-2.0

//! Whether the TCG Memory Overwrite Request asks the firmware to overwrite
//! the machine's memory at its next start, whatever ended this one, as
//! atomos-init writes it at every start: `ClearMemory` and
//! `DisableAutoDetect`, over the kernel's `ClearMemory` alone (roadmap
//! M4.332, decision 0250, amended 2026-12-31): read from efivarfs by the
//! daemon itself through the one reader of firmware variables
//! (REQ-BOOT-261), which answers a firmware that keeps no request as the
//! firmware's own question, `elsewhere`, where a command's claim only holds
//! or fails.

use std::borrow::Cow;
use std::path::Path;

use atomos_error::said;
use atomos_uefi_identifiers::Variable;
use atomos_uefi_variables::Variables;

use super::{Answer, value};

/// Where the kernel shows what the firmware says of itself (SMBIOS's
/// BIOS information, type 0).
pub(super) const FIRMWARE: &str = "/sys/class/dmi/id";

/// `ClearMemory`, the request's bit 0 (section 4.1.2, table 1): the
/// firmware is asked to overwrite memory at the next start.
const CLEAR_MEMORY: u8 = 0x01;

/// `DisableAutoDetect`, the request's bit 4: the firmware may not take a
/// stop it detects as orderly for a cleared request (section 3.3).
const DISABLE_AUTO_DETECT: u8 = 0x10;

/// Whether the request among the firmware's variables at `efivars` asks
/// the firmware to overwrite memory at the next start, whatever ended this
/// one: its byte's `ClearMemory` and `DisableAutoDetect` set. A firmware
/// that keeps no request -- no file, or one made and never written, as the
/// one reader takes an empty file -- is asked nothing, and whether it
/// overwrites memory is its own question (one with a TPM that finds no
/// request is to overwrite it at every start, section 3.1 item 3):
/// `elsewhere`, the firmware named by what it says of itself under
/// `firmware`.
pub(super) fn requested(efivars: &Path, firmware: &Path) -> Answer {
    let variables = Variables::at(efivars);
    let request = Variable::MEMORY_OVERWRITE_REQUEST;
    let held = match variables.read(&request) {
        Ok(Some(held)) => held,
        Ok(None) => {
            return Answer::Elsewhere(Cow::Owned(format!(
                "the firmware's own, {}, which keeps no Memory Overwrite Request: {} holds none",
                named(firmware),
                variables.file(&request).display()
            )));
        }
        Err(error) => {
            return Answer::Failed(format!("the request cannot be read: {}", said(&error)));
        }
    };
    match *held.data() {
        [byte] if byte & CLEAR_MEMORY != CLEAR_MEMORY => Answer::Failed(format!(
            "the request is {byte:#04x}: the firmware is not asked to overwrite memory at the \
             next start, whatever ends this one"
        )),
        [byte] if byte & DISABLE_AUTO_DETECT != DISABLE_AUTO_DETECT => Answer::Failed(format!(
            "the request is {byte:#04x}: the firmware may leave memory as it is after a \
                 stop it finds orderly, DisableAutoDetect clear"
        )),
        [byte] => Answer::Ok(value(format!(
            "{byte:#04x}: the firmware is asked to overwrite memory at the next start, whatever \
             ends this one"
        ))),
        ref data => Answer::Failed(format!(
            "{} holds {} byte(s) past its attributes, not the request's one",
            variables.file(&request).display(),
            data.len()
        )),
    }
}

/// The firmware as it names itself under `firmware`: its vendor and its
/// version, what of them it says, or that it says neither.
fn named(firmware: &Path) -> String {
    let said = |name: &str| {
        std::fs::read_to_string(firmware.join(name))
            .ok()
            .map(|text| text.trim().to_owned())
            .filter(|text| !text.is_empty())
    };
    match (said("bios_vendor"), said("bios_version")) {
        (Some(vendor), Some(version)) => format!("{vendor} {version}"),
        (Some(one), None) | (None, Some(one)) => one,
        (None, None) => "which does not name itself".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_uefi_identifiers::Variable;

    use super::{Answer, requested};

    /// The request's file among the variables under `directory`.
    fn file(directory: &Path) -> std::path::PathBuf {
        directory.join(Variable::MEMORY_OVERWRITE_REQUEST.file_name())
    }

    /// A request's file under `directory` holding `bytes`, and the
    /// firmware's own words beside it, each `(name, text)`.
    fn laid(directory: &Path, bytes: Option<&[u8]>, firmware: &[(&str, &str)]) {
        if let Some(bytes) = bytes {
            std::fs::write(file(directory), bytes).expect("written");
        }
        std::fs::create_dir_all(directory.join("dmi")).expect("laid out");
        for (name, text) in firmware {
            std::fs::write(directory.join("dmi").join(name), text).expect("written");
        }
    }

    /// What the claim answers of `directory`.
    fn asked(directory: &Path) -> Answer {
        requested(directory, &directory.join("dmi"))
    }

    /// Verifies: M4.332. Technique: partition. Oracle: specification.
    #[test]
    fn the_request_holds_where_both_its_bits_are_set() {
        for byte in [0x11, 0x13, 0xff] {
            let directory = tempfile::tempdir().expect("a directory");
            laid(directory.path(), Some(&[7, 0, 0, 0, byte]), &[]);
            let answer = asked(directory.path());
            assert!(answer.holds(), "{byte:#04x}: {answer:?}");
        }
        for byte in [0x00, 0x10, 0xfe] {
            let directory = tempfile::tempdir().expect("a directory");
            laid(directory.path(), Some(&[7, 0, 0, 0, byte]), &[]);
            assert_eq!(
                asked(directory.path()),
                Answer::Failed(format!(
                    "the request is {byte:#04x}: the firmware is not asked to overwrite memory \
                     at the next start, whatever ends this one"
                ))
            );
        }
        // The kernel's request alone: a firmware that detects an orderly
        // stop may leave memory.
        for byte in [0x01, 0x03, 0xef] {
            let directory = tempfile::tempdir().expect("a directory");
            laid(directory.path(), Some(&[7, 0, 0, 0, byte]), &[]);
            assert_eq!(
                asked(directory.path()),
                Answer::Failed(format!(
                    "the request is {byte:#04x}: the firmware may leave memory as it is after a \
                     stop it finds orderly, DisableAutoDetect clear"
                ))
            );
        }
    }

    /// Verifies: M4.332. Technique: boundary. Oracle: specification.
    #[test]
    fn a_request_of_another_size_or_one_unread_fails() {
        for (bytes, past) in [(&[7, 0, 0, 0][..], 0), (&[7, 0, 0, 0, 1, 0][..], 2)] {
            let directory = tempfile::tempdir().expect("a directory");
            laid(directory.path(), Some(bytes), &[]);
            assert_eq!(
                asked(directory.path()),
                Answer::Failed(format!(
                    "{} holds {past} byte(s) past its attributes, not the request's one",
                    file(directory.path()).display(),
                ))
            );
        }
        // Fewer bytes than the attributes: the one reader refuses them.
        let directory = tempfile::tempdir().expect("a directory");
        laid(directory.path(), Some(&[7]), &[]);
        assert_eq!(
            asked(directory.path()),
            Answer::Failed(format!(
                "the request cannot be read: reading {}: 1 bytes, fewer than a variable's four \
                 bytes of attributes",
                file(directory.path()).display()
            ))
        );
        // A directory where the file is: efivarfs lists what it cannot
        // read so.
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::create_dir_all(file(directory.path())).expect("laid out");
        let Answer::Failed(why) = asked(directory.path()) else {
            panic!("a request that cannot be read did not fail");
        };
        assert!(
            why.starts_with("the request cannot be read: reading ")
                && why.ends_with("Is a directory (os error 21)"),
            "{why}"
        );
    }

    /// Verifies: M4.332. Technique: partition. Oracle: specification.
    #[test]
    fn a_firmware_without_the_request_is_its_own_question_naming_itself() {
        for (firmware, named) in [
            (
                &[
                    ("bios_vendor", "EFI Development Kit II / OVMF\n"),
                    ("bios_version", "0.0.0\n"),
                ][..],
                "EFI Development Kit II / OVMF 0.0.0",
            ),
            (&[("bios_vendor", "LENOVO\n")][..], "LENOVO"),
            (
                &[("bios_version", "N3HET86W (1.65 )\n")][..],
                "N3HET86W (1.65 )",
            ),
            (&[("bios_vendor", "\n")][..], "which does not name itself"),
            (&[][..], "which does not name itself"),
        ] {
            // No file, and one made and never written, which efivarfs
            // shows empty and the one reader takes for no variable
            // (REQ-BOOT-261).
            for bytes in [None, Some(&[][..])] {
                let directory = tempfile::tempdir().expect("a directory");
                laid(directory.path(), bytes, firmware);
                assert_eq!(
                    asked(directory.path()),
                    Answer::Elsewhere(std::borrow::Cow::Owned(format!(
                        "the firmware's own, {named}, which keeps no Memory Overwrite Request: \
                         {} holds none",
                        file(directory.path()).display()
                    ))),
                    "{bytes:?}"
                );
            }
        }
    }
}

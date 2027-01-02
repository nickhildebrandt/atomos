// SPDX-License-Identifier: Apache-2.0

//! What the stub tells the system it starts through the firmware's
//! variables (REQ-BOOT-274): the Boot Loader Interface's `Stub*` variables,
//! which the images' systemd reads, and `LoaderDevicePartUUID` where no
//! boot loader set it. Each is set volatile, for this start alone, readable
//! by the firmware's boot services and at run time, as systemd's stub sets
//! them (systemd v263 src/boot/stub.c:131-135, :1221; every set with no
//! flags, which are `EFI_VARIABLE_BOOTSERVICE_ACCESS` and
//! `EFI_VARIABLE_RUNTIME_ACCESS`); the names are `atomos-uefi-identifiers`'.
//!
//! Their forms, as systemd's userspace reads them: `StubInfo` UCS-2 text
//! with its nought; `StubFeatures` a little-endian `u64` of bits (systemd
//! v263 src/shared/efi-loader.c:228-258); `StubProfile` and
//! `StubPcrKernelImage` a number as UCS-2 decimal text with its nought
//! (src/shared/efi-loader.c:287-300, src/pcrlock/pcrlock.c:3771);
//! `LoaderDevicePartUUID` the partition's GUID as UCS-2 text in capitals,
//! as systemd-boot writes it (src/boot/util.h:159, src/boot/export-vars.c:17-20).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// `EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS` (UEFI
/// 2.11 section 8.2.1): volatile, for this start, readable once the system
/// runs.
pub const ATTRIBUTES: u32 = 0x0000_0002 | 0x0000_0004;

/// `EFI_STUB_FEATURE_REPORT_BOOT_PARTITION`: the stub reports the
/// partition it was started from where no loader did (systemd v263
/// src/fundamental/efivars.h:40).
const REPORTS_THE_BOOT_PARTITION: u64 = 1 << 0;

/// `EFI_STUB_FEATURE_MULTI_PROFILE_UKI`: the stub starts the profile its
/// load options name (src/fundamental/efivars.h:49).
const STARTS_PROFILES: u64 = 1 << 9;

/// What `StubFeatures` says of this stub: it reports the partition and
/// starts profiles, and nothing else of the interface -- no credentials,
/// system or configuration extensions, add-ons, device trees, random seed
/// or command line from SMBIOS, and no PCR 13, so not the three PCRs
/// systemd's feature bit names.
pub const FEATURES: u64 = REPORTS_THE_BOOT_PARTITION | STARTS_PROFILES;

/// `text` as UCS-2, little-endian, with its nought: every character of
/// `text` is one code unit here, ASCII alone being written.
#[must_use]
pub fn text(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// `number` as UCS-2 decimal text with its nought.
#[must_use]
pub fn number(number: u32) -> Vec<u8> {
    text(&format!("{number}"))
}

/// [`FEATURES`] as `StubFeatures` holds it.
#[must_use]
pub fn features() -> [u8; 8] {
    FEATURES.to_le_bytes()
}

/// A GPT partition's unique GUID, the sixteen bytes a partition entry
/// stores, as the text `LoaderDevicePartUUID` holds: its five groups in
/// capitals, the first three stored little-endian (UEFI 2.11 Appendix A).
#[must_use]
pub fn partition(guid: [u8; 16]) -> String {
    let [a0, a1, a2, a3, b0, b1, c0, c1, rest @ ..] = guid;
    let [d0, d1, e0, e1, e2, e3, e4, e5] = rest;
    format!(
        "{:08X}-{:04X}-{:04X}-{:04X}-{:04X}{:08X}",
        u32::from_le_bytes([a0, a1, a2, a3]),
        u16::from_le_bytes([b0, b1]),
        u16::from_le_bytes([c0, c1]),
        u16::from_be_bytes([d0, d1]),
        u16::from_be_bytes([e0, e1]),
        u32::from_be_bytes([e2, e3, e4, e5]),
    )
}

#[cfg(test)]
mod tests {
    use super::{ATTRIBUTES, FEATURES, features, number, partition, text};

    /// Verifies: REQ-BOOT-274. Technique: syntax. Oracle: systemd's
    /// userspace, as read (efi-loader.c:228-300 at v263) -- UCS-2 with its
    /// nought, a `u64` of the two feature bits, volatile attributes.
    #[test]
    fn each_variable_is_written_as_systemd_reads_it() {
        assert_eq!(text("ab"), [b'a', 0, b'b', 0, 0, 0]);
        assert_eq!(number(11), [b'1', 0, b'1', 0, 0, 0]);
        assert_eq!(number(0), [b'0', 0, 0, 0]);
        assert_eq!(FEATURES, 0x201);
        assert_eq!(features(), [0x01, 0x02, 0, 0, 0, 0, 0, 0]);
        assert_eq!(ATTRIBUTES, 6);
    }

    /// Verifies: REQ-BOOT-274. Technique: syntax. Oracle: the ESP's type
    /// GUID as the UEFI specification writes it, `C12A7328-F81F-11D2-
    /// BA4B-00A0C93EC93B`, stored as GPT stores it.
    #[test]
    fn a_partition_s_guid_is_written_in_capitals_its_first_groups_reversed() {
        let stored = [
            0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E,
            0xC9, 0x3B,
        ];
        assert_eq!(partition(stored), "C12A7328-F81F-11D2-BA4B-00A0C93EC93B");
        assert_eq!(partition([0; 16]), "00000000-0000-0000-0000-000000000000");
    }
}

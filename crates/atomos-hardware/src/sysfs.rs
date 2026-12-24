// SPDX-License-Identifier: Apache-2.0

//! What the kernel writes in the files [`crate::inventory`] reads, and the
//! installer where it names a disk as the firmware does, one reader a kind
//! of file, each taking the text and nothing else -- so that
//! each is held to any input by the fuzz target `read_hardware`, as every
//! reader of atomos's is (§7): the kernel's files are the kernel's, but a
//! reader that trusted them would be one no test could break.
//!
//! Each takes exactly what the kernel writes -- the value and a line's end
//! -- and refuses anything else.

/// The size of a memory block, as `block_size_bytes` says it: lowercase
/// hexadecimal without `0x` and without a leading nought, `%lx` in
/// `drivers/base/memory.c`, a line's end after
/// (`Documentation/admin-guide/mm/memory-hotplug.rst`); never nought.
#[must_use]
pub fn block_size(text: &str) -> Option<u64> {
    // No leading nought, and at least one digit: never nought.
    let digits = text.strip_suffix('\n')?;
    (!digits.starts_with('0'))
        .then(|| lowercase_hexadecimal(digits))
        .flatten()
}

/// A switch as sysfs writes one -- a memory block's `online`, a disk's
/// `removable` -- `0` or `1` and a line's end.
#[must_use]
pub fn switch(text: &str) -> Option<bool> {
    match text {
        "0\n" => Some(false),
        "1\n" => Some(true),
        _ => None,
    }
}

/// A decimal count and a line's end, as a disk's `size` in sectors of 512
/// bytes or an interface's `type` is written: no sign, no leading nought.
#[must_use]
pub fn count(text: &str) -> Option<u64> {
    let digits = text.strip_suffix('\n')?;
    let canonical = !digits.is_empty()
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && (digits == "0" || !digits.starts_with('0'));
    canonical.then(|| digits.parse().ok()).flatten()
}

/// An ACPI device's address, `_ADR`, as its `adr` says it: `0x` and eight
/// lowercase hexadecimal digits, sixteen for one above 32 bits
/// (`drivers/acpi/device_sysfs.c`), a line's end after -- a USB port's, the
/// number its host controller gives it, counted from one.
#[must_use]
pub fn acpi_address(text: &str) -> Option<u64> {
    let digits = text.strip_prefix("0x")?.strip_suffix('\n')?;
    let value = (digits.len() == 8 || digits.len() == 16)
        .then(|| lowercase_hexadecimal(digits))
        .flatten()?;
    (digits.len() == 8 || value > u64::from(u32::MAX)).then_some(value)
}

/// A PCI device's class, as its `class` says it: `0x` and six lowercase
/// hexadecimal digits -- class, sub-class and programming interface --
/// and a line's end (`drivers/pci/pci-sysfs.c`): `0x010601` for an AHCI
/// controller of SATA.
#[must_use]
pub fn pci_class(text: &str) -> Option<u32> {
    let digits = text.strip_prefix("0x")?.strip_suffix('\n')?;
    (digits.len() == 6)
        .then(|| lowercase_hexadecimal(digits))
        .flatten()
        .and_then(|class| u32::try_from(class).ok())
}

/// A byte as a USB interface's `bInterfaceNumber` says it: two lowercase
/// hexadecimal digits and a line's end (`drivers/usb/core/sysfs.c`).
#[must_use]
pub fn byte(text: &str) -> Option<u8> {
    let digits = text.strip_suffix('\n')?;
    (digits.len() == 2)
        .then(|| lowercase_hexadecimal(digits))
        .flatten()
        .and_then(|value| u8::try_from(value).ok())
}

/// An `NVMe` namespace's IEEE EUI-64, as its `eui` says it: eight bytes,
/// each two lowercase hexadecimal digits, a space between, a line's end
/// after (`%8ph`, `drivers/nvme/host/sysfs.c`) -- in the order the
/// controller gives them.
#[must_use]
pub fn eui64(text: &str) -> Option<[u8; 8]> {
    let mut eui = [0; 8];
    let mut bytes = text.strip_suffix('\n')?.split(' ');
    for slot in &mut eui {
        *slot = byte(&format!("{}\n", bytes.next()?))?;
    }
    bytes.next().is_none().then_some(eui)
}

/// The product serial number in a SCSI device's Unit Serial Number page,
/// as its `vpd_pg80` holds the page (SPC-5 7.7.18,
/// `drivers/scsi/scsi_sysfs.c`): the page's code, `0x80`, in its second
/// byte, the length of what follows its four bytes of header in the next
/// two, big-endian, and the serial -- ASCII, aligned right among blanks --
/// as all the rest, exactly that long. libata answers the page for a SATA
/// disk with the serial of its IDENTIFY data (`ata_scsiop_inq_80`), which
/// sysfs shows nowhere else.
#[must_use]
pub fn unit_serial_number(page: &[u8]) -> Option<&[u8]> {
    let [_, 0x80, high, low, serial @ ..] = page else {
        return None;
    };
    (serial.len() == usize::from(u16::from_be_bytes([*high, *low]))).then_some(serial)
}

/// The value of `digits`, every one lowercase hexadecimal, at most sixteen.
fn lowercase_hexadecimal(digits: &str) -> Option<u64> {
    (!digits.is_empty()
        && digits
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
    .then(|| u64::from_str_radix(digits, 16).ok())
    .flatten()
}

/// What a device's `uevent` says its type is, `DEVTYPE=<type>` -- a modem's
/// network interface says `wwan` (`drivers/net/usb/usbnet.c`); none where
/// it says none.
#[must_use]
pub fn device_type(uevent: &str) -> Option<&str> {
    uevent
        .lines()
        .find_map(|line| line.strip_prefix("DEVTYPE="))
}

/// Whether Secure Boot is there and enforced, as the firmware says it in
/// the EFI global variables (UEFI 2.10, §3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SecureBoot {
    /// The firmware has no Secure Boot: no `SecureBoot` variable.
    Absent,
    /// In setup mode: no platform key enrolled, so nothing is enforced --
    /// as an installation finds a machine whose keys it enrols.
    SetupMode,
    /// In user mode and not enforced: turned off in the firmware's setup.
    Off,
    /// Enforced.
    On,
}

impl SecureBoot {
    /// Every state, in its order.
    pub const ALL: [Self; 4] = [Self::Absent, Self::SetupMode, Self::Off, Self::On];

    /// The word a record writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::SetupMode => "setup-mode",
            Self::Off => "off",
            Self::On => "on",
        }
    }
}

/// As a person reads it.
impl std::fmt::Display for SecureBoot {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Absent => "not in the firmware",
            Self::SetupMode => "in setup mode, enforcing nothing until keys are enrolled",
            Self::Off => "turned off",
            Self::On => "on",
        })
    }
}

/// The state the variables `SecureBoot` and `SetupMode` say, each as
/// efivarfs reads one -- its four bytes of attributes, then its data, one
/// byte of `0` or `1` -- or none where the firmware defines none. None
/// where either is anything else.
#[must_use]
pub fn secure_boot(secure_boot: Option<&[u8]>, setup_mode: Option<&[u8]>) -> Option<SecureBoot> {
    let flag = |variable: &[u8]| match variable {
        [_, _, _, _, 0] => Some(false),
        [_, _, _, _, 1] => Some(true),
        _ => None,
    };
    let Some(secure_boot) = secure_boot else {
        return setup_mode.is_none().then_some(SecureBoot::Absent);
    };
    let enforced = flag(secure_boot)?;
    let setup = setup_mode.map_or(Some(false), flag)?;
    Some(match (setup, enforced) {
        (true, _) => SecureBoot::SetupMode,
        (false, true) => SecureBoot::On,
        (false, false) => SecureBoot::Off,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        SecureBoot, acpi_address, block_size, byte, count, device_type, eui64, pci_class,
        secure_boot, switch, unit_serial_number,
    };

    #[test]
    fn a_block_size_is_hexadecimal_and_never_nought() {
        assert_eq!(block_size("8000000\n"), Some(128 << 20));
        assert_eq!(block_size("80000000\n"), Some(2 << 30));
        for refused in [
            "0\n",
            "8000000",
            "0x8000000\n",
            "8000000 \n",
            "\n",
            "Z\n",
            "A\n",
            // A leading nought, which `%lx` never writes (found by the fuzz
            // target `read_hardware`).
            "08000000\n",
            "000000007\n",
            "00\n",
        ] {
            assert_eq!(block_size(refused), None, "{refused:?}");
        }
    }

    #[test]
    fn a_switch_is_nought_or_one_and_its_line_s_end() {
        assert_eq!(switch("0\n"), Some(false));
        assert_eq!(switch("1\n"), Some(true));
        for refused in ["1", "2\n", "yes\n", " 1\n", ""] {
            assert_eq!(switch(refused), None, "{refused:?}");
        }
    }

    #[test]
    fn a_count_is_decimal_in_its_one_way() {
        assert_eq!(count("41943040\n"), Some(41_943_040));
        assert_eq!(count("0\n"), Some(0));
        for refused in ["-1\n", "01\n", "1", "\n", "1 \n", "99999999999999999999\n"] {
            assert_eq!(count(refused), None, "{refused:?}");
        }
    }

    #[test]
    fn an_acpi_address_is_hexadecimal_of_eight_digits_or_sixteen() {
        assert_eq!(acpi_address("0x00000007\n"), Some(7));
        assert_eq!(acpi_address("0x00000000\n"), Some(0));
        assert_eq!(acpi_address("0x0000000100000000\n"), Some(1 << 32));
        for refused in [
            "0x7\n",
            "0x00000007",
            "00000007\n",
            "0x0000000A\n",
            "0x0000000000000007\n",
            "0x0000000g\n",
            "0x+0000007\n",
            "",
        ] {
            assert_eq!(acpi_address(refused), None, "{refused:?}");
        }
    }

    #[test]
    fn a_pci_class_is_six_lowercase_hexadecimal_digits() {
        assert_eq!(pci_class("0x010601\n"), Some(0x01_0601));
        for refused in [
            "0x10601\n",
            "0x010601",
            "010601\n",
            "0x01060A\n",
            "0x0106010\n",
        ] {
            assert_eq!(pci_class(refused), None, "{refused:?}");
        }
    }

    #[test]
    fn a_byte_is_two_lowercase_hexadecimal_digits() {
        assert_eq!(byte("00\n"), Some(0));
        assert_eq!(byte("ff\n"), Some(255));
        for refused in ["0\n", "FF\n", "100\n", "00", "+f\n", "\n"] {
            assert_eq!(byte(refused), None, "{refused:?}");
        }
    }

    #[test]
    fn an_eui_64_is_eight_bytes_a_space_between() {
        assert_eq!(
            eui64("00 25 38 ba 41 40 1e 61\n"),
            Some([0x00, 0x25, 0x38, 0xba, 0x41, 0x40, 0x1e, 0x61])
        );
        for refused in [
            "00 25 38 ba 41 40 1e\n",
            "00 25 38 ba 41 40 1e 61 00\n",
            "00 25 38 ba 41 40 1e 61",
            "00-25-38-ba-41-40-1e-61\n",
            "00 25 38 BA 41 40 1e 61\n",
            "00  25 38 ba 41 40 1e 61\n",
            "",
        ] {
            assert_eq!(eui64(refused), None, "{refused:?}");
        }
    }

    #[test]
    fn a_unit_serial_number_is_the_page_s_rest_exactly_as_long_as_its_header_says() {
        // Partition over SPC-5 7.7.18's page: libata's for a SATA disk (its
        // IDENTIFY serial, twenty bytes among blanks), an empty serial, and
        // pages refused -- another page's code, a length longer or shorter
        // than what follows, a header cut short.
        let libata = b"\x00\x80\x00\x14    1904E1E50870    ";
        assert_eq!(
            unit_serial_number(libata),
            Some(&b"    1904E1E50870    "[..])
        );
        assert_eq!(unit_serial_number(b"\x00\x80\x00\x00"), Some(&b""[..]));
        for refused in [
            &b"\x00\x83\x00\x04S123"[..],
            b"\x00\x80\x00\x05S123",
            b"\x00\x80\x00\x03S123",
            b"\x00\x80\x00",
            b"",
        ] {
            assert_eq!(unit_serial_number(refused), None, "{refused:?}");
        }
    }

    #[test]
    fn a_device_s_type_is_its_uevent_s() {
        assert_eq!(
            device_type("DRIVER=cdc_ether\nINTERFACE=wwan0\nDEVTYPE=wwan\n"),
            Some("wwan")
        );
        assert_eq!(device_type("INTERFACE=eth0\nIFINDEX=2\n"), None);
    }

    #[test]
    fn secure_boot_is_read_from_both_variables() {
        let on: &[u8] = b"\x06\0\0\0\x01";
        let off: &[u8] = b"\x06\0\0\0\0";
        assert_eq!(secure_boot(None, None), Some(SecureBoot::Absent));
        assert_eq!(secure_boot(Some(on), Some(off)), Some(SecureBoot::On));
        assert_eq!(secure_boot(Some(on), None), Some(SecureBoot::On));
        assert_eq!(secure_boot(Some(off), Some(off)), Some(SecureBoot::Off));
        assert_eq!(
            secure_boot(Some(off), Some(on)),
            Some(SecureBoot::SetupMode)
        );
        assert_eq!(secure_boot(Some(on), Some(on)), Some(SecureBoot::SetupMode));
        // A variable of other data, or a mode without Secure Boot.
        assert_eq!(secure_boot(Some(b"\x06\0\0\0\x02"), None), None);
        assert_eq!(secure_boot(Some(b"\x06\0\0\0\x01\x00"), None), None);
        assert_eq!(secure_boot(Some(on), Some(b"")), None);
        assert_eq!(secure_boot(None, Some(off)), None);
    }

    #[test]
    fn every_state_has_its_word_and_its_sentence() {
        let words: Vec<&str> = SecureBoot::ALL.iter().map(|state| state.word()).collect();
        assert_eq!(words, ["absent", "setup-mode", "off", "on"]);
        let said: Vec<String> = SecureBoot::ALL.iter().map(ToString::to_string).collect();
        assert_eq!(
            said,
            [
                "not in the firmware",
                "in setup mode, enforcing nothing until keys are enrolled",
                "turned off",
                "on"
            ]
        );
        let mut sorted = SecureBoot::ALL;
        sorted.sort();
        assert_eq!(sorted, SecureBoot::ALL);
    }
}

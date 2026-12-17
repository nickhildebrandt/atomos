// SPDX-License-Identifier: Apache-2.0

//! What the kernel writes in the files [`crate::inventory`] reads, one
//! reader a kind of file, each taking the text and nothing else -- so that
//! each is held to any input by the fuzz target `read_hardware`, as every
//! reader of atomos's is (§7): the kernel's files are the kernel's, but a
//! reader that trusted them would be one no test could break.
//!
//! Each takes exactly what the kernel writes -- the value and a line's end
//! -- and refuses anything else.

/// The size of a memory block, as `block_size_bytes` says it: hexadecimal
/// without `0x`, a line's end after (`Documentation/admin-guide/mm/memory-hotplug.rst`);
/// never nought.
#[must_use]
pub fn block_size(text: &str) -> Option<u64> {
    let digits = text.strip_suffix('\n')?;
    let canonical = !digits.is_empty()
        && digits
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    canonical
        .then(|| u64::from_str_radix(digits, 16).ok())
        .flatten()
        .filter(|size| *size > 0)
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
    use super::{SecureBoot, block_size, count, device_type, secure_boot, switch};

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

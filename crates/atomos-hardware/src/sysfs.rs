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

/// One line of text as the kernel writes a value of a word or a sentence
/// -- a flaw's state in `/sys/devices/system/cpu/vulnerabilities`, `%s\n`
/// -- without its end: printable ASCII and spaces, not empty, one line's
/// end after.
#[must_use]
pub fn line(text: &str) -> Option<&str> {
    let said = text.strip_suffix('\n')?;
    let printable = !said.is_empty()
        && said
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' ');
    printable.then_some(said)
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

/// A PCI function's sixteen-bit identifier, as its `vendor`, `device`,
/// `subsystem_vendor` and `subsystem_device` say it: `0x` and four
/// lowercase hexadecimal digits, a line's end after (`0x%04x\n`,
/// `drivers/pci/pci-sysfs.c`).
#[must_use]
pub fn pci_word(text: &str) -> Option<u16> {
    let digits = text.strip_prefix("0x")?;
    usb_word(digits)
}

/// A PCI function's revision, as its `revision` says it: `0x` and two
/// lowercase hexadecimal digits, a line's end after (`0x%02x\n`).
#[must_use]
pub fn pci_byte(text: &str) -> Option<u8> {
    byte(text.strip_prefix("0x")?)
}

/// A USB device's sixteen-bit field, as its `idVendor`, `idProduct` and
/// `bcdDevice` say it: four lowercase hexadecimal digits and a line's end
/// (`%04x\n`, `drivers/usb/core/sysfs.c`).
#[must_use]
pub fn usb_word(text: &str) -> Option<u16> {
    let digits = text.strip_suffix('\n')?;
    (digits.len() == 4)
        .then(|| lowercase_hexadecimal(digits))
        .flatten()
        .and_then(|value| u16::try_from(value).ok())
}

/// A processor's microcode revision, as its `microcode/version` says it:
/// `0x`, lowercase hexadecimal without a leading nought, a line's end
/// (`0x%x\n`, `arch/x86/kernel/cpu/microcode/core.c`).
#[must_use]
pub fn microcode(text: &str) -> Option<u32> {
    let digits = text.strip_prefix("0x")?.strip_suffix('\n')?;
    (digits == "0" || !digits.starts_with('0'))
        .then(|| lowercase_hexadecimal(digits))
        .flatten()
        .and_then(|value| u32::try_from(value).ok())
}

/// A GUID as the kernel writes one with `%pUl` -- an ESRT entry's
/// `fw_class` (`drivers/firmware/efi/esrt.c`): five groups of eight, four,
/// four, four and twelve lowercase hexadecimal digits, a hyphen between,
/// a line's end after; the thirty-six characters without it.
#[must_use]
pub fn guid(text: &str) -> Option<&str> {
    let guid = text.strip_suffix('\n')?;
    let groups: Vec<&str> = guid.split('-').collect();
    let shaped = groups.iter().map(|group| group.len()).eq([8, 4, 4, 4, 12])
        && groups
            .iter()
            .all(|group| lowercase_hexadecimal(group).is_some());
    shaped.then_some(guid)
}

/// The unit serial number a SCSI disk's `vpd_pg80` holds: the page of vital
/// product data 0x80 as the disk answered it -- the peripheral's byte, the
/// page's code 0x80, its length in two bytes, most significant first, and
/// that many bytes of the serial (SPC-5, 7.7.18) -- which libata answers
/// for a SATA disk with the serial of its IDENTIFY DEVICE data. None where
/// the page is not that.
#[must_use]
pub fn unit_serial(page: &[u8]) -> Option<&[u8]> {
    let [_, 0x80, high, low, serial @ ..] = page else {
        return None;
    };
    (serial.len() == usize::from(u16::from_be_bytes([*high, *low]))).then_some(serial)
}

/// A device's state of runtime power management, as its
/// `power/runtime_status` says it (`drivers/base/power/sysfs.c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeStatus {
    /// Awake: `active`.
    Active,
    /// Asleep: `suspended`.
    Suspended,
    /// Going to sleep: `suspending`.
    Suspending,
    /// Waking: `resuming`.
    Resuming,
    /// Its last change failed: `error`.
    Error,
    /// Its runtime power management is off, so it is awake:
    /// `unsupported`.
    Unsupported,
}

impl RuntimeStatus {
    /// Whether it sleeps, or goes to sleep: a register read would wake it.
    #[must_use]
    pub const fn is_asleep(self) -> bool {
        matches!(self, Self::Suspended | Self::Suspending)
    }
}

/// A device's runtime power state, as `power/runtime_status` writes it:
/// one of its six words and a line's end.
#[must_use]
pub fn runtime_status(text: &str) -> Option<RuntimeStatus> {
    match text {
        "active\n" => Some(RuntimeStatus::Active),
        "suspended\n" => Some(RuntimeStatus::Suspended),
        "suspending\n" => Some(RuntimeStatus::Suspending),
        "resuming\n" => Some(RuntimeStatus::Resuming),
        "error\n" => Some(RuntimeStatus::Error),
        "unsupported\n" => Some(RuntimeStatus::Unsupported),
        _ => None,
    }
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

/// A sector's size as a disk's `queue/logical_block_size` and
/// `queue/physical_block_size` say it: a decimal count and a line's end, a
/// power of two of 512 bytes or more (`queue_logical_block_size_show`,
/// block/blk-sysfs.c; `blk_validate_block_size`).
#[must_use]
pub fn sector_size(text: &str) -> Option<u32> {
    count(text)
        .and_then(|bytes| u32::try_from(bytes).ok())
        .filter(|bytes| bytes.is_power_of_two() && *bytes >= 512)
}

/// A disk's write cache as its `queue/write_cache` says it: `write back`
/// or `write through` and a line's end (`queue_wc_show`, block/blk-sysfs.c).
#[must_use]
pub fn write_cache(text: &str) -> Option<crate::disk::WriteCache> {
    match text {
        "write back\n" => Some(crate::disk::WriteCache::WriteBack),
        "write through\n" => Some(crate::disk::WriteCache::WriteThrough),
        _ => None,
    }
}

/// Whether a disk is a zoned device the kernel uses as one, as its
/// `queue/zoned` says it: `host-managed` or `none` and a line's end -- the
/// only two words `queue_zoned_show` writes in Linux 6.12 and 7.3, which
/// use a host-aware disk as a regular one.
#[must_use]
pub fn zoned(text: &str) -> Option<bool> {
    match text {
        "host-managed\n" => Some(true),
        "none\n" => Some(false),
        _ => None,
    }
}

/// The zone model a SCSI disk declares, as its `zoned_cap` says it
/// (`zoned_cap_show`, drivers/scsi/sd.c): from its Block Device
/// Characteristics page, which libata answers from IDENTIFY word 69.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZoneCapability {
    /// `host-managed`: a ZBC device.
    HostManaged,
    /// `host-aware`.
    HostAware,
    /// `drive-managed`.
    DriveManaged,
    /// `none`: it declares none, which a drive-managed disk may also say.
    None,
}

impl ZoneCapability {
    /// Every one, in its order.
    pub const ALL: [Self; 4] = [
        Self::HostManaged,
        Self::HostAware,
        Self::DriveManaged,
        Self::None,
    ];

    /// The word the kernel writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::HostManaged => "host-managed",
            Self::HostAware => "host-aware",
            Self::DriveManaged => "drive-managed",
            Self::None => "none",
        }
    }
}

/// A SCSI disk's declared zone model, as its `zoned_cap` says it: the
/// word and a line's end.
#[must_use]
pub fn zone_capability(text: &str) -> Option<ZoneCapability> {
    let word = text.strip_suffix('\n')?;
    ZoneCapability::ALL
        .into_iter()
        .find(|capability| capability.word() == word)
}

/// Whether a SCSI device is a logical volume of its RAID controller, as its
/// `raid_level` says it: `N/A` for a disk the controller passes through, a
/// RAID level for a volume -- `RAID 5` of hpsa's `raid_level_show`,
/// `RAID-5` of smartpqi's `pqi_raid_level_show`, `RAID UNKNOWN` -- and a
/// line's end: `RAID`, a space or a hyphen, and the level, printable and
/// with no space.
#[must_use]
pub fn raid_level(text: &str) -> Option<bool> {
    let level = text.strip_suffix('\n')?;
    if level == "N/A" {
        return Some(false);
    }
    level
        .strip_prefix("RAID ")
        .or_else(|| level.strip_prefix("RAID-"))
        .is_some_and(|level| !level.is_empty() && level.bytes().all(|byte| byte.is_ascii_graphic()))
        .then_some(true)
}

/// A SCSI device's address as the kernel names its directory,
/// `<host>:<channel>:<target>:<lun>`, each decimal without a leading
/// nought (`scsi_sysfs_device_initialize`: `"%d:%d:%d:%llu"`).
#[must_use]
pub fn scsi_address(name: &str) -> Option<(u32, u32, u32, u64)> {
    let mut parts = name.split(':');
    let mut next = || {
        let part = parts.next()?;
        (!part.is_empty()
            && part.bytes().all(|byte| byte.is_ascii_digit())
            && (part == "0" || !part.starts_with('0')))
        .then_some(part)
    };
    let host = next()?.parse().ok()?;
    let channel = next()?.parse().ok()?;
    let target = next()?.parse().ok()?;
    let lun = next()?.parse().ok()?;
    parts
        .next()
        .is_none()
        .then_some((host, channel, target, lun))
}

/// The IDENTIFY DEVICE data of an ATA device, as libata shows it in the
/// device's `id` (`show_ata_dev_id`, drivers/ata/libata-transport.c): its
/// 256 words, each four lowercase hexadecimal digits, eight to a line, a
/// space between and a line's end after each eighth.
#[must_use]
pub fn ata_identify(text: &str) -> Option<[u16; 256]> {
    let mut words = [0; 256];
    let bytes = text.as_bytes();
    if bytes.len() != 256 * 5 {
        return None;
    }
    for (at, word) in words.iter_mut().enumerate() {
        let written = &bytes[at * 5..at * 5 + 5];
        let end = if (at + 1) % 8 == 0 { b'\n' } else { b' ' };
        let digits = std::str::from_utf8(&written[..4]).ok()?;
        if written[4] != end {
            return None;
        }
        *word = u16::try_from(lowercase_hexadecimal(digits)?).ok()?;
    }
    Some(words)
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

/// What the kernel says of the processor it booted on in the CPU modalias,
/// `/sys/devices/system/cpu/modalias` -- the features it uses, after it
/// cleared those the firmware or its own settings left off.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CpuModalias {
    /// The kernel's number for the vendor (`X86_VENDOR_*`: Intel 0, AMD 2).
    pub vendor: u16,
    /// The family, as the kernel computes it.
    pub family: u16,
    /// The model, as the kernel computes it.
    pub model: u16,
    /// Each feature the boot processor has (`boot_cpu_has`), by the
    /// kernel's number for it (`X86_FEATURE_*`: a word of 32, the bit in
    /// it), each once and in their order.
    pub features: std::collections::BTreeSet<u16>,
}

/// The CPU modalias as the kernel writes it (`print_cpu_modalias`,
/// `drivers/base/cpu.c`, Linux 7.3.10, lines 359-380; the format x86's
/// `CPU_FEATURE_TYPEFMT`, `arch/x86/include/asm/cpufeature.h`:136):
/// `cpu:type:x86,ven<4>fam<4>mod<4>:feature:`, then `,<4>` for every
/// feature it has, in ascending order, and a line's end -- each `<4>` four
/// uppercase hexadecimal digits (`%04X`). None for anything else, a feature
/// twice or out of order among it.
#[must_use]
pub fn cpu_modalias(text: &str) -> Option<CpuModalias> {
    let rest = text.strip_suffix('\n')?.strip_prefix("cpu:type:x86,ven")?;
    let word = |digits: &str| {
        let upper = digits.len() == 4
            && digits
                .bytes()
                .all(|digit| digit.is_ascii_digit() || (b'A'..=b'F').contains(&digit));
        upper
            .then(|| u16::from_str_radix(digits, 16).ok())
            .flatten()
    };
    let vendor = word(rest.get(..4)?)?;
    let rest = rest.get(4..)?.strip_prefix("fam")?;
    let family = word(rest.get(..4)?)?;
    let rest = rest.get(4..)?.strip_prefix("mod")?;
    let model = word(rest.get(..4)?)?;
    let listed = rest.get(4..)?.strip_prefix(":feature:")?;
    let mut features = std::collections::BTreeSet::new();
    if !listed.is_empty() {
        for feature in listed.strip_prefix(',')?.split(',') {
            let number = word(feature)?;
            if features.last().is_some_and(|last| *last >= number) {
                return None;
            }
            features.insert(number);
        }
    }
    Some(CpuModalias {
        vendor,
        family,
        model,
        features,
    })
}

/// Whether Secure Boot is there and enforced, as the firmware says it in
/// the EFI global variables (UEFI 2.11, §3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SecureBoot {
    /// The firmware has no Secure Boot: no `SecureBoot` variable.
    Absent,
    /// In setup mode: no platform key enrolled, so nothing is enforced --
    /// as an installation finds a machine whose keys it enrols.
    SetupMode,
    /// In user mode and not enforced: turned off in the firmware settings.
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

/// The state the variables `SecureBoot` and `SetupMode` say, each a
/// switch -- its data one byte of `0` or `1` -- or none where the firmware
/// defines none. None where either is anything else.
#[must_use]
pub fn secure_boot(
    secure_boot: Option<&atomos_uefi_variables::Value>,
    setup_mode: Option<&atomos_uefi_variables::Value>,
) -> Option<SecureBoot> {
    let Some(secure_boot) = secure_boot else {
        return setup_mode.is_none().then_some(SecureBoot::Absent);
    };
    let enforced = secure_boot.switch()?;
    let setup = setup_mode.map_or(Some(false), atomos_uefi_variables::Value::switch)?;
    Some(match (setup, enforced) {
        (true, _) => SecureBoot::SetupMode,
        (false, true) => SecureBoot::On,
        (false, false) => SecureBoot::Off,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use std::fmt::Write as _;

    use atomos_uefi_variables::{Attributes, Value};

    use super::{
        CpuModalias, RuntimeStatus, SecureBoot, ZoneCapability, acpi_address, ata_identify,
        block_size, byte, count, cpu_modalias, device_type, eui64, guid, line, microcode, pci_byte,
        pci_class, pci_word, raid_level, runtime_status, scsi_address, sector_size, secure_boot,
        switch, unit_serial, usb_word, write_cache, zone_capability, zoned,
    };
    use crate::disk::WriteCache;

    /// IDENTIFY DEVICE data `words` as libata shows them in an ATA device's
    /// `id`: four hexadecimal digits a word, eight words to a line
    /// (`show_ata_dev_id`, `"%04x%c"`).
    pub(crate) fn id_file(words: &[u16; 256]) -> String {
        words
            .iter()
            .enumerate()
            .fold(String::new(), |mut file, (at, word)| {
                let _ = write!(
                    file,
                    "{word:04x}{}",
                    if (at + 1) % 8 == 0 { '\n' } else { ' ' }
                );
                file
            })
    }

    /// Requirement: M7.83 -- a device's runtime power state is read in
    /// the kernel's six words, and only a device asleep or falling asleep
    /// is one a read would wake. Technique: every word, and equivalence
    /// classes of what the kernel never writes. Oracle:
    /// `runtime_status_show` in `drivers/base/power/sysfs.c`.
    #[test]
    fn a_runtime_status_is_one_of_six_words_and_two_of_them_sleep() {
        let read: Vec<(Option<RuntimeStatus>, bool)> = [
            "active\n",
            "suspended\n",
            "suspending\n",
            "resuming\n",
            "error\n",
            "unsupported\n",
        ]
        .iter()
        .map(|said| {
            let status = runtime_status(said);
            (status, status.is_some_and(RuntimeStatus::is_asleep))
        })
        .collect();
        assert_eq!(
            read,
            [
                (Some(RuntimeStatus::Active), false),
                (Some(RuntimeStatus::Suspended), true),
                (Some(RuntimeStatus::Suspending), true),
                (Some(RuntimeStatus::Resuming), false),
                (Some(RuntimeStatus::Error), false),
                (Some(RuntimeStatus::Unsupported), false),
            ]
        );
        for refused in ["active", "Active\n", "asleep\n", " active\n", ""] {
            assert_eq!(runtime_status(refused), None, "{refused:?}");
        }
    }

    /// Requirement: D-20261224-0220 -- a flaw's line read as the kernel
    /// writes it, anything else refused. Technique: boundary values (empty,
    /// no end, two lines, a byte past ASCII). Oracle: the kernel's
    /// `cpu_show_common`, `sysfs_emit(buf, "%s\n", ...)`.
    #[test]
    fn a_line_is_printable_text_and_one_end() {
        assert_eq!(line("Not affected\n"), Some("Not affected"));
        assert_eq!(
            line("Vulnerable: Safe RET, no microcode\n"),
            Some("Vulnerable: Safe RET, no microcode")
        );
        for refused in [
            "",
            "\n",
            "Vulnerable",
            "a\nb\n",
            "Vulnerable\n\n",
            "\u{e4}\n",
            "a\tb\n",
        ] {
            assert_eq!(line(refused), None, "{refused:?}");
        }
    }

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

    /// Requirement: M17.3 -- each identifier of a PCI function and a USB
    /// device is read as the kernel writes it. Technique: boundary values
    /// (the widths, the least and greatest values) and equivalence classes
    /// of what the kernel never writes. Oracle: the format strings of
    /// `drivers/pci/pci-sysfs.c` and `drivers/usb/core/sysfs.c`.
    #[test]
    fn identifiers_of_pci_and_usb_are_read_in_the_kernel_s_widths() {
        assert_eq!(pci_word("0x8086\n"), Some(0x8086));
        assert_eq!(pci_word("0x0000\n"), Some(0));
        assert_eq!(pci_word("0xffff\n"), Some(0xffff));
        assert_eq!(pci_byte("0x01\n"), Some(1));
        assert_eq!(usb_word("1d6b\n"), Some(0x1d6b));
        for refused in ["8086\n", "0x808\n", "0x80860\n", "0x8086", "0x80A6\n"] {
            assert_eq!(pci_word(refused), None, "{refused:?}");
        }
        for refused in ["0x1\n", "01\n", "0x001\n"] {
            assert_eq!(pci_byte(refused), None, "{refused:?}");
        }
        for refused in ["0x1d6b\n", "1d6\n", "1D6B\n", "1d6b"] {
            assert_eq!(usb_word(refused), None, "{refused:?}");
        }
    }

    /// Requirement: M17.3 -- a microcode revision and an ESRT entry's class
    /// are read as the kernel writes them. Technique: boundary values and
    /// equivalence classes. Oracle: `0x%x\n` and `%pUl\n` (printk-formats).
    #[test]
    fn a_microcode_revision_and_a_guid_are_read_as_the_kernel_prints_them() {
        assert_eq!(microcode("0x4129\n"), Some(0x4129));
        assert_eq!(microcode("0x0\n"), Some(0));
        assert_eq!(microcode("0xffffffff\n"), Some(u32::MAX));
        for refused in ["0x04129\n", "4129\n", "0x4129", "0x100000000\n", "0xG\n"] {
            assert_eq!(microcode(refused), None, "{refused:?}");
        }
        let class = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
        assert_eq!(guid(&format!("{class}\n")), Some(class));
        for refused in [
            class,
            "8BE4DF61-93CA-11D2-AA0D-00E098032B8C\n",
            "8be4df6193ca11d2aa0d00e098032b8c\n",
            "8be4df61-93ca-11d2-aa0d-00e098032b8\n",
            "8be4df61-93ca-11d2-aa0d-00e098032b8c-\n",
        ] {
            assert_eq!(guid(refused), None, "{refused:?}");
        }
    }

    /// Requirement: M17.3 -- a SATA or SCSI disk's serial is read from its
    /// page 0x80. Technique: boundary values of the page's length.
    /// Oracle: SPC-5 7.7.18, and libata's `ata_scsiop_inq_80`.
    #[test]
    fn a_unit_serial_is_the_page_s_bytes_as_long_as_it_says() {
        assert_eq!(
            unit_serial(b"\x00\x80\x00\x14     WD-WCC4N1234567"),
            Some(&b"     WD-WCC4N1234567"[..])
        );
        assert_eq!(unit_serial(b"\x00\x80\x00\x00"), Some(&b""[..]));
        for refused in [
            &b"\x00\x83\x00\x01x"[..],
            b"\x00\x80\x00\x02x",
            b"\x00\x80\x00\x00x",
            b"\x00\x80\x00",
            b"",
        ] {
            assert_eq!(unit_serial(refused), None, "{refused:?}");
        }
    }

    /// Verifies: REQ-STORAGE-342. Technique: partition, boundary. Oracle: specification.
    ///
    /// A disk's queue read as the block layer writes it: the least sector,
    /// a power of two and one off it, and what the kernel never writes, by
    /// block/blk-sysfs.c of 6.12 and 7.3 (`queue_wc_show`,
    /// `queue_zoned_show`) and `blk_validate_block_size`.
    #[test]
    fn a_disk_s_queue_is_read_in_the_block_layer_s_words() {
        assert_eq!(sector_size("512\n"), Some(512));
        assert_eq!(sector_size("4096\n"), Some(4096));
        assert_eq!(sector_size("65536\n"), Some(65536));
        for refused in ["256\n", "513\n", "0\n", "4096", "04096\n", "4294967296\n"] {
            assert_eq!(sector_size(refused), None, "{refused:?}");
        }
        assert_eq!(write_cache("write back\n"), Some(WriteCache::WriteBack));
        assert_eq!(
            write_cache("write through\n"),
            Some(WriteCache::WriteThrough)
        );
        for refused in ["write back", "write-back\n", "none\n", "Write back\n"] {
            assert_eq!(write_cache(refused), None, "{refused:?}");
        }
        assert_eq!(zoned("host-managed\n"), Some(true));
        assert_eq!(zoned("none\n"), Some(false));
        // host-aware: what the ABI's text still names and the code of 6.10
        // and later never writes.
        for refused in ["host-aware\n", "none", "drive-managed\n"] {
            assert_eq!(zoned(refused), None, "{refused:?}");
        }
    }

    /// Verifies: REQ-STORAGE-343, REQ-STORAGE-345. Technique: partition. Oracle: specification.
    ///
    /// A SCSI disk's declared zone model, its RAID level and its address
    /// read as the SCSI layer writes them, each word and the forms the
    /// kernel never writes, by drivers/scsi/sd.c `zoned_cap_show`, hpsa's
    /// `raid_level_show`, smartpqi's `pqi_raid_level_show`, `scsi_sysfs.c`'s
    /// `"%d:%d:%d:%llu"`.
    #[test]
    fn a_scsi_disk_s_zones_raid_level_and_address_are_read_as_written() {
        for capability in ZoneCapability::ALL {
            assert_eq!(
                zone_capability(&format!("{}\n", capability.word())),
                Some(capability)
            );
        }
        for refused in ["drive-managed", "Drive-managed\n", "\n"] {
            assert_eq!(zone_capability(refused), None, "{refused:?}");
        }
        assert_eq!(raid_level("N/A\n"), Some(false));
        for volume in ["RAID 5\n", "RAID 1(+0)\n", "RAID-6\n", "RAID UNKNOWN\n"] {
            assert_eq!(raid_level(volume), Some(true), "{volume:?}");
        }
        for refused in [
            "N/A",
            "five\n",
            "RAID\t5\n",
            "RAID\n",
            "RAID \n",
            "RAID5\n",
            "RAID 5 6\n",
            "\n",
        ] {
            assert_eq!(raid_level(refused), None, "{refused:?}");
        }
        assert_eq!(scsi_address("0:0:0:0"), Some((0, 0, 0, 0)));
        assert_eq!(
            scsi_address("12:2:31:281474976710655"),
            Some((12, 2, 31, 281_474_976_710_655))
        );
        // The installer's: a logical unit past sixteen bits is read, for
        // the caller to refuse by what it can name.
        assert_eq!(scsi_address("6:0:0:65536"), Some((6, 0, 0, 65_536)));
        for refused in [
            "6:0:x:0",
            "6:0:0:+3",
            "0:0:0",
            "0:0:0:0:0",
            "00:0:0:0",
            "0:0:0:+1",
            "+1:0:0:0",
            "0:+0:0:0",
            "0::0:0",
            "0:0:0:",
            "a:0:0:0",
            "target0:0:0",
        ] {
            assert_eq!(scsi_address(refused), None, "{refused:?}");
        }
    }

    /// Verifies: REQ-STORAGE-344. Technique: partition, boundary. Oracle: specification.
    ///
    /// An ATA disk's IDENTIFY read as libata shows it: its shape (256
    /// words, eight to a line) and what it never writes, by
    /// drivers/ata/libata-transport.c `show_ata_dev_id` (`"%04x%c"`).
    #[test]
    fn an_ata_disk_s_identify_is_its_256_words_eight_to_a_line() {
        let mut words = [0u16; 256];
        words[0] = 0x0040;
        words[206] = 0x003d;
        words[255] = 0xffff;
        assert_eq!(ata_identify(&id_file(&words)), Some(words));
        let good = id_file(&words);
        for refused in [
            good.replacen('\n', " ", 1),
            good.replacen(' ', "\n", 1),
            good.to_uppercase(),
            good[..good.len() - 1].to_owned(),
            format!("{good}0000\n"),
            good.replacen("0040", "004g", 1),
            String::new(),
        ] {
            assert_eq!(ata_identify(&refused), None, "{refused:?}");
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
        let value = |data: &[u8]| {
            Value::new(
                Attributes::BOOTSERVICE_ACCESS | Attributes::RUNTIME_ACCESS,
                data.to_vec(),
            )
        };
        let (on, off) = (&value(&[1]), &value(&[0]));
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
        assert_eq!(secure_boot(Some(&value(&[2])), None), None);
        assert_eq!(secure_boot(Some(&value(&[1, 0])), None), None);
        assert_eq!(secure_boot(Some(on), Some(&value(&[]))), None);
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

    /// Verifies: M4.202. Technique: partition. Oracle: specification.
    ///
    /// M4.202 -- the kernel's word on the processor's features is read as the kernel writes it.
    /// Inputs: the line atomos-build11 wrote (an AMD EPYC 9V45 under Hyper-V, 2026-12-31), cut
    /// short, and equivalence classes of what the kernel never writes. Decided by:
    /// `print_cpu_modalias`, `drivers/base/cpu.c` of Linux 7.3.10.
    #[test]
    fn the_cpu_modalias_is_read_as_the_kernel_writes_it() {
        let azure = "cpu:type:x86,ven0002fam001Amod0002:feature:,0000,0080,009F,020D,0260\n";
        assert_eq!(
            cpu_modalias(azure),
            Some(CpuModalias {
                vendor: 2,
                family: 0x1a,
                model: 2,
                features: [0, 0x80, 0x9f, 0x20d, 0x260].into(),
            })
        );
        // A processor of no feature at all.
        assert_eq!(
            cpu_modalias("cpu:type:x86,ven0000fam0006mod00B7:feature:\n").map(|said| (
                said.vendor,
                said.family,
                said.model,
                said.features.len()
            )),
            Some((0, 6, 0xb7, 0))
        );
        for never in [
            // No line's end, lowercase digits, three digits, five.
            azure.trim_end(),
            "cpu:type:x86,ven0002fam001amod0002:feature:,0000\n",
            "cpu:type:x86,ven0002fam001Amod0002:feature:,000\n",
            "cpu:type:x86,ven0002fam001Amod0002:feature:,00000\n",
            // A feature twice, out of order, no comma before the first, a
            // comma after the last.
            "cpu:type:x86,ven0002fam001Amod0002:feature:,0080,0080\n",
            "cpu:type:x86,ven0002fam001Amod0002:feature:,0080,0000\n",
            "cpu:type:x86,ven0002fam001Amod0002:feature:0080\n",
            "cpu:type:x86,ven0002fam001Amod0002:feature:,0080,\n",
            // Another architecture's, and the fields cut short.
            "cpu:type:aarch64:feature:,0000\n",
            "cpu:type:x86,ven0002fam001Amod02:feature:\n",
            "cpu:type:x86,ven0002fam001A\n",
            "cpu:type:x86,ven0002\n",
            "cpu:type:x86,ven",
            "",
        ] {
            assert_eq!(cpu_modalias(never), None, "{never:?}");
        }
    }
}

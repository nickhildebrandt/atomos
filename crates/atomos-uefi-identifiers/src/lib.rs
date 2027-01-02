// SPDX-License-Identifier: Apache-2.0

//! A UEFI variable's identity -- its name and its vendor's GUID (UEFI 2.10
//! section 8.2) -- and the variables atomos reads and writes, each named
//! here once: for efivarfs, through `atomos-uefi-variables`, and for
//! atomos's own stub, which sets the Boot Loader Interface's variables
//! through the firmware before any kernel runs, where no standard library
//! is (CONTRIBUTING.md §2, "Crates without the standard library").
//!
//! ```
//! use atomos_uefi_identifiers::{Variable, Vendor};
//!
//! // The partition the stub was started from, as systemd reads it.
//! let variable = Variable::LOADER_DEVICE_PART_UUID;
//! assert_eq!(variable.name().as_str(), "LoaderDevicePartUUID");
//! assert_eq!(variable.vendor(), Vendor::BOOT_LOADER_INTERFACE);
//! assert_eq!(
//!     variable.file_name(),
//!     "LoaderDevicePartUUID-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
//! );
//! ```

#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::borrow::{Cow, ToOwned};
use alloc::format;
use alloc::string::String;

/// The vendor's GUID a variable's name is unique under (`VendorGuid`), as
/// efivarfs writes it after the name: lowercase, in the five groups of RFC
/// 9562. Only the vendors named here are asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Vendor(&'static str);

impl Vendor {
    /// `EFI_GLOBAL_VARIABLE`: the variables UEFI itself defines (UEFI 2.10
    /// section 3.3) -- the boot manager's and Secure Boot's.
    pub const GLOBAL: Self = Self("8be4df61-93ca-11d2-aa0d-00e098032b8c");

    /// `EFI_IMAGE_SECURITY_DATABASE_GUID`: the signature databases (UEFI
    /// 2.10 section 32.6.1).
    pub const IMAGE_SECURITY_DATABASE: Self = Self("d719b2cb-3d3a-4596-a3bc-dad00e67656f");

    /// systemd's Boot Loader Interface: the variables systemd-boot and
    /// systemd-stub set and read.
    pub const BOOT_LOADER_INTERFACE: Self = Self("4a67b082-0a4c-41cf-b6c7-440b29bb8c4f");

    /// Linux's `LINUX_EFI_CRASH_GUID`: the dumps the kernel's pstore leaves
    /// in the firmware's variables, `dump-type0-...`, every one of which
    /// the kernel knows.
    pub const LINUX_CRASH: Self = Self("cfc8fc79-be2e-4ddc-97f0-9f98bfe298a0");

    /// `MEMORY_ONLY_RESET_CONTROL_GUID`: the TCG's Memory Overwrite Request
    /// (PC Client Platform Reset Attack Mitigation 1.2, section 4.1.1).
    pub const MEMORY_ONLY_RESET_CONTROL: Self = Self("e20939be-32d4-41be-a150-897f85d49829");

    /// `MEMORY_OVERWRITE_REQUEST_CONTROL_LOCK_GUID`: the request's lock
    /// (section 4.2.1).
    pub const MEMORY_OVERWRITE_REQUEST_CONTROL_LOCK: Self =
        Self("bb983ccf-151d-40e1-a07b-4a17be168292");

    /// The GUID, as efivarfs writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        self.0
    }
}

/// The variables of [`Vendor::GLOBAL`] the kernel knows by their whole name
/// (`variable_validate` in Linux 6.12's `fs/efivarfs/vars.c`).
const KNOWN: [&str; 13] = [
    "BootNext",
    "BootOrder",
    "DriverOrder",
    "ConIn",
    "ConInDev",
    "ConOut",
    "ConOutDev",
    "ErrOut",
    "ErrOutDev",
    "Lang",
    "OsIndications",
    "PlatformLang",
    "Timeout",
];

/// The prefixes of the variables of [`Vendor::GLOBAL`] the kernel knows by
/// their beginning, `Boot*` and `Driver*`.
const KNOWN_PREFIXES: [&str; 2] = ["Boot", "Driver"];

/// The length of a GUID's text, which efivarfs writes after a variable's
/// name and a dash.
const GUID: usize = 36;

/// Whether the variable whose efivarfs file is named `file` is one the
/// kernel knows (`variable_validate`), which it makes without the
/// immutable flag; every other variable it makes immutable
/// (`efivarfs_create`).
#[must_use]
pub fn known(file: &str) -> bool {
    let Some((name, vendor)) = file
        .len()
        .checked_sub(GUID + 1)
        .and_then(|at| file.split_at_checked(at))
    else {
        return false;
    };
    let vendor = vendor.strip_prefix('-');
    vendor == Some(Vendor::LINUX_CRASH.word())
        || (vendor == Some(Vendor::GLOBAL.word())
            && (KNOWN.contains(&name)
                || KNOWN_PREFIXES.iter().any(|prefix| name.starts_with(prefix))))
}

/// The longest name efivarfs takes: its file's name, the name, `-` and the
/// GUID's 36 characters, is at most `NAME_MAX`, 255 bytes.
const LONGEST: usize = 255 - 37;

/// A variable's name. UEFI's names are UCS-2; efivarfs takes a file's name
/// byte for byte as one (`efivarfs_create`), so a name here is printable
/// ASCII but `/`, one to 218 characters.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Name(Cow<'static, str>);

impl Name {
    /// `name`, where it is one: printable ASCII but `/`, and no longer than
    /// efivarfs takes.
    #[must_use]
    pub fn new(name: &str) -> Option<Self> {
        Self::fits(name).then(|| Self(Cow::Owned(name.to_owned())))
    }

    /// The boot entry numbered `number`, `Boot####`: four hexadecimal
    /// digits, in capitals (UEFI 2.10 section 3.1.1).
    #[must_use]
    pub fn boot_entry(number: u16) -> Self {
        Self(Cow::Owned(format!("Boot{number:04X}")))
    }

    /// The number of the boot entry `name` is, `Boot` and four hexadecimal
    /// digits in capitals; nothing for any other name.
    #[must_use]
    pub fn boot_entry_number(name: &str) -> Option<u16> {
        let digits = name.strip_prefix("Boot")?;
        (digits.len() == 4
            && digits
                .bytes()
                .all(|digit| digit.is_ascii_digit() || (b'A'..=b'F').contains(&digit)))
        .then(|| u16::from_str_radix(digits, 16).ok())
        .flatten()
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether `name` is one.
    fn fits(name: &str) -> bool {
        (1..=LONGEST).contains(&name.len())
            && name
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && byte != b'/')
    }
}

impl core::fmt::Display for Name {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A variable: its name under its vendor's GUID.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Variable {
    name: Name,
    vendor: Vendor,
}

impl Variable {
    /// `SecureBoot`: whether the firmware starts only what its signature
    /// databases allow, one byte, 1 or 0.
    pub const SECURE_BOOT: Self = Self::known("SecureBoot", Vendor::GLOBAL);

    /// `SetupMode`: whether the firmware has no platform key, so that its
    /// keys can be enrolled, one byte, 1 or 0.
    pub const SETUP_MODE: Self = Self::known("SetupMode", Vendor::GLOBAL);

    /// `BootOrder`: the boot entries' numbers, in the order the firmware
    /// tries them.
    pub const BOOT_ORDER: Self = Self::known("BootOrder", Vendor::GLOBAL);

    /// `BootCurrent`: the number of the boot entry this start was made by.
    pub const BOOT_CURRENT: Self = Self::known("BootCurrent", Vendor::GLOBAL);

    /// `BootNext`: the number of the boot entry the next start alone is
    /// made by.
    pub const BOOT_NEXT: Self = Self::known("BootNext", Vendor::GLOBAL);

    /// `PK`: the platform key.
    pub const PLATFORM_KEY: Self = Self::known("PK", Vendor::GLOBAL);

    /// `KEK`: the keys that sign changes of the signature databases.
    pub const KEY_EXCHANGE_KEYS: Self = Self::known("KEK", Vendor::GLOBAL);

    /// `db`: the signature database of what may start.
    pub const SIGNATURES: Self = Self::known("db", Vendor::IMAGE_SECURITY_DATABASE);

    /// `dbx`: the signature database of what may never start.
    pub const FORBIDDEN_SIGNATURES: Self = Self::known("dbx", Vendor::IMAGE_SECURITY_DATABASE);

    /// `LoaderEntrySelected`: the entry systemd-boot started.
    pub const LOADER_ENTRY_SELECTED: Self =
        Self::known("LoaderEntrySelected", Vendor::BOOT_LOADER_INTERFACE);

    /// `LoaderBootCountPath`: the file systemd-boot counts this start's try
    /// in, its path on the ESP.
    pub const LOADER_BOOT_COUNT_PATH: Self =
        Self::known("LoaderBootCountPath", Vendor::BOOT_LOADER_INTERFACE);

    /// `LoaderEntryDefault`: the entry systemd-boot starts unless told
    /// otherwise, where somebody chose one.
    pub const LOADER_ENTRY_DEFAULT: Self =
        Self::known("LoaderEntryDefault", Vendor::BOOT_LOADER_INTERFACE);

    /// `LoaderEntryOneShot`: the entry systemd-boot starts the next time
    /// alone, spent by that start.
    pub const LOADER_ENTRY_ONE_SHOT: Self =
        Self::known("LoaderEntryOneShot", Vendor::BOOT_LOADER_INTERFACE);

    /// `LoaderDevicePartUUID`: the unique GUID of the partition the boot
    /// loader was started from.
    pub const LOADER_DEVICE_PART_UUID: Self =
        Self::known("LoaderDevicePartUUID", Vendor::BOOT_LOADER_INTERFACE);

    /// `LoaderImageIdentifier`: the path on that partition of the file the
    /// firmware started.
    pub const LOADER_IMAGE_IDENTIFIER: Self =
        Self::known("LoaderImageIdentifier", Vendor::BOOT_LOADER_INTERFACE);

    /// `LoaderEntries`: every entry systemd-boot offered.
    pub const LOADER_ENTRIES: Self = Self::known("LoaderEntries", Vendor::BOOT_LOADER_INTERFACE);

    /// `LoaderTimeInitUSec`: the microseconds from the processor's reset to
    /// systemd-boot's start, a text of decimal digits.
    pub const LOADER_TIME_INIT: Self =
        Self::known("LoaderTimeInitUSec", Vendor::BOOT_LOADER_INTERFACE);

    /// `LoaderTimeExecUSec`: the same to systemd-boot's hand-over to the
    /// kernel.
    pub const LOADER_TIME_EXEC: Self =
        Self::known("LoaderTimeExecUSec", Vendor::BOOT_LOADER_INTERFACE);

    /// `MemoryOverwriteRequestControl`: the TCG's Memory Overwrite Request,
    /// one byte -- bit 0 `ClearMemory`, bit 4 `DisableAutoDetect` (section
    /// 4.1.2) -- which the firmware keeps.
    pub const MEMORY_OVERWRITE_REQUEST: Self = Self::known(
        "MemoryOverwriteRequestControl",
        Vendor::MEMORY_ONLY_RESET_CONTROL,
    );

    /// `MemoryOverwriteRequestControlLock`: the request's lock, one byte --
    /// 0 unlocked, 1 locked, 2 locked with a key (section 4.2.2).
    pub const MEMORY_OVERWRITE_REQUEST_LOCK: Self = Self::known(
        "MemoryOverwriteRequestControlLock",
        Vendor::MEMORY_OVERWRITE_REQUEST_CONTROL_LOCK,
    );

    /// `StubInfo`: the stub that started the kernel and its version, the
    /// UCS-2 text `atomos-stub <version>`.
    pub const STUB_INFO: Self = Self::known("StubInfo", Vendor::BOOT_LOADER_INTERFACE);

    /// `StubFeatures`: what the stub did of the Boot Loader Interface, a
    /// set of bits in a little-endian `u64`.
    pub const STUB_FEATURES: Self = Self::known("StubFeatures", Vendor::BOOT_LOADER_INTERFACE);

    /// `StubProfile`: the profile of the UKI the stub started, its number
    /// as UCS-2 decimal text.
    pub const STUB_PROFILE: Self = Self::known("StubProfile", Vendor::BOOT_LOADER_INTERFACE);

    /// `StubPcrKernelImage`: the PCR the stub measured the UKI into, its
    /// number as UCS-2 decimal text -- set where it measured, and what the
    /// service manager's `ConditionSecurity=measured-os` reads.
    pub const STUB_PCR_KERNEL_IMAGE: Self =
        Self::known("StubPcrKernelImage", Vendor::BOOT_LOADER_INTERFACE);

    /// The variable `name` of `vendor`.
    #[must_use]
    pub const fn new(name: Name, vendor: Vendor) -> Self {
        Self { name, vendor }
    }

    /// One of the variables named here: a name the test of them holds to
    /// [`Name::new`]'s rule.
    const fn known(name: &'static str, vendor: Vendor) -> Self {
        Self {
            name: Name(Cow::Borrowed(name)),
            vendor,
        }
    }

    /// Its name.
    #[must_use]
    pub const fn name(&self) -> &Name {
        &self.name
    }

    /// Its vendor.
    #[must_use]
    pub const fn vendor(&self) -> Vendor {
        self.vendor
    }

    /// The name of its file in efivarfs: the name, `-`, the vendor's GUID.
    #[must_use]
    pub fn file_name(&self) -> String {
        format!("{}-{}", self.name, self.vendor.word())
    }

    /// Whether the kernel makes it immutable (`efivarfs_create`): every
    /// variable but those it knows (`variable_validate`). An immutable flag
    /// on one it knows is a person's.
    #[must_use]
    pub fn made_immutable(&self) -> bool {
        !known(&self.file_name())
    }
}

impl core::fmt::Display for Variable {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "{}-{}", self.name, self.vendor.word())
    }
}

#[cfg(test)]
mod tests {
    use super::{Name, Variable, Vendor, known};

    #[test]
    fn every_variable_named_here_has_a_name_efivarfs_takes_and_its_vendor_s_guid() {
        // Requirement: the variables are named once, as efivarfs names
        // their files. Technique: every constant. Oracle: the rule of
        // `Name::new`; RFC 9562's text of a GUID, lowercase as the kernel's
        // `%pUl` prints it; the UEFI and systemd specifications' names.
        for vendor in [
            Vendor::GLOBAL,
            Vendor::IMAGE_SECURITY_DATABASE,
            Vendor::BOOT_LOADER_INTERFACE,
            Vendor::LINUX_CRASH,
            Vendor::MEMORY_ONLY_RESET_CONTROL,
            Vendor::MEMORY_OVERWRITE_REQUEST_CONTROL_LOCK,
        ] {
            let groups: Vec<usize> = vendor.word().split('-').map(str::len).collect();
            assert_eq!(groups, [8, 4, 4, 4, 12], "{vendor:?}");
            assert!(
                vendor.word().bytes().all(|byte| byte == b'-'
                    || byte.is_ascii_digit()
                    || (b'a'..=b'f').contains(&byte)),
                "{vendor:?}"
            );
        }
        for variable in [
            Variable::SECURE_BOOT,
            Variable::SETUP_MODE,
            Variable::BOOT_ORDER,
            Variable::BOOT_CURRENT,
            Variable::BOOT_NEXT,
            Variable::PLATFORM_KEY,
            Variable::KEY_EXCHANGE_KEYS,
            Variable::SIGNATURES,
            Variable::FORBIDDEN_SIGNATURES,
            Variable::LOADER_ENTRY_SELECTED,
            Variable::LOADER_BOOT_COUNT_PATH,
            Variable::LOADER_ENTRY_DEFAULT,
            Variable::LOADER_ENTRY_ONE_SHOT,
            Variable::LOADER_DEVICE_PART_UUID,
            Variable::LOADER_IMAGE_IDENTIFIER,
            Variable::LOADER_ENTRIES,
            Variable::LOADER_TIME_INIT,
            Variable::LOADER_TIME_EXEC,
            Variable::MEMORY_OVERWRITE_REQUEST,
            Variable::MEMORY_OVERWRITE_REQUEST_LOCK,
            Variable::STUB_INFO,
            Variable::STUB_FEATURES,
            Variable::STUB_PROFILE,
            Variable::STUB_PCR_KERNEL_IMAGE,
        ] {
            let name = variable.name().as_str();
            assert_eq!(Name::new(name).as_ref(), Some(variable.name()), "{name}");
            assert_eq!(
                variable.file_name(),
                format!("{name}-{}", variable.vendor().word())
            );
            assert_eq!(variable.to_string(), variable.file_name());
        }
        assert_eq!(
            Variable::SECURE_BOOT.file_name(),
            "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
        );
        assert_eq!(
            Variable::LOADER_ENTRY_ONE_SHOT.file_name(),
            "LoaderEntryOneShot-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
        );
        assert_eq!(
            Variable::SIGNATURES.file_name(),
            "db-d719b2cb-3d3a-4596-a3bc-dad00e67656f"
        );
        assert_eq!(
            Variable::MEMORY_OVERWRITE_REQUEST.file_name(),
            "MemoryOverwriteRequestControl-e20939be-32d4-41be-a150-897f85d49829"
        );
        assert_eq!(
            Variable::MEMORY_OVERWRITE_REQUEST_LOCK.file_name(),
            "MemoryOverwriteRequestControlLock-bb983ccf-151d-40e1-a07b-4a17be168292"
        );
        // The constants' maker run, as well as evaluated by the compiler.
        assert_eq!(
            Variable::known("SecureBoot", Vendor::GLOBAL),
            Variable::SECURE_BOOT
        );
    }

    #[test]
    fn a_name_is_printable_ascii_but_a_slash_and_fits_a_file_s_name() {
        // Technique: boundary values -- empty, the longest, one longer; a
        // byte of each class refused. Oracle: NAME_MAX less the GUID and
        // its dash; efivarfs's byte-for-byte conversion.
        let longest = "N".repeat(218);
        assert_eq!(
            Name::new(&longest).map(|name| name.as_str().len()),
            Some(218)
        );
        for refused in [
            String::new(),
            "N".repeat(219),
            "a/b".to_owned(),
            "a b".to_owned(),
            "Kennw\u{f6}rter".to_owned(),
            "tab\t".to_owned(),
        ] {
            assert_eq!(Name::new(&refused), None, "{refused:?}");
        }
        let name = Name::new("AtomosTest-x_1").expect("a name");
        assert_eq!(name.to_string(), "AtomosTest-x_1");
        assert_eq!(
            Variable::new(name, Vendor::GLOBAL).file_name(),
            "AtomosTest-x_1-8be4df61-93ca-11d2-aa0d-00e098032b8c"
        );
    }

    #[test]
    fn a_boot_entry_is_boot_and_four_hexadecimal_capitals() {
        // Technique: round trip over every number; partition of the names
        // that are no entry's. Oracle: UEFI 2.10 section 3.1.1.
        for number in 0..=u16::MAX {
            let name = Name::boot_entry(number);
            assert_eq!(Name::boot_entry_number(name.as_str()), Some(number));
        }
        assert_eq!(Name::boot_entry(0x0a1).as_str(), "Boot00A1");
        for other in [
            "Boot00a1",
            "Boot001",
            "Boot00001",
            "BootOrder",
            "BootFFFG",
            "Driver0001",
            "boot0001",
            "Boot+001",
        ] {
            assert_eq!(Name::boot_entry_number(other), None, "{other}");
        }
    }

    #[test]
    fn the_kernel_knows_the_boot_manager_s_variables_and_no_others() {
        // Requirement: the immutable flag is lifted only where the kernel
        // laid it. Technique: partition -- known by name, by prefix, by
        // vendor; unknown names, vendors and files no variable's. Oracle:
        // variable_validate in Linux 6.12's fs/efivarfs/vars.c, whose `*`
        // matches any rest.
        let global = |name: &str| format!("{name}-{}", Vendor::GLOBAL.word());
        for name in [
            "BootOrder",
            "Boot0001",
            "BootCurrent",
            "Driver0002",
            "Timeout",
            "Lang",
        ] {
            assert!(known(&global(name)), "{name}");
        }
        for name in ["SecureBoot", "PK", "LoaderEntryOneShot", "Time"] {
            assert!(!known(&global(name)), "{name}");
        }
        assert!(!known(&Variable::SIGNATURES.file_name()));
        assert!(!known(&format!(
            "Boot0001-{}",
            Vendor::BOOT_LOADER_INTERFACE.word()
        )));
        assert!(!known("Boot0001"));
        assert!(!known(&format!("BootOrder_{}", Vendor::GLOBAL.word())));
        assert!(known(&format!(
            "dump-type0-1-1-1735000000-C-{}",
            Vendor::LINUX_CRASH.word()
        )));
        assert!(!Variable::BOOT_ORDER.made_immutable());
        assert!(!Variable::new(Name::boot_entry(0xA1), Vendor::GLOBAL).made_immutable());
        assert!(Variable::SECURE_BOOT.made_immutable());
        assert!(Variable::LOADER_ENTRY_ONE_SHOT.made_immutable());
        assert!(Variable::MEMORY_OVERWRITE_REQUEST.made_immutable());
    }
}

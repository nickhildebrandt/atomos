// SPDX-License-Identifier: Apache-2.0

//! The firmware's event log: every measurement the firmware extended into a
//! PCR, with what it measured, as the TCG PC Client Platform Firmware
//! Profile Specification (version 1.06, revision 52; "PFP" below) lays it
//! out in its crypto-agile form.
//!
//! ## The layout (PFP sections 10.2.1, 10.2.2 and 10.4.5.1)
//!
//! The first event is the Specification ID event, written in the old form
//! a reader that knows only SHA-1 can step over (`TCG_PCClientPCREvent`):
//! its PCR, 0, its type, `EV_NO_ACTION`, twenty bytes of noughts where a
//! SHA-1 digest would be, the size of its data, and the data, a
//! `TCG_EfiSpecIdEvent` -- the signature `Spec ID Event03` with its
//! nought, the platform's class, the family's version and the
//! specification's revision, the size of a `UINTN`, the algorithms of the
//! banks with each one's digest size, and the vendor's own bytes. Every
//! event after it is a `TCG_PCR_EVENT2`: its PCR, its type, a counted list
//! of digests, each an algorithm's identifier and as many bytes as the
//! Specification ID event says its digests take, the size of its data, and
//! the data. Every number is little-endian (PFP section 10.3, step 3g).
//!
//! ## Read within its bytes
//!
//! The log comes from the firmware, and a log handed to a verifier from
//! anyone. So [`read`] believes no size it reads: an event's data is at most
//! what the log still holds, its digests at most the banks the log
//! declared, each the size declared for its bank, and a digest of a bank the
//! log never declared is refused, as no reader could know its size. An
//! event of a type this crate does not know is kept as it was read, its
//! type's number and its bytes ([`Kind::Other`]): the log stays whole, and
//! its replay with it.
//!
//! [`Log`] holds a log that keeps those rules, however it was made: read,
//! or built event by event ([`Log::new`], [`Log::push`]), and written
//! again as the bytes it was read from ([`Log::bytes`]).

pub mod prediction;
pub mod replay;
pub mod variable;

use std::collections::{BTreeMap, BTreeSet};

use atomos_image::gpt::Guid;

/// The signature of the Specification ID event, `Spec ID Event03` and its
/// nought (PFP table 33).
pub const SPECIFICATION_ID: [u8; 16] = *b"Spec ID Event03\0";

/// How many bytes the digest of the Specification ID event's old form
/// takes: SHA-1's, all noughts (PFP table 10).
const OLD_DIGEST: usize = 20;

/// Where Linux hands on the firmware's event log of the machine's TPM, as
/// the firmware recorded it ([`read`]).
pub const KERNEL_LOG: &str = "/sys/kernel/security/tpm0/binary_bios_measurements";

/// What a firmware that could not make a measurement extends into each of
/// the PCRs 0 to 7 in its separator's place: the value `00000001h`,
/// little-endian as every number of the log (PFP section 3.3.2.2 and table
/// 27). Such a separator's data are the firmware's to choose -- a word of
/// what failed --, and its digests are of this value in every bank.
pub const MEASUREMENT_ERROR: [u8; 4] = 1u32.to_le_bytes();

/// The text of the `EV_EFI_ACTION` a firmware measures into PCR 7 before
/// it lets its debugger be used (PFP section 3.3.4.8 and table 30), as the
/// log holds it: without quotes or a nought.
pub const DEBUG_MODE: &[u8] = b"UEFI Debug Mode";

/// `EFI_DEVICE_SECURITY_DATABASE_GUID`, the vendor of `devdb`, the
/// signature database a firmware validates SPDM devices by (UEFI 2.11,
/// section 32.7.2: `{0xb9c2b4f4, 0xbf5f, 0x462d, 0x8a, 0xdf, 0xc5, 0xc7,
/// 0x0a, 0xc3, 0x5d, 0xad}`), as an event log holds it: what an
/// `EV_EFI_SPDM_DEVICE_POLICY` and an `EV_EFI_SPDM_DEVICE_AUTHORITY` name
/// as their variable (PFP section 3.3.4.8, items 4 and 5, and 10.a).
pub const DEVICE_SECURITY_DATABASE: Guid = Guid::stored([
    0xf4, 0xb4, 0xc2, 0xb9, 0x5f, 0xbf, 0x2d, 0x46, 0x8a, 0xdf, 0xc5, 0xc7, 0x0a, 0xc3, 0x5d, 0xad,
]);

/// `EFI_DEVICE_SECURITY_DATABASE`, the name of the device signature
/// database (UEFI 2.11, section 32.7.2).
pub const DEVICE_DATABASE: &str = "devdb";

atomos_error::error! {
    /// What can be wrong with bytes read as an event log, or with a log built:
    /// the rule of the PFP's layout broken, and the byte of the log it was
    /// found at.
    #[error("not a firmware's event log: at byte {at}, {fault}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Error {
        /// Where, from the log's start.
        pub at: usize,
        /// What.
        pub fault: Fault,
    }
}

atomos_error::error! {
    /// A rule of the event log's layout broken.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Fault {
        /// The bytes end inside an event's fixed fields, its digests or its
        /// data.
        #[error("the log ends inside an event")]
        CutShort,
        /// An event's size says more data than the log holds after it.
        #[error("an event says {size} bytes of data and the log holds {held} after it")]
        Oversized {
            /// The size the event says.
            size: u64,
            /// What the log holds after its fixed fields.
            held: usize,
        },
        /// The first event is not the Specification ID event: another PCR or
        /// type, a digest that is not noughts, or another signature.
        #[error(
            "the first event is not the Specification ID event (PCR 0, EV_NO_ACTION, a digest of \
             noughts and the signature `Spec ID Event03`; PFP section 10.4.5.1): the log is not in \
             the crypto-agile form"
        )]
        NoSpecification,
        /// The Specification ID event's data ends inside its fields, or goes on
        /// after its vendor's bytes.
        #[error("the Specification ID event's data is not a TCG_EfiSpecIdEvent of its size")]
        Specification,
        /// The Specification ID event declares no bank.
        #[error("the log declares no bank, so no event can measure anything")]
        NoAlgorithm,
        /// A bank is declared twice, or an event carries two digests of it.
        #[error("the bank {algorithm:#06x} is named twice")]
        Repeated {
            /// The bank's algorithm.
            algorithm: u16,
        },
        /// A bank is declared with digests of no bytes.
        #[error("the bank {algorithm:#06x} is declared with digests of no bytes")]
        Empty {
            /// The bank's algorithm.
            algorithm: u16,
        },
        /// An event carries a digest of a bank the log does not declare.
        #[error(
            "an event carries a digest of the bank {algorithm:#06x}, which the log does not declare"
        )]
        Undeclared {
            /// The bank's algorithm.
            algorithm: u16,
        },
        /// An event's digest is not the size its bank's are.
        #[error("a digest of the bank {algorithm:#06x} is {size} bytes, and the bank's are {declared}")]
        Sized {
            /// The bank's algorithm.
            algorithm: u16,
            /// The digest's size.
            size: usize,
            /// The size the log declares for the bank.
            declared: u16,
        },
        /// The vendor's bytes of the Specification ID event are more than its
        /// one byte of size can say, or an event's data more than its four.
        #[error("{size} bytes are more than the field that says their size can say")]
        Unsizable {
            /// The size.
            size: usize,
        },
    }
}

/// The Specification ID event's data, `TCG_EfiSpecIdEvent` (PFP section
/// 10.4.5.1): which specification the firmware follows, and the banks its
/// events carry digests of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Specification {
    /// The platform's class, as the TCG ACPI Specification enumerates it.
    pub platform_class: u32,
    /// The minor number of the TPM family's version.
    pub family_minor: u8,
    /// The major number of the TPM family's version.
    pub family_major: u8,
    /// The revision of the specification followed.
    pub revision: u8,
    /// The size of a `UINTN`: 1 for 32 bits, 2 for 64.
    pub word_size: u8,
    /// The banks, each its algorithm and the size of its digests, in the
    /// order the log declares them.
    pub algorithms: Vec<Algorithm>,
    /// The vendor's own bytes, at most 255.
    pub vendor: Vec<u8>,
}

/// A bank a log carries digests of: its algorithm, `TPM_ALG_ID`, and how
/// many bytes its digests take (PFP table 32).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Algorithm {
    /// The algorithm's identifier: `0x000B` for SHA-256
    /// ([`atomos_cryptography::tpm_policy::SHA256`]).
    pub id: u16,
    /// How many bytes its digests take.
    pub size: u16,
}

/// One measurement: `TCG_PCR_EVENT2` (PFP section 10.2.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// The PCR it was extended into; for an `EV_NO_ACTION`, which extends
    /// none, 0 or the NV index it speaks of.
    pub pcr: u32,
    /// Its type.
    pub kind: Kind,
    /// Its digests, one per bank, in the order the firmware wrote them.
    pub digests: Vec<Digest>,
    /// What it measured, or describes: its type says which (PFP table 27).
    pub data: Vec<u8>,
}

impl Event {
    /// Its digest in the bank of `algorithm`, where it carries one.
    #[must_use]
    pub fn digest(&self, algorithm: u16) -> Option<&[u8]> {
        self.digests
            .iter()
            .find(|digest| digest.algorithm == algorithm)
            .map(|digest| &digest.value[..])
    }

    /// Whether it is a separator in its error form: data other than the
    /// value 0 or all ones, which the PFP gives the separator alone
    /// (table 27), so that the firmware said it could not measure. An error
    /// form whose data the firmware chose to be 0 or all ones is not told
    /// apart: its digest, of the value 1, is then held to its data and
    /// refused ([`Log::verify`]) -- the log not believed, never taken for
    /// a measured start.
    #[must_use]
    pub fn is_measurement_error(&self) -> bool {
        self.kind == Kind::Separator
            && !matches!(&self.data[..], [0, 0, 0, 0] | [0xff, 0xff, 0xff, 0xff])
    }

    /// The bytes the PFP says its digest is of, in every bank, where they
    /// are bytes the log holds or the PFP fixes (table 27): a variable's
    /// and an action's data, an SPDM device's policy's and authority's data
    /// ("the tagged hash of the Event", each a `UEFI_VARIABLE_DATA` of
    /// `devdb`, PFP section 3.3.4.8, items 4 and 5), a separator's data
    /// where they are 0 or all ones and [`MEASUREMENT_ERROR`] in its error
    /// form. None for every other type: an image's or a blob's digest is of
    /// what the data describe, and an image's authority's of its data or of
    /// the entry within them, which [`Log::verify`] holds apart.
    #[must_use]
    pub fn measured(&self) -> Option<&[u8]> {
        match self.kind {
            Kind::Separator if self.is_measurement_error() => Some(&MEASUREMENT_ERROR),
            Kind::VariableDriverConfiguration
            | Kind::EfiAction
            | Kind::Separator
            | Kind::SpdmDevicePolicy
            | Kind::SpdmDeviceAuthority => Some(&self.data),
            _ => None,
        }
    }
}

/// One digest of an event: `TPMT_HA`, its bank's algorithm and its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Digest {
    /// The bank's algorithm.
    pub algorithm: u16,
    /// The digest.
    pub value: Vec<u8>,
}

/// The type of an event, `eventType` (PFP section 10.4.1, table 27): every
/// type the PFP defines, and any other number kept as it was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// `EV_PREBOOT_CERT`, reserved.
    PrebootCertificate,
    /// `EV_POST_CODE`.
    PostCode,
    /// `EV_UNUSED`.
    Unused,
    /// `EV_NO_ACTION`: recorded, never extended.
    NoAction,
    /// `EV_SEPARATOR`: where the firmware hands the PCRs 0 to 7 on.
    Separator,
    /// `EV_ACTION`.
    Action,
    /// `EV_EVENT_TAG`.
    EventTag,
    /// `EV_S_CRTM_CONTENTS`.
    StaticRootContents,
    /// `EV_S_CRTM_VERSION`.
    StaticRootVersion,
    /// `EV_CPU_MICROCODE`.
    ProcessorMicrocode,
    /// `EV_PLATFORM_CONFIG_FLAGS`.
    PlatformConfigurationFlags,
    /// `EV_TABLE_OF_DEVICES`.
    TableOfDevices,
    /// `EV_COMPACT_HASH`.
    CompactHash,
    /// `EV_IPL`.
    InitialProgramLoader,
    /// `EV_IPL_PARTITION_DATA`.
    InitialProgramLoaderPartitionData,
    /// `EV_NONHOST_CODE`.
    NonhostCode,
    /// `EV_NONHOST_CONFIG`.
    NonhostConfiguration,
    /// `EV_NONHOST_INFO`.
    NonhostInformation,
    /// `EV_OMIT_BOOT_DEVICE_EVENTS`.
    OmitBootDeviceEvents,
    /// `EV_POST_CODE2`.
    PostCode2,
    /// `EV_EFI_VARIABLE_DRIVER_CONFIG`: a UEFI variable's value, the
    /// Secure Boot databases among them.
    VariableDriverConfiguration,
    /// `EV_EFI_VARIABLE_BOOT`.
    VariableBoot,
    /// `EV_EFI_BOOT_SERVICES_APPLICATION`: an application started, its
    /// Authenticode digest.
    BootServicesApplication,
    /// `EV_EFI_BOOT_SERVICES_DRIVER`: a driver loaded -- an option ROM's
    /// among them -- its Authenticode digest.
    BootServicesDriver,
    /// `EV_EFI_RUNTIME_SERVICES_DRIVER`: a runtime driver loaded, its
    /// Authenticode digest.
    RuntimeServicesDriver,
    /// `EV_EFI_GPT_EVENT`.
    GptEvent,
    /// `EV_EFI_ACTION`: an action, as its text.
    EfiAction,
    /// `EV_EFI_PLATFORM_FIRMWARE_BLOB`.
    PlatformFirmwareBlob,
    /// `EV_EFI_HANDOFF_TABLES`.
    HandoffTables,
    /// `EV_EFI_PLATFORM_FIRMWARE_BLOB2`.
    PlatformFirmwareBlob2,
    /// `EV_EFI_HANDOFF_TABLES2`.
    HandoffTables2,
    /// `EV_EFI_VARIABLE_BOOT2`.
    VariableBoot2,
    /// `EV_EFI_GPT_EVENT2`.
    GptEvent2,
    /// `EV_EFI_HCRTM_EVENT`.
    HardwareRootEvent,
    /// `EV_EFI_VARIABLE_AUTHORITY`: the entry of db that verified an image.
    VariableAuthority,
    /// `EV_EFI_SPDM_FIRMWARE_BLOB`.
    SpdmFirmwareBlob,
    /// `EV_EFI_SPDM_FIRMWARE_CONFIG`.
    SpdmFirmwareConfiguration,
    /// `EV_EFI_SPDM_DEVICE_POLICY`.
    SpdmDevicePolicy,
    /// `EV_EFI_SPDM_DEVICE_AUTHORITY`.
    SpdmDeviceAuthority,
    /// A type the PFP does not define, its number as it was read; a log
    /// keeps a number the PFP defines as that type ([`Log::push`]).
    Other(u32),
}

/// Every type the PFP defines (table 27), in the order of their numbers.
const KNOWN: [Kind; 39] = [
    Kind::PrebootCertificate,
    Kind::PostCode,
    Kind::Unused,
    Kind::NoAction,
    Kind::Separator,
    Kind::Action,
    Kind::EventTag,
    Kind::StaticRootContents,
    Kind::StaticRootVersion,
    Kind::ProcessorMicrocode,
    Kind::PlatformConfigurationFlags,
    Kind::TableOfDevices,
    Kind::CompactHash,
    Kind::InitialProgramLoader,
    Kind::InitialProgramLoaderPartitionData,
    Kind::NonhostCode,
    Kind::NonhostConfiguration,
    Kind::NonhostInformation,
    Kind::OmitBootDeviceEvents,
    Kind::PostCode2,
    Kind::VariableDriverConfiguration,
    Kind::VariableBoot,
    Kind::BootServicesApplication,
    Kind::BootServicesDriver,
    Kind::RuntimeServicesDriver,
    Kind::GptEvent,
    Kind::EfiAction,
    Kind::PlatformFirmwareBlob,
    Kind::HandoffTables,
    Kind::PlatformFirmwareBlob2,
    Kind::HandoffTables2,
    Kind::VariableBoot2,
    Kind::GptEvent2,
    Kind::HardwareRootEvent,
    Kind::VariableAuthority,
    Kind::SpdmFirmwareBlob,
    Kind::SpdmFirmwareConfiguration,
    Kind::SpdmDevicePolicy,
    Kind::SpdmDeviceAuthority,
];

impl Kind {
    /// The type the number `value` is: the PFP's, or [`Self::Other`].
    #[must_use]
    pub fn of(value: u32) -> Self {
        KNOWN
            .into_iter()
            .find(|kind| kind.value() == value)
            .unwrap_or(Self::Other(value))
    }

    /// Its number, as the log writes it.
    #[must_use]
    pub fn value(self) -> u32 {
        match self {
            Self::PrebootCertificate => 0x0000_0000,
            Self::PostCode => 0x0000_0001,
            Self::Unused => 0x0000_0002,
            Self::NoAction => 0x0000_0003,
            Self::Separator => 0x0000_0004,
            Self::Action => 0x0000_0005,
            Self::EventTag => 0x0000_0006,
            Self::StaticRootContents => 0x0000_0007,
            Self::StaticRootVersion => 0x0000_0008,
            Self::ProcessorMicrocode => 0x0000_0009,
            Self::PlatformConfigurationFlags => 0x0000_000A,
            Self::TableOfDevices => 0x0000_000B,
            Self::CompactHash => 0x0000_000C,
            Self::InitialProgramLoader => 0x0000_000D,
            Self::InitialProgramLoaderPartitionData => 0x0000_000E,
            Self::NonhostCode => 0x0000_000F,
            Self::NonhostConfiguration => 0x0000_0010,
            Self::NonhostInformation => 0x0000_0011,
            Self::OmitBootDeviceEvents => 0x0000_0012,
            Self::PostCode2 => 0x0000_0013,
            Self::VariableDriverConfiguration => 0x8000_0001,
            Self::VariableBoot => 0x8000_0002,
            Self::BootServicesApplication => 0x8000_0003,
            Self::BootServicesDriver => 0x8000_0004,
            Self::RuntimeServicesDriver => 0x8000_0005,
            Self::GptEvent => 0x8000_0006,
            Self::EfiAction => 0x8000_0007,
            Self::PlatformFirmwareBlob => 0x8000_0008,
            Self::HandoffTables => 0x8000_0009,
            Self::PlatformFirmwareBlob2 => 0x8000_000A,
            Self::HandoffTables2 => 0x8000_000B,
            Self::VariableBoot2 => 0x8000_000C,
            Self::GptEvent2 => 0x8000_000D,
            Self::HardwareRootEvent => 0x8000_0010,
            Self::VariableAuthority => 0x8000_00E0,
            Self::SpdmFirmwareBlob => 0x8000_00E1,
            Self::SpdmFirmwareConfiguration => 0x8000_00E2,
            Self::SpdmDevicePolicy => 0x8000_00E3,
            Self::SpdmDeviceAuthority => 0x8000_00E4,
            Self::Other(value) => value,
        }
    }

    /// Its label in the PFP, `EV_EFI_VARIABLE_AUTHORITY`, or `EV_UNKNOWN`
    /// for a number the PFP does not define.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::PrebootCertificate => "EV_PREBOOT_CERT",
            Self::PostCode => "EV_POST_CODE",
            Self::Unused => "EV_UNUSED",
            Self::NoAction => "EV_NO_ACTION",
            Self::Separator => "EV_SEPARATOR",
            Self::Action => "EV_ACTION",
            Self::EventTag => "EV_EVENT_TAG",
            Self::StaticRootContents => "EV_S_CRTM_CONTENTS",
            Self::StaticRootVersion => "EV_S_CRTM_VERSION",
            Self::ProcessorMicrocode => "EV_CPU_MICROCODE",
            Self::PlatformConfigurationFlags => "EV_PLATFORM_CONFIG_FLAGS",
            Self::TableOfDevices => "EV_TABLE_OF_DEVICES",
            Self::CompactHash => "EV_COMPACT_HASH",
            Self::InitialProgramLoader => "EV_IPL",
            Self::InitialProgramLoaderPartitionData => "EV_IPL_PARTITION_DATA",
            Self::NonhostCode => "EV_NONHOST_CODE",
            Self::NonhostConfiguration => "EV_NONHOST_CONFIG",
            Self::NonhostInformation => "EV_NONHOST_INFO",
            Self::OmitBootDeviceEvents => "EV_OMIT_BOOT_DEVICE_EVENTS",
            Self::PostCode2 => "EV_POST_CODE2",
            Self::VariableDriverConfiguration => "EV_EFI_VARIABLE_DRIVER_CONFIG",
            Self::VariableBoot => "EV_EFI_VARIABLE_BOOT",
            Self::BootServicesApplication => "EV_EFI_BOOT_SERVICES_APPLICATION",
            Self::BootServicesDriver => "EV_EFI_BOOT_SERVICES_DRIVER",
            Self::RuntimeServicesDriver => "EV_EFI_RUNTIME_SERVICES_DRIVER",
            Self::GptEvent => "EV_EFI_GPT_EVENT",
            Self::EfiAction => "EV_EFI_ACTION",
            Self::PlatformFirmwareBlob => "EV_EFI_PLATFORM_FIRMWARE_BLOB",
            Self::HandoffTables => "EV_EFI_HANDOFF_TABLES",
            Self::PlatformFirmwareBlob2 => "EV_EFI_PLATFORM_FIRMWARE_BLOB2",
            Self::HandoffTables2 => "EV_EFI_HANDOFF_TABLES2",
            Self::VariableBoot2 => "EV_EFI_VARIABLE_BOOT2",
            Self::GptEvent2 => "EV_EFI_GPT_EVENT2",
            Self::HardwareRootEvent => "EV_EFI_HCRTM_EVENT",
            Self::VariableAuthority => "EV_EFI_VARIABLE_AUTHORITY",
            Self::SpdmFirmwareBlob => "EV_EFI_SPDM_FIRMWARE_BLOB",
            Self::SpdmFirmwareConfiguration => "EV_EFI_SPDM_FIRMWARE_CONFIG",
            Self::SpdmDevicePolicy => "EV_EFI_SPDM_DEVICE_POLICY",
            Self::SpdmDeviceAuthority => "EV_EFI_SPDM_DEVICE_AUTHORITY",
            Self::Other(_) => "EV_UNKNOWN",
        }
    }
}

/// An event log that keeps the PFP's rules: the banks it declares, each
/// once and each with digests of some bytes, and its events, each with at
/// most one digest of each bank, of the size the bank's take, and data a
/// size field can say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Log {
    specification: Specification,
    /// The size of each declared bank's digests, by its algorithm: what
    /// every digest is looked up in, in a time that does not grow with
    /// the banks a log declares.
    banks: BTreeMap<u16, u16>,
    events: Vec<Event>,
}

impl Log {
    /// A log of no events but the Specification ID event, which says
    /// `specification`.
    ///
    /// # Errors
    ///
    /// [`Fault::NoAlgorithm`] where it declares no bank,
    /// [`Fault::Repeated`] a bank twice, [`Fault::Empty`] a bank whose
    /// digests take no bytes, and [`Fault::Unsizable`] where its vendor's
    /// bytes are more than 255.
    pub fn new(specification: Specification) -> Result<Self, Fault> {
        if specification.algorithms.is_empty() {
            return Err(Fault::NoAlgorithm);
        }
        let mut banks = BTreeMap::new();
        for algorithm in &specification.algorithms {
            if banks.insert(algorithm.id, algorithm.size).is_some() {
                return Err(Fault::Repeated {
                    algorithm: algorithm.id,
                });
            }
            if algorithm.size == 0 {
                return Err(Fault::Empty {
                    algorithm: algorithm.id,
                });
            }
        }
        sayable(specification.vendor.len(), u8::MAX.into())?;
        Ok(Self {
            specification,
            banks,
            events: Vec::new(),
        })
    }

    /// `event` appended to the log.
    ///
    /// # Errors
    ///
    /// [`Fault::Undeclared`] where it carries a digest of a bank the log
    /// does not declare, [`Fault::Repeated`] two of one bank,
    /// [`Fault::Sized`] one of another size than its bank's, and
    /// [`Fault::Unsizable`] where its data are more than four bytes of size
    /// can say; the log is left as it was.
    pub fn push(&mut self, event: Event) -> Result<(), Fault> {
        let mut seen = BTreeSet::new();
        for digest in &event.digests {
            let declared = self.declared(digest.algorithm)?;
            if !seen.insert(digest.algorithm) {
                return Err(Fault::Repeated {
                    algorithm: digest.algorithm,
                });
            }
            if digest.value.len() != usize::from(declared) {
                return Err(Fault::Sized {
                    algorithm: digest.algorithm,
                    size: digest.value.len(),
                    declared,
                });
            }
        }
        sayable(event.data.len(), u32::MAX.into())?;
        // A number the PFP defines is its type, however the event was made:
        // the log reads back as it was built.
        self.events.push(Event {
            kind: Kind::of(event.kind.value()),
            ..event
        });
        Ok(())
    }

    /// What its Specification ID event says.
    #[must_use]
    pub fn specification(&self) -> &Specification {
        &self.specification
    }

    /// Its events after the Specification ID event, in the order the
    /// firmware recorded them.
    #[must_use]
    pub fn events(&self) -> &[Event] {
        &self.events
    }

    /// The size of the digests of the bank `algorithm`, where the log
    /// declares it.
    fn declared(&self, algorithm: u16) -> Result<u16, Fault> {
        self.banks
            .get(&algorithm)
            .copied()
            .ok_or(Fault::Undeclared { algorithm })
    }

    /// The log as the firmware writes it: the Specification ID event in
    /// its old form, then every event, as [`read`] reads it.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let specification = &self.specification;
        let mut data = SPECIFICATION_ID.to_vec();
        data.extend(specification.platform_class.to_le_bytes());
        data.extend([
            specification.family_minor,
            specification.family_major,
            specification.revision,
            specification.word_size,
        ]);
        data.extend(counted(specification.algorithms.len()).to_le_bytes());
        for algorithm in &specification.algorithms {
            data.extend(algorithm.id.to_le_bytes());
            data.extend(algorithm.size.to_le_bytes());
        }
        data.push(u8::try_from(specification.vendor.len()).unwrap_or(u8::MAX));
        data.extend(&specification.vendor);

        let mut out = Vec::new();
        out.extend(0u32.to_le_bytes());
        out.extend(Kind::NoAction.value().to_le_bytes());
        out.extend([0; OLD_DIGEST]);
        out.extend(counted(data.len()).to_le_bytes());
        out.extend(data);
        for event in &self.events {
            out.extend(event.pcr.to_le_bytes());
            out.extend(event.kind.value().to_le_bytes());
            out.extend(counted(event.digests.len()).to_le_bytes());
            for digest in &event.digests {
                out.extend(digest.algorithm.to_le_bytes());
                out.extend(&digest.value);
            }
            out.extend(counted(event.data.len()).to_le_bytes());
            out.extend(&event.data);
        }
        out
    }
}

/// That `size` bytes are at most `most`, what the field that says their
/// size can say.
fn sayable(size: usize, most: u64) -> Result<(), Fault> {
    if u64::try_from(size).is_ok_and(|size| size <= most) {
        Ok(())
    } else {
        Err(Fault::Unsizable { size })
    }
}

/// `count` as a four-byte field: [`Log::new`] and [`Log::push`] hold every
/// count a log writes to what four bytes say.
fn counted(count: usize) -> u32 {
    u32::try_from(count).unwrap_or(u32::MAX)
}

/// The bytes of a log, read from the front: each field where it is, or
/// where the log ends inside it.
struct Cursor<'a> {
    input: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    /// The next `count` bytes.
    fn take(&mut self, count: usize) -> Result<&'a [u8], Error> {
        let taken = self
            .input
            .get(self.at..)
            .and_then(|rest| rest.get(..count))
            .ok_or(Error {
                at: self.at,
                fault: Fault::CutShort,
            })?;
        self.at += count;
        Ok(taken)
    }

    /// The next `N` bytes, as an array.
    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut array = [0; N];
        array.copy_from_slice(self.take(N)?);
        Ok(array)
    }

    /// The next four bytes, little-endian.
    fn u32(&mut self) -> Result<u32, Error> {
        self.array().map(u32::from_le_bytes)
    }

    /// The next two bytes, little-endian.
    fn u16(&mut self) -> Result<u16, Error> {
        self.array().map(u16::from_le_bytes)
    }

    /// An event's data: its four bytes of size, then as many bytes, at
    /// most what the log still holds.
    fn data(&mut self) -> Result<&'a [u8], Error> {
        let size = self.u32()?;
        let held = self.input.len() - self.at;
        match usize::try_from(size) {
            Ok(size) if size <= held => self.take(size),
            _ => Err(Error {
                at: self.at - 4,
                fault: Fault::Oversized {
                    size: u64::from(size),
                    held,
                },
            }),
        }
    }
}

/// The event log `input` is, as the firmware recorded it and Linux hands it
/// on at [`KERNEL_LOG`]: the
/// Specification ID event, then every event to the end of the bytes.
///
/// # Errors
///
/// [`Error`], naming the byte and the rule, for bytes that are no
/// crypto-agile log of the PFP's layout: one that ends inside an event,
/// an event larger than the log, a first event that is not the
/// Specification ID event, and every rule [`Log::new`] and [`Log::push`]
/// hold a log to.
pub fn read(input: &[u8]) -> Result<Log, Error> {
    let mut cursor = Cursor { input, at: 0 };
    let pcr = cursor.u32()?;
    let kind = cursor.u32()?;
    let digest = cursor.array::<OLD_DIGEST>()?;
    let data = cursor.data()?;
    if pcr != 0 || Kind::of(kind) != Kind::NoAction || digest != [0; OLD_DIGEST] {
        return Err(Error {
            at: 0,
            fault: Fault::NoSpecification,
        });
    }
    let begun = cursor.at - data.len();
    let mut log =
        Log::new(specification(data, begun)?).map_err(|fault| Error { at: begun, fault })?;
    while cursor.at < input.len() {
        let start = cursor.at;
        let pcr = cursor.u32()?;
        let kind = Kind::of(cursor.u32()?);
        let count = cursor.u32()?;
        let mut digests = Vec::new();
        for _ in 0..count {
            let algorithm = cursor.u16()?;
            let size = log.declared(algorithm).map_err(|fault| Error {
                at: cursor.at - 2,
                fault,
            })?;
            digests.push(Digest {
                algorithm,
                value: cursor.take(usize::from(size))?.to_vec(),
            });
        }
        let data = cursor.data()?.to_vec();
        log.push(Event {
            pcr,
            kind,
            digests,
            data,
        })
        .map_err(|fault| Error { at: start, fault })?;
    }
    Ok(log)
}

/// The Specification ID event's `data`, which begins at the log's byte
/// `begun`.
fn specification(data: &[u8], begun: usize) -> Result<Specification, Error> {
    let malformed = |fault| Error { at: begun, fault };
    if data.get(..16) != Some(&SPECIFICATION_ID[..]) {
        return Err(malformed(Fault::NoSpecification));
    }
    let mut cursor = Cursor {
        input: data,
        at: 16,
    };
    let inner = |error: Error| Error {
        at: begun + error.at,
        fault: Fault::Specification,
    };
    let platform_class = cursor.u32().map_err(inner)?;
    let [family_minor, family_major, revision, word_size] = cursor.array().map_err(inner)?;
    let count = cursor.u32().map_err(inner)?;
    // Nothing is set aside for the count: each algorithm is read from the
    // data, and a count larger than they hold ends where they do.
    let mut algorithms = Vec::new();
    for _ in 0..count {
        let id = cursor.u16().map_err(inner)?;
        let size = cursor.u16().map_err(inner)?;
        algorithms.push(Algorithm { id, size });
    }
    let [vendor_size] = cursor.array().map_err(inner)?;
    let vendor = cursor
        .take(usize::from(vendor_size))
        .map_err(inner)?
        .to_vec();
    if cursor.at != data.len() {
        return Err(malformed(Fault::Specification));
    }
    Ok(Specification {
        platform_class,
        family_minor,
        family_major,
        revision,
        word_size,
        algorithms,
        vendor,
    })
}

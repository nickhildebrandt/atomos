// SPDX-License-Identifier: Apache-2.0

//! atomos's own UEFI stub (roadmap M4.352; the coordinator's ruling of
//! 2027-01-01, D-20270101-0915): the program the firmware starts as a
//! UKI, which starts the UKI's kernel -- and nothing of systemd's stub that
//! atomos's images do not use.
//!
//! **Why an own stub.** systemd's stub from release 261 on takes an initrd
//! a boot loader registered before it, unverified, ahead of the UKI's own,
//! and no release up to 263 can be told not to; atomos's own signed
//! systemd-boot registers one from any Type #1 entry on the ESP. The stub
//! is the one program every start passes through, so only the stub can
//! refuse (the stubrefusing study, 2027-01-01).
//!
//! **What it does**, in this order ([`start`]):
//! 1. takes the profile its load options name, `@<n>` ([`options`]);
//! 2. **refuses the start where an initrd is registered already**, saying
//!    so, under every Secure Boot mode (REQ-BOOT-272);
//! 3. measures into PCR 11 each section the one model measures, in its
//!    order, name then content -- the very code the build predicts PCR 11
//!    by ([`atomos_pe::uki::measured`]) -- and a profile other than the
//!    first into PCR 12 (REQ-BOOT-273; decisions 0065, 0258, 0260);
//! 4. sets the variables the images' systemd reads ([`variables`],
//!    REQ-BOOT-274);
//! 5. writes the signed PCR policy into an archive of its own under
//!    `/.extra` and hands the kernel the UKI's own `.initrd` and that
//!    archive, and nothing else ([`initrd`], REQ-BOOT-275);
//! 6. starts `.linux`, laid out as its PE headers say, with the UKI's own
//!    `.cmdline` as its command line and nothing the load options say
//!    ([`kernel`], REQ-BOOT-276, REQ-BOOT-277).
//!
//! **Left out**, as atomos's UKIs use none of it: add-ons, TOFU, splash,
//! device trees, `.ucode`, SMBIOS command-line extras, the boot secret,
//! the random seed, credentials, system and configuration extensions from
//! the ESP, the EFI handover protocol, shim, confidential machines.
//!
//! **This crate is the stub's whole decision, without the firmware.** It is
//! `no_std` and holds no `unsafe`; every call into the firmware is a method
//! of [`Firmware`], which the one binding of the firmware's interface
//! implements (`atomos-uefi`, whose `raw` module is the program's entry and
//! builds the program `atomos-stub`), and which a test implements to prove
//! every path here on the build host.
//!
//! ```
//! use atomos_stub::initrd::Initrd;
//! use atomos_stub::kernel::Plan;
//! use atomos_stub::{Event, Firmware, Measured, Status, Stopped};
//! use atomos_uefi_identifiers::Variable;
//!
//! // A firmware on which a boot loader registered an initrd before the stub.
//! struct Registered;
//!
//! impl Firmware for Registered {
//!     fn say(&mut self, _: &str) {}
//!     fn initrd_registered(&mut self) -> bool {
//!         true
//!     }
//!     fn measure(&mut self, _: &Event<'_>) -> Result<Measured, Status> {
//!         Ok(Measured::NoTpm)
//!     }
//!     fn is_set(&mut self, _: &Variable) -> bool {
//!         false
//!     }
//!     fn set(&mut self, _: &Variable, _: &[u8]) -> Result<(), Status> {
//!         Ok(())
//!     }
//!     fn partition(&mut self) -> Option<[u8; 16]> {
//!         None
//!     }
//!     fn start(&mut self, _: &Initrd<'_>, _: &Plan, _: &[u8], _: &[u8]) -> Status {
//!         Status(0)
//!     }
//! }
//!
//! // Whatever the UKI holds, the start is refused before anything else.
//! let stopped = atomos_stub::start(&mut Registered, atomos_pe::read(&[]), &[]);
//! assert_eq!(stopped, Stopped::Registered);
//! ```

#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod device_path;
pub mod initrd;
pub mod kernel;
pub mod options;
pub mod variables;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use atomos_initramfs::{Content, Initramfs};
use atomos_pe::{self as pe, Headers};
use atomos_uefi_identifiers::Variable;

use crate::initrd::Initrd;
use crate::kernel::Plan;

/// What the stub says it is, in `StubInfo` and in its own section
/// ([`NAMED`]): `atomos-stub` and its version.
pub const NAME: &str = concat!("atomos-stub ", env!("CARGO_PKG_VERSION"));

/// The section of the program that names it, which a build reads to know
/// which stub a UKI is laid out on (REQ-BOOT-278).
pub const NAME_SECTION: &str = ".stub";

/// [`NAME`]'s bytes, as the section [`NAME_SECTION`] holds them.
pub const NAMED: [u8; NAME.len()] = named();

/// [`NAME`]'s bytes in an array of their own length, which a section's
/// contents are laid out as.
const fn named() -> [u8; NAME.len()] {
    let mut named = [0; NAME.len()];
    let bytes = NAME.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        named[at] = bytes[at];
        at += 1;
    }
    named
}

/// The PCR the UKI is measured into: systemd's `TPM2_PCR_KERNEL_BOOT`.
pub const KERNEL_BOOT_PCR: u32 = 11;

/// The PCR a profile other than the first is measured into: systemd's
/// `TPM2_PCR_KERNEL_CONFIG`, which every seal of atomos binds to noughts.
pub const KERNEL_CONFIG_PCR: u32 = 12;

/// `EV_EVENT_TAG` (TCG PC Client Platform Firmware Profile, section
/// 10.4.1): a tagged event, the profile's
/// number (decision 0260 as measured on Debian's 257.13).
pub const EVENT_TAG: u32 = 0x0000_0006;

/// The tag of the profile's event (`taggedEventID`), atomos's own:
/// "ATOM".
pub const PROFILE_TAG: u32 = u32::from_be_bytes(*b"ATOM");

/// One measurement: what is hashed into the PCR, and what the event log
/// records of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Event<'a> {
    /// The PCR.
    pub pcr: u32,
    /// The event's type.
    pub kind: u32,
    /// What is hashed, by every bank the TPM has, and extended.
    pub hashed: &'a [u8],
    /// What the log records as the event's data.
    pub recorded: &'a [u8],
}

/// What a measurement came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Measured {
    /// Hashed, extended and logged.
    Extended,
    /// Hashed and extended, and not logged: the event log is full
    /// (`EFI_VOLUME_FULL`, TCG EFI Protocol Specification, section 6.6.5).
    /// The PCR holds the measurement; a reader of the log cannot replay
    /// it.
    Unlogged,
    /// The machine has no TPM the firmware offers: nothing is measured.
    NoTpm,
}

/// A status the firmware answered a call with, one of its errors, as UEFI
/// 2.11 Appendix D numbers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status(pub usize);

impl core::fmt::Display for Status {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "status {:#x}", self.0)
    }
}

/// What the firmware does for the stub: every call the stub makes of it,
/// which the binding makes through the firmware's tables.
pub trait Firmware {
    /// Writes `line` and a line's end on the console.
    fn say(&mut self, line: &str);

    /// Whether an initrd is registered already: a handle with the Linux
    /// kernel's initrd media device path and `LoadFile2` installed.
    fn initrd_registered(&mut self) -> bool;

    /// Measures `event`.
    ///
    /// # Errors
    ///
    /// The firmware's status where the TPM refused it.
    fn measure(&mut self, event: &Event<'_>) -> Result<Measured, Status>;

    /// Whether `variable` is set.
    fn is_set(&mut self, variable: &Variable) -> bool;

    /// Sets `variable` to `data`, with [`variables::ATTRIBUTES`].
    ///
    /// # Errors
    ///
    /// The firmware's status where it refused.
    fn set(&mut self, variable: &Variable, data: &[u8]) -> Result<(), Status>;

    /// The unique GUID of the GPT partition the UKI was started from, as
    /// its entry stores it; none where it was started from no such
    /// partition.
    fn partition(&mut self) -> Option<[u8; 16]>;

    /// Registers `initrd`, loads `kernel` as `plan` lays it out, gives it
    /// `command_line` -- UCS-2 with its nought -- as its load options, and
    /// calls its entry; once it returns, takes back what it registered and
    /// installed. Returns only where the kernel was not started or
    /// returned: the firmware's status of the call that refused, or what
    /// the kernel returned with.
    fn start(
        &mut self,
        initrd: &Initrd<'_>,
        plan: &Plan,
        kernel: &[u8],
        command_line: &[u8],
    ) -> Status;
}

atomos_error::error! {
    /// Why the stub stopped: the start refused, or the kernel returned.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Stopped {
        /// An initrd is registered already (REQ-BOOT-272).
        #[error(
            "an initrd is registered already, by a program started before this one; this UKI starts \
         with its own initrd alone, so the start is refused"
        )]
        Registered,
        /// The load options name no profile that can be started: its text
        /// said here, the cause no caller inspects.
        #[error("{0}")]
        Options(options::Error),
        /// The UKI this stub is part of cannot be read as loaded.
        #[error("the UKI cannot be read as the firmware loaded it: {0}")]
        Unreadable(pe::Error),
        /// The UKI carries no such profile, or a section it measures is
        /// larger loaded than held.
        #[error("{0}")]
        Sections(pe::uki::Error),
        /// The UKI carries no kernel.
        #[error("the UKI carries no .linux section: there is no kernel to start")]
        NoKernel,
        /// The kernel cannot be started.
        #[error("{0}")]
        Kernel(kernel::Error),
        /// The archive of the policy cannot be written.
        #[error("the signed PCR policy cannot be laid into an archive: {0}")]
        Policy(atomos_initramfs::Error),
        /// The firmware refused the kernel's start, or the kernel returned.
        #[error("the kernel was not started, or returned, with {0}")]
        Returned(Status),
    }
}

// Each cause of a stop is said in its text alone, never a source: the
// stub's one reader of a stop is its console's line and the status it
// answers the firmware with (§6 causes, a text only read).
impl From<options::Error> for Stopped {
    fn from(error: options::Error) -> Self {
        Self::Options(error)
    }
}

impl From<pe::uki::Error> for Stopped {
    fn from(error: pe::uki::Error) -> Self {
        Self::Sections(error)
    }
}

impl From<kernel::Error> for Stopped {
    fn from(error: kernel::Error) -> Self {
        Self::Kernel(error)
    }
}

/// Starts the kernel of `image`, the UKI this stub is part of as the
/// firmware loaded it, in the profile `options`, the load options as
/// handed, name -- through `firmware`; returns only where it stops, having
/// said why on the console.
pub fn start(
    firmware: &mut impl Firmware,
    image: Result<Headers<'_>, pe::Error>,
    options: &[u8],
) -> Stopped {
    let stopped =
        started(firmware, image, options).map_or_else(|stopped| stopped, Stopped::Returned);
    firmware.say(&format!("atomos-stub: {stopped}"));
    stopped
}

/// [`start`], to the kernel's start: what it returned, or why it was not
/// started.
fn started(
    firmware: &mut impl Firmware,
    image: Result<Headers<'_>, pe::Error>,
    options: &[u8],
) -> Result<Status, Stopped> {
    if firmware.initrd_registered() {
        return Err(Stopped::Registered);
    }
    let profile = options::read(options)?;
    let sections = image.map_err(Stopped::Unreadable)?.sections;
    let measurements = pe::uki::measured(&sections, profile)?;
    let measured = measure(firmware, &measurements, profile);
    say_what_it_is(firmware, profile, measured);
    let seen = |word: &str| {
        pe::uki::located(&sections, word, profile)
            .map(|found| found.map(|found| found.stored))
            .map_err(pe::uki::Error::from)
    };
    // Empty is not there, as the model measures it.
    let carried = |word: &str| seen(word).map(|found| found.filter(|bytes| !bytes.is_empty()));
    let policy = policy(carried(".pcrsig")?, carried(".pcrpkey")?)?;
    let initrd = Initrd::of(&[seen(".initrd")?.unwrap_or_default(), &policy]);
    let kernel = seen(".linux")?.ok_or(Stopped::NoKernel)?;
    let plan = kernel::plan(kernel)?;
    let command_line = variables::text(&String::from_utf8_lossy(
        seen(".cmdline")?.unwrap_or_default(),
    ));
    Ok(firmware.start(&initrd, &plan, kernel, &command_line))
}

/// Measures `measurements` into PCR 11, each its name with its nought and
/// then its content, each event described by the section's name in UTF-16
/// with its nought as systemd's stub describes it, and a `profile` other
/// than the first into PCR 12; whether PCR 11 was measured -- every one of
/// its measurements extended, and at least one. A machine without a TPM
/// measures nothing; a measurement the TPM refused is said, the rest of
/// PCR 11's is not asked for, and the start goes on, with nothing sealed to
/// PCR 11 opening in it. The profile is measured whatever PCR 11 came to,
/// so that a start of atomos Setup never leaves PCR 12 at noughts where the
/// TPM takes a measurement (decision 0260), and what PCR 12 came to says
/// nothing of PCR 11.
fn measure(
    firmware: &mut impl Firmware,
    measurements: &[pe::uki::Measurement<'_>],
    profile: u32,
) -> bool {
    let mut extended = !measurements.is_empty();
    'sections: for measurement in measurements {
        let described = variables::text(measurement.word());
        for hashed in [measurement.named.as_bytes(), measurement.data] {
            let event = Event {
                pcr: KERNEL_BOOT_PCR,
                kind: pe::uki::EVENT,
                hashed,
                recorded: &described,
            };
            if !extend(firmware, &event) {
                extended = false;
                break 'sections;
            }
        }
    }
    if profile != 0 {
        let number = variables::number(profile);
        let event = Event {
            pcr: KERNEL_CONFIG_PCR,
            kind: EVENT_TAG,
            hashed: &number,
            recorded: &tagged(&number),
        };
        extend(firmware, &event);
    }
    extended
}

/// Whether `event` was extended; a refusal said.
fn extend(firmware: &mut impl Firmware, event: &Event<'_>) -> bool {
    match firmware.measure(event) {
        Ok(Measured::Extended) => true,
        Ok(Measured::Unlogged) => {
            firmware.say(&format!(
                "atomos-stub: a measurement extended PCR {} and was not logged, the event log \
                 being full: the log no longer replays to the PCR",
                event.pcr
            ));
            true
        }
        Ok(Measured::NoTpm) => false,
        Err(Status(code)) => {
            firmware.say(&format!(
                "atomos-stub: the TPM refused a measurement into PCR {} (status {code:#x}): \
                 nothing sealed to the image opens in this start",
                event.pcr
            ));
            false
        }
    }
}

/// `data` as a tagged event records it (`TCG_PCClientTaggedEvent`): the
/// tag, the data's length, the data.
fn tagged(data: &[u8]) -> Vec<u8> {
    let length = u32::try_from(data.len()).unwrap_or(u32::MAX);
    [&PROFILE_TAG.to_le_bytes()[..], &length.to_le_bytes(), data].concat()
}

/// Sets the variables the system reads of this start: which stub, what it
/// does, the profile, the PCR it measured into where it measured, and the
/// partition it was started from where no loader said it.
fn say_what_it_is(firmware: &mut impl Firmware, profile: u32, measured: bool) {
    set(firmware, &Variable::STUB_INFO, &variables::text(NAME));
    set(firmware, &Variable::STUB_FEATURES, &variables::features());
    set(
        firmware,
        &Variable::STUB_PROFILE,
        &variables::number(profile),
    );
    if measured {
        set(
            firmware,
            &Variable::STUB_PCR_KERNEL_IMAGE,
            &variables::number(KERNEL_BOOT_PCR),
        );
    }
    if !firmware.is_set(&Variable::LOADER_DEVICE_PART_UUID)
        && let Some(guid) = firmware.partition()
    {
        set(
            firmware,
            &Variable::LOADER_DEVICE_PART_UUID,
            &variables::text(&variables::partition(guid)),
        );
    }
}

/// Sets `variable` to `data`; a variable the firmware does not take is
/// said, and the start goes on.
fn set(firmware: &mut impl Firmware, variable: &Variable, data: &[u8]) {
    if let Err(Status(code)) = firmware.set(variable, data) {
        firmware.say(&format!(
            "atomos-stub: the firmware did not set {variable} (status {code:#x})"
        ));
    }
}

/// The archive of the signed PCR policy: `signature` and `key`, `.pcrsig`'s
/// and `.pcrpkey`'s bytes as the profile sees them, each a file under
/// `/.extra` where the profile carries it (decision 0260: atomos Setup's
/// carries the key alone); none where it carries neither.
fn policy(signature: Option<&[u8]>, key: Option<&[u8]>) -> Result<Vec<u8>, Stopped> {
    use atomos_image_names::policy::{FROM, KEY, SIGNATURE};
    let mut archive = Initramfs::new();
    let mut laid = false;
    for (name, bytes) in [(SIGNATURE, signature), (KEY, key)] {
        if let Some(bytes) = bytes {
            archive
                .add(
                    &format!("{FROM}/{name}"),
                    0o444,
                    Content::File(bytes.to_vec()),
                )
                .map_err(Stopped::Policy)?;
            laid = true;
        }
    }
    let mut written = Vec::new();
    if laid {
        archive.write(&mut written).map_err(Stopped::Policy)?;
    }
    Ok(written)
}

#[cfg(test)]
mod tests;

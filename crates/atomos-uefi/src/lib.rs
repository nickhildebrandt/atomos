// SPDX-License-Identifier: Apache-2.0

//! The UEFI firmware's interface, bound for atomos's own stub: the one
//! binding crate of the firmware's calls and tables (the coordinator's
//! grant of 2027-01-01, D-20270101-0915, under D-20261227-1526-33;
//! CONTRIBUTING §3, "The firmware's interface"), and the program
//! `atomos-stub` it builds.
//!
//! The calls and tables are `raw`'s, each declared by hand from the section
//! of UEFI 2.11 that defines it and wrapped there; this root, which holds
//! no `unsafe`, is the layer that turns them into what the stub asks of a
//! firmware, [`atomos_stub::Firmware`] -- the stub's whole decision is
//! `atomos-stub`'s, proven on the build host without any firmware. What
//! each item reaches is named in its documentation, by the specification's
//! name of the call or the table.
//!
//! The program's entry is `raw`'s `efi_main`, `EFI_IMAGE_ENTRY_POINT`
//! (UEFI 2.11 section 4.1.1): the tables made of what the firmware hands
//! it, `started` over them. Built for `x86_64-unknown-uefi` alone
//! (CONTRIBUTING §2, "The firmware's target"), without the standard
//! library.

#![deny(unsafe_code)]
#![cfg_attr(not(test), no_std)]

extern crate alloc;

mod raw;

use alloc::format;
use alloc::vec::Vec;

use atomos_stub::initrd::Initrd;
use atomos_stub::kernel::Plan;
use atomos_stub::{Firmware, Measured, Status, Stopped};
use atomos_uefi_identifiers::{Variable, Vendor};

/// The firmware as the stub asks it: the tables the entry was handed and
/// the image it was started as.
#[derive(Debug)]
struct Machine {
    tables: raw::Tables,
    loaded: raw::Loaded,
}

/// The stub, started over `tables`: the allocator served, the image read
/// as the firmware loaded it (`atomos_pe::loaded`), the stub's decision
/// made; the status the firmware is answered with, where it stops.
fn started(tables: &raw::Tables) -> raw::Status {
    raw::serve(tables);
    let Some(loaded) = tables.loaded_image() else {
        tables.output_string(&raw::ucs2(
            "atomos-stub: the firmware names no loaded image of this program\r\n",
        ));
        return raw::LOAD_ERROR;
    };
    let image = loaded.image();
    let options = loaded.load_options();
    let mut machine = Machine {
        tables: *tables,
        loaded,
    };
    answer(&atomos_stub::start(&mut machine, image, options))
}

/// The status the firmware is answered with where the stub stopped: a
/// registered initrd refused as a violation of its security, what the
/// kernel returned with, or the image not loaded.
fn answer(stopped: &Stopped) -> raw::Status {
    match stopped {
        Stopped::Registered => raw::SECURITY_VIOLATION,
        Stopped::Returned(Status(status)) => *status,
        _ => raw::LOAD_ERROR,
    }
}

/// `vendor`'s GUID, as the firmware's calls take it, from its text: five
/// groups of hexadecimal digits, the first three read as numbers
/// (`EFI_GUID`, UEFI 2.11 Appendix A).
fn guid(vendor: Vendor) -> Option<raw::Guid> {
    let mut groups = vendor.word().split('-');
    let mut next = |digits: usize| {
        groups
            .next()
            .filter(|group| group.len() == digits)
            .and_then(|group| u64::from_str_radix(group, 16).ok())
    };
    let (data1, data2, data3) = (next(8)?, next(4)?, next(4)?);
    let clock = next(4)?.to_be_bytes();
    let node = next(12)?.to_be_bytes();
    Some(raw::Guid {
        data1: u32::try_from(data1).ok()?,
        data2: u16::try_from(data2).ok()?,
        data3: u16::try_from(data3).ok()?,
        data4: [
            clock[6], clock[7], node[2], node[3], node[4], node[5], node[6], node[7],
        ],
    })
}

/// What the stub says where an initrd was registered after it looked
/// and before it registered its own (REQ-BOOT-272): the start refused, and
/// why.
const LATE_INITRD: &str = "atomos-stub: an initrd was registered by another program while this \
                           one started; this UKI starts with its own initrd alone, so the start \
                           is refused";

/// `EFI_TCG2_EVENT` (TCG EFI Protocol Specification, section 6.6.5) of
/// `pcr`, `kind` and `recorded`: its size, its header -- `HeaderSize`,
/// `HeaderVersion` 1, the PCR, the type, packed -- and the event's data.
fn tcg2_event(pcr: u32, kind: u32, recorded: &[u8]) -> Vec<u8> {
    /// The packed header's length: `HeaderSize`, `HeaderVersion`,
    /// `PCRIndex`, `EventType`.
    const HEADER: u32 = 4 + 2 + 4 + 4;
    let size = u32::try_from(recorded.len())
        .ok()
        .and_then(|length| length.checked_add(4 + HEADER))
        .unwrap_or(u32::MAX);
    [
        &size.to_le_bytes()[..],
        &HEADER.to_le_bytes(),
        &1u16.to_le_bytes(),
        &pcr.to_le_bytes(),
        &kind.to_le_bytes(),
        recorded,
    ]
    .concat()
}

impl Firmware for Machine {
    /// `ConOut->OutputString()` (UEFI 2.11 section 12.4.3).
    fn say(&mut self, line: &str) {
        self.tables
            .output_string(&raw::ucs2(&format!("{line}\r\n")));
    }

    /// `LocateDevicePath()` (section 7.3.10) of `LoadFile2` and the Linux
    /// kernel's initrd media path.
    fn initrd_registered(&mut self) -> bool {
        self.tables.initrd_registered()
    }

    /// `EFI_TCG2_PROTOCOL.HashLogExtendEvent()` (TCG EFI Protocol
    /// Specification, section 6.6.5).
    fn measure(&mut self, event: &atomos_stub::Event<'_>) -> Result<Measured, Status> {
        let recorded = tcg2_event(event.pcr, event.kind, event.recorded);
        match self.tables.hash_log_extend_event(event.hashed, &recorded) {
            None => Ok(Measured::NoTpm),
            Some(raw::SUCCESS) => Ok(Measured::Extended),
            Some(raw::VOLUME_FULL) => Ok(Measured::Unlogged),
            Some(status) => Err(Status(status)),
        }
    }

    /// `GetVariable()` (section 8.2.1), its size alone.
    fn is_set(&mut self, variable: &Variable) -> bool {
        guid(variable.vendor()).is_some_and(|vendor| {
            self.tables
                .variable_is_set(&raw::ucs2(variable.name().as_str()), &vendor)
        })
    }

    /// `SetVariable()` (section 8.2.3).
    fn set(&mut self, variable: &Variable, data: &[u8]) -> Result<(), Status> {
        let vendor = guid(variable.vendor()).ok_or(Status(raw::INVALID_PARAMETER))?;
        match self.tables.set_variable(
            &raw::ucs2(variable.name().as_str()),
            &vendor,
            atomos_stub::variables::ATTRIBUTES,
            data,
        ) {
            raw::SUCCESS => Ok(()),
            status => Err(Status(status)),
        }
    }

    /// The partition the image was loaded from, read from the device
    /// path of its `DeviceHandle` (section 10.3.5.1,
    /// [`atomos_stub::device_path::read`]).
    fn partition(&mut self) -> Option<[u8; 16]> {
        self.tables
            .device_path(self.loaded.device())
            .and_then(atomos_stub::device_path::read)
    }

    /// `AllocatePages()`; the initrd registered, its device path and
    /// `LoadFile2` in one `InstallMultipleProtocolInterfaces()`, before
    /// anything of the kernel's memory is protected
    /// (`EFI_MEMORY_ATTRIBUTE_PROTOCOL`); the kernel's
    /// `EFI_LOADED_IMAGE_PROTOCOL` installed and its entry called. Each is
    /// taken back where the kernel returns or is not called, its memory
    /// writable and not executable again before its pages are freed.
    fn start(
        &mut self,
        initrd: &Initrd<'_>,
        plan: &Plan,
        kernel: &[u8],
        command_line: &[u8],
    ) -> Status {
        let mut pages = match self
            .tables
            .allocate_pages(raw::LOADER_CODE, plan.size.div_ceil(raw::PAGE))
        {
            Ok(pages) => pages,
            Err(status) => return Status(status),
        };
        plan.lay(kernel, pages.bytes());
        let mut file = raw::InitrdFile::of(initrd);
        let registered = if initrd.is_empty() {
            None
        } else {
            match self.tables.register_initrd(&mut file) {
                Ok(registered) => Some(registered),
                // Registered after the stub looked: refused as one before
                // (REQ-BOOT-272), saying so and why.
                Err(raw::ALREADY_STARTED) => {
                    self.say(LATE_INITRD);
                    return Status(raw::SECURITY_VIOLATION);
                }
                Err(status) => return Status(status),
            }
        };
        self.protect(&pages, plan);
        let mut loaded = self
            .loaded
            .of_the_kernel(&self.tables, &pages, command_line);
        // Looked at again right before the kernel's entry, whatever the
        // initrd: one registered while the stub started -- beside an empty
        // initrd, which registers nothing to be refused against, or on a
        // handle other than the stub's -- is refused as one before
        // (REQ-BOOT-272).
        let status =
            if self.tables.initrd_handle() == registered.as_ref().map(raw::Registered::handle) {
                self.tables.start_kernel(&pages, plan.entry, &mut loaded)
            } else {
                self.say(LATE_INITRD);
                raw::SECURITY_VIOLATION
            };
        self.unprotect(&pages, plan);
        drop(registered);
        Status(status)
    }
}

impl Machine {
    /// Gives each range of the kernel's memory the attributes of what it
    /// is, through `EFI_MEMORY_ATTRIBUTE_PROTOCOL` (section 37.7), where the
    /// firmware has it: code read-only and executable, the rest not
    /// executable. A range the firmware refuses is said; the start goes on
    /// as the firmware left the memory.
    fn protect(&mut self, pages: &raw::Pages, plan: &Plan) {
        let Some(attributes) = self.tables.memory_attribute() else {
            return;
        };
        for (range, executable) in plan.protections() {
            let (base, length) = (pages.address() + range.start as u64, range.len() as u64);
            let answered = if executable {
                [
                    attributes.clear(base, length, raw::NOT_EXECUTABLE),
                    attributes.set(base, length, raw::READ_ONLY),
                ]
            } else {
                [
                    attributes.set(base, length, raw::NOT_EXECUTABLE),
                    raw::SUCCESS,
                ]
            };
            if let Some(status) = answered.into_iter().find(|status| *status != raw::SUCCESS) {
                self.say(&format!(
                    "atomos-stub: the firmware did not protect the kernel's memory at {:#x} ({})",
                    range.start,
                    Status(status)
                ));
            }
        }
    }

    /// Gives the kernel's memory back the attributes of memory anyone may
    /// write, before its pages go back to the firmware: not read-only and
    /// not executable, as `AllocatePages()` hands data out. Where the
    /// kernel returned or was not called, the next program the firmware
    /// starts may be handed these pages and write them. A range the
    /// firmware refuses is said.
    fn unprotect(&mut self, pages: &raw::Pages, plan: &Plan) {
        let Some(attributes) = self.tables.memory_attribute() else {
            return;
        };
        for (range, _) in plan.protections() {
            let (base, length) = (pages.address() + range.start as u64, range.len() as u64);
            let answered = [
                attributes.clear(base, length, raw::READ_ONLY),
                attributes.set(base, length, raw::NOT_EXECUTABLE),
            ];
            if let Some(status) = answered.into_iter().find(|status| *status != raw::SUCCESS) {
                self.say(&format!(
                    "atomos-stub: the firmware did not make the kernel's memory at {:#x} \
                     writable again ({})",
                    range.start,
                    Status(status)
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use alloc::vec::Vec;
    use core::ptr;

    use atomos_stub::initrd::Initrd;
    use atomos_stub::kernel::{Placed, Plan};
    use atomos_stub::{Event, Firmware, Measured, Status, Stopped};
    use atomos_uefi_identifiers::{Variable, Vendor};

    use super::{Machine, answer, guid, raw, started, tcg2_event};
    use raw::tests::{fake, loaded_image, tables};

    /// The test's firmware's machine, started as an image of `bytes` with
    /// the load options `options`.
    fn machine(bytes: &'static mut [u8], options: &'static [u8]) -> Machine {
        let loaded = Box::leak(Box::new(raw::LoadedImage {
            load_options_size: u32::try_from(options.len()).expect("short options"),
            load_options: options.as_ptr().cast(),
            ..loaded_image(bytes)
        }));
        fake(|fake| fake.loaded = Some(ptr::from_mut(loaded) as usize));
        let tables = tables();
        let loaded = tables.loaded_image().expect("the image's");
        Machine { tables, loaded }
    }

    /// What the test's console was handed, as text.
    fn said() -> Vec<alloc::string::String> {
        fake(|fake| {
            fake.said
                .iter()
                .map(|units| alloc::string::String::from_utf16_lossy(units))
                .collect()
        })
    }

    /// Verifies: REQ-BOOT-272. Technique: partition -- no loaded image, an
    /// initrd registered, an image that is no PE image. Oracle: UEFI 2.11
    /// section 4.1.1 and the requirement -- each stop said on the console
    /// and answered, a registered initrd as a violation of the firmware's
    /// security, before anything else is asked.
    #[test]
    fn the_entry_stops_saying_why_where_it_cannot_start() {
        assert_eq!(started(&tables()), raw::LOAD_ERROR);
        assert!(said()[0].contains("no loaded image"), "{:?}", said());
        let unreadable = machine(Box::leak(alloc::vec![0u8; 0x1000].into_boxed_slice()), b"");
        fake(|fake| fake.registered = true);
        assert_eq!(started(&unreadable.tables), raw::SECURITY_VIOLATION);
        assert!(fake(
            |fake| fake.measured.is_empty() && fake.variables.is_empty()
        ));
        fake(|fake| fake.registered = false);
        assert_eq!(started(&unreadable.tables), raw::LOAD_ERROR);
        assert!(
            said()
                .last()
                .is_some_and(|line| line.starts_with("atomos-stub: ")),
            "{:?}",
            said()
        );
    }

    /// Verifies: REQ-BOOT-273, REQ-BOOT-274. Technique: partition -- no
    /// TPM, a TPM that extends, one whose log is full, one that refuses; a
    /// variable set and one not; a partition's GUID from the device path.
    /// Oracle: the TCG EFI Protocol Specification, section 6.6.5, and UEFI
    /// 2.11 sections 8.2 and 10.3.5.1 -- the measurement's data and event
    /// handed over whole, `EFI_VOLUME_FULL` an extend not logged, the
    /// variable's name, vendor and attributes, the GPT partition's
    /// signature.
    #[test]
    fn the_machine_measures_sets_and_names_as_the_firmware_answers() {
        let mut machine = machine(Box::leak(alloc::vec![0u8; 0x1000].into_boxed_slice()), b"");
        let event = Event {
            pcr: 11,
            kind: 0x0D,
            hashed: b".linux\0",
            recorded: b".linux\0",
        };
        assert_eq!(machine.measure(&event), Ok(Measured::NoTpm));
        fake(|fake| fake.tpm = Some(raw::SUCCESS));
        assert_eq!(machine.measure(&event), Ok(Measured::Extended));
        assert_eq!(
            fake(|fake| fake.measured.clone()),
            [(b".linux\0".to_vec(), tcg2_event(11, 0x0D, b".linux\0"))]
        );
        fake(|fake| fake.tpm = Some(raw::VOLUME_FULL));
        assert_eq!(machine.measure(&event), Ok(Measured::Unlogged));
        fake(|fake| fake.tpm = Some(raw::UNSUPPORTED));
        assert_eq!(machine.measure(&event), Err(Status(raw::UNSUPPORTED)));
        assert!(!machine.is_set(&Variable::STUB_INFO));
        assert_eq!(machine.set(&Variable::STUB_INFO, b"x\0"), Ok(()));
        assert!(machine.is_set(&Variable::STUB_INFO));
        fake(|fake| fake.refused_variables = Some(raw::UNSUPPORTED));
        assert_eq!(
            machine.set(&Variable::STUB_PROFILE, b"1\0"),
            Err(Status(raw::UNSUPPORTED))
        );
        fake(|fake| fake.refused_variables = None);
        let (_, vendor, attributes, data) = fake(|fake| fake.variables[0].clone());
        assert_eq!(
            (vendor, attributes, data),
            (
                0x4A67_B082,
                atomos_stub::variables::ATTRIBUTES,
                b"x\0".to_vec()
            )
        );
        assert_eq!(machine.partition(), None);
        // The device's path to its GPT partition, as OVMF lays it out.
        let mut path = alloc::vec![4u8, 1, 42, 0, 1, 0, 0, 0];
        path.resize(24, 0);
        path.extend_from_slice(&[2; 16]);
        path.extend_from_slice(&[2, 2, 0x7F, 0xFF, 4, 0]);
        let path: &'static [u8] = Box::leak(path.into_boxed_slice());
        fake(|fake| fake.device_path = Some(path.as_ptr() as usize));
        assert_eq!(machine.partition(), Some([2; 16]));
        machine.say("a line");
        assert_eq!(
            said().last().map(alloc::string::String::as_str),
            Some("a line\r\n")
        );
    }

    /// A kernel's plan of two sections, code and data, each its own page,
    /// NX-compatible, its entry past its memory.
    fn two_sections() -> Plan {
        Plan {
            size: 0x3000,
            headers: 0x200,
            sections: Vec::from([
                Placed {
                    from: 0x200..0x400,
                    at: 0x1000..0x1200,
                    executable: true,
                },
                Placed {
                    from: 0x400..0x400,
                    at: 0x2000..0x2100,
                    executable: false,
                },
            ]),
            entry: 0x3000,
            protected: true,
        }
    }

    /// Verifies: REQ-BOOT-272, REQ-BOOT-277. Technique: partition -- the
    /// initrd's registration refused, and refused as one already there.
    /// Oracle: UEFI 2.11 sections 7.3.16 and 37.7 -- nothing of the
    /// kernel's memory protected before its initrd is registered, its
    /// pages given back; an initrd registered after the stub looked is
    /// answered `EFI_SECURITY_VIOLATION`, as one before it is.
    #[test]
    fn the_initrd_is_registered_before_anything_of_the_kernel_is_protected() {
        let mut machine = machine(Box::leak(alloc::vec![0u8; 0x1000].into_boxed_slice()), b"");
        let plan = two_sections();
        let kernel = [0x90u8; 0x400];
        let parts: [&[u8]; 1] = [b"INITRD"];
        let initrd = Initrd::of(&parts);
        // The initrd's registration refused: nothing of the kernel's
        // memory was protected, and its pages are given back.
        fake(|fake| {
            fake.attributes = true;
            fake.refused_installs = Some((0, raw::INVALID_PARAMETER));
        });
        assert_eq!(
            machine.start(&initrd, &plan, &kernel, b""),
            Status(raw::INVALID_PARAMETER)
        );
        fake(|fake| {
            assert!(fake.allocated.is_empty(), "the pages given back");
            assert_eq!(fake.attributed, [], "nothing protected");
            fake.refused_installs = None;
            // An initrd registered after the stub looked.
            fake.registered = true;
        });
        assert_eq!(
            machine.start(&initrd, &plan, &kernel, b""),
            Status(raw::SECURITY_VIOLATION)
        );
        assert_eq!(
            said().last().map(alloc::string::String::as_str),
            Some(
                "atomos-stub: an initrd was registered by another program while this one \
                 started; this UKI starts with its own initrd alone, so the start is refused\r\n"
            )
        );
        fake(|fake| assert!(fake.installed.is_empty() && fake.attributed.is_empty()));
    }

    /// Verifies: REQ-BOOT-272. Technique: partition -- an empty initrd,
    /// which registers nothing, with an initrd registered by another program
    /// after the stub looked, and with none. Oracle: REQ-BOOT-272 -- the
    /// initrd looked at again right before the kernel's entry, whatever the
    /// stub's own: one registered is answered `EFI_SECURITY_VIOLATION`,
    /// saying so, the kernel's entry never called and its pages given back;
    /// with none the start goes on to the entry.
    #[test]
    fn an_initrd_registered_beside_an_empty_one_is_refused_before_the_kernel() {
        let mut machine = machine(Box::leak(alloc::vec![0u8; 0x1000].into_boxed_slice()), b"");
        let plan = two_sections();
        let kernel = [0x90u8; 0x400];
        let parts: [&[u8]; 0] = [];
        let initrd = Initrd::of(&parts);
        assert!(initrd.is_empty());
        fake(|fake| fake.registered = true);
        assert_eq!(
            machine.start(&initrd, &plan, &kernel, b""),
            Status(raw::SECURITY_VIOLATION)
        );
        assert_eq!(
            said().last().map(alloc::string::String::as_str),
            Some(
                "atomos-stub: an initrd was registered by another program while this one \
                 started; this UKI starts with its own initrd alone, so the start is refused\r\n"
            )
        );
        fake(|fake| {
            assert_eq!(fake.entered, None, "the kernel's entry never called");
            assert!(fake.allocated.is_empty(), "the pages given back");
            assert!(fake.installed.is_empty(), "nothing registered");
            fake.registered = false;
        });
        // None registered: the start goes on to the entry, which this plan
        // puts past the kernel's memory.
        assert_eq!(
            machine.start(&initrd, &plan, &kernel, b""),
            Status(raw::LOAD_ERROR)
        );
    }

    /// Verifies: REQ-BOOT-275, REQ-BOOT-277. Technique: partition -- pages
    /// refused, a kernel laid out, protected, its initrd registered and
    /// its entry past its memory; no memory attribute protocol, and one
    /// that refuses. Oracle: UEFI 2.11 sections 7.2, 7.3 and 37.7 -- the
    /// kernel's memory taken and given back, its code read-only and
    /// executable and the rest not executable while the kernel may run,
    /// writable and not executable again before its pages are freed; the
    /// initrd's two protocols installed and taken back, and an entry past
    /// the memory never called.
    #[test]
    fn the_machine_lays_out_protects_registers_and_takes_back_the_kernel() {
        let mut machine = machine(Box::leak(alloc::vec![0u8; 0x1000].into_boxed_slice()), b"");
        let plan = two_sections();
        let kernel = [0x90u8; 0x400];
        let parts: [&[u8]; 1] = [b"INITRD"];
        let initrd = Initrd::of(&parts);
        fake(|fake| fake.refused_pages = Some(raw::UNSUPPORTED));
        assert_eq!(
            machine.start(&initrd, &plan, &kernel, b""),
            Status(raw::UNSUPPORTED)
        );
        fake(|fake| {
            fake.refused_pages = None;
            fake.attributes = true;
            fake.freed.clear();
        });
        let status = machine.start(&initrd, &plan, &kernel, b"q\0u\0\0\0");
        assert_ne!(
            status,
            Status(raw::SUCCESS),
            "an entry past the memory is not called"
        );
        fake(|fake| {
            assert!(fake.entered.is_none());
            assert!(fake.allocated.is_empty(), "the kernel's pages given back");
            assert_eq!(fake.freed.len(), 1);
            let base = fake.freed[0].0;
            assert_eq!(
                fake.attributed,
                [
                    (false, base + 0x1000, 0x1000, raw::NOT_EXECUTABLE),
                    (true, base + 0x1000, 0x1000, raw::READ_ONLY),
                    (true, base + 0x2000, 0x1000, raw::NOT_EXECUTABLE),
                    // Writable again and not executable, before the free.
                    (false, base + 0x1000, 0x1000, raw::READ_ONLY),
                    (true, base + 0x1000, 0x1000, raw::NOT_EXECUTABLE),
                    (false, base + 0x2000, 0x1000, raw::READ_ONLY),
                    (true, base + 0x2000, 0x1000, raw::NOT_EXECUTABLE),
                ]
            );
            assert_eq!(
                fake.installed.len(),
                2,
                "the initrd's device path and LoadFile2"
            );
            assert_eq!(fake.uninstalled.len(), 2, "both taken back");
        });
        // No initrd: nothing registered; a registration refused stops.
        fake(|fake| {
            fake.installed.clear();
            fake.uninstalled.clear();
        });
        let _ = machine.start(&Initrd::of(&[]), &plan, &kernel, b"");
        assert!(fake(|fake| fake.installed.is_empty()));
        // No memory attribute protocol: nothing asked of it.
        fake(|fake| {
            fake.attributes = false;
            fake.attributed.clear();
        });
        let _ = machine.start(&Initrd::of(&[]), &plan, &kernel, b"");
        fake(|fake| {
            assert_eq!(fake.attributed, []);
            fake.attributes = true;
        });
        // Protection refused: said, and the start goes on.
        fake(|fake| fake.refused_attributes = Some(raw::UNSUPPORTED));
        let _ = machine.start(&Initrd::of(&[]), &plan, &kernel, b"");
        assert!(
            said()
                .iter()
                .any(|line| line.contains("did not protect the kernel's memory at 0x1000")),
            "{:?}",
            said()
        );
        assert!(
            said()
                .iter()
                .any(|line| line
                    .contains("did not make the kernel's memory at 0x1000 writable again")),
            "{:?}",
            said()
        );
    }

    /// Verifies: REQ-BOOT-274. Technique: syntax, every vendor named.
    /// Oracle: UEFI 2.11 Appendix A -- the text's first three groups are
    /// numbers, the last two bytes as written.
    #[test]
    fn a_vendor_s_guid_is_read_from_its_text_as_uefi_lays_it_out() {
        assert_eq!(
            guid(Vendor::BOOT_LOADER_INTERFACE),
            Some(raw::Guid {
                data1: 0x4A67_B082,
                data2: 0x0A4C,
                data3: 0x41CF,
                data4: [0xB6, 0xC7, 0x44, 0x0B, 0x29, 0xBB, 0x8C, 0x4F],
            })
        );
        for vendor in [
            Vendor::GLOBAL,
            Vendor::IMAGE_SECURITY_DATABASE,
            Vendor::LINUX_CRASH,
        ] {
            assert!(guid(vendor).is_some(), "{vendor:?}");
        }
    }

    /// Verifies: REQ-BOOT-273. Technique: syntax. Oracle: the TCG EFI
    /// Protocol Specification, section 6.6.5 -- the size, the packed
    /// header of fourteen bytes, version 1, then the event's data.
    #[test]
    fn a_tcg2_event_is_its_size_its_packed_header_and_its_data() {
        assert_eq!(
            tcg2_event(11, 0x0D, b".linux\0"),
            [
                &25u32.to_le_bytes()[..],
                &14u32.to_le_bytes(),
                &1u16.to_le_bytes(),
                &11u32.to_le_bytes(),
                &0x0Du32.to_le_bytes(),
                b".linux\0",
            ]
            .concat()
        );
    }

    /// Verifies: REQ-BOOT-272. Technique: partition. Oracle: the
    /// requirement -- a registered initrd answers the firmware with a
    /// violation of its security, a kernel's own status is handed back,
    /// every other stop is a load error.
    #[test]
    fn the_firmware_is_answered_by_why_the_stub_stopped() {
        assert_eq!(answer(&Stopped::Registered), raw::SECURITY_VIOLATION);
        assert_eq!(answer(&Stopped::Returned(Status(7))), 7);
        assert_eq!(answer(&Stopped::NoKernel), raw::LOAD_ERROR);
    }
}

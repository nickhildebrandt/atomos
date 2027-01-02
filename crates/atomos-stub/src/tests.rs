// SPDX-License-Identifier: Apache-2.0

//! The stub's whole decision, on the build host, over a firmware of the
//! test's own that records every call.

use atomos_pe::{self as pe, uki};
use atomos_uefi_identifiers::Variable;
use proptest::prelude::*;

use super::initrd::Initrd;
use super::kernel::Plan;
use super::{
    EVENT_TAG, Event, Firmware, Measured, NAME, NAMED, PROFILE_TAG, Status, Stopped, kernel, start,
    variables,
};

/// Where the test images' section table begins: after a DOS header whose
/// 0x3c points at 0x40, the signature, the file header and a PE32+
/// optional header of sixteen directories.
const TABLE: usize = 0x40 + 4 + 20 + 240;

/// Where a test image's headers end and its first section starts, in the
/// file and loaded alike: a page.
const HEADERS: usize = 0x1000;

/// `IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ`, a UKI's section.
const DATA: u32 = 0x4000_0040;

/// `IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ`.
const CODE: u32 = 0x6000_0020;

/// A PE32+ image for x86-64 of `sections` -- each its name, its bytes and
/// its characteristics -- laid out alike in the file and loaded: each at a
/// page of its own from [`HEADERS`] on, its `VirtualSize` its length;
/// `entry` its entry and `dll` its `DllCharacteristics`.
fn image(sections: &[(&str, &[u8], u32)], entry: u32, dll: u16) -> Vec<u8> {
    let mut at = HEADERS;
    let mut placed = Vec::new();
    for (_, data, _) in sections {
        placed.push(at);
        at = (at + data.len()).next_multiple_of(0x1000).max(at + 0x1000);
    }
    let mut file = vec![0u8; at];
    file[..2].copy_from_slice(b"MZ");
    file[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    file[0x40..0x44].copy_from_slice(b"PE\0\0");
    let coff = 0x44;
    file[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    file[coff + 2..coff + 4]
        .copy_from_slice(&u16::try_from(sections.len()).expect("few").to_le_bytes());
    file[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
    let optional = coff + 20;
    file[optional..optional + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
    file[optional + 16..optional + 20].copy_from_slice(&entry.to_le_bytes());
    file[optional + 32..optional + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    file[optional + 36..optional + 40].copy_from_slice(&0x1000u32.to_le_bytes());
    file[optional + 56..optional + 60]
        .copy_from_slice(&u32::try_from(at).expect("small").to_le_bytes());
    file[optional + 60..optional + 64]
        .copy_from_slice(&u32::try_from(HEADERS).expect("small").to_le_bytes());
    file[optional + 70..optional + 72].copy_from_slice(&dll.to_le_bytes());
    file[optional + 108..optional + 112].copy_from_slice(&16u32.to_le_bytes());
    for (index, ((name, data, characteristics), start)) in sections.iter().zip(&placed).enumerate()
    {
        let entry = TABLE + index * 40;
        file[entry..entry + name.len()].copy_from_slice(name.as_bytes());
        let length = u32::try_from(data.len()).expect("small");
        let start32 = u32::try_from(*start).expect("small");
        file[entry + 8..entry + 12].copy_from_slice(&length.to_le_bytes());
        file[entry + 12..entry + 16].copy_from_slice(&start32.to_le_bytes());
        file[entry + 16..entry + 20].copy_from_slice(&length.to_le_bytes());
        file[entry + 20..entry + 24].copy_from_slice(&start32.to_le_bytes());
        file[entry + 36..entry + 40].copy_from_slice(&characteristics.to_le_bytes());
        file[*start..start + data.len()].copy_from_slice(data);
    }
    file
}

/// A kernel: one section of code, its entry in it, NX-compatible.
fn kernel_image() -> Vec<u8> {
    image(&[(".text", &[0xC3; 100], CODE)], 0x1010, pe::NX_COMPATIBLE)
}

/// What a test's firmware was asked, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Call {
    Said(String),
    Measured(u32, u32, Vec<u8>, Vec<u8>),
    Set(String, Vec<u8>),
    Started(Vec<u8>, Plan, Vec<u8>),
}

/// A firmware of the test's own.
#[derive(Debug, Default)]
struct Recorded {
    calls: Vec<Call>,
    registered: bool,
    /// The TPM's answer to each measurement, where the machine has one.
    tpm: Option<Result<Measured, usize>>,
    /// A PCR whose measurements the TPM refuses, where the rest it takes.
    refused_pcr: Option<u32>,
    set_refused: bool,
    loader_said: bool,
    partition: Option<[u8; 16]>,
    returned: usize,
}

impl Firmware for Recorded {
    fn say(&mut self, line: &str) {
        self.calls.push(Call::Said(line.to_owned()));
    }

    fn initrd_registered(&mut self) -> bool {
        self.registered
    }

    fn measure(&mut self, event: &Event<'_>) -> Result<Measured, Status> {
        match self.tpm {
            None => Ok(Measured::NoTpm),
            Some(Err(status)) => Err(Status(status)),
            Some(Ok(_)) if self.refused_pcr == Some(event.pcr) => {
                Err(Status(0x8000_0000_0000_0007))
            }
            Some(Ok(answer)) => {
                self.calls.push(Call::Measured(
                    event.pcr,
                    event.kind,
                    event.hashed.to_vec(),
                    event.recorded.to_vec(),
                ));
                Ok(answer)
            }
        }
    }

    fn is_set(&mut self, variable: &Variable) -> bool {
        self.loader_said && *variable == Variable::LOADER_DEVICE_PART_UUID
    }

    fn set(&mut self, variable: &Variable, data: &[u8]) -> Result<(), Status> {
        if self.set_refused {
            return Err(Status(0x8000_0000_0000_0008));
        }
        self.calls.push(Call::Set(
            variable.name().as_str().to_owned(),
            data.to_vec(),
        ));
        Ok(())
    }

    fn partition(&mut self) -> Option<[u8; 16]> {
        self.partition
    }

    fn start(
        &mut self,
        initrd: &Initrd<'_>,
        plan: &Plan,
        kernel: &[u8],
        command_line: &[u8],
    ) -> Status {
        let mut handed = vec![0; initrd.size()];
        initrd.fill(&mut handed);
        assert_eq!(kernel, kernel_image(), "the kernel is `.linux`'s bytes");
        self.calls
            .push(Call::Started(handed, plan.clone(), command_line.to_vec()));
        Status(self.returned)
    }
}

/// A UKI of `sections`, with `.linux` a kernel, in file layout.
fn uki(sections: &[(&str, &[u8])]) -> Vec<u8> {
    let kernel = kernel_image();
    let mut all: Vec<(&str, &[u8], u32)> =
        vec![(".text", &[0x90; 16], CODE), (".linux", &kernel, DATA)];
    all.extend(sections.iter().map(|(name, data)| (*name, *data, DATA)));
    image(&all, 0x1000, pe::NX_COMPATIBLE)
}

/// What `start` did with `file` and `options` on `firmware`.
fn started(firmware: &mut Recorded, file: &[u8], options: &str) -> Stopped {
    let options: Vec<u8> = options.encode_utf16().flat_map(u16::to_le_bytes).collect();
    start(firmware, pe::read(file), &options)
}

/// Verifies: REQ-BOOT-272. Technique: decision table -- an initrd
/// registered before the stub, whatever else holds. Oracle: the
/// requirement: the start is refused, said, and nothing is measured, set
/// or started.
#[test]
fn a_registered_initrd_refuses_the_start_before_anything_else() {
    let file = uki(&[(".cmdline", b"quiet")]);
    let mut firmware = Recorded {
        registered: true,
        tpm: Some(Ok(Measured::Extended)),
        ..Recorded::default()
    };
    let stopped = started(&mut firmware, &file, "@1");
    assert_eq!(stopped, Stopped::Registered);
    assert_eq!(
        firmware.calls,
        [Call::Said(
            "atomos-stub: an initrd is registered already, by a program started before this \
             one; this UKI starts with its own initrd alone, so the start is refused"
                .to_owned()
        )]
    );
}

/// Verifies: REQ-BOOT-273, REQ-BOOT-275, REQ-BOOT-276. Technique:
/// scenario. Oracle: the one model of what is measured
/// (`atomos_pe::uki::measured`), the requirements -- each measured
/// section's name with its nought and then its bytes into PCR 11 as
/// `EV_IPL`, in the model's order; the UKI's own initrd and the policy's
/// archive handed; the UKI's own command line, not the load options'.
#[test]
fn the_system_s_start_measures_sets_hands_on_and_starts_as_the_model_says() {
    let file = uki(&[
        (".osrel", b"ID=atomos\n"),
        (".cmdline", b"quiet"),
        (".initrd", b"07070100"),
        (".pcrsig", b"{\"sha256\":[]}"),
        (".pcrpkey", b"-----BEGIN PUBLIC KEY-----"),
    ]);
    let mut firmware = Recorded {
        tpm: Some(Ok(Measured::Extended)),
        partition: Some([0x11; 16]),
        returned: 0x8000_0000_0000_0001,
        ..Recorded::default()
    };
    let stopped = started(&mut firmware, &file, "init=/bin/sh");
    assert_eq!(stopped, Stopped::Returned(Status(0x8000_0000_0000_0001)));
    let headers = pe::read(&file).expect("a PE image");
    let model = uki::measured(&headers.sections, 0).expect("measured");
    let words: Vec<&str> = model.iter().map(uki::Measurement::word).collect();
    assert_eq!(
        words,
        [".linux", ".osrel", ".cmdline", ".initrd", ".pcrpkey"]
    );
    let measured: Vec<Call> = firmware
        .calls
        .iter()
        .filter(|call| matches!(call, Call::Measured(..)))
        .cloned()
        .collect();
    let expected: Vec<Call> = model
        .iter()
        .flat_map(|measurement| {
            [measurement.named.as_bytes(), measurement.data].map(|hashed| {
                Call::Measured(
                    11,
                    uki::EVENT,
                    hashed.to_vec(),
                    variables::text(measurement.word()),
                )
            })
        })
        .collect();
    assert_eq!(measured, expected);
    // The events by the TCG's numbers, not the code's: each `EV_IPL`, 0xD,
    // its data first the name with its one nought, then the bytes.
    for (index, call) in measured.iter().enumerate() {
        let Call::Measured(pcr, kind, hashed, _) = call else {
            panic!("{call:?}");
        };
        assert_eq!((*pcr, *kind), (11, 0x0D), "{call:?}");
        if index % 2 == 0 {
            let nought = hashed.iter().position(|byte| *byte == 0);
            assert_eq!(nought, Some(hashed.len() - 1), "{call:?}");
        }
    }
    let set: Vec<(String, Vec<u8>)> = firmware
        .calls
        .iter()
        .filter_map(|call| match call {
            Call::Set(name, data) => Some((name.clone(), data.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(
        set,
        [
            ("StubInfo".to_owned(), variables::text(NAME)),
            ("StubFeatures".to_owned(), variables::features().to_vec()),
            ("StubProfile".to_owned(), variables::number(0)),
            ("StubPcrKernelImage".to_owned(), variables::number(11)),
            (
                "LoaderDevicePartUUID".to_owned(),
                variables::text("11111111-1111-1111-1111-111111111111")
            ),
        ]
    );
    let Some(Call::Started(initrd, plan, command_line)) = firmware
        .calls
        .iter()
        .find(|call| matches!(call, Call::Started(..)))
    else {
        panic!("not started: {:?}", firmware.calls);
    };
    assert_eq!(&initrd[..8], b"07070100");
    let policy = &initrd[8..];
    assert!(policy.starts_with(b"070701"));
    let text = String::from_utf8_lossy(policy);
    assert!(text.contains(".extra/tpm2-pcr-signature.json"), "{text}");
    assert!(text.contains(".extra/tpm2-pcr-public-key.pem"), "{text}");
    assert!(text.contains("{\"sha256\":[]}"), "{text}");
    assert_eq!(plan, &kernel::plan(&kernel_image()).expect("a kernel"));
    assert_eq!(command_line, &variables::text("quiet"));
    assert_eq!(
        firmware.calls.last(),
        Some(&Call::Said(
            "atomos-stub: the kernel was not started, or returned, with status \
             0x8000000000000001"
                .to_owned()
        ))
    );
}

/// Verifies: REQ-BOOT-273, REQ-BOOT-275. Technique: scenario. Oracle:
/// decision 0260 -- a profile other than the first is measured into PCR 12
/// as its number, UCS-2 with its nought, a tagged event; its own sections
/// replace the base's; atomos Setup's profile carries the key alone, and
/// the archive holds the key alone.
#[test]
fn setup_s_profile_is_measured_into_pcr_12_and_hands_on_its_key_alone() {
    // As the engine lays them out: the key in the base, the signature in
    // the system's profile alone.
    let file = uki(&[
        (".cmdline", b"quiet"),
        (".pcrpkey", b"KEY"),
        (".profile", b"ID=system"),
        (".pcrsig", b"{}"),
        (".profile", b"ID=setup"),
        (".cmdline", b"setup"),
    ]);
    let mut firmware = Recorded {
        tpm: Some(Ok(Measured::Extended)),
        loader_said: true,
        partition: Some([0x22; 16]),
        ..Recorded::default()
    };
    let _ = started(&mut firmware, &file, "@1");
    let number = variables::number(1);
    let mut tagged = PROFILE_TAG.to_le_bytes().to_vec();
    tagged.extend_from_slice(&4u32.to_le_bytes());
    tagged.extend_from_slice(&number);
    assert!(
        firmware
            .calls
            .contains(&Call::Measured(12, 0x06, number.clone(), tagged))
    );
    assert_eq!(EVENT_TAG, 0x06, "EV_EVENT_TAG, by the TCG's number");
    assert!(
        !firmware
            .calls
            .iter()
            .any(|call| matches!(call, Call::Set(name, _) if name == "LoaderDevicePartUUID"))
    );
    assert!(
        firmware
            .calls
            .contains(&Call::Set("StubProfile".to_owned(), number))
    );
    let Some(Call::Started(initrd, _, command_line)) = firmware
        .calls
        .iter()
        .find(|call| matches!(call, Call::Started(..)))
    else {
        panic!("not started: {:?}", firmware.calls);
    };
    assert_eq!(command_line, &variables::text("setup"));
    let text = String::from_utf8_lossy(initrd);
    assert!(text.contains("tpm2-pcr-public-key.pem"), "{text}");
    assert!(!text.contains("tpm2-pcr-signature.json"), "{text}");
}

/// Verifies: REQ-BOOT-273, REQ-BOOT-274. Technique: partition -- no TPM,
/// a TPM that refuses, a firmware that sets no variable. Oracle: the
/// requirements -- without a TPM nothing is measured and
/// `StubPcrKernelImage` is not set; a refusal is said and the rest of PCR
/// 11's not asked for; a variable not set is said; the start goes on.
#[test]
fn a_machine_without_a_tpm_or_whose_tpm_refuses_still_starts() {
    let file = uki(&[
        (".cmdline", b"quiet"),
        (".profile", b"ID=system"),
        (".profile", b"ID=setup"),
    ]);
    let mut without = Recorded::default();
    let _ = started(&mut without, &file, "");
    assert!(
        !without
            .calls
            .iter()
            .any(|call| matches!(call, Call::Measured(..)))
    );
    assert!(
        !without
            .calls
            .iter()
            .any(|call| matches!(call, Call::Set(name, _) if name == "StubPcrKernelImage"))
    );
    assert!(
        without
            .calls
            .iter()
            .any(|call| matches!(call, Call::Started(..)))
    );
    let mut refusing = Recorded {
        tpm: Some(Err(0x8000_0000_0000_0007)),
        set_refused: true,
        ..Recorded::default()
    };
    let _ = started(&mut refusing, &file, "@1");
    let said: Vec<&Call> = refusing
        .calls
        .iter()
        .filter(|call| matches!(call, Call::Said(line) if line.contains("TPM refused")))
        .collect();
    assert_eq!(
        said.len(),
        2,
        "PCR 11's first, then PCR 12's: {:?}",
        refusing.calls
    );
    assert!(
        refusing.calls.contains(&Call::Said(
            "atomos-stub: the firmware did not set StubInfo-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f \
         (status 0x8000000000000008)"
                .to_owned()
        ))
    );
    assert!(
        refusing
            .calls
            .iter()
            .any(|call| matches!(call, Call::Started(..)))
    );
    // PCR 12 refused, PCR 11 taken: PCR 11 is said measured all the same.
    let mut twelve = Recorded {
        tpm: Some(Ok(Measured::Extended)),
        refused_pcr: Some(12),
        ..Recorded::default()
    };
    let _ = started(&mut twelve, &file, "@1");
    assert!(
        twelve
            .calls
            .iter()
            .any(|call| matches!(call, Call::Set(name, _) if name == "StubPcrKernelImage")),
        "{:?}",
        twelve.calls
    );
}

/// Verifies: REQ-BOOT-273, REQ-BOOT-274. Technique: scenario -- a TPM
/// whose event log is full. Oracle: the TCG EFI Protocol Specification,
/// section 6.6.5 -- `EFI_VOLUME_FULL`, the PCR extended and the event not
/// logged: each such measurement said, PCR 11 counted measured, the start
/// going on.
#[test]
fn a_tpm_whose_log_is_full_extends_and_each_unlogged_measurement_is_said() {
    let file = uki(&[
        (".cmdline", b"quiet"),
        (".profile", b"ID=system"),
        (".profile", b"ID=setup"),
    ]);
    let mut full = Recorded {
        tpm: Some(Ok(Measured::Unlogged)),
        ..Recorded::default()
    };
    let _ = started(&mut full, &file, "@1");
    let unlogged = |pcr: u32| {
        Call::Said(format!(
            "atomos-stub: a measurement extended PCR {pcr} and was not logged, the event log \
             being full: the log no longer replays to the PCR"
        ))
    };
    let measured = full
        .calls
        .iter()
        .filter(|call| matches!(call, Call::Measured(..)))
        .count();
    assert_eq!(
        full.calls
            .iter()
            .filter(|call| **call == unlogged(11))
            .count()
            + 1,
        measured,
        "{:?}",
        full.calls
    );
    assert!(full.calls.contains(&unlogged(12)), "{:?}", full.calls);
    assert!(
        full.calls
            .iter()
            .any(|call| matches!(call, Call::Set(name, _) if name == "StubPcrKernelImage")),
        "{:?}",
        full.calls
    );
    assert!(
        full.calls
            .iter()
            .any(|call| matches!(call, Call::Started(..)))
    );
}

/// Verifies: REQ-BOOT-272, REQ-BOOT-277. Technique: partition of every way
/// the stub stops before the kernel. Oracle: the requirements -- each
/// stops the start, said.
#[test]
fn every_stop_before_the_kernel_is_said() {
    let said = |file: &[u8], options: &str| {
        let mut firmware = Recorded::default();
        let stopped = started(&mut firmware, file, options);
        assert!(
            !firmware
                .calls
                .iter()
                .any(|call| matches!(call, Call::Started(..)))
        );
        assert_eq!(
            firmware.calls.last(),
            Some(&Call::Said(format!(
                "atomos-stub: {}",
                atomos_error::said(&stopped)
            )))
        );
        stopped
    };
    let plain = uki(&[(".cmdline", b"quiet")]);
    assert!(matches!(
        said(&plain, "@2"),
        Stopped::Sections(uki::Error::NoProfile(uki::NoProfile {
            asked: 2,
            carried: 1
        }))
    ));
    assert_eq!(
        said(&plain, "@99999999999"),
        Stopped::Options(super::options::Error::TooLarge)
    );
    assert!(matches!(said(b"MZ", ""), Stopped::Unreadable(_)));
    let without = image(&[(".text", &[0x90; 16], CODE)], 0x1000, 0);
    assert_eq!(said(&without, ""), Stopped::NoKernel);
    // Nothing the model measures, a TPM there: PCR 11 is not said measured.
    let mut measuring = Recorded {
        tpm: Some(Ok(Measured::Extended)),
        ..Recorded::default()
    };
    assert_eq!(started(&mut measuring, &without, ""), Stopped::NoKernel);
    assert!(
        !measuring
            .calls
            .iter()
            .any(|call| matches!(call, Call::Set(name, _) if name == "StubPcrKernelImage")),
        "{:?}",
        measuring.calls
    );
    let not_a_kernel = image(&[(".linux", b"not a kernel", DATA)], 0x1000, 0);
    assert!(matches!(
        said(&not_a_kernel, ""),
        Stopped::Kernel(kernel::Error::Unreadable(_))
    ));
    let mut padded = uki(&[(".cmdline", b"quiet")]);
    // `.cmdline`'s VirtualSize made larger than what is stored of it.
    let entry = TABLE + 2 * 40;
    padded[entry + 8..entry + 12].copy_from_slice(&0x2000u32.to_le_bytes());
    assert!(matches!(
        said(&padded, ""),
        Stopped::Sections(uki::Error::Padded { .. })
    ));
}

/// Verifies: REQ-BOOT-277. Technique: partition. Oracle: the PE format
/// specification and the requirement -- a kernel is laid out at its
/// sections' addresses and protected by page where it says it runs with
/// its data not executable; every other shape is refused, named.
#[test]
fn a_kernel_is_laid_out_as_its_headers_say_and_refused_where_they_do_not_hold() {
    let kernel = image(
        &[(".text", &[0xC3; 100], CODE), (".data", &[7; 10], DATA)],
        0x1010,
        pe::NX_COMPATIBLE,
    );
    let plan = kernel::plan(&kernel).expect("a kernel");
    assert_eq!(
        (plan.size, plan.headers, plan.entry, plan.protected),
        (0x3000, HEADERS, 0x1010, true)
    );
    assert_eq!(
        plan.protections(),
        [(0x1000..0x2000, true), (0x2000..0x3000, false)]
    );
    let mut memory = vec![0xAA; plan.size];
    plan.lay(&kernel, &mut memory);
    assert_eq!(&memory[..HEADERS], &kernel[..HEADERS]);
    assert_eq!(&memory[0x1000..0x1064], &[0xC3; 100]);
    assert!(memory[0x1064..0x2000].iter().all(|byte| *byte == 0));
    assert_eq!(&memory[0x2000..0x200A], &[7; 10]);
    // Not NX-compatible: laid out, not protected.
    let open = image(&[(".text", &[0xC3; 100], CODE)], 0x1010, 0);
    assert_eq!(
        kernel::plan(&open).expect("a kernel").protections(),
        Vec::new()
    );
    // The entry in no code.
    assert_eq!(
        kernel::plan(&image(&[(".text", &[0xC3; 100], DATA)], 0x1010, 0)),
        Err(kernel::Error::Entry { entry: 0x1010 })
    );
    // Another machine.
    let mut arm = kernel.clone();
    arm[0x44..0x46].copy_from_slice(&0xAA64u16.to_le_bytes());
    assert_eq!(
        kernel::plan(&arm),
        Err(kernel::Error::Machine { machine: 0xAA64 })
    );
    // No memory, or more than any kernel's.
    let mut empty = kernel.clone();
    empty[0x58 + 56..0x58 + 60].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(kernel::plan(&empty), Err(kernel::Error::Size { size: 0 }));
    // Headers past the memory it takes.
    let mut headers = kernel.clone();
    headers[0x58 + 60..0x58 + 64].copy_from_slice(&0x4000u32.to_le_bytes());
    assert_eq!(
        kernel::plan(&headers),
        Err(kernel::Error::Headers { size: 0x4000 })
    );
    // A section past the memory, and one over the headers.
    let mut past = kernel.clone();
    past[TABLE + 40 + 8..TABLE + 40 + 12].copy_from_slice(&0x2000u32.to_le_bytes());
    assert_eq!(
        kernel::plan(&past),
        Err(kernel::Error::Section { index: 1 })
    );
    let mut over = kernel.clone();
    over[TABLE + 12..TABLE + 16].copy_from_slice(&0x800u32.to_le_bytes());
    assert_eq!(
        kernel::plan(&over),
        Err(kernel::Error::Section { index: 0 })
    );
    // A section over the one before it: no byte laid twice.
    let mut twice = kernel.clone();
    twice[TABLE + 40 + 12..TABLE + 40 + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    assert_eq!(
        kernel::plan(&twice),
        Err(kernel::Error::Section { index: 1 })
    );
    // Sections aligned to more than a page.
    let mut aligned = kernel.clone();
    aligned[0x58 + 32..0x58 + 36].copy_from_slice(&0x2000u32.to_le_bytes());
    assert_eq!(
        kernel::plan(&aligned),
        Err(kernel::Error::Alignment { alignment: 0x2000 })
    );
    // NX-compatible and a section off a page.
    let mut unaligned = kernel.clone();
    unaligned[TABLE + 40 + 12..TABLE + 40 + 16].copy_from_slice(&0x2010u32.to_le_bytes());
    assert_eq!(
        kernel::plan(&unaligned),
        Err(kernel::Error::Unaligned { index: 1 })
    );
    for error in [
        kernel::Error::Machine { machine: 1 },
        kernel::Error::Size { size: 0 },
        kernel::Error::Headers { size: 1 },
        kernel::Error::Section { index: 0 },
        kernel::Error::Entry { entry: 1 },
        kernel::Error::Unaligned { index: 0 },
        kernel::Error::Alignment { alignment: 1 },
    ] {
        let said = atomos_error::said(&error);
        assert!(said.starts_with("the kernel"), "{said}");
    }
}

/// Verifies: REQ-BOOT-278. Technique: syntax. Oracle: the requirement --
/// the stub names itself and its version in its own section.
#[test]
fn the_stub_names_itself_and_its_version() {
    assert_eq!(NAMED, NAME.as_bytes());
    // The section's maker run, as well as evaluated by the compiler.
    assert_eq!(super::named(), NAMED);
    assert!(NAME.starts_with("atomos-stub "));
    assert!(
        super::NAME_SECTION.len() <= 8,
        "a section's name is eight bytes at most"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-BOOT-277. Technique: property. Oracle: invariant --
    /// whatever `.linux` holds, a plan lies within the memory it takes.
    #[test]
    fn every_plan_lies_within_the_memory_it_takes(
        bytes in prop::collection::vec(any::<u8>(), 0..600),
        at in 0usize..600,
    ) {
        let mut kernel = kernel_image();
        let end = (at + bytes.len()).min(kernel.len());
        kernel[at..end].copy_from_slice(&bytes[..end - at]);
        if let Ok(plan) = kernel::plan(&kernel) {
            prop_assert!(plan.headers <= plan.size);
            for placed in &plan.sections {
                prop_assert!(placed.at.end <= plan.size);
                prop_assert!(placed.from.len() <= placed.at.len());
                prop_assert!(placed.from.end <= kernel.len());
            }
            // Laid where it is small, so that a run stays small.
            if plan.size <= 1 << 20 {
                let mut memory = vec![0; plan.size];
                plan.lay(&kernel, &mut memory);
            }
        }
    }
}

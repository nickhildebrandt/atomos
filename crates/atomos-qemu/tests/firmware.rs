// SPDX-License-Identifier: Apache-2.0

//! atomos's OVMF as the sysroot lays it, on the machine the test runs on:
//! the firmware every machine starts on is the build its pin names, by the
//! SHA-256 of each file, and that build resends a start-up IPI a processor
//! missed every 10,000 microseconds, as its own build report recorded it
//! (decision 0300's exception of 2026-12-30, D-20261229-1353-2).

use std::path::Path;

use atomos_qemu::firmware::{CODE, COMPONENT, Firmware, RECORD, VARIABLES};
use atomos_sysroot::pin::Entry;

/// The PCD the exception is taken for, as edk2 names it.
const RESEND: &str = "PcdCpuApSipiResendIntervalInMicroSeconds";

/// atomos's OVMF, laid and held to its pin.
fn atomos_s() -> Firmware {
    Firmware::laid().unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)))
}

/// Requirement: every machine the harness starts, starts on atomos's own
/// OVMF -- its code and its empty store each the file the sysroot's pin
/// names, by its SHA-256 -- and on no other firmware (decision 0300 point
/// 12, P5; ovmfsipi addendum R128-6 (3)). Technique: specification-based,
/// on the build host as it was set up. Oracle: the pin in atomos-sysroot's
/// data, and the SHA-256 of the bytes laid, as the one cryptography crate
/// computes it.
#[test]
fn a_machine_starts_on_atomos_s_ovmf_by_the_sha256_its_pin_names() {
    let firmware = atomos_s();
    let pin = atomos_sysroot::component(COMPONENT).expect("the sysroot pins its firmware");
    for (path, at) in [(CODE, firmware.code()), (VARIABLES, firmware.variables())] {
        let Some(Entry::File { sha256, .. }) = pin.entries.get(path) else {
            panic!("the pin of {COMPONENT} names no file {path}");
        };
        assert!(at.ends_with(path), "{}", at.display());
        let bytes = std::fs::read(at).unwrap_or_else(|why| panic!("{}: {why}", at.display()));
        assert_eq!(
            atomos_cryptography::digest::content(&bytes),
            *sha256,
            "{path}"
        );
    }
    let machine = atomos_testkit::qemu::described(Path::new("/run/m"));
    assert_eq!(machine.firmware, firmware.code());
    let told = machine.arguments().expect("told").join(" ");
    assert!(
        told.contains(&format!(
            "if=pflash,format=raw,unit=0,readonly=on,file.driver=file,file.filename={}",
            firmware.code().display()
        )),
        "{told}"
    );
}

/// Requirement: the firmware laid resends a start-up IPI to a processor
/// that has not answered every 10,000 microseconds -- the value
/// `OvmfPkg/OvmfPkgX64.dsc:699-702` sets where system management mode is
/// built in -- for the platform and for both modules that start the other
/// processors, `CpuMpPei` and `CpuDxe`, and says no other value (ovmfsipi
/// test (a)). Technique: specification-based, the record the build wrote
/// from its own report of its PCDs. Oracle: edk2's value, 10,000, which the
/// report says as `0x2710 (10000)`.
#[test]
fn atomos_s_ovmf_resends_a_missed_start_up_ipi_every_10000_microseconds_as_its_build_recorded() {
    // The record is a file of the pin's: laid, it is the one built.
    atomos_s();
    let sysroot = std::env::var_os(atomos_sysroot::VARIABLE).expect("cargo names the sysroot");
    let path = Path::new(&sysroot).join(RECORD);
    let record =
        std::fs::read_to_string(&path).unwrap_or_else(|why| panic!("{}: {why}", path.display()));
    let said: Vec<(&str, &str)> = record
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            line.split_once('\t')
                .expect("a scope, a tab, the report's line")
        })
        .collect();
    for scope in ["platform", "CpuMpPei", "CpuDxe"] {
        assert!(said.iter().any(|(of, _)| *of == scope), "{scope}: {record}");
    }
    for (scope, line) in &said {
        assert!(
            line.contains(RESEND) && line.ends_with("= 0x2710 (10000)"),
            "{scope}: {line}"
        );
    }
}

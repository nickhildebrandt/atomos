// SPDX-License-Identifier: Apache-2.0

//! DMA kept from memory by the image's line (REQ-PERIPHERAL-101): on a PC
//! with Intel's IOMMU as QEMU emulates it, every device the kernel finds is
//! in a group whose domain translates, strictly (`DMA`); and as the EFI
//! stub leaves the firmware, it clears the bus master bit of the `PCIe` root
//! port its disk is behind (`efi=disable_early_pci_dma`), so that the
//! kernel finds the port unable to reach memory until its own driver lets
//! it again. And the breaker: the same guest, its line letting every device
//! through the IOMMU (`iommu.passthrough=1`) and without the stub's word,
//! finds every group `identity` and the port as the firmware left it.
//!
//! The stub says nothing of what it did (`efi_pci_disable_bridge_busmaster`,
//! `drivers/firmware/efi/libstub/pci.c`, Linux 6.12, speaks only of a
//! failure), and the kernel never reads the word, so what it did is read in
//! QEMU's own trace of the writes to the machine's configuration space
//! (`pci_cfg_write`). The kernel's first write to a device's command
//! register toggles its `INTx` disable bit over the value it found there and
//! writes that value back (`pci_intx_mask_broken`, `drivers/pci/probe.c`):
//! the first write to the port's register with that bit set says the bus
//! master bit as the kernel found it -- `0x403` where the stub cleared it,
//! `0x407` where the firmware's `0x7` stood (measured on a build VM,
//! 2026-12-29: the two traces differ by the stub's one write of `0x3` and
//! what follows from it).

use atomos_config::expectations::{PtraceScope, kernel_command_line};
use atomos_qemu::machine::{self, Bus, Event, Iommu, Traced};
use atomos_testkit::qemu::{Machine, Machines, booted_from, declared, described, plain, workspace};
use atomos_testkit::timeout::Timeout;

use super::{Parts, disk_guest, firmware, reported, uki_of, vm_disk};

/// What PID 1 does: says the IOMMUs the kernel registered, and each PCI
/// device with its group and the group's domain (`none` for a device in
/// no group).
const GUEST: &str = r#"#!/bin/busybox sh
B=/bin/busybox
$B mount -t proc proc /proc
$B mount -t sysfs sys /sys
echo "PROBE iommus $($B ls /sys/class/iommu | $B tr '\n' ' ')"
for device in /sys/bus/pci/devices/*; do
    group=none
    domain=none
    if [ -e "$device/iommu_group" ]; then
        group=$($B basename "$($B readlink "$device/iommu_group")")
        domain=$($B cat "/sys/kernel/iommu_groups/$group/type")
    fi
    echo "PROBE device-${device##*/} $group $domain"
done
echo PROBE done
$B poweroff -f
"#;

/// The memory the guest is given, in mebibytes.
const MEMORY: std::num::NonZeroU64 = machine::mebibytes(1024);

/// The PCI bus master bit of a command register.
const BUS_MASTER: u16 = 0x4;

/// The `INTx` disable bit of a command register, which the kernel's first
/// write to it toggles.
const INTX_DISABLE: u16 = 0x400;

/// What the guest of [`GUEST`] said, booted with `words` after the serial
/// console's, on a PC with Intel's IOMMU and its disk behind a root port
/// of its own, in a workspace of its own below `at`; and the writes QEMU
/// traced to the port's command register, in their order.
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn booted_bridged_with(parts: &Parts, at: &std::path::Path, words: &[&str]) -> (String, Vec<u16>) {
    let mut fs = disk_guest(parts, GUEST);
    fs.add(
        "bin/busybox",
        0o755,
        atomos_image::initramfs::Content::File(parts.busybox.clone()),
    )
    .unwrap();
    let line = format!(
        "console=ttyS0 panic=1 {} {}",
        atomos_testkit::qemu::FITTING,
        words.join(" ")
    );
    let uki = uki_of(parts, &fs, b"ID=atomos\n", line.as_bytes());
    std::fs::create_dir_all(at).expect("a directory for the boot");
    let disk = vm_disk(at, &uki, Vec::new());
    let writes = at.join("config-writes.log");
    let mut machine = Machine::start(
        &firmware(at),
        at,
        &machine::Machine {
            memory: MEMORY,
            disks: vec![machine::Disk {
                bus: Bus::Bridged,
                ..booted_from(&disk)
            }],
            iommu: Iommu::Intel,
            traced: Some(Traced {
                events: vec![Event::ConfigWrite],
                file: writes.clone(),
            }),
            ..described(at)
        },
    );
    let said = plain(&machine.finished(Timeout::Boot.duration()));
    // The whole console, kept in the run's log as its evidence.
    eprintln!("the guest booted with {line}:\n{said}");
    assert!(
        said.contains("PROBE done"),
        "the guest did not reach the end of its script:\n{said}"
    );
    let traced = std::fs::read_to_string(&writes).expect("QEMU's trace");
    let port = written_to_the_port(&traced);
    eprintln!("the root port's command register was written {port:#06x?}");
    (said, port)
}

/// Each value QEMU's trace `traced` says was written to the command
/// register of the machine's `PCIe` root port, in order: the lines
/// `<pid>@<time>:pci_cfg_write pcie-root-port <slot> @0x4 <- <value>`.
fn written_to_the_port(traced: &str) -> Vec<u16> {
    traced
        .lines()
        .filter_map(|line| {
            line.split_once("pci_cfg_write pcie-root-port ")
                .map(|(_, rest)| rest)
        })
        .filter_map(|rest| rest.split_once(" @0x4 <- ").map(|(_, value)| value))
        .map(|value| {
            // A write of the register's word, or of the double word it
            // begins, whose low half it is.
            let written = u32::from_str_radix(value.trim().trim_start_matches("0x"), 16)
                .unwrap_or_else(|_| panic!("{value:?} is no command register's value"));
            u16::try_from(written & 0xffff).expect("its low half")
        })
        .collect()
}

/// The command register as the kernel found it: the value of the first
/// write to it with the `INTx` disable bit set -- the kernel's toggle of it
/// over what it read.
fn as_the_kernel_found_it(port: &[u16]) -> u16 {
    *port
        .iter()
        .find(|value| *value & INTX_DISABLE != 0)
        .unwrap_or_else(|| panic!("the kernel never wrote the port's register: {port:#06x?}"))
}

/// Each device the guest said, with its group's domain.
fn domains(said: &str) -> Vec<(String, String)> {
    reported(said)
        .into_iter()
        .filter_map(|(key, value)| {
            let device = key.strip_prefix("device-")?;
            let (_, domain) = value.split_once(' ')?;
            Some((device.to_owned(), domain.to_owned()))
        })
        .collect()
}

/// Verifies: REQ-PERIPHERAL-101, class P. Oracle: reference (the
/// kernel's groups as Linux 6.12 makes them, and QEMU 10.0's own trace of
/// the configuration space, measurement 0536).
#[test]
fn every_device_is_translated_and_the_stub_keeps_a_bridged_device_from_memory() {
    // The guest booted twice, the image's line and the breaker's, the first
    // ended before the second starts.
    let _machines = declared(Machines::of(1, MEMORY, machine::Display::OF_A_MACHINE));
    let at = workspace();
    let parts = Parts::fetched();
    let line = kernel_command_line(PtraceScope::Administrators);

    // The image's line: every device in a strict translating domain, the
    // port behind which the disk is among them, and the port found by the
    // kernel with its bus master bit cleared, which the firmware had set to
    // read the disk.
    let (said, port) = booted_bridged_with(&parts, &at.join("kept"), &line);
    assert_eq!(reported(&said).get("iommus"), Some(&"dmar0"), "{said}");
    let found = domains(&said);
    assert!(
        found
            .iter()
            .any(|(device, _)| device.starts_with("0000:01:")),
        "no device behind the port:\n{said}"
    );
    for (device, domain) in &found {
        assert_eq!(domain, "DMA", "{device}:\n{said}");
    }
    let kernel = port
        .iter()
        .position(|value| value & INTX_DISABLE != 0)
        .expect("the kernel's first write");
    assert!(
        port[..kernel].iter().any(|value| value & BUS_MASTER != 0),
        "the firmware never let the port reach memory before the kernel: {port:#06x?}"
    );
    assert_eq!(
        as_the_kernel_found_it(&port) & BUS_MASTER,
        0,
        "{port:#06x?}"
    );

    // The breaker: every device let through, and the stub's word left out.
    // Every group is one-to-one, and the kernel finds the port as the
    // firmware left it, able to reach memory.
    let broken: Vec<&str> = line
        .iter()
        .copied()
        .filter(|word| *word != "efi=disable_early_pci_dma")
        .map(|word| {
            if word == "iommu.passthrough=0" {
                "iommu.passthrough=1"
            } else {
                word
            }
        })
        .collect();
    assert_eq!(broken.len(), line.len() - 1);
    let (said, port) = booted_bridged_with(&parts, &at.join("broken"), &broken);
    let found = domains(&said);
    assert!(!found.is_empty(), "{said}");
    for (device, domain) in &found {
        assert_eq!(domain, "identity", "{device}:\n{said}");
    }
    assert_eq!(
        as_the_kernel_found_it(&port) & BUS_MASTER,
        BUS_MASTER,
        "{port:#06x?}"
    );
}

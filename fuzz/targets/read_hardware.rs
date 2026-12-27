// SPDX-License-Identifier: Apache-2.0

//! A machine's hardware as its updater, `atomos doctor` and the installer
//! read it (Q-318, §7: every parser boundary): what the kernel writes in
//! each file of sysfs and efivarfs they read -- a memory block's size, a
//! switch, a count, an ACPI device's address, a byte, an `NVMe` namespace's
//! EUI-64, a device's `uevent`, a device's runtime power state, the Secure
//! Boot variables, a disk's sector size, write cache and zones, a SCSI
//! disk's declared zones, RAID level and address, an ATA disk's IDENTIFY, a
//! disk's model against the list of drive-managed ones, a processor's
//! flaw's line -- the list of
//! processors online in `/sys/devices/system/cpu/online`, the memory free
//! in `/proc/meminfo` and the control group's limit, use, page cache and
//! path that `atomos test` sizes its boots by (roadmap M0.146) -- with the
//! memory in all and the processors' ticks of `/proc/stat` -- and the record
//! the hardware unit leaves in `/run` for the writer, which reads it
//! confined. The input's first byte chooses the reader, the rest is its
//! text. Whatever it is, each reader refuses it or reads what it says, the
//! same each time -- never a crash -- and a record read is written again
//! line for line.
//!
//! Checksums: none.

use atomos_hardware::{cpulist, disk, free, inventory, sysfs};

/// What `free` reads of a text: each value read is in the text, as the
/// kernel writes it.
fn free_said(text: &str) {
    // `/proc/meminfo`'s memory available, in whole kibibytes, from
    // a line of the file; a group's page cache to give back, from a
    // line of its `memory.stat`; and the group `/proc/self/cgroup`
    // names, a path down from the root that never climbs.
    if let Some(bytes) = free::available(text) {
        assert_eq!(bytes % 1024, 0);
        assert!(text.contains(&format!("{} kB", bytes / 1024)));
    }
    if let Some(bytes) = free::inactive_file(text) {
        assert!(text.contains(&format!("inactive_file {bytes}")));
    }
    if let Some(group) = free::group(text) {
        assert!(text.contains(&format!("0::/{group}")));
        assert!(group.split('/').all(|part| part != ".." && part != "."));
    }
    // The memory in all, as the memory available is read; and the
    // processors' ticks of `/proc/stat`: never more busy than all,
    // a processor at least, and no more idle between a reading and
    // itself or a later one than there are.
    if let Some(bytes) = free::total(text) {
        assert_eq!(bytes % 1024, 0);
        assert!(text.contains(&format!("{} kB", bytes / 1024)));
    }
    if let Some(ticks) = free::ticks(text) {
        assert!(ticks.busy <= ticks.all);
        assert!(ticks.processors >= 1);
        assert_eq!(free::idle(ticks, ticks), None);
        let later = free::Ticks {
            busy: ticks.busy,
            all: ticks.all.saturating_add(1),
            processors: ticks.processors,
        };
        if later.all > ticks.all {
            assert!(free::idle(ticks, later).is_some_and(|idle| idle <= ticks.processors));
        }
    }
}

/// One run: read the text with the reader the first byte chooses, and hold
/// what is read to what it says.
fn exercise(data: &[u8]) {
    let Some((choice, rest)) = data.split_first() else {
        return;
    };
    let text = String::from_utf8_lossy(rest);
    match choice % 3 {
        0 => {
            // Each value read is the text written again, in the kernel's
            // one way of writing it.
            if let Some(size) = sysfs::block_size(&text) {
                assert!(size > 0);
                assert_eq!(format!("{size:x}\n"), text);
            }
            if let Some(on) = sysfs::switch(&text) {
                assert_eq!(format!("{}\n", u8::from(on)), text);
            }
            if let Some(count) = sysfs::count(&text) {
                assert_eq!(format!("{count}\n"), text);
            }
            // A runtime power state: one of the kernel's words and a
            // line's end, asleep only as `suspended` or `suspending`.
            if let Some(status) = sysfs::runtime_status(&text) {
                assert!(text.ends_with('\n'));
                assert_eq!(status.is_asleep(), text.starts_with("suspend"));
            }
            if let Some(address) = sysfs::acpi_address(&text) {
                let written = if address > u64::from(u32::MAX) {
                    format!("{address:#018x}\n")
                } else {
                    format!("{address:#010x}\n")
                };
                assert_eq!(written, text);
            }
            if let Some(class) = sysfs::pci_class(&text) {
                assert_eq!(format!("{class:#08x}\n"), text);
            }
            // A byte and an EUI-64: lowercase digits, as many as the kernel
            // writes, that say the value read.
            if let Some(byte) = sysfs::byte(&text) {
                assert_eq!(text.len(), 3);
                assert_eq!(text, text.to_ascii_lowercase());
                assert_eq!(u8::from_str_radix(&text[..2], 16), Ok(byte));
            }
            if let Some(eui) = sysfs::eui64(&text) {
                assert_eq!(text.len(), 24);
                assert_eq!(text, text.to_ascii_lowercase());
                let said: Vec<u8> = text
                    .trim_end()
                    .split(' ')
                    .filter_map(|byte| u8::from_str_radix(byte, 16).ok())
                    .collect();
                assert_eq!(said, eui);
            }
            // A disk's queue, its SCSI device's words and its ATA
            // IDENTIFY: each value read the text written again.
            if let Some(size) = sysfs::sector_size(&text) {
                assert!(size.is_power_of_two() && size >= 512);
                assert_eq!(format!("{size}\n"), text);
            }
            if let Some(cache) = sysfs::write_cache(&text) {
                let word = cache.word().replace('-', " ");
                assert_eq!(format!("{word}\n"), text);
            }
            if let Some(zoned) = sysfs::zoned(&text) {
                assert_eq!(if zoned { "host-managed\n" } else { "none\n" }, text);
            }
            if let Some(capability) = sysfs::zone_capability(&text) {
                assert_eq!(format!("{}\n", capability.word()), text);
            }
            if let Some(volume) = sysfs::raid_level(&text) {
                assert_eq!(volume, text != "N/A\n");
            }
            if let Some((host, channel, target, lun)) = sysfs::scsi_address(&text) {
                assert_eq!(format!("{host}:{channel}:{target}:{lun}"), text);
            }
            if let Some(words) = sysfs::ata_identify(&text) {
                let written: String = words
                    .iter()
                    .enumerate()
                    .map(|(at, word)| {
                        format!("{word:04x}{}", if (at + 1) % 8 == 0 { '\n' } else { ' ' })
                    })
                    .collect();
                assert_eq!(written, text);
            }
            if let Some(said) = sysfs::line(&text) {
                assert_eq!(format!("{said}\n"), text);
                assert!(!said.is_empty() && !said.contains('\n'));
            }
            let _ = disk::listed(rest);
            if let Some(kind) = sysfs::device_type(&text) {
                assert!(text.contains(&format!("DEVTYPE={kind}")));
            }
            // A control group's limit and use, each the kernel's one way of
            // writing it.
            match free::limit(&text) {
                Some(free::Limit::Bytes(bytes)) => assert_eq!(format!("{bytes}\n"), text),
                Some(free::Limit::Unlimited) => assert_eq!(text, "max\n"),
                None => {}
            }
            if let Some(bytes) = free::current(&text) {
                assert_eq!(format!("{bytes}\n"), text);
            }
            // The two variables, the bytes after the first split where it
            // says.
            if let Some((cut, variables)) = rest.split_first() {
                let (enforced, setup) = variables.split_at(usize::from(*cut).min(variables.len()));
                if let Some(state) = sysfs::secure_boot(Some(enforced), Some(setup)) {
                    assert!(enforced.len() == 5 && setup.len() == 5, "{state:?}");
                }
            }
        }
        1 => {
            if let Ok(count) = cpulist::read(&text) {
                assert!(count >= 1);
                assert_eq!(cpulist::read(&text), Ok(count));
            }
            free_said(&text);
        }
        _ => {
            if let Ok(read) = inventory::read(&text) {
                // Its one way of being written: the text it was read from.
                assert_eq!(read.lines(), text);
                assert_eq!(inventory::read(&read.lines()), Ok(read));
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

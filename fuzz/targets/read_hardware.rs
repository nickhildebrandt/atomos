// SPDX-License-Identifier: Apache-2.0

//! A machine's hardware as its updater, `atomos doctor` and the installer
//! read it (Q-318, §7: every parser boundary): what the kernel writes in
//! each file of sysfs and efivarfs they read -- a memory block's size, a
//! switch, a count, an ACPI device's address, a byte, an `NVMe` namespace's
//! EUI-64, a device's `uevent`, the Secure Boot variables -- the memory
//! `/proc/meminfo` says free to give, the processors' time `/proc/stat`
//! says and a process's its `/proc/<pid>/stat` says, which `atomos test`
//! reads, the list of
//! processors online in `/sys/devices/system/cpu/online`, and the record
//! the hardware unit leaves in `/run` for the writer, which reads it
//! confined. The input's first byte chooses the reader, the rest is its
//! text. Whatever it is, each reader refuses it or reads what it says, the
//! same each time -- never a crash -- and a record read is written again
//! line for line.

use atomos_hardware::{cpulist, cputime, inventory, memory, sysfs};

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
            if let Some(kind) = sysfs::device_type(&text) {
                assert!(text.contains(&format!("DEVTYPE={kind}")));
            }
            // The memory free to give: whole kibibytes, the count of the
            // file's first such line as the kernel writes it.
            if let Some(bytes) = memory::available(&text) {
                assert_eq!(bytes % 1024, 0);
                let line = text
                    .lines()
                    .find_map(|line| line.strip_prefix("MemAvailable:"))
                    .expect("the line it was read from");
                assert_eq!(line.trim_start_matches(' '), format!("{} kB", bytes / 1024));
            }
            // The processors' time: the first line's first eight counts,
            // the busy six and the idle two, each written as the kernel
            // writes one.
            if let Some(ticks) = cputime::read(&text) {
                let counts: Vec<u64> = text
                    .lines()
                    .next()
                    .and_then(|line| line.strip_prefix("cpu "))
                    .expect("the line it was read from")
                    .trim_start_matches(' ')
                    .split(' ')
                    .take(8)
                    .map(|count| count.parse().expect("a count"))
                    .collect();
                let sum = |at: &[usize]| at.iter().map(|index| counts[*index]).sum::<u64>();
                assert_eq!(ticks.busy, sum(&[0, 1, 2, 5, 6, 7]));
                assert_eq!(ticks.idle, sum(&[3, 4]));
            }
            // A process's time: fields 14 to 17 after the name's last
            // parenthesis, each written as the kernel writes one.
            if let Some(spent) = cputime::spent(&text) {
                let after = &text[text.rfind(')').expect("the name's end") + 1..];
                let counts: Vec<u64> = after
                    .split(' ')
                    .skip(12)
                    .take(4)
                    .map(|count| count.parse().expect("a count"))
                    .collect();
                assert_eq!(counts.len(), 4);
                assert_eq!(spent, counts.iter().sum::<u64>());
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

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_hardware: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

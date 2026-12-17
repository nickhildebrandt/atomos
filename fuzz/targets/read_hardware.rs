// SPDX-License-Identifier: Apache-2.0

//! A machine's hardware as its updater and `atomos doctor` read it (Q-318,
//! §7: every parser boundary): what the kernel writes in each file of sysfs
//! and efivarfs the inventory reads -- a memory block's size, a switch, a
//! count, a device's `uevent`, the Secure Boot variables -- the list of
//! processors online in `/sys/devices/system/cpu/online`, and the record
//! the hardware unit leaves in `/run` for the writer, which reads it
//! confined. The input's first byte chooses the reader, the rest is its
//! text. Whatever it is, each reader refuses it or reads what it says, the
//! same each time -- never a crash -- and a record read is written again
//! line for line.

use atomos_hardware::{cpulist, inventory, sysfs};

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
            if let Some(kind) = sysfs::device_type(&text) {
                assert!(text.contains(&format!("DEVTYPE={kind}")));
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

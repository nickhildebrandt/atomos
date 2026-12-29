// SPDX-License-Identifier: Apache-2.0

//! The verified layer's record, which PID 1 writes before the first unit
//! starts and a person reads but neither writes nor moves, and the image's
//! fonts mapped from that layer, on a desktop machine booted under QEMU
//! (decision 0393; split from `desktop_session`, CONTRIBUTING.md §5d rule
//! 10).

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::tail;
use crate::acceptance::desktop::{DesktopMachine, a_desktop_machine, as_ada};

/// What a person's process does to the record of the verified layer's
/// device: reads it, tries to write it and to put another in its place,
/// and says its owner and mode and those of its directory.
const RECORD_TRIED: &str = r#"set -eu
record=/run/atomos/verified-layer
printf 'read %s\n' "$(cat "$record")"
if printf '0:1\n' >> "$record" 2> /dev/null; then echo written; else echo unwritten; fi
if mv "$record" /run/atomos/other 2> /dev/null; then echo moved; else echo unmoved; fi
stat -c 'owned %u %a %n' "$record" /run/atomos
"#;

/// Verifies: SC-20, SC-21. Technique: scenario. Oracle: specification
/// (decision 0393: a file is mapped only where no process but root's can
/// change its bytes; decision 0061, amended 2026-12-27: PID 1 records the
/// verified layer's device before the first unit starts, root's alone to
/// change; the coordinator's ruling D-20261227-1526-33)
/// and observation (the mapping against a read of the same file).
#[test]
fn a_desktop_machine_maps_its_image_s_fonts_and_reads_a_squashfs_of_another_device() {
    // On the machine as it booted -- `/` an overlay of a writable layer in
    // memory over the image's squashfs under dm-verity -- PID 1 recorded
    // the verified layer's device before systemd said a word, in a file
    // root's alone to change, which a person reads but neither writes nor
    // moves; the first face of its fonts is a file of that layer, mapped,
    // its mapping the bytes a read gives; the last, copied up into the
    // layer in memory by root's own touch, is mapped still, the bytes it
    // held, and once given to another user is refused a mapping and read,
    // then given back to root; and the partition the
    // system was read from, mounted as squashfs through a loop device, as
    // a person's image is -- the same bytes, past dm-verity -- holds the
    // same face, refused a mapping and read whole (`desktop:fonts/mapped`,
    // `atomos-testd mapping`).
    let _machines = qemu::declared(Machines::of(
        1,
        crate::acceptance::desktop::MEMORY,
        Display::Vga,
    ));
    let at = workspace();
    let DesktopMachine {
        mut machine,
        port,
        key,
        told,
    } = a_desktop_machine(&at).session();
    let said = plain(told.said());
    let recorded = said
        .lines()
        .position(|line| line.contains("atomos-init: the verified layer's files say the device "))
        .unwrap_or_else(|| panic!("PID 1 recorded no verified layer:\n{}", tail(&said)));
    let first_unit = said
        .lines()
        .position(|line| {
            !line.contains("atomos-init: ")
                && [".service", ".target", ".socket", ".mount"]
                    .iter()
                    .any(|unit| line.contains(unit))
        })
        .unwrap_or_else(|| panic!("systemd said no unit:\n{}", tail(&said)));
    assert!(
        recorded < first_unit,
        "the record was said after systemd's first unit:\n{}",
        tail(&said)
    );
    // What the claim answered, whatever it was, said now and held last: a
    // failed claim leaves the person's tries of the record to be made.
    let answered = said
        .lines()
        .find(|line| line.contains("TESTD ") && line.contains(" desktop:fonts/mapped "))
        .unwrap_or_default();
    println!("{answered}");
    let tried = as_ada(port, &key, RECORD_TRIED, "the record, tried by a person");
    println!("{tried}");
    let lines: Vec<&str> = tried.lines().map(str::trim_end).collect();
    let read = lines
        .iter()
        .find_map(|line| line.strip_prefix("read "))
        .unwrap_or_else(|| panic!("a person could not read the record:\n{tried}"));
    let numbers: Vec<&str> = read.split(':').collect();
    assert!(
        numbers.len() == 2 && numbers.iter().all(|number| number.parse::<u32>().is_ok()),
        "the record is no device's numbers:\n{tried}"
    );
    for line in [
        "unwritten",
        "unmoved",
        "owned 0 644 /run/atomos/verified-layer",
        "owned 0 755 /run/atomos",
    ] {
        assert!(lines.contains(&line), "{line}:\n{tried}");
    }
    assert!(
        answered.contains("TESTD ok desktop:fonts/mapped"),
        "the fonts' mapping was not claimed:\n{answered}\n{}",
        tail(&said)
    );
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}

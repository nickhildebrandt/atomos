// SPDX-License-Identifier: Apache-2.0

//! Any text, as `atomos-composition` reads a file of the directories the
//! kernel is set by at boot (roadmap M3.164): `sysctl.d`, `modules-load.d`
//! or `modprobe.d`, by the input's first byte, read as its own reader
//! reads it, and what its lines say, and what its aliases say of a few
//! modules loaded at boot. Never a panic; every line said is numbered
//! within the text; an assignment of `sysctl.d` written back as
//! `<key> = <value>` reads as the same key and value; of what is said,
//! what takes effect is the same when asked again; and a `modprobe.d` file
//! read is one whose aliases are read, each load they lead to itself and
//! each they lead elsewhere a loaded module's. Seeds: a file of each directory, as atomos's realisers
//! write it and as a component ships one.
//!
//! Checksums: none.

use std::collections::BTreeSet;

use atomos_composition::surfaces;
use atomos_objects::{KernelDirectory, ModuleName, Object};

fn exercise(data: &[u8]) {
    let Some((&first, text)) = data.split_first() else {
        return;
    };
    let directory = KernelDirectory::EVERY[usize::from(first) % KernelDirectory::EVERY.len()];
    let Ok(said) = surfaces::read(directory, "/etc/fuzz.d/fuzz.conf", text) else {
        return;
    };
    // A line ends at a line feed, and of systemd's readers at a carriage
    // return or a NUL too.
    let lines = 1 + text
        .iter()
        .filter(|&&byte| matches!(byte, b'\n' | b'\r' | 0))
        .count();
    for line in &said {
        assert!(
            (1..=lines).contains(&line.number),
            "a line said outside the text"
        );
    }
    if directory == KernelDirectory::Sysctl
        && let Ok(text) = std::str::from_utf8(text)
        && let Ok(assignments) = surfaces::sysctl(text)
    {
        for assignment in assignments {
            if let Some(value) = &assignment.value {
                let again = surfaces::sysctl(&format!("{} = {value}", assignment.key));
                let again = again.ok().and_then(|mut read| read.pop());
                assert_eq!(
                    again.map(|read| (read.key, read.value)),
                    Some((assignment.key, assignment.value)),
                    "an assignment written back reads otherwise"
                );
            }
        }
    }
    if directory == KernelDirectory::Modprobe {
        let loaded: BTreeSet<ModuleName> = ["zfs", "nf_conntrack", "a"]
            .into_iter()
            .filter_map(|name| ModuleName::read(name).ok())
            .collect();
        let kept = surfaces::led_to_themselves(text, &loaded);
        assert!(kept.is_ok(), "a file read whose aliases are not");
        assert!(
            kept.iter().flatten().all(|name| loaded.contains(name)),
            "a load kept that nothing loads"
        );
        let diverted = surfaces::diverted("/etc/fuzz.d/fuzz.conf", text, &loaded);
        assert!(diverted.is_ok(), "a file read whose aliases are not");
        for line in diverted.into_iter().flatten() {
            assert!(
                matches!(&line.object, Object::KernelModule { name, .. } if loaded.contains(name)),
                "a load led elsewhere that nothing loads"
            );
        }
    }
    let effective = surfaces::last_words(said);
    assert_eq!(
        surfaces::last_words(effective.clone()),
        effective,
        "what takes effect changes when asked again"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

// SPDX-License-Identifier: Apache-2.0

//! A drop-in as the layers' generator reads it before systemd loads a unit
//! (§7: every parser boundary; decision 0152): what a slice beside the
//! base and the workload keeps, and a text the image carries that it fills
//! in with the machine's numbers. Whatever the text, the reading ends in a
//! share or a refusal and the filling in a text or a refusal -- never a
//! panic, which leaves the machine's slices without their bounds.
//!
//! What is read is at most all of the memory, and written back as a
//! drop-in reads as itself; a text filled in keeps its lines, each as it
//! was written with at most a number after it, and leaves none saying no
//! value.
//!
//! Checksums: none.

use atomos_layer_memory::{Declared, declared, of};

/// One run: the text read as a slice's drop-in and filled in for a machine
/// of 4 GiB whose other slices keep 38 % and which holds nothing of its own
/// beyond the floor and the room.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(declares) = declared(text) {
        assert!(declares.least.is_none_or(|least| least <= 100));
        assert!(declares.protected.is_none_or(|protected| protected <= 100));
        let written: String = [
            ("MemoryMin", declares.least),
            ("MemoryLow", declares.protected),
        ]
        .into_iter()
        .filter_map(|(setting, share)| share.map(|share| format!("{setting}={share}%\n")))
        .collect();
        assert_eq!(declared(&written), Ok(declares));
        assert_eq!(Declared::default().then(declares), declares);
    }
    if let Ok(filled) = of(4 << 30, 38, 0).filled(text) {
        // Each line as `lines` reads it, written with one line feed after.
        let lines: Vec<&str> = text.lines().collect();
        let out: Vec<&str> = filled.split_terminator('\n').collect();
        assert_eq!(lines.len(), out.len());
        for (line, out) in lines.iter().zip(&out) {
            let number = out.strip_prefix(line).expect("the line as written");
            assert!(number.bytes().all(|byte| byte.is_ascii_digit()));
            assert!(number.is_empty() || line.ends_with('='));
            assert!(!out.ends_with('=') || out.starts_with('#'));
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

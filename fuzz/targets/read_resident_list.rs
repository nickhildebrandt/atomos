// SPDX-License-Identifier: Apache-2.0

//! What the way to sleep held in memory reads (§7: every parser boundary,
//! decision 0400), the first byte choosing:
//!
//! - even: the rest as the list `atomos-resident` reads at its start,
//!   through `list::read`: every path read is absolute, in its normal form
//!   and after the one before it in byte order, and the list written again
//!   from them is read back as the same paths;
//! - odd: the rest as a disk's `/sys/block/<disk>/stat`, through the
//!   hardware harness's `disk::stat`: reads are read from the first four
//!   numbers of the text, and from nothing else.
//!
//! The list is the image's, which its build writes; the statistics are the
//! kernel's.
//!
//! Checksums: none.

use atomos_hardware_harness::disk;
use atomos_resident_interface::list;

/// The rest as the list.
fn listed(text: &str) {
    let Ok(paths) = list::read(text) else {
        return;
    };
    assert!(!paths.is_empty(), "an empty list read");
    for path in &paths {
        assert!(path.starts_with('/'), "a relative path read: {path:?}");
        assert!(
            path[1..]
                .split('/')
                .all(|part| !part.is_empty() && part != "." && part != ".."),
            "a path read that is not in its normal form: {path:?}"
        );
        assert!(
            !path.chars().any(char::is_control),
            "a path read with a control character: {path:?}"
        );
    }
    assert!(
        paths.windows(2).all(|pair| pair[0] < pair[1]),
        "paths read out of their order"
    );
    assert_eq!(
        list::read(&list::written(&["a header"], &paths)).as_ref(),
        Ok(&paths),
        "a list written again reads otherwise"
    );
}

/// The rest as a disk's statistics.
fn stat(text: &str) {
    let Ok(reads) = disk::stat(text, "sda") else {
        return;
    };
    let fields: Vec<&str> = text.split_whitespace().take(4).collect();
    assert_eq!(fields.len(), 4, "reads read from fewer than four fields");
    assert_eq!(
        fields[0].parse::<u64>(),
        Ok(reads.count),
        "a count the text does not say"
    );
    assert_eq!(
        fields[3].parse::<u64>(),
        Ok(reads.milliseconds),
        "a time the text does not say"
    );
}

/// One run.
fn exercise(data: &[u8]) {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    if selector % 2 == 0 {
        listed(text);
    } else {
        stat(text);
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

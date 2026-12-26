// SPDX-License-Identifier: Apache-2.0

//! An AMD GPU's metrics as amdgpu hands them over in `gpu_metrics` (roadmap
//! M7.83, §7: every parser boundary): a binary structure whose header says
//! its size and revision, read for what it says of the GPU's throttling by
//! the layout each revision fixes. Whatever the bytes, the reader refuses
//! them or reads what they say -- never a crash: a revision not known is
//! said by its header alone, whatever its length (amdgpu cuts a table at a
//! page less a byte); a table of a revision known is as long as its header
//! says and as its structure; a
//! field the driver left all ones is never said, and the independent
//! status's reasons are each named once.

use atomos_hardware::gpu_metrics::{self, LAYOUTS, Said};

/// One run: read the bytes as a metrics table, and the first eight as an
/// independent status's bits.
fn exercise(data: &[u8]) {
    if let Some(bits) = data.get(..8).and_then(|first| first.try_into().ok()) {
        let bits = u64::from_le_bytes(bits);
        let reasons = gpu_metrics::reasons(bits);
        let mut words: Vec<&str> = reasons.iter().map(|reason| reason.word()).collect();
        words.sort_unstable();
        words.dedup();
        assert_eq!(words.len(), reasons.len());
        assert_eq!(reasons.is_empty(), bits == 0);
    }
    let Ok(said) = gpu_metrics::read(data) else {
        return;
    };
    let known = LAYOUTS
        .iter()
        .find(|layout| (layout.format, layout.content) == (data[2], data[3]));
    match said {
        Said::Unknown { format, content } => {
            assert!(known.is_none());
            assert_eq!((format, content), (data[2], data[3]));
        }
        Said::Status { own, independent } => {
            let layout = known.expect("a status is read by a layout known");
            assert_eq!(
                usize::from(u16::from_le_bytes([data[0], data[1]])),
                data.len()
            );
            assert_eq!(usize::from(layout.size), data.len());
            assert_ne!(own, Some(u32::MAX));
            assert_ne!(independent, Some(u64::MAX));
            assert!(independent.is_none() || layout.independent.is_some());
        }
        Said::Residencies(residencies) => {
            let layout = known.expect("residencies are read by a layout known");
            assert_eq!(
                usize::from(u16::from_le_bytes([data[0], data[1]])),
                data.len()
            );
            assert_eq!(usize::from(layout.size), data.len());
            assert!(residencies.len() <= 7);
            assert!(residencies.iter().all(|(_, value)| *value != u32::MAX));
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
        eprintln!("read_gpu_metrics: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

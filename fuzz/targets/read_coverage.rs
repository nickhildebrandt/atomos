// SPDX-License-Identifier: Apache-2.0

//! What the coverage stage's settlement reads (measurement 0243), the
//! first byte choosing: a process's raw profile, as LLVM's runtime of a
//! process the stage measured left it -- a process killed outright, or one
//! a test hands a file of its own -- and a program's `__llvm_covfun`
//! section, as rustc wrote it into a program the stage was handed. Each is
//! read or refused, never a panic: every function a profile is read with
//! has its counters inside the profile, and its counters set to zero
//! change nothing else that is read, its binary IDs among it; every function a section is read
//! with is counted, and with no counter counted no region is.
//!
//! Checksums: none: the hashes both formats hold -- a function's name's
//! MD5, its structural hash, its file names' hash -- name what a record
//! belongs to; none is a sum over the bytes it is read from.

use atomos_ci::conservation::{mapping, profile};

/// One run: the reader the first byte chooses, fed the rest.
fn exercise(data: &[u8]) {
    let Some((choice, input)) = data.split_first() else {
        return;
    };
    if choice % 2 == 0 {
        let Ok(read) = profile::read(input) else {
            return;
        };
        let functions = &read.functions;
        for function in functions {
            assert!(
                function.counters.bytes().end <= input.len(),
                "inside the profile"
            );
            assert_eq!(
                function.counters.values(input).len(),
                function.counters.count
            );
        }
        if let Some(first) = functions.first() {
            let mut cleared = input.to_vec();
            cleared[first.counters.bytes()].fill(0);
            assert_eq!(profile::read(&cleared).as_ref(), Ok(&read));
            assert!(
                first
                    .counters
                    .values(&cleared)
                    .iter()
                    .all(|counter| *counter == 0)
            );
        }
    } else if let Ok(functions) = mapping::read(input) {
        for function in &functions {
            if let Some(counts) = function.mapping.counts(&[]) {
                assert_eq!(counts.len(), function.mapping.regions.len());
                assert!(counts.iter().all(|count| *count == 0), "nothing counted");
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

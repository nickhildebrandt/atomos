// SPDX-License-Identifier: Apache-2.0

//! The assertion daemon running inside the guest.
//!
//! Injected only into test images. A production image contains neither this binary
//! nor the serial plumbing that talks to it.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

fn main() {
    // Phase 2 creates the crates; the pipeline enforces their shape from here
    // on. Behaviour arrives in its own phase.
    eprintln!("atomos-testd: not implemented yet");
    std::process::exit(1);
}

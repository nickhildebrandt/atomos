// SPDX-License-Identifier: Apache-2.0

//! The atomos command line.
//!
//! The only crate where `anyhow` may appear: it is the boundary where a typed
//! error becomes a message a person reads (§6).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

fn main() {
    // Phase 2 creates the crates; the pipeline enforces their shape from here
    // on. Behaviour arrives in its own phase.
    eprintln!("atomos-cli: not implemented yet");
    std::process::exit(1);
}

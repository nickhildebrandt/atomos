// SPDX-License-Identifier: Apache-2.0

//! PID 1 inside the built image.
//!
//! Mounts the squashfs, stacks the tmpfs overlay and hands over to the real init.
//! Carries `deny` rather than `forbid` because it holds the one syscall module
//! the project allows `unsafe` in; see `docs/QUESTIONS.md` Q-004.

#![deny(unsafe_code)]
#![warn(missing_docs)]

fn main() {
    // Phase 2 creates the crates; the pipeline enforces their shape from here
    // on. Behaviour arrives in its own phase.
    eprintln!("atomos-init: not implemented yet");
    std::process::exit(1);
}

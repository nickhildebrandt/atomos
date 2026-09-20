// SPDX-License-Identifier: Apache-2.0

//! Secrets, keys and TPM sealing.
//!
//! Argon2id with the parameters stored in the vault header rather than compiled in,
//! so the cost can be raised later without invalidating existing vaults; see
//! `docs/decisions/0001`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

fn main() {
    // Phase 2 creates the crates; the pipeline enforces their shape from here
    // on. Behaviour arrives in its own phase.
    eprintln!("atomos-vault: not implemented yet");
    std::process::exit(1);
}

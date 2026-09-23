// SPDX-License-Identifier: Apache-2.0

//! Determines the public address and keeps the record current.
//!
//! A service of its own on the target system, not a thread in
//! [`atomos-agent`](../atomos_agent/index.html). The agent answers a local
//! socket and makes no outbound request; this one makes outbound requests and
//! answers nothing. Keeping them apart means the process that talks to the
//! outside has no reason to be reachable from anywhere (§5).
//!
//! It runs under systemd as its own user, with the rights it needs and no
//! others, and it reaches the vault for **one** secret: the credential for the
//! service whose record it updates. It cannot enumerate the vault and cannot
//! read anything else in it. That is the first requirement placed on vault
//! access by a process that is not the builder, and every later on-target
//! service takes the same shape.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

fn main() {
    // The crate exists from day one so the shape is enforced from day one
    // (§5). Behaviour arrives with the phase that needs it.
    eprintln!("atomos-dyndns: not implemented yet");
    std::process::exit(1);
}

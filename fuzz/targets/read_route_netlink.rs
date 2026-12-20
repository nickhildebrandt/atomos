// SPDX-License-Identifier: Apache-2.0

//! What the Network Manager reads of the kernel's route netlink answers
//! (§7: every parser boundary, decision 0121): a datagram of a dump of
//! links, addresses, routes or rules, as `atomos_network_manager::netlink`
//! reads it -- the messages of the dump's sequence, a refusal, an end --
//! and what the objects it hands on say together.
//!
//! What reads is objects whose every byte came from the input; a message of
//! the answer that cannot be read refuses the datagram whole, and the
//! objects read say no more than the input held.

use atomos_network_manager::netlink::{observed, read};

/// The sequence the seeds' messages carry: their dump's.
const SEQUENCE: u32 = 1;

/// One run: read the input as a datagram of the dump's answer.
fn exercise(data: &[u8]) {
    let mut messages = Vec::new();
    let mut interrupted = false;
    let read = read(data, SEQUENCE, "a dump", &mut interrupted, &mut |message| {
        messages.push(message);
    });
    if read.is_err() {
        return;
    }
    // Each message is a netlink header at least.
    assert!(messages.len() * 16 <= data.len());
    let kernel = observed(messages.iter());
    let objects =
        kernel.links.len() + kernel.addresses.len() + kernel.routes.len() + kernel.rules.len();
    assert!(objects <= messages.len());
    for address in &kernel.addresses {
        assert!(address.local.length() <= 128);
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
        eprintln!("read_route_netlink: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

// SPDX-License-Identifier: Apache-2.0

//! Verifies: C-FORMATS-2. Technique: fuzz. Oracle: invariant.
//!
//! The networks file of a test image (Q-144; docs/boot/testd.md, "The
//! networks beside it"), as `atomos test` reads it back out of an image it
//! is handed and the prober reads it to stand on each network: a line a
//! network, ten columns, each escaped as a field of the world is, and each
//! read into the value it holds -- a role, an address, a VLAN id, what the
//! internet is to it, a range, a socket and its tagging, its own range and
//! its place among ways out --
//! `atomos_test_world::networks::Network::read`. The image is anyone's who
//! hands it to `atomos test`. The reading ends in the networks or in the
//! line and the column that say none; the networks read are written by
//! `atomos_test_world::networks::written` and read back as the same
//! networks, value for value, in their order.
//!
//! Its seeds are the router of the document's example, a network behind
//! somebody else's router and one of several ways out, a line a column
//! short, one a column too many, a column empty, a comment between two
//! networks, and a VLAN id 802.1Q reserves.
//!
//! Checksums: none.

use atomos_test_world::networks::{Network, written};

/// One run: the bytes as the networks file.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(read) = Network::read(text) else {
        return;
    };
    let again = written(&read);
    assert!(again.is_ok(), "networks read are written: {again:?}");
    let reread = again.as_deref().ok().map(Network::read);
    assert_eq!(
        reread,
        Some(Ok(read)),
        "networks written read back as other networks"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

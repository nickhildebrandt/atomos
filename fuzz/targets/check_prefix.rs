// SPDX-License-Identifier: Apache-2.0

//! An address with its prefix length as every reader of one reads it
//! (§7: every parser boundary), `atomos_ip_address::Prefix` (decision
//! 0364): a plan's addresses and routes, a `no_proxy` network, any text
//! named a prefix.
//!
//! What reads is written again as text that reads as the same prefix; it
//! holds its own address and its network's first and last; its mask is
//! read back as its length; and the scope table answers for every one of
//! those addresses, its most specific block holding it.
//!
//! Checksums: none.

use std::net::IpAddr;

use atomos_ip_address::{Prefix, block, globally_reachable, scope};

/// One run: read the input as a prefix.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(prefix) = text.parse::<Prefix>() else {
        return;
    };
    assert_eq!(prefix.to_string().parse::<Prefix>().ok(), Some(prefix));
    let first = prefix.network().address();
    let last = prefix.last();
    for address in [prefix.address(), first, last] {
        assert!(prefix.contains(address), "{prefix}: {address}");
        if let Some(held) = block(address) {
            assert!(held.prefix.contains(address));
            assert_eq!(held.scope, scope(address));
        }
        let _: bool = globally_reachable(address);
    }
    assert_eq!(
        Prefix::of_mask(prefix.address(), prefix.mask()),
        Some(prefix)
    );
    assert!(prefix.covers(prefix.network()));
    assert!(matches!(
        (prefix.address(), first),
        (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_))
    ));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

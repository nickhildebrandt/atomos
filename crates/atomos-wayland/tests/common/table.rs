// SPDX-License-Identifier: Apache-2.0

//! The process's table of descriptors, as the tests that lower its limit
//! read it, and the request a raw client sends descriptors beside.

/// The descriptors this process has open now, as the harness counts them
/// (`atomos_testkit::descriptors::open`).
pub(crate) fn open_in_the_table() -> u64 {
    let count = atomos_testkit::descriptors::open().expect("the process's descriptors");
    u64::try_from(count).expect("a count")
}

/// `wl_display.sync` of `callback`, as a raw client writes it: a request
/// that takes no descriptor.
pub(crate) fn raw_sync(callback: u32) -> Vec<u8> {
    let mut message = Vec::new();
    message.extend(1_u32.to_ne_bytes());
    message.extend((12_u32 << 16).to_ne_bytes());
    message.extend(callback.to_ne_bytes());
    message
}

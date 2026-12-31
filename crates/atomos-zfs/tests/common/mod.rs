// SPDX-License-Identifier: Apache-2.0

//! What the binding's tests where ZFS is share: the host the module
//! imports a pool for.

/// The host ID ZFS's module reads, from `/etc/hostid`.
pub(crate) fn hostid() -> u32 {
    let bytes = std::fs::read("/etc/hostid").expect("the host ID");
    u32::from_ne_bytes(bytes[..4].try_into().expect("four bytes"))
}

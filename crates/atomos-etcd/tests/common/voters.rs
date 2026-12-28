// SPDX-License-Identifier: Apache-2.0

//! The voters of a model's cluster, by their place: each one's ID as etcd
//! lists it, beside the IDs of no other member.

/// The ID of the member at `member`, as etcd lists it.
pub(crate) fn id(member: usize) -> u64 {
    u64::try_from(member).expect("a member's place is small") + 0x10
}

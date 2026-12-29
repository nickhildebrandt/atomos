// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-pools, the helper that tells a pool's units
//! which members to create the pool on or import it from.

use super::declaration::messages;

messages! {
    /// A partition marked as a member of a pool that the list on the ESP
    /// does not name was passed over, never read.
    POOL_MEMBER_PASSED_OVER = {
        id: "pool-member-passed-over",
        message_id: 0xa012_e870_7619_4b73_a602_fc08_562c_f018,
        kind: Operational,
        category: Security,
        title: "A partition marked as a pool's member was passed over",
        explanation: "A partition carries the mark of a member of one of the \
                      machine's pools, and the list of the machine's members \
                      on its ESP does not name it. A pool is created on and \
                      imported from the partitions atomos gave the machine \
                      alone, so the partition was never read and is no \
                      member. The entry names the partition, the member it is \
                      marked as and the pool. A disk put into the machine \
                      that carries a copy of a member's mark is one such \
                      partition.",
        remedy: "Take out the disk the partition is on if it does not \
                 belong to the machine. Where it does, it was marked by \
                 another machine or another installation: wipe it before it \
                 is used again.",
        finding: None,
    };

    /// A member of a pool that says `external` was taken from a disk
    /// anybody can put in or take out.
    POOL_MEMBER_EXTERNAL = {
        id: "pool-member-external",
        message_id: 0x00d6_8cd7_9744_4dcc_b017_f254_9b7c_7a46,
        kind: Operational,
        category: Reliability,
        title: "A pool's member was taken from a disk anybody can take out",
        explanation: "A member of the pool is on a disk on USB, an SD card or \
                      another way out of the machine, and the pool's \
                      configuration allows it: the member was taken as the \
                      list on the ESP names it. The entry names the \
                      partition, the member, the pool and what carries the \
                      disk.",
        remedy: "Nothing, where the pool is meant to be on such a disk.",
        finding: Some("pool-on-external-disks"),
    };

    /// The helper could not answer its unit: the pool is neither created
    /// nor imported, and the unit fails.
    POOL_NOT_ANSWERED = {
        id: "pool-not-answered",
        message_id: 0xbb99_12a3_4849_47a0_855d_434b_79b9_624c,
        kind: Operational,
        category: Reliability,
        title: "A pool's members could not be settled",
        explanation: "The helper that tells a pool's units which partitions \
                      to create the pool on or import it from could not \
                      answer, and the unit that asked fails: the pool is \
                      neither created nor imported. The entry says why: a \
                      member missing once the helper's patience passed -- a \
                      pool is never created without one of its disks -- a \
                      member that holds anything but this machine's own pool \
                      of that name, two partitions marked as one member, a \
                      member too small or of another size than the rest of \
                      a mirror, a member on a disk the pool's configuration \
                      does not allow, a machine without a host ID or without \
                      its ESP, or arguments that ask about no pool.",
        remedy: "Mend what the entry names -- put the missing disk in, take \
                 the foreign one out -- and start the machine again; the \
                 units ask again at the next start. Where a member holds \
                 another pool, keep or wipe that disk's data first: atomos \
                 never writes over it.",
        finding: None,
    };
}

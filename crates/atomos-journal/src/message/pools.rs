// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-pools, the program that does a pool unit's act
//! through ZFS's libraries -- the pool's creation on the members the list
//! on the ESP names, its import, its room, its keys and its upkeep -- and
//! of what it decides without them (`atomos-pools-model`).

use super::Message;
use super::declaration::messages;

messages! {
    /// A partition marked as a member of a pool that the list on the ESP
    /// does not name was passed over, never read.
    POOL_MEMBER_PASSED_OVER = Message {
        id: 0xa012_e870_7619_4b73_a602_fc08_562c_f018,
        name: "pool-member-passed-over",
        subject: "A partition marked as a pool's member was passed over",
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
    POOL_MEMBER_EXTERNAL = Message {
        id: 0x00d6_8cd7_9744_4dcc_b017_f254_9b7c_7a46,
        name: "pool-member-external",
        subject: "A pool's member was taken from a disk anybody can take out",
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
    POOL_NOT_ANSWERED = Message {
        id: 0xbb99_12a3_4849_47a0_855d_434b_79b9_624c,
        name: "pool-not-answered",
        subject: "A pool's members could not be settled",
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

    /// The pool waits for a member before it is created.
    POOL_CREATE_WAITING = Message {
        id: 0x6a05_b6e2_9503_4ab5_9b68_e40e_2220_866d,
        name: "pool-create-waiting",
        subject: "A pool waits for its member",
        explanation: "The machine creates the pool at its first start, and a member the list \
                      on its ESP names is not there yet: the creation waits for it, as a pool \
                      is never created without one of its disks, and says so each time the \
                      members it waits for change. The entry names the pool and the members.",
        remedy: "Put in the disk the entry names, or wait for it to come up.",
        finding: None,
    };

    /// The pool was not created, as its unit was stopped while it waited.
    POOL_CREATE_STOPPED = Message {
        id: 0x3539_33f5_d0be_4e41_8ab3_c264_35bc_298c,
        name: "pool-create-stopped",
        subject: "A pool was not created, its unit stopped while it waited",
        explanation: "The unit that creates the pool was stopped while the creation waited for \
                      a member: nothing was written to any disk, and the next start creates \
                      the pool.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A pool created at an earlier start is kept as this machine's now.
    POOL_GUID_KEPT_LATE = Message {
        id: 0xb6c9_801a_37fb_4b1d_b278_5e64_b8c6_62c4,
        name: "pool-guid-kept-late",
        subject: "A pool created at an earlier start was kept as the machine's now",
        explanation: "The pool was created at a start that ended before its GUID was kept on \
                      the ESP -- the machine stopped or lost power just after the creation. \
                      The pool found is the one it made, and its GUID is kept now, so that it \
                      is imported as this machine's from now on.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The pool is being created.
    POOL_CREATING = Message {
        id: 0x36ee_623a_37e6_457a_9ed5_a2fa_ffdf_2ed0,
        name: "pool-creating",
        subject: "A pool is being created on its members",
        explanation: "The machine creates the pool at its first start on the members the entry \
                      names, laid out as the entry says.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The pool was created while a stop waited for it.
    POOL_CREATED_AFTER_STOP = Message {
        id: 0x315c_8ef6_32ef_45f5_9192_584f_23cd_22d3,
        name: "pool-created-after-stop",
        subject: "A pool was created and kept while a stop waited for it",
        explanation: "The machine was asked to stop while it created the pool; the stop waited \
                      for the creation to end, and the pool is created and its GUID kept, so \
                      the next start imports it.",
        remedy: "Nothing.",
        finding: None,
    };

    /// ZFS refused a step of a creation for a while, and was asked again.
    POOL_ASKED_AGAIN = Message {
        id: 0x419b_6753_f3c4_41e0_bfc2_5263_d299_2103,
        name: "pool-asked-again",
        subject: "A step of a pool's creation was asked again",
        explanation: "ZFS refused a step of the pool's creation for a reason that passes -- a \
                      device still busy, say -- and the step is asked again after a pause: \
                      said once, at the debug level, with the first refusal.",
        remedy: "Nothing, unless the creation then fails; its entry says why.",
        finding: None,
    };

    /// A pool was not imported, or is imported unwell.
    POOL_NOT_IMPORTED = Message {
        id: 0xbae4_690e_a3dd_4610_8b32_2f74_202d_cbf3,
        name: "pool-not-imported",
        subject: "A pool was refused at its import, or is unwell",
        explanation: "The pool's unit refused to import the pool -- another host used it last \
                      and did not export it, its members are not this machine's pool, or its \
                      disks did not come in time -- or imported it in a state that is not \
                      well. The unit fails. The entry says which.",
        remedy: "Where another host used the pool last, taking it over is a person's act. \
                 Otherwise mend what the entry names and start the machine again.",
        finding: None,
    };

    /// An act on a pool failed.
    POOL_ACT_FAILED = Message {
        id: 0x0f8d_2f1c_7dfb_4cde_9b82_baef_4c81_296b,
        name: "pool-act-failed",
        subject: "A pool's act failed",
        explanation: "The program that does a pool unit's act through ZFS's libraries -- its \
                      creation, its import, its room, its keys or its upkeep -- could not do \
                      it, and the unit fails. The entry says what failed and ZFS's answer.",
        remedy: "Mend what the entry names and start the unit again.",
        finding: None,
    };

    /// A dataset keeps no room of its own.
    POOL_ROOM_NOT_RESERVED = Message {
        id: 0x1d01_d3cc_4a06_4999_aec4_3751_7cbd_cda5,
        name: "pool-room-not-reserved",
        subject: "A dataset of a pool was given no room of its own",
        explanation: "A dataset of the pool was to keep room of its own -- the journal's, or a \
                      service's -- and ZFS refused the reservation: the pool has not that much \
                      left, or it refused it otherwise. The dataset shares what the pool has \
                      left with the rest, and the unit fails.",
        remedy: "Give the pool more room, or keep less on it.",
        finding: None,
    };

    /// A pool was scrubbed.
    POOL_SCRUBBED = Message {
        id: 0x166f_731e_3f18_400b_a54e_db8c_5130_282a,
        name: "pool-scrubbed",
        subject: "A pool was scrubbed",
        explanation: "ZFS read every block of the pool and checked it against its checksum, \
                      repairing from another copy where the pool keeps one. What it found, the \
                      next health check says.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A pool's disks were trimmed.
    POOL_TRIMMED = Message {
        id: 0x773c_d7c3_b99b_4c8c_a59a_e317_db33_71c0,
        name: "pool-trimmed",
        subject: "A pool's disks were trimmed",
        explanation: "The disks of the pool that take a discard were told which blocks are \
                      free; a disk that takes none is named, and trims nothing.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A disk of a pool cannot be written to.
    POOL_DISK_NOT_WRITABLE = Message {
        id: 0x2151_d280_caa2_4289_84d7_bc90_0818_d427,
        name: "pool-disk-not-writable",
        subject: "A pool's disk cannot be written to",
        explanation: "A disk of the pool is not online, and ZFS cannot write to it: it is not \
                      trimmed, and the health check fails for it. The entry names the disk and \
                      its state.",
        remedy: "Read the health check's entries, and replace or bring back the disk.",
        finding: None,
    };

    /// No disk of a pool can be written to.
    POOL_NOT_TRIMMED = Message {
        id: 0x9304_fd0d_c694_4c98_99aa_6808_b6b2_a454,
        name: "pool-not-trimmed",
        subject: "No disk of a pool could be trimmed",
        explanation: "No disk of the pool can be written to, so nothing is trimmed, and the \
                      unit fails.",
        remedy: "Read the health check's entries, and bring back the pool's disks.",
        finding: None,
    };

    /// A pool is healthy.
    POOL_HEALTHY = Message {
        id: 0xc867_0273_e5e9_4a26_8158_3613_82ef_ae6b,
        name: "pool-healthy",
        subject: "A pool is healthy",
        explanation: "The check of the pool's health found it online, every device without an \
                      error, and nothing that ZFS counts as wrong.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A pool is not healthy.
    POOL_UNHEALTHY = Message {
        id: 0x0d7f_f4c1_e352_40e9_9554_22fc_6bf4_eb28,
        name: "pool-unhealthy",
        subject: "A pool is not healthy",
        explanation: "The check of the pool's health found something wrong: the pool's state, \
                      a device not online or with errors, data it lost and could not repair, \
                      or ZFS's own status and the article of its knowledge base that explains \
                      it -- one entry each. The unit fails.",
        remedy: "Read the entries: replace a failing disk, bring back one that is away, and \
                 restore what was lost from a backup.",
        finding: None,
    };

    /// How full a pool is.
    POOL_ROOM = Message {
        id: 0x9149_bd85_1cda_4039_865c_1eb4_0ca6_9ed1,
        name: "pool-room",
        subject: "How full a pool is",
        explanation: "The watch over the pool's room says how full its root dataset is.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A pool is nearly full.
    POOL_FULL = Message {
        id: 0x09c2_b8ce_9158_4b35_b99d_018e_e9c6_70c3,
        name: "pool-full",
        subject: "A pool is nearly full",
        explanation: "The pool is as full as the share its configuration warns from, or \
                      fuller: the watch fails. A pool that fills stops taking writes, and ZFS \
                      slows before it does.",
        remedy: "Free room on the pool, or give it more.",
        finding: None,
    };

    /// A pool's room is said as nothing.
    POOL_ROOM_UNREAD = Message {
        id: 0x7a9d_0245_ee0a_4c2c_a277_31a6_fab2_9793,
        name: "pool-room-unread",
        subject: "A pool's room could not be read",
        explanation: "ZFS said the pool's root dataset has no room, used or available, which \
                      it never says of a pool imported: the watch fails. The entry says what \
                      ZFS said.",
        remedy: "Read the pool's other entries; report it as a fault of atomos where the pool \
                 is well.",
        finding: None,
    };
}

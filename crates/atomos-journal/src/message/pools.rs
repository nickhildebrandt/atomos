// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-pools, the program that does a pool unit's act
//! through ZFS's libraries -- the pool's creation on the members the list
//! on the ESP names, its import, its room, its keys and its upkeep -- and
//! of what it decides without them (`atomos-pools-model`).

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

    /// The pool waits for a member before it is created.
    POOL_CREATE_WAITING = {
        id: "pool-create-waiting",
        message_id: 0x6a05_b6e2_9503_4ab5_9b68_e40e_2220_866d,
        kind: Operational,
        category: Reliability,
        title: "A pool waits for its member",
        explanation: "The machine creates the pool at its first start, and a member the list \
                      on its ESP names is not there yet: the creation waits for it, as a pool \
                      is never created without one of its disks, and says so each time the \
                      members it waits for change. The entry names the pool and the members.",
        remedy: "Put in the disk the entry names, or wait for it to come up.",
        finding: None,
    };

    /// The pool was not created, as its unit was stopped while it waited.
    POOL_CREATE_STOPPED = {
        id: "pool-create-stopped",
        message_id: 0x3539_33f5_d0be_4e41_8ab3_c264_35bc_298c,
        kind: Information,
        category: Build,
        title: "A pool was not created, its unit stopped while it waited",
        explanation: "The unit that creates the pool was stopped while the creation waited for \
                      a member: nothing was written to any disk, and the next start creates \
                      the pool.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A pool created at an earlier start is kept as this machine's now.
    POOL_GUID_KEPT_LATE = {
        id: "pool-guid-kept-late",
        message_id: 0xb6c9_801a_37fb_4b1d_b278_5e64_b8c6_62c4,
        kind: Operational,
        category: Reliability,
        title: "A pool created at an earlier start was kept as the machine's now",
        explanation: "The pool was created at a start that ended before its GUID was kept on \
                      the ESP -- the machine stopped or lost power just after the creation. \
                      The pool found is the one it made, and its GUID is kept now, so that it \
                      is imported as this machine's from now on.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The pool is being created.
    POOL_CREATING = {
        id: "pool-creating",
        message_id: 0x36ee_623a_37e6_457a_9ed5_a2fa_ffdf_2ed0,
        kind: Information,
        category: Build,
        title: "A pool is being created on its members",
        explanation: "The machine creates the pool at its first start on the members the entry \
                      names, laid out as the entry says.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The pool was created while a stop waited for it.
    POOL_CREATED_AFTER_STOP = {
        id: "pool-created-after-stop",
        message_id: 0x315c_8ef6_32ef_45f5_9192_584f_23cd_22d3,
        kind: Information,
        category: Build,
        title: "A pool was created and kept while a stop waited for it",
        explanation: "The machine was asked to stop while it created the pool; the stop waited \
                      for the creation to end, and the pool is created and its GUID kept, so \
                      the next start imports it.",
        remedy: "Nothing.",
        finding: None,
    };

    /// ZFS refused a step of a creation for a while, and was asked again.
    POOL_ASKED_AGAIN = {
        id: "pool-asked-again",
        message_id: 0x419b_6753_f3c4_41e0_bfc2_5263_d299_2103,
        kind: Information,
        category: Build,
        title: "A step of a pool's creation was asked again",
        explanation: "ZFS refused a step of the pool's creation for a reason that passes -- a \
                      device still busy, say -- and the step is asked again after a pause: \
                      said once, at the info level, with the first refusal.",
        remedy: "Nothing, unless the creation then fails; its entry says why.",
        finding: None,
    };

    /// A pool was not imported, or is imported unwell.
    POOL_NOT_IMPORTED = {
        id: "pool-not-imported",
        message_id: 0xbae4_690e_a3dd_4610_8b32_2f74_202d_cbf3,
        kind: Operational,
        category: Reliability,
        title: "A pool was refused at its import, or is unwell",
        explanation: "The pool's unit refused to import the pool -- another host used it last \
                      and did not export it, its members are not this machine's pool, or its \
                      disks did not come in time -- or imported it in a state that is not \
                      well. The unit fails. The entry says which.",
        remedy: "Where another host used the pool last, taking it over is a person's act. \
                 Otherwise mend what the entry names and start the machine again.",
        finding: None,
    };

    /// An act on a pool failed.
    POOL_ACT_FAILED = {
        id: "pool-act-failed",
        message_id: 0x0f8d_2f1c_7dfb_4cde_9b82_baef_4c81_296b,
        kind: Operational,
        category: Reliability,
        title: "A pool's act failed",
        explanation: "The program that does a pool unit's act through ZFS's libraries -- its \
                      creation, its import, its room, its keys or its upkeep -- could not do \
                      it, and the unit fails. The entry says what failed and ZFS's answer.",
        remedy: "Mend what the entry names and start the unit again.",
        finding: None,
    };

    /// A dataset keeps no room of its own.
    POOL_ROOM_NOT_RESERVED = {
        id: "pool-room-not-reserved",
        message_id: 0x1d01_d3cc_4a06_4999_aec4_3751_7cbd_cda5,
        kind: Operational,
        category: Reliability,
        title: "A dataset of a pool was given no room of its own",
        explanation: "A dataset of the pool was to keep room of its own -- the journal's, or a \
                      service's -- and ZFS refused the reservation: the pool has not that much \
                      left, or it refused it otherwise. The dataset shares what the pool has \
                      left with the rest, and the unit fails.",
        remedy: "Give the pool more room, or keep less on it.",
        finding: None,
    };

    /// The diagnostic record's place in the journal's directory was laid
    /// as a link to its dataset, set anew, or taken away.
    POOL_RECORD_PLACE_LAID = {
        id: "pool-record-place-laid",
        message_id: 0x55c4_2062_1d87_4cf3_ad24_04c4_2bf3_f67a,
        kind: Information,
        category: Build,
        title: "The diagnostic record's place was laid or taken away",
        explanation: "journald keeps the diagnostic record, its namespace atomos-record, in a \
                      directory named by the machine's ID beside the journal's. Where the image \
                      raises detail, that place is a link to the record's own dataset on the \
                      state pool, which the pool's reserve unit lays as the machine starts, \
                      before the record's journald opens it; where the image raises none, the \
                      unit takes the link away. The entry says which, and where a link named \
                      another place, which.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The diagnostic record's place was refused: anything there that is no
    /// link is left as it is.
    POOL_RECORD_PLACE_REFUSED = {
        id: "pool-record-place-refused",
        message_id: 0xa92b_df73_4f40_4ce0_ba16_bc13_6dea_bb7a,
        kind: Operational,
        category: Reliability,
        title: "The diagnostic record's place was left as it is",
        explanation: "The diagnostic record's place beside the journal's, named by the \
                      machine's ID, is a directory or a file rather than a link to the record's \
                      dataset -- as journald leaves it where it opened the record while the link \
                      was missing -- or the machine's ID or the place could not be read. What is \
                      there is never removed or written over: it may hold records. The record's \
                      journald writes into the journal's dataset meanwhile, and the pool's \
                      reserve unit fails.",
        remedy: "Read what the directory holds with journalctl --namespace=atomos-record, \
                 then remove it; the next start lays the link.",
        finding: None,
    };

    /// A pool was scrubbed.
    POOL_SCRUBBED = {
        id: "pool-scrubbed",
        message_id: 0x166f_731e_3f18_400b_a54e_db8c_5130_282a,
        kind: Information,
        category: Build,
        title: "A pool was scrubbed",
        explanation: "ZFS read every block of the pool and checked it against its checksum, \
                      repairing from another copy where the pool keeps one. What it found, the \
                      next health check says.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A pool's disks were trimmed.
    POOL_TRIMMED = {
        id: "pool-trimmed",
        message_id: 0x773c_d7c3_b99b_4c8c_a59a_e317_db33_71c0,
        kind: Information,
        category: Build,
        title: "A pool's disks were trimmed",
        explanation: "The disks of the pool that take a discard were told which blocks are \
                      free; a disk that takes none is named, and trims nothing.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A disk of a pool cannot be written to.
    POOL_DISK_NOT_WRITABLE = {
        id: "pool-disk-not-writable",
        message_id: 0x2151_d280_caa2_4289_84d7_bc90_0818_d427,
        kind: Operational,
        category: Reliability,
        title: "A pool's disk cannot be written to",
        explanation: "A disk of the pool is not online, and ZFS cannot write to it: it is not \
                      trimmed, and the health check fails for it. The entry names the disk and \
                      its state.",
        remedy: "Read the health check's entries, and replace or bring back the disk.",
        finding: None,
    };

    /// No disk of a pool can be written to.
    POOL_NOT_TRIMMED = {
        id: "pool-not-trimmed",
        message_id: 0x9304_fd0d_c694_4c98_99aa_6808_b6b2_a454,
        kind: Operational,
        category: Reliability,
        title: "No disk of a pool could be trimmed",
        explanation: "No disk of the pool can be written to, so nothing is trimmed, and the \
                      unit fails.",
        remedy: "Read the health check's entries, and bring back the pool's disks.",
        finding: None,
    };

    /// A pool is healthy.
    POOL_HEALTHY = {
        id: "pool-healthy",
        message_id: 0xc867_0273_e5e9_4a26_8158_3613_82ef_ae6b,
        kind: Information,
        category: Build,
        title: "A pool is healthy",
        explanation: "The check of the pool's health found it online, every device without an \
                      error, and nothing that ZFS counts as wrong.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A pool is not healthy.
    POOL_UNHEALTHY = {
        id: "pool-unhealthy",
        message_id: 0x0d7f_f4c1_e352_40e9_9554_22fc_6bf4_eb28,
        kind: Operational,
        category: Reliability,
        title: "A pool is not healthy",
        explanation: "The check of the pool's health found something wrong: the pool's state, \
                      a device not online or with errors, data it lost and could not repair, \
                      or ZFS's own status and the article of its knowledge base that explains \
                      it -- one entry each. The unit fails.",
        remedy: "Read the entries: replace a failing disk, bring back one that is away, and \
                 restore what was lost from a backup.",
        finding: None,
    };

    /// How full a pool is.
    POOL_ROOM_READ = {
        id: "pool-room-read",
        message_id: 0x9149_bd85_1cda_4039_865c_1eb4_0ca6_9ed1,
        kind: Information,
        category: Build,
        title: "How full a pool is",
        explanation: "The watch over the pool's room says how full its root dataset is.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A pool is nearly full.
    POOL_FULL = {
        id: "pool-full",
        message_id: 0x09c2_b8ce_9158_4b35_b99d_018e_e9c6_70c3,
        kind: Operational,
        category: Reliability,
        title: "A pool is nearly full",
        explanation: "The pool's datasets are as full as the share its configuration warns \
                      from, or fuller, of the room its headroom leaves them: the watch fails. A \
                      pool that fills stops taking writes, and ZFS slows before it does; a \
                      file deleted frees nothing while a snapshot holds it.",
        remedy: "Destroy the oldest snapshots its backup already sent, or give the pool \
                 more disks. Only last, as a weakening of your own, let the headroom's \
                 reservation go as the entry names it, and give it back by the command the \
                 entry names once there is room.",
        finding: None,
    };

    /// A pool's room is said as nothing.
    POOL_ROOM_UNREAD = {
        id: "pool-room-unread",
        message_id: 0x7a9d_0245_ee0a_4c2c_a277_31a6_fab2_9793,
        kind: Operational,
        category: Reliability,
        title: "A pool's room could not be read",
        explanation: "ZFS said the pool's root dataset has no room, used or available, which \
                      it never says of a pool imported: the watch fails. The entry says what \
                      ZFS said.",
        remedy: "Read the pool's other entries; report it as a fault of atomos where the pool \
                 is well.",
        finding: None,
    };

    /// A pool is as atomos gives it: its properties, or the room its
    /// datasets keep, read back.
    POOL_AS_GIVEN = {
        id: "pool-as-given",
        message_id: 0x9051_5a08_f686_4db7_b3ad_b72f_2462_118b,
        kind: Information,
        category: Build,
        title: "A pool is as atomos gives it",
        explanation: "A check read back through ZFS's libraries what atomos gives the pool -- \
                      its failure mode, the properties of its root dataset and its headroom, \
                      or the room each of its datasets keeps -- and found each as given. The \
                      entry names what it read.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A property atomos gives a pool is not as it gives it.
    POOL_PROPERTY_DEPARTED = {
        id: "pool-property-departed",
        message_id: 0x6628_7cc1_65e4_4538_a1f5_94c7_4b47_cd64,
        kind: Operational,
        category: Reliability,
        title: "A pool's property is not as atomos gives it",
        explanation: "A check read back a property atomos gives the pool -- its failure mode, \
                      a property of its root dataset, which every dataset of it inherits, or \
                      its headroom's reservation -- and found it otherwise, and the check \
                      fails. The entry names the property, what it was found to be and what \
                      atomos gives it. A property set by hand, a pool's headroom let go, or \
                      a pool made before the image gave it the property is such a pool.",
        remedy: "Set the property back as the entry names it, or start the pool's import \
                 unit again, which gives the root its properties. A headroom let go is given \
                 back by the command its pool's room watch names.",
        finding: None,
    };

    /// A dataset keeps less room of its own than it is given.
    POOL_ROOM_SHORT = {
        id: "pool-room-short",
        message_id: 0x9127_3a43_1c16_4620_8f41_d9cb_06b2_4186,
        kind: Operational,
        category: Reliability,
        title: "A dataset of a pool keeps less room than it is given",
        explanation: "A check read back the reservation of a dataset of the pool that keeps \
                      room of its own -- the journal's, the device vault's or a service's -- \
                      and found it below what the dataset is given, or could not read it: the \
                      dataset shares what the pool has left with the rest, and a pool filled \
                      from above takes its writes. The check fails; the entry names the \
                      dataset, its reservation and what it is given.",
        remedy: "Start the pool's unit that sets the room its datasets keep again.",
        finding: None,
    };

    /// A machine a backup hub receives was given its share of the pool.
    POOL_SHARE_GIVEN = {
        id: "pool-share-given",
        message_id: 0x25e7_842a_7f65_43bc_8d23_f719_ac74_c37f,
        kind: Information,
        category: Build,
        title: "A machine a backup hub receives was given its share",
        explanation: "A backup hub bounds what each machine it receives may fill by a quota: \
                      its even share of nine tenths of the room the pool's datasets have \
                      beside its headroom, so that a machine that sends without end fills its \
                      own share and nobody else's. The entry names the machine's dataset and \
                      its quota in bytes.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A machine a backup hub receives is bounded by no share of the pool.
    POOL_SHARE_NOT_GIVEN = {
        id: "pool-share-not-given",
        message_id: 0xc67e_b8bb_ee63_fb02_282a_df4a_751c_c353,
        kind: Operational,
        category: Reliability,
        title: "A machine a backup hub receives is bounded by no share",
        explanation: "A backup hub bounds what each machine it receives may \
                      fill by a quota below the pool's room, so that a \
                      machine that sends without end fills its own share and \
                      nobody else's. A check read back the quota of a \
                      machine's dataset and found none, or one no lower than \
                      all the room of the pool: that machine can fill the \
                      pool and stop every other machine's backups. The check \
                      fails; the entry names the machine's dataset and the \
                      pool's room in bytes.",
        remedy: "Start the hub's unit that grants the backup's accounts their \
                 powers again: it gives each machine its share.",
        finding: None,
    };

    /// The datasets of a backed-up pool were bounded together, the room
    /// of its backup's snapshots kept beside them.
    POOL_BOUND = {
        id: "pool-bound",
        message_id: 0xe901_3080_f005_4b0c_889b_82b8_b2c4_35aa,
        kind: Information,
        category: Build,
        title: "A backed-up pool's datasets were bounded beside its \
                snapshots' room",
        explanation: "A pool whose datasets are backed up keeps room for the \
                      backup's snapshots beside every dataset, whatever they \
                      hold: a quota of its root dataset, of all the pool's \
                      room less that, which ZFS counts every dataset below it \
                      against at every write. One a service fills to its end \
                      stops there, and the snapshots still have their room. \
                      The entry names the pool and the quota in bytes.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The datasets of a backed-up pool are bounded by no quota that keeps
    /// the room of its backup's snapshots beside them.
    POOL_NOT_BOUND = {
        id: "pool-not-bound",
        message_id: 0x8992_d22f_2bab_437b_992e_d8c1_3330_d956,
        kind: Operational,
        category: Reliability,
        title: "A backed-up pool keeps no room for its snapshots",
        explanation: "A pool whose datasets are backed up keeps room for the \
                      backup's snapshots beside every dataset, by a quota of \
                      its root dataset. Its root has no such quota -- the \
                      pool had less than that room free as the machine \
                      started -- or a person set its quota to another than \
                      the one its backup recorded, which is left as it is, \
                      or the pool holds less than its quota. A dataset \
                      filled to its end can then take the room the snapshots \
                      need, and the backup takes none.",
        remedy: "Where the message names a command, run it: it sets the quota \
                 the backup recorded again. Otherwise make room on the pool, or \
                 give it more disks, and start the unit that bounds its \
                 datasets again.",
        finding: None,
    };

    /// The datasets of a backed-up pool hold nearly all the room its bound
    /// leaves them.
    POOL_NEARLY_BOUND = {
        id: "pool-nearly-bound",
        message_id: 0x7161_8d19_71eb_47ef_88f3_164f_0f15_b831,
        kind: Operational,
        category: Reliability,
        title: "A backed-up pool's datasets are nearly at their bound",
        explanation: "The datasets of a pool whose datasets are backed up are \
                      bounded together by a quota of its root, which keeps \
                      the room of the backup's snapshots beside them. They \
                      hold as much of it as the share its configuration warns \
                      from, or more: the watch fails. Once they reach the \
                      bound, every dataset of the pool is full, and the \
                      backup's snapshot of that moment restores none of them; \
                      every moment before stays whole. The entry names the \
                      dataset that holds the most, and the unit that writes \
                      it.",
        remedy: "Find why the unit the entry names writes so much, and delete \
                 what it need not keep, or give the pool more disks.",
        finding: None,
    };

    /// The bound a backup set on a pool's root was let go: the pool is
    /// backed up no more.
    POOL_UNBOUND = {
        id: "pool-unbound",
        message_id: 0x2f72_8b80_2e3b_4986_98c6_9fc2_7629_57e0,
        kind: Information,
        category: Build,
        title: "A pool backed up no more has its bound let go",
        explanation: "The pool's root held the quota its backup bounded its \
                      datasets by, and the configuration backs the pool up no \
                      more: the import let the quota go, so that its datasets \
                      have all of the pool's room again, a disk added since \
                      counted. The entry names the pool and the quota in \
                      bytes.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A dataset a pool's record says was made or found is not there (the
    /// owner's D-20261225-0413-3): said by `atomos-pools lost`, the pool's
    /// unit without root, from the facts the import and the key units laid,
    /// and never made again, empty.
    DATASET_MISSING = {
        id: "dataset-missing",
        message_id: 0xc8a6_05f1_6778_f8c1_0fa9_ed48_d059_1b5e,
        kind: Operational,
        category: Reliability,
        title: "A dataset of a pool is missing",
        explanation: "The pool's record of its datasets -- the user property \
                      atomos:made of its root dataset -- says that the dataset the entry \
                      names was made or found on its pool, and the pool does not have \
                      it: what it kept was lost, or a person destroyed it. atomos does \
                      not make it again, empty, which would start its services on \
                      nothing: its mount is held, and every service that keeps its \
                      state there is not started. Everything else on the machine \
                      starts.",
        remedy: "Bring the data back by a restore of the pool from its backups: atomos \
                 restore orders it, and the machine's next image carries the order. \
                 Where no backup holds it and its data is given up, it cannot be made \
                 anew, empty, by atomos yet. Where the dataset is there under another \
                 name, it was renamed by hand: give it back its name.",
        finding: None,
    };

    /// Whether a dataset of a pool is there was not asked.
    DATASET_NOT_ASKED = {
        id: "dataset-not-asked",
        message_id: 0x543d_ae4d_2b09_4519_8b16_a1bb_bf96_5e5d,
        kind: Operational,
        category: Reliability,
        title: "A dataset of a pool was not asked whether it is there",
        explanation: "ZFS was not asked whether a dataset the image gives the pool is there: \
                      the entry says why. Nothing is made on the pool at this start, as \
                      nothing tells a dataset never made from one lost, and the act fails.",
        remedy: "Read the pool's other entries and ZFS's: where the pool is well, report it as \
                 a fault of atomos.",
        finding: None,
    };

    /// A dataset the pool's record plans was not made.
    DATASET_NOT_MADE = {
        id: "dataset-not-made",
        message_id: 0x9a4e_b20e_8196_4d84_8102_c0d1_bf3b_cde2,
        kind: Operational,
        category: Reliability,
        title: "A dataset of a pool is not made",
        explanation: "The pool's record plans a dataset the image gives it, and ZFS did not \
                      make it: the entry says why. Nothing is mounted from it, and the act \
                      fails; the record keeps it planned, so that the next start makes it.",
        remedy: "Read why the entry gives; where the pool is full, free room on it or give it \
                 more.",
        finding: None,
    };

    /// A dataset below one the pool lost is not made.
    DATASET_BELOW_LOST = {
        id: "dataset-below-lost",
        message_id: 0xe4ee_b606_267c_45c9_a758_49ab_d4a3_c412,
        kind: Operational,
        category: Reliability,
        title: "A dataset of a pool is not made below one lost",
        explanation: "The image gives the pool a dataset that is not there, inside a dataset \
                      the pool lost (said before it as dataset-missing): it is not made, as it \
                      would be made into the lost one's place. Its mount is held with the lost \
                      one's.",
        remedy: "Bring the lost dataset back, as its own entry says: this one is made at the \
                 start after.",
        finding: None,
    };

    /// The record of a pool's datasets was not read.
    DATASET_RECORD_NOT_READ = {
        id: "dataset-record-not-read",
        message_id: 0x5344_8e38_338b_471c_9a41_8827_389e_28d8,
        kind: Operational,
        category: Reliability,
        title: "The record of a pool's datasets was not read",
        explanation: "The pool's record of the datasets it was given -- the user property \
                      atomos:made of its root dataset -- could not be read, or does not read \
                      as one: the entry says why. Nothing is made on the pool at this start, \
                      as nothing tells a dataset never made from one lost; each that is there \
                      is used as it is.",
        remedy: "Read why the entry gives. Where the property was changed by hand, set it back \
                 from the pool's backups.",
        finding: None,
    };

    /// A pool carries no record of the datasets it was given.
    DATASET_RECORD_ABSENT = {
        id: "dataset-record-absent",
        message_id: 0x88aa_09cf_fd91_4348_8ffb_a250_49d6_6699,
        kind: Operational,
        category: Reliability,
        title: "A pool carries no record of its datasets",
        explanation: "The pool's root dataset carries no record of the datasets it was given \
                      (the user property atomos:made), which atomos writes as it creates a \
                      pool: the pool was made otherwise, or the property removed. Nothing is \
                      made on it, as nothing tells a dataset never made from one lost; each \
                      that is there is used as it is.",
        remedy: "Restore the pool from its backups, or have atomos create it anew.",
        finding: None,
    };

    /// A dataset the pool lost is held, never made again.
    DATASET_HELD = {
        id: "dataset-held",
        message_id: 0xf5d3_9a6a_c2fc_4aab_9c1f_de4d_0e6a_5c5b,
        kind: Operational,
        category: Reliability,
        title: "A dataset a pool lost is held",
        explanation: "The pool's record says a dataset the image gives it was made or found, \
                      and it is not there: it is not made again, empty, and its mount is held. \
                      The pool's unit that says what it lost says it as dataset-missing.",
        remedy: "Read the entry dataset-missing of the same dataset.",
        finding: None,
    };

    /// A dataset made before a start ended is recorded now.
    DATASET_RECORDED_LATE = {
        id: "dataset-recorded-late",
        message_id: 0x3035_f407_7c91_4789_87a9_ca9d_637a_11f0,
        kind: Operational,
        category: Reliability,
        title: "A dataset made at a start cut short is recorded",
        explanation: "A start made a dataset of the pool and ended before it recorded it as \
                      made: it is recorded now, and used as it is.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A dataset is made on a pool.
    DATASET_MAKING = {
        id: "dataset-making",
        message_id: 0x5183_75ee_74dc_4ac7_bb9b_0bdb_a8c4_9472,
        kind: Information,
        category: Build,
        title: "A dataset of a pool is made",
        explanation: "The image gives the pool a dataset its record never had, or one a start \
                      planned and ended, or was refused, before it was made: it is made now, \
                      and recorded as made.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A dataset atomos did not make is recorded as found.
    DATASET_FOUND = {
        id: "dataset-found",
        message_id: 0x3390_89c6_3eb8_44f5_9fa7_a72d_f406_c0d8,
        kind: Operational,
        category: Reliability,
        title: "A dataset atomos did not make is recorded as found",
        explanation: "The image gives the pool a dataset that is there, and that the pool's \
                      record never had: atomos did not make it. It is used as it is, and \
                      recorded as found, so that it is never made again, empty, once it is \
                      lost.",
        remedy: "Nothing, where the dataset is the one meant. Where it is not, rename it and \
                 restart the machine.",
        finding: None,
    };

    /// A thing a pool's record holds planned is made by its maker, and
    /// recorded made.
    THING_MADE = {
        id: "thing-made",
        message_id: 0x57e1_bda3_d8e3_4615_acd3_8a1f_138c_38ab,
        kind: Information,
        category: Build,
        title: "A thing the pool's record planned is made, and recorded made",
        explanation: "The record of what the pool was given -- the user property atomos:made \
                      of its root dataset -- holds a thing made in one of its datasets planned \
                      and not yet made: the device vault, planned by the pool's creation, or a \
                      cluster member's etcd data, planned with k3s's dataset. Its maker, asked \
                      to make it, made it, or holds it already -- a start that ended after its \
                      making and before its record --, and it is recorded made, so that it is \
                      never made again: a cluster is never founded again on a member that \
                      lost its etcd data.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A thing a pool's record holds planned was not made.
    THING_NOT_MADE = {
        id: "thing-not-made",
        message_id: 0x0c96_897a_7d41_4d5e_aee2_ce84_7f37_40cd,
        kind: Operational,
        category: Reliability,
        title: "A thing the pool's record planned was not made",
        explanation: "The record of what the pool was given holds a thing planned and not \
                      yet made, and it is not made: the device vault, whose maker, asked to \
                      make it, refused; or a cluster member's etcd data, told made where \
                      etcd's member directory is not there -- the word is judged by that \
                      directory, never taken by itself. The entry says why. It stays planned, \
                      so that the next start asks again; what needs it does not start at this \
                      one.",
        remedy: "Read the maker's own entry of this start, which says why, and mend that; \
                 for a cluster member, k3s's unit says whether k3s founded or joined.",
        finding: None,
    };

    /// A thing a pool's record holds made, or never had, was told lost.
    THING_LOST = {
        id: "thing-lost",
        message_id: 0x4e7f_cd5a_b5f0_4547_a517_966e_4c88_324e,
        kind: Operational,
        category: Reliability,
        title: "A thing the pool's record holds made is told lost where it is not there",
        explanation: "The record of what the pool was given holds a thing -- the device vault, \
                      or a cluster member's etcd data -- made, or has no entry of it though the \
                      creation of its dataset plans it: its maker was told so, and where it is \
                      not there it is lost, never made again. The keyring says the device \
                      vault's loss itself; a member that lost its etcd data joins a member \
                      that answers and takes the cluster's data from it, and founds no \
                      cluster anew. Where the thing is there, nothing changes.",
        remedy: "Read the maker's own entry of this start; for a cluster member, k3s's unit \
                 says whether a member answered.",
        finding: None,
    };

    /// A thing's maker did not answer.
    THING_MAKER_NOT_ANSWERED = {
        id: "thing-maker-not-answered",
        message_id: 0x164b_33d6_3612_470b_9ba7_4c16_0756_75ef,
        kind: Operational,
        category: Reliability,
        title: "The maker of a thing the pool's record names did not answer",
        explanation: "The unit that reads a thing's entry in the pool's record -- the device \
                      vault's -- could not tell its maker, the keyring, what the record says: \
                      its socket was not there, or it did not answer in time. Nothing is \
                      recorded, and the maker takes the thing for not known: nothing is made, \
                      and nothing is taken for lost. The act fails.",
        remedy: "Read the keyring's entries of this start, which say why it does not answer.",
        finding: None,
    };

    /// The record of a pool's datasets was not written.
    DATASET_RECORD_NOT_WRITTEN = {
        id: "dataset-record-not-written",
        message_id: 0x7e5d_6332_7bf1_4c38_aa84_6d30_6cec_7b82,
        kind: Operational,
        category: Reliability,
        title: "The record of a pool's datasets was not written",
        explanation: "The pool's record of the datasets it was given could not be written: ZFS \
                      refused it, or it would be longer than ZFS keeps of a property. Nothing \
                      more is made on the pool at this start, and the act fails.",
        remedy: "Read why the entry gives. Where the record is too long, give the pool fewer \
                 datasets.",
        finding: None,
    };

    /// The fact that a dataset is held was not laid or taken away.
    DATASET_HOLD_NOT_LAID = {
        id: "dataset-hold-not-laid",
        message_id: 0xbb36_741b_4cff_4a8c_b2c2_7b9a_58a9_14af,
        kind: Operational,
        category: Reliability,
        title: "The fact that a dataset is held was not laid",
        explanation: "The act that gives a pool its datasets lays a file for each it holds -- \
                      lost, or below one lost -- which the dataset's mount asserts is not \
                      there, and takes it away when the dataset is there again; that file \
                      could not be laid or taken away: the entry says why. The dataset's mount \
                      is not held as it should be, and the act fails.",
        remedy: "Read why the entry gives: /run/atomos-pools/held is in memory, so it is a \
                 fault of atomos where the machine is well.",
        finding: None,
    };

    /// A pool lost none of the datasets it was given.
    DATASET_NONE_LOST = {
        id: "dataset-none-lost",
        message_id: 0x5db2_a2a5_0ffe_4014_8d6e_5617_f091_e7a4,
        kind: Information,
        category: Build,
        title: "A pool lost none of its datasets",
        explanation: "The pool's unit that says what the pool lost found none of the datasets \
                      it was given lost.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The facts of what a pool lost were not read.
    DATASET_HOLDS_NOT_READ = {
        id: "dataset-holds-not-read",
        message_id: 0xe9f7_8766_9dc9_4f43_8139_a054_9cd5_13f1,
        kind: Operational,
        category: Reliability,
        title: "What a pool lost was not read",
        explanation: "The pool's unit that says what the pool lost could not read the facts \
                      the acts that give it datasets laid: the entry says why, and the unit \
                      fails.",
        remedy: "Read why the entry gives; where the machine is well, report it as a fault of \
                 atomos.",
        finding: None,
    };
}

// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-operations, the operations service of a person
//! (decision 0335): its stop and its end, the work it finds at its start
//! and what it does with it, its journals' faults, the folders the service
//! manager keeps for it, a run that broke or left what it wrote, and a
//! caller it refused.

use super::declaration::messages;

messages! {
    /// The service could not start, or ended otherwise than asked.
    OPERATIONS_ENDED = {
        id: "operations-ended",
        message_id: 0x03dc_40ee_91e5_40d4_b8a3_1f21_d912_6b5b,
        kind: Operational,
        category: Reliability,
        title: "The person's operations service could not serve",
        explanation: "The service that runs every app's long work of the \
                      person's -- a copy, a move, an extraction -- ended \
                      otherwise than its stop asked, or did not start: it \
                      was given arguments it does not take, the session \
                      names no bus or no place for its journals, another \
                      program holds its name on the session bus, or the \
                      bus or its loop failed. Work it ran is kept in its \
                      journals and found again at its next start. The \
                      entry says why.",
        remedy: "Mend what the entry names and start it again: an app \
                 that hands it work starts it by its name on the session \
                 bus, and the next login starts it where work waits.",
        finding: None,
    };

    /// The service was asked to stop, and stops every run in order.
    OPERATIONS_STOPPING = {
        id: "operations-stopping",
        message_id: 0x345f_fd30_3286_483d_8c49_6c0f_cd8e_44de,
        kind: Information,
        category: Build,
        title: "The operations service stops, as it was asked",
        explanation: "The service was sent the signal the entry names -- \
                      systemd's stop, at the end of the session -- and \
                      stops every run in order: each is recorded \
                      interrupted in its journal, to be offered again at \
                      the next start.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The service stopped in order.
    OPERATIONS_STOPPED = {
        id: "operations-stopped",
        message_id: 0x9c85_67fd_147f_4aa2_bb8f_e2aa_fa8f_d182,
        kind: Information,
        category: Build,
        title: "The operations service stopped in order",
        explanation: "Every run stopped and recorded where it was; the \
                      service ended as the signal the entry names asked.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A piece of work found at the start, and what the service does with
    /// it.
    OPERATIONS_WORK_FOUND = {
        id: "operations-work-found",
        message_id: 0x25f0_2d21_ede7_4fd2_95e4_afd4_be8e_198c,
        kind: Information,
        category: Build,
        title: "The operations service found a piece of work at its start",
        explanation: "A journal of a piece of work was left by the \
                      service's last run, by its crash or by the machine's \
                      restart. The entry names the work and what follows: \
                      it goes on by itself, it waits for the person, who \
                      is asked whether it goes on -- with the cause of its \
                      interruption -- or it had ended and is shown so.",
        remedy: "Nothing; the person answers the question the app shows.",
        finding: None,
    };

    /// A journal of the service's could not be read, cut back or removed,
    /// or records no work.
    OPERATIONS_JOURNAL_FAULT = {
        id: "operations-journal-fault",
        message_id: 0x7b7b_fc50_bfc5_4105_baa5_630e_e5be_52a0,
        kind: Operational,
        category: Reliability,
        title: "A journal of the operations service could not be kept",
        explanation: "The service keeps each piece of work's journal in \
                      the person's state directory. The entry names the \
                      journal and what failed: its folder or the journal \
                      could not be read, its torn end could not be cut, it \
                      could not be removed, or it records no work and was \
                      removed. A journal that could not be read is offered \
                      nothing, and its work is not found again.",
        remedy: "Mend what the entry names -- a full or read-only home, a \
                 journal that is no longer the person's -- and start the \
                 service again.",
        finding: None,
    };

    /// The service manager did not keep, or did not let go, a work's
    /// folders.
    OPERATIONS_FOLDERS_UNKEPT = {
        id: "operations-folders-unkept",
        message_id: 0xdc14_5ae6_4714_44f7_85d3_8d13_da8d_c142,
        kind: Operational,
        category: Reliability,
        title: "The service manager did not keep a work's folders",
        explanation: "The service hands the folders a piece of work was \
                      given to the service manager's store, so that after \
                      its own crash it has them again; the store refused \
                      them, or was not told to let them go once the work \
                      was gone. The work runs on; after a crash of the \
                      service it waits for the app to hand its folders \
                      again. The entry names the work and why.",
        remedy: "Nothing for the work. Where it repeats, read the person's \
                 service manager's entries, which say why its store \
                 refused.",
        finding: None,
    };

    /// A caller was refused: another user's process, an app the service
    /// does not serve, or one placed where no app or program of the
    /// person's runs.
    OPERATIONS_CALLER_REFUSED = {
        id: "operations-caller-refused",
        message_id: 0x13a1_2e8a_7d1c_4443_9368_e6e0_5352_e97f,
        kind: Operational,
        category: Security,
        title: "The operations service refused a caller",
        explanation: "The service serves the person's own programs -- \
                      those of a login's session and the shells a \
                      terminal starts -- and the apps whose program needs \
                      it, each told by the unit its process runs in. No \
                      app confined by a view of the files is served until \
                      that view is laid on the work's helper. The entry \
                      names the caller and why it was refused; its further \
                      calls are refused without an entry.",
        remedy: "Nothing, where the caller is not to hand the service \
                 work. An app of atomos's own that is to hand it work \
                 declares that its program needs the service.",
        finding: None,
    };

    /// A run of a piece of work broke, or left what it wrote.
    OPERATIONS_RUN_BROKEN = {
        id: "operations-run-broken",
        message_id: 0x4625_1a20_6a53_4e54_9a47_d1a1_7aed_b11a,
        kind: Operational,
        category: Reliability,
        title: "A run of the operations service broke",
        explanation: "The helper a piece of work ran in ended before it \
                      told its end, what it wrote could not be removed, or \
                      its end could not be recorded in its journal. The \
                      entry names the work and why; the work is shown \
                      failed, and what it wrote may be left under hidden \
                      names in its destination until it is discarded.",
        remedy: "Read why; discard the work from the app that started it, \
                 which removes what it left, and start it again.",
        finding: None,
    };
}

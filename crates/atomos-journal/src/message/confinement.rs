// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-confinement, the confinement a helper lays on
//! itself first thing in its `main` (decision 0139).

use super::declaration::messages;

messages! {
    /// A helper could not lay a layer of its confinement, and ended before
    /// it did any work.
    HELPER_NOT_CONFINED = {
        id: "helper-not-confined",
        message_id: 0xdfbc_3be1_a8f1_4b7f_ba2f_5011_3d2e_830a,
        kind: Operational,
        category: Security,
        title: "A helper could not confine itself and ended",
        explanation: "A helper that reads what others hand it -- a \
                      thumbnailer, a picture's or an archive's reader -- \
                      confines itself before it reads anything: one thread, \
                      its limits, no new privileges, Landlock's rules and its \
                      list of system calls. One layer could not be laid, \
                      which the entry names with what the kernel answered, \
                      and the helper ended at once with status 71, its work \
                      not done: nothing it was given was read unconfined. \
                      The program that started it says what it could not do.",
        remedy: "A kernel without Landlock or seccomp, or one that refuses \
                 them to the helper's unit, is the usual cause: run a kernel \
                 the image ships. Where the entry names another layer, it is \
                 a defect of atomos: report it with the entry.",
        finding: None,
    };

    /// A confined helper's work ended before its parent ended it.
    HELPER_WORK_ENDED = {
        id: "helper-work-ended",
        message_id: 0x37aa_1976_d5a0_4c3f_bb2e_c614_0622_65d8,
        kind: Operational,
        category: Reliability,
        title: "A confined helper's work ended before its parent ended it",
        explanation: "A confined helper -- an archive's reader -- stopped its work \
                      before the program that started it asked it to: its work \
                      failed, or the descriptors it is handed could not be \
                      taken. The entry names which, with every cause under it. \
                      The helper then ends by its filter, which tells its \
                      parent no more than that it ended; this entry says why. \
                      The program that started it says what it could not do.",
        remedy: "Read the cause. A file the helper could not read is the \
                 file's; a descriptor that could not be taken, or any other \
                 cause, is a defect of atomos: report it with the entry.",
        finding: None,
    };
}

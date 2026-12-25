// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-confinement, the confinement a helper lays on
//! itself first thing in its `main` (decision 0139).

use super::Message;
use super::declaration::messages;

messages! {
    /// A helper could not lay a layer of its confinement, and ended before
    /// it did any work.
    HELPER_NOT_CONFINED = Message {
        id: 0xdfbc_3be1_a8f1_4b7f_ba2f_5011_3d2e_830a,
        name: "helper-not-confined",
        subject: "A helper could not confine itself and ended",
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
}

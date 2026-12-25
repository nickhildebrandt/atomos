// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-keyring, which opens the machine's vault, gives
//! the units systemd starts their credentials and issues the internal CA's
//! intermediate.

use super::Message;
use super::declaration::messages;

messages! {
    /// The keyring said at its start which periods it keeps its certificates
    /// by (Q-266): every start of `atomos-keyring`.
    KEYRING_PERIODS = Message {
        id: 0x7140_dfc3_22fe_44f7_9222_80d7_458c_1fb8,
        name: "keyring-periods",
        subject: "The periods the keyring keeps the internal CA's certificates by",
        explanation: "The keyring said at its start which periods it keeps. \
                      ATOMOS_PERIODS is shipped where they are an image's own, \
                      and short where the keyring's configuration says so: the \
                      long run's, which only the image of a machine under test \
                      on the virtual clock is given. The entry's message says \
                      how long the internal CA's servers' intermediate lasts, \
                      how long before its end another is issued, and how often \
                      the watch looks.",
        remedy: "Nothing, where it says shipped, or short on a machine under \
                 test. Short anywhere else means the machine carries a keyring \
                 configuration no build of its image writes: install the image \
                 as its build made it.",
        finding: None,
    };
}

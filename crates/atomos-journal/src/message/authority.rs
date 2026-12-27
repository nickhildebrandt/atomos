// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-authority, atomos's own authority, which answers
//! logind and the system's services who may act (decision 0293). What it
//! decides is recorded by `atomos-access` ([`super::access`]); these are
//! its own ends.

use super::Message;
use super::declaration::messages;

messages! {
    /// The system bus ended, and the authority with it.
    AUTHORITY_BUS_ENDED = Message {
        id: 0x2130_3974_0642_4afe_b01d_5245_f596_f11f,
        name: "authority-bus-ended",
        subject: "The authority ended with the system bus",
        explanation: "The system bus the authority answers on ended, as it does when the \
                      machine stops, and the authority ended with it: nobody asks it \
                      any more.",
        remedy: "Nothing, where the machine is stopping. Otherwise read why the bus \
                 ended in the entries before this one.",
        finding: None,
    };

    /// The authority could not serve, and ended.
    AUTHORITY_NOT_SERVED = Message {
        id: 0x1c5a_6677_f610_4a92_bd54_db29_0cdd_7dd6,
        name: "authority-not-served",
        subject: "The authority could not serve",
        explanation: "atomos-authority could not read how it was started, reach the system \
                      bus or keep its name there, and ended; the entry says why. Until it \
                      is started again, what asks it whether a process may act -- logind \
                      among them -- is refused.",
        remedy: "Mend what the entry names; systemd starts the authority again when it is \
                 asked next.",
        finding: None,
    };
}

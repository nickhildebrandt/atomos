// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-authority, atomos's own polkit, which answers on
//! the system bus who may act (decision 0297 point 4). Its decisions are
//! the access records of [`super::access`]; these are its own life's.

use super::Message;
use super::declaration::messages;

messages! {
    /// The system bus ended the authority's connection, and it stopped.
    AUTHORITY_BUS_ENDED = Message {
        id: 0xb69f_e301_06a8_f1dc_4de6_b5d4_bbd1_b00f,
        name: "authority-bus-ended",
        subject: "The authority stopped as the system bus ended",
        explanation: "The system bus closed atomos's authority's connection, as it does \
                      when the machine stops, and the authority stopped with it. Until \
                      the bus starts it again for the next check, logind, systemd and \
                      every other mechanism that asks polkit's name are answered that \
                      nobody serves it, and they grant nothing that needs a check.",
        remedy: "Nothing while the machine stops. Otherwise the bus's own entries say \
                 why it ended.",
        finding: None,
    };

    /// The authority could not serve: its table, the accounts or the bus.
    AUTHORITY_NOT_SERVING = Message {
        id: 0x9275_7490_2c08_9e20_0830_9890_9146_08f9,
        name: "authority-not-serving",
        subject: "The authority could not serve and stopped",
        explanation: "atomos's authority stopped for the reason the entry gives: its \
                      table of the image's actions or the machine's accounts could not be \
                      read, the system bus could not be reached, or its connection failed \
                      while it served. Nobody answers polkit's name meanwhile, so logind, \
                      systemd and every mechanism grant nothing that needs a check.",
        remedy: "Where the table cannot be read, the image is not as its build laid it: \
                 build it again. Otherwise the reason names what failed; systemd starts \
                 the authority again at the next check.",
        finding: None,
    };
}

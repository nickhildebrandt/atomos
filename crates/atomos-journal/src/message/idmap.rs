// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-idmap, the map service of a person's user
//! namespaces (decisions 0298 §6 and 0325 point 7): an instance its socket
//! unit starts for each connection, which says only why it was not started
//! right or why it did not serve its connection. It keeps its standard
//! error as its journal (a program that ends with its work, decision 0256
//! §1), so that its entries carry their message by name.

use super::Message;
use super::declaration::messages;

messages! {
    /// The map service was started with an argument, and ended.
    IDMAP_NOT_STARTED = Message {
        id: 0xf351_2ca5_e7bf_4db4_8f81_366e_7bbd_cd46,
        name: "idmap-not-started",
        subject: "The map service was started with an argument and ended",
        explanation: "atomos-idmap is started by its socket unit, one \
                      instance for each connection, which it is handed as its \
                      standard input, and takes no argument but --version. It \
                      was given another, and ended at once with status 2; the \
                      entry says how it is run.",
        remedy: "Nothing, where a person started it by hand: it is started by \
                 its socket. Where its unit gives it an argument, the unit is \
                 a fault of the version: report it.",
        finding: None,
    };

    /// The map service did not serve the connection it was started for.
    IDMAP_CONNECTION_NOT_SERVED = Message {
        id: 0x14da_4bff_8db4_411f_a5ec_9d78_cf7e_176a,
        name: "idmap-connection-not-served",
        subject: "The map service did not serve its connection",
        explanation: "An instance of the map service serves the one \
                      connection on its standard input: it writes the map of \
                      a user namespace of the caller's, of the caller's own id \
                      and the range /etc/subuid or /etc/subgid records for \
                      them, as newuidmap or newgidmap asked it. It refused or \
                      ended the connection for the reason the entry says -- \
                      the machine's root, a caller with no range, another \
                      person's process or namespace, a namespace nested or \
                      mapped already, an id that is not the caller's, a step \
                      the kernel refused -- and ended: with success where \
                      the caller asked what it was refused, failed where the \
                      fault was the service's own, so that no caller fails \
                      its unit. The tool that asked, a container tool or \
                      unshare, says the same refusal.",
        remedy: "Nothing, where the entry names a caller, a process or an id \
                 the service refuses by design. Where the caller has no \
                 range, the person is not declared with one on this machine. \
                 Where the kernel refused a step, read the cause; it is a \
                 fault of the version or of the machine.",
        finding: None,
    };
}

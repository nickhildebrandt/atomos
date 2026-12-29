// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-connection-table, which sizes the connection
//! table and the SYN proxy's thresholds for the machine's memory at every
//! start.

use super::declaration::messages;

messages! {
    /// The connection table could not be sized for the machine's memory:
    /// the machine keeps the least table the build wrote.
    CONNECTION_TABLE_LEAST = {
        id: "connection-table-least",
        message_id: 0x4d80_b3bc_cb45_4b35_94c3_d2dd_94ea_f087,
        kind: Operational,
        category: Reliability,
        title: "The connection table keeps its least size",
        explanation: "At every start, before the kernel's settings are \
                      applied and the firewall's ruleset is loaded, the \
                      connection table and the SYN proxy's thresholds are \
                      sized for the machine's memory. That could not be \
                      done, for the reason the entry gives -- the memory not \
                      known, or the program given arguments its unit does \
                      not give -- and the machine keeps the least table the \
                      build wrote, whose size the entry names: a machine \
                      under many connections at once drops new ones sooner \
                      than its memory would allow.",
        remedy: "Read the reason the entry gives. Where the memory could not \
                 be read, see the kernel's entries of the same start; the \
                 claim firewall:connection_table says which table the \
                 machine holds.",
        finding: None,
    };
}

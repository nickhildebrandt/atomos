// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-lease-names, which keeps the names of the
//! clients a machine hands addresses out to (decision 0076): what it says
//! of a client that asked for a name it is not given.

use super::Message;
use super::declaration::messages;

messages! {
    /// A client of a network this machine hands addresses out on asked DHCP
    /// for a name it may not have, and its lease was named nothing (decision
    /// 0076): said once by `atomos-lease-names` for as long as it asks.
    LEASE_NAME_REFUSED = Message {
        id: 0xde4a_8ce0_c49f_4e2c_92cc_df02_eb38_600d,
        name: "lease-name-refused",
        subject: "A lease refused the name its client asked for",
        explanation: "A client asked this machine's DHCP server for a name, and \
                      its address is answered by no name: the name is one no \
                      client is given (wpad, isatap, localhost), one the network \
                      publishes already, the name of a machine of the project \
                      that its file binds to another hardware address or to \
                      none, or one another lease holds while that lease lasts. \
                      ATOMOS_LEASE_NAME names the name, ATOMOS_HARDWARE the \
                      hardware address that asked, ATOMOS_ADDRESS the address \
                      it was leased and ATOMOS_REASON why: never, published, \
                      reserved or held. It is said once, and again only after \
                      the client stopped asking and came back.",
        remedy: "Nothing, where the client is not the one the name belongs to: \
                 the name stays its owner's. Where it is, give the machine \
                 another name, or its hardware address in the project's file \
                 of machines; a name held by another lease is free once that \
                 lease ends.",
        finding: None,
    };
}

// SPDX-License-Identifier: Apache-2.0

//! The messages of `atomos-unbound-reload`, the resolver's reload: Unbound
//! told over its control socket to read its configuration again, and
//! whether it answers with it.

use super::declaration::messages;

messages! {
    /// A run given arguments, which it takes none of.
    UNBOUND_RELOAD_NOT_ASKED = {
        id: "unbound-reload-not-asked",
        message_id: 0xbebf_dfcc_66cb_472b_9ed8_be18_36b2_1c0a,
        kind: Operational,
        category: Reliability,
        title: "The resolver's reload was asked wrongly",
        explanation: "atomos-unbound-reload takes no arguments: the resolver's unit runs \
                      it as its reload. It was given some, and told the resolver nothing.",
        remedy: "The unit that ran it is atomos's own: report the entry.",
        finding: None,
    };

    /// The resolver read its configuration again.
    UNBOUND_RELOADED = {
        id: "unbound-reloaded",
        message_id: 0xac5f_2041_b2c3_4a64_99d6_6e0b_a680_c12e,
        kind: Information,
        category: Build,
        title: "The resolver read its configuration again",
        explanation: "Unbound was told over its control socket to read its configuration \
                      again, and answers with it; the entry says its status.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The resolver did not read its configuration again.
    UNBOUND_NOT_RELOADED = {
        id: "unbound-not-reloaded",
        message_id: 0xe623_a52a_e086_44e1_b378_1f18_e048_62df,
        kind: Operational,
        category: Reliability,
        title: "The resolver did not read its configuration again",
        explanation: "Unbound refused to read its configuration again, or could not be \
                      told, or did not answer with its status after it, as the entry \
                      says. The reload fails, and the resolver's unit says so.",
        remedy: "See Unbound's own entries: a configuration it refuses names its fault \
                 there.",
        finding: None,
    };
}

// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-polkit-agent, the polkit authentication agent of
//! a desktop session: its registration with polkitd and its end, the calls
//! and requests it refuses, each authentication it shows and how it ended,
//! and its conversations with polkit's authentication helper. An answer the
//! person types is never in any of them.

use super::declaration::messages;

messages! {
    /// The agent is registered with polkitd as its session's agent.
    POLKIT_AGENT_REGISTERED = {
        id: "polkit-agent-registered",
        message_id: 0x9c5d_fea6_48ab_4dde_8d83_6f55_7dab_5f69,
        kind: Operational,
        category: Security,
        title: "The polkit agent is registered for its session",
        explanation: "polkitd took the agent's registration as the \
                      authentication agent of the desktop session the entry \
                      names: from now on, where a program of that session \
                      asks for something only an authenticated person may \
                      do, polkitd asks the agent, which shows the person a \
                      dialog. It is said again each time polkitd comes back \
                      to the bus and the agent registers anew.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The agent could not serve its session, and ended.
    POLKIT_AGENT_ENDED = {
        id: "polkit-agent-ended",
        message_id: 0xff26_0b67_c0b6_4502_9ddd_5c88_14aa_8e85,
        kind: Operational,
        category: Reliability,
        title: "The polkit agent could not serve its session and ended",
        explanation: "The agent ended with EX_UNAVAILABLE (69), for the \
                      reason the entry says: it runs in no open desktop \
                      session of its user's, the system bus could not be \
                      reached, its interface could not be served there, or \
                      polkitd -- or a polkitd that took its place -- did not \
                      take its registration. Until it runs again, polkitd \
                      finds no agent for the session, and whatever asks for \
                      an authentication there is refused without a dialog. \
                      The compositor starts the agent again within its \
                      budget of restarts.",
        remedy: "Where it was started outside a desktop session, start it \
                 in one. Otherwise see that polkit's daemon runs and owns \
                 org.freedesktop.PolicyKit1 on the system bus, and read its \
                 entries just before this one.",
        finding: None,
    };

    /// polkitd refused or did not answer the agent's unregistration at its
    /// end.
    POLKIT_AGENT_NOT_UNREGISTERED = {
        id: "polkit-agent-not-unregistered",
        message_id: 0x4d1f_5f6c_cc6d_4a30_873d_eec1_f490_0eec,
        kind: Operational,
        category: Reliability,
        title: "The polkit agent ended without unregistering",
        explanation: "As it ends, the agent asks polkitd to forget its \
                      registration, and polkitd refused or did not answer, \
                      for the reason the entry says -- most often because it \
                      left the bus first. polkitd forgets an agent whose \
                      connection is gone of its own accord, so nothing is \
                      left behind.",
        remedy: "Nothing.",
        finding: None,
    };

    /// polkitd left the system bus: its requests end, and the agent
    /// registers again when it comes back.
    POLKIT_AGENT_AUTHORITY_LEFT = {
        id: "polkit-agent-authority-left",
        message_id: 0x1778_24ca_fc3d_47aa_a03b_a3da_7adf_fde7,
        kind: Operational,
        category: Reliability,
        title: "polkitd left the system bus",
        explanation: "The polkitd the agent was registered with left the \
                      system bus: it ended or was restarted. The dialog \
                      shown and every request waiting ended as withdrawn, \
                      and the agent registers with the next polkitd that \
                      takes the name.",
        remedy: "Nothing, where polkit was restarted on purpose or by an \
                 update. Otherwise read polkitd's entries just before this \
                 one.",
        finding: None,
    };

    /// A call of the agent by anybody but polkitd was refused.
    POLKIT_AGENT_CALLER_REFUSED = {
        id: "polkit-agent-caller-refused",
        message_id: 0x2105_ecc7_d506_4522_865c_b90a_551f_cb79,
        kind: Operational,
        category: Security,
        title: "A call of the polkit agent by another than polkitd was refused",
        explanation: "The agent carries out a call only for polkitd: the \
                      connection that took its registration, owns \
                      org.freedesktop.PolicyKit1 and runs as polkitd's \
                      account. The connection the entry names is not it, \
                      and its call was refused with polkit's Failed before \
                      anything of it was read. The system bus's policy lets \
                      nobody else call the agent, so a call that reaches it \
                      is either a policy changed or a polkitd that runs as \
                      another account.",
        remedy: "Find the process behind the connection the entry names. \
                 Where it is polkitd, see that it runs as its own account, \
                 polkitd; otherwise it is a program that tries to make the \
                 person authenticate for it, and does not belong on the \
                 machine.",
        finding: None,
    };

    /// polkitd's request for an authentication was refused unshown.
    POLKIT_AGENT_REQUEST_REFUSED = {
        id: "polkit-agent-request-refused",
        message_id: 0x312b_ff09_e2b3_4c19_aedb_3d04_d832_4cce,
        kind: Operational,
        category: Security,
        title: "A request for an authentication was refused unshown",
        explanation: "polkitd asked the agent to authenticate the person for \
                      the action the entry names, and the agent refused \
                      without showing a dialog, for the reason the entry \
                      says: a request the agent does not take (too large, \
                      without a cookie or a user), a process that is not of \
                      the agent's own session -- another person's, the \
                      system's, or the session's manager rather than one of \
                      its units -- no user offered with an account here, or \
                      16 requests waiting already. polkitd refuses the \
                      action to whoever asked.",
        remedy: "Where the process belongs to another session or to the \
                 system, nothing: that session's agent, or none, answers \
                 for it. Where requests wait in their number, a program asks \
                 again and again: find it by the actions the entries name.",
        finding: None,
    };

    /// An authentication was asked for, and waits for its dialog.
    POLKIT_AGENT_AUTHENTICATION_ASKED = {
        id: "polkit-agent-authentication-asked",
        message_id: 0x4b47_1cf6_b038_44a2_9fc5_9407_5ee7_f0ac,
        kind: Operational,
        category: Security,
        title: "An authentication was asked of the person",
        explanation: "polkitd asked the agent to authenticate the person for \
                      the action the entry names, on behalf of the process \
                      it names, and the agent took the request: its dialog \
                      is shown once the requests before it ended.",
        remedy: "Nothing.",
        finding: None,
    };

    /// An authentication's dialog ended: authenticated, dismissed or
    /// withdrawn.
    POLKIT_AGENT_AUTHENTICATION_ENDED = {
        id: "polkit-agent-authentication-ended",
        message_id: 0xa77b_06c0_9ae0_4076_908a_ecaa_719f_aaf2,
        kind: Operational,
        category: Security,
        title: "An authentication ended",
        explanation: "The dialog of the authentication for the action the \
                      entry names ended, as it says: authenticated -- \
                      polkit's helper took the person's answer, and polkitd \
                      heard it from the helper --, dismissed by the person, \
                      or withdrawn by polkitd. polkitd was answered, and the \
                      next request waiting is shown.",
        remedy: "Nothing.",
        finding: None,
    };

    /// polkit's authentication helper could not be reached or written to.
    POLKIT_AGENT_HELPER_UNREACHED = {
        id: "polkit-agent-helper-unreached",
        message_id: 0x67d2_0789_1589_4344_8d04_32da_271e_17d7,
        kind: Operational,
        category: Reliability,
        title: "polkit's authentication helper could not be reached",
        explanation: "The agent authenticates the person through polkit's \
                      helper, at its socket, which checks the answer the \
                      person types. For the action the entry names it could \
                      not be asked -- its socket not reached, or the account \
                      and the cookie not written to it -- or the person's \
                      answer could not be written to it, for the reason the \
                      entry says. The dialog says the authentication failed, \
                      and the agent opens a new conversation with the helper \
                      for the person to try again.",
        remedy: "See that polkit's helper listens at its socket, \
                 /run/polkit/agent-helper.socket; where it does, read its \
                 entries just before this one.",
        finding: None,
    };

    /// A conversation with polkit's authentication helper ended before
    /// the authentication did.
    POLKIT_AGENT_CONVERSATION_ENDED = {
        id: "polkit-agent-conversation-ended",
        message_id: 0x42f3_0acb_53ff_4f6f_9928_87d1_f0b4_e4ed,
        kind: Operational,
        category: Security,
        title: "A conversation with polkit's authentication helper ended",
        explanation: "The helper's conversation for the action the entry \
                      names ended before the authentication did, for the \
                      reason the entry says: the helper closed the \
                      connection, it could not be read, or it said what does \
                      not read. The dialog says the authentication failed, \
                      and the agent opens a new conversation for the person \
                      to try again.",
        remedy: "Nothing, where it happens now and then. Where every \
                 authentication ends so, read the helper's entries just \
                 before this one.",
        finding: None,
    };
}

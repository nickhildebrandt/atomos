// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-greeter, the atomos Desktop's login screen, which
//! the compositor in greeter mode starts as its one client, on a connection
//! to the login daemon. Its translations not bound and its toolkit not
//! started are said as every app's are ([`super::desktop`]).

use super::declaration::messages;

messages! {
    /// The greeter was handed no connection to the login daemon, and
    /// ended.
    GREETER_NOT_CONNECTED = {
        id: "greeter-not-connected",
        message_id: 0xa00a_0107_5605_412f_8801_9491_ecdf_d27a,
        kind: Operational,
        category: Reliability,
        title: "The login screen was started without its login daemon",
        explanation: "The compositor in greeter mode connects to the login \
                      daemon and hands the connection to the login screen it \
                      starts, as the descriptor ATOMOS_LOGIN_SOCKET names. The \
                      variable was not set, named another descriptor, or the \
                      descriptor was no connection -- the entry says which -- \
                      and the login screen ended with status 69 \
                      (EX_UNAVAILABLE) before it showed anything. Its unit \
                      starts it again with a new connection; after three \
                      failures in a minute it fails, and the consoles take \
                      the screen, where nobody signs in: atomos Setup is the \
                      one way out.",
        remedy: "Where a person started atomos-greeter by hand, nothing: \
                 only the compositor starts it. Otherwise read the \
                 compositor's and the login daemon's entries before this \
                 one, and report the entry as a defect of atomos.",
        finding: None,
    };

    /// The login screen's connection to the login daemon failed, and the
    /// login screen ended.
    GREETER_CONNECTION_LOST = {
        id: "greeter-connection-lost",
        message_id: 0x2c61_2160_8481_4b18_8c8c_a66f_297e_fd1f,
        kind: Operational,
        category: Reliability,
        title: "The login screen lost its login daemon",
        explanation: "The login screen asks the login daemon for the people \
                      to list and the steps of a login, over the connection \
                      the compositor handed it. The connection failed, the \
                      daemon did not answer in time, or it answered what ends \
                      the connection -- a reply that could not be read, one \
                      to no call, or an error no such call is answered with; \
                      the entry says which. The login screen showed \
                      \"Authentication error\", started no session, and ended \
                      with status 69 (EX_UNAVAILABLE); its unit starts it \
                      again with a new connection; after three failures in a \
                      minute it fails, and the consoles take the screen, where \
                      nobody signs in: atomos Setup is the one way out.",
        remedy: "Read the login daemon's entries (atomos-login) just before \
                 this one: where it ended, it is started again. A reply that \
                 could not be read is a defect of atomos: report the entry.",
        finding: None,
    };

    /// The login screen's power menu offers nothing: the system bus could
    /// not be reached.
    GREETER_POWER_MENU_NOT_OFFERED = {
        id: "greeter-power-menu-not-offered",
        message_id: 0x68c5_0e6e_7351_454d_86de_79c3_538a_c0b2,
        kind: Operational,
        category: Reliability,
        title: "The login screen's power menu offers nothing",
        explanation: "The login screen offers to power off and to restart the \
                      machine where logind, on the system bus, lets its \
                      session. The system bus could not be reached, for the \
                      reason the entry says, and the power menu offers \
                      neither; logging in works.",
        remedy: "See whether the system bus runs (dbus.service); the login \
                 screen asks again as it starts.",
        finding: None,
    };

    /// logind refused an action of the login screen's power menu.
    GREETER_POWER_ACTION_REFUSED = {
        id: "greeter-power-action-refused",
        message_id: 0x067a_ac32_cc33_4a1f_a617_74f3_db4a_06ae,
        kind: Operational,
        category: Reliability,
        title: "logind refused to power off or restart from the login screen",
        explanation: "A person confirmed powering off or restarting the \
                      machine in the login screen's power menu, which asked \
                      logind. logind refused or did not answer -- the entry \
                      names the action and the cause -- and the machine runs \
                      on.",
        remedy: "Where logind refused for an inhibitor -- an update being \
                 written, a backup -- wait for it to end and ask again. \
                 Otherwise see the polkit rules for the login screen's \
                 session.",
        finding: None,
    };
}

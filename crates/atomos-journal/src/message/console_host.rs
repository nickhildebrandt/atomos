// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-console-host, the Console's host-spawn service:
//! its end, each shell it starts on the host for the Console and each
//! shell's end, the calls it refuses, and a shell its service manager
//! could not say anything of.

use super::declaration::messages;
use crate::entry::FieldName;

messages! {
    /// The service could not serve, or its session bus failed, and it
    /// ended.
    CONSOLE_HOST_ENDED = {
        id: "console-host-ended",
        message_id: 0x6cf1_e5bd_e909_4fd9_9650_4150_f743_7b23,
        kind: Operational,
        category: Reliability,
        title: "The Console's host service ended",
        explanation: "atomos-console-host, the person's \
                      atomos-console-host.service, which starts the shells \
                      of the Console's tabs on the host, ended with a \
                      failure, for the reason the entry says: no session bus \
                      is named in DBUS_SESSION_BUS_ADDRESS, the bus failed, \
                      de.ts13.atomos.ConsoleHost is owned by another \
                      process, or the person's service manager could not be \
                      followed. A shell it started runs on, but its end is \
                      said only once the service runs again, which the bus \
                      starts it for at the Console's next call; until then \
                      the Console opens no new tab.",
        remedy: "Where another process owns de.ts13.atomos.ConsoleHost, end \
                 it. Where the service manager could not be followed, read \
                 the person's systemd entries just before this one.",
        finding: None,
    };

    /// A shell was started on the host for the Console.
    CONSOLE_HOST_SHELL_STARTED = {
        id: "console-host-shell-started",
        message_id: 0xbcc6_b39d_2c3c_4e39_9b7d_4ece_3304_4fcc,
        kind: Operational,
        category: Reliability,
        title: "A shell was started for the Console",
        explanation: "The Console asked for a shell, and the service started \
                      the person's shell -- or the command the Console was \
                      asked to run -- on the host, as the unit the entry \
                      names, for the Console's app unit it names, and handed \
                      the Console its terminal.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The main process of a shell the service started ended.
    CONSOLE_HOST_SHELL_ENDED = {
        id: "console-host-shell-ended",
        message_id: 0x1d15_3879_5538_4369_ad4e_de00_d6e9_27d1,
        kind: Information,
        category: Build,
        title: "A shell the Console started ended",
        explanation: "The main process of the shell of the unit the entry \
                      names ended, as its code and status say -- the \
                      waitid(2) code 1 an exit with its status, 2 and 3 a \
                      signal by its number -- and the service told the \
                      Console, which shows the tab's shell ended. A job the \
                      shell left behind may run on in the unit.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A call of the service was refused.
    CONSOLE_HOST_CALL_REFUSED = {
        id: "console-host-call-refused",
        message_id: 0x3ec0_ed8f_02b4_4843_8479_254c_7c6b_9e7b,
        kind: Operational,
        category: Security,
        title: "A call of the Console's host service was refused",
        explanation: "The service refused the call the entry names, and \
                      answered it with the reason the entry says: a caller \
                      that is not the Console's own app unit as the image \
                      installs it, a call of a form the interface does not \
                      take, a method the service does not have, or a shell \
                      that could not be started -- its terminal not opened \
                      or its unit's start refused or not done in time, or \
                      the person's service manager not anchored: no \
                      holder of systemd's name on the session bus, or one \
                      whose process the system's manager does not run as \
                      user@<uid>.service's main process, its word in the \
                      entry's field ATOMOS_CONSOLE_HOST_REFUSAL. Nothing \
                      was started for it.",
        remedy: "Where the caller is no Console, find the program the \
                 caller's unit names: only the Console may start a shell. \
                 Where a start was refused, read the person's systemd \
                 entries just before this one. Where the word is \
                 impostor, another program of the person's holds \
                 systemd's name: find it as the name's owner on the \
                 person's session bus.",
        finding: None,
    };

    /// The service manager could not say whether a shell's main process
    /// ended; the service asks again.
    CONSOLE_HOST_SHELL_STATE_UNKNOWN = {
        id: "console-host-shell-state-unknown",
        message_id: 0xd8e8_0ce1_d77c_4472_aabe_6127_bdda_6353,
        kind: Operational,
        category: Reliability,
        title: "Whether a shell ended could not be read",
        explanation: "Once idle, the service reads from the person's service \
                      manager whether the main process of each shell it \
                      started ended, should the manager not have said so. \
                      For the unit the entry names the manager could not \
                      say, for the reason the entry says: the shell is kept, \
                      and asked about again the next time, and the service \
                      runs on.",
        remedy: "Nothing, where it is said once. Where it is said again and \
                 again, read the person's systemd entries for the unit the \
                 entry names.",
        finding: None,
    };
}

/// The field of [`CONSOLE_HOST_CALL_REFUSED`] that says, as a word, why the
/// person's service manager was not anchored -- the anchoring's own
/// (`atomos_systemd_client::anchor::Refusal::word`); absent where the call
/// was refused for another reason.
pub const REFUSAL: FieldName = FieldName::new("ATOMOS_CONSOLE_HOST_REFUSAL");

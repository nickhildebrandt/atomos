// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-notifications, the atomos Desktop's notification
//! daemon: its start and its end, its record of the notifications it
//! holds, kept across a restart, Do Not Disturb as the desktop's
//! preferences hold it, and a notification it refused because it could not
//! tell who asked.

use super::declaration::messages;

messages! {
    /// The daemon serves, with the notifications its record held.
    NOTIFICATIONS_SERVING = {
        id: "notifications-serving",
        message_id: 0x9e80_cbd5_380a_4a3b_90c0_2fb0_1f08_0f3a,
        kind: Information,
        category: Build,
        title: "The notification daemon serves",
        explanation: "The notification daemon owns its names on the session \
                      bus -- org.freedesktop.Notifications, \
                      org.gtk.Notifications and atomos's own notification \
                      name -- and serves them. The entry says how many \
                      notifications it holds from its record, \
                      $XDG_STATE_HOME/atomos/notifications, which it names \
                      by its role: a path below a person's home is no \
                      entry's.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The daemon stops, as a signal asked.
    NOTIFICATIONS_STOPPING = {
        id: "notifications-stopping",
        message_id: 0x8f72_19a1_a1dc_46f6_b53c_a582_d37f_252d,
        kind: Information,
        category: Build,
        title: "The notification daemon stops",
        explanation: "The notification daemon was asked to stop by the signal \
                      the entry names -- SIGTERM, as the service manager stops \
                      it at the end of the session, or SIGINT -- and ends with \
                      success, what waited to be written written first.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The daemon could not serve, or stopped serving, and ended failed.
    NOTIFICATIONS_NOT_SERVED = {
        id: "notifications-not-served",
        message_id: 0xb26f_c9e1_b9f5_4c3f_8eeb_b1c2_7556_49d3,
        kind: Operational,
        category: Reliability,
        title: "The notification daemon ended failed",
        explanation: "The notification daemon could not start serving, or \
                      stopped, for the reason the entry says: no session bus \
                      is named (DBUS_SESSION_BUS_ADDRESS), there is no place \
                      to keep its record (neither XDG_STATE_HOME nor HOME is \
                      set) or the person's settings (neither \
                      XDG_CONFIG_HOME nor HOME is set), another program \
                      owns one of its names, the bus failed or went away, \
                      or its loop could not be made. \
                      What waited to be written was written first. No \
                      notification is shown, and Do Not Disturb is not \
                      known, until it is started again.",
        remedy: "Where its bus went away, the session ended: nothing. Where \
                 another program owns one of its names, end that program -- \
                 two daemons would split the notifications. Otherwise read \
                 the cause, and report the entry as a defect of atomos.",
        finding: None,
    };

    /// The record of the notifications could not be read: the daemon
    /// starts with none.
    NOTIFICATIONS_RECORD_NOT_READ = {
        id: "notifications-record-not-read",
        message_id: 0x5b58_2389_25b8_456b_bb81_48df_ba1b_17ce,
        kind: Operational,
        category: Reliability,
        title: "The notification daemon could not read its record",
        explanation: "The notification daemon keeps the notifications it \
                      holds in a record, \
                      $XDG_STATE_HOME/atomos/notifications, which it reads as \
                      it starts. The record could not be read, for the reason \
                      the entry says, and the daemon started with no \
                      notifications: those of the last session are lost. It \
                      writes the record anew at the next change.",
        remedy: "Nothing, where losing the last session's notifications is \
                 acceptable. Where the record was damaged by something else \
                 than a full disk or a crash, report the entry.",
        finding: None,
    };

    /// The record of the notifications could not be written: what changed
    /// is lost at the daemon's end until a write succeeds.
    NOTIFICATIONS_RECORD_NOT_WRITTEN = {
        id: "notifications-record-not-written",
        message_id: 0xd52e_9edf_4b3e_4568_90b2_fa32_111c_a407,
        kind: Operational,
        category: Reliability,
        title: "The notification daemon could not write its record",
        explanation: "The notification daemon writes its record within a \
                      second of each change, so that a restart keeps the \
                      notifications. A write failed, for the reason the entry \
                      says. The daemon serves on from its memory, tries again \
                      each second without saying so again, says when a write \
                      succeeds, and tries once more as it stops, which is \
                      said again where it fails: what it could not write by \
                      then is lost with the daemon.",
        remedy: "See whether the disk holding ~/.local/state has room and \
                 the directory atomos/notifications in it can be written.",
        finding: None,
    };

    /// The record is written again after a failed write.
    NOTIFICATIONS_RECORD_WRITTEN_AGAIN = {
        id: "notifications-record-written-again",
        message_id: 0x97de_1fbc_bd03_4950_9b90_4199_1590_d20e,
        kind: Information,
        category: Build,
        title: "The notification daemon writes its record again",
        explanation: "A write of the notification daemon's record had failed, \
                      as an entry of notifications-record-not-written said; \
                      this one succeeded, and the record holds every \
                      notification the daemon holds again.",
        remedy: "Nothing.",
        finding: None,
    };

    /// Do Not Disturb could not be read from the desktop's preferences, or
    /// not written to them.
    NOTIFICATIONS_PREFERENCES_FAULT = {
        id: "notifications-preferences-fault",
        message_id: 0x09b1_e376_197f_4fe8_8ccb_f42f_c774_2232,
        kind: Operational,
        category: Reliability,
        title: "The notification daemon could not read or write Do Not Disturb",
        explanation: "Do Not Disturb is the person's setting of the desktop's, \
                      kept in the desktop's preferences. The notification \
                      daemon could not open them -- the image's settings \
                      file, the project's presets, refused or unreadable, or \
                      the person's file unreadable --, read them again after \
                      another writer changed them, watch their directory, \
                      write the person's choice from the shell, or wait for \
                      the file's lock to write it; the entry says which and \
                      why. The daemon serves on: Do Not Disturb stays as it \
                      is in force -- off, its initial value, where the \
                      preferences were never opened, or as the shell chose \
                      since --, and is read or written again with the next \
                      change. A fault of the opening is said once, and again \
                      only where another follows it.",
        remedy: "Where the image's settings file is refused, report it to \
                 whoever built the image: its presets are not in force. \
                 Otherwise see whether the disk holding ~/.config has room \
                 and the directory de.ts13.atomos.DesktopShell in it can be \
                 read and written by the person.",
        finding: None,
    };

    /// A notification was refused: its caller could not be told.
    NOTIFICATION_REFUSED = {
        id: "notification-refused",
        message_id: 0x5931_aa49_34eb_442b_8f4a_6a3b_9045_b980,
        kind: Operational,
        category: Security,
        title: "A notification was refused for its caller",
        explanation: "A program asked the notification daemon to show a \
                      notification, and the daemon could not tell who asked: \
                      the caller was no process of the person's, or it was \
                      gone before the daemon placed it by its process \
                      descriptor, or the bus did not answer who it was within \
                      the bound. The daemon shows nothing it cannot place, \
                      and refused the call; the entry says why.",
        remedy: "Nothing, where the caller had ended. Where a program of the \
                 person's is refused again and again, the entry's cause names \
                 what failed: a bus that does not answer, or a process the \
                 daemon cannot read under /proc.",
        finding: None,
    };
}

// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-session-manager, the atomos Desktop's session
//! manager (decision 0209): its start and its end, the apps' inhibitions it
//! holds and forwards to logind, and the session's end -- asked of the
//! person through the shell's dialog, and made by logind.

use super::declaration::messages;

messages! {
    /// The service holds its name on the person's session bus and serves.
    SESSION_MANAGER_SERVING = {
        id: "session-manager-serving",
        message_id: 0xe350_30cb_93ac_4e3d_b575_9fe4_1ad5_9110,
        kind: Information,
        category: Build,
        title: "The session manager serves the person's session",
        explanation: "atomos-session-manager holds org.gnome.SessionManager \
                      on the person's session bus, which the entry names \
                      with the person's user ID: from now on the apps' \
                      inhibitions are held by the session and forwarded to \
                      logind, and the session's end is asked of the person \
                      where an app holds it off.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The service could not start, or a bus it needs failed, and it ended.
    SESSION_MANAGER_ENDED = {
        id: "session-manager-ended",
        message_id: 0x560d_dabf_aeac_498d_9c35_37ac_b824_637b,
        kind: Operational,
        category: Reliability,
        title: "The session manager ended",
        explanation: "The session manager ended with a failure, for the \
                      reason the entry says: it could not start -- no \
                      session bus named in DBUS_SESSION_BUS_ADDRESS, a bus \
                      that could not be reached, its name held by another \
                      process -- or the session bus, the system bus or the \
                      wait on them failed while it served. Every inhibition \
                      it held is let go, at logind too; systemd starts it \
                      again with the session, and an app's later \
                      inhibitions are held again, none it held before.",
        remedy: "Where another process holds org.gnome.SessionManager, end \
                 it: one session manager serves a session. Where a bus \
                 failed, read the entries of dbus-broker and of logind just \
                 before this one.",
        finding: None,
    };

    /// An app's inhibition is held.
    SESSION_INHIBITION_HELD = {
        id: "session-inhibition-held",
        message_id: 0xc189_0782_2275_400e_87b8_3ed9_6e99_d440,
        kind: Information,
        category: Build,
        title: "An app's inhibition is held",
        explanation: "An app asked the session to hold something off -- its \
                      end, the machine's sleep, the screen's idling -- for a \
                      reason it gives, and the session holds it under the \
                      cookie the entry names, with the app, the flags and \
                      the reason, and where logind holds it too: as a block \
                      inhibitor, or by the session alone. It is held until \
                      the app gives it back or leaves the bus.",
        remedy: "Nothing.",
        finding: None,
    };

    /// An app's inhibition was refused, and nothing is held for it.
    SESSION_INHIBITION_REFUSED = {
        id: "session-inhibition-refused",
        message_id: 0xa8d0_fae9_13b7_4a2a_b0a3_8227_a685_3ee6,
        kind: Operational,
        category: Reliability,
        title: "An app's inhibition was refused",
        explanation: "An app asked the session to hold something off, and \
                      the session refused, for the reason the entry says: \
                      flags that name nothing an inhibition holds off, an \
                      application identifier or a reason too long, or a \
                      connection or a session that holds as many \
                      inhibitions as it may (32 a connection, 256 a \
                      session). The app's call was answered with the \
                      refusal, and nothing is held off for it.",
        remedy: "An app that asks again and again without giving back what \
                 it holds is at fault: end it, and report the entry with the \
                 app as a defect.",
        finding: None,
    };

    /// logind holds no inhibitor for an inhibition the session holds.
    SESSION_INHIBITION_NOT_FORWARDED = {
        id: "session-inhibition-not-forwarded",
        message_id: 0x42a8_5f39_afc7_4666_9765_d6c7_2c8f_b16c,
        kind: Operational,
        category: Reliability,
        title: "logind holds no inhibitor for an app's inhibition",
        explanation: "The session holds an app's inhibition, and forwards it \
                      to logind as a block inhibitor, so that whatever asks \
                      logind for the machine's end or sleep waits for it. \
                      logind refused it or could not be asked -- the entry \
                      names what, for which app, and logind's words; logind \
                      asks polkit before it hands a person's process such an \
                      inhibitor. The session holds the inhibition still and \
                      asks the person before its own end, but an end or a \
                      sleep asked of logind past the session is not held \
                      off.",
        remedy: "Where logind's words name polkit, see that the machine's \
                 polkit allows the person block inhibitors; otherwise read \
                 logind's entries just before this one.",
        finding: None,
    };

    /// An inhibition the session held is let go.
    SESSION_INHIBITION_RELEASED = {
        id: "session-inhibition-released",
        message_id: 0xd60a_95de_b79a_4b77_86eb_280b_7a0d_dbcc,
        kind: Information,
        category: Build,
        title: "An app's inhibition is let go",
        explanation: "An inhibition the session held, under the cookie the \
                      entry names, for the app it names, is let go: the app \
                      gave it back, or its connection left the bus -- the \
                      app ended or crashed. The block inhibitor logind held \
                      for it is let go with it.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The session's end is asked of the person through the shell's dialog.
    SESSION_END_ASKED = {
        id: "session-end-asked",
        message_id: 0x578b_d3a3_332e_4fcb_be23_276c_e242_756b,
        kind: Information,
        category: Build,
        title: "The person is asked about the session's end",
        explanation: "A logout, power-off or restart was asked for, and the \
                      session asks the person first, through the shell's \
                      end-session dialog, which lists the apps the entry \
                      names as busy: those that hold the session's end off. \
                      The end is made once the person confirms it, and the \
                      session goes on where they do not.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The person confirmed the session's end in the shell's dialog.
    SESSION_END_CONFIRMED = {
        id: "session-end-confirmed",
        message_id: 0x35ae_dc3b_cf3c_4390_ae54_7535_bac2_15e8,
        kind: Information,
        category: Build,
        title: "The person confirmed the session's end",
        explanation: "The person confirmed in the shell's end-session dialog \
                      the end the entry names -- a logout, a power-off or a \
                      restart -- and the session asks logind to make it.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The session's end asked of the person was not confirmed, and the
    /// session goes on.
    SESSION_END_NOT_CONFIRMED = {
        id: "session-end-not-confirmed",
        message_id: 0xe581_768f_f5f9_4dcb_8a00_f976_90bb_b8d2,
        kind: Information,
        category: Build,
        title: "The session's end was not confirmed, and the session goes on",
        explanation: "The person was asked about the end the entry names, \
                      and it was not confirmed: they cancelled the shell's \
                      dialog, the shell left the bus while it asked, or the \
                      question's time passed unanswered, after which the \
                      dialog is closed. The session goes on, and the person \
                      may ask for the end again.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The shell's end-session dialog could not be told to close.
    SESSION_END_DIALOG_NOT_CLOSED = {
        id: "session-end-dialog-not-closed",
        message_id: 0x4c8f_88e1_1e4b_444a_b3e6_c841_a10c_ec1c,
        kind: Operational,
        category: Reliability,
        title: "The shell's end-session dialog could not be closed",
        explanation: "The session closes the shell's end-session dialog \
                      where its question ended unanswered, or where the \
                      shell opened it after the call that asked gave up \
                      waiting. The shell did not answer the call to close \
                      it, for the reason the entry says, and the dialog may \
                      stay on the screen; whatever the person answers in it \
                      is not heard, and the session goes on.",
        remedy: "Close the dialog. Where it stays, read the shell's entries \
                 just before this one.",
        finding: None,
    };

    /// The session's end was asked of logind.
    SESSION_END_MADE = {
        id: "session-end-made",
        message_id: 0x912e_29b8_0676_4df8_9441_fdde_2179_44fb,
        kind: Information,
        category: Build,
        title: "The session's end was asked of logind",
        explanation: "The end the entry names was asked of logind, which \
                      took it: a logout ends the person's graphical session \
                      alone, a power-off or a restart the machine. It was \
                      asked at once, with nothing held off, or after the \
                      person confirmed it.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The session's end asked for was not made, and the session goes on.
    SESSION_END_NOT_MADE = {
        id: "session-end-not-made",
        message_id: 0xd465_8ccc_d7eb_4b1b_b52a_9b71_2b0c_070c,
        kind: Operational,
        category: Reliability,
        title: "The session's end was not made",
        explanation: "A logout, power-off or restart was asked for and not \
                      made, for the reason the entry says: busy apps hold it \
                      off and no shell is there to ask the person, the shell \
                      did not open its end-session dialog, or logind refused \
                      the end or could not be asked -- a person with no \
                      graphical session has none to log out of. The call \
                      that asked was refused with the reason, where one \
                      waits, and the session goes on.",
        remedy: "Where busy apps hold the end off, end them or save their \
                 work, and ask again. Where logind refused, its words say \
                 why: most often polkit does not allow the person the \
                 machine's end while others are logged in.",
        finding: None,
    };

    /// logind did not say whether the person may end the machine.
    SESSION_END_ALLOWANCE_UNKNOWN = {
        id: "session-end-allowance-unknown",
        message_id: 0x83df_028e_f851_4019_9e3e_ee77_51ea_693f,
        kind: Operational,
        category: Reliability,
        title: "logind did not say whether the machine may end or sleep",
        explanation: "The shell asks the session whether the person may \
                      power the machine off, restart it or suspend it, and \
                      the session asks logind. logind did not answer, for \
                      the reason the entry says, so the answer is no: the \
                      shell does not offer that action until it asks \
                      again.",
        remedy: "Read logind's entries just before this one; where logind \
                 is running, the shell asks again when its menu opens.",
        finding: None,
    };

    /// logind answered whether the person may take an action with a word
    /// the session does not know, and the answer is no.
    SESSION_ACTION_WORD_UNKNOWN = {
        id: "session-action-word-unknown",
        message_id: 0x4b5f_20f2_3bde_445d_ac73_6da2_8a55_06a0,
        kind: Operational,
        category: Reliability,
        title: "logind answered with a word not known whether the machine may act",
        explanation: "The shell asks the session whether the person may \
                      suspend the machine, power it off or restart it, and \
                      the session asks logind, which answers with a word: \
                      yes, no, challenge or na. logind answered with the \
                      word the entry names, which the session does not \
                      know, so the answer is no: the shell does not offer \
                      the action until it asks again.",
        remedy: "Report the entry as a defect of atomos: logind's answers \
                 changed, and the session does not read them yet.",
        finding: None,
    };

    /// The machine's suspend was asked of logind.
    SESSION_SUSPEND_MADE = {
        id: "session-suspend-made",
        message_id: 0x552d_befa_766d_4f0b_a0ed_49ba_0cca_cb4e,
        kind: Information,
        category: Build,
        title: "The machine's suspend was asked of logind",
        explanation: "The shell's top bar asked the machine to suspend, and \
                      the session asked logind at once, with no dialog: \
                      logind took it, and suspends the machine once the \
                      apps' inhibitors let it.",
        remedy: "Nothing.",
        finding: None,
    };

    /// logind refused the machine's suspend, or could not be asked.
    SESSION_SUSPEND_NOT_MADE = {
        id: "session-suspend-not-made",
        message_id: 0x98ce_d2e1_0d26_49a9_847b_0a79_b44a_355b,
        kind: Operational,
        category: Reliability,
        title: "The machine's suspend was not made",
        explanation: "The shell's top bar asked the machine to suspend, and \
                      logind refused it or could not be asked, for the \
                      reason the entry says, with the polkit actions logind \
                      checks. The call that asked was refused with the \
                      reason, and the machine stays awake.",
        remedy: "Where logind refused, its words say why: most often \
                 polkit does not allow the person the suspend while others \
                 are logged in. Where logind could not be asked, read its \
                 entries just before this one.",
        finding: None,
    };

    /// A call that asked the machine's suspend, power-off or restart came
    /// from another than the shell's top bar, and was refused.
    SESSION_ACTION_CALLER_REFUSED = {
        id: "session-action-caller-refused",
        message_id: 0x60fd_d2eb_b75e_405d_aaea_e960_97cb_e289,
        kind: Operational,
        category: Security,
        title: "A call that asked the machine's suspend, power-off or restart was refused",
        explanation: "Only the shell's top bar, by its unit, may ask the \
                      session to suspend the machine, power it off or \
                      restart it. A call came from another, or its sender \
                      could not be told, for the reason the entry says, and \
                      it was refused: the machine goes on as it was.",
        remedy: "Nothing, where a program not meant to ask did. Where the \
                 shell's top bar was refused, report the entry as a defect \
                 of atomos.",
        finding: None,
    };
}

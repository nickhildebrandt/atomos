// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-clocks-alarms, the Clocks' alarm service
//! (decision 0138): a person's alarms and timers kept and rung while the
//! Clocks are closed, and the machine woken for them through atomos-wake.
//! Its translations not bound and a worker's panic are said as every app's
//! are: [`super::desktop::APP_TRANSLATIONS_NOT_BOUND`] and
//! [`super::desktop::APP_WORK_PANICKED`].

use super::declaration::messages;

messages! {
    /// The service could not start, and ended: no alarm rings until it
    /// starts again.
    ALARMS_SERVICE_NOT_STARTED = {
        id: "alarms-service-not-started",
        message_id: 0x23f3_1e3a_d05a_4410_b26b_09a9_dbca_7736,
        kind: Operational,
        category: Reliability,
        title: "The alarm service could not start",
        explanation: "The Clocks' alarm service, which keeps a person's \
                      alarms and timers and rings them while the Clocks are \
                      closed, could not start, for the reason the entry says: \
                      the kernel's clocks could not be watched or read, the \
                      boot's identity could not be read, the person's state \
                      directory could not be named -- neither \
                      XDG_STATE_HOME nor HOME names an absolute path --, or \
                      the file of the alarms and timers kept \
                      (atomos-clocks/alarms in the person's state directory) \
                      is there but could not be read. The service ended \
                      with a failure: no alarm or timer rings, and the \
                      Clocks show none, until it starts again -- with the \
                      session, or when the Clocks ask for it.",
        remedy: "Where the entry names the file of the alarms and timers, \
                 see that the person can read it and that it is a file; \
                 move it aside where it cannot be mended, and the service \
                 starts with no alarms. Where it names the state \
                 directory, set HOME in the session's environment to the \
                 person's home. Where it names the kernel's clocks, \
                 report the entry as a defect of atomos.",
        finding: None,
    };

    /// The kernel refused the service a reading of its clocks or a timer:
    /// an alarm or a timer may ring late.
    ALARMS_CLOCKS_REFUSED = {
        id: "alarms-clocks-refused",
        message_id: 0xa7ee_994f_dc77_4405_bc77_3ede_682c_6277,
        kind: Operational,
        category: Reliability,
        title: "The kernel refused the alarm service a clock or a timer",
        explanation: "The alarm service reads the wall clock and the time \
                      since boot, and sets a timer on each for the next \
                      alarm or timer to ring. The kernel refused one of \
                      these, with the error the entry says: a reading that \
                      could not be made is made again five seconds later, \
                      and whatever came meanwhile is rung then; a timer that \
                      could not be read is taken for the time having come, so \
                      that the service looks again rather than wait for a \
                      timer that does not fire; a timer that could not be \
                      set fires late or not at all, until the next change \
                      sets it again. An alarm or a timer may ring late.",
        remedy: "Nothing, where it is said once. Where it is said again and \
                 again, report the entry as a defect of atomos.",
        finding: None,
    };

    /// The machine's time zone could not be read or watched: the service
    /// keeps the zone it has, or UTC at its start.
    ALARMS_ZONE_NOT_FOLLOWED = {
        id: "alarms-zone-not-followed",
        message_id: 0x6afb_153b_61d3_441e_848b_8700_b678_ebd2,
        kind: Operational,
        category: Reliability,
        title: "The alarm service could not follow the machine's time zone",
        explanation: "An alarm rings at a time of day in the machine's time \
                      zone, which the service reads as it starts and again \
                      whenever /etc/localtime changes. The zone could not be \
                      read, or the file could not be watched -- the entry \
                      says which, with the cause. A zone not read at the \
                      start is taken for UTC; one not read after a change \
                      leaves the zone the service had; a file not watched \
                      leaves every later change unseen until the service \
                      starts again. An alarm rings at its time in that zone, \
                      which may not be the machine's.",
        remedy: "See that /etc/localtime names a zone of the system's time \
                 zone database; then end the alarm service, and it starts \
                 again with the session or the Clocks.",
        finding: None,
    };

    /// The machine's time zone changed, and the service follows it.
    ALARMS_ZONE_CHANGED = {
        id: "alarms-zone-changed",
        message_id: 0x1f37_9558_9f2e_4b32_b2e6_c098_84c8_b044,
        kind: Information,
        category: Build,
        title: "The alarm service follows a new time zone of the machine's",
        explanation: "The machine's time zone (/etc/localtime) changed, and \
                      the alarm service read it again: every alarm rings at \
                      its time of day in the zone the entry names, by its \
                      name in the time zone database, and the next ring \
                      times were computed again in it.",
        remedy: "Nothing.",
        finding: None,
    };

    /// Alarms or timers kept in the service's file were left out.
    ALARMS_KEPT_LEFT_OUT = {
        id: "alarms-kept-left-out",
        message_id: 0x0358_1dc9_1ec9_4636_849f_2a18_39be_3103,
        kind: Operational,
        category: Reliability,
        title: "Alarms or timers kept by the alarm service were left out",
        explanation: "The alarm service keeps its alarms and timers in a \
                      file of the person's state directory \
                      (atomos-clocks/alarms) and reads it as it starts. The \
                      file was not in its form, so that every alarm and \
                      timer in it is left out and the file written anew at \
                      the next change; or one record in it was refused, and \
                      that alarm or timer alone is left out -- the entry \
                      says which, with the reason. What is left out does not \
                      ring and is not shown in the Clocks.",
        remedy: "Set the alarms or timers that are missing again in the \
                 Clocks. A file not in its form was written by something \
                 other than the service: where it was not changed by hand, \
                 report the entry as a defect of atomos.",
        finding: None,
    };

    /// The alarms and timers could not be written to the service's file:
    /// a change is lost when the service ends.
    ALARMS_SCHEDULE_NOT_WRITTEN = {
        id: "alarms-schedule-not-written",
        message_id: 0x42fa_6ed7_cc71_40da_804e_d2a0_e104_b7cd,
        kind: Operational,
        category: Reliability,
        title: "The alarm service could not keep its alarms and timers",
        explanation: "The alarm service writes its alarms and timers to a \
                      file of the person's state directory \
                      (atomos-clocks/alarms) after every change. The write \
                      failed, for the reason the entry says: the alarms and \
                      timers hold while the service runs, and the change is \
                      gone once it ends, unless a later write succeeds.",
        remedy: "See that the person's state directory can be written and \
                 the disk has room; the next change writes the file again.",
        finding: None,
    };

    /// An alarm's or a timer's bell could not ring, or fell silent.
    ALARMS_BELL_SILENT = {
        id: "alarms-bell-silent",
        message_id: 0xe47c_4e8e_95e6_4c53_a8f0_5c85_cf82_2e64,
        kind: Operational,
        category: Reliability,
        title: "An alarm's or a timer's bell could not ring",
        explanation: "The alarm service rings an alarm's sound, looped, and \
                      a timer's, once, through GStreamer on the session's \
                      speakers. The sound could not be played, or failed as \
                      it played, for the reason GStreamer gave, which the \
                      entry says: the bell is silent. The notification of \
                      the alarm or the timer is sent all the same.",
        remedy: "See that the session has a sound output, PipeWire's, and \
                 that it is not muted. Where it works for other programs, \
                 report the entry as a defect of atomos.",
        finding: None,
    };

    /// The service could not tell the session bus a change: the Clocks or
    /// the shell may show what no longer holds.
    ALARMS_BUS_NOT_TOLD = {
        id: "alarms-bus-not-told",
        message_id: 0x2de9_eb4d_0821_484d_b5cb_dd8b_c6a1_deaf,
        kind: Operational,
        category: Reliability,
        title: "The alarm service could not tell the session bus a change",
        explanation: "The alarm service says each change of its alarms and \
                      timers on the session bus -- to the Clocks, by its \
                      Changed signal, and to the shell's top bar, as its live \
                      items -- and withdraws its interface as it ends. One \
                      of these failed, for the reason the entry says, most \
                      often a connection to the bus that is gone: the Clocks \
                      or the top bar may show what no longer holds until the \
                      next change. The alarms ring all the same.",
        remedy: "Nothing, where the session was ending. Otherwise open the \
                 Clocks again, which read the alarms anew.",
        finding: None,
    };

    /// A button of a notification or a live item could not be carried
    /// out.
    ALARMS_ACTION_NOT_CARRIED_OUT = {
        id: "alarms-action-not-carried-out",
        message_id: 0xeb67_33f1_57dd_4415_a81a_380c_c29a_bbaf,
        kind: Operational,
        category: Reliability,
        title: "A button of an alarm's notification could not be carried out",
        explanation: "A notification of a ringing alarm or a timer, or a \
                      live item in the shell's top bar, carries buttons -- \
                      Stop, Snooze, Pause, Start, Reset -- which the alarm \
                      service carries out. One was refused, for the reason \
                      the entry says: most often the alarm or the timer was \
                      changed or removed in the Clocks meanwhile. Nothing \
                      was changed.",
        remedy: "Do it in the Clocks, which show the alarm or the timer as \
                 it is.",
        finding: None,
    };

    /// No notification server answered, so the Clocks were opened for a
    /// ringing alarm.
    ALARMS_CLOCKS_OPENED = {
        id: "alarms-clocks-opened",
        message_id: 0x1c67_c2c7_02ce_4eae_9350_47a9_8386_3d2d,
        kind: Operational,
        category: Reliability,
        title: "The Clocks were opened for a ringing alarm",
        explanation: "A ringing alarm is shown in a notification with its \
                      Stop and Snooze buttons. No notification server owned \
                      the name the entry says on the session bus, so that \
                      nobody would see the notification: the alarm service \
                      opened the Clocks instead, whose window shows the \
                      ringing alarm.",
        remedy: "The alarm was shown all the same. Where the session should \
                 have a notification server -- every desktop session does \
                 -- read the entries of atomos-notifications: it may not \
                 have started.",
        finding: None,
    };

    /// The Clocks could not be opened for a ringing alarm no notification
    /// server shows.
    ALARMS_CLOCKS_NOT_OPENED = {
        id: "alarms-clocks-not-opened",
        message_id: 0x5089_66da_ba60_47b1_a421_6a5b_f6d6_08cf,
        kind: Operational,
        category: Reliability,
        title: "The Clocks could not be opened for a ringing alarm",
        explanation: "With no notification server on the session bus, the \
                      alarm service opens the Clocks for a ringing alarm, \
                      by D-Bus activation. The activation failed, for the \
                      reason the entry says: the alarm rings, but nothing \
                      shows it to stop or snooze it until the Clocks are \
                      opened by hand; it stops by itself after its ringing \
                      time.",
        remedy: "Open the Clocks to stop the alarm. Where the cause names \
                 the Clocks' D-Bus service as unknown, the image lacks the \
                 Clocks' activation file: update the image.",
        finding: None,
    };

    /// The wake broker does not hold the service's wake: the machine may
    /// not wake from standby for the next alarm.
    ALARMS_WAKE_NOT_HELD = {
        id: "alarms-wake-not-held",
        message_id: 0x8641_ce39_98c8_41b4_97a9_8fc5_0d04_c5e0,
        kind: Operational,
        category: Reliability,
        title: "The machine may not wake from standby for an alarm",
        explanation: "The alarm service asks atomos-wake, a broker of the \
                      machine's, to wake the machine from standby for the \
                      next alarm or timer. The entry says what kept the wake \
                      from being held: the broker's socket could not be \
                      reached, said once, at notice, until it has been \
                      reached again; the request could not be sent; the \
                      broker ended the connection, at notice -- it was \
                      restarted, or the service asked too often; or the \
                      broker refused the request, with the number of its \
                      answer (1 a moment past, 2 one beyond the eight days \
                      it looks ahead, 3 asked too often, 4 a request it \
                      could not read, 5 a timer the kernel would not set). \
                      The service asks again shortly, or \
                      at the next change; until a wake is held, a machine in \
                      standby does not wake for the alarm, which rings once \
                      the machine wakes otherwise.",
        remedy: "Where the broker could not be reached, see whether \
                 atomos-wake.socket is active, and start it again where it \
                 is not. A refusal 4 or 5 is a defect of atomos: report \
                 the entry, with the broker's own. Until a wake is held, \
                 keep the machine awake before an alarm that matters.",
        finding: None,
    };
}

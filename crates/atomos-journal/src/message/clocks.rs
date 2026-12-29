// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-clocks, the Clocks of the atomos Desktop: its
//! clocks, its alarm service asked, its world clocks and places, its
//! stopwatches kept and its lists in the shell. Its translations, its icons
//! and sounds, its settings and a worker's panic are said as every app's
//! are, by the messages of [`super::desktop`].

use super::declaration::messages;

messages! {
    /// The system's clock could not be watched, and the Clocks showed no
    /// window.
    CLOCKS_WINDOW_NOT_OPENED = {
        id: "clocks-window-not-opened",
        message_id: 0x455a_00a8_a695_4bee_ae7b_3194_474f_c128,
        kind: Operational,
        category: Reliability,
        title: "The Clocks could not watch the system's clock and showed no window",
        explanation: "The Clocks watch the wall clock by a timer of the \
                      kernel's, which wakes them at each minute or second \
                      and at once when the time is set. The kernel refused \
                      to make the timer, for the reason the entry says, and \
                      the Clocks showed no window: nothing they would show \
                      could be counted.",
        remedy: "Start the Clocks again. Where it stays, the kernel refuses \
                 its timers to the session -- a limit of open files reached, \
                 say: report the entry as a defect of atomos.",
        finding: None,
    };

    /// The kernel refused the Clocks a timer or a reading of a clock: a
    /// tick or a countdown's end may come late.
    CLOCKS_KERNEL_CLOCK_REFUSED = {
        id: "clocks-kernel-clock-refused",
        message_id: 0x703e_f332_6aca_4f59_8792_c04f_804b_f1d9,
        kind: Operational,
        category: Reliability,
        title: "The kernel refused the Clocks a clock or a timer",
        explanation: "The Clocks count by the kernel's clocks: a timer on \
                      the wall clock for the next minute or second, a timer \
                      on the time since boot for a countdown's next change \
                      or end, and readings of that time. The kernel refused \
                      one, with the error the entry says, which names it: \
                      the clock shown may tick late, and a timer's countdown \
                      may not be redrawn, or not be shown at all. The alarms \
                      and the timers still ring, by the alarm service.",
        remedy: "Nothing, where it is said once. Where it is said again and \
                 again, start the Clocks again, and report the entry as a \
                 defect of atomos if it stays.",
        finding: None,
    };

    /// The machine's time zone could not be read or watched: the Clocks
    /// keep the zone they have.
    CLOCKS_ZONE_NOT_FOLLOWED = {
        id: "clocks-zone-not-followed",
        message_id: 0x8ae5_97f4_5f21_48d3_8a9e_57e1_d2af_33e2,
        kind: Operational,
        category: Reliability,
        title: "The Clocks could not follow the machine's time zone",
        explanation: "The Clocks show the time in the machine's time zone, \
                      which they read again whenever /etc/localtime changes. \
                      The zone could not be read after a change, or the file \
                      could not be watched -- the entry says which, with the \
                      cause. The Clocks keep the zone they had; a file not \
                      watched leaves every later change unseen until the \
                      Clocks start again.",
        remedy: "See that /etc/localtime names a zone of the system's time \
                 zone database; then start the Clocks again.",
        finding: None,
    };

    /// The machine's time zone changed, and the Clocks follow it.
    CLOCKS_ZONE_CHANGED = {
        id: "clocks-zone-changed",
        message_id: 0x3830_22f5_7a77_46e3_9117_660a_9570_2b69,
        kind: Information,
        category: Build,
        title: "The Clocks follow a new time zone of the machine's",
        explanation: "The machine's time zone (/etc/localtime) changed, and \
                      the Clocks read it again: every face shows the time in \
                      the zone the entry names, by its name in the time zone \
                      database, and every alarm is rescheduled in it.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The Clocks could not read or ask their alarm service.
    CLOCKS_ALARM_SERVICE_UNREACHED = {
        id: "clocks-alarm-service-unreached",
        message_id: 0x4aee_8020_ccda_4f11_8f69_1f81_d883_947c,
        kind: Operational,
        category: Reliability,
        title: "The Clocks could not reach their alarm service",
        explanation: "The Clocks keep no alarm or timer of their own: they \
                      read and change them in the alarm service, \
                      atomos-clocks-alarms, on the session bus. The session \
                      bus could not be reached, or the service did not take \
                      a call -- the entry names the call and the error D-Bus \
                      gave. A reading not made leaves the alarms and the \
                      timers unshown; a change not taken is shown as the \
                      service holds it again, and nothing was changed.",
        remedy: "See whether the alarm service runs \
                 (atomos-clocks-alarms.service among the person's units) and \
                 read its own entries; then open the Clocks again. Where the \
                 error names the service as unknown, the image lacks it: \
                 update the image.",
        finding: None,
    };

    /// An alarm or a timer the alarm service holds could not be read, and
    /// is not shown.
    CLOCKS_ALARM_RECORD_LEFT_OUT = {
        id: "clocks-alarm-record-left-out",
        message_id: 0x1a3e_998a_6ec8_48c8_a524_5e84_1efb_e54c,
        kind: Operational,
        category: Reliability,
        title: "An alarm or a timer of the alarm service is not shown",
        explanation: "The Clocks show the alarms and the timers as the alarm \
                      service says them, each as a record. One record could \
                      not be read, for the reason the entry says -- a value \
                      out of its range, an unknown sound -- and that alarm or \
                      timer is left out of the Clocks' lists; the rest are \
                      shown. The service may still ring it.",
        remedy: "Report the entry as a defect of atomos: the service and the \
                 Clocks share one form of a record, so a record one of them \
                 does not read is a fault of the version.",
        finding: None,
    };

    /// A bell of the Clocks -- a sound chosen, a ringing alarm shown --
    /// could not ring.
    CLOCKS_BELL_NOT_RUNG = {
        id: "clocks-bell-not-rung",
        message_id: 0x2f9b_3d1e_ced0_4c3a_9fab_2750_0fee_dd4e,
        kind: Operational,
        category: Reliability,
        title: "A sound of the Clocks could not be played",
        explanation: "The Clocks play an alarm's or a timer's sound as a \
                      person chooses it. The sound could not be played, for \
                      the reason GTK's media stream gave, which the entry \
                      says: it is silent, and the window says so. The alarm \
                      service rings the alarms with their sounds on its own \
                      all the same.",
        remedy: "See that the session has a sound output, PipeWire's, and \
                 that it is not muted. Where it works for other programs, \
                 report the entry as a defect of atomos.",
        finding: None,
    };

    /// The table of places could not be read: no world clock can be
    /// shown or added.
    CLOCKS_PLACES_NOT_READ = {
        id: "clocks-places-not-read",
        message_id: 0xa158_24a6_dcd0_4e5f_96c4_51d5_5fff_cec3,
        kind: Operational,
        category: Reliability,
        title: "The Clocks' table of places could not be read",
        explanation: "The world clocks are chosen from a table of places \
                      built into the program. It could not be read, for the \
                      reason the entry says: no world clock is shown, and \
                      none can be added. The rest of the Clocks works.",
        remedy: "The table is part of the program, so this is a defect of \
                 atomos or a damaged image: update the image, and report the \
                 entry where it stays.",
        finding: None,
    };

    /// A place found in the search for a world clock is shown without its
    /// difference to the machine's time.
    CLOCKS_PLACE_DIFFERENCE_NOT_SHOWN = {
        id: "clocks-place-difference-not-shown",
        message_id: 0x21b9_9165_ba2d_49f3_ab82_7c56_8c5f_6ba2,
        kind: Operational,
        category: Reliability,
        title: "A place is shown without its difference to the local time",
        explanation: "The search for a world clock shows each place found \
                      with the difference of its time to the machine's. The \
                      zone the table names for the place the entry says is \
                      not in the system's time zone database, so the place is \
                      shown without it.",
        remedy: "Update the image: its time zone database is older than the \
                 Clocks' table of places.",
        finding: None,
    };

    /// A world clock the person chose is not shown.
    CLOCKS_WORLD_CLOCK_LEFT_OUT = {
        id: "clocks-world-clock-left-out",
        message_id: 0xfe37_a9c5_e31b_4033_921f_9367_e060_c154,
        kind: Operational,
        category: Reliability,
        title: "A world clock is left out",
        explanation: "The Clocks keep the world clocks a person chose as the \
                      identifiers of their places in the settings. The place \
                      the entry says is not in the Clocks' table of places, \
                      or its zone is not in the system's time zone database \
                      -- the entry says which -- and its clock is not shown; \
                      it stays in the settings.",
        remedy: "Update the image, whose time zone database or table of \
                 places is older than the setting; or remove the world clock \
                 and add its place again.",
        finding: None,
    };

    /// The Clocks' lists could not be served to the shell, in whole or
    /// their world clocks.
    CLOCKS_SHELL_LISTS_NOT_SERVED = {
        id: "clocks-shell-lists-not-served",
        message_id: 0x339f_bade_3933_4c0c_8de3_788a_63f3_eaed,
        kind: Operational,
        category: Reliability,
        title: "The Clocks' lists could not be served to the shell",
        explanation: "The Clocks serve the shell two lists on the session \
                      bus: their running stopwatches, shown in the top bar, \
                      and their world clocks, shown in the date menu. The \
                      lists could not be registered on the application's \
                      connection, or the Clocks' settings could not be opened \
                      and the world clocks could not be read -- the entry \
                      says which, with the cause. The shell shows nothing of \
                      what is not served until the Clocks start again; the \
                      Clocks themselves work.",
        remedy: "Start the Clocks again. Where the entry names the Clocks' \
                 settings schema, the image lacks it: update the image.",
        finding: None,
    };

    /// The shell could not be told a change of the Clocks' lists.
    CLOCKS_SHELL_NOT_TOLD = {
        id: "clocks-shell-not-told",
        message_id: 0x76b9_2c93_bf88_4dee_9bfa_12d5_9164_9586,
        kind: Operational,
        category: Reliability,
        title: "The Clocks could not tell the shell a change of their lists",
        explanation: "The Clocks tell the shell each change of their running \
                      stopwatches and their world clocks by a signal on the \
                      session bus. The signal could not be sent, for the \
                      reason the entry says, most often a connection to the \
                      bus that is gone: the top bar or the date menu shows \
                      what no longer holds until the next change.",
        remedy: "Nothing, where the session was ending. Otherwise start the \
                 Clocks again.",
        finding: None,
    };

    /// The stopwatches are not kept while the Clocks run this time.
    CLOCKS_STOPWATCHES_NOT_KEPT = {
        id: "clocks-stopwatches-not-kept",
        message_id: 0x2f31_d5a0_08ba_4606_bac2_41f7_2621_1517,
        kind: Operational,
        category: Reliability,
        title: "The Clocks do not keep their stopwatches this time",
        explanation: "The Clocks keep their stopwatches, with their laps, in \
                      a file of the person's state directory \
                      (atomos-clocks/stopwatches), with the identity of the \
                      boot they were counted in. The boot's identity could \
                      not be read or is no UUID, or the file is there but \
                      could not be read -- the entry says which, with the \
                      cause. The stopwatches work, but none is kept until the \
                      Clocks start again, and the file is not written over.",
        remedy: "Where the entry names the file, see that the person can \
                 read and write it; then start the Clocks again. Where it \
                 names the boot's identity, report the entry as a defect of \
                 atomos.",
        finding: None,
    };

    /// Stopwatches kept were left out as the Clocks read them.
    CLOCKS_STOPWATCH_LEFT_OUT = {
        id: "clocks-stopwatch-left-out",
        message_id: 0xbbbd_0157_8c6f_4005_a78d_628e_6aba_ae8a,
        kind: Operational,
        category: Reliability,
        title: "Stopwatches kept by the Clocks were left out",
        explanation: "The Clocks read the stopwatches they kept \
                      (atomos-clocks/stopwatches in the person's state \
                      directory) as they start. The file is not in its form, \
                      so that every stopwatch in it is left out and the file \
                      written over at the next change; or one stopwatch's \
                      record was refused, or more were kept than the Clocks \
                      show, and that one is left out -- the entry says which, \
                      with the reason.",
        remedy: "Nothing can bring a stopwatch left out back. A file not in \
                 its form was written by something other than the Clocks: \
                 where it was not changed by hand, report the entry as a \
                 defect of atomos.",
        finding: None,
    };

    /// The stopwatches could not be written to their file: a change is
    /// lost when the Clocks end.
    CLOCKS_STOPWATCHES_NOT_WRITTEN = {
        id: "clocks-stopwatches-not-written",
        message_id: 0x3e5b_fd20_7ea3_487a_9b6b_e5e9_c9f7_dbe0,
        kind: Operational,
        category: Reliability,
        title: "The Clocks could not write their stopwatches",
        explanation: "The Clocks write their stopwatches to a file of the \
                      person's state directory (atomos-clocks/stopwatches) \
                      shortly after each change, and as they end. The write \
                      failed, for the reason the entry says: the stopwatches \
                      hold while the Clocks run, and the change is gone once \
                      they end, unless a later write succeeds.",
        remedy: "See that the person's state directory can be written and \
                 the disk has room; the next change writes the file again.",
        finding: None,
    };

    /// A stopwatch's laps could not be exported.
    CLOCKS_LAPS_NOT_EXPORTED = {
        id: "clocks-laps-not-exported",
        message_id: 0xcf7d_187a_2082_4d25_93c4_a1f8_6df9_ef5f,
        kind: Operational,
        category: Reliability,
        title: "A stopwatch's laps could not be exported",
        explanation: "A stopwatch's laps are exported as comma-separated \
                      values to a file the person chooses. The dialog that \
                      chooses it failed, or the file could not be written -- \
                      the entry says which, with the cause; a write that \
                      failed is said in the window too. Nothing was exported.",
        remedy: "Where the dialog failed, see that the session's file \
                 chooser portal runs. Where the write failed, choose a \
                 folder the person can write, on a disk with room, and \
                 export again.",
        finding: None,
    };
}
